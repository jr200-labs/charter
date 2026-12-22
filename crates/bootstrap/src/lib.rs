//! Local setup coordinates existing tools. Declarative inputs never supply commands.
mod audit;
mod cluster;
mod release;
mod reset;
mod rotation;
use std::time::Instant;
mod git;
mod render;
pub use render::{registry_apps, render};
mod wizard;
use age::{
    pq::Identity,
    secrecy::{ExposeSecret, SecretString},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use charter_core::{Policy, apps::slug, hash};
use charter_runtime::apps;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    action: Action,
    /// Register a declared additional broker-managed application.
    #[arg(long, global = true)]
    application: Option<String>,
    /// Verified GitHub App ID for adoption or signer rotation.
    #[arg(long, global = true)]
    app_id: Option<u64>,
    #[arg(long, global = true)]
    signing_key: Option<PathBuf>,
    #[arg(long, global = true)]
    webhook_file: Option<PathBuf>,
    #[arg(long, global = true)]
    registry_revision: Option<u64>,
    /// Read the definition directly from an owner/repository on GitHub.
    #[arg(long, global = true)]
    repo: Option<String>,
    #[arg(long, global = true, default_value = "bootstrap/charter.yaml")]
    config: PathBuf,
    #[arg(long, global = true)]
    context: Option<String>,
    /// Offline recovery identity. Defaults to CHARTER_RECOVERY_KEY_FILE or the local per-target key.
    #[arg(long, global = true)]
    identity: Option<PathBuf>,
    #[arg(long, global = true)]
    archive: Option<PathBuf>,
    #[arg(long, global = true)]
    non_interactive: bool,
    /// Approve the displayed plan without opening the local confirmation page.
    #[arg(long, global = true)]
    yes: bool,
    #[arg(long, global = true, default_value = "json")]
    output: Output,
}
#[derive(Clone, clap::ValueEnum)]
enum Output {
    Json,
}
#[derive(clap::Subcommand, Debug, PartialEq)]
enum Action {
    /// Set up the environment or resume an interrupted installation.
    Init,
    /// Back up an unfinished installation and restart registration after browser confirmation.
    Reset,
    /// Inspect the cluster and declared installation without making changes.
    Status,
    /// Show the targets and requested permissions before installation.
    Plan,
    /// Recreate missing resources from the current cluster's archive.
    Repair,
    /// Recover an installation on a replacement cluster.
    Restore,
    /// Refresh encrypted registrations in the recovery archive.
    Backup,
    /// Bind an existing GitHub App with a locally supplied key.
    Adopt,
    /// Replace an existing signing key using a checked registry revision.
    Rotate,
    /// Re-encrypt all broker registrations using a new identity.
    RotateRegistry,
    /// Replace the service access tokens on all declared clients.
    RotateClients,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    cli_tag: String,
    repository: String,
    branch: String,
    context: String,
    policy: String,
    #[serde(default)]
    inventories: Vec<Inventory>,
    registrations: String,
    runtime_policy: String,
    recovery_recipient: Option<String>,
    registry: Registry,
    #[serde(default)]
    flux: Option<Flux>,
    secrets: Vec<Destination>,
    #[serde(default)]
    readiness: Vec<Target>,
    #[serde(default)]
    handover: Option<String>,
    audit: Option<Target>,
    release: Option<release::Release>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    org: String,
    path: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    namespace: String,
    service: String,
    port: u16,
    audience: String,
    account: String,
    identity_secret: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    namespace: String,
    name: String,
    fields: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    namespace: String,
    deployment: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flux {
    domain: String,
    resources: Vec<String>,
}
fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path
            .split('/')
            .all(|part| charter_core::valid(part) && !part.starts_with('-'))
}
fn repository(repo: &str) -> bool {
    repo.split('/').count() == 2 && safe_path(repo)
}
impl Config {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 3
                && repository(&self.repository)
                && safe_path(&self.policy)
                && safe_path(&self.branch)
                && !self.context.is_empty()
                && !self.context.starts_with('-'),
            "invalid bootstrap target"
        );
        if let Some(r) = &self.release {
            r.validate(self)?;
        }
        ensure!(
            self.cli_tag.starts_with("charter-v")
                && std::env::var("CHARTER_RELEASE_TAG")
                    .ok()
                    .is_none_or(|v| v == self.cli_tag),
            "setup binary differs from the reviewed release"
        );
        if let Some(pin) = &self.recovery_recipient {
            apps::recipient(pin)?;
        }
        let r = &self.registry;
        ensure!(
            r.port > 0
                && slug(&r.audience)
                && [&r.namespace, &r.service, &r.account, &r.identity_secret]
                    .into_iter()
                    .all(|v| slug(v)),
            "invalid registry"
        );
        for d in &self.secrets {
            ensure!(
                slug(&d.namespace)
                    && slug(&d.name)
                    && !d.fields.is_empty()
                    && d.fields.iter().all(|v| matches!(
                        v.as_str(),
                        "read" | "registration" | "approval" | "webhook" | "recipient"
                    )),
                "invalid credential destination"
            );
        }
        for t in self.readiness.iter().chain(&self.audit) {
            ensure!(
                slug(&t.namespace) && slug(&t.deployment),
                "invalid deployment"
            )
        }
        if let Some(f) = &self.flux {
            ensure!(
                !f.resources.is_empty()
                    && f.resources.iter().all(|s| safe_path(s))
                    && f.domain.split('.').all(slug),
                "invalid Flux inputs"
            )
        }
        let mut paths = std::collections::BTreeSet::from([
            &self.policy,
            &self.runtime_policy,
            &self.registrations,
        ]);
        ensure!(
            paths.len() == 3 && paths.iter().all(|p| safe_path(p)),
            "invalid policy paths"
        );
        for i in &self.inventories {
            ensure!(
                slug(&i.org) && safe_path(&i.path) && paths.insert(&i.path),
                "invalid inventory"
            )
        }
        if let Some(url) = &self.handover {
            ensure!(
                url::Url::parse(url)?.scheme() == "https",
                "handover requires HTTPS"
            )
        }
        Ok(())
    }
}
fn command(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    let operation = match program {
        "kubectl" => "kubectl",
        "gh" => "github_cli",
        "flux" => "flux",
        "age" | "age-keygen" => "age_cli",
        _ => "local_command",
    };
    charter_core::diagnostics::observe(operation, None, || command_output(program, args, input))
}

fn command_output(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("install {program}"))?;
    if let Some(data) = input {
        child.stdin.take().unwrap().write_all(data)?
    }
    let result = child.wait_with_output()?;
    if !result.status.success() {
        return Err(charter_core::diagnostics::Failure::new(
            "command_exit",
            format!(
                "command exited with {}",
                result
                    .status
                    .code()
                    .map_or_else(|| "a signal".into(), |code| code.to_string())
            ),
        )
        .into());
    }
    Ok(result.stdout)
}
#[derive(Serialize, Deserialize)]
struct Recovery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotation: Option<rotation::Rotation>,
    target: String,
    cluster_uid: String,
    identity: String,
    read: String,
    approval: String,
    registration: String,
    #[serde(default)]
    bundles: std::collections::BTreeMap<String, String>,
}
impl Recovery {
    fn new(target: String) -> Result<Self> {
        Ok(Self {
            target,
            cluster_uid: String::new(),
            identity: Identity::generate().to_string().expose_secret().to_owned(),
            read: apps::nonce()?,
            approval: apps::nonce()?,
            registration: apps::nonce()?,
            bundles: Default::default(),
            rotation: None,
        })
    }
    fn key(&self) -> Result<Identity> {
        self.identity
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid registry identity in archive"))
    }
    fn save(&self, path: &Path, recipient: &str) -> Result<()> {
        let encrypted = age::encrypt(&apps::recipient(recipient)?, &serde_json::to_vec(self)?)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&encrypted)?;
        temp.as_file().sync_all()?;
        temp.persist(path)?;
        Ok(())
    }
    fn read(path: &Path, key: &Identity, target: &str) -> Result<Self> {
        let v: Self = serde_json::from_slice(&age::decrypt(key, &fs::read(path)?)?)?;
        ensure!(v.target == target, "archive belongs to a different target");
        ensure!(
            v.key()?.to_public().to_string() != key.to_public().to_string(),
            "registry and recovery keys must differ"
        );
        Ok(v)
    }
}
fn recovery_identity(text: &str, pin: Option<&str>) -> Result<Identity> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let key = lines
        .next()
        .context("missing recovery identity")?
        .parse::<Identity>()
        .map_err(|_| anyhow::anyhow!("expected an age post-quantum recovery key"))?;
    ensure!(lines.next().is_none(), "use a dedicated recovery key file");
    ensure!(
        pin.is_none_or(|r| key.to_public().to_string() == r),
        "recovery recipient differs from configuration"
    );
    Ok(key)
}

fn load_recovery_key(path: &Path, pin: Option<&str>, create: bool) -> Result<Identity> {
    if !path.try_exists()? {
        ensure!(
            create && pin.is_none(),
            "supply the original CHARTER_RECOVERY_KEY_FILE"
        );
        let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        writeln!(temp, "{}", Identity::generate().to_string().expose_secret())?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(path)?;
        eprintln!(
            "New recovery key at {}. Store an offline copy separately from the archive.",
            path.display()
        );
    }
    let data = SecretString::from(fs::read_to_string(path)?);
    recovery_identity(data.expose_secret(), pin)
}
fn pending(reason: &str) -> Value {
    json!({"pending":reason,"resume":"Run the same command again after completing the pending action."})
}
fn check_variables(
    audit: &mut audit::Audit,
    name: &str,
    access: &str,
    fetch: impl FnOnce() -> Result<&'static str>,
) -> Result<Option<String>> {
    let start = Instant::now();
    audit.record("variables", "started", start)?;
    let observed = fetch();
    let outcome = match &observed {
        Err(_) => "error",
        Ok(level) if *level == access => "matched",
        Ok("No access") => "missing",
        Ok("Read-only") => "read",
        Ok(_) => "write",
    };
    audit.record("variables", outcome, start)?;
    let actual = observed?;
    eprintln!("GitHub reports Variables = {actual}. Required = {access}.");
    Ok((actual != access).then(|| {
        format!(
            "GitHub reports {actual} for {name}. Save {access} in GitHub, then check again here."
        )
    }))
}

pub fn run(args: &Args) -> Result<Value> {
    let mut audit = audit::Audit::open(Path::new(&std::env::var("HOME")?), &args.action)?;
    audit.record("bootstrap", "started", Instant::now())?;
    let result = audit.run(|audit| execute(args, audit));
    audit.finish(&result)?;
    result
}

fn execute(args: &Args, audit: &mut audit::Audit) -> Result<Value> {
    let c = audit.measure("configuration", || {
        let c: Config = serde_yaml_ng::from_slice(&if let Some(repo) = &args.repo {
            ensure!(
                repository(repo) && safe_path(args.config.to_str().unwrap_or("")),
                "unsafe repository or path"
            );
            git::read(repo, args.config.to_str().unwrap(), None)?
        } else {
            fs::read(&args.config)?
        })?;
        c.validate()?;
        ensure!(
            args.repo.as_ref().is_none_or(|r| *r == c.repository),
            "repository mismatch"
        );
        ensure!(
            args.context.as_ref().is_none_or(|ctx| *ctx == c.context),
            "cluster context mismatch"
        );
        Ok(c)
    })?;
    let revision = audit.measure("revision", || git::revision(&c))?;
    let (raw, lock) = audit.measure("policy", || {
        Ok((
            git::read(&c.repository, &c.policy, Some(&revision))?,
            git::read(&c.repository, &c.registrations, Some(&revision))?,
        ))
    })?;
    let runtime = render(&raw, &lock)?;
    let policy = Policy::parse(&serde_json::to_vec(&runtime)?)?;
    let controller = policy
        .controller_app
        .as_deref()
        .context("controller_app required")?;
    let name = args.application.as_deref().unwrap_or(controller);
    let app = policy
        .applications
        .get(name)
        .context("unknown application")?;
    ensure!(
        !app.external && app.installations.values().all(|i| i.broker_alias.is_some()),
        "application requires declared broker aliases"
    );
    let primary = name == controller;
    ensure!(
        primary
            || matches!(
                args.action,
                Action::Init | Action::Adopt | Action::Rotate | Action::Plan | Action::Status
            ),
        "select controller for recovery"
    );
    let importing = matches!(args.action, Action::Adopt | Action::Rotate);
    ensure!(
        importing == args.signing_key.is_some()
            && importing == args.app_id.is_some()
            && (args.action == Action::Rotate) == args.registry_revision.is_some()
            && (args.webhook_file.is_none() || importing),
        "adopt and rotate require --signing-key and --app-id, rotate also requires --registry-revision"
    );

    ensure!(
        !primary
            || app.webhook.is_some()
            || !c
                .secrets
                .iter()
                .any(|d| d.fields.iter().any(|f| f == "webhook")),
        "webhook destination without a webhook"
    );
    let target = hash(&(
        &c.repository,
        &c.branch,
        &c.context,
        controller,
        &policy.applications[controller].owner,
    ));
    audit.target(&target);
    let archive = args.archive.clone().unwrap_or(
        PathBuf::from(std::env::var("HOME")?).join(format!("charter-{}.age", &target[..16])),
    );
    let cluster = cluster::Cluster(&c);
    let state = audit.measure("cluster_inspect", || cluster.inspect())?;
    let uid = state["uid"].as_str().context("missing cluster UID")?;
    let managed = policy
        .applications
        .iter()
        .filter(|(slug, a)| {
            slug.as_str() != controller
                && a.installations.values().any(|i| i.broker_alias.is_some())
        })
        .map(|(s, _)| s.clone())
        .collect::<Vec<_>>();
    let explicit = args
        .identity
        .clone()
        .or_else(|| std::env::var_os("CHARTER_RECOVERY_KEY_FILE").map(PathBuf::from));
    let key_path = explicit.clone().unwrap_or(
        PathBuf::from(std::env::var("HOME")?).join(format!(".charter-{}.key", &target[..16])),
    );
    ensure!(
        key_path != archive && key_path != archive.with_added_extension("lock"),
        "separate the key and archive paths"
    );
    let reset = args.action == Action::Reset;
    if reset {
        ensure!(
            !args.yes
                && !args.non_interactive
                && args.application.is_none()
                && args.archive.is_none()
                && explicit.is_none(),
            "reset requires interactive confirmation and default archive and key paths"
        );
        ensure!(
            managed.is_empty()
                && app.app_id.is_none()
                && state["identity"] == true
                && archive.try_exists()?,
            "reset requires a single unfinished controller with a local archive and registry identity"
        );
    }
    let plan = json!({"operation":format!("{:?}",args.action),"proposed_id":args.app_id,"registry_revision":args.registry_revision,"repository":c.repository,"revision":revision,"branch":c.branch,"context":c.context,"cluster":state,"application":name,"owner":app.owner,"permissions":app.permissions,"organisations":app.installations.keys().collect::<Vec<_>>(),"existing":app.app_id,"archive":archive,"key_file":key_path,"recovery_recipient":c.recovery_recipient,"registry":{"namespace":c.registry.namespace,"service":c.registry.service,"account":c.registry.account,"audience":c.registry.audience,"identity_secret":c.registry.identity_secret},"destinations":c.secrets.iter().map(|d|json!([d.namespace,d.name,d.fields])).collect::<Vec<_>>(),"handover":c.handover,"managed_apps":managed,"release":c.release,"flux_resources":c.flux.as_ref().map(|f|&f.resources)});
    if matches!(args.action, Action::Plan | Action::Status) {
        return Ok(plan);
    }
    if args.non_interactive && !args.yes {
        return Ok(pending("Review bootstrap plan and pass --yes to approve"));
    }
    let approval = Instant::now();
    if args.yes {
        ensure!(args.context.is_some(), "--yes requires --context")
    } else {
        audit.measure("review", || wizard::confirm(&plan))?
    }
    audit.record(
        "approval",
        if args.yes { "command_line" } else { "browser" },
        approval,
    )?;
    eprintln!("Checking the recovery key and repository revision…");
    let archive_lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(archive.with_added_extension("lock"))?;
    archive_lock
        .try_lock()
        .context("another setup is in progress")?;
    ensure!(
        git::revision(&c)? == revision,
        "the reviewed branch changed, rerun setup"
    );
    if reset {
        audit.measure("reset", || {
            cluster.reset(name, &target, uid, &archive, &key_path)
        })?;
    } else {
        ensure!(
            !archive.with_added_extension("reset-pending").try_exists()?,
            "resume interrupted setup with reset"
        );
    }
    let recovery_key = audit.measure("recovery_key", || {
        let fresh = explicit.is_none()
            && primary
            && !archive.try_exists()?
            && state["identity"] == false
            && (args.action == Action::Adopt
                || args.action == Action::Init && app.app_id.is_none());
        load_recovery_key(&key_path, c.recovery_recipient.as_deref(), fresh)
    })?;
    let recipient = recovery_key.to_public().to_string();
    let mut recovery = audit.measure("recovery_archive", || {
        let recovery = if archive.try_exists()? {
            Recovery::read(&archive, &recovery_key, &target)?
        } else {
            ensure!(
                primary
                    && (args.action == Action::Adopt
                        || args.action == Action::Init && app.app_id.is_none())
                    && state["identity"] == false,
                "supply the existing recovery archive"
            );
            let mut generated = Recovery::new(target)?;
            generated.cluster_uid = uid.into();
            generated.save(&archive, &recipient)?;
            Recovery::read(&archive, &recovery_key, &generated.target)?
        };
        ensure!(
            args.action == Action::Restore || recovery.cluster_uid == uid,
            "cluster changed, review the target and use restore"
        );
        Ok(recovery)
    })?;
    if recovery.rotating(&args.action)? {
        let mut expected = managed.clone();
        expected.push(name.to_string());
        ensure!(
            recovery.bundles.keys().all(|s| expected.contains(s)),
            "unexpected registration in archive"
        );
        audit.measure("rotate_credentials", || {
            recovery.rotate(&args.action, &cluster, name, |r| {
                r.save(&archive, &recipient)
            })
        })?;
        return Ok(
            json!({"status":"rotated","verify":"Check clients after volume refresh, then run repair"}),
        );
    }
    let key = recovery.key()?;
    if args.action != Action::Backup {
        if c.flux.is_some() {
            eprintln!("Checking Flux and the repository source…");
        }
        audit.measure("foundation", || cluster.foundation(&revision))?;
        eprintln!("Checking the registry identity and service…");
        audit.measure("registry_identity", || cluster.identity(&recovery.identity))?;
    }
    eprintln!("Connecting to the credential registry…");
    let client = audit.measure("registry_connect", || cluster.connect())?;
    if args.action == Action::Backup {
        for slug in std::iter::once(name).chain(managed.iter().map(String::as_str)) {
            let status = client.call(slug, json!({"action":"status"}))?;
            if status["registered"] == true {
                let backup = client.call(slug, json!({"action":"backup"}))?;
                let encoded = backup["bundle"].as_str().context("missing backup")?;
                let data: Value =
                    serde_json::from_slice(&age::decrypt(&key, &STANDARD.decode(encoded)?)?)?;
                ensure!(
                    data["slug"] == slug
                        && data["id"] == status["app_id"]
                        && data["owner"] == policy.applications[slug].owner,
                    "inconsistent backup"
                );
                recovery.bundles.insert(slug.to_owned(), encoded.into());
            } else {
                ensure!(slug != name, "controller unavailable");
                recovery.bundles.remove(slug);
            }
        }
        recovery.save(&archive, &recipient)?;
        return Ok(
            json!({"archive":archive,"applications":recovery.bundles.keys().collect::<Vec<_>>()}),
        );
    }
    eprintln!("Checking for an existing GitHub App registration…");
    let status = audit.measure("registry_status", || {
        client.call(name, json!({"action":"status"}))
    })?;
    ensure!(status["revoked"] != true, "registration revoked");
    if importing {
        let rotating = args.action == Action::Rotate;
        ensure!(
            rotating == (status["registered"] == true),
            "use adopt for unregistered apps or rotate for an existing registration"
        );
        let previous = recovery
            .bundles
            .get(name)
            .map(|v| STANDARD.decode(v))
            .transpose()?;
        if rotating {
            ensure!(
                status["app_id"] == args.app_id.unwrap()
                    && status["revision"] == args.registry_revision.unwrap()
                    && previous.is_some(),
                "stale rotation, verify the current registration and backup"
            );
            let live = client.call(name, json!({"action":"backup"}))?;
            ensure!(
                live["bundle"] == recovery.bundles[name],
                "registry differs from archive, refresh backup before rotating"
            );
        }
        let pem = SecretString::from(fs::read_to_string(args.signing_key.as_ref().unwrap())?);
        let hook = args
            .webhook_file
            .as_ref()
            .map(fs::read_to_string)
            .transpose()?
            .map(SecretString::from);
        let candidate = audit.measure("verify_signer", || {
            apps::import_signer(
                app,
                name,
                args.app_id.unwrap(),
                pem.expose_secret(),
                hook.as_ref().map(|s| s.expose_secret().trim()),
                &key,
                previous.as_deref(),
            )
        })?;
        if rotating {
            apps::verify_installations(app, name, &candidate, &recovery.identity)?;
            audit.measure("rotate_signer",||client.call(name,json!({"action":"rotate","revision":args.registry_revision,"bundle":STANDARD.encode(&candidate)})))?;
        }
        if rotating && primary && hook.is_some() {
            let previous = apps::webhook(
                previous.as_ref().context("missing current registration")?,
                &key,
            )?;
            let next = apps::webhook(&candidate, &key)?;
            for destination in &c.secrets {
                if destination.fields.iter().any(|f| f == "webhook") {
                    cluster.change(
                        &destination.namespace,
                        &destination.name,
                        "webhook",
                        &previous,
                        &next,
                    )?;
                }
            }
        }
        recovery
            .bundles
            .insert(name.to_owned(), STANDARD.encode(candidate));
        recovery.save(&archive, &recipient)?;
    }
    if !recovery.bundles.contains_key(name) {
        if status["registered"] == true {
            let backup = client.call(name, json!({"action":"backup"}))?;
            recovery.bundles.insert(
                name.into(),
                backup["bundle"].as_str().context("missing backup")?.into(),
            );
        } else {
            ensure!(
                app.app_id.is_none() && (args.action == Action::Init || reset),
                "restore the existing registration from backup"
            );
            if args.non_interactive {
                return Ok(pending(
                    "GitHub registration requires an interactive session",
                ));
            }
            eprintln!("Opening the GitHub App registration form…");
            audit.measure("github_registration", || {
                charter_server::bootstrap::start(
                    &policy,
                    name,
                    &key.to_public().to_string(),
                    |encrypted| {
                        recovery
                            .bundles
                            .insert(name.into(), STANDARD.encode(encrypted));
                        recovery.save(&archive, &recipient)
                    },
                )
            })?;
        }
        recovery.save(&archive, &recipient)?;
    }
    let sealed = STANDARD.decode(&recovery.bundles[name])?;
    if let Some((url, access)) = app.variables_step(name) {
        eprintln!("Checking the GitHub App's Variables permission…");
        let check = |audit: &mut audit::Audit| {
            check_variables(audit, name, access, || {
                apps::variables_access(app, name, &sealed, &recovery.identity)
            })
        };
        if check(audit)?.is_some() {
            eprintln!("Set Repository permissions → Variables to {access} and save at {url}");
            if args.non_interactive {
                return Ok(json!({"pending":"variables","url":url,"access":access}));
            }
            audit.record("variables", "waiting", Instant::now())?;
            wizard::variables(&url, access, || check(audit))?;
        }
    }
    if args.action == Action::Restore {
        for (other, bundle) in &recovery.bundles {
            if other != name && managed.contains(other) {
                client.call(other, json!({"action":"register","bundle":bundle}))?;
            }
        }
    }
    // A newly created volume projection can take a short while to appear.
    eprintln!("Verifying the app with the registry…");
    let mut register = || {
        audit.measure("registry_register", || {
            client.call(name, apps::register(&sealed))
        })
    };
    let mut registration = register();
    if reset || state["identity"] == false {
        for _ in 0..24 {
            if registration.is_ok() {
                break;
            }
            eprintln!("Registry not ready. Retrying in five seconds…");
            std::thread::sleep(std::time::Duration::from_secs(5));
            registration = register();
        }
    }
    let mut current = registration?;
    if status["registered"] == true {
        current = audit.measure("registry_refresh", || {
            client.call(name, json!({"action":"refresh"}))
        })?;
    }
    let missing = |v: &Value| {
        app.installations
            .keys()
            .filter(|org| !v["installations"][*org].is_u64())
            .cloned()
            .collect::<Vec<_>>()
    };
    if !missing(&current).is_empty() {
        current = audit.measure("registry_refresh", || {
            client.call(name, json!({"action":"refresh"}))
        })?;
    }
    if !missing(&current).is_empty() {
        let link = app.install_url(name);
        if args.non_interactive {
            return Ok(
                json!({"pending":"installation","organisations":missing(&current),"url":link}),
            );
        }
        audit.record("installations", "waiting", Instant::now())?;
        wizard::install(&missing(&current), &link, || {
            let start = Instant::now();
            audit.record("installations", "started", start)?;
            let refreshed = client.call(name, json!({"action":"refresh"}));
            let status = match &refreshed {
                Err(_) => "error",
                Ok(v) if missing(v).is_empty() => "matched",
                Ok(_) => "pending",
            };
            audit.record("installations", status, start)?;
            current = refreshed?;
            let remaining = missing(&current);
            Ok((!remaining.is_empty()).then(||format!("Still waiting for installation in {}. Complete installation there and check again.", remaining.join(", "))))
        })?;
    }
    eprintln!("Verifying installations with GitHub…");
    let report = audit.measure("verify_installations", || {
        apps::verify_installations(app, name, &sealed, &recovery.identity)
    })?;
    ensure!(
        report["app_id"] == current["app_id"],
        "registry identity mismatch"
    );
    let webhook = if app.webhook.is_some() {
        apps::webhook(&sealed, &key)?
    } else {
        String::new()
    };
    let reset = primary && cluster.stalled_on_credentials()?;
    if primary {
        eprintln!("Checking service credentials…");
        audit.measure("credentials", || cluster.credentials(&recovery, &webhook))?;
    }
    if app.owner_id.is_none()
        || app.app_id.is_none()
        || app
            .installations
            .values()
            .any(|i| i.installation_id.is_none() || i.account_id.is_none())
    {
        eprintln!("Preparing the installation IDs for review…");
        let url = audit.measure("propose_change", || {
            git::propose(&c, &revision, &raw, &lock, name, &report)
        })?;
        eprintln!("Merge the configuration PR once its checks pass: {url}");
        if !args.non_interactive {
            eprintln!(
                "Waiting up to 10 minutes for the merge. If setup exits, rerun it after merging."
            );
        }
        if args.non_interactive
            || !audit.measure("wait_for_merge", || {
                git::wait(&c, &raw, &lock, name, &report)
            })?
        {
            return Ok(json!({"pending":"merge","url":url}));
        }
    }
    drop(client);
    eprintln!("Waiting for services and scans…");
    let rev = git::revision(&c)?;
    ensure!(
        git::read(&c.repository, &c.policy, Some(&rev))? == raw,
        "declaration changed during setup"
    );
    let approved = git::read(&c.repository, &c.registrations, Some(&rev))?;
    let expected = render(&raw, &approved)?;
    ensure!(
        git::verified(&c, &rev, &raw, &approved, name, &report)?,
        "reviewed registration or generated outputs differ"
    );
    let live_policy = Policy::parse(&serde_json::to_vec(&expected)?)?;
    audit.measure("readiness", || cluster.ready(&live_policy, reset))?;
    if args.action == Action::Restore {
        recovery.cluster_uid = uid.into();
        recovery.save(&archive, &recipient)?;
    }
    Ok(
        json!({"status":"ready","mode":c.release.as_ref().map(|r|&r.mode),"application":name,"archive":archive,"handover":c.handover}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_keys_are_separate_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        assert!(load_recovery_key(&file, None, false).is_err());
        let key = load_recovery_key(&file, None, true).unwrap();
        let pin = key.to_public().to_string();
        assert!(load_recovery_key(&file, Some(&pin), true).is_ok());
        assert!(load_recovery_key(&file, Some("wrong"), true).is_err());
        let raw = fs::read_to_string(&file).unwrap();
        assert!(recovery_identity(&raw.repeat(2), None).is_err());
        assert!(recovery_identity("AGE-SECRET-KEY-invalid", None).is_err());
        assert_eq!(
            load_recovery_key(&file, None, true)
                .unwrap()
                .to_public()
                .to_string(),
            pin
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0);
        }
    }
    #[test]
    fn archive_is_encrypted_and_target_bound() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.age");
        let key = Identity::generate();
        let mut state = Recovery::new("site".into()).unwrap();
        state.bundles.insert("demo".into(), "sealed".into());
        state.save(&file, &key.to_public().to_string()).unwrap();
        assert!(!String::from_utf8_lossy(&fs::read(&file).unwrap()).contains(&state.identity));
        assert!(Recovery::read(&file, &key, "other").is_err());
        assert!(Recovery::read(&file, &Identity::generate(), "site").is_err());
        let restored = Recovery::read(&file, &key, "site").unwrap();
        assert_eq!(restored.registration, state.registration);
        assert_eq!(restored.bundles, state.bundles);
    }
    #[test]
    fn reject_unsafe_inputs() {
        let sample = include_str!("../../../examples/bootstrap.yaml");
        let mut c: Config = serde_yaml_ng::from_str(sample).unwrap();
        c.validate().unwrap();
        assert!(serde_yaml_ng::from_str::<Config>(&format!("{sample}\nrun: shell")).is_err());
        for path in ["../policy", "/root", "-x", "a//b", "a?ref=something"] {
            assert!(!safe_path(path));
        }
        c.secrets[0].fields.push("identity".into());
        assert!(c.validate().is_err());
    }
}
