use super::*;
use std::{
    io::{BufRead, BufReader},
    process::Child,
};

pub struct Cluster<'a>(pub &'a Config);
pub struct Client {
    child: Child,
    url: String,
    token: String,
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Client {
    pub fn call(&self, name: &str, op: Value) -> Result<Value> {
        apps::registry(&self.url, &self.token, name, op)
            .context("registration service unavailable or denied the request")
    }
}
impl Cluster<'_> {
    fn kubectl(&self, args: &[&str], data: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut list = vec!["--context", &self.0.context];
        list.extend(args);
        command("kubectl", &list, data)
            .with_context(|| format!("cluster {}: {}", self.0.context, args.join(" ")))
    }
    fn flux(&self, args: &[&str]) -> Result<()> {
        let mut list = vec!["--context", &self.0.context];
        list.extend(args);
        command("flux", &list, None).context("Flux operation failed")?;
        Ok(())
    }
    pub(super) fn get(&self, ns: &str, kind: &str, name: &str) -> Result<Option<Value>> {
        let out = self.kubectl(
            &[
                "-n",
                ns,
                "get",
                kind,
                name,
                "--ignore-not-found",
                "-o",
                "json",
            ],
            None,
        )?;
        if out.is_empty() {
            Ok(None)
        } else {
            Ok(Some(serde_json::from_slice(&out)?))
        }
    }
    pub(super) fn exists(&self, ns: &str, kind: &str, name: &str) -> Result<bool> {
        Ok(!self
            .kubectl(
                &[
                    "-n",
                    ns,
                    "get",
                    kind,
                    name,
                    "--ignore-not-found",
                    "-o",
                    "name",
                ],
                None,
            )?
            .is_empty())
    }
    pub fn inspect(&self) -> Result<Value> {
        let r = &self.0.registry;
        let uid = self
            .get("default", "namespace", "kube-system")?
            .context("missing cluster UID")?["metadata"]["uid"]
            .clone();
        let mut targets = vec![];
        for t in &self.0.readiness {
            let obj = self.get(&t.namespace, "deployment", &t.deployment)?;
            targets.push(json!({"namespace":t.namespace,"deployment":t.deployment,"installed":obj.is_some(),"ready":obj.as_ref().and_then(|v|v["status"]["readyReplicas"].as_u64()).unwrap_or(0)}));
        }
        Ok(
            json!({"uid":uid,"flux":self.exists("flux-system","deployment","source-controller")?,"identity":self.exists(&r.namespace,"secret",&r.identity_secret)?,"deployments":targets}),
        )
    }
    pub fn change(&self, ns: &str, name: &str, field: &str, old: &str, new: &str) -> Result<()> {
        let mut obj = self
            .get(ns, "secret", name)?
            .context("rotation requires an existing secret")?;
        let value = &mut obj["data"][field];
        if *value == STANDARD.encode(new) {
            return Ok(());
        }
        ensure!(
            *value == STANDARD.encode(old),
            "refusing to rotate unexpected {ns}/{name}"
        );
        *value = json!(STANDARD.encode(new));
        // Replace includes resourceVersion. Neither value appears in process arguments.
        ensure!(
            obj["metadata"]["resourceVersion"].is_string(),
            "missing secret version"
        );
        self.kubectl(&["replace", "-f", "-"], Some(&serde_json::to_vec(&obj)?))?;
        ensure!(
            self.get(ns, "secret", name)?
                .context("secret disappeared")?["data"][field]
                == STANDARD.encode(new),
            "rotation readback failed"
        );
        Ok(())
    }
    fn secret(&self, ns: &str, name: &str, fields: Value) -> Result<()> {
        if let Some(obj) = self.get(ns, "secret", name)? {
            let expected = fields.as_object().context("secret fields")?;
            ensure!(
                expected.iter().all(|(k, v)| v
                    .as_str()
                    .is_some_and(|s| obj["data"][k] == STANDARD.encode(s))),
                "refusing to overwrite mismatched secret {ns}/{name}"
            );
            return Ok(());
        }
        let obj = json!({"apiVersion":"v1","kind":"Secret","metadata":{"namespace":ns,"name":name},"stringData":fields});
        self.kubectl(&["create", "-f", "-"], Some(&serde_json::to_vec(&obj)?))?;
        Ok(())
    }
    pub fn identity(&self, key: &str) -> Result<()> {
        let r = &self.0.registry;
        self.wait_for(&r.namespace, "serviceaccount", &r.account)?;
        self.secret(&r.namespace, &r.identity_secret, json!({"identity":key}))?;
        self.wait_for(&r.namespace, "service", &r.service)
    }
    fn wait_for(&self, ns: &str, kind: &str, name: &str) -> Result<()> {
        for attempt in 0..60 {
            if self.exists(ns, kind, name)? {
                return Ok(());
            }
            if attempt % 6 == 0 {
                eprintln!("Waiting for {kind} {ns}/{name}…");
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        bail!("waiting for {kind} {ns}/{name}, check reconciliation and retry")
    }
    pub fn credentials(&self, r: &Recovery, webhook: &str) -> Result<()> {
        let values = json!({"read":r.read,"approval":r.approval,"registration":r.registration,"recipient":r.key()?.to_public().to_string(),"webhook":webhook});
        for d in &self.0.secrets {
            let mut fields = json!({});
            for name in &d.fields {
                fields[name] = values[name].clone()
            }
            self.wait_for("default", "namespace", &d.namespace)?;
            self.secret(&d.namespace, &d.name, fields)?;
        }
        Ok(())
    }
    pub fn foundation(&self, revision: &str) -> Result<()> {
        let Some(f) = &self.0.flux else { return Ok(()) };
        let ns = "flux-system";
        if !self.exists(ns, "deployment", "source-controller")? {
            self.flux(&["install", "--cluster-domain", &f.domain])?;
        }
        let url = format!("ssh://git@github.com/{}", self.0.repository);
        if let Some(source) = self.get(ns, "gitrepository.source.toolkit.fluxcd.io", ns)? {
            let remote = source["spec"]["url"]
                .as_str()
                .unwrap_or("")
                .trim_end_matches(".git");
            ensure!(
                (remote == url || remote == format!("https://github.com/{}", self.0.repository))
                    && source["spec"]["ref"]["branch"] == self.0.branch,
                "existing Flux source or branch differs"
            );
        } else {
            if !self.exists(ns, "secret", "flux-git-auth")? {
                let ssh = std::env::var("FLUX_SSH_KEY_FILE")
                    .context("set FLUX_SSH_KEY_FILE to a read-only deploy key")?;
                self.flux(&[
                    "create",
                    "secret",
                    "git",
                    "flux-git-auth",
                    "--url",
                    &url,
                    "--private-key-file",
                    &ssh,
                ])?;
            }
            self.flux(&[
                "create",
                "source",
                "git",
                ns,
                "--url",
                &url,
                "--branch",
                &self.0.branch,
                "--secret-ref",
                "flux-git-auth",
            ])?;
        }
        if !self.exists(ns, "secret", "sops-age")? {
            let path = std::env::var_os("SOPS_AGE_KEY_FILE")
                .context("set SOPS_AGE_KEY_FILE to a dedicated Flux key")?;
            let file = SecretString::from(fs::read_to_string(path)?);
            let mut lines = file
                .expose_secret()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'));
            let key = lines.next().context("missing Flux key")?;
            ensure!(
                lines.next().is_none() && key.starts_with("AGE-SECRET-KEY-1"),
                "provide one dedicated Flux SOPS identity"
            );
            command("age-keygen", &["-y"], Some(key.as_bytes()))?;
            self.secret(ns, "sops-age", json!({"age.agekey":key}))?;
        }
        for path in &f.resources {
            eprintln!("Checking Flux configuration {path}…");
            let raw = git::read(&self.0.repository, path, Some(revision))?;
            let v: Value = serde_yaml_ng::from_slice(&raw)?;
            ensure!(
                v["apiVersion"] == "kustomize.toolkit.fluxcd.io/v1"
                    && v["kind"] == "Kustomization"
                    && v["metadata"]["namespace"] == ns
                    && v["spec"]["sourceRef"]["name"] == ns
                    && v["spec"]["sourceRef"]["kind"] == "GitRepository",
                "expected a Flux configuration for this source"
            );
            let name = v["metadata"]["name"]
                .as_str()
                .filter(|s| slug(s))
                .context("invalid resource name")?;
            if let Some(existing) =
                self.get(ns, "kustomization.kustomize.toolkit.fluxcd.io", name)?
            {
                for field in ["path", "sourceRef"] {
                    ensure!(
                        existing["spec"][field] == v["spec"][field],
                        "existing Flux resource {name} differs at {field}"
                    );
                }
            } else {
                self.kubectl(&["create", "-f", "-"], Some(&serde_json::to_vec(&v)?))?;
            }
        }
        Ok(())
    }
    pub fn connect(&self) -> Result<Client> {
        let r = &self.0.registry;
        let token = String::from_utf8(self.kubectl(
            &[
                "-n",
                &r.namespace,
                "create",
                "token",
                &r.account,
                "--audience",
                &r.audience,
                "--duration=20m",
            ],
            None,
        )?)?;
        let child = Command::new("kubectl")
            .args([
                "--context",
                &self.0.context,
                "-n",
                &r.namespace,
                "port-forward",
                "--address=127.0.0.1",
                &format!("service/{}", r.service),
                &format!(":{}", r.port),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut client = Client {
            child,
            url: String::new(),
            token,
        };
        let mut line = String::new();
        let mut reader = BufReader::new(client.child.stdout.take().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if reader.read_line(&mut line).is_ok() {
                let _ = tx.send(line);
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            }
        });
        let line = rx
            .recv_timeout(std::time::Duration::from_secs(65))
            .context("port forward unavailable")?;
        let port: u16 = line
            .strip_prefix("Forwarding from 127.0.0.1:")
            .and_then(|s| s.split_whitespace().next())
            .context("credential service not ready; retry when available")?
            .parse()?;

        client.url = format!("http://127.0.0.1:{port}");
        Ok(client)
    }
    pub fn stalled_on_credentials(&self) -> Result<bool> {
        let Some(r) = &self.0.release else {
            return Ok(false);
        };
        let Some(hr) = self.get(&r.namespace, "helmrelease.helm.toolkit.fluxcd.io", &r.name)?
        else {
            return Ok(false);
        };
        if !release::condition(&hr, "Stalled", Some("RetriesExceeded"))
            || self.exists(&r.namespace, "secret", &r.credentials)?
        {
            return Ok(false);
        }
        let pods: Value = serde_json::from_slice(&self.kubectl(
            &[
                "-n",
                &r.namespace,
                "get",
                "pods",
                "-l",
                &format!("app={}", r.name),
                "-o",
                "json",
            ],
            None,
        )?)?;
        for pod in pods["items"].as_array().context("missing pod list")? {
            let uid = pod["metadata"]["uid"].as_str().context("missing pod UID")?;
            let events: Value = serde_json::from_slice(&self.kubectl(
                &[
                    "-n",
                    &r.namespace,
                    "get",
                    "events",
                    "--field-selector",
                    &format!("involvedObject.uid={uid},reason=FailedMount"),
                    "-o",
                    "json",
                ],
                None,
            )?)?;
            if events["items"].as_array().is_some_and(|rows| {
                rows.iter().any(|e| {
                    e["message"].as_str().is_some_and(|s| {
                        s.contains(&format!("secret \"{}\" not found", r.credentials))
                    })
                })
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn ready(&self, policy: &Policy, reset: bool) -> Result<()> {
        if let Some(f) = &self.0.flux {
            self.flux(&["reconcile", "source", "git", "flux-system", "--timeout=3m"])?;
            let rev = git::revision(self.0)?;
            for path in &f.resources {
                let obj: Value =
                    serde_yaml_ng::from_slice(&git::read(&self.0.repository, path, Some(&rev))?)?;
                let name = obj["metadata"]["name"]
                    .as_str()
                    .filter(|s| slug(s))
                    .context("invalid resource")?;
                eprintln!("Waiting for Flux to reconcile {name}…");
                self.flux(&["reconcile", "kustomization", name, "--timeout=10m"])?;
            }
        }
        if let Some(r) = &self.0.release {
            let kind = "helmrelease.helm.toolkit.fluxcd.io";
            let hr = self
                .get(&r.namespace, kind, &r.name)?
                .context("release missing")?;
            ensure!(
                self.exists(&r.namespace, "secret", &r.credentials)?,
                "missing release credentials"
            );
            let mut args = vec![
                "reconcile",
                "helmrelease",
                &r.name,
                "-n",
                &r.namespace,
                "--timeout=5m",
            ];
            if reset && release::condition(&hr, "Stalled", Some("RetriesExceeded")) {
                eprintln!("Resetting exhausted Helm retries after restoring credentials");
                args.push("--reset");
            }
            self.flux(&args)?;
            let hr = self
                .get(&r.namespace, kind, &r.name)?
                .context("release missing")?;
            let deployment = self
                .get(&r.namespace, "deployment", &r.name)?
                .context("deployment missing")?;
            ensure!(
                release::ready(&hr, &deployment, r),
                "release generation, replicas or image differ"
            );
        }
        for t in &self.0.readiness {
            eprintln!("Waiting for deployment {}/{}…", t.namespace, t.deployment);
            self.wait_for(&t.namespace, "deployment", &t.deployment)?;
            self.kubectl(
                &[
                    "-n",
                    &t.namespace,
                    "rollout",
                    "status",
                    &format!("deployment/{}", t.deployment),
                    "--timeout=5m",
                ],
                None,
            )?;
        }
        if let Some(t) = &self.0.audit {
            let path = format!(
                "/api/v1/namespaces/{}/services/http:{}:http/proxy/metrics",
                t.namespace, t.deployment
            );
            let mut reason = "service_proxy_unavailable";
            let mut scan_status = "Metrics unavailable through the service proxy".to_owned();
            for _ in 0..60 {
                if let Ok(bytes) = self.kubectl(&["get", "--raw", &path], None) {
                    let text = String::from_utf8(bytes)?;
                    let loaded = self.0.release.as_ref().is_none_or(|r| {
                        text.lines().any(|l| {
                            l == format!(
                                r#"charter_policy_info{{revision="{}",mode="{}"}} 1"#,
                                hash(policy),
                                r.mode
                            )
                        })
                    });
                    let pending: Vec<_> = policy
                        .organisations
                        .keys()
                        .filter(|org| !healthy(&text, org, charter_runtime::now()))
                        .map(String::as_str)
                        .collect();
                    if loaded && pending.is_empty() {
                        return Ok(());
                    }
                    scan_status = if loaded {
                        reason = "scans_incomplete";
                        format!("Awaiting successful scans for {}", pending.join(", "))
                    } else {
                        reason = "policy_revision_not_loaded";
                        "Charter metrics do not show the expected policy revision and mode".into()
                    };
                }
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
            return Err(anyhow::Error::new(charter_core::diagnostics::Failure::new(
                reason, reason.replace('_', " "),
            )).context(format!(
                "Registration complete. {scan_status}. Check Charter scan history or run kubectl --context {} -n {} logs deployment/{} for the failing operation.",
                self.0.context, t.namespace, t.deployment
            )));
        }
        Ok(())
    }
}
fn healthy(text: &str, org: &str, now: u64) -> bool {
    let metric = |name: &str| {
        text.lines().find_map(|line| {
            line.strip_prefix(&format!("charter_{name}{{org={org:?}}} "))
                .and_then(|n| n.parse::<u64>().ok())
        })
    };
    let started = text.lines().find_map(|l| {
        l.strip_prefix("charter_started_seconds ")?
            .parse::<u64>()
            .ok()
    });
    metric("scan_failed") == Some(0)
        && metric("last_attempt_seconds").is_some_and(|ts| {
            started.is_some_and(|start| ts >= start) && ts > 0 && ts <= now && now - ts < 4500
        })
}
#[test]
fn scan_must_be_recent_and_successful() {
    let text = "charter_started_seconds 90\ncharter_scan_failed{org=\"demo\"} 0\ncharter_last_attempt_seconds{org=\"demo\"} 100";
    assert!(healthy(text, "demo", 120));
    assert!(!healthy(
        &text.replace("seconds 90", "seconds 101"),
        "demo",
        120
    ));
    assert!(!healthy(text, "other", 120));
    assert!(!healthy(text, "demo", 5000));
    assert!(!healthy(&text.replace("} 0", "} 1"), "demo", 120));
}
