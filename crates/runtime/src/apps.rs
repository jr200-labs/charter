//! GitHub credentials cross the process boundary only in an encrypted bundle
//! or through stdin of the explicitly selected local provisioning program.
use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use charter_core::apps::{Application, Installation, slug};
use reqwest::{blocking::Client, redirect};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::Duration,
};

fn client() -> Result<Client> {
    Ok(Client::builder()
        .user_agent("charter")
        .timeout(Duration::from_secs(25))
        .redirect(redirect::Policy::none())
        .build()?)
}
pub fn nonce() -> Result<String> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("random source unavailable"))?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}
pub fn registration(a: &Application, name: &str, redirect: &str, state: &str) -> Result<Value> {
    Ok(
        json!({"action":format!("https://github.com/organizations/{}/settings/apps/new?state={state}",a.owner),"manifest":a.manifest(name,redirect)?}),
    )
}
pub fn recipient(key: &str) -> Result<age::x25519::Recipient> {
    key.trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid age recipient"))
}
pub fn convert(
    a: &Application,
    name: &str,
    code: &str,
    key: &age::x25519::Recipient,
) -> Result<Vec<u8>> {
    ensure!(valid(code) && code.len() <= 256, "invalid code");
    let v: Value = client()?
        .post(format!(
            "https://api.github.com/app-manifests/{code}/conversions"
        ))
        .send()
        .map_err(|_| anyhow::anyhow!("conversion unavailable"))?
        .error_for_status()
        .map_err(|_| anyhow::anyhow!("conversion rejected"))?
        .json()
        .map_err(|_| anyhow::anyhow!("invalid conversion response"))?;
    seal(a, name, &v, key)
}
fn seal(a: &Application, name: &str, v: &Value, key: &age::x25519::Recipient) -> Result<Vec<u8>> {
    check_identity(a, name, v)?;
    ensure!(
        v["pem"].is_string()
            && v["client_id"].is_string()
            && (a.webhook.is_none() || v["webhook_secret"].is_string()),
        "incomplete conversion"
    );
    let data = json!({"slug":name,"owner":a.owner,"id":v["id"],"client_id":v["client_id"],"client_secret":v["client_secret"],"pem":v["pem"],"webhook_secret":v["webhook_secret"],"policy":hash(a)});
    Ok(age::encrypt(key, &serde_json::to_vec(&data)?)?)
}
fn check_identity(a: &Application, name: &str, v: &Value) -> Result<()> {
    ensure!(
        v["owner"]["login"]
            .as_str()
            .is_some_and(|owner| owner.eq_ignore_ascii_case(&a.owner))
            && v["slug"] == name
            && v["id"]
                .as_u64()
                .is_some_and(|n| n > 0 && a.app_id.is_none_or(|id| id == n)),
        "GitHub App identity mismatch"
    );
    Ok(())
}
fn jwt(id: u64, pem: &str) -> Result<String> {
    let der = STANDARD
        .decode(
            pem.lines()
                .filter(|x| !x.starts_with("-----"))
                .collect::<String>(),
        )
        .map_err(|_| anyhow::anyhow!("invalid PEM"))?;
    let pair = RsaKeyPair::from_der(&der)
        .or_else(|_| RsaKeyPair::from_pkcs8(&der))
        .map_err(|_| anyhow::anyhow!("invalid GitHub signing key"))?;
    let ts = now();
    let msg = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(
            &json!({"iat":ts-60,"exp":ts+480,"iss":id})
        )?)
    );
    let mut sig = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        msg.as_bytes(),
        &mut sig,
    )
    .map_err(|_| anyhow::anyhow!("signing failed"))?;
    Ok(format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig)))
}
fn problems(a: &Application, i: &Installation, id: u64, v: &Value) -> Vec<&'static str> {
    let mut errors = vec![];
    if v["app_id"] != id
        || v["id"]
            .as_u64()
            .is_none_or(|n| n == 0 || i.installation_id.is_some_and(|x| x != n))
    {
        errors.push("identity")
    }
    if !v["suspended_at"].is_null() {
        errors.push("suspended")
    }
    if v["repository_selection"]
        != if i.repositories.is_none() {
            "all"
        } else {
            "selected"
        }
    {
        errors.push("repository access")
    }
    if !a.external {
        let mut permissions = a.permissions.clone();
        permissions
            .entry("metadata".into())
            .or_insert("read".into());
        if v["permissions"] != json!(permissions) {
            errors.push("permissions")
        }
        if v["events"].as_array().map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<BTreeSet<_>>()
        }) != Some(a.events.iter().map(String::as_str).collect())
        {
            errors.push("events")
        }
    }
    errors
}
pub fn audit(api: &dyn Api, p: &Policy, org: &str) -> Result<Vec<Value>> {
    ensure!(p.organisations.contains_key(org), "unknown organisation");
    if p.applications.is_empty() {
        return Ok(vec![]);
    }
    let installed = api.list(&format!("/orgs/{org}/installations"))?;
    let mut rows = vec![];
    for (name, a) in &p.applications {
        let Some(i) = a.installations.get(org) else {
            continue;
        };
        let found = installed.iter().find(|v| v["app_slug"] == *name);
        let errors = match (a.app_id, found) {
            (None, Some(_)) => vec!["unverified registration"],
            (None, None) => vec!["registration required"],
            (_, None) => vec!["installation missing"],
            (Some(id), Some(v)) => {
                let mut errors = problems(a, i, id, v);
                if i.repositories.is_some() {
                    errors.push("verify repository list with provisioning command");
                }
                errors
            }
        };
        rows.push(json!({"name":name,"issues":errors,"installation_id":found.map(|v|&v["id"]),"install_url":a.install_url(name),"permissions":a.permissions,"consumers":i.consumers,"owner":a.owner,"external":a.external,"app_id":a.app_id}));
    }
    for v in installed {
        if !rows.iter().any(|r| r["name"] == v["app_slug"]) {
            rows.push(json!({"name":v["app_slug"],"issues":["unmanaged installation"]}))
        }
    }
    rows.sort_by_key(|v| v["name"].as_str().unwrap_or_default().to_owned());
    Ok(rows)
}
fn github(c: &Client, path: &str, token: &str, post: bool) -> Result<Value> {
    let url = format!("https://api.github.com{path}");
    let req = if post { c.post(url) } else { c.get(url) };
    Ok(req.bearer_auth(token).send()?.error_for_status()?.json()?)
}
pub fn provision(
    a: &Application,
    name: &str,
    bundle: &[u8],
    identity: &str,
    provider: Option<&str>,
) -> Result<Value> {
    ensure!(slug(name) && !a.external, "invalid app");
    let key = identity
        .lines()
        .find(|x| x.starts_with("AGE-SECRET-KEY-"))
        .context("missing age identity")?
        .parse::<age::x25519::Identity>()
        .map_err(|_| anyhow::anyhow!("invalid age identity"))?;
    let data: Value = serde_json::from_slice(&age::decrypt(&key, bundle)?)?;
    ensure!(
        data["slug"] == name && data["owner"] == a.owner && data["policy"] == hash(a),
        "registration or policy changed"
    );
    let id = data["id"].as_u64().context("app id")?;
    let token = jwt(id, data["pem"].as_str().context("missing key")?)?;
    let c = client()?;
    let live = github(&c, "/app", &token, false)?;
    check_identity(a, name, &live)?;
    ensure!(
        live["id"] == id && live["client_id"] == data["client_id"],
        "credential mismatch"
    );
    ensure!(
        live["permissions"] == json!(a.permissions) || {
            let mut expected = a.permissions.clone();
            expected.entry("metadata".into()).or_insert("read".into());
            live["permissions"] == json!(expected)
        },
        "registered permissions differ from policy"
    );
    if let Some(expected) = &a.webhook {
        let hook = github(&c, "/app/hook/config", &token, false)?;
        ensure!(
            hook["url"] == *expected,
            "webhook destination differs from policy"
        );
    }
    let mut targets = vec![];
    for (org, i) in &a.installations {
        let v = github(&c, &format!("/orgs/{org}/installation"), &token, false)
            .with_context(|| format!("check installation in {org} via {}", a.install_url(name)))?;
        ensure!(
            v["account"]["login"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(org)),
            "wrong organisation"
        );
        let errors = problems(a, i, id, &v);
        ensure!(errors.is_empty(), "{org} installation mismatch {errors:?}");
        let install = v["id"].as_u64().unwrap();
        if let Some(expected) = &i.repositories {
            let access = github(
                &c,
                &format!("/app/installations/{install}/access_tokens"),
                &token,
                true,
            )?;
            let session = access["token"].as_str().context("missing token")?;
            let mut actual = BTreeSet::new();
            for page in 1.. {
                let list = github(
                    &c,
                    &format!("/installation/repositories?per_page=100&page={page}"),
                    session,
                    false,
                )?;
                let rows = list["repositories"]
                    .as_array()
                    .context("missing repositories")?;
                for r in rows {
                    ensure!(
                        actual.insert(r["name"].as_str().context("repository name")?.to_owned()),
                        "unstable inventory"
                    )
                }
                if rows.len() < 100 {
                    break;
                }
            }
            ensure!(expected == &actual, "repository selection mismatch");
        }
        targets.push(json!({"organisation":org,"installation_id":install,"consumers":i.consumers}));
    }
    let mut report =
        json!({"app":name,"app_id":id,"client_id":data["client_id"],"installations":targets});
    if let Some(cmd) = provider {
        ensure!(
            std::path::Path::new(cmd).is_absolute(),
            "use an absolute provider path"
        );
        let mut child = Command::new(cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input = child.stdin.take().context("provider stdin")?;
        let result=input.write_all(&serde_json::to_vec(&json!({"registration":report,"private_key":data["pem"],"webhook_secret":data["webhook_secret"]}))?);
        drop(input);
        let status = child.wait()?;
        result?;
        ensure!(status.success(), "provider failed");
        report["provisioned"] = json!(true);
    }
    Ok(report)
}
pub fn encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_are_recipient_and_owner_bound() {
        let key = age::x25519::Identity::generate();
        let a = Application {
            owner: "example".into(),
            ..Default::default()
        };
        let mut data = json!({"id":123,"slug":"worker","owner":{"login":"example"},"pem":"private-test-value","client_id":"client","client_secret":"secret"});
        let bytes = seal(&a, "worker", &data, &key.to_public()).unwrap();
        assert!(!bytes.windows(18).any(|w| w == b"private-test-value"));
        assert!(age::decrypt(&age::x25519::Identity::generate(), &bytes).is_err());
        let decoded: Value = serde_json::from_slice(&age::decrypt(&key, &bytes).unwrap()).unwrap();
        assert_eq!(decoded["pem"], data["pem"]);
        assert_eq!(decoded["client_secret"], data["client_secret"]);
        data["owner"]["login"] = json!("different");
        assert!(seal(&a, "worker", &data, &key.to_public()).is_err());
    }
    #[test]
    fn verify_installation_and_grants() {
        let i = Installation {
            installation_id: Some(42),
            ..Default::default()
        };
        let a = Application::default();
        let mut v = json!({"id":42,"app_id":1,"repository_selection":"all","permissions":{"metadata":"read"},"events":[]});
        assert!(problems(&a, &i, 1, &v).is_empty());
        v["id"] = json!(43);
        v["permissions"]["contents"] = json!("write");
        v["events"] = json!(["push"]);
        v["repository_selection"] = json!("selected");
        assert_eq!(
            problems(&a, &i, 1, &v),
            vec!["identity", "repository access", "permissions", "events"]
        );
    }
}
