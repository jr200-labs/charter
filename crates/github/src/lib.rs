//! A fresh credential is obtained for each scan, never stored in the plan.
use anyhow::{Context, Result, bail, ensure};
use charter_core::valid;
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{cell::OnceCell, env, fs, time::Duration};
pub trait Api {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value>;
    fn get(&self, path: &str) -> Result<Value> {
        self.request("GET", path, None)
    }
    fn list(&self, path: &str) -> Result<Vec<Value>> {
        let mut all = vec![];
        for page in 1..=10000 {
            let sep = if path.contains('?') { '&' } else { '?' };
            let v = self.get(&format!("{path}{sep}per_page=100&page={page}"))?;
            let rows = v
                .as_array()
                .or_else(|| v["repositories"].as_array())
                .or_else(|| v["installations"].as_array())
                .context("invalid list")?;
            all.extend(rows.iter().cloned());
            if rows.len() < 100 {
                return Ok(all);
            }
        }
        bail!("incomplete inventory")
    }
}
pub struct Github {
    client: Client,
    token: String,
    write: bool,
    rulesets: Option<RulesetCredential>,
}

struct RulesetCredential {
    api_path: String,
    broker_url: String,
    token: OnceCell<String>,
}

fn broker_token(client: &Client, url: &str, scope: &Value) -> Result<String> {
    let sa = fs::read_to_string(env::var("CHARTER_IDENTITY_FILE")?)?;
    let answer: Value = client
        .post(url)
        .bearer_auth(sa.trim())
        .json(scope)
        .send()?
        .error_for_status()?
        .json()?;
    Ok(answer["token"]
        .as_str()
        .context("missing installation credential")?
        .to_owned())
}

fn ruleset_read(method: &str, path: &str, base: &str) -> bool {
    method == "GET" && {
        let path = path.split('?').next().unwrap_or(path);
        path == base
            || path
                .strip_prefix(base)
                .and_then(|suffix| suffix.strip_prefix('/'))
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
    }
}
impl Github {
    pub fn connect(org: &str, policy: &charter_core::Policy, write: bool) -> Result<Self> {
        let config = policy
            .organisations
            .get(org)
            .context("unknown organisation")?;
        let mut scope = json!({});
        if let Some(app) = &policy.controller_app {
            ensure!(
                policy.applications[app].installations[org]
                    .installation_id
                    .is_some(),
                "controller installation not verified"
            );
            let mut permissions = policy.applications[app].permissions.clone();
            for (name, level) in &mut permissions {
                if !write
                    || name == "organization_administration"
                        && config.scope == charter_core::Scope::Repository
                {
                    *level = "read".into();
                }
            }
            if config.publishers.is_empty() {
                permissions.remove("variables");
            }
            scope = json!({"permissions":permissions});
        }

        ensure!(valid(org), "invalid owner");
        let client = Client::builder()
            .timeout(Duration::from_secs(25))
            .redirect(Policy::none())
            .user_agent("charter")
            .build()?;
        let mut rulesets = None;
        let token = if let Ok(url) = env::var("CHARTER_BROKER") {
            let alias = policy
                .controller_app
                .as_ref()
                .and_then(|app| {
                    policy.applications[app].installations[org]
                        .broker_alias
                        .as_ref()
                })
                .context("missing broker alias")?;
            let url = format!("{}/token/{alias}", url.trim_end_matches('/'));
            if !write
                && config.scope != charter_core::Scope::Repository
                && policy.controller_app.as_ref().is_some_and(|app| {
                    policy.applications[app]
                        .permissions
                        .get("organization_administration")
                        .is_some_and(|level| level == "write")
                })
            {
                rulesets = Some(RulesetCredential {
                    api_path: format!("/orgs/{org}/rulesets"),
                    broker_url: url.clone(),
                    token: OnceCell::new(),
                });
            }
            broker_token(&client, &url, &scope)
                .context("request scan or apply token from Keymint")?
        } else if let Ok(dir) = env::var("CHARTER_TOKEN_DIR") {
            fs::read_to_string(format!("{dir}/{org}"))?
        } else {
            env::var("GH_TOKEN").context("set GH_TOKEN or a credential provider")?
        };
        ensure!(!token.trim().is_empty(), "empty credential");
        Ok(Self {
            client,
            token,
            write,
            rulesets,
        })
    }
}
impl Api for Github {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        ensure!(
            path.starts_with('/') && !path.contains(".."),
            "invalid path"
        );
        ensure!(
            self.write || matches!(method, "GET" | "HEAD"),
            "scan client only permits read requests"
        );
        let mut token = &self.token;
        // GitHub accepts Organization Administration write for these reads.
        // The separate credential is bound to this organization's ruleset GETs.
        if let Some(scope) = &self.rulesets
            && ruleset_read(method, path, &scope.api_path)
        {
            if scope.token.get().is_none() {
                let value = broker_token(
                    &self.client,
                    &scope.broker_url,
                    &json!({"permissions":{"organization_administration":"write"}}),
                )
                .context("request token for organization rulesets")?;
                ensure!(!value.trim().is_empty(), "empty ruleset credential");
                let _ = scope.token.set(value);
            }
            token = scope
                .token
                .get()
                .context("missing organization ruleset credential")?;
        }
        for attempt in 0..3 {
            let mut b = self
                .client
                .request(method.parse()?, format!("https://api.github.com{path}"))
                .bearer_auth(token.trim())
                .header("X-GitHub-Api-Version", "2026-03-10")
                .header("Accept", "application/vnd.github+json");
            if let Some(data) = body {
                b = b.json(data);
            }
            let r = b.send()?;
            let code = r.status();
            let id = r
                .headers()
                .get("x-github-request-id")
                .and_then(|s| s.to_str().ok())
                .unwrap_or("-");
            if method != "GET" {
                eprintln!("github {method} {path} {code} request={id}");
            }
            if method == "GET"
                && code.as_u16() == 404
                && (path.ends_with("/immutable-releases") || path.contains("/actions/variables/"))
            {
                return Ok(Value::Null);
            }
            if code.is_success() {
                return if code.as_u16() == 204 {
                    Ok(Value::Null)
                } else {
                    Ok(r.json()?)
                };
            }
            if method == "GET" && attempt < 2 && (code.is_server_error() || code.as_u16() == 429) {
                let wait = r
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok()?.parse().ok())
                    .unwrap_or(1 << attempt);
                if wait <= 20 {
                    std::thread::sleep(Duration::from_secs(wait));
                    continue;
                }
            }
            bail!("GitHub {method} {path} returned {code} request={id}")
        }
        bail!("retry exhausted")
    }
}

#[test]
fn ruleset_credential_is_limited_to_org_reads() {
    let base = "/orgs/example/rulesets";
    assert!(ruleset_read("GET", "/orgs/example/rulesets?page=1", base));
    assert!(ruleset_read("GET", "/orgs/example/rulesets/123", base));
    assert!(!ruleset_read("GET", "/orgs/other/rulesets", base));
    assert!(!ruleset_read(
        "GET",
        "/orgs/example/rulesets/123/extra",
        base
    ));
    assert!(!ruleset_read("POST", base, base));
}
