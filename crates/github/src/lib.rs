//! A fresh credential is obtained for each scan, never stored in the plan.
use anyhow::{Context, Result, bail, ensure};
use charter_core::valid;
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{env, fs, time::Duration};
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
            let sa = fs::read_to_string(env::var("CHARTER_IDENTITY_FILE")?)?;
            let answer: Value = client
                .post(format!("{}/token/{alias}", url.trim_end_matches('/')))
                .bearer_auth(sa.trim())
                .json(&scope)
                .send()?
                .error_for_status()?
                .json()?;
            answer["token"]
                .as_str()
                .context("missing installation credential")?
                .to_owned()
        } else if let Ok(dir) = env::var("CHARTER_TOKEN_DIR") {
            fs::read_to_string(format!("{dir}/{org}"))?
        } else {
            env::var("GH_TOKEN").context("set GH_TOKEN or a credential provider")?
        };
        ensure!(!token.trim().is_empty(), "empty credential");
        Ok(Self { client, token })
    }
}
impl Api for Github {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        ensure!(
            path.starts_with('/') && !path.contains(".."),
            "invalid path"
        );
        for attempt in 0..3 {
            let mut b = self
                .client
                .request(method.parse()?, format!("https://api.github.com{path}"))
                .bearer_auth(self.token.trim())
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
