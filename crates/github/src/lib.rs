//! A fresh credential is obtained for each scan, never stored in the plan.
use anyhow::{Context, Result, bail, ensure};
use charter_core::{
    diagnostics::{self, Failure},
    valid,
};
use reqwest::{blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::{cell::OnceCell, env, fs, time::Duration};
pub trait Api {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value>;
    fn merge_settings(&self, _node_id: &str, _repository: &str) -> Result<Value> {
        Err(Failure::new(
            "settings_read_unavailable",
            "Merge settings query unavailable",
        )
        .into())
    }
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
                .or_else(|| v["variables"].as_array())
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
    repository_rulesets: Option<(String, String)>,
}

struct RulesetCredential {
    api_path: String,
    broker_url: String,
    token: OnceCell<String>,
}

/// Strip URLs and response bodies from transport failures before diagnostics.
pub fn transport(error: reqwest::Error) -> Failure {
    if let Some(status) = error.status() {
        return Failure::new("http_status", format!("HTTP {}", status.as_u16()));
    }
    if error.is_timeout() {
        Failure::new("timeout", "upstream request timed out")
    } else if error.is_decode() {
        Failure::new("invalid_response", "invalid upstream response")
    } else if error.is_connect() {
        Failure::new("connection", "upstream connection failed")
    } else {
        Failure::new("transport", "upstream request failed")
    }
}

fn broker_token(client: &Client, url: &str, scope: &Value) -> Result<String> {
    diagnostics::observe("keymint_token", None, || {
        let sa = fs::read_to_string(env::var("CHARTER_IDENTITY_FILE")?)?;
        // New pods may start before networking is ready. Only retry when
        // no connection was established, never on timeout or denial.
        let mut retries = [1, 2].into_iter();
        let response = loop {
            let mut request = client.post(url).bearer_auth(sa.trim()).json(scope);
            if let Some(trace) = diagnostics::traceparent() {
                request = request.header("traceparent", trace);
            }
            match request.send() {
                Err(e)
                    if e.is_connect()
                        && !e.is_timeout()
                        && let Some(delay) = retries.next() =>
                {
                    diagnostics::observe("keymint_connect_retry", None, || {
                        Err::<(), _>(transport(e).into())
                    })
                    .ok();
                    std::thread::sleep(Duration::from_secs(delay));
                }
                result => break result.map_err(transport)?,
            }
        };
        if response.status().as_u16() == 422 {
            // Only the fixed protocol code is diagnostic. The body is never recorded.
            let body =
                serde_json::from_reader::<_, Value>(std::io::Read::take(response, 8192)).ok();
            let denied = body.is_some_and(|v| v["code"] == "github_permissions_not_granted");
            return Err(if denied {
                Failure::new(
                    "github_permissions_not_granted",
                    "Keymint HTTP 422: GitHub rejected the requested installation permissions",
                )
            } else {
                Failure::new("http_status", "Keymint HTTP 422")
            }
            .into());
        }
        let answer: Value = response
            .error_for_status()
            .and_then(|r| r.json())
            .map_err(transport)?;
        Ok(answer["token"]
            .as_str()
            .ok_or_else(|| {
                Failure::new(
                    "missing_credential",
                    "Keymint response omitted the installation token",
                )
            })?
            .to_owned())
    })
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
fn repository_ruleset_scope(org: &str, method: &str, path: &str) -> Option<Value> {
    if method != "GET" {
        return None;
    }
    let [owner, repo, "rulesets", id] =
        &path.strip_prefix("/repos/")?.split('/').collect::<Vec<_>>()[..]
    else {
        return None;
    };
    if *owner != org || !valid(repo) || id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(json!({"repositories":[repo],"permissions":{"administration":"write"}}))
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
            if config.publishers.is_empty() && config.runners.is_none() {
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
        let mut repository_rulesets = None;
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
                && policy.controller_app.as_ref().is_some_and(|app| {
                    policy.applications[app]
                        .permissions
                        .get("administration")
                        .is_some_and(|level| level == "write")
                })
            {
                repository_rulesets = Some((org.to_owned(), url.clone()));
            }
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
            repository_rulesets,
        })
    }
}
impl Api for Github {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        ensure!(
            self.write || matches!(method, "GET" | "HEAD"),
            "scan client only permits read requests"
        );
        diagnostics::observe(
            if method == "GET" {
                "github_read"
            } else {
                "github_write"
            },
            Some(path.split('?').next().unwrap_or(path)),
            || {
                let live = self.exchange(method, path, body, None)?;
                if live.get("bypass_actors").is_none()
                    && let Some((org, url)) = &self.repository_rulesets
                    && let Some(scope) = repository_ruleset_scope(org, method, path)
                {
                    return diagnostics::observe(
                        "github_repository_ruleset_read",
                        Some(path),
                        || {
                            let token = broker_token(&self.client, url, &scope).context(
                                "request repository-scoped token for ruleset bypass verification",
                            )?;
                            ensure!(!token.trim().is_empty(), "empty ruleset credential");
                            self.exchange(method, path, None, Some(&token))
                        },
                    );
                }
                Ok(live)
            },
        )
    }

    fn merge_settings(&self, node_id: &str, repository: &str) -> Result<Value> {
        diagnostics::observe("github_merge_settings_query", Some(repository), || {
            // This fixed query uses the scan token and has no mutation path.
            let query = json!({
                "query": "query($id: ID!) { node(id: $id) { ... on Repository { nameWithOwner autoMergeAllowed mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed allowUpdateBranch deleteBranchOnMerge } } }",
                "variables": {"id": node_id},
            });
            let reply = self.exchange("POST", "/graphql", Some(&query), None)?;
            github_merge_settings(&reply, repository)
        })
    }
}

fn github_merge_settings(reply: &Value, repository: &str) -> Result<Value> {
    ensure!(
        reply["errors"].is_null(),
        Failure::new(
            "github_graphql_error",
            "GitHub reported errors reading merge settings"
        )
    );
    let node = &reply["data"]["node"];
    ensure!(
        node["nameWithOwner"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(repository)),
        Failure::new(
            "repository_changed",
            "Merge settings response did not match the repository"
        )
    );
    Ok([
        ("allow_auto_merge", "autoMergeAllowed"),
        ("allow_merge_commit", "mergeCommitAllowed"),
        ("allow_rebase_merge", "rebaseMergeAllowed"),
        ("allow_squash_merge", "squashMergeAllowed"),
        ("allow_update_branch", "allowUpdateBranch"),
        ("delete_branch_on_merge", "deleteBranchOnMerge"),
    ]
    .into_iter()
    .filter_map(|(setting, field)| node[field].as_bool().map(|value| (setting, json!(value))))
    .collect())
}

impl Github {
    fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        credential: Option<&str>,
    ) -> Result<Value> {
        ensure!(
            path.starts_with('/') && !path.contains(".."),
            "invalid path"
        );
        let mut token = credential.unwrap_or(&self.token);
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
                .context("missing organization ruleset credential")?
                .as_str();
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
            let r = b.send().map_err(transport)?;
            let code = r.status();
            let id = r
                .headers()
                .get("x-github-request-id")
                .and_then(|s| s.to_str().ok())
                .filter(|s| s.len() <= 80 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'))
                .unwrap_or("-");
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
                    Ok(r.json().map_err(transport)?)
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
            return Err(Failure::new(
                "github_http_status",
                format!(
                    "GitHub {method} {} returned {code} request={id}",
                    path.split('?').next().unwrap_or("")
                ),
            )
            .into());
        }
        bail!("retry exhausted")
    }
}

#[test]
fn merge_settings_query_validates_identity_and_preserves_unknown_values() {
    let reply = json!({"data":{"node":{
        "nameWithOwner":"Example/demo","autoMergeAllowed":false,"mergeCommitAllowed":false,
        "rebaseMergeAllowed":true,"squashMergeAllowed":true,"allowUpdateBranch":true,
        "deleteBranchOnMerge":null
    }}});
    let settings = github_merge_settings(&reply, "example/demo").unwrap();
    assert_eq!(
        settings,
        json!({
            "allow_auto_merge":false,"allow_merge_commit":false,"allow_rebase_merge":true,
            "allow_squash_merge":true,"allow_update_branch":true
        })
    );
    assert!(github_merge_settings(&reply, "example/other").is_err());
    let mut partial = reply;
    partial["errors"] = json!([{"message":"private response detail"}]);
    let error = github_merge_settings(&partial, "example/demo").unwrap_err();
    assert!(!error.to_string().contains("private response detail"));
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

#[test]
fn repository_ruleset_fallback_is_scoped_to_one_repository_and_read() {
    let path = "/repos/example/demo/rulesets/123";
    assert_eq!(
        repository_ruleset_scope("example", "GET", path),
        Some(json!({"repositories":["demo"],"permissions":{"administration":"write"}}))
    );
    for (org, method, path) in [
        ("other", "GET", path),
        ("example", "PUT", path),
        ("example", "GET", "/repos/example/demo/rulesets"),
        (
            "example",
            "GET",
            "/repos/example/demo/rulesets/123?includes_parents=true",
        ),
        ("example", "GET", "/repos/example/../rulesets/123"),
    ] {
        assert!(repository_ruleset_scope(org, method, path).is_none());
    }
}
