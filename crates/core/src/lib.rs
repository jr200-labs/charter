//! Policy resolution has no network or storage dependencies.
pub mod apps;
pub mod diagnostics;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
/// The release version compiled into this build, including standalone binaries.
pub fn version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let manifest: Value =
            serde_json::from_str(include_str!("../../../.release-please-manifest.json"))
                .expect("valid release manifest");
        let version = manifest["."].as_str().expect("release version");
        assert!(
            version.split('.').count() == 3
                && version.split('.').all(|component| !component.is_empty()
                    && component.bytes().all(|byte| byte.is_ascii_digit())),
            "expected a numeric release version"
        );
        version.to_owned()
    });
    &VERSION
}

pub type Fields = Map<String, bool>;
pub const RELEASE_PR_COMMENTS_VARIABLE: &str = "CHARTER_RELEASE_PR_COMMENTS";
#[derive(Default, Debug, Deserialize, Serialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Layer {
    pub repositories: Fields,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_pr_comments: Option<bool>,
    pub rulesets: Vec<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub owner: String,
    pub reason: String,
    pub until: u64,
    pub repository_id: u64,
    pub settings: Layer,
}
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Organisation,
    Repository,
    #[default]
    Auto,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Runners {
    pub active: String,
    pub profiles: Map<String, Map<String, String>>,
}

impl Runners {
    fn validate(&self) -> Result<()> {
        let label = |s: &str| valid(s) && s.len() <= 100 && !s.starts_with('.');
        ensure!(
            self.profiles.contains_key(&self.active) && self.profiles.len() <= 32,
            "invalid active runner profile"
        );
        for (name, roles) in &self.profiles {
            ensure!(
                label(name)
                    && ["default", "heavy", "macos"]
                        .iter()
                        .all(|k| roles.contains_key(*k))
                    && roles.iter().all(|(k, v)| matches!(
                        k.as_str(),
                        "default" | "heavy" | "macos" | "publish"
                    ) && label(v)),
                "invalid runner profile or role"
            );
        }
        Ok(())
    }
}
#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Org {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runners: Option<Runners>,
    pub scope: Scope,
    pub settings: Layer,
    pub profiles: Map<String, String>,
    pub exclude_forks: bool,
    pub automate: bool,
    pub allowed_author_emails: Vec<String>,
    pub publishers: Map<String, Publisher>,
    pub protected: Set<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub applications: Map<String, apps::Application>,
    pub controller_app: Option<String>,
    #[serde(rename = "apiVersion")]
    pub version: String,
    pub defaults: Layer,
    pub organisations: Map<String, Org>,
    #[serde(default)]
    pub profiles: Map<String, Layer>,
    #[serde(default)]
    pub exceptions: Map<String, Exception>,
    #[serde(default)]
    pub rulesets: Map<String, Value>,
}
pub fn hash<T: Serialize>(v: &T) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(v).expect("serializable policy"),
    ))
}
pub fn valid(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
pub fn field(k: &str) -> bool {
    matches!(
        k,
        "allow_squash_merge"
            | "allow_merge_commit"
            | "allow_rebase_merge"
            | "delete_branch_on_merge"
            | "allow_update_branch"
            | "allow_auto_merge"
            | "has_wiki"
            | "has_issues"
    )
}
#[derive(Default, Serialize, Debug)]
pub struct Effective {
    pub settings: Fields,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_pr_comments: Option<bool>,
    pub sources: Map<String, String>,
    pub rules: Set<String>,
    pub exception_expired: bool,
}
impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut p: Self = serde_yaml_ng::from_slice(bytes).context("invalid policy")?;
        ensure!(
            p.version == "charter/v1" && !p.organisations.is_empty(),
            "expected charter/v1 and organisations"
        );
        p.validate_apps()?;

        for (n, o) in &mut p.organisations {
            if let Some(runners) = &o.runners {
                runners.validate()?;
                ensure!(
                    !o.publishers.values().any(|v| matches!(
                        v.variable.to_ascii_uppercase().as_str(),
                        "RUNNER_PROFILE" | "RUNNER_PROFILES"
                    )),
                    "publisher conflicts with runner variables"
                );
                if let Some(app) = &p.controller_app {
                    ensure!(
                        p.applications[app]
                            .permissions
                            .get("variables")
                            .is_some_and(|v| v == "write"),
                        "runner policy requires Variables write permission"
                    );
                }
            }
            if !o.allowed_author_emails.is_empty() {
                let key = format!("{n}-author-allowlist");
                let mut unique = Set::new();
                let mut patterns = Vec::new();
                for address in &o.allowed_author_emails {
                    ensure!(
                        address.split_once('@').is_some_and(|(a, b)| !a.is_empty()
                            && !b.is_empty()
                            && !b.contains('@'))
                            && !address.chars().any(char::is_whitespace)
                            && unique.insert(address),
                        "invalid author list"
                    );
                    let mut escaped = String::new();
                    for c in address.chars() {
                        if r"()[]{}?*+-|^$\.&~#".contains(c) {
                            escaped.push(char::from(92));
                        }
                        escaped.push(c);
                    }
                    patterns.push(escaped);
                }
                let pattern = format!(r"^({})\n?$", patterns.join("|"));
                let body = json!({"name":key,"target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["~ALL"],"exclude":[]}},"rules":[{"type":"commit_author_email_pattern","parameters":{"operator":"regex","negate":false,"pattern":pattern}}]});
                ensure!(
                    p.rulesets.insert(key.clone(), body).is_none(),
                    "duplicate author rule"
                );
                o.settings.rulesets.push(key);
            }

            for (name, v) in &o.publishers {
                ensure!(
                    valid(name)
                        && valid(&v.prefix)
                        && valid(&v.variable)
                        && !v
                            .variable
                            .eq_ignore_ascii_case(RELEASE_PR_COMMENTS_VARIABLE)
                        && v.repository_id > 0
                        && v.app_id > 0
                        && v.tag.starts_with("refs/tags/"),
                    "invalid publisher"
                );
                if let Some(promotion) = &v.promotion {
                    ensure!(
                        valid(&promotion.ruleset)
                            && promotion.ruleset.ends_with("-org-promotion")
                            && !p.rulesets.values().any(|r| r["name"] == promotion.ruleset)
                            && !promotion.refs.is_empty()
                            && promotion.refs.iter().all(|r| r
                                .strip_prefix("refs/heads/org-")
                                .is_some_and(|name| !name.is_empty()
                                    && name.bytes().all(|c| c.is_ascii_lowercase()
                                        || c.is_ascii_digit()
                                        || c == b'-'))),
                        "invalid publisher promotion rule"
                    );
                }
            }
            ensure!(
                valid(n) && n == &n.to_ascii_lowercase(),
                "invalid organisation"
            );
            ensure!(
                o.profiles
                    .iter()
                    .all(|(r, k)| valid(r) && p.profiles.contains_key(k))
                    && o.protected.iter().all(|r| valid(r)),
                "invalid profile or protected repository"
            );
        }
        let mut ids = Set::new();
        for (r, e) in &p.exceptions {
            ensure!(
                ids.insert(e.repository_id),
                "duplicate repository exception"
            );
            ensure!(
                r.split_once('/')
                    .is_some_and(|(o, n)| p.organisations.contains_key(o) && valid(n))
                    && e.repository_id > 0
                    && !e.reason.trim().is_empty()
                    && !e.owner.trim().is_empty(),
                "invalid exception"
            );
        }
        for (key, r) in &p.rulesets {
            ensure!(
                valid(key)
                    && r["name"].as_str().is_some_and(valid)
                    && matches!(r["target"].as_str(), Some("branch" | "tag"))
                    && r["enforcement"] == "active"
                    && r["rules"].as_array().is_some_and(|a| !a.is_empty())
                    && r["conditions"]["ref_name"].is_object()
                    && r["bypass_actors"].as_array().is_some_and(Vec::is_empty),
                "invalid ruleset {key}"
            );
        }
        for layer in std::iter::once(&p.defaults)
            .chain(p.profiles.values())
            .chain(p.organisations.values().map(|o| &o.settings))
            .chain(p.exceptions.values().map(|e| &e.settings))
        {
            if layer.release_pr_comments.is_some()
                && let Some(app) = &p.controller_app
            {
                ensure!(
                    p.applications[app]
                        .permissions
                        .get("variables")
                        .is_some_and(|v| v == "write"),
                    "release PR comments policy requires Variables write permission"
                );
            }
            ensure!(
                layer.repositories.keys().all(|s| field(s)),
                "unsupported setting"
            );
            ensure!(
                layer.rulesets.iter().all(|n| p.rulesets.contains_key(n)),
                "unknown ruleset"
            );
        }
        Ok(p)
    }
    pub fn resolve(&self, org: &str, repo: &str, id: u64, now: u64) -> Result<Effective> {
        let o = self
            .organisations
            .get(org)
            .context("unknown organisation")?;
        let mut layers = vec![
            ("defaults".into(), &self.defaults),
            (format!("organisations/{org}"), &o.settings),
        ];
        if let Some(k) = o.profiles.get(repo) {
            layers.push((format!("profiles/{k}"), &self.profiles[k]));
        }
        let mut out = Effective::default();
        if let Some((key, e)) = self
            .exceptions
            .iter()
            .find(|(k, e)| k.starts_with(&format!("{org}/")) && e.repository_id == id)
        {
            out.exception_expired = e.until <= now;
            if !out.exception_expired {
                layers.push((format!("exceptions/{key}"), &e.settings));
            }
        }
        let mut names = Set::new();
        for (source, l) in layers {
            for (k, v) in &l.repositories {
                out.settings.insert(k.clone(), *v);
                out.sources.insert(k.clone(), source.clone());
            }
            if let Some(enabled) = l.release_pr_comments {
                out.release_pr_comments = Some(enabled);
                out.sources.insert("release_pr_comments".into(), source);
            }
            for r in &l.rulesets {
                if out.rules.insert(r.clone()) {
                    ensure!(
                        names.insert(self.rulesets[r]["name"].as_str().unwrap()),
                        "conflicting rulesets"
                    );
                }
            }
        }
        ensure!(
            [
                "allow_squash_merge",
                "allow_merge_commit",
                "allow_rebase_merge"
            ]
            .iter()
            .any(|k| out.settings.get(*k) != Some(&false)),
            "all merge methods disabled"
        );
        Ok(out)
    }
}
pub fn patch(actual: &Value, e: &Effective) -> Result<Value> {
    let mut delta = json!({});
    for (k, v) in &e.settings {
        let x = actual[k]
            .as_bool()
            .ok_or_else(|| diagnostics::Failure::new("missing_setting", format!("missing {k}")))?;
        if x != *v {
            delta[k] = json!(v)
        }
    }
    Ok(delta)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub repository_id: u64,
    pub app_id: u64,
    pub prefix: String,
    pub tag: String,
    pub variable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion: Option<Promotion>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Promotion {
    pub ruleset: String,
    pub refs: Set<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherit() {
        let p=Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"delete_branch_on_merge":true}},"organisations":{"demo":{"profiles":{"api":"app"}}},"profiles":{"app":{"repositories":{"has_wiki":false}}},"exceptions":{"demo/api":{"repository_id":1,"until":100,"reason":"manual","owner":"team","settings":{"repositories":{"has_wiki":true}}}}}"#).unwrap();
        let e = p.resolve("demo", "api", 1, 1).unwrap();
        assert!(e.settings["has_wiki"]);
        assert!(!p.resolve("demo", "api", 2, 1).unwrap().settings["has_wiki"]);
        assert!(p.resolve("demo", "api", 1, 101).unwrap().exception_expired);
        assert_eq!(
            patch(
                &json!({"has_wiki":false,"delete_branch_on_merge":true,"private":true}),
                &e
            )
            .unwrap(),
            json!({"has_wiki":true})
        );
        assert!(patch(&json!({}), &e).is_err());
    }
    #[test]
    fn reject() {
        assert!(Policy::parse(b"apiVersion: charter/v1\norganisations: { demo: {} }\ndefaults: { repositories: { private: false } }").is_err());
        assert!(!valid("../admin"));
    }
}
