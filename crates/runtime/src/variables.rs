//! Repository Actions variables take precedence over organization variables.
use super::*;
use charter_core::{RELEASE_PR_COMMENTS_VARIABLE, Runners};

pub(super) fn inspect(
    api: &dyn Api,
    base: &str,
    id: u64,
    runners: Option<&Runners>,
    release_pr_comments: Option<bool>,
    changes: &mut Vec<Value>,
) -> Result<Value> {
    let mut desired = Vec::new();
    if let Some(config) = runners {
        // Install the catalog before selecting a new profile.
        desired.push(("RUNNER_PROFILES", serde_json::to_string(&config.profiles)?));
        desired.push(("RUNNER_PROFILE", config.active.clone()));
    }
    if let Some(enabled) = release_pr_comments {
        desired.push((RELEASE_PR_COMMENTS_VARIABLE, enabled.to_string()));
    }
    let mut status = json!({});
    if desired.is_empty() {
        return Ok(status);
    }

    let path = format!("{base}/actions/variables");
    // A single-variable 404 can also mean insufficient access. Only a successful
    // list establishes absence. Never copy unrelated variables into a plan.
    let rows = api.list(&path)?;
    for (name, value) in desired {
        let mut matches = rows.iter().filter(|v| {
            v["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        });
        let current = matches
            .next()
            .map(|v| {
                v["value"]
                    .as_str()
                    .context("missing Actions variable value")
            })
            .transpose()?;
        ensure!(matches.next().is_none(), "duplicate Actions variable");
        let matched = if name == "RUNNER_PROFILES" {
            current
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .as_ref()
                == Some(&serde_json::from_str(&value)?)
        } else {
            current == Some(value.as_str())
        };
        if matched {
            status[name] = json!("matched");
            continue;
        }
        let read = format!("{path}/{name}");
        let missing = current.is_none();
        status[name] = json!(if missing { "missing" } else { "different" });
        let kind = if name == RELEASE_PR_COMMENTS_VARIABLE {
            "release_pr_comments_variable"
        } else {
            "runner_variable"
        };
        changes.push(json!({
            "repo": base,
            "id": id,
            "method": if missing { "POST" } else { "PATCH" },
            "path": if missing { &path } else { &read },
            "read": read,
            "before": hash(&current),
            "payload": {"name": name, "value": value},
            (kind): true,
            "special": true,
            "automatic": false,
            "changed_fields": [name]
        }));
    }
    Ok(status)
}

pub(super) fn verify_before(api: &dyn Api, change: &Value) -> Result<()> {
    let live = api.get(
        change["read"]
            .as_str()
            .context("missing Actions variable path")?,
    )?;
    let current = if live.is_null() {
        None
    } else {
        Some(
            live["value"]
                .as_str()
                .context("missing Actions variable value")?,
        )
    };
    ensure!(
        hash(&current) == change["before"],
        Failure::new(
            if change["release_pr_comments_variable"] == true {
                "release_pr_comments_variable_changed"
            } else {
                "runner_variable_changed"
            },
            "Actions variable changed since review"
        )
    );
    Ok(())
}
