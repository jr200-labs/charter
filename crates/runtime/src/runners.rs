//! Repository variables take precedence over organization variables. Manage both
//! runner keys together, even where private repositories cannot inherit them.
use super::*;
use charter_core::Runners;

pub(super) fn inspect(
    api: &dyn Api,
    base: &str,
    id: u64,
    config: &Runners,
    changes: &mut Vec<Value>,
) -> Result<Value> {
    let path = format!("{base}/actions/variables");
    // A single-variable 404 can also mean insufficient access. Only a successful
    // list establishes absence. Never copy unrelated variables into a plan.
    let rows = api.list(&path)?;
    let mut status = json!({});
    // Install the catalog before selecting a new profile.
    for (name, value) in [
        ("RUNNER_PROFILES", serde_json::to_string(&config.profiles)?),
        ("RUNNER_PROFILE", config.active.clone()),
    ] {
        let mut matches = rows.iter().filter(|v| {
            v["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        });
        let current = matches
            .next()
            .map(|v| v["value"].as_str().context("missing runner variable value"))
            .transpose()?;
        ensure!(matches.next().is_none(), "duplicate runner variable");
        let matched = if name == "RUNNER_PROFILES" {
            current
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .as_ref()
                == Some(&json!(config.profiles))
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
        changes.push(json!({
            "repo": base,
            "id": id,
            "method": if missing { "POST" } else { "PATCH" },
            "path": if missing { &path } else { &read },
            "read": read,
            "before": hash(&current),
            "payload": {"name": name, "value": value},
            "runner_variable": true,
            "special": true,
            "automatic": false,
            "changed_fields": [name]
        }));
    }
    Ok(json!({"status":status,"desired":config}))
}

pub(super) fn verify_before(api: &dyn Api, change: &Value) -> Result<()> {
    let live = api.get(
        change["read"]
            .as_str()
            .context("missing runner variable path")?,
    )?;
    let current = if live.is_null() {
        None
    } else {
        Some(
            live["value"]
                .as_str()
                .context("missing runner variable value")?,
        )
    };
    ensure!(
        hash(&current) == change["before"],
        Failure::new(
            "runner_variable_changed",
            "Runner variable changed since review"
        )
    );
    Ok(())
}
