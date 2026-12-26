pub mod apps;
use anyhow::{Context, Result, ensure};
use charter_core::{
    Policy, Scope,
    diagnostics::{self, Failure},
    hash, patch, valid,
};
use charter_github::Api;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};
mod release;
pub mod store;
mod variables;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn canonical(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for x in m.values_mut() {
                canonical(x)
            }
        }
        Value::Array(a) => {
            for x in a.iter_mut() {
                canonical(x)
            }
            a.sort_by_cached_key(Value::to_string)
        }
        _ => (),
    }
}
// GitHub omits some default parameters and supplies others in its read response.
fn canonical_ruleset(v: &mut Value) {
    for rule in v["rules"].as_array_mut().into_iter().flatten() {
        let (key, default) = match rule["type"].as_str() {
            Some("commit_author_email_pattern") => ("name", json!("")),
            Some("pull_request") => {
                if let Some(params) = rule["parameters"].as_object_mut() {
                    // GitHub returns this flag even when it cannot require an
                    // additional approval. Keep explicit false and nonzero counts distinct.
                    if params.get("required_approving_review_count") == Some(&json!(0))
                        && params.get("require_extra_approval_for_unattributed_changes")
                            == Some(&Value::Bool(true))
                    {
                        params.remove("require_extra_approval_for_unattributed_changes");
                    }
                    if params.get("dismissal_restriction")
                        == Some(&json!({"enabled":false,"allowed_actors":[]}))
                    {
                        params.remove("dismissal_restriction");
                    }
                }
                ("required_reviewers", json!([]))
            }
            Some("update") => {
                if rule.get("parameters").is_none() {
                    rule["parameters"] = json!({});
                }
                ("update_allows_fetch_and_merge", json!(false))
            }
            _ => continue,
        };
        if let Some(parameters) = rule["parameters"].as_object_mut() {
            parameters.entry(key).or_insert(default);
        }
    }
    canonical(v);
}

// Return field names for review. Ruleset bodies can contain private identities
// and policy patterns, so keep the values out of history and diagnostics.
fn changed_fields(before: &Value, after: &Value) -> Vec<String> {
    fn compare(before: &Value, after: &Value, prefix: &str, fields: &mut Vec<String>) {
        let (Some(left), Some(right)) = (before.as_object(), after.as_object()) else {
            if before != after {
                fields.push(prefix.trim_end_matches('.').into());
            }
            return;
        };
        for key in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
            if key == "rules" && prefix.is_empty() {
                let start = fields.len();
                let types: BTreeSet<_> = [&before[key], &after[key]]
                    .into_iter()
                    .flat_map(|rules| rules.as_array().into_iter().flatten())
                    .filter_map(|rule| rule["type"].as_str())
                    .collect();
                for kind in types {
                    let matching = |rules: &Value| {
                        rules
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|rule| rule["type"] == kind)
                            .cloned()
                            .collect::<Vec<_>>()
                    };
                    let left = matching(&before[key]);
                    let right = matching(&after[key]);
                    if let ([old], [new]) = (left.as_slice(), right.as_slice()) {
                        compare(old, new, &format!("rules.{kind}."), fields);
                    } else if left != right {
                        fields.push(format!("rules.{kind}"));
                    }
                }
                if fields.len() == start && before[key] != after[key] {
                    fields.push("rules".into());
                }
            } else {
                compare(
                    &before[key],
                    &after[key],
                    &format!("{prefix}{key}."),
                    fields,
                );
            }
        }
    }
    let mut fields = Vec::new();
    let empty = Value::Object(Default::default());
    compare(
        if before.is_null() { &empty } else { before },
        after,
        "",
        &mut fields,
    );
    fields
}

fn rule(api: &dyn Api, base: &str, desired: &Value, changes: &mut Vec<Value>) -> Result<()> {
    let list = api.list(&format!("{base}?includes_parents=false"))?;
    let mut items = list.iter().filter(|x| x["name"] == desired["name"]);
    let first = items.next();
    ensure!(
        items.next().is_none(),
        Failure::new(
            "duplicate_ruleset",
            "More than one ruleset has the required name"
        )
    );
    let mut target = desired.clone();
    canonical_ruleset(&mut target);
    let mut before = Value::Null;
    let mut path = base.to_owned();
    if let Some(row) = first {
        path = format!(
            "{base}/{}",
            row["id"].as_u64().context("missing ruleset id")?
        );
        let mut live = api.get(&path)?;
        if !live["bypass_actors"].is_array()
            || live["target"] != target["target"]
            || live["name"] != target["name"]
        {
            return Err(Failure::new(
                "ruleset_unverified",
                format!("cannot verify ruleset identity or bypass actors at {path}"),
            )
            .into());
        }
        live.as_object_mut()
            .unwrap()
            .retain(|k, _| target.get(k).is_some());
        canonical_ruleset(&mut live);
        if live == target {
            return Ok(());
        }
        before = live;
    }
    changes.push(json!({"path":path,"method":if first.is_some(){"PUT"}else{"POST"},"before":hash(&before),"after":hash(&target),"rule":desired["name"],"automatic":false,"payload":desired,"changed_fields":changed_fields(&before,&target)}));
    Ok(())
}

fn fill_merge_settings<'a>(
    api: &dyn Api,
    path: &str,
    live: &mut Value,
    keys: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let missing: Vec<_> = keys.filter(|key| !live[*key].is_boolean()).collect();
    if missing.is_empty() {
        return Ok(());
    }
    diagnostics::observe("repository_merge_settings", Some(path), || {
        let node_id = live["node_id"].as_str().ok_or_else(|| {
            Failure::new("settings_read_unavailable", "Repository node ID is missing")
        })?;
        let settings = api.merge_settings(node_id, path.trim_start_matches("/repos/"))?;
        for key in &missing {
            if let Some(value) = settings[*key].as_bool() {
                live[*key] = json!(value);
            }
        }
        let unread: Vec<_> = missing
            .into_iter()
            .filter(|key| !live[*key].is_boolean())
            .collect();
        ensure!(
            unread.is_empty(),
            Failure::new(
                "settings_unverified",
                format!("Missing merge settings: {}", unread.join(", "))
            )
        );
        Ok(())
    })
}
pub fn scan(api: &dyn Api, p: &Policy, org: &str, filter: Option<&str>) -> Result<Value> {
    diagnostics::observe(
        "scan_repositories",
        p.organisations.contains_key(org).then_some(org),
        || scan_repositories(api, p, org, filter),
    )
}

// Attribute shared rules to inventory rows without changing the organisation plan.
fn targets_repository(change: &Value, name: &str) -> bool {
    let selector = &change["payload"]["conditions"]["repository_name"];
    let matches = |list: &Value| {
        list.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|pattern| {
                pattern == "~ALL"
                    || glob::Pattern::new(pattern).is_ok_and(|pattern| {
                        pattern.matches_with(
                            name,
                            glob::MatchOptions {
                                case_sensitive: false,
                                ..glob::MatchOptions::new()
                            },
                        )
                    })
            })
    };
    matches(&selector["include"]) && !matches(&selector["exclude"])
}

fn scan_repositories(api: &dyn Api, p: &Policy, org: &str, filter: Option<&str>) -> Result<Value> {
    let o = p.organisations.get(org).context(Failure::new(
        "unknown_organisation",
        "Organisation is outside the loaded policy",
    ))?;
    let info = api.get(&format!("/orgs/{org}"))?;
    let paid = match o.scope {
        Scope::Organisation => true,
        Scope::Repository => false,
        Scope::Auto => match info["plan"]["name"].as_str() {
            Some("free") => false,
            Some("team" | "business" | "enterprise") => true,
            _ => anyhow::bail!(Failure::new(
                "unknown_github_plan",
                "GitHub plan is unavailable; configure the ruleset scope explicitly"
            )),
        },
    };
    ensure!(
        info["id"].as_u64().is_some(),
        Failure::new(
            "organisation_unverified",
            "GitHub omitted the organisation ID"
        )
    );
    let mut changes = vec![];
    let mut inventory = vec![];
    let global: BTreeSet<_> = p
        .defaults
        .rulesets
        .iter()
        .chain(&o.settings.rulesets)
        .collect();
    if paid && filter.is_none() {
        for key in &global {
            let mut desired = p.rulesets[*key].clone();
            if desired["conditions"]["repository_name"].is_null() {
                desired["conditions"]["repository_name"] = json!({"include":["~ALL"],"exclude":[]});
            }
            rule(
                api,
                &format!("/orgs/{org}/rulesets"),
                &desired,
                &mut changes,
            )?;
        }
    }
    let shared_changes = changes.len();
    let mut repos = api.list(&format!("/orgs/{org}/repos?type=all&sort=full_name"))?;
    if p.controller_app.as_ref().is_some_and(|app| {
        p.applications[app].installations[org]
            .installation_id
            .is_some()
    }) {
        let installed = api.list("/installation/repositories")?;
        let expected: BTreeSet<_> = repos.iter().map(|r| r["id"].as_u64()).collect();
        let seen: BTreeSet<_> = installed.iter().map(|r| r["id"].as_u64()).collect();
        ensure!(
            expected == seen && !seen.contains(&None),
            Failure::new(
                "installation_coverage_mismatch",
                "Controller installation repositories differ from the organisation inventory"
            )
        );
    }
    repos.sort_by_key(|r| r["id"].as_u64());
    let mut ids = BTreeSet::new();
    for repo in repos {
        let name = repo["name"].as_str().context("missing name")?;
        ensure!(
            valid(name)
                && repo["owner"]["login"]
                    .as_str()
                    .is_some_and(|x| x.eq_ignore_ascii_case(org)),
            Failure::new(
                "repository_scope_mismatch",
                "GitHub returned a repository outside the requested organisation"
            )
        );
        if filter.is_some_and(|f| f != name) {
            continue;
        }
        let id = repo["id"].as_u64().context("missing id")?;
        ensure!(
            ids.insert(id),
            Failure::new(
                "inventory_unstable",
                "GitHub returned a duplicate repository ID"
            )
        );
        if repo["archived"] == true || o.exclude_forks && repo["fork"] == true {
            inventory.push(json!({"id":id,"name":name,"state":"excluded"}));
            continue;
        }
        let base = format!("/repos/{org}/{name}");
        let mut live = api.get(&base)?;
        ensure!(
            live["id"] == id && live["archived"] == false,
            Failure::new(
                "repository_changed",
                "Repository changed while the inventory was being read"
            )
        );
        let effective = p.resolve(org, name, id, now())?;
        let unavailable_auto_merge = info["plan"]["name"] == "free"
            && live["private"] == true
            && live.get("allow_auto_merge").is_none()
            && effective.settings.contains_key("allow_auto_merge");
        let settings_read = fill_merge_settings(
            api,
            &base,
            &mut live,
            effective
                .settings
                .keys()
                .map(String::as_str)
                .filter(|key| !(unavailable_auto_merge && *key == "allow_auto_merge")),
        );
        let unverified_settings: Vec<_> = effective
            .settings
            .keys()
            .filter(|key| {
                !live[*key].is_boolean()
                    && !(unavailable_auto_merge && key.as_str() == "allow_auto_merge")
            })
            .collect();
        // Keep the requested settings in the plan. Only settings with an observed
        // value can be compared or appear in a patch.
        let observed = charter_core::Effective {
            settings: effective
                .settings
                .iter()
                .filter(|(key, _)| live[*key].is_boolean())
                .map(|(key, value)| (key.clone(), *value))
                .collect(),
            ..Default::default()
        };
        let start = changes.len();
        let variable_status = variables::inspect(
            api,
            &base,
            id,
            o.runners.as_ref(),
            effective.release_pr_comments,
            &mut changes,
        )?;
        if let Some(publisher) = o.publishers.get(name) {
            release::inspect(api, &base, id, publisher, &mut changes)?;
        }
        let delta = patch(&live, &observed).map_err(|error| {
            Failure::new(
                "repository_settings",
                format!("check repository settings for {org}/{name}: {error}"),
            )
        })?;
        let protected = o.protected.contains(name)
            || o.publishers.contains_key(name)
            || effective.exception_expired
            || !unverified_settings.is_empty();
        let current: Value = observed
            .settings
            .keys()
            .map(|k| (k.clone(), live[k].clone()))
            .collect();
        if delta != json!({}) {
            let safe = delta
                .as_object()
                .unwrap()
                .iter()
                .all(|(k, v)| match k.as_str() {
                    "delete_branch_on_merge" | "allow_squash_merge" | "allow_update_branch" => {
                        v == true
                    }
                    "allow_merge_commit" | "allow_rebase_merge" => v == false,
                    _ => false,
                });
            changes.push(json!({"method":"PATCH","path":base,"id":id,"before":current,"payload":delta,"automatic":safe&&!protected&&o.automate}));
        }
        let unsupported = !paid && live["private"] == true && !effective.rules.is_empty();
        let mut pending = vec![];
        for key in &effective.rules {
            if unsupported || paid && global.contains(key) {
                continue;
            }
            let mut desired = p.rulesets[key].clone();
            ensure!(
                desired["conditions"]["repository_name"].is_null()
                    || desired["conditions"]["repository_name"]
                        == json!({"include":["~ALL"],"exclude":[]}),
                Failure::new(
                    "restricted_ruleset",
                    "A restricted organisation rule cannot be expanded to repository rules"
                )
            );
            desired["conditions"]
                .as_object_mut()
                .unwrap()
                .remove("repository_name");
            let count = changes.len();
            rule(api, &format!("{base}/rulesets"), &desired, &mut changes)?;
            if changes.len() > count {
                let change = changes.last_mut().unwrap();
                change["id"] = json!(id);
                let mut baseline = desired.clone();
                baseline["rules"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|r| r["type"] != "required_status_checks");
                let mut comparable = baseline.clone();
                canonical_ruleset(&mut comparable);
                let creation = change["method"] == "POST";
                let activation = change["before"] == hash(&comparable);
                if creation || activation {
                    let pending_start = pending.len();
                    let checks: Vec<_> = desired["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|r| r["type"] == "required_status_checks")
                        .collect();
                    if !checks.is_empty() {
                        let branch = live["default_branch"]
                            .as_str()
                            .context("missing default branch")?;
                        let runs = if live["size"] == 0 || !valid(branch) {
                            json!({})
                        } else {
                            api.get(&format!("{base}/commits/{branch}/check-runs?per_page=100"))?
                        };
                        for c in checks {
                            for check in c["parameters"]["required_status_checks"]
                                .as_array()
                                .context("invalid required checks")?
                            {
                                if !runs["check_runs"].as_array().is_some_and(|rs| {
                                    rs.iter().any(|r| {
                                        r["name"] == check["context"]
                                            && (check["integration_id"].is_null()
                                                || r["app"]["id"] == check["integration_id"])
                                    })
                                }) {
                                    pending.push(check["context"].clone());
                                }
                            }
                        }
                        if pending.len() != pending_start {
                            if !creation || baseline["rules"].as_array().unwrap().is_empty() {
                                changes.pop();
                                continue;
                            }
                            change["payload"] = baseline;
                            change["after"] = json!(hash(&comparable));
                            change["changed_fields"] =
                                json!(changed_fields(&Value::Null, &change["payload"]));
                        }
                    }
                    change["automatic"] = json!(o.automate && !protected);
                }
            }
        }
        let state = if !unverified_settings.is_empty() {
            "unverified"
        } else if unsupported || unavailable_auto_merge {
            "unsupported"
        } else if effective.exception_expired {
            "expired"
        } else if !pending.is_empty() {
            "pending"
        } else if changes.len() > start
            || changes[..shared_changes]
                .iter()
                .any(|change| targets_repository(change, name))
        {
            "drift"
        } else {
            "compliant"
        };
        let mut item = json!({"id":id,"name":name,"current":current,"effective":effective,"state":state,"pending":pending,"unsupported_settings":if unavailable_auto_merge {vec!["allow_auto_merge"]} else {vec![]}});
        if !unverified_settings.is_empty() {
            item["unverified_settings"] = json!(unverified_settings);
            if let Err(error) = settings_read {
                item["settings_read_failure"] = diagnostics::failure(&error);
            }
        }
        if let Some(config) = &o.runners {
            item["runners"] = json!({"status": {
                "RUNNER_PROFILES": variable_status["RUNNER_PROFILES"],
                "RUNNER_PROFILE": variable_status["RUNNER_PROFILE"]
            }, "desired": config});
        }
        if effective.release_pr_comments.is_some() {
            item["release_pr_comments_status"] =
                variable_status[charter_core::RELEASE_PR_COMMENTS_VARIABLE].clone();
        }
        inventory.push(item);
    }
    if filter.is_none() {
        for (name, publisher) in &o.publishers {
            ensure!(
                inventory.iter().any(|r| r["name"] == *name
                    && r["id"] == publisher.repository_id
                    && r["state"] != "excluded"),
                Failure::new(
                    "publisher_repository_missing",
                    "The declared publisher repository ID is absent from the inventory"
                )
            );
        }
    }
    ensure!(
        !inventory.is_empty(),
        Failure::new(
            "empty_inventory",
            "GitHub returned no eligible repositories"
        )
    );
    let applications = apps::audit(api, p, org)?;
    let mut plan = json!({"applications":applications,"org":org,"org_id":info["id"],"scope":filter,"policy":hash(p),"inventory":inventory,"changes":changes});
    plan["id"] = json!(hash(&plan));
    Ok(plan)
}
pub fn public(plan: &Value) -> Value {
    let mut v = plan.clone();
    for c in v["changes"].as_array_mut().into_iter().flatten() {
        if c.get("rule").is_some() {
            c.as_object_mut().unwrap().remove("payload");
        }
    }
    v
}
/// The plan and its revalidation must use the same GitHub permission view.
/// The writer can see additional settings, but only executes reviewed changes.
#[derive(Clone, Copy)]
pub struct ApplyClients<'a> {
    pub audit: &'a dyn Api,
    pub writer: &'a dyn Api,
}

pub fn apply(
    clients: ApplyClients<'_>,
    p: &Policy,
    org: &str,
    filter: Option<&str>,
    id: &str,
    automatic: bool,
) -> Result<Value> {
    apply_until(clients, p, org, filter, id, automatic, u64::MAX)
}
pub fn apply_until(
    clients: ApplyClients<'_>,
    p: &Policy,
    org: &str,
    filter: Option<&str>,
    id: &str,
    automatic: bool,
    until: u64,
) -> Result<Value> {
    let plan = diagnostics::observe("apply_preflight", Some(org), || {
        let plan = scan(clients.audit, p, org, filter)?;
        ensure!(
            plan["id"] == id,
            Failure::new(
                "stale_plan",
                format!(
                    "Live preflight produced plan {}; refresh and review before applying",
                    plan["id"]
                ),
            )
        );
        if let Some(name) = &p.controller_app {
            ensure!(
                plan["applications"].as_array().is_some_and(|rows| rows
                    .iter()
                    .any(|r| r["name"] == *name && r["issues"] == json!([]))),
                Failure::new(
                    "controller_drift",
                    "Controller installation did not pass the preflight audit"
                )
            );
        }
        ensure!(
            now() < until,
            Failure::new(
                "approval_expired",
                "Approval expired before the first write"
            )
        );
        Ok(plan)
    })?;
    for c in plan["changes"].as_array().unwrap() {
        if automatic && c["automatic"] != true {
            continue;
        }
        let path = c["path"].as_str().unwrap();
        diagnostics::observe("apply_change", Some(path), || {
            apply_change(clients.writer, c, path, until)
        })?;
    }
    diagnostics::observe("apply_verify", Some(org), || {
        let after = scan(clients.audit, p, org, filter)?;
        if !automatic {
            for change in plan["changes"].as_array().unwrap().iter().filter(|c| {
                c["runner_variable"] == true || c["release_pr_comments_variable"] == true
            }) {
                let name = change["payload"]["name"]
                    .as_str()
                    .context("missing variable name")?;
                ensure!(
                    after["inventory"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|repo| repo["id"] == change["id"]
                            && if change["release_pr_comments_variable"] == true {
                                repo["release_pr_comments_status"] == "matched"
                            } else {
                                repo["runners"]["status"][name] == "matched"
                            }),
                    Failure::new(
                        if change["release_pr_comments_variable"] == true {
                            "release_pr_comments_verification_failed"
                        } else {
                            "runner_verification_failed"
                        },
                        format!("Could not verify {name} for {}", change["repo"])
                    )
                );
            }
        }
        for change in plan["changes"].as_array().unwrap().iter().filter(|c| {
            c["method"] == "PATCH" && c["special"] != true && (!automatic || c["automatic"] == true)
        }) {
            let current = after["inventory"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["id"] == change["id"])
                .map(|item| &item["current"]);
            ensure!(
                change["payload"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(
                        |(key, value)| current.and_then(|settings| settings.get(key))
                            == Some(value)
                    ),
                Failure::new(
                    "settings_verification_failed",
                    format!(
                        "Could not verify reviewed settings for {}",
                        change["path"].as_str().unwrap_or_default()
                    )
                )
            );
        }
        ensure!(
            !after["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| !automatic || c["automatic"] == true),
            Failure::new(
                "verification_failed",
                "Changes remain after apply; review the refreshed plan"
            )
        );
        Ok(after)
    })
}

fn apply_change(api: &dyn Api, c: &Value, path: &str, until: u64) -> Result<()> {
    let check_expiry = || -> Result<()> {
        ensure!(
            now() < until,
            Failure::new("approval_expired", "Approval expired before this write")
        );
        Ok(())
    };
    check_expiry()?;
    if let Some(repo_id) = c["id"].as_u64() {
        let mut live = api.get(
            c["repo"]
                .as_str()
                .unwrap_or_else(|| path.split("/rulesets").next().unwrap()),
        )?;
        ensure!(
            live["id"] == repo_id && live["archived"] == false,
            Failure::new(
                "repository_changed",
                "Repository identity or archived status changed since review"
            )
        );
        if c["special"] == true {
            if c["runner_variable"] == true || c["release_pr_comments_variable"] == true {
                variables::verify_before(api, c)?;
            } else {
                ensure!(
                    api.get(c["read"].as_str().unwrap_or(path))? == c["before"],
                    Failure::new(
                        "release_state_changed",
                        "Release settings changed since review"
                    )
                );
            }
            check_expiry()?;
            api.request(
                c["method"].as_str().unwrap(),
                path,
                (!c["payload"].is_null()).then_some(&c["payload"]),
            )?;
            return Ok(());
        }
        if c["method"] == "PATCH" {
            let before = c["before"].as_object().unwrap();
            fill_merge_settings(api, path, &mut live, before.keys().map(String::as_str))?;
            for (k, v) in before {
                ensure!(
                    live[k] == *v,
                    Failure::new(
                        "settings_changed",
                        "Repository settings changed since review"
                    )
                )
            }
        }
    }
    if c["method"] == "PUT" {
        let mut live = api.get(path)?;
        live.as_object_mut()
            .ok_or_else(|| Failure::new("ruleset_unverified", "Cannot read the current ruleset"))?
            .retain(|k, _| c["payload"].get(k).is_some());
        canonical_ruleset(&mut live);
        ensure!(
            hash(&live) == c["before"],
            Failure::new("ruleset_changed", "Ruleset contents changed since review")
        );
    }
    if c["method"] == "POST" {
        ensure!(
            !api.list(&format!("{path}?includes_parents=false"))?
                .iter()
                .any(|r| r["name"] == c["rule"]),
            Failure::new(
                "ruleset_exists",
                "A ruleset with the planned name already exists"
            )
        )
    }
    check_expiry()?;
    api.request(c["method"].as_str().unwrap(), path, Some(&c["payload"]))?;
    Ok(())
}

#[test]
fn scans_distinguish_unsupported_and_unverified_settings() {
    struct Fixture {
        plan: &'static str,
        private: bool,
    }
    impl Api for Fixture {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            match path.split('?').next().unwrap_or(path) {
                "/orgs/example" => Ok(json!({"id":1,"plan":{"name":self.plan}})),
                "/orgs/example/repos" => {
                    Ok(json!([{"id":2,"name":"sample","owner":{"login":"example"}}]))
                }
                "/repos/example/sample" => Ok(
                    json!({"id":2,"archived":false,"private":self.private,"delete_branch_on_merge":false}),
                ),
                _ => anyhow::bail!("unexpected request {path}"),
            }
        }
    }
    let policy = Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"allow_auto_merge":false,"delete_branch_on_merge":true}},"organisations":{"example":{"scope":"repository"}}}"#).unwrap();
    let plan = scan(
        &Fixture {
            plan: "free",
            private: true,
        },
        &policy,
        "example",
        None,
    )
    .unwrap();
    assert_eq!(
        plan["inventory"][0]["unsupported_settings"],
        json!(["allow_auto_merge"])
    );
    assert_eq!(
        plan["changes"][0]["payload"],
        json!({"delete_branch_on_merge":true})
    );
    for fixture in [
        Fixture {
            plan: "free",
            private: false,
        },
        Fixture {
            plan: "team",
            private: true,
        },
    ] {
        let plan = scan(&fixture, &policy, "example", None).unwrap();
        let item = &plan["inventory"][0];
        assert_eq!(item["state"], "unverified");
        assert_eq!(item["unverified_settings"], json!(["allow_auto_merge"]));
        assert_eq!(item["effective"]["settings"]["allow_auto_merge"], false);
        assert!(item["current"].get("allow_auto_merge").is_none());
        assert_eq!(
            plan["changes"][0]["payload"],
            json!({"delete_branch_on_merge":true})
        );
        assert_eq!(plan["changes"][0]["automatic"], false);
    }
    let policy = Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"allow_merge_commit":false}},"organisations":{"example":{"scope":"repository"}}}"#).unwrap();
    let plan = scan(
        &Fixture {
            plan: "team",
            private: true,
        },
        &policy,
        "example",
        None,
    )
    .unwrap();
    assert_eq!(plan["inventory"][0]["state"], "unverified");
    assert_eq!(
        plan["inventory"][0]["unverified_settings"],
        json!(["allow_merge_commit"])
    );
    assert_eq!(plan["changes"], json!([]));
}

#[test]
fn missing_rest_merge_settings_are_read_without_overwriting_observed_values() {
    struct Fixture;
    impl Api for Fixture {
        fn request(&self, _: &str, _: &str, _: Option<&Value>) -> Result<Value> {
            anyhow::bail!("unexpected REST request")
        }
        fn merge_settings(&self, node_id: &str, repository: &str) -> Result<Value> {
            assert_eq!(node_id, "repo-node");
            assert_eq!(repository, "example/sample");
            Ok(json!({"allow_merge_commit":true,"allow_squash_merge":true}))
        }
    }
    let mut repo =
        json!({"node_id":"repo-node","allow_merge_commit":false,"allow_squash_merge":null});
    fill_merge_settings(
        &Fixture,
        "/repos/example/sample",
        &mut repo,
        ["allow_merge_commit", "allow_squash_merge"].into_iter(),
    )
    .unwrap();
    assert_eq!(repo["allow_merge_commit"], false);
    assert_eq!(repo["allow_squash_merge"], true);
    let error = fill_merge_settings(
        &Fixture,
        "/repos/example/sample",
        &mut repo,
        ["allow_auto_merge"].into_iter(),
    )
    .unwrap_err();
    assert!(repo.get("allow_auto_merge").is_none());
    assert_eq!(diagnostics::failure(&error)["kind"], "settings_unverified");
}

#[test]
fn github_ruleset_defaults_do_not_reappear_in_the_plan() {
    struct Fixture(Value);
    impl Api for Fixture {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            match path.split('?').next().unwrap_or(path) {
                "/rulesets" => Ok(json!([{"name":"managed","id":1}])),
                "/rulesets/1" => Ok(self.0.clone()),
                _ => anyhow::bail!("unexpected path {path}"),
            }
        }
    }
    let cases = [
        (
            json!({"type":"commit_author_email_pattern","parameters":{"name":"","pattern":"^owner@example.test$"}}),
            json!({"type":"commit_author_email_pattern","parameters":{"pattern":"^owner@example.test$"}}),
        ),
        (
            json!({"type":"pull_request","parameters":{"required_approving_review_count":0}}),
            json!({"type":"pull_request","parameters":{"required_approving_review_count":0,"required_reviewers":[]}}),
        ),
        (
            json!({"type":"update"}),
            json!({"type":"update","parameters":{"update_allows_fetch_and_merge":false}}),
        ),
    ];
    for (live, desired) in cases {
        let ruleset =
            |rule| json!({"name":"managed","target":"branch","bypass_actors":[],"rules":[rule]});
        let mut changes = vec![];
        let fixture = Fixture(ruleset(live));
        let mut desired = ruleset(desired);
        rule(&fixture, "/rulesets", &desired, &mut changes).unwrap();
        assert!(
            changes.is_empty(),
            "GitHub defaults generated drift: {changes:?}"
        );

        desired["bypass_actors"] =
            json!([{"actor_type":"Integration","actor_id":1,"bypass_mode":"always"}]);
        rule(&fixture, "/rulesets", &desired, &mut changes).unwrap();
        assert_eq!(
            changes.len(),
            1,
            "a real change in bypass permissions must remain visible"
        );
        assert_eq!(changes[0]["changed_fields"], json!(["bypass_actors"]));
        assert!(
            public(&json!({"changes": changes}))["changes"][0]
                .get("payload")
                .is_none()
        );
    }
}

#[test]
fn review_readbacks_do_not_trigger_updates_or_hide_protections() {
    struct Live(Value);
    impl Api for Live {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            match path.split('?').next().unwrap() {
                "/rulesets" => Ok(json!([{"name":"trunk","id":7}])),
                "/rulesets/7" => Ok(self.0.clone()),
                _ => anyhow::bail!("unexpected {path}"),
            }
        }
    }
    let compare = |count: u64, extra: bool, restriction: Value, explicit: Option<bool>| {
        let mut desired = json!({"name":"trunk","target":"branch","bypass_actors":[],"rules":[{"type":"pull_request","parameters":{"required_approving_review_count":count}}]});
        if let Some(value) = explicit {
            desired["rules"][0]["parameters"]["require_extra_approval_for_unattributed_changes"] =
                json!(value);
        }
        let mut live = desired.clone();
        let params = &mut live["rules"][0]["parameters"];
        params["require_extra_approval_for_unattributed_changes"] = json!(extra);
        if !restriction.is_null() {
            params["dismissal_restriction"] = restriction;
        }
        let mut changes = vec![];
        rule(&Live(live), "/rulesets", &desired, &mut changes).unwrap();
        changes
    };
    assert!(compare(0, true, Value::Null, None).is_empty());
    assert!(compare(0, true, json!({"enabled":false,"allowed_actors":[]}), None).is_empty());
    for restriction in [
        json!({"enabled":true,"allowed_actors":[]}),
        json!({"enabled":false,"allowed_actors":[{"id":1,"type":"Team"}]}),
    ] {
        assert_eq!(
            compare(0, true, restriction, None)[0]["changed_fields"],
            json!(["rules.pull_request.parameters.dismissal_restriction"])
        );
    }
    assert_eq!(compare(1, true, Value::Null, None).len(), 1);
    assert_eq!(compare(0, true, Value::Null, Some(false)).len(), 1);
    assert_eq!(compare(1, false, Value::Null, Some(true)).len(), 1);
}
