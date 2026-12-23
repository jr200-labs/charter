//! Release protection is tied to a numeric repository and publishing application.
use super::*;
use charter_core::Publisher;
pub fn inspect(
    api: &dyn Api,
    base: &str,
    id: u64,
    p: &Publisher,
    changes: &mut Vec<Value>,
) -> Result<()> {
    ensure!(p.repository_id == id, "release repository identity changed");
    let start = changes.len();
    for (suffix, rules, actors) in [
        (
            "creation",
            json!([{"type":"creation"}]),
            json!([{"actor_type":"Integration","actor_id":p.app_id,"bypass_mode":"always"}]),
        ),
        (
            "integrity",
            json!([{"type":"update","parameters":{"update_allows_fetch_and_merge":false}},{"type":"deletion"}]),
            json!([]),
        ),
    ] {
        let target = json!({"name":format!("{}-{suffix}",p.prefix),"target":"tag","enforcement":"active","conditions":{"ref_name":{"include":[p.tag],"exclude":[]}},"rules":rules,"bypass_actors":actors});
        rule(api, &format!("{base}/rulesets"), &target, changes)?;
    }
    if let Some(promotion) = &p.promotion {
        let target = json!({
            "name": promotion.ruleset,
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": promotion.refs, "exclude": []}},
            "rules": [
                {"type": "creation"},
                {"type": "update", "parameters": {"update_allows_fetch_and_merge": false}},
                {"type": "deletion"}
            ],
            "bypass_actors": [
                {"actor_type": "Integration", "actor_id": p.app_id, "bypass_mode": "always"}
            ]
        });
        rule(api, &format!("{base}/rulesets"), &target, changes)?;
    }
    let immutable = format!("{base}/immutable-releases");
    let current = api.get(&immutable)?;
    if current.is_null() || current["enabled"] == false {
        changes.push(json!({"path":immutable,"method":"PUT","before":current,"payload":null,"special":true,"automatic":false}));
    } else {
        ensure!(current["enabled"] == true, "unknown release protection")
    }
    let vars = format!("{base}/actions/variables");
    let path = format!("{vars}/{}", p.variable);
    let v = api.get(&path)?;
    let value = p.app_id.to_string();
    if v.is_null() || v["value"] != value {
        changes.push(json!({"path":if v.is_null(){vars}else{path.clone()},"read":path,"method":if v.is_null(){"POST"}else{"PATCH"},"before":v,"payload":{"name":p.variable,"value":value},"special":true,"automatic":false}));
    }
    for c in &mut changes[start..] {
        c["id"] = json!(id);
        c["repo"] = json!(base);
    }
    Ok(())
}
