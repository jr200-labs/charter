use anyhow::Result;
use charter_core::{Policy, diagnostics};
use charter_github::Api;
use charter_runtime::{ApplyClients, apply, apply_until, scan};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
struct Fake {
    repo: RefCell<Value>,
    writes: Cell<u32>,
}
impl Api for Fake {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        match (method, path) {
            ("GET", "/orgs/demo") => Ok(json!({"id":42})),
            ("GET", p) if p.starts_with("/orgs/demo/repos?") => {
                Ok(json!([self.repo.borrow().clone()]))
            }
            ("GET", "/repos/demo/test") => Ok(self.repo.borrow().clone()),
            ("PATCH", "/repos/demo/test") => {
                self.writes.set(self.writes.get() + 1);
                assert_eq!(body, Some(&json!({"delete_branch_on_merge":true})));
                self.repo.borrow_mut()["delete_branch_on_merge"] = json!(true);
                Ok(json!({}))
            }
            _ => anyhow::bail!("unexpected {method} {path}"),
        }
    }
}
#[test]
fn stale_then_converge() {
    let p=Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"delete_branch_on_merge":true}},"organisations":{"demo":{"scope":"repository","automate":true}}}"#).unwrap();
    let api = Fake {
        repo: RefCell::new(
            json!({"id":1,"owner":{"login":"demo"},"name":"test","archived":false,"delete_branch_on_merge":false}),
        ),
        writes: Cell::new(0),
    };
    let clients = ApplyClients {
        audit: &api,
        writer: &api,
    };
    let plan = scan(&api, &p, "demo", None).unwrap();
    let id = plan["id"].as_str().unwrap();
    api.repo.borrow_mut()["id"] = json!(2);
    let stale = apply(clients, &p, "demo", None, id, false).unwrap_err();
    assert_eq!(diagnostics::failure(&stale)["kind"], "stale_plan");
    assert_eq!(api.writes.get(), 0);
    api.repo.borrow_mut()["id"] = json!(1);
    let expired = apply_until(clients, &p, "demo", None, id, false, 0).unwrap_err();
    assert_eq!(diagnostics::failure(&expired)["kind"], "approval_expired");
    assert_eq!(api.writes.get(), 0);
    let after = apply(clients, &p, "demo", None, id, true).unwrap();
    assert_eq!(after["changes"], json!([]));
    assert_eq!(api.writes.get(), 1);
    assert!(apply(clients, &p, "demo", None, id, false).is_err());
    assert_eq!(api.writes.get(), 1);
}

#[test]
fn apply_uses_the_reviewed_audit_view_when_the_writer_sees_more_settings() {
    struct Audit<'a>(&'a Fake);
    impl Api for Audit<'_> {
        fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET", "the audit client must never write");
            let mut result = self.0.request(method, path, body)?;
            if path == "/repos/demo/test" {
                result.as_object_mut().unwrap().remove("allow_auto_merge");
            }
            Ok(result)
        }
    }
    let p=Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"delete_branch_on_merge":true,"allow_auto_merge":false}},"organisations":{"demo":{"scope":"repository"}}}"#).unwrap();
    let writer = Fake {
        repo: RefCell::new(json!({
            "id":1,"owner":{"login":"demo"},"name":"test","archived":false,
            "delete_branch_on_merge":false,"allow_auto_merge":true
        })),
        writes: Cell::new(0),
    };
    let audit = Audit(&writer);
    let plan = scan(&audit, &p, "demo", None).unwrap();
    let id = plan["id"].as_str().unwrap();
    assert_ne!(scan(&writer, &p, "demo", None).unwrap()["id"], id);
    assert_eq!(
        plan["changes"][0]["payload"],
        json!({"delete_branch_on_merge":true})
    );
    let after = apply(
        ApplyClients {
            audit: &audit,
            writer: &writer,
        },
        &p,
        "demo",
        None,
        id,
        false,
    )
    .unwrap();
    assert_eq!(after["changes"], json!([]));
    assert_eq!(writer.writes.get(), 1);
    assert_eq!(writer.repo.borrow()["allow_auto_merge"], true);
}

#[test]
fn release_protections_and_pending_checks() {
    struct Release;
    impl Api for Release {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            let repo = json!({"name":"tools","id":9,"archived":false,"owner":{"login":"demo"},"private":false,"default_branch":"main","size":0});
            match path.split('?').next().unwrap() {
                "/orgs/demo" => Ok(json!({"id":7})),
                "/orgs/demo/repos" => Ok(json!([repo])),
                "/repos/demo/tools" => Ok(repo),
                "/repos/demo/tools/rulesets" => Ok(json!([])),
                "/repos/demo/tools/immutable-releases"
                | "/repos/demo/tools/actions/variables/BOT_ID" => Ok(Value::Null),
                _ => anyhow::bail!("unexpected path {path}"),
            }
        }
    }
    let p=Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"rulesets":["trunk"]},"organisations":{"demo":{"allowed_author_emails":["dev+bot@example.org"],"scope":"repository","publishers":{"tools":{"repository_id":9,"app_id":123,"tag":"refs/tags/v*","prefix":"release","variable":"BOT_ID"}}}},"rulesets":{"trunk":{"name":"trunk","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"bypass_actors":[],"rules":[{"type":"deletion"},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"build"}]}}]}}}"#).unwrap();
    let plan = scan(&Release, &p, "demo", None).unwrap();
    assert_eq!(plan["inventory"][0]["pending"], json!(["build"]));
    let changes = plan["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 6);
    assert!(changes.iter().all(|c| c["automatic"] == false));
    assert_eq!(changes[0]["payload"]["bypass_actors"][0]["actor_id"], 123);
    assert_eq!(changes[1]["payload"]["bypass_actors"], json!([]));
    assert_eq!(changes[3]["payload"]["value"], "123");
    assert_eq!(changes[5]["payload"]["rules"], json!([{"type":"deletion"}]));
    assert!(
        !charter_runtime::public(&plan)
            .to_string()
            .contains("example.org")
    );
}

#[test]
fn publisher_promotion_targets_only_explicit_refs() {
    struct PublisherRepo;
    impl Api for PublisherRepo {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            let repo = json!({"name":"tools","id":9,"archived":false,"owner":{"login":"demo"},"private":false,"default_branch":"main","size":0});
            match path.split('?').next().unwrap() {
                "/orgs/demo" => Ok(json!({"id":7})),
                "/orgs/demo/repos" => Ok(json!([repo])),
                "/repos/demo/tools" => Ok(repo),
                "/repos/demo/tools/rulesets" => Ok(json!([])),
                "/repos/demo/tools/immutable-releases" => Ok(json!({"enabled":true})),
                "/repos/demo/tools/actions/variables/BOT_ID" => Ok(json!({"value":"123"})),
                _ => anyhow::bail!("unexpected path {path}"),
            }
        }
    }
    let source = br#"{
        "apiVersion":"charter/v1",
        "defaults":{},
        "organisations":{"demo":{"scope":"repository","publishers":{"tools":{
            "repository_id":9,"app_id":123,"tag":"refs/tags/v*","prefix":"release","variable":"BOT_ID",
            "promotion":{"ruleset":"tools-org-promotion","refs":["refs/heads/org-demo"]}
        }}}}
    }"#;
    let policy = Policy::parse(source).unwrap();
    let plan = scan(&PublisherRepo, &policy, "demo", None).unwrap();
    let rule = plan["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "tools-org-promotion")
        .unwrap();
    assert_eq!(rule["automatic"], false);
    assert_eq!(rule["repo"], "/repos/demo/tools");
    assert_eq!(rule["payload"]["target"], "branch");
    assert_eq!(
        rule["payload"]["conditions"]["ref_name"]["include"],
        json!(["refs/heads/org-demo"])
    );
    assert_eq!(
        rule["payload"]["bypass_actors"],
        json!([
            {"actor_type":"Integration", "actor_id":123, "bypass_mode":"always"}
        ])
    );
    let types: Vec<_> = rule["payload"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["creation", "update", "deletion"]);
    let wildcard = std::str::from_utf8(source)
        .unwrap()
        .replace("org-demo", "org-*");
    assert!(Policy::parse(wildcard.as_bytes()).is_err());
}

#[test]
fn settings_missing_from_rest_must_be_verified_after_write() {
    struct Restricted<'a>(&'a Fake, bool);
    impl Api for Restricted<'_> {
        fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
            let mut v = self.0.request(method, path, body)?;
            if method == "GET" && path == "/repos/demo/test" {
                v.as_object_mut().unwrap().remove("delete_branch_on_merge");
            }
            Ok(v)
        }
        fn merge_settings(&self, node: &str, repo: &str) -> Result<Value> {
            assert_eq!((node, repo), ("repo-node", "demo/test"));
            if self.1 && self.0.writes.get() > 0 {
                anyhow::bail!("read unavailable")
            }
            Ok(json!({"delete_branch_on_merge":self.0.repo.borrow()["delete_branch_on_merge"]}))
        }
    }
    let p=Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{"repositories":{"delete_branch_on_merge":true}},"organisations":{"demo":{"scope":"repository","automate":true}}}"#).unwrap();
    for lose_access in [true, false] {
        let fake = Fake {
            repo: RefCell::new(
                json!({"id":1,"node_id":"repo-node","name":"test","owner":{"login":"demo"},"archived":false,"delete_branch_on_merge":false}),
            ),
            writes: Cell::new(0),
        };
        let api = Restricted(&fake, lose_access);
        let plan = scan(&api, &p, "demo", None).unwrap();
        assert_eq!(plan["changes"][0]["automatic"], true);
        let result = apply(
            ApplyClients {
                audit: &api,
                writer: &api,
            },
            &p,
            "demo",
            None,
            plan["id"].as_str().unwrap(),
            true,
        );
        assert_eq!(fake.writes.get(), 1);
        if lose_access {
            assert_eq!(
                diagnostics::failure(&result.unwrap_err())["kind"],
                "settings_verification_failed"
            );
        } else {
            assert_eq!(result.unwrap()["inventory"][0]["state"], "compliant");
        }
    }
}

#[test]
fn shared_rule_only_marks_matching_repositories_and_reports_app_grants() {
    struct Inventory;
    impl Api for Inventory {
        fn request(&self, method: &str, path: &str, _: Option<&Value>) -> Result<Value> {
            assert_eq!(method, "GET");
            let repos: Vec<_> = ["tools", "tools-test", "tools-old", "other"].iter().enumerate()
                .map(|(i, name)| {
                    json!({"name": name, "id": i+1, "archived": false, "owner": {"login": "demo"}})
                }).collect();
            match path.split('?').next().unwrap() {
                "/orgs/demo" => Ok(json!({"id":7})),
                "/orgs/demo/repos" => Ok(json!(repos)),
                "/orgs/demo/rulesets" => Ok(json!([])),
                "/orgs/demo/installations" => Ok(json!([{
                    "id": 42, "app_id": 1, "app_slug": "bot", "repository_selection": "all",
                    "permissions": {"metadata": "read", "contents": "write"}, "events": []
                }])),
                _ => repos
                    .into_iter()
                    .find(|r| path == format!("/repos/demo/{}", r["name"].as_str().unwrap()))
                    .ok_or_else(|| anyhow::anyhow!("unexpected {path}")),
            }
        }
    }
    let mut policy = Policy::parse(
        br#"
apiVersion: charter/v1
defaults: {rulesets: [checks]}
organisations: {demo: {scope: organisation}}
applications:
  bot:
    owner: demo
    app_id: 1
    url: https://example.org
    permissions: {contents: read}
    installations: {demo: {installation_id: 42}}
rulesets:
  checks:
    name: checks
    target: branch
    enforcement: active
    conditions:
      ref_name: {include: ["~DEFAULT_BRANCH"], exclude: []}
      repository_name: {include: [tools, "tools-*"], exclude: [tools-old]}
    bypass_actors: []
    rules: [{type: deletion}]
"#,
    )
    .unwrap();
    let plan = scan(&Inventory, &policy, "demo", None).unwrap();
    assert_eq!(plan["changes"].as_array().unwrap().len(), 1);
    assert_eq!(plan["changes"][0]["path"], "/orgs/demo/rulesets");
    let states = |plan: &Value| {
        plan["inventory"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["state"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(states(&plan), ["drift", "drift", "compliant", "compliant"]);
    let app = &plan["applications"][0];
    assert_eq!(app["issues"], json!(["permissions"]));
    assert_eq!(app["permissions"]["contents"], "read");
    assert_eq!(app["observed_permissions"]["contents"], "write");
    policy.rulesets.get_mut("checks").unwrap()["conditions"]
        .as_object_mut()
        .unwrap()
        .remove("repository_name");
    assert_eq!(
        states(&scan(&Inventory, &policy, "demo", None).unwrap()),
        ["drift"; 4]
    );
}
