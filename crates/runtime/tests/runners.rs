use anyhow::Result;
use charter_core::Policy;
use charter_github::Api;
use charter_runtime::{ApplyClients, apply, scan};
use serde_json::{Value, json};
use std::cell::RefCell;

#[derive(Default)]
struct Repo {
    variables: RefCell<Value>,
    denied: bool,
    ignore_write: bool,
}
impl Api for Repo {
    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let repo =
            json!({"owner":{"login":"demo"},"name":"app","id":4,"private":true,"archived":false});
        let vars = "/repos/demo/app/actions/variables";
        match (method, path) {
            ("GET", "/orgs/demo") => Ok(json!({"id":3,"plan":{"name":"free"}})),
            ("GET", p) if p.starts_with("/orgs/demo/repos?") => Ok(json!([repo])),
            ("GET", "/repos/demo/app") => Ok(repo),
            ("GET", p) if p.starts_with(&format!("{vars}?")) => {
                anyhow::ensure!(!self.denied, "access denied");
                Ok(
                    json!({"variables":self.variables.borrow().as_object().unwrap().iter().map(|(name,value)|json!({"name":name,"value":value})).collect::<Vec<_>>() }),
                )
            }
            ("GET", p) if p.starts_with(&format!("{vars}/")) => {
                let name = p.rsplit('/').next().unwrap();
                Ok(self
                    .variables
                    .borrow()
                    .get(name)
                    .map_or(Value::Null, |v| json!({"name":name,"value":v})))
            }
            ("POST" | "PATCH", _) => {
                let body = body.unwrap();
                let name = body["name"].as_str().unwrap();
                assert!(matches!(
                    name,
                    "RUNNER_PROFILE"
                        | "RUNNER_PROFILES"
                        | charter_core::RELEASE_PR_COMMENTS_VARIABLE
                ));
                let mut data = self.variables.borrow_mut();
                if data.get(name).is_some() {
                    assert_eq!(method, "PATCH");
                    assert_eq!(path, format!("{vars}/{name}"));
                } else {
                    assert_eq!(method, "POST");
                    assert_eq!(path, vars);
                }
                if !self.ignore_write {
                    data[name] = body["value"].clone();
                }
                Ok(Value::Null)
            }
            _ => anyhow::bail!("unexpected {method} {path}"),
        }
    }
}
fn policy() -> Policy {
    Policy::parse(br#"{"apiVersion":"charter/v1","defaults":{},"organisations":{"demo":{"automate":true,"runners":{"active":"hosted","profiles":{"hosted":{"default":"ubuntu-latest","heavy":"ubuntu-latest","macos":"xcode-27"}}}}}}"#).unwrap()
}
#[test]
fn private_repository_repairs_only_reviewed_runner_values() {
    let p = policy();
    let api = Repo {
        variables: RefCell::new(json!({"RUNNER_PROFILES":"stale","OTHER":"unrelated"})),
        ..Default::default()
    };
    let clients = ApplyClients {
        audit: &api,
        writer: &api,
    };
    let read = || scan(&api, &p, "demo", None).unwrap();
    let plan = read();
    assert!(!plan.to_string().contains("unrelated"));
    assert_eq!(plan["changes"].as_array().unwrap().len(), 2);
    assert_eq!(plan["changes"][0]["payload"]["name"], "RUNNER_PROFILES");
    assert!(
        plan["changes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["automatic"] == false)
    );
    api.variables.borrow_mut()["RUNNER_PROFILES"] = json!("changed");
    assert!(
        apply(
            clients,
            &p,
            "demo",
            None,
            plan["id"].as_str().unwrap(),
            false
        )
        .is_err()
    );
    let result = apply(
        clients,
        &p,
        "demo",
        None,
        read()["id"].as_str().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(result["changes"], json!([]));
    let data = api.variables.borrow();
    assert_eq!(data["RUNNER_PROFILE"], "hosted");
    assert_eq!(
        serde_json::from_str::<Value>(data["RUNNER_PROFILES"].as_str().unwrap()).unwrap()["hosted"]
            ["macos"],
        "xcode-27"
    );
    assert_eq!(data["OTHER"], "unrelated");
}
#[test]
fn denied_reads_and_ignored_writes_are_never_compliant() {
    let p = policy();
    let mut api = Repo {
        denied: true,
        variables: RefCell::new(json!({})),
        ignore_write: true,
    };
    assert!(scan(&api, &p, "demo", None).is_err());
    api.denied = false;
    let plan = scan(&api, &p, "demo", None).unwrap();
    assert!(
        apply(
            ApplyClients {
                audit: &api,
                writer: &api
            },
            &p,
            "demo",
            None,
            plan["id"].as_str().unwrap(),
            false
        )
        .is_err()
    );
}

#[test]
fn equivalent_catalog_and_selector_need_no_writes() {
    let api = Repo {
        variables: RefCell::new(json!({
            "RUNNER_PROFILE":"hosted",
            "RUNNER_PROFILES":r#"{"hosted": {"macos":"xcode-27","default":"ubuntu-latest","heavy":"ubuntu-latest"}}"#
        })),
        ..Default::default()
    };
    let plan = scan(&api, &policy(), "demo", Some("app")).unwrap();
    assert_eq!(plan["changes"], json!([]));
    assert_eq!(
        plan["inventory"][0]["runners"]["status"]["RUNNER_PROFILES"],
        "matched"
    );
}

#[test]
fn missing_profile_or_unknown_role_is_invalid() {
    for runners in [
        json!({"active":"unknown","profiles":{}}),
        json!({"active":"hosted","profiles":{"hosted":{"default":"linux","heavy":"linux","macos":"mac","extra":"unknown"}}}),
    ] {
        let p = json!({"apiVersion":"charter/v1","defaults":{},"organisations":{"demo":{"runners":runners}}});
        assert!(Policy::parse(p.to_string().as_bytes()).is_err());
    }
}

#[test]
fn reviewed_release_comment_policy_overrides_stale_repository_value() {
    let p = Policy::parse(
        br#"
apiVersion: charter/v1
defaults:
  release_pr_comments: false
organisations:
  demo:
    automate: true
  opt-in:
    settings:
      release_pr_comments: true
"#,
    )
    .unwrap();
    let name = charter_core::RELEASE_PR_COMMENTS_VARIABLE;
    assert_eq!(
        p.resolve("opt-in", "app", 4, 0)
            .unwrap()
            .release_pr_comments,
        Some(true)
    );
    let api = Repo {
        variables: RefCell::new(json!({(name): "true", "OTHER": "untouched"})),
        ..Default::default()
    };
    let plan = scan(&api, &p, "demo", None).unwrap();
    assert_eq!(
        plan["inventory"][0]["effective"]["sources"]["release_pr_comments"],
        "defaults"
    );
    assert_eq!(
        plan["inventory"][0]["release_pr_comments_status"],
        "different"
    );
    assert_eq!(plan["changes"][0]["automatic"], false);
    assert_eq!(
        plan["changes"][0]["payload"],
        json!({"name":name,"value":"false"})
    );

    let result = apply(
        ApplyClients {
            audit: &api,
            writer: &api,
        },
        &p,
        "demo",
        None,
        plan["id"].as_str().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(
        result["inventory"][0]["release_pr_comments_status"],
        "matched"
    );
    assert_eq!(result["changes"], json!([]));
    assert_eq!(
        *api.variables.borrow(),
        json!({(name): "false", "OTHER": "untouched"})
    );
}
