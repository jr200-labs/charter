//! Build the runtime document from reviewed intent and verified public IDs.
use super::*;
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub owner: String,
    pub slug: String,
    pub app_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<u64>,
    pub installations: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<String, u64>,
}
pub(crate) type Lock = BTreeMap<String, Binding>;

pub fn render(declaration: &[u8], registrations: &[u8]) -> Result<Value> {
    let mut doc: Value = serde_yaml_ng::from_slice(declaration)?;
    let mut lock: Lock = serde_json::from_slice(registrations)?;
    let mut rendered = serde_json::Map::new();
    let controller = doc["controller_app"].as_str().map(str::to_string);
    ensure!(
        controller
            .as_ref()
            .is_none_or(|k| doc["applications"].get(k).is_some()),
        "unknown controller application"
    );
    for (key, mut app) in doc["applications"]
        .take()
        .as_object()
        .context("applications required")?
        .clone()
    {
        let slug = app["slug"]
            .as_str()
            .context("explicit application slug required")?
            .to_owned();
        ensure!(
            charter_core::apps::slug(&slug)
                && charter_core::apps::slug(&key)
                && !rendered.contains_key(&slug),
            "invalid or duplicate slug"
        );
        if controller.as_ref() == Some(&key) {
            doc["controller_app"] = json!(slug);
        }
        let spec = app.as_object_mut().context("application object")?;
        spec.remove("slug");
        ensure!(
            !spec.contains_key("app_id")
                && !spec.contains_key("client_id")
                && !spec.contains_key("owner_id"),
            "IDs belong in registration lock"
        );
        for site in app["installations"]
            .as_object()
            .context("installations required")?
            .values()
        {
            ensure!(
                site.get("installation_id").is_none() && site.get("account_id").is_none(),
                "installation ID belongs in registration lock"
            );
        }
        if let Some(binding) = lock.remove(&key) {
            ensure!(
                binding.owner == app["owner"] && binding.slug == slug,
                "application identity mismatch"
            );
            app["app_id"] = json!(binding.app_id);
            if let Some(id) = binding.client_id {
                app["client_id"] = json!(id);
            }
            if let Some(id) = binding.owner_id {
                ensure!(id > 0, "invalid owner");
                app["owner_id"] = json!(id);
            }
            for (org, id) in binding.installations {
                ensure!(
                    app["installations"][&org].is_object(),
                    "undeclared installation"
                );
                app["installations"][&org]["installation_id"] = json!(id);
            }
            for (org, id) in binding.accounts {
                ensure!(
                    id > 0 && app["installations"][&org]["installation_id"].is_u64(),
                    "invalid account"
                );
                app["installations"][&org]["account_id"] = json!(id);
            }
        }
        rendered.insert(slug, app);
    }
    ensure!(lock.is_empty(), "undeclared registration");
    doc["applications"] = Value::Object(rendered);
    Policy::parse(&serde_json::to_vec(&doc)?)?;
    Ok(doc)
}

pub fn registry_apps(policy: &Policy) -> Result<Value> {
    let mut apps = json!({});
    for (name, app) in &policy.applications {
        if !app.installations.values().any(|i| i.broker_alias.is_some()) {
            continue;
        }
        let mut aliases = json!({});
        let mut selected = Vec::new();
        for (org, site) in &app.installations {
            aliases[org] = json!(site.broker_alias.as_ref().context("missing alias")?);
            if site.repositories.is_some() {
                selected.push(org);
            }
        }
        apps[name] = json!({"owner":app.owner,"permissions":app.permissions,"events":app.events,"installations":aliases,"selected":selected});
    }
    Ok(apps)
}

#[test]
fn independent_bindings_and_registry_scope() {
    for (slug, alias) in [("demo-app", "site-a"), ("utility", "site-b")] {
        let input = include_str!("../../../examples/declarations.yaml")
            .replace("slug: example-governor", &format!("slug: {slug}"))
            .replace("example-reader", alias);
        let binding = json!({"example-governor":{"slug":slug,"owner":"example","app_id":22,"client_id":"app","owner_id":8,"installations":{"example":99},"accounts":{"example":8}}});
        let raw = serde_json::to_vec(&binding).unwrap();
        let doc = render(input.as_bytes(), &raw).unwrap();
        assert_eq!(doc["controller_app"], slug);
        let p = Policy::parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(
            registry_apps(&p).unwrap()[slug]["installations"]["example"],
            alias
        );
        assert!(
            doc["organisations"]["example"]
                .get("installation_id")
                .is_none()
        );
        assert_eq!(
            doc["applications"][slug]["installations"]["example"]["installation_id"],
            99
        );
        assert!(
            render(
                input
                    .replace(&format!("slug: {slug}"), "slug: changed")
                    .as_bytes(),
                &raw
            )
            .is_err()
        );
        assert!(
            render(
                input.replace("owner: example", "owner: changed").as_bytes(),
                &raw
            )
            .is_err()
        );
    }
}
