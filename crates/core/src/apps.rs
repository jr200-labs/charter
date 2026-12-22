//! Desired registrations, installations and credential recipients.
use super::*;
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<u64>,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub external: bool,
    pub app_id: Option<u64>,
    pub client_id: Option<String>,
    pub url: Option<String>,
    pub webhook: Option<String>,
    #[serde(default)]
    pub permissions: Map<String, String>,
    #[serde(default)]
    pub events: Set<String>,
    #[serde(default)]
    pub device_flow_required: bool,
    pub installations: Map<String, Installation>,
}
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_alias: Option<String>,
    pub installation_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<u64>,
    #[serde(default)]
    pub consumers: Set<String>,
    #[serde(default)]
    pub repositories: Option<Set<String>>,
}
pub fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}
impl Application {
    pub fn manifest(&self, name: &str, redirect: &str) -> Result<Value> {
        ensure!(
            !self.external && self.app_id.is_none() && slug(name) && slug(&self.owner),
            "registration already exists or is external"
        );
        // GitHub rejects repository variables during manifest creation.
        // Keep the full policy for registration and installation verification.
        let mut initial = self.permissions.clone();
        initial.remove("variables");
        let mut v = json!({"name":name,"url":self.url,"public":self.public,"default_permissions":initial,"default_events":self.events,"request_oauth_on_install":false,"redirect_url":redirect});
        v["hook_attributes"] = match &self.webhook {
            Some(url) => json!({"url":url,"active":true}),
            None => json!({"active":false}),
        };
        Ok(v)
    }
    pub fn variables_step(&self, name: &str) -> Option<(String, &'static str)> {
        let access = match self.permissions.get("variables")?.as_str() {
            "write" => "Read and write",
            "read" => "Read-only",
            _ => return None,
        };
        Some((
            format!(
                "https://github.com/organizations/{}/settings/apps/{name}/permissions",
                self.owner
            ),
            access,
        ))
    }
    pub fn install_url(&self, name: &str) -> String {
        format!("https://github.com/apps/{name}/installations/new")
    }
}
impl Policy {
    pub fn validate_apps(&self) -> Result<()> {
        let mut ids = Set::new();
        let mut installations = Set::new();
        let mut aliases = Set::new();
        for (name, a) in &self.applications {
            ensure!(
                slug(name)
                    && slug(&a.owner)
                    && !a.installations.is_empty()
                    && (a.external || a.installations.contains_key(&a.owner) || a.public),
                "invalid application name or owner"
            );
            ensure!(
                a.external || self.organisations.contains_key(&a.owner),
                "unmanaged application owner"
            );
            if let Some(id) = a.app_id {
                ensure!(id > 0 && ids.insert(id), "invalid or duplicate app id")
            }
            ensure!(
                !a.external
                    || a.app_id.is_some() && a.permissions.is_empty() && a.webhook.is_none(),
                "invalid external app"
            );
            ensure!(a.external || a.url.is_some(), "application URL required");
            for url in a.url.iter().chain(a.webhook.iter()) {
                let u =
                    url::Url::parse(url).map_err(|_| anyhow::anyhow!("invalid application URL"))?;
                ensure!(
                    u.scheme() == "https"
                        && u.username().is_empty()
                        && u.password().is_none()
                        && u.query().is_none()
                        && u.fragment().is_none(),
                    "expected HTTPS URL without credentials or parameters"
                );
            }
            ensure!(
                a.permissions
                    .iter()
                    .all(|(k, v)| valid(k) && matches!(v.as_str(), "read" | "write"))
                    && a.events.iter().all(|x| valid(x)),
                "invalid application permissions or events"
            );
            ensure!(
                a.events.is_empty() || a.webhook.is_some() || a.app_id.is_some(),
                "events require a webhook"
            );
            let brokered = a.installations.values().any(|i| i.broker_alias.is_some());
            for (org, i) in &a.installations {
                if brokered {
                    ensure!(
                        !a.external
                            && i.broker_alias
                                .as_ref()
                                .is_some_and(|key| slug(key) && aliases.insert(key)),
                        "missing, invalid or duplicate broker alias"
                    );
                }
                ensure!(
                    slug(org)
                        && self.organisations.contains_key(org)
                        && (a.public || a.external || org == &a.owner),
                    "invalid installation scope"
                );
                if let Some(id) = i.installation_id {
                    ensure!(
                        a.app_id.is_some() && id > 0 && installations.insert(id),
                        "invalid or duplicate installation"
                    )
                }
                ensure!(
                    i.repositories
                        .as_ref()
                        .is_none_or(|r| !r.is_empty() && r.iter().all(|s| valid(s))),
                    "invalid repository selection"
                );
                ensure!(
                    (!a.external || i.consumers.is_empty())
                        && i.consumers.iter().all(|s| s
                            .split_once('/')
                            .is_some_and(|(ns, sa)| slug(ns) && slug(sa))),
                    "expected namespace/service-account"
                );
            }
        }
        if let Some(name) = &self.controller_app {
            let app = self
                .applications
                .get(name)
                .context("unknown controller app")?;
            ensure!(!app.external, "external controller");
            for org in self.organisations.keys() {
                let i = app
                    .installations
                    .get(org)
                    .context("missing controller installation")?;
                ensure!(i.repositories.is_none(), "controller installation mismatch");
            }
        }
        Ok(())
    }
    pub fn inventory(&self, org: &str) -> Result<Value> {
        ensure!(self.organisations.contains_key(org), "unknown organisation");
        let mut rows = vec![];
        for (name, a) in &self.applications {
            let (Some(i), Some(id)) = (a.installations.get(org), a.app_id) else {
                continue;
            };
            let mut row = json!({"slug":name,"app_id":id,"repository_selection":if i.repositories.is_some(){"selected"}else{"all"}});
            if let Some(client) = &a.client_id {
                row["client_id"] = json!(client)
            }
            if a.device_flow_required {
                row["device_flow_required"] = json!(true)
            }
            if !a.external {
                row["permissions"] = json!(a.permissions);
                row["events"] = json!(a.events)
            }
            rows.push(row);
        }
        Ok(json!({"version":1,"organization":org,"apps":rows}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defer_variables_only_in_the_registration_form() {
        let p = Policy::parse(include_bytes!("../../../examples/apps.yaml")).unwrap();
        let name = "example-governor";
        let mut app = p.applications[name].clone();
        let initial = app.manifest(name, "https://example.org/return").unwrap();
        assert!(app.variables_step(name).is_none());
        for (level, label) in [("read", "Read-only"), ("write", "Read and write")] {
            app.permissions.insert("variables".into(), level.into());
            assert_eq!(
                app.manifest(name, "https://example.org/return").unwrap(),
                initial
            );
            assert_eq!(app.permissions["variables"], level);
            let (url, access) = app.variables_step(name).unwrap();
            assert_eq!(
                url,
                "https://github.com/organizations/example/settings/apps/example-governor/permissions"
            );
            assert_eq!(access, label);
        }
    }
    #[test]
    fn registration_is_scoped_by_policy() {
        let mut p = Policy::parse(include_bytes!("../../../examples/apps.yaml")).unwrap();
        let name = "example-governor";
        let m = p.applications[name]
            .manifest(name, "https://example.org/return")
            .unwrap();
        assert_eq!(m["default_permissions"]["administration"], "write");
        assert!(m.get("consumers").is_none());
        p.organisations.insert("second".into(), Org::default());
        p.applications
            .get_mut(name)
            .unwrap()
            .installations
            .insert("second".into(), Installation::default());
        assert!(p.validate_apps().is_err());
        let a = p.applications.get_mut(name).unwrap();
        a.public = true;
        assert!(p.validate_apps().is_err());
        p.applications
            .get_mut(name)
            .unwrap()
            .installations
            .get_mut("second")
            .unwrap()
            .broker_alias = Some("other-token".into());
        p.validate_apps().unwrap();
        p.applications.get_mut(name).unwrap().owner = "unknown".into();
        assert!(p.validate_apps().is_err());
    }
}
