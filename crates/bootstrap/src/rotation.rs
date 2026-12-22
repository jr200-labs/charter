//! The encrypted archive is the journal. Retain both generations until readback.
use super::*;
#[derive(Serialize, Deserialize)]
pub struct Rotation {
    kind: String,
    next: Box<Recovery>,
    verified: bool,
}
fn kind(action: &Action) -> Option<&'static str> {
    match action {
        Action::RotateRegistry => Some("registry"),
        Action::RotateClients => Some("clients"),
        _ => None,
    }
}
impl Recovery {
    pub fn rotating(&self, action: &Action) -> Result<bool> {
        let expected = kind(action);
        if let Some(stage) = &self.rotation {
            ensure!(
                Some(stage.kind.as_str()) == expected,
                "resume the interrupted rotation first"
            );
        }
        Ok(expected.is_some())
    }
    pub fn rotate(
        &mut self,
        action: &Action,
        cluster: &cluster::Cluster,
        controller: &str,
        mut checkpoint: impl FnMut(&Recovery) -> Result<()>,
    ) -> Result<()> {
        let registry = action == &Action::RotateRegistry;
        ensure!(
            self.bundles.contains_key(controller),
            "back up the controller before rotation"
        );
        let old = self.key()?;
        if self.rotation.is_none() {
            if registry {
                let client = cluster.connect()?;
                for (name, previous) in &self.bundles {
                    ensure!(
                        client.call(name, json!({"action":"backup"}))?["bundle"].as_str()
                            == Some(previous.as_str()),
                        "refresh registration backup before rotating"
                    );
                }
            }
            let mut next = Recovery::new(self.target.clone())?;
            next.cluster_uid = self.cluster_uid.clone();
            next.bundles = self.bundles.clone();
            if registry {
                next.read = self.read.clone();
                next.registration = self.registration.clone();
                next.approval = self.approval.clone();
            } else {
                next.identity = self.identity.clone();
            }
            self.rotation = Some(Rotation {
                kind: kind(action).context("invalid rotation")?.into(),
                next: Box::new(next),
                verified: false,
            });
        }
        checkpoint(self)?;
        let r = &cluster.0.registry;
        let stage = self.rotation.as_mut().unwrap();
        let next = &mut stage.next;
        let pair = format!("{}\n{}", next.identity, self.identity);
        let recipient = next.key()?.to_public().to_string();
        if registry && !stage.verified {
            cluster.change(
                &r.namespace,
                &r.identity_secret,
                "identity",
                &self.identity,
                &pair,
            )?;
            let client = cluster.connect()?;
            let msg = json!({"action":"rekey","recipient":recipient,"applications":self.bundles.keys().collect::<Vec<_>>()});
            let mut reply = client.call(controller, msg.clone());
            for _ in 0..24 {
                if reply.is_ok() {
                    break;
                }
                eprintln!("Waiting for the registry to load the new identity…");
                std::thread::sleep(std::time::Duration::from_secs(5));
                reply = client.call(controller, msg.clone());
            }
            ensure!(
                reply?["recipient"] == recipient,
                "unexpected registry recipient"
            );
            for (name, previous) in &self.bundles {
                let response = client.call(name, json!({"action":"backup"}))?;
                let bundle = response["bundle"]
                    .as_str()
                    .context("missing registration")?;
                ensure!(
                    age::decrypt(&old, &STANDARD.decode(previous)?)?
                        == age::decrypt(&next.key()?, &STANDARD.decode(bundle)?)?,
                    "registration changed during rotation"
                );
                next.bundles.insert(name.clone(), bundle.to_owned());
            }
            stage.verified = true;
            checkpoint(self)?;
        }
        let next = &self.rotation.as_ref().unwrap().next;
        for d in &cluster.0.secrets {
            let old_recipient = old.to_public().to_string();
            for (field, from, to) in [
                ("recipient", &old_recipient, &recipient),
                ("read", &self.read, &next.read),
                ("approval", &self.approval, &next.approval),
                ("registration", &self.registration, &next.registration),
            ] {
                if from != to && d.fields.iter().any(|f| f == field) {
                    cluster.change(&d.namespace, &d.name, field, from, to)?;
                }
            }
        }
        if registry {
            cluster.change(
                &r.namespace,
                &r.identity_secret,
                "identity",
                &pair,
                &next.identity,
            )?;
        }
        *self = *self.rotation.take().unwrap().next;
        checkpoint(self)
    }
}

#[test]
fn staged_credentials_survive_interruptions_and_block_other_actions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("recovery.age");
    let key = Identity::generate();
    let mut state = Recovery::new("test".into()).unwrap();
    state.bundles.insert("demo".into(), "saved".into());
    let config: Config =
        serde_yaml_ng::from_slice(include_bytes!("../../../examples/bootstrap.yaml")).unwrap();
    let result = state.rotate(
        &Action::RotateClients,
        &cluster::Cluster(&config),
        "demo",
        |stage| {
            stage.save(&path, &key.to_public().to_string())?;
            bail!("stop before first update")
        },
    );
    assert!(result.is_err());
    let recovered = Recovery::read(&path, &key, "test").unwrap();
    assert!(recovered.rotating(&Action::Repair).is_err());
    assert!(recovered.rotating(&Action::RotateClients).unwrap());
    let next = &recovered.rotation.as_ref().unwrap().next;
    assert_ne!(recovered.read, next.read);
    assert_eq!(recovered.identity, next.identity);
}
