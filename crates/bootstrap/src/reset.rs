//! Start over only before the controller has been installed. Never remove an App.
use super::*;

fn check_previous(old: &Recovery, target: &str, uid: &str, name: &str) -> Result<()> {
    ensure!(
        old.target == target && old.cluster_uid == uid,
        "archive belongs to another installation"
    );
    ensure!(
        old.rotation.is_none(),
        "finish the interrupted rotation before resetting"
    );
    ensure!(
        old.bundles.keys().all(|k| k == name),
        "archive contains other applications"
    );
    ensure!(
        !old.identity.is_empty() && !old.identity.contains(['\r', '\n']),
        "invalid registry identity"
    );
    Ok(())
}

fn unregistered(status: &Value) -> Result<()> {
    ensure!(
        status == &json!({"registered":false}),
        "registration already exists or was revoked. Use recovery instead of reset"
    );
    Ok(())
}

fn previous(bytes: &[u8], key_path: &Path, pin: Option<&str>) -> Result<Recovery> {
    if key_path.try_exists()? {
        let key = load_recovery_key(key_path, pin, false)?;
        if let Ok(clear) = age::decrypt(&key, bytes) {
            return Ok(serde_json::from_slice(&clear)?);
        }
    }
    // The original archive may have been encrypted to an external operator key.
    // Only use that key for local readback. It never goes to the cluster.
    let file = std::env::var("SOPS_AGE_KEY_FILE").context(
        "set SOPS_AGE_KEY_FILE to the original archive key or supply the matching recovery key",
    )?;
    let clear = command("age", &["-d", "-i", &file], Some(bytes))?;
    Ok(serde_json::from_slice(&clear)?)
}

fn snapshot(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected a regular archive"
    );
    let mut copy = tempfile::Builder::new()
        .prefix("charter-before-reset-")
        .suffix(".age")
        .tempfile_in(path.parent().context("archive directory")?)?;
    copy.write_all(bytes)?;
    copy.as_file().sync_all()?;
    ensure!(
        fs::read(copy.path())? == bytes,
        "archive backup verification failed"
    );
    Ok(copy.keep()?.1)
}

impl cluster::Cluster<'_> {
    pub fn reset(
        &self,
        name: &str,
        target: &str,
        uid: &str,
        archive: &Path,
        key_path: &Path,
    ) -> Result<()> {
        let c = self.0;
        let r = &c.registry;
        ensure!(
            fs::symlink_metadata(archive)?.is_file(),
            "expected a regular archive"
        );
        let bytes = fs::read(archive)
            .context("reset requires an existing archive. For a new installation use init")?;
        let old = previous(&bytes, key_path, c.recovery_recipient.as_deref())?;
        check_previous(&old, target, uid, name)?;
        let client = self.connect()?;
        unregistered(&client.call(name, json!({"action":"status"}))?)?;
        for d in &c.secrets {
            ensure!(
                !self.exists(&d.namespace, "secret", &d.name)?,
                "credentials already provisioned. Use recovery instead of reset"
            );
        }
        let pending = archive.with_added_extension("reset-pending");
        let mounted = self
            .get(&r.namespace, "secret", &r.identity_secret)?
            .context("registry identity is missing")?;
        let current = &mounted["data"]["identity"];
        if !pending.try_exists()? {
            ensure!(
                *current == STANDARD.encode(&old.identity),
                "registry identity does not match this archive"
            );
        } else {
            ensure!(
                fs::symlink_metadata(&pending)?.is_file(),
                "invalid pending archive"
            );
        }
        let key = load_recovery_key(
            key_path,
            c.recovery_recipient.as_deref(),
            !pending.try_exists()?,
        )?;
        // Persist and verify the replacement before changing the mounted key.
        // A retry after an interrupted replace uses the exact same identity.
        if !pending.try_exists()? {
            let backup = snapshot(archive, &bytes)?;
            eprintln!("Previous encrypted archive saved at {}", backup.display());
            let mut fresh = Recovery::new(target.to_owned())?;
            fresh.cluster_uid = uid.to_owned();
            // A valid current identity may be shared by other broker clients.
            // Only replace an obsolete identity, never an active PQ key.
            if old.key().is_ok() {
                fresh.identity = old.identity.clone();
            }
            fresh.save(&pending, &key.to_public().to_string())?;
        }
        let next = Recovery::read(&pending, &key, target)?;
        check_previous(&next, target, uid, name)?;
        ensure!(
            next.bundles.is_empty() && fs::read(archive)? == bytes,
            "archive changed during reset"
        );
        unregistered(&client.call(name, json!({"action":"status"}))?)?;
        self.change(
            &r.namespace,
            &r.identity_secret,
            "identity",
            &old.identity,
            &next.identity,
        )?;
        fs::rename(pending, archive)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicitly_empty_registration_can_reset() {
        assert!(unregistered(&json!({"registered":false})).is_ok());
        for status in [
            json!({"registered":true}),
            json!({"registered":false,"revoked":true}),
            json!({"revision":1}),
            Value::Null,
        ] {
            assert!(unregistered(&status).is_err());
        }
    }

    #[test]
    fn reset_is_bound_to_one_unfinished_installation() {
        let mut old = Recovery::new("site".into()).unwrap();
        old.cluster_uid = "cluster".into();
        old.bundles.insert("demo".into(), "pending".into());
        assert!(check_previous(&old, "site", "cluster", "demo").is_ok());
        assert!(check_previous(&old, "other", "cluster", "demo").is_err());
        assert!(check_previous(&old, "site", "other", "demo").is_err());
        old.bundles.insert("other".into(), "stored".into());
        assert!(check_previous(&old, "site", "cluster", "demo").is_err());
    }

    #[test]
    fn backup_remains_readable_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("setup.age");
        let key_path = dir.path().join("key");
        let key = load_recovery_key(&key_path, None, true).unwrap();
        let public = key.to_public().to_string();
        let old = Recovery::new("site".into()).unwrap();
        old.save(&archive, &public).unwrap();
        let bytes = fs::read(&archive).unwrap();
        assert_eq!(
            previous(&bytes, &key_path, None).unwrap().identity,
            old.identity
        );
        let copy = snapshot(&archive, &bytes).unwrap();
        assert_ne!(copy, snapshot(&archive, &bytes).unwrap());
        Recovery::new("site".into())
            .unwrap()
            .save(&archive, &public)
            .unwrap();
        assert_eq!(
            Recovery::read(&copy, &key, "site").unwrap().identity,
            old.identity
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(copy).unwrap().permissions().mode() & 0o077, 0);
        }
    }
}
