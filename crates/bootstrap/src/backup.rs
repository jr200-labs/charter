//! Versioned, encrypted snapshots. Credentials and endpoint are chosen locally.
use super::*;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub bucket: String,
    pub prefix: String,
    pub endpoint: String,
}
impl Backup {
    pub fn validate(&self) -> Result<()> {
        let url = url::Url::parse(&self.endpoint)?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == self.endpoint
                && slug(&self.bucket)
                && safe_path(&self.prefix),
            "invalid backup destination"
        );
        Ok(())
    }
    fn aws(&self, op: &str, args: &[&str]) -> Result<Value> {
        ensure!(
            std::env::var("AWS_ENDPOINT_URL_S3").as_deref() == Ok(&self.endpoint),
            "set AWS_ENDPOINT_URL_S3 to the reviewed recovery endpoint"
        );
        let mut params = vec![
            "--endpoint-url",
            &self.endpoint,
            "--output",
            "json",
            "--no-cli-pager",
            "s3api",
            op,
            "--bucket",
            &self.bucket,
        ];
        params.extend_from_slice(args);
        Ok(serde_json::from_slice(&command("aws", &params, None)?)?)
    }
    pub fn preflight(&self) -> Result<()> {
        ensure!(
            self.aws("get-bucket-versioning", &[])?["Status"] == "Enabled",
            "recovery bucket requires versioning"
        );
        Ok(())
    }
    fn object(&self, target: &str) -> String {
        format!("{}/{target}.age", self.prefix)
    }
    fn download(&self, target: &str, version: &str, path: &Path) -> Result<()> {
        ensure!(
            !version.is_empty() && version != "null" && !version.starts_with('-'),
            "invalid snapshot version"
        );
        let v = self.aws(
            "get-object",
            &[
                "--key",
                &self.object(target),
                "--version-id",
                version,
                path.to_str().context("invalid path")?,
            ],
        )?;
        ensure!(v["VersionId"] == version, "backup version mismatch");
        Ok(())
    }
    pub fn restore(&self, target: &str, version: &str, path: &Path, key: &Identity) -> Result<()> {
        let tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        self.download(target, version, tmp.path())?;
        Recovery::read(tmp.path(), key, target)?;
        tmp.persist_noclobber(path)?;
        Ok(())
    }
    pub fn upload(&self, target: &str, path: &Path) -> Result<()> {
        let path = path.canonicalize()?;
        let bytes = fs::read(&path)?;
        ensure!(
            bytes.starts_with(b"age-encryption.org/v1"),
            "refusing unencrypted snapshot"
        );
        let res = self.aws(
            "put-object",
            &[
                "--key",
                &self.object(target),
                "--body",
                path.to_str().context("invalid path")?,
            ],
        )?;
        let version = res["VersionId"]
            .as_str()
            .context("missing snapshot version")?;
        let tmp = tempfile::NamedTempFile::new()?;
        self.download(target, version, tmp.path())?;
        ensure!(
            bytes == fs::read(tmp.path())?,
            "snapshot verification failed"
        );
        eprintln!(
            "Verified encrypted backup version {}",
            serde_json::to_string(version)?
        );
        Ok(())
    }
}
#[test]
fn no_plaintext_or_unsafe_destinations() {
    let mut b = Backup {
        bucket: "recovery".into(),
        prefix: "snapshots".into(),
        endpoint: "https://example.org".into(),
    };
    b.validate().unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    assert!(
        b.upload("test", file.path())
            .unwrap_err()
            .to_string()
            .contains("unencrypted")
    );
    b.prefix = "../other".into();
    assert!(b.validate().is_err());
}
