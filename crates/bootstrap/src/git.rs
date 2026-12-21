use super::*;
fn api(path: &str, body: Option<Value>) -> Result<Value> {
    let mut args = vec!["api", path];
    if body.is_some() {
        args.extend(["--input", "-"])
    }
    let stdin = body.map(|v| v.to_string());
    Ok(serde_json::from_slice(&command(
        "gh",
        &args,
        stdin.as_deref().map(str::as_bytes),
    )?)?)
}
pub fn revision(c: &Config) -> Result<String> {
    let data = api(
        &format!("repos/{}/commits/{}", c.repository, c.branch),
        None,
    )?;
    Ok(data["sha"].as_str().context("missing revision")?.into())
}
pub fn read(repo: &str, path: &str, revision: Option<&str>) -> Result<Vec<u8>> {
    let mut url = format!("repos/{repo}/contents/{path}");
    if let Some(rev) = revision {
        url.push_str(&format!("?ref={rev}"))
    }
    command(
        "gh",
        &["api", "-H", "Accept: application/vnd.github.raw+json", &url],
        None,
    )
}
fn patch(raw: &[u8], name: &str, report: &Value) -> Result<Value> {
    let mut doc: Value = serde_yaml_ng::from_slice(raw)?;
    let app = &mut doc["applications"][name];
    ensure!(
        app["app_id"].is_null() || app["app_id"] == report["app_id"],
        "different app"
    );
    app["app_id"] = report["app_id"].clone();
    app["client_id"] = report["client_id"].clone();
    for i in report["installations"]
        .as_array()
        .context("installations")?
    {
        let org = i["organisation"].as_str().context("org")?;
        ensure!(
            doc["applications"][name]["installations"][org].is_object(),
            "unexpected organisation"
        );
        for field in [
            &doc["applications"][name]["installations"][org]["installation_id"],
            &doc["organisations"][org]["installation_id"],
        ] {
            ensure!(
                field.is_null() || field == &i["installation_id"],
                "installation changed"
            );
        }
        doc["applications"][name]["installations"][org]["installation_id"] =
            i["installation_id"].clone();
        doc["organisations"][org]["installation_id"] = i["installation_id"].clone();
    }
    Ok(doc)
}
fn pretty(v: &Value) -> Result<String> {
    Ok(serde_json::to_string_pretty(v)? + "\n")
}
pub fn propose(c: &Config, rev: &str, raw: &[u8], name: &str, report: &Value) -> Result<String> {
    let content = pretty(&patch(raw, name, report)?)?;
    let policy = Policy::parse(content.as_bytes())?;
    let branch = format!("feat/charter-{}-{}", name, report["app_id"]);
    let base = format!("repos/{}", c.repository);
    let url = format!(
        "{base}/pulls?state=open&head={}:{}&base={}",
        c.repository.split('/').next().unwrap(),
        branch,
        c.branch
    );
    if let Some(pr) = api(&url, None)?
        .as_array()
        .context("pull requests")?
        .first()
    {
        return Ok(pr["html_url"].as_str().context("pull request URL")?.into());
    }
    let mut files = vec![json!({"path":c.policy,"contents":STANDARD.encode(content.as_bytes())})];
    if let Some(i) = &c.inventory {
        files.push(
            json!({"path":i.path,"contents":STANDARD.encode(pretty(&policy.inventory(&i.org)?)?)}),
        );
    }
    ensure!(revision(c)? == rev, "base changed, resume to review");
    let refs = api(&format!("{base}/git/matching-refs/heads/{branch}"), None)?;
    let reference = format!("refs/heads/{branch}");
    let existing = refs
        .as_array()
        .context("branches")?
        .iter()
        .find(|v| v["ref"] == reference);
    if existing.is_none() {
        api(
            &format!("{base}/git/refs"),
            Some(json!({"ref":reference,"sha":rev})),
        )?;
    }
    let title = "feat: record verified GitHub App installations";
    if existing.is_none_or(|r| r["object"]["sha"] == rev) {
        let payload = json!({"query":"mutation($input:CreateCommitOnBranchInput!){createCommitOnBranch(input:$input){commit{oid}}}","variables":{"input":{"branch":{"repositoryNameWithOwner":c.repository,"branchName":branch},"expectedHeadOid":rev,"message":{"headline":title},"fileChanges":{"additions":files}}}});
        let result = api("graphql", Some(payload))?;
        ensure!(
            result["data"]["createCommitOnBranch"]["commit"]["oid"].is_string(),
            "commit failed"
        );
    } else {
        let sha = existing.unwrap()["object"]["sha"]
            .as_str()
            .context("branch revision")?;
        let comparison = api(&format!("{base}/compare/{rev}...{sha}"), None)?;
        let changed = comparison["files"].as_array().context("changed files")?;
        ensure!(
            !changed.is_empty() && changed.len() <= files.len(),
            "branch conflict"
        );
        for change in changed {
            let file = files
                .iter()
                .find(|f| f["path"] == change["filename"])
                .context("unrelated changes")?;
            ensure!(
                STANDARD.encode(read(
                    &c.repository,
                    file["path"].as_str().unwrap(),
                    Some(sha)
                )?) == file["contents"],
                "branch changed"
            );
        }
    }
    let pr = api(
        &format!("{base}/pulls"),
        Some(
            json!({"title":title,"head":branch,"base":c.branch,"body":"Record verified public application and installation IDs. Review the configured organisations and grants before merging. No credentials are included."}),
        ),
    )?;
    Ok(pr["html_url"].as_str().context("pull request URL")?.into())
}
pub fn wait(c: &Config, name: &str, report: &Value) -> Result<bool> {
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_secs(15));
        let raw = read(&c.repository, &c.policy, Some(&revision(c)?))?;
        if patch(&raw, name, report)? == serde_yaml_ng::from_slice::<Value>(&raw)? {
            return Ok(true);
        }
    }
    Ok(false)
}
#[test]
fn refuse_unlisted_target_and_preserve_other_settings() {
    let raw = include_bytes!("../../../examples/apps.yaml");
    let mut report = json!({"app_id":1,"client_id":"example","installations":[{"organisation":"unknown","installation_id":2}]});
    assert!(patch(raw, "example-governor", &report).is_err());
    report["installations"][0]["organisation"] = json!("example");
    let updated = patch(raw, "example-governor", &report).unwrap();
    assert_eq!(updated["organisations"]["example"]["installation_id"], 2);
    assert_eq!(
        patch(
            &serde_json::to_vec(&updated).unwrap(),
            "example-governor",
            &report
        )
        .unwrap(),
        updated
    );
}
