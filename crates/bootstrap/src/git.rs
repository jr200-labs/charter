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
fn outputs(c: &Config, raw: &[u8], lock: &[u8], name: &str, report: &Value) -> Result<Vec<Value>> {
    let doc: Value = serde_yaml_ng::from_slice(raw)?;
    let key = doc["applications"]
        .as_object()
        .context("applications")?
        .iter()
        .find(|(_, v)| v["slug"] == name)
        .context("unknown app")?
        .0;
    let mut ids: render::Lock = serde_json::from_slice(lock)?;
    let mut binding = render::Binding {
        slug: name.into(),
        owner: doc["applications"][key]["owner"]
            .as_str()
            .context("owner")?
            .into(),
        app_id: report["app_id"].as_u64().context("app id")?,
        client_id: Some(report["client_id"].as_str().context("client id")?.into()),
        owner_id: Some(report["owner_id"].as_u64().context("owner id")?),
        installations: Default::default(),
        accounts: Default::default(),
    };
    for row in report["installations"]
        .as_array()
        .context("installations")?
    {
        let org = row["organisation"]
            .as_str()
            .context("organisation")?
            .to_owned();
        binding.accounts.insert(
            org.clone(),
            row["account_id"].as_u64().context("account id")?,
        );
        ensure!(
            binding
                .installations
                .insert(
                    org,
                    row["installation_id"].as_u64().context("installation id")?
                )
                .is_none(),
            "duplicate installation"
        );
    }
    ensure!(
        binding.installations.len()
            == doc["applications"][key]["installations"]
                .as_object()
                .context("targets")?
                .len(),
        "incomplete installations"
    );
    if let Some(old) = ids.get(key) {
        ensure!(
            old.app_id == binding.app_id
                && old.slug == name
                && old.owner == binding.owner
                && old
                    .client_id
                    .as_ref()
                    .is_none_or(|id| Some(id) == binding.client_id.as_ref())
                && old.owner_id.is_none_or(|id| Some(id) == binding.owner_id)
                && old
                    .installations
                    .iter()
                    .all(|(org, id)| binding.installations.get(org) == Some(id))
                && old
                    .accounts
                    .iter()
                    .all(|(org, id)| binding.accounts.get(org) == Some(id)),
            "registration changed"
        );
    }
    ids.insert(key.clone(), binding);
    let lock = pretty(&serde_json::to_value(ids)?)?;
    let runtime = pretty(&render(raw, lock.as_bytes())?)?;
    let policy = Policy::parse(runtime.as_bytes())?;
    let mut files = vec![
        json!({"path":c.registrations,"contents":STANDARD.encode(lock)}),
        json!({"path":c.runtime_policy,"contents":STANDARD.encode(runtime)}),
    ];
    for i in &c.inventories {
        files.push(
            json!({"path":i.path,"contents":STANDARD.encode(pretty(&policy.inventory(&i.org)?)?)}),
        );
    }
    Ok(files)
}
fn matches(c: &Config, sha: &str, files: &[Value]) -> Result<bool> {
    for file in files {
        if STANDARD.encode(read(
            &c.repository,
            file["path"].as_str().context("output path")?,
            Some(sha),
        )?) != file["contents"]
        {
            return Ok(false);
        }
    }
    Ok(true)
}
fn pretty(v: &Value) -> Result<String> {
    Ok(serde_json::to_string_pretty(v)? + "\n")
}
pub fn propose(
    c: &Config,
    rev: &str,
    raw: &[u8],
    lock: &[u8],
    name: &str,
    report: &Value,
) -> Result<String> {
    let files = outputs(c, raw, lock, name, report)?;
    let branch = format!("feat/charter-{}-{}", name, report["app_id"]);
    let base = format!("repos/{}", c.repository);
    let url = format!(
        "{base}/pulls?state=open&head={}:{}&base={}",
        c.repository.split('/').next().unwrap(),
        branch,
        c.branch
    );
    let open = api(&url, None)?;
    let pr = open.as_array().context("pull requests")?.first();
    ensure!(revision(c)? == rev, "base changed, resume to review");
    let refs = api(&format!("{base}/git/matching-refs/heads/{branch}"), None)?;
    let reference = format!("refs/heads/{branch}");
    let existing = refs
        .as_array()
        .context("branches")?
        .iter()
        .find(|v| v["ref"] == reference);
    if let Some(pr) = pr {
        ensure!(
            pr["base"]["sha"] == rev
                && pr["head"]["repo"]["full_name"] == c.repository
                && existing.is_some_and(
                    |r| r["object"]["sha"] == pr["head"]["sha"] && r["object"]["sha"] != rev
                ),
            "stale proposal"
        );
    }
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
            comparison["behind_by"] == 0
                && !changed.is_empty()
                && changed.len() <= files.len()
                && changed.iter().all(|v| matches!(
                    v["status"].as_str(),
                    Some("added" | "modified")
                ) && files.iter().any(|f| f["path"] == v["filename"]))
                && matches(c, sha, &files)?,
            "proposal differs from expected output"
        );
        if let Some(pr) = pr {
            return Ok(pr["html_url"].as_str().context("pull request URL")?.into());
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
pub fn verified(
    c: &Config,
    rev: &str,
    raw: &[u8],
    lock: &[u8],
    name: &str,
    report: &Value,
) -> Result<bool> {
    matches(c, rev, &outputs(c, raw, lock, name, report)?)
}
pub fn wait(c: &Config, raw: &[u8], lock: &[u8], name: &str, report: &Value) -> Result<bool> {
    let files = outputs(c, raw, lock, name, report)?;
    for _ in 0..40 {
        std::thread::sleep(std::time::Duration::from_secs(15));
        let rev = revision(c)?;
        ensure!(
            read(&c.repository, &c.policy, Some(&rev))? == raw,
            "declarations changed, review again"
        );
        if matches(c, &rev, &files)? {
            return Ok(true);
        }
    }
    Ok(false)
}
#[test]
fn bind_verified_targets_once() {
    let c: Config =
        serde_yaml_ng::from_slice(include_bytes!("../../../examples/bootstrap.yaml")).unwrap();
    let raw = include_bytes!("../../../examples/declarations.yaml");
    let mut report = json!({"owner_id":4,"app_id":1,"client_id":"example","installations":[{"organisation":"unknown","installation_id":2,"account_id":4}]});
    let build = |lock: &[u8], v: &Value| outputs(&c, raw, lock, "example-governor", v);
    assert!(build(b"{}", &report).is_err());
    report["installations"][0]["organisation"] = json!("example");
    let files = build(b"{}", &report).unwrap();
    let lock = STANDARD
        .decode(files[0]["contents"].as_str().unwrap())
        .unwrap();
    assert_eq!(files, build(&lock, &report).unwrap());
    report["installations"][0]["account_id"] = json!(7);
    assert!(build(&lock, &report).is_err());
}
