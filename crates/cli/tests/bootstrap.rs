#![cfg(unix)]
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
#[test]
fn review_and_resume_without_mutating_the_cluster() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (name, script) in [
        (
            "gh",
            r#"case "$*" in
            "api repos/example/operations/commits/main") echo '{"sha":"abcdef"}';;
            *contents/examples/declarations.yaml?ref=abcdef) cat policy;;
            *contents/examples/registrations.lock.json?ref=abcdef) echo '{}';;
            *contents/bootstrap/charter.yaml) cat config;;
            *) exit 1;;
        esac"#,
        ),
        (
            "kubectl",
            r#"case "$*" in
            "--context example -n default get namespace kube-system "*) echo '{"metadata":{"uid":"test-cluster"}}';;
            "--context example -n "*" get "*) exit 0;;
            *) exit 1;;
        esac"#,
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(
        root.join("config"),
        include_bytes!("../../../examples/bootstrap.yaml"),
    )
    .unwrap();
    fs::write(
        root.join("policy"),
        include_bytes!("../../../examples/declarations.yaml"),
    )
    .unwrap();
    let run = |action: &str, ctx: &str| {
        Command::new(env!("CARGO_BIN_EXE_charter"))
            .current_dir(root)
            .env("HOME", root)
            .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
            .args([
                "bootstrap",
                action,
                "--repo",
                "example/operations",
                "--context",
                ctx,
                "--non-interactive",
            ])
            .output()
            .unwrap()
    };
    for action in ["plan", "status"] {
        let out = run(action, "example");
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(plan["cluster"]["uid"], "test-cluster");
        assert_eq!(plan["application"], "example-governor");
    }
    assert!(!run("init", "wrong").status.success());
    assert_eq!(run("init", "example").status.code(), Some(3));
    let audits = fs::read_dir(root.join(".charter/audit")).unwrap();
    let mut outcomes = Vec::new();
    for audit in audits {
        let path = audit.unwrap().path();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        let readable = fs::read_to_string(path.join("setup.log")).unwrap();
        assert_eq!(
            readable.lines().next().unwrap(),
            format!("Charter v{}", charter_core::version())
        );
        let log = fs::read_to_string(path.join("events.jsonl")).unwrap();
        assert!(!log.contains("example-governor"));
        assert!(!log.contains("test-cluster"));
        let last: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(last["version"], charter_core::version());
        outcomes.push(last["outcome"].as_str().unwrap().to_owned());
        let operations = fs::read_to_string(path.join("operations.jsonl")).unwrap();
        assert!(!operations.contains("example-governor"));
        assert!(!operations.contains("test-cluster"));
        let event: serde_json::Value =
            serde_json::from_str(operations.lines().next().unwrap()).unwrap();
        assert_eq!(event["trace_id"], last["trace_id"]);
        assert_eq!(event["version"], charter_core::version());
        assert_eq!(event["parent_span_id"], "0000000000000002");
        let metrics = fs::read_to_string(path.join("metrics.prom")).unwrap();
        assert!(metrics.contains("charter_operations_total{operation=\"github_cli\""));
    }
    outcomes.sort();
    assert_eq!(outcomes, ["error", "pending", "success", "success"]);
    // Only the audit directory was added. No recovery files or locks.
    assert_eq!(fs::read_dir(root).unwrap().count(), 5);
}
