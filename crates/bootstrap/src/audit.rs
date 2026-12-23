//! Local bootstrap runs before the hosted service exists. Keep the record on
//! the operator's machine, even if a later step fails or setup is interrupted.
use super::*;
use charter_core::diagnostics;
use std::{
    collections::BTreeMap,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub struct Audit {
    directory: PathBuf,
    log: fs::File,
    readable: fs::File,
    action: String,
    trace: String,
    target: String,
    start: Instant,
    sequence: u64,
    totals: BTreeMap<(&'static str, &'static str), (u64, f64)>,
}

impl Audit {
    pub fn open(home: &Path, action: &Action) -> Result<Self> {
        let trace = hash(&apps::nonce()?)[..32].to_owned();
        let directory = home.join(".charter/audit").join(&trace);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&directory)?;
        let log = fs::File::create_new(directory.join("events.jsonl"))?;
        let mut readable = fs::File::create_new(directory.join("setup.log"))?;
        let version = charter_core::version();
        writeln!(readable, "Charter v{version}")?;
        readable.sync_data()?;
        eprintln!("Charter v{version}");
        eprintln!("Setup log: {}", directory.join("setup.log").display());
        Ok(Self {
            directory,
            log,
            readable,
            action: format!("{action:?}").to_ascii_lowercase(),
            trace,
            target: String::new(),
            start: Instant::now(),
            sequence: 1,
            totals: BTreeMap::new(),
        })
    }
    pub fn target(&mut self, target: &str) {
        self.target = target[..16].to_owned();
    }

    // Only fixed step names and bounded outcomes. Never record request bodies,
    // credentials, browser links, organisation names or error strings.
    pub fn record(
        &mut self,
        step: &'static str,
        outcome: &'static str,
        start: Instant,
    ) -> Result<()> {
        self.write(step, outcome, start, None)
    }

    fn write(
        &mut self,
        step: &'static str,
        outcome: &'static str,
        start: Instant,
        reason: Option<String>,
    ) -> Result<()> {
        let elapsed = start.elapsed();
        let root = step == "bootstrap";

        let span = if root { 1 } else { self.sequence + 1 };
        // Measured steps run serially. Pair each start and completion.
        if !root && outcome != "started" {
            self.sequence += 1;
        }
        let event = json!({
            "timestamp_ms": SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
            "action":self.action, "version":charter_core::version(), "reason":reason, "trace_id":self.trace, "span_id":format!("{span:016x}"),
            "parent_span_id": (!root).then_some("0000000000000001"),
            "target":self.target,"step":step,"outcome":outcome,
            "duration_us":elapsed.as_micros()
        });
        writeln!(self.log, "{event}")?;
        self.log.sync_data()?;
        let label = step.replace('_', " ");
        let detail = match (step, outcome) {
            ("variables", "missing") => "GitHub reports no access",
            ("variables", "read") => "GitHub reports read-only access",
            ("variables", "write") => "GitHub reports read and write access",
            ("variables", "matched") => "GitHub permission matches policy",
            ("variables", "waiting") => "Waiting for you to save the permission and check again",
            ("installations", "waiting" | "pending") => "Waiting for GitHub installations",
            ("review", "started") => "Waiting for approval in your browser",
            ("github_registration", "started") => "Waiting for GitHub App registration",
            _ => outcome,
        };
        let reason = reason.map(|r| format!(" ({r})")).unwrap_or_default();
        writeln!(
            self.readable,
            "+{:.3}s  {}  {label}  {detail}{reason}  [{:.3}s]",
            self.start.elapsed().as_secs_f64(),
            self.action,
            elapsed.as_secs_f64()
        )?;
        self.readable.sync_data()?;
        if matches!(outcome, "started" | "waiting") {
            return Ok(());
        }
        let (count, seconds) = self.totals.entry((step, outcome)).or_default();
        *count += 1;
        *seconds += elapsed.as_secs_f64();
        let mut tmp = tempfile::NamedTempFile::new_in(&self.directory)?;
        writeln!(
            tmp,
            "# TYPE charter_bootstrap_steps_total counter\n# TYPE charter_bootstrap_duration_seconds_total counter"
        )?;
        for ((step, outcome), (count, seconds)) in &self.totals {
            let labels = format!(r#"step="{step}",outcome="{outcome}""#);
            writeln!(tmp, "charter_bootstrap_steps_total{{{labels}}} {count}")?;
            writeln!(
                tmp,
                "charter_bootstrap_duration_seconds_total{{{labels}}} {seconds}"
            )?;
        }
        write!(tmp, "{}", diagnostics::metrics())?;
        tmp.persist(self.directory.join("metrics.prom"))?;
        Ok(())
    }

    pub fn measure<T>(&mut self, step: &'static str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let start = Instant::now();
        self.record(step, "started", start)?;
        let result = diagnostics::local(
            &self.trace,
            self.sequence + 1,
            self.directory.join("operations.jsonl"),
            f,
        );
        self.write(
            step,
            if result.is_ok() { "success" } else { "error" },
            start,
            result.as_ref().err().map(reason),
        )?;
        result
    }

    pub fn run(&mut self, f: impl FnOnce(&mut Self) -> Result<Value>) -> Result<Value> {
        let trace = self.trace.clone();
        let path = self.directory.join("operations.jsonl");
        diagnostics::local(&trace, 1, path, || f(self))
    }

    pub fn finish(&mut self, result: &Result<Value>) -> Result<()> {
        let status = match result {
            Err(_) => "error",
            Ok(v) if v.get("pending").is_some() => "pending",
            Ok(_) => "success",
        };
        self.write(
            "bootstrap",
            status,
            self.start,
            result.as_ref().err().map(reason),
        )
    }
}

#[test]
fn audit_correlates_retries_without_recording_error_details() {
    let dir = tempfile::tempdir().unwrap();
    let mut audit = Audit::open(dir.path(), &Action::Init).unwrap();
    for _ in 0..2 {
        audit
            .record("variables", "missing", Instant::now())
            .unwrap();
    }
    audit
        .finish(&Err(anyhow::anyhow!("sensitive URL")))
        .unwrap();
    let lines = fs::read_to_string(audit.directory.join("events.jsonl")).unwrap();
    assert!(!lines.contains("sensitive"));
    let events: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events[0]["trace_id"], events[2]["trace_id"]);
    assert_eq!(events[0]["parent_span_id"], events[2]["span_id"]);
    assert_ne!(events[0]["span_id"], events[1]["span_id"]);
    let metrics = fs::read_to_string(audit.directory.join("metrics.prom")).unwrap();
    assert!(
        metrics.contains(r#"charter_bootstrap_steps_total{step="variables",outcome="missing"} 2"#)
    );
    assert!(metrics.contains(r#"step="bootstrap",outcome="error"} 1"#));
}

// Classify failures without copying arbitrary error text, paths or request URLs.
fn reason(error: &anyhow::Error) -> String {
    if let Some(safe) = diagnostics::detail(error) {
        return safe.to_string();
    }
    if let Some(err) = error.downcast_ref::<reqwest::Error>() {
        if let Some(status) = err.status() {
            return format!("HTTP {}", status.as_u16());
        }
        if err.is_timeout() {
            return "request timed out".into();
        }
        return "network request failed".into();
    }
    if let Some(err) = error.downcast_ref::<std::io::Error>() {
        return format!("I/O {:?}", err.kind());
    }
    if error.is::<serde_yaml_ng::Error>() {
        return "invalid configuration".into();
    }
    match error.to_string().as_str() {
        "approval expired" => "approval expired",
        "cluster context mismatch" => "cluster context mismatch",
        "another setup is in progress" => "another setup is in progress",
        "supply the original CHARTER_RECOVERY_KEY_FILE" => "missing recovery key",
        _ => "see terminal for details",
    }
    .into()
}

#[test]
fn interrupted_steps_are_visible_and_sensitive_details_stay_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut audit = Audit::open(dir.path(), &Action::Init).unwrap();
    let path = audit.directory.join("setup.log");
    let result: Result<()> = audit.measure("registry_connect", || {
        let partial = fs::read_to_string(&path)?;
        assert!(partial.contains("init  registry connect  started"));
        assert!(!partial.contains("error"));
        Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "sensitive-path").into())
    });
    assert!(result.is_err());
    let log = fs::read_to_string(path).unwrap();
    assert!(log.contains("registry connect  error (I/O PermissionDenied)"));
    let json = fs::read_to_string(audit.directory.join("events.jsonl")).unwrap();
    assert!(!log.contains("sensitive-path") && !json.contains("sensitive-path"));
    let rows: Vec<Value> = json
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows[0]["span_id"], rows[1]["span_id"]);
    let metrics = fs::read_to_string(audit.directory.join("metrics.prom")).unwrap();
    assert!(!metrics.contains("started"));
}
