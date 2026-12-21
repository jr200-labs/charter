//! Local bootstrap runs before the hosted service exists. Keep the record on
//! the operator's machine, even if a later step fails or setup is interrupted.
use super::*;
use std::{
    collections::BTreeMap,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub struct Audit {
    directory: PathBuf,
    log: fs::File,
    trace: String,
    target: String,
    start: Instant,
    sequence: u64,
    totals: BTreeMap<(&'static str, &'static str), (u64, f64)>,
}

impl Audit {
    pub fn open(home: &Path) -> Result<Self> {
        let trace = hash(&apps::nonce()?)[..32].to_owned();
        let directory = home.join(".charter/audit").join(&trace);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&directory)?;
        let log = fs::File::create_new(directory.join("events.jsonl"))?;
        eprintln!("Setup audit and metrics in {}", directory.display());
        Ok(Self {
            directory,
            log,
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
        let elapsed = start.elapsed();
        let root = step == "bootstrap";
        self.sequence += 1;
        let span = if root { 1 } else { self.sequence };
        let event = json!({
            "timestamp_ms": SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
            "trace_id":self.trace, "span_id":format!("{span:016x}"),
            "parent_span_id": (!root).then_some("0000000000000001"),
            "target":self.target,"step":step,"outcome":outcome,
            "duration_us":elapsed.as_micros()
        });
        writeln!(self.log, "{event}")?;
        self.log.sync_data()?;
        if outcome == "started" {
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
        tmp.persist(self.directory.join("metrics.prom"))?;
        Ok(())
    }

    pub fn measure<T>(&mut self, step: &'static str, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let start = Instant::now();
        let result = f();
        self.record(
            step,
            if result.is_ok() { "success" } else { "error" },
            start,
        )?;
        result
    }

    pub fn finish(&mut self, result: &Result<Value>) -> Result<()> {
        let status = match result {
            Err(_) => "error",
            Ok(v) if v.get("pending").is_some() => "pending",
            Ok(_) => "success",
        };
        self.record("bootstrap", status, self.start)
    }
}

#[test]
fn audit_correlates_retries_without_recording_error_details() {
    let dir = tempfile::tempdir().unwrap();
    let mut audit = Audit::open(dir.path()).unwrap();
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
