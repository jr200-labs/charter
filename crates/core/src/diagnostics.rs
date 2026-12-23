//! Structured diagnostics. Only explicitly classified details enter logs or run history.
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt,
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Debug)]
pub struct Failure {
    kind: &'static str,
    detail: String,
}
impl Failure {
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}
impl std::error::Error for Failure {}

pub fn detail(error: &anyhow::Error) -> Option<&Failure> {
    error.downcast_ref()
}

#[derive(Clone)]
struct Context {
    trace: String,
    span: String,
    file: Option<PathBuf>,
}
thread_local! {
    static ACTIVE: RefCell<Option<Context>> = const { RefCell::new(None) };
}
struct Restore(Option<Context>);
impl Drop for Restore {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.replace(self.0.take()));
    }
}

fn within<T>(context: Context, f: impl FnOnce() -> T) -> T {
    let _restore = Restore(ACTIVE.with(|active| active.replace(Some(context))));
    f()
}

pub fn local<T>(trace: &str, span: u64, file: PathBuf, f: impl FnOnce() -> T) -> T {
    within(
        Context {
            trace: trace.into(),
            span: format!("{span:016x}"),
            file: Some(file),
        },
        f,
    )
}

pub fn trace_id() -> Option<String> {
    ACTIVE.with(|active| active.borrow().as_ref().map(|c| c.trace.clone()))
}

type Totals = BTreeMap<(&'static str, &'static str), (u64, f64)>;
static TOTALS: LazyLock<Mutex<Totals>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));
// Bootstrap's audit spans use the lower half of this ID space.
static SEQUENCE: AtomicU64 = AtomicU64::new(1 << 63);

pub fn failure(error: &anyhow::Error) -> Value {
    match detail(error) {
        Some(safe) => json!({"kind":safe.kind,"detail":safe.detail}),
        None => json!({"kind":"operation_failed"}),
    }
}

pub fn observe<T>(
    operation: &'static str,
    target: Option<&str>,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let start = Instant::now();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let parent = ACTIVE.with(|active| active.borrow().clone());
    let context = Context {
        trace: parent.as_ref().map_or_else(
            || crate::hash(&(timestamp.as_nanos(), std::process::id(), sequence))[..32].into(),
            |p| p.trace.clone(),
        ),
        span: format!("{sequence:016x}"),
        file: parent.as_ref().and_then(|p| p.file.clone()),
    };
    let result = within(context.clone(), f);
    let elapsed = start.elapsed();
    let outcome = if result.is_ok() { "success" } else { "error" };
    if let Ok(mut totals) = TOTALS.lock() {
        let entry = totals.entry((operation, outcome)).or_default();
        entry.0 += 1;
        entry.1 += elapsed.as_secs_f64();
    }
    let event = json!({
        "timestamp_ms":timestamp.as_millis(), "version":crate::version(), "operation":operation,
        "target": if context.file.is_some() { None } else { target }, "outcome":outcome,
        "trace_id":context.trace, "span_id":context.span,
        "parent_span_id":parent.map(|p| p.span), "duration_us":elapsed.as_micros(),
        "failure":result.as_ref().err().map(failure),
    });
    if let Some(path) = context.file {
        if OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| {
                writeln!(file, "{event}")?;
                file.sync_data()
            })
            .is_err()
        {
            eprintln!("Could not write local diagnostic span. {event}");
        }
    } else {
        eprintln!("{event}");
    }
    result
}

pub fn metrics() -> String {
    use fmt::Write as _;
    let mut out = String::from(
        "# TYPE charter_operations_total counter\n# TYPE charter_operation_duration_seconds_total counter\n",
    );
    if let Ok(totals) = TOTALS.lock() {
        for ((operation, outcome), (count, seconds)) in totals.iter() {
            let labels = format!(r#"operation="{operation}",outcome="{outcome}""#);
            let _ = writeln!(out, "charter_operations_total{{{labels}}} {count}");
            let _ = writeln!(
                out,
                "charter_operation_duration_seconds_total{{{labels}}} {seconds}"
            );
        }
    }
    out
}

#[test]
fn private_error_text_is_never_classified() {
    let error = anyhow::anyhow!("https://example.invalid/callback?code=private");
    assert_eq!(failure(&error), json!({"kind":"operation_failed"}));
    let typed = anyhow::Error::new(Failure::new("missing_setting", "missing allow_auto_merge"))
        .context("potentially private context");
    assert_eq!(failure(&typed)["detail"], "missing allow_auto_merge");
}
