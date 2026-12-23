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
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc::SyncSender,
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

const BUCKETS: [f64; 9] = [0.01, 0.05, 0.1, 0.5, 1., 5., 15., 45., 120.];
#[derive(Default)]
struct Latency {
    count: u64,
    seconds: f64,
    buckets: [u64; BUCKETS.len()],
}
type Totals = BTreeMap<(&'static str, &'static str), Latency>;
static FAILURES: LazyLock<Mutex<BTreeMap<(&'static str, &'static str), u64>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
static TRACE_EXPORT: OnceLock<SyncSender<Value>> = OnceLock::new();
static TRACE_DROPPED: AtomicU64 = AtomicU64::new(0);

pub fn install_trace_export(sender: SyncSender<Value>) -> Result<()> {
    TRACE_EXPORT
        .set(sender)
        .map_err(|_| anyhow::anyhow!("trace exporter already installed"))
}

pub fn traceparent() -> Option<String> {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .map(|c| format!("00-{}-{}-01", c.trace, c.span))
    })
}

pub fn with_traceparent<T>(header: Option<&str>, f: impl FnOnce() -> T) -> T {
    let parent = header.and_then(|header| {
        let mut parts = header.split('-');
        let (version, trace, span, flags) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let valid = |value: &str, len| {
            value.len() == len
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        (version == "00"
            && parts.next().is_none()
            && valid(trace, 32)
            && trace != "00000000000000000000000000000000"
            && valid(span, 16)
            && span != "0000000000000000"
            && valid(flags, 2))
        .then(|| Context {
            trace: trace.into(),
            span: span.into(),
            file: None,
        })
    });
    match parent {
        Some(parent) => within(parent, f),
        None => f(),
    }
}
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
        entry.count += 1;
        let seconds = elapsed.as_secs_f64();
        entry.seconds += seconds;
        for (bucket, limit) in entry.buckets.iter_mut().zip(BUCKETS) {
            *bucket += u64::from(seconds <= limit);
        }
    }
    if let Err(error) = &result
        && let Ok(mut failures) = FAILURES.lock()
    {
        let kind = detail(error).map_or("operation_failed", |failure| failure.kind);
        *failures.entry((operation, kind)).or_default() += 1;
    }
    if context.file.is_none()
        && operation != "health"
        && let Some(sender) = TRACE_EXPORT.get()
    {
        let mut attributes = vec![json!({"key":"charter.outcome","value":{"stringValue":outcome}})];
        if let Some(target) = target {
            attributes.push(json!({"key":"charter.target","value":{"stringValue":target}}));
        }
        if let Err(error) = &result {
            let kind = detail(error).map_or("operation_failed", |failure| failure.kind);
            attributes.push(json!({"key":"error.type","value":{"stringValue":kind}}));
        }
        let nanos = timestamp.as_nanos();
        let mut span = json!({
            "traceId": context.trace, "spanId": context.span, "name": operation,
            "startTimeUnixNano": nanos.to_string(),
            "endTimeUnixNano": (nanos + elapsed.as_nanos()).to_string(),
            "attributes": attributes, "status": {"code": if result.is_ok() { 1 } else { 2 }},
        });
        if let Some(parent) = &parent {
            span["parentSpanId"] = json!(parent.span);
        }
        if sender.try_send(span).is_err() {
            TRACE_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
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
        "# TYPE charter_operations_total counter\n# TYPE charter_operation_duration_seconds_total counter\n# TYPE charter_operation_duration_seconds histogram\n# TYPE charter_operation_failures_total counter\n# TYPE charter_trace_spans_dropped_total counter\n",
    );
    if let Ok(totals) = TOTALS.lock() {
        for ((operation, outcome), latency) in totals.iter() {
            let Latency {
                count,
                seconds,
                buckets,
            } = latency;
            let labels = format!(r#"operation="{operation}",outcome="{outcome}""#);
            let _ = writeln!(out, "charter_operations_total{{{labels}}} {count}");
            let _ = writeln!(
                out,
                "charter_operation_duration_seconds_total{{{labels}}} {seconds}"
            );
            for (limit, count) in BUCKETS.into_iter().zip(buckets) {
                let _ = writeln!(
                    out,
                    "charter_operation_duration_seconds_bucket{{{labels},le=\"{limit}\"}} {count}"
                );
            }
            let _ = writeln!(
                out,
                "charter_operation_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {count}"
            );
            let _ = writeln!(
                out,
                "charter_operation_duration_seconds_count{{{labels}}} {count}"
            );
            let _ = writeln!(
                out,
                "charter_operation_duration_seconds_sum{{{labels}}} {seconds}"
            );
        }
    }
    if let Ok(failures) = FAILURES.lock() {
        for ((operation, kind), count) in failures.iter() {
            let _ = writeln!(
                out,
                "charter_operation_failures_total{{operation=\"{operation}\",kind=\"{kind}\"}} {count}"
            );
        }
    }
    let _ = writeln!(
        out,
        "charter_trace_spans_dropped_total {}",
        TRACE_DROPPED.load(Ordering::Relaxed)
    );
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

#[test]
fn traces_join_only_valid_parents_and_metrics_keep_failure_classes() {
    let expected = "11111111111111111111111111111111";
    let incoming = "00-11111111111111111111111111111111-2222222222222222-01";
    with_traceparent(Some(incoming), || {
        observe(
            "fixture_preflight",
            Some("fixture-repository"),
            || -> Result<()> {
                assert_eq!(trace_id().as_deref(), Some(expected));
                Err(Failure::new("fixture_stale", "An approved test plan changed").into())
            },
        )
    })
    .unwrap_err();
    with_traceparent(
        Some("00-00000000000000000000000000000000-2222222222222222-01"),
        || {
            assert!(trace_id().is_none());
        },
    );
    let metrics = metrics();
    assert!(metrics.contains(
        r#"charter_operation_failures_total{operation="fixture_preflight",kind="fixture_stale"} 1"#
    ));
    assert!(metrics.contains(r#"charter_operation_duration_seconds_bucket{operation="fixture_preflight",outcome="error",le="+Inf"} 1"#));
    assert!(!metrics.contains("fixture-repository"));
    assert!(!metrics.contains(expected));
}
