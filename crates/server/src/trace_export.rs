//! Optional bounded OTLP/HTTP export. Collector outages do not block Charter.
use charter_core::diagnostics;
use serde_json::{Value, json};
use std::{
    env,
    fmt::Write,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

static SENT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);

pub fn start() {
    let Ok(endpoint) = env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") else {
        return;
    };
    if !endpoint.is_empty() {
        start_at(endpoint);
    }
}

fn start_at(endpoint: String) {
    let (sender, receiver) = mpsc::sync_channel::<Value>(256);
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build();
    let Ok(client) = client else {
        eprintln!(
            r#"{{"operation":"trace_export","outcome":"error","failure":{{"kind":"client_setup"}}}}"#
        );
        FAILED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if diagnostics::install_trace_export(sender).is_err() {
        return;
    }
    thread::spawn(move || {
        while let Ok(first) = receiver.recv() {
            let spans: Vec<_> = std::iter::once(first)
                .chain(receiver.try_iter().take(31))
                .collect();
            let count = spans.len() as u64;
            let body = json!({"resourceSpans":[{
                "resource":{"attributes":[{"key":"service.name","value":{"stringValue":"charter"}}]},
                "scopeSpans":[{"scope":{"name":"charter"},"spans":spans}]
            }]});
            let result = client.post(&endpoint).json(&body).send();
            let failure = match result {
                Ok(response) if response.status().is_success() => None,
                Ok(response) => {
                    Some(json!({"kind":"http_status","status":response.status().as_u16()}))
                }
                Err(error) => Some(diagnostics::failure(
                    &charter_github::transport(error).into(),
                )),
            };
            if let Some(failure) = failure {
                FAILED.fetch_add(count, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    json!({"operation":"trace_export","outcome":"error","spans":count,"failure":failure})
                );
            } else {
                SENT.fetch_add(count, Ordering::Relaxed);
            }
        }
    });
}

pub fn metrics() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# TYPE charter_trace_exported_spans_total counter");
    for (outcome, counter) in [("success", &SENT), ("error", &FAILED)] {
        let _ = writeln!(
            out,
            "charter_trace_exported_spans_total{{outcome=\"{outcome}\"}} {}",
            counter.load(Ordering::Relaxed),
        );
    }
    out
}

#[test]
fn exporter_sends_correlated_otlp_spans() {
    let collector = tiny_http::Server::http("127.0.0.1:0").unwrap();
    start_at(format!("http://{}/v1/traces", collector.server_addr()));
    diagnostics::with_traceparent(
        Some("00-11111111111111111111111111111111-2222222222222222-01"),
        || diagnostics::observe("fixture_apply", Some("fixture"), || Ok(())),
    )
    .unwrap();
    let mut request = collector
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!(request.url(), "/v1/traces");
    let body: Value = serde_json::from_reader(request.as_reader()).unwrap();
    let span = &body["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["name"], "fixture_apply");
    assert_eq!(span["traceId"], "11111111111111111111111111111111");
    assert_eq!(span["parentSpanId"], "2222222222222222");
    assert_eq!(span["status"]["code"], 1);
    request
        .respond(tiny_http::Response::from_string("{}"))
        .unwrap();
}
