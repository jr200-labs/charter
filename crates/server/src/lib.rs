pub mod bootstrap;
use anyhow::{Context, Result, ensure};
use charter_core::{Policy, diagnostics};
use charter_github::Github;
use charter_runtime::apps;
use charter_runtime::{ApplyClients, apply, now, public, scan, store::Store};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    collections::VecDeque,
    env, fs,
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tiny_http::{Header, Request, Response, Server};
mod trace_export;
fn verify(secret: &[u8], body: &[u8], sig: &str) -> bool {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    m.update(body);
    sig.strip_prefix("sha256=")
        .and_then(|s| hex::decode(s).ok())
        .is_some_and(|s| m.verify_slice(&s).is_ok())
}
fn header(r: &Request, name: &'static str) -> String {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.to_string())
        .unwrap_or_default()
}
fn secret(k: &str) -> Result<String> {
    let v = fs::read_to_string(env::var(k)?)?.trim().to_owned();
    ensure!(v.len() >= 32, "short secret");
    Ok(v)
}
fn writes() -> bool {
    env::var("CHARTER_MODE").as_deref() == Ok("enforce")
}
fn approval_identity(token: &str, read: &str) -> bool {
    secret("CHARTER_APPROVAL_FILE").is_ok_and(|v| v != read && token == format!("Bearer {v}"))
}

fn handle(r: &mut Request, p: &Policy, s: &mut Store) -> Result<Value> {
    let method = r.method().to_string();
    let path = r.url().to_owned();
    if path == "/healthz" {
        return Ok(json!({"ok":true}));
    }
    let mut buf = vec![];
    r.as_reader().take(1048577).read_to_end(&mut buf)?;
    ensure!(buf.len() <= 1048576, "too large");
    if path == "/webhook" && method == "POST" {
        ensure!(
            verify(
                secret("CHARTER_WEBHOOK_FILE")?.as_bytes(),
                &buf,
                &header(r, "X-Hub-Signature-256")
            ),
            "signature"
        );
        let v: Value = serde_json::from_slice(&buf)?;
        let installation = v["installation"]["id"].as_u64().context("installation")?;
        let app = p.controller_app.as_ref().context("controller required")?;
        let (org, _) = p.applications[app]
            .installations
            .iter()
            .find(|(_, o)| o.installation_id == Some(installation))
            .context("unknown installation")?;
        let d = header(r, "X-GitHub-Delivery");
        ensure!(!d.is_empty(), "delivery");
        s.enqueue(org, Some(&d), 0)?;
        return Ok(json!({"queued":true}));
    }
    if method == "GET"
        && let Some(q) = path.strip_prefix("/registration/callback?")
    {
        let (state, code) = bootstrap::callback(q)?;
        let (url, key) = registration_config()?;
        let name = s.claim(&state, &charter_core::hash(&(p, url, &key)))?;
        let a = p.applications.get(&name).context("unknown application")?;
        let bundle = apps::convert(a, &name, &code, &apps::recipient(&key)?)?;
        s.save_bundle(&name, &bundle)?;
        if let Some((url, access)) = a.variables_step(&name) {
            // Connect retries the saved bundle after the owner grants access.
            return Ok(
                json!({"message":format!("Registration saved. Set Repository permissions → Variables to {access} at {url} and save before installing. Then verify access in the dashboard."),"settings_url":url}),
            );
        }
        apps::hosted(&name, apps::register(&bundle))?;
        s.delivered(&name)?;
        s.record(&a.owner, "registered", &json!({"application":name}))?;
        return Ok(
            json!({"message":"Registration saved. Return to the dashboard to install the app and verify access."}),
        );
    }
    let token = header(r, "Authorization");
    let read = secret("CHARTER_READ_FILE")?;
    let admin = approval_identity(&token, &read);
    if method == "POST" && matches!(path.as_str(), "/v1/register" | "/v1/connect") {
        let reg = secret("CHARTER_REGISTRATION_FILE")?;
        ensure!(
            reg != read && !admin && token == format!("Bearer {reg}"),
            "registration credential required"
        );
        let body: Value = serde_json::from_slice(&buf)?;
        let name = body["name"].as_str().context("name")?;
        let a = p.applications.get(name).context("unknown application")?;
        if path == "/v1/connect" {
            ensure!(!a.external, "external application");
            if let Ok(bundle) = s.bundle(name) {
                apps::hosted(name, apps::register(&bundle))?;
                s.delivered(name)?;
            }
            let result = apps::hosted(name, json!({"action":"refresh"}))?;
            ensure!(
                a.app_id.is_none_or(|id| result["app_id"] == id),
                "wrong app"
            );
            for (org, target) in &a.installations {
                ensure!(
                    result["installations"][org]
                        .as_u64()
                        .is_some_and(|id| target
                            .installation_id
                            .is_none_or(|expected| expected == id)),
                    "installation missing or changed"
                );
                s.enqueue(org, None, 0)?;
            }
            return Ok(json!({"verified":true,"installations":result["installations"]}));
        }
        ensure!(
            !a.external && a.app_id.is_none(),
            "already registered or external"
        );
        let status = apps::hosted(name, json!({"action":"status"}))?;
        ensure!(
            status["registered"] == false && status["revoked"] != true,
            "registration unavailable"
        );
        let (url, key) = registration_config()?;
        let _ = apps::recipient(&key)?;
        let _ = a.manifest(name, &url)?;
        let state = s.begin(name, &charter_core::hash(&(p, &url, &key)))?;
        return apps::registration(a, name, &url, &state);
    }
    ensure!(admin || token == format!("Bearer {read}"), "authentication");
    if path == "/v1/organisations" && method == "GET" {
        return Ok(json!(p.organisations.keys().collect::<Vec<_>>()));
    }
    let (org, action) = path
        .strip_prefix("/v1/")
        .and_then(|x| x.split_once('/'))
        .context("path")?;
    ensure!(p.organisations.contains_key(org), "scope");
    match (method.as_str(), action) {
        ("GET", "applications") => {
            let mut rows = vec![];
            for (name, a) in &p.applications {
                if let Some(i) = a.installations.get(org) {
                    let status =
                        if a.app_id.is_none() && !a.external && registration_config().is_ok() {
                            apps::hosted(name, json!({"action":"status"}))
                                .ok()
                                .filter(|v| v["revoked"] != true)
                        } else {
                            None
                        };
                    rows.push(json!({"name":name,"owner":a.owner,"app_id":a.app_id,"installation_id":i.installation_id,"external":a.external,"consumers":i.consumers,"permissions":a.permissions,"repositories":i.repositories,"install_url":a.install_url(name),"registered":s.bundle(name).is_ok()||status.as_ref().is_some_and(|v|v["registered"]==true),"can_register":status.is_some()&&(org==a.owner||!a.installations.contains_key(&a.owner))}));
                }
            }
            Ok(json!(rows))
        }
        ("GET", "runs") => s.history(org),
        ("POST", "refresh") => {
            s.enqueue(org, None, 0)?;
            Ok(json!({"queued":true}))
        }
        ("GET", "plan") => {
            let runs = s.history(org)?;
            let latest = &runs[0];
            ensure!(
                latest["status"] == "scanned"
                    && latest["time"].as_u64().unwrap_or(0) + 3600 > now(),
                diagnostics::Failure::new(
                    "refresh_required",
                    "No recent successful scan is available"
                )
            );
            let plan = &latest["data"];
            ensure!(
                plan["policy"] == charter_core::hash(p),
                diagnostics::Failure::new("policy_changed", "Policy changed since the last scan")
            );
            let approval = s.issue(org, plan["id"].as_str().context("id")?)?;
            Ok(json!({"plan":plan,"approval":approval}))
        }
        ("POST", "apply" | "cancel") if admin => {
            let v: Value = serde_json::from_slice(&buf)?;
            let id = v["id"].as_str().ok_or_else(|| {
                diagnostics::Failure::new("missing_plan", "Approval request lacks a plan ID")
            })?;
            let ticket = v["ticket"].as_str().ok_or_else(|| {
                diagnostics::Failure::new("missing_ticket", "Approval request lacks a plan ticket")
            })?;
            let cancel = action == "cancel";
            ensure!(
                cancel || writes(),
                diagnostics::Failure::new("writes_disabled", "Charter is in observe mode")
            );
            let until = s
                .consume(org, id, ticket, cancel)?
                .min(v["expires"].as_u64().unwrap_or(u64::MAX));
            s.record(
                org,
                if cancel { "cancelled" } else { "approved" },
                &json!({"id":id,"approval":v["approval"]}),
            )?;
            if cancel {
                return Ok(json!({"cancelled":true}));
            }
            s.enqueue(org, None, 0)?;
            let res = (|| {
                let audit = Github::connect(org, p, false)?;
                let writer = Github::connect(org, p, true)?;
                charter_runtime::apply_until(
                    ApplyClients {
                        audit: &audit,
                        writer: &writer,
                    },
                    p,
                    org,
                    None,
                    id,
                    false,
                    until,
                )
            })();
            s.record_apply(org, id, false, &res)?;
            Ok(public(&res?))
        }
        ("POST", "apply" | "cancel") => Err(diagnostics::Failure::new(
            "approval_identity_required",
            "This action requires the Charter approval identity",
        )
        .into()),
        _ => anyhow::bail!("request denied"),
    }
}
fn route(r: &Request) -> &'static str {
    let path = r.url().split('?').next().unwrap_or("");
    match path {
        "/healthz" => "health",
        "/webhook" => "webhook",
        "/registration/callback" => "registration_callback",
        "/v1/register" => "registration_start",
        "/v1/connect" => "registration_connect",
        "/v1/organisations" => "list_organisations",
        _ => match path
            .strip_prefix("/v1/")
            .and_then(|p| p.split_once('/'))
            .map(|(_, a)| a)
        {
            Some("runs") => "scan_history",
            Some("refresh") => "refresh",
            Some("apply") => "apply",
            Some("plan") => "plan",
            Some("cancel") => "cancel",
            Some("applications") => "applications",
            _ => "request",
        },
    }
}

pub fn serve(p: Policy, db: String, addr: String) -> Result<()> {
    trace_export::start();
    let started = now();
    let mut s = Store::open(&db)?;
    secret("CHARTER_READ_FILE")?;
    let server = Server::http(addr).map_err(|e| anyhow::anyhow!("{e}"))?;
    let p = Arc::new(p);
    let policy = p.clone();
    let pending = Arc::new(ApplyQueue::default());
    let applies = pending.clone();
    let mut queue = Store::open(&db)?;
    let thread = std::thread::spawn(move || -> Result<()> {
        let mut next = 0;
        loop {
            // Use the scan worker for both operations. Serve approvals ahead
            // of the next scan, including follow-up scans triggered by applies.
            applies.process(|r| handle(r, &policy, &mut queue));
            if now() >= next {
                for org in policy.organisations.keys() {
                    queue.enqueue(org, None, 0)?
                }
                next = now() + 3600;
            }
            if let Some(job) = queue.take()? {
                let org = job.org;
                let mut trace_id = None;
                let mut scan_parent = None;
                let result = diagnostics::with_traceparent(job.traceparent.as_deref(), || {
                    diagnostics::observe("scan", Some(&org), || -> Result<Value> {
                        trace_id = diagnostics::trace_id();
                        scan_parent = diagnostics::traceparent();
                        let o = policy
                            .organisations
                            .get(&org)
                            .context("removed organisation")?;
                        let api = Github::connect(&org, &policy, false)?;
                        let plan = scan(&api, &policy, &org, None)?;
                        if writes()
                            && o.automate
                            && plan["changes"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|c| c["automatic"] == true)
                        {
                            queue.record(&org, "automatic", &plan)?;
                            let id = plan["id"].as_str().context("missing plan ID")?;
                            let result =
                                diagnostics::observe("automatic_apply", Some(&org), || {
                                    apply(
                                        ApplyClients {
                                            audit: &api,
                                            writer: &Github::connect(&org, &policy, true)?,
                                        },
                                        &policy,
                                        &org,
                                        None,
                                        id,
                                        true,
                                    )
                                });
                            queue.record_apply(&org, id, true, &result)?;
                            return result;
                        }
                        Ok(plan)
                    })
                });
                diagnostics::with_traceparent(scan_parent.as_deref(), || {
                    diagnostics::observe("scan_record", Some(&org), || {
                        match result {
                            Ok(mut v) => {
                                v["trace_id"] = json!(trace_id);
                                queue.record(&org, "scanned", &v)?;
                                queue.finish(&org)?;
                            }
                            Err(e) => {
                                queue.record(
                                    &org,
                                    "failed",
                                    &json!({
                                        "trace_id": trace_id, "failure": diagnostics::failure(&e)
                                    }),
                                )?;
                            }
                        }
                        Ok(())
                    })
                })?;
            } else {
                std::thread::sleep(Duration::from_secs(1))
            }
        }
    });
    loop {
        ensure!(!thread.is_finished(), "worker stopped");
        if let Some(r) = server.recv_timeout(Duration::from_secs(2))? {
            if r.url() == "/metrics" && r.method().as_str() == "GET" {
                let mut text = format!(
                    "{}charter_policy_info{{revision=\"{}\",mode=\"{}\"}} 1\n",
                    include_str!("metrics.prom"),
                    charter_core::hash(p.as_ref()),
                    if writes() { "enforce" } else { "observe" }
                );
                text.push_str(&format!("charter_started_seconds {started}\n"));
                text.push_str(&pending.metrics());
                text.push_str(&diagnostics::metrics());
                text.push_str(&s.queue_metrics()?);
                text.push_str(&trace_export::metrics());
                for org in p.organisations.keys() {
                    text.push_str(&s.metrics(org)?);
                }
                let _ = r.respond(
                    Response::from_string(text).with_header(
                        Header::from_bytes(
                            "Content-Type",
                            "text/plain; version=0.0.4; charset=utf-8",
                        )
                        .unwrap(),
                    ),
                );
                continue;
            }
            if r.method().as_str() == "POST" && r.url().ends_with("/apply") {
                // Reject untrusted traffic before it can occupy a slot.
                // handle checks credentials again and validates the ticket at execution.
                if secret("CHARTER_READ_FILE")
                    .is_ok_and(|read| approval_identity(&header(&r, "Authorization"), &read))
                {
                    pending.enqueue(r);
                } else {
                    respond(r, |_| {
                        Err(diagnostics::Failure::new(
                            "approval_identity_required",
                            "This action requires the Charter approval identity",
                        )
                        .into())
                    });
                }
                continue;
            }
            respond(r, |r| handle(r, &p, &mut s));
        }
    }
}
const MAX_PENDING: usize = 8;
// A scan followed by two serial applies can keep the third request waiting.
// Padd reserves another three minutes for execution. Tickets still expire independently.
const MAX_WAIT: Duration = Duration::from_secs(240);

#[derive(Default)]
struct ApplyQueue(Mutex<VecDeque<(Instant, Request)>>);

impl ApplyQueue {
    fn enqueue(&self, r: Request) {
        let mut requests = self.0.lock().unwrap();
        if requests.len() >= MAX_PENDING {
            drop(requests);
            respond(r, |_| {
                Err(diagnostics::Failure::new("apply_queue_full", "Apply queue is full").into())
            });
            return;
        }
        requests.push_back((Instant::now(), r));
    }

    fn process(&self, mut apply: impl FnMut(&mut Request) -> Result<Value>) {
        // Bound each batch so a continuous stream cannot starve scans.
        for _ in 0..MAX_PENDING {
            let next = self.0.lock().unwrap().pop_front();
            let Some((queued, r)) = next else { break };
            respond(r, |r| {
                ensure!(
                    queued.elapsed() < MAX_WAIT,
                    diagnostics::Failure::new(
                        "apply_queue_timeout",
                        "Approval waited too long to start"
                    )
                );
                apply(r)
            });
        }
    }

    fn metrics(&self) -> String {
        let requests = self.0.lock().unwrap();
        let age = requests
            .front()
            .map_or(0., |(start, _)| start.elapsed().as_secs_f64());
        format!(
            "charter_pending_applies {}\ncharter_oldest_pending_apply_seconds {age}\n",
            requests.len()
        )
    }
}

#[test]
fn overlapping_applies_run_in_order_without_blocking_admission() {
    let queue = ApplyQueue::default();
    let request = |path| {
        tiny_http::TestRequest::new()
            .with_method(tiny_http::Method::Post)
            .with_path(path)
            .into()
    };
    queue.enqueue(request("/v1/one/apply"));
    let mut seen = vec![];
    queue.process(|r| {
        seen.push(r.url().to_owned());
        if seen.len() == 1 {
            queue.enqueue(request("/v1/two/apply"));
            assert!(queue.metrics().contains("charter_pending_applies 1\n"));
        }
        Ok(json!({}))
    });
    assert_eq!(seen, ["/v1/one/apply", "/v1/two/apply"]);
}

#[test]
fn queued_apply_survives_a_slow_predecessor_but_skips_expired_requests() {
    let queue = ApplyQueue::default();
    queue.0.lock().unwrap().push_back((
        Instant::now() - MAX_WAIT,
        tiny_http::TestRequest::new()
            .with_path("/v1/stale/apply")
            .into(),
    ));
    // A 46-second scan and a 92-second apply ahead of this request.
    queue.0.lock().unwrap().push_back((
        Instant::now() - Duration::from_secs(138),
        tiny_http::TestRequest::new()
            .with_path("/v1/waiting/apply")
            .into(),
    ));
    queue.enqueue(
        tiny_http::TestRequest::new()
            .with_path("/v1/fresh/apply")
            .into(),
    );
    let mut seen = vec![];
    queue.process(|r| {
        seen.push(r.url().to_owned());
        Ok(json!({}))
    });
    assert_eq!(seen, ["/v1/waiting/apply", "/v1/fresh/apply"]);
}

fn respond(mut r: Request, handle: impl FnOnce(&mut Request) -> Result<Value>) {
    let operation = route(&r);
    let incoming = header(&r, "traceparent");
    let mut trace = String::new();
    let result = diagnostics::with_traceparent(Some(&incoming), || {
        diagnostics::observe(operation, None, || {
            trace = diagnostics::trace_id().unwrap_or_default();
            handle(&mut r)
        })
    });
    let (code, v) = match result {
        Ok(v) => (200, v),
        Err(_) => (403, json!({"error":"request_denied_or_unavailable"})),
    };
    if r.respond(
        Response::from_string(v.to_string())
            .with_status_code(code)
            .with_header(Header::from_bytes("X-Charter-Trace-Id", trace).unwrap())
            .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
            .with_header(Header::from_bytes("Referrer-Policy", "no-referrer").unwrap())
            .with_header(Header::from_bytes("Content-Type", "application/json").unwrap()),
    )
    .is_err()
    {
        let _: Result<()> = diagnostics::observe("http_response", None, || {
            Err(diagnostics::Failure::new("response_failed", "could not send response").into())
        });
    }
}

#[test]
fn signatures() {
    let sig = "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8";
    assert!(verify(
        b"key",
        b"The quick brown fox jumps over the lazy dog",
        sig
    ));
    assert!(!verify(b"key", b"modified", sig));
}

fn registration_config() -> Result<(String, String)> {
    let value = env::var("CHARTER_CALLBACK_URL")?;
    let url = url::Url::parse(&value)?;
    ensure!(
        url.scheme() == "https"
            && url.path() == "/registration/callback"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none(),
        "invalid callback"
    );
    Ok((
        value,
        fs::read_to_string(env::var("CHARTER_RECIPIENT_FILE")?)?
            .trim()
            .to_owned(),
    ))
}
