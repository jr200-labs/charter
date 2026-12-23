use super::*;
use tiny_http::{Header, Response, Server};
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
pub fn confirm(plan: &Value) -> Result<()> {
    if plan["operation"] == "Reset" {
        return page(
            "Start over with this installation?",
            &format!(
                "<p>Save an encrypted copy of the archive, discard pending registration details and restart setup. An obsolete registry key will be replaced. No GitHub App is deleted. If the name is taken, cancel and review the existing App first.</p><pre>{}</pre>",
                escape(&serde_json::to_string_pretty(plan)?)
            ),
            "Back up and start over",
            || Ok(None),
        );
    }
    page(
        "Review installation",
        &format!(
            "<p>Connect this cluster, store encrypted credentials and propose verified installation IDs for review.</p><pre>{}</pre>",
            escape(&serde_json::to_string_pretty(plan)?)
        ),
        "Approve setup",
        || Ok(None),
    )
}
pub fn variables(
    url: &str,
    access: &str,
    check: impl FnMut() -> Result<Option<String>>,
) -> Result<()> {
    page(
        "Enable repository variables",
        &format!(
            r#"<p>This button only checks access. Before installing the app, open <a target="_blank" rel="noreferrer" href="{}">Permissions &amp; events</a>. Under Repository permissions, set Variables to <strong>{}</strong> and save. Return here to check the change.</p>"#,
            escape(url),
            escape(access)
        ),
        "Check permission",
        check,
    )
}

pub fn install(
    orgs: &[String],
    link: &str,
    check: impl FnMut() -> Result<Option<String>>,
) -> Result<()> {
    page(
        "Approve installation",
        &format!(
            "<p>Open GitHub once for each remaining organisation. Return here when finished.</p><ul>{}</ul>",
            orgs.iter()
                .map(|s| format!(
                    "<li><a target=_blank rel=noreferrer href=\"{}\">Install for {}</a></li>",
                    escape(link),
                    escape(s)
                ))
                .collect::<String>()
        ),
        "Check installations",
        check,
    )
}
fn page(
    title: &str,
    body: &str,
    button: &str,
    check: impl FnMut() -> Result<Option<String>>,
) -> Result<()> {
    let server = Server::http("127.0.0.1:0").map_err(|e| anyhow::anyhow!("{e}"))?;
    let host = server.server_addr().to_string();
    let path = format!("/{}", apps::nonce()?);
    let url = format!("http://{host}{path}");
    let version = charter_core::version();
    let html = format!(
        r#"<!doctype html><meta charset=utf-8><title>Charter setup</title><style>body{{font:17px/1.5 system-ui;max-width:44rem;margin:6vh auto;padding:1rem;color:#142b36}}pre{{overflow:auto;background:#eff5f6;padding:1rem}}button{{background:#12564f;color:white;border:0;padding:1rem 1.5rem;border-radius:.4rem;font:inherit}}</style><strong>Charter v{version} / Setup</strong><h1>{title}</h1>{body}<form method=post><button>{button}</button></form>"#
    );
    eprintln!("Open {url} on this computer within ten minutes.");
    let _ = Command::new(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    })
    .arg(&url)
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .spawn();
    serve(&server, &path, &html, check)
}

fn serve(
    server: &Server,
    path: &str,
    html: &str,
    mut check: impl FnMut() -> Result<Option<String>>,
) -> Result<()> {
    let host = server.server_addr().to_string();
    let mut feedback = String::new();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(600);
    while std::time::Instant::now() < until {
        let Some(r) = server.recv_timeout(std::time::Duration::from_secs(1))? else {
            continue;
        };
        let matches = |k: &'static str, v: &str| {
            r.headers()
                .iter()
                .any(|h| h.field.equiv(k) && h.value.as_str() == v)
        };
        if r.url() == path && matches("Host", &host) {
            if r.method().as_str() == "POST" && matches("Origin", &format!("http://{host}")) {
                match check() {
                    Ok(None) => {
                        r.respond(Response::from_string(format!(
                            "Charter v{}\nConfirmed. Follow progress in your terminal.",
                            charter_core::version()
                        )))?;
                        return Ok(());
                    }
                    Ok(Some(message)) => {
                        feedback =
                            format!("<p role=alert><strong>{}</strong></p>", escape(&message))
                    }
                    Err(error) => {
                        let _ = r.respond(
                            Response::from_string(
                                format!("Charter v{}\nCheck failed. See the terminal for details and rerun setup.", charter_core::version()),
                            )
                            .with_status_code(502),
                        );
                        return Err(error);
                    }
                }
            } else if r.method().as_str() != "GET" {
                r.respond(Response::empty(403))?;
                continue;
            }
            let mut res = Response::from_string(html.replacen(
                "<form method=post>",
                &format!("{feedback}<form method=post>"),
                1,
            ));
            for (k, v) in [
                ("Content-Type", "text/html; charset=utf-8"),
                // Chromium sends Origin: null on form POSTs with no-referrer.
                ("Referrer-Policy", "same-origin"),
                ("Cache-Control", "no-store"),
                (
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'",
                ),
            ] {
                res.add_header(Header::from_bytes(k, v).unwrap());
            }
            r.respond(res)?;
            continue;
        }
        r.respond(Response::empty(403))?;
    }
    bail!("approval expired")
}

#[test]
fn local_form_preserves_its_origin_and_rejects_other_origins() {
    let server = Server::http("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", server.server_addr());
    let url = format!("{origin}/approve");
    let worker =
        std::thread::spawn(move || serve(&server, "/approve", "<form method=post>", || Ok(None)));
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client.get(&url).send().unwrap();
    assert_eq!(response.status(), 200);
    for value in [None, Some("null"), Some("https://example.org")] {
        let mut request = client.post(&url);
        if let Some(value) = value {
            request = request.header("Origin", value);
        }
        assert_eq!(request.send().unwrap().status(), 403);
    }
    assert_eq!(
        client
            .post(&url)
            .header("Origin", origin)
            .send()
            .unwrap()
            .status(),
        200
    );
    worker.join().unwrap().unwrap();
    assert_eq!(response.headers()["Referrer-Policy"], "same-origin");
}

#[test]
fn permission_retries_stay_on_one_page() {
    let server = Server::http("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", server.server_addr());
    let url = format!("{origin}/check");
    let worker = std::thread::spawn(move || {
        let dir = tempfile::tempdir().unwrap();
        let mut audit = audit::Audit::open(dir.path(), &Action::Init).unwrap();
        let mut observed = ["No access", "Read-only", "Read and write"].into_iter();
        serve(
            &server,
            "/check",
            "<form method=post>Check permission</form>",
            || {
                check_variables(&mut audit, "example-app", "Read and write", || {
                    Ok(observed.next().unwrap())
                })
            },
        )
    });
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let click = || {
        client
            .post(&url)
            .header("Origin", &origin)
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    for expected in ["No access", "Read-only"] {
        let body = click();
        assert!(body.contains("Check permission") && body.contains(expected));
        assert!(!body.contains("Confirmed"));
    }
    assert!(click().contains("Confirmed"));
    worker.join().unwrap().unwrap();
}
