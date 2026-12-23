//! One-time, loopback-only manifest registration for the first installation.
use super::*;
use charter_runtime::apps;

pub fn callback(query: &str) -> Result<(String, String)> {
    let mut code = None;
    let mut state = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match k.as_ref() {
            "code" => ensure!(code.replace(v.into_owned()).is_none(), "duplicate code"),
            "state" => ensure!(state.replace(v.into_owned()).is_none(), "duplicate state"),
            _ => (),
        }
    }
    Ok((
        state.context("missing state")?,
        code.context("missing code")?,
    ))
}
pub fn start(
    p: &Policy,
    name: &str,
    recipient: &str,
    save: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<()> {
    let a = p.applications.get(name).context("unknown application")?;
    let key = apps::recipient(recipient)?;
    let server = Server::http("127.0.0.1:0").map_err(|e| anyhow::anyhow!("{e}"))?;
    let host = server.server_addr().to_string();
    let state = apps::nonce()?;
    let entry = format!("/{}", apps::nonce()?);
    let form = apps::registration(a, name, &format!("http://{host}/callback"), &state)?;
    let manifest = form["manifest"]
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;");
    let version = charter_core::version();
    let html = format!(
        r#"<!doctype html><meta charset="utf-8"><title>Register application</title><p>Charter v{version}</p><form method="post" action="{}"><input type="hidden" name="manifest" value="{manifest}"><button>Create {name} in {}</button></form>"#,
        form["action"].as_str().unwrap(),
        a.owner
    );
    let _ = std::process::Command::new(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    })
    .arg(format!("http://{host}{entry}"))
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null())
    .spawn();
    eprintln!("Open http://{host}{entry} within ten minutes to confirm registration.");
    let deadline = now() + 600;

    while now() < deadline {
        let Some(r) = server.recv_timeout(Duration::from_secs(1))? else {
            continue;
        };
        if r.method().as_str() == "GET" && header(&r, "Host") == host {
            if r.url() == entry {
                r.respond(
                    Response::from_string(html.clone())
                        .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap())
                        .with_header(Header::from_bytes("X-Frame-Options", "DENY").unwrap())
                        .with_header(
                            Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap(),
                        )
                        .with_header(Header::from_bytes("Referrer-Policy", "no-referrer").unwrap()),
                )?;
                continue;
            }
            if let Some(q) = r.url().strip_prefix("/callback?")
                && let Ok((s, code)) = callback(q)
                && s == state
            {
                let encrypted = apps::convert(a, name, &code, &key)?;
                save(&encrypted)?;
                if a.variables_step(name).is_some() {
                    let _=r.respond(Response::from_string(format!("Charter v{version}\nRegistration saved. Follow the next setup prompt to enable Variables before installation.")));
                    return Ok(());
                }
                let link = a.install_url(name);
                let _ = r.respond(Response::from_string(format!(
                    "Charter v{version}\nRegistration saved. Install the app in each configured organisation at {link}"
                )));
                return Ok(());
            }
        }
        let _ = r.respond(Response::empty(403));
    }
    anyhow::bail!("registration expired")
}
#[test]
fn reject_ambiguous_callback() {
    assert!(callback("code=a&state=b&code=c").is_err());
    assert!(callback("code=a&state=b&state=c").is_err());
    assert!(callback("code=a").is_err());
    assert_eq!(
        callback("code=a&state=b").unwrap(),
        ("b".into(), "a".into())
    );
}
