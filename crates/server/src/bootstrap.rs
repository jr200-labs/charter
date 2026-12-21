//! One-time, loopback-only manifest registration for the first installation.
use super::*;
use charter_runtime::apps;
use std::{io::Write, path::Path};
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
pub fn start(p: &Policy, name: &str, recipient: &str, output: &Path) -> Result<Value> {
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
    let html = format!(
        r#"<!doctype html><meta charset="utf-8"><title>Register application</title><form method="post" action="{}"><input type="hidden" name="manifest" value="{manifest}"><button>Create {name} in {}</button></form>"#,
        form["action"].as_str().unwrap(),
        a.owner
    );
    ensure!(!output.exists(), "choose a new output path");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    eprintln!("Open http://{host}{entry} within ten minutes to confirm registration.");
    let deadline = now() + 600;
    let result = (|| -> Result<Value> {
        while now() < deadline {
            let Some(r) = server.recv_timeout(Duration::from_secs(1))? else {
                continue;
            };
            if r.method().as_str() == "GET" && header(&r, "Host") == host {
                if r.url() == entry {
                    r.respond(
                        Response::from_string(html.clone())
                            .with_header(
                                Header::from_bytes("Content-Type", "text/html; charset=utf-8")
                                    .unwrap(),
                            )
                            .with_header(
                                Header::from_bytes("Referrer-Policy", "no-referrer").unwrap(),
                            ),
                    )?;
                    continue;
                }
                if let Some(q) = r.url().strip_prefix("/callback?")
                    && let Ok((s, code)) = callback(q)
                    && s == state
                {
                    let encrypted = apps::convert(a, name, &code, &key)?;
                    file.write_all(&encrypted)?;
                    file.sync_all()?;
                    let link = a.install_url(name);
                    let _=r.respond(Response::from_string(format!("Registration saved. Install the app in each configured organisation at {link}")));
                    return Ok(
                        json!({"application":name,"bundle":output,"install_url":link,"organisations":a.installations.keys().collect::<Vec<_>>()}),
                    );
                }
            }
            let _ = r.respond(Response::empty(403));
        }
        anyhow::bail!("registration expired")
    })();
    if result.is_err() && file.metadata()?.len() == 0 {
        let _ = fs::remove_file(output);
    }
    result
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
