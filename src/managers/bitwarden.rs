//! Bitwarden, and servers that speak its language (Vaultwarden), through
//! Bitwarden's own tool. It keeps the encrypted vault in our folder; only the
//! key of the session is remembered, not the master password.

use super::{run, Ask, Login, Manager, Step, AGAIN, CANCELLED};
use crate::vault::Secret;
use serde::Deserialize;
use std::process::Command;
use std::time::Duration;

const ROOTS: [&str; 3] = ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-bundle.crt", "/etc/pki/tls/certs/ca-bundle.crt"];

fn bw(m: &Manager, args: &[&str]) -> Command {
    let mut c = Command::new(super::tools::BITWARDEN.path());
    c.args(args).env("BITWARDENCLI_APPDATA_DIR", m.dir()).env_remove("BW_SESSION");
    if std::env::var_os("NODE_EXTRA_CA_CERTS").is_none() {
        // the certificates this computer trusts, for a server of one's own
        if let Some(roots) = ROOTS.iter().find(|r| std::path::Path::new(r).exists()) {
            c.env("NODE_EXTRA_CA_CERTS", roots);
        }
    }
    let session = m.secret("session");
    if !session.is_empty() {
        c.env("BW_SESSION", session);
    }
    c
}

pub fn connect(m: &mut Manager, password: &str, ask: &dyn Ask) -> Result<(), String> {
    m.server = m.server.trim_end_matches('/').to_string();
    if !m.server.is_empty() {
        if !m.server.contains("://") {
            m.server.insert_str(0, "https://");
        }
        if !m.server.starts_with("https://") {
            return Err("The server needs an address with https://".into());
        }
        let out = run::quiet(&mut bw(m, &["config", "server", &m.server]))?;
        if !out.ok {
            return Err(out.error());
        }
    }
    ask.step(Step::Doing("Signing in…".into()));
    let mut asked = false;
    let out = run::talk(
        bw(m, &["login", &m.account, "--passwordenv", "SPLASH_BW", "--raw"]).env("SPLASH_BW", password),
        Duration::from_secs(90),
        ask.cancelled(),
        |_| {},
        |question| {
            let text = match question {
                q if q.contains("New device") || q.contains("OTP") => "Bitwarden sent a code to your e-mail address, as this computer is new",
                q if q.contains("Two-step") || q.contains("code") => "The code of your two-step login",
                // (the master password was given already)
                _ => return None,
            };
            asked = true;
            ask.step(Step::Code(text.into()))
        },
    )
    .map_err(|e| if e == CANCELLED && !asked && !ask.cancelled().load(std::sync::atomic::Ordering::Relaxed) { "Bitwarden asked something this app does not know".into() } else { e })?;
    let key = out.stdout.trim();
    if !out.ok || key.is_empty() {
        return Err(explain(&out.error(), &m.server));
    }
    m.secrets.insert("session".into(), Secret::new(key.to_string()));
    Ok(())
}

fn explain(error: &str, server: &str) -> String {
    if error.contains("FetchError") || error.contains("ENOTFOUND") || error.contains("ECONNREFUSED") {
        let who = if server.is_empty() { "Bitwarden" } else { server };
        return format!("{who} cannot be reached");
    }
    match error {
        "Username or password is incorrect. Try again" => "The e-mail address or the master password is not right".into(),
        e => e.to_string(),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Entry {
    id: String,
    name: String,
    notes: Option<Secret>,
    #[serde(rename = "type")]
    kind: u32,
    reprompt: u32,
    #[serde(rename = "deletedDate")]
    deleted: Option<String>,
    #[serde(rename = "revisionDate")]
    revised: Option<String>,
    login: Option<Inner>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Inner {
    username: Option<String>,
    password: Option<Secret>,
    totp: Option<Secret>,
    uris: Option<Vec<Uri>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

fn parse(json: &str) -> Result<Vec<Login>, String> {
    let all: Vec<Entry> = serde_json::from_str(json).map_err(|e| format!("Bitwarden's answer is not understood: {e}"))?;
    Ok(all
        .into_iter()
        .filter(|e| e.kind == 1 && e.deleted.is_none())
        .map(|e| {
            let l = e.login.unwrap_or_default();
            Login {
                id: e.id,
                title: e.name,
                username: l.username.unwrap_or_default(),
                password: Some(l.password.unwrap_or_default()),
                urls: l.uris.unwrap_or_default().into_iter().filter_map(|u| u.uri).filter(|u| !u.is_empty()).collect(),
                totp: l.totp.unwrap_or_default(),
                notes: e.notes.unwrap_or_default(),
                careful: e.reprompt != 0,
                codes: Default::default(),
                modified: super::time(e.revised.as_deref()),
            }
        })
        .collect())
}

pub fn fetch(m: &Manager) -> Result<Vec<Login>, String> {
    let sync = run::quiet(&mut bw(m, &["sync", "--nointeraction"]))?;
    if !sync.ok {
        let e = sync.error();
        return Err(if e.contains("not logged in") || e.contains("Vault is locked") { AGAIN.into() } else { explain(&e, &m.server) });
    }
    let list = run::quiet(&mut bw(m, &["list", "items", "--nointeraction"]))?;
    if !list.ok {
        return Err(if list.said.contains("Vault is locked") || list.said.contains("not logged in") { AGAIN.into() } else { list.error() });
    }
    parse(&list.stdout)
}

pub fn sign_out(m: &Manager) -> Result<(), String> {
    run::quiet(&mut bw(m, &["logout"])).map(|_| ())
}

#[test]
fn reads_items() {
    let all = parse(r#"[{"type":1,"reprompt":1,"id":"a","name":"Example","notes":null,"login":{"uris":[{"uri":"https://www.example.com/login"},{"uri":null}],"username":"max","password":"p1 é","totp":"JBSW"},"revisionDate":"2026-12-24T10:39:43.929Z"},
        {"type":2,"id":"b","name":"Note","secureNote":{"type":0}},{"type":1,"id":"c","name":"Gone","deletedDate":"2026-01-01T00:00:00Z","login":{}},{"type":1,"id":"d","name":"Empty","login":{"uris":null,"username":null,"password":null,"totp":null}}]"#).unwrap();
    assert_eq!(all.len(), 2);
    let a = &all[0];
    assert_eq!((a.username.as_str(), a.password.as_ref().unwrap().as_str(), a.urls.len(), a.careful, a.modified), ("max", "p1 é", 1, true, 1798108783));
    assert!(parse("oops").is_err());
}
