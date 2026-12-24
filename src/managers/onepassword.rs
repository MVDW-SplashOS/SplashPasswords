//! 1Password, through its own tool. A session of that ends after half an hour
//! without use, so the password is kept in the vault to start a new one; the
//! Secret Key is kept by the tool.

use super::{run, Ask, Login, Manager, Step, AGAIN, CANCELLED};
use crate::vault::Secret;
use serde::Deserialize;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const NAME: &str = "splash";

fn op(m: &Manager, args: &[&str]) -> Command {
    let mut c = Command::new(super::tools::ONEPASSWORD.path());
    c.args(args).env("OP_CONFIG_DIR", m.dir()).env("OP_BIOMETRIC_UNLOCK_ENABLED", "false");
    for v in ["OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "OP_CONNECT_TOKEN", "OP_ACCOUNT"] {
        c.env_remove(v);
    }
    let session = m.secret("session");
    if !session.is_empty() {
        c.args(["--session", session]);
    }
    c
}

/// Its questions: the password, and a code when there is one.
fn sign_in(m: &mut Manager, cmd: &mut Command, password: &str, ask: &dyn Ask) -> Result<(), String> {
    let mut given = false;
    let out = run::talk(cmd, Duration::from_secs(90), ask.cancelled(), |_| {}, |question| {
        let q = question.to_lowercase();
        if q.contains("code") || q.contains("one-time") {
            ask.step(Step::Code("The code of your two-factor authentication".into()))
        } else if q.contains("password") && !given {
            given = true;
            Some(Secret::new(password.to_string()))
        } else {
            None
        }
    })
    .map_err(|e| if e == CANCELLED && !ask.cancelled().load(Ordering::Relaxed) { AGAIN.to_string() } else { e })?;
    let key = out.stdout.trim();
    if !out.ok || key.is_empty() {
        let e = out.error();
        return Err(match e.to_lowercase() {
            l if l.contains("unauthorized") || l.contains("401") => "The e-mail address, the password or the Secret Key is not right".into(),
            l if l.contains("no such host") || l.contains("dial tcp") || l.contains("network") => "1Password cannot be reached".into(),
            _ => e,
        });
    }
    m.secrets.insert("session".into(), Secret::new(key.to_string()));
    Ok(())
}

pub fn connect(m: &mut Manager, password: &str, key: &str, ask: &dyn Ask) -> Result<(), String> {
    m.server = m.server.trim_start_matches("https://").trim_end_matches('/').to_string();
    if m.server.is_empty() {
        m.server = "my.1password.com".into();
    }
    ask.step(Step::Doing("Signing in…".into()));
    let mut cmd = op(m, &["account", "add", "--address", &m.server, "--email", &m.account, "--shorthand", NAME, "--signin", "--raw"]);
    cmd.env("OP_SECRET_KEY", key);
    sign_in(m, &mut cmd, password, ask)?;
    m.secrets.insert("password".into(), Secret::new(password.to_string()));
    Ok(())
}

/// Runs it, with a new session when the old one ended.
fn call(m: &mut Manager, args: &[&str]) -> Result<Secret, String> {
    for again in [false, true] {
        let out = run::quiet(&mut op(m, args))?;
        if out.ok {
            return Ok(out.stdout);
        }
        let e = out.error();
        let ended = ["not currently signed in", "session expired", "not signed in", "sign in", "unauthorized"].iter().any(|s| e.to_lowercase().contains(s));
        if again || !ended {
            return Err(e);
        }
        m.secrets.remove("session");
        let password = m.secrets.get("password").cloned().ok_or(AGAIN)?;
        let mut cmd = op(m, &["signin", "--account", NAME, "--raw"]);
        sign_in(m, &mut cmd, &password, &super::Nobody(AtomicBool::new(false)))?;
    }
    Err(AGAIN.into())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Entry {
    id: String,
    title: String,
    additional_information: String,
    updated_at: Option<String>,
    urls: Vec<Href>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Href {
    href: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Whole {
    fields: Vec<Field>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Field {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    purpose: String,
    value: Secret,
}

fn parse(json: &str) -> Result<Vec<Login>, String> {
    let json = if json.trim().is_empty() { "[]" } else { json };
    let all: Vec<Entry> = serde_json::from_str(json).map_err(|e| format!("1Password's answer is not understood: {e}"))?;
    Ok(all
        .into_iter()
        .map(|e| Login {
            id: e.id,
            title: e.title,
            // (it writes a dash when there is none)
            username: if e.additional_information == "—" { String::new() } else { e.additional_information },
            urls: e.urls.into_iter().map(|u| u.href).filter(|u| !u.is_empty()).collect(),
            modified: super::time(e.updated_at.as_deref()),
            ..Default::default()
        })
        .collect())
}

fn parse_one(json: &str) -> Result<(Secret, Secret), String> {
    let mut e: Whole = serde_json::from_str(json).map_err(|e| format!("1Password's answer is not understood: {e}"))?;
    let mut take = |f: &dyn Fn(&Field) -> bool| e.fields.iter_mut().find(|x| f(x)).map(|x| std::mem::take(&mut x.value)).unwrap_or_default();
    let password = take(&|f| f.purpose == "PASSWORD" || f.id == "password");
    Ok((password, take(&|f| f.kind == "OTP")))
}

pub fn fetch(m: &mut Manager) -> Result<Vec<Login>, String> {
    parse(&call(m, &["item", "list", "--categories", "Login", "--format", "json"])?)
}

pub fn reveal(m: &mut Manager, login: &str) -> Result<(Secret, Secret), String> {
    parse_one(&call(m, &["item", "get", login, "--reveal", "--format", "json"])?)
}

pub fn sign_out(m: &Manager) -> Result<(), String> {
    run::quiet(&mut op(m, &["signout", "--forget", "--account", NAME])).map(|_| ())
}

#[test]
fn reads_items() {
    let all = parse(r#"[{"id":"x1","title":"Example","version":2,"vault":{"id":"v","name":"Private"},"category":"LOGIN","updated_at":"2026-12-24T10:39:43Z","additional_information":"max","urls":[{"label":"website","primary":true,"href":"https://example.com"}]},{"id":"x2","title":"Bare","additional_information":"—"}]"#).unwrap();
    assert_eq!((all[0].username.as_str(), all[0].urls[0].as_str(), all[0].password.is_none(), all[0].modified), ("max", "https://example.com", true, 1798108783));
    assert_eq!(all[1].username, "");
    assert!(parse("").unwrap().is_empty());
    let (p, o) = parse_one(r#"{"id":"x1","fields":[{"id":"username","type":"STRING","purpose":"USERNAME","value":"max"},{"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":"pw","password_details":{}},{"id":"TOTP_1","type":"OTP","value":"otpauth://totp/x?secret=JBSW","totp":"123456"},{"id":"notesPlain","type":"STRING","purpose":"NOTES"}]}"#).unwrap();
    assert_eq!((p.as_str(), o.as_str()), ("pw", "otpauth://totp/x?secret=JBSW"));
}
