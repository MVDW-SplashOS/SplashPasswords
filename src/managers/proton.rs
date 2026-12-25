//! Proton Pass, through Proton's own tool. Signing in is on Proton's page in
//! the browser; the key of the tool's session is in the vault.

use super::{run, Ask, Login, Manager, Step, AGAIN, CANCELLED};
use crate::vault::Secret;
use serde::Deserialize;
use std::process::Command;
use std::time::Duration;

fn pass(m: &Manager, args: &[&str]) -> Command {
    let mut c = Command::new(super::tools::PROTON.path());
    c.args(args).env("PROTON_PASS_SESSION_DIR", m.dir()).env("PROTON_PASS_KEY_PROVIDER", "env").env("PROTON_PASS_ENCRYPTION_KEY", m.secret("key"));
    c
}

/// The address it says to open.
fn address(said: &str) -> Option<&str> {
    // (the whole line: the rest may still have to come)
    let (at, _) = said.match_indices("https://").find(|(at, _)| said[*at..].contains(char::is_whitespace))?;
    let url = said[at..].split_whitespace().next()?;
    let host = crate::login::host(url)?;
    (host == "proton.me" || host.ends_with(".proton.me")).then_some(url)
}

pub fn connect(m: &mut Manager, ask: &dyn Ask) -> Result<(), String> {
    use base64::Engine;
    m.secrets.insert("key".into(), Secret::new(base64::engine::general_purpose::STANDARD.encode(crate::vault::random::<32>())));
    ask.step(Step::Doing("Waiting for Proton…".into()));
    let mut opened = false;
    let out = run::talk(
        // (its address goes to where the other tools have their answer)
        Command::new("sh").args(["-c", "exec \"$0\" login 1>&2"]).arg(super::tools::PROTON.path()).envs(pass(m, &[]).get_envs().filter_map(|(k, v)| Some((k, v?)))),
        Duration::from_secs(900),
        ask.cancelled(),
        |said| {
            if let Some(url) = address(said).filter(|_| !opened) {
                opened = true;
                ask.step(Step::Open(url.to_string()));
            }
        },
        |_| None,
    )
    .map_err(|e| if e.ends_with("in time") { CANCELLED.into() } else { e })?;
    if !out.ok {
        let e = out.said.to_lowercase();
        return Err(if e.contains("not included in your current plan") { "Proton only gives other apps access with a paid plan".into() } else { out.error() });
    }
    m.account = out.said.lines().find_map(|l| l.trim().strip_prefix("Successfully logged in as ")).unwrap_or("Proton account").to_string();
    Ok(())
}

#[derive(Deserialize)]
struct Vaults {
    vaults: Vec<Share>,
}

#[derive(Deserialize)]
struct Share {
    share_id: String,
}

#[derive(Deserialize)]
struct Items {
    items: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    share_id: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    modify_time: Option<String>,
    content: Content,
}

#[derive(Deserialize)]
struct Content {
    title: String,
    #[serde(default)]
    note: Secret,
    /// {"Login": {…}}
    content: serde_json::Value,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Inner {
    email: String,
    username: String,
    password: Secret,
    urls: Vec<String>,
    totp_uri: Secret,
}

fn parse(json: &str) -> Result<Vec<Login>, String> {
    let e = |e: serde_json::Error| format!("Proton's answer is not understood: {e}");
    let all: Items = serde_json::from_str(json).map_err(e)?;
    let mut logins = Vec::new();
    for i in all.items {
        let Some(inner) = i.content.content.get("Login").filter(|_| i.state != "Trashed") else { continue };
        let l = Inner::deserialize(inner).map_err(e)?;
        logins.push(Login {
            id: format!("{}/{}", i.share_id, i.id),
            title: i.content.title,
            username: if l.username.is_empty() { l.email } else { l.username },
            password: Some(l.password),
            urls: l.urls,
            totp: l.totp_uri,
            notes: i.content.note,
            careful: false,
            codes: Default::default(),
            modified: super::time(i.modify_time.as_deref()),
        });
    }
    Ok(logins)
}

fn call(m: &Manager, args: &[&str]) -> Result<Secret, String> {
    let out = run::quiet(&mut pass(m, args))?;
    if out.ok {
        return Ok(out.stdout);
    }
    let said = out.said.to_lowercase();
    Err(if ["requires an authenticated", "not logged in", "no session", "please log in", "invalid session"].iter().any(|s| said.contains(s)) { AGAIN.into() } else { out.error() })
}

pub fn fetch(m: &Manager) -> Result<Vec<Login>, String> {
    let shares: Vaults = serde_json::from_str(&call(m, &["vault", "list", "--output", "json"])?).map_err(|e| format!("Proton's answer is not understood: {e}"))?;
    let mut all = Vec::new();
    for s in shares.vaults {
        all.extend(parse(&call(m, &["item", "list", "--share-id", &s.share_id, "--filter-type", "login", "--filter-state", "active", "--output", "json", "--show-secrets"])?)?);
    }
    Ok(all)
}

pub fn sign_out(m: &Manager) -> Result<(), String> {
    run::quiet(&mut pass(m, &["logout"])).map(|_| ())
}

#[test]
fn reads_items() {
    let all = parse(r#"{"items":[{"id":"i1","share_id":"s1","vault_id":"v","content":{"title":"Example","note":"n","item_uuid":"u","content":{"Login":{"email":"max@example.org","username":"","password":"pw","urls":["https://example.com/"],"totp_uri":"","passkeys":[],"autofill_urls":[]}},"extra_fields":[],"platform_specific":null,"custom_icon":null},"state":"Active","flags":[],"create_time":"2026-12-24T10:39:43","modify_time":"2026-12-24T10:39:43"},
        {"id":"i2","share_id":"s1","content":{"title":"Note","note":"","content":{"Note":{}}},"state":"Active"}],"folders":[]}"#).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].id.as_str(), all[0].username.as_str(), all[0].modified), ("s1/i1", "max@example.org", 1798108783));
    assert_eq!(address("Please open the following URL in your browser:\nhttps://account.proton.me/desktop/login?app=pass#payload=x\nWaiting"), Some("https://account.proton.me/desktop/login?app=pass#payload=x"));
    assert_eq!(address("https://account.proton.me/desk"), None);
    assert_eq!(address("https://proton.me.evil.org/ x"), None);
}
