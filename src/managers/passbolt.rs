//! Passbolt, through its own tool. That signs in anew for each thing it does,
//! so the private key and its passphrase are kept, in the vault only: they go
//! to the tool in its environment, and its folder has no secrets.
//!
//! The list comes without passwords: Passbolt writes down who read which one,
//! and a whole team can see that. They are read one by one, when needed.

use crate::login::Codes;
use super::{run, Ask, Login, Manager, Step};
use crate::vault::Secret;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use std::process::Command;

fn tool(m: &Manager, args: &[&str]) -> Command {
    let mut c = Command::new(super::tools::PASSBOLT.path());
    c.args(args).args(["--timeout", "90s"]);
    // (it takes all of its settings from the environment, in capitals)
    for (k, _) in std::env::vars_os() {
        let name = k.to_string_lossy().to_lowercase();
        if ["user", "tls", "mfa", "totp", "server"].iter().any(|p| name.starts_with(p)) && name != "user" || ["debug", "timeout", "workers"].contains(&name.as_str()) {
            c.env_remove(k);
        }
    }
    c.env("XDG_CONFIG_HOME", m.dir()).env("SERVERADDRESS", &m.server).env("USERPRIVATEKEY", m.secret("key")).env("USERPASSWORD", m.secret("password"));
    match m.secret("codes") {
        "" => c.env("MFAMODE", "none"),
        key => c.env("MFAMODE", "noninteractive-totp").env("MFATOTPTOKEN", key).env("MFADELAY", "5s"),
    };
    c
}

fn call(m: &Manager, args: &[&str]) -> Result<Secret, String> {
    let out = run::quiet(&mut tool(m, args))?;
    if out.ok { Ok(out.stdout) } else { Err(explain(&out.said, &m.server)) }
}

/// It wants a code of the second step.
const CODES: &str = "Passbolt wants a code of your two-factor authentication";

fn explain(said: &str, server: &str) -> String {
    let l = said.to_lowercase();
    let has = |all: &[&str]| all.iter().any(|t| l.contains(t));
    if has(&["mfa callback", "mfa challenge"]) {
        CODES.into()
    } else if has(&["no such host", "connection refused", "network is unreachable", "deadline exceeded", "timeout"]) {
        format!("{server} cannot be reached")
    } else if has(&["x509", "certificate"]) {
        format!("The certificate of {server} is not trusted by this computer")
    } else if has(&["unlock key", "unlocking key"]) {
        "The passphrase is not right".into()
    } else if has(&["no user associated", "user not found"]) {
        format!("{server} does not know this private key")
    } else if has(&["check the requested id and the server address"]) {
        format!("There is no Passbolt at {server}")
    } else {
        let line = said.lines().map(str::trim).find(|x| x.starts_with("Error:")).or(said.lines().map(str::trim).rfind(|x| !x.is_empty())).unwrap_or("It stopped without saying why");
        line.trim_start_matches("Error:").trim().chars().take(200).collect()
    }
}

/// The name and address in a private key, for people; None: it is none.
fn owner(armored: &str) -> Option<String> {
    let body = armored.split_once("-----BEGIN PGP PRIVATE KEY BLOCK-----")?.1.split_once("-----END PGP PRIVATE KEY BLOCK-----")?.0;
    // (headers, an empty line, the key, and a checksum)
    let lines = body.lines().map(str::trim);
    let text: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(lines.filter(|l| !l.contains(':') && !l.starts_with('=')).collect());
    let data = zeroize::Zeroizing::new(STANDARD.decode(text.as_bytes()).ok()?);
    let mut b: &[u8] = &data;
    let mut id = String::new();
    while let Some((&tag, rest)) = b.split_first() {
        let number = |b: &[u8], n: usize| b.get(..n).map(|b| b.iter().fold(0usize, |a, x| a << 8 | *x as usize));
        let (kind, skip, length) = if tag & 0x40 != 0 {
            let (s, l) = match *rest.first()? as usize {
                l @ 0..=191 => (1, l),
                l @ 192..=223 => (2, ((l - 192) << 8) + *rest.get(1)? as usize + 192),
                255 => (5, number(rest.get(1..)?, 4)?),
                _ => return None,
            };
            (tag & 63, s, l)
        } else {
            let s = [1, 2, 4].get((tag & 3) as usize).copied()?;
            (tag >> 2 & 15, s, number(rest, s)?)
        };
        let packet = rest.get(skip..skip.checked_add(length)?)?;
        // 13: a user's name
        if kind == 13 && id.is_empty() {
            id = String::from_utf8_lossy(packet).into();
        }
        b = &rest[skip + length..];
    }
    Some(match id.rsplit_once('<') {
        Some((_, mail)) => mail.trim_end_matches('>').trim().to_string(),
        None => id.trim().to_string(),
    })
}

/// The key of one-time codes as the tool wants it.
fn code_key(text: &str) -> Option<Secret> {
    let text = text.trim();
    let key = if text.starts_with("otpauth://") { url::Url::parse(text).ok()?.query_pairs().find(|(k, _)| k == "secret")?.1.into_owned() } else { text.to_string() };
    let key = Secret::new(key.chars().filter(|c| !matches!(c, ' ' | '-' | '=')).collect::<String>().to_uppercase());
    // (six digits are a code, not the key)
    (key.len() >= 16 && crate::otp::Otp::parse(&key).is_some()).then_some(key)
}

/// A key file is small; a wrong choice may be a film.
fn read_key(path: &str) -> Result<Secret, String> {
    let e = |e: std::io::Error| format!("The key file cannot be read: {e}");
    if std::fs::metadata(path).map_err(e)?.len() > 200_000 {
        return Err("This file is not a Passbolt recovery kit".into());
    }
    let raw = zeroize::Zeroizing::new(std::fs::read(path).map_err(e)?);
    Ok(Secret::new(String::from_utf8_lossy(&raw).into_owned()))
}

pub fn connect(m: &mut Manager, password: &str, file: &str, ask: &dyn Ask) -> Result<(), String> {
    m.server = m.server.trim_end_matches('/').to_string();
    if !m.server.contains("://") {
        m.server.insert_str(0, "https://");
    }
    if !m.server.starts_with("https://") {
        return Err("The server needs an address with https://".into());
    }
    let key = read_key(file)?;
    m.account = owner(&key).ok_or("There is no private key in this file. It is the recovery kit that Passbolt gave you")?;
    m.secrets.insert("key".into(), key);
    m.secrets.insert("password".into(), Secret::new(password.to_string()));
    ask.step(Step::Doing("Signing in…".into()));
    match call(m, &["list", "resource", "--json", "--column", "id"]) {
        Err(e) if e == CODES => {}
        r => return r.map(|_| ()),
    }
    // it wants a code each time it signs in, so a code of now is not enough
    let key = ask.step(Step::Code("Passbolt asks for one-time codes. Give the key they are made with, not a code: Passbolt shows it when you set them up, and it is under Codes if you added them to Passwords".into())).ok_or(super::CANCELLED)?;
    m.secrets.insert("codes".into(), code_key(&key).ok_or("That is a code, not the key it is made with")?);
    ask.step(Step::Doing("Signing in…".into()));
    call(m, &["list", "resource", "--json", "--column", "id"]).map(|_| ()).map_err(|e| if e == CODES { "The codes made with this key are not accepted. Passbolt can only be used here with codes of an authenticator app".into() } else { e })
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Entry {
    id: String,
    name: String,
    username: String,
    uri: String,
    modified_timestamp: Option<String>,
    metadata: Option<Meta>,
    resource_type_id: String,
}

/// The kinds of entries with one-time codes. Passbolt makes their ids from
/// their names, so they are the same on every server.
fn codes(kind: &str) -> Codes {
    match kind {
        // password-description-totp, v5-default-with-totp
        "8cca88d9-a3f6-56df-b860-3ef08de5c5c4" | "7438294d-f71c-5164-ba95-d9e60e295564" => Codes::Too,
        // totp, v5-totp-standalone
        "05ba5c75-504d-5ad6-819a-83af68867d86" | "bb2280b5-c4d9-569c-9337-62b307f1139c" => Codes::Only,
        _ => Codes::Untold,
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Meta {
    uris: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct One {
    password: Secret,
    secret: Option<Hidden>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Hidden {
    totp: Option<Totp>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Totp {
    secret_key: Secret,
    algorithm: String,
    digits: Option<u32>,
    period: Option<u32>,
}

fn parse(json: &str) -> Result<Vec<Login>, String> {
    let all: Option<Vec<Entry>> = serde_json::from_str(json).map_err(|e| format!("Passbolt's answer is not understood: {e}"))?;
    Ok(all
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let mut urls = e.metadata.and_then(|m| m.uris).unwrap_or_default();
            if !e.uri.is_empty() && !urls.contains(&e.uri) {
                urls.insert(0, e.uri);
            }
            urls.retain(|u| !u.trim().is_empty());
            Login { id: e.id, title: e.name, username: e.username, urls, codes: codes(&e.resource_type_id.to_lowercase()), modified: super::time(e.modified_timestamp.as_deref()), ..Default::default() }
        })
        .collect())
}

fn parse_one(json: &str) -> Result<(Secret, Secret), String> {
    let e: One = serde_json::from_str(json).map_err(|e| format!("Passbolt's answer is not understood: {e}"))?;
    let codes = e.secret.and_then(|s| s.totp).filter(|t| !t.secret_key.is_empty()).map(|t| {
        let hash = if t.algorithm.is_empty() { "SHA1" } else { &t.algorithm };
        Secret::new(format!("otpauth://totp/Passbolt?secret={}&algorithm={hash}&digits={}&period={}", t.secret_key.replace([' ', '='], ""), t.digits.unwrap_or(6), t.period.unwrap_or(30)))
    });
    Ok((e.password, codes.unwrap_or_default()))
}

/// Later on: codes are wanted that were not before, or were made anew.
fn again(e: String) -> String {
    if e == CODES { super::AGAIN.into() } else { e }
}

pub fn fetch(m: &Manager) -> Result<Vec<Login>, String> {
    let mut args = vec!["list", "resource", "--json"];
    for c in ["id", "name", "username", "uri", "modified_timestamp", "metadata", "resource_type_id"] {
        args.extend(["--column", c]);
    }
    parse(&call(m, &args).map_err(again)?)
}

pub fn reveal(m: &Manager, login: &str) -> Result<(Secret, Secret), String> {
    parse_one(&call(m, &["get", "resource", "--json", "--id", login]).map_err(again)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two packets, one with a new and one with an old header; no real key.
    fn kit(name: &str) -> String {
        let mut b = vec![0xc5, 3, 1, 2, 3, 0xb4, name.len() as u8];
        b.extend(name.as_bytes());
        format!("Dear me\n-----BEGIN PGP PRIVATE KEY BLOCK-----\r\nVersion: 1\r\n\r\n{}\r\n=abcd\r\n-----END PGP PRIVATE KEY BLOCK-----\r\n", STANDARD.encode(b))
    }

    #[test]
    fn whose_key() {
        assert_eq!(owner(&kit("Ada <ada@example.org>")).unwrap(), "ada@example.org");
        assert_eq!(owner(&kit("ada")).unwrap(), "ada");
        assert!(owner("hello").is_none());
        assert!(owner(&kit("Ada").replace("PRIVATE", "PUBLIC")).is_none());
        // cut off
        let whole = STANDARD.decode("xQMBAgO0A0FkYQ==").unwrap();
        for n in 1..whole.len() {
            owner(&format!("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{}\n-----END PGP PRIVATE KEY BLOCK-----", STANDARD.encode(&whole[..n])));
        }
    }

    #[test]
    fn keys_of_codes() {
        assert_eq!(code_key(" jbsw y3dp ehpk 3pxp ").unwrap().as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(code_key("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=b").unwrap().as_str(), "JBSWY3DPEHPK3PXP");
        assert!(code_key("123456").is_none() && code_key("").is_none() && code_key("otpauth://totp/a").is_none());
    }

    #[test]
    fn answers() {
        assert!(parse("[]").unwrap().is_empty() && parse("null").unwrap().is_empty());
        assert!(parse("x").is_err());
        let l = parse(r#"[{"id":"1","name":"Shop","username":"max","uri":"https://a.example","modified_timestamp":"2026-12-24T10:00:00Z","metadata":{"uris":["https://a.example","https://b.example"]}},{"id":"2","name":"Bare","metadata":null,"resource_type_id":"05ba5c75-504d-5ad6-819a-83af68867d86"},{"id":"3","name":"Both","resource_type_id":"7438294d-f71c-5164-ba95-d9e60e295564"}]"#).unwrap();
        assert_eq!([l[0].codes, l[1].codes, l[2].codes], [Codes::Untold, Codes::Only, Codes::Too]);
        assert!(l[1].only_code() && !l[2].only_code() && l[2].has_codes() && !l[0].has_codes());
        assert_eq!((l[0].title.as_str(), l[0].urls.len(), l[1].urls.len()), ("Shop", 2, 0));
        assert!(l[0].password.is_none() && l[0].modified > 0);
        let (p, o) = parse_one(r#"{"password":"p","secret":{"totp":{"secret_key":"JBSWY3DPEHPK3PXP","algorithm":"SHA256","digits":8,"period":60}}}"#).unwrap();
        assert_eq!(p.as_str(), "p");
        assert_eq!(crate::otp::Otp::parse(&o).unwrap().at(0).0.len(), 8);
        assert!(parse_one(r#"{"password":"p","secret":{"password":"p"}}"#).unwrap().1.is_empty());
    }

    /// As version 0.5.3 says them.
    #[test]
    fn errors() {
        let s = "https://pass.example.org";
        for (said, want) in [
            ("Error: logging in: getting CSRF Token: MFA callback is not defined", CODES),
            ("Error: logging in: getting CSRF Token: handling MFA callback: failed MFA Challenge after 4 attempts: API error (code 400): Something went wrong when validating the one-time password.", CODES),
            ("Error: creating Client: get Private Key: unlock Key: gopenpgp: error in unlocking key", "The passphrase is not right"),
            ("Error: logging in: API error (code 400): There is no user associated with this key. User not found.", "https://pass.example.org does not know this private key"),
            ("Error: logging in: Get: dial tcp: lookup pass.example.org: no such host", "https://pass.example.org cannot be reached"),
            ("Error: logging in: not found, check the requested ID and the server address: API error (code 404)", "There is no Passbolt at https://pass.example.org"),
            ("Error: something else", "something else"),
        ] {
            assert_eq!(explain(said, s), want);
        }
    }
}
