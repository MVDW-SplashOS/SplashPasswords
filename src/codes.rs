//! What the QR codes for one-time codes say: `otpauth://`, and the ones
//! Google Authenticator makes to move its accounts to another phone.

use crate::login::{site, Login};
use crate::otp::Otp;
use crate::vault::{new_id, Secret};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use std::collections::BTreeMap;
use url::Url;
use zeroize::Zeroizing;

/// An account that has codes.
#[derive(Clone, PartialEq)]
pub struct Found {
    pub issuer: String,
    pub account: String,
    pub key: Secret,
}

/// One of the QR codes that belong together.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Part {
    pub batch: i64,
    pub index: usize,
    pub of: usize,
}

#[derive(Clone, Default)]
pub struct Read {
    pub found: Vec<Found>,
    /// the names of those that cannot be used here
    pub left: Vec<String>,
    pub part: Option<Part>,
}

/// The same key and kind of code, however it is written down.
pub fn same(a: &str, b: &str) -> bool {
    matches!((Otp::parse(a), Otp::parse(b)), (Some(a), Some(b)) if a == b)
}

/// The text of a QR code, or what somebody typed.
pub fn read(text: &str) -> Result<Read, String> {
    let text = text.trim();
    let scheme = text.split_once(':').map(|(s, _)| s.to_lowercase()).unwrap_or_default();
    match scheme.as_str() {
        "otpauth" => one(text),
        "otpauth-migration" => google(text),
        "steam" if Otp::parse(text).is_some() => Ok(Read { found: vec![Found { issuer: "Steam".into(), account: String::new(), key: Secret::new(text.into()) }], ..Default::default() }),
        // (what their own apps register with)
        "phonefactor" | "msauth" | "microsoft-authenticator" | "ms-authenticator" => Err("This QR code only works in Microsoft's own app. Go back on that page and choose “Set up a different authenticator app”: that one works here.".into()),
        "duo" | "oktaverify" | "com.okta.authenticator" | "authy" | "mobileid" => Err("This QR code only works in the app of its maker. Look on that page for another authenticator app, or for a code.".into()),
        _ => Err("This QR code is not one for one-time codes".into()),
    }
}

fn one(text: &str) -> Result<Read, String> {
    let bad = || "The key in it is not understood".to_string();
    let url = Url::parse(text).map_err(|_| bad())?;
    let label = percent(url.path().trim_start_matches('/'));
    let query: BTreeMap<String, String> = url.query_pairs().map(|(k, v)| (k.to_lowercase(), v.into())).collect();
    let (issuer, account) = names(&label, query.get("issuer").map_or("", |s| s));
    let kind = url.host_str().unwrap_or("").to_lowercase();
    if kind == "hotp" {
        return Ok(Read { left: vec![called(&issuer, &account)], ..Default::default() });
    }
    // (the host of an address like this keeps its capitals)
    let key = text.replacen(url.host_str().unwrap_or(""), &kind, 1);
    let key = if let Some(rest) = key.get(..10).filter(|s| s.eq_ignore_ascii_case("otpauth://")).map(|_| &key[10..]) { format!("otpauth://{rest}") } else { key };
    Otp::parse(&key).ok_or_else(bad)?;
    Ok(Read { found: vec![Found { issuer, account, key: Secret::new(key) }], ..Default::default() })
}

fn called(issuer: &str, account: &str) -> String {
    match (issuer, account) {
        ("", "") => "An account without a name".into(),
        ("", a) => a.into(),
        (i, "") => i.into(),
        (i, a) => format!("{i} ({a})"),
    }
}

/// `Issuer:account`, where the issuer can also be given apart.
fn names(label: &str, issuer: &str) -> (String, String) {
    let (label, issuer) = (label.trim(), issuer.trim());
    let (before, account) = label.split_once(':').map_or(("", label), |(a, b)| (a.trim(), b.trim()));
    (if issuer.is_empty() { before } else { issuer }.to_string(), account.to_string())
}

fn percent(text: &str) -> String {
    let b = text.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
        match (b[i], hex(b.get(i + 1)), hex(b.get(i + 2))) {
            (b'%', Some(a), Some(c)) => {
                out.push((a * 16 + c) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into()
}

fn base32(key: &[u8]) -> Zeroizing<String> {
    let (mut out, mut have, mut bits) = (Zeroizing::new(String::new()), 0u32, 0);
    for b in key {
        have = have << 8 | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(have >> bits) as usize & 31] as char);
            have &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(have << (5 - bits)) as usize & 31] as char);
    }
    out
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// The fields of a protobuf message.
fn fields(mut b: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    fn number(b: &mut &[u8]) -> Option<u64> {
        let mut n = 0u64;
        for i in 0..10 {
            let (c, rest) = b.split_first()?;
            *b = rest;
            n |= ((*c & 127) as u64) << (i * 7);
            if *c < 128 {
                return Some(n);
            }
        }
        None
    }
    let mut all = Vec::new();
    while !b.is_empty() {
        let tag = number(&mut b)?;
        let length = match tag & 7 {
            0 => {
                all.push((tag >> 3, Value::Number(number(&mut b)?)));
                continue;
            }
            1 => 8,
            2 => usize::try_from(number(&mut b)?).ok()?,
            5 => 4,
            _ => return None,
        };
        let (v, rest) = (b.get(..length)?, b.get(length..)?);
        b = rest;
        if tag & 7 == 2 {
            all.push((tag >> 3, Value::Bytes(v)));
        }
    }
    Some(all)
}

/// `otpauth-migration://offline?data=…`: up to ten accounts, and more QR codes
/// when there are more.
fn google(text: &str) -> Result<Read, String> {
    let bad = || "This QR code of Google Authenticator is not understood".to_string();
    let url = Url::parse(text).map_err(|_| bad())?;
    let data = url.query_pairs().find(|(k, _)| k == "data").ok_or_else(bad)?.1;
    // (a + that was not escaped is a space by now)
    let data: Zeroizing<String> = Zeroizing::new(data.chars().filter(|c| *c != '=').map(|c| match c {
        ' ' | '-' => '+',
        '_' => '/',
        c => c,
    }).collect());
    let data = Zeroizing::new(STANDARD_NO_PAD.decode(data.as_bytes()).map_err(|_| bad())?);
    let mut read = Read::default();
    let mut part = Part { batch: 0, index: 0, of: 1 };
    for f in fields(&data).ok_or_else(bad)? {
        match f {
            (1, Value::Bytes(b)) => account(b, &mut read).ok_or_else(bad)?,
            (3, Value::Number(n)) => part.of = n.clamp(1, 100) as usize,
            (4, Value::Number(n)) => part.index = n.min(99) as usize,
            (5, Value::Number(n)) => part.batch = n as i64,
            _ => {}
        }
    }
    if read.found.is_empty() && read.left.is_empty() {
        return Err(bad());
    }
    read.part = Some(part).filter(|p| p.of > 1 && p.index < p.of);
    Ok(read)
}

fn account(b: &[u8], read: &mut Read) -> Option<()> {
    let (mut key, mut name, mut issuer) = (&b[..0], String::new(), String::new());
    let (mut hash, mut digits, mut kind) = (0, 0, 0);
    for f in fields(b)? {
        match f {
            (1, Value::Bytes(v)) => key = v,
            (2, Value::Bytes(v)) => name = String::from_utf8_lossy(v).into(),
            (3, Value::Bytes(v)) => issuer = String::from_utf8_lossy(v).into(),
            (4, Value::Number(n)) => hash = n,
            (5, Value::Number(n)) => digits = n,
            (6, Value::Number(n)) => kind = n,
            _ => {}
        }
    }
    let (issuer, account) = names(&name, &issuer);
    // 1: by a counter, not by the time
    let hash = match hash {
        0 | 1 => "",
        2 => "&algorithm=SHA256",
        3 => "&algorithm=SHA512",
        _ => "?",
    };
    if kind == 1 || hash == "?" || key.is_empty() {
        read.left.push(called(&issuer, &account));
        return Some(());
    }
    let mut url = Url::parse("otpauth://totp/").expect("an address");
    let label = if issuer.is_empty() { account.clone() } else { format!("{issuer}:{account}") };
    url.set_path(&label);
    if !issuer.is_empty() {
        url.query_pairs_mut().append_pair("issuer", &issuer);
    }
    let and = if issuer.is_empty() { "?" } else { "&" };
    let key = format!("{url}{and}secret={}{hash}{}", *base32(key), if digits == 2 { "&digits=8" } else { "" });
    read.found.push(Found { issuer, account, key: Secret::new(key) });
    Some(())
}

/// Letters and digits only.
fn plain(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

impl Found {
    pub fn name(&self) -> String {
        called(&self.issuer, &self.account)
    }

    /// Whether this is the account of that login: the same name at the same
    /// place.
    pub fn belongs(&self, l: &Login) -> bool {
        let issuer = plain(&self.issuer);
        if issuer.is_empty() || self.account.is_empty() || !l.username.trim().eq_ignore_ascii_case(self.account.trim()) {
            return false;
        }
        // (they sign in somewhere else than their name says)
        let also: &[&str] = match issuer.as_str() {
            "microsoft" => &["live", "microsoftonline", "outlook", "office"],
            "google" => &["gmail", "youtube"],
            _ => &[],
        };
        let is = |t: &str| {
            let t = plain(t);
            t == issuer || also.contains(&t.as_str())
        };
        is(&l.title) || l.hosts().any(|h| is(site(&h).split('.').next().unwrap_or("")) || is(site(&h)))
    }

    pub fn login(&self) -> Login {
        Login { id: new_id(), title: self.issuer.clone(), username: self.account.clone(), password: Some(Secret::default()), totp: self.key.clone(), modified: glib::real_time() / 1_000_000, ..Default::default() }
    }
}

/// Puts them with one's own logins. With how many it had a new code for.
pub fn keep(logins: &mut Vec<Login>, found: &[Found]) -> usize {
    let mut n = 0;
    for f in found {
        if logins.iter().any(|l| !l.totp.is_empty() && same(&l.totp, &f.key)) {
            continue;
        }
        n += 1;
        // (only when it can be no other one)
        let mut at = logins.iter_mut().filter(|l| l.totp.is_empty() && f.belongs(l));
        match (at.next(), at.next()) {
            (Some(l), None) => (l.totp, l.modified) = (f.key.clone(), glib::real_time() / 1_000_000),
            _ => logins.push(f.login()),
        }
    }
    n
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn put(out: &mut Vec<u8>, field: u8, v: &[u8]) {
        out.push(field << 3 | 2);
        assert!(v.len() < 16_384);
        if v.len() > 127 {
            out.push(v.len() as u8 | 128);
            out.push((v.len() >> 7) as u8);
        } else {
            out.push(v.len() as u8);
        }
        out.extend(v);
    }

    /// (key, name, issuer, hash, digits, kind) as Google writes them
    pub fn export(all: &[(&[u8], &str, &str, u8, u8, u8)], of: u8, index: u8) -> String {
        let mut b = Vec::new();
        for (key, name, issuer, hash, digits, kind) in all {
            let mut a = Vec::new();
            put(&mut a, 1, key);
            put(&mut a, 2, name.as_bytes());
            put(&mut a, 3, issuer.as_bytes());
            a.extend([4 << 3, *hash, 5 << 3, *digits, 6 << 3, *kind]);
            put(&mut b, 1, &a);
        }
        // version, size, index, and an id that is negative: ten bytes
        b.extend([2 << 3, 1, 3 << 3, of, 4 << 3, index, 5 << 3]);
        b.extend([0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1]);
        let data = base64::engine::general_purpose::STANDARD.encode(b).replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
        format!("otpauth-migration://offline?data={data}")
    }

    #[test]
    fn one_account() {
        let r = read("otpauth://totp/Big%20Shop:max%40example.org?secret=JBSWY3DPEHPK3PXP&issuer=Big%20Shop").unwrap();
        assert_eq!((r.found[0].issuer.as_str(), r.found[0].account.as_str()), ("Big Shop", "max@example.org"));
        assert!(same(&r.found[0].key, "jbsw y3dp ehpk 3pxp") && r.part.is_none());
        let r = read("OTPAUTH://TOTP/max?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!((r.found[0].issuer.as_str(), r.found[0].account.as_str()), ("", "max"));
        assert_eq!(read("otpauth://hotp/A:b?secret=JBSW&counter=1").unwrap().left, ["A (b)"]);
        assert!(read("otpauth://totp/A:b?secret=1").is_err_and(|e| e.contains("key")));
        assert!(!same("JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8") && !same("", ""));
        // others
        assert!(read("phonefactor://activate_account?code=1&url=x").is_err_and(|e| e.contains("different authenticator app")));
        assert!(read("https://example.org").is_err() && read("").is_err());
    }

    #[test]
    fn from_google() {
        let key = b"Hello!\xde\xad\xbe\xef";
        let text = export(&[(key, "Example:max@example.org", "Example", 1, 1, 2), (b"12345678901234567890", "b & c", "", 3, 2, 2), (key, "old", "Bank", 1, 1, 1)], 2, 1);
        for text in [text.clone(), text.replace("%2B", "+").replace("%3D", "")] {
            let r = read(&text).unwrap();
            assert_eq!(r.part.map(|p| (p.batch, p.index, p.of)), Some((-5, 1, 2)));
            assert_eq!(r.left, ["Bank (old)"]);
            let [a, b] = &r.found[..] else { panic!() };
            assert_eq!((a.issuer.as_str(), a.account.as_str(), b.account.as_str()), ("Example", "max@example.org", "b & c"));
            assert!(same(&a.key, "JBSWY3DPEHPK3PXP"));
            assert!(same(&b.key, "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=8"));
            // what is kept says the same when it is read again
            assert!(read(&b.key).unwrap().found[0].account == "b & c" && read(&a.key).unwrap().found[0].issuer == "Example");
        }
        assert_eq!(read(&export(&[(key, "a", "", 0, 0, 0)], 1, 0)).unwrap().part, None);
        for bad in ["otpauth-migration://offline", "otpauth-migration://offline?data=", "otpauth-migration://offline?data=!!", "otpauth-migration://offline?data=CgUKA0", "otpauth-migration://offline?data=//////////////"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn kept_with_the_right_login() {
        let l = |id: &str, title: &str, user: &str, url: &str| Login { id: id.into(), title: title.into(), username: user.into(), urls: vec![url.into()], password: Some(Secret::new("x".into())), ..Default::default() };
        let mut all = vec![l("a", "", "Max@Example.org", "https://login.live.com"), l("b", "Git", "max", "https://github.com"), l("c", "Work", "max", "https://github.com")];
        let f = |issuer: &str, account: &str, key: &str| Found { issuer: issuer.into(), account: account.into(), key: Secret::new(key.into()) };
        let found = [f("Microsoft", "max@example.org", "JBSWY3DP"), f("GitHub", "max", "JBSWY3DPEHPK3PXP"), f("GitHub", "eve", "GEZDGNBV")];
        assert_eq!(keep(&mut all, &found), 3);
        // two could be it: neither is
        assert!(!all[0].totp.is_empty() && all[1].totp.is_empty() && all[2].totp.is_empty() && all.len() == 5);
        assert!(all[3].only_code() && !all[0].only_code() && !all[1].only_code());
        assert_eq!(keep(&mut all, &found), 0, "the same QR code twice");
    }
}
