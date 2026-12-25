//! A login: a name and a password for a site or an app, wherever it is kept.

use crate::vault::Secret;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

/// What a manager tells of one-time codes, when it keeps their key to itself.
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Codes {
    /// nothing: they may be there or not
    #[default]
    Untold,
    /// next to the password
    Too,
    /// there is no password
    Only,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    /// where it is kept knows it by this
    pub id: String,
    pub title: String,
    pub username: String,
    /// None: its manager has to be asked
    pub password: Option<Secret>,
    pub urls: Vec<String>,
    /// what one-time codes are made with (a key or `otpauth://`)
    pub totp: Secret,
    /// when `totp` is empty: its manager has to be asked
    pub codes: Codes,
    pub notes: Secret,
    /// its manager wants the password again before it is shown
    pub careful: bool,
    pub modified: i64,
}

fn parse(text: &str) -> Option<Url> {
    let text = text.trim();
    let url = if text.contains("://") { Url::parse(text) } else { Url::parse(&format!("https://{text}")) };
    url.ok().filter(|u| u.host_str().is_some_and(|h| !h.is_empty()))
}

/// The host of an address, with or without `https://`.
pub fn host(text: &str) -> Option<String> {
    let url = parse(text)?;
    Some(url.host_str()?.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_lowercase())
}

/// The part of a host that one owner has (`example.co.uk`); a number or a
/// name of the own network is only itself.
pub fn site(host: &str) -> &str {
    let number = matches!(Host::parse(host), Ok(Host::Ipv4(_) | Host::Ipv6(_))) || host.contains(':');
    if number || !host.contains('.') { host } else { psl::domain_str(host).unwrap_or(host) }
}

impl Login {
    pub fn hosts(&self) -> impl Iterator<Item = String> + '_ {
        self.urls.iter().filter_map(|u| host(u))
    }

    /// `https://www.example.com`: what a browser goes by
    pub fn origins(&self) -> Vec<String> {
        let mut all: Vec<String> = Vec::new();
        for u in self.urls.iter().filter_map(|u| parse(u)).filter(|u| matches!(u.scheme(), "https" | "http")) {
            let o = u.origin().ascii_serialization();
            if !all.contains(&o) {
                all.push(o);
            }
        }
        all
    }

    /// How well it is for this host: 2 the same one, 1 the same site.
    pub fn fits(&self, wanted: &str) -> u8 {
        let www = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
        self.hosts().map(|h| if www(&h) == www(wanted) { 2 } else { (site(&h) == site(wanted)) as u8 }).max().unwrap_or(0)
    }

    /// It has one-time codes, and no password: nothing to sign in with yet.
    pub fn only_code(&self) -> bool {
        self.codes == Codes::Only || !self.totp.is_empty() && self.password.as_ref().is_some_and(|p| p.is_empty())
    }

    /// It is known to have one-time codes.
    pub fn has_codes(&self) -> bool {
        !self.totp.is_empty() || self.codes != Codes::Untold
    }

    pub fn matches(&self, search: &str) -> bool {
        let all = format!("{} {} {}", self.title, self.username, self.urls.join(" ")).to_lowercase();
        search.to_lowercase().split_whitespace().all(|w| all.contains(w))
    }

    /// The first letter, for its picture.
    pub fn name(&self) -> String {
        match self.title.trim() {
            "" => self.hosts().next().unwrap_or_else(|| if self.username.is_empty() { "Login".into() } else { self.username.clone() }),
            t => t.to_string(),
        }
    }
}

const LETTERS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SIGNS: &[u8] = b"!#%&*+-=?@_";

/// A new password: some of each, without letters that look the same.
pub fn generate(length: usize, signs: bool) -> Secret {
    use rand::{rngs::OsRng, seq::SliceRandom, Rng};
    let length = length.max(8);
    let sets: Vec<&[u8]> = if signs { vec![LETTERS, DIGITS, SIGNS] } else { vec![LETTERS, DIGITS] };
    let all = sets.concat();
    let mut p = zeroize::Zeroizing::new(Vec::with_capacity(length));
    p.extend(sets.iter().map(|s| s[OsRng.gen_range(0..s.len())]));
    while p.len() < length {
        p.push(all[OsRng.gen_range(0..all.len())]);
    }
    p.shuffle(&mut OsRng);
    Secret::new(p.iter().map(|b| *b as char).collect())
}

/// Logins from the CSV file that any other password manager or browser can
/// write. They all have a line with names, and no two the same ones.
pub fn from_csv(text: &str) -> Result<Vec<Login>, String> {
    let mut rows = csv(text.trim_start_matches('\u{feff}')).into_iter();
    let names: Vec<String> = rows.next().ok_or("The file is empty")?.iter().map(|n| n.trim().to_lowercase()).collect();
    let column = |all: &[&str]| all.iter().find_map(|w| names.iter().position(|n| n == w));
    let password = column(&["password", "login_password", "wachtwoord", "pass"]).ok_or("This is not a file with passwords")?;
    let user = column(&["username", "login_username", "user name", "user", "login", "gebruikersnaam"]);
    let email = column(&["email", "e-mail"]);
    let url = column(&["url", "login_uri", "website", "urls", "web site", "uri", "website url"]);
    let title = column(&["title", "name", "account", "item name"]);
    let notes = column(&["notes", "note", "extra", "comments"]);
    let totp = column(&["totp", "login_totp", "otpauth", "otpauth uri", "otp", "one-time password", "totpauth"]);
    let mut all = Vec::new();
    for row in rows {
        let get = |c: Option<usize>| c.and_then(|c| row.get(c)).map(|v| v.trim().to_string()).unwrap_or_default();
        let (username, mail) = (get(user), get(email));
        let l = Login {
            id: crate::vault::new_id(),
            title: get(title),
            username: if username.is_empty() { mail } else { username },
            password: Some(row.get(password).cloned().unwrap_or_default().into()),
            urls: get(url).split([',', '\n']).map(str::trim).filter(|u| !u.is_empty()).map(String::from).collect(),
            totp: get(totp).into(),
            notes: get(notes).into(),
            careful: false,
            codes: Codes::Untold,
            modified: glib::real_time() / 1_000_000,
        };
        if !l.password.as_ref().is_some_and(|p| p.is_empty()) || !l.totp.is_empty() {
            all.push(l);
        }
    }
    if all.is_empty() { Err("There are no passwords in this file".into()) } else { Ok(all) }
}

fn csv(text: &str) -> Vec<Vec<String>> {
    let first = text.lines().next().unwrap_or("");
    let comma = if first.matches(';').count() > first.matches(',').count() { ';' } else { ',' };
    let (mut rows, mut row, mut cell, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' if quoted => quoted = false,
            c if quoted => cell.push(c),
            '"' if cell.is_empty() => quoted = true,
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            c if c == comma => row.push(std::mem::take(&mut cell)),
            c => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows.retain(|r| r.iter().any(|c| !c.is_empty()));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(urls: &[&str]) -> Login {
        Login { urls: urls.iter().map(|u| u.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn hosts_and_sites() {
        assert_eq!(host("https://User@WWW.Example.com:8443/a?b"), Some("www.example.com".into()));
        assert_eq!(host("example.org/login"), Some("example.org".into()));
        assert_eq!(host("http://[::1]:80/"), Some("::1".into()));
        assert_eq!(host("not a host"), None);
        assert_eq!(host(""), None);
        for (h, s) in [("a.b.example.co.uk", "example.co.uk"), ("192.168.1.4", "192.168.1.4"), ("nas", "nas"), ("max.github.io", "max.github.io"), ("::1", "::1")] {
            assert_eq!(site(h), s);
        }
    }

    #[test]
    fn fits_a_host() {
        let l = with(&["https://www.github.com/login", "androidapp://com.github", "http://10.0.0.2:3000"]);
        assert_eq!(l.fits("github.com"), 2);
        assert_eq!(l.fits("gist.github.com"), 1);
        assert_eq!(l.fits("10.0.0.2"), 2);
        assert_eq!(l.fits("10.0.0.3"), 0);
        // somebody else's
        assert_eq!(l.fits("github.com.evil.org"), 0);
        assert_eq!(with(&["https://max.github.io"]).fits("eve.github.io"), 0);
        assert_eq!(l.origins(), ["https://www.github.com", "http://10.0.0.2:3000"]);
    }

    #[test]
    fn makes_passwords() {
        for signs in [true, false] {
            let p = generate(20, signs);
            assert_eq!(p.len(), 20);
            assert!(p.bytes().any(|b| DIGITS.contains(&b)) && p.bytes().any(|b| LETTERS.contains(&b)));
            assert_eq!(p.bytes().any(|b| SIGNS.contains(&b)), signs);
        }
        assert_ne!(*generate(20, true), *generate(20, true));
    }

    #[test]
    fn reads_the_files_of_others() {
        let chrome = "name,url,username,password,note\nExample,https://example.com/,max,\"a,\"\"b\"\"\nc\",\n";
        let l = &from_csv(chrome).unwrap()[0];
        assert_eq!((l.title.as_str(), l.username.as_str(), l.password.as_ref().unwrap().as_str()), ("Example", "max", "a,\"b\"\nc"));
        let bitwarden = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\r\n,,login,A,n,,0,https://a.org,me,pw,JBSW\r\n,,note,B,text,,0,,,,\r\n";
        let all = from_csv(bitwarden).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].totp.as_str(), all[0].notes.as_str(), all[0].urls[0].as_str()), ("JBSW", "n", "https://a.org"));
        let apple = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\nB,https://b.org,,x,,\n";
        assert_eq!(from_csv(apple).unwrap()[0].title, "B");
        assert_eq!(from_csv("Name;Password\na;b,c\n").unwrap()[0].password.as_ref().unwrap().as_str(), "b,c");
        assert!(from_csv("a,b\n1,2\n").is_err() && from_csv("").is_err());
    }
}
