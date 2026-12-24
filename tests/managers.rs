//! Against a real server and the makers' own tools (tests/managers.sh starts
//! them): `cargo test --test managers -- --ignored`.

use splash_passwords::managers::{Ask, Kind, Manager, Step, AGAIN};
use splash_passwords::otp::Otp;
use splash_passwords::vault::Secret;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

struct Me {
    codes: Mutex<Vec<String>>,
    steps: Mutex<Vec<String>>,
    no: AtomicBool,
}

impl Ask for Me {
    fn step(&self, step: Step) -> Option<Secret> {
        let (text, code) = match step {
            Step::Doing(t) | Step::Open(t) => (t, false),
            Step::Code(t) => (t, true),
        };
        self.steps.lock().unwrap().push(text);
        if code { self.codes.lock().unwrap().pop().map(Secret::new) } else { Some(Secret::default()) }
    }
    fn cancelled(&self) -> &AtomicBool {
        &self.no
    }
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set: see tests/managers.sh"))
}

fn fields(password: &str) -> BTreeMap<String, Secret> {
    [("server", env("BW_TEST_SERVER")), ("account", "me@example.org".into()), ("password", password.into())].into_iter().map(|(k, v)| (k.to_string(), Secret::new(v))).collect()
}

fn me(codes: &[&str]) -> Me {
    Me { codes: Mutex::new(codes.iter().map(|c| c.to_string()).collect()), steps: Mutex::default(), no: AtomicBool::new(false) }
}

#[test]
#[ignore]
fn bitwarden() {
    let mut m = Manager { id: "t1".into(), kind: Kind::Bitwarden, ..Default::default() };
    let e = m.connect(&fields("wrong one"), &me(&[])).err().unwrap();
    assert_eq!(e, "The e-mail address or the master password is not right");
    assert!(!m.dir().exists() && m.secrets.is_empty());

    let secret = env("BW_TEST_CODE");
    // (the code of now was used to switch it on, and each works once)
    let good = Otp::parse(&secret).unwrap().at(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() + 30).0;
    let a = me(&[&good]);
    let all = m.connect(&fields("correct horse"), &a).unwrap();
    assert!(a.steps.lock().unwrap().iter().any(|s| s.contains("two-step")));
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].title.as_str(), all[0].username.as_str(), all[0].password.as_ref().unwrap().as_str(), all[0].urls[0].as_str()), ("Example", "max", "p1 é", "https://www.example.com/login"));
    assert!(m.secrets.keys().eq(["session"]), "the master password is not kept");

    // later, with what the vault remembers
    assert_eq!(m.clone().fetch().unwrap().len(), 1);
    let mut other = m.clone();
    other.secrets.insert("session".into(), Secret::new("AAAA".into()));
    assert_eq!(other.fetch().err().unwrap(), AGAIN);
    m.forget();
    assert!(!m.dir().exists());
}

/// A server that is not there, and one without encryption.
#[test]
#[ignore]
fn no_bitwarden() {
    let mut m = Manager { id: "t2".into(), kind: Kind::Bitwarden, ..Default::default() };
    let mut f = fields("x");
    f.insert("server".into(), Secret::new("https://localhost:1".into()));
    assert_eq!(m.connect(&f, &me(&[])).err().unwrap(), "https://localhost:1 cannot be reached");
    f.insert("server".into(), Secret::new("http://localhost:1".into()));
    assert!(m.connect(&f, &me(&[])).err().unwrap().contains("https://"));
}
