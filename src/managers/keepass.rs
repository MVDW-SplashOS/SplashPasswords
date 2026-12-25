//! KeePass files (KeePassXC, KeePass, KeePassDX…): read here, no tool needed.
//! It is a file that another app changes, so it is never written.

use super::{Login, Manager};
use crate::vault::Secret;
use keepass::{db::GroupRef, error::DatabaseOpenError, Database, DatabaseKey};
use std::fs::File;

pub fn connect(m: &mut Manager, password: &str, key_file: &str) -> Result<(), String> {
    let path = std::fs::canonicalize(&m.account).map_err(|_| "This file is not there")?;
    m.account = path.to_string_lossy().into_owned();
    m.secrets.insert("password".into(), Secret::new(password.to_string()));
    if !key_file.is_empty() {
        m.secrets.insert("key-file".into(), Secret::new(key_file.to_string()));
    }
    Ok(())
}

pub fn fetch(m: &Manager) -> Result<Vec<Login>, String> {
    let mut file = File::open(&m.account).map_err(|_| format!("{} is not there", m.account))?;
    let mut key = DatabaseKey::new();
    let (password, key_file) = (m.secret("password"), m.secret("key-file"));
    if !password.is_empty() || key_file.is_empty() {
        key = key.with_password(password);
    }
    if !key_file.is_empty() {
        let mut f = File::open(key_file).map_err(|_| "The key file is not there")?;
        key = key.with_keyfile(&mut f).map_err(|e| e.to_string())?;
    }
    let db = Database::open(&mut file, key).map_err(|e| match e {
        DatabaseOpenError::Key(_) => if key_file.is_empty() { "That is not the password of this file".to_string() } else { "That is not the password or the key file of this file".into() },
        e => format!("The file cannot be read: {e}"),
    })?;
    let mut all = Vec::new();
    let bin = db.recycle_bin().map(|g| g.id());
    walk(db.root(), &bin, &mut all);
    Ok(all)
}

fn walk(group: GroupRef, bin: &Option<keepass::db::GroupId>, all: &mut Vec<Login>) {
    if Some(group.id()) == *bin {
        return;
    }
    for e in group.entries() {
        let get = |k: &str| e.get(k).unwrap_or("").to_string();
        let login = Login {
            id: e.id().uuid().to_string(),
            title: get("Title"),
            username: get("UserName"),
            password: Some(get("Password").into()),
            // KeePassXC has the others in fields of its own
            urls: std::iter::once(get("URL")).chain((0..20).map(|n| if n == 0 { get("KP2A_URL") } else { get(&format!("KP2A_URL_{n}")) })).filter(|u| !u.is_empty()).collect(),
            totp: totp(&get("otp"), &get("TOTP Seed")),
            notes: get("Notes").into(),
            careful: false,
            codes: Default::default(),
            modified: e.times.last_modification.map(|t| t.and_utc().timestamp()).unwrap_or(0),
        };
        // (a file starts with an empty group and notes without a password)
        if login.password.as_ref().is_some_and(|p| !p.is_empty()) || !login.username.is_empty() || !login.totp.is_empty() {
            all.push(login);
        }
    }
    for g in group.groups() {
        walk(g, bin, all);
    }
}

/// KeePassXC writes an address, older ones `key=…&step=30`, or only the key.
fn totp(otp: &str, seed: &str) -> Secret {
    if otp.is_empty() || otp.starts_with("otpauth://") {
        return Secret::new(if otp.is_empty() { seed } else { otp }.to_string());
    }
    let get = |k: &str| otp.split('&').find_map(|p| p.split_once('=').filter(|(n, _)| *n == k)).map(|(_, v)| v);
    match get("key") {
        Some(key) => Secret::new(format!("otpauth://totp/KeePass?secret={key}&period={}&digits={}", get("step").unwrap_or("30"), get("size").unwrap_or("6"))),
        None => Secret::new(otp.to_string()),
    }
}

#[test]
fn reads_a_file() {
    use super::{Kind, Nobody};
    let t = crate::vault::tests::Tmp::new();
    let mut db = Database::new();
    let mut root = db.root_mut();
    let mut set = |group: &str, title: &str| {
        let mut g = root.add_group();
        g.name = group.into();
        g.add_entry().edit(|e| {
            e.set_unprotected("Title", title);
            e.set_unprotected("UserName", "max");
            e.set_protected("Password", "geheim ✓");
            e.set_unprotected("URL", "https://example.org");
            e.set_unprotected("KP2A_URL_1", "https://example.net");
            e.set_unprotected("otp", "key=JBSWY3DP&step=60&size=8");
        });
        g.id()
    };
    set("Web", "Example");
    let bin = set("Recycle Bin", "Gone");
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(bin.uuid());
    let path = t.0.join("mine.kdbx");
    db.save(&mut File::create(&path).unwrap(), DatabaseKey::new().with_password("open")).unwrap();
    // (for build/passwords/live.py)
    if let Some(to) = std::env::var_os("KEEP_KDBX") {
        std::fs::copy(&path, to).unwrap();
    }

    let nobody = Nobody(Default::default());
    let mut m = Manager { kind: Kind::KeePass, ..Default::default() };
    let mut fields = std::collections::BTreeMap::from([("account".to_string(), Secret::new(path.to_string_lossy().into())), ("password".to_string(), Secret::new("open".into()))]);
    let all = m.connect(&fields, &nobody).unwrap();
    assert_eq!(all.len(), 1);
    let l = &all[0];
    assert_eq!((l.title.as_str(), l.username.as_str(), l.password.as_ref().unwrap().as_str(), l.urls.len()), ("Example", "max", "geheim ✓", 2));
    assert!(crate::otp::Otp::parse(&l.totp).unwrap().period() == 60 && l.modified > 0);
    fields.insert("password".into(), Secret::new("no".into()));
    assert_eq!(m.connect(&fields, &nobody).err().unwrap(), "That is not the password of this file");
    fields.insert("account".into(), Secret::new("/not/there".into()));
    assert!(m.connect(&fields, &nobody).is_err());
}
