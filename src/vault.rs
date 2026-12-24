//! The vault: one file, encrypted with one password, with everything this app
//! keeps: the user's own logins, what apps gave to the keyring, the sign-ins
//! of the password managers and a copy of their logins.
//!
//! The password goes through argon2id to a key that opens a random key, and
//! that one opens the rest (XChaCha20-Poly1305). So a new password does not
//! need everything written again with another key.
//!
//! Outside of the encryption is what is needed to answer apps while it is
//! locked: hashes of the attributes of their items (as other keyrings do), and
//! numbers without a meaning for the logins. Who guesses an attribute
//! can check the guess, so it never has a user name of a manager's login.

use crate::login::Login;
use crate::managers::Manager;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub type Secret = Zeroizing<String>;
pub type Attributes = BTreeMap<String, String>;
type Key = Zeroizing<[u8; 32]>;

const VERSION: u32 = 1;
/// The least a password may have.
pub const SHORTEST: usize = 8;

/// Something an app keeps in the keyring.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    pub id: String,
    pub label: String,
    pub attributes: Attributes,
    /// base64: it can be anything
    pub secret: Secret,
    pub content_type: String,
    pub created: u64,
    pub modified: u64,
}

impl Item {
    pub fn value(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(B64.decode(self.secret.as_bytes()).unwrap_or_default())
    }

    pub fn set_value(&mut self, value: &[u8]) {
        self.secret = Zeroizing::new(B64.encode(value));
    }

    pub fn has(&self, wanted: &Attributes) -> bool {
        wanted.iter().all(|(k, v)| self.attributes.get(k) == Some(v))
    }
}

/// An app may have this login each time it asks for this host.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Grant {
    /// its Flatpak name, or the path of its program
    pub app: String,
    pub name: String,
    pub host: String,
    pub manager: String,
    pub login: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub logins: Vec<Login>,
    pub items: Vec<Item>,
    pub managers: Vec<Manager>,
    /// the logins of the managers, by the manager
    pub cache: BTreeMap<String, Vec<Login>>,
    pub grants: Vec<Grant>,
    /// what Flatpak apps encrypt their own keyring with, by the app
    pub apps: BTreeMap<String, Secret>,
    /// Surf does not get the logins of the managers
    pub not_in_surf: bool,
}

/// What can be known of an item while it is locked.
#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
pub struct Shadow {
    pub id: String,
    pub hashes: Vec<String>,
}

#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Index {
    salt: String,
    pub items: Vec<Shadow>,
    /// the logins that Surf can have
    pub web: Vec<String>,
    /// there are logins to choose from
    pub logins: bool,
}

impl Index {
    fn hash(&self, k: &str, v: &str) -> String {
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(self.salt.as_bytes()).expect("any length");
        mac.update(&(k.len() as u64).to_le_bytes());
        mac.update(k.as_bytes());
        mac.update(v.as_bytes());
        B64.encode(&mac.finalize().into_bytes()[..12])
    }

    pub fn find(&self, wanted: &Attributes) -> Vec<String> {
        let wanted: Vec<String> = wanted.iter().map(|(k, v)| self.hash(k, v)).collect();
        self.items.iter().filter(|s| wanted.iter().all(|h| s.hashes.contains(h))).map(|s| s.id.clone()).collect()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Kdf {
    salt: String,
    memory: u32,
    passes: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct File {
    version: u32,
    kdf: Kdf,
    key: String,
    data: String,
    #[serde(default)]
    index: Index,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// not the password
    Wrong,
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Wrong => f.write_str("That is not the password"),
            Error::Other(e) => f.write_str(e),
        }
    }
}

impl From<Error> for String {
    fn from(e: Error) -> String {
        e.to_string()
    }
}

fn other(e: impl std::fmt::Display) -> Error {
    Error::Other(e.to_string())
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn new_id() -> String {
    random::<16>().iter().map(|b| format!("{b:02x}")).collect()
}

fn derive(password: &str, kdf: &Kdf) -> Result<Key, Error> {
    let salt = B64.decode(&kdf.salt).map_err(other)?;
    // (from the file: no more than this computer can have)
    if kdf.memory > 1 << 20 || kdf.passes > 32 {
        return Err(other("the vault wants too much memory"));
    }
    let params = Params::new(kdf.memory, kdf.passes, 1, Some(32)).map_err(other)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), &salt, &mut *key).map_err(other)?;
    Ok(key)
}

fn seal(key: &Key, what: &str, plain: &[u8]) -> String {
    let nonce = random::<24>();
    let sealed = XChaCha20Poly1305::new((&**key).into()).encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: what.as_bytes() }).expect("small enough");
    B64.encode([&nonce[..], &sealed].concat())
}

fn open(key: &Key, what: &str, sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let all = B64.decode(sealed).ok()?;
    let (nonce, sealed) = (all.get(..24)?, &all[24..]);
    XChaCha20Poly1305::new((&**key).into()).decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: what.as_bytes() }).ok().map(Zeroizing::new)
}

pub struct Vault {
    path: PathBuf,
    file: File,
    key: Key,
    pub data: Data,
}

pub fn dir() -> PathBuf {
    glib::user_data_dir().join("splash-passwords")
}

/// Everything of this app is only for this user.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    private_dir(dir)?;
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&new, path)?;
    // or the new name can be gone after a power cut
    std::fs::File::open(dir)?.sync_all()
}

fn read(path: &Path) -> Result<File, Error> {
    let file: File = serde_json::from_slice(&std::fs::read(path).map_err(other)?).map_err(|e| other(format!("the vault cannot be read: {e}")))?;
    if file.version > VERSION {
        return Err(other("this vault is from a newer version of Passwords"));
    }
    Ok(file)
}

/// What is known while it is locked. None: there is no vault.
pub fn index(path: &Path) -> Option<Index> {
    path.exists().then(|| read(path).map(|f| f.index).unwrap_or_default())
}

impl Vault {
    pub fn create(path: &Path, password: &str) -> Result<Vault, Error> {
        if path.exists() {
            return Err(other("there is a vault already"));
        }
        let kdf = Kdf { salt: B64.encode(random::<16>()), memory: 64 * 1024, passes: 3 };
        let key = Zeroizing::new(random::<32>());
        let wrapped = seal(&derive(password, &kdf)?, "key", &*key);
        let index = Index { salt: B64.encode(random::<16>()), ..Default::default() };
        let mut v = Vault { path: path.into(), file: File { version: VERSION, kdf, key: wrapped, data: String::new(), index }, key, data: Data::default() };
        v.save()?;
        Ok(v)
    }

    pub fn open(path: &Path, password: &str) -> Result<Vault, Error> {
        let file = read(path)?;
        let raw = open(&derive(password, &file.kdf)?, "key", &file.key).ok_or(Error::Wrong)?;
        let key: Key = Zeroizing::new(raw.as_slice().try_into().map_err(other)?);
        let data = open(&key, "data", &file.data).ok_or_else(|| other("the vault is damaged"))?;
        let data = serde_json::from_slice(&data).map_err(|e| other(format!("the vault cannot be read: {e}")))?;
        Ok(Vault { path: path.into(), file, key, data })
    }

    pub fn index(&self) -> &Index {
        &self.file.index
    }

    pub fn save(&mut self) -> Result<(), Error> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data).map_err(other)?);
        self.file.data = seal(&self.key, "data", &plain);
        let index = &self.file.index;
        let items = self.data.items.iter().map(|i| Shadow { id: i.id.clone(), hashes: i.attributes.iter().map(|(k, v)| index.hash(k, v)).collect() }).collect();
        self.file.index.items = items;
        self.file.index.web = if self.data.not_in_surf { Vec::new() } else { self.web().into_iter().map(|w| w.id).collect() };
        self.file.index.logins = !self.data.logins.is_empty() || self.data.cache.values().any(|c| !c.is_empty());
        write_private(&self.path, &serde_json::to_vec(&self.file).map_err(other)?).map_err(|e| other(format!("the vault cannot be written: {e}")))
    }

    pub fn change_password(&mut self, new: &str) -> Result<(), Error> {
        let kdf = Kdf { salt: B64.encode(random::<16>()), ..self.file.kdf.clone() };
        self.file.key = seal(&derive(new, &kdf)?, "key", &*self.key);
        self.file.kdf = kdf;
        self.save()
    }

    /// (who keeps it, the login) of all of them
    pub fn logins(&self) -> impl Iterator<Item = (&str, &Login)> {
        let own = self.data.logins.iter().map(|l| ("", l));
        own.chain(self.data.cache.iter().flat_map(|(m, all)| all.iter().map(move |l| (m.as_str(), l))))
    }

    pub fn login(&self, manager: &str, id: &str) -> Option<&Login> {
        self.logins().find(|(m, l)| *m == manager && l.id == id).map(|(_, l)| l)
    }

    /// The logins as Surf knows them: one for each site. Those Surf has
    /// saved itself win, as it asked whether to change them.
    pub fn web(&self) -> Vec<Web> {
        let surf: Vec<_> = self.data.items.iter().filter_map(|i| Some((i.attributes.get("origin")?, i.attributes.get("username")?))).collect();
        let mut all = Vec::new();
        for (manager, l) in self.logins().filter(|(_, l)| !l.careful && !l.only_code()) {
            for origin in l.origins() {
                if surf.iter().any(|(o, u)| **o == origin && **u == l.username) {
                    continue;
                }
                // (salted: or it would tell who has the same login)
                let id = self.file.index.hash(&format!("{manager}/{}", l.id), &origin).replace(['+', '/', '='], "_");
                all.push(Web { id, manager: manager.into(), login: l.id.clone(), origin });
            }
        }
        all
    }
}

pub struct Web {
    pub id: String,
    pub manager: String,
    pub login: String,
    pub origin: String,
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub struct Tmp(pub PathBuf);
    impl Tmp {
        pub fn new() -> Tmp {
            let d = std::env::temp_dir().join(format!("splash-passwords-{}", new_id()));
            std::fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn attributes(of: &[(&str, &str)]) -> Attributes {
        of.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn keeps_and_opens() {
        let t = Tmp::new();
        let path = t.0.join("sub/vault.json");
        assert!(index(&path).is_none());
        let mut v = Vault::create(&path, "correct horse").unwrap();
        assert!(Vault::create(&path, "again").is_err());
        let mut i = Item { id: "a1".into(), label: "Geheim".into(), attributes: attributes(&[("server", "example.org"), ("user", "max")]), ..Default::default() };
        i.set_value(b"\0\xffbytes");
        v.data.items.push(i);
        v.data.logins.push(Login { id: "l".into(), title: "Zomaar".into(), username: "max".into(), password: Some("hunter2!".to_string().into()), urls: vec!["https://www.example.com/x".into()], ..Default::default() });
        v.save().unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        for secret in ["Geheim", "hunter2", "example", "max", "Zomaar"] {
            assert!(!text.contains(secret), "{secret} is in the file");
        }
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);

        assert_eq!(Vault::open(&path, "wrong").err(), Some(Error::Wrong));
        let mut v = Vault::open(&path, "correct horse").unwrap();
        assert_eq!(v.data.items[0].value().as_slice(), b"\0\xffbytes");
        assert_eq!(v.login("", "l").unwrap().password.as_ref().unwrap().as_str(), "hunter2!");

        // while it is locked
        let i = index(&path).unwrap();
        assert_eq!(i.find(&attributes(&[("server", "example.org")])), ["a1"]);
        assert_eq!(i.find(&attributes(&[])), ["a1"]);
        assert!(i.find(&attributes(&[("server", "example.org"), ("user", "eve")])).is_empty());
        assert!(i.logins && i.web.len() == 1);
        assert_eq!(v.web()[0].origin, "https://www.example.com");
        assert_eq!(v.web()[0].id, i.web[0]);

        v.change_password("battery staple").unwrap();
        assert_eq!(Vault::open(&path, "correct horse").err(), Some(Error::Wrong));
        assert_eq!(Vault::open(&path, "battery staple").unwrap().data.items.len(), 1);
    }

    #[test]
    fn notices_changes() {
        let t = Tmp::new();
        let path = t.0.join("vault.json");
        let v = Vault::create(&path, "correct horse").unwrap();
        let mut f = v.file.clone();
        // the parts cannot take each other's place
        f.data = f.key.clone();
        write_private(&path, &serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(matches!(Vault::open(&path, "correct horse"), Err(Error::Other(_))));
        f = v.file.clone();
        f.version = 2;
        write_private(&path, &serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(Vault::open(&path, "correct horse").err().unwrap().to_string().contains("newer"));
        std::fs::write(&path, "{").unwrap();
        assert!(Vault::open(&path, "correct horse").is_err());
        assert_eq!(index(&path), Some(Index::default()));
    }
}
