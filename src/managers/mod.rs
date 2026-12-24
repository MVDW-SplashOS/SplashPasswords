//! The password managers: each through the tool or the file format its own
//! makers give. Everything here blocks: off the main thread.

mod bitwarden;
mod keepass;
mod onepassword;
mod passbolt;
mod proton;
pub mod run;
pub mod tools;

use crate::login::Login;
use crate::vault::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tools::Tool;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[default]
    Bitwarden,
    OnePassword,
    ProtonPass,
    Passbolt,
    #[serde(rename = "keepass")]
    KeePass,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Bitwarden, Kind::OnePassword, Kind::ProtonPass, Kind::Passbolt, Kind::KeePass];

    pub fn id(self) -> &'static str {
        match self {
            Kind::Bitwarden => "bitwarden",
            Kind::OnePassword => "one-password",
            Kind::ProtonPass => "proton-pass",
            Kind::Passbolt => "passbolt",
            Kind::KeePass => "keepass",
        }
    }

    pub fn from_id(id: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.id() == id)
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Bitwarden => "Bitwarden",
            Kind::OnePassword => "1Password",
            Kind::ProtonPass => "Proton Pass",
            Kind::Passbolt => "Passbolt",
            Kind::KeePass => "KeePass",
        }
    }

    pub fn tool(self) -> Option<&'static Tool> {
        match self {
            Kind::Bitwarden => Some(&tools::BITWARDEN),
            Kind::OnePassword => Some(&tools::ONEPASSWORD),
            Kind::ProtonPass => Some(&tools::PROTON),
            Kind::Passbolt => Some(&tools::PASSBOLT),
            Kind::KeePass => None,
        }
    }
}

/// One that is connected. What signs in to it is in the vault only.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Manager {
    pub id: String,
    pub kind: Kind,
    /// an e-mail address, or a file
    pub account: String,
    /// a Bitwarden or Passbolt server, or the address of a 1Password team
    pub server: String,
    pub secrets: BTreeMap<String, Secret>,
    /// when its logins were last read, and what went wrong since
    pub synced: i64,
    pub error: String,
}

/// While connecting.
pub enum Step {
    /// what it is doing
    Doing(String),
    /// sign in at this address
    Open(String),
    /// it wants a code; the text says which
    Code(String),
}

pub trait Ask {
    /// None: it was cancelled. Only `Code` is waited for.
    fn step(&self, step: Step) -> Option<Secret>;
    fn cancelled(&self) -> &AtomicBool;
}

/// Nobody to ask: while syncing.
pub struct Nobody(pub AtomicBool);

impl Ask for Nobody {
    fn step(&self, step: Step) -> Option<Secret> {
        if matches!(step, Step::Code(_)) { None } else { Some(Secret::default()) }
    }

    fn cancelled(&self) -> &AtomicBool {
        &self.0
    }
}

pub const CANCELLED: &str = "cancelled";
/// The error when somebody has to sign in once more.
pub const AGAIN: &str = "Signed out. Connect it again";

impl Manager {
    pub fn dir(&self) -> PathBuf {
        crate::vault::dir().join("managers").join(&self.id)
    }

    fn secret(&self, name: &str) -> &str {
        self.secrets.get(name).map(|s| s.as_str()).unwrap_or("")
    }

    /// Signs in. `fields` are what the dialog asked for; what is needed later
    /// stays in `secrets`.
    pub fn connect(&mut self, fields: &BTreeMap<String, Secret>, ask: &dyn Ask) -> Result<Vec<Login>, String> {
        let field = |k: &str| fields.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
        self.account = field("account");
        self.server = field("server");
        let password = fields.get("password").cloned().unwrap_or_default();
        if let Some(tool) = self.kind.tool() {
            tool.get(ask)?;
            crate::vault::private_dir(&self.dir()).map_err(|e| e.to_string())?;
        }
        if ask.cancelled().load(Ordering::Relaxed) {
            return Err(CANCELLED.into());
        }
        let done = match self.kind {
            Kind::Bitwarden => bitwarden::connect(self, &password, ask),
            Kind::OnePassword => onepassword::connect(self, &password, &field("key"), ask),
            Kind::ProtonPass => proton::connect(self, ask),
            Kind::Passbolt => passbolt::connect(self, &password, &field("key-file"), ask),
            Kind::KeePass => keepass::connect(self, &password, &field("key-file")),
        };
        let all = done.and_then(|()| {
            ask.step(Step::Doing("Reading your logins…".into()));
            self.fetch()
        });
        if all.is_err() {
            self.forget();
        }
        all
    }

    /// The logins it has now.
    pub fn fetch(&mut self) -> Result<Vec<Login>, String> {
        // (a new version of Passwords can want a new version of the tool)
        if let Some(tool) = self.kind.tool() {
            tool.get(&Nobody(AtomicBool::new(false)))?;
        }
        match self.kind {
            Kind::Bitwarden => bitwarden::fetch(self),
            Kind::OnePassword => onepassword::fetch(self),
            Kind::ProtonPass => proton::fetch(self),
            Kind::Passbolt => passbolt::fetch(self),
            Kind::KeePass => keepass::fetch(self),
        }
    }

    /// The password and the one-time key of a login that came without.
    pub fn reveal(&mut self, login: &str) -> Result<(Secret, Secret), String> {
        match self.kind {
            Kind::OnePassword => onepassword::reveal(self, login),
            Kind::Passbolt => passbolt::reveal(self, login),
            _ => Err("This login has no password".into()),
        }
    }

    /// Signs out, and leaves nothing of it here.
    pub fn forget(&mut self) {
        let dir = self.dir();
        if dir.exists() && !self.id.is_empty() {
            let _ = match self.kind {
                Kind::Bitwarden => bitwarden::sign_out(self),
                Kind::OnePassword => onepassword::sign_out(self),
                Kind::ProtonPass => proton::sign_out(self),
                Kind::Passbolt | Kind::KeePass => Ok(()),
            };
            let _ = std::fs::remove_dir_all(dir);
        }
        self.secrets.clear();
    }
}

/// `2026-12-24T10:39:43.929Z`; without a zone it is UTC.
fn time(text: Option<&str>) -> i64 {
    let Some(text) = text.filter(|t| !t.is_empty()) else { return 0 };
    glib::DateTime::from_iso8601(text, Some(&glib::TimeZone::utc())).map(|t| t.to_unix()).unwrap_or(0)
}
