//! The keyring of the desktop (the Secret Service of freedesktop.org), and the
//! one of Flatpak apps (the Secret portal).
//!
//! What an app stores itself it can read back, as with any keyring. The logins
//! of the user and of the password managers are another matter: no app can list
//! them. Surf, the browser of the system, sees them as its own passwords. Any
//! other app that looks for the password of a host is told there is a locked
//! one; when it wants it opened, the user picks the login, and it gets that one.

use crate::client::{self, Client};
use crate::core::{Core, State};
use crate::login::{self, Login};
use crate::session::{self, Session};
use crate::vault::{Attributes, Grant, Item, Secret};
use gtk::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::rc::{Rc, Weak};

pub const NAME: &str = "org.freedesktop.secrets";
pub const PORTAL_NAME: &str = "org.freedesktop.impl.portal.desktop.splashpasswords";
pub const XML: &str = include_str!("../data/keyring.xml");
const ROOT: &str = "/org/freedesktop/secrets";
const LOGIN: &str = "/org/freedesktop/secrets/collection/login";
const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const WEB: &str = "/org/freedesktop/secrets/collection/managers";
const PORTAL: &str = "/org/freedesktop/portal/desktop";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const SESSION: &str = "org.freedesktop.Secret.Session";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
const PORTAL_IFACE: &str = "org.freedesktop.impl.portal.Secret";
pub const SURF: &str = "com.splashos.Surf.Password";

/// What the attributes call a host.
const HOSTS: [&str; 9] = ["server", "host", "hostname", "domain", "origin", "url", "uri", "origin_url", "signon_realm"];
const USERS: [&str; 5] = ["user", "username", "account", "login", "username_value"];

type Failed = (&'static str, String);
type Answer = Result<glib::Variant, Failed>;
type Path = glib::variant::ObjectPath;

fn failed(text: impl Into<String>) -> Failed {
    ("org.freedesktop.DBus.Error.Failed", text.into())
}

fn locked() -> Failed {
    ("org.freedesktop.Secret.Error.IsLocked", "It is locked".into())
}

fn gone() -> Failed {
    ("org.freedesktop.Secret.Error.NoSuchObject", "There is no such item".into())
}

fn path(text: &str) -> Path {
    Path::try_from(text.to_string()).expect("a path")
}

fn nothing() -> Path {
    path("/")
}

/// Which login an app may have. The window is in ask.rs.
pub trait Choose {
    fn choose(&self, core: Rc<Core>, wanted: Wanted) -> Pin<Box<dyn Future<Output = Option<Chosen>>>>;
}

#[derive(Clone)]
pub struct Wanted {
    pub client: Client,
    pub host: String,
    pub user: Option<String>,
}

pub struct Chosen {
    pub manager: String,
    pub login: String,
    /// also the next time
    pub always: bool,
}

/// A login that was asked for by its host.
struct Asked {
    sender: String,
    attributes: Attributes,
    wanted: Wanted,
    /// (manager, login)
    chosen: Option<(String, String)>,
}

enum What {
    Unlock(Vec<String>),
    Create,
    Delete(String),
}

struct Prompt {
    sender: String,
    what: What,
    shown: Cell<bool>,
}

pub struct Keyring {
    me: Weak<Keyring>,
    pub core: Rc<Core>,
    bus: gio::DBusConnection,
    node: gio::DBusNodeInfo,
    choose: Box<dyn Choose>,
    /// the browser that sees the logins as its own
    browser: PathBuf,
    clients: RefCell<HashMap<String, Client>>,
    sessions: RefCell<HashMap<String, (String, Rc<Session>)>>,
    prompts: RefCell<HashMap<String, Prompt>>,
    asked: RefCell<HashMap<String, Asked>>,
    objects: RefCell<HashMap<String, gio::RegistrationId>>,
    count: Cell<u64>,
    was: Cell<Option<State>>,
    gone_signal: RefCell<Option<gio::SignalSubscriptionId>>,
}

/// The host these attributes are about.
fn wanted_host(a: &Attributes) -> Option<String> {
    // (`https://example.org`, `example.org:443`, but not `Default` or `chrome`)
    HOSTS.iter().filter_map(|k| a.get(*k)).filter_map(|v| login::host(v)).find(|h| h.contains('.') || h.contains(':') || h == "localhost")
}

impl Keyring {
    pub fn new(core: &Rc<Core>, bus: &gio::DBusConnection, choose: Box<dyn Choose>, browser: PathBuf) -> Result<Rc<Keyring>, glib::Error> {
        let node = gio::DBusNodeInfo::for_xml(XML)?;
        let k = Rc::new_cyclic(|me| Keyring { me: me.clone(), core: core.clone(), bus: bus.clone(), node, choose, browser, clients: RefCell::default(), sessions: RefCell::default(), prompts: RefCell::default(), asked: RefCell::default(), objects: RefCell::default(), count: Cell::new(0), was: Cell::new(None), gone_signal: RefCell::default() });
        k.export(ROOT, SERVICE)?;
        k.export(PORTAL, PORTAL_IFACE)?;
        k.refresh();
        let me = k.me.clone();
        core.connect_changed(move || if let Some(k) = me.upgrade() {
            k.refresh();
        });
        // clients that left
        let me = k.me.clone();
        #[allow(deprecated)]
        k.gone_signal.replace(Some(bus.signal_subscribe(Some("org.freedesktop.DBus"), Some("org.freedesktop.DBus"), Some("NameOwnerChanged"), Some("/org/freedesktop/DBus"), None, gio::DBusSignalFlags::NONE, move |_, _, _, _, _, args| {
            let (name, _, now): (String, String, String) = args.get().unwrap_or_default();
            if let Some(k) = me.upgrade().filter(|_| now.is_empty() && name.starts_with(':')) {
                k.left(&name);
            }
        })));
        Ok(k)
    }

    /// Whether an app is using it.
    pub fn busy(&self) -> bool {
        !self.sessions.borrow().is_empty() || !self.prompts.borrow().is_empty()
    }

    fn left(&self, name: &str) {
        self.clients.borrow_mut().remove(name);
        let mut all: Vec<String> = Vec::new();
        self.sessions.borrow_mut().retain(|p, s| s.0 != name || { all.push(p.clone()); false });
        self.asked.borrow_mut().retain(|p, a| a.sender != name || { all.push(p.clone()); false });
        // (a window that is open closes by itself, its answer goes nowhere)
        self.prompts.borrow_mut().retain(|p, a| a.sender != name || { all.push(p.clone()); false });
        all.iter().for_each(|p| self.unexport(p));
    }

    fn next(&self) -> u64 {
        self.count.set(self.count.get() + 1);
        self.count.get()
    }

    // ---- objects ----

    fn export(&self, at: &str, interface: &'static str) -> Result<(), glib::Error> {
        if self.objects.borrow().contains_key(at) {
            return Ok(());
        }
        let info = self.node.lookup_interface(interface).expect("in the file");
        let (me, props, sets) = (self.me.clone(), self.me.clone(), self.me.clone());
        let id = self
            .bus
            .register_object(at, &info)
            .method_call(move |_, sender, path, _, method, args, call| {
                let Some(k) = me.upgrade() else { return };
                let (sender, path, method) = (sender.unwrap_or("").to_string(), path.to_string(), method.to_string());
                glib::spawn_future_local(async move {
                    match k.call(&sender, &path, interface, &method, args, &call).await {
                        Ok(v) => call.return_value(Some(&v)),
                        Err((name, text)) => call.return_dbus_error(name, &text),
                    }
                });
            })
            .property(move |_, sender, path, _, name| {
                let k = props.upgrade().expect("exported by it");
                k.property(sender.unwrap_or(""), path, interface, name)
            })
            .set_property(move |_, sender, path, _, name, value| sets.upgrade().is_some_and(|k| k.set(sender.unwrap_or(""), path, name, value)))
            .build()?;
        self.objects.borrow_mut().insert(at.into(), id);
        Ok(())
    }

    fn unexport(&self, at: &str) {
        if let Some(id) = self.objects.borrow_mut().remove(at) {
            let _ = self.bus.unregister_object(id);
        }
    }

    fn signal(&self, to: Option<&str>, at: &str, interface: &str, name: &str, args: glib::Variant) {
        if let Err(e) = self.bus.emit_signal(to, at, interface, name, Some(&args)) {
            eprintln!("splash-passwords: {name}: {e}");
        }
    }

    fn properties_changed(&self, at: &str, interface: &str, names: &[&str]) {
        let values: HashMap<String, glib::Variant> = names.iter().map(|n| (n.to_string(), self.property("", at, interface, n))).collect();
        self.signal(None, at, "org.freedesktop.DBus.Properties", "PropertiesChanged", (interface, values, Vec::<String>::new()).to_variant());
    }

    /// Makes the objects those of the vault.
    fn refresh(&self) {
        let state = self.core.state();
        let index = self.core.index();
        let mut now: Vec<(String, &'static str)> = Vec::new();
        if state != State::New {
            now.push((LOGIN.into(), COLLECTION));
            now.push((DEFAULT.into(), COLLECTION));
        }
        let items: Vec<String> = index.items.iter().map(|i| format!("{LOGIN}/{}", i.id)).collect();
        now.extend(items.iter().map(|p| (p.clone(), ITEM)));
        now.extend(index.web.iter().map(|id| (format!("{WEB}/{id}"), ITEM)));
        let had: Vec<String> = self.objects.borrow().keys().filter(|p| p.starts_with(LOGIN) || p.starts_with(WEB) || *p == DEFAULT).cloned().collect();
        let wanted: std::collections::HashSet<&String> = now.iter().map(|(p, _)| p).collect();
        let old: Vec<&String> = had.iter().filter(|p| !wanted.contains(p)).collect();
        for p in &old {
            self.unexport(p);
        }
        for (p, interface) in &now {
            if let Err(e) = self.export(p, interface) {
                eprintln!("splash-passwords: {p}: {e}");
            }
        }
        let was = self.was.replace(Some(state));
        if was.is_none() {
            return;
        }
        if was == Some(State::New) && state != State::New {
            self.signal(None, ROOT, SERVICE, "CollectionCreated", (path(LOGIN),).to_variant());
            self.properties_changed(ROOT, SERVICE, &["Collections"]);
        }
        let had: std::collections::HashSet<&String> = had.iter().collect();
        let of_apps = |p: &str| p.starts_with(LOGIN) && p != LOGIN;
        for p in old.iter().filter(|p| of_apps(p)) {
            self.signal(None, LOGIN, COLLECTION, "ItemDeleted", (path(p),).to_variant());
        }
        for p in items.iter().filter(|p| !had.contains(p)) {
            self.signal(None, LOGIN, COLLECTION, "ItemCreated", (path(p),).to_variant());
        }
        if was != Some(state) && state != State::New {
            for p in &items {
                self.properties_changed(p, ITEM, &["Locked", "Label", "Attributes"]);
            }
            self.signal(None, ROOT, SERVICE, "CollectionChanged", (path(LOGIN),).to_variant());
        }
        if state != State::New {
            for p in [LOGIN, DEFAULT] {
                self.properties_changed(p, COLLECTION, &["Locked", "Items"]);
            }
        }
    }

    // ---- items ----

    fn item(&self, at: &str) -> Option<Item> {
        let id = at.strip_prefix(LOGIN)?.strip_prefix('/')?;
        self.core.with(|v| v.data.items.iter().find(|i| i.id == id).cloned()).flatten()
    }

    /// A login as Surf sees it: its attributes, and which one it is.
    fn web(&self, at: &str) -> Option<(Attributes, String, Login)> {
        let id = at.strip_prefix(WEB)?.strip_prefix('/')?;
        let (origin, manager, l) = self.core.with(|v| v.web().into_iter().find(|w| w.id == id).and_then(|w| Some((w.origin, w.manager.clone(), v.login(&w.manager, &w.login)?.clone())))).flatten()?;
        Some((surf(origin, l.username.clone()), manager, l))
    }

    fn is_browser(&self, sender: &str) -> bool {
        self.clients.borrow().get(sender).is_some_and(|c| c.browser)
    }

    /// Whether this client may know of this object at all.
    fn may(&self, sender: &str, at: &str) -> bool {
        if at.starts_with(WEB) {
            return self.is_browser(sender);
        }
        self.asked.borrow().get(at).is_none_or(|a| a.sender == sender)
    }

    fn is_locked(&self, at: &str) -> bool {
        match self.asked.borrow().get(at) {
            Some(a) => a.chosen.is_none() || self.core.state() != State::Open,
            None => self.core.state() != State::Open,
        }
    }

    /// The attributes and the label.
    fn about(&self, at: &str) -> Option<(Attributes, String, u64, u64)> {
        if let Some(a) = self.asked.borrow().get(at) {
            let mut all = a.attributes.clone();
            if let Some(l) = a.chosen.as_ref().and_then(|(m, l)| self.core.login(m, l)) {
                // (libsecret's own apps say `user`)
                let key = USERS.iter().find(|k| all.contains_key(**k)).copied().unwrap_or(if all.contains_key("server") { "user" } else { "username" });
                all.insert(key.into(), l.username);
            }
            return Some((all, format!("Password for {}", a.wanted.host), 0, 0));
        }
        if let Some((a, _, l)) = self.web(at) {
            let t = l.modified.max(0) as u64;
            return Some((a, l.name(), t, t));
        }
        self.item(at).map(|i| (i.attributes, i.label, i.created, i.modified))
    }

    async fn value(&self, at: &str) -> Result<(Secret, Vec<u8>, String), Failed> {
        let text = "text/plain; charset=utf8".to_string();
        let which = match self.asked.borrow().get(at) {
            Some(a) => Some(a.chosen.clone().ok_or_else(locked)?),
            None => self.web(at).map(|(_, m, l)| (m, l.id)),
        };
        if self.core.state() != State::Open {
            return Err(locked());
        }
        if let Some((m, l)) = which {
            let (password, _) = self.core.secrets(&m, &l).await.map_err(failed)?;
            return Ok((Secret::default(), password.as_bytes().to_vec(), text));
        }
        let i = self.item(at).ok_or_else(gone)?;
        Ok((Secret::default(), i.value().to_vec(), if i.content_type.is_empty() { text } else { i.content_type }))
    }

    fn property(&self, sender: &str, at: &str, interface: &str, name: &str) -> glib::Variant {
        let state = self.core.state();
        if interface == PORTAL_IFACE {
            return 1u32.to_variant();
        }
        if interface == SERVICE {
            return if state == State::New { Vec::<Path>::new().to_variant() } else { vec![path(LOGIN)].to_variant() };
        }
        if interface == COLLECTION {
            return match name {
                "Items" => self.core.index().items.iter().map(|i| path(&format!("{LOGIN}/{}", i.id))).collect::<Vec<_>>().to_variant(),
                "Label" => "Login".to_variant(),
                "Locked" => (state != State::Open).to_variant(),
                _ => 0u64.to_variant(),
            };
        }
        let (attributes, label, created, modified) = self.about(at).filter(|_| self.may(sender, at)).unwrap_or_default();
        match name {
            "Locked" => self.is_locked(at).to_variant(),
            "Attributes" => dict(&attributes),
            "Label" => label.to_variant(),
            "Created" => created.to_variant(),
            _ => modified.to_variant(),
        }
    }

    fn set(&self, _: &str, at: &str, name: &str, value: glib::Variant) -> bool {
        let Some(i) = self.item(at) else { return false };
        let done = self.core.edit(|d| {
            let Some(i) = d.items.iter_mut().find(|x| x.id == i.id) else { return };
            match name {
                "Label" => i.label = value.get().unwrap_or_default(),
                _ => i.attributes = value.get::<HashMap<String, String>>().unwrap_or_default().into_iter().collect(),
            }
            i.modified = now();
        });
        self.signal(None, LOGIN, COLLECTION, "ItemChanged", (path(at),).to_variant());
        done.is_ok()
    }

    // ---- calls ----

    async fn client(&self, sender: &str) -> Client {
        if let Some(c) = self.clients.borrow().get(sender) {
            return c.clone();
        }
        let c = client::of(&self.bus, sender, &self.browser).await;
        self.clients.borrow_mut().insert(sender.into(), c.clone());
        c
    }

    async fn call(&self, sender: &str, at: &str, interface: &str, method: &str, args: glib::Variant, call: &gio::DBusMethodInvocation) -> Answer {
        // (its first call tells who it is; what follows can count on it)
        let client = self.client(sender).await;
        if !self.may(sender, at) {
            return Err(gone());
        }
        match (interface, method) {
            (SERVICE, "OpenSession") => self.open_session(sender, &args),
            (SERVICE, "CreateCollection") => Ok(match self.core.state() {
                State::New => (nothing(), self.new_prompt(sender, What::Create)?).to_variant(),
                // one is enough: they are all behind the same password
                _ => (path(LOGIN), nothing()).to_variant(),
            }),
            (SERVICE, "SearchItems") => {
                let (open, shut) = self.search(sender, &client, &attributes(&args.child_value(0)))?;
                Ok((open, shut).to_variant())
            }
            (SERVICE, "Unlock") => {
                let all: Vec<Path> = args.child_value(0).get().unwrap_or_default();
                let all: Vec<Path> = all.into_iter().filter(|p| self.may(sender, p.as_str())).collect();
                if all.iter().all(|p| !self.is_locked(p.as_str())) {
                    self.core.used();
                    return Ok((all, nothing()).to_variant());
                }
                let prompt = self.new_prompt(sender, What::Unlock(all.iter().map(|p| p.as_str().to_string()).collect()))?;
                Ok((Vec::<Path>::new(), prompt).to_variant())
            }
            (SERVICE, "Lock") => {
                let all: Vec<Path> = args.child_value(0).get().unwrap_or_default();
                if !all.is_empty() {
                    self.core.lock();
                }
                Ok((all, nothing()).to_variant())
            }
            (SERVICE, "GetSecrets") => {
                let (items, session): (Vec<Path>, Path) = args.get().ok_or_else(|| failed("What is asked?"))?;
                let mut all: HashMap<Path, glib::Variant> = HashMap::new();
                for i in items.into_iter().filter(|i| self.may(sender, i.as_str())) {
                    match self.value(i.as_str()).await {
                        Ok(v) => {
                            all.insert(i, self.sealed(sender, &session, v)?);
                        }
                        // (what is locked is left out)
                        Err((name, _)) if name.ends_with("IsLocked") || name.ends_with("NoSuchObject") => {}
                        Err(e) => return Err(e),
                    }
                }
                let ty = glib::VariantTy::new("{o(oayays)}").expect("a type");
                let entries = all.iter().map(|(k, v)| glib::Variant::from_dict_entry(&k.to_variant(), v));
                Ok(glib::Variant::tuple_from_iter([glib::Variant::array_from_iter_with_type(ty, entries)]))
            }
            (SERVICE, "ReadAlias") => {
                let there = args.child_value(0).str() == Some("default") && self.core.state() != State::New;
                Ok((if there { path(LOGIN) } else { nothing() },).to_variant())
            }
            (SERVICE, "SetAlias") => Ok(().to_variant()),
            (COLLECTION, "Delete") => Err(("org.freedesktop.DBus.Error.NotSupported", "The keyring cannot be deleted by an app".into())),
            (COLLECTION, "SearchItems") => {
                let (mut open, shut) = self.search(sender, &client, &attributes(&args.child_value(0)))?;
                open.extend(shut);
                open.retain(|p| p.as_str().starts_with(LOGIN));
                Ok((open,).to_variant())
            }
            (COLLECTION, "CreateItem") => self.create_item(sender, &args),
            (ITEM, "Delete") => {
                if at.starts_with(WEB) || self.asked.borrow().contains_key(at) {
                    return Err(("org.freedesktop.DBus.Error.NotSupported", "This login is kept in Passwords. It can be deleted there".into()));
                }
                if self.core.state() != State::Open {
                    return Ok((self.new_prompt(sender, What::Delete(at.into()))?,).to_variant());
                }
                self.delete(at)?;
                Ok((nothing(),).to_variant())
            }
            (ITEM, "GetSecret") => {
                let session: Path = args.child_value(0).get().unwrap_or_else(nothing);
                let v = self.value(at).await?;
                Ok(glib::Variant::tuple_from_iter([self.sealed(sender, &session, v)?]))
            }
            (ITEM, "SetSecret") => {
                if self.core.state() != State::Open {
                    return Err(locked());
                }
                let i = self.item(at).ok_or_else(|| failed("This login is kept in Passwords. It can be changed there"))?;
                let (value, kind) = self.unsealed(sender, &args.child_value(0))?;
                self.core
                    .edit(|d| {
                        if let Some(x) = d.items.iter_mut().find(|x| x.id == i.id) {
                            x.set_value(&value);
                            (x.content_type, x.modified) = (kind, now());
                        }
                    })
                    .map_err(failed)?;
                self.signal(None, LOGIN, COLLECTION, "ItemChanged", (path(at),).to_variant());
                Ok(().to_variant())
            }
            (SESSION, "Close") => {
                let mine = self.sessions.borrow().get(at).is_some_and(|s| s.0 == sender);
                if mine {
                    self.sessions.borrow_mut().remove(at);
                    self.unexport(at);
                }
                Ok(().to_variant())
            }
            (PROMPT, "Prompt") => {
                let mine = self.prompts.borrow().get(at).is_some_and(|p| p.sender == sender && !p.shown.replace(true));
                if !mine {
                    return Err(failed("This was asked already"));
                }
                let (me, at) = (self.me.clone(), at.to_string());
                glib::spawn_future_local(async move {
                    if let Some(k) = me.upgrade() {
                        k.show(&at, client).await;
                    }
                });
                Ok(().to_variant())
            }
            (PROMPT, "Dismiss") => {
                if self.prompts.borrow().get(at).is_some_and(|p| p.sender == sender) {
                    self.finish(at, true, "".to_variant());
                }
                Ok(().to_variant())
            }
            (PORTAL_IFACE, _) => self.portal(sender, &args, call).await,
            _ => Err(("org.freedesktop.DBus.Error.UnknownMethod", method.into())),
        }
    }

    fn open_session(&self, sender: &str, args: &glib::Variant) -> Answer {
        let input = args.child_value(1).as_variant();
        let (output, session) = match args.child_value(0).str() {
            Some(session::PLAIN) => ("".to_variant(), Session::Plain),
            Some(session::DH) => {
                let theirs: Vec<u8> = input.and_then(|i| i.get()).unwrap_or_default();
                let (ours, s) = Session::agree(&theirs).ok_or(("org.freedesktop.DBus.Error.InvalidArgs", "That is not a key".to_string()))?;
                (ours.to_variant(), s)
            }
            _ => return Err(("org.freedesktop.DBus.Error.NotSupported", "This encryption is not known".into())),
        };
        let at = format!("{ROOT}/session/s{}", self.next());
        self.export(&at, SESSION).map_err(|e| failed(e.message()))?;
        self.sessions.borrow_mut().insert(at.clone(), (sender.into(), Rc::new(session)));
        Ok((output, path(&at)).to_variant())
    }

    fn session(&self, sender: &str, at: &str) -> Result<Rc<Session>, Failed> {
        self.sessions.borrow().get(at).filter(|s| s.0 == sender).map(|s| s.1.clone()).ok_or(("org.freedesktop.Secret.Error.NoSession", "There is no such session".into()))
    }

    /// `(oayays)`
    fn sealed(&self, sender: &str, session: &Path, (_, value, kind): (Secret, Vec<u8>, String)) -> Answer {
        let value = zeroize::Zeroizing::new(value);
        let (iv, sealed) = self.session(sender, session.as_str())?.seal(&value);
        Ok((session.clone(), iv, sealed, kind).to_variant())
    }

    fn unsealed(&self, sender: &str, secret: &glib::Variant) -> Result<(zeroize::Zeroizing<Vec<u8>>, String), Failed> {
        let (session, iv, value, kind): (Path, Vec<u8>, Vec<u8>, String) = secret.get().ok_or_else(|| failed("That is not a secret"))?;
        let value = self.session(sender, session.as_str())?.open(&iv, &value).ok_or_else(|| failed("The secret cannot be decrypted"))?;
        Ok((value, kind))
    }

    /// What there is with these attributes: open, and locked.
    fn search(&self, sender: &str, client: &Client, wanted: &Attributes) -> Result<(Vec<Path>, Vec<Path>), Failed> {
        let index = self.core.index();
        let is_open = self.core.state() == State::Open;
        let mut found: Vec<String> = match self.core.with(|v| v.data.items.iter().filter(|i| i.has(wanted)).map(|i| i.id.clone()).collect()) {
            Some(open) => open,
            None => self.core.find_locked(wanted),
        };
        found.iter_mut().for_each(|id| *id = format!("{LOGIN}/{id}"));
        if client.browser && wanted.get("xdg:schema").is_some_and(|s| s == SURF) {
            if is_open {
                let web = self.core.with(|v| v.web().into_iter().filter(|w| v.login(&w.manager, &w.login).is_some_and(|l| {
                    let a = surf(w.origin.clone(), l.username.clone());
                    wanted.iter().all(|(k, v)| a.get(k) == Some(v))
                })).map(|w| w.id).collect::<Vec<_>>()).unwrap_or_default();
                let shown: std::collections::HashSet<&String> = index.web.iter().collect();
                found.extend(web.iter().filter(|w| shown.contains(w)).map(|w| format!("{WEB}/{w}")));
            } else if wanted.len() == 1 {
                found.extend(index.web.iter().map(|w| format!("{WEB}/{w}")));
            }
        } else if let Some(host) = wanted_host(wanted).filter(|_| found.is_empty() && index.logins && !client.browser) {
            let user = USERS.iter().find_map(|k| wanted.get(*k)).filter(|u| !u.is_empty()).cloned();
            if let Some(at) = self.ask_for(sender, client, wanted, Wanted { client: client.clone(), host, user })? {
                found.push(at);
            }
        }
        let (shut, open): (Vec<String>, Vec<String>) = found.into_iter().partition(|p| self.is_locked(p));
        let paths = |all: Vec<String>| all.iter().map(|p| path(p)).collect();
        Ok((paths(open), paths(shut)))
    }

    /// The object for a login of this host, when there may be one.
    fn ask_for(&self, sender: &str, client: &Client, attributes: &Attributes, wanted: Wanted) -> Result<Option<String>, Failed> {
        let is_open = self.core.state() == State::Open;
        if is_open && candidates(&self.core, &wanted).is_empty() {
            return Ok(None);
        }
        let granted = self.core.with(|v| v.data.grants.iter().find(|g| client.lasting && g.app == client.id && g.host == wanted.host && v.login(&g.manager, &g.login).is_some_and(|l| wanted.user.as_ref().is_none_or(|u| *u == l.username))).map(|g| (g.manager.clone(), g.login.clone()))).flatten();
        if let Some((at, a)) = self.asked.borrow_mut().iter_mut().find(|(_, a)| a.sender == sender && a.attributes == *attributes) {
            // (asked again: it may be another one this time)
            a.chosen = granted.or(a.chosen.take());
            return Ok(Some(at.clone()));
        }
        let at = format!("{ROOT}/collection/asked/a{}", self.next());
        self.export(&at, ITEM).map_err(|e| failed(e.message()))?;
        self.asked.borrow_mut().insert(at.clone(), Asked { sender: sender.into(), attributes: attributes.clone(), wanted, chosen: granted });
        Ok(Some(at))
    }

    fn create_item(&self, sender: &str, args: &glib::Variant) -> Answer {
        if self.core.state() != State::Open {
            return Err(locked());
        }
        let properties: HashMap<String, glib::Variant> = args.child_value(0).get().unwrap_or_default();
        let get = |name: &str| properties.get(&format!("{ITEM}.{name}"));
        let attributes: Attributes = get("Attributes").map(attributes).unwrap_or_default();
        let label = get("Label").and_then(|l| l.get()).unwrap_or_default();
        let (value, content_type) = self.unsealed(sender, &args.child_value(1))?;
        let replace = args.child_value(2).get() == Some(true);
        let mut item = Item { id: crate::vault::new_id(), label, attributes, content_type, created: now(), modified: now(), ..Default::default() };
        item.set_value(&value);
        let id = self
            .core
            .edit(|d| match d.items.iter_mut().find(|i| replace && i.attributes == item.attributes) {
                Some(old) => {
                    (item.id, item.created) = (old.id.clone(), old.created);
                    *old = item;
                    old.id.clone()
                }
                None => {
                    d.items.push(item.clone());
                    item.id
                }
            })
            .map_err(failed)?;
        self.core.used();
        let at = path(&format!("{LOGIN}/{id}"));
        self.signal(None, LOGIN, COLLECTION, "ItemChanged", (at.clone(),).to_variant());
        Ok((at, nothing()).to_variant())
    }

    fn delete(&self, at: &str) -> Result<(), Failed> {
        let i = self.item(at).ok_or_else(gone)?;
        self.core.edit(|d| d.items.retain(|x| x.id != i.id)).map_err(failed)
    }

    // ---- prompts ----

    fn new_prompt(&self, sender: &str, what: What) -> Result<Path, Failed> {
        let at = format!("{ROOT}/prompt/p{}", self.next());
        self.export(&at, PROMPT).map_err(|e| failed(e.message()))?;
        self.prompts.borrow_mut().insert(at.clone(), Prompt { sender: sender.into(), what, shown: Cell::new(false) });
        Ok(path(&at))
    }

    fn finish(&self, at: &str, dismissed: bool, result: glib::Variant) {
        let Some(p) = self.prompts.borrow_mut().remove(at) else { return };
        self.signal(Some(&p.sender), at, PROMPT, "Completed", (dismissed, result).to_variant());
        self.unexport(at);
    }

    async fn show(&self, at: &str, client: Client) {
        let what = match self.prompts.borrow().get(at).map(|p| &p.what) {
            Some(What::Unlock(all)) => What::Unlock(all.clone()),
            Some(What::Delete(p)) => What::Delete(p.clone()),
            Some(What::Create) => What::Create,
            None => return,
        };
        let why = match &what {
            What::Create => format!("{} wants to keep a password", client.name),
            What::Delete(_) => format!("{} wants to delete a password", client.name),
            What::Unlock(all) => match all.iter().find_map(|p| self.asked.borrow().get(p).map(|a| a.wanted.host.clone())) {
                Some(host) => format!("{} wants the password for {host}", client.name),
                None => format!("{} wants to use its passwords", client.name),
            },
        };
        let open = self.core.unlock(&why).await;
        match what {
            What::Create => self.finish(at, !open, if open { path(LOGIN) } else { nothing() }.to_variant()),
            What::Delete(p) => {
                let done = open && self.delete(&p).is_ok();
                self.finish(at, !done, "".to_variant());
            }
            What::Unlock(all) => {
                if open {
                    for p in &all {
                        self.pick(p).await;
                    }
                }
                let now: Vec<Path> = all.iter().filter(|p| !self.is_locked(p)).map(|p| path(p)).collect();
                self.finish(at, now.is_empty(), now.to_variant());
            }
        }
    }

    /// Lets the user choose the login for something that was asked.
    async fn pick(&self, at: &str) {
        let Some(wanted) = self.asked.borrow().get(at).filter(|a| a.chosen.is_none()).map(|a| a.wanted.clone()) else { return };
        if candidates(&self.core, &wanted).is_empty() {
            return;
        }
        let Some(c) = self.choose.choose(self.core.clone(), wanted.clone()).await else { return };
        if c.always && wanted.client.lasting {
            let g = Grant { app: wanted.client.id.clone(), name: wanted.client.name.clone(), host: wanted.host.clone(), manager: c.manager.clone(), login: c.login.clone() };
            let done = self.core.edit(|d| {
                d.grants.retain(|x| (&x.app, &x.host) != (&g.app, &g.host));
                d.grants.push(g);
            });
            if let Err(e) = done {
                eprintln!("splash-passwords: {e}");
            }
        }
        if let Some(a) = self.asked.borrow_mut().get_mut(at) {
            a.chosen = Some((c.manager, c.login));
        }
    }

    // ---- Flatpak apps ----

    /// Something only this app knows, to encrypt its own keyring with.
    async fn portal(&self, sender: &str, args: &glib::Variant, call: &gio::DBusMethodInvocation) -> Answer {
        let owner = self.bus.call_future(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", Some(&("org.freedesktop.portal.Desktop",).to_variant()), None, gio::DBusCallFlags::NONE, 2_000).await;
        // only the portal knows which app it really is
        if owner.ok().and_then(|o| o.child_value(0).get::<String>()).as_deref() != Some(sender) {
            return Err(("org.freedesktop.DBus.Error.AccessDenied", "Only for the portal".into()));
        }
        let app: String = args.child_value(1).get().unwrap_or_default();
        let fd = take_fd(call, &args.child_value(2)).ok_or_else(|| failed("No place for the secret"))?;
        let results = HashMap::<String, glib::Variant>::new();
        if app.is_empty() || !self.core.unlock(&format!("{} wants to use its passwords", app_name(&app))).await {
            return Ok((1u32, results).to_variant());
        }
        let had = self.core.with(|v| v.data.apps.get(&app).cloned()).flatten();
        let secret = match had {
            Some(s) => s,
            None => {
                use base64::Engine;
                // (as text of 64 bytes: what it is does not matter to the app)
                let new = Secret::new(base64::engine::general_purpose::STANDARD.encode(&*zeroize::Zeroizing::new(crate::vault::random::<48>())));
                self.core.edit(|d| d.apps.insert(app, new.clone())).map_err(failed)?;
                new
            }
        };
        use std::io::Write;
        let done = std::fs::File::from(fd).write_all(secret.as_bytes());
        Ok((if done.is_ok() { 0u32 } else { 2 }, results).to_variant())
    }
}

fn app_name(id: &str) -> String {
    gio::AppInfo::all().into_iter().find(|a| a.id().is_some_and(|i| i.trim_end_matches(".desktop") == id)).map(|a| a.name().into()).unwrap_or_else(|| id.into())
}

/// The descriptor that came with a call.
pub fn take_fd(call: &gio::DBusMethodInvocation, handle: &glib::Variant) -> Option<OwnedFd> {
    let at = handle.get::<glib::variant::Handle>()?.0;
    let fds = call.message().unix_fd_list()?;
    let fd = fds.get(at).ok()?;
    let _ = fd.as_raw_fd();
    // SAFETY: `get` gives a copy that is ours
    Some(unsafe { OwnedFd::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(fd)) })
}

/// The logins for a host, the best ones first.
pub fn candidates(core: &Core, wanted: &Wanted) -> Vec<(String, Login)> {
    let mut all: Vec<(u8, String, Login)> = core.logins().into_iter().map(|(m, l)| (l.fits(&wanted.host), m, l)).filter(|(n, _, l)| *n > 0 && !l.only_code() && wanted.user.as_ref().is_none_or(|u| *u == l.username)).collect();
    all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.name().to_lowercase().cmp(&b.2.name().to_lowercase())));
    all.into_iter().map(|(_, m, l)| (m, l)).collect()
}

fn surf(origin: String, username: String) -> Attributes {
    BTreeMap::from([("xdg:schema".to_string(), SURF.to_string()), ("origin".into(), origin), ("username".into(), username)])
}

fn attributes(v: &glib::Variant) -> Attributes {
    v.get::<HashMap<String, String>>().unwrap_or_default().into_iter().collect()
}

fn dict(a: &Attributes) -> glib::Variant {
    a.iter().map(|(k, v)| (k.clone(), v.clone())).collect::<HashMap<String, String>>().to_variant()
}

fn now() -> u64 {
    (glib::real_time() / 1_000_000) as u64
}

impl Drop for Keyring {
    fn drop(&mut self) {
        for (_, id) in self.objects.take() {
            let _ = self.bus.unregister_object(id);
        }
        #[allow(deprecated)]
        if let Some(id) = self.gone_signal.take() {
            self.bus.signal_unsubscribe(id);
        }
    }
}

#[test]
fn hosts_in_attributes() {
    let a = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
    assert_eq!(wanted_host(&a("server", "github.com")), Some("github.com".into()));
    assert_eq!(wanted_host(&a("origin_url", "https://a.example.org/x")), Some("a.example.org".into()));
    assert_eq!(wanted_host(&a("host", "chrome")), None);
    assert_eq!(wanted_host(&a("application", "chrome.example.org")), None);
}
