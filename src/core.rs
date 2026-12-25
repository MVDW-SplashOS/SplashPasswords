//! What the window, the picker, the keyring and Settings share: the vault
//! while it is open, and the managers. Only on the main thread; what takes
//! long is done on others.

use crate::login::Login;
use crate::managers::{Ask, Kind, Manager, Step, CANCELLED};
use crate::vault::{self, Attributes, Index, Secret, Vault};
use futures_channel::oneshot;
use gtk::{gio, glib};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How the user is asked; the windows are in ask.rs.
pub trait Prompt {
    /// The password of the vault, or a new one when there is no vault yet.
    /// Calls `core.open` or `core.create` until it is right.
    fn unlock(&self, core: Rc<Core>, why: String) -> LocalBool;
    /// Once more, for a login that is careful.
    fn confirm(&self, core: Rc<Core>, why: String) -> LocalBool;
}
pub type LocalBool = std::pin::Pin<Box<dyn std::future::Future<Output = bool>>>;

/// What everybody may know of a manager, also while the vault is locked: for
/// Settings, in `managers.json`.
#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Public {
    pub id: String,
    pub kind: String,
    pub account: String,
    pub server: String,
    pub synced: i64,
    pub error: String,
    pub logins: usize,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    /// there is no vault yet
    New,
    Locked,
    Open,
}

type Waiting = Vec<oneshot::Sender<bool>>;

pub struct Core {
    path: PathBuf,
    me: Weak<Core>,
    vault: RefCell<Option<Vault>>,
    /// what is known while it is locked
    index: RefCell<Option<Index>>,
    prompt: Box<dyn Prompt>,
    /// who waits for the password
    waiting: RefCell<Option<Waiting>>,
    changed: RefCell<Vec<Rc<dyn Fn()>>>,
    syncing: RefCell<HashSet<String>>,
    /// passwords that were asked from a manager, until it is locked
    revealed: RefCell<HashMap<(String, String), (Secret, Secret)>>,
    used: Cell<Instant>,
}

/// From another thread, while connecting.
struct Remote {
    steps: async_channel::Sender<Step>,
    answers: std::sync::Mutex<std::sync::mpsc::Receiver<Secret>>,
    cancelled: Arc<AtomicBool>,
}

impl Ask for Remote {
    fn step(&self, step: Step) -> Option<Secret> {
        let code = matches!(step, Step::Code(_));
        let _ = self.steps.send_blocking(step);
        if !code {
            return Some(Secret::default());
        }
        let answers = self.answers.lock().ok()?;
        while !self.cancelled.load(Ordering::Relaxed) {
            match answers.recv_timeout(Duration::from_millis(200)) {
                Ok(a) => return Some(a),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(_) => {}
            }
        }
        None
    }

    fn cancelled(&self) -> &AtomicBool {
        &self.cancelled
    }
}

/// Connecting one: what to give it, and to stop it.
pub struct Job {
    pub answers: std::sync::mpsc::Sender<Secret>,
    pub cancelled: Arc<AtomicBool>,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    gio::spawn_blocking(f).await.map_err(|_| "Something went wrong in Passwords itself".to_string())
}

impl Core {
    pub fn new(path: PathBuf, prompt: Box<dyn Prompt>) -> Rc<Core> {
        let index = RefCell::new(vault::index(&path));
        let core = Rc::new_cyclic(|me| Core { path, me: me.clone(), vault: RefCell::default(), index, prompt, waiting: RefCell::default(), changed: RefCell::default(), syncing: RefCell::default(), revealed: RefCell::default(), used: Cell::new(Instant::now()) });
        let me = core.me.clone();
        glib::timeout_add_local(Duration::from_secs(20), move || {
            let Some(c) = me.upgrade() else { return glib::ControlFlow::Break };
            let limit = c.lock_after();
            if limit > 0 && c.state() == State::Open && c.used.get().elapsed() > Duration::from_secs(limit as u64 * 60) {
                c.lock();
            }
            glib::ControlFlow::Continue
        });
        core
    }

    pub fn default_path() -> PathBuf {
        vault::dir().join("vault.json")
    }

    fn me(&self) -> Rc<Core> {
        self.me.upgrade().expect("in use")
    }

    // ---- settings ----

    /// Minutes without use; 0: at the end of the session.
    pub fn lock_after(&self) -> i32 {
        crate::ui::Settings::open("splash-passwords").int("lock-after", 0)
    }

    pub fn set_lock_after(&self, minutes: i32) {
        crate::ui::Settings::open("splash-passwords").set_int("lock-after", minutes);
        self.used();
    }

    /// Somebody uses it: it stays open.
    pub fn used(&self) {
        self.used.set(Instant::now());
    }

    // ---- open and locked ----

    pub fn state(&self) -> State {
        match (&*self.vault.borrow(), &*self.index.borrow()) {
            (Some(_), _) => State::Open,
            (None, Some(_)) => State::Locked,
            (None, None) => State::New,
        }
    }

    pub fn connect_changed(&self, f: impl Fn() + 'static) {
        self.changed.borrow_mut().push(Rc::new(f));
    }

    fn changed(&self) {
        let all = self.changed.borrow().clone();
        all.iter().for_each(|f| f());
    }

    /// The vault, when it is open.
    pub fn with<T>(&self, f: impl FnOnce(&Vault) -> T) -> Option<T> {
        self.vault.borrow().as_ref().map(f)
    }

    /// Changes it, and writes it. Nothing is changed when that fails.
    pub fn edit<T>(&self, f: impl FnOnce(&mut vault::Data) -> T) -> Result<T, String> {
        let done = {
            let mut v = self.vault.borrow_mut();
            let v = v.as_mut().ok_or("Passwords is locked")?;
            let before = v.data.clone();
            let done = f(&mut v.data);
            if let Err(e) = v.save() {
                v.data = before;
                return Err(e.into());
            }
            self.write_public(v);
            done
        };
        self.changed();
        Ok(done)
    }

    pub fn find_locked(&self, wanted: &Attributes) -> Vec<String> {
        self.index.borrow().as_ref().map(|i| i.find(wanted)).unwrap_or_default()
    }

    /// What is known without the password.
    pub fn index(&self) -> Index {
        match &*self.vault.borrow() {
            Some(v) => v.index().clone(),
            None => self.index.borrow().clone().unwrap_or_default(),
        }
    }

    fn came_open(&self, v: Vault) {
        self.vault.replace(Some(v));
        self.used();
        self.changed();
        self.sync_old();
    }

    pub async fn open(&self, password: Secret) -> Result<(), vault::Error> {
        let path = self.path.clone();
        let v = blocking(move || Vault::open(&path, &password)).await.map_err(vault::Error::Other)??;
        self.came_open(v);
        Ok(())
    }

    pub async fn create(&self, password: Secret) -> Result<(), String> {
        let path = self.path.clone();
        let v = blocking(move || Vault::create(&path, &password)).await??;
        self.came_open(v);
        Ok(())
    }

    /// Whether this is the password.
    pub async fn check(&self, password: Secret) -> bool {
        let path = self.path.clone();
        blocking(move || Vault::open(&path, &password).is_ok()).await == Ok(true)
    }

    pub async fn change_password(&self, old: Secret, new: Secret) -> Result<(), String> {
        if !self.check(old).await {
            return Err(vault::Error::Wrong.into());
        }
        // (on this thread: nothing else may write it in between)
        self.vault.borrow_mut().as_mut().ok_or("Passwords is locked")?.change_password(&new)?;
        Ok(())
    }

    pub fn lock(&self) {
        let Some(v) = self.vault.take() else { return };
        self.index.replace(Some(v.index().clone()));
        self.revealed.borrow_mut().clear();
        drop(v);
        self.changed();
    }

    /// Asks for the password when it is locked. All that want it at the same
    /// time wait for one window.
    pub async fn unlock(&self, why: &str) -> bool {
        if self.state() == State::Open {
            self.used();
            return true;
        }
        let first = self.waiting.borrow().is_none();
        let (tell, told) = oneshot::channel();
        self.waiting.borrow_mut().get_or_insert_default().push(tell);
        if first {
            let (me, why) = (self.me(), why.to_string());
            glib::spawn_future_local(async move {
                let done = me.prompt.unlock(me.clone(), why).await && me.state() == State::Open;
                for w in me.waiting.take().unwrap_or_default() {
                    let _ = w.send(done);
                }
            });
        }
        told.await.unwrap_or(false)
    }

    // ---- logins ----

    pub fn logins(&self) -> Vec<(String, Login)> {
        self.with(|v| v.logins().map(|(m, l)| (m.to_string(), l.clone())).collect()).unwrap_or_default()
    }

    pub fn login(&self, manager: &str, id: &str) -> Option<Login> {
        self.with(|v| v.login(manager, id).cloned()).flatten()
    }

    pub fn manager(&self, id: &str) -> Option<Manager> {
        self.with(|v| v.data.managers.iter().find(|m| m.id == id).cloned()).flatten()
    }

    /// Where a login is kept, for people.
    pub fn place(&self, manager: &str) -> String {
        self.manager(manager).map(|m| m.kind.name().to_string()).unwrap_or_else(|| "This Computer".into())
    }

    /// The password and what makes the one-time codes. A manager may have to
    /// be asked, and for a careful login the user.
    pub async fn secrets(&self, manager: &str, id: &str) -> Result<(Secret, Secret), String> {
        let l = self.login(manager, id).ok_or("This login is gone")?;
        self.used();
        if l.careful && !self.prompt.confirm(self.me(), format!("{} is kept with extra care", l.name())).await {
            return Err(CANCELLED.into());
        }
        if let Some(p) = l.password {
            return Ok((p, l.totp));
        }
        let key = (manager.to_string(), id.to_string());
        if let Some(s) = self.revealed.borrow().get(&key) {
            return Ok(s.clone());
        }
        let mut m = self.manager(manager).ok_or("Its manager is gone")?;
        let login = id.to_string();
        let (m, s) = blocking(move || {
            let s = m.reveal(&login);
            (m, s)
        })
        .await?;
        self.keep(m, |_| {});
        let s = s?;
        if self.state() == State::Open {
            self.revealed.borrow_mut().insert(key, s.clone());
        }
        Ok(s)
    }

    /// The key of one-time codes, if it is known without asking anybody.
    pub fn known_codes(&self, manager: &str, l: &Login) -> Option<Secret> {
        if !l.totp.is_empty() {
            return Some(l.totp.clone());
        }
        self.revealed.borrow().get(&(manager.to_string(), l.id.clone())).map(|(_, t)| t.clone()).filter(|t| !t.is_empty())
    }

    /// Writes what changed in a manager, if it still is there.
    fn keep(&self, m: Manager, f: impl FnOnce(&mut vault::Data)) {
        let there = self.with(|v| v.data.managers.iter().any(|x| x.id == m.id)) == Some(true);
        if there {
            let done = self.edit(|d| {
                f(d);
                if let Some(x) = d.managers.iter_mut().find(|x| x.id == m.id) {
                    *x = m;
                }
            });
            if let Err(e) = done {
                eprintln!("splash-passwords: {e}");
            }
        }
    }

    // ---- the managers ----

    fn public_path(&self) -> PathBuf {
        self.path.with_file_name("managers.json")
    }

    fn write_public(&self, v: &Vault) {
        let all: Vec<Public> = v.data.managers.iter().map(|m| Public { id: m.id.clone(), kind: m.kind.id().into(), account: m.account.clone(), server: m.server.clone(), synced: m.synced, error: m.error.clone(), logins: v.data.cache.get(&m.id).map_or(0, Vec::len) }).collect();
        let bytes = serde_json::to_vec_pretty(&all).unwrap_or_default();
        if std::fs::read(self.public_path()).ok().as_deref() != Some(&bytes) {
            if let Err(e) = vault::write_private(&self.public_path(), &bytes) {
                eprintln!("splash-passwords: {e}");
            }
        }
    }

    pub fn syncing(&self, id: &str) -> bool {
        self.syncing.borrow().contains(id)
    }

    fn sync_old(&self) {
        let now = glib::real_time() / 1_000_000;
        let old: Vec<String> = self.with(|v| v.data.managers.iter().filter(|m| now - m.synced > 600).map(|m| m.id.clone()).collect()).unwrap_or_default();
        for id in old {
            let me = self.me();
            glib::spawn_future_local(async move { me.sync(&id).await });
        }
    }

    pub async fn sync(&self, id: &str) {
        let Some(mut m) = self.manager(id) else { return };
        if !self.syncing.borrow_mut().insert(id.to_string()) {
            return;
        }
        self.changed();
        let done = blocking(move || {
            let all = m.fetch();
            (m, all)
        })
        .await;
        self.syncing.borrow_mut().remove(id);
        match done {
            Ok((mut m, Ok(all))) => {
                (m.synced, m.error) = (glib::real_time() / 1_000_000, String::new());
                let id = m.id.clone();
                self.revealed.borrow_mut().retain(|(k, _), _| *k != id);
                self.keep(m, |d| {
                    d.cache.insert(id, all);
                });
            }
            Ok((mut m, Err(e))) => {
                m.error = e;
                self.keep(m, |_| {});
            }
            Err(e) => eprintln!("splash-passwords: {e}"),
        }
        self.changed();
    }

    /// Connects one; the steps come to `step`. The end is its id, or what
    /// went wrong. The vault has to be open.
    pub fn connect(&self, kind: Kind, fields: BTreeMap<String, Secret>, mut step: impl FnMut(Step) + 'static, done: impl FnOnce(Result<String, String>) + 'static) -> Job {
        let (steps, heard) = async_channel::unbounded();
        let (answers, get) = std::sync::mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let remote = Remote { steps, answers: get.into(), cancelled: cancelled.clone() };
        let (tell, told) = oneshot::channel();
        std::thread::spawn(move || {
            let mut m = Manager { id: vault::new_id(), kind, ..Default::default() };
            let all = m.connect(&fields, &remote);
            drop(remote);
            let _ = tell.send((m, all));
        });
        let (me, stop) = (self.me(), cancelled.clone());
        glib::spawn_future_local(async move {
            while let Ok(s) = heard.recv().await {
                step(s);
            }
            let end = match told.await {
                Ok((mut m, Ok(_))) if stop.load(Ordering::Relaxed) || me.state() != State::Open => {
                    let _ = blocking(move || m.forget()).await;
                    Err(CANCELLED.into())
                }
                Ok((m, Ok(all))) => me.add(m, all).await,
                Ok((_, Err(e))) => Err(e),
                Err(_) => Err("Something went wrong in Passwords itself".into()),
            };
            me.unneeded(kind);
            done(end);
        });
        Job { answers, cancelled }
    }

    async fn add(&self, mut m: Manager, all: Vec<Login>) -> Result<String, String> {
        (m.synced, m.error) = (glib::real_time() / 1_000_000, String::new());
        let id = m.id.clone();
        // the same account again: signed in once more
        let old: Vec<Manager> = self.with(|v| v.data.managers.iter().filter(|x| x.kind == m.kind && x.account == m.account && x.server == m.server).cloned().collect()).unwrap_or_default();
        self.edit(|d| {
            for o in &old {
                d.managers.retain(|x| x.id != o.id);
                d.cache.remove(&o.id);
                d.grants.iter_mut().filter(|g| g.manager == o.id).for_each(|g| g.manager = id.clone());
            }
            d.managers.push(m);
            d.cache.insert(id.clone(), all);
        })?;
        for mut o in old {
            let _ = blocking(move || o.forget()).await;
        }
        Ok(id)
    }

    /// Signs out. The vault has to be open.
    pub async fn disconnect(&self, id: &str) -> Result<(), String> {
        let mut m = self.manager(id).ok_or("It is not connected")?;
        let kind = m.kind;
        self.edit(|d| {
            d.managers.retain(|x| x.id != id);
            d.cache.remove(id);
            d.grants.retain(|g| g.manager != id);
        })?;
        blocking(move || m.forget()).await?;
        self.unneeded(kind);
        Ok(())
    }

    /// The tool of a kind that has no accounts left.
    fn unneeded(&self, kind: Kind) {
        let used = self.with(|v| v.data.managers.iter().any(|m| m.kind == kind)) != Some(false);
        if let Some(tool) = kind.tool().filter(|_| !used) {
            std::thread::spawn(move || tool.remove());
        }
    }
}
