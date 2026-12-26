//! The keyring on a bus of its own, used by a client that somebody else wrote
//! (python's secretstorage): `PYTHON=… cargo test --test keyring`.

use futures_channel::oneshot;
use gtk::prelude::*;
use gtk::{gio, glib};
use splash_passwords::core::{Core, LocalBool, Prompt, State};
use splash_passwords::keyring::{self, Choose, Chosen, Keyring, Wanted};
use splash_passwords::login::Login;
use splash_passwords::vault::Secret;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Somebody who knows the password, and writes down what was asked.
struct Me(Rc<RefCell<Vec<String>>>);

impl Prompt for Me {
    fn unlock(&self, core: Rc<Core>, why: String) -> LocalBool {
        self.0.borrow_mut().push(why);
        Box::pin(async move {
            let p = Secret::new("correct horse".into());
            if core.state() == State::New { core.create(p).await.is_ok() } else { core.open(p).await.is_ok() }
        })
    }
    fn confirm(&self, _: Rc<Core>, why: String) -> LocalBool {
        self.0.borrow_mut().push(why);
        Box::pin(async { false })
    }
}

struct First(Rc<RefCell<Vec<String>>>);
impl Choose for First {
    fn choose(&self, core: Rc<Core>, w: Wanted) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Chosen>>>> {
        let all = keyring::candidates(&core, &w);
        self.0.borrow_mut().push(format!("choose {} for {} as {:?}: {}", all.len(), w.host, w.user, w.client.id));
        Box::pin(async move {
            if w.host.starts_with("no.") {
                return None;
            }
            all.into_iter().next().map(|(manager, l)| Chosen { manager, login: l.id, always: true })
        })
    }
}

struct Bus(Child, String, PathBuf);
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.2);
    }
}

fn bus() -> Bus {
    let dir = std::env::temp_dir().join(format!("splash-passwords-bus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("bus.conf");
    std::fs::write(&conf, format!("<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\"><busconfig><type>session</type><listen>unix:path={}/bus</listen><policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>", dir.display())).unwrap();
    let mut child = Command::new("dbus-daemon").arg(format!("--config-file={}", conf.display())).args(["--nofork", "--print-address"]).stdout(Stdio::piped()).spawn().unwrap();
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    Bus(child, line.trim().into(), dir)
}

fn login(id: &str, user: &str, url: &str) -> Login {
    Login { id: id.into(), title: id.into(), username: user.into(), password: Some(Secret::new(format!("pw of {id} é"))), urls: vec![url.into()], ..Default::default() }
}

/// Runs the client, while the keyring answers.
fn client(address: &str, script: &str, what: &str) -> String {
    let python = std::env::var("PYTHON").unwrap_or("python3".into());
    let child = Command::new(python).args(["-W", "ignore", script, what]).env("DBUS_SESSION_BUS_ADDRESS", address).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let (tell, told) = oneshot::channel();
    std::thread::spawn(move || tell.send(child.wait_with_output().unwrap()).ok());
    let out = glib::MainContext::default().block_on(told).unwrap();
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn main() {
    let bus = bus();
    std::env::set_var("XDG_CONFIG_HOME", bus.2.join("config"));
    std::env::set_var("XDG_DATA_HOME", bus.2.join("data"));
    // an app without an Exec line, such as QEMU's, is no reason to crash
    let apps = bus.2.join("data/applications");
    std::fs::create_dir_all(&apps).unwrap();
    std::fs::write(apps.join("nothing.desktop"), "[Desktop Entry]\nType=Application\nName=Nothing\nNoDisplay=true\n").unwrap();
    let c = gio::DBusConnection::for_address_sync(&bus.1, gio::DBusConnectionFlags::AUTHENTICATION_CLIENT | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION, None, gio::Cancellable::NONE).unwrap();
    let asked: Rc<RefCell<Vec<String>>> = Rc::default();
    let said = || std::mem::take(&mut *asked.borrow_mut());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/keyring.py");
    // the client is not the browser at first
    let start = |browser: &Path| {
        let core = Core::new(Core::default_path(), Box::new(Me(asked.clone())));
        let k = Keyring::new(&core, &c, Box::new(First(asked.clone())), browser.into()).unwrap();
        (core, k)
    };
    let own = |name: &str| {
        let r = c.call_sync(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", Some(&(name, 4u32).to_variant()), None, gio::DBusCallFlags::NONE, 2000, gio::Cancellable::NONE).unwrap();
        assert_eq!(r.child_value(0).get::<u32>(), Some(1));
    };
    own(keyring::NAME);
    let (core, k) = start(Path::new("/not/there"));

    // an app that only looks does not make anybody choose a password
    assert_eq!(client(&bus.1, script, "looks"), "0\n");
    assert!(said().is_empty() && core.state() == State::New);
    // one that stores does
    client(&bus.1, script, "stores");
    let s = said();
    assert!(s.len() == 1 && s[0].ends_with("wants to keep a password"), "{s:?}");
    assert_eq!(core.with(|v| v.data.items.len()), Some(2));
    core.lock();
    client(&bus.1, script, "reads locked");
    assert!(said()[0].ends_with("wants to use its passwords"));

    // the user's own logins
    let mut careful = login("careful", "max", "https://careful.org");
    careful.careful = true;
    core.edit(|d| d.logins = vec![login("git", "max", "https://github.com/login"), login("other", "eve", "https://gist.github.com"), login("no", "max", "https://no.org"), careful]).unwrap();
    // nobody can list them
    assert_eq!(client(&bus.1, script, "lists"), "1\n");
    assert!(said().is_empty());
    // but a host can be asked for, and the user chooses
    assert_eq!(client(&bus.1, script, "host github.com"), "max:pw of git é\n");
    let s = said();
    assert!(s.len() == 1 && s[0].starts_with("choose 2 for github.com as None: "), "{s:?}");
    // (python runs anybody's script: it is not remembered)
    assert_eq!(core.with(|v| v.data.grants.len()), Some(0));
    assert_eq!(client(&bus.1, script, "host github.com eve"), "eve:pw of other é\n");
    assert_eq!(client(&bus.1, script, "host example.com"), "none\n");
    assert_eq!(said().len(), 1);
    assert_eq!(client(&bus.1, script, "host no.org"), "refused\n");
    // while it is locked, the password first
    core.lock();
    assert_eq!(client(&bus.1, script, "host github.com"), "max:pw of git é\n");
    let s = said();
    assert!(s.len() == 3 && s[1].ends_with("wants the password for github.com") && s[2].starts_with("choose"), "{s:?}");
    // nor does knowing its place help another client
    assert_eq!(client(&bus.1, script, "steals"), "ok\n");
    // clients that left leave nothing
    let end = Instant::now() + Duration::from_secs(2);
    while k.busy() && Instant::now() < end {
        glib::MainContext::default().iteration(false);
    }
    assert!(!k.busy());

    // Surf
    drop((core, k));
    let ctx = glib::MainContext::default();
    while ctx.iteration(false) {}
    let python = std::fs::canonicalize(std::env::var("PYTHON").unwrap_or("/usr/bin/python3".into())).unwrap();
    let (core, _k) = start(&python);
    said();
    assert_eq!(client(&bus.1, script, "surf"), "https://gist.github.com eve pw of other é\nhttps://github.com max pw of git é\nhttps://no.org max pw of no é\n");
    assert_eq!(said().len(), 1);
    // one that Surf saved itself wins
    client(&bus.1, script, "surf saves");
    assert!(client(&bus.1, script, "surf").contains("https://github.com max newer\n"));
    core.edit(|d| d.not_in_surf = true).unwrap();
    assert_eq!(client(&bus.1, script, "surf"), "https://github.com max newer\n");
    println!("test result: ok");
}
