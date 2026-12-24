//! The windows on a display without anybody at it: `gui [vault|logins|ask]`.
//! `SPLASH_SHOTS=<dir>` keeps pictures.

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use splash_passwords::core::State;
use splash_passwords::gui::App;
use splash_passwords::keyring::{self, Choose, Wanted};
use splash_passwords::login::Login;
use splash_passwords::managers::{Kind, Manager};
use splash_passwords::picker::What;
use splash_passwords::typing::Part;
use splash_passwords::vault::Secret;
use splash_passwords::{client::Client, ui};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

const PASSWORD: &str = "correct horse";

fn until(ms: u64, done: impl Fn() -> bool) -> bool {
    let ctx = glib::MainContext::default();
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        while ctx.iteration(false) {}
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    false
}

fn settle(ms: u64) {
    until(ms, || false);
}

fn shot(w: &impl IsA<gtk::Widget>, name: &str) {
    if let Some(dir) = std::env::var_os("SPLASH_SHOTS") {
        let path = std::path::Path::new(&dir).join(format!("{name}.png"));
        settle(500);
        assert!((0..40).any(|_| {
            w.queue_draw();
            settle(50);
            ui::screenshot(w, &path)
        }));
    }
}

/// Warnings and criticals from GTK fail the test.
fn strict() {
    glib::log_set_writer_func(|level, fields| {
        if matches!(level, glib::LogLevel::Critical | glib::LogLevel::Warning) {
            let msg = fields.iter().find(|f| f.key() == "MESSAGE").and_then(|f| f.value_str()).unwrap_or("").to_string();
            if !["portal", "Vulkan", "EGL", "a11y", "accessib", "dconf", "focus-out"].iter().any(|s| msg.contains(s)) {
                eprintln!("GTK complained: {msg}");
                std::process::abort();
            }
        }
        glib::LogWriterOutput::Handled
    });
}

fn find<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, f: &dyn Fn(&T) -> bool) -> Option<T> {
    let w = root.upcast_ref::<gtk::Widget>();
    if let Some(t) = w.downcast_ref::<T>().filter(|t| f(t)) {
        return Some(t.clone());
    }
    let mut c = w.first_child();
    while let Some(x) = c {
        if let Some(t) = find(&x, f) {
            return Some(t);
        }
        c = x.next_sibling();
    }
    None
}

fn press(root: &impl IsA<gtk::Widget>, label: &str) {
    find::<gtk::Button>(root, &|b| b.is_mapped() && b.label().is_some_and(|l| l == label)).unwrap_or_else(|| panic!("no button {label}")).emit_clicked();
    settle(300);
}

fn login(id: &str, title: &str, user: &str, url: &str) -> Login {
    Login { id: id.into(), title: title.into(), username: user.into(), password: Some(Secret::new(format!("pw-{id}"))), urls: vec![url.into()], modified: 1, ..Default::default() }
}

fn filled(a: &Rc<App>) {
    glib::MainContext::default().block_on(a.core.create(Secret::new(PASSWORD.into()))).unwrap();
    let mut git = login("g", "GitHub", "max@example.org", "https://github.com/login");
    git.totp = Secret::new("JBSWY3DPEHPK3PXP".into());
    git.notes = Secret::new("Recovery codes are in the blue folder".into());
    let mut bank = login("b", "Bank", "4521 8890", "https://bank.example");
    bank.careful = true;
    a.core
        .edit(|d| {
            d.logins = vec![login("n", "Router", "admin", "http://192.168.1.1"), login("w", "Weather Station", "max", "https://weather.example")];
            for (id, kind, account, all) in [
                ("m1", Kind::Bitwarden, "max@example.org", vec![git, bank, login("s", "Spotify", "max", "https://open.spotify.com"), login("wi", "Wikipedia", "MaxW", "https://nl.wikipedia.org")]),
                ("m2", Kind::KeePass, "/home/max/Work.kdbx", vec![login("gw", "GitHub", "max-work", "https://github.com"), login("j", "Jira", "max.w", "https://work.example.net")]),
            ] {
                d.managers.push(Manager { id: id.into(), kind, account: account.into(), synced: glib::real_time() / 1_000_000, ..Default::default() });
                d.cache.insert(id.into(), all);
            }
        })
        .unwrap();
}

fn vault(a: &Rc<App>, dir: &std::path::Path) {
    // the first time
    let w = a.open();
    settle(300);
    assert!(a.core.state() == State::New && w.unlock.again.is_visible());
    shot(&w.window, "first");
    let say = || w.unlock.error.is_visible().then(|| w.unlock.error.label().to_string());
    w.unlock.password.set_text("short");
    w.unlock.press();
    assert!(say().unwrap().contains("at least 8"));
    w.unlock.password.set_text(PASSWORD);
    w.unlock.again.set_text("another one");
    w.unlock.press();
    assert!(say().unwrap().contains("not the same"));
    w.unlock.again.set_text(PASSWORD);
    w.unlock.press();
    assert!(until(5000, || a.core.state() == State::Open));
    assert_eq!(w.unlock.password.text(), "");
    settle(400);
    shot(&w.window, "empty");

    // a login of one's own
    let e = w.edit(None);
    settle(300);
    e.site.set_text("https://example.com/login");
    e.title.set_text("Example");
    e.user.set_text("max");
    e.generate.emit_clicked();
    let made = e.password.text().to_string();
    assert_eq!(made.len(), 20);
    e.totp.set_text("not a key!");
    e.save.emit_clicked();
    settle(100);
    assert!(a.core.logins().is_empty(), "a key that is wrong is not saved");
    e.totp.set_text("JBSW Y3DP EHPK 3PXP");
    shot(&w.window, "new");
    e.save.emit_clicked();
    settle(500);
    assert_eq!(w.shown(), [("".to_string(), "Example".to_string())]);
    w.choose(0);
    settle(200);
    let d = w.detail.borrow().clone().unwrap();
    assert!(d.password.subtitle().unwrap().contains("•"));
    d.show.set_active(true);
    settle(100);
    assert_eq!(d.password.subtitle().unwrap(), made);
    assert!(d.code.is_visible() && d.code.subtitle().unwrap().len() == 7);
    drop(d);

    // copied, for a while
    w.copy("password");
    settle(200);
    let got = Rc::new(RefCell::new(None));
    let g = got.clone();
    w.window.clipboard().read_text_async(gio::Cancellable::NONE, move |t| {
        g.replace(t.ok().flatten().map(|t| t.to_string()));
    });
    assert!(until(2000, || got.borrow().is_some()));
    assert_eq!(got.borrow().as_deref(), Some(made.as_str()));
    assert!(w.window.clipboard().formats().contains_type(glib::Type::INVALID) || w.window.clipboard().formats().contain_mime_type("x-kde-passwordManagerHint"));

    // changed, and gone
    let e = w.edit(a.core.login("", &a.core.logins()[0].1.id));
    settle(300);
    e.user.set_text("eve");
    e.save.emit_clicked();
    settle(400);
    assert_eq!(w.detail.borrow().as_ref().unwrap().login.username, "eve", "the page follows");
    let e = w.edit(Some(a.core.logins()[0].1.clone()));
    settle(300);
    e.delete.emit_clicked();
    settle(400);
    press(&w.window, "Delete");
    assert!(until(1000, || a.core.logins().is_empty()) && w.detail.borrow().is_none());

    // a file of another manager
    let csv = dir.join("export.csv");
    std::fs::write(&csv, "name,url,username,password\nA,https://a.org,me,one\nB,https://b.org,me,two\n").unwrap();
    w.import_file(&csv);
    settle(400);
    press(&w.window, "Delete It");
    assert!(!csv.exists() && a.core.logins().len() == 2);

    // locked: nothing of it is left in the window
    w.choose(1);
    settle(200);
    w.edit(None);
    settle(300);
    a.core.lock();
    settle(400);
    assert!(w.shown().is_empty() && w.detail.borrow().is_none() && w.dialog.borrow().is_none());
    shot(&w.window, "locked");
    w.unlock.password.set_text("wrong password");
    w.unlock.press();
    assert!(until(5000, || say().is_some_and(|s| s.contains("not the password"))));
    w.unlock.password.set_text(PASSWORD);
    w.unlock.press();
    assert!(until(5000, || a.core.state() == State::Open));

    // another password
    let ctx = glib::MainContext::default();
    let s = |t: &str| Secret::new(t.into());
    assert!(ctx.block_on(a.core.change_password(s("nope"), s("battery staple"))).is_err());
    ctx.block_on(a.core.change_password(s(PASSWORD), s("battery staple"))).unwrap();
    assert!(ctx.block_on(a.core.check(s("battery staple"))) && !ctx.block_on(a.core.check(s(PASSWORD))));
    w.window.close();
    settle(200);
    assert!(a.window.borrow().is_none());
}

fn logins(a: &Rc<App>, _: &std::path::Path) {
    filled(a);
    let w = a.open();
    settle(400);
    assert_eq!(w.shown().iter().map(|s| s.1.as_str()).collect::<Vec<_>>(), ["Bank", "GitHub", "GitHub", "Jira", "Router", "Spotify", "Weather Station", "Wikipedia"]);
    let at = w.shown().iter().position(|s| s == &("m1".to_string(), "GitHub".to_string())).unwrap();
    w.choose(at as u32);
    settle(300);
    shot(&w.window, "logins");
    // one manager, and a search
    w.filter.set_selected(3);
    settle(100);
    assert_eq!(w.shown().len(), 2);
    w.filter.set_selected(0);
    w.search.set_text("git work");
    assert!(until(1000, || w.shown() == [("m2".to_string(), "GitHub".to_string())]), "{:?}", w.shown());
    w.search.set_text("nothing like it");
    assert!(until(1000, || w.shown().is_empty()));
    w.search.set_text("");
    until(1000, || w.shown().len() == 8);

    // a careful one wants the password first
    w.choose(0);
    settle(200);
    let d = w.detail.borrow().clone().unwrap();
    d.show.set_active(true);
    settle(300);
    let (ask, b) = a.windows.password.borrow().clone().unwrap();
    shot(&ask, "careful");
    b.password.set_text("wrong wrong");
    b.press();
    assert!(until(5000, || b.error.is_visible()));
    assert!(d.password.subtitle().unwrap().contains("•"));
    b.password.set_text(PASSWORD);
    b.press();
    assert!(until(5000, || d.password.subtitle().unwrap() == "pw-b"));
    d.show.set_active(false);
    settle(100);
    d.show.set_active(true);
    settle(300);
    let ask = a.windows.password.borrow().as_ref().unwrap().0.clone();
    ask.close();
    assert!(until(1000, || !d.show.is_active()), "refused");
    drop(d);

    w.preferences();
    settle(400);
    shot(&w.window, "preferences");
    if let Some(d) = w.dialog.take() {
        d.force_close();
    }
    settle(200);
    w.window.set_default_size(380, 600);
    settle(400);
    shot(&w.window, "narrow");
    w.window.close();
    settle(100);

    // the picker
    let ctx = glib::MainContext::default();
    let p = ctx.block_on(a.pick(false)).unwrap();
    settle(400);
    let typed: Rc<RefCell<Vec<String>>> = Rc::default();
    let listen = |p: &Rc<splash_passwords::picker::Picker>| {
        let t = typed.clone();
        p.typed.replace(Some(Box::new(move |parts| t.replace(parts.iter().map(|p| match p {
            Part::Text(t) => t.to_string(),
            Part::Tab => "<tab>".into(),
        }).collect()).clear())));
    };
    listen(&p);
    p.search.set_text("git");
    assert!(until(1000, || p.list.row_at_index(2).is_none()));
    shot(&p.window, "picker");
    let code = |p: &splash_passwords::picker::Picker| p.buttons.iter().find(|b| b.0 == What::Code).unwrap().1.is_sensitive();
    assert!(code(&p));
    let none = gdk::ModifierType::empty();
    p.key(gdk::Key::Down, none);
    assert!(!code(&p));
    p.key(gdk::Key::Return, gdk::ModifierType::SHIFT_MASK);
    assert!(until(1000, || !typed.borrow().is_empty()));
    assert_eq!(*typed.borrow(), ["max-work", "<tab>", "pw-gw"]);
    assert!(until(1000, || a.picker.borrow().is_none()));
    typed.take();
    let p = ctx.block_on(a.pick(false)).unwrap();
    listen(&p);
    p.search.set_text("github max@");
    until(1000, || p.list.row_at_index(1).is_none());
    p.key(gdk::Key::Return, gdk::ModifierType::CONTROL_MASK);
    assert!(until(1000, || typed.borrow().first().is_some_and(|t| t.len() == 6)));
    // the shortcut again, and Escape
    until(1000, || a.picker.borrow().is_none());
    assert!(ctx.block_on(a.pick(false)).is_some() && ctx.block_on(a.pick(false)).is_none());
    until(1000, || a.picker.borrow().is_none());
    let p = ctx.block_on(a.pick(false)).unwrap();
    p.key(gdk::Key::Escape, none);
    assert!(until(1000, || a.picker.borrow().is_none()));
}

fn ask(a: &Rc<App>, _: &std::path::Path) {
    filled(a);
    a.core.lock();
    // two at the same time share a window
    let done: Rc<Cell<u32>> = Rc::default();
    for _ in 0..2 {
        let (a, done) = (a.clone(), done.clone());
        glib::spawn_future_local(async move {
            let open = a.core.unlock("Git wants the password for github.com").await;
            done.set(done.get() + if open { 1 } else { 10 });
        });
    }
    settle(400);
    let (w, b) = a.windows.password.borrow().clone().unwrap();
    shot(&w, "unlock");
    assert_eq!(gtk::Window::list_toplevels().iter().filter(|w| w.is_visible()).count(), 1);
    b.password.set_text(PASSWORD);
    b.press();
    assert!(until(5000, || done.get() == 2));
    assert!(a.windows.password.borrow().is_none());

    // which login
    let wanted = |user: Option<&str>, lasting| Wanted { client: Client { id: "/usr/bin/git".into(), name: "Git".into(), browser: false, lasting }, host: "github.com".into(), user: user.map(String::from) };
    assert_eq!(keyring::candidates(&a.core, &wanted(None, true)).len(), 2);
    assert_eq!(keyring::candidates(&a.core, &wanted(Some("max-work"), true)).len(), 1);
    let answer: Rc<RefCell<Option<Option<(String, String, bool)>>>> = Rc::default();
    let start = |w: Wanted| {
        answer.take();
        let (f, x) = (a.windows.choose(a.core.clone(), w), answer.clone());
        glib::spawn_future_local(async move {
            let c = f.await;
            x.replace(Some(c.map(|c| (c.manager, c.login, c.always))));
        });
        settle(400);
        a.windows.choice.borrow().clone().unwrap()
    };
    let c = start(wanted(None, true));
    shot(&c.window, "choose");
    let second = find::<gtk::CheckButton>(&c.list.row_at_index(1).unwrap(), &|_| true).unwrap();
    second.set_active(true);
    c.always.set_active(true);
    c.give.emit_clicked();
    assert!(until(1000, || answer.borrow().is_some()));
    assert_eq!(answer.take().unwrap(), Some(("m2".to_string(), "gw".to_string(), true)));
    let c = start(wanted(None, false));
    assert!(!c.always.is_visible());
    c.window.close();
    assert!(until(1000, || answer.borrow().is_some()));
    assert!(answer.take().unwrap().is_none());
    // refused: the ones that wait hear it
    a.core.lock();
    let (x, d) = (a.clone(), done.clone());
    glib::spawn_future_local(async move { d.set(if x.core.unlock("An app").await { 1 } else { 0 }) });
    settle(300);
    let w = a.windows.password.borrow().as_ref().unwrap().0.clone();
    w.close();
    assert!(until(1000, || done.get() == 0));
}

fn main() {
    let dir = std::env::temp_dir().join(format!("splash-passwords-gui-{}", std::process::id()));
    for (k, d) in [("XDG_DATA_HOME", "data"), ("XDG_CONFIG_HOME", "config"), ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache")] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
        std::env::set_var(k, dir.join(d));
    }
    std::env::set_var("GSETTINGS_BACKEND", "memory");
    std::env::remove_var("WAYFIRE_SOCKET");
    let which: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let app = ui::application("com.splashos.PasswordsTest", gio::ApplicationFlags::NON_UNIQUE);
    app.connect_activate(|_| {});
    strict();
    app.register(gio::Cancellable::NONE).unwrap();
    let mut tests: Vec<(&str, fn(&Rc<App>, &std::path::Path))> = vec![("vault", vault), ("logins", logins), ("ask", ask)];
    tests.retain(|t| which.is_empty() || which.iter().any(|w| w == t.0));
    for (name, f) in tests {
        eprintln!("--- {name}");
        let home = dir.join("data").join(name);
        f(&App::new(&app, home.join("vault.json")), &dir);
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("test result: ok");
}
