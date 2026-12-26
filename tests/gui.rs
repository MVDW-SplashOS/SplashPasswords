//! The windows on a display without anybody at it: `gui [vault|logins|codes|screen|ask|told|offer]`.
//! `SPLASH_SHOTS=<dir>` keeps pictures.

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use splash_passwords::core::State;
use splash_passwords::gui::App;
use splash_passwords::keyring::{self, Choose, Wanted};
use splash_passwords::login::{Codes, Login};
use splash_passwords::managers::{Kind, Manager};
use splash_passwords::offer::Field;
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
            Part::All => "<all>".into(),
        Part::Control(c) => format!("<{c}>"),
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

/// Codes of a manager that only tells their key when it is asked (Passbolt).
fn told(a: &Rc<App>, _: &std::path::Path) {
    glib::MainContext::default().block_on(a.core.create(Secret::new(PASSWORD.into()))).unwrap();
    let asked = |id: &str, codes| Login { password: None, codes, ..login(id, id, "max", "https://a.example") };
    a.core
        .edit(|d| {
            d.managers.push(Manager { id: "p".into(), kind: Kind::Passbolt, account: "max@example.org".into(), synced: glib::real_time() / 1_000_000, ..Default::default() });
            d.cache.insert("p".into(), vec![asked("None", Codes::Untold), asked("Only", Codes::Only), asked("Too", Codes::Too)]);
        })
        .unwrap();
    let w = a.open();
    settle(300);
    w.show_codes(true);
    settle(300);
    assert_eq!(w.shown().into_iter().map(|s| s.1).collect::<Vec<_>>(), ["Only", "Too"]);
    for (at, password) in [(0, false), (1, true)] {
        w.select.set_selected(at);
        settle(300);
        let d = w.detail.borrow().clone().unwrap();
        assert!(d.code.is_visible() && d.ask.is_visible() && d.password.is_visible() == password);
        assert_eq!(d.code.subtitle().unwrap(), "••• •••");
    }
    shot(&w.window, "codes-asked");
    w.window.close();
    settle(100);
}

/// Logins at a field of another app.
fn offer(a: &Rc<App>, _: &std::path::Path) {
    let field = |host: Option<&str>, what| Field { place: (10, 200, 300, 40), host: host.map(String::from), what: Some(what), ..Default::default() };
    let offer = |f: Field| {
        a.withdraw();
        a.offer(f, false);
        settle(200);
        a.offer.borrow().as_ref().map(|o| o.rows.len())
    };
    // nothing without a vault
    assert_eq!(offer(field(Some("github.com"), What::Both)), None);
    filled(a);
    // what a menu has, and the search; only that next to the app's own menu
    assert_eq!(offer(field(Some("github.com"), What::Both)), Some(5));
    shot(&a.offer.borrow().as_ref().unwrap().window, "offer");
    let usable = || a.offer.borrow().as_ref().unwrap().rows.iter().map(|b| b.is_sensitive()).collect::<Vec<_>>();
    assert_eq!(usable(), [true; 5]);
    offer(field(None, What::Password));
    assert_eq!(usable(), [false, false, true, true, true]);
    assert_eq!(offer(Field { menu: true, ..field(None, What::Code) }), Some(1));
    a.withdraw();
    // at a code: only what has one, and that is what Enter types
    let p = glib::MainContext::default().block_on(a.pick_for(false, None, Some(field(Some("github.com"), What::Code)))).unwrap();
    settle(200);
    assert!(p.search.has_focus() || p.search.first_child().is_some() && gtk::prelude::GtkWindowExt::focus(&p.window).is_some_and(|w| w.is_ancestor(&p.search)), "ready to search");
    assert!(p.list.row_at_index(0).is_some() && p.list.row_at_index(1).is_none());
    shot(&p.window, "offer-code");
    let typed: Rc<RefCell<Vec<Part>>> = Rc::default();
    let t = typed.clone();
    p.typed.replace(Some(Box::new(move |parts| t.borrow_mut().extend(parts.iter().cloned()))));
    p.key(gdk::Key::Return, gdk::ModifierType::empty());
    assert!(until(1000, || !typed.borrow().is_empty()));
    assert!(matches!(&typed.borrow()[..], [Part::All, Part::Text(t)] if t.len() == 6 && t.chars().all(|c| c.is_ascii_digit())));
    until(1000, || a.picker.borrow().is_none());
    // the search knows the field: the site first, and both are typed
    let p = glib::MainContext::default().block_on(a.pick_for(false, None, Some(field(Some("weather.example"), What::Both)))).unwrap();
    let typed: Rc<RefCell<Vec<String>>> = Rc::default();
    let t = typed.clone();
    p.typed.replace(Some(Box::new(move |parts| t.borrow_mut().extend(parts.iter().map(|p| match p {
        Part::Text(t) => t.to_string(),
        Part::Tab => "<tab>".into(),
        Part::All => "<all>".into(),
        Part::Control(c) => format!("<{c}>"),
    })))));
    p.key(gdk::Key::Return, gdk::ModifierType::empty());
    assert!(until(1000, || !typed.borrow().is_empty()));
    assert_eq!(*typed.borrow(), ["<all>", "max", "<tab>", "pw-w"]);
    until(1000, || a.picker.borrow().is_none());
    a.core.lock();
    assert_eq!(offer(field(Some("github.com"), What::Both)), Some(5));
    a.withdraw();
    assert!(a.offer.borrow().is_none());
}

/// A picture of a QR code, as a website shows it.
fn qr(path: &std::path::Path, text: &str) {
    let q = qrcode::QrCode::new(text).unwrap();
    let (n, dot) = (q.width(), 6);
    let c = q.to_colors();
    let side = (n + 8) * dot;
    let mut data = Vec::new();
    for i in 0..side * side {
        let (x, y) = ((i % side) / dot, (i / side) / dot);
        let dark = (4..n + 4).contains(&x) && (4..n + 4).contains(&y) && c[(y - 4) * n + x - 4] == qrcode::Color::Dark;
        data.extend([if dark { 0u8 } else { 255 }; 3]);
    }
    gdk::MemoryTexture::new(side as i32, side as i32, gdk::MemoryFormat::R8g8b8, &glib::Bytes::from_owned(data), side * 3).save_to_png(path).unwrap();
}

/// The accounts of `tests/export.py`: made by another protobuf than ours.
const GOOGLE: [&str; 2] = [
    "otpauth-migration://offline?data=CjMKEmdvb2dsZSBzZWNyZXQgMDAwMRIPbWF4QGV4YW1wbGUub3JnGgZHb29nbGUgASgBMAIKQAoSbWljcm9zb2Z0IHNlY3JldCAyEhlNaWNyb3NvZnQ6bWF4QGV4YW1wbGUub3JnGglNaWNyb3NvZnQgASgBMAIKKwoKSGVsbG8h3q2%2B7xIPbWF4QGV4YW1wbGUub3JnGgZHaXRIdWIgASgBMAIQARgCKOvlkMX%2F%2F%2F%2F%2F%2FwE%3D",
    "otpauth-migration://offline?data=CkYKHmEgbG9uZ2VyIHNlY3JldCwgZm9yIFNIQS01MTIg%2FxIUbWF4K3Nob3BAZXhhbXBsZS5vcmcaCEJpZyBTaG9wIAMoAjACEAEYAiABKOvlkMX%2F%2F%2F%2F%2F%2FwE%3D",
];

fn codes(a: &Rc<App>, dir: &std::path::Path) {
    filled(a);
    // a login that waits for its code
    a.core.edit(|d| d.logins.push(login("ms", "Microsoft", "max@example.org", "https://login.live.com"))).unwrap();
    let w = a.open();
    settle(400);
    w.show_codes(true);
    settle(200);
    assert_eq!(w.shown(), [("m1".to_string(), "GitHub".to_string())]);
    let tag = |x: &splash_passwords::authenticator::Adder| x.nav.visible_page().and_then(|p| p.tag()).unwrap_or_default().to_string();
    let rows = |x: &splash_passwords::authenticator::Adder| x.found.borrow().iter().map(|(f, on)| (f.name(), *on)).collect::<Vec<_>>();

    // from Google, in two pictures
    let x = w.add_code();
    settle(400);
    shot(&w.window, "code-add");
    let pictures = [dir.join("one.png"), dir.join("two.png")];
    for (p, t) in pictures.iter().zip(GOOGLE) {
        qr(p, t);
    }
    x.scan_files(vec![pictures[0].clone()]);
    assert!(until(8000, || tag(&x) == "found"));
    settle(400);
    assert_eq!(rows(&x), [("Google (max@example.org)".to_string(), true), ("Microsoft (max@example.org)".into(), true), ("GitHub (max@example.org)".into(), false)]);
    assert!(find::<adw::Banner>(&x.nav, &|b| b.is_mapped() && b.is_revealed()).unwrap().title().contains("1 of 2"));
    shot(&w.window, "code-found");
    press(&w.window, "Next QR Code");
    x.scan_files(vec![pictures[1].clone()]);
    assert!(until(8000, || tag(&x) == "found" && x.found.borrow().len() == 4));
    settle(400);
    assert!(find::<adw::Banner>(&x.nav, &|b| b.is_mapped() && b.is_revealed()).is_none());
    assert_eq!(x.save.label().unwrap(), "Add 3 Codes");
    x.save.emit_clicked();
    settle(500);
    shot(&w.window, "code-delete");
    press(&w.window, "Delete Them");
    assert!(pictures.iter().all(|p| !p.exists()));
    settle(200);
    assert_eq!(w.shown().iter().map(|s| s.1.as_str()).collect::<Vec<_>>(), ["Big Shop", "GitHub", "Google", "Microsoft"]);
    let own = a.core.with(|v| v.data.logins.clone()).unwrap();
    assert!(own.iter().any(|l| l.id == "ms" && !l.totp.is_empty()), "with the login that was there");
    assert_eq!(own.len(), 5);

    // copied from the list
    find::<gtk::Button>(&w.list, &|b| b.has_css_class("code-button")).unwrap().emit_clicked();
    let got: Rc<RefCell<Option<String>>> = Rc::default();
    until(300, || false);
    let g = got.clone();
    w.window.clipboard().read_text_async(gio::Cancellable::NONE, move |t| {
        g.replace(t.ok().flatten().map(|t| t.to_string()));
    });
    assert!(until(2000, || got.borrow().as_ref().is_some_and(|t| t.len() == 8)), "{:?}", got.borrow());

    // one that is only a code has no password to show, and is not given away
    w.choose(2);
    settle(300);
    let d = w.detail.borrow().clone().unwrap();
    assert!(!d.password.is_visible() && d.code.is_visible());
    drop(d);
    shot(&w.window, "codes");
    let mut l = own.iter().find(|l| l.title == "Google").unwrap().clone();
    l.urls = vec!["https://google.com".into()];
    let id = l.id.clone();
    a.core.edit(|d| *d.logins.iter_mut().find(|x| x.id == id).unwrap() = l).unwrap();
    let wanted = Wanted { client: Client { id: "/usr/bin/x".into(), name: "X".into(), browser: false, lasting: true }, host: "google.com".into(), user: None };
    assert!(keyring::candidates(&a.core, &wanted).is_empty());
    assert!(a.core.with(|v| v.web().iter().all(|x| x.login != id)).unwrap());

    // the camera: a file that is all it sees
    let see = dir.join("see.jpg");
    std::fs::copy("tests/qr.jpg", &see).unwrap();
    std::env::set_var("SPLASH_CAMERA_PICTURE", &see);
    let x = w.add_code();
    settle(200);
    x.nav.push_by_tag("camera");
    assert!(until(8000, || tag(&x) == "found"), "{}", x.hint.label());
    assert_eq!(rows(&x), [("Mail (max@example.org)".to_string(), true)]);
    // (not back to the camera, that sees it again)
    x.nav.pop();
    settle(600);
    assert_eq!(tag(&x), "start");
    // one of two: it goes on looking, or does without the other
    qr(&dir.join("x.png"), GOOGLE[1]);
    let t = gdk::Texture::from_filename(dir.join("x.png")).unwrap();
    let mut rgba = vec![0; (t.width() * t.height() * 4) as usize];
    t.download(&mut rgba, t.width() as usize * 4);
    let rgb = rgba.chunks(4).flat_map(|p| [p[0], p[1], p[2]]).collect();
    let p = splash_v4l::picture::Rgb { width: t.width() as usize, height: t.height() as usize, stride: t.width() as usize * 3, data: rgb };
    std::fs::write(&see, splash_v4l::picture::jpeg(&p, 90).unwrap()).unwrap();
    x.nav.push_by_tag("camera");
    assert!(until(8000, || x.enough.is_mapped()));
    assert!(x.hint.label().contains("1 of 2"));
    shot(&w.window, "code-camera");
    x.enough.emit_clicked();
    settle(600);
    assert_eq!((tag(&x).as_str(), x.found.borrow().len()), ("found", 2));
    x.nav.pop();
    // Microsoft's own one, and none
    let bad = dir.join("bad.png");
    qr(&bad, "phonefactor://activate_account?code=1&url=https%3A%2F%2Fexample.org");
    x.scan_files(vec![bad.clone()]);
    let toast = |t: &str| until(8000, || find::<gtk::Label>(&w.window, &|l| l.is_mapped() && l.label().contains(t)).is_some());
    assert!(toast("different authenticator app"));
    settle(500);
    shot(&w.window, "code-other-app");
    press(&w.window, "OK");

    // typed
    x.key.set_text("not a key!");
    x.type_it.emit_clicked();
    assert!(x.key.has_css_class("error"));
    x.key.set_text("mfrg gzdf mztw q2lk");
    x.type_it.emit_clicked();
    assert!(!x.key.has_css_class("error") && x.name.text().is_empty());
    x.name.set_text("Forum");
    x.type_it.emit_clicked();
    settle(400);
    assert!(w.shown().iter().any(|s| s.1 == "Forum"));

    for (t, name) in [("google", "code-google"), ("microsoft", "code-microsoft")] {
        let x = w.add_code();
        settle(200);
        x.nav.push_by_tag(t);
        settle(500);
        shot(&w.window, name);
        x.dialog.force_close();
        settle(300);
    }

    // into the field of a login
    let e = w.edit(Some(login("n", "Router", "admin", "http://192.168.1.1")));
    settle(300);
    find::<gtk::Button>(&e.totp, &|b| b.tooltip_text().is_some_and(|t| t.contains("QR"))).unwrap().emit_clicked();
    settle(400);
    let over = w.over.borrow().clone().unwrap();
    shot(&w.window, "code-field");
    let key = find::<adw::PasswordEntryRow>(&over, &|r| r.title() == "Key").unwrap();
    key.set_text("otpauth://totp/Router?secret=MFRGGZDFMZTWQ2LK");
    press(&over, "Add");
    settle(300);
    assert!(e.totp.text().starts_with("otpauth://totp/Router"));
    e.dialog.force_close();
    settle(200);

    // an address from a website, when it is locked
    a.core.lock();
    settle(300);
    a.command(&["otpauth://totp/Web:max?secret=GEZDGNBVGY3TQOJQ&issuer=Web".into()]);
    settle(300);
    assert!(find::<adw::SwitchRow>(&w.window, &|r| r.title() == "Web").is_none());
    w.unlock.password.set_text(PASSWORD);
    w.unlock.press();
    assert!(until(5000, || find::<adw::SwitchRow>(&w.window, &|r| r.is_mapped() && r.title() == "Web").is_some()));
    // nothing is kept when it is not wanted
    let n = a.core.logins().len();
    a.core.lock();
    settle(400);
    assert!(w.dialog.borrow().is_none());
    glib::MainContext::default().block_on(a.core.open(Secret::new(PASSWORD.into()))).ok().unwrap();
    settle(300);
    assert_eq!(a.core.logins().len(), n);

    // typed by the picker: Enter is the code
    let p = glib::MainContext::default().block_on(a.pick(false)).unwrap();
    settle(300);
    p.search.set_text("forum");
    assert!(until(1000, || p.list.row_at_index(1).is_none()));
    let on = |x: What| p.buttons.iter().find(|b| b.0 == x).unwrap().1.is_sensitive();
    assert!(on(What::Code) && !on(What::Password) && !on(What::Both) && !on(What::User));
    shot(&p.window, "code-picker");
    let typed: Rc<RefCell<String>> = Rc::default();
    let t = typed.clone();
    p.typed.replace(Some(Box::new(move |parts| if let [Part::Text(x)] = parts {
        t.replace(x.to_string());
    })));
    p.key(gdk::Key::Return, gdk::ModifierType::empty());
    assert!(until(1000, || typed.borrow().len() == 6));
    w.window.set_default_size(380, 600);
    settle(300);
    shot(&w.window, "codes-narrow");
    w.window.close();
    settle(200);
}

/// A QR code in another window, behind this one. Only on Wayland, with a
/// compositor that has wlr-screencopy.
fn screen(a: &Rc<App>, dir: &std::path::Path) {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return eprintln!("no Wayland: skipped");
    }
    filled(a);
    let w = a.open();
    settle(600);
    let x = w.add_code();
    settle(400);
    x.scan_screen();
    let said = |t: &str| find::<gtk::Label>(&w.window, &|l| l.is_mapped() && l.label().contains(t)).is_some();
    assert!(until(8000, || said("No QR code")));
    assert!(w.window.is_visible());
    x.dialog.force_close();
    w.window.set_visible(false);
    let path = dir.join("web.png");
    qr(&path, "otpauth://totp/Web:max?secret=GEZDGNBVGY3TQOJQ&issuer=Web");
    let web = gtk::Window::builder().application(&a.app).title("A website").default_width(400).default_height(400).child(&gtk::Picture::for_filename(&path)).build();
    web.present();
    settle(600);
    w.window.present();
    settle(600);
    let x = w.add_code();
    settle(400);
    x.scan_screen();
    let mut hidden = false;
    assert!(until(9000, || !w.window.is_visible()) || !x.found.borrow().is_empty());
    hidden |= !w.window.is_visible();
    assert!(until(9000, || !x.found.borrow().is_empty() && w.window.is_visible()));
    eprintln!("behind this window: {hidden}");
    settle(500);
    assert_eq!(x.found.borrow()[0].0.name(), "Web (max)");
    assert!(x.dialog.is_mapped(), "the dialog is still there");
    shot(&w.window, "code-screen");
    web.destroy();
    w.window.close();
    settle(300);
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
    let mut tests: Vec<(&str, fn(&Rc<App>, &std::path::Path))> = vec![("vault", vault), ("logins", logins), ("codes", codes), ("screen", screen), ("ask", ask), ("told", told), ("offer", offer)];
    tests.retain(|t| which.is_empty() || which.iter().any(|w| w == t.0));
    for (name, f) in tests {
        eprintln!("--- {name}");
        let home = dir.join("data").join(name);
        f(&App::new(&app, home.join("vault.json")), &dir);
    }
    let _ = std::fs::remove_dir_all(&dir);
    println!("test result: ok");
}
