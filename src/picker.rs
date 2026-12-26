//! Super+P: any login, typed into the window that has the focus.

use crate::ask::letter;
use crate::core::Core;
use crate::login::{site, Login};
use crate::offer::Field;
use crate::otp::Otp;
use crate::typing::{self, Part};
use crate::wayfire::{self, Focus};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use gtk4_layer_shell::{KeyboardMode, Layer, LayerShell};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum What {
    Password,
    User,
    Both,
    Code,
}

pub struct Picker {
    pub window: gtk::Window,
    pub search: gtk::SearchEntry,
    pub list: gtk::ListBox,
    pub buttons: Vec<(What, gtk::Button)>,
    core: Rc<Core>,
    all: Vec<(String, Login)>,
    shown: RefCell<Vec<(String, Login)>>,
    /// what had the focus
    focus: Option<Focus>,
    /// the field in it, when that is known
    field: Option<Field>,
    /// (tests: instead of typing)
    pub typed: RefCell<Option<Box<dyn Fn(&[Part])>>>,
    pub closed: RefCell<Option<Box<dyn Fn()>>>,
    /// tells what went wrong
    say: Box<dyn Fn(&str)>,
}

/// How well a login is for a window with this title. A title is not proof of
/// anything, so this only puts them in order.
pub fn rank(l: &Login, title: &str) -> u32 {
    let title = title.to_lowercase();
    if title.trim().is_empty() {
        return 0;
    }
    let words: Vec<&str> = title.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let mut n = 0;
    for h in l.hosts() {
        let s = site(&h);
        n = n.max(if title.contains(&h) { 5 } else if title.contains(s) { 4 } else if words.contains(&s.split('.').next().unwrap_or(s)) { 3 } else { 0 });
    }
    let name = l.title.to_lowercase();
    let name: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).filter(|w| w.len() > 2).collect();
    if n == 0 && !name.is_empty() && name.iter().all(|w| words.contains(w)) {
        n = 2;
    }
    n
}

const MOST: usize = 50;

impl Picker {
    pub fn new(app: &adw::Application, core: &Rc<Core>, focus: Option<Focus>, field: Option<Field>, layer: bool, say: Box<dyn Fn(&str)>) -> Rc<Picker> {
        let window = gtk::Window::builder().application(app).title("Passwords").decorated(false).default_width(560).css_classes(["picker-window"]).build();
        if layer && gtk4_layer_shell::is_supported() {
            window.init_layer_shell();
            window.set_namespace(Some("splash-passwords"));
            window.set_layer(Layer::Overlay);
            window.set_keyboard_mode(KeyboardMode::Exclusive);
        }
        let root = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(8).css_classes(["picker"]).margin_top(24).margin_bottom(24).margin_start(24).margin_end(24).overflow(gtk::Overflow::Hidden).build();
        let search = gtk::SearchEntry::builder().placeholder_text("Search your logins").margin_top(12).margin_start(12).margin_end(12).hexpand(true).build();
        let list = gtk::ListBox::builder().css_classes(["navigation-sidebar"]).build();
        list.set_placeholder(Some(&gtk::Label::builder().label("No logins found").css_classes(["dim-label"]).margin_top(40).margin_bottom(40).build()));
        let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).min_content_height(320).max_content_height(320).child(&list).build();
        let bar = gtk::Box::builder().spacing(6).halign(gtk::Align::Center).margin_bottom(12).build();
        let buttons: Vec<(What, gtk::Button)> = [(What::User, "User Name", "Ctrl+U"), (What::Password, "Password", "Enter"), (What::Both, "Both", "Shift+Enter"), (What::Code, "Code", "Ctrl+Enter")]
            .into_iter()
            .map(|(w, text, key)| {
                let b = gtk::Button::builder().label(text).tooltip_text(format!("Type it ({key})")).focusable(false).build();
                bar.append(&b);
                (w, b)
            })
            .collect();
        root.append(&search);
        root.append(&scroll);
        root.append(&bar);
        window.set_child(Some(&root));

        let title = focus.as_ref().map(|f| f.title.clone()).unwrap_or_default();
        let mut all: Vec<(u32, String, Login)> = core.logins().into_iter().filter(|(_, l)| field.as_ref().is_none_or(|f| f.takes(l))).map(|(m, l)| (field.as_ref().map_or_else(|| rank(&l, &title), |f| f.rank(&l, &title)), m, l)).collect();
        all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.name().to_lowercase().cmp(&b.2.name().to_lowercase())));
        let all = all.into_iter().map(|(_, m, l)| (m, l)).collect();
        let p = Rc::new(Picker { window, search, list, buttons, core: core.clone(), all, shown: RefCell::default(), focus, field, typed: RefCell::default(), closed: RefCell::default(), say });
        p.fill();

        let me = Rc::downgrade(&p);
        p.search.connect_search_changed(move |_| if let Some(p) = me.upgrade() {
            p.fill();
        });
        let me = Rc::downgrade(&p);
        p.window.connect_close_request(move |_| {
            if let Some(p) = me.upgrade() {
                p.end();
            }
            glib::Propagation::Proceed
        });
        let me = Rc::downgrade(&p);
        p.list.connect_row_selected(move |_, _| if let Some(p) = me.upgrade() {
            p.light();
        });
        let me = Rc::downgrade(&p);
        p.list.connect_row_activated(move |_, _| if let Some(p) = me.upgrade() {
            p.take(p.usual());
        });
        for (w, b) in &p.buttons {
            let (me, w) = (Rc::downgrade(&p), *w);
            b.connect_clicked(move |_| if let Some(p) = me.upgrade() {
                p.take(w);
            });
        }
        let keys = gtk::EventControllerKey::builder().propagation_phase(gtk::PropagationPhase::Capture).build();
        let me = Rc::downgrade(&p);
        keys.connect_key_pressed(move |_, key, _, state| {
            let Some(p) = me.upgrade() else { return glib::Propagation::Proceed };
            p.key(key, state)
        });
        p.window.add_controller(keys);
        p
    }

    pub fn key(self: &Rc<Self>, key: gdk::Key, state: gdk::ModifierType) -> glib::Propagation {
        let (ctrl, shift) = (state.contains(gdk::ModifierType::CONTROL_MASK), state.contains(gdk::ModifierType::SHIFT_MASK));
        match key {
            gdk::Key::Escape => self.window.close(),
            gdk::Key::Return | gdk::Key::KP_Enter => self.take(if ctrl { What::Code } else if shift { What::Both } else { self.usual() }),
            gdk::Key::u | gdk::Key::U if ctrl => self.take(What::User),
            gdk::Key::Down | gdk::Key::Up => {
                let at = self.list.selected_row().map_or(-1, |r| r.index()) + if key == gdk::Key::Down { 1 } else { -1 };
                if let Some(row) = self.list.row_at_index(at) {
                    self.list.select_row(Some(&row));
                    // (the search keeps the focus)
                    if let (Some(scroll), Some(b)) = (self.list.ancestor(gtk::ScrolledWindow::static_type()).and_downcast::<gtk::ScrolledWindow>(), row.compute_bounds(&self.list)) {
                        scroll.vadjustment().clamp_page(b.y() as f64, (b.y() + b.height()) as f64);
                    }
                }
            }
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    }

    fn end(&self) {
        if let Some(f) = &*self.closed.borrow() {
            f();
        }
    }

    fn fill(&self) {
        while let Some(r) = self.list.row_at_index(0) {
            self.list.remove(&r);
        }
        let text = self.search.text();
        let shown: Vec<(String, Login)> = self.all.iter().filter(|(_, l)| l.matches(&text)).take(MOST).cloned().collect();
        for (m, l) in &shown {
            let user = if l.username.is_empty() { l.hosts().next().unwrap_or_default() } else { l.username.clone() };
            let row = gtk::Box::builder().spacing(12).margin_top(4).margin_bottom(4).build();
            row.append(&letter(l, false));
            let text = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).hexpand(true).build();
            text.append(&gtk::Label::builder().label(l.name()).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build());
            text.append(&gtk::Label::builder().label(user).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["dim-label", "caption"]).build());
            row.append(&text);
            row.append(&gtk::Label::builder().label(self.core.place(m)).css_classes(["dim-label", "caption"]).build());
            self.list.append(&row);
        }
        self.shown.replace(shown);
        self.list.select_row(self.list.row_at_index(0).as_ref());
        self.light();
    }

    fn selected(&self) -> Option<(String, Login)> {
        self.shown.borrow().get(self.list.selected_row()?.index() as usize).cloned()
    }

    /// What Enter types.
    fn usual(&self) -> What {
        match (self.selected(), self.field.as_ref().and_then(|f| f.what)) {
            (Some((_, l)), _) if l.only_code() => What::Code,
            (_, Some(What::Code)) => What::Code,
            (Some((_, l)), Some(w)) if !l.username.is_empty() => w,
            _ => What::Password,
        }
    }

    fn light(&self) {
        let l = self.selected().map(|(_, l)| l);
        let usual = self.usual();
        for (w, b) in &self.buttons {
            if *w == usual { b.add_css_class("suggested-action") } else { b.remove_css_class("suggested-action") }
            b.set_sensitive(l.as_ref().is_some_and(|l| match w {
                What::Password => !l.only_code(),
                What::User => !l.username.is_empty(),
                What::Both => !l.username.is_empty() && !l.only_code(),
                // (a manager may only tell when it is asked)
                What::Code => l.has_codes() || l.password.is_none(),
            }));
        }
    }

    pub fn take(self: &Rc<Self>, what: What) {
        let Some((m, l)) = self.selected().filter(|_| self.buttons.iter().any(|(w, b)| *w == what && b.is_sensitive())) else { return };
        let p = self.clone();
        // (its keyboard is ours alone: a window that asks something needs it)
        self.window.set_visible(false);
        glib::spawn_future_local(async move {
            let end = p.go(what, &m, &l).await;
            if let Err(e) = end {
                (p.say)(&e);
            }
            p.window.destroy();
            p.end();
        });
    }

    async fn go(&self, what: What, manager: &str, l: &Login) -> Result<(), String> {
        let known = self.field.is_some();
        if let Some(f) = &*self.typed.borrow() {
            f(&parts(&self.core, what, known, manager, l).await?);
            return Ok(());
        }
        type_login(&self.core, self.focus.as_ref(), what, known, manager, l).await
    }
}

/// What to type. `all`: instead of what is in the field.
async fn parts(core: &Core, what: What, all: bool, manager: &str, l: &Login) -> Result<Vec<Part>, String> {
    let mut parts = if all { vec![Part::All] } else { Vec::new() };
    if matches!(what, What::User | What::Both) {
        parts.push(Part::Text(l.username.clone().into()));
    }
    if what != What::User {
        let (password, totp) = core.secrets(manager, &l.id).await?;
        match what {
            What::Code => parts.push(Part::Text(Otp::parse(&totp).ok_or("This login has no one-time codes")?.now().0.into())),
            _ => {
                if what == What::Both {
                    parts.push(Part::Tab);
                }
                parts.push(Part::Text(password));
            }
        }
    }
    Ok(parts)
}

pub async fn type_login(core: &Core, focus: Option<&Focus>, what: What, all: bool, manager: &str, l: &Login) -> Result<(), String> {
    type_into(focus, parts(core, what, all, manager, l).await?).await
}

pub async fn type_into(focus: Option<&Focus>, parts: Vec<Part>) -> Result<(), String> {
    // the same window has to have the focus again: or a password goes
    // somewhere else
    let Some(was) = focus else { return Err("There is no window to type in".into()) };
    let mut back = false;
    for _ in 0..40 {
        glib::timeout_future(Duration::from_millis(25)).await;
        back = wayfire::focus().is_some_and(|f| f.id == was.id);
        if back {
            break;
        }
    }
    if !back {
        return Err("Another window has the focus now, so nothing was typed".into());
    }
    glib::timeout_future(Duration::from_millis(80)).await;
    gio::spawn_blocking(move || typing::type_parts(&parts)).await.map_err(|_| "It could not be typed")?
}

#[test]
fn ranks() {
    let l = |title: &str, url: &str| Login { title: title.into(), urls: vec![url.into()], ..Default::default() };
    let title = "Sign in to GitHub · GitHub — Surf";
    assert!(rank(&l("Work", "https://github.com"), title) > rank(&l("GitHub", "https://x.org"), title));
    assert!(rank(&l("GitHub", ""), title) > 0);
    assert_eq!(rank(&l("Example", "https://example.com"), title), 0);
    assert!(rank(&l("", "https://a.example.com"), "a.example.com") > rank(&l("", "https://b.example.com"), "a.example.com"));
    assert_eq!(rank(&l("", ""), ""), 0);
}
