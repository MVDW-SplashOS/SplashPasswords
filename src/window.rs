//! The app's window: the logins of all managers in one list, and one login
//! next to it.

use crate::ask::{letter, PasswordBox};
use crate::authenticator::{scan_button, Adder};
use crate::core::{Core, State};
use crate::login::{self, Login};
use crate::managers::CANCELLED;
use crate::otp::Otp;
use crate::ui;
use crate::vault::{new_id, Grant, Secret, SHORTEST};
use crate::APP_ID;
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

/// A copied password is gone after this.
const FORGET: Duration = Duration::from_secs(45);

/// Settings → Accounts.
const SETTINGS: [&str; 2] = ["splash-settings", "accounts"];

type Row = (String, Login);

pub struct Window {
    pub window: adw::ApplicationWindow,
    pub core: Rc<Core>,
    pages: gtk::Stack,
    pub unlock: Rc<PasswordBox>,
    split: adw::NavigationSplitView,
    pub search: gtk::SearchEntry,
    pub filter: gtk::DropDown,
    /// the list has the one-time codes instead
    pub codes: gtk::ToggleButton,
    passwords: gtk::ToggleButton,
    /// the codes that are in sight
    live: Rc<RefCell<Vec<(glib::WeakRef<gtk::Label>, glib::WeakRef<gtk::Label>, Otp)>>>,
    clock: RefCell<Option<glib::SourceId>>,
    filters: RefCell<Vec<Option<String>>>,
    rows: gio::ListStore,
    pub list: gtk::ListView,
    pub select: gtk::SingleSelection,
    empty: gtk::Stack,
    status: adw::StatusPage,
    side: adw::NavigationPage,
    pub detail: RefCell<Option<Rc<Detail>>>,
    toasts: adw::ToastOverlay,
    filling: Cell<bool>,
    pub dialog: RefCell<Option<adw::Dialog>>,
    pub over: RefCell<Option<adw::Dialog>>,
    waits: RefCell<Option<Secret>>,
}

/// One login.
pub struct Detail {
    pub manager: String,
    pub login: Login,
    pub page: adw::NavigationPage,
    pub password: adw::ActionRow,
    pub show: gtk::ToggleButton,
    pub code: adw::ActionRow,
    /// asks its manager for the code key
    pub ask: gtk::Button,
    asked: Cell<bool>,
    clock: RefCell<Option<glib::SourceId>>,
    otp: RefCell<Option<Otp>>,
}

impl Drop for Window {
    fn drop(&mut self) {
        if let Some(c) = self.clock.take() {
            c.remove();
        }
    }
}

impl Drop for Detail {
    fn drop(&mut self) {
        if let Some(c) = self.clock.take() {
            c.remove();
        }
    }
}

/// `123 456`
fn spaced(code: &str) -> String {
    if code.len() == 6 { format!("{} {}", &code[..3], &code[3..]) } else { code.to_string() }
}

fn dots(shown: Option<&str>) -> String {
    shown.unwrap_or("••••••••••").to_string()
}

/// On the clipboard, but not in its history, and not for long.
pub fn copy_secret(near: &impl IsA<gtk::Widget>, text: &str) {
    let bytes = glib::Bytes::from(text.as_bytes());
    let plain = gdk::ContentProvider::for_bytes("text/plain;charset=utf-8", &bytes);
    let old = gdk::ContentProvider::for_bytes("text/plain", &bytes);
    let hint = gdk::ContentProvider::for_bytes("x-kde-passwordManagerHint", &glib::Bytes::from_static(b"secret"));
    let all = gdk::ContentProvider::new_union(&[plain, old, hint]);
    let clipboard = near.clipboard();
    let _ = clipboard.set_content(Some(&all));
    glib::timeout_add_local_once(FORGET, move || {
        if clipboard.content().is_some_and(|c| c == all) {
            let _ = clipboard.set_content(gdk::ContentProvider::NONE);
        }
    });
}

/// The code of now, and how long it is good.
fn tell(code: &gtk::Label, left: &gtk::Label, o: &Otp) {
    let (c, n) = o.now();
    code.set_label(&spaced(&c));
    left.set_label(&format!("{n} s"));
    if n <= 5 { code.add_css_class("late") } else { code.remove_css_class("late") }
}

impl Window {
    pub fn new(app: &adw::Application, core: &Rc<Core>) -> Rc<Window> {
        let window = adw::ApplicationWindow::builder().application(app).title("Passwords").default_width(860).default_height(620).width_request(360).height_request(400).icon_name(APP_ID).build();
        let unlock = PasswordBox::new(core, false);
        let locked = adw::ToolbarView::new();
        locked.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        locked.set_content(Some(&adw::Clamp::builder().maximum_size(420).child(&unlock.root).build()));

        // the list
        let add = ui::icon_button("list-add-symbolic", "New Login");
        let passwords = gtk::ToggleButton::builder().label("Passwords").active(true).build();
        let codes = gtk::ToggleButton::builder().label("Codes").group(&passwords).build();
        let which = gtk::Box::builder().homogeneous(true).css_classes(["linked"]).build();
        which.append(&passwords);
        which.append(&codes);
        let menu = gio::Menu::new();
        let first = gio::Menu::new();
        first.append(Some("Connect a Password Manager…"), Some("win.connect"));
        first.append(Some("Sync Now"), Some("win.sync"));
        first.append(Some("Import From a File…"), Some("win.import"));
        first.append(Some("Add a One-Time Code…"), Some("win.add-code"));
        menu.append_section(None, &first);
        let second = gio::Menu::new();
        second.append(Some("Lock"), Some("win.lock"));
        second.append(Some("Preferences"), Some("win.preferences"));
        second.append(Some("About Passwords"), Some("app.about"));
        menu.append_section(None, &second);
        let bar = adw::HeaderBar::new();
        bar.pack_start(&add);
        bar.pack_end(&gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).tooltip_text("Menu").primary(true).build());
        let search = gtk::SearchEntry::builder().placeholder_text("Search").hexpand(true).build();
        let filter = gtk::DropDown::from_strings(&["Everything"]);
        let top = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(6).margin_start(8).margin_end(8).margin_bottom(6).build();
        top.append(&which);
        top.append(&search);
        top.append(&filter);
        let rows = gio::ListStore::new::<glib::BoxedAnyObject>();
        let select = gtk::SingleSelection::builder().model(&rows).autoselect(false).can_unselect(true).build();
        let factory = gtk::SignalListItemFactory::new();
        let live: Rc<RefCell<Vec<(glib::WeakRef<gtk::Label>, glib::WeakRef<gtk::Label>, Otp)>>> = Rc::default();
        let (in_sight, on) = (live.clone(), codes.clone());
        let me: Rc<RefCell<std::rc::Weak<Window>>> = Rc::default();
        let of = me.clone();
        factory.connect_bind(move |_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().expect("a row");
            let o = item.item().and_downcast::<glib::BoxedAnyObject>().expect("a login");
            let (m, l) = &*o.borrow::<Row>();
            let row = gtk::Box::builder().spacing(12).margin_top(6).margin_bottom(6).build();
            row.append(&letter(l, false));
            let text = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).build();
            let label = |t: &str, css: &[&str]| gtk::Label::builder().label(t).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(css.to_vec()).build();
            text.append(&label(&l.name(), &[]));
            let under = if l.username.is_empty() { l.hosts().next().unwrap_or_default() } else { l.username.clone() };
            if !under.is_empty() {
                text.append(&label(&under, &["dim-label", "caption"]));
            }
            text.set_hexpand(true);
            row.append(&text);
            if on.is_active() {
                let now = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).build();
                let (code, left) = (gtk::Label::builder().xalign(1.0).css_classes(["code"]).build(), gtk::Label::builder().xalign(1.0).css_classes(["dim-label", "caption", "numeric"]).build());
                now.append(&code);
                now.append(&left);
                let copy = gtk::Button::builder().child(&now).tooltip_text("Copy the Code").css_classes(["flat", "code-button"]).build();
                let known = of.borrow().upgrade().and_then(|w| w.core.known_codes(m, l));
                let (of, m, id) = (of.clone(), m.clone(), l.id.clone());
                copy.connect_clicked(move |_| if let Some(w) = of.borrow().upgrade() {
                    w.copy_code(&m, &id);
                });
                row.append(&copy);
                match Otp::parse(known.as_ref().map_or("", |t| t.as_str())) {
                    // (its manager wants the password again first)
                    Some(_) if l.careful => code.set_label("••• •••"),
                    // (or only tells it when asked: a click does that)
                    None if known.is_none() => code.set_label("••• •••"),
                    Some(o) => {
                        tell(&code, &left, &o);
                        in_sight.borrow_mut().push((code.downgrade(), left.downgrade(), o));
                    }
                    None => left.set_label("Not understood"),
                }
            }
            item.set_child(Some(&row));
        });
        factory.connect_unbind(|_, item| item.downcast_ref::<gtk::ListItem>().expect("a row").set_child(gtk::Widget::NONE));
        let list = gtk::ListView::builder().model(&select).factory(&factory).css_classes(["navigation-sidebar"]).build();
        let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&list).build();
        let status = adw::StatusPage::builder().vexpand(true).css_classes(["compact"]).build();
        let empty = gtk::Stack::new();
        empty.add_named(&scroll, Some("list"));
        empty.add_named(&status, Some("none"));
        let side = adw::ToolbarView::new();
        side.add_top_bar(&bar);
        side.add_top_bar(&top);
        side.set_content(Some(&empty));
        let side = adw::NavigationPage::builder().title("Passwords").child(&side).build();
        let split = adw::NavigationSplitView::builder().sidebar(&side).min_sidebar_width(260.0).max_sidebar_width(340.0).build();
        let narrow = adw::Breakpoint::new(adw::BreakpointCondition::parse("max-width: 620sp").expect("a condition"));
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        window.add_breakpoint(narrow);

        let pages = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).build();
        pages.add_named(&locked, Some("locked"));
        pages.add_named(&split, Some("open"));
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&pages));
        window.set_content(Some(&toasts));

        let w = Rc::new(Window { window, core: core.clone(), pages, unlock, split, search, filter, codes, passwords, live, clock: RefCell::default(), filters: RefCell::default(), rows, list, select, empty, status, side, detail: RefCell::default(), toasts, filling: Cell::new(false), dialog: RefCell::default(), over: RefCell::default(), waits: RefCell::default() });
        me.replace(Rc::downgrade(&w));
        w.show_nothing();
        w.refresh();
        let me = Rc::downgrade(&w);
        core.connect_changed(move || if let Some(w) = me.upgrade() {
            w.refresh();
        });
        let with = |f: fn(&Rc<Window>)| {
            let me = Rc::downgrade(&w);
            move || if let Some(w) = me.upgrade() {
                f(&w);
            }
        };
        let f = with(|w| w.fill());
        w.search.connect_search_changed(move |_| f());
        let f = with(|w| if !w.filling.get() { w.fill() });
        w.filter.connect_selected_notify(move |_| f());
        let f = with(|w| if !w.filling.get() { w.chosen() });
        w.select.connect_selected_notify(move |_| f());
        let f = with(|w| w.split.set_show_content(w.detail.borrow().is_some()));
        w.list.connect_activate(move |_, _| f());
        let f = with(|w| w.turn());
        w.codes.connect_toggled(move |_| f());
        let f = with(|w| w.add());
        add.connect_clicked(move |_| f());
        for (name, keys, f) in [
            ("lock", &["<Ctrl>l"][..], with(|w| w.core.lock())),
            ("sync", &["<Ctrl>r"], with(|w| w.sync())),
            ("connect", &[], with(|w| w.connect())),
            ("import", &[], with(|w| w.import())),
            ("preferences", &["<Ctrl>comma"], with(|w| w.preferences())),
            ("new", &["<Ctrl>n"], with(|w| if w.core.state() == State::Open {
                w.add();
            })),
            ("add-code", &[], with(|w| if w.core.state() == State::Open {
                w.add_code();
            })),
            ("find", &["<Ctrl>f"], with(|w| {
                w.search.grab_focus();
            })),
            ("close", &["<Ctrl>w"], with(|w| w.window.close())),
        ] {
            ui::action(app, &w.window, "win", name, keys, f);
        }
        let keys = gtk::EventControllerKey::builder().propagation_phase(gtk::PropagationPhase::Capture).build();
        let c = core.clone();
        keys.connect_key_pressed(move |_, _, _, _| {
            c.used();
            glib::Propagation::Proceed
        });
        w.window.add_controller(keys);
        // (closed: the window goes, the keyring stays)
        let keep = RefCell::new(Some(w.clone()));
        w.window.connect_close_request(move |_| {
            // (not while its own signal still runs)
            let gone = keep.take();
            glib::idle_add_local_once(move || drop(gone));
            glib::Propagation::Proceed
        });
        w
    }

    pub fn toast(&self, text: &str) {
        let t = adw::Toast::builder().title(text).use_markup(false).build();
        self.toasts.add_toast(t);
    }

    pub fn refresh(self: &Rc<Self>) {
        let open = self.core.state() == State::Open;
        self.unlock.refresh();
        if self.core.state() == State::Locked {
            self.unlock.why.set_label("Your password opens the logins of all your managers");
        }
        self.pages.set_visible_child_name(if open { "open" } else { "locked" });
        for a in ["lock", "sync", "import", "preferences", "add-code"] {
            if let Some(a) = self.window.lookup_action(a).and_downcast::<gio::SimpleAction>() {
                a.set_enabled(open);
            }
        }
        if !open {
            // nothing of it stays in the window
            for d in [self.over.take(), self.dialog.take()].into_iter().flatten() {
                d.force_close();
            }
            self.live.borrow_mut().clear();
            self.search.set_text("");
            self.rows.remove_all();
            self.show_nothing();
            self.unlock.password.grab_focus();
            return;
        }
        let managers = self.core.with(|v| v.data.managers.clone()).unwrap_or_default();
        let several = |k| managers.iter().filter(|m| m.kind == k).count() > 1;
        let mut names = vec!["Everything".to_string()];
        let mut filters = vec![None];
        if !managers.is_empty() {
            names.push("This Computer".into());
            filters.push(Some(String::new()));
        }
        for m in &managers {
            names.push(if several(m.kind) { format!("{} ({})", m.kind.name(), m.account) } else { m.kind.name().into() });
            filters.push(Some(m.id.clone()));
        }
        if *self.filters.borrow() != filters {
            self.filling.set(true);
            let was = self.filters.borrow().get(self.filter.selected() as usize).cloned().flatten();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            self.filter.set_model(Some(&gtk::StringList::new(&names)));
            self.filter.set_selected(was.and_then(|w| filters.iter().position(|f| f.as_ref() == Some(&w))).unwrap_or(0) as u32);
            self.filter.set_visible(filters.len() > 1);
            self.filters.replace(filters);
            self.filling.set(false);
        }
        self.fill();
        if let Some(text) = self.waits.take() {
            self.heard(text);
        }
    }

    /// The list, by the search and the filter.
    pub fn fill(self: &Rc<Self>) {
        let text = self.search.text();
        let filter = self.filters.borrow().get(self.filter.selected() as usize).cloned().flatten();
        let mut all: Vec<Row> = self.core.logins();
        let any = !all.is_empty();
        let codes = self.codes.is_active();
        if codes {
            all.retain(|(_, l)| l.has_codes());
        }
        let any = any && (!codes || !all.is_empty());
        all.retain(|(m, l)| filter.as_ref().is_none_or(|f| f == m) && l.matches(&text));
        all.sort_by_cached_key(|(m, l)| (l.name().to_lowercase(), l.username.clone(), m.clone()));
        let was = self.detail.borrow().as_ref().map(|d| (d.manager.clone(), d.login.clone()));
        let at = was.as_ref().and_then(|(m, l)| all.iter().position(|(n, x)| m == n && x.id == l.id));
        let same = at.is_some_and(|i| Some(&all[i].1) == was.as_ref().map(|(_, l)| l));
        self.filling.set(true);
        let objects: Vec<glib::BoxedAnyObject> = all.into_iter().map(glib::BoxedAnyObject::new).collect();
        self.rows.splice(0, self.rows.n_items(), &objects);
        self.select.set_selected(at.map_or(gtk::INVALID_LIST_POSITION, |i| i as u32));
        self.filling.set(false);
        self.empty.set_visible_child_name(if self.rows.n_items() > 0 { "list" } else { "none" });
        if any {
            self.status.set_icon_name(Some("edit-find-symbolic"));
            self.status.set_title("Nothing Found");
            self.status.set_description(None);
            self.status.set_child(gtk::Widget::NONE);
        } else if codes {
            self.status.set_icon_name(Some("alarm-symbolic"));
            self.status.set_title("No Codes Yet");
            self.status.set_description(Some("The six digits that websites ask for after your password. Codes that your password managers have show up here too."));
            self.status.set_child(Some(&gtk::Button::builder().label("Add a Code…").action_name("win.add-code").halign(gtk::Align::Center).css_classes(["pill", "suggested-action"]).build()));
        } else {
            self.status.set_icon_name(Some("dialog-password-symbolic"));
            self.status.set_title("No Logins Yet");
            self.status.set_description(Some("Connect Bitwarden, 1Password, Proton Pass, Passbolt or a KeePass file, or add a login yourself."));
            self.status.set_child(Some(&gtk::Button::builder().label("Connect…").action_name("win.connect").halign(gtk::Align::Center).css_classes(["pill", "suggested-action"]).build()));
        }
        let syncing = self.core.with(|v| v.data.managers.iter().any(|m| self.core.syncing(&m.id))) == Some(true);
        self.side.set_title(if syncing { "Syncing…" } else { "Passwords" });
        if !same && was.is_some() {
            // it changed, or it is not in the list
            match at {
                Some(_) => self.chosen(),
                None => self.show_nothing(),
            }
        }
    }

    /// The passwords, or the codes.
    pub fn show_codes(&self, on: bool) {
        if on { self.codes.set_active(true) } else { self.passwords.set_active(true) }
    }

    fn turn(self: &Rc<Self>) {
        if let Some(c) = self.clock.take() {
            c.remove();
        }
        if self.codes.is_active() {
            let me = Rc::downgrade(self);
            self.clock.replace(Some(glib::timeout_add_seconds_local(1, move || {
                let Some(w) = me.upgrade() else { return glib::ControlFlow::Break };
                w.live.borrow_mut().retain(|(code, left, o)| match (code.upgrade(), left.upgrade()) {
                    (Some(c), Some(l)) => {
                        tell(&c, &l, o);
                        true
                    }
                    _ => false,
                });
                glib::ControlFlow::Continue
            })));
        } else {
            self.live.borrow_mut().clear();
        }
        // (the rows are made anew: they look different)
        self.fill();
    }

    fn add(self: &Rc<Self>) {
        if self.codes.is_active() {
            self.add_code();
        } else {
            self.edit(None);
        }
    }

    pub fn add_code(self: &Rc<Self>) -> Rc<Adder> {
        let a = Adder::new(self, None);
        self.dialog.replace(Some(a.dialog.clone()));
        a.dialog.present(Some(&self.window));
        a
    }

    /// An address from a website or an app that reads QR codes. It waits until
    /// Passwords is open.
    pub fn heard(self: &Rc<Self>, text: Secret) {
        if self.core.state() == State::Open {
            self.add_code().heard(vec![text], crate::authenticator::Place::Other);
        } else {
            self.waits.replace(Some(text));
        }
    }

    pub fn choose(&self, at: u32) {
        self.select.set_selected(at);
    }

    /// (manager, name) of what is in the list.
    pub fn shown(&self) -> Vec<(String, String)> {
        self.rows.iter::<glib::BoxedAnyObject>().flatten().map(|o| {
            let r = o.borrow::<Row>();
            (r.0.clone(), r.1.name())
        }).collect()
    }

    fn show_nothing(&self) {
        self.detail.take();
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
        view.set_content(Some(&adw::StatusPage::builder().icon_name("dialog-password-symbolic").title("Choose a Login").description("Or press Super+P in any app to type one there").build()));
        self.split.set_content(Some(&adw::NavigationPage::builder().title("Login").child(&view).build()));
        self.split.set_show_content(false);
    }

    fn chosen(self: &Rc<Self>) {
        let Some(o) = self.select.selected_item().and_downcast::<glib::BoxedAnyObject>() else { return self.show_nothing() };
        let (manager, l) = o.borrow::<Row>().clone();
        self.core.used();
        self.show_login(manager, l);
        self.split.set_show_content(true);
    }

    fn show_login(self: &Rc<Self>, manager: String, l: Login) {
        let own = manager.is_empty();
        let bar = adw::HeaderBar::builder().show_title(false).build();
        let page = adw::PreferencesPage::new();
        let head = adw::PreferencesGroup::new();
        let top = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(6).build();
        top.append(&letter(&l, true));
        top.append(&gtk::Label::builder().label(l.name()).wrap(true).justify(gtk::Justification::Center).css_classes(["title-2"]).margin_top(6).build());
        let m = self.core.manager(&manager);
        let place = m.as_ref().map(|m| format!("Kept in {} ({})", m.kind.name(), m.account)).unwrap_or_else(|| "Kept on this computer".into());
        top.append(&gtk::Label::builder().label(place).wrap(true).justify(gtk::Justification::Center).css_classes(["dim-label"]).build());
        head.add(&top);
        page.add(&head);

        let group = adw::PreferencesGroup::new();
        let me = Rc::downgrade(self);
        let copy = |what: &'static str| {
            let b = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text("Copy").valign(gtk::Align::Center).css_classes(["flat"]).build();
            let me = me.clone();
            b.connect_clicked(move |_| if let Some(w) = me.upgrade() {
                w.copy(what);
            });
            b
        };
        let row = |title: &str, text: &str| adw::ActionRow::builder().title(title).subtitle(text).use_markup(false).css_classes(["property"]).build();
        if !l.username.is_empty() {
            let r = row("User Name", &l.username);
            r.add_suffix(&copy("user"));
            group.add(&r);
        }
        let password = row("Password", &dots(None));
        let show = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text("Show").valign(gtk::Align::Center).css_classes(["flat"]).build();
        password.add_suffix(&show);
        password.add_suffix(&copy("password"));
        password.set_visible(!l.only_code());
        group.add(&password);
        let code = row("One-Time Code", "");
        code.add_css_class("one-time-row");
        let ask = gtk::Button::builder().icon_name("view-reveal-symbolic").tooltip_text("Show").valign(gtk::Align::Center).css_classes(["flat"]).build();
        code.add_suffix(&ask);
        code.add_suffix(&copy("code"));
        code.set_visible(l.has_codes());
        group.add(&code);
        page.add(&group);
        if !l.urls.is_empty() {
            let sites = adw::PreferencesGroup::builder().title("Websites").build();
            for u in &l.urls {
                let host = login::host(u);
                let r = adw::ActionRow::builder().title(host.as_deref().unwrap_or(u)).use_markup(false).build();
                let address = if u.contains("://") { u.clone() } else { format!("https://{u}") };
                // (only what a browser is for: another scheme can start an app)
                if host.is_some() && (address.starts_with("https://") || address.starts_with("http://")) {
                    r.set_activatable(true);
                    r.add_suffix(&gtk::Image::from_icon_name("adw-external-link-symbolic"));
                    let w = self.window.clone();
                    r.connect_activated(move |_| {
                        crate::gui::show_to_portal();
                        gtk::UriLauncher::new(&address).launch(Some(&w), gio::Cancellable::NONE, |_| {});
                    });
                }
                sites.add(&r);
            }
            page.add(&sites);
        }
        if !l.notes.trim().is_empty() {
            let notes = adw::PreferencesGroup::builder().title("Notes").build();
            let text = gtk::Label::builder().label(l.notes.as_str()).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).selectable(true).margin_top(12).margin_bottom(12).margin_start(12).margin_end(12).build();
            let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build();
            list.append(&gtk::ListBoxRow::builder().child(&text).activatable(false).build());
            notes.add(&list);
            page.add(&notes);
        }
        if own {
            let edit = gtk::Button::with_label("Edit");
            let (me, x) = (me.clone(), l.clone());
            edit.connect_clicked(move |_| if let Some(w) = me.upgrade() {
                w.edit(Some(x.clone()));
            });
            bar.pack_end(&edit);
        }
        let view = adw::ToolbarView::new();
        view.add_top_bar(&bar);
        view.set_content(Some(&page));
        let page = adw::NavigationPage::builder().title(l.name()).child(&view).build();
        self.split.set_content(Some(&page));
        // (a careful one is only shown when the password was given again)
        let known = self.core.known_codes(&manager, &l).filter(|_| !l.careful);
        let otp = known.as_ref().and_then(|t| Otp::parse(t));
        ask.set_visible(known.is_none());
        let w = me.clone();
        ask.connect_clicked(move |_| if let Some(w) = w.upgrade() {
            w.with_secrets(
                |w, d, _, t| {
                    d.learn(&t);
                    // (it is in the list now too)
                    w.fill();
                },
                |_| {},
            );
        });
        let d = Rc::new(Detail { manager, login: l, page, password, show, code, ask, asked: Cell::new(false), clock: RefCell::default(), otp: RefCell::new(otp) });
        self.detail.replace(Some(d.clone()));
        d.tick();
        d.start();
        d.show.connect_toggled(move |b| if let Some(w) = me.upgrade() {
            b.set_icon_name(if b.is_active() { "view-conceal-symbolic" } else { "view-reveal-symbolic" });
            w.reveal(b.is_active());
        });
    }

    /// Runs with the password and the code key of the login that is shown.
    fn with_secrets(self: &Rc<Self>, f: impl FnOnce(&Rc<Window>, &Rc<Detail>, Secret, Secret) + 'static, no: impl FnOnce(&Rc<Detail>) + 'static) {
        let Some(d) = self.detail.borrow().clone() else { return };
        let me = self.clone();
        glib::spawn_future_local(async move {
            let end = me.core.secrets(&d.manager, &d.login.id).await;
            // (another one was chosen in the meantime)
            if !me.detail.borrow().as_ref().is_some_and(|n| Rc::ptr_eq(n, &d)) {
                return;
            }
            match end {
                Ok((p, t)) => f(&me, &d, p, t),
                Err(e) => {
                    no(&d);
                    if e != CANCELLED {
                        me.toast(&e);
                    }
                }
            }
        });
    }

    fn reveal(self: &Rc<Self>, on: bool) {
        let Some(d) = self.detail.borrow().clone() else { return };
        if !on {
            return d.password.set_subtitle(&dots(None));
        }
        self.with_secrets(
            |_, d, p, t| {
                if d.show.is_active() {
                    d.password.set_subtitle(&p);
                }
                d.learn(&t);
            },
            |d| d.show.set_active(false),
        );
    }

    pub fn copy(self: &Rc<Self>, what: &'static str) {
        let Some(d) = self.detail.borrow().clone() else { return };
        if what == "user" {
            self.window.clipboard().set_text(&d.login.username);
            return self.toast("User name copied");
        }
        self.with_secrets(
            move |w, d, p, t| {
                d.learn(&t);
                let text = if what == "code" { d.otp.borrow().as_ref().map(|o| Secret::new(o.now().0)) } else { Some(p) };
                if let Some(text) = text {
                    copy_secret(&w.window, &text);
                    w.toast(&format!("{} copied, for {} seconds", if what == "code" { "Code" } else { "Password" }, FORGET.as_secs()));
                }
            },
            |_| {},
        );
    }

    /// From the list.
    fn copy_code(self: &Rc<Self>, manager: &str, id: &str) {
        let (me, m, id) = (self.clone(), manager.to_string(), id.to_string());
        glib::spawn_future_local(async move {
            match me.core.secrets(&m, &id).await {
                Ok((_, t)) => match Otp::parse(&t) {
                    Some(o) => {
                        copy_secret(&me.window, &o.now().0);
                        me.toast(&format!("Code copied, for {} seconds", FORGET.as_secs()));
                        // (a manager may have told its key only now)
                        me.fill();
                    }
                    None => me.toast("The key of its codes is not understood"),
                },
                Err(e) if e == CANCELLED => {}
                Err(e) => me.toast(&e),
            }
        });
    }

    fn sync(self: &Rc<Self>) {
        for m in self.core.with(|v| v.data.managers.clone()).unwrap_or_default() {
            let me = self.clone();
            glib::spawn_future_local(async move {
                me.core.sync(&m.id).await;
                if let Some(m) = me.core.manager(&m.id).filter(|m| !m.error.is_empty()) {
                    me.toast(&format!("{}: {}", m.kind.name(), m.error));
                }
            });
        }
    }

    /// That is in Settings, with the other accounts.
    fn connect(&self) {
        if gio::Subprocess::newv(&SETTINGS.map(std::ffi::OsStr::new), gio::SubprocessFlags::NONE).is_err() {
            self.toast("Connect it in Settings, under Accounts");
        }
    }

    fn import(self: &Rc<Self>) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some("Exported passwords (CSV)"));
        filter.add_suffix("csv");
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let me = self.clone();
        crate::gui::show_to_portal();
        gtk::FileDialog::builder().title("Import Passwords").filters(&filters).build().open(Some(&self.window), gio::Cancellable::NONE, move |file| {
            if let Some(path) = file.ok().and_then(|f| f.path()) {
                me.import_file(&path);
            }
        });
    }

    pub fn import_file(self: &Rc<Self>, path: &std::path::Path) {
        let all = std::fs::read_to_string(path).map(Secret::new).map_err(|e| e.to_string()).and_then(|t| login::from_csv(&t));
        let done = all.and_then(|all| {
            self.core.edit(|d| {
                let had = d.logins.len();
                for l in all {
                    // (the same file twice)
                    if !d.logins.iter().any(|x| (&x.title, &x.username, &x.password, &x.urls) == (&l.title, &l.username, &l.password, &l.urls)) {
                        d.logins.push(l);
                    }
                }
                d.logins.len() - had
            })
        });
        match done {
            Ok(n) => self.offer_to_delete(&format!("{n} Logins Imported"), "The file still has your passwords in it, and anybody who has the file can read them. Delete it now?", vec![path.to_path_buf()]),
            Err(e) => self.toast(&e),
        }
    }

    /// Files that have secrets in them.
    pub fn offer_to_delete(self: &Rc<Self>, title: &str, text: &str, files: Vec<std::path::PathBuf>) {
        let d = adw::AlertDialog::new(Some(title), Some(text));
        let (keep, delete) = if files.len() > 1 { ("Keep Them", "Delete Them") } else { ("Keep It", "Delete It") };
        d.add_response("keep", keep);
        d.add_response("delete", delete);
        d.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
        d.set_default_response(Some("delete"));
        let me = Rc::downgrade(self);
        d.connect_response(None, move |_, r| {
            if r == "delete" {
                for path in &files {
                    if let (Err(e), Some(w)) = (std::fs::remove_file(path), me.upgrade()) {
                        w.toast(&e.to_string());
                    }
                }
            }
        });
        self.dialog.replace(Some(d.clone().upcast()));
        d.present(Some(&self.window));
    }

    // ---- a login of one's own ----

    pub fn edit(self: &Rc<Self>, login: Option<Login>) -> Rc<Editor> {
        let e = Editor::new(self, login);
        self.dialog.replace(Some(e.dialog.clone()));
        e.dialog.present(Some(&self.window));
        e
    }

    pub fn preferences(self: &Rc<Self>) {
        let dialog = adw::PreferencesDialog::builder().title("Preferences").content_width(480).content_height(560).build();
        let page = adw::PreferencesPage::new();
        let lock = adw::PreferencesGroup::builder().title("Lock").build();
        let times = [(0, "When You Log Out"), (5, "After 5 Minutes Without Use"), (15, "After 15 Minutes Without Use"), (60, "After an Hour Without Use")];
        let row = adw::ComboRow::builder().title("Lock Passwords").model(&gtk::StringList::new(&times.map(|t| t.1))).build();
        let now = self.core.lock_after();
        row.set_selected(times.iter().position(|t| t.0 == now).unwrap_or(0) as u32);
        let c = self.core.clone();
        row.connect_selected_notify(move |r| c.set_lock_after(times[r.selected() as usize].0));
        lock.add(&row);
        let change = adw::ActionRow::builder().title("Change the Password…").activatable(true).build();
        change.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let (me, d) = (Rc::downgrade(self), dialog.clone());
        change.connect_activated(move |_| if let Some(w) = me.upgrade() {
            d.push_subpage(&w.change_password(&d));
        });
        lock.add(&change);
        page.add(&lock);

        let apps = adw::PreferencesGroup::builder().title("Apps").description("Apps keep their own passwords here too. Only the browser of SplashOS sees your logins; any other app has to ask, and gets the one you choose.").build();
        let surf = adw::SwitchRow::builder().title("Fill in Websites in Surf").active(!self.core.with(|v| v.data.not_in_surf).unwrap_or(false)).build();
        let c = self.core.clone();
        surf.connect_active_notify(move |r| {
            let off = !r.is_active();
            let _ = c.edit(|d| d.not_in_surf = off);
        });
        apps.add(&surf);
        for g in self.core.with(|v| v.data.grants.clone()).unwrap_or_default() {
            apps.add(&self.grant(g, &apps));
        }
        page.add(&apps);
        dialog.add(&page);
        self.dialog.replace(Some(dialog.clone().upcast()));
        dialog.present(Some(&self.window));
    }

    fn grant(&self, g: Grant, group: &adw::PreferencesGroup) -> adw::ActionRow {
        let who = self.core.login(&g.manager, &g.login).map(|l| l.name()).unwrap_or_else(|| "a login that is gone".into());
        let row = adw::ActionRow::builder().title(&g.name).subtitle(format!("Gets {who} for {} without asking", g.host)).use_markup(false).build();
        let away = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text("Ask Again").valign(gtk::Align::Center).css_classes(["flat"]).build();
        row.add_suffix(&away);
        let (c, group, r) = (self.core.clone(), group.clone(), row.downgrade());
        away.connect_clicked(move |_| {
            let _ = c.edit(|d| d.grants.retain(|x| *x != g));
            if let Some(r) = r.upgrade() {
                group.remove(&r);
            }
        });
        row
    }

    fn change_password(self: &Rc<Self>, dialog: &adw::PreferencesDialog) -> adw::NavigationPage {
        let group = adw::PreferencesGroup::builder().description("Your logins stay as they are").build();
        let field = |t: &str| {
            let r = adw::PasswordEntryRow::builder().title(t).build();
            group.add(&r);
            r
        };
        let (old, new, again) = (field("The Password Now"), field("New Password"), field("New Password Again"));
        let go = gtk::Button::builder().label("Change").css_classes(["pill", "suggested-action"]).halign(gtk::Align::Center).margin_top(18).build();
        group.add(&go);
        let page = adw::PreferencesPage::new();
        page.add(&group);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&adw::HeaderBar::new());
        view.set_content(Some(&page));
        let (c, d) = (self.core.clone(), dialog.clone());
        go.connect_clicked(move |go| {
            let toast = |t: &str| d.add_toast(adw::Toast::new(t));
            if new.text().chars().count() < SHORTEST {
                return toast(&format!("Use at least {SHORTEST} characters"));
            }
            if new.text() != again.text() {
                return toast("The two new ones are not the same");
            }
            let (c, d, go) = (c.clone(), d.clone(), go.clone());
            let (o, n) = (Secret::new(old.text().into()), Secret::new(new.text().into()));
            go.set_sensitive(false);
            glib::spawn_future_local(async move {
                let end = c.change_password(o, n).await;
                go.set_sensitive(true);
                match end {
                    Ok(()) => {
                        d.pop_subpage();
                        d.add_toast(adw::Toast::new("Your password is changed"));
                    }
                    Err(e) => d.add_toast(adw::Toast::new(&e)),
                }
            });
        });
        adw::NavigationPage::builder().title("Change the Password").child(&view).build()
    }
}

impl Detail {
    /// The code key, for a manager that only tells it when asked.
    fn learn(self: &Rc<Self>, totp: &str) {
        if self.otp.borrow().is_none() && (!totp.is_empty() || self.login.has_codes()) {
            self.asked.set(true);
            self.ask.set_visible(false);
            self.otp.replace(Otp::parse(totp));
            self.tick();
            self.start();
        }
    }

    fn tick(&self) {
        if let Some(o) = &*self.otp.borrow() {
            let (code, left) = o.now();
            self.code.set_subtitle(&spaced(&code));
            self.code.set_title(&format!("One-Time Code · {left} s"));
            self.code.set_visible(true);
        } else if self.login.careful || self.login.totp.is_empty() && !self.asked.get() {
            self.code.set_subtitle("••• •••");
        } else if self.code.is_visible() {
            self.code.set_subtitle("Its key is not understood");
        }
    }

    fn start(self: &Rc<Self>) {
        if self.otp.borrow().is_some() && self.clock.borrow().is_none() {
            let me = Rc::downgrade(self);
            self.clock.replace(Some(glib::timeout_add_seconds_local(1, move || {
                let Some(d) = me.upgrade() else { return glib::ControlFlow::Break };
                d.tick();
                glib::ControlFlow::Continue
            })));
        }
    }
}

/// Adding or changing one.
pub struct Editor {
    pub dialog: adw::Dialog,
    pub title: adw::EntryRow,
    pub site: adw::EntryRow,
    pub user: adw::EntryRow,
    pub password: adw::PasswordEntryRow,
    pub generate: gtk::Button,
    pub totp: adw::PasswordEntryRow,
    pub notes: adw::EntryRow,
    pub save: gtk::Button,
    pub delete: gtk::Button,
}

impl Editor {
    fn new(w: &Rc<Window>, old: Option<Login>) -> Rc<Editor> {
        let l = old.clone().unwrap_or_default();
        let group = adw::PreferencesGroup::new();
        let entry = |t: &str, v: &str| {
            let r = adw::EntryRow::builder().title(t).text(v).build();
            group.add(&r);
            r
        };
        let site = entry("Website", &l.urls.join(" "));
        let title = entry("Name", &l.title);
        let user = entry("User Name or E-Mail", &l.username);
        let password = adw::PasswordEntryRow::builder().title("Password").text(l.password.as_ref().map_or("", |p| p.as_str())).build();
        let generate = gtk::Button::builder().icon_name("view-refresh-symbolic").tooltip_text("Make a Strong Password").valign(gtk::Align::Center).css_classes(["flat"]).build();
        password.add_suffix(&generate);
        group.add(&password);
        let more = adw::PreferencesGroup::new();
        let totp = adw::PasswordEntryRow::builder().title("Key for One-Time Codes").text(l.totp.as_str()).build();
        let notes = adw::EntryRow::builder().title("Notes").text(l.notes.as_str()).build();
        let scan = scan_button();
        totp.add_suffix(&scan);
        let (me, t) = (Rc::downgrade(w), totp.clone());
        scan.connect_clicked(move |_| if let Some(w) = me.upgrade() {
            let t = t.clone();
            // (the editor stays the dialog that goes when it is locked: this
            // one is on top of it)
            let a = Adder::new(&w, Some(Box::new(move |key| t.set_text(&key))));
            w.over.replace(Some(a.dialog.clone()));
            a.dialog.present(Some(&w.window));
        });
        more.add(&totp);
        more.add(&notes);
        let page = adw::PreferencesPage::new();
        page.add(&group);
        page.add(&more);
        let delete = gtk::Button::builder().label("Delete This Login").css_classes(["pill", "destructive-action"]).halign(gtk::Align::Center).visible(old.is_some()).build();
        let last = adw::PreferencesGroup::new();
        last.add(&delete);
        page.add(&last);
        if !w.core.with(|v| v.data.managers.is_empty()).unwrap_or(true) {
            group.set_description(Some("This login is kept on this computer, not in one of your password managers."));
        }
        let save = gtk::Button::builder().label("Save").css_classes(["suggested-action"]).build();
        let cancel = gtk::Button::with_label("Cancel");
        let bar = adw::HeaderBar::builder().show_start_title_buttons(false).show_end_title_buttons(false).build();
        bar.pack_start(&cancel);
        bar.pack_end(&save);
        let view = adw::ToolbarView::new();
        view.add_top_bar(&bar);
        view.set_content(Some(&page));
        let dialog = adw::Dialog::builder().title(if old.is_some() { "Edit Login" } else { "New Login" }).content_width(440).child(&view).build();
        let e = Rc::new(Editor { dialog, title, site, user, password, generate, totp, notes, save, delete });
        let d = e.dialog.clone();
        cancel.connect_clicked(move |_| {
            d.close();
        });
        e.totp.connect_changed(|r| r.remove_css_class("error"));
        let p = e.password.clone();
        e.generate.connect_clicked(move |_| p.set_text(&login::generate(20, true)));
        let (me, x, id) = (Rc::downgrade(w), e.clone(), old.as_ref().map(|l| l.id.clone()));
        e.save.connect_clicked(move |_| {
            let Some(w) = me.upgrade() else { return };
            let totp = x.totp.text();
            if !totp.trim().is_empty() && Otp::parse(&totp).is_none() {
                x.totp.add_css_class("error");
                x.totp.grab_focus();
                return;
            }
            let new = Login {
                id: id.clone().unwrap_or_else(new_id),
                title: x.title.text().trim().into(),
                username: x.user.text().trim().into(),
                password: Some(Secret::new(x.password.text().into())),
                urls: x.site.text().split_whitespace().map(String::from).collect(),
                totp: Secret::new(totp.trim().into()),
                notes: Secret::new(x.notes.text().into()),
                careful: false,
                codes: Default::default(),
                modified: glib::real_time() / 1_000_000,
            };
            if new.title.is_empty() && new.urls.is_empty() && new.username.is_empty() {
                x.site.grab_focus();
                return;
            }
            let done = w.core.edit(|d| match d.logins.iter_mut().find(|l| l.id == new.id) {
                Some(l) => *l = new,
                None => d.logins.push(new),
            });
            match done {
                Ok(()) => {
                    x.dialog.close();
                }
                Err(e) => w.toast(&e),
            }
        });
        let (me, d) = (Rc::downgrade(w), e.dialog.clone());
        let gone = old.map(|l| l.id).unwrap_or_default();
        e.delete.connect_clicked(move |_| {
            let Some(w) = me.upgrade() else { return };
            let ask = adw::AlertDialog::new(Some("Delete This Login?"), Some("It cannot be brought back."));
            ask.add_response("no", "Cancel");
            ask.add_response("delete", "Delete");
            ask.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
            let (me, d, gone) = (w.clone(), d.clone(), gone.clone());
            ask.connect_response(None, move |_, r| {
                if r == "delete" {
                    d.force_close();
                    if let Err(e) = me.core.edit(|x| x.logins.retain(|l| l.id != gone)) {
                        me.toast(&e);
                    }
                }
            });
            ask.present(Some(&w.window));
        });
        // (the editor lives as long as its dialog)
        let keep = RefCell::new(Some(e.clone()));
        e.dialog.connect_closed(move |_| {
            keep.take();
        });
        e
    }
}
