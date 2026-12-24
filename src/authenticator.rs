//! Codes of other authenticator apps, into this one: from a QR code on the
//! screen, in front of the camera or in a picture, or typed.

use crate::codes::{self, Found, Part};
use crate::gui::show_to_portal;
use crate::otp::Otp;
use crate::qr::{self, Grey};
use crate::vault::Secret;
use crate::window::Window;
use crate::{screen, ui};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use splash_v4l::{picture, v4l, Source};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

type Texts = Vec<Zeroizing<String>>;

enum Seen {
    Picture(picture::Rgb),
    Codes(Texts),
    Lost(String),
}

/// The camera is on while this is there.
struct Eye(Arc<AtomicBool>);

impl Drop for Eye {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

impl Eye {
    fn open(path: PathBuf) -> (Eye, async_channel::Receiver<Seen>) {
        // (when the window is busy, pictures are left out)
        let (tx, rx) = async_channel::bounded(2);
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        std::thread::spawn(move || {
            if let Err(e) = watch(&path, &s, &tx) {
                let _ = tx.send_blocking(Seen::Lost(e.to_string()));
            }
        });
        (Eye(stop), rx)
    }
}

fn watch(path: &Path, stop: &AtomicBool, tx: &async_channel::Sender<Seen>) -> std::io::Result<()> {
    let (mut source, mode, stride) = Source::open(path)?;
    while !stop.load(Relaxed) {
        let Some(raw) = source.next()? else { continue };
        let Some(rgb) = picture::decode(&mode, stride, &raw) else { continue };
        let all = qr::glance(&Grey::of_rgb(&rgb));
        if !all.is_empty() && tx.send_blocking(Seen::Codes(all)).is_err() {
            break;
        }
        if tx.try_send(Seen::Picture(rgb)).is_err_and(|e| e.is_closed()) {
            break;
        }
    }
    Ok(())
}

/// Where the user is when a code is found.
#[derive(Clone, Copy, PartialEq)]
pub enum Place {
    Camera,
    Other,
}

pub struct Adder {
    me: Weak<Adder>,
    pub dialog: adw::Dialog,
    pub nav: adw::NavigationView,
    toasts: adw::ToastOverlay,
    window: Weak<Window>,
    /// for the editor: the key goes there, and nothing is kept
    into: Option<Box<dyn Fn(Secret)>>,
    pub key: adw::PasswordEntryRow,
    pub name: adw::EntryRow,
    pub account: adw::EntryRow,
    pub type_it: gtk::Button,
    /// what was found, and whether it is wanted
    pub found: RefCell<Vec<(Found, bool)>>,
    left: RefCell<Vec<String>>,
    /// of the QR codes that belong together
    parts: RefCell<Vec<Part>>,
    /// pictures with keys in them
    files: RefCell<Vec<PathBuf>>,
    list: adw::PreferencesGroup,
    rows: RefCell<Vec<gtk::Widget>>,
    more: adw::Banner,
    pub save: gtk::Button,
    camera: adw::ComboRow,
    cameras: RefCell<Vec<v4l::Camera>>,
    view: gtk::Picture,
    pub hint: gtk::Label,
    /// goes on with what the camera has seen
    pub enough: gtk::Button,
    eye: RefCell<Option<Eye>>,
    last: RefCell<Texts>,
    busy: Cell<bool>,
}

fn page(title: &str, tag: &str, content: &impl IsA<gtk::Widget>, end: Option<&gtk::Widget>) -> adw::NavigationPage {
    let bar = adw::HeaderBar::new();
    if let Some(e) = end {
        bar.pack_end(e);
    }
    let view = adw::ToolbarView::new();
    view.add_top_bar(&bar);
    view.set_content(Some(content));
    adw::NavigationPage::builder().title(title).tag(tag).child(&view).build()
}

fn step(n: usize, title: &str, text: &str) -> adw::ActionRow {
    let row = adw::ActionRow::builder().title(title).subtitle(text).use_markup(false).build();
    row.add_prefix(&gtk::Label::builder().label(n.to_string()).css_classes(["step-number"]).valign(gtk::Align::Center).build());
    row
}

impl Adder {
    pub fn new(w: &Rc<Window>, into: Option<Box<dyn Fn(Secret)>>) -> Rc<Adder> {
        let nav = adw::NavigationView::new();
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&nav));
        let title = if into.is_some() { "One-Time Code" } else { "Add a Code" };
        let dialog = adw::Dialog::builder().title(title).content_width(480).content_height(600).child(&toasts).build();
        let entry = |t: &str| adw::EntryRow::builder().title(t).build();
        let more = adw::Banner::builder().button_label("Next QR Code").build();
        let view = gtk::Picture::builder().content_fit(gtk::ContentFit::Contain).vexpand(true).css_classes(["camera"]).overflow(gtk::Overflow::Hidden).build();
        view.update_property(&[gtk::accessible::Property::Label("What the camera sees")]);
        let one = into.is_some();
        let a = Rc::new_cyclic(|me| Adder {
            me: me.clone(),
            dialog,
            nav,
            toasts,
            window: Rc::downgrade(w),
            into,
            key: adw::PasswordEntryRow::builder().title("Key").build(),
            name: entry("Website or App"),
            account: entry("User Name or E-Mail"),
            type_it: gtk::Button::builder().label("Add").sensitive(false).halign(gtk::Align::Center).css_classes(["pill"]).margin_top(12).build(),
            found: RefCell::default(),
            left: RefCell::default(),
            parts: RefCell::default(),
            files: RefCell::default(),
            list: adw::PreferencesGroup::new(),
            rows: RefCell::default(),
            more,
            save: gtk::Button::builder().css_classes(["suggested-action"]).build(),
            camera: adw::ComboRow::builder().title("Camera").visible(false).build(),
            cameras: RefCell::default(),
            view,
            hint: gtk::Label::builder().wrap(true).justify(gtk::Justification::Center).build(),
            enough: gtk::Button::builder().label("Continue Without the Others").halign(gtk::Align::Center).css_classes(["pill"]).visible(false).build(),
            eye: RefCell::default(),
            last: RefCell::default(),
            busy: Cell::new(false),
        });
        a.nav.add(&a.start(one));
        a.nav.add(&a.camera_page());
        a.nav.add(&a.found_page());
        if !one {
            a.nav.add(&a.google());
            a.nav.add(&a.microsoft());
        }
        a.connect();
        a
    }

    /// A handler for a widget of its own dialog.
    fn with(&self, f: impl Fn(&Rc<Adder>) + 'static) -> impl Fn() + 'static {
        let me = self.me.clone();
        move || if let Some(a) = me.upgrade() {
            f(&a);
        }
    }

    fn row(&self, icon: &str, title: &str, text: &str, f: impl Fn(&Rc<Adder>) + 'static) -> adw::ActionRow {
        let row = adw::ActionRow::builder().title(title).subtitle(text).use_markup(false).activatable(true).build();
        row.add_prefix(&gtk::Image::from_icon_name(icon));
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let f = self.with(f);
        row.connect_activated(move |_| f());
        row
    }

    // ---- the pages ----

    fn start(&self, one: bool) -> adw::NavigationPage {
        let p = adw::PreferencesPage::new();
        let scan = adw::PreferencesGroup::builder().title("Scan a QR Code").description("The website shows one when you turn on two-step verification and choose an authenticator app.").build();
        self.scans(&scan);
        p.add(&scan);
        let typed = adw::PreferencesGroup::builder().title("Or Type the Key").description("Websites show it under the QR code, often as “Can't scan it?”").build();
        typed.add(&self.key);
        if !one {
            typed.add(&self.name);
            typed.add(&self.account);
        }
        typed.add(&self.type_it);
        p.add(&typed);
        if !one {
            let apps = adw::PreferencesGroup::builder().title("Move From Another App").build();
            apps.add(&self.row("phone-symbolic", "Google Authenticator", "All accounts at once", |a| a.nav.push_by_tag("google")));
            apps.add(&self.row("phone-symbolic", "Microsoft Authenticator", "Account by account", |a| a.nav.push_by_tag("microsoft")));
            p.add(&apps);
        }
        page(&self.dialog.title(), "start", &p, None)
    }

    fn scans(&self, group: &adw::PreferencesGroup) {
        group.add(&self.row("video-display-symbolic", "On the Screen", "It is in a window on this computer", |a| a.scan_screen()));
        group.add(&self.row("camera-photo-symbolic", "With the Camera", "It is on your phone or on paper", |a| a.nav.push_by_tag("camera")));
        group.add(&self.row("image-x-generic-symbolic", "In a Picture…", "You can also paste or drop one here", |a| a.choose_files()));
    }

    fn camera_page(&self) -> adw::NavigationPage {
        let all = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(12).margin_start(12).margin_end(12).margin_bottom(18).build();
        let list = gtk::ListBox::builder().css_classes(["boxed-list"]).selection_mode(gtk::SelectionMode::None).build();
        list.append(&self.camera);
        self.camera.bind_property("visible", &list, "visible").sync_create().build();
        all.append(&self.view);
        all.append(&self.hint);
        all.append(&self.enough);
        all.append(&list);
        let p = page("Hold It in Front of the Camera", "camera", &all, None);
        let f = self.with(|a| a.look());
        p.connect_shown(move |_| f());
        let f = self.with(|a| {
            a.eye.take();
            a.view.set_paintable(gdk::Paintable::NONE);
        });
        p.connect_hiding(move |_| f());
        p
    }

    fn found_page(&self) -> adw::NavigationPage {
        let p = adw::PreferencesPage::new();
        p.add(&self.list);
        let all = gtk::Box::new(gtk::Orientation::Vertical, 0);
        all.append(&self.more);
        all.append(&p);
        p.set_vexpand(true);
        page("Found", "found", &all, Some(self.save.upcast_ref()))
    }

    fn google(&self) -> adw::NavigationPage {
        let p = adw::PreferencesPage::new();
        let steps = adw::PreferencesGroup::builder().title("On Your Phone").build();
        steps.add(&step(1, "Open Google Authenticator", "And its menu ☰"));
        steps.add(&step(2, "Transfer accounts, then Export accounts", "Choose the accounts. Your phone shows a QR code, or more than one when there are many"));
        steps.add(&step(3, "Hold the phone in front of the camera", "The codes stay in Google Authenticator too"));
        p.add(&steps);
        let scan = adw::PreferencesGroup::builder().title("Scan It").description("Without a camera: take a photo of the QR code with another device, and open that.").build();
        self.scans(&scan);
        p.add(&scan);
        let number = adw::PreferencesGroup::builder().title("When Google Shows a Number").description("Google sends that question to a phone with its own apps; no other app can get it. Choose “Try another way” when you sign in, and then the code of an authenticator app: that is the one from here.").build();
        number.add(&self.link("Google's 2-Step Verification", "Set up “Authenticator” there if you have not yet", "https://myaccount.google.com/signinoptions/two-step-verification"));
        p.add(&number);
        page("Google Authenticator", "google", &p, None)
    }

    fn microsoft(&self) -> adw::NavigationPage {
        let p = adw::PreferencesPage::new();
        p.add(&adw::PreferencesGroup::builder().description("Microsoft Authenticator cannot export its codes. So let each account make a new one, for here. It takes about a minute for each.").build());
        let own = adw::PreferencesGroup::builder().title("Your Own Microsoft Account").build();
        own.add(&self.link("Open Your Account's Security Page", "account.microsoft.com", "https://account.microsoft.com/security"));
        own.add(&step(1, "Manage how I sign in", "Then “Add a new way to sign in or verify”, and “Use an app”"));
        own.add(&step(2, "Set up a different authenticator app", "The other choice is for Microsoft's own app"));
        own.add(&step(3, "Scan the QR code", "And type the code from here on that page"));
        p.add(&own);
        let work = adw::PreferencesGroup::builder().title("An Account of Work or School").description("Your organization decides whether another app is allowed.").build();
        work.add(&self.link("Open Your Security Info", "mysignins.microsoft.com", "https://mysignins.microsoft.com/security-info"));
        work.add(&step(1, "Add a sign-in method", "Choose “Authenticator app”, and then “I want to use a different authenticator app”"));
        work.add(&step(2, "Scan the QR code", "And type the code from here on that page"));
        work.add(&step(3, "Change the default method", "To the code of an authenticator app. Then the question with the number stays away"));
        p.add(&work);
        let others = adw::PreferencesGroup::builder().title("Other Accounts in It").description("Open the security settings of each website, and set up its authenticator app once more.").build();
        p.add(&others);
        let scan = adw::PreferencesGroup::builder().title("Scan the QR Code").build();
        self.scans(&scan);
        p.add(&scan);
        p.add(&adw::PreferencesGroup::builder().title("When Microsoft Shows a Number").description("That question goes only to Microsoft's own app on a phone. Choose “I can't use my Microsoft Authenticator app right now” when you sign in, and then the code.\n\nRemove Microsoft Authenticator only after you have signed in with a code from here.").build());
        page("Microsoft Authenticator", "microsoft", &p, None)
    }

    fn link(&self, title: &str, text: &str, address: &'static str) -> adw::ActionRow {
        let row = adw::ActionRow::builder().title(title).subtitle(text).use_markup(false).activatable(true).build();
        row.add_suffix(&gtk::Image::from_icon_name("adw-external-link-symbolic"));
        let f = self.with(move |a| if let Some(w) = a.window.upgrade() {
            show_to_portal();
            gtk::UriLauncher::new(address).launch(Some(&w.window), gio::Cancellable::NONE, |_| {});
        });
        row.connect_activated(move |_| f());
        row
    }

    fn connect(&self) {
        let f = self.with(|a| a.typed());
        self.type_it.connect_clicked(move |_| f());
        let f = self.with(|a| {
            a.key.remove_css_class("error");
            a.type_it.set_sensitive(!a.key.text().trim().is_empty());
        });
        self.key.connect_changed(move |_| f());
        for e in [self.key.upcast_ref::<adw::PreferencesRow>(), self.name.upcast_ref(), self.account.upcast_ref()] {
            let f = self.with(|a| if a.type_it.is_sensitive() {
                a.typed();
            });
            // (both are one)
            if let Some(e) = e.downcast_ref::<adw::EntryRow>() {
                e.connect_entry_activated(move |_| f());
            }
        }
        let f = self.with(|a| a.show_found());
        self.enough.connect_clicked(move |_| f());
        let f = self.with(|a| a.keep());
        self.save.connect_clicked(move |_| f());
        let f = self.with(|a| {
            if !a.nav.pop() {
                a.nav.push_by_tag("start");
            }
        });
        self.more.connect_button_clicked(move |_| f());
        let f = self.with(|a| if a.eye.borrow().is_some() {
            a.see();
        });
        self.camera.connect_selected_notify(move |_| f());

        // a picture from the clipboard or another window
        let keys = gtk::EventControllerKey::builder().propagation_phase(gtk::PropagationPhase::Capture).build();
        let me = self.me.clone();
        keys.connect_key_pressed(move |_, key, _, state| {
            let Some(a) = me.upgrade().filter(|_| matches!(key, gdk::Key::v | gdk::Key::V) && state.contains(gdk::ModifierType::CONTROL_MASK)) else { return glib::Propagation::Proceed };
            if a.paste() { glib::Propagation::Stop } else { glib::Propagation::Proceed }
        });
        self.dialog.add_controller(keys);
        let drop = gtk::DropTarget::builder().actions(gdk::DragAction::COPY).build();
        drop.set_types(&[gdk::FileList::static_type(), gdk::Texture::static_type()]);
        let me = self.me.clone();
        drop.connect_drop(move |_, v, _, _| me.upgrade().is_some_and(|a| a.take(v)));
        self.dialog.add_controller(drop);

        // (it lives as long as its dialog)
        let keep = RefCell::new(self.me.upgrade());
        self.dialog.connect_closed(move |_| {
            if let Some(a) = keep.take() {
                a.eye.take();
                a.key.set_text("");
            }
        });
    }

    pub fn toast(&self, text: &str) {
        self.toasts.add_toast(adw::Toast::builder().title(text).use_markup(false).timeout(6).build());
    }

    /// What does not fit in a toast.
    fn explain(&self, text: &str) {
        if text.len() < 45 {
            return self.toast(text);
        }
        let d = adw::AlertDialog::new(Some("It Does Not Work Here"), Some(text));
        d.add_response("ok", "OK");
        d.present(Some(&self.dialog));
    }

    // ---- where a code comes from ----

    fn paste(self: &Rc<Self>) -> bool {
        let clipboard = self.dialog.clipboard();
        let has = |t: glib::Type| clipboard.formats().contains_type(t) || clipboard.formats().union_deserialize_types().contains_type(t);
        let kind = [gdk::FileList::static_type(), gdk::Texture::static_type()].into_iter().find(|t| has(*t));
        let Some(kind) = kind else { return false };
        let me = self.clone();
        clipboard.read_value_async(kind, glib::Priority::DEFAULT, gio::Cancellable::NONE, move |v| match v {
            Ok(v) => {
                me.take(&v);
            }
            Err(_) => me.toast("The picture could not be pasted"),
        });
        true
    }

    fn take(self: &Rc<Self>, v: &glib::Value) -> bool {
        if let Ok(files) = v.get::<gdk::FileList>() {
            let files: Vec<PathBuf> = files.files().iter().filter_map(|f| f.path()).collect();
            if files.is_empty() {
                return false;
            }
            self.scan_files(files);
        } else if let Ok(t) = v.get::<gdk::Texture>() {
            let me = self.clone();
            glib::spawn_future_local(async move {
                let all = gio::spawn_blocking(move || Grey::of_texture(&t).map(|g| qr::read(&g)).unwrap_or_default()).await;
                me.heard(all.unwrap_or_default(), Place::Other);
            });
        } else {
            return false;
        }
        true
    }

    fn choose_files(self: &Rc<Self>) {
        let filter = gtk::FileFilter::new();
        filter.set_name(Some("Pictures"));
        for t in ["image/png", "image/jpeg", "image/tiff"] {
            filter.add_mime_type(t);
        }
        let filters = gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        let me = self.clone();
        let Some(w) = self.window.upgrade() else { return };
        show_to_portal();
        gtk::FileDialog::builder().title("Pictures With a QR Code").filters(&filters).build().open_multiple(Some(&w.window), gio::Cancellable::NONE, move |files| {
            let Ok(files) = files else { return };
            me.scan_files(files.iter::<gio::File>().flatten().filter_map(|f| f.path()).collect());
        });
    }

    pub fn scan_files(self: &Rc<Self>, files: Vec<PathBuf>) {
        if self.busy.replace(true) {
            return;
        }
        let me = self.clone();
        glib::spawn_future_local(async move {
            let all = gio::spawn_blocking(move || {
                files.into_iter().map(|p| {
                    let g = gdk::Texture::from_filename(&p).ok().and_then(|t| Grey::of_texture(&t));
                    (p, g.map(|g| qr::read(&g)))
                }).collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            me.busy.set(false);
            let mut texts = Vec::new();
            let mut unread = false;
            for (p, t) in all {
                match t {
                    Some(t) => {
                        if t.iter().any(|t| codes::read(t).is_ok_and(|r| !r.found.is_empty())) {
                            me.files.borrow_mut().push(p);
                        }
                        texts.extend(t);
                    }
                    None => unread = true,
                }
            }
            if texts.is_empty() && unread {
                return me.toast("Only PNG, JPEG and TIFF pictures can be read");
            }
            me.heard(texts, Place::Other);
        });
    }

    /// As it is first; when there is nothing, it may be behind this window.
    pub fn scan_screen(self: &Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        let me = self.clone();
        glib::spawn_future_local(async move {
            let look = || async {
                gio::spawn_blocking(|| screen::pictures().map(|all| all.iter().flat_map(qr::read).collect::<Texts>())).await.unwrap_or_else(|_| Err("The screen could not be looked at".into()))
            };
            let useful = |r: &Result<Texts, String>| r.as_ref().is_ok_and(|all| all.iter().any(|t| codes::read(t).is_ok()));
            let mut seen = look().await;
            if let (Ok(first), Some(w)) = (&seen, me.window.upgrade()) {
                if !useful(&seen) {
                    let first = first.clone();
                    w.window.set_visible(false);
                    // (it fades away)
                    for ms in [350, 700] {
                        glib::timeout_future(Duration::from_millis(ms)).await;
                        seen = look().await;
                        if useful(&seen) {
                            break;
                        }
                    }
                    w.window.present();
                    if let Ok(all) = &mut seen {
                        all.extend(first);
                    }
                }
            }
            me.busy.set(false);
            match seen {
                Ok(all) => me.heard(all, Place::Other),
                Err(e) => me.toast(&e),
            }
        });
    }

    fn look(self: &Rc<Self>) {
        self.last.borrow_mut().clear();
        self.say_progress();
        let me = self.clone();
        glib::spawn_future_local(async move {
            let all = gio::spawn_blocking(v4l::cameras).await;
            let at_page = me.nav.visible_page().and_then(|p| p.tag()).is_some_and(|t| t == "camera");
            if !at_page {
                return;
            }
            let all = match all {
                Ok(Ok(all)) => all,
                _ => Vec::new(),
            };
            if all.is_empty() {
                return me.hint.set_label("There is no camera. Take a photo of the QR code with another device, and open it here as a picture.");
            }
            let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
            me.camera.set_model(Some(&gtk::StringList::new(&names)));
            me.camera.set_visible(all.len() > 1);
            me.cameras.replace(all);
            me.see();
        });
    }

    /// The camera that is chosen.
    fn see(self: &Rc<Self>) {
        self.eye.take();
        let Some(path) = self.cameras.borrow().get(self.camera.selected() as usize).map(|c| c.path.clone()) else { return };
        let (eye, rx) = Eye::open(path);
        let mine = eye.0.clone();
        self.eye.replace(Some(eye));
        let me = self.me.clone();
        glib::spawn_future_local(async move {
            while let Ok(s) = rx.recv().await {
                // (another one is on, or none)
                let Some(a) = me.upgrade().filter(|_| !mine.load(Relaxed)) else { break };
                match s {
                    Seen::Picture(p) => {
                        // as in a mirror: that is how people move it into view
                        let data: Vec<u8> = p.data.chunks(p.stride).take(p.height).flat_map(|r| r[..p.width * 3].chunks_exact(3).rev().flatten().copied()).collect();
                        a.view.set_paintable(Some(&gdk::MemoryTexture::new(p.width as i32, p.height as i32, gdk::MemoryFormat::R8g8b8, &glib::Bytes::from_owned(data), p.width * 3)));
                    }
                    Seen::Codes(all) => a.heard(all, Place::Camera),
                    Seen::Lost(e) => a.hint.set_label(&format!("The camera does not work: {e}")),
                }
            }
        });
    }

    fn say_progress(&self) {
        self.enough.set_visible(self.missing());
        let parts = self.parts.borrow();
        self.hint.set_label(&match parts.last() {
            Some(p) if self.missing() => format!("{} of {} QR codes. Go to the next one on your phone.", parts.iter().filter(|x| x.batch == p.batch).count(), p.of),
            _ => "Hold the QR code still, so that it fills most of the picture".into(),
        });
    }

    /// Whether there are more QR codes that belong to the last one.
    fn missing(&self) -> bool {
        let parts = self.parts.borrow();
        parts.last().is_some_and(|p| parts.iter().filter(|x| x.batch == p.batch).count() < p.of)
    }

    fn typed(self: &Rc<Self>) {
        let text = Zeroizing::new(self.key.text().trim().to_string());
        let (name, account) = (self.name.text().trim().to_string(), self.account.text().trim().to_string());
        if text.contains(':') {
            return self.heard(vec![text], Place::Other);
        }
        if Otp::parse(&text).is_none() {
            self.key.add_css_class("error");
            self.key.grab_focus();
            return self.toast("A key only has letters, and the digits 2 to 7");
        }
        if self.into.is_none() && name.is_empty() && account.is_empty() {
            self.name.grab_focus();
            return self.toast("What is it for?");
        }
        self.learn(codes::Read { found: vec![Found { issuer: name, account, key: text }], ..Default::default() });
        // (nothing to choose from)
        if self.into.is_none() {
            self.keep();
        }
    }

    /// What QR codes said, or an address.
    pub fn heard(self: &Rc<Self>, texts: Texts, from: Place) {
        if from == Place::Camera {
            // the same one is still there
            if texts.iter().all(|t| self.last.borrow().contains(t)) {
                return;
            }
            self.last.replace(texts.clone());
        }
        let mut wrong = None;
        let mut any = false;
        for t in &texts {
            match codes::read(t) {
                Ok(r) => {
                    any = true;
                    self.learn(r);
                }
                Err(e) => wrong = Some(e),
            }
        }
        if !any {
            let text = wrong.unwrap_or_else(|| "No QR code was found".into());
            return if from == Place::Camera { self.hint.set_label(&text) } else { self.explain(&text) };
        }
        if from == Place::Camera && self.missing() {
            return self.say_progress();
        }
        if self.into.is_none() {
            self.show_found();
        }
    }

    fn learn(self: &Rc<Self>, r: codes::Read) {
        if let (Some(into), Some(f)) = (&self.into, r.found.first()) {
            into(f.key.clone());
            self.dialog.close();
            return;
        }
        if self.into.is_some() {
            return self.explain("This code changes with a counter, not with the time. That does not work here.");
        }
        let have = self.window.upgrade().map(|w| w.core.logins()).unwrap_or_default();
        let mut all = self.found.borrow_mut();
        for f in r.found {
            if !all.iter().any(|(x, _)| codes::same(&x.key, &f.key)) {
                let new = !have.iter().any(|(_, l)| !l.totp.is_empty() && codes::same(&l.totp, &f.key));
                all.push((f, new));
            }
        }
        let mut left = self.left.borrow_mut();
        for l in r.left {
            if !left.contains(&l) {
                left.push(l);
            }
        }
        if let Some(p) = r.part {
            let mut parts = self.parts.borrow_mut();
            let had = parts.iter().position(|x| (x.batch, x.index) == (p.batch, p.index));
            if let Some(i) = had {
                parts.remove(i);
            }
            parts.push(p);
        }
    }

    fn show_found(self: &Rc<Self>) {
        for r in self.rows.take() {
            self.list.remove(&r);
        }
        let own = self.window.upgrade().and_then(|w| w.core.with(|v| v.data.logins.clone())).unwrap_or_default();
        let have = self.window.upgrade().map(|w| w.core.logins()).unwrap_or_default();
        let mut rows: Vec<gtk::Widget> = Vec::new();
        for (i, (f, on)) in self.found.borrow().iter().enumerate() {
            let there = have.iter().any(|(_, l)| !l.totp.is_empty() && codes::same(&l.totp, &f.key));
            let with = own.iter().filter(|l| l.totp.is_empty() && f.belongs(l)).count() == 1;
            let (title, user) = if f.issuer.is_empty() { (if f.account.is_empty() { "No Name" } else { &f.account }, "") } else { (f.issuer.as_str(), f.account.as_str()) };
            let text = match (there, with) {
                (true, _) => "Already here",
                (_, true) => "Goes with the login you have",
                _ => "",
            };
            let text = [user, text].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · ");
            let row = adw::SwitchRow::builder().title(title).subtitle(text).use_markup(false).active(*on).sensitive(!there).build();
            row.add_prefix(&crate::ask::letter(&f.login(), false));
            let me = self.me.clone();
            row.connect_active_notify(move |r| if let Some(a) = me.upgrade() {
                a.found.borrow_mut()[i].1 = r.is_active();
                a.count();
            });
            self.list.add(&row);
            rows.push(row.upcast());
        }
        for l in &*self.left.borrow() {
            let row = adw::ActionRow::builder().title(l).subtitle("Cannot be used here: its codes go by a counter, or in an unusual way").use_markup(false).sensitive(false).build();
            self.list.add(&row);
            rows.push(row.upcast());
        }
        self.rows.replace(rows);
        let parts = self.parts.borrow();
        if let Some(p) = parts.last() {
            self.more.set_title(&format!("This is {} of {} QR codes", parts.iter().filter(|x| x.batch == p.batch).count(), p.of));
        }
        self.more.set_revealed(self.missing());
        self.count();
        let mut tags: Vec<String> = self.nav.navigation_stack().iter::<adw::NavigationPage>().flatten().filter_map(|p| p.tag()).map(String::from).collect();
        match tags.last().map(String::as_str) {
            Some("found") => {}
            // (back goes to before the camera: it would see the same again)
            Some("camera") => {
                tags.pop();
                tags.push("found".into());
                self.nav.replace_with_tags(&tags.iter().map(String::as_str).collect::<Vec<_>>());
            }
            _ => self.nav.push_by_tag("found"),
        }
    }

    fn count(&self) {
        let n = self.found.borrow().iter().filter(|f| f.1).count();
        self.save.set_label(&match n {
            0 => "Add".into(),
            1 => "Add Code".into(),
            n => format!("Add {n} Codes"),
        });
        self.save.set_sensitive(n > 0);
    }

    fn keep(self: &Rc<Self>) {
        let Some(w) = self.window.upgrade() else { return };
        let all: Vec<Found> = self.found.borrow().iter().filter(|f| f.1).map(|f| f.0.clone()).collect();
        match w.core.edit(|d| codes::keep(&mut d.logins, &all)) {
            Ok(n) => {
                let files = self.files.take();
                self.dialog.close();
                w.show_codes(true);
                w.toast(&match n {
                    0 => "This code was here already".to_string(),
                    1 => "Code added".into(),
                    n => format!("{n} codes added"),
                });
                if !files.is_empty() {
                    let many = files.len() > 1;
                    let (title, it) = if many { ("Delete the Pictures?", "The pictures still show the keys, and anybody who has them") } else { ("Delete the Picture?", "The picture still shows the key, and anybody who has it") };
                    w.offer_to_delete(title, &format!("{it} can make the same codes."), files);
                }
            }
            Err(e) => self.toast(&e),
        }
    }
}

/// An icon button for a field that wants a key.
pub fn scan_button() -> gtk::Button {
    let b = ui::icon_button("camera-photo-symbolic", "Scan a QR Code");
    b.set_valign(gtk::Align::Center);
    b.add_css_class("flat");
    b
}
