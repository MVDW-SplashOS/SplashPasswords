//! The windows that ask: the password of the vault, a new one, and which login
//! an app may have.

use crate::core::{Core, LocalBool, Prompt, State};
use crate::keyring::{candidates, Choose, Chosen, Wanted};
use crate::login::Login;
use crate::vault::{Secret, SHORTEST};
use crate::APP_ID;
use adw::prelude::*;
use futures_channel::oneshot;
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

/// A letter on a color, instead of the picture of a site: getting that would
/// tell others where the user has logins.
pub fn letter(l: &Login, large: bool) -> gtk::Label {
    let name = l.name();
    let first = name.chars().find(|c| c.is_alphanumeric()).unwrap_or('•').to_uppercase().to_string();
    let color = name.bytes().fold(7u32, |n, b| n.wrapping_mul(31).wrapping_add(b as u32)) % 8;
    let label = gtk::Label::builder().label(first).css_classes(["login-letter", &format!("c{color}")]).valign(gtk::Align::Center).halign(gtk::Align::Center).build();
    if large {
        label.add_css_class("large");
    }
    label
}

/// Asks for the password, or for a new one when there is no vault.
pub struct PasswordBox {
    pub root: gtk::Box,
    pub password: adw::PasswordEntryRow,
    pub again: adw::PasswordEntryRow,
    pub go: gtk::Button,
    pub error: gtk::Label,
    pub why: gtk::Label,
    title: gtk::Label,
    busy: Cell<bool>,
    core: Rc<Core>,
    /// only ask, the vault stays as it is
    only: bool,
    done: RefCell<Option<Box<dyn Fn()>>>,
}

impl PasswordBox {
    pub fn new(core: &Rc<Core>, only: bool) -> Rc<PasswordBox> {
        let root = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(12).margin_start(24).margin_end(24).margin_bottom(24).margin_top(6).valign(gtk::Align::Center).build();
        let icon = gtk::Image::builder().icon_name(APP_ID).pixel_size(72).build();
        let title = gtk::Label::builder().css_classes(["ask-title"]).build();
        let label = |css: &str| gtk::Label::builder().wrap(true).justify(gtk::Justification::Center).max_width_chars(40).css_classes([css]).build();
        let (why, error) = (label("dim-label"), label("error"));
        error.set_visible(false);
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).margin_top(6).build();
        let password = adw::PasswordEntryRow::builder().title("Password").build();
        let again = adw::PasswordEntryRow::builder().title("The Same Again").build();
        list.append(&password);
        list.append(&again);
        let go = gtk::Button::builder().css_classes(["suggested-action", "pill"]).halign(gtk::Align::Center).build();
        root.append(&icon);
        root.append(&title);
        root.append(&why);
        root.append(&list);
        root.append(&error);
        root.append(&go);
        let b = Rc::new(PasswordBox { root, password, again, go, error, why, title, busy: Cell::new(false), core: core.clone(), only, done: RefCell::default() });
        b.refresh();
        let me = Rc::downgrade(&b);
        let press = move || if let Some(b) = me.upgrade() {
            b.press();
        };
        let (p1, p2) = (press.clone(), press.clone());
        b.go.connect_clicked(move |_| press());
        b.again.connect_entry_activated(move |_| p1());
        let next = b.again.clone();
        b.password.connect_entry_activated(move |_| if next.is_visible() {
            next.grab_focus();
        } else {
            p2();
        });
        b
    }

    pub fn connect_done(&self, f: impl Fn() + 'static) {
        self.done.replace(Some(Box::new(f)));
    }

    pub fn refresh(&self) {
        let new = self.core.state() == State::New;
        self.title.set_label(if new { "Choose a Password" } else if self.only { "Your Password, Please" } else { "Passwords Is Locked" });
        self.again.set_visible(new);
        self.go.set_label(if new { "Continue" } else if self.only { "Confirm" } else { "Unlock" });
        if new {
            self.why.set_label("One password that opens all the others on this computer. Nobody can recover it when it is lost, so choose one you will remember.");
        }
    }

    fn say(&self, text: &str) {
        self.error.set_label(text);
        self.error.set_visible(!text.is_empty());
    }

    pub fn press(self: &Rc<Self>) {
        let password = Secret::new(self.password.text().into());
        let new = self.core.state() == State::New;
        if self.busy.get() {
            return;
        }
        if new && password.chars().count() < SHORTEST {
            return self.say(&format!("Use at least {SHORTEST} characters"));
        }
        if new && self.again.text() != password.as_str() {
            return self.say("The two are not the same");
        }
        if password.is_empty() {
            return;
        }
        self.busy.set(true);
        self.say("");
        self.root.set_sensitive(false);
        let b = self.clone();
        glib::spawn_future_local(async move {
            let end = if new {
                b.core.create(password).await
            } else if b.only {
                if b.core.check(password).await { Ok(()) } else { Err(crate::vault::Error::Wrong.into()) }
            } else {
                b.core.open(password).await.map_err(String::from)
            };
            b.busy.set(false);
            b.root.set_sensitive(true);
            match end {
                Ok(()) => {
                    b.password.set_text("");
                    b.again.set_text("");
                    if let Some(f) = &*b.done.borrow() {
                        f();
                    }
                }
                Err(e) => {
                    b.say(&e);
                    b.password.grab_focus();
                    b.password.select_region(0, -1);
                }
            }
        });
    }
}

/// A small window without anything else.
fn window(content: &impl IsA<gtk::Widget>, title: &str) -> adw::Window {
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    view.set_content(Some(content));
    let w = adw::Window::builder().title(title).default_width(420).resizable(false).content(&view).icon_name(APP_ID).build();
    let keys = gtk::EventControllerKey::new();
    let x = w.downgrade();
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gtk::gdk::Key::Escape {
            if let Some(w) = x.upgrade() {
                w.close();
            }
            return glib::Propagation::Stop;
        }
        glib::Propagation::Proceed
    });
    w.add_controller(keys);
    w
}

/// The windows, and those that are open (for the tests).
#[derive(Clone, Default)]
pub struct Windows {
    pub password: Rc<RefCell<Option<(adw::Window, Rc<PasswordBox>)>>>,
    pub choice: Rc<RefCell<Option<Rc<Choice>>>>,
}

pub struct Choice {
    pub window: adw::Window,
    pub list: gtk::ListBox,
    pub always: gtk::CheckButton,
    pub give: gtk::Button,
}

impl Windows {
    fn ask(&self, core: &Rc<Core>, why: &str, only: bool) -> LocalBool {
        let b = PasswordBox::new(core, only);
        let w = window(&b.root, "Passwords");
        if core.state() != State::New {
            b.why.set_label(why);
        } else if !why.is_empty() {
            b.why.set_label(&format!("{why}. {}", b.why.label()));
        }
        let (tell, told) = oneshot::channel();
        let tell = Rc::new(RefCell::new(Some(tell)));
        let (t, x) = (tell.clone(), w.clone());
        b.connect_done(move || {
            if let Some(t) = t.take() {
                let _ = t.send(true);
            }
            x.close();
        });
        let open = self.password.clone();
        w.connect_close_request(move |_| {
            open.take();
            if let Some(t) = tell.take() {
                let _ = t.send(false);
            }
            glib::Propagation::Proceed
        });
        self.password.replace(Some((w.clone(), b.clone())));
        w.present();
        b.password.grab_focus();
        Box::pin(async move { told.await.unwrap_or(false) })
    }
}

impl Prompt for Windows {
    fn unlock(&self, core: Rc<Core>, why: String) -> LocalBool {
        self.ask(&core, &why, false)
    }

    fn confirm(&self, core: Rc<Core>, why: String) -> LocalBool {
        self.ask(&core, &why, true)
    }
}

impl Choose for Windows {
    fn choose(&self, core: Rc<Core>, wanted: Wanted) -> Pin<Box<dyn Future<Output = Option<Chosen>>>> {
        let all = candidates(&core, &wanted);
        let root = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(12).margin_start(24).margin_end(24).margin_bottom(24).margin_top(6).build();
        root.append(&gtk::Image::builder().icon_name(APP_ID).pixel_size(56).build());
        root.append(&gtk::Label::builder().label(format!("{} Wants a Password", wanted.client.name)).wrap(true).justify(gtk::Justification::Center).css_classes(["ask-title"]).build());
        root.append(&gtk::Label::builder().label(format!("For {}. It gets the one you choose, and no others.", wanted.host)).wrap(true).justify(gtk::Justification::Center).css_classes(["dim-label"]).build());
        let list = gtk::ListBox::builder().css_classes(["boxed-list"]).selection_mode(gtk::SelectionMode::None).margin_start(2).margin_end(2).margin_top(2).margin_bottom(4).build();
        let mut first: Option<gtk::CheckButton> = None;
        let mut checks = Vec::new();
        for (m, l) in &all {
            let user = if l.username.is_empty() { l.hosts().next().unwrap_or_default() } else { l.username.clone() };
            let row = adw::ActionRow::builder().title(l.name()).subtitle(format!("{user} · {}", core.place(m))).use_markup(false).activatable(true).build();
            let check = gtk::CheckButton::builder().valign(gtk::Align::Center).build();
            check.set_group(first.as_ref());
            check.set_active(first.is_none());
            first.get_or_insert(check.clone());
            row.add_prefix(&letter(l, false));
            row.add_suffix(&check);
            row.set_activatable_widget(Some(&check));
            list.append(&row);
            checks.push(check);
        }
        let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).max_content_height(320).child(&list).build();
        root.append(&scroll);
        let always = gtk::CheckButton::builder().label("Do not ask again for this app and address").visible(wanted.client.lasting).build();
        root.append(&always);
        let buttons = gtk::Box::builder().spacing(12).homogeneous(true).margin_top(6).build();
        let no = gtk::Button::builder().label("Refuse").css_classes(["pill"]).build();
        let give = gtk::Button::builder().label("Give").css_classes(["pill", "suggested-action"]).build();
        buttons.append(&no);
        buttons.append(&give);
        root.append(&buttons);
        let w = window(&root, "Passwords");
        w.set_default_widget(Some(&give));
        let (tell, told) = oneshot::channel();
        let tell = Rc::new(RefCell::new(Some(tell)));
        let x = w.clone();
        no.connect_clicked(move |_| x.close());
        let (t, x, a) = (tell.clone(), w.clone(), always.clone());
        give.connect_clicked(move |_| {
            if let (Some(i), Some(t)) = (checks.iter().position(|c| c.is_active()), t.take()) {
                let (m, l) = &all[i];
                let _ = t.send(Some(Chosen { manager: m.clone(), login: l.id.clone(), always: a.is_active() }));
            }
            x.close();
        });
        let open = self.choice.clone();
        w.connect_close_request(move |_| {
            open.take();
            if let Some(t) = tell.take() {
                let _ = t.send(None);
            }
            glib::Propagation::Proceed
        });
        self.choice.replace(Some(Rc::new(Choice { window: w.clone(), list, always, give: give.clone() })));
        w.present();
        give.grab_focus();
        Box::pin(async move { told.await.ok().flatten() })
    }
}
