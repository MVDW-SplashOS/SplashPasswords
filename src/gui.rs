//! The parts together: one process has the window, the picker and the keyring,
//! so secrets do not travel between processes of our own.

use crate::ask::Windows;
use crate::core::{Core, State};
use crate::keyring::{self, Keyring};
use crate::managers::CANCELLED;
use crate::offer::{Field, Offer};
use crate::picker::Picker;
use crate::vault::Secret;
use crate::wayfire::Focus;
use crate::window::Window;
use crate::{control, ui, wayfire, APP_ID};
use adw::prelude::*;
use gtk::{gio, glib};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

const SURF: &str = "/usr/bin/surf-browser";
/// Without anybody who needs it, it stops after this.
const IDLE: u32 = 300;

pub struct App {
    pub app: adw::Application,
    pub core: Rc<Core>,
    pub windows: Windows,
    pub window: RefCell<Option<Rc<Window>>>,
    pub picker: RefCell<Option<Rc<Picker>>>,
    pub keyring: RefCell<Option<Rc<Keyring>>>,
    /// logins next to a field of another app
    pub offer: RefCell<Option<Offer>>,
    connecting: RefCell<Option<Box<dyn Fn() -> bool>>>,
}

fn dumpable(on: bool) {
    // SAFETY: a flag of this process
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, on as libc::c_ulong) };
}

/// Other programs of this user cannot read its memory, and it is not in a
/// core dump. For after the start: the desktop portal wants to look at a
/// program it does not know yet, and that is not possible any more then.
pub fn protect() {
    dumpable(false);
}

/// For a file dialog or a link: the portal may have been started again, and
/// not know this program any more.
pub fn show_to_portal() {
    dumpable(true);
    glib::timeout_add_seconds_local_once(2, protect);
}

impl App {
    pub fn new(app: &adw::Application, path: PathBuf) -> Rc<App> {
        ui::style(include_str!("style.css"));
        ui::about!(app, APP_ID, "Passwords");
        let windows = Windows::default();
        let core = Core::new(path, Box::new(windows.clone()));
        Rc::new(App { app: app.clone(), core, windows, window: RefCell::default(), picker: RefCell::default(), keyring: RefCell::default(), offer: RefCell::default(), connecting: RefCell::default() })
    }

    /// On the bus, for other apps and Settings.
    pub fn serve(self: &Rc<Self>, bus: &gio::DBusConnection) {
        let done = Keyring::new(&self.core, bus, Box::new(self.windows.clone()), SURF.into()).and_then(|k| {
            self.keyring.replace(Some(k));
            self.serve_fields(bus)?;
            control::serve(&self.core, bus)
        });
        match done {
            Ok(busy) => self.connecting.replace(Some(busy)),
            Err(e) => return eprintln!("splash-passwords: {e}"),
        };
        for name in [keyring::NAME, keyring::PORTAL_NAME] {
            // (gio's own way to do this ends the app when the bus goes)
            let got = bus.call_sync(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", Some(&(name, 4u32).to_variant()), None, gio::DBusCallFlags::NONE, 2_000, gio::Cancellable::NONE);
            if got.ok().and_then(|r| r.child_value(0).get::<u32>()) != Some(1) {
                eprintln!("splash-passwords: {name} is of another app");
            }
        }
    }

    /// Stays while it is of use: open, or with an app that talks to it.
    pub fn stay(self: &Rc<Self>) {
        let hold = RefCell::new(Some(self.app.hold()));
        let idle = std::cell::Cell::new(0);
        let me = Rc::downgrade(self);
        glib::timeout_add_seconds_local(10, move || {
            let Some(a) = me.upgrade() else { return glib::ControlFlow::Break };
            let used = a.core.state() == State::Open || a.keyring.borrow().as_ref().is_some_and(|k| k.busy()) || a.connecting.borrow().as_ref().is_some_and(|c| c()) || !a.app.windows().is_empty();
            idle.set(if used { 0 } else { idle.get() + 10 });
            if idle.get() >= IDLE {
                hold.take();
                a.app.quit();
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
    }

    pub fn open(self: &Rc<Self>) -> Rc<Window> {
        if let Some(w) = self.window.borrow().as_ref() {
            w.window.present();
            return w.clone();
        }
        let w = Window::new(&self.app, &self.core);
        let me = Rc::downgrade(self);
        w.window.connect_close_request(move |_| {
            if let Some(a) = me.upgrade() {
                a.window.take();
            }
            glib::Propagation::Proceed
        });
        self.window.replace(Some(w.clone()));
        w.window.present();
        if self.core.state() != State::Open {
            w.unlock.password.grab_focus();
        }
        w
    }

    /// The picker, for the window that has the focus now.
    pub async fn pick(self: &Rc<Self>, layer: bool) -> Option<Rc<Picker>> {
        self.pick_for(layer, wayfire::focus(), None).await
    }

    /// Why nothing was typed.
    pub fn say(&self, text: &str) {
        if text != CANCELLED {
            let n = gio::Notification::new("Nothing Was Typed");
            n.set_body(Some(text));
            self.app.send_notification(Some("typing"), &n);
        }
    }

    /// The picker for this window, and a field of it when that is known.
    pub async fn pick_for(self: &Rc<Self>, layer: bool, focus: Option<Focus>, field: Option<Field>) -> Option<Rc<Picker>> {
        self.withdraw();
        let open = self.picker.borrow().clone();
        if let Some(p) = open {
            // (pressed again: it goes)
            p.window.close();
            return None;
        }
        if !self.core.unlock("To type one of your logins").await {
            return None;
        }
        let me = Rc::downgrade(self);
        let say = Box::new(move |text: &str| if let Some(a) = me.upgrade() {
            a.say(text);
        });
        let p = Picker::new(&self.app, &self.core, focus, field, layer, say);
        self.picker.replace(Some(p.clone()));
        let me = Rc::downgrade(self);
        p.closed.replace(Some(Box::new(move || {
            // (not while it still is being used)
            let me = me.clone();
            glib::idle_add_local_once(move || if let Some(a) = me.upgrade() {
                a.picker.take();
            });
        })));
        p.window.present();
        p.search.grab_focus();
        Some(p)
    }

    pub fn command(self: &Rc<Self>, args: &[String]) {
        match args.first().map(String::as_str) {
            Some("--service") => {}
            Some("--pick") => {
                let me = self.clone();
                glib::spawn_future_local(async move {
                    me.pick(true).await;
                });
            }
            Some("--lock") => self.core.lock(),
            // (from a website, or an app that reads QR codes)
            Some(a) if a.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("otpauth")) => {
                self.open().heard(Secret::new(a.to_string()));
            }
            _ => {
                self.open();
            }
        }
    }
}

