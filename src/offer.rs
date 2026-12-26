//! The menu at a field of another app, after a right click on it: to cut, copy
//! and paste where the app has no menu itself, and to search a login for it.
//! The shell finds the field and says where it is; it does not hear what is
//! chosen. Surf has "Passwords" in its own menu, and asks for the search.

use crate::core::State;
use crate::gui::App;
use crate::login::{host, Login};
use crate::picker::{rank, type_into, What};
use crate::typing::Part;
use crate::wayfire::{self, Focus};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};
use std::rc::Rc;
use std::time::Duration;

pub const PATH: &str = "/com/splashos/Passwords/Fields";
pub const INTERFACE: &str = "com.splashos.Passwords.Fields";
/// The plugin of the shell knows it by this: a click on it is not elsewhere.
const NAMESPACE: &str = "splash-passwords";
const WIDTH: i32 = 200;
/// What the style leaves around the menu, for its shadow.
const AROUND: i32 = 12;

/// A field somebody can sign in with.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Field {
    /// Wayfire's number of the window it is in
    pub window: u64,
    pub output: String,
    /// on the monitor
    pub place: (i32, i32, i32, i32),
    /// where was clicked
    pub at: (i32, i32),
    /// the app shows a menu of its own
    pub menu: bool,
    /// the site, when it is a page
    pub host: Option<String>,
    pub what: Option<What>,
}

fn what(asks: &str) -> Option<What> {
    Some(match asks {
        "password" => What::Password,
        "both" => What::Both,
        "user" => What::User,
        "code" => What::Code,
        _ => return None,
    })
}

type Told = (u64, String, (i32, i32, i32, i32), (i32, i32), bool, String, String);

impl Field {
    /// Of a page (or no page), and what is asked for there.
    fn of(page: &str, asks: &str) -> Option<Field> {
        // (the page of a file, or of the app itself, has no host)
        let host = page.starts_with("http").then(|| host(page)).flatten();
        Some(Field { host, what: Some(what(asks)?), ..Default::default() })
    }

    fn read(args: &glib::Variant) -> Option<Field> {
        let (window, output, place, at, menu, page, asks): Told = args.get()?;
        Some(Field { window, output, place, at, menu, ..Field::of(&page, &asks)? })
    }

    /// Is it something for this field? A manager may only tell when it is
    /// asked whether it has a code.
    pub fn takes(&self, l: &Login) -> bool {
        self.what != Some(What::Code) || l.has_codes() || l.password.is_none()
    }

    /// How well a login is for it: on a page only those of the site.
    pub fn rank(&self, l: &Login, title: &str) -> u32 {
        match &self.host {
            Some(h) => l.fits(h).into(),
            None => rank(l, title),
        }
    }
}

/// Where a menu opens: below the pointer, or above it without room there. Next
/// to the app's own menu it goes above the field.
fn corner(f: &Field, (width, height): (i32, i32), room: (i32, i32)) -> (i32, i32) {
    let (x, y) = if f.menu {
        let top = f.place.1 - height + AROUND / 2;
        (f.place.0 - AROUND, if top >= 0 { top } else { f.place.1 + f.place.3 - AROUND / 2 })
    } else {
        let below = f.at.1 - AROUND + 2;
        (f.at.0 - AROUND + 2, if below + height <= room.1 { below } else { f.at.1 - height + AROUND - 2 })
    };
    (x.min(room.0 - width).max(0), y.min(room.1 - height).max(0))
}

pub struct Offer {
    pub window: gtk::Window,
    pub rows: Vec<gtk::Button>,
}

fn row(icon: &str, title: &str) -> gtk::Button {
    let line = gtk::Box::builder().spacing(10).build();
    line.append(&gtk::Image::from_icon_name(icon));
    line.append(&gtk::Label::builder().label(title).xalign(0.0).build());
    gtk::Button::builder().child(&line).css_classes(["flat", "offer-row"]).focusable(false).build()
}

impl App {
    pub fn serve_fields(self: &Rc<Self>, bus: &gio::DBusConnection) -> Result<(), glib::Error> {
        let info = gio::DBusNodeInfo::for_xml(crate::keyring::XML)?.lookup_interface(INTERFACE).expect("in the file");
        let me = Rc::downgrade(self);
        bus.register_object(PATH, &info)
            .method_call(move |_, _, _, _, method, args, call| {
                if let Some(a) = me.upgrade() {
                    let was = a.offer.take();
                    if let Some(o) = &was {
                        o.window.destroy();
                    }
                    match method {
                        // the click on the row next to the app's own menu,
                        // that does not get here itself
                        "Choose" => if let Some(b) = was.as_ref().and_then(|o| o.rows.last()) {
                            b.emit_clicked();
                        },
                        "Offer" => if let Some(f) = Field::read(&args) {
                            a.offer(f, true);
                        },
                        "Search" => if let Some(f) = args.get::<(String, String)>().and_then(|(page, asks)| Field::of(&page, &asks)) {
                            a.search(f, None);
                        },
                        _ => {}
                    }
                }
                call.return_value(None);
            })
            .build()?;
        Ok(())
    }

    pub fn withdraw(&self) {
        if let Some(o) = self.offer.take() {
            o.window.destroy();
        }
    }

    pub fn offer(self: &Rc<Self>, field: Field, layer: bool) {
        let Some(focus) = wayfire::window(field.window).or((!layer).then(Focus::default)) else { return };
        if self.core.state() == State::New {
            return;
        }
        let list = gtk::Box::builder().orientation(gtk::Orientation::Vertical).css_classes(["offer"]).width_request(WIDTH).build();
        let mut rows = Vec::new();
        if !field.menu {
            for (icon, title, key) in [("edit-cut-symbolic", "Cut", 'x'), ("edit-copy-symbolic", "Copy", 'c'), ("edit-paste-symbolic", "Paste", 'v'), ("edit-select-all-symbolic", "Select All", 'a')] {
                let b = row(icon, title);
                // (no app gives a password away)
                b.set_sensitive(!(field.what == Some(What::Password) && matches!(key, 'x' | 'c')));
                let (me, focus) = (Rc::downgrade(self), focus.clone());
                b.connect_clicked(move |_| if let Some(a) = me.upgrade() {
                    a.withdraw();
                    let focus = focus.clone();
                    glib::spawn_future_local(async move {
                        if let Err(e) = type_into(Some(&focus), vec![Part::Control(key)]).await {
                            a.say(&e);
                        }
                    });
                });
                list.append(&b);
                rows.push(b);
            }
            list.append(&gtk::Separator::builder().margin_top(6).margin_bottom(6).build());
        }
        let b = row("dialog-password-symbolic", "Passwords…");
        let me = Rc::downgrade(self);
        let (f, to) = (field.clone(), focus);
        b.connect_clicked(move |_| if let Some(a) = me.upgrade() {
            a.withdraw();
            a.search(f.clone(), Some(to.clone()));
        });
        list.append(&b);
        rows.push(b);
        let window = gtk::Window::builder().application(&self.app).title("Menu").decorated(false).resizable(false).css_classes(["picker-window"]).build();
        window.set_child(Some(&list));
        if layer && gtk4_layer_shell::is_supported() {
            let monitors: Vec<gdk::Monitor> = gdk::Display::default().map(|d| d.monitors().iter::<gdk::Monitor>().filter_map(Result::ok).collect()).unwrap_or_default();
            let Some(monitor) = monitors.iter().find(|m| m.connector().as_deref() == Some(field.output.as_str())).or(monitors.first()) else { return };
            window.init_layer_shell();
            window.set_namespace(Some(NAMESPACE));
            window.set_layer(Layer::Overlay);
            // the app keeps the focus: that is where it is typed
            window.set_keyboard_mode(KeyboardMode::None);
            window.set_exclusive_zone(-1);
            window.set_monitor(Some(monitor));
            window.set_anchor(Edge::Left, true);
            window.set_anchor(Edge::Top, true);
            let size = (list.measure(gtk::Orientation::Horizontal, -1).1, list.measure(gtk::Orientation::Vertical, -1).1);
            let (x, y) = corner(&field, size, (monitor.geometry().width(), monitor.geometry().height()));
            window.set_margin(Edge::Left, x);
            window.set_margin(Edge::Top, y);
        }
        window.present();
        self.offer.replace(Some(Offer { window, rows }));
    }

    /// The search, for a field of the window with the focus.
    fn search(self: &Rc<Self>, field: Field, focus: Option<Focus>) {
        let a = self.clone();
        glib::spawn_future_local(async move {
            let mut focus = focus;
            // (the menu that it was chosen in may still be closing)
            for _ in 0..20 {
                if focus.is_some() {
                    break;
                }
                glib::timeout_future(Duration::from_millis(25)).await;
                focus = wayfire::focus();
            }
            a.pick_for(true, focus, Some(field)).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, user: &str, url: &str) -> (String, Login) {
        (String::new(), Login { title: title.into(), username: user.into(), password: Some("x".to_string().into()), urls: vec![url.into()], ..Default::default() })
    }

    #[test]
    fn logins_of_the_site_first() {
        let field = |page: &str, asks: &str| Field::read(&(9u64, "A", (1, 2, 3, 4), (5, 6), false, page, asks).to_variant()).unwrap();
        let here = login("Discord", "max", "https://discord.com").1;
        let fake = login("Discord", "eve", "https://discord.com.evil.org").1;
        let f = field("https://discord.com/login", "both");
        assert!(f.rank(&here, "Example") > 0 && f.rank(&fake, "Discord") == 0);
        // no page: the title of the window
        assert!(field("", "password").rank(&login("Other", "", "https://example.com").1, "Sign in to Example") > 0);
        assert!(Field::of("", "card").is_none());
    }

    #[test]
    fn only_logins_with_a_code_for_one() {
        let mut l = login("Discord", "max", "https://discord.com").1;
        let f = Field::of("https://discord.com/login", "code").unwrap();
        assert!(!f.takes(&l) && Field::of("", "both").unwrap().takes(&l));
        l.totp = "JBSWY3DPEHPK3PXP".to_string().into();
        assert!(f.takes(&l));
        // its manager has to be asked
        assert!(f.takes(&Login { password: None, ..login("Discord", "", "").1 }));
    }

    #[test]
    fn opens_at_the_pointer() {
        let f = |at, menu| Field { place: (100, 300, 400, 40), at, menu, ..Default::default() };
        assert_eq!(corner(&f((200, 320), false), (224, 220), (1280, 800)), (190, 310));
        // no room below, or at the right
        assert_eq!(corner(&f((1270, 700), false), (224, 220), (1280, 800)), (1056, 490));
        // next to the app's own: above the field, or below it
        assert_eq!(corner(&f((200, 320), true), (224, 60), (1280, 800)), (88, 246));
        assert_eq!(corner(&Field { place: (100, 20, 400, 40), menu: true, ..Default::default() }, (224, 60), (1280, 800)), (88, 54));
    }
}
