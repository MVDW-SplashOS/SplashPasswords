//! Logins next to a field of another app, after a right click on it. The shell
//! finds the field and says where it is; it does not hear what is offered.

use crate::ask::letter;
use crate::core::State;
use crate::gui::App;
use crate::login::{host, Login};
use crate::picker::{rank, type_login, What};
use crate::wayfire::{self, Focus};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use gtk4_layer_shell::{Edge, KeyboardMode, Layer, LayerShell};
use std::rc::Rc;

pub const PATH: &str = "/com/splashos/Passwords/Fields";
pub const INTERFACE: &str = "com.splashos.Passwords.Fields";
/// The plugin of the shell knows it by this: a click on it is not elsewhere.
const NAMESPACE: &str = "splash-passwords";
const MOST: usize = 4;
const WIDTH: i32 = 300;
const GAP: i32 = 6;

/// A field somebody can sign in with.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Field {
    pub output: String,
    /// on the monitor
    pub place: (i32, i32, i32, i32),
    /// the site, when it is a page
    pub host: Option<String>,
    pub what: Option<What>,
}

impl Field {
    fn read(args: &glib::Variant) -> Option<Field> {
        let (output, x, y, w, h, page, asks): (String, i32, i32, i32, i32, String, String) = args.get()?;
        let what = match asks.as_str() {
            "password" => What::Password,
            "both" => What::Both,
            "user" => What::User,
            _ => return None,
        };
        // (the page of a file, or of the app itself, has no host)
        let host = page.starts_with("http").then(|| host(&page)).flatten();
        Some(Field { output, place: (x, y, w, h), host, what: Some(what) })
    }

    /// How well a login is for it: on a page only those of the site.
    pub fn rank(&self, l: &Login, title: &str) -> u32 {
        match &self.host {
            Some(h) => l.fits(h).into(),
            None => rank(l, title),
        }
    }

    /// The best ones, for the field.
    pub fn fitting(&self, all: Vec<(String, Login)>, title: &str) -> Vec<(String, Login)> {
        let mut all: Vec<_> = all.into_iter().filter(|(_, l)| !l.only_code() && (self.what != Some(What::User) || !l.username.is_empty())).map(|(m, l)| (self.rank(&l, title), m, l)).filter(|(n, ..)| *n > 0).collect();
        all.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.username.to_lowercase().cmp(&b.2.username.to_lowercase())));
        all.into_iter().take(MOST).map(|(_, m, l)| (m, l)).collect()
    }
}

/// Above the field, as the app opens its own menu below the pointer; without
/// room there, below it.
fn corner((x, y, _, h): (i32, i32, i32, i32), (width, height): (i32, i32), room: (i32, i32)) -> (i32, i32) {
    let top = if y - GAP - height >= 0 { y - GAP - height } else { y + h + GAP };
    (x.min(room.0 - width - GAP).max(GAP), top.min(room.1 - height).max(0))
}

pub struct Offer {
    pub window: gtk::Window,
    pub rows: Vec<gtk::Button>,
}

fn row(picture: &gtk::Widget, title: &str, subtitle: &str) -> gtk::Button {
    let line = gtk::Box::builder().spacing(10).build();
    line.append(picture);
    let text = gtk::Box::builder().orientation(gtk::Orientation::Vertical).valign(gtk::Align::Center).build();
    text.append(&gtk::Label::builder().label(title).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build());
    if !subtitle.is_empty() {
        text.append(&gtk::Label::builder().label(subtitle).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["dim-label", "caption"]).build());
    }
    line.append(&text);
    gtk::Button::builder().child(&line).css_classes(["flat", "offer-row"]).focusable(false).build()
}

impl App {
    pub fn serve_fields(self: &Rc<Self>, bus: &gio::DBusConnection) -> Result<(), glib::Error> {
        let info = gio::DBusNodeInfo::for_xml(crate::keyring::XML)?.lookup_interface(INTERFACE).expect("in the file");
        let me = Rc::downgrade(self);
        bus.register_object(PATH, &info)
            .method_call(move |_, _, _, _, method, args, call| {
                if let Some(a) = me.upgrade() {
                    a.withdraw();
                    if let Some(f) = (method == "Offer").then(|| Field::read(&args)).flatten() {
                        a.offer(f, true);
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
        let Some(focus) = wayfire::focus().or((!layer).then(Focus::default)) else { return };
        let mut rows = Vec::new();
        match self.core.state() {
            State::New => return,
            State::Locked => {
                let b = row(gtk::Image::from_icon_name("system-lock-screen-symbolic").upcast_ref(), "Log In With Passwords…", "Locked");
                self.rest(&b, &field, &focus);
                rows.push(b);
            }
            State::Open => {
                for (m, l) in field.fitting(self.core.logins(), &focus.title) {
                    let (title, sub) = if l.username.is_empty() { (l.name(), String::new()) } else { (l.username.clone(), l.name()) };
                    let b = row(letter(&l, false).upcast_ref(), &title, &sub);
                    let (me, focus, what) = (Rc::downgrade(self), focus.clone(), field.what);
                    b.connect_clicked(move |_| if let Some(a) = me.upgrade() {
                        a.withdraw();
                        a.sign_in(&focus, what.unwrap_or(What::Password), &m, &l);
                    });
                    rows.push(b);
                }
                // a name alone is asked for by more than sign-ins
                if rows.is_empty() && field.what == Some(What::User) {
                    return;
                }
                let title = if rows.is_empty() { "Log In With Passwords…" } else { "Other Login…" };
                let b = row(gtk::Image::from_icon_name("system-search-symbolic").upcast_ref(), title, "");
                self.rest(&b, &field, &focus);
                rows.push(b);
            }
        }
        let window = gtk::Window::builder().application(&self.app).title("Logins").decorated(false).resizable(false).css_classes(["picker-window"]).build();
        let list = gtk::Box::builder().orientation(gtk::Orientation::Vertical).css_classes(["offer"]).width_request(WIDTH).build();
        rows.iter().for_each(|b| list.append(b));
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
            let (x, y) = corner(field.place, size, (monitor.geometry().width(), monitor.geometry().height()));
            window.set_margin(Edge::Left, x);
            window.set_margin(Edge::Top, y);
        }
        window.present();
        self.offer.replace(Some(Offer { window, rows }));
    }

    /// The row for all other logins: the search, that knows the field.
    fn rest(self: &Rc<Self>, b: &gtk::Button, field: &Field, focus: &Focus) {
        let (me, field, focus) = (Rc::downgrade(self), field.clone(), focus.clone());
        b.connect_clicked(move |_| if let Some(a) = me.upgrade() {
            a.withdraw();
            let (field, focus) = (field.clone(), focus.clone());
            glib::spawn_future_local(async move {
                a.pick_for(true, Some(focus), Some(field)).await;
            });
        });
    }

    fn sign_in(self: &Rc<Self>, focus: &Focus, what: What, manager: &str, l: &Login) {
        let (me, focus, manager, l) = (self.clone(), focus.clone(), manager.to_string(), l.clone());
        glib::spawn_future_local(async move {
            if let Err(e) = type_login(&me.core, Some(&focus), what, true, &manager, &l).await {
                me.say(&e);
            }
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
    fn only_logins_of_the_site() {
        let field = |page: &str, asks: &str| Field::read(&("A", 1, 2, 3, 4, page, asks).to_variant()).unwrap();
        let all = || vec![login("Discord", "max", "https://discord.com"), login("Discord", "", "https://discord.com"), login("Discord", "eve", "https://discord.com.evil.org"), login("Other", "max", "https://example.com")];
        let names = |f: Field, title: &str| f.fitting(all(), title).into_iter().map(|(_, l)| (l.username, l.urls[0].clone())).collect::<Vec<_>>();
        let here = "https://discord.com".to_string();
        assert_eq!(names(field("https://discord.com/login", "both"), "Example"), [(String::new(), here.clone()), ("max".into(), here.clone())]);
        assert_eq!(names(field("https://discord.com/login", "user"), ""), [("max".into(), here)]);
        assert!(names(field("https://evil.org/discord.com", "password"), "Discord").iter().all(|(u, _)| u == "eve"));
        // no page: the title of the window
        assert_eq!(names(field("", "password"), "Sign in to Example")[0].1, "https://example.com");
        assert!(Field::read(&("A", 1, 2, 3, 4, "", "card").to_variant()).is_none());
    }

    #[test]
    fn above_the_field() {
        assert_eq!(corner((100, 300, 400, 40), (300, 120), (1280, 800)), (100, 174));
        assert_eq!(corner((100, 50, 400, 40), (300, 120), (1280, 800)), (100, 96));
        assert_eq!(corner((1200, 300, 60, 40), (300, 120), (1280, 800)).0, 974);
    }
}
