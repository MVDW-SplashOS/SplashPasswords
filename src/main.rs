use gtk::{gio, prelude::*};
use splash_passwords::core::Core;
use splash_passwords::gui::{self, App};
use splash_passwords::{ui, APP_ID};
use std::cell::OnceCell;
use std::rc::Rc;

fn main() -> gtk::glib::ExitCode {
    let app = ui::application(APP_ID, gio::ApplicationFlags::HANDLES_COMMAND_LINE);
    let all: Rc<OnceCell<Rc<App>>> = Rc::default();
    let a = all.clone();
    app.connect_startup(move |app| {
        let app = App::new(app, Core::default_path());
        if let Some(bus) = app.app.dbus_connection() {
            app.serve(&bus);
        }
        app.stay();
        gui::protect();
        let _ = a.set(app);
    });
    app.connect_command_line(move |_, line| {
        let args: Vec<String> = line.arguments().iter().skip(1).map(|a| a.to_string_lossy().into()).collect();
        if let Some(app) = all.get() {
            app.command(&args);
        }
        0
    });
    app.run()
}
