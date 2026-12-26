//! Who is asking: the program behind a name on the bus.

use gtk::prelude::*;
use gtk::{gio, glib};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Default, Debug, PartialEq)]
pub struct Client {
    /// its Flatpak name, or the path of its program
    pub id: String,
    /// for people
    pub name: String,
    /// this is the browser of the system itself
    pub browser: bool,
    /// it is always the same program, that the user cannot have changed: it can
    /// be remembered
    pub lasting: bool,
}

/// These run anybody's script.
const RUNNERS: [&str; 11] = ["python", "node", "bash", "sh", "dash", "zsh", "fish", "perl", "ruby", "java", "secret-tool"];

fn runner(name: &str) -> bool {
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    RUNNERS.contains(&bare) || bare == "gjs" || bare == "deno" || bare == "bun" || bare == "electron"
}

/// `name=org.example.App` of a `.flatpak-info`.
fn flatpak(info: &str) -> Option<String> {
    let app = info.split("\n[").find(|s| s.trim_start_matches('[').starts_with("Application]"))?;
    app.lines().find_map(|l| l.strip_prefix("name=")).map(|n| n.trim().to_string()).filter(|n| !n.is_empty())
}

/// Whether this is the app of the program `base`. A desktop file may have no
/// Exec line (QEMU's), and then gio's `executable()` crashes on the NULL.
fn runs(app: &gio::AppInfo, base: &str) -> bool {
    app.commandline().is_some() && app.executable().file_name().is_some_and(|f| f == base)
}

fn title(id: &str, program: &str) -> String {
    let base = program.rsplit('/').next().unwrap_or(program);
    if base.starts_with("git-credential") || base.starts_with("git-remote") {
        return "Git".into();
    }
    let app = gio::AppInfo::all().into_iter().find(|a| {
        a.id().is_some_and(|i| !id.is_empty() && i.trim_end_matches(".desktop") == id) || !base.is_empty() && runs(a, base)
    });
    match app {
        Some(a) => a.name().into(),
        None if !id.is_empty() => id.into(),
        None if base.is_empty() => "An app".into(),
        None => base.into(),
    }
}

/// The program with this number.
pub fn of_pid(pid: u32, browser: &Path) -> Client {
    let proc = Path::new("/proc").join(pid.to_string());
    let info = proc.join("root/.flatpak-info");
    if info.exists() {
        // (what cannot be read is not trusted either)
        let id = std::fs::read_to_string(info).ok().and_then(|i| flatpak(&i)).unwrap_or_default();
        return Client { name: title(&id, ""), browser: false, lasting: !id.is_empty(), id };
    }
    // the file itself, and not what its path is called: that can be another
    // file where it runs
    let exe = proc.join("exe");
    let (Ok(path), Ok(meta)) = (std::fs::read_link(&exe), std::fs::metadata(&exe)) else {
        return Client { name: title("", ""), ..Default::default() };
    };
    let same = |p: &Path| std::fs::metadata(p).is_ok_and(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()));
    let ours = meta.uid() == 0 && meta.mode() & 0o022 == 0;
    let id = path.to_string_lossy().into_owned();
    let base = id.rsplit('/').next().unwrap_or("").to_string();
    Client { name: title("", &id), browser: ours && same(browser), lasting: ours && same(&path) && !runner(&base), id }
}

pub async fn of(bus: &gio::DBusConnection, sender: &str, browser: &Path) -> Client {
    let args = (sender,).to_variant();
    let pid = bus.call_future(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID", Some(&args), None, gio::DBusCallFlags::NONE, 2_000).await;
    match pid.ok().and_then(|p| p.child_value(0).get::<u32>()) {
        Some(pid) => of_pid(pid, browser),
        None => Client { name: glib::GString::from("An app").into(), ..Default::default() },
    }
}

#[test]
fn who() {
    assert_eq!(flatpak("[Application]\nname=org.example.App\nruntime=x\n\n[Instance]\nname=y\n"), Some("org.example.App".into()));
    assert_eq!(flatpak("[Instance]\nname=y\n[Application]\nname=org.b\n"), Some("org.b".into()));
    assert_eq!(flatpak("[Runtime]\nname=z"), None);
    assert!(runner("python3.14") && runner("bash") && !runner("git-credential-libsecret"));
    let me = of_pid(std::process::id(), Path::new("/proc/self/exe"));
    // (this test is not of the system)
    assert!(!me.browser && !me.lasting && me.id.contains("splash_passwords"));
    let mut sleep = std::process::Command::new("/usr/bin/sleep").arg("5").spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let s = of_pid(sleep.id(), Path::new("/usr/bin/sleep"));
    let _ = sleep.kill();
    let _ = sleep.wait();
    assert!(s.browser && s.lasting, "{s:?}");
}
