//! For Settings, where managers are connected. What signs in goes through a
//! pipe, as others can listen on the bus.

use crate::core::{Core, Job};
use crate::keyring::take_fd;
use crate::managers::{Kind, Step, CANCELLED};
use crate::vault::Secret;
use gtk::prelude::*;
use gtk::{gio, glib};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::rc::Rc;

pub const PATH: &str = "/com/splashos/Passwords/Managers";
pub const INTERFACE: &str = "com.splashos.Passwords.Managers";

struct Control {
    core: Rc<Core>,
    bus: gio::DBusConnection,
    /// (who started it, the job)
    jobs: RefCell<HashMap<String, (String, Job)>>,
}

/// All of a pipe. (Of this user, and closed after it is written.)
async fn read(fd: std::os::fd::OwnedFd) -> Option<Secret> {
    gio::spawn_blocking(move || {
        let mut text = Secret::default();
        std::fs::File::from(fd).take(1 << 16).read_to_string(&mut text).ok()?;
        Some(text)
    })
    .await
    .ok()?
}

pub fn serve(core: &Rc<Core>, bus: &gio::DBusConnection) -> Result<Box<dyn Fn() -> bool>, glib::Error> {
    let info = gio::DBusNodeInfo::for_xml(crate::keyring::XML)?.lookup_interface(INTERFACE).expect("in the file");
    let c = Rc::new(Control { core: core.clone(), bus: bus.clone(), jobs: RefCell::default() });
    let me = Rc::downgrade(&c);
    #[allow(deprecated)]
    bus.signal_subscribe(Some("org.freedesktop.DBus"), Some("org.freedesktop.DBus"), Some("NameOwnerChanged"), Some("/org/freedesktop/DBus"), None, gio::DBusSignalFlags::NONE, move |_, _, _, _, _, args| {
        let (name, _, now): (String, String, String) = args.get().unwrap_or_default();
        if let Some(c) = me.upgrade().filter(|_| now.is_empty()) {
            // (Settings was closed)
            c.jobs.borrow().values().filter(|(who, _)| *who == name).for_each(|(_, j)| j.cancelled.store(true, std::sync::atomic::Ordering::Relaxed));
        }
    });
    let me = c.clone();
    bus.register_object(PATH, &info)
        .method_call(move |_, sender, _, _, method, args, call| {
            let (c, sender, method) = (me.clone(), sender.unwrap_or("").to_string(), method.to_string());
            glib::spawn_future_local(async move {
                match c.call(&sender, &method, &args, &call).await {
                    Ok(v) => call.return_value(Some(&v)),
                    Err(e) => call.return_dbus_error("com.splashos.Passwords.Error", &e),
                }
            });
        })
        .build()?;
    Ok(Box::new(move || !c.jobs.borrow().is_empty()))
}

impl Control {
    fn tell(&self, to: &str, job: &str, what: &str, text: &str) {
        let _ = self.bus.emit_signal(Some(to), PATH, INTERFACE, "Step", Some(&(job, what, text).to_variant()));
    }

    async fn call(self: &Rc<Self>, sender: &str, method: &str, args: &glib::Variant, call: &gio::DBusMethodInvocation) -> Result<glib::Variant, String> {
        let text = || args.child_value(0).get::<String>().unwrap_or_default();
        match method {
            "Connect" => {
                let fd = take_fd(call, &args.child_value(0)).ok_or("Nothing came")?;
                let mut fields: BTreeMap<String, Secret> = serde_json::from_str(&read(fd).await.ok_or("Nothing came")?).map_err(|_| "That is not understood")?;
                let kind = fields.remove("kind").and_then(|k| Kind::from_id(&k)).ok_or("This manager is not known")?;
                let id = crate::vault::new_id();
                let (c, to, job) = (self.clone(), sender.to_string(), id.clone());
                // (the answer first: the steps are about it)
                glib::idle_add_local_once(move || {
                    glib::spawn_future_local(async move { c.connect(to, job, kind, fields).await });
                });
                Ok((id,).to_variant())
            }
            "Answer" => {
                let fd = take_fd(call, &args.child_value(1)).ok_or("Nothing came")?;
                let code = read(fd).await.ok_or("Nothing came")?;
                if let Some((_, j)) = self.jobs.borrow().get(&text()).filter(|(who, _)| who == sender) {
                    let _ = j.answers.send(code);
                }
                Ok(().to_variant())
            }
            "Cancel" => {
                if let Some((_, j)) = self.jobs.borrow().get(&text()).filter(|(who, _)| who == sender) {
                    j.cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(().to_variant())
            }
            "Sync" | "Disconnect" => {
                let id = text();
                if !self.core.unlock("Settings wants to change your password managers").await {
                    return Ok((CANCELLED,).to_variant());
                }
                let error = if method == "Sync" {
                    self.core.sync(&id).await;
                    self.core.manager(&id).map(|m| m.error).unwrap_or_else(|| "It is not connected".into())
                } else {
                    self.core.disconnect(&id).await.err().unwrap_or_default()
                };
                Ok((error,).to_variant())
            }
            _ => Err("This is not known".into()),
        }
    }

    async fn connect(self: Rc<Self>, to: String, job: String, kind: Kind, fields: BTreeMap<String, Secret>) {
        // first the password of the vault: what is needed later goes in there
        if !self.core.unlock(&format!("To keep the sign-in of {} safe", kind.name())).await {
            return self.tell(&to, &job, "failed", CANCELLED);
        }
        let (c, t, j) = (self.clone(), to.clone(), job.clone());
        let step = move |s: Step| {
            let (what, text) = match s {
                Step::Doing(t) => ("doing", t),
                Step::Open(t) => ("open", t),
                Step::Code(t) => ("code", t),
            };
            c.tell(&t, &j, what, &text);
        };
        let (c, t, j) = (self.clone(), to.clone(), job.clone());
        let started = self.core.connect(kind, fields, step, move |end| {
            c.jobs.borrow_mut().remove(&j);
            match end {
                Ok(id) => c.tell(&t, &j, "done", &id),
                Err(e) => c.tell(&t, &j, "failed", &e),
            }
        });
        self.jobs.borrow_mut().insert(job, (to, started));
    }
}
