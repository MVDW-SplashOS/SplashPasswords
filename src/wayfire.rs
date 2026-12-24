//! The window that has the focus, from Wayfire (its IPC: a length and JSON).

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Focus {
    pub id: u64,
    pub app: String,
    pub title: String,
}

fn call(method: &str) -> Option<Value> {
    let mut s = UnixStream::connect(std::env::var("WAYFIRE_SOCKET").ok()?).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(1))).ok()?;
    let body = json!({ "method": method, "data": {} }).to_string();
    s.write_all(&(body.len() as u32).to_ne_bytes()).ok()?;
    s.write_all(body.as_bytes()).ok()?;
    let mut n = [0; 4];
    s.read_exact(&mut n).ok()?;
    let mut reply = vec![0; (u32::from_ne_bytes(n) as usize).min(1 << 24)];
    s.read_exact(&mut reply).ok()?;
    serde_json::from_slice(&reply).ok()
}

pub fn focus() -> Option<Focus> {
    let v = call("window-rules/get-focused-view")?;
    let i = v.get("info").filter(|i| i.is_object())?;
    let text = |k: &str| i[k].as_str().unwrap_or("").to_string();
    Some(Focus { id: i["id"].as_u64()?, app: text("app-id"), title: text("title") })
}
