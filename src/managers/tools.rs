//! The tools of Bitwarden, 1Password and Proton. They are large, and only
//! who uses one needs it: they come from their makers when a manager is
//! connected. The version is fixed and checked here, so nothing else is run.

use super::{Ask, Step, CANCELLED};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Mutex;

pub struct Tool {
    /// its program
    pub name: &'static str,
    pub version: &'static str,
    of: &'static str,
    url: &'static str,
    sha256: &'static str,
    megabytes: u64,
    /// in a zip file
    zip: bool,
}

pub static BITWARDEN: Tool = Tool {
    name: "bw",
    version: "2026.11.2",
    of: "Bitwarden",
    url: "https://github.com/bitwarden/clients/releases/download/cli-v2026.11.2/bw-oss-linux-2026.11.2.zip",
    sha256: "c03ed7f6612a39e9850b53db9154358e301679a162b06f31acd428be3fa6bd88",
    megabytes: 153,
    zip: true,
};

pub static ONEPASSWORD: Tool = Tool {
    name: "op",
    version: "2.44.0",
    of: "1Password",
    url: "https://cache.agilebits.com/dist/1P/op2/pkg/v2.44.0/op_linux_amd64_v2.44.0.zip",
    sha256: "1a4ee124f17d306bb280916be7cb51b0ff897944f776f2110d2d19b05b54824c",
    megabytes: 49,
    zip: true,
};

pub static PROTON: Tool = Tool {
    name: "pass-cli",
    version: "2.8.2",
    of: "Proton",
    url: "https://proton.me/download/pass-cli/2.8.2/pass-cli-linux-x86_64",
    sha256: "c23dd5acb5acbc66a6a19741c2e3f36080e949c2e753e23ecf4ced95b8cbe555",
    megabytes: 58,
    zip: false,
};

static ONE: Mutex<()> = Mutex::new(());

fn tools() -> PathBuf {
    crate::vault::dir().join("tools")
}

/// What is left for this user on the disk with `at` (or its first folder).
fn free(at: &Path) -> Option<u64> {
    let at = at.ancestors().find(|p| p.exists())?;
    let path = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(at.as_os_str())).ok()?;
    let mut s = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: a path that ends, and room for the answer
    let s = unsafe {
        if libc::statvfs(path.as_ptr(), s.as_mut_ptr()) != 0 {
            return None;
        }
        s.assume_init()
    };
    Some(s.f_bavail as u64 * s.f_frsize as u64)
}

impl Tool {
    pub fn path(&self) -> PathBuf {
        // (tests, and who has it from somewhere else)
        if let Some(p) = std::env::var_os(format!("SPLASH_PASSWORDS_{}", self.name.to_uppercase().replace('-', "_"))) {
            return p.into();
        }
        tools().join(format!("{}-{}", self.name, self.version)).join(self.name)
    }

    pub fn get(&self, ask: &dyn Ask) -> Result<(), String> {
        let _one = ONE.lock();
        let path = self.path();
        if path.exists() {
            return Ok(());
        }
        if !cfg!(target_arch = "x86_64") {
            return Err(format!("{} makes no tool for this kind of computer", self.of));
        }
        let dir = path.parent().ok_or("no folder")?;
        crate::vault::private_dir(&tools()).and_then(|()| crate::vault::private_dir(dir)).map_err(|e| e.to_string())?;
        if free(dir).is_some_and(|f| f < self.megabytes * 2_000_000) {
            return Err(format!("There is not enough room on the disk: {} MB is needed", self.megabytes * 2));
        }
        ask.step(Step::Doing(format!("Getting the tool of {}…", self.of)));
        let load = dir.join("download");
        let done = self.fetch(&load, ask).and_then(|()| self.unpack(&load, &path));
        let _ = std::fs::remove_file(&load);
        if done.is_err() {
            let _ = std::fs::remove_dir_all(dir);
        } else {
            self.tidy();
        }
        done
    }

    fn fetch(&self, to: &Path, ask: &dyn Ask) -> Result<(), String> {
        let mut curl = Command::new("curl")
            .args(["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20", "--speed-limit", "1000", "--speed-time", "30", "--retry", "2", "-o"])
            .arg(to)
            .arg(self.url)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("curl: {e}"))?;
        let done = loop {
            if let Some(done) = curl.try_wait().map_err(|e| e.to_string())? {
                break done;
            }
            if ask.cancelled().load(Ordering::Relaxed) {
                let _ = curl.kill();
                let _ = curl.wait();
                return Err(CANCELLED.into());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        if done.success() { Ok(()) } else { Err(format!("The tool of {} could not be downloaded. Is there an internet connection?", self.of)) }
    }

    fn unpack(&self, from: &Path, to: &Path) -> Result<(), String> {
        let e = |e: std::io::Error| e.to_string();
        let mut file = std::fs::File::open(from).map_err(e)?;
        let mut hash = Sha256::new();
        std::io::copy(&mut file, &mut hash).map_err(e)?;
        let hash: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if hash != self.sha256 {
            return Err(format!("What came is not the tool of {} that was expected, so it is not used", self.of));
        }
        let new = to.with_extension("new");
        let mut out = std::fs::File::create(&new).map_err(e)?;
        let file = std::fs::File::open(from).map_err(e)?;
        if self.zip {
            let mut zip = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
            let program = zip.by_name(self.name).map_err(|e| e.to_string())?;
            std::io::copy(&mut program.take(1 << 30), &mut out).map_err(e)?;
        } else {
            std::io::copy(&mut &file, &mut out).map_err(e)?;
        }
        out.sync_all().map_err(e)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o700)).map_err(e)?;
        std::fs::rename(&new, to).map_err(e)
    }

    /// Other versions of it.
    fn tidy(&self) {
        let now = format!("{}-{}", self.name, self.version);
        for d in std::fs::read_dir(tools()).into_iter().flatten().flatten() {
            let name = d.file_name().to_string_lossy().into_owned();
            if name != now && name.starts_with(&format!("{}-", self.name)) {
                let _ = std::fs::remove_dir_all(d.path());
            }
        }
    }

    /// When the last account that needs it is gone.
    pub fn remove(&self) {
        let _one = ONE.lock();
        let _ = std::fs::remove_dir_all(tools().join(format!("{}-{}", self.name, self.version)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::Tmp;
    use std::io::Write;

    #[test]
    fn only_what_was_expected() {
        let t = Tmp::new();
        let zip = t.0.join("a.zip");
        let mut z = zip::ZipWriter::new(std::fs::File::create(&zip).unwrap());
        z.start_file("tool", zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(b"#!/bin/sh\necho yes\n").unwrap();
        z.finish().unwrap();
        let sum: String = Sha256::digest(std::fs::read(&zip).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
        let good = Tool { name: "tool", version: "1", of: "Me", url: "", sha256: Box::leak(sum.into_boxed_str()), megabytes: 1, zip: true };
        let to = t.0.join("tool");
        good.unpack(&zip, &to).unwrap();
        assert_eq!(Command::new(&to).output().unwrap().stdout, b"yes\n");
        std::fs::remove_file(&to).unwrap();
        let bad = Tool { sha256: "00", ..good };
        assert!(bad.unpack(&zip, &to).unwrap_err().contains("not the tool"));
        assert!(!to.exists());
        assert!(free(&t.0.join("not/there")).unwrap() > 0);
    }
}
