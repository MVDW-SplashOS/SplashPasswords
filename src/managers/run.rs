//! Running a tool that may ask something. It gets a terminal to ask on, and
//! its answer comes through a pipe, so the two do not get mixed.

use super::CANCELLED;
use crate::vault::Secret;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct Out {
    pub ok: bool,
    pub stdout: Secret,
    /// what it said on the terminal
    pub said: String,
}

impl Out {
    /// The line with what went wrong.
    pub fn error(&self) -> String {
        let lines: Vec<&str> = self.said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let line = lines.iter().rev().find(|l| l.contains("[ERROR]")).or(lines.last()).copied().unwrap_or("It stopped without saying why");
        // "[ERROR] 2026/12/24 11:45:23 Can't continue."
        let line = match line.split_once("[ERROR] ") {
            Some((_, l)) => l.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '/' | ':' | ' ')),
            None => line.trim_start_matches("Error: "),
        };
        line.chars().take(200).collect()
    }
}

/// Without the codes that move the cursor; `\x1b[2K` starts the line anew.
fn plain(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let (mut out, mut chars) = (String::new(), text.chars().peekable());
    while let Some(c) = chars.next() {
        match c {
            '\x1b' if chars.peek() == Some(&'[') => {
                chars.next();
                let mut code = String::new();
                for c in chars.by_ref() {
                    code.push(c);
                    if c.is_ascii_alphabetic() || c == '~' {
                        break;
                    }
                }
                if code.ends_with('K') {
                    out.truncate(out.rfind('\n').map_or(0, |i| i + 1));
                }
            }
            '\r' | '\x07' => {}
            c => out.push(c),
        }
    }
    out
}

fn terminal() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let (mut master, mut slave) = (0, 0);
    let size = libc::winsize { ws_row: 40, ws_col: 400, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: two places for the answers; the rest may be absent
    unsafe {
        if libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // (or a child keeps it open, and the end never comes)
        for fd in [master, slave] {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok((OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)))
    }
}

/// Runs it. `answer` gets each question, and gives None to stop.
/// `heard` gets all it said until now, each time there is more.
pub fn talk(cmd: &mut Command, limit: Duration, cancelled: &AtomicBool, mut heard: impl FnMut(&str), mut answer: impl FnMut(&str) -> Option<Secret>) -> Result<Out, String> {
    let name = cmd.get_program().to_string_lossy().rsplit('/').next().unwrap_or("").to_string();
    let e = |e: std::io::Error| format!("{name}: {e}");
    let (master, slave) = terminal().map_err(e)?;
    cmd.env("TERM", "dumb").env("NO_COLOR", "1");
    cmd.stdin(slave.try_clone().map_err(e)?).stderr(slave).stdout(Stdio::piped());
    // SAFETY: only system calls, on the terminal that is its input by now
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // it dies with us
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(e)?;
    // (or our copy of the terminal stays open)
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    let mut pipe = child.stdout.take().expect("piped");
    let stdout = std::thread::spawn(move || {
        let mut all = Zeroizing::new(Vec::new());
        let _ = pipe.read_to_end(&mut all);
        all
    });
    let mut terminal = std::fs::File::from(master);
    let (mut raw, mut from, mut last) = (Vec::new(), 0, Instant::now());
    let mut end = Instant::now() + limit;
    let mut stopped = None;
    let status = loop {
        let mut p = libc::pollfd { fd: terminal.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one descriptor that is open
        let ready = unsafe { libc::poll(&mut p, 1, 100) } > 0;
        let mut closed = false;
        if ready {
            let mut b = [0; 4096];
            match terminal.read(&mut b) {
                Ok(n) if n > 0 => {
                    raw.extend_from_slice(&b[..n]);
                    last = Instant::now();
                    heard(&plain(&raw));
                }
                // (it was closed: it ended, or it does not need it)
                _ => closed = true,
            }
        }
        if let Some(s) = child.try_wait().map_err(e)? {
            if closed || !ready {
                break Some(s);
            }
            continue;
        }
        if closed {
            std::thread::sleep(Duration::from_millis(50));
        }
        if cancelled.load(Ordering::Relaxed) {
            stopped = Some(CANCELLED.to_string());
        } else if Instant::now() > end {
            stopped = Some(format!("{name} did not answer in time"));
        } else if last.elapsed() > Duration::from_millis(250) {
            // it is quiet after a line that wants something
            let text = plain(&raw[from..]);
            let line = text.rsplit('\n').next().unwrap_or("").trim();
            if (line.ends_with(':') || line.ends_with('?')) && (from == 0 || text.contains('\n')) {
                let line = line.trim_start_matches("? ").to_string();
                match answer(&line) {
                    Some(a) => {
                        from = raw.len();
                        terminal.write_all(&Zeroizing::new([a.as_bytes(), b"\n"].concat())).map_err(e)?;
                        end = Instant::now() + limit;
                    }
                    None => stopped = Some(CANCELLED.into()),
                }
                last = Instant::now();
            }
        }
        if stopped.is_some() {
            // SAFETY: its own group, since it called setsid
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
    };
    if let Some(why) = stopped {
        return Err(why);
    }
    let stdout = stdout.join().map_err(|_| "no output")?;
    let stdout = Secret::new(String::from_utf8_lossy(&stdout).into_owned());
    Ok(Out { ok: status.is_some_and(|s| s.success()), stdout, said: plain(&raw) })
}

/// For what never asks.
pub fn quiet(cmd: &mut Command) -> Result<Out, String> {
    talk(cmd, Duration::from_secs(120), &AtomicBool::new(false), |_| {}, |_| None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    #[test]
    fn asks_and_answers() {
        let mut asked = Vec::new();
        let out = talk(&mut sh("printf 'Name: ' >&2; read a; printf '\\033[2K\\033[G? Code: ' >&2; read b </dev/tty; echo \"$a+$b\"; echo '[ERROR] 2026/12/24 11:45:23 so it is' >&2; exit 3"), Duration::from_secs(5), &AtomicBool::new(false), |_| {}, |q| {
            asked.push(q.to_string());
            Some(Secret::new(format!("a{}", asked.len())))
        })
        .unwrap();
        assert_eq!(asked, ["Name:", "Code:"]);
        assert_eq!((out.ok, out.stdout.as_str()), (false, "a1+a2\n"));
        assert_eq!(out.error(), "so it is");
        let much = quiet(&mut sh("head -c 300000 /dev/zero | tr '\\0' x; echo hm >&2")).unwrap();
        assert!(much.ok && much.stdout.len() == 300000 && much.error() == "hm");
    }

    #[test]
    fn stops() {
        let t = Instant::now();
        assert_eq!(talk(&mut sh("sleep 20 & sleep 20"), Duration::from_millis(300), &AtomicBool::new(false), |_| {}, |_| None).err().unwrap(), "sh did not answer in time");
        assert_eq!(talk(&mut sh("sleep 20"), Duration::from_secs(9), &AtomicBool::new(true), |_| {}, |_| None).err().unwrap(), CANCELLED);
        assert_eq!(talk(&mut sh("printf 'Code: ' >&2; sleep 20"), Duration::from_secs(9), &AtomicBool::new(false), |_| {}, |_| None).err().unwrap(), CANCELLED);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(quiet(&mut Command::new("/not/there")).is_err());
    }
}
