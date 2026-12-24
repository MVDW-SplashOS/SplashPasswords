//! What the monitors show, to look for QR codes: wlr-screencopy, on a
//! connection of its own. Only when the user asks for it.

use crate::qr::Grey;
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};
use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::{wl_buffer::WlBuffer, wl_output::WlOutput, wl_registry, wl_shm, wl_shm::WlShm, wl_shm_pool::WlShmPool};
use wayland_client::{delegate_noop, Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum};
use wayland_protocols_wlr::screencopy::v1::client::{zwlr_screencopy_frame_v1 as frame, zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1};
use zeroize::Zeroizing;

/// A monitor that is off gives no pictures, and does not say so.
const PATIENCE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct State {
    shape: Option<(wl_shm::Format, u32, u32, u32)>,
    told: bool,
    ready: bool,
    failed: bool,
}

/// Handles what comes in until `done`; not longer than `PATIENCE`.
fn wait(queue: &mut EventQueue<State>, s: &mut State, done: impl Fn(&State) -> bool) -> Result<bool, String> {
    let end = Instant::now() + PATIENCE;
    loop {
        queue.dispatch_pending(s).map_err(|e| e.to_string())?;
        if done(s) || s.failed {
            return Ok(!s.failed);
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        queue.flush().map_err(|e| e.to_string())?;
        let Some(guard) = queue.prepare_read() else { continue };
        let mut p = libc::pollfd { fd: guard.connection_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd
        if unsafe { libc::poll(&mut p, 1, left.as_millis() as i32 + 1) } > 0 {
            guard.read().map_err(|e| e.to_string())?;
        }
    }
}

/// One picture of every monitor. A monitor that is turned stays so: a QR code
/// can be read from any side, and in a mirror.
pub fn pictures() -> Result<Vec<Grey>, String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let c = Connection::connect_to_env().map_err(|_| "There is no Wayland screen to look at")?;
    let (globals, mut queue) = registry_queue_init::<State>(&c).map_err(|e| text(&e))?;
    let qh = queue.handle();
    let shm: WlShm = globals.bind(&qh, 1..=1, ()).map_err(|e| text(&e))?;
    let manager: ZwlrScreencopyManagerV1 = globals.bind(&qh, 3..=3, ()).map_err(|_| "This desktop does not let apps look at the screen")?;
    let outputs: Vec<WlOutput> = globals.contents().clone_list().into_iter().filter(|g| g.interface == WlOutput::interface().name).map(|g| globals.registry().bind(g.name, 1, &qh, ())).collect();
    let mut all = Vec::new();
    for output in outputs {
        let mut s = State::default();
        let f = manager.capture_output(0, &output, &qh, ());
        let told = wait(&mut queue, &mut s, |s| s.told)?;
        if let Some((format, w, h, stride)) = s.shape.filter(|_| told) {
            let size = stride as u64 * h as u64;
            let bytes = i32::try_from(size).map_err(|_| "The screen is too large")?;
            // SAFETY: a new descriptor, or an error
            let fd = unsafe { libc::memfd_create(c"splash-passwords".as_ptr(), libc::MFD_CLOEXEC) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            file.set_len(size).map_err(|e| text(&e))?;
            let pool = shm.create_pool(file.as_fd(), bytes, &qh, ());
            let buffer = pool.create_buffer(0, w as i32, h as i32, stride as i32, format, &qh, ());
            f.copy(&buffer);
            let ready = wait(&mut queue, &mut s, |s| s.ready)?;
            // (green is in the middle in all of these, and the rest is nearly
            // the same in a code that is black and white)
            use wl_shm::Format::*;
            if ready && matches!(format, Argb8888 | Xrgb8888 | Abgr8888 | Xbgr8888) {
                let mut raw = Zeroizing::new(vec![0; size as usize]);
                file.read_exact_at(&mut raw, 0).map_err(|e| text(&e))?;
                let data = raw.chunks_exact(stride as usize).flat_map(|r| r[..w as usize * 4].chunks_exact(4)).map(|p| ((p[0] as u32 + p[1] as u32 * 2 + p[2] as u32) / 4) as u8).collect();
                all.push(Grey { width: w as usize, height: h as usize, data: Zeroizing::new(data) });
            }
            buffer.destroy();
            pool.destroy();
        }
        f.destroy();
    }
    if all.is_empty() { Err("The screen could not be looked at".into()) } else { Ok(all) }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(_: &mut Self, _: &wl_registry::WlRegistry, _: wl_registry::Event, _: &GlobalListContents, _: &Connection, _: &QueueHandle<Self>) {}
}

impl Dispatch<frame::ZwlrScreencopyFrameV1, ()> for State {
    fn event(s: &mut Self, _: &frame::ZwlrScreencopyFrameV1, e: frame::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        match e {
            frame::Event::Buffer { format: WEnum::Value(format), width, height, stride } => s.shape = Some((format, width, height, stride)),
            frame::Event::BufferDone => s.told = true,
            frame::Event::Ready { .. } => s.ready = true,
            frame::Event::Failed => s.failed = true,
            _ => {}
        }
    }
}

delegate_noop!(State: ignore WlOutput);
delegate_noop!(State: ignore WlShm);
delegate_noop!(State: WlShmPool);
delegate_noop!(State: ignore WlBuffer);
delegate_noop!(State: ZwlrScreencopyManagerV1);
