//! Types into the window with the focus, as a keyboard of its own
//! (zwp_virtual_keyboard_v1). That works in every app, also those that do not
//! know of any keyring.

use crate::vault::Secret;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsFd, FromRawFd};
use std::time::Duration;
use wayland_client::protocol::{wl_registry, wl_seat};
use wayland_client::{delegate_noop, Connection, Dispatch, QueueHandle};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1};

#[derive(Clone)]
pub enum Part {
    Text(Secret),
    Tab,
    /// selects all of the field: what comes next takes its place
    All,
    /// this letter with Control
    Control(char),
}

const TAB: u32 = 15;
const ENTER: u32 = 28;
/// The place of Control among the modifiers of xkb.
const CONTROL: u32 = 4;

/// Where the letters of the shortcuts are.
fn place(letter: char) -> u32 {
    match letter {
        'x' => 45,
        'c' => 46,
        'v' => 47,
        _ => 30,
    }
}

/// The keys of the letters and digits: some apps go by the place of a key, and
/// would take others for Escape or an arrow.
fn keys() -> impl Iterator<Item = u32> {
    (2..=13).chain(16..=27).chain(30..=41).chain([43]).chain(44..=53)
}

struct Batch {
    /// with Control held
    control: bool,
    keymap: String,
    codes: Vec<u32>,
}

/// The text in parts that each fit on one keyboard.
fn batches(parts: &[Part]) -> Vec<Batch> {
    let room = keys().count();
    let mut all = Vec::new();
    let (mut codes, mut used): (Vec<u32>, BTreeMap<char, u32>) = Default::default();
    let shortcut = match parts.first() {
        Some(Part::All) => Some('a'),
        Some(Part::Control(c)) => Some(*c),
        _ => None,
    };
    if let Some(c) = shortcut {
        all.push(Batch { control: true, keymap: keymap(&BTreeMap::from([(c, place(c))])), codes: vec![place(c)] });
    }
    let mut flush = |codes: &mut Vec<u32>, used: &mut BTreeMap<char, u32>| {
        if !codes.is_empty() {
            all.push(Batch { control: false, keymap: keymap(used), codes: std::mem::take(codes) });
        }
        used.clear();
    };
    for p in parts {
        let t = match p {
            Part::Text(t) => t,
            Part::Tab => {
                codes.push(TAB);
                continue;
            }
            // (only makes sense first)
            Part::All | Part::Control(_) => continue,
        };
        for c in t.chars() {
            let key = match c {
                '\t' => TAB,
                '\n' => ENTER,
                c if c.is_control() => continue,
                c => {
                    if !used.contains_key(&c) && used.len() == room {
                        flush(&mut codes, &mut used);
                    }
                    let next = keys().nth(used.len());
                    *used.entry(c).or_insert_with(|| next.expect("there is room"))
                }
            };
            codes.push(key);
        }
    }
    flush(&mut codes, &mut used);
    all
}

fn keymap(used: &BTreeMap<char, u32>) -> String {
    let (mut codes, mut symbols) = (format!("<TAB> = {}; <RTRN> = {};", TAB + 8, ENTER + 8), "key <TAB> {[Tab]}; key <RTRN> {[Return]};".to_string());
    for (c, k) in used {
        codes.push_str(&format!(" <C{k}> = {};", k + 8));
        symbols.push_str(&format!(" key <C{k}> {{[U{:04X}]}};", *c as u32));
    }
    format!(
        "xkb_keymap {{\nxkb_keycodes \"p\" {{ minimum = 8; maximum = 255; {codes} }};\nxkb_types \"p\" {{ include \"complete\" }};\nxkb_compatibility \"p\" {{ include \"complete\" }};\nxkb_symbols \"p\" {{ {symbols} }};\n}};\n"
    )
}

#[derive(Default)]
struct State {
    seat: Option<wl_seat::WlSeat>,
    manager: Option<ZwpVirtualKeyboardManagerV1>,
}

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(s: &mut State, registry: &wl_registry::WlRegistry, event: wl_registry::Event, _: &(), _: &Connection, q: &QueueHandle<State>) {
        if let wl_registry::Event::Global { name, interface, .. } = event {
            match interface.as_str() {
                "wl_seat" if s.seat.is_none() => s.seat = Some(registry.bind(name, 1, q, ())),
                "zwp_virtual_keyboard_manager_v1" => s.manager = Some(registry.bind(name, 1, q, ())),
                _ => {}
            }
        }
    }
}
delegate_noop!(State: ignore wl_seat::WlSeat);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);

/// Blocks until it is typed.
pub fn type_parts(parts: &[Part]) -> Result<(), String> {
    let e = |e: String| format!("cannot type: {e}");
    let c = Connection::connect_to_env().map_err(|x| e(x.to_string()))?;
    let mut queue = c.new_event_queue();
    let q = queue.handle();
    let mut s = State::default();
    c.display().get_registry(&q, ());
    queue.roundtrip(&mut s).map_err(|x| e(x.to_string()))?;
    let (Some(seat), Some(manager)) = (&s.seat, &s.manager) else {
        return Err(e("this desktop has no virtual keyboards".into()));
    };
    let keyboard = manager.create_virtual_keyboard(seat, &q, ());
    let mut time = 0;
    let mut state = State::default();
    for b in batches(parts) {
        let bytes = [b.keymap.as_bytes(), b"\0"].concat();
        // SAFETY: a name that ends; the descriptor is ours
        let mut file = unsafe {
            let fd = libc::memfd_create(c"keymap".as_ptr(), libc::MFD_CLOEXEC);
            if fd < 0 {
                return Err(e(std::io::Error::last_os_error().to_string()));
            }
            std::fs::File::from_raw_fd(fd)
        };
        file.write_all(&bytes).map_err(|x| e(x.to_string()))?;
        keyboard.keymap(1, file.as_fd(), bytes.len() as u32);
        queue.roundtrip(&mut state).map_err(|x| e(x.to_string()))?;
        // (apps need a moment to take a new keyboard)
        std::thread::sleep(Duration::from_millis(60));
        if b.control {
            keyboard.modifiers(CONTROL, 0, 0, 0);
        }
        for k in b.codes {
            for down in [1, 0] {
                time += 4;
                keyboard.key(time, k, down);
                queue.roundtrip(&mut state).map_err(|x| e(x.to_string()))?;
                std::thread::sleep(Duration::from_millis(4));
            }
        }
        if b.control {
            keyboard.modifiers(0, 0, 0, 0);
            queue.roundtrip(&mut state).map_err(|x| e(x.to_string()))?;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    keyboard.destroy();
    queue.roundtrip(&mut state).map_err(|x| e(x.to_string()))?;
    Ok(())
}

#[test]
fn fits_on_keyboards() {
    let text = |t: &str| Part::Text(Secret::new(t.into()));
    let b = batches(&[text("max"), Part::Tab, text("aé€")]);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].codes.len(), 7);
    assert_eq!((b[0].codes[3], b[0].codes[1]), (TAB, b[0].codes[4]));
    assert!(b[0].keymap.contains("[U20AC]") && b[0].keymap.contains("[U00E9]"));
    let b = batches(&[Part::All, text("x")]);
    assert!(b.len() == 2 && b[0].control && b[0].codes == [30] && !b[1].control);
    let b = batches(&[Part::Control('v')]);
    assert!(b.len() == 1 && b[0].control && b[0].codes == [47] && b[0].keymap.contains("[U0076]"));
    let many: String = ('!'..='~').collect();
    let b = batches(&[text(&many)]);
    assert_eq!(b.iter().map(|b| b.codes.len()).sum::<usize>(), 94);
    assert!(b.len() == 2 && batches(&[]).is_empty());
}
