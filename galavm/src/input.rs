//! The machine's keyboard and mouse: an i8042 PS/2 controller (ports 0x60
//! and 0x64) with a keyboard and an IntelliMouse wheel mouse behind it, as
//! the kernel polls them (`kernel/src/arch/x86_64/ps2.rs`; ARCHITECTURE
//! "galavm", "Input"). No interrupts: gala uses none.
//!
//! Whoever has input for the machine (the window, the monitor) calls
//! [`Input`]'s methods on its own thread; the processor's thread answers
//! the ports. Keys and mouse events wait in one queue, in the order they
//! came, so a click after a key stays after it. Nothing is lost to a full
//! 16-byte buffer as on a real controller: an event becomes bytes only
//! when the guest reads.
//!
//! Keys are scan code set 1 throughout: the guest must leave the
//! controller's translation on (configuration bit 6), as gala does.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use crate::screen::Mode;
use crate::times::Times;

pub const DATA: u16 = 0x60;
pub const COMMAND: u16 = 0x64;

const OUTPUT_FULL: u8 = 1;
const SYSTEM: u8 = 4;
const FROM_MOUSE: u8 = 0x20;
const TRANSLATE: u8 = 0x40;
const ACK: u8 = 0xfa;
/// Events kept for a guest that does not read them; the next are dropped
/// (counted in `summary`).
const QUEUE: usize = 4096;

/// The mouse's buttons, as the packets carry them.
pub const LEFT: u8 = 1;
pub const RIGHT: u8 = 2;
pub const MIDDLE: u8 = 4;

/// Who moves the pointer when it is at nobody's hand.
pub const NOBODY: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Key {
        scan: u8,
        extended: bool,
        down: bool,
    },
    /// dy: down the screen; dz: wheel notches away from the user. Its
    /// buttons are held during the whole move.
    Mouse {
        dx: i32,
        dy: i32,
        dz: i32,
        buttons: u8,
    },
}

/// What the next byte written to the data port is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Keyboard,
    KeyboardArgument,
    Configuration,
    Mouse,
}

struct State {
    configuration: u8,
    expect: Expect,
    /// Bytes on their way to the guest: (byte, from the mouse).
    bytes: VecDeque<(u8, bool)>,
    /// Each with when it came; of moves that became one, the first.
    events: VecDeque<(Event, Instant)>,
    /// The keyboard scans, the mouse reports: the guest turned them on.
    scanning: bool,
    reporting: bool,
    /// The mouse has its wheel on (4-byte packets).
    wheel: bool,
    /// The mouse's last three sample rates: 200, 100, 80 is the knock.
    rates: [u8; 3],
    mouse_argument: bool,
    keys: Vec<(u8, bool)>,
    buttons: u8,
    /// Where the guest's pointer is, once put somewhere known, and who put
    /// it there, if anybody the pointer follows.
    pointer: Option<(i32, i32)>,
    holder: Option<u32>,
    notes: Vec<String>,
    counts: [u64; 3],
    /// How long events waited for the guest to read them.
    waits: Times,
}

pub struct Input {
    mode: Mode,
    state: Mutex<State>,
    /// The next of `somebody`.
    people: AtomicU32,
}

impl Input {
    /// The keyboard and mouse of a machine whose screen is `mode`.
    pub fn new(mode: Mode) -> Input {
        let state = State {
            configuration: TRANSLATE | 3,
            expect: Expect::Keyboard,
            bytes: VecDeque::new(),
            events: VecDeque::new(),
            scanning: false,
            reporting: false,
            wheel: false,
            rates: [0; 3],
            mouse_argument: false,
            keys: Vec::new(),
            buttons: 0,
            pointer: None,
            holder: None,
            notes: Vec::new(),
            counts: [0; 3],
            waits: Times::default(),
        };
        Input { mode, state: Mutex::new(state), people: AtomicU32::new(NOBODY + 1) }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // The guest's side: the ports.

    /// Port 0x64, read: the status.
    pub fn status(&self) -> u8 {
        let mut s = self.lock();
        s.refill();
        SYSTEM
            | match s.bytes.front() {
                Some((_, false)) => OUTPUT_FULL,
                Some((_, true)) => OUTPUT_FULL | FROM_MOUSE,
                None => 0,
            }
    }

    /// Port 0x60, read: the next byte (0 when none waits).
    pub fn data(&self) -> u8 {
        let mut s = self.lock();
        s.refill();
        s.bytes.pop_front().map_or(0, |(b, _)| b)
    }

    /// Port 0x64, written: a controller command. True: it pulsed the
    /// machine's reset line.
    pub fn command(&self, command: u8) -> bool {
        let mut s = self.lock();
        s.expect = Expect::Keyboard;
        match command {
            0x20 => {
                let c = s.configuration;
                s.bytes.push_back((c, false));
            }
            0x60 => s.expect = Expect::Configuration,
            0xd4 => s.expect = Expect::Mouse,
            // The ports' clocks (configuration bits 5 and 4).
            0xa7 => s.configuration |= 0x20,
            0xa8 => s.configuration &= !0x20,
            0xad => s.configuration |= 0x10,
            0xae => s.configuration &= !0x10,
            // Self test, the ports' tests: passed.
            0xaa => s.bytes.push_back((0x55, false)),
            0xa9 | 0xab => s.bytes.push_back((0, false)),
            0xfe => return true,
            _ => s.note(format!("i8042 command {command:#04x}, ignored")),
        }
        false
    }

    /// Port 0x60, written: what the last command said it is, else a byte
    /// for the keyboard.
    pub fn write(&self, byte: u8) {
        let mut s = self.lock();
        match std::mem::replace(&mut s.expect, Expect::Keyboard) {
            Expect::Configuration => {
                s.configuration = byte;
                if byte & TRANSLATE == 0 {
                    s.note("the i8042's translation is off: keys stay scan code set 1".into());
                }
            }
            Expect::Mouse => s.mouse_byte(byte),
            Expect::KeyboardArgument => s.bytes.push_back((ACK, false)),
            Expect::Keyboard => s.keyboard_byte(byte),
        }
    }

    /// Lines for galavm's log since the last call.
    pub fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().notes)
    }

    // The host's side.

    /// Whether the guest listens to the keyboard and to the mouse.
    pub fn listening(&self) -> (bool, bool) {
        let s = self.lock();
        (s.scanning, s.reporting)
    }

    /// Whether the guest has read everything.
    pub fn idle(&self) -> bool {
        let s = self.lock();
        s.bytes.is_empty() && s.events.is_empty()
    }

    /// A key by its set 1 make code; `extended`: E0-prefixed.
    pub fn key(&self, scan: u8, extended: bool, down: bool) {
        let mut s = self.lock();
        let held = s.keys.iter().position(|k| *k == (scan, extended));
        match (held, down) {
            (None, true) => s.keys.push((scan, extended)),
            (Some(i), false) => drop(s.keys.remove(i)),
            // Released, though the guest never saw it pressed.
            (None, false) => return,
            // Typematic repeat: another make code.
            (Some(_), true) => {}
        }
        if s.scanning {
            s.push(Event::Key { scan, extended, down });
        }
    }

    /// The mouse, as a real one says it: a move and the wheel.
    pub fn mouse(&self, dx: i32, dy: i32, dz: i32) {
        let mut s = self.lock();
        let buttons = s.buttons;
        s.pointer = s.pointer.map(|(x, y)| self.inside(x + dx, y + dy));
        if (dx, dy) != (0, 0) {
            s.holder = None;
        }
        s.push(Event::Mouse { dx, dy, dz, buttons });
    }

    /// The buttons held from now on.
    pub fn buttons(&self, buttons: u8) {
        let mut s = self.lock();
        if s.buttons != buttons {
            s.buttons = buttons;
            s.push(Event::Mouse { dx: 0, dy: 0, dz: 0, buttons });
        }
    }

    /// Holds or releases one button.
    pub fn button(&self, button: u8, down: bool) {
        let held = self.lock().buttons;
        self.buttons(if down { held | button } else { held & !button });
    }

    /// Puts the guest's pointer at (x, y), where the pointer of `who` is
    /// (`NOBODY`: of somebody who is shown the guest's). A PS/2 mouse only says how far
    /// it moved; gala moves its pointer by just that and stops it at the
    /// screen's edges, so a pointer whose place is not known goes to the
    /// top left corner first, and is followed from there.
    pub fn point_at(&self, who: u32, x: i32, y: i32) {
        let mut s = self.lock();
        if !s.reporting {
            return;
        }
        let buttons = s.buttons;
        let (x, y) = self.inside(x, y);
        let from = s.pointer.unwrap_or_else(|| {
            let (dx, dy) = (-(self.mode.width as i32), -(self.mode.height as i32));
            s.push(Event::Mouse { dx, dy, dz: 0, buttons });
            (0, 0)
        });
        if from != (x, y) {
            s.push(Event::Mouse { dx: x - from.0, dy: y - from.1, dz: 0, buttons });
        }
        s.pointer = Some((x, y));
        s.holder = (who != NOBODY).then_some(who);
    }

    /// A number for somebody who moves the pointer.
    pub fn somebody(&self) -> u32 {
        self.people.fetch_add(1, Ordering::Relaxed)
    }

    /// Whether the guest's pointer is where `who` last had theirs: then
    /// theirs is the one to show.
    pub fn holds(&self, who: u32) -> bool {
        self.lock().holder == Some(who)
    }

    /// The guest may have moved its pointer itself (SetCursorPos): the
    /// next `point_at` finds it again.
    pub fn lose_pointer(&self) {
        let mut s = self.lock();
        (s.pointer, s.holder) = (None, None);
    }

    /// Lets go of everything held: whoever pressed it is not looking any
    /// more and will not say when it is released.
    pub fn release_all(&self) {
        let keys = self.lock().keys.clone();
        for (scan, extended) in keys.into_iter().rev() {
            self.key(scan, extended, false);
        }
        self.buttons(0);
    }

    /// What went through, for galavm's log.
    pub fn summary(&self) -> String {
        let s = self.lock();
        let ([keys, mouse, dropped], waits) = (s.counts, &s.waits);
        format!(
            "{keys} key events, {mouse} mouse events, {dropped} dropped, read by the guest after {waits}"
        )
    }

    fn inside(&self, x: i32, y: i32) -> (i32, i32) {
        (x.clamp(0, self.mode.width as i32 - 1), y.clamp(0, self.mode.height as i32 - 1))
    }
}

impl State {
    fn note(&mut self, what: String) {
        // A guest in a loop must not fill the log.
        if self.notes.len() < 16 {
            self.notes.push(format!("galavm: input: {what}"));
        }
    }

    fn push(&mut self, e: Event) {
        if matches!(e, Event::Mouse { .. }) && !self.reporting {
            return;
        }
        // Moves the guest has not read yet are one move.
        if let (
            Some((Event::Mouse { dx, dy, dz, buttons }, _)),
            Event::Mouse { dx: x, dy: y, dz: z, buttons: b },
        ) = (self.events.back_mut(), e)
            && *buttons == b
            // Nor moves that turn back: the guest's pointer stops at the
            // screen's edges, so past one, there and back is not nothing.
            && *dx * x >= 0
            && *dy * y >= 0
            && (*dx, *dy) != (0, 0)
        {
            (*dx, *dy, *dz) = (*dx + x, *dy + y, *dz + z);
            return;
        }
        if self.events.len() >= QUEUE {
            self.counts[2] += 1;
            return;
        }
        self.counts[usize::from(matches!(e, Event::Mouse { .. }))] += 1;
        self.events.push_back((e, Instant::now()));
    }

    /// The next event as bytes, when none wait.
    fn refill(&mut self) {
        while self.bytes.is_empty() {
            let Some((event, came)) = self.events.pop_front() else { return };
            match event {
                Event::Key { scan, extended, down } => {
                    self.waits.add(came.elapsed());
                    if extended {
                        self.bytes.push_back((0xe0, false));
                    }
                    self.bytes.push_back((scan | if down { 0 } else { 0x80 }, false));
                }
                Event::Mouse { dx, dy, dz, buttons } => {
                    // One packet's worth; the rest stays next in line.
                    let (x, y) = (dx.clamp(-255, 255), dy.clamp(-255, 255));
                    let z = if self.wheel { dz.clamp(-7, 7) } else { 0 };
                    let rest = (dx - x, dy - y, if self.wheel { dz - z } else { 0 });
                    if rest != (0, 0, 0) {
                        let (dx, dy, dz) = rest;
                        self.events.push_front((Event::Mouse { dx, dy, dz, buttons }, came));
                    } else {
                        self.waits.add(came.elapsed());
                    }
                    // On the wire y goes up and z towards the user.
                    let up = -y;
                    let signs = u8::from(x < 0) << 4 | u8::from(up < 0) << 5;
                    let packet = [8 | signs | buttons & 7, x as u8, up as u8, -z as u8];
                    let len = if self.wheel { 4 } else { 3 };
                    self.bytes.extend(packet[..len].iter().map(|b| (*b, true)));
                }
            }
        }
    }

    fn keyboard_byte(&mut self, byte: u8) {
        let answer: &[u8] = match byte {
            0xf4 => {
                self.scanning = true;
                &[ACK]
            }
            0xf5 | 0xf6 => {
                self.scanning = byte == 0xf6;
                &[ACK]
            }
            // The lights, the scan code set, the typematic rate.
            0xed | 0xf0 | 0xf3 => {
                self.expect = Expect::KeyboardArgument;
                &[ACK]
            }
            0xee => &[0xee],
            0xf2 => &[ACK, 0xab, 0x83],
            0xff => {
                self.scanning = true;
                &[ACK, 0xaa]
            }
            _ => {
                self.note(format!("keyboard command {byte:#04x}, refused"));
                &[0xfe]
            }
        };
        self.bytes.extend(answer.iter().map(|b| (*b, false)));
    }

    fn mouse_byte(&mut self, byte: u8) {
        let mut answer = vec![ACK];
        if std::mem::take(&mut self.mouse_argument) {
            // A sample rate or a resolution; only the knock means anything.
            self.rates = [self.rates[1], self.rates[2], byte];
        } else {
            match byte {
                0xf4 => self.reporting = true,
                0xf5 => self.reporting = false,
                0xe8 | 0xf3 => self.mouse_argument = true,
                0xf2 => {
                    self.wheel |= self.rates == [200, 100, 80];
                    answer.push(if self.wheel { 3 } else { 0 });
                }
                0xf6 | 0xff => {
                    (self.reporting, self.pointer, self.holder) = (false, None, None);
                    if byte == 0xff {
                        self.wheel = false;
                        answer.extend([0xaa, 0]);
                    }
                }
                // Scaling 1:1, stream mode.
                0xe6 | 0xea => {}
                _ => {
                    self.note(format!("mouse command {byte:#04x}, refused"));
                    answer = vec![0xfe];
                }
            }
        }
        self.bytes.extend(answer.into_iter().map(|b| (b, true)));
    }
}

/// The set 1 make code of a key by QEMU's name for it (`sendkey`), and
/// whether it is E0-prefixed. US layout.
pub fn key_named(name: &str) -> Option<(u8, bool)> {
    const ROWS: [(u8, &str); 4] =
        [(0x02, "1234567890"), (0x10, "qwertyuiop"), (0x1e, "asdfghjkl"), (0x2c, "zxcvbnm")];
    const NAMED: &[(&str, u8, bool)] = &[
        ("esc", 0x01, false),
        ("minus", 0x0c, false),
        ("equal", 0x0d, false),
        ("backspace", 0x0e, false),
        ("tab", 0x0f, false),
        ("bracket_left", 0x1a, false),
        ("bracket_right", 0x1b, false),
        ("ret", 0x1c, false),
        ("ctrl", 0x1d, false),
        ("semicolon", 0x27, false),
        ("apostrophe", 0x28, false),
        ("grave_accent", 0x29, false),
        ("shift", 0x2a, false),
        ("backslash", 0x2b, false),
        ("comma", 0x33, false),
        ("dot", 0x34, false),
        ("slash", 0x35, false),
        ("shift_r", 0x36, false),
        ("alt", 0x38, false),
        ("spc", 0x39, false),
        ("caps_lock", 0x3a, false),
        ("f11", 0x57, false),
        ("f12", 0x58, false),
        ("kp_enter", 0x1c, true),
        ("ctrl_r", 0x1d, true),
        ("print", 0x37, true),
        ("alt_r", 0x38, true),
        ("home", 0x47, true),
        ("up", 0x48, true),
        ("pgup", 0x49, true),
        ("left", 0x4b, true),
        ("right", 0x4d, true),
        ("end", 0x4f, true),
        ("down", 0x50, true),
        ("pgdn", 0x51, true),
        ("insert", 0x52, true),
        ("delete", 0x53, true),
        ("meta_l", 0x5b, true),
        ("meta_r", 0x5c, true),
        ("menu", 0x5d, true),
    ];
    if let Some((_, scan, extended)) = NAMED.iter().find(|k| k.0 == name) {
        return Some((*scan, *extended));
    }
    if let Some(n) = name.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()) {
        return (1..=10).contains(&n).then_some((0x3a + n, false));
    }
    let mut chars = name.chars();
    let (c, None) = (chars.next()?, chars.next()) else { return None };
    ROWS.iter().find_map(|(first, row)| Some((first + row.find(c)? as u8, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODE: Mode = Mode { width: 1280, height: 800 };

    fn drain(i: &Input) -> Vec<(u8, bool)> {
        let mut out = Vec::new();
        loop {
            let s = i.status();
            if s & OUTPUT_FULL == 0 {
                return out;
            }
            out.push((i.data(), s & FROM_MOUSE != 0));
        }
    }

    /// The kernel's setup (`ps2::Controller::enable`), each answer checked.
    fn on() -> Input {
        let i = Input::new(MODE);
        let mouse = |b: u8, want: &[u8]| {
            i.command(0xd4);
            i.write(b);
            let want: Vec<_> = want.iter().map(|b| (*b, true)).collect();
            assert_eq!(drain(&i), want, "mouse command {b:#x}");
        };
        assert_eq!(i.status() & 0x83, 0);
        i.command(0xa8);
        i.command(0x20);
        assert_eq!(drain(&i).len(), 1);
        i.command(0x60);
        i.write(0x40);
        i.command(0xae);
        i.write(0xf4);
        assert_eq!(drain(&i), [(ACK, false)]);
        mouse(0xf6, &[ACK]);
        mouse(0xf4, &[ACK]);
        mouse(0xf5, &[ACK]);
        for rate in [200, 100, 80] {
            mouse(0xf3, &[ACK]);
            mouse(rate, &[ACK]);
        }
        mouse(0xf2, &[ACK, 3]);
        mouse(0xf4, &[ACK]);
        assert_eq!(i.listening(), (true, true));
        assert!(i.idle() && i.take_notes().is_empty());
        i
    }

    /// The packets waiting, as (dx, dy down, dz away, buttons), read as
    /// the kernel reads them (`input::Packet`).
    fn packets(i: &Input) -> Vec<(i32, i32, i32, u8)> {
        let bytes: Vec<u8> = drain(i)
            .into_iter()
            .map(|(b, mouse)| {
                assert!(mouse);
                b
            })
            .collect();
        assert_eq!(bytes.len() % 4, 0);
        bytes
            .chunks(4)
            .map(|p| {
                assert_eq!(p[0] & 0xc8, 8, "{p:?}");
                let x = i32::from(p[1]) - if p[0] & 0x10 != 0 { 256 } else { 0 };
                let y = i32::from(p[2]) - if p[0] & 0x20 != 0 { 256 } else { 0 };
                (x, -y, -i32::from(((p[3] << 4) as i8) >> 4), p[0] & 7)
            })
            .collect()
    }

    #[test]
    fn keys() {
        let i = on();
        i.key(0x23, false, true);
        i.key(0x48, true, true);
        i.key(0x48, true, false);
        i.key(0x23, false, false);
        // Released without having been pressed: nothing.
        i.key(0x10, false, false);
        let b: Vec<u8> = drain(&i).into_iter().map(|b| b.0).collect();
        assert_eq!(b, [0x23, 0xe0, 0x48, 0xe0, 0xc8, 0xa3]);
    }

    #[test]
    fn before_the_guest_listens_nothing_waits() {
        let i = Input::new(MODE);
        i.key(0x23, false, true);
        i.mouse(5, 5, 0);
        i.point_at(NOBODY, 5, 5);
        assert!(i.idle());
    }

    #[test]
    fn moves_split_and_sum() {
        let i = on();
        i.mouse(300, -300, 0);
        assert_eq!(packets(&i), [(255, -255, 0, 0), (45, -45, 0, 0)]);
        i.mouse(3, 4, 0);
        i.mouse(5, 6, 0);
        i.mouse(5, -6, 0);
        assert_eq!(packets(&i), [(8, 10, 0, 0), (5, -6, 0, 0)]);
        i.mouse(0, 0, 1);
        i.mouse(0, 0, -9);
        assert_eq!(packets(&i), [(0, 0, 1, 0), (0, 0, -7, 0), (0, 0, -2, 0)]);
    }

    #[test]
    fn clicks_are_where_they_happened() {
        let i = on();
        i.mouse(10, 0, 0);
        i.button(LEFT, true);
        i.mouse(7, 0, 0);
        i.button(LEFT, false);
        i.mouse(1, 1, 0);
        assert_eq!(
            packets(&i),
            [(10, 0, 0, 0), (0, 0, 0, 1), (7, 0, 0, 1), (0, 0, 0, 0), (1, 1, 0, 0)]
        );
    }

    /// The pointer as the kernel moves it (`Desktop::pointer`).
    fn follow(i: &Input, at: &mut (i32, i32)) {
        for (dx, dy, _, _) in packets(i) {
            *at = ((at.0 + dx).clamp(0, 1279), (at.1 + dy).clamp(0, 799));
        }
    }

    #[test]
    fn the_guests_pointer_is_the_hosts() {
        let i = on();
        let mut at = (640, 400);
        for (x, y) in [(100, 50), (1279, 799), (0, 0), (5, 700), (2000, -5)] {
            i.point_at(NOBODY, x, y);
            follow(&i, &mut at);
            assert_eq!(at, (x.clamp(0, 1279), y.clamp(0, 799)));
        }
        // Many moves before the guest reads any.
        i.lose_pointer();
        at = (900, 10);
        for n in 0..50 {
            i.point_at(NOBODY, n * 7, n * 3);
        }
        follow(&i, &mut at);
        assert_eq!(at, (343, 147));
    }

    #[test]
    fn the_pointer_is_at_the_hand_that_moved_it_last() {
        let i = on();
        let (a, b) = (i.somebody(), i.somebody());
        assert!(a != b && !i.holds(a));
        i.point_at(a, 5, 5);
        assert!(i.holds(a) && !i.holds(b));
        // The wheel moves nothing; the keyboard neither.
        i.mouse(0, 0, 1);
        i.key(0x1e, false, true);
        assert!(i.holds(a));
        i.point_at(b, 9, 9);
        assert!(i.holds(b) && !i.holds(a));
        let moved: [fn(&Input); 3] =
            [|i| i.mouse(1, 0, 0), |i| i.lose_pointer(), |i| i.point_at(NOBODY, 1, 1)];
        for lost in moved {
            i.point_at(a, 5, 5);
            lost(&i);
            assert!(!i.holds(a) && !i.holds(NOBODY));
        }
    }

    #[test]
    fn everything_held_is_let_go() {
        let i = on();
        i.key(0x38, false, true);
        i.button(RIGHT, true);
        drain(&i);
        i.release_all();
        assert_eq!(drain(&i), [(0xb8, false), (8, true), (0, true), (0, true), (0, true)]);
        i.release_all();
        assert!(i.idle());
    }

    #[test]
    fn a_reset_is_told() {
        let i = Input::new(MODE);
        assert!(!i.command(0xd3));
        assert_eq!(i.take_notes().len(), 1);
        assert!(i.command(0xfe));
    }

    #[test]
    fn names() {
        for (name, want) in [
            ("a", (0x1e, false)),
            ("0", (0x0b, false)),
            ("m", (0x32, false)),
            ("f1", (0x3b, false)),
            ("f10", (0x44, false)),
            ("f12", (0x58, false)),
            ("f", (0x21, false)),
            ("meta_l", (0x5b, true)),
        ] {
            assert_eq!(key_named(name), Some(want), "{name}");
            // The kernel knows the key.
            #[cfg(target_os = "linux")]
            if name != "meta_l" {
                assert_ne!(kernel::scancode::vk_of(want.0, want.1), 0, "{name}");
            }
        }
        assert_eq!(key_named("f13"), None);
        assert_eq!(key_named("nokey"), None);
    }
}
