//! The web block: the words the page and the kernel share besides the
//! imports (docs/GALA_WEB.md "The web block"). The page learns its address
//! at boot (`js::web_block`) and then reads the console session's frame
//! from it (where the Test presenter's pixels are and how often they were
//! flushed) and writes into it: its input (a ring the input thread reads
//! and brings to the desktop through SESSION_INPUT's path) and requests
//! for the control thread (a state dump, the end-of-run report). It also
//! says whether something on the desktop takes typed text (the page shows
//! a touch screen's keyboard then) and where the bridge's area is (the
//! page's requests to gala's own servers: `bridge`), and carries the
//! packages the page hands over (`bundle::install_package`: the control
//! request PACKAGE and the package words) and the kernel's requests for
//! them (`packages`: the start menu's tile of one asks; the want words,
//! answered by the control request WANT_ANSWER).
//!
//! The page's side is wasm/js/gala.mjs; the word offsets below are its
//! `BLOCK` table and must match.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::js;
use crate::nt::desktop::Injected;

/// "GALA", the block's first word.
pub const MAGIC: u32 = 0x414c_4147;
/// The layout's version (the page checks it).
pub const VERSION: u32 = 5;
/// Entries of the input ring.
pub const RING: usize = 256;

/// Input kinds in the ring (`Entry::kind`).
pub const POINTER: u32 = 1;
pub const KEY: u32 = 2;
pub const WHEEL: u32 = 3;

/// Control requests (`Block::control`).
pub const DUMP: u32 = 1;
pub const END: u32 = 2;
/// A package the page fetched (`Block::package`): installed, and its
/// program started (`bundle::install_package`).
pub const PACKAGE: u32 = 3;
/// The page says where a package the kernel asked for is (`Block::want`:
/// `packages::answer`).
pub const WANT_ANSWER: u32 = 4;

/// The longest package name the kernel asks for (`Block::want_name`).
pub const WANT_NAME_MAX: usize = 64;

/// The package handover's states (`Block::package`; gala.mjs
/// `PACKAGE_STATE`): the page set the lengths and asked; the kernel made
/// room (`package_at`); the page is writing (from then on the kernel
/// waits for it) and wrote; the kernel answered (`package_result`); the
/// page read it and freed the words.
pub const PACKAGE_FREE: u32 = 0;
pub const PACKAGE_ASKED: u32 = 1;
pub const PACKAGE_ROOM: u32 = 2;
pub const PACKAGE_WRITING: u32 = 3;
pub const PACKAGE_WRITTEN: u32 = 4;
pub const PACKAGE_DONE: u32 = 5;

/// One input event: POINTER (x, y, buttons), KEY (the set 1 scan code,
/// unused, bit 0 extended | bit 1 released: the page translates the DOM's
/// key codes to scan codes, the virtual key is `scancode::vk_of`'s, as
/// for a PC keyboard), WHEEL (notches as i32).
#[repr(C)]
pub struct Entry {
    pub kind: AtomicU32,
    pub a: AtomicU32,
    pub b: AtomicU32,
    pub c: AtomicU32,
}

#[repr(C)]
pub struct Block {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// The console session's Test frame: its pixels (0x00RRGGBB rows),
    /// width and height; 0 while there is none.
    pub frame: AtomicU32,
    pub width: AtomicU32,
    pub height: AtomicU32,
    /// The address of the frame's flush count (a u64 that changes
    /// whenever composed pixels were written: the page copies then).
    pub flushes: AtomicU32,
    /// Which session the frame shows.
    pub session: AtomicU32,
    /// Bumped whenever the frame is placed or goes.
    pub generation: AtomicU32,
    /// A request the page makes (DUMP, END; 0 none) and how many were
    /// answered.
    pub control: AtomicU32,
    pub answered: AtomicU32,
    /// The input ring: the page writes entry `written % RING` and then
    /// bumps `written` (and notifies); the input thread reads up to it
    /// and bumps `read`.
    pub written: AtomicU32,
    pub read: AtomicU32,
    pub ring_size: AtomicU32,
    /// Input the desktop refused (no Test frame shows it yet).
    pub refused: AtomicU32,
    /// 1 while something on the console session's desktop takes typed
    /// text (`desktop::Typing`: the start menu's search, the active
    /// window's edit control or console), else 0; the page shows a touch
    /// screen's keyboard then (version 2).
    pub text_input: AtomicU32,
    /// The bridge's area (`bridge`: the page's requests to gala's own
    /// servers), 0 without one (version 3).
    pub bridge: AtomicU32,
    /// A package the page hands over (version 4): the state
    /// (PACKAGE_FREE...), the package's length and its name's, where the
    /// kernel made room for the name and then the package, and its
    /// answer (0, or `bundle::Failure`'s as i32).
    pub package: AtomicU32,
    pub package_len: AtomicU32,
    pub package_name_len: AtomicU32,
    pub package_at: AtomicU32,
    pub package_result: AtomicU32,
    /// A package the kernel asks the page for (version 5: `packages`):
    /// the request's number (bumped, then notified, once the name is
    /// written; 0 none yet), the number of the last one the page took,
    /// the name's length and its bytes (WANT_NAME_MAX, four to a word).
    pub want: AtomicU32,
    pub want_taken: AtomicU32,
    pub want_name_len: AtomicU32,
    pub want_name: [AtomicU32; WANT_NAME_MAX / 4],
    /// The page's word on a request (the control request WANT_ANSWER):
    /// its number, the state (`packages::ANSWER_*`) and the state's value
    /// (a percent, a failure's code).
    pub answer_serial: AtomicU32,
    pub answer_state: AtomicU32,
    pub answer_value: AtomicU32,
    pub ring: [Entry; RING],
}

const fn entry() -> Entry {
    Entry {
        kind: AtomicU32::new(0),
        a: AtomicU32::new(0),
        b: AtomicU32::new(0),
        c: AtomicU32::new(0),
    }
}

pub static BLOCK: Block = Block {
    magic: AtomicU32::new(MAGIC),
    version: AtomicU32::new(VERSION),
    frame: AtomicU32::new(0),
    width: AtomicU32::new(0),
    height: AtomicU32::new(0),
    flushes: AtomicU32::new(0),
    session: AtomicU32::new(0),
    generation: AtomicU32::new(0),
    control: AtomicU32::new(0),
    answered: AtomicU32::new(0),
    written: AtomicU32::new(0),
    read: AtomicU32::new(0),
    ring_size: AtomicU32::new(RING as u32),
    refused: AtomicU32::new(0),
    text_input: AtomicU32::new(0),
    bridge: AtomicU32::new(0),
    package: AtomicU32::new(PACKAGE_FREE),
    package_len: AtomicU32::new(0),
    package_name_len: AtomicU32::new(0),
    package_at: AtomicU32::new(0),
    package_result: AtomicU32::new(0),
    want: AtomicU32::new(0),
    want_taken: AtomicU32::new(0),
    want_name_len: AtomicU32::new(0),
    want_name: [const { AtomicU32::new(0) }; WANT_NAME_MAX / 4],
    answer_serial: AtomicU32::new(0),
    answer_state: AtomicU32::new(0),
    answer_value: AtomicU32::new(0),
    ring: [const { entry() }; RING],
};

/// Tells the page where the block is (and in it, the bridge's area).
pub fn publish() {
    BLOCK.bridge.store(super::bridge::address() as u32, Ordering::Release);
    js::web_block(&BLOCK as *const Block as usize);
}

/// The console's frame is at `pixels` (w x h), its flush count at
/// `flushes` (`Display::frame_placed`).
pub fn frame_placed(session: u32, pixels: usize, w: u32, h: u32, flushes: &AtomicU64) {
    let b = &BLOCK;
    b.frame.store(0, Ordering::Release);
    b.width.store(w, Ordering::Relaxed);
    b.height.store(h, Ordering::Relaxed);
    b.session.store(session, Ordering::Relaxed);
    b.flushes.store(flushes.as_ptr() as usize as u32, Ordering::Relaxed);
    b.frame.store(pixels as u32, Ordering::Release);
    b.generation.fetch_add(1, Ordering::Release);
    crate::info!("web: the page shows session {session}'s frame ({w}x{h} at {pixels:#x})");
}

/// Whether the console session's desktop takes typed text
/// (`Display::text_input`).
pub fn text_input(wanted: bool) {
    BLOCK.text_input.store(u32::from(wanted), Ordering::Release);
}

/// The frame at `pixels` is gone (`Display::frame_gone`).
pub fn frame_gone(pixels: usize) {
    let b = &BLOCK;
    if b.frame.compare_exchange(pixels as u32, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
        b.generation.fetch_add(1, Ordering::Release);
        crate::info!("web: the page's frame at {pixels:#x} is gone");
    }
}

/// The input ring's next event, waiting for one.
fn next_input() -> Injected {
    let b = &BLOCK;
    loop {
        let read = b.read.load(Ordering::Relaxed);
        let written = b.written.load(Ordering::Acquire);
        if read == written {
            js::wait(&b.written, written, None);
            continue;
        }
        let e = &b.ring[read as usize % RING];
        let (kind, a, bb, c) = (
            e.kind.load(Ordering::Relaxed),
            e.a.load(Ordering::Relaxed),
            e.b.load(Ordering::Relaxed),
            e.c.load(Ordering::Relaxed),
        );
        let input = match kind {
            POINTER => Some(Injected::Pointer {
                x: i64::from(a as i32),
                y: i64::from(bb as i32),
                buttons: (c & 3) as u8,
            }),
            KEY if a <= 0x7f && crate::scancode::vk_of(a as u8, c & 1 != 0) != 0 => {
                Some(Injected::Key {
                    vk: crate::scancode::vk_of(a as u8, c & 1 != 0),
                    scan: a as u8,
                    extended: c & 1 != 0,
                    down: c & 2 == 0,
                })
            }
            WHEEL => Some(Injected::Wheel(i64::from(a as i32))),
            _ => None,
        };
        match input {
            // Taken: the page sees `read` move once the desktop has it.
            Some(input) => return input,
            None => {
                crate::warn!("web: input entry {read} has kind {kind} ({a} {bb} {c}): skipped");
                done_one();
            }
        }
    }
}

fn done_one() {
    BLOCK.read.fetch_add(1, Ordering::Release);
    js::notify(&BLOCK.read);
}

/// The input thread (`Display::local_input`): the page's keyboard, mouse
/// and wheel, brought to the console session's desktop as SESSION_INPUT
/// brings a program's (`desktop::inject`); a program the start menu asks
/// for is started as SESSION_INPUT's caller's would be
/// (`action::start_from_menu`).
pub fn input_thread(_: usize) {
    crate::info!("web: input thread reads the page's input (a ring of {RING})");
    loop {
        let input = next_input();
        let id = crate::nt::session::active_console();
        let result = match crate::nt::session::desk(id) {
            Some(desk) => crate::nt::desktop::inject(&desk.shell, input),
            None => Err(crate::nt::status::NtStatus::INVALID_DEVICE_STATE),
        };
        match result {
            Ok(None) => {}
            // The start menu (a tile, Ctrl+Shift+Esc, Win+E) asked for a
            // program: started as on the kernel (its log lines and
            // `window` event), from the page's bundle, interpreted.
            Ok(Some(launch)) => crate::nt::action::start_from_menu(id, launch),
            Err(e) => {
                let n = BLOCK.refused.fetch_add(1, Ordering::Relaxed);
                if n < 4 {
                    crate::warn!("web: session {id}'s desktop refused input {input:?}: {e:?}");
                }
            }
        }
        done_one();
    }
}

/// The control thread: answers the page's requests (a state dump, the
/// end-of-run report, a package to install, the page's word on a package
/// the kernel asked for), one at a time; while the kernel has asked for
/// a package, it also looks every second whether the page is late with
/// it (`packages::tick`).
pub fn control_thread(_: usize) {
    let b = &BLOCK;
    loop {
        let request = b.control.load(Ordering::Acquire);
        if request == 0 {
            let pending = super::packages::pending();
            js::wait(&b.control, 0, pending.then_some(1000));
            if pending {
                super::packages::tick();
            }
            continue;
        }
        match request {
            DUMP => crate::statedump::full_dump(),
            END => super::end_of_run(),
            PACKAGE => super::bundle::install_package(),
            WANT_ANSWER => super::packages::answer(),
            other => crate::warn!(
                "web: control request {other} is not one (1 dump, 2 end, 3 package, 4 answer)"
            ),
        }
        b.control.store(0, Ordering::Release);
        b.answered.fetch_add(1, Ordering::Release);
        js::notify(&b.answered);
    }
}
