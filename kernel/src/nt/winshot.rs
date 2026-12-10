//! Window pictures in the state dump (docs/OBSERVABILITY.md, "Window
//! pictures"): the pixels of every top-level window, put where the host
//! can read them, whether or not anything shows them on a screen.
//!
//! What it answers: what did the program's window look like. The only
//! answer until now was a screendump of the desktop, which the host
//! takes through QEMU and which therefore needs three things at once --
//! a presenter composing a screen, shasha on it, and the host pressing
//! the shutter at the right second. A run without a screen (a server
//! boot from a USB, gala-um, any scenario with no `presenter=`) had no
//! answer at all, and a run with one still showed the desktop rather
//! than the window: Word's splash lives two seconds of ninety and
//! carries no title to aim at.
//!
//! The pixels, though, were never on the screen's side of that. A
//! top-level window keeps them in a section of its own
//! (`GalaWindowSurface`), which is what `GetDC` of another process's
//! window maps and what shasha composes from; the desktop keeps a
//! window and its last pixels whatever shows it, and in a server boot
//! nothing shows it. So the picture is there to be taken with no
//! screen, no presenter and no shell. It only has to be put where the
//! host can reach it.
//!
//! How the two halves meet, as the Test presenter's frame already does
//! (ARCHITECTURE "Presenters (B3a)"): the kernel copies the window's
//! client area onto its own heap, which is mapped in every address
//! space, and logs where it put it,
//!
//! ```text
//! statedump: session 1 window 0x10044 pixels: 1024x768 at 0xffff800002a40000 (3145728 bytes)
//! ```
//!
//! and xtask reads that out of the guest with the monitor's `memsave`
//! and writes a PNG. A window whose pixels could not be copied says so
//! on the same line in the same place, because a dump silent about a
//! window teaches its next reader nothing.
//!
//! Why the state dump. It is the one moment the host can ask for at
//! will -- `nmi` on the monitor, which xtask already sends when a boot
//! test times out (`ask_for_state_dump`) -- so a capture riding on it
//! needs no new channel into a guest that may be wedged, and every run
//! that fails on its limit leaves its pictures without being asked.
//!
//! Cost. Nothing until a dump: the buffers are made then and dropped at
//! the start of the next one. One dump copies at most [`MAX_BYTES`] in
//! all and says which windows it passed over for that, so a desktop
//! full of windows cannot take the heap a failing run still needs.

use alloc::vec::Vec;

use crate::mm::heap::{KArc, TryVec};
use crate::nt::session::Desk;
use crate::nt::window::Info;
use crate::sync::IrqMutex;

/// The kernel log (host unit tests print to stderr instead).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {{
        #[cfg(not(test))]
        crate::$level!($($arg)*);
        #[cfg(test)]
        std::eprintln!($($arg)*);
    }};
}

/// The most one dump copies, over all its sessions' windows: five
/// 1024x768 windows, or one of 4096x1024. Enough for the windows a
/// failing run is read through, and little enough beside the heap the
/// dump itself needs.
const MAX_BYTES: usize = 16 * 1024 * 1024;

/// The longest side a window may have for its pixels to be copied, as
/// the Test presenter's frame has: past it the size is a bug rather
/// than a window.
const MAX_SIDE: u32 = 4096;

/// The pictures this dump took, kept alive while the host reads them.
static SHOTS: IrqMutex<Vec<Vec<u8>>> = IrqMutex::new(Vec::new());

/// Drops the pictures the dump before this one took and starts the byte
/// budget again: called once at the start of the state dump's sessions
/// part, before any [`capture`].
pub fn forget() {
    // The buffers' pages go here, not under the lock.
    let old = core::mem::take(&mut *SHOTS.lock());
    drop(old);
}

/// Copies top-level window `w`'s client area where the host can read it
/// and logs one line saying where it is, or why there is none.
pub fn capture(session: u32, desk: &Desk, w: &Info) {
    let what = shoot(desk, w);
    log!(info, "statedump: session {session} window {:#x} pixels: {what}", w.hwnd);
}

/// Where a window's picture is, or why it has none.
enum What {
    /// Width, height, the buffer's address, its size in bytes.
    At(u32, u32, u64, usize),
    /// The window keeps no pixels of its own: one shown before it has
    /// drawn, or one drawing through a device of its own.
    NoSurface,
    /// Its process has gone since the window was listed.
    NoProcess(u32),
    /// Nothing in its process maps the section its pixels are in, so
    /// they have no address to be read from.
    NotMapped,
    /// A size no window has.
    Size(u32, u32),
    /// The heap had no room for the copy.
    NoMemory(usize),
    /// The read stopped at an address: the pages a program freed under
    /// its own window.
    Faulted(u64),
    /// What this window would have cost, and what was left of
    /// [`MAX_BYTES`] when its turn came.
    OverBudget(usize, usize),
}

impl core::fmt::Display for What {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::At(w, h, at, bytes) => write!(f, "{w}x{h} at {at:#x} ({bytes} bytes)"),
            Self::NoSurface => f.write_str("none (the window keeps no pixels of its own)"),
            Self::NoProcess(pid) => write!(f, "none (its process {pid} has gone)"),
            Self::NotMapped => f.write_str("none (its process maps no view of their section)"),
            Self::Size(w, h) => write!(f, "none (a size no window has: {w}x{h})"),
            Self::NoMemory(bytes) => write!(f, "none (no memory for {bytes} bytes)"),
            Self::Faulted(at) => write!(f, "none (reading them stopped at {at:#x})"),
            Self::OverBudget(bytes, left) => write!(
                f,
                "none ({bytes} bytes, past what one dump copies: {left} of {MAX_BYTES} left)"
            ),
        }
    }
}

fn shoot(desk: &Desk, w: &Info) -> What {
    let Some((section, offset, width, height, _desktop, _generation)) =
        desk.windows.surface(w.hwnd)
    else {
        return What::NoSurface;
    };
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return What::Size(width, height);
    }
    let Some(process) = crate::nt::process::by_id(u64::from(w.pid)) else {
        return What::NoProcess(w.pid);
    };
    // Where the owning process mapped the section is where the pixels
    // have an address. Taken from under the lock and not read under it:
    // the read makes pages and may wait, which no lock may span.
    let base = {
        let views = process.views.lock();
        views
            .iter()
            .find(|v| {
                KArc::ptr_eq(&v.section, &section)
                    && v.offset <= offset
                    && offset - v.offset < v.size
            })
            .map(|v| v.base + (offset - v.offset))
    };
    let Some(at) = base else { return What::NotMapped };
    let bytes = 4 * (width as usize) * (height as usize);
    let left = {
        let shots = SHOTS.lock();
        MAX_BYTES.saturating_sub(shots.iter().map(Vec::len).sum::<usize>())
    };
    if bytes > left {
        return What::OverBudget(bytes, left);
    }
    let mut shot: Vec<u8> = Vec::new();
    if shot.try_reserve_exact(bytes).is_err() {
        return What::NoMemory(bytes);
    }
    shot.resize(bytes, 0);
    if let Err(fault) = process.read(at, &mut shot) {
        return What::Faulted(fault.address);
    }
    let address = shot.as_ptr() as u64;
    let mut shots = SHOTS.lock();
    if shots.try_push(shot).is_err() {
        return What::NoMemory(bytes);
    }
    What::At(width, height, address, bytes)
}
