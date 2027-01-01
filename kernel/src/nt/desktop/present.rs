//! Presenters (ROADMAP RS step B3a; ARCHITECTURE "Presenters (B3a)"): what
//! shows a session's desktop. The desktop keeps its windows and their last
//! pixels whatever shows it (window state apart from composition); a
//! presenter is handed the composed rows of what changed and shows them:
//!
//! - **Console**: the local screen through `platform::Display`;
//! - **None**: nothing (disconnected): nothing is composed, the windows
//!   stay alive and are drawn whole when a presenter attaches;
//! - **Test**: a headless frame in memory (`Frame`), which a program reads
//!   with GalaSession and xtask's screen checks read with QEMU's `memsave`
//!   (`presenter=test`);
//! - **Remote**: a frame in memory as Test's that also keeps the area
//!   changed since it was last asked (`Frame::take_damage`), which the
//!   RDP server (`user/rdpsrv`, ROADMAP RS B3b) reads with GalaSession's
//!   SESSION_DAMAGE and SESSION_FRAME and sends to its client.

use super::Rect;
use super::platform;
use alloc::vec::Vec;

/// The size of a desktop no screen sizes (the window state's, which bare
/// desktops have too).
pub use super::super::winstate::DEFAULT_SIZE;

/// The largest side of a Test frame (as of a window).
pub const MAX_SIDE: u32 = 4096;

/// The kinds of presenter (GalaSession's numbers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    None = 0,
    Console = 1,
    Test = 2,
    Remote = 3,
}

impl Kind {
    pub fn from_number(n: u64) -> Option<Kind> {
        match n {
            0 => Some(Kind::None),
            1 => Some(Kind::Console),
            2 => Some(Kind::Test),
            3 => Some(Kind::Remote),
            _ => None,
        }
    }

    /// Its name in the log, the events and the boot option.
    pub fn name(self) -> &'static str {
        match self {
            Kind::None => "none",
            Kind::Console => "console",
            Kind::Test => "test",
            Kind::Remote => "remote",
        }
    }

    /// Whether it is a frame in memory (Test, Remote): what GalaSession
    /// reads pixels from and brings injected input to.
    pub fn has_frame(self) -> bool {
        matches!(self, Kind::Test | Kind::Remote)
    }
}

/// A headless presenter's picture: the composed desktop in memory,
/// 0x00RRGGBB, `w` pixels a row. Made once at its size (its address is
/// logged for xtask and never changes).
pub struct Frame {
    w: u32,
    h: u32,
    pixels: Vec<u32>,
    /// Areas shown so far (one per redrawn damage rectangle); atomic and
    /// boxed, as the browser's page reads it at its address to know the
    /// pixels changed (`platform::frame_placed`), which must not move with
    /// the Frame.
    flushes: alloc::boxed::Box<core::sync::atomic::AtomicU64>,
    /// The area shown since `take_damage` last took it (a Remote
    /// presenter's: what its client has not been sent): the union of the
    /// flushed areas, clipped to the frame; None when nothing changed.
    damage: Option<Rect>,
}

impl Drop for Frame {
    fn drop(&mut self) {
        platform::frame_gone(self.address());
    }
}

impl Frame {
    /// A black w x h frame; None when the size is out of range or there is
    /// no memory.
    pub fn new(w: u32, h: u32) -> Option<Frame> {
        if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
            return None;
        }
        let n = w as usize * h as usize;
        let mut pixels = Vec::new();
        pixels.try_reserve_exact(n).ok()?;
        pixels.resize(n, 0);
        let flushes = crate::mm::heap::try_box(core::sync::atomic::AtomicU64::new(0)).ok()?;
        Some(Frame { w, h, pixels, flushes, damage: None })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.w, self.h)
    }

    pub fn flushes(&self) -> u64 {
        self.flushes.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Goes on counting from `n` (a frame made again for the same reader
    /// after a kernel handover: remote assistance's).
    pub fn continue_flushes(&self, n: u64) {
        self.flushes.store(n, core::sync::atomic::Ordering::Relaxed);
    }

    /// The flush count itself (`platform::frame_placed`).
    pub fn flush_counter(&self) -> &core::sync::atomic::AtomicU64 {
        &self.flushes
    }

    /// Where its pixels are (the `presenter: test frame` log line).
    pub fn address(&self) -> usize {
        self.pixels.as_ptr() as usize
    }

    /// Adds area (x, y, w, h) to the damage, clipped to the frame.
    fn add_damage(&mut self, x: u32, y: u32, w: u32, h: u32) {
        let (x1, y1) = ((x.saturating_add(w)).min(self.w), (y.saturating_add(h)).min(self.h));
        if x >= x1 || y >= y1 {
            return;
        }
        let r =
            Rect { x: i64::from(x), y: i64::from(y), w: i64::from(x1 - x), h: i64::from(y1 - y) };
        self.damage = Some(match self.damage {
            None => r,
            Some(d) => {
                let (left, top) = (d.x.min(r.x), d.y.min(r.y));
                let (right, bottom) = ((d.x + d.w).max(r.x + r.w), (d.y + d.h).max(r.y + r.h));
                Rect { x: left, y: top, w: right - left, h: bottom - top }
            }
        });
    }

    /// Area (x, y, w, h) is written: one flush more, and the area is
    /// damage (a Remote frame's, an assistance's: `assist`).
    pub(super) fn shown(&mut self, x: u32, y: u32, w: u32, h: u32) {
        self.add_damage(x, y, w, h);
        self.flushes.fetch_add(1, core::sync::atomic::Ordering::Release);
    }

    /// The area changed since the last call (None: nothing), which is
    /// then forgotten.
    pub fn take_damage(&mut self) -> Option<Rect> {
        self.damage.take()
    }

    pub(super) fn write_row(&mut self, x: u32, y: u32, rgb: &[u32]) {
        if y >= self.h || x >= self.w {
            return;
        }
        let n = rgb.len().min((self.w - x) as usize);
        let at = (y * self.w + x) as usize;
        self.pixels[at..at + n].copy_from_slice(&rgb[..n]);
    }

    /// The pixel at (x, y), if inside.
    pub fn pixel(&self, x: u32, y: u32) -> Option<u32> {
        (x < self.w && y < self.h).then(|| self.pixels[(y * self.w + x) as usize])
    }

    /// Copies area `r` (inside the frame) to `out`, row after row; false
    /// when it is not inside or `out` is too small.
    pub fn read(&self, r: Rect, out: &mut [u32]) -> bool {
        let inside = r.x >= 0
            && r.y >= 0
            && r.w > 0
            && r.h > 0
            && r.x + r.w <= i64::from(self.w)
            && r.y + r.h <= i64::from(self.h);
        if !inside || out.len() < (r.w * r.h) as usize {
            return false;
        }
        let w = r.w as usize;
        for (row, y) in (r.y..r.y + r.h).enumerate() {
            let at = y as usize * self.w as usize + r.x as usize;
            out[row * w..row * w + w].copy_from_slice(&self.pixels[at..at + w]);
        }
        true
    }
}

/// What shows a desktop.
#[derive(Default)]
pub enum Presenter {
    #[default]
    None,
    Console,
    Test(Frame),
    Remote(Frame),
}

impl Presenter {
    pub fn kind(&self) -> Kind {
        match self {
            Presenter::None => Kind::None,
            Presenter::Console => Kind::Console,
            Presenter::Test(_) => Kind::Test,
            Presenter::Remote(_) => Kind::Remote,
        }
    }

    /// Its frame in memory (Test, Remote).
    pub fn frame(&self) -> Option<&Frame> {
        match self {
            Presenter::Test(f) | Presenter::Remote(f) => Some(f),
            _ => None,
        }
    }

    /// Its frame in memory, to change (Remote's damage).
    pub fn frame_mut(&mut self) -> Option<&mut Frame> {
        match self {
            Presenter::Test(f) | Presenter::Remote(f) => Some(f),
            _ => None,
        }
    }

    /// The size it shows: the screen's, the frame's; None for None (the
    /// desktop keeps its own).
    pub fn size(&self) -> Option<(u32, u32)> {
        match self {
            Presenter::None => None,
            Presenter::Console => platform::screen_size(),
            Presenter::Test(f) | Presenter::Remote(f) => Some(f.size()),
        }
    }

    /// Writes composed pixels from (x, y) to the right (clipped).
    pub fn write_row(&mut self, x: u32, y: u32, rgb: &[u32]) {
        match self {
            Presenter::None => {}
            Presenter::Console => platform::screen_write_row(x, y, rgb),
            Presenter::Test(f) | Presenter::Remote(f) => f.write_row(x, y, rgb),
        }
    }

    /// The rows of area (x, y, w, h) are written: show them (a GPU copies
    /// them to the host and flushes; a frame counts a flush).
    pub fn flush(&mut self, x: u32, y: u32, w: u32, h: u32) {
        match self {
            Presenter::None => {}
            Presenter::Console => platform::screen_flush(x, y, w, h),
            Presenter::Test(f) => {
                f.flushes.fetch_add(1, core::sync::atomic::Ordering::Release);
            }
            Presenter::Remote(f) => f.shown(x, y, w, h),
        }
    }
}

/// `presenter=` on the command line: what shows the console session's
/// desktop (none given: the screen, if the machine has one). 0: none
/// given; else 1 + the kind.
static LOCAL: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The boot option `presenter=<test|none>`: the console session's desktop
/// is shown by a Test frame or by nothing, with or without a screen, and
/// every session's desktop is live (a headless desktop). False for
/// another value.
pub fn set_local(name: &str) -> bool {
    let kind = match name {
        "test" => Kind::Test,
        "none" => Kind::None,
        _ => return false,
    };
    LOCAL.store(1 + kind as u32, core::sync::atomic::Ordering::Relaxed);
    true
}

/// `presenter_size=WxH` on the command line: the Test frame's size, as
/// `w << 16 | h` (0: none given, `DEFAULT_SIZE`). Sides fit 16 bits
/// (`MAX_SIDE`).
static LOCAL_SIZE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The boot option `presenter_size=WxH`: the Test frame `presenter=test`
/// makes is that size, and so the console session's desktop and its
/// screen metrics, as a monitor of that size would make them (the
/// browser's page asks for its window's). The size, or None for text that
/// is not two sides of 1 to `MAX_SIDE`.
pub fn set_local_size(text: &str) -> Option<(u32, u32)> {
    let (w, h) = parse_size(text)?;
    LOCAL_SIZE.store(w << 16 | h, core::sync::atomic::Ordering::Relaxed);
    Some((w, h))
}

/// `WxH` with each side 1 to `MAX_SIDE`.
fn parse_size(text: &str) -> Option<(u32, u32)> {
    let (w, h) = text.split_once('x')?;
    let (w, h) = (w.parse::<u32>().ok()?, h.parse::<u32>().ok()?);
    let side = 1..=MAX_SIDE;
    (side.contains(&w) && side.contains(&h)).then_some((w, h))
}

/// The size `presenter_size=` asked for, if any.
pub fn local_size() -> Option<(u32, u32)> {
    match LOCAL_SIZE.load(core::sync::atomic::Ordering::Relaxed) {
        0 => None,
        n => Some((n >> 16, n & 0xffff)),
    }
}

/// The kind `presenter=` asked for, if any.
pub fn local() -> Option<Kind> {
    match LOCAL.load(core::sync::atomic::Ordering::Relaxed) {
        0 => None,
        n => Kind::from_number(u64::from(n - 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_remote_frame_keeps_the_union_of_what_it_showed_until_taken() {
        let mut p = Presenter::Remote(Frame::new(100, 50).unwrap());
        assert_eq!(p.kind(), Kind::Remote);
        assert!(p.kind().has_frame() && Kind::Test.has_frame() && !Kind::Console.has_frame());
        p.flush(10, 10, 5, 5);
        p.flush(30, 2, 10, 4);
        // Clipped to the frame.
        p.flush(95, 45, 20, 20);
        let f = p.frame_mut().unwrap();
        assert_eq!(f.flushes(), 3);
        assert_eq!(f.take_damage(), Some(Rect { x: 10, y: 2, w: 90, h: 48 }));
        assert_eq!(f.take_damage(), None);
        // Wholly outside: no damage.
        p.flush(200, 0, 5, 5);
        assert_eq!(p.frame_mut().unwrap().take_damage(), None);
        // A Test frame counts flushes and keeps no damage.
        let mut t = Presenter::Test(Frame::new(10, 10).unwrap());
        t.flush(0, 0, 4, 4);
        assert_eq!(t.frame_mut().unwrap().take_damage(), None);
        assert_eq!(Kind::from_number(3), Some(Kind::Remote));
        assert_eq!(Kind::Remote.name(), "remote");
    }

    #[test]
    fn presenter_size_takes_two_sides_of_1_to_max_side() {
        assert_eq!(parse_size("1024x640"), Some((1024, 640)));
        assert_eq!(parse_size("1x4096"), Some((1, 4096)));
        for bad in [
            "", "1024", "x640", "1024x", "0x640", "1024x0", "4097x640", "1024X640", "-1x5",
            "10x20x30",
        ] {
            assert_eq!(parse_size(bad), None, "{bad}");
        }
    }
}
