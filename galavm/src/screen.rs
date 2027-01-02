//! The machine's screen: a linear framebuffer in host memory that the
//! guest writes without leaving the processor, and what changed in it
//! (ARCHITECTURE "galavm", "The screen").
//!
//! The hypervisor records which pages of the framebuffer the guest wrote
//! (KVM's dirty log, WHP's dirty bitmap); the backend hands that record to
//! [`Screen::attach`]. Everything that shows the screen is a [`Viewer`]
//! with a picture of its own: [`Screen::update`] reads the written pages
//! only, compares them with the viewer's picture and says which rectangles
//! differ. A static screen costs a viewer one query and no pixel, and a
//! page written with what it already held is no change.
//!
//! Reading the hypervisor's record clears it, so it is read in one place
//! and kept per viewer: no viewer takes a change away from another.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::memory::LOW_END;
use crate::pointer::{self, Shape};

/// Where the framebuffer is in guest-physical memory: the start of the
/// device hole below 4 GiB, which the boot's direct map covers.
pub const BASE: u64 = LOW_END;
const PAGE: usize = 4096;
/// Sizes a screen may have (each side, in pixels).
const SIDES: std::ops::RangeInclusive<u32> = 320..=3840;

/// Between two looks at the screen: what a change after a quiet moment
/// waits at most.
const LOOK: Duration = Duration::from_millis(4);
/// Between two pictures: 60 a second.
const PICTURE: Duration = Duration::from_micros(16_667);

/// When a viewer looks at the screen. Its waits are `thread::sleep`,
/// which Windows ends to the millisecond; a wait with a timeout (a
/// channel's, a condition variable's) or a window's timer ends on
/// Windows' 15.6 ms clock tick, so 16 ms becomes 31.
#[derive(Default)]
pub struct Pace {
    shown: Option<Instant>,
}

impl Pace {
    /// How long the last picture still has.
    fn left(&self) -> Duration {
        self.shown.map_or(Duration::ZERO, |s| PICTURE.saturating_sub(s.elapsed()))
    }

    /// Waits until the screen is worth another look.
    pub fn rest(&self) {
        std::thread::sleep(LOOK.max(self.left()));
    }

    /// Whether another picture may be shown by now.
    pub fn due(&self) -> bool {
        self.left().is_zero()
    }

    /// A picture is being shown, of the screen as it was looked at `then`:
    /// finding what changed is in the picture's time, not after it.
    pub fn show(&mut self, then: Instant) {
        self.shown = Some(then);
    }
}

/// A screen's size in pixels; every pixel is 32 bits, 0x00RRGGBB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
}

impl Mode {
    /// `<width>x<height>`.
    pub fn parse(s: &str) -> Result<Mode, String> {
        let side = |s: &str| s.parse().ok().filter(|n| SIDES.contains(n));
        s.split_once('x')
            .and_then(|(w, h)| Some(Mode { width: side(w)?, height: side(h)? }))
            .ok_or_else(|| {
                format!(
                    "a screen is <width>x<height>, each {} to {}, not {s:?}",
                    SIDES.start(),
                    SIDES.end()
                )
            })
    }

    /// Bytes from one row to the next.
    pub fn pitch(self) -> u64 {
        u64::from(self.width) * 4
    }

    /// The framebuffer's size in guest memory: whole pages.
    pub fn bytes(self) -> u64 {
        (self.pitch() * u64::from(self.height)).next_multiple_of(PAGE as u64)
    }

    fn pixels(self) -> usize {
        self.width as usize * self.height as usize
    }
}

/// A rectangle of pixels that changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// What an update found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// Pages the guest wrote since the viewer's last update.
    pub pages: usize,
    /// Where the viewer's picture changed: disjoint, top to bottom.
    pub rects: Vec<Rect>,
}

/// Reads and clears the hypervisor's record of written pages: bit `n % 64`
/// of word `n / 64` is page `n` of the framebuffer.
pub type Written = Box<dyn FnMut(&mut [u64]) -> Result<(), String> + Send>;

#[derive(Default)]
struct Tracking {
    written: Option<Written>,
    /// Per viewer, the pages written since its last update.
    pending: Vec<Vec<u64>>,
    /// The guest's pointer, when it does not draw it itself.
    pointer: Option<Pointer>,
}

/// What a pointer looks like, and the pixel it points at.
pub type Pointer = (Arc<Shape>, u32, u32);

/// The pixels of a pointer's picture on a screen: from, to (not in it).
fn place((shape, x, y): &Pointer, mode: Mode) -> [usize; 4] {
    let side = |at: u32, hot: u32, long: u32, most: u32| {
        let end = |n: u32| (at + n).saturating_sub(hot).min(most) as usize;
        (end(0), end(long))
    };
    let (x0, x1) = side(*x, shape.hot.0, shape.width, mode.width);
    let (y0, y1) = side(*y, shape.hot.1, shape.height, mode.height);
    [x0, x1, y0, y1]
}

pub struct Screen {
    mode: Mode,
    /// The framebuffer's host memory, and the allocation that keeps it.
    ptr: *mut u8,
    _bytes: Box<dyn AsMut<[u8]> + Send>,
    tracking: Mutex<Tracking>,
    remote: AtomicU32,
}

// SAFETY: `ptr` is into `_bytes`, which lives as long as the screen and is
// reached through it alone. The guest writes it at any time, so it is only
// read with volatile loads of whole pixels (`pixel`).
unsafe impl Send for Screen {}
// SAFETY: as above; the rest is behind the mutex.
unsafe impl Sync for Screen {}

/// One consumer of the screen and its picture.
pub struct Viewer {
    id: usize,
    /// The screen as of the last update: rows of `width` 0x00RRGGBB pixels.
    pub picture: Vec<u32>,
    /// Whoever looks has the pointer at their own hand: it is not to be in
    /// the picture.
    pub own_pointer: bool,
    /// The pointer in the picture.
    drawn: Option<Pointer>,
}

/// While it lives, a person elsewhere sees the screen ([`Screen::remote`]).
pub struct Remote(Arc<Screen>);

impl Drop for Remote {
    fn drop(&mut self) {
        self.0.remote.fetch_sub(1, Ordering::Relaxed);
    }
}

/// While it lives, the machine runs and its written pages are recorded.
pub struct Attached<'a>(&'a Screen);

impl Drop for Attached<'_> {
    fn drop(&mut self) {
        self.0.lock().written = None;
    }
}

impl Screen {
    /// A screen over `bytes` (at least `mode.bytes()` long, page-aligned
    /// when a hypervisor maps it).
    pub fn new(mode: Mode, mut bytes: Box<dyn AsMut<[u8]> + Send>) -> Result<Screen, String> {
        let slice = (*bytes).as_mut();
        if (slice.len() as u64) < mode.bytes() {
            return Err(format!("{} bytes are no {mode:?} screen", slice.len()));
        }
        let ptr = slice.as_mut_ptr();
        Ok(Screen {
            mode,
            ptr,
            _bytes: bytes,
            tracking: Mutex::default(),
            remote: AtomicU32::new(0),
        })
    }

    /// A person elsewhere was let in, and is counted until what this
    /// returns is dropped.
    pub fn remote(self: &Arc<Self>) -> Remote {
        self.remote.fetch_add(1, Ordering::Relaxed);
        Remote(self.clone())
    }

    /// How many people elsewhere see the screen now.
    pub fn remotes(&self) -> u32 {
        self.remote.load(Ordering::Relaxed)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The host memory to map at [`BASE`], `mode().bytes()` long.
    pub fn host(&self) -> *mut u8 {
        self.ptr
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tracking> {
        self.tracking.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine runs from here on: `written` is its record of written
    /// pages, until what this returns is dropped (before the machine is).
    pub fn attach(&self, written: Written) -> Attached<'_> {
        self.lock().written = Some(written);
        Attached(self)
    }

    /// A new viewer, its picture black; its first update reads the whole
    /// screen.
    pub fn viewer(&self) -> Viewer {
        let pages = self.mode.bytes() as usize / PAGE;
        let mut all = vec![u64::MAX; pages.div_ceil(64)];
        if let (Some(last), n @ 1..) = (all.last_mut(), pages % 64) {
            *last = (1 << n) - 1;
        }
        let mut t = self.lock();
        // A place someone left, or a new one.
        let id = t.pending.iter().position(Vec::is_empty).unwrap_or(t.pending.len());
        if id == t.pending.len() {
            t.pending.push(all);
        } else {
            t.pending[id] = all;
        }
        Viewer { id, picture: vec![0; self.mode.pixels()], own_pointer: false, drawn: None }
    }

    /// The guest's pointer from now on; None: it is in the guest's picture,
    /// if anywhere.
    pub fn set_pointer(&self, pointer: Option<Pointer>) {
        self.lock().pointer = pointer;
    }

    pub fn pointer(&self) -> Option<Pointer> {
        self.lock().pointer.clone()
    }

    /// `viewer` looks no more: nothing is kept for it.
    pub fn leave(&self, viewer: Viewer) {
        self.lock().pending[viewer.id] = Vec::new();
    }

    /// Brings `viewer`'s picture up to date and says where it changed.
    pub fn update(&self, viewer: &mut Viewer) -> Result<Update, String> {
        let (pages, pointer) = {
            let mut t = self.lock();
            let t = &mut *t;
            if let Some(written) = &mut t.written {
                let mut now = vec![0u64; t.pending[viewer.id].len()];
                written(&mut now)?;
                for p in &mut t.pending {
                    p.iter_mut().zip(&now).for_each(|(p, n)| *p |= n);
                }
            }
            let p = &mut t.pending[viewer.id];
            let cleared = vec![0; p.len()];
            (std::mem::replace(p, cleared), t.pointer.clone().filter(|_| !viewer.own_pointer))
        };
        // The record is cleared before the pixels are read: what the guest
        // writes meanwhile is in the next update.
        let width = self.mode.width as usize;
        let mut update = Update::default();
        let mut rows: Vec<Option<(usize, usize)>> = vec![None; self.mode.height as usize];
        // Where the pointer was and is, a pixel is the guest's and the
        // pointer's together.
        let was = std::mem::replace(&mut viewer.drawn, pointer);
        let areas = [&was, &viewer.drawn].map(|p| p.as_ref().map(|p| place(p, self.mode)));
        let pointed = |x: usize, y: usize| {
            let mut all = areas.iter().flatten();
            all.any(|[x0, x1, y0, y1]| (*x0..*x1).contains(&x) && (*y0..*y1).contains(&y))
        };
        for (word, bits) in pages.iter().enumerate() {
            let mut bits = *bits;
            while bits != 0 {
                let page = word * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                update.pages += 1;
                let end = ((page + 1) * PAGE / 4).min(viewer.picture.len());
                let mut from = page * PAGE / 4;
                // Row by row: what is asked of a whole row is not asked of
                // each of its pixels, a million on a full screen.
                while from < end {
                    let (y, x) = (from / width, from % width);
                    let to = end.min((y + 1) * width);
                    let near = areas.iter().flatten().any(|[.., y0, y1]| (*y0..*y1).contains(&y));
                    let mut changed: Option<(usize, usize)> = None;
                    for (n, shown) in viewer.picture[from..to].iter_mut().enumerate() {
                        let now = self.pixel(from + n);
                        if *shown != now && !(near && pointed(x + n, y)) {
                            *shown = now;
                            changed = Some((changed.map_or(x + n, |(a, _)| a), x + n));
                        }
                    }
                    if let Some((c, d)) = changed {
                        rows[y] = Some(rows[y].map_or((c, d), |(a, b)| (a.min(c), b.max(d))));
                    }
                    from = to;
                }
            }
        }
        if update.pages > 0 || was != viewer.drawn {
            for [x0, x1, y0, y1] in areas.into_iter().flatten() {
                for (y, x) in (y0..y1).flat_map(|y| (x0..x1).map(move |x| (y, x))) {
                    let mut now = self.pixel(y * width + x);
                    if let Some((shape, px, py)) = &viewer.drawn {
                        let at = |n: usize, hot: u32, p: u32| (n as u32 + hot).wrapping_sub(p);
                        let (sx, sy) = (at(x, shape.hot.0, *px), at(y, shape.hot.1, *py));
                        now = pointer::over(now, shape.pixel(sx, sy));
                    }
                    let shown = &mut viewer.picture[y * width + x];
                    if std::mem::replace(shown, now) != now {
                        rows[y] = Some(rows[y].map_or((x, x), |(a, b)| (a.min(x), b.max(x))));
                    }
                }
            }
        }
        update.rects = rects(&rows);
        Ok(update)
    }

    /// Pixel `i`, counted along the rows, without its unused byte.
    fn pixel(&self, i: usize) -> u32 {
        assert!(i < self.mode.pixels());
        // SAFETY: inside the framebuffer (`new` checked its length); the
        // guest may be writing it, hence volatile. Both allocations used
        // (whole pages, a test's bytes) may differ in alignment.
        let b = unsafe { self.ptr.add(i * 4).cast::<[u8; 4]>().read_volatile() };
        u32::from_le_bytes(b) & 0x00ff_ffff
    }
}

/// Consecutive changed rows as one rectangle, as wide as all of them need.
fn rects(rows: &[Option<(usize, usize)>]) -> Vec<Rect> {
    let mut out = Vec::new();
    let mut open: Option<(usize, usize, usize)> = None;
    for (y, row) in rows.iter().chain([&None]).enumerate() {
        open = match (open, *row) {
            (None, None) => None,
            (None, Some((a, b))) => Some((y, a, b)),
            (Some((top, a, b)), Some((c, d))) => Some((top, a.min(c), b.max(d))),
            (Some((top, a, b)), None) => {
                out.push(Rect {
                    x: a as u32,
                    y: top as u32,
                    width: (b - a + 1) as u32,
                    height: (y - top) as u32,
                });
                None
            }
        };
    }
    out
}

/// `viewer`'s picture as a binary PPM (P6), as QEMU's `screendump` writes.
pub fn ppm(mode: Mode, viewer: &Viewer) -> Vec<u8> {
    let mut out = format!("P6\n{} {}\n255\n", mode.width, mode.height).into_bytes();
    out.extend(viewer.picture.iter().flat_map(|p| [(p >> 16) as u8, (p >> 8) as u8, *p as u8]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODE: Mode = Mode { width: 1280, height: 800 };

    /// The middle one of many waits, which a busy machine does not move:
    /// a wait that ends on Windows' clock tick takes 15.6 ms or 31.
    #[test]
    fn looks_are_not_tied_to_the_clock_tick() {
        let middle = |show: bool| {
            let mut pace = Pace::default();
            let mut took: Vec<_> = (0..41)
                .map(|_| {
                    let began = Instant::now();
                    if show {
                        // Half of the time went to the picture.
                        pace.show(began - PICTURE / 2);
                    }
                    pace.rest();
                    began.elapsed()
                })
                .collect();
            took.sort();
            took[20]
        };
        let (quiet, moving) = (middle(false), middle(true));
        assert!(quiet >= LOOK && quiet < Duration::from_millis(10), "{quiet:?}");
        assert!(moving >= PICTURE / 2 && moving < Duration::from_millis(15), "{moving:?}");
    }

    /// A screen whose "hypervisor" records the pages `put` writes.
    struct Fake {
        screen: Screen,
        written: Arc<Mutex<Vec<u64>>>,
    }

    impl Fake {
        fn new() -> Fake {
            let bytes = vec![0u8; MODE.bytes() as usize];
            let screen = Screen::new(MODE, Box::new(bytes)).unwrap();
            Fake { screen, written: Arc::new(Mutex::new(vec![0; 16])) }
        }

        fn run(&self) -> Attached<'_> {
            let w = self.written.clone();
            self.screen.attach(Box::new(move |out| {
                let mut w = w.lock().unwrap();
                out.copy_from_slice(&w);
                w.fill(0);
                Ok(())
            }))
        }

        fn put(&self, x: usize, y: usize, rgb: u32) {
            let at = (y * 1280 + x) * 4;
            // SAFETY: inside the screen's bytes; one thread.
            unsafe { self.screen.host().add(at).cast::<[u8; 4]>().write(rgb.to_le_bytes()) };
            self.written.lock().unwrap()[at / PAGE / 64] |= 1 << (at / PAGE % 64);
        }
    }

    #[test]
    fn modes() {
        assert_eq!(Mode::parse("1280x800"), Ok(MODE));
        assert_eq!((MODE.pitch(), MODE.bytes()), (5120, 4_096_000));
        for bad in ["", "1280", "0x800", "1280x99999", "1280x800x2", "ax b"] {
            assert!(Mode::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_static_screen_is_not_read() {
        let f = Fake::new();
        let _on = f.run();
        let mut v = f.screen.viewer();
        // The first update reads everything; the screen is still black.
        assert_eq!(f.screen.update(&mut v), Ok(Update { pages: 1000, rects: vec![] }));
        assert_eq!(f.screen.update(&mut v), Ok(Update::default()));
    }

    #[test]
    fn only_what_changed() {
        let f = Fake::new();
        let _on = f.run();
        let mut v = f.screen.viewer();
        f.screen.update(&mut v).unwrap();
        f.put(10, 20, 0xffaa_bbcc);
        f.put(14, 21, 1);
        f.put(1279, 799, 2);
        let u = f.screen.update(&mut v).unwrap();
        assert_eq!(
            u.rects,
            [
                Rect { x: 10, y: 20, width: 5, height: 2 },
                Rect { x: 1279, y: 799, width: 1, height: 1 }
            ]
        );
        assert!(u.pages <= 3, "{u:?}");
        assert_eq!(v.picture[20 * 1280 + 10], 0xaa_bbcc);
        // Written again with what it holds: a page, but no change.
        f.put(10, 20, 0x00aa_bbcc);
        assert_eq!(f.screen.update(&mut v), Ok(Update { pages: 1, rects: vec![] }));
    }

    #[test]
    fn the_pointer_is_drawn_for_whoever_has_none() {
        let f = Fake::new();
        let _on = f.run();
        let (mut other, mut hand) = (f.screen.viewer(), f.screen.viewer());
        hand.own_pointer = true;
        f.put(10, 10, 0x0000_00ff);
        f.screen.update(&mut other).unwrap();
        f.screen.update(&mut hand).unwrap();
        let shape = Arc::new(Shape {
            width: 2,
            height: 2,
            hot: (1, 0),
            pixels: vec![0xffff_ffff, 0xff00_ff00, 0, 0x8000_0000],
        });
        let point = |x, y| f.screen.set_pointer(Some((shape.clone(), x, y)));
        let rect = |x, y, width, height| Rect { x, y, width, height };
        point(10, 10);
        let u = f.screen.update(&mut other).unwrap();
        assert_eq!((u.pages, u.rects), (0, vec![rect(9, 10, 2, 1)]));
        assert_eq!(other.picture[10 * 1280 + 9..][..2], [0xff_ffff, 0xff00]);
        assert_eq!(f.screen.update(&mut hand), Ok(Update::default()));
        // Still: nothing, though the page under it is written anew.
        assert_eq!(f.screen.update(&mut other), Ok(Update::default()));
        f.put(10, 10, 0x0000_00ff);
        assert_eq!(f.screen.update(&mut other).unwrap().rects, []);
        // What changes under it shows once it has gone, half of it before.
        f.put(10, 11, 0x0000_0064);
        assert_eq!(f.screen.update(&mut other).unwrap().rects, [rect(10, 11, 1, 1)]);
        assert_eq!(other.picture[11 * 1280 + 10], 0x31);
        point(1279, 799);
        assert_eq!(
            f.screen.update(&mut other).unwrap().rects,
            [rect(9, 10, 2, 2), rect(1278, 799, 2, 1)]
        );
        assert_eq!(other.picture[10 * 1280 + 9..][..2], [0, 0xff]);
        // At the left edge part of it is outside.
        point(0, 0);
        f.screen.update(&mut other).unwrap();
        assert_eq!(other.picture[..2], [0xff00, 0]);
        // The pointer comes to this viewer's own hand: gone from the picture.
        other.own_pointer = true;
        f.screen.update(&mut other).unwrap();
        f.screen.update(&mut hand).unwrap();
        assert!(other.picture == hand.picture);
    }

    #[test]
    fn every_viewer_sees_every_change() {
        let f = Fake::new();
        let _on = f.run();
        let (mut a, mut b) = (f.screen.viewer(), f.screen.viewer());
        f.screen.update(&mut a).unwrap();
        f.screen.update(&mut b).unwrap();
        f.put(5, 5, 7);
        let want = vec![Rect { x: 5, y: 5, width: 1, height: 1 }];
        assert_eq!(f.screen.update(&mut a).unwrap().rects, want);
        assert_eq!(f.screen.update(&mut b).unwrap().rects, want);
        assert_eq!(a.picture, b.picture);
    }

    #[test]
    fn who_leaves_makes_room() {
        let f = Fake::new();
        let _runs = f.run();
        let (a, mut b) = (f.screen.viewer(), f.screen.viewer());
        let left = a.id;
        f.screen.leave(a);
        f.put(1, 1, 0x0000_00ff);
        assert_eq!(f.screen.update(&mut b).unwrap().rects.len(), 1);
        // Whoever takes the place starts anew.
        let mut c = f.screen.viewer();
        assert_eq!(c.id, left);
        assert!(f.screen.update(&mut c).unwrap().pages > 1);
        assert_eq!(c.picture, b.picture);
    }

    #[test]
    fn the_record_ends_with_the_machine() {
        let f = Fake::new();
        let mut v = f.screen.viewer();
        drop(f.run());
        f.screen.update(&mut v).unwrap();
        f.put(1, 1, 1);
        assert_eq!(f.screen.update(&mut v), Ok(Update::default()));
        assert!(f.screen.lock().written.is_none());
    }

    #[test]
    fn pictures() {
        let f = Fake::new();
        f.put(1, 0, 0x0102_0304);
        let mut v = f.screen.viewer();
        f.screen.update(&mut v).unwrap();
        let p = ppm(MODE, &v);
        assert!(p.starts_with(b"P6\n1280 800\n255\n\0\0\0\x02\x03\x04\0"));
        assert_eq!(p.len(), 16 + 1280 * 800 * 3);
    }
}
