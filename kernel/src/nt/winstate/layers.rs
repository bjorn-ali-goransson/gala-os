//! Composition layers (DirectComposition; ARCHITECTURE "Composition
//! layers"): pictures a program keeps over (or under) what is painted
//! into a window, blended by the desktop. A layer belongs to a window of
//! the registry (an HWND, often a child, whose program may be another
//! than the top-level window's: Chromium's GPU process) and shows in the
//! top-level window that HWND is in now, at its client area, so it is
//! kept here until its window goes, shown or not.
//!
//! A top-level window with a layer keeps two pictures: `base`, what its
//! program painted, and `client`, that with the layers blended in, which
//! is what everything that composes or reads the desktop goes on reading.
//! Painting under a layer therefore changes nothing the layer covers, and
//! a layer that goes gives back what was painted. Without layers `base`
//! is not there and `client` is the program's.

use super::{MAX_SIDE, NotCarried, Rect, State, Window, copy};
use crate::mm::heap::TryVec;
use crate::nt::status::NtStatus;
use alloc::vec::Vec;

/// Which layer of a window: DirectComposition keeps one above the
/// window's children and one below them. Everything a window's tree
/// paints is one picture here, so both are above it, the lower first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Below,
    Above,
}

/// Where a layer shows: the top-level window's id on the screen, the
/// place of the layer's first pixel and the part it may cover, both from
/// that window's outer corner.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub window: u32,
    pub x: i64,
    pub y: i64,
    pub clip: Rect,
}

/// One window's picture: `w` x `h` premultiplied 0xAARRGGBB pixels.
pub struct Layer {
    pub hwnd: u64,
    owner: u64,
    level: Level,
    w: u32,
    h: u32,
    pixels: Vec<u32>,
    place: Option<Place>,
}

/// A part of a picture on its way in: `r` of a `w` x `h` layer, its
/// pixels as little-endian bytes in rows `stride` bytes apart.
pub struct Part<'a> {
    pub w: u32,
    pub h: u32,
    pub r: Rect,
    pub bytes: &'a [u8],
    pub stride: usize,
}

/// `src` over `dst`, both premultiplied 0xAARRGGBB (the result's fourth
/// byte means nothing when `dst`'s does not).
pub fn over(src: u32, dst: u32) -> u32 {
    let keep = 255 - (src >> 24);
    let scale = |v: u32| {
        // Two channels at once, each v * keep / 255 rounded.
        let t = v * keep + 0x0080_0080;
        ((t + ((t >> 8) & 0x00ff_00ff)) >> 8) & 0x00ff_00ff
    };
    let rb = (src & 0x00ff_00ff) + scale(dst & 0x00ff_00ff);
    let ag = ((src >> 8) & 0x00ff_00ff) + scale((dst >> 8) & 0x00ff_00ff);
    // A colour above its alpha (not premultiplied) must not carry over.
    let low = |v: u32| (v & 0xffff).min(255);
    (low(ag >> 16) << 24) | (low(rb >> 16) << 16) | (low(ag) << 8) | low(rb)
}

impl<X> Window<X> {
    /// What the window's program painted last, where it is written.
    pub(super) fn painted(&mut self) -> &mut Vec<u32> {
        self.base.as_mut().unwrap_or(&mut self.client)
    }

    /// Blends `area` (client coordinates) of `client` again from `base`
    /// and the window's layers.
    pub(super) fn blend(&mut self, layers: &[Layer], area: Rect) {
        let size = self.client_size();
        let frame = self.frame();
        let Some(base) = &self.base else { return };
        let ((cw, ch), (b, top)) = (size, frame);
        let Some(area) = area.clip(cw.into(), ch.into()) else { return };
        let row = |y: i64, x: i64| (y * i64::from(cw) + x) as usize;
        for y in area.y..area.y + area.h {
            let (from, to) = (row(y, area.x), row(y, area.x + area.w));
            let (Some(out), Some(under)) = (self.client.get_mut(from..to), base.get(from..to))
            else {
                return;
            };
            out.copy_from_slice(under);
        }
        for level in [Level::Below, Level::Above] {
            for l in layers.iter().filter(|l| l.level == level) {
                let Some(p) = l.place.filter(|p| p.window == self.id) else { continue };
                let (x, y) = (p.x - i64::from(b), p.y - i64::from(top));
                let picture = Rect { x, y, w: l.w.into(), h: l.h.into() };
                let Some(r) = picture
                    .intersect(p.clip.offset(-i64::from(b), -i64::from(top)))
                    .and_then(|r| r.intersect(area))
                else {
                    continue;
                };
                for line in r.y..r.y + r.h {
                    let at = ((line - y) * i64::from(l.w) + (r.x - x)) as usize;
                    let (from, n) = (row(line, r.x), r.w as usize);
                    let (Some(src), Some(dst)) =
                        (l.pixels.get(at..at + n), self.client.get_mut(from..from + n))
                    else {
                        return;
                    };
                    // Most rows are opaque from end to end: a copy.
                    if src.iter().fold(u32::MAX, |a, p| a & p) >> 24 == 255 {
                        dst.copy_from_slice(src);
                        continue;
                    }
                    for (d, &s) in dst.iter_mut().zip(src) {
                        *d = match s >> 24 {
                            255 => s,
                            0 if s == 0 => *d,
                            _ => over(s, *d),
                        };
                    }
                }
            }
        }
    }
}

impl<X: Default> State<X> {
    /// Whether any window has a layer (most desktops have none).
    pub fn has_layers(&self) -> bool {
        !self.layers.is_empty()
    }

    /// The windows with a layer.
    pub fn layered(&self) -> impl Iterator<Item = u64> + '_ {
        self.layers.iter().map(|l| l.hwnd)
    }

    /// Takes a part of `hwnd`'s picture; a picture of a new size starts
    /// transparent. It shows once the window has a place.
    pub fn compose(
        &mut self,
        hwnd: u64,
        owner: u64,
        level: Level,
        part: &Part<'_>,
    ) -> Result<(), NtStatus> {
        let (w, h, r) = (part.w, part.h, part.r);
        let inside = r.x >= 0
            && r.y >= 0
            && r.w > 0
            && r.h > 0
            && r.x + r.w <= i64::from(w)
            && r.y + r.h <= i64::from(h);
        if w > MAX_SIDE || h > MAX_SIDE || !inside || part.stride < 4 * r.w as usize {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let known = self.layers.iter().position(|l| l.hwnd == hwnd && l.level == level);
        let at = match known {
            Some(i) if (self.layers[i].w, self.layers[i].h) == (w, h) => i,
            _ => {
                let n = w as usize * h as usize;
                let mut pixels = Vec::new();
                pixels.try_reserve_exact(n).map_err(|_| NtStatus::NO_MEMORY)?;
                pixels.resize(n, 0);
                match known {
                    Some(i) => {
                        let l = &mut self.layers[i];
                        (l.w, l.h, l.pixels) = (w, h, pixels);
                        let place = l.place;
                        // What the old size covered and the new does not.
                        self.reblend(place);
                        i
                    }
                    None => {
                        let place = self.layers.iter().find(|l| l.hwnd == hwnd);
                        let place = place.and_then(|l| l.place);
                        self.layers
                            .try_push(Layer { hwnd, owner, level, w, h, pixels, place })
                            .map_err(|_| NtStatus::NO_MEMORY)?;
                        self.layers.len() - 1
                    }
                }
            }
        };
        let l = &mut self.layers[at];
        for y in 0..r.h {
            let from = y as usize * part.stride;
            let to = ((r.y + y) * i64::from(w) + r.x) as usize;
            let (Some(src), Some(dst)) = (
                part.bytes.get(from..from + 4 * r.w as usize),
                l.pixels.get_mut(to..to + r.w as usize),
            ) else {
                return Err(NtStatus::INVALID_PARAMETER);
            };
            for (d, s) in dst.iter_mut().zip(src.chunks_exact(4)) {
                *d = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
            }
        }
        if let Some(p) = l.place {
            self.reblend(Some(Place { clip: covered(p, r), ..p }));
        }
        Ok(())
    }

    /// `hwnd`'s layers show at `place` from now on (None: nowhere).
    pub fn place_layers(&mut self, hwnd: u64, place: Option<Place>) -> Result<(), NtStatus> {
        let place = place.filter(|p| self.windows.iter().any(|w| w.id == p.window));
        let Some(old) = self.layers.iter().find(|l| l.hwnd == hwnd).map(|l| l.place) else {
            return Ok(());
        };
        if old == place {
            return Ok(());
        }
        if let Some(w) = place.and_then(|p| self.windows.iter_mut().find(|w| w.id == p.window))
            && w.base.is_none()
        {
            let mut base = Vec::new();
            base.try_extend_from_slice(&w.client).map_err(|_| NtStatus::NO_MEMORY)?;
            w.base = Some(base);
        }
        for l in self.layers.iter_mut().filter(|l| l.hwnd == hwnd) {
            l.place = place;
        }
        self.reblend(old);
        self.reblend(place);
        Ok(())
    }

    /// The top-level window `id` went: its layers show nowhere until
    /// their windows have a place again.
    pub(super) fn unplace_layers(&mut self, id: u32) {
        for l in self.layers.iter_mut().filter(|l| l.place.is_some_and(|p| p.window == id)) {
            l.place = None;
        }
    }

    /// The layers of the windows `gone` names go, with what they showed.
    pub fn drop_layers(&mut self, gone: impl Fn(u64, u64, Level) -> bool) {
        let mut i = 0;
        while i < self.layers.len() {
            let l = &self.layers[i];
            if gone(l.hwnd, l.owner, l.level) {
                let place = self.layers.remove(i).place;
                self.reblend(place);
            } else {
                i += 1;
            }
        }
    }

    /// Blends the window at `place` again where `place` covers it; one
    /// left without layers has its program's picture back.
    fn reblend(&mut self, place: Option<Place>) {
        let Some(p) = place else { return };
        let State { windows, layers, .. } = self;
        let Some(w) = windows.iter_mut().find(|w| w.id == p.window) else { return };
        let (b, top) = w.frame();
        let area = p.clip.offset(-i64::from(b), -i64::from(top));
        if layers.iter().any(|l| l.place.is_some_and(|q| q.window == p.window)) {
            w.blend(layers, area);
        } else if let Some(painted) = w.base.take() {
            w.client = painted;
        }
        if w.shown() {
            let (cw, ch) = w.client_size();
            if let Some(area) = area.clip(cw.into(), ch.into()) {
                let area = w.client_to_screen(area);
                self.add_damage(area);
            }
        }
    }
}

/// A layer as data (a kernel handover, ARCHITECTURE "Desktops across a
/// handover"): the picture as the program last gave it and where it
/// shows. Pictures are all a layer is in the kernel: dcomp.dll's visuals
/// and surfaces are its process's memory, carried with it.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedLayer {
    pub hwnd: u64,
    pub owner: u64,
    pub level: Level,
    pub w: u32,
    pub h: u32,
    pub pixels: Vec<u32>,
    pub place: Option<Place>,
}

impl Level {
    /// The record's number for it (0 below, 1 above).
    pub fn number(self) -> u32 {
        match self {
            Level::Below => 0,
            Level::Above => 1,
        }
    }

    pub fn from_number(n: u32) -> Option<Level> {
        match n {
            0 => Some(Level::Below),
            1 => Some(Level::Above),
            _ => None,
        }
    }
}

impl<X: Default> State<X> {
    /// The layers as data, and the windows' painted pictures under them
    /// (`base`, by window id): with the blended `client` each window
    /// carries, what a handover needs to go on blending.
    pub(super) fn carry_layers(&self) -> Result<CarriedLayers, NotCarried> {
        let nomem = |_| NotCarried::NoMemory;
        let mut bases = Vec::new();
        for w in &self.windows {
            if let Some(base) = &w.base {
                bases.try_push((w.id, copy(base)?)).map_err(nomem)?;
            }
        }
        let mut layers = Vec::new();
        for l in &self.layers {
            layers
                .try_push(CarriedLayer {
                    hwnd: l.hwnd,
                    owner: l.owner,
                    level: l.level,
                    w: l.w,
                    h: l.h,
                    pixels: copy(&l.pixels)?,
                    place: l.place,
                })
                .map_err(nomem)?;
        }
        Ok(CarriedLayers { bases, layers })
    }

    /// Takes carried layers after `adopt` took the windows: each window's
    /// painted picture back under its (already blended) client, each
    /// layer as it was. STATUS_INVALID_PARAMETER for one that does not
    /// fit (a picture of another size than its window's client area or
    /// its own sides, a base for no window); the state is then left
    /// without layers.
    pub(super) fn adopt_layers(&mut self, c: CarriedLayers) -> Result<(), NtStatus> {
        let bad = NtStatus::INVALID_PARAMETER;
        let mut layers = Vec::new();
        for l in c.layers {
            let fits =
                l.w <= MAX_SIDE && l.h <= MAX_SIDE && l.pixels.len() == l.w as usize * l.h as usize;
            if !fits {
                return Err(bad);
            }
            let CarriedLayer { hwnd, owner, level, w, h, pixels, place } = l;
            // A place in a window that is not here shows nowhere (as
            // `place_layers` keeps it).
            let place = place.filter(|p| self.windows.iter().any(|w| w.id == p.window));
            layers
                .try_push(Layer { hwnd, owner, level, w, h, pixels, place })
                .map_err(|_| NtStatus::NO_MEMORY)?;
        }
        for (id, base) in &c.bases {
            let Some(w) = self.windows.iter().find(|w| w.id == *id) else { return Err(bad) };
            if base.len() != w.client.len() {
                return Err(bad);
            }
        }
        for (id, base) in c.bases {
            if let Some(w) = self.windows.iter_mut().find(|w| w.id == id) {
                w.base = Some(base);
            }
        }
        self.layers = layers;
        Ok(())
    }
}

/// A desktop's composition layers as data (`State::carry_layers`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CarriedLayers {
    /// Each layered window's painted picture (`Window::base`), by id.
    pub bases: Vec<(u32, Vec<u32>)>,
    pub layers: Vec<CarriedLayer>,
}

impl CarriedLayers {
    pub fn is_empty(&self) -> bool {
        self.bases.is_empty() && self.layers.is_empty()
    }
}

/// The part of the window `r` of a layer at `p` covers.
fn covered(p: Place, r: Rect) -> Rect {
    r.offset(p.x, p.y).intersect(p.clip).unwrap_or(Rect { x: 0, y: 0, w: 0, h: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;

    fn state() -> (State<()>, u32) {
        let mut s = State::new(super::super::tests::NONE);
        s.screen = (800, 600);
        let id = s.create(1, 100, 50, 40, 30, &[], super::super::STYLE_POPUP).unwrap();
        s.show(id, 1, true).unwrap();
        let paint = [0x0000_00ff; 40 * 30];
        s.present(id, Rect { x: 0, y: 0, w: 40, h: 30 }, &paint, 40).unwrap();
        s.damage.clear();
        (s, id)
    }

    fn full(w: u32, h: u32) -> Rect {
        Rect { x: 0, y: 0, w: w.into(), h: h.into() }
    }

    fn give(s: &mut State<()>, w: u32, h: u32, r: Rect, pixel: u32) {
        let mut bytes = Vec::new();
        for _ in 0..r.w * r.h {
            bytes.extend(pixel.to_le_bytes());
        }
        let part = Part { w, h, r, bytes: &bytes, stride: 4 * r.w as usize };
        s.compose(7, 2, Level::Above, &part).unwrap();
    }

    fn at(s: &State<()>, id: u32, x: usize, y: usize) -> u32 {
        s.window(id).unwrap().client[y * 40 + x] & 0x00ff_ffff
    }

    #[test]
    fn a_layer_covers_what_is_painted_and_gives_it_back() {
        let (mut s, id) = state();
        give(&mut s, 10, 8, full(10, 8), RED);
        assert_eq!(at(&s, id, 5, 5), 0xff, "no place yet");
        let clip = Rect { x: 4, y: 3, w: 6, h: 8 };
        s.place_layers(7, Some(Place { window: id, x: 4, y: 3, clip })).unwrap();
        assert_eq!((at(&s, id, 4, 3), at(&s, id, 9, 10)), (0xff_0000, 0xff_0000));
        assert_eq!((at(&s, id, 3, 3), at(&s, id, 10, 3), at(&s, id, 4, 11)), (0xff, 0xff, 0xff));
        assert_eq!(s.damage, [Rect { x: 104, y: 53, w: 6, h: 8 }]);
        // Painting under it shows only beside it.
        let green = [0x0000_ff00; 40 * 30];
        s.present(id, full(40, 30), &green, 40).unwrap();
        assert_eq!((at(&s, id, 4, 3), at(&s, id, 20, 3)), (0xff_0000, 0xff00));
        // Half transparent, premultiplied, in one part of it.
        give(&mut s, 10, 8, full(2, 2), 0x8080_0000);
        assert_eq!((at(&s, id, 4, 3), at(&s, id, 6, 3)), (0x80_7f00, 0xff_0000));
        // A new size starts transparent.
        give(&mut s, 9, 8, full(1, 1), RED);
        assert_eq!((at(&s, id, 4, 3), at(&s, id, 5, 3)), (0xff_0000, 0xff00));
        // The window resized: the painting and the layer both stay.
        s.place(id, 1, 100, 50, 40, 20).unwrap();
        assert_eq!((at(&s, id, 4, 3), at(&s, id, 5, 3)), (0xff_0000, 0xff00));
        s.drop_layers(|hwnd, _, _| hwnd == 7);
        assert_eq!(at(&s, id, 4, 3), 0xff00);
        assert!(s.window(id).unwrap().base.is_none() && !s.has_layers());
    }

    /// A window without a picture of its own (Chromium's menus): what its
    /// layer does not hide is not there, in new pixels too.
    #[test]
    fn a_see_through_window_shows_only_its_layer() {
        let (mut s, id) = state();
        let see = super::super::Blend { see_through: true, ..Default::default() };
        s.set_blend(id, 1, see).unwrap();
        assert_eq!(s.damage, [Rect { x: 100, y: 50, w: 40, h: 30 }]);
        give(&mut s, 40, 30, full(20, 30), 0x8080_0000);
        let clip = full(40, 30);
        s.place_layers(7, Some(Place { window: id, x: 0, y: 0, clip })).unwrap();
        let whole = |s: &State<()>, x: i64| s.window(id).unwrap().client_at(x, 5);
        assert_eq!((whole(&s, 5), whole(&s, 30)), (0x8080_0000, 0));
        s.place(id, 1, 100, 50, 60, 30).unwrap();
        assert_eq!((whole(&s, 5), whole(&s, 50)), (0x8080_0000, 0));
        // The pointer stays with it: only a layered window lets it go.
        assert!(!s.window(id).unwrap().lets_through(50, 5));
        // A painted picture under it, its alpha its own.
        s.present(id, full(1, 1), &[0x4000_0040], 1).unwrap();
        assert_eq!(s.window(id).unwrap().client_at(0, 0), 0xa080_0020);
        s.set_blend(id, 1, Default::default()).unwrap();
        assert_eq!(whole(&s, 50), 0xffff_ffff);
        assert!(s.set_blend(id, 2, see).is_err(), "not its owner's");
    }

    #[test]
    fn a_layer_outlives_the_window_it_shows_in_and_goes_with_its_owner() {
        let (mut s, id) = state();
        give(&mut s, 4, 4, full(4, 4), RED);
        let place = Place { window: id, x: 0, y: 0, clip: full(40, 30) };
        s.place_layers(7, Some(place)).unwrap();
        s.destroy(id, 1).unwrap();
        assert!(s.has_layers());
        s.place_layers(7, Some(place)).unwrap();
        assert_eq!(s.layers[0].place, None, "that window is gone");
        s.destroy_owned(2);
        assert!(!s.has_layers());
    }

    /// Across a handover (`carry`, `adopt`): the next kernel's state
    /// shows the same blend, goes on blending over what was painted, and
    /// gives the painting back when the layer goes.
    #[test]
    fn layers_come_through_a_handover() {
        let (mut s, id) = state();
        give(&mut s, 10, 8, full(10, 8), RED);
        let clip = Rect { x: 4, y: 3, w: 6, h: 8 };
        s.place_layers(7, Some(Place { window: id, x: 4, y: 3, clip })).unwrap();
        let c = s.carry().unwrap();
        let mut next = State::<()>::new(super::super::tests::NONE);
        next.adopt(c).unwrap();
        assert!(next.has_layers());
        assert_eq!((at(&next, id, 4, 3), at(&next, id, 3, 3)), (0xff_0000, 0xff));
        // Painting under it shows only beside it.
        let green = [0x0000_ff00; 40 * 30];
        next.present(id, full(40, 30), &green, 40).unwrap();
        assert_eq!((at(&next, id, 4, 3), at(&next, id, 20, 3)), (0xff_0000, 0xff00));
        next.drop_layers(|hwnd, _, _| hwnd == 7);
        assert_eq!(at(&next, id, 4, 3), 0xff00);
        assert!(next.window(id).unwrap().base.is_none() && !next.has_layers());
    }

    /// A carried painted picture of another size than its window's client
    /// area, or for no window, is refused.
    #[test]
    fn a_carried_picture_must_fit_its_window() {
        let (mut s, id) = state();
        give(&mut s, 2, 2, full(2, 2), RED);
        let place = Place { window: id, x: 0, y: 0, clip: full(40, 30) };
        s.place_layers(7, Some(place)).unwrap();
        for bad in [(id, 1), (id + 5, 40 * 30)] {
            let mut c = s.carry().unwrap();
            c.layers.bases = alloc::vec![(bad.0, alloc::vec![0; bad.1])];
            let mut next = State::<()>::new(super::super::tests::NONE);
            assert_eq!(next.adopt(c), Err(NtStatus::INVALID_PARAMETER));
        }
    }

    #[test]
    fn a_part_must_lie_in_its_picture() {
        let (mut s, _) = state();
        for r in [full(0, 1), full(5, 4), Rect { x: -1, y: 0, w: 2, h: 2 }] {
            let part = Part { w: 4, h: 4, r, bytes: &[0; 100], stride: 20 };
            assert_eq!(s.compose(7, 2, Level::Above, &part), Err(NtStatus::INVALID_PARAMETER));
        }
        let part = Part { w: 4, h: 4, r: full(4, 4), bytes: &[0; 60], stride: 16 };
        assert_eq!(s.compose(7, 2, Level::Above, &part), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn blending_rounds_and_never_carries_between_channels() {
        assert_eq!(over(0x0000_0000, 0x0012_3456), 0x0012_3456);
        assert_eq!(over(0x8000_0000, 0xffff_ffff), 0xff7f_7f7f);
        assert_eq!(over(0x8000_0000, 0x8040_4040), 0xc020_2020);
        assert_eq!(over(0x01ff_ffff, 0xffff_ffff), u32::MAX);
    }
}
