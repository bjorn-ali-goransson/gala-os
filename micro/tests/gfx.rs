//! Drawing on tiles, against the same on plain arrays of pixels, and as the
//! monitor gets it.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
#[path = "common/shot.rs"]
mod shot;

use common::Rng;
use gala_micro::font::FACES;
use gala_micro::gfx::{Gfx, PAGES, Painter, Rect, Style};
use gala_micro::picture::Picture;
use gala_micro::vt::Screen;
use shot::Tiles;

const ALL: Rect = Rect::new(-0x7fff, -0x7fff, 0x7fff, 0x7fff);

/// A point as figures take them.
fn short(&(x, y): &(i32, i32)) -> (i16, i16) {
    (x as i16, y as i16)
}

/// Draws with as many pages as `room` says.
struct Desk {
    gfx: Gfx<'static>,
    screen: &'static Screen,
    tiles: Tiles,
    room: usize,
}

impl Desk {
    fn new(room: usize) -> Self {
        let screen: &'static Screen = Box::leak(Box::new(Screen::new()));
        let mut gfx = Gfx::new();
        gfx.open(screen);
        Desk { gfx, screen, tiles: Tiles::default(), room }
    }

    fn draw<R>(&mut self, f: impl FnOnce(&mut Painter<'_, 'static>) -> R) -> R {
        let (tiles, room) = (&mut self.tiles, self.room);
        let mut more = || (tiles.0.len() < room).then(|| tiles.page());
        f(&mut Painter { gfx: &mut self.gfx, more: &mut more })
    }

    fn pixels(&self, surface: usize) -> Vec<u8> {
        let (w, h) = self.gfx.size(surface).unwrap();
        let at = |n: i32| self.gfx.pixel(surface, n % w, n / w).unwrap();
        (0..w * h).map(at).collect()
    }

    /// What the monitor shows is what the kernel thinks it does.
    fn shown(&self) -> Vec<u16> {
        let shot = shot::shot(self.screen, &self.tiles.0);
        for (n, &c) in self.pixels(0).iter().enumerate() {
            let c = self.gfx.colorref(c);
            let c = (c & 15) << 8 | (c >> 8 & 15) << 4 | (c >> 16 & 15);
            assert_eq!(u32::from(shot[n]), c, "pixel {}, {}", n % 640, n / 640);
        }
        shot
    }
}

/// The same drawing on arrays.
struct Plain {
    size: (i32, i32),
    pixels: Vec<u8>,
}

impl Plain {
    fn new(size: (i32, i32)) -> Self {
        Plain { size, pixels: vec![0; (size.0 * size.1) as usize] }
    }

    fn at(&mut self, x: i32, y: i32) -> Option<&mut u8> {
        let (w, h) = self.size;
        let inside = (0..w).contains(&x) && (0..h).contains(&y);
        inside.then(|| &mut self.pixels[(y * w + x) as usize])
    }

    fn put(&mut self, clip: Rect, x: i32, y: i32, colour: u8) {
        let seen = (clip.left..clip.right).contains(&x) && (clip.top..clip.bottom).contains(&y);
        if seen && let Some(p) = self.at(x, y) {
            *p = colour;
        }
    }
}

fn rect(rng: &mut Rng, w: i32, h: i32) -> Rect {
    let mut one = |most: i32, grid: i32| {
        let v = rng.below((most + 80) as u64) as i32 - 40;
        if rng.below(3) == 0 { v / grid * grid } else { v }
    };
    let (x, y, x2, y2) = (one(w, 8), one(h, 16), one(w, 8), one(h, 16));
    Rect::new(x.min(x2), y.min(y2), x.max(x2), y.max(y2))
}

#[test]
fn tiles_show_what_plain_pixels_do() {
    let mut rng = Rng::new(7);
    let mut desk = Desk::new(PAGES);
    let sizes = [(640, 464), (300, 200), (41, 33)];
    for (n, &(w, h)) in sizes.iter().enumerate().skip(1) {
        assert_eq!(desk.gfx.bitmap(w, h), Some(n));
    }
    let mut plain = sizes.map(Plain::new);
    for step in 0..3000 {
        let s = rng.below(3) as usize;
        let (w, h) = sizes[s];
        let clip = if rng.below(3) == 0 { rect(&mut rng, w, h) } else { ALL };
        let area = desk.gfx.area(s, clip).unwrap();
        let r = rect(&mut rng, w, h);
        let colour = rng.below(16) as u8;
        match rng.below(3) {
            0 => {
                desk.draw(|p| p.fill(&area, r, colour));
                for y in r.top..r.bottom {
                    (r.left..r.right).for_each(|x| plain[s].put(clip, x, y, colour));
                }
            }
            1 => {
                let from = rng.below(3) as usize;
                let (dx, dy) = match rng.below(3) {
                    0 => (0, 0),
                    1 => (8 * rng.below(9) as i32 - 32, 16 * rng.below(5) as i32 - 32),
                    _ => (rng.below(99) as i32 - 50, rng.below(99) as i32 - 50),
                };
                desk.draw(|p| p.blit(&area, r, from, (r.left + dx, r.top + dy)));
                let mut source = Plain { size: sizes[from], pixels: plain[from].pixels.clone() };
                for y in r.top..r.bottom {
                    for x in r.left..r.right {
                        if let Some(&mut c) = source.at(x + dx, y + dy) {
                            plain[s].put(clip, x, y, c);
                        }
                    }
                }
            }
            _ => {
                let face = &FACES[rng.below(5) as usize];
                let text = [rng.below(300) as u16, 0x20, 0x41 + rng.below(50) as u16];
                let bg = (rng.below(2) == 0).then(|| rng.below(16) as u8);
                desk.draw(|p| {
                    p.text(&area, (r.left, r.top), (face, false), (colour, bg), &text);
                });
                // The face at 8 by 16 has more characters where cells line up.
                let known = |c: u16| (0x20..0x7f).contains(&c);
                if face.width == 8 && !known(text[0]) {
                    plain[s].pixels = desk.pixels(s);
                    continue;
                }
                for (n, &c) in text.iter().enumerate() {
                    for y in 0..face.height {
                        for x in 0..face.width {
                            let (px, py) = (n * face.width + x, r.top + y as i32);
                            let on = face.row(c, y) >> (31 - x) & 1 != 0;
                            if let Some(c) = if on { Some(colour) } else { bg } {
                                plain[s].put(clip, r.left + px as i32, py, c);
                            }
                        }
                    }
                }
            }
        }
        if step % 25 == 0 {
            assert_eq!(desk.gfx.consistent(), Ok(()), "step {step}");
            for (n, plain) in plain.iter().enumerate() {
                assert!(desk.pixels(n) == plain.pixels, "surface {n} at step {step}");
            }
            desk.shown();
        }
    }
    assert_eq!(desk.gfx.refused, 0);
    assert!(desk.gfx.free(1) && desk.gfx.free(2) && !desk.gfx.free(2));
    let area = desk.gfx.area(0, ALL).unwrap();
    desk.draw(|p| p.fill(&area, ALL, 3));
    assert_eq!((desk.gfx.live(), desk.gfx.consistent()), (0, Ok(())));
}

/// A figure drawn through two clips is the figure.
#[test]
fn shapes_do_not_depend_on_the_clip() {
    let mut rng = Rng::new(3);
    for _ in 0..300 {
        let (mut whole, mut parts) = (Desk::new(PAGES), Desk::new(PAGES));
        let r = rect(&mut rng, 200, 200);
        let some = |rng: &mut Rng| (rng.below(3) != 0).then(|| 2 + rng.below(14) as u8);
        let style =
            Style { fill: some(&mut rng), line: some(&mut rng), width: rng.below(9) as i32 };
        let points: Vec<(i32, i32)> =
            (0..rng.below(8)).map(|_| rect(&mut rng, 200, 200)).map(|r| (r.left, r.top)).collect();
        let kind = rng.below(4);
        let figure = |p: &mut Painter<'_, 'static>, clip| {
            let a = p.gfx.area(0, clip).unwrap();
            match kind {
                0 => p.rectangle(&a, r, style),
                1 => p.ellipse(&a, r, style),
                2 => p.polygon(&a, &points.iter().map(short).collect::<Vec<_>>(), style),
                _ => p.lines(
                    &a,
                    &points.iter().map(short).collect::<Vec<_>>(),
                    false,
                    5,
                    style.width,
                ),
            }
        };
        whole.draw(|p| figure(p, ALL));
        let (x, y) = (rng.below(200) as i32, rng.below(200) as i32);
        for clip in [Rect { bottom: y, ..ALL }, Rect { top: y, right: x, ..ALL }] {
            parts.draw(|p| figure(p, clip));
        }
        parts.draw(|p| figure(p, Rect { top: y, left: x, ..ALL }));
        assert!(whole.pixels(0) == parts.pixels(0), "{kind}: {r:?} {points:?}");
        assert_eq!(parts.gfx.consistent(), Ok(()));
    }
}

fn row(desk: &Desk, y: i32, x: std::ops::Range<i32>) -> String {
    x.map(|x| if desk.gfx.pixel(0, x, y) == Some(0) { '.' } else { '#' }).collect()
}

/// What GDI documents of its figures' edges.
#[test]
fn edges_are_gdis() {
    let mut desk = Desk::new(4);
    let a = desk.gfx.area(0, ALL).unwrap();
    let inside = Style { fill: Some(1), line: None, width: 0 };
    let line = Style { fill: None, line: Some(1), width: 1 };
    // "excludes the bottom and right edges"
    desk.draw(|p| p.rectangle(&a, Rect::new(2, 2, 6, 5), line));
    let rows: Vec<String> = (1..6).map(|y| row(&desk, y, 0..8)).collect();
    assert_eq!(rows, ["........", "..####..", "..#..#..", "..####..", "........"]);
    // A line does not have its last point.
    desk.draw(|p| p.lines(&a, &[(10, 2), (15, 2)], false, 1, 1));
    assert_eq!(row(&desk, 2, 8..18), "..#####...");
    // A square polygon without a pen is that square's inside.
    desk.draw(|p| p.polygon(&a, &[(20, 1), (24, 1), (24, 4), (20, 4)], inside));
    let rows: Vec<String> = (0..5).map(|y| row(&desk, y, 18..26)).collect();
    assert_eq!(rows, ["........", "..####..", "..####..", "..####..", "........"]);
    // An ellipse touches all four sides and is symmetrical.
    desk.draw(|p| p.ellipse(&a, Rect::new(30, 0, 41, 11), inside));
    let rows: Vec<String> = (0..11).map(|y| row(&desk, y, 30..41)).collect();
    assert!(rows[0].contains('#') && rows[5] == "###########", "{rows:#?}");
    for (n, r) in rows.iter().enumerate() {
        assert_eq!(*r, rows[10 - n]);
        assert_eq!(*r, r.chars().rev().collect::<String>());
    }
}

/// A back buffer costs its window nothing: a blit shares its tiles.
#[test]
fn a_blit_shares_tiles() {
    let mut desk = Desk::new(PAGES);
    let back = desk.gfx.bitmap(640, 400).unwrap();
    let b = desk.gfx.area(back, ALL).unwrap();
    // (Few enough for one page: with more, equal tiles would become one.)
    for n in 0..20 {
        desk.draw(|p| p.fill(&b, Rect::new(n * 6, n * 4, n * 6 + 5, n * 4 + 3), 1));
    }
    let drawn = desk.gfx.live();
    let a = desk.gfx.area(0, ALL).unwrap();
    desk.draw(|p| p.blit(&a, Rect::new(0, 32, 640, 432), back, (0, 0)));
    assert_eq!(desk.gfx.live(), drawn);
    // Drawn on again, one tile becomes two.
    desk.draw(|p| p.fill(&b, Rect::new(1, 1, 3, 2), 0));
    assert_eq!(desk.gfx.live(), drawn + 1);
    assert_eq!(desk.gfx.pixel(0, 1, 33), Some(1));
    assert_eq!(desk.gfx.consistent(), Ok(()));
}

/// Without RAM a figure is left out, and that is counted.
/// A board of equal squares, each drawn by itself: once the tiles there are
/// have run out, equal ones are one, and only then another page is asked for.
#[test]
fn equal_tiles_are_one() {
    let mut desk = Desk::new(3);
    assert_eq!(desk.gfx.bitmap(640, 464), Some(1));
    let mut plain = [Plain::new((640, 464)), Plain::new((640, 464))];
    for round in 0..3 {
        for (s, plain) in plain.iter_mut().enumerate() {
            let area = desk.gfx.area(s, ALL).unwrap();
            for n in 0..20 * 14 {
                let (x, y) = (n % 20 * 32, n / 20 * 32);
                let colour = (2 + (n + round) % 5) as u8;
                desk.draw(|p| p.fill(&area, Rect::new(x, y, x + 31, y + 31), colour));
                desk.draw(|p| p.fill(&area, Rect::new(x + 5, y + 3, x + 9, y + 20), 1));
                for (dx, dy) in (0..31 * 31).map(|n| (n % 31, n / 31)) {
                    let inner = (5..9).contains(&dx) && (3..20).contains(&dy);
                    let c = if inner { 1 } else { colour };
                    plain.put(ALL, x + dx, y + dy, c);
                }
            }
            desk.gfx.consistent().unwrap();
            let bad = desk.pixels(s).iter().zip(&plain.pixels).position(|(a, b)| a != b);
            let said = (desk.gfx.refused, desk.gfx.live(), desk.gfx.joined);
            assert_eq!(bad, None, "round {round}, surface {s}, {said:?}");
        }
    }
    desk.shown();
    // 1,120 tiles and more a surface, of a few dozen kinds, and 76 that say
    // where the bitmap's are.
    assert_eq!((desk.gfx.refused, desk.tiles.0.len()), (0, 3));
}

#[test]
fn no_ram_is_no_harm() {
    for room in 0..3 {
        let mut desk = Desk::new(room);
        let mut rng = Rng::new(11);
        let back = desk.gfx.bitmap(640, 464).unwrap();
        for _ in 0..400 {
            let s = if rng.below(2) == 0 { back } else { 0 };
            let a = desk.gfx.area(s, ALL).unwrap();
            let r = rect(&mut rng, 640, 464);
            let style = Style { fill: Some(rng.below(16) as u8), line: Some(1), width: 2 };
            desk.draw(|p| match rng.below(3) {
                0 => p.ellipse(&a, r, style),
                1 => p.blit(&a, r, back, (r.left, r.top)),
                _ => p.fill(&a, r, 0),
            });
        }
        assert!(desk.gfx.refused > 0);
        assert_eq!(desk.gfx.consistent(), Ok(()), "{room} pages");
        desk.shown();
    }
}

/// The furthest coordinates there are end soon and touch nothing else.
#[test]
fn far_coordinates_are_harmless() {
    let mut desk = Desk::new(PAGES);
    let far = [-0x7fff, -1, 0, 1, 100, 639, 0x7fff];
    let mut rng = Rng::new(5);
    let mut pick = || far[rng.below(7) as usize];
    for n in 0..400 {
        let r = Rect::new(pick(), pick(), pick(), pick());
        let a = desk.gfx.area(0, Rect::new(pick(), pick(), pick(), pick())).unwrap();
        let style = Style { fill: Some(2), line: Some(1), width: pick() };
        desk.draw(|p| match n % 6 {
            0 => p.ellipse(&a, r, style),
            1 => p.rectangle(&a, r, style),
            2 => p.polygon(
                &a,
                &[(r.left, r.top), (r.right, r.bottom), (r.top, r.left)].map(|p| short(&p)),
                style,
            ),
            3 => p.lines(
                &a,
                &[(r.left, r.top), (r.right, r.bottom)].map(|p| short(&p)),
                true,
                1,
                style.width,
            ),
            4 => p.blit(&a, r, 0, (r.bottom, r.right)),
            _ => p.text(&a, (r.left, r.top), (&FACES[4], true), (1, Some(0)), &[0xffff; 9]),
        });
    }
    assert_eq!(desk.gfx.consistent(), Ok(()));
    assert!(desk.gfx.area(1, ALL).is_none() && desk.gfx.area(usize::MAX, ALL).is_none());
    assert!(desk.gfx.pixel(0, -1, 0).is_none() && !desk.gfx.free(0) && !desk.gfx.free(99));
    for (w, h) in [(0, 1), (-1, 5), (1, 0x10000), (0x7fff, 0x7fff)] {
        assert_eq!(desk.gfx.bitmap(w, h), None);
    }
}

/// More colours than there are: the nearest.
#[test]
fn colours_run_out_gently() {
    let mut desk = Desk::new(1);
    assert_eq!([0, 0xff_ffff, 0xff].map(|c| desk.gfx.colour(c)), [0, 1, 2]);
    assert_eq!(desk.gfx.colorref(2), 0xff);
    for n in 0..13 {
        assert_eq!(desk.gfx.colour(0x11_0000 * (n + 1)), 3 + n as u8);
    }
    assert_eq!(desk.gfx.colour(0xfe), 2, "the same in twelve bits");
    assert_eq!(desk.gfx.colour(0x22_00ff), 2);
    assert_eq!(desk.gfx.colour(0xf0_f0f0), 1);
}

/// The status bar and the pointer are the monitor's alone.
#[test]
fn the_pointer_and_the_bar_show() {
    let mut desk = Desk::new(4);
    let p = Picture::of(desk.screen).unwrap();
    let grey = desk.gfx.colour(0xc0_c0c0);
    let a = desk.gfx.area(0, ALL).unwrap();
    desk.draw(|p| p.fill(&a, ALL, grey));
    p.status(" FREE RAM");
    let before = desk.shown();
    p.point(Some((100, 50)));
    let after = shot::shot(desk.screen, &desk.tiles.0);
    assert_eq!((before[50 * 640 + 100], after[50 * 640 + 100]), (0xbbb, 0));
    assert_eq!(after[53 * 640 + 101], 0xfff);
    // At the edge the rest of it is cut off.
    p.point(Some((639, 463)));
    assert_eq!(shot::shot(desk.screen, &desk.tiles.0)[463 * 640 + 639], 0);
    p.point(None);
    assert!(shot::shot(desk.screen, &desk.tiles.0) == before);
    assert_eq!(before[479 * 640], 0xfff);
}
