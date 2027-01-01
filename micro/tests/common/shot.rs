//! The monitor's picture as the second processor draws it, line by line,
//! and as a PNG file for a look.
#![allow(dead_code)]

use gala_micro::dvi::{self, HEAD, Send};
use gala_micro::gfx::TilePage;
use gala_micro::vt::Screen;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Pages for tiles, as a board gives them.
#[derive(Default)]
pub struct Tiles(pub Vec<&'static TilePage>);

impl Tiles {
    pub fn page(&mut self) -> &'static TilePage {
        // Not empty: a page's bytes are the program's before.
        let page = Box::leak(Box::new([const { AtomicU32::new(0xdead_beef) }; 1024]));
        self.0.push(page);
        page
    }
}

/// 640 by 480 pixels of 12 bits.
pub fn shot(screen: &Screen, tiles: &[&TilePage]) -> Vec<u16> {
    let line = dvi::line();
    // As they are in a board's memory: the first page given is the last.
    let words = tiles.iter().rev().flat_map(|page| page.iter());
    let memory: Vec<_> = words.map(|w| AtomicU32::new(w.load(Relaxed))).collect();
    let mut out = Vec::new();
    let first = dvi::LINES - dvi::HEIGHT;
    for y in 0..dvi::HEIGHT {
        let Send::Picture(row) = dvi::send(first + y, true) else { panic!("line {y}") };
        assert_eq!(row, y);
        dvi::draw_picture(screen, row, &line, &memory);
        for word in &line[HEAD..] {
            let word = word.load(Relaxed);
            out.extend([word as u16, (word >> 16) as u16]);
        }
    }
    out
}

/// A PNG file of it (the deflate blocks are stored ones).
pub fn png(pixels: &[u16], path: &str) {
    std::fs::write(path, gala_micro_png(pixels)).unwrap();
}

pub fn gala_micro_png(pixels: &[u16]) -> Vec<u8> {
    let mut raw = Vec::new();
    for row in pixels.chunks(dvi::WIDTH) {
        raw.push(0);
        for p in row {
            raw.extend([8, 4, 0].map(|s| (p >> s & 15) as u8 * 0x11));
        }
    }
    let mut data = vec![0x78, 1];
    let mut parts = raw.chunks(0xffff).peekable();
    while let Some(part) = parts.next() {
        data.push(parts.peek().is_none().into());
        data.extend((part.len() as u16).to_le_bytes());
        data.extend((!(part.len() as u16)).to_le_bytes());
        data.extend(part);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in &raw {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    data.extend((b << 16 | a).to_be_bytes());
    let crc = |bytes: &[u8]| {
        !bytes.iter().fold(!0u32, |c, &b| {
            (0..8).fold(
                c ^ u32::from(b),
                |c, _| if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 },
            )
        })
    };
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], data: &[u8]| {
        out.extend((data.len() as u32).to_be_bytes());
        let body = [kind, data].concat();
        out.extend(&body);
        out.extend(crc(&body).to_be_bytes());
    };
    let size = [640u32.to_be_bytes(), 480u32.to_be_bytes()].concat();
    chunk(b"IHDR", &[&size[..], &[8, 2, 0, 0, 0]].concat());
    chunk(b"IDAT", &data);
    chunk(b"IEND", &[]);
    out
}
