//! A changed part of the screen as a PNG, which every browser decodes by
//! itself and off its page's thread. Parts with few colours (text, most
//! windows) carry a palette, a byte a pixel; the rest 24 bits a pixel,
//! each row as its difference to the one above or to the left.

use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
use miniz_oxide::deflate::stream::deflate;
use miniz_oxide::{MZFlush, MZStatus};

use crate::screen::Rect;

/// Deflate's effort: the lowest that looks for repeats further back than a
/// run. More costs more time than it saves on any but the slowest lines.
const EFFORT: i32 = 1;
/// Rows of a part coded together; parts are coded at the same time.
pub const ROWS: u32 = 64;

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xedb8_8320 ^ c >> 1 } else { c >> 1 };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
}
static CRC: [u32; 256] = crc_table();

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend((body.len() as u32).to_be_bytes());
    let from = out.len();
    out.extend(kind);
    out.extend(body);
    let crc = out[from..].iter().fold(u32::MAX, |c, b| CRC[(c as u8 ^ b) as usize] ^ c >> 8);
    out.extend((!crc).to_be_bytes());
}

fn compress(raw: &[u8]) -> Vec<u8> {
    let mut c = CompressorOxide::new(create_comp_flags_from_zip_params(EFFORT, 15, 0));
    let mut out = vec![0; raw.len() / 4 + 256];
    let (mut read, mut written) = (0, 0);
    loop {
        let r = deflate(&mut c, &raw[read..], &mut out[written..], MZFlush::Finish);
        read += r.bytes_consumed;
        written += r.bytes_written;
        if r.status == Ok(MZStatus::StreamEnd) {
            out.truncate(written);
            return out;
        }
        out.resize(out.len() * 2, 0);
    }
}

/// The colours of `r`, if a byte can name each: (colours, a pixel's).
fn palette(rows: &[&[u32]]) -> Option<(Vec<u32>, Vec<u8>)> {
    // Open addressing; 0 is free, else the colour's number + 1.
    let mut slots = [(0u32, 0u16); 1024];
    let mut colours = Vec::new();
    let mut raw = Vec::with_capacity(rows.len() * (rows[0].len() + 1));
    for row in rows {
        raw.push(0);
        let mut last = (!row[0], 0);
        for &p in *row {
            if p != last.0 {
                let mut at = (p.wrapping_mul(0x9e37_79b1) >> 22) as usize;
                let n = loop {
                    match slots[at] {
                        (_, 0) => {
                            if colours.len() == 256 {
                                return None;
                            }
                            colours.push(p);
                            slots[at] = (p, colours.len() as u16);
                            break colours.len() - 1;
                        }
                        (c, n) if c == p => break usize::from(n) - 1,
                        _ => at = (at + 1) % 1024,
                    }
                };
                last = (p, n as u8);
            }
            raw.push(last.1);
        }
    }
    Some((colours, raw))
}

fn rgb(p: u32) -> [u8; 3] {
    [(p >> 16) as u8, (p >> 8) as u8, p as u8]
}

/// 24 bits a pixel, each row filtered by whichever of PNG's Sub and Up
/// leaves less.
fn full(rows: &[&[u32]]) -> Vec<u8> {
    let wide = rows[0].len() * 3;
    let mut raw = Vec::with_capacity(rows.len() * (wide + 1));
    let mut above = vec![0u8; wide];
    let (mut sub, mut up) = (vec![0; wide], vec![0; wide]);
    let weight = |b: &[u8]| b.iter().map(|b| u32::from((*b as i8).unsigned_abs())).sum::<u32>();
    for row in rows {
        let now: Vec<u8> = row.iter().flat_map(|p| rgb(*p)).collect();
        for i in 0..wide {
            up[i] = now[i].wrapping_sub(above[i]);
            sub[i] = now[i].wrapping_sub(if i < 3 { 0 } else { now[i - 3] });
        }
        let (kind, best) = if weight(&up) <= weight(&sub) { (2, &up) } else { (1, &sub) };
        raw.push(kind);
        raw.extend(best);
        above = now;
    }
    raw
}

/// The part `r` of a picture `width` pixels wide.
pub fn png(picture: &[u32], width: usize, r: Rect) -> Vec<u8> {
    let rows: Vec<&[u32]> = (r.y..r.y + r.height)
        .map(|y| &picture[y as usize * width + r.x as usize..][..r.width as usize])
        .collect();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let few = palette(&rows);
    let mut head = [r.width.to_be_bytes(), r.height.to_be_bytes()].concat();
    head.extend([8, if few.is_some() { 3 } else { 2 }, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &head);
    let raw = match few {
        Some((colours, raw)) => {
            let colours: Vec<u8> = colours.into_iter().flat_map(rgb).collect();
            chunk(&mut out, b"PLTE", &colours);
            raw
        }
        None => full(&rows),
    };
    chunk(&mut out, b"IDAT", &compress(&raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

/// `rects` cut into parts of at most `ROWS` rows, each as a PNG, coded on
/// as many threads as there is work for.
pub fn parts(picture: &[u32], width: usize, rects: &[Rect]) -> Vec<(Rect, Vec<u8>)> {
    let cut: Vec<Rect> = rects
        .iter()
        .flat_map(|r| {
            (r.y..r.y + r.height).step_by(ROWS as usize).map(|y| Rect {
                y,
                height: ROWS.min(r.y + r.height - y),
                ..*r
            })
        })
        .collect();
    let pixels: u64 = cut.iter().map(|r| u64::from(r.width) * u64::from(r.height)).sum();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get() / 2).clamp(1, 6);
    let threads = cores.min(1 + (pixels / 40_000) as usize).min(cut.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some(r) = cut.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
            done.push((*r, png(picture, width, *r)));
        }
        done
    };
    std::thread::scope(|s| {
        let others: Vec<_> = (1..threads).map(|_| s.spawn(work)).collect();
        let mut all = work();
        for o in others {
            all.extend(o.join().unwrap_or_default());
        }
        all
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A PNG as `png` writes them, read back: its pixels.
    pub fn read(png: &[u8]) -> (u32, u32, Vec<u32>) {
        let word = |at: usize| u32::from_be_bytes(png[at..at + 4].try_into().unwrap());
        let (mut at, mut size, mut kind, mut colours, mut data) = (8, (0, 0), 0, vec![], vec![]);
        while at < png.len() {
            let len = word(at) as usize;
            let body = &png[at + 8..at + 8 + len];
            match &png[at + 4..at + 8] {
                b"IHDR" => (size, kind) = ((word(at + 8), word(at + 12)), body[9]),
                b"PLTE" => colours = body.to_vec(),
                b"IDAT" => data = miniz_oxide::inflate::decompress_to_vec_zlib(body).unwrap(),
                _ => {}
            }
            at += 12 + len;
        }
        let per = if kind == 3 { 1 } else { 3 };
        let wide = size.0 as usize * per;
        let mut above = vec![0u8; wide];
        let mut pixels = Vec::new();
        for row in data.chunks(wide + 1) {
            let mut now = row[1..].to_vec();
            for i in 0..wide {
                now[i] = now[i].wrapping_add(match row[0] {
                    0 => 0,
                    1 => i.checked_sub(per).map_or(0, |j| now[j]),
                    _ => above[i],
                });
            }
            let join = |b: &[u8]| b.iter().fold(0, |n, b| n << 8 | u32::from(*b));
            pixels.extend(now.chunks(per).map(|p| match p {
                [n] => join(&colours[usize::from(*n) * 3..][..3]),
                p => join(p),
            }));
            above = now;
        }
        (size.0, size.1, pixels)
    }

    #[test]
    fn what_comes_out_went_in() {
        let (width, height) = (200u32, 150u32);
        let few = |x: u32, y: u32| ((x / 9 * 40 + y / 7) % 256 * 0x01_0305) & 0xff_ffff;
        let many = |x: u32, y: u32| (x * 7919 + y * 104_729) & 0xff_ffff;
        for pixel in [&few as &dyn Fn(u32, u32) -> u32, &many, &|x, y| x << 8 | y] {
            let picture: Vec<u32> = (0..height)
                .flat_map(|y| (0..width).map(move |x| (x, y)))
                .map(|(x, y)| pixel(x, y))
                .collect();
            let r = Rect { x: 13, y: 5, width: 180, height: 140 };
            let done =
                parts(&picture, width as usize, &[r, Rect { x: 0, y: 0, width: 1, height: 1 }]);
            assert_eq!(done.len(), 4);
            for (r, png) in done {
                let (w, h, pixels) = read(&png);
                assert_eq!((w, h), (r.width, r.height));
                let want: Vec<u32> = (r.y..r.y + r.height)
                    .flat_map(|y| (r.x..r.x + r.width).map(move |x| (x, y)))
                    .map(|(x, y)| pixel(x, y))
                    .collect();
                assert!(pixels == want, "{r:?}");
            }
        }
    }

    #[test]
    fn crc_as_the_standard_says() {
        let mut out = Vec::new();
        chunk(&mut out, b"IEND", &[]);
        assert_eq!(out, [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
    }
}
