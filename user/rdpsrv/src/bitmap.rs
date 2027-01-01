//! Bitmap updates ([MS-RDPBCGR] 2.2.9.1.1.3.1.2, 2.2.9.1.2.1.2): an area
//! of the desktop sent as bitmaps, in tiles small enough for one
//! fast-path update each (or one slow-path Update PDU each, for a client
//! without fast-path output). Rows go bottom-up, the width rounded up to
//! a multiple of four (the padding repeats a row's last pixel; the
//! destination rectangle clips it).
//!
//! A tile is compressed when the client takes compressed bitmaps (its
//! Bitmap capability set's bitmapCompressionFlag) and the compressed
//! form is smaller, else sent uncompressed:
//! - at 32 bits, RDP 6.0 planar ([MS-RDPEGDI] 2.2.2.5.1, 3.1.9): the
//!   red, green and blue planes (no alpha), each scanline after the
//!   first as its difference from the one before, run-length coded in
//!   RDP6_RLE_SEGMENTs;
//! - at 24 and 16 bits, interleaved RLE ([MS-RDPBCGR] 2.2.9.1.1.3.1.2.4,
//!   3.1.9): background runs (the pixels above), colour runs and colour
//!   images, the orders every decoder takes;
//! - with TS_CD_HEADER before the data unless the client says it takes
//!   none (NO_BITMAP_COMPRESSION_HDR in its General capability set).
//!
//! Uncompressed: 32-bit BGRX, 24-bit BGR or 16-bit RGB 5-6-5,
//! little-endian, what every client decodes.

use alloc::vec::Vec;

use crate::share;
use crate::wire;

/// A tile's largest side (a 64 x 64 tile of 32-bit pixels is 16 KiB, well
/// inside a fast-path PDU's 32 KiB).
pub const TILE: u32 = 64;

/// FASTPATH_UPDATETYPE_BITMAP.
const FASTPATH_UPDATETYPE_BITMAP: u8 = 1;
/// UPDATETYPE_BITMAP.
const UPDATETYPE_BITMAP: u16 = 1;

/// TS_BITMAP_DATA's flags: BITMAP_COMPRESSION, NO_BITMAP_COMPRESSION_HDR.
const BITMAP_COMPRESSION: u16 = 0x0001;
const NO_BITMAP_COMPRESSION_HDR: u16 = 0x0400;

/// How tiles go to a client (its capability sets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// Uncompressed.
    None,
    /// Compressed where that is smaller; `header`: TS_CD_HEADER first.
    Compressed { header: bool },
}

impl Compression {
    /// What the depth's compressed form is called (the logs'), None when
    /// uncompressed.
    pub fn name(self, bpp: u16) -> Option<&'static str> {
        match self {
            Compression::None => None,
            Compression::Compressed { .. } if bpp == 32 => Some("RDP 6.0 planar"),
            Compression::Compressed { .. } => Some("interleaved RLE"),
        }
    }
}

/// A tile's bitmap data: how big it is uncompressed, how big as sent,
/// and whether compressed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub raw: usize,
    pub sent: usize,
    pub compressed: bool,
}

/// The tiles covering area (x, y, w, h): (x, y, w, h) each.
pub fn tiles(x: u32, y: u32, w: u32, h: u32) -> impl Iterator<Item = (u32, u32, u32, u32)> {
    let rows = h.div_ceil(TILE);
    let cols = w.div_ceil(TILE);
    (0..rows).flat_map(move |r| {
        (0..cols).map(move |c| {
            let (tx, ty) = (x + c * TILE, y + r * TILE);
            (tx, ty, TILE.min(x + w - tx), TILE.min(y + h - ty))
        })
    })
}

/// A pixel (0x00RRGGBB) at depth `bpp`, as uncompressed data has it.
fn put_pixel(out: &mut Vec<u8>, p: u32, bpp: u16) {
    let (r, g, b) = ((p >> 16) as u8, (p >> 8) as u8, p as u8);
    match bpp {
        32 => out.extend_from_slice(&[b, g, r, 0xff]),
        24 => out.extend_from_slice(&[b, g, r]),
        _ => {
            let v = (u16::from(r >> 3) << 11) | (u16::from(g >> 2) << 5) | u16::from(b >> 3);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

/// The pixel as the client gets it at depth `bpp` (two pixels the
/// decoder cannot tell apart compare equal).
fn at_depth(p: u32, bpp: u16) -> u32 {
    if bpp == 16 { p & 0x00f8_fcf8 } else { p & 0x00ff_ffff }
}

/// The tile's pixels bottom-up, `padded` a row.
fn bottom_up(w: u32, h: u32, padded: u32, pixels: &[u32]) -> Vec<u32> {
    let mut rows = Vec::with_capacity((padded * h) as usize);
    for row in (0..h).rev() {
        let line = &pixels[(row * w) as usize..((row + 1) * w) as usize];
        for i in 0..padded {
            rows.push(line[i.min(w - 1) as usize]);
        }
    }
    rows
}

/// TS_BITMAP_DATA for one tile (x, y, w, h) of `pixels` (0x00RRGGBB, `w`
/// a row) at depth `bpp`.
fn bitmap_data(
    out: &mut Vec<u8>,
    tile: (u32, u32, u32, u32),
    pixels: &[u32],
    bpp: u16,
    compression: Compression,
) -> Sent {
    let (x, y, w, h) = tile;
    let padded = w.div_ceil(4) * 4;
    let bytes = u32::from(bpp / 8);
    let raw = (padded * h * bytes) as usize;
    let rows = bottom_up(w, h, padded, pixels);
    let mut body = Vec::new();
    let mut flags = 0;
    if let Compression::Compressed { header } = compression {
        let mut packed = Vec::new();
        if bpp == 32 {
            planar(&mut packed, &rows, padded as usize);
        } else {
            interleaved(&mut packed, &rows, padded as usize, bpp);
        }
        let extra = if header { 8 } else { 0 };
        if packed.len() + extra < raw {
            flags = BITMAP_COMPRESSION;
            if header {
                // TS_CD_HEADER: cbCompFirstRowSize (0), cbCompMainBodySize,
                // cbScanWidth, cbUncompressedSize.
                for v in [0, packed.len(), (padded * bytes) as usize, raw] {
                    wire::put_u16(&mut body, v as u16);
                }
            } else {
                flags |= NO_BITMAP_COMPRESSION_HDR;
            }
            body.extend_from_slice(&packed);
        }
    }
    if flags == 0 {
        for &p in &rows {
            put_pixel(&mut body, p, bpp);
        }
    }
    for v in [x, y, x + w - 1, y + h - 1, padded, h] {
        wire::put_u16(out, v as u16);
    }
    wire::put_u16(out, bpp);
    wire::put_u16(out, flags);
    wire::put_u16(out, body.len() as u16);
    out.extend_from_slice(&body);
    Sent { raw, sent: body.len(), compressed: flags != 0 }
}

/// RDP 6.0 planar ([MS-RDPEGDI] 2.2.2.5.1): the format header (RLE, no
/// alpha), then the red, green and blue planes, each run-length coded.
fn planar(out: &mut Vec<u8>, rows: &[u32], width: usize) {
    // FormatHeader: RLE (0x10), NA (0x20: no alpha plane), colour loss
    // level 0 (ARGB, no chroma subsampling).
    out.push(0x10 | 0x20);
    let mut plane = Vec::with_capacity(rows.len());
    for shift in [16, 8, 0] {
        plane.clear();
        plane.extend(rows.iter().map(|p| (p >> shift) as u8));
        rle_plane(out, &plane, width);
    }
}

/// One plane ([MS-RDPEGDI] 3.1.9.2): the first scanline as it is, each
/// after it as its difference from the one before (sign and magnitude:
/// 2d for d >= 0, -2d - 1 below), each coded alone (`rle_scanline`).
fn rle_plane(out: &mut Vec<u8>, plane: &[u8], width: usize) {
    let mut line = Vec::with_capacity(width);
    for (i, row) in plane.chunks_exact(width).enumerate() {
        line.clear();
        if i == 0 {
            line.extend_from_slice(row);
        } else {
            let above = &plane[(i - 1) * width..i * width];
            line.extend(row.iter().zip(above).map(|(&v, &a)| {
                let d = i16::from(v.wrapping_sub(a) as i8);
                if d >= 0 { (2 * d) as u8 } else { (-2 * d - 1) as u8 }
            }));
        }
        rle_scanline(out, &line);
    }
}

/// One scanline as RDP6_RLE_SEGMENTs ([MS-RDPEGDI] 2.2.2.5.1.2): up to
/// 15 raw bytes, then a run of the last of them (or, with none, of the
/// last value before; 0 at a scanline's start) of 0 or 3 to 15; a run
/// alone may be 16 to 47 (nRunLength 1 and 2 with cRawBytes its upper
/// part).
fn rle_scanline(out: &mut Vec<u8>, line: &[u8]) {
    let n = line.len();
    let (mut i, mut last) = (0, 0u8);
    while i < n {
        let start = i;
        let mut end = i;
        // Raw bytes until a run of three or more of the value before.
        let run = loop {
            let prev = if end > start { line[end - 1] } else { last };
            let run = line[end..].iter().take_while(|&&v| v == prev).count();
            if run >= 3 || end == n || end - start == 15 {
                break run;
            }
            end += 1;
        };
        let raw = &line[start..end];
        last = raw.last().copied().unwrap_or(last);
        if raw.is_empty() {
            // A run alone (three at least, as the loop stopped).
            let run = run.min(47);
            let control = match run {
                3..=15 => run as u8,
                16..=31 => ((run - 16) as u8) << 4 | 1,
                _ => ((run - 32) as u8) << 4 | 2,
            };
            out.push(control);
            i = end + run;
        } else {
            let run = if run >= 3 { run.min(15) } else { 0 };
            out.push((raw.len() as u8) << 4 | run as u8);
            out.extend_from_slice(raw);
            i = end + run;
        }
    }
}

/// The interleaved RLE orders used: their codes, regular (bits 5-7) and
/// MEGA_MEGA.
const BG_RUN: (u8, u8) = (0x0, 0xf0);
const COLOR_RUN: (u8, u8) = (0x3, 0xf3);
const COLOR_IMAGE: (u8, u8) = (0x4, 0xf4);

/// An order's header and run length: 1 to 31 in the header, 32 to 287
/// in a byte after it (MEGA), more in a u16 after MEGA_MEGA's header.
fn order(out: &mut Vec<u8>, (code, mega): (u8, u8), n: usize) {
    match n {
        1..=31 => out.push(code << 5 | n as u8),
        32..=287 => out.extend_from_slice(&[code << 5, (n - 32) as u8]),
        _ => {
            out.push(mega);
            wire::put_u16(out, n as u16);
        }
    }
}

/// Interleaved RLE ([MS-RDPBCGR] 2.2.9.1.1.3.1.2.4) at 24 or 16 bits:
/// the bottom-up rows (`width` a row) as background runs (pixels equal
/// to those above, off the first scanline; never two background runs in
/// a row, where the decoder would put the foreground colour in the
/// second's first pixel), colour runs and colour images.
fn interleaved(out: &mut Vec<u8>, rows: &[u32], width: usize, bpp: u16) {
    const MAX: usize = 0xffff;
    let px: Vec<u32> = rows.iter().map(|&p| at_depth(p, bpp)).collect();
    let n = px.len();
    let flush = |out: &mut Vec<u8>, from: usize, to: usize| {
        if to > from {
            order(out, COLOR_IMAGE, to - from);
            for &p in &rows[from..to] {
                put_pixel(out, p, bpp);
            }
        }
    };
    // `literal`: where the pixels not yet sent begin; `after_bg`: the
    // last order sent was a background run.
    let (mut i, mut literal, mut after_bg) = (0, 0, false);
    while i < n {
        let bg = if i >= width && !(after_bg && literal == i) {
            (i..n).take_while(|&k| px[k] == px[k - width]).count()
        } else {
            0
        };
        let run = px[i..].iter().take_while(|&&p| p == px[i]).count();
        if bg >= 3 && bg >= run {
            flush(out, literal, i);
            let bg = bg.min(MAX);
            order(out, BG_RUN, bg);
            i += bg;
            (literal, after_bg) = (i, true);
        } else if run >= 3 {
            flush(out, literal, i);
            let run = run.min(MAX);
            order(out, COLOR_RUN, run);
            put_pixel(out, rows[i], bpp);
            i += run;
            (literal, after_bg) = (i, false);
        } else {
            i += 1;
            if i - literal == MAX {
                flush(out, literal, i);
                (literal, after_bg) = (i, false);
            }
        }
    }
    flush(out, literal, n);
}

/// One tile (x, y, w, h) as a fast-path update PDU (no encryption: TLS
/// protects it).
pub fn fastpath_tile(
    tile: (u32, u32, u32, u32),
    pixels: &[u32],
    bpp: u16,
    compression: Compression,
) -> (Vec<u8>, Sent) {
    let (w, h) = (tile.2, tile.3);
    let mut update = Vec::with_capacity((w.div_ceil(4) * 4 * h * 4) as usize + 32);
    wire::put_u16(&mut update, UPDATETYPE_BITMAP);
    wire::put_u16(&mut update, 1);
    let sent = bitmap_data(&mut update, tile, pixels, bpp, compression);
    // fpOutputHeader (action 0), the length in two bytes, then the
    // update's header and size.
    let n = 3 + 1 + 2 + update.len();
    let mut out = Vec::with_capacity(n);
    out.push(0);
    out.extend_from_slice(&[0x80 | (n >> 8) as u8, n as u8]);
    out.push(FASTPATH_UPDATETYPE_BITMAP);
    wire::put_u16(&mut out, update.len() as u16);
    out.extend_from_slice(&update);
    (out, sent)
}

/// One tile as a slow-path Update PDU (its share data PDU; the caller
/// puts it on the I/O channel).
pub fn slowpath_tile(
    tile: (u32, u32, u32, u32),
    pixels: &[u32],
    bpp: u16,
    compression: Compression,
) -> (Vec<u8>, Sent) {
    let mut update = Vec::new();
    wire::put_u16(&mut update, UPDATETYPE_BITMAP);
    wire::put_u16(&mut update, 1);
    let sent = bitmap_data(&mut update, tile, pixels, bpp, compression);
    (share::data_pdu(share::PDUTYPE2_UPDATE, &update), sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiles_cover_the_area() {
        let t: Vec<_> = tiles(10, 20, 130, 64).collect();
        assert_eq!(t, [(10, 20, 64, 64), (74, 20, 64, 64), (138, 20, 2, 64)]);
        assert_eq!(tiles(0, 0, 0, 5).count(), 0);
    }

    #[test]
    fn an_uncompressed_tile_is_bottom_up_and_padded() {
        // 2 x 2: red, green / blue, white.
        let px = [0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0x00ff_ffff];
        let (pdu, sent) = fastpath_tile((5, 6, 2, 2), &px, 32, Compression::None);
        assert_eq!(sent, Sent { raw: 32, sent: 32, compressed: false });
        let n = usize::from(u16::from_be_bytes([pdu[1] & 0x7f, pdu[2]]));
        assert_eq!(n, pdu.len());
        let d = &pdu[6 + 4..];
        assert_eq!(&d[..18], [5, 0, 6, 0, 6, 0, 7, 0, 4, 0, 2, 0, 32, 0, 0, 0, 32, 0]);
        // The bottom row first: blue, white, white, white (padding).
        assert_eq!(&d[18..22], [0xff, 0, 0, 0xff]);
        assert_eq!(&d[22..26], [0xff, 0xff, 0xff, 0xff]);
        // Then red, green.
        assert_eq!(&d[34..42], [0, 0, 0xff, 0xff, 0, 0xff, 0, 0xff]);
        let (p16, _) = fastpath_tile((0, 0, 1, 1), &[0x00ff_0000], 16, Compression::None);
        assert_eq!(&p16[p16.len() - 8..p16.len() - 6], [0x00, 0xf8]);
    }

    /// Reads RDP6_RLE_SEGMENTs as [MS-RDPEGDI] 3.1.9.2.3 does, `width`
    /// values a scanline, the deltas undone: the plane and the bytes
    /// read.
    fn decode_plane(data: &[u8], width: usize, height: usize) -> (Vec<u8>, usize) {
        let mut out: Vec<u8> = Vec::new();
        let mut at = 0;
        for y in 0..height {
            let mut line = Vec::new();
            let mut last = 0u8;
            while line.len() < width {
                let c = data[at];
                at += 1;
                assert_ne!(c, 0);
                let (run, raw) = match c & 0xf {
                    1 => (16 + usize::from(c >> 4), 0),
                    2 => (32 + usize::from(c >> 4), 0),
                    r => (usize::from(r), usize::from(c >> 4)),
                };
                for _ in 0..raw {
                    last = data[at];
                    at += 1;
                    line.push(last);
                }
                line.extend(core::iter::repeat_n(last, run));
            }
            assert_eq!(line.len(), width);
            if y > 0 {
                for (x, v) in line.iter_mut().enumerate() {
                    let d = *v;
                    let delta = if d % 2 == 1 { 255u8.wrapping_sub((d - 1) >> 1) } else { d >> 1 };
                    *v = out[(y - 1) * width + x].wrapping_add(delta);
                }
            }
            out.extend_from_slice(&line);
        }
        (out, at)
    }

    #[test]
    fn scanline_segments_take_every_run_length() {
        for (line, want) in [
            (&[7u8; 3][..], &[0x30, 7, 7, 7][..]),
            // Runs of the value before the scanline (0) alone.
            (&[0; 3][..], &[0x03]),
            (&[0; 20][..], &[0x41]),
            (&[0; 47][..], &[0xf2]),
            (&[0; 50][..], &[0xf2, 0x03]),
            (&[5, 5, 5, 5, 9][..], &[0x13, 5, 0x10, 9]),
            (&[1, 2][..], &[0x20, 1, 2]),
        ] {
            let mut out = Vec::new();
            rle_scanline(&mut out, line);
            assert_eq!(out, want, "{line:?}");
        }
    }

    #[test]
    fn a_planar_tile_decodes_to_its_pixels() {
        // A gradient, a flat block and noise: every kind of segment.
        let (w, h) = (64u32, 64u32);
        let px: Vec<u32> = (0..w * h)
            .map(|i| {
                let (x, y) = (i % w, i / w);
                if (10..40).contains(&x) && (5..30).contains(&y) {
                    0x00ff_0000
                } else if y > 50 {
                    i.wrapping_mul(2_654_435_761) & 0xff_ffff
                } else {
                    ((x * 4) << 8) | (y * 3)
                }
            })
            .collect();
        let mut out = Vec::new();
        let sent =
            bitmap_data(&mut out, (0, 0, w, h), &px, 32, Compression::Compressed { header: false });
        assert!(sent.compressed && sent.sent < sent.raw / 2, "{sent:?}");
        assert_eq!(u16::from_le_bytes([out[14], out[15]]), 0x0401);
        let data = &out[18..];
        assert_eq!(data.len(), sent.sent);
        assert_eq!(data[0], 0x30);
        let mut at = 1;
        let mut planes = Vec::new();
        for _ in 0..3 {
            let (plane, used) = decode_plane(&data[at..], w as usize, h as usize);
            at += used;
            planes.push(plane);
        }
        assert_eq!(at, data.len());
        // Bottom-up: the plane's first scanline is the tile's last row.
        for y in 0..h as usize {
            for x in 0..w as usize {
                let p = px[(h as usize - 1 - y) * w as usize + x];
                let got = [planes[0][y * 64 + x], planes[1][y * 64 + x], planes[2][y * 64 + x]];
                assert_eq!(got, [(p >> 16) as u8, (p >> 8) as u8, p as u8], "({x}, {y})");
            }
        }
    }

    #[test]
    fn a_compressed_header_goes_first_unless_the_client_takes_none() {
        let px = [0x0012_3456u32; 64 * 4];
        let (pdu, sent) =
            fastpath_tile((0, 0, 64, 4), &px, 16, Compression::Compressed { header: true });
        assert!(sent.compressed);
        let d = &pdu[6 + 4..];
        assert_eq!(u16::from_le_bytes([d[14], d[15]]), 0x0001);
        assert_eq!(usize::from(u16::from_le_bytes([d[16], d[17]])), sent.sent);
        // cbCompFirstRowSize, cbCompMainBodySize, cbScanWidth,
        // cbUncompressedSize.
        let main = (sent.sent - 8) as u16;
        let header: Vec<u16> =
            d[18..26].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(header, [0, main, 128, 512]);
    }

    #[test]
    fn noise_goes_uncompressed() {
        let px: Vec<u32> = (0..64u32 * 64).map(|i| i.wrapping_mul(2_654_435_761) >> 8).collect();
        for bpp in [24, 16] {
            let (_, sent) =
                fastpath_tile((0, 0, 64, 64), &px, bpp, Compression::Compressed { header: true });
            assert!(!sent.compressed, "{bpp}: {sent:?}");
            assert_eq!(sent.raw, sent.sent);
        }
        // Planar leaves the fourth byte out: three planes of raw
        // segments (16 bytes for 15) at most.
        let (_, sent) =
            fastpath_tile((0, 0, 64, 64), &px, 32, Compression::Compressed { header: true });
        assert!(sent.compressed && sent.sent <= 8 + 1 + 3 * 64 * (64 + 5), "{sent:?}");
    }

    #[test]
    fn interleaved_orders() {
        // 4 x 4 at 24 bits, bottom-up rows: a colour image, the row
        // again (a background run), another image (its last two the
        // same colour: a run needs three), then a run.
        let rows = [
            0x01, 0x02, 0x03, 0x04, //
            0x01, 0x02, 0x03, 0x04, //
            0x05, 0x06, 0x07, 0x07, //
            0x10, 0x10, 0x10, 0x10,
        ];
        let mut out = Vec::new();
        interleaved(&mut out, &rows, 4, 24);
        assert_eq!(
            out,
            [
                0x84, 1, 0, 0, 2, 0, 0, 3, 0, 0, 4, 0, 0,    // colour image of 4
                0x04, // background run of 4
                0x84, 5, 0, 0, 6, 0, 0, 7, 0, 0, 7, 0, 0, // colour image of 4
                0x64, 0x10, 0, 0, // colour run of 4
            ]
        );
        // Lengths past 31 and 287.
        let mut out = Vec::new();
        order(&mut out, COLOR_RUN, 32);
        order(&mut out, COLOR_RUN, 288);
        assert_eq!(out, [0x60, 0, 0xf3, 0x20, 0x01]);
    }

    #[test]
    fn two_background_runs_never_follow_each_other() {
        // Rows of the one above, longer than one order takes: another
        // order's pixel comes between the background runs.
        let rows: Vec<u32> = (0..70_004u32).map(|i| i % 4 + 1).collect();
        let mut out = Vec::new();
        interleaved(&mut out, &rows, 4, 24);
        let (mut at, mut was_bg, mut pixels) = (0, false, 0);
        while at < out.len() {
            let h = out[at];
            let (n, len) = match h {
                0xf0 | 0xf3 | 0xf4 => {
                    (usize::from(u16::from_le_bytes([out[at + 1], out[at + 2]])), 3)
                }
                h if h & 0x1f == 0 => (usize::from(out[at + 1]) + 32, 2),
                h => (usize::from(h & 0x1f), 1),
            };
            let bg = h == 0xf0 || h >> 5 == 0;
            assert!(!(bg && was_bg), "two background runs at {at}");
            was_bg = bg;
            at += len
                + match h {
                    0xf3 => 3,
                    0xf4 => 3 * n,
                    h if h >> 5 == 3 => 3,
                    h if h >> 5 == 4 => 3 * n,
                    _ => 0,
                };
            pixels += n;
        }
        assert_eq!(pixels, rows.len());
    }
}
