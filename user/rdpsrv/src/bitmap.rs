//! Bitmap updates ([MS-RDPBCGR] 2.2.9.1.1.3.1.2, 2.2.9.1.2.1.2): an area
//! of the desktop sent as uncompressed bitmaps, in tiles small enough for
//! one fast-path update each (or one slow-path Update PDU each, for a
//! client without fast-path output). Uncompressed data is what the
//! specification allows at every colour depth and every client decodes;
//! rows go bottom-up, each padded to four bytes (the width is rounded up
//! to a multiple of four and the destination rectangle clips it), pixels
//! 32-bit BGRX, 24-bit BGR or 16-bit RGB 5-6-5, little-endian.
//! Compression (planar, RemoteFX, the graphics pipeline) is ROADMAP RS's
//! next step.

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

/// TS_BITMAP_DATA for one tile at (x, y) of `w` x `h` pixels (0x00RRGGBB,
/// `w` a row) at depth `bpp`.
fn bitmap_data(out: &mut Vec<u8>, x: u32, y: u32, w: u32, h: u32, pixels: &[u32], bpp: u16) {
    let padded = w.div_ceil(4) * 4;
    let bytes = u32::from(bpp / 8);
    let length = padded * h * bytes;
    for v in [x, y, x + w - 1, y + h - 1, padded, h] {
        wire::put_u16(out, v as u16);
    }
    wire::put_u16(out, bpp);
    wire::put_u16(out, 0); // no compression
    wire::put_u16(out, length as u16);
    for row in (0..h).rev() {
        let line = &pixels[(row * w) as usize..((row + 1) * w) as usize];
        for i in 0..padded {
            // The padding repeats the row's last pixel.
            let p = line[i.min(w - 1) as usize];
            let (r, g, b) = ((p >> 16) as u8, (p >> 8) as u8, p as u8);
            match bpp {
                32 => out.extend_from_slice(&[b, g, r, 0xff]),
                24 => out.extend_from_slice(&[b, g, r]),
                _ => {
                    let v =
                        (u16::from(r >> 3) << 11) | (u16::from(g >> 2) << 5) | u16::from(b >> 3);
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
}

/// One tile as a fast-path update PDU (no encryption: TLS protects it).
pub fn fastpath_tile(x: u32, y: u32, w: u32, h: u32, pixels: &[u32], bpp: u16) -> Vec<u8> {
    let mut update = Vec::with_capacity((w.div_ceil(4) * 4 * h * 4) as usize + 32);
    wire::put_u16(&mut update, UPDATETYPE_BITMAP);
    wire::put_u16(&mut update, 1);
    bitmap_data(&mut update, x, y, w, h, pixels, bpp);
    // fpOutputHeader (action 0), the length in two bytes, then the
    // update's header and size.
    let n = 3 + 1 + 2 + update.len();
    let mut out = Vec::with_capacity(n);
    out.push(0);
    out.extend_from_slice(&[0x80 | (n >> 8) as u8, n as u8]);
    out.push(FASTPATH_UPDATETYPE_BITMAP);
    wire::put_u16(&mut out, update.len() as u16);
    out.extend_from_slice(&update);
    out
}

/// One tile as a slow-path Update PDU (its share data PDU; the caller
/// puts it on the I/O channel).
pub fn slowpath_tile(x: u32, y: u32, w: u32, h: u32, pixels: &[u32], bpp: u16) -> Vec<u8> {
    let mut update = Vec::new();
    wire::put_u16(&mut update, UPDATETYPE_BITMAP);
    wire::put_u16(&mut update, 1);
    bitmap_data(&mut update, x, y, w, h, pixels, bpp);
    share::data_pdu(share::PDUTYPE2_UPDATE, &update)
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
        let pdu = fastpath_tile(5, 6, 2, 2, &px, 32);
        let n = usize::from(u16::from_be_bytes([pdu[1] & 0x7f, pdu[2]]));
        assert_eq!(n, pdu.len());
        let d = &pdu[6 + 4..];
        assert_eq!(&d[..18], [5, 0, 6, 0, 6, 0, 7, 0, 4, 0, 2, 0, 32, 0, 0, 0, 32, 0]);
        // The bottom row first: blue, white, white, white (padding).
        assert_eq!(&d[18..22], [0xff, 0, 0, 0xff]);
        assert_eq!(&d[22..26], [0xff, 0xff, 0xff, 0xff]);
        // Then red, green.
        assert_eq!(&d[34..42], [0, 0, 0xff, 0xff, 0, 0xff, 0, 0xff]);
        let p16 = fastpath_tile(0, 0, 1, 1, &[0x00ff_0000], 16);
        assert_eq!(&p16[p16.len() - 8..p16.len() - 6], [0x00, 0xf8]);
    }
}
