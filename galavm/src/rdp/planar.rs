//! RDP 6.0 bitmap compression ([MS-RDPEGDI] 2.2.2.5.1, 3.1.9): the 32-bit
//! tiles of a bitmap update, lossless. Red, green and blue are planes of
//! their own; each row but the first is its difference from the one
//! before; the differences are run-length coded.

/// The tile's side: raw, one is under the 16 KiB of a TLS record.
pub const TILE: usize = 64;

/// FormatHeader: no alpha plane; run-length coded planes.
const NO_ALPHA: u8 = 0x20;
const RUNS: u8 = 0x10;

/// Compresses `width` x `height` pixels (0x00RRGGBB, `pixel(x, y)`, y down
/// the picture). Bitmap updates are bottom-up, so the first row coded is
/// the last.
pub fn compress(width: usize, height: usize, pixel: impl Fn(usize, usize) -> u32) -> Vec<u8> {
    let mut out = vec![NO_ALPHA | RUNS];
    let (mut row, mut before) = (vec![0u8; width], vec![0u8; width]);
    let value = |x, y, shift: u32| (pixel(x, y) >> shift) as u8;
    for shift in [16, 8, 0] {
        for n in 0..height {
            let y = height - 1 - n;
            for x in 0..width {
                let v = value(x, y, shift);
                row[x] = if n == 0 { v } else { fold(v.wrapping_sub(before[x])) };
                before[x] = v;
            }
            runs(&row, &mut out);
        }
    }
    let raw = 1 + 3 * width * height + 1;
    if out.len() <= raw {
        return out;
    }
    // Noise: the planes as they are, and the byte of padding they end with.
    out.clear();
    out.push(NO_ALPHA);
    for shift in [16, 8, 0] {
        for y in (0..height).rev() {
            out.extend((0..width).map(|x| value(x, y, shift)));
        }
    }
    out.push(0);
    out
}

/// A difference with its sign in the low bit.
fn fold(delta: u8) -> u8 {
    let d = delta as i8;
    if d >= 0 { delta << 1 } else { (d.unsigned_abs() << 1).wrapping_sub(1) }
}

/// One row as segments: a control byte (raw values in the high four bits,
/// the run in the low four), the raw values, and a run of the last one. A
/// run is 3 or more; a low part of 1 or 2 makes the high one 16 or 32 more
/// of a run with no raw values. A row's first value before is 0.
fn runs(row: &[u8], out: &mut Vec<u8>) {
    let mut at = 0;
    let mut last = 0;
    while at < row.len() {
        // The raw values up to the next run worth its byte.
        let run_at = |i: usize, last: u8| row[i..].iter().take_while(|v| **v == last).count();
        let start = at;
        let mut run = run_at(at, last);
        while run < 3 && at < row.len() {
            last = row[at];
            at += 1;
            run = run_at(at, last);
        }
        if run < 3 {
            run = 0;
        }
        let mut raw = &row[start..at];
        while raw.len() > 15 {
            out.push(0xf0);
            out.extend(&raw[..15]);
            raw = &raw[15..];
        }
        at += run;
        if !raw.is_empty() {
            let with = if run > 15 { 15 } else { run };
            out.push((raw.len() as u8) << 4 | with as u8);
            out.extend(raw);
            run -= with;
        }
        while run > 0 {
            // What is left must not be 1 or 2, which no segment can say
            // (they are the long runs' marks).
            let n = match run {
                0..=15 => run,
                16..=47 => run,
                _ => 47,
            };
            let n = if matches!(run - n, 1 | 2) { n - 3 } else { n };
            if n < 3 {
                // 1 or 2 after a full 15: raw values.
                out.push((n as u8) << 4);
                out.extend(std::iter::repeat_n(last, n));
            } else {
                out.push(match n {
                    3..=15 => n as u8,
                    16..=31 => (n as u8 - 16) << 4 | 1,
                    _ => (n as u8 - 32) << 4 | 2,
                });
            }
            run -= n;
        }
    }
}

/// The decoder, as the specification has it, for the tests' client: the
/// pixels, y down.
#[cfg(test)]
pub fn expand(width: usize, height: usize, data: &[u8]) -> Option<Vec<u32>> {
    let mut out = vec![0u32; width * height];
    let (header, mut data) = data.split_first()?;
    let coded = header & RUNS != 0;
    assert_eq!(header & !RUNS, NO_ALPHA);
    for shift in [16, 8, 0] {
        let mut before = vec![0u8; width];
        for n in 0..height {
            let mut row = Vec::new();
            if coded {
                while row.len() < width {
                    let (control, rest) = data.split_first()?;
                    let (raw, run) = match (control >> 4, control & 15) {
                        (r, 1) => (0, r + 16),
                        (r, 2) => (0, r + 32),
                        (raw, run) => (raw, run),
                    };
                    let (raw, rest) = rest.split_at_checked(raw.into())?;
                    data = rest;
                    row.extend(raw);
                    let last = row.last().copied().unwrap_or(0);
                    row.extend(std::iter::repeat_n(last, run.into()));
                }
                if n > 0 {
                    for (v, b) in row.iter_mut().zip(&before) {
                        let d = if *v & 1 != 0 { !(*v >> 1) } else { *v >> 1 };
                        *v = b.wrapping_add(d);
                    }
                }
            } else {
                let (raw, rest) = data.split_at_checked(width)?;
                row.extend(raw);
                data = rest;
            }
            (row.len() == width).then_some(())?;
            for (x, v) in row.iter().enumerate() {
                out[(height - 1 - n) * width + x] |= u32::from(*v) << shift;
            }
            before = row;
        }
    }
    (data.len() == usize::from(!coded)).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(width: usize, height: usize, pixel: impl Fn(usize, usize) -> u32) -> usize {
        let coded = compress(width, height, &pixel);
        let want: Vec<u32> = (0..width * height).map(|i| pixel(i % width, i / width)).collect();
        assert_eq!(expand(width, height, &coded), Some(want), "{width}x{height}");
        coded.len()
    }

    #[test]
    fn pictures_come_back() {
        assert!(check(64, 64, |_, _| 0x00ff_8000) < 700);
        assert!(check(64, 64, |x, y| (x * 4) as u32 * 0x1_0000 + (y * 2) as u32) < 6000);
        // Every length of a run, after every length of raw values.
        for raw in 0..34 {
            for run in 0..=64 - raw {
                let v = |x: usize| if x < raw { x as u32 * 7 + 1 } else { 0x33 };
                check(64, 2, |x, y| v(x) ^ if y == 0 { 0xff_0000 } else { 0 });
                check(raw + run + 4, 1, |x, _| if x < raw + run { v(x) } else { 9 });
            }
        }
        // Noise is no longer than raw.
        let mut seed = 1u32;
        let noise: Vec<u32> = (0..4096)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                seed >> 8
            })
            .collect();
        assert_eq!(check(64, 64, |x, y| noise[y * 64 + x]), 1 + 3 * 4096 + 1);
    }

    #[test]
    fn differences_fold() {
        assert_eq!([0, 1, 255, 127, 128].map(fold), [0, 2, 1, 254, 255]);
    }
}
