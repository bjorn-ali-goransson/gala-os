//! The link's QR code as console text: two modules a character, with
//! the half blocks U+2580 (upper), U+2584 (lower) and U+2588 (full),
//! dark modules dark on a light background with a quiet zone, as a
//! camera expects it whatever the console's colours (VT colour codes
//! set black on bright white for every line).

use alloc::string::String;
use alloc::vec::Vec;
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

/// The quiet zone in modules (the standard asks for 4; 2 is what
/// cameras read off a screen, and what keeps a version 6 code within an
/// 80-column console).
pub const QUIET: i32 = 2;

/// The QR code of `text` (byte mode, error correction L, the smallest
/// version that holds it): its size in modules and whether each is dark.
pub fn encode(text: &str) -> Option<(i32, Vec<bool>)> {
    let mut out = alloc::vec![0u8; Version::MAX.buffer_len()];
    let mut tmp = alloc::vec![0u8; Version::MAX.buffer_len()];
    let qr = QrCode::encode_text(
        text,
        &mut tmp,
        &mut out,
        QrCodeEcc::Low,
        Version::MIN,
        Version::MAX,
        None,
        true,
    )
    .ok()?;
    let n = qr.size();
    let mut m = Vec::with_capacity((n * n) as usize);
    for y in 0..n {
        for x in 0..n {
            m.push(qr.get_module(x, y));
        }
    }
    Some((n, m))
}

/// The console lines that draw it: each line two rows of modules.
pub fn lines(text: &str) -> Option<Vec<String>> {
    let (n, m) = encode(text)?;
    let dark = |x: i32, y: i32| x >= 0 && y >= 0 && x < n && y < n && m[(y * n + x) as usize];
    let mut out = Vec::new();
    let mut y = -QUIET;
    while y < n + QUIET {
        // Black on bright white; reset at the end of the line.
        let mut line = String::from("\x1b[30;107m");
        for x in -QUIET..n + QUIET {
            line.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        line.push_str("\x1b[0m");
        out.push(line);
        y += 2;
    }
    Some(out)
}
