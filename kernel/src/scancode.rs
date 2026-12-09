//! Scan code set 1 (the PC keyboard's, which the kernel's PS/2 and
//! virtio drivers bring and the web platform's page sends) to Windows
//! virtual keys, US layout. Not processor- or platform-bound: the kernel's
//! input (kernel/src/input) and the web block (kernel/src/web/block.rs)
//! use it alike.

/// Scan code set 1 to virtual keys (US layout), without and with the E0
/// prefix. 0: none.
const VK: [u8; 0x59] = [
    0, 0x1b, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', 0xbd, 0xbb, 0x08,
    0x09, // 0x00
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', 0xdb, 0xdd, 0x0d, 0x11, b'A',
    b'S', // 0x10
    b'D', b'F', b'G', b'H', b'J', b'K', b'L', 0xba, 0xde, 0xc0, 0x10, 0xdc, b'Z', b'X', b'C',
    b'V', // 0x20
    b'B', b'N', b'M', 0xbc, 0xbe, 0xbf, 0x10, 0x6a, 0x12, 0x20, 0x14, 0x70, 0x71, 0x72, 0x73,
    0x74, // 0x30
    0x75, 0x76, 0x77, 0x78, 0x79, 0x90, 0x91, 0x67, 0x68, 0x69, 0x6d, 0x64, 0x65, 0x66, 0x6b,
    0x61, // 0x40
    0x62, 0x63, 0x60, 0x6e, 0, 0, 0, 0x7a, 0x7b, // 0x50
];

fn vk_extended(code: u8) -> u8 {
    match code {
        0x1c => 0x0d,        // keypad Enter
        0x1d => 0x11,        // right Ctrl
        0x35 => 0x6f,        // keypad /
        0x38 => 0x12,        // right Alt
        0x47 => 0x24,        // Home
        0x48 => 0x26,        // Up
        0x49 => 0x21,        // Page Up
        0x4b => 0x25,        // Left
        0x4d => 0x27,        // Right
        0x4f => 0x23,        // End
        0x50 => 0x28,        // Down
        0x51 => 0x22,        // Page Down
        0x52 => 0x2d,        // Insert
        0x53 => 0x2e,        // Delete
        0x5b | 0x5c => 0x5b, // Windows keys
        0x5d => 0x5d,        // Menu
        _ => 0,
    }
}

/// The virtual key of set 1 make code `code` (`extended`: E0-prefixed);
/// 0 for none.
pub fn vk_of(code: u8, extended: bool) -> u8 {
    if extended { vk_extended(code) } else { VK.get(usize::from(code)).copied().unwrap_or(0) }
}
