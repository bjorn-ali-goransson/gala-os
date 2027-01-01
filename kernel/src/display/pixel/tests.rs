//! The framebuffer formats a firmware gives, drawn into buffers: each
//! layout's bytes, padded rows untouched, clipping, and the refusals.

use super::*;
use alloc::string::String;
use alloc::vec;

fn mode(width: u64, height: u64, pitch: u64, bpp: u16, masks: [u8; 6]) -> Mode {
    Mode { width, height, pitch, bpp, memory_model: MEMORY_MODEL_RGB, masks }
}

/// UEFI's PixelBlueGreenRedReserved8BitPerColor (OVMF, most GOPs).
const XRGB: [u8; 6] = [8, 16, 8, 8, 8, 0];
/// UEFI's PixelRedGreenBlueReserved8BitPerColor.
const XBGR: [u8; 6] = [8, 0, 8, 8, 8, 16];
const RGB565: [u8; 6] = [5, 11, 6, 5, 5, 0];
const XRGB1555: [u8; 6] = [5, 10, 5, 5, 5, 0];
const RGB30: [u8; 6] = [10, 20, 10, 10, 10, 0];

fn text(v: impl core::fmt::Display) -> String {
    let mut s = String::new();
    core::fmt::write(&mut s, format_args!("{v}")).unwrap();
    s
}

#[test]
fn every_layout_encodes_gala_colours() {
    let orange = 0x00ff_8000;
    let cases: &[(u16, [u8; 6], &str, u32)] = &[
        (32, XRGB, "XRGB8888", 0x00ff_8000),
        (32, XBGR, "XBGR8888", 0x0000_80ff),
        (24, XRGB, "RGB888", 0x00ff_8000),
        (24, XBGR, "BGR888", 0x0000_80ff),
        (16, RGB565, "RGB565", 0xfc00),
        (15, XRGB1555, "XRGB1555", 0x7e00),
        (16, XRGB1555, "XRGB1555", 0x7e00),
        (32, RGB30, "XRGB2101010", 0x3ff8_0800),
        (32, [8, 24, 8, 16, 8, 8], "RGBX8888", 0xff80_0000),
    ];
    for &(bpp, masks, name, want) in cases {
        let f = mode(4, 1, 16, bpp, masks).format().unwrap();
        assert_eq!(f.name(), name, "{bpp} {masks:?}");
        assert_eq!(f.encode(orange), want, "{name}");
        // White is every bit of every colour, black none.
        let all = masks.chunks(2).fold(0u32, |a, c| a | (((1u32 << c[0]) - 1) << c[1]));
        assert_eq!(f.encode(0xffffff), all, "{name}");
        assert_eq!(f.encode(0), 0, "{name}");
        // And back: the top bits of each colour (fewer than 8 are
        // widened by repeating them: 0x80 in 6 bits comes back 0x82).
        let back = f.decode(f.encode(orange));
        let near =
            (0..3).all(|k| ((back >> (8 * k)) & 0xff).abs_diff((orange >> (8 * k)) & 0xff) < 8);
        assert!(near && (masks[0] < 8 || back == orange), "{name}: {back:06x}");
    }
    // 5:6:5 keeps each colour's top bits; widened back by repetition.
    let f = mode(1, 1, 2, 16, RGB565).format().unwrap();
    assert_eq!(f.decode(f.encode(0x123456)), 0x103452);
    assert_eq!(f.decode(f.encode(0xffffff)), 0xffffff);
    // 10 bits a colour repeat the top bits: 0x80 becomes 0x202.
    let f = mode(1, 1, 4, 32, RGB30).format().unwrap();
    assert_eq!(f.encode(0x000080), 0x202);
}

#[test]
fn formats_are_named_in_the_log() {
    let f = mode(4, 1, 16, 32, XRGB).format().unwrap();
    assert_eq!(text(f), "XRGB8888 (32 bpp: red 8 at 16, green 8 at 8, blue 8 at 0)");
    let odd = mode(4, 1, 16, 32, [6, 0, 6, 8, 6, 16]).format().unwrap();
    assert_eq!(odd.name(), "a bit-mask layout");
    assert_eq!(odd.encode(0xffffff), 0x3f3f3f);
}

#[test]
fn what_cannot_be_drawn_is_refused_with_its_reason() {
    let m = |f: fn(&mut Mode)| {
        let mut m = mode(640, 480, 2560, 32, XRGB);
        f(&mut m);
        m.format()
    };
    assert_eq!(m(|m| m.memory_model = 0), Err(Refusal::MemoryModel(0)));
    assert_eq!(m(|m| m.bpp = 8), Err(Refusal::Bpp(8)));
    assert_eq!(m(|m| m.bpp = 64), Err(Refusal::Bpp(64)));
    assert_eq!(m(|m| m.masks[2] = 0), Err(Refusal::Channel { colour: "green", size: 0, shift: 8 }));
    assert_eq!(m(|m| m.masks[1] = 28), Err(Refusal::Channel { colour: "red", size: 8, shift: 28 }));
    assert_eq!(m(|m| m.masks[5] = 4), Err(Refusal::Overlap));
    assert_eq!(m(|m| m.pitch = 2556), Err(Refusal::Pitch { pitch: 2556, needed: 2560 }));
    assert_eq!(m(|m| m.height = 0), Err(Refusal::Size { width: 640, height: 0 }));
    // 24 bits a pixel need 1920 bytes a row of 640.
    assert_eq!(
        m(|m| {
            m.bpp = 24;
            m.pitch = 1919
        }),
        Err(Refusal::Pitch { pitch: 1919, needed: 1920 })
    );
    assert_eq!(text(Refusal::Bpp(8)), "8 bits a pixel (gala draws 15/16, 24 and 32)");
    assert_eq!(
        text(Refusal::Pitch { pitch: 2556, needed: 2560 }),
        "a row of 2556 bytes cannot hold the 2560 its pixels need"
    );
}

/// A framebuffer of `m` in a buffer, its padding bytes 0xaa.
fn buffer(m: &Mode) -> alloc::vec::Vec<u8> {
    vec![0xaa; (m.pitch * m.height) as usize]
}

#[test]
fn rows_are_drawn_in_each_format_and_padding_is_never_written() {
    for (bpp, masks) in [(32, XRGB), (32, XBGR), (24, XRGB), (16, RGB565), (32, RGB30)] {
        let bytes = u64::from(bpp).div_ceil(8);
        // 5 pixels a row in a pitch padded to 8 + 3 pixels' bytes.
        let m = mode(5, 3, 8 * bytes + 3, bpp, masks);
        let f = m.format().unwrap();
        let mut mem = buffer(&m);
        let mut s = Surface::new(&mut mem, &m, f).unwrap();
        s.fill(0x112233);
        s.write_row(1, 1, &[0xff0000, 0x00ff00, 0x0000ff, 0xffffff, 0x123456]);
        s.fill_rect(3, 2, 10, 10, 0xff8000);
        let at = |x: u64, y: u64| {
            let i = (y * m.pitch + x * bytes) as usize;
            let mut v = [0u8; 4];
            v[..bytes as usize].copy_from_slice(&mem[i..i + bytes as usize]);
            f.decode(u32::from_le_bytes(v))
        };
        let near = |a: u32, b: u32| {
            (0..3).all(|k| ((a >> (8 * k)) & 0xff).abs_diff((b >> (8 * k)) & 0xff) < 8)
        };
        assert!(near(at(0, 0), 0x112233), "{} {:06x}", f.name(), at(0, 0));
        assert_eq!(at(1, 1), 0xff0000, "{}", f.name());
        assert_eq!(at(2, 1), 0x00ff00, "{}", f.name());
        assert_eq!(at(3, 1), 0x0000ff, "{}", f.name());
        assert_eq!(at(4, 1), 0xffffff, "{}", f.name());
        assert!(near(at(0, 1), 0x112233), "{}", f.name());
        assert_eq!(at(3, 2), at(4, 2));
        assert!(near(at(4, 2), 0xff8000), "{}", f.name());
        assert!(near(at(2, 2), 0x112233), "{}", f.name());
        for y in 0..m.height {
            let pad = &mem[(y * m.pitch + m.width * bytes) as usize..((y + 1) * m.pitch) as usize];
            assert!(pad.iter().all(|&b| b == 0xaa), "{}: row {y}'s padding written", f.name());
        }
    }
}

#[test]
fn draws_are_clipped_to_the_screen() {
    let m = mode(70, 2, 70 * 3 + 2, 24, XRGB);
    let f = m.format().unwrap();
    let mut mem = buffer(&m);
    let mut s = Surface::new(&mut mem, &m, f).unwrap();
    // A row longer than the screen (and than one chunk), from x 60.
    s.write_row(60, 0, &[0xffffff; 100]);
    s.write_row(70, 0, &[0; 4]);
    s.write_row(0, 2, &[0; 4]);
    s.fill_rect(65, 1, 1000, 1000, 0x010203);
    s.draw_glyph(68, 1, &[&[255, 255, 255, 255]], 0xffffff, 0);
    assert!(mem[..60 * 3].iter().all(|&b| b == 0xaa));
    assert!(mem[60 * 3..70 * 3].iter().all(|&b| b == 0xff));
    assert_eq!(&mem[70 * 3..72 * 3 - 4], &[0xaa, 0xaa]);
    let row1 = (m.pitch) as usize;
    assert_eq!(&mem[row1 + 65 * 3..row1 + 68 * 3], &[3, 2, 1, 3, 2, 1, 3, 2, 1]);
    assert_eq!(&mem[row1 + 68 * 3..row1 + 70 * 3], &[0xff; 6]);
    assert_eq!(&mem[row1 + 70 * 3..], &[0xaa, 0xaa]);
    // A buffer too small for the mode is no surface.
    let mut short = vec![0u8; 70 * 3];
    assert!(Surface::new(&mut short, &m, f).is_none());
}

#[test]
fn a_glyph_blends_fg_over_bg() {
    let m = mode(4, 1, 8, 16, RGB565);
    let f = m.format().unwrap();
    let mut mem = buffer(&m);
    let mut s = Surface::new(&mut mem, &m, f).unwrap();
    s.draw_glyph(0, 0, &[&[0, 255, 128]], 0xffffff, 0x000000);
    let px = |i: usize| u16::from_le_bytes([mem[2 * i], mem[2 * i + 1]]);
    assert_eq!((px(0), px(1)), (0, 0xffff));
    assert_eq!(f.decode(u32::from(px(2))), f.decode(f.encode(0x808080)));
    assert_eq!(px(3), 0xaaaa);
}

fn screen(current: Mode, modes: &[Mode], preferred: Option<(u32, u32)>) -> Screen {
    let mut s = Screen::new(current);
    s.modes[..modes.len()].copy_from_slice(modes);
    s.mode_count = Some(modes.len() as u64);
    s.edid = preferred.map(|p| {
        let mut e = crate::display::edid::parse_edid(&edid_with(p)).unwrap();
        e.preferred = Some(p);
        e
    });
    s
}

fn edid_with(_p: (u32, u32)) -> [u8; 128] {
    let mut e = [0u8; 128];
    e[..8].copy_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
    e
}

#[test]
fn the_mode_in_use_against_the_screens_preferred_one() {
    let m = |w, h| mode(w, h, w * 4, 32, XRGB);
    let offered =
        [m(640, 480), m(800, 600), m(1280, 800), m(1920, 1080), mode(2560, 1600, 2560, 8, XRGB)];
    // The firmware started at 1280x800; the panel is 1920x1080.
    let s = screen(m(1280, 800), &offered, Some((1920, 1080)));
    assert_eq!(s.choice(), Choice::NotNative(m(1920, 1080)));
    assert_eq!(
        text(s.choice()),
        "not the screen's preferred mode 1920x1080, which is offered (limine.conf's `resolution: 1920x1080x32` would choose it)"
    );
    assert_eq!(screen(m(1920, 1080), &offered, Some((1920, 1080))).choice(), Choice::Native);
    // A 2560x1600 panel whose only mode at that size cannot be drawn.
    assert_eq!(
        screen(m(1920, 1080), &offered, Some((2560, 1600))).choice(),
        Choice::NativeNotOffered(2560, 1600)
    );
    // No EDID: the largest drawable mode (not the 8-bit one).
    assert_eq!(screen(m(800, 600), &offered, None).choice(), Choice::Smaller(m(1920, 1080)));
    assert_eq!(screen(m(1920, 1080), &offered, None).choice(), Choice::NoEdid);
    assert_eq!(text(ModeList(&offered[3..])), "1920x1080, 2560x1600x8!");
}

#[test]
fn the_hardware_reports_display_section() {
    let m = |w, h| mode(w, h, w * 4, 32, XRGB);
    let mut s = screen(m(1280, 800), &[m(1280, 800), m(2560, 1600)], None);
    s.edid = crate::display::edid::parse_edid(&crate::display::edid::tests::panel());
    s.edid_size = 128;
    s.current.pitch = 5376; // a GOP that pads its rows
    let mut out = String::new();
    s.report(&mut out).unwrap();
    assert_eq!(
        out,
        "  the firmware's framebuffer: 1280x800, 32 bits a pixel, 5376 bytes a row (5120 for the pixels), memory model 1\n\
         \x20 masks: red 8 at 16, green 8 at 8, blue 8 at 0\n\
         \x20 drawn as XRGB8888 (32 bpp: red 8 at 16, green 8 at 8, blue 8 at 0)\n\
         \x20 modes offered: 2: 1280x800, 2560x1600\n\
         \x20 EDID (128 bytes): BOE product 0x0a1c \"NE160QDM-NY1\" (2023, EDID 1.4, DisplayPort, 8 bits a colour, 34x22 cm), preferred 2560x1600 at 120 Hz\n\
         \x20 panel: 344x215 mm, about 189 pixels an inch at its preferred mode\n\
         \x20 in use: 1280x800: not the screen's preferred mode 2560x1600, which is offered (limine.conf's `resolution: 2560x1600x32` would choose it)\n"
    );
    // A refused framebuffer says why; no modes listed, no EDID.
    let mut r = Screen::new(mode(640, 480, 640, 8, XRGB));
    r.verdict = r.current.format();
    let mut out = String::new();
    r.report(&mut out).unwrap();
    assert!(out.contains("  not drawn: 8 bits a pixel (gala draws 15/16, 24 and 32) (the console stayed on the serial port)\n"), "{out}");
    assert!(
        out.contains(
            "  modes offered: not listed by the bootloader\n  EDID: none from the firmware\n"
        ),
        "{out}"
    );
    assert!(!out.contains("SERIAL"));
    // A handover's screen: the mode alone, and it says where the rest is.
    let h = Screen { handed_over: true, ..Screen::new(m(1280, 800)) };
    let mut out = String::new();
    h.report(&mut out).unwrap();
    assert!(out.contains("  modes offered: not carried over a kernel handover"), "{out}");
    assert!(out.contains("  EDID: not carried over a kernel handover"), "{out}");
    assert_eq!(h.choice(), Choice::HandedOver);
}
