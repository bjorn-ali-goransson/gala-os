//! What gala reads from a screen's EDID (VESA E-EDID 1.3/1.4, the
//! 128-byte base block): who made the screen, its preferred mode (the
//! first detailed timing: a laptop panel's native one), its size and
//! name. The serial number (bytes 12-15, and a 0xFF descriptor) is never
//! read: it identifies one panel, and gala's logs and hardware reports
//! carry no serial numbers.
//!
//! Two sources give one: virtio-gpu's GET_EDID (`virtio_gpu`) and the
//! bootloader's framebuffer (Limine's `edid`, the firmware's
//! EFI_EDID_ACTIVE or VBE/DDC's answer).

/// The base block's fixed header.
const MAGIC: [u8; 8] = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0];

/// A detailed timing: the active area, the refresh rate (Hz, rounded)
/// and the image's size on the screen in millimetres (0 when not given).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    pub width: u32,
    pub height: u32,
    pub hz: u32,
    pub mm: (u32, u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdidInfo {
    /// The PNP id's three letters (`BOE`, `AUO`, `SDC`, `QEM`).
    pub manufacturer: [u8; 3],
    /// The manufacturer's product code.
    pub product: u16,
    /// The first detailed timing's active size: the preferred mode.
    pub preferred: Option<(u32, u32)>,
    /// That timing in full.
    pub timing: Option<Timing>,
    /// EDID version and revision (1.4: `(1, 4)`).
    pub version: (u8, u8),
    /// Year of manufacture (0 when not given).
    pub year: u16,
    /// The screen's size in centimetres (0 when not given: a projector).
    pub cm: (u8, u8),
    /// A digital input, and (EDID 1.4) its bits per colour (0: not
    /// given) and its interface (0 undefined, 1 DVI, 2 HDMI-a, 3 HDMI-b,
    /// 4 MDDI, 5 DisplayPort).
    pub digital: bool,
    pub bits_per_colour: u8,
    pub interface: u8,
    /// The 0xFC descriptor's name, up to 13 bytes (`len` of them).
    pub name: [u8; 13],
    pub name_len: u8,
    /// The extension blocks the base block announces (CTA-861, DisplayID).
    pub extensions: u8,
    /// Whether the base block's 128 bytes sum to 0 (mod 256).
    pub checksum_ok: bool,
}

impl EdidInfo {
    pub fn manufacturer(&self) -> &str {
        core::str::from_utf8(&self.manufacturer).unwrap_or("???")
    }

    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..usize::from(self.name_len)]).unwrap_or("")
    }

    pub fn interface_name(&self) -> &'static str {
        match (self.digital, self.interface) {
            (false, _) => "analog",
            (true, 1) => "DVI",
            (true, 2 | 3) => "HDMI",
            (true, 4) => "MDDI",
            (true, 5) => "DisplayPort",
            (true, _) => "digital",
        }
    }
}

impl core::fmt::Display for EdidInfo {
    /// `BOE product 0x0a1c "NE160QDM-NY1" (2023, EDID 1.4, DisplayPort,
    /// 8 bits a colour, 34x22 cm), preferred 2560x1600 at 165 Hz`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} product {:#06x}", self.manufacturer(), self.product)?;
        if self.name_len > 0 {
            write!(f, " \"{}\"", self.name())?;
        }
        write!(f, " (")?;
        if self.year != 0 {
            write!(f, "{}, ", self.year)?;
        }
        write!(f, "EDID {}.{}, {}", self.version.0, self.version.1, self.interface_name())?;
        if self.bits_per_colour != 0 {
            write!(f, ", {} bits a colour", self.bits_per_colour)?;
        }
        if self.cm != (0, 0) {
            write!(f, ", {}x{} cm", self.cm.0, self.cm.1)?;
        }
        if self.extensions != 0 {
            write!(f, ", {} extension block(s)", self.extensions)?;
        }
        if !self.checksum_ok {
            write!(f, ", bad checksum")?;
        }
        write!(f, ")")?;
        match self.timing {
            Some(t) => write!(f, ", preferred {}x{} at {} Hz", t.width, t.height, t.hz),
            None => write!(f, ", no preferred mode"),
        }
    }
}

/// A detailed timing descriptor (18 bytes, pixel clock not 0).
fn timing(d: &[u8]) -> Timing {
    let hi = |b: u8| u32::from(b >> 4) << 8;
    let lo = |b: u8| u32::from(b & 0xf) << 8;
    let clock = u32::from(u16::from_le_bytes([d[0], d[1]])) * 10_000;
    let (width, hblank) = (u32::from(d[2]) | hi(d[4]), u32::from(d[3]) | lo(d[4]));
    let (height, vblank) = (u32::from(d[5]) | hi(d[7]), u32::from(d[6]) | lo(d[7]));
    let total = u64::from(width + hblank) * u64::from(height + vblank);
    let hz = (u64::from(clock) + total / 2).checked_div(total).unwrap_or(0) as u32;
    let mm = (u32::from(d[12]) | hi(d[14]), u32::from(d[13]) | lo(d[14]));
    Timing { width, height, hz, mm }
}

pub fn parse_edid(e: &[u8]) -> Option<EdidInfo> {
    if e.len() < 128 || e[..8] != MAGIC {
        return None;
    }
    // Bytes 8-9: three 5-bit letters (1 = 'A'), big-endian.
    let id = u16::from_be_bytes([e[8], e[9]]);
    let letter = |shift: u16| b'A' - 1 + ((id >> shift) & 0x1f) as u8;
    let manufacturer = [letter(10), letter(5), letter(0)];
    let product = u16::from_le_bytes([e[10], e[11]]);
    // Byte 17: the year less 1990 (0 and 0xff: not given).
    let year = if e[17] == 0 || e[17] == 0xff { 0 } else { 1990 + u16::from(e[17]) };
    let digital = e[20] & 0x80 != 0;
    // EDID 1.4's digital input: bits 6-4 the colour depth (1: 6 bits, up
    // to 6: 16 bits), bits 3-0 the interface.
    let (bits_per_colour, interface) = if digital && (e[18], e[19]) >= (1, 4) {
        let depth = (e[20] >> 4) & 7;
        (if (1..=6).contains(&depth) { 4 + 2 * depth } else { 0 }, e[20] & 0xf)
    } else {
        (0, 0)
    };
    let mut info = EdidInfo {
        manufacturer,
        product,
        preferred: None,
        timing: None,
        version: (e[18], e[19]),
        year,
        cm: (e[21], e[22]),
        digital,
        bits_per_colour,
        interface,
        name: [0; 13],
        name_len: 0,
        extensions: e[126],
        checksum_ok: e[..128].iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0,
    };
    // The four 18-byte descriptors from byte 54. The first is a detailed
    // timing when its pixel clock is not 0 (the preferred mode); the
    // others may be timings too, or display descriptors (pixel clock 0,
    // a tag at byte 3): 0xFC the name. 0xFF, the serial number, is
    // skipped.
    for (i, d) in e[54..126].chunks_exact(18).enumerate() {
        if d[0] != 0 || d[1] != 0 {
            if i == 0 {
                let t = timing(d);
                info.preferred = Some((t.width, t.height));
                info.timing = Some(t);
            }
        } else if d[3] == 0xfc {
            let text = &d[5..18];
            let len = text.iter().position(|&b| b == b'\n').unwrap_or(text.len());
            let text = text[..len].trim_ascii_end();
            if text.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
                info.name[..text.len()].copy_from_slice(text);
                info.name_len = text.len() as u8;
            }
        }
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A laptop panel's EDID 1.4 base block, written from the
    /// specification's layout: "BOE", product 0x0a1c, a serial number,
    /// 2023, DisplayPort with 8 bits a colour, 34 x 22 cm, a 2560 x 1600
    /// timing at 120 Hz (pixel clock 565.98 MHz, 2720 x 1734 total), the
    /// name, the serial number's descriptor, and the checksum.
    pub fn panel() -> [u8; 128] {
        let mut e = [0u8; 128];
        e[..8].copy_from_slice(&MAGIC);
        // B=2, O=15, E=5: 0b0_00010_01111_00101.
        e[8..10].copy_from_slice(&((2u16 << 10) | (15 << 5) | 5).to_be_bytes());
        e[10..12].copy_from_slice(&0x0a1cu16.to_le_bytes());
        e[12..16].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        e[17] = 33;
        e[18] = 1;
        e[19] = 4;
        e[20] = 0x80 | (2 << 4) | 5;
        e[21] = 34;
        e[22] = 22;
        let d = &mut e[54..72];
        d[..2].copy_from_slice(&56_598u16.to_le_bytes());
        d[2] = 0x00; // 2560 = 0xa00
        d[3] = 0xa0; // 160 = 0x0a0 blanking
        d[4] = 0xa0;
        d[5] = 0x40; // 1600 = 0x640
        d[6] = 0x86; // 134 = 0x086
        d[7] = 0x60;
        d[12] = 0x58; // 344 mm = 0x158
        d[13] = 0xd7; // 215 mm = 0x0d7
        d[14] = 0x10;
        let name = &mut e[72..90];
        name[3] = 0xfc;
        name[5..18].copy_from_slice(b"NE160QDM-NY1\n");
        let serial = &mut e[90..108];
        serial[3] = 0xff;
        serial[5..18].copy_from_slice(b"SERIAL12345\n ");
        let sum = e[..127].iter().fold(0u8, |s, &b| s.wrapping_add(b));
        e[127] = 0u8.wrapping_sub(sum);
        e
    }

    #[test]
    fn a_laptop_panel() {
        let info = parse_edid(&panel()).unwrap();
        assert_eq!(info.manufacturer(), "BOE");
        assert_eq!(info.product, 0x0a1c);
        assert_eq!(info.preferred, Some((2560, 1600)));
        assert_eq!(
            info.timing,
            Some(Timing { width: 2560, height: 1600, hz: 120, mm: (344, 215) })
        );
        assert_eq!((info.year, info.version, info.cm), (2023, (1, 4), (34, 22)));
        assert_eq!(
            (info.digital, info.bits_per_colour, info.interface_name()),
            (true, 8, "DisplayPort")
        );
        assert_eq!(info.name(), "NE160QDM-NY1");
        assert!(info.checksum_ok);
        let mut line = alloc::string::String::new();
        core::fmt::write(&mut line, format_args!("{info}")).unwrap();
        assert_eq!(
            line,
            "BOE product 0x0a1c \"NE160QDM-NY1\" (2023, EDID 1.4, DisplayPort, 8 bits a colour, 34x22 cm), preferred 2560x1600 at 120 Hz"
        );
        // The serial number is nowhere in what is kept.
        assert!(!line.contains("SERIAL") && !line.contains("beef"));
    }

    #[test]
    fn what_is_not_an_edid() {
        let e = panel();
        assert_eq!(parse_edid(&e[..100]), None);
        let mut bad = e;
        bad[0] = 1;
        assert_eq!(parse_edid(&bad), None);
        let mut sum = e;
        sum[127] ^= 1;
        assert!(!parse_edid(&sum).unwrap().checksum_ok);
        // No detailed timing first: no preferred mode.
        let mut none = e;
        none[54..56].fill(0);
        let info = parse_edid(&none).unwrap();
        assert_eq!((info.preferred, info.timing), (None, None));
    }
}
