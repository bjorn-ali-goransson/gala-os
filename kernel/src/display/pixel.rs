//! The firmware framebuffer's pixels as the bootloader describes them
//! (Limine's framebuffer feature: bits a pixel, bytes a row, and each of
//! red, green and blue as a mask size and shift in the pixel's
//! little-endian value), and the screen's description gala logs and
//! reports: the mode in use, the modes offered, the screen's EDID.
//!
//! Plain data, tested on the host: `boot::Framebuffer` draws through
//! [`PixelFormat`], which turns gala's `0x00RRGGBB` into the bytes the
//! framebuffer takes. A firmware's GOP is 32 bits a pixel in either
//! order (UEFI's PixelBlueGreenRedReserved8BitPerColor or
//! PixelRedGreenBlueReserved8BitPerColor, or a PixelBitMask), a VBE mode
//! (BIOS) 15, 16, 24 or 32; rows may be padded (a pitch above width x
//! bytes). What cannot be drawn is refused with a [`Refusal`] that says
//! why, never drawn as garbage.

use core::fmt;

use super::edid::EdidInfo;

/// Limine's `LIMINE_FRAMEBUFFER_RGB`, the one memory model there is.
pub const MEMORY_MODEL_RGB: u8 = 1;

/// One colour's bits in a pixel: `size` bits from bit `shift`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    pub size: u8,
    pub shift: u8,
}

impl Channel {
    fn mask(self) -> u32 {
        (((1u64 << self.size) - 1) << self.shift) as u32
    }

    /// An 8-bit value as this channel's, in place: fewer bits keep the
    /// top ones, more repeat them (0xff stays all ones at 10 bits).
    fn place(self, c: u32) -> u32 {
        let size = u32::from(self.size);
        let v = if size <= 8 { c >> (8 - size) } else { (c << (size - 8)) | (c >> (16 - size)) };
        v << self.shift
    }
}

/// A mode as the bootloader describes it (Limine's `limine_framebuffer`
/// and `limine_video_mode` fields), drawable or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mode {
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    /// (size, shift) of red, green and blue.
    pub masks: [u8; 6],
}

impl Mode {
    /// The format to draw this mode with, or why it cannot be drawn.
    pub fn format(&self) -> Result<PixelFormat, Refusal> {
        PixelFormat::check(self)
    }

    pub fn area(&self) -> u64 {
        self.width.saturating_mul(self.height)
    }
}

impl fmt::Display for Mode {
    /// `1920x1080 32 bpp (XRGB8888), pitch 7680`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{} {} bpp", self.width, self.height, self.bpp)?;
        match self.format() {
            Ok(p) => write!(f, " ({})", p.name())?,
            Err(_) => write!(f, " (not drawable)")?,
        }
        write!(f, ", pitch {}", self.pitch)
    }
}

/// Why a framebuffer cannot be drawn on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not Limine's RGB memory model (an indexed or text mode).
    MemoryModel(u8),
    /// Bits a pixel that are not 2, 3 or 4 bytes.
    Bpp(u16),
    /// A colour with no bits, more than 16, or beyond the pixel.
    Channel { colour: &'static str, size: u8, shift: u8 },
    /// Two colours sharing bits.
    Overlap,
    /// A row shorter than the pixels it must hold.
    Pitch { pitch: u64, needed: u64 },
    /// No pixels, or more than an address can reach.
    Size { width: u64, height: u64 },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MemoryModel(m) => write!(f, "memory model {m} is not RGB (1)"),
            Self::Bpp(b) => write!(f, "{b} bits a pixel (gala draws 15/16, 24 and 32)"),
            Self::Channel { colour, size, shift } => {
                write!(f, "{colour} is {size} bits at bit {shift}, which no pixel holds")
            }
            Self::Overlap => write!(f, "red, green and blue overlap"),
            Self::Pitch { pitch, needed } => {
                write!(f, "a row of {pitch} bytes cannot hold the {needed} its pixels need")
            }
            Self::Size { width, height } => write!(f, "{width}x{height} pixels"),
        }
    }
}

/// How `0x00RRGGBB` becomes a framebuffer's pixel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelFormat {
    bpp: u16,
    bytes: u8,
    channels: [Channel; 3],
    fast: Fast,
}

/// The common layouts, encoded without per-channel shifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fast {
    /// Red at 16, green at 8, blue at 0, 8 bits each: the value is gala's.
    Xrgb,
    /// Red at 0, green at 8, blue at 16: red and blue swap.
    Xbgr,
    None,
}

impl PixelFormat {
    pub fn check(m: &Mode) -> Result<Self, Refusal> {
        if m.memory_model != MEMORY_MODEL_RGB {
            return Err(Refusal::MemoryModel(m.memory_model));
        }
        let bytes = m.bpp.div_ceil(8);
        if !(2..=4).contains(&bytes) || m.bpp < 15 {
            return Err(Refusal::Bpp(m.bpp));
        }
        let mut channels = [Channel { size: 0, shift: 0 }; 3];
        for (i, colour) in ["red", "green", "blue"].into_iter().enumerate() {
            let (size, shift) = (m.masks[2 * i], m.masks[2 * i + 1]);
            if size == 0 || size > 16 || u16::from(size) + u16::from(shift) > m.bpp {
                return Err(Refusal::Channel { colour, size, shift });
            }
            channels[i] = Channel { size, shift };
        }
        let [r, g, b] = channels.map(Channel::mask);
        if r & g != 0 || r & b != 0 || g & b != 0 {
            return Err(Refusal::Overlap);
        }
        if m.width == 0 || m.height == 0 || m.width > 1 << 16 || m.height > 1 << 16 {
            return Err(Refusal::Size { width: m.width, height: m.height });
        }
        let needed = m.width * u64::from(bytes);
        if m.pitch < needed {
            return Err(Refusal::Pitch { pitch: m.pitch, needed });
        }
        let eight = |c: Channel, shift| c == Channel { size: 8, shift };
        let fast = if bytes == 4
            && eight(channels[0], 16)
            && eight(channels[1], 8)
            && eight(channels[2], 0)
        {
            Fast::Xrgb
        } else if bytes == 4
            && eight(channels[0], 0)
            && eight(channels[1], 8)
            && eight(channels[2], 16)
        {
            Fast::Xbgr
        } else {
            Fast::None
        };
        Ok(Self { bpp: m.bpp, bytes: bytes as u8, channels, fast })
    }

    /// Bytes a pixel takes in a row.
    pub fn bytes(&self) -> usize {
        usize::from(self.bytes)
    }

    pub fn bpp(&self) -> u16 {
        self.bpp
    }

    /// `0x00RRGGBB` as this format's pixel value (its low `bytes()`
    /// bytes, little-endian, are what the framebuffer holds).
    #[inline]
    pub fn encode(&self, rgb: u32) -> u32 {
        match self.fast {
            Fast::Xrgb => rgb & 0x00ff_ffff,
            Fast::Xbgr => (rgb & 0x00_ff00) | ((rgb >> 16) & 0xff) | ((rgb & 0xff) << 16),
            Fast::None => {
                let [r, g, b] = self.channels;
                r.place((rgb >> 16) & 0xff) | g.place((rgb >> 8) & 0xff) | b.place(rgb & 0xff)
            }
        }
    }

    /// A pixel value back to `0x00RRGGBB` (each colour's top 8 bits,
    /// widened where it has fewer): what a screen check sees.
    pub fn decode(&self, pixel: u32) -> u32 {
        let take = |c: Channel| {
            let v = (pixel >> c.shift) & ((1 << c.size) - 1);
            let size = u32::from(c.size);
            if size >= 8 {
                v >> (size - 8)
            } else {
                // Repeat the bits to fill 8 (5 bits of 31 are 0xff).
                let mut out = 0;
                let mut filled = 0;
                while filled < 8 {
                    out = (out << size) | v;
                    filled += size;
                }
                out >> (filled - 8)
            }
        };
        let [r, g, b] = self.channels;
        (take(r) << 16) | (take(g) << 8) | take(b)
    }

    /// The layout's name in DRM's fourcc style (the value's bits from the
    /// top, little-endian in memory): `XRGB8888` is UEFI's
    /// PixelBlueGreenRedReserved8BitPerColor, `XBGR8888` its
    /// PixelRedGreenBlueReserved8BitPerColor.
    pub fn name(&self) -> &'static str {
        let c = |i: usize| (self.channels[i].size, self.channels[i].shift);
        match (self.bytes, c(0), c(1), c(2)) {
            (4, (8, 16), (8, 8), (8, 0)) => "XRGB8888",
            (4, (8, 0), (8, 8), (8, 16)) => "XBGR8888",
            (4, (8, 24), (8, 16), (8, 8)) => "RGBX8888",
            (4, (8, 8), (8, 16), (8, 24)) => "BGRX8888",
            (4, (10, 20), (10, 10), (10, 0)) => "XRGB2101010",
            (4, (10, 0), (10, 10), (10, 20)) => "XBGR2101010",
            (3, (8, 16), (8, 8), (8, 0)) => "RGB888",
            (3, (8, 0), (8, 8), (8, 16)) => "BGR888",
            (2, (5, 11), (6, 5), (5, 0)) => "RGB565",
            (2, (5, 0), (6, 5), (5, 11)) => "BGR565",
            (2, (5, 10), (5, 5), (5, 0)) => "XRGB1555",
            (2, (5, 0), (5, 5), (5, 10)) => "XBGR1555",
            _ => "a bit-mask layout",
        }
    }

    /// Writes `pixel`'s `bytes()` bytes, little-endian, at `out`.
    pub fn store(&self, pixel: u32, out: &mut [u8]) {
        out[..self.bytes()].copy_from_slice(&pixel.to_le_bytes()[..self.bytes()]);
    }
}

impl fmt::Display for PixelFormat {
    /// `XRGB8888 (32 bpp: red 8 at 16, green 8 at 8, blue 8 at 0)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [r, g, b] = self.channels;
        write!(
            f,
            "{} ({} bpp: red {} at {}, green {} at {}, blue {} at {})",
            self.name(),
            self.bpp,
            r.size,
            r.shift,
            g.size,
            g.shift,
            b.size,
            b.shift
        )
    }
}

/// A framebuffer's memory drawn in `0x00RRGGBB`: what
/// `boot::Framebuffer` draws through (over the firmware's framebuffer)
/// and the host tests draw on (over a buffer). Every draw is clipped to
/// the `width` x `height` pixels; the bytes past a row's pixels (a
/// padded pitch) are never written.
pub struct Surface<'a> {
    mem: &'a mut [u8],
    width: u64,
    height: u64,
    pitch: u64,
    format: PixelFormat,
}

/// Pixels encoded at a time before a copy into the framebuffer.
const CHUNK: usize = 64;

impl<'a> Surface<'a> {
    /// `mem` must hold `pitch * height` bytes (the last row's pixels at
    /// least); `None` otherwise.
    pub fn new(mem: &'a mut [u8], mode: &Mode, format: PixelFormat) -> Option<Self> {
        let last = (mode.height.checked_sub(1)?)
            .checked_mul(mode.pitch)?
            .checked_add(mode.width.checked_mul(format.bytes() as u64)?)?;
        (last <= mem.len() as u64).then_some(Self {
            mem,
            width: mode.width,
            height: mode.height,
            pitch: mode.pitch,
            format,
        })
    }

    pub fn width(&self) -> u64 {
        self.width
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn format(&self) -> PixelFormat {
        self.format
    }

    /// The bytes of row `y` from pixel `x`, `n` pixels long (clipped).
    fn span(&mut self, x: u64, y: u64, n: u64) -> Option<&mut [u8]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let n = n.min(self.width - x);
        let bytes = self.format.bytes() as u64;
        let start = (y * self.pitch + x * bytes) as usize;
        self.mem.get_mut(start..start + (n * bytes) as usize)
    }

    /// Writes a row of `0x00RRGGBB` pixels from (x, y), clipped.
    pub fn write_row(&mut self, x: u64, y: u64, rgb: &[u32]) {
        let format = self.format;
        let bytes = format.bytes();
        let Some(span) = self.span(x, y, rgb.len() as u64) else { return };
        // One loop a layout, the layout chosen once a row: the desktop's
        // every frame comes this way, and the kernel's test builds are
        // barely optimized (a call a pixel made a 1280x800 frame 25 times
        // slower than a plain store).
        match (format.fast, bytes) {
            (Fast::Xrgb, _) => {
                for (out, &c) in span.as_chunks_mut::<4>().0.iter_mut().zip(rgb) {
                    *out = (c & 0x00ff_ffff).to_le_bytes();
                }
            }
            (Fast::Xbgr, _) => {
                for (out, &c) in span.as_chunks_mut::<4>().0.iter_mut().zip(rgb) {
                    *out = [(c >> 16) as u8, (c >> 8) as u8, c as u8, 0];
                }
            }
            (Fast::None, 4) => {
                for (out, &c) in span.as_chunks_mut::<4>().0.iter_mut().zip(rgb) {
                    *out = format.encode(c).to_le_bytes();
                }
            }
            (Fast::None, 3) => {
                for (out, &c) in span.as_chunks_mut::<3>().0.iter_mut().zip(rgb) {
                    let [a, b, d, _] = format.encode(c).to_le_bytes();
                    *out = [a, b, d];
                }
            }
            (Fast::None, _) => {
                for (out, &c) in span.as_chunks_mut::<2>().0.iter_mut().zip(rgb) {
                    let [a, b, _, _] = format.encode(c).to_le_bytes();
                    *out = [a, b];
                }
            }
        }
    }

    /// Fills a rectangle (clipped) with `0x00RRGGBB`.
    pub fn fill_rect(&mut self, x: u64, y: u64, w: u64, h: u64, rgb: u32) {
        let format = self.format;
        let bytes = format.bytes();
        let mut one = [0u8; 4];
        format.store(format.encode(rgb), &mut one);
        let mut pattern = [0u8; CHUNK * 4];
        for px in pattern.chunks_exact_mut(bytes) {
            px.copy_from_slice(&one[..bytes]);
        }
        for yy in y..y.saturating_add(h).min(self.height) {
            let Some(span) = self.span(x, yy, w) else { return };
            for out in span.chunks_mut(CHUNK * bytes) {
                out.copy_from_slice(&pattern[..out.len()]);
            }
        }
    }

    /// Fills the whole screen.
    pub fn fill(&mut self, rgb: u32) {
        self.fill_rect(0, 0, self.width, self.height, rgb);
    }

    /// Draws a grayscale glyph (`rows[y][x]` = coverage 0..=255) at
    /// (x, y), blending `fg` over `bg` (both `0x00RRGGBB`).
    pub fn draw_glyph(&mut self, x: u64, y: u64, rows: &[&[u8]], fg: u32, bg: u32) {
        let mix = |a: u32, b: u32, t: u32, shift: u32| {
            let (a, b) = ((a >> shift) & 0xff, (b >> shift) & 0xff);
            ((a * (255 - t) + b * t) / 255) << shift
        };
        let mut line = [0u32; CHUNK];
        for (dy, row) in rows.iter().enumerate() {
            for (start, part) in row.chunks(CHUNK).enumerate() {
                for (out, &coverage) in line.iter_mut().zip(part) {
                    let t = u32::from(coverage);
                    *out = mix(bg, fg, t, 16) | mix(bg, fg, t, 8) | mix(bg, fg, t, 0);
                }
                let at = x + (start * CHUNK) as u64;
                self.write_row(at, y + dy as u64, &line[..part.len()]);
            }
        }
    }
}

/// The modes kept from the bootloader's list (OVMF's GOP offers 30,
/// SeaBIOS's VBE 66 in three depths).
pub const MAX_MODES: usize = 128;

/// The screen as the boot found it: the framebuffer's mode, whether gala
/// draws on it, the modes the firmware offered and the screen's EDID.
/// Kept for the boot's log lines and the hardware report.
#[derive(Clone, Copy, Debug)]
pub struct Screen {
    pub current: Mode,
    pub verdict: Result<PixelFormat, Refusal>,
    pub modes: [Mode; MAX_MODES],
    /// Modes the bootloader listed (more than `MAX_MODES` are counted,
    /// not kept); `None` where it lists none (a response revision 0).
    pub mode_count: Option<u64>,
    pub edid: Option<EdidInfo>,
    /// The EDID blob's size as given (0: none).
    pub edid_size: u64,
    /// Described from a kernel handover's record, which carries the mode
    /// alone: the modes and the EDID are in the first generation's log.
    pub handed_over: bool,
}

impl Screen {
    pub fn new(current: Mode) -> Self {
        Self {
            current,
            verdict: current.format(),
            modes: [Mode::default(); MAX_MODES],
            mode_count: None,
            edid: None,
            edid_size: 0,
            handed_over: false,
        }
    }

    /// The modes kept from the list.
    pub fn modes(&self) -> &[Mode] {
        let n = self.mode_count.unwrap_or(0).min(MAX_MODES as u64) as usize;
        &self.modes[..n]
    }

    /// The largest drawable mode offered (most pixels; of those, the most
    /// bits a pixel).
    pub fn largest(&self) -> Option<Mode> {
        self.modes()
            .iter()
            .filter(|m| m.format().is_ok())
            .max_by_key(|m| (m.area(), m.bpp))
            .copied()
    }

    /// The drawable mode offered at the EDID's preferred size (a
    /// panel's native resolution), the most bits a pixel of those.
    pub fn native(&self) -> Option<Mode> {
        let (w, h) = self.edid.and_then(|e| e.preferred)?;
        self.modes()
            .iter()
            .filter(|m| (m.width, m.height) == (u64::from(w), u64::from(h)) && m.format().is_ok())
            .max_by_key(|m| m.bpp)
            .copied()
    }

    /// What the boot says of the mode in use against the screen's
    /// preferred one and the modes offered.
    pub fn choice(&self) -> Choice {
        let current = (self.current.width, self.current.height);
        if self.handed_over {
            return Choice::HandedOver;
        }
        match self.edid.and_then(|e| e.preferred) {
            Some((w, h)) if current == (u64::from(w), u64::from(h)) => Choice::Native,
            Some((w, h)) => match self.native() {
                Some(m) => Choice::NotNative(m),
                None => Choice::NativeNotOffered(w, h),
            },
            None => match self.largest() {
                Some(m) if m.area() > self.current.area() => Choice::Smaller(m),
                _ => Choice::NoEdid,
            },
        }
    }
}

impl Screen {
    /// The hardware report's `[display]` lines: the framebuffer in full,
    /// what a first boot on a laptop needs to say about its screen
    /// (ARCHITECTURE "The firmware's framebuffer"). No serial number:
    /// `EdidInfo` keeps none.
    pub fn report(&self, o: &mut impl fmt::Write) -> fmt::Result {
        let m = self.current;
        writeln!(
            o,
            "  the firmware's framebuffer: {}x{}, {} bits a pixel, {} bytes a row ({} for the pixels), memory model {}",
            m.width,
            m.height,
            m.bpp,
            m.pitch,
            m.width * u64::from(m.bpp.div_ceil(8)),
            m.memory_model
        )?;
        let k = m.masks;
        writeln!(
            o,
            "  masks: red {} at {}, green {} at {}, blue {} at {}",
            k[0], k[1], k[2], k[3], k[4], k[5]
        )?;
        match self.verdict {
            Ok(p) => writeln!(o, "  drawn as {p}")?,
            Err(why) => writeln!(o, "  not drawn: {why} (the console stayed on the serial port)")?,
        }
        match self.mode_count {
            Some(n) if n as usize > self.modes().len() => writeln!(
                o,
                "  modes offered: {n}, the first {}: {}",
                self.modes().len(),
                ModeList(self.modes())
            )?,
            Some(n) => writeln!(o, "  modes offered: {n}: {}", ModeList(self.modes()))?,
            None if self.handed_over => writeln!(o, "  modes offered: {HANDED_OVER}")?,
            None => writeln!(o, "  modes offered: not listed by the bootloader")?,
        }
        match self.edid {
            Some(e) => writeln!(o, "  EDID ({} bytes): {e}", self.edid_size)?,
            None if self.edid_size != 0 => {
                writeln!(o, "  EDID: {} bytes that are not one", self.edid_size)?
            }
            None if self.handed_over => writeln!(o, "  EDID: {HANDED_OVER}")?,
            None => writeln!(o, "  EDID: none from the firmware")?,
        }
        if let Some(t) = self.edid.and_then(|e| e.timing)
            && t.mm.0 != 0
        {
            // Pixels an inch at the preferred mode (25.4 mm an inch).
            let ppi = u64::from(t.width) * 254 / (u64::from(t.mm.0) * 10);
            writeln!(
                o,
                "  panel: {}x{} mm, about {ppi} pixels an inch at its preferred mode",
                t.mm.0, t.mm.1
            )?;
        }
        writeln!(o, "  in use: {}x{}: {}", m.width, m.height, self.choice())
    }
}

/// How the mode in use compares with what the screen and the firmware
/// offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The EDID's preferred mode.
    Native,
    /// Not the EDID's preferred mode, which this one offered is.
    NotNative(Mode),
    /// The EDID's preferred size is not among the modes offered.
    NativeNotOffered(u32, u32),
    /// No EDID, and a larger mode is offered (the firmware's own mode is
    /// kept: a laptop's firmware starts in its panel's).
    Smaller(Mode),
    /// No EDID, and nothing larger offered (or no list).
    NoEdid,
    /// A kernel handover's: the mode the first generation was given.
    HandedOver,
}

/// What a handover's screen says of its modes and EDID.
pub const HANDED_OVER: &str =
    "not carried over a kernel handover (the first generation's log has them)";

impl fmt::Display for Choice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native => write!(f, "the screen's preferred (native) mode"),
            Self::NotNative(m) => write!(
                f,
                "not the screen's preferred mode {}x{}, which is offered (limine.conf's `resolution: {}x{}x{}` would choose it)",
                m.width, m.height, m.width, m.height, m.bpp
            ),
            Self::NativeNotOffered(w, h) => {
                write!(f, "the screen's preferred mode {w}x{h} is not among the modes offered")
            }
            Self::Smaller(m) => write!(
                f,
                "the firmware's mode (no EDID says which is the screen's own); the largest offered is {}x{}",
                m.width, m.height
            ),
            Self::NoEdid => {
                write!(
                    f,
                    "the firmware's mode (no EDID says which is the screen's own), the largest offered"
                )
            }
            Self::HandedOver => write!(f, "the mode the first generation was given (handed over)"),
        }
    }
}

/// The modes offered, one line: `640x480, 800x600, 1024x768x16, ...`
/// (bits a pixel where not 32, `!` after one gala cannot draw).
pub struct ModeList<'a>(pub &'a [Mode]);

impl fmt::Display for ModeList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, m) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{}x{}", m.width, m.height)?;
            if m.bpp != 32 {
                write!(f, "x{}", m.bpp)?;
            }
            if m.format().is_err() {
                write!(f, "!")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
