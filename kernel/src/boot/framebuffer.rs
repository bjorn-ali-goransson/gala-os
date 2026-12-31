//! The bootloader-provided framebuffer (UEFI's GOP, or a VBE mode Limine
//! set on a BIOS machine), drawn through `display::pixel`: every format
//! that module accepts (32, 24, 16 and 15 bits a pixel, either colour
//! order, 10 bits a colour, padded rows).

use crate::display::pixel::{Mode, PixelFormat, Refusal, Surface};

use super::limine::RawFramebuffer;

pub struct Framebuffer {
    surface: Surface<'static>,
    mode: Mode,
}

impl Framebuffer {
    /// The framebuffer's mode as the bootloader describes it.
    pub(super) fn mode_of(raw: &RawFramebuffer) -> Mode {
        Mode {
            width: raw.width,
            height: raw.height,
            pitch: raw.pitch,
            bpp: raw.bpp,
            memory_model: raw.memory_model,
            masks: [
                raw.red_mask_size,
                raw.red_mask_shift,
                raw.green_mask_size,
                raw.green_mask_shift,
                raw.blue_mask_size,
                raw.blue_mask_shift,
            ],
        }
    }

    /// The framebuffer, or why gala cannot draw on it.
    ///
    /// # Safety
    /// `raw.address` must map `raw.pitch * raw.height` bytes of framebuffer
    /// memory, valid for `'static`, that no other code accesses.
    pub(super) unsafe fn from_raw(raw: &RawFramebuffer) -> Result<Self, Refusal> {
        let mode = Self::mode_of(raw);
        let format = PixelFormat::check(&mode)?;
        let size = Refusal::Size { width: mode.width, height: mode.height };
        let len = mode.pitch.checked_mul(mode.height).ok_or(size)?;
        if raw.address.is_null() || usize::try_from(len).is_err() {
            return Err(size);
        }
        // SAFETY: the caller guarantees `len` bytes of framebuffer memory
        // at `address` for `'static`, touched by nothing else; it is
        // ordinary (write-combining) memory, so a byte slice over it is
        // sound.
        let mem = unsafe { core::slice::from_raw_parts_mut(raw.address, len as usize) };
        let surface = Surface::new(mem, &mode, format).ok_or(size)?;
        Ok(Self { surface, mode })
    }

    pub fn width(&self) -> u64 {
        self.mode.width
    }

    pub fn height(&self) -> u64 {
        self.mode.height
    }

    pub fn pitch(&self) -> u64 {
        self.mode.pitch
    }

    pub fn bpp(&self) -> u16 {
        self.mode.bpp
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn format(&self) -> PixelFormat {
        self.surface.format()
    }

    /// Fills a rectangle (clipped to the screen) with `0x00RRGGBB`.
    pub fn fill_rect(&mut self, x: u64, y: u64, w: u64, h: u64, rgb: u32) {
        self.surface.fill_rect(x, y, w, h, rgb);
    }

    /// Draws a grayscale glyph (`rows[y][x]` = coverage 0..=255) at (x, y),
    /// blending `fg` over `bg` (both `0x00RRGGBB`).
    pub fn draw_glyph(&mut self, x: u64, y: u64, rows: &[&[u8]], fg: u32, bg: u32) {
        self.surface.draw_glyph(x, y, rows, fg, bg);
    }

    /// Writes a row of `0x00RRGGBB` pixels starting at (x, y), clipped to
    /// the screen.
    pub fn write_row(&mut self, x: u64, y: u64, rgb: &[u32]) {
        self.surface.write_row(x, y, rgb);
    }

    /// Fills the whole screen with `0x00RRGGBB`.
    pub fn fill(&mut self, rgb: u32) {
        self.surface.fill(rgb);
    }
}
