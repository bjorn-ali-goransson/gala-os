//! The scale a screen is shown at (ARCHITECTURE "Display scaling (DPI)"):
//! the DPI Windows would recommend for a panel from what its EDID says --
//! its native mode and its size -- and the reasons, which the boot logs.
//!
//! The rule is gala's, written from Microsoft's published description of
//! Windows' scaling ("DPI-related APIs and registry settings", Windows
//! hardware documentation: Table 1, the scaling level of common panels by
//! their pixel density; Table 5, the scale factors a panel's vertical
//! resolution allows, "at least 720 effective lines"; and the display
//! guidelines' statement that Windows takes the physical size and the
//! native resolution from the EDID for its DPI calculation):
//!
//! 1. The panel's density: its native mode's width over its width in
//!    inches (the first detailed timing's millimetres, else the base
//!    block's centimetres), in pixels an inch.
//! 2. The step: the largest of 100, 125, 150, 175 and 200% whose DPI
//!    (96 a step of 100%) the density reaches, within half a percent --
//!    a screen is never scaled past its density. The half percent is
//!    Table 1's own rounding: its 23" 4K panel is 191.6 pixels an inch,
//!    listed as 192 and scaled to 200%, while its 15.4" FHD panel, 143.0
//!    and 0.7% short of 150%'s 144, stays at 125%. The viewing distance is the one Table 1 is
//!    measured at: its tablets, laptops and desktop monitors all follow
//!    the same density thresholds (a 24" QHD monitor of 122 pixels an
//!    inch and a 17" laptop of 130 are both 125%), so there is one
//!    distance class here too.
//! 3. The effective lines: the step is lowered until the native height
//!    over it is at least 720 lines (Table 5: below 900 lines only 100%,
//!    below 1080 up to 125%, below 1440 up to 150%).
//!
//! This reproduces every row of Table 1 (`windows_81_table`; its 13.3"
//! WUXGA panel of 170 pixels an inch would reach 175%, a step Windows
//! 8.1 did not have, but its 1200 lines allow 150% at most). A screen with
//! no size (a projector's EDID, or none at all: QEMU's firmware passes
//! none on UEFI) is 96 DPI. Above 200% (Windows 10 goes on to 250% and
//! more) gala stops: 200% is the last step its shell has been checked at.

/// 100%: the DPI Windows' coordinates are written for.
pub const BASE: u32 = 96;

/// The steps gala offers, in percent.
pub const STEPS: [u32; 5] = [100, 125, 150, 175, 200];

/// The fewest lines a scaled screen leaves programs (Table 5).
pub const MIN_LINES: u32 = 720;

/// Why a screen got the DPI it got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The density's step (`ppi_x10` pixels an inch, times 10).
    Density { ppi_x10: u32 },
    /// The density asked for `wanted` percent, which would leave fewer
    /// than MIN_LINES lines.
    Lines { ppi_x10: u32, wanted: u32 },
    /// No size to measure (none given, or no EDID): 100%.
    NoSize,
}

/// The DPI recommended for a screen, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recommended {
    pub percent: u32,
    pub why: Why,
}

impl Recommended {
    pub fn dpi(&self) -> u32 {
        dpi_of(self.percent)
    }
}

/// A percentage's DPI (150% is 144).
pub const fn dpi_of(percent: u32) -> u32 {
    BASE * percent / 100
}

/// A DPI's percentage (144 is 150%).
pub const fn percent_of(dpi: u32) -> u32 {
    (dpi * 100 + BASE / 2) / BASE
}

/// The recommended scale of a screen whose native mode is `native`
/// pixels and whose image is `mm` millimetres wide and high (either 0:
/// not known).
pub fn recommend(native: (u32, u32), mm: (u32, u32)) -> Recommended {
    let (w, h) = native;
    if w == 0 || h == 0 || mm.0 == 0 || mm.1 == 0 {
        return Recommended { percent: 100, why: Why::NoSize };
    }
    // Pixels an inch, times 10: w / (mm / 25.4).
    let ppi_x10 = (u64::from(w) * 254 / u64::from(mm.0)) as u32;
    // The largest step whose DPI, less half a percent, the density
    // reaches.
    let wanted =
        STEPS.iter().copied().filter(|&p| dpi_of(p) * 9950 <= ppi_x10 * 1000).max().unwrap_or(100);
    // At least MIN_LINES effective lines: h * 100 / p >= MIN_LINES.
    let allowed = STEPS.iter().copied().filter(|&p| p <= wanted && h * 100 >= MIN_LINES * p).max();
    match allowed {
        Some(p) if p == wanted => Recommended { percent: p, why: Why::Density { ppi_x10 } },
        p => Recommended { percent: p.unwrap_or(100), why: Why::Lines { ppi_x10, wanted } },
    }
}

/// A screen's size from its EDID: the preferred timing's millimetres,
/// else the base block's centimetres.
pub fn size_mm(e: &super::edid::EdidInfo) -> (u32, u32) {
    match e.timing {
        Some(t) if t.mm.0 != 0 && t.mm.1 != 0 => t.mm,
        _ => (u32::from(e.cm.0) * 10, u32::from(e.cm.1) * 10),
    }
}

/// A DPI asked for (the registry's LogPixels, `gala display scale`):
/// what gala shows, between 100% and 200%, and whether it is one of the
/// steps (any other value is a custom scale, as Windows allows).
pub fn accepted(dpi: u32) -> Option<u32> {
    (dpi_of(100)..=dpi_of(200)).contains(&dpi).then_some(dpi)
}

impl core::fmt::Display for Recommended {
    /// `200% (227.3 pixels an inch)`, `150% (the density's 200% would
    /// leave 540 lines)`, `100% (the screen gives no size)`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.why {
            Why::Density { ppi_x10 } => {
                write!(f, "{}% ({}.{} pixels an inch)", self.percent, ppi_x10 / 10, ppi_x10 % 10)
            }
            Why::Lines { ppi_x10, wanted } => write!(
                f,
                "{}% ({}.{} pixels an inch ask for {wanted}%, which would leave fewer than {MIN_LINES} lines)",
                self.percent,
                ppi_x10 / 10,
                ppi_x10 % 10
            ),
            Why::NoSize => write!(f, "100% (the screen gives no size)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panel of `diagonal` inches (times 10) with `w` x `h` square
    /// pixels: its width and height in millimetres.
    fn mm(diagonal_x10: u32, w: u32, h: u32) -> (u32, u32) {
        let d = f64::from(diagonal_x10) / 10.0 * 25.4;
        let (w, h) = (f64::from(w), f64::from(h));
        let k = d / libm_sqrt(w * w + h * h);
        ((w * k + 0.5) as u32, (h * k + 0.5) as u32)
    }

    fn libm_sqrt(x: f64) -> f64 {
        // Newton's method: the host tests have no libm import.
        let mut r = x / 2.0;
        for _ in 0..60 {
            r = (r + x / r) / 2.0;
        }
        r
    }

    /// Microsoft's Table 1 ("DPI-related APIs and registry settings"):
    /// size, resolution and the scaling level Windows 8.1 used.
    #[test]
    fn windows_81_table() {
        let rows: [(u32, u32, u32, u32); 12] = [
            (106, 1920, 1080, 150),
            (106, 1366, 768, 100),
            (116, 1920, 1200, 150),
            (116, 1366, 768, 100),
            (133, 1920, 1200, 150), // 175% by density, 150% by its lines
            (133, 2560, 1440, 200),
            (133, 1366, 768, 100),
            (154, 1920, 1080, 125),
            (156, 3200, 1800, 200),
            (170, 1920, 1080, 125),
            (230, 3840, 2160, 200),
            (240, 2560, 1440, 125),
        ];
        for (d, w, h, percent) in rows {
            let r = recommend((w, h), mm(d, w, h));
            assert_eq!(r.percent, percent, "{d} tenths of an inch, {w}x{h}: {r}");
        }
    }

    #[test]
    fn the_scenarios_panels() {
        // dpi_hidpi: a 13.3" 2560x1600 panel of 286 x 179 mm.
        let r = recommend((2560, 1600), (286, 179));
        assert_eq!((r.percent, r.dpi()), (200, 192));
        assert_eq!(r.why, Why::Density { ppi_x10: 2273 });
        // dpi_normal: a 24" 1920x1080 monitor of 531 x 299 mm.
        assert_eq!(recommend((1920, 1080), (531, 299)).percent, 100);
        // QEMU's own EDID without a size: 100 DPI whatever the mode.
        assert_eq!(recommend((2560, 1600), (650, 406)).percent, 100);
        // A 16" 2560x1600 laptop panel of 344 x 215 mm, 189 pixels an
        // inch: 175%, the density 1.5% short of 200%'s 192; the same
        // pixels on 340 mm are 191.2, within half a percent: 200%.
        assert_eq!(recommend((2560, 1600), (344, 215)).percent, 175);
        assert_eq!(recommend((2560, 1600), (340, 212)).percent, 200);
    }

    #[test]
    fn lines_and_sizes() {
        // 208 pixels an inch ask for 200%, but 1080 lines allow 150%.
        let r = recommend((1920, 1080), mm(106, 1920, 1080));
        assert!(matches!(r.why, Why::Lines { wanted: 200, .. }), "{r}");
        let mut s = alloc::string::String::new();
        core::fmt::write(&mut s, format_args!("{r}")).unwrap();
        assert!(s.starts_with("150% (207."), "{s}");
        assert!(s.ends_with("ask for 200%, which would leave fewer than 720 lines)"), "{s}");
        // No size, no mode: 100%.
        assert_eq!(recommend((1920, 1080), (0, 0)).why, Why::NoSize);
        assert_eq!(recommend((0, 0), (300, 200)).why, Why::NoSize);
        assert_eq!((percent_of(144), percent_of(168), dpi_of(125)), (150, 175, 120));
        assert_eq!(
            (accepted(95), accepted(96), accepted(192), accepted(193)),
            (None, Some(96), Some(192), None)
        );
    }
}
