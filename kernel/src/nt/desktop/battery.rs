//! The taskbar's battery icon and its tip (ROADMAP HW step 5 (e);
//! ARCHITECTURE "The taskbar's battery icon"). What it shows is the
//! machine's power status (`nt::platform::PowerStatus`, the firmware's
//! AC adapters and batteries read by the acpi thread), taken by the
//! desktop's clock each second: the status last read, which a battery's
//! or AC adapter's Notify reads again at once, and every minute a fresh
//! read (`POLL_TICKS`) for batteries that change without saying so.
//!
//! The icon: a battery on its side (an outline, a nub at the right), its
//! inside filled from the left as far as the charge goes, red at 10
//! percent and below (Windows' default low-battery level); a lightning
//! bolt over it while charging, a small plug while on AC power and not
//! charging. No battery: no icon. Its tip, in Windows' words:
//! `Battery status: 3 hr 00 min (75%) remaining` discharging with a time,
//! `Battery status: 75% remaining` without one, `Battery status: 75%
//! available (plugged in, charging)`, `... (plugged in, not charging)`,
//! `Battery status: fully charged (100%)` on AC at 100.
//!
//! This is the model and its pixels; `Desktop` lays it out (the slot
//! next to the clock) and shows the tip under the pointer.

use super::paint::Canvas;
use super::{TEXT, wifi::UNLIT};
use crate::nt::platform::PowerStatus;

/// How many clock ticks (seconds) between fresh reads of the batteries.
pub const POLL_TICKS: u64 = 60;
/// The charge at and below which the fill is red (percent).
pub const LOW_PERCENT: u8 = 10;
/// The low fill, the charging bolt's.
pub const LOW: u32 = 0x00_c4_2b_1c;
pub const BOLT: u32 = 0x00_10_7c_10;

/// What the icon shows: the battery's charge and what it is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    /// Percent of the last full charge (kernel32's GetSystemPowerStatus'
    /// rounding: down); None when the batteries do not say.
    pub percent: Option<u8>,
    pub charging: bool,
    /// On AC power.
    pub plugged: bool,
    /// Seconds left at this rate, discharging on battery.
    pub seconds_left: Option<u32>,
}

impl Shown {
    /// The icon for `s`: None when the machine has no battery.
    pub fn of(s: &PowerStatus) -> Option<Shown> {
        if !s.battery_present {
            return None;
        }
        let percent = (s.max_mwh > 0).then(|| {
            (u64::from(s.remaining_mwh.min(s.max_mwh)) * 100 / u64::from(s.max_mwh)) as u8
        });
        let plugged = s.ac_online == Some(true);
        Some(Shown {
            percent,
            charging: s.charging,
            plugged,
            seconds_left: if plugged || !s.discharging { None } else { s.estimated_s },
        })
    }

    pub fn low(&self) -> bool {
        self.percent.is_some_and(|p| p <= LOW_PERCENT) && !self.charging
    }
}

/// Draws the icon (16 x 16) with its top left at (x, y).
pub fn icon(c: &mut Canvas, x: i64, y: i64, s: &Shown) {
    // The body: 13 x 8 at (0, 4), its nub 2 x 4 at (13, 6).
    c.round_rect(x, y + 4, 13, 8, 1, TEXT, TEXT, 255);
    c.round_rect(x + 1, y + 5, 11, 6, 0, 0x00ff_ffff, 0x00ff_ffff, 255);
    c.round_rect(x + 13, y + 6, 2, 4, 0, TEXT, TEXT, 255);
    let inside = 9i64;
    let filled = match s.percent {
        Some(p) => (i64::from(p) * inside + 50) / 100,
        None => 0,
    };
    let fill = if s.low() { LOW } else { TEXT };
    if filled > 0 {
        c.round_rect(x + 2, y + 6, filled.min(inside), 4, 0, fill, fill, 255);
    }
    if s.percent.is_none() {
        // Unknown: the inside dim.
        c.round_rect(x + 2, y + 6, inside, 4, 0, UNLIT, UNLIT, 255);
    }
    if s.charging {
        // A bolt from the top right to the bottom left, over the body.
        for (dx, dy, w) in
            [(7, 0, 2), (6, 1, 2), (5, 2, 2), (4, 3, 2), (4, 4, 5), (5, 5, 5), (7, 6, 2), (6, 7, 2)]
        {
            c.round_rect(x + dx, y + 2 + dy * 2 - 1, w, 2, 0, BOLT, BOLT, 255);
        }
    } else if s.plugged {
        // A plug below the body: two prongs and a cord.
        c.round_rect(x + 4, y + 13, 1, 2, 0, TEXT, TEXT, 255);
        c.round_rect(x + 7, y + 13, 1, 2, 0, TEXT, TEXT, 255);
        c.round_rect(x + 3, y + 15, 6, 1, 0, TEXT, TEXT, 255);
    }
}

/// The tip (see the module's words) in `buf`; its length.
pub fn tip(s: &Shown, buf: &mut [u8]) -> usize {
    let mut w = super::Cut { buf, n: 0 };
    let _ = write_tip(&mut w, s);
    w.n
}

fn write_tip(w: &mut impl core::fmt::Write, s: &Shown) -> core::fmt::Result {
    w.write_str("Battery status: ")?;
    let Some(p) = s.percent else {
        return w.write_str(if s.charging { "charging" } else { "unknown" });
    };
    if s.plugged {
        if p >= 100 && !s.charging {
            return write!(w, "fully charged ({p}%)");
        }
        let doing = if s.charging { "charging" } else { "not charging" };
        return write!(w, "{p}% available (plugged in, {doing})");
    }
    match s.seconds_left {
        Some(t) => write!(w, "{} hr {:02} min ({p}%) remaining", t / 3600, t / 60 % 60),
        None => write!(w, "{p}% remaining"),
    }
}

/// The icon's words for the log (`desktop: battery icon: ...`).
pub fn words(s: Option<&Shown>, buf: &mut [u8]) -> usize {
    let mut w = super::Cut { buf, n: 0 };
    let _ = match s {
        None => core::fmt::Write::write_str(&mut w, "none (no battery)"),
        Some(s) => write_words(&mut w, s),
    };
    w.n
}

fn write_words(w: &mut impl core::fmt::Write, s: &Shown) -> core::fmt::Result {
    match s.percent {
        Some(p) => write!(w, "{p}%")?,
        None => w.write_str("charge unknown")?,
    }
    w.write_str(if s.charging {
        ", charging"
    } else if s.plugged {
        ", plugged in"
    } else {
        ", on battery"
    })?;
    if s.low() {
        w.write_str(", low")?;
    }
    if let Some(t) = s.seconds_left {
        write!(w, ", {} hr {:02} min left", t / 3600, t / 60 % 60)?;
    }
    Ok(())
}
