//! The panel's backlight (ACPI 6.5 appendix B, "Video Extensions"): the
//! display output device with `_BCL`, its levels, its level (`_BQC`) and
//! setting it (`_BCM`); the brightness keys' Notify 0x86 and 0x87
//! (B.7). What a program sees of it is Windows' `\\.\LCD` and its
//! IOCTL_VIDEO_*_BRIGHTNESS requests (`nt::lcd`), which ask through
//! `Request::Brightness`, run here on the acpi thread.
//!
//! The brightness a program sets is two, as Windows keeps it: one for AC
//! power, one for battery (DISPLAY_BRIGHTNESS's ucACBrightness and
//! ucDCBrightness); the panel shows the one for the power source now,
//! and moves to the other when the source changes. They start at
//! `_BCL`'s own two (the level on full power, on battery). A brightness
//! key moves the panel to the next level up or down and keeps it for the
//! power source now.

use super::Aml;
use crate::sync::IrqMutex;
use crate::{info, warn};
use aml::namespace::Object;
use aml::{NodeId, ROOT};

/// The most levels kept (a `_BCL` with more is cut, logged).
const LEVELS: usize = 101;

#[derive(Clone, Copy)]
struct Panel {
    node: NodeId,
    levels: [u8; LEVELS],
    count: usize,
    /// The levels for AC power and for battery.
    ac: u8,
    dc: u8,
    /// The level set last (`_BCM`), or `_BQC`'s at boot.
    now: u8,
    /// `_BCM` and `_BQC` answered, failed.
    set: u64,
    failed: u64,
}

static PANEL: IrqMutex<Option<Panel>> = IrqMutex::named("acpi.panel", None);

/// What `nt::lcd` asks.
#[derive(Clone, Copy, Debug)]
pub enum Ask {
    /// The levels for AC and battery (`policy` bit 0 AC, bit 1 battery).
    Set { policy: u8, ac: u8, dc: u8 },
    /// `_BQC` read again into `now`.
    Read,
}

/// The first display output device with `_BCL` (appendix B); logged
/// with its levels, and its level now.
pub(super) fn find(it: &mut Aml, on_ac: bool) {
    let mut output = None;
    it.ns.walk(ROOT, |n, _| {
        if output.is_none()
            && matches!(it.ns.object(n), Some(Object::Device))
            && it.ns.child(n, *b"_BCL").is_some()
        {
            output = Some(n);
        }
        output.is_none()
    });
    let Some(node) = output else {
        info!("acpi: no panel with a backlight (no display output device has _BCL)");
        return;
    };
    let before = it.error_count;
    let b = match it.brightness_levels(node) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(e) => {
            warn!(
                "acpi: panel {}: _BCL failed: {}: its brightness not offered",
                it.ns.path(node),
                super::ErrorLine(it, &e)
            );
            super::log_errors(it, before);
            return;
        }
    };
    let mut p = Panel {
        node,
        levels: [0; LEVELS],
        count: b.levels.len().min(LEVELS),
        ac: b.full_power,
        dc: b.on_battery,
        now: if on_ac { b.full_power } else { b.on_battery },
        set: 0,
        failed: 0,
    };
    p.levels[..p.count].copy_from_slice(&b.levels[..p.count]);
    let now = match it.brightness_now(node) {
        Ok(Some(l)) => {
            p.now = l;
            "_BQC"
        }
        Ok(None) => "no _BQC: the power source's default",
        Err(e) => {
            warn!("acpi: panel {}: _BQC failed: {}", it.ns.path(node), super::ErrorLine(it, &e));
            "_BQC failed: the power source's default"
        }
    };
    info!(
        "acpi: panel {}: brightness levels {:?} (on full power {}, on battery {}); now {} ({now})",
        it.ns.path(node),
        &p.levels[..p.count],
        p.ac,
        p.dc,
        p.now
    );
    // The power source's level, as Windows' power plan sets it at boot.
    let level = if on_ac { p.ac } else { p.dc };
    if level != p.now {
        apply(it, &mut p, level, if on_ac { "on AC power at boot" } else { "on battery at boot" });
    }
    super::log_errors(it, before);
    *PANEL.lock() = Some(p);
}

/// Whether `node` is the panel.
pub(super) fn is_panel(node: NodeId) -> bool {
    PANEL.lock().as_ref().is_some_and(|p| p.node == node)
}

/// The panel to `level` (`_BCM`), read back (`_BQC`); logged with why.
fn apply(it: &mut Aml, p: &mut Panel, level: u8, why: &str) {
    let before = it.error_count;
    let start = crate::time::raw_monotonic_ns();
    let from = p.now;
    match it.set_brightness(p.node, level) {
        Ok(true) => {
            p.set += 1;
            p.now = level;
            let back = it.brightness_now(p.node).ok().flatten();
            info!(
                "acpi: panel {}: {why}: {from} -> {level} percent (_BCM in {} us; _BQC says {})",
                it.ns.path(p.node),
                (crate::time::raw_monotonic_ns() - start) / 1000,
                Level(back)
            );
        }
        Ok(false) => warn!("acpi: panel {}: {why}: no _BCM: stays at {from}", it.ns.path(p.node)),
        Err(e) => {
            p.failed += 1;
            warn!(
                "acpi: panel {}: {why}: _BCM({level}) failed: {}",
                it.ns.path(p.node),
                super::ErrorLine(it, &e)
            );
        }
    }
    super::log_errors(it, before);
}

struct Level(Option<u8>);

impl core::fmt::Display for Level {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(l) => write!(f, "{l}"),
            None => f.write_str("nothing"),
        }
    }
}

/// A brightness key's Notify on the panel (0x86 up, 0x87 down; B.7): the
/// next level that way, kept for the power source now.
pub(super) fn key(it: &mut Aml, value: u8, on_ac: bool) {
    let Some(mut p) = *PANEL.lock() else { return };
    let levels = &p.levels[..p.count];
    let next = match value {
        0x86 => levels.iter().copied().find(|&l| l > p.now),
        0x87 => levels.iter().rev().copied().find(|&l| l < p.now),
        _ => {
            info!(
                "acpi: panel {}: Notify {value:#04x} (appendix B.7's cycle, zero or display off): not acted on",
                it.ns.path(p.node)
            );
            return;
        }
    };
    let what = if value == 0x86 { "the brightness-up key" } else { "the brightness-down key" };
    let Some(level) = next else {
        info!(
            "acpi: panel {}: {what}: already at {} (no level past it)",
            it.ns.path(p.node),
            p.now
        );
        return;
    };
    apply(it, &mut p, level, what);
    if on_ac {
        p.ac = level;
    } else {
        p.dc = level;
    }
    *PANEL.lock() = Some(p);
}

/// The power source changed: the panel to its level.
pub(super) fn power_source(it: &mut Aml, on_ac: bool) {
    let Some(mut p) = *PANEL.lock() else { return };
    let level = if on_ac { p.ac } else { p.dc };
    if level != p.now {
        apply(it, &mut p, level, if on_ac { "on AC power" } else { "on battery" });
        *PANEL.lock() = Some(p);
    }
}

/// `nt::lcd`'s request, on the acpi thread.
pub(super) fn serve(it: &mut Aml, ask: Ask, on_ac: bool) -> super::Answer {
    let Some(mut p) = *PANEL.lock() else { return Err("no panel with a backlight") };
    match ask {
        Ask::Read => {
            if let Ok(Some(l)) = it.brightness_now(p.node) {
                p.now = l;
            }
        }
        Ask::Set { policy, ac, dc } => {
            if policy & 1 != 0 {
                p.ac = ac;
            }
            if policy & 2 != 0 {
                p.dc = dc;
            }
            let level = if on_ac { p.ac } else { p.dc };
            if level != p.now {
                apply(it, &mut p, level, "a program's brightness");
            }
        }
    }
    *PANEL.lock() = Some(p);
    Ok(())
}

/// What `nt::lcd` reads: the levels, the AC and battery levels, the
/// level now; None without a panel.
pub fn known() -> Option<crate::nt::platform::Backlight> {
    let p = (*PANEL.lock())?;
    let mut b = crate::nt::platform::Backlight {
        levels: [0; LEVELS],
        count: p.count,
        ac: p.ac,
        dc: p.dc,
        now: p.now,
    };
    b.levels[..p.count].copy_from_slice(&p.levels[..p.count]);
    Some(b)
}

/// The dump's line.
pub(super) fn dump() {
    if let Some(p) = *PANEL.lock() {
        info!(
            "statedump: acpi: panel: {} percent now (AC {}, battery {}), {} levels, {} set, {} failed",
            p.now, p.ac, p.dc, p.count, p.set, p.failed
        );
    }
}
