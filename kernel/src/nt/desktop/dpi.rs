//! The screen's DPI (ARCHITECTURE "Display scaling (DPI)"): chosen once
//! at boot, after the registry is whole (a kept one replayed), from the
//! boot user's choice where Windows keeps it -- `LogPixels` under
//! `HKCU\Control Panel\Desktop`, which applies with `Win8DpiScaling` 1
//! ("DPI-related APIs and registry settings", Table 6) -- else the scale
//! recommended for the panel its EDID describes (`display::dpi`). The
//! console session's desktop shows at it; `gala display scale` changes it
//! live (GalaDisplayDpi).
//!
//! The values here are atomics, read under the desktop's lock; the
//! registry and the display device are read only in `choose`, which runs
//! under neither.

use crate::display::dpi::{self, Recommended, Why};
use core::sync::atomic::{AtomicU32, Ordering};

/// The console's screen DPI (what its desktop shows at now).
static SCREEN: AtomicU32 = AtomicU32::new(dpi::BASE);
/// The DPI recommended for the panel.
static RECOMMENDED: AtomicU32 = AtomicU32::new(dpi::BASE);
/// Its density in tenths of a pixel an inch (0: not known).
static PPI_X10: AtomicU32 = AtomicU32::new(0);
/// Where SCREEN came from (GalaDisplayDpi's SOURCE_*).
static SOURCE: AtomicU32 = AtomicU32::new(SOURCE_NONE);

/// No EDID or no size: 96.
pub const SOURCE_NONE: u32 = 0;
/// The panel's recommended scale.
pub const SOURCE_RECOMMENDED: u32 = 1;
/// The user's LogPixels.
pub const SOURCE_USER: u32 = 2;

/// The key and values, under the boot user's hive.
pub const KEY: &str = "Control Panel\\Desktop";
pub const LOG_PIXELS: &str = "LogPixels";
pub const WIN8_DPI_SCALING: &str = "Win8DpiScaling";

/// The screen's DPI now.
pub fn screen() -> u32 {
    SCREEN.load(Ordering::Relaxed)
}

/// GalaDisplayDpi's record: the screen's DPI, the recommended one, the
/// panel's density (tenths of a pixel an inch, 0 unknown) and the source.
pub fn info() -> [u32; 4] {
    [
        screen(),
        RECOMMENDED.load(Ordering::Relaxed),
        PPI_X10.load(Ordering::Relaxed),
        SOURCE.load(Ordering::Relaxed),
    ]
}

/// GalaDisplayDpi's `set` for "back to the recommended scale".
pub const SET_RECOMMENDED: u32 = u32::MAX;

/// What GalaDisplayDpi's `set` makes the screen: a DPI the user chose
/// (its caller wrote it to the registry), or the recommended one
/// (SET_RECOMMENDED: the caller removed it), and where it came from.
pub fn target(set: u32) -> (u32, u32) {
    if set == SET_RECOMMENDED {
        let source =
            if PPI_X10.load(Ordering::Relaxed) == 0 { SOURCE_NONE } else { SOURCE_RECOMMENDED };
        (RECOMMENDED.load(Ordering::Relaxed), source)
    } else {
        (set, SOURCE_USER)
    }
}

/// The screen's DPI is now `dpi`, from `source` (GalaDisplayDpi).
pub fn set(dpi: u32, source: u32) {
    SCREEN.store(dpi, Ordering::Relaxed);
    SOURCE.store(source, Ordering::Relaxed);
}

/// What the boot user chose, if anything: LogPixels with Win8DpiScaling
/// 1, between 96 and 192 (a value outside is logged and left).
fn user_choice() -> Option<u32> {
    use crate::nt::registry::{self, ROOT};
    let mut found: (Option<u32>, Option<u32>) = (None, None);
    let _ = registry::with(|r| {
        let path = super::reg_path(&[super::USER_HIVE, KEY])
            .ok_or(crate::nt::status::NtStatus::NO_MEMORY)?;
        let key = r.lookup(ROOT, &path)?;
        let dword = |name: &str| {
            let (w, n) = super::wide_name::<32>(name);
            r.value(key, &w[..n]).ok().and_then(|v| {
                (v.kind == super::REG_DWORD && v.data.len() >= 4)
                    .then(|| u32::from_le_bytes([v.data[0], v.data[1], v.data[2], v.data[3]]))
            })
        };
        found = (dword(LOG_PIXELS), dword(WIN8_DPI_SCALING));
        Ok(())
    });
    match found {
        (Some(px), Some(1)) => match dpi::accepted(px) {
            Some(px) => Some(px),
            None => {
                crate::warn!(
                    "display: HKCU\\{KEY}\\{LOG_PIXELS} is {px}, outside 96-192 (100-200%); ignored"
                );
                None
            }
        },
        _ => None,
    }
}

/// After a handover's (or a sleep's) registry changes are replayed, before
/// the carried desktops are adopted: the boot's `choose` saw only the
/// registry a boot makes, and a choice `gala display scale` wrote since
/// the first boot is among what the handover carries (without `persist`
/// nothing else keeps it). Chosen again from the registry as the
/// programs left it, and said so.
pub fn choose_with_carried_registry() {
    crate::info!("display: the DPI chosen again, with the registry the handover carried");
    choose();
}

/// Chooses the screen's DPI and says why (`display: DPI ...`). At boot,
/// after the registry is whole, before the desktop goes live (and again
/// after a handover's registry: `choose_with_carried_registry`).
pub fn choose() {
    let panel = crate::display::panel();
    let rec = match panel {
        Some((e, size)) => dpi::recommend(e.preferred.unwrap_or(size), dpi::size_mm(&e)),
        None => Recommended { percent: 100, why: Why::NoSize },
    };
    RECOMMENDED.store(rec.dpi(), Ordering::Relaxed);
    if let Why::Density { ppi_x10 } | Why::Lines { ppi_x10, .. } = rec.why {
        PPI_X10.store(ppi_x10, Ordering::Relaxed);
    }
    let panel_text = |f: &mut dyn FnMut(core::fmt::Arguments<'_>)| match panel {
        Some((e, _)) => {
            let (w, h) = dpi::size_mm(&e);
            f(format_args!("the panel {} {}x{} mm", e.manufacturer(), w, h))
        }
        None => f(format_args!("no EDID")),
    };
    let user = user_choice();
    let (chosen, source) = match user {
        Some(px) => (px, SOURCE_USER),
        None if rec.why == Why::NoSize => (dpi::BASE, SOURCE_NONE),
        None => (rec.dpi(), SOURCE_RECOMMENDED),
    };
    SCREEN.store(chosen, Ordering::Relaxed);
    SOURCE.store(source, Ordering::Relaxed);
    let percent = dpi::percent_of(chosen);
    panel_text(&mut |p| match user {
        Some(px) => crate::info!(
            "display: DPI {chosen} ({percent}%), the user's (HKCU\\{KEY}\\{LOG_PIXELS} {px}, {WIN8_DPI_SCALING} 1); recommended for {p}: {rec}"
        ),
        None => crate::info!("display: DPI {chosen} ({percent}%), recommended for {p}: {rec}"),
    });
    crate::events::emit(
        crate::events::Category::Display,
        "dpi",
        format_args!(
            r#""dpi":{chosen},"recommended":{},"source":{source},"ppi_x10":{}"#,
            rec.dpi(),
            PPI_X10.load(Ordering::Relaxed)
        ),
    );
}
