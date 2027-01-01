//! `\\.\LCD`: the panel's brightness as Windows offers it to programs
//! (ntddvdeo.h's IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS,
//! IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS and
//! IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS, on the device Microsoft's
//! documentation names `\\.\LCD`; ROADMAP HW step 5 (h)). The panel is
//! ACPI's display output device with `_BCL` (`acpi::backlight`); a
//! machine without one has no `\\.\LCD` to open
//! (STATUS_OBJECT_NAME_NOT_FOUND, as on a desktop PC). The NT device
//! name, `\Device\LCD`, is gala's.
//!
//! - SUPPORTED_BRIGHTNESS: the levels (percent), ascending, one byte
//!   each; the returned length is their count. A buffer too small for
//!   them is STATUS_BUFFER_TOO_SMALL.
//! - QUERY_DISPLAY_BRIGHTNESS: DISPLAY_BRIGHTNESS { ucDisplayPolicy,
//!   ucACBrightness, ucDCBrightness }: the policy the power source now
//!   (DISPLAYPOLICY_AC or _DC) and the two levels.
//! - SET_DISPLAY_BRIGHTNESS: the same structure; the policy's bits say
//!   which of the two levels change (DISPLAYPOLICY_BOTH both), a level
//!   is taken to the supported one nearest it, and the panel moves to
//!   the power source's.

use super::object::{KObject, ObjectBody, ObjectRef};
use super::platform;
use super::status::NtStatus;
use super::wait::Dispatcher;
use crate::mm::heap::TryVec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// The kernel log (host unit tests have no console: the arguments are
/// only evaluated).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

pub const DEVICE: &str = "\\Device\\LCD";
pub const LINK: &str = "\\??\\LCD";

/// CTL_CODE(FILE_DEVICE_VIDEO, 0x125..0x127, METHOD_BUFFERED,
/// FILE_ANY_ACCESS).
pub const IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS: u32 = 0x0023_0494;
pub const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = 0x0023_0498;
pub const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: u32 = 0x0023_049c;
pub const FILE_DEVICE_VIDEO: u32 = 0x23;

pub const DISPLAYPOLICY_AC: u8 = 1;
pub const DISPLAYPOLICY_DC: u8 = 2;

/// Queries answered, sets made, requests refused (the dump).
static QUERIES: AtomicU64 = AtomicU64::new(0);
static SETS: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);

fn wide(s: &str) -> Result<Vec<u16>, NtStatus> {
    let mut w = Vec::new();
    for c in s.encode_utf16() {
        w.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(w)
}

/// Creates the device and its DOS name.
pub fn init() -> Result<(), NtStatus> {
    let device =
        KObject::with_permanence(ObjectBody::LcdDevice, true).map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(super::disk::open_device_descriptor(true)?);
    super::namespace::create(None, &wide(DEVICE)?, device, false, false)?;
    let link = super::namespace::new_symbolic_link(&wide(DEVICE)?)?;
    super::namespace::create(None, &wide(LINK)?, link, false, false)?;
    Ok(())
}

/// An open by process `pid`: refused without a panel.
pub fn open(pid: u64) -> Result<ObjectRef, NtStatus> {
    if platform::backlight().is_none() {
        log!(
            info,
            "lcd: pid {pid} opens \\\\.\\LCD: no panel with a backlight (ACPI _BCL): not found"
        );
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    KObject::new(ObjectBody::Lcd(Dispatcher::new(1))).map_err(|_| NtStatus::NO_MEMORY)
}

/// What a request answers: the bytes for the output buffer.
pub struct Answer {
    pub bytes: [u8; 101],
    pub len: usize,
}

/// A request of process `pid`: its answer, or the status it fails with
/// (logged).
pub fn control(pid: u64, code: u32, input: &[u8], output_len: usize) -> Result<Answer, NtStatus> {
    let refuse = |status: NtStatus, why: &str| {
        REFUSED.fetch_add(1, Ordering::Relaxed);
        log!(warn, "lcd: pid {pid}: request {code:#x} refused ({why}): {:#x}", status.0);
        status
    };
    let Some(b) = platform::backlight() else {
        return Err(refuse(NtStatus::DEVICE_NOT_READY, "the panel is gone"));
    };
    let mut a = Answer { bytes: [0; 101], len: 0 };
    match code {
        IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS => {
            let levels = b.levels();
            if output_len < levels.len() {
                return Err(refuse(NtStatus::BUFFER_TOO_SMALL, "a buffer smaller than the levels"));
            }
            a.bytes[..levels.len()].copy_from_slice(levels);
            a.len = levels.len();
            note_query(pid, "its brightness levels");
        }
        IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS => {
            if output_len < 3 {
                return Err(refuse(NtStatus::BUFFER_TOO_SMALL, "a buffer under 3 bytes"));
            }
            let on_ac = platform::power_status_known().ac_online.unwrap_or(true);
            a.bytes[0] = if on_ac { DISPLAYPOLICY_AC } else { DISPLAYPOLICY_DC };
            a.bytes[1] = b.ac;
            a.bytes[2] = b.dc;
            a.len = 3;
            note_query(pid, "its brightness");
        }
        IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS => {
            let &[policy, ac, dc, ..] = input else {
                return Err(refuse(NtStatus::INVALID_PARAMETER, "an input under 3 bytes"));
            };
            if policy & (DISPLAYPOLICY_AC | DISPLAYPOLICY_DC) == 0 || ac > 100 || dc > 100 {
                return Err(refuse(
                    NtStatus::INVALID_PARAMETER,
                    "no policy bit, or a level over 100",
                ));
            }
            let (ac, dc) = (nearest(b.levels(), ac), nearest(b.levels(), dc));
            log!(
                info,
                "lcd: pid {pid} sets the brightness: on AC power {}, on battery {}",
                Said(policy & DISPLAYPOLICY_AC != 0, ac),
                Said(policy & DISPLAYPOLICY_DC != 0, dc)
            );
            SETS.fetch_add(1, Ordering::Relaxed);
            if let Err(why) = platform::set_backlight(policy, ac, dc, false) {
                log!(warn, "lcd: pid {pid}: the brightness not set: {why}");
                return Err(NtStatus::DEVICE_NOT_READY);
            }
        }
        _ => {
            super::ledger::record("NtDeviceIoControlFile", "lcd", u64::from(code));
            return Err(refuse(NtStatus::INVALID_DEVICE_REQUEST, "a request gala does not answer"));
        }
    }
    Ok(a)
}

/// A level a set names (`0`), or "unchanged".
struct Said(bool, u8);

impl core::fmt::Display for Said {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 { write!(f, "{} percent", self.1) } else { f.write_str("unchanged") }
    }
}

/// The supported level nearest `want` (the lower of two as near).
fn nearest(levels: &[u8], want: u8) -> u8 {
    levels.iter().copied().min_by_key(|&l| (l.abs_diff(want), l)).unwrap_or(want)
}

/// A boot's first 8 queries are logged (a program polling the level
/// does not fill the log); all are counted for the dump.
fn note_query(pid: u64, what: &str) {
    if QUERIES.fetch_add(1, Ordering::Relaxed) < 8 {
        log!(info, "lcd: pid {pid} reads {what}");
    }
}

/// The dump's line.
pub fn dump() {
    let b = platform::backlight();
    log!(
        info,
        "statedump: lcd: {}; {} queries, {} sets, {} refused",
        match b {
            Some(_) => "a panel",
            None => "no panel",
        },
        QUERIES.load(Ordering::Relaxed),
        SETS.load(Ordering::Relaxed),
        REFUSED.load(Ordering::Relaxed)
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_level_goes_to_the_nearest_supported() {
        let l = [0, 10, 20, 50, 100];
        assert_eq!(super::nearest(&l, 14), 10);
        assert_eq!(super::nearest(&l, 15), 10);
        assert_eq!(super::nearest(&l, 16), 20);
        assert_eq!(super::nearest(&l, 100), 100);
        assert_eq!(super::nearest(&[], 30), 30);
    }
}
