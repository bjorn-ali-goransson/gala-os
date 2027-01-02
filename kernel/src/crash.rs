//! The crash record kept across reboots (docs/OBSERVABILITY.md "Crash record across reboots",
//! ROADMAP R4): when the kernel panics, the panic message, its backtrace
//! and the flight recorder's last events go to the crash area of the disk
//! (the last sectors of a version 2 volume, `fs::volume::CRASH_SECTORS`);
//! the next boot that mounts the volume prints the record and clears it.
//! It stays on the machine (privacy by design: nothing is sent anywhere).
//!
//! The record: magic `GCRASH\0\x01` (its last byte the format's version),
//! the text's length (u32), CRC-32 of the text, 0 (u32), then the text
//! (UTF-8), the rest of the area zero.
//!
//! The same area holds a sleep's record (ARCHITECTURE "Sleep (S3)"), a
//! text whose first line is `SLEEP`: written before the devices stop for
//! a sleep (`handover::sleep`), rewritten by the woken kernel when it
//! mounts the disk (how far the wake got) and cleared once the wake is
//! done. A boot that finds one left says the last wake did not finish
//! and how far it got (`sleep: record:` lines), and clears it; the woken
//! kernel that finds its own carries on with it.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// A sleep record's first line.
pub const SLEEP_MARK: &[u8] = b"SLEEP\n";
/// The mark of a sleep taken after the boot found a wake that did not
/// finish (the `waketest` failure fires once: `handover::sleep`).
pub const AFTER_FAILED: &[u8] = b" (after a wake that did not finish)";

/// A sleep record's lines: when and why the sleep was entered, and how
/// far the wake got.
#[derive(Debug, PartialEq, Eq)]
pub struct SleepRecord<'a> {
    pub entered: &'a [u8],
    pub reached: &'a [u8],
    /// Taken after a boot found a wake that did not finish.
    pub after_failed: bool,
}

/// A record's text as a sleep's, if it is one (`SLEEP`, the entered
/// line, the reached line).
pub fn sleep_record(text: &[u8]) -> Option<SleepRecord<'_>> {
    let rest = text.strip_prefix(SLEEP_MARK)?;
    let mut lines = rest.split(|&b| b == b'\n');
    let entered = lines.next()?;
    let reached = lines.next().unwrap_or(b"");
    let after_failed = entered.windows(AFTER_FAILED.len()).any(|w| w == AFTER_FAILED);
    Some(SleepRecord { entered, reached, after_failed })
}

/// A sleep record's text into `out` (cut to fit); its length.
pub fn sleep_text(entered: &[u8], reached: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0;
    for part in [SLEEP_MARK, entered, b"\n", reached, b"\n"] {
        let k = part.len().min(out.len() - n);
        out[n..n + k].copy_from_slice(&part[..k]);
        n += k;
    }
    n
}

/// A boot found a sleep's record a wake did not finish (at the mount).
static WAKE_UNFINISHED: AtomicBool = AtomicBool::new(false);

/// Whether this boot found the last sleep's wake unfinished.
pub fn wake_unfinished() -> bool {
    WAKE_UNFINISHED.load(Ordering::Relaxed)
}

pub const MAGIC: &[u8; 8] = b"GCRASH\0\x01";
pub const HEADER: usize = 20;
/// The record's size on the disk (the crash area: 16 sectors).
pub const SIZE: usize = 16 * 512;

/// Writes `text` as a record into `out` (SIZE bytes; the text cut to fit).
pub fn encode(text: &[u8], out: &mut [u8; SIZE]) {
    out.fill(0);
    let n = text.len().min(SIZE - HEADER);
    out[HEADER..HEADER + n].copy_from_slice(&text[..n]);
    seal(out, n);
}

/// Writes the header for the `n` bytes of text already after it, and
/// zeroes the rest.
pub fn seal(out: &mut [u8; SIZE], n: usize) {
    let n = n.min(SIZE - HEADER);
    out[HEADER + n..].fill(0);
    out[0..8].copy_from_slice(MAGIC);
    out[8..12].copy_from_slice(&(n as u32).to_le_bytes());
    let crc = crate::fs::log::crc32(0, &out[HEADER..HEADER + n]);
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    out[16..20].fill(0);
}

/// The record's text, if `area` holds a valid one.
pub fn decode(area: &[u8]) -> Option<&[u8]> {
    if area.len() < HEADER || &area[0..8] != MAGIC {
        return None;
    }
    let n = u32::from_le_bytes(area[8..12].try_into().ok()?) as usize;
    let text = area.get(HEADER..HEADER + n)?;
    let crc = u32::from_le_bytes(area[12..16].try_into().ok()?);
    (crate::fs::log::crc32(0, text) == crc).then_some(text)
}

/// The crash area's first sector (0: none, no version 2 volume mounted).
#[cfg_attr(any(test, host_std), allow(dead_code))]
static AREA: AtomicU64 = AtomicU64::new(0);

/// The record being built in a panic (no allocation there).
#[cfg_attr(any(test, host_std), allow(dead_code))]
static BUFFER: spin::Mutex<([u8; SIZE], usize)> = spin::Mutex::new(([0; SIZE], 0));

/// Text into BUFFER's text part (cut when full).
#[cfg_attr(any(test, host_std), allow(dead_code))]
struct Text<'a>(&'a mut ([u8; SIZE], usize));

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let (buf, len) = &mut *self.0;
        let room = buf.len() - *len;
        let n = s.len().min(room);
        buf[*len..*len + n].copy_from_slice(&s.as_bytes()[..n]);
        *len += n;
        Ok(())
    }
}

/// The volume's crash area starts at sector `first`; prints and clears a
/// record the previous boot left there. Whether there was one.
#[cfg(not(any(test, host_std)))]
pub fn mounted(first: u64) -> bool {
    AREA.store(first, Ordering::Release);
    let Some(mut guard) = BUFFER.try_lock() else { return false };
    let (buf, _) = &mut *guard;
    if crate::disk::read(crate::nt::persist::system_disk(), first, buf).is_err() {
        return false;
    }
    let Some(text) = decode(buf) else { return false };
    if let Some(r) = sleep_record(text) {
        // The woken kernel finds its own sleep's record: it goes on with it.
        let mut entered = [0u8; 240];
        let n = r.entered.len().min(entered.len());
        entered[..n].copy_from_slice(&r.entered[..n]);
        let after_failed = r.after_failed;
        if own_sleep() {
            drop(guard);
            sleep_record_mounted(&entered[..n], after_failed);
            return false;
        }
        WAKE_UNFINISHED.store(true, Ordering::Relaxed);
        crate::warn!(
            "sleep: record: the last sleep's wake did not finish (the disk's record, kept on this machine only):"
        );
        fn say(l: &[u8]) -> &str {
            core::str::from_utf8(l).unwrap_or("(not UTF-8)")
        }
        crate::warn!("sleep: record: {}", say(r.entered));
        crate::warn!("sleep: record: {}", say(r.reached));
        buf.fill(0);
        let cleared = crate::disk::write(crate::nt::persist::system_disk(), first, buf)
            .and_then(|()| crate::disk::flush(crate::nt::persist::system_disk()));
        if cleared.is_err() {
            crate::warn!("sleep: record: it could not be cleared");
        }
        return true;
    }
    crate::info!("crash: a record from the previous boot (kept on this machine only):");
    for line in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        crate::info!("crash: {}", core::str::from_utf8(line).unwrap_or("(not UTF-8)"));
    }
    buf.fill(0);
    let cleared = crate::disk::write(crate::nt::persist::system_disk(), first, buf)
        .and_then(|()| crate::disk::flush(crate::nt::persist::system_disk()));
    if cleared.is_err() {
        crate::warn!("crash: the record could not be cleared");
    }
    true
}

/// Whether this kernel started from a sleep's record (woken, or entered
/// directly): the sleep record on the disk is its own.
#[cfg(not(any(test, host_std)))]
fn own_sleep() -> bool {
    #[cfg(all(metal, target_arch = "x86_64"))]
    {
        crate::handover::sleep::from_sleep()
    }
    #[cfg(not(all(metal, target_arch = "x86_64")))]
    false
}

#[cfg(not(any(test, host_std)))]
fn sleep_record_mounted(entered: &[u8], after_failed: bool) {
    #[cfg(all(metal, target_arch = "x86_64"))]
    crate::handover::sleep::record_mounted(entered, after_failed);
    #[cfg(not(all(metal, target_arch = "x86_64")))]
    let _ = (entered, after_failed);
}

/// Writes a sleep's record (`entered`, `reached`: its two lines) to the
/// crash area: the sector it is at, or why not.
#[cfg(not(any(test, host_std)))]
pub fn write_sleep(entered: &[u8], reached: &[u8]) -> Result<u64, &'static str> {
    let first = AREA.load(Ordering::Acquire);
    if first == 0 {
        return Err("no disk volume with a crash area is mounted");
    }
    let Some(mut guard) = BUFFER.try_lock() else { return Err("the crash area is busy") };
    let (buf, _) = &mut *guard;
    let n = sleep_text(entered, reached, &mut buf[HEADER..]);
    seal(buf, n);
    crate::disk::write(crate::nt::persist::system_disk(), first, buf)
        .and_then(|()| crate::disk::flush(crate::nt::persist::system_disk()))
        .map_err(|_| "the disk refused the write")?;
    Ok(first)
}

/// Clears the crash area (a sleep's record, once the wake is done).
#[cfg(not(any(test, host_std)))]
pub fn clear_sleep() -> Result<(), &'static str> {
    let first = AREA.load(Ordering::Acquire);
    if first == 0 {
        return Err("no disk volume with a crash area is mounted");
    }
    let Some(mut guard) = BUFFER.try_lock() else { return Err("the crash area is busy") };
    let (buf, _) = &mut *guard;
    buf.fill(0);
    crate::disk::write(crate::nt::persist::system_disk(), first, buf)
        .and_then(|()| crate::disk::flush(crate::nt::persist::system_disk()))
        .map_err(|_| "the disk refused the write")
}

/// From the panic handler: the record goes to the crash area, if there is
/// one and the disk is free (it never waits: the panic may hold anything).
#[cfg(not(any(test, host_std)))]
pub fn save(info: &core::panic::PanicInfo, backtrace: &dyn fmt::Display) {
    let first = AREA.load(Ordering::Acquire);
    if first == 0 {
        return;
    }
    let Some(mut guard) = BUFFER.try_lock() else { return };
    // The text goes straight after the header's room.
    guard.1 = HEADER;
    {
        let mut t = Text(&mut guard);
        let _ = writeln!(t, "KERNEL PANIC: {info}");
        let _ = writeln!(t, "{backtrace}");
        crate::flight::dump(u64::MAX, 48, |line| {
            let _ = writeln!(t, "{line}");
        });
    }
    let (buf, len) = &mut *guard;
    let n = *len - HEADER;
    seal(buf, n);
    if crate::disk::write_in_panic(crate::nt::persist::system_disk(), first, buf).is_ok() {
        crate::console::emergency_println(format_args!(
            "crash: the record is on the disk (sector {first}); the next boot prints it"
        ));
    }
}

/// gala-um and host tests keep no crash record (no virtio disk).
#[cfg(any(test, host_std))]
pub fn mounted(_first: u64) -> bool {
    let _ = Ordering::Relaxed;
    false
}

#[cfg(any(test, host_std))]
pub fn save(_info: &core::panic::PanicInfo, _backtrace: &dyn fmt::Display) {}

#[cfg(any(test, host_std))]
pub fn write_sleep(_entered: &[u8], _reached: &[u8]) -> Result<u64, &'static str> {
    let _ = &WAKE_UNFINISHED;
    Err("no disk")
}

#[cfg(any(test, host_std))]
pub fn clear_sleep() -> Result<(), &'static str> {
    Err("no disk")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sleep_record_reads_back() {
        let mut out = [0u8; 256];
        let n = sleep_text(b"S3 entered at 100 (RTC)", b"the wake reached: nothing", &mut out);
        let r = sleep_record(&out[..n]).unwrap();
        assert_eq!(r.entered, b"S3 entered at 100 (RTC)");
        assert_eq!(r.reached, b"the wake reached: nothing");
        assert!(!r.after_failed);
        let n = sleep_text(
            b"S3 entered at 100 (RTC) (after a wake that did not finish)",
            b"x",
            &mut out,
        );
        assert!(sleep_record(&out[..n]).unwrap().after_failed);
        assert_eq!(sleep_record(b"KERNEL PANIC: x\n"), None);
        // Cut to the room there is.
        let mut small = [0u8; 8];
        assert_eq!(sleep_text(b"abcdef", b"g", &mut small), 8);
    }

    #[test]
    fn records_round_trip_and_damage_is_noticed() {
        let mut area = [0u8; SIZE];
        encode(b"KERNEL PANIC: test\nbacktrace: 0x1\n", &mut area);
        assert_eq!(decode(&area), Some(&b"KERNEL PANIC: test\nbacktrace: 0x1\n"[..]));
        area[HEADER] ^= 1;
        assert_eq!(decode(&area), None);
        assert_eq!(decode(&[0u8; SIZE]), None);
        // Too long: cut to the area.
        let long = alloc::vec![b'x'; SIZE * 2];
        encode(&long, &mut area);
        assert_eq!(decode(&area).map(<[u8]>::len), Some(SIZE - HEADER));
    }
}
