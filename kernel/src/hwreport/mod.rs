//! The hardware report (ARCHITECTURE "The hardware report"): on a boot
//! with `hwreport=<volume id>` (the report image, `cargo xtask iso
//! --report`), what gala found on the machine is written as a text file
//! onto the USB stick it booted from, `GALA-REPORT/report-<n>.txt` in
//! the stick's report partition, for its owner to read on any other
//! computer; and shown on the screen as the boot goes (`bootlog`).
//!
//! What it holds: the CPU, the firmware and its SMBIOS strings, the
//! memory map's totals, the ACPI tables, every PCI function with the
//! driver that took it, the USB devices seen, the disks, the screen's
//! mode, the input devices, the ledger's rows, and the boot's whole log.
//! Serial numbers and network (MAC) addresses are left out, and the file
//! says so.
//!
//! How it gets there: the log is kept from the moment the command line
//! is read (`capture`); the `hwreport` thread finds the stick (a USB
//! mass-storage disk with a partition whose FAT32 volume has the id and
//! label the image was made with: nothing is written to any other disk)
//! and rewrites the file at each stage of the boot (`stage`) and every
//! PERIODIC_S while the log grows, so a machine that stops later still
//! leaves what was gathered up to the last write (`fs::fatwrite` writes
//! so that a write cut short leaves the earlier file).
//!
//! The pure pieces (the redaction, the partition and volume checks, the
//! report's name, the SMBIOS strings) are here and host-tested; what
//! reads the machine is `machine`, the kernel's only.

use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(all(metal, not(test)))]
mod machine;
#[cfg(all(metal, not(test)))]
pub use machine::{note_boot, stage, start, wait_written, written};

/// What the label of the report's volume is (the image's, `xtask`).
pub const LABEL: &[u8; 11] = b"GALA REPORT";
/// The directory the reports go in, and their names' start and end.
pub const DIR: &str = "GALA-REPORT";
pub const PREFIX: &str = "report-";
pub const SUFFIX: &str = ".txt";

/// The log kept before the heap is up.
pub const EARLY: usize = 32 * 1024;
/// The most of the log kept (the rest is counted and said to be cut).
pub const LIMIT: usize = 4 << 20;

struct Capture {
    early: [u8; EARLY],
    early_len: usize,
    /// The log, once `grow` moved it to the heap: its capacity reserved
    /// once, so a print never allocates.
    heap: Vec<u8>,
    grown: bool,
    /// Bytes not kept: the early buffer or LIMIT full.
    dropped: u64,
}

static ON: AtomicBool = AtomicBool::new(false);
static CAPTURE: IrqMutex<Capture> = IrqMutex::new(Capture {
    early: [0; EARLY],
    early_len: 0,
    heap: Vec::new(),
    grown: false,
    dropped: 0,
});

impl Capture {
    fn put(&mut self, b: &[u8]) {
        if self.grown {
            let room = self.heap.capacity() - self.heap.len();
            let n = b.len().min(room);
            // Within the capacity reserved: it cannot fail or allocate.
            let _ = self.heap.try_extend_from_slice(&b[..n]);
            self.dropped += (b.len() - n) as u64;
        } else {
            let n = b.len().min(EARLY - self.early_len);
            self.early[self.early_len..self.early_len + n].copy_from_slice(&b[..n]);
            self.early_len += n;
            self.dropped += (b.len() - n) as u64;
        }
    }

    fn len(&self) -> usize {
        if self.grown { self.heap.len() } else { self.early_len }
    }
}

impl Write for Capture {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

/// Keeps the log from now on (the boot asked for a report).
pub fn enable() {
    ON.store(true, Ordering::Release);
}

pub fn enabled() -> bool {
    ON.load(Ordering::Acquire)
}

/// A line the console printed: kept when the report is on.
pub fn capture_fmt(args: fmt::Arguments) {
    if enabled() {
        let _ = CAPTURE.lock().write_fmt(args);
    }
}

/// Bytes a program wrote to the console: kept when the report is on.
pub fn capture(bytes: &[u8]) {
    if enabled() {
        CAPTURE.lock().put(bytes);
    }
}

/// Moves the log kept so far to the heap, with room for LIMIT bytes
/// reserved at once (so no print allocates). If the heap has not that
/// much, the early buffer stays and the rest is counted as dropped.
pub fn grow() -> bool {
    if !enabled() {
        return false;
    }
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve_exact(LIMIT).is_err() {
        return false;
    }
    let mut c = CAPTURE.lock();
    let n = c.early_len;
    let early = &c.early;
    // Within the capacity reserved.
    let _ = v.try_extend_from_slice(&early[..n]);
    c.heap = v;
    c.grown = true;
    true
}

/// How long the log kept is, and how many bytes were not kept.
pub fn log_len() -> (usize, u64) {
    let c = CAPTURE.lock();
    (c.len(), c.dropped)
}

/// Appends the log kept to `out` (as much as `out` can take).
pub fn copy_log(out: &mut Vec<u8>) -> Result<(), crate::mm::heap::AllocError> {
    // Room made with the lock released (a print may come meanwhile: what
    // came after the room was made is in the next copy).
    let want = log_len().0;
    out.try_reserve(want).map_err(|_| crate::mm::heap::AllocError)?;
    let c = CAPTURE.lock();
    let room = out.capacity() - out.len();
    let log = if c.grown { &c.heap[..] } else { &c.early[..c.early_len] };
    let n = log.len().min(room);
    // Within the room made.
    out.try_extend_from_slice(&log[..n])
}

/// What was left out of a line (`redact`).
pub const LEFT_OUT: &str = "[left out]";

/// Writes `line` to `out` with the serial numbers and network addresses
/// in it left out: the word after "serial " (up to " firmware" or the
/// next space: the disk lines' form) and every MAC address
/// (six two-digit hex groups with ':' or '-' between).
pub fn redact(line: &[u8], out: &mut impl FnMut(&[u8])) {
    let mut i = 0;
    let mut from = 0;
    while i < line.len() {
        if line[i..].starts_with(b"serial ") && (i == 0 || line[i - 1] == b' ') {
            let start = i + b"serial ".len();
            let rest = &line[start..];
            let end = find(rest, b" firmware ")
                .or_else(|| rest.iter().position(|&b| b == b' ' || b == b','))
                .unwrap_or(rest.len());
            if end > 0 {
                out(&line[from..start]);
                out(LEFT_OUT.as_bytes());
                i = start + end;
                from = i;
                continue;
            }
        }
        if is_mac(&line[i..]) && (i == 0 || !line[i - 1].is_ascii_hexdigit()) {
            out(&line[from..i]);
            out(b"[MAC left out]");
            i += 17;
            from = i;
            continue;
        }
        i += 1;
    }
    out(&line[from..]);
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn is_mac(b: &[u8]) -> bool {
    if b.len() < 17 {
        return false;
    }
    let sep = b[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    let ok = (0..6).all(|k| b[k * 3].is_ascii_hexdigit() && b[k * 3 + 1].is_ascii_hexdigit())
        && (0..5).all(|k| b[k * 3 + 2] == sep);
    ok && b.get(17).is_none_or(|c| !c.is_ascii_hexdigit())
}

/// A partition: its first sector and its sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub start: u64,
    pub sectors: u64,
}

/// The partitions of a disk of `sectors` sectors, from its MBR (`mbr`,
/// sector 0) and, when that has a protective entry, its GPT (`read`
/// reads a sector): each into `f`, the GPT's after the MBR's, those
/// outside the disk left out. The MBR's disk signature is returned.
pub fn partitions<E>(
    mbr: &[u8; 512],
    sectors: u64,
    mut read: impl FnMut(u64, &mut [u8; 512]) -> Result<(), E>,
    mut f: impl FnMut(Part),
) -> Result<Option<u32>, E> {
    if mbr[510] != 0x55 || mbr[511] != 0xaa {
        return Ok(None);
    }
    let sig = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
    let mut gpt = false;
    for k in 0..4 {
        let e = &mbr[446 + k * 16..446 + (k + 1) * 16];
        let ty = e[4];
        let start = u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]]));
        let len = u64::from(u32::from_le_bytes([e[12], e[13], e[14], e[15]]));
        if ty == 0xee {
            gpt = true;
        } else if ty != 0 && len != 0 && start + len <= sectors {
            f(Part { start, sectors: len });
        }
    }
    if gpt {
        let mut h = [0u8; 512];
        read(1, &mut h)?;
        if &h[..8] == b"EFI PART" {
            let u32_at =
                |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
            let u64_at =
                |b: &[u8], at: usize| u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32;
            let entries = u64_at(&h, 72);
            let count = u32_at(&h, 80).min(256);
            let size = u32_at(&h, 84) as usize;
            if (128..=512).contains(&size) && 512 % size == 0 {
                let per = 512 / size;
                let mut s = [0u8; 512];
                for k in 0..count as usize {
                    if k % per == 0 {
                        read(entries + (k / per) as u64, &mut s)?;
                    }
                    let e = &s[(k % per) * size..(k % per + 1) * size];
                    if e[..16].iter().all(|&b| b == 0) {
                        continue;
                    }
                    let first = u64_at(e, 32);
                    let last = u64_at(e, 40);
                    if first > 0 && last >= first && last < sectors {
                        f(Part { start: first, sectors: last - first + 1 });
                    }
                }
            }
        }
    }
    Ok(Some(sig))
}

/// Whether `boot` (a volume's first sector) is the report's FAT32 volume
/// the image made: its signature, a FAT32 BPB, volume id `id` and the
/// report's label.
pub fn is_report_volume(boot: &[u8; 512], id: u32) -> bool {
    let fat32 = u16::from_le_bytes([boot[22], boot[23]]) == 0 && boot[66] == 0x29;
    fat32
        && boot[510] == 0x55
        && boot[511] == 0xaa
        && u32::from_le_bytes([boot[67], boot[68], boot[69], boot[70]]) == id
        && &boot[71..82] == LABEL
}

/// The number a report file's name has (`report-<n>.txt`, any case).
pub fn report_number(name: &[u16]) -> Option<u32> {
    let mut s = [0u8; 32];
    if name.len() > s.len() {
        return None;
    }
    for (d, &u) in s.iter_mut().zip(name) {
        *d = u8::try_from(u).ok()?.to_ascii_lowercase();
    }
    let s = core::str::from_utf8(&s[..name.len()]).ok()?;
    s.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?.parse().ok()
}

/// The SMBIOS structures in `table`: each one's type, formatted area and
/// strings (`string(n)`: its n-th, from 1) handed to `f`.
pub fn smbios_structures<'a>(
    table: &'a [u8],
    mut f: impl FnMut(u8, &'a [u8], &dyn Fn(u8) -> &'a [u8]),
) {
    let mut at = 0;
    while at + 4 <= table.len() {
        let ty = table[at];
        let len = usize::from(table[at + 1]);
        if len < 4 || at + len > table.len() {
            return;
        }
        let formatted = &table[at..at + len];
        // The strings: up to a double NUL.
        let mut end = at + len;
        while end + 1 < table.len() && !(table[end] == 0 && table[end + 1] == 0) {
            end += 1;
        }
        let strings = &table[at + len..end.min(table.len())];
        let string = |n: u8| -> &[u8] {
            if n == 0 {
                return b"";
            }
            strings.split(|&b| b == 0).nth(usize::from(n) - 1).unwrap_or(b"")
        };
        f(ty, formatted, &string);
        if ty == 127 {
            return;
        }
        at = end + 2;
    }
}

/// A byte string as text: printable ASCII kept, the rest `?`, trailing
/// spaces dropped.
pub struct Ascii<'a>(pub &'a [u8]);

impl fmt::Display for Ascii<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self.0.iter().rposition(|&b| b != b' ' && b != 0).map_or(0, |i| i + 1);
        let start = self.0[..end].iter().position(|&b| b != b' ').unwrap_or(end);
        for &b in &self.0[start..end] {
            f.write_char(if (0x20..0x7f).contains(&b) { char::from(b) } else { '?' })?;
        }
        Ok(())
    }
}

/// The report's text being built: a fallible byte buffer (a write that
/// cannot grow it fails, and the report says it was cut).
pub struct Text {
    pub bytes: Vec<u8>,
    pub full: bool,
}

impl Text {
    pub fn new() -> Text {
        Text { bytes: Vec::new(), full: false }
    }

    pub fn put(&mut self, b: &[u8]) {
        if !self.full && self.bytes.try_extend_from_slice(b).is_err() {
            self.full = true;
        }
    }
}

impl Default for Text {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        if self.full { Err(fmt::Error) } else { Ok(()) }
    }
}

/// Appends `log` to `out` line by line, each redacted, `keep` choosing
/// the lines (all of them for the log section, the ledger's for its).
pub fn put_log(out: &mut Text, log: &[u8], keep: impl Fn(&[u8]) -> bool) -> usize {
    let mut n = 0;
    for line in log.split_inclusive(|&b| b == b'\n') {
        if keep(line) {
            redact(line, &mut |b| out.put(b));
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests;
