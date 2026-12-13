//! Watchpoints the kernel arms, to answer who wrote an address
//! (`watch=`, OBSERVABILITY "Watchpoints the kernel arms").
//!
//! Every other instrument here answers a question about calls: which were
//! made, what they were answered, which path led to one. This answers one
//! about data -- what wrote this address, and from where -- which no count
//! of calls can reach, because the write that matters is an ordinary
//! instruction in a program's own code and makes no call at all.
//!
//! It is the same facility a program arms on itself (ARCHITECTURE
//! "Watchpoints") with one difference that decides the design: a watch
//! the kernel armed is invisible to the program. The trap is answered
//! here, the thread resumes at the instruction after the write, and no
//! exception is raised -- so a program that never asked to be watched
//! behaves as it would have, which is the whole point of watching it.
//!
//! The kernel takes the last of the four debug registers (DR3) and leaves
//! DR0-DR2 to the program, so a program that arms its own keeps three.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::platform::{self, DebugRegs};
use super::process::Process;

/// The register the kernel's watch uses. The program keeps DR0-DR2.
const SLOT: usize = 3;
/// DR6's bit for `SLOT`: set by the processor when that watchpoint
/// matched, and cleared only by software.
const SLOT_MATCHED: u64 = 1 << SLOT;
/// DR7's local-enable bit for `SLOT` (L3: bit 2 * SLOT).
const SLOT_ENABLE: u64 = 1 << (2 * SLOT);
/// Where `SLOT`'s access and length fields start in DR7 (RW3 and LEN3).
const SLOT_FIELDS: u32 = 16 + 4 * SLOT as u32;
/// DR7's bit 10, which reads as one however it is written.
const DR7_READ_AS_ONE: u64 = 0x400;

/// RW: writes only, and reads as well as writes.
const RW_WRITE: u64 = 0b01;
const RW_READ_WRITE: u64 = 0b11;

/// LEN, by the number of bytes watched: 1, 2, 8, 4 in the processor's own
/// order (LEN 0b10 is eight bytes and 0b11 is four).
fn len_bits(bytes: u64) -> Option<u64> {
    match bytes {
        1 => Some(0b00),
        2 => Some(0b01),
        4 => Some(0b11),
        8 => Some(0b10),
        _ => None,
    }
}

static ARMED: AtomicBool = AtomicBool::new(false);
static ADDRESS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(8);
static READS_TOO: AtomicBool = AtomicBool::new(false);
/// Reports left before the watch disarms itself. A watched address that
/// is written in a loop would otherwise fill the log with one answer.
static LEFT: AtomicU32 = AtomicU32::new(0);
/// Writes seen in all, reported or not: what says a budget ran out
/// rather than the writes having stopped.
static SEEN: AtomicU32 = AtomicU32::new(0);
/// Writes reported, for the tally: the budget it started with cannot be
/// read back off `LEFT` once new threads stop being armed.
static REPORTED: AtomicU32 = AtomicU32::new(0);
/// A thread could not be armed, said once (`unarmable`).
static UNARMABLE: AtomicBool = AtomicBool::new(false);

/// How many writes are reported unless `watch=<address>:<n>` says.
const REPORTS: u32 = 4;

/// `watch=<address>[:<n>]`: the address to watch, in hexadecimal with or
/// without `0x`, and how many writes to it to report (4 by default).
///
/// The address has to be the one the run will use, which for a heap
/// address of a program's own means a snapshot: taken before the write,
/// it fixes the layout, so the address a run reports is the address the
/// next run from that snapshot has (WORKFLOW "Machine snapshots").
pub fn arm(spec: &str) {
    let (text, reports) = match spec.split_once(':') {
        Some((text, n)) => (text, n.parse().unwrap_or(REPORTS)),
        None => (spec, REPORTS),
    };
    let text = text.strip_prefix("0x").unwrap_or(text);
    let Ok(address) = u64::from_str_radix(text, 16) else {
        warn!("watch: {spec} is not an address in hexadecimal, so nothing is watched");
        return;
    };
    if address == 0 {
        warn!("watch: address 0 is watched by nothing");
        return;
    }
    ADDRESS.store(address, Ordering::SeqCst);
    LEFT.store(reports, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    report_arming();
}

/// `watch_len=<bytes>`: how many bytes from the address are watched (1,
/// 2, 4 or 8; 8 by default). The processor requires the address to be a
/// multiple of the length, which `report_arming` says if it is not.
pub fn set_len(text: &str) {
    match text.parse::<u64>().ok().filter(|&b| len_bits(b).is_some()) {
        Some(bytes) => {
            BYTES.store(bytes, Ordering::SeqCst);
            report_arming();
        }
        None => warn!("watch: watch_len={text} is not 1, 2, 4 or 8, so the length stands"),
    }
}

/// `watch_kind=write|rw`: whether reads are watched as well as writes.
/// Writes only by default, because a read tells nothing about how the
/// value got there.
pub fn set_kind(text: &str) {
    match text {
        "write" | "w" => READS_TOO.store(false, Ordering::SeqCst),
        "rw" | "read" => READS_TOO.store(true, Ordering::SeqCst),
        _ => warn!("watch: watch_kind={text} is not write or rw, so writes only are watched"),
    }
    report_arming();
}

/// What the arming amounts to, said when it is set up (and again as each
/// option refines it, so the last line is what the run uses): a watch
/// nobody can see in the log is one nobody can trust.
fn report_arming() {
    if !ARMED.load(Ordering::SeqCst) {
        return;
    }
    let (address, bytes) = (ADDRESS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
    let kind = if READS_TOO.load(Ordering::SeqCst) { "read or written" } else { "written" };
    if address % bytes != 0 {
        warn!(
            "watch: {address:#x} is not a multiple of {bytes}, which the processor requires of a \
             watched address: nothing will trap"
        );
        return;
    }
    info!(
        "watch: {bytes} bytes at {address:#x}, reported the first {} times they are {kind}",
        LEFT.load(Ordering::SeqCst)
    );
}

/// Whether anything is watched, for the cheap test before the work.
pub fn armed() -> bool {
    ARMED.load(Ordering::SeqCst) && LEFT.load(Ordering::SeqCst) > 0
}

/// The debug registers a user thread runs with, for the thread being
/// made: the kernel's watch in `SLOT` and nothing else. None when
/// nothing is watched, and then the thread's registers stay as they were.
///
/// A program that arms its own watchpoints replaces the whole record
/// (NtSetContextThread takes all six), which takes the kernel's with it:
/// the two are not meant to be used at once, and the log says how many
/// writes were seen either way.
pub fn thread_regs() -> Option<DebugRegs> {
    if !armed() {
        return None;
    }
    let (address, bytes) = (ADDRESS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
    let len = len_bits(bytes)?;
    if address % bytes != 0 {
        return None;
    }
    let rw = if READS_TOO.load(Ordering::SeqCst) { RW_READ_WRITE } else { RW_WRITE };
    let mut regs = DebugRegs::default();
    regs.address[SLOT] = address;
    regs.control = SLOT_ENABLE | (rw << SLOT_FIELDS) | (len << (SLOT_FIELDS + 2)) | DR7_READ_AS_ONE;
    Some(regs)
}

/// A debug trap in the thread running here: whether it is the kernel's
/// watch, and if it is, what wrote the address and from where. True means
/// the trap is answered and the thread resumes -- the program is not told.
///
/// The status is the DR6 the trap left in the thread's record
/// (`platform::note_debug_status`). Only the kernel's own bit is cleared,
/// so a program watching three addresses of its own still gets its trap
/// from the same #DB.
pub fn took(process: &Process, ip: u64, ip_name: &str, sp: u64) -> bool {
    let id = platform::current();
    let Some(mut regs) = platform::user_debug_regs(id) else { return false };
    if regs.status & SLOT_MATCHED == 0 {
        return false;
    }
    // The kernel's bit, and only it: the thread keeps whatever its own
    // watchpoints left beside it.
    regs.status &= !SLOT_MATCHED;
    let seen = SEEN.fetch_add(1, Ordering::SeqCst) + 1;
    let left = LEFT.load(Ordering::SeqCst);
    if left > 0 {
        LEFT.store(left - 1, Ordering::SeqCst);
        let (address, bytes) = (ADDRESS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
        // The trap is a trap and not a fault: the write has happened and
        // the address reported is the instruction after it, which is what
        // "just past" says.
        info!(
            "watch: {bytes} bytes at {address:#x} written by {ip_name} {ip:#x} (just past the \
             write), in {} (pid {}), the {seen} write so far",
            process.name, process.id
        );
        super::stack_at::dump_path(process, sp, "watch:   stack: ");
        REPORTED.fetch_add(1, Ordering::SeqCst);
        if left == 1 {
            info!(
                "watch: that is the last write asked for. Threads made after this one are not \
                 armed, and the ones that are keep counting, so the tally at the end of the run \
                 is of every write they saw"
            );
        }
    }
    // Written back whether or not it was reported: an uncleared DR6 would
    // make the next trap on this address read as this one.
    platform::set_user_debug_regs(id, regs);
    true
}

/// Said once, when a thread could not be armed: the platform has no
/// debug registers of its own to lend a guest thread (gala-um, the
/// browser, an x64 process on the aarch64 kernel: ARCHITECTURE
/// "Watchpoints"). Without this the run would print the arming, watch
/// nothing, and end by saying nothing wrote the address -- which
/// reads as an answer and is not one.
pub fn unarmable() {
    if !UNARMABLE.swap(true, Ordering::SeqCst) {
        warn!(
            "watch: this platform has no debug registers to arm, so {:#x} is watched by \
             nothing and the count at the end of the run is of nothing",
            ADDRESS.load(Ordering::SeqCst)
        );
    }
}

/// What the watch saw in all, at the end of a run: said even when every
/// write was reported, because "four writes, four reported" and "four
/// reported of thousands" are different answers and the reports alone
/// cannot tell them apart. A watch that saw nothing says so, which is
/// what makes its silence evidence rather than an absence of output.
pub fn log_stats() {
    if !ARMED.load(Ordering::SeqCst) {
        return;
    }
    let (address, bytes) = (ADDRESS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
    let (seen, reported) = (SEEN.load(Ordering::SeqCst), REPORTED.load(Ordering::SeqCst));
    if UNARMABLE.load(Ordering::SeqCst) {
        warn!(
            "watch: {address:#x} was never watched (no debug registers on this \
             platform), so this run says nothing about who writes it"
        );
        return;
    }
    if seen == 0 {
        info!("watch: nothing wrote the {bytes} bytes at {address:#x} in this run");
        return;
    }
    info!("watch: {seen} writes to {address:#x} in all, {reported} of them reported");
}
