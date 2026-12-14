//! Watchpoints the kernel arms, to answer who wrote an address and what
//! the registers are at an instruction (`watch=`, OBSERVABILITY
//! "Watchpoints the kernel arms").
//!
//! Every other instrument here answers a question about calls: which were
//! made, what they were answered, which path led to one. This answers one
//! about data -- what wrote this address, and from where -- which no count
//! of calls can reach, because the write that matters is an ordinary
//! instruction in a program's own code and makes no call at all. The same
//! four registers break on an instruction as well (`watch_kind=exec`),
//! which answers the other half of it: what a function was handed, before
//! it has done anything with it.
//!
//! It is the same facility a program arms on itself (ARCHITECTURE
//! "Watchpoints") with one difference that decides the design: a watch
//! the kernel armed is invisible to the program. The trap is answered
//! here, the thread resumes, and no exception is raised -- so a program
//! that never asked to be watched behaves as it would have, which is the
//! whole point of watching it.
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

/// RW: the instruction at the address, writes only, reads as well as
/// writes.
const RW_EXECUTE: u64 = 0b00;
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

/// What is watched.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Writes to the address (the default: a read says nothing about how
    /// the value got there).
    Write,
    /// Reads as well as writes.
    ReadWrite,
    /// The instruction at the address, before it runs.
    Execute,
}

/// The longest module name `watch=<module>+<offset>` takes, which is as
/// long as the name a log line carries (`crashreport::Module`).
const NAME_LEN: usize = 40;

static ARMED: AtomicBool = AtomicBool::new(false);
static ADDRESS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(8);
static KIND: AtomicU32 = AtomicU32::new(0);
/// The module `watch=<module>+<offset>` named, and its length.
static MODULE: crate::sync::IrqMutex<([u8; NAME_LEN], usize)> =
    crate::sync::IrqMutex::new(([0; NAME_LEN], 0));
/// Whether `watch=` named a module rather than an address (read before
/// the lock above is taken).
static BY_MODULE: AtomicBool = AtomicBool::new(false);
/// The offset in it.
static OFFSET: AtomicU64 = AtomicU64::new(0);
/// Whether `ADDRESS` is the address to watch: at once for `watch=<addr>`,
/// and for a module once a process has mapped it (`image_mapped`).
static RESOLVED: AtomicBool = AtomicBool::new(false);
/// Reports left before the watch disarms itself. A watched address that
/// is written in a loop would otherwise fill the log with one answer.
static LEFT: AtomicU32 = AtomicU32::new(0);
/// Hits seen in all, reported or not: what says a budget ran out rather
/// than the writes having stopped.
static SEEN: AtomicU32 = AtomicU32::new(0);
/// Hits reported, for the tally: the budget it started with cannot be
/// read back off `LEFT` once new threads stop being armed.
static REPORTED: AtomicU32 = AtomicU32::new(0);
/// A thread could not be armed, said once (`unarmable`).
static UNARMABLE: AtomicBool = AtomicBool::new(false);

/// How many hits are reported unless `watch=<address>:<n>` says.
const REPORTS: u32 = 4;

/// Where a watch goes: at an address, or at an offset in a module, whose
/// address the run finds when a process maps it.
#[derive(PartialEq, Eq, Debug)]
enum Place<'a> {
    At(u64),
    In(&'a str, u64),
}

/// A hexadecimal number with or without `0x`.
fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16).ok()
}

/// What `watch=` names: the place and how many hits to report.
///
/// `<address>`, or `<module>+<offset>`, either with `:<n>` after it. The
/// module is matched the way `stack_from=` matches one -- any module
/// whose name has that text in it, case ignored -- so `watch=mso30+0x10`
/// is enough to name a DLL whose full name is longer.
fn parse(spec: &str) -> Option<(Place<'_>, u32)> {
    let (text, reports) = match spec.rsplit_once(':') {
        Some((text, n)) => (text, n.parse().unwrap_or(REPORTS)),
        None => (spec, REPORTS),
    };
    if let Some((name, offset)) = text.rsplit_once('+') {
        let offset = hex(offset)?;
        if name.is_empty() || name.len() > NAME_LEN {
            return None;
        }
        return Some((Place::In(name, offset), reports));
    }
    let address = hex(text)?;
    (address != 0).then_some((Place::At(address), reports))
}

/// `watch=<address>[:<n>]` or `watch=<module>+<offset>[:<n>]`: where to
/// watch, in hexadecimal with or without `0x`, and how many hits to
/// report (4 by default).
///
/// An address has to be the one the run will use, which for a heap
/// address of a program's own means a snapshot: taken before the write,
/// it fixes the layout, so the address a run reports is the address the
/// next run from that snapshot has (WORKFLOW "Machine snapshots"). The
/// module form is what the scenarios that show a window need, because a
/// UEFI boot cannot be snapshotted at all: an image's base is not the
/// same in two runs, but a module and an offset in it are.
pub fn arm(spec: &str) {
    let Some((place, reports)) = parse(spec) else {
        warn!(
            "watch: {spec} is not an address or <module>+<offset> in hexadecimal, so nothing is \
             watched"
        );
        return;
    };
    LEFT.store(reports, Ordering::SeqCst);
    match place {
        Place::At(address) => {
            ADDRESS.store(address, Ordering::SeqCst);
            RESOLVED.store(true, Ordering::SeqCst);
        }
        Place::In(name, offset) => {
            let mut stored = MODULE.lock();
            stored.0[..name.len()].copy_from_slice(name.as_bytes());
            stored.1 = name.len();
            drop(stored);
            OFFSET.store(offset, Ordering::SeqCst);
            BY_MODULE.store(true, Ordering::SeqCst);
        }
    }
    ARMED.store(true, Ordering::SeqCst);
    report_arming();
}

/// `watch_len=<bytes>`: how many bytes from the address are watched (1,
/// 2, 4 or 8; 8 by default). The processor requires the address to be a
/// multiple of the length, which `report_arming` says if it is not.
/// `watch_kind=exec` does not use it: an instruction breakpoint is one
/// byte, whatever the instruction's length.
pub fn set_len(text: &str) {
    match text.parse::<u64>().ok().filter(|&b| len_bits(b).is_some()) {
        Some(bytes) => {
            BYTES.store(bytes, Ordering::SeqCst);
            report_arming();
        }
        None => warn!("watch: watch_len={text} is not 1, 2, 4 or 8, so the length stands"),
    }
}

/// `watch_kind=write|rw|exec`: writes to the address, reads as well as
/// writes, or the instruction at it. Writes only by default, because a
/// read tells nothing about how the value got there.
pub fn set_kind(text: &str) {
    let kind = match text {
        "write" | "w" => Kind::Write,
        "rw" | "read" => Kind::ReadWrite,
        "exec" | "x" => Kind::Execute,
        _ => {
            warn!("watch: watch_kind={text} is not write, rw or exec, so writes only are watched");
            return;
        }
    };
    KIND.store(kind as u32, Ordering::SeqCst);
    report_arming();
}

/// What is watched, as `set_kind` stored it.
fn kind() -> Kind {
    match KIND.load(Ordering::SeqCst) {
        1 => Kind::ReadWrite,
        2 => Kind::Execute,
        _ => Kind::Write,
    }
}

/// The module name `watch=` named, for a log line and for the match:
/// copied out of its lock, because nothing logs while holding one.
struct Name([u8; NAME_LEN], usize);

impl Name {
    fn get() -> Name {
        let stored = MODULE.lock();
        Name(stored.0, stored.1)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(core::str::from_utf8(self.as_bytes()).unwrap_or("?"))
    }
}

/// What the arming amounts to, said when it is set up (and again as each
/// option refines it, so the last line is what the run uses): a watch
/// nobody can see in the log is one nobody can trust.
fn report_arming() {
    if !ARMED.load(Ordering::SeqCst) {
        return;
    }
    let left = LEFT.load(Ordering::SeqCst);
    let bytes = BYTES.load(Ordering::SeqCst);
    let exec = kind() == Kind::Execute;
    if !RESOLVED.load(Ordering::SeqCst) {
        let (name, offset) = (Name::get(), OFFSET.load(Ordering::SeqCst));
        if exec {
            info!(
                "watch: the instruction at {name}+{offset:#x}, reported the first {left} times \
                 it is reached, from the moment a process maps that module"
            );
        } else {
            info!(
                "watch: {bytes} bytes at {name}+{offset:#x}, reported the first {left} times \
                 they are written, from the moment a process maps that module"
            );
        }
        return;
    }
    let address = ADDRESS.load(Ordering::SeqCst);
    if exec {
        info!(
            "watch: the instruction at {address:#x}, reported the first {left} times it is \
             reached"
        );
        return;
    }
    let kind = if kind() == Kind::ReadWrite { "read or written" } else { "written" };
    if !address.is_multiple_of(bytes) {
        warn!(
            "watch: {address:#x} is not a multiple of {bytes}, which the processor requires of a \
             watched address: nothing will trap"
        );
        return;
    }
    info!("watch: {bytes} bytes at {address:#x}, reported the first {left} times they are {kind}");
}

/// Whether anything is watched, for the cheap test before the work. A
/// module nobody has mapped yet is armed and not watched: there is no
/// address to put in a register.
pub fn armed() -> bool {
    ARMED.load(Ordering::SeqCst)
        && RESOLVED.load(Ordering::SeqCst)
        && LEFT.load(Ordering::SeqCst) > 0
}

/// An image mapped into a process (`section::map_view`): whether it is
/// the module `watch=<module>+<offset>` named, and if it is, the address
/// that offset has in this run -- and the watch armed on the threads the
/// process already has, because the one that reaches the instruction is
/// usually among them.
///
/// The first module whose name matches is the one watched and no later
/// one is: a run watches one address, and the same DLL mapped into a
/// second process is at a second base.
pub fn image_mapped(process: &Process, base: u64, size: u64) {
    if !ARMED.load(Ordering::SeqCst)
        || !BY_MODULE.load(Ordering::SeqCst)
        || RESOLVED.load(Ordering::SeqCst)
    {
        return;
    }
    let Some(module) = super::crashreport::module_at(process, base) else { return };
    if !super::stack_at::contains_ignore_case(module.name().as_bytes(), Name::get().as_bytes()) {
        return;
    }
    let offset = OFFSET.load(Ordering::SeqCst);
    if offset >= size {
        warn!(
            "watch: {}+{offset:#x} is past the end of the image ({size:#x} bytes at {base:#x} in \
             {}, pid {}), so nothing is watched",
            module.name(),
            process.name,
            process.id
        );
        return;
    }
    // One winner, whatever two processes mapping it at once would do.
    if RESOLVED.swap(true, Ordering::SeqCst) {
        return;
    }
    // In the view by construction: the offset is inside it, and the view
    // is mapped.
    let address = base + offset;
    ADDRESS.store(address, Ordering::SeqCst);
    info!(
        "watch: {}+{offset:#x} is {address:#x} in {} (pid {}), which is what this run watches",
        module.name(),
        process.name,
        process.id
    );
    report_arming();
    let Some(regs) = thread_regs() else { return };
    let (armed, refused) = super::thread::arm_debug_regs(process, regs);
    info!(
        "watch: armed in {armed} of the {} live threads of {} (pid {}){}. A thread already \
         running takes it at its next switch, so an address it reaches before then is missed; \
         threads made after this are armed as they start",
        armed + refused,
        process.name,
        process.id,
        if refused == 0 { "" } else { ", the rest having no scheduler record left" }
    );
}

/// The debug registers a user thread runs with, for the thread being
/// made: the kernel's watch in `SLOT` and nothing else. None when
/// nothing is watched, and then the thread's registers stay as they were.
///
/// A program that arms its own watchpoints replaces the whole record
/// (NtSetContextThread takes all six), which takes the kernel's with it:
/// the two are not meant to be used at once, and the log says how many
/// hits were seen either way.
pub fn thread_regs() -> Option<DebugRegs> {
    if !armed() {
        return None;
    }
    let address = ADDRESS.load(Ordering::SeqCst);
    let (rw, len) = match kind() {
        // An instruction breakpoint is one byte and needs no alignment:
        // the address is the first byte of an instruction, wherever that
        // falls.
        Kind::Execute => (RW_EXECUTE, len_bits(1)?),
        kind => {
            let bytes = BYTES.load(Ordering::SeqCst);
            if !address.is_multiple_of(bytes) {
                return None;
            }
            let rw = if kind == Kind::ReadWrite { RW_READ_WRITE } else { RW_WRITE };
            (rw, len_bits(bytes)?)
        }
    };
    let mut regs = DebugRegs::default();
    regs.address[SLOT] = address;
    regs.control = SLOT_ENABLE | (rw << SLOT_FIELDS) | (len << (SLOT_FIELDS + 2)) | DR7_READ_AS_ONE;
    Some(regs)
}

/// A debug trap in the thread running here: whether it is the kernel's
/// watch, and if it is, what wrote the address or what the registers are
/// at the instruction. True means the trap is answered and the thread
/// resumes -- the program is not told.
///
/// The status is the DR6 the trap left in the thread's record
/// (`platform::note_debug_status`). Only the kernel's own bit is cleared,
/// so a program watching three addresses of its own still gets its trap
/// from the same #DB.
pub(in crate::nt) fn took<T: super::abi::UserTrap>(process: &Process, frame: &mut T) -> bool {
    let id = platform::current();
    let Some(mut regs) = platform::user_debug_regs(id) else { return false };
    if regs.status & SLOT_MATCHED == 0 {
        return false;
    }
    // The kernel's bit, and only it: the thread keeps whatever its own
    // watchpoints left beside it.
    regs.status &= !SLOT_MATCHED;
    let exec = kind() == Kind::Execute;
    // An instruction breakpoint is a fault and not a trap: the
    // instruction has not run and the interrupted rip is still on it, so
    // returning there without the resume flag would fault on it again and
    // the thread would never move. Set whether or not this hit is
    // reported, because a thread past the budget still has to run.
    if exec {
        frame.resume_past_breakpoint();
    }
    let seen = SEEN.fetch_add(1, Ordering::SeqCst) + 1;
    let left = LEFT.load(Ordering::SeqCst);
    if left > 0 {
        LEFT.store(left - 1, Ordering::SeqCst);
        let (address, bytes) = (ADDRESS.load(Ordering::SeqCst), BYTES.load(Ordering::SeqCst));
        if exec {
            info!(
                "watch: {} reached {address:#x} in {} (pid {}), the {seen} time so far",
                frame.ip_name(),
                process.name,
                process.id
            );
            // The registers as the instruction finds them, which is the
            // whole reason to break on one: what a function was handed,
            // before it has done anything with it.
            frame.report_registers("watch:   ");
            // And what they point at: the stop is for the arguments, and
            // an argument is as often a pointer to a string as a number.
            super::crashreport::report_register_targets(
                process,
                &frame.gprs(),
                frame.compat(),
                "watch:   ",
            );
        } else {
            // The trap is a trap and not a fault: the write has happened
            // and the address reported is the instruction after it, which
            // is what "just past" says.
            info!(
                "watch: {bytes} bytes at {address:#x} written by {} {:#x} (just past the write), \
                 in {} (pid {}), the {seen} write so far",
                frame.ip_name(),
                frame.ip(),
                process.name,
                process.id
            );
        }
        super::stack_at::dump_path(process, frame.sp(), "watch:   stack: ");
        REPORTED.fetch_add(1, Ordering::SeqCst);
        if left == 1 {
            info!(
                "watch: that is the last report asked for. Threads made after this one are not \
                 armed, and the ones that are keep counting, so the tally at the end of the run \
                 is of every hit they saw"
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
/// hit was reported, because "four writes, four reported" and "four
/// reported of thousands" are different answers and the reports alone
/// cannot tell them apart. A watch that saw nothing says so, which is
/// what makes its silence evidence rather than an absence of output.
pub fn log_stats() {
    if !ARMED.load(Ordering::SeqCst) {
        return;
    }
    // A module the run never mapped: saying so is the difference between
    // a measurement and an absence of output.
    if !RESOLVED.load(Ordering::SeqCst) {
        let (name, offset) = (Name::get(), OFFSET.load(Ordering::SeqCst));
        warn!(
            "watch: no process mapped a module whose name has {name} in it, so {name}+{offset:#x} \
             was never watched and this run says nothing about it"
        );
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
    if kind() == Kind::Execute {
        if seen == 0 {
            info!("watch: nothing reached the instruction at {address:#x} in this run");
            return;
        }
        info!("watch: {address:#x} was reached {seen} times in all, {reported} of them reported");
        return;
    }
    if seen == 0 {
        info!("watch: nothing wrote the {bytes} bytes at {address:#x} in this run");
        return;
    }
    info!("watch: {seen} writes to {address:#x} in all, {reported} of them reported");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `watch=` reads an address with or without `0x`, and the report
    /// count after it.
    #[test]
    fn an_address_with_a_count() {
        assert_eq!(parse("0x30000000"), Some((Place::At(0x3000_0000), REPORTS)));
        assert_eq!(parse("30000000"), Some((Place::At(0x3000_0000), REPORTS)));
        assert_eq!(parse("0x30000000:9"), Some((Place::At(0x3000_0000), 9)));
        // Nothing watches address 0, and a count that is not a number
        // leaves the default rather than dropping the address.
        assert_eq!(parse("0"), None);
        assert_eq!(parse("rip"), None);
        assert_eq!(parse("0x30000000:many"), Some((Place::At(0x3000_0000), REPORTS)));
    }

    /// `<module>+<offset>`, which is the form the scenarios that show a
    /// window need: the name keeps its dots, the offset is hexadecimal.
    #[test]
    fn a_module_and_an_offset() {
        assert_eq!(
            parse("Mso30win32client.dll+0xbeae0"),
            Some((Place::In("Mso30win32client.dll", 0xbeae0), REPORTS))
        );
        assert_eq!(parse("mso30+beae0:2"), Some((Place::In("mso30", 0xbeae0), 2)));
        // Offset 0 is the image's first byte, a header and not code: a
        // watch nothing reaches, which the end of the run says.
        assert_eq!(parse("ntdll.dll+0"), Some((Place::In("ntdll.dll", 0), REPORTS)));
        // An empty name and an offset that is not a number are refused
        // rather than taken for an address.
        assert_eq!(parse("+0x10"), None);
        assert_eq!(parse("wwlib.dll+entry"), None);
        // A name longer than a log line carries is refused too.
        let mut long = [b'a'; NAME_LEN + 6];
        long[NAME_LEN + 1..].copy_from_slice(b"+0x10");
        assert_eq!(parse(core::str::from_utf8(&long).unwrap()), None);
    }

    /// An instruction breakpoint is one byte with RW 00; the kernel's
    /// slot is the last, so a program keeps DR0-DR2.
    #[test]
    fn the_control_word_says_what_is_watched() {
        assert_eq!(len_bits(1), Some(0b00));
        assert_eq!(len_bits(8), Some(0b10));
        assert_eq!(len_bits(3), None);
        assert_eq!(RW_EXECUTE, 0b00);
        assert_eq!(SLOT, 3);
        assert_eq!(SLOT_ENABLE, 1 << 6);
        assert_eq!(SLOT_FIELDS, 28);
    }
}
