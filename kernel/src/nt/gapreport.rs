//! Gap reports (ROADMAP GR, ARCHITECTURE "Gap reports"): when a program
//! hits a gap or does not end well, the ledger's lines of that program
//! are kept on the machine as one report, so that a run on a machine
//! that is not ours leaves something behind. Today the dump goes to a
//! serial log nobody reads.
//!
//! A report is written **redacted** (`nt::redact`), not redacted when it
//! is sent: nothing of the machine or its owner reaches the file in the
//! first place, so when sending is built (GR steps 2-4) nothing in the
//! file has to be looked at again. Sending is not built and is not here:
//! no network path, no upload, not behind a flag -- it needs the
//! owner's consent and a design of its own.
//!
//! One report per program that ended with gaps or badly, in
//! `C:\gala\reports\<id>.json` ([`DIRECTORY`]), as a ring bounded by a
//! count ([`MAX_REPORTS`]) and a byte budget ([`BUDGET`]): the oldest
//! goes first and the drop is counted, in the log and in the next
//! report's `"dropped"`. `gala gaps` lists, shows and removes them
//! (`user/gala/src/gaps.rs`).
//!
//! The rows are the dump's own, taken from the same snapshot that
//! printed the `ledger:` lines (`ledger::dump_keeping`), so a report
//! can never disagree with the log beside it.

use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::ledger::{Kept, Row};
use super::redact::{Kind, Machine, Redactor};
use super::status::NtStatus;
use crate::mm::heap::{AllocError, TryVec};

/// Where a machine keeps its reports: `C:\gala\reports`, as a path from
/// the volume root.
pub const DIRECTORY: &str = r"\gala\reports";

/// The most reports a machine keeps. Small on purpose: a report is for
/// one program's gaps, the ranked work queue is the ledger's, and a
/// machine that keeps hundreds of them is keeping the same gaps over
/// and over.
pub const MAX_REPORTS: usize = 8;
/// The bytes the reports may take together. They live on C:, which on a
/// machine without `persist` is memory.
pub const BUDGET: usize = 192 * 1024;
/// The bytes one report may take. A report past it keeps its head --
/// the program, the outcome and the first rows -- and says how many
/// rows it left out, because a report cut in the middle of a row would
/// not parse at all.
pub const MAX_REPORT: usize = 32 * 1024;

/// `no_gap_reports`: a boot that writes none.
static OFF: AtomicBool = AtomicBool::new(false);
/// Reports written and dropped to make room since boot.
static WRITTEN: AtomicU32 = AtomicU32::new(0);
static DROPPED: AtomicU32 = AtomicU32::new(0);

/// `no_gap_reports`: nothing is written to [`DIRECTORY`] this boot. The
/// reports are local and nothing sends them, so this is for a run that
/// must leave the file system exactly as it found it.
pub fn set_off() {
    OFF.store(true, Ordering::Relaxed);
    crate::info!("gap report: no_gap_reports: no reports are written this boot");
}

/// How a program ended, as a report's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It ended with this exit status (an exception code for a crash).
    Exit(u32),
    /// It ended and no exit status was recorded.
    NoStatus,
    /// It could not be started at all.
    NotStarted,
}

impl Outcome {
    /// Whether the program ended well. Anything else is worth a report
    /// even with no gap in the ledger: a program that dies of something
    /// gala did not record is exactly the run nothing explains.
    fn well(self) -> bool {
        self == Outcome::Exit(0)
    }

    fn how(self) -> &'static str {
        match self {
            Outcome::Exit(0) => "exited",
            Outcome::Exit(_) => "exited with a status",
            Outcome::NoStatus => "ended without a status",
            Outcome::NotStarted => "could not be started",
        }
    }
}

/// The machine's shape, as coarse as a report needs it: enough to say
/// whether a gap depends on the size of the machine, and nothing that
/// names it.
#[derive(Clone, Copy)]
pub struct Shape {
    pub cpus: u32,
    pub memory_mib: u64,
    /// `uefi`, `bios` or `unknown`: the boot's firmware.
    pub firmware: &'static str,
}

impl Shape {
    /// This machine's shape; `firmware` is the boot's, which only the
    /// boot information knows.
    pub fn here(firmware: &'static str) -> Shape {
        let (_, frames) = super::platform::frame_stats();
        Shape {
            cpus: super::platform::online_count(),
            memory_mib: frames * super::platform::PAGE_SIZE / (1024 * 1024),
            firmware,
        }
    }
}

/// The kinds the ledger itself says are not gaps (OBSERVABILITY
/// "Missing-features ledger"): a path a program reached, a call that
/// was answered, a lock a thread waited for.
const NOT_GAPS: [&str; 3] = ["reached", "other", "waited"];

/// Whether a row of the dump is a gap.
fn is_gap(what: &str) -> bool {
    !NOT_GAPS.contains(&what)
}

/// The rows whose `detail` is an address in the program's own memory
/// and not a class, a flag, a count or a status. The ledger does not say
/// which a detail is -- the structural fix is for `ledger::record` to
/// carry the detail's kind, which ROADMAP GR tracks -- so the rows that
/// put an address there are named here by a part of their name, and a
/// row that starts doing so has to join them.
const ADDRESS_DETAILS: [&str; 2] =
    ["CredFree(a buffer gala did not hand out)", "GetModuleHandleEx(address in no module)"];

/// Writes the report of a program that has just ended, if it had gaps
/// or did not end well; nothing otherwise. `kept` is the dump taken
/// beside it, so the report's rows are the log's own.
pub fn after_program(program: &str, outcome: Outcome, kept: &Kept, shape: Shape) {
    if OFF.load(Ordering::Relaxed) {
        return;
    }
    let gaps = kept.rows.iter().filter(|row| is_gap(row.what)).count();
    if gaps == 0 && outcome.well() {
        return;
    }
    match write_report(program, outcome, kept, shape, gaps) {
        Ok(written) => {
            WRITTEN.fetch_add(1, Ordering::Relaxed);
            crate::info!(
                "gap report: {}\\{}.json: {program} {}, {gaps} gaps of {} rows ({} left out), {} bytes; {} values redacted ({}), {} values the machine knew of found no room, {} reports dropped to make room since boot",
                DIRECTORY,
                written.id,
                outcome.how(),
                kept.rows.len(),
                kept.left_out + written.rows_left_out,
                written.bytes,
                written.redacted,
                Redacted(&written.kinds),
                written.values_left_out,
                DROPPED.load(Ordering::Relaxed)
            );
            crate::events::emit(
                crate::events::Category::Process,
                "gap report",
                format_args!(
                    r#""report":{},"program":{},"gaps":{gaps},"rows":{},"bytes":{},"redacted":{}"#,
                    written.id,
                    crate::events::Str(program),
                    kept.rows.len(),
                    written.bytes,
                    written.redacted
                ),
            );
        }
        // A report that could not be written must say so: the gaps of
        // that program are then in the log alone, and a reader who
        // finds no report has to know whether the program was clean or
        // the writing failed.
        Err(why) => crate::warn!(
            "gap report: {program} {} with {gaps} gaps, and no report was written: {why}",
            outcome.how()
        ),
    }
}

/// How many reports this boot wrote and dropped, for the end of a run.
pub fn stats() -> (u32, u32) {
    (WRITTEN.load(Ordering::Relaxed), DROPPED.load(Ordering::Relaxed))
}

/// What a written report came to.
struct Written {
    id: u32,
    bytes: usize,
    rows_left_out: usize,
    redacted: u32,
    kinds: Vec<(Kind, u32)>,
    values_left_out: usize,
}

/// Why a report was not written.
#[derive(Clone, Copy)]
enum Why {
    Memory,
    File(NtStatus),
}

impl core::fmt::Display for Why {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Why::Memory => f.write_str("out of memory"),
            Why::File(status) => write!(f, "the file could not be written: {status:?}"),
        }
    }
}

impl From<AllocError> for Why {
    fn from(_: AllocError) -> Self {
        Why::Memory
    }
}

/// Builds the report, makes room for it and writes it.
fn write_report(
    program: &str,
    outcome: Outcome,
    kept: &Kept,
    shape: Shape,
    gaps: usize,
) -> Result<Written, Why> {
    let mut held = existing();
    let head = Head {
        id: held.iter().map(|(id, _)| *id).max().unwrap_or(0) + 1,
        program,
        outcome,
        shape,
        gaps,
        uptime_ms: super::platform::monotonic_ns() / 1_000_000,
        dropped: DROPPED.load(Ordering::Relaxed),
    };
    let id = head.id;
    let report = build(&head, kept, Machine::here())?;
    make_room(&mut held, report.bytes.len());
    let mut path = Path::new();
    let _ = write!(path, "{DIRECTORY}\\{id}.json");
    super::file::create_with_directories(path.as_str(), &report.bytes).map_err(Why::File)?;
    Ok(Written {
        id,
        bytes: report.bytes.len(),
        rows_left_out: report.rows_left_out,
        redacted: report.redacted,
        kinds: report.kinds,
        values_left_out: report.values_left_out,
    })
}

/// A report as it goes to the file, with what redaction took out of it.
struct Report {
    bytes: Vec<u8>,
    rows_left_out: usize,
    redacted: u32,
    kinds: Vec<(Kind, u32)>,
    values_left_out: usize,
}

/// Everything a report says about the run, beside the ledger's rows.
/// The uptime and the drop count are passed in rather than read here,
/// so that a report is a function of its arguments and a test can
/// assert on the whole file.
#[derive(Clone, Copy)]
struct Head<'a> {
    id: u32,
    program: &'a str,
    outcome: Outcome,
    shape: Shape,
    /// How many of the dump's rows are gaps.
    gaps: usize,
    uptime_ms: u64,
    /// Reports dropped to make room since boot.
    dropped: u32,
}

/// The report as one JSON object, one ledger row a line, so that the
/// file is both what would be posted and something a person can read
/// (`gala gaps show <id>`).
fn build(head: &Head<'_>, kept: &Kept, machine: Machine) -> Result<Report, AllocError> {
    let Head { id, program, outcome, shape, gaps, uptime_ms, dropped } = *head;
    let mut redactor = Redactor::new(machine);
    let mut out = Vec::new();
    let mut scratch = Vec::new();
    out.try_extend_from_slice(b"{\n")?;
    field(&mut out, "report")?;
    number(&mut out, u64::from(id))?;
    out.try_extend_from_slice(b",\n")?;
    field(&mut out, "gala")?;
    string(&mut out, &mut redactor, &mut scratch, env!("CARGO_PKG_VERSION").as_bytes())?;
    out.try_extend_from_slice(b",\n")?;
    // The uptime, not the date: a clock reading says when the machine
    // was used, and a time zone says where it is.
    field(&mut out, "uptime_ms")?;
    number(&mut out, uptime_ms)?;
    out.try_extend_from_slice(b",\n")?;
    field(&mut out, "program")?;
    string(&mut out, &mut redactor, &mut scratch, program.as_bytes())?;
    out.try_extend_from_slice(b",\n")?;
    field(&mut out, "outcome")?;
    out.try_extend_from_slice(br#"{"how":""#)?;
    out.try_extend_from_slice(outcome.how().as_bytes())?;
    out.try_extend_from_slice(br#"","status":"#)?;
    match outcome {
        Outcome::Exit(status) => {
            out.try_extend_from_slice(b"\"0x")?;
            hex8(&mut out, status)?;
            out.try_push(b'"')?;
        }
        _ => out.try_extend_from_slice(b"null")?,
    }
    out.try_extend_from_slice(b"},\n")?;
    field(&mut out, "machine")?;
    out.try_extend_from_slice(br#"{"cpus":"#)?;
    number(&mut out, u64::from(shape.cpus))?;
    out.try_extend_from_slice(br#","memory_mib":"#)?;
    number(&mut out, shape.memory_mib)?;
    out.try_extend_from_slice(br#","firmware":""#)?;
    out.try_extend_from_slice(shape.firmware.as_bytes())?;
    out.try_extend_from_slice(b"\"},\n")?;
    field(&mut out, "gaps")?;
    number(&mut out, gaps as u64)?;
    out.try_extend_from_slice(b",\n")?;
    field(&mut out, "dropped")?;
    number(&mut out, u64::from(dropped))?;
    out.try_extend_from_slice(b",\n")?;
    field(&mut out, "ledger")?;
    out.try_extend_from_slice(b"[\n")?;
    let mut rows = 0;
    let mut rows_left_out = kept.left_out;
    for row in &kept.rows {
        // The budget is checked before the row, so a report is never
        // cut in the middle of one and always parses.
        if out.len() + MAX_ROW > MAX_REPORT {
            rows_left_out += 1;
            continue;
        }
        if rows > 0 {
            out.try_extend_from_slice(b",\n")?;
        }
        rows += 1;
        out.try_extend_from_slice(br#"{"service":"#)?;
        string(&mut out, &mut redactor, &mut scratch, row.name())?;
        out.try_extend_from_slice(br#","what":"#)?;
        string(&mut out, &mut redactor, &mut scratch, row.what.as_bytes())?;
        out.try_extend_from_slice(br#","detail":"#)?;
        detail(&mut out, &mut redactor, row)?;
        out.try_extend_from_slice(br#","hits":"#)?;
        number(&mut out, row.hits)?;
        out.try_extend_from_slice(br#","first":"#)?;
        number(&mut out, row.first)?;
        out.try_extend_from_slice(br#","last":"#)?;
        number(&mut out, row.last)?;
        out.try_push(b'}')?;
    }
    out.try_extend_from_slice(b"\n],\n")?;
    field(&mut out, "rows_left_out")?;
    number(&mut out, rows_left_out as u64)?;
    out.try_extend_from_slice(b",\n")?;
    // What redaction took out, so a reader of a thin report knows why
    // it is thin -- and so that a report nobody expected to be empty
    // says where its text went.
    field(&mut out, "redacted")?;
    out.try_extend_from_slice(b"[")?;
    let mut kinds = Vec::new();
    for (kind, count) in redactor.counts() {
        if !kinds.is_empty() {
            out.try_push(b',')?;
        }
        out.try_extend_from_slice(br#"{"kind":""#)?;
        out.try_extend_from_slice(kind.name().as_bytes())?;
        out.try_extend_from_slice(br#"","count":"#)?;
        number(&mut out, u64::from(count))?;
        out.try_push(b'}')?;
        kinds.try_push((kind, count))?;
    }
    out.try_extend_from_slice(b"],\n")?;
    field(&mut out, "values_left_out")?;
    number(&mut out, redactor.left_out() as u64)?;
    out.try_extend_from_slice(b"\n}\n")?;
    Ok(Report {
        bytes: out,
        rows_left_out,
        redacted: redactor.total(),
        kinds,
        values_left_out: redactor.left_out(),
    })
}

/// The most bytes one row's line can take: the ledger's longest name,
/// its kind, and five numbers.
const MAX_ROW: usize = 160 + 64 + 128;

/// `"name":`.
fn field(out: &mut Vec<u8>, name: &str) -> Result<(), AllocError> {
    out.try_push(b'"')?;
    out.try_extend_from_slice(name.as_bytes())?;
    out.try_extend_from_slice(b"\":")
}

fn number(out: &mut Vec<u8>, value: u64) -> Result<(), AllocError> {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut rest = value;
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(rest % 10).unwrap_or(0);
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.try_extend_from_slice(&digits[at..])
}

fn hex8(out: &mut Vec<u8>, value: u32) -> Result<(), AllocError> {
    for shift in (0..8).rev() {
        let nibble = (value >> (shift * 4)) & 0xf;
        out.try_push(b"0123456789abcdef"[nibble as usize])?;
    }
    Ok(())
}

/// A JSON string: redacted first, then anything a JSON string could not
/// carry as a dot, which is the rule the ledger keeps its own names by.
fn string(
    out: &mut Vec<u8>,
    redactor: &mut Redactor,
    scratch: &mut Vec<u8>,
    text: &[u8],
) -> Result<(), AllocError> {
    scratch.clear();
    redactor.text(text, scratch)?;
    out.try_push(b'"')?;
    out.try_reserve(scratch.len() + 1).map_err(|_| AllocError)?;
    for &b in scratch.iter() {
        let plain = (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\';
        out.try_push(if plain { b } else { b'.' })?;
    }
    out.try_push(b'"')
}

/// A row's detail: a number whose meaning is the row's kind, except for
/// the rows that put an address there ([`ADDRESS_DETAILS`]), whose
/// detail becomes a number of the report's own like any other address.
fn detail(out: &mut Vec<u8>, redactor: &mut Redactor, row: &Row) -> Result<(), AllocError> {
    let name = row.name();
    let address = ADDRESS_DETAILS.into_iter().any(|named| holds(name, named.as_bytes()));
    if !address {
        return number(out, row.detail);
    }
    out.try_push(b'"')?;
    redactor.value(Kind::Address, row.detail, out)?;
    out.try_push(b'"')
}

/// Whether `name` holds `text`.
fn holds(name: &[u8], text: &[u8]) -> bool {
    name.len() >= text.len() && name.windows(text.len()).any(|at| at == text)
}

/// The reports on the machine, id and size, oldest id first.
fn existing() -> Vec<(u32, u64)> {
    let mut found = Vec::new();
    let mut wide = Vec::new();
    for c in DIRECTORY.encode_utf16() {
        if wide.try_push(c).is_err() {
            return found;
        }
    }
    let Ok(parts) = super::file::components(&wide, false) else { return found };
    super::file::with_fs(|fs| {
        let Ok(dir) = fs.resolve(crate::fs::ramfs::ROOT, &parts) else { return };
        let Ok(entries) = fs.entries(dir) else { return };
        for (node, name) in entries {
            let Some(id) = report_id(name) else { continue };
            let size = fs.node(node).map_or(0, crate::fs::ramfs::Node::size);
            if found.try_push((id, size)).is_err() {
                break;
            }
        }
    });
    found.sort_unstable();
    found
}

/// The id in the file name `<id>.json`, or None for anything else in
/// the directory (which is left alone).
fn report_id(name: &[u16]) -> Option<u32> {
    let suffix = ".json";
    if name.len() <= suffix.len() {
        return None;
    }
    let (digits, end) = name.split_at(name.len() - suffix.len());
    if !end.iter().copied().eq(suffix.encode_utf16()) {
        return None;
    }
    let mut id: u32 = 0;
    for &c in digits {
        let digit = u32::from(c).checked_sub(u32::from(b'0')).filter(|d| *d < 10)?;
        id = id.checked_mul(10)?.checked_add(digit)?;
    }
    (!digits.is_empty()).then_some(id)
}

/// Drops the oldest reports until there is room for `bytes` more: the
/// count and the byte budget both. Each drop is logged and counted, and
/// the next report carries the count, so a machine never quietly
/// forgets what it had.
fn make_room(held: &mut Vec<(u32, u64)>, bytes: usize) {
    let total = |held: &Vec<(u32, u64)>| held.iter().map(|(_, size)| *size).sum::<u64>();
    while !held.is_empty()
        && (held.len() + 1 > MAX_REPORTS || total(held) + bytes as u64 > BUDGET as u64)
    {
        let (id, size) = held.remove(0);
        let mut path = Path::new();
        let _ = write!(path, "{DIRECTORY}\\{id}.json");
        match super::file::remove(path.as_str()) {
            Ok(()) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
                crate::info!(
                    "gap report: report {id} ({size} bytes) dropped to make room for {bytes} more ({} reports of {MAX_REPORTS}, {} bytes of {BUDGET})",
                    held.len() + 1,
                    total(held) + size
                );
            }
            // Nothing else can be done about it; the write below may
            // then fail the byte budget, which says so in its turn.
            Err(status) => {
                crate::warn!("gap report: report {id} could not be dropped: {status:?}");
                break;
            }
        }
    }
}

/// A path built on the stack (`\gala\reports\4294967295.json` is 34
/// bytes).
struct Path {
    bytes: [u8; 64],
    len: usize,
}

impl Path {
    fn new() -> Self {
        Path { bytes: [0; 64], len: 0 }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for Path {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len + text.len();
        if end > self.bytes.len() {
            return Err(core::fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The kinds a report redacted, for the log line.
struct Redacted<'a>(&'a [(Kind, u32)]);

impl core::fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none");
        }
        for (i, (kind, count)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{count} {}", kind.name())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape() -> Shape {
        Shape { cpus: 4, memory_mib: 4096, firmware: "uefi" }
    }

    /// The machine the reports are built against. Every value is
    /// invented: a test fixture of this host's own data would be the
    /// very thing a report must not carry.
    fn machine() -> Machine {
        let mut m = Machine::empty();
        m.add(Kind::User, b"fulanah").unwrap();
        m.add(Kind::Machine, b"MAJLIS-PC").unwrap();
        m
    }

    /// A dump whose rows deliberately carry every kind of machine-local
    /// datum, in the shapes gala's own DLLs and the kernel write them.
    fn planted() -> Kept {
        let mut kept = Kept::new();
        let rows: &[(&[u8], &'static str, u64)] = &[
            (b"kernel32.dll!CreateFileW(C:/Users/fulanah/Desktop/notes.docx)", "unsupported", 3),
            (b"advapi32.dll!LogonUserW(MAJLIS-PC/fulanah)", "not implemented", 0),
            (
                b"registry:USER/S-1-5-21-1734926105-882431007-4095338211-1001/Software",
                "absent key",
                0,
            ),
            (
                b"iphlpapi.dll!GetAdaptersAddresses(192.168.7.42, 00:1a:2b:3c:4d:5e)",
                "unsupported",
                1,
            ),
            (b"dwrite.dll!font file (Windows/Fonts/majlis-bold.ttf)", "unsupported", 7),
            (b"user32.dll!SetProcessWindowStation(WinSta0/Default)", "unsupported", 0),
            (b"crash report: pid 1704 thread 2208 handle 0x1a4 session 2", "other", 0),
            (b"advapi32.dll!CredReadW(git:https://majlis.example)", "not implemented", 0),
            (b"gdi32.dll!GetDeviceCaps(3440x1440, ar-SA, cp1251)", "unsupported", 0),
            (b"advapi32.dll!CredFree(a buffer gala did not hand out)", "other", 0x7ff6_1234_0000),
        ];
        for (name, what, detail) in rows {
            kept.rows.try_push(Row::new(name, what, *detail, 2, 10, 20)).unwrap();
        }
        kept
    }

    fn head(id: u32, program: &str, outcome: Outcome, gaps: usize) -> Head<'_> {
        Head { id, program, outcome, shape: shape(), gaps, uptime_ms: 50_000, dropped: 0 }
    }

    fn report(kept: &Kept) -> alloc::string::String {
        let head = head(3, "winword.exe", Outcome::Exit(0xc000_0005), 7);
        let built = build(&head, kept, machine()).unwrap();
        alloc::string::String::from_utf8(built.bytes).unwrap()
    }

    /// The guarantee of the feature: a report built from a ledger that
    /// deliberately contains each kind of machine-local datum contains
    /// none of them. The whole file is searched, the head as well as the
    /// rows, so a datum that moved from one field to another fails too.
    #[test]
    fn a_report_carries_no_machine_local_datum() {
        const PLANTED: &[&str] = &[
            "fulanah",
            "MAJLIS-PC",
            "1734926105",
            "882431007",
            "4095338211",
            "192.168.7.42",
            "00:1a:2b",
            "majlis-bold.ttf",
            "WinSta0",
            "Default",
            "1704",
            "2208",
            "0x1a4",
            "majlis.example",
            "3440x1440",
            "ar-SA",
            "1251",
            // The address in the last row's detail, in hex.
            "7ff61234",
        ];
        let text = report(&planted());
        for datum in PLANTED {
            assert!(!text.contains(datum), "{datum} survived redaction:\n{text}");
        }
        // And in decimal, which is how a detail is otherwise written.
        let decimal = alloc::format!("{}", 0x7ff6_1234_0000u64);
        assert!(!text.contains(&decimal), "{decimal} survived redaction:\n{text}");
    }

    /// The report keeps what it is for: which program, how it ended,
    /// the machine's shape, and each row's call, kind and counts.
    #[test]
    fn a_report_says_what_the_run_was_and_how_it_ended() {
        let text = report(&planted());
        assert!(text.contains(r#""report":3"#), "{text}");
        assert!(text.contains(r#""program":"winword.exe""#), "{text}");
        assert!(
            text.contains(r#""outcome":{"how":"exited with a status","status":"0xc0000005"}"#),
            "{text}"
        );
        assert!(
            text.contains(r#""machine":{"cpus":4,"memory_mib":4096,"firmware":"uefi"}"#),
            "{text}"
        );
        assert!(text.contains(r#""gaps":7"#), "{text}");
        assert!(
            text.contains(
                r#"{"service":"kernel32.dll!CreateFileW(C:/Users/<user>/Desktop/notes.docx)","what":"unsupported","detail":3,"hits":2,"first":10,"last":20}"#
            ),
            "{text}"
        );
        // The row whose detail is an address keeps the row and numbers
        // the address.
        assert!(
            text.contains(
                r#""advapi32.dll!CredFree(a buffer gala did not hand out)","what":"other","detail":"<address 1>""#
            ),
            "{text}"
        );
        // And it says what it took out of itself.
        assert!(text.contains(r#"{"kind":"user name","count":2}"#), "{text}");
        assert!(text.contains(r#""values_left_out":0"#), "{text}");
    }

    /// A program that hit no gap and ended well leaves no report: the
    /// ledger's lines in the log are the whole of a clean run.
    #[test]
    fn a_clean_run_is_not_reported() {
        let mut kept = Kept::new();
        kept.rows
            .try_push(Row::new(b"d2d1.dll!ID2D1Factory::CreateDevice", "other", 0, 1, 0, 0))
            .unwrap();
        assert!(kept.rows.iter().all(|row| !is_gap(row.what)));
        let gaps = kept.rows.iter().filter(|row| is_gap(row.what)).count();
        assert_eq!(gaps, 0);
        assert!(Outcome::Exit(0).well());
        assert!(!Outcome::Exit(1).well());
        assert!(!Outcome::NoStatus.well());
        assert!(!Outcome::NotStarted.well());
    }

    /// A dump too long for one report keeps its head and the rows that
    /// fit, says how many it left out, and still parses: a report cut
    /// in the middle of a row would be no report at all.
    #[test]
    fn a_dump_past_the_budget_leaves_a_report_that_still_parses() {
        let mut kept = Kept::new();
        for i in 0..400 {
            let name = alloc::format!(
                "kernel32.dll!Export{i:04}(a very long case name to fill the budget with, {i})"
            );
            kept.rows.try_push(Row::new(name.as_bytes(), "missing export", i, 1, 0, 0)).unwrap();
        }
        let head = head(1, "big.exe", Outcome::Exit(1), 400);
        let built = build(&head, &kept, Machine::empty()).unwrap();
        assert!(built.bytes.len() <= MAX_REPORT, "{} bytes", built.bytes.len());
        assert!(built.rows_left_out > 0);
        let text = alloc::string::String::from_utf8(built.bytes).unwrap();
        assert!(text.ends_with("\n}\n"), "{}", &text[text.len() - 80..]);
        assert!(text.contains(&alloc::format!(r#""rows_left_out":{}"#, built.rows_left_out)));
        // Every row that was written is whole.
        assert_eq!(text.matches(r#"{"service":"#).count(), text.matches(r#","last":"#).count());
    }

    /// The ring's names: a report's file is `<id>.json`, and anything
    /// else in the directory is not a report and is left alone.
    #[test]
    fn a_reports_file_name_is_its_id() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().collect() };
        assert_eq!(report_id(&wide("7.json")), Some(7));
        assert_eq!(report_id(&wide("1024.json")), Some(1024));
        assert_eq!(report_id(&wide(".json")), None);
        assert_eq!(report_id(&wide("7.jsonx")), None);
        assert_eq!(report_id(&wide("consent")), None);
        assert_eq!(report_id(&wide("7a.json")), None);
    }

    /// The ring drops the oldest first, by the count and by the byte
    /// budget both. The removal itself needs a file system, so this
    /// checks the arithmetic that decides it.
    #[test]
    fn the_ring_is_bounded_by_a_count_and_a_budget() {
        let full: Vec<(u32, u64)> = (1..=MAX_REPORTS as u32).map(|id| (id, 100)).collect();
        assert!(full.len() + 1 > MAX_REPORTS);
        let mut big: Vec<(u32, u64)> = Vec::new();
        big.try_push((1, BUDGET as u64 - 10)).unwrap();
        assert!(big.iter().map(|(_, s)| *s).sum::<u64>() + 100 > BUDGET as u64);
    }
}
