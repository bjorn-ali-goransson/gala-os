//! The missing-features ledger: counts every request gala does not
//! support (unknown services, unknown information classes, unsupported
//! flags, known TODO paths), so that running a real program yields a work
//! list ranked by how often each gap was hit (docs/OBSERVABILITY.md).
//!
//! Entries live in a fixed table first (no allocation, usable anywhere,
//! including before there is a heap) and then on the heap, which they
//! grow into fallibly, by [`MORE_ENTRIES`] at most. A program with more
//! distinct gaps than the fixed table holds is exactly the program this
//! work list is for: a Word startup lost 44 rows of four kinds to
//! `?full`, each of them a gap nothing else in the run named. What
//! finds no room even then is still counted under its kind, so that a
//! dump says what it lost (a `?full` or `?bulk` line per kind). Dumped
//! as JSON lines (`ledger: {...}`) by `dump`, which also clears the
//! table so that each dump covers one program.
//!
//! `ledger_except=<text>[,<text>...]` keeps the gaps whose names hold
//! one of the texts out of the table altogether, for a program that
//! reports one gap in every module it loads; every dump says how many
//! records each text kept out (`?except`), the texts that kept out none
//! included.
//!
//! Names from user mode are kept in a second table that grows the same
//! way; a name that finds no room even on the heap is `?user`, and one
//! that is not plain text `?text`, which is a caller's bug and no cap
//! of this table's.
//! Invariants: a
//! dump gives back the names no entry uses any more (`compact`), so the
//! table holds only the names of the gaps since the last dump, never
//! every name of the boot; and bulk reports (the registry's absent keys,
//! thousands in a long install) take at most `BULK_NAMES` names and
//! `BULK_ENTRIES` entries, so a rarer gap (a missing DLL) still finds
//! room for its name between two dumps. Whether those caps are right is
//! answered by the dump itself: `?bulk` lines are the caps working,
//! while a `?full` line of a rarer kind says a gap was lost.

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

const ENTRIES: usize = 512;

/// Who reported the gap: a kernel service, or a name from user mode (gala's
/// own DLLs, through `record_user`), kept in a fixed table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    Kernel(&'static str),
    User(usize),
}

const USER_NAMES: usize = 512;
/// The longest name a row keeps. A row that answers "which one did it
/// ask about" carries the thing it names: a braced GUID is 38
/// characters, and `msi.dll!MsiGetComponentPathW(<product>
/// <component>): nothing installed` is 126 bytes of them -- a shorter
/// name would cut such a row in the middle of a GUID, which answers the
/// question the row exists for only halfway.
pub(super) const USER_NAME_LEN: usize = 160;
/// The most names and entries bulk reports (`record_user_bulk`) may
/// hold; the rest are kept for every other gap. Three quarters of both
/// tables, which is the share the fixed table alone gave them (384 of
/// 512), so growing the tables leaves the guarantee as it was: a Word
/// startup loses 61 absent keys to the old flat 384.
const BULK_NAMES: usize = (USER_NAMES + MORE_NAMES) * 3 / 4;
const BULK_ENTRIES: usize = (ENTRIES + MORE_ENTRIES) * 3 / 4;

/// Entries and names past the fixed tables, which the heap holds. The
/// number is a guard against a caller that reports a new name per call,
/// in the spirit of `stack_at=`'s cap, and not a budget: an entry is
/// some 40 bytes and a name 184, so both tables grown to the end come
/// to some 900 KiB. What they are sized by is the longest run gala
/// has: Word's window takes 85 seconds to stand up and leaves 2241
/// rows, and at the old 2048 it lost 512 more of five kinds -- 247
/// unsupported, 202 reached, 34 other, 28 answered and one missing
/// export, which is the kind that names a program's next wall. A table
/// grown for the program that starts in forty seconds is not one for
/// the program that runs for eighty-five; 4096 holds that run with
/// room over, and a run that still fills it says so in a `?full` line
/// and is what asks for the next number.
const MORE_ENTRIES: usize = 3584;
const MORE_NAMES: usize = 3584;

/// One name from user mode: its text and whether it came from a bulk
/// report, with `compact`'s scratch beside them.
#[derive(Clone, Copy)]
struct Name {
    text: [u8; USER_NAME_LEN],
    len: usize,
    /// Whether the name came from a bulk report.
    bulk: bool,
    /// `compact`'s scratch: whether an entry still uses this name, and
    /// where it moves to. A table that also lives on the heap cannot
    /// carry a stack array of its own per name -- a dump runs on a
    /// 64 KiB kernel stack -- and the rows are where the answer fits.
    used: bool,
    moved_to: usize,
}

impl Name {
    const fn empty() -> Self {
        Name { text: [0; USER_NAME_LEN], len: 0, bulk: false, used: false, moved_to: 0 }
    }

    fn text(&self) -> &[u8] {
        &self.text[..self.len]
    }
}

struct UserNames {
    /// The first `USER_NAMES` names, which need no heap.
    fixed: [Name; USER_NAMES],
    /// The names after them, `MORE_NAMES` at most.
    more: Vec<Name>,
    /// How many names there are in all, the two tables together.
    count: usize,
    /// How many of them came from bulk reports.
    bulk_count: usize,
}

impl UserNames {
    const fn new() -> Self {
        UserNames { fixed: [Name::empty(); USER_NAMES], more: Vec::new(), count: 0, bulk_count: 0 }
    }

    /// The name at `i`, in whichever of the two tables holds it: the
    /// fixed table is filled first, so the indices run through it and
    /// on into the heap.
    fn name(&self, i: usize) -> Option<&Name> {
        if i < USER_NAMES { self.fixed.get(i) } else { self.more.get(i - USER_NAMES) }
    }

    fn name_mut(&mut self, i: usize) -> Option<&mut Name> {
        if i < USER_NAMES { self.fixed.get_mut(i) } else { self.more.get_mut(i - USER_NAMES) }
    }

    /// Writes `row` at `i`, which is how `compact` moves a name down.
    fn set(&mut self, i: usize, row: Name) {
        if let Some(slot) = self.name_mut(i) {
            *slot = row;
        }
    }

    /// The index of `name`, adding it if there is room (for a bulk name,
    /// within `BULK_NAMES`; past the fixed table, what the heap gives).
    fn intern(&mut self, name: &[u8], bulk: bool) -> Option<usize> {
        let name = &name[..name.len().min(USER_NAME_LEN)];
        if let Some(i) = (0..self.count).find(|&i| self.name(i).is_some_and(|n| n.text() == name)) {
            return Some(i);
        }
        let i = self.count;
        if i == USER_NAMES + MORE_NAMES || (bulk && self.bulk_count == BULK_NAMES) {
            return None;
        }
        let mut row = Name::empty();
        row.text[..name.len()].copy_from_slice(name);
        row.len = name.len();
        row.bulk = bulk;
        if i < USER_NAMES {
            self.fixed[i] = row;
        } else if self.more.try_push(row).is_err() {
            // A heap with nothing left reads as the table being full,
            // which is what `?user` says; nothing else here can fail.
            return None;
        }
        self.count += 1;
        self.bulk_count += usize::from(bulk);
        Some(i)
    }
}

static USER: IrqMutex<UserNames> = IrqMutex::new(UserNames::new());

/// How many times the name table has been renumbered. A name's index is
/// stable while names are only appended, which is what a reader that
/// kept one rests on, and `compact` -- which runs only when the ledger
/// is dumped -- is the one thing that moves a name. A reader holding an
/// index from before a dump would name whatever took its place, so the
/// generation rides with the index in a handle and such a reader finds
/// nothing instead ([`user_name`]).
static NAMES_GEN: AtomicU64 = AtomicU64::new(0);

/// In a handle: the row's index, one above itself so that zero is no
/// handle at all; then what the row is about (`user_what`'s code), and
/// the generation above that.
///
/// The kind rides along because a `GalaRecordMissing` is not always a
/// gap: three of its kinds are a record of something that worked (a
/// run-time lookup, the first arrival at a method, a call gala
/// answered), and an account of the calls that printed only the name
/// read as five gaps where there were none -- which is a reading this
/// kernel's own ROADMAP row had to be corrected of (ROADMAP OF).
const HANDLE_INDEX: u64 = 0xffff_ffff;
const HANDLE_KIND: u32 = 32;
const HANDLE_GENERATION: u32 = 40;

/// What the row `handle` belongs to is about, as [`user_what`] says it.
/// `None` when the handle is nothing, or when the row has no user-mode
/// kind of its own: the kernel records rows too (an absent registry
/// key, an interpreted instruction) and theirs are not
/// `GalaRecordMissing`'s codes.
pub fn user_handle_what(handle: u64) -> Option<&'static str> {
    if handle & HANDLE_INDEX == 0 {
        return None;
    }
    let stored = (handle >> HANDLE_KIND) as u32 & 0xff;
    Some(user_what(stored.checked_sub(1)?))
}

/// The name `handle` names, into `out`; the name's whole length, which
/// may be longer than what was copied, so a caller with a smaller
/// buffer can say that it cut one. `None` when the handle is nothing,
/// when the table has been renumbered since it was taken, or when the
/// index is not one the table holds.
///
/// It is how a gap recorded in passing is named later by something that
/// kept no copy of the name: the crash report's account of the calls
/// before an exception, where a `GalaRecordMissing` would otherwise say
/// that something was missing and not what (`flight::Kind::Gap`,
/// ROADMAP OF).
pub(super) fn user_name(handle: u64, out: &mut [u8]) -> Option<usize> {
    let index = (handle & HANDLE_INDEX).checked_sub(1)? as usize;
    if handle >> HANDLE_GENERATION != NAMES_GEN.load(Ordering::Relaxed) {
        return None;
    }
    let table = USER.lock();
    if index >= table.count {
        return None;
    }
    let name = table.name(index)?.text();
    let n = name.len().min(out.len());
    out[..n].copy_from_slice(&name[..n]);
    Some(name.len())
}

/// Whether `name` is one the `ledger_except=` filter keeps out: the one
/// refusal that means "do not tell me about this" and not "there was no
/// room", so a caller that keeps gap names of its own can tell a gap it
/// should still name from one it should not (`flight::keep_name`).
/// `kind` in a handle's bits for it: the code one above itself, so that
/// zero is "no kind of its own" and the kernel's own rows can leave it
/// out ([`user_handle_what`]).
///
/// Both makers of a handle call this, because two of them encoding the
/// same field is one of them being wrong: the recorder's own ring
/// (`flight::keep_name`) stored the code as it came while this stored it
/// one above, and the account printed `stub refused` (11) of every
/// `looked up` (12) it named out of that ring -- contradicting the
/// ledger's own row for the same name (ROADMAP OF).
pub fn kind_bits(kind: u32) -> u64 {
    u64::from(kind.min(0xfe) + 1) << HANDLE_KIND
}

/// A handle for the row at `index`, about `kind`, as of generation
/// `generation`.
fn handle(generation: u64, index: usize, kind: u32) -> u64 {
    (generation << HANDLE_GENERATION) | kind_bits(kind) | (index as u64 + 1)
}

/// The index of `name` in the user-name table, adding it if there is room.
fn intern(name: &[u8], bulk: bool) -> Option<usize> {
    USER.lock().intern(name, bulk)
}

/// Keeps only the names the entries use, renumbering them. The marks
/// live in the rows themselves, so a table of any size is compacted
/// without an allocation and without a stack array of its own.
fn compact(entries: &mut [Option<Entry>], more: &mut [Entry], t: &mut UserNames) {
    // Before a single name moves, so that a handle taken while this runs
    // belongs to neither numbering and names nothing (`user_name`).
    NAMES_GEN.fetch_add(1, Ordering::Relaxed);
    for i in 0..t.count {
        if let Some(row) = t.name_mut(i) {
            row.used = false;
        }
    }
    for entry in entries.iter().flatten().chain(more.iter()) {
        if let Service::User(i) = entry.key.service
            && let Some(row) = t.name_mut(i)
        {
            row.used = true;
        }
    }
    // Where each name that is still used is going, then the entries
    // that name it, then the names themselves -- in that order, because
    // a name's new index must still be readable while the entries are
    // renumbered, and the move itself overwrites rows that have been
    // read already (a name goes to `at`, which is never above `i`).
    let (mut kept, mut bulk) = (0, 0);
    for i in 0..t.count {
        let Some(row) = t.name_mut(i) else { continue };
        if !row.used {
            continue;
        }
        row.moved_to = kept;
        bulk += usize::from(row.bulk);
        kept += 1;
    }
    for entry in entries.iter_mut().flatten().chain(more.iter_mut()) {
        if let Service::User(i) = entry.key.service
            && let Some(row) = t.name(i)
        {
            entry.key.service = Service::User(row.moved_to);
        }
    }
    let mut at = 0;
    for i in 0..t.count {
        let Some(row) = t.name(i).copied() else { continue };
        if !row.used {
            continue;
        }
        t.set(at, row);
        at += 1;
    }
    t.count = kept;
    t.bulk_count = bulk;
    // The rows past `kept` are stale, and `intern` appends at the end
    // of the heap part, so it is cut back to the length the new count
    // asks for -- and handed back altogether as soon as the names fit
    // the fixed table again, which after a dump that kept nothing is at
    // once.
    if kept <= USER_NAMES {
        t.more = Vec::new();
    } else {
        t.more.truncate(kept - USER_NAMES);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    /// The service (or kernel area) name; "?" for an unknown service.
    service: Service,
    /// What was missing, e.g. "info class", "unknown service", "flag".
    what: &'static str,
    /// The class, flag bits or service number.
    detail: u64,
}

#[derive(Clone, Copy)]
struct Entry {
    key: Key,
    hits: u64,
    /// When it was first and last hit (uptime in ms): a gap's count says
    /// how often, never when, and what explains a program's end is what
    /// it hit just before it. A dump's lines carry both.
    first: u64,
    last: u64,
}

/// The kinds a dump names the dropped records under. There are more
/// `what` literals than this; one that finds no slot is only counted in
/// `overflow`, which a dump reports as the kinds it could not name.
const DROPPED_KINDS: usize = 32;

/// What a table with no room left dropped, by kind: enough to tell a
/// gap that was lost (a missing export, say, which the next run needs
/// the caps raised to see) from the bulk reports whose cap is doing its
/// job.
#[derive(Clone, Copy)]
struct Dropped {
    what: &'static str,
    /// Whether the drops came from bulk reports (`record_user_bulk`,
    /// capped at `BULK_ENTRIES`) rather than from a table that is full.
    bulk: bool,
    hits: u64,
}

struct Ledger {
    entries: [Option<Entry>; ENTRIES],
    /// The entries after the fixed table, `MORE_ENTRIES` at most.
    more: Vec<Entry>,
    /// Every dropped record, counted by kind.
    dropped: [Option<Dropped>; DROPPED_KINDS],
    /// How many records were dropped in all (`dropped`'s hits plus the
    /// kinds it had no room for).
    overflow: u64,
    /// How many entries bulk reports hold.
    bulk: usize,
}

impl Ledger {
    /// Counts one hit of `key` at `at` (uptime in ms), adding it if
    /// there is room (for a bulk report, within `BULK_ENTRIES`);
    /// otherwise only `overflow` counts it.
    fn add(&mut self, key: Key, bulk: bool, at: u64) {
        if let Some(entry) =
            self.entries.iter_mut().flatten().chain(self.more.iter_mut()).find(|e| e.key == key)
        {
            entry.hits += 1;
            entry.last = at;
            return;
        }
        if bulk && self.bulk == BULK_ENTRIES {
            self.drop_record(key.what, true);
            return;
        }
        let entry = Entry { key, hits: 1, first: at, last: at };
        if let Some(slot) = self.entries.iter_mut().find(|e| e.is_none()) {
            *slot = Some(entry);
        } else if self.more.len() == MORE_ENTRIES || self.more.try_push(entry).is_err() {
            // The guard, or a heap with nothing left to give: either
            // way the row is lost, and the dump says so under its kind.
            self.drop_record(key.what, bulk);
            return;
        }
        self.bulk += usize::from(bulk);
    }

    /// Empties the table for a dump: its rows (the fixed table's, then
    /// those after it) moved to the heap, and how many of the fixed
    /// table's could not be for want of memory (counted, not printed).
    /// Never a copy of the fixed table: at 512 rows it is 40 KiB, and a
    /// dump runs on kernel stacks of 64 KiB (the kiosk supervisor's, the
    /// boot thread's) that a by-value copy, made twice in an unoptimised
    /// build, overflowed.
    fn take_rows(&mut self) -> (Vec<Entry>, u64) {
        let more = core::mem::take(&mut self.more);
        let fixed = self.entries.iter().flatten().count();
        let mut rows: Vec<Entry> = Vec::new();
        if rows.try_reserve_exact(fixed + more.len()).is_err() {
            self.entries.iter_mut().for_each(|slot| *slot = None);
            return (more, fixed as u64);
        }
        for slot in self.entries.iter_mut() {
            if let Some(entry) = slot.take() {
                // Cannot fail: the room was reserved above.
                let _ = rows.try_push(entry);
            }
        }
        for entry in more {
            let _ = rows.try_push(entry);
        }
        (rows, 0)
    }

    /// Counts one record the table had no room for, under its kind.
    fn drop_record(&mut self, what: &'static str, bulk: bool) {
        self.overflow += 1;
        if let Some(d) =
            self.dropped.iter_mut().flatten().find(|d| d.what == what && d.bulk == bulk)
        {
            d.hits += 1;
        } else if let Some(slot) = self.dropped.iter_mut().find(|d| d.is_none()) {
            *slot = Some(Dropped { what, bulk, hits: 1 });
        }
    }
}

/// The most texts `ledger_except=` may hold, and how long one may be (a
/// name's own length, a text being a part of a name). Eleven families
/// cover the gaps a Word startup repeats -- the register/deregister pair
/// every module of it loads is 86 rows of 409 by itself, and one text
/// (`register_frame`) covers both halves of it -- and sixteen is room
/// for them and for what the next program repeats.
const MAX_EXCEPT: usize = 16;

/// `ledger_except=`'s texts and what each of them kept out. The counts
/// are a dump's, as every other number here is, and are cleared with
/// the table.
struct Except {
    texts: [[u8; USER_NAME_LEN]; MAX_EXCEPT],
    lens: [usize; MAX_EXCEPT],
    hits: [u64; MAX_EXCEPT],
    held: usize,
}

impl Except {
    const fn new() -> Self {
        Except {
            texts: [[0; USER_NAME_LEN]; MAX_EXCEPT],
            lens: [0; MAX_EXCEPT],
            hits: [0; MAX_EXCEPT],
            held: 0,
        }
    }

    /// Whether a text names this gap, counting it against the first
    /// that does: `name` is the name a row would carry, and the texts
    /// are parts of it.
    fn excludes(&mut self, name: &[u8]) -> bool {
        let Some(i) = (0..self.held).find(|&i| holds(name, &self.texts[i][..self.lens[i]])) else {
            return false;
        };
        self.hits[i] += 1;
        true
    }
}

static EXCEPT: IrqMutex<Except> = IrqMutex::new(Except::new());

/// Whether `ledger_except=` named anything, read before the lock so
/// that a boot without it pays nothing for the filter.
static EXCEPTING: AtomicBool = AtomicBool::new(false);

/// `ledger_except=<text>[,<text>...]`: a gap whose name holds one of the
/// texts is not recorded -- no name, no slot of the table and no hit --
/// so that the slots go to the rest. The texts are compared without
/// regard to case, the names being file names and exports, and a value
/// that is not one is refused outright: a filter that quietly excluded
/// nothing would read afterwards as a table the gaps it was meant to
/// keep out were entitled to fill.
pub fn set_except(spec: &str) {
    let mut named = Except::new();
    for text in spec.split(',') {
        if text.is_empty()
            || text.len() > USER_NAME_LEN
            || !plain_text(text.as_bytes())
            || named.held == MAX_EXCEPT
        {
            crate::warn!(
                "ledger_except: {spec} reads <text>[,<text>...], such as \
                 register_frame,api-ms-win-crt-, with {MAX_EXCEPT} texts at most of \
                 {USER_NAME_LEN} bytes of plain text each: every gap is recorded, as \
                 without it"
            );
            return;
        }
        named.texts[named.held][..text.len()].copy_from_slice(text.as_bytes());
        named.lens[named.held] = text.len();
        named.held += 1;
    }
    let held = named.held;
    *EXCEPT.lock() = named;
    EXCEPTING.store(true, Ordering::Release);
    crate::info!(
        "ledger_except: a gap whose name holds one of {held} texts ({spec}) is not \
         recorded: it takes no name, no slot of the table and no hit. Every dump says \
         how many records each text kept out, so that a name a dump does not carry \
         reads as the filter's doing and not as a gap the program never hit"
    );
}

/// What a user-mode report left behind ([`record_user_kind`]).
///
/// The caller needs the reason and not just the absence of a row: a
/// name the table had no room for is still a gap worth naming
/// elsewhere, while one the filter kept out is a gap the run was told
/// not to record at all. Asking afterwards is not an option --
/// `Except::excludes` counts the records each text keeps out, which is
/// what makes a dump's `?except` rows mean anything, so a second ask
/// counts the same report twice (it put 4200 against a filter that had
/// stopped 2100 reports: `ledger_except`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The row, by a handle that names it again later ([`user_name`],
    /// [`user_handle_what`]).
    Row(u64),
    /// No row: the name table had no room, so the report is counted
    /// under `?user` and its name is the caller's to keep.
    NoRoom,
    /// No row: the name is not text, so there is no name to keep.
    NotText,
    /// No row and no hit: `ledger_except=` names this report.
    Excluded,
}

/// Whether the filter names this gap, which is what keeps it out of the
/// table altogether. It counts the report it keeps out, so it is asked
/// once a report ([`Recorded`]).
fn excluded(name: &[u8]) -> bool {
    EXCEPTING.load(Ordering::Acquire) && EXCEPT.lock().excludes(name)
}

/// Whether `name` holds `text`, without regard to case. An empty text
/// holds nothing: `set_except` refuses one, and a window of no bytes
/// would otherwise match every name and record nothing at all.
fn holds(name: &[u8], text: &[u8]) -> bool {
    !text.is_empty()
        && name.len() >= text.len()
        && name.windows(text.len()).any(|at| at.eq_ignore_ascii_case(text))
}

static LEDGER: IrqMutex<Ledger> = IrqMutex::new(Ledger {
    entries: [None; ENTRIES],
    more: Vec::new(),
    dropped: [None; DROPPED_KINDS],
    overflow: 0,
    bulk: 0,
});

/// Dumps printing their copy of the table (whose user names must keep
/// their indices until they are done).
static PRINTING: AtomicUsize = AtomicUsize::new(0);

/// Counts one hit of a missing feature.
pub fn record(service: &'static str, what: &'static str, detail: u64) {
    if excluded(service.as_bytes()) {
        return;
    }
    add(Key { service: Service::Kernel(service), what, detail }, false);
}

/// What a user-mode report is about (`GalaRecordMissing`'s code). A
/// "stub" is an export that exists only to report itself and then ends
/// the process (`gala_stubs`); "not implemented" is a gap the caller is
/// told about and lives with (a method of an interface, a type the
/// reader cannot read), so only the first ends a program. "load failed"
/// is a DLL the loader found and could not load (its detail the status),
/// which is what names the DLL behind a process that dies
/// STATUS_DLL_INIT_FAILED. A "missing export" is one a program asked for
/// at run time and lives with (GetProcAddress); a "missing import" is one
/// the loader could not bind, which ends the load, and is named with the
/// module whose import it is (`<dll>!<export>(imported by <module>)`), so
/// that a program's probes and the gaps that stop it are told apart.
/// A "stub refused" is that same unwritten body seen from the other
/// side: GetProcAddress refusing to hand out a `.gstub` address, so the
/// asking program is told the name is absent and carries on (or, if it
/// bound the name by delay load, ends on 0xc06d007f). It is neither a
/// "stub", which says the body ran and the process is over, nor a
/// "missing export", which says the DLL has not got the name -- here the
/// export table carries it and only the body is unwritten, which is the
/// readiest work of the three. "reached" is not a gap at all: it is the
/// first call that reached a method gala answers, recorded so that a
/// program which stops in the middle of a path leaves the path it took,
/// and neither is an "answered" row whose detail is zero: that is a call
/// gala served, and this is the one kind whose own detail decides
/// whether it is a gap.
/// Nor is "looked up": it is one export a program asked GetProcAddress
/// for, found or not (`<dll>!<export>(looked up by <module>)`), so that a
/// run lists a program's dynamic imports the way its import table lists
/// the static ones -- an import table names none of them, and the gap
/// list and the coverage figures are read off import tables
/// (OBSERVABILITY "Missing-features ledger").
pub fn user_what(code: u32) -> &'static str {
    match code {
        1 => "missing export",
        2 => "unsupported",
        3 => "not implemented",
        4 => "missing dll",
        6 => "stub",
        11 => "stub refused",
        7 => "load failed",
        8 => "missing import",
        9 => "reached",
        // A wait a DLL's own lock took: the row names the lock, and the
        // suffix says whether the thread waited for it, found another
        // thread holding it, or re-entered it (`user/gala_lock`). It is
        // what a DLL writes down instead of spinning silently.
        10 => "waited",
        // One run-time lookup, which is not a gap either: a found export
        // as much as an absent one, because the row exists to list what
        // a program asks for and not what gala lacks.
        12 => "looked up",
        // An exception a program's own handler took: the row names where
        // it was raised and what was thrown, and its detail is the
        // exception code. Like "reached" it is not a gap -- nothing in
        // gala is missing -- but nothing else in the system sees such an
        // exception at all, because the thread is resumed and nothing
        // faults. How many there were is in the log and not the row: a
        // row is written per report, and the reports are the first of a
        // kind and then each tenfold (ntdll's `handled` module,
        // OBSERVABILITY "Handled exceptions").
        13 => "handled",
        // A call gala answered, with the HRESULT as its detail (0 for
        // success): what a DLL records where a working call would
        // otherwise leave nothing behind, so that a program stopping in
        // the middle of a path gala answers shows how far it got. It is
        // told from "reached", which is the first arrival at a method
        // and says nothing of what came back, and from "other", which
        // is a gap whatever its detail: a row of this kind is one only
        // when its detail is a failing status, which is what lets a
        // triage rank the gaps and not the successes (`is_gap` in
        // `xtask/src/triage.rs`).
        14 => "answered",
        // 5 and anything else: a gap a DLL reports without a kind of its
        // own (gala's DLLs pass 5).
        _ => "other",
    }
}

/// Counts a gap reported by gala's user-mode DLLs (names like
/// `kernel32.dll!CreateFileW`; printable ASCII only).
pub fn record_user(name: &[u8], what: &'static str, detail: u64) {
    let _ = record_named(name, what, detail, false, NO_KIND);
}

/// `record_user` for a report from user mode, whose `kind` is the
/// `GalaRecordMissing` code `what` was read from: it hands back the
/// handle for the row, for a caller that wants to name it again later
/// ([`user_name`], [`user_handle_what`]), and the handle carries the
/// kind because the name alone does not say whether the row is a gap.
/// `None` when the name is not one a row could carry, or the table had
/// no room for it.
pub fn record_user_kind(name: &[u8], what: &'static str, detail: u64, kind: u32) -> Recorded {
    record_named(name, what, detail, false, kind)
}

/// `record_user` for reports that come in thousands (the registry's
/// absent keys): they take at most `BULK_NAMES` names and `BULK_ENTRIES`
/// entries, beyond which they count as `?user` / a `?bulk` line.
/// A row the kernel records itself, whose `what` is none of
/// `GalaRecordMissing`'s codes ([`user_handle_what`] says nothing of it).
const NO_KIND: u32 = u32::MAX;

pub fn record_user_bulk(name: &[u8], what: &'static str, detail: u64) {
    let _ = record_named(name, what, detail, true, NO_KIND);
}

/// `record_user_kind` for reports that come in thousands.
pub fn record_user_bulk_kind(name: &[u8], what: &'static str, detail: u64, kind: u32) -> Recorded {
    record_named(name, what, detail, true, kind)
}

/// Whether a name can be a row's own: printable ASCII without the two
/// characters a JSON string could not carry it with.
fn plain_text(name: &[u8]) -> bool {
    name.iter().all(|&b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

/// A name no row can carry, as the log says it: printable ASCII as
/// itself, the two characters a JSON string could not carry escaped,
/// and every other byte as `\xNN`. The bytes go out as the caller
/// passed them and none is dropped, so the name it meant reads in front
/// of whatever followed it -- which is the whole of what the reader has
/// to go on.
struct Escaped<'a>(&'a [u8]);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in self.0 {
            match b {
                b'"' => f.write_str("\\\"")?,
                b'\\' => f.write_str("\\\\")?,
                0x20..=0x7e => write!(f, "{}", b as char)?,
                _ => write!(f, "\\x{b:02x}")?,
            }
        }
        Ok(())
    }
}

/// How many names that are not text one boot says in the log before the
/// `?text` rows alone carry them. A caller whose length is wrong once is
/// wrong on every call, and a line per call would bury the log it is
/// there to explain; eight is enough to tell one such caller from
/// several, and the closing line says the rest were counted.
const MAX_SAID: usize = 8;
static SAID: AtomicUsize = AtomicUsize::new(0);

fn record_named(name: &[u8], what: &'static str, detail: u64, bulk: bool, kind: u32) -> Recorded {
    // Before the name is interned and before the entry, so that a gap
    // the filter names costs neither (`ledger_except=`).
    if excluded(name) {
        return Recorded::Excluded;
    }
    // A name that is not text is counted under `?text` and not under
    // the `?user` that means the name table was full: they are
    // different gaps, and a name comes from a caller's memory for as
    // many bytes as the caller said -- a length it never meant leaves
    // the name with whatever followed it, which is a caller's bug and
    // no cap of the ledger's (`ledger_test`).
    if !plain_text(name) {
        // The row cannot carry the name, so the log must: a `?text` row
        // on its own is a gap whose identity the one facility for
        // naming gaps threw away, and the name is what says which DLL
        // asked after what. Said before the entry, so that a boot the
        // ledger's own caps cut short still names the gap.
        let said = SAID.fetch_add(1, Ordering::Relaxed);
        if said < MAX_SAID {
            let len = name.len();
            crate::warn!(
                "ledger: a name that is not text, counted under ?text: \"{}\" \
                 ({len} bytes, {what}, detail {detail:#x})",
                Escaped(name)
            );
        } else if said == MAX_SAID {
            crate::warn!(
                "ledger: further names that are not text are counted under ?text \
                 and not said here ({MAX_SAID} of them were): a caller whose \
                 length is wrong is wrong on every call"
            );
        }
        add(Key { service: Service::Kernel("?text"), what, detail }, bulk);
        return Recorded::NotText;
    }
    // Read before the name is interned: a dump between the two moves the
    // generation on, and a handle carrying the older of them names
    // nothing, where one carrying the newer would name whatever row took
    // the index (`user_name`).
    let generation = NAMES_GEN.load(Ordering::Relaxed);
    match intern(name, bulk) {
        Some(i) => {
            add(Key { service: Service::User(i), what, detail }, bulk);
            Recorded::Row(match kind {
                // The kernel's own rows: no kind of GalaRecordMissing's.
                NO_KIND => (generation << HANDLE_GENERATION) | (i as u64 + 1),
                kind => handle(generation, i, kind),
            })
        }
        None => {
            add(Key { service: Service::Kernel("?user"), what, detail }, bulk);
            Recorded::NoRoom
        }
    }
}

fn add(key: Key, bulk: bool) {
    LEDGER.lock().add(key, bulk, now_ms());
}

/// Uptime in ms, for when a gap was hit; the machine's clock as the rest
/// of nt reads it (host unit tests give `add` the time themselves).
fn now_ms() -> u64 {
    super::platform::monotonic_ns() / 1_000_000
}

/// One ledger entry as a JSON object.
struct Json<'a>(&'a Entry);

impl fmt::Display for Json<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Entry { key, hits, first, last } = self.0;
        // Kernel names and kinds are literals without quotes or backslashes;
        // user names are checked for that in `record_user`.
        f.write_str(r#"{"service":""#)?;
        match key.service {
            Service::Kernel(name) => f.write_str(name)?,
            Service::User(i) => {
                let table = USER.lock();
                let name = table.name(i).map_or(&[][..], Name::text);
                f.write_str(core::str::from_utf8(name).unwrap_or("?"))?;
            }
        }
        write!(
            f,
            r#"","what":"{}","detail":{},"hits":{},"first":{first},"last":{last}}}"#,
            key.what, key.detail, hits
        )
    }
}

/// How many rows of a dump a gap report keeps (`nt::gapreport`). A
/// report is one program's gaps and not the whole boot's, and the
/// dump's order is the order the gaps were first hit, so the rows a
/// report keeps are the earliest ones and it says how many it left out.
pub const REPORT_ROWS: usize = 256;

/// One line of a dump, as a gap report keeps it: the name's own bytes,
/// so that the report needs nothing of these tables, or their locks,
/// after the dump is over.
#[derive(Clone, Copy)]
pub struct Row {
    name: [u8; USER_NAME_LEN],
    name_len: usize,
    /// The kind, as a dump's `what` prints it.
    pub what: &'static str,
    pub detail: u64,
    pub hits: u64,
    pub first: u64,
    pub last: u64,
}

impl Row {
    pub fn new(
        name: &[u8],
        what: &'static str,
        detail: u64,
        hits: u64,
        first: u64,
        last: u64,
    ) -> Row {
        let mut row =
            Row { name: [0; USER_NAME_LEN], name_len: 0, what, detail, hits, first, last };
        row.set_name(name);
        row
    }

    fn set_name(&mut self, name: &[u8]) {
        let name = &name[..name.len().min(USER_NAME_LEN)];
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
    }

    /// The row's service name, as the dump's `service` prints it.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
}

/// The lines of one dump, kept for the gap report written beside it.
/// Both come from the one snapshot [`dump_keeping`] takes, so a report
/// can never disagree with the `ledger:` lines in the log next to it.
#[derive(Default)]
pub struct Kept {
    pub rows: Vec<Row>,
    /// Rows the cap or the heap left out, so a report says how much of
    /// the dump it carries.
    pub left_out: usize,
}

impl Kept {
    pub fn new() -> Self {
        Kept::default()
    }

    fn keep(&mut self, row: Row) {
        if self.rows.len() == REPORT_ROWS || self.rows.try_push(row).is_err() {
            self.left_out += 1;
        }
    }
}

/// An entry as a kept row, with the name it prints under.
fn row_of(entry: &Entry) -> Row {
    let mut row =
        Row::new(&[], entry.key.what, entry.key.detail, entry.hits, entry.first, entry.last);
    match entry.key.service {
        Service::Kernel(name) => row.set_name(name.as_bytes()),
        Service::User(i) => {
            let table = USER.lock();
            row.set_name(table.name(i).map_or(&[][..], Name::text));
        }
    }
    row
}

/// Prints every entry as a `ledger: {...}` line and clears the table.
pub fn dump() {
    dump_keeping(None);
}

/// [`dump`], keeping its lines in `keep` for the gap report written
/// beside it (`nt::gapreport`): the `?except` lines are not among them,
/// being a developer's boot option and no gap of the program's.
pub fn dump_keeping(mut keep: Option<&mut Kept>) {
    PRINTING.fetch_add(1, Ordering::SeqCst);
    let (entries, unprinted, dropped, overflow) = {
        let mut ledger = LEDGER.lock();
        let (entries, unprinted) = ledger.take_rows();
        let snapshot = (entries, unprinted, ledger.dropped, ledger.overflow);
        ledger.dropped = [None; DROPPED_KINDS];
        ledger.overflow = 0;
        ledger.bulk = 0;
        snapshot
    };
    for entry in entries.iter() {
        crate::kprintln!("ledger: {}", Json(entry));
        if let Some(kept) = &mut keep {
            kept.keep(row_of(entry));
        }
    }
    // What was dropped, by kind, so that a lost gap is told from the
    // bulk reports the caps are there to drop: "?full" is a table with
    // no room left, "?bulk" the bulk cap, "?" the kinds `dropped` itself
    // had no room to name.
    let mut named = 0;
    let mut rows = entries.len();
    for d in dropped.iter().flatten() {
        rows += 1;
        let service = if d.bulk { "?bulk" } else { "?full" };
        let (what, hits) = (d.what, d.hits);
        named += hits;
        crate::kprintln!(
            r#"ledger: {{"service":"{service}","what":"{what}","detail":0,"hits":{hits},"first":0,"last":0}}"#
        );
        if let Some(kept) = &mut keep {
            kept.keep(Row::new(service.as_bytes(), what, 0, hits, 0, 0));
        }
    }
    // What each text of `ledger_except=` kept out of this dump, the
    // texts that kept out nothing included: a name a dump does not
    // carry must read as the filter's doing and not as a gap the
    // program never hit, and a text that named nothing (a typo) says so
    // here and nowhere else. A dump of a program that reported nothing
    // says nothing at all, which it goes on doing with the filter armed.
    if EXCEPTING.load(Ordering::Acquire) {
        let (texts, lens, hits, held) = {
            let mut except = EXCEPT.lock();
            let was = (except.texts, except.lens, except.hits, except.held);
            except.hits = [0; MAX_EXCEPT];
            was
        };
        let kept_out: u64 = hits[..held].iter().sum();
        let empty = rows == 0 && unprinted == 0 && overflow == 0 && kept_out == 0;
        if !empty {
            for i in 0..held {
                // `set_except` takes plain text only, which is what a
                // JSON string here can carry.
                let text = core::str::from_utf8(&texts[i][..lens[i]]).unwrap_or("?");
                let hits = hits[i];
                crate::kprintln!(
                    r#"ledger: {{"service":"?except","what":"{text}","detail":0,"hits":{hits},"first":0,"last":0}}"#
                );
            }
        }
    }
    // Rows the dump had no memory to copy out: counted, so that a dump
    // short of them does not read as a program that hit nothing.
    if unprinted > 0 {
        crate::kprintln!(
            r#"ledger: {{"service":"?","what":"no memory to print","detail":0,"hits":{unprinted},"first":0,"last":0}}"#
        );
        if let Some(kept) = &mut keep {
            kept.keep(Row::new(b"?", "no memory to print", 0, unprinted, 0, 0));
        }
    }
    if overflow > named {
        let rest = overflow - named;
        crate::kprintln!(
            r#"ledger: {{"service":"?","what":"ledger full","detail":0,"hits":{rest},"first":0,"last":0}}"#
        );
        if let Some(kept) = &mut keep {
            kept.keep(Row::new(b"?", "ledger full", 0, rest, 0, 0));
        }
    }
    // The last dump out gives back the names only its copy used. A dump
    // that starts later takes its copy under LEDGER after this, so it
    // sees the new indices; one that started earlier keeps PRINTING up.
    if PRINTING.fetch_sub(1, Ordering::SeqCst) == 1 {
        let mut ledger = LEDGER.lock();
        let mut names = USER.lock();
        if PRINTING.load(Ordering::SeqCst) == 0 {
            let ledger = &mut *ledger;
            compact(&mut ledger.entries, &mut ledger.more, &mut names);
        }
    }
}

/// Where the information class is among a service's arguments, for
/// recording STATUS_INVALID_INFO_CLASS generically.
pub fn class_argument(service: &str) -> Option<usize> {
    Some(match service {
        "NtQuerySystemInformation" | "NtSetSystemInformation" => 0,
        "NtQueryInformationProcess"
        | "NtSetInformationProcess"
        | "NtQueryInformationThread"
        | "NtSetInformationThread"
        | "NtQueryObject"
        | "NtSetInformationObject"
        | "NtQueryEvent"
        | "NtQueryMutant"
        | "NtQuerySemaphore"
        | "NtQueryTimer"
        | "NtQueryIoCompletion"
        | "NtQuerySection" => 1,
        "NtQueryVirtualMemory" => 2,
        "NtQueryInformationFile"
        | "NtSetInformationFile"
        | "NtQueryVolumeInformationFile"
        | "NtSetVolumeInformationFile" => 4,
        "NtQueryDirectoryFile" => 7,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every hit moves the entry's last time; the first stays. A gap's
    /// count says how often, and these say when, which is what tells the
    /// gaps a program hit before it gave up from the thousands before.
    #[test]
    fn hits_keep_when_they_were_first_and_last() {
        let mut ledger = empty();
        let key = Key { service: Service::Kernel("NtX"), what: "info class", detail: 7 };
        ledger.add(key, false, 100);
        ledger.add(key, false, 2500);
        ledger.add(key, false, 2600);
        let entry = ledger.entries.iter().flatten().next().copied().unwrap();
        assert_eq!((entry.hits, entry.first, entry.last), (3, 100, 2600));
    }

    #[test]
    fn json_form() {
        let entry = Entry {
            key: Key { service: Service::Kernel("NtX"), what: "info class", detail: 7 },
            hits: 2,
            first: 11,
            last: 2200,
        };
        let text = alloc::format!("{}", Json(&entry));
        assert_eq!(
            text,
            r#"{"service":"NtX","what":"info class","detail":7,"hits":2,"first":11,"last":2200}"#
        );
    }

    #[test]
    fn user_names_are_interned() {
        let a = intern(b"kernel32.dll!Foo", false).unwrap();
        assert_eq!(intern(b"kernel32.dll!Foo", false), Some(a));
        assert_ne!(intern(b"kernel32.dll!Bar", false), Some(a));
        let entry = Entry {
            key: Key { service: Service::User(a), what: "missing export", detail: 0 },
            hits: 1,
            first: 0,
            last: 0,
        };
        let text = alloc::format!("{}", Json(&entry));
        assert!(
            text.starts_with(r#"{"service":"kernel32.dll!Foo","what":"missing export""#),
            "{text}"
        );
    }

    fn name(t: &UserNames, i: usize) -> &[u8] {
        t.name(i).map_or(&[][..], Name::text)
    }

    /// A row that names two braced GUIDs is kept whole. msi.dll's
    /// answers name the product and component a call asked about, and a
    /// name cut short in the middle of a GUID answers the question the
    /// row exists for only halfway.
    #[test]
    fn a_name_that_carries_two_guids_is_kept_whole() {
        let mut t = alloc::boxed::Box::new(UserNames::new());
        let asked = b"msi.dll!MsiGetComponentPathW(\
{6700E8CF-95AB-4D9C-BC2C-15840DEA7A5D} \
{A9D5E2C4-31B7-4F0E-9C6A-2E8D7B1F4A03}): nothing installed";
        assert_eq!(asked.len(), 126);
        let i = t.intern(asked, false).unwrap();
        assert_eq!(name(&t, i), asked);
    }

    /// Bulk names stop at BULK_NAMES and leave the rest for other gaps; a
    /// compaction keeps only the names entries use, renumbered.
    #[test]
    fn bulk_names_leave_room_and_compaction_frees() {
        let mut t = alloc::boxed::Box::new(UserNames::new());
        for i in 0..BULK_NAMES {
            let key = alloc::format!("registry:k{i}");
            assert!(t.intern(key.as_bytes(), true).is_some());
        }
        assert_eq!(t.intern(b"registry:one more", true), None);
        let dll = t.intern(b"osppc.dll", false).unwrap();
        assert_eq!(dll, BULK_NAMES);
        let mut entries = [None; 4];
        entries[0] = Some(Entry {
            key: Key { service: Service::User(dll), what: "missing dll", detail: 0 },
            hits: 2,
            first: 0,
            last: 0,
        });
        entries[1] = Some(Entry {
            key: Key { service: Service::User(7), what: "absent key", detail: 0 },
            hits: 1,
            first: 0,
            last: 0,
        });
        compact(&mut entries, &mut [], &mut t);
        assert_eq!((t.count, t.bulk_count), (2, 1));
        assert_eq!(name(&t, 0), b"registry:k7");
        assert_eq!(name(&t, 1), b"osppc.dll");
        assert!(entries[0].unwrap().key.service == Service::User(1));
        assert!(entries[1].unwrap().key.service == Service::User(0));
        assert!(t.intern(b"registry:one more", true).is_some());
    }

    /// Every entry the ledger holds, in the fixed table and after it.
    fn rows(ledger: &Ledger) -> usize {
        ledger.entries.iter().flatten().count() + ledger.more.len()
    }

    fn empty() -> alloc::boxed::Box<Ledger> {
        alloc::boxed::Box::new(Ledger {
            entries: [None; ENTRIES],
            more: Vec::new(),
            dropped: [None; DROPPED_KINDS],
            overflow: 0,
            bulk: 0,
        })
    }

    #[test]
    fn bulk_entries_leave_room() {
        let mut ledger = empty();
        for i in 0..BULK_ENTRIES + 10 {
            ledger.add(
                Key { service: Service::Kernel("k"), what: "absent key", detail: i as u64 },
                true,
                0,
            );
        }
        assert_eq!((ledger.bulk, ledger.overflow), (BULK_ENTRIES, 10));
        ledger.add(
            Key { service: Service::Kernel("dll"), what: "missing dll", detail: 0 },
            false,
            0,
        );
        assert_eq!(rows(&ledger), BULK_ENTRIES + 1);
    }

    /// A dump takes every row out (the fixed table's first, then those
    /// after it) and leaves the table empty, without copying the table.
    #[test]
    fn a_dump_takes_every_row_in_order_and_empties_the_table() {
        let mut ledger = empty();
        for i in 0..ENTRIES + 3 {
            ledger.add(
                Key { service: Service::Kernel("f"), what: "flag", detail: i as u64 },
                false,
                0,
            );
        }
        let (rows_taken, unprinted) = ledger.take_rows();
        assert_eq!((rows_taken.len(), unprinted), (ENTRIES + 3, 0));
        assert!(rows_taken.iter().enumerate().all(|(i, e)| e.key.detail == i as u64));
        assert_eq!(rows(&ledger), 0);
    }

    /// Entries past the fixed table are kept, not dropped, and the cap
    /// on them is honest: the row that meets it is counted under its own
    /// kind, which is what a dump's "?full" line reports.
    #[test]
    fn entries_grow_past_the_fixed_table() {
        let mut ledger = empty();
        for i in 0..ENTRIES + MORE_ENTRIES {
            ledger.add(
                Key { service: Service::Kernel("f"), what: "flag", detail: i as u64 },
                false,
                0,
            );
        }
        assert_eq!(
            (rows(&ledger), ledger.more.len(), ledger.overflow),
            (ENTRIES + MORE_ENTRIES, MORE_ENTRIES, 0)
        );
        // A hit of one of them is still found after the fixed table.
        ledger.add(
            Key { service: Service::Kernel("f"), what: "flag", detail: ENTRIES as u64 },
            false,
            7,
        );
        let grown = ledger.more.iter().find(|e| e.key.detail == ENTRIES as u64).unwrap();
        assert_eq!((grown.hits, grown.last), (2, 7));
        // And the cap says so rather than growing on.
        ledger.add(
            Key { service: Service::Kernel("x"), what: "missing export", detail: 0 },
            false,
            0,
        );
        assert_eq!((rows(&ledger), ledger.overflow), (ENTRIES + MORE_ENTRIES, 1));
        let dropped: alloc::vec::Vec<_> =
            ledger.dropped.iter().flatten().map(|d| (d.what, d.bulk, d.hits)).collect();
        assert_eq!(dropped, [("missing export", false, 1)]);
    }

    /// Names past the fixed table are interned too, read back by the
    /// same index, and a compaction that keeps some of them renumbers
    /// the entries and leaves the heap part at the length the next
    /// `intern` appends at.
    #[test]
    fn names_grow_past_the_fixed_table() {
        let mut t = alloc::boxed::Box::new(UserNames::new());
        let mut last = 0;
        for i in 0..USER_NAMES + 2 {
            let name = alloc::format!("dll{i}.dll!Export");
            last = t.intern(name.as_bytes(), false).unwrap();
        }
        assert_eq!((last, t.count), (USER_NAMES + 1, USER_NAMES + 2));
        assert_eq!(name(&t, USER_NAMES + 1), alloc::format!("dll{}.dll!Export", last).as_bytes());
        // One entry naming the last of them: the compaction keeps that
        // name alone, so it moves into the fixed table and the heap part
        // is given back.
        let mut entries = [None; 1];
        entries[0] = Some(Entry {
            key: Key { service: Service::User(last), what: "missing export", detail: 0 },
            hits: 1,
            first: 0,
            last: 0,
        });
        compact(&mut entries, &mut [], &mut t);
        assert_eq!((t.count, t.more.len()), (1, 0));
        assert!(entries[0].unwrap().key.service == Service::User(0));
        assert_eq!(name(&t, 0), alloc::format!("dll{}.dll!Export", USER_NAMES + 1).as_bytes());
        // The next name goes after it and reads back as itself.
        let next = t.intern(b"after.dll!Export", false).unwrap();
        assert_eq!(next, 1);
        assert_eq!(name(&t, 1), b"after.dll!Export");
    }

    /// A dropped record is still counted under its kind, and bulk drops
    /// are told apart from a table with no room left, so that a dump says
    /// what it lost.
    #[test]
    fn drops_are_counted_by_kind() {
        let mut ledger = empty();
        for i in 0..BULK_ENTRIES + 3 {
            ledger.add(
                Key { service: Service::Kernel("k"), what: "absent key", detail: i as u64 },
                true,
                0,
            );
        }
        // The bulk reports hold BULK_ENTRIES entries; these fill the rest.
        for i in 0..ENTRIES + MORE_ENTRIES - BULK_ENTRIES {
            ledger.add(
                Key { service: Service::Kernel("f"), what: "flag", detail: i as u64 },
                false,
                0,
            );
        }
        // The table is full now, so these two find no room of their own.
        ledger.add(
            Key { service: Service::Kernel("x"), what: "missing export", detail: 1 },
            false,
            0,
        );
        ledger.add(
            Key { service: Service::Kernel("y"), what: "missing export", detail: 2 },
            false,
            0,
        );
        let dropped: alloc::vec::Vec<_> =
            ledger.dropped.iter().flatten().map(|d| (d.what, d.bulk, d.hits)).collect();
        assert_eq!(dropped, [("absent key", true, 3), ("missing export", false, 2)]);
        assert_eq!(ledger.overflow, 5);
    }

    /// A kind the `dropped` table has no room for is still counted in the
    /// total, which is what a dump's "ledger full" line reports.
    #[test]
    fn kinds_beyond_the_table_still_count() {
        // A kind is matched by its text, so one letter each is enough.
        const KINDS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP";
        assert!(KINDS.len() > DROPPED_KINDS);
        let mut ledger = empty();
        for i in 0..ENTRIES + MORE_ENTRIES {
            ledger.add(
                Key { service: Service::Kernel("f"), what: "flag", detail: i as u64 },
                false,
                0,
            );
        }
        for i in 0..DROPPED_KINDS + 1 {
            let what: &'static str = &KINDS[i..i + 1];
            ledger.add(Key { service: Service::Kernel("k"), what, detail: 0 }, false, 0);
        }
        assert_eq!(ledger.dropped.iter().flatten().count(), DROPPED_KINDS);
        let named: u64 = ledger.dropped.iter().flatten().map(|d| d.hits).sum();
        assert_eq!((named, ledger.overflow), (DROPPED_KINDS as u64, DROPPED_KINDS as u64 + 1));
    }

    /// The names the ledger can carry as a row's own, and the ones it
    /// cannot: a name that is not text is `?text` and a name with no
    /// room `?user`, and a dump that said the same of both sent the
    /// reader after a cap of its own when the length a caller passed
    /// was the gap.
    #[test]
    fn a_name_that_is_not_text_is_not_a_name_without_room() {
        assert!(plain_text(b"kernel32.dll!CreateFileW"));
        assert!(plain_text(b"registry:MACHINE/SOFTWARE/Microsoft"));
        // A buffer read for more bytes than the name has.
        assert!(!plain_text(b"kernel32.dll!CreateFileW\0\0"));
        assert!(!plain_text(b"a\"b"));
        assert!(!plain_text(br"a\b"));
        assert!(!plain_text("café".as_bytes()));
    }

    /// And such a name still reads in the log, which is the only place
    /// it can: the bytes as the caller passed them, the ones that are
    /// not text escaped, so that the name it meant reads in front of
    /// whatever followed it.
    #[test]
    fn a_name_that_is_not_text_still_reads_in_the_log() {
        assert_eq!(
            alloc::format!("{}", Escaped(b"ledger_test.exe!\0\0bad")),
            r"ledger_test.exe!\x00\x00bad"
        );
        // The two characters a row's name cannot hold.
        assert_eq!(alloc::format!("{}", Escaped(b"a\"b")), r#"a\"b"#);
        assert_eq!(alloc::format!("{}", Escaped(br"a\b")), r"a\\b");
        // Text that is not ASCII goes out byte by byte, not lost.
        assert_eq!(alloc::format!("{}", Escaped("café".as_bytes())), r"caf\xc3\xa9");
        // A name a row can carry reads as itself.
        assert_eq!(
            alloc::format!("{}", Escaped(b"kernel32.dll!CreateFileW")),
            "kernel32.dll!CreateFileW"
        );
    }

    /// A text is a part of a name and is compared without regard to
    /// case, so that one text names a family of gaps -- the two frame
    /// calls a program reports in every module it loads are one text,
    /// `register_frame` holding both the registering and the
    /// deregistering name. The name is what is matched, never the kind
    /// or the detail.
    #[test]
    fn a_text_of_the_filter_is_a_part_of_a_name() {
        let mut filter = parsed("register_frame,API-MS-WIN-CRT-");
        assert!(filter.excludes(b"winword.exe!__register_frame"));
        assert!(filter.excludes(b"mso20win32client.dll!__deregister_frame"));
        assert!(filter.excludes(b"api-ms-win-crt-runtime-l1-1-0.dll!_crt_atexit"));
        assert!(!filter.excludes(b"winword.exe!GetFrameRate"));
        assert!(!filter.excludes(b"winword.exe!RegisterClassW"));
        assert!(!filter.excludes(b"registry:MACHINE/SOFTWARE/Microsoft"));
        assert_eq!((filter.hits[0], filter.hits[1]), (2, 1));
    }

    /// A gap is counted against the first text that names it, so that a
    /// dump's counts add up to the records the filter kept out.
    #[test]
    fn a_gap_is_counted_once_however_many_texts_name_it() {
        let mut filter = parsed("frame,winword");
        assert!(filter.excludes(b"winword.exe!__register_frame"));
        assert_eq!((filter.hits[0], filter.hits[1]), (1, 0));
    }

    /// The texts as `set_except` holds them, without its refusals.
    fn parsed(spec: &str) -> alloc::boxed::Box<Except> {
        let mut filter = alloc::boxed::Box::new(Except::new());
        for text in spec.split(',') {
            let held = filter.held;
            filter.texts[held][..text.len()].copy_from_slice(text.as_bytes());
            filter.lens[held] = text.len();
            filter.held += 1;
        }
        filter
    }

    /// An empty text would name every gap and record nothing at all,
    /// which is why `set_except` refuses a value that holds one.
    #[test]
    fn an_empty_text_names_nothing() {
        assert!(!holds(b"winword.exe!__register_frame", b""));
        assert!(!holds(b"", b"frame"));
        assert!(holds(b"FRAME", b"frame"));
    }

    #[test]
    fn class_arguments() {
        assert_eq!(class_argument("NtQuerySystemInformation"), Some(0));
        assert_eq!(class_argument("NtQueryInformationProcess"), Some(1));
        assert_eq!(class_argument("NtClose"), None);
    }
}
