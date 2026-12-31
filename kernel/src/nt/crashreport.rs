//! Crash reports (docs/OBSERVABILITY.md, "Crash reports (programs)"): when
//! a program dies of an exception, the log says what Windows' error
//! reporting would: the exception code and its name, the address as
//! module+offset, what was accessed, the thread, its last system calls
//! from the flight recorder, the registers and the top of the stack with
//! every value that points into an image named by module. Before, only "exited with status 0xc0000005" was left (the JVM
//! had to write its own hs_err file to say more).
//!
//! Every user exception keeps a note in the thread that took it
//! (`Notes`, made the first time a thread takes one: fixed size, one
//! allocation per such thread, and most threads never take any). The
//! notes of the thread whose exception ends the process move into the
//! process itself when it is ended (`promote`), because the report is
//! written once the last thread has exited and no thread is there to ask
//! by then; the process's own slots are also where a note goes that no
//! thread can keep -- the kernel's own context, or a thread with no room
//! for its notes. When the process ends with that exception's code as its
//! status (the unhandled exception ended it: from the kernel when there
//! is no dispatcher, from ntdll's unhandled-exception path otherwise),
//! `report` prints it as `crash report:` lines. ntdll also reports an
//! exception no handler took, whether or not a top-level filter was
//! registered (GalaUnhandledException): the process's report then comes
//! whatever status it ends with (Chromium's Crashpad ends it with
//! 0xffff7002 when its handler fails), unless the filter continued
//! execution.

use alloc::boxed::Box;
use core::fmt;

use super::pe;
use super::platform::UserRegs;
use super::process::Process;
use super::status::NtStatus;
use super::vad;
use crate::sync::IrqMutex;

/// What tells one exception from another where a count of them in a row
/// is the point: its status, the address it happened at, and the access
/// it made (the kind and the address, when it made one).
type Which = (NtStatus, u64, Option<(u64, u64)>);

/// The exceptions one thread took, as the crash report of its process
/// needs them: the kernel's own account of a fault it took, and the
/// report ntdll made of an exception no handler took (which comes
/// whatever status the process ends with). A thread keeps its own, so
/// two threads' exceptions do not write over one another -- the report
/// of a process that two threads both faulted in described whichever
/// fault was reported last, which is not the one that ended it.
#[derive(Default)]
pub struct Notes {
    /// The kernel's own account of the fault it saw.
    pub fault: Option<Note>,
    /// ntdll's report of an exception no handler took.
    pub unhandled: Option<Note>,
    /// How many exceptions have been handed to this thread, all of them,
    /// and how many of the last were the same exception in the same
    /// place one after another (`count`).
    pub taken: u64,
    pub same: u64,
    /// Which exception the one before was, for `same` to compare against.
    last: Option<Which>,
}

impl Notes {
    /// Counts an exception handed to the thread, before its note writes
    /// over the one before: `taken` every one of them, `same` how many
    /// in a row were the same exception at the same address. A handler
    /// that continues past a fault and faults again leaves no crash
    /// report and ends nothing, so this count is all the account a run
    /// that ends another way has of it (`thread::dump`).
    pub fn count(&mut self, note: &Note) {
        let here = (note.status, note.regs.ip(), note.access);
        if self.last == Some(here) {
            self.same = self.same.saturating_add(1);
        } else {
            self.same = 0;
            self.last = Some(here);
        }
        self.taken = self.taken.saturating_add(1);
    }
}

/// A process's place for a note, empty. A note is kilobytes, so it is
/// on the heap: in the process itself it goes over the kernel stack each
/// time one is made.
pub type NoteSlot = IrqMutex<Box<Option<Note>>>;

/// Not inlined: the empty note is on the stack while it is moved.
#[inline(never)]
pub fn note_slot() -> Result<NoteSlot, crate::mm::heap::AllocError> {
    Ok(IrqMutex::new(crate::mm::heap::try_box(None)?))
}

/// Stack values kept and shown as they are.
const STACK_WORDS: usize = 8;
/// Stack values kept above those: shown when they point into an image
/// (return addresses, mostly: the call chain that led to the exception).
const DEEP_WORDS: usize = 128;
/// Words kept at each general register that points to readable memory.
const REG_WORDS: usize = 8;
/// Registers whose memory is kept (x86 or x64 numbering: ax, cx, dx, bx,
/// sp skipped, bp, si, di, and x64's other two argument registers: what a
/// failed call was given, an exception's record among it).
const REG_DUMPED: [usize; 9] = [0, 1, 2, 3, 5, 6, 7, 8, 9];

/// ntdll's own account of its search for a handler, as
/// `GalaUnhandledException` passes it (`Walk` in gala's ntdll, which
/// fills it as it walks; the kernel only reads it).
#[derive(Clone, Copy, Debug, Default)]
pub struct Walk {
    /// Each frame the search reached, innermost first, `kept` filled.
    pub ips: [u64; WALK_FRAMES],
    /// The function each kept frame is in: the lower bound of the
    /// `.pdata` entry its pc fell in, 0 where none was found. What the
    /// report names it by (`Entry`), because a return address is one no
    /// instrument can be pointed at and a function entry is one that can.
    pub entries: [u64; WALK_FRAMES],
    /// Frames unwound (for 32-bit code, registrations walked).
    pub frames: u32,
    /// Frames whose unwind data named a language handler, which was
    /// asked and passed the exception on.
    pub handlers: u32,
    /// Frames no function entry was found for: they can name no
    /// handler, so a walk that asked none and found no entries says the
    /// unwind data was not found, not that the code had none.
    pub no_entry: u32,
    pub kept: u32,
    /// Bit i: no function entry was found for `ips[i]`.
    pub no_data: u32,
    /// Bit i: `ips[i]`'s handler was asked.
    pub asked: u32,
    /// Why the walk stopped, as gala's ntdll's `END_*` number it.
    pub ended: u32,
    /// Vectored exception handlers asked, before the frames, all of
    /// which passed it on (one that took it would have continued
    /// execution, and there would be no report).
    pub vectored: u32,
    /// Vectored continue handlers asked, after the frames, likewise.
    pub continued: u32,
    /// 1: a top-level filter is registered. It is asked after this
    /// report is written, so it says there is one, not what it did.
    pub filter: u32,
}

impl Walk {
    /// Why the walk stopped, in words: the stack's end, or where it
    /// could go no further.
    pub fn ending(&self) -> &'static str {
        match self.ended {
            1 => "a frame off the stack",
            2 => "no return address: the stack's end",
            3 => "the stack's base: the stack's end",
            4 => "no unwind data for the frame",
            _ => "the walk's own limit",
        }
    }

    /// Whether anything registered a top-level filter.
    pub fn top_filter(&self) -> &'static str {
        if self.filter != 0 {
            "a top-level filter is set (asked after this report)"
        } else {
            "no top-level filter is set"
        }
    }
}

/// The last exception a process's thread took.
#[derive(Clone, Copy, Debug)]
pub struct Note {
    pub status: NtStatus,
    /// For access violations: the address and 0 read, 1 write, 8 execute.
    pub access: Option<(u64, u64)>,
    pub tid: u64,
    /// The registers; their instruction pointer is the exception's
    /// address.
    pub regs: UserRegs,
    /// The general registers as numbers, in x86-64's `Gpr` order
    /// (an x64 process's carried registers on the aarch64 kernel, whose
    /// own are not dumped: the rest are zero there). Kept here rather
    /// than read back out of `regs`, which is the platform's own type,
    /// so that the report's arithmetic over them (`Readings`) is the
    /// same code on every architecture.
    pub gprs: [u64; 16],
    /// The values at the stack pointer and above (None: unreadable); for
    /// 32-bit code the 4-byte values.
    pub stack: [Option<u64>; STACK_WORDS],
    /// The values above those (`deep_len` readable).
    pub deep: [u64; DEEP_WORDS],
    pub deep_len: usize,
    /// For each register of `REG_DUMPED` in turn: the words at its value
    /// (`mem_len[i]` readable; 0 when it points nowhere readable).
    pub mem: [[u64; REG_WORDS]; REG_DUMPED.len()],
    pub mem_len: [usize; REG_DUMPED.len()],
    /// It happened in 32-bit code (a WOW64 process's): the registers are
    /// those of x86, in their low halves.
    pub wow64: bool,
    /// The ABI of the process's code (its registers' meaning).
    pub guest: super::abi::Guest,
    /// For an MSVC C++ exception no handler took: what was thrown.
    pub cxx: Option<CxxThrow>,
    /// For a delay-load failure no handler took: the DLL and function.
    pub delay: Option<DelayLoad>,
    /// For an exception no handler took: its EXCEPTION_RECORD flags
    /// (EXCEPTION_NONCONTINUABLE 1, EXCEPTION_STACK_INVALID 8: the
    /// dispatcher met a frame off the stack).
    pub flags: u32,
    /// For one in 32-bit code: the thread's SEH registrations (frame,
    /// handler) from the TEB32's ExceptionList, newest first, as the
    /// dispatcher offered it to them; `seh_len` kept, `seh_end` whether
    /// the list's end (0xffffffff) was reached.
    pub seh: [(u32, u32); SEH_FRAMES],
    pub seh_len: usize,
    pub seh_end: bool,
    /// For one in 32-bit code: the TEB32's ExceptionList itself (None:
    /// unread), shown when the list could not be walked.
    pub seh_head: Option<u32>,
    /// How ntdll's search for a handler went, when ntdll is what
    /// reported the exception (None: the kernel saw the fault itself, or
    /// ntdll gave no record of the walk).
    pub walk: Option<Walk>,
    /// The exception's parameters as its EXCEPTION_RECORD carried them,
    /// `params_len` of them read (at most `PARAMS`) and `params_count`
    /// claimed: for a code nothing here decodes they are all it says.
    pub params: [u64; PARAMS],
    pub params_len: usize,
    pub params_count: usize,
    /// The last user APC this thread was given, with who queued it
    /// (`thread::delivered_apc`), taken while the thread is still the
    /// current one: an exception raised in an APC is the queueing
    /// thread's decision, and by the time the report is written the
    /// thread is gone.
    pub apc: Option<super::thread::UserApc>,
    /// When the note was taken (ns since boot, `flight::now_ns`): what
    /// the account of the calls below is cut at, and what the count of
    /// the calls after it is measured from.
    pub at: u64,
    /// The thread's last calls as the flight recorder had them when the
    /// exception was taken, `calls_len` of them.
    ///
    /// Taken here rather than read when the report is written, because
    /// what runs in between is the program's own handler: Office's walks
    /// the stack and writes a crash record of its own, dozens of calls,
    /// which pushed every call before the fault out of the ring and left
    /// the report describing the handler -- a registry value absent and
    /// written, which reads as the fault's cause and is the crash's own
    /// record (ROADMAP OF; `flight::CALLS`, scenario `crash_chatty`).
    pub calls: [crate::flight::Call; crate::flight::CALLS],
    pub calls_len: usize,
    /// The gaps the thread recorded in the window those calls cover,
    /// `gaps_len` of them: what names the `GalaRecordMissing` among
    /// them, which the call's own record cannot (`flight::Kind::Gap`).
    ///
    /// Kept as the ledger's handles and resolved when the report is
    /// written, which the name table being append-only makes sound: the
    /// handler running in between records gaps of its own and appends
    /// their names, moving none, and only a ledger dump renumbers the
    /// table -- after which a handle names nothing rather than the
    /// wrong gap (`ledger::user_name`).
    pub gaps: [crate::flight::Gap; crate::flight::CALLS],
    pub gaps_len: usize,
}

/// Exception parameters a report keeps (EXCEPTION_MAXIMUM_PARAMETERS,
/// all a record has room for).
pub const PARAMS: usize = 15;

/// SEH registrations kept for a 32-bit crash report.
pub const SEH_FRAMES: usize = 12;

/// Frames of ntdll's walk the report names (`WALK_FRAMES` in gala's
/// ntdll, which fills them).
pub const WALK_FRAMES: usize = 12;

impl Note {
    /// A note for an exception `status` at `regs`' instruction pointer,
    /// reading the top of the stack from `process`.
    pub fn new(
        process: &Process,
        status: NtStatus,
        access: Option<(u64, u64)>,
        regs: UserRegs,
        wow64: bool,
    ) -> Note {
        let tid = current_tid();
        // A word at `base` + `i` words (4 bytes each for 32-bit code).
        let word = |base: u64, i: usize| {
            if wow64 {
                let mut word = [0u8; 4];
                let at = (base as u32).wrapping_add(4 * i as u32);
                process
                    .read(u64::from(at), &mut word)
                    .ok()
                    .map(|()| u32::from_le_bytes(word).into())
            } else {
                process.read_u64(base.wrapping_add(8 * i as u64)).ok()
            }
        };
        let mut stack = [None; STACK_WORDS];
        for (i, slot) in stack.iter_mut().enumerate() {
            *slot = word(regs.sp(), i);
        }
        // Read a page's part at a time (one read each, not one per word:
        // every delivered exception takes a note).
        let size = if wow64 { 4 } else { 8 };
        let mut deep = [0u64; DEEP_WORDS];
        let mut deep_len = 0;
        let mut bytes = [0u8; DEEP_WORDS * 8];
        let start = regs.sp().wrapping_add((size * STACK_WORDS) as u64);
        let end = start.wrapping_add((size * DEEP_WORDS) as u64);
        let mut at = start;
        while at < end {
            let chunk = ((at | 0xfff) + 1).min(end) - at;
            let off = (at - start) as usize;
            if process.read(at, &mut bytes[off..off + chunk as usize]).is_err() {
                break;
            }
            at += chunk;
        }
        for (i, w) in bytes[..(at.wrapping_sub(start)) as usize].chunks_exact(size).enumerate() {
            let mut v = [0u8; 8];
            v[..size].copy_from_slice(w);
            deep[i] = u64::from_le_bytes(v);
            deep_len = i + 1;
        }
        // aarch64's registers are not shown yet (its report has none).
        #[cfg(not(target_arch = "aarch64"))]
        let gprs = regs.gprs();
        // An x64 process's registers are carried in x0-x15 (`abi::Guest`,
        // `platform::x64`): rax.. in x64's numbering. ARM64's are not
        // dumped.
        #[cfg(target_arch = "aarch64")]
        let gprs: [u64; 16] = match process.guest {
            super::abi::Guest::Native => [0; 16],
            #[cfg(emulates_x64)]
            super::abi::Guest::X64 => {
                let w = regs.to_words();
                core::array::from_fn(|i| w[i])
            }
        };
        // In `Gpr` order and zero-padded: an x86 process has eight.
        let mut all_gprs = [0u64; 16];
        for (i, &v) in gprs.iter().enumerate() {
            all_gprs[i] = v;
        }
        let mut mem = [[0u64; REG_WORDS]; REG_DUMPED.len()];
        let mut mem_len = [0usize; REG_DUMPED.len()];
        for (k, &r) in REG_DUMPED.iter().enumerate() {
            let base = if wow64 { u64::from(all_gprs[r] as u32) } else { all_gprs[r] };
            // Small values are numbers, not pointers.
            if base < 0x10000 {
                continue;
            }
            while mem_len[k] < REG_WORDS
                && let Some(v) = word(base, mem_len[k])
            {
                mem[k][mem_len[k]] = v;
                mem_len[k] += 1;
            }
        }
        // The calls before the exception, taken now: by the time the
        // report is written the program's handler has had its turn.
        let at = crate::flight::now_ns();
        let mut calls = [crate::flight::Call::default(); crate::flight::CALLS];
        let calls_len = crate::flight::thread_calls(tid, &mut calls, at);
        let mut gaps = [crate::flight::Gap::default(); crate::flight::CALLS];
        let gaps_len = crate::flight::thread_gaps(tid, &mut gaps, at);
        Note {
            gprs: all_gprs,
            status,
            access,
            tid,
            regs,
            stack,
            deep,
            deep_len,
            mem,
            mem_len,
            wow64,
            guest: process.guest,
            cxx: None,
            delay: None,
            flags: 0,
            seh: [(0, 0); SEH_FRAMES],
            seh_len: 0,
            seh_end: false,
            seh_head: None,
            walk: None,
            params: [0; PARAMS],
            params_len: 0,
            params_count: 0,
            apc: super::thread::delivered_apc(),
            at,
            calls,
            calls_len,
            gaps,
            gaps_len,
        }
    }
}

/// The C++ exception code of Microsoft's compiler (`0xe0000000 | "msc"`).
pub const CXX_EXCEPTION: u32 = 0xe06d_7363;
/// Type names kept of a thrown object's catchable types (the thrown type
/// first, then its bases).
const CXX_TYPES: usize = 4;
/// Bytes kept of a decorated type name and of what().
const CXX_NAME: usize = 64;
/// The most of a text a register points at: a program that ends itself
/// over a failed check has its whole message there (Chromium's: file,
/// line and what was checked).
const REGISTER_TEXT: usize = 256;
const CXX_WHAT: usize = 160;

/// The exception code libgcc raises a C++ throw as, `"GCC"` in its low
/// bytes: `_Unwind_RaiseException` raises STATUS_GCC_THROW with the
/// `_Unwind_Exception *` being thrown as its one parameter (libgcc's
/// `unwind-seh.c`). DXVK's d3d11.dll, built with mingw-w64, is what
/// raises it here.
pub const GCC_EXCEPTION: u32 = 0x2047_4343;
/// The `exception_class` a C++ `_Unwind_Exception` carries, "GNUCC++\0"
/// read as a big-endian word: what says the thing being unwound is a
/// C++ exception and not another language's.
const GCC_CLASS: u64 = 0x474e_5543_432b_2b00;
/// Bytes of `_Unwind_Exception` in front of the thrown object: mingw's
/// SEH unwinder has two words and six `ULONG_PTR` private ones, and the
/// object `__cxa_allocate_exception` returns sits just past the header
/// it prefixes.
const GCC_UNWIND_EXCEPTION: u64 = 64;
/// Bytes in front of the header searched for the `__cxa_exception`'s
/// `exceptionType`: GCC puts it at a negative offset its own version
/// decides, so the decode looks for it rather than claiming to know it.
const GCC_SCAN: u64 = 128;

/// What an MSVC C++ throw threw, read from its exception record as
/// Microsoft's C++ runtime lays it out (the throw's ThrowInfo, its
/// CatchableTypeArray, each CatchableType's TypeDescriptor; the layouts
/// Wine's msvcrt cppexcept.h describes): the decorated names of the
/// types a catch could take it as (`.?AVruntime_error@std@@`), and, for
/// a std::exception, its what() text.
#[derive(Clone, Copy, Debug)]
pub struct CxxThrow {
    names: [[u8; CXX_NAME]; CXX_TYPES],
    lens: [usize; CXX_TYPES],
    /// The catchable types the throw lists (may be more than kept).
    count: u32,
    what: Option<([u8; CXX_WHAT], usize)>,
    /// The thrown object's address, size (the thrown type's
    /// CatchableType) and first pointer-sized words (`words` of them
    /// read): a type that keeps its message elsewhere than
    /// std::exception's (an error code, a pointer to a wide string) shows
    /// it here.
    object: u64,
    size: u32,
    word: [u64; CXX_WORDS],
    words: usize,
    /// Text the object's words point to (ASCII or UTF-16 shown as
    /// ASCII), with the word's index.
    strings: [(usize, [u8; CXX_NAME], usize); CXX_STRINGS],
    /// A GCC (Itanium ABI) throw: its name is mangled another way, and
    /// its exception names neither the types it is catchable as nor how
    /// big the object is.
    gcc: bool,
}

/// Words shown of a thrown object, and strings found through them.
const CXX_WORDS: usize = 8;
const CXX_STRINGS: usize = 3;

impl CxxThrow {
    /// Decodes a C++ throw from its exception parameters (`params`: magic,
    /// object, ThrowInfo, and on x64 the image base its offsets are
    /// relative to); `read` reads the process's memory. `ptr32`: a 32-bit
    /// (x86) process, whose ThrowInfo holds pointers, not offsets. None:
    /// not a C++ throw this knows, or its data unreadable.
    pub fn decode(
        params: &[u64],
        ptr32: bool,
        read: &dyn Fn(u64, &mut [u8]) -> bool,
    ) -> Option<CxxThrow> {
        // EH_MAGIC_NUMBER1..3 (compiler versions) and the /clr:pure one.
        let magic = *params.first()? as u32;
        if !matches!(magic, 0x1993_0520..=0x1993_0522 | 0x0199_4000) {
            return None;
        }
        let (object, info) = (*params.get(1)?, *params.get(2)?);
        let base = if ptr32 { 0 } else { *params.get(3)? };
        let u32_at = |addr: u64| {
            let mut b = [0u8; 4];
            read(addr, &mut b).then(|| u32::from_le_bytes(b))
        };
        // A 4-byte field that is a pointer on x86, an offset from the
        // image base on x64.
        let at = |addr: u64| u32_at(addr).map(|v| base + u64::from(v));
        let ptr = |addr: u64| read_ptr(addr, ptr32, read);
        let width = if ptr32 { 4 } else { 8 };
        // ThrowInfo: attributes, pmfnUnwind, pForwardCompat,
        // pCatchableTypeArray.
        let array = at(info.checked_add(12)?)?;
        let count = u32_at(array)?;
        let mut t = CxxThrow {
            names: [[0; CXX_NAME]; CXX_TYPES],
            lens: [0; CXX_TYPES],
            count,
            what: None,
            object,
            size: 0,
            word: [0; CXX_WORDS],
            words: 0,
            strings: [(0, [0; CXX_NAME], 0); CXX_STRINGS],
            gcc: false,
        };
        for i in 0..count.min(64) {
            // CatchableType: properties, pType, thisDisplacement (mdisp,
            // pdisp, vdisp), sizeOrOffset, copyFunction.
            let catchable = at(array + 4 + 4 * u64::from(i))?;
            let descriptor = at(catchable + 4)?;
            // TypeDescriptor: pVFTable, spare, then the decorated name.
            let mut name = [0u8; CXX_NAME];
            let len = read_c_string(descriptor + 2 * width, &mut name, read);
            if (i as usize) < CXX_TYPES {
                t.names[i as usize] = name;
                t.lens[i as usize] = len;
            }
            // A std::exception at a fixed offset in the object: its what()
            // is the string its data member points to (vfptr, then
            // __std_exception_data's _What).
            if i == 0 {
                t.size = u32_at(catchable + 0x14).unwrap_or(0);
            }
            let pdisp = u32_at(catchable + 12)? as i32;
            if &name[..len] == b".?AVexception@std@@" && pdisp == -1 && t.what.is_none() {
                let mdisp = u32_at(catchable + 8)? as i32;
                let sub = object.wrapping_add_signed(i64::from(mdisp));
                if let Some(text) = ptr(sub + width).filter(|&p| p != 0) {
                    let mut what = [0u8; CXX_WHAT];
                    let n = read_c_string(text, &mut what, read);
                    t.what = Some((what, n));
                }
            }
        }
        t.scan_object(ptr32, read);
        Some(t)
    }

    /// Decodes a GCC C++ throw from its one exception parameter, the
    /// `_Unwind_Exception *` libgcc raises STATUS_GCC_THROW with: the
    /// thrown type's Itanium-mangled name, and the object's own words
    /// (which is where such a type keeps its message, there being no
    /// what() to read without calling it). Only the 64-bit layout is
    /// known -- mingw's SEH unwinder is x64 and aarch64 -- so a 32-bit
    /// process is refused rather than guessed at. None: not a C++
    /// exception, or its data unreadable.
    pub fn decode_gcc(
        params: &[u64],
        ptr32: bool,
        read: &dyn Fn(u64, &mut [u8]) -> bool,
    ) -> Option<CxxThrow> {
        if ptr32 {
            return None;
        }
        let exc = *params.first()?;
        let ptr = |addr: u64| read_ptr(addr, false, read);
        // _Unwind_Exception: exception_class, then exception_cleanup.
        if ptr(exc)? != GCC_CLASS {
            return None;
        }
        let mut t = CxxThrow {
            names: [[0; CXX_NAME]; CXX_TYPES],
            lens: [0; CXX_TYPES],
            count: 1,
            what: None,
            object: exc + GCC_UNWIND_EXCEPTION,
            size: 0,
            word: [0; CXX_WORDS],
            words: 0,
            strings: [(0, [0; CXX_NAME], 0); CXX_STRINGS],
            gcc: true,
        };
        // The `__cxa_exception` sits in front of the header, and which
        // of its words `exceptionType` is depends on the GCC the
        // throwing module was built with. So the nearest word in front
        // of the header that points at a std::type_info whose name is
        // an Itanium mangled name is taken as it: the name is evidence
        // read out of the process, as a stack capture's frames are, not
        // a layout this claims to know.
        let mut back = 8;
        while back <= GCC_SCAN {
            let Some(at) = exc.checked_sub(back) else { break };
            back += 8;
            let Some(info) = ptr(at).filter(|&p| p >= 0x1_0000) else { continue };
            // std::type_info: its vtable, then __type_name.
            let Some(text) = ptr(info + 8).filter(|&p| p >= 0x1_0000) else { continue };
            let mut name = [0u8; CXX_NAME];
            let len = read_c_string(text, &mut name, read);
            if ItaniumName::of(&name[..len]).is_none() {
                continue;
            }
            t.names[0] = name;
            t.lens[0] = len;
            break;
        }
        t.scan_object(false, read);
        Some(t)
    }

    /// The thrown object's first words, and text they point to: what
    /// shows a type that keeps its message elsewhere than
    /// std::exception's (an error code, a pointer to a string). An MSVC
    /// throw says how big the object is, so only its own words are
    /// read; an Itanium one does not, so a fixed few are.
    fn scan_object(&mut self, ptr32: bool, read: &dyn Fn(u64, &mut [u8]) -> bool) {
        let width = if ptr32 { 4 } else { 8 };
        let words =
            if self.gcc { CXX_WORDS } else { (self.size as usize / width as usize).min(CXX_WORDS) };
        let mut found = 0;
        for i in 0..words {
            let Some(w) = read_ptr(self.object + i as u64 * width, ptr32, read) else { break };
            self.word[i] = w;
            self.words = i + 1;
            if found < CXX_STRINGS && w >= 0x1_0000 {
                let mut text = [0u8; CXX_NAME];
                let n = read_text(w, &mut text, read);
                if n >= 4 {
                    self.strings[found] = (i, text, n);
                    found += 1;
                }
            }
        }
    }

    /// The decorated names kept, the thrown type first.
    pub fn names(&self) -> impl Iterator<Item = &[u8]> {
        let kept = (self.count as usize).min(CXX_TYPES);
        self.names[..kept].iter().zip(&self.lens).map(|(n, &l)| &n[..l])
    }
}

/// The exception codes of the delay-load helper (delayimp.h's
/// VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND or
/// ERROR_PROC_NOT_FOUND)): a delay-loaded DLL or function not found.
pub const DELAY_DLL: u32 = 0xc06d_007e;
pub const DELAY_PROC: u32 = 0xc06d_007f;

/// What a delay-load failure was looking for, read from the
/// DelayLoadInfo its exception's first parameter points to (delayimp.h:
/// cb, pidd, ppfn, szDll, then DelayLoadProc's fImportByName and the
/// name or ordinal; pointer-sized fields).
#[derive(Clone, Copy, Debug)]
pub struct DelayLoad {
    dll: [u8; CXX_NAME],
    dll_len: usize,
    /// The function's name, or None and `ordinal`.
    name: Option<([u8; CXX_NAME], usize)>,
    ordinal: u32,
}

impl DelayLoad {
    /// Decodes the DelayLoadInfo at `info`; `ptr32`: a 32-bit process.
    pub fn decode(
        info: u64,
        ptr32: bool,
        read: &dyn Fn(u64, &mut [u8]) -> bool,
    ) -> Option<DelayLoad> {
        let width = if ptr32 { 4 } else { 8 };
        let ptr = |addr: u64| {
            let mut b = [0u8; 8];
            read(addr, &mut b[..width as usize]).then(|| u64::from_le_bytes(b))
        };
        let mut d = DelayLoad { dll: [0; CXX_NAME], dll_len: 0, name: None, ordinal: 0 };
        let dll = ptr(info + 3 * width)?;
        d.dll_len = read_c_string(dll, &mut d.dll, read);
        let by_name = ptr(info + 4 * width)? as u32 != 0;
        let proc = ptr(info + 5 * width)?;
        if by_name {
            let mut name = [0u8; CXX_NAME];
            let n = read_c_string(proc, &mut name, read);
            d.name = Some((name, n));
        } else {
            d.ordinal = proc as u32;
        }
        Some(d)
    }
}

/// What an exception's parameters describe, for the codes a report
/// knows: a C++ throw's thrown type (MSVC's layout or GCC's), and a
/// delay load's DLL and
/// function. Read while the process still runs -- the thrown object, the
/// runtime's type data and the DelayLoadInfo are all gone once it has
/// ended -- and taken from the note, which holds the parameters and
/// whether they are a 32-bit process's. Neither decoding depends on the
/// architecture, so both ABIs do it here and neither can be the one that
/// knows less.
pub fn decode_params(note: &mut Note, read: &dyn Fn(u64, &mut [u8]) -> bool) {
    let (code, ptr32) = (note.status.0, note.wow64);
    let (params, len) = (note.params, note.params_len);
    if code == CXX_EXCEPTION {
        note.cxx = CxxThrow::decode(&params[..len.min(4)], ptr32, read);
    }
    if code == GCC_EXCEPTION && len > 0 {
        note.cxx = CxxThrow::decode_gcc(&params[..1], ptr32, read);
    }
    if matches!(code, DELAY_DLL | DELAY_PROC) && len > 0 {
        note.delay = DelayLoad::decode(params[0], ptr32, read);
    }
}

/// The pointer-sized word at `addr`, in a process whose pointers are 4
/// bytes (`ptr32`) or 8.
fn read_ptr(addr: u64, ptr32: bool, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Option<u64> {
    let mut b = [0u8; 8];
    let width = if ptr32 { 4 } else { 8 };
    read(addr, &mut b[..width]).then(|| u64::from_le_bytes(b))
}

/// Reads the NUL-terminated string at `addr` into `out` (as much as
/// fits, read in pieces that stay within a page); its length.
fn read_c_string(addr: u64, out: &mut [u8], read: &dyn Fn(u64, &mut [u8]) -> bool) -> usize {
    let mut len = 0;
    while len < out.len() {
        let at = addr + len as u64;
        let piece = (out.len() - len).min((0x1000 - (at & 0xfff)) as usize);
        if !read(at, &mut out[len..len + piece]) {
            break;
        }
        if let Some(nul) = out[len..len + piece].iter().position(|&b| b == 0) {
            return len + nul;
        }
        len += piece;
    }
    len
}

/// Whether `b` is part of a run of text. A tab is: the records a program
/// logs separate their fields with one and the field in question is
/// behind them -- Word's own log puts the message it gives up with 91
/// characters in, behind four tabs -- so a run that ended at the first
/// tab would be a record's first field and never what it says. A line
/// break is not, so a run is one line and a quote of it stays one line
/// of the log.
fn text_byte(b: u8) -> bool {
    b == b' ' || b == b'\t' || b.is_ascii_graphic()
}

/// The text at `addr` into `out`: printable ASCII (with tabs,
/// [`text_byte`]), or UTF-16 whose characters are that (narrowed), up to
/// a NUL or the first other byte; its length (0: no text there). Read in
/// pieces that stay within a page, as far as `out` has room, because a
/// stack capture quotes a call's arguments with this (`super::stack_at`)
/// and the buffer of a write is as long as the line it holds.
pub(super) fn read_text(addr: u64, out: &mut [u8], read: &dyn Fn(u64, &mut [u8]) -> bool) -> usize {
    let mut raw = [0u8; 2 * CXX_NAME];
    let mut n = 0; // characters narrowed into `out`
    let mut taken = 0; // bytes of the text behind them
    let mut wide = None;
    while n < out.len() {
        let at = addr + taken;
        // What is left to narrow, two bytes a character at the widest,
        // and never past the page: a read that would span two pages is
        // this loop's next turn instead, so text on a page whose
        // neighbour is not there is still read.
        let piece = raw.len().min((out.len() - n) * 2).min((0x1000 - (at & 0xfff)) as usize);
        if piece == 0 || !read(at, &mut raw[..piece]) {
            break;
        }
        let got = &raw[..piece];
        // The run's first bytes decide, once, which encoding it is in.
        let is_wide =
            *wide.get_or_insert(got.len() >= 4 && got[1] == 0 && got[3] == 0 && text_byte(got[0]));
        let (step, chars) = if is_wide { (2, got.len() / 2) } else { (1, got.len()) };
        let before = n;
        for i in 0..chars {
            let (b, pad) = (got[i * step], step == 2 && got[i * step + 1] != 0);
            if pad || !text_byte(b) || n == out.len() {
                return n;
            }
            out[n] = b;
            n += 1;
            taken += step as u64;
        }
        if n == before {
            break; // a piece too short to hold one character
        }
    }
    n
}

/// A decorated class name as C++ writes it (`.?AVruntime_error@std@@` is
/// `std::runtime_error`); other names (templates, built-in types) as
/// they are.
struct Undecorated<'a>(&'a [u8]);

impl fmt::Display for Undecorated<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = core::str::from_utf8(self.0).unwrap_or("?");
        let class = text.strip_prefix(".?AV").or_else(|| text.strip_prefix(".?AU"));
        match class.and_then(|c| c.strip_suffix("@@")) {
            Some(parts) if !parts.contains(['?', '$']) && !parts.is_empty() => {
                for (i, part) in parts.rsplit('@').enumerate() {
                    if i > 0 {
                        f.write_str("::")?;
                    }
                    f.write_str(part)?;
                }
                Ok(())
            }
            _ => match ItaniumName::of(self.0) {
                Some(name) => write!(f, "{name}"),
                None => f.write_str(text),
            },
        }
    }
}

/// An Itanium-ABI mangled type name as a `std::type_info` carries it:
/// `N4dxvk9DxvkErrorE` is `dxvk::DxvkError`, `St13runtime_error` is
/// `std::runtime_error`. Only the forms a thrown class takes are read --
/// an optional `N`, an optional `St` for std, length-prefixed
/// components, and the `E` that closes a nested name -- and a name that
/// is anything else (a pointer, a template, a built-in type) is refused,
/// which is also what makes this the test of whether a name found by
/// scanning memory is a type name at all.
struct ItaniumName<'a> {
    parts: [&'a [u8]; 4],
    count: usize,
    std: bool,
}

impl<'a> ItaniumName<'a> {
    fn of(text: &'a [u8]) -> Option<ItaniumName<'a>> {
        let nested = text.first() == Some(&b'N');
        let rest = if nested { text.get(1..)? } else { text };
        let std = rest.starts_with(b"St");
        let mut rest = if std { &rest[2..] } else { rest };
        let mut name = ItaniumName { parts: [b""; 4], count: 0, std };
        while rest.first().is_some_and(u8::is_ascii_digit) {
            let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
            let len: usize = core::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
            let part = rest.get(digits..digits.checked_add(len)?)?;
            if part.iter().any(|c| !(c.is_ascii_alphanumeric() || *c == b'_')) {
                return None;
            }
            *name.parts.get_mut(name.count)? = part;
            name.count += 1;
            rest = &rest[digits + len..];
        }
        // A nested name ends in the E that opened with the N; a plain
        // one is one component and nothing else.
        let ends = if nested { rest == b"E" } else { rest.is_empty() && name.count == 1 };
        (ends && name.count > 0).then_some(name)
    }
}

impl fmt::Display for ItaniumName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.std {
            f.write_str("std")?;
        }
        for (i, part) in self.parts[..self.count].iter().enumerate() {
            if self.std || i > 0 {
                f.write_str("::")?;
            }
            f.write_str(core::str::from_utf8(part).unwrap_or("?"))?;
        }
        Ok(())
    }
}

/// What the exception codes Windows programs die of mean.
pub fn exception_name(status: NtStatus) -> &'static str {
    match status.0 {
        0xc000_0005 => "access violation",
        0xc000_001d => "illegal instruction",
        0xc000_0094 => "integer divide by zero",
        0xc000_0095 => "integer overflow",
        0xc000_0096 => "privileged instruction",
        0xc000_00fd => "stack overflow",
        0xc000_0409 => "stack buffer overrun (fail fast)",
        0xc000_0420 => "assertion failure",
        0xc000_0374 => "heap corruption",
        0xc000_0025 => "noncontinuable exception",
        0xc000_008e..=0xc000_0093 | 0xc000_02b4 | 0xc000_02b5 => "floating-point exception",
        0x8000_0001 => "guard page",
        0x8000_0002 => "datatype misalignment",
        0x8000_0003 => "breakpoint",
        0x8000_0004 => "single step",
        0x8000_0029 => "unwind consolidation",
        0xe06d_7363 => "C++ exception",
        GCC_EXCEPTION => "GCC C++ exception",
        DELAY_DLL => "delay-loaded DLL not found",
        DELAY_PROC => "delay-loaded function not found",
        0xe043_4352 | 0xe043_4f4d => "CLR exception",
        _ => "exception",
    }
}

/// An image's name (the last part of its path) and base, for an address.
#[derive(Clone, Copy)]
pub(crate) struct Module {
    name: [u8; 40],
    len: usize,
    base: u64,
}

impl Module {
    /// The image's file name, as a capture names it.
    pub(crate) fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.len]).unwrap_or("?")
    }

    /// Where the image is mapped, which is what identifies it: a name
    /// is not unique (one DLL mapped into two processes, two processes
    /// of one program) and a base within a process is.
    pub(crate) fn base(&self) -> u64 {
        self.base
    }
}

/// The image containing `addr`: the executable or a mapped image view.
pub(crate) fn module_at(process: &Process, addr: u64) -> Option<Module> {
    let mut m = Module { name: [0; 40], len: 0, base: 0 };
    let mut put = |chars: &mut dyn Iterator<Item = u16>| {
        for c in chars {
            if m.len < m.name.len() {
                m.name[m.len] = u8::try_from(c).ok().filter(u8::is_ascii_graphic).unwrap_or(b'?');
                m.len += 1;
            }
        }
    };
    let (base, size) = process.image;
    if (base..base + size).contains(&addr) {
        put(&mut process.name.encode_utf16());
        m.base = base;
        return Some(m);
    }
    let base = super::section::image_view_name(process, addr, |path| {
        let last = path.rsplit(|&c| c == u16::from(b'\\') || c == u16::from(b'/')).next();
        put(&mut last.unwrap_or(path).iter().copied());
    })?;
    m.base = base;
    Some(m)
}

/// `addr`, then ` (module+0xoffset)` when it is in an image.
pub(crate) struct At(u64, Option<Module>);

impl At {
    /// `addr` in `process`, with the image containing it.
    pub(crate) fn of(process: &Process, addr: u64) -> At {
        At(addr, module_at(process, addr))
    }
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)?;
        if let Some(m) = &self.1 {
            write!(f, " ({}+{:#x})", m.name(), self.0 - m.base)?;
        }
        Ok(())
    }
}

/// The function a frame is in, named as `nt::watch` takes an address
/// (`<module>+<offset>`), so a frame of a report can be broken on: the
/// lower bound of the `.pdata` entry the frame's pc fell in, which is
/// the function's entry wherever its code is in one piece. Nothing at
/// all where the walk found no entry, or where the entry is in no image
/// this process has mapped.
pub(crate) struct Entry(Option<(Module, u64)>);

/// An address named by module and offset, and the function it is in:
/// `0x... (m+0x1234), in m+0x1200`. Both halves are wanted wherever an
/// address is code -- the second is the one an instrument can be armed
/// on (`function_entry`).
pub(crate) struct Named(At, Entry);

impl Named {
    /// Reads the program's memory (the exception table), so never in a
    /// log line's arguments: WORKFLOW "Lock-order checking".
    pub(crate) fn of(process: &Process, addr: u64) -> Named {
        let module = module_at(process, addr);
        let entry = match &module {
            Some(m) => Entry::of(process, function_entry(process, m, addr)),
            None => Entry(None),
        };
        Named(At(addr, module), entry)
    }
}

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.0, self.1)
    }
}

impl Entry {
    pub(crate) fn of(process: &Process, at: u64) -> Entry {
        Entry(if at == 0 { None } else { module_at(process, at).map(|m| (m, at)) })
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((m, at)) = &self.0 {
            write!(f, ", in {}+{:#x}", m.name(), at - m.base)?;
        }
        Ok(())
    }
}

/// What a note's exception was about, in the one clause a line with
/// room for no more can carry: a delay load's DLL and function (or DLL
/// and ordinal), a C++ throw's thrown type, or the address an access
/// violation touched, each worded as the crash report's own lines word
/// it. Nothing at all for a code nothing here decodes, whose parameters
/// only the report has the room to show. One place says it, so the lines
/// that have room for a clause cannot drift from the report that has
/// room for all of it.
struct About<'a>(&'a Note);

impl fmt::Display for About<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let note = self.0;
        if let Some(d) = &note.delay {
            let dll = Lossy(&d.dll[..d.dll_len]);
            return match &d.name {
                Some((name, len)) => write!(f, ": {dll}!{}", Lossy(&name[..*len])),
                None => write!(f, ": {dll} ordinal {}", d.ordinal),
            };
        }
        if let Some(t) = &note.cxx
            && let Some(thrown) = t.names().next()
        {
            return write!(f, ": {}", Undecorated(thrown));
        }
        if let Some((addr, kind)) = note.access {
            let verb = match kind {
                1 => "writing",
                8 => "executing",
                _ => "reading",
            };
            return write!(f, ": {verb} address {addr:#x}");
        }
        Ok(())
    }
}

/// The lines a C++ throw is described by, under the prefix the lines of
/// its report carry (a crash report's, a handled exception's): what was
/// thrown, what a catch could take it as, its what() text and the
/// object's own words. The two runtimes say different amounts -- an
/// Itanium throw names neither the types it is catchable as nor the
/// object's size -- so a line that would have nothing in it is left out
/// rather than printed as unknown.
fn say_throw(prefix: &str, t: &CxxThrow, ptr32: bool) {
    let mut names = t.names();
    match names.next().filter(|n| !n.is_empty()) {
        Some(thrown) if t.gcc => info!(
            "{prefix}   C++ throw of {} ({}), by GCC's runtime",
            Undecorated(thrown),
            Lossy(thrown)
        ),
        Some(thrown) => info!(
            "{prefix}   C++ throw of {} ({}), {} catchable types",
            Undecorated(thrown),
            Lossy(thrown),
            t.count
        ),
        None => info!("{prefix}   C++ throw whose exception does not name its type"),
    }
    for base in names {
        info!("{prefix}     catchable as {}", Undecorated(base));
    }
    match &t.what {
        Some((what, len)) => info!("{prefix}   what(): \"{}\"", Lossy(&what[..*len])),
        None if !t.gcc => {
            info!("{prefix}   what(): no std::exception text (the type keeps its own)")
        }
        None => {}
    }
    let width = if ptr32 { 4 } else { 8 };
    let mut words = [0u64; CXX_WORDS];
    words[..t.words].copy_from_slice(&t.word[..t.words]);
    if t.gcc {
        info!(
            "{prefix}   object at {:#x}, a size the throw does not say: {}",
            t.object,
            Words(&words[..t.words], width)
        );
    } else {
        info!(
            "{prefix}   object at {:#x}, {} bytes: {}",
            t.object,
            t.size,
            Words(&words[..t.words], width)
        );
    }
    for (i, text, len) in t.strings.iter().filter(|s| s.2 > 0) {
        info!("{prefix}     word {i} ({:#x}) -> \"{}\"", t.word[*i], Lossy(&text[..*len]));
    }
}

/// The account a thread's notes keep of the exceptions handed to it,
/// as the state dump's line about that thread says it: how many, the
/// last of them worded as a crash report words it, where it happened,
/// and how many in a row were that same exception in that same place --
/// a thread faulting in a loop its handler continues past, which is
/// what a run that ends on its time limit leaves behind.
pub(in crate::nt) struct Account<'a> {
    pub process: &'a Process,
    pub taken: u64,
    pub same: u64,
    pub last: &'a Note,
}

impl fmt::Display for Account<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let note = self.last;
        write!(
            f,
            "{} exceptions handed to it, the last {:#010x} ({}{}) at {}",
            self.taken,
            note.status.0,
            exception_name(note.status),
            About(note),
            At::of(self.process, note.regs.ip())
        )?;
        if self.same > 0 {
            write!(f, ", {} of them in a row the same exception there", self.same)?;
        }
        Ok(())
    }
}

/// One exception a program's own handler took, as ntdll's `handled`
/// module reports it: what was raised, where, where the dispatcher
/// resumed the thread, how many of that exception have been raised at
/// that address so far, and the exception's parameters (the thrown
/// object, for a C++ throw).
pub(in crate::nt) struct Handled<'a> {
    pub process: &'a Process,
    pub code: u32,
    pub raised_at: u64,
    pub resume: u64,
    pub count: u64,
    pub params: [u64; 4],
    pub params_len: usize,
    pub ptr32: bool,
}

/// Reports a handled exception and gives the ledger a row for it, so
/// that a program raising one in a loop is named by something other
/// than a thread that looks busy. The first of a (code, place) pair
/// gets the whole account -- what was thrown, where it was caught --
/// and a later one is the one line saying what count it has reached,
/// which is what ntdll reports at each tenfold.
pub(in crate::nt) fn handled(h: &Handled<'_>, read: &dyn Fn(u64, &mut [u8]) -> bool) {
    use core::fmt::Write as _;
    let at = At::of(h.process, h.raised_at);
    if h.count > 1 {
        info!(
            "handled exception: {} has raised {:#010x} at {at} {} times",
            h.process.name, h.code, h.count
        );
        return;
    }
    let cxx = match h.code {
        CXX_EXCEPTION => CxxThrow::decode(&h.params[..h.params_len.min(4)], h.ptr32, read),
        GCC_EXCEPTION if h.params_len > 0 => CxxThrow::decode_gcc(&h.params[..1], h.ptr32, read),
        _ => None,
    };
    info!(
        "handled exception: {} raised {:#010x} ({}) at {at}, handled and resumed at {}",
        h.process.name,
        h.code,
        exception_name(NtStatus(h.code)),
        At::of(h.process, h.resume)
    );
    if let Some(t) = &cxx {
        say_throw("handled exception:", t, h.ptr32);
    }
    // The ledger's row, so that what a program handles in a loop is
    // ranked with everything else a run reports. The name is relative
    // to the module, which is the part of it that is the same from one
    // run to the next; the count is not in the row, because a row is
    // written per report and the reports are the first and each tenfold.
    struct Row {
        text: [u8; super::ledger::USER_NAME_LEN],
        len: usize,
    }
    impl fmt::Write for Row {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for &b in s.as_bytes() {
                if self.len == self.text.len() {
                    break;
                }
                self.text[self.len] = b;
                self.len += 1;
            }
            Ok(())
        }
    }
    let mut row = Row { text: [0; super::ledger::USER_NAME_LEN], len: 0 };
    match module_at(h.process, h.raised_at) {
        Some(m) => {
            let _ = write!(row, "{}+{:#x}: handled ", m.name(), h.raised_at - m.base());
        }
        None => {
            let _ = write!(row, "{:#x}: handled ", h.raised_at);
        }
    }
    match cxx.as_ref().and_then(|t| t.names().next()).filter(|n| !n.is_empty()) {
        Some(thrown) => {
            let _ = write!(row, "throw of {}", Undecorated(thrown));
        }
        None => {
            let _ = write!(row, "exception {:#010x}", h.code);
        }
    }
    super::ledger::record_user(
        &row.text[..row.len],
        super::ledger::user_what(13),
        u64::from(h.code),
    );
}

/// The thread a note is taken on, or 0 when there is none (the
/// kernel's own context): what says whose exception a note describes,
/// and so whose filter may withdraw it.
fn current_tid() -> u64 {
    super::thread::current()
        .and_then(|t| match &t.body {
            super::object::ObjectBody::Thread(t) => Some(t.id),
            _ => None,
        })
        .unwrap_or(0)
}

/// ntdll reported an exception no handler took and the kernel could not
/// read what it reported, so no note is kept and the crash report will
/// say nothing about it. ntdll goes on either way (its dispatcher does
/// not look at the status), so without this the exception is lost in the
/// one place that would have described it: a process that dies of it
/// then looks like one that died of nothing.
pub fn unread(process: &Process, record: u64, context: u64, what: &str) {
    let tid = current_tid();
    info!(
        "exception report unread: {} (pid {}) thread {tid}: {what} of ntdll's report (record \
         {record:#x}, context {context:#x}) could not be read, so no note is kept and no crash \
         report will describe this exception",
        process.name, process.id
    );
    super::ledger::record(
        "GalaUnhandledException",
        "a report whose record or context could not be read",
        record,
    );
}

/// Keeps the kernel's own account of a fault in the thread that took it,
/// where the crash report of the process is written from if that fault
/// is what ends it (`promote`).
pub fn keep_fault(process: &Process, note: Note) {
    match super::thread::keep_fault(note) {
        super::thread::Kept::Thread => {}
        super::thread::Kept::NoThread => **process.last_exception.lock() = Some(note),
        super::thread::Kept::NoRoom => {
            **process.last_exception.lock() = Some(note);
            no_room(process, &note);
        }
    }
}

/// Keeps ntdll's report of an exception no handler took, for the thread
/// that took it.
pub fn keep_unhandled(process: &Process, note: Note) {
    match super::thread::keep_unhandled(note) {
        super::thread::Kept::Thread => {}
        super::thread::Kept::NoThread => **process.unhandled_exception.lock() = Some(note),
        super::thread::Kept::NoRoom => {
            **process.unhandled_exception.lock() = Some(note);
            no_room(process, &note);
        }
    }
}

/// A thread that took an exception could not be given its notes, so the
/// process's own slot holds this one -- one slot for every thread of the
/// process, where the next exception writes over this one. Said out loud,
/// because a crash report describing an exception that ended nothing
/// would otherwise have nothing to explain it.
fn no_room(process: &Process, note: &Note) {
    warn!(
        "exception note: {} (pid {}) thread {}: there was no room for the thread's notes, so its \
         {:#010x} ({}{}) is kept in the process's one slot, where another thread's exception \
         writes over it",
        process.name,
        process.id,
        note.tid,
        note.status.0,
        exception_name(note.status),
        About(note)
    );
}

/// Moves the notes of `deciding` -- the thread whose exception ends
/// `process` with `status` -- into the process. This is the last moment
/// they can be had from their thread: the report is written once the
/// last thread has exited (`process::finish`), with no thread left to
/// ask. Another thread's note stays with that thread and no report is
/// written from it, so this says what those notes were, an exception
/// that happened and is named nowhere in a run being the very gap these
/// lines exist to close.
pub fn promote(process: &Process, deciding: &super::object::ObjectRef, status: NtStatus) {
    if let Some((fault, unhandled)) = super::thread::take_notes(deciding) {
        if let Some(fault) = fault {
            **process.last_exception.lock() = Some(fault);
        }
        if let Some(unhandled) = unhandled {
            **process.unhandled_exception.lock() = Some(unhandled);
        }
    }
    let whose = super::thread::id_of(deciding);
    process.for_each_thread(|t| {
        if let Some(left) = super::thread::unhandled_left(t) {
            // What it was about and where it happened, as the report
            // would have said them: a note no report is written from is
            // the whole of what a run keeps of that exception. `At::of`
            // reads the process's views under the thread list held here,
            // an order nothing takes the other way round.
            let (tid, code) = (left.tid, left.status);
            info!(
                "exception note: {} (pid {}) thread {tid} took an unhandled {:#010x} ({}{}) at {} \
                 too, and the crash report is not written from it: the process ends with \
                 {:#010x} ({}), which thread {whose} took",
                process.name,
                process.id,
                code.0,
                exception_name(code),
                About(&left),
                At::of(process, left.regs.ip()),
                status.0,
                exception_name(status)
            );
            // And the frames it came through. An address inside a third
            // party's DLL names nothing on its own: the call path into
            // it is what says whose call reached it, and for a note no
            // report is written from those frames are otherwise kept
            // nowhere at all. ntdll walked them already (`Walk`); this
            // only prints what the report would have printed.
            if let Some(walk) = &left.walk
                && walk.kept > 0
            {
                info!(
                    "exception note:   thread {tid} came through {} frame{}, the walk \
                         stopping at {}{}",
                    walk.frames,
                    if walk.frames == 1 { "" } else { "s" },
                    walk.ending(),
                    if walk.frames > walk.kept {
                        ", frames past the first 12 not kept"
                    } else {
                        ""
                    }
                );
                for (i, &ip) in walk.ips.iter().take(walk.kept as usize).enumerate() {
                    info!(
                        "exception note:     frame {i}: {}{}",
                        At::of(process, ip),
                        Entry::of(process, walk.entries[i])
                    );
                }
            }
        }
    });
}

/// What a filter's withdrawal may do to a note in the process's own
/// slot. A thread withdraws its own note from its own notes; only a
/// thread with no room for them reports into the process, where one
/// slot serves every thread -- so a withdrawal there can meet a note
/// that is not the withdrawing thread's: another thread's unhandled
/// exception, on its way to ending the process. That one stays.
#[derive(Debug, PartialEq, Eq)]
enum Withdrawal {
    /// The note is the withdrawing thread's: it goes, and the exception
    /// it describes is what the line is written from.
    Takes,
    /// The note is another thread's (which thread), and is left for the
    /// crash report.
    Leaves(u64),
    /// No note was kept at all.
    Nothing,
}

/// Whether a withdrawal by thread `tid` takes the note the process
/// keeps, `kept` being the thread that note describes.
fn withdrawal(kept: Option<u64>, tid: u64) -> Withdrawal {
    match kept {
        Some(whose) if whose == tid => Withdrawal::Takes,
        Some(whose) => Withdrawal::Leaves(whose),
        None => Withdrawal::Nothing,
    }
}

/// ntdll withdraws the note it reported: the top-level filter returned
/// EXCEPTION_CONTINUE_EXECUTION, so the process carries on and no crash
/// report will ever name this exception. Nothing else in the run would
/// either -- the ledger row ntdll writes is on its death path -- so a
/// program that carries on past an exception nobody handled leaves
/// nothing behind at all, which is what Office's shared code does. This
/// is the one moment it can be said out loud, so it is said here.
///
/// The note withdrawn is the calling thread's own, which is where a
/// thread's report is kept. Only a thread with no room for its notes
/// reports into the process's one slot, and a withdrawal there can meet
/// a note that is another thread's -- an unhandled exception still on
/// its way to ending the process, which this thread's filter has no say
/// over: it stays, for the crash report.
pub fn continued(process: &Process) {
    let tid = current_tid();
    // The slot is read and emptied under its lock, so that the decision
    // cannot straddle another thread's report; the lines are written
    // after it, holding nothing.
    let (mine, other) = match super::thread::take_unhandled() {
        Some(note) => (Some(note), None),
        None => {
            let mut slot = process.unhandled_exception.lock();
            match withdrawal(slot.map(|note| note.tid), tid) {
                Withdrawal::Takes => (slot.take(), None),
                Withdrawal::Leaves(whose) => (None, Some(whose)),
                Withdrawal::Nothing => (None, None),
            }
        }
    };
    if let Some(note) = mine {
        let (code, name) = (note.status.0, exception_name(note.status));
        let at = At(note.regs.ip(), module_at(process, note.regs.ip()));
        info!(
            "exception continued: {} (pid {}) thread {tid}: its top-level filter continued past \
             an unhandled {code:#010x} ({name}{}) at {at}",
            process.name,
            process.id,
            About(&note)
        );
        // The ledger's own row, so a long run's gaps carry it too: a
        // program swallowing exceptions is a gap whatever it then does.
        super::ledger::record(
            "GalaUnhandledException",
            "an exception the top-level filter continued past",
            u64::from(code) << 32 | (note.regs.ip() & 0xffff_ffff),
        );
    } else {
        // Two ways to have no note of one's own: another thread's is in
        // the slot (the process is ending of that one, and it stays), or
        // the report never reached the kernel.
        match other {
            Some(whose) => info!(
                "exception continued: {} (pid {}) thread {tid}: its top-level filter continued \
                 past an unhandled exception, whose code is not known here: the note kept is \
                 thread {whose}'s, left for the crash report",
                process.name, process.id
            ),
            None => info!(
                "exception continued: {} (pid {}) thread {tid}: its top-level filter continued \
                 past an unhandled exception, of which no note was kept",
                process.name, process.id
            ),
        }
        super::ledger::record(
            "GalaUnhandledException",
            "an exception the top-level filter continued past, with no note of it kept",
            0,
        );
    }
}

/// Prints the crash report of `process`, which ended with `status` by
/// `note`'s exception (or after it, when a top-level filter ended it with
/// another status).
pub fn report(process: &Process, note: &Note, status: NtStatus) {
    // Modules first (the views' lock), then the lines (the console's).
    // The fault's address and each word at the stack pointer, with the
    // function each is in: a fault is reported so that something can be
    // armed next, and a function's entry is what `watch_kind=exec`
    // takes. Read here, before any line is formatted.
    let at = Named::of(process, note.regs.ip());
    let stack = note.stack.map(|v| v.map(|v| Named::of(process, v)));
    let (code, name) = (note.status.0, exception_name(note.status));
    if status == note.status {
        info!(
            "crash report: {} (pid {}) ended by an unhandled exception {code:#010x} ({name}) in \
             thread {}",
            process.name, process.id, note.tid
        );
    } else {
        info!(
            "crash report: {} (pid {}) ended with status {:#010x} after an unhandled exception \
             {code:#010x} ({name}) in thread {}",
            process.name, process.id, status.0, note.tid
        );
    }
    #[cfg(metal)]
    if crate::hotswap::swapped() {
        info!("crash report:   {}", crate::hotswap::Mark);
    }
    let machine = if note.wow64 { ", 32-bit x86 (WOW64)" } else { "" };
    info!(
        "crash report:   personality {}{machine}, session {}",
        process.personality, process.session
    );
    match note.access {
        Some((addr, kind)) => info!(
            "crash report:   at {at}, {} address {addr:#x}",
            match kind {
                1 => "writing",
                8 => "executing",
                _ => "reading",
            }
        ),
        None => info!("crash report:   at {at}"),
    }
    if let Some((addr, _)) = note.access {
        // The map's lock, then the console's: the order the modules and
        // the lines above are taken in.
        let read = process.vad.try_lock().map(|vad| -> Result<_, NtStatus> {
            let info = vad.query(addr)?;
            let below = (info.state == vad::MEM_FREE).then(|| vad.nearest_below(addr)).flatten();
            // What was mapped there and went away, asked only when
            // nothing is mapped there now (vad::Gone).
            let gone = (info.state != vad::MEM_COMMIT).then(|| vad.gone_at(addr));
            // The address as an index off a base that is mapped,
            // which only an address nothing is mapped at asks for.
            let mut found = [("", 0, 0, 0); INDEX_READINGS];
            let mut len = 0;
            if info.state == vad::MEM_FREE {
                for (i, &name) in GPR_NAMES.iter().enumerate() {
                    let value =
                        if note.wow64 { u64::from(note.gprs[i] as u32) } else { note.gprs[i] };
                    for scale in INDEX_SCALES {
                        let Some(reach) = value.checked_mul(scale) else { continue };
                        if reach < INDEX_REACH || len == INDEX_READINGS {
                            continue;
                        }
                        let base = addr.wrapping_sub(reach);
                        if vad.query(base).is_ok_and(|b| b.state == vad::MEM_COMMIT) {
                            found[len] = (name, value, scale, base);
                            len += 1;
                        }
                    }
                }
            }
            Ok((info, below, gone, Readings { addr, found, len }))
        });
        match read {
            Some(Ok((info, below, gone, readings))) => {
                info!(
                    "crash report:   {}",
                    Region { addr, info, image: module_at(process, addr), below }
                );
                if readings.len > 0 {
                    info!("crash report:   {readings}");
                    // And what each base holds: the arithmetic says
                    // where the table is, the contents are what name it
                    // (`Entries`). Read here, the map's lock let go
                    // above and before any line is formatted.
                    let read =
                        |addr: u64, out: &mut [u8]| process.read_if_there(addr, out).is_some();
                    for &(name, _, scale, base) in &readings.found[..readings.len] {
                        let entries = Entries::of(process, base, scale);
                        info!("crash report:   {base:#x} ({name} * {scale}) holds {entries}");
                        // And what its entries point at, where they point
                        // at anything: a table of pointers is a table of
                        // something, and the text or the image behind an
                        // entry is what says of what. Text as the report
                        // reads it anywhere (`read_text`: ASCII or
                        // UTF-16, four characters at least); a value
                        // below the first 64 KiB is a count or a small
                        // index and nothing is mapped there to read.
                        for (i, entry) in entries.entries.iter().enumerate() {
                            let Some(value) = *entry else { continue };
                            if value < 0x1_0000 {
                                continue;
                            }
                            let mut text = [0u8; CXX_NAME];
                            let chars = read_text(value, &mut text, &read);
                            if chars >= 4 {
                                info!(
                                    "crash report:     entry {i} ({value:#x}) -> \"{}\"",
                                    Lossy(&text[..chars])
                                );
                            } else if module_at(process, value).is_some() {
                                info!("crash report:     entry {i} is {}", At::of(process, value));
                            }
                        }
                    }
                }
                match gone {
                    Some((Some(g), _)) => {
                        let at = match g.by {
                            vad::By::User { at, pid } if pid == process.id => {
                                module_at(process, at)
                            }
                            _ => None,
                        };
                        let now_ms = super::platform::monotonic_ns() / 1_000_000;
                        info!(
                            "crash report:   {}",
                            Unmapped { gone: g, at, pid: process.id, now_ms }
                        );
                    }
                    Some((None, true)) => info!(
                        "crash report:   nothing in the {} unmappings this process still has on \
                         record covers {addr:#x}; older ones have rolled off",
                        vad::GONE
                    ),
                    Some((None, false)) => info!(
                        "crash report:   nothing this process unmapped covers {addr:#x}, and \
                         every unmapping it made is on record"
                    ),
                    None => {}
                }
            }
            Some(Err(_)) => info!(
                "crash report:   {addr:#x} is not an address a process of this kernel can have"
            ),
            None => info!(
                "crash report:   what is at {addr:#x} is not in this report: the memory map was \
                 locked when the fault was described"
            ),
        }
    }
    if note.flags != 0 {
        info!(
            "crash report:   record flags {:#x}{}{}",
            note.flags,
            if note.flags & 1 != 0 { ", noncontinuable" } else { "" },
            if note.flags & 8 != 0 {
                ", stack invalid (a frame off the stack ended the search)"
            } else {
                ""
            }
        );
    }
    if let Some(walk) = &note.walk {
        let (frames, handlers, no_entry) = (walk.frames, walk.handlers, walk.no_entry);
        let plural = |n: u32| if n == 1 { "" } else { "s" };
        // A frame with no function entry can name no handler, so the two
        // counts together say whether the unwind data was found at all.
        if no_entry > 0 {
            info!(
                "crash report:   no handler took it: {frames} frame{} unwound ({no_entry} of \
                 them with no unwind data found), {handlers} handler{} asked",
                plural(frames),
                plural(handlers)
            );
        } else {
            info!(
                "crash report:   no handler took it: {frames} frame{} unwound, {handlers} \
                 handler{} asked",
                plural(frames),
                plural(handlers)
            );
        }
        if walk.kept > 0 {
            info!(
                "crash report:     the walk stopped at {}{}",
                walk.ending(),
                if frames > walk.kept { ", frames past the first 12 not kept" } else { "" }
            );
            for (i, &ip) in walk.ips.iter().take(walk.kept as usize).enumerate() {
                info!(
                    "crash report:     frame {i}: {}{}{}{}",
                    At::of(process, ip),
                    Entry::of(process, walk.entries[i]),
                    if walk.no_data >> i & 1 != 0 { " (no unwind data found)" } else { "" },
                    if walk.asked >> i & 1 != 0 { " (its handler passed it on)" } else { "" }
                );
            }
        }
        // Outside the frames: the vectored handlers, and whether there
        // is a last chance under them. A program that registered none
        // leaves the same frames behind as one whose handlers all
        // declined, and which of the two it is decides where to look.
        if walk.vectored == 0 && walk.continued == 0 {
            info!("crash report:   vectored handlers: none registered; {}", walk.top_filter());
        } else {
            info!(
                "crash report:   vectored handlers: {} asked before the frames, {} after, \
                 none taking it; {}",
                walk.vectored,
                walk.continued,
                walk.top_filter()
            );
        }
    }
    if note.params_len > 0 && note.access.is_none() && note.delay.is_none() && note.cxx.is_none() {
        let shown = Params(process, &note.params[..note.params_len]);
        if note.params_count > note.params_len {
            info!(
                "crash report:   {} parameters, the first {}: {shown}",
                note.params_count, note.params_len
            );
        } else {
            info!(
                "crash report:   {} parameter{}: {shown}",
                note.params_count,
                if note.params_count == 1 { "" } else { "s" }
            );
        }
    }
    if note.seh_len == 0
        && !note.seh_end
        && let Some(head) = note.seh_head
    {
        info!("crash report:   32-bit SEH list head {head:#010x}: not a frame that reads");
    }
    if note.seh_len > 0 || note.seh_end {
        info!(
            "crash report:   32-bit SEH registrations, newest first ({}{}):",
            note.seh_len,
            if note.seh_end { ", then the end of the list" } else { ", more not shown" }
        );
        for &(frame, handler) in &note.seh[..note.seh_len] {
            info!(
                "crash report:     frame {frame:#010x} handler {}",
                At::of(process, u64::from(handler))
            );
        }
    }
    if let Some(d) = &note.delay {
        let dll = Lossy(&d.dll[..d.dll_len]);
        match &d.name {
            Some((name, len)) => {
                info!("crash report:   delay load of {dll}!{}", Lossy(&name[..*len]))
            }
            None => info!("crash report:   delay load of {dll} ordinal {}", d.ordinal),
        }
    }
    if let Some(t) = &note.cxx {
        say_throw("crash report:", t, note.wow64);
    } else if note.status.0 == CXX_EXCEPTION {
        info!("crash report:   C++ throw: its type is unreadable (not MSVC's layout)");
    } else if note.status.0 == GCC_EXCEPTION {
        info!("crash report:   C++ throw: its type is unreadable (not GCC's layout)");
    }
    // What the thread was doing: the calls the note took when the
    // exception was taken, which is before the program's own handler ran.
    // An exception a program raises itself leaves the report nothing else
    // to go on when it carries no parameters either, as Office's
    // 0xE0000002 does (ROADMAP OF).
    if note.calls_len > 0 {
        info!(
            "crash report:   thread {}'s last calls, oldest first: {}",
            note.tid,
            Calls(&note.calls[..note.calls_len], &note.gaps[..note.gaps_len])
        );
        // What the handler did after it, counted and not listed: a reader
        // who sees only the account above must be able to tell that it
        // stops at the exception on purpose, and that the calls which
        // follow belong to the program's own crash handling.
        let after = crate::flight::calls_since(note.tid, note.at);
        if after > 0 {
            info!(
                "crash report:     and {after} calls after it, which are the program's own \
                 handling of the exception and not its cause"
            );
        }
    }
    // An APC is how one thread makes another run code, so an exception
    // raised inside one is the queueing thread's decision, and that
    // thread's calls are what explain it: Office's shared code ends a
    // thread this way, and the victim's own stack and last calls then
    // describe its wait (ROADMAP OF). The routine says which APC it was,
    // to be read against the frames above.
    if let Some(apc) = note.apc {
        // Resolved before the lines: `module_at` takes the views' lock
        // and the lines the console's (the order at the top of `report`).
        // An APC to another process is refused, so the queuer's address
        // is placed by this process's images.
        let routine = At::of(process, apc.routine);
        let from = match apc.by {
            super::thread::ApcBy::Thread { from, .. } if from != 0 => Some(At::of(process, from)),
            _ => None,
        };
        info!(
            "crash report:   it was last given a user APC: routine {routine}{}",
            Queuer(apc.by, from)
        );
        if let super::thread::ApcBy::Thread { by: (_, tid), .. } = apc.by
            && tid != 0
            && tid != note.tid
        {
            let mut calls = [crate::flight::Call::default(); crate::flight::CALLS];
            let kept = crate::flight::thread_calls(tid, &mut calls, note.at);
            let mut gaps = [crate::flight::Gap::default(); crate::flight::CALLS];
            let gaps_kept = crate::flight::thread_gaps(tid, &mut gaps, note.at);
            if kept > 0 {
                info!(
                    "crash report:   thread {tid}'s last calls, oldest first: {}",
                    Calls(&calls[..kept], &gaps[..gaps_kept])
                );
            }
        }
    }
    super::abi::report_registers(note, &stack);
    report_register_targets(process, &note.gprs, note.wow64, "crash report:   ");
    report_memory(process, note);
}

/// Who queued a user APC, as the report says it: the thread and where it
/// called from (with the image it is in, resolved before the line), the
/// kernel's own code, or that the record does not say.
struct Queuer(super::thread::ApcBy, Option<At>);

impl fmt::Display for Queuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use super::thread::ApcBy;
        match self.0 {
            ApcBy::Unset => write!(f, ", with no record of who queued it"),
            ApcBy::Carried => write!(f, ", queued before a handover (the queuer is not carried)"),
            ApcBy::Thread { by: (0, 0), at, .. } => write!(f, ", queued by the kernel at {at} ms"),
            ApcBy::Thread { by, from, at } => {
                write!(f, ", queued by pid {} tid {}", by.0, by.1)?;
                match (&self.1, from) {
                    (Some(place), _) => write!(f, ", called from {place}")?,
                    (None, 0) => (),
                    (None, from) => write!(f, ", called from {from:#x}")?,
                }
                write!(f, " at {at} ms")
            }
        }
    }
}

use crate::flight::GAP_NAME;

/// A thread's last system calls, oldest first: each by name with the
/// status it ended with, or that it had not returned when the report was
/// written (the call it died in, or one a frame above is still in), and
/// for a `GalaRecordMissing` the gap it recorded. A run of the same call
/// with the same status is one entry with its count, so that a loop (a
/// module lookup's, a wait's) leaves room for the calls around it.
///
/// The gaps are the note's, paired with the calls here: a gap a call
/// recorded is the one the thread recorded inside it, and the pairing is
/// by time because a name the ledger could not carry records no gap at
/// all -- a call with none must not take the next call's.
struct Calls<'a>(&'a [crate::flight::Call], &'a [crate::flight::Gap]);

impl Calls<'_> {
    /// The record the call at `i` made: its name, into `out`, with the
    /// name's whole length (which may be more than `out` holds) and what
    /// the row is about. `None` when the call records nothing, when none
    /// of this thread's records was kept inside it, or when neither the
    /// ledger nor the ring can name it any more.
    fn record(&self, i: usize, out: &mut [u8; GAP_NAME]) -> Option<(usize, &'static str)> {
        let call = self.0.get(i)?;
        if call.number != u64::from(super::syscalls::GALA_RECORD_MISSING) {
            return None;
        }
        let until = self.0.get(i + 1).map_or(u64::MAX, |c| c.at);
        let gap = self.1.iter().find(|g| g.at >= call.at && g.at < until)?;
        // Whichever holds the name: the ledger's own row for it, or the
        // recorder's ring for a record the ledger had no row for.
        let len = if gap.handle & crate::flight::OWN_NAME != 0 {
            crate::flight::own_name(gap.handle, out)
        } else {
            super::ledger::user_name(gap.handle, out)
        }?;
        // What the row is about, because a `GalaRecordMissing` is not
        // always a gap: `looked up` is every run-time lookup and not a
        // failed one, `reached` is the first arrival at a method and
        // `answered` a call gala answered. An account that printed only
        // the name read as five gaps where there were none.
        Some((len, super::ledger::user_handle_what(gap.handle).unwrap_or("?")))
    }
}

impl fmt::Display for Calls<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Two gaps with different names are not the same call however
        // alike the records are, so the name is part of what a run is:
        // five gaps collapsed to one entry with a count would lose four
        // of the five names the account is for.
        let same = |i: usize, j: usize| {
            let (Some(a), Some(b)) = (self.0.get(i), self.0.get(j)) else {
                return false;
            };
            if a.number != b.number || a.status != b.status {
                return false;
            }
            let (mut x, mut y) = ([0u8; GAP_NAME], [0u8; GAP_NAME]);
            self.record(i, &mut x) == self.record(j, &mut y) && x == y
        };
        let mut i = 0;
        while let Some(call) = self.0.get(i) {
            let mut run = 1;
            while same(i, i + run) {
                run += 1;
            }
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(crate::flight::call_name(call.number))?;
            let mut name = [0u8; GAP_NAME];
            if let Some((len, what)) = self.record(i, &mut name) {
                let kept = len.min(GAP_NAME);
                write!(
                    f,
                    "({}{}, {what})",
                    core::str::from_utf8(&name[..kept]).unwrap_or("?"),
                    if len > kept { ".." } else { "" }
                )?;
            }
            match call.status {
                Some(status) => write!(f, "={status:#010x}")?,
                None => f.write_str(" (no return yet)")?,
            }
            if run > 1 {
                write!(f, " x{run}")?;
            }
            i += run;
        }
        Ok(())
    }
}

/// The crash report's memory lines: what each general register points
/// to (an object a NULL or stale pointer came from shows its fields),
/// then the values higher on the stack that point into an image (return
/// addresses: the calls that led here).
/// What a page's protection lets a program do, as the report says it.
/// A reserved page's protection is 0 (`vad::PageState`), which is what
/// Windows' VirtualQuery reports for one too (measured), and it allows
/// nothing because nothing is mapped there to allow anything on.
fn allows(protect: u32) -> &'static str {
    match protect & 0xff {
        0 => "nothing",
        vad::PAGE_NOACCESS => "no access at all",
        vad::PAGE_READONLY => "reading",
        vad::PAGE_READWRITE => "reading and writing",
        vad::PAGE_WRITECOPY => "reading, and writing to a copy",
        vad::PAGE_EXECUTE => "executing",
        vad::PAGE_EXECUTE_READ => "executing and reading",
        vad::PAGE_EXECUTE_READWRITE => "executing, reading and writing",
        vad::PAGE_EXECUTE_WRITECOPY => "executing, reading, and writing to a copy",
        _ => "something this kernel has no name for",
    }
}

/// What is at the address a fault touched. It is the first question any
/// access violation raises and the registers cannot answer it: a write
/// to a page committed for writing is a bug in whatever computed the
/// address, one to a reserved page is memory the program believes it
/// committed, one to a free address is a pointer that was never memory,
/// and one to a read-only page is memory whose protection someone else
/// changed. The kernel's map knows which, so the report says which.
struct Region {
    addr: u64,
    info: vad::RegionInfo,
    image: Option<Module>,
    /// The allocation nearest below the address (`vad::nearest_below`),
    /// which is what tells a gap that starts just past a live mapping
    /// from one far from anything. Only read when nothing is mapped at
    /// the address; `None` when nothing is mapped below it either.
    below: Option<(u64, u64, u32)>,
}

/// A range that stopped being mapped (`vad::Gone`), as the report says
/// it: what a fault at an address nothing is mapped at asks next.
struct Unmapped {
    gone: vad::Gone,
    /// The image containing a user call's address, when the call was
    /// made in this process (one process freeing another's memory is not
    /// shown as a module of this one).
    at: Option<Module>,
    /// The process the report is about, to tell that case from this one.
    pid: u64,
    /// Uptime in ms as the report is written: the record's own time says
    /// nothing without it.
    now_ms: u64,
}

impl fmt::Display for Unmapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.gone;
        let how = match g.how {
            vad::How::Released => "released",
            vad::How::Decommitted => "decommitted (its addresses left reserved)",
            vad::How::View { image: false } => "unmapped (a view of a section)",
            vad::How::View { image: true } => "unmapped (a view of an image: a module that left)",
        };
        write!(
            f,
            "{:#x}..{:#x} was {how} {} ms before this report",
            g.base,
            g.end,
            self.now_ms.saturating_sub(g.at_ms)
        )?;
        match g.by {
            vad::By::Kernel => f.write_str(", by the kernel itself"),
            vad::By::User { at, pid } if pid == self.pid => write!(f, ", by {}", At(at, self.at)),
            vad::By::User { at, pid } => write!(f, ", by {at:#x} in pid {pid}"),
        }
    }
}

/// How far a register has to reach for a faulting address to be read as
/// an index off it: a register whose value times the entry size comes to
/// less than this is a field's offset or a short run, and reading every
/// one of those as an index would bury the one that means something.
const INDEX_REACH: u64 = 0x1_0000;
/// The entry sizes a scaled-index read can have (x86-64's scales).
const INDEX_SCALES: [u64; 4] = [1, 2, 4, 8];
/// The most readings of one address to print. Past a few the arithmetic
/// says nothing, because almost any address is some base plus some
/// register times something.
const INDEX_READINGS: usize = 4;

/// What the registers point at, where they point at anything: the text
/// behind one and the image it is in. A value alone names nothing -- an
/// argument is a pointer to a string as often as it is a number -- and
/// what a function was handed is the whole question a stop at its entry
/// asks (`nt::watch`), as well as half of what a fault's registers are
/// read for. Text as the report reads it anywhere (`read_text`: ASCII or
/// UTF-16, four characters at least); a value below the first 64 KiB is
/// a count or a small index with nothing mapped there to read.
pub(super) fn report_register_targets(
    process: &Process,
    gprs: &[u64; 16],
    wow64: bool,
    prefix: &str,
) {
    let read = |addr: u64, out: &mut [u8]| process.read_if_there(addr, out).is_some();
    for (i, &name) in GPR_NAMES.iter().enumerate() {
        let value = if wow64 { u64::from(gprs[i] as u32) } else { gprs[i] };
        if value < 0x1_0000 {
            continue;
        }
        let mut text = [0u8; REGISTER_TEXT];
        let chars = read_text(value, &mut text, &read);
        if chars >= 4 {
            info!("{prefix}{name} -> \"{}\"", Lossy(&text[..chars]));
        } else if module_at(process, value).is_some() {
            info!("{prefix}{name} is {}", At::of(process, value));
        }
    }
}

/// How many entries of a table an index reading's base is printed with.
/// Four is what tells a table of pointers from a table of counts, and a
/// line per reading stays a line.
const ENTRIES_SHOWN: usize = 4;

/// x86-64's general registers in `Gpr` order, for the readings below
/// (the register dump names those whose memory it shows).
const GPR_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// A faulting address nothing is mapped at, read as `base + register *
/// entry size` where something *is* mapped at the base: the shape of an
/// index that came back wrong -- a failed lookup's -1, a count read as
/// unsigned, an index past the end of a table. It is what names the
/// table such a read reached past, and the address alone never does,
/// because the address is far from everything by construction.
///
/// Several readings of one address are usual (an index of 0xffffffff by
/// 4 and one of 0x7fffffff by 8 reach addresses four bytes apart), so
/// all of them are printed and none is called the answer. The report
/// does this arithmetic because the alternative is doing it by hand off
/// the register dump, which is how Word's own fault was read (ROADMAP
/// OF) and is neither quick nor reproducible.
struct Readings {
    addr: u64,
    /// Register name, its value (the index), the entry size, the base.
    found: [(&'static str, u64, u64, u64); INDEX_READINGS],
    len: usize,
}

impl fmt::Display for Readings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x} read as an index:", self.addr)?;
        for (i, &(name, value, scale, base)) in self.found[..self.len].iter().enumerate() {
            let sep = if i == 0 { " " } else { ", " };
            write!(f, "{sep}{base:#x} + {name} * {scale} ({value:#x})")?;
        }
        f.write_str(if self.len == 1 {
            " -- the base is mapped and the address is not"
        } else {
            " -- every base is mapped and the address is not"
        })
    }
}

/// The start of the table an index reading reached past, read in the
/// reading's own entry size.
///
/// A base says nothing by its address -- it is a heap block, at a
/// different address every run -- so what names the table is what it
/// holds: pointers into an image are a dispatch table, small numbers a
/// table of counts or ids, and zeroes a table nothing has filled in yet.
/// The entry before the first is read as well, a table often keeping its
/// length there. Word's own fault is read this way and its table is the
/// one question left in it (ROADMAP OF).
struct Entries {
    /// The size of an entry, from the reading (1, 2, 4 or 8 bytes).
    scale: u64,
    /// The entry before the base, where a length would be; None when it
    /// could not be read, which the start of an allocation gives.
    before: Option<u64>,
    /// The first entries, None for one that could not be read.
    entries: [Option<u64>; ENTRIES_SHOWN],
}

impl Entries {
    /// Reads the program's memory, so never in a log line's arguments
    /// (WORKFLOW "Lock-order checking"). Nothing is mapped in: a page
    /// that is not there reads as None rather than waiting for it
    /// (`read_if_there`), because a crash report may not wait.
    fn of(process: &Process, base: u64, scale: u64) -> Entries {
        let read = |at: u64| -> Option<u64> {
            let n = usize::try_from(scale).ok()?.min(8);
            let mut buf = [0u8; 8];
            process.read_if_there(at, &mut buf[..n])?;
            Some(u64::from_le_bytes(buf))
        };
        let mut entries = [None; ENTRIES_SHOWN];
        for (i, entry) in entries.iter_mut().enumerate() {
            *entry = u64::try_from(i).ok().and_then(|i| base.checked_add(scale * i)).and_then(read);
        }
        Entries { scale, before: base.checked_sub(scale).and_then(read), entries }
    }
}

impl fmt::Display for Entries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Said once and before any entry, a base whose page is not there
        // having nothing to show rather than four question marks.
        if self.entries.iter().all(Option::is_none) {
            return f.write_str("nothing this kernel could read");
        }
        // Two characters a byte, so an entry is as wide as its size says
        // and a table of pointers lines up as one.
        let width = 2 + 2 * usize::try_from(self.scale).unwrap_or(8).min(8);
        for (i, entry) in self.entries.iter().enumerate() {
            let sep = if i == 0 { "" } else { ", " };
            match entry {
                Some(v) => write!(f, "{sep}{v:#0width$x}")?,
                None => write!(f, "{sep}??")?,
            }
        }
        match self.before {
            Some(v) => write!(f, " ({v:#0width$x} before them)"),
            None => Ok(()),
        }
    }
}

/// What kind of memory an allocation is, as the report says it.
fn kind_of(kind: u32) -> &'static str {
    match kind {
        vad::MEM_IMAGE => "an image",
        vad::MEM_MAPPED => "a mapped section",
        vad::MEM_PRIVATE => "private memory",
        _ => "memory of a kind this kernel has no name for",
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (addr, info) = (self.addr, &self.info);
        if info.state == vad::MEM_FREE {
            // The free run is reported from the faulting page, not from
            // where the gap began (`vad::query`, as Windows' VirtualQuery
            // answers it), so the sentence says so rather than name a
            // boundary it does not know.
            write!(f, "nothing is mapped at {addr:#x}: free for {:#x} bytes from", info.size)?;
            return match self.below {
                Some((base, end, kind)) => write!(
                    f,
                    " this page onwards, and the nearest mapping below it ({} at {base:#x}) ends \
                     {:#x} bytes below it",
                    kind_of(kind),
                    addr - end
                ),
                None => f.write_str(" this page onwards, with nothing mapped below it"),
            };
        }
        let kind = kind_of(info.kind);
        let state = if info.state == vad::MEM_COMMIT { "committed" } else { "reserved only" };
        write!(f, "{addr:#x} is {state} in {kind}, and allows {}", allows(info.protect))?;
        if info.protect & vad::PAGE_GUARD != 0 {
            write!(f, ", on a guard page")?;
        }
        write!(
            f,
            " ({:#x} bytes of it from this page); reserved at {:#x} for {}",
            info.size,
            info.allocation_base,
            allows(info.allocation_protect)
        )?;
        match &self.image {
            Some(m) => write!(f, ", which is {}", m.name()),
            None => Ok(()),
        }
    }
}

/// The function the address `module` holds is in, as that image's
/// exception directory names it, or 0 where it names none.
///
/// A stack value that points into an image is where a call would have
/// returned to, and the program never comes back to it, so an instrument
/// cannot be pointed at one; the function it is in is an address that
/// can be (`watch=<module>+<offset>`, OBSERVABILITY). For a fault whose
/// handler search produces no walk at all -- MSO ends Word's process
/// from its own filter, so gala's ntdll never passes a record (ROADMAP
/// O1) -- this scan is the only chain there is, which is why it is
/// resolved the same way the walk's frames are.
pub(crate) fn function_entry(process: &Process, module: &Module, addr: u64) -> u64 {
    let base = module.base();
    let Ok(rva) = u32::try_from(addr.wrapping_sub(base)) else { return 0 };
    // The image is mapped in the program, so its headers and its table
    // are read where they are; nothing is copied into the kernel.
    let read = |off: u64, buf: &mut [u8]| {
        base.checked_add(off).is_some_and(|at| process.read(at, buf).is_ok())
    };
    let Some((dir, step)) = pe::exception_directory(read) else { return 0 };
    match pe::function_at(dir, step, rva, read) {
        Some(at) => base + u64::from(at),
        None => 0,
    }
}

fn report_memory(process: &Process, note: &Note) {
    let width = if note.wow64 { 4 } else { 8 };
    let names: [&str; REG_DUMPED.len()] = if note.wow64 {
        ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "", ""]
    } else {
        ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9"]
    };
    for (k, name) in names.iter().enumerate() {
        let len = note.mem_len[k];
        if len > 0 {
            info!("crash report:   [{name}] {}", Words(&note.mem[k][..len], width));
        }
    }
    let mut shown = 0;
    let mut named = 0;
    for (i, &v) in note.deep[..note.deep_len].iter().enumerate() {
        if let Some(m) = module_at(process, v) {
            let entry = function_entry(process, &m, v);
            named += usize::from(entry != 0);
            info!(
                "crash report:   [{}+{:#05x}] {}{}",
                if note.wow64 {
                    "esp"
                } else if note.guest != super::abi::Guest::Native {
                    "rsp"
                } else {
                    super::platform::SP_NAME
                },
                width * (STACK_WORDS + i),
                At(v, Some(m)),
                Entry::of(process, entry)
            );
            shown += 1;
        }
    }
    if note.deep_len > 0 {
        // How many of them an image's exception table placed in a
        // function. None of them is a reading of its own and not a
        // silence: a 32-bit image carries no such table, and an image
        // may name no entry for an address in a thunk or in data.
        let total = note.deep_len;
        if named > 0 {
            info!(
                "crash report:   ({shown} of the {total} stack values above those point into an \
                 image, and {named} of them name the function they are in)"
            );
        } else {
            info!(
                "crash report:   ({shown} of the {total} stack values above those point into an \
                 image, none of them in a function an exception table names)"
            );
        }
    }
}

/// Words in hexadecimal, `width` bytes each.
struct Words<'a>(&'a [u64], usize);

impl fmt::Display for Words<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, w) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{w:0width$x}", width = self.1 * 2)?;
        }
        Ok(())
    }
}

/// Bytes shown as text: printable ASCII as is, others as `\xNN`.
/// An exception's parameters: each value, and the image it points into
/// when it points into one.
struct Params<'a>(&'a Process, &'a [u64]);

impl fmt::Display for Params<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, &v) in self.1.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{}", At::of(self.0, v))?;
        }
        Ok(())
    }
}

struct Lossy<'a>(&'a [u8]);

impl fmt::Display for Lossy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in self.0 {
            if b == b' ' || b.is_ascii_graphic() {
                fmt::Write::write_char(f, char::from(b))?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A filter that continues execution withdraws the note of its own
    /// exception and of no other thread's: what is left in the one slot
    /// a process has is an exception still on its way to ending it, and
    /// for a raise in user mode nothing else in the kernel describes it,
    /// so a withdrawal that took it would lose the whole crash report
    /// (scenario `crash_continued_other`).
    #[test]
    fn a_withdrawal_takes_only_its_own_threads_note() {
        assert_eq!(withdrawal(Some(8), 8), Withdrawal::Takes);
        assert_eq!(withdrawal(Some(12), 8), Withdrawal::Leaves(12));
        assert_eq!(withdrawal(None, 8), Withdrawal::Nothing);
        // 0 is "no thread of this process": the kernel's own context,
        // which owns its note as a thread owns its own and no more.
        assert_eq!(withdrawal(Some(0), 0), Withdrawal::Takes);
        assert_eq!(withdrawal(Some(8), 0), Withdrawal::Leaves(8));
        assert_eq!(withdrawal(Some(0), 8), Withdrawal::Leaves(0));
    }

    #[test]
    fn exception_codes_have_names() {
        assert_eq!(exception_name(NtStatus::ACCESS_VIOLATION), "access violation");
        assert_eq!(exception_name(NtStatus(0xc000_0409)), "stack buffer overrun (fail fast)");
        assert_eq!(exception_name(NtStatus(0x1234)), "exception");
    }

    /// A 64-bit throw of a std::runtime_error: ThrowInfo, its array of
    /// two catchable types (runtime_error, exception) and their type
    /// descriptors as offsets from an image base, the object with its
    /// what() string; and the same through 32-bit pointers.
    #[test]
    fn a_cxx_throw_names_its_types_and_what() {
        for ptr32 in [false, true] {
            let mut mem = [0u8; 0x400];
            let base: u64 = 0x1_0000;
            let put = |mem: &mut [u8], at: usize, v: u32| {
                mem[at..at + 4].copy_from_slice(&v.to_le_bytes());
            };
            // Values in the ThrowInfo chain: offsets (x64) or addresses.
            let r = |off: usize| if ptr32 { (base as u32) + off as u32 } else { off as u32 };
            put(&mut mem, 0x0c, r(0x40)); // ThrowInfo.pCatchableTypeArray
            put(&mut mem, 0x40, 2);
            put(&mut mem, 0x44, r(0x80));
            put(&mut mem, 0x48, r(0xa0));
            for (ct, td) in [(0x80, 0x100), (0xa0, 0x180)] {
                put(&mut mem, ct + 4, r(td)); // pType
                put(&mut mem, ct + 12, u32::MAX); // pdisp -1
            }
            // runtime_error's size: vfptr, _What, _DoFree (padded).
            put(&mut mem, 0x80 + 0x14, if ptr32 { 12 } else { 24 });
            let width = if ptr32 { 8 } else { 16 };
            mem[0x100 + width..0x100 + width + 25].copy_from_slice(b".?AVruntime_error@std@@\0\0");
            mem[0x180 + width..0x180 + width + 20].copy_from_slice(b".?AVexception@std@@\0");
            // The object at 0x200: vfptr, then _What -> 0x300.
            let what = base + 0x300;
            if ptr32 {
                put(&mut mem, 0x204, what as u32);
            } else {
                mem[0x208..0x210].copy_from_slice(&what.to_le_bytes());
            }
            mem[0x300..0x30c].copy_from_slice(b"bad config\0\0");
            let read = |addr: u64, out: &mut [u8]| {
                let Some(at) = addr.checked_sub(base).map(|a| a as usize) else { return false };
                let Some(src) = mem.get(at..at + out.len()) else { return false };
                out.copy_from_slice(src);
                true
            };
            let params = [0x1993_0520, base + 0x200, base, base];
            let t = CxxThrow::decode(&params, ptr32, &read).expect("decoded");
            let names: alloc::vec::Vec<_> = t.names().collect();
            assert_eq!(names, [&b".?AVruntime_error@std@@"[..], b".?AVexception@std@@"]);
            assert_eq!(t.what.map(|(w, n)| w[..n] == *b"bad config"), Some(true));
            // The object's three words; the second points to the text.
            assert_eq!((t.object, t.words, t.word[1]), (base + 0x200, 3, what));
            let (word, text, len) = t.strings[0];
            assert_eq!((word, &text[..len]), (1, &b"bad config"[..]));
            let shown = alloc::format!("{}", Undecorated(names[0]));
            assert_eq!(shown, "std::runtime_error");
            // Not a C++ runtime's throw.
            assert!(CxxThrow::decode(&[0x1234, 0, 0, 0], ptr32, &read).is_none());
        }
        assert_eq!(alloc::format!("{}", Undecorated(b".?AVa@b@c@@")), "c::b::a");
        assert_eq!(alloc::format!("{}", Undecorated(b".H")), ".H");
    }

    /// A GCC throw of a dxvk::DxvkError: the `_Unwind_Exception` with
    /// its C++ class, the `exceptionType` at a negative offset the
    /// decode has to find, the std::type_info it points at with its
    /// Itanium-mangled name, and the object just past the header with a
    /// message of its own in its second word. And the names the mangling
    /// is read for and the ones it refuses.
    #[test]
    fn a_gcc_throw_names_its_type_from_its_mangled_name() {
        let mut mem = [0u8; 0x400];
        let base: u64 = 0x1_0000;
        let put = |mem: &mut [u8], at: usize, v: u64| {
            mem[at..at + 8].copy_from_slice(&v.to_le_bytes());
        };
        // The _Unwind_Exception at 0x200, whose exception_class says the
        // thing being unwound is C++.
        put(&mut mem, 0x200, GCC_CLASS);
        // The __cxa_exception's exceptionType, at one of the offsets in
        // front of the header the scan tries, pointing at a type_info
        // whose __type_name is the mangled name.
        put(&mut mem, 0x1d0, base + 0x080);
        put(&mut mem, 0x088, base + 0x380);
        mem[0x380..0x392].copy_from_slice(b"N4dxvk9DxvkErrorE\0");
        // The object just past the header: its vtable, then a message of
        // its own (an Itanium throw has no what() to read).
        put(&mut mem, 0x240, base + 0x080);
        put(&mut mem, 0x248, base + 0x300);
        mem[0x300..0x315].copy_from_slice(b"cannot share surface\0");
        let read = |addr: u64, out: &mut [u8]| {
            let Some(at) = addr.checked_sub(base).map(|a| a as usize) else { return false };
            let Some(src) = mem.get(at..at + out.len()) else { return false };
            out.copy_from_slice(src);
            true
        };
        let params = [base + 0x200];
        let t = CxxThrow::decode_gcc(&params, false, &read).expect("decoded");
        let names: alloc::vec::Vec<_> = t.names().collect();
        assert_eq!(names, [&b"N4dxvk9DxvkErrorE"[..]]);
        assert_eq!(alloc::format!("{}", Undecorated(names[0])), "dxvk::DxvkError");
        // The object is the header's width past it, its size nowhere in
        // the throw, so a fixed few words are read.
        assert_eq!((t.object, t.words, t.gcc, t.what.is_some()), (base + 0x240, 8, true, false));
        let (word, text, len) = t.strings[0];
        assert_eq!((word, &text[..len]), (1, &b"cannot share surface"[..]));
        // Not a C++ _Unwind_Exception; and a 32-bit process, whose
        // layout mingw's SEH unwinder does not have.
        assert!(CxxThrow::decode_gcc(&params, true, &read).is_none());
        let mut other = mem;
        put(&mut other, 0x200, 0x474e_5543_4a41_5641);
        let read_other = |addr: u64, out: &mut [u8]| {
            let Some(at) = addr.checked_sub(base).map(|a| a as usize) else { return false };
            let Some(src) = other.get(at..at + out.len()) else { return false };
            out.copy_from_slice(src);
            true
        };
        assert!(CxxThrow::decode_gcc(&params, false, &read_other).is_none());
        assert_eq!(exception_name(NtStatus(GCC_EXCEPTION)), "GCC C++ exception");
        // The forms a thrown class's name takes, and names that are
        // something else and stay as they are.
        for (mangled, shown) in [
            (&b"N4dxvk9DxvkErrorE"[..], "dxvk::DxvkError"),
            (b"St13runtime_error", "std::runtime_error"),
            (b"NSt3foo3barE", "std::foo::bar"),
            (b"9exception", "exception"),
            (b"Pv", "Pv"),
            (b"N4dxvk9DxvkError", "N4dxvk9DxvkError"),
            (b"4dxvk9DxvkError", "4dxvk9DxvkError"),
            (b"N4dxvk99DxvkErrorE", "N4dxvk99DxvkErrorE"),
        ] {
            assert_eq!(alloc::format!("{}", Undecorated(mangled)), shown, "{mangled:?}");
        }
    }

    /// A 32-bit DelayLoadInfo by name and a 64-bit one by ordinal.
    #[test]
    fn a_delay_load_failure_names_the_dll_and_function() {
        let mut mem = [0u8; 0x200];
        let put = |mem: &mut [u8], at: usize, v: u64, width: usize| {
            mem[at..at + width].copy_from_slice(&v.to_le_bytes()[..width]);
        };
        mem[0x100..0x10d].copy_from_slice(b"advapi32.dll\0");
        mem[0x180..0x18f].copy_from_slice(b"OpenSCManagerW\0");
        let read = |mem: &[u8], addr: u64, out: &mut [u8]| {
            let at = addr as usize;
            let Some(src) = mem.get(at..at + out.len()) else { return false };
            out.copy_from_slice(src);
            true
        };
        put(&mut mem, 12, 0x100, 4); // szDll
        put(&mut mem, 16, 1, 4); // fImportByName
        put(&mut mem, 20, 0x180, 4); // szProcName
        let m = mem;
        let d = DelayLoad::decode(0, true, &|a, o| read(&m, a, o)).expect("decoded");
        assert_eq!(&d.dll[..d.dll_len], b"advapi32.dll");
        assert_eq!(d.name.map(|(n, l)| n[..l] == *b"OpenSCManagerW"), Some(true));
        put(&mut mem, 24, 0x100, 8);
        put(&mut mem, 32, 0, 8);
        put(&mut mem, 40, 8, 8); // ordinal 8
        let m = mem;
        let d = DelayLoad::decode(0, false, &|a, o| read(&m, a, o)).expect("decoded");
        assert_eq!(
            (&d.dll[..d.dll_len], d.name.is_none(), d.ordinal),
            (&b"advapi32.dll"[..], true, 8)
        );
    }

    #[test]
    fn text_behind_a_pointer_is_ascii_or_utf16() {
        // One readable page.
        let mut mem = [0u8; 0x1000];
        mem[..21].copy_from_slice(b"N\0o\0 \0f\0i\0l\0e\0\0\0ok!\0\x01");
        mem[0xffc..].copy_from_slice(b"end!");
        let read = |addr: u64, out: &mut [u8]| {
            let Some(src) = mem.get(addr as usize..addr as usize + out.len()) else {
                return false;
            };
            out.copy_from_slice(src);
            true
        };
        let mut out = [0u8; CXX_NAME];
        let n = read_text(0, &mut out, &read);
        assert_eq!(&out[..n], b"No file");
        assert_eq!(read_text(16, &mut out, &read), 3); // "ok!": shorter than 4 is not shown
        // Up to the end of the readable page.
        let n = read_text(0xffc, &mut out, &read);
        assert_eq!(&out[..n], b"end!");
        assert_eq!(read_text(0x1000, &mut out, &read), 0);
    }

    #[test]
    fn a_record_is_read_past_its_tabs_and_past_one_bufferful() {
        // A line of a program's own log: fields separated by tabs, the
        // message past them, and longer than one read of the buffer.
        let mut mem = [0u8; 0x1000];
        let line = b"18:26:53.453\tWINWORD (0xc)\t0x10\tOffice Resource Loading\tMedium\tnhtrp\t\
                     FGimmeFileFull {\"failureCode\": 3974850, \"fileId\": 7, \"callerId\": 4}\r\n";
        let text = &line[..line.len() - 2]; // the run ends at the line break
        assert!(text.len() > 2 * CXX_NAME, "{} characters", text.len());
        mem[..line.len()].copy_from_slice(line);
        // The same line as UTF-16, which is how a service is handed a
        // Windows string.
        let wide_at = 0x400;
        for (i, &b) in text.iter().enumerate() {
            mem[wide_at + 2 * i] = b;
        }
        let read = |addr: u64, out: &mut [u8]| {
            let Some(src) = mem.get(addr as usize..addr as usize + out.len()) else {
                return false;
            };
            out.copy_from_slice(src);
            true
        };
        // Every field is in the run: it ends at the line break, not at
        // the first tab (12 characters in) nor at 2 * CXX_NAME.
        let mut out = [0u8; 256];
        let n = read_text(0, &mut out, &read);
        assert_eq!(&out[..n], text);
        let n = read_text(wide_at as u64, &mut out, &read);
        assert_eq!(&out[..n], text);
        // A buffer with less room is filled and no more.
        let mut short = [0u8; 20];
        assert_eq!(read_text(0, &mut short, &read), 20);
        assert_eq!(&short, b"18:26:53.453\tWINWORD");
    }

    #[test]
    fn an_address_in_a_module_shows_its_offset() {
        let mut m = Module { name: [0; 40], len: 9, base: 0x1_4000_0000 };
        m.name[..9].copy_from_slice(b"crash.exe");
        let s = alloc::format!("{}", At(0x1_4000_1234, Some(m)));
        assert_eq!(s, "0x140001234 (crash.exe+0x1234)");
        assert_eq!(alloc::format!("{}", At(0x10, None)), "0x10");
    }

    /// The record a fault reads when nothing is mapped at the address
    /// (`vad::Gone`): the range, how it went, how long before the report
    /// and whose call it was.
    #[test]
    fn an_unmapped_range_says_how_it_went_and_whose_call_it_was() {
        let mut m = Module { name: [0; 40], len: 9, base: 0x3_5905_0000 };
        m.name[..9].copy_from_slice(b"d3d11.dll");
        let released = vad::Gone {
            base: 0xa80_0000,
            end: 0xa87_0000,
            how: vad::How::Released,
            by: vad::By::User { at: 0x3_5951_4ecc, pid: 12 },
            at_ms: 9_988,
        };
        assert_eq!(
            alloc::format!("{}", Unmapped { gone: released, at: Some(m), pid: 12, now_ms: 10_000 }),
            "0xa800000..0xa870000 was released 12 ms before this report, by 0x359514ecc \
             (d3d11.dll+0x4c4ecc)"
        );
        // A module no longer loaded leaves the address to stand alone,
        // and another process's call stays that process's.
        assert_eq!(
            alloc::format!("{}", Unmapped { gone: released, at: None, pid: 13, now_ms: 9_988 }),
            "0xa800000..0xa870000 was released 0 ms before this report, by 0x359514ecc in pid 12"
        );
        let unloaded = vad::Gone {
            base: 0x1_8000_0000,
            end: 0x1_8012_0000,
            how: vad::How::View { image: true },
            by: vad::By::Kernel,
            at_ms: 0,
        };
        assert_eq!(
            alloc::format!("{}", Unmapped { gone: unloaded, at: None, pid: 12, now_ms: 5 }),
            "0x180000000..0x180120000 was unmapped (a view of an image: a module that left) \
             5 ms before this report, by the kernel itself"
        );
    }

    /// A faulting address read as an index off a base that is mapped
    /// (`Readings`): the register that held the index, its value and the
    /// size of an entry, which together name the table the read reached
    /// past. The shape is Word's own fault (ROADMAP OF): an index of
    /// 0xffffffff into four-byte entries, which is a lookup's -1.
    #[test]
    fn a_faulting_address_can_be_read_as_an_index() {
        let one = Readings {
            addr: 0x4_0e2e_8298,
            found: [
                ("r12", 0xffff_ffff, 4, 0xe2e_829c),
                ("", 0, 0, 0),
                ("", 0, 0, 0),
                ("", 0, 0, 0),
            ],
            len: 1,
        };
        assert_eq!(
            alloc::format!("{one}"),
            "0x40e2e8298 read as an index: 0xe2e829c + r12 * 4 (0xffffffff) -- the base is \
             mapped and the address is not"
        );
        // Two readings of one address are usual and neither is the
        // answer: an index of 0xffffffff by 4 and one of 0x7fffffff by 8
        // reach addresses four bytes apart.
        let two = Readings {
            addr: 0x4_0e2e_8298,
            found: [
                ("rdx", 0x7fff_ffff, 8, 0xe2e_82a0),
                ("r12", 0xffff_ffff, 4, 0xe2e_829c),
                ("", 0, 0, 0),
                ("", 0, 0, 0),
            ],
            len: 2,
        };
        assert_eq!(
            alloc::format!("{two}"),
            "0x40e2e8298 read as an index: 0xe2e82a0 + rdx * 8 (0x7fffffff), 0xe2e829c + r12 * \
             4 (0xffffffff) -- every base is mapped and the address is not"
        );
    }

    /// What the base of an index reading holds (`Entries`): the entries
    /// as wide as the reading's entry size, the length before them where
    /// a table keeps one, and `??` for a page that is not there -- which
    /// is what the start of an allocation gives for the entry before it.
    #[test]
    fn the_start_of_the_table_an_index_reached_past() {
        let four = Entries {
            scale: 4,
            before: Some(0x3c),
            entries: [Some(0x1111_1111), Some(0x2222_2222), None, Some(0)],
        };
        assert_eq!(
            alloc::format!("{four}"),
            "0x11111111, 0x22222222, ??, 0x00000000 (0x0000003c before them)"
        );
        // A table at the start of its allocation has nothing before it.
        let eight = Entries {
            scale: 8,
            before: None,
            entries: [Some(0x3ff7_f7ad_eae0), Some(0), Some(0), Some(0)],
        };
        assert_eq!(
            alloc::format!("{eight}"),
            "0x00003ff7f7adeae0, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000"
        );
        // Nothing readable at all is said once, not four times.
        let none = Entries { scale: 4, before: None, entries: [None; ENTRIES_SHOWN] };
        assert_eq!(alloc::format!("{none}"), "nothing this kernel could read");
    }

    /// The three answers a faulting address can have, in the shapes
    /// Windows' VirtualQuery gives them (measured on the pinned build):
    /// free space reports PAGE_NOACCESS and no allocation base, a
    /// reserved run reports protect 0 and keeps the protection it was
    /// reserved for, and a committed page reports its own.
    #[test]
    fn a_faulting_address_says_what_is_at_it() {
        let free = vad::RegionInfo {
            base: 0x11e_0000,
            allocation_base: 0,
            allocation_protect: 0,
            size: 0x1f0_0000,
            state: vad::MEM_FREE,
            protect: vad::PAGE_NOACCESS,
            kind: 0,
        };
        assert_eq!(
            alloc::format!("{}", Region { addr: 0x11e_0040, info: free, image: None, below: None }),
            "nothing is mapped at 0x11e0040: free for 0x1f00000 bytes from this page onwards, \
             with nothing mapped below it"
        );
        // 0x40 past the end of a mapping is an overrun; a gap far from
        // anything is an address that was never memory. The registers
        // look the same in both (ROADMAP OF: Word's write from inside
        // d3d11.dll).
        assert_eq!(
            alloc::format!(
                "{}",
                Region {
                    addr: 0x11e_0040,
                    info: free,
                    image: None,
                    below: Some((0x11d_0000, 0x11e_0000, vad::MEM_MAPPED)),
                }
            ),
            "nothing is mapped at 0x11e0040: free for 0x1f00000 bytes from this page onwards, \
             and the nearest mapping below it (a mapped section at 0x11d0000) ends 0x40 bytes \
             below it"
        );
        let reserved = vad::RegionInfo {
            base: 0x200_0000,
            allocation_base: 0x200_0000,
            allocation_protect: vad::PAGE_READWRITE,
            size: 0x1_0000,
            state: vad::MEM_RESERVE,
            protect: 0,
            kind: vad::MEM_PRIVATE,
        };
        assert_eq!(
            alloc::format!(
                "{}",
                Region { addr: 0x200_1000, info: reserved, image: None, below: None }
            ),
            "0x2001000 is reserved only in private memory, and allows nothing (0x10000 bytes \
             of it from this page); reserved at 0x2000000 for reading and writing"
        );
        let readonly = vad::RegionInfo {
            base: 0x300_0000,
            allocation_base: 0x300_0000,
            allocation_protect: vad::PAGE_READWRITE,
            size: 0x1000,
            state: vad::MEM_COMMIT,
            protect: vad::PAGE_READONLY,
            kind: vad::MEM_MAPPED,
        };
        assert_eq!(
            alloc::format!(
                "{}",
                Region { addr: 0x300_0000, info: readonly, image: None, below: None }
            ),
            "0x3000000 is committed in a mapped section, and allows reading (0x1000 bytes of \
             it from this page); reserved at 0x3000000 for reading and writing"
        );
        // A guard page is committed with its protection and PAGE_GUARD
        // on top, and an image says which image it is.
        let mut m = Module { name: [0; 40], len: 9, base: 0x1_4000_0000 };
        m.name[..9].copy_from_slice(b"crash.exe");
        let guard = vad::RegionInfo {
            base: 0x1_4000_0000,
            allocation_base: 0x1_4000_0000,
            allocation_protect: vad::PAGE_EXECUTE_READ,
            size: 0x1000,
            state: vad::MEM_COMMIT,
            protect: vad::PAGE_READWRITE | vad::PAGE_GUARD,
            kind: vad::MEM_IMAGE,
        };
        assert_eq!(
            alloc::format!(
                "{}",
                Region { addr: 0x1_4000_0000, info: guard, image: Some(m), below: None }
            ),
            "0x140000000 is committed in an image, and allows reading and writing, on a guard \
             page (0x1000 bytes of it from this page); reserved at 0x140000000 for executing \
             and reading, which is crash.exe"
        );
    }
}
