//! Threads, objects, waits and the NT system calls.
//!
//! Everything a program does goes through `Kernel::run`: it gives each
//! ready thread a slice of instructions in turn, and a system call either
//! answers at once or leaves the thread waiting. The kernel therefore has
//! one stack and no context switches of its own.
//!
//! - `names`: named objects, and what they tell about themselves.
//! - `console`: the console's input.
//! - `dll`: the DLL a program imports from.
//! - `file`: the file system.
//! - `gui`: drawing, for programs with windows.
//! - `section`: sections and their views.
//! - `info`: the program's parameters and the information classes.
//!
//! Service numbers are the pinned build's (`kernel/src/nt/syscalls.rs`,
//! `user/ntrt`). What is not implemented is said once per service
//! (`gap:`) and counted in the program's last line.

macro_rules! log {
    ($k:expr, $($arg:tt)*) => {
        // The console's writes do not fail.
        let _ = write!(Log(&mut *$k.platform), "micro: {}\r\n", format_args!($($arg)*));
    };
}

mod apc;
mod audit;
mod console;
mod context;
mod dll;
mod exception;
mod file;
#[cfg_attr(not(feature = "graphics"), path = "kernel/no_gui.rs")]
mod gui;
mod info;
mod names;
mod ntdll;
mod section;
mod sync;

use crate::gfx::TilePage;
use crate::jit;
use crate::linux::{self, Program};
use crate::mem::{self, GUARD, MEM_COMMIT, MEM_RESERVE, PAGE, Page, Space};
use crate::pe::{Image, u16_at, u32_at, u64_at};
use crate::store::Store;
use crate::vt::Screen;
use core::fmt::{self, Write};
use core::num::NonZeroU32;
pub use dll::{Dll, KERNEL32};
use x64emu::cpu::{RAX, RCX, RDX, RSP};
use x64emu::{Bus, Cpu, Decoded, Exit, Local, MemFault};

pub mod status {
    pub const STATUS_SUCCESS: u32 = 0;
    pub const STATUS_ABANDONED_WAIT_0: u32 = 0x80;
    pub const STATUS_USER_APC: u32 = 0xc0;
    pub const STATUS_TIMEOUT: u32 = 0x102;
    pub const STATUS_PENDING: u32 = 0x103;
    pub const STATUS_OBJECT_NAME_EXISTS: u32 = 0x4000_0000;
    pub const STATUS_IMAGE_NOT_AT_BASE: u32 = 0x4000_0003;
    pub const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: u32 = 0x4000_000e;
    pub const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x8000_0001;
    pub const STATUS_BREAKPOINT: u32 = 0x8000_0003;
    pub const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
    pub const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
    pub const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
    pub const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
    pub const STATUS_INVALID_INFO_CLASS: u32 = 0xc000_0003;
    pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
    pub const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
    pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
    pub const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
    pub const STATUS_NO_SUCH_FILE: u32 = 0xc000_000f;
    pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
    pub const STATUS_END_OF_FILE: u32 = 0xc000_0011;
    pub const STATUS_NO_MEMORY: u32 = 0xc000_0017;
    pub const STATUS_CONFLICTING_ADDRESSES: u32 = 0xc000_0018;
    pub const STATUS_NOT_MAPPED_VIEW: u32 = 0xc000_0019;
    pub const STATUS_UNABLE_TO_FREE_VM: u32 = 0xc000_001a;
    pub const STATUS_UNABLE_TO_DELETE_SECTION: u32 = 0xc000_001b;
    pub const STATUS_INVALID_SYSTEM_SERVICE: u32 = 0xc000_001c;
    pub const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xc000_001d;
    pub const STATUS_INVALID_VIEW_SIZE: u32 = 0xc000_001f;
    pub const STATUS_INVALID_FILE_FOR_SECTION: u32 = 0xc000_0020;
    pub const STATUS_ALREADY_COMMITTED: u32 = 0xc000_0021;
    pub const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
    pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
    pub const STATUS_NOT_COMMITTED: u32 = 0xc000_002d;
    pub const STATUS_INVALID_PARAMETER_MIX: u32 = 0xc000_0030;
    pub const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
    pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
    pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
    pub const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xc000_003a;
    pub const STATUS_OBJECT_PATH_SYNTAX_BAD: u32 = 0xc000_003b;
    pub const STATUS_SECTION_TOO_BIG: u32 = 0xc000_0040;
    pub const STATUS_SHARING_VIOLATION: u32 = 0xc000_0043;
    pub const STATUS_INVALID_PAGE_PROTECTION: u32 = 0xc000_0045;
    pub const STATUS_MUTANT_NOT_OWNED: u32 = 0xc000_0046;
    pub const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u32 = 0xc000_0047;
    pub const STATUS_SUSPEND_COUNT_EXCEEDED: u32 = 0xc000_004a;
    pub const STATUS_THREAD_IS_TERMINATING: u32 = 0xc000_004b;
    pub const STATUS_SECTION_PROTECTION: u32 = 0xc000_004e;
    pub const STATUS_EAS_NOT_SUPPORTED: u32 = 0xc000_004f;
    pub const STATUS_DELETE_PENDING: u32 = 0xc000_0056;
    pub const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;
    pub const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;
    pub const STATUS_DISK_FULL: u32 = 0xc000_007f;
    pub const STATUS_FLOAT_DENORMAL_OPERAND: u32 = 0xc000_008d;
    pub const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xc000_008e;
    pub const STATUS_FLOAT_INEXACT_RESULT: u32 = 0xc000_008f;
    pub const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xc000_0090;
    pub const STATUS_FLOAT_OVERFLOW: u32 = 0xc000_0091;
    pub const STATUS_FLOAT_STACK_CHECK: u32 = 0xc000_0092;
    pub const STATUS_FLOAT_UNDERFLOW: u32 = 0xc000_0093;
    pub const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xc000_0094;
    pub const STATUS_FILE_INVALID: u32 = 0xc000_0098;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
    pub const STATUS_FREE_VM_NOT_AT_BASE: u32 = 0xc000_009f;
    pub const STATUS_MEMORY_NOT_ALLOCATED: u32 = 0xc000_00a0;
    pub const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xc000_00ba;
    pub const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
    pub const STATUS_INVALID_PARAMETER_1: u32 = 0xc000_00ef;
    pub const STATUS_INVALID_PARAMETER_2: u32 = 0xc000_00f0;
    pub const STATUS_INVALID_PARAMETER_3: u32 = 0xc000_00f1;
    pub const STATUS_INVALID_PARAMETER_4: u32 = 0xc000_00f2;
    pub const STATUS_INVALID_PARAMETER_5: u32 = 0xc000_00f3;
    pub const STATUS_INVALID_PARAMETER_6: u32 = 0xc000_00f4;
    pub const STATUS_STACK_OVERFLOW: u32 = 0xc000_00fd;
    pub const STATUS_DIRECTORY_NOT_EMPTY: u32 = 0xc000_0101;
    pub const STATUS_NOT_A_DIRECTORY: u32 = 0xc000_0103;
    pub const STATUS_NAME_TOO_LONG: u32 = 0xc000_0106;
    pub const STATUS_MAPPED_FILE_SIZE_ZERO: u32 = 0xc000_011e;
    pub const STATUS_CANNOT_DELETE: u32 = 0xc000_0121;
    pub const STATUS_COMMITMENT_LIMIT: u32 = 0xc000_012d;
    pub const STATUS_INVALID_IMAGE_NOT_MZ: u32 = 0xc000_012f;
    pub const STATUS_DLL_NOT_FOUND: u32 = 0xc000_0135;
    pub const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xc000_0139;
    pub const STATUS_INVALID_ADDRESS: u32 = 0xc000_0141;
    pub const STATUS_MAPPED_ALIGNMENT: u32 = 0xc000_0220;
    pub const STATUS_USER_MAPPED_FILE: u32 = 0xc000_0243;
    pub const STATUS_FLOAT_MULTIPLE_TRAPS: u32 = 0xc000_02b5;
    pub const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xc000_0409;
    /// gala micro's own ends (0xe: a customer's error code): every thread
    /// waits for ever; the instruction limit (tests).
    pub const DEADLOCK: u32 = 0xe000_0001;
    pub const LIMIT: u32 = 0xe000_0002;
    /// The board ended the program (`Platform::stopped`).
    pub const STOPPED: u32 = 0xe000_0003;
}
use status::*;

/// The board under the kernel.
pub trait Platform {
    /// Time since the start, in 100 ns; it never goes back.
    fn now(&mut self) -> u64;
    /// The console.
    fn write(&mut self, bytes: &[u8]);
    /// The kernel's own lines, in pieces: on the console too, unless the
    /// board has another place for them.
    fn log(&mut self, bytes: &[u8]) {
        self.write(bytes);
    }
    /// Nothing to run until then (None: ever). It may return early.
    ///
    /// While a program waits for input (`awaited`) it must also return
    /// when some has come.
    fn idle(&mut self, until: Option<u64>);
    /// What was typed on the console since the last call, as much as fits:
    /// how many bytes. It never waits.
    fn read(&mut self, _buf: &mut [u8]) -> usize {
        0
    }
    /// The same, asked while the program works and does not look: only what
    /// a person did. For the pointer, which moves at once (`pointer`).
    fn read_ahead(&mut self, _buf: &mut [u8]) -> usize {
        0
    }
    /// A program starts to wait for the console's input.
    fn awaited(&mut self) {}
    /// The program is to end now, whatever it does. Asked often: it must
    /// be cheap.
    fn stopped(&mut self) -> bool {
        false
    }
    /// A terminal is there that answers programs' questions by itself (what
    /// it is, where the cursor stands).
    fn answers(&mut self) -> bool {
        false
    }
    /// The program holds `used` of its `total` pages of RAM. Said often,
    /// changed or not: it must be cheap.
    fn memory(&mut self, _program: &str, _used: usize, _total: usize) {}
    /// What the board has to tell the person now, for the status bar, in
    /// ASCII: its length in `text` (0: nothing any more), or None if it is
    /// what `seen` stands for. `idle` returns early when it changes.
    fn notice(&mut self, _seen: &mut u32, _text: &mut [u8]) -> Option<usize> {
        None
    }
    /// The monitor's memory, for a program with a window.
    fn screen(&mut self) -> Option<&'static Screen> {
        None
    }
    /// Makes a page of the pool, the last there is, one of the picture's
    /// tiles, which the monitor's side reads until `untile`.
    fn tiles<'a>(&mut self, _page: &'a mut Page) -> Option<&'a TilePage> {
        None
    }
    /// The picture is over: when this comes back, nothing reads the pages
    /// `tiles` was given.
    fn untile(&mut self) {}
    /// The status bar's text, for a monitor that shows a picture. False:
    /// it goes on the terminal.
    fn status(&mut self, _text: &str) -> bool {
        false
    }
}

/// How a program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub status: u32,
    pub instructions: u64,
    pub syscalls: u64,
    /// The most pages of RAM it held at once.
    pub pages: usize,
    /// Calls and arguments gala micro does not implement.
    pub gaps: u32,
}

const MAX_THREADS: usize = 8;
const MAX_OBJECTS: usize = 32;
const MAX_HANDLES: usize = 48;
/// Windows allows 64 (MAXIMUM_WAIT_OBJECTS).
/// NtCurrentThread().
const CURRENT_THREAD: u64 = u64::MAX - 1;
const MAX_WAIT: usize = 8;
/// Instructions a thread runs before the next one's turn.
const SLICE: u64 = 2000;

/// The most one NtWriteFile writes: memory that takes no RAM can be large,
/// and the call would not come back for hours.
const MAX_WRITE: u64 = 0x10_0000;

const PID: u64 = 4;
const BUILD: u32 = 26100;
/// The board has no clock that knows the date: it starts at 2026-01-01
/// 00:00 UTC (100 ns since 1601).
const EPOCH: u64 = 134_116_992_000_000_000;
/// TEB, PEB and the process parameters: the first two pages below
/// KUSER_SHARED_DATA's neighbourhood.
const PEB: u64 = 0x7ffd_0000;
const PARAMS: u64 = PEB + 0x800;
const TEB_SIZE: u64 = 0x2000;

const EVENT_QUERY: u32 = 1;
const EVENT_MODIFY: u32 = 2;
const SYNCHRONIZE: u32 = 0x10_0000;

#[derive(Clone, Copy)]
enum Body {
    Free,
    Console,
    Event {
        auto: bool,
        signaled: bool,
    },
    /// `period` in 100 ns, 0: once.
    Timer {
        auto: bool,
        signaled: bool,
        due: Option<Moment>,
        period: Moment,
    },
    Thread {
        tid: u32,
        exit: Option<u32>,
        life: Life,
    },
    /// An open file of `file`'s table.
    File(u8),
    Section(section::Section),
    /// A directory of the object namespace (`names`).
    Directory(u8),
    /// The slot of the thread that owns it, and how many times it does.
    Mutant {
        owner: Option<u8>,
        count: u32,
        abandoned: bool,
    },
    Semaphore {
        count: i32,
        maximum: i32,
    },
}

/// What a thread's object still tells after its end; times since the start.
#[derive(Clone, Copy, Default)]
struct Life {
    start: Moment,
    created: Moment,
    ended: Moment,
    ran: Moment,
}

/// A time since the start, or a length of time, as the many objects keep
/// it: 48 bits, which are 325 days, and later is as late as that. (And where
/// a thread starts: every address of a program's fits.)
#[derive(Clone, Copy, Default)]
struct Moment([u16; 3]);

impl From<u64> for Moment {
    fn from(t: u64) -> Self {
        let t = t.min((1 << 48) - 1);
        Moment([t as u16, (t >> 16) as u16, (t >> 32) as u16])
    }
}

impl From<Moment> for u64 {
    fn from(Moment(t): Moment) -> Self {
        t.iter().rfold(0, |all, &part| all << 16 | u64::from(part))
    }
}

#[derive(Clone, Copy)]
struct Object {
    /// Handles, waits and, for a running thread's object, the thread.
    refs: u8,
    body: Body,
}

/// What it opens and with which access, in one word: the object's number
/// and 1 above the 25 bits of an access (`names::granted`).
#[derive(Clone, Copy)]
struct Handle(NonZeroU32);

impl Handle {
    const ACCESS: u32 = 0x01ff_ffff;

    fn new(object: u8, access: u32) -> Self {
        let object = (u32::from(object) + 1) << Self::ACCESS.count_ones();
        // Never zero: `object` is not, and has at most 7 bits.
        Handle(NonZeroU32::MIN.saturating_add((object | access & Self::ACCESS) - 1))
    }

    fn object(self) -> u8 {
        (self.0.get() >> Self::ACCESS.count_ones()) as u8 - 1
    }

    fn access(self) -> u32 {
        self.0.get() & Self::ACCESS
    }
}

#[derive(Clone, Copy)]
struct Wait {
    objects: [u8; MAX_WAIT],
    count: usize,
    all: bool,
    /// A user APC ends it.
    alertable: bool,
    /// What the end of its time means: STATUS_TIMEOUT, or success for a
    /// delay.
    late: u32,
    until: Option<u64>,
}

struct Thread {
    cpu: Cpu,
    object: u8,
    tid: u32,
    teb: u64,
    /// Its stack as the guard page moves down: the lowest committed
    /// address, and the reservation's end.
    stack_limit: u64,
    stack_bottom: u64,
    suspended: u32,
    /// Its priority, and its base's distance from the process's.
    priority: u8,
    increment: i8,
    wait: Option<Wait>,
    /// After the wait its system call is made again.
    again: bool,
}

/// The interpreter's memory: the program's space and the clock.
pub(crate) struct Memory<'k, 'a, P> {
    pub space: &'k mut Space<'a>,
    pub platform: &'k mut P,
}

impl<P: Platform> Bus for Memory<'_, '_, P> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.space.read(addr, buf)
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.space.write(addr, data)
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        self.space.fetch(addr, buf)
    }
    /// One thread runs at a time and only between instructions does
    /// another get its turn, so read and write are one step.
    fn cmpxchg(&mut self, addr: u64, size: u8, old: u128, new: u128) -> Result<u128, MemFault> {
        let size = usize::from(size).min(16);
        let mut found = [0u8; 16];
        self.space.read(addr, &mut found[..size])?;
        let found = u128::from_le_bytes(found);
        // The processor writes either way, and faults either way.
        let value = if found == old { new } else { found };
        self.space.write(addr, &value.to_le_bytes()[..size])?;
        Ok(found)
    }
    fn rdtsc(&mut self) -> u64 {
        self.platform.now()
    }
    fn copy(&mut self, to: u64, from: u64, len: usize, unit: usize) -> usize {
        self.space.copy(to, from, len, unit)
    }
    fn fill(&mut self, to: u64, unit: &[u8], len: usize) -> usize {
        self.space.fill(to, unit, len)
    }
}

/// One processor, and `Space` tells its cache of every write to a page that
/// can be executed and of every change of such a page's protection.
impl<P: Platform> Local for Memory<'_, '_, P> {
    #[inline(always)]
    fn at<const N: usize>(&mut self, addr: u64) -> Option<&[u8; N]> {
        self.space.at(addr)
    }
    #[inline(always)]
    fn at_mut<const N: usize>(&mut self, addr: u64) -> Option<&mut [u8; N]> {
        self.space.at_mut(addr)
    }
    fn code(&mut self, rip: u64) -> Option<&[u8; x64emu::fast::CODE]> {
        self.space.code(rip)
    }
    #[inline(always)]
    fn cached(&self, rip: u64) -> Option<&Decoded> {
        self.space.cached(rip)
    }
    fn keep(&mut self, _rip: u64, decoded: Decoded) {
        self.space.keep(decoded);
    }
}

/// The console as `core::fmt` writes it.
pub(crate) struct Log<'k, P>(pub &'k mut P);

impl<P: Platform> Write for Log<'_, P> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.log(s.as_bytes());
        Ok(())
    }
}

/// Why a program does not start: its exit status, and in words.
struct Refusal(u32, &'static str);

impl From<&'static str> for Refusal {
    fn from(why: &'static str) -> Self {
        Refusal(STATUS_INVALID_IMAGE_FORMAT, why)
    }
}

/// What a system call leaves behind.
enum Answer {
    Status(u32),
    /// The thread waits (its status comes later), or is gone.
    Nothing,
}

type Call<T> = Result<T, u32>;

impl From<Call<()>> for Answer {
    fn from(r: Call<()>) -> Self {
        Answer::Status(r.err().unwrap_or(STATUS_SUCCESS))
    }
}

pub struct Kernel<'a, P> {
    space: Space<'a>,
    platform: &'a mut P,
    name: &'a str,
    threads: [Option<Thread>; MAX_THREADS],
    /// Whose turn it is.
    current: usize,
    objects: [Object; MAX_OBJECTS],
    handles: [Option<Handle>; MAX_HANDLES],
    ntdll: Option<ntdll::Ntdll<'a>>,
    #[cfg(feature = "graphics")]
    gui: gui::Gui<'a>,
    apcs: apc::Queue,
    next_tid: u32,
    instructions: u64,
    syscalls: u64,
    gaps: u32,
    /// Services already reported as gaps.
    reported: [u32; 16],
    names: names::Names,
    files: file::Files,
    disk: &'a [(&'a str, &'a [u8])],
    dll: Option<Dll<'a>>,
    dll_store: u8,
    typed: console::Typed,
    args: &'a str,
    limit: u64,
    /// The process's end, once decided.
    exit: Option<u32>,
}

impl<'a, P: Platform> Kernel<'a, P> {
    /// Not inlined: the caller's frame then holds one kernel (16 KB), not
    /// a second one in the making for as long as the program runs. The parts
    /// are constants, which are copied to their places from flash: made
    /// here, each would first take its size of the stack again.
    #[inline(never)]
    pub fn new(frames: &'a mut [Page], platform: &'a mut P) -> Self {
        let mut kernel = Kernel {
            space: const { Space::new(&mut []) },
            platform,
            name: "",
            threads: const { [const { None }; MAX_THREADS] },
            current: 0,
            objects: const { [Object { refs: 0, body: Body::Free }; MAX_OBJECTS] },
            handles: const { [None; MAX_HANDLES] },
            ntdll: None,
            #[cfg(feature = "graphics")]
            gui: const { gui::Gui::NONE },
            apcs: const { apc::Queue::new() },
            next_tid: 8,
            instructions: 0,
            syscalls: 0,
            gaps: 0,
            reported: [0; 16],
            names: const { names::Names::NONE },
            files: const { file::Files::EMPTY },
            disk: &[],
            dll: None,
            dll_store: 0,
            typed: console::Typed::NONE,
            args: "",
            limit: u64::MAX,
            exit: None,
        };
        kernel.space.frames = frames;
        kernel
    }

    /// Ends the program after so many instructions.
    pub fn limit(mut self, instructions: u64) -> Self {
        self.limit = instructions;
        self
    }

    /// What runs its code (without: the interpreter alone, which decodes
    /// each instruction every time).
    pub fn code(&mut self, code: jit::Code<'a>) -> &mut Self {
        self.space.code_with(code);
        self
    }

    /// What follows the program's name on its command line.
    pub fn args(&mut self, args: &'a str) -> &mut Self {
        self.args = args;
        self
    }

    /// Files on drive C: ("dir\\name" and contents). They stay where they
    /// are (flash): the pages a program writes are copies in its memory.
    pub fn files(&mut self, files: &'a [(&'a str, &'a [u8])]) -> &mut Self {
        self.disk = files;
        self
    }

    /// Runs the program in `file` to its end, once: a kernel is one
    /// program's. (By reference: it is too big to move about a board's
    /// stack.)
    pub fn run(&mut self, name: &'a str, file: &'a [u8]) -> Outcome {
        if file.starts_with(b"\x7fELF") {
            return self.run_linux(name, file);
        }
        self.name = name;
        self.begin_gui();
        let start = self.platform.now();
        let status = match self.start(file) {
            Ok(()) => self.schedule(),
            Err(Refusal(status, why)) => {
                log!(self, "{name}: not started: {why}");
                status
            }
        };
        let ms = (self.platform.now() - start) / 10_000;
        let pages = self.pages().1;
        let picture = pages - self.space.frames();
        self.end_gui();
        let out = Outcome {
            status,
            instructions: self.instructions,
            syscalls: self.syscalls,
            pages: self.space.peak + picture,
            gaps: self.gaps,
        };
        log!(
            self,
            "{name}: exit {status:#x}; {} instructions, {} system calls, {ms} ms, {} of {} pages, {} gaps, {} decoded",
            out.instructions,
            out.syscalls,
            out.pages,
            pages,
            out.gaps,
            self.space.decoded
        );
        if let Some((jit, _)) = self.space.jit() {
            let _ = write!(Log(self.platform), "micro: {name}: {}\r\n", jit::Report(jit));
        }
        out
    }

    /// A Linux program by itself, without files: `linux::run` has more to
    /// offer. Not inlined: its store would be in `run`'s frame.
    #[inline(never)]
    fn run_linux(&mut self, name: &'a str, file: &'a [u8]) -> Outcome {
        let program = Program { limit: self.limit, ..Program::new(name, file) };
        linux::run_in(&mut self.space, self.platform, &mut Store::<0>::new(), &program)
    }

    // --- Start -----------------------------------------------------------

    /// Not inlined: its frame ends before the program runs.
    #[inline(never)]
    fn start(&mut self, file: &'a [u8]) -> Result<(), Refusal> {
        const FULL: &str = "no memory for its process";
        let mut image = Image::parse(file)?;
        self.mount(file)?;
        const BAD: &str = "its image does not fit the address space";
        image.base = self.space.load(file::PROGRAM).map_err(|_| BAD)?.base;
        self.load_ntdll()?;
        let console = self.new_object(Body::Console).ok_or(FULL)?;
        let stdout = self.new_handle(console, 0x12_019f).ok_or(FULL)?;
        let stdin = self.input_handle(console);
        self.parameters(&image, [stdin, stdout])?;
        let first = self.bind(&image)?;

        // The first thread: a stack of the size the program asks for, two
        // pages of it committed above a guard page.
        let reserve = image.stack_reserve.clamp(0x1_0000, 0x1000_0000);
        let page = PAGE as u64;
        let mut allocate = |base, size, kind, protect| {
            self.space.allocate(base, size, kind, protect).map_err(|_| FULL)
        };
        let (bottom, size) = allocate(0, reserve, MEM_RESERVE, 4)?;
        let top = bottom + size;
        let limit = top - 2 * page;
        allocate(limit, 2 * page, MEM_COMMIT, 4)?;
        allocate(limit - page, page, MEM_COMMIT, 4 | u32::from(GUARD))?;
        let entry = image.base + u64::from(image.entry);
        let begin = |cpu: &mut Cpu| {
            cpu.rip = entry;
            cpu.gpr[RSP] = top - 0x28;
            cpu.gpr[RCX] = PEB;
            cpu.gpr[RAX] = entry;
            if let Some(first) = first {
                // BaseThreadInitThunk(0, entry, PEB).
                (cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[8]) = (0, entry, PEB);
                cpu.rip = first;
            }
        };
        let life = Life::default();
        let object = self.new_object(Body::Thread { tid: 0, exit: None, life }).ok_or(FULL)?;
        self.new_thread(&begin, object, [top, limit, bottom], 0).map_err(|_| {
            self.release(object);
            FULL
        })?;
        let teb = self.threads[0].as_ref().map_or(0, |t| t.teb);
        self.thread_locals(&image, teb).map_err(|_| "its thread-local variables")?;
        Ok(self.start_in_ntdll(0).ok_or(FULL)?)
    }

    /// A thread in a free slot with its TEB: its id. `begin` gives its
    /// processor, in its place, the registers it starts with: one handed
    /// over would be on the stack of every caller (0.7 KB).
    #[inline(never)]
    fn new_thread(
        &mut self,
        begin: &dyn Fn(&mut Cpu),
        object: u8,
        [top, limit, bottom]: [u64; 3],
        suspended: u32,
    ) -> Call<u32> {
        let slot = self.threads.iter().position(Option::is_none);
        let slot = slot.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let (teb, _) = self.space.allocate(0, TEB_SIZE, MEM_RESERVE | MEM_COMMIT, 4)?;
        let tid = self.next_tid;
        let fields = [
            (0x08, top),
            (0x10, limit),
            (0x30, teb),
            (0x40, PID),
            (0x48, u64::from(tid)),
            (0x60, PEB),
            (0x1478, bottom), // DeallocationStack
        ];
        for (at, value) in fields {
            if self.space.write(teb + at, &value.to_le_bytes()).is_err() {
                // Out of frames: the program ends with that.
                return Err(STATUS_NO_MEMORY);
            }
        }
        self.next_tid += 4;
        let thread = self.threads[slot].insert(Thread {
            cpu: Cpu::default(),
            object,
            tid,
            teb,
            stack_limit: limit,
            stack_bottom: bottom,
            suspended,
            priority: 8,
            increment: 0,
            wait: None,
            again: false,
        });
        begin(&mut thread.cpu);
        thread.cpu.gs_base = teb;
        thread.cpu.x87.fcw = 0x27f; // Windows' default: 53-bit precision
        // Its start address is in RAX (what NtCreateThread's callers give
        // RtlUserThreadStart).
        let start = thread.cpu.gpr[RAX];
        let life = Life { start: start.into(), created: self.space.now.into(), ..Life::default() };
        self.objects[usize::from(object)].body = Body::Thread { tid, exit: None, life };
        Ok(tid)
    }

    /// Who has the RAM, for the log.
    fn say_memory(&mut self) {
        let _ = self.space.say_holders(self.name, &mut Log(self.platform));
        #[cfg(feature = "graphics")]
        if let held @ 1.. = self.pages().0 - self.space.used() {
            log!(self, "{}: {held} pages: its picture", self.name);
        }
    }

    // --- The scheduler -----------------------------------------------------

    fn schedule(&mut self) -> u32 {
        let mut last = 0;
        loop {
            if let Some(status) = self.exit {
                return status;
            }
            if self.space.out_of_memory {
                log!(
                    self,
                    "{}: out of memory: all {} pages in use",
                    self.name,
                    self.space.frames()
                );
                self.say_memory();
                return STATUS_COMMITMENT_LIMIT;
            }
            if self.instructions >= self.limit {
                return LIMIT;
            }
            if self.platform.stopped() {
                return STOPPED;
            }
            let next_time = self.expire();
            let next_time = self.until_closed(next_time);
            let awaited = self.console_awaited();
            if awaited {
                self.poll_console();
            }
            self.look_ahead();
            let (used, pages) = self.pages();
            self.platform.memory(self.name, used, pages);
            let ready = (1..=MAX_THREADS).map(|n| (last + n) % MAX_THREADS).find(|&i| {
                self.threads[i].as_ref().is_some_and(|t| t.suspended == 0 && t.wait.is_none())
            });
            if let Some(i) = ready {
                last = i;
                self.turn(i);
                debug_assert_eq!(self.consistent(), Ok(()));
            } else if awaited || next_time.is_some() {
                self.platform.idle(next_time);
            } else {
                log!(self, "{}: every thread waits for ever", self.name);
                return DEADLOCK;
            }
        }
    }

    /// Ends the waits and fires the timers whose time has come: when the
    /// next one does.
    fn expire(&mut self) -> Option<u64> {
        let now = self.platform.now();
        self.space.now = now;
        let mut next: Option<u64> = None;
        let mut soonest = |t: u64| next = Some(next.map_or(t, |n| n.min(t)));
        for i in 0..MAX_OBJECTS {
            if let Body::Timer { signaled, due: Some(at), period, .. } = &mut self.objects[i].body {
                let (at, period) = (u64::from(*at), u64::from(*period));
                if at <= now {
                    *signaled = true;
                    let again = (period != 0).then(|| at + ((now - at) / period + 1) * period);
                    if let Body::Timer { due, .. } = &mut self.objects[i].body {
                        *due = again.map(Moment::from);
                    }
                    again.into_iter().for_each(&mut soonest);
                    self.signaled(i as u8);
                    self.timer_fired(i as u8);
                } else {
                    soonest(at);
                }
            }
        }
        for i in 0..MAX_THREADS {
            let Some(w) = self.threads[i].as_ref().and_then(|t| t.wait) else { continue };
            match w.until {
                Some(t) if t <= now => self.end_wait(i, w.late),
                Some(t) => soonest(t),
                None => {}
            }
        }
        next
    }

    /// Thread `i` runs until its slice, a system call or a fault ends it.
    fn turn(&mut self, i: usize) {
        self.current = i;
        self.special_apc(i);
        let Some(thread) = &mut self.threads[i] else { return };
        let (before, object) = (thread.cpu.stats.retired, usize::from(thread.object));
        let begun = self.space.now;
        let mut memory = Memory { space: &mut self.space, platform: &mut *self.platform };
        let exit = jit::run(&mut thread.cpu, &mut memory, SLICE);
        self.instructions += thread.cpu.stats.retired - before;
        self.space.now = self.platform.now();
        if let Body::Thread { life, .. } = &mut self.objects[object].body {
            let ran = u64::from(life.ran) + self.space.now.saturating_sub(begun);
            life.ran = ran.into();
        }
        match exit {
            Exit::Budget => {}
            Exit::Syscall => {
                self.syscalls += 1;
                if let Answer::Status(status) = self.system_call(i)
                    && let Some(t) = &mut self.threads[i]
                {
                    t.cpu.gpr[RAX] = status.into();
                }
            }
            Exit::Exception { vector, error, cr2 } => self.exception(i, vector, error, cr2),
            Exit::Unimplemented { bytes, len } => {
                self.gaps += 1;
                let bytes = &bytes[..usize::from(len).min(15)];
                log!(self, "gap: an instruction not implemented: {bytes:02x?}");
                self.raise(i, STATUS_ILLEGAL_INSTRUCTION, &[], None);
            }
        }
    }

    /// The guard page at `addr` was its stack's: the next page below
    /// becomes the guard. The last page above the reservation's bottom has
    /// no guard below it: it is for the handler of the stack overflow that
    /// is raised. Err: what to raise.
    fn grow_stack(&mut self, i: usize, addr: u64) -> Call<()> {
        let page = addr >> 12 << 12;
        let Some(t) = &mut self.threads[i] else { return Err(STATUS_GUARD_PAGE_VIOLATION) };
        if page + PAGE as u64 != t.stack_limit {
            return Err(STATUS_GUARD_PAGE_VIOLATION);
        }
        t.stack_limit = page;
        let (teb, bottom) = (t.teb, t.stack_bottom);
        let below = page.saturating_sub(PAGE as u64);
        if below > bottom {
            let guard = 4 | u32::from(GUARD);
            let grown = self.space.allocate(below, PAGE as u64, MEM_COMMIT, guard);
            grown.map_err(|_| STATUS_STACK_OVERFLOW)?;
        }
        // Not `put`, which would come back here for a guard page.
        let told = self.space.write(teb + 0x10, &page.to_le_bytes());
        told.map_err(|_| STATUS_GUARD_PAGE_VIOLATION)?;
        if below > bottom {
            return Ok(());
        }
        // One page is all its handler has: said here, since a handler that
        // needs more ends the program with an access violation.
        log!(self, "{}: stack overflow at {addr:#x} (stack from {bottom:#x})", self.name);
        Err(STATUS_STACK_OVERFLOW)
    }

    /// An exception no handler can take (no ntdll, or no room on the stack
    /// for its frame): the program ends, and the log says where.
    fn fatal(&mut self, i: usize, status: u32, addr: Option<u64>) {
        if let Some(t) = &self.threads[i] {
            let (rip, rsp, tid) = (t.cpu.rip, t.cpu.gpr[RSP], t.tid);
            log!(
                self,
                "{}: exception {status:#x} at {rip:#x}, address {:#x}, rsp {rsp:#x}, thread {tid}",
                self.name,
                addr.unwrap_or(0)
            );
        }
        self.exit = Some(status);
    }

    /// What is always true between two turns (debug builds): every
    /// reference counted, none kept by nobody, and no thread waiting for
    /// what has happened already.
    fn consistent(&self) -> Result<(), &'static str> {
        self.space.consistent()?;
        self.stores_consistent()?;
        let threads = || self.threads.iter().flatten();
        for (n, o) in self.objects.iter().enumerate() {
            let here = |&&i: &&u8| usize::from(i) == n;
            let waits = threads().filter_map(|t| t.wait.as_ref());
            let refs =
                self.handles.iter().flatten().filter(|h| usize::from(h.object()) == n).count()
                    + threads().map(|t| &t.object).filter(here).count()
                    + waits.flat_map(|w| &w.objects[..w.count]).filter(here).count();
            if usize::from(o.refs) != refs {
                return Err("an object's references are miscounted");
            }
            if (refs == 0) != matches!(o.body, Body::Free) {
                return Err("an object without a body or a free one with one");
            }
            let running = threads().any(|t| usize::from(t.object) == n);
            if let Body::Thread { exit, .. } = o.body
                && exit.is_none() != running
            {
                return Err("a thread's object does not say whether it runs");
            }
        }
        self.apcs.consistent(|i| self.threads[i].is_some(), |o| self.is_timer(o))?;
        if self.names.objects().any(|o| !self.has_handle(o)) {
            return Err("a name without a handle to its object");
        }
        for (i, t) in self.threads.iter().enumerate() {
            let Some(w) = t.as_ref().and_then(|t| t.wait.as_ref()).filter(|w| w.count > 0) else {
                continue;
            };
            let mut objects = w.objects[..w.count].iter();
            let over = if w.all {
                objects.all(|&o| self.is_signaled(o, i))
            } else {
                objects.any(|&o| self.is_signaled(o, i))
            };
            if over {
                return Err("a thread waits for what has happened");
            }
        }
        Ok(())
    }

    // --- Objects and handles -------------------------------------------------

    fn new_object(&mut self, body: Body) -> Option<u8> {
        let i = self.objects.iter().position(|o| o.refs == 0)?;
        self.objects[i] = Object { refs: 1, body };
        Some(i as u8)
    }

    fn release(&mut self, object: u8) {
        let o = &mut self.objects[usize::from(object)];
        o.refs = o.refs.saturating_sub(1);
        if o.refs == 0 {
            match core::mem::replace(&mut o.body, Body::Free) {
                Body::File(open) => self.close_file(open),
                Body::Section(s) => self.space.let_go(s.store, s.hold()),
                _ => {}
            }
            self.apcs.forget_timer(object);
        }
    }

    /// A handle that takes over the caller's reference.
    fn new_handle(&mut self, object: u8, access: u32) -> Option<u64> {
        let i = self.handles.iter().position(Option::is_none)?;
        self.handles[i] = Some(Handle::new(object, access));
        Some((i as u64 + 1) * 4)
    }

    fn handle(&self, handle: u64) -> Call<Handle> {
        let i = (handle as usize / 4).checked_sub(1).filter(|_| handle < 0x1_0000);
        i.and_then(|i| self.handles.get(i).copied().flatten()).ok_or(STATUS_INVALID_HANDLE)
    }

    fn body(&self, handle: u64, access: u32) -> Call<(u8, Body)> {
        let h = self.handle(handle)?;
        if h.access() & access != access {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok((h.object(), self.objects[usize::from(h.object())].body))
    }

    fn give(&mut self, out: u64, object: u8, access: u32) -> Call<()> {
        let Some(h) = self.new_handle(object, access) else {
            self.release(object);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let written = self.put(out, &h.to_le_bytes());
        if written.is_err() {
            self.close(h)?;
        }
        written
    }

    fn close(&mut self, handle: u64) -> Call<()> {
        let h = self.handle(handle)?;
        self.handles[handle as usize / 4 - 1] = None;
        if !self.has_handle(h.object()) {
            self.names.forget(h.object());
        }
        self.release(h.object());
        Ok(())
    }

    fn gap(&mut self, what: &str) {
        self.gaps += 1;
        log!(self, "gap: {what}");
    }

    // --- Waits -----------------------------------------------------------------

    /// For thread `i`: a mutant is to its owner, too.
    fn is_signaled(&self, object: u8, i: usize) -> bool {
        match self.objects[usize::from(object)].body {
            Body::Event { signaled, .. } | Body::Timer { signaled, .. } => signaled,
            Body::Thread { exit, .. } => exit.is_some(),
            Body::File(open) => self.files.is_signaled(open),
            Body::Mutant { owner, .. } => owner.is_none_or(|o| usize::from(o) == i),
            Body::Semaphore { count, .. } => count > 0,
            Body::Console => self.has_input(),
            Body::Section(_) | Body::Directory(_) | Body::Free => false,
        }
    }

    /// The status of thread `i`'s wait if it is over, having taken what it
    /// waited for.
    fn satisfy(&mut self, i: usize, w: &Wait) -> Option<u32> {
        let objects = &w.objects[..w.count];
        let (first, taken) = if w.all {
            if w.count == 0 || !objects.iter().all(|&o| self.is_signaled(o, i)) {
                return None;
            }
            (0, objects)
        } else {
            let n = objects.iter().position(|&o| self.is_signaled(o, i))?;
            (n as u32, &objects[n..=n])
        };
        let mut abandoned = false;
        for &o in taken {
            abandoned |= sync::take(&mut self.objects[usize::from(o)].body, i);
        }
        Some(if abandoned { STATUS_ABANDONED_WAIT_0 + first } else { first })
    }

    /// `object` was signaled: the threads waiting for it at this moment
    /// are released now, whatever happens to it before they run.
    fn signaled(&mut self, object: u8) {
        for i in 0..MAX_THREADS {
            let Some(w) = self.threads[i].as_ref().and_then(|t| t.wait) else { continue };
            if w.objects[..w.count].contains(&object)
                && let Some(status) = self.satisfy(i, &w)
            {
                self.end_wait(i, status);
            }
        }
    }

    fn end_wait(&mut self, i: usize, status: u32) {
        let Some(t) = &mut self.threads[i] else { return };
        let Some(w) = t.wait.take() else { return };
        if core::mem::take(&mut t.again) && status >> 30 == 0 {
            // Back to the `syscall` (two bytes), its number still in RAX.
            t.cpu.rip = t.cpu.rip.wrapping_sub(2);
        } else {
            t.cpu.gpr[RAX] = status.into();
        }
        for &o in &w.objects[..w.count] {
            self.release(o);
        }
    }

    /// An NT timeout at `at` (0: none) as a time of ours.
    fn deadline(&mut self, at: u64) -> Call<Option<u64>> {
        if at == 0 {
            return Ok(None);
        }
        let t = self.get_u64(at)?;
        Ok(Some(self.time_of(t as i64)))
    }

    /// Negative: from now; else a date.
    fn time_of(&self, t: i64) -> u64 {
        if t <= 0 {
            self.space.now.saturating_add(t.unsigned_abs())
        } else {
            t.unsigned_abs().saturating_sub(EPOCH)
        }
    }

    fn wait(
        &mut self,
        i: usize,
        handles: &[u64],
        all: bool,
        alertable: bool,
        timeout: u64,
    ) -> Call<Answer> {
        let until = self.deadline(timeout)?;
        let mut w = Wait {
            objects: [0; MAX_WAIT],
            count: handles.len(),
            all,
            alertable,
            late: STATUS_TIMEOUT,
            until,
        };
        for (slot, &h) in w.objects.iter_mut().zip(handles) {
            let object = if h == CURRENT_THREAD {
                self.threads[i].as_ref().map_or(0, |t| t.object)
            } else {
                let (object, body) = self.body(h, SYNCHRONIZE)?;
                if matches!(body, Body::Section(_) | Body::Directory(_)) {
                    return Err(STATUS_OBJECT_TYPE_MISMATCH);
                }
                object
            };
            *slot = object;
        }
        // One object twice would be taken twice.
        let objects = &w.objects[..w.count];
        if all && (1..w.count).any(|n| objects[..n].contains(&objects[n])) {
            return Err(STATUS_INVALID_PARAMETER_MIX);
        }
        if alertable && let Some(answer) = self.alerted(i) {
            return Ok(answer);
        }
        let input = self.is_for_input(&w);
        if input {
            self.poll_console();
        }
        if let Some(status) = self.satisfy(i, &w) {
            return Ok(Answer::Status(status));
        }
        if until.is_some_and(|t| t <= self.space.now) {
            return Ok(Answer::Status(STATUS_TIMEOUT));
        }
        for &o in &w.objects[..w.count] {
            self.objects[usize::from(o)].refs += 1;
        }
        if input {
            self.platform.awaited();
        }
        if let Some(t) = &mut self.threads[i] {
            t.wait = Some(w);
        }
        Ok(Answer::Nothing)
    }

    fn end_thread(&mut self, i: usize, status: u32) {
        self.end_wait(i, status);
        self.drop_apcs(i);
        self.abandon_mutants(i);
        let Some(t) = self.threads[i].take() else { return };
        if let Body::Thread { exit, life, .. } = &mut self.objects[usize::from(t.object)].body {
            *exit = Some(status);
            life.ended = self.space.now.into();
        }
        // It is ours and whole, so this does not fail.
        let _ = self.space.free(t.teb, 0, 0x8000);
        self.signaled(t.object);
        self.release(t.object);
        if self.threads.iter().all(Option::is_none) {
            self.exit = Some(status);
        }
    }

    // --- The program's memory ----------------------------------------------------

    fn put(&mut self, at: u64, bytes: &[u8]) -> Call<()> {
        while let Err(f) = self.space.write(at, bytes) {
            self.refused(f)?;
        }
        Ok(())
    }

    /// The program's memory refused a system call: again when it was the
    /// thread's stack that had to grow. A guard page elsewhere is taken as
    /// by an access of the program's own, and the call's status says so.
    fn refused(&mut self, f: MemFault) -> Call<()> {
        if !self.space.take_guard(f.addr) {
            Err(STATUS_ACCESS_VIOLATION)
        } else {
            match self.grow_stack(self.current, f.addr) {
                // The page is there, if the last one.
                Ok(()) | Err(STATUS_STACK_OVERFLOW) => Ok(()),
                Err(e) => Err(e),
            }
        }
    }

    fn get_into(&mut self, at: u64, b: &mut [u8]) -> Call<()> {
        while let Err(f) = self.space.read(at, b) {
            self.refused(f)?;
        }
        Ok(())
    }

    /// `put` for an output the caller may leave out.
    fn put_if(&mut self, at: u64, bytes: &[u8]) -> Call<()> {
        if at == 0 { Ok(()) } else { self.put(at, bytes) }
    }

    fn get<const N: usize>(&mut self, at: u64) -> Call<[u8; N]> {
        let mut b = [0; N];
        self.get_into(at, &mut b)?;
        Ok(b)
    }

    /// A value the call will write as well: it can, or the call fails
    /// before it has done anything (ProbeForWrite).
    fn probe<const N: usize>(&mut self, at: u64) -> Call<[u8; N]> {
        let b = self.get(at)?;
        self.put(at, &b)?;
        Ok(b)
    }

    /// The memory calls' base and size, read and written back.
    fn probe_range(&mut self, base: u64, size: u64) -> Call<(u64, u64)> {
        Ok((u64::from_le_bytes(self.probe(base)?), u64::from_le_bytes(self.probe(size)?)))
    }

    /// The memory calls' results. The call has happened: where it took
    /// away the very memory they go to, it is no less a success.
    fn put_range(&mut self, [base_at, size_at]: [u64; 2], (base, size): (u64, u64)) {
        let _ = self.put(base_at, &base.to_le_bytes());
        let _ = self.put(size_at, &size.to_le_bytes());
    }

    fn get_u64(&mut self, at: u64) -> Call<u64> {
        self.get(at).map(u64::from_le_bytes)
    }

    /// An information class's answer: its length to `returned`, itself to
    /// `out` when `room` is what it takes.
    fn answer(&mut self, out: u64, room: u32, returned: u64, bytes: &[u8]) -> Call<()> {
        self.put_if(returned, &(bytes.len() as u32).to_le_bytes())?;
        if room as usize != bytes.len() {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        self.put(out, bytes)
    }

    // --- The system calls ----------------------------------------------------------

    fn system_call(&mut self, i: usize) -> Answer {
        let Some(t) = &self.threads[i] else { return Answer::Nothing };
        let g = &t.cpu.gpr;
        let (number, rsp) = (g[RAX] as u32, g[RSP]);
        let a = [g[10], g[RDX], g[8], g[9]]; // r10, rdx, r8, r9
        self.dispatch(i, number, a, rsp).unwrap_or_else(Answer::Status)
    }

    fn dispatch(&mut self, i: usize, number: u32, a: [u64; 4], rsp: u64) -> Call<Answer> {
        let [a0, a1, a2, a3] = a;
        // The fifth argument and on, above the return address and the home
        // area.
        let more = |k: &mut Self, n: u64| k.arg(rsp, n);
        Ok(match number {
            // NtWaitForSingleObject(handle, alertable, timeout)
            0x04 => self.wait(i, &[a0], false, a1 as u8 != 0, a2)?,
            // NtWaitForMultipleObjects(count, handles, type, alertable, timeout)
            0x5b => {
                let timeout = more(self, 4)?;
                let count = a0 as u32 as usize;
                if count == 0 || count > 64 {
                    return Err(STATUS_INVALID_PARAMETER_1);
                }
                if count > MAX_WAIT {
                    self.gap("a wait for more than 8 objects");
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                if a2 as u32 > 1 {
                    return Err(STATUS_INVALID_PARAMETER_3);
                }
                let mut handles = [0; MAX_WAIT];
                for (n, h) in handles[..count].iter_mut().enumerate() {
                    *h = self.get_u64(a1.wrapping_add(8 * n as u64))?;
                }
                self.wait(i, &handles[..count], a2 as u32 == 0, a3 as u8 != 0, timeout)?
            }
            // NtDelayExecution(alertable, interval)
            0x34 => {
                if a1 == 0 {
                    return Err(STATUS_ACCESS_VIOLATION);
                }
                let until = self.deadline(a1)?;
                let alertable = a0 as u8 != 0;
                if alertable && let Some(answer) = self.alerted(i) {
                    return Ok(answer);
                }
                if until.is_none_or(|t| t <= self.space.now) {
                    return Ok(Answer::Status(STATUS_SUCCESS)); // its turn is over
                }
                if let Some(t) = &mut self.threads[i] {
                    let objects = [0; MAX_WAIT];
                    t.wait = Some(Wait {
                        objects,
                        count: 0,
                        all: true,
                        alertable,
                        late: STATUS_SUCCESS,
                        until,
                    });
                }
                Answer::Nothing
            }
            0x46 => Answer::Status(STATUS_SUCCESS), // NtYieldExecution
            0xf8 => Answer::Status(0),              // NtGetCurrentProcessorNumber
            0x06 => self.transfer(i, false, a, rsp)?,
            0x08 => self.transfer(i, true, a, rsp)?,
            0x0f => self.close(a0).into(),
            // NtTerminateProcess(process, status)
            0x2c => {
                if a0 != u64::MAX {
                    return Err(STATUS_INVALID_HANDLE);
                }
                self.exit = Some(a1 as u32);
                Answer::Nothing
            }
            0x0d => self.set_thread(i, a0, a1 as u32, a2, a3 as u32).into(),
            0x0e => self.set_event(a0, a1, true).into(),
            0x3e => self.set_event(a0, 0, false).into(),
            // NtCreateEvent(out, access, attributes, type, initial)
            0x48 => {
                let initial = more(self, 4)? as u8 != 0;
                if a3 as u32 > 1 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                let body = Body::Event { auto: a3 as u32 == 1, signaled: initial };
                self.create(a0, a1 as u32, a2, body).into()
            }
            // NtQueryEvent(handle, class, out, length, returned)
            0x56 => {
                let returned = more(self, 4)?;
                if a1 as u32 != 0 {
                    return Err(STATUS_INVALID_INFO_CLASS);
                }
                let (_, Body::Event { auto, signaled }) = self.body(a0, EVENT_QUERY)? else {
                    return Err(STATUS_OBJECT_TYPE_MISMATCH);
                };
                let info = u64::from(auto) | u64::from(signaled) << 32;
                self.answer(a2, a3 as u32, returned, &info.to_le_bytes()).into()
            }
            // NtCreateTimer(out, access, attributes, type)
            0xd9 => {
                if a3 as u32 > 1 {
                    return Err(STATUS_INVALID_PARAMETER_4);
                }
                let auto = a3 as u32 == 1;
                let body =
                    Body::Timer { auto, signaled: false, due: None, period: Moment::default() };
                self.create(a0, a1 as u32, a2, body).into()
            }
            0x3c => {
                let x = more(self, 4)?;
                let y = more(self, 6)?;
                self.duplicate(i, a, x as u32, y as u32).into()
            }
            // NtQueryPerformanceCounter(counter, frequency)
            0x31 => {
                self.put(a0, &self.space.now.to_le_bytes())?;
                self.put_if(a1, &10_000_000u64.to_le_bytes()).into()
            }
            0x5a => self.put(a0, &(EPOCH + self.space.now).to_le_bytes()).into(),
            0x36 => self.query_system(i, a0 as u32, a1, a2 as u32, a3).into(),
            0x19 => {
                let x = more(self, 4)?;
                self.query_process(a0, a1 as u32, a2, a3 as u32, x).into()
            }
            0x25 => {
                let x = more(self, 4)?;
                self.query_thread(i, a0, a1 as u32, a2, a3 as u32, x).into()
            }
            0x4e => self.create_thread(a, rsp).into(),
            0x52 => self.resume_thread(i, a0, a1).into(),
            // NtTerminateThread(thread, status)
            0x53 => {
                let target = self.thread(i, a0)?.1;
                let stack = self.threads[i].as_ref().map_or(0, |t| t.stack_bottom);
                if let Some(target) = target {
                    self.end_thread(target, a1 as u32);
                }
                if target == Some(i) && self.exit.is_none() {
                    // A thread that ends itself takes its stack along; one
                    // that gave another base than an allocation's keeps it.
                    let _ = self.space.free(stack, 0, 0x8000);
                }
                if target == Some(i) { Answer::Nothing } else { Answer::Status(STATUS_SUCCESS) }
            }
            0x18 => {
                // NtAllocateVirtualMemory(process, base, zero bits, size, kind, protect)
                let (kind, protect) = (more(self, 4)? as u32, more(self, 5)? as u32);
                self.own_process(a0)?;
                let (base, size) = self.probe_range(a1, a3)?;
                let range = self.space.allocate(base, size, kind, protect)?;
                self.put_range([a1, a3], range);
                Answer::Status(STATUS_SUCCESS)
            }
            0x1e => {
                // NtFreeVirtualMemory(process, base, size, kind)
                self.own_process(a0)?;
                let (base, size) = self.probe_range(a1, a2)?;
                let range = self.space.free(base, size, a3 as u32)?;
                self.put_range([a1, a2], range);
                Answer::Status(STATUS_SUCCESS)
            }
            0x50 => {
                // NtProtectVirtualMemory(process, base, size, new, old)
                let old_at = more(self, 4)?;
                self.own_process(a0)?;
                let (base, size) = self.probe_range(a1, a2)?;
                self.probe::<4>(old_at)?;
                let (base, size, old) = self.space.protect(base, size, a3 as u32)?;
                self.put_range([a1, a2], (base, size));
                let _ = self.put(old_at, &old.to_le_bytes());
                Answer::Status(STATUS_SUCCESS)
            }
            0x23 => {
                let x = more(self, 4)?;
                let y = more(self, 5)?;
                self.query_memory(a, x, y).into()
            }
            0x7f2e => Answer::Status(STATUS_SUCCESS), // NtFlushInstructionCache: nothing cached
            0x10 => self.query_object(a, rsp).into(),
            0x11 => self.query_file(a, rsp).into(),
            0x27 => self.set_file(a, rsp).into(),
            0x28 => self.map_view(a, rsp).into(),
            // NtUnmapViewOfSection(process, address)
            0x2a => {
                self.own_process(a0)?;
                self.space.unmap_view(a1).into()
            }
            0x33 => {
                let (share, options) = (more(self, 4)? as u32, more(self, 5)? as u32);
                self.open_file(a, file::How { share, options, ..file::How::OPEN }).into()
            }
            0x35 => self.query_directory(a, rsp).into(),
            0x37 => self.open(a0, a1 as u32, a2, section::ANY).into(),
            0x3d => self.query_attributes(a0, a1).into(),
            0x40 => self.open(a0, a1 as u32, a2, names::ANY_EVENT).into(),
            0x49 => self.query_volume(a, rsp).into(),
            0x4a => self.create_section(a, rsp).into(),
            0x4b => self.flush_file(a0, a1).into(),
            0x51 => self.query_section(a, rsp).into(),
            0x55 => self.create_file(a, rsp).into(),
            0x58 => self.open(a0, a1 as u32, a2, names::ANY_DIRECTORY).into(),
            // GalaMicroGui(what, block, data, count): gala micro's own.
            #[cfg(feature = "graphics")]
            0x7e00 => self.gui(a0 as u32, a1, a2, a3 as u32).into(),
            _ => self.more_services(i, number, a, rsp)?,
        })
    }

    /// A service gala micro does not have, said once.
    fn unknown(&mut self, number: u32, what: &str) -> Answer {
        self.gaps += 1;
        if !self.reported.contains(&number) {
            if let Some(slot) = self.reported.iter_mut().find(|r| **r == 0) {
                *slot = number;
            }
            log!(self, "gap: {what}, number {number:#x}");
        }
        Answer::Status(STATUS_INVALID_SYSTEM_SERVICE)
    }

    /// An information class of a service gala micro does not have.
    fn no_class(&mut self, service: u32, class: u32, what: &str) -> Call<()> {
        self.unknown(service << 16 | class & 0xffff, what);
        Err(STATUS_INVALID_INFO_CLASS)
    }

    fn own_process(&self, handle: u64) -> Call<()> {
        if handle == u64::MAX { Ok(()) } else { Err(STATUS_INVALID_HANDLE) }
    }

    /// NtWriteFile to the console.
    fn write_console(&mut self, iosb: u64, buffer: u64, length: u64) -> Call<()> {
        let length = u64::from(length as u32);
        if length > MAX_WRITE {
            self.gap("a write of more than 1 MiB");
            return Err(STATUS_NO_MEMORY);
        }
        let mut done = 0;
        while done < length {
            let mut chunk = [0u8; 64];
            let n = (length - done).min(64) as usize;
            self.get_into(buffer.wrapping_add(done), &mut chunk[..n])?;
            self.platform.write(&chunk[..n]);
            done += n as u64;
        }
        self.put(iosb, &0u64.to_le_bytes())?;
        self.put(iosb.wrapping_add(8), &length.to_le_bytes())
    }

    /// NtSetEvent (its previous state to `previous`) and NtClearEvent.
    fn set_event(&mut self, handle: u64, previous: u64, to: bool) -> Call<()> {
        let (object, Body::Event { auto, signaled }) = self.body(handle, EVENT_MODIFY)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        self.put_if(previous, &i32::from(signaled).to_le_bytes())?;
        self.objects[usize::from(object)].body = Body::Event { auto, signaled: to };
        if to {
            self.signaled(object);
        }
        Ok(())
    }

    /// NtDuplicateObject within the process. DUPLICATE_CLOSE_SOURCE (1)
    /// closes the source whatever else happens; without a target it is all
    /// that happens.
    fn duplicate(&mut self, i: usize, a: [u64; 4], access: u32, options: u32) -> Call<()> {
        let [from, source, to, out] = a;
        self.own_process(from)?;
        let close = options & 1 != 0;
        if close && (to == 0 || out == 0) {
            return self.close(source);
        }
        let made = self.own_process(to).and_then(|()| {
            let h = match source {
                u64::MAX => {
                    self.gap("a handle to the process");
                    return Err(STATUS_NOT_SUPPORTED);
                }
                CURRENT_THREAD => Handle::new(self.thread(i, source)?.0, 0x1f_ffff),
                _ => self.handle(source)?,
            };
            self.objects[usize::from(h.object())].refs += 1;
            let access = if options & 2 != 0 {
                h.access()
            } else {
                names::granted(access, Self::rights(&self.objects[usize::from(h.object())].body))
            };
            self.give(out, h.object(), access)
        });
        if close {
            let _ = self.close(source); // a pseudo-handle has nothing to close
        }
        made
    }

    /// A thread's object, and its slot while it runs.
    fn thread(&self, i: usize, handle: u64) -> Call<(u8, Option<usize>)> {
        if handle == CURRENT_THREAD {
            return Ok((self.threads[i].as_ref().map_or(0, |t| t.object), Some(i)));
        }
        let (object, Body::Thread { .. }) = self.body(handle, 0)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        let running = |t: &Option<Thread>| t.as_ref().is_some_and(|t| t.object == object);
        Ok((object, self.threads.iter().position(running)))
    }

    /// NtCreateThread(out, access, attributes, process, client id, context,
    /// initial TEB, suspended).
    #[inline(never)]
    fn create_thread(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let [out, access, attributes, process] = a;
        let mut args = [0; 4];
        for (n, arg) in (0..).zip(&mut args) {
            *arg = self.arg(rsp, 4 + n)?;
        }
        let [client_id, context, initial_teb, suspended] = args;
        self.own_process(process)?;
        if attributes != 0 {
            self.get::<48>(attributes)?; // nothing in it counts for a thread
        }
        let head = self.get(context)?;
        let mut stack = [0; 3];
        for (n, v) in (2..).zip(&mut stack) {
            *v = self.get_u64(initial_teb.wrapping_add(8 * n))?;
        }
        let object = self
            .new_object(Body::Thread { tid: 0, exit: None, life: Life::default() })
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let begin = |cpu: &mut Cpu| context::begin(cpu, &head);
        let tid = match self.new_thread(&begin, object, stack, u32::from(suspended as u8 != 0)) {
            Ok(tid) => tid,
            Err(e) => {
                self.release(object);
                return Err(e);
            }
        };
        self.objects[usize::from(object)].refs += 1;
        let mut id = [0; 16];
        id[..8].copy_from_slice(&PID.to_le_bytes());
        id[8..12].copy_from_slice(&tid.to_le_bytes());
        // The handle last: it is not left behind when the other fails.
        let given = match self.put_if(client_id, &id) {
            Ok(()) => self.give(out, object, names::granted(access as u32, names::THREAD_RIGHTS)),
            Err(e) => {
                self.release(object);
                Err(e)
            }
        };
        if let (Err(e), Some(i)) = (given, self.thread_slot(tid)) {
            self.end_thread(i, e);
        }
        given
    }

    fn thread_slot(&self, tid: u32) -> Option<usize> {
        self.threads.iter().position(|t| t.as_ref().is_some_and(|t| t.tid == tid))
    }

    fn resume_thread(&mut self, i: usize, handle: u64, previous: u64) -> Call<()> {
        let (_, slot) = self.thread(i, handle)?;
        let suspended = |t: &Thread| t.suspended;
        let before = slot.and_then(|i| self.threads[i].as_ref()).map_or(0, suspended);
        self.put_if(previous, &before.to_le_bytes())?;
        if let Some(t) = slot.and_then(|i| self.threads[i].as_mut()) {
            t.suspended = before.saturating_sub(1);
        }
        Ok(())
    }

    fn query_thread(
        &mut self,
        i: usize,
        handle: u64,
        class: u32,
        out: u64,
        room: u32,
        returned: u64,
    ) -> Call<()> {
        let (object, slot) = self.thread(i, handle)?;
        if class != 0 {
            return self.thread_info(object, class, [out, room.into(), returned]);
        }
        let Body::Thread { tid, exit, .. } = self.objects[usize::from(object)].body else {
            return Err(STATUS_INVALID_HANDLE);
        };
        // THREAD_BASIC_INFORMATION.
        let (teb, priority, increment) = slot
            .and_then(|s| self.threads[s].as_ref())
            .map_or((0, 8, 0), |t| (t.teb, t.priority, t.increment));
        let mut b = [0u8; 48];
        b[..4].copy_from_slice(&exit.unwrap_or(STATUS_PENDING).to_le_bytes());
        b[8..16].copy_from_slice(&teb.to_le_bytes());
        b[16..24].copy_from_slice(&PID.to_le_bytes());
        b[24..32].copy_from_slice(&u64::from(tid).to_le_bytes());
        b[32] = 1; // the one processor
        b[40] = priority;
        b[44..48].copy_from_slice(&i32::from(increment).to_le_bytes());
        self.answer(out, room, returned, &b)
    }

    fn query_process(&mut self, h: u64, class: u32, out: u64, room: u32, ret: u64) -> Call<()> {
        self.own_process(h)?;
        if class != 0 {
            return self.process_info(class, [out, room.into(), ret]);
        }
        // PROCESS_BASIC_INFORMATION.
        let mut b = [0u8; 48];
        b[..4].copy_from_slice(&STATUS_PENDING.to_le_bytes());
        b[8..16].copy_from_slice(&PEB.to_le_bytes());
        b[16] = 1;
        b[24] = 8;
        b[32..40].copy_from_slice(&PID.to_le_bytes());
        self.answer(out, room, ret, &b)
    }

    #[inline(never)]
    fn query_system(&mut self, me: usize, class: u32, out: u64, room: u32, ret: u64) -> Call<()> {
        if class == 0 {
            // SYSTEM_BASIC_INFORMATION.
            let pages = self.space.frames() as u32;
            let mut b = [0u8; 64];
            for (at, v) in [(4, 10_000), (8, 0x1000), (12, pages), (16, 1), (20, pages)] {
                b[at..at + 4].copy_from_slice(&u32::to_le_bytes(v));
            }
            b[24..28].copy_from_slice(&0x1_0000u32.to_le_bytes()); // AllocationGranularity
            b[32..40].copy_from_slice(&0x1_0000u64.to_le_bytes()); // MinimumUserModeAddress
            b[40..48].copy_from_slice(&(mem::USER_TOP - 1).to_le_bytes());
            b[48] = 1; // ActiveProcessorsAffinityMask
            b[56] = 1; // NumberOfProcessors
            return self.answer(out, room, ret, &b);
        }
        if class != 5 {
            return self.system_info(class, [out, room.into(), ret]);
        }
        // SYSTEM_PROCESS_INFORMATION (0x100 bytes), then a
        // SYSTEM_THREAD_INFORMATION (0x50) for each thread.
        let count = self.threads.iter().flatten().count() as u32;
        let size = 0x100 + 0x50 * count;
        self.put_if(ret, &size.to_le_bytes())?;
        if room < size {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let mut p = [0u8; 0x100];
        p[4..8].copy_from_slice(&count.to_le_bytes());
        p[0x48..0x4c].copy_from_slice(&8u32.to_le_bytes());
        p[0x50..0x58].copy_from_slice(&PID.to_le_bytes());
        self.put(out, &p)?;
        let mut at = out.wrapping_add(0x100);
        for n in 0..MAX_THREADS {
            let Some(t) = &self.threads[n] else { continue };
            // KTHREAD_STATE and KWAIT_REASON: Waiting for a UserRequest or
            // a DelayExecution or Suspended; Running; Ready.
            let (state, reason) = match &t.wait {
                Some(w) if w.count > 0 => (5u32, 6u32),
                Some(_) => (5, 4),
                None if t.suspended > 0 => (5, 5),
                None => (if n == me { 2 } else { 1 }, 0),
            };
            let mut e = [0u8; 0x50];
            e[0x20..0x28].copy_from_slice(&t.cpu.rip.to_le_bytes());
            e[0x28..0x30].copy_from_slice(&PID.to_le_bytes());
            e[0x30..0x38].copy_from_slice(&u64::from(t.tid).to_le_bytes());
            e[0x38] = 8;
            e[0x3c] = 8;
            e[0x44..0x48].copy_from_slice(&state.to_le_bytes());
            e[0x48..0x4c].copy_from_slice(&reason.to_le_bytes());
            self.put(at, &e)?;
            at += 0x50;
        }
        Ok(())
    }

    /// NtQueryVirtualMemory(process, address, class, out, length, returned).
    fn query_memory(&mut self, a: [u64; 4], length: u64, returned: u64) -> Call<()> {
        let [process, address, class, out] = a;
        self.own_process(process)?;
        if class as u32 != 0 {
            return self.memory_info(address, class as u32, [out, length, returned]);
        }
        let r = self.space.query(address)?;
        if length < 48 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let mut b = [0u8; 48];
        b[..8].copy_from_slice(&r.base.to_le_bytes());
        b[8..16].copy_from_slice(&r.alloc.to_le_bytes());
        b[16..20].copy_from_slice(&r.alloc_protect.to_le_bytes());
        b[24..32].copy_from_slice(&r.size.to_le_bytes());
        b[32..36].copy_from_slice(&r.state.to_le_bytes());
        b[36..40].copy_from_slice(&r.protect.to_le_bytes());
        b[40..44].copy_from_slice(&r.kind.to_le_bytes());
        self.put(out, &b)?;
        self.put_if(returned, &48u64.to_le_bytes())
    }
}

/// KUSER_SHARED_DATA from `offset` on, as Microsoft documents it (ntddk.h),
/// made when it is read: it takes no RAM and its clocks are right.
pub(crate) fn kuser(now: u64, pages: usize, offset: usize, out: &mut [u8]) {
    out.fill(0);
    let mut put = |at: usize, bytes: &[u8]| {
        for (n, &b) in (at..).zip(bytes) {
            if let Some(o) = n.checked_sub(offset).and_then(|n| out.get_mut(n)) {
                *o = b;
            }
        }
    };
    let mut time = |at: usize, t: u64| {
        put(at, &t.to_le_bytes());
        put(at + 8, &((t >> 32) as u32).to_le_bytes());
    };
    time(0x08, now); // InterruptTime
    time(0x14, EPOCH + now); // SystemTime
    time(0x320, now / 10_000); // TickCount: 1 ms a tick
    put(0x04, &(1u32 << 24).to_le_bytes()); // TickCountMultiplier
    put(0x2c, &0x8664_8664u32.to_le_bytes()); // ImageNumberLow, High
    for (n, c) in "C:\\Windows".bytes().enumerate() {
        put(0x30 + 2 * n, &[c]); // NtSystemRoot
    }
    put(0x260, &BUILD.to_le_bytes());
    put(0x264, &1u32.to_le_bytes()); // NtProductWinNt
    put(0x268, &[1, 0, 9]); // ProductTypeIsValid, NativeProcessorArchitecture
    put(0x26c, &10u32.to_le_bytes());
    // ProcessorFeatures: SSE, RDTSC, SSE2, NX, CMPXCHG16B, fast fail.
    for n in [6, 8, 10, 12, 14, 23] {
        put(0x274 + n, &[1]);
    }
    put(0x2e8, &(pages as u32).to_le_bytes());
    put(0x300, &10_000_000u64.to_le_bytes()); // QpcFrequency
    put(0x3c0, &1u32.to_le_bytes()); // ActiveProcessorCount
}

const _: () = assert!(mem::MAX_FRAMES <= 256);
