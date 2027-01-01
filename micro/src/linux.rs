//! The Linux personality: an unmodified static x86-64 program, its
//! threads, files, terminal and system calls.
//!
//! It stands beside `kernel` and shares what is not Windows': the address
//! space, the interpreter and the board. A call answers at once, or its
//! thread waits; a wait for input is over when some comes, and the call is
//! then made again with the arguments still in the registers (`Then`).
//!
//! Sources (docs/CLEAN_ROOM.md "Linux"): the man-pages, POSIX, the System
//! V ABI, `lx_abi`, strace of the programs on Linux, and the transcripts
//! of user/lx's tests, recorded there. There is one process: no fork, no
//! exec, and no handler of the program's runs for a signal. What a
//! program asks for in vain is said once per call (`gap:`) and counted.

use crate::elf::Image;
use crate::jit::{self, Code};
use crate::kernel::status::{
    DEADLOCK, LIMIT, STATUS_COMMITMENT_LIMIT, STATUS_INVALID_IMAGE_FORMAT, STOPPED,
};
use crate::kernel::{Log, Memory, Outcome, Platform};
use crate::mem::linux::{Full, linux_protect};
use crate::mem::{PAGE, Page, Space};
use crate::store::{Files, Node, ROOT, Refused};
use crate::tty::{Event, Input, Tty};
use core::fmt::Write;
use lx_abi::layout::*;
use lx_abi::signal::{DefaultAction, default_action};
use lx_abi::termios::*;
use x64emu::cpu::{AC, BP, DB, DE, MF, RAX, RBP, RDI, RDX, RSI, RSP, UD, XM};
use x64emu::{Cpu, Exit};

const MAX_THREADS: usize = 5;
const MAX_FDS: usize = 16;
const MAX_PATH: usize = 256;
const SLICE: u64 = 2000;
/// PID 1 would be init; programs ask.
const PID: u32 = 2;
/// Where things are, in pages: the stack's end, below it the 8 MiB Linux
/// gives a stack, a gap, and mappings from there down.
const STACK_END: u32 = 0x7fff_fff0; // `mem` has 31 bits of page numbers
const STACK_PAGES: u32 = 2048;
const MAP_TOP: u32 = STACK_END - STACK_PAGES - 256;
/// Seconds from 1970 to the board's start, 2026-01-01.
const EPOCH: u64 = 1_767_225_600;
const SECOND: u64 = 10_000_000;
/// The most bytes one write moves; it says so, and the program goes on.
const MAX_WRITE: u64 = 0x1_0000;

const O_WRONLY: u32 = 0o1;
const O_ACCMODE: u32 = 0o3;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;
const O_APPEND: u32 = 0o2000;
const O_NONBLOCK: u32 = 0o4000;
const O_DIRECTORY: u32 = 0o200000;
const O_CLOEXEC: u32 = 0o2000000;
const AT_FDCWD: i32 = -100;
/// Gaps of the terminal's, among the calls' numbers in `reported`.
const FLOW: u32 = 1 << 16;
const FULL: u32 = FLOW + 1;

/// A program and what it is started with.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub name: &'a str,
    pub file: &'a [u8],
    /// Its own name, which picks BusyBox's applet, is the first; none:
    /// `name`.
    pub args: &'a [&'a str],
    pub env: &'a [&'a str],
    /// Ends it after so many instructions.
    pub limit: u64,
}

impl<'a> Program<'a> {
    pub fn new(name: &'a str, file: &'a [u8]) -> Self {
        let env = &["TERM=vt100", "PATH=/bin", "HOME=/"];
        Program { name, file, args: &[], env, limit: u64::MAX }
    }
}

/// Runs a program to its end with these pages of RAM. `Outcome::status`
/// is its exit status, or 128 and the signal's number as a shell shows it.
/// `code`: as `Kernel::code`.
#[inline(never)]
pub fn run<'a, P: Platform>(
    frames: &'a mut [Page],
    code: Code<'a>,
    platform: &mut P,
    files: &mut dyn Files,
    program: &Program<'a>,
) -> Outcome {
    let mut space = const { Space::new(&mut []) };
    space.frames = frames;
    space.code_with(code);
    run_in(&mut space, platform, files, program)
}

/// Why a call has no result yet, or none.
enum Stop {
    Error(u16),
    Wait(Wait),
    /// The thread, or the program, is over.
    Gone,
}

type Call<T = u64> = Result<T, Stop>;

macro_rules! errors {
    ($($name:ident $value:literal)*) => { $(const $name: Stop = Stop::Error($value);)* };
}
errors! {
    ENOENT 2 ESRCH 3 EBADF 9 ECHILD 10 EAGAIN 11 ENOMEM 12 EFAULT 14 EEXIST 17 ENODEV 19 ENOTDIR 20
    EISDIR 21 EINVAL 22 EMFILE 24 ENOTTY 25 ENOSPC 28 ESPIPE 29 ENAMETOOLONG 36 ENOSYS 38
    ENOTEMPTY 39 EPERM 1
}
const ETIMEDOUT: u16 = 110;

impl From<Refused> for Stop {
    fn from(r: Refused) -> Self {
        match r {
            Refused::Exists => EEXIST,
            Refused::NameTooLong => ENAMETOOLONG,
            Refused::Full => ENOSPC,
            Refused::NotEmpty => ENOTEMPTY,
        }
    }
}

impl From<Full> for Stop {
    fn from(_: Full) -> Self {
        ENOMEM
    }
}

#[derive(Clone, Copy)]
struct Wait {
    until: Option<u64>,
    /// Input from the console ends it.
    input: bool,
    /// A wake of this word with one of these bits ends it (0: none).
    futex: (u64, u32),
    /// What the end of its time does.
    late: Then,
}

#[derive(Clone, Copy)]
enum Then {
    /// The call is made again.
    Retry,
    Return(u64),
}

struct Thread {
    cpu: Cpu,
    tid: u32,
    /// Cleared and woken when the thread ends (CLONE_CHILD_CLEARTID).
    clear_tid: u64,
    blocked: u64,
    wait: Option<Wait>,
    /// The call before this turn waits still: since when.
    since: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum What {
    Tty,
    Null,
    File(Node),
}

/// An open file, which several descriptors may share.
#[derive(Clone, Copy)]
struct Open {
    refs: u8,
    what: What,
    flags: u32,
    /// The place in a file, or a directory's next entry.
    at: u64,
}

/// A descriptor: its open file, and close-on-exec.
type Fd = Option<(u8, bool)>;

/// struct sigaction, as the program gave it.
type Action = [u64; 4];

macro_rules! log {
    ($k:expr, $($arg:tt)*) => {
        // The console's writes do not fail.
        let _ = write!(Log(&mut *$k.platform), "micro: {}\r\n", format_args!($($arg)*));
    };
}

struct Linux<'k, 'a, P> {
    space: &'k mut Space<'a>,
    platform: &'k mut P,
    files: &'k mut dyn Files,
    name: &'a str,
    threads: [Option<Thread>; MAX_THREADS],
    next_tid: u32,
    fds: [Fd; MAX_FDS],
    open: [Open; MAX_FDS],
    tty: Tty,
    cwd: Node,
    umask: u32,
    /// PR_SET_NAME's.
    title: [u8; 16],
    actions: [Action; 32],
    /// Signals that wait until they are unblocked.
    pending: u64,
    /// The heap's first page, and its end in bytes.
    heap: u32,
    brk: u64,
    random: u64,
    instructions: u64,
    syscalls: u64,
    gaps: u32,
    /// Calls already reported as gaps.
    reported: [u32; 16],
    exit: Option<u32>,
    #[cfg(feature = "graphics")]
    watch: crate::title::Watch,
}

impl<'k, 'a, P: Platform> Linux<'k, 'a, P> {
    /// Not inlined, and of constants: as `Kernel::new`, there is one of it
    /// on the stack.
    #[inline(never)]
    fn new(
        space: &'k mut Space<'a>,
        platform: &'k mut P,
        files: &'k mut dyn Files,
        name: &'a str,
    ) -> Self {
        Linux {
            space,
            platform,
            files,
            name,
            threads: const { [const { None }; MAX_THREADS] },
            next_tid: PID,
            fds: const { [None; MAX_FDS] },
            open: const { [Open { refs: 0, what: What::Tty, flags: 2, at: 0 }; MAX_FDS] },
            tty: const { Tty::new() },
            cwd: ROOT,
            umask: 0o22,
            title: [0; 16],
            actions: const { [[0; 4]; 32] },
            pending: 0,
            heap: 0,
            brk: 0,
            random: 0,
            instructions: 0,
            syscalls: 0,
            gaps: 0,
            reported: const { [u32::MAX; 16] },
            exit: None,
            #[cfg(feature = "graphics")]
            watch: crate::title::Watch::NEW,
        }
    }
}

/// `run` in an empty address space.
#[inline(never)]
pub(crate) fn run_in<'a, P: Platform>(
    space: &mut Space<'a>,
    platform: &mut P,
    files: &mut dyn Files,
    program: &Program<'a>,
) -> Outcome {
    let &Program { name, file, args, env, limit } = program;
    let start = platform.now();
    let mut k = Linux::new(space, platform, files, name);
    k.random = start | 1;
    for (to, from) in k.title.iter_mut().zip(name.bytes().take(15)) {
        *to = from;
    }
    #[cfg(feature = "graphics")]
    if let Some(screen) = k.platform.screen() {
        screen.set_title(name);
    }
    k.open[0] = Open { refs: 3, what: What::Tty, flags: 2, at: 0 };
    k.fds[..3].fill(Some((0, false)));
    let status = match k.start(file, args, env) {
        Ok(()) => k.schedule(limit),
        Err(why) => {
            log!(k, "{name}: not started: {why}");
            STATUS_INVALID_IMAGE_FORMAT
        }
    };
    // The files outlive the program: it holds none any more.
    for fd in 0..MAX_FDS {
        let _ = k.close(fd as u64);
    }
    #[cfg(feature = "graphics")]
    if let Some(screen) = k.platform.screen() {
        screen.set_title("");
    }
    let ms = (k.platform.now() - start) / 10_000;
    log!(
        k,
        "{name}: exit {status:#x}; {} instructions, {} system calls, {ms} ms, {} of {} pages, {} gaps, {} decoded",
        k.instructions,
        k.syscalls,
        k.space.peak,
        k.space.frames(),
        k.gaps,
        k.space.decoded
    );
    if let Some((jit, _)) = k.space.jit() {
        let _ = write!(Log(k.platform), "micro: {name}: {}\r\n", jit::Report(jit));
    }
    Outcome {
        status,
        instructions: k.instructions,
        syscalls: k.syscalls,
        pages: k.space.peak,
        gaps: k.gaps,
    }
}

impl<'a, P: Platform> Linux<'_, 'a, P> {
    // --- Start -----------------------------------------------------------

    fn start(&mut self, file: &'a [u8], args: &[&str], env: &[&str]) -> Result<(), &'static str> {
        const FULL: &str = "its arguments do not fit";
        let image = Image::parse(file)?;
        if image.end() > MAP_TOP {
            return Err("a segment lies outside the address space");
        }
        self.space.load_elf(image)?;
        let stack = (STACK_END - STACK_PAGES, STACK_END);
        self.space.map_zeros(stack.0, stack.1, linux_protect(3)).map_err(|_| FULL)?;
        self.heap = image.end();
        self.brk = u64::from(self.heap) << 12;

        // From the end down (auxv_test's transcript shows Linux's order):
        // eight zero bytes, AT_EXECFN's string, the environment's, the
        // arguments', AT_PLATFORM's and the random bytes.
        let own = [self.name];
        let args = if args.is_empty() { &own[..] } else { args };
        if args.len() + env.len() > 64 {
            return Err(FULL);
        }
        let mut at = (u64::from(STACK_END) << 12) - 8;
        let mut strings = [0u64; 64];
        let mut push = |space: &mut Space<'_>, s: &str| {
            at -= s.len() as u64 + 1; // the page above it is zero
            space.write(at, s.as_bytes()).map_err(|_| FULL).map(|()| at)
        };
        let path = push(self.space, args[0])?;
        for n in (0..args.len() + env.len()).rev() {
            let s = args.get(n).or_else(|| env.get(n - args.len())).unwrap_or(&"");
            strings[n] = push(self.space, s)?;
        }
        // Its end is a multiple of 16; the random bytes are right below.
        let platform = (at & !15) - 7;
        let random = platform - 16;
        self.random_bytes(random, 16).map_err(|_| FULL)?;
        let aux = [
            (16, x64emu::cpuid::query(1, 0).3.into()), // AT_HWCAP: EDX
            (6, PAGE as u64),
            (17, 100),
            (3, image.headers()),
            (4, 56),
            (5, u64::from(image.count)),
            (7, 0),
            (8, 0),
            (9, image.entry),
            (11, 0),
            (12, 0),
            (13, 0),
            (14, 0),
            (23, 0),
            (25, random),
            (31, path),
            (15, platform),
            (0, 0),
        ];
        let words = 1 + args.len() + 1 + env.len() + 1 + 2 * aux.len();
        let sp = (random - 8 * words as u64) & !15;
        let mut to = sp;
        let mut put = |space: &mut Space<'_>, v: u64| {
            to += 8;
            space.write(to - 8, &v.to_le_bytes()).map_err(|_| FULL)
        };
        self.space.write(platform, b"x86_64").map_err(|_| FULL)?;
        put(self.space, args.len() as u64)?;
        let (args, env) = strings[..args.len() + env.len()].split_at(args.len());
        for list in [args, env] {
            for &string in list {
                put(self.space, string)?;
            }
            put(self.space, 0)?;
        }
        for (kind, value) in aux {
            put(self.space, kind)?;
            put(self.space, value)?;
        }
        let mut cpu = Cpu { rip: image.entry, ..Cpu::default() };
        cpu.gpr[RSP] = sp;
        self.new_thread(cpu, 0, 0);
        Ok(())
    }

    fn new_thread(&mut self, cpu: Cpu, clear_tid: u64, blocked: u64) -> Option<u32> {
        let slot = self.threads.iter_mut().find(|t| t.is_none())?;
        let tid = self.next_tid;
        self.next_tid += 1;
        *slot = Some(Thread { cpu, tid, clear_tid, blocked, wait: None, since: None });
        Some(tid)
    }

    // --- The scheduler -----------------------------------------------------

    fn schedule(&mut self, limit: u64) -> u32 {
        let mut last = 0;
        loop {
            if let Some(status) = self.exit {
                return status;
            }
            if self.space.out_of_memory {
                let pages = self.space.frames();
                log!(self, "{}: out of memory: all {pages} pages in use", self.name);
                let _ = self.space.say_holders(self.name, &mut Log(&mut *self.platform));
                return STATUS_COMMITMENT_LIMIT;
            }
            if self.instructions >= limit {
                return LIMIT;
            }
            if self.platform.stopped() {
                return STOPPED;
            }
            self.platform.memory(self.name, self.space.in_use(), self.space.frames());
            self.pull();
            let (next_time, input) = self.expire();
            let ready = (1..=MAX_THREADS)
                .map(|n| (last + n) % MAX_THREADS)
                .find(|&i| self.threads[i].as_ref().is_some_and(|t| t.wait.is_none()));
            if self.exit.is_some() {
                // A key ended the program.
            } else if let Some(i) = ready {
                last = i;
                self.turn(i);
            } else if input || next_time.is_some() {
                self.platform.idle(next_time);
            } else {
                log!(self, "{}: every thread waits for ever", self.name);
                return DEADLOCK;
            }
        }
    }

    /// Moves what was typed into the terminal, as far as there is room.
    fn pull(&mut self) {
        let mut keys = [0; 32];
        let room = self.tty.room().min(keys.len());
        let n = self.platform.read(&mut keys[..room]).min(room);
        if n == 0 {
            return;
        }
        let now = self.platform.now();
        for &key in &keys[..n] {
            #[cfg(feature = "graphics")]
            if self.watch.closes(key) && self.platform.screen().is_some() {
                log!(self, "{}: its terminal is closed (Alt+F4 or the X)", self.name);
                self.signal(1); // SIGHUP
            }
            match self.tty.input(key, now, &mut |b| self.platform.write(b)) {
                Event::None => {}
                Event::Signal(signal) => self.signal(signal),
                Event::FlowControl => self.unknown(FLOW, "the console's flow control (^S, ^Q)"),
                Event::Full => self.unknown(FULL, "a key: the console's input is full"),
            }
        }
        for t in self.threads.iter_mut().flatten() {
            if t.wait.is_some_and(|w| w.input) {
                t.wait = None;
            }
        }
    }

    /// Ends the waits whose time has come: when the next one's does, and
    /// whether one is for input.
    fn expire(&mut self) -> (Option<u64>, bool) {
        let now = self.platform.now();
        let mut next: Option<u64> = None;
        let mut input = false;
        for t in self.threads.iter_mut().flatten() {
            let Some(w) = t.wait else { continue };
            match w.until {
                Some(until) if until <= now => {
                    t.wait = None;
                    if let Then::Return(value) = w.late {
                        t.cpu.gpr[RAX] = value;
                        t.since = None;
                    }
                }
                until => {
                    input |= w.input;
                    next = next.into_iter().chain(until).min();
                }
            }
        }
        (next, input)
    }

    /// Thread `i` runs until its slice, a system call or a fault ends it.
    fn turn(&mut self, i: usize) {
        let Some(t) = &mut self.threads[i] else { return };
        if t.since.is_none() {
            let before = t.cpu.stats.retired;
            let mut memory = Memory { space: &mut *self.space, platform: &mut *self.platform };
            let exit = jit::run(&mut t.cpu, &mut memory, SLICE);
            self.instructions += t.cpu.stats.retired - before;
            match exit {
                Exit::Budget => return,
                Exit::Syscall => self.syscalls += 1,
                Exit::Exception { vector, cr2, .. } => return self.exception(i, vector, cr2),
                Exit::Unimplemented { bytes, len } => {
                    self.gaps += 1;
                    let bytes = &bytes[..usize::from(len).min(15)];
                    log!(self, "gap: an instruction not implemented: {bytes:02x?}");
                    return self.exception(i, UD, None);
                }
            }
        }
        let g = &t.cpu.gpr;
        let (number, a) = (g[RAX], [g[RDI], g[RSI], g[RDX], g[10], g[8], g[9]]);
        let now = self.platform.now();
        let since = *t.since.get_or_insert(now);
        let result = self.call(i, number as u32, a, now, since);
        let Some(t) = &mut self.threads[i] else { return };
        match result {
            Err(Stop::Wait(w)) => {
                t.wait = Some(w);
                if w.input {
                    self.platform.awaited();
                }
                return;
            }
            Ok(value) => t.cpu.gpr[RAX] = value,
            Err(Stop::Error(e)) => t.cpu.gpr[RAX] = error(e),
            Err(Stop::Gone) => {}
        }
        t.since = None;
    }

    fn exception(&mut self, i: usize, vector: u8, cr2: Option<u64>) {
        if self.space.out_of_memory {
            return; // `schedule` says so and ends the program
        }
        let signal = match vector {
            DE | MF | XM => 8,
            DB | BP => 5,
            UD => 4,
            AC => 7,
            _ => 11,
        };
        if let Some(t) = &self.threads[i] {
            let (rip, rsp, rbp, tid) = (t.cpu.rip, t.cpu.gpr[RSP], t.cpu.gpr[RBP], t.tid);
            let addr = cr2.unwrap_or(0);
            log!(
                self,
                "{}: signal {signal} at {rip:#x}, address {addr:#x}, rsp {rsp:#x}, rbp {rbp:#x}, thread {tid}",
                self.name
            );
        }
        if self.actions[signal as usize][0] > 1 {
            self.gap("the program's handler of that signal");
        }
        self.exit = Some(128 + signal);
    }

    /// A signal for the program.
    fn signal(&mut self, signal: u32) {
        let Some(action) = self.actions.get(signal as usize) else {
            return self.gap("a real-time signal");
        };
        let handler = action[0];
        // KILL and STOP are never blocked.
        let bit = 1u64 << signal.saturating_sub(1);
        let blocked = self.threads.iter().flatten().all(|t| t.blocked & bit != 0);
        if blocked && signal != 9 && signal != 19 {
            self.pending |= bit;
            return;
        }
        match (handler, default_action(signal)) {
            (1, _) | (0, Some(DefaultAction::Ign | DefaultAction::Cont) | None) => {}
            (0, Some(DefaultAction::Term | DefaultAction::Core)) => {
                log!(self, "{}: ended by signal {signal}", self.name);
                self.exit = Some(128 + signal);
            }
            (0, Some(_)) => self.gap("stopping the program"),
            _ => self.gap("the program's handler of a signal"),
        }
    }

    fn gap(&mut self, what: &str) {
        self.gaps += 1;
        log!(self, "gap: {what}");
    }

    /// A gap of the call `number`, said once.
    fn unknown(&mut self, number: u32, what: &str) {
        self.gaps += 1;
        if !self.reported.contains(&number) {
            if let Some(slot) = self.reported.iter_mut().find(|r| **r == u32::MAX) {
                *slot = number;
            }
            log!(self, "gap: {what} ({number})");
        }
    }

    // --- The program's memory ----------------------------------------------

    fn put(&mut self, at: u64, bytes: &[u8]) -> Call<()> {
        self.space.write(at, bytes).map_err(|_| EFAULT)
    }

    fn put_if(&mut self, at: u64, bytes: &[u8]) -> Call<()> {
        if at == 0 { Ok(()) } else { self.put(at, bytes) }
    }

    fn get<const N: usize>(&mut self, at: u64) -> Call<[u8; N]> {
        let mut b = [0; N];
        self.space.read(at, &mut b).map_err(|_| EFAULT)?;
        Ok(b)
    }

    fn get_u32(&mut self, at: u64) -> Call<u32> {
        self.get(at).map(u32::from_le_bytes)
    }

    fn get_u64(&mut self, at: u64) -> Call<u64> {
        self.get(at).map(u64::from_le_bytes)
    }

    /// Two longs: a timespec, a timeval, an iovec.
    fn get_pair(&mut self, at: u64) -> Call<(u64, u64)> {
        Ok((self.get_u64(at)?, self.get_u64(at.wrapping_add(8))?))
    }

    fn put_pair(&mut self, at: u64, a: u64, b: u64) -> Call<()> {
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&a.to_le_bytes());
        bytes[8..].copy_from_slice(&b.to_le_bytes());
        self.put(at, &bytes)
    }

    /// A timespec's length (`unit` 1e9) or a timeval's (1e6), in 100 ns.
    fn get_time(&mut self, at: u64, unit: u64) -> Call<u64> {
        let (s, part) = self.get_pair(at)?;
        if s > i64::MAX as u64 || part >= unit {
            return Err(EINVAL);
        }
        // Rounded up: a wait is never shorter than asked.
        Ok(s.saturating_mul(SECOND).saturating_add((part * 10).div_ceil(unit / 1_000_000)))
    }

    /// The path at `at`.
    fn get_path<'b>(&mut self, at: u64, buf: &'b mut [u8; MAX_PATH]) -> Call<&'b [u8]> {
        let mut len = 0;
        loop {
            // A piece never crosses a page: the string may end before one.
            let from = at.wrapping_add(len as u64);
            let n = (PAGE - from as usize % PAGE).min(32).min(MAX_PATH - len);
            if n == 0 {
                return Err(ENAMETOOLONG);
            }
            self.space.read(from, &mut buf[len..len + n]).map_err(|_| EFAULT)?;
            if let Some(end) = buf[len..len + n].iter().position(|&b| b == 0) {
                return Ok(&buf[..len + end]);
            }
            len += n;
        }
    }

    /// Bytes nobody should rely on: the board's random numbers are not
    /// used yet.
    fn random_bytes(&mut self, at: u64, len: u64) -> Call {
        let mut done = 0;
        while done < len {
            // xorshift64.
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            let n = (len - done).min(8);
            self.put(at.wrapping_add(done), &self.random.to_le_bytes()[..n as usize])?;
            done += n;
        }
        Ok(len)
    }

    // --- Descriptors ---------------------------------------------------------

    /// The open file behind `fd`: its place in `open`.
    fn fd(&self, fd: u64) -> Call<usize> {
        let slot = self.fds.get(fd as u32 as usize).copied().flatten();
        slot.map(|(o, _)| usize::from(o)).ok_or(EBADF)
    }

    /// `open` as the lowest free descriptor from `from` on.
    fn new_fd(&mut self, open: usize, from: u64, cloexec: bool) -> Call {
        let free = (from as usize..MAX_FDS).find(|&n| self.fds[n].is_none()).ok_or(EMFILE)?;
        self.fds[free] = Some((open as u8, cloexec));
        Ok(free as u64)
    }

    fn close(&mut self, fd: u64) -> Call {
        let o = self.fd(fd)?;
        self.fds[fd as u32 as usize] = None;
        self.open[o].refs -= 1;
        if let (0, What::File(node)) = (self.open[o].refs, self.open[o].what) {
            self.files.release(node);
        }
        Ok(0)
    }

    fn duplicate(&mut self, fd: u64, from: u64, cloexec: bool) -> Call {
        let o = self.fd(fd)?;
        let new = self.new_fd(o, from, cloexec)?;
        self.open[o].refs += 1;
        Ok(new)
    }

    // --- Paths ---------------------------------------------------------------

    /// The directory a call's `dirfd` names.
    fn directory(&self, dirfd: u64) -> Call<Node> {
        if dirfd as i32 == AT_FDCWD {
            return Ok(self.cwd);
        }
        match self.open[self.fd(dirfd)?].what {
            What::File(node) if self.files.info(node).directory => Ok(node),
            _ => Err(ENOTDIR),
        }
    }

    /// The directory that holds `path`'s last name, and that name ("": the
    /// directory itself).
    fn walk<'b>(&self, start: Node, path: &'b [u8]) -> Call<(Node, &'b [u8])> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let mut at = if path[0] == b'/' { ROOT } else { start };
        let mut parts = path.split(|&b| b == b'/').filter(|p| !p.is_empty()).peekable();
        while let Some(part) = parts.next() {
            let last = parts.peek().is_none();
            at = match part {
                b"." => at,
                b".." => self.files.parent(at),
                _ if last => return Ok((at, part)),
                _ => match self.files.child(at, part, false) {
                    Some(n) if self.files.info(n).directory => n,
                    Some(_) => return Err(ENOTDIR),
                    None => return Err(ENOENT),
                },
            };
        }
        Ok((at, b""))
    }

    fn find(&self, start: Node, path: &[u8]) -> Call<Node> {
        let (directory, name) = self.walk(start, path)?;
        if name.is_empty() {
            return Ok(directory);
        }
        let node = self.files.child(directory, name, false).ok_or(ENOENT)?;
        if path.ends_with(b"/") && !self.files.info(node).directory {
            return Err(ENOTDIR);
        }
        Ok(node)
    }

    fn open(&mut self, dirfd: u64, path: u64, flags: u64) -> Call {
        let mut buf = [0; MAX_PATH];
        let path = self.get_path(path, &mut buf)?;
        let flags = flags as u32;
        let what = match path {
            b"/dev/tty" | b"/dev/console" => What::Tty,
            b"/dev/null" => What::Null,
            _ => {
                let start = if path.first() == Some(&b'/') { ROOT } else { self.directory(dirfd)? };
                let node = match self.find(start, path) {
                    Ok(_) if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL => return Err(EEXIST),
                    Err(Stop::Error(2)) if flags & O_CREAT != 0 => {
                        let (directory, name) = self.walk(start, path)?;
                        if path.ends_with(b"/") {
                            return Err(EISDIR);
                        }
                        self.files.create(directory, name, false)?
                    }
                    found => found?,
                };
                let directory = self.files.info(node).directory;
                if directory && flags & (O_ACCMODE | O_CREAT) != 0 {
                    return Err(EISDIR);
                }
                if !directory && flags & O_DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                if !directory && flags & O_TRUNC != 0 && flags & O_ACCMODE != 0 {
                    self.files.resize(node, 0)?;
                }
                What::File(node)
            }
        };
        let o = self.open.iter().position(|o| o.refs == 0).ok_or(EMFILE)?;
        let fd = self.new_fd(o, 0, flags & O_CLOEXEC != 0)?;
        self.open[o] = Open { refs: 1, what, flags, at: 0 };
        if let What::File(node) = what {
            self.files.hold(node);
        }
        Ok(fd)
    }

    fn stat(&mut self, what: What, out: u64) -> Call {
        let zero = Timespec { sec: EPOCH as i64, nsec: 0 };
        // Zero but for what follows.
        let mut s = Stat {
            dev: 1,
            ino: 0,
            nlink: 1,
            mode: S_IFCHR | 0o666,
            uid: 0,
            gid: 0,
            _pad0: 0,
            rdev: 0x103,
            size: 0,
            blksize: PAGE as i64,
            blocks: 0,
            atime: zero,
            mtime: zero,
            ctime: zero,
            _unused: [0; 3],
        };
        match what {
            What::Tty => (s.mode, s.rdev, s.blksize) = (S_IFCHR | 0o620, 0x501, 1024),
            What::Null => {}
            What::File(node) => {
                let info = self.files.info(node);
                s.ino = u64::from(node) + 1;
                s.rdev = 0;
                s.mode = if info.directory { S_IFDIR | 0o755 } else { S_IFREG | 0o644 };
                s.size = info.len as i64;
                s.blocks = info.len.div_ceil(512) as i64;
            }
        }
        self.put(out, &s.to_bytes()).map(|()| 0)
    }

    /// newfstatat and its older relatives.
    fn stat_path(&mut self, dirfd: u64, path: u64, out: u64, flags: u64) -> Call {
        const AT_EMPTY_PATH: u64 = 0x1000;
        let mut buf = [0; MAX_PATH];
        let what = match self.get_path(path, &mut buf)? {
            b"" if flags & AT_EMPTY_PATH != 0 && dirfd as i32 != AT_FDCWD => {
                self.open[self.fd(dirfd)?].what
            }
            b"/dev/tty" | b"/dev/console" => What::Tty,
            b"/dev/null" => What::Null,
            path if path.first() == Some(&b'/') => What::File(self.find(ROOT, path)?),
            path => What::File(self.find(self.directory(dirfd)?, path)?),
        };
        self.stat(what, out)
    }

    /// The file at a path, no device.
    fn node(&mut self, dirfd: u64, path: u64) -> Call<Node> {
        let mut buf = [0; MAX_PATH];
        let path = self.get_path(path, &mut buf)?;
        self.find(self.directory(dirfd)?, path)
    }

    fn make_directory(&mut self, dirfd: u64, path: u64) -> Call {
        let mut buf = [0; MAX_PATH];
        let path = self.get_path(path, &mut buf)?;
        let (parent, name) = self.walk(self.directory(dirfd)?, path)?;
        if name.is_empty() {
            return Err(EEXIST);
        }
        self.files.create(parent, name, true)?;
        Ok(0)
    }

    fn unlink(&mut self, dirfd: u64, path: u64, directory: bool) -> Call {
        let node = self.node(dirfd, path)?;
        match (directory, self.files.info(node).directory) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
        if node == self.cwd {
            self.gap("removing the current directory");
            return Err(EPERM);
        }
        self.files.remove(node)?;
        Ok(0)
    }

    fn getcwd(&mut self, out: u64, size: u64) -> Call {
        // From the end of the buffer, name by name to the root.
        let mut buf = [0u8; MAX_PATH];
        let mut start = MAX_PATH - 1;
        let mut node = self.cwd;
        while node != ROOT {
            let name = self.files.name(node);
            let at = start.checked_sub(name.len() + 1).ok_or(ENAMETOOLONG)?;
            buf[at] = b'/';
            buf[at + 1..start].copy_from_slice(name);
            (start, node) = (at, self.files.parent(node));
        }
        if start == MAX_PATH - 1 {
            start -= 1;
            buf[start] = b'/';
        }
        if size < (MAX_PATH - start) as u64 {
            return Err(Stop::Error(34)); // ERANGE
        }
        self.put(out, &buf[start..])?;
        Ok((MAX_PATH - start) as u64)
    }

    fn list(&mut self, fd: u64, out: u64, room: u64) -> Call {
        let o = self.fd(fd)?;
        let What::File(directory) = self.open[o].what else { return Err(ENOTDIR) };
        if !self.files.info(directory).directory {
            return Err(ENOTDIR);
        }
        let room = u64::from(room as u32);
        let mut done = 0;
        // Its place: 0 ".", 1 "..", then 2 and the entry's number.
        loop {
            let at = self.open[o].at;
            let (node, name, here): (Node, &[u8], u64) = match at {
                0 => (directory, b".", 0),
                1 => (self.files.parent(directory), b"..", 1),
                _ => match u8::try_from(at - 2).ok().and_then(|n| self.files.next(directory, n)) {
                    Some(n) => (n, self.files.name(n), u64::from(n) + 2),
                    None => break,
                },
            };
            let kind = if self.files.info(node).directory { DT_DIR } else { DT_REG };
            let mut record = [0; 64];
            let ino = u64::from(node) + 1;
            let next = here + 1;
            let len = put_dirent64(&mut record, ino, next as i64, kind, name).ok_or(EINVAL)?;
            if done + len as u64 > room {
                if done == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            self.put(out.wrapping_add(done), &record[..len])?;
            self.open[o].at = next;
            done += len as u64;
        }
        Ok(done)
    }

    // --- Reading and writing -----------------------------------------------------

    /// `at`: a place of its own (pread), not the file's.
    fn read(&mut self, fd: u64, buf: u64, count: u64, at: Option<u64>, times: (u64, u64)) -> Call {
        let o = self.fd(fd)?;
        let Open { what, flags, at: place, .. } = self.open[o];
        if flags & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        let mut chunk = [0; 256];
        let node = match what {
            What::Null => return Ok(0),
            What::Tty if at.is_some() => return Err(ESPIPE),
            What::Tty => {
                // Nothing is taken that has nowhere to go.
                let want = count.min(256) as usize;
                if want > 0 {
                    let end = buf.wrapping_add(want as u64 - 1);
                    for page in [buf, end] {
                        let [b] = self.get(page)?;
                        self.put(page, &[b])?;
                    }
                }
                return match self.tty.read(&mut chunk[..want], times.0, times.1) {
                    Input::Got(n) => self.put(buf, &chunk[..n]).map(|()| n as u64),
                    Input::Wait(_) if flags & O_NONBLOCK != 0 => Err(EAGAIN),
                    Input::Wait(until) => Err(wait(until, true)),
                };
            }
            What::File(node) if self.files.info(node).directory => return Err(EISDIR),
            What::File(node) => node,
        };
        let from = at.unwrap_or(place);
        let mut done = 0;
        while done < count {
            let want = (count - done).min(256) as usize;
            let n = self.files.read(node, from.saturating_add(done), &mut chunk[..want]);
            if n == 0 {
                break;
            }
            match self.put(buf.wrapping_add(done), &chunk[..n]) {
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
                Ok(()) => done += n as u64,
            }
        }
        if at.is_none() {
            self.open[o].at = from.saturating_add(done);
        }
        Ok(done)
    }

    fn write(&mut self, fd: u64, buf: u64, count: u64, at: Option<u64>) -> Call {
        let o = self.fd(fd)?;
        let Open { what, flags, at: place, .. } = self.open[o];
        if flags & O_ACCMODE == 0 {
            return Err(EBADF);
        }
        if what == What::Tty && at.is_some() {
            return Err(ESPIPE);
        }
        let from = match what {
            What::File(node) if flags & O_APPEND != 0 => self.files.info(node).len,
            _ => at.unwrap_or(place),
        };
        let count = count.min(MAX_WRITE);
        let mut done = 0;
        while done < count {
            let mut chunk = [0; 256];
            let n = (count - done).min(256) as usize;
            let read = self.space.read(buf.wrapping_add(done), &mut chunk[..n]);
            let written = read.map_err(|_| EFAULT).and_then(|()| match what {
                What::File(node) => {
                    Ok(self.files.write(node, from.saturating_add(done), &chunk[..n])?)
                }
                What::Tty => {
                    self.tty.output(&chunk[..n], &mut |b| self.platform.write(b));
                    Ok(())
                }
                What::Null => Ok(()),
            });
            match written {
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
                Ok(()) => done += n as u64,
            }
        }
        if at.is_none() && matches!(what, What::File(_)) {
            self.open[o].at = from.saturating_add(done);
        }
        Ok(done)
    }

    /// readv and writev: piece by piece, until one falls short.
    fn vector(&mut self, fd: u64, iov: u64, count: u64, times: Option<(u64, u64)>) -> Call {
        self.fd(fd)?;
        if count > 1024 {
            return Err(EINVAL);
        }
        let mut done = 0;
        for n in 0..count {
            let (base, len) = self.get_pair(iov.wrapping_add(16 * n))?;
            if len == 0 {
                continue;
            }
            let moved = match times {
                Some(times) => self.read(fd, base, len, None, times),
                None => self.write(fd, base, len, None),
            };
            match moved {
                Err(_) if done > 0 => break,
                moved => {
                    let n = moved?;
                    done += n;
                    if n < len || done >= MAX_WRITE {
                        break;
                    }
                }
            }
        }
        Ok(done)
    }

    /// sendfile from a file, a piece at a time: the caller goes on.
    fn send_file(&mut self, to: u64, from: u64, offset: u64, count: u64) -> Call {
        let o = self.fd(from)?;
        let What::File(node) = self.open[o].what else { return Err(EINVAL) };
        let at = if offset == 0 { self.open[o].at } else { self.get_u64(offset)? };
        let open = self.open[self.fd(to)?];
        if open.flags & O_ACCMODE == 0 || self.open[o].flags & O_ACCMODE == O_WRONLY {
            return Err(EBADF);
        }
        let mut chunk = [0; 256];
        let want = count.min(256) as usize;
        let n = self.files.read(node, at, &mut chunk[..want]);
        match open.what {
            What::Tty => self.tty.output(&chunk[..n], &mut |b| self.platform.write(b)),
            What::Null => {}
            What::File(_) => return Err(EINVAL), // the caller copies it itself
        }
        let end = at.saturating_add(n as u64);
        if offset == 0 {
            self.open[o].at = end;
        } else {
            self.put(offset, &end.to_le_bytes())?;
        }
        Ok(n as u64)
    }

    fn seek(&mut self, fd: u64, offset: u64, whence: u64) -> Call {
        let o = self.fd(fd)?;
        let What::File(node) = self.open[o].what else { return Err(ESPIPE) };
        let from = match whence {
            0 => 0,
            1 => self.open[o].at,
            2 => self.files.info(node).len,
            _ => return Err(EINVAL),
        };
        let to = from.checked_add_signed(offset as i64).filter(|&t| t <= i64::MAX as u64);
        self.open[o].at = to.ok_or(EINVAL)?;
        Ok(self.open[o].at)
    }

    // --- The terminal, and waiting for it ---------------------------------------

    fn ioctl(&mut self, fd: u64, request: u32, arg: u64) -> Call {
        if self.open[self.fd(fd)?].what != What::Tty {
            return Err(ENOTTY);
        }
        match request {
            TCGETS => {
                let t = self.tty.termios;
                let mut b = [0; 36];
                for (at, v) in [t.iflag, t.oflag, t.cflag, t.lflag].into_iter().enumerate() {
                    b[4 * at..4 * at + 4].copy_from_slice(&v.to_le_bytes());
                }
                b[16] = t.line;
                b[17..].copy_from_slice(&t.cc);
                self.put(arg, &b)?;
            }
            TCSETS | TCSETSW | TCSETSF => {
                let b: [u8; 36] = self.get(arg)?;
                let word = |n: usize| {
                    u32::from_le_bytes([b[4 * n], b[4 * n + 1], b[4 * n + 2], b[4 * n + 3]])
                };
                let mut cc = [0; NCCS];
                cc.copy_from_slice(&b[17..]);
                self.tty.termios = Termios {
                    iflag: word(0),
                    oflag: word(1),
                    cflag: word(2),
                    lflag: word(3),
                    line: b[16],
                    cc,
                };
                if request == TCSETSF {
                    self.tty.flush();
                }
            }
            TIOCGWINSZ => {
                let s = self.tty.size;
                let mut b = [0; 8];
                for (n, v) in [s.row, s.col, s.xpixel, s.ypixel].into_iter().enumerate() {
                    b[2 * n..2 * n + 2].copy_from_slice(&v.to_le_bytes());
                }
                self.put(arg, &b)?;
            }
            TIOCGPGRP | TIOCGSID => self.put(arg, &PID.to_le_bytes())?,
            TIOCSPGRP if self.get_u32(arg)? == PID => {}
            TIOCSPGRP => return Err(EPERM),
            FIONREAD => {
                let n = self.tty.available() as u32;
                self.put(arg, &n.to_le_bytes())?;
            }
            TCFLSH => {
                if arg != 1 {
                    self.tty.flush();
                }
            }
            _ => {
                self.unknown(request, "a terminal request");
                return Err(ENOTTY);
            }
        }
        Ok(0)
    }

    fn is_tty(&self, fd: u64) -> bool {
        self.fd(fd).is_ok_and(|o| self.open[o].what == What::Tty)
    }

    /// What poll says of a descriptor.
    fn state(&self, fd: u64) -> Option<i16> {
        let what = self.open[self.fd(fd).ok()?].what;
        let input = what != What::Tty || self.tty.is_ready();
        Some(POLLOUT | if input { POLLIN } else { 0 })
    }

    fn poll(&mut self, fds: u64, count: u64, now: u64, until: Option<u64>) -> Call {
        if count > MAX_FDS as u64 {
            return Err(EINVAL);
        }
        let (mut found, mut tty) = (0, false);
        for n in 0..count {
            let at = fds.wrapping_add(8 * n);
            let b: [u8; 8] = self.get(at)?;
            let fd = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let events = i16::from_le_bytes([b[4], b[5]]);
            let state = match u64::try_from(fd) {
                Err(_) => 0,
                Ok(fd) => {
                    tty |= self.is_tty(fd) && events & POLLIN != 0;
                    self.state(fd).map_or(POLLNVAL, |s| s & events)
                }
            };
            self.put(at.wrapping_add(6), &state.to_le_bytes())?;
            found += u64::from(state != 0);
        }
        wait_or(found, now, until, tty)
    }

    /// select's three sets; `until` as for poll.
    fn select(&mut self, a: [u64; 6], now: u64, until: Option<u64>) -> Call {
        if a[0] as i32 as u32 > 1024 {
            return Err(EINVAL);
        }
        let count = (a[0] as usize).min(64);
        let sets = [(a[1], POLLIN), (a[2], POLLOUT), (a[3], 0)];
        let mut asked = [0u64; 3];
        let mut ready = [0u64; 3];
        let (mut found, mut tty) = (0, false);
        for (n, (at, event)) in sets.into_iter().enumerate() {
            if at == 0 || count == 0 {
                continue;
            }
            asked[n] = self.get_u64(at)?;
            for fd in (0..count as u64).filter(|fd| asked[n] >> fd & 1 != 0) {
                tty |= self.is_tty(fd) && event == POLLIN;
                if self.state(fd).ok_or(EBADF)? & event != 0 {
                    ready[n] |= 1 << fd;
                    found += 1;
                }
            }
        }
        wait_or(found, now, until, tty)?;
        for (n, (at, _)) in sets.into_iter().enumerate() {
            if at != 0 && count > 0 {
                self.put(at, &ready[n].to_le_bytes())?;
            }
        }
        Ok(found)
    }

    // --- Memory ----------------------------------------------------------------

    fn set_brk(&mut self, to: u64) -> u64 {
        let page = |b: u64| b.div_ceil(PAGE as u64) as u32;
        if to >= u64::from(self.heap) << 12 && to <= u64::from(MAP_TOP) << 12 {
            let (old, new) = (page(self.brk), page(to));
            let done = if new > old {
                self.space.is_unmapped(old, new)
                    && self.space.map_zeros(old, new, linux_protect(3)).is_ok()
            } else {
                new == old || self.space.unmap(new, old).is_ok()
            };
            if done {
                self.brk = to;
            }
        }
        self.brk
    }

    /// A page-aligned range of user memory, in pages.
    fn range(&self, at: u64, len: u64) -> Call<(u32, u32)> {
        let end = at.checked_add(len).filter(|&e| e <= u64::from(STACK_END) << 12);
        let end = end.ok_or(ENOMEM)?.div_ceil(PAGE as u64) as u32;
        if at.is_multiple_of(PAGE as u64) { Ok(((at >> 12) as u32, end)) } else { Err(EINVAL) }
    }

    fn mmap(&mut self, a: [u64; 6]) -> Call {
        const FIXED: u64 = 0x10;
        const ANONYMOUS: u64 = 0x20;
        const FIXED_NOREPLACE: u64 = 0x10_0000;
        let [at, len, prot, flags, fd, _] = a;
        if len == 0 || !matches!(flags & 3, 1..=3) {
            return Err(EINVAL);
        }
        if flags & ANONYMOUS == 0 {
            self.fd(fd)?;
            self.unknown(9, "a mapped file");
            return Err(ENODEV);
        }
        let hint = at & !0xfff;
        let (start, end) = if flags & (FIXED | FIXED_NOREPLACE) != 0 {
            let (start, end) = self.range(at, len)?;
            if start < 0x10 {
                return Err(EPERM);
            }
            if flags & FIXED_NOREPLACE != 0 && !self.space.is_unmapped(start, end) {
                return Err(EEXIST);
            }
            (start, end)
        } else {
            let (_, pages) = self.range(0, len)?;
            let hinted = self.range(hint, len).ok();
            let hinted = hinted.filter(|&(s, e)| s >= 0x10 && self.space.is_unmapped(s, e));
            match hinted {
                Some(range) => range,
                None => {
                    let start = self.space.free_below(MAP_TOP, pages).ok_or(ENOMEM)?;
                    (start, start + pages)
                }
            }
        };
        self.space.map_zeros(start, end, linux_protect(prot as u32))?;
        Ok(u64::from(start) << 12)
    }

    // --- Threads -----------------------------------------------------------------

    fn clone(&mut self, i: usize, a: [u64; 6]) -> Call {
        // VM, FS, FILES, SIGHAND, THREAD: a thread. Anything else is fork.
        const THREAD: u64 = 0x1_0f00;
        const KNOWN: u64 = THREAD | 0x4_0000 | 0x8_0000 | 0x10_0000 | 0x20_0000 | 0x100_0000;
        let [flags, stack, parent_tid, child_tid, tls, _] = a;
        // The exit signal's byte means nothing for a thread; DETACHED
        // (0x400000) does nothing.
        let flags = flags & !0x40_00ff;
        if flags & THREAD != THREAD || flags & !KNOWN != 0 {
            self.unknown(56, "a second process");
            return Err(ENOSYS);
        }
        let Some(t) = &self.threads[i] else { return Err(Stop::Gone) };
        let (mut cpu, blocked) = (t.cpu.clone(), t.blocked);
        cpu.stats = Default::default();
        cpu.gpr[RAX] = 0;
        if stack != 0 {
            cpu.gpr[RSP] = stack;
        }
        if flags & 0x8_0000 != 0 {
            cpu.fs_base = tls;
        }
        let clear = if flags & 0x20_0000 != 0 { child_tid } else { 0 };
        let tid = self.new_thread(cpu, clear, blocked).ok_or(EAGAIN)?;
        if flags & 0x10_0000 != 0 {
            let _ = self.put(parent_tid, &tid.to_le_bytes());
        }
        if flags & 0x100_0000 != 0 {
            let _ = self.put(child_tid, &tid.to_le_bytes());
        }
        Ok(tid.into())
    }

    fn end_thread(&mut self, i: usize, status: u32) -> Call {
        if let Some(t) = self.threads[i].take()
            && t.clear_tid != 0
            && self.put(t.clear_tid, &[0; 4]).is_ok()
        {
            self.wake(t.clear_tid, 1, u32::MAX);
        }
        if self.threads.iter().all(Option::is_none) {
            self.exit = Some(status);
        }
        Err(Stop::Gone)
    }

    fn wake(&mut self, word: u64, most: u32, bits: u32) -> u64 {
        let mut woken = 0;
        for t in self.threads.iter_mut().flatten() {
            if woken < most
                && let Some(Wait { futex: (w, b), .. }) = t.wait
                && b & bits != 0
                && w == word
            {
                (t.wait, t.since) = (None, None);
                t.cpu.gpr[RAX] = 0;
                woken += 1;
            }
        }
        woken.into()
    }

    fn futex(&mut self, a: [u64; 6], now: u64) -> Call {
        let [word, op, value, time, _, bits] = a;
        // PRIVATE (128) changes nothing for one process.
        let (command, realtime) = (op as u32 & 0x7f, op & 256 != 0);
        let bits = if command >= 9 { bits as u32 } else { u32::MAX };
        if !matches!(command, 0 | 1 | 9 | 10) || realtime && command != 9 {
            self.unknown(202, "a futex operation");
            return Err(ENOSYS);
        }
        if !word.is_multiple_of(4) || bits == 0 {
            return Err(EINVAL);
        }
        if command & 1 == 1 && command != 9 || command == 10 {
            return Ok(self.wake(word, value as u32, bits));
        }
        let until = match (time, command) {
            (0, _) => None,
            (at, 0) => Some(now.saturating_add(self.get_time(at, 1_000_000_000)?)),
            (at, _) => {
                let t = self.get_time(at, 1_000_000_000)?;
                Some(if realtime { t.saturating_sub(EPOCH * SECOND) } else { t })
            }
        };
        if self.get_u32(word)? != value as u32 {
            return Err(EAGAIN);
        }
        let late = Then::Return(error(ETIMEDOUT));
        Err(Stop::Wait(Wait { until, input: false, futex: (word, bits), late }))
    }

    // --- Signals -------------------------------------------------------------------

    fn sigaction(&mut self, signal: u64, new: u64, old: u64, size: u64) -> Call {
        let n = signal as usize;
        if size != 8 || !(1..=64).contains(&n) || new != 0 && (n == 9 || n == 19) {
            return Err(EINVAL);
        }
        let action = match new {
            0 => None,
            at => {
                let mut action = [0; 4];
                for (field, v) in (0..).zip(&mut action) {
                    *v = self.get_u64(at.wrapping_add(8 * field))?;
                }
                Some(action)
            }
        };
        let Some(slot) = self.actions.get_mut(n) else {
            self.unknown(13, "a real-time signal's action");
            return Err(EINVAL);
        };
        let was = *slot;
        if let Some(action) = action {
            *slot = action;
        }
        if old != 0 {
            for (field, v) in (0..).zip(was) {
                self.put(old.wrapping_add(8 * field), &v.to_le_bytes())?;
            }
        }
        Ok(0)
    }

    fn sigprocmask(&mut self, i: usize, a: [u64; 6]) -> Call {
        let [how, new, old, size, ..] = a;
        if size != 8 {
            return Err(EINVAL);
        }
        let set = if new == 0 { None } else { Some(self.get_u64(new)?) };
        let Some(t) = &mut self.threads[i] else { return Err(Stop::Gone) };
        let was = t.blocked;
        if let Some(set) = set {
            t.blocked = match how {
                0 => was | set,
                1 => was & !set,
                2 => set,
                _ => return Err(EINVAL),
            };
            let now = core::mem::take(&mut self.pending);
            for signal in (1..32).filter(|s| now >> (s - 1) & 1 != 0) {
                self.signal(signal);
            }
        }
        self.put_if(old, &was.to_le_bytes())?;
        Ok(0)
    }

    fn kill(&mut self, id: u64, signal: u64, thread: bool) -> Call {
        let id = id as i32;
        let known = if thread {
            self.threads.iter().flatten().any(|t| t.tid as i32 == id)
        } else {
            matches!(id, 0 | -1) || id.unsigned_abs() == PID
        };
        match signal as u32 {
            65.. => Err(EINVAL),
            _ if !known => Err(ESRCH),
            0 => Ok(0),
            signal => {
                self.signal(signal);
                if self.exit.is_some() { Err(Stop::Gone) } else { Ok(0) }
            }
        }
    }

    // --- The system calls ------------------------------------------------------------

    /// `since`: when the call was first made; `now` the first time.
    fn call(&mut self, i: usize, number: u32, a: [u64; 6], now: u64, since: u64) -> Call {
        let [a0, a1, a2, a3, a4, _] = a;
        let cwd = AT_FDCWD as u64;
        let after = |time: u64| Some(since.saturating_add(time));
        Ok(match number {
            0 => self.read(a0, a1, a2, None, (now, since))?,
            1 => self.write(a0, a1, a2, None)?,
            2 => self.open(cwd, a0, a1)?,
            3 => self.close(a0)?,
            4 | 6 => self.stat_path(cwd, a0, a1, 0)?,
            5 => {
                let what = self.open[self.fd(a0)?].what;
                self.stat(what, a1)?
            }
            7 => {
                // Negative: for ever.
                let until = u64::try_from(a2 as i32).ok().and_then(|ms| after(ms * 10_000));
                self.poll(a0, a1, now, until)?
            }
            8 => self.seek(a0, a1, a2)?,
            9 => self.mmap(a)?,
            10 => {
                let (start, end) = self.range(a0, a1)?;
                if start < end {
                    if !self.space.is_mapped(start, end) {
                        return Err(ENOMEM);
                    }
                    self.space.reprotect(start, end, linux_protect(a2 as u32))?;
                }
                0
            }
            11 => {
                let (start, end) = self.range(a0, a1).map_err(|_| EINVAL)?;
                if start >= end {
                    return Err(EINVAL);
                }
                self.space.unmap(start, end)?;
                0
            }
            12 => self.set_brk(a0),
            13 => self.sigaction(a0, a1, a2, a3)?,
            14 => self.sigprocmask(i, a)?,
            16 => self.ioctl(a0, a1 as u32, a2)?,
            17 => self.read(a0, a1, a2, Some(a3), (now, since))?,
            18 => self.write(a0, a1, a2, Some(a3))?,
            19 => self.vector(a0, a1, a2, Some((now, since)))?,
            20 => self.vector(a0, a1, a2, None)?,
            21 | 269 | 439 => {
                // access, faccessat, faccessat2: root may do anything.
                let (directory, path) = if number == 21 { (cwd, a0) } else { (a0, a1) };
                self.node(directory, path)?;
                0
            }
            23 | 270 => {
                // A timeval for select, a timespec for pselect6; both say
                // on return how much of it was left.
                let unit = if number == 23 { 1_000_000 } else { 1_000_000_000 };
                let until = if a4 == 0 { None } else { after(self.get_time(a4, unit)?) };
                let found = self.select(a, now, until)?;
                if let Some(until) = until {
                    let left = until.saturating_sub(now);
                    self.put_pair(a4, left / SECOND, left % SECOND * (unit / 1_000_000) / 10)?;
                }
                found
            }
            24 => 0,
            28 => {
                let (start, end) = self.range(a0, a1)?;
                if a2 as u32 == 4 {
                    self.space.forget(start, end); // DONTNEED; the rest is advice
                }
                0
            }
            32 => self.duplicate(a0, 0, false)?,
            33 | 292 => {
                let to = a1 as u32 as usize;
                let from = self.fd(a0)?;
                if to >= MAX_FDS {
                    return Err(EBADF);
                }
                if a0 as u32 == a1 as u32 {
                    return if number == 33 { Ok(a1) } else { Err(EINVAL) };
                }
                let _ = self.close(a1);
                self.open[from].refs += 1;
                self.fds[to] = Some((from as u8, number == 292 && a2 as u32 & O_CLOEXEC != 0));
                to as u64
            }
            35 | 230 => {
                // nanosleep(time, left), clock_nanosleep(clock, flags, time, left)
                let time = self.get_time(if number == 35 { a0 } else { a2 }, 1_000_000_000)?;
                let until = match number {
                    230 if a1 & 1 != 0 && a0 == 0 => time.saturating_sub(EPOCH * SECOND),
                    230 if a1 & 1 != 0 => time,
                    _ => since.saturating_add(time),
                };
                if until > now {
                    return Err(wait(Some(until), false));
                }
                0
            }
            // getpid, gettid
            39 => PID.into(),
            186 => self.threads[i].as_ref().map_or(0, |t| t.tid.into()),
            40 => self.send_file(a0, a1, a2, a3)?,
            56 => self.clone(i, a)?,
            57 | 58 => {
                self.unknown(number, "a second process");
                return Err(ENOSYS);
            }
            60 => self.end_thread(i, a0 as u32 & 0xff)?,
            61 => return Err(ECHILD),
            62 => self.kill(a0, a1, false)?,
            200 => self.kill(a0, a1, true)?,
            234 if a0 as u32 == PID => self.kill(a1, a2, true)?,
            234 => return Err(ESRCH),
            63 => {
                let fields: [&[u8]; 6] = [
                    b"Linux",
                    b"gala",
                    b"6.18.0-gala-micro",
                    b"#1 gala micro",
                    b"x86_64",
                    b"(none)",
                ];
                let mut b = [0; 6 * 65];
                for (to, field) in b.chunks_mut(65).zip(fields) {
                    to[..field.len()].copy_from_slice(field);
                }
                self.put(a0, &b)?;
                0
            }
            72 => {
                let o = self.fd(a0)?;
                let n = a0 as u32 as usize;
                match a1 as u32 {
                    0 | 1030 if a2 >= MAX_FDS as u64 => return Err(EINVAL),
                    0 | 1030 => self.duplicate(a0, a2, a1 as u32 == 1030)?,
                    1 => self.fds[n].map_or(0, |(_, cloexec)| cloexec.into()),
                    2 => {
                        self.fds[n] = Some((o as u8, a2 & 1 != 0));
                        0
                    }
                    3 => u64::from(self.open[o].flags & !(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC)),
                    4 => {
                        const SET: u32 = O_APPEND | O_NONBLOCK;
                        let f = &mut self.open[o].flags;
                        *f = *f & !SET | a2 as u32 & SET;
                        0
                    }
                    _ => {
                        self.unknown(number, "an fcntl command");
                        return Err(EINVAL);
                    }
                }
            }
            74 | 75 => self.fd(a0).map(|_| 0)?,
            77 => {
                let Open { what, flags, .. } = self.open[self.fd(a0)?];
                let What::File(node) = what else { return Err(EINVAL) };
                if flags & O_ACCMODE == 0 || a1 > i64::MAX as u64 {
                    return Err(EINVAL);
                }
                self.files.resize(node, a1)?;
                0
            }
            79 => self.getcwd(a0, a1)?,
            80 => {
                let node = self.node(cwd, a0)?;
                if !self.files.info(node).directory {
                    return Err(ENOTDIR);
                }
                self.cwd = node;
                0
            }
            83 => self.make_directory(cwd, a0)?,
            258 => self.make_directory(a0, a1)?,
            84 => self.unlink(cwd, a0, true)?,
            87 => self.unlink(cwd, a0, false)?,
            263 => self.unlink(a0, a1, a2 & 0x200 != 0)?,
            89 | 267 => {
                let (path, out, room) = if number == 89 { (a0, a1, a2) } else { (a1, a2, a3) };
                let mut buf = [0; MAX_PATH];
                if self.get_path(path, &mut buf)? == b"/proc/self/exe" {
                    let name = self.name.as_bytes();
                    let n = (5 + name.len()).min(MAX_PATH).min(room as usize);
                    let mut exe = [0; MAX_PATH];
                    exe[..5].copy_from_slice(b"/bin/");
                    for (to, from) in exe[5..].iter_mut().zip(name) {
                        *to = *from;
                    }
                    self.put(out, &exe[..n])?;
                    return Ok(n as u64);
                }
                self.node(if number == 89 { cwd } else { a0 }, path)?;
                return Err(EINVAL); // not a link: there are none
            }
            95 => core::mem::replace(&mut self.umask, a0 as u32 & 0o777).into(),
            96 => {
                if a0 != 0 {
                    self.put_pair(a0, EPOCH + now / SECOND, now % SECOND / 10)?;
                }
                0
            }
            97 => self.limits(a0, a1)?,
            302 => {
                if a2 != 0 {
                    self.unknown(number, "setting a resource limit");
                    return Err(EPERM);
                }
                if !matches!(a0 as u32, 0 | PID) {
                    return Err(ESRCH);
                }
                if a3 == 0 { 0 } else { self.limits(a1, a3)? }
            }
            99 => {
                // struct sysinfo: uptime, total and free RAM, one process.
                let (total, used) = (self.space.frames(), self.space.in_use());
                let mut b = [0; 112];
                b[..8].copy_from_slice(&(now / SECOND).to_le_bytes());
                b[32..40].copy_from_slice(&((total * PAGE) as u64).to_le_bytes());
                b[40..48].copy_from_slice(&(((total - used) * PAGE) as u64).to_le_bytes());
                b[80] = 1;
                b[104] = 1; // mem_unit
                self.put(a0, &b)?;
                0
            }
            // The user and group: root.
            102 | 104 | 107 | 108 => 0,
            110 => 1,
            111 | 121 | 124 => PID.into(),
            157 => match a0 as u32 {
                15 => {
                    let mut title = [0; 16];
                    let mut buf = [0; MAX_PATH];
                    let name = self.get_path(a1, &mut buf)?;
                    let n = name.len().min(15);
                    title[..n].copy_from_slice(&name[..n]);
                    self.title = title;
                    0
                }
                16 => {
                    let title = self.title;
                    self.put(a1, &title)?;
                    0
                }
                _ => {
                    self.unknown(number, "a prctl option");
                    return Err(EINVAL);
                }
            },
            158 => {
                let Some(t) = &mut self.threads[i] else { return Err(Stop::Gone) };
                match a0 as u32 {
                    // Up to where Linux takes a base (arch_prctl_test).
                    0x1001 | 0x1002 if a1 >= 0x7fff_ffff_f000 => return Err(EPERM),
                    0x1001 => t.cpu.gs_base = a1,
                    0x1002 => t.cpu.fs_base = a1,
                    0x1003 | 0x1004 => {
                        let base = if a0 as u32 == 0x1003 { t.cpu.fs_base } else { t.cpu.gs_base };
                        self.put(a1, &base.to_le_bytes())?;
                    }
                    _ => return Err(EINVAL),
                }
                0
            }
            201 => {
                self.put_if(a0, &(EPOCH + now / SECOND).to_le_bytes())?;
                EPOCH + now / SECOND
            }
            202 => self.futex(a, now)?,
            217 => self.list(a0, a1, a2)?,
            218 => {
                let Some(t) = &mut self.threads[i] else { return Err(Stop::Gone) };
                t.clear_tid = a0;
                t.tid.into()
            }
            // clock_gettime: the date, the time since the start, or the
            // program's own, which is all of it.
            228 => {
                let date = match a0 as u32 {
                    0 | 5 => EPOCH,
                    1..=4 | 6 | 7 => 0,
                    _ => return Err(EINVAL),
                };
                self.put_pair(a1, date + now / SECOND, now % SECOND * 100)?;
                0
            }
            229 => {
                if a0 as u32 > 7 {
                    return Err(EINVAL);
                }
                if a1 != 0 {
                    self.put_pair(a1, 0, 100)?;
                }
                0
            }
            231 => {
                self.exit = Some(a0 as u32 & 0xff);
                return Err(Stop::Gone);
            }
            257 => self.open(a0, a1, a2)?,
            262 => self.stat_path(a0, a1, a2, a3)?,
            271 => {
                let until = if a2 == 0 { None } else { after(self.get_time(a2, 1_000_000_000)?) };
                let found = self.poll(a0, a1, now, until)?;
                if let Some(until) = until {
                    let left = until.saturating_sub(now);
                    self.put_pair(a2, left / SECOND, left % SECOND * 100)?;
                }
                found
            }
            318 => {
                self.unknown(number, "random numbers better than the clock's");
                self.random_bytes(a0, a1.min(256))?
            }
            _ => {
                let what = match number {
                    59 | 322 => "running another program",
                    22 | 293 => "a pipe",
                    273 => "robust futexes",
                    334 => "restartable sequences",
                    _ => "a system call",
                };
                self.unknown(number, what);
                return Err(ENOSYS);
            }
        })
    }

    fn limits(&mut self, which: u64, out: u64) -> Call {
        let (soft, hard) = match which as u32 {
            3 => (u64::from(STACK_PAGES) << 12, u64::MAX),
            7 => (MAX_FDS as u64, MAX_FDS as u64),
            0..=15 => (u64::MAX, u64::MAX),
            _ => return Err(EINVAL),
        };
        self.put_pair(out, soft, hard).map(|()| 0)
    }
}

/// A failed call's value.
fn error(errno: u16) -> u64 {
    u64::from(errno).wrapping_neg()
}

/// The call is made again at `until`, or when there is `input`.
fn wait(until: Option<u64>, input: bool) -> Stop {
    Stop::Wait(Wait { until, input, futex: (0, 0), late: Then::Retry })
}

/// What poll and select found, or a wait for more; `input`: the terminal's
/// is among it.
fn wait_or(found: u64, now: u64, until: Option<u64>, input: bool) -> Call {
    if found > 0 || until.is_some_and(|t| t <= now) { Ok(found) } else { Err(wait(until, input)) }
}
