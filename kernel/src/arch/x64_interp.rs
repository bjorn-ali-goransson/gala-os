//! The x86-64 interpreter's platform side (ARCHITECTURE "The x86-64
//! interpreter"): a thread's program code runs in `x64emu` instead of on
//! the processor, its memory reached through the process's
//! `SoftSpace` (a software TLB over the space's page map, the frames'
//! bytes through the HHDM; never the program's own mapping), its system
//! calls and exceptions handed to the platform (`Host`) as the
//! processor's would be. Used by gala-um's `--interp` (hosted/entry.rs)
//! and, from WA milestone 2 step 10, by the web platform.
//!
//! The thread's x87/SSE state lives in `FX` (an FXSAVE image) whenever
//! the interpreter is not running: before the thread's first entry and
//! while the NT layer serves a system call or an exception, which is when
//! `xsave`/`xrstor`/`set_mxcsr` are called.
//!
//! Limit until the deferred frame frees (WA milestone 2 step 8): a
//! translation is checked against the space's generation at every access,
//! but a frame another thread unmaps and frees during one instruction's
//! access to it can still be written.

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

use x64emu::{Bus, Cpu, Exit, MemFault};

use crate::arch::soft_space::{Mirror, SpaceLock};
use crate::arch::syscall::UserRegs;
use crate::arch::xstate::{self, XState};

/// Instructions between looks at what is pending for the thread
/// (`Host::take_interrupt`: a suspension, an APC).
const BUDGET: u64 = 100_000;
/// The software TLB's entries (direct-mapped by page number).
const TLB_ENTRIES: usize = 256;
const PAGE: u64 = 0x1000;

/// What the platform does when interpreted code leaves the interpreter.
/// Each returns the registers the thread resumes with, after the
/// platform's user-return hook.
pub trait Host {
    /// SYSCALL: `regs` with rip after the instruction, `number` from rax.
    fn syscall(regs: &UserRegs, number: u64) -> UserRegs;
    /// A processor exception (`cr2`: a page fault's address).
    fn exception(regs: &UserRegs, vector: u64, error: u64, cr2: Option<u64>) -> UserRegs;
    /// Something asked the thread to pass through the user-return hook.
    fn interrupted(regs: &UserRegs) -> UserRegs;
    /// Whether `Threads::interrupt` asked for that since the last call.
    fn take_interrupt() -> bool;
}

std::thread_local! {
    /// The thread's FXSAVE image while the interpreter is not running.
    static FX: RefCell<[u8; xstate::LEGACY_SIZE]> =
        RefCell::new(*XState::initial().legacy());
    /// The image of the instruction this thread reported last as
    /// unimplemented (a repeat is not warned about again).
    static LAST_GAP: Cell<u64> = const { Cell::new(0) };
}

/// The program's x87/SSE state (no AVX: the profile has no XSAVE).
pub fn xsave() -> XState {
    FX.with(|f| XState::from_legacy(&f.borrow()))
}

/// Makes `state`'s x87/SSE part what the program resumes with.
pub fn xrstor(state: &XState) {
    FX.with(|f| *f.borrow_mut() = *state.legacy());
}

pub fn set_mxcsr(value: u32) {
    FX.with(|f| f.borrow_mut()[24..28].copy_from_slice(&value.to_le_bytes()));
}

/// The state components programs can use under the interpreter.
pub fn xstate_enabled() -> u64 {
    xstate::LEGACY
}

/// The guest's CPUID (`x64emu::cpuid`, the one profile).
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    x64emu::cpuid::query(leaf, sub)
}

// ---- counters ---------------------------------------------------------

static RETIRED: AtomicU64 = AtomicU64::new(0);
static NANOS: AtomicU64 = AtomicU64::new(0);
static SYSCALLS: AtomicU64 = AtomicU64::new(0);
static EXCEPTIONS: AtomicU64 = AtomicU64::new(0);
static UNIMPLEMENTED: AtomicU64 = AtomicU64::new(0);
static TLB_MISSES: AtomicU64 = AtomicU64::new(0);
static TLB_LOOKUPS: AtomicU64 = AtomicU64::new(0);

/// The run's counters as one line (`x64emu: <image>: N instructions in
/// T ms (M/s); ...`), printed when the program has ended.
pub fn report(image: &str) {
    let n = RETIRED.load(Ordering::Relaxed);
    let ns = NANOS.load(Ordering::Relaxed);
    // Thousandths of a million instructions per second.
    let rate = u64::try_from(u128::from(n) * 1_000_000 / u128::from(ns.max(1))).unwrap_or(u64::MAX);
    crate::info!(
        "x64emu: {image}: {n} instructions in {}.{:03} ms ({}.{:03} M/s); {} system calls, {} \
         exceptions (page faults included), {} unimplemented; {} TLB misses in {} lookups",
        ns / 1_000_000,
        ns / 1000 % 1000,
        rate / 1000,
        rate % 1000,
        SYSCALLS.load(Ordering::Relaxed),
        EXCEPTIONS.load(Ordering::Relaxed),
        UNIMPLEMENTED.load(Ordering::Relaxed),
        TLB_MISSES.load(Ordering::Relaxed),
        TLB_LOOKUPS.load(Ordering::Relaxed),
    );
}

// ---- memory -----------------------------------------------------------

#[derive(Clone, Copy)]
struct Entry {
    /// The page (u64::MAX: empty).
    page: u64,
    /// Its bytes' address in the HHDM.
    host: usize,
    read: bool,
    write: bool,
    exec: bool,
}

const EMPTY: Entry = Entry { page: u64::MAX, host: 0, read: false, write: false, exec: false };

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Fetch,
}

/// The interpreter's view of a process's space.
struct SpaceBus<'a, M: Mirror> {
    space: &'a SpaceLock<M>,
    /// The space's generation the entries were made under.
    generation: u64,
    tlb: [Entry; TLB_ENTRIES],
    lookups: u64,
    misses: u64,
}

impl<M: Mirror> SpaceBus<'_, M> {
    /// The host address of `addr`, if the program may access it so.
    fn translate(&mut self, addr: u64, access: Access) -> Result<usize, MemFault> {
        let page = addr & !(PAGE - 1);
        let generation = self.space.generation();
        if generation != self.generation {
            self.tlb = [EMPTY; TLB_ENTRIES];
            self.generation = generation;
        }
        self.lookups += 1;
        let slot = (page / PAGE) as usize % TLB_ENTRIES;
        if self.tlb[slot].page != page {
            self.misses += 1;
            let found = self.space.lock().host_page(page);
            let fault = MemFault {
                addr,
                present: false,
                write: access == Access::Write,
                fetch: access == Access::Fetch,
            };
            let (host, flags) = found.ok_or(fault)?;
            self.tlb[slot] = Entry {
                page,
                host,
                read: flags.user,
                write: flags.user && flags.writable,
                exec: flags.user && flags.executable,
            };
        }
        let e = self.tlb[slot];
        let allowed = match access {
            Access::Read => e.read,
            Access::Write => e.write,
            Access::Fetch => e.exec,
        };
        if !allowed {
            return Err(MemFault {
                addr,
                present: true,
                write: access == Access::Write,
                fetch: access == Access::Fetch,
            });
        }
        Ok(e.host + (addr & (PAGE - 1)) as usize)
    }

    /// The host addresses of `len` bytes at `addr` (one or two pages),
    /// every page checked before anything is touched.
    fn span(
        &mut self,
        addr: u64,
        len: usize,
        access: Access,
    ) -> Result<[(usize, usize); 2], MemFault> {
        let first = ((PAGE - (addr & (PAGE - 1))) as usize).min(len);
        let a = self.translate(addr, access)?;
        if first == len {
            return Ok([(a, len), (0, 0)]);
        }
        let b = self.translate(addr.wrapping_add(first as u64), access)?;
        Ok([(a, first), (b, len - first)])
    }
}

/// Reads `buf.len()` bytes at host address `at`: one atomic load when it
/// is a naturally aligned 1, 2, 4 or 8 bytes (x86's ordering: acquire),
/// else byte by byte.
fn read_host(at: usize, buf: &mut [u8]) {
    let aligned = at.is_multiple_of(buf.len());
    // SAFETY: `at..at + buf.len()` lies in one frame of the HHDM that the
    // space maps for the program (`translate`); frames are never unmapped
    // from the HHDM. Other threads access it only atomically or byte-wise,
    // as here (the module's limit names a frame freed meanwhile).
    unsafe {
        match buf.len() {
            8 if aligned => buf.copy_from_slice(
                &AtomicU64::from_ptr(at as *mut u64).load(Ordering::Acquire).to_le_bytes(),
            ),
            4 if aligned => buf.copy_from_slice(
                &AtomicU32::from_ptr(at as *mut u32).load(Ordering::Acquire).to_le_bytes(),
            ),
            2 if aligned => buf.copy_from_slice(
                &AtomicU16::from_ptr(at as *mut u16).load(Ordering::Acquire).to_le_bytes(),
            ),
            _ => {
                for (k, b) in buf.iter_mut().enumerate() {
                    *b = AtomicU8::from_ptr((at + k) as *mut u8).load(Ordering::Relaxed);
                }
            }
        }
    }
}

/// Writes `data` at host address `at` (see `read_host`; release).
fn write_host(at: usize, data: &[u8]) {
    let aligned = at.is_multiple_of(data.len());
    let word = |n: usize| {
        let mut w = [0u8; 8];
        w[..n].copy_from_slice(&data[..n]);
        u64::from_le_bytes(w)
    };
    // SAFETY: as in `read_host`, for a page the program may write.
    unsafe {
        match data.len() {
            8 if aligned => AtomicU64::from_ptr(at as *mut u64).store(word(8), Ordering::Release),
            4 if aligned => {
                AtomicU32::from_ptr(at as *mut u32).store(word(4) as u32, Ordering::Release)
            }
            2 if aligned => {
                AtomicU16::from_ptr(at as *mut u16).store(word(2) as u16, Ordering::Release)
            }
            _ => {
                for (k, &b) in data.iter().enumerate() {
                    AtomicU8::from_ptr((at + k) as *mut u8).store(b, Ordering::Relaxed);
                }
            }
        }
    }
}

/// What makes a 16-byte or split compare-and-exchange atomic: one of a
/// few locks chosen by address. Such an access is atomic against the
/// other locked accesses to the same address (CMPXCHG16B against
/// CMPXCHG16B), not against plain stores (a named limit).
static STRIPES: [crate::sync::IrqMutex<()>; 16] = [const { crate::sync::IrqMutex::new(()) }; 16];

impl<M: Mirror> Bus for SpaceBus<'_, M> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let [(a, n), (b, m)] = self.span(addr, buf.len(), Access::Read)?;
        read_host(a, &mut buf[..n]);
        if m != 0 {
            read_host(b, &mut buf[n..]);
        }
        Ok(())
    }

    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let [(a, n), (b, m)] = self.span(addr, data.len(), Access::Write)?;
        write_host(a, &data[..n]);
        if m != 0 {
            write_host(b, &data[n..]);
        }
        Ok(())
    }

    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let first = ((PAGE - (addr & (PAGE - 1))) as usize).min(buf.len());
        match self.translate(addr, Access::Fetch) {
            Ok(a) => read_host(a, &mut buf[..first]),
            Err(f) => return (0, Some(f)),
        }
        if first == buf.len() {
            return (first, None);
        }
        match self.translate(addr.wrapping_add(first as u64), Access::Fetch) {
            Ok(b) => {
                read_host(b, &mut buf[first..]);
                (buf.len(), None)
            }
            Err(f) => (first, Some(f)),
        }
    }

    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let len = usize::from(size);
        let [(a, n), (b, m)] = self.span(addr, len, Access::Write)?;
        if m == 0 && a.is_multiple_of(len) && len <= 8 {
            let (e, w) = (expected as u64, new as u64);
            // SAFETY: as in `read_host`: an aligned value inside one frame
            // the program may write.
            let found = unsafe {
                match len {
                    1 => u64::from(
                        match AtomicU8::from_ptr(a as *mut u8).compare_exchange(
                            e as u8,
                            w as u8,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    2 => u64::from(
                        match AtomicU16::from_ptr(a as *mut u16).compare_exchange(
                            e as u16,
                            w as u16,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    4 => u64::from(
                        match AtomicU32::from_ptr(a as *mut u32).compare_exchange(
                            e as u32,
                            w as u32,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        ) {
                            Ok(v) | Err(v) => v,
                        },
                    ),
                    _ => match AtomicU64::from_ptr(a as *mut u64).compare_exchange(
                        e,
                        w,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(v) | Err(v) => v,
                    },
                }
            };
            return Ok(u128::from(found));
        }
        let _stripe = STRIPES[(addr / 16) as usize % STRIPES.len()].lock();
        let mut old = [0u8; 16];
        read_host(a, &mut old[..n]);
        if m != 0 {
            read_host(b, &mut old[n..len]);
        }
        let found = u128::from_le_bytes(old);
        if found == expected {
            let bytes = new.to_le_bytes();
            write_host(a, &bytes[..n]);
            if m != 0 {
                write_host(b, &bytes[n..len]);
            }
        }
        Ok(found)
    }

    fn rdtsc(&mut self) -> u64 {
        // The web platform has no cycle counter: its monotonic clock in
        // nanoseconds (a 1 GHz time-stamp counter).
        #[cfg(feature = "web")]
        return crate::web::threads::raw_ns();
        #[cfg(not(feature = "web"))]
        crate::arch::cpu::cycles()
    }

    fn tsc_aux(&mut self) -> u32 {
        crate::nt::platform::current_cpu()
    }

    /// The NT layer's entropy (recorded and replayed, the simulation's
    /// seed), as GalaRandom's; None (CF=0) before it is seeded.
    fn rdrand(&mut self) -> Option<u64> {
        let mut b = [0u8; 8];
        crate::nt::platform::fill_entropy(&mut b).then(|| u64::from_le_bytes(b))
    }
}

// ---- the thread's loop --------------------------------------------------

fn load_regs(cpu: &mut Cpu, regs: &UserRegs) {
    cpu.gpr = *regs.gprs();
    cpu.rip = regs.ip();
    cpu.set_rflags((regs.flags() & x64emu::flags::USER_WRITABLE) | x64emu::flags::IF);
    FX.with(|f| cpu.fxrstor(&f.borrow()));
}

fn save_regs(cpu: &Cpu) -> UserRegs {
    FX.with(|f| cpu.fxsave(&mut f.borrow_mut()));
    UserRegs::new(cpu.gpr, cpu.rip, cpu.rflags())
}

/// Runs the thread's program code from `regs` (its TEB at `gs_base`) in
/// the interpreter, for ever: the thread ends inside a system call.
pub fn run<M: Mirror, H: Host>(space: &SpaceLock<M>, regs: &UserRegs, gs_base: u64) -> ! {
    let mut cpu = Cpu { gs_base, ..Cpu::default() };
    load_regs(&mut cpu, regs);
    let mut bus = SpaceBus {
        space,
        generation: space.generation(),
        tlb: [EMPTY; TLB_ENTRIES],
        lookups: 0,
        misses: 0,
    };
    let mut counted = cpu.stats;
    loop {
        let started = crate::nt::platform::monotonic_ns();
        let exit = x64emu::run(&mut cpu, &mut bus, BUDGET);
        NANOS.fetch_add(
            crate::nt::platform::monotonic_ns().saturating_sub(started),
            Ordering::Relaxed,
        );
        let s = cpu.stats;
        RETIRED.fetch_add(s.retired - counted.retired, Ordering::Relaxed);
        SYSCALLS.fetch_add(s.syscalls - counted.syscalls, Ordering::Relaxed);
        EXCEPTIONS.fetch_add(s.exceptions - counted.exceptions, Ordering::Relaxed);
        UNIMPLEMENTED.fetch_add(s.unimplemented - counted.unimplemented, Ordering::Relaxed);
        TLB_LOOKUPS.fetch_add(core::mem::take(&mut bus.lookups), Ordering::Relaxed);
        TLB_MISSES.fetch_add(core::mem::take(&mut bus.misses), Ordering::Relaxed);
        counted = s;
        let next = match exit {
            Exit::Budget => {
                if !H::take_interrupt() {
                    continue;
                }
                H::interrupted(&save_regs(&cpu))
            }
            Exit::Syscall => H::syscall(&save_regs(&cpu), cpu.gpr[x64emu::cpu::RAX]),
            Exit::Exception { vector, error, cr2 } => {
                H::exception(&save_regs(&cpu), u64::from(vector), error, cr2)
            }
            Exit::Unimplemented { bytes, len } => {
                report_gap(&cpu, &bytes, len);
                H::exception(&save_regs(&cpu), u64::from(x64emu::cpu::UD), 0, None)
            }
        };
        load_regs(&mut cpu, &next);
    }
}

/// The ledger's name of an instruction: "x64emu" and its mandatory
/// prefix, map and opcode bytes, with ModRM.reg as "/n" (its group's
/// operation), e.g. `x64emu 66 0f 38 00 /3`.
fn gap_name(bytes: &[u8; 15], len: u8, out: &mut [u8; 40]) -> usize {
    use core::fmt::Write;
    let mut w = Buf { out, len: 0 };
    let _ = w.write_str("x64emu");
    match x64emu::decode::decode(&bytes[..usize::from(len.max(1))]) {
        Ok(i) => {
            let mandatory = if i.rep != 0 {
                Some(i.rep)
            } else if i.pfx & x64emu::decode::OPSIZE != 0 {
                Some(0x66)
            } else {
                None
            };
            if let Some(p) = mandatory {
                let _ = write!(w, " {p:02x}");
            }
            let map: &[u8] = match i.map {
                x64emu::decode::Map::Primary => &[],
                x64emu::decode::Map::M0F => &[0x0f],
                x64emu::decode::Map::M0F38 => &[0x0f, 0x38],
                x64emu::decode::Map::M0F3A => &[0x0f, 0x3a],
                x64emu::decode::Map::Vex => b"\xc4",
            };
            for b in map {
                let _ = write!(w, " {b:02x}");
            }
            let _ = write!(w, " {:02x}", i.op);
            if i.has_modrm {
                let _ = write!(w, " /{}", i.ext());
            }
        }
        Err(_) => {
            for b in &bytes[..4] {
                let _ = write!(w, " {b:02x}");
            }
        }
    }
    w.len
}

/// An instruction the interpreter lacks: a ledger row (counted per
/// opcode), and on its first hit in a row a warning with where it is,
/// its bytes and the branches that led there. #UD follows.
fn report_gap(cpu: &Cpu, bytes: &[u8; 15], len: u8) {
    let mut name = [0u8; 40];
    let n = gap_name(bytes, len, &mut name);
    crate::nt::ledger::record_user(&name[..n], "not implemented", cpu.rip);
    let key = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    if LAST_GAP.with(|l| l.replace(key)) == key {
        return;
    }
    let shown = usize::from(len.max(1)).min(15);
    let process = crate::nt::process::current();
    let at = process.as_ref().map(|p| crate::nt::crashreport::At::of(p, cpu.rip));
    crate::warn!(
        "x64emu: unimplemented instruction {} ({}) at {} in {}; came by {}; #UD delivered",
        Hex(&bytes[..shown]),
        core::str::from_utf8(&name[..n]).unwrap_or("?"),
        Rip(cpu.rip, at),
        process.as_ref().map_or("?", |p| p.name),
        Branches(cpu),
    );
}

/// Text into a fixed buffer (what does not fit is dropped).
struct Buf<'a> {
    out: &'a mut [u8; 40],
    len: usize,
}

impl core::fmt::Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.out.len() - self.len);
        self.out[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (k, b) in self.0.iter().enumerate() {
            if k > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

struct Rip(u64, Option<crate::nt::crashreport::At>);

impl core::fmt::Display for Rip {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.1 {
            Some(at) => write!(f, "{at}"),
            None => write!(f, "{:#x}", self.0),
        }
    }
}

/// The last branch targets, oldest first (zeros: none yet).
struct Branches<'a>(&'a Cpu);

impl core::fmt::Display for Branches<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut first = true;
        for t in self.0.recent_branches().filter(|&t| t != 0) {
            if !first {
                f.write_str(" ")?;
            }
            write!(f, "{t:#x}")?;
            first = false;
        }
        if first {
            f.write_str("no branch yet")?;
        }
        Ok(())
    }
}
