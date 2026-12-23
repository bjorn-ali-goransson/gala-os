//! Processor state a program hands the kernel, which the kernel must
//! check before the processor takes it: the debug registers a thread
//! arms in its own CONTEXT, the flags it enters the kernel with, and the
//! pointers NtCreateThread does arithmetic on. Each case is a call real
//! Windows answers and survives; the checks are what it answers, and the
//! program reaching its end is the other half of every one of them.
//! Prints `cpu_entry_test: ok` or exits with the number of the failing
//! check. With an argument (`dr7_high`, `dr7_gd`, `dr6_high`, `dr_kernel`,
//! `dr_noncanonical`, `dr_io`, `nt_continue`, `nt_wait`, `teb`, `attrs`)
//! it runs that case alone.
//!
//! What is assumed of Windows, from the architecture rather than
//! measured: NtSetContextThread with CONTEXT_DEBUG_REGISTERS on the
//! calling thread succeeds whatever the registers say, and what
//! NtGetContextThread reads back afterwards is something the processor
//! accepts -- DR6 and DR7 with bits 63:32 clear (a MOV to either with one
//! of them set is #GP, Intel SDM Vol. 2 "MOV -- Move to/from Debug
//! Registers"), DR7 without GD (bit 13, which makes the kernel's next MOV
//! DR a debug exception), and no armed watchpoint outside user space.
//! Which of the other bits Windows keeps is not asserted. RFLAGS.NT is a
//! flag ring 3 may set with POPFQ and that no 64-bit program has a use
//! for; a system call made with it set returns normally. NtCreateThread
//! with an INITIAL_TEB or OBJECT_ATTRIBUTES pointer at the top of the
//! address space fails with STATUS_ACCESS_VIOLATION, as every probe of a
//! pointer outside user space does.
#![no_std]
#![no_main]

use ntrt::*;

const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;

/// CONTEXT_DEBUG_REGISTERS: the one flag that names DR0-DR3, DR6 and DR7.
const CONTEXT_DEBUG_REGISTERS: u32 = 0x10_0010;

// The x64 CONTEXT's offsets (watch_test's).
const CTX_FLAGS: usize = 0x30;
const CTX_DR0: usize = 0x48;
const CTX_DR6: usize = 0x68;
const CTX_DR7: usize = 0x70;
const CONTEXT_SIZE: usize = 0x4d0;

/// DR7 for one 4-byte write watch in DR0 (watch_test's DR7_WRITE_4): L0,
/// RW0 01, LEN0 11.
const DR7_WRITE_4: u64 = 1 | (0b01 << 16) | (0b11 << 18);
/// DR7 for one 8-byte write watch in DR0: L0, RW0 01, LEN0 10.
const DR7_WRITE_8: u64 = 1 | (0b01 << 16) | (0b10 << 18);
/// DR7 for an I/O watch in DR0 (RW0 10), which the architecture defines
/// only with CR4.DE set.
const DR7_IO: u64 = 1 | (0b10 << 16) | (0b11 << 18);
/// DR7's L0 and G0: what enables DR0.
const DR0_ENABLES: u64 = 0b11;
/// DR7.GD, general detect.
const DR7_GD: u64 = 1 << 13;
/// The first address past user space (x64 Windows' user space ends below
/// it; it is not canonical, and everything from 0xffff8000_00000000 up is
/// the kernel's).
const USER_END: u64 = 0x0000_8000_0000_0000;
/// An address in the kernel's half.
const KERNEL_ADDRESS: u64 = 0xffff_f800_0000_0000;
/// RFLAGS.NT, nested task.
const RFLAGS_NT: u64 = 1 << 14;
/// A pointer whose eighth byte is the address space's last.
const TOP: u64 = 0xffff_ffff_ffff_fff8;

/// A CONTEXT, aligned as the system requires.
#[repr(C, align(16))]
struct Context([u8; CONTEXT_SIZE]);

impl Context {
    const fn new() -> Self {
        Self([0; CONTEXT_SIZE])
    }

    fn put(&mut self, off: usize, v: u64) {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn get(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.0[off..off + 8]);
        u64::from_le_bytes(b)
    }
}

/// A word to watch, aligned for an 8-byte watch.
#[repr(C, align(16))]
struct Watched(u64);

static mut WATCHED: Watched = Watched(0);

fn watched_addr() -> u64 {
    core::ptr::addr_of!(WATCHED) as u64
}

type GetContext = extern "system" fn(Handle, *mut u8) -> NtStatus;
type SetContext = extern "system" fn(Handle, *const u8) -> NtStatus;
type CreateThread = extern "system" fn(
    *mut usize,
    u32,
    u64,
    Handle,
    *mut [usize; 2],
    *const ntrt::Context,
    u64,
    u8,
) -> NtStatus;

struct Calls {
    get: GetContext,
    set: SetContext,
    create: CreateThread,
}

impl Calls {
    /// NtSetContextThread on this thread with only the debug registers.
    fn set_debug(&self, dr0: u64, dr6: u64, dr7: u64) -> u64 {
        let mut c = Context::new();
        c.put32(CTX_FLAGS, CONTEXT_DEBUG_REGISTERS);
        c.put(CTX_DR0, dr0);
        c.put(CTX_DR6, dr6);
        c.put(CTX_DR7, dr7);
        u64::from((self.set)(CURRENT_THREAD, c.0.as_ptr()))
    }

    /// NtGetContextThread's debug registers: (status, DR0, DR6, DR7).
    fn get_debug(&self) -> (u64, u64, u64, u64) {
        let mut c = Context::new();
        c.put32(CTX_FLAGS, CONTEXT_DEBUG_REGISTERS);
        let s = (self.get)(CURRENT_THREAD, c.0.as_mut_ptr());
        (u64::from(s), c.get(CTX_DR0), c.get(CTX_DR6), c.get(CTX_DR7))
    }
}

/// Gives the processor away and back: a yield and a short sleep, so the
/// kernel switches threads (and loads this one's debug registers again
/// when it comes back).
fn switch_away() -> u64 {
    let a = u64::from(yield_execution());
    let b = u64::from(delay(relative_ms(2)));
    a | b
}

fn rflags() -> u64 {
    let f: u64;
    // SAFETY: reads the flags through the stack.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) f) };
    f
}

fn set_rflags(f: u64) {
    // SAFETY: POPFQ at CPL 3 changes only the flags user mode may change
    // (NT among them); the others keep their values.
    unsafe { core::arch::asm!("push {}", "popfq", in(reg) f) };
}

/// Runs `f` with RFLAGS.NT set, and clears it after.
fn with_nt<R>(f: impl FnOnce() -> R) -> (R, bool) {
    set_rflags(rflags() | RFLAGS_NT);
    let set = rflags() & RFLAGS_NT != 0;
    let r = f();
    set_rflags(rflags() & !RFLAGS_NT);
    (r, set)
}

extern "C" fn never_runs(_: usize) -> ! {
    exit_thread(0)
}

fn dr7_high(k: &Calls, c: &mut Checks) -> Result<(), u32> {
    // Bit 32 set above a valid write watch.
    c.eq(k.set_debug(watched_addr(), 0, DR7_WRITE_4 | 1 << 32), 0)?;
    c.eq(switch_away(), 0)?;
    let (s, _, _, dr7) = k.get_debug();
    c.eq(s, 0)?;
    c.eq(dr7 >> 32, 0)?;
    c.eq(k.set_debug(0, 0, 0), 0)
}

fn dr7_gd(k: &Calls, c: &mut Checks) -> Result<(), u32> {
    c.eq(k.set_debug(watched_addr(), 0, DR7_WRITE_4 | DR7_GD), 0)?;
    c.eq(switch_away(), 0)?;
    let (s, _, _, dr7) = k.get_debug();
    c.eq(s, 0)?;
    c.eq(dr7 & DR7_GD, 0)?;
    c.eq(k.set_debug(0, 0, 0), 0)
}

fn dr6_high(k: &Calls, c: &mut Checks) -> Result<(), u32> {
    c.eq(k.set_debug(watched_addr(), 1 << 40 | 1, DR7_WRITE_4), 0)?;
    c.eq(switch_away(), 0)?;
    let (s, _, dr6, _) = k.get_debug();
    c.eq(s, 0)?;
    c.eq(dr6 >> 32, 0)?;
    c.eq(k.set_debug(0, 0, 0), 0)
}

/// A watch at `address`, outside user space: whatever Windows keeps of
/// it, it watches nothing there.
fn dr_outside(k: &Calls, c: &mut Checks, address: u64) -> Result<(), u32> {
    c.eq(k.set_debug(address, 0, DR7_WRITE_8), 0)?;
    c.eq(switch_away(), 0)?;
    let (s, dr0, _, dr7) = k.get_debug();
    c.eq(s, 0)?;
    c.ok(dr7 & DR0_ENABLES == 0 || dr0 < USER_END, dr0)?;
    c.eq(k.set_debug(0, 0, 0), 0)
}

fn dr_io(k: &Calls, c: &mut Checks) -> Result<(), u32> {
    c.eq(k.set_debug(0x80, 0, DR7_IO), 0)?;
    c.eq(switch_away(), 0)?;
    c.eq(k.get_debug().0, 0)?;
    c.eq(k.set_debug(0, 0, 0), 0)
}

/// NtSetContextThread on itself returns to user mode with every register
/// (NtContinue's way back), with NT set on the way in.
fn nt_continue(k: &Calls, c: &mut Checks) -> Result<(), u32> {
    let (status, set) = with_nt(|| k.set_debug(0, 0, 0));
    c.ok(set, 0)?;
    c.eq(status, 0)
}

/// A wait with NT set: the processor goes to another thread meanwhile.
fn nt_wait(c: &mut Checks) -> Result<(), u32> {
    let (status, set) = with_nt(switch_away);
    c.ok(set, 0)?;
    c.eq(status, 0)
}

/// NtCreateThread with an INITIAL_TEB pointer (`teb`) or an
/// OBJECT_ATTRIBUTES pointer (`attrs`) at the top of the address space,
/// the rest valid; created suspended, so that a kernel which made the
/// thread all the same has it go nowhere.
fn create(k: &Calls, c: &mut Checks, teb: Option<u64>, attrs: u64) -> Result<(), u32> {
    let (st, stack, size) = allocate(0, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    c.eq(u64::from(st), 0)?;
    let top = stack + size;
    let ctx = ntrt::Context::for_thread(never_runs, 0, top);
    let initial_teb = [0usize, 0, top, stack, stack];
    let mut h = 0usize;
    let mut cid = [0usize; 2];
    let status = (k.create)(
        &mut h,
        THREAD_ALL_ACCESS,
        attrs,
        CURRENT_PROCESS,
        &mut cid,
        &ctx,
        teb.unwrap_or(initial_teb.as_ptr() as u64),
        1,
    );
    c.eq(u64::from(status), STATUS_ACCESS_VIOLATION)
}

const CASES: [&[u8]; 10] = [
    b"dr7_high",
    b"dr7_gd",
    b"dr6_high",
    b"dr_kernel",
    b"dr_noncanonical",
    b"dr_io",
    b"nt_continue",
    b"nt_wait",
    b"teb",
    b"attrs",
];

fn case(k: &Calls, c: &mut Checks, i: usize) -> Result<(), u32> {
    match i {
        0 => dr7_high(k, c),
        1 => dr7_gd(k, c),
        2 => dr6_high(k, c),
        3 => dr_outside(k, c, KERNEL_ADDRESS),
        4 => dr_outside(k, c, USER_END),
        5 => dr_io(k, c),
        6 => nt_continue(k, c),
        7 => nt_wait(c),
        8 => create(k, c, Some(TOP), 0),
        _ => create(k, c, None, TOP),
    }
}

fn run(only: Option<usize>) -> Result<(), u32> {
    let mut c = Checks(0);
    let Some(ntdll) = find_ntdll() else { return c.ok(false, 0) };
    let get = find_export(ntdll, b"NtGetContextThread");
    let set = find_export(ntdll, b"NtSetContextThread");
    let create = find_export(ntdll, b"NtCreateThread");
    c.ok(get.is_some() && set.is_some() && create.is_some(), 0)?;
    // SAFETY: the documented signatures of these ntdll exports.
    let k = unsafe {
        Calls {
            get: core::mem::transmute::<usize, GetContext>(get.unwrap()),
            set: core::mem::transmute::<usize, SetContext>(set.unwrap()),
            create: core::mem::transmute::<usize, CreateThread>(create.unwrap()),
        }
    };
    for i in 0..CASES.len() {
        if only.is_none_or(|o| o == i) {
            case(&k, &mut c, i)?;
        }
    }
    Ok(())
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("cpu_entry_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32((got >> 32) as u32));
        write_file(stdout(), &hex32(got as u32));
        print(" at line ");
        write_file(stdout(), &hex32(core::panic::Location::caller().line()));
        print("\r\n");
        Err(self.0)
    }
}

/// The command line's last word, if it names a case.
fn only_case() -> Option<usize> {
    // SAFETY: PEB+0x20 holds ProcessParameters; CommandLine is a
    // UNICODE_STRING at +0x70 of it (x64).
    let cmd = unsafe {
        let pp = *(ntrt::peb().add(0x20) as *const *const u8);
        let len = usize::from(*(pp.add(0x70) as *const u16)) / 2;
        core::slice::from_raw_parts(*(pp.add(0x78) as *const *const u16), len)
    };
    let end = cmd.iter().rposition(|&ch| ch != u16::from(b' ')).map_or(0, |i| i + 1);
    let cmd = &cmd[..end];
    CASES.iter().position(|name| {
        let n = name.len();
        cmd.len() > n
            && cmd[cmd.len() - n - 1] == u16::from(b' ')
            && cmd[cmd.len() - n..].iter().zip(name.iter()).all(|(&a, &b)| a == u16::from(b))
    })
}

fn main() -> u32 {
    match run(only_case()) {
        Ok(()) => {
            print("cpu_entry_test: ok\r\n");
            0
        }
        Err(n) => n,
    }
}

entry!(main);
