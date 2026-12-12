//! Hardware data watchpoints: the debug registers a thread arms through
//! its own CONTEXT (DR0-DR3 for the address, DR7 for what to watch, DR6
//! for what was hit), which is how a debugger -- and gala's own account
//! of who wrote an address -- catches the write to a word rather than
//! the call that made it. Prints `watch_test: ok` or exits with the
//! number of the failing check.
//!
//! Every expectation here is real Windows', measured on the pinned host
//! before any of it was written: a thread may arm its own registers
//! through NtSetContextThread with CONTEXT_DEBUG_REGISTERS; DR7 reads
//! back with bit 10 set, which the architecture reserves as one and no
//! program writes; a watched write raises STATUS_SINGLE_STEP (0x80000004)
//! and not a fault, so the write has already happened when the handler
//! runs; DR6's low four bits say which of the four registers hit and the
//! handler must clear them, because nothing else does; a write-only
//! watch ignores reads; a word beside the watched one does not trigger;
//! and the state is the thread's own, so clearing DR7 ends it.
#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};

use ntrt::*;

const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

/// CONTEXT_DEBUG_REGISTERS: the one flag that names DR0-DR3, DR6 and DR7.
const CONTEXT_DEBUG_REGISTERS: u32 = 0x10_0010;

// The x64 CONTEXT's offsets, as the kernel's own abi/x64/context.rs has
// them: the debug registers sit between EFlags and the general ones.
const CTX_FLAGS: usize = 0x30;
const CTX_DR0: usize = 0x48;
const CTX_DR6: usize = 0x68;
const CTX_DR7: usize = 0x70;
const CONTEXT_SIZE: usize = 0x4d0;

/// DR7 for one 4-byte watch in DR0: L0 (bit 0) enables it, RW0 (bits
/// 16-17) says what to watch -- 01 writes, 11 reads and writes -- and
/// LEN0 (bits 18-19) 11 means four bytes, which the address must be
/// aligned to.
const DR7_WRITE_4: u64 = 1 | (0b01 << 16) | (0b11 << 18);
const DR7_RW_4: u64 = 1 | (0b11 << 16) | (0b11 << 18);
/// What DR7 reads back as: bit 10 is reserved and reads as one, measured
/// on Windows, which is why a program's 0xd0001 comes back 0xd0401.
const DR7_BIT10: u64 = 0x400;

// EXCEPTION_RECORD, the 64-bit layout.
const ER_CODE: usize = 0x00;

/// The watched word and the one beside it. Aligned to 16 so the 4-byte
/// watch is aligned as the architecture needs, and so the neighbour is
/// outside the watched four bytes without sharing them.
#[repr(C, align(16))]
struct Watched {
    target: u32,
    other: u32,
}

static mut WATCHED: Watched = Watched { target: 0, other: 0 };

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

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
}

/// What the handler saw: calls, the last code, the last DR6.
static CALLS: AtomicU64 = AtomicU64::new(0);
static CODE: AtomicU64 = AtomicU64::new(0);
static DR6: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct ExceptionPointers {
    record: *const u8,
    context: *mut u8,
}

fn rd(p: *const u8, off: usize) -> u64 {
    // SAFETY: an offset inside the record or context the system passes.
    unsafe { (p.add(off) as *const u64).read_unaligned() }
}

extern "system" fn handler(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: the dispatcher passes valid EXCEPTION_POINTERS.
    let (record, context) = unsafe { ((*pointers).record, (*pointers).context) };
    let code = rd(record, ER_CODE) as u32;
    if code != STATUS_SINGLE_STEP {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    CODE.store(u64::from(code), Ordering::SeqCst);
    DR6.store(rd(context, CTX_DR6), Ordering::SeqCst);
    CALLS.fetch_add(1, Ordering::SeqCst);
    // Nothing else clears DR6, so the next hit would read this one's
    // bits as well. The handler does not touch the watched word itself:
    // with reads watched, reading it here would trap again.
    // SAFETY: an offset inside the context the system passes.
    unsafe { (context.add(CTX_DR6) as *mut u64).write_unaligned(0) };
    // A trap and not a fault: the write has already happened and the
    // reported address is the instruction after it, so resuming where
    // the record says goes on past it.
    EXCEPTION_CONTINUE_EXECUTION
}

type AddHandler =
    extern "system" fn(u32, extern "system" fn(*mut ExceptionPointers) -> i32) -> *mut c_void;
type GetContext = extern "system" fn(Handle, *mut u8) -> NtStatus;
type SetContext = extern "system" fn(Handle, *const u8) -> NtStatus;

fn target_addr() -> u64 {
    // SAFETY: the address of a static, taken without reading it.
    unsafe { core::ptr::addr_of!(WATCHED.target) as u64 }
}

fn write_target(v: u32) {
    // SAFETY: a static of this program's, written through its address so
    // the write is the one the watch is meant to catch.
    unsafe { core::ptr::addr_of_mut!(WATCHED.target).write_volatile(v) };
}

fn read_target() -> u32 {
    // SAFETY: as above, read.
    unsafe { core::ptr::addr_of!(WATCHED.target).read_volatile() }
}

fn write_other(v: u32) {
    // SAFETY: the word beside the watched one.
    unsafe { core::ptr::addr_of_mut!(WATCHED.other).write_volatile(v) };
}

fn arm(set: SetContext, dr7: u64) -> NtStatus {
    let mut c = Context::new();
    c.put32(CTX_FLAGS, CONTEXT_DEBUG_REGISTERS);
    c.put(CTX_DR0, target_addr());
    c.put(CTX_DR7, dr7);
    set(CURRENT_THREAD, c.0.as_ptr())
}

fn read_back(get: GetContext) -> (NtStatus, u64, u64) {
    let mut c = Context::new();
    c.put32(CTX_FLAGS, CONTEXT_DEBUG_REGISTERS);
    let s = get(CURRENT_THREAD, c.as_mut_ptr());
    (s, c.get(CTX_DR0), c.get(CTX_DR7))
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let Some(ntdll) = find_ntdll() else { return c.ok(false, 0) };
    let add = find_export(ntdll, b"RtlAddVectoredExceptionHandler");
    let get = find_export(ntdll, b"NtGetContextThread");
    let set = find_export(ntdll, b"NtSetContextThread");
    c.ok(add.is_some() && get.is_some() && set.is_some(), 0)?;
    // SAFETY: the documented signatures of these ntdll exports.
    let (add, get, set): (AddHandler, GetContext, SetContext) = unsafe {
        (
            core::mem::transmute::<usize, AddHandler>(add.unwrap()),
            core::mem::transmute::<usize, GetContext>(get.unwrap()),
            core::mem::transmute::<usize, SetContext>(set.unwrap()),
        )
    };
    c.ok(!add(1, handler).is_null(), 0)?;

    // Arming its own thread's DR0 for writes to the watched word.
    c.eq(arm(set, DR7_WRITE_4).into(), 0)?;
    let (s, dr0, dr7) = read_back(get);
    c.eq(s.into(), 0)?;
    c.eq(dr0, target_addr())?;
    // The program wrote DR7_WRITE_4; bit 10 comes back set regardless.
    c.eq(dr7, DR7_WRITE_4 | DR7_BIT10)?;

    // The watched write. One trap, STATUS_SINGLE_STEP, DR6 naming DR0 --
    // and the value is there afterwards, which a fault resumed at the
    // same instruction could not leave behind.
    CALLS.store(0, Ordering::SeqCst);
    write_target(42);
    c.eq(CALLS.load(Ordering::SeqCst), 1)?;
    c.eq(CODE.load(Ordering::SeqCst), u64::from(STATUS_SINGLE_STEP))?;
    c.eq(DR6.load(Ordering::SeqCst) & 0xf, 1)?;
    c.eq(u64::from(read_target()), 42)?;

    // The word beside it is not watched.
    CALLS.store(0, Ordering::SeqCst);
    write_other(7);
    c.eq(CALLS.load(Ordering::SeqCst), 0)?;

    // A write-only watch ignores a read.
    CALLS.store(0, Ordering::SeqCst);
    c.eq(u64::from(read_target()), 42)?;
    c.eq(CALLS.load(Ordering::SeqCst), 0)?;

    // Watched for reads as well, a read traps -- and DR6 says DR0 again,
    // which it could not if the handler's clearing had not taken.
    c.eq(arm(set, DR7_RW_4).into(), 0)?;
    CALLS.store(0, Ordering::SeqCst);
    let seen = read_target();
    c.eq(u64::from(seen), 42)?;
    c.eq(CALLS.load(Ordering::SeqCst), 1)?;
    c.eq(DR6.load(Ordering::SeqCst) & 0xf, 1)?;

    // Clearing DR7 ends the watch, and the registers read back empty.
    let mut off = Context::new();
    off.put32(CTX_FLAGS, CONTEXT_DEBUG_REGISTERS);
    c.eq(set(CURRENT_THREAD, off.0.as_ptr()).into(), 0)?;
    let (s, dr0, dr7) = read_back(get);
    c.eq(s.into(), 0)?;
    c.eq(dr0, 0)?;
    c.eq(dr7, 0)?;
    CALLS.store(0, Ordering::SeqCst);
    write_target(43);
    c.eq(CALLS.load(Ordering::SeqCst), 0)?;
    c.eq(u64::from(read_target()), 43)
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
        print("watch_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        print(" at line ");
        write_file(stdout(), &hex32(core::panic::Location::caller().line()));
        print("\r\n");
        Err(self.0)
    }
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("watch_test: ok\r\n");
            0
        }
        Err(n) => n,
    }
}

entry!(main);
