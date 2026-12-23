//! The `syscall` instruction in 32-bit code (x86-64's compatibility
//! mode), which no 32-bit Windows program has a use for: under WOW64
//! system calls go through wow64.dll's 64-bit code, and the 32-bit
//! entry instructions are not a way into the kernel. Prints
//! `wow64_syscall_test: ok` or exits with the number of the failing
//! check.
//!
//! Expected results are real Windows' on an Intel processor, where
//! SYSCALL outside 64-bit mode is an invalid opcode (Intel SDM Vol. 2,
//! SYSCALL): the program gets STATUS_ILLEGAL_INSTRUCTION (0xc000001d) at
//! the instruction itself, a vectored handler sees it, and continuing
//! past the two bytes goes on with the program. AMD processors would
//! instead enter the kernel at the address in IA32_CSTAR (AMD APM Vol. 3,
//! SYSCALL); gala points it at an entry that raises the same exception, so
//! the result is the same on both (ARCHITECTURE "WOW64", the
//! decision on the kernel staying 64-bit). On AMD the registers SYSCALL
//! itself overwrites (ecx and r11) cannot be given back, so the check
//! leaves ecx out. What Windows does on an AMD processor is not measured.
//!
//! Done twice, so that a kernel which survived the first by accident is
//! still asked again with the state the first one left.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use ntrt::*;

#[link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")]
unsafe extern "system" {
    fn RtlAddVectoredExceptionHandler(first: u32, handler: Vectored) -> usize;
    fn RtlRemoveVectoredExceptionHandler(cookie: usize) -> u32;
}

type Vectored = extern "system" fn(*mut [usize; 2]) -> i32;

const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xc000_001d;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

// x86 CONTEXT offsets.
const CTX_EIP: usize = 0xb8;
const CTX_CS: usize = 0xbc;
const CTX_ESP: usize = 0xc4;

// `gala_syscall32()` (cdecl): ebx = 0x5eed0001, then `syscall` (0f 05)
// at `gala_syscall32_at`, then returns ebx (what the handler resumed
// with). The marker in ebx says the registers came back as they were.
core::arch::global_asm!(
    ".globl _gala_syscall32",
    "_gala_syscall32:",
    "push ebx",
    "mov ebx, 0x5eed0001",
    ".globl _gala_syscall32_at",
    "_gala_syscall32_at:",
    "syscall",
    "mov eax, ebx",
    "pop ebx",
    "ret",
);

unsafe extern "C" {
    fn gala_syscall32() -> u32;
    static gala_syscall32_at: u8;
}

fn syscall_at() -> u32 {
    core::ptr::addr_of!(gala_syscall32_at) as u32
}

/// What the handler saw: calls, code, ExceptionAddress, Eip, SegCs and
/// whether Esp was this thread's (non-zero).
static SEEN: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

fn rd(addr: usize) -> u32 {
    // SAFETY: an offset inside the record or context the dispatcher passed.
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}

fn wr(addr: usize, v: u32) {
    // SAFETY: as `rd`, written.
    unsafe { core::ptr::write_unaligned(addr as *mut u32, v) }
}

extern "system" fn vectored(pointers: *mut [usize; 2]) -> i32 {
    // SAFETY: EXCEPTION_POINTERS the dispatcher passed.
    let [record, context] = unsafe { *pointers };
    if rd(record) != STATUS_ILLEGAL_INSTRUCTION || rd(record + 0x0c) != syscall_at() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    SEEN[0].fetch_add(1, Ordering::SeqCst);
    SEEN[1].store(rd(record), Ordering::SeqCst);
    SEEN[2].store(rd(record + 0x0c), Ordering::SeqCst);
    SEEN[3].store(rd(context + CTX_EIP), Ordering::SeqCst);
    SEEN[4].store(rd(context + CTX_CS), Ordering::SeqCst);
    SEEN[5].store(rd(context + CTX_ESP), Ordering::SeqCst);
    // Past the two bytes of `syscall`.
    wr(context + CTX_EIP, rd(context + CTX_EIP) + 2);
    EXCEPTION_CONTINUE_EXECUTION
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u32, want: u32) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// A failure names its check, the source line and what was got.
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u32) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        let mut line = *b"wow64_syscall_test: check 00000000 got 00000000 (line 00000000)\n";
        line[26..34].copy_from_slice(&hex32(self.0));
        line[39..47].copy_from_slice(&hex32(got));
        line[54..62].copy_from_slice(&hex32(core::panic::Location::caller().line()));
        if let Ok(text) = core::str::from_utf8(&line) {
            print(text);
        }
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: a handler of the right type.
    let cookie = unsafe { RtlAddVectoredExceptionHandler(1, vectored) };
    c.ok(cookie != 0, 0)?;
    for round in 1..=2u32 {
        // SAFETY: the handler continues past the instruction.
        let marker = unsafe { gala_syscall32() };
        c.eq(marker, 0x5eed_0001)?;
        c.eq(SEEN[0].load(Ordering::SeqCst), round)?;
        c.eq(SEEN[1].load(Ordering::SeqCst), STATUS_ILLEGAL_INSTRUCTION)?;
        // A fault, reported at the instruction and not after it.
        c.eq(SEEN[2].load(Ordering::SeqCst), syscall_at())?;
        c.eq(SEEN[3].load(Ordering::SeqCst), syscall_at())?;
        // In the 32-bit code segment, on the 32-bit stack.
        c.eq(SEEN[4].load(Ordering::SeqCst), 0x23)?;
        c.ok(SEEN[5].load(Ordering::SeqCst) != 0, 0)?;
    }
    // SAFETY: the cookie from above.
    c.eq(unsafe { RtlRemoveVectoredExceptionHandler(cookie) }, 1)
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("wow64_syscall_test: ok\n");
            0
        }
        Err(n) => n,
    }
}

entry!(main);
