//! The x87 floating-point unit as a 32-bit (x86) program sees it under
//! WOW64 (ROADMAP XT step 4, ARCHITECTURE "x86 programs on ARM64"), with
//! the results of an x86-64 processor (`want.rs`, recorded by running the
//! same instructions natively): on x86-64 the processor's own x87, on
//! ARM64 gala's interpreter.
//!
//! - `cases.rs`: loads (single, double, extended, integer, BCD) and
//!   stores with their rounding, overflow and underflow; FIST, FISTTP and
//!   FBSTP; arithmetic under the precision and rounding controls,
//!   denormal results, the masked and unmasked responses to overflow,
//!   division by zero, invalid operations and denormal operands; FSQRT,
//!   FPREM's partial remainder, FPREM1, FRNDINT, FSCALE, FXTRACT; the
//!   compares (condition codes, EFLAGS for FCOMI, unordered operands),
//!   FTST, FXAM; the stack (FXCH, FCMOVcc, FFREE, FINCSTP, the constants
//!   under the rounding control, stack underflow and overflow). Every bit
//!   of the status word, the tag word, the registers in use and the
//!   memory written is compared.
//! - The transcendentals (FSIN, FCOS, FPTAN, FSINCOS, FPATAN, FYL2X,
//!   FYL2XP1, F2XM1): the SDM bounds their error to under one unit in the
//!   last place, not their bits, so the registers are compared within one
//!   unit and C1 (which way the result was rounded) is not compared.
//! - An unmasked exception is raised at the next waiting instruction
//!   (#MF), not the one that caused it: a vectored handler sees
//!   STATUS_FLOAT_DIVIDE_BY_ZERO for 1 / 0 with ZE unmasked, the context's
//!   Eip at the FWAIT, FloatSave holding the control word and the status
//!   word (ZE and ES); a stack overflow with IE unmasked is
//!   STATUS_FLOAT_STACK_CHECK. Execution continues where the handler sets
//!   Eip.
//! - An SSE exception unmasked in MXCSR (#XM) is raised by the instruction
//!   itself, and 32-bit code is told it as Windows tells it (Wine's
//!   test_simd_exceptions, run on Windows): STATUS_FLOAT_MULTIPLE_TRAPS for
//!   1 / 0 with ZE unmasked, STATUS_FLOAT_MULTIPLE_FAULTS for an overflow
//!   with OE unmasked, with parameters 0 and MXCSR (the context's
//!   ExtendedRegisters' MxCsr, the exception's flag set), Eip at the
//!   faulting instruction.
//!
//! Prints `x87_test: ok` and exits with 0, or prints each failing case
//! (`x87_test: <case>: got ... want ...`) or check and exits with their
//! number.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use ntrt::*;

include!("harness.rs");

struct Case {
    name: &'static str,
    approx: bool,
    fcw: u16,
    a: (u16, u64),
    b: (u16, u64),
    mem: u128,
    run: fn(&mut Run) -> u8,
}

macro_rules! x87_cases {
    (@approx exact) => { false };
    (@approx approx) => { true };
    ($($kind:ident!($name:literal, $fcw:expr, $a:expr, $b:expr, $mem:expr, $insn:literal);)*) => {
        const CASES: &[Case] = &[$(Case {
            name: $name,
            approx: x87_cases!(@approx $kind),
            fcw: $fcw,
            a: $a,
            b: $b,
            mem: $mem,
            run: harness!($insn),
        }),*];
    };
}
include!("cases.rs");

/// What a case leaves: the status word, the tag word, AH after (ZF, PF
/// and CF), the memory, ST(0) to ST(3) (those in use are compared).
struct Want {
    fsw: u16,
    tag: u16,
    ah: u8,
    mem: u128,
    st: [(u16, u64); 4],
}
include!("want.rs");

/// Whether two registers are within one unit in the last place: the same
/// sign, adjacent encodings (a carry into the exponent included).
fn close(a: (u16, u64), b: (u16, u64)) -> bool {
    let mag = |v: (u16, u64)| (u128::from(v.0 & 0x7fff) << 63) | u128::from(v.1 & !(1 << 63));
    a.0 >> 15 == b.0 >> 15 && mag(a).abs_diff(mag(b)) <= 1
}

/// Runs the cases; prints each that differs from the processor's.
fn run_cases() -> u32 {
    let mut failed = 0;
    for (case, want) in CASES.iter().zip(WANT) {
        let mut r = Run::new(case.fcw, case.a, case.b, case.mem);
        let ah = (case.run)(&mut r) & 0x45;
        let fsw = r.fsw();
        let top = usize::from(fsw >> 11) & 7;
        let mut ok = r.tag() == want.tag && ah == want.ah && r.mem() == want.mem;
        let c1 = if case.approx { 0x200 } else { 0 };
        ok &= fsw & !c1 == want.fsw & !c1;
        for i in 0..4 {
            if (want.tag >> (2 * ((top + i) & 7))) & 3 == 3 {
                continue; // empty: what it holds is no result
            }
            ok &= if case.approx { close(r.st(i), want.st[i]) } else { r.st(i) == want.st[i] };
        }
        if !ok {
            failed += 1;
            print("x87_test: ");
            print(case.name);
            print(": got");
            show(fsw, r.tag(), ah, r.mem(), [r.st(0), r.st(1), r.st(2), r.st(3)]);
            print("  want");
            show(want.fsw, want.tag, want.ah, want.mem, want.st);
        }
    }
    if CASES.len() != WANT.len() {
        print("x87_test: want.rs does not match cases.rs\n");
        failed += 1;
    }
    failed
}

fn show(fsw: u16, tag: u16, ah: u8, mem: u128, st: [(u16, u64); 4]) {
    print(" fsw ");
    print_hex(u32::from(fsw), 4);
    print(" tag ");
    print_hex(u32::from(tag), 4);
    print(" ah ");
    print_hex(u32::from(ah), 2);
    print(" mem ");
    print_hex((mem >> 64) as u32, 8);
    print_hex((mem >> 32) as u32, 8);
    print_hex(mem as u32, 8);
    for (se, sig) in st {
        print(" ");
        print_hex(u32::from(se), 4);
        print(":");
        print_hex((sig >> 32) as u32, 8);
        print_hex(sig as u32, 8);
    }
    print("\n");
}

fn print_hex(v: u32, digits: usize) {
    let h = hex32(v);
    if let Ok(text) = core::str::from_utf8(&h[8 - digits..]) {
        print(text);
    }
}

#[link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")]
unsafe extern "system" {
    fn RtlAddVectoredExceptionHandler(first: u32, handler: Vectored) -> usize;
    fn RtlRemoveVectoredExceptionHandler(cookie: usize) -> u32;
}

type Vectored = extern "system" fn(*mut [usize; 2]) -> i32;

const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xc000_008e;
const STATUS_FLOAT_STACK_CHECK: u32 = 0xc000_0092;
const STATUS_FLOAT_MULTIPLE_FAULTS: u32 = 0xc000_02b4;
const STATUS_FLOAT_MULTIPLE_TRAPS: u32 = 0xc000_02b5;

// x86 EXCEPTION_RECORD: NumberParameters, ExceptionInformation.
const ER_NUMBER_PARAMETERS: usize = 0x10;
const ER_INFORMATION: usize = 0x14;
// ExtendedRegisters (FXSAVE's image) at 0xcc: its MxCsr.
const CTX_MXCSR: usize = 0xcc + 0x18;

// x86 CONTEXT offsets: FloatSave's ControlWord and StatusWord, Eip.
const CTX_FLOAT_CW: usize = 0x1c;
const CTX_FLOAT_SW: usize = 0x20;
const CTX_EIP: usize = 0xb8;

// `gala_divide_by_zero(cw)` / `gala_stack_overflow(cw)` (cdecl, the
// control word's address): an unmasked exception, then the FWAIT
// (`_gala_x87_wait_*`) that raises it; returns 1 if execution went on
// past it. `_gala_x87_resume`: FNCLEX (no wait: the exception is still
// pending), returns 2; the handler continues there.
core::arch::global_asm!(
    ".globl _gala_divide_by_zero",
    "_gala_divide_by_zero:",
    "fninit",
    "mov eax, [esp + 4]",
    "fldcw word ptr [eax]",
    "fld1",
    "fldz",
    "fdivp st(1), st",
    ".globl _gala_x87_wait_divide",
    "_gala_x87_wait_divide:",
    "fwait",
    "mov eax, 1",
    "ret",
    ".globl _gala_stack_overflow",
    "_gala_stack_overflow:",
    "fninit",
    "mov eax, [esp + 4]",
    "fldcw word ptr [eax]",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    "fld1",
    ".globl _gala_x87_wait_stack",
    "_gala_x87_wait_stack:",
    "fwait",
    "mov eax, 1",
    "ret",
    // `gala_sse_divide(csr)` / `gala_sse_overflow(csr)` (cdecl, MXCSR's
    // address): 1 / 0 and FLT_MAX squared (scalar single) under that
    // MXCSR, which is put back after; returns 1 if the instruction
    // completed. `_gala_sse_resume`: where the handler continues, 2.
    ".globl _gala_sse_divide",
    "_gala_sse_divide:",
    "mov eax, [esp + 4]",
    "sub esp, 4",
    "stmxcsr [esp]",
    "mov ecx, 0x3f800000",
    "movd xmm1, ecx",
    "xorps xmm0, xmm0",
    "ldmxcsr [eax]",
    ".globl _gala_sse_at_divide",
    "_gala_sse_at_divide:",
    "divss xmm1, xmm0",
    "ldmxcsr [esp]",
    "add esp, 4",
    "mov eax, 1",
    "ret",
    ".globl _gala_sse_overflow",
    "_gala_sse_overflow:",
    "mov eax, [esp + 4]",
    "sub esp, 4",
    "stmxcsr [esp]",
    "mov ecx, 0x7f7fffff",
    "movd xmm1, ecx",
    "movd xmm0, ecx",
    "ldmxcsr [eax]",
    ".globl _gala_sse_at_overflow",
    "_gala_sse_at_overflow:",
    "mulss xmm1, xmm0",
    "ldmxcsr [esp]",
    "add esp, 4",
    "mov eax, 1",
    "ret",
    ".globl _gala_sse_resume",
    "_gala_sse_resume:",
    "ldmxcsr [esp]",
    "add esp, 4",
    "mov eax, 2",
    "ret",
    ".globl _gala_x87_resume",
    "_gala_x87_resume:",
    "fnclex",
    "fninit",
    "mov eax, 2",
    "ret",
);

unsafe extern "C" {
    fn gala_divide_by_zero(cw: *const u16) -> u32;
    fn gala_stack_overflow(cw: *const u16) -> u32;
    fn gala_sse_divide(csr: *const u32) -> u32;
    fn gala_sse_overflow(csr: *const u32) -> u32;
    static gala_sse_at_divide: u8;
    static gala_sse_at_overflow: u8;
    static gala_sse_resume: u8;
    static gala_x87_wait_divide: u8;
    static gala_x87_wait_stack: u8;
    static gala_x87_resume: u8;
}

/// What the handler saw: the code, the context's Eip, FloatSave's
/// control and status words.
static SEEN: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

/// What the handler saw of #XM: the code, Eip, NumberParameters, the two
/// parameters, the context's MxCsr.
static SSE_SEEN: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];

fn rd(addr: usize) -> u32 {
    // SAFETY: the record and context the dispatcher passed.
    unsafe { core::ptr::read_unaligned(addr as *const u32) }
}

extern "system" fn handler(pointers: *mut [usize; 2]) -> i32 {
    // SAFETY: EXCEPTION_POINTERS the dispatcher passed.
    let [record, context] = unsafe { *pointers };
    let code = rd(record);
    let eip = rd(context + CTX_EIP);
    let sse = [&raw const gala_sse_at_divide as u32, &raw const gala_sse_at_overflow as u32];
    if sse.contains(&eip) {
        // #XM, whatever code it came as.
        let fields = [
            code,
            eip,
            rd(record + ER_NUMBER_PARAMETERS),
            rd(record + ER_INFORMATION),
            rd(record + ER_INFORMATION + 4),
            rd(context + CTX_MXCSR),
        ];
        for (s, v) in SSE_SEEN.iter().zip(fields) {
            s.store(v, Ordering::SeqCst);
        }
        // SAFETY: the context the dispatcher passed, resumed after.
        unsafe {
            core::ptr::write_unaligned(
                (context + CTX_EIP) as *mut u32,
                &raw const gala_sse_resume as u32,
            )
        };
        return -1; // EXCEPTION_CONTINUE_EXECUTION
    }
    if code & 0xffff_fff0 != 0xc000_0080 && code & 0xffff_fff0 != 0xc000_0090 {
        return 0; // EXCEPTION_CONTINUE_SEARCH
    }
    let fields =
        [code, rd(context + CTX_EIP), rd(context + CTX_FLOAT_CW), rd(context + CTX_FLOAT_SW)];
    for (s, v) in SEEN.iter().zip(fields) {
        s.store(v, Ordering::SeqCst);
    }
    // SAFETY: the context the dispatcher passed, resumed after.
    unsafe {
        core::ptr::write_unaligned(
            (context + CTX_EIP) as *mut u32,
            &raw const gala_x87_resume as u32,
        )
    };
    -1 // EXCEPTION_CONTINUE_EXECUTION
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u32, want: u32) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        let mut at = *b"(line 0x00000000) ";
        at[8..16].copy_from_slice(&hex32(core::panic::Location::caller().line()));
        if let Ok(text) = core::str::from_utf8(&at) {
            print(text);
        }
        let mut line = *b"x87_test: check 00000000 failed, got 00000000\n";
        line[16..24].copy_from_slice(&hex32(self.0));
        line[37..45].copy_from_slice(&hex32(got));
        if let Ok(text) = core::str::from_utf8(&line) {
            print(text);
        }
        Err(1000 + self.0)
    }
}

fn exceptions() -> Result<(), u32> {
    let mut c = Checks(0);
    // SAFETY: our handler, removed below.
    let cookie = unsafe { RtlAddVectoredExceptionHandler(1, handler) };
    c.eq(u32::from(cookie != 0), 1)?;

    // ZE unmasked (the default control word less its mask).
    let cw: u16 = 0x037b;
    // SAFETY: the routine raises #MF, which the handler resumes past.
    c.eq(unsafe { gala_divide_by_zero(&cw) }, 2)?;
    c.eq(SEEN[0].load(Ordering::SeqCst), STATUS_FLOAT_DIVIDE_BY_ZERO)?;
    c.eq(SEEN[1].load(Ordering::SeqCst), &raw const gala_x87_wait_divide as u32)?;
    c.eq(SEEN[2].load(Ordering::SeqCst) & 0xffff, u32::from(cw))?;
    // ZE and ES, the exception's (B mirrors ES).
    c.eq(SEEN[3].load(Ordering::SeqCst) & 0x80bf, 0x8084)?;

    // IE unmasked: a ninth push is a stack overflow.
    let cw: u16 = 0x037e;
    // SAFETY: as above.
    c.eq(unsafe { gala_stack_overflow(&cw) }, 2)?;
    c.eq(SEEN[0].load(Ordering::SeqCst), STATUS_FLOAT_STACK_CHECK)?;
    c.eq(SEEN[1].load(Ordering::SeqCst), &raw const gala_x87_wait_stack as u32)?;
    // IE, SF and ES; C1 set: an overflow.
    c.eq(SEEN[3].load(Ordering::SeqCst) & 0x82ff, 0x82c1)?;

    // #XM: ZE unmasked (MXCSR's default less its mask), then OE.
    let cases = [
        (0x1d80u32, STATUS_FLOAT_MULTIPLE_TRAPS, &raw const gala_sse_at_divide as u32, 0x1d84),
        (0x1b80, STATUS_FLOAT_MULTIPLE_FAULTS, &raw const gala_sse_at_overflow as u32, 0x1b88),
    ];
    for (i, (csr, status, at, flagged)) in cases.into_iter().enumerate() {
        // SAFETY: the routine raises #XM, which the handler resumes past.
        let r = unsafe { if i == 0 { gala_sse_divide(&csr) } else { gala_sse_overflow(&csr) } };
        c.eq(r, 2)?;
        let seen = |i: usize| SSE_SEEN[i].load(Ordering::SeqCst);
        c.eq(seen(0), status)?;
        c.eq(seen(1), at)?;
        c.eq(seen(2), 2)?;
        c.eq(seen(3), 0)?;
        c.eq(seen(4), seen(5))?;
        // The exception's flag; PE may come with an overflow.
        c.eq(seen(5) & !0x20, flagged)?;
    }

    // SAFETY: the cookie from above.
    c.eq(unsafe { RtlRemoveVectoredExceptionHandler(cookie) }, 1)?;
    Ok(())
}

fn main() -> u32 {
    let failed = run_cases();
    let exceptions = exceptions();
    if failed != 0 {
        return failed;
    }
    if let Err(n) = exceptions {
        return n;
    }
    print("x87_test: ok\n");
    0
}

entry!(main);
