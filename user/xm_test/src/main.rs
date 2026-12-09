//! An SSE exception unmasked in MXCSR (#XM), as a 64-bit program on
//! Windows sees it (Wine's test_simd_exceptions, run on Windows): a
//! vectored handler registered through ntdll's
//! RtlAddVectoredExceptionHandler is called at the faulting instruction
//! itself, which has not written its destination, with the STATUS_FLOAT_*
//! of the exception -- STATUS_FLOAT_DIVIDE_BY_ZERO for 1 / 0 with ZE
//! unmasked, STATUS_FLOAT_INVALID_OPERATION for 0 / 0 with IE unmasked,
//! STATUS_FLOAT_OVERFLOW for FLT_MAX squared with OE unmasked -- two
//! parameters (0 and MXCSR), and the CONTEXT's MxCsr and FltSave.MxCsr
//! holding MXCSR with the exception's flag set. Execution continues where
//! the handler sets Rip. (32-bit code is told STATUS_FLOAT_MULTIPLE_TRAPS
//! or ..._FAULTS instead: `x87_test`.)
//!
//! Prints `xm_test: ok`, or each failing check with what the handler saw,
//! and exits with the check's number. x64 only: ARM64 has no #XM.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ntrt::*;

const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xc000_008e;
const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xc000_0090;
const STATUS_FLOAT_OVERFLOW: u32 = 0xc000_0091;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

// EXCEPTION_RECORD (x64).
const ER_CODE: usize = 0x00;
const ER_ADDRESS: usize = 0x10;
const ER_NUMBER_PARAMETERS: usize = 0x18;
const ER_INFORMATION: usize = 0x20;
// CONTEXT (x64): MxCsr, Rsp, r13 (where the handler resumes), Rip,
// FltSave.MxCsr.
const CTX_MXCSR: usize = 0x34;
const CTX_RSP: usize = 0x98;
const CTX_R13: usize = 0xe0;
const CTX_RIP: usize = 0xf8;
const CTX_FLT_MXCSR: usize = 0x118;

/// `op xmm1, xmm0` with MXCSR `csr`, xmm1 = `a`, xmm0 = `b`: its address,
/// the stack pointer at it, and xmm1 after it (an exception's handler
/// resumes past it, at the address left in r13). MXCSR is put back as it
/// was.
#[cfg(target_arch = "x86_64")]
macro_rules! sse_op {
    ($name:ident, $op:literal) => {
        fn $name(csr: u32, a: [u32; 4], b: [u32; 4]) -> (u64, u64, [u32; 4]) {
            let (at, sp): (u64, u64);
            let mut saved = 0u32;
            let mut out = [0u32; 4];
            // SAFETY: an unmasked exception ends the instruction, which
            // the handler resumes past at 3:; MXCSR is restored from
            // `saved`; xmm0, xmm1 and r13 are declared clobbered.
            unsafe {
                core::arch::asm!(
                    "lea {at}, [rip + 2f]",
                    "lea r13, [rip + 3f]",
                    "mov {sp}, rsp",
                    "stmxcsr [{saved}]",
                    "movups xmm1, [{a}]",
                    "movups xmm0, [{b}]",
                    "ldmxcsr [{csr}]",
                    "2:",
                    concat!($op, " xmm1, xmm0"),
                    "3:",
                    "ldmxcsr [{saved}]",
                    "movups [{res}], xmm1",
                    at = out(reg) at,
                    sp = out(reg) sp,
                    saved = in(reg) &mut saved,
                    csr = in(reg) &csr,
                    a = in(reg) a.as_ptr(),
                    b = in(reg) b.as_ptr(),
                    res = in(reg) out.as_mut_ptr(),
                    out("r13") _,
                    out("xmm0") _,
                    out("xmm1") _,
                )
            };
            (at, sp, out)
        }
    };
}
#[cfg(target_arch = "x86_64")]
sse_op!(divps, "divps");
#[cfg(target_arch = "x86_64")]
sse_op!(mulps, "mulps");

#[repr(C)]
struct ExceptionPointers {
    record: *const u8,
    context: *mut u8,
}

/// Set just before a faulting sequence: the handler takes the next
/// exception, and only that one.
static ARMED: AtomicBool = AtomicBool::new(false);
/// What the handler saw: code, ExceptionAddress, NumberParameters, the
/// two parameters, the CONTEXT's Rip, Rsp, MxCsr and FltSave.MxCsr; then
/// how many times it was called.
static SEEN: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
const NAMES: [&str; 9] =
    ["code", "address", "parameters", "info0", "info1", "rip", "rsp", "mxcsr", "fltsave.mxcsr"];

fn rd(p: *const u8, off: usize) -> u64 {
    // SAFETY: offsets inside the record/context the system passes.
    unsafe { (p.add(off) as *const u64).read_unaligned() }
}

extern "system" fn handler(pointers: *mut ExceptionPointers) -> i32 {
    // SAFETY: the dispatcher passes valid EXCEPTION_POINTERS.
    let (record, context) = unsafe { ((*pointers).record, (*pointers).context) };
    // Only during a faulting sequence, once.
    if !ARMED.swap(false, Ordering::SeqCst) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let resume = rd(context, CTX_R13);
    let values = [
        rd(record, ER_CODE) & 0xffff_ffff,
        rd(record, ER_ADDRESS),
        rd(record, ER_NUMBER_PARAMETERS) & 0xffff_ffff,
        rd(record, ER_INFORMATION),
        rd(record, ER_INFORMATION + 8),
        rd(context, CTX_RIP),
        rd(context, CTX_RSP),
        rd(context, CTX_MXCSR) & 0xffff_ffff,
        rd(context, CTX_FLT_MXCSR) & 0xffff_ffff,
    ];
    for (slot, v) in SEEN.iter().zip(values) {
        slot.store(v, Ordering::SeqCst);
    }
    SEEN[9].fetch_add(1, Ordering::SeqCst);
    // SAFETY: writing the Rip of the context that will be resumed.
    unsafe { (context.add(CTX_RIP) as *mut u64).write_unaligned(resume) };
    EXCEPTION_CONTINUE_EXECUTION
}

fn seen(i: usize) -> u64 {
    SEEN[i].load(Ordering::SeqCst)
}

fn print_hex(v: u64) {
    write_file(stdout(), &hex32((v >> 32) as u32));
    write_file(stdout(), &hex32(v as u32));
}

struct Checks(u32);

impl Checks {
    /// A failure prints the check, what it got and wanted, its line, and
    /// everything the handler saw.
    #[track_caller]
    fn eq(&mut self, case: &str, got: u64, want: u64) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        print("xm_test: ");
        print(case);
        print(": check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        print_hex(got);
        print(" want ");
        print_hex(want);
        print(" (line ");
        write_file(stdout(), &hex32(core::panic::Location::caller().line()));
        print(")\r\n  the handler saw (");
        write_file(stdout(), &hex32(seen(9) as u32));
        print(" calls):");
        for (i, name) in NAMES.iter().enumerate() {
            print(" ");
            print(name);
            print(" ");
            print_hex(seen(i));
        }
        print("\r\n");
        Err(self.0)
    }
}

type AddHandler =
    extern "system" fn(u32, extern "system" fn(*mut ExceptionPointers) -> i32) -> *mut c_void;
type RemoveHandler = extern "system" fn(*mut c_void) -> u32;

#[cfg(target_arch = "x86_64")]
fn run() -> Result<(), u32> {
    const ONE: u32 = 0x3f80_0000;
    const MAX: u32 = 0x7f7f_ffff;
    let mut c = Checks(0);
    let ntdll = find_ntdll();
    let add = ntdll.and_then(|n| find_export(n, b"RtlAddVectoredExceptionHandler"));
    let remove = ntdll.and_then(|n| find_export(n, b"RtlRemoveVectoredExceptionHandler"));
    let (Some(add), Some(remove)) = (add, remove) else {
        return c.eq("ntdll's exports", 0, 1);
    };
    // SAFETY: the documented signatures of these ntdll exports.
    let (add, remove): (AddHandler, RemoveHandler) = unsafe {
        (
            core::mem::transmute::<usize, AddHandler>(add),
            core::mem::transmute::<usize, RemoveHandler>(remove),
        )
    };
    let cookie = add(1, handler);
    c.eq("handler", u64::from(cookie.is_null()), 0)?;

    type Op = fn(u32, [u32; 4], [u32; 4]) -> (u64, u64, [u32; 4]);
    // (name, instruction, MXCSR, xmm1, xmm0, status, the MXCSR the
    // CONTEXT shows less PE, which an overflow may set with OE).
    type Case = (&'static str, Op, u32, [u32; 4], [u32; 4], u32, u64);
    let cases: [Case; 3] = [
        (
            "1 / 0, ZE unmasked",
            divps,
            0x1d80,
            [ONE; 4],
            [0; 4],
            STATUS_FLOAT_DIVIDE_BY_ZERO,
            0x1d84,
        ),
        (
            "0 / 0, IE unmasked",
            divps,
            0x1f00,
            [0; 4],
            [0; 4],
            STATUS_FLOAT_INVALID_OPERATION,
            0x1f01,
        ),
        (
            "FLT_MAX squared, OE unmasked",
            mulps,
            0x1b80,
            [MAX; 4],
            [MAX; 4],
            STATUS_FLOAT_OVERFLOW,
            0x1b88,
        ),
    ];
    for (n, (name, op, csr, a, b, status, flagged)) in cases.into_iter().enumerate() {
        ARMED.store(true, Ordering::SeqCst);
        let (at, sp, after) = op(csr, a, b);
        ARMED.store(false, Ordering::SeqCst);
        c.eq(name, seen(9), n as u64 + 1)?; // the handler ran, once
        c.eq(name, seen(0), status.into())?;
        c.eq(name, seen(1), at)?; // ExceptionAddress: the instruction
        c.eq(name, seen(5), at)?; // and the CONTEXT's Rip
        c.eq(name, seen(6), sp)?;
        c.eq(name, seen(2), 2)?; // NumberParameters
        c.eq(name, seen(3), 0)?;
        c.eq(name, seen(4), seen(7))?; // MXCSR, as the CONTEXT has it
        c.eq(name, seen(7) & !0x20, flagged)?;
        c.eq(name, seen(8), seen(7))?;
        // A fault: the destination keeps its operand.
        c.eq(
            name,
            u64::from(after[0]) | u64::from(after[3]) << 32,
            u64::from(a[0]) | u64::from(a[3]) << 32,
        )?;
    }
    c.eq("removing the handler", u64::from(remove(cookie) != 0), 1)?;
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
fn run() -> Result<(), u32> {
    print("xm_test: x64 only\r\n");
    Err(1)
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("xm_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);
