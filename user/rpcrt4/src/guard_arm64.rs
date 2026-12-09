//! ARM64's `guard` (x64's is `guard.rs`): calls that catch exceptions, and
//! the call of a server routine with its arguments, in assembly with ARM64
//! unwind information (Microsoft's "ARM64 exception handling": the
//! .pdata/.xdata the `.seh_*` directives emit).
//!
//! - `guarded(f, arg)` calls `f(arg)` and returns 0, or, if an exception
//!   that RpcExceptionFilter lets a handler take escapes it, the
//!   exception's code: its frame's handler unwinds to the return path
//!   (RtlUnwindEx with the code as the return value, which it puts in x0).
//!   Exceptions the filter passes on go on to the process's handlers.
//! - `call_routine(f, args, kinds)` calls a server routine as AAPCS64
//!   (which Windows ARM64 follows for a call that is not variadic) places
//!   its arguments, by each 8-byte slot's kind (the format string's
//!   parameter types, `ndr::arg_kinds`): integers and pointers in x0-x7,
//!   floats and doubles in v0-v7 (s0-s7, d0-d7), the two counted apart;
//!   once a kind's registers are used up its arguments go on the stack,
//!   all of them in parameter order, 8 bytes each (a float in the low 4).
//!   It returns x0 and d0: the result of an integer routine and of a
//!   floating-point one (a float in s0, d0's low 32 bits). Structures by
//!   value (an HFA in v registers, others in x registers or by reference)
//!   are refused before the call (`arg_kinds`).

use core::ffi::c_void;

use crate::ndr::ArgKind;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn RtlUnwindEx(
        frame: usize,
        target_ip: usize,
        record: *mut u32,
        value: usize,
        context: *mut c_void,
        history: *mut c_void,
    );
}

core::arch::global_asm!(
    ".globl rpcrt4_guarded",
    ".p2align 2",
    "rpcrt4_guarded:",
    ".seh_proc rpcrt4_guarded",
    ".seh_handler rpcrt4_guard_handler, @except",
    "stp x29, x30, [sp, #-16]!",
    ".seh_save_fplr_x 16",
    ".seh_endprologue",
    "mov x16, x0",
    "mov x0, x1",
    "blr x16",
    "mov x0, #0",
    // The handler's unwind resumes here, x0 the exception's code.
    ".globl rpcrt4_guard_resume",
    "rpcrt4_guard_resume:",
    ".seh_startepilogue",
    "ldp x29, x30, [sp], #16",
    ".seh_save_fplr_x 16",
    ".seh_endepilogue",
    "ret",
    ".seh_endproc",
    "",
    // rpcrt4_call_routine(x0 f, x1 the 8 x registers, x2 the 8 v
    // registers, x3 the stack arguments, x4 their count, x5 where d0
    // goes): returns x0. Frame: fp/lr, x5 at +16.
    ".globl rpcrt4_call_routine",
    ".p2align 2",
    "rpcrt4_call_routine:",
    ".seh_proc rpcrt4_call_routine",
    "stp x29, x30, [sp, #-32]!",
    ".seh_save_fplr_x 32",
    "mov x29, sp",
    ".seh_set_fp",
    ".seh_endprologue",
    "str x5, [x29, #16]",
    "mov x16, x0",
    "mov x17, x1",
    // 16-byte aligned room for the stack arguments, copied in order.
    "lsl x10, x4, #3",
    "add x10, x10, #15",
    "and x10, x10, #0xfffffffffffffff0",
    "sub sp, sp, x10",
    "mov x11, #0",
    ".Lrpc_copy:",
    "cmp x11, x4",
    "b.hs .Lrpc_copied",
    "ldr x13, [x3, x11, lsl #3]",
    "str x13, [sp, x11, lsl #3]",
    "add x11, x11, #1",
    "b .Lrpc_copy",
    ".Lrpc_copied:",
    "ldp d0, d1, [x2]",
    "ldp d2, d3, [x2, #16]",
    "ldp d4, d5, [x2, #32]",
    "ldp d6, d7, [x2, #48]",
    "ldp x0, x1, [x17]",
    "ldp x2, x3, [x17, #16]",
    "ldp x4, x5, [x17, #32]",
    "ldp x6, x7, [x17, #48]",
    "blr x16",
    "ldr x9, [x29, #16]",
    "str d0, [x9]",
    ".seh_startepilogue",
    "mov sp, x29",
    ".seh_set_fp",
    "ldp x29, x30, [sp], #32",
    ".seh_save_fplr_x 32",
    ".seh_endepilogue",
    "ret",
    ".seh_endproc",
);

unsafe extern "system" {
    fn rpcrt4_guarded(f: unsafe extern "system" fn(*mut c_void), arg: *mut c_void) -> u32;
    fn rpcrt4_call_routine(
        f: *const c_void,
        x: *const u64,
        v: *const u64,
        stack: *const u64,
        count: usize,
        fresult: *mut u64,
    ) -> u64;
    static rpcrt4_guard_resume: u8;
}

/// The guard's language handler (EXCEPTION_ROUTINE).
#[unsafe(no_mangle)]
unsafe extern "system" fn rpcrt4_guard_handler(
    record: *mut u32,
    frame: usize,
    context: *mut c_void,
    dispatcher: *mut usize,
) -> u32 {
    const EXCEPTION_UNWIND: u32 = 0x66;
    const CONTINUE_SEARCH: u32 = 1;
    // SAFETY: the dispatcher's EXCEPTION_RECORD and DISPATCHER_CONTEXT
    // (ARM64's: HistoryTable at +64, as x64's).
    unsafe {
        let code = *record;
        let flags = *record.add(1);
        if flags & EXCEPTION_UNWIND != 0 || crate::binding::RpcExceptionFilter(code) == 0 {
            return CONTINUE_SEARCH;
        }
        let history = *dispatcher.add(8) as *mut c_void;
        let target = core::ptr::addr_of!(rpcrt4_guard_resume) as usize;
        RtlUnwindEx(frame, target, record, code as usize, context, history);
    }
    CONTINUE_SEARCH
}

/// `f(arg)`: 0, or the code of the exception that ended it.
pub fn guarded(f: unsafe extern "system" fn(*mut c_void), arg: *mut c_void) -> u32 {
    // SAFETY: `f` is the caller's routine for `arg`.
    unsafe { rpcrt4_guarded(f, arg) }
}

/// Where AAPCS64 puts each argument: the x registers, the v registers,
/// and the stack (`stack`, `args.len()` slots of room; returns how many
/// it used).
fn place(
    args: &[u64],
    kinds: &[ArgKind],
    x: &mut [u64; 8],
    v: &mut [u64; 8],
    stack: &mut [u64],
) -> usize {
    let (mut nx, mut nv, mut ns) = (0, 0, 0);
    for (&a, &k) in args.iter().zip(kinds) {
        let (regs, n) = match k {
            ArgKind::Skip => continue,
            ArgKind::Int => (&mut *x, &mut nx),
            // A float is the low 32 bits of its slot: s<n>, and on the
            // stack the low 4 bytes of an 8-byte slot.
            ArgKind::F32 | ArgKind::F64 => (&mut *v, &mut nv),
        };
        if *n < 8 {
            regs[*n] = a;
            *n += 1;
        } else {
            stack[ns] = a;
            ns += 1;
        }
    }
    ns
}

/// Calls server routine `f` with `args`, each placed by its kind, with
/// `room` (as many slots as `args`) for the ones that go on the stack:
/// its integer result (x0) and its floating-point one (d0).
///
/// # Safety
/// `f` takes the arguments `args` and `kinds` describe.
pub unsafe fn call_routine(
    f: *const c_void,
    args: &[u64],
    kinds: &[ArgKind],
    room: &mut [u64],
) -> (u64, u64) {
    let (mut x, mut v) = ([0u64; 8], [0u64; 8]);
    let count = place(args, kinds, &mut x, &mut v, room);
    let mut fresult = 0u64;
    // SAFETY: as the caller promises; the registers' arrays hold eight
    // slots each, `room` `count` stack arguments, `fresult` is ours.
    let result = unsafe {
        rpcrt4_call_routine(f, x.as_ptr(), v.as_ptr(), room.as_ptr(), count, &mut fresult)
    };
    (result, fresult)
}
