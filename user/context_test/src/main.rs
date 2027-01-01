//! Suspending threads and their register state (what debuggers and Go's
//! goroutine preemption use), with results expected to match real Windows
//! (NtSuspendThread/NtGetContextThread/NtSetContextThread through ntdll's
//! exports: their numbers depend on the build). Prints `context_test: ok`
//! or exits with the number of the failing check. Also: the context of a
//! thread suspended while blocked in a wait is its state at the system call,
//! and a thread going to sleep that moment never keeps the one that asks.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};

use ntrt::*;

const STATUS_THREAD_IS_TERMINATING: NtStatus = 0xc000_004b;
const MARK: u64 = 0x5eed_0000_c0de_0002;
const SECOND: i64 = -10_000_000;

/// x64: the CONTEXT's offsets (the pc, sp, the register holding MARK and
/// the first argument's) and the spinning loop.
#[cfg(target_arch = "x86_64")]
mod arch {
    use core::arch::global_asm;

    pub const CTX_FLAGS: usize = 0x30;
    pub const CTX_ARG: usize = 0x80; // rcx
    pub const CTX_SP: usize = 0x98;
    pub const CTX_MARK: usize = 0xd8; // r12
    pub const CTX_PC: usize = 0xf8;
    pub const CONTEXT_SIZE: usize = 0x4d0;

    /// The stack pointer a function entered by a call has: below a
    /// 16-byte boundary by its return address.
    pub fn entry_sp(sp: u64) -> u64 {
        (sp & !0xf) - 8
    }

    // A loop that only increments a counter, with r12 = the marker. Its
    // bounds are known, so a captured pc can be checked against them.
    global_asm!(
        ".globl gala_spin",
        "gala_spin:",
        "mov r12, rdx",
        "2:",
        "lock inc qword ptr [rcx]",
        "jmp 2b",
        ".globl gala_spin_end",
        "gala_spin_end:",
    );
}

/// ARM64: as x64's, with the marker in x20 and the argument in x0.
#[cfg(target_arch = "aarch64")]
mod arch {
    use core::arch::global_asm;

    pub const CTX_FLAGS: usize = 0;
    pub const CTX_ARG: usize = 0x08; // x0
    pub const CTX_MARK: usize = 0x08 + 8 * 20; // x20
    pub const CTX_SP: usize = 0x100;
    pub const CTX_PC: usize = 0x108;
    pub const CONTEXT_SIZE: usize = 0x390;

    /// The stack pointer a function is entered with: 16-byte aligned.
    pub fn entry_sp(sp: u64) -> u64 {
        sp & !0xf
    }

    // The counter has one writer: a plain load, add and store.
    global_asm!(
        ".globl gala_spin",
        ".p2align 2",
        "gala_spin:",
        "mov x20, x1",
        "2:",
        "ldr x9, [x0]",
        "add x9, x9, #1",
        "str x9, [x0]",
        "b 2b",
        ".globl gala_spin_end",
        "gala_spin_end:",
    );
}

use arch::*;
const TEB_STACK_BASE: usize = 0x08;
const TEB_STACK_LIMIT: usize = 0x10;

unsafe extern "C" {
    fn gala_spin(counter: *const AtomicU64, marker: u64) -> !;
    static gala_spin_end: u8;
    static __ImageBase: u8;
}

static COUNTER: AtomicU64 = AtomicU64::new(0);
static REDIRECTED: AtomicU64 = AtomicU64::new(0);
static WAITER_DONE: AtomicU64 = AtomicU64::new(0);
/// Set by the waiter just before its wait.
static WAITER_STARTED: AtomicU64 = AtomicU64::new(0);
static WAITER_EVENT: AtomicU64 = AtomicU64::new(0);

extern "C" fn spinner(_: usize) -> ! {
    // SAFETY: the loop only touches COUNTER.
    unsafe { gala_spin(&COUNTER, MARK) }
}

/// Where the spinner is sent by NtSetContextThread (its argument: rcx, x0).
extern "C" fn redirected(arg: usize) -> ! {
    REDIRECTED.store(arg as u64, Ordering::SeqCst);
    exit_thread(0)
}

extern "C" fn waiter(_: usize) -> ! {
    WAITER_STARTED.store(1, Ordering::SeqCst);
    let s = wait(Handle(WAITER_EVENT.load(Ordering::SeqCst) as usize), None);
    WAITER_DONE.store(1 + u64::from(s), Ordering::SeqCst);
    exit_thread(0)
}

/// The sleeper's event (auto-reset), and whether it is to end.
static SLEEPER_EVENT: AtomicU64 = AtomicU64::new(0);
static SLEEPER_ENDS: AtomicU64 = AtomicU64::new(0);
static SLEEPER: AtomicU64 = AtomicU64::new(0);
static GET_CONTEXT: AtomicU64 = AtomicU64::new(0);
/// How often the asker had the sleeper's context.
static ASKED: AtomicU64 = AtomicU64::new(0);
const ASKS: u64 = 5000;

/// Runs for a moment each time its event is set, and waits for it again.
extern "C" fn sleeper(_: usize) -> ! {
    let event = Handle(SLEEPER_EVENT.load(Ordering::SeqCst) as usize);
    while SLEEPER_ENDS.load(Ordering::SeqCst) == 0 {
        wait(event, None);
    }
    exit_thread(0)
}

/// Asks for the sleeper's context a little later after each wake, so that
/// some find it running and on its way into the wait.
extern "C" fn asker(_: usize) -> ! {
    // SAFETY: NtGetContextThread's address, its documented signature.
    let get_context = unsafe {
        core::mem::transmute::<usize, GetContext>(GET_CONTEXT.load(Ordering::SeqCst) as usize)
    };
    let event = Handle(SLEEPER_EVENT.load(Ordering::SeqCst) as usize);
    let thread = Handle(SLEEPER.load(Ordering::SeqCst) as usize);
    for round in 0..ASKS {
        set_event(event);
        for _ in 0..round % 250 * 4 {
            core::hint::spin_loop();
        }
        let mut ctx = Ctx::full();
        if get_context(thread, ctx.0.as_mut_ptr()) != STATUS_SUCCESS {
            break;
        }
        ASKED.fetch_add(1, Ordering::SeqCst);
    }
    exit_thread(0)
}

type Suspend = extern "system" fn(Handle, *mut u32) -> NtStatus;
type GetContext = extern "system" fn(Handle, *mut u8) -> NtStatus;
type SetContext = extern "system" fn(Handle, *const u8) -> NtStatus;

#[repr(C, align(16))]
struct Ctx([u8; CONTEXT_SIZE]);

impl Ctx {
    fn full() -> Self {
        let mut c = Ctx([0; CONTEXT_SIZE]);
        c.0[CTX_FLAGS..CTX_FLAGS + 4].copy_from_slice(&CONTEXT_FULL.to_le_bytes());
        c
    }

    fn get(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.0[off..off + 8].try_into().unwrap())
    }

    fn set(&mut self, off: usize, v: u64) {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn st(&mut self, got: NtStatus, want: NtStatus) -> Result<(), u32> {
        self.eq(got.into(), want.into())
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("context_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn counter() -> u64 {
    COUNTER.load(Ordering::SeqCst)
}

/// (StackLimit, StackBase) of the thread with TEB `teb`.
fn stack_of(teb: usize) -> (u64, u64) {
    // SAFETY: TEBs of this process's threads are readable.
    unsafe { (*((teb + TEB_STACK_LIMIT) as *const u64), *((teb + TEB_STACK_BASE) as *const u64)) }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let ok = STATUS_SUCCESS;
    let Some(ntdll) = find_ntdll() else { return c.ok(false, 0) };
    let get = |name: &[u8]| find_export(ntdll, name);
    let (Some(suspend), Some(get_context), Some(set_context)) =
        (get(b"NtSuspendThread"), get(b"NtGetContextThread"), get(b"NtSetContextThread"))
    else {
        return c.ok(false, 1);
    };
    // SAFETY: the documented signatures of these ntdll exports.
    let (suspend, get_context, set_context) = unsafe {
        (
            core::mem::transmute::<usize, Suspend>(suspend),
            core::mem::transmute::<usize, GetContext>(get_context),
            core::mem::transmute::<usize, SetContext>(set_context),
        )
    };

    // A spinning thread.
    let (s, t, _) = create_thread(spinner, 0, false);
    c.st(s, ok)?;
    while counter() == 0 {
        yield_execution();
    }

    // Suspend counts; the context shows where it stopped.
    let mut prev = 0xff;
    c.st(suspend(t, &mut prev), ok)?;
    c.eq(prev.into(), 0)?;
    c.st(suspend(t, &mut prev), ok)?;
    c.eq(prev.into(), 1)?;
    let mut ctx = Ctx::full();
    c.st(get_context(t, ctx.0.as_mut_ptr()), ok)?;
    let (start, end) = (gala_spin as *const () as u64, &raw const gala_spin_end as u64);
    let rip = ctx.get(CTX_PC);
    c.ok((start..end).contains(&rip), rip)?;
    c.eq(ctx.get(CTX_MARK), MARK)?;
    let teb = thread_basic_info(t).2;
    let (limit, base) = stack_of(teb);
    let rsp = ctx.get(CTX_SP);
    c.ok(rsp < base && rsp + 0x1_0000 > limit, rsp)?;

    // It makes no progress while suspended, and continues once resumed.
    let frozen = counter();
    delay(SECOND / 50);
    c.eq(counter(), frozen)?;
    c.eq(resume_thread(t).1.into(), 2)?;
    delay(SECOND / 50);
    c.eq(counter(), frozen)?; // still suspended once
    c.eq(resume_thread(t).1.into(), 1)?;
    delay(SECOND / 50);
    c.ok(counter() > frozen, counter())?;

    // A new context takes effect when it resumes.
    c.st(suspend(t, &mut prev), ok)?;
    let mut ctx = Ctx::full();
    c.st(get_context(t, ctx.0.as_mut_ptr()), ok)?;
    ctx.set(CTX_PC, redirected as *const () as u64);
    ctx.set(CTX_ARG, 0x1234);
    ctx.set(CTX_SP, entry_sp(ctx.get(CTX_SP)));
    c.st(set_context(t, ctx.0.as_ptr()), ok)?;
    c.eq(resume_thread(t).1.into(), 1)?;
    c.st(wait(t, Some(5 * SECOND)), ok)?;
    c.eq(REDIRECTED.load(Ordering::SeqCst), 0x1234)?;

    // Suspending an exited thread fails.
    c.st(suspend(t, &mut prev), STATUS_THREAD_IS_TERMINATING)?;
    close(t);

    // The current thread's own context.
    let mut me = Ctx::full();
    c.st(get_context(CURRENT_THREAD, me.0.as_mut_ptr()), ok)?;
    let (limit, base) = stack_of(teb_field(0x30));
    let rsp = me.get(CTX_SP);
    c.ok(rsp < base && rsp + 0x10_0000 > limit, rsp)?;
    let image = &raw const __ImageBase as u64;
    let rip = me.get(CTX_PC);
    c.ok(rip > image && rip < image + 0x10_0000 || rip > 0x1_8000_0000, rip)?; // ours or ntdll's

    // A thread suspended in a wait keeps the wait's result and only runs on.
    let (s, event) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, false);
    c.st(s, ok)?;
    WAITER_EVENT.store(event.0 as u64, Ordering::SeqCst);
    let (s, w, _) = create_thread(waiter, 0, false);
    c.st(s, ok)?;
    // In its wait by then (a loaded machine may start it late).
    while WAITER_STARTED.load(Ordering::SeqCst) == 0 {
        yield_execution();
    }
    delay(SECOND / 50);
    c.st(suspend(w, &mut prev), ok)?;
    // Its context while blocked in the wait: the user state at the system
    // call (the pc in our image, after ntrt's stub's `syscall` or `svc`).
    let mut wc = Ctx::full();
    c.st(get_context(w, wc.0.as_mut_ptr()), ok)?;
    let rip = wc.get(CTX_PC);
    c.ok(rip > image && rip < image + 0x10_0000, rip)?;
    c.st(set_event(event).0, ok)?;
    delay(SECOND / 50);
    c.eq(WAITER_DONE.load(Ordering::SeqCst), 0)?;
    c.eq(resume_thread(w).1.into(), 1)?;
    c.st(wait(w, Some(5 * SECOND)), ok)?;
    c.eq(WAITER_DONE.load(Ordering::SeqCst), 1)?; // 1 + STATUS_SUCCESS
    close(w);
    close(event);

    // A thread that runs when its context is asked for, and is blocked in a
    // wait before it can be stopped: the call finds it there. Nothing wakes
    // the sleeper but the asker, so one that waited for it to stop would
    // wait for good.
    let (s, event) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.st(s, ok)?;
    SLEEPER_EVENT.store(event.0 as u64, Ordering::SeqCst);
    GET_CONTEXT.store(get_context as usize as u64, Ordering::SeqCst);
    let (s, w, _) = create_thread(sleeper, 0, false);
    c.st(s, ok)?;
    SLEEPER.store(w.0 as u64, Ordering::SeqCst);
    let (s, a, _) = create_thread(asker, 0, false);
    c.st(s, ok)?;
    // A hang shows as no progress, not as a slow machine: each call
    // costs milliseconds where x64 code is emulated, so the asker is
    // waited for as long as its count moves, and the check fails only
    // once five seconds pass without one more answer.
    let mut seen = 0;
    let ended = loop {
        let ended = wait(a, Some(5 * SECOND));
        let now = ASKED.load(Ordering::SeqCst);
        if ended == ok || now == seen {
            break ended;
        }
        seen = now;
    };
    c.eq(ASKED.load(Ordering::SeqCst), ASKS)?;
    c.st(ended, ok)?;
    SLEEPER_ENDS.store(1, Ordering::SeqCst);
    c.st(set_event(event).0, ok)?;
    c.st(wait(w, Some(5 * SECOND)), ok)?;
    close(a);
    close(w);
    close(event);
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("context_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    print(core::str::from_utf8(&b[..8 + len]).unwrap_or(""));
}
