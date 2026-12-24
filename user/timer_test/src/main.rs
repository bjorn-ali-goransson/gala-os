//! Waitable timers, with results expected to match real Windows (the
//! services are called through ntdll's exports: their numbers depend on the
//! build). Timing checks only bound from below (a timer never fires early)
//! with generous upper limits. Prints `timer_test: ok` or exits with the
//! number of the failing check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering};

use ntrt::*;

const STATUS_TIMEOUT: NtStatus = 0x0000_0102;
const TIMER_ALL_ACCESS: u32 = 0x1f_0003;
const NOTIFICATION_TIMER: u32 = 0;
const SYNCHRONIZATION_TIMER: u32 = 1;
const MS: i64 = 10_000; // 100 ns units
const SECOND: i64 = 1000 * MS;

type Create = extern "system" fn(*mut Handle, u32, *const ObjectAttributes, u32) -> NtStatus;
type Open = extern "system" fn(*mut Handle, u32, *const ObjectAttributes) -> NtStatus;
type Query = extern "system" fn(Handle, u32, *mut u8, u32, *mut u32) -> NtStatus;
type Set = extern "system" fn(Handle, *const i64, usize, usize, u8, i32, *mut u8) -> NtStatus;
type Cancel = extern "system" fn(Handle, *mut u8) -> NtStatus;

struct Api {
    create: Create,
    open: Open,
    query: Query,
    set: Set,
    cancel: Cancel,
}

impl Api {
    fn new_timer(&self, kind: u32) -> (NtStatus, Handle) {
        let mut h = Handle(0);
        let s = (self.create)(&mut h, TIMER_ALL_ACCESS, core::ptr::null(), kind);
        (s, h)
    }

    /// NtSetTimer with no APC; `due` as NT (negative = relative).
    fn arm(&self, h: Handle, due: i64, period_ms: i32) -> NtStatus {
        let mut previous = 0;
        (self.set)(h, &due, 0, 0, 0, period_ms, &mut previous)
    }

    /// TIMER_BASIC_INFORMATION: (RemainingTime, TimerState).
    fn state(&self, h: Handle) -> (NtStatus, i64, u8) {
        let mut b = [0u8; 16];
        let mut ret = 0;
        let s = (self.query)(h, 0, b.as_mut_ptr(), 16, &mut ret);
        (s, i64::from_le_bytes(b[0..8].try_into().unwrap()), b[8])
    }
}

static APC_CALLS: AtomicU64 = AtomicU64::new(0);
static APC_CONTEXT: AtomicU64 = AtomicU64::new(0);
static APC_TIME: AtomicU64 = AtomicU64::new(0);

extern "system" fn timer_apc(context: usize, low: u32, high: i32) {
    APC_CALLS.fetch_add(1, Ordering::SeqCst);
    APC_CONTEXT.store(context as u64, Ordering::SeqCst);
    APC_TIME.store((u64::from(high as u32) << 32) | u64::from(low), Ordering::SeqCst);
}

/// NtCancelTimer, for the APC that cancels its own timer.
static CANCEL: AtomicU64 = AtomicU64::new(0);

/// A periodic timer's APC that cancels the timer (`context`, its handle)
/// when it runs: an expiry after its delivery began queues no other.
extern "system" fn cancelling_apc(context: usize, _low: u32, _high: i32) {
    APC_CALLS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: NtCancelTimer's address, stored before the timer was set.
    let cancel =
        unsafe { core::mem::transmute::<usize, Cancel>(CANCEL.load(Ordering::SeqCst) as usize) };
    let mut current = 0;
    cancel(Handle(context), &mut current);
}

/// NtSetTimer, for the thread that sets a timer and ends.
static SET: AtomicU64 = AtomicU64::new(0);

/// The system time just before `set_and_exit` set its timer.
static SET_AT: AtomicU64 = AtomicU64::new(0);

/// How long `set_and_exit`'s timer runs before its first expiry.
const ENDED_DUE: i64 = 200 * MS;

/// Sets timer `h` (a periodic timer with an APC, ENDED_DUE to its first
/// expiry) and ends.
extern "C" fn set_and_exit(h: usize) -> ! {
    // SAFETY: NtSetTimer's address, stored before this thread started.
    let set = unsafe { core::mem::transmute::<usize, Set>(SET.load(Ordering::SeqCst) as usize) };
    let due = -ENDED_DUE;
    let mut previous = 0;
    SET_AT.store(now() as u64, Ordering::SeqCst);
    let s = set(Handle(h), &due, timer_apc as *const () as usize, 0, 0, 20, &mut previous);
    exit_thread(s)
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
        print("timer_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn now() -> i64 {
    system_time().1
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let ok = STATUS_SUCCESS;
    let Some(ntdll) = find_ntdll() else { return c.ok(false, 0) };
    let get = |name: &[u8]| find_export(ntdll, name);
    let (Some(create), Some(open), Some(query), Some(set), Some(cancel)) = (
        get(b"NtCreateTimer"),
        get(b"NtOpenTimer"),
        get(b"NtQueryTimer"),
        get(b"NtSetTimer"),
        get(b"NtCancelTimer"),
    ) else {
        return c.ok(false, 1);
    };
    // SAFETY: the documented signatures of these ntdll exports.
    let api = unsafe {
        Api {
            create: core::mem::transmute::<usize, Create>(create),
            open: core::mem::transmute::<usize, Open>(open),
            query: core::mem::transmute::<usize, Query>(query),
            set: core::mem::transmute::<usize, Set>(set),
            cancel: core::mem::transmute::<usize, Cancel>(cancel),
        }
    };

    // A notification timer, relative due time: not before it, stays signaled.
    let (s, t) = api.new_timer(NOTIFICATION_TIMER);
    c.st(s, ok)?;
    let start = now();
    c.st(api.arm(t, -50 * MS, 0), ok)?;
    let (s, remaining, state) = api.state(t);
    c.st(s, ok)?;
    c.ok(state == 0 && remaining > 0 && remaining <= 50 * MS, remaining as u64)?;
    c.st(wait(t, Some(-5 * SECOND)), ok)?;
    let elapsed = now() - start;
    c.ok((45 * MS..3 * SECOND).contains(&elapsed), (elapsed / MS) as u64)?;
    c.eq(api.state(t).2.into(), 1)?;
    c.st(wait(t, Some(0)), ok)?; // still signaled

    // An absolute due time.
    let start = now();
    c.st(api.arm(t, start + 30 * MS, 0), ok)?;
    c.eq(api.state(t).2.into(), 0)?; // setting it resets the state
    c.st(wait(t, Some(-5 * SECOND)), ok)?;
    c.ok(now() - start >= 25 * MS, ((now() - start) / MS) as u64)?;

    // Cancelling stops it.
    c.st(api.arm(t, -SECOND, 0), ok)?;
    let mut current = 0xff;
    c.st((api.cancel)(t, &mut current), ok)?;
    c.eq(current.into(), 0)?;
    c.st(wait(t, Some(-100 * MS)), STATUS_TIMEOUT)?;
    close(t);

    // A synchronization timer satisfies one wait per expiry...
    let (s, sync) = api.new_timer(SYNCHRONIZATION_TIMER);
    c.st(s, ok)?;
    c.st(api.arm(sync, -10 * MS, 0), ok)?;
    c.st(wait(sync, Some(-5 * SECOND)), ok)?;
    c.st(wait(sync, Some(0)), STATUS_TIMEOUT)?;
    // ...and a periodic one fires every period.
    let start = now();
    c.st(api.arm(sync, -20 * MS, 20), ok)?;
    for _ in 0..5 {
        c.st(wait(sync, Some(-5 * SECOND)), ok)?;
    }
    c.ok(now() - start >= 80 * MS, ((now() - start) / MS) as u64)?;
    c.st((api.cancel)(sync, &mut current), ok)?;
    close(sync);

    // The APC routine runs at an alertable wait after expiry.
    let (s, t) = api.new_timer(NOTIFICATION_TIMER);
    c.st(s, ok)?;
    let due = -10 * MS;
    let mut previous = 0;
    let armed = now();
    c.st((api.set)(t, &due, timer_apc as *const () as usize, 0x42, 0, 0, &mut previous), ok)?;
    c.st(delay_alertable(-5 * SECOND), STATUS_USER_APC)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 1)?;
    c.eq(APC_CONTEXT.load(Ordering::SeqCst), 0x42)?;
    let fired = APC_TIME.load(Ordering::SeqCst) as i64;
    c.ok(fired >= armed && fired <= now(), ((fired - armed) / MS) as u64)?;
    close(t);

    // A timer has one APC outstanding: a periodic timer's expiries while
    // its thread is not alertable queue it once (SetWaitableTimer: the
    // routine is queued when the timer is signaled; the timer's APC is
    // one). The routine cancels the timer, which removes any queued
    // since (CancelWaitableTimer cancels outstanding APCs).
    CANCEL.store(cancel as u64, Ordering::SeqCst);
    APC_CALLS.store(0, Ordering::SeqCst);
    let (s, t) = api.new_timer(NOTIFICATION_TIMER);
    c.st(s, ok)?;
    let due = -10 * MS;
    c.st((api.set)(t, &due, cancelling_apc as *const () as usize, t.0, 0, 10, &mut previous), ok)?;
    c.st(delay(-200 * MS), ok)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 0)?;
    c.st(delay_alertable(0), STATUS_USER_APC)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 1)?;
    c.st(delay_alertable(-50 * MS), ok)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 1)?;
    close(t);

    // Cancelling removes the APC an expiry queued; the signal stays.
    APC_CALLS.store(0, Ordering::SeqCst);
    let (s, t) = api.new_timer(NOTIFICATION_TIMER);
    c.st(s, ok)?;
    c.st((api.set)(t, &due, timer_apc as *const () as usize, 0, 0, 0, &mut previous), ok)?;
    c.st(delay(-100 * MS), ok)?;
    c.st((api.cancel)(t, &mut current), ok)?;
    c.eq(current.into(), 1)?;
    // A short alertable delay, not a zero one: with nothing to deliver a
    // zero delay's status says whether another thread ran
    // (STATUS_NO_YIELD_PERFORMED when none did, measured on Windows).
    c.st(delay_alertable(-MS), ok)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 0)?;
    c.st(wait(t, Some(0)), ok)?;

    // Setting it again does too (the timer stops before it is reset).
    c.st((api.set)(t, &due, timer_apc as *const () as usize, 0, 0, 0, &mut previous), ok)?;
    c.st(delay(-100 * MS), ok)?;
    let later = -100 * SECOND;
    c.st((api.set)(t, &later, 0, 0, 0, 0, &mut previous), ok)?;
    c.eq(previous.into(), 1)?;
    c.st(delay_alertable(-MS), ok)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 0)?;
    c.st((api.cancel)(t, &mut current), ok)?;

    // The thread that set a timer with a routine ends: the timer is
    // cancelled, its state unchanged (not signaled: it never expired).
    // That says something only if the thread ended before the timer was
    // due: a thread held off the processor between setting it and ending
    // (a loaded machine, on Windows as well) sees it expire first. The
    // thread notes the time before it sets the timer and this thread the
    // time its wait for the thread returns: within the due time (less two
    // ticks of the system time's resolution) the thread ended before the
    // expiry; otherwise the round proves nothing, says so, and is run
    // again, five rounds at most.
    SET.store(set as u64, Ordering::SeqCst);
    let mut ended_before_due = false;
    for _ in 0..5 {
        c.st(api.arm(t, -100 * SECOND, 0), ok)?; // not signaled
        let (s, thread, _) = create_thread(set_and_exit, t.0, false);
        c.st(s, ok)?;
        c.st(wait(thread, Some(-5 * SECOND)), ok)?;
        let ended = now() - SET_AT.load(Ordering::SeqCst) as i64;
        close(thread);
        if ended + 2 * 16 * MS < ENDED_DUE {
            ended_before_due = true;
            break;
        }
        print("timer_test: info the thread setting the timer ended ");
        write_file(stdout(), &hex32((ended / MS) as u32));
        print(" ms (hex) after setting it, not before it was due; again\r\n");
    }
    c.ok(ended_before_due, 0)?;
    c.st(wait(t, Some(-ENDED_DUE)), STATUS_TIMEOUT)?;
    c.eq(api.state(t).2.into(), 0)?;
    c.eq(APC_CALLS.load(Ordering::SeqCst), 0)?;
    close(t);

    // Named timers open by name.
    let name = wide!("\\BaseNamedObjects\\gala_timer_test");
    let name = UnicodeString::new(&name);
    let attrs = ObjectAttributes::new(&name, Handle(0), OBJ_CASE_INSENSITIVE);
    let (mut named, mut opened) = (Handle(0), Handle(0));
    c.st((api.create)(&mut named, TIMER_ALL_ACCESS, &attrs, NOTIFICATION_TIMER), ok)?;
    c.st((api.open)(&mut opened, TIMER_ALL_ACCESS, &attrs), ok)?;
    c.st(api.arm(named, -5 * MS, 0), ok)?;
    c.st(wait(opened, Some(-5 * SECOND)), ok)?;
    close(opened);
    close(named);
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("timer_test: ok\r\n");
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
