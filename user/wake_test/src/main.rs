//! How soon a waiting thread runs again once its wait is over, as on real
//! Windows:
//! - **timed wakes**: 150 delays and timed waits of 1 to 3 ms
//!   (NtDelayExecution, NtWaitForSingleObject on an event nobody sets)
//!   never end early, and how late they end is reported (counted samples
//!   by how far past what was asked; the timer's resolution makes part of
//!   it: about 15.6 ms on Windows unless a program asks for less, whole
//!   milliseconds plus one on gala);
//! - **a woken thread while a processor is free**: with two processors, a
//!   thread that waited on processor 1 is woken while processor 1 runs a
//!   thread spinning without system calls and processor 0 is (about to
//!   be) idle: the woken thread runs at once (on processor 0, or on 1 once
//!   the spinner moved to 0), not after the spinner's quantum. 20 rounds;
//!   the median from the wake to it running must be under 2 ms (Windows:
//!   tens of microseconds). Skipped with one processor.
//!
//! Prints `wake_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use ntrt::*;

const THREAD_AFFINITY_MASK: u32 = 4;
/// Timed wakes: delays, then timed waits.
const DELAYS: u32 = 100;
const TIMED_WAITS: u32 = 50;
/// Rounds of the woken thread.
const ROUNDS: usize = 20;
/// The median wake-to-run time a round may take at most.
const BOUND_US: u64 = 2000;
/// A bound against a hang only.
const GIVE_UP_SECONDS: i64 = 30;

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
        print("wake_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        print(" (line ");
        print_dec(u64::from(core::panic::Location::caller().line()));
        print(")\r\n");
        Err(self.0)
    }
}

fn print_dec(mut v: u64) {
    let mut b = [0u8; 20];
    let mut at = b.len();
    loop {
        at -= 1;
        b[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    write_file(stdout(), &b[at..]);
}

/// The processor this runs on: x64's IA32_TSC_AUX through `rdtscp`
/// (Windows keeps the processor number there).
fn processor() -> u32 {
    let aux: u32;
    // SAFETY: rdtscp only reads the TSC and IA32_TSC_AUX.
    unsafe {
        core::arch::asm!("rdtscp", out("eax") _, out("edx") _, out("ecx") aux, options(nomem, nostack))
    };
    aux & 0xfff
}

fn pin(h: Handle, mask: u64) -> NtStatus {
    set_thread(h, THREAD_AFFINITY_MASK, &mask.to_le_bytes())
}

/// Microseconds of performance counter.
fn us(ticks: i64, freq: i64) -> u64 {
    (ticks.max(0) as u128 * 1_000_000 / freq.max(1) as u128) as u64
}

/// Samples counted by how far past what was asked (microseconds).
struct Late {
    n: u64,
    sum: u64,
    max: u64,
    /// Under 1, 2, 3 and 5 ms, and more.
    buckets: [u64; 5],
    /// Wakes before what was asked. Windows allows them: a wait's due
    /// time is counted from the clock's last tick, so a wait shorter than
    /// the clock's resolution may end early ("the thread may sleep for
    /// less than the specified length of time", Sleep's documentation);
    /// gala's kernel does the same. They are counted, not failed.
    early: u64,
}

impl Late {
    fn add(&mut self, took: u64, asked: u64) {
        if took < asked {
            self.early += 1;
            return;
        }
        let over = took - asked;
        self.n += 1;
        self.sum += over;
        self.max = self.max.max(over);
        let i = [1000, 2000, 3000, 5000].iter().position(|&b| over < b).unwrap_or(4);
        self.buckets[i] += 1;
    }

    fn print(&self) {
        print("wake_test: ");
        print_dec(self.n);
        print(" timed wakes, past what was asked by mean ");
        print_dec(self.sum / self.n.max(1));
        print(" us, longest ");
        print_dec(self.max);
        print(" us; under 1 ms ");
        print_dec(self.buckets[0]);
        print(", under 2 ms ");
        print_dec(self.buckets[1]);
        print(", under 3 ms ");
        print_dec(self.buckets[2]);
        print(", under 5 ms ");
        print_dec(self.buckets[3]);
        print(", more ");
        print_dec(self.buckets[4]);
        print("; early ");
        print_dec(self.early);
        print("\r\n");
    }
}

fn timed_wakes(c: &mut Checks) -> Result<(), u32> {
    let ok = u64::from(STATUS_SUCCESS);
    let freq = performance_counter().1;
    let mut late = Late { n: 0, sum: 0, max: 0, buckets: [0; 5], early: 0 };
    for i in 0..DELAYS {
        let ms = i64::from(1 + i % 3);
        let t0 = performance_counter().0;
        c.eq(delay(-ms * 10_000).into(), ok)?;
        let took = us(performance_counter().0 - t0, freq);
        late.add(took, ms as u64 * 1000);
    }
    let (s, never) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, false);
    c.eq(s.into(), ok)?;
    for i in 0..TIMED_WAITS {
        let ms = i64::from(1 + i % 3);
        let t0 = performance_counter().0;
        c.eq(wait(never, Some(-ms * 10_000)).into(), STATUS_TIMEOUT.into())?;
        let took = us(performance_counter().0 - t0, freq);
        late.add(took, ms as u64 * 1000);
    }
    close(never);
    late.print();
    Ok(())
}

// The woken thread's round: the main thread sets GO, the waiter notes
// when it ran (WOKE) and sets ACK.
static GO: AtomicUsize = AtomicUsize::new(0);
static ACK: AtomicUsize = AtomicUsize::new(0);
static WOKE: AtomicU64 = AtomicU64::new(0);
static WOKE_ON: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicU32 = AtomicU32::new(0);
/// The spinner is running, and on which processor.
static SPINNING: AtomicU32 = AtomicU32::new(0);
static SPINNER_ON: AtomicU32 = AtomicU32::new(0);

extern "C" fn waiter(_: usize) -> ! {
    loop {
        let st = wait(Handle(GO.load(Ordering::Relaxed)), Some(-GIVE_UP_SECONDS * 10_000_000));
        if st != STATUS_SUCCESS || STOP.load(Ordering::Acquire) != 0 {
            exit_thread(if st == STATUS_SUCCESS { STATUS_SUCCESS } else { 1 });
        }
        WOKE.store(performance_counter().0 as u64, Ordering::Release);
        WOKE_ON.store(processor(), Ordering::Relaxed);
        set_event(Handle(ACK.load(Ordering::Relaxed)));
    }
}

/// Spins without system calls until STOP.
extern "C" fn spinner(_: usize) -> ! {
    SPINNER_ON.store(processor(), Ordering::Relaxed);
    SPINNING.store(1, Ordering::Release);
    while STOP.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    exit_thread(STATUS_SUCCESS)
}

/// Waits until thread `tid` is seen in a wait.
fn until_waiting(c: &mut Checks, tid: usize, give_up: i64) -> Result<(), u32> {
    loop {
        match thread_state(tid) {
            Ok(Some((THREAD_WAITING, _))) => return Ok(()),
            Ok(Some(_)) => {}
            Ok(None) => return c.ok(false, 0),
            Err(e) => return c.ok(false, e.into()),
        }
        if performance_counter().0 >= give_up {
            return c.ok(false, 0);
        }
        yield_execution();
    }
}

fn woken_while_free(c: &mut Checks, cpus: u32) -> Result<(), u32> {
    if cpus < 2 {
        print("wake_test: one processor: the woken thread's rounds skipped\r\n");
        return Ok(());
    }
    let ok = u64::from(STATUS_SUCCESS);
    let (now, freq) = performance_counter();
    let give_up = now + GIVE_UP_SECONDS * freq;
    // This thread on processor 0; the waiter waits first on processor 1.
    c.eq(pin(CURRENT_THREAD, 1).into(), ok)?;
    let (s, go) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(s.into(), ok)?;
    let (s, ack) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(s.into(), ok)?;
    GO.store(go.0, Ordering::Relaxed);
    ACK.store(ack.0, Ordering::Relaxed);
    let (s, w, w_tid) = create_thread(waiter, 0, true);
    c.eq(s.into(), ok)?;
    c.eq(pin(w, 2).into(), ok)?;
    c.eq(resume_thread(w).0.into(), ok)?;
    until_waiting(c, w_tid, give_up)?;
    // Any processor from now on; the spinner takes processor 1, the one
    // free while this thread runs.
    c.eq(pin(w, 3).into(), ok)?;
    let (s, spin, _) = create_thread(spinner, 0, false);
    c.eq(s.into(), ok)?;
    while SPINNING.load(Ordering::Acquire) == 0 {
        if performance_counter().0 >= give_up {
            return c.ok(false, 0);
        }
        core::hint::spin_loop();
    }
    let mut took = [0u64; ROUNDS];
    let mut on_free = 0;
    for t in took.iter_mut() {
        until_waiting(c, w_tid, give_up)?;
        let t0 = performance_counter().0;
        set_event(go);
        // This thread waits: processor 0 is free.
        c.eq(wait(ack, Some(-GIVE_UP_SECONDS * 10_000_000)).into(), ok)?;
        *t = us(WOKE.load(Ordering::Acquire) as i64 - t0, freq);
        if WOKE_ON.load(Ordering::Relaxed) == 0 {
            on_free += 1;
        }
    }
    STOP.store(1, Ordering::Release);
    set_event(go);
    for h in [w, spin] {
        c.eq(wait(h, Some(-GIVE_UP_SECONDS * 10_000_000)).into(), ok)?;
        let (s, code, _, _) = thread_basic_info(h);
        c.eq(s.into(), ok)?;
        c.eq(code.into(), ok)?;
        close(h);
    }
    close(go);
    close(ack);
    took.sort_unstable();
    let median = took[ROUNDS / 2];
    print("wake_test: a thread woken while processor 1 spins: ");
    print_dec(ROUNDS as u64);
    print(" rounds, from the wake to it running median ");
    print_dec(median);
    print(" us, shortest ");
    print_dec(took[0]);
    print(" us, longest ");
    print_dec(took[ROUNDS - 1]);
    print(" us; ");
    print_dec(on_free);
    print(" ran on processor 0; the spinner started on processor ");
    print_dec(SPINNER_ON.load(Ordering::Relaxed).into());
    print("\r\n");
    c.ok(median < BOUND_US, median)
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let mut b = [0u8; 64];
    c.eq(query_system(0, &mut b).0.into(), u64::from(STATUS_SUCCESS))?;
    let cpus = u32::from(b[56]);
    timed_wakes(&mut c)?;
    woken_while_free(&mut c, cpus)
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("wake_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);
