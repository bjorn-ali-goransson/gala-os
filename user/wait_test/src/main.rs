//! Events, waits, timeouts and handle duplication, with results expected to
//! match real Windows. Prints `wait_test: ok` or exits with the number of
//! the failing check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};

use ntrt::*;

/// What Windows' NtCreateEvent returns for an unknown EventType.
const STATUS_INVALID_PARAMETER: NtStatus = 0xc000_000d;

/// The event the `released` workers wait on, their wait statuses and
/// when (`now_ms`) each began and ended its wait.
static SHARED_EVENT: AtomicUsize = AtomicUsize::new(0);
static RELEASED: [AtomicU32; 2] = [const { AtomicU32::new(u32::MAX) }; 2];
static WAIT_BEGAN: [AtomicI64; 2] = [const { AtomicI64::new(0) }; 2];
static WAIT_ENDED: [AtomicI64; 2] = [const { AtomicI64::new(0) }; 2];

/// Waits (up to 10 s: a pulse that misses a waiter shows as
/// STATUS_TIMEOUT, not as a hang) for the shared notification event and
/// records how.
extern "C" fn released(slot: usize) -> ! {
    WAIT_BEGAN[slot].store(now_ms(), Ordering::SeqCst);
    let st = wait(Handle(SHARED_EVENT.load(Ordering::SeqCst)), Some(relative_ms(10_000)));
    WAIT_ENDED[slot].store(now_ms(), Ordering::SeqCst);
    RELEASED[slot].store(st, Ordering::SeqCst);
    exit_thread(0)
}

const SYSTEM_PROCESS_INFORMATION: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: NtStatus = 0xc000_0004;
/// SYSTEM_PROCESS_INFORMATION's size on 64-bit Windows (its threads
/// follow it), and SYSTEM_THREAD_INFORMATION's.
const PROCESS_ENTRY: usize = 0x100;
const THREAD_ENTRY: usize = 0x50;
/// KTHREAD_STATE Waiting, and KWAIT_REASON UserRequest: what Windows
/// shows of a thread in NtWaitForSingleObject.
const WAITING: u64 = 5;
const USER_REQUEST: u64 = 6;

/// A buffer for SystemProcessInformation, grown as the query asks.
struct Snapshot {
    base: usize,
    size: usize,
}

impl Snapshot {
    /// How many of this process's threads `tids` are in a wait for a
    /// user request (NtWaitFor*): registered waiters, which a signal from
    /// now on releases. Err: the query's failure.
    fn user_waits(&mut self, tids: &[usize]) -> Result<usize, NtStatus> {
        loop {
            if self.size == 0 {
                let (st, base, size) =
                    allocate(0, 1 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if st != STATUS_SUCCESS {
                    return Err(st);
                }
                (self.base, self.size) = (base, size);
            }
            // SAFETY: committed read-write memory of `size` bytes, ours alone.
            let buf = unsafe { core::slice::from_raw_parts_mut(self.base as *mut u8, self.size) };
            let (st, needed) = query_system(SYSTEM_PROCESS_INFORMATION, buf);
            if st == STATUS_INFO_LENGTH_MISMATCH && needed as usize > self.size {
                free(self.base, 0, MEM_RELEASE);
                let (st, base, size) = allocate(
                    0,
                    needed as usize + (1 << 16),
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                );
                if st != STATUS_SUCCESS {
                    self.size = 0;
                    return Err(st);
                }
                (self.base, self.size) = (base, size);
                continue;
            }
            if st != STATUS_SUCCESS {
                return Err(st);
            }
            return Ok(count_user_waits(buf, tids));
        }
    }
}

/// `Snapshot::user_waits` in a SystemProcessInformation result.
fn count_user_waits(buf: &[u8], tids: &[usize]) -> usize {
    let pid = teb_field(0x40);
    let read = |at: usize, n: usize| -> u64 {
        let mut v = [0u8; 8];
        if let Some(b) = buf.get(at..at + n) {
            v[..n].copy_from_slice(b);
        }
        u64::from_le_bytes(v)
    };
    let mut at = 0;
    loop {
        if read(at + 0x50, 8) as usize == pid {
            let threads = read(at + 4, 4) as usize;
            return (0..threads)
                .map(|i| at + PROCESS_ENTRY + THREAD_ENTRY * i)
                .filter(|&t| tids.contains(&(read(t + 0x30, 8) as usize)))
                .filter(|&t| read(t + 0x44, 4) == WAITING && read(t + 0x48, 4) == USER_REQUEST)
                .count();
        }
        match read(at, 4) {
            0 => return 0,
            next => at += next as usize,
        }
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq<T: PartialEq + Copy + Into<i64>>(&mut self, got: T, want: T) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        self.fail(got.into())
    }

    /// Equality for values that cannot be printed (tuples).
    #[track_caller]
    fn same<T: PartialEq>(&mut self, got: T, want: T) -> Result<(), u32> {
        self.ok(got == want, -1)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, value: i64) -> Result<(), u32> {
        self.0 += 1;
        if cond { Ok(()) } else { self.fail(value) }
    }

    #[track_caller]
    fn fail(&self, got: i64) -> Result<(), u32> {
        print("wait_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let poll = Some(0);

    // Notification event, initially clear.
    let (st, ev) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, false);
    c.eq(st, STATUS_SUCCESS)?;
    c.ok(ev.0 != 0 && ev.0 % 4 == 0, ev.0 as i64)?;
    c.eq(wait(ev, poll), STATUS_TIMEOUT)?;
    c.same(set_event(ev), (STATUS_SUCCESS, 0))?;
    // Stays signaled until cleared.
    c.eq(wait(ev, poll), STATUS_SUCCESS)?;
    c.eq(wait(ev, poll), STATUS_SUCCESS)?;
    c.same(query_event(ev), (STATUS_SUCCESS, NOTIFICATION_EVENT, 1))?;
    c.same(set_event(ev), (STATUS_SUCCESS, 1))?;
    c.eq(clear_event(ev), STATUS_SUCCESS)?;
    c.eq(wait(ev, poll), STATUS_TIMEOUT)?;
    c.same(query_event(ev), (STATUS_SUCCESS, NOTIFICATION_EVENT, 0))?;

    // Synchronization (auto-reset) event, initially set.
    let (st, auto) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, true);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(wait(auto, poll), STATUS_SUCCESS)?;
    c.eq(wait(auto, poll), STATUS_TIMEOUT)?;
    c.same(query_event(auto), (STATUS_SUCCESS, SYNCHRONIZATION_EVENT, 0))?;

    // Bad event type.
    c.eq(create_event(EVENT_ALL_ACCESS, 2, false).0, STATUS_INVALID_PARAMETER)?; // not _4

    // Access is checked per handle.
    let (st, sync_only) = create_event(SYNCHRONIZE, NOTIFICATION_EVENT, false);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(set_event(sync_only).0, STATUS_ACCESS_DENIED)?;
    c.eq(wait(sync_only, poll), STATUS_TIMEOUT)?;

    // A relative timeout really waits: 20 ms, less at most one tick of
    // the system timer (a timed wait expires on a tick, from a base up to
    // one tick old; Sleep's documentation allows the same), so `waited`
    // plus the current timer resolution is at least 20 ms. (Windows 25H2,
    // resolution 15.625 ms: a 20 ms wait once returned after 12.)
    // No ntdll mapped: gala's bare kernel, whose timer ticks every ms.
    let tick_ms = timer_resolution().map_or(1, |r| (i64::from(r) + 9_999) / 10_000);
    c.ok((1..=16).contains(&tick_ms), tick_ms)?;
    let t0 = now_ms();
    c.eq(wait(ev, Some(relative_ms(20))), STATUS_TIMEOUT)?;
    let waited = now_ms() - t0;
    short_wait("wait", waited, tick_ms);
    c.ok(waited + tick_ms >= 20, waited)?;
    let t0 = now_ms();
    c.eq(delay(relative_ms(20)), STATUS_SUCCESS)?;
    let delayed = now_ms() - t0;
    short_wait("delay", delayed, tick_ms);
    c.ok(delayed + tick_ms >= 20, delayed)?;

    // Wait for several objects.
    let (_, set) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, true);
    c.eq(wait_multiple(&[ev, set], WAIT_ANY, poll), 1)?;
    c.eq(wait_multiple(&[set, ev], WAIT_ANY, poll), 0)?;
    c.eq(wait_multiple(&[ev, set], WAIT_ALL, poll), STATUS_TIMEOUT)?;
    set_event(ev);
    c.eq(wait_multiple(&[ev, set], WAIT_ALL, poll), STATUS_SUCCESS)?;
    clear_event(ev);

    // Duplicated handles refer to the same object.
    let (st, dup) = duplicate(ev);
    c.eq(st, STATUS_SUCCESS)?;
    c.ok(dup != ev && dup.0 != 0, dup.0 as i64)?;
    c.eq(set_event(dup).0, STATUS_SUCCESS)?;
    c.eq(wait(ev, poll), STATUS_SUCCESS)?;

    // Closing: the duplicate keeps the object alive; double close fails.
    c.eq(close(ev), STATUS_SUCCESS)?;
    c.eq(close(ev), STATUS_INVALID_HANDLE)?;
    c.eq(wait(ev, poll), STATUS_INVALID_HANDLE)?;
    c.eq(wait(dup, poll), STATUS_SUCCESS)?;
    c.eq(close(dup), STATUS_SUCCESS)?;

    // Setting a notification event releases every thread waiting on it at
    // that moment, even when it is cleared again before they run (the
    // Ctrl+C event of a console had two processes' handler threads wait
    // on one event; the first to run cleared it and the other slept on
    // until its timeout: sshd_shell). Several rounds, two waiters each.
    // Windows promises this only of threads already waiting: a thread
    // that reaches its wait after the clear sleeps on, there as here. So
    // the pulse waits until both are seen waiting (SystemProcessInformation:
    // Waiting, UserRequest) or have exited, however long that takes on a
    // loaded machine; a span of the clock promises nothing (a 20 ms
    // delay here once left a new thread unstarted next to four busy
    // loops, and the pulse missed it). A failure prints the times
    // (`worker_times`).
    let mut snapshot = Snapshot { base: 0, size: 0 };
    for round in 0..8 {
        let (st, shared) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, false);
        c.eq(st, STATUS_SUCCESS)?;
        SHARED_EVENT.store(shared.0, Ordering::SeqCst);
        let mut threads = [Handle(0); 2];
        let mut tids = [0usize; 2];
        for (slot, t) in threads.iter_mut().enumerate() {
            RELEASED[slot].store(u32::MAX, Ordering::SeqCst);
            WAIT_BEGAN[slot].store(0, Ordering::SeqCst);
            WAIT_ENDED[slot].store(0, Ordering::SeqCst);
            let (st, h, tid) = create_thread(released, slot, false);
            c.eq(st, STATUS_SUCCESS)?;
            (*t, tids[slot]) = (h, tid);
        }
        let created = now_ms();
        let mut said = created;
        loop {
            let waiting = snapshot.user_waits(&tids);
            c.ok(waiting.is_ok(), waiting.err().unwrap_or(0) as i64)?;
            let exited = threads.iter().filter(|&&t| wait(t, poll) == STATUS_SUCCESS).count();
            if waiting.unwrap_or(0) + exited >= threads.len() {
                break;
            }
            if now_ms() - said >= 5_000 {
                said = now_ms();
                print("wait_test: round ");
                print_dec(round);
                print(": workers not yet waiting after ");
                print_dec(said - created);
                print(" ms\r\n");
            }
            delay(relative_ms(1));
        }
        let pulsed = now_ms();
        set_event(shared);
        clear_event(shared);
        c.eq(wait_multiple(&threads, WAIT_ALL, None), STATUS_SUCCESS)?;
        for (slot, released) in RELEASED.iter().enumerate() {
            let st = released.load(Ordering::SeqCst);
            if st != STATUS_SUCCESS {
                worker_times(round, slot, created, pulsed);
            }
            c.eq(st, STATUS_SUCCESS)?;
        }
        for t in threads {
            close(t);
        }
        close(shared);
    }

    // The system clock is after 2020-01-01 (132223104000000000).
    let (st, now) = system_time();
    c.eq(st, STATUS_SUCCESS)?;
    c.ok(now > 132_223_104_000_000_000, now >> 32)?;
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("wait_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// Says so when a 20 ms `what` took `took` ms, less than 20 by more than
/// a tick of `tick_ms`.
fn short_wait(what: &str, took: i64, tick_ms: i64) {
    if took + tick_ms < 20 {
        print("wait_test: 20 ms ");
        print(what);
        print(" took ");
        print_dec(took);
        print(" ms, timer tick ");
        print_dec(tick_ms);
        print(" ms\r\n");
    }
}

/// What a worker's failed wait took, in ms from its creation: when the
/// pulse came, when the worker's wait began and ended (a wait that began
/// after the pulse was not one the pulse could release).
fn worker_times(round: i64, slot: usize, created: i64, pulsed: i64) {
    print("wait_test: worker: round ");
    print_dec(round);
    print(" slot ");
    print_dec(slot as i64);
    print(": pulsed at ");
    print_dec(pulsed - created);
    print(" ms, its wait from ");
    print_dec(WAIT_BEGAN[slot].load(Ordering::SeqCst) - created);
    print(" to ");
    print_dec(WAIT_ENDED[slot].load(Ordering::SeqCst) - created);
    print(" ms\r\n");
}

/// `v` in decimal.
fn print_dec(v: i64) {
    let mut b = [0u8; 20];
    let mut n = v.unsigned_abs();
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if v < 0 {
        print("-");
    }
    print(core::str::from_utf8(&b[i..]).unwrap_or(""));
}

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
