//! LOCK CMPXCHG16B against the other accesses to its 16 bytes, as two
//! threads on two processors see it. The SDM (Vol. 3A 9.1.2.2, "Software
//! Controlled Bus Locking") makes a LOCKed instruction atomic with respect
//! to every other memory access, whatever its width, and CMPXCHG16B
//! compares and writes its 16 bytes as one operation; so on real Windows
//! (any x86-64 processor, which Windows 11 requires to have CMPXCHG16B):
//!
//! - Mixed widths: one thread adds one to both halves of a pair with a
//!   CMPXCHG16B loop while the other adds one to the low half with LOCK
//!   XADD and to the high half with LOCK INC; both sums are exact.
//! - Plain stores: one thread adds one to the low half of another pair
//!   with a CMPXCHG16B loop, carrying the high half over as it read it,
//!   while the other stores 1, 2, 3, ... into the high half with plain
//!   MOVs and reads it back after each: it never reads back less than it
//!   stored (a CMPXCHG16B whose read came before the store compares
//!   unequal and writes nothing), the high half ends with the last store
//!   and the low half's sum is exact.
//!
//! Each thread makes at least `OPS` operations and goes on until the
//! other has made its `OPS` too, so the two overlap however different
//! their speeds (an emulator may run one thread's instructions much
//! faster than the other's); the sums want what both counted.
//!
//! An emulator that makes a 16-byte compare-and-exchange out of a lock of
//! its own and two 8-byte accesses (the x86-64 interpreter did) loses the
//! other thread's updates that land between its read and its write.
//! The expected results are the SDM's; the program was not run on
//! Windows.
//!
//! Prints a line per check and `cas16_test: ok`, or exits with the
//! number of failing checks.

#![no_std]
#![no_main]
// The instructions are x86's; elsewhere only `main` is used.
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ntrt::*;

const THREAD_AFFINITY_MASK: u32 = 4;
/// Operations by each thread in each check.
const OPS: u64 = 100_000;

#[repr(C, align(64))]
struct Line(AtomicU32);

#[repr(C, align(64))]
struct Wide([u64; 2]);

#[allow(clippy::declare_interior_mutable_const)]
const LINE: Line = Line(AtomicU32::new(0));
/// The barrier: the last generation each thread reached.
static ARRIVE: [Line; 2] = [LINE; 2];
static TWO: Line = LINE;
/// Mixed widths' pair, and plain stores' pair.
static mut MIXED: Wide = Wide([0; 2]);
static mut STORED: Wide = Wide([0; 2]);
/// Plain stores: how often the second thread read back less than it
/// stored.
static LOST: Line = LINE;
/// Operations each thread made in the current check, and whether it has
/// made `OPS` of them.
static MADE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static DONE: [Line; 2] = [LINE; 2];

fn pin(cpu: usize) -> NtStatus {
    set_thread(CURRENT_THREAD, THREAD_AFFINITY_MASK, &(1u64 << cpu).to_le_bytes())
}

/// Meets the other thread at generation `g`.
fn barrier(me: usize, g: u32) {
    ARRIVE[me].0.store(g, Ordering::Release);
    let mut spins = 0u32;
    while ARRIVE[1 - me].0.load(Ordering::Acquire) < g {
        core::hint::spin_loop();
        spins += 1;
        // One processor: let the other thread run.
        if spins.is_multiple_of(1024) && TWO.0.load(Ordering::Relaxed) == 0 {
            yield_execution();
        }
    }
}

/// CMPXCHG16B until it took: `pair`'s low half plus one, its high half
/// plus `high` (what it read, carried over, when 0).
#[cfg(target_arch = "x86_64")]
fn cas16_add(pair: *mut u64, high: u64) {
    use core::arch::asm;
    // SAFETY: `pair` is one of the statics, 16-byte aligned; every other
    // access to it is LOCKed or a plain aligned store, as each check says.
    unsafe {
        asm!(
            "mov rax, qword ptr [{p}]",
            "mov rdx, qword ptr [{p} + 8]",
            "2:",
            "lea {b}, [rax + 1]",
            "lea rcx, [rdx + {h}]",
            // rbx is LLVM's: swapped in around the instruction (XCHG of
            // two registers leaves the flags).
            "xchg {b}, rbx",
            "lock cmpxchg16b xmmword ptr [{p}]",
            "xchg {b}, rbx",
            "jne 2b",
            p = in(reg) pair, h = in(reg) high, b = out(reg) _,
            out("rax") _, out("rdx") _, out("rcx") _,
            options(nostack),
        );
    }
}

/// Runs `op` (given its 1-based count) as thread `me` at least `OPS`
/// times and until the other thread has made its `OPS` (`check`, which
/// tells them apart, starts with DONE clear); returns how many it ran.
fn overlapping(me: usize, check: u32, mut op: impl FnMut(u64)) -> u64 {
    let mut n = 0;
    loop {
        n += 1;
        op(n);
        if n == OPS {
            DONE[me].0.store(check, Ordering::Release);
        }
        if n >= OPS && DONE[1 - me].0.load(Ordering::Acquire) == check {
            break;
        }
        // One processor: let the other thread make its share.
        if n >= OPS && TWO.0.load(Ordering::Relaxed) == 0 && n.is_multiple_of(1024) {
            yield_execution();
        }
    }
    MADE[me].store(n, Ordering::Relaxed);
    n
}

/// Mixed widths, as thread `me`.
#[cfg(target_arch = "x86_64")]
fn mixed(me: usize) {
    use core::arch::asm;
    let pair = &raw mut MIXED as *mut u64;
    overlapping(me, 1, |_| {
        if me == 0 {
            cas16_add(pair, 1);
        } else {
            // SAFETY: as in `cas16_add`.
            unsafe {
                asm!(
                    "mov {t}, 1",
                    "lock xadd qword ptr [{p}], {t}",
                    "lock inc qword ptr [{p} + 8]",
                    p = in(reg) pair, t = out(reg) _,
                    options(nostack),
                );
            }
        }
    });
}

/// Plain stores, as thread `me`.
#[cfg(target_arch = "x86_64")]
fn stores(me: usize) {
    use core::arch::asm;
    let pair = &raw mut STORED as *mut u64;
    let mut lost = 0;
    overlapping(me, 2, |v| {
        if me == 0 {
            cas16_add(pair, 0);
        } else {
            let back: u64;
            // SAFETY: as in `cas16_add`.
            unsafe {
                asm!(
                    "mov qword ptr [{p} + 8], {v}",
                    "mov {r}, qword ptr [{p} + 8]",
                    p = in(reg) pair, v = in(reg) v, r = out(reg) back,
                    options(nostack),
                );
            }
            if back < v {
                lost += 1;
            }
        }
    });
    if me == 1 {
        LOST.0.store(lost, Ordering::Relaxed);
    }
}

fn decimal(mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    write_file(stdout(), &buf[i..]);
}

/// One line of the report: `what`, `got` and `want`; whether they agree.
fn check(what: &str, got: u64, want: u64) -> bool {
    print("cas16_test: ");
    print(what);
    print(" ");
    decimal(got);
    print(if got == want { " (want " } else { " FAILED (want " });
    decimal(want);
    print(")\r\n");
    got == want
}

/// Both checks, as thread `me`. Returns the number of failing checks
/// (counted by thread 0 only).
#[cfg(target_arch = "x86_64")]
fn run(me: usize) -> u32 {
    let made = || [MADE[0].load(Ordering::Relaxed), MADE[1].load(Ordering::Relaxed)];
    barrier(me, 1);
    mixed(me);
    barrier(me, 2);
    let in_mixed = made();
    stores(me);
    barrier(me, 3);
    if me != 0 {
        return 0;
    }
    let in_stores = made();
    // SAFETY: the other thread has finished (the barrier).
    let mixed = unsafe { (&raw const MIXED).read().0 };
    // SAFETY: as above.
    let stored = unsafe { (&raw const STORED).read().0 };
    let both = in_mixed[0] + in_mixed[1];
    let results = [
        check("mixed widths: low half (cmpxchg16b, lock xadd)", mixed[0], both),
        check("mixed widths: high half (cmpxchg16b, lock inc)", mixed[1], both),
        check("plain stores: low half (cmpxchg16b)", stored[0], in_stores[0]),
        check("plain stores: high half (the last store)", stored[1], in_stores[1]),
        check("plain stores: read back less than stored", LOST.0.load(Ordering::Relaxed).into(), 0),
    ];
    results.iter().filter(|ok| !**ok).count() as u32
}

#[cfg(target_arch = "x86_64")]
extern "C" fn second(_: usize) -> ! {
    if TWO.0.load(Ordering::Relaxed) != 0 {
        let _ = pin(1);
    }
    run(1);
    exit_thread(STATUS_SUCCESS)
}

#[cfg(target_arch = "x86_64")]
fn main() -> u32 {
    let mut b = [0u8; 64];
    if query_system(0, &mut b).0 != STATUS_SUCCESS {
        print("cas16_test: NtQuerySystemInformation failed\r\n");
        return 1;
    }
    if b[56] >= 2 {
        TWO.0.store(1, Ordering::Relaxed);
        if pin(0) != STATUS_SUCCESS {
            print("cas16_test: pinning failed\r\n");
            return 1;
        }
    } else {
        print("cas16_test: one processor: the threads cannot overlap\r\n");
    }
    let (s, thread, _) = create_thread(second, 0, false);
    if s != STATUS_SUCCESS {
        print("cas16_test: NtCreateThread failed\r\n");
        return 1;
    }
    let failures = run(0);
    if wait(thread, Some(-100_000_000)) != STATUS_SUCCESS {
        print("cas16_test: the second thread did not end\r\n");
        return failures + 1;
    }
    close(thread);
    if failures == 0 {
        print("cas16_test: ok\r\n");
    }
    failures
}

/// The instructions are x86's: on ARM64 the program only says so.
#[cfg(not(target_arch = "x86_64"))]
fn main() -> u32 {
    print("cas16_test: x86 instructions, nothing to run natively here\r\n");
    print("cas16_test: ok\r\n");
    0
}

entry!(main);
