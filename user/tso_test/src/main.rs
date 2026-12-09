//! x86's memory ordering (total store order) as two threads on two
//! processors see it: the litmus patterns that TSO forbids from going
//! wrong, and the atomicity of LOCKed instructions. What an x86-64
//! emulator on a weaker machine (gala's x64 JIT on ARM64: ARCHITECTURE
//! "The x64 JIT on ARM64") must keep, since x64 programs rely on it
//! without saying so (a lock released by a plain store, a flag published
//! after its data, Dekker's mutual exclusion with MFENCE).
//!
//! The main thread runs on processor 0, a second thread on processor 1;
//! before each round they meet at a barrier, so their accesses overlap.
//! Every value written is the round's number, larger than any before, so
//! a load that returns less saw an older store.
//!
//! - Store buffering (SB): each thread stores to its own location, then
//!   loads the other's. Both loads returning the old values is allowed by
//!   TSO without a fence (a store can wait in the store buffer past a
//!   later load), and counted only, as evidence of whether the machine
//!   shows that reordering at all; it is forbidden with MFENCE between
//!   the two, with a LOCKed instruction between them, and with the store
//!   made by XCHG.
//! - Message passing (MP): one thread stores data, then a flag; the other
//!   waits for the flag, then loads the data, which must be the new one
//!   (TSO keeps stores in order and loads in order).
//! - Atomicity: both threads add to counters with LOCK XADD, LOCK INC,
//!   LOCK ADD, a LOCK CMPXCHG loop, a LOCK CMPXCHG16B loop (two halves)
//!   and a plain increment inside a lock taken by XCHG and released by a
//!   plain store; every sum must be exact.
//!
//! What a machine can show: the plain SB count is the evidence that it
//! reorders a store with a later load at all (natively, and in the ARM64
//! twins under QEMU's TCG on an x86 host, tens in 10000 rounds; a
//! translated MFENCE left out shows there as forbidden outcomes). MP's
//! reorderings (two stores or two loads out of order) cannot show where
//! the host is x86, which keeps them in order; on an ARM64 processor
//! they can. The atomicity checks need no reordering.
//!
//! Prints a line per pattern and `tso_test: ok`, or exits with the number
//! of failing checks.

#![no_std]
#![no_main]
// The patterns are x86's; elsewhere only `main` is used.
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use core::sync::atomic::{AtomicU32, Ordering};

use ntrt::*;

const THREAD_AFFINITY_MASK: u32 = 4;
/// Rounds of each litmus pattern.
const ROUNDS: u32 = 10_000;
/// Additions by each thread to each counter.
const ADDS: u64 = 10_000;

#[repr(C, align(64))]
struct Line(AtomicU32);

#[repr(C, align(64))]
struct Wide([u64; 2]);

#[allow(clippy::declare_interior_mutable_const)]
const LINE: Line = Line(AtomicU32::new(0));
/// The SB locations: thread t stores to `SB[t]` and loads `SB[1 - t]`.
static SB: [Line; 2] = [LINE; 2];
/// What LOCK OR targets between SB's store and load (one per thread).
static DUMMY: [Line; 2] = [LINE; 2];
static DATA: Line = LINE;
static FLAG: Line = LINE;
/// The barrier: the last generation each thread reached.
static ARRIVE: [Line; 2] = [LINE; 2];
/// The second thread's load in the current round.
static OTHER: Line = LINE;
static TWO: Line = LINE;
/// The counters: XADD, INC, ADD, CMPXCHG, the XCHG lock's and its lock.
static mut COUNTERS: [u64; 5] = [0; 5];
static mut LOCK: u64 = 0;
static mut PAIR: Wide = Wide([0; 2]);

/// The patterns, in the order both threads run them.
#[derive(Clone, Copy, PartialEq)]
enum Pattern {
    Plain,
    Mfence,
    Locked,
    Xchg,
    Mp,
}

const PATTERNS: [Pattern; 5] =
    [Pattern::Plain, Pattern::Mfence, Pattern::Locked, Pattern::Xchg, Pattern::Mp];

fn name(p: Pattern) -> &'static str {
    match p {
        Pattern::Plain => "sb",
        Pattern::Mfence => "sb+mfence",
        Pattern::Locked => "sb+lock",
        Pattern::Xchg => "sb+xchg",
        Pattern::Mp => "mp",
    }
}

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

/// Thread `me`'s side of round `v` of pattern `p`: the value it loaded.
#[cfg(target_arch = "x86_64")]
fn body(p: Pattern, me: usize, v: u32) -> u32 {
    use core::arch::asm;
    let mine = SB[me].0.as_ptr();
    let other = SB[1 - me].0.as_ptr();
    let r: u32;
    // SAFETY: the pointers are statics' cells; the instructions only load
    // and store them.
    unsafe {
        match p {
            Pattern::Plain => asm!(
                "mov dword ptr [{a}], {v:e}",
                "mov {r:e}, dword ptr [{b}]",
                a = in(reg) mine, b = in(reg) other, v = in(reg) v, r = out(reg) r,
                options(nostack),
            ),
            Pattern::Mfence => asm!(
                "mov dword ptr [{a}], {v:e}",
                "mfence",
                "mov {r:e}, dword ptr [{b}]",
                a = in(reg) mine, b = in(reg) other, v = in(reg) v, r = out(reg) r,
                options(nostack),
            ),
            Pattern::Locked => asm!(
                "mov dword ptr [{a}], {v:e}",
                "lock or dword ptr [{z}], 0",
                "mov {r:e}, dword ptr [{b}]",
                a = in(reg) mine, b = in(reg) other, z = in(reg) DUMMY[me].0.as_ptr(),
                v = in(reg) v, r = out(reg) r,
                options(nostack),
            ),
            Pattern::Xchg => asm!(
                "xchg dword ptr [{a}], {t:e}",
                "mov {r:e}, dword ptr [{b}]",
                a = in(reg) mine, b = in(reg) other, t = inout(reg) v => _, r = out(reg) r,
                options(nostack),
            ),
            Pattern::Mp if me == 0 => {
                asm!(
                    "mov dword ptr [{d}], {v:e}",
                    "mov dword ptr [{f}], {v:e}",
                    d = in(reg) DATA.0.as_ptr(), f = in(reg) FLAG.0.as_ptr(), v = in(reg) v,
                    options(nostack),
                );
                r = v;
            }
            Pattern::Mp => asm!(
                "2:",
                "pause",
                "mov {t:e}, dword ptr [{f}]",
                "cmp {t:e}, {v:e}",
                "jne 2b",
                "mov {r:e}, dword ptr [{d}]",
                d = in(reg) DATA.0.as_ptr(), f = in(reg) FLAG.0.as_ptr(), v = in(reg) v,
                t = out(reg) _, r = out(reg) r,
                options(nostack),
            ),
        }
    }
    r
}

/// Thread `me`'s additions to the counters.
#[cfg(target_arch = "x86_64")]
fn add(_me: usize) {
    use core::arch::asm;
    let c = &raw mut COUNTERS as *mut u64;
    let lock = &raw mut LOCK;
    let pair = &raw mut PAIR as *mut u64;
    for _ in 0..ADDS {
        // SAFETY: the pointers are the statics'; every access to them by
        // both threads is LOCKed or inside the lock.
        unsafe {
            asm!(
                "mov {t}, 1",
                "lock xadd qword ptr [{c}], {t}",
                "lock inc qword ptr [{c} + 8]",
                "lock add qword ptr [{c} + 16], {one}",
                // CMPXCHG: load, add, retry until no other store came between.
                "mov rax, qword ptr [{c} + 24]",
                "2:",
                "lea {t}, [rax + 1]",
                "lock cmpxchg qword ptr [{c} + 24], {t}",
                "jne 2b",
                // The lock: XCHG until it was free, a plain increment, a
                // plain store to release it.
                "3:",
                "mov {t}, 1",
                "xchg qword ptr [{l}], {t}",
                "test {t}, {t}",
                "jz 4f",
                "pause",
                "jmp 3b",
                "4:",
                "mov {t}, qword ptr [{c} + 32]",
                "add {t}, 1",
                "mov qword ptr [{c} + 32], {t}",
                "mov qword ptr [{l}], 0",
                c = in(reg) c, l = in(reg) lock, one = in(reg) 1u64, t = out(reg) _,
                out("rax") _,
                options(nostack),
            );
            // CMPXCHG16B: both halves one more.
            asm!(
                "mov rax, qword ptr [{p}]",
                "mov rdx, qword ptr [{p} + 8]",
                "2:",
                "lea {b}, [rax + 1]",
                "lea rcx, [rdx + 1]",
                // rbx is LLVM's: swapped in around the instruction (XCHG
                // of two registers leaves the flags).
                "xchg {b}, rbx",
                "lock cmpxchg16b xmmword ptr [{p}]",
                "xchg {b}, rbx",
                "jne 2b",
                p = in(reg) pair, b = out(reg) _, out("rax") _, out("rdx") _, out("rcx") _,
                options(nostack),
            );
        }
    }
}

/// The patterns and the counters, as thread `me`. Returns the number of
/// failing checks (counted by thread 0 only).
#[cfg(target_arch = "x86_64")]
fn run(me: usize) -> u32 {
    let mut failures = 0;
    let mut g = 0;
    let mut v = 0;
    for p in PATTERNS {
        let mut seen = 0u32;
        let mut wrong = 0u32;
        for _ in 0..ROUNDS {
            v += 1;
            g += 1;
            barrier(me, g);
            let r = body(p, me, v);
            if me == 1 {
                OTHER.0.store(r, Ordering::Relaxed);
            }
            g += 1;
            barrier(me, g);
            if me == 0 {
                let other = OTHER.0.load(Ordering::Relaxed);
                let stale = match p {
                    Pattern::Mp => other < v,
                    _ => r < v && other < v,
                };
                if stale {
                    if p == Pattern::Plain {
                        seen += 1;
                    } else {
                        wrong += 1;
                    }
                }
            }
        }
        if me == 0 {
            print("tso_test: ");
            print(name(p));
            if p == Pattern::Plain {
                print(": both loads old (allowed) ");
                decimal(seen as u64);
            } else {
                print(": forbidden outcome ");
                decimal(wrong as u64);
            }
            print(" of ");
            decimal(ROUNDS as u64);
            print("\r\n");
            if wrong != 0 {
                failures += 1;
            }
        }
    }
    g += 1;
    barrier(me, g);
    add(me);
    g += 1;
    barrier(me, g);
    if me == 0 {
        let want = 2 * ADDS;
        let names = ["lock xadd", "lock inc", "lock add", "lock cmpxchg", "xchg lock"];
        // SAFETY: the other thread has finished adding (the barrier).
        let counters = unsafe { (&raw const COUNTERS).read() };
        // SAFETY: as above.
        let pair = unsafe { (&raw const PAIR).read().0 };
        let all = counters
            .iter()
            .copied()
            .zip(names)
            .chain([(pair[0], "lock cmpxchg16b low"), (pair[1], "lock cmpxchg16b high")]);
        for (got, what) in all {
            if got != want {
                print("tso_test: ");
                print(what);
                print(": sum ");
                decimal(got);
                print(" want ");
                decimal(want);
                print("\r\n");
                failures += 1;
            }
        }
    }
    failures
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
        print("tso_test: NtQuerySystemInformation failed\r\n");
        return 1;
    }
    if b[56] >= 2 {
        TWO.0.store(1, Ordering::Relaxed);
        if pin(0) != STATUS_SUCCESS {
            print("tso_test: pinning failed\r\n");
            return 1;
        }
    } else {
        print("tso_test: one processor: the litmus patterns cannot overlap\r\n");
    }
    let (s, thread, _) = create_thread(second, 0, false);
    if s != STATUS_SUCCESS {
        print("tso_test: NtCreateThread failed\r\n");
        return 1;
    }
    let failures = run(0);
    if wait(thread, Some(-100_000_000)) != STATUS_SUCCESS {
        print("tso_test: the second thread did not end\r\n");
        return failures + 1;
    }
    close(thread);
    if failures == 0 {
        print("tso_test: ok\r\n");
    }
    failures
}

/// The patterns are x86's: on ARM64 the program only says so.
#[cfg(not(target_arch = "x86_64"))]
fn main() -> u32 {
    print("tso_test: x86 litmus patterns, nothing to run natively here\r\n");
    print("tso_test: ok\r\n");
    0
}

entry!(main);
