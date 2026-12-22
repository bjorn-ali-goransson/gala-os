//! More threads than processors, as on real Windows: 2N + 1 threads (N
//! the processors SystemBasicInformation reports, at most 32 of them
//! counted) meet at a shared barrier three times, spinning on it without
//! any system call. Fewer processors than threads, so only preemption
//! lets every one of them arrive each time: a thread that spins keeps
//! its processor until the scheduler takes it away. Each records the
//! processor it runs on (RDTSCP's IA32_TSC_AUX), which must be below N.
//! The main thread waits for them (each must end with status 0: a thread
//! that gave up on the barrier ends with 1).
//!
//! Prints `cpus_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ntrt::*;

/// Barrier meetings each thread makes.
const ROUNDS: u32 = 3;
/// Processors counted (the threads are 2N + 1 of them).
const MAX_CPUS: u32 = 32;
/// How long a thread spins on the barrier at most (a bound against a
/// hang only: arriving takes the scheduler's quanta, not this).
const GIVE_UP_SECONDS: i64 = 120;
/// Spins between two looks at the clock (a system call: rare, so that
/// the threads arrive by preemption, not by a system call's return).
const SPINS_PER_LOOK: u32 = 1 << 24;

/// The barrier: threads arrived in this meeting, and its generation.
static ARRIVED: AtomicU32 = AtomicU32::new(0);
static GENERATION: AtomicU32 = AtomicU32::new(0);
/// The threads meeting, and when to give up (performance counter).
static THREADS: AtomicU32 = AtomicU32::new(0);
static GIVE_UP: AtomicU64 = AtomicU64::new(0);
/// The processors seen (a mask of those below 64) and the highest.
static SEEN: AtomicU64 = AtomicU64::new(0);
static HIGHEST: AtomicU32 = AtomicU32::new(0);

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

fn note_processor() {
    let cpu = processor();
    HIGHEST.fetch_max(cpu, Ordering::Relaxed);
    if cpu < 64 {
        SEEN.fetch_or(1 << cpu, Ordering::Relaxed);
    }
}

fn past(deadline: i64) -> bool {
    performance_counter().0 > deadline
}

/// Meets the other threads: false if it gave up waiting for them.
fn meet() -> bool {
    let total = THREADS.load(Ordering::Relaxed);
    let generation = GENERATION.load(Ordering::Acquire);
    if ARRIVED.fetch_add(1, Ordering::AcqRel) + 1 == total {
        ARRIVED.store(0, Ordering::Relaxed);
        GENERATION.store(generation + 1, Ordering::Release);
        return true;
    }
    let give_up = GIVE_UP.load(Ordering::Relaxed) as i64;
    let mut spins = 0u32;
    while GENERATION.load(Ordering::Acquire) == generation {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(SPINS_PER_LOOK) && past(give_up) {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

extern "C" fn spinner(_: usize) -> ! {
    for _ in 0..ROUNDS {
        note_processor();
        if !meet() {
            exit_thread(1);
        }
    }
    note_processor();
    exit_thread(STATUS_SUCCESS)
}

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
        print("cpus_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        print("\r\n");
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let ok = u64::from(STATUS_SUCCESS);

    let mut b = [0u8; 64];
    c.eq(query_system(0, &mut b).0.into(), ok)?;
    let cpus = u32::from(b[56]);
    c.ok(cpus >= 1, cpus.into())?;
    let n = cpus.min(MAX_CPUS);
    let threads = 2 * n + 1;
    THREADS.store(threads, Ordering::Relaxed);
    let (now, freq) = performance_counter();
    GIVE_UP.store((now + GIVE_UP_SECONDS * freq) as u64, Ordering::Relaxed);

    let mut handles = [Handle(0); (2 * MAX_CPUS + 1) as usize];
    for h in handles.iter_mut().take(threads as usize) {
        let (s, t, _) = create_thread(spinner, 0, false);
        c.eq(s.into(), ok)?;
        *h = t;
    }
    // Each ends having met the others ROUNDS times.
    for &h in handles.iter().take(threads as usize) {
        c.eq(wait(h, Some(-(GIVE_UP_SECONDS + 10) * 10_000_000)).into(), ok)?;
        let (s, code, _, _) = thread_basic_info(h);
        c.eq(s.into(), ok)?;
        c.eq(code.into(), ok)?;
        close(h);
    }
    // Every processor a thread ran on is one of the N.
    c.ok(HIGHEST.load(Ordering::Relaxed) < cpus, HIGHEST.load(Ordering::Relaxed).into())?;
    let mut line = *b"cpus_test: 00000000 threads met 00000000 times on 00000000 processors\r\n";
    line[11..19].copy_from_slice(&hex32(threads));
    line[32..40].copy_from_slice(&hex32(ROUNDS));
    line[50..58].copy_from_slice(&hex32(SEEN.load(Ordering::Relaxed).count_ones()));
    write_file(stdout(), &line);
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("cpus_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);
