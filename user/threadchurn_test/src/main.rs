//! Threads made and ended in a loop, many more than a machine could hold
//! at once: ROUNDS rounds of BATCH threads, each round started together
//! and joined before the next, every thread's exit code checked. On
//! Windows each thread's resources (its kernel stack, its TEB, and the
//! user stack it was created with, though NtCreateThread's caller
//! allocated it) are given back when it ends itself, so the loop runs to
//! its end however long it is; a system that kept something per ended
//! thread runs out of memory partway (on the web platform, each thread's
//! 1 MiB host stack: ARCHITECTURE "The web platform", threads).
//!
//! Each thread reports its TEB's StackLimit and DeallocationStack, both
//! the base of the 64 KiB stack `create_thread` allocated and named in
//! INITIAL_TEB; once it ended (NtTerminateThread on itself) that address
//! is free (NtQueryVirtualMemory: MEM_FREE) and freeing it again fails
//! with STATUS_MEMORY_NOT_ALLOCATED, as Windows 11 gives.
//! Prints `threadchurn_test: ok, N threads` or exits with the failing
//! check's number.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicUsize, Ordering};

use ntrt::*;

/// Threads at once, and rounds of them: 1600 threads in all, more than
/// the web platform's 1 GiB memory holds 1 MiB stacks for.
const BATCH: usize = 4;
const ROUNDS: usize = 400;

/// TEB's StackLimit (NT_TIB): INITIAL_TEB's StackLimit, the low end of
/// the stack `create_thread` allocated (all of it committed).
const TEB_STACK_LIMIT: usize = 0x10;
/// TEB's DeallocationStack: INITIAL_TEB's StackAllocationBase.
const TEB_DEALLOCATION_STACK: usize = 0x1478;
const STATUS_MEMORY_NOT_ALLOCATED: NtStatus = 0xc000_00a0;

static STACKS: [AtomicUsize; BATCH] = [const { AtomicUsize::new(0) }; BATCH];
static DEALLOCATION: [AtomicUsize; BATCH] = [const { AtomicUsize::new(0) }; BATCH];
static RAN: AtomicUsize = AtomicUsize::new(0);

extern "C" fn worker(n: usize) -> ! {
    STACKS[n % BATCH].store(teb_field(TEB_STACK_LIMIT), Ordering::SeqCst);
    DEALLOCATION[n % BATCH].store(teb_field(TEB_DEALLOCATION_STACK), Ordering::SeqCst);
    RAN.fetch_add(1, Ordering::SeqCst);
    exit_thread(0x7000 + n as u32)
}

struct Checks(u32);

impl Checks {
    fn ok(&mut self, cond: bool, round: usize, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("threadchurn_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" in round ");
        print_dec(round as u64);
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        print("\r\n");
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    for round in 0..ROUNDS {
        let mut handles = [Handle(0); BATCH];
        for (i, slot) in handles.iter_mut().enumerate() {
            let n = round * BATCH + i;
            let (st, h, _) = create_thread(worker, n, false);
            c.ok(st == STATUS_SUCCESS, round, st.into())?;
            *slot = h;
        }
        let st = wait_multiple(&handles, WAIT_ALL, None);
        c.ok(st == STATUS_SUCCESS, round, st.into())?;
        for (i, h) in handles.iter().enumerate() {
            let n = round * BATCH + i;
            let (st, exit, _, _) = thread_basic_info(*h);
            c.ok(st == STATUS_SUCCESS, round, st.into())?;
            c.ok(exit == 0x7000 + n as u32, round, exit.into())?;
            close(*h);
            // Its stack went with it: the address INITIAL_TEB named is
            // free, and freeing it fails.
            let stack = STACKS[i].swap(0, Ordering::SeqCst);
            let deallocation = DEALLOCATION[i].swap(0, Ordering::SeqCst);
            c.ok(stack != 0 && deallocation == stack, round, deallocation as u64)?;
            let (st, mbi) = query(stack);
            c.ok(st == STATUS_SUCCESS, round, st.into())?;
            c.ok(mbi.state == MEM_FREE, round, mbi.state.into())?;
            let (st, _, _) = free(stack, 0, MEM_RELEASE);
            c.ok(st == STATUS_MEMORY_NOT_ALLOCATED, round, st.into())?;
        }
        if (round + 1) % 100 == 0 {
            print("threadchurn_test: ");
            print_dec(((round + 1) * BATCH) as u64);
            print(" threads made and ended\r\n");
        }
    }
    let ran = RAN.load(Ordering::SeqCst);
    c.ok(ran == ROUNDS * BATCH, ROUNDS, ran as u64)?;
    Ok(())
}

fn print_dec(mut n: u64) {
    let mut b = [0u8; 20];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    write_file(stdout(), &b[i..]);
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("threadchurn_test: ok, ");
            print_dec((ROUNDS * BATCH) as u64);
            print(" threads\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);
