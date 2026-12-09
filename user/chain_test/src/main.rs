//! Integer work whose control flow is what a translating emulator chains
//! (gala's x64 JIT on ARM64, ARCHITECTURE "The x64 JIT on ARM64": direct
//! branches patched block to block, indirect ones through a lookup
//! table), with results that are those of the processor (each a known
//! value or two computations that must agree), and a thread that never
//! leaves such a loop on its own:
//!
//! 1. Recursion: fib(22) (calls and returns: every return an indirect
//!    branch).
//! 2. A sieve of the primes below 200,000 (17,984 of them): loops.
//! 3. CRC-32 of "123456789" (0xcbf43926) bit by bit, then of 16 KiB bit
//!    by bit and through a table, which must agree.
//! 4. A bytecode interpreter whose dispatch is a `match` (a jump table:
//!    an indirect jump per operation) summing i*i for i below 2,000.
//! 5. Calls through a table of function pointers (indirect calls),
//!    against the same operations by a `match`.
//! 6. A thread spinning in a loop with no system call, terminated from
//!    another thread: NtTerminateThread must reach it and the wait for it
//!    end (an emulator that keeps a thread in its translated code must
//!    still let the kernel in).
//!
//! Prints `chain_test: work took N ms` (1-5, for comparing runs) and
//! `chain_test: ok`, or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::hint::black_box;
use core::sync::atomic::{AtomicU64, Ordering};

use ntrt::*;

struct Checks(u32);

impl Checks {
    fn eq(&mut self, what: &str, got: u64, want: u64) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        print("chain_test: ");
        print(what);
        print(": got ");
        print_dec(got);
        print(" want ");
        print_dec(want);
        print("\r\n");
        Err(self.0)
    }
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
    print(core::str::from_utf8(&b[i..]).unwrap_or("?"));
}

#[inline(never)]
fn fib(n: u64) -> u64 {
    if n < 2 { n } else { fib(black_box(n - 1)) + fib(black_box(n - 2)) }
}

/// The primes below `N`, counted with a sieve.
fn sieve() -> u64 {
    const N: usize = 200_000;
    let (s, base, _) = allocate(0, N, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if s != STATUS_SUCCESS {
        return 0;
    }
    // SAFETY: `N` committed bytes, zeroed, this function's alone.
    let composite = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, N) };
    let mut count = 0;
    for i in 2..N {
        if composite[i] != 0 {
            continue;
        }
        count += 1;
        let mut j = i * i;
        while j < N {
            composite[j] = 1;
            j += i;
        }
    }
    free(base, 0, MEM_RELEASE);
    count
}

const CRC_POLY: u32 = 0xedb8_8320;

fn crc_bitwise(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { crc >> 1 ^ CRC_POLY } else { crc >> 1 };
        }
    }
    !crc
}

fn crc_table(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { c >> 1 ^ CRC_POLY } else { c >> 1 };
        }
        *t = c;
    }
    let mut crc = !0u32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ crc >> 8;
    }
    !crc
}

/// A stack machine's operations.
#[derive(Clone, Copy)]
enum Op {
    Push(u64),
    /// Pushes local `n`.
    Load(u8),
    /// Pops into local `n`.
    Store(u8),
    Add,
    Sub,
    Mul,
    Dup,
    /// Jumps to `n` if the popped value is not 0.
    Jnz(u16),
    Halt,
}

/// sum of i*i for i below `n`, as bytecode: locals 0 = i, 1 = sum.
fn bytecode(n: u64) -> u64 {
    use Op::*;
    let program = [
        Push(0),
        Store(0),
        Push(0),
        Store(1),
        // 4: sum += i * i
        Load(0),
        Dup,
        Mul,
        Load(1),
        Add,
        Store(1),
        // i += 1
        Load(0),
        Push(1),
        Add,
        Dup,
        Store(0),
        // loop while i != n
        Push(n),
        Sub,
        Jnz(4),
        Load(1),
        Halt,
    ];
    let program = black_box(&program);
    let mut stack = [0u64; 16];
    let mut sp = 0;
    let mut locals = [0u64; 4];
    let mut pc = 0;
    loop {
        let op = program[pc];
        pc += 1;
        match op {
            Push(v) => {
                stack[sp] = v;
                sp += 1;
            }
            Load(l) => {
                stack[sp] = locals[usize::from(l)];
                sp += 1;
            }
            Store(l) => {
                sp -= 1;
                locals[usize::from(l)] = stack[sp];
            }
            Add => {
                sp -= 1;
                stack[sp - 1] = stack[sp - 1].wrapping_add(stack[sp]);
            }
            Sub => {
                sp -= 1;
                stack[sp - 1] = stack[sp - 1].wrapping_sub(stack[sp]);
            }
            Mul => {
                sp -= 1;
                stack[sp - 1] = stack[sp - 1].wrapping_mul(stack[sp]);
            }
            Dup => {
                stack[sp] = stack[sp - 1];
                sp += 1;
            }
            Jnz(to) => {
                sp -= 1;
                if stack[sp] != 0 {
                    pc = usize::from(to);
                }
            }
            Halt => return stack[sp - 1],
        }
    }
}

#[inline(never)]
fn op0(x: u64) -> u64 {
    x.wrapping_add(0x9e37_79b9)
}
#[inline(never)]
fn op1(x: u64) -> u64 {
    x ^ x >> 7
}
#[inline(never)]
fn op2(x: u64) -> u64 {
    x.wrapping_mul(5).wrapping_add(1)
}
#[inline(never)]
fn op3(x: u64) -> u64 {
    x.rotate_left(13)
}
#[inline(never)]
fn op4(x: u64) -> u64 {
    x.wrapping_sub(x >> 3)
}
#[inline(never)]
fn op5(x: u64) -> u64 {
    !x
}
#[inline(never)]
fn op6(x: u64) -> u64 {
    x ^ 0x5555_aaaa_5555_aaaa
}
#[inline(never)]
fn op7(x: u64) -> u64 {
    x.wrapping_add(x << 2)
}

fn by_pointers(rounds: u64) -> u64 {
    let ops: [fn(u64) -> u64; 8] = [op0, op1, op2, op3, op4, op5, op6, op7];
    let ops = black_box(ops);
    let mut x = 1;
    for i in 0..rounds {
        x = ops[(i ^ i >> 3) as usize & 7](x);
    }
    x
}

fn by_match(rounds: u64) -> u64 {
    let mut x: u64 = 1;
    for i in 0..black_box(rounds) {
        x = match (i ^ i >> 3) & 7 {
            0 => x.wrapping_add(0x9e37_79b9),
            1 => x ^ x >> 7,
            2 => x.wrapping_mul(5).wrapping_add(1),
            3 => x.rotate_left(13),
            4 => x.wrapping_sub(x >> 3),
            5 => !x,
            6 => x ^ 0x5555_aaaa_5555_aaaa,
            _ => x.wrapping_add(x << 2),
        };
    }
    x
}

fn work(c: &mut Checks) -> Result<(), u32> {
    c.eq("fib(22)", fib(black_box(22)), 17_711)?;
    c.eq("primes below 200000", sieve(), 17_984)?;
    c.eq("crc32 of 123456789", crc_bitwise(black_box(b"123456789")).into(), 0xcbf4_3926)?;
    let (s, base, _) = allocate(0, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    c.eq("allocate", s.into(), STATUS_SUCCESS.into())?;
    // SAFETY: 16 KiB committed, this function's alone.
    let data = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, 0x4000) };
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    c.eq("crc32 bit by bit and by table", crc_bitwise(data).into(), crc_table(data).into())?;
    free(base, 0, MEM_RELEASE);
    let n = 2000;
    c.eq("bytecode sum of squares", bytecode(black_box(n)), (n - 1) * n * (2 * n - 1) / 6)?;
    c.eq("calls through pointers", by_pointers(black_box(20_000)), by_match(20_000))
}

static SPUN: AtomicU64 = AtomicU64::new(0);

/// Spins for ever, no system call, storing its progress.
extern "C" fn spinner(_: usize) -> ! {
    let mut x: u64 = 1;
    loop {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        SPUN.store(x | 1, Ordering::Relaxed);
    }
}

const SPINNER_EXIT: NtStatus = 0x1234;

fn terminate_spinner(c: &mut Checks) -> Result<(), u32> {
    let (s, h, _) = create_thread(spinner, 0, false);
    c.eq("create the spinner", s.into(), STATUS_SUCCESS.into())?;
    // Until it runs (10 ms steps, 10 s at most), then 50 ms more in its
    // loop.
    let mut tries = 0;
    while SPUN.load(Ordering::Relaxed) == 0 && tries < 1000 {
        delay(-100_000);
        tries += 1;
    }
    c.eq("the spinner runs", u64::from(SPUN.load(Ordering::Relaxed) != 0), 1)?;
    delay(-500_000);
    c.eq("terminate it", terminate_thread(h, SPINNER_EXIT).into(), STATUS_SUCCESS.into())?;
    // 10 s: a thread that keeps running never ends.
    c.eq("wait for its end", wait(h, Some(-100_000_000)).into(), STATUS_SUCCESS.into())?;
    let (s, exit, _, _) = thread_basic_info(h);
    c.eq("its exit status", u64::from(s) << 32 | u64::from(exit), SPINNER_EXIT.into())?;
    close(h);
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let started = now_ms();
    work(&mut c)?;
    print("chain_test: work took ");
    print_dec((now_ms() - started) as u64);
    print(" ms\r\n");
    terminate_spinner(&mut c)
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("chain_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);
