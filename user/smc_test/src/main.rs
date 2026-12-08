//! Code that changes under a program, with results expected to match
//! real x86-64 Windows, where instruction fetch always sees the last
//! store (the SDM's self-modifying and cross-modifying code): what an
//! emulator that caches translations of code (gala's x64 JIT on ARM64,
//! ARCHITECTURE "The x64 JIT on ARM64") must notice, each case run often
//! enough that the code is translated before it changes.
//!
//! 1. Patch and run on one thread: a function's immediate rewritten
//!    between calls; a loop's body rewritten; a function that stores into
//!    its own next instruction (the store and the instruction it changes
//!    in one straight line of code); a direct call from one page into
//!    another whose code is rewritten (an emulator that links the two
//!    translations must undo the link).
//! 2. Across threads: a worker calls a function after the main thread
//!    rewrote it and woke it, NtFlushInstructionCache in between every
//!    other round.
//! 3. VirtualProtect (NtProtectVirtualMemory) toggles: RX code made RW,
//!    rewritten, made RX again (a W^X JIT's cycle), the old protections
//!    as Windows reports them.
//! 4. Memory freed and allocated again at the same address with other
//!    code; a section view unmapped and another section (then the first
//!    again) mapped at the same base.
//! 5. A section mapped twice, written through its RW view and run through
//!    its RX view, NtFlushInstructionCache on the RX range after each
//!    write (the double mapping a W^X JIT uses; Windows needs no flush on
//!    x86-64, gala's JIT does: a named limit).
//!
//! x64 only (the bytes are x86-64 code): on another machine it prints
//! `smc_test: skipped (x64 code)`. Prints `smc_test: ok` or exits with the
//! number of the failing check.

#![no_std]
#![no_main]

use ntrt::*;

#[cfg(target_arch = "x86_64")]
mod x64 {
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use ntrt::*;

    const PAGE: usize = 0x1000;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    /// Rounds of each case: enough that a translation exists before the
    /// code changes, and that a page written again and again is seen.
    const ROUNDS: u32 = 200;

    pub struct Checks(pub u32);

    impl Checks {
        #[track_caller]
        pub fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
            self.0 += 1;
            if got == want {
                return Ok(());
            }
            print("smc_test: check ");
            write_file(stdout(), &hex32(self.0));
            print(" got ");
            write_file(stdout(), &hex32((got >> 32) as u32));
            write_file(stdout(), &hex32(got as u32));
            print(" want ");
            write_file(stdout(), &hex32((want >> 32) as u32));
            write_file(stdout(), &hex32(want as u32));
            check_line(core::panic::Location::caller().line());
            print("\r\n");
            Err(self.0)
        }

        #[track_caller]
        pub fn ok(&mut self, s: NtStatus) -> Result<(), u32> {
            self.eq(u64::from(s), u64::from(STATUS_SUCCESS))
        }
    }

    /// ` (line L)`: the failing check's source line.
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

    fn put(at: usize, bytes: &[u8]) {
        for (k, b) in bytes.iter().enumerate() {
            // SAFETY: inside a writable page the case allocated or mapped.
            unsafe { ((at + k) as *mut u8).write_volatile(*b) };
        }
    }

    /// Calls the code at `at` as `fn(rcx) -> eax`.
    fn call(at: usize, arg: u64) -> u32 {
        // SAFETY: `at` holds a function the case wrote (Win64 ABI: the
        // argument in rcx, the result in eax, nothing else touched).
        let f: extern "C" fn(u64) -> u32 = unsafe { core::mem::transmute(at) };
        f(arg)
    }

    /// `mov eax, imm32; ret`.
    fn returns(at: usize, imm: u32) {
        let mut b = [0xb8, 0, 0, 0, 0, 0xc3];
        b[1..5].copy_from_slice(&imm.to_le_bytes());
        put(at, &b);
    }

    /// `xor eax, eax; mov ecx, 100; L: add eax, imm8; dec ecx; jnz L;
    /// ret`: 100 times `imm8` (below 0x80).
    fn summing(at: usize, imm8: u8) {
        put(at, &[0x31, 0xc0, 0xb9, 100, 0, 0, 0, 0x83, 0xc0, imm8, 0xff, 0xc9, 0x75, 0xf9, 0xc3]);
    }

    /// `mov [rip+1], cl; mov eax, 0; ret`: stores its argument's low byte
    /// into the immediate of the instruction after the store.
    fn self_storing(at: usize) {
        put(at, &[0x88, 0x0d, 1, 0, 0, 0, 0xb8, 0, 0, 0, 0, 0xc3]);
    }

    fn value(round: u32) -> u32 {
        0x5a00_0000 | round << 4 | 7
    }

    pub fn same_thread(c: &mut Checks) -> Result<(), u32> {
        let (s, base, _) = allocate(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        // An immediate rewritten between calls.
        for round in 0..ROUNDS {
            returns(base, value(round));
            for _ in 0..3 {
                c.eq(call(base, 0).into(), value(round).into())?;
            }
        }
        // A loop's body rewritten.
        let f = base + 0x100;
        for round in 0..ROUNDS {
            let imm = (round % 0x7f + 1) as u8;
            summing(f, imm);
            c.eq(call(f, 0).into(), 100 * u64::from(imm))?;
            c.eq(call(f, 0).into(), 100 * u64::from(imm))?;
        }
        // A store into the next instruction.
        let g = base + 0x200;
        self_storing(g);
        for round in 0..ROUNDS {
            let k = u64::from(round * 7 % 251);
            c.eq(call(g, k).into(), k)?;
        }
        c.ok(free(base, 0, MEM_RELEASE).0)?;
        // A direct call into code on another page, the callee rewritten
        // and the caller not: the caller must reach the new callee.
        let (s, two, _) = allocate(0, 2 * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        let (caller, callee) = (two, two + PAGE);
        let rel = (callee - (caller + 5)) as u32;
        let mut stub = [0xe8, 0, 0, 0, 0, 0xc3];
        stub[1..5].copy_from_slice(&rel.to_le_bytes());
        put(caller, &stub);
        for round in 0..ROUNDS {
            returns(callee, value(round));
            for _ in 0..3 {
                c.eq(call(caller, 0).into(), value(round).into())?;
            }
        }
        c.ok(free(two, 0, MEM_RELEASE).0)
    }

    static CODE: AtomicUsize = AtomicUsize::new(0);
    static RESULT: AtomicU32 = AtomicU32::new(0);
    static GO: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicUsize = AtomicUsize::new(0);

    /// Waits for GO, calls the function (CODE 0: ends), reports it.
    extern "C" fn worker(_: usize) -> ! {
        loop {
            wait(Handle(GO.load(Ordering::Acquire)), None);
            let at = CODE.load(Ordering::Acquire);
            if at == 0 {
                exit_thread(0);
            }
            let first = call(at, 0);
            let second = call(at, 0);
            RESULT.store(if first == second { first } else { u32::MAX }, Ordering::Release);
            set_event(Handle(DONE.load(Ordering::Acquire)));
        }
    }

    pub fn cross_thread(c: &mut Checks) -> Result<(), u32> {
        let (s, base, _) = allocate(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        let (s, go) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
        c.ok(s)?;
        let (s, done) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
        c.ok(s)?;
        GO.store(go.0, Ordering::Release);
        DONE.store(done.0, Ordering::Release);
        CODE.store(base, Ordering::Release);
        let (s, thread, _) = create_thread(worker, 0, false);
        c.ok(s)?;
        for round in 0..ROUNDS {
            returns(base, value(round));
            if round % 2 == 0 {
                c.ok(flush_instruction_cache(CURRENT_PROCESS, base, 6))?;
            }
            c.ok(set_event(go).0)?;
            c.ok(wait(done, None))?;
            c.eq(RESULT.load(Ordering::Acquire).into(), value(round).into())?;
        }
        CODE.store(0, Ordering::Release);
        c.ok(set_event(go).0)?;
        c.ok(wait(thread, None))?;
        close(thread);
        close(go);
        close(done);
        c.ok(free(base, 0, MEM_RELEASE).0)
    }

    pub fn protect_toggles(c: &mut Checks) -> Result<(), u32> {
        let (s, base, _) = allocate(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        c.ok(s)?;
        for round in 0..ROUNDS {
            if round > 0 {
                let (s, old) = protect(base, PAGE, PAGE_READWRITE);
                c.ok(s)?;
                c.eq(old.into(), PAGE_EXECUTE_READ.into())?;
            }
            returns(base, value(round));
            let (s, old) = protect(base, PAGE, PAGE_EXECUTE_READ);
            c.ok(s)?;
            c.eq(old.into(), PAGE_READWRITE.into())?;
            c.eq(call(base, 0).into(), value(round).into())?;
            c.eq(call(base, 0).into(), value(round).into())?;
        }
        // Through PAGE_EXECUTE_READWRITE: written while executable.
        for round in 0..ROUNDS / 4 {
            let (s, _) = protect(base, PAGE, PAGE_EXECUTE_READWRITE);
            c.ok(s)?;
            returns(base, !value(round));
            let (s, old) = protect(base, PAGE, PAGE_EXECUTE_READ);
            c.ok(s)?;
            c.eq(old.into(), PAGE_EXECUTE_READWRITE.into())?;
            c.eq(call(base, 0).into(), (!value(round)).into())?;
        }
        c.ok(free(base, 0, MEM_RELEASE).0)
    }

    pub fn same_base(c: &mut Checks) -> Result<(), u32> {
        // Freed and allocated again at the same address.
        let (s, base, _) = allocate(0, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        for round in 0..ROUNDS / 4 {
            returns(base, value(round));
            c.eq(call(base, 0).into(), value(round).into())?;
            c.eq(call(base, 0).into(), value(round).into())?;
            c.ok(free(base, 0, MEM_RELEASE).0)?;
            let (s, again, _) =
                allocate(base, PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            c.ok(s)?;
            c.eq(again as u64, base as u64)?;
        }
        c.ok(free(base, 0, MEM_RELEASE).0)?;
        // Section views unmapped and mapped again at the same base: the
        // other section's code, then the first one's again.
        let (s, first) = create_section(None, Some(PAGE as i64), PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        let (s, second) = create_section(None, Some(PAGE as i64), PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        let (s, view, _) = map_view(first, 0, 0, PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        returns(view, 0x1111_1111);
        for _ in 0..3 {
            c.eq(call(view, 0).into(), 0x1111_1111)?;
        }
        for round in 0..ROUNDS / 4 {
            c.ok(unmap_view(view))?;
            let (s, at, _) = map_view_at(second, view, 0, PAGE_EXECUTE_READWRITE);
            c.ok(s)?;
            c.eq(at as u64, view as u64)?;
            if round == 0 {
                returns(view, 0x2222_2222);
            }
            c.eq(call(view, 0).into(), 0x2222_2222)?;
            c.eq(call(view, 0).into(), 0x2222_2222)?;
            c.ok(unmap_view(view))?;
            let (s, at, _) = map_view_at(first, view, 0, PAGE_EXECUTE_READWRITE);
            c.ok(s)?;
            c.eq(at as u64, view as u64)?;
            c.eq(call(view, 0).into(), 0x1111_1111)?;
            c.eq(call(view, 0).into(), 0x1111_1111)?;
        }
        c.ok(unmap_view(view))?;
        close(first);
        close(second);
        Ok(())
    }

    pub fn double_mapped(c: &mut Checks) -> Result<(), u32> {
        let (s, section) = create_section(None, Some(PAGE as i64), PAGE_EXECUTE_READWRITE);
        c.ok(s)?;
        let (s, rw, _) = map_view(section, 0, 0, PAGE_READWRITE);
        c.ok(s)?;
        let (s, rx, _) = map_view(section, 0, 0, PAGE_EXECUTE_READ);
        c.ok(s)?;
        for round in 0..ROUNDS {
            returns(rw, value(round));
            c.ok(flush_instruction_cache(CURRENT_PROCESS, rx, 6))?;
            c.eq(call(rx, 0).into(), value(round).into())?;
            c.eq(call(rx, 0).into(), value(round).into())?;
        }
        c.ok(unmap_view(rw))?;
        c.ok(unmap_view(rx))?;
        close(section);
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
fn run() -> Result<(), u32> {
    let mut c = x64::Checks(0);
    x64::same_thread(&mut c)?;
    x64::cross_thread(&mut c)?;
    x64::protect_toggles(&mut c)?;
    x64::same_base(&mut c)?;
    x64::double_mapped(&mut c)
}

fn main() -> u32 {
    #[cfg(target_arch = "x86_64")]
    match run() {
        Ok(()) => {
            print("smc_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        print("smc_test: skipped (x64 code)\r\n");
        0
    }
}

entry!(main);
