//! `run_local`, the short way through the common instructions, against
//! `run`: the same registers, flags, memory, faults and counts, whatever
//! the instructions, the size of the cache and what the platform has at
//! hand; and code that changes under it.

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod programs;

use programs::{same as same_state, *};
use x64emu::cpu::{PF, RAX, RBX, RCX, RDI, RSI, RSP};
use x64emu::{Cpu, Exit, run, run_local};

/// The branches noted, too, where the build keeps them.
fn same(a: &Cpu, b: &Cpu, what: &str) {
    same_state(a, b, what);
    #[cfg(feature = "trail")]
    assert_eq!((a.branch_at, a.branches), (b.branch_at, b.branches), "branches: {what}");
}

/// Random programs, each run in random slices both ways.
fn random_programs<const N: usize>(seed: u64, programs: u64, absent: u64) {
    let mut rng = Rng(seed);
    let (mut all, mut slow) = (0, 0);
    for number in 0..programs {
        let mut a = Mem::<0>::new();
        program(&mut rng, &mut a);
        let mut b = Short(Mem::<N>::new());
        b.0.bytes.copy_from_slice(&a.bytes);
        (b.0.absent, b.0.rng) = (absent, rng.next());
        let mut cpu = Cpu::default();
        let mut other = cpu.clone();
        let mut lost = true;
        for turn in 0..60 {
            if lost {
                start(&mut rng, &mut cpu, turn == 0);
                other.clone_from(&cpu);
            }
            let from = cpu.rip;
            let budget = rng.pick(&[1, 2, 7, 40, 300]);
            let end = run(&mut cpu, &mut a, budget);
            let what = format!("program {number} turn {turn} from {from:#x}, {end:x?}");
            assert_eq!(end, run_local(&mut other, &mut b, budget), "{what}");
            same(&cpu, &other, &what);
            assert!(a.bytes == b.0.bytes, "memory: {what}");
            lost = end != Exit::Budget || cpu.cs != x64emu::cpu::CS64;
            (cpu.cs, other.cs) = (x64emu::cpu::CS64, x64emu::cpu::CS64);
        }
        all += cpu.stats.retired;
        slow += b.0.fetches;
    }
    println!("{all} instructions, {slow} of them (or more) by `exec`");
    assert!(all > programs * 100, "too few instructions ran: {all}");
}

/// `FAST_RUNS=<n>`: random programs for each cache.
fn runs() -> u64 {
    std::env::var("FAST_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(1500)
}

#[test]
fn random_programs_are_the_same_without_a_cache() {
    random_programs::<0>(1, runs(), 0);
}

#[test]
fn random_programs_are_the_same_with_a_small_cache() {
    random_programs::<16>(2, runs(), 9);
}

#[test]
fn random_programs_are_the_same_with_a_large_cache() {
    random_programs::<1024>(3, runs(), 0);
}

/// Each form `fast` knows, so that none is lost to `exec` unnoticed: they
/// run with every page at hand, and nothing else fetches.
#[test]
fn the_common_forms_take_the_short_way() {
    let forms: &[&[u8]] = &[
        &[0x48, 0x01, 0xd8],                                  // add rax, rbx
        &[0x31, 0xc0],                                        // xor eax, eax
        &[0x48, 0x3b, 0x06],                                  // cmp rax, [rsi]
        &[0x48, 0x29, 0x44, 0x24, 0x08],                      // sub [rsp+8], rax
        &[0x83, 0x3e, 0x05],                                  // cmp dword [rsi], 5
        &[0x81, 0x06, 0x78, 0x56, 0x34, 0x12],                // add dword [rsi], 0x12345678
        &[0x80, 0x3e, 0x05],                                  // cmp byte [rsi], 5
        &[0x66, 0x83, 0x3e, 0x05],                            // cmp word [rsi], 5
        &[0x3c, 0x0a],                                        // cmp al, 10
        &[0x48, 0x81, 0xfb, 0, 1, 0, 0],                      // cmp rbx, 256
        &[0x48, 0x89, 0xd8],                                  // mov rax, rbx
        &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],                // mov rax, imm64
        &[0x48, 0xc7, 0x44, 0x24, 0x08, 0xef, 0xbe, 0xad, 0], // mov qword [rsp+8], imm32
        &[0x66, 0x89, 0x06],                                  // mov [rsi], ax
        &[0x8a, 0x06],                                        // mov al, [rsi]
        &[0xc6, 0x06, 0x01],                                  // mov byte [rsi], 1
        &[0x0f, 0xb6, 0x06],                                  // movzx eax, byte [rsi]
        &[0x48, 0x0f, 0xbf, 0x06],                            // movsx rax, word [rsi]
        &[0x48, 0x63, 0xc3],                                  // movsxd rax, ebx
        &[0x48, 0x8d, 0x04, 0xf3],                            // lea rax, [rbx+rsi*8]
        &[0x48, 0x8d, 0x05, 0, 0, 0, 0],                      // lea rax, [rip]
        &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0],       // mov rax, gs:[0x30]
        &[0x53],                                              // push rbx
        &[0x6a, 0x05],                                        // push 5
        &[0xff, 0x36],                                        // push [rsi]
        &[0x58],                                              // pop rax
        &[0x74, 0x00],                                        // je next
        &[0x0f, 0x85, 0, 0, 0, 0],                            // jne next
        &[0xeb, 0x00],                                        // jmp next
        &[0xe8, 0, 0, 0, 0],                                  // call next
        &[0x48, 0xff, 0xc3],                                  // inc rbx
        &[0xff, 0x0e],                                        // dec dword [rsi]
        &[0xf7, 0xd8],                                        // neg eax
        &[0x48, 0xf7, 0x16],                                  // not qword [rsi]
        &[0x48, 0x85, 0xc0],                                  // test rax, rax
        &[0x84, 0xc0],                                        // test al, al
        &[0xf6, 0x06, 0x01],                                  // test byte [rsi], 1
        &[0xf7, 0xc3, 0, 1, 0, 0],                            // test ebx, 256
        &[0x48, 0xc1, 0xe0, 0x04],                            // shl rax, 4
        &[0xd3, 0xe8],                                        // shr eax, cl
        &[0x48, 0xd1, 0xf8],                                  // sar rax, 1
        &[0xc1, 0xc0, 0x05],                                  // rol eax, 5
        &[0x48, 0x0f, 0xaf, 0xc3],                            // imul rax, rbx
        &[0x6b, 0xc3, 0x0a],                                  // imul eax, ebx, 10
        &[0x48, 0xf7, 0xe3],                                  // mul rbx
        &[0x31, 0xd2],                                        // xor edx, edx
        &[0x48, 0xf7, 0xf6],                                  // div rsi
        &[0x99],                                              // cdq
        &[0xf7, 0xfe],                                        // idiv esi
        &[0x48, 0x98],                                        // cdqe
        &[0x0f, 0x94, 0xc0],                                  // sete al
        &[0x0f, 0x95, 0x06],                                  // setne [rsi]
        &[0x48, 0x0f, 0x44, 0xc3],                            // cmove rax, rbx
        &[0x0f, 0x42, 0x06],                                  // cmovb eax, [rsi]
        &[0x0f, 0xa3, 0xd8],                                  // bt eax, ebx
        &[0x48, 0x0f, 0xba, 0xe0, 0x05],                      // bt rax, 5
        &[0x0f, 0xc8],                                        // bswap eax
        &[0x48, 0x93],                                        // xchg rax, rbx
        &[0x87, 0x06],                                        // xchg [rsi], eax
        &[0xf0, 0x48, 0x0f, 0xc1, 0x06],                      // lock xadd [rsi], rax
        &[0xf0, 0x0f, 0xb1, 0x1e],                            // lock cmpxchg [rsi], ebx
        &[0xf0, 0x48, 0x0f, 0xc7, 0x0e],                      // lock cmpxchg16b [rsi]
        &[0xf0, 0xff, 0x06],                                  // lock inc dword [rsi]
        &[0x90],                                              // nop
        &[0x66, 0x0f, 0x1f, 0x44, 0, 0],                      // nop word [rax+rax]
        &[0x0f, 0x10, 0x06],                                  // movups xmm0, [rsi]
        &[0x0f, 0x29, 0x06],                                  // movaps [rsi], xmm0
        &[0xf3, 0x0f, 0x6f, 0x0e],                            // movdqu xmm1, [rsi]
        &[0x66, 0x0f, 0xef, 0xc0],                            // pxor xmm0, xmm0
        &[0x0f, 0x57, 0xc0],                                  // xorps xmm0, xmm0
        &[0x66, 0x48, 0x0f, 0x7e, 0xc0],                      // movq rax, xmm0
        &[0x66, 0x48, 0x0f, 0x6e, 0xc3],                      // movq xmm0, rbx
        &[0xf2, 0x0f, 0x11, 0x06],                            // movsd [rsi], xmm0
        &[0xf3, 0x0f, 0x7e, 0x06],                            // movq xmm0, [rsi]
    ];
    let mut mem = Short(Mem::<1024>::new());
    let mut cpu = Cpu { rip: LOW, gs_base: DATA + 0x100, ..Cpu::default() };
    (cpu.gpr[RSP], cpu.gpr[RSI], cpu.gpr[RBX]) = (DATA + 0x800, DATA + 0x400, 9);
    let mut at = LOW;
    for form in forms {
        mem.0.put(at, form);
        at += form.len() as u64;
    }
    for _ in forms {
        let (rip, before) = (cpu.rip, mem.0.fetches);
        assert_eq!(run_local(&mut cpu, &mut mem, 1), Exit::Budget, "{rip:#x}");
        let form = &mem.0.bytes[(rip - LOW) as usize..][..(cpu.rip - rip) as usize];
        assert_eq!(mem.0.fetches, before, "{form:02x?} is `exec`'s");
    }
    assert_eq!(cpu.rip, at);
}

/// Runs `code` at `at` (a page of code that can be written) both ways to
/// its INT3: rax.
fn runs_the_same(at: u64, code: &[u8]) -> u64 {
    let mut a = Mem::<0>::new();
    let mut b = Short(Mem::<1024>::new());
    a.put(at, code);
    b.0.put(at, code);
    let mut cpu = Cpu { rip: at, ..Cpu::default() };
    cpu.gpr[RSP] = DATA + 0x800;
    let mut other = cpu.clone();
    let end = run(&mut cpu, &mut a, 10_000);
    assert_eq!(end, run_local(&mut other, &mut b, 10_000));
    assert!(matches!(end, Exit::Exception { vector: 3, .. }), "{end:x?}");
    same(&cpu, &other, "code that changes itself");
    assert!(a.bytes == b.0.bytes);
    other.gpr[RAX]
}

const WRITABLE: u64 = LOW + 2 * PAGE as u64;

/// A loop that adds an immediate and counts that immediate up each time:
/// it has run, and was kept, before each change.
fn counting_loop() -> Vec<u8> {
    vec![
        0x31, 0xc0, // xor eax, eax
        0xb9, 5, 0, 0, 0, // mov ecx, 5
        0x48, 0x8d, 0x15, 1, 0, 0, 0, // lea rdx, [the immediate]
        0x05, 1, 0, 0, 0, // add eax, 1
        0xff, 0x02, // inc dword [rdx]
        0xff, 0xc9, // dec ecx
        0x75, 0xf5, // jne add
        0xcc,
    ]
}

#[test]
fn code_changes_in_its_own_page() {
    assert_eq!(runs_the_same(WRITABLE + 0x100, &counting_loop()), 1 + 2 + 3 + 4 + 5);
}

/// The immediate, or the instruction, on both sides of a page's end.
#[test]
fn code_changes_across_the_end_of_a_page() {
    for back in 1..=26 {
        let at = WRITABLE + PAGE as u64 - back;
        assert_eq!(runs_the_same(at, &counting_loop()), 15, "{back} bytes before");
    }
}

/// The next instruction, already kept, is what the store made of it.
#[test]
fn the_next_instruction_changes() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 3, 0, 0, 0, // mov ecx, 3
        0xfe, 0x05, 1, 0, 0, 0, // inc byte [the next instruction's immediate]
        0x04, 1, // add al, 1
        0xff, 0xc9, // dec ecx
        0x75, 0xf4, // jne inc
        0xcc,
    ];
    assert_eq!(runs_the_same(WRITABLE, &code), 2 + 3 + 4);
}

/// The same by REP STOSB, a locked XADD and a 16-byte store.
#[test]
fn other_stores_change_code_too() {
    let after = |store: &[u8]| {
        let mut code = vec![
            0x31, 0xdb, // xor ebx, ebx
            0x48, 0x8d, 0x3d, 0, 0, 0, 0, // lea rdi, [what changes]
            0xb8, 0x90, 0x90, 0x90, 0x90, // mov eax, nops
            0xe8, 0, 0, 0, 0, // call what changes
            0xb9, 1, 0, 0, 0, // mov ecx, 1
        ];
        code.extend(store);
        code.extend([0xe8, 0, 0, 0, 0]); // call what changes
        code.extend([0x89, 0xd8, 0xcc]); // mov eax, ebx; int3
        let changes = code.len();
        let ends = [9, 19, changes - 3];
        for end in ends {
            let by = (changes - end) as u32;
            code[end - 4..end].copy_from_slice(&by.to_le_bytes());
        }
        code.extend([0xff, 0xc3, 0xff, 0xc3, 0xc3]); // inc ebx; inc ebx; ret
        code.extend([0x90; 16]);
        code
    };
    let stosb = [0xf3, 0x66, 0xab]; // rep stosw
    assert_eq!(runs_the_same(WRITABLE, &after(&stosb)), 2 + 1);
    let xadd = [0x29, 0xc0, 0x05, 0, 8, 0, 0, 0xf0, 0x0f, 0xc1, 0x07]; // inc ebx to dec ebx
    assert_eq!(runs_the_same(WRITABLE, &after(&xadd)), 2);
    let mut push = vec![0x48, 0x89, 0xe2, 0x48, 0x8d, 0x67, 0x04]; // mov rdx, rsp; lea rsp, [rdi+4]
    push.extend([0x66, 0x50, 0x48, 0x89, 0xd4]); // push ax; mov rsp, rdx
    assert_eq!(runs_the_same(WRITABLE, &after(&push)), 2 + 1);
}

/// What the platform clears is not run again.
#[test]
fn code_that_may_no_longer_run_faults() {
    let mut mem = Short(Mem::<1024>::new());
    mem.0.put(LOW, &[0xff, 0xc0, 0xeb, 0xfc]); // inc eax; jmp back
    let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
    assert_eq!(run_local(&mut cpu, &mut mem, 100), Exit::Budget);
    mem.0.rights[0] = R;
    mem.0.cache.clear();
    let end = run_local(&mut cpu, &mut mem, 100);
    assert_eq!(end, Exit::Exception { vector: PF, error: 0x15, cr2: Some(cpu.rip) });
    assert_eq!(cpu.gpr[RAX], 50);
}

/// REP MOVS and STOS many at once are as one by one, over overlaps, page
/// ends, faults and the limit of one step.
#[test]
fn string_instructions_in_bulk() {
    let mut rng = Rng(9);
    for round in 0..3000 {
        let mut a = Mem::<0>::new();
        a.bytes.iter_mut().for_each(|b| *b = rng.next() as u8);
        let op = rng.pick(&[0xa4, 0xa5, 0xaa, 0xab]);
        let code = [0xf3, rng.pick(&[0x40, 0x48]), op, 0xcc];
        a.put(LOW, &code);
        let mut b = Short(Mem::<1024>::new());
        b.0.bytes.copy_from_slice(&a.bytes);
        let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
        cpu.gpr[RAX] = value(&mut rng);
        cpu.gpr[RSI] = address(&mut rng);
        cpu.gpr[RDI] = match rng.below(3) {
            0 => cpu.gpr[RSI].wrapping_add(rng.below(40)).wrapping_sub(20),
            _ => address(&mut rng),
        };
        cpu.gpr[RCX] = rng.pick(&[0, 1, 3, 100, 1000, 4096, 5000, 9000]);
        if rng.below(8) == 0 {
            cpu.set_rflags(0x400);
        }
        let mut other = cpu.clone();
        loop {
            let end = run(&mut cpu, &mut a, 1);
            assert_eq!(end, run_local(&mut other, &mut b, 1), "round {round}");
            same(&cpu, &other, &format!("round {round}"));
            if end != Exit::Budget {
                break;
            }
        }
        assert!(a.bytes == b.0.bytes, "round {round}");
    }
}
