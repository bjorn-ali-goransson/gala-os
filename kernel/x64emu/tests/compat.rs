//! Compatibility mode (32-bit code, a WOW64 thread's; ARCHITECTURE "x86
//! programs on ARM64"): the decoder's 32-bit encodings and what the
//! instructions do there, from the SDM's definitions (Vol. 1 3.6, Vol. 2
//! 2.2.1 and each instruction's 32-bit operation), with the far
//! transitions gala's wow64.dll makes between 64-bit and 32-bit code.
//! The instruction bytes are the SDM's encodings (checked with an
//! assembler, `llvm-mc -triple=i686`).

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use x64emu::cpu::{CS32, CS64, GP, PF, RAX, RBX, RCX, RDI, RDX, RSI, RSP, UD};
use x64emu::decode::{decode_in, decode32};
use x64emu::flags::{OF, SF, ZF};
use x64emu::{Bus, Cpu, Exit, MemFault, run};

/// Flat memory from address 0 (1 MiB): anything above faults.
struct Flat(Vec<u8>);

impl Flat {
    fn new() -> Self {
        Flat(vec![0; 0x10_0000])
    }
    fn put(&mut self, at: u64, bytes: &[u8]) {
        self.0[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }
    fn u32(&self, at: u64) -> u32 {
        u32::from_le_bytes(self.0[at as usize..at as usize + 4].try_into().unwrap())
    }
}

impl Bus for Flat {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        match self.0.get(a..a.wrapping_add(buf.len())) {
            Some(s) if a < self.0.len() => {
                buf.copy_from_slice(s);
                Ok(())
            }
            _ => Err(MemFault { addr, present: false, write: false, fetch: false }),
        }
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        let len = self.0.len();
        match self.0.get_mut(a..a.wrapping_add(data.len())) {
            Some(s) if a < len => {
                s.copy_from_slice(data);
                Ok(())
            }
            _ => Err(MemFault { addr, present: false, write: true, fetch: false }),
        }
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let a = addr as usize;
        let n = buf.len().min(self.0.len().saturating_sub(a));
        buf[..n].copy_from_slice(&self.0[a..a + n]);
        (n, None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..usize::from(size)])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            self.store(addr, &new.to_le_bytes()[..usize::from(size)])?;
        }
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0
    }
}

const CODE: u64 = 0x2000;
const STACK: u64 = 0x7000;

/// A processor in compatibility mode at `CODE` with `code` there and esp
/// `STACK`.
fn compat(code: &[u8]) -> (Cpu, Flat) {
    let mut mem = Flat::new();
    mem.put(CODE, code);
    let mut cpu = Cpu { cs: CS32, rip: CODE, ..Cpu::default() };
    cpu.gpr[RSP] = STACK;
    (cpu, mem)
}

/// Runs until an exit other than the budget's (a far transfer between
/// the modes ends a run with `Exit::Budget`), at most `n` runs.
fn go<B: Bus>(cpu: &mut Cpu, mem: &mut B, n: u64) -> Exit {
    for _ in 0..n {
        match run(cpu, mem, n) {
            Exit::Budget => continue,
            e => return e,
        }
    }
    Exit::Budget
}

fn len32(b: &[u8]) -> usize {
    decode32(b).unwrap().len as usize
}

#[test]
fn the_32_bit_encodings_decode_to_their_lengths() {
    assert_eq!(len32(&[0x40]), 1); // inc eax (a REX prefix in 64-bit mode)
    assert_eq!(len32(&[0x48, 0x89, 0xe5]), 1); // dec eax, then mov ebp, esp
    assert_eq!(len32(&[0x8b, 0x05, 1, 2, 3, 4]), 6); // mov eax, [abs32]
    assert_eq!(len32(&[0xa1, 0x34, 0x12, 0, 0]), 5); // mov eax, [moffs32]
    assert_eq!(len32(&[0x67, 0xa1, 0x34, 0x12]), 4); // mov eax, [moffs16]
    assert_eq!(len32(&[0x67, 0x8b, 0x07]), 3); // mov eax, [bx]
    assert_eq!(len32(&[0x67, 0x8b, 0x06, 0x34, 0x12]), 5); // mov eax, [disp16]
    assert_eq!(len32(&[0x67, 0x8b, 0x46, 0x08]), 4); // mov eax, [bp + 8]
    assert_eq!(len32(&[0x66, 0xe8, 1, 2]), 4); // call rel16
    assert_eq!(len32(&[0xe8, 1, 2, 3, 4]), 5); // call rel32
    assert_eq!(len32(&[0x9a, 0, 0x10, 0, 0, 0x33, 0]), 7); // call far ptr16:32
    assert_eq!(len32(&[0xea, 0, 0x10, 0, 0, 0x33, 0]), 7); // jmp far ptr16:32
    assert_eq!(len32(&[0x66, 0xea, 0, 0x10, 0x33, 0]), 6); // jmp far ptr16:16
    assert_eq!(len32(&[0xc4, 0x07]), 2); // les eax, [edi]
    assert_eq!(len32(&[0xc5, 0xf8, 0x77]), 3); // vzeroupper
    assert_eq!(len32(&[0x60]), 1); // pushad
    assert_eq!(len32(&[0x06]), 1); // push es
    assert_eq!(len32(&[0xd4, 0x0a]), 2); // aam
    assert_eq!(len32(&[0xd6]), 1); // salc
    assert_eq!(len32(&[0x82, 0xc0, 1]), 3); // add al, 1 (82's alias)
    assert_eq!(len32(&[0x0f, 0x84, 1, 2, 3, 4]), 6); // je rel32
    assert_eq!(len32(&[0x66, 0x0f, 0x84, 1, 2]), 5); // je rel16
    assert_eq!(len32(&[0x8d, 0x44, 0x8b, 0x08]), 4); // lea eax, [ebx + ecx*4 + 8]
    // The same bytes in 64-bit mode: REX, RIP-relative, invalid opcodes.
    assert_eq!(decode_in(&[0x48, 0x89, 0xe5], false).unwrap().len, 3);
    assert!(decode_in(&[0x60], false).is_err());
    assert!(decode_in(&[0xd6], false).is_err());
    let abs = decode32(&[0x8b, 0x05, 1, 2, 3, 4]).unwrap().mem.unwrap();
    assert_eq!(abs.base, x64emu::decode::NONE);
    assert!(abs.addr32);
}

/// wow64.dll's way into 32-bit code (IRETQ to CS 0x23) and back
/// (`GalaWow64Transition`: a far return to CS 0x33 at the next
/// instruction), with 32-bit code between.
#[test]
fn wow64_transitions_move_between_the_modes() {
    let mut mem = Flat::new();
    // 64-bit code: an IRETQ frame (ss, rsp, rflags, cs, rip) pushed.
    mem.put(
        0x1000,
        &[
            0x6a, 0x2b, // push 0x2b
            0x68, 0x00, 0x70, 0x00, 0x00, // push 0x7000
            0x68, 0x02, 0x02, 0x00, 0x00, // push 0x202
            0x6a, 0x23, // push 0x23
            0x68, 0x00, 0x20, 0x00, 0x00, // push 0x2000
            0x48, 0xcf, // iretq
        ],
    );
    // 32-bit code: eax = 8, ebx = cs, then the transition.
    mem.put(
        CODE,
        &[
            0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, 7
            0x40, // inc eax
            0x8c, 0xcb, // mov ebx, cs
            0x6a, 0x33, // push 0x33
            0xe8, 0x00, 0x00, 0x00, 0x00, // call 1f
            0x59, // 1: pop ecx
            0x83, 0xc1, 0x06, // add ecx, 6
            0x51, // push ecx
            0xcb, // retf
            // 64-bit code again.
            0x8c, 0xca, // mov edx, cs
            0x0f, 0x05, // syscall
        ],
    );
    let mut cpu = Cpu { rip: 0x1000, ..Cpu::default() };
    cpu.gpr[RSP] = 0x9000;
    // The run ends at the switch to 32-bit code.
    assert_eq!(run(&mut cpu, &mut mem, 100), Exit::Budget);
    assert_eq!((cpu.cs, cpu.rip, cpu.gpr[RSP]), (CS32, CODE, STACK));
    assert_eq!(go(&mut cpu, &mut mem, 100), Exit::Syscall);
    assert_eq!(cpu.cs, CS64);
    assert_eq!(cpu.gpr[RAX], 8);
    assert_eq!(cpu.gpr[RBX], u64::from(CS32));
    assert_eq!(cpu.gpr[RDX], u64::from(CS64));
    // The 32-bit stack as the far return left it.
    assert_eq!(cpu.gpr[RSP], STACK);
    assert_eq!(cpu.rip, CODE + 25);
    // What the 32-bit code pushed: CS 0x33 and the return of its call.
    assert_eq!(mem.u32(STACK - 4), 0x33);
    assert_eq!(mem.u32(STACK - 8), (CODE + 21) as u32);
}

#[test]
fn far_transfers_check_the_selector() {
    // jmp far 0x1b:0x1000: no such code segment, #GP(0x18), nothing moved.
    let (mut cpu, mut mem) = compat(&[0xea, 0x00, 0x10, 0x00, 0x00, 0x1b, 0x00]);
    assert_eq!(run(&mut cpu, &mut mem, 1), Exit::Exception { vector: GP, error: 0x18, cr2: None });
    assert_eq!((cpu.rip, cpu.cs), (CODE, CS32));
    // call far 0x33:0x3000: CS and the return pushed, 64-bit mode there.
    let (mut cpu, mut mem) = compat(&[0x9a, 0x00, 0x30, 0x00, 0x00, 0x33, 0x00]);
    mem.put(0x3000, &[0x0f, 0x05]);
    assert_eq!(go(&mut cpu, &mut mem, 2), Exit::Syscall);
    assert_eq!(cpu.cs, CS64);
    assert_eq!(cpu.gpr[RSP], STACK - 8);
    assert_eq!(mem.u32(STACK - 4), u32::from(CS32));
    assert_eq!(mem.u32(STACK - 8), (CODE + 7) as u32);
}

#[test]
fn syscall_is_undefined_in_32_bit_code() {
    let (mut cpu, mut mem) = compat(&[0x0f, 0x05]);
    assert_eq!(run(&mut cpu, &mut mem, 1), Exit::Exception { vector: UD, error: 0, cr2: None });
}

#[test]
fn the_stack_is_32_bits_wide() {
    // push 0x11223344; call +0; pop eax; pop ecx; ret (to 0x3000).
    let (mut cpu, mut mem) = compat(&[
        0x68, 0x44, 0x33, 0x22, 0x11, 0xe8, 0, 0, 0, 0, 0x58, 0x59, 0x68, 0, 0x30, 0, 0, 0xc3,
    ]);
    mem.put(0x3000, &[0x0f, 0x0b]); // ud2
    let e = run(&mut cpu, &mut mem, 10);
    assert_eq!(e, Exit::Exception { vector: UD, error: 0, cr2: None });
    assert_eq!(cpu.rip, 0x3000);
    assert_eq!(cpu.gpr[RAX], CODE + 10);
    assert_eq!(cpu.gpr[RCX], 0x1122_3344);
    assert_eq!(cpu.gpr[RSP], STACK);
    // esp wraps below 0: the push faults at 0xfffffffc, not at the top of
    // the 64-bit space.
    let (mut cpu, mut mem) = compat(&[0x50]);
    cpu.gpr[RSP] = 0;
    assert_eq!(
        run(&mut cpu, &mut mem, 1),
        Exit::Exception { vector: PF, error: 6, cr2: Some(0xffff_fffc) }
    );
    assert_eq!(cpu.gpr[RSP], 0);
}

#[test]
fn pushad_and_popad_save_every_register() {
    // pushad; xor eax, eax; ... ; popad.
    let (mut cpu, mut mem) = compat(&[0x60, 0x31, 0xc0, 0x31, 0xdb, 0x31, 0xff, 0x61, 0x0f, 0x0b]);
    for (r, v) in cpu.gpr.iter_mut().enumerate().take(8) {
        if r != RSP {
            *v = 0x100 * r as u64 + 1;
        }
    }
    let e = run(&mut cpu, &mut mem, 10);
    assert_eq!(e, Exit::Exception { vector: UD, error: 0, cr2: None });
    for r in 0..8 {
        let want = if r == RSP { STACK } else { 0x100 * r as u64 + 1 };
        assert_eq!(cpu.gpr[r], want, "register {r}");
    }
    // The saved esp is the one before the instruction, edi lowest.
    assert_eq!(u64::from(mem.u32(STACK - 20)), STACK);
    assert_eq!(u64::from(mem.u32(STACK - 32)), 0x701);
    assert_eq!(u64::from(mem.u32(STACK - 4)), 1);
}

#[test]
fn inc_and_dec_are_one_byte_and_keep_cf() {
    // stc; inc eax (0x7fffffff: OF, SF); dec ecx (1: ZF); CF stays.
    let (mut cpu, mut mem) = compat(&[0xf9, 0x40, 0x49, 0x0f, 0x0b]);
    cpu.gpr[RAX] = 0x7fff_ffff;
    cpu.gpr[RCX] = 1;
    run(&mut cpu, &mut mem, 3);
    assert_eq!(cpu.gpr[RAX], 0x8000_0000);
    assert_eq!(cpu.gpr[RCX], 0);
    let f = cpu.rflags();
    assert_eq!(f & (ZF | 1), ZF | 1);
    // inc eax again from 0x7fffffff: OF and SF.
    let (mut cpu, mut mem) = compat(&[0x40, 0x0f, 0x0b]);
    cpu.gpr[RAX] = 0x7fff_ffff;
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.rflags() & (OF | SF), OF | SF);
}

#[test]
fn addresses_wrap_at_4_gib() {
    // mov eax, fs:[0x20] with the FS base near 4 GiB: linear 0x10.
    let (mut cpu, mut mem) = compat(&[0x64, 0xa1, 0x20, 0, 0, 0]);
    cpu.fs_base = 0xffff_fff0;
    mem.put(0x10, &0xcafe_f00du32.to_le_bytes());
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.gpr[RAX], 0xcafe_f00d);
    // mov eax, [ebx + 0x18]: ebx's upper half (left by 64-bit code) is no
    // part of the address, which wraps too.
    let (mut cpu, mut mem) = compat(&[0x8b, 0x43, 0x18]);
    mem.put(0x10, &0xcafe_f00du32.to_le_bytes());
    cpu.gpr[RBX] = 0xdead_beef_ffff_fff8;
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.gpr[RAX], 0xcafe_f00d);
    // lea eax, [ebx + 0x18]: 32 bits.
    let (mut cpu, mut mem) = compat(&[0x8d, 0x43, 0x18]);
    cpu.gpr[RBX] = 0xffff_fff8;
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.gpr[RAX], 0x10);
    // 16-bit addressing: mov eax, [bx + si] with 67.
    let (mut cpu, mut mem) = compat(&[0x67, 0x8b, 0x00]);
    mem.put(0x10, &0xcafe_f00du32.to_le_bytes());
    cpu.gpr[RBX] = 0x1_0008;
    cpu.gpr[RSI] = 0x8;
    run(&mut cpu, &mut mem, 1);
    assert_eq!(cpu.gpr[RAX], 0xcafe_f00d);
}

#[test]
fn string_instructions_use_esi_edi_and_ecx() {
    // rep movsb, the index registers' upper halves set by 64-bit code.
    let (mut cpu, mut mem) = compat(&[0xf3, 0xa4]);
    mem.put(0x100, b"hello");
    cpu.gpr[RSI] = 0x1234_0000_0000_0100;
    cpu.gpr[RDI] = 0x5678_0000_0000_0200;
    cpu.gpr[RCX] = 0xffff_ffff_0000_0005;
    run(&mut cpu, &mut mem, 10);
    assert_eq!(&mem.0[0x200..0x205], b"hello");
    assert_eq!((cpu.gpr[RSI], cpu.gpr[RDI], cpu.gpr[RCX]), (0x105, 0x205, 0));
    // loop: ecx counts, its upper half ignored.
    let (mut cpu, mut mem) = compat(&[0x40, 0xe2, 0xfd, 0x0f, 0x0b]);
    cpu.gpr[RCX] = 0x1_0000_0003;
    run(&mut cpu, &mut mem, 10);
    assert_eq!((cpu.gpr[RAX], cpu.gpr[RCX]), (3, 0));
}

#[test]
fn segment_registers_read_as_windows_selectors() {
    // mov eax, ds; mov ecx, fs; mov edx, ss; push es; pop ds; mov fs, cx.
    let (mut cpu, mut mem) =
        compat(&[0x8c, 0xd8, 0x8c, 0xe1, 0x8c, 0xd2, 0x06, 0x1f, 0x8e, 0xe1, 0x0f, 0x0b]);
    let e = run(&mut cpu, &mut mem, 10);
    assert_eq!(e, Exit::Exception { vector: UD, error: 0, cr2: None });
    assert_eq!((cpu.gpr[RAX], cpu.gpr[RCX], cpu.gpr[RDX]), (0x2b, 0x53, 0x2b));
    assert_eq!(cpu.gpr[RSP], STACK);
    // mov ds, ax with another selector: #GP with it.
    let (mut cpu, mut mem) = compat(&[0x8e, 0xd8]);
    cpu.gpr[RAX] = 0x63;
    assert_eq!(run(&mut cpu, &mut mem, 1), Exit::Exception { vector: GP, error: 0x60, cr2: None });
}

/// An unmasked x87 exception is raised as #MF by the next waiting x87
/// instruction or WAIT, at that instruction, and not by the non-waiting
/// FN forms (SDM Vol. 1 8.6, 8.7): the status word keeps it until FNCLEX.
#[test]
fn x87_exceptions_fault_at_the_next_waiting_instruction() {
    use x64emu::cpu::MF;
    let cw = 0x3000u32.to_le_bytes();
    let mut code = vec![
        0xdb, 0xe3, // fninit
        0xd9, 0x2d, cw[0], cw[1], cw[2], cw[3], // fldcw [0x3000]: ZE unmasked
        0xd9, 0xe8, // fld1
        0xd9, 0xee, // fldz
        0xde, 0xf9, // fdivp st(1), st: 1 / 0, ZE pending
        0xdf, 0xe0, // fnstsw ax: does not wait
    ];
    let fnop = CODE + code.len() as u64;
    code.extend_from_slice(&[0xd9, 0xd0]); // fnop: waits, #MF
    let (mut cpu, mut mem) = compat(&code);
    mem.put(0x3000, &0x037bu16.to_le_bytes());
    match go(&mut cpu, &mut mem, 100) {
        Exit::Exception { vector, .. } => assert_eq!(vector, MF),
        e => panic!("{e:?}"),
    }
    assert_eq!(cpu.rip, fnop, "#MF is reported at the waiting instruction");
    // ZE, ES and B in the status word FNSTSW read.
    assert_eq!(cpu.gpr[RAX] as u16 & 0x8084, 0x8084);

    // WAIT faults the same way; FNCLEX clears what is pending.
    let mut code = code[..code.len() - 2].to_vec();
    let wait = CODE + code.len() as u64;
    code.push(0x9b); // wait
    let (mut cpu, mut mem) = compat(&code);
    mem.put(0x3000, &0x037bu16.to_le_bytes());
    match go(&mut cpu, &mut mem, 100) {
        Exit::Exception { vector, .. } => assert_eq!((vector, cpu.rip), (MF, wait)),
        e => panic!("{e:?}"),
    }
    code.pop();
    code.extend_from_slice(&[0xdb, 0xe2, 0x9b, 0xd9, 0xd0]); // fnclex; wait; fnop
    let ud2 = CODE + code.len() as u64;
    code.extend_from_slice(&[0x0f, 0x0b]); // ud2
    let (mut cpu, mut mem) = compat(&code);
    mem.put(0x3000, &0x037bu16.to_le_bytes());
    match go(&mut cpu, &mut mem, 100) {
        Exit::Exception { vector, .. } => assert_eq!((vector, cpu.rip), (UD, ud2)),
        e => panic!("{e:?}"),
    }
}

/// Memory at both ends of 32-bit code's 4 GiB and past it: the low 1
/// MiB (from 0x1000 when `null` is unmapped), the page below 4 GiB and
/// the page at 4 GiB, each byte its address's low byte plus a tag (0x10
/// low, 0x20 below 4 GiB, 0x40 at 4 GiB), so a load says where it read.
struct Ends {
    low: Vec<u8>,
    top: Vec<u8>,
    above: Vec<u8>,
    null: bool,
}

const TOP: u64 = 0xffff_f000;
const ABOVE: u64 = 0x1_0000_0000;

impl Ends {
    fn new(null: bool) -> Self {
        let fill = |tag: u8, n: usize| (0..n).map(|k| (k as u8).wrapping_add(tag)).collect();
        Ends {
            low: fill(0x10, 0x10_0000),
            top: fill(0x20, 0x1000),
            above: fill(0x40, 0x1000),
            null,
        }
    }
    fn byte(&mut self, a: u64, write: bool) -> Result<&mut u8, MemFault> {
        let fault = MemFault { addr: a, present: false, write, fetch: false };
        match a {
            _ if a < 0x1000 && !self.null => Err(fault),
            _ if a < 0x10_0000 => Ok(&mut self.low[a as usize]),
            TOP..ABOVE => Ok(&mut self.top[(a - TOP) as usize]),
            _ if (ABOVE..ABOVE + 0x1000).contains(&a) => Ok(&mut self.above[(a - ABOVE) as usize]),
            _ => Err(fault),
        }
    }
}

impl Bus for Ends {
    // The interpreter hands the platform linear addresses: an access is
    // its bytes at `addr` on, as a 64-bit platform's memory has them.
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        for k in 0..buf.len() {
            self.byte(addr + k as u64, false)?;
        }
        for (k, b) in buf.iter_mut().enumerate() {
            *b = *self.byte(addr + k as u64, false)?;
        }
        Ok(())
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        for k in 0..data.len() {
            self.byte(addr + k as u64, true)?;
        }
        for (k, &b) in data.iter().enumerate() {
            *self.byte(addr + k as u64, true)? = b;
        }
        Ok(())
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        for (k, slot) in buf.iter_mut().enumerate() {
            match self.byte(addr + k as u64, false) {
                Ok(b) => *slot = *b,
                Err(f) => return (k, Some(MemFault { fetch: true, ..f })),
            }
        }
        (buf.len(), None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..usize::from(size)])?;
        let old = u128::from_le_bytes(b);
        let put = if old == expected { new } else { old };
        self.store(addr, &put.to_le_bytes()[..usize::from(size)])?;
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0
    }
}

/// Compatibility mode at `CODE` with `code` there over `Ends`.
fn ends(code: &[u8], null: bool) -> (Cpu, Ends) {
    let mut mem = Ends::new(null);
    mem.low[CODE as usize..CODE as usize + code.len()].copy_from_slice(code);
    let mut cpu = Cpu { cs: CS32, rip: CODE, ..Cpu::default() };
    cpu.gpr[RSP] = STACK;
    (cpu, mem)
}

/// An access that starts below 4 GiB and runs past it wraps byte by byte
/// to address 0, as the processor's linear address does in
/// compatibility mode: observed on an Intel Xeon (a 64-bit Linux process
/// in its 32-bit code segment, flat DS, the page below 4 GiB and the one
/// at 4 GiB mapped, the null page not): `mov eax, [0xfffffffe]` and its
/// store, 4 and 16-byte, fault with #PF at address 0 (error code 4 and
/// 6, nothing written below 4 GiB), and touch nothing at 4 GiB; the SDM
/// leaves an effective limit of 4 GiB to the implementation (Vol. 3A
/// 5.3, #GP or not). Nothing of such an access reaches past 4 GiB, which
/// is the 64-bit half of a WOW64 process.
#[test]
fn accesses_straddling_4_gib_wrap_to_0() {
    let edge = 0xffff_fffe;
    // mov eax, [ebx]: two bytes below 4 GiB, two at 0.
    let (mut cpu, mut mem) = ends(&[0x8b, 0x03, 0x0f, 0x0b], true);
    cpu.gpr[RBX] = edge;
    go(&mut cpu, &mut mem, 10);
    assert_eq!(cpu.gpr[RAX], 0x1110_1f1e);
    // mov [ebx], eax.
    let (mut cpu, mut mem) = ends(&[0x89, 0x03, 0x0f, 0x0b], true);
    (cpu.gpr[RBX], cpu.gpr[RAX]) = (edge, 0xaabb_ccdd);
    go(&mut cpu, &mut mem, 10);
    assert_eq!((&mem.top[0xffe..], &mem.low[..2]), (&[0xdd, 0xcc][..], &[0xbb, 0xaa][..]));
    assert_eq!(mem.above[..2], [0x40, 0x41]);
    // movups xmm0, [ebx] eight bytes short of 4 GiB.
    let (mut cpu, mut mem) = ends(&[0x0f, 0x10, 0x03, 0x0f, 0x0b], true);
    cpu.gpr[RBX] = 0xffff_fff8;
    go(&mut cpu, &mut mem, 10);
    assert_eq!(cpu.xmm[0], 0x1716_1514_1312_1110_1f1e_1d1c_1b1a_1918);
    // push eax with esp 2: the slot is 0xfffffffe.
    let (mut cpu, mut mem) = ends(&[0x50, 0x0f, 0x0b], true);
    (cpu.gpr[RSP], cpu.gpr[RAX]) = (2, 0x1234_5678);
    go(&mut cpu, &mut mem, 10);
    assert_eq!(
        (cpu.gpr[RSP], &mem.top[0xffe..], &mem.low[..2]),
        (edge, &[0x78, 0x56][..], &[0x34, 0x12][..])
    );
    // lock xadd [ebx], eax.
    let (mut cpu, mut mem) = ends(&[0xf0, 0x0f, 0xc1, 0x03, 0x0f, 0x0b], true);
    (cpu.gpr[RBX], cpu.gpr[RAX]) = (0xffff_ffff, 1);
    go(&mut cpu, &mut mem, 10);
    assert_eq!(cpu.gpr[RAX], 0x1211_101f);
    assert_eq!((mem.top[0xfff], &mem.low[..3]), (0x20, &[0x10, 0x11, 0x12][..]));
    // rep movsd from the edge into the low memory: the second element
    // wraps.
    let (mut cpu, mut mem) = ends(&[0xf3, 0xa5, 0x0f, 0x0b], true);
    (cpu.gpr[RSI], cpu.gpr[RDI], cpu.gpr[RCX]) = (0xffff_fffa, 0x5000, 2);
    go(&mut cpu, &mut mem, 10);
    assert_eq!(mem.low[0x5000..0x5008], [0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x10, 0x11]);
    assert_eq!((cpu.gpr[RSI], cpu.gpr[RDI]), (2, 0x5008));
    // fld qword [ebx] (x87's operands wrap too), then fstp to the low
    // memory.
    let (mut cpu, mut mem) = ends(&[0xdd, 0x03, 0xdd, 0x1e, 0x0f, 0x0b], true);
    (cpu.gpr[RBX], cpu.gpr[RSI]) = (0xffff_fffc, 0x6000);
    go(&mut cpu, &mut mem, 10);
    assert_eq!(mem.low[0x6000..0x6008], [0x1c, 0x1d, 0x1e, 0x1f, 0x10, 0x11, 0x12, 0x13]);
    // Code across 4 GiB: mov eax, imm32 at 0xfffffffd takes its last two
    // bytes from address 0; rip wraps to 2.
    let (mut cpu, mut mem) = ends(&[], true);
    mem.top[0xffd..].copy_from_slice(&[0xb8, 0xaa, 0xbb]);
    mem.low[..4].copy_from_slice(&[0xcc, 0xdd, 0x0f, 0x0b]);
    cpu.rip = 0xffff_fffd;
    match go(&mut cpu, &mut mem, 10) {
        Exit::Exception { vector, .. } => assert_eq!((vector, cpu.rip), (UD, 2)),
        e => panic!("{e:?}"),
    }
    assert_eq!(cpu.gpr[RAX], 0xddcc_bbaa);

    // The null page unmapped: #PF at 0, and a store writes nothing.
    let (mut cpu, mut mem) = ends(&[0x8b, 0x03], false);
    cpu.gpr[RBX] = edge;
    match go(&mut cpu, &mut mem, 10) {
        Exit::Exception { vector, error, cr2 } => {
            assert_eq!((vector, error, cr2), (PF, 4, Some(0)))
        }
        e => panic!("{e:?}"),
    }
    let (mut cpu, mut mem) = ends(&[0x89, 0x03], false);
    (cpu.gpr[RBX], cpu.gpr[RAX]) = (edge, 0xaabb_ccdd);
    match go(&mut cpu, &mut mem, 10) {
        Exit::Exception { vector, error, cr2 } => {
            assert_eq!((vector, error, cr2), (PF, 6, Some(0)))
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(mem.top[0xffe..], [0x1e, 0x1f]);
    // 64-bit code does not wrap: the same load reads past 4 GiB.
    let (mut cpu, mut mem) = ends(&[0x8b, 0x03, 0x0f, 0x0b], false);
    (cpu.cs, cpu.gpr[RBX]) = (CS64, edge);
    go(&mut cpu, &mut mem, 10);
    assert_eq!(cpu.gpr[RAX], 0x4140_1f1e);
}
