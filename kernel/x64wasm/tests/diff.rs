//! The translator against the interpreter (ROADMAP WA milestone 6;
//! ARCHITECTURE "The translator to WebAssembly", tests): translated modules run for real
//! in Node (tests/run.mjs: a shared WebAssembly.Memory holding the
//! context block, the software TLB and the guest's pages, the
//! dispatcher's loop over NEXT exits), and their results must be
//! `x64emu`'s, exactly: registers, rip, RFLAGS and every byte of memory,
//! after as many instructions as the translated code retired.
//!
//! - `forms`: each translated instruction form (every size, register,
//!   memory and immediate operands) from random and edge-case registers
//!   and flags (a flags record of every operation, not only RFLAGS'
//!   bits), as kernel/x64jit's native cases.
//! - `random_programs`: random instruction streams (the translated forms
//!   and others the interpreter keeps) over memory with read-only and
//!   missing pages: translated = interpreted up to wherever the module
//!   left, faults included.
//! - `loops`: chained blocks (a loop, calls and returns inside a module).
//! - `helpers`: the module's `status` and `mulhu` against
//!   `Flags::status` and a 128-bit product.
//!
//! Node is found as `node` (X64WASM_NODE names another binary).

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::process::Command;

use x64emu::flags::{DF, Flags, Op, mask};
use x64emu::{Bus, Cpu, Exit, MemFault};
use x64wasm::ctx::{self, Ctx, exit};
use x64wasm::translate::{self, Code, Options, Refused};

const PAGE: u64 = 0x1000;
// Each page in its own TLB slot.
const CODE: u64 = 0x1000_0000;
const DATA: u64 = 0x2001_0000;
const RO: u64 = 0x2002_0000;
const STACK: u64 = 0x3003_0000;

// ---- the guest -----------------------------------------------------------------

#[derive(Clone)]
struct Page {
    bytes: Box<[u8; 4096]>,
    read: bool,
    write: bool,
    exec: bool,
    seed: u32,
    /// Its bytes are not its seed's any more (`poke`).
    poked: bool,
}

fn page_bytes(seed: u32) -> Box<[u8; 4096]> {
    let mut b = Box::new([0u8; 4096]);
    let mut x = if seed == 0 { 1 } else { seed };
    for v in b.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *v = x as u8;
    }
    b
}

#[derive(Clone, Default)]
struct Guest {
    pages: BTreeMap<u64, Page>,
}

impl Guest {
    fn map(&mut self, at: u64, n: u64, write: bool, exec: bool, seed: u32) {
        for k in 0..n {
            let s = seed.wrapping_add(k as u32 * 7919);
            self.pages.insert(
                at + k * PAGE,
                Page { bytes: page_bytes(s), read: true, write, exec, seed: s, poked: false },
            );
        }
    }

    fn poke(&mut self, at: u64, data: &[u8]) {
        for (k, &b) in data.iter().enumerate() {
            let a = at + k as u64;
            let p = self.pages.get_mut(&(a & !(PAGE - 1))).expect("mapped");
            p.bytes[(a % PAGE) as usize] = b;
            p.poked = true;
        }
    }

    fn page(&mut self, addr: u64, write: bool, exec: bool) -> Result<&mut Page, bool> {
        match self.pages.get_mut(&(addr & !(PAGE - 1))) {
            None => Err(false),
            Some(p) if (write && !p.write) || (exec && !p.exec) || !p.read => Err(true),
            Some(p) => Ok(p),
        }
    }
}

impl Bus for Guest {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        for (k, out) in buf.iter_mut().enumerate() {
            let a = addr.wrapping_add(k as u64);
            match self.page(a, false, false) {
                Ok(p) => *out = p.bytes[(a % PAGE) as usize],
                Err(present) => {
                    return Err(MemFault { addr: a, present, write: false, fetch: false });
                }
            }
        }
        Ok(())
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        for k in 0..data.len() {
            let a = addr.wrapping_add(k as u64);
            if let Err(present) = self.page(a, true, false) {
                return Err(MemFault { addr: a, present, write: true, fetch: false });
            }
        }
        for (k, &b) in data.iter().enumerate() {
            let a = addr.wrapping_add(k as u64);
            self.page(a, true, false).expect("checked").bytes[(a % PAGE) as usize] = b;
        }
        Ok(())
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let n = buf.len();
        for (k, out) in buf.iter_mut().enumerate() {
            let a = addr.wrapping_add(k as u64);
            match self.page(a, false, true) {
                Ok(p) => *out = p.bytes[(a % PAGE) as usize],
                Err(present) => {
                    return (k, Some(MemFault { addr: a, present, write: false, fetch: true }));
                }
            }
        }
        (n, None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let n = usize::from(size);
        for k in 0..n {
            let a = addr.wrapping_add(k as u64);
            if let Err(present) = self.page(a, true, false) {
                return Err(MemFault { addr: a, present, write: true, fetch: false });
            }
        }
        let mut b = [0u8; 16];
        Bus::load(self, addr, &mut b[..n])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            Bus::store(self, addr, &new.to_le_bytes()[..n])?;
        }
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0x1234
    }
}

impl Code for Guest {
    fn fetch(&mut self, rip: u64, buf: &mut [u8; 15]) -> usize {
        Bus::fetch(self, rip, buf).0
    }
}

/// The pages every case has: code (2), data (2), read-only (1), stack (2).
fn layout(seed: u32) -> Guest {
    let mut g = Guest::default();
    g.map(CODE, 2, false, true, seed);
    g.map(DATA, 2, true, false, seed.wrapping_add(1));
    g.map(RO, 1, false, false, seed.wrapping_add(2));
    g.map(STACK, 2, true, false, seed.wrapping_add(3));
    g
}

// ---- random numbers -------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// A value drawn towards the edges of the sizes.
    fn operand(&mut self) -> u64 {
        match self.below(9) {
            0 => 0,
            1 => u64::MAX,
            2 => [0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff]
                [self.below(9) as usize],
            3 => 0x8000_0000_0000_0000 | self.below(4),
            4 => 0x7fff_ffff_ffff_ffff - self.below(4),
            5 => self.below(0x200),
            6 => self.below(70),
            _ => self.next(),
        }
    }
}

/// A random flags record: RFLAGS' bits, or what an operation left.
fn flags(rng: &mut Rng) -> Flags {
    let df = if rng.below(6) == 0 { DF } else { 0 };
    if rng.below(3) == 0 {
        let mut s = 0x202 | df;
        for f in [1u64, 4, 0x10, 0x40, 0x80, 0x800] {
            if rng.below(2) == 1 {
                s |= f;
            }
        }
        return Flags::new(s);
    }
    let size = [1u8, 2, 4, 8][rng.below(4) as usize];
    let (a, b) = (rng.operand(), rng.operand());
    let c = rng.below(2);
    let mut f = Flags::new(0x202 | df);
    match rng.below(7) {
        0 => f.set(Op::Add, size, a, b, a.wrapping_add(b)),
        1 => f.set_carry(Op::Adc, size, a, b, a.wrapping_add(b).wrapping_add(c), c != 0),
        2 => f.set(Op::Sub, size, a, b, a.wrapping_sub(b)),
        3 => f.set_carry(Op::Sbb, size, a, b, a.wrapping_sub(b).wrapping_sub(c), c != 0),
        4 => f.set(Op::Logic, size, a, b, a & b),
        5 => f.set_carry(Op::Inc, size, a, 1, a.wrapping_add(1), c != 0),
        _ => f.set_carry(Op::Dec, size, a, 1, a.wrapping_sub(1), c != 0),
    }
    f
}

/// A thread's state: registers drawn towards the edges, rsi and rdi
/// into the data, r12 a small index, rsp (and often rbp) into the stack.
fn state(rng: &mut Rng) -> Cpu {
    let mut cpu = Cpu { fs_base: DATA, gs_base: DATA + 0x800, ..Cpu::default() };
    for g in cpu.gpr.iter_mut() {
        *g = rng.operand();
    }
    if rng.below(4) == 0 {
        cpu.gpr[2] = rng.below(16);
    }
    cpu.gpr[6] = DATA + 0x100 + rng.below(0x1c00);
    cpu.gpr[7] = DATA + 0x80 + rng.below(0x1e00);
    cpu.gpr[12] = rng.below(0x100);
    cpu.gpr[4] = (STACK + 0x800 + rng.below(0x700)) & !7;
    if rng.below(2) == 0 {
        cpu.gpr[5] = (STACK + 0x100 + rng.below(0x600)) & !7;
    }
    cpu.rip = CODE;
    cpu.flags = flags(rng);
    cpu
}

// ---- the batch run in Node ---------------------------------------------------------

struct Case {
    name: usize,
    blocks: Vec<u64>,
    cpu: Cpu,
    guest: Guest,
    budget: i64,
}

#[derive(Default)]
struct Batch {
    input: String,
    modules: usize,
    pages: HashMap<String, ()>,
    cases: Vec<Case>,
}

struct Outcome {
    exit: i32,
    calls: u32,
    ctx: Ctx,
    changed: Vec<(u64, u8)>,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

impl Batch {
    fn module(&mut self, bytes: &[u8]) -> usize {
        let _ = writeln!(self.input, "M {}", hex(bytes));
        self.modules += 1;
        self.modules - 1
    }

    fn case(
        &mut self,
        name: usize,
        module: usize,
        m: &translate::Module,
        cpu: Cpu,
        guest: &Guest,
        budget: i64,
    ) {
        self.case_stop(name, module, m, cpu, guest, budget, 0);
    }

    /// A case whose stop word holds `stop & 1`, the space's generation
    /// moved since its TLB was filled when `stop & 2`.
    #[allow(clippy::too_many_arguments)]
    fn case_stop(
        &mut self,
        name: usize,
        module: usize,
        m: &translate::Module,
        cpu: Cpu,
        guest: &Guest,
        budget: i64,
        stop: u32,
    ) {
        let mut c = Ctx::default();
        c.load(&cpu);
        c.budget = budget;
        let entry = m.block_at(cpu.rip).expect("the entry is a block");
        let blocks: Vec<String> = m.blocks.iter().map(|b| format!("{:x}", b.rip)).collect();
        let mut pages = Vec::new();
        for (va, p) in &guest.pages {
            let id = if p.poked {
                format!("h{:016x}", fnv(&p.bytes[..]))
            } else {
                format!("s{}", p.seed)
            };
            if self.pages.insert(id.clone(), ()).is_none() {
                if p.poked {
                    let _ = writeln!(self.input, "P {id} h {}", hex(&p.bytes[..]));
                } else {
                    let _ = writeln!(self.input, "P {id} s {}", p.seed);
                }
            }
            pages.push(format!("{va:x}:{}:{}:{id}", u8::from(p.read), u8::from(p.write)));
        }
        let _ = writeln!(
            self.input,
            "C {module} {entry} {} {} {} {} {}",
            hex(&c.to_bytes()),
            blocks.join(","),
            pages.join(";"),
            stop & 1,
            stop >> 1,
        );
        self.cases.push(Case {
            name,
            blocks: m.blocks.iter().map(|b| b.rip).collect(),
            cpu,
            guest: guest.clone(),
            budget,
        });
    }

    fn run(&self, tag: &str) -> Vec<Outcome> {
        let dir = tmp_dir();
        let input = dir.join(format!("x64wasm-{tag}.in"));
        let output = dir.join(format!("x64wasm-{tag}.out"));
        std::fs::write(&input, &self.input).unwrap();
        let node = std::env::var("X64WASM_NODE").unwrap_or_else(|_| "node".into());
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/run.mjs");
        let st =
            Command::new(&node).arg(script).arg(&input).arg(&output).status().unwrap_or_else(|e| {
                panic!("x64wasm's tests run translated code in Node ({node}): {e}")
            });
        assert!(st.success(), "{node} {script} failed: {st}");
        let text = std::fs::read_to_string(&output).unwrap();
        let mut lines = text.lines();
        let v = lines.next().unwrap();
        assert_eq!(v, format!("validated {}", self.modules), "every module validated");
        let mut out = Vec::new();
        for l in lines {
            let mut f = l.split(' ');
            let exit = f.next().unwrap().parse().unwrap();
            let calls = f.next().unwrap().parse().unwrap();
            let b = unhex(f.next().unwrap());
            let ctx = Ctx::from_bytes(b.as_slice().try_into().unwrap());
            let changed = f
                .next()
                .unwrap_or("")
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let (a, v) = s.split_once(':').unwrap();
                    (u64::from_str_radix(a, 16).unwrap(), v.parse().unwrap())
                })
                .collect();
            out.push(Outcome { exit, calls, ctx, changed });
        }
        assert_eq!(out.len(), self.cases.len());
        out
    }
}

/// Where the runner's input and output go (kept after the run: a failing
/// case's are what explains it). Cargo makes the directory when it builds
/// the test, so it is gone if target/tmp was cleaned since: made again.
fn tmp_dir() -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    dir
}

/// FNV-1a, 64 bits: a page's identity in the runner's input.
fn fnv(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// What a case checked.
#[derive(Debug, Default, Clone, Copy)]
struct Tally {
    cases: u64,
    /// Instructions the translated code retired (each checked).
    retired: u64,
    /// Cases that retired at least one instruction.
    ran: u64,
    exits: [u64; 6],
}

/// Compares one outcome with the interpreter run for as many
/// instructions as the translated code retired.
fn check(case: &Case, out: &Outcome, tally: &mut Tally) -> Result<(), String> {
    tally.cases += 1;
    if !(exit::NEXT..=exit::BUDGET).contains(&out.exit) {
        return Err(format!("exit code {}", out.exit));
    }
    tally.exits[out.exit as usize] += 1;
    let retired = case.budget - out.ctx.budget;
    if retired < 0 || out.ctx.budget > case.budget {
        return Err(format!("budget {} -> {}", case.budget, out.ctx.budget));
    }
    let mut got = case.cpu.clone();
    out.ctx.store(&mut got).map_err(|e| format!("a flags record it cannot have: {e}"))?;
    let mut want = case.cpu.clone();
    let mut g = case.guest.clone();
    if retired > 0 {
        let e = x64emu::run(&mut want, &mut g, retired as u64);
        if e != Exit::Budget {
            return Err(format!(
                "the interpreter stopped by {e:?} at {:#x} within the {retired} instructions translated code retired",
                want.rip
            ));
        }
        tally.ran += 1;
        tally.retired += retired as u64;
    }
    if out.exit == exit::NEXT
        && case.blocks.contains(&got.rip)
        && out.calls < 1000
        && got.rflags() & x64emu::flags::TF == 0
    {
        return Err(format!("a NEXT exit to {:#x}, a block of its own module", got.rip));
    }
    let mut diffs = String::new();
    for r in 0..16 {
        if got.gpr[r] != want.gpr[r] {
            let _ = write!(diffs, " r{r}: {:#x} want {:#x};", got.gpr[r], want.gpr[r]);
        }
    }
    if got.rip != want.rip {
        let _ = write!(diffs, " rip: {:#x} want {:#x};", got.rip, want.rip);
    }
    if got.rflags() != want.rflags() {
        let _ = write!(diffs, " rflags: {:#x} want {:#x};", got.rflags(), want.rflags());
    }
    let mut mem = case.guest.clone();
    for &(a, v) in &out.changed {
        mem.pages.get_mut(&(a & !(PAGE - 1))).unwrap().bytes[(a % PAGE) as usize] = v;
    }
    for (va, p) in &g.pages {
        if mem.pages[va].bytes[..] != p.bytes[..] {
            let k = (0..4096).find(|&k| mem.pages[va].bytes[k] != p.bytes[k]).unwrap();
            let _ = write!(
                diffs,
                " memory at {:#x}: {:#x} want {:#x};",
                va + k as u64,
                mem.pages[va].bytes[k],
                p.bytes[k]
            );
        }
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "after {retired} instructions (exit {}, {} calls):{diffs} from {:x?} flags {:x?}",
            out.exit, out.calls, case.cpu.gpr, case.cpu.flags
        ))
    }
}

fn opts() -> Options {
    Options::default()
}

// ---- instruction forms -------------------------------------------------------------------

/// A memory operand form.
#[derive(Clone, Copy)]
enum M {
    /// [rsi + 0x10]
    Rsi,
    /// [rsp + 8]
    Rsp,
    /// [rsi + r12*4 + 8]
    Sib,
    /// [rip + disp32] into the data.
    RipRel,
    /// 67: [esi + 0x10]
    Addr32,
    /// FS: [0x10]
    Fs,
    /// GS: [0x18]
    Gs,
}

#[derive(Clone, Copy)]
enum Rm {
    Reg(u8),
    Mem(M),
}

/// An instruction's bytes: prefixes, REX (W, and R/X/B as the operands
/// need; `rex` forces one), the opcode, ModRM (and SIB, displacement),
/// the immediate.
fn enc(p66: bool, w: bool, rex: bool, opcode: &[u8], reg: u8, rm: Rm, imm: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    match rm {
        Rm::Mem(M::Addr32) => b.push(0x67),
        Rm::Mem(M::Fs) => b.push(0x64),
        Rm::Mem(M::Gs) => b.push(0x65),
        _ => {}
    }
    if p66 {
        b.push(0x66);
    }
    let (rb, xb) = match rm {
        Rm::Reg(r) => (r >> 3, 0),
        Rm::Mem(M::Sib) => (0, 1),
        Rm::Mem(_) => (0, 0),
    };
    let rexb = (u8::from(w) << 3) | ((reg >> 3) << 2) | (xb << 1) | rb;
    if rexb != 0 || rex {
        b.push(0x40 | rexb);
    }
    // A mandatory F3 goes before REX: callers put it in `opcode` only
    // when there is no REX (see `f3`).
    b.extend_from_slice(opcode);
    let r = (reg & 7) << 3;
    let mut rip_at = None;
    match rm {
        Rm::Reg(x) => b.push(0xc0 | r | (x & 7)),
        Rm::Mem(M::Rsi | M::Addr32) => b.extend_from_slice(&[0x46 | r, 0x10]),
        Rm::Mem(M::Rsp) => b.extend_from_slice(&[0x44 | r, 0x24, 0x08]),
        Rm::Mem(M::Sib) => b.extend_from_slice(&[0x44 | r, 0xa6, 0x08]),
        Rm::Mem(M::RipRel) => {
            b.push(0x05 | r);
            rip_at = Some(b.len());
            b.extend_from_slice(&[0, 0, 0, 0]);
        }
        Rm::Mem(M::Fs) => b.extend_from_slice(&[0x04 | r, 0x25, 0x10, 0, 0, 0]),
        Rm::Mem(M::Gs) => b.extend_from_slice(&[0x04 | r, 0x25, 0x18, 0, 0, 0]),
    }
    b.extend_from_slice(imm);
    if let Some(at) = rip_at {
        let next = CODE + b.len() as u64;
        let disp = (DATA + 0x40).wrapping_sub(next) as u32;
        b[at..at + 4].copy_from_slice(&disp.to_le_bytes());
    }
    b
}

/// An F3-prefixed 0F instruction (F3 before REX).
fn f3(p66: bool, w: bool, op: u8, reg: u8, rm: Rm) -> Vec<u8> {
    let mut b = enc(p66, w, false, &[0x0f, op], reg, rm, &[]);
    let at = usize::from(matches!(rm, Rm::Mem(M::Addr32 | M::Fs | M::Gs))) + usize::from(p66);
    b.insert(at, 0xf3);
    b
}

struct Form {
    name: String,
    bytes: Vec<u8>,
    /// The first instruction is translated (else the interpreter's).
    translated: bool,
}

/// (66, REX.W, size) of the four operand sizes; 8 bits uses the even
/// opcode.
const SIZES: [(bool, bool, u8); 4] =
    [(false, false, 1), (true, false, 2), (false, false, 4), (false, true, 8)];

fn reg_pairs(size: u8) -> Vec<(u8, u8)> {
    let mut v = vec![(0, 1), (2, 3), (1, 1), (8, 13)];
    if size == 1 {
        v.push((4, 6)); // AH, DH without REX
        v.push((7, 5)); // BH, CH
    }
    v
}

const MEMS: [M; 3] = [M::Rsi, M::Sib, M::RipRel];

#[allow(clippy::too_many_lines)]
fn forms() -> Vec<Form> {
    let mut v: Vec<Form> = Vec::new();
    let mut add =
        |name: String, bytes: Vec<u8>, translated: bool| v.push(Form { name, bytes, translated });
    let imm_of =
        |size: u8, x: u64| -> Vec<u8> { x.to_le_bytes()[..usize::from(size.min(4))].to_vec() };
    // ALU.
    for op in 0..8u8 {
        for (p66, w, size) in SIZES {
            let odd = u8::from(size != 1);
            for (reg, rm) in reg_pairs(size) {
                add(
                    format!("alu{op} rm,r {size} r{rm},r{reg}"),
                    enc(p66, w, false, &[op * 8 + odd], reg, Rm::Reg(rm), &[]),
                    true,
                );
                add(
                    format!("alu{op} r,rm {size} r{reg},r{rm}"),
                    enc(p66, w, false, &[op * 8 + 2 + odd], reg, Rm::Reg(rm), &[]),
                    true,
                );
            }
            if size == 1 {
                add(
                    format!("alu{op} rm,r 1 spl,sil"),
                    enc(false, false, true, &[op * 8], 4, Rm::Reg(6), &[]),
                    true,
                );
            }
            for m in MEMS {
                add(
                    format!("alu{op} m,r {size}"),
                    enc(p66, w, false, &[op * 8 + odd], 2, Rm::Mem(m), &[]),
                    true,
                );
                add(
                    format!("alu{op} r,m {size}"),
                    enc(p66, w, false, &[op * 8 + 2 + odd], 1, Rm::Mem(m), &[]),
                    true,
                );
            }
            for x in [0x7fu64, 0x80, 0x8000_0001] {
                let mut b = Vec::new();
                if p66 {
                    b.push(0x66);
                }
                if w {
                    b.push(0x48);
                }
                b.push(op * 8 + 4 + odd);
                b.extend(imm_of(if size == 8 { 4 } else { size }, x));
                add(format!("alu{op} acc,imm {size} {x:#x}"), b, true);
            }
            for x in [0x01u64, 0x80, 0xff] {
                let opc = if size == 1 { 0x80 } else { 0x83 };
                add(
                    format!("alu{op} rm,imm8 {size} {x:#x}"),
                    enc(p66, w, false, &[opc], op, Rm::Reg(1), &[x as u8]),
                    true,
                );
                add(
                    format!("alu{op} m,imm8 {size} {x:#x}"),
                    enc(p66, w, false, &[opc], op, Rm::Mem(M::Rsi), &[x as u8]),
                    true,
                );
            }
            if size != 1 {
                let x = if size == 2 { 0x8234 } else { 0x8000_0000 };
                add(
                    format!("alu{op} rm,imm {size}"),
                    enc(p66, w, false, &[0x81], op, Rm::Reg(2), &imm_of(size, x)),
                    true,
                );
                add(
                    format!("alu{op} m,imm {size}"),
                    enc(p66, w, false, &[0x81], op, Rm::Mem(M::Sib), &imm_of(size, x)),
                    true,
                );
            }
            // LOCK: the interpreter's.
            add(
                format!("lock alu{op} m,r {size}"),
                [vec![0xf0], enc(p66, w, false, &[op * 8 + odd], 2, Rm::Mem(M::Rsi), &[])].concat(),
                false,
            );
        }
    }
    for (p66, w, size) in SIZES {
        let odd = u8::from(size != 1);
        // TEST.
        for (reg, rm) in reg_pairs(size) {
            add(
                format!("test {size} r{rm},r{reg}"),
                enc(p66, w, false, &[0x84 + odd], reg, Rm::Reg(rm), &[]),
                true,
            );
        }
        add(
            format!("test {size} m,r"),
            enc(p66, w, false, &[0x84 + odd], 3, Rm::Mem(M::Rsi), &[]),
            true,
        );
        add(
            format!("test {size} rm,imm"),
            enc(p66, w, false, &[0xf6 + odd], 0, Rm::Reg(1), &imm_of(size, 0x8081_8283)),
            true,
        );
        add(
            format!("test {size} m,imm"),
            enc(p66, w, false, &[0xf6 + odd], 0, Rm::Mem(M::Rsi), &imm_of(size, 0x0f0f_0f0f)),
            true,
        );
        // Group 3: NOT, NEG, MUL, IMUL, DIV, IDIV.
        for ext in 2..8u8 {
            for rm in [Rm::Reg(1), Rm::Reg(3), Rm::Reg(0), Rm::Mem(M::Rsi)] {
                add(
                    format!("grp3/{ext} {size}"),
                    enc(p66, w, false, &[0xf6 + odd], ext, rm, &[]),
                    true,
                );
            }
            if size == 1 {
                add(
                    format!("grp3/{ext} 1 bh"),
                    enc(false, false, false, &[0xf6], ext, Rm::Reg(7), &[]),
                    true,
                );
            }
        }
        // INC, DEC.
        for ext in 0..2u8 {
            for rm in [Rm::Reg(1), Rm::Reg(9), Rm::Mem(M::Rsi), Rm::Mem(M::RipRel)] {
                add(
                    format!("incdec/{ext} {size}"),
                    enc(p66, w, false, &[0xfe + odd], ext, rm, &[]),
                    true,
                );
            }
        }
        // Shifts and rotates.
        let bits = u64::from(size) * 8;
        for ext in [0u8, 1, 4, 5, 6, 7] {
            for rm in [Rm::Reg(0), Rm::Reg(2), Rm::Mem(M::Rsi)] {
                add(
                    format!("shift/{ext} {size} by 1"),
                    enc(p66, w, false, &[0xd0 + odd], ext, rm, &[]),
                    true,
                );
                add(
                    format!("shift/{ext} {size} by cl"),
                    enc(p66, w, false, &[0xd2 + odd], ext, rm, &[]),
                    true,
                );
                for c in [0u64, 1, 3, bits - 1, bits, 0x21, 0x3f] {
                    add(
                        format!("shift/{ext} {size} by {c}"),
                        enc(p66, w, false, &[0xc0 + odd], ext, rm, &[c as u8]),
                        true,
                    );
                }
            }
        }
        for ext in [2u8, 3] {
            add(
                format!("rcl/rcr/{ext} {size}"),
                enc(p66, w, false, &[0xd0 + odd], ext, Rm::Reg(0), &[]),
                false,
            );
        }
        // MOV.
        for (reg, rm) in reg_pairs(size) {
            add(
                format!("mov {size} r{rm},r{reg}"),
                enc(p66, w, false, &[0x88 + odd], reg, Rm::Reg(rm), &[]),
                true,
            );
            add(
                format!("mov {size} r{reg},r{rm}"),
                enc(p66, w, false, &[0x8a + odd], reg, Rm::Reg(rm), &[]),
                true,
            );
        }
        for m in [M::Rsi, M::Rsp, M::Sib, M::RipRel, M::Addr32, M::Fs, M::Gs] {
            add(
                format!("mov {size} m,r"),
                enc(p66, w, false, &[0x88 + odd], 2, Rm::Mem(m), &[]),
                true,
            );
            add(
                format!("mov {size} r,m"),
                enc(p66, w, false, &[0x8a + odd], 3, Rm::Mem(m), &[]),
                true,
            );
        }
        add(
            format!("mov {size} rm,imm"),
            enc(p66, w, false, &[0xc6 + odd], 0, Rm::Reg(3), &imm_of(size, 0x8765_4321)),
            true,
        );
        add(
            format!("mov {size} m,imm"),
            enc(p66, w, false, &[0xc6 + odd], 0, Rm::Mem(M::Rsp), &imm_of(size, 0x8765_4321)),
            true,
        );
        // MOV r, imm (B0/B8): 8-bit to AH, and the full-width forms.
        let mut b = Vec::new();
        if p66 {
            b.push(0x66);
        }
        if w {
            b.push(0x49);
        }
        if size == 1 {
            b.extend_from_slice(&[0xb4, 0x9c]);
        } else {
            b.push(0xb9);
            b.extend_from_slice(&0xfedc_ba98_7654_3210u64.to_le_bytes()[..usize::from(size)]);
        }
        add(format!("mov {size} r,imm"), b, true);
        // moffs.
        let mut b = Vec::new();
        if p66 {
            b.push(0x66);
        }
        if w {
            b.push(0x48);
        }
        b.push(0xa0 + odd);
        b.extend_from_slice(&(DATA + 0x23).to_le_bytes());
        add(format!("mov {size} acc,moffs"), b.clone(), true);
        let at = b.len() - 9;
        b[at] = 0xa2 + odd;
        add(format!("mov {size} moffs,acc"), b, true);
        // XCHG.
        for (reg, rm) in reg_pairs(size) {
            add(
                format!("xchg {size} r{rm},r{reg}"),
                enc(p66, w, false, &[0x86 + odd], reg, Rm::Reg(rm), &[]),
                true,
            );
        }
        add(
            format!("xchg {size} m,r"),
            enc(p66, w, false, &[0x86 + odd], 2, Rm::Mem(M::Rsi), &[]),
            false,
        );
        // MOVSX/MOVZX (destinations of 16, 32, 64 bits).
        if size != 1 {
            for op in [0xb6u8, 0xb7, 0xbe, 0xbf] {
                for rm in [Rm::Reg(1), Rm::Reg(6), Rm::Reg(12), Rm::Mem(M::Rsi)] {
                    add(
                        format!("movx {op:#x} {size}"),
                        enc(p66, w, false, &[0x0f, op], 2, rm, &[]),
                        true,
                    );
                }
            }
            // CMOVcc, IMUL r, r/m, BSF/BSR/POPCNT, BT.
            for cc in 0..16u8 {
                add(
                    format!("cmov{cc:x} {size}"),
                    enc(p66, w, false, &[0x0f, 0x40 + cc], 0, Rm::Reg(1), &[]),
                    true,
                );
                add(
                    format!("cmov{cc:x} {size} m"),
                    enc(p66, w, false, &[0x0f, 0x40 + cc], 9, Rm::Mem(M::Rsi), &[]),
                    true,
                );
            }
            for rm in [Rm::Reg(1), Rm::Reg(0), Rm::Mem(M::Rsi)] {
                add(
                    format!("imul r,rm {size}"),
                    enc(p66, w, false, &[0x0f, 0xaf], 0, rm, &[]),
                    true,
                );
                add(
                    format!("imul r,rm,imm8 {size}"),
                    enc(p66, w, false, &[0x6b], 2, rm, &[0x85]),
                    true,
                );
                add(
                    format!("imul r,rm,imm {size}"),
                    enc(p66, w, false, &[0x69], 2, rm, &imm_of(size, 0x8001_0203)),
                    true,
                );
                for op in [0xbcu8, 0xbd] {
                    add(
                        format!("bsx {op:#x} {size}"),
                        enc(p66, w, false, &[0x0f, op], 2, rm, &[]),
                        true,
                    );
                    add(format!("f3 bsx {op:#x} {size}"), f3(p66, w, op, 2, rm), true);
                }
                add(format!("popcnt {size}"), f3(p66, w, 0xb8, 2, rm), true);
            }
            for op in [0xa3u8, 0xab, 0xb3, 0xbb] {
                add(
                    format!("bt {op:#x} {size} reg"),
                    enc(p66, w, false, &[0x0f, op], 1, Rm::Reg(0), &[]),
                    true,
                );
                add(
                    format!("bt {op:#x} {size} mem"),
                    enc(p66, w, false, &[0x0f, op], 12, Rm::Mem(M::Rsi), &[]),
                    true,
                );
            }
            for ext in 4..8u8 {
                for x in [3u8, 0x25, 0x47] {
                    add(
                        format!("bt imm/{ext} {size} {x}"),
                        enc(p66, w, false, &[0x0f, 0xba], ext, Rm::Reg(2), &[x]),
                        true,
                    );
                    add(
                        format!("bt imm/{ext} {size} m {x}"),
                        enc(p66, w, false, &[0x0f, 0xba], ext, Rm::Mem(M::Rsi), &[x]),
                        true,
                    );
                }
            }
            // LEA.
            for m in [M::Rsi, M::Rsp, M::Sib, M::RipRel, M::Addr32] {
                add(format!("lea {size}"), enc(p66, w, false, &[0x8d], 3, Rm::Mem(m), &[]), true);
            }
            add(
                format!("lea {size} seg"),
                enc(p66, w, false, &[0x8d], 3, Rm::Mem(M::Fs), &[]),
                true,
            );
            // MOVSXD and its narrower forms.
            for rm in [Rm::Reg(1), Rm::Mem(M::Rsi)] {
                add(format!("movsxd {size}"), enc(p66, w, false, &[0x63], 0, rm, &[]), true);
            }
            // CBW/CWDE/CDQE, CWD/CDQ/CQO.
            let mut b = Vec::new();
            if p66 {
                b.push(0x66);
            }
            if w {
                b.push(0x48);
            }
            b.push(0x98);
            add(format!("cbw {size}"), b.clone(), true);
            *b.last_mut().unwrap() = 0x99;
            add(format!("cwd {size}"), b.clone(), true);
            // XCHG with rAX.
            *b.last_mut().unwrap() = 0x93;
            add(format!("xchg {size} rax,rbx"), b.clone(), true);
        }
    }
    // SETcc, Jcc.
    for cc in 0..16u8 {
        add(
            format!("set{cc:x} cl"),
            enc(false, false, false, &[0x0f, 0x90 + cc], 0, Rm::Reg(1), &[]),
            true,
        );
        add(
            format!("set{cc:x} ah"),
            enc(false, false, false, &[0x0f, 0x90 + cc], 0, Rm::Reg(4), &[]),
            true,
        );
        add(
            format!("set{cc:x} m"),
            enc(false, false, false, &[0x0f, 0x90 + cc], 0, Rm::Mem(M::Rsi), &[]),
            true,
        );
        add(format!("j{cc:x} rel8"), vec![0x70 + cc, 1, 0xcc], true);
        add(format!("j{cc:x} rel32"), vec![0x0f, 0x80 + cc, 1, 0, 0, 0, 0xcc], true);
    }
    // After an operation: CMP then each condition (the fast paths).
    for (p66, w, size) in SIZES {
        let odd = u8::from(size != 1);
        for cc in 0..16u8 {
            let cmp = enc(p66, w, false, &[0x38 + odd], 2, Rm::Reg(1), &[]);
            add(format!("cmp {size}; j{cc:x}"), [cmp, vec![0x70 + cc, 1, 0xcc]].concat(), true);
            let test = enc(p66, w, false, &[0x84 + odd], 2, Rm::Reg(1), &[]);
            add(
                format!("test {size}; set{cc:x}"),
                [test, vec![0x0f, 0x90 + cc, 0xc0]].concat(),
                true,
            );
            let add_ = enc(p66, w, false, &[odd], 2, Rm::Reg(1), &[]);
            add(
                format!("add {size}; cmov{cc:x}"),
                [add_, vec![0x48, 0x0f, 0x40 + cc, 0xd9]].concat(),
                true,
            );
            let sub = enc(p66, w, false, &[0x28 + odd], 2, Rm::Reg(1), &[]);
            add(format!("sub {size}; adc"), [sub, vec![0x48, 0x11, 0xd8]].concat(), true);
            let inc = enc(p66, w, false, &[0xfe + odd], 0, Rm::Reg(1), &[]);
            add(format!("inc {size}; j{cc:x}"), [inc, vec![0x70 + cc, 1, 0xcc]].concat(), true);
            let dec = enc(p66, w, false, &[0xfe + odd], 1, Rm::Reg(1), &[]);
            add(
                format!("dec {size}; sbb; j{cc:x}"),
                [dec, vec![0x19, 0xd8, 0x70 + cc, 1, 0xcc]].concat(),
                true,
            );
            let neg = enc(p66, w, false, &[0xf6 + odd], 3, Rm::Reg(1), &[]);
            add(format!("neg {size}; j{cc:x}"), [neg, vec![0x70 + cc, 1, 0xcc]].concat(), true);
        }
    }
    // Branches, calls, the stack.
    add("jmp rel8".into(), vec![0xeb, 1, 0xcc, 0xcc], true);
    add("jmp rel32".into(), vec![0xe9, 1, 0, 0, 0, 0xcc, 0xcc], true);
    add("call rel32".into(), vec![0xe8, 1, 0, 0, 0, 0xcc, 0xcc], true);
    add("call rel32 far".into(), vec![0xe8, 0, 0, 0, 0x10], true);
    add("ret".into(), vec![0xc3], true);
    add("rep ret".into(), vec![0xf3, 0xc3], true);
    add("ret imm".into(), vec![0xc2, 0x10, 0x00], true);
    add("66 ret".into(), vec![0x66, 0xc3], false);
    for rm in [Rm::Reg(0), Rm::Reg(11), Rm::Mem(M::Rsi), Rm::Mem(M::Rsp)] {
        add("call r/m".into(), enc(false, false, false, &[0xff], 2, rm, &[]), true);
        add("jmp r/m".into(), enc(false, false, false, &[0xff], 4, rm, &[]), true);
        add("push r/m".into(), enc(false, false, false, &[0xff], 6, rm, &[]), true);
    }
    for r in 0..8u8 {
        add(format!("push r{r}"), vec![0x50 + r], true);
        add(format!("push r{}", r + 8), vec![0x41, 0x50 + r], true);
        add(format!("pop r{r}"), vec![0x58 + r], true);
        add(format!("pop r{}", r + 8), vec![0x41, 0x58 + r], true);
        add(format!("bswap r{r}"), vec![0x0f, 0xc8 + r], true);
        add(format!("bswap64 r{}", r + 8), vec![0x49, 0x0f, 0xc8 + r], true);
    }
    add("pop rcx (8f)".into(), vec![0x8f, 0xc1], true);
    add("pop m".into(), vec![0x8f, 0x46, 0x10], false);
    add("push 16".into(), vec![0x66, 0x50], false);
    add("push imm8".into(), vec![0x6a, 0x80], true);
    add("push imm32".into(), vec![0x68, 0x00, 0x00, 0x00, 0x80], true);
    add("leave".into(), vec![0xc9], true);
    add("pushf".into(), vec![0x9c], true);
    add("popf".into(), vec![0x9d], true);
    add("lahf".into(), vec![0x9f], true);
    add("sahf".into(), vec![0x9e], true);
    for op in [0xf5u8, 0xf8, 0xf9, 0xfc, 0xfd] {
        add(format!("flag op {op:#x}"), vec![op], true);
    }
    add("adc after stc".into(), vec![0xf9, 0x48, 0x11, 0xc8], true);
    add("sbb after cmc".into(), vec![0xf5, 0x19, 0xc8], true);
    add("nop".into(), vec![0x90], true);
    add("66 nop".into(), vec![0x66, 0x90], true);
    add("pause".into(), vec![0xf3, 0x90], true);
    add("xchg r8,rax".into(), vec![0x41, 0x90], true);
    add("xchg rax,rax (48 90)".into(), vec![0x48, 0x90], true);
    add("nop m".into(), vec![0x0f, 0x1f, 0x44, 0x00, 0x00], true);
    add("prefetch".into(), vec![0x0f, 0x18, 0x4e, 0x10], true);
    add("endbr64".into(), vec![0xf3, 0x0f, 0x1e, 0xfa], true);
    add("mov ah, imm; mov bh, ah".into(), vec![0xb4, 0x80, 0x88, 0xe7], true);
    // What stays the interpreter's.
    add("int3".into(), vec![0xcc], false);
    add("syscall".into(), vec![0x0f, 0x05], false);
    add("rep movsb".into(), vec![0xf3, 0xa4], false);
    add("cpuid".into(), vec![0x0f, 0xa2], false);
    add("addps".into(), vec![0x0f, 0x58, 0xc1], false);
    add("ud2".into(), vec![0x0f, 0x0b], false);
    v
}

#[test]
fn forms_match_the_interpreter() {
    let states: u64 =
        std::env::var("X64WASM_STATES").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let forms = forms();
    let mut batch = Batch::default();
    let mut names = Vec::new();
    let mut wrong_coverage = Vec::new();
    for (k, form) in forms.iter().enumerate() {
        let mut guest = layout(1000 + k as u32);
        let mut code = form.bytes.clone();
        code.push(0xcc);
        guest.poke(CODE, &code);
        let m = match translate::translate(&mut guest, CODE, opts()) {
            Ok(m) => m,
            Err(Refused::Interpret(_)) => {
                if form.translated {
                    wrong_coverage.push(format!("{}: not translated", form.name));
                }
                continue;
            }
            Err(e) => panic!("{}: {e:?}", form.name),
        };
        if !form.translated {
            wrong_coverage.push(format!("{}: translated", form.name));
        }
        let mi = batch.module(&m.bytes);
        names.push(k);
        for _ in 0..states {
            let cpu = state(&mut rng);
            batch.case(k, mi, &m, cpu, &guest, 1000);
        }
    }
    assert!(wrong_coverage.is_empty(), "coverage: {wrong_coverage:#?}");
    let out = batch.run("forms");
    let mut tally = Tally::default();
    let mut failures = Vec::new();
    let mut ran: HashMap<usize, u64> = HashMap::new();
    for (case, o) in batch.cases.iter().zip(&out) {
        let before = tally.ran;
        if let Err(e) = check(case, o, &mut tally) {
            failures
                .push(format!("{} ({:02x?}): {e}", forms[case.name].name, forms[case.name].bytes));
        }
        *ran.entry(case.name).or_default() += tally.ran - before;
    }
    let verified = names.iter().filter(|k| ran.get(k).copied().unwrap_or(0) > 0).count();
    let never: Vec<&str> = names
        .iter()
        .filter(|k| ran.get(k).copied().unwrap_or(0) == 0)
        .map(|&k| forms[k].name.as_str())
        .collect();
    eprintln!(
        "forms: {} forms, {} translated, {verified} verified bit-exact (ran in at least one state); \
         {} cases, {} instructions retired and checked; exits {:?}",
        forms.len(),
        names.len(),
        tally.cases,
        tally.retired,
        tally.exits
    );
    assert!(
        failures.is_empty(),
        "{} failures, the first:\n{}",
        failures.len(),
        failures[..failures.len().min(12)].join("\n")
    );
    assert!(never.is_empty(), "translated forms that never ran: {never:?}");
}

// ---- random programs -------------------------------------------------------------------

const PRIMARY: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x28, 0x29,
    0x2a, 0x2b, 0x2c, 0x2d, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
    0x50, 0x53, 0x55, 0x58, 0x5b, 0x5d, 0x63, 0x68, 0x6a, 0x70, 0x74, 0x75, 0x76, 0x77, 0x7a, 0x7c,
    0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8d, 0x90, 0x91, 0x92,
    0x98, 0x99, 0xa8, 0xa9, 0xb0, 0xb4, 0xb8, 0xbb, 0xc6, 0xc7, 0xc9, 0xf6, 0xf7, 0xfe, 0xff, 0xfc,
    0xfd, 0xc1, 0xd1, 0xd3, 0x69, 0x6b, 0xa4, 0xa5, 0xaa, 0xab, 0xeb, 0xe8, 0xc3, 0x9c, 0x9d, 0xf5,
    0xf8, 0xf9, 0xc0, 0xd0, 0xd2, 0xc1, 0xd3, 0x9e, 0x9f,
];
const SECOND: &[u8] = &[
    0x1f, 0x40, 0x42, 0x44, 0x45, 0x46, 0x47, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x84, 0x85, 0x86,
    0x87, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xb6, 0xb7,
    0xbe, 0xbf, 0xc8, 0xcb, 0xaf, 0xa3, 0xab, 0xb1, 0xc1, 0xbc, 0xb3, 0xbb, 0xba, 0xbd, 0x18, 0x1e,
    0x0d, 0xa3, 0xba, 0xb0, 0xc0, 0xc7, 0xae, 0x10, 0x11, 0x28, 0x29, 0x58, 0xb8,
];

/// One random instruction (its bytes), or None if it does not decode.
fn random_insn(rng: &mut Rng) -> Option<Vec<u8>> {
    let mut b = Vec::new();
    if rng.below(10) == 0 {
        b.push(0x66);
    }
    if rng.below(16) == 0 {
        b.push(0xf0);
    }
    if rng.below(25) == 0 {
        b.push(0x65);
    }
    if rng.below(25) == 0 {
        b.push(0x67);
    }
    if rng.below(30) == 0 {
        b.push(0xf3);
    }
    if rng.below(2) == 0 {
        b.push(0x40 | rng.below(16) as u8);
    }
    if rng.below(5) == 0 {
        b.push(0x0f);
        b.push(SECOND[rng.below(SECOND.len() as u64) as usize]);
    } else {
        b.push(PRIMARY[rng.below(PRIMARY.len() as u64) as usize]);
    }
    let mut modrm = rng.below(256) as u8;
    if modrm >> 6 == 2 && rng.below(2) == 0 {
        modrm &= 0x7f;
    }
    b.push(modrm);
    for _ in 0..10 {
        b.push(match rng.below(4) {
            0 => 0,
            1 => 0xff,
            _ => rng.below(256) as u8,
        });
    }
    let insn = x64emu::decode::decode(&b).ok()?;
    b.truncate(usize::from(insn.len));
    let rel = match (insn.map, insn.op) {
        (x64emu::decode::Map::Primary, 0x70..=0x7f | 0xeb) => 1,
        (x64emu::decode::Map::Primary, 0xe8 | 0xe9) | (x64emu::decode::Map::M0F, 0x80..=0x8f) => 4,
        _ => 0,
    };
    if rel != 0 && rng.below(8) != 0 {
        let at = b.len() - rel;
        b[at] = rng.below(24) as u8;
        for x in &mut b[at + 1..] {
            *x = 0;
        }
    }
    Some(b)
}

#[test]
fn random_programs() {
    let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
    let rounds = env("X64WASM_FUZZ_ROUNDS").unwrap_or(4000);
    let mut rng = Rng(env("X64WASM_FUZZ_SEED").unwrap_or(0x0123_4567_89ab_cdef) | 1);
    let mut batch = Batch::default();
    let mut programs = Vec::new();
    let (mut refused, mut translated_insns) = (0u64, 0u64);
    for round in 0..rounds {
        let mut guest = layout(round as u32 * 16 + 5);
        // Random read-only and missing pages: the data's second page
        // read-only, the stack's second page gone.
        if rng.below(3) == 0 {
            guest.pages.get_mut(&(DATA + PAGE)).unwrap().write = false;
        }
        if rng.below(4) == 0 {
            guest.pages.remove(&(STACK + PAGE));
        }
        let mut code = Vec::new();
        let n = 1 + rng.below(40);
        for _ in 0..n {
            if let Some(i) = random_insn(&mut rng) {
                code.extend_from_slice(&i);
            }
        }
        code.push(0xcc);
        guest.poke(CODE, &code);
        let mut cpu = state(&mut rng);
        // Pointers: into the data (most), the read-only page, the stack.
        for r in [0usize, 1, 2, 3, 8, 9, 10, 11, 13, 14, 15] {
            cpu.gpr[r] = match rng.below(6) {
                0..=2 => DATA + 0x100 + rng.below(0x1e00),
                3 => RO + rng.below(0x1000),
                4 => STACK + rng.below(0x2000),
                _ => cpu.gpr[r],
            };
        }
        let o = Options {
            max_insns: 1 + rng.below(64) as u32,
            max_blocks: 1 + rng.below(64) as u32,
            ..opts()
        };
        let m = match translate::translate(&mut guest, CODE, o) {
            Ok(m) => m,
            Err(Refused::Interpret(_)) => {
                refused += 1;
                continue;
            }
            Err(e) => panic!("{e:?}"),
        };
        translated_insns += m.blocks.iter().map(|b| u64::from(b.insns)).sum::<u64>();
        let mi = batch.module(&m.bytes);
        let budget = if rng.below(4) == 0 { 1 + rng.below(30) as i64 } else { 2000 };
        batch.case(round as usize, mi, &m, cpu, &guest, budget);
        programs.push(code);
    }
    let out = batch.run("random");
    let mut tally = Tally::default();
    let mut failures = Vec::new();
    for (k, (case, o)) in batch.cases.iter().zip(&out).enumerate() {
        if let Err(e) = check(case, o, &mut tally) {
            failures.push(format!("program {}: {e}", hex(&programs[k])));
        }
    }
    eprintln!(
        "random_programs: {} modules, {refused} refused at their first instruction; {translated_insns} instructions translated; \
         {} cases, {} ran, {} instructions retired and checked; exits {:?}",
        batch.modules, tally.cases, tally.ran, tally.retired, tally.exits
    );
    assert!(
        failures.is_empty(),
        "{} failures, the first:\n{}",
        failures.len(),
        failures[..failures.len().min(8)].join("\n")
    );
    assert!(tally.ran > tally.cases / 2);
}

// ---- chained blocks -------------------------------------------------------------------

#[test]
fn loops() {
    // A counted loop over memory, a call into a function of the same
    // page that returns (an indirect exit back into the module), a
    // backward Jcc chaining in the module's own loop.
    //   mov ecx, N         b9 N
    // top:
    //   add rax, [rsi + rcx*8]      48 03 04 ce
    //   call f                      e8 rel
    //   dec ecx                     ff c9
    //   jnz top                     75 rel8
    //   int3                        cc
    // f:
    //   xor rdx, rax                48 31 c2
    //   rol rdx, 7                  48 c1 c2 07
    //   ret                         c3
    let mut batch = Batch::default();
    let mut rng = Rng(77);
    let mut cases = 0;
    for n in [1u32, 2, 5, 40, 200] {
        let mut code = vec![0xb9];
        code.extend_from_slice(&n.to_le_bytes());
        let top = code.len();
        code.extend_from_slice(&[0x48, 0x03, 0x04, 0xce]);
        let call_at = code.len();
        code.extend_from_slice(&[0xe8, 0, 0, 0, 0]);
        code.extend_from_slice(&[0xff, 0xc9]);
        let jnz_at = code.len();
        code.extend_from_slice(&[0x75, 0]);
        code[jnz_at + 1] = (top as i64 - (jnz_at as i64 + 2)) as i8 as u8;
        code.push(0xcc);
        let f = code.len();
        code.extend_from_slice(&[0x48, 0x31, 0xc2, 0x48, 0xc1, 0xc2, 0x07, 0xc3]);
        let rel = (f as i32 - (call_at as i32 + 5)).to_le_bytes();
        code[call_at + 1..call_at + 5].copy_from_slice(&rel);
        let mut guest = layout(n);
        guest.poke(CODE, &code);
        let m = translate::translate(&mut guest, CODE, opts()).unwrap();
        let mi = batch.module(&m.bytes);
        for budget in [3i64, 50, 100_000] {
            let mut cpu = state(&mut rng);
            cpu.gpr[6] = DATA;
            batch.case(n as usize, mi, &m, cpu, &guest, budget);
            cases += 1;
        }
        // Another thread asked it to stop, or changed the space's
        // pages: nothing runs.
        for (k, stop) in [1u32, 2, 3].into_iter().enumerate() {
            let mut cpu = state(&mut rng);
            cpu.gpr[6] = DATA;
            batch.case_stop(1000 * (k + 1) + n as usize, mi, &m, cpu, &guest, 100_000, stop);
            cases += 1;
        }
    }
    let out = batch.run("loops");
    let mut tally = Tally::default();
    for (case, o) in batch.cases.iter().zip(&out) {
        check(case, o, &mut tally).unwrap_or_else(|e| panic!("loop of {}: {e}", case.name));
        if case.name >= 1000 {
            assert_eq!((o.exit, o.ctx.budget, o.calls), (exit::BUDGET, 100_000, 1), "stopped");
        }
    }
    let out: Vec<&Outcome> =
        batch.cases.iter().zip(&out).filter(|(c, _)| c.name < 1000).map(|(_, o)| o).collect();
    assert_eq!(tally.cases, cases);
    // The longest loop ran to its INT3 in few calls: chained inside the
    // module, a return being the only way out of it to the dispatcher.
    let last = *out.last().unwrap();
    assert_eq!(last.exit, exit::INTERP);
    assert!(last.calls <= 202, "{} calls", last.calls);
    eprintln!(
        "loops: {} cases; {} instructions retired; exits {:?}",
        tally.cases, tally.retired, tally.exits
    );
}

// ---- code on pages not there yet --------------------------------------------------------

/// Code the translator cannot fetch (its page not mapped yet: an image's
/// page before its first touch, which demand paging brings later) is
/// never a block: a branch to it and a fall-through into it leave the
/// module by NEXT, so the dispatcher translates that code once it can be
/// fetched instead of keeping a block that only sends it to the
/// interpreter. An instruction cut off by such a page ends the block the
/// same way, and a region entered at it is refused (len 0).
#[test]
fn code_on_missing_pages() {
    let one_page = |code_at: u64, code: &[u8]| {
        let mut g = Guest::default();
        g.map(CODE, 1, false, true, 5);
        g.map(DATA, 2, true, false, 6);
        g.map(STACK, 2, true, false, 7);
        g.poke(code_at, code);
        g
    };
    let end = CODE + PAGE;
    let mut batch = Batch::default();
    let mut rng = Rng(91);

    // Falls through into the missing page: inc eax; inc eax | (missing).
    let g1 = one_page(end - 4, &[0xff, 0xc0, 0xff, 0xc0]);
    let m1 = translate::translate(&mut g1.clone(), end - 4, opts()).unwrap();
    assert_eq!(m1.blocks.len(), 1);
    assert_eq!((m1.blocks[0].insns, m1.blocks[0].stop), (2, None), "fall-through");
    let i1 = batch.module(&m1.bytes);
    let mut cpu = state(&mut rng);
    cpu.rip = end - 4;
    batch.case(1, i1, &m1, cpu, &g1, 100);

    // An instruction cut off by the page's end: inc eax; inc eax;
    // mov eax, imm32 (its last byte on the missing page).
    let g2 = one_page(end - 8, &[0xff, 0xc0, 0xff, 0xc0, 0x90, 0x90, 0xb8, 1]);
    let m2 = translate::translate(&mut g2.clone(), end - 8, opts()).unwrap();
    assert_eq!(m2.blocks.len(), 1);
    assert_eq!((m2.blocks[0].insns, m2.blocks[0].stop), (4, None), "cut off");
    let i2 = batch.module(&m2.bytes);
    let mut cpu = state(&mut rng);
    cpu.rip = end - 8;
    batch.case(2, i2, &m2, cpu, &g2, 100);
    match translate::translate(&mut g2.clone(), end - 2, opts()) {
        Err(Refused::Interpret(stop)) => assert_eq!(stop.len, 0, "entered at the cut-off one"),
        _ => panic!("a region entered at a cut-off instruction"),
    }

    // A branch to the missing page: test eax, eax; jz end+0x10; inc eax;
    // int3.
    let at = CODE + 0x100;
    let rel = (end + 0x10).wrapping_sub(at + 8) as u32;
    let mut code = vec![0x85, 0xc0, 0x0f, 0x84];
    code.extend_from_slice(&rel.to_le_bytes());
    code.extend_from_slice(&[0xff, 0xc0, 0xcc]);
    let g3 = one_page(at, &code);
    let m3 = translate::translate(&mut g3.clone(), at, opts()).unwrap();
    assert_eq!(m3.block_at(end + 0x10), None, "a block on the missing page");
    let i3 = batch.module(&m3.bytes);
    for (k, eax) in [0u64, 1].into_iter().enumerate() {
        let mut cpu = state(&mut rng);
        cpu.rip = at;
        cpu.gpr[0] = eax;
        batch.case(3 + k, i3, &m3, cpu, &g3, 100);
    }

    let out = batch.run("missing");
    let mut tally = Tally::default();
    for (case, o) in batch.cases.iter().zip(&out) {
        check(case, o, &mut tally).unwrap_or_else(|e| panic!("case {}: {e}", case.name));
    }
    // Each left by NEXT, at the missing page or the cut-off instruction.
    let rips: Vec<(i32, u64)> = out.iter().map(|o| (o.exit, o.ctx.rip)).collect();
    assert_eq!(rips[0], (exit::NEXT, end));
    assert_eq!(rips[1], (exit::NEXT, end - 2));
    assert_eq!(rips[2], (exit::NEXT, end + 0x10));
    assert_eq!(rips[3], (exit::INTERP, at + 10));
}

// ---- the helpers ------------------------------------------------------------------------

#[test]
fn helpers() {
    // A module whose block runs nothing translated: its `status` and
    // `mulhu` are called by the runner's helper mode.
    let mut guest = layout(9);
    guest.poke(CODE, &[0x90, 0xcc]);
    let m = translate::translate(&mut guest, CODE, opts()).unwrap();
    let mut rng = Rng(5);
    let mut lines = String::new();
    let _ = writeln!(lines, "{}", hex(&m.bytes));
    let mut want = Vec::new();
    for _ in 0..20000 {
        let f = flags(&mut rng);
        let code = ctx::op_code(f.op);
        let _ = writeln!(
            lines,
            "S {code} {} {:x} {:x} {:x} {:x} {:x}",
            f.size, f.a, f.b, f.res, f.carry, f.bits
        );
        want.push(f.status());
        let (a, b) = (rng.operand(), rng.operand());
        let _ = writeln!(lines, "U {a:x} {b:x}");
        want.push(((u128::from(a) * u128::from(b)) >> 64) as u64);
    }
    let dir = tmp_dir();
    let input = dir.join("x64wasm-helpers.in");
    let output = dir.join("x64wasm-helpers.out");
    std::fs::write(&input, &lines).unwrap();
    let node = std::env::var("X64WASM_NODE").unwrap_or_else(|_| "node".into());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/helpers.mjs");
    let st = Command::new(&node).arg(script).arg(&input).arg(&output).status().unwrap();
    assert!(st.success());
    let text = std::fs::read_to_string(&output).unwrap();
    let got: Vec<u64> = text.lines().map(|l| u64::from_str_radix(l, 16).unwrap()).collect();
    assert_eq!(got.len(), want.len());
    for (k, (g, w)) in got.iter().zip(&want).enumerate() {
        assert_eq!(g, w, "line {k}");
    }
    let _ = mask(1);
}
