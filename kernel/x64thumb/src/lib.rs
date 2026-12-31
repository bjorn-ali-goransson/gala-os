//! x86-64 to Thumb-2 for gala micro: a program's code runs as code of the
//! Cortex-M33, translated a block at a time, with the interpreter's
//! results to the bit (`x64emu`: registers, RFLAGS, memory, faults, the
//! instructions counted).
//!
//! - `t32`: the encoder.
//! - `translate`: a block.
//! - `context`: what generated code and Rust share.
//! - here: the blocks in memory (`Jit`), and `run`, which goes from block
//!   to block and does what generated code leaves to Rust.
//! - `sim`: the processor, for tests on the host.
//!
//! **Where the code is.** In page frames that no program uses. The
//! platform gives one when it has one to spare (`Host::frame`) and takes
//! one back whenever it needs it (`Jit::evict`, the oldest first), so
//! translations never cost a program memory; without any the interpreter
//! runs the program as before. A frame begins with 8 bytes (how far it is
//! full), then blocks (`translate`).
//!
//! **What leads to a block**: `heads`, a hash table of chains through the
//! blocks; branches patched to lead from block to block (LINK); and
//! `Context::jumps`, for indirect jumps. When blocks go, `rebuild` goes
//! over those that stay and takes back every branch to one that is gone.
//!
//! **Isolation.** Generated code reaches the guest's memory through pages
//! the platform found the access allowed for, at offsets compared with
//! their size; the `Cpu` and the `Context` at offsets that are constants;
//! and other code at addresses only Rust writes. A guest address is never
//! a host address.
//!
//! **Observability.** `Stats` counts blocks, evictions, and why generated
//! code was left; the platform reports them where it reports the program's
//! end.
//!
//! This is safe code, no allocation. The one thing it cannot do is to jump
//! into the bytes it wrote: `Host::enter` is the platform's.

#![no_std]
#![forbid(unsafe_code)]

pub mod context;
#[cfg(feature = "sim")]
pub mod sim;
pub mod t32;
pub mod translate;

use context::{CPU, LEFT, SLOTS, Thunk, saved};
pub use context::{Context, Near};
use core::mem::offset_of;
use t32::{Asm, branch};
use translate::{
    HEADER, LONGEST, MISS_CONST, MISS_ODD, MISS_STACK, MISS_WRITE, Scratch, Thunks, translate,
};
use x64emu::cpu::{CS64, RSP};
use x64emu::fast::{Kind, decode_at};
use x64emu::flags::TF;
use x64emu::{Cpu, Exit, Local, run_local};

pub const PAGE: usize = 4096;
pub type Page = [u8; PAGE];
/// Frames there may be.
pub const FRAMES: usize = 128;
const HEADS: usize = 256;
const SEEN: usize = 256;
/// Code is translated when it is come to for the time after this many.
const COLD: u8 = 1;

/// The platform: the interpreter's, and what generated code needs of it.
pub trait Host: Local {
    /// The translator, and the page frames. None: only interpret.
    fn jit(&mut self) -> Option<(&mut Jit, &mut [Page])>;
    /// A frame nothing uses, for code from now on.
    fn frame(&mut self) -> Option<usize>;
    /// Where generated code finds the page of `addr`, whole, if the
    /// program may read it, or with `write` read and write it and it holds
    /// no code. The answer stays right until `Jit::forget`.
    fn reach(&mut self, addr: u64, write: bool) -> Option<u32>;
    /// Calls `Jit::entry` with the context's address, r7 saved in it
    /// (`Context::regs`) being `cpu`'s. Code written before must be seen.
    fn enter(&mut self, cpu: &mut Cpu);
}

/// Counters, since `Jit::reset`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Blocks, instructions in them, and bytes of code.
    pub blocks: u32,
    pub translated: u32,
    pub bytes: u32,
    /// Frames of code given up for another use, or for new code.
    pub evicted: u32,
    /// Times all code went (a change of the program's mappings).
    pub cleared: u32,
    /// Blocks gone because their bytes were written.
    pub written: u32,
    /// Instructions done by generated code.
    pub done: u64,
    /// Why generated code came back, by `Thunk`.
    pub left: [u32; context::COUNT],
    /// Misses that were the interpreter's.
    pub refused: u32,
}

#[repr(C, align(16))]
pub struct Jit {
    pub ctx: Context,
    /// The thunks.
    code: [u32; context::ROOM / 4],
    at: [u16; context::COUNT],
    /// Where generated code finds the page frames, and this.
    pool: u32,
    base: u32,
    heads: [u16; HEADS],
    /// How often an address was come to untranslated.
    seen: [u8; SEEN],
    /// The frames with code, a ring from `first` on, the newest last.
    frames: [u8; FRAMES],
    first: u8,
    count: u8,
    /// Guest pages with translated code, hashed to a bit each.
    pages: [u32; 8],
    /// Counts the times blocks went.
    generation: u32,
    scratch: Scratch,
    pub stats: Stats,
}

impl Default for Jit {
    fn default() -> Self {
        Self::new()
    }
}

/// A block: its place in the pool, in units of 8 bytes; 0 is none (a frame
/// begins with its own header).
type Block = u16;

fn place(b: Block) -> (usize, usize) {
    (usize::from(b >> 9), usize::from(b & 511) * 8)
}

fn half(page: &Page, at: usize) -> u16 {
    page.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn word(page: &Page, at: usize) -> u32 {
    u32::from(half(page, at)) | u32::from(half(page, at + 2)) << 16
}

fn put(page: &mut Page, at: usize, v: u16) {
    if let Some(b) = page.get_mut(at..at + 2) {
        b.copy_from_slice(&v.to_le_bytes());
    }
}

// The header of a block.
const RIP: usize = 0;
const LEN: usize = 8;
const SPAN: usize = 10;
const NEXT: usize = 12;
const EXITS: usize = 14;
/// In `EXITS`: the block is gone.
const GONE: u16 = 1 << 15;

fn rip_of(page: &Page, at: usize) -> u64 {
    u64::from(word(page, at + RIP + 4)) << 32 | u64::from(word(page, at + RIP))
}

fn head(rip: u64) -> usize {
    let low = rip as u32;
    (low ^ low >> 8) as usize % HEADS
}

fn bit(rip: u64) -> (usize, u32) {
    let page = (rip >> 12) as u32;
    let i = page ^ page >> 8;
    ((i >> 5 & 7) as usize, 1 << (i & 31))
}

impl Jit {
    /// Zeros but for a few words, so that it can lie in .bss: `reset`
    /// makes it ready.
    pub const fn new() -> Self {
        Jit {
            ctx: Context::NEW,
            code: [0; context::ROOM / 4],
            at: [0; context::COUNT],
            pool: 0,
            base: 0,
            heads: [0; HEADS],
            seen: [0; SEEN],
            frames: [0; FRAMES],
            first: 0,
            count: 0,
            pages: [0; 8],
            generation: 0,
            scratch: Scratch::NEW,
            stats: Stats {
                blocks: 0,
                translated: 0,
                bytes: 0,
                evicted: 0,
                cleared: 0,
                written: 0,
                done: 0,
                left: [0; context::COUNT],
                refused: 0,
            },
        }
    }

    /// Ready for a program: `pool` and `base` are where the processor
    /// finds the page frames and this. False: a branch does not reach from
    /// one to the other, or the thunks do not fit.
    pub fn reset(&mut self, pool: u32, base: u32) -> bool {
        let mut code = [0u8; context::ROOM];
        let mut a = Asm::new(&mut code);
        self.at = context::thunks(&mut a);
        let fits = !a.bad;
        for (w, b) in self.code.iter_mut().zip(code.chunks_exact(4)) {
            *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        (self.pool, self.base) = (pool, base);
        self.stats = Stats::default();
        self.count = 0;
        self.forget_code();
        self.ctx.forget();
        self.ctx.op = 0;
        let far = base.abs_diff(pool).max(base.abs_diff(pool.wrapping_add(1 << 19)));
        fits && far < 15 << 20
    }

    /// Where `Host::enter` calls, bit 0 set as for any Thumb code.
    pub fn entry(&self) -> u32 {
        self.thunk(Thunk::Enter) | 1
    }

    /// The generated code of the thunks: the simulator's.
    pub fn thunks(&self) -> &[u32] {
        &self.code
    }

    /// Where `thunks` is in this.
    pub const THUNKS: usize = offset_of!(Jit, code);

    fn thunk(&self, t: Thunk) -> u32 {
        let at = Self::THUNKS + usize::from(self.at[t as usize]);
        self.base.wrapping_add(at as u32)
    }

    /// Frames with code.
    pub fn frames(&self) -> usize {
        self.count.into()
    }

    /// The pages at hand may be others now.
    pub fn forget(&mut self) {
        self.ctx.forget();
    }

    fn forget_code(&mut self) {
        self.heads = [0; HEADS];
        self.seen = [0; SEEN];
        self.pages = [0; 8];
        self.generation = self.generation.wrapping_add(1);
        self.ctx.forget_jumps(self.thunk(Thunk::Jump) | 1);
    }

    /// All code goes, and its frames are nobody's.
    pub fn clear(&mut self) {
        if self.count != 0 {
            self.stats.cleared += 1;
        }
        self.count = 0;
        self.forget_code();
    }

    /// Gives up the oldest frame. None: there is none.
    pub fn evict(&mut self, pool: &mut [Page]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let frame = self.frames[usize::from(self.first)];
        self.first = (self.first + 1) % FRAMES as u8;
        self.count -= 1;
        self.stats.evicted += 1;
        self.rebuild(pool, Some(frame.into()));
        Some(frame.into())
    }

    /// The program's bytes [addr, addr + len) were written: code made of
    /// them goes.
    pub fn written(&mut self, pool: &mut [Page], addr: u64, len: usize) {
        let end = addr.wrapping_add(len as u64);
        let has = |rip: u64| {
            let (i, b) = bit(rip);
            self.pages[i] & b != 0
        };
        if self.count == 0 || !has(addr) && !has(end.wrapping_sub(1)) {
            return;
        }
        let mut gone = 0;
        for i in 0..self.count {
            let Some(page) = pool.get_mut(self.nth(i)) else { continue };
            let mut at = 8;
            while at < usize::from(half(page, 0)) {
                let rip = rip_of(page, at);
                let (exits, len) = (half(page, at + EXITS), half(page, at + LEN));
                let span = u64::from(half(page, at + SPAN));
                if exits & GONE == 0 && rip < end && rip + span > addr {
                    put(page, at + EXITS, exits | GONE);
                    gone += 1;
                }
                at += usize::from(len).next_multiple_of(8).max(8);
            }
        }
        if gone != 0 {
            self.stats.written += gone;
            self.rebuild(pool, None);
        }
    }

    /// The `i`th frame, the oldest first.
    fn nth(&self, i: u8) -> usize {
        self.frames[(usize::from(self.first) + usize::from(i)) % FRAMES].into()
    }

    /// Blocks went, all of the frame `gone` or those marked: nothing leads
    /// to them any more.
    fn rebuild(&mut self, pool: &mut [Page], gone: Option<usize>) {
        self.heads = [0; HEADS];
        self.generation = self.generation.wrapping_add(1);
        self.ctx.forget_jumps(self.thunk(Thunk::Jump) | 1);
        for i in 0..self.count {
            let frame = self.nth(i);
            let end = pool.get(frame).map_or(0, |p| usize::from(half(p, 0)));
            let mut at = 8;
            while at < end {
                let page = &mut pool[frame];
                let len = usize::from(half(page, at + LEN));
                let exits = half(page, at + EXITS);
                if exits & GONE == 0 {
                    let h = head(rip_of(page, at));
                    put(page, at + NEXT, self.heads[h]);
                    self.heads[h] = ((frame << 9) | (at / 8)) as Block;
                    for n in 0..usize::from(exits) {
                        let site = at + usize::from(half(&pool[frame], at + len - 2 - 2 * n));
                        self.unlink(pool, frame, site, gone);
                    }
                }
                at += len.next_multiple_of(8).max(8);
            }
        }
    }

    /// Takes the branch at `site` back if it leads to a block that is gone.
    fn unlink(&self, pool: &mut [Page], frame: usize, site: usize, gone: Option<usize>) {
        let page = &pool[frame];
        let (a, b) = (u32::from(half(page, site)), u32::from(half(page, site + 2)));
        if b >> 14 & 1 != 0 {
            return; // still BL
        }
        // `t32::branch`, read back; within the pool S = J1 = J2 or so.
        let s = a >> 10 & 1;
        let (i1, i2) = (!(b >> 13 ^ s) & 1, !(b >> 11 ^ s) & 1);
        let by = s << 24 | i1 << 23 | i2 << 22 | (a & 0x3ff) << 12 | (b & 0x7ff) << 1;
        let by = (by << 7) as i32 >> 7;
        let to = ((frame * PAGE + site + 4) as i32 + by) as usize;
        let (page, at) = (to / PAGE, to % PAGE);
        let dead = Some(page) == gone
            || pool.get(page).is_none_or(|p| half(p, at - HEADER + EXITS) & GONE != 0);
        if dead {
            let from = self.pool + (frame * PAGE + site + 4) as u32;
            let [a, b] = branch(self.thunk(Thunk::Link).wrapping_sub(from) as i32, true);
            put(&mut pool[frame], site, a);
            put(&mut pool[frame], site + 2, b);
        }
    }

    /// The block for `rip`.
    fn find(&self, pool: &[Page], rip: u64) -> Option<Block> {
        let mut b = self.heads[head(rip)];
        while b != 0 {
            let (frame, at) = place(b);
            let page = pool.get(frame)?;
            if rip_of(page, at) == rip {
                return Some(b);
            }
            b = half(page, at + NEXT);
        }
        None
    }

    /// Its code, for the processor.
    fn address(&self, b: Block) -> u32 {
        let (frame, at) = place(b);
        self.pool.wrapping_add((frame * PAGE + at + HEADER) as u32)
    }

    /// The frame new code goes to, and from where in it.
    fn open(&self, pool: &[Page]) -> Option<(usize, usize)> {
        let frame = self.nth(self.count.checked_sub(1)?);
        Some((frame, half(pool.get(frame)?, 0).into()))
    }

    /// Writes a block of the first `n` instructions of `scratch.code` into
    /// a frame. None: it does not fit there.
    fn write(
        &mut self,
        pool: &mut [Page],
        frame: usize,
        at: usize,
        rip: u64,
        n: usize,
    ) -> Option<Block> {
        let here = self.pool.wrapping_add((frame * PAGE + at) as u32);
        let thunks: Thunks =
            core::array::from_fn(|i| self.thunk(Thunk::ALL[i]).wrapping_sub(here) as i32);
        let page = pool.get_mut(frame)?;
        let Scratch { code, sites } = &mut self.scratch;
        let code = &code[..n];
        let made = translate(&mut page[at..], rip, code, sites, thunks)?;
        let span: usize = code.iter().map(|d| usize::from(d.fields().len)).sum();
        let h = head(rip);
        let header = [
            (RIP, rip as u16),
            (RIP + 2, (rip >> 16) as u16),
            (RIP + 4, (rip >> 32) as u16),
            (RIP + 6, (rip >> 48) as u16),
            (LEN, made.len as u16),
            (SPAN, span as u16),
            (NEXT, self.heads[h]),
            (EXITS, made.exits as u16),
        ];
        for (i, v) in header {
            put(page, at + i, v);
        }
        put(page, 0, (at + made.len).next_multiple_of(8).min(PAGE) as u16);
        for at in [rip, rip + span as u64 - 1] {
            let (i, b) = bit(at);
            self.pages[i] |= b;
        }
        self.stats.blocks += 1;
        self.stats.translated += n as u32;
        self.stats.bytes += made.len as u32;
        let b = ((frame << 9) | (at / 8)) as Block;
        self.heads[h] = b;
        Some(b)
    }

    /// `frame` is code's from now on.
    fn take(&mut self, pool: &mut [Page], frame: usize) {
        put(&mut pool[frame], 0, 8);
        self.frames[(usize::from(self.first) + usize::from(self.count)) % FRAMES] = frame as u8;
        self.count += 1;
    }
}

/// Translates the block at `rip`. None: the interpreter's (nothing there
/// decodes, or there is no room for code).
fn make<H: Host>(bus: &mut H, rip: u64) -> Option<Block> {
    let mut n = 0;
    let mut at = rip;
    while n < LONGEST && at >> 32 == rip >> 32 && at >> 48 == 0 {
        let d = decode_at(bus, at);
        let f = d.fields();
        if f.len == 0 {
            break;
        }
        // Nothing comes back from SYSCALL as if it were not there.
        let syscall = f.kind == Kind::Slow
            && bus.code(at).is_some_and(|code| code.starts_with(&[0x0f, 0x05]));
        let (jit, pool) = bus.jit()?;
        if n != 0 && jit.find(pool, at).is_some() {
            break;
        }
        jit.scratch.code[n] = d;
        n += 1;
        at += u64::from(f.len);
        if syscall || ends(f.kind) {
            break;
        }
    }
    if n == 0 {
        return None;
    }
    // The newest frame if it looks as if it had room.
    let (jit, pool) = bus.jit()?;
    if let Some((frame, from)) = jit.open(pool)
        && PAGE - from >= n * 16
        && let Some(b) = jit.write(pool, frame, from, rip, n)
    {
        return Some(b);
    }
    let frame = match bus.frame() {
        Some(f) => f,
        None => {
            let (jit, pool) = bus.jit()?;
            jit.evict(pool)?
        }
    };
    let (jit, pool) = bus.jit()?;
    jit.take(pool, frame);
    while n != 0 {
        if let Some(b) = jit.write(pool, frame, 8, rip, n) {
            return Some(b);
        }
        n /= 2;
    }
    None
}

/// The instruction always goes elsewhere.
fn ends(k: Kind) -> bool {
    use Kind::*;
    matches!(k, Jmp | Call | JmpR | JmpM | CallR | CallM | Ret)
}

/// What a way out of generated code still wants.
#[derive(Clone, Copy)]
enum After {
    Nothing,
    /// The branch before this address, to the block that is next.
    Link(u32, u32),
    Jump,
}

/// `run_local`, through generated code where there is some. More
/// instructions than `budget` may run, by less than a block's.
pub fn run<H: Host>(cpu: &mut Cpu, bus: &mut H, budget: u64) -> Exit {
    if bus.jit().is_none() {
        return run_local(cpu, bus, budget);
    }
    let mut left = budget.min(1 << 30) as i32;
    let mut after = After::Nothing;
    let exit = loop {
        if left <= 0 {
            break Exit::Budget;
        }
        if cpu.cs != CS64 || cpu.flags.bits & TF != 0 {
            settle(bus, cpu);
            break run_local(cpu, bus, left as u64);
        }
        let ready = ready(bus, cpu);
        let block = if ready { block(bus, cpu.rip) } else { None };
        let Some(block) = block else {
            after = After::Nothing;
            settle(bus, cpu);
            match interpret(cpu, bus, &mut left) {
                Exit::Budget => continue,
                e => break e,
            }
        };
        let Some((jit, pool)) = bus.jit() else { break Exit::Budget };
        jit.ctx.pc = jit.address(block) | 1;
        match core::mem::replace(&mut after, After::Nothing) {
            After::Link(from, generation) if generation == jit.generation => {
                let [a, b] = branch(jit.address(block).wrapping_sub(from) as i32, false);
                let at = (from - 4 - jit.pool) as usize;
                put(&mut pool[at / PAGE], at % PAGE, a);
                put(&mut pool[at / PAGE], at % PAGE + 2, b);
            }
            After::Jump => {
                let rip = cpu.rip;
                let entry = Near::new(rip as u32, (rip >> 32) as u32, jit.ctx.pc);
                jit.ctx.jumps[Context::jump(rip)] = entry;
            }
            _ => {}
        }
        match generated(cpu, bus, &mut left) {
            Ok(a) => after = a,
            Err(e) => break e,
        }
    };
    settle(bus, cpu);
    exit
}

/// The status flags to where the interpreter has them.
fn settle<H: Host>(bus: &mut H, cpu: &mut Cpu) {
    if let Some((jit, _)) = bus.jit()
        && jit.ctx.op != 0
    {
        jit.ctx.settle(cpu);
    }
}

/// Generated code may run: the stack's page is at hand (`Context::stack`).
fn ready<H: Host>(bus: &mut H, cpu: &Cpu) -> bool {
    if bus.jit().is_some_and(|(jit, _)| jit.ctx.stack.host != 0) {
        return true;
    }
    let addr = cpu.gpr[RSP];
    let Some(near) = near(bus, addr, true) else { return false };
    let Some((jit, _)) = bus.jit() else { return false };
    jit.ctx.stack = near;
    true
}

/// The page of `addr` for generated code. Not one near a multiple of
/// 4 GiB: there the lower half of an address and a displacement could wrap
/// (`T::check` compares the upper half before the displacement is added).
fn near<H: Host>(bus: &mut H, addr: u64, write: bool) -> Option<Near> {
    if (addr as u32 >> 12).wrapping_add(8) & 0xf_ffff < 16 {
        return None;
    }
    let host = bus.reach(addr, write)?;
    Some(Near::new(addr as u32 & !0xfff, (addr >> 32) as u32, host))
}

/// The block at `rip`, translated if it is worth it.
fn block<H: Host>(bus: &mut H, rip: u64) -> Option<Block> {
    let (jit, pool) = bus.jit()?;
    if let Some(b) = jit.find(pool, rip) {
        return Some(b);
    }
    let low = rip as u32;
    let seen = &mut jit.seen[(low ^ low >> 8) as usize % SEEN];
    if *seen < COLD {
        *seen += 1;
        return None;
    }
    make(bus, rip)
}

/// The interpreter, up to a jump.
fn interpret<H: Host>(cpu: &mut Cpu, bus: &mut H, left: &mut i32) -> Exit {
    while *left > 0 {
        let rip = cpu.rip;
        match one(cpu, bus, left) {
            Exit::Budget => {}
            e => return e,
        }
        if cpu.rip.wrapping_sub(rip) > 15 || cpu.cs != CS64 || cpu.flags.bits & TF != 0 {
            break;
        }
    }
    Exit::Budget
}

/// One instruction (or iterations of it), the interpreter's.
fn one<H: Host>(cpu: &mut Cpu, bus: &mut H, left: &mut i32) -> Exit {
    let before = cpu.stats.retired;
    let exit = run_local(cpu, bus, 1);
    *left -= (cpu.stats.retired - before) as i32;
    exit
}

/// Runs generated code from `Context::pc` on until something is to be done
/// between two blocks: `Cpu::rip` is where to go on.
fn generated<H: Host>(cpu: &mut Cpu, bus: &mut H, left: &mut i32) -> Result<After, Exit> {
    /// Instructions done.
    fn count<H: Host>(bus: &mut H, cpu: &mut Cpu, left: &mut i32, n: i32) {
        *left -= n;
        cpu.stats.retired += n as u64;
        if let Some((jit, _)) = bus.jit() {
            jit.stats.done += n as u64;
        }
    }
    loop {
        let Some((jit, _)) = bus.jit() else { return Ok(After::Nothing) };
        jit.ctx.regs[saved(LEFT)] = *left as u32;
        bus.enter(cpu);
        let Some((jit, pool)) = bus.jit() else { return Ok(After::Nothing) };
        let ctx = &mut jit.ctx;
        let n = *left - ctx.regs[saved(LEFT)] as i32;
        let why = ctx.why as usize;
        jit.stats.left[why % context::COUNT] += 1;
        if why == Thunk::Flags as usize {
            ctx.plain(cpu);
            jit.ctx.pc = jit.thunk(Thunk::Flags) | 1;
            count(bus, cpu, left, n);
            continue;
        }
        if why == Thunk::Jump as usize {
            cpu.rip = u64::from(ctx.regs[1]) << 32 | u64::from(ctx.regs[0]);
            count(bus, cpu, left, n);
            return Ok(After::Jump);
        }
        // Behind the BL: LR, which has bit 0 set.
        let from = ctx.regs[saved(t32::LR)] & !1;
        let at = from.wrapping_sub(jit.pool) as usize;
        let Some(page) = pool.get(at / PAGE) else { return Ok(After::Nothing) };
        let tail = |i: usize| half(page, at % PAGE + 2 * i);
        let start = (at % PAGE).wrapping_sub(2 * usize::from(tail(0)));
        let rip = rip_of(page, start);
        if why == Thunk::Link as usize || why == Thunk::Stop as usize {
            cpu.rip = rip >> 32 << 32 | u64::from(tail(2)) << 16 | u64::from(tail(1));
            let after = if why == Thunk::Link as usize {
                After::Link(from, jit.generation)
            } else {
                After::Nothing
            };
            count(bus, cpu, left, n);
            return Ok(after);
        }

        let here = rip + u64::from(tail(1) >> 6);
        let sofar = i32::from(tail(1) & 63);
        let generation = jit.generation;
        if why == Thunk::Miss as usize {
            let (info, back) = (tail(2), usize::from(tail(3)) * 2);
            let disp = tail(4);
            // The address, and the one its slot goes by.
            let (addr, base) = if info & MISS_CONST != 0 {
                let low = u32::from(tail(5)) << 16 | u32::from(disp);
                (rip >> 32 << 32 | u64::from(low), low)
            } else {
                let reg = |r: u16| if r == 15 { 0 } else { ctx.regs[saved(r as u8)] };
                let (lo, hi) = (reg(info & 15), reg(info >> 4 & 15));
                let base = u64::from(hi) << 32 | u64::from(lo);
                (base.wrapping_add(i64::from(disp as i16) as u64), lo)
            };
            let write = info & MISS_WRITE != 0;
            let slot = (base >> 12) as usize % SLOTS;
            let entry = |ctx: &mut Context| match (info & MISS_STACK != 0, write) {
                (true, _) => ctx.stack,
                (_, true) => ctx.writes[slot],
                _ => ctx.reads[slot],
            };
            let old = entry(ctx);
            let there =
                old.host != 0 && old.low == addr as u32 & !0xfff && old.high == (addr >> 32) as u32;
            // Not at hand, unless it is the access that is odd.
            if info & MISS_ODD == 0
                && !there
                && let Some(new) = near(bus, addr, write || info & MISS_STACK != 0)
                && let Some((jit, _)) = bus.jit()
            {
                match (info & MISS_STACK != 0, write) {
                    (true, _) => jit.ctx.stack = new,
                    (_, true) => jit.ctx.writes[slot] = new,
                    _ => jit.ctx.reads[slot] = new,
                }
                let again = at / PAGE * PAGE + start + back;
                jit.ctx.pc = jit.pool.wrapping_add(again as u32) | 1;
                count(bus, cpu, left, n);
                continue;
            }
        }
        // The interpreter's, with everything as it was before it.
        count(bus, cpu, left, n);
        settle(bus, cpu);
        cpu.rip = here;
        let exit = one(cpu, bus, left);
        if exit != Exit::Budget {
            count(bus, cpu, left, sofar);
            return Err(exit);
        }
        if why == Thunk::Step as usize {
            // On in the block if it is still there and that is where the
            // program goes.
            let ready = ready(bus, cpu);
            if let Some((jit, pool)) = bus.jit()
                && generation == jit.generation
                && ready
                && cpu.rip == here + u64::from(half(&pool[at / PAGE], at % PAGE + 4))
                && cpu.cs == CS64
                && cpu.flags.bits & TF == 0
                && *left > sofar
            {
                jit.ctx.pc = (from + 6) | 1;
                continue;
            }
        } else if let Some((jit, _)) = bus.jit() {
            jit.stats.refused += 1;
        }
        count(bus, cpu, left, sofar);
        return Ok(After::Nothing);
    }
}

/// For `Host::enter`: r7 is the `Cpu`'s address.
impl Context {
    pub fn set_cpu(&mut self, address: u32) {
        self.regs[saved(CPU)] = address;
    }
}
