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
//! `Context::jumps`, for indirect jumps. When frames go, `rebuild` goes
//! over the blocks that stay and takes back every branch to one that is
//! gone; a block whose bytes were written (`Jit::written`) stays where it
//! is, as a branch to the one that is made next for its address.
//!
//! **What is not translated.** Code that ran less than `COLD` times before,
//! as a translation costs as much as some runs of the interpreter; pages
//! whose code was written to `RESTLESS` times; and single instructions
//! (`translate::native`), for which a block calls the interpreter and goes
//! on behind them.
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

use context::{
    CPU, ENTER, FAR, FLAGS, HELPERS, JUMP, LEFT, LINK, MISS_WRITE, ODD, STEP, Thunk, saved,
};
pub use context::{Context, Near};
use core::mem::offset_of;
use t32::{Asm, branch};
use translate::{HEADER, LONGEST, NOP, Pend, Scratch, Thunks, Until, WIDES, is_wide, translate};
use x64emu::cpu::CS64;
use x64emu::fast::{Kind, decode_at};
use x64emu::flags::TF;
use x64emu::{Cpu, Exit, Local, run_local};

pub const PAGE: usize = 4096;
pub type Page = [u8; PAGE];
/// Frames there may be.
pub const FRAMES: usize = 128;
/// The thunks that leave generated code.
pub const WHYS: usize = context::ODD as usize + 1;
const RESTLESS: u8 = 16;
const HEADS: usize = 512;
/// Frames whose code goes together.
const TOGETHER: u8 = 4;
const SEEN: usize = 1024;
/// Code is translated when it is come to for the time after this many.
const COLD: u8 = 2;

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
    /// Pages that are the interpreter's from then on, as that happened too
    /// often.
    pub restless: u32,
    /// Instructions done by generated code.
    pub done: u64,
    /// Why generated code came back, by `Thunk`.
    pub left: [u32; WHYS],
    /// Misses that were the interpreter's.
    pub refused: u32,
}

/// The instructions done before a BL in a block, the place of the one it
/// belongs to, and the flags there.
type Found = (u16, u16, Pend);

#[derive(Clone, Copy)]
struct Known {
    /// Behind the BL, while `Jit::generation` is this.
    from: u32,
    generation: u32,
    found: Found,
}

const KNOWN: usize = 4;

#[repr(C, align(16))]
pub struct Jit {
    pub ctx: Context,
    /// The thunks (`context::ACCESS` counts on them to follow).
    code: [u8; context::ROOM],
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
    /// So many of the first ones have none any more.
    empty: u8,
    /// How often blocks of a guest page (by its number's low bits) went
    /// because they were written to: from `RESTLESS` on they are not worth
    /// it.
    writes: [u8; 32],
    /// Guest pages with translated code, hashed to a bit each.
    pages: [u32; 8],
    /// Counts the times blocks went.
    generation: u32,
    /// What `until` found last, for a program that comes back to a page
    /// that is never at hand (the clock in KUSER_SHARED_DATA).
    known: [Option<Known>; KNOWN],
    scratch: Scratch,
    /// `Thunks::near`.
    pub near: i32,
    /// `COLD`: less in tests.
    pub cold: u8,
    pub stats: Stats,
}

impl Default for Jit {
    fn default() -> Self {
        Self::new()
    }
}

/// `x64emu::single` for generated code: the result in r0, MXCSR in r1 (all
/// ones: it does not know).
extern "C" fn helper<const OP: u32>(a: u32, b: u32, mxcsr: u32) -> u64 {
    let (r, mxcsr) = x64emu::single::run(OP, a, b, mxcsr).unwrap_or((0, u32::MAX));
    u64::from(mxcsr) << 32 | u64::from(r)
}

type Helper = extern "C" fn(u32, u32, u32) -> u64;
const SINGLE: [Helper; 9] = [
    helper::<0>,
    helper::<1>,
    helper::<2>,
    helper::<3>,
    helper::<4>,
    helper::<5>,
    helper::<6>,
    helper::<7>,
    helper::<8>,
];

/// `x64emu::double` likewise: the result in r0 and r1 (all ones in r1: it
/// does not know, or MXCSR is to change. The interpreter's one operation
/// changes it; it is as it should be for those after that).
#[cfg(feature = "doubles")]
extern "C" fn double<const OP: u32>(a: u64, b: u64, mxcsr: u32) -> u64 {
    match x64emu::double::run(OP, a, b, mxcsr) {
        // (A number: its upper half is not all ones.)
        Some((r, m)) if m == mxcsr => {
            if OP == x64emu::double::TO_INT {
                u64::from(r as u32)
            } else {
                r
            }
        }
        _ => u64::MAX,
    }
}

/// One of `x64emu::double`'s operations: the operands and MXCSR, to its
/// result, or `double`'s all ones.
pub type Double = extern "C" fn(u64, u64, u32) -> u64;

/// `double` with `f`, the processor's own, where that is as good
/// (`x64emu::double::by`): for a function to give `Jit::set_double`.
#[cfg(feature = "doubles")]
#[inline(always)]
pub fn double_by<const OP: u32>(
    a: u64,
    b: u64,
    mxcsr: u32,
    f: impl FnOnce(u64, u64) -> u64,
) -> u64 {
    x64emu::double::by(OP, a, b, mxcsr, f).unwrap_or_else(|| double::<OP>(a, b, mxcsr))
}
#[cfg(not(feature = "doubles"))]
const DOUBLE: [Double; 0] = [];
#[cfg(feature = "doubles")]
const DOUBLE: [Double; context::DOUBLES] = [
    double::<0>,
    double::<1>,
    double::<2>,
    double::<3>,
    double::<4>,
    double::<5>,
    double::<6>,
    double::<7>,
    double::<8>,
    double::<9>,
];

/// `x64emu::vector` likewise, on registers where they are. False: `double`'s
/// all ones.
#[cfg(feature = "doubles")]
extern "C" fn vector(code: u32, to: &Lanes, from: &Lanes, mxcsr: u32) -> u32 {
    let [a, b] = [to, from].map(|l| core::array::from_fn(|n| l[n].get()));
    match x64emu::vector::run(code, a, b, mxcsr) {
        Some((r, m)) if m == mxcsr => {
            for (to, r) in to.iter().zip(r) {
                to.set(r);
            }
            1
        }
        _ => 0,
    }
}

/// An XMM register; both operands may be the same one.
#[cfg(feature = "doubles")]
type Lanes = [core::cell::Cell<u32>; 4];
#[cfg(all(feature = "doubles", not(feature = "sim")))]
type Vector = extern "C" fn(u32, &Lanes, &Lanes, u32) -> u32;

/// Where the processor finds them.
#[cfg(not(feature = "sim"))]
fn helpers() -> [u32; HELPERS] {
    core::array::from_fn(|i| match SINGLE.get(i) {
        Some(f) => *f as usize as u32,
        #[cfg(feature = "doubles")]
        None if i == SINGLE.len() + DOUBLE.len() => vector as Vector as usize as u32,
        None => DOUBLE[i - SINGLE.len()] as usize as u32,
    })
}

#[cfg(feature = "sim")]
fn helpers() -> [u32; HELPERS] {
    core::array::from_fn(|i| sim::FUNCTIONS + 4 * i as u32 + 1)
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
/// The bytes it is made of, and from bit 10 on its instructions.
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
    (low ^ low >> 9) as usize % HEADS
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
            code: [0; context::ROOM],
            at: [0; context::COUNT],
            pool: 0,
            base: 0,
            heads: [0; HEADS],
            seen: [0; SEEN],
            frames: [0; FRAMES],
            first: 0,
            count: 0,
            empty: 0,
            writes: [0; 32],
            pages: [0; 8],
            generation: 0,
            known: [None; KNOWN],
            near: i16::MAX as i32,
            cold: COLD,
            scratch: Scratch::NEW,
            stats: Stats {
                blocks: 0,
                translated: 0,
                bytes: 0,
                evicted: 0,
                cleared: 0,
                written: 0,
                restless: 0,
                done: 0,
                left: [0; WHYS],
                refused: 0,
            },
        }
    }

    /// Ready for a program: `pool` and `base` are where the processor
    /// finds the page frames and this. False: a branch does not reach from
    /// one to the other, or the thunks do not fit.
    pub fn reset(&mut self, pool: u32, base: u32) -> bool {
        let mut a = Asm::new(&mut self.code);
        self.at = context::thunks(&mut a);
        let fits = !a.bad;
        self.ctx.helpers = helpers();
        (self.pool, self.base) = (pool, base);
        self.stats = Stats::default();
        (self.count, self.empty) = (0, 0);
        self.forget_code();
        self.ctx.forget();
        self.ctx.op = 0;
        let far = base.abs_diff(pool).max(base.abs_diff(pool.wrapping_add(1 << 19)));
        fits && far < 15 << 20
    }

    /// Has generated code call `f` for `op` of `x64emu::double`, until the
    /// next `reset`.
    #[cfg(all(feature = "doubles", not(feature = "sim")))]
    pub fn set_double(&mut self, op: u32, f: Double) {
        if let Some(to) = self.ctx.helpers[SINGLE.len()..].get_mut(op as usize) {
            *to = f as usize as u32;
        }
    }

    /// Where `Host::enter` calls, bit 0 set as for any Thumb code.
    pub fn entry(&self) -> u32 {
        self.thunk(ENTER) | 1
    }

    /// The generated code of the thunks: the simulator's.
    pub fn thunks(&self) -> &[u8] {
        &self.code
    }

    /// Where `thunks` is in this.
    pub const THUNKS: usize = offset_of!(Jit, code);

    fn thunk(&self, t: Thunk) -> u32 {
        let at = Self::THUNKS + usize::from(self.at[usize::from(t)]);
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
        self.writes = [0; 32];
        self.pages = [0; 8];
        self.generation = self.generation.wrapping_add(1);
        self.ctx.forget_jumps();
    }

    /// All code goes, and its frames are nobody's.
    pub fn clear(&mut self) {
        if self.count != 0 {
            self.stats.cleared += 1;
        }
        (self.count, self.empty) = (0, 0);
        self.forget_code();
    }

    /// Gives up the oldest frame. None: there is none.
    ///
    /// To go over all code is dear, so that the code of the next few goes,
    /// too (they stay here, the next to be given up).
    pub fn evict(&mut self, pool: &mut [Page]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        if self.empty == 0 {
            self.empty = self.count.min(TOGETHER);
            for i in 0..self.empty {
                put(&mut pool[self.nth(i)], 0, 0);
            }
            self.rebuild(pool);
        }
        let frame = self.nth(0);
        self.first = (self.first + 1) % FRAMES as u8;
        self.count -= 1;
        self.empty -= 1;
        self.stats.evicted += 1;
        Some(frame)
    }

    /// The program's bytes [addr, addr + len) were written: code made of
    /// them goes. What leads to such a block may stay: the block begins with
    /// a way out to its own address now.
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
        for i in self.empty..self.count {
            let frame = self.nth(i);
            let Some(page) = pool.get_mut(frame) else { continue };
            let mut at = 8;
            while at < usize::from(half(page, 0)) {
                let (exits, size) = (half(page, at + EXITS), half(page, at + LEN));
                let span = u32::from(half(page, at + SPAN) & 0x3ff);
                // Its bytes and those written meet: by the lower halves, for
                // most.
                let low = word(page, at + RIP);
                let meets = (low.wrapping_sub(addr as u32) < len as u32)
                    || (addr as u32).wrapping_sub(low) < span;
                if exits & GONE == 0
                    && meets
                    && (rip_of(page, at) < end && rip_of(page, at) + u64::from(span) > addr)
                {
                    // (Never GONE alone: before the entry that would be half
                    // a NOP, which `link` takes for a place to write.)
                    put(page, at + EXITS, exits | GONE | 1);
                    let entry = at + HEADER;
                    let from = self.pool + (frame * PAGE + entry + 4) as u32;
                    let bl = branch(self.thunk(LINK).wrapping_sub(from) as i32, true);
                    for (i, h) in [bl[0], bl[1], 0].into_iter().enumerate() {
                        put(page, entry + 2 * i, h);
                    }
                    gone += 1;
                    let writes = &mut self.writes[low as usize / PAGE % 32];
                    *writes = writes.saturating_add(1);
                    self.stats.restless += u32::from(*writes == RESTLESS);
                }
                at += usize::from(size).next_multiple_of(8).max(8);
            }
        }
        if gone != 0 {
            self.stats.written += gone;
            // The one that runs may be one of them.
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// The `i`th frame, the oldest first.
    fn nth(&self, i: u8) -> usize {
        self.frames[(usize::from(self.first) + usize::from(i)) % FRAMES].into()
    }

    /// Frames lost their blocks: nothing leads to them any more, nor to those
    /// that `written` marked.
    fn rebuild(&mut self, pool: &mut [Page]) {
        self.heads = [0; HEADS];
        self.generation = self.generation.wrapping_add(1);
        self.ctx.forget_jumps();
        for i in self.empty..self.count {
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
                        let site = usize::from(half(&pool[frame], at + len - 2 - 2 * n));
                        let thunk = if site & 1 != 0 { FAR } else { LINK };
                        self.unlink(pool, frame, at + (site & !1), thunk);
                    }
                }
                at += len.next_multiple_of(8).max(8);
            }
        }
    }

    /// Takes the branch at `site` back (to BL `thunk`) if it leads to a block that is gone.
    fn unlink(&self, pool: &mut [Page], frame: usize, site: usize, thunk: Thunk) {
        let page = &pool[frame];
        let [a, b] = [half(page, site), half(page, site + 2)];
        if [a, b] == NOP || b >> 14 & 1 != 0 {
            return; // leads nowhere yet
        }
        let back = b >> 12 & 1 == 0;
        let by = if back { t32::by_if([a, b]) } else { t32::by([a, b]) };
        let to = ((frame * PAGE + site + 4) as i32 + by) as usize;
        let (page, at) = (to / PAGE, to % PAGE);
        let dead = pool
            .get(page)
            .is_none_or(|p| half(p, 0) == 0 || half(p, at - HEADER + EXITS) & GONE != 0);
        if dead {
            let from = self.pool + (frame * PAGE + site + 4) as u32;
            let [a, b] =
                if back { NOP } else { branch(self.thunk(thunk).wrapping_sub(from) as i32, true) };
            put(&mut pool[frame], site, a);
            put(&mut pool[frame], site + 2, b);
        }
    }

    /// The way out whose BL is before `from` leads to `block` now.
    fn link(&self, pool: &mut [Page], from: u32, block: Block) {
        let at = (from - 4 - self.pool) as usize;
        let page = &mut pool[at / PAGE];
        let at = at % PAGE;
        let by = |site: u32| self.address(block).wrapping_sub(site + 4) as i32;
        let back = [half(page, at - 4), half(page, at - 2)] == NOP;
        let (site, [a, b]) = if back {
            (at - 4, t32::branch_if(t32::Cond::Gt, by(from - 8)))
        } else {
            (at, branch(by(from - 4), false))
        };
        put(page, site, a);
        put(page, site + 2, b);
    }

    /// The block for `rip`.
    fn find(&self, pool: &[Page], rip: u64) -> Option<Block> {
        let mut b = self.heads[head(rip)];
        while b != 0 {
            let (frame, at) = place(b);
            let page = pool.get(frame)?;
            // (The lower half tells nearly always.)
            if word(page, at + RIP) == rip as u32
                && rip_of(page, at) == rip
                && half(page, at + EXITS) & GONE == 0
            {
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
        let from = half(pool.get(frame)?, 0);
        (from != 0).then_some((frame, from.into()))
    }

    /// The thunks, seen from a place in a frame.
    fn thunks_from(&self, frame: usize, at: usize) -> i32 {
        let here = self.pool.wrapping_add((frame * PAGE + at) as u32);
        self.base.wrapping_add(Self::THUNKS as u32).wrapping_sub(here) as i32
    }

    /// The block in `page` that has `at`.
    fn holds(page: &Page, at: usize) -> Option<usize> {
        let mut start = 8;
        while start < at {
            let end = start + usize::from(half(page, start + LEN)).next_multiple_of(8).max(8);
            if end > at {
                return Some(start);
            }
            start = end;
        }
        None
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
        let thunks = Thunks { at: &self.at, from: self.thunks_from(frame, at), near: self.near };
        let page = pool.get_mut(frame)?;
        let Scratch { code, sites, wide } = &mut self.scratch;
        let code = &code[..n];
        let made = translate(&mut page[at..], rip, code, wide, sites, thunks, None)?;
        let span: usize = code.iter().map(|d| usize::from(d.fields().len)).sum();
        let h = head(rip);
        let header = [
            (RIP, rip as u16),
            (RIP + 2, (rip >> 16) as u16),
            (RIP + 4, (rip >> 32) as u16),
            (RIP + 6, (rip >> 48) as u16),
            (LEN, made.len as u16),
            (SPAN, span as u16 | (n as u16) << 10),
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

/// Decodes a block to `Jit::scratch`: how many instructions. `most`: no
/// more than these, and to where another block begins.
fn decode<H: Host>(bus: &mut H, rip: u64, most: usize, whole: bool) -> Option<usize> {
    let (mut n, mut wides) = (0, 0);
    let mut at = rip;
    while n < most && at >> 32 == rip >> 32 && at >> 48 == 0 {
        // (The interpreter ran it a moment ago.)
        let d = bus.cached(at).copied().unwrap_or_else(|| decode_at(bus, at));
        let f = d.fields();
        if f.len == 0 {
            break;
        }
        // Nothing comes back from SYSCALL as if it were not there.
        let syscall = f.kind == Kind::Slow
            && bus.code(at).is_some_and(|code| code.starts_with(&[0x0f, 0x05]));
        let mut last = None;
        if is_wide(&f) {
            if wides == WIDES {
                break;
            }
            let mut b = [0; 4];
            let _ = bus.fetch(at + u64::from(f.len) - 4, &mut b);
            last = Some(u32::from_le_bytes(b));
        }
        let (jit, pool) = bus.jit()?;
        if n != 0 && !whole && jit.find(pool, at).is_some() {
            break;
        }
        jit.scratch.code[n] = d;
        if let Some(v) = last {
            jit.scratch.wide[wides] = v;
            wides += 1;
        }
        n += 1;
        at += u64::from(f.len);
        if syscall || ends(f.kind) {
            break;
        }
    }
    Some(n)
}

/// Translates the block at `rip`. None: the interpreter's (nothing there
/// decodes, or there is no room for code).
fn make<H: Host>(bus: &mut H, rip: u64) -> Option<Block> {
    let mut n = decode(bus, rip, LONGEST, false)?;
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
    /// The way out whose BL is before this address, to the block that is
    /// next.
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
        let Some(block) = block(bus, cpu.rip) else {
            after = After::Nothing;
            settle(bus, cpu);
            match interpret(cpu, bus, &mut left) {
                Exit::Budget => continue,
                e => break e,
            }
        };
        let Some((jit, pool)) = bus.jit() else { break Exit::Budget };
        jit.ctx.pc = jit.address(block) | 1;
        jit.ctx.enter_at(cpu.rip);
        match core::mem::replace(&mut after, After::Nothing) {
            After::Link(from, generation) if generation == jit.generation => {
                jit.link(pool, from, block);
            }
            After::Jump => {
                let rip = cpu.rip;
                jit.ctx.jumps[Context::jump(rip)] = [rip as u32, jit.ctx.pc];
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

/// The block at `rip`, translated if it is worth it.
fn block<H: Host>(bus: &mut H, rip: u64) -> Option<Block> {
    let (jit, pool) = bus.jit()?;
    if let Some(b) = jit.find(pool, rip) {
        return Some(b);
    }
    let low = rip as u32;
    if jit.writes[low as usize / PAGE % 32] >= RESTLESS {
        return None;
    }
    let seen = &mut jit.seen[(low ^ low >> 8) as usize % SEEN];
    if *seen < jit.cold {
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
        let why = ctx.why as Thunk;
        jit.stats.left[usize::from(why) % WHYS] += 1;
        // Behind the BL: LR, which has bit 0 set.
        let from = ctx.regs[saved(t32::LR)] & !1;
        let two = |ctx: &Context| u64::from(ctx.regs[1]) << 32 | u64::from(ctx.regs[0]);
        if why == FLAGS {
            ctx.plain(cpu);
            jit.ctx.pc = (from - 4) | 1;
            count(bus, cpu, left, n);
            continue;
        }
        if why == JUMP {
            cpu.rip = two(ctx);
            count(bus, cpu, left, n);
            return Ok(After::Jump);
        }
        let at = from.wrapping_sub(jit.pool) as usize;
        let (frame, at) = (at / PAGE, at % PAGE);
        let Some(page) = pool.get(frame) else { return Ok(After::Nothing) };
        let tail = |i: usize| half(page, at + 2 * i);
        if why == LINK || why == FAR {
            let Some(start) = Jit::holds(page, at) else { return Ok(After::Nothing) };
            let rip = rip_of(page, start);
            let low = if why == LINK {
                (rip as u32).wrapping_add(i32::from(tail(0) as i16) as u32)
            } else {
                word(page, at)
            };
            cpu.rip = rip >> 32 << 32 | u64::from(low);
            let after = After::Link(from, jit.generation);
            count(bus, cpu, left, n);
            return Ok(if *left > 0 { after } else { After::Nothing });
        }

        // The block, which may be gone when Rust is done: a page to write
        // may take its frame.
        let start = if why == STEP {
            Some(at.wrapping_sub(2 * usize::from(tail(0) & 0xfff)))
        } else {
            Jit::holds(page, at)
        };
        let Some(start) = start else { return Ok(After::Nothing) };
        let (rip, generation) = (rip_of(page, start), jit.generation);
        let (sofar, place, next) = if why == STEP {
            (tail(1) & 63, tail(1) >> 6, tail(0) >> 12)
        } else {
            let most = usize::from(half(page, start + SPAN) >> 10);
            // The page to where the thunk looks for it, and again; unless
            // it is there and the access is odd.
            let addr = two(&jit.ctx);
            let write = why == MISS_WRITE;
            let slots = if write { &jit.ctx.writes[..] } else { &jit.ctx.reads[..] };
            let slot = (addr >> 12) as usize % slots.len();
            let old = slots[slot];
            let there = old.low == addr as u32 & !0xfff && old.high == (addr >> 32) as u32;
            if why != ODD
                && !there
                && let Some(host) = bus.reach(addr, write)
                && let Some((jit, _)) = bus.jit()
            {
                let new = Near::new(addr as u32 & !0xfff, (addr >> 32) as u32, host);
                let slots = if write { &mut jit.ctx.writes[..] } else { &mut jit.ctx.reads[..] };
                // (As it is now: `reach` may have forgotten them all.)
                if context::PARTNERS {
                    slots[slot ^ (slots.len() / 2)] = slots[slot];
                }
                slots[slot] = new;
                if generation == jit.generation {
                    jit.ctx.pc = (from - 4) | 1;
                    count(bus, cpu, left, n);
                    continue;
                }
            }
            let slot = from as usize / 2 % KNOWN;
            let known = bus.jit().and_then(|(jit, _)| jit.known[slot]);
            let known = known.filter(|k| k.from == from && k.generation == generation);
            let found = known.map(|k| k.found);
            let found = found.or_else(|| until(bus, rip, most, frame, start, at));
            let Some((sofar, place, flags)) = found else {
                // (Its instructions are there: `written` sees to that.)
                return Err(Exit::Budget);
            };
            let Some((jit, _)) = bus.jit() else { return Ok(After::Nothing) };
            jit.stats.refused += 1;
            jit.known[slot] = Some(Known { from, generation, found: (sofar, place, flags) });
            flags.keep(&mut jit.ctx);
            (sofar, place, 0)
        };
        let (here, sofar) = (rip + u64::from(place), i32::from(sofar));
        // The interpreter's, with everything as it was before it.
        count(bus, cpu, left, n);
        settle(bus, cpu);
        cpu.rip = here;
        let exit = one(cpu, bus, left);
        if exit != Exit::Budget {
            count(bus, cpu, left, sofar);
            return Err(exit);
        }
        // On in the block if it is still there and that is where the
        // program goes.
        if next != 0
            && let Some((jit, _)) = bus.jit()
            && generation == jit.generation
            && cpu.rip == here + u64::from(next)
            && cpu.cs == CS64
            && cpu.flags.bits & TF == 0
            && *left > sofar
        {
            jit.ctx.pc = (from + 4) | 1;
            continue;
        }
        count(bus, cpu, left, sofar);
        return Ok(After::Nothing);
    }
}

/// What holds before the instruction whose BL ends at `at` in `frame`: the
/// instructions done, its place, and its flags. By translating the block
/// at `start` again.
fn until<H: Host>(
    bus: &mut H,
    rip: u64,
    most: usize,
    frame: usize,
    start: usize,
    at: usize,
) -> Option<Found> {
    let n = decode(bus, rip, most.min(LONGEST), true)?;
    let (jit, _) = bus.jit()?;
    let mut until = Until { at: at - start, found: None };
    let thunks = Thunks { at: &jit.at, from: jit.thunks_from(frame, start), near: jit.near };
    let Scratch { code, sites, wide } = &mut jit.scratch;
    let _ = translate(&mut [], rip, &code[..n], wide, sites, thunks, Some(&mut until));
    until.found
}

/// For `Host::enter`: r7 is the `Cpu`'s address.
impl Context {
    pub fn set_cpu(&mut self, address: u32) {
        self.regs[saved(CPU)] = address;
    }
}
