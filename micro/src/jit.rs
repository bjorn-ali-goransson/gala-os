//! Generated code for programs (`x64thumb`): what the translator needs of
//! an address space, and of the processor.
//!
//! Translated code is in page frames no program uses. Such a frame is
//! marked `CODE` in `Space::owner` and counts as free: whoever needs a
//! frame gets it at once (`Space::new_frame`), its code is made again if
//! it runs again, and nothing a program could do before fails for it.

use crate::kernel::{Memory, Platform};
use crate::mem::{CodeCache, Page};
use x64emu::{Cpu, Exit};
use x64thumb::Host;
pub use x64thumb::Jit;

/// Runs generated code: the board's, or a simulator.
pub trait Processor {
    /// Where the processor finds the page frames and the `Jit`.
    fn places(&self, pool: &[Page], jit: &Jit) -> [u32; 2];
    /// Where it finds these bytes of a program's file, if it does.
    fn place(&self, bytes: &[u8]) -> Option<u32>;
    /// After `Jit::reset`: what this processor does better than Rust
    /// (`Jit::set_double`).
    fn prepare(&self, jit: &mut Jit) {
        let _ = jit;
    }
    /// `x64thumb::Host::enter`.
    fn enter(&mut self, jit: &mut Jit, pool: &mut [Page], cpu: &mut Cpu);
}

/// The translator and who runs what it makes.
pub struct Translator<'a> {
    pub jit: &'a mut Jit,
    pub processor: &'a mut dyn Processor,
}

/// What a program's code is run with. Whoever owns the memory lends it,
/// for the kernels are made on the stack.
#[derive(Default)]
pub struct Code<'a> {
    /// Keeps decoded instructions; without it each is decoded every time
    /// the interpreter runs it.
    pub cache: Option<&'a mut CodeCache>,
    /// Without it all are the interpreter's.
    pub translator: Option<Translator<'a>>,
}

impl<'a> Code<'a> {
    pub fn cached(cache: &'a mut CodeCache) -> Self {
        Code { cache: Some(cache), translator: None }
    }
}

impl<P: Platform> Host for Memory<'_, '_, P> {
    fn jit(&mut self) -> Option<(&mut Jit, &mut [Page])> {
        self.space.jit()
    }
    fn frame(&mut self) -> Option<usize> {
        self.space.code_frame()
    }
    fn reach(&mut self, addr: u64, write: bool) -> Option<u32> {
        self.space.reach(addr, write)
    }
    fn enter(&mut self, cpu: &mut Cpu) {
        self.space.enter(cpu);
    }
}

/// A thread's turn of about `budget` instructions.
// (Never a part of its caller, which it becomes in an image of Linux
// programs alone: micro/rp2350/hot.ld names it.)
#[inline(never)]
pub(crate) fn run<P: Platform>(cpu: &mut Cpu, memory: &mut Memory<'_, '_, P>, budget: u64) -> Exit {
    x64thumb::run(cpu, memory, budget)
}

/// The report at a program's end.
pub(crate) struct Report<'k>(pub &'k Jit);

impl core::fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = &self.0.stats;
        let [_, link, far, step, jump, _, flags, read, write, odd] = s.left;
        write!(
            f,
            "translated: {} instructions in {} blocks of {} bytes, {} frames now; {} run so; code gone: {} frames taken, {} times all, {} blocks written to ({} pages given up for it); left {} to link, {jump} to jump, {read} for a page to read, {write} to write ({} of both refused), {odd} for odd numbers, {step} to interpret, {flags} for flags",
            s.translated,
            s.blocks,
            s.bytes,
            self.0.frames(),
            s.done,
            s.evicted,
            s.cleared,
            s.written,
            s.restless,
            link + far,
            s.refused.saturating_sub(odd)
        )
    }
}
