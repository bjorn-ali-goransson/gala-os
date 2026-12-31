//! The chip's processor, simulated (`x64thumb::sim`), for the code that
//! programs are translated to.

use gala_micro::jit::{Jit, Processor};
use gala_micro::mem::{PAGE, Page};
use std::cell::RefCell;
use x64emu::Cpu;
use x64thumb::sim::{self, GUEST, JIT, POOL};

/// What `Translator` runs on.
#[derive(Default)]
pub struct Simulated {
    /// The files' pages the program reads: where they are, and a copy
    /// (they never change).
    files: RefCell<Vec<(usize, Box<Page>)>>,
    /// Spent in generated code, as the RP2350's emulator counts.
    pub cycles: u64,
}

struct Files<'a>(&'a [(usize, Box<Page>)]);

impl sim::Memory for Files<'_> {
    fn load(&mut self, addr: u32, size: u32) -> u32 {
        let at = (addr - GUEST) as usize;
        let bytes = &self.0[at / PAGE].1[at % PAGE..][..size as usize];
        bytes.iter().rev().fold(0, |v, b| v << 8 | u32::from(*b))
    }
    fn store(&mut self, addr: u32, _: u32, _: u32) {
        panic!("a store to a file's page: {addr:x}")
    }
    fn fetch(&mut self, addr: u32) -> u16 {
        panic!("a jump into a file's page: {addr:x}")
    }
}

impl Processor for Simulated {
    fn places(&self, _: &[Page], _: &Jit) -> [u32; 2] {
        [POOL, JIT]
    }
    fn place(&self, bytes: &[u8]) -> Option<u32> {
        let mut files = self.files.borrow_mut();
        let at = bytes.as_ptr() as usize;
        let i = files.iter().position(|f| f.0 == at).unwrap_or_else(|| {
            files.push((at, Box::new(bytes.try_into().unwrap())));
            files.len() - 1
        });
        Some(GUEST + (i * PAGE) as u32)
    }
    fn enter(&mut self, jit: &mut Jit, pool: &mut [Page], cpu: &mut Cpu) {
        self.cycles += sim::enter(jit, pool, cpu, &mut Files(&self.files.borrow()));
    }
}
