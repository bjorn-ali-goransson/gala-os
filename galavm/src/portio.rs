//! Port I/O instructions emulated from what an exit reports, for a
//! hypervisor that does not do it itself (Windows Hypervisor Platform:
//! its I/O port exit gives the access -- port, size, direction, whether
//! it is a string instruction and has a REP prefix -- and RAX, RCX, RSI,
//! RDI, DS and ES, and leaves the instruction to the program). KVM does
//! this in the kernel and hands over the bytes (`kvm.rs`).
//!
//! `in` and `out` move RAX's low bytes; `ins` and `outs` move memory at
//! ES:RDI and DS:RSI, guest virtual addresses translated through the
//! guest's page tables (`boot::translate`), RCX times with REP, RSI or RDI
//! stepping by the size, backwards when RFLAGS.DF is set. gala's kernel
//! runs in long mode with 64-bit addresses, which is all this handles.

use crate::boot::{translate, walk};
use crate::devices::{Action, DEBUGCON, Ports};
use crate::memory::Ram;

/// The access an I/O port exit describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub port: u16,
    /// 1, 2 or 4 bytes.
    pub size: u8,
    pub write: bool,
    /// `ins` / `outs` rather than `in` / `out`.
    pub string: bool,
    pub rep: bool,
}

impl Access {
    /// Whether it names memory by its virtual address, so that `emulate`
    /// needs CR3: a string instruction's, or a line of the event stream.
    pub fn names_memory(&self) -> bool {
        self.string || self.write && self.port == DEBUGCON && self.size == 4
    }
}

/// The registers an I/O instruction reads and writes. `emulate` updates
/// them; the caller writes back those it changed and moves RIP past the
/// instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub rax: u64,
    pub rcx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rflags: u64,
    /// Segment bases (zero in long mode but for FS and GS, which port
    /// string instructions do not use without an override).
    pub ds_base: u64,
    pub es_base: u64,
    /// The guest's CR3, if the access names memory ([`Access::names_memory`]).
    pub cr3: u64,
}

/// A register an I/O instruction writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written {
    Rax,
    Rcx,
    Rsi,
    Rdi,
}

/// The registers `access` writes, with their values in `regs`, and no
/// other: any other is the guest's, and what an exit reports of it need
/// not be its value (Windows says 0 for RCX, RSI and RDI at a plain `in`
/// or `out`).
pub fn written(access: Access, regs: &Regs) -> Vec<(Written, u64)> {
    let mut out = Vec::new();
    match (access.string, access.write) {
        (false, true) => {}
        (false, false) => out.push((Written::Rax, regs.rax)),
        (true, true) => out.push((Written::Rsi, regs.rsi)),
        (true, false) => out.push((Written::Rdi, regs.rdi)),
    }
    if access.string && access.rep {
        out.push((Written::Rcx, regs.rcx));
    }
    out
}

/// RFLAGS.DF: string instructions step backwards.
const DF: u64 = 1 << 10;
/// The guest's smallest page.
const PAGE: u64 = 4096;

/// Emulates the access on `ports`, updating `regs`. A write that ends the
/// machine (isa-debug-exit) stops a string instruction there: the
/// registers say how far it got.
pub fn emulate(
    access: Access,
    regs: &mut Regs,
    ram: &Ram,
    ports: &mut Ports,
) -> Result<Action, String> {
    let size = usize::from(access.size);
    if !matches!(size, 1 | 2 | 4) {
        return Err(format!("port {:#x}: an access of {size} bytes", access.port));
    }
    if !access.string {
        if access.write {
            let bytes = regs.rax.to_le_bytes();
            if access.port == DEBUGCON && size == 4 {
                ports.line(regs.rax as u32, ram, || Ok(regs.cr3))?;
                return Ok(Action::Continue);
            }
            return Ok(ports.write(access.port, &bytes[..size]));
        }
        let mut data = [0u8; 4];
        ports.read(access.port, &mut data[..size]);
        let value = u64::from(u32::from_le_bytes(data));
        regs.rax = match size {
            // A 32-bit destination zero-extends into the whole register.
            4 => value,
            1 => (regs.rax & !0xff) | value,
            _ => (regs.rax & !0xffff) | value,
        };
        return Ok(Action::Continue);
    }
    let mut count = if access.rep { regs.rcx } else { 1 };
    let step = if regs.rflags & DF != 0 { (size as u64).wrapping_neg() } else { size as u64 };
    // A log line or event for a port that takes a stream of bytes: a
    // page's part of it at once.
    if access.write && access.rep && size == 1 && step == 1 && Ports::takes_stream(access.port) {
        let mut piece = [0u8; PAGE as usize];
        while count != 0 {
            let at = regs.ds_base.wrapping_add(regs.rsi);
            let pa = physical(ram, regs.cr3, at, false)?;
            let n = count.min(PAGE - at % PAGE);
            let data = &mut piece[..n as usize];
            ram.read_into(pa, data).ok_or(format!("{pa:#x} is not RAM"))?;
            ports.write(access.port, data);
            regs.rsi = regs.rsi.wrapping_add(n);
            count -= n;
            regs.rcx = count;
        }
        return Ok(Action::Continue);
    }
    for _ in 0..count {
        let mut data = [0u8; 4];
        let action = if access.write {
            let at = regs.ds_base.wrapping_add(regs.rsi);
            read_virtual(ram, regs.cr3, at, &mut data[..size])?;
            regs.rsi = regs.rsi.wrapping_add(step);
            ports.write(access.port, &data[..size])
        } else {
            ports.read(access.port, &mut data[..size]);
            let at = regs.es_base.wrapping_add(regs.rdi);
            write_virtual(ram, regs.cr3, at, &data[..size])?;
            regs.rdi = regs.rdi.wrapping_add(step);
            Action::Continue
        };
        if access.rep {
            regs.rcx -= 1;
        }
        if let Action::Exit(_) = action {
            return Ok(action);
        }
    }
    Ok(Action::Continue)
}

/// The guest physical address of guest virtual `va`, or why not.
pub fn physical(ram: &Ram, cr3: u64, va: u64, write: bool) -> Result<u64, String> {
    match translate(ram, cr3, va) {
        Some((pa, writable, _)) if writable || !write => Ok(pa),
        Some(_) => Err(format!("a port string instruction writes read-only {va:#x}")),
        None => Err(format!(
            "a port string instruction touches unmapped {va:#x} ({})",
            walk(ram, cr3, va)
        )),
    }
}

/// Reads `out.len()` bytes at guest virtual `va` (a byte at a time: an
/// element may straddle a page).
fn read_virtual(ram: &Ram, cr3: u64, va: u64, out: &mut [u8]) -> Result<(), String> {
    for (i, b) in out.iter_mut().enumerate() {
        let pa = physical(ram, cr3, va.wrapping_add(i as u64), false)?;
        ram.read_into(pa, std::slice::from_mut(b)).ok_or(format!("{pa:#x} is not RAM"))?;
    }
    Ok(())
}

fn write_virtual(ram: &Ram, cr3: u64, va: u64, data: &[u8]) -> Result<(), String> {
    for (i, b) in data.iter().enumerate() {
        let pa = physical(ram, cr3, va.wrapping_add(i as u64), true)?;
        ram.write(pa, &[*b])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const COM1: u16 = 0x3f8;
    const CR3: u64 = 0x1000;
    /// Guest virtual 0x40_0000 maps guest physical 0x40_0000 (a 2 MiB
    /// page, writable); 0x60_0000 is a read-only 2 MiB page; nothing else.
    fn machine() -> (Ram, Ports, Shared) {
        let ram = Ram::zeroed(16 << 20);
        ram.write_u64(0x1000, 0x2000 | 3).unwrap();
        ram.write_u64(0x2000, 0x3000 | 3).unwrap();
        ram.write_u64(0x3000 + 2 * 8, 0x40_0000 | 0x83).unwrap();
        ram.write_u64(0x3000 + 3 * 8, 0x60_0000 | 0x81).unwrap();
        let out = Shared::default();
        (ram, Ports::new(Box::new(out.clone()), None), out)
    }

    fn access(port: u16, size: u8, write: bool, string: bool, rep: bool) -> Access {
        Access { port, size, write, string, rep }
    }

    #[test]
    fn only_what_the_instruction_writes() {
        use Written::*;
        let regs = Regs { rax: 1, rcx: 2, rsi: 3, rdi: 4, ..Regs::default() };
        let of = |write, string, rep| written(access(COM1, 1, write, string, rep), &regs);
        assert_eq!(of(true, false, false), []);
        assert_eq!(of(false, false, false), [(Rax, 1)]);
        assert_eq!(of(true, true, false), [(Rsi, 3)]);
        assert_eq!(of(false, true, true), [(Rdi, 4), (Rcx, 2)]);
    }

    #[test]
    fn in_and_out() {
        let (ram, mut ports, out) = machine();
        let mut regs = Regs { rax: 0x1122_3344_5566_7741, cr3: CR3, ..Regs::default() };
        let a = emulate(access(COM1, 1, true, false, false), &mut regs, &ram, &mut ports);
        assert_eq!(a, Ok(Action::Continue));
        assert_eq!(out.0.lock().unwrap().as_slice(), b"A");
        // A byte read keeps RAX's upper bytes (COM1's line status: 0x60).
        let r = emulate(access(COM1 + 5, 1, false, false, false), &mut regs, &ram, &mut ports);
        assert_eq!(r, Ok(Action::Continue));
        assert_eq!(regs.rax, 0x1122_3344_5566_7760);
        // A 32-bit read zero-extends (an empty PCI bus: all ones).
        emulate(access(0xcfc, 4, false, false, false), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(regs.rax, 0xffff_ffff);
        // A 16-bit read keeps the upper 48 bits.
        regs.rax = 0xaaaa_bbbb_cccc_dddd;
        emulate(access(0xcfc, 2, false, false, false), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(regs.rax, 0xaaaa_bbbb_cccc_ffff);
        // isa-debug-exit ends the machine as QEMU's does.
        regs.rax = 0x10;
        let e = emulate(access(0xf4, 1, true, false, false), &mut regs, &ram, &mut ports);
        assert_eq!(e, Ok(Action::Exit(33)));
    }

    #[test]
    fn rep_outsb_through_the_page_tables() {
        let (ram, mut ports, out) = machine();
        ram.write(0x40_0100, b"gala: boot\n").unwrap();
        let mut regs = Regs { rsi: 0x40_0100, rcx: 11, cr3: CR3, ..Regs::default() };
        let a = emulate(access(COM1, 1, true, true, true), &mut regs, &ram, &mut ports);
        assert_eq!(a, Ok(Action::Continue));
        assert_eq!(out.0.lock().unwrap().as_slice(), b"gala: boot\n");
        assert_eq!((regs.rsi, regs.rcx), (0x40_010b, 0));
        // Without REP: one element, RCX untouched.
        regs.rcx = 7;
        regs.rsi = 0x40_0100;
        emulate(access(COM1, 1, true, true, false), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!((regs.rsi, regs.rcx), (0x40_0101, 7));
        assert_eq!(out.0.lock().unwrap().as_slice(), b"gala: boot\ng");
    }

    #[test]
    fn a_long_string_crosses_pages_and_stops_at_a_hole() {
        let (ram, mut ports, out) = machine();
        // From 100 bytes before the end of 0x40_0000's 2 MiB page into
        // 0x60_0000's, which can be read.
        let text: Vec<u8> = (0..5000u32).map(|i| b'a' + (i % 26) as u8).collect();
        ram.write(0x5f_ff9c, &text).unwrap();
        let mut regs = Regs { rsi: 0x5f_ff9c, rcx: 5000, cr3: CR3, ..Regs::default() };
        emulate(access(COM1, 1, true, true, true), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(out.0.lock().unwrap().as_slice(), text);
        assert_eq!((regs.rsi, regs.rcx), (0x5f_ff9c + 5000, 0));
        // Nothing is mapped after it: what was before the hole is out, and
        // the registers say how far it got.
        out.0.lock().unwrap().clear();
        let mut regs = Regs { rsi: 0x7f_fffe, rcx: 5, cr3: CR3, ..Regs::default() };
        let e = emulate(access(COM1, 1, true, true, true), &mut regs, &ram, &mut ports);
        assert!(e.unwrap_err().contains("unmapped 0x800000"));
        assert_eq!(out.0.lock().unwrap().len(), 2);
        assert_eq!((regs.rsi, regs.rcx), (0x80_0000, 3));
    }

    #[test]
    fn an_event_goes_by_its_address() {
        let (ram, _, _) = machine();
        // The kernel's half: the top 2 GiB, by the same page directory.
        ram.write_u64(0x1000 + 511 * 8, 0x2000 | 3).unwrap();
        ram.write_u64(0x2000 + 510 * 8, 0x3000 | 3).unwrap();
        ram.write(0x40_0400, b"{\"t\":1}\nmore").unwrap();
        let events = Shared::default();
        let mut ports = Ports::new(Box::new(std::io::sink()), Some(Box::new(events.clone())));
        // The kernel asks first.
        let mut regs = Regs { cr3: CR3, ..Regs::default() };
        emulate(access(DEBUGCON, 4, false, false, false), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(regs.rax as u32, u32::from_le_bytes(*b"gala"));
        // The caller is told that CR3 is needed for a line, and only then.
        assert!(access(DEBUGCON, 4, true, false, false).names_memory());
        assert!(!access(DEBUGCON, 4, false, false, false).names_memory());
        assert!(!access(COM1, 1, true, false, false).names_memory());
        // Eight bytes at 0x...80400400, twice (the second by the place known).
        for _ in 0..2 {
            regs.rax = 0x8040_0400 | (8 - 1);
            emulate(access(DEBUGCON, 4, true, false, false), &mut regs, &ram, &mut ports).unwrap();
        }
        assert_eq!(events.0.lock().unwrap().as_slice(), b"{\"t\":1}\n{\"t\":1}\n");
        // A place that is not mapped is an error, not silence.
        regs.rax = 0x8080_0000;
        let e = emulate(access(DEBUGCON, 4, true, false, false), &mut regs, &ram, &mut ports);
        assert!(e.unwrap_err().contains("unmapped"));
    }

    #[test]
    fn the_direction_flag_steps_backwards() {
        let (ram, mut ports, out) = machine();
        ram.write(0x40_0200, b"abc").unwrap();
        let mut regs =
            Regs { rsi: 0x40_0202, rcx: 3, rflags: 0x2 | DF, cr3: CR3, ..Regs::default() };
        emulate(access(COM1, 1, true, true, true), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(out.0.lock().unwrap().as_slice(), b"cba");
        assert_eq!(regs.rsi, 0x40_01ff);
    }

    #[test]
    fn rep_insw_fills_memory() {
        let (ram, mut ports, _) = machine();
        // Two words from an empty PCI bus (all ones) to ES:RDI.
        let mut regs = Regs { rdi: 0x40_0300, rcx: 2, cr3: CR3, ..Regs::default() };
        emulate(access(0xcfc, 2, false, true, true), &mut regs, &ram, &mut ports).unwrap();
        assert_eq!(ram.read(0x40_0300, 5).unwrap(), vec![0xff, 0xff, 0xff, 0xff, 0]);
        assert_eq!((regs.rdi, regs.rcx), (0x40_0304, 0));
        // Into a read-only page: refused, nothing written.
        regs.rdi = 0x60_0000;
        regs.rcx = 1;
        let e = emulate(access(0xcfc, 2, false, true, true), &mut regs, &ram, &mut ports);
        assert!(e.unwrap_err().contains("read-only 0x600000"));
    }

    #[test]
    fn the_exit_port_stops_a_string_where_it_is() {
        let (ram, mut ports, _) = machine();
        ram.write(0x40_0400, &[0x10, 0x11, 0x12]).unwrap();
        let mut regs = Regs { rsi: 0x40_0400, rcx: 3, cr3: CR3, ..Regs::default() };
        let a = emulate(access(0xf4, 1, true, true, true), &mut regs, &ram, &mut ports);
        assert_eq!(a, Ok(Action::Exit(33)));
        assert_eq!((regs.rsi, regs.rcx), (0x40_0401, 2));
    }

    #[test]
    fn an_unmapped_address_is_an_error() {
        let (ram, mut ports, _) = machine();
        let mut regs = Regs { rsi: 0x80_0000, rcx: 1, cr3: CR3, ..Regs::default() };
        let e = emulate(access(COM1, 1, true, true, true), &mut regs, &ram, &mut ports);
        assert!(e.unwrap_err().contains("unmapped 0x800000"));
        // A size no instruction has.
        let e = emulate(access(COM1, 8, true, false, false), &mut regs, &ram, &mut ports);
        assert!(e.is_err());
    }
}
