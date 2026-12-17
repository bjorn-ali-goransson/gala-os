//! The PC's legacy serial ports that programs reach (`\\.\COM2`;
//! nt::serial): their registers, for the NT layer's 16550 driver, through
//! `nt::platform`'s `SerialPorts`. COM1 (0x3f8) is the kernel's log
//! (`serial`) and is never one of them.
//!
//! Only the registers are here: what is programmed into them, and when,
//! is nt::serial's (`nt/serial/uart.rs` names them), which holds its port's
//! lock around every access, so a port's registers have one user at a
//! time. Each port's ISA interrupt is routed through the I/O APIC
//! (`route`: `ioapic::route_isa`) to the driver's handler, unmasked only
//! while the driver wants it (`set_irq_enabled`: while the port is open).

use core::sync::atomic::{AtomicUsize, Ordering};

use super::interrupts::TrapFrame;
use super::ioapic;
use super::port::Port;

/// What an interrupt of a port calls: the driver's handler with the
/// port's index (`route`), per entry of PORTS.
static HANDLERS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
/// The routes taken, as `ioapic::route_isa` gave them.
static ROUTES: crate::sync::IrqMutex<[Option<ioapic::Route>; 1]> =
    crate::sync::IrqMutex::named("uart.routes", [None; 1]);

/// The ports looked for: (I/O base, DOS name, ISA interrupt). COM2 only
/// for now (QEMU's second `-serial`); COM3 and COM4 (0x3e8, 0x2e8) share
/// their interrupts with COM1 and COM2 and are rarer still.
const PORTS: [(u16, &str, u8); 1] = [(0x2f8, "COM2", 3)];

/// How many ports there may be (each is probed: `probe`).
pub fn count() -> usize {
    PORTS.len()
}

/// Port `index`'s I/O base, DOS name and ISA interrupt.
pub fn describe(index: usize) -> Option<(u16, &'static str, u8)> {
    PORTS.get(index).copied()
}

/// Routes port `index`'s ISA interrupt to `handler` (called with the
/// index, in interrupt context, with the interrupt then ended): the I/O
/// APIC's route, the entry masked until `set_irq_enabled`: (GSI, vector,
/// level-triggered, active low). None (logged here, with why) when it
/// cannot be routed.
pub fn route(index: usize, handler: fn(usize)) -> Option<(u32, u8, bool, bool)> {
    let &(base, name, irq) = PORTS.get(index)?;
    HANDLERS[index].store(handler as usize, Ordering::Release);
    match ioapic::route_isa(irq, on_irq) {
        Ok(route) => {
            ROUTES.lock()[index] = Some(route);
            Some((route.gsi, route.vector, route.level, route.active_low))
        }
        Err(e) => {
            HANDLERS[index].store(0, Ordering::Release);
            crate::warn!("uart: {name} at I/O {base:#x}: IRQ {irq} not routed: {e}");
            None
        }
    }
}

/// Unmasks (`on`) or masks port `index`'s routed interrupt.
pub fn set_irq_enabled(index: usize, on: bool) {
    let route = ROUTES.lock().get(index).copied().flatten();
    if let Some(route) = route {
        ioapic::set_enabled(&route, on);
    }
}

/// An ISA interrupt of the ports: each port on that line is handled
/// (COM3 and COM4 would share COM1's and COM2's), then it is ended.
fn on_irq(frame: &mut TrapFrame) {
    let vector = frame.vector as u8;
    let irq = vector.wrapping_sub(ioapic::ISA_VECTOR_BASE);
    for (index, &(_, _, line)) in PORTS.iter().enumerate() {
        if line != irq {
            continue;
        }
        let raw = HANDLERS[index].load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: only `route` stores non-zero values, and it stores
            // `fn(usize)`s.
            let handler = unsafe { core::mem::transmute::<usize, fn(usize)>(raw) };
            handler(index);
        }
    }
    ioapic::end_of_interrupt();
}

/// The scratch register (7): a byte the UART only keeps, which a port
/// with nothing behind it does not (it reads 0xff).
const SCRATCH: u16 = 7;

/// Whether a UART answers at port `index`: its scratch register keeps
/// two patterns written to it. Touches nothing else.
pub fn probe(index: usize) -> bool {
    let Some(&(base, _, _)) = PORTS.get(index) else { return false };
    [0x5a, 0xa5].iter().all(|&pattern| {
        write_reg(base, SCRATCH, pattern);
        read_reg(base, SCRATCH) == pattern
    })
}

/// Reads register `reg` (0-7) of port `index` (0 if there is no such
/// port).
pub fn read(index: usize, reg: u8) -> u8 {
    match PORTS.get(index) {
        Some(&(base, _, _)) if reg < 8 => read_reg(base, u16::from(reg)),
        _ => 0,
    }
}

/// Writes register `reg` (0-7) of port `index` (nothing if there is no
/// such port).
pub fn write(index: usize, reg: u8, value: u8) {
    if let Some(&(base, _, _)) = PORTS.get(index)
        && reg < 8
    {
        write_reg(base, u16::from(reg), value);
    }
}

fn read_reg(base: u16, reg: u16) -> u8 {
    // SAFETY: `base` is a legacy UART's I/O base from PORTS and `reg` one
    // of its eight registers: reading them changes the UART's state (a
    // received byte taken, status bits cleared) and nothing in memory.
    // nt::serial holds the port's lock around every access, so the
    // registers have one user at a time.
    unsafe { Port::<u8>::new(base + reg).read() }
}

fn write_reg(base: u16, reg: u16, value: u8) {
    // SAFETY: as `read_reg`: a UART register, which has no access to
    // memory (no DMA), under nt::serial's port lock.
    unsafe { Port::<u8>::new(base + reg).write(value) }
}
