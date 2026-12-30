//! The machine's PCI bus (PCI Local Bus specification 3.0, chapter 6), on a
//! machine that has a device for it: a host bridge, then a function per
//! device, their configuration space reached through mechanism #1 (ports
//! 0xcf8 and 0xcfc).
//!
//! A device has one memory BAR, placed here as a PC's firmware would, in the
//! hole below 4 GiB (`WINDOW`). Its registers are memory that the guest
//! reads by itself, without leaving for galavm; what it writes there comes to the
//! device, which then changes what is read. That makes a device's status
//! free to look at, which drivers that poll do all the time.

use std::sync::{Arc, Mutex, PoisonError};

use crate::memory::Ram;
use crate::output::say;

/// Where the BARs are: above any screen (`screen::BASE`), below the APICs.
pub const WINDOW: u64 = 0xe000_0000;

/// The configuration address register's bit that says it is one.
const ENABLE: u32 = 1 << 31;

const COMMAND: usize = 0x04;
const MEMORY_SPACE: u8 = 1 << 1;
const STATUS: usize = 0x06;
const HAS_CAPABILITIES: u8 = 1 << 4;
const BAR0: usize = 0x10;
const CAPABILITIES: usize = 0x34;

/// What a function says it is.
#[derive(Clone, Copy, Debug, Default)]
pub struct Identity {
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem: u16,
    pub revision: u8,
    /// Base class, subclass, programming interface.
    pub class: [u8; 3],
}

pub trait Device: Send + Sync {
    fn identity(&self) -> Identity;

    /// Its capabilities, each from its id on: the second byte, where the
    /// next one is, is filled in here.
    fn capabilities(&self) -> Vec<Vec<u8>>;

    /// Its registers (BAR 0) as the guest reads them: a power of two of
    /// bytes, whole pages.
    fn registers(&self) -> &Ram;

    /// The guest wrote `data` at `offset` of its registers.
    fn write(&self, offset: u64, data: &[u8]);
}

struct Function {
    space: Mutex<Space>,
    /// None: the host bridge.
    device: Option<Arc<dyn Device>>,
    /// Where its BAR is, and how long.
    bar: (u64, u64),
}

/// A function's configuration space, and which of its bits can be written.
struct Space {
    bytes: [u8; 256],
    writable: [u8; 256],
}

impl Space {
    fn new(id: Identity, capabilities: &[Vec<u8>], (base, len): (u64, u64)) -> Space {
        let mut space = Space { bytes: [0; 256], writable: [0; 256] };
        space.set(0x00, &id.vendor.to_le_bytes());
        space.set(0x02, &id.device.to_le_bytes());
        space.set(0x08, &[id.revision, id.class[2], id.class[1], id.class[0]]);
        space.set(0x2c, &id.subsystem_vendor.to_le_bytes());
        space.set(0x2e, &id.subsystem.to_le_bytes());
        if len != 0 {
            // I/O and memory decoding and bus mastering (bits 0 to 2), and
            // INTx off (bit 10).
            space.set(COMMAND, &[MEMORY_SPACE]);
            space.writable[COMMAND..COMMAND + 2].copy_from_slice(&[0x07, 0x04]);
            // A 32-bit memory BAR. The bits below its length stay 0: that
            // is how a driver finds the length.
            space.set(BAR0, &(base as u32).to_le_bytes());
            let mask = (len as u32).wrapping_neg().to_le_bytes();
            space.writable[BAR0..BAR0 + 4].copy_from_slice(&mask);
        }
        // Each capability on 4 bytes, the one before it pointing to it.
        let (mut at, mut link) = (0x40, CAPABILITIES);
        for capability in capabilities {
            space.bytes[STATUS] |= HAS_CAPABILITIES;
            space.set(at, capability);
            space.bytes[at + 1] = 0;
            space.bytes[link] = at as u8;
            (link, at) = (at + 1, (at + capability.len()).next_multiple_of(4));
        }
        space
    }

    fn set(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn write(&mut self, at: usize, data: &[u8]) {
        for (i, new) in data.iter().enumerate() {
            let can = self.writable[at + i];
            let byte = &mut self.bytes[at + i];
            *byte = *byte & !can | new & can;
        }
    }

    /// The address its BAR says, if it answers there.
    fn answers_at(&self) -> Option<u64> {
        let bar = self.bytes[BAR0..BAR0 + 4].try_into().map_or(0, u32::from_le_bytes);
        (self.bytes[COMMAND] & MEMORY_SPACE != 0).then_some(u64::from(bar))
    }
}

/// Bus 0.
pub struct Pci {
    functions: Vec<Function>,
}

impl Pci {
    pub fn new(devices: Vec<Arc<dyn Device>>) -> Pci {
        // A bridge from the host to PCI; its ids are QEMU's, which has a
        // range of them for virtual machines.
        let bridge =
            Identity { vendor: 0x1b36, device: 0x0008, class: [6, 0, 0], ..Identity::default() };
        let bridge = Space::new(bridge, &[], (0, 0));
        let mut functions = vec![Function { space: Mutex::new(bridge), device: None, bar: (0, 0) }];
        let mut next = WINDOW;
        for device in devices {
            let len = device.registers().size();
            let base = next.next_multiple_of(len);
            next = base + len;
            let space = Space::new(device.identity(), &device.capabilities(), (base, len));
            functions.push(Function {
                space: Mutex::new(space),
                device: Some(device),
                bar: (base, len),
            });
        }
        Pci { functions }
    }

    /// The memory the guest reads the devices' registers in, and where:
    /// (guest-physical address, registers).
    pub fn registers(&self) -> impl Iterator<Item = (u64, &Ram)> {
        self.functions.iter().filter_map(|f| Some((f.bar.0, f.device.as_ref()?.registers())))
    }

    /// The guest wrote `data` at `gpa`: whether a device is there.
    pub fn write(&self, gpa: u64, data: &[u8]) -> bool {
        let end = gpa.saturating_add(data.len() as u64);
        let there = |f: &&Function| gpa >= f.bar.0 && end <= f.bar.0 + f.bar.1;
        let Some(device) = self.functions.iter().find(there).and_then(|f| f.device.as_ref()) else {
            return false;
        };
        device.write(gpa - self.functions.iter().find(there).map_or(0, |f| f.bar.0), data);
        true
    }

    /// The function and register that configuration address `address` and
    /// the byte of the data port (0 to 3) name.
    fn at(&self, address: u32, byte: usize) -> Option<(&Function, usize)> {
        // Enabled, bus 0, function 0.
        if address & (ENABLE | 0x00ff_0700) != ENABLE {
            return None;
        }
        let function = self.functions.get((address >> 11 & 0x1f) as usize)?;
        Some((function, (address & 0xfc) as usize + byte))
    }

    /// Reads the data port, `byte` bytes past its first.
    pub fn config_read(&self, address: u32, byte: usize, out: &mut [u8]) {
        match self.at(address, byte) {
            Some((f, at)) if byte + out.len() <= 4 => {
                let space = f.space.lock().unwrap_or_else(PoisonError::into_inner);
                out.copy_from_slice(&space.bytes[at..at + out.len()]);
            }
            // Nobody answers.
            _ => out.fill(0xff),
        }
    }

    pub fn config_write(&self, address: u32, byte: usize, data: &[u8]) {
        let Some((f, at)) = self.at(address, byte).filter(|_| byte + data.len() <= 4) else {
            return;
        };
        let mut space = f.space.lock().unwrap_or_else(PoisonError::into_inner);
        let before = space.answers_at();
        space.write(at, data);
        // The registers stay where they were put: a guest that sizes the
        // BAR has it not answer meanwhile, and puts it back.
        let now = space.answers_at();
        if f.device.is_some() && now != before && now.is_some_and(|to| to != f.bar.0) {
            say(format_args!(
                "galavm: pci: the guest moves a BAR from {:#x} to {:#x}, which galavm does not do",
                f.bar.0,
                now.unwrap_or(0)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dummy(Ram, Mutex<Vec<(u64, Vec<u8>)>>);

    impl Device for Dummy {
        fn identity(&self) -> Identity {
            Identity {
                vendor: 0x1af4,
                device: 0x1042,
                subsystem_vendor: 0x1af4,
                subsystem: 0x40,
                revision: 1,
                class: [1, 8, 2],
            }
        }
        fn capabilities(&self) -> Vec<Vec<u8>> {
            vec![vec![9, 0xee, 6, 1, 2, 3], vec![0x11, 0xee, 5, 5]]
        }
        fn registers(&self) -> &Ram {
            &self.0
        }
        fn write(&self, offset: u64, data: &[u8]) {
            self.1.lock().unwrap().push((offset, data.to_vec()));
        }
    }

    fn bus() -> (Pci, [Arc<Dummy>; 2]) {
        let dummy = |len| Arc::new(Dummy(Ram::zeroed(len), Mutex::default()));
        let devices = [dummy(0x1000), dummy(0x4000)];
        (Pci::new(vec![devices[0].clone(), devices[1].clone()]), devices)
    }

    fn read(pci: &Pci, device: u32, at: u32) -> u32 {
        let mut out = [0; 4];
        pci.config_read(ENABLE | device << 11 | at, 0, &mut out);
        u32::from_le_bytes(out)
    }

    #[test]
    fn a_bridge_and_the_devices() {
        let (pci, _) = bus();
        assert_eq!(read(&pci, 0, 0), 0x0008_1b36);
        assert_eq!(read(&pci, 0, 8) >> 16, 0x0600);
        for device in [1, 2] {
            assert_eq!(read(&pci, device, 0), 0x1042_1af4);
            assert_eq!(read(&pci, device, 8), 0x0108_0201);
            assert_eq!(read(&pci, device, 0x2c), 0x0040_1af4);
        }
        // No such device, function or bus, and an address without its bit.
        for address in [3 << 11, 1 << 11 | 1 << 8, 1 << 16 | 1 << 11] {
            assert_eq!(read(&pci, 0, address), u32::MAX);
        }
        let mut out = [0; 4];
        pci.config_read(1 << 11, 0, &mut out);
        assert_eq!(out, [0xff; 4]);
        // Bytes and halfwords of a register; nothing across its end.
        let mut two = [0; 2];
        pci.config_read(ENABLE | 1 << 11, 2, &mut two);
        assert_eq!(two, [0x42, 0x10]);
        pci.config_read(ENABLE | 1 << 11, 3, &mut two);
        assert_eq!(two, [0xff; 2]);
    }

    #[test]
    fn the_capabilities_are_linked() {
        let (pci, _) = bus();
        assert_eq!(read(&pci, 1, 4) >> 16 & 0x10, 0x10);
        let first = read(&pci, 1, 0x34) & 0xff;
        assert_eq!(first, 0x40);
        // The id, the next one's place, the rest as given.
        assert_eq!(read(&pci, 1, first).to_le_bytes(), [9, 0x48, 6, 1]);
        assert_eq!(read(&pci, 1, 0x48).to_le_bytes(), [0x11, 0, 5, 5]);
        assert_eq!(read(&pci, 0, 4) >> 16 & 0x10, 0);
    }

    /// As the kernel sizes a BAR: decoding off, all ones, read, put back.
    #[test]
    fn a_bar_is_sized_and_answers_at_its_address() {
        let (pci, devices) = bus();
        let write = |device: u32, at: u32, byte: usize, data: &[u8]| {
            pci.config_write(ENABLE | device << 11 | at, byte, data);
        };
        let bars: Vec<u64> = pci.registers().map(|(at, _)| at).collect();
        assert_eq!(bars, [WINDOW, WINDOW + 0x4000]);
        assert_eq!(read(&pci, 2, 0x10), 0xe000_4000);
        write(2, 4, 0, &[0, 0]);
        write(2, 0x10, 0, &[0xff, 0xff]);
        write(2, 0x10, 2, &[0xff, 0xff]);
        assert_eq!(read(&pci, 2, 0x10), 0xffff_c000);
        write(2, 0x10, 0, &0xe000_4000u32.to_le_bytes());
        write(2, 4, 0, &[0x06, 0]);
        assert_eq!((read(&pci, 2, 0x10), read(&pci, 2, 4) & 0xffff), (0xe000_4000, 6));
        // The ids cannot be written.
        write(2, 0, 0, &[0; 4]);
        assert_eq!(read(&pci, 2, 0), 0x1042_1af4);

        assert!(pci.write(WINDOW + 0x4010, &[1, 2]));
        assert!(pci.write(WINDOW + 0xffc, &[3; 4]));
        assert_eq!(*devices[1].1.lock().unwrap(), [(0x10, vec![1, 2])]);
        assert_eq!(*devices[0].1.lock().unwrap(), [(0xffc, vec![3; 4])]);
        // Between two, past the last, across an end.
        for gpa in [WINDOW + 0x1000, WINDOW + 0x8000, WINDOW + 0xffe, u64::MAX] {
            assert!(!pci.write(gpa, &[0; 4]), "{gpa:#x}");
        }
    }
}
