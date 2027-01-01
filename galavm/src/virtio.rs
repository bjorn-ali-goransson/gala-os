//! A virtio device on the PCI bus (Virtual I/O Device specification 1.2:
//! chapter 2 the device and its split virtqueues, 4.1 "Virtio Over PCI
//! Bus"), the modern interface only, which is what the kernel's drivers use
//! (`arch::virtio`). What a device is -- a disk, a network card -- is its
//! `Backend`; this is the part they share: the registers a driver starts it
//! with, and the queues it then takes requests from.
//!
//! A device interrupts through MSI-X (PCI 3.0, 6.8.2; virtio 4.1.5.1): the
//! driver gives a queue an entry of the table in the registers, and the
//! device sends that entry's message when it gave something back, unless
//! the queue asks for none (`Queue::signal`). A driver that turns MSI-X
//! not on looks at the used ring itself; there is no INTx.

use std::sync::atomic::{Ordering, fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::memory::Ram;
use crate::output::say;
use crate::pci::{Device, Identity, Interrupts, MSIX, MSIX_MASKED, MSIX_ON};

const VENDOR: u16 = 0x1af4;
/// A modern device's PCI device id: this plus its virtio device type.
const FIRST_DEVICE: u16 = 0x1040;

/// VIRTIO_F_VERSION_1: a modern device.
pub const VERSION_1: u64 = 1 << 32;

// The device status.
const FEATURES_OK: u8 = 8;
const DRIVER_OK: u8 = 4;

// Where the structures are in the registers (BAR 0).
const COMMON: u64 = 0;
const COMMON_LEN: u64 = 0x40;
const ISR: u64 = 0x100;
const CONFIG: u64 = 0x1000;
const NOTIFY: u64 = 0x2000;
/// The MSI-X table, and its pending bits.
const TABLE: u64 = 0x3000;
const PENDING: u64 = 0x3800;
const REGISTERS: u64 = 0x4000;
/// The table's entries (one for each queue of the devices there are), and
/// an entry's length.
const ENTRIES: u16 = 2;
const ENTRY: u64 = 16;
/// What a queue without an entry has in its place (4.1.4.3).
const NO_ENTRY: u16 = u16::MAX;
/// Queue n's notify address: this times n past `NOTIFY`.
const NOTIFY_STEP: u32 = 4;

/// The most entries of a queue.
const QUEUE_SIZE: u16 = 256;

/// What a virtio device is.
pub trait Backend: Send + Sync {
    /// Its virtio device type (chapter 5: 1 a network card, 2 a disk).
    fn kind(&self) -> u16;

    /// Its PCI class, subclass and programming interface.
    fn class(&self) -> [u8; 3];

    /// The features it offers, besides `VERSION_1`.
    fn features(&self) -> u64;

    /// Its device configuration.
    fn config(&self) -> Vec<u8>;

    fn queues(&self) -> usize;

    /// The driver is ready: it accepted `features` and set up `queues`
    /// (None: one it left out).
    fn start(&self, features: u64, queues: Vec<Option<Queue>>);

    /// There is something new in queue `index`.
    fn notified(&self, index: usize);

    /// Leaves the queues alone from here on: when this returns, nothing of
    /// the device touches the guest's memory any more.
    fn stop(&self);
}

/// A queue as the driver describes it.
#[derive(Clone, Copy, Default)]
struct Setup {
    size: u16,
    enabled: bool,
    /// The descriptor table, the available ring, the used ring.
    parts: [u64; 3],
}

/// A device's MSI-X, which its queues signal through.
struct Msix {
    registers: Arc<Ram>,
    interrupts: Arc<Interrupts>,
    state: Mutex<Signals>,
}

#[derive(Default)]
struct Signals {
    /// The capability's message control.
    control: u16,
    /// The entry of each queue.
    queues: Vec<u16>,
    /// The entries that have a message to send, but are masked.
    pending: u8,
}

impl Msix {
    fn lock(&self) -> MutexGuard<'_, Signals> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `index` has something for the driver.
    fn signal(&self, index: usize) {
        let mut s = self.lock();
        let entry = s.queues.get(index).copied().unwrap_or(NO_ENTRY);
        if s.control & MSIX_ON != 0 && entry < ENTRIES {
            s.pending |= 1 << entry;
            self.send(&mut s);
        }
    }

    /// Sends the messages that wait and are not masked.
    fn send(&self, s: &mut Signals) {
        for entry in 0..ENTRIES {
            let at = TABLE + ENTRY * u64::from(entry);
            let word = |i: u64| self.registers.read_u64(at + i).unwrap_or(0);
            let masked = s.control & MSIX_MASKED != 0 || word(8) >> 32 & 1 != 0;
            if s.pending & 1 << entry != 0 && s.control & MSIX_ON != 0 && !masked {
                s.pending &= !(1 << entry);
                self.interrupts.send(word(0), word(8) as u32);
            }
        }
        let _ = self.registers.write(PENDING, &[s.pending]);
    }
}

#[derive(Default)]
struct State {
    /// Which half of the features is shown, and which one is written.
    offered_half: u32,
    accepted_half: u32,
    accepted: u64,
    status: u8,
    selected: u16,
    queues: Vec<Setup>,
}

pub struct Virtio {
    ram: Arc<Ram>,
    backend: Arc<dyn Backend>,
    offered: u64,
    registers: Arc<Ram>,
    msix: Arc<Msix>,
    state: Mutex<State>,
}

impl Virtio {
    /// `backend` as a PCI device that reaches the guest's memory `ram`;
    /// `registers` is where the guest reads its registers (`registers_len`
    /// bytes, zeroed), and `interrupts` where it sends its own.
    pub fn new(
        ram: Arc<Ram>,
        backend: Arc<dyn Backend>,
        registers: Ram,
        interrupts: Arc<Interrupts>,
    ) -> Virtio {
        let offered = backend.features() | VERSION_1;
        let registers = Arc::new(registers);
        // Every entry starts masked (6.8.2.9).
        for entry in 0..ENTRIES {
            let _ = registers.write(TABLE + ENTRY * u64::from(entry) + 12, &[1]);
        }
        let msix = Msix { registers: registers.clone(), interrupts, state: Mutex::default() };
        let msix = Arc::new(msix);
        let device = Virtio { ram, backend, offered, registers, msix, state: Mutex::default() };
        device.reset(&mut device.lock());
        let _ = device.registers.write(CONFIG, &device.backend.config());
        device
    }

    /// How large the registers are.
    pub fn registers_len() -> u64 {
        REGISTERS
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reset(&self, state: &mut State) {
        let queue = Setup { size: QUEUE_SIZE, ..Setup::default() };
        *state = State { queues: vec![queue; self.backend.queues()], ..State::default() };
        self.msix.lock().queues = vec![NO_ENTRY; self.backend.queues()];
        self.show(state);
    }

    /// Brings the common configuration, as the guest reads it, up to date.
    fn show(&self, s: &State) {
        let half = |features: u64, half: u32| match half {
            0 | 1 => (features >> (32 * half)) as u32,
            _ => 0,
        };
        let queue = s.queues.get(usize::from(s.selected));
        let shown = queue.copied().unwrap_or_default();
        let mut r = Vec::with_capacity(COMMON_LEN as usize);
        r.extend(s.offered_half.to_le_bytes());
        r.extend(half(self.offered, s.offered_half).to_le_bytes());
        r.extend(s.accepted_half.to_le_bytes());
        r.extend(half(s.accepted, s.accepted_half).to_le_bytes());
        // config_msix_vector: none.
        r.extend(u16::MAX.to_le_bytes());
        r.extend((s.queues.len() as u16).to_le_bytes());
        // The status, and the configuration's generation: it never changes.
        r.extend([s.status, 0]);
        r.extend(s.selected.to_le_bytes());
        r.extend(shown.size.to_le_bytes());
        // queue_msix_vector.
        let entry = self.msix.lock().queues.get(usize::from(s.selected)).copied();
        r.extend(entry.unwrap_or(NO_ENTRY).to_le_bytes());
        r.extend(u16::from(shown.enabled).to_le_bytes());
        // queue_notify_off.
        r.extend(s.selected.to_le_bytes());
        shown.parts.iter().for_each(|p| r.extend(p.to_le_bytes()));
        let _ = self.registers.write(COMMON, &r);
    }

    /// The driver wrote `data` at `offset` of the common configuration.
    fn common(&self, offset: u64, data: &[u8]) {
        let mut wide = [0; 8];
        wide[..data.len()].copy_from_slice(data);
        let value = u64::from_le_bytes(wide);
        let mut state = self.lock();
        let s = &mut *state;
        let selected = usize::from(s.selected);
        match offset {
            0x00 => s.offered_half = value as u32,
            0x08 => s.accepted_half = value as u32,
            0x0c if s.accepted_half < 2 => {
                let shift = 32 * s.accepted_half;
                s.accepted = s.accepted & !(0xffff_ffff << shift) | value << shift;
            }
            0x14 => self.status(s, value as u8),
            0x16 => s.selected = value as u16,
            _ => {
                let Some(q) = s.queues.get_mut(selected) else { return };
                match offset {
                    0x18 => q.size = value as u16,
                    // An entry there is not: refused by reading back none.
                    0x1a => {
                        let entry = Some(value as u16).filter(|&e| e < ENTRIES);
                        self.msix.lock().queues[selected] = entry.unwrap_or(NO_ENTRY);
                    }
                    0x1c => q.enabled = value & 1 != 0,
                    // A part's address, whole or a half of it.
                    0x20..0x38 => {
                        let (part, half) = ((offset - 0x20) / 8, offset % 8);
                        let part = &mut q.parts[part as usize];
                        *part = match (data.len(), half) {
                            (8, 0) => value,
                            (4, 0) => *part & !0xffff_ffff | value,
                            (4, 4) => *part & 0xffff_ffff | value << 32,
                            _ => return,
                        };
                    }
                    _ => {}
                }
            }
        }
        self.show(s);
    }

    /// The driver wrote `new` to the device status.
    fn status(&self, s: &mut State, new: u8) {
        if new == 0 {
            self.backend.stop();
            self.reset(s);
            return;
        }
        let set = new & !s.status;
        s.status = new;
        // The features it accepted, or not (2.2.2): this bit then stays 0.
        let fine = s.accepted & !self.offered == 0 && s.accepted & VERSION_1 != 0;
        if set & FEATURES_OK != 0 && !fine {
            say(format_args!(
                "galavm: virtio {}: refused the driver's features {:#x} (offered {:#x})",
                self.backend.kind(),
                s.accepted,
                self.offered
            ));
            s.status &= !FEATURES_OK;
        }
        if set & DRIVER_OK != 0 {
            let signal = |index| Some((self.msix.clone(), index));
            let queues = s.queues.iter().enumerate();
            let queues = queues.map(|(i, q)| Queue::new(&self.ram, q, signal(i))).collect();
            self.backend.start(s.accepted, queues);
        }
    }
}

impl Drop for Virtio {
    fn drop(&mut self) {
        self.backend.stop();
    }
}

impl Device for Virtio {
    fn identity(&self) -> Identity {
        Identity {
            vendor: VENDOR,
            device: FIRST_DEVICE + self.backend.kind(),
            subsystem_vendor: VENDOR,
            // A modern device's is 0x40 or more, its revision 1 or more.
            subsystem: 0x40 + self.backend.kind(),
            revision: 1,
            class: self.backend.class(),
        }
    }

    fn capabilities(&self) -> Vec<Vec<u8>> {
        // struct virtio_pci_cap (4.1.4): id, next, length, type, BAR, id
        // and padding, offset and length in the BAR.
        let capability = |kind: u8, offset: u64, len: u64, more: &[u8]| {
            let mut c = vec![9, 0, 16 + more.len() as u8, kind, 0, 0, 0, 0];
            c.extend((offset as u32).to_le_bytes());
            c.extend((len as u32).to_le_bytes());
            c.extend(more);
            c
        };
        let notify_len = u64::from(NOTIFY_STEP) * self.backend.queues() as u64;
        // The table's size less one, then where it and the pending bits
        // are, both in BAR 0.
        let mut msix = vec![MSIX, 0];
        msix.extend((ENTRIES - 1).to_le_bytes());
        msix.extend((TABLE as u32).to_le_bytes());
        msix.extend((PENDING as u32).to_le_bytes());
        vec![
            capability(1, COMMON, COMMON_LEN, &[]),
            capability(2, NOTIFY, notify_len, &NOTIFY_STEP.to_le_bytes()),
            capability(3, ISR, 1, &[]),
            capability(4, CONFIG, self.backend.config().len() as u64, &[]),
            msix,
        ]
    }

    fn registers(&self) -> &Ram {
        &self.registers
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if (NOTIFY..TABLE).contains(&offset) {
            self.backend.notified(((offset - NOTIFY) / u64::from(NOTIFY_STEP)) as usize);
        } else if offset < COMMON + COMMON_LEN && data.len() <= 8 {
            self.common(offset, data);
        } else if (TABLE..TABLE + ENTRY * u64::from(ENTRIES)).contains(&offset) && data.len() <= 8 {
            // The lock first: a message is not read while it is written.
            let mut s = self.msix.lock();
            let _ = self.registers.write(offset, data);
            self.msix.send(&mut s);
        }
    }

    fn msix_control(&self, control: u16) {
        let mut s = self.msix.lock();
        s.control = control;
        self.msix.send(&mut s);
    }
}

// Descriptor flags (2.7.5).
const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;
/// The used ring's flag that says the driver need not notify (2.7.8).
const NO_NOTIFY: u16 = 1;
/// The available ring's that says the device need not interrupt (2.7.7).
const NO_INTERRUPT: u16 = 1;

/// A split virtqueue (2.7), the device's side of it.
pub struct Queue {
    ram: Arc<Ram>,
    size: u16,
    descriptors: u64,
    available: u64,
    used: u64,
    /// How many chains have been taken, and given back.
    taken: u16,
    returned: u16,
    /// The device's MSI-X, and which of its queues this is.
    signal: Option<(Arc<Msix>, usize)>,
}

/// A piece of the guest's memory: where, and how long.
pub type Piece = (u64, u32);

/// A chain of descriptors: a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    head: u16,
    /// What the device reads, and what it writes.
    pub reads: Vec<Piece>,
    pub writes: Vec<Piece>,
}

impl Queue {
    /// None: the driver did not turn it on, or describes none that can be.
    fn new(ram: &Arc<Ram>, setup: &Setup, signal: Option<(Arc<Msix>, usize)>) -> Option<Queue> {
        let fine = setup.size.is_power_of_two() && setup.size <= QUEUE_SIZE;
        if !setup.enabled || !fine {
            return None;
        }
        let [descriptors, available, used] = setup.parts;
        let size = setup.size;
        let ram = ram.clone();
        Some(Queue { ram, size, descriptors, available, used, taken: 0, returned: 0, signal })
    }

    /// Interrupts the driver, unless it asks not to be: once for all that
    /// was given back.
    pub fn signal(&self) {
        // The index given back before the driver's flag: it looks at the
        // two in the other order.
        fence(Ordering::SeqCst);
        if let Some((msix, index)) = &self.signal
            && self.half(self.available) & NO_INTERRUPT == 0
        {
            msix.signal(*index);
        }
    }

    /// The guest's memory, which the pieces of a chain are in.
    pub fn ram(&self) -> &Ram {
        &self.ram
    }

    fn half(&self, gpa: u64) -> u16 {
        let mut bytes = [0; 2];
        // Rings outside RAM: as if nothing was in them.
        let _ = self.ram.read_into(gpa, &mut bytes);
        u16::from_le_bytes(bytes)
    }

    /// Whether the driver has put a chain there that was not taken yet.
    pub fn waiting(&self) -> bool {
        self.half(self.available + 2) != self.taken
    }

    /// How many of those there are.
    pub fn count(&self) -> usize {
        let count = self.half(self.available + 2).wrapping_sub(self.taken);
        usize::from(count.min(self.size))
    }

    /// The next chain.
    pub fn take(&mut self) -> Option<Chain> {
        if !self.waiting() {
            return None;
        }
        // The index is seen: now what it covers.
        fence(Ordering::Acquire);
        let slot = u64::from(self.taken % self.size);
        let head = self.half(self.available + 4 + 2 * slot);
        self.taken = self.taken.wrapping_add(1);
        let mut chain = Chain { head, ..Chain::default() };
        let mut next = head;
        // At most as many as there are descriptors: a loop ends.
        for _ in 0..self.size {
            let mut d = [0; 16];
            self.ram.read_into(self.descriptors + 16 * u64::from(next % self.size), &mut d)?;
            let [a, b] = [&d[..8], &d[8..]].map(|w| w.try_into().map_or(0, u64::from_le_bytes));
            let flags = (b >> 32) as u16;
            let to = if flags & DEVICE_WRITES != 0 { &mut chain.writes } else { &mut chain.reads };
            to.push((a, b as u32));
            if flags & NEXT == 0 {
                break;
            }
            next = (b >> 48) as u16;
        }
        Some(chain)
    }

    /// Gives `chain` back, `written` bytes into what the device writes.
    pub fn give_back(&mut self, chain: &Chain, written: u32) {
        let slot = u64::from(self.returned % self.size);
        let mut entry = [0; 8];
        entry[..4].copy_from_slice(&u32::from(chain.head).to_le_bytes());
        entry[4..].copy_from_slice(&written.to_le_bytes());
        let _ = self.ram.write(self.used + 4 + 8 * slot, &entry);
        self.returned = self.returned.wrapping_add(1);
        // The entry and the data before the index that says they are there.
        fence(Ordering::SeqCst);
        let _ = self.ram.write(self.used + 2, &self.returned.to_le_bytes());
    }

    /// Tells the driver whether to notify of new chains. When turned on, the
    /// queue must be looked at once more: what came just before was not
    /// told.
    pub fn ask_for_notifications(&mut self, on: bool) {
        let flags = if on { 0 } else { NO_NOTIFY };
        let _ = self.ram.write(self.used, &flags.to_le_bytes());
        fence(Ordering::SeqCst);
    }
}

/// The first `len` bytes of `pieces`, as pieces, and the rest.
pub fn split(pieces: &[Piece], len: u32) -> (Vec<Piece>, Vec<Piece>) {
    let (mut first, mut rest, mut left) = (Vec::new(), Vec::new(), len);
    for &(at, n) in pieces {
        let here = n.min(left);
        left -= here;
        if here != 0 {
            first.push((at, here));
        }
        if here != n {
            rest.push((at + u64::from(here), n - here));
        }
    }
    (first, rest)
}

pub fn total(pieces: &[Piece]) -> u32 {
    pieces.iter().fold(0, |sum, p| sum.saturating_add(p.1))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::pci::Pci;

    /// A driver's side of a queue at `at`, as the kernel lays it out: the
    /// descriptors, the available ring, the used ring on a page of its own.
    pub struct Driver {
        pub ram: Arc<Ram>,
        pub at: u64,
        pub size: u16,
        available: u16,
        used: u16,
    }

    impl Driver {
        pub fn new(ram: &Arc<Ram>, at: u64, size: u16) -> Driver {
            Driver { ram: ram.clone(), at, size, available: 0, used: 0 }
        }

        pub fn parts(&self) -> [u64; 3] {
            [self.at, self.at + 16 * u64::from(self.size), self.at + 0x1000]
        }

        /// The device's side.
        pub fn device(&self) -> Queue {
            let setup = Setup { size: self.size, enabled: true, parts: self.parts() };
            Queue::new(&self.ram, &setup, None).unwrap()
        }

        /// Posts a chain of `pieces` (each: does the device write it) from
        /// descriptor `first` on.
        pub fn post(&mut self, first: u16, pieces: &[(Piece, bool)]) {
            for (i, &((at, len), writes)) in pieces.iter().enumerate() {
                let desc = first + i as u16;
                let next = i + 1 != pieces.len();
                let flags = (u16::from(next) * NEXT) | (u16::from(writes) * DEVICE_WRITES);
                let mut d = at.to_le_bytes().to_vec();
                d.extend(len.to_le_bytes());
                d.extend(flags.to_le_bytes());
                d.extend((desc + 1).to_le_bytes());
                self.ram.write(self.at + 16 * u64::from(desc), &d).unwrap();
            }
            let ring = self.parts()[1];
            let slot = u64::from(self.available % self.size);
            self.ram.write(ring + 4 + 2 * slot, &first.to_le_bytes()).unwrap();
            self.available = self.available.wrapping_add(1);
            fence(Ordering::SeqCst);
            self.ram.write(ring + 2, &self.available.to_le_bytes()).unwrap();
        }

        /// The next chain given back: its first descriptor and the bytes
        /// written.
        pub fn used(&mut self) -> Option<(u32, u32)> {
            let ring = self.parts()[2];
            let mut index = [0; 2];
            self.ram.read_into(ring + 2, &mut index)?;
            if u16::from_le_bytes(index) == self.used {
                return None;
            }
            fence(Ordering::SeqCst);
            let slot = u64::from(self.used % self.size);
            self.used = self.used.wrapping_add(1);
            let entry = self.ram.read(ring + 4 + 8 * slot, 8)?;
            let word = |i: usize| u32::from_le_bytes(entry[i..i + 4].try_into().unwrap());
            Some((word(0), word(4)))
        }

        /// Whether the device wants to be told of new chains.
        pub fn notifies(&self) -> bool {
            self.ram.read(self.parts()[2], 2).unwrap() == [0, 0]
        }
    }

    #[test]
    fn chains_go_there_and_back() {
        let ram = Arc::new(Ram::zeroed(1 << 20));
        let mut driver = Driver::new(&ram, 0x4000, 4);
        let mut queue = driver.device();
        assert_eq!(queue.take(), None);
        // More rounds than entries: the rings wrap.
        for round in 0..11 {
            let at = 0x8000 + round * 0x100;
            driver.post(1, &[((at, 16), false), ((at + 16, 32), true), ((at + 64, 1), true)]);
            driver.post(0, &[((at + 80, 8), false)]);
            let chain = queue.take().unwrap();
            assert_eq!(chain.reads, [(at, 16)]);
            assert_eq!(chain.writes, [(at + 16, 32), (at + 64, 1)]);
            let second = queue.take().unwrap();
            assert_eq!((second.reads.len(), second.writes.len()), (1, 0));
            assert_eq!((queue.take(), driver.used()), (None, None));
            queue.give_back(&second, 0);
            queue.give_back(&chain, 33);
            assert_eq!(
                [driver.used(), driver.used(), driver.used()],
                [Some((0, 0)), Some((1, 33)), None]
            );
        }
        queue.ask_for_notifications(false);
        assert!(!driver.notifies());
        queue.ask_for_notifications(true);
        assert!(driver.notifies());
    }

    #[test]
    fn a_chain_that_never_ends_and_one_outside_memory() {
        let ram = Arc::new(Ram::zeroed(1 << 20));
        let mut driver = Driver::new(&ram, 0x4000, 4);
        let mut queue = driver.device();
        driver.post(0, &[((0x8000, 1), false), ((0x8001, 1), false)]);
        // The second points back at the first.
        ram.write(0x4000 + 16 + 12, &[NEXT as u8, 0, 0, 0]).unwrap();
        assert_eq!(queue.take().unwrap().reads.len(), 4);
        let nowhere = Setup { size: 4, enabled: true, parts: [1 << 40; 3] };
        assert_eq!(Queue::new(&ram, &nowhere, None).unwrap().take(), None);
        for size in [0, 3, 512] {
            assert!(Queue::new(&ram, &Setup { size, ..nowhere }, None).is_none(), "{size}");
        }
    }

    #[test]
    fn pieces_are_split_where_asked() {
        let pieces = [(100, 10), (200, 5), (300, 1)];
        assert_eq!(total(&pieces), 16);
        assert_eq!(split(&pieces, 0), (vec![], pieces.to_vec()));
        assert_eq!(split(&pieces, 10), (vec![(100, 10)], vec![(200, 5), (300, 1)]));
        let (first, rest) = split(&pieces, 13);
        assert_eq!((first, rest), (vec![(100, 10), (200, 3)], vec![(203, 2), (300, 1)]));
        assert_eq!(split(&pieces, 99), (pieces.to_vec(), vec![]));
    }

    #[derive(Default)]
    struct Told {
        started: Option<(u64, Vec<bool>)>,
        queues: Vec<Option<Queue>>,
        notified: Vec<usize>,
        stops: u32,
    }

    #[derive(Default)]
    struct Probe(Mutex<Told>);

    impl Backend for Probe {
        fn kind(&self) -> u16 {
            2
        }
        fn class(&self) -> [u8; 3] {
            [1, 0, 0]
        }
        fn features(&self) -> u64 {
            1 << 9
        }
        fn config(&self) -> Vec<u8> {
            vec![7, 0, 0, 0, 0, 0, 0, 0]
        }
        fn queues(&self) -> usize {
            2
        }
        fn start(&self, features: u64, queues: Vec<Option<Queue>>) {
            let on = queues.iter().map(Option::is_some).collect();
            let mut told = self.0.lock().unwrap();
            (told.started, told.queues) = (Some((features, on)), queues);
        }
        fn notified(&self, index: usize) {
            self.0.lock().unwrap().notified.push(index);
        }
        fn stop(&self) {
            self.0.lock().unwrap().stops += 1;
        }
    }

    /// The registers as a driver uses them, through the bus.
    #[test]
    fn a_driver_starts_the_device() {
        let ram = Arc::new(Ram::zeroed(1 << 20));
        let probe = Arc::new(Probe::default());
        let registers = Ram::zeroed(Virtio::registers_len());
        let device = Virtio::new(ram, probe.clone(), registers, Arc::default());
        let pci = Pci::new(vec![Arc::new(device)], Arc::default());
        let (bar, registers) = pci.registers().next().unwrap();
        let read = |at: u64| registers.read_u64(at).unwrap() as u32;
        let write = |at: u64, data: &[u8]| assert!(pci.write(bar + at, data));
        // Two queues, each of 256; nothing started.
        assert_eq!((read(0x12) as u16, read(0x14) as u8), (2, 0));
        assert_eq!(read(CONFIG), 7);
        write(0x14, &[1]);
        write(0x14, &[3]);
        assert_eq!(read(0x14) as u8, 3);
        assert_eq!(read(4), 1 << 9);
        write(0, &1u32.to_le_bytes());
        assert_eq!(read(4), 1);
        // One feature that is not offered: refused.
        write(8, &0u32.to_le_bytes());
        write(0xc, &(3u32 << 9).to_le_bytes());
        write(8, &1u32.to_le_bytes());
        write(0xc, &1u32.to_le_bytes());
        write(0x14, &[11]);
        assert_eq!(read(0x14) as u8, 3);
        write(8, &0u32.to_le_bytes());
        write(0xc, &(1u32 << 9).to_le_bytes());
        write(0x14, &[11]);
        assert_eq!(read(0x14) as u8, 11);
        // The second queue: 4 entries, its parts in halves.
        write(0x16, &1u16.to_le_bytes());
        assert_eq!((read(0x18) as u16, read(0x1e) as u16), (256, 1));
        write(0x18, &4u16.to_le_bytes());
        for (i, part) in [0x4000u64, 0x4040, 0x5000].into_iter().enumerate() {
            write(0x20 + 8 * i as u64, &part.to_le_bytes()[..4]);
            write(0x24 + 8 * i as u64, &part.to_le_bytes()[4..]);
        }
        assert_eq!((read(0x28), read(0x30)), (0x4040, 0x5000));
        write(0x1c, &1u16.to_le_bytes());
        write(0x14, &[15]);
        let on = Some((VERSION_1 | 1 << 9, vec![false, true]));
        assert_eq!(probe.0.lock().unwrap().started, on);
        write(NOTIFY + 4, &1u16.to_le_bytes());
        write(NOTIFY, &0u16.to_le_bytes());
        assert_eq!(probe.0.lock().unwrap().notified, [1, 0]);
        // Status 0: stopped, and as new.
        write(0x14, &[0]);
        assert_eq!(probe.0.lock().unwrap().stops, 1);
        assert_eq!((read(0x14) as u8, read(0x16) as u16, read(0x18) as u16), (0, 0, 256));
    }

    /// A queue's message is sent when the driver wants it, waits while its
    /// entry is masked, and is lost without a machine.
    #[test]
    fn a_queue_interrupts_through_its_entry() {
        let ram = Arc::new(Ram::zeroed(1 << 20));
        let probe = Arc::new(Probe::default());
        let registers = Ram::zeroed(Virtio::registers_len());
        let interrupts = Arc::new(Interrupts::default());
        let device = Virtio::new(ram.clone(), probe.clone(), registers, interrupts.clone());
        let pci = Pci::new(vec![Arc::new(device)], interrupts);
        let (bar, registers) = pci.registers().next().unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let to = sent.clone();
        let machine = pci.interrupts().connect(Box::new(move |address, data| {
            to.lock().unwrap().push((address, data));
        }));
        let write = |at: u64, data: &[u8]| assert!(pci.write(bar + at, data));
        let control = |on: u8| {
            // The last capability: found as a driver finds it.
            let read = |at: usize| {
                let mut b = [0; 1];
                pci.config_read(1 << 31 | 1 << 11 | (at & 0xfc) as u32, at & 3, &mut b);
                usize::from(b[0])
            };
            let mut at = read(0x34);
            while read(at) != 0x11 {
                at = read(at + 1);
            }
            pci.config_write(1 << 31 | 1 << 11 | (at & 0xfc) as u32, 3, &[on]);
            assert_eq!(read(at + 3), usize::from(on));
        };
        // Every entry is masked from the start; both queues have none.
        assert_eq!(registers.read_u64(TABLE + 8).unwrap() >> 32, 1);
        assert_eq!(registers.read_u64(0x18).unwrap() >> 16 & 0xffff, 0xffff);
        control(0x80);
        write(TABLE + 16, &0xfee0_1000u64.to_le_bytes());
        write(TABLE + 24, &0x51u32.to_le_bytes());
        write(0x16, &1u16.to_le_bytes());
        write(0x1a, &2u16.to_le_bytes());
        assert_eq!(registers.read_u64(0x18).unwrap() >> 16 & 0xffff, 0xffff, "no third entry");
        write(0x1a, &1u16.to_le_bytes());
        assert_eq!(registers.read_u64(0x18).unwrap() >> 16 & 0xffff, 1);
        let driver = Driver::new(&ram, 0x4000, 4);
        write(0x18, &4u16.to_le_bytes());
        for (i, part) in driver.parts().into_iter().enumerate() {
            write(0x20 + 8 * i as u64, &part.to_le_bytes());
        }
        write(0x1c, &1u16.to_le_bytes());
        write(0x08, &1u32.to_le_bytes());
        write(0x0c, &1u32.to_le_bytes());
        write(0x14, &[11]);
        write(0x14, &[15]);
        let signal = || probe.0.lock().unwrap().queues[1].as_ref().unwrap().signal();
        let pending = || registers.read_u64(PENDING).unwrap();
        // Masked: it waits, once however often, until the entry is not.
        signal();
        signal();
        assert_eq!((sent.lock().unwrap().len(), pending()), (0, 2));
        write(TABLE + 28, &0u32.to_le_bytes());
        assert_eq!((sent.lock().unwrap().clone(), pending()), (vec![(0xfee0_1000, 0x51)], 0));
        signal();
        assert_eq!(sent.lock().unwrap().len(), 2);
        // All masked at once, then MSI-X off.
        control(0xc0);
        signal();
        assert_eq!((sent.lock().unwrap().len(), pending()), (2, 2));
        control(0x80);
        assert_eq!((sent.lock().unwrap().len(), pending()), (3, 0));
        control(0);
        signal();
        control(0x80);
        assert_eq!(sent.lock().unwrap().len(), 3);
        // The driver asks for none; then again.
        ram.write(driver.parts()[1], &[1, 0]).unwrap();
        signal();
        ram.write(driver.parts()[1], &[0, 0]).unwrap();
        assert_eq!(sent.lock().unwrap().len(), 3);
        signal();
        assert_eq!(sent.lock().unwrap().len(), 4);
        drop(machine);
        signal();
        assert_eq!(sent.lock().unwrap().len(), 4);
        // Reset: the queue's entry is gone.
        write(0x14, &[0]);
        write(0x16, &1u16.to_le_bytes());
        assert_eq!(registers.read_u64(0x18).unwrap() >> 16 & 0xffff, 0xffff);
    }

    /// The structures' capabilities as the kernel looks for them: vendor
    /// capabilities with type, BAR 0, offset, length, and the multiplier.
    #[test]
    fn the_capabilities_say_where_the_structures_are() {
        let probe = Arc::new(Probe::default());
        let ram = Arc::new(Ram::zeroed(1 << 20));
        let registers = Ram::zeroed(Virtio::registers_len());
        let device = Virtio::new(ram, probe, registers, Arc::default());
        let id = device.identity();
        assert_eq!((id.vendor, id.device, id.subsystem), (0x1af4, 0x1042, 0x42));
        let capabilities = device.capabilities();
        let (msix, structures) = capabilities.split_last().unwrap();
        // Two entries, the table and the pending bits in BAR 0.
        assert_eq!(msix[..], [0x11, 0, 1, 0, 0, 0x30, 0, 0, 0, 0x38, 0, 0]);
        let found: Vec<_> = structures
            .iter()
            .map(|c| {
                let word = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
                assert_eq!((c[0], usize::from(c[2]), c[4]), (9, c.len(), 0));
                (c[3], word(8), word(12), c.get(16..20).map(|m| m[0]))
            })
            .collect();
        assert_eq!(
            found,
            [
                (1, 0, 0x40, None),
                (2, 0x2000, 8, Some(4)),
                (3, 0x100, 1, None),
                (4, 0x1000, 8, None),
            ]
        );
    }
}
