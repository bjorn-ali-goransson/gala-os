//! One AMD-Vi IOMMU unit (AMD I/O Virtualization Technology (IOMMU)
//! Specification, document 48882): its registers mapped from the IVHD's
//! base, its command buffer (COMPLETION_WAIT answered into a word of its
//! own) and its event log, read by `take_events`. The device table is
//! the caller's (`iommu`: one table every unit reads); so are the I/O
//! page tables. No `unsafe` here: the registers are an `arch::mmio::Mmio`
//! and the rings `arch::dma::DmaRegion`s, which the unit reads and
//! writes untranslated (an IOMMU's own accesses are not remapped).

use super::format::{self, Command};
use crate::arch::dma::DmaRegion;
use crate::arch::mmio::Mmio;

/// How long a COMPLETION_WAIT may take before the unit is taken for
/// stopped. QEMU answers as the tail is written, hardware in
/// microseconds: a second means the unit no longer reads its commands.
const WAIT_NS: u64 = 1_000_000_000;

/// Why a unit could not be brought up or did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Its registers could not be mapped.
    Map,
    /// No memory for its command buffer, event log or wait word.
    NoMemory,
    /// A COMPLETION_WAIT was not answered in `WAIT_NS`: the command
    /// buffer's head and tail and the status register then.
    Stalled { head: u64, tail: u64, status: u64 },
    /// It reads a command buffer whose head is not where it was left
    /// (the head register's value): a unit gala did not set up.
    Lost { head: u64 },
}

pub struct Unit {
    pub base: u64,
    regs: Mmio,
    pub features: format::Features,
    commands: DmaRegion,
    events: DmaRegion,
    wait_word: DmaRegion,
    /// The command buffer's tail (byte offset), as last written.
    tail: usize,
    /// The event log's head (byte offset), as last written.
    event_head: usize,
    /// The last COMPLETION_WAIT's value (each one stores the next).
    sequence: u64,
    /// The longest a COMPLETION_WAIT took, in ns (for the state dump).
    pub slowest_wait_ns: u64,
    pub waits: u64,
    /// Whether an entry written to the event log interrupts
    /// (EventIntEn: `set_event_interrupt`).
    event_interrupt: bool,
}

impl Unit {
    /// Maps the unit at `base` and turns it off if the firmware (or a
    /// kernel before a handover) left it on; its rings are set up but
    /// it is not enabled (`enable`).
    pub fn new(base: u64) -> Result<Self, Error> {
        let mut regs = Mmio::map(base, format::MMIO_LEN).map_err(|_| Error::Map)?;
        let control = regs.read64(format::REG_CONTROL);
        if control & format::CONTROL_IOMMU_EN != 0 {
            crate::warn!(
                "iommu: {base:#x}: found enabled (control {control:#x}); turned off before it is set up again"
            );
        }
        regs.write64(format::REG_CONTROL, 0);
        let features = format::Features(regs.read64(format::REG_EXTENDED_FEATURES));
        let commands = DmaRegion::new(format::RING_BYTES).ok_or(Error::NoMemory)?;
        let events = DmaRegion::new(format::RING_BYTES).ok_or(Error::NoMemory)?;
        let wait_word = DmaRegion::new(4096).ok_or(Error::NoMemory)?;
        Ok(Self {
            base,
            regs,
            features,
            commands,
            events,
            wait_word,
            tail: 0,
            event_head: 0,
            sequence: 0,
            slowest_wait_ns: 0,
            waits: 0,
            event_interrupt: false,
        })
    }

    /// Points the unit at the device table, its command buffer and event
    /// log, and enables them and then translation. Coherent (the
    /// control register's reset value) stays set: the tables are in
    /// ordinary cached memory, so the unit's reads of them must snoop.
    pub fn enable(&mut self, device_table: &DmaRegion) {
        self.regs.write64(
            format::REG_DEVICE_TABLE,
            format::device_table_register(device_table.phys(), device_table.len()),
        );
        self.regs.write64(format::REG_COMMAND_BUFFER, format::ring_register(self.commands.phys()));
        self.regs.write64(format::REG_EVENT_LOG, format::ring_register(self.events.phys()));
        self.regs.write64(format::REG_COMMAND_HEAD, 0);
        self.regs.write64(format::REG_COMMAND_TAIL, 0);
        self.regs.write64(format::REG_EVENT_HEAD, 0);
        self.regs.write64(format::REG_EVENT_TAIL, 0);
        // A stale overflow or interrupt flag from before.
        self.regs.write64(
            format::REG_STATUS,
            format::STATUS_EVENT_OVERFLOW | format::STATUS_EVENT_LOG_INT,
        );
        self.tail = 0;
        self.event_head = 0;
        let control =
            format::CONTROL_CMD_BUF_EN | format::CONTROL_EVENT_LOG_EN | format::CONTROL_COHERENT;
        self.regs.write64(format::REG_CONTROL, control);
        self.regs.write64(format::REG_CONTROL, control | format::CONTROL_IOMMU_EN);
    }

    /// Makes an entry written to the event log (or its overflow) signal
    /// the unit's interrupt, or stop signalling it (EventIntEn); the MSI
    /// it signals is its PCI function's, which the caller routes first.
    pub fn set_event_interrupt(&mut self, on: bool) {
        self.event_interrupt = on;
        let control = self.control();
        let control = if on {
            control | format::CONTROL_EVENT_INT_EN
        } else {
            control & !format::CONTROL_EVENT_INT_EN
        };
        self.regs.write64(format::REG_CONTROL, control);
    }

    pub fn event_interrupt(&self) -> bool {
        self.event_interrupt
    }

    /// Turns translation, the command buffer and the event log off:
    /// every device's DMA reaches physical memory untranslated again.
    pub fn disable(&mut self) {
        self.event_interrupt = false;
        self.regs.write64(format::REG_CONTROL, 0);
    }

    pub fn commands_phys(&self) -> u64 {
        self.commands.phys()
    }

    pub fn events_phys(&self) -> u64 {
        self.events.phys()
    }

    pub fn control(&self) -> u64 {
        self.regs.read64(format::REG_CONTROL)
    }

    pub fn status(&self) -> u64 {
        self.regs.read64(format::REG_STATUS)
    }

    /// Queues `command`, waiting (bounded) for room.
    pub fn command(&mut self, command: Command) -> Result<(), Error> {
        let next = (self.tail + format::RING_ENTRY_BYTES) % format::RING_BYTES;
        let start = crate::time::raw_monotonic_ns();
        // Full while the next tail would be the head.
        while self.regs.read64(format::REG_COMMAND_HEAD) as usize & 0x7fff0 == next {
            if crate::time::raw_monotonic_ns().saturating_sub(start) > WAIT_NS {
                return Err(self.stalled());
            }
            core::hint::spin_loop();
        }
        let [low, high] = command.encode();
        self.commands.write(self.tail, low);
        self.commands.write(self.tail + 8, high);
        // The entry is in memory before the unit is told of it.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.tail = next;
        self.regs.write64(format::REG_COMMAND_TAIL, next as u64);
        Ok(())
    }

    /// A COMPLETION_WAIT, waited for: every command queued before it has
    /// completed (the invalidations among them) once it returns Ok; how
    /// long it took, in ns.
    pub fn wait(&mut self) -> Result<u64, Error> {
        self.sequence += 1;
        let sequence = self.sequence;
        self.command(Command::CompletionWait { store: self.wait_word.phys(), data: sequence })?;
        let start = crate::time::raw_monotonic_ns();
        loop {
            if self.wait_word.read::<u64>(0) == sequence {
                let took = crate::time::raw_monotonic_ns().saturating_sub(start);
                self.waits += 1;
                self.slowest_wait_ns = self.slowest_wait_ns.max(took);
                return Ok(took);
            }
            if crate::time::raw_monotonic_ns().saturating_sub(start) > WAIT_NS {
                return Err(self.stalled());
            }
            core::hint::spin_loop();
        }
    }

    fn stalled(&self) -> Error {
        Error::Stalled {
            head: self.regs.read64(format::REG_COMMAND_HEAD),
            tail: self.regs.read64(format::REG_COMMAND_TAIL),
            status: self.status(),
        }
    }

    /// Calls `f` for each event entry logged since the last call, oldest
    /// first, and gives their entries back; whether the log overflowed
    /// meanwhile (events were lost: the flag is cleared and the log
    /// started again).
    pub fn take_events(&mut self, mut f: impl FnMut([u64; 2])) -> bool {
        // EventLogInt cleared (RW1C) before the tail is read: an entry
        // written after this sets it again and interrupts again, so none
        // is left unread until the next one.
        self.regs.write64(format::REG_STATUS, format::STATUS_EVENT_LOG_INT);
        let tail = self.regs.read64(format::REG_EVENT_TAIL) as usize & 0x7fff0;
        while self.event_head != tail && tail < format::RING_BYTES {
            let at = self.event_head;
            let words = [self.events.read::<u64>(at), self.events.read::<u64>(at + 8)];
            // Zeroed after reading: an entry seen twice would be a unit
            // that moved its tail past what it wrote.
            self.events.write(at, 0u64);
            self.events.write(at + 8, 0u64);
            f(words);
            self.event_head = (at + format::RING_ENTRY_BYTES) % format::RING_BYTES;
        }
        self.regs.write64(format::REG_EVENT_HEAD, self.event_head as u64);
        let status = self.status();
        if status & format::STATUS_EVENT_OVERFLOW == 0 {
            return false;
        }
        // The specification's restart: EventLogRun clear (bounded), the
        // log off, the flag cleared, the log on again from an empty ring.
        let start = crate::time::raw_monotonic_ns();
        while self.status() & format::STATUS_EVENT_LOG_RUN != 0
            && crate::time::raw_monotonic_ns().saturating_sub(start) < WAIT_NS
        {
            core::hint::spin_loop();
        }
        let control = self.control();
        self.regs.write64(format::REG_CONTROL, control & !format::CONTROL_EVENT_LOG_EN);
        self.regs.write64(format::REG_STATUS, format::STATUS_EVENT_OVERFLOW);
        self.regs.write64(format::REG_EVENT_HEAD, 0);
        self.regs.write64(format::REG_EVENT_TAIL, 0);
        self.event_head = 0;
        self.regs.write64(format::REG_CONTROL, control);
        true
    }

    /// Whether the unit reads its command buffer and writes its event log
    /// (the status register's CmdBufRun and EventLogRun).
    pub fn running(&self) -> (bool, bool) {
        let status = self.status();
        (status & format::STATUS_CMD_BUF_RUN != 0, status & format::STATUS_EVENT_LOG_RUN != 0)
    }

    /// The command head as the unit reports it, checked against the tail
    /// gala last wrote once the unit is idle (`wait` returned).
    pub fn check_head(&self) -> Result<(), Error> {
        let head = self.regs.read64(format::REG_COMMAND_HEAD);
        if head as usize & 0x7fff0 != self.tail {
            return Err(Error::Lost { head });
        }
        Ok(())
    }
}
