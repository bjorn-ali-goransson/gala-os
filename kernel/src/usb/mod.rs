//! USB: an xHCI host controller driver (`xhci`), the HID boot keyboard
//! and report-descriptor mouse it reads (`hid`), the CDC-ECM/NCM
//! Ethernet adapter it drives (`cdc`), and the serial adapters (CDC-ACM
//! and FTDI: `serial`, each a COM port of `nt::serial`'s, which reads and
//! writes them through `serial_receive`, `serial_send` and the rest and
//! follows them coming and going through `serial_generation`); the input thread polls the HID
//! devices (`poll`), the network stack sends and receives frames
//! (`net_send`, `net_receive`, each naming the adapter) and follows
//! which adapters are plugged in and their links (`net_states`); the
//! `usb` thread looks at the ports for devices plugged in and unplugged
//! (`Xhci::service`). ARCHITECTURE "USB".

macro_rules! log {
    ($level:ident, $($arg:tt)*) => {{
        #[cfg(not(test))]
        crate::$level!($($arg)*);
        #[cfg(test)]
        std::eprintln!($($arg)*);
    }};
}

pub mod cdc;
pub mod hid;
pub mod serial;
pub mod storage;
pub mod touch;
pub mod xhci;

#[cfg(not(test))]
pub use kernel::{
    Stick, dump, init, log_net_stats, net_adapter, net_receive, net_send, net_states, poll,
    present, seen, serial_generation, serial_line, serial_modem, serial_ports, serial_purge,
    serial_receive, serial_send, serial_tx_idle, stats, sticks, touch_screens,
};

#[cfg(test)]
pub fn touch_screens() -> (u32, u32) {
    (0, 0)
}

/// The host tests drive the controller model directly.
#[cfg(test)]
pub fn init() {}

#[cfg(test)]
pub fn present() -> bool {
    false
}

#[cfg(test)]
pub fn poll(_: impl FnMut(hid::Event)) -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
pub fn net_send(_: u32, _: &[u8]) -> bool {
    false
}

#[cfg(test)]
pub fn net_receive(_: u32, _: &mut [u8]) -> Option<usize> {
    None
}

#[cfg(test)]
pub fn net_adapter() -> Option<xhci::Adapter> {
    None
}

#[cfg(test)]
pub fn net_states(_: &mut [xhci::Adapter]) -> usize {
    0
}

#[cfg(test)]
pub fn dump() {}

#[cfg(test)]
pub fn serial_generation() -> u32 {
    0
}

#[cfg(test)]
pub fn serial_ports(_: &mut [serial::Info]) -> usize {
    0
}

#[cfg(test)]
pub fn serial_receive(_: u32, _: &mut [u8]) -> Result<serial::Received, serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn serial_send(_: u32, _: &[u8]) -> Result<usize, serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn serial_tx_idle(_: u32) -> Result<bool, serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn serial_line(_: u32, _: &serial::Line) -> Result<(), serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn serial_modem(_: u32, _: bool, _: bool) -> Result<(), serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn serial_purge(_: u32, _: bool, _: bool) -> Result<(), serial::Failure> {
    Err(serial::Failure::Gone)
}

#[cfg(test)]
pub fn log_net_stats() {}

/// The devices the controller saw (the hardware report's list).
#[cfg(test)]
pub fn seen(_: impl FnMut(&xhci::Seen)) -> Option<u32> {
    None
}

#[cfg(not(test))]
mod kernel {
    use super::hid;
    use super::serial;
    use super::storage;
    use super::xhci::{Stats, Xhci};
    use crate::arch::mmio::Mmio;
    use crate::arch::pci::{self, Function};
    use crate::disk::hw::KernelPlatform;
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    static USB: IrqMutex<Option<Xhci<KernelPlatform>>> = IrqMutex::new(None);
    static PRESENT: AtomicBool = AtomicBool::new(false);
    /// Bumped each time a serial adapter comes or goes (`nt::serial`
    /// follows it: `serial_generation`).
    static SERIAL_GENERATION: AtomicU32 = AtomicU32::new(0);

    /// How often the `usb` thread looks at the ports: a device plugged in
    /// is set up within its debounce (100 ms) and a few of these.
    const SERVICE_MS: u64 = 10;

    /// Finds the first xHCI controller, sets up the devices on its ports
    /// and starts the `usb` thread, which follows devices plugged in and
    /// unplugged after that.
    pub fn init() {
        let mut found: Option<Function> = None;
        pci::for_each(|f| {
            let prog_if = f.config_u32(0x08) >> 8 & 0xff;
            if found.is_none() && f.class == 0x0c && f.subclass == 0x03 && prog_if == 0x30 {
                pci::claim(f.address, "xhci");
                found = Some(*f);
            }
        });
        let Some(f) = found else { return };
        if crate::time::raw_monotonic_ns() == 0 {
            warn!("usb: xhci at {}: no calibrated clock; not used", f.address);
            return;
        }
        // In a domain of its own before it can reach memory.
        let iommu = KernelPlatform::attach(&f);
        f.enable_memory_and_dma();
        // The capability registers say how far the window reaches.
        let (caplen, ports, dboff, rtsoff) = match Mmio::bar(&f, 0, 0x20) {
            Ok(r) => (
                (r.read32(0) & 0xff) as usize,
                (r.read32(4) >> 24) as usize,
                (r.read32(0x14) & !3) as usize,
                (r.read32(0x18) & !0x1f) as usize,
            ),
            Err(e) => {
                warn!("usb: xhci at {}: its registers could not be mapped ({e:?})", f.address);
                return;
            }
        };
        let len = (dboff + 256 * 4).max(rtsoff + 0x40).max(caplen + 0x400 + 0x10 * ports);
        // A floor of two pages: the extended capabilities (the firmware
        // handoff) usually sit there, and their walk stops at the window's end.
        let len = len.max(0x2000).next_multiple_of(0x1000);
        let regs = match Mmio::bar(&f, 0, len) {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    "usb: xhci at {}: its {len:#x} bytes of registers could not be mapped ({e:?})",
                    f.address
                );
                return;
            }
        };
        let phys = regs.phys();
        info!("usb: xhci at {}, registers at {phys:#x} ({len:#x} bytes)", f.address);
        match Xhci::start(KernelPlatform::new(regs, iommu), len) {
            Ok(dev) => {
                let mut n = 0;
                for (port, name) in dev.devices() {
                    info!("usb: port {port}: read as a {name}");
                    n += 1;
                }
                info!("usb: {n} device(s) in use");
                *USB.lock() = Some(dev);
                // A keyboard or mouse may be plugged in later: the input
                // thread reads the controller whatever is on it now.
                PRESENT.store(true, Ordering::Release);
                if let Err(e) = crate::runtime::spawn("usb", service_thread, 0) {
                    warn!(
                        "usb: the usb thread could not start ({e:?}); devices plugged in or unplugged from now on are not followed"
                    );
                }
            }
            Err(e) => warn!("usb: xhci at {} not usable: {e}", f.address),
        }
    }

    /// The `usb` thread: every SERVICE_MS the ports are looked at
    /// (`Xhci::service`), each device that came or went logged and
    /// written as a `usb` event; an adapter's coming or going wakes the
    /// network stack, which follows `net_adapter`.
    fn service_thread(_: usize) {
        loop {
            crate::runtime::sleep_ms(SERVICE_MS);
            let mut net = false;
            let mut ser = false;
            let mut changes = [None; 4];
            let mut n = 0;
            match USB.lock().as_mut() {
                Some(dev) => dev.service(|c| {
                    net |= c.is_net();
                    ser |= c.is_serial();
                    if let Some(slot) = changes.get_mut(n) {
                        *slot = Some(c);
                    }
                    n += 1;
                }),
                None => return,
            }
            // Written with the controller's lock released.
            for c in changes.into_iter().flatten() {
                event(c);
            }
            if n > changes.len() {
                warn!(
                    "usb: {n} devices came or went at once; the events of the last {} not written",
                    n - changes.len()
                );
            }
            if net {
                crate::net::tcp::kick();
            }
            if ser {
                // The ports follow: `nt::serial` names the new ones and
                // lets the gone ones go.
                SERIAL_GENERATION.fetch_add(1, Ordering::AcqRel);
                crate::nt::serial::kick();
            }
        }
    }

    /// A device that came or went, as a `usb` event.
    fn event(c: super::xhci::Change) {
        use super::xhci::Change;
        use crate::events::{Category, emit};
        match c {
            Change::Attached { port, id, kind, vendor, product, slot }
            | Change::Detached { port, id, kind, vendor, product, slot } => {
                let what = if matches!(c, Change::Attached { .. }) {
                    "usb attached"
                } else {
                    "usb detached"
                };
                emit(
                    Category::Usb,
                    what,
                    format_args!(
                        r#""port":{port},"id":{id},"kind":"{kind}","vendor":"{vendor:04x}","product":"{product:04x}","slot":{slot}"#
                    ),
                );
            }
            Change::Failed { port } => {
                emit(Category::Usb, "usb failed", format_args!(r#""port":{port}"#))
            }
        }
    }

    /// The devices the controller saw on its ports since it started, set
    /// up or not, each handed to `f`; how many more there were than were
    /// kept. None when no controller is in use.
    pub fn seen(mut f: impl FnMut(&super::xhci::Seen)) -> Option<u32> {
        let guard = USB.lock();
        let dev = guard.as_ref()?;
        let (list, n) = dev.seen();
        for s in list {
            f(s);
        }
        Some(n)
    }

    /// How long a stick's transfer may take before the stick is given up
    /// on: a write of the 32 KiB window to a slow stick takes tens of
    /// milliseconds, a stick flushing its cache a few hundred.
    const STICK_TIMEOUT_MS: u64 = 10_000;

    /// A stick's bulk endpoints through the controller: each transfer
    /// started under the lock, then waited for with the lock released
    /// between looks (the `usb` thread and the input thread go on).
    struct KernelPipe {
        id: u32,
    }

    impl storage::Pipe for KernelPipe {
        fn max_transfer(&self) -> usize {
            super::xhci::MSC_WINDOW
        }

        fn send(&mut self, data: &[u8]) -> Result<(), storage::Fail> {
            self.transfer(Some(data), &mut []).map(|_| ())
        }

        fn receive(&mut self, buf: &mut [u8]) -> Result<usize, storage::Fail> {
            let len = buf.len();
            self.transfer(None, buf).map(|n| n.min(len))
        }

        fn clear_halt(&mut self, out: bool) -> Result<(), storage::Fail> {
            match USB.lock().as_mut() {
                Some(x) => x.storage_clear_halt(self.id, out),
                None => Err(storage::Fail::Gone),
            }
        }

        fn reset(&mut self) -> Result<(), storage::Fail> {
            match USB.lock().as_mut() {
                Some(x) => x.storage_reset(self.id),
                None => Err(storage::Fail::Gone),
            }
        }
    }

    impl KernelPipe {
        fn transfer(
            &mut self,
            out: Option<&[u8]>,
            into: &mut [u8],
        ) -> Result<usize, storage::Fail> {
            match USB.lock().as_mut() {
                Some(x) => x.storage_start(self.id, out, into.len())?,
                None => return Err(storage::Fail::Gone),
            }
            let start = crate::time::raw_monotonic_ns();
            loop {
                if let Some(r) = USB.lock().as_mut().and_then(|x| x.storage_poll(self.id, into)) {
                    return r;
                }
                if crate::time::raw_monotonic_ns().saturating_sub(start)
                    > STICK_TIMEOUT_MS * 1_000_000
                {
                    warn!(
                        "usb: mass storage: a transfer of the stick (id {}) did not complete in {STICK_TIMEOUT_MS} ms; the stick is no longer used",
                        self.id
                    );
                    if let Some(x) = USB.lock().as_mut() {
                        x.storage_abandon(self.id);
                    }
                    return Err(storage::Fail::Timeout);
                }
                crate::runtime::sleep_ms(1);
            }
        }
    }

    /// A USB stick readied for reading and writing (`sticks`).
    pub struct Stick {
        pipe: KernelPipe,
        bot: storage::Bot,
        pub info: storage::Info,
        pub port: u8,
        pub vendor: u16,
        pub product: u16,
    }

    impl Stick {
        pub fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), storage::Error> {
            self.bot.read(&mut self.pipe, &self.info, lba, buf)
        }

        pub fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), storage::Error> {
            self.bot.write(&mut self.pipe, &self.info, lba, data)
        }

        pub fn sync(&mut self) -> Result<(), storage::Error> {
            self.bot.sync(&mut self.pipe)
        }
    }

    /// Each USB stick in use, readied (INQUIRY, TEST UNIT READY until it
    /// is, READ CAPACITY) and handed to `f`; those that cannot be readied
    /// logged and passed over.
    pub fn sticks(mut f: impl FnMut(Stick)) {
        let mut ids = [0u32; 8];
        let n = match USB.lock().as_ref() {
            Some(x) => x.storage_ids(&mut ids),
            None => return,
        };
        for &id in &ids[..n] {
            let Some((port, vendor, product, luns)) =
                USB.lock().as_ref().and_then(|x| x.storage_device(id))
            else {
                continue;
            };
            let mut pipe = KernelPipe { id };
            let mut bot = storage::Bot::default();
            // A stick just set up may answer NOT READY for a second or two.
            let opened = bot.open(&mut pipe, |n| {
                crate::runtime::sleep_ms(100);
                n < 50
            });
            match opened {
                Ok(info) => {
                    info!(
                        "usb: mass storage on port {port} ({vendor:04x}:{product:04x}): \"{} {}\" revision {}, {} blocks of 512 bytes ({} MiB){}{}",
                        storage::Ascii(&info.vendor),
                        storage::Ascii(&info.product),
                        storage::Ascii(&info.revision),
                        info.blocks,
                        info.blocks / 2048,
                        if info.removable { ", removable" } else { "" },
                        if luns > 1 { ", LUN 0 of several" } else { "" }
                    );
                    f(Stick { pipe, bot, info, port, vendor, product });
                }
                Err(e) => warn!(
                    "usb: mass storage on port {port} ({vendor:04x}:{product:04x}) not readied: {e}"
                ),
            }
        }
    }

    /// Whether an xHCI controller is in use (the input thread reads its
    /// keyboards and mice, those plugged in later too).
    pub fn present() -> bool {
        PRESENT.load(Ordering::Acquire)
    }

    /// The controller's ports and devices for the state dump.
    pub fn dump() {
        let guard = USB.lock();
        let Some(dev) = guard.as_ref() else {
            info!("statedump: usb: no controller in use");
            return;
        };
        let (port_events, stale, deferred) = dev.event_counts();
        let s = dev.stats;
        info!(
            "statedump: usb: {} reports, {} errors, {} attached and {} detached since boot, {} not set up; {port_events} port events, {stale} events of disabled slots dropped, {deferred} set aside, {} strays",
            s.reports,
            s.errors,
            s.attached,
            s.detached,
            s.failed,
            dev.strays()
        );
        for (port, state) in dev.ports().filter(|(_, p)| *p != super::xhci::Port::Empty) {
            info!("statedump: usb: port {port}: {state:?}");
        }
        for (port, contacts, down, broken, strays, ignored) in dev.touch_list() {
            info!(
                "statedump: usb: touch screen on port {port}: up to {contacts} contacts, {down} down now; {broken} frames cut short, {strays} reports outside a frame, {ignored} contacts past the maximum ignored"
            );
        }
        for (port, id, slot, kind, vendor, product, used) in dev.device_list() {
            info!(
                "statedump: usb: device {id} on port {port}, slot {slot}: {kind} {vendor:04x}:{product:04x}{}",
                if used { "" } else { " (no longer used: a transfer failed)" }
            );
        }
    }

    /// Reports read under the lock at a time: a boot keyboard's report
    /// is at most 20 events (six keys up, six down, eight modifiers).
    const BATCH_REPORTS: usize = 4;

    /// Reads what the devices reported since the last call; the reports
    /// read (keyboards', mice's). `f` runs with the controller's lock
    /// released (it goes on to the desktop, which may start a program):
    /// the events are taken a few reports at a time.
    pub fn poll(mut f: impl FnMut(hid::Event)) -> (u64, u64) {
        let mut total = (0, 0);
        // A bound, as `Xhci::poll`'s: a ring's worth of batches.
        for _ in 0..64 {
            let mut batch = [None; BATCH_REPORTS * 20];
            let mut len = 0;
            let n = match USB.lock().as_mut() {
                Some(dev) => dev.poll(BATCH_REPORTS, |e| {
                    if let Some(slot) = batch.get_mut(len) {
                        *slot = Some(e);
                    }
                    len += 1;
                }),
                None => return total,
            };
            if len > batch.len() {
                warn!(
                    "usb: {} events in {BATCH_REPORTS} reports: the last {} dropped",
                    len,
                    len - batch.len()
                );
            }
            batch.into_iter().flatten().for_each(&mut f);
            total = (total.0 + n.0, total.1 + n.1);
            if n.0 + n.1 == 0 {
                break;
            }
        }
        total
    }

    /// The first USB Ethernet adapter in use: which device it is (one
    /// plugged in again is another), its port, MAC address and model.
    pub fn net_adapter() -> Option<super::xhci::Adapter> {
        USB.lock().as_ref().and_then(Xhci::net_adapter)
    }

    /// Every USB Ethernet adapter plugged in, with its link, read in one
    /// look under the controller's lock into `out`; how many (the stack's
    /// poll: an adapter unplugged is gone, not a link that went down).
    pub fn net_states(out: &mut [super::xhci::Adapter]) -> usize {
        USB.lock().as_mut().map_or(0, |dev| dev.net_states(out))
    }

    /// Sends one Ethernet frame on adapter `id`; false if it was not
    /// taken (gone, or every transfer slot in flight).
    pub fn net_send(id: u32, frame: &[u8]) -> bool {
        USB.lock().as_mut().is_some_and(|dev| dev.net_send_on(Some(id), frame))
    }

    /// The next frame adapter `id` received, copied into `out`; its
    /// length.
    pub fn net_receive(id: u32, out: &mut [u8]) -> Option<usize> {
        USB.lock().as_mut().and_then(|dev| dev.net_receive_on(Some(id), out))
    }

    /// Logs each adapter's link at the end of a run (with the stack's
    /// counters): what its notifications said, and how many there were.
    pub fn log_net_stats() {
        for nth in 0.. {
            let Some((port, connections, link, notify, used)) =
                USB.lock().as_ref().and_then(|dev| dev.net_link_summary(nth))
            else {
                return;
            };
            let link = if link { "up" } else { "down" };
            let used = if used { "" } else { "; no longer used" };
            if !notify {
                info!(
                    "usb: cdc: port {port}: no notification endpoint, the link taken as up{used}"
                );
            } else if connections == 0 {
                info!(
                    "usb: cdc: port {port}: no NETWORK_CONNECTION read, the link taken as up{used}"
                );
            } else {
                info!(
                    "usb: cdc: port {port}: {connections} NETWORK_CONNECTION notifications read, the last said {link}{used}"
                );
            }
        }
    }

    /// Bumped each time a serial adapter comes or goes: `nt::serial`
    /// looks at `serial_ports` again when it changes.
    pub fn serial_generation() -> u32 {
        SERIAL_GENERATION.load(Ordering::Acquire)
    }

    /// The serial adapters in use (`Xhci::serial_ports`).
    pub fn serial_ports(out: &mut [serial::Info]) -> usize {
        USB.lock().as_ref().map_or(0, |dev| dev.serial_ports(out))
    }

    /// What serial adapter `id` received (`Xhci::serial_receive`).
    pub fn serial_receive(id: u32, out: &mut [u8]) -> Result<serial::Received, serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_receive(id, out)
    }

    /// Sends what fits on serial adapter `id` (`Xhci::serial_send`).
    pub fn serial_send(id: u32, data: &[u8]) -> Result<usize, serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_send(id, data)
    }

    /// Whether serial adapter `id` has taken all it was sent.
    pub fn serial_tx_idle(id: u32) -> Result<bool, serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_tx_idle(id)
    }

    /// Sets serial adapter `id`'s line (`Xhci::serial_line`).
    pub fn serial_line(id: u32, line: &serial::Line) -> Result<(), serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_line(id, line)
    }

    /// Sets serial adapter `id`'s DTR and RTS.
    pub fn serial_modem(id: u32, dtr: bool, rts: bool) -> Result<(), serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_modem(id, dtr, rts)
    }

    /// Purges serial adapter `id` (`Xhci::serial_purge`).
    pub fn serial_purge(id: u32, rx: bool, tx: bool) -> Result<(), serial::Failure> {
        USB.lock().as_mut().ok_or(serial::Failure::Gone)?.serial_purge(id, rx, tx)
    }

    /// The touch screens in use and the most contacts any follows
    /// (`input::touch_screens`).
    pub fn touch_screens() -> (u32, u32) {
        USB.lock().as_ref().map_or((0, 0), |dev| dev.touch_screens())
    }

    /// The counters and the events no one asked for.
    pub fn stats() -> Option<(Stats, u64)> {
        USB.lock().as_ref().map(|dev| (dev.stats, dev.strays()))
    }
}
