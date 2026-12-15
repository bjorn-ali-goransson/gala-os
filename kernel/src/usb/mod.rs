//! USB: an xHCI host controller driver (`xhci`), the HID boot keyboard
//! and report-descriptor mouse it reads (`hid`), and the CDC-ECM/NCM
//! Ethernet adapter it drives (`cdc`); the input thread polls the HID
//! devices (`poll`), the network stack sends and receives frames
//! (`net_send`, `net_receive`), reads the adapter's link state
//! (`net_link_up`) and follows which adapter is plugged in
//! (`net_adapter`); the `usb` thread looks at the ports for devices
//! plugged in and unplugged (`Xhci::service`). ARCHITECTURE "USB".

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
pub mod xhci;

#[cfg(not(test))]
pub use kernel::{
    dump, init, log_net_stats, net_adapter, net_link_up, net_receive, net_send, net_state, poll,
    present, stats,
};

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
pub fn net_send(_: &[u8]) -> bool {
    false
}

#[cfg(test)]
pub fn net_receive(_: &mut [u8]) -> Option<usize> {
    None
}

#[cfg(test)]
pub fn net_link_up() -> bool {
    false
}

#[cfg(test)]
pub fn net_adapter() -> Option<xhci::Adapter> {
    None
}

#[cfg(test)]
pub fn net_state() -> Option<xhci::Adapter> {
    None
}

#[cfg(test)]
pub fn dump() {}

#[cfg(test)]
pub fn log_net_stats() {}

#[cfg(not(test))]
mod kernel {
    use super::hid;
    use super::xhci::{Stats, Xhci};
    use crate::arch::mmio::Mmio;
    use crate::arch::pci::{self, Function};
    use crate::disk::hw::KernelPlatform;
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, Ordering};

    static USB: IrqMutex<Option<Xhci<KernelPlatform>>> = IrqMutex::new(None);
    static PRESENT: AtomicBool = AtomicBool::new(false);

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
                found = Some(*f);
            }
        });
        let Some(f) = found else { return };
        if crate::time::raw_monotonic_ns() == 0 {
            warn!("usb: xhci at {}: no calibrated clock; not used", f.address);
            return;
        }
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
        match Xhci::start(KernelPlatform::new(regs), len) {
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
            let mut changes = [None; 4];
            let mut n = 0;
            match USB.lock().as_mut() {
                Some(dev) => dev.service(|c| {
                    net |= c.is_net();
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

    /// The adapter in use and its link, read in one look under the
    /// controller's lock (the stack's poll: an adapter unplugged is gone,
    /// not a link that went down).
    pub fn net_state() -> Option<super::xhci::Adapter> {
        USB.lock().as_mut().and_then(Xhci::net_state)
    }

    /// Sends one Ethernet frame on the adapter; false if it was not
    /// taken (gone, or every transfer slot in flight).
    pub fn net_send(frame: &[u8]) -> bool {
        USB.lock().as_mut().is_some_and(|dev| dev.net_send(frame))
    }

    /// The next frame the adapter received, copied into `out`; its
    /// length.
    pub fn net_receive(out: &mut [u8]) -> Option<usize> {
        USB.lock().as_mut().and_then(|dev| dev.net_receive(out))
    }

    /// Whether the adapter's link is up (its NETWORK_CONNECTION
    /// notifications; down once the adapter is no longer used).
    pub fn net_link_up() -> bool {
        USB.lock().as_mut().is_some_and(|dev| dev.net_link_up())
    }

    /// Logs the adapter's link at the end of a run (with the stack's
    /// counters): what its notifications said, and how many there were.
    pub fn log_net_stats() {
        let Some((port, connections, link, notify, used)) =
            USB.lock().as_ref().and_then(|dev| dev.net_link_summary())
        else {
            return;
        };
        let link = if link { "up" } else { "down" };
        let used = if used { "" } else { "; no longer used" };
        if !notify {
            info!("usb: cdc: port {port}: no notification endpoint, the link taken as up{used}");
        } else if connections == 0 {
            info!("usb: cdc: port {port}: no NETWORK_CONNECTION read, the link taken as up{used}");
        } else {
            info!(
                "usb: cdc: port {port}: {connections} NETWORK_CONNECTION notifications read, the last said {link}{used}"
            );
        }
    }

    /// The counters and the events no one asked for.
    pub fn stats() -> Option<(Stats, u64)> {
        USB.lock().as_ref().map(|dev| (dev.stats, dev.strays()))
    }
}
