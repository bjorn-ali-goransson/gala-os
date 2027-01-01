//! USB: an xHCI host controller driver (`xhci`, every controller of the
//! machine up to `MAX_CONTROLLERS`, each serviced from its MSI-X or MSI
//! interrupt), the hubs it drives (`hub`), the HID boot keyboard and
//! report-descriptor mouse it reads (`hid`), the CDC-ECM/NCM Ethernet
//! adapter it drives (`cdc`), and the serial adapters (CDC-ACM and FTDI:
//! `serial`, each a COM port of `nt::serial`'s, which reads and writes
//! them through `serial_receive`, `serial_send` and the rest and follows
//! them coming and going through `serial_generation`); the input thread
//! polls the HID devices (`poll`), the network stack sends and receives
//! frames (`net_send`, `net_receive`, each naming the adapter) and follows
//! which adapters are plugged in and their links (`net_states`); each
//! controller's thread (`usb`, `usb1`, ...) is woken by its interrupt,
//! reads its events and looks at the ports and hubs for devices plugged
//! in and unplugged (`Xhci::service`). ARCHITECTURE "USB".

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
pub mod hub;
pub mod serial;
pub mod storage;
pub mod touch;
pub mod xhci;

/// The xHCI controllers driven at most: each its own lock, interrupt and
/// thread.
pub const MAX_CONTROLLERS: usize = 4;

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
    use super::xhci::{self, Path, Stats, Xhci};
    use crate::arch::mmio::Mmio;
    use crate::arch::msix::{Msi, Msix};
    use crate::arch::pci::{self, Function};
    use crate::disk::hw::KernelPlatform;
    use crate::runtime::{self, ThreadId};
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

    use super::MAX_CONTROLLERS;

    /// A controller in use: the driver, and the interrupt its events
    /// come on (kept for as long as the controller is).
    struct Controller {
        xhci: Xhci<KernelPlatform>,
        irq: Irq,
    }

    /// How a controller's events are noticed.
    enum Irq {
        /// Its MSI-X entry 0, interrupter 0's (the table's state boxed:
        /// it is large).
        Msix(alloc::boxed::Box<Msix>),
        /// Its MSI (one message), for a controller with no MSI-X.
        Msi(Msi),
        /// Neither could be set up (why): looked at every SERVICE_MS.
        Polled(&'static str),
    }

    impl Irq {
        fn name(&self) -> &'static str {
            match self {
                Irq::Msix(_) => "MSI-X",
                Irq::Msi(_) => "MSI",
                Irq::Polled(_) => "none",
            }
        }

        fn taken(&self) -> u64 {
            match self {
                Irq::Msix(m) => m.taken(0),
                Irq::Msi(m) => m.taken(),
                Irq::Polled(_) => 0,
            }
        }
    }

    static USB: [IrqMutex<Option<Controller>>; MAX_CONTROLLERS] =
        [const { IrqMutex::new(None) }; MAX_CONTROLLERS];
    static PRESENT: AtomicBool = AtomicBool::new(false);
    /// Bumped each time a serial adapter comes or goes (`nt::serial`
    /// follows it: `serial_generation`).
    static SERIAL_GENERATION: AtomicU32 = AtomicU32::new(0);

    /// What a controller's interrupt and its thread share, without its
    /// lock (the interrupt takes none).
    struct Signal {
        /// An interrupt came since the thread last looked.
        pending: AtomicBool,
        /// The interrupts taken.
        interrupts: AtomicU64,
        /// The controller's thread (its id + 1; 0 before it runs).
        thread: AtomicUsize,
        /// A thread waiting on a stick's transfer (id + 1, or 0).
        stick: AtomicUsize,
        /// The thread's looks: woken by the interrupt, by a time (a
        /// port's debounce, a reset, a hub's power, or the idle look), and
        /// the timed looks that found events the interrupt had not
        /// brought yet.
        woken: AtomicU64,
        timed: AtomicU64,
        early: AtomicU64,
    }

    impl Signal {
        const fn new() -> Self {
            Self {
                pending: AtomicBool::new(false),
                interrupts: AtomicU64::new(0),
                thread: AtomicUsize::new(0),
                stick: AtomicUsize::new(0),
                woken: AtomicU64::new(0),
                timed: AtomicU64::new(0),
                early: AtomicU64::new(0),
            }
        }

        fn wake(slot: &AtomicUsize) {
            let thread = slot.load(Ordering::Acquire);
            if thread != 0 {
                runtime::wake(ThreadId::from_raw(thread - 1));
            }
        }
    }

    static SIGNALS: [Signal; MAX_CONTROLLERS] = [const { Signal::new() }; MAX_CONTROLLERS];

    /// Controller `C`'s interrupt: counted, its thread woken (no lock
    /// taken here).
    fn on_interrupt<const C: usize>() {
        let s = &SIGNALS[C];
        s.interrupts.fetch_add(1, Ordering::Relaxed);
        s.pending.store(true, Ordering::Release);
        Signal::wake(&s.thread);
    }

    const HANDLERS: [fn(); MAX_CONTROLLERS] =
        [on_interrupt::<0>, on_interrupt::<1>, on_interrupt::<2>, on_interrupt::<3>];
    const THREADS: [&str; MAX_CONTROLLERS] = ["usb", "usb1", "usb2", "usb3"];

    /// How often a controller with no interrupt is looked at: a device
    /// plugged in is set up within its debounce (100 ms) and a few of
    /// these.
    const SERVICE_MS: u64 = 10;
    /// With an interrupt, how long the thread sleeps when no port waits
    /// on a time: a look a second, which counts the events it finds that
    /// no interrupt brought (`early`, in the state dump).
    const IDLE_LOOK_MS: u64 = 1000;
    /// How long `init` lets the devices behind hubs found at boot settle
    /// (each hub's power, a debounce and a reset per port, one port at a
    /// time) before the drivers after it look for them.
    const SETTLE_MS: u64 = 5000;

    /// Finds the xHCI controllers (up to MAX_CONTROLLERS), sets up the
    /// devices on each one's ports and behind its hubs, and starts a
    /// thread for each, which follows devices plugged in and unplugged
    /// after that.
    pub fn init() {
        let mut found: [Option<Function>; MAX_CONTROLLERS] = [None; MAX_CONTROLLERS];
        let mut n = 0;
        let mut more = 0;
        pci::for_each(|f| {
            let prog_if = f.config_u32(0x08) >> 8 & 0xff;
            if f.class == 0x0c && f.subclass == 0x03 && prog_if == 0x30 {
                match found.get_mut(n) {
                    Some(slot) => {
                        pci::claim(f.address, "xhci");
                        *slot = Some(*f);
                        n += 1;
                    }
                    None => more += 1,
                }
            }
        });
        if more != 0 {
            warn!(
                "usb: {more} more xHCI controller(s) than the {MAX_CONTROLLERS} gala drives; the devices on them are not seen"
            );
        }
        if n == 0 {
            return;
        }
        if crate::time::raw_monotonic_ns() == 0 {
            for f in found.iter().flatten() {
                warn!("usb: xhci at {}: no calibrated clock; not used", f.address);
            }
            return;
        }
        let mut c = 0;
        for f in found.into_iter().flatten() {
            if start(f, c) {
                c += 1;
            }
        }
        if c > 1 {
            info!("usb: {c} xHCI controllers in use");
        }
    }

    /// Starts controller `f` as controller `c`; whether it is in use.
    fn start(f: Function, c: usize) -> bool {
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
                return false;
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
                return false;
            }
        };
        let phys = regs.phys();
        info!("usb: xhci at {}, registers at {phys:#x} ({len:#x} bytes){}", f.address, Numbered(c));
        // The interrupt, routed before the controller starts (its
        // interrupter is enabled once the boot's devices are set up):
        // MSI-X entry 0 is interrupter 0's (xHCI 1.2, 4.17.1), else the
        // one MSI message; through the IOMMU's remapping table when the
        // controller's interrupts are remapped (`arch::msix`).
        let irq = if !cfg!(target_arch = "x86_64") {
            Irq::Polled("gala routes no message-signalled interrupt on this architecture yet")
        } else {
            interrupt(&f, c)
        };
        let mut dev = match Xhci::start_as(KernelPlatform::new(regs, iommu), len, c as u8) {
            Ok(dev) => dev,
            Err(e) => {
                warn!("usb: xhci at {} not usable: {e}", f.address);
                return false;
            }
        };
        match &irq {
            Irq::Polled(why) => info!(
                "usb: xhci at {}: no interrupt ({why}); its events are polled every {SERVICE_MS} ms",
                f.address
            ),
            irq => {
                dev.enable_interrupts();
                info!(
                    "usb: xhci at {}: its events are serviced from its {} interrupt (interrupter 0, at most one every {} us)",
                    f.address,
                    irq.name(),
                    xhci::MODERATION / 4
                );
            }
        }
        let polled = matches!(irq, Irq::Polled(_));
        *USB[c].lock() = Some(Controller { xhci: dev, irq });
        settle(c);
        let mut n = 0;
        if let Some(ctl) = USB[c].lock().as_ref() {
            for (port, name) in ctl.xhci.devices() {
                info!("usb: port {port}: read as a {name}");
                n += 1;
            }
        }
        info!("usb: {n} device(s) in use{}", Numbered(c));
        // A keyboard or mouse may be plugged in later: the input
        // thread reads the controller whatever is on it now.
        PRESENT.store(true, Ordering::Release);
        if let Err(e) = runtime::spawn(THREADS[c], service_thread, c | usize::from(polled) << 8) {
            warn!(
                "usb: the {} thread could not start ({e:?}); devices plugged in or unplugged from now on are not followed",
                THREADS[c]
            );
        }
        true
    }

    /// Controller `c`'s interrupt: its MSI-X entry 0 (interrupter 0's),
    /// else its MSI, else none (polled).
    fn interrupt(f: &Function, c: usize) -> Irq {
        match Msix::new(f) {
            Ok(mut m) => match m.route(0, Some(HANDLERS[c])) {
                Ok(_) => match crate::mm::heap::try_box(m) {
                    Ok(m) => Irq::Msix(m),
                    Err(_) => Irq::Polled("no memory for its MSI-X state"),
                },
                Err(e) => {
                    warn!("usb: xhci at {}: MSI-X entry 0 not routed ({e:?})", f.address);
                    drop(m);
                    msi(f, c)
                }
            },
            Err(crate::arch::msix::MsixError::NoCapability) => msi(f, c),
            Err(e) => {
                warn!("usb: xhci at {}: MSI-X not set up ({e:?})", f.address);
                msi(f, c)
            }
        }
    }

    /// The controller's MSI, when it has no MSI-X; else polled.
    fn msi(f: &Function, c: usize) -> Irq {
        match Msi::new(f, Some(HANDLERS[c])) {
            Ok(m) => Irq::Msi(m),
            Err(crate::arch::msix::MsixError::NoCapability) => {
                Irq::Polled("the controller has neither MSI-X nor MSI")
            }
            Err(crate::arch::msix::MsixError::Vector(e)) => {
                warn!("usb: xhci at {}: no vector for its MSI ({e:?})", f.address);
                Irq::Polled("no interrupt vector was free")
            }
            Err(e) => {
                warn!("usb: xhci at {}: MSI not set up ({e:?})", f.address);
                Irq::Polled("its MSI could not be set up")
            }
        }
    }

    /// ` (controller C)` for the second controller on, for the log.
    struct Numbered(usize);

    impl core::fmt::Display for Numbered {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            if self.0 == 0 { Ok(()) } else { write!(f, " (controller {})", self.0) }
        }
    }

    /// The devices behind the hubs found at boot set up before `init`
    /// returns (the drivers after it look for them: the hardware report's
    /// stick, the network's adapter), the ports looked at until none waits
    /// on a time, at most SETTLE_MS.
    fn settle(c: usize) {
        let start = crate::time::raw_monotonic_ns();
        let mut looks = 0;
        loop {
            let busy = match USB[c].lock().as_mut() {
                Some(ctl) => {
                    let _ = ctl.xhci.service(|change| {
                        if let xhci::Change::Failed { path } = change {
                            info!("usb: port {path}: not set up at boot");
                        }
                    });
                    ctl.xhci.settling()
                }
                None => return,
            };
            if !busy {
                break;
            }
            looks += 1;
            let waited = (crate::time::raw_monotonic_ns() - start) / 1_000_000;
            if waited > SETTLE_MS {
                warn!(
                    "usb: the devices behind hubs{} did not settle in {SETTLE_MS} ms; those still being set up are followed from now on",
                    Numbered(c)
                );
                return;
            }
            runtime::sleep_ms(SERVICE_MS);
        }
        if looks != 0 {
            info!(
                "usb: the devices behind hubs{} settled in {} ms ({looks} looks)",
                Numbered(c),
                (crate::time::raw_monotonic_ns() - start) / 1_000_000
            );
        }
    }

    /// A controller's thread (`c`, bit 8 set when it has no interrupt):
    /// woken by the controller's interrupt (or every SERVICE_MS without
    /// one), and when a port's next step is due; each look reads the
    /// events and the ports (`Xhci::service`), writes each device that
    /// came or went as a `usb` event, and wakes whoever the events were
    /// for: the network stack for an adapter's frames (and an adapter
    /// that came or went), the serial ports for their bytes, a stick's
    /// waiting transfer.
    fn service_thread(arg: usize) {
        let (c, polled) = (arg & 0xff, arg >> 8 != 0);
        let s = &SIGNALS[c];
        let me = runtime::current();
        s.thread.store(me.as_usize() + 1, Ordering::Release);
        let mut next: Option<u64> = None;
        loop {
            let mut interrupted = false;
            if polled {
                runtime::sleep_ms(SERVICE_MS);
            } else {
                let now = crate::time::raw_monotonic_ns();
                let ms = next
                    .map_or(IDLE_LOOK_MS, |at| at.saturating_sub(now).div_ceil(1_000_000))
                    .clamp(1, IDLE_LOOK_MS);
                runtime::prepare_wait(Some(runtime::ticks() + ms));
                // An interrupt since the last look: look again at once.
                if s.pending.load(Ordering::Acquire) {
                    runtime::wake(me);
                }
                runtime::wait();
                interrupted = s.pending.swap(false, Ordering::AcqRel);
                if interrupted {
                    s.woken.fetch_add(1, Ordering::Relaxed);
                } else {
                    s.timed.fetch_add(1, Ordering::Relaxed);
                }
            }
            let mut net = false;
            let mut ser = false;
            let mut changes = [None; 4];
            let mut n = 0;
            let activity = match USB[c].lock().as_mut() {
                Some(ctl) => {
                    let x = &mut ctl.xhci;
                    if interrupted {
                        x.acknowledge();
                    } else if !polled && x.events_waiting() {
                        s.early.fetch_add(1, Ordering::Relaxed);
                    }
                    next = x.service(|c| {
                        net |= c.is_net();
                        ser |= c.is_serial();
                        if let Some(slot) = changes.get_mut(n) {
                            *slot = Some(c);
                        }
                        n += 1;
                    });
                    x.take_activity()
                }
                None => return,
            };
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
            if activity & xhci::ACTIVITY_STICK != 0 {
                Signal::wake(&s.stick);
            }
            if net || activity & xhci::ACTIVITY_NET != 0 {
                crate::net::tcp::kick();
            }
            if ser {
                // The ports follow: `nt::serial` names the new ones and
                // lets the gone ones go.
                SERIAL_GENERATION.fetch_add(1, Ordering::AcqRel);
            }
            if activity & xhci::ACTIVITY_SERIAL != 0 {
                crate::nt::serial::arrived();
            }
            if ser {
                crate::nt::serial::kick();
            }
        }
    }

    /// A device that came or went, as a `usb` event.
    fn event(c: xhci::Change) {
        use super::xhci::Change;
        use crate::events::{Category, emit};
        match c {
            Change::Attached { path, id, kind, vendor, product, slot }
            | Change::Detached { path, id, kind, vendor, product, slot } => {
                let what = if matches!(c, Change::Attached { .. }) {
                    "usb attached"
                } else {
                    "usb detached"
                };
                emit(
                    Category::Usb,
                    what,
                    format_args!(
                        r#""port":{},"path":"{path}","controller":{},"route":{},"id":{id},"kind":"{kind}","vendor":"{vendor:04x}","product":"{product:04x}","slot":{slot}"#,
                        path.port, path.controller, path.route
                    ),
                );
            }
            Change::Failed { path } => emit(
                Category::Usb,
                "usb failed",
                format_args!(
                    r#""port":{},"path":"{path}","controller":{},"route":{}"#,
                    path.port, path.controller, path.route
                ),
            ),
        }
    }

    /// The controller that device `id` is on (ids carry it in bits 16 up).
    fn on(id: u32) -> Option<&'static IrqMutex<Option<Controller>>> {
        USB.get((id >> 16) as usize)
    }

    /// `f` on the driver of the controller device `id` is on.
    fn with<T>(id: u32, f: impl FnOnce(&mut Xhci<KernelPlatform>) -> T) -> Option<T> {
        on(id)?.lock().as_mut().map(|c| f(&mut c.xhci))
    }

    /// The devices every controller saw on its ports and behind its hubs
    /// since it started, set up or not, each handed to `f`; how many more
    /// there were than were kept. None when no controller is in use.
    pub fn seen(mut f: impl FnMut(&super::xhci::Seen)) -> Option<u32> {
        let mut lost = None;
        for usb in &USB {
            let guard = usb.lock();
            let Some(ctl) = guard.as_ref() else { continue };
            let (list, n) = ctl.xhci.seen();
            for s in list {
                f(s);
            }
            lost = Some(lost.unwrap_or(0) + n);
        }
        lost
    }

    /// How long a stick's transfer may take before the stick is given up
    /// on: a write of the 32 KiB window to a slow stick takes tens of
    /// milliseconds, a stick flushing its cache a few hundred.
    const STICK_TIMEOUT_MS: u64 = 10_000;

    /// A stick's bulk endpoints through the controller: each transfer
    /// started under the lock, then waited for with the lock released:
    /// woken by the controller's thread when an event says it is done
    /// (or, on a controller with no interrupt, looked at every
    /// millisecond).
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
            with(self.id, |x| x.storage_clear_halt(self.id, out))
                .unwrap_or(Err(storage::Fail::Gone))
        }

        fn reset(&mut self) -> Result<(), storage::Fail> {
            with(self.id, |x| x.storage_reset(self.id)).unwrap_or(Err(storage::Fail::Gone))
        }
    }

    impl KernelPipe {
        fn transfer(
            &mut self,
            out: Option<&[u8]>,
            into: &mut [u8],
        ) -> Result<usize, storage::Fail> {
            let id = self.id;
            let interrupts =
                match with(id, |x| x.storage_start(id, out, into.len()).map(|()| x.interrupts())) {
                    Some(r) => r?,
                    None => return Err(storage::Fail::Gone),
                };
            let signal = &SIGNALS[(id >> 16) as usize % MAX_CONTROLLERS];
            let me = runtime::current();
            let start = crate::time::raw_monotonic_ns();
            loop {
                if interrupts {
                    // Woken by the controller's thread once the event is
                    // read; asked for before the look, so a completion
                    // between the two is not lost.
                    signal.stick.store(me.as_usize() + 1, Ordering::Release);
                    runtime::prepare_wait(Some(runtime::ticks() + STICK_TIMEOUT_MS));
                }
                let done = with(id, |x| x.storage_poll(id, into));
                if interrupts {
                    if done.as_ref().is_none_or(Option::is_some) {
                        runtime::wake(me);
                    }
                    runtime::wait();
                    signal.stick.store(0, Ordering::Release);
                }
                match done {
                    Some(Some(r)) => return r,
                    None => return Err(storage::Fail::Gone),
                    Some(None) => {}
                }
                if crate::time::raw_monotonic_ns().saturating_sub(start)
                    > STICK_TIMEOUT_MS * 1_000_000
                {
                    warn!(
                        "usb: mass storage: a transfer of the stick (id {id}) did not complete in {STICK_TIMEOUT_MS} ms; the stick is no longer used"
                    );
                    with(id, |x| x.storage_abandon(id));
                    return Err(storage::Fail::Timeout);
                }
                if !interrupts {
                    runtime::sleep_ms(1);
                }
            }
        }
    }

    /// A USB stick readied for reading and writing (`sticks`).
    pub struct Stick {
        pipe: KernelPipe,
        bot: storage::Bot,
        pub info: storage::Info,
        pub port: Path,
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

    /// Each USB stick in use on every controller, readied (INQUIRY, TEST
    /// UNIT READY until it is, READ CAPACITY) and handed to `f`; those
    /// that cannot be readied logged and passed over.
    pub fn sticks(mut f: impl FnMut(Stick)) {
        for usb in &USB {
            let mut ids = [0u32; 8];
            let n = match usb.lock().as_ref() {
                Some(ctl) => ctl.xhci.storage_ids(&mut ids),
                None => continue,
            };
            for &id in &ids[..n] {
                let Some((port, vendor, product, luns)) =
                    usb.lock().as_ref().and_then(|c| c.xhci.storage_device(id))
                else {
                    continue;
                };
                let mut pipe = KernelPipe { id };
                let mut bot = storage::Bot::default();
                // A stick just set up may answer NOT READY for a second or two.
                let opened = bot.open(&mut pipe, |n| {
                    runtime::sleep_ms(100);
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
    }

    /// Whether an xHCI controller is in use (the input thread reads its
    /// keyboards and mice, those plugged in later too).
    pub fn present() -> bool {
        PRESENT.load(Ordering::Acquire)
    }

    /// Every controller's ports, hubs and devices for the state dump.
    pub fn dump() {
        let mut any = false;
        for (c, usb) in USB.iter().enumerate() {
            let guard = usb.lock();
            let Some(ctl) = guard.as_ref() else { continue };
            any = true;
            let dev = &ctl.xhci;
            let sig = &SIGNALS[c];
            let (port_events, stale, deferred) = dev.event_counts();
            let s = dev.stats;
            let at = Numbered(c);
            match &ctl.irq {
                Irq::Polled(why) => {
                    info!("statedump: usb{at}: no interrupt ({why}): polled every {SERVICE_MS} ms")
                }
                irq => info!(
                    "statedump: usb{at}: {} interrupt: {} taken ({} counted at its vector); the thread woken {} times by it, {} times by a time ({} of them found events no interrupt had brought yet)",
                    irq.name(),
                    sig.interrupts.load(Ordering::Relaxed),
                    irq.taken(),
                    sig.woken.load(Ordering::Relaxed),
                    sig.timed.load(Ordering::Relaxed),
                    sig.early.load(Ordering::Relaxed)
                ),
            }
            info!(
                "statedump: usb{at}: {} reports, {} errors, {} attached and {} detached since boot, {} not set up; {port_events} port events, {stale} events of disabled slots dropped, {deferred} set aside, {} strays",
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
            dev.hub_list(|path, h| {
                info!(
                    "statedump: usb: hub {path}: {} ports, {} status change reports, {} port changes{}",
                    h.desc.ports,
                    h.reports,
                    h.port_changes,
                    if h.ready_at.is_some() { ", its power not yet good" } else { "" }
                );
                for (i, p) in h.ports.iter().enumerate().take(usize::from(h.desc.followed())) {
                    if *p != super::xhci::Port::Empty {
                        info!("statedump: usb: hub {path}: port {}: {p:?}", i + 1);
                    }
                }
            });
            for (port, contacts, down, broken, strays, ignored) in dev.touch_list() {
                info!(
                    "statedump: usb: touch screen on port {port}: up to {contacts} contacts, {down} down now; {broken} frames cut short, {strays} reports outside a frame, {ignored} contacts past the maximum ignored"
                );
            }
            for (port, id, slot, kind, vendor, product, used) in dev.device_list() {
                info!(
                    "statedump: usb: device {id} on port {port} (route {:#07x}), slot {slot}: {kind} {vendor:04x}:{product:04x}{}",
                    port.route,
                    if used { "" } else { " (no longer used: a transfer failed)" }
                );
            }
        }
        if !any {
            info!("statedump: usb: no controller in use");
        }
    }

    /// Reports read under the lock at a time: a boot keyboard's report
    /// is at most 20 events (six keys up, six down, eight modifiers).
    const BATCH_REPORTS: usize = 4;

    /// Reads what the devices on every controller reported since the last
    /// call; the reports read (keyboards', mice's). `f` runs with the
    /// controller's lock released (it goes on to the desktop, which may
    /// start a program): the events are taken a few reports at a time.
    pub fn poll(mut f: impl FnMut(hid::Event)) -> (u64, u64) {
        let mut total = (0, 0);
        for usb in &USB {
            // A bound, as `Xhci::poll`'s: a ring's worth of batches.
            for _ in 0..64 {
                let mut batch = [None; BATCH_REPORTS * 20];
                let mut len = 0;
                let n = match usb.lock().as_mut() {
                    Some(ctl) => ctl.xhci.poll(BATCH_REPORTS, |e| {
                        if let Some(slot) = batch.get_mut(len) {
                            *slot = Some(e);
                        }
                        len += 1;
                    }),
                    None => break,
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
        }
        total
    }

    /// The first USB Ethernet adapter in use: which device it is (one
    /// plugged in again is another), its port, MAC address and model.
    pub fn net_adapter() -> Option<super::xhci::Adapter> {
        USB.iter().find_map(|usb| usb.lock().as_ref().and_then(|c| c.xhci.net_adapter()))
    }

    /// Every USB Ethernet adapter plugged in, with its link, read in one
    /// look under each controller's lock into `out`; how many (the
    /// stack's poll: an adapter unplugged is gone, not a link that went
    /// down).
    pub fn net_states(out: &mut [super::xhci::Adapter]) -> usize {
        let mut n = 0;
        for usb in &USB {
            let Some(rest) = out.get_mut(n..) else { break };
            n += usb.lock().as_mut().map_or(0, |c| c.xhci.net_states(rest));
        }
        n
    }

    /// Sends one Ethernet frame on adapter `id`; false if it was not
    /// taken (gone, or every transfer slot in flight).
    pub fn net_send(id: u32, frame: &[u8]) -> bool {
        with(id, |x| x.net_send_on(Some(id), frame)).unwrap_or(false)
    }

    /// The next frame adapter `id` received, copied into `out`; its
    /// length.
    pub fn net_receive(id: u32, out: &mut [u8]) -> Option<usize> {
        with(id, |x| x.net_receive_on(Some(id), out)).flatten()
    }

    /// Logs each adapter's link at the end of a run (with the stack's
    /// counters): what its notifications said, and how many there were.
    pub fn log_net_stats() {
        for usb in &USB {
            for nth in 0.. {
                let Some((port, connections, link, notify, used)) =
                    usb.lock().as_ref().and_then(|c| c.xhci.net_link_summary(nth))
                else {
                    break;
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
    }

    /// Bumped each time a serial adapter comes or goes: `nt::serial`
    /// looks at `serial_ports` again when it changes.
    pub fn serial_generation() -> u32 {
        SERIAL_GENERATION.load(Ordering::Acquire)
    }

    /// The serial adapters in use on every controller
    /// (`Xhci::serial_ports`).
    pub fn serial_ports(out: &mut [serial::Info]) -> usize {
        let mut n = 0;
        for usb in &USB {
            let Some(rest) = out.get_mut(n..) else { break };
            n += usb.lock().as_ref().map_or(0, |c| c.xhci.serial_ports(rest));
        }
        n
    }

    /// What serial adapter `id` received (`Xhci::serial_receive`).
    pub fn serial_receive(id: u32, out: &mut [u8]) -> Result<serial::Received, serial::Failure> {
        with(id, |x| x.serial_receive(id, out)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// Sends what fits on serial adapter `id` (`Xhci::serial_send`).
    pub fn serial_send(id: u32, data: &[u8]) -> Result<usize, serial::Failure> {
        with(id, |x| x.serial_send(id, data)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// Whether serial adapter `id` has taken all it was sent.
    pub fn serial_tx_idle(id: u32) -> Result<bool, serial::Failure> {
        with(id, |x| x.serial_tx_idle(id)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// Sets serial adapter `id`'s line (`Xhci::serial_line`).
    pub fn serial_line(id: u32, line: &serial::Line) -> Result<(), serial::Failure> {
        with(id, |x| x.serial_line(id, line)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// Sets serial adapter `id`'s DTR and RTS.
    pub fn serial_modem(id: u32, dtr: bool, rts: bool) -> Result<(), serial::Failure> {
        with(id, |x| x.serial_modem(id, dtr, rts)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// Purges serial adapter `id` (`Xhci::serial_purge`).
    pub fn serial_purge(id: u32, rx: bool, tx: bool) -> Result<(), serial::Failure> {
        with(id, |x| x.serial_purge(id, rx, tx)).unwrap_or(Err(serial::Failure::Gone))
    }

    /// The touch screens in use and the most contacts any follows
    /// (`input::touch_screens`).
    pub fn touch_screens() -> (u32, u32) {
        USB.iter().fold((0, 0), |acc, usb| {
            let (n, max) = usb.lock().as_ref().map_or((0, 0), |c| c.xhci.touch_screens());
            (acc.0 + n, acc.1.max(max))
        })
    }

    /// The counters, summed over the controllers, and the events no one
    /// asked for.
    pub fn stats() -> Option<(Stats, u64)> {
        let mut out: Option<(Stats, u64)> = None;
        for usb in &USB {
            let guard = usb.lock();
            let Some(c) = guard.as_ref() else { continue };
            let (s, strays) = out.get_or_insert((Stats::default(), 0));
            let t = c.xhci.stats;
            s.reports += t.reports;
            s.errors += t.errors;
            s.attached += t.attached;
            s.detached += t.detached;
            s.failed += t.failed;
            *strays += c.xhci.strays();
        }
        out
    }
}
