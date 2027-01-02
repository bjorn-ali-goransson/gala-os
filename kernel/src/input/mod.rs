//! Mouse input for the desktop: a kernel thread polls the PS/2 controller
//! (`arch::ps2`) every few milliseconds, assembles the mouse's 3-byte
//! packets and hands the movement and buttons to `nt::desktop`, and turns
//! the keyboard's scan codes (set 1: the controller translates) into
//! Windows virtual keys for it, all to the desktop the console shows
//! (a console switch moves them). Started when the desktop takes the
//! screen, or when the console session's desktop goes live without one
//! (`presenter=`: a headless desktop still takes the local input).
//!
//! A USB keyboard and mouse (`crate::usb`, an xHCI controller's HID
//! devices) and virtio-input devices are read in the same loop, their
//! keys turned into the same set 1 scan codes and virtual keys. Tablets
//! (absolute pointers: QEMU's `usb-tablet`, `virtio-tablet-pci`) put the
//! pointer where they say; touch screens (a USB HID digitizer,
//! `usb::touch`; QEMU's `virtio-multitouch-pci`) hand each contact's
//! down, moves and lift to the desktop (`nt::desktop::touch_event`),
//! which makes them WM_POINTER messages and its primary contact the
//! pointer (ARCHITECTURE "Touch").
//!
//! The PS/2 keyboard and mouse are found separately (`ps2::Devices`) and
//! each is reported, because a machine may have one, the other, both or
//! neither: this thread polls for as long as either answered. Nothing
//! else rides on it -- the desktop's clock is its own thread
//! (`nt::desktop::start_clock`), so a machine with no PS/2 mouse still
//! has a taskbar whose minute changes.

mod virtio;

use crate::arch::ps2;
use crate::mm::heap::TryVec;
use crate::sched;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

static STARTED: AtomicBool = AtomicBool::new(false);

/// The virtio-input devices found at boot (`discover`), handed to the
/// input thread when it starts. Found at boot rather than by the thread,
/// which starts only when the desktop first takes the screen: a program
/// asking for the touch screens (SM_DIGITIZER, GetPointerDevices) before
/// that must already see them, as on Windows a device present at boot
/// is there for the first program.
static DISCOVERED: crate::sync::IrqMutex<Option<Vec<(virtio::VirtioInput, Decoder)>>> =
    crate::sync::IrqMutex::named("input.discovered", None);

/// Finds the virtio-input devices (keyboards, mice, tablets, touch
/// screens) at boot, before any program runs.
pub fn discover() {
    let devices = virtio_setup();
    *DISCOVERED.lock() = Some(devices);
}

/// Starts the input thread (once; later calls do nothing).
pub fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if sched::spawn("input", input_thread, 0).is_err() {
        crate::warn!("input: cannot start the input thread");
    }
}

/// Mouse packets and wheel notches (signed sum) the kernel received, keys
/// pressed: the `input:` line at exit says whether input a test sent
/// (QEMU's monitor) reached the kernel, when a screen check finds the
/// screen behind (a wheel notch missing: console_window's step 5).
static PACKETS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static WHEEL_EVENTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static WHEEL_NOTCHES: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
static KEYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Mouse button presses (a packet with a button down that the packet
/// before had up).
static PRESSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Touch contacts that went down, moved and lifted, and tablet reports:
/// the `input:` line at exit.
static TOUCH_DOWNS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TOUCH_MOVES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TOUCH_UPS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ABSOLUTE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The contacts a virtio-input touch screen follows at once (its
/// slots; 0 with none): `touch_screens`.
static VIRTIO_TOUCH: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The touch screens attached (virtio-input and USB) and the most
/// contacts any of them follows at once: GetSystemMetrics'
/// SM_DIGITIZER and SM_MAXIMUMTOUCHES, GetPointerDevices.
pub fn touch_screens() -> (u32, u32) {
    let virtio = VIRTIO_TOUCH.load(core::sync::atomic::Ordering::Acquire);
    let (n, max) = crate::usb::touch_screens();
    (n + u32::from(virtio > 0), max.max(virtio))
}
/// The bytes the input thread has read from the controller: the
/// keyboard's, then the mouse's. Its address is on the serial log
/// (`input: bytes read at`): xtask's screen checks read it with QEMU's
/// monitor and send their next input only once the guest has read all
/// they sent, because QEMU's PS/2 queues hold 16 bytes and what does not
/// fit is lost (a key dropped, a press merged with its release:
/// WORKFLOW "Screen checks").
#[repr(C)]
struct BytesRead {
    keyboard: core::sync::atomic::AtomicU64,
    mouse: core::sync::atomic::AtomicU64,
}

static BYTES_READ: BytesRead = BytesRead {
    keyboard: core::sync::atomic::AtomicU64::new(0),
    mouse: core::sync::atomic::AtomicU64::new(0),
};

/// The events the input thread has read from virtio-input devices: the
/// keyboards', then the mice's (every event, SYN_REPORT included). Its
/// address is on the serial log (`input: virtio events read at`): xtask
/// paces a screen check's input on it as on `BYTES_READ`.
static EVENTS_READ: BytesRead = BytesRead {
    keyboard: core::sync::atomic::AtomicU64::new(0),
    mouse: core::sync::atomic::AtomicU64::new(0),
};

/// The HID reports the input thread has read from USB devices: the
/// keyboards', then the mice's. Its address is on the serial log
/// (`input: usb reports read at`): xtask paces a screen check's input on
/// it as on `BYTES_READ`.
static USB_REPORTS_READ: BytesRead = BytesRead {
    keyboard: core::sync::atomic::AtomicU64::new(0),
    mouse: core::sync::atomic::AtomicU64::new(0),
};

/// The `input:` line (at the end of a run).
pub fn log_stats() {
    use core::sync::atomic::Ordering::Relaxed;
    let packets = PACKETS.load(Relaxed);
    let keys = KEYS.load(Relaxed);
    let presses = PRESSES.load(Relaxed);
    let (downs, moves, ups) =
        (TOUCH_DOWNS.load(Relaxed), TOUCH_MOVES.load(Relaxed), TOUCH_UPS.load(Relaxed));
    if downs + ups > 0 || ABSOLUTE.load(Relaxed) > 0 {
        crate::info!(
            "input: {downs} touch contacts down, {moves} moves, {ups} lifted; {} absolute pointer reports",
            ABSOLUTE.load(Relaxed)
        );
    }
    if packets == 0 && keys == 0 {
        return;
    }
    crate::info!(
        "input: {packets} mouse packets ({presses} button presses), {} with the wheel ({} notches away from the user), {keys} key presses",
        WHEEL_EVENTS.load(Relaxed),
        WHEEL_NOTCHES.load(Relaxed)
    );
}

/// The PS/2 controller, set up, with its mouse packets' size; None when
/// the machine has none or nothing on it answered (each case logged).
fn ps2_setup() -> Option<(ps2::I8042, usize)> {
    let Some(mut controller) = ps2::claim() else {
        crate::info!("input: no PS/2 controller on this machine");
        return None;
    };
    // Which devices are on the controller is the machine's own business,
    // and a machine with none at all is a machine whose input this kernel
    // cannot read: each case says so, because the alternative is a desktop
    // that silently ignores the keyboard.
    let Some(found) = controller.enable() else {
        crate::warn!(
            "input: the PS/2 controller (ports 0x60 and 0x64) never answered: no local keyboard or mouse (a machine whose keyboard and mouse are USB reads them through the xHCI controller: the `usb:` lines)"
        );
        return None;
    };
    if found.keyboard {
        crate::info!("input: PS/2 keyboard scanning (set 1, the controller translating)");
    } else {
        crate::warn!(
            "input: no PS/2 keyboard: nothing on the controller's first port acknowledged 0xf4 (enable scanning), so its keys will not reach the desktop (a USB keyboard's would: the `usb:` lines)"
        );
    }
    if found.mouse {
        crate::info!("input: PS/2 mouse reporting (wheel: {})", found.wheel);
    } else {
        crate::warn!(
            "input: no PS/2 mouse: nothing on the controller's auxiliary port acknowledged 0xf6/0xf4 (defaults, enable reporting), so it will not move the pointer (a USB mouse would: the `usb:` lines)"
        );
    }
    if !found.keyboard && !found.mouse {
        crate::warn!("input: no PS/2 device answered");
        return None;
    }
    crate::info!(
        "input: bytes read at {:#x} (physical {:#x}; keyboard, mouse: two u64), mouse packets of {} bytes",
        core::ptr::addr_of!(BYTES_READ) as usize,
        physical(core::ptr::addr_of!(BYTES_READ) as usize),
        if found.wheel { 4 } else { 3 }
    );
    Some((controller, if found.wheel { 4 } else { 3 }))
}

/// The virtio-input devices this thread drives (keyboards and mice), each
/// logged; the others are named as not driven.
fn virtio_setup() -> Vec<(virtio::VirtioInput, Decoder)> {
    let mut driven = Vec::new();
    for d in virtio::VirtioInput::probe_all() {
        let decoder = match d.kind {
            virtio::Kind::Keyboard => Decoder::Keyboard,
            virtio::Kind::Mouse => Decoder::Mouse(Report::default()),
            virtio::Kind::Tablet | virtio::Kind::Touch if d.x.1 <= d.x.0 || d.y.1 <= d.y.0 => {
                crate::warn!(
                    "input: virtio-input {:?} '{}' at {}: its X extent {:?} or Y extent {:?} is empty: not driven",
                    d.kind,
                    d.name(),
                    d.at,
                    d.x,
                    d.y
                );
                continue;
            }
            virtio::Kind::Tablet => Decoder::Tablet(Tablet { x: d.x, y: d.y, ..Tablet::default() }),
            virtio::Kind::Touch => {
                let Ok(t) = crate::mm::heap::try_box(MultiTouch::new(d.x, d.y)) else {
                    crate::warn!(
                        "input: no memory to drive the virtio-input touch screen '{}'",
                        d.name()
                    );
                    continue;
                };
                let slots = d.slots.min(crate::usb::touch::MAX_CONTACTS);
                VIRTIO_TOUCH.store(slots as u32, core::sync::atomic::Ordering::Release);
                Decoder::Touch(t)
            }
            virtio::Kind::Other => {
                crate::warn!(
                    "input: virtio-input '{}' at {} is none of a keyboard, mouse, tablet or touch screen: not driven",
                    d.name(),
                    d.at
                );
                continue;
            }
        };
        match d.kind {
            virtio::Kind::Touch => crate::info!(
                "input: virtio-input Touch '{}' at {}: a touch screen of {} slots (the first {} followed), X {}..{}, Y {}..{}",
                d.name(),
                d.at,
                d.slots,
                d.slots.min(crate::usb::touch::MAX_CONTACTS),
                d.x.0,
                d.x.1,
                d.y.0,
                d.y.1
            ),
            virtio::Kind::Tablet => crate::info!(
                "input: virtio-input Tablet '{}' at {}: an absolute pointer, X {}..{}, Y {}..{}",
                d.name(),
                d.at,
                d.x.0,
                d.x.1,
                d.y.0,
                d.y.1
            ),
            kind => crate::info!("input: virtio-input {kind:?} '{}' at {}", d.name(), d.at),
        }
        if driven.try_push((d, decoder)).is_err() {
            crate::warn!("input: no memory to drive a virtio-input device");
        }
    }
    driven
}

/// The physical address of `at`, a static in the kernel image (loaded
/// physically contiguous at the base Limine, or the handover record,
/// gave): what xtask reads the counters at. It reads them with the
/// monitor's `pmemsave`, which needs no vCPU: `x` and `xp` synchronize
/// CPU 0's state first (`run_on_cpu`), and that deadlocks QEMU while CPU
/// 0 is in a virtio-gpu reset, which waits on the main loop the monitor
/// runs in (WORKFLOW "Screen checks"). 0 without the load address.
fn physical(at: usize) -> u64 {
    crate::boot::early_addresses()
        .map_or(0, |(_, k)| (at as u64).wrapping_sub(k.virtual_base).wrapping_add(k.physical_base))
}

fn input_thread(_: usize) {
    let mut ps2 = ps2_setup();
    let mut devices = DISCOVERED.lock().take().unwrap_or_else(virtio_setup);
    // Said by this thread, once it reads them, and after the PS/2 line:
    // xtask paces a screen check's input on the last counters line.
    if !devices.is_empty() {
        crate::info!(
            "input: virtio events read at {:#x} (physical {:#x}; keyboard, mouse: two u64)",
            core::ptr::addr_of!(EVENTS_READ) as usize,
            physical(core::ptr::addr_of!(EVENTS_READ) as usize)
        );
    }
    let usb = crate::usb::present();
    if usb {
        crate::info!(
            "input: usb reports read at {:#x} (physical {:#x}; keyboard, mouse: two u64)",
            core::ptr::addr_of!(USB_REPORTS_READ) as usize,
            physical(core::ptr::addr_of!(USB_REPORTS_READ) as usize)
        );
    }
    if ps2.is_none() && devices.is_empty() && !usb {
        crate::warn!(
            "input: no PS/2 device, no virtio-input keyboard or mouse and no USB one: nothing to read, the input thread stops"
        );
        return;
    }
    let mut packet = Packet { size: ps2.as_ref().map_or(3, |p| p.1), ..Packet::default() };
    let mut keys = Keys::default();
    let mut mouse = Coalescer::default();
    let mut held = 0u8;
    loop {
        // Moves with the buttons held are summed (one redraw per poll);
        // a press or release is delivered where it happened.
        let mut deliver = |dx, dy, b| deliver(dx, dy, b);
        while let Some((byte, aux)) = ps2.as_mut().and_then(|p| p.0.poll()) {
            let read = if aux { &BYTES_READ.mouse } else { &BYTES_READ.keyboard };
            read.fetch_add(1, core::sync::atomic::Ordering::Release);
            if !aux {
                if let Some((vk, scan, extended, down)) = keys.push(byte) {
                    key(vk, scan, extended, down, &mut mouse, &mut deliver);
                }
                continue;
            }
            let Some((dx, dy, buttons, dz)) = packet.push(byte) else { continue };
            pointer(dx, dy, buttons, dz, &mut held, &mut mouse, &mut deliver);
        }
        for (d, decoder) in &mut devices {
            let keyboard = matches!(decoder, Decoder::Keyboard);
            d.poll(|e| {
                let read = if keyboard { &EVENTS_READ.keyboard } else { &EVENTS_READ.mouse };
                read.fetch_add(1, core::sync::atomic::Ordering::Release);
                match decoder {
                    Decoder::Keyboard => {
                        if let Some((vk, scan, extended, down)) = virtio_key(e) {
                            key(vk, scan, extended, down, &mut mouse, &mut deliver);
                        }
                    }
                    Decoder::Mouse(report) => {
                        if let Some((dx, dy, buttons, dz)) = report.push(e) {
                            pointer(dx, dy, buttons, dz, &mut held, &mut mouse, &mut deliver);
                        }
                    }
                    Decoder::Tablet(t) => {
                        if let Some(e) = t.push(e) {
                            positioned(e, &mut held, &mut mouse, &mut deliver);
                        }
                    }
                    Decoder::Touch(t) => {
                        t.push(e, |e| positioned(e, &mut held, &mut mouse, &mut deliver))
                    }
                }
            });
        }
        if usb {
            let (k, m) = crate::usb::poll(|e| match e {
                crate::usb::hid::Event::Key { usage, down } => {
                    if let Some((scan, extended)) = crate::usb::hid::scan_code(usage) {
                        let vk = crate::scancode::vk_of(scan, extended);
                        if vk != 0 {
                            key(vk, scan, extended, down, &mut mouse, &mut deliver);
                        }
                    }
                }
                crate::usb::hid::Event::Pointer { dx, dy, buttons, dz } => pointer(
                    dx.into(),
                    dy.into(),
                    buttons,
                    dz.into(),
                    &mut held,
                    &mut mouse,
                    &mut deliver,
                ),
                e => positioned(e, &mut held, &mut mouse, &mut deliver),
            });
            USB_REPORTS_READ.keyboard.fetch_add(k, core::sync::atomic::Ordering::Release);
            USB_REPORTS_READ.mouse.fetch_add(m, core::sync::atomic::Ordering::Release);
        }
        mouse.flush(&mut deliver);
        sched::sleep_ms(5);
    }
}

/// A key event to the desktop (the pointer's moves before it first).
fn key(
    vk: u8,
    scan: u8,
    extended: bool,
    down: bool,
    mouse: &mut Coalescer,
    deliver: &mut impl FnMut(i64, i64, u8),
) {
    if down {
        KEYS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        crate::nt::power::first_input("a key");
    }
    mouse.flush(deliver);
    if let Some((session, program)) = crate::nt::desktop::key_event(vk, scan, extended, down) {
        crate::nt::action::start_from_menu(session, program);
    }
}

/// A mouse report (a PS/2 packet, a virtio-input report) to the desktop.
fn pointer(
    dx: i64,
    dy: i64,
    buttons: u8,
    dz: i64,
    held: &mut u8,
    mouse: &mut Coalescer,
    deliver: &mut impl FnMut(i64, i64, u8),
) {
    PACKETS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if buttons & !*held != 0 {
        PRESSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    crate::nt::power::first_input("the mouse");
    *held = buttons;
    if dz != 0 {
        WHEEL_EVENTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        WHEEL_NOTCHES.fetch_add(dz, core::sync::atomic::Ordering::Relaxed);
        mouse.flush(deliver);
        crate::nt::desktop::wheel_event(dz);
    }
    mouse.packet(dx, dy, buttons, deliver);
}

/// A tablet's position or a touch contact (`hid::Event::Absolute`,
/// `Touch`) to the desktop, the mouse's moves before it first.
fn positioned(
    e: crate::usb::hid::Event,
    held: &mut u8,
    mouse: &mut Coalescer,
    deliver: &mut impl FnMut(i64, i64, u8),
) {
    use crate::usb::hid::{Event, Phase};
    use core::sync::atomic::Ordering::Relaxed;
    mouse.flush(deliver);
    let launch = match e {
        Event::Absolute { x, y, buttons, dz } => {
            crate::nt::power::first_input("a tablet");
            ABSOLUTE.fetch_add(1, Relaxed);
            PACKETS.fetch_add(1, Relaxed);
            if buttons & !*held != 0 {
                PRESSES.fetch_add(1, Relaxed);
            }
            *held = buttons;
            if dz != 0 {
                WHEEL_EVENTS.fetch_add(1, Relaxed);
                WHEEL_NOTCHES.fetch_add(i64::from(dz), Relaxed);
                crate::nt::desktop::wheel_event(i64::from(dz));
            }
            crate::nt::desktop::pointer_abs(x, y, buttons)
        }
        Event::Touch { id, x, y, phase } => {
            match phase {
                Phase::Down => TOUCH_DOWNS.fetch_add(1, Relaxed),
                Phase::Move => TOUCH_MOVES.fetch_add(1, Relaxed),
                Phase::Up => TOUCH_UPS.fetch_add(1, Relaxed),
            };
            crate::nt::desktop::touch_event(id, x, y, phase)
        }
        Event::Key { .. } | Event::Pointer { .. } => None,
    };
    if let Some((session, program)) = launch {
        crate::nt::action::start_from_menu(session, program);
    }
}

/// How a virtio-input device's events are read.
enum Decoder {
    Keyboard,
    Mouse(Report),
    Tablet(Tablet),
    Touch(alloc::boxed::Box<MultiTouch>),
}

/// A virtio-input tablet's events gathered into positions: ABS_X, ABS_Y,
/// the buttons and the wheel until SYN_REPORT ends a report.
#[derive(Default)]
struct Tablet {
    x: (i32, i32),
    y: (i32, i32),
    at: (i32, i32),
    buttons: u8,
    dz: i32,
    pending: bool,
}

impl Tablet {
    fn push(&mut self, e: virtio::Event) -> Option<crate::usb::hid::Event> {
        use crate::usb::hid::{Event, normalize};
        match (e.kind, e.code) {
            (virtio::EV_ABS, virtio::ABS_X) => self.at.0 = e.value,
            (virtio::EV_ABS, virtio::ABS_Y) => self.at.1 = e.value,
            (virtio::EV_REL, virtio::REL_WHEEL) => self.dz += e.value,
            (virtio::EV_KEY, code) => {
                let bit = match code {
                    virtio::BTN_LEFT => 1,
                    virtio::BTN_RIGHT => 2,
                    virtio::BTN_MIDDLE => 4,
                    _ => return None,
                };
                if e.value != 0 {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
            }
            (virtio::EV_SYN, virtio::SYN_REPORT) => {
                if !core::mem::take(&mut self.pending) {
                    return None;
                }
                return Some(Event::Absolute {
                    x: normalize(self.at.0, self.x),
                    y: normalize(self.at.1, self.y),
                    buttons: self.buttons,
                    dz: core::mem::take(&mut self.dz),
                });
            }
            _ => return None,
        }
        self.pending = true;
        None
    }
}

/// A virtio-input touch screen's slots (evdev's multi-touch protocol B):
/// ABS_MT_SLOT picks a slot, ABS_MT_TRACKING_ID gives it a contact (-1:
/// lifted), the positions move it; each SYN_REPORT is a frame of the
/// slots holding contacts, which `usb::touch::Tracker` turns into downs,
/// moves and lifts as a USB touch screen's frames.
struct MultiTouch {
    x: (i32, i32),
    y: (i32, i32),
    slot: usize,
    /// Each slot's tracking ID (-1 none) and position.
    slots: [(i32, i32, i32); crate::usb::touch::MAX_CONTACTS],
    tracker: crate::usb::touch::Tracker,
    pending: bool,
}

impl MultiTouch {
    fn new(x: (i32, i32), y: (i32, i32)) -> Self {
        Self {
            x,
            y,
            slot: 0,
            slots: [(-1, 0, 0); crate::usb::touch::MAX_CONTACTS],
            tracker: crate::usb::touch::Tracker::default(),
            pending: false,
        }
    }

    fn push(&mut self, e: virtio::Event, f: impl FnMut(crate::usb::hid::Event)) {
        use crate::usb::touch::{Contact, MAX_CONTACTS};
        let n = MAX_CONTACTS;
        match (e.kind, e.code) {
            // A slot past those followed: its events go nowhere.
            (virtio::EV_ABS, virtio::ABS_MT_SLOT) => self.slot = e.value.max(0) as usize,
            (virtio::EV_ABS, virtio::ABS_MT_TRACKING_ID) if self.slot < n => {
                self.slots[self.slot].0 = e.value
            }
            (virtio::EV_ABS, virtio::ABS_MT_POSITION_X) if self.slot < n => {
                self.slots[self.slot].1 = e.value
            }
            (virtio::EV_ABS, virtio::ABS_MT_POSITION_Y) if self.slot < n => {
                self.slots[self.slot].2 = e.value
            }
            (virtio::EV_SYN, virtio::SYN_REPORT) => {
                if !core::mem::take(&mut self.pending) {
                    return;
                }
                let mut frame = [Contact::default(); MAX_CONTACTS];
                let mut k = 0;
                for &(id, x, y) in self.slots.iter().filter(|s| s.0 >= 0) {
                    frame[k] = Contact {
                        id: id as u32,
                        tip: true,
                        x: crate::usb::hid::normalize(x, self.x),
                        y: crate::usb::hid::normalize(y, self.y),
                    };
                    k += 1;
                }
                self.tracker.frame(&frame[..k], f);
                return;
            }
            _ => return,
        }
        self.pending = true;
    }
}

/// A virtio-input keyboard's event as (virtual key, set 1 scan code,
/// extended, down): its evdev code through the set 1 code it stands for
/// (an autorepeat, value 2, is another press, as PS/2's typematic make).
fn virtio_key(e: virtio::Event) -> Option<(u8, u8, bool, bool)> {
    if e.kind != virtio::EV_KEY {
        return None;
    }
    let (scan, extended) = crate::wayland::input::scan_code(u32::from(e.code))?;
    let vk = crate::scancode::vk_of(scan, extended);
    (vk != 0).then_some((vk, scan, extended, e.value != 0))
}

/// A virtio-input mouse's events gathered into reports: relative moves,
/// the wheel and the buttons, until SYN_REPORT ends one.
#[derive(Default)]
struct Report {
    dx: i64,
    dy: i64,
    dz: i64,
    buttons: u8,
    /// Whether anything changed since the last report.
    pending: bool,
}

impl Report {
    /// An event; a whole report gives (dx, dy screen-down, buttons, wheel
    /// notches away from the user), as `Packet::push`.
    fn push(&mut self, e: virtio::Event) -> Option<(i64, i64, u8, i64)> {
        let value = i64::from(e.value);
        match (e.kind, e.code) {
            (virtio::EV_REL, virtio::REL_X) => self.dx += value,
            (virtio::EV_REL, virtio::REL_Y) => self.dy += value,
            (virtio::EV_REL, virtio::REL_WHEEL) => self.dz += value,
            (virtio::EV_KEY, code) => {
                let bit = match code {
                    virtio::BTN_LEFT => 1,
                    virtio::BTN_RIGHT => 2,
                    virtio::BTN_MIDDLE => 4,
                    _ => return None,
                };
                if e.value != 0 {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
            }
            (virtio::EV_SYN, virtio::SYN_REPORT) => {
                if !core::mem::take(&mut self.pending) {
                    return None;
                }
                let r = (self.dx, self.dy, self.buttons, self.dz);
                (self.dx, self.dy, self.dz) = (0, 0, 0);
                return Some(r);
            }
            _ => return None,
        }
        self.pending = true;
        None
    }
}

/// Hands mouse input to the desktop; starts what its start menu chose.
fn deliver(dx: i64, dy: i64, buttons: u8) {
    if let Some((session, program)) = crate::nt::desktop::pointer_event(dx, dy, buttons) {
        crate::nt::action::start_from_menu(session, program);
    }
}

/// Mouse packets turned into the desktop's pointer events while the input
/// thread catches up with what queued: moves with the buttons held are
/// summed (one event, one redraw); a packet that changes the buttons is
/// delivered at once with its own move, after the moves before it. A
/// later move is never folded into a press or release: a release taken
/// late would otherwise land where the pointer went next (a drag ending
/// there, a click missing its target). Nor are moves that turn back on
/// an axis: the pointer stops at the screen's edges, so what the first
/// went past an edge must not be taken off the second.
#[derive(Default)]
struct Coalescer {
    /// The buttons as last delivered.
    held: u8,
    /// Moves not delivered yet, with `held`.
    moves: Option<(i64, i64)>,
}

impl Coalescer {
    fn packet(&mut self, dx: i64, dy: i64, buttons: u8, out: &mut impl FnMut(i64, i64, u8)) {
        if buttons == self.held {
            let (x, y) = self.moves.unwrap_or((0, 0));
            if x * dx < 0 || y * dy < 0 {
                self.flush(out);
                self.moves = Some((dx, dy));
                return;
            }
            self.moves = Some((x + dx, y + dy));
        } else {
            self.flush(out);
            out(dx, dy, buttons);
            self.held = buttons;
        }
    }

    /// Delivers the summed moves, if any.
    fn flush(&mut self, out: &mut impl FnMut(i64, i64, u8)) {
        if let Some((x, y)) = self.moves.take() {
            out(x, y, self.held);
        }
    }
}

/// A PS/2 mouse packet being assembled: flags (bit 3 always set; bits
/// 0-2 buttons; bits 4, 5 the signs of x and y; bits 6, 7 overflow), then
/// x and y (y up), and with the wheel on a fourth byte: its movement
/// (signed, positive towards the user).
#[derive(Default)]
struct Packet {
    bytes: [u8; 4],
    len: usize,
    /// 3, or 4 with the wheel.
    size: usize,
}

impl Packet {
    /// Adds a byte; a whole packet gives (dx, dy screen-down, buttons,
    /// wheel notches: positive away from the user, as WM_MOUSEWHEEL).
    fn push(&mut self, byte: u8) -> Option<(i64, i64, u8, i64)> {
        if self.len == 0 && byte & 0x08 == 0 {
            return None; // out of step: wait for a flags byte
        }
        self.bytes[self.len] = byte;
        self.len += 1;
        if self.len < self.size.max(3) {
            return None;
        }
        self.len = 0;
        let [flags, x, y, z] = self.bytes;
        // The low four bits, signed (IntelliMouse).
        let dz = if self.size == 4 { -i64::from(((z << 4) as i8) >> 4) } else { 0 };
        if flags & 0xc0 != 0 {
            return None; // overflowed
        }
        let dx = i64::from(x) - if flags & 0x10 != 0 { 256 } else { 0 };
        let dy = i64::from(y) - if flags & 0x20 != 0 { 256 } else { 0 };
        Some((dx, -dy, flags & 7, dz))
    }
}

/// Keyboard bytes being decoded (set 1: a byte per key, bit 7 set on
/// release, E0 before the extended keys).
#[derive(Default)]
struct Keys {
    extended: bool,
}

impl Keys {
    /// A byte; a whole key event gives (virtual key, scan code, extended,
    /// down).
    fn push(&mut self, byte: u8) -> Option<(u8, u8, bool, bool)> {
        if byte == 0xe0 {
            self.extended = true;
            return None;
        }
        if byte == 0xe1 || byte == 0xfa || byte == 0xfe {
            return None; // Pause's prefix, acknowledgements
        }
        let extended = core::mem::take(&mut self.extended);
        let (code, down) = (byte & 0x7f, byte & 0x80 == 0);
        let vk = crate::scancode::vk_of(code, extended);
        (vk != 0).then_some((vk, code, extended, down))
    }
}

#[cfg(test)]
mod tests {
    use super::virtio::{self, Event};
    use super::{Coalescer, Keys, MultiTouch, Packet, Report, Tablet, virtio_key};
    use crate::usb::hid::{Event as Hid, Phase};

    fn ev(kind: u16, code: u16, value: i32) -> Event {
        Event { kind, code, value }
    }

    #[test]
    fn virtio_mouse_events_become_reports_at_syn() {
        let mut r = Report::default();
        // A move: x, y, then the report (y as the screen goes: down).
        assert_eq!(r.push(ev(virtio::EV_REL, virtio::REL_X, 5)), None);
        assert_eq!(r.push(ev(virtio::EV_REL, virtio::REL_Y, -3)), None);
        assert_eq!(r.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), Some((5, -3, 0, 0)));
        // A press, then its release: the buttons as each report ends.
        assert_eq!(r.push(ev(virtio::EV_KEY, virtio::BTN_LEFT, 1)), None);
        assert_eq!(r.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), Some((0, 0, 1, 0)));
        assert_eq!(r.push(ev(virtio::EV_KEY, virtio::BTN_RIGHT, 1)), None);
        assert_eq!(r.push(ev(virtio::EV_KEY, virtio::BTN_LEFT, 0)), None);
        assert_eq!(r.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), Some((0, 0, 2, 0)));
        // The wheel; an empty report is none.
        assert_eq!(r.push(ev(virtio::EV_REL, virtio::REL_WHEEL, 1)), None);
        assert_eq!(r.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), Some((0, 0, 2, 1)));
        assert_eq!(r.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), None);
    }

    #[test]
    fn a_virtio_tablet_reports_positions() {
        let mut t = Tablet { x: (0, 0x7fff), y: (0, 0x7fff), ..Tablet::default() };
        assert_eq!(t.push(ev(virtio::EV_ABS, virtio::ABS_X, 0x7fff)), None);
        assert_eq!(t.push(ev(virtio::EV_ABS, virtio::ABS_Y, 0)), None);
        assert_eq!(t.push(ev(virtio::EV_KEY, virtio::BTN_LEFT, 1)), None);
        assert_eq!(
            t.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)),
            Some(Hid::Absolute { x: 65535, y: 0, buttons: 1, dz: 0 })
        );
        assert_eq!(t.push(ev(virtio::EV_SYN, virtio::SYN_REPORT, 0)), None);
    }

    #[test]
    fn virtio_multitouch_slots_become_contacts() {
        let mut t = MultiTouch::new((0, 0x7fff), (0, 0x7fff));
        let mut got = std::vec::Vec::new();
        let mut push = |t: &mut MultiTouch, kind, code, value| {
            t.push(ev(kind, code, value), |e| got.push(e));
        };
        // Slot 0 down at the top left, slot 1 at the bottom right, one
        // report; then slot 0 moves; then slot 0 lifts; then slot 1.
        for (code, value) in [
            (virtio::ABS_MT_SLOT, 0),
            (virtio::ABS_MT_TRACKING_ID, 100),
            (virtio::ABS_MT_POSITION_X, 0),
            (virtio::ABS_MT_POSITION_Y, 0),
            (virtio::ABS_MT_SLOT, 1),
            (virtio::ABS_MT_TRACKING_ID, 101),
            (virtio::ABS_MT_POSITION_X, 0x7fff),
            (virtio::ABS_MT_POSITION_Y, 0x7fff),
        ] {
            push(&mut t, virtio::EV_ABS, code, value);
        }
        push(&mut t, virtio::EV_SYN, virtio::SYN_REPORT, 0);
        push(&mut t, virtio::EV_ABS, virtio::ABS_MT_SLOT, 0);
        push(&mut t, virtio::EV_ABS, virtio::ABS_MT_POSITION_X, 0x7fff);
        push(&mut t, virtio::EV_SYN, virtio::SYN_REPORT, 0);
        push(&mut t, virtio::EV_ABS, virtio::ABS_MT_TRACKING_ID, -1);
        push(&mut t, virtio::EV_SYN, virtio::SYN_REPORT, 0);
        push(&mut t, virtio::EV_ABS, virtio::ABS_MT_SLOT, 1);
        push(&mut t, virtio::EV_ABS, virtio::ABS_MT_TRACKING_ID, -1);
        push(&mut t, virtio::EV_SYN, virtio::SYN_REPORT, 0);
        let touch = |id, x, y, phase| Hid::Touch { id, x, y, phase };
        assert_eq!(
            got,
            [
                touch(100, 0, 0, Phase::Down),
                touch(101, 65535, 65535, Phase::Down),
                touch(100, 65535, 0, Phase::Move),
                touch(100, 65535, 0, Phase::Up),
                touch(101, 65535, 65535, Phase::Up),
            ]
        );
    }

    #[test]
    fn virtio_keys_become_virtual_keys() {
        // KEY_H (35 = set 1 0x23) down, up; autorepeat is a press.
        assert_eq!(virtio_key(ev(virtio::EV_KEY, 35, 1)), Some((b'H', 0x23, false, true)));
        assert_eq!(virtio_key(ev(virtio::EV_KEY, 35, 0)), Some((b'H', 0x23, false, false)));
        assert_eq!(virtio_key(ev(virtio::EV_KEY, 35, 2)), Some((b'H', 0x23, false, true)));
        // KEY_UP (103): E0 48, VK_UP.
        assert_eq!(virtio_key(ev(virtio::EV_KEY, 103, 1)), Some((0x26, 0x48, true, true)));
        // Not a key event, or a button: none.
        assert_eq!(virtio_key(ev(virtio::EV_SYN, 0, 0)), None);
        assert_eq!(virtio_key(ev(virtio::EV_KEY, virtio::BTN_LEFT, 1)), None);
    }

    #[test]
    fn a_release_is_delivered_where_it_happened() {
        // chromium_window's drag as a late input thread found it queued:
        // a move with the button held, the release, then the next step's
        // moves (QEMU splits a long one).
        let mut m = Coalescer { held: 1, moves: None };
        let mut got = std::vec::Vec::new();
        let mut out = |dx, dy, b| got.push((dx, dy, b));
        m.packet(50, 50, 1, &mut out);
        m.packet(50, 50, 1, &mut out);
        m.packet(0, 0, 0, &mut out);
        m.packet(-255, 255, 0, &mut out);
        m.packet(-45, 126, 0, &mut out);
        m.packet(0, 0, 1, &mut out);
        m.flush(&mut out);
        // The drag's moves summed, the release at their end, the next moves
        // summed, the press where they end.
        assert_eq!(got, [(100, 100, 1), (0, 0, 0), (-300, 381, 0), (0, 0, 1)]);
    }

    #[test]
    fn a_move_past_an_edge_and_back_is_two() {
        // To the corner and out of it, read in one go: the pointer stops
        // at the edges, so each way counts from where the last one ended.
        let mut m = Coalescer::default();
        let mut at = (640i64, 400i64);
        let mut out =
            |dx: i64, dy: i64, _| at = ((at.0 + dx).clamp(0, 1279), (at.1 + dy).clamp(0, 799));
        for (dx, dy) in [(-255, -255), (-255, -255), (-255, -255), (300, 0), (0, 200), (5, -10)] {
            m.packet(dx, dy, 0, &mut out);
        }
        m.flush(&mut out);
        assert_eq!(at, (305, 190));
    }

    #[test]
    fn set_1_scan_codes_become_virtual_keys() {
        let mut k = Keys::default();
        assert_eq!(k.push(0x23), Some((b'H', 0x23, false, true)));
        assert_eq!(k.push(0xa3), Some((b'H', 0x23, false, false)));
        assert_eq!(k.push(0xe0), None);
        assert_eq!(k.push(0x48), Some((0x26, 0x48, true, true))); // Up
        assert_eq!(k.push(0x2a), Some((0x10, 0x2a, false, true))); // Shift
    }

    #[test]
    fn packets_decode_signed_movement_and_buttons() {
        let mut p = Packet::default();
        // Out of step: a byte without bit 3 is skipped.
        assert_eq!(p.push(0x00), None);
        assert_eq!(p.push(0x09), None);
        assert_eq!(p.push(5), None);
        assert_eq!(p.push(3), Some((5, -3, 1, 0)));
        // Negative x (sign bit 4), negative y (bit 5): left and down.
        assert_eq!(p.push(0x38), None);
        assert_eq!(p.push(0xff), None);
        assert_eq!(p.push(0xf0), Some((-1, 16, 0, 0)));
        // With the wheel: a fourth byte, signed in its low four bits
        // (positive towards the user: a negative WM_MOUSEWHEEL).
        let mut p = Packet { size: 4, ..Packet::default() };
        for b in [0x08, 0, 0] {
            assert_eq!(p.push(b), None);
        }
        assert_eq!(p.push(0x01), Some((0, 0, 0, -1)));
        for b in [0x08, 0, 0] {
            assert_eq!(p.push(b), None);
        }
        assert_eq!(p.push(0x0f), Some((0, 0, 0, 1)));
    }
}
