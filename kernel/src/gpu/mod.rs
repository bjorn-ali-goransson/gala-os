//! GPUs (ROADMAP AMD): the kernel side of amdgpu's user-space interface.
//!
//! gala's Linux personality speaks amdgpu's own UAPI (`uapi`) on a render
//! node, `/dev/dri/renderD128`, with the sysfs entries libdrm reads to
//! find it (`lx::drm`), so Ubuntu's unmodified libdrm and RADV run on it.
//! Windows programs reach the same opens through `\Device\Gpu0`
//! (GalaGpu, `nt::gpu`): DeviceIoControl with amdgpu's own argument
//! records, handles where Linux has fds; a winsys in Mesa speaks it
//! (ARCHITECTURE "The NT side: `\Device\Gpu0` and GalaGpu").
//!
//! The pieces:
//! - a **device** (`Device`): one GPU, with a **backend** (`Backend`)
//!   that answers what only the hardware knows (INFO, memory, rings) and
//!   runs submissions. `sim` is a gfx1201 with no card (system memory,
//!   submissions accepted and signalled, not executed); `amd` is the
//!   place of the real one, of which the host-testable pieces exist
//!   (`amd::*`) and nothing touches hardware yet;
//! - an **open** (`open::DrmFile`): one open of the render node, with its
//!   own handle tables (buffer objects, contexts, BO lists, sync
//!   objects) and its own GPU address space (`va::Vm`). A handle means
//!   something only to the open that made it; objects cross between
//!   opens (and processes) only as file descriptors: PRIME for buffers,
//!   a sync object's fd or a sync file for fences (SECURITY "GPU
//!   objects");
//! - **fences and sync objects** (`sync`), and SYNCOBJ_EVENTFD's
//!   registrations, which the device keeps and looks at after every
//!   change (`Device::watch`, `Notify`).
//!
//! Enabled by the command line: `amdgpu=sim` makes the sim device; with
//! no `amdgpu=` there is no GPU and no /dev/dri.
//!
//! Observability (OBSERVABILITY "GPU"): `gpu:` lines for the device's
//! creation, each open's first submissions and every refusal, and each
//! open's totals when it closes; a ledger row for an ioctl, INFO query
//! or CS chunk gala does not have; `gala gpu` (GalaTasks op 5, `report`)
//! for the device and every open's buffers and mappings.

/// The kernel's log (host unit tests have no serial port to write to).
macro_rules! log {
    ($($arg:tt)*) => {
        #[cfg(not(test))]
        crate::kprintln!($($arg)*);
        // The arguments are still used (and checked) in a host test.
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

pub mod amd;
pub mod handles;
pub mod open;
pub mod sim;
pub mod sync;
pub mod uapi;
pub mod va;

use crate::lx::errno::ENOMEM;
use crate::mm::heap::{KArc, TryVec};
use crate::nt::object::{KObject, ObjectBody, ObjectRef};
use crate::sync::IrqMutex;
use crate::unix::Waiters;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// The PCI identity the device's sysfs directory gives (libdrm reads
/// these to describe the device; RADV names the card from DEV_INFO).
#[derive(Clone, Copy, Debug)]
pub struct Pci {
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
    pub revision: u8,
    /// `domain:bus:device.function`.
    pub slot: &'static str,
}

/// What a device's hardware (or its simulation) answers.
pub trait Backend: Sync {
    /// Its name in logs and `gala gpu` ("sim").
    fn name(&self) -> &'static str;
    /// A description for `gala gpu` and the DRM version's desc.
    fn describe(&self) -> &'static str;
    fn pci(&self) -> Pci;
    /// An INFO answer that depends on the device only: written to `out`
    /// (zeroed, large enough for any answer), Some(the answer's size) or
    /// None for a query it does not answer.
    fn info(&self, q: &uapi::Info, out: &mut [u8]) -> Option<usize>;
    /// READ_MMR_REG: a register's value and whether it is known.
    fn register(&self, reg: u32, instance: u32) -> (u32, bool);
    /// MEMORY's heaps with `used` bytes of buffer objects in each
    /// (VRAM, visible VRAM, GTT).
    fn heaps(&self, used: [u64; 3]) -> [uapi::Heap; 3];
    /// The rings of IP type `ip` a submission may name (a bit each).
    fn rings(&self, ip: u32) -> u32;
    /// The GPU address space's page count.
    fn vm_pages(&self) -> u64;
    /// Memory for a buffer object of `size` bytes (page-rounded): a
    /// section the front end maps into processes.
    fn memory(&self, size: u64) -> Result<ObjectRef, u16>;
    /// Runs submission `job`; the sim signals its fence at once.
    fn submit(&self, job: &open::Job<'_>) -> Result<(), u16>;
}

/// The sim backend.
pub struct Sim;

impl Backend for Sim {
    fn name(&self) -> &'static str {
        "sim"
    }

    fn describe(&self) -> &'static str {
        "gala sim gfx1201 (Radeon RX 9070 XT, no card)"
    }

    fn pci(&self) -> Pci {
        Pci {
            vendor: 0x1002,
            device: sim::DEVICE_ID as u16,
            subsystem_vendor: 0x1002,
            subsystem_device: 0x0000,
            revision: sim::PCI_REVISION as u8,
            slot: "0000:03:00.0",
        }
    }

    fn info(&self, q: &uapi::Info, out: &mut [u8]) -> Option<usize> {
        sim::info(q, out)
    }

    fn register(&self, reg: u32, instance: u32) -> (u32, bool) {
        sim::register(reg, instance)
    }

    fn heaps(&self, used: [u64; 3]) -> [uapi::Heap; 3] {
        sim::memory(used)
    }

    fn rings(&self, ip: u32) -> u32 {
        match ip {
            uapi::AMDGPU_HW_IP_GFX => sim::GFX.available_rings,
            uapi::AMDGPU_HW_IP_COMPUTE => sim::COMPUTE.available_rings,
            _ => 0,
        }
    }

    fn vm_pages(&self) -> u64 {
        sim::VM_PAGES
    }

    fn memory(&self, size: u64) -> Result<ObjectRef, u16> {
        use crate::nt::{section, vad};
        let s = section::Section::new(size, vad::PAGE_EXECUTE_READWRITE, section::SEC_COMMIT)
            .map_err(|_| ENOMEM)?;
        KObject::new(ObjectBody::Section(s)).map_err(|_| ENOMEM)
    }

    fn submit(&self, job: &open::Job<'_>) -> Result<(), u16> {
        // Accepted, counted, not executed: the fence is signalled now.
        job.fence.signal();
        Ok(())
    }
}

/// What a SYNCOBJ_EVENTFD registration notifies: an eventfd on the
/// render node (its count goes up by one), an NT event on `\Device\Gpu0`
/// (set, as NtSetEvent sets it: ARCHITECTURE "The NT side").
pub enum Notify {
    EventFd(KArc<crate::lx::eventfd::EventFd>),
    Event(ObjectRef),
}

impl Notify {
    fn notify(&self) {
        match self {
            Notify::EventFd(e) => e.signal(),
            Notify::Event(o) => {
                crate::nt::wait::set_signal(o, 1);
            }
        }
    }
}

/// The most SYNCOBJ_EVENTFD registrations waiting on one device, and on
/// it for one process (ENOMEM past either: what an allocation the
/// kernel refuses gives; the list is bounded like every table).
pub const MAX_WATCHES: usize = 4096;
pub const MAX_WATCHES_PER_PROCESS: usize = 256;

/// Where buffer objects' mmap offsets start (DRM's
/// DRM_FILE_PAGE_OFFSET_START: above any 32-bit offset).
pub const MMAP_OFFSET_START: u64 = 1 << 32;

/// One GPU.
pub struct Device {
    pub backend: &'static dyn Backend,
    /// The render node's minor (128: renderD128).
    pub minor: u32,
    next_bo: AtomicU64,
    next_offset: AtomicU64,
    /// Buffer objects' bytes per heap (VRAM, visible VRAM, GTT).
    used: [AtomicU64; 3],
    /// Every live buffer object's mmap range, so an mmap of another
    /// open's object is told apart (EACCES) from one of no object
    /// (EINVAL).
    offsets: IrqMutex<Vec<(u64, u64)>>,
    /// Every open, for `gala gpu`.
    clients: IrqMutex<Vec<KArc<open::Client>>>,
    pub submissions: AtomicU64,
    /// Submissions whose IBs were on more than one ring (gangs).
    pub gangs: AtomicU64,
    /// SYNCOBJ_EVENTFD registrations waiting for their point, and how
    /// many have fired and been dropped unfired (their object gone).
    watches: IrqMutex<Vec<sync::Watch<Notify>>>,
    pub watches_fired: AtomicU64,
    pub watches_dropped: AtomicU64,
    /// Threads waiting for a fence or a sync object to change, and the
    /// count of changes (a waiter that saw one count and finds another
    /// after it joined does not sleep: `changed`).
    pub waiters: Waiters,
    /// The NT front end's waiters: an event each, set (and the list
    /// emptied) at the next change (`nt::gpu`'s waits).
    wakers: IrqMutex<Vec<ObjectRef>>,
    changes: AtomicU64,
}

impl Device {
    pub const fn new(backend: &'static dyn Backend, minor: u32) -> Device {
        Device {
            backend,
            minor,
            next_bo: AtomicU64::new(1),
            next_offset: AtomicU64::new(MMAP_OFFSET_START),
            used: [const { AtomicU64::new(0) }; 3],
            offsets: IrqMutex::new(Vec::new()),
            clients: IrqMutex::new(Vec::new()),
            submissions: AtomicU64::new(0),
            gangs: AtomicU64::new(0),
            watches: IrqMutex::new(Vec::new()),
            watches_fired: AtomicU64::new(0),
            watches_dropped: AtomicU64::new(0),
            waiters: Waiters::new(),
            wakers: IrqMutex::new(Vec::new()),
            changes: AtomicU64::new(0),
        }
    }

    /// A fence or a sync object changed: every waiter looks again, and
    /// every SYNCOBJ_EVENTFD registration (`sweep`).
    pub fn changed(&self) {
        self.sweep();
        self.changes.fetch_add(1, Ordering::AcqRel);
        self.waiters.wake_all();
        let wakers = core::mem::take(&mut *self.wakers.lock());
        for w in wakers.iter() {
            crate::nt::wait::set_signal(w, 1);
        }
    }

    /// SYNCOBJ_EVENTFD: notifies `target` once `point` of `obj` is
    /// signalled (`available`: has a fence), at once if it is now.
    pub fn watch(
        &self,
        obj: KArc<sync::Syncobj>,
        point: u64,
        available: bool,
        target: Notify,
        pid: u64,
    ) -> Result<(), u16> {
        {
            let mut list = self.watches.lock();
            let mine = list.iter().filter(|w| w.pid == pid).count();
            if list.len() >= MAX_WATCHES || mine >= MAX_WATCHES_PER_PROCESS {
                log!(
                    "gpu: pid {pid} SYNCOBJ_EVENTFD refused: {} registrations waiting ({mine} of its own; at most {MAX_WATCHES}, {MAX_WATCHES_PER_PROCESS} a process)",
                    list.len()
                );
                return Err(ENOMEM);
            }
            list.try_push(sync::Watch { obj, point, available, target, pid })
                .map_err(|_| ENOMEM)?;
        }
        self.sweep();
        Ok(())
    }

    /// Notifies and ends the registrations whose point is reached, and
    /// ends unnotified those whose object only they hold (a line each,
    /// the first few: nothing can signal them any more).
    fn sweep(&self) {
        let mut list = self.watches.lock();
        if list.is_empty() {
            return;
        }
        sync::sweep(
            &mut list,
            |w| {
                w.target.notify();
                self.watches_fired.fetch_add(1, Ordering::Relaxed);
            },
            |w| {
                let n = self.watches_dropped.fetch_add(1, Ordering::Relaxed);
                if n < 8 {
                    log!(
                        "gpu: pid {} SYNCOBJ_EVENTFD at point {} dropped unsignalled: its sync object has no handle or fd left",
                        w.pid,
                        w.point
                    );
                }
            },
        );
    }

    /// Registrations waiting (`gala gpu`).
    pub fn watching(&self) -> usize {
        self.watches.lock().len()
    }

    /// Sets `event` at the next change (an NT waiter's).
    pub fn wake_at_change(&self, event: ObjectRef) -> Result<(), u16> {
        self.wakers.lock().try_push(event).map_err(|_| ENOMEM)
    }

    /// Withdraws `event` (its waiter woke for another reason).
    pub fn forget_waker(&self, event: &ObjectRef) {
        self.wakers.lock().retain(|w| !KArc::ptr_eq(w, event));
    }

    pub fn generation(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// A new buffer object's id and mmap offset (`size` page-rounded).
    fn place(&self, size: u64) -> Result<(u64, u64), u16> {
        let id = self.next_bo.fetch_add(1, Ordering::Relaxed);
        let offset = self.next_offset.fetch_add(size, Ordering::Relaxed);
        if offset.checked_add(size).is_none_or(|end| end > 1 << 62) {
            return Err(ENOMEM);
        }
        self.offsets.lock().try_push((offset, size)).map_err(|_| ENOMEM)?;
        Ok((id, offset))
    }

    fn unplace(&self, offset: u64) {
        self.offsets.lock().retain(|(o, _)| *o != offset);
    }

    /// Whether `offset` is the start of a live buffer object's range.
    pub fn is_offset(&self, offset: u64) -> bool {
        self.offsets.lock().iter().any(|(o, _)| *o == offset)
    }

    fn charge(&self, heap: usize, bytes: u64, add: bool) {
        if add {
            self.used[heap].fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.used[heap].fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    pub fn used(&self) -> [u64; 3] {
        [0, 1, 2].map(|i| self.used[i].load(Ordering::Relaxed))
    }

    fn add_client(&self, c: KArc<open::Client>) -> Result<(), u16> {
        self.clients.lock().try_push(c).map_err(|_| ENOMEM)
    }

    fn remove_client(&self, c: &KArc<open::Client>) {
        self.clients.lock().retain(|x| !KArc::ptr_eq(x, c));
    }

    /// The `gala gpu` text: the device, then each open's usage.
    pub fn report(&self, out: &mut Text) -> core::fmt::Result {
        let pci = self.backend.pci();
        let used = self.used();
        writeln!(
            out,
            "gpu renderD{} {} ({}) pci {} {:04x}:{:04x} rev {:#04x}",
            self.minor,
            self.backend.name(),
            self.backend.describe(),
            pci.slot,
            pci.vendor,
            pci.device,
            pci.revision
        )?;
        writeln!(
            out,
            "  buffers: vram {} KiB, visible {} KiB, gtt {} KiB; submissions {}",
            used[0] >> 10,
            used[1] >> 10,
            used[2] >> 10,
            self.submissions.load(Ordering::Relaxed)
        )?;
        let gangs = self.gangs.load(Ordering::Relaxed);
        let fired = self.watches_fired.load(Ordering::Relaxed);
        let dropped = self.watches_dropped.load(Ordering::Relaxed);
        let waiting = self.watching();
        if gangs + fired + dropped + waiting as u64 > 0 {
            writeln!(
                out,
                "  gangs {gangs}; eventfd registrations: {waiting} waiting, {fired} fired, {dropped} dropped"
            )?;
        }
        let clients = self.clients.lock();
        if clients.is_empty() {
            writeln!(out, "  no opens")?;
        }
        for c in clients.iter() {
            c.report(out)?;
        }
        Ok(())
    }
}

/// Text built without an infallible allocation (`gala gpu`, the state
/// dump): a write that finds no memory is a fmt::Error.
#[derive(Default)]
pub struct Text(pub Vec<u8>);

impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.try_extend_from_slice(s.as_bytes()).map_err(|_| core::fmt::Error)
    }
}

static SIM_DEVICE: Device = Device::new(&Sim, 128);
/// Which device is present: 0 none, 1 the sim.
static PRESENT: AtomicU8 = AtomicU8::new(0);

/// The command line's `amdgpu=` (None: no GPU). An unknown value is
/// named in the log and leaves no GPU.
pub fn init(arg: Option<&str>) {
    match arg {
        None => {}
        Some("sim") => {
            PRESENT.store(1, Ordering::Release);
            let d = &SIM_DEVICE;
            let pci = d.backend.pci();
            log!(
                "gpu: renderD{} {} ({}), pci {} {:04x}:{:04x}",
                d.minor,
                d.backend.name(),
                d.backend.describe(),
                pci.slot,
                pci.vendor,
                pci.device
            );
        }
        Some(other) => {
            log!("gpu: amdgpu={other} is not a backend (sim is); no GPU");
        }
    }
}

/// The GPU, if the command line made one.
pub fn device() -> Option<&'static Device> {
    match PRESENT.load(Ordering::Acquire) {
        1 => Some(&SIM_DEVICE),
        _ => None,
    }
}

/// GalaTasks op 5: the `gala gpu` text ("no gpu" without one).
pub fn report() -> Result<Vec<u8>, crate::nt::status::NtStatus> {
    let mut t = Text::default();
    let r = match device() {
        Some(d) => d.report(&mut t),
        None => writeln!(t, "no gpu (the command line has no amdgpu=)"),
    };
    r.map_err(|_| crate::nt::status::NtStatus::NO_MEMORY)?;
    Ok(t.0)
}
