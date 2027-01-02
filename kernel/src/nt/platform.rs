//! The seam between the NT layer and what runs it (docs/GALA_UM.md).
//!
//! The NT layer reaches the machine only through this module: eight traits
//! say what it needs (time, threads and waits, entering and leaving user
//! mode, user memory, random numbers, the disk, the screen, the firmware's
//! tables), `P` names the implementation (the kernel today,
//! `crate::platform::Kernel`; gala-um's host process in U2), and the
//! functions below are the NT layer's way to call it. No other file in
//! `nt/` names `crate::arch`, `crate::sched`, `crate::time`, `crate::disk`
//! or the frame allocator (xtask's unit tests check this). With the `hosted` feature,
//! `P` and the address-space types come from `crate::hosted` (gala-um).
//!
//! The data types the platform provides (thread ids, register sets, the
//! address space, page flags, frames) are re-exported here for now; they
//! become trait-associated or NT-owned types when `nt/` leaves the kernel
//! crate (see "Remaining" in docs/GALA_UM.md).

/// ARM64's instruction set attribute registers (ID_AA64ISAR0/1_EL1): the
/// processor features user mode is told of.
#[cfg(all(target_arch = "aarch64", metal))]
pub use crate::arch::cpu::id_isar;
pub use crate::arch::x64_frames::{DebugRegs, Refused as RefusedDebugRegs};
use crate::usb::serial::{Failure, Info, Line, Received};
use core::sync::atomic::AtomicU64;

pub use crate::arch::interrupts::{FaultAccess, IP_NAME, SP_NAME, TrapFrame, TrapKind};
pub use crate::arch::paging::{PagingError, UserFault};
#[cfg(metal)]
pub use crate::arch::paging::{SharedPage, SharedUserSpace, SpaceLock, UserSpace};
pub use crate::arch::syscall::{Gpr, SyscallFrame, UserRegs};
/// The aarch64 kernel's x64 threads (`arch::x64`: the interpreter's
/// entry, the carrier of their registers, its exception and accounting
/// sinks; ROADMAP XT).
#[cfg(emulates_x64)]
pub use crate::arch::x64;
/// The XSAVE layout (components, sizes) and the state as a value.
pub use crate::arch::xstate::{self, XState};
/// x86-64 as the aarch64 kernel emulates it for x64 processes (ROADMAP
/// XT): the interpreter's register frames, XSAVE layout and accounting,
/// beside the machine's own types above.
/// On the web platform, only the interpreter's per-process counters
/// (its processes' code is x86-64, interpreted or translated to
/// WebAssembly: `web::jit`).
#[cfg(any(emulates_x64, feature = "web"))]
pub mod x64_guest {
    /// What runs an x64 process's code (`x64jit=`), for its start line.
    #[cfg(emulates_x64)]
    pub use crate::arch::jit::runs_code;
    #[cfg(emulates_x64)]
    pub use crate::arch::x64_frames::xstate::{self, XState};
    #[cfg(emulates_x64)]
    pub use crate::arch::x64_frames::{Gpr, IP_NAME, TrapFrame, UserRegs, exception_name};
    #[cfg(emulates_x64)]
    pub use crate::arch::x64_interp::xstate_enabled;
    pub use crate::arch::x64_interp::{Counters, Work};
}
/// Whether a process of a PE machine runs on this architecture.
pub use crate::arch::{USER_HW_RANDOM, runs_machine};
pub use crate::disk::{DiskError, MAX_DISKS, SECTOR as DISK_SECTOR};
#[cfg(feature = "hosted")]
pub use crate::hosted::memory::{SharedPage, SharedUserSpace, SpaceLock, UserSpace};
pub use crate::mm::PAGE_SIZE;
pub use crate::mm::frame::Frame;
/// A page's age for the page file's clock, and the end of user space.
pub use crate::mm::paging::{Age, CacheMode, Leaf, PageFlags, USER_END, WRITES_TRACKED};
/// Frames in use by kind and the scheduler's thread counts, for
/// persist's low-memory line.
pub use crate::mm::{FrameUses, frame_uses};
pub use crate::personality::Personality;
/// Threads' and processors' time, divided between the kernel and programs.
pub use crate::sched::cputime::{Load as CpuLoad, Times as CpuTimes};
pub use crate::sched::stats::{BUCKETS as WAIT_BUCKETS, CLASSES as WAIT_CLASSES};
pub use crate::sched::stats::{Hist, ThreadStats, WaitClass, WaitNote, note_for};
pub use crate::sched::thread_counts;
pub use crate::sched::{SpawnError, ThreadId, WakeReason};
#[cfg(feature = "web")]
pub use crate::web::memory::{SharedPage, SharedUserSpace, SpaceLock, UserSpace};

/// The implementation the NT layer runs on: the kernel, gala-um's host
/// process (`--features hosted`) or the browser's page (`--features web`).
#[cfg(metal)]
pub type P = crate::platform::Kernel;
#[cfg(feature = "hosted")]
pub type P = crate::hosted::Um;
#[cfg(feature = "web")]
pub type P = crate::web::Web;

/// Time: a periodic tick (timers, the shared page) and two clocks.
pub trait Clock {
    /// Ticks per second.
    const TICK_HZ: u64;
    /// The performance counter's frequency (NtQueryPerformanceCounter).
    const PERFORMANCE_FREQUENCY: u64;
    /// Ticks since start.
    fn ticks() -> u64;
    /// Nanoseconds since start, finer than a tick.
    fn monotonic_ns() -> u64;
    /// Now, in 100 ns units since 1601 (UTC).
    fn system_time() -> u64;
    /// The system time at start.
    fn boot_system_time() -> u64;
    /// Calls `callback(ticks)` on every tick (it must not block).
    fn set_tick_callback(callback: fn(u64));
    /// Clock control (GalaClockControl; `crate::clockctl`): applies `op`
    /// to the clock and returns its state. Only called when
    /// `clockctl::control_allowed()`.
    fn clock_control(op: crate::clockctl::Op) -> crate::clockctl::State;
}

/// Threads and waits. A wait is `prepare_wait` (under the caller's lock,
/// so a `wake` in between is not lost), then `wait`.
pub trait Threads {
    /// Where `thread` last ran user code when a timer tick interrupted it
    /// (thread dumps: a thread spinning in user mode); None if unknown.
    fn last_user_rip(_thread: ThreadId) -> Option<u64> {
        None
    }
    /// A helper thread of the NT layer (no user mode), e.g. timers.
    fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError>;
    /// A thread of a process: runs `entry(arg)` in the address space
    /// `space` with the user GS base `gs_base`; `entry` ends by entering
    /// user mode. Its system calls go to the dispatcher of `personality`
    /// (its process's). `client` is its client id (the thread id the
    /// event stream names it by).
    fn spawn_user(
        name: &'static str,
        entry: fn(usize),
        arg: usize,
        space: SharedUserSpace,
        gs_base: u64,
        personality: Personality,
        client: u64,
    ) -> Result<ThreadId, SpawnError>;
    fn current() -> ThreadId;
    /// Sets (or, with None, takes away) what the running thread is to the
    /// NT layer: its thread object. The platform keeps the reference.
    fn set_object(object: Option<super::object::ObjectRef>);
    /// What `set_object` left for the running thread. Asked on every
    /// system call, so found without a lock or a search.
    fn object() -> Option<super::object::ObjectRef>;
    /// The object of another thread, for a platform that schedules (the
    /// task manager's rows are the scheduler's: `thread_stats`).
    fn object_of(_thread: ThreadId) -> Option<super::object::ObjectRef> {
        None
    }
    /// Asks `thread` to pass through the user-return hook before it goes
    /// back to its program: where the hook runs only when asked, what it
    /// is to find (a termination, a suspension) is stored first and asked
    /// for after. A platform that runs the hook at every return has
    /// nothing to do.
    fn ask(_thread: ThreadId) {}
    /// Asks every thread, for as long as `on`; from an NMI too.
    fn ask_all(_on: bool) {}
    fn exit() -> !;
    fn yield_now();
    fn sleep_ms(ms: u64);
    /// The next `wait` ends at `deadline` (in ticks) if not woken first.
    #[track_caller]
    fn prepare_wait(deadline: Option<u64>);
    /// `thread`'s state as SYSTEM_THREAD_INFORMATION's ThreadState
    /// reports it (KTHREAD_STATE). A platform whose host schedules
    /// answers Waiting, which is what a snapshot usually shows.
    fn thread_state(_thread: ThreadId) -> u32 {
        5
    }
    /// Names what the current thread's next wait is on, for the task
    /// manager's statistics (`sched::stats`). A platform that does not
    /// schedule keeps no statistics and ignores it.
    fn wait_as(_class: crate::sched::WaitClass) {}
    /// Which object that wait is on (`sched::stats::WaitNote`), for the
    /// state dump. Ignored by a platform that keeps no statistics.
    fn waiting_for(_note: WaitNote) {}
    /// Every thread's scheduling statistics; `f` runs under the
    /// scheduler's lock and must not block or allocate. A platform whose
    /// host schedules has none (gala-um).
    fn thread_stats(_f: &mut dyn FnMut(&crate::sched::ThreadStats)) {}
    fn wait() -> WakeReason;
    fn wake(id: ThreadId);
    /// Makes `id`, if it is running user code, pass through the
    /// user-return hook soon (a suspension or termination request then
    /// takes effect).
    fn interrupt(id: ThreadId);
    /// The processors `id` may run on (bit n: processor n).
    fn set_affinity(id: ThreadId, mask: u64);
    /// How many times `id` was switched to (SYSTEM_THREAD_INFORMATION's
    /// ContextSwitches).
    fn context_switches(id: ThreadId) -> u32;

    /// The debug registers `id` armed and the status its last debug trap
    /// left, if it uses them: what its CONTEXT reports for
    /// CONTEXT_DEBUG_REGISTERS. None for a thread that armed none, and
    /// wherever no thread can arm one (gala-um and the browser have no
    /// debug registers of their own to lend a guest thread).
    fn user_debug_regs(_id: ThreadId) -> Option<DebugRegs> {
        None
    }
    /// Arms `id`'s debug registers from its CONTEXT, for its return to
    /// user mode and every later switch to it. False once its record is
    /// gone and wherever none can be armed, which is what makes the
    /// attempt a ledger row instead of a silence.
    fn set_user_debug_regs(_id: ThreadId, _debug: DebugRegs) -> bool {
        false
    }

    /// On a debug trap in the thread running here: reads the processor's
    /// DR6 into its record, so the CONTEXT its handler gets says which
    /// watchpoint matched. Nothing to do where no debug trap can happen.
    fn note_debug_status() {}
    /// How long `id` has run on a processor, in the kernel and in its
    /// program; None once its record is gone, and where the host schedules
    /// (gala-um).
    fn cpu_times(_id: ThreadId) -> Option<CpuTimes> {
        None
    }
    /// Processor `cpu`'s time so far; None where it is not counted
    /// (gala-um) or the processor does not schedule.
    fn cpu_load(_cpu: usize) -> Option<CpuLoad> {
        None
    }
    /// The running thread goes from its program into the kernel, for a
    /// system call or a page fault, until `leave_kernel`: that is the
    /// kernel's part of `cpu_times`. Both say what the clock says
    /// (`flight::now_ns`), which a dispatcher needs there anyway.
    #[inline]
    fn enter_kernel() -> u64 {
        crate::flight::now_ns()
    }
    #[inline]
    fn leave_kernel() -> u64 {
        crate::flight::now_ns()
    }
    fn current_cpu() -> u32;
    fn online_count() -> u32;
    fn online_mask() -> u64;
}

/// Entering and leaving user mode: system calls, returns to user mode,
/// exceptions and the user's floating-point state.
pub trait UserEntry {
    /// The system calls of threads of `personality` go to `handler`
    /// (called `name` in logs): the platform's entry keeps one dispatcher
    /// per personality (`crate::personality::Dispatchers`).
    fn set_syscall_handler(
        personality: Personality,
        name: &'static str,
        handler: fn(&mut SyscallFrame),
    );
    /// `hook` runs before a return to user mode of a thread that has been
    /// asked (`Threads::ask`), or before each (told whether that is
    /// to 32-bit code, a WOW64 thread interrupted in compatibility mode);
    /// it may change the registers (APCs, suspension) and returns whether
    /// it did.
    fn set_user_return_hook(hook: fn(&mut UserRegs, bool) -> bool);
    /// CPU exceptions raised in user mode go to `handler` (with the
    /// faulting address of a page fault).
    fn set_user_exception_handler(handler: fn(&mut TrapFrame, Option<u64>));
    fn exception_name(vector: u8) -> &'static str;
    /// Enters user mode with `regs` (a new thread's first entry).
    fn enter_user(regs: &UserRegs) -> !;
    /// Makes the system call in `frame` again, as if the thread had just
    /// made it, then returns to user mode with its result (a thread a
    /// kernel handover carried over; ARCHITECTURE invariant 2). Only the
    /// kernel hands over.
    fn reissue_syscall(frame: &mut SyscallFrame) -> ! {
        let _ = frame;
        panic!("reissue_syscall: no kernel handover on this platform")
    }
    /// The current system call returns to user mode with `regs` instead
    /// of its own result (NtContinue, exception dispatch).
    fn continue_with(regs: UserRegs);
    /// The user's x87/SSE/AVX state now (in a system call or trap), with
    /// the bytes of components in their initial state filled in.
    fn xsave() -> XState;
    /// Replaces it (sanitized: only enabled components, valid MXCSR).
    fn xrstor(state: &XState);
    fn set_mxcsr(value: u32);
    /// The state components programs can use (XCR0's user features:
    /// x87, SSE, AVX, AVX-512), as KUSER_SHARED_DATA reports them.
    fn xstate_enabled() -> u64;
    /// x86-64 only: CPUID leaf `leaf` (subleaf `sub`) of the processor
    /// program code runs on, (eax, ebx, ecx, edx): the machine's, or the
    /// x86-64 interpreter's profile (`x64emu::cpuid`) where it runs it.
    #[cfg(guest_x64)]
    fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
        let r = crate::arch::cpu::cpuid(leaf, sub);
        (r.eax, r.ebx, r.ecx, r.edx)
    }
    /// The calling thread's user FS and GS bases (Linux's arch_prctl).
    fn user_bases() -> (u64, u64) {
        (0, 0)
    }
    /// Sets the calling thread's user FS and/or GS base from now on
    /// (kept across context switches); false where the platform cannot
    /// (gala-um, whose host libc owns FS).
    fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
        let _ = (fs, gs);
        false
    }
    /// Makes the calling thread one that runs 32-bit code (WOW64), its
    /// 32-bit TEB at `teb32` as FS from now on; false where the platform
    /// cannot (gala-um: its segments are the host's).
    fn set_teb32(teb32: u64) -> bool {
        let _ = teb32;
        false
    }
}

/// User memory: the address space of a process (`UserSpace`, whose
/// methods are the per-space operations: map_zeroed, map_borrowed,
/// map_private_copy, set_flags, unmap_page, mapping, read, write, ...)
/// and the page frames that sections own.
pub trait UserMemory {
    /// A zeroed frame owned by the caller.
    fn zeroed_frame() -> Option<Frame>;
    /// A frame holding `data` (at most a page; the rest zeroed).
    fn frame_with(data: &[u8]) -> Option<Frame>;
    fn free_frame(frame: Frame);
    /// The frame of a page-aligned, page-sized kernel heap allocation
    /// (file pages, which sections map directly).
    fn frame_of_heap_page(addr: usize) -> Frame;
    /// (free, total) page frames.
    fn frame_stats() -> (u64, u64);
    /// Frames the machine's physical range spans: one past the highest
    /// physical page, holes included. Above the total wherever memory
    /// has a hole in it, and what SYSTEM_BASIC_INFORMATION reports as
    /// HighestPhysicalPageNumber beside that total.
    fn frame_span() -> u64;
    /// Whether the platform holds one user process's address space only,
    /// the program it started (gala-um: program code runs at its own
    /// addresses in one host process, so a second process's pages would
    /// land on the first's; ROADMAP U4). A Linux fork there fails, saying
    /// why, instead of mapping the child over its parent.
    fn single_process() -> bool {
        false
    }
}

/// Random numbers (GalaRandom: what gala's ProcessPrng draws on when the
/// random source is mocked).
pub trait Entropy {
    /// Whether the platform's random numbers come from a seed (gala-um's
    /// simulation) rather than hardware.
    fn entropy_seeded() -> bool;
    /// Fills `buf`; false if there is no generator.
    fn fill_entropy(buf: &mut [u8]) -> bool;
}

/// The machine's disks, numbered from 0, each in 512-byte sectors (a disk
/// that is not there: 0 sectors, OutOfRange).
pub trait Storage {
    fn disk_count() -> usize;
    fn disk_sectors(disk: usize) -> u64;
    fn disk_read(disk: usize, first: u64, buf: &mut [u8]) -> Result<(), DiskError>;
    fn disk_write(disk: usize, first: u64, data: &[u8]) -> Result<(), DiskError>;
    fn disk_flush(disk: usize) -> Result<(), DiskError>;
}

/// The screen the desktop draws on (none: no windows): the bootloader's
/// framebuffer or virtio-gpu (`display=`; kernel/src/display).
pub trait Display {
    /// Width and height in pixels, if there is a screen.
    fn screen_size() -> Option<(u32, u32)>;
    /// Writes `0x00RRGGBB` pixels from (x, y) to the right (clipped).
    fn screen_write_row(x: u32, y: u32, rgb: &[u32]);
    /// Shows the rows written in the area (x, y, w, h): a GPU copies them
    /// to the host and flushes; a framebuffer shows them already.
    fn screen_flush(_x: u32, _y: u32, _w: u32, _h: u32) {}
    /// Whether the screen's host draws the mouse pointer (it has been given
    /// its shape with `pointer_shape`): then it is not to be in the rows.
    fn pointer_taken() -> bool {
        false
    }
    /// The pointer's shape, `size.0` pixels a row from the top, 0xAARRGGBB,
    /// pointing at `hot`. Nothing unless `pointer_taken`, as the next.
    fn pointer_shape(
        _size: (u32, u32),
        _hot: (u32, u32),
        _pixels: impl ExactSizeIterator<Item = u32>,
    ) {
    }
    /// Where the pointer is, and whether the local mouse moved it there;
    /// None: it is in the rows from now on.
    fn pointer_place(_at: Option<(u32, u32)>, _by_mouse: bool) {}
    /// The new size if the display changed since the last call (a host
    /// window resized; polled about once a second).
    fn screen_changed() -> Option<(u32, u32)> {
        None
    }
    /// The local keyboard and mouse start going to the console session's
    /// desktop (it went live; with a screen they started when it was
    /// taken, with `presenter=` this starts them). None by default.
    fn local_input() {}
    /// A Test presenter's frame for `session` was made: `w` x `h`
    /// 0x00RRGGBB pixels at `pixels`, counting its flushes in `flushes`
    /// (the browser's page copies the console session's to its canvas
    /// when that changes). Nothing by default.
    fn frame_placed(_session: u32, _pixels: usize, _w: u32, _h: u32, _flushes: &AtomicU64) {}
    /// The frame at `pixels` is gone. Nothing by default.
    fn frame_gone(_pixels: usize) {}
    /// Whether something on `session`'s desktop takes typed text (the
    /// start menu's search, an edit control, a console window:
    /// `desktop::Typing`): the browser's page shows a touch screen's
    /// keyboard while it does. Nothing by default.
    fn text_input(_session: u32, _wanted: bool) {}
}

/// The machine's SMBIOS tables, as the firmware left them: the version it
/// reports and the structure table itself, which
/// [`sysinfo::raw_smbios`](super::sysinfo::raw_smbios) wraps the way
/// Windows hands it to a program.
#[derive(Clone, Copy)]
pub struct Smbios {
    pub major: u8,
    pub minor: u8,
    pub docrev: u8,
    pub table: &'static [u8],
}

/// The panel's backlight (ACPI's display output device with `_BCL`):
/// its levels in percent, ascending; the levels for AC power and for
/// battery; the level now.
#[derive(Clone, Copy, Debug)]
pub struct Backlight {
    pub levels: [u8; 101],
    pub count: usize,
    pub ac: u8,
    pub dc: u8,
    pub now: u8,
}

impl Backlight {
    pub fn levels(&self) -> &[u8] {
        &self.levels[..self.count.min(self.levels.len())]
    }
}

/// The machine's power source and batteries, as NtPowerInformation's
/// SystemBatteryState gives them (capacities in mWh, rates in mW): the
/// default is a machine on AC power with no battery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerStatus {
    /// On AC power; None when the machine does not say (no AC adapter
    /// device and batteries that neither charge nor discharge).
    pub ac_online: Option<bool>,
    pub battery_present: bool,
    pub charging: bool,
    pub discharging: bool,
    /// Every battery's last full charge and what is left (mWh); 0 when
    /// unknown.
    pub max_mwh: u32,
    pub remaining_mwh: u32,
    /// Positive charging, negative discharging (mW); 0 when unknown.
    pub rate_mw: i32,
    /// Seconds left at this rate, discharging; None otherwise.
    pub estimated_s: Option<u32>,
    /// The manufacturer's low and warning capacities (mWh).
    pub alert_low: u32,
    pub alert_warning: u32,
}

impl Default for PowerStatus {
    fn default() -> Self {
        PowerStatus {
            ac_online: Some(true),
            battery_present: false,
            charging: false,
            discharging: false,
            max_mwh: 0,
            remaining_mwh: 0,
            rate_mw: 0,
            estimated_s: None,
            alert_low: 0,
            alert_warning: 0,
        }
    }
}

pub trait Firmware {
    /// The SMBIOS table the machine booted with, or None where there is no
    /// firmware to have left one (gala-um, and a kernel that came up
    /// through a handover).
    fn smbios() -> Option<Smbios> {
        None
    }
    /// Whether `restart` restarts the machine (none by default: gala-um
    /// and the browser have no machine of their own to restart).
    fn restart_offered() -> bool {
        false
    }
    /// Restarts the machine: it does not return where `restart_offered`.
    fn restart() {}
    /// Whether `power_off` can turn the machine off (none by default).
    fn power_off_offered() -> bool {
        false
    }
    /// Turns the machine off; returns only when it did not, with why.
    fn power_off() -> &'static str {
        "this platform has no machine of its own to turn off"
    }
    /// Asks the machine to sleep (S3) for `cause` (`wakes_disabled`:
    /// SetSuspendState's bWakeupEventsDisabled, no wake source armed but
    /// what the hardware wakes by anyway); Err(why) when it cannot be
    /// asked (none by default). The sleep happens later, or is refused
    /// (`nt::power::sleep_refused`).
    fn request_sleep(_cause: &'static str, _wakes_disabled: bool) -> Result<(), &'static str> {
        Err("this platform has no machine of its own to put to sleep")
    }
    /// Whether a wake timer (NtSetTimer's ResumeTimer) can wake this
    /// machine from sleep: Err(why not) (none by default).
    fn wake_timers() -> Result<(), &'static str> {
        Err("this platform has no machine of its own that sleeps")
    }
    /// The interrupt time (100 ns units) at the last sleep and at the
    /// wake after it (CallNtPowerInformation's LastSleepTime and
    /// LastWakeTime): 0 for none.
    fn sleep_times() -> (u64, u64) {
        (0, 0)
    }
    /// The power source and batteries now (the default: AC, none).
    fn power_status() -> PowerStatus {
        PowerStatus::default()
    }
    /// The power status last read, without reading the batteries again
    /// (the taskbar's icon each second; `power_status` reads them).
    fn power_status_known() -> PowerStatus {
        Self::power_status()
    }
    /// The panel's backlight; None without one (the default).
    fn backlight() -> Option<Backlight> {
        None
    }
    /// Sets the panel's AC and battery levels (`policy` bit 0 AC, bit 1
    /// battery), or reads its level again (`read`).
    fn set_backlight(_policy: u8, _ac: u8, _dc: u8, _read: bool) -> Result<(), &'static str> {
        Err("this platform has no panel")
    }
    /// Whether the firmware's variables (UEFI's runtime services) can be
    /// read and written. None by default: a BIOS machine, gala-um and the
    /// browser have none, which the NT layer answers as Windows does on a
    /// BIOS machine (STATUS_NOT_IMPLEMENTED).
    fn firmware_variables() -> bool {
        false
    }
    /// GetVariable(name, guid) into `data`: the EFI_STATUS, the variable's
    /// size (its whole size on EFI_BUFFER_TOO_SMALL) and its attributes.
    fn get_variable(_name: &[u16], _guid: &[u8; 16], _data: &mut [u8]) -> (u64, usize, u32) {
        (crate::boot::efi::status::UNSUPPORTED, 0, 0)
    }
    /// SetVariable(name, guid, attributes, data) (no data: deletes it):
    /// the EFI_STATUS.
    fn set_variable(_name: &[u16], _guid: &[u8; 16], _attributes: u32, _data: &[u8]) -> u64 {
        crate::boot::efi::status::UNSUPPORTED
    }
}

/// A UART's interrupt as the platform routed it (x86-64: an ISA
/// interrupt through the I/O APIC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UartIrq {
    /// The global system interrupt and the vector it arrives on.
    pub gsi: u32,
    pub vector: u8,
    pub level: bool,
    pub active_low: bool,
}

/// The machine's serial ports beyond the kernel's log (nt::serial): each
/// a 16550's eight registers, and the USB serial adapters (CDC-ACM, FTDI:
/// `usb::serial`'s types, the requests `usb` turns into each adapter's).
/// None by default (gala-um, the browser); the kernel's are x86-64's
/// legacy ports (`arch::uart`) and its xHCI controller's adapters.
pub trait SerialPorts {
    /// How many ports there may be (each is probed).
    fn uart_count() -> usize {
        0
    }
    /// Port `index`'s I/O base, DOS name (`COM2`) and ISA interrupt.
    fn uart_describe(_index: usize) -> Option<(u16, &'static str, u8)> {
        None
    }
    /// Whether a UART answers at port `index`.
    fn uart_probe(_index: usize) -> bool {
        false
    }
    /// Reads register `reg` (0-7) of port `index`.
    fn uart_read(_index: usize, _reg: u8) -> u8 {
        0
    }
    /// Writes register `reg` (0-7) of port `index`.
    fn uart_write(_index: usize, _reg: u8, _value: u8) {}
    /// Routes UART `index`'s interrupt to `handler` (called with the
    /// index in interrupt context), masked until `uart_irq_enable`: where
    /// it goes, or None (the platform says why in its log).
    fn uart_route(_index: usize, _handler: fn(usize)) -> Option<UartIrq> {
        None
    }
    /// Unmasks (`on`) or masks UART `index`'s routed interrupt.
    fn uart_irq_enable(_index: usize, _on: bool) {}
    /// Whether USB serial adapters may come (a USB controller is in use):
    /// the ports are then followed as they come and go.
    fn usb_serial_offered() -> bool {
        false
    }
    /// Bumped each time a USB serial adapter comes or goes.
    fn usb_serial_generation() -> u32 {
        0
    }
    /// The USB serial adapters in use, into `out`; how many.
    fn usb_serial_ports(_out: &mut [Info]) -> usize {
        0
    }
    /// What adapter `id` received, into `out`, with its lines and errors.
    fn usb_serial_receive(_id: u32, _out: &mut [u8]) -> Result<Received, Failure> {
        Err(Failure::Gone)
    }
    /// Sends what of `data` adapter `id` takes now; how many bytes.
    fn usb_serial_send(_id: u32, _data: &[u8]) -> Result<usize, Failure> {
        Err(Failure::Gone)
    }
    /// Whether adapter `id` has taken everything it was sent.
    fn usb_serial_tx_idle(_id: u32) -> Result<bool, Failure> {
        Err(Failure::Gone)
    }
    /// Sets adapter `id`'s line.
    fn usb_serial_line(_id: u32, _line: &Line) -> Result<(), Failure> {
        Err(Failure::Gone)
    }
    /// Sets adapter `id`'s DTR and RTS.
    fn usb_serial_modem(_id: u32, _dtr: bool, _rts: bool) -> Result<(), Failure> {
        Err(Failure::Gone)
    }
    /// Purges adapter `id`: what it received, what it holds to send.
    fn usb_serial_purge(_id: u32, _rx: bool, _tx: bool) -> Result<(), Failure> {
        Err(Failure::Gone)
    }
}

/// HTTP the host carries (nt::hosthttp): the browser's fetch. Not
/// offered by default (the machine's own network, if any, is AFD's).
pub trait Network {
    /// Whether requests can be carried by the host.
    fn http_offered() -> bool {
        false
    }
    /// Starts `request` (hosthttp's form for the host), waiting at most
    /// `timeout_ms` for the response's head: the exchange's id and the head
    /// as the host gives it.
    fn http_start(
        _request: &[u8],
        _timeout_ms: u32,
    ) -> Result<(usize, alloc::vec::Vec<u8>), super::hosthttp::Failure> {
        Err(super::hosthttp::Failure::NotOffered)
    }
    /// The next of the body into `buf` (0: its end).
    fn http_read(
        _id: usize,
        _buf: &mut [u8],
        _timeout_ms: u32,
    ) -> Result<usize, super::hosthttp::Failure> {
        Err(super::hosthttp::Failure::NotOffered)
    }
    /// Ends the exchange (none of its operations is outstanding).
    fn http_close(_id: usize) {}
    /// Whether the host offers package `name` to fetch (the browser
    /// page's manifest lists it: docs/GALA_WEB.md "Packages"), for the
    /// start menu's tile of it. No host but the page offers any.
    fn package_offered(_name: &str) -> bool {
        false
    }
    /// Asks the host for package `name` for the tile of `program` on
    /// `session`'s start menu: the host fetches it, checks it, hands it
    /// over to be installed, and the tile's program then starts; the
    /// tile hears where it is (`desktop::package_progress`). Err: why it
    /// was not asked (a `desktop::pkg::PAGE_*` code; logged).
    fn package_ask(
        _name: &'static str,
        _session: u32,
        _program: &'static super::desktop::Program,
    ) -> Result<(), i32> {
        Err(super::desktop::pkg::PAGE_NOT_ASKED)
    }
}

// The NT layer's calls. Thin and inlined: the kernel implementation costs
// nothing over calling it directly.

#[inline]
pub fn ticks() -> u64 {
    <P as Clock>::ticks()
}
pub const TICK_HZ: u64 = <P as Clock>::TICK_HZ;
pub const PERFORMANCE_FREQUENCY: u64 = <P as Clock>::PERFORMANCE_FREQUENCY;
#[inline]
pub fn monotonic_ns() -> u64 {
    <P as Clock>::monotonic_ns()
}
#[inline]
pub fn system_time() -> u64 {
    <P as Clock>::system_time()
}
#[inline]
pub fn boot_system_time() -> u64 {
    <P as Clock>::boot_system_time()
}
#[inline]
pub fn set_tick_callback(callback: fn(u64)) {
    <P as Clock>::set_tick_callback(callback)
}
#[inline]
pub fn clock_control(op: crate::clockctl::Op) -> crate::clockctl::State {
    <P as Clock>::clock_control(op)
}

#[inline]
pub fn last_user_rip(thread: ThreadId) -> Option<u64> {
    <P as Threads>::last_user_rip(thread)
}
#[inline]
pub fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
    <P as Threads>::spawn(name, entry, arg)
}
#[inline]
pub fn spawn_user(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
    space: SharedUserSpace,
    gs_base: u64,
    personality: Personality,
    client: u64,
) -> Result<ThreadId, SpawnError> {
    <P as Threads>::spawn_user(name, entry, arg, space, gs_base, personality, client)
}
#[inline]
pub fn current() -> ThreadId {
    <P as Threads>::current()
}
#[inline]
pub fn set_object(object: Option<super::object::ObjectRef>) {
    <P as Threads>::set_object(object)
}
#[inline]
pub fn object() -> Option<super::object::ObjectRef> {
    <P as Threads>::object()
}
#[inline]
pub fn object_of(thread: ThreadId) -> Option<super::object::ObjectRef> {
    <P as Threads>::object_of(thread)
}
#[inline]
pub fn ask(thread: ThreadId) {
    <P as Threads>::ask(thread)
}
#[inline]
pub fn ask_all(on: bool) {
    <P as Threads>::ask_all(on)
}
#[inline]
pub fn exit() -> ! {
    <P as Threads>::exit()
}
#[inline]
pub fn yield_now() {
    <P as Threads>::yield_now()
}
#[inline]
pub fn sleep_ms(ms: u64) {
    <P as Threads>::sleep_ms(ms)
}
#[inline]
#[track_caller]
pub fn prepare_wait(deadline: Option<u64>) {
    <P as Threads>::prepare_wait(deadline)
}
#[inline]
pub fn thread_state(thread: ThreadId) -> u32 {
    <P as Threads>::thread_state(thread)
}
#[inline]
pub fn wait_as(class: crate::sched::WaitClass) {
    <P as Threads>::wait_as(class)
}
#[inline]
pub fn waiting_for(note: WaitNote) {
    <P as Threads>::waiting_for(note)
}
#[inline]
pub fn thread_stats(f: &mut dyn FnMut(&crate::sched::ThreadStats)) {
    <P as Threads>::thread_stats(f)
}
#[inline]
pub fn wait() -> WakeReason {
    <P as Threads>::wait()
}
#[inline]
pub fn wake(id: ThreadId) {
    <P as Threads>::wake(id)
}
#[inline]
pub fn interrupt(id: ThreadId) {
    <P as Threads>::interrupt(id)
}
#[inline]
pub fn set_affinity(id: ThreadId, mask: u64) {
    <P as Threads>::set_affinity(id, mask)
}
#[inline]
pub fn context_switches(id: ThreadId) -> u32 {
    <P as Threads>::context_switches(id)
}

#[inline]
pub fn user_debug_regs(id: ThreadId) -> Option<DebugRegs> {
    <P as Threads>::user_debug_regs(id)
}
#[inline]
pub fn set_user_debug_regs(id: ThreadId, debug: DebugRegs) -> bool {
    <P as Threads>::set_user_debug_regs(id, debug)
}

#[inline]
pub fn note_debug_status() {
    <P as Threads>::note_debug_status()
}
#[inline]
pub fn cpu_times(id: ThreadId) -> Option<CpuTimes> {
    <P as Threads>::cpu_times(id)
}
#[inline]
pub fn cpu_load(cpu: usize) -> Option<CpuLoad> {
    <P as Threads>::cpu_load(cpu)
}
#[inline]
pub fn enter_kernel() -> u64 {
    <P as Threads>::enter_kernel()
}
#[inline]
pub fn leave_kernel() -> u64 {
    <P as Threads>::leave_kernel()
}
#[inline]
pub fn current_cpu() -> u32 {
    <P as Threads>::current_cpu()
}
/// x86-64 only (`nt::abi::x64`, `lx::machine`): CPUID leaf `leaf` (subleaf
/// `sub`) of the processor program code runs on: (eax, ebx, ecx, edx).
#[cfg(guest_x64)]
#[inline]
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    <P as UserEntry>::cpuid(leaf, sub)
}
#[inline]
pub fn online_count() -> u32 {
    <P as Threads>::online_count()
}
#[inline]
pub fn online_mask() -> u64 {
    <P as Threads>::online_mask()
}

#[inline]
pub fn set_syscall_handler(
    personality: Personality,
    name: &'static str,
    handler: fn(&mut SyscallFrame),
) {
    <P as UserEntry>::set_syscall_handler(personality, name, handler)
}
#[inline]
pub fn set_user_return_hook(hook: fn(&mut UserRegs, bool) -> bool) {
    <P as UserEntry>::set_user_return_hook(hook)
}
#[inline]
pub fn set_user_exception_handler(handler: fn(&mut TrapFrame, Option<u64>)) {
    <P as UserEntry>::set_user_exception_handler(handler)
}
#[inline]
pub fn exception_name(vector: u8) -> &'static str {
    <P as UserEntry>::exception_name(vector)
}
#[inline]
pub fn enter_user(regs: &UserRegs) -> ! {
    <P as UserEntry>::enter_user(regs)
}
#[inline]
pub fn reissue_syscall(frame: &mut SyscallFrame) -> ! {
    <P as UserEntry>::reissue_syscall(frame)
}
#[inline]
pub fn continue_with(regs: UserRegs) {
    <P as UserEntry>::continue_with(regs)
}
#[inline]
pub fn xsave() -> XState {
    <P as UserEntry>::xsave()
}
#[inline]
pub fn xrstor(state: &XState) {
    <P as UserEntry>::xrstor(state)
}
#[inline]
pub fn xstate_enabled() -> u64 {
    <P as UserEntry>::xstate_enabled()
}
#[inline]
pub fn set_mxcsr(value: u32) {
    <P as UserEntry>::set_mxcsr(value)
}
#[inline]
pub fn user_bases() -> (u64, u64) {
    <P as UserEntry>::user_bases()
}
#[inline]
pub fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
    <P as UserEntry>::set_user_bases(fs, gs)
}
#[inline]
pub fn set_teb32(teb32: u64) -> bool {
    <P as UserEntry>::set_teb32(teb32)
}

#[inline]
pub fn zeroed_frame() -> Option<Frame> {
    <P as UserMemory>::zeroed_frame()
}
#[inline]
pub fn frame_with(data: &[u8]) -> Option<Frame> {
    <P as UserMemory>::frame_with(data)
}
#[inline]
pub fn free_frame(frame: Frame) {
    <P as UserMemory>::free_frame(frame)
}
#[inline]
pub fn frame_of_heap_page(addr: usize) -> Frame {
    <P as UserMemory>::frame_of_heap_page(addr)
}
#[inline]
pub fn frame_stats() -> (u64, u64) {
    <P as UserMemory>::frame_stats()
}
#[inline]
pub fn frame_span() -> u64 {
    <P as UserMemory>::frame_span()
}
#[inline]
pub fn single_process() -> bool {
    <P as UserMemory>::single_process()
}

#[inline]
pub fn entropy_seeded() -> bool {
    <P as Entropy>::entropy_seeded()
}
#[inline]
pub fn fill_entropy(buf: &mut [u8]) -> bool {
    <P as Entropy>::fill_entropy(buf)
}

/// The disks' traffic since boot, (bytes read, bytes written), and whether
/// the machine has a disk: the task manager's Performance view.
#[inline]
pub fn disk_traffic() -> (u64, u64, bool) {
    use core::sync::atomic::Ordering;
    (
        crate::disk::READ_BYTES.load(Ordering::Relaxed),
        crate::disk::WRITE_BYTES.load(Ordering::Relaxed),
        crate::disk::present(),
    )
}

/// Disk `disk`'s bus (STORAGE_BUS_TYPE) and model, as its driver found
/// them (None: no such disk the kernel drives, as in gala-um).
#[inline]
pub fn disk_identity(disk: usize) -> Option<(u32, crate::disk::hw::Text<40>)> {
    crate::disk::identity(disk)
}

#[inline]
pub fn disk_count() -> usize {
    <P as Storage>::disk_count()
}
#[inline]
pub fn disk_sectors(disk: usize) -> u64 {
    <P as Storage>::disk_sectors(disk)
}
#[inline]
pub fn disk_read(disk: usize, first: u64, buf: &mut [u8]) -> Result<(), DiskError> {
    <P as Storage>::disk_read(disk, first, buf)
}
#[inline]
pub fn disk_write(disk: usize, first: u64, data: &[u8]) -> Result<(), DiskError> {
    <P as Storage>::disk_write(disk, first, data)
}
#[inline]
pub fn disk_flush(disk: usize) -> Result<(), DiskError> {
    <P as Storage>::disk_flush(disk)
}

#[inline]
pub fn screen_size() -> Option<(u32, u32)> {
    <P as Display>::screen_size()
}
#[inline]
pub fn screen_write_row(x: u32, y: u32, rgb: &[u32]) {
    <P as Display>::screen_write_row(x, y, rgb)
}
#[inline]
pub fn screen_flush(x: u32, y: u32, w: u32, h: u32) {
    <P as Display>::screen_flush(x, y, w, h)
}
#[inline]
pub fn pointer_taken() -> bool {
    <P as Display>::pointer_taken()
}
#[inline]
pub fn pointer_shape(
    size: (u32, u32),
    hot: (u32, u32),
    pixels: impl ExactSizeIterator<Item = u32>,
) {
    <P as Display>::pointer_shape(size, hot, pixels)
}
#[inline]
pub fn pointer_place(at: Option<(u32, u32)>, by_mouse: bool) {
    <P as Display>::pointer_place(at, by_mouse)
}
#[inline]
pub fn screen_changed() -> Option<(u32, u32)> {
    <P as Display>::screen_changed()
}
#[inline]
pub fn local_input() {
    <P as Display>::local_input()
}
#[inline]
pub fn frame_placed(session: u32, pixels: usize, w: u32, h: u32, flushes: &AtomicU64) {
    <P as Display>::frame_placed(session, pixels, w, h, flushes)
}
#[inline]
pub fn frame_gone(pixels: usize) {
    <P as Display>::frame_gone(pixels)
}
#[inline]
pub fn text_input(session: u32, wanted: bool) {
    <P as Display>::text_input(session, wanted)
}

#[inline]
pub fn smbios() -> Option<Smbios> {
    <P as Firmware>::smbios()
}
#[inline]
pub fn restart_offered() -> bool {
    <P as Firmware>::restart_offered()
}
#[inline]
pub fn restart() {
    <P as Firmware>::restart()
}
#[inline]
pub fn power_off_offered() -> bool {
    <P as Firmware>::power_off_offered()
}
#[inline]
pub fn power_off() -> &'static str {
    <P as Firmware>::power_off()
}
#[inline]
pub fn request_sleep(cause: &'static str, wakes_disabled: bool) -> Result<(), &'static str> {
    <P as Firmware>::request_sleep(cause, wakes_disabled)
}
#[inline]
pub fn wake_timers() -> Result<(), &'static str> {
    <P as Firmware>::wake_timers()
}
#[inline]
pub fn sleep_times() -> (u64, u64) {
    <P as Firmware>::sleep_times()
}
#[inline]
pub fn power_status() -> PowerStatus {
    <P as Firmware>::power_status()
}
#[inline]
pub fn power_status_known() -> PowerStatus {
    <P as Firmware>::power_status_known()
}
#[inline]
pub fn backlight() -> Option<Backlight> {
    <P as Firmware>::backlight()
}
#[inline]
pub fn set_backlight(policy: u8, ac: u8, dc: u8, read: bool) -> Result<(), &'static str> {
    <P as Firmware>::set_backlight(policy, ac, dc, read)
}
#[inline]
pub fn firmware_variables() -> bool {
    <P as Firmware>::firmware_variables()
}
#[inline]
pub fn get_variable(name: &[u16], guid: &[u8; 16], data: &mut [u8]) -> (u64, usize, u32) {
    <P as Firmware>::get_variable(name, guid, data)
}
#[inline]
pub fn set_variable(name: &[u16], guid: &[u8; 16], attributes: u32, data: &[u8]) -> u64 {
    <P as Firmware>::set_variable(name, guid, attributes, data)
}

#[inline]
pub fn uart_count() -> usize {
    <P as SerialPorts>::uart_count()
}
#[inline]
pub fn uart_describe(index: usize) -> Option<(u16, &'static str, u8)> {
    <P as SerialPorts>::uart_describe(index)
}
#[inline]
pub fn uart_probe(index: usize) -> bool {
    <P as SerialPorts>::uart_probe(index)
}
#[inline]
pub fn uart_read(index: usize, reg: u8) -> u8 {
    <P as SerialPorts>::uart_read(index, reg)
}
#[inline]
pub fn uart_write(index: usize, reg: u8, value: u8) {
    <P as SerialPorts>::uart_write(index, reg, value)
}
#[inline]
pub fn uart_route(index: usize, handler: fn(usize)) -> Option<UartIrq> {
    <P as SerialPorts>::uart_route(index, handler)
}

pub fn uart_irq_enable(index: usize, on: bool) {
    <P as SerialPorts>::uart_irq_enable(index, on)
}

pub fn usb_serial_offered() -> bool {
    <P as SerialPorts>::usb_serial_offered()
}
#[inline]
pub fn usb_serial_generation() -> u32 {
    <P as SerialPorts>::usb_serial_generation()
}
#[inline]
pub fn usb_serial_ports(out: &mut [Info]) -> usize {
    <P as SerialPorts>::usb_serial_ports(out)
}
#[inline]
pub fn usb_serial_receive(id: u32, out: &mut [u8]) -> Result<Received, Failure> {
    <P as SerialPorts>::usb_serial_receive(id, out)
}
#[inline]
pub fn usb_serial_send(id: u32, data: &[u8]) -> Result<usize, Failure> {
    <P as SerialPorts>::usb_serial_send(id, data)
}
#[inline]
pub fn usb_serial_tx_idle(id: u32) -> Result<bool, Failure> {
    <P as SerialPorts>::usb_serial_tx_idle(id)
}
#[inline]
pub fn usb_serial_line(id: u32, line: &Line) -> Result<(), Failure> {
    <P as SerialPorts>::usb_serial_line(id, line)
}
#[inline]
pub fn usb_serial_modem(id: u32, dtr: bool, rts: bool) -> Result<(), Failure> {
    <P as SerialPorts>::usb_serial_modem(id, dtr, rts)
}
#[inline]
pub fn usb_serial_purge(id: u32, rx: bool, tx: bool) -> Result<(), Failure> {
    <P as SerialPorts>::usb_serial_purge(id, rx, tx)
}

#[inline]
pub fn http_offered() -> bool {
    <P as Network>::http_offered()
}
#[inline]
pub fn package_offered(name: &str) -> bool {
    <P as Network>::package_offered(name)
}
#[inline]
pub fn package_ask(
    name: &'static str,
    session: u32,
    program: &'static super::desktop::Program,
) -> Result<(), i32> {
    <P as Network>::package_ask(name, session, program)
}
#[inline]
pub fn http_start(
    request: &[u8],
    timeout_ms: u32,
) -> Result<(usize, alloc::vec::Vec<u8>), super::hosthttp::Failure> {
    <P as Network>::http_start(request, timeout_ms)
}
#[inline]
pub fn http_read(
    id: usize,
    buf: &mut [u8],
    timeout_ms: u32,
) -> Result<usize, super::hosthttp::Failure> {
    <P as Network>::http_read(id, buf, timeout_ms)
}
#[inline]
pub fn http_close(id: usize) {
    <P as Network>::http_close(id)
}
