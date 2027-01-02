//! Object manager core: reference-counted kernel objects and per-process
//! handle tables with granted access masks.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::quota::{self, Block, Pool};
use super::status::NtStatus;
use super::wait::Dispatcher;
use crate::mm::heap::{AllocError, KArc, TryVec};
use crate::sync::IrqMutex;

// Standard and generic access rights (winnt.h).
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const STANDARD_RIGHTS_REQUIRED: u32 = 0x000f_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;

/// How generic rights map to specific rights for one object type.
#[derive(Clone, Copy, Debug)]
pub struct GenericMapping {
    pub read: u32,
    pub write: u32,
    pub execute: u32,
    pub all: u32,
}

impl GenericMapping {
    /// Turns a requested access mask into the specific rights granted.
    pub fn map(&self, desired: u32) -> u32 {
        let mut access = desired
            & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED);
        if desired & GENERIC_READ != 0 {
            access |= self.read;
        }
        if desired & GENERIC_WRITE != 0 {
            access |= self.write;
        }
        if desired & GENERIC_EXECUTE != 0 {
            access |= self.execute;
        }
        if desired & (GENERIC_ALL | MAXIMUM_ALLOWED) != 0 {
            access |= self.all;
        }
        access & self.all
    }
}

pub const EVENT_QUERY_STATE: u32 = 0x0001;
pub const EVENT_MODIFY_STATE: u32 = 0x0002;
pub const EVENT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3;

pub const EVENT_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | EVENT_QUERY_STATE,
    write: READ_CONTROL | EVENT_MODIFY_STATE,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: EVENT_ALL_ACCESS,
};

const FILE_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1ff;

/// FILE_GENERIC_READ / WRITE / EXECUTE / FILE_ALL_ACCESS.
pub const FILE_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | SYNCHRONIZE | 0x89,
    write: READ_CONTROL | SYNCHRONIZE | 0x116,
    execute: READ_CONTROL | SYNCHRONIZE | 0xa0,
    all: FILE_ALL_ACCESS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventType {
    /// Stays signaled until cleared (manual reset).
    Notification,
    /// Releases one waiter, then resets (auto reset).
    Synchronization,
}

pub struct Event {
    pub kind: EventType,
    pub dispatcher: Dispatcher,
}

pub const MUTANT_QUERY_STATE: u32 = 0x0001;
pub const MUTANT_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x1;
pub const MUTANT_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | MUTANT_QUERY_STATE,
    write: READ_CONTROL,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: MUTANT_ALL_ACCESS,
};
pub const SEMAPHORE_QUERY_STATE: u32 = 0x0001;
pub const SEMAPHORE_MODIFY_STATE: u32 = 0x0002;
pub const SEMAPHORE_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3;
pub const SEMAPHORE_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | SEMAPHORE_QUERY_STATE,
    write: READ_CONTROL | SEMAPHORE_MODIFY_STATE,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: SEMAPHORE_ALL_ACCESS,
};

/// A mutant (mutex): owned by one thread at a time, recursively.
pub struct Mutant {
    pub dispatcher: Dispatcher,
    pub state: crate::sync::IrqMutex<MutantState>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MutantState {
    /// NT thread id of the owner.
    pub owner: Option<u64>,
    /// Recursive acquisitions by the owner.
    pub count: u32,
    /// Set when the owner exited without releasing it; reported (and
    /// cleared) by the next acquisition.
    pub abandoned: bool,
}

impl MutantState {
    /// MUTANT_BASIC_INFORMATION.CurrentCount: 1 when free, then 0, -1, ...
    pub fn current_count(&self) -> i32 {
        1 - self.count as i32
    }
}

/// A semaphore: its dispatcher's signal state is the current count.
pub struct Semaphore {
    pub dispatcher: Dispatcher,
    pub maximum: i32,
}

/// The new count after releasing `release` units of a semaphore at
/// `current` of `maximum`.
pub fn semaphore_release(current: i32, maximum: i32, release: i32) -> Result<i32, NtStatus> {
    if release <= 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    match current.checked_add(release) {
        Some(n) if n <= maximum => Ok(n),
        _ => Err(NtStatus::SEMAPHORE_LIMIT_EXCEEDED),
    }
}

/// Whether (initial, maximum) are valid semaphore counts.
pub fn semaphore_counts_valid(initial: i32, maximum: i32) -> bool {
    maximum > 0 && initial >= 0 && initial <= maximum
}

pub const IO_COMPLETION_QUERY_STATE: u32 = 0x0001;
pub const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;
pub const IO_COMPLETION_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3;
pub const IO_COMPLETION_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | IO_COMPLETION_QUERY_STATE,
    write: READ_CONTROL | IO_COMPLETION_MODIFY_STATE,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: IO_COMPLETION_ALL_ACCESS,
};

/// A completion packet: what NtRemoveIoCompletion returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionPacket {
    pub key: u64,
    pub context: u64,
    pub status: u32,
    pub information: u64,
    /// When it was queued (ns since boot) and by which thread (its client
    /// id; 0 for a kernel thread): set by `CompletionQueue::push`, for the
    /// event stream's `iocp dequeue`.
    pub queued_t: u64,
    pub queued_by: u64,
}

impl CompletionPacket {
    pub fn new(key: u64, context: u64, status: u32, information: u64) -> Self {
        CompletionPacket { key, context, status, information, queued_t: 0, queued_by: 0 }
    }
}

/// Numbers completion ports for the event stream.
static NEXT_PORT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// The FIFO of an I/O completion port.
pub struct CompletionQueue {
    /// The port's number in the event stream.
    pub id: u64,
    /// Room is kept for the packets of I/O requests in progress
    /// (`notify::Reserved`), so their completion never fails to post.
    packets: crate::mm::heap::ReservedVec<CompletionPacket>,
    /// The quota its packets (queued, and the slots kept for them) are
    /// charged to: the port's creator's (none: a port a kernel handover
    /// carried), and how many packets are charged.
    owner: Option<KArc<Block>>,
    charged: u64,
}

/// What one queued packet (or a slot kept for one) costs, in nonpaged
/// pool.
pub const PACKET_COST: u64 = core::mem::size_of::<CompletionPacket>() as u64;

impl Default for CompletionQueue {
    fn default() -> Self {
        let id = NEXT_PORT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        CompletionQueue {
            id,
            packets: crate::mm::heap::ReservedVec::new(),
            owner: None,
            charged: 0,
        }
    }
}

impl Drop for CompletionQueue {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.release(Pool::NonPaged, self.charged * PACKET_COST);
        }
    }
}

impl CompletionQueue {
    /// A queue whose packets are charged to `owner` (the port's creator).
    pub fn charged_to(owner: KArc<Block>) -> Self {
        let mut q = Self::default();
        q.owner = Some(owner);
        q
    }

    /// Charges one packet more; with `check`, within the owner's quota.
    fn charge(&mut self, check: bool) -> Result<(), NtStatus> {
        if let Some(owner) = &self.owner {
            if check {
                owner.try_charge(Pool::NonPaged, PACKET_COST).map_err(quota::status)?;
            } else {
                owner.charge(Pool::NonPaged, PACKET_COST);
            }
        }
        self.charged += 1;
        Ok(())
    }

    /// Gives one packet's charge back.
    fn uncharge(&mut self) {
        if self.charged == 0 {
            return;
        }
        self.charged -= 1;
        if let Some(owner) = &self.owner {
            owner.release(Pool::NonPaged, PACKET_COST);
        }
    }

    /// Queues `packet`, stamped with the time and the queuing thread
    /// (`iocp post` in the event stream). Charged to the port's owner
    /// whatever its limit: a completed I/O's packet cannot be refused
    /// (they are bounded by the I/O in progress).
    pub fn push(&mut self, packet: CompletionPacket) -> Result<(), AllocError> {
        self.charge(false).map_err(|_| AllocError)?;
        self.push_inner(packet, false).inspect_err(|_| self.uncharge())
    }

    /// Queues a packet a program posts (NtSetIoCompletion): within the
    /// port owner's quota (STATUS_QUOTA_EXCEEDED: a program posting
    /// without taking runs out of its own quota, not the kernel's
    /// memory), else STATUS_NO_MEMORY without memory.
    pub fn post(&mut self, packet: CompletionPacket) -> Result<(), NtStatus> {
        self.charge(true)?;
        self.push_inner(packet, false).map_err(|_| {
            self.uncharge();
            NtStatus::NO_MEMORY
        })
    }

    /// Keeps room for one packet a request in progress will post (charged
    /// as a queued packet, whatever the limit).
    pub fn reserve_slot(&mut self) -> Result<(), AllocError> {
        self.packets.reserve_slot()?;
        let _ = self.charge(false);
        Ok(())
    }

    /// Gives back a slot its request will not use.
    pub fn release_slot(&mut self) {
        self.packets.release_slot();
        self.uncharge();
    }

    /// Posts a request's packet into the slot reserved for it (no
    /// allocation).
    pub fn push_reserved(&mut self, packet: CompletionPacket) -> Result<(), AllocError> {
        self.push_inner(packet, true)
    }

    fn push_inner(
        &mut self,
        mut packet: CompletionPacket,
        reserved: bool,
    ) -> Result<(), AllocError> {
        packet.queued_t = crate::nt::platform::monotonic_ns();
        packet.queued_by = crate::events::current_client();
        if reserved {
            self.packets.push_reserved(packet)?;
        } else {
            self.packets.try_push(packet)?;
        }
        crate::events::emit(
            crate::events::Category::Ipc,
            "iocp post",
            format_args!(
                r#""port":{},"key":{},"ctx":{},"status":{},"bytes":{},"depth":{}"#,
                self.id,
                packet.key,
                packet.context,
                packet.status,
                packet.information,
                self.packets.len()
            ),
        );
        Ok(())
    }

    /// Takes the oldest packet for the calling thread (`iocp dequeue`, with
    /// who queued it and when, in the event stream).
    pub fn take(&mut self) -> Option<CompletionPacket> {
        let p = self.pop()?;
        crate::events::emit(
            crate::events::Category::Ipc,
            "iocp dequeue",
            format_args!(
                r#""port":{},"key":{},"ctx":{},"status":{},"bytes":{},"queued_t":{},"queued_by":{},"depth":{}"#,
                self.id,
                p.key,
                p.context,
                p.status,
                p.information,
                p.queued_t,
                p.queued_by,
                self.packets.len()
            ),
        );
        Some(p)
    }

    pub fn pop(&mut self) -> Option<CompletionPacket> {
        let p = (!self.packets.is_empty()).then(|| self.packets.remove(0))?;
        self.uncharge();
        Some(p)
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// The queued packets, oldest first.
    pub fn packets(&self) -> &[CompletionPacket] {
        &self.packets
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

/// An I/O completion port: waitable while packets are queued.
pub struct IoCompletion {
    pub dispatcher: Dispatcher,
    pub queue: IrqMutex<CompletionQueue>,
}

pub const TIMER_QUERY_STATE: u32 = 0x0001;
pub const TIMER_MODIFY_STATE: u32 = 0x0002;
pub const TIMER_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0x3;
pub const TIMER_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | TIMER_QUERY_STATE,
    write: READ_CONTROL | TIMER_MODIFY_STATE,
    execute: READ_CONTROL | SYNCHRONIZE,
    all: TIMER_ALL_ACCESS,
};

/// A waitable timer (`nt::timer` runs it).
pub struct Timer {
    pub dispatcher: Dispatcher,
    /// SynchronizationTimer: a satisfied wait resets it.
    pub synchronization: bool,
    pub state: IrqMutex<TimerState>,
    /// This timer among all timers (`Timer::serial`), as its queued APC
    /// is tagged (`UserApc::timer`).
    pub serial: u64,
}

impl Timer {
    /// A new timer's serial: never 0 (an APC of no timer), never reused.
    pub fn serial() -> u64 {
        static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Clone, Default)]
pub struct TimerState {
    /// Tick at which it expires next, if armed.
    pub due: Option<u64>,
    /// The expiry as asked for (NT system time); `due` is it rounded up to
    /// a tick. QueryTimer's RemainingTime comes from this one.
    pub due_time: u64,
    /// Ticks between expiries (0 = once).
    pub period: u64,
    /// The next expiry was asked for as an absolute system time: it
    /// follows changes of the system time (KeSetTimer's absolute due
    /// times); a periodic timer's later expiries are relative.
    pub absolute: bool,
    /// (thread, routine, context) of the APC to queue on expiry.
    pub apc: Option<(ObjectRef, u64, u64)>,
    /// A wake timer (NtSetTimer's ResumeTimer, SetWaitableTimer's
    /// fResume): the machine asleep when it is due is woken for it
    /// (`acpi::sleep`, the RTC's alarm).
    pub resume: bool,
}

pub const SYMBOLIC_LINK_QUERY: u32 = 0x0001;
pub const SYMBOLIC_LINK_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0x1;
pub const SYMBOLIC_LINK_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | SYMBOLIC_LINK_QUERY,
    write: READ_CONTROL,
    execute: READ_CONTROL | SYMBOLIC_LINK_QUERY,
    all: SYMBOLIC_LINK_ALL_ACCESS,
};

/// A symbolic link in the object namespace: lookups that reach it continue
/// at `target` (an absolute path).
pub struct SymbolicLink {
    pub target: Vec<u16>,
}

pub const DIRECTORY_QUERY: u32 = 0x0001;
pub const DIRECTORY_TRAVERSE: u32 = 0x0002;
pub const DIRECTORY_CREATE_OBJECT: u32 = 0x0004;
pub const DIRECTORY_CREATE_SUBDIRECTORY: u32 = 0x0008;
pub const DIRECTORY_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0xf;

pub const DIRECTORY_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | DIRECTORY_QUERY | DIRECTORY_TRAVERSE,
    write: READ_CONTROL | DIRECTORY_CREATE_OBJECT | DIRECTORY_CREATE_SUBDIRECTORY,
    execute: READ_CONTROL | DIRECTORY_QUERY | DIRECTORY_TRAVERSE,
    all: DIRECTORY_ALL_ACCESS,
};

pub const THREAD_TERMINATE: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
pub const THREAD_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xffff;

pub const THREAD_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | THREAD_QUERY_INFORMATION | 0x0008,
    write: READ_CONTROL | THREAD_TERMINATE | THREAD_SUSPEND_RESUME | 0x0034,
    execute: READ_CONTROL | SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION | 0x1000,
    all: THREAD_ALL_ACCESS,
};

pub const SECTION_QUERY: u32 = 0x0001;
pub const SECTION_MAP_WRITE: u32 = 0x0002;
pub const SECTION_MAP_READ: u32 = 0x0004;
pub const SECTION_MAP_EXECUTE: u32 = 0x0008;
pub const SECTION_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0x1f;

pub const SECTION_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | SECTION_QUERY | SECTION_MAP_READ,
    write: READ_CONTROL | SECTION_MAP_WRITE,
    execute: READ_CONTROL | SECTION_MAP_EXECUTE,
    all: SECTION_ALL_ACCESS,
};

pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xffff;

pub const PROCESS_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | PROCESS_QUERY_INFORMATION | 0x0010,
    write: READ_CONTROL | 0x0bea,
    execute: READ_CONTROL | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
    all: PROCESS_ALL_ACCESS,
};

/// An object directory: named children (see `nt::namespace`).
#[derive(Default)]
pub struct Directory {
    pub entries: IrqMutex<Vec<DirEntry>>,
}

pub struct DirEntry {
    pub name: Vec<u16>,
    pub object: ObjectRef,
}

// Objects already live in their own `KArc` allocation, so variant size
// differences only cost a little memory per object.
#[allow(clippy::large_enum_variant)]
pub enum ObjectBody {
    /// Console output: writes go to the kernel console.
    ConsoleOutput,
    ConsoleInput,
    Event(Event),
    Mutant(Mutant),
    Semaphore(Semaphore),
    SymbolicLink(SymbolicLink),
    IoCompletion(IoCompletion),
    Timer(Timer),
    Directory(Directory),
    /// Boxed: a thread is large (its saved register states), and every
    /// object is the size of the largest variant (nt::quota charges it).
    Thread(alloc::boxed::Box<super::thread::NtThread>),
    Section(super::section::Section),
    /// The file system volume (`\Device\HarddiskVolume1`, `\??\C:`).
    Volume,
    File(super::file::FileObject),
    Process(KArc<super::process::Process>),
    /// `\Device\Afd`: opening a name below it creates a socket endpoint.
    AfdDevice,
    /// An AFD socket endpoint (a SOCKET is a handle to one).
    Socket(super::afd::Endpoint),
    /// `\Device\NamedPipe`: NtCreateNamedPipeFile creates instances below
    /// it, opening a name below it connects to one.
    NamedPipeDevice,
    /// One end of a pipe.
    Pipe(super::pipe::PipeEnd),
    /// `\Device\Null` (`\??\NUL`, the DOS device NUL).
    NullDevice,
    /// `\Device\SharedGpuResource` (`\\.\SharedGpuResource`): the
    /// shared textures a Direct3D runtime hands over (nt::sharedgpu).
    SharedGpuDevice,
    /// An open of it, which one shared resource answers through.
    SharedGpuFile(super::sharedgpu::File),
    /// `\Device\GalaWlan`: the wireless interfaces wlanapi.dll asks
    /// about (nt::wlan).
    WlanDevice,
    /// An open of it: one wlanapi client session.
    WlanFile(super::wlan::File),
    /// `\Device\LCD` (`\\.\LCD`): the panel's brightness (nt::lcd).
    LcdDevice,
    /// An open of it. Signaled.
    Lcd(Dispatcher),
    /// `\Device\Serial<n>` (`\??\COM<n+1>`): the serial port of index
    /// n in nt::serial's list.
    SerialDevice(u8),
    /// An open of it (one at a time): the program's handle to the port.
    SerialFile(super::serial::File),
    /// A program's sound stream (GalaSound's OPEN; nt::sound): one of
    /// the sound device's streams, released with the last handle.
    SoundStream(super::sound::File),
    /// `\Device\Gpu0` (`\\.\Gpu0`): the GPU for Windows programs
    /// (nt::gpu), present with `amdgpu=`.
    GpuDevice,
    /// An open of it: one `gpu::open::DrmFile`, shared by its handles.
    GpuFile(super::gpu::File),
    /// A GPU object exported to a handle: a buffer object (a Section), a
    /// sync object or a sync file (nt::gpu).
    GpuExport(super::gpu::Export),
    /// `\Device\Mup` (`\??\UNC`): UNC paths; WSL's servers (nt::wslfs).
    MupDevice,
    /// An HTTP request the host carries (GalaHttpOpen's handle;
    /// nt::hosthttp).
    HostHttp(super::hosthttp::Exchange),
    /// `\Device\Harddisk0\DR0` (`\??\PhysicalDrive0`): the disk, or
    /// `\Device\Harddisk0\PartitionN`: one of its partitions (nt::disk).
    DiskDevice(super::disk::Range),
    /// An open of the disk: raw sector access.
    Disk(super::disk::DiskFile),
    /// An open of the volume itself (`\\.\C:`, `\??\Volume{...}` without a
    /// path below it): its information and IOCTLs. Signaled.
    VolumeFile(Dispatcher),
    /// An open of `\Device\Null`: reads are at end of file, writes are
    /// discarded. Signaled (waits on it return at once).
    Null(Dispatcher),
    /// An open registry key (`\Registry\...`).
    Key(super::registry::KeyObject),
    /// A job object (nt::job).
    Job(super::job::Job),
    KeyedEvent(super::keyed_event::KeyedEvent),
    /// An access token (nt::token).
    Token(super::token::Token),
    /// A window station (nt::winsta).
    WindowStation(super::winsta::WindowStation),
    /// A desktop of a window station (nt::winsta).
    Desktop(super::winsta::Desktop),
    /// A connection to the service control manager (nt::scm).
    ScManager(super::scm::ScManager),
    /// A service handle (nt::scm).
    Service(super::scm::ServiceObject),
}

/// Where a named object lives in the namespace.
pub struct ObjectName {
    pub parent: ObjectRef,
    pub name: Vec<u16>,
}

pub struct KObject {
    pub body: ObjectBody,
    /// Set while the object is linked into a directory.
    pub name: IrqMutex<Option<ObjectName>>,
    /// Open handles; a non-permanent named object leaves the namespace
    /// when this drops to zero.
    handle_count: AtomicUsize,
    /// Permanent objects stay named without handles (system directories).
    pub permanent: bool,
    /// Its security descriptor (self-relative; nt::security), if assigned
    /// (files and keys keep theirs on their nodes).
    pub security: IrqMutex<Option<Vec<u8>>>,
    /// What it costs, charged to the process that first held a handle to
    /// it (nt::quota); given back when the object goes.
    pub quota: IrqMutex<Option<super::quota::Charge>>,
}

pub type ObjectRef = KArc<KObject>;

impl KObject {
    pub fn new(body: ObjectBody) -> Result<ObjectRef, AllocError> {
        Self::with_permanence(body, false)
    }

    pub fn with_permanence(body: ObjectBody, permanent: bool) -> Result<ObjectRef, AllocError> {
        KArc::try_new(KObject {
            body,
            name: IrqMutex::new(None),
            handle_count: AtomicUsize::new(0),
            permanent,
            security: IrqMutex::new(None),
            quota: IrqMutex::new(None),
        })
    }

    pub fn handle_count(&self) -> usize {
        self.handle_count.load(Ordering::Acquire)
    }

    /// Counts a handle (or a `NamePin`).
    fn add_handle(&self) {
        self.handle_count.fetch_add(1, Ordering::AcqRel);
    }

    /// Lets go of a handle entry `HandleTable::replace` gave back (a
    /// parked handle), as closing it would.
    pub fn release_parked(entry: HandleEntry) {
        Self::drop_handle(&entry.object);
        Self::after_close(&entry.object);
    }

    /// Uncounts a handle (or a `NamePin`); removes the object's name when
    /// that was the last and it is not permanent. `namespace::unlink`
    /// looks at the count again under the namespace's lock, so an open by
    /// name that pinned the object meanwhile keeps the name.
    fn drop_handle(object: &ObjectRef) {
        let last = object.handle_count.fetch_sub(1, Ordering::AcqRel) == 1;
        if last && !object.permanent {
            super::namespace::unlink(object);
            // A desktop's name is its station's (nt::winsta).
            super::winsta::desktop_closed(object);
        }
        // Threads waiting in NtRemoveIoCompletion on a port whose last
        // handle closed end their wait (STATUS_ABANDONED_WAIT_0, as on
        // Windows): woken here, they find no handle (`wait::is_signaled`).
        if last && matches!(object.body, ObjectBody::IoCompletion(_)) {
            super::wait::set_signal(object, 1);
        }
    }

    /// What the end of an object's last handle does to others, and so not
    /// under the lock of the table it was in (`ClosedHandle`): a job ends
    /// its processes. The count is looked at again: a job opened by name
    /// meanwhile goes on.
    fn after_close(object: &ObjectRef) {
        if matches!(object.body, ObjectBody::Job(_)) && object.handle_count() == 0 {
            super::job::closed(object);
        }
    }
}

/// An object found or created by name, counted as a handle from the moment
/// the namespace's lock (under which it was found) was let go until its
/// real handle exists (or the open fails and this is dropped). Without it
/// a concurrent close of the object's last handle removed the name in
/// between: the opener was left with an unnamed object, and a creator's
/// new object could lose its name before the creator's handle existed
/// (smprace_test). Made by `namespace::lookup_pinned`/`create_pinned`
/// (under the namespace's lock) and for desktops by their station, whose
/// list is their namespace (nt::winsta, under that list's lock); dropped
/// outside it.
pub struct NamePin(ObjectRef);

impl NamePin {
    /// Pins `object`; the caller holds the lock it was found under, or a
    /// handle to it.
    pub(super) fn new(object: ObjectRef) -> NamePin {
        object.add_handle();
        NamePin(object)
    }
}

impl core::ops::Deref for NamePin {
    type Target = ObjectRef;

    fn deref(&self) -> &ObjectRef {
        &self.0
    }
}

impl Drop for NamePin {
    fn drop(&mut self) {
        KObject::drop_handle(&self.0);
        KObject::after_close(&self.0);
    }
}

impl KObject {
    pub fn type_name(&self) -> &'static str {
        match self.body {
            ObjectBody::ConsoleInput | ObjectBody::ConsoleOutput => "File",
            ObjectBody::Event(_) => "Event",
            ObjectBody::Mutant(_) => "Mutant",
            ObjectBody::Semaphore(_) => "Semaphore",
            ObjectBody::SymbolicLink(_) => "SymbolicLink",
            ObjectBody::IoCompletion(_) => "IoCompletion",
            ObjectBody::Timer(_) => "Timer",
            ObjectBody::Directory(_) => "Directory",
            ObjectBody::Thread(_) => "Thread",
            ObjectBody::Section(_) => "Section",
            ObjectBody::Volume => "Device",
            ObjectBody::File(_) => "File",
            ObjectBody::Process(_) => "Process",
            ObjectBody::AfdDevice => "Device",
            ObjectBody::Socket(_) => "File",
            ObjectBody::NamedPipeDevice => "Device",
            ObjectBody::Pipe(_) => "File",
            ObjectBody::NullDevice => "Device",
            ObjectBody::SharedGpuDevice => "Device",
            ObjectBody::SharedGpuFile(_) => "File",
            ObjectBody::WlanDevice => "Device",
            ObjectBody::WlanFile(_) => "File",
            ObjectBody::LcdDevice => "Device",
            ObjectBody::Lcd(_) => "File",
            ObjectBody::SerialDevice(_) => "Device",
            ObjectBody::SerialFile(_) => "File",
            ObjectBody::SoundStream(_) => "File",
            ObjectBody::GpuDevice => "Device",
            ObjectBody::GpuFile(_) => "File",
            ObjectBody::GpuExport(super::gpu::Export::Buffer(_)) => "Section",
            ObjectBody::GpuExport(super::gpu::Export::Syncobj(_)) => "GpuSyncObject",
            ObjectBody::GpuExport(super::gpu::Export::SyncFile(_)) => "GpuSyncFile",
            ObjectBody::MupDevice => "Device",
            ObjectBody::HostHttp(_) => "File",
            ObjectBody::Null(_) => "File",
            ObjectBody::DiskDevice(_) => "Device",
            ObjectBody::Disk(_) => "File",
            ObjectBody::VolumeFile(_) => "File",
            ObjectBody::Key(_) => "Key",
            ObjectBody::Job(_) => "Job",
            ObjectBody::KeyedEvent(_) => "KeyedEvent",
            ObjectBody::Token(_) => "Token",
            ObjectBody::WindowStation(_) => "WindowStation",
            ObjectBody::Desktop(_) => "Desktop",
            ObjectBody::ScManager(_) => "ScManager",
            ObjectBody::Service(_) => "Service",
        }
    }

    pub fn as_symbolic_link(&self) -> Option<&[u16]> {
        match &self.body {
            ObjectBody::SymbolicLink(l) => Some(&l.target),
            _ => None,
        }
    }

    pub fn as_directory(&self) -> Option<&Directory> {
        match &self.body {
            ObjectBody::Directory(d) => Some(d),
            _ => None,
        }
    }

    /// Signal state shared with waiters, for waitable objects.
    pub fn dispatcher(&self) -> Option<&Dispatcher> {
        match &self.body {
            ObjectBody::Event(e) => Some(&e.dispatcher),
            ObjectBody::Mutant(m) => Some(&m.dispatcher),
            ObjectBody::Semaphore(s) => Some(&s.dispatcher),
            ObjectBody::IoCompletion(c) => Some(&c.dispatcher),
            ObjectBody::Timer(t) => Some(&t.dispatcher),
            ObjectBody::Thread(t) => Some(&t.dispatcher),
            ObjectBody::Process(p) => Some(&p.dispatcher),
            ObjectBody::Job(j) => Some(&j.dispatcher),
            ObjectBody::File(f) => Some(&*f.dispatcher),
            ObjectBody::Socket(e) => Some(&e.state.dispatcher),
            ObjectBody::Pipe(p) => Some(&*p.dispatcher),
            ObjectBody::Null(d) | ObjectBody::Lcd(d) => Some(d),
            ObjectBody::Disk(d) => Some(&d.dispatcher),
            ObjectBody::VolumeFile(d) => Some(d),
            ObjectBody::SharedGpuFile(f) => Some(&f.dispatcher),
            ObjectBody::WlanFile(f) => Some(&f.dispatcher),
            ObjectBody::GpuFile(f) => Some(&f.dispatcher),
            ObjectBody::SerialFile(f) => Some(&*f.dispatcher),
            ObjectBody::ConsoleInput
            | ObjectBody::ConsoleOutput
            | ObjectBody::Directory(_)
            | ObjectBody::SymbolicLink(_)
            | ObjectBody::Section(_)
            | ObjectBody::Volume
            | ObjectBody::AfdDevice
            | ObjectBody::NamedPipeDevice
            | ObjectBody::NullDevice
            | ObjectBody::SharedGpuDevice
            | ObjectBody::WlanDevice
            | ObjectBody::LcdDevice
            | ObjectBody::SerialDevice(_)
            | ObjectBody::SoundStream(_)
            | ObjectBody::GpuDevice
            | ObjectBody::GpuExport(_)
            | ObjectBody::MupDevice
            | ObjectBody::HostHttp(_)
            | ObjectBody::DiskDevice(_)
            | ObjectBody::Key(_)
            | ObjectBody::KeyedEvent(_)
            | ObjectBody::Token(_)
            | ObjectBody::WindowStation(_)
            | ObjectBody::Desktop(_)
            | ObjectBody::ScManager(_)
            | ObjectBody::Service(_) => None,
        }
    }

    pub fn mapping(&self) -> GenericMapping {
        match &self.body {
            ObjectBody::Event(_) => EVENT_MAPPING,
            ObjectBody::Mutant(_) => MUTANT_MAPPING,
            ObjectBody::Semaphore(_) => SEMAPHORE_MAPPING,
            ObjectBody::SymbolicLink(_) => SYMBOLIC_LINK_MAPPING,
            ObjectBody::IoCompletion(_) => IO_COMPLETION_MAPPING,
            ObjectBody::Timer(_) => TIMER_MAPPING,
            ObjectBody::Directory(_) => DIRECTORY_MAPPING,
            ObjectBody::Thread(_) => THREAD_MAPPING,
            ObjectBody::Section(_) | ObjectBody::GpuExport(super::gpu::Export::Buffer(_)) => {
                SECTION_MAPPING
            }
            ObjectBody::Volume
            | ObjectBody::File(_)
            | ObjectBody::AfdDevice
            | ObjectBody::Socket(_)
            | ObjectBody::NamedPipeDevice
            | ObjectBody::Pipe(_)
            | ObjectBody::NullDevice
            | ObjectBody::MupDevice
            | ObjectBody::HostHttp(_)
            | ObjectBody::Null(_)
            | ObjectBody::DiskDevice(_)
            | ObjectBody::Disk(_)
            | ObjectBody::SharedGpuDevice
            | ObjectBody::SharedGpuFile(_)
            | ObjectBody::WlanDevice
            | ObjectBody::WlanFile(_)
            | ObjectBody::LcdDevice
            | ObjectBody::Lcd(_)
            | ObjectBody::SerialDevice(_)
            | ObjectBody::SerialFile(_)
            | ObjectBody::SoundStream(_)
            | ObjectBody::GpuDevice
            | ObjectBody::GpuFile(_)
            | ObjectBody::GpuExport(_)
            | ObjectBody::VolumeFile(_) => FILE_MAPPING,
            ObjectBody::Process(_) => PROCESS_MAPPING,
            ObjectBody::Key(_) => super::registry::KEY_MAPPING,
            ObjectBody::Job(_) => super::job::JOB_MAPPING,
            ObjectBody::KeyedEvent(_) => super::keyed_event::KEYED_EVENT_MAPPING,
            ObjectBody::Token(_) => super::token::TOKEN_MAPPING,
            ObjectBody::WindowStation(_) => super::winsta::WINSTA_MAPPING,
            ObjectBody::Desktop(_) => super::winsta::DESKTOP_MAPPING,
            ObjectBody::ScManager(_) => super::scm::SCM_MAPPING,
            ObjectBody::Service(_) => super::scm::SERVICE_MAPPING,
            ObjectBody::ConsoleInput | ObjectBody::ConsoleOutput => GenericMapping {
                read: READ_CONTROL | SYNCHRONIZE | 0x89,
                write: READ_CONTROL | SYNCHRONIZE | 0x116,
                execute: READ_CONTROL | SYNCHRONIZE | 0xa0,
                all: FILE_ALL_ACCESS,
            },
        }
    }
}

/// A handle value as seen by user mode (multiples of 4, never 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle(pub u64);

impl Handle {
    /// `NtCurrentProcess()`.
    pub const CURRENT_PROCESS: Handle = Handle(u64::MAX);
    /// `NtCurrentThread()`.
    pub const CURRENT_THREAD: Handle = Handle(u64::MAX - 1);
}

/// SetHandleInformation's HANDLE_FLAG_PROTECT_FROM_CLOSE: NtClose refuses
/// the handle.
pub const OBJ_PROTECT_CLOSE: u32 = 0x01;
/// A child process made with bInheritHandles gets the handle
/// (HANDLE_FLAG_INHERIT).
pub const OBJ_INHERIT: u32 = 0x02;
/// As OBJ_PROTECT_CLOSE, for a handle that only its own call closes (a desktop's:
/// CloseDesktop). Set by the kernel and in no answer, and a duplicate or
/// a child's copy of the handle does not get it, as on Windows 11.
pub const OBJ_OWN_CLOSE: u32 = 0x8000_0000;

#[derive(Clone)]
pub struct HandleEntry {
    pub object: ObjectRef,
    /// Specific rights granted to this handle.
    pub access: u32,
    pub attributes: u32,
}

impl HandleEntry {
    /// Checks that the handle grants all of `required`.
    pub fn require(&self, required: u32) -> Result<&ObjectRef, NtStatus> {
        let kind = match self.object.body {
            ObjectBody::Thread(_) => Some(ImpliedKind::Thread),
            ObjectBody::Process(_) => Some(ImpliedKind::Process),
            _ => None,
        };
        if with_implied(self.access, kind) & required == required {
            Ok(&self.object)
        } else {
            Err(NtStatus::ACCESS_DENIED)
        }
    }
}

/// A handle taken out of its table (`HandleTable::close`), to be dropped
/// with the table's lock let go: what closing it does to others happens
/// then (`KObject::after_close`).
#[must_use]
pub struct ClosedHandle(HandleEntry);

impl core::ops::Deref for ClosedHandle {
    type Target = HandleEntry;

    fn deref(&self) -> &HandleEntry {
        &self.0
    }
}

impl Drop for ClosedHandle {
    fn drop(&mut self) {
        KObject::after_close(&self.0.object);
    }
}

/// All the handles of a table (`HandleTable::close_all`), to be dropped as
/// a `ClosedHandle` is.
#[must_use]
pub struct ClosedHandles(Vec<Option<HandleEntry>>);

impl Drop for ClosedHandles {
    fn drop(&mut self) {
        for entry in self.0.iter().flatten() {
            KObject::after_close(&entry.object);
        }
    }
}

/// Objects whose full query right grants the limited one too.
#[derive(Clone, Copy)]
enum ImpliedKind {
    Thread,
    Process,
}

/// `access` with the rights it implies: THREAD_QUERY_INFORMATION grants
/// THREAD_QUERY_LIMITED_INFORMATION, PROCESS_QUERY_INFORMATION grants
/// PROCESS_QUERY_LIMITED_INFORMATION (documented in "Thread Security and
/// Access Rights" and "Process Security and Access Rights").
fn with_implied(access: u32, kind: Option<ImpliedKind>) -> u32 {
    const THREAD_QUERY_INFORMATION: u32 = 0x0040;
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    match kind {
        Some(ImpliedKind::Thread) if access & THREAD_QUERY_INFORMATION != 0 => {
            access | THREAD_QUERY_LIMITED_INFORMATION
        }
        Some(ImpliedKind::Process) if access & PROCESS_QUERY_INFORMATION != 0 => {
            access | PROCESS_QUERY_LIMITED_INFORMATION
        }
        _ => access,
    }
}

/// A process's handles. With a quota block attached (`attach_quota`:
/// every process's table) each handle counts against the process's handle
/// limit and is charged to its paged pool quota, and the object of a new
/// handle is charged to the process unless it already is (nt::quota).
#[derive(Default)]
pub struct HandleTable {
    entries: Vec<Option<HandleEntry>>,
    quota: Option<KArc<Block>>,
}

fn slot(handle: Handle) -> Option<usize> {
    // The low two bits of a handle are ignored by NT (tag bits).
    usize::try_from((handle.0 >> 2).checked_sub(1)?).ok()
}

impl HandleTable {
    /// Charges the table's handles and their objects to `block` from now
    /// on, those it holds already without a limit (inherited handles).
    pub fn attach_quota(&mut self, block: KArc<Block>) {
        for entry in self.entries.iter().flatten() {
            charge_unchecked(&block, &entry.object);
        }
        self.quota = Some(block);
    }

    /// The quota block, if attached.
    pub fn quota(&self) -> Option<&KArc<Block>> {
        self.quota.as_ref()
    }

    /// Inserts a handle at the lowest free value. Fails with
    /// STATUS_INSUFFICIENT_RESOURCES at the process's handle limit,
    /// STATUS_QUOTA_EXCEEDED over its pool quota (the handle's entry, or
    /// the object if no process was charged for it yet) and
    /// STATUS_NO_MEMORY without memory; nothing is left charged then
    /// except a charge the object already had.
    pub fn insert(&mut self, entry: HandleEntry) -> Result<Handle, NtStatus> {
        if let Some(q) = &self.quota {
            q.add_handle(false).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            if let Err(e) = q.try_charge(Pool::Paged, quota::HANDLE_ENTRY) {
                q.remove_handle();
                return Err(quota::status(e));
            }
            if let Err(e) = quota::claim(&entry.object, q, true) {
                uncharge_entry(q);
                return Err(e);
            }
        }
        let object = entry.object.clone();
        let index = match self.entries.iter().position(Option::is_none) {
            Some(i) => {
                self.entries[i] = Some(entry);
                i
            }
            None => {
                if self.entries.try_push(Some(entry)).is_err() {
                    if let Some(q) = &self.quota {
                        uncharge_entry(q);
                    }
                    return Err(NtStatus::NO_MEMORY);
                }
                self.entries.len() - 1
            }
        };
        object.add_handle();
        Ok(Handle((index as u64 + 1) * 4))
    }

    /// Inserts `entry` at the handle value `handle` (inherited handles keep
    /// their values); fails if the slot is taken. Charged without a limit.
    pub fn insert_at(&mut self, handle: Handle, entry: HandleEntry) -> Result<(), AllocError> {
        let index = slot(handle).ok_or(AllocError)?;
        while self.entries.len() <= index {
            self.entries.try_push(None)?;
        }
        if self.entries[index].is_some() {
            return Err(AllocError);
        }
        if let Some(q) = &self.quota {
            charge_unchecked(q, &entry.object);
        }
        entry.object.add_handle();
        self.entries[index] = Some(entry);
        Ok(())
    }

    /// Every entry with its handle value.
    pub fn iter(&self) -> impl Iterator<Item = (Handle, &HandleEntry)> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.as_ref().map(|e| (Handle((i as u64 + 1) * 4), e)))
    }

    /// Inserts `object` with its full rights (used for kernel-created handles).
    pub fn insert_object(&mut self, object: ObjectRef) -> Result<Handle, NtStatus> {
        let access = object.mapping().all;
        self.insert(HandleEntry { object, access, attributes: 0 })
    }

    /// `insert_object` for a console's standard handle: one to inherit, as
    /// Windows makes them (user/stdhandles_test).
    pub fn insert_console(&mut self, object: ObjectRef) -> Result<Handle, NtStatus> {
        let access = object.mapping().all;
        self.insert(HandleEntry { object, access, attributes: OBJ_INHERIT })
    }

    /// Replaces a handle's attribute bits; false if there is no such handle.
    pub fn set_attributes(&mut self, handle: Handle, attributes: u32) -> bool {
        match self.entries.get_mut(slot(handle).unwrap_or(usize::MAX)) {
            Some(Some(entry)) => {
                entry.attributes = attributes;
                true
            }
            _ => false,
        }
    }

    pub fn get(&self, handle: Handle) -> Option<HandleEntry> {
        self.entries.get(slot(handle)?)?.clone()
    }

    /// Puts `entry` at handle value `handle` in place of what is there
    /// (nt::conattach swaps a process's standard handles so, in one hold
    /// of the table's lock); the entry it replaced, if any, whose object
    /// still counts it as a handle: the caller keeps it *parked*, then
    /// puts it back with `replace` or lets it go with
    /// `KObject::release_parked`, so a pipe the process wrote to is not
    /// seen closed while it is parked. Charged without a limit.
    pub fn replace(
        &mut self,
        handle: Handle,
        entry: HandleEntry,
    ) -> Result<Option<HandleEntry>, AllocError> {
        self.swap_in(handle, entry, true)
    }

    /// Puts a parked entry (one `replace` gave back) back at `handle`;
    /// what was there, parked in turn.
    pub fn put_back(
        &mut self,
        handle: Handle,
        parked: HandleEntry,
    ) -> Result<Option<HandleEntry>, AllocError> {
        self.swap_in(handle, parked, false)
    }

    fn swap_in(
        &mut self,
        handle: Handle,
        entry: HandleEntry,
        count: bool,
    ) -> Result<Option<HandleEntry>, AllocError> {
        let index = slot(handle).ok_or(AllocError)?;
        while self.entries.len() <= index {
            self.entries.try_push(None)?;
        }
        if let Some(q) = &self.quota {
            if self.entries[index].is_some() {
                uncharge_entry(q);
            }
            charge_unchecked(q, &entry.object);
        }
        if count {
            entry.object.add_handle();
        }
        Ok(self.entries[index].replace(entry))
    }

    /// Closes every handle (process teardown). The entries are returned so
    /// the caller can drop them outside the handle table lock.
    pub fn close_all(&mut self) -> ClosedHandles {
        let entries = core::mem::take(&mut self.entries);
        for entry in entries.iter().flatten() {
            self.uncount(entry);
        }
        ClosedHandles(entries)
    }

    /// NtClose: STATUS_HANDLE_NOT_CLOSABLE for a handle that is protected
    /// from it.
    pub fn close_unprotected(&mut self, handle: Handle) -> Result<ClosedHandle, NtStatus> {
        let entry = slot(handle).and_then(|i| self.entries.get(i)?.as_ref());
        match entry {
            None => Err(NtStatus::INVALID_HANDLE),
            Some(e) if e.attributes & (OBJ_PROTECT_CLOSE | OBJ_OWN_CLOSE) != 0 => {
                Err(NtStatus::HANDLE_NOT_CLOSABLE)
            }
            Some(_) => self.close(handle).ok_or(NtStatus::INVALID_HANDLE),
        }
    }

    pub fn close(&mut self, handle: Handle) -> Option<ClosedHandle> {
        let entry = self.entries.get_mut(slot(handle)?)?.take()?;
        self.uncount(&entry);
        Some(ClosedHandle(entry))
    }

    /// Takes a handle that leaves the table off the quota and off its
    /// object's count.
    fn uncount(&self, entry: &HandleEntry) {
        if let Some(q) = &self.quota {
            uncharge_entry(q);
        }
        KObject::drop_handle(&entry.object);
    }
}

/// A handle `block`'s table holds already, and its object, charged
/// without a limit.
fn charge_unchecked(block: &KArc<Block>, object: &ObjectRef) {
    let _ = block.add_handle(true);
    block.charge(Pool::Paged, quota::HANDLE_ENTRY);
    let _ = quota::claim(object, block, false);
}

/// Gives back what one handle entry was charged.
fn uncharge_entry(block: &Block) {
    block.release(Pool::Paged, quota::HANDLE_ENTRY);
    block.remove_handle();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_handle_stays_counted_until_it_is_put_back_or_released() {
        let pipe = KObject::new(ObjectBody::ConsoleInput).unwrap();
        let console = KObject::new(ObjectBody::ConsoleOutput).unwrap();
        let mut table = HandleTable::default();
        let h = table.insert_object(pipe.clone()).unwrap();
        let entry = |o: &ObjectRef| HandleEntry { object: o.clone(), access: 0, attributes: 0 };
        // Swapped: both objects count a handle (the old one is parked).
        let parked = table.replace(h, entry(&console)).unwrap().unwrap();
        assert!(KArc::ptr_eq(&table.get(h).unwrap().object, &console));
        assert_eq!((pipe.handle_count(), console.handle_count()), (1, 1));
        // Put back: the console's entry comes out parked in turn.
        let swapped = table.put_back(h, parked).unwrap().unwrap();
        assert!(KArc::ptr_eq(&table.get(h).unwrap().object, &pipe));
        KObject::release_parked(swapped);
        assert_eq!((pipe.handle_count(), console.handle_count()), (1, 0));
        // An empty slot: nothing comes out.
        let free = Handle(h.0 + 8);
        assert!(table.replace(free, entry(&console)).unwrap().is_none());
        assert_eq!(console.handle_count(), 1);
        assert!(table.replace(Handle(0), entry(&console)).is_err());
    }

    #[test]
    fn query_rights_imply_limited_query() {
        assert_eq!(with_implied(0x40, Some(ImpliedKind::Thread)), 0x840);
        assert_eq!(with_implied(0x400, Some(ImpliedKind::Process)), 0x1400);
        assert_eq!(with_implied(0x40, Some(ImpliedKind::Process)), 0x40);
        assert_eq!(with_implied(0x400, None), 0x400);
        assert_eq!(with_implied(0x20, Some(ImpliedKind::Thread)), 0x20);
    }

    #[test]
    fn queued_packets_are_charged_to_the_port_creator() {
        use crate::nt::quota::{Block, Pool, QUOTA_EXCEEDED};
        let block = Block::with_limits(4, "a.exe", 1 << 20, 3 * PACKET_COST, 100).unwrap();
        let used = || block.pool(Pool::NonPaged).0;
        let mut q = CompletionQueue::charged_to(block.clone());
        let p = |key| CompletionPacket::new(key, 0, 0, 0);
        assert_eq!(q.post(p(1)), Ok(()));
        assert_eq!(q.post(p(2)), Ok(()));
        // A slot kept for a request is charged as a packet.
        q.reserve_slot().unwrap();
        assert_eq!(used(), 3 * PACKET_COST);
        // A posted packet is refused over the quota, a completion is not.
        assert_eq!(q.post(p(3)), Err(QUOTA_EXCEEDED));
        q.push(p(4)).unwrap();
        q.push_reserved(p(5)).unwrap();
        assert_eq!(used(), 4 * PACKET_COST);
        // Taken packets give it back; the rest goes with the port.
        assert_eq!(q.take().map(|p| p.key), Some(1));
        assert_eq!(used(), 3 * PACKET_COST);
        drop(q);
        assert_eq!(used(), 0);
    }

    #[test]
    fn completion_queue_is_fifo() {
        let mut q = CompletionQueue::default();
        let p = |key| CompletionPacket::new(key, key * 2, 0, 1);
        q.push(p(1)).unwrap();
        q.push(p(2)).unwrap();
        assert_eq!(q.len(), 2);
        let key = |p: Option<CompletionPacket>| p.map(|p| (p.key, p.context));
        assert_eq!(key(q.pop()), Some((1, 2)));
        assert_eq!(key(q.take()), Some((2, 4)));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
        // Each port has its own number in the event stream.
        assert_ne!(CompletionQueue::default().id, q.id);
    }

    #[test]
    fn semaphore_and_mutant_counts() {
        assert_eq!(semaphore_release(0, 3, 2), Ok(2));
        assert_eq!(semaphore_release(2, 3, 2), Err(NtStatus::SEMAPHORE_LIMIT_EXCEEDED));
        assert_eq!(semaphore_release(2, 3, 0), Err(NtStatus::INVALID_PARAMETER));
        assert_eq!(
            semaphore_release(i32::MAX, i32::MAX, 1),
            Err(NtStatus::SEMAPHORE_LIMIT_EXCEEDED)
        );
        assert!(semaphore_counts_valid(2, 3));
        assert!(!semaphore_counts_valid(4, 3));
        assert!(!semaphore_counts_valid(0, 0));
        let free = MutantState::default();
        assert_eq!(free.current_count(), 1);
        let twice = MutantState { owner: Some(8), count: 2, abandoned: false };
        assert_eq!(twice.current_count(), -1);
    }

    fn console() -> ObjectRef {
        KObject::new(ObjectBody::ConsoleOutput).unwrap()
    }

    #[test]
    fn handles_are_multiples_of_four_and_reused() {
        let mut t = HandleTable::default();
        let a = t.insert_object(console()).unwrap();
        let b = t.insert_object(console()).unwrap();
        assert_eq!((a.0, b.0), (4, 8));
        assert!(t.get(b).is_some());
        assert!(t.get(Handle(b.0 | 3)).is_some(), "tag bits ignored");
        assert!(t.get(Handle(0)).is_none());
        assert!(t.get(Handle(12)).is_none());
        assert!(t.get(Handle::CURRENT_PROCESS).is_none());
        assert!(t.close(a).is_some());
        assert!(t.get(a).is_none());
        assert_eq!(t.insert_object(console()).unwrap(), a);
    }

    #[test]
    fn closing_drops_the_reference() {
        let mut t = HandleTable::default();
        let obj = console();
        let h = t.insert_object(obj.clone()).unwrap();
        assert_eq!(KArc::strong_count(&obj), 2);
        drop(t.close(h));
        assert_eq!(KArc::strong_count(&obj), 1);
    }

    #[test]
    fn handles_and_objects_are_charged_to_the_process() {
        use crate::nt::quota::{Block, HANDLE_ENTRY, Pool, QUOTA_EXCEEDED};
        let event = || {
            let d = Dispatcher::new(0);
            KObject::new(ObjectBody::Event(Event { kind: EventType::Notification, dispatcher: d }))
                .unwrap()
        };
        let one = quota::object_cost(&event());
        assert!(one.1 > 0 && one.0 == 0, "an event is nonpaged: {one:?}");
        // Room for three events and four handles' entries.
        let block = Block::with_limits(4, "a.exe", 4 * HANDLE_ENTRY, 3 * one.1, 4).unwrap();
        let mut t = HandleTable::default();
        t.attach_quota(block.clone());
        let a = t.insert_object(event()).unwrap();
        let b = t.insert_object(event()).unwrap();
        let c = t.insert_object(event()).unwrap();
        assert_eq!(block.pool(Pool::NonPaged).0, 3 * one.1);
        assert_eq!(block.pool(Pool::Paged).0, 3 * HANDLE_ENTRY);
        // A fourth object is over the nonpaged quota: nothing stays charged.
        assert_eq!(t.insert_object(event()), Err(QUOTA_EXCEEDED));
        assert_eq!(block.pool(Pool::Paged).0, 3 * HANDLE_ENTRY);
        assert_eq!(block.handles().0, 3);
        // A second handle to an object costs only its entry; the fifth
        // handle is over the handle limit.
        let shared = t.get(a).unwrap().object;
        let d = t.insert_object(shared.clone()).unwrap();
        assert_eq!(block.pool(Pool::NonPaged).0, 3 * one.1);
        assert_eq!(t.insert_object(shared.clone()), Err(NtStatus::INSUFFICIENT_RESOURCES));
        assert_eq!(block.handles(), (4, 4, 4));
        // Another process's handle to it charges that process the entry
        // only: the object stays charged to its first holder.
        let other = Block::with_limits(8, "b.exe", 1 << 20, 1 << 20, 100).unwrap();
        let mut u = HandleTable::default();
        u.attach_quota(other.clone());
        let e = u.insert_object(shared.clone()).unwrap();
        assert_eq!(other.pool(Pool::NonPaged).0, 0);
        assert_eq!(other.pool(Pool::Paged).0, HANDLE_ENTRY);
        // Closing gives back the entries; an object's charge goes with it.
        drop(t.close(b));
        drop(t.close(c));
        assert_eq!(block.pool(Pool::NonPaged).0, one.1);
        drop(t.close(a));
        drop(t.close(d));
        drop(shared);
        assert_eq!(block.pool(Pool::Paged).0, 0);
        assert_eq!(block.handles().0, 0);
        assert_eq!(block.pool(Pool::NonPaged).0, one.1, "b.exe still holds it");
        drop(u.close(e));
        assert_eq!(block.pool(Pool::NonPaged), (0, 3 * one.1, 3 * one.1));
        // Permanent objects are the system's.
        let dir = KObject::with_permanence(ObjectBody::Directory(Directory::default()), true);
        let h = u.insert_object(dir.unwrap()).unwrap();
        assert_eq!(other.pool(Pool::Paged).0, HANDLE_ENTRY);
        drop(u.close(h));
    }

    #[test]
    fn generic_mapping_and_access_checks() {
        let m = EVENT_MAPPING;
        assert_eq!(m.map(GENERIC_ALL), EVENT_ALL_ACCESS);
        assert_eq!(m.map(MAXIMUM_ALLOWED), EVENT_ALL_ACCESS);
        assert_eq!(m.map(GENERIC_READ), READ_CONTROL | EVENT_QUERY_STATE);
        assert_eq!(m.map(SYNCHRONIZE | 0x8000), SYNCHRONIZE, "undefined bits dropped");
        let e = HandleEntry { object: console(), access: SYNCHRONIZE, attributes: 0 };
        assert!(e.require(SYNCHRONIZE).is_ok());
        assert_eq!(e.require(EVENT_MODIFY_STATE).err(), Some(NtStatus::ACCESS_DENIED));
    }
}
