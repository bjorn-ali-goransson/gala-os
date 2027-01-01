//! galavm's Windows backend: the machine on Windows Hypervisor Platform
//! (`WinHvPlatform.dll`, the `WHv*` API Hyper-V offers programs; ROADMAP
//! HV step 2). The hypervisor emulates every processor's local APIC (in
//! x2APIC mode: the kernel's timer and IPIs) and halts it when the guest
//! has nothing to do; port I/O comes back here, on the processor's thread,
//! and unlike KVM the instruction is left to the program: `portio`
//! emulates it, string instructions included, and RIP is moved past it
//! here.
//!
//! WinHvPlatform.dll is loaded when the machine starts, not imported:
//! it exists only where the Windows Hypervisor Platform feature is on,
//! and an import would stop galavm.exe from starting at all without it,
//! where this says what to turn on.
//!
//! From Microsoft's documentation; what it does not say is checked and
//! logged on the way (HV step 2's open points in ROADMAP).

// windows-sys names the WHv constants as Microsoft's headers do.
#![allow(non_upper_case_globals)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::Hypervisor::*;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::core::HRESULT;

use crate::boot::{self, Entry, Report};
use crate::devices::{Action, Ports};
use crate::memory::Ram;
use crate::mmio;
use crate::output::say;
use crate::pci::Pci;
use crate::portio;
use crate::processors::Shared;
use crate::samples::{self, Stopped, Ticker};
use crate::screen::{self, Screen};
use crate::whpbits;

/// Host memory for the guest's RAM: committed, zeroed by Windows, its
/// pages made on first touch.
pub struct Mapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the allocation is owned by one `Mapping` and only reached
// through it (or by the guest).
unsafe impl Send for Mapping {}

impl Mapping {
    pub fn new(len: usize) -> Result<Mapping, String> {
        // SAFETY: a fresh allocation; the result is checked.
        let ptr = unsafe {
            VirtualAlloc(std::ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
        };
        if ptr.is_null() {
            return Err(format!(
                "allocating {} MiB for the guest's RAM failed: {}",
                len >> 20,
                std::io::Error::last_os_error()
            ));
        }
        Ok(Mapping { ptr: ptr.cast(), len })
    }
}

impl AsMut<[u8]> for Mapping {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: our allocation of `len` bytes, alive as long as `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the allocation made in `new`, released once.
        unsafe { VirtualFree(self.ptr.cast(), 0, MEM_RELEASE) };
    }
}

type Partition = WHV_PARTITION_HANDLE;

/// On 16 bytes, as Microsoft's header aligns WHV_UINT128 and so whatever
/// holds one. windows-sys's declarations leave that out, while
/// WinHvPlatform.dll copies register values with aligned moves: an array
/// that the compiler happened to place 8 bytes off crashes inside the DLL.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Aligned<T>(T);

type Value = Aligned<WHV_REGISTER_VALUE>;

/// The WinHvPlatform.dll functions galavm calls, looked up by name.
type GetCapability = unsafe extern "system" fn(
    WHV_CAPABILITY_CODE,
    *mut core::ffi::c_void,
    u32,
    *mut u32,
) -> HRESULT;
type CreatePartition = unsafe extern "system" fn(*mut Partition) -> HRESULT;
type SetupPartition = unsafe extern "system" fn(Partition) -> HRESULT;
type DeletePartition = unsafe extern "system" fn(Partition) -> HRESULT;
type SetPartitionProperty = unsafe extern "system" fn(
    Partition,
    WHV_PARTITION_PROPERTY_CODE,
    *const core::ffi::c_void,
    u32,
) -> HRESULT;
type MapGpaRange = unsafe extern "system" fn(
    Partition,
    *const core::ffi::c_void,
    u64,
    u64,
    WHV_MAP_GPA_RANGE_FLAGS,
) -> HRESULT;
type QueryDirtyBitmap = unsafe extern "system" fn(Partition, u64, u64, *mut u64, u32) -> HRESULT;
type CreateVirtualProcessor = unsafe extern "system" fn(Partition, u32, u32) -> HRESULT;
type DeleteVirtualProcessor = unsafe extern "system" fn(Partition, u32) -> HRESULT;
type RunVirtualProcessor =
    unsafe extern "system" fn(Partition, u32, *mut core::ffi::c_void, u32) -> HRESULT;
type RequestInterrupt =
    unsafe extern "system" fn(Partition, *const WHV_INTERRUPT_CONTROL, u32) -> HRESULT;
type CancelRun = unsafe extern "system" fn(Partition, u32, u32) -> HRESULT;
type GetRegisters =
    unsafe extern "system" fn(Partition, u32, *const WHV_REGISTER_NAME, u32, *mut Value) -> HRESULT;
type SetRegisters = unsafe extern "system" fn(
    Partition,
    u32,
    *const WHV_REGISTER_NAME,
    u32,
    *const Value,
) -> HRESULT;
type GetCounters = unsafe extern "system" fn(
    Partition,
    u32,
    WHV_PROCESSOR_COUNTER_SET,
    *mut core::ffi::c_void,
    u32,
    *mut u32,
) -> HRESULT;
type AdviseGpaRange = unsafe extern "system" fn(
    Partition,
    *const WHV_MEMORY_RANGE_ENTRY,
    u32,
    WHV_ADVISE_GPA_RANGE_CODE,
    *const core::ffi::c_void,
    u32,
) -> HRESULT;

struct Api {
    module: HMODULE,
    get_capability: GetCapability,
    create_partition: CreatePartition,
    setup_partition: SetupPartition,
    delete_partition: DeletePartition,
    set_partition_property: SetPartitionProperty,
    map_gpa_range: MapGpaRange,
    query_dirty_bitmap: QueryDirtyBitmap,
    create_virtual_processor: CreateVirtualProcessor,
    delete_virtual_processor: DeleteVirtualProcessor,
    run_virtual_processor: RunVirtualProcessor,
    cancel_run: CancelRun,
    request_interrupt: RequestInterrupt,
    get_registers: GetRegisters,
    set_registers: SetRegisters,
    get_counters: GetCounters,
    advise_gpa_range: AdviseGpaRange,
}

/// Where the Windows Hypervisor Platform is turned on, for the errors
/// that say it is not.
const TURN_ON: &str = "turn on the Windows feature \"Windows Hypervisor Platform\" \
     (optionalfeatures.exe, or as administrator: dism /online /enable-feature \
     /featurename:HypervisorPlatform) and restart; virtualization must be on in \
     the firmware's settings";

impl Api {
    fn load() -> Result<Api, String> {
        let name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
        // SAFETY: a NUL-terminated name; System32 only, so no other copy
        // of the DLL is picked up.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module == 0 {
            return Err(format!(
                "WinHvPlatform.dll: {} -- {TURN_ON}",
                std::io::Error::last_os_error()
            ));
        }
        macro_rules! function {
            ($name:literal, $ty:ty) => {{
                // SAFETY: a NUL-terminated name in a module we loaded.
                let f = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                let Some(f) = f else {
                    return Err(format!("WinHvPlatform.dll has no {}", $name));
                };
                // SAFETY: the function of that name has the signature of
                // the field it is stored in (Microsoft's declaration, as
                // windows-sys gives it).
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f) }
            }};
        }
        Ok(Api {
            module,
            get_capability: function!("WHvGetCapability", GetCapability),
            create_partition: function!("WHvCreatePartition", CreatePartition),
            setup_partition: function!("WHvSetupPartition", SetupPartition),
            delete_partition: function!("WHvDeletePartition", DeletePartition),
            set_partition_property: function!("WHvSetPartitionProperty", SetPartitionProperty),
            map_gpa_range: function!("WHvMapGpaRange", MapGpaRange),
            query_dirty_bitmap: function!("WHvQueryGpaRangeDirtyBitmap", QueryDirtyBitmap),
            create_virtual_processor: function!(
                "WHvCreateVirtualProcessor",
                CreateVirtualProcessor
            ),
            delete_virtual_processor: function!(
                "WHvDeleteVirtualProcessor",
                DeleteVirtualProcessor
            ),
            run_virtual_processor: function!("WHvRunVirtualProcessor", RunVirtualProcessor),
            cancel_run: function!("WHvCancelRunVirtualProcessor", CancelRun),
            request_interrupt: function!("WHvRequestInterrupt", RequestInterrupt),
            get_registers: function!("WHvGetVirtualProcessorRegisters", GetRegisters),
            set_registers: function!("WHvSetVirtualProcessorRegisters", SetRegisters),
            get_counters: function!("WHvGetVirtualProcessorCounters", GetCounters),
            advise_gpa_range: function!("WHvAdviseGpaRange", AdviseGpaRange),
        })
    }

    /// A capability's first eight bytes (each galavm reads fits).
    fn capability(&self, code: WHV_CAPABILITY_CODE) -> Result<u64, String> {
        let mut value = 0u64;
        let mut written = 0u32;
        // SAFETY: an 8-byte buffer and its size.
        let hr =
            unsafe { (self.get_capability)(code, (&raw mut value).cast(), 8, &raw mut written) };
        check(hr, "WHvGetCapability")?;
        Ok(value)
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: the module `load` loaded, freed once.
        unsafe { FreeLibrary(self.module) };
    }
}

fn check(hr: HRESULT, what: &str) -> Result<(), String> {
    if hr < 0 { Err(format!("{what} failed: HRESULT {:#010x}", hr as u32)) } else { Ok(()) }
}

/// Gives the partition the pages of its RAM ahead of the guest, from a
/// thread of its own while the guest already runs. A page the guest is the
/// first to touch costs a way out to Windows, which finds, clears and maps
/// it: 10 us, eight times what the kernel's own part of a page fault
/// takes, and a browser's start touches 140,000. Here they come 512 to
/// 16,384 at a time for 0.4 us each. So the machine has all of
/// `--memory` from its start on, as one with memory chips does.
struct Filler {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Filled>>,
}

/// What the thread did: the bytes given, how long it took, and why it
/// stopped short, if it did.
struct Filled {
    bytes: u64,
    took: Duration,
    error: Option<String>,
}

/// A step of the filling: what `stop` waits for at most (about 7 ms).
const FILL_STEP: u64 = 64 << 20;

impl Filler {
    /// Fills `ranges` (guest-physical base and length), in their order.
    fn start(api: &Api, partition: Partition, ranges: Vec<(u64, u64)>) -> Filler {
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, advise) = (stop.clone(), api.advise_gpa_range);
        let fill = move || {
            let started = Instant::now();
            let mut filled = Filled { bytes: 0, took: Duration::ZERO, error: None };
            let steps = ranges.into_iter().flat_map(|(gpa, len)| {
                (0..len).step_by(FILL_STEP as usize).map(move |at| WHV_MEMORY_RANGE_ENTRY {
                    GuestAddress: gpa + at,
                    SizeInBytes: FILL_STEP.min(len - at),
                })
            });
            for step in steps {
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                let how = WHV_ADVISE_GPA_RANGE_POPULATE {
                    Flags: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS { AsUINT32: 0 },
                    AccessType: WHvMemoryAccessWrite,
                };
                // SAFETY: one range of the partition's RAM and the advice's
                // own structure; the partition is deleted only after this
                // thread was joined (`drop`).
                let hr = unsafe {
                    advise(
                        partition,
                        &raw const step,
                        1,
                        WHvAdviseGpaRangeCodePopulate,
                        (&raw const how).cast(),
                        size_of_val(&how) as u32,
                    )
                };
                if let Err(e) = check(hr, "WHvAdviseGpaRange") {
                    filled.error = Some(format!("{e}, at {:#x}", step.GuestAddress));
                    break;
                }
                filled.bytes += step.SizeInBytes;
            }
            filled.took = started.elapsed();
            filled
        };
        let thread = std::thread::Builder::new().name("memory".into()).spawn(fill).ok();
        Filler { stop, thread }
    }

    /// What was done, once it is over (None: not yet, or told already).
    fn finished(&mut self) -> Option<String> {
        let filled = self.thread.take_if(|t| t.is_finished())?.join().ok()?;
        let why = filled.error.map_or(String::new(), |e| {
            format!(" (the rest comes page by page, when the guest first touches it: {e})")
        });
        Some(format!("gave the guest {} MiB in {:?}{why}", filled.bytes >> 20, filled.took))
    }
}

impl Drop for Filler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A partition, deleted with its processors when dropped.
struct Machine<'a> {
    api: &'a Api,
    partition: Partition,
    /// How many have been made: 0 up to this.
    processors: u32,
}

impl Drop for Machine<'_> {
    fn drop(&mut self) {
        // SAFETY: the partition and processors `run` made, deleted once,
        // when no thread runs one any more.
        unsafe {
            for index in 0..self.processors {
                (self.api.delete_virtual_processor)(self.partition, index);
            }
            (self.api.delete_partition)(self.partition);
        }
    }
}

impl Machine<'_> {
    fn property<T>(
        &self,
        code: WHV_PARTITION_PROPERTY_CODE,
        value: &T,
        what: &str,
    ) -> Result<(), String> {
        // SAFETY: `value` is the property's type, its size given.
        let hr = unsafe {
            (self.api.set_partition_property)(
                self.partition,
                code,
                (value as *const T).cast(),
                size_of::<T>() as u32,
            )
        };
        check(hr, what)
    }
}

/// One of its processors.
struct Processor<'a> {
    m: &'a Machine<'a>,
    index: u32,
}

impl Processor<'_> {
    fn set(&self, names: &[WHV_REGISTER_NAME], values: &[Value]) -> Result<(), String> {
        // SAFETY: as many values as names.
        let hr = unsafe {
            (self.m.api.set_registers)(
                self.m.partition,
                self.index,
                names.as_ptr(),
                names.len() as u32,
                values.as_ptr(),
            )
        };
        check(hr, "WHvSetVirtualProcessorRegisters")
    }

    fn get<const N: usize>(&self, names: [WHV_REGISTER_NAME; N]) -> Result<[u64; N], String> {
        // SAFETY: a zeroed register value is a valid union value.
        let mut values: [Value; N] = unsafe { std::mem::zeroed() };
        // SAFETY: as many values as names.
        let hr = unsafe {
            (self.m.api.get_registers)(
                self.m.partition,
                self.index,
                names.as_ptr(),
                N as u32,
                values.as_mut_ptr(),
            )
        };
        check(hr, "WHvGetVirtualProcessorRegisters")?;
        // SAFETY: each of these registers is a 64-bit value.
        Ok(values.map(|v| unsafe { v.0.Reg64 }))
    }

    /// What the hypervisor did for the processor, by kind (count and
    /// time), and the processor's time: the guest's cost of being one.
    fn counters(&self) -> String {
        // SAFETY: plain integers, for which zeroes are valid.
        let mut i: WHV_PROCESSOR_INTERCEPT_COUNTERS = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let mut r: WHV_PROCESSOR_RUNTIME_COUNTERS = unsafe { std::mem::zeroed() };
        let mut written = 0;
        // SAFETY: each set's own structure and its size.
        let (a, b) = unsafe {
            (
                (self.m.api.get_counters)(
                    self.m.partition,
                    self.index,
                    WHvProcessorCounterSetIntercepts,
                    (&raw mut i).cast(),
                    size_of_val(&i) as u32,
                    &raw mut written,
                ),
                (self.m.api.get_counters)(
                    self.m.partition,
                    self.index,
                    WHvProcessorCounterSetRuntime,
                    (&raw mut r).cast(),
                    size_of_val(&r) as u32,
                    &raw mut written,
                ),
            )
        };
        if let Err(e) = check(a, "the intercept counters").and(check(b, "the run times")) {
            return e;
        }
        let mut kinds = [
            ("page invalidations", i.PageInvalidations),
            ("control registers", i.ControlRegisterAccesses),
            ("port I/O", i.IoInstructions),
            ("halts", i.HaltInstructions),
            ("CPUID", i.CpuidInstructions),
            ("MSRs", i.MsrAccesses),
            ("others", i.OtherIntercepts),
            ("pending interrupts", i.PendingInterrupts),
            ("emulated instructions", i.EmulatedInstructions),
            ("debug registers", i.DebugRegisterAccesses),
            ("page faults", i.PageFaultIntercepts),
            ("nested page faults", i.NestedPageFaultIntercepts),
            ("hypercalls", i.Hypercalls),
            ("RDPMC", i.RdpmcInstructions),
        ];
        kinds.sort_by_key(|k| std::cmp::Reverse(k.1.Time100ns));
        let kinds: Vec<String> = kinds
            .iter()
            .filter(|k| k.1.Count != 0)
            .map(|(name, c)| format!("{} {name} in {} us", c.Count, c.Time100ns / 10))
            .collect();
        format!(
            "ran {} ms, {} ms of it the hypervisor's: {}",
            r.TotalRuntime100ns / 10_000,
            r.HypervisorRuntime100ns / 10_000,
            kinds.join(", ")
        )
    }

    /// Where the processor was, for a failure's message.
    fn state(&self) -> String {
        let names = [
            WHvX64RegisterRip,
            WHvX64RegisterRsp,
            WHvX64RegisterRflags,
            WHvX64RegisterCr0,
            WHvX64RegisterCr2,
            WHvX64RegisterCr3,
            WHvX64RegisterCr4,
            WHvX64RegisterEfer,
        ];
        match self.get(names) {
            Ok([rip, rsp, rflags, cr0, cr2, cr3, cr4, efer]) => format!(
                "rip {rip:#x} rsp {rsp:#x} rflags {rflags:#x} cr0 {cr0:#x} cr2 {cr2:#x} \
                 cr3 {cr3:#x} cr4 {cr4:#x} efer {efer:#x}"
            ),
            Err(e) => format!("registers unreadable ({e})"),
        }
    }
}

fn segment(selector: u16, attributes: u16, limit: u32) -> Value {
    // SAFETY: a zeroed register value is a valid union value.
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Segment.Base = 0;
    v.Segment.Limit = limit;
    v.Segment.Selector = selector;
    v.Segment.Anonymous.Attributes = attributes;
    Aligned(v)
}

fn reg64(value: u64) -> Value {
    // SAFETY: as above.
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Reg64 = value;
    Aligned(v)
}

fn table(base: u64, limit: u16) -> Value {
    // SAFETY: as above.
    let mut v: WHV_REGISTER_VALUE = unsafe { std::mem::zeroed() };
    v.Table.Base = base;
    v.Table.Limit = limit;
    Aligned(v)
}

/// Whether the Windows Hypervisor Platform can run galavm here, and if
/// not, what to turn on (`galavm --probe`).
pub fn probe() -> Result<String, String> {
    let api = Api::load()?;
    if api.capability(WHvCapabilityCodeHypervisorPresent)? & 0xffff_ffff == 0 {
        return Err(format!("the Windows hypervisor is not running -- {TURN_ON}"));
    }
    let features = api.capability(WHvCapabilityCodeFeatures)?;
    if !whpbits::local_apic_emulation(features) {
        return Err(format!(
            "this Windows hypervisor does not emulate local APICs (features {features:#x}): \
             galavm needs it for the kernel's timer"
        ));
    }
    Ok(format!(
        "Windows Hypervisor Platform present, local APIC emulation (features {features:#x})"
    ))
}

/// Runs the machine until the guest exits through isa-debug-exit (its
/// status) or the machine fails (the reason, with the processor's state).
pub fn run(
    ram: &Ram,
    loaded: &Report,
    ports: &mut Ports,
    pci: Option<&Pci>,
    screen: Option<&Screen>,
    samples: Option<u32>,
) -> Result<i32, String> {
    let api = Api::load()?;
    say(format_args!("galavm: WHP: {}", probe()?));
    let shared = Shared::new(ram, loaded, ports, pci);
    let mut partition: Partition = 0;
    // SAFETY: an out pointer to a handle.
    check(unsafe { (api.create_partition)(&raw mut partition) }, "WHvCreatePartition")?;
    let mut m = Machine { api: &api, partition, processors: 0 };
    m.property(WHvPartitionPropertyCodeProcessorCount, &shared.count(), "the processor count")?;
    // The kernel finds x2APIC in CPUID and drives its APIC through MSRs.
    m.property(
        WHvPartitionPropertyCodeLocalApicEmulationMode,
        &WHvX64LocalApicEmulationModeX2Apic,
        "x2APIC emulation",
    )?;
    // That there is a hypervisor, which, and the clocks' rates, which the
    // kernel then need only check: Windows tells a guest none of it, so
    // these CPUIDs come here.
    let khz = |code| api.capability(code).map_or(0, |hz| (hz / 1000) as u32);
    let clocks = whpbits::Clocks {
        tsc_khz: khz(WHvCapabilityCodeProcessorClockFrequency),
        apic_khz: khz(WHvCapabilityCodeInterruptClockFrequency),
    };
    m.property(WHvPartitionPropertyCodeExtendedVmExits, &whpbits::CPUID_EXITS, "exits for CPUID")?;
    m.property(
        WHvPartitionPropertyCodeCpuidExitList,
        &whpbits::CPUID_LEAVES,
        "the CPUID leaves that exit",
    )?;
    // SAFETY: the partition made above.
    check(unsafe { (api.setup_partition)(m.partition) }, "WHvSetupPartition")?;
    for (gpa, off, len) in ram.ranges() {
        let flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        // SAFETY: inside the host allocation (ranges cover it), which
        // outlives the partition (dropped at the end of this function).
        let hr = unsafe {
            (api.map_gpa_range)(m.partition, ram.host().add(off as usize).cast(), gpa, len, flags)
        };
        check(hr, &format!("WHvMapGpaRange of {gpa:#x}+{len:#x}"))?;
    }
    // The devices' registers: the guest reads them by itself, its writes
    // come here.
    for (gpa, registers) in pci.iter().flat_map(|p| p.registers()) {
        let (host, len) = (registers.host().cast(), registers.size());
        // SAFETY: the registers' own mapping, which outlives the partition.
        let hr =
            unsafe { (api.map_gpa_range)(m.partition, host, gpa, len, WHvMapGpaRangeFlagRead) };
        check(hr, &format!("WHvMapGpaRange of a device at {gpa:#x}"))?;
    }
    // The devices' interrupts, as the message each is. Dropped before `m`,
    // and so before the partition is deleted, as is `_shown`.
    let (request, partition) = (api.request_interrupt, m.partition);
    let _connected = pci.map(|p| {
        p.interrupts().connect(Box::new(move |address, data| {
            let (bits, destination, vector) = whpbits::message(address, data);
            let control =
                WHV_INTERRUPT_CONTROL { _bitfield: bits, Destination: destination, Vector: vector };
            let size = size_of::<WHV_INTERRUPT_CONTROL>() as u32;
            // SAFETY: the interrupt's description and its size; the
            // partition lives as long as this is connected.
            let hr = unsafe { request(partition, &raw const control, size) };
            if let Err(e) = check(hr, "WHvRequestInterrupt") {
                say(format_args!("galavm: a device's {data:#x} to {address:#x}: {e}"));
            }
        }))
    });
    let mut _shown = None;
    if let Some(s) = screen {
        let len = s.mode().bytes();
        let flags =
            WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagTrackDirtyPages;
        // SAFETY: the screen's own mapping, which outlives the partition.
        let hr =
            unsafe { (api.map_gpa_range)(m.partition, s.host().cast(), screen::BASE, len, flags) };
        check(hr, "WHvMapGpaRange of the screen")?;
        let (query, partition) = (api.query_dirty_bitmap, m.partition);
        _shown = Some(s.attach(Box::new(move |pages| {
            let size = size_of_val(pages) as u32;
            // SAFETY: the bitmap and its size, a bit per page of the range;
            // the partition lives as long as this is attached.
            let hr = unsafe { query(partition, screen::BASE, len, pages.as_mut_ptr(), size) };
            check(hr, "WHvQueryGpaRangeDirtyBitmap")
        })));
    }
    // A processor's number is its APIC id.
    for index in 0..shared.count() {
        // SAFETY: the partition, set up for that many.
        let hr = unsafe { (api.create_virtual_processor)(m.partition, index, 0) };
        check(hr, &format!("WHvCreateVirtualProcessor of {index}"))?;
        m.processors += 1;
    }
    say(format_args!(
        "galavm: WHP: {} processor{}, {} MiB, entering the kernel at {:#x}",
        shared.count(),
        if shared.count() == 1 { "" } else { "s" },
        ram.size() >> 20,
        loaded.entry.rip
    ));
    // Dropped before `m` too.
    let mut filler =
        Filler::start(&api, partition, ram.ranges().iter().map(|r| (r.0, r.2)).collect());
    let (cancel, count) = (api.cancel_run, shared.count());
    // SAFETY: a processor of the partition, which is there until this
    // function ends, where nothing that kicks is left.
    let kick = move |index| _ = unsafe { cancel(partition, index, 0) };
    // And this: its thread is joined.
    let _ticker = samples.map(|hz| Ticker::start(hz, move || (0..count).for_each(kick)));
    let ended = shared.run(|index| Processor { m: &m, index }.run(&shared, clocks), kick);
    if let Some(done) = filler.finished() {
        say(format_args!("galavm: WHP: {done}"));
    }
    ended
}

impl Processor<'_> {
    /// An NMI to this processor.
    fn send_nmi(&self) -> Result<(), String> {
        // The bits: Type 8, DestinationMode 4 (0: by APIC id), TriggerMode
        // 4 (0: edge), TargetVtl 8.
        let control = WHV_INTERRUPT_CONTROL {
            _bitfield: WHvX64InterruptTypeNmi as u64,
            Destination: self.index,
            Vector: 0,
        };
        // SAFETY: the interrupt's description and its size.
        let hr = unsafe {
            (self.m.api.request_interrupt)(
                self.m.partition,
                &raw const control,
                size_of::<WHV_INTERRUPT_CONTROL>() as u32,
            )
        };
        check(hr, "WHvRequestInterrupt")
    }

    /// Enters the kernel with `entry`, the rest as at a processor's reset.
    fn enter(&self, entry: &Entry) -> Result<(), String> {
        let data = segment(entry.data_selector, whpbits::data_segment(), 0xffff_ffff);
        let registers = [
            (WHvX64RegisterCs, segment(entry.code_selector, whpbits::code_segment(), 0xffff_ffff)),
            (WHvX64RegisterDs, data),
            (WHvX64RegisterEs, data),
            (WHvX64RegisterFs, data),
            (WHvX64RegisterGs, data),
            (WHvX64RegisterSs, data),
            (WHvX64RegisterTr, segment(0, whpbits::tss_segment(), 0xffff)),
            (WHvX64RegisterLdtr, segment(0, whpbits::ldt_segment(), 0xffff)),
            (WHvX64RegisterGdtr, table(entry.gdt_base, entry.gdt_limit)),
            (WHvX64RegisterIdtr, table(0, 0)),
            (WHvX64RegisterCr0, reg64(entry.cr0)),
            (WHvX64RegisterCr3, reg64(entry.cr3)),
            (WHvX64RegisterCr4, reg64(entry.cr4)),
            (WHvX64RegisterEfer, reg64(entry.efer)),
            (WHvX64RegisterRsp, reg64(entry.rsp)),
            (WHvX64RegisterRdi, reg64(entry.rdi)),
            (WHvX64RegisterRflags, reg64(0x2)),
            (WHvX64RegisterRip, reg64(entry.rip)),
            // Not waiting for the startup IPI that a processor other than
            // the first begins with on a PC.
            (WHvRegisterInternalActivityState, reg64(0)),
        ];
        self.set(&registers.map(|r| r.0), &registers.map(|r| r.1))
    }

    /// Runs the guest on this processor until the machine is over.
    fn run(&self, shared: &Shared, clocks: whpbits::Clocks) -> Result<(), String> {
        let Some(entry) = shared.entry(self.index) else { return Ok(()) };
        self.enter(&entry)?;
        // The exits that came here and the time they took.
        let (mut exits, mut serving, mut halts) = (0u64, Duration::ZERO, 0u64);
        while !shared.over() {
            if shared.take_nmi(self.index) {
                self.send_nmi()?;
            }
            if shared.memory_wanted(self.index) {
                let [cr3] = self.get([WHvX64RegisterCr3])?;
                shared.read_wanted(cr3);
            }
            // SAFETY: a zeroed exit context is a valid value of it.
            let mut exit: Aligned<WHV_RUN_VP_EXIT_CONTEXT> = unsafe { std::mem::zeroed() };
            // SAFETY: the exit context and its size.
            let hr = unsafe {
                (self.m.api.run_virtual_processor)(
                    self.m.partition,
                    self.index,
                    (&raw mut exit.0).cast(),
                    size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32,
                )
            };
            check(hr, "WHvRunVirtualProcessor").map_err(|e| format!("{e}: {}", self.state()))?;
            let since = Instant::now();
            halts += u64::from(exit.0.ExitReason == WHvRunVpExitReasonX64Halt);
            self.serve(&exit.0, since, shared, clocks)?;
            (exits, serving) = (exits + 1, serving + since.elapsed());
        }
        say(format_args!(
            "galavm: WHP: processor {}: {}; {exits} exits served here in {} ms, {halts} of them \
             halts",
            self.index,
            self.counters(),
            serving.as_millis()
        ));
        Ok(())
    }

    /// Does the guest's write to a device, and moves it past the
    /// instruction. False: there is no device, or the instruction is none
    /// that `mmio` knows.
    fn store(
        &self,
        vp: &WHV_VP_EXIT_CONTEXT,
        exit: &WHV_MEMORY_ACCESS_CONTEXT,
        shared: &Shared,
    ) -> Result<bool, String> {
        let mut code = exit.InstructionBytes;
        let mut given = usize::from(exit.InstructionByteCount).min(code.len());
        if given == 0 {
            let [cr3] = self.get([WHvX64RegisterCr3])?;
            let at = vp.Cs.Base.wrapping_add(vp.Rip);
            given = boot::read_virtual(shared.ram, cr3, at, &mut code[..mmio::LONGEST]);
        }
        let Some(store) = mmio::store(&code[..given]) else { return Ok(false) };
        // The hypervisor numbers the general registers as the instructions
        // do.
        let register = |n: u8| self.get([WHvX64RegisterRax + i32::from(n)]).map(|[value]| value);
        let value = match store.value {
            mmio::Value::Register(n) => register(n)?,
            mmio::Value::High(n) => register(n)? >> 8,
            mmio::Value::Immediate(value) => value,
        };
        let size = usize::from(store.size);
        let Some(there) = shared.device_read(exit.Gpa, size) else { return Ok(false) };
        let mut old = [0; 8];
        old[..size].copy_from_slice(&there);
        let (value, flags) = store.result(u64::from_le_bytes(old), value, vp.Rflags);
        if !shared.device_write(exit.Gpa, &value.to_le_bytes()[..size]) {
            return Ok(false);
        }
        let rip = reg64(vp.Rip + u64::from(store.length));
        self.set(&[WHvX64RegisterRip, WHvX64RegisterRflags], &[rip, reg64(flags)])?;
        Ok(true)
    }

    /// Does what the guest left for at `since`.
    fn serve(
        &self,
        exit: &WHV_RUN_VP_EXIT_CONTEXT,
        since: Instant,
        shared: &Shared,
        clocks: whpbits::Clocks,
    ) -> Result<(), String> {
        let vp = &exit.VpContext;
        match exit.ExitReason {
            WHvRunVpExitReasonX64IoPortAccess => {
                // SAFETY: the exit reason says which member is filled.
                let io = unsafe { &exit.Anonymous.IoPortAccess };
                // SAFETY: the union's integer view.
                let info = unsafe { io.AccessInfo.AsUINT32 };
                let access = whpbits::io_access(info, io.PortNumber)?;
                let mut regs = portio::Regs {
                    rax: io.Rax,
                    rflags: vp.Rflags,
                    ds_base: io.Ds.Base,
                    es_base: io.Es.Base,
                    ..portio::Regs::default()
                };
                // The exit's own RCX, RSI and RDI are zeros unless the
                // instruction is a string one: they are read from the
                // processor, and only then.
                if access.string {
                    [regs.rcx, regs.rsi, regs.rdi, regs.cr3] = self.get([
                        WHvX64RegisterRcx,
                        WHvX64RegisterRsi,
                        WHvX64RegisterRdi,
                        WHvX64RegisterCr3,
                    ])?;
                } else if access.names_memory() {
                    [regs.cr3] = self.get([WHvX64RegisterCr3])?;
                }
                let action = shared
                    .ports(|ports| portio::emulate(access, &mut regs, shared.ram, ports))
                    .map_err(|e| format!("{e}: {}", self.state()))?;
                // The instruction is done: past it, with what it changed.
                let rip = vp.Rip + whpbits::instruction_length(vp._bitfield);
                let mut names = vec![WHvX64RegisterRip];
                let mut values = vec![reg64(rip)];
                for (register, value) in portio::written(access, &regs) {
                    names.push(match register {
                        portio::Written::Rax => WHvX64RegisterRax,
                        portio::Written::Rcx => WHvX64RegisterRcx,
                        portio::Written::Rsi => WHvX64RegisterRsi,
                        portio::Written::Rdi => WHvX64RegisterRdi,
                    });
                    values.push(reg64(value));
                }
                self.set(&names, &values)?;
                if let Action::Exit(status) = action {
                    shared.end(Ok(status));
                }
            }
            WHvRunVpExitReasonX64Cpuid => {
                // SAFETY: the exit reason says which member is filled.
                let c = unsafe { &exit.Anonymous.CpuidAccess };
                let windows = [
                    c.DefaultResultRax,
                    c.DefaultResultRbx,
                    c.DefaultResultRcx,
                    c.DefaultResultRdx,
                ]
                .map(|r| r as u32);
                let [eax, ebx, ecx, edx] = whpbits::cpuid(c.Rax as u32, windows, clocks);
                let rip = vp.Rip + whpbits::instruction_length(vp._bitfield);
                self.set(
                    &[
                        WHvX64RegisterRax,
                        WHvX64RegisterRbx,
                        WHvX64RegisterRcx,
                        WHvX64RegisterRdx,
                        WHvX64RegisterRip,
                    ],
                    &[
                        reg64(eax.into()),
                        reg64(ebx.into()),
                        reg64(ecx.into()),
                        reg64(edx.into()),
                        reg64(rip),
                    ],
                )?;
            }
            // With interrupts on, the hypervisor's APIC delivers the next
            // one on the next run.
            WHvRunVpExitReasonX64Halt => {
                if vp.Rflags & (1 << 9) == 0 && shared.halted_for_good() {
                    return Err(format!("halted with interrupts off: {}", self.state()));
                }
            }
            WHvRunVpExitReasonMemoryAccess => {
                // SAFETY: the exit reason says which member is filled.
                let mem = unsafe { &exit.Anonymous.MemoryAccess };
                // SAFETY: the union's integer view.
                let info = unsafe { mem.AccessInfo.AsUINT32 };
                if info & 3 == WHvMemoryAccessWrite as u32 && self.store(vp, mem, shared)? {
                    return Ok(());
                }
                let kind = ["a read", "a write", "an execute"].get((info & 3) as usize);
                return Err(format!(
                    "{} at {:#x} (guest virtual {:#x}), where there is no RAM and galavm \
                     models no device: {}",
                    kind.unwrap_or(&"an access"),
                    mem.Gpa,
                    mem.Gva,
                    self.state()
                ));
            }
            WHvRunVpExitReasonCanceled if shared.has_errand(self.index) => {}
            // Else only the ticker cancels: a sample.
            WHvRunVpExitReasonCanceled => {
                let [rbp, cr3, gs, other_gs] = self.get([
                    WHvX64RegisterRbp,
                    WHvX64RegisterCr3,
                    // A segment register, whose base comes first.
                    WHvX64RegisterGs,
                    WHvX64RegisterKernelGsBase,
                ])?;
                let user = vp.Cs.Selector & 3 == 3;
                let stopped = Stopped { user, rip: vp.Rip, rbp, cr3, gs: [gs, other_gs] };
                let sample = samples::event(shared.ram, self.index, &stopped);
                shared.ports(|ports| ports.event(since, sample));
            }
            WHvRunVpExitReasonUnrecoverableException => {
                return Err(format!("shut down (a triple fault): {}", self.state()));
            }
            WHvRunVpExitReasonInvalidVpRegisterValue => {
                return Err(format!(
                    "the hypervisor refused its registers (entry state): {}",
                    self.state()
                ));
            }
            other => {
                return Err(format!(
                    "an exit galavm does not handle (WHV_RUN_VP_EXIT_REASON {other:#x}): {}",
                    self.state()
                ));
            }
        }
        Ok(())
    }
}
