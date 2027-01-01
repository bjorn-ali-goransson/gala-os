//! KUSER_SHARED_DATA: the read-only page every process sees at 0x7FFE0000.
//!
//! Field offsets are from the public KUSER_SHARED_DATA definition
//! (Microsoft documentation, WDK/mingw-w64 ntddk.h). Values describe the
//! pinned build (Windows 11 24H2, 26100). Time fields are KSYSTEM_TIMEs,
//! written High2Time, LowPart, High1Time so readers can detect tearing.

use super::platform;
use super::platform::PageFlags;
use super::platform::{SharedPage, UserSpace};
use super::vad::{self, Vad};
use crate::sync::IrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};

pub const ADDRESS: u64 = 0x7ffe_0000;

const TICK_COUNT_LOW_DEPRECATED: usize = 0x000;
const TICK_COUNT_MULTIPLIER: usize = 0x004;
const INTERRUPT_TIME: usize = 0x008;
const SYSTEM_TIME: usize = 0x014;
const TIME_ZONE_BIAS: usize = 0x020;
pub(in crate::nt) const IMAGE_NUMBER_LOW: usize = 0x02c;
pub(in crate::nt) const IMAGE_NUMBER_HIGH: usize = 0x02e;
const NT_SYSTEM_ROOT: usize = 0x030;
const NT_BUILD_NUMBER: usize = 0x260;
const NT_PRODUCT_TYPE: usize = 0x264;
const PRODUCT_TYPE_IS_VALID: usize = 0x268;
pub(in crate::nt) const NATIVE_PROCESSOR_ARCHITECTURE: usize = 0x26a;
const NT_MAJOR_VERSION: usize = 0x26c;
const NT_MINOR_VERSION: usize = 0x270;
/// The session the console shows (WTSGetActiveConsoleSessionId).
const ACTIVE_CONSOLE_ID: usize = 0x2d8;
const NUMBER_OF_PHYSICAL_PAGES: usize = 0x2e8;
const QPC_FREQUENCY: usize = 0x300;
const TICK_COUNT: usize = 0x320;
const ACTIVE_PROCESSOR_COUNT: usize = 0x3c0;
const ACTIVE_GROUP_COUNT: usize = 0x3c4;
const NT_PRODUCT_WIN_NT: u32 = 1;
/// One tick = 1 ms: ms = TickCount * multiplier >> 24.
const TICK_MULTIPLIER: u32 = (1000 / platform::TICK_HZ as u32) << 24;
const SYSTEM_ROOT: &str = "C:\\Windows";

pub const MAJOR_VERSION: u32 = 10;
pub const MINOR_VERSION: u32 = 0;
pub const BUILD_NUMBER: u32 = 26100;

static PAGE: IrqMutex<Option<SharedPage>> = IrqMutex::new(None);
/// The tick count the page holds (written under PAGE's lock).
static PAGE_TICKS: AtomicU64 = AtomicU64::new(0);

fn write_ksystem_time(page: &SharedPage, offset: usize, value: u64) {
    let (low, high) = (value as u32, (value >> 32) as u32);
    page.write_u32(offset + 8, high); // High2Time
    page.write_u32(offset, low);
    page.write_u32(offset + 4, high); // High1Time
}

/// Creates the page and fills its constant fields.
pub fn init(physical_pages: u64) -> Result<(), platform::PagingError> {
    let page = SharedPage::new()?;
    page.write_u32(TICK_COUNT_MULTIPLIER, TICK_MULTIPLIER);
    write_ksystem_time(&page, TIME_ZONE_BIAS, 0); // UTC
    // The machine, its processor features and the XState configuration.
    super::abi::write_kuser_processor(&page);
    for (i, b) in SYSTEM_ROOT.bytes().enumerate() {
        page.write(NT_SYSTEM_ROOT + 2 * i, &u16::from(b).to_le_bytes());
    }
    page.write_u32(NT_BUILD_NUMBER, BUILD_NUMBER);
    page.write_u32(NT_PRODUCT_TYPE, NT_PRODUCT_WIN_NT);
    page.write(PRODUCT_TYPE_IS_VALID, &[1]);
    page.write_u32(NT_MAJOR_VERSION, 10);
    page.write_u32(NT_MINOR_VERSION, 0);
    page.write_u32(ACTIVE_CONSOLE_ID, super::session::CONSOLE);
    page.write_u32(NUMBER_OF_PHYSICAL_PAGES, physical_pages.min(u64::from(u32::MAX)) as u32);
    page.write(QPC_FREQUENCY, &platform::PERFORMANCE_FREQUENCY.to_le_bytes());
    page.write_u32(ACTIVE_PROCESSOR_COUNT, platform::online_count());
    page.write(ACTIVE_GROUP_COUNT, &[1]);
    update_page(&page, platform::ticks());
    *PAGE.lock() = Some(page);
    platform::set_tick_callback(on_tick);
    Ok(())
}

fn update_page(page: &SharedPage, ticks: u64) {
    // Never backwards (`catch_up` may have written a later tick first).
    if ticks < PAGE_TICKS.load(Ordering::Relaxed) {
        return;
    }
    PAGE_TICKS.store(ticks, Ordering::Relaxed);
    write_ksystem_time(page, INTERRUPT_TIME, platform::monotonic_ns() / 100);
    write_ksystem_time(page, SYSTEM_TIME, platform::system_time());
    // TickCount: TickCountQuad (u64) overlapping a KSYSTEM_TIME.
    write_ksystem_time(page, TICK_COUNT, ticks);
    page.write_u32(TICK_COUNT_LOW_DEPRECATED, ticks as u32);
}

fn on_tick(_ticks: u64) {
    // The tick count is read under the lock, as by `refresh_after`: a tick
    // that read the clock before a clock-control change cannot overwrite
    // the page after it shows the change.
    if let Some(page) = PAGE.lock().as_ref() {
        update_page(page, platform::ticks());
    }
}

/// Brings the page's clocks up to date if the tick callback is late, as
/// a thread ends a wait. In gala-um the callback runs on a host thread
/// that load can hold back for tens of milliseconds, so a program that
/// waited 30 ms for a timer could then read an older tick count
/// (GetTickCount64) than the one its wait ended at (kernel32_misc_test's
/// check 0x12 under load); Windows' tick count never lags its timers. In
/// the kernel the callback runs in the tick interrupt itself, so this
/// finds the page current.
pub fn catch_up() {
    // Not while recording or replaying: whether the page is behind
    // depends on timing, so the clock readings this makes on the
    // program's thread would differ between the record and the replay.
    if crate::replay::on() {
        return;
    }
    let now = platform::ticks();
    if now <= PAGE_TICKS.load(Ordering::Relaxed) {
        return;
    }
    if let Some(page) = PAGE.lock().as_ref() {
        // Read again under the lock (as `on_tick` does).
        update_page(page, platform::ticks());
    }
}

/// Shows at least the interrupt time `ns` (a monotonic time that has
/// come) on the page. A wait until a time of its own, not a tick's, may
/// end between two ticks: the program then reads the clock of the tick
/// before, and finds its wait ended early (gpu_test).
pub fn reach(ns: u64) {
    // Not while recording or replaying, as in `catch_up`.
    if crate::replay::on() {
        return;
    }
    if let Some(page) = PAGE.lock().as_ref()
        && platform::monotonic_ns() >= ns
    {
        update_page(page, platform::ticks());
    }
}

/// Runs `change` (a clock-control request) and shows its effect on the
/// page at once, under the page's lock.
pub fn refresh_after<R>(change: impl FnOnce() -> R) -> R {
    let page = PAGE.lock();
    let result = change();
    if let Some(page) = page.as_ref() {
        // A clock-control change may move the clock back.
        PAGE_TICKS.store(0, Ordering::Relaxed);
        update_page(page, platform::ticks());
    }
    result
}

/// ActiveConsoleId: the session the console shows now (a console switch;
/// 0xFFFFFFFF while one is under way, as WTSGetActiveConsoleSessionId
/// documents).
pub fn set_active_console(id: u32) {
    if let Some(page) = PAGE.lock().as_ref() {
        page.write_u32(ACTIVE_CONSOLE_ID, id);
    }
}

/// Maps the page read-only into a new address space and records it in
/// the VAD.
/// Maps the page alone (its VAD entry exists: a process a kernel handover
/// carried over).
pub fn map_page(space: &mut UserSpace) -> Result<(), super::status::NtStatus> {
    use super::status::NtStatus;
    let guard = PAGE.lock();
    let page = guard.as_ref().ok_or(NtStatus::NO_MEMORY)?;
    let flags = PageFlags { user: true, global: false, ..PageFlags::KERNEL_RO };
    space.map_shared(ADDRESS, page, flags).map_err(|_| NtStatus::NO_MEMORY)
}

pub fn map_into(space: &mut UserSpace, vad: &mut Vad) -> Result<(), super::status::NtStatus> {
    use super::status::NtStatus;
    let guard = PAGE.lock();
    let page = guard.as_ref().ok_or(NtStatus::NO_MEMORY)?;
    vad.reserve(Some(ADDRESS), 0x1000, vad::PAGE_READONLY, vad::MEM_PRIVATE, false)?;
    vad.commit(ADDRESS, 0x1000, vad::PAGE_READONLY)?;
    let flags = PageFlags { user: true, global: false, ..PageFlags::KERNEL_RO };
    space.map_shared(ADDRESS, page, flags).map_err(|_| NtStatus::NO_MEMORY)
}
