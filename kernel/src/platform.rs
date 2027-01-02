//! The kernel as the NT layer's platform (`nt::platform`): each trait
//! method forwards to the kernel subsystem that provides it.

use crate::arch::{cpu, interrupts, paging, smp, syscall, xstate};
use crate::nt::platform::{
    Clock, DiskError, Display, Firmware, Frame, Personality, SharedUserSpace, Smbios, SpawnError,
    Storage, SyscallFrame, ThreadId, Threads, TrapFrame, UserEntry, UserMemory, UserRegs,
    WakeReason, XState,
};
use crate::usb::serial::{Failure, Info, Line, Received};
use crate::{mm, sched, time};

/// The kernel, implementing `nt::platform`'s traits.
pub struct Kernel;

impl Clock for Kernel {
    const TICK_HZ: u64 = time::TICK_HZ;
    const PERFORMANCE_FREQUENCY: u64 = time::PERFORMANCE_FREQUENCY;

    fn ticks() -> u64 {
        time::ticks()
    }
    fn monotonic_ns() -> u64 {
        time::monotonic_ns()
    }
    fn system_time() -> u64 {
        time::system_time()
    }
    fn boot_system_time() -> u64 {
        time::boot_system_time()
    }
    fn set_tick_callback(callback: fn(u64)) {
        time::set_tick_callback(callback)
    }
    fn clock_control(op: crate::clockctl::Op) -> crate::clockctl::State {
        crate::clockctl::apply(op, time::raw_monotonic_ns(), time::boot_system_time())
    }
}

impl Threads for Kernel {
    fn last_user_rip(thread: ThreadId) -> Option<u64> {
        crate::time::last_user_rip(thread)
    }

    fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
        sched::spawn(name, entry, arg)
    }
    fn spawn_user(
        name: &'static str,
        entry: fn(usize),
        arg: usize,
        space: SharedUserSpace,
        gs_base: u64,
        personality: Personality,
        client: u64,
    ) -> Result<ThreadId, SpawnError> {
        sched::spawn_user(name, entry, arg, space, gs_base, personality, client)
    }
    fn current() -> ThreadId {
        sched::current()
    }
    fn set_object(object: Option<crate::nt::object::ObjectRef>) {
        sched::set_object(object)
    }
    fn object() -> Option<crate::nt::object::ObjectRef> {
        sched::object()
    }
    fn object_of(thread: ThreadId) -> Option<crate::nt::object::ObjectRef> {
        sched::object_of(thread)
    }
    fn ask(thread: ThreadId) {
        sched::ask(thread)
    }
    fn ask_all(on: bool) {
        sched::ask_all(on)
    }
    fn exit() -> ! {
        sched::exit()
    }
    fn yield_now() {
        sched::yield_now()
    }
    fn sleep_ms(ms: u64) {
        sched::sleep_ms(ms)
    }
    #[track_caller]
    fn prepare_wait(deadline: Option<u64>) {
        sched::prepare_wait(deadline)
    }
    fn thread_state(thread: ThreadId) -> u32 {
        sched::nt_thread_state(thread)
    }
    fn wait_as(class: crate::sched::WaitClass) {
        sched::wait_as(class)
    }
    fn waiting_for(note: crate::sched::stats::WaitNote) {
        sched::waiting_for(note)
    }
    fn thread_stats(f: &mut dyn FnMut(&crate::sched::ThreadStats)) {
        sched::thread_stats(f)
    }
    fn wait() -> WakeReason {
        sched::wait()
    }
    fn wake(id: ThreadId) {
        sched::wake(id)
    }
    fn interrupt(_id: ThreadId) {
        // Nothing to do: a thread in user mode reaches the hook at its next
        // timer tick (within 1 ms).
    }
    fn set_affinity(id: ThreadId, mask: u64) {
        sched::set_affinity(id, mask)
    }
    fn context_switches(id: ThreadId) -> u32 {
        sched::context_switches(id)
    }

    fn user_debug_regs(id: ThreadId) -> Option<crate::arch::x64_frames::DebugRegs> {
        sched::user_debug_regs(id)
    }
    fn set_user_debug_regs(id: ThreadId, debug: crate::arch::x64_frames::DebugRegs) -> bool {
        sched::set_user_debug_regs(id, debug)
    }

    fn note_debug_status() {
        sched::note_debug_status()
    }
    fn cpu_times(id: ThreadId) -> Option<sched::Times> {
        sched::cpu_times(id)
    }
    fn cpu_load(cpu: usize) -> Option<sched::Load> {
        sched::cpu_load(cpu)
    }
    #[inline]
    fn enter_kernel() -> u64 {
        sched::enter_kernel()
    }
    #[inline]
    fn leave_kernel() -> u64 {
        sched::leave_kernel()
    }
    fn current_cpu() -> u32 {
        sched::current_cpu()
    }
    fn online_count() -> u32 {
        smp::online_count()
    }
    fn online_mask() -> u64 {
        smp::online_mask()
    }
}

impl UserEntry for Kernel {
    fn set_syscall_handler(
        personality: Personality,
        name: &'static str,
        handler: fn(&mut SyscallFrame),
    ) {
        syscall::set_handler(personality, name, handler)
    }
    fn set_user_return_hook(hook: fn(&mut UserRegs, bool) -> bool) {
        syscall::set_user_return_hook(hook)
    }
    fn set_user_exception_handler(handler: fn(&mut TrapFrame, Option<u64>)) {
        interrupts::set_user_exception_handler(handler)
    }
    fn exception_name(vector: u8) -> &'static str {
        interrupts::exception_name(vector)
    }
    fn enter_user(regs: &UserRegs) -> ! {
        syscall::enter_user_regs(regs)
    }
    fn reissue_syscall(frame: &mut SyscallFrame) -> ! {
        syscall::reissue(frame)
    }
    fn continue_with(regs: UserRegs) {
        syscall::continue_with(regs)
    }
    fn xsave() -> XState {
        xstate::save()
    }
    fn xrstor(state: &XState) {
        xstate::restore(state)
    }
    fn set_mxcsr(value: u32) {
        xstate::set_mxcsr(value)
    }
    fn xstate_enabled() -> u64 {
        xstate::enabled()
    }
    fn user_bases() -> (u64, u64) {
        sched::user_bases()
    }
    fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
        sched::set_user_bases(fs, gs)
    }
    fn set_teb32(teb32: u64) -> bool {
        sched::set_teb32(teb32)
    }
}

impl UserMemory for Kernel {
    fn zeroed_frame() -> Option<Frame> {
        paging::UserSpace::zeroed_frame()
    }
    fn frame_with(data: &[u8]) -> Option<Frame> {
        paging::UserSpace::frame_with(data)
    }
    fn free_frame(frame: Frame) {
        // A section's page, which views mapped: an interpreted thread may
        // still be inside an access to it (`mm::reach`).
        crate::mm::reach::free_user_frame(frame);
    }
    fn frame_of_heap_page(addr: usize) -> Frame {
        // Heap pages live in the HHDM: the physical address is the offset.
        Frame::containing(addr as u64 - mm::hhdm_offset())
    }
    fn frame_stats() -> (u64, u64) {
        mm::frame_stats()
    }
    fn frame_span() -> u64 {
        mm::frame_span()
    }
}

/// Fills `buf` from the CPU's generator (RDRAND/RDSEED).
pub fn fill_from_cpu(buf: &mut [u8]) -> bool {
    for chunk in buf.chunks_mut(8) {
        let Some(word) = cpu::hw_random() else { return false };
        chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
    }
    true
}

impl crate::nt::platform::Entropy for Kernel {
    fn entropy_seeded() -> bool {
        false
    }
    fn fill_entropy(buf: &mut [u8]) -> bool {
        fill_from_cpu(buf)
    }
}

impl Storage for Kernel {
    fn disk_count() -> usize {
        crate::disk::count()
    }
    fn disk_sectors(disk: usize) -> u64 {
        crate::disk::sectors(disk)
    }
    fn disk_read(disk: usize, first: u64, buf: &mut [u8]) -> Result<(), DiskError> {
        crate::disk::read(disk, first, buf)
    }
    fn disk_write(disk: usize, first: u64, data: &[u8]) -> Result<(), DiskError> {
        crate::disk::write(disk, first, data)
    }
    fn disk_flush(disk: usize) -> Result<(), DiskError> {
        crate::disk::flush(disk)
    }
}

/// The firmware's SMBIOS table, as `init_firmware` left it at boot.
static SMBIOS: crate::sync::IrqMutex<Option<Smbios>> = crate::sync::IrqMutex::new(None);

/// Keeps the firmware's SMBIOS table for the NT layer to hand out
/// (GetSystemFirmwareTable). Called once, after the heap is up and while
/// the boot information is still at hand.
pub fn init_firmware(table: Smbios) {
    *SMBIOS.lock() = Some(table);
}

/// The firmware's SMBIOS table, if one was kept (the hardware report).
pub fn smbios_table() -> Option<&'static [u8]> {
    SMBIOS.lock().as_ref().map(|s| s.table)
}

/// The machine's network is AFD's (nt::afd): no host carries requests.
impl crate::nt::platform::Network for Kernel {}

/// The legacy serial ports beyond the log (x86-64's COM2; none on
/// aarch64 yet): `arch::uart`; and the USB serial adapters (`usb`).
impl crate::nt::platform::SerialPorts for Kernel {
    fn uart_count() -> usize {
        crate::arch::uart::count()
    }
    fn uart_describe(index: usize) -> Option<(u16, &'static str, u8)> {
        crate::arch::uart::describe(index)
    }
    fn uart_probe(index: usize) -> bool {
        crate::arch::uart::probe(index)
    }
    fn uart_read(index: usize, reg: u8) -> u8 {
        crate::arch::uart::read(index, reg)
    }
    fn uart_write(index: usize, reg: u8, value: u8) {
        crate::arch::uart::write(index, reg, value)
    }
    fn uart_route(index: usize, handler: fn(usize)) -> Option<crate::nt::platform::UartIrq> {
        let (gsi, vector, level, active_low) = crate::arch::uart::route(index, handler)?;
        Some(crate::nt::platform::UartIrq { gsi, vector, level, active_low })
    }
    fn uart_irq_enable(index: usize, on: bool) {
        crate::arch::uart::set_irq_enabled(index, on)
    }
    fn usb_serial_offered() -> bool {
        crate::usb::present()
    }
    fn usb_serial_generation() -> u32 {
        crate::usb::serial_generation()
    }
    fn usb_serial_ports(out: &mut [Info]) -> usize {
        crate::usb::serial_ports(out)
    }
    fn usb_serial_receive(id: u32, out: &mut [u8]) -> Result<Received, Failure> {
        crate::usb::serial_receive(id, out)
    }
    fn usb_serial_send(id: u32, data: &[u8]) -> Result<usize, Failure> {
        crate::usb::serial_send(id, data)
    }
    fn usb_serial_tx_idle(id: u32) -> Result<bool, Failure> {
        crate::usb::serial_tx_idle(id)
    }
    fn usb_serial_line(id: u32, line: &Line) -> Result<(), Failure> {
        crate::usb::serial_line(id, line)
    }
    fn usb_serial_modem(id: u32, dtr: bool, rts: bool) -> Result<(), Failure> {
        crate::usb::serial_modem(id, dtr, rts)
    }
    fn usb_serial_purge(id: u32, rx: bool, tx: bool) -> Result<(), Failure> {
        crate::usb::serial_purge(id, rx, tx)
    }
}

impl Firmware for Kernel {
    fn smbios() -> Option<Smbios> {
        *SMBIOS.lock()
    }
    fn restart_offered() -> bool {
        true
    }
    fn restart() {
        // The FADT's reset register first (ACPI's way), then the
        // architecture's own.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::acpi::reset();
        crate::arch::power::restart()
    }
    fn power_off_offered() -> bool {
        true
    }
    fn power_off() -> &'static str {
        // ACPI's S5 first (`\_PTS`, the sleep registers), then the
        // architecture's own way (aarch64: PSCI SYSTEM_OFF).
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            let why = crate::acpi::power_off();
            crate::info!(
                "power: ACPI did not turn the machine off ({why}): the architecture's way"
            );
        }
        crate::arch::power::power_off()
    }
    fn request_sleep(cause: &'static str, wakes_disabled: bool) -> Result<(), &'static str> {
        // ACPI's S3, taken by the boot thread as a handover (`acpi::sleep`).
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::sleep::request(cause, wakes_disabled)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (cause, wakes_disabled);
            Err("this architecture has no sleep")
        }
    }
    fn wake_timers() -> Result<(), &'static str> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::sleep::wake_timers()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        Err("this architecture has no sleep")
    }
    fn sleep_times() -> (u64, u64) {
        #[cfg(all(metal, target_arch = "x86_64"))]
        {
            crate::handover::sleep::times()
        }
        #[cfg(not(all(metal, target_arch = "x86_64")))]
        (0, 0)
    }
    fn power_status() -> crate::nt::platform::PowerStatus {
        // The firmware's AC adapters and batteries (`_PSR`, `_BST`).
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::power_status()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        crate::nt::platform::PowerStatus::default()
    }
    fn power_status_known() -> crate::nt::platform::PowerStatus {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::power_status_known()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        crate::nt::platform::PowerStatus::default()
    }
    fn backlight() -> Option<crate::nt::platform::Backlight> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::backlight()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        None
    }
    fn set_backlight(policy: u8, ac: u8, dc: u8, read: bool) -> Result<(), &'static str> {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::acpi::set_backlight(policy, ac, dc, read)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (policy, ac, dc, read);
            Err("no ACPI on this architecture")
        }
    }
    fn firmware_variables() -> bool {
        crate::arch::efi::available()
    }
    fn get_variable(name: &[u16], guid: &[u8; 16], data: &mut [u8]) -> (u64, usize, u32) {
        crate::arch::efi::get_variable(name, guid, data)
    }
    fn set_variable(name: &[u16], guid: &[u8; 16], attributes: u32, data: &[u8]) -> u64 {
        crate::arch::efi::set_variable(name, guid, attributes, data)
    }
}

/// The framebuffer once the desktop has taken it from the console.
static SCREEN: crate::sync::IrqMutex<Option<crate::boot::Framebuffer>> =
    crate::sync::IrqMutex::new(None);
/// The desktop has taken the screen (once: the console stops drawing).
static TAKEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The desktop's threads of its own: the one that reads the local
/// keyboard and mouse, and the one that runs its clock. Separate,
/// because the clock must go on where this kernel cannot read the
/// machine's input (no PS/2 controller, or USB devices alone).
fn start_local_input() {
    crate::input::start();
    crate::nt::desktop::start_clock();
}

/// The desktop takes the screen: the console stops drawing on the
/// framebuffer (with virtio-gpu it is not what is shown, and it is
/// dropped), the input and clock threads start.
fn take_screen() {
    if TAKEN.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let fb = crate::console::take_framebuffer();
    if crate::display::present() {
        start_local_input();
    } else if let Some(fb) = fb {
        *SCREEN.lock() = Some(fb);
        start_local_input();
    }
}

impl Display for Kernel {
    fn screen_size() -> Option<(u32, u32)> {
        // In the server profile nothing draws: whoever asks (the monitor's
        // EDID) gets the size, and the console keeps the screen.
        if crate::nt::desktop::server_profile() && !crate::display::present() {
            return crate::console::framebuffer_size();
        }
        take_screen();
        if crate::display::present() {
            return crate::display::size();
        }
        SCREEN.lock().as_ref().map(|fb| (fb.width() as u32, fb.height() as u32))
    }
    fn screen_write_row(x: u32, y: u32, rgb: &[u32]) {
        if crate::display::present() {
            crate::display::write_row(x, y, rgb);
        } else if let Some(fb) = SCREEN.lock().as_mut() {
            fb.write_row(x.into(), y.into(), rgb);
        }
    }
    fn screen_flush(x: u32, y: u32, w: u32, h: u32) {
        crate::display::flush(x, y, w, h);
    }
    /// galavm's, for the framebuffer; virtio-gpu has a pointer of its own,
    /// not used yet (ROADMAP GPU).
    #[cfg(target_arch = "x86_64")]
    fn pointer_taken() -> bool {
        crate::arch::hostpointer::taken() && !crate::display::present()
    }
    #[cfg(target_arch = "x86_64")]
    fn pointer_shape(
        size: (u32, u32),
        hot: (u32, u32),
        pixels: impl ExactSizeIterator<Item = u32>,
    ) {
        crate::arch::hostpointer::shape(size, hot, pixels);
    }
    #[cfg(target_arch = "x86_64")]
    fn pointer_place(at: Option<(u32, u32)>, by_mouse: bool) {
        crate::arch::hostpointer::place(at, by_mouse);
    }
    fn screen_changed() -> Option<(u32, u32)> {
        crate::display::poll()
    }
    /// The PS/2 input thread (also without a screen: a headless desktop,
    /// `presenter=`).
    fn local_input() {
        start_local_input();
    }
}
