//! The browser's platform (ROADMAP WA; docs/GALA_WEB.md): the NT layer
//! and its desktop inside a web page (or Node), built for
//! wasm32-unknown-unknown with `--features web` and driven by the
//! top-level `wasm/` crate and its JavaScript loader (wasm/js).
//!
//! `Web` implements `nt::platform`'s traits with the page's means, as
//! gala-um's `Um` does with a Linux process's: threads.rs (one Web Worker
//! per thread, waits with `memory.atomic.wait32`, the page's clocks),
//! memory.rs (a block of linear memory as physical memory, user spaces in
//! software), block.rs (the frame the page draws and the input it
//! brings) and js.rs (the imports: the log, the clock, random numbers,
//! Workers). The NT layer itself is the same code as in the kernel.
//!
//! Not yet (ROADMAP WA): user mode. Programs need the x86-64 user-mode
//! interpreter (milestone 2); until then entering user mode stops with a
//! panic that says so, and the start menu's programs are not started.
//! No disk, no network, no screen of its own (the console session's
//! desktop is shown by the Test presenter, whose frame the page copies to
//! a canvas).

// The platform's own bookkeeping allocates through std, infallibly (a
// failure aborts the module), as gala-um's does: the NT layer's
// allocations are the kernel's, fallible.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

pub mod block;
pub mod js;
pub mod memory;
pub mod threads;

use alloc::string::String;
use core::sync::atomic::AtomicU64;

use crate::arch::interrupts::TrapFrame;
use crate::arch::syscall::{SyscallFrame, UserRegs};
use crate::arch::xstate::XState;
use crate::mm::frame::Frame;
use crate::nt::platform::{
    Clock, DiskError, Display, Personality, SharedUserSpace, Storage, Threads, UserEntry,
    UserMemory,
};
use crate::sched::{SpawnError, ThreadId, WakeReason};

/// The browser's platform, implementing `nt::platform`'s traits.
pub struct Web;

impl crate::nt::platform::Firmware for Web {}

/// No screen of its own: `presenter=test` shows the console session's
/// desktop in a frame the page copies (`block`).
impl Display for Web {
    fn screen_size() -> Option<(u32, u32)> {
        None
    }
    fn screen_write_row(_: u32, _: u32, _: &[u32]) {}
    /// The page's input and the desktop's clock start with the console's
    /// desktop.
    fn local_input() {
        crate::nt::desktop::start_clock();
        if let Err(e) = threads::spawn("web input", block::input_thread, 0, || {}) {
            crate::error!("web: no input thread ({e:?}): the page's input goes nowhere");
        }
    }
    fn frame_placed(session: u32, pixels: usize, w: u32, h: u32, flushes: &AtomicU64) {
        if session == crate::nt::session::active_console() {
            block::frame_placed(session, pixels, w, h, flushes);
        }
    }
    fn frame_gone(pixels: usize) {
        block::frame_gone(pixels);
    }
}

/// Random numbers: the page's (crypto.getRandomValues).
impl crate::nt::platform::Entropy for Web {
    fn entropy_seeded() -> bool {
        false
    }
    fn fill_entropy(buf: &mut [u8]) -> bool {
        js::random(buf)
    }
}

/// No disk.
impl Storage for Web {
    fn disk_sectors() -> u64 {
        0
    }
    fn disk_read(_: u64, _: &mut [u8]) -> Result<(), DiskError> {
        Err(DiskError::OutOfRange)
    }
    fn disk_write(_: u64, _: &[u8]) -> Result<(), DiskError> {
        Err(DiskError::OutOfRange)
    }
    fn disk_flush() -> Result<(), DiskError> {
        Err(DiskError::OutOfRange)
    }
}

/// A helper thread of a core subsystem (`crate::runtime::spawn`).
pub fn spawn_helper(
    name: &'static str,
    entry: fn(usize),
    arg: usize,
) -> Result<ThreadId, SpawnError> {
    threads::spawn(name, entry, arg, || {})
}

pub fn sleep_ms(ms: u64) {
    threads::sleep_ms(ms)
}

/// The kernel's log (`console::print`): to the page's.
pub fn console_print(args: core::fmt::Arguments) {
    js::log(&alloc::fmt::format(args));
}

/// A program's console output (`console::write_bytes`).
pub fn console_write_bytes(bytes: &[u8]) {
    js::out(bytes);
}

/// A line that must get out (a panic, a crash).
pub fn console_emergency(args: core::fmt::Arguments, blank_before: bool) {
    let mut line = String::new();
    if blank_before {
        line.push('\n');
    }
    let _ = core::fmt::write(&mut line, args);
    line.push('\n');
    js::log(&line);
}

/// Where an injected failure happened (`failpoint::report`).
pub fn report_failure(point: &str, n: u64) {
    crate::warn!("failpoint: {point} #{n} failed here");
}

impl Clock for Web {
    const TICK_HZ: u64 = crate::runtime::TICK_HZ;
    const PERFORMANCE_FREQUENCY: u64 = crate::time::PERFORMANCE_FREQUENCY;

    fn ticks() -> u64 {
        threads::ticks()
    }
    fn monotonic_ns() -> u64 {
        threads::monotonic_ns()
    }
    fn system_time() -> u64 {
        threads::system_time()
    }
    fn boot_system_time() -> u64 {
        threads::boot_system_time()
    }
    fn set_tick_callback(callback: fn(u64)) {
        threads::start_ticks(callback)
    }
    fn clock_control(op: crate::clockctl::Op) -> crate::clockctl::State {
        threads::clock_control(op)
    }
}

/// What entering user mode says until the interpreter exists.
const NO_USER_MODE: &str =
    "web: user mode needs the x86-64 user-mode interpreter (ROADMAP WA milestone 2)";

impl Threads for Web {
    fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
        spawn_helper(name, entry, arg)
    }
    fn spawn_user(
        name: &'static str,
        _entry: fn(usize),
        _arg: usize,
        _space: SharedUserSpace,
        _gs_base: u64,
        _personality: Personality,
        _client: u64,
    ) -> Result<ThreadId, SpawnError> {
        crate::warn!("{NO_USER_MODE}: thread {name} not started");
        crate::nt::ledger::record("web", "a thread of a program (user mode)", 0);
        Err(SpawnError::NotInitialized)
    }
    fn current() -> ThreadId {
        threads::current()
    }
    fn exit() -> ! {
        threads::exit()
    }
    fn yield_now() {}
    fn sleep_ms(ms: u64) {
        sleep_ms(ms)
    }
    fn prepare_wait(deadline: Option<u64>) {
        threads::prepare_wait(deadline)
    }
    fn wait() -> WakeReason {
        threads::wait()
    }
    fn wake(id: ThreadId) {
        threads::wake(id)
    }
    // No thread runs user code to be interrupted.
    fn interrupt(_: ThreadId) {}
    // The page schedules its Workers.
    fn set_affinity(_: ThreadId, _: u64) {}
    fn context_switches(_: ThreadId) -> u32 {
        0
    }
    fn current_cpu() -> u32 {
        0
    }
    fn online_count() -> u32 {
        threads::cpu_count()
    }
    fn online_mask() -> u64 {
        threads::online_mask()
    }
}

impl UserEntry for Web {
    fn set_syscall_handler(personality: Personality, name: &'static str, _: fn(&mut SyscallFrame)) {
        crate::info!(
            "syscall: personality {personality:?} dispatches to {name} (no user mode yet)"
        );
    }
    fn set_user_return_hook(_: fn(&mut UserRegs, bool) -> bool) {}
    fn set_user_exception_handler(_: fn(&mut TrapFrame, Option<u64>)) {}
    fn exception_name(vector: u8) -> &'static str {
        crate::arch::interrupts::exception_name(vector)
    }
    fn enter_user(_: &UserRegs) -> ! {
        panic!("{NO_USER_MODE}")
    }
    fn continue_with(_: UserRegs) {
        panic!("{NO_USER_MODE}")
    }
    fn xsave() -> XState {
        XState::initial()
    }
    fn xrstor(_: &XState) {}
    fn xstate_enabled() -> u64 {
        crate::arch::xstate::enabled()
    }
    fn set_mxcsr(_: u32) {}
}

impl UserMemory for Web {
    fn zeroed_frame() -> Option<Frame> {
        memory::UserSpace::zeroed_frame()
    }
    fn frame_with(data: &[u8]) -> Option<Frame> {
        memory::UserSpace::frame_with(data)
    }
    fn free_frame(frame: Frame) {
        let _ = crate::mm::free_frame(frame);
    }
    fn frame_of_heap_page(addr: usize) -> Frame {
        match memory::frame_of_heap_page(addr) {
            Some(frame) => frame,
            // Only if `memory::Allocator` is not the global allocator.
            None => {
                panic!("web: heap page {addr:#x} is not a frame (wasm/src/lib.rs's allocator?)")
            }
        }
    }
    fn frame_stats() -> (u64, u64) {
        crate::mm::frame_stats()
    }
}

/// The panic hook: the message, where, and which thread, into the log
/// (the default hook's standard error goes nowhere in WebAssembly); the
/// Worker then traps and the page reports it.
fn panic_hook(info: &std::panic::PanicHookInfo) {
    let id = threads::current_if_known();
    let name = id.map_or("?", threads::name);
    console_emergency(
        format_args!("web: thread {} ({name}) {info}", id.map_or(0, ThreadId::as_usize)),
        true,
    );
}

/// The boot (`gala_boot`, on the page's first Worker): as the kernel's
/// from the NT layer on, to the console session's desktop shown by a Test
/// frame the page copies; then this thread answers the page's requests
/// (`block::control_thread`).
pub fn boot() -> ! {
    std::panic::set_hook(alloc::boxed::Box::new(panic_hook));
    let started = threads::raw_ns();
    let cmdline = js::cmdline();
    let cmdline = crate::cmdline::Cmdline::new(&cmdline);
    crate::info!("gala-os kernel {} (web: WebAssembly)", env!("CARGO_PKG_VERSION"));
    crate::info!("web: command line {:?}", cmdline.as_str());
    if let Err(e) = memory::init() {
        panic!("web: memory: {e}");
    }
    crate::info!("smp: {} CPUs online (host)", threads::cpu_count());
    crate::nt::init();
    block::publish();
    // The desktop's wallpaper (`wallpaper=<name>`, else the drawn one:
    // there are no boot files to choose from).
    crate::nt::desktop::choose_wallpaper(cmdline.value("wallpaper"));
    // The console session's desktop is a Test frame (the page's canvas),
    // unless the command line says otherwise.
    let presenter = cmdline.value("presenter").unwrap_or("test");
    if crate::nt::desktop::set_local_presenter(presenter) {
        crate::info!("desktop: the console session's desktop is shown by {presenter} (presenter=)");
    } else {
        crate::warn!("desktop: presenter={presenter} is not a presenter (test, none); ignored");
    }
    crate::nt::desktop::show_console_at_boot_end();
    let ms = (threads::raw_ns() - started) / 1_000_000;
    crate::info!("web: booted in {ms} ms; {} threads", threads::count());
    crate::info!("{}", crate::BOOT_OK_MARKER);
    block::control_thread(0);
    threads::exit()
}

/// The end-of-run report (the page's `end`): what the kernel's boot ends
/// with, for what a run on this platform did.
pub fn end_of_run() {
    crate::nt::ledger::dump();
    crate::nt::desktop::log_clock_stats();
    let (free, total) = crate::mm::frame_stats();
    crate::info!(
        "web: end of run: {} threads made, {free} of {total} frames free, input {} read ({} refused)",
        threads::count(),
        block::BLOCK.read.load(core::sync::atomic::Ordering::Relaxed),
        block::BLOCK.refused.load(core::sync::atomic::Ordering::Relaxed),
    );
}
