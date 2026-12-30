//! The browser's platform (ROADMAP WA; docs/GALA_WEB.md): the NT layer
//! and its desktop inside a web page (or Node), built for
//! wasm32-unknown-unknown with `--features web` and driven by the
//! top-level `wasm/` crate and its JavaScript loader (wasm/js).
//!
//! `Web` implements `nt::platform`'s traits with the page's means, as
//! gala-um's `Um` does with a Linux process's: threads.rs (Web Workers,
//! waits with `memory.atomic.wait32` or parked, the page's clocks),
//! cpus.rs (gala's processors: which program threads run, the kernel
//! scheduler's policy; one Worker per processor with the threads
//! multiplexed on them through JSPI, or one per thread),
//! memory.rs (a block of linear memory as physical memory, user spaces in
//! software), block.rs (the frame the page draws and the input it
//! brings) and js.rs (the imports: the log, the clock, random numbers,
//! Workers). The NT layer itself is the same code as in the kernel.
//!
//! User mode (entry.rs): a program thread's x86-64 code runs in the
//! interpreter (`arch::x64_interp`) on its own Worker (a Windows
//! program's or a Linux one's: its SYSCALL goes to its personality's
//! dispatcher, `lx::dispatch` for Linux, with its FS and GS bases), its hot regions
//! translated to WebAssembly modules the Worker instantiates
//! (jit.rs, `x64wasm=`). Its files come in
//! the page's bundle (`bundle`: what `run=` runs and the DLLs it loads,
//! added as the kernel's boot modules are). No disk, no sockets (HTTP
//! is the page's fetch: http.rs, nt::hosthttp), no
//! screen of its own (the console session's desktop is shown by the Test
//! presenter, whose frame the page copies to a canvas).

// The platform's own bookkeeping allocates through std, infallibly (a
// failure aborts the module), as gala-um's does: the NT layer's
// allocations are the kernel's, fallible.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

pub mod block;
pub mod bridge;
pub mod bundle;
pub mod cpus;
pub mod entry;
pub mod http;
pub mod jit;
pub mod js;
mod line;
pub mod memory;
mod packages;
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

/// The browser gives the page no serial ports (Web Serial is not used).
impl crate::nt::platform::SerialPorts for Web {}

/// No network of its own: the page's fetch carries HTTP requests
/// (`http`, nt::hosthttp).
impl crate::nt::platform::Network for Web {
    fn http_offered() -> bool {
        true
    }
    fn http_start(
        request: &[u8],
        timeout_ms: u32,
    ) -> Result<(usize, alloc::vec::Vec<u8>), crate::nt::hosthttp::Failure> {
        http::start(request, timeout_ms)
    }
    fn http_read(
        id: usize,
        buf: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, crate::nt::hosthttp::Failure> {
        http::read(id, buf, timeout_ms)
    }
    fn http_close(id: usize) {
        http::close(id)
    }
    /// The packages the page's manifest offers (`packages=`).
    fn package_offered(name: &str) -> bool {
        packages::offered(name)
    }
    fn package_ask(
        name: &'static str,
        session: u32,
        program: &'static crate::nt::desktop::Program,
    ) -> Result<(), i32> {
        packages::ask(name, session, program)
    }
}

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
    fn text_input(session: u32, wanted: bool) {
        if session == crate::nt::session::active_console() {
            block::text_input(wanted);
        }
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
    fn disk_count() -> usize {
        0
    }
    fn disk_sectors(_: usize) -> u64 {
        0
    }
    fn disk_read(_: usize, _: u64, _: &mut [u8]) -> Result<(), DiskError> {
        Err(DiskError::OutOfRange)
    }
    fn disk_write(_: usize, _: u64, _: &[u8]) -> Result<(), DiskError> {
        Err(DiskError::OutOfRange)
    }
    fn disk_flush(_: usize) -> Result<(), DiskError> {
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

/// The kernel's log (`console::print`): to the page's, under the line
/// discipline (line.rs).
pub fn console_print(args: core::fmt::Arguments) {
    line::log(&alloc::fmt::format(args));
}

/// Process `pid`'s console output (`console::write_bytes`).
pub fn console_write_bytes(pid: u64, bytes: &[u8]) {
    line::out(pid, bytes);
}

/// Process `pid` is gone (`console::end_program_line`).
pub fn console_end_line(pid: u64) {
    line::end_program(pid);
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

impl Threads for Web {
    fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
        spawn_helper(name, entry, arg)
    }
    /// A program's thread, whose interpreter runs the program's code
    /// (entry.rs): on a Worker of its own, or with Workers as CPUs on its
    /// processor's.
    fn spawn_user(
        name: &'static str,
        entry: fn(usize),
        arg: usize,
        space: SharedUserSpace,
        gs_base: u64,
        personality: Personality,
        // No event stream here.
        _client: u64,
    ) -> Result<ThreadId, SpawnError> {
        threads::spawn_program(name, entry, arg, move || {
            entry::init_thread(space, gs_base, personality)
        })
    }
    fn current() -> ThreadId {
        threads::current()
    }
    fn set_object(object: Option<crate::nt::object::ObjectRef>) {
        threads::set_object(object)
    }
    fn object() -> Option<crate::nt::object::ObjectRef> {
        threads::object()
    }
    fn exit() -> ! {
        threads::exit()
    }
    /// Hands the processor to a thread waiting for it (cpus.rs).
    fn yield_now() {
        cpus::point(true)
    }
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
    fn interrupt(id: ThreadId) {
        threads::interrupt(id)
    }
    /// gala's processors (cpus.rs): a hard mask, as the kernel's.
    fn set_affinity(id: ThreadId, mask: u64) {
        cpus::set_affinity(id, mask)
    }
    fn context_switches(id: ThreadId) -> u32 {
        cpus::switches(id)
    }
    /// The time it held one of gala's processors (cpus.rs).
    /// (All of it the program's: the page does not tell them apart.)
    fn cpu_times(id: ThreadId) -> Option<crate::sched::Times> {
        Some(crate::sched::Times { kernel: 0, user: cpus::held_ns(id) })
    }
    fn cpu_load(cpu: usize) -> Option<crate::sched::Load> {
        let (busy, idle) = cpus::load(cpu)?;
        Some(crate::sched::Load { idle, kernel: 0, user: busy })
    }
    fn current_cpu() -> u32 {
        cpus::current_cpu()
    }
    fn online_count() -> u32 {
        threads::cpu_count()
    }
    fn online_mask() -> u64 {
        threads::online_mask()
    }
}

/// User mode through the x86-64 interpreter (entry.rs): its state is
/// the interpreter's (`arch::x64_interp`), its CPUID the guest profile.
impl UserEntry for Web {
    fn set_syscall_handler(
        personality: Personality,
        name: &'static str,
        handler: fn(&mut SyscallFrame),
    ) {
        entry::set_syscall_handler(personality, name, handler)
    }
    fn set_user_return_hook(hook: fn(&mut UserRegs, bool) -> bool) {
        entry::set_user_return_hook(hook)
    }
    fn set_user_exception_handler(handler: fn(&mut TrapFrame, Option<u64>)) {
        entry::set_user_exception_handler(handler)
    }
    fn exception_name(vector: u8) -> &'static str {
        crate::arch::interrupts::exception_name(vector)
    }
    fn enter_user(regs: &UserRegs) -> ! {
        entry::enter_user(regs)
    }
    fn continue_with(regs: UserRegs) {
        entry::continue_with(regs)
    }
    fn xsave() -> XState {
        crate::arch::x64_interp::xsave()
    }
    fn xrstor(state: &XState) {
        crate::arch::x64_interp::xrstor(state)
    }
    fn xstate_enabled() -> u64 {
        crate::arch::x64_interp::xstate_enabled()
    }
    fn set_mxcsr(value: u32) {
        crate::arch::x64_interp::set_mxcsr(value)
    }
    fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
        crate::arch::x64_interp::cpuid(leaf, sub)
    }
    /// A Linux thread's FS (its TLS) and GS (entry.rs).
    fn user_bases() -> (u64, u64) {
        entry::user_bases()
    }
    fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
        entry::set_user_bases(fs, gs)
    }
}

impl UserMemory for Web {
    fn zeroed_frame() -> Option<Frame> {
        memory::UserSpace::zeroed_frame()
    }
    fn frame_with(data: &[u8]) -> Option<Frame> {
        memory::UserSpace::frame_with(data)
    }
    fn free_frame(frame: Frame) {
        // A section's page, which views mapped: an interpreted thread may
        // still be inside an access to it (`mm::reach`).
        crate::mm::reach::free_user_frame(frame);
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
    fn frame_span() -> u64 {
        crate::mm::frame_span()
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
    crate::console::banner();
    crate::info!("gala-os kernel {} (web: WebAssembly)", env!("CARGO_PKG_VERSION"));
    crate::info!("web: command line {:?}", cmdline.as_str());
    // `x64wasm=<on|off|diff>`: programs' hot x86-64 code translated to
    // WebAssembly (the default), interpreted alone, or translated and
    // compared block by block with the interpreter (jit.rs).
    jit::set_mode(cmdline.value("x64wasm"));
    // `x64wasm_order=<plain|atomic>`: translated code's memory accesses
    // as plain ones (the host's ordering) or atomic ones (x86's ordering
    // on any host; jit.rs).
    jit::set_order(cmdline.value("x64wasm_order"));
    // `x64wasm_compile=<worker|thread>`: with Workers as CPUs, modules
    // compiled off the thread in a compile Worker (the default) or on it.
    jit::set_compile(cmdline.value("x64wasm_compile"));
    // `x64wasm_blocks=on`: the blocks of each region that run are counted
    // (a measurement).
    jit::set_blocks(cmdline.value("x64wasm_blocks"));
    if let Err(e) = memory::init() {
        panic!("web: memory: {e}");
    }
    // `cpus=N`: gala's processors (cpus.rs), else as many as the host has.
    let host = js::cpus().clamp(1, 64);
    match cmdline.value("cpus").map(str::parse::<u32>) {
        Some(Ok(n)) if (1..=64).contains(&n) => {
            if let Err(used) = threads::set_cpu_count(n) {
                crate::warn!("web: cpus={n} too late: {used} processors were counted already");
            }
        }
        Some(_) => crate::warn!("web: cpus= takes 1 to 64; the host's {host} processors"),
        None => {}
    }
    cpus::init(threads::cpu_count());
    crate::info!(
        "smp: {} CPUs online (gala's processors, quantum {} ms; the host has {host})",
        threads::cpu_count(),
        crate::sched::QUANTUM_TICKS
    );
    // `workers=<thread|cpu>`: one Worker per program thread, or one per
    // processor with the threads multiplexed on them (cpus.rs); else the
    // page's JSPI decides.
    cpus::choose_workers(cmdline.value("workers"), js::jspi());
    // `trace`: every system call on the log (`trace:` lines, NT's and
    // Linux's), as the kernel's flag and gala-um's `--trace`.
    crate::nt::syscalls::set_trace(cmdline.flag("trace"));
    crate::nt::init();
    // The TCP stack on its loopback interface alone, as gala-um's: the
    // page opens no sockets, so there is no card and no route off the
    // machine (HTTP goes to the page's fetch instead: nt::hosthttp, but
    // for a loopback host's, which is this machine's own).
    match crate::net::tcp::start(None, None, None) {
        Ok(()) => crate::info!(
            "web: network: the loopback stack is up (127.0.0.1/8, ::1); no network card, \
             no route off the machine (WinHTTP and WinINet use the page's fetch, and these \
             sockets for a loopback host)"
        ),
        Err(e) => crate::warn!("web: network: the loopback stack did not start ({e:?})"),
    }
    // The bridge: the page's service worker's requests to gala's own
    // servers, over that stack (bridge.rs).
    bridge::start();
    // The page's files (the programs and their DLLs), as boot modules.
    bundle::load();
    // Profiles among the page's files belong to their users, as the
    // kernel's boot makes them (the boot user's C:\Users\gala, where the
    // start menu's Command Prompt starts, is theirs to write).
    if let Err(e) = crate::nt::accounts::assign_boot_profiles() {
        crate::warn!("profiles: {e:?}");
    }
    // `packages=nginx`: the packages the page's manifest offers, which
    // the start menu has tiles for (packages.rs).
    if let Some(names) = cmdline.value("packages") {
        packages::offer(names);
    }
    // The Linux view's user database, as the kernel's boot publishes it
    // (lx::identity): /etc/passwd, /etc/group, the boot user's profile.
    if let Err(e) = crate::lx::identity::publish() {
        crate::error!("lx: identity: cannot publish the user database: {e:?}");
    }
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
    // Its size: the page's window's (web/src/try.ts), else DEFAULT_SIZE.
    if let Some(size) = cmdline.value("presenter_size") {
        crate::nt::desktop::set_local_presenter_size(size);
    }
    crate::nt::desktop::show_console_at_boot_end();
    let ms = (threads::raw_ns() - started) / 1_000_000;
    crate::info!("web: booted in {ms} ms; {} threads", threads::count());
    crate::info!("{}", crate::BOOT_OK_MARKER);
    // `image_trim=always` (nt::section), as on the other platforms.
    crate::nt::section::configure_trim_from(&cmdline);
    // `start=a.exe,b.exe` (with `start_args=`): programs started first
    // and not waited for, as the kernel's boot starts them (bundle.rs).
    if let Some(names) = cmdline.value("start") {
        bundle::start_programs(names, cmdline.value("start_args").unwrap_or(""));
    }
    // `run=a.exe,b.exe` (with `args=`): the programs one after another,
    // on a thread of their own; this one answers the page.
    if let Some(names) = cmdline.value("run") {
        bundle::run(names, cmdline.value("args").unwrap_or(""));
    }
    // `lxrun=/lx/a,/lx/b` (with `lxargs=`, `lxenv=`): Linux programs from
    // the bundle, as the kernel's `lxrun=` (bundle.rs).
    if let Some(paths) = cmdline.value("lxrun") {
        bundle::run_linux(
            paths,
            cmdline.value("lxargs").unwrap_or(""),
            cmdline.value("lxenv").unwrap_or(""),
        );
    }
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
    // The program the page's `run=` or `lxrun=` ran last, and how it
    // ended.
    bundle::report_ran();
    // The loopback stack's counters and the sockets still open, as the
    // kernel's boot ends with them (`net: ...`).
    crate::net::log_stats();
    crate::info!("web: {}", threads::STARTS);
    crate::info!("web: {}", threads::stacks_report());
    crate::info!("web: {}", cpus::report());
    crate::info!("web: {}", cpus::workers_report());
    // The processes still running (a desktop's): what the interpreter and
    // the translator did for each so far, as a process's end reports it.
    if let Ok(running) = crate::nt::process::running() {
        for p in running {
            if p.x64emu.retired() != 0 || p.x64emu.jit_retired() != 0 {
                p.x64emu.report(format_args!("{} (pid {}, running)", p.name_now(), p.id));
            }
        }
    }
}

/// The platform's part of the state dump: how its threads started.
pub fn dump() {
    crate::info!("statedump: web: {} threads made; {}", threads::count(), threads::STARTS);
    crate::info!("statedump: web: {}", threads::stacks_report());
    crate::info!("statedump: web: {}", cpus::report());
    crate::info!("statedump: web: {}", cpus::workers_report());
    cpus::dump();
    threads::dump();
}
