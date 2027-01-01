//! gala-um's platform (docs/GALA_UM.md): the NT layer running inside a
//! Linux process, built with `--features hosted` and driven by `um/`.
//!
//! `Um` implements `nt::platform`'s traits with host means: memory.rs
//! (a memfd as physical memory), threads.rs (host threads, condition
//! variables, the host clocks) and entry.rs (signals: syscall user
//! dispatch, faults, user-mode entry). The NT layer itself is the same
//! code as in the kernel. sim.rs is the deterministic simulation (`um
//! --sim=<seed>`: one thread at a time, virtual time).
//!
//! Not yet (reported where it matters): child processes (one NT process
//! per Linux process). Suspending a thread while it runs program code
//! (`Threads::interrupt`, SIGURG), file-backed sections and networking
//! (over loopback; no network card) are served as in the kernel.

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod arrival;
mod check;
pub mod entry;
pub mod memory;
pub mod serial;
pub mod sim;
pub mod threads;
pub mod wire;

use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::interrupts::TrapFrame;
use crate::arch::syscall::{SyscallFrame, UserRegs};
use crate::arch::xstate::XState;
use crate::mm::frame::Frame;
use crate::nt::platform::{
    Clock, DiskError, Display, Personality, SharedUserSpace, Storage, Threads, UserEntry,
    UserMemory,
};
use crate::sched::{SpawnError, ThreadId, WakeReason};

/// Host code lives at and above this address (PIE binaries at 0x55...,
/// libraries and the host's mmap area up to 0x7fff...); program code must
/// stay below it (see entry.rs).
pub const HOST_START: u64 = 0x5000_0000_0000;

/// Makes the host's address-space layout fixed: if address randomization
/// is on, turns it off for this process (`personality(ADDR_NO_RANDOMIZE)`,
/// as `setarch -R` does) and executes the binary again with the same
/// arguments. Without it the host's libraries may land on gala's fixed
/// addresses (the PEB area at 0x7ff0_0000_0000 is inside the 0x7f... band
/// where ASLR places them); without randomization they sit just below
/// 0x7fff_f7.., far from it. Call first thing in `main`.
pub fn fix_address_space() {
    const ADDR_NO_RANDOMIZE: libc::c_ulong = 0x0040000;
    // SAFETY: personality(0xffffffff) only reads the current persona.
    let current = unsafe { libc::personality(0xffff_ffff) };
    if current < 0 || current as libc::c_ulong & ADDR_NO_RANDOMIZE != 0 {
        return;
    }
    // SAFETY: changes this process's persona; then replaces the process
    // image with itself (argv from /proc/self/cmdline via std).
    unsafe {
        if libc::personality(current as libc::c_ulong | ADDR_NO_RANDOMIZE) < 0 {
            return;
        }
    }
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os();
    let Some(_) = args.next() else { return };
    let error = std::process::Command::new("/proc/self/exe").args(args).exec();
    // Still here: run with randomization (collisions are rare).
    crate::warn!("gala-um: cannot re-execute without ASLR: {error}");
}

/// `um --interp`: program code runs in the x86-64 interpreter
/// (`arch::x64_interp`) instead of on the processor (ROADMAP WA).
static INTERP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Runs every program thread's code in the x86-64 interpreter from now
/// on (before `run`: the NT layer's processor features come from it).
pub fn set_interp(on: bool) {
    INTERP.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Whether program code runs in the x86-64 interpreter (`--interp`).
pub fn interp() -> bool {
    INTERP.load(core::sync::atomic::Ordering::Relaxed)
}

/// `um --interp-cpuid`: program code runs on the processor, but its CPUID
/// (CPUID faulting, `entry::on_fault`) and the NT layer's processor
/// features answer with the interpreter's profile (`x64emu::cpuid`).
static PROFILE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Answers program threads' CPUID with the interpreter's profile from
/// now on (before `run`). Tells a failure of the interpreter apart from
/// one of the code paths a program takes on the profile's processor:
/// the latter fails the same way here.
pub fn set_interp_cpuid(on: bool) {
    PROFILE.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Whether program code sees the interpreter's CPUID profile (`--interp`,
/// `--interp-cpuid` or `--interp-check`).
pub fn interp_profile() -> bool {
    interp() || PROFILE.load(core::sync::atomic::Ordering::Relaxed) || check::on()
}

/// `um --interp-check`: program code runs on the processor single-stepped,
/// each instruction compared with the interpreter's run of it (`check`).
/// `from`: stepping starts after the program's nth system call
/// (`--interp-check=<n>`), 0 from its first instruction; `thread`: the
/// one NT thread stepped (`--interp-check-thread=<tid>`), 0 every thread.
pub fn set_interp_check(on: bool, from: u64, thread: u64) {
    check::set_on(on);
    check::set_from(from);
    check::set_thread(thread);
}

/// The program `run` runs, as the interpreter's report names it.
static PROGRAM: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// At a state dump (SIGQUIT, `entry::start_state_dumps`): what the
/// interpreter has run so far, as the line it prints when the program
/// ends but named `<program> (at a state dump)`. A program stopped by
/// its dump (one that waits on purpose, or a hang) never reaches that
/// end, and without this its dump would not say whether it ran
/// interpreted or how far.
pub fn report_interp_at_dump() {
    if let (true, Some(name)) = (interp(), PROGRAM.get()) {
        crate::arch::x64_interp::report(&alloc::format!("{name} (at a state dump)"));
    }
}

std::thread_local! {
    /// Whether this thread runs NT-layer code now (see `nt_code`).
    static IN_NT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Runs `f` as NT-layer code: the `heap` failure point applies to its
/// allocations. gala-um shares the host's allocator with std and with
/// its own platform code, which allocate infallibly (a failure there
/// aborts the process); only the NT layer, which the kernel runs, is
/// under test. Entered by the signal handlers that run NT code, by NT
/// helper threads and by `run`; `host_code` leaves it.
pub fn nt_code<R>(f: impl FnOnce() -> R) -> R {
    let before = IN_NT.with(|c| c.replace(true));
    let result = f();
    IN_NT.with(|c| c.set(before));
    result
}

/// gala-um's own (host) code until dropped: no injected heap failures
/// (std and the platform's bookkeeping allocate infallibly).
pub struct HostCode(bool);

impl HostCode {
    pub(crate) fn enter() -> Self {
        HostCode(IN_NT.with(|c| c.replace(false)))
    }
}

impl Drop for HostCode {
    fn drop(&mut self) {
        IN_NT.with(|c| c.set(self.0));
    }
}

/// Whether this thread runs NT-layer code (no allocation: a `const`
/// thread-local without a destructor).
pub fn in_nt_code() -> bool {
    IN_NT.with(core::cell::Cell::get)
}

/// `--failtrace`: where an injected failure happened (failpoint::report).
pub fn report_failure(point: &str, n: u64) {
    let _host = HostCode::enter();
    let trace = std::backtrace::Backtrace::force_capture();
    std::eprintln!("failpoint: {point} #{n} failed here:\n{trace}");
}

/// `failpoint=` and `failseed=` values, as on the kernel command line
/// (um's `--failpoint=` and `--failseed=`); armed while the program runs.
pub fn configure_failpoints(spec: &str, seed: Option<&str>) -> Result<(), String> {
    crate::failpoint::configure_from(spec, seed)
        .map_err(|e| alloc::format!("--failpoint={spec}: {e:?}"))
}

/// `clock=` values, as on the kernel command line (um's `--clock=`);
/// armed when the program starts.
pub fn configure_clock(spec: &str) -> Result<(), String> {
    crate::clockctl::configure(spec)
        .map(|_| ())
        .map_err(|item| alloc::format!("--clock={spec}: cannot use {item:?}"))
}

/// `as=` as on the kernel command line (um's `--as=`): who a Linux
/// program runs as, the boot user or the system (uid 0).
pub fn configure_as(who: &str) -> Result<(), String> {
    if who != "system" {
        return Err(alloc::format!("--as={who}: not \"system\""));
    }
    crate::nt::token::set_boot_system(true);
    Ok(())
}

/// `share=` as on the kernel command line (um's `--share=`): the interface
/// that shares its address with what is behind the others.
pub fn configure_share(interface: &str) {
    let _ = SHARE.set(String::from(interface));
}

static SHARE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `wlan=` as on the kernel command line (um's `--wlan=`).
pub fn configure_wlan(mode: &str) -> Result<(), String> {
    if crate::nt::wlan::configure(mode) {
        Ok(())
    } else {
        Err(alloc::format!("--wlan={mode}: not a mode (sim, off)"))
    }
}

/// `quota=` values, as on the kernel command line (um's `--quota=`).
pub fn configure_quota(spec: &str) -> Result<(), String> {
    crate::nt::quota::configure(spec)
        .map_err(|item| alloc::format!("--quota={spec}: cannot use {item:?}"))
}

/// The recording's file descriptor (`--record=`).
static RECORD_FD: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(-1);

/// Writes to the recording: write(2) on the file, which is
/// async-signal-safe and takes no host lock (it runs inside system
/// calls, on signal stacks).
fn write_recording(data: &[u8]) {
    let fd = RECORD_FD.load(core::sync::atomic::Ordering::Relaxed);
    let mut rest = data;
    while !rest.is_empty() && fd >= 0 {
        // SAFETY: a valid buffer of that length; fd is the recording.
        let n = unsafe { libc::write(fd, rest.as_ptr().cast(), rest.len()) };
        if n <= 0 {
            return;
        }
        rest = &rest[n as usize..];
    }
}

/// `--record=<file>`: what the run reads from outside goes to `path`
/// (`crate::replay`; the settings with `replay::info`).
pub fn record_to(path: &str) -> Result<(), String> {
    use std::os::fd::IntoRawFd;
    let file = std::fs::File::create(path).map_err(|e| alloc::format!("{path}: {e}"))?;
    RECORD_FD.store(file.into_raw_fd(), core::sync::atomic::Ordering::Relaxed);
    crate::replay::record_to(write_recording);
    Ok(())
}

/// `--replay=<file>`: the run reads what the recording at `path` holds.
pub fn replay_from(path: &str) -> Result<(), String> {
    let data = std::fs::read(path).map_err(|e| alloc::format!("{path}: {e}"))?;
    crate::replay::replay_from(data.leak())
        .map_err(|e| alloc::format!("{path}: not a recording this build reads ({e:?})"))
}

/// gala-um, implementing `nt::platform`'s traits.
pub struct Um;

/// gala-um runs on a host process, with no firmware to have left tables
/// (`Firmware::smbios` is None).
impl crate::nt::platform::Firmware for Um {}
/// gala-um's network is its host's sockets (AFD): no host carries
/// requests.
impl crate::nt::platform::Network for Um {}
/// gala-um has no screen.
impl Display for Um {
    fn screen_size() -> Option<(u32, u32)> {
        None
    }
    fn screen_write_row(_: u32, _: u32, _: &[u32]) {}
}

/// Random numbers: the seed's under `--sim`, else the CPU's generator.
impl crate::nt::platform::Entropy for Um {
    fn entropy_seeded() -> bool {
        sim::on()
    }
    fn fill_entropy(buf: &mut [u8]) -> bool {
        if sim::on() {
            sim::fill_random(buf);
            return true;
        }
        for chunk in buf.chunks_mut(8) {
            let Some(word) = crate::arch::cpu::rdrand() else { return false };
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        true
    }
}

/// gala-um has no disk.
impl Storage for Um {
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
) -> Result<crate::sched::ThreadId, crate::sched::SpawnError> {
    threads::spawn(name, entry, arg, false, || {})
}

/// The kernel's log (`console::print`): to stderr (std allocates
/// infallibly: no injected failures here).
pub fn console_print(args: core::fmt::Arguments) {
    let _host = HostCode::enter();
    std::eprint!("{args}");
}

/// A program's console output (`console::write_bytes`): to stdout.
pub fn console_write_bytes(_pid: u64, bytes: &[u8]) {
    use std::io::Write;
    let _host = HostCode::enter();
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

/// Process `pid` is gone (`console::end_program_line`): nothing to do,
/// its output has a stream of its own.
pub fn console_end_line(_pid: u64) {}

/// A line that must get out (a panic, a crash): to stderr, after an
/// empty line if `blank_before`.
pub fn console_emergency(args: core::fmt::Arguments, blank_before: bool) {
    let _host = HostCode::enter();
    if blank_before {
        std::eprintln!("\n{args}");
    } else {
        std::eprintln!("{args}");
    }
}

/// Blocks the current thread for at least `ms` milliseconds (virtual
/// time under the simulation). `nt::platform` and `crate::runtime` both
/// sleep here.
pub fn sleep_ms(ms: u64) {
    if sim::on() {
        return sim::sleep_ms(ms);
    }
    std::thread::sleep(core::time::Duration::from_millis(ms))
}

impl Clock for Um {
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

impl Threads for Um {
    fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
        crate::runtime::spawn(name, entry, arg)
    }
    fn spawn_user(
        name: &'static str,
        entry: fn(usize),
        arg: usize,
        space: SharedUserSpace,
        gs_base: u64,
        personality: Personality,
        // gala-um writes no event stream.
        _client: u64,
    ) -> Result<ThreadId, SpawnError> {
        threads::spawn(name, entry, arg, true, move || {
            // The thread keeps its address space alive, as in the kernel;
            // the interpreter reads its program's memory through it.
            if interp() || check::on() {
                entry::set_space(space);
            } else {
                core::mem::forget(space);
            }
            entry::init_thread(personality);
            entry::set_gs_base(gs_base);
        })
    }
    fn current() -> ThreadId {
        threads::current()
    }
    fn exit() -> ! {
        threads::exit()
    }
    fn yield_now() {
        if sim::on() {
            return sim::yield_now();
        }
        std::thread::yield_now()
    }
    fn sleep_ms(ms: u64) {
        sleep_ms(ms)
    }
    fn prepare_wait(deadline: Option<u64>) {
        threads::prepare_wait(deadline)
    }
    fn prepare_wait_until(deadline: Option<u64>, alarm: Option<u64>) {
        threads::prepare_wait_until(deadline, alarm)
    }
    fn wait() -> WakeReason {
        threads::wait()
    }
    fn wake(id: ThreadId) {
        threads::wake(id)
    }
    fn interrupt(id: ThreadId) {
        threads::signal(id, entry::SIG_INTERRUPT)
    }
    // The host's processors (see threads::cpu_count).
    fn set_affinity(id: ThreadId, mask: u64) {
        threads::set_affinity(id, mask)
    }
    // The host schedules gala-um's threads: not counted (0, a thread
    // that never had to be switched to).
    fn context_switches(_: ThreadId) -> u32 {
        0
    }
    fn current_cpu() -> u32 {
        threads::current_cpu()
    }
    fn online_count() -> u32 {
        threads::cpu_count()
    }
    fn online_mask() -> u64 {
        threads::online_mask()
    }
}

impl UserEntry for Um {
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
    // A Linux thread's TLS bases (arch_prctl): FS is the host's while
    // host code runs (entry.rs, `HostFs`).
    fn user_bases() -> (u64, u64) {
        entry::user_bases()
    }
    fn set_user_bases(fs: Option<u64>, gs: Option<u64>) -> bool {
        entry::set_user_bases(fs, gs)
    }
    fn xsave() -> XState {
        entry::xsave()
    }
    fn xrstor(state: &XState) {
        entry::xrstor(state)
    }
    fn xstate_enabled() -> u64 {
        entry::xstate_enabled()
    }
    fn set_mxcsr(value: u32) {
        entry::set_mxcsr(value)
    }
    fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
        if interp_profile() {
            return crate::arch::x64_interp::cpuid(leaf, sub);
        }
        let r = crate::arch::cpu::cpuid(leaf, sub);
        (r.eax, r.ebx, r.ecx, r.edx)
    }
}

impl UserMemory for Um {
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
            None => {
                // Only if `memory::Allocator` is not the global allocator.
                std::eprintln!("[error] gala-um: heap page {addr:#x} is not a memfd frame");
                std::process::exit(3)
            }
        }
    }
    fn frame_stats() -> (u64, u64) {
        crate::mm::frame_stats()
    }
    fn frame_span() -> u64 {
        crate::mm::frame_span()
    }
    // One process per gala-um run (docs/GALA_UM.md "Limits").
    fn single_process() -> bool {
        true
    }
}

/// Whether `data` is an ELF image (a Linux program, `run_linux`) rather
/// than a PE one (`run`).
pub fn is_elf(data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF")
}

/// The words of a percent-encoded, shell-quoted list, as the kernel's
/// `lxargs=` and `lxenv=` read theirs (`cmdline::percent_decode`,
/// `cmdline::shell_words`): um's `--lxargs=` and `--lxenv=`.
pub fn linux_words(encoded: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut text = Vec::new();
    crate::cmdline::percent_decode(encoded, &mut text)
        .map_err(|_| String::from("out of memory"))?;
    let mut words = Vec::new();
    crate::cmdline::shell_words(&text, &mut words)
        .map_err(|e| alloc::format!("{encoded:?} is not a list of words: {e:?}"))?;
    Ok(words)
}

/// The Linux path of a program placed in `directory` on C: (`""`: the
/// boot directory, `gala`), as the shared tree names it: `C:\a\b` is
/// `/a/b` (lx::exec).
pub fn linux_path(directory: &str, name: &str) -> String {
    let directory = if directory.is_empty() { "gala" } else { directory };
    let mut path = String::new();
    for part in directory.split(['/', '\\']).filter(|p| !p.is_empty()) {
        path.push('/');
        path.push_str(part);
    }
    path.push('/');
    path.push_str(name);
    path
}

/// What `run` and `run_linux` share before the program starts: the NT
/// layer (with the Linux personality's dispatcher) on gala-um's memory,
/// threads and signals, the loopback network, the boot modules and the
/// program's own file in `directory` (as `name`). Returns the program's
/// data, placed for good.
fn start_layer(
    name: &str,
    directory: &str,
    data: Vec<u8>,
    modules: Vec<(String, String, Vec<u8>)>,
) -> Result<(&'static str, &'static [u8]), String> {
    let _ = PROGRAM.set(String::from(name));
    // Simulation: this thread holds the baton from here on.
    if sim::on() {
        sim::start();
    }
    memory::init()?;
    // As the kernel's boot log (the host's processors, see threads.rs).
    crate::info!("smp: {} CPUs online (host)", threads::cpu_count());
    entry::init();
    crate::nt::init();
    // The TCP stack on its loopback interface, and the host's interface as
    // its card (`--card=`).
    crate::net::start_with(wire::card());
    if let Some(interface) = SHARE.get() {
        crate::lx::sysctl::share(interface);
    }
    arrival::start();
    for (directory, file, contents) in modules {
        // `--module=registry/<file>`: a scenario's registry keys, as the
        // kernel's `registry` boot modules.
        if directory == "registry" {
            let text =
                core::str::from_utf8(&contents).map_err(|_| alloc::format!("{file}: not UTF-8"))?;
            crate::nt::registry::load_more(text, crate::nt::platform::system_time())
                .map_err(|e| alloc::format!("loading {file}: {e:?}"))?;
            continue;
        }
        crate::nt::file::add_boot_file(&directory, &file, contents.leak(), false)
            .map_err(|e| alloc::format!("adding {directory}/{file}: {e:?}"))?;
    }
    // Profiles among the boot's files belong to their users, as the
    // kernel's boot makes them.
    if let Err(e) = crate::nt::accounts::assign_boot_profiles() {
        crate::warn!("profiles: {e:?}");
    }
    // The Linux view's user database, as the kernel's boot publishes it
    // (lx::identity): /etc/passwd, /etc/group, the boot user's profile.
    if let Err(e) = crate::lx::identity::publish() {
        crate::error!("lx: identity: cannot publish the user database: {e:?}");
    }
    let name: &'static str = String::from(name).leak();
    let data: &'static [u8] = data.leak();
    // A program that is also one of the modules (`--dir=jdk/bin` with
    // the JDK's tree) is there already.
    match crate::nt::file::add_boot_file(directory, name, data, false) {
        Ok(()) | Err(crate::nt::status::NtStatus::OBJECT_NAME_COLLISION) => {}
        Err(e) => return Err(alloc::format!("adding {name}: {e:?}")),
    }
    // Fault injection while the program runs, as the kernel's `run=`.
    if crate::failpoint::configured() {
        crate::info!("failpoint: armed while {name} runs");
    }
    crate::failpoint::arm();
    // Clock control (`--clock=`) from the program's start on.
    threads::arm_clock_control();
    Ok((name, data))
}

/// What `run` and `run_linux` share after the program: its exit status
/// as the kernel reports it, the interpreter's and the checker's
/// reports, the ledger, the quota peaks, the simulation's trace, the end
/// of a recording. Returns the status (u32::MAX: none).
fn finish_layer(process: &crate::nt::process::Process) -> u32 {
    // As the kernel after each `run=` program.
    match process.exit_status() {
        Some(status) => {
            crate::info!("run: {} finished with status {:#010x}", process.name, status.0)
        }
        None => crate::warn!("run: {} ended without an exit status", process.name),
    }
    // What the interpreter did: one process per gala-um run.
    if interp() {
        crate::arch::x64_interp::report(process.name);
    }
    check::report();
    crate::nt::ledger::dump();
    crate::info!("quota: {}", crate::nt::quota::peaks());
    sim::report();
    crate::replay::finish();
    process.exit_status().map_or(u32::MAX, |s| s.0)
}

/// Waits for every thread of `process` to end.
fn wait_for_process(
    process: &crate::mm::heap::KArc<crate::nt::process::Process>,
) -> Result<(), crate::mm::heap::AllocError> {
    let body = crate::nt::object::ObjectBody::Process(process.clone());
    let object = crate::nt::object::KObject::new(body)?;
    crate::nt::wait::wait_for(
        core::slice::from_ref(&object),
        false,
        crate::nt::wait::Timeout::Infinite,
    );
    Ok(())
}

/// Runs the program `name` (its image `data`, placed in C:\gala) with
/// command-line arguments `args` and returns its exit status, as the
/// kernel's `run=` does. `modules` are (directory on C:, name, data), what
/// the kernel gets as boot modules (e.g. ntdll.dll in Windows/System32).
pub fn run(
    name: &str,
    directory: &str,
    data: Vec<u8>,
    args: &str,
    modules: Vec<(String, String, Vec<u8>)>,
) -> Result<u32, String> {
    let (name, data) = start_layer(name, directory, data, modules)?;
    let started = nt_code(|| {
        let (process, main_thread) =
            crate::nt::process::spawn_from_pe(name, directory, data, args, None, None, false)
                .map_err(Ok)?;
        drop(main_thread);
        wait_for_process(&process).map_err(Err)?;
        Ok(process)
    });
    crate::failpoint::disarm();
    if crate::failpoint::configured() {
        crate::info!("failpoint: {}", crate::failpoint::Summary);
    }
    let process = started.map_err(|e| match e {
        Ok(load) => alloc::format!("starting {name}: {load:?}"),
        Err(_) => String::from("out of memory"),
    })?;
    Ok(finish_layer(&process))
}

/// Runs the Linux program `name` (its ELF image `data`, placed in
/// `directory` on C:, which the shared tree names `/<directory>/<name>`)
/// with `argv` (argv[0] first; empty: its path alone) and `envp`, as the
/// kernel's `lxrun=` does (`lx::exec::spawn`: the shared tree, the boot
/// user, the console), and returns its exit status (its exit code, or the
/// status of the signal that killed it). Its log lines are the kernel's:
/// `run: begin <path>`, `run: <path> is pid <n>`, the `lx: pid <n>
/// stdout: ...` lines, `run: end <path>`; one it cannot start says why
/// (`lx: exec <path> failed: <why>`, then `run: cannot start <path>:
/// <why>`).
pub fn run_linux(
    name: &str,
    directory: &str,
    data: Vec<u8>,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    modules: Vec<(String, String, Vec<u8>)>,
) -> Result<u32, String> {
    // Not yet: the simulation's scheduling points and the checker's
    // single steps know NT threads only (a Linux thread's FS changes
    // hands at each signal, `entry::HostFs`).
    if sim::on() || check::on() {
        return Err(String::from(
            "--sim and --interp-check run Windows programs only (Linux programs: ROADMAP LX \
             \"Linux in gala-um\")",
        ));
    }
    let path = linux_path(directory, name);
    let directory = if directory.is_empty() { "gala" } else { directory };
    start_layer(name, directory, data, modules)?;
    // The /tmp Linux programs expect (1777), as `lxrun=`'s.
    if let Err(e) = crate::nt::file::with_fs(crate::lx::file::tmp_dir) {
        crate::warn!("lxrun: no /tmp: {e:?}");
    }
    crate::info!("run: begin {path}");
    let started = nt_code(|| {
        let mut args: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
        if args.is_empty() {
            args.push(path.as_bytes());
        }
        let env: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
        let process = crate::lx::exec::spawn(&path, &args, &env).map_err(Ok)?;
        // Which process the run is (the transcript check needs it, xtask
        // lx_expect), as the kernel's `lxrun=` says it.
        crate::info!("run: {path} is pid {}", process.id);
        wait_for_process(&process).map_err(Err)?;
        Ok(process)
    });
    crate::failpoint::disarm();
    if crate::failpoint::configured() {
        crate::info!("failpoint: {}", crate::failpoint::Summary);
    }
    let process = match started {
        Ok(process) => process,
        Err(Ok(e)) => {
            // `lx::exec` logged `lx: exec <path> failed: <why>` already.
            crate::error!("run: cannot start {path}: {e}");
            crate::info!("run: end {path}");
            return Err(alloc::format!("starting {path}: {e}"));
        }
        Err(Err(_)) => return Err(String::from("out of memory")),
    };
    let status = finish_layer(&process);
    crate::info!("run: end {path}");
    Ok(status)
}
