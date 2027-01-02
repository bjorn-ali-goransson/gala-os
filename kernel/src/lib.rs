//! gala-os kernel core.
//!
//! `unsafe` is denied crate-wide and only allowed in the thin layers that talk
//! to hardware (`arch`) and to the bootloader (`boot`). Everything else must be
//! safe Rust.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
// Host unit tests may use the infallible allocation APIs.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

extern crate alloc;
#[cfg(host_std)]
extern crate std;

/// The firmware's AML (DSDT, SSDTs) at run time: kernel/aml's interpreter
/// on a thread of its own, the PCI routing, ACPI's power (ARCHITECTURE
/// "ACPI in the kernel").
#[cfg(all(metal, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod acpi;
#[allow(unsafe_code)]
pub mod arch;
#[allow(unsafe_code)]
pub mod boot;
pub mod calendar;
pub mod callcosts;
pub mod clockcal;
pub mod clockctl;
pub mod cmdline;
#[macro_use]
pub mod console;
pub mod counters;
pub mod crash;
pub mod disk;
pub mod display;
pub mod events;
pub mod failpoint;
pub mod flight;
pub mod fs;
pub mod gpu;
pub mod handover;
/// gala-um's platform: the NT layer inside a Linux process (a Linux x86_64
/// host's: its signal contexts are x86-64's).
#[cfg(feature = "hosted")]
#[allow(unsafe_code)]
pub mod hosted;
pub mod hwreport;
/// DMA remapping: AMD-Vi IOMMUs and the domains drivers put devices in.
pub mod iommu;
/// The browser's platform: the NT layer and its desktop in a web page
/// (wasm32-unknown-unknown; docs/GALA_WEB.md).
#[cfg(feature = "web")]
#[allow(unsafe_code)]
pub mod web;
#[cfg(all(feature = "web", not(target_arch = "wasm32")))]
compile_error!("the browser's platform (the `web` feature) is built for wasm32-unknown-unknown");
/// The host platform the kernel library runs on when it is not the kernel
/// (`host_std`): what `runtime`, `console` and `failpoint` call there.
#[cfg(feature = "hosted")]
use hosted as host;
#[cfg(feature = "web")]
use web as host;
#[cfg(metal)]
pub mod hotswap;
#[cfg(all(feature = "hosted", not(target_arch = "x86_64")))]
compile_error!("gala-um (the `hosted` feature) runs on Linux x86_64 hosts only");
#[cfg(metal)]
pub mod input;
/// The Linux personality's groundwork (ROADMAP LX): not wired in yet.
pub mod lx;
pub mod mm;
pub mod net;
pub mod nt;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod pcitest;
pub mod personality;
#[cfg(metal)]
pub mod platform;
pub mod quota;
pub mod replay;
pub mod runtime;
pub mod scancode;
pub mod sched;
mod selftest;
/// Deterministic simulation's scheduler and clock (gala-um `--sim`).
#[cfg(any(test, host_std))]
pub mod sim;
pub mod sound;
pub mod statedump;
pub mod sync;
pub mod time;
pub mod trust;
pub mod unix;
pub mod usb;
pub mod virtio_console;
pub mod wayland;

use core::sync::atomic::{AtomicBool, Ordering};

use arch::interrupts::Fault;
use arch::qemu::{self, QemuExitCode};
use boot::{BootInfo, FirmwareType};
use cmdline::Cmdline;
use mm::memmap::{MemorySummary, RegionKind};

/// Set when the kernel command line asks us to report the result to QEMU's
/// `isa-debug-exit` device and terminate instead of halting.
static QEMU_EXIT: AtomicBool = AtomicBool::new(false);

/// Kernel command-line flag that enables [`QEMU_EXIT`].
const QEMU_EXIT_FLAG: &str = "qemu_exit";

/// Marker line the test harness waits for on the serial console.
pub const BOOT_OK_MARKER: &str = "gala: boot ok";

/// The kernel's start: from Limine (`handover` is `None`), or from the
/// previous kernel after a kernel handover (ROADMAP R9).
pub fn kernel_main(handover: Option<boot::HandoverEntry>) -> ! {
    // Where the boot thread's stack ends (a hot swap's stack scan, the
    // boot memory kept) was noted by `kmain`.
    arch::bootphase::mark("entry");
    // After a handover, what the console needs before `collect` (aarch64's
    // UART from the firmware's tables) comes from the record.
    if let Some(h) = handover {
        boot::note_handover(h);
    }
    console::init();
    kprintln!();
    console::banner();
    kprintln!("gala-os kernel {}", env!("CARGO_PKG_VERSION"));

    let mut info = match boot::collect(handover) {
        Ok(info) => info,
        Err(e) => panic!("bootloader handoff rejected: {e}"),
    };
    arch::bootphase::mark("boot_info");
    let cmdline = Cmdline::new(info.cmdline);
    // `hwreport=<volume id>`: the hardware report (ARCHITECTURE "The
    // hardware report"): the log kept from here, for the file.
    let hwreport = cmdline.value("hwreport").and_then(|v| u32::from_str_radix(v, 16).ok());
    if hwreport.is_some() {
        hwreport::enable();
        info!("gala-os kernel {} (the hardware report is on)", env!("CARGO_PKG_VERSION"));
    }
    // Where the event stream goes, where the machine says (aarch64's file).
    arch::debugcon::configure(&cmdline);
    // `bootstack`: the boot stack's use measured (boot::stack).
    if cmdline.flag("bootstack") {
        boot::stack::mark();
    }
    if cmdline.flag(QEMU_EXIT_FLAG) {
        QEMU_EXIT.store(true, Ordering::Relaxed);
    }

    arch::init_boot_cpu();
    // Lock-order checking (debug builds) needs to know the CPU: from here.
    sync::lockdep::enable();
    arch::init_boot_traps();
    // `early_fault=<ud|pagefault|stackoverflow>`: the exception path's test
    // before anything else is up (the architecture's vectors; `fault=` is
    // the same on a scheduler thread, later).
    if let Some(name) = cmdline.value("early_fault") {
        match Fault::from_name(name) {
            Some(fault) => {
                info!("provoking fault {fault:?} (early)");
                arch::interrupts::provoke(fault);
            }
            None => panic!("unknown fault {name:?}"),
        }
    }

    log_boot_info(&info);
    handover::report(&info);
    // After a sleep (S3): the PCI functions' headers and the display's
    // mode back before anything draws or probes (ARCHITECTURE "Sleep
    // (S3)").
    #[cfg(all(metal, target_arch = "x86_64"))]
    handover::sleep::wake_early(&info);
    let summary = log_memory_map(&info);
    #[cfg(all(metal, not(test)))]
    if let Some(id) = hwreport {
        hwreport::note_boot(&info, &summary, id);
    }
    phase(&cmdline, "memory_map");
    // `noscreen`: serial only (boot tests read the serial log; drawing text
    // is slow under emulation).
    // A framebuffer the bootloader gave and `noscreen` leaves unused is
    // said as such: by BIOS (Limine's VBE mode) as by UEFI (GOP).
    let framebuffer = info.framebuffer.take();
    log_screen(crate::display::BOOT_SCREEN.lock().as_ref(), cmdline.flag("noscreen"));
    if let Some(fb) = framebuffer.filter(|_| !cmdline.flag("noscreen")) {
        let text = cmdline.flag("bootlog");
        // No desktop comes to take the splash away (ROADMAP SD).
        let server = cmdline.value("profile") == Some("server");
        // A handover from a desktop on the screen: the screen keeps its
        // last frame until the desktop is shown again (no splash between).
        let hold = !text && !server && handover::desktop_on_screen(&info);
        console::attach_framebuffer(
            fb,
            concat!("gala-os ", env!("CARGO_PKG_VERSION"), "  |  qal'a  |  Built in Saudi"),
            match (text, server, hold) {
                (true, ..) => console::Show::Log,
                (_, true, _) => console::Show::Fort,
                (.., true) => console::Show::Hold,
                _ => console::Show::Splash,
            },
        );
        kprintln!("gala-os kernel {} (screen console)", env!("CARGO_PKG_VERSION"));
        if server && !text {
            info!("console: the screen shows the fort, and the log below it (no desktop comes)");
        }
        if hold {
            info!(
                "console: the screen keeps the desktop's last frame from the previous kernel \
                 until the desktop is shown again (no splash)"
            );
        }
    }

    if summary.usable_bytes == 0 {
        panic!("no usable memory reported");
    }
    if let Err(e) = mm::init(&info) {
        panic!("frame allocator: {e:?}");
    }
    phase(&cmdline, "frames");
    if hwreport.is_some() && !hwreport::grow() {
        warn!(
            "hwreport: no room for the log on the heap; only its first {} KiB are kept",
            hwreport::EARLY / 1024
        );
    }
    let (free, total) = mm::frame_stats();
    info!(
        "frames: {} free of {} tracked ({} MiB free)",
        free,
        total,
        free * mm::PAGE_SIZE / (1024 * 1024)
    );
    init_paging(&info);
    phase(&cmdline, "paging");
    init_timer(&info, cmdline.flag("calstall"), cmdline.flag("calwrong"));
    phase(&cmdline, arch::bootphase::TIMER);
    // A state dump on an NMI (xtask asks for one when a boot test times out),
    // and the files `dump=` names kept where that dump can reach them.
    statedump::init();
    *DUMP_PATHS.lock() = cmdline.value("dump");
    handover::check_marker(&info);
    if let Err(e) = sched::init() {
        panic!("scheduler: {e:?}");
    }
    // The frames' owner counts (a fork's copy-on-write pages), from the heap.
    mm::init_sharing();
    info!("sched: boot thread {} running, idle thread started", sched::current());
    if cmdline.flag("schedtest") {
        sched_selftest();
    }
    phase(&cmdline, "sched");
    arch::smp::init_bsp();
    phase(&cmdline, "smp_start");
    start_cpus(&info, &cmdline);
    phase(&cmdline, "smp_done");
    take_back_boot_memory(&mut info, &cmdline);
    // PCI configuration space (aarch64: the MCFG's ECAM mapped), before
    // the drivers enumerate.
    arch::pci_config::init(&info);
    // What the bus offers, before a driver takes any of it, and the PCI
    // boot checks (`pcitest=`: ROADMAP AMD's prerequisites on QEMU's test
    // devices).
    arch::pci::log_inventory();
    // The AMD-Vi IOMMUs the IVRS lists, enabled with every device in
    // passthrough before a driver takes one (`iommu=off`: found, not
    // enabled; `iommu=pt`: no device given a domain; `iommu=nointremap`:
    // translated devices' interrupts not remapped).
    #[cfg(target_arch = "x86_64")]
    iommu::init(
        info.ivrs,
        iommu::Mode::parse(cmdline.value("iommu")),
        iommu::intremap_wanted(cmdline.value("iommu")),
    );
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if let Some(spec) = cmdline.value("pcitest") {
        pcitest::run(spec);
    }
    phase(&cmdline, "pci");
    // The firmware's AML: loaded, its devices initialized and the PCI
    // interrupt routing read before the drivers that need it
    // (`acpi=off`: the FADT read, no AML; `ec=sim`: gala's model of an
    // embedded controller behind the EC's ports, QEMU having none).
    #[cfg(all(metal, any(target_arch = "x86_64", target_arch = "aarch64")))]
    acpi::init(&info, cmdline.value("acpi") == Some("off"), cmdline.value("ec") == Some("sim"));
    // After a sleep: `\_WAK(3)`, `\_TTS(0)`; the kernel's file kept only
    // if the machine sleeps or a handover= asks for it.
    #[cfg(all(metal, target_arch = "x86_64"))]
    {
        handover::sleep::after_acpi();
        let wanted = handover::wanted(&cmdline) && cmdline.value("handover_image").is_none();
        handover::sleep::keep_kernel_file(&mut info, wanted);
    }
    phase(&cmdline, "acpi");
    // The event stream by DMA when the machine has a virtio console (x86:
    // its port costs an exit a byte; aarch64 writes a file by semihosting).
    #[cfg(target_arch = "x86_64")]
    virtio_console::init();
    // `diskpoll`: the disks' completions are polled, not taken by
    // interrupt (the comparison for the scenarios' numbers).
    disk::FORCE_POLL.store(cmdline.flag("diskpoll"), Ordering::Relaxed);
    // `diskintx`: an AHCI HBA's completions by its INTx line, not its
    // MSI (the line's path under test; QEMU's HBA always has MSI).
    disk::FORCE_INTX.store(cmdline.flag("diskintx"), Ordering::Relaxed);
    disk::init();
    // `display=virtio`: the screen is virtio-gpu (default `fb`: the
    // bootloader's framebuffer); `gputrace` logs every command and
    // `gpureset=<n>` resets the device after the n-th flush (recovery).
    if let Some(n) = cmdline.value("gpureset").and_then(|v| v.parse().ok()) {
        display::RESET_AT.store(n, Ordering::Relaxed);
    }
    // After a handover from a virtio-gpu left running: taken over with its
    // last picture (SCANOUT), or reset and its memory freed.
    display::init(
        display::Choice::parse(cmdline.value("display")),
        cmdline.flag("gputrace"),
        handover::kept_scanout(&info),
    );
    // A GPU for amdgpu's interface (ROADMAP AMD): `amdgpu=sim` is the
    // simulated gfx1201; nothing without it.
    gpu::init(cmdline.value("amdgpu"));
    // The network driver's recovery test: reset after the n-th frame sent.
    if let Some(n) = cmdline.value("netreset").and_then(|v| v.parse().ok()) {
        net::virtio_net::RESET_AT.store(n, Ordering::Relaxed);
    }
    // The disk driver's recovery test: the n-th request's device is reset.
    if let Some(n) = cmdline.value("diskreset").and_then(|v| v.parse().ok()) {
        disk::RESET_AT.store(n, Ordering::Relaxed);
    }
    // The firmware's SMBIOS table, copied into the heap before the NT
    // layer can be asked for it (GetSystemFirmwareTable; ARCHITECTURE
    // "Firmware tables"). gala-um boots through no firmware and keeps no
    // table (`Firmware::smbios` is None there), so this is the kernel's.
    #[cfg(metal)]
    if let Some(e) = info.smbios {
        match boot::copy_smbios_table(&info) {
            Ok(table) => {
                info!("smbios: {} bytes of table kept", table.len());
                platform::init_firmware(nt::platform::Smbios {
                    major: e.major,
                    minor: e.minor,
                    docrev: e.docrev,
                    table,
                });
            }
            Err(why) => warn!("smbios: no table kept ({why})"),
        }
    }
    // UEFI's runtime services, for the firmware's variables
    // (NtQuerySystemEnvironmentValueEx; ARCHITECTURE "UEFI runtime
    // services"): their identity map built once the kernel's tables are.
    #[cfg(metal)]
    init_efi(&info);
    // `profile=server` (ROADMAP SD): no graphical interface, ever. Before
    // `nt::init`, which asks for the screen: it stays the console's.
    if cmdline.value("profile") == Some("server") {
        nt::desktop::set_server_profile();
        info!("profile: server (no desktop, no console windows)");
    }
    // Before the desktop (`nt::init`) starts the input thread, which
    // reads the USB keyboards and mice found here.
    usb::init();
    // The hardware report: the stick looked for, the first write as soon
    // as it is found (the drivers' findings so far).
    #[cfg(all(metal, not(test)))]
    if hwreport.is_some() {
        hwreport::start();
        hwreport::stage("the drivers started");
    }
    // The sound device (virtio-sound), before programs can open its
    // streams.
    sound::init();
    // The virtio-input devices, before a program can ask for the touch
    // screens; the input thread reads them once the desktop starts it.
    #[cfg(metal)]
    input::discover();
    nt::init();
    net::init(net::dhcp::settings(&cmdline), handover::carried_lease(&info));
    phase(&cmdline, "drivers");
    // R8: the signed manifest, checked before anything else is loaded.
    trust::boot(&info);
    phase(&cmdline, "manifest");
    // The volume the boot files came from, checked against the manifest
    // (ROADMAP MEM step 2).
    fs::bootvol::find(&info);
    phase(&cmdline, "boot_volume");
    if handover::wanted(&cmdline)
        && let Some(file) = handover::next_image(&info, &cmdline)
    {
        trust::prepare(file);
    }
    for module in info.modules.iter() {
        if module.cmdline == trust::MODULE_STRING {
            continue;
        }
        // `tar:<dir>`: a directory tree packed by xtask, shipped as C:\<dir>
        // (read-only files); `tarw:<dir>`: the same, writable (data files).
        if let Some(dir) = module.cmdline.strip_prefix("tar:") {
            add_tree(dir, module.path, module.data, false);
        } else if let Some(dir) = module.cmdline.strip_prefix("tarw:") {
            add_tree(dir, module.path, module.data, true);
        } else if module.cmdline == fs::bootvol::TABLE_STRING {
            // An installed disk's boot table: its files are read from the
            // boot volume when used, not loaded (ROADMAP MEM step 2).
            fs::bootvol::add_files(module.data);
        } else if module.cmdline == "registry" {
            // A scenario's registry keys (nt::registry::load_more).
            let loaded = core::str::from_utf8(module.data)
                .map_err(|_| nt::status::NtStatus::INVALID_PARAMETER)
                .and_then(|text| nt::registry::load_more(text, nt::platform::system_time()));
            if let Err(e) = loaded {
                warn!("registry: cannot load {}: {e:?}", module.path);
            }
        } else if let Err(e) =
            nt::file::add_boot_file(module.cmdline, module.file_name(), module.data, false)
        {
            warn!("fs: cannot add {}: {e:?}", module.path);
        }
    }

    // Profiles among the boot's files belong to their users.
    if let Err(e) = nt::accounts::assign_boot_profiles() {
        warn!("profiles: {e:?}");
    }
    // The Linux view's user database, from the accounts (lx::identity):
    // /etc/passwd and /etc/group, and the boot user's profile.
    if let Err(e) = lx::identity::publish() {
        error!("lx: identity: cannot publish the user database: {e:?}");
    }
    // `persist`: C: is kept on the disk (changes since earlier boots are
    // replayed now, over the boot's files). An installed machine (a disk
    // with gala's C: partition, IN step 4) keeps it without being asked.
    if cmdline.flag("persist") || nt::persist::installed() {
        nt::persist::CRASH_TEST.store(cmdline.flag("crashtest"), Ordering::Relaxed);
        #[cfg(all(metal, target_arch = "x86_64"))]
        handover::sleep::WAKE_TEST.store(cmdline.flag("waketest"), Ordering::Relaxed);
        // `writeback_ms=`: the lazy writer's cadence.
        if let Some(ms) = cmdline.value("writeback_ms").and_then(|v| v.parse().ok()) {
            nt::persist::set_cadence_ms(ms);
        }
        nt::persist::mount();
        handover::check_volume(&info);
        // R8 step 6: a release below the disk's rollback floor does not run.
        if let Err(e) = trust::check_rollback(nt::persist::floor().map(|f| f.floor)) {
            error!("rollback: refused: {e}; this release must not run on this disk");
            stop(QemuExitCode::Failure);
        }
    }
    // C: is made: what is older is made again by the next kernel's boot (a
    // kernel handover reopens the programs' files).
    nt::file::mark_boot_done();
    // The registry's keys are made too: from here what programs make,
    // change or delete is noted, so a handover carries it (with or
    // without `persist`'s log: ARCHITECTURE "Registry keys across a
    // handover").
    nt::registry::mark_boot_done();
    // How desktops are shown, before the programs a handover carried go
    // on: their desktops are shown again as they come back.
    // The desktop's wallpaper (`wallpaper=<name>`, else one at random).
    nt::desktop::choose_wallpaper(cmdline.value("wallpaper"));
    // The screen's DPI: the boot user's choice in the registry (a kept
    // one is whole by now), else the panel's recommended scale.
    nt::desktop::dpi::choose();
    // `linux_mirror=<base URL>` (percent-encoded): the start menu's Linux
    // distributions are fetched from there (ROADMAP LD step 7's scenario).
    if let Some(url) = cmdline.value("linux_mirror") {
        let mut decoded = alloc::vec::Vec::new();
        let text = cmdline::percent_decode(url, &mut decoded)
            .ok()
            .and_then(|()| core::str::from_utf8(&decoded).ok())
            .and_then(|t| nt::process::intern(t).ok());
        match text {
            Some(t) => {
                nt::action::set_linux_mirror(t);
                info!("desktop: Linux distributions are fetched from {t} (linux_mirror=)");
            }
            None => warn!("desktop: linux_mirror={url} is not a URL; ignored"),
        }
    }
    // `presenter=test|none` (ROADMAP RS B3a): a headless desktop, the
    // console session's shown by a frame in memory or by nothing.
    if let Some(name) = cmdline.value("presenter") {
        if nt::desktop::set_local_presenter(name) {
            info!("desktop: the console session's desktop is shown by {name} (presenter=)");
        } else {
            warn!("desktop: presenter={name} is not a presenter (test, none); ignored");
        }
    }
    if let Some(size) = cmdline.value("presenter_size") {
        nt::desktop::set_local_presenter_size(size);
    }
    // `wlan=sim`: a simulated wireless adapter with scripted networks
    // behind wlanapi.dll (nt::wlan); `wlan=off`, the default: none.
    // Before the programs a handover carried: their wlanapi sessions
    // and the connection come back onto it (`handover::wifi`).
    if let Some(mode) = cmdline.value("wlan")
        && !nt::wlan::configure(mode)
    {
        error!("wlan: {mode:?}: not a mode (sim, off)");
    }
    // `lxrun=`'s /tmp (1777) before the programs a handover carried go
    // on: the previous kernel made it before they started, so none of
    // them sees it made (an inotify watch on /: handover_lx_inotify).
    if cmdline.value("lxrun").is_some()
        && let Err(e) = nt::file::with_fs(lx::file::tmp_dir)
    {
        warn!("lxrun: no /tmp: {e:?}");
    }
    // Programs the previous kernel handed over go on (ROADMAP R9 (b)).
    handover::resume_programs(&info);
    // After a sleep: the windows told the machine is back.
    #[cfg(all(metal, target_arch = "x86_64"))]
    handover::sleep::after_programs();
    // Handover requests: the updater's (`gala system update apply`, for
    // the release it staged) on every boot but `handover=0`'s; with
    // `handover=<n>` any program's too (GalaRequestHandover, tests).
    let handover_requests = if cmdline.value("handover") == Some("0") {
        info!("handover: this boot takes no handover requests (handover=0)");
        None
    } else {
        let tests = handover::wanted(&cmdline);
        match nt::syscalls::take_handover_requests(tests) {
            Ok(event) => {
                if !tests {
                    info!(
                        "handover: requests are taken from the updater only (gala system update \
                         apply, for the release it staged)"
                    );
                }
                Some(event)
            }
            Err(e) => {
                error!("handover: cannot take requests: {e:?}");
                None
            }
        }
    };

    nt::syscalls::set_trace(cmdline.flag("trace"));
    // `conpty=trace`: pseudo consoles log their VT traffic (nt::conhost).
    nt::conhost::set_tracing(cmdline.value("conpty") == Some("trace"));
    // `logtee=C:/dir` (percent-encoded): writes to files below it are
    // logged too (nt::logtee).
    if let Some(dir) = cmdline.value("logtee") {
        let mut decoded = alloc::vec::Vec::new();
        if cmdline::percent_decode(dir, &mut decoded).is_ok() {
            nt::logtee::configure(core::str::from_utf8(&decoded).unwrap_or(""));
        }
    }
    if cmdline.flag("callcosts") {
        callcosts::arm();
    }
    sched::CHECK_USER_RETURN.store(cmdline.flag("checkuser"), Ordering::Relaxed);
    arch::smp::set_tlb_paranoid(cmdline.flag("tlbparanoid"));
    sched::NO_MIGRATE.store(cmdline.flag("nomigrate"), Ordering::Relaxed);
    mm::FRAME_CHECK.store(cmdline.flag("framecheck"), Ordering::Relaxed);
    nt::vm::EAGER_COMMIT.store(cmdline.flag("eagercommit"), Ordering::Relaxed);
    // The watchdog's test: CPU 1 stops taking timer interrupts for a while.
    time::set_hang_test(cmdline.flag("hangtest"));
    time::set_sample_probe(cmdline.flag("sampleprobe"));
    if cmdline.flag("parkdelay") {
        arch::handover::delay_next_park();
        info!("handover: parkdelay: the next park IPI is taken 3 s late (test)");
    }
    // The kernel watchdog's test: this thread stays in the kernel 25 s
    // (interrupts on, never blocking).
    if cmdline.flag("spintest") {
        spin_test();
    }
    events::set_mask(cmdline.value("events").map_or(0, events::parse_mask));
    // `events_from=<seconds>`: the stream starts that long after boot (a
    // failure late in a long run, without the run's whole stream).
    // `events_from=call:<service>`: it starts at the first such system
    // call instead, for a window a clock cannot place -- what a program
    // does after a point of its own, where how long the run takes to
    // reach that point is the machine's business.
    if let Some(text) = cmdline.value("events_from") {
        if let Some(service) = text.strip_prefix("call:") {
            events::start_at_call(service);
        } else if let Ok(secs) = text.parse::<u64>() {
            events::start_later(secs);
        } else {
            warn!(
                "events: events_from={text} is not <seconds> or call:<service>, \
                 so the stream starts now (events_from=)"
            );
        }
    }
    if let Some(pids) = cmdline.value("events_pid") {
        events::set_syscall_pids(pids);
    }
    if let Some(text) = cmdline.value("events_match") {
        events::set_syscall_match(text);
    }
    // `events_data=<n>`: how much of a value's data a value event
    // carries, for a record a program writes about itself (the default
    // peek is 64 bytes; nt::syscalls::registry_calls).
    if let Some(text) = cmdline.value("events_data") {
        nt::syscalls::registry_calls::peek_bytes(text);
    }
    // `afd_slow_serve=<ms>`: how long a socket request holds its place
    // after its server has looked and found nothing, which is the window
    // a readiness change arriving is given up on in. For a test of that
    // race (afd_slow_serve; nt::afd::hold_the_place).
    if let Some(text) = cmdline.value("afd_slow_serve") {
        nt::afd::slow_serve(text);
    }
    // `stack_at=<service>[:<n>]`: the calling thread's user stack the
    // first few times a process reaches that system call (nt::stack_at).
    if let Some(spec) = cmdline.value("stack_at") {
        nt::stack_at::arm(spec);
    }
    // `stack_from=<text>`: of those, only the calls a module whose name
    // contains the text is on the stack of (nt::stack_at).
    // `watch=<address>[:<n>]`, or `watch=<module>+<offset>[:<n>]` for an
    // address only the run knows: a watchpoint the kernel arms on every
    // user thread, which records who writes the address and from where
    // and leaves the program none the wiser (nt::watch).
    if let Some(spec) = cmdline.value("watch") {
        nt::watch::arm(spec);
    }
    // `watch_len=<bytes>`: how many bytes of it (1, 2, 4 or 8).
    if let Some(text) = cmdline.value("watch_len") {
        nt::watch::set_len(text);
    }
    // `watch_kind=write|rw|exec`: whether reads are watched too, or the
    // instruction at the address rather than an access to it.
    if let Some(text) = cmdline.value("watch_kind") {
        nt::watch::set_kind(text);
    }
    if let Some(text) = cmdline.value("stack_from") {
        nt::stack_at::only_from(text);
    }
    // `stack_match=<text>`: of those, only the calls one of whose
    // arguments points at text containing it (nt::stack_at).
    if let Some(text) = cmdline.value("stack_match") {
        nt::stack_at::only_matching(text);
    }
    // `stack_words=<n>`: how far up the caller's stack a capture reads,
    // for a service whose own frame hides the caller (nt::stack_at).
    if let Some(text) = cmdline.value("stack_words") {
        nt::stack_at::scan_words(text);
    }
    // `x64jit=<on|off|diff>`: x64 programs' code translated to A64 and
    // run natively (the default), interpreted alone, or translated and
    // compared block by block with the interpreter (ARCHITECTURE "The
    // x64 JIT on ARM64").
    #[cfg(emulates_x64)]
    if let Some(mode) = cmdline.value("x64jit") {
        arch::jit::set_mode(mode);
    }
    // `hook=<event>[/<text>][:<n>]=<action>[+<secs>]`: what the kernel
    // does when something happens on the screen, where the host cannot
    // know in advance that it will (nt::hooks). Written more than once
    // to arm more than one hook, so it reads every word and not the
    // last.
    for spec in cmdline.values("hook") {
        nt::hooks::arm(spec);
    }
    // `trace_from=<dll>!<Interface>::<Method>[:<n>]`: every call a
    // program makes into one of gala's DLLs, from the first time it
    // reaches that method (nt::tracecall). Needs `events=call`.
    if let Some(spec) = cmdline.value("trace_from") {
        nt::tracecall::set_from(spec);
    }
    // `etw_from=<text>`: of the events that session would keep, only
    // those a process whose name has the text in it wrote. Read before
    // `etw=`, so the line that says what the session is for says this
    // too (nt::etw).
    if let Some(text) = cmdline.value("etw_from") {
        nt::etw::only_from(text);
    }
    // `etw=<provider or name>[:<level>[:<keyword>[:<n>]]]`: the trace
    // session gala starts on a program's behalf, so that a run reads the
    // program's own telemetry without the program asking for it
    // (nt::etw). TraceLogging builds no payload for a provider no
    // session enabled, so without this a program's providers are
    // registered and silent.
    if let Some(spec) = cmdline.value("etw") {
        nt::etw::set(spec);
    }
    // `imports=<program>[!<dll>][:<n>]`: the first call a program makes
    // through each of its import slots, which is the only way to see a
    // call into a DLL gala did not write (nt::traceimports). Needs
    // `events=call`.
    if let Some(spec) = cmdline.value("imports") {
        nt::traceimports::set(spec);
    }
    // `imports_repeat=<n>`: keep each armed slot armed, so that every
    // call through it is recorded and not only the first (the stream
    // becomes a sequence; nt::traceimports). Needs `imports=`.
    if let Some(spec) = cmdline.value("imports_repeat") {
        nt::traceimports::set_repeat(spec);
    }
    // `imports_answers=<n>`: trap the return of each call through an
    // armed slot too, so that the stream says what a call answered and
    // not only what it was handed (nt::traceimports). Needs `imports=`.
    if let Some(spec) = cmdline.value("imports_answers") {
        nt::traceimports::set_answers(spec);
    }
    if let Some(spec) = cmdline.value("imports_strings") {
        nt::traceimports::set_strings(spec);
    }
    // `imports_bytes=<n>`: write the bytes at every place of a recorded
    // call that reads as no text as hex, which is the only reading
    // there is of a structure answered by value (nt::traceimports).
    // Needs `imports=`.
    if let Some(spec) = cmdline.value("imports_bytes") {
        nt::traceimports::set_bytes(spec);
    }
    // `imports_except=<text>[,<text>...]`: leave the imports whose
    // `<dll>!<name>` holds one of the texts unarmed, so that the budget
    // and the records go to the rest of them (nt::traceimports). Needs
    // `imports=`.
    if let Some(spec) = cmdline.value("imports_except") {
        nt::traceimports::set_except(spec);
    }
    // `ledger_except=<text>[,<text>...]`: keep the gaps whose names
    // hold one of the texts out of the missing-features ledger, so that
    // its 512 slots go to the rest (nt::ledger). Every dump says how
    // many records each text kept out.
    if let Some(spec) = cmdline.value("ledger_except") {
        nt::ledger::set_except(spec);
    }
    // `no_gap_reports`: a boot that writes no gap report to
    // C:\gala\reports (nt::gapreport). The reports are local and
    // nothing sends them, so this is for a run that must leave the file
    // system exactly as it found it.
    if cmdline.flag("no_gap_reports") {
        nt::gapreport::set_off();
    }
    // `imports_in=<image>`: arm only the slots in that image -- the
    // `from` of a record -- which narrows a trace by the module a call
    // comes *from* where `imports=<program>!<dll>` narrows it by the
    // one it goes to (nt::traceimports). Needs `imports=`.
    if let Some(spec) = cmdline.value("imports_in") {
        nt::traceimports::set_in(spec);
    }
    if let Some(hz) = cmdline.value("sample_hz").and_then(|v| v.parse::<u64>().ok()) {
        time::set_sample_hz(hz);
    }
    time::emit_calibration_event();
    // The TSC checked against the RTC in the background (recalibrated if
    // they disagree); under `calwrong` and `calstall` (the clock's tests)
    // the programs wait for it.
    time::start_clock_check(cmdline.flag("calwrong") || cmdline.flag("calstall"));
    // `run=a.exe,b.exe` runs the programs one after another; `args=` holds
    // their (percent-encoded) command-line arguments in the same order;
    // `cwd=C:/dir` (percent-encoded) is their current directory (default
    // C:\gala).
    // `as=system`: they run as SYSTEM (the services' account); `as=admin`:
    // as the boot user elevated; else as the boot user (nt::token).
    // `wait=all`: a program has ended when the processes it left running
    // have too (sshd -d hands its connection to sshd-session and exits).
    nt::token::set_boot_system(cmdline.value("as") == Some("system"));
    // `as=admin`: as the boot user elevated (its full token), as
    // "Run as administrator" answered Yes starts a program.
    nt::token::set_boot_admin(cmdline.value("as") == Some("admin"));
    let wait_all = cmdline.value("wait") == Some("all");
    // `failpoint=heap:every:97,...` (and `failseed=<n>`): fault injection
    // while the programs run (kernel/src/failpoint.rs).
    configure_failpoints(&cmdline);
    failpoint::arm();
    // `clock=control,freeze,...`: clock control (kernel/src/clockctl.rs),
    // from the programs' start on.
    configure_clock(&cmdline);
    time::arm_clock_control();
    // `image_trim=always`: every fault trims image pages as if memory were
    // short (nt::section; the forward-progress test).
    nt::section::configure_trim_from(&cmdline);
    // `quota=paged:<bytes>,nonpaged:<bytes>,handles:<n>`: every process's
    // pool and handle limits (nt::quota; tests give small ones).
    if let Some(spec) = cmdline.value("quota") {
        match nt::quota::configure(spec) {
            Ok(()) => info!("quota: {spec}"),
            Err(item) => error!("quota: {spec:?}: cannot use {item:?}"),
        }
    }
    // `record`: what the programs read from outside goes to the debug
    // console; `replay=<boot module>`: they read it from that recording
    // (kernel/src/replay.rs).
    start_record_replay(&info, &cmdline);
    // The Wayland server for Linux desktop programs, listening on
    // /run/user/<uid>/wayland-0 before any program starts (ROADMAP LD):
    // on where the desktop has a shell (not bare: the server profile, or
    // no screen and no `presenter=`), unless `wayland=off`; `wayland=on`
    // starts it anyway, `trace` also logs every request and event.
    // `xwayland=on`: X display :0 too, served by a distribution's
    // Xwayland started at the first X client (wayland::xwayland).
    let wayland_mode =
        cmdline.value("wayland").unwrap_or(if nt::desktop::is_bare() { "off" } else { "on" });
    let xwayland = cmdline.value("xwayland") == Some("on");
    if wayland_mode != "off"
        && let Err(e) = wayland::start(wayland_mode, xwayland)
    {
        error!("wayland: cannot start the server: {e:?}");
    }
    // The taskbar's network icon (nt::desktop::wifi): its agent, `gala
    // wifi agent`, where the desktop has a shell and there is a wireless
    // adapter.
    if !nt::desktop::is_bare() && nt::wlan::has_adapter() {
        nt::action::start_wifi_agent();
    }
    // `start=a.exe,b.exe` (with `start_args=`) starts programs first and
    // does not wait for them: a server the `run=` programs talk to. They
    // end with the boot. `start_as=system`: they run as SYSTEM (services,
    // in session 0) while the `run=` programs stay the boot user's;
    // `start_as=system,user`: one each, in order (`user`: as the boot
    // user, on the console's desktop; the last one given goes for the
    // rest). `start_wait=a.exe,...`: those are waited for before the
    // next one starts (`ssh-keygen -A` making sshd's host keys).
    if let Some(names) = cmdline.value("start") {
        start_programs(&info, &cmdline, names);
        nt::token::set_boot_system(cmdline.value("as") == Some("system"));
    }
    // `sampleprobe`: before the programs, while nothing waits on this CPU.
    time::sample_probe();
    // An answer file on the boot medium installs gala with no questions
    // (ROADMAP IN step 4), before the `run=` programs.
    run_answer_file(&info, &cmdline, handover_requests.as_ref());
    // Kiosk mode, when an earlier `gala kiosk` kept a program (nt::kiosk):
    // it runs as the boot user, full screen, beside the `run=` programs.
    nt::kiosk::start_at_boot(firmware_name(&info));
    if let Some(names) = cmdline.value("run") {
        let mut args = cmdline.value("args").unwrap_or("").split(',');
        for name in names.split(',').filter(|n| !n.is_empty()) {
            let mut decoded = alloc::vec::Vec::new();
            info!("run: begin {name}");
            arch::bootphase::mark("program");
            if cmdline::percent_decode(args.next().unwrap_or(""), &mut decoded).is_err() {
                error!("run: out of memory for {name}'s arguments");
                info!("run: end {name}");
                continue;
            }
            // `cwd=` is percent-encoded too (C:/Program%20Files/...).
            let mut cwd_decoded = alloc::vec::Vec::new();
            let cwd = match cmdline.value("cwd") {
                Some(c) if cmdline::percent_decode(c, &mut cwd_decoded).is_ok() => {
                    core::str::from_utf8(&cwd_decoded).ok()
                }
                other => other,
            };
            let console = console_window(&info, name, cmdline.value("console"));
            // `restart=name[:max]`: a service that is started again when
            // it ends (at most `max` times, default 10; a run of over a
            // minute starts the count again), as the service control
            // manager's recovery actions restart a failed service.
            let restarts = restart_limit(cmdline.value("restart"), name);
            let mut attempt = 0u32;
            // Every turn of the loop sets it; the last one is the
            // run the report is of.
            let mut outcome;
            loop {
                let started = time::raw_monotonic_ns();
                outcome = run_program(
                    &info,
                    &cmdline,
                    name,
                    core::str::from_utf8(&decoded).unwrap_or(""),
                    cwd,
                    wait_all,
                    console.clone(),
                    handover_requests.as_ref(),
                );
                let Some(max) = restarts else { break };
                if time::raw_monotonic_ns().saturating_sub(started) > 60_000_000_000 {
                    attempt = 0;
                }
                if attempt >= max {
                    warn!("service: {name} ended {attempt} times; not restarted again");
                    break;
                }
                attempt += 1;
                info!("service: {name} ended; restarting it ({attempt} of {max})");
                events::emit(
                    events::Category::Process,
                    "service restart",
                    format_args!(r#""name":{},"attempt":{attempt}"#, events::Str(name)),
                );
                sched::sleep_ms(1000);
            }
            // `powercut`: the machine stops here without writing what is
            // pending, as a power failure would (the write-back's crash
            // scenario, `writeback_crash`).
            if cmdline.flag("powercut") {
                info!(
                    "powercut: the machine stops at the end of {name} without writing what is \
                     pending ({})",
                    nt::persist::WritebackStats
                );
                qemu::exit(QemuExitCode::Success);
            }
            // What the program changed is on the disk once it ends (its
            // exit's delete-on-close too), the registry's changes too.
            nt::persist::flush(nt::persist::Cause::ProgramEnd);
            // The report is built from the rows of this same dump, so
            // it can never disagree with the `ledger:` lines above it.
            let mut kept = nt::ledger::Kept::new();
            nt::ledger::dump_keeping(Some(&mut kept));
            nt::gapreport::after_program(
                name,
                outcome,
                &kept,
                nt::gapreport::Shape::here(firmware_name(&info)),
            );
            info!("run: end {name}");
        }
    }
    // `lxrun=/lx/hello_test`: Linux programs, after the `run=` ones
    // (`run_linux_programs`).
    if let Some(paths) = cmdline.value("lxrun") {
        run_linux_programs(&info, &cmdline, paths, wait_all, handover_requests.as_ref());
    }
    // `dump=C:/hs_err_pid4.log,...` (percent-encoded): files the programs
    // left in the ramfs, printed to the log once they have ended (a
    // crashing JVM's error report would otherwise be lost with the VM).
    dump_requested_files();
    failpoint::disarm();
    if failpoint::configured() {
        info!("failpoint: {}", failpoint::Summary);
        // Whether a widened window (`unix_wait:spin`) was hit: preemption
        // there, each waiter queued to run on to its wait.
        let n = sched::preempted_waits();
        if n > 0 {
            info!("sched: preempted between prepare_wait and wait: {n} times");
        }
    }
    replay::finish();

    if let Some(name) = cmdline.value("fault") {
        match Fault::from_name(name) {
            Some(fault) => {
                // On a scheduler thread, so stack overflows hit a guard page.
                info!("provoking fault {fault:?}");
                let index = Fault::ALL.iter().position(|&f| f == fault).unwrap_or(0);
                let provoke = |i: usize| arch::interrupts::provoke(Fault::ALL[i]);
                match sched::spawn("fault", provoke, index) {
                    Ok(t) => {
                        let _ = sched::join(t);
                    }
                    Err(e) => panic!("spawn: {e:?}"),
                }
                panic!("provoked fault did not stop the kernel");
            }
            None => panic!("unknown fault {name:?}"),
        }
    }
    if cmdline.flag("net_echo") {
        net::echo_test();
    }
    if cmdline.flag("selftest") {
        selftest::run_all();
    }
    time::wait_hang_test(cmdline.flag("hangtest"));
    sound::settle();

    nt::ledger::dump();
    let (reports, dropped) = nt::gapreport::stats();
    if reports > 0 || dropped > 0 {
        info!(
            "gap report: {reports} written this boot, {dropped} dropped to make room, in C:{} (`gala gaps`)",
            nt::gapreport::DIRECTORY
        );
    }
    arch::debugcon::flush();
    if events::written() > 0 {
        use core::sync::atomic::Ordering::Relaxed;
        info!(
            "events: {} written: {} through the virtio console, {} writes of the debug console's port (OBSERVABILITY \"What the stream costs\"); profiler samples: {} asked of another CPU, {} not asked (the last NMI not yet taken), {} in user mode, {} in the kernel, {} lost (interrupts off too long), {} of the writing of samples (not kept)",
            events::written(),
            virtio_console::lines(),
            arch::debugcon::writes(),
            time::SAMPLES_ASKED.load(Relaxed),
            time::SAMPLES_UNTAKEN.load(Relaxed),
            time::SAMPLES_USER.load(Relaxed),
            time::SAMPLES_KERNEL.load(Relaxed),
            time::SAMPLES_LOST.load(Relaxed),
            time::SAMPLES_OF_WRITER.load(Relaxed)
        );
    }
    net::log_stats();
    disk::log_stats();
    display::log_stats();
    sound::log_stats();
    #[cfg(metal)]
    input::log_stats();
    nt::desktop::log_clock_stats();
    nt::log_armed_stats();
    info!("nt: {}", nt::stats::Summary);
    info!("nt: {}", nt::stats::Breakdown);
    if callcosts::armed() {
        info!("stats: call path: {}", callcosts::Summary);
    }
    info!("stats: locks waited for: {}", sync::contention::Summary);
    if fs::bootvol::serving() {
        info!("boot volume: {}", fs::bootvol::Summary);
    }
    if nt::persist::has_area() {
        info!("persist: {}", nt::persist::Summary);
    }
    info!("quota: {}", nt::quota::peaks());
    let (shootdowns, ipis) = arch::smp::flush_stats();
    let heap = mm::heap::stats();
    let window_flushes = mm::vmap::WINDOW.lock().flushes();
    info!(
        "stats: {shootdowns} TLB shootdowns ({ipis} IPIs, {} after a move to another CPU), \
         {} frames leaked by deferred frees, {} freed twice; \
         heap {} KiB in use, {} large pages, {window_flushes} mapped-window flushes; \
         frames free {} of {}; heap peak {} KiB, fewest frames free {}; \
         {} frames shared copy-on-write, {} copied at a write",
        arch::smp::moved_flushes(),
        arch::paging::leaked_frames(),
        mm::double_frees(),
        heap.in_use / 1024,
        heap.large_pages,
        mm::frame_stats().0,
        mm::frame_stats().1,
        heap.peak_in_use / 1024,
        mm::frame_low_water(),
        mm::sharing_stats().0,
        mm::sharing_stats().1
    );
    info!("stats: heap by owner: {}", nt::stats::HeapOwners::now(heap.in_use));
    info!("stats: image pages: {}", nt::section::PageStats);
    info!("stats: pagefile: {}", nt::pagefile::Summary);
    info!(
        "stats: frames in use by {}; heap {} slab and {} large pages",
        mm::FrameUses(mm::frame_uses()),
        heap.slab_pages,
        heap.large_pages
    );
    #[cfg(metal)]
    {
        let (threads, dead, slots) = sched::thread_counts();
        info!(
            "stats: threads: {} made since boot, {threads} in the scheduler's table \
             ({dead} dead not reaped yet), {slots} slots",
            sched::threads_made()
        );
        let a = sched::alarm_stats();
        info!(
            "stats: alarms: {} set, {} interrupts for them ({} found nobody due), {} waits ended \
             by one, late p50/p99 {}/{} us",
            a.set,
            a.interrupts,
            a.idle,
            a.late.count(),
            a.late.quantile(500) / 1000,
            a.late.quantile(990) / 1000
        );
        let ((ticks, tick_ns), (passes, idle_ns)) = (time::tick_costs(), sched::idle_costs());
        info!(
            "stats: ticks: {ticks} in {} us; passes of an idle processor: {passes} in {} us",
            tick_ns / 1000,
            idle_ns / 1000
        );
    }
    // R8 step 6: this release has booted and done its work; the disk's
    // rollback floor goes up to what its manifest says.
    raise_rollback_floor();
    // `handover=<n>`: hand the machine over to a fresh copy of the kernel
    // until n handovers are done (ROADMAP R9). A refusal (versions, an
    // image not in the signed manifest) leaves this kernel running.
    if handover::wanted(&cmdline) {
        match handover::go(&info, &cmdline) {
            handover::HandoverError::Incompatible(why) => warn!("handover: refused: {why}"),
            handover::HandoverError::Refused(why) => warn!("handover: refused: {why}"),
            e => panic!("handover: failed: {e:?}"),
        }
    }
    #[cfg(all(metal, not(test)))]
    if hwreport.is_some() {
        finish_report();
    }
    arch::bootphase::mark("boot_ok");
    kprintln!("{BOOT_OK_MARKER}");
    serve_handover_requests(&info, &cmdline, handover_requests.as_ref())
}

/// The end of the boot thread's work on a machine that keeps running
/// (no `qemu_exit`): its desktop shown, the boot thread waits for the
/// updater's handover requests for as long as the machine runs (it is
/// what takes them once no `run=` program is waited for). Else `stop`.
fn serve_handover_requests(
    info: &BootInfo,
    cmdline: &Cmdline,
    requests: Option<&nt::object::ObjectRef>,
) -> ! {
    let Some(requests) = requests.filter(|_| !QEMU_EXIT.load(Ordering::Relaxed)) else {
        stop(QemuExitCode::Success)
    };
    nt::persist::flush(nt::persist::Cause::Shutdown);
    nt::desktop::show_console_at_boot_end();
    info!("boot: the boot thread's work is done; it waits for the updater's handover requests");
    let requests = core::slice::from_ref(requests);
    loop {
        if wait_real_secs_any(requests, 3600).is_some() {
            take_handover(info, cmdline);
        }
    }
}

/// The end of the boot thread's work: QEMU exits with `code` (`qemu_exit`),
/// else the boot thread ends and its CPU runs its idle thread. (A boot
/// thread that halted in a loop instead stayed "in the kernel without
/// blocking" forever: the flight recorder's watchdog reported it every
/// 20 s and its reports pushed every real event out of the ring.)
/// `schedtest`: the scheduler's own check, early (the aarch64 port's
/// `arm_sched`, before anything else starts threads, on the boot CPU
/// alone): two kernel threads yield to each other 100 rounds each; then
/// each spins without yielding until the other has arrived, then again
/// until the other has left: on one CPU only the tick's preemption moves
/// them on, and the second spin needs a tick on the thread a tick switched
/// to (an interrupt not yet ended at a switch from inside its handler
/// would hold every further tick back); then each sleeps 10 ms (woken by
/// the tick) and both are joined. Logged `schedtest: ok` only if they took
/// turns (each round's runner differed from the last's almost every
/// time), both got through both spins (within 2 s of the counter each),
/// each slept at least its 10 ms in ticks (one clock: the tick's) and both
/// ended; else what was seen, as an error.
fn sched_selftest() {
    use core::sync::atomic::AtomicUsize;
    const ROUNDS: usize = 100;
    static LAST: AtomicUsize = AtomicUsize::new(usize::MAX);
    static TURNS: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicUsize = AtomicUsize::new(0);
    /// The shortest sleep seen, in ticks.
    static SLEPT: AtomicUsize = AtomicUsize::new(usize::MAX);
    const SLEEP_TICKS: usize = (10 * time::TICK_HZ / 1000) as usize;
    /// Each thread's arrival at the spins and leaving them; how many
    /// threads got through both.
    static ARRIVED: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
    static LEFT: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
    static PREEMPTED: AtomicUsize = AtomicUsize::new(0);
    /// Spins until `flag` is set, at most 2 s of the counter: whether it
    /// was set.
    fn spin_until(flag: &AtomicUsize) -> bool {
        let until = time::raw_monotonic_ns() + 2_000_000_000;
        while flag.load(Ordering::Acquire) == 0 && time::raw_monotonic_ns() < until {
            core::hint::spin_loop();
        }
        flag.load(Ordering::Acquire) != 0
    }
    fn worker(me: usize) {
        for _ in 0..ROUNDS {
            if LAST.swap(me, Ordering::Relaxed) != me {
                TURNS.fetch_add(1, Ordering::Relaxed);
            }
            sched::yield_now();
        }
        ARRIVED[me].store(1, Ordering::Release);
        let arrived = spin_until(&ARRIVED[1 - me]);
        LEFT[me].store(1, Ordering::Release);
        if arrived && spin_until(&LEFT[1 - me]) {
            PREEMPTED.fetch_add(1, Ordering::Relaxed);
        }
        let before = time::raw_ticks();
        sched::sleep_ms(10);
        SLEPT.fetch_min((time::raw_ticks() - before) as usize, Ordering::Relaxed);
        DONE.fetch_add(1, Ordering::Relaxed);
    }
    let start = time::raw_monotonic_ns();
    let spawned = [sched::spawn("schedtest0", worker, 0), sched::spawn("schedtest1", worker, 1)];
    for id in spawned.iter().flatten() {
        let _ = sched::join(*id);
    }
    let ms = (time::raw_monotonic_ns() - start) / 1_000_000;
    let (turns, done) = (TURNS.load(Ordering::Relaxed), DONE.load(Ordering::Relaxed));
    let slept = SLEPT.load(Ordering::Relaxed);
    let preempted = PREEMPTED.load(Ordering::Relaxed);
    if spawned.iter().all(Result::is_ok)
        && done == 2
        && turns >= ROUNDS
        && preempted == 2
        && slept >= SLEEP_TICKS
    {
        info!(
            "schedtest: ok: 2 threads took {turns} turns in {ROUNDS} rounds each, both through spins \
             only preemption ends, slept {slept} ticks (asked {SLEEP_TICKS}), joined ({ms} ms)"
        );
    } else {
        error!(
            "schedtest: failed: spawned {:?}, {done} of 2 ended, {turns} turns in {ROUNDS} rounds \
             each, {preempted} of 2 through the spins, shortest sleep {slept} ticks of {SLEEP_TICKS} \
             asked, {ms} ms",
            spawned.map(|r| r.is_ok())
        );
    }
}

/// Marks boot phase `name` (`arch::bootphase`). With `stop_after=<name>`
/// on the command line the boot ends there: logged, then QEMU exits with
/// success under `qemu_exit` (else the CPU halts). For scenarios that
/// check a boot up to one phase (the aarch64 port's `arm_boot`, while the
/// phases after it are not ported) and for quick checks of early boot.
/// Not `stop`: nothing it flushes or ends exists this early.
/// `spintest` (scenario `kernel_watchdog`): the boot thread stays in the
/// kernel, interrupts on and never blocking, for SECONDS of the watchdog's
/// own measure -- ticks that found it there (`flight::kernel_ticks`) --
/// so its report at `flight::KERNEL_RUN_SECONDS` falls inside the spin
/// however the host runs the machine. Spinning by the clock did not: under
/// TCG the clock follows the host's while a starved vCPU takes fewer
/// ticks (ARCHITECTURE "What a guest's clock follows"), and on a loaded
/// host 25 s of the clock held under 20 s of ticks. Every 5 s of the clock
/// it says how far it got, so a machine whose ticks stop reaching it ends
/// in xtask's timeout with the count in the log.
fn spin_test() {
    const SECONDS: u64 = 25;
    const SAY_EVERY_NS: u64 = 5_000_000_000;
    let me = sched::current().as_usize();
    let want = SECONDS * time::TICK_HZ;
    info!("spintest: the boot thread spins in the kernel for {SECONDS} s of its own ticks");
    let (clock0, ticks0, reports0) =
        (time::raw_monotonic_ns(), flight::kernel_ticks(me), flight::kernel_reports());
    let (mut ticks, mut clock, mut said) = (0, 0, 0);
    while ticks < want {
        core::hint::spin_loop();
        ticks = flight::kernel_ticks(me).wrapping_sub(ticks0);
        clock = time::raw_monotonic_ns().saturating_sub(clock0);
        if clock / SAY_EVERY_NS > said {
            said = clock / SAY_EVERY_NS;
            info!("spintest: {ticks} of {want} ticks after {} s of the clock", said * 5);
        }
    }
    let reports = flight::kernel_reports().wrapping_sub(reports0);
    info!(
        "spintest: done: {ticks} ticks ({} ms at {} Hz) found it in the kernel over {} ms of \
         the clock; the watchdog reported a thread in the kernel {reports} time(s)",
        ticks * 1000 / time::TICK_HZ,
        time::TICK_HZ,
        clock / 1_000_000
    );
}

fn phase(cmdline: &Cmdline, name: &str) {
    arch::bootphase::mark(name);
    if cmdline.value("stop_after") == Some(name) {
        // With interrupts on, the line says whether the tick runs: three
        // ticks waited for (2 s of the counter at most).
        if arch::cpu::interrupts_enabled() {
            let until = time::raw_monotonic_ns() + 2_000_000_000;
            while time::ticks() < 3 && time::raw_monotonic_ns() < until {
                core::hint::spin_loop();
            }
            let ticks = time::ticks();
            if ticks >= 3 {
                info!(
                    "boot: stopping after boot phase {name} (stop_after), the tick running ({ticks} ticks)"
                );
            } else {
                warn!(
                    "boot: stopping after boot phase {name} (stop_after), {ticks} ticks in 2 s: the tick does not run"
                );
            }
        } else {
            info!("boot: stopping after boot phase {name} (stop_after)");
        }
        if QEMU_EXIT.load(Ordering::Relaxed) {
            qemu::exit(QemuExitCode::Success);
        }
        arch::cpu::halt_forever();
    }
}

/// The hardware report's last write of the boot's work, waited for, and
/// where to find it said on the screen (which keeps the log a while
/// before the desktop takes it: the person reads it there).
#[cfg(all(metal, not(test)))]
fn finish_report() {
    hwreport::stage("the boot's work is done");
    if hwreport::wait_written(120_000)
        && let Some((n, size, port)) = hwreport::written()
    {
        info!(
            "hwreport: the report is on the USB stick (port {port}): {}/{}{n}{} ({} KiB). It is written again while the log grows (every 30 s, 20 times at most); the machine can be switched off at any time.",
            hwreport::DIR,
            hwreport::PREFIX,
            hwreport::SUFFIX,
            size / 1024
        );
    } else {
        warn!(
            "hwreport: the report could not be written to the stick (the lines above say why); it is only on this screen"
        );
    }
    if !QEMU_EXIT.load(Ordering::Relaxed) {
        info!("hwreport: the desktop starts in 20 seconds");
        sched::sleep_ms(20_000);
    }
}

fn stop(code: QemuExitCode) -> ! {
    // What C: has pending goes to the disk before the machine stops.
    nt::persist::flush(nt::persist::Cause::Shutdown);
    if QEMU_EXIT.load(Ordering::Relaxed) {
        qemu::exit(code);
    }
    // A machine that keeps running shows its desktop (the downloadable
    // images: their programs are console programs).
    nt::desktop::show_console_at_boot_end();
    info!("boot: the boot thread's work is done; it ends");
    sched::exit()
}

/// Raises the disk's rollback floor to the verified manifest's (R8).
fn raise_rollback_floor() {
    let (Some(want), Some(before)) = (trust::floor_for_disk(), nt::persist::floor()) else {
        return;
    };
    match nt::persist::raise_floor(want) {
        Some(Ok(now)) if now != before => info!(
            "rollback: the disk's floor is release {} (was {}), highest release seen {}",
            now.floor, before.floor, now.highest
        ),
        Some(Err(e)) => warn!("rollback: cannot raise the disk's floor: {e:?}"),
        _ => {}
    }
}

/// Installs the `failpoint=`/`failseed=` rules (not armed yet).
fn configure_failpoints(cmdline: &Cmdline) {
    let Some(spec) = cmdline.value("failpoint") else { return };
    if !failpoint::COMPILED_IN {
        warn!("failpoint: compiled out of release builds; {spec:?} ignored");
        return;
    }
    // `failtrace`: each injected failure logged with a backtrace.
    failpoint::set_trace(cmdline.flag("failtrace"));
    match failpoint::configure_from(spec, cmdline.value("failseed")) {
        Ok(()) => info!("failpoint: {spec} (seed {})", cmdline.value("failseed").unwrap_or("0")),
        Err(e) => error!("failpoint: {spec:?}: {e:?}"),
    }
}

/// Waits up to `secs` seconds of real time for `objects` (one of them);
/// the index of the one signaled. Under clock control the programs' clock
/// may be frozen or jump, so the wait looks at the real clock every second
/// of the programs' time (with no clock control: one wait).
fn wait_real_secs_any(objects: &[nt::object::ObjectRef], secs: u64) -> Option<usize> {
    use nt::wait::Timeout;
    let until = time::raw_ticks() + secs * time::TICK_HZ;
    loop {
        // A second at a time: a state dump asked for by an NMI (a boot
        // test timing out) is done from here, where locks may be taken.
        let step = time::TICK_HZ.min(secs * time::TICK_HZ);
        let timeout = Timeout::Tick(time::ticks() + step);
        let status = nt::wait::wait_for(objects, false, timeout);
        if status != nt::status::NtStatus::TIMEOUT {
            return (status.0 < objects.len() as u32).then_some(status.0 as usize).or(Some(0));
        }
        // A hot swap the NMI found (ROADMAP SN step 1d), from a thread
        // that may wait and take locks.
        #[cfg(metal)]
        if hotswap::requested() {
            hotswap::run();
        }
        if statedump::take_request() {
            statedump::full_dump();
        }
        if time::raw_ticks() >= until {
            return None;
        }
    }
}

/// `record` / `replay=<boot module>`: starts recording the programs'
/// inputs to the debug console, or replaying them from the boot module
/// with that file name; the boot time is the first input.
fn start_record_replay(info: &BootInfo, cmdline: &Cmdline) {
    if cmdline.flag("record") {
        replay::record_to(events::emit_record);
        replay::info("cmdline", cmdline.as_str());
        info!("replay: recording to the debug console");
    } else if let Some(name) = cmdline.value("replay") {
        let module = info.modules.iter().find(|m| m.file_name() == name);
        match module.map(|m| replay::replay_from(m.data)) {
            Some(Ok(())) => info!("replay: replaying {name}"),
            Some(Err(e)) => error!("replay: {name}: not a recording this build reads ({e:?})"),
            None => error!("replay: no boot module {name}"),
        }
    }
    if replay::on() {
        time::set_boot_system_time(replay::u64_input(
            replay::Kind::BootTime,
            0,
            time::boot_system_time,
        ));
    }
}

/// Installs the `clock=` settings (armed when the programs start).
fn configure_clock(cmdline: &Cmdline) {
    let Some(spec) = cmdline.value("clock") else { return };
    if !clockctl::COMPILED_IN {
        warn!("clock: clock control is compiled out of release builds; {spec:?} ignored");
        return;
    }
    if let Err(item) = clockctl::configure(spec) {
        error!("clock: {spec:?}: cannot use {item:?}");
    }
}

/// Makes UEFI's runtime services callable (`arch::efi`) and says so, or
/// says why they are not: one `efi:` line either way.
#[cfg(metal)]
fn init_efi(info: &BootInfo) {
    let rt = match &info.efi {
        Ok(rt) => rt,
        Err(why) => {
            info!("efi: no runtime services ({why})");
            return;
        }
    };
    let (major, minor) = (rt.revision >> 16, rt.revision & 0xffff);
    match arch::efi::init(rt) {
        Ok(bounce) => {
            info!(
                "efi: runtime services at {:#x} (system table revision {major}.{minor}, {}): {} runtime regions ({} KiB) identity-mapped for calls in physical mode",
                rt.table_phys,
                rt.vendor(),
                rt.count,
                rt.bytes() / 1024
            );
            log_efi_map(rt);
            info!(
                "efi: GetVariable at {:#x}, SetVariable at {:#x}; bounce buffer at {bounce:#x} ({} KiB)",
                rt.get_variable,
                rt.set_variable,
                arch::efi::BOUNCE_SIZE / 1024
            );
        }
        Err(e) => {
            warn!("efi: runtime services at {:#x} not callable: {e}", rt.table_phys);
            log_efi_map(rt);
            return;
        }
    }
    log_boot_current();
}

/// The runtime regions of the firmware's memory map, one line each, with
/// how the identity map holds them (`arch::efi::flags`): what a call that
/// faults in the firmware is read against.
#[cfg(metal)]
fn log_efi_map(rt: &boot::efi::Runtime) {
    for r in rt.regions() {
        info!(
            "efi: region {:#x}..{:#x} type {} attributes {:#x}: {}",
            r.phys,
            r.end(),
            r.kind,
            r.attribute,
            arch::efi::flags_text(arch::efi::flags(r))
        );
    }
}

/// Says which of the firmware's boot options booted this machine
/// (`BootCurrent` and its `Boot####`'s description): what tells a boot
/// through gala's own boot entry from one through the removable-media
/// path (ARCHITECTURE "UEFI runtime services").
#[cfg(metal)]
fn log_boot_current() {
    use boot::efi::{
        BOOT_CURRENT, GLOBAL_VARIABLE, Utf16Text, boot_option_name, load_option_description, status,
    };
    let mut current = [0u8; 2];
    let (s, size, _) = arch::efi::get_variable(&BOOT_CURRENT, &GLOBAL_VARIABLE, &mut current);
    if s != status::SUCCESS || size != 2 {
        info!("efi: no BootCurrent ({}, {size} bytes)", status::name(s));
        return;
    }
    let n = u16::from_le_bytes(current);
    let name = boot_option_name(n);
    let mut option = [0u8; 1024];
    let (s, size, _) = arch::efi::get_variable(&name, &GLOBAL_VARIABLE, &mut option);
    let mut text = [0u16; 64];
    match load_option_description(&option[..size.min(option.len())], &mut text) {
        Some(len) if s == status::SUCCESS => {
            info!("efi: booted through {} \"{}\"", Utf16Text(&name), Utf16Text(&text[..len]));
        }
        _ => info!(
            "efi: booted through {} (its option not read: {})",
            Utf16Text(&name),
            status::name(s)
        ),
    }
}

fn log_boot_info(info: &BootInfo) {
    if info.handover.is_none() {
        info!("limine base revision: {}", info.base_revision);
    }
    if let Some((name, version)) = info.bootloader {
        info!("bootloader: {name} {version}");
    }
    match info.firmware {
        Some(FirmwareType::Efi64) => info!("firmware: UEFI {}", arch::NAME),
        // A PC's BIOS (SeaBIOS in QEMU): booted as well, with no runtime
        // services ("UEFI runtime services").
        Some(FirmwareType::X86Bios) if arch::NAME == "x86_64" => {
            info!("firmware: BIOS {}", arch::NAME)
        }
        Some(other) => warn!("firmware: {other:?} (only UEFI {} is supported)", arch::NAME),
        None => warn!("firmware: unknown"),
    }
    info!("cmdline: {:?}", info.cmdline);
    info!("hhdm offset: {:#018x}", info.hhdm_offset);
    match info.smbios {
        Some(e) => info!(
            "smbios: {}.{}.{} table {:#x} len {} ({}-bit entry point)",
            e.major,
            e.minor,
            e.docrev,
            e.table_phys,
            e.table_len,
            if e.bits_64 { 64 } else { 32 },
        ),
        // No firmware tables: GetSystemFirmwareTable has nothing to give
        // (after a handover, too).
        None => warn!("smbios: none provided"),
    }
    if let Some(addr) = info.kernel_address {
        info!("kernel image: phys {:#x} -> virt {:#x}", addr.physical_base, addr.virtual_base);
    }
}

/// The `framebuffer:` lines: the mode in use and its format (or why gala
/// cannot draw it, the console then staying on the serial port), the
/// modes the firmware offered, the screen's EDID, and how the mode in use
/// compares with the screen's preferred one.
fn log_screen(screen: Option<&display::pixel::Screen>, noscreen: bool) {
    let Some(s) = screen else {
        if !noscreen {
            warn!("framebuffer: none provided (the console stays on the serial port)");
        }
        return;
    };
    let m = s.current;
    match (s.verdict, noscreen) {
        (Ok(p), true) => info!(
            "framebuffer: {}x{} {p}, pitch {}, given, unused (noscreen)",
            m.width, m.height, m.pitch
        ),
        (Ok(p), false) => info!(
            "framebuffer: {}x{} {p}, pitch {} ({} for the pixels)",
            m.width,
            m.height,
            m.pitch,
            m.width * p.bytes() as u64
        ),
        (Err(why), _) => warn!(
            "framebuffer: {}x{} {} bpp, masks {:?}, model {}, pitch {}: not drawn: {why}; the console stays on the serial port",
            m.width, m.height, m.bpp, m.masks, m.memory_model, m.pitch
        ),
    }
    match s.mode_count {
        Some(n) if n as usize > s.modes().len() => info!(
            "framebuffer: {n} modes offered (the first {}): {}",
            s.modes().len(),
            display::pixel::ModeList(s.modes())
        ),
        Some(n) => info!("framebuffer: {n} modes offered: {}", display::pixel::ModeList(s.modes())),
        None if s.handed_over => {
            info!("framebuffer: modes and EDID {}", display::pixel::HANDED_OVER)
        }
        None => info!("framebuffer: the bootloader lists no modes"),
    }
    match (s.edid, s.edid_size) {
        _ if s.handed_over => {}
        (Some(e), _) => info!("framebuffer: EDID {e}"),
        (None, 0) => info!("framebuffer: no EDID from the firmware"),
        (None, n) => warn!("framebuffer: an EDID of {n} bytes that is not one (no header)"),
    }
    info!("framebuffer: {}x{} in use: {}", m.width, m.height, s.choice());
}

fn log_memory_map(info: &BootInfo) -> MemorySummary {
    info!("memory map ({} entries):", info.memory_map.len());
    for region in info.memory_map.iter() {
        info!(
            "  {:#018x}-{:#018x} {:>10} KiB  {}",
            region.base,
            region.end(),
            region.len / 1024,
            region.kind
        );
    }
    let summary = match MemorySummary::from_regions(info.memory_map.iter()) {
        Ok(summary) => summary,
        Err(e) => panic!("invalid memory map: {e}"),
    };
    for kind in RegionKind::KNOWN {
        let bytes = summary.bytes_of(kind);
        if bytes != 0 {
            info!("  total {:<22} {:>8} KiB", kind.name(), bytes / 1024);
        }
    }
    if summary.unknown_bytes != 0 {
        warn!("  total {:<22} {:>8} KiB", "unknown types", summary.unknown_bytes / 1024);
    }
    info!(
        "usable memory: {} MiB, highest usable address {:#x}",
        summary.usable_bytes / (1024 * 1024),
        summary.highest_usable_end
    );
    summary
}

/// Stops after a failure: reports to QEMU in test mode, otherwise halts.
fn finish(code: QemuExitCode) -> ! {
    if QEMU_EXIT.load(Ordering::Relaxed) {
        // Said first: a run that then does not end names where it stopped
        // (the exit's own line follows if the host does not end it).
        console::emergency_line(format_args!(
            "qemu: ending the run ({:?}){}",
            code,
            boot::stack::Usage
        ));
        qemu::exit(code);
    }
    arch::cpu::halt_forever()
}

/// Called from the executable's `#[panic_handler]`.
pub fn panic(info: &core::panic::PanicInfo) -> ! {
    arch::bootphase::panic();
    console::emergency_println(format_args!("KERNEL PANIC: {info}"));
    // Return addresses, innermost first; `cargo xtask` turns them into
    // function names and lines from the kernel binary.
    struct Backtrace;
    impl core::fmt::Display for Backtrace {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("backtrace:")?;
            let mut result = Ok(());
            arch::backtrace::walk(|ret| {
                if result.is_ok() {
                    result = write!(f, " {ret:#x}");
                }
            });
            result
        }
    }
    console::emergency_println(format_args!("{Backtrace}"));
    // What the CPUs did last (the flight recorder).
    flight::dump(u64::MAX, 48, console::emergency_println);
    // Memory at the time (if those locks are free: the panic may be
    // inside the allocator).
    statedump::stats_line(mm::heap::try_stats(), mm::try_frame_stats());
    // Which thread each CPU ran (if the scheduler's lock is free).
    // (Only called once the scheduler exists, so the per-CPU data does.)
    let listed = sched::try_cpu_threads(|cpu, id, name, state| {
        let me = arch::percpu::cpu_index() as usize;
        let this = if cpu == me { " (the panicking CPU)" } else { "" };
        console::emergency_line(format_args!(
            "panic: cpu {cpu} runs thread {id} ({name}) {state}{this}"
        ));
    });
    if !listed {
        console::emergency_line(format_args!(
            "panic: the scheduler's lock is held (threads unknown)"
        ));
    }
    // Kept on the disk for the next boot (when a volume is mounted).
    crash::save(info, &Backtrace);
    finish(QemuExitCode::Failure)
}

/// Starts the other CPUs and says what the bootloader, the firmware and
/// the kernel each made of them (ARCHITECTURE "Processors").
fn start_cpus(info: &BootInfo, cmdline: &Cmdline) {
    use arch::smp::SmpTest;
    log_processors(info);
    let test = match cmdline.value("smptest") {
        Some("hide") => SmpTest::Hide,
        Some("late") => SmpTest::Late,
        _ => SmpTest::None,
    };
    let t0 = time::raw_monotonic_ns();
    let report = match arch::smp::start_aps(info, test, sched::run_ap) {
        Ok(report) => report,
        Err(e) => {
            warn!("smp: cannot start the other CPUs: {e:?}");
            return;
        }
    };
    let ms = (time::raw_monotonic_ns() - t0) / 1_000_000;
    if let Some(what) = report.late_replay {
        info!("smptest: an AP made to answer the bootloader late: {what}");
    }
    let n = report.online;
    match report.firmware {
        Some(fw) => info!(
            "smp: {n} CPUs online ({} reported by the bootloader, {fw} in the MADT; {ms} ms)",
            report.reported
        ),
        None => {
            info!("smp: {n} CPUs online ({} reported by the bootloader; {ms} ms)", report.reported)
        }
    }
    if report.started_here > 0 {
        if info.handover.is_some() {
            // aarch64's CPUs power off at a handover: started again here.
            info!(
                "smp: {} of the MADT's CPUs were powered off at the handover; the kernel started {} again",
                report.started_here + report.failed,
                report.started_here
            );
        } else {
            warn!(
                "smp: the bootloader did not start {} of the MADT's CPUs; the kernel started {} itself",
                report.started_here + report.failed,
                report.started_here
            );
        }
    }
    if let Some(id) = report.first_failed {
        error!(
            "smp: {} CPU(s) of the MADT's did not start (first: {} {id}); running on {n}",
            report.failed,
            arch::smp::HW_ID_NAME
        );
    }
    handover::report_cpus(info, n);
}

/// Takes back the bootloader's memory (ARCHITECTURE "The bootloader's
/// memory"): all of it but what the kernel still reads, once every
/// processor the firmware or the bootloader lists runs the kernel's code.
/// One that does not might still enter the bootloader's trampoline, with
/// the bootloader's page tables, so then all of it stays.
fn take_back_boot_memory(info: &mut BootInfo, cmdline: &Cmdline) {
    let held: u64 = info
        .memory_map
        .iter()
        .filter(|r| r.kind == mm::memmap::RegionKind::BootloaderReclaimable)
        .map(|r| r.len)
        .sum();
    if info.handover.is_some() || held == 0 {
        return;
    }
    let online = |id: u64| arch::smp::online_cpus().any(|(_, hw_id)| u64::from(hw_id) == id);
    let bsp = info.processors.bsp_id;
    let listed = info.processors.iter().map(|p| p.hw_id());
    let from_firmware = info
        .firmware_cpus
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .into_iter()
        .flat_map(|f| f.ids().iter().copied());
    let mut waiting = 0;
    let mut first = None;
    for id in listed.chain(from_firmware) {
        if id != bsp && !online(id) {
            waiting += 1;
            first.get_or_insert(id);
        }
    }
    if let Some(id) = first {
        warn!(
            "boot memory: the bootloader's {} KiB kept: {waiting} listing(s) of processors not \
             running the kernel's code (first: {} {id}), which may still enter the bootloader's",
            held / 1024,
            arch::smp::HW_ID_NAME
        );
        return;
    }
    // The kernel's own file is read only by a handover to the same kernel:
    // `handover=` alone asks for one (not with `handover_image=`), and so
    // does a sleep (S3) on x86_64, on every boot that takes handover
    // requests (not `handover=0`): kept until the AML says whether the
    // machine sleeps (`handover::sleep::keep_kernel_file`).
    let for_sleep =
        cfg!(all(metal, target_arch = "x86_64")) && cmdline.value("handover") != Some("0");
    let file_kept =
        for_sleep || handover::wanted(cmdline) && cmdline.value("handover_image").is_none();
    let file = info.kernel_file;
    if !file_kept {
        info.kernel_file = None;
    }
    // Debug builds fill what they free, so a stale read shows at once.
    let result = mm::take_back_boot_memory(info, cfg!(debug_assertions));
    if result.is_err() {
        info.kernel_file = file;
    }
    match result {
        Ok(r) => {
            use core::fmt::Write;
            let mut freed_file = heapless_line();
            if let (Some(f), false) = (file, file_kept) {
                let _ = write!(
                    freed_file,
                    "; the kernel's file ({} KiB) freed with it: no handover= to it",
                    f.len() / 1024
                );
            }
            let mut kept = heapless_line();
            for (i, what) in boot::BootKeep::ALL.iter().enumerate() {
                if r.kept_pieces[i] == 0 {
                    continue;
                }
                let _ = write!(
                    kept,
                    "{}{} {} KiB in {}",
                    if kept.as_str().is_empty() { "" } else { ", " },
                    what.name(),
                    r.kept_bytes[i].div_ceil(1024),
                    r.kept_pieces[i]
                );
            }
            info!(
                "boot memory: {} KiB of the bootloader's {} KiB taken back{}, {} KiB kept ({}){}",
                r.freed * 4,
                held / 1024,
                if cfg!(debug_assertions) { " (filled with 0xb0)" } else { "" },
                r.kept * 4,
                kept.as_str(),
                freed_file.as_str()
            );
        }
        Err(why) => warn!("boot memory: the bootloader's {} KiB kept: {why}", held / 1024),
    }
}

/// The bootloader's MP response and the firmware's MADT, side by side.
fn log_processors(info: &BootInfo) {
    use core::fmt::Write;
    let mut line = heapless_line();
    let _ = write!(
        line,
        "smp: {}: {} CPU(s), BSP {} {}:",
        if info.handover.is_some() { "parked by the previous kernel" } else { "bootloader" },
        info.processors.len(),
        arch::smp::HW_ID_NAME,
        info.processors.bsp_id
    );
    for p in info.processors.iter() {
        let _ = write!(line, " {}", p.hw_id());
    }
    info!("{}", line.as_str());
    match arch::smp::shelter_state() {
        Some(arch::smp::Shelter::Added) => {
            info!("smp: low 4 GiB identity-mapped in the bootloader's tables (for late APs)")
        }
        Some(arch::smp::Shelter::AlreadyMapped) => {}
        Some(arch::smp::Shelter::NoTrampoline) => {
            info!("smp: no bootloader AP trampoline in memory (no AP was sent there)")
        }
        Some(s) => warn!(
            "smp: bootloader's AP tables not changed ({s:?}): a late AP would reset the machine"
        ),
        None => {}
    }
    match &info.firmware_cpus {
        None => {}
        Some(Err(e)) => warn!("smp: MADT not read: {e:?}"),
        Some(Ok(fw)) => {
            let mut line = heapless_line();
            let _ = write!(line, "smp: MADT: {} enabled CPU(s):", fw.len());
            for id in fw.ids() {
                let _ = write!(line, " {id}");
            }
            // The boot CPU runs this; the others the bootloader (or the
            // previous kernel) did not leave waiting.
            let missing = fw.ids().iter().filter(|id| {
                **id != info.processors.bsp_id && !info.processors.iter().any(|p| p.hw_id() == **id)
            });
            let by = if info.handover.is_some() {
                "not parked by the previous kernel"
            } else {
                "not started by the bootloader"
            };
            let mut first = true;
            for id in missing {
                if first {
                    let _ = write!(line, "; {by}: {}", arch::smp::HW_ID_NAME);
                } else {
                    let _ = write!(line, ",");
                }
                let _ = write!(line, " {id}");
                first = false;
            }
            info!("{}", line.as_str());
        }
    }
}

/// A fixed-size line buffer (no allocation).
struct Line {
    buf: [u8; 256],
    len: usize,
}

fn heapless_line() -> Line {
    Line { buf: [0; 256], len: 0 }
}

impl Line {
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn init_paging(info: &BootInfo) {
    let Some(kernel) = info.kernel_address else {
        panic!("bootloader did not report the kernel's load address");
    };
    let mut regions = info.memory_map.iter();
    let layout = arch::paging::KernelLayout {
        hhdm_offset: info.hhdm_offset,
        kernel_phys_base: kernel.physical_base,
        kernel_virt_base: kernel.virtual_base,
        memory_map: &mut regions,
    };
    match arch::paging::init(layout) {
        Ok(stats) => info!(
            "paging: own tables at {:#x}; HHDM {}x4K {}x2M {}x1G, kernel {} pages",
            arch::paging::active_root(),
            stats.hhdm_pages[0],
            stats.hhdm_pages[1],
            stats.hhdm_pages[2],
            stats.kernel_pages
        ),
        Err(e) => panic!("paging: {e:?}"),
    }
}

/// `stall` (`calstall`): the calibration's test stalls; `wrong`
/// (`calwrong`): its result made 20x low, for the RTC check to catch.
fn init_timer(info: &BootInfo, stall: bool, wrong: bool) {
    let carried = {
        let (mut counter, mut timer) = (0, 0);
        handover::carried_rates(info, &mut counter, &mut timer);
        (counter != 0 && timer != 0).then_some((counter, timer))
    };
    let mut calibration = arch::timer::calibrate(info, stall, carried);
    time::log_calibration(&calibration);
    if stall {
        info!("clockcal: stall injected ({} stalls inside the calibration)", calibration.stalls());
    }
    if wrong {
        calibration.set_rates(calibration.counter_hz() / 20, calibration.timer_hz() / 20);
        warn!("clockcal: calibration made 20x low (calwrong): guest time runs 20x fast");
    }
    // After a handover: the first boot's rates (one clock across kernels).
    let (mut counter, mut timer) = (calibration.counter_hz(), calibration.timer_hz());
    handover::carried_rates(info, &mut counter, &mut timer);
    calibration.set_rates(counter, timer);
    calibration.log_started();
    time::init(&calibration);
    if info.handover.is_some() {
        // The clock goes on from the previous kernel's.
        handover::resume_clock(info);
    } else if let Some(t) = info.boot_unix_time {
        time::set_boot_time(t);
    }
    arch::cpu::enable_interrupts();
    info!("interrupts enabled, tick {} Hz", time::TICK_HZ);
}

/// Adds the regular files (in place) and directories of the USTAR archive
/// `data` (boot module `path`) under C:\\<dir>.
fn add_tree(dir: &str, path: &str, data: &'static [u8], writable: bool) {
    let mut entries = fs::tar::entries(data);
    let mut count = 0;
    loop {
        match entries.next() {
            Ok(Some(entry)) if entry.directory => {
                let mut buf = [0u8; 512];
                match join_dir(&mut buf, dir, entry.path).map(nt::file::add_boot_directory) {
                    Some(Ok(())) => {}
                    Some(Err(e)) => warn!("fs: cannot add {dir}/{}: {e:?}", entry.path),
                    None => warn!("fs: path too long: {}", entry.path),
                }
            }
            Ok(Some(entry)) => {
                let (sub, name) = entry.path.rsplit_once('/').unwrap_or(("", entry.path));
                let mut buf = [0u8; 512];
                let added = join_dir(&mut buf, dir, sub);
                match added.map(|full| nt::file::add_boot_file(full, name, entry.data, writable)) {
                    Some(Ok(())) => count += 1,
                    Some(Err(e)) => warn!("fs: cannot add {dir}/{}: {e:?}", entry.path),
                    None => warn!("fs: path too long: {}", entry.path),
                }
            }
            Ok(None) => break,
            Err(e) => {
                warn!("fs: archive {path}: {e:?}");
                break;
            }
        }
    }
    info!("fs: {count} files from {path} in C:\\{dir}");
}

/// `dir/sub` (or `dir` when `sub` is empty) in `buf`.
fn join_dir<'b>(buf: &'b mut [u8; 512], dir: &str, sub: &str) -> Option<&'b str> {
    let mut len = 0;
    for part in [dir, if sub.is_empty() { "" } else { "/" }, sub] {
        buf.get_mut(len..len + part.len())?.copy_from_slice(part.as_bytes());
        len += part.len();
    }
    core::str::from_utf8(&buf[..len]).ok()
}

/// A program's bytes (`find_program`): a boot module's, or read from C:
/// (a boot file the boot volume serves, which is in no module).
enum ProgramData {
    Module(&'static [u8]),
    Read(alloc::vec::Vec<u8>),
}

impl core::ops::Deref for ProgramData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            ProgramData::Module(data) => data,
            ProgramData::Read(data) => data,
        }
    }
}

/// The program `name`: a boot module, a file in a `tar:` module (a
/// directory tree), or a file of the boot table (an installed disk's,
/// read from C:); its file name, contents and directory on C: (in
/// `buf`).
fn find_program<'b>(
    info: &BootInfo,
    name: &str,
    buf: &'b mut [u8; 512],
) -> Option<(&'static str, ProgramData, &'b str)> {
    if let Some(module) = info.modules.find(name) {
        let dir = join_dir(buf, module.cmdline, "")?;
        return Some((module.file_name(), ProgramData::Module(module.data), dir));
    }
    if let Some((file, dir)) = fs::bootvol::table_file(name) {
        let dir = join_dir(buf, if dir.is_empty() { "gala" } else { dir }, "")?;
        let mut path = [0u8; 600];
        let mut w = Cursor { buf: &mut path, at: 0 };
        // `\\a\\b\\file`, from the volume's root (`nt::file::lookup`).
        for part in dir.split('/').filter(|p| !p.is_empty()) {
            let _ = core::fmt::Write::write_fmt(&mut w, format_args!("\\{part}"));
        }
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!("\\{file}"));
        let at = w.at;
        let path = core::str::from_utf8(&path[..at]).ok()?;
        let read = nt::file::lookup(path).and_then(nt::file::read_all);
        return match read {
            Ok(data) => Some((file, ProgramData::Read(data), dir)),
            Err(e) => {
                error!("run: {name} is in the boot table but C:{path} cannot be read: {e:?}");
                None
            }
        };
    }
    for module in info.modules.iter() {
        let Some(dir) = module.cmdline.strip_prefix("tar:") else { continue };
        let mut entries = fs::tar::entries(module.data);
        while let Ok(Some(entry)) = entries.next() {
            // A name with `/` is a path in the tree (`cmd/git.exe`) or
            // below C: (`git/bin/bash.exe`: the tree's directory too).
            let matches = if name.contains('/') {
                let full = name
                    .len()
                    .checked_sub(entry.path.len() + 1)
                    .filter(|&n| name.is_char_boundary(n))
                    .is_some_and(|n| {
                        name[..n].eq_ignore_ascii_case(dir)
                            && name.as_bytes()[n] == b'/'
                            && name[n + 1..].eq_ignore_ascii_case(entry.path)
                    });
                full || entry.path.eq_ignore_ascii_case(name)
            } else {
                entry.name.eq_ignore_ascii_case(name)
            };
            if !entry.directory && matches {
                let sub = entry.path.rsplit_once('/').map_or("", |(sub, _)| sub);
                let (file, data) = (entry.name, entry.data);
                return Some((file, ProgramData::Module(data), join_dir(buf, dir, sub)?));
            }
        }
    }
    None
}

/// Runs the boot module `name` as a user process with command-line
/// arguments `args` and waits for it.
/// Waits until no user process is running (`wait=all`).
fn wait_for_the_rest() {
    loop {
        let Ok(running) = nt::process::running() else {
            error!("run: out of memory");
            return;
        };
        let Some(next) = running.first().cloned() else { return };
        drop(running);
        info!("run: waiting for {} (pid {})", next.name, next.id);
        let Ok(object) = nt::object::KObject::new(nt::object::ObjectBody::Process(next.clone()))
        else {
            error!("run: out of memory");
            return;
        };
        // In steps (a state dump may be asked for meanwhile).
        while wait_real_secs_any(core::slice::from_ref(&object), 3600).is_none() {}
        match next.exit_status() {
            Some(status) => info!("run: {} finished with status {:#010x}", next.name, status.0),
            None => warn!("run: {} ended without an exit status", next.name),
        }
    }
}

/// How many times `restart=a.exe[:max],b.exe...` restarts program `name`
/// (None: it is not listed; the default limit is 10).
fn restart_limit(value: Option<&str>, name: &str) -> Option<u32> {
    value?.split(',').find_map(|item| {
        let (n, max) = match item.split_once(':') {
            Some((n, max)) => (n, max.parse().ok()?),
            None => (item, 10),
        };
        n.eq_ignore_ascii_case(name).then_some(max)
    })
}

/// `console=<program>`: that program (a `start=` or `run=` module name)
/// gets a console window: a console session, hosted by gala's conhost.exe
/// (started here with the session's id and the program's name).
fn console_window(
    info: &BootInfo,
    name: &str,
    wanted: Option<&str>,
) -> Option<mm::heap::KArc<nt::conhost::Session>> {
    // The module's name or its file name (`dir/x.exe` or `x.exe`).
    let file = name.rsplit('/').next().unwrap_or(name);
    if !wanted.is_some_and(|w| w.eq_ignore_ascii_case(name) || w.eq_ignore_ascii_case(file)) {
        return None;
    }
    if nt::desktop::server_profile() {
        info!("console: no console window for {file} (server profile)");
        return None;
    }
    let session = match nt::conhost::create() {
        Ok(s) => s,
        Err(e) => {
            error!("console: no session: {e:?}");
            return None;
        }
    };
    // The boot's programs' (and so its host's) token.
    if let Ok(t) = nt::token::TokenData::boot() {
        session.set_user(&t);
    }
    let mut args = [0u8; 160];
    let mut w = Cursor { buf: &mut args, at: 0 };
    let _ = core::fmt::write(&mut w, format_args!("{} {}", session.id, file));
    let at = w.at;
    let text = core::str::from_utf8(&args[..at]).unwrap_or("");
    start_program(info, "conhost.exe", text, None);
    Some(session)
}

/// The answer file of an unattended install (user/setup's
/// `answer::FILE_NAME`).
const ANSWER_FILE: &str = "gala-unattend.txt";

/// An unattended install (ROADMAP IN step 4; ARCHITECTURE "Installing
/// gala onto a disk"): when the image was made with an answer file among
/// its boot modules (Windows Setup's autounattend.xml on its medium is
/// the model), `gala.exe setup --answer C:\<dir>\gala-unattend.txt` runs
/// as SYSTEM, waited for, and says each step itself (`setup:` lines and
/// events); a machine booted from its installed disk has no such module
/// (a release carries none), so it never installs again. What it ended
/// with is logged; `reboot = yes` restarts the machine before that.
fn run_answer_file(
    info: &BootInfo,
    cmdline: &Cmdline,
    handover_requests: Option<&nt::object::ObjectRef>,
) {
    let Some(module) = info.modules.find(ANSWER_FILE) else { return };
    let mut probe = [0u8; 512];
    if find_program(info, "gala.exe", &mut probe).is_none() {
        error!(
            "unattended: {} is on the boot medium but gala.exe is not: nothing runs",
            module.path
        );
        return;
    }
    // Its directory on C: (nt::file::add_boot_file's: `gala` if none).
    let dir = if module.cmdline.is_empty() { "gala" } else { module.cmdline };
    let mut path = [0u8; 300];
    let mut w = Cursor { buf: &mut path, at: 0 };
    let written = core::fmt::write(&mut w, format_args!("C:\\{dir}\\{ANSWER_FILE}"));
    let at = w.at;
    for b in &mut path[..at] {
        if *b == b'/' {
            *b = b'\\';
        }
    }
    let path = core::str::from_utf8(&path[..at]).unwrap_or("");
    let mut args = [0u8; 340];
    let mut w = Cursor { buf: &mut args, at: 0 };
    let written =
        written.and_then(|()| core::fmt::write(&mut w, format_args!("setup --answer \"{path}\"")));
    let at = w.at;
    if written.is_err() {
        error!("unattended: the answer file's path is too long ({dir}): not run");
        return;
    }
    let args = core::str::from_utf8(&args[..at]).unwrap_or("");
    info!("unattended: {path} is on the boot medium: gala.exe {args} runs as SYSTEM");
    events::emit(
        events::Category::Setup,
        "unattended",
        format_args!(r#""path":{}"#, events::Str(path)),
    );
    let boot_system = nt::token::boot_system();
    nt::token::set_boot_system(true);
    let outcome =
        run_program(info, cmdline, "gala.exe", args, None, false, None, handover_requests);
    nt::token::set_boot_system(boot_system);
    nt::persist::flush(nt::persist::Cause::ProgramEnd);
    info!("unattended: gala setup --answer ended: {outcome:?}");
}

/// A fixed buffer to format into.
struct Cursor<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl core::fmt::Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.at + s.len();
        let dst = self.buf.get_mut(self.at..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

/// The `start=` programs (`names`, with `start_args=`), one after another
/// without waiting for them, except those `start_wait=` names: each of
/// those ends (its status logged) before the next one starts.
fn start_programs(info: &BootInfo, cmdline: &Cmdline, names: &str) {
    let mut args = cmdline.value("start_args").unwrap_or("").split(',');
    let waited = cmdline.value("start_wait").unwrap_or("");
    let mut as_ = cmdline.value("start_as").unwrap_or("").split(',');
    let mut system = false;
    for name in names.split(',').filter(|n| !n.is_empty()) {
        if let Some(a) = as_.next() {
            system = a == "system";
        }
        nt::token::set_boot_system(system || cmdline.value("as") == Some("system"));
        let mut decoded = alloc::vec::Vec::new();
        if cmdline::percent_decode(args.next().unwrap_or(""), &mut decoded).is_err() {
            error!("start: out of memory for {name}'s arguments");
            continue;
        }
        if let Some(p) = handover::carry::resumed(name) {
            info!("start: {name} goes on from the previous kernel (pid {})", p.id);
            continue;
        }
        let console = console_window(info, name, cmdline.value("console"));
        let started =
            start_program(info, name, core::str::from_utf8(&decoded).unwrap_or(""), console);
        if let Some(process) = started
            && waited.split(',').any(|w| w.eq_ignore_ascii_case(name))
        {
            await_started(&process);
        }
    }
}

/// Waits for the `start_wait=` program `process` to end (logging every
/// minute it has not) and logs its status.
fn await_started(process: &mm::heap::KArc<nt::process::Process>) {
    let object = match nt::object::KObject::new(nt::object::ObjectBody::Process(process.clone())) {
        Ok(object) => object,
        Err(_) => {
            error!("start: out of memory waiting for {}; not waited for", process.name);
            return;
        }
    };
    let mut objects = alloc::vec::Vec::new();
    if mm::heap::TryVec::try_push(&mut objects, object).is_err() {
        error!("start: out of memory waiting for {}; not waited for", process.name);
        return;
    }
    let mut minutes = 0u32;
    while wait_real_secs_any(&objects, 60).is_none() {
        minutes += 1;
        warn!("start: still waiting for {} (pid {}) after {minutes} min", process.name, process.id);
    }
    let status = process.exit_status().map_or(0, |s| s.0);
    info!("start: {} (pid {}) finished with status {status:#010x}", process.name, process.id);
}

/// Starts the boot module `name` as a user process (C:\gala as its
/// current directory) without waiting for it.
fn start_program(
    info: &BootInfo,
    name: &str,
    args: &str,
    console: Option<mm::heap::KArc<nt::conhost::Session>>,
) -> Option<mm::heap::KArc<nt::process::Process>> {
    let mut buf = [0u8; 512];
    let Some((file_name, data, directory)) = find_program(info, name, &mut buf) else {
        panic!("start: no boot module named {name:?}");
    };
    match nt::process::spawn_from_pe(file_name, directory, &data, args, None, console, false) {
        Ok((process, _thread)) => {
            info!("start: {} (pid {}, as {})", process.name, process.id, nt::token::boot_account());
            Some(process)
        }
        Err(e) => {
            error!("start: cannot start {name}: {e:?}");
            None
        }
    }
}

/// The paths `dump=` names, kept from the boot options so that a state
/// dump reaches them too: a run cut short at xtask's deadline never
/// reaches the end of its programs, and so never reaches the end-of-run
/// step, while a program's own log is what explains a program that
/// stopped for reasons the kernel cannot see (docs/OBSERVABILITY.md,
/// "State dump").
static DUMP_PATHS: sync::IrqMutex<Option<&'static str>> = sync::IrqMutex::new(None);

/// Prints every file `dump=` names, or nothing when it was not given.
/// Both the end of a run and a state dump print them: a run that ends
/// reaches only the first, a run cut short only the second.
fn dump_requested_files() {
    let paths = *DUMP_PATHS.lock();
    let Some(paths) = paths else { return };
    for path in paths.split(',').filter(|p| !p.is_empty()) {
        dump_file(path);
    }
}

/// Prints file `path` (`C:/dir/name`, percent-encoded) to the log, one
/// `dump:` line per line of text; a directory, each file below it (a
/// program's log directory whose file names are not known in advance);
/// a missing path is one line saying so.
fn dump_file(path: &str) {
    let mut decoded = alloc::vec::Vec::new();
    if cmdline::percent_decode(path, &mut decoded).is_err() {
        error!("dump: out of memory");
        return;
    }
    let text = core::str::from_utf8(&decoded).unwrap_or("");
    let rest = text.strip_prefix("C:").or_else(|| text.strip_prefix("c:")).unwrap_or(text);
    // The volume's separators (an ASCII byte for an ASCII byte: the text
    // stays UTF-8), copied into room reserved first.
    use crate::mm::heap::TryVec;
    let mut bytes = alloc::vec::Vec::new();
    if bytes.try_extend_from_slice(rest.trim_end_matches('/').as_bytes()).is_err() {
        error!("dump: out of memory");
        return;
    }
    for b in bytes.iter_mut().filter(|b| **b == b'/') {
        *b = b'\\';
    }
    let Ok(volume_path) = alloc::string::String::from_utf8(bytes) else { return };
    dump_node(text.trim_end_matches('/'), &volume_path, 0);
}

/// How deep `dump=` goes below a directory it names.
const DUMP_DEPTH: u32 = 4;

/// `a`, `separator`, `b` as one string (None: out of memory).
fn joined(a: &str, separator: u8, b: &str) -> Option<alloc::string::String> {
    use crate::mm::heap::TryVec;
    let mut s = alloc::vec::Vec::new();
    s.try_extend_from_slice(a.as_bytes()).ok()?;
    s.try_push(separator).ok()?;
    s.try_extend_from_slice(b.as_bytes()).ok()?;
    alloc::string::String::from_utf8(s).ok()
}

/// Prints the file at `volume_path` (`\\`-separated, from the volume
/// root), or every file below that directory, as `dump:` lines naming it
/// `shown` (the path as `dump=` gave it, `/`-separated).
/// One line of a file `dump=` prints. Printing megabytes keeps this
/// thread in the kernel far longer than the watchdog's 20 s while making
/// progress all along, so every line says so: without it each long run
/// ended with `thread 0 (boot) has been in the kernel for 20 s`, which is
/// how a watchdog stops being read.
fn dump_line(line: core::fmt::Arguments) {
    info!("dump: {line}");
    flight::progress(sched::current().as_usize());
}

/// How much of `file` is padding: the run of NUL from the last byte a
/// program wrote to the end of the file. A program that preallocates
/// its log leaves one behind (Office's diagnostics log is 20 MiB from
/// its first line on), and printing it spends a dump on nothing: 10 MiB
/// of NUL took one state dump past the cap xtask gives a dump, so the
/// dump never ended and the paths named after that file in `dump=` were
/// never printed. For UTF-16 text the run stops at a code unit
/// boundary, so that a last line's own zero high byte stays with its
/// line.
fn nul_padding(file: &[u8], utf16: bool) -> usize {
    let written = file.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let mut padding = file.len() - written;
    if utf16 && padding > 0 && written % 2 == 1 {
        padding -= 1;
    }
    padding
}

fn dump_node(shown: &str, volume_path: &str, depth: u32) {
    let node = match nt::file::lookup(volume_path) {
        Ok(node) => node,
        Err(e) => {
            info!("dump: {shown}: none ({e:?})");
            return;
        }
    };
    let directory = nt::file::with_fs(|fs| fs.node(node).is_some_and(|n| n.is_dir()));
    if directory {
        if depth >= DUMP_DEPTH {
            info!("dump: {shown}: a directory {DUMP_DEPTH} levels down, not listed");
            return;
        }
        // The names first (the file system's lock), then each file.
        let names = nt::file::with_fs(|fs| -> Option<alloc::vec::Vec<alloc::string::String>> {
            use crate::mm::heap::TryVec;
            let mut names = alloc::vec::Vec::new();
            for (_, name) in fs.entries(node).ok()? {
                let mut s = alloc::vec::Vec::new();
                for c in char::decode_utf16(name.iter().copied()) {
                    let mut utf8 = [0u8; 4];
                    let c = c.unwrap_or('\u{fffd}').encode_utf8(&mut utf8);
                    s.try_extend_from_slice(c.as_bytes()).ok()?;
                }
                names.try_push(alloc::string::String::from_utf8(s).ok()?).ok()?;
            }
            Some(names)
        });
        let Some(names) = names else {
            error!("dump: {shown}: cannot list the directory (out of memory)");
            return;
        };
        info!("dump: {shown}: a directory of {} entries", names.len());
        for name in &names {
            match (joined(shown, b'/', name), joined(volume_path, b'\\', name)) {
                (Some(child_shown), Some(child_path)) => {
                    dump_node(&child_shown, &child_path, depth + 1)
                }
                _ => error!("dump: {shown}/{name}: out of memory"),
            }
        }
        return;
    }
    let file = match nt::file::read_all(node) {
        Ok(data) => data,
        Err(e) => {
            info!("dump: {shown}: unreadable ({e:?})");
            return;
        }
    };
    // UTF-16LE text (a byte-order mark, or ASCII's zero high bytes), as
    // Windows programs often write their logs, is shown as text too.
    let utf16 = file.starts_with(&[0xff, 0xfe])
        || (file.len() >= 4 && file.len() % 2 == 0 && file[0] != 0 && file[1] == 0 && file[3] == 0);
    // What the program wrote ends where its padding begins: the rest is
    // the file's unwritten tail, not an account of anything.
    let padding = nul_padding(&file, utf16);
    let data = &file[..file.len() - padding];
    // A binary file (a NUL in its first 4 KiB, not UTF-16 text: ODT's
    // downloaded cabinets beside its log) is named, not printed.
    if !utf16 && data.iter().take(4096).any(|&b| b == 0) {
        // Named and summed rather than printed: a CRC is what tells a
        // guest's copy of a package from the copy it was installed
        // from, and a line that only says "binary" answers nothing when
        // the question is whether the bytes are the same ones.
        info!(
            "dump: {shown}: {} bytes, binary, crc32 {:#010x}",
            file.len(),
            crate::fs::log::crc32(0, &file)
        );
        return;
    }
    info!(
        "dump: begin {shown} ({} bytes{}{})",
        file.len(),
        if utf16 { ", UTF-16LE" } else { "" },
        Padding(padding)
    );
    if utf16 {
        let body = data.strip_prefix(&[0xff, 0xfe]).unwrap_or(data);
        let mut line = alloc::vec::Vec::new();
        let mut units = body.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).peekable();
        while units.peek().is_some() {
            line.clear();
            for u in units.by_ref().take_while(|&u| u != u16::from(b'\n')) {
                if mm::heap::TryVec::try_push(&mut line, u).is_err() {
                    break;
                }
            }
            let text = line.strip_suffix(&[u16::from(b'\r')]).unwrap_or(&line);
            dump_line(format_args!("{}", Wide(text)));
        }
    } else {
        for line in data.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            dump_line(format_args!("{}", Lossy(line)));
        }
    }
    info!("dump: end {shown}");
}

/// What a file's dump says about its padding: nothing when it has none.
struct Padding(usize);

impl core::fmt::Display for Padding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => Ok(()),
            n => write!(f, ", the last {n} of them NUL padding and not printed"),
        }
    }
}

/// UTF-16 text, with U+FFFD for unpaired surrogates.
struct Wide<'a>(&'a [u16]);

impl core::fmt::Display for Wide<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        for c in char::decode_utf16(self.0.iter().copied()) {
            f.write_char(c.unwrap_or('\u{fffd}'))?;
        }
        Ok(())
    }
}

/// Text that may not be UTF-8, shown with U+FFFD for bad bytes.
struct Lossy<'a>(&'a [u8]);

impl core::fmt::Display for Lossy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for chunk in self.0.utf8_chunks() {
            f.write_str(chunk.valid())?;
            if !chunk.invalid().is_empty() {
                f.write_str("\u{fffd}")?;
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn run_program(
    info: &BootInfo,
    cmdline: &Cmdline,
    name: &str,
    args: &str,
    cwd: Option<&str>,
    wait_all: bool,
    console: Option<mm::heap::KArc<nt::conhost::Session>>,
    handover_requests: Option<&nt::object::ObjectRef>,
) -> nt::gapreport::Outcome {
    let mut buf = [0u8; 512];
    let Some((file_name, data, directory)) = find_program(info, name, &mut buf) else {
        panic!("run: no boot module named {name:?}");
    };
    let (free_before, _) = mm::frame_stats();
    // A program the previous kernel handed over goes on (not again).
    let started = match handover::carry::resumed(file_name) {
        Some(process) => {
            info!("run: {file_name} goes on from the previous kernel (pid {})", process.id);
            Ok((process, None))
        }
        None => {
            info!("run: {directory}/{file_name} ({} bytes)", data.len());
            // Suspended, so the address space below is taken before the
            // program can run: see `await_program`.
            nt::process::spawn_from_pe(file_name, directory, &data, args, cwd, console, true)
                .map(|(process, main)| (process, Some(main)))
        }
    };
    let (process, main) = match started {
        Ok(started) => started,
        Err(e) => {
            error!("run: cannot start {name}: {e:?}");
            return nt::gapreport::Outcome::NotStarted;
        }
    };
    // The address space, held from here: the process gives its own
    // reference up at its exit (`nt::process::finish`), so this is the
    // one `await_program`'s teardown check watches go. It is taken while
    // the main thread is still suspended, because a program that ends in
    // a few milliseconds (`unimplemented_test`, which ntdll ends in its
    // init) would otherwise be gone before this line.
    let space = process.space_now();
    if let Some(main) = &main
        && nt::thread::resume(main) != 1
    {
        warn!("run: {file_name}'s main thread was not suspended as asked");
    }
    await_program(info, cmdline, process, space, wait_all, handover_requests, free_before)
}

/// `lxrun=/lx/a,/lx/b`: Linux programs (static ELF; ROADMAP LX), run one
/// after another like `run=`'s. `lxargs=` holds each one's whole argv,
/// argv[0] first (percent-encoded, shell-style words with '..' and ".."
/// quoting, comma-separated per program; default: the path alone);
/// `lxenv=` the environment of all of them (the same encoding; default
/// none).
fn run_linux_programs(
    info: &BootInfo,
    cmdline: &Cmdline,
    paths: &str,
    wait_all: bool,
    handover_requests: Option<&nt::object::ObjectRef>,
) {
    let mut env_text = alloc::vec::Vec::new();
    if cmdline::percent_decode(cmdline.value("lxenv").unwrap_or(""), &mut env_text).is_err() {
        error!("lxrun: out of memory for lxenv");
        return;
    }
    let mut env_words = alloc::vec::Vec::new();
    if cmdline::shell_words(&env_text, &mut env_words).is_err() {
        error!("lxrun: lxenv is not a list of words (an unclosed quote, or out of memory)");
        return;
    }
    // The /tmp Linux programs expect (1777; made already when the boot
    // has `lxrun=`, before the programs a handover carried go on).
    if let Err(e) = nt::file::with_fs(lx::file::tmp_dir) {
        warn!("lxrun: no /tmp: {e:?}");
    }
    let mut args = cmdline.value("lxargs").unwrap_or("").split(',');
    for path in paths.split(',').filter(|p| !p.is_empty()) {
        info!("run: begin {path}");
        arch::bootphase::mark("program");
        let mut text = alloc::vec::Vec::new();
        let mut words = alloc::vec::Vec::new();
        let decoded = cmdline::percent_decode(args.next().unwrap_or(""), &mut text)
            .map_err(cmdline::WordsError::from)
            .and_then(|()| cmdline::shell_words(&text, &mut words));
        if let Err(e) = decoded {
            error!("lxrun: {path}'s lxargs are not a list of words: {e:?}");
            info!("run: end {path}");
            continue;
        }
        let mut argv: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::new();
        let mut envp: alloc::vec::Vec<&[u8]> = alloc::vec::Vec::new();
        let listed = (if words.is_empty() {
            mm::heap::TryVec::try_push(&mut argv, path.as_bytes())
        } else {
            words.iter().try_for_each(|w| mm::heap::TryVec::try_push(&mut argv, w.as_slice()))
        })
        .and_then(|()| {
            env_words.iter().try_for_each(|w| mm::heap::TryVec::try_push(&mut envp, w.as_slice()))
        });
        if listed.is_err() {
            error!("lxrun: out of memory for {path}'s arguments");
            info!("run: end {path}");
            continue;
        }
        let (free_before, _) = mm::frame_stats();
        // A program the previous kernel handed over goes on (not again):
        // its process is named by its path's file name (`lx::exec`).
        let name = path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or(path);
        let started = match handover::carry::resumed(name) {
            Some(process) => {
                info!("run: {path} goes on from the previous kernel (pid {})", process.id);
                Ok(process)
            }
            None => lx::exec::spawn(path, &argv, &envp),
        };
        let outcome = match started {
            Ok(process) => {
                // Which process the run is. The transcript check
                // (xtask lx_expect) needs it to tell the program's
                // own ending from a child's, and the log's order
                // does not answer it: a child started on another
                // CPU can have its start line logged before its
                // parent's.
                info!("run: {path} is pid {}", process.id);
                // A Linux program runs from its first instruction
                // (`lx::exec::spawn` has no suspended start), so a very
                // short one may be gone before this line.
                let space = process.space_now();
                await_program(
                    info,
                    cmdline,
                    process,
                    space,
                    wait_all,
                    handover_requests,
                    free_before,
                )
            }
            Err(e) => {
                error!("run: cannot start {path}: {e}");
                nt::gapreport::Outcome::NotStarted
            }
        };
        let mut kept = nt::ledger::Kept::new();
        nt::ledger::dump_keeping(Some(&mut kept));
        nt::gapreport::after_program(
            path,
            outcome,
            &kept,
            nt::gapreport::Shape::here(firmware_name(info)),
        );
        info!("run: end {path}");
    }
}

/// A handover request came (the updater's, or a test's): hands over, or
/// logs why not and goes on in this kernel.
fn take_handover(info: &BootInfo, cmdline: &Cmdline) {
    // A sleep (S3) asked for is a handover of its own (`handover::sleep`).
    #[cfg(all(metal, target_arch = "x86_64"))]
    if let Some(cause) = acpi::sleep::take_pending() {
        handover::sleep::sleep(info, cmdline, cause);
        return;
    }
    match handover::go(info, cmdline) {
        handover::HandoverError::Refused(why) => warn!("handover: refused: {why}"),
        handover::HandoverError::Incompatible(why) => warn!("handover: refused: {why}"),
        e => error!("handover: failed: {e:?}"),
    }
}

/// Waits for `process` (a `run=` or `lxrun=` program) to end, reports its
/// exit status, then checks that its address space is freed. Answers how
/// it ended, for its gap report (nt::gapreport).
///
/// `space` is the caller's reference to that address space, taken before
/// the program could exit (`run_program` starts it suspended for this).
/// None where the caller could not take one in time: the status is still
/// reported, and only the teardown check goes.
fn await_program(
    info: &BootInfo,
    cmdline: &Cmdline,
    process: mm::heap::KArc<nt::process::Process>,
    space: Option<nt::platform::SharedUserSpace>,
    wait_all: bool,
    handover_requests: Option<&nt::object::ObjectRef>,
    free_before: u64,
) -> nt::gapreport::Outcome {
    let outcome;
    if space.is_none() {
        warn!(
            "run: {} gave its address space up before it could be held: \
             no teardown check for this run",
            process.name
        );
    }
    {
        // Wait for the whole process (all threads) to end.
        match nt::object::KObject::new(nt::object::ObjectBody::Process(process.clone())) {
            Ok(object) => {
                let mut objects = alloc::vec::Vec::new();
                // Without it the wait below would never end (an
                // empty list): try again until memory comes back.
                while mm::heap::TryVec::try_push(&mut objects, object.clone()).is_err() {
                    sched::sleep_ms(1);
                }
                if let Some(r) = handover_requests
                    && mm::heap::TryVec::try_push(&mut objects, r.clone()).is_err()
                {
                    error!("run: out of memory for the handover requests");
                }
                let mut reported = false;
                loop {
                    match wait_real_secs_any(&objects, if reported { 30 } else { 60 }) {
                        Some(0) => break,
                        // The program asked for a kernel handover: it
                        // happens once its threads are all blocked.
                        Some(_) => take_handover(info, cmdline),
                        // A minute without finishing: log every
                        // thread's state (what a hang is waiting for),
                        // then wait on.
                        None if !reported => {
                            reported = true;
                            warn!("run: {} still running after a minute; threads:", process.name);
                            nt::thread::dump();
                            sched::dump();
                            // What it has missed so far (the ledger
                            // otherwise prints when the run ends, which
                            // a hang never does).
                            nt::ledger::dump();
                        }
                        // Then what it newly missed every 30 seconds
                        // (e.g. after a screen check's input).
                        None => {
                            info!("run: {} still running; the ledger so far:", process.name);
                            nt::ledger::dump();
                        }
                    }
                }
            }
            Err(_) => error!("run: out of memory"),
        }
        outcome = match process.exit_status() {
            Some(status) => {
                info!("run: {} finished with status {:#010x}", process.name, status.0);
                nt::gapreport::Outcome::Exit(status.0)
            }
            None => {
                warn!("run: {} ended without an exit status", process.name);
                nt::gapreport::Outcome::NoStatus
            }
        };
        if wait_all {
            wait_for_the_rest();
        }
    }
    // Only `space` may hold the address space now.
    drop(process);
    if let Some(space) = space {
        teardown_check(space);
    }
    let (free_after, _) = mm::frame_stats();
    // Heap slab pages are kept by design, so a few frames remain in use.
    info!("run: {} frames not returned", free_before.saturating_sub(free_after));
    outcome
}

/// The boot's firmware, for a gap report's machine shape: what kind,
/// never which machine.
fn firmware_name(info: &BootInfo) -> &'static str {
    match info.firmware {
        Some(boot::FirmwareType::X86Bios) => "bios",
        Some(boot::FirmwareType::Efi32 | boot::FirmwareType::Efi64) => "uefi",
        Some(boot::FirmwareType::Sbi) => "sbi",
        _ => "unknown",
    }
}

/// Once the exiting threads are reaped, ours must be the last reference to
/// the address space; then its memory is returned.
fn teardown_check(space: nt::platform::SharedUserSpace) {
    // A leak is a second without progress: the teardown itself takes time
    // (dropping the process frees its sections, ~0.5 s for pwsh under TCG,
    // several times that on a loaded host), so the deadline moves on each
    // reference that goes.
    let count = || mm::heap::KArc::strong_count(&space);
    let mut left = count();
    let mut deadline = time::raw_ticks() + time::TICK_HZ;
    while count() > 1 && time::raw_ticks() < deadline {
        sched::reap();
        // Exited processes nothing refers to any more (kept for OpenProcess).
        nt::process::prune();
        if count() < left {
            left = count();
            deadline = time::raw_ticks() + time::TICK_HZ;
        }
        sched::sleep_ms(1);
    }
    if count() > 1 {
        // Who holds it: threads of the process not reaped yet (each holds
        // the space), the process itself while referenced, and reaps in
        // progress (an idle thread's batch).
        let root = space.lock().root();
        let threads = sched::dump_space_holders(root);
        info!(
            "run: {threads} threads hold the address space, {} held by reaps in progress; \
             process {}",
            sched::held_by_reaps(),
            nt::process::describe_holders(&space)
        );
        warn!("run: address space still referenced {} times after exit", count() - 1);
    }
    drop(space);
}

#[cfg(test)]
mod tests {
    use super::nul_padding;

    /// Padding is the file's unwritten tail and nothing else: a NUL in
    /// the middle of what a program wrote is the program's own.
    #[test]
    fn padding_is_the_unwritten_tail() {
        assert_eq!(nul_padding(b"", false), 0);
        assert_eq!(nul_padding(b"a line\n", false), 0);
        assert_eq!(nul_padding(b"a line\n\0\0\0", false), 3);
        assert_eq!(nul_padding(b"a\0line\n", false), 0);
        assert_eq!(nul_padding(b"a\0line\n\0\0", false), 2);
        // A file a program only preallocated has written nothing.
        assert_eq!(nul_padding(&[0; 64], false), 64);
    }

    /// UTF-16 text keeps whole code units: an ASCII last line ends in a
    /// zero high byte, which is the line's and not padding.
    #[test]
    fn utf16_padding_stops_at_a_code_unit() {
        // "hi\n" in UTF-16LE, then two units of padding.
        let file = b"h\0i\0\n\0\0\0\0\0";
        assert_eq!(nul_padding(file, true), 4);
        assert_eq!(nul_padding(file, false), 5);
        // No padding at all, and the text's own high byte stays.
        assert_eq!(nul_padding(b"h\0i\0\n\0", true), 0);
    }
}
