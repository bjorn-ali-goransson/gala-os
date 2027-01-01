//! NT personality: the Windows user-mode ABI on top of the kernel core.

pub mod abi;
pub mod accounts;
pub mod action;
pub mod afd;
pub mod charge;
pub mod clipboard;
pub mod conattach;
pub mod conhost;
pub mod container;
pub mod crashreport;
pub mod desktop;
pub mod disk;
pub mod elevate;
pub mod etw;
pub mod file;
pub mod gapreport;
pub mod gpt;
pub mod gpu;
pub mod hints;
pub mod hooks;
pub mod hosthttp;
pub mod hotswap_probe;
pub mod job;
pub mod keyed_event;
pub mod keyed_mutex;
pub mod kiosk;
pub mod kuser;
pub mod layout;
pub mod lcd;
pub mod ledger;
pub mod locks;
pub mod logtee;
pub mod mbr;
pub mod mitigation;
pub mod namespace;
pub mod notify;
pub mod ntdll;
pub mod object;
pub mod pagefile;
pub mod params;
pub mod pe;
pub mod persist;
pub mod pipe;
pub mod pkgview;
pub mod platform;
pub mod power;
pub mod process;
pub mod quota;
pub mod redact;
pub mod registry;
pub mod reglog;
pub mod regnotify;
pub mod regview;
pub mod scm;
pub mod scm_config;
pub mod scm_run;
pub mod section;
pub mod security;
pub mod serial;
pub mod session;
pub mod sharedgpu;
pub mod sound;
pub mod stack_at;
pub mod stats;
pub mod status;
pub mod syscalls;
pub mod sysinfo;
pub mod sysview;
pub mod tasks;
pub mod thread;
pub mod timer;
pub mod token;
pub mod tracecall;
pub mod traceimports;
pub mod vad;
pub mod vm;
pub mod wait;
pub mod watch;
pub mod window;
pub mod winevent;
pub mod winshot;
pub mod winsta;
pub mod winstate;
pub mod wlan;
pub mod wow64;
pub mod wslfs;

/// Installs the syscall entry and user exception handling.
pub fn init() {
    if let Err(e) = namespace::init() {
        panic!("object namespace: {e:?}");
    }
    if let Err(e) = file::init() {
        panic!("file system: {e:?}");
    }
    if let Err(e) = disk::init() {
        warn!("disk: cannot name it: {e:?}");
    }
    // Without the shared-resource device a program can still draw; only
    // a shared texture fails, and it says so itself (nt::sharedgpu).
    if let Err(e) = sharedgpu::init() {
        warn!("gpu: cannot name the shared resource device: {e:?}");
    }
    // `\Device\Gpu0` when the command line made a GPU (nt::gpu); without
    // it Windows programs see no GPU, Linux ones still have the node.
    if let Err(e) = gpu::init() {
        warn!("gpu: cannot name \\Device\\Gpu0: {e:?}");
    }
    // Without the wireless device wlanapi.dll answers that the WLAN
    // service is not running (nt::wlan).
    if let Err(e) = wlan::init() {
        warn!("wlan: cannot name the wireless device: {e:?}");
    }
    // `\\.\LCD`, the panel's brightness (nt::lcd; opens fail without one).
    if let Err(e) = lcd::init() {
        warn!("lcd: cannot name the panel's device: {e:?}");
    }
    if let Err(e) = pipe::init() {
        panic!("named pipes: {e:?}");
    }
    if let Err(e) = afd::init() {
        panic!("AFD: {e:?}");
    }
    if let Err(e) = registry::init(platform::system_time()) {
        panic!("registry: {e:?}");
    }
    // The serial ports, listed in HARDWARE\DEVICEMAP\SERIALCOMM, so
    // after the registry (nt::serial); a port that cannot be named says so.
    serial::init();
    // The monitor's EDID, into the display device the seed describes:
    // written from the screen's own size, which the platform knows by
    // now, and here rather than in the boot path so that gala-um's
    // display answers as the kernel's does (desktop::edid).
    if let Err(e) = desktop::edid::publish() {
        crate::warn!("display: cannot publish the monitor's EDID: {e:?}");
    }
    if let Err(e) = timer::init() {
        panic!("timers: {e:?}");
    }
    let (_, total_frames) = platform::frame_stats();
    if let Err(e) = kuser::init(total_frames) {
        panic!("KUSER_SHARED_DATA: {e:?}");
    }
    syscalls::init();
    // The Linux personality's dispatcher (ROADMAP LX), on the same
    // processes and threads.
    crate::lx::init();
    process::init();
}

/// What the armed instruments saw, for the end of a run and for a state
/// dump both. An arming that produced nothing is the case these lines
/// are for: the captures, the traced calls and the kept events cannot
/// themselves say whether a filter matched nothing or the service was
/// never reached, and that difference is the next thing to type. A run
/// cut short -- a failed screen check, a timeout -- never reaches the
/// end-of-run step, which is why `statedump::full_dump` calls this too,
/// and why an arming spent on a failing scenario used to say nothing at
/// all. Each of them returns at once when its option was not given, so
/// a dump pays nothing for the instruments the run did not arm.
pub fn log_armed_stats() {
    stack_at::log_stats();
    tracecall::log_stats();
    etw::log_stats();
    traceimports::log_stats();
    watch::log_stats();
}
