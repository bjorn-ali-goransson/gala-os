//! NT personality: the Windows user-mode ABI on top of the kernel core.

pub mod abi;
pub mod accounts;
pub mod action;
pub mod afd;
pub mod charge;
pub mod clipboard;
pub mod conhost;
pub mod crashreport;
pub mod desktop;
pub mod disk;
pub mod etw;
pub mod file;
pub mod gapreport;
pub mod gpt;
pub mod hooks;
pub mod hosthttp;
pub mod hotswap_probe;
pub mod job;
pub mod keyed_event;
pub mod kuser;
pub mod layout;
pub mod ledger;
pub mod locks;
pub mod logtee;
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
pub mod session;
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
pub mod window;
pub mod winevent;
pub mod winsta;
pub mod winstate;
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
    if let Err(e) = pipe::init() {
        panic!("named pipes: {e:?}");
    }
    if let Err(e) = afd::init() {
        panic!("AFD: {e:?}");
    }
    if let Err(e) = registry::init(platform::system_time()) {
        panic!("registry: {e:?}");
    }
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
