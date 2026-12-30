//! The event stream: one JSON object per line on the debug console
//! (`arch::debugcon`), for tools rather than people (docs/OBSERVABILITY.md
//! section 1). Off by default; `events=syscall,image,thread,process,fault,
//! mock,net,logon,console,display,ipc` (or `events=all`) on the kernel command
//! line turns categories on (`mock`: live mocking's changes, such as clock
//! control). A `record`
//! boot's recording also goes here (`"ev":"rec"`, whatever the mask). Each
//! line starts with `"t"` (ns since boot), `"cpu"`, `"by"` (the client id
//! of the thread whose work emitted it: an NT thread id, a Linux tid, 0
//! for a kernel thread) and `"ev"`; the rest depends on the event (`pid`
//! and `tid` in it name its subject, which may be another thread).

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Syscall = 1,
    Image = 2,
    Thread = 4,
    Process = 8,
    Fault = 16,
    /// Live mocking's changes (clock control, record/replay).
    Mock = 32,
    /// Connections: TCP accepted, connected, closed (with the peer).
    Net = 64,
    /// Logons: LogonUser and LSA logons (user, type, result); UAC's
    /// elevations (`nt::elevate`: asked, answered, withdrawn).
    Logon = 128,
    /// Console sessions and pseudo consoles: created, resized, closed.
    Console = 256,
    /// The display: modes set, resizes, device resets, failed commands;
    /// with `gputrace` every virtio-gpu command too.
    Display = 512,
    /// The clock's calibration and its check against the RTC (a wrong
    /// clock is written whatever the mask: `emit_always`).
    Clock = 1024,
    /// Windows (RS step B2): registered and gone (with their session),
    /// an HWND asked for from another session, and each key the desktop
    /// delivers (`key`: its window and owner).
    Window = 2048,
    /// File opens: the name, the handle or the failing status; registry
    /// key opens (`key`): the name and the status.
    File = 4096,
    /// Interprocess I/O: pipes (create, connect, write and read with byte
    /// offsets, disconnect, close) and I/O completion ports (post and
    /// dequeue, with who queued the packet and when), so data can be
    /// followed from a write to its read and to the thread that took the
    /// completion.
    Ipc = 8192,
    /// The sampling profiler: every `sample_hz=` (default 100) the timer
    /// tick of each busy CPU writes the thread it interrupted (`by`), the
    /// mode and the instruction pointer; `cargo xtask profile` attributes
    /// them to threads, modules and symbols.
    Sample = 16384,
    /// The Wayland server (`wayland`): clients connected and gone,
    /// surfaces given a role and mapped, commits, protocol errors (each
    /// with the client's pid and the object).
    Wayland = 32768,
    /// The service control manager (nt::scm): connections, service opens
    /// (granted access or the failure), creations, deletions and state
    /// changes, each with the caller's pid.
    Service = 65536,
    /// The WSL facade (`lx::distro`): a distribution's tree unpacked, its
    /// processes started, terminated and its tree removed, each with the
    /// distribution's name and the caller's pid.
    Wsl = 131072,
    /// Calls a program makes into a DLL gala wrote, once
    /// `trace_from=` has armed one (nt::tracecall): the process, the
    /// method's full name and its arguments as words. A vtable call
    /// is an indirect call inside the program, so the DLL reports it;
    /// without `trace_from=` nothing is reported and nothing is paid.
    /// `imports=` writes to the same category under its own event name,
    /// `import`: the first call through each of a program's import
    /// slots, whoever wrote the DLL it imports from (nt::traceimports).
    Call = 262144,
    /// USB devices plugged in and set up (`usb attached`), unplugged
    /// (`usb detached`), or plugged in and not set up (`usb failed`):
    /// the port, the device's id, what it is read as, vendor and product.
    Usb = 524288,
    /// gala's installer (`setup::install`: `gala setup` and
    /// installer.exe, through GalaDesktopAction's ACTION_SETUP_STEP):
    /// each step started, done or failed, the disks listed, the
    /// confirmation asked, a cancel; the process, the disk, the error and
    /// what the step says.
    Setup = 1048576,
    /// The firmware's variables (UEFI's, NtQuerySystemEnvironmentValueEx
    /// and NtSetSystemEnvironmentValueEx): each read and write, with the
    /// process, the variable's name and namespace, the bytes and the
    /// EFI_STATUS and NTSTATUS it ended with.
    Firmware = 2097152,
    /// Serial ports (nt::serial): each open, refused open and close (with
    /// the bytes each way and the errors), the settings and timeouts a
    /// program sets, purges, line errors (overrun, parity, framing,
    /// break, a full input queue) and modem line changes; the port and
    /// the process.
    Serial = 4194304,
    /// Kiosk mode (nt::kiosk): entered and left (and who left), each
    /// start of its program, its end (exit status or exception), each
    /// restart and its delay, the watchdog ending a program that stopped
    /// answering, and each system key combination held back.
    Kiosk = 8388608,
    /// Sound (crate::sound, nt::sound): each stream opened (its format
    /// and period), started, stopped and closed (with its position), an
    /// underrun (the device starved), a capture overrun (frames dropped),
    /// the device's XRUN and jack events, a failed request, a device
    /// reset; the stream and the process.
    Sound = 16777216,
    /// gala's updater (GalaUpdate, nt::update_calls): each release
    /// staged or refused, each handover asked for, each self-check's
    /// commit of the rollback floor; the process, the step, its outcome
    /// and the release.
    Update = 33554432,
}

const NAMES: [(&str, u32); 26] = [
    ("update", Category::Update as u32),
    ("sound", Category::Sound as u32),
    ("kiosk", Category::Kiosk as u32),
    ("serial", Category::Serial as u32),
    ("firmware", Category::Firmware as u32),
    ("setup", Category::Setup as u32),
    ("usb", Category::Usb as u32),
    ("call", Category::Call as u32),
    ("wsl", Category::Wsl as u32),
    ("service", Category::Service as u32),
    ("wayland", Category::Wayland as u32),
    ("sample", Category::Sample as u32),
    ("ipc", Category::Ipc as u32),
    ("file", Category::File as u32),
    ("window", Category::Window as u32),
    ("display", Category::Display as u32),
    ("net", Category::Net as u32),
    ("logon", Category::Logon as u32),
    ("console", Category::Console as u32),
    ("syscall", Category::Syscall as u32),
    ("image", Category::Image as u32),
    ("thread", Category::Thread as u32),
    ("process", Category::Process as u32),
    ("fault", Category::Fault as u32),
    ("mock", Category::Mock as u32),
    ("clock", Category::Clock as u32),
];

static MASK: AtomicU32 = AtomicU32::new(0);

/// The mask `events_from=` put aside while the stream has not started,
/// and the second it starts at (0: nothing put aside). An instrument that
/// found nothing to write reads this to say which of the two happened --
/// the category was never asked for, or it was and the run ended before
/// the stream opened -- rather than blaming the mask for both.
static PENDING: AtomicU32 = AtomicU32::new(0);
static PENDING_SECS: AtomicU32 = AtomicU32::new(0);

/// `events_pid=a,b,..`: the processes whose system calls are written (at
/// most `PIDS`; none listed: every process). The `syscall` category is the
/// stream's bulk; one process of a large program is often all that is
/// needed.
/// `events_match=<text>` adds each process whose command line contains
/// the text when it starts (`note_process`): a program's processes chosen
/// by what they are (Chromium's network service: its `--utility-sub-type`)
/// rather than by pids not known before the run.
const PIDS: usize = 64;
static SYSCALL_PIDS: [AtomicU64; PIDS] = [const { AtomicU64::new(0) }; PIDS];

/// The `events_match=` text (at most 63 bytes; empty: none).
static MATCH: crate::sync::IrqMutex<([u8; 63], usize)> = crate::sync::IrqMutex::new(([0; 63], 0));
static MATCHING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The `events_from=call:<service>` system call, whose first occurrence
/// opens the stream (at most 47 bytes; empty: none). A window over what a
/// program does after a point of its own is a window no clock can place:
/// how long the run takes to reach that point is the machine's business,
/// and on a loaded one the margin a second of slack buys is none. The
/// call is the program's own, so the stream opens where the program is.
static START_CALL: crate::sync::IrqMutex<([u8; 47], usize)> =
    crate::sync::IrqMutex::new(([0; 47], 0));
static START_CALL_ARMED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Sets the `events_pid=` list (unparsable entries are ignored).
pub fn set_syscall_pids(value: &str) {
    for pid in value.split(',').filter_map(|p| p.parse::<u64>().ok()) {
        add_syscall_pid(pid);
    }
}

fn add_syscall_pid(pid: u64) {
    if let Some(slot) = SYSCALL_PIDS.iter().find(|s| s.load(Ordering::Relaxed) == 0) {
        slot.store(pid, Ordering::Relaxed);
    }
}

/// Sets the `events_match=` text.
pub fn set_syscall_match(text: &str) {
    let mut m = MATCH.lock();
    let n = text.len().min(m.0.len());
    m.0[..n].copy_from_slice(&text.as_bytes()[..n]);
    m.1 = n;
    MATCHING.store(n > 0, Ordering::Relaxed);
}

/// A process started with `command_line`: its system calls are wanted
/// from now on if it matches `events_match=`.
pub fn note_process(pid: u64, command_line: &str) {
    if !MATCHING.load(Ordering::Relaxed) {
        return;
    }
    let matches = {
        let m = MATCH.lock();
        let needle = &m.0[..m.1];
        command_line.as_bytes().windows(needle.len()).any(|w| w == needle)
    };
    if matches {
        add_syscall_pid(pid);
    }
}

/// Whether process `pid`'s system calls are wanted (`events_pid=`,
/// `events_match=`; neither given: every process's).
pub fn syscall_pid_wanted(pid: u64) -> bool {
    let first = SYSCALL_PIDS[0].load(Ordering::Relaxed);
    if first == 0 {
        return !MATCHING.load(Ordering::Relaxed);
    }
    first == pid || SYSCALL_PIDS[1..].iter().any(|p| p.load(Ordering::Relaxed) == pid)
}
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// The category mask for an `events=` value (unknown names are ignored).
pub fn parse_mask(value: &str) -> u32 {
    value
        .split(',')
        .map(|name| match name {
            "all" => u32::MAX,
            _ => NAMES.iter().find(|(n, _)| *n == name).map_or(0, |&(_, bit)| bit),
        })
        .fold(0, |m, bit| m | bit)
}

pub fn set_mask(mask: u32) {
    MASK.store(mask, Ordering::Relaxed);
}

/// Puts `mask` aside until `secs` after boot. Apart from `start_later` so
/// that the bookkeeping is the same, and testable, on a host where the
/// thread that opens the stream does not exist.
pub fn put_aside(mask: u32, secs: u64) {
    PENDING.store(mask, Ordering::Relaxed);
    PENDING_SECS.store(secs.min(u32::MAX as u64) as u32, Ordering::Relaxed);
}

/// Takes the put-aside mask up again and returns it; the stream is open
/// from here, so nothing is pending.
pub fn take_up() -> u32 {
    PENDING_SECS.store(0, Ordering::Relaxed);
    PENDING.swap(0, Ordering::Relaxed)
}

/// `Some(seconds)` where events of `category` are wanted but the stream
/// has not started yet (`events_from=`), else `None`. Read at the end of
/// a run it says the stream never opened at all.
pub fn pending(category: Category) -> Option<u64> {
    (PENDING.load(Ordering::Relaxed) & category as u32 != 0)
        .then(|| PENDING_SECS.load(Ordering::Relaxed) as u64)
}

/// `events_from=<seconds>`: the mask set so far is put aside and set again
/// that many seconds after boot by a kernel thread, which logs the start
/// (`events: the stream starts now`). Events before then are not written,
/// except those written whatever the mask (`emit_always`).
#[cfg(not(any(test, host_std)))]
pub fn start_later(secs: u64) {
    let mask = MASK.swap(0, Ordering::Relaxed);
    if mask == 0 {
        return;
    }
    put_aside(mask, secs);
    crate::info!("events: the stream starts {secs} s after boot (events_from=)");
    let arg = ((secs.min(u32::MAX as u64)) << 32 | mask as u64) as usize;
    if let Err(e) = crate::sched::spawn("eventsfrom", start_at, arg) {
        MASK.store(take_up(), Ordering::Relaxed);
        crate::warn!("events: cannot wait for events_from= ({e:?}): the stream starts now");
    }
}

#[cfg(not(any(test, host_std)))]
fn start_at(arg: usize) {
    let (secs, mask) = ((arg as u64) >> 32, arg as u32);
    let now_ms = crate::time::raw_monotonic_ns() / 1_000_000;
    crate::sched::sleep_ms((secs * 1000).saturating_sub(now_ms));
    take_up();
    MASK.store(mask, Ordering::Relaxed);
    crate::info!(
        "events: the stream starts now (uptime_ms={})",
        crate::time::raw_monotonic_ns() / 1_000_000
    );
}

#[cfg(any(test, host_std))]
pub fn start_later(_secs: u64) {}

/// The `events_from=call:<service>` name the stream waits for.
pub fn set_start_call(service: &str) {
    let mut c = START_CALL.lock();
    let n = service.len().min(c.0.len());
    c.0[..n].copy_from_slice(&service.as_bytes()[..n]);
    c.1 = n;
    START_CALL_ARMED.store(n > 0, Ordering::Relaxed);
}

/// Whether a call is still being waited for: one relaxed load, so the
/// system-call path can ask on every call.
pub fn start_call_armed() -> bool {
    START_CALL_ARMED.load(Ordering::Relaxed)
}

/// Whether `name` is the call the stream is waiting for. The case is
/// ignored because the name is typed on a command line, and the whole
/// name must match: a prefix would arm `NtDelayExecution` on
/// `NtDelayExecutionEx` as well, and the window would open a call early.
pub fn start_call_matches(name: &str) -> bool {
    if !start_call_armed() {
        return false;
    }
    let c = START_CALL.lock();
    let want = &c.0[..c.1];
    name.len() == want.len()
        && name.as_bytes().iter().zip(want).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Whether the stream that has not opened is waiting for a call rather
/// than for a second of the clock, so an instrument that wrote nothing
/// says which of the two it was waiting for.
pub fn pending_on_call() -> bool {
    start_call_armed()
}

/// `events_from=call:<service>`: the mask set so far is put aside and set
/// again at the first such system call. Nothing is put aside when no
/// category was asked for, as with the seconds form.
#[cfg(not(any(test, feature = "hosted")))]
pub fn start_at_call(service: &str) {
    let mask = MASK.swap(0, Ordering::Relaxed);
    if mask == 0 {
        return;
    }
    put_aside(mask, 0);
    set_start_call(service);
    crate::info!("events: the stream starts at the first {service} (events_from=)");
}

/// A `service` system call is about to run: where it is the one
/// `events_from=` waits for, the stream opens here, so that call is the
/// first the stream can carry and everything the program did before it
/// is outside the window.
#[cfg(not(any(test, feature = "hosted")))]
pub fn note_call(service: &str) {
    if !start_call_matches(service) {
        return;
    }
    START_CALL_ARMED.store(false, Ordering::Relaxed);
    let mask = take_up();
    MASK.store(mask, Ordering::Relaxed);
    crate::info!(
        "events: the stream starts now (the first {service}, uptime_ms={})",
        crate::time::raw_monotonic_ns() / 1_000_000
    );
}

#[cfg(any(test, feature = "hosted"))]
pub fn start_at_call(service: &str) {
    set_start_call(service);
}

/// gala-um has no stream to open and no kernel thread to open it, but it
/// builds the same system-call path, so the hook has to be here too.
#[cfg(any(test, feature = "hosted"))]
pub fn note_call(_service: &str) {}

/// Whether events of `category` are wanted (one relaxed load).
pub fn enabled(category: Category) -> bool {
    MASK.load(Ordering::Relaxed) & category as u32 != 0
}

/// Lines written so far.
pub fn written() -> u64 {
    WRITTEN.load(Ordering::Relaxed)
}

/// The client id of the running thread (0: a kernel thread; and in host
/// tests and gala-um, which write no stream).
#[cfg(not(any(test, host_std)))]
pub fn current_client() -> u64 {
    crate::arch::percpu::client()
}

#[cfg(any(test, host_std))]
pub fn current_client() -> u64 {
    0
}

/// Writes one event: `{"t":..,"cpu":..,"by":..,"ev":"<name>",<fields>}`. `fields`
/// are the remaining JSON members (without braces); strings in them must
/// be wrapped in [`Str`].
#[cfg(not(any(test, host_std)))]
pub fn emit(category: Category, name: &str, fields: fmt::Arguments) {
    if !enabled(category) {
        return;
    }
    let t = crate::time::raw_monotonic_ns();
    let (cpu, by) = (crate::arch::percpu::cpu_index(), crate::arch::percpu::client());
    let mut port = crate::arch::debugcon::DEBUGCON.lock();
    let _ = writeln!(port, r#"{{"t":{t},"cpu":{cpu},"by":{by},"ev":"{name}",{fields}}}"#);
    WRITTEN.fetch_add(1, Ordering::Relaxed);
}

/// Host unit tests and gala-um have no debug console.
#[cfg(any(test, host_std))]
pub fn emit(_category: Category, _name: &str, _fields: fmt::Arguments) {}

/// As [`emit`] for an event that happened earlier, at `t`, on behalf of
/// client `by` (a profiler sample taken in an NMI, written at the next
/// tick).
#[cfg(not(any(test, host_std)))]
pub fn emit_at(category: Category, name: &str, t: u64, by: u64, fields: fmt::Arguments) {
    if !enabled(category) {
        return;
    }
    let cpu = crate::arch::percpu::cpu_index();
    let mut port = crate::arch::debugcon::DEBUGCON.lock();
    let _ = writeln!(port, r#"{{"t":{t},"cpu":{cpu},"by":{by},"ev":"{name}",{fields}}}"#);
    WRITTEN.fetch_add(1, Ordering::Relaxed);
}

#[cfg(any(test, host_std))]
pub fn emit_at(_category: Category, _name: &str, _t: u64, _by: u64, _fields: fmt::Arguments) {}

/// Writes one event whatever the mask (something going wrong that the
/// stream must show: a wrong clock): `{"t":..,"cpu":..,"by":..,<fields>}`,
/// `fields` naming the event (`"ev":"..."`) themselves.
#[cfg(not(any(test, host_std)))]
pub fn emit_always(fields: fmt::Arguments) {
    let t = crate::time::raw_monotonic_ns();
    let (cpu, by) = (crate::arch::percpu::cpu_index(), crate::arch::percpu::client());
    let mut port = crate::arch::debugcon::DEBUGCON.lock();
    let _ = writeln!(port, r#"{{"t":{t},"cpu":{cpu},"by":{by},{fields}}}"#);
    WRITTEN.fetch_add(1, Ordering::Relaxed);
}

#[cfg(any(test, host_std))]
pub fn emit_always(_fields: fmt::Arguments) {}

/// (gala-um records to a file instead: hosted::record_to.)
#[cfg(any(test, host_std))]
pub fn emit_record(_bytes: &[u8]) {}

/// A piece of a recording (`record`, kernel/src/replay.rs) on the debug
/// console: `{"t":..,"cpu":..,"ev":"rec","hex":"<bytes>"}`, whatever the
/// event mask; xtask joins the pieces into `<iso>.rec`. Written without
/// allocating.
#[cfg(not(any(test, host_std)))]
pub fn emit_record(bytes: &[u8]) {
    let t = crate::time::raw_monotonic_ns();
    let cpu = crate::arch::percpu::cpu_index();
    let mut port = crate::arch::debugcon::DEBUGCON.lock();
    let _ = write!(port, r#"{{"t":{t},"cpu":{cpu},"ev":"rec","hex":""#);
    for b in bytes {
        let _ = write!(port, "{b:02x}");
    }
    let _ = writeln!(port, r#""}}"#);
}

/// A string escaped for JSON (quotes, backslashes, control characters).
pub struct Str<'a>(pub &'a str);

impl fmt::Display for Str<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for c in self.0.chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        f.write_char('"')
    }
}

/// A UTF-16 string (e.g. an NT path) as a JSON string.
pub struct Utf16<'a>(pub &'a [u16]);

impl fmt::Display for Utf16<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for c in char::decode_utf16(self.0.iter().copied()) {
            match c.unwrap_or(char::REPLACEMENT_CHARACTER) {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        f.write_char('"')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test and not three, because they would share `START_CALL`:
    /// tests run in parallel, and a window that opens on a name another
    /// test has just overwritten is the kind of result this whole change
    /// exists to stop.
    #[test]
    fn the_stream_waits_for_a_whole_call_name_whatever_its_case() {
        set_start_call("NtDelayExecution");
        assert!(start_call_armed());
        assert!(pending_on_call());
        assert!(start_call_matches("NtDelayExecution"));
        assert!(start_call_matches("ntdelayexecution"));
        assert!(start_call_matches("NTDELAYEXECUTION"));
        // A prefix must not match. `NtDelayExecution` armed on
        // `NtDelayExecutionEx` as well would open the window at
        // whichever came first, which is the guess being removed.
        assert!(!start_call_matches("NtDelayExecutionEx"));
        assert!(!start_call_matches("NtDelay"));
        assert!(!start_call_matches("NtClose"));
        assert!(!start_call_matches(""));
        // An empty name arms nothing, so a run that gave the form
        // without a service waits for nothing rather than for the
        // first call of any kind.
        set_start_call("");
        assert!(!start_call_armed());
        assert!(!pending_on_call());
        assert!(!start_call_matches("NtDelayExecution"));
    }

    #[test]
    fn a_put_aside_mask_is_pending_until_it_is_taken_up() {
        let wanted = Category::Call as u32 | Category::Fault as u32;
        assert_eq!(pending(Category::Call), None);
        put_aside(wanted, 170);
        assert_eq!(pending(Category::Call), Some(170));
        assert_eq!(pending(Category::Fault), Some(170));
        assert_eq!(pending(Category::Syscall), None);
        assert_eq!(take_up(), wanted);
        assert_eq!(pending(Category::Call), None);
        assert_eq!(pending(Category::Fault), None);
    }

    #[test]
    fn masks() {
        assert_eq!(parse_mask("syscall,fault"), 17);
        assert_eq!(parse_mask("all"), u32::MAX);
        assert_eq!(parse_mask("nonsense"), 0);
    }

    #[test]
    fn escaping() {
        assert_eq!(alloc::format!("{}", Str("a\"b\\c\n")), r#""a\"b\\c\u000a""#);
        let path: alloc::vec::Vec<u16> = "C:\\x".encode_utf16().collect();
        assert_eq!(alloc::format!("{}", Utf16(&path)), r#""C:\\x""#);
    }
}
