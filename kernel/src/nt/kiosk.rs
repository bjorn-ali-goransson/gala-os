//! Kiosk mode (ROADMAP KI, ARCHITECTURE "Kiosk mode"): one program, full
//! screen, on the console's desktop, as Windows' Assigned Access does.
//! `gala kiosk <program> [args]` (GalaDesktopAction's ACTION_KIOSK, an
//! administrator only) keeps the program in the registry
//! (`\Registry\Machine\SOFTWARE\gala\Kiosk`: `Program`, `Arguments`,
//! `WatchdogSeconds`), so every boot after it starts in kiosk mode too.
//!
//! A supervisor thread runs the program as the boot user and tells the
//! desktop which process it is (`desktop::set_kiosk`: no taskbar, the
//! program's framed windows maximized and kept so, the system key
//! combinations held back). When the program ends it is started again
//! after a back-off (`Backoff`: 1 s, doubling to a minute, back to 1 s
//! after a run of a minute), each end and restart a `kiosk:` line and a
//! `kiosk` event, each end the `ledger:` dump and gap report a `run=`
//! program's end gets (a crash's `crash report:` comes from the process's
//! own end, as for every program). The watchdog ends a program whose
//! windows stop taking their input for `WatchdogSeconds` (the measure
//! behind Task Manager's "Not responding"), which then restarts as any
//! end does.
//!
//! `gala kiosk off` (an administrator only: over SSH, or elevated)
//! forgets the program, gives the desktop its shell back and leaves the
//! program running as an ordinary one; who left is logged.

use alloc::vec::Vec;
use core::fmt;

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::process::Process;
use super::registry;
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// The watchdog's time when the configuration does not say: how long the
/// program's windows may leave their input untaken before it is ended.
pub const WATCHDOG_DEFAULT_S: u32 = 30;
/// The shortest watchdog time: Windows' own "Not responding" needs 5 s
/// (`winstate::HUNG_NS`), and the watchdog must not end a program that
/// is not even that.
pub const WATCHDOG_MIN_S: u32 = 5;
/// The longest watchdog time (an hour); 0 switches the watchdog off.
pub const WATCHDOG_MAX_S: u32 = 3600;

/// The back-off: the first restart's delay, its cap, and how long a run
/// must last for the next restart to wait the first delay again.
pub const BACKOFF_FIRST_MS: u64 = 1000;
pub const BACKOFF_CAP_MS: u64 = 60_000;
pub const STEADY_NS: u64 = 60_000_000_000;

/// The longest program path and argument text kept.
pub const MAX_PROGRAM: usize = 260;
pub const MAX_ARGS: usize = 512;

/// The exit status the watchdog ends a program with: Task Manager's "End
/// task" on a program that does not answer ends it with 1.
pub const WATCHDOG_STATUS: NtStatus = NtStatus(1);

/// The delays between the program's restarts: doubling from
/// BACKOFF_FIRST_MS to BACKOFF_CAP_MS while it keeps ending soon after
/// it starts, back to the first after a run of STEADY_NS or more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    next_ms: u64,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

impl Backoff {
    pub const fn new() -> Self {
        Backoff { next_ms: BACKOFF_FIRST_MS }
    }

    /// A run that lasted `ran_ns` ended: the delay before the next start.
    pub fn after(&mut self, ran_ns: u64) -> u64 {
        if ran_ns >= STEADY_NS {
            self.next_ms = BACKOFF_FIRST_MS;
        }
        let delay = self.next_ms;
        self.next_ms = (delay * 2).min(BACKOFF_CAP_MS);
        delay
    }
}

/// What kiosk mode runs: the program's path (Win32, ASCII), its
/// arguments, the watchdog's time in seconds (0: off).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Config {
    program: [u8; MAX_PROGRAM],
    program_len: usize,
    args: [u8; MAX_ARGS],
    args_len: usize,
    pub watchdog_s: u32,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Config({:?} {:?}, watchdog {} s)", self.program(), self.args(), self.watchdog_s)
    }
}

/// Why a configuration cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// No program.
    NoProgram,
    /// The program's path or the arguments are not ASCII.
    NotAscii,
    /// The program's path or the arguments are longer than kept.
    TooLong,
    /// A watchdog time other than 0 or WATCHDOG_MIN_S..=WATCHDOG_MAX_S.
    Watchdog,
}

impl ConfigError {
    pub fn why(self) -> &'static str {
        match self {
            ConfigError::NoProgram => "no program",
            ConfigError::NotAscii => "not ASCII",
            ConfigError::TooLong => "too long",
            ConfigError::Watchdog => "a watchdog time other than 0 (off) or 5 to 3600 seconds",
        }
    }
}

impl Config {
    pub fn new(program: &str, args: &str, watchdog_s: u32) -> Result<Config, ConfigError> {
        if program.is_empty() {
            return Err(ConfigError::NoProgram);
        }
        if !program.is_ascii() || !args.is_ascii() {
            return Err(ConfigError::NotAscii);
        }
        if program.len() > MAX_PROGRAM || args.len() > MAX_ARGS {
            return Err(ConfigError::TooLong);
        }
        if watchdog_s != 0 && !(WATCHDOG_MIN_S..=WATCHDOG_MAX_S).contains(&watchdog_s) {
            return Err(ConfigError::Watchdog);
        }
        let mut c = Config {
            program: [0; MAX_PROGRAM],
            program_len: program.len(),
            args: [0; MAX_ARGS],
            args_len: args.len(),
            watchdog_s,
        };
        c.program[..program.len()].copy_from_slice(program.as_bytes());
        c.args[..args.len()].copy_from_slice(args.as_bytes());
        Ok(c)
    }

    /// The configuration the registry keeps: `Program` and `Arguments`
    /// REG_SZ data (UTF-16LE, up to a NUL; no `Arguments`: none),
    /// `WatchdogSeconds` REG_DWORD data (none: WATCHDOG_DEFAULT_S).
    pub fn from_values(
        program: &[u8],
        args: Option<&[u8]>,
        watchdog: Option<&[u8]>,
    ) -> Result<Config, ConfigError> {
        let mut p = [0u8; MAX_PROGRAM];
        let mut a = [0u8; MAX_ARGS];
        let p = reg_sz(program, &mut p)?;
        let a = match args {
            Some(data) => reg_sz(data, &mut a)?,
            None => "",
        };
        let watchdog_s = match watchdog {
            Some(d) if d.len() >= 4 => u32::from_le_bytes([d[0], d[1], d[2], d[3]]),
            Some(_) => return Err(ConfigError::Watchdog),
            None => WATCHDOG_DEFAULT_S,
        };
        Config::new(p, a, watchdog_s)
    }

    pub fn program(&self) -> &str {
        core::str::from_utf8(&self.program[..self.program_len]).unwrap_or("")
    }

    pub fn args(&self) -> &str {
        core::str::from_utf8(&self.args[..self.args_len]).unwrap_or("")
    }
}

/// REG_SZ data (UTF-16LE, up to its NUL) as ASCII in `buf`.
fn reg_sz<'a>(data: &[u8], buf: &'a mut [u8]) -> Result<&'a str, ConfigError> {
    let mut n = 0;
    for unit in data.chunks_exact(2) {
        let c = u16::from_le_bytes([unit[0], unit[1]]);
        if c == 0 {
            break;
        }
        let b = u8::try_from(c).ok().filter(u8::is_ascii).ok_or(ConfigError::NotAscii)?;
        *buf.get_mut(n).ok_or(ConfigError::TooLong)? = b;
        n += 1;
    }
    core::str::from_utf8(&buf[..n]).map_err(|_| ConfigError::NotAscii)
}

/// How a run of the program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    pub status: u32,
    pub ran_ns: u64,
    /// The watchdog ended it.
    pub watchdog: bool,
}

/// Kiosk mode's state: the configuration (None: off), which changes
/// count in `generation` (the supervisor stops when it moves), and what
/// the state dump and `gala kiosk` show.
struct Kiosk {
    config: Option<Config>,
    generation: u64,
    /// Supervisor threads still running: the current one, and one of an
    /// earlier kiosk mode on its way out (it stops at its next look).
    supervisors: u32,
    /// Wakes the supervisor out of a wait when kiosk mode is left.
    wake: Option<ObjectRef>,
    /// The desktop kiosk mode holds (the program's).
    desk: Option<KArc<super::session::Desk>>,
    /// The program's process while it runs (0: none), its run number and
    /// when it started (monotonic ns).
    pid: u64,
    run: u64,
    started_ns: u64,
    restarts: u64,
    watchdog_ends: u64,
    last_exit: Option<Exit>,
    /// When the next start is due (monotonic ns; 0: none waits).
    next_start_ns: u64,
}

static KIOSK: IrqMutex<Kiosk> = IrqMutex::new(Kiosk {
    config: None,
    generation: 0,
    supervisors: 0,
    wake: None,
    desk: None,
    pid: 0,
    run: 0,
    started_ns: 0,
    restarts: 0,
    watchdog_ends: 0,
    last_exit: None,
    next_start_ns: 0,
});

/// The boot's firmware, for the gap reports (`Shape::here`).
static FIRMWARE: IrqMutex<&'static str> = IrqMutex::new("unknown");

/// The registry key that keeps the configuration, by component below
/// `\Registry`.
const KEY: [&str; 4] = ["MACHINE", "SOFTWARE", "gala", "Kiosk"];

fn wide<const N: usize>(name: &str) -> ([u16; N], usize) {
    let mut w = [0u16; N];
    let mut n = 0;
    for u in name.encode_utf16().take(N) {
        w[n] = u;
        n += 1;
    }
    (w, n)
}

/// The configuration the registry keeps, if any (a broken one is logged
/// and not used).
fn load() -> Option<Config> {
    let found = registry::with(|r| {
        let mut at = registry::ROOT;
        for part in KEY {
            let (w, n) = wide::<16>(part);
            at = r.lookup(at, &w[..n])?;
        }
        let value = |name: &str| {
            let (w, n) = wide::<16>(name);
            r.value(at, &w[..n]).ok().map(|v| v.data.as_slice())
        };
        let program = value("Program").ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        Ok(Config::from_values(program, value("Arguments"), value("WatchdogSeconds")))
    });
    match found {
        Ok(Ok(c)) => Some(c),
        Ok(Err(e)) => {
            crate::warn!("kiosk: the registry's configuration is {}: not used", e.why());
            None
        }
        Err(_) => None,
    }
}

/// Keeps `config` in the registry (None: deletes it), written back at
/// once (as RegFlushKey).
fn save(config: Option<&Config>) -> Result<(), NtStatus> {
    let now = super::platform::system_time();
    registry::with(|r| {
        let mut at = registry::ROOT;
        for part in KEY {
            let (w, n) = wide::<16>(part);
            at = match config {
                Some(_) => r.create(at, &w[..n], 0, &[], now)?.0,
                None => match r.lookup(at, &w[..n]) {
                    Ok(id) => id,
                    Err(_) => return Ok(()),
                },
            };
        }
        let Some(c) = config else { return r.delete_key(at, now) };
        for (name, text) in [("Program", c.program()), ("Arguments", c.args())] {
            let mut data = Vec::new();
            data.try_reserve_exact(2 * text.len() + 2).map_err(|_| NtStatus::NO_MEMORY)?;
            for u in text.encode_utf16().chain([0]) {
                data.try_extend_from_slice(&u.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
            }
            let (w, n) = wide::<16>(name);
            r.set_value(at, &w[..n], 1, &data, now)?;
        }
        let (w, n) = wide::<16>("WatchdogSeconds");
        r.set_value(at, &w[..n], 4, &c.watchdog_s.to_le_bytes(), now)
    })?;
    super::persist::flush(super::persist::Cause::FlushKey);
    Ok(())
}

/// At boot, after the `start=` programs and the answer file: kiosk mode
/// if the registry keeps a program (`gala kiosk` on an earlier boot).
pub fn start_at_boot(firmware: &'static str) {
    *FIRMWARE.lock() = firmware;
    let Some(config) = load() else { return };
    crate::info!(
        "kiosk: kiosk mode at boot: {} {} (watchdog {} s)",
        config.program(),
        config.args(),
        config.watchdog_s
    );
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk enter",
        format_args!(
            r#""program":{},"by":"boot","watchdog":{}"#,
            crate::events::Str(config.program()),
            config.watchdog_s
        ),
    );
    if let Err(e) = enter(config) {
        crate::error!("kiosk: cannot start kiosk mode at boot: {e:?}");
    }
}

/// Kiosk mode with `config`: kept, and its supervisor started.
fn enter(config: Config) -> Result<(), NtStatus> {
    let wake = KObject::new(ObjectBody::Event(Event {
        kind: EventType::Synchronization,
        dispatcher: Dispatcher::new(0),
    }))
    .map_err(|_| NtStatus::NO_MEMORY)?;
    let generation = {
        let mut k = KIOSK.lock();
        if k.config.is_some() {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        k.config = Some(config);
        k.generation += 1;
        k.supervisors += 1;
        k.wake = Some(wake);
        k.restarts = 0;
        k.watchdog_ends = 0;
        k.last_exit = None;
        k.generation
    };
    if super::platform::spawn("kiosk", supervise, generation as usize).is_err() {
        let mut k = KIOSK.lock();
        k.config = None;
        k.supervisors -= 1;
        return Err(NtStatus::NO_MEMORY);
    }
    Ok(())
}

/// Who asks (ACTION_KIOSK): process `pid`, for the log: its image and
/// its user's name.
pub struct Who {
    pub pid: u32,
    image: &'static str,
    user: [u8; 64],
    user_len: usize,
}

impl Who {
    pub fn of(pid: u32) -> Who {
        let mut who = Who { pid, image: "?", user: [0; 64], user_len: 0 };
        let Some(p) = super::process::by_id(u64::from(pid)) else { return who };
        who.image = p.name;
        let token = p.token.lock().clone();
        let ObjectBody::Token(t) = &token.body else { return who };
        let sid = t.data.lock().user.sid;
        let mut put = |s: &[u8]| {
            let n = s.len().min(who.user.len());
            who.user[..n].copy_from_slice(&s[..n]);
            who.user_len = n;
        };
        if sid == super::token::LOCAL_SYSTEM {
            put(b"SYSTEM");
        } else if let Some(rid) = super::accounts::local_rid(&sid) {
            let users = super::accounts::local_users().unwrap_or_default();
            match users.iter().find(|(_, r)| *r == rid) {
                Some((name, _)) => {
                    let mut b = [0u8; 64];
                    let n = name.len().min(b.len());
                    for (d, &c) in b.iter_mut().zip(&name[..n]) {
                        *d = u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'?');
                    }
                    put(&b[..n]);
                }
                None => put(b"a local account"),
            }
        } else {
            put(b"another account");
        }
        who
    }

    fn user(&self) -> &str {
        core::str::from_utf8(&self.user[..self.user_len]).unwrap_or("?")
    }
}

impl fmt::Display for Who {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid {} ({}, user {})", self.pid, self.image, self.user())
    }
}

/// `gala kiosk <program> [args]` from `who` (elevated: checked by the
/// caller): kiosk mode with `program` (a full path) now and at every boot.
/// STATUS_INVALID_DEVICE_STATE while kiosk mode is on already.
pub fn set(who: &Who, program: &'static str, args: &str, watchdog_s: u32) -> Result<(), NtStatus> {
    let config = Config::new(program, args, watchdog_s).map_err(|e| {
        crate::warn!("kiosk: {who} asked for kiosk mode with {program}: {}", e.why());
        NtStatus::INVALID_PARAMETER
    })?;
    if KIOSK.lock().config.is_some() {
        crate::warn!("kiosk: {who} asked for kiosk mode with {program}: kiosk mode is on already");
        return Err(NtStatus::INVALID_DEVICE_STATE);
    }
    save(Some(&config)).inspect_err(|e| {
        crate::warn!("kiosk: cannot keep the configuration in the registry: {e:?}");
    })?;
    enter(config)?;
    crate::info!(
        "kiosk: entered by {who}: {program} {args} (watchdog {} s); kept for every boot",
        config.watchdog_s
    );
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk enter",
        format_args!(
            r#""program":{},"by":{},"pid":{},"watchdog":{}"#,
            crate::events::Str(program),
            crate::events::Str(who.user()),
            who.pid,
            config.watchdog_s
        ),
    );
    Ok(())
}

/// `gala kiosk off` from `who` (elevated: checked by the caller): the
/// configuration is forgotten, the desktop gets its shell back, the
/// program keeps running as an ordinary one. STATUS_NOT_FOUND when kiosk
/// mode is off.
pub fn leave(who: &Who) -> Result<(), NtStatus> {
    let (config, desk, wake, pid) = {
        let mut k = KIOSK.lock();
        let Some(config) = k.config.take() else {
            drop(k);
            crate::info!("kiosk: {who} asked to leave kiosk mode, which is off");
            return Err(NtStatus::NOT_FOUND);
        };
        k.generation += 1;
        k.next_start_ns = 0;
        (config, k.desk.take(), k.wake.clone(), k.pid)
    };
    if let Err(e) = save(None) {
        crate::warn!("kiosk: cannot delete the configuration from the registry: {e:?}");
    }
    let desk = desk.or_else(|| super::session::desk(super::session::active_console()));
    if let Some(desk) = desk {
        super::desktop::set_kiosk(&desk.shell, None);
    }
    if let Some(wake) = wake {
        wait::set_signal(&wake, 1);
    }
    crate::info!(
        "kiosk: left by {who}: {} (pid {pid}) keeps running; the shell is back",
        config.program()
    );
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk leave",
        format_args!(
            r#""program":{},"by":{},"pid":{},"image":{},"running":{pid}"#,
            crate::events::Str(config.program()),
            crate::events::Str(who.user()),
            who.pid,
            crate::events::Str(who.image)
        ),
    );
    Ok(())
}

/// A refused ACTION_KIOSK change: `who` is not an administrator.
pub fn refused(who: &Who, what: &str) {
    crate::warn!("kiosk: {who} asked to {what} and is not an administrator: refused");
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk refused",
        format_args!(
            r#""what":{},"by":{},"pid":{},"image":{}"#,
            crate::events::Str(what),
            crate::events::Str(who.user()),
            who.pid,
            crate::events::Str(who.image)
        ),
    );
}

/// The supervisor's generation, if kiosk mode is still the one it
/// started with.
fn current(generation: u64) -> Option<Config> {
    let k = KIOSK.lock();
    if k.generation == generation { k.config } else { None }
}

/// Whether kiosk mode is still the one the supervisor of `generation`
/// started with (without copying its configuration).
fn live(generation: u64) -> bool {
    let k = KIOSK.lock();
    k.generation == generation && k.config.is_some()
}

/// The supervisor: runs the program, restarts it when it ends, until
/// kiosk mode is left.
fn supervise(generation: usize) {
    let generation = generation as u64;
    let wake = {
        let k = KIOSK.lock();
        if k.generation == generation { k.wake.clone() } else { None }
    };
    let mut backoff = Backoff::new();
    while let Some(config) = current(generation) {
        let Some(exit) = run_once(&config, generation, wake.as_ref()) else { break };
        if !live(generation) {
            break;
        }
        let delay = backoff.after(exit.ran_ns);
        let restarts = {
            let mut k = KIOSK.lock();
            k.restarts += 1;
            k.next_start_ns = super::platform::monotonic_ns() + delay * 1_000_000;
            k.restarts
        };
        crate::info!("kiosk: restarting {} in {} ms (restart {restarts})", config.program(), delay);
        crate::events::emit(
            crate::events::Category::Kiosk,
            "kiosk restart",
            format_args!(
                r#""program":{},"delay_ms":{delay},"restart":{restarts}"#,
                crate::events::Str(config.program())
            ),
        );
        if let Some(wake) = &wake {
            let _ = wait::wait_for(
                core::slice::from_ref(wake),
                false,
                Timeout::from_nt(Some(-((delay * 10_000) as i64))),
            );
        } else {
            super::platform::sleep_ms(delay);
        }
    }
    let mut k = KIOSK.lock();
    k.supervisors -= 1;
    if k.generation == generation {
        k.next_start_ns = 0;
    }
    if k.config.is_none() {
        k.pid = 0;
    }
    drop(k);
    crate::info!("kiosk: the supervisor stops (kiosk mode left)");
}

/// One run of the program: started, watched, ended. None when kiosk mode
/// was left while it ran (it keeps running) or before it started.
fn run_once(config: &Config, generation: u64, wake: Option<&ObjectRef>) -> Option<Exit> {
    let path = match super::process::intern(config.program()) {
        Ok(p) => p,
        Err(_) => return Some(not_started(config, NtStatus::NO_MEMORY)),
    };
    let token = match super::token::TokenData::boot_user().and_then(super::token::object) {
        Ok(t) => t,
        Err(e) => return Some(not_started(config, e)),
    };
    let (process, main) = match super::process::launch_suspended(path, config.args(), Some(token)) {
        Ok(p) => p,
        Err(e) => return Some(not_started(config, e)),
    };
    let pid = process.id;
    let started = super::platform::monotonic_ns();
    let run = {
        let mut k = KIOSK.lock();
        if k.generation != generation {
            // Left while it was being made: it runs as an ordinary
            // program.
            drop(k);
            super::thread::resume(&main);
            return None;
        }
        k.pid = pid;
        k.run += 1;
        k.started_ns = started;
        k.next_start_ns = 0;
        k.desk = Some(process.desk.clone());
        k.run
    };
    super::desktop::set_kiosk(&process.desk.shell, Some(pid));
    // Left meanwhile (`leave` gave the shell back before the line
    // above): the shell stays back.
    if !live(generation) {
        super::desktop::set_kiosk(&process.desk.shell, None);
    }
    super::thread::resume(&main);
    crate::info!("kiosk: started {path} {} (pid {pid}, run {run})", config.args());
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk start",
        format_args!(r#""program":{},"pid":{pid},"run":{run}"#, crate::events::Str(path)),
    );
    let watched = match KObject::new(ObjectBody::Process(process.clone())) {
        Ok(o) => o,
        Err(_) => {
            crate::error!("kiosk: out of memory to wait for pid {pid}: not watched");
            return None;
        }
    };
    let exit = watch(config, &process, &watched, generation, wake, started)?;
    ended(config, &process, exit, generation);
    Some(exit)
}

/// A program that could not be started: logged, and an end of a run of
/// no time (the back-off grows).
fn not_started(config: &Config, e: NtStatus) -> Exit {
    crate::warn!("kiosk: cannot start {}: {e:?}", config.program());
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk not started",
        format_args!(r#""program":{},"status":{}"#, crate::events::Str(config.program()), e.0),
    );
    let mut kept = super::ledger::Kept::new();
    super::ledger::dump_keeping(Some(&mut kept));
    super::gapreport::after_program(
        config.program(),
        super::gapreport::Outcome::NotStarted,
        &kept,
        super::gapreport::Shape::here(*FIRMWARE.lock()),
    );
    let exit = Exit { status: e.0, ran_ns: 0, watchdog: false };
    KIOSK.lock().last_exit = Some(exit);
    exit
}

/// Waits for the program's end, a second at a time, probing its windows
/// (the watchdog); None when kiosk mode is left meanwhile.
fn watch(
    config: &Config,
    process: &KArc<Process>,
    watched: &ObjectRef,
    generation: u64,
    wake: Option<&ObjectRef>,
    started: u64,
) -> Option<Exit> {
    let pid = process.id;
    let mut objects: Vec<ObjectRef> = Vec::new();
    for o in [Some(watched), wake].into_iter().flatten() {
        if objects.try_push(o.clone()).is_err() {
            return None;
        }
    }
    let mut watchdog = false;
    loop {
        let status = wait::wait_for(&objects, false, Timeout::from_nt(Some(-10_000_000)));
        if status.0 == 0 || process.exit_status().is_some() {
            break;
        }
        if !live(generation) {
            return None;
        }
        if config.watchdog_s == 0 || watchdog {
            continue;
        }
        let now = super::platform::monotonic_ns();
        let (since, _) = super::desktop::kiosk_probe(&process.desk.shell, pid);
        let Some(since) = since else { continue };
        let waited = now.saturating_sub(since);
        if waited >= u64::from(config.watchdog_s) * 1_000_000_000
            && super::desktop::not_responding(&process.desk.shell, pid)
        {
            watchdog = true;
            crate::warn!(
                "kiosk: watchdog: {} (pid {pid}) has left its input untaken for {} s (limit {} s): ending it",
                config.program(),
                waited / 1_000_000_000,
                config.watchdog_s
            );
            crate::events::emit(
                crate::events::Category::Kiosk,
                "kiosk watchdog",
                format_args!(
                    r#""program":{},"pid":{pid},"waited_ms":{},"limit_s":{}"#,
                    crate::events::Str(config.program()),
                    waited / 1_000_000,
                    config.watchdog_s
                ),
            );
            KIOSK.lock().watchdog_ends += 1;
            super::process::terminate(process, WATCHDOG_STATUS, false);
        }
    }
    let status = process.exit_status().map_or(0, |s| s.0);
    let ran_ns = super::platform::monotonic_ns().saturating_sub(started);
    Some(Exit { status, ran_ns, watchdog })
}

/// What a program's exit status says: an exception's name for an
/// error or warning status (the program died of it), else that it exited
/// with that code (a plain exit, `gala kill`'s 1 or the watchdog's).
fn status_name(status: u32) -> &'static str {
    match status {
        0 => "exited",
        0x8000_0000.. => super::crashreport::exception_name(NtStatus(status)),
        _ => "exit code",
    }
}

/// The program's run ended: logged (the status, an exception's name), an
/// event, the ledger's dump and the gap report, the desktop told no
/// program runs.
fn ended(config: &Config, process: &KArc<Process>, exit: Exit, generation: u64) {
    let pid = process.id;
    let name = status_name(exit.status);
    let by = if exit.watchdog { ", ended by the watchdog" } else { "" };
    crate::info!(
        "kiosk: {} (pid {pid}) ended with status {:#x} ({name}) after {} ms{by}",
        config.program(),
        exit.status,
        exit.ran_ns / 1_000_000
    );
    crate::events::emit(
        crate::events::Category::Kiosk,
        "kiosk exit",
        format_args!(
            r#""program":{},"pid":{pid},"status":{},"ran_ms":{},"watchdog":{}"#,
            crate::events::Str(config.program()),
            exit.status,
            exit.ran_ns / 1_000_000,
            exit.watchdog
        ),
    );
    let still_on = {
        let mut k = KIOSK.lock();
        k.last_exit = Some(exit);
        if k.pid == pid {
            k.pid = 0;
        }
        k.generation == generation && k.config.is_some()
    };
    if still_on {
        super::desktop::set_kiosk(&process.desk.shell, Some(0));
    }
    super::persist::flush(super::persist::Cause::ProgramEnd);
    let mut kept = super::ledger::Kept::new();
    super::ledger::dump_keeping(Some(&mut kept));
    super::gapreport::after_program(
        process.name,
        super::gapreport::Outcome::Exit(exit.status),
        &kept,
        super::gapreport::Shape::here(*FIRMWARE.lock()),
    );
}

/// Kiosk mode's state as `gala kiosk` prints it, into `out`.
pub fn describe(out: &mut Vec<u8>) -> Result<(), NtStatus> {
    use core::fmt::Write;
    struct Into<'a>(&'a mut Vec<u8>);
    impl Write for Into<'_> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0.try_extend_from_slice(s.as_bytes()).map_err(|_| fmt::Error)
        }
    }
    write!(Into(out), "{}", Summary).map_err(|_| NtStatus::NO_MEMORY)
}

/// Whether kiosk mode is on (the state dump's line).
pub fn on() -> bool {
    let k = KIOSK.lock();
    k.config.is_some() || k.supervisors > 0
}

/// Kiosk mode's state in one line: the state dump's `statedump: kiosk:`
/// and `gala kiosk`'s answer.
pub struct Summary;

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (config, pid, run, started, restarts, ends, last, next, desk) = {
            let k = KIOSK.lock();
            (
                k.config,
                k.pid,
                k.run,
                k.started_ns,
                k.restarts,
                k.watchdog_ends,
                k.last_exit,
                k.next_start_ns,
                k.desk.clone(),
            )
        };
        let Some(c) = config else {
            return f.write_str("off");
        };
        let now = super::platform::monotonic_ns();
        write!(f, "on: {}", c.program())?;
        if !c.args().is_empty() {
            write!(f, " {}", c.args())?;
        }
        match c.watchdog_s {
            0 => f.write_str("; watchdog off")?,
            s => write!(f, "; watchdog {s} s")?,
        }
        if pid != 0 {
            write!(
                f,
                "; running as pid {pid} (run {run}, {} s)",
                now.saturating_sub(started) / 1_000_000_000
            )?;
        } else {
            f.write_str("; not running")?;
        }
        write!(f, "; {restarts} restarts, {ends} by the watchdog")?;
        if let Some(e) = last {
            write!(
                f,
                "; last exit {:#x} ({}) after {} ms",
                e.status,
                status_name(e.status),
                e.ran_ns / 1_000_000
            )?;
        }
        if next != 0 {
            write!(f, "; next start in {} ms", next.saturating_sub(now) / 1_000_000)?;
        }
        if let Some(desk) = desk {
            write!(f, "; {} key combinations held back", super::desktop::held_back(&desk.shell))?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn the_back_off_doubles_to_its_cap_and_starts_again_after_a_long_run() {
        let mut b = Backoff::new();
        let quick = 100_000_000;
        let delays: [u64; 8] = core::array::from_fn(|_| b.after(quick));
        assert_eq!(delays, [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]);
        // A run of a minute: the next restart waits the first delay.
        assert_eq!(b.after(STEADY_NS), 1000);
        assert_eq!(b.after(quick), 2000);
        // Just short of it counts as quick.
        assert_eq!(b.after(STEADY_NS - 1), 4000);
    }

    #[test]
    fn a_configuration_needs_a_program_and_a_watchdog_in_range() {
        let c = Config::new("C:\\gala\\kiosk_test.exe", "restart", 30).unwrap();
        assert_eq!(
            (c.program(), c.args(), c.watchdog_s),
            ("C:\\gala\\kiosk_test.exe", "restart", 30)
        );
        assert_eq!(Config::new("", "", 30), Err(ConfigError::NoProgram));
        assert_eq!(Config::new("a.exe", "", 4), Err(ConfigError::Watchdog));
        assert_eq!(Config::new("a.exe", "", 3601), Err(ConfigError::Watchdog));
        assert!(Config::new("a.exe", "", 0).is_ok());
        assert!(Config::new("a.exe", "", 5).is_ok());
        assert_eq!(Config::new("caf\u{e9}.exe", "", 30), Err(ConfigError::NotAscii));
        let long = [b'a'; MAX_PROGRAM + 1];
        let long = core::str::from_utf8(&long).unwrap();
        assert_eq!(Config::new(long, "", 30), Err(ConfigError::TooLong));
    }

    fn sz(s: &str) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        for u in s.encode_utf16().chain([0]) {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    #[test]
    fn the_registry_values_are_read_back() {
        let program = sz("C:\\gala\\kiosk_test.exe");
        let args = sz("watchdog");
        let c = Config::from_values(&program, Some(&args), Some(&6u32.to_le_bytes())).unwrap();
        assert_eq!(
            (c.program(), c.args(), c.watchdog_s),
            ("C:\\gala\\kiosk_test.exe", "watchdog", 6)
        );
        // No arguments, no watchdog time: none, and the default.
        let c = Config::from_values(&program, None, None).unwrap();
        assert_eq!((c.args(), c.watchdog_s), ("", WATCHDOG_DEFAULT_S));
        // Text after the NUL is not the value's.
        let mut more = sz("a.exe");
        more.extend_from_slice(&sz("junk"));
        assert_eq!(Config::from_values(&more, None, None).unwrap().program(), "a.exe");
        // A broken value is refused, not cut.
        assert_eq!(Config::from_values(&sz(""), None, None), Err(ConfigError::NoProgram));
        assert_eq!(Config::from_values(&program, None, Some(&[1, 0])), Err(ConfigError::Watchdog));
        assert_eq!(
            Config::from_values(&sz("\u{263a}.exe"), None, None),
            Err(ConfigError::NotAscii)
        );
    }
}
