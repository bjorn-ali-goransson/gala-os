//! The page's packages asked for by the start menu (docs/GALA_WEB.md
//! "Packages"): the page names the packages its manifest offers on the
//! boot's command line (`packages=nginx`), the start menu lists a tile
//! for each (`nt::desktop::Package::Page`), and a click on one that is
//! not installed asks the page for it here: the kernel writes the
//! package's name into the web block's request words and bumps `want`;
//! the page takes it (`want_taken`), fetches the package, checks it
//! against its manifest and says where it is through the control
//! request WANT_ANSWER (`answer`: fetching, handing over, or failed and
//! why), which the tile draws (`desktop::package_progress`). A package
//! that arrives is installed as the page hands any over
//! (`bundle::install_package`), and then the tile's program starts, with
//! the tile's arguments, as a click on it would start it (`installed`).
//!
//! The kernel asks only for what the page offers, and the page fetches
//! only what its manifest lists, checked against the manifest's SHA-256
//! (wasm/js/package.mjs): neither side takes the other's word for a
//! name. A request the page does not take within TAKE_MS, or one it
//! stops saying anything of for WORD_MS, ends as a failure the tile
//! shows (`tick`, from the control thread's wait).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{block, js};
use crate::nt::desktop::{self, Program, pkg};

/// The packages the page offers (`packages=`), each once.
static OFFERED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The requests the page has not finished with.
static WANTS: std::sync::Mutex<Vec<Want>> = std::sync::Mutex::new(Vec::new());

/// The requests' numbers (the block's `want`), from 1.
static SERIAL: AtomicU32 = AtomicU32::new(0);

/// How long the page has to take a request, and to say anything of one
/// it took (its download reports itself as it goes).
const TAKE_MS: u64 = 10_000;
const WORD_MS: u64 = 120_000;

/// The answers' states (the block's `answer_state`; gala.mjs
/// `WANT_STATE`): fetching (`answer_value` the percent), checked and
/// being handed over, failed (`answer_value` a `pkg::PAGE_*` code).
pub const ANSWER_FETCHING: u32 = 1;
pub const ANSWER_HANDING_OVER: u32 = 2;
pub const ANSWER_FAILED: u32 = 3;

/// A request for a package, for the tile that asked.
struct Want {
    serial: u32,
    name: &'static str,
    session: u32,
    program: &'static Program,
    /// When it was asked, and when the page last said something of it.
    asked_ms: u64,
    word_ms: u64,
    /// The page took it (`want_taken` reached it).
    taken: bool,
    /// The last state the page reported (0: none yet).
    state: u32,
}

fn wants() -> std::sync::MutexGuard<'static, Vec<Want>> {
    WANTS.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms() -> u64 {
    (js::now_ns() / 1e6) as u64
}

/// A package's name as the page and the kernel spell it: 1 to 64
/// letters, digits, `.`, `_`, `-` (`bundle::install_package` holds a
/// package's to the same).
pub fn valid_name(name: &str) -> bool {
    (1..=block::WANT_NAME_MAX).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// `packages=`: the names the page's manifest offers, comma-separated;
/// logged (`web: the page offers packages: nginx`), a name that is not
/// one refused.
pub fn offer(names: &str) {
    let mut offered = OFFERED.lock().unwrap_or_else(|e| e.into_inner());
    for name in names.split(',').filter(|n| !n.is_empty()) {
        if !valid_name(name) {
            crate::warn!(
                "web: packages=: {name:?} is not a package's name (1 to 64 letters, digits, \
                 '.', '_', '-'); not offered"
            );
            continue;
        }
        if offered.iter().any(|n| n == name) || offered.try_reserve(1).is_err() {
            continue;
        }
        offered.push(String::from(name));
    }
    crate::info!("web: the page offers packages: {}", offered.join(", "));
}

/// Whether the page offers package `name` (`platform::package_offered`).
pub fn offered(name: &str) -> bool {
    OFFERED.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|n| n == name)
}

/// The start menu of `session` asks for package `name` for its tile of
/// `program` (`platform::package_ask`): the request written into the
/// block for the page. Logs who asked, or why it was not asked
/// (a ledger row too); Err a `pkg::PAGE_*` code.
pub fn ask(name: &'static str, session: u32, program: &'static Program) -> Result<(), i32> {
    let what = alloc::format!("web: package {name}");
    let refuse = |why: &str| {
        crate::error!("{what}: not asked for: {why}");
        crate::nt::ledger::record("web", "a package not asked for", 0);
        Err(pkg::PAGE_NOT_ASKED)
    };
    if !offered(name) {
        let offered = OFFERED.lock().unwrap_or_else(|e| e.into_inner()).join(", ");
        return refuse(&alloc::format!(
            "the page does not offer it (packages= names {})",
            if offered.is_empty() { "none" } else { &offered }
        ));
    }
    if super::bundle::installed(name) {
        return refuse("it was installed already, yet its tile's program is not on C:");
    }
    let b = &block::BLOCK;
    let mut wants = wants();
    if let Some(w) = wants.iter().find(|w| w.name == name) {
        crate::info!(
            "{what}: asked for again by the start menu (session {session}): request {} is out \
             already; its tile shows where it is",
            w.serial
        );
        return Ok(());
    }
    let last = b.want.load(Ordering::Acquire);
    if b.want_taken.load(Ordering::Acquire) != last {
        drop(wants);
        return refuse(&alloc::format!("the page has not taken request {last} yet"));
    }
    if wants.try_reserve(1).is_err() {
        drop(wants);
        return refuse("no memory to note the request");
    }
    let serial = SERIAL.fetch_add(1, Ordering::Relaxed).wrapping_add(1).max(1);
    let bytes = name.as_bytes();
    for (i, word) in b.want_name.iter().enumerate() {
        let mut four = [0u8; 4];
        for (j, c) in four.iter_mut().enumerate() {
            *c = bytes.get(i * 4 + j).copied().unwrap_or(0);
        }
        word.store(u32::from_le_bytes(four), Ordering::Relaxed);
    }
    b.want_name_len.store(bytes.len() as u32, Ordering::Relaxed);
    let now = now_ms();
    wants.push(Want {
        serial,
        name,
        session,
        program,
        asked_ms: now,
        word_ms: now,
        taken: false,
        state: 0,
    });
    drop(wants);
    b.want.store(serial, Ordering::Release);
    js::notify(&b.want);
    crate::info!(
        "{what}: asked for by the start menu (session {session}, its tile \"{}\"): request \
         {serial} to the page",
        program.name
    );
    Ok(())
}

/// The control request WANT_ANSWER: the page says where request
/// `answer_serial` is (`answer_state`, `answer_value`). Logged once per
/// state; a failure ends the request, its tile showing why.
pub fn answer() {
    let b = &block::BLOCK;
    let serial = b.answer_serial.load(Ordering::Acquire);
    let state = b.answer_state.load(Ordering::Relaxed);
    let value = b.answer_value.load(Ordering::Relaxed) as i32;
    let mut wants = wants();
    let Some(i) = wants.iter().position(|w| w.serial == serial) else {
        drop(wants);
        crate::info!(
            "web: package: the page's answer (state {state}, {value}) to request {serial}, \
             which is no longer out (installed, failed or timed out: the lines above say which)"
        );
        return;
    };
    let w = &mut wants[i];
    w.taken = true;
    w.word_ms = now_ms();
    let first = w.state != state;
    w.state = state;
    let (name, session, program) = (w.name, w.session, w.program);
    let progress = match state {
        ANSWER_FETCHING => {
            if first {
                crate::info!("web: package {name}: the page is fetching it (request {serial})");
            }
            pkg::Progress::Downloading(value.clamp(0, 100) as u8)
        }
        ANSWER_HANDING_OVER => {
            if first {
                crate::info!(
                    "web: package {name}: the page checked it against its manifest and hands it \
                     over (request {serial})"
                );
            }
            pkg::Progress::Installing
        }
        ANSWER_FAILED => {
            wants.remove(i);
            drop(wants);
            crate::error!(
                "web: package {name}: the page did not install it: {} (request {serial}, failure \
                 {value}; the page's line above says why)",
                pkg::page_failure(value).unwrap_or("a failure this kernel does not know")
            );
            crate::nt::ledger::record("web", "a package the page did not install", value as u64);
            desktop::package_progress(session, program, Some(pkg::Progress::Failed(value)));
            return;
        }
        other => {
            drop(wants);
            crate::warn!(
                "web: package {name}: the page answered request {serial} with state {other}, \
                 which is not one (1 fetching, 2 handing over, 3 failed)"
            );
            return;
        }
    };
    drop(wants);
    desktop::package_progress(session, program, Some(progress));
}

/// Whether a request is out (the control thread then wakes to `tick`).
pub fn pending() -> bool {
    !wants().is_empty()
}

/// The control thread's look at the requests out: one the page did not
/// take within TAKE_MS, or said nothing of for WORD_MS, fails (logged,
/// a ledger row; its tile shows that the page did not answer).
pub fn tick() {
    let b = &block::BLOCK;
    let taken = b.want_taken.load(Ordering::Acquire);
    let now = now_ms();
    let mut ended = Vec::new();
    {
        let mut wants = wants();
        for w in wants.iter_mut() {
            // The page takes requests in order: one at or before the last
            // it took is taken.
            if !w.taken && taken.wrapping_sub(w.serial) < u32::MAX / 2 {
                w.taken = true;
                w.word_ms = now;
            }
        }
        let late = |w: &Want| {
            if w.taken { now - w.word_ms >= WORD_MS } else { now - w.asked_ms >= TAKE_MS }
        };
        while let Some(i) = wants.iter().position(late) {
            let w = wants.remove(i);
            if ended.try_reserve(1).is_ok() {
                ended.push(w);
            }
        }
    }
    for w in ended {
        if w.taken {
            crate::error!(
                "web: package {}: the page said nothing of request {} for {} s; given up",
                w.name,
                w.serial,
                WORD_MS / 1000
            );
        } else {
            crate::error!(
                "web: package {}: the page did not take request {} within {} s (does it serve \
                 packages?); given up",
                w.name,
                w.serial,
                TAKE_MS / 1000
            );
        }
        crate::nt::ledger::record("web", "a package request unanswered", 0);
        let failed = pkg::Progress::Failed(pkg::PAGE_NO_ANSWER);
        desktop::package_progress(w.session, w.program, Some(failed));
    }
}

/// Package `name` was installed (`bundle::install`): each tile that
/// asked for it is drawn installed and its program started, as a click
/// on it would start it now (`nt::action::start_from_menu`: the tile's
/// arguments, its `desktop: start menu starts` line).
pub fn installed(name: &str) {
    let mut done = Vec::new();
    {
        let mut wants = wants();
        while let Some(i) = wants.iter().position(|w| w.name == name) {
            let w = wants.remove(i);
            if done.try_reserve(1).is_ok() {
                done.push(w);
            }
        }
    }
    for w in done {
        crate::info!(
            "web: package {name}: installed for the start menu's \"{}\" (request {}); it starts \
             now",
            w.program.name,
            w.serial
        );
        desktop::package_progress(w.session, w.program, None);
        crate::nt::action::start_from_menu(w.session, desktop::Launch::Program(w.program));
    }
}

/// Package `name` was handed over but not installed (`bundle::install`
/// said why): each tile that asked for it shows the failure.
pub fn not_installed(name: &str) {
    let mut failed = Vec::new();
    {
        let mut wants = wants();
        while let Some(i) = wants.iter().position(|w| w.name == name) {
            let w = wants.remove(i);
            if failed.try_reserve(1).is_ok() {
                failed.push(w);
            }
        }
    }
    for w in failed {
        let progress = pkg::Progress::Failed(pkg::PAGE_NOT_INSTALLED);
        desktop::package_progress(w.session, w.program, Some(progress));
    }
}
