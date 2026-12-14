//! Threads, waits and time for core subsystems that also run in gala-um
//! (today `net`): the kernel's scheduler and clock, or, on a host platform
//! (`host_std`: gala-um's `hosted`, the browser's `web`), the host's
//! threads and clocks (`crate::host`).
//!
//! The NT layer reaches the machine through its own seam, `nt::platform`;
//! core code does not go through it, so that a second personality can sit
//! on the same core (ARCHITECTURE "Plan: a second personality (Linux)",
//! seam 6). xtask's unit test `net_does_not_depend_on_nt` keeps `net/` off
//! `crate::nt`. Each function here is the one `nt::platform` forwards to on
//! the same platform, so the two seams agree on threads and time.

pub use crate::sched::{SpawnError, ThreadId, WakeReason};
/// Ticks per second (1000 on both platforms).
pub const TICK_HZ: u64 = crate::time::TICK_HZ;

#[cfg(metal)]
pub use crate::sched::{current, prepare_wait, sleep_ms, spawn, wait, wake};
#[cfg(metal)]
pub use crate::time::{monotonic_ns, system_time, ticks};

#[cfg(host_std)]
pub use crate::host::threads::{
    current, monotonic_ns, prepare_wait, system_time, ticks, wait, wake,
};

/// A kernel thread (no user mode) running `entry(arg)`.
#[cfg(host_std)]
pub fn spawn(name: &'static str, entry: fn(usize), arg: usize) -> Result<ThreadId, SpawnError> {
    crate::host::spawn_helper(name, entry, arg)
}

/// Blocks the current thread for at least `ms` milliseconds.
#[cfg(host_std)]
pub fn sleep_ms(ms: u64) {
    crate::host::sleep_ms(ms)
}
