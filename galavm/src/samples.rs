//! The sampling profiler from outside the guest (`--samples <per second>`):
//! the processor is stopped that often, wherever it is, and where it was
//! goes into the event stream as the kernel's own `sample` events do
//! (OBSERVABILITY "Event stream"), so `cargo xtask profile` reads both.
//!
//! The kernel's sampler has another processor send an NMI to see into code
//! that runs with interrupts off, and writes its events itself. A machine
//! of one processor has no other, and the writing is work of the guest's
//! too. From here a sample lands anywhere, and what it costs the guest is
//! being stopped (about 10 us).
//!
//! What this knows of the kernel, beyond x86-64: its code keeps frame
//! pointers (`arch::backtrace`), and the block a processor's kernel GS base
//! points to holds the running thread's id (`arch::percpu`, which has the
//! other half of `CLIENT`).

use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::boot::translate;
use crate::memory::Ram;

/// Where the per-processor block holds the client id of its thread.
const CLIENT: u64 = 56;
/// Return addresses of a sample, as many as the kernel's own have.
const FRAMES: usize = 16;
/// Where the kernel's half of the address space begins.
const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;

/// A stopped processor.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stopped {
    pub user: bool,
    pub rip: u64,
    pub rbp: u64,
    pub cr3: u64,
    /// IA32_GS_BASE and IA32_KERNEL_GS_BASE. `swapgs` exchanges them, so
    /// the kernel's may be in either.
    pub gs: [u64; 2],
}

/// The 8 bytes at a virtual address.
fn peek(ram: &mut Ram, cr3: u64, va: u64) -> Option<u64> {
    let (at, _, _) = translate(ram, cr3, va)?;
    ram.read_u64(at)
}

/// The `sample` event of processor `cpu`, all but its time.
pub fn event(ram: &mut Ram, cpu: u32, s: &Stopped) -> String {
    let block = s.gs.into_iter().find(|&gs| gs >= KERNEL_HALF);
    let by = block.and_then(|b| peek(ram, s.cr3, b + CLIENT)).unwrap_or(0);
    let mode = if s.user { "user" } else { "kernel" };
    let mut line = format!(
        "\"cpu\":{cpu},\"by\":{by},\"ev\":\"sample\",\"mode\":\"{mode}\",\"rip\":{}",
        s.rip
    );
    if !s.user {
        line.push_str(",\"stack\":[");
        let mut frame = s.rbp;
        for i in 0..FRAMES {
            // A frame: the caller's frame pointer, then the return address.
            // The kernel's end where the user's begin; one that does not
            // lead up the stack is no frame (assembly's own use of rbp).
            if frame < KERNEL_HALF || !frame.is_multiple_of(8) {
                break;
            }
            let (Some(next), Some(ret)) =
                (peek(ram, s.cr3, frame), peek(ram, s.cr3, frame.wrapping_add(8)))
            else {
                break;
            };
            if ret < KERNEL_HALF {
                break;
            }
            let _ = write!(line, "{}{ret}", if i == 0 { "" } else { "," });
            if next <= frame {
                break;
            }
            frame = next;
        }
        line.push(']');
    }
    line
}

/// Stops the processors `hz` times a second through `kick`, from a thread
/// of its own, until dropped.
pub struct Ticker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    pub fn start(hz: u32, kick: impl Fn() + Send + 'static) -> Ticker {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let period = Duration::from_secs(1) / hz.max(1);
        let tick = move || {
            let mut next = Instant::now() + period;
            while !stopped.load(Ordering::Relaxed) {
                // A sleep ends up to a millisecond late: the last stretch
                // is spun through, so that the samples keep their distance.
                let left = next.saturating_duration_since(Instant::now());
                if left > Duration::from_millis(2) {
                    std::thread::sleep(left - Duration::from_millis(2));
                } else if left.is_zero() {
                    kick();
                    // Not made up for when late: that would be two samples
                    // of one place.
                    next = (next + period).max(Instant::now());
                } else {
                    std::hint::spin_loop();
                }
            }
        };
        let thread = std::thread::Builder::new().name("samples".into()).spawn(tick).ok();
        Ticker { stop, thread }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    /// Tables that map the first 2 MiB of the kernel's half onto the first
    /// of memory.
    fn machine() -> (Ram, u64) {
        let mut ram = Ram::zeroed(4 << 20);
        for (at, entry) in [(0x1000 + 256 * 8, 0x2003), (0x2000, 0x3003), (0x3000, 0x83)] {
            ram.write_u64(at, entry).unwrap();
        }
        (ram, 0x1000)
    }

    #[test]
    fn a_sample_in_the_kernel_names_its_thread_and_callers() {
        let (mut ram, cr3) = machine();
        let at = |physical: u64| KERNEL_HALF + physical;
        ram.write_u64(0x8000 + CLIENT, 1234).unwrap();
        // Two frames, then the user's rbp.
        for (at, value) in [
            (0x9000, at(0x9100)),
            (0x9008, 0xffff_ffff_8000_1111),
            (0x9100, 0x7ff0_0000),
            (0x9108, 0xffff_ffff_8000_2222),
        ] {
            ram.write_u64(at, value).unwrap();
        }
        let mut s = Stopped {
            user: false,
            rip: 0xffff_ffff_8000_0123,
            rbp: at(0x9000),
            cr3,
            gs: [at(0x8000), 0x7ffe_0000],
        };
        assert_eq!(
            event(&mut ram, 0, &s),
            "\"cpu\":0,\"by\":1234,\"ev\":\"sample\",\"mode\":\"kernel\",\"rip\":18446744071562068259,\
             \"stack\":[18446744071562072337,18446744071562076706]"
        );
        // Entered from the user, before the exchange of the GS bases; rbp
        // is still the user's.
        s.gs.swap(0, 1);
        s.rbp = 0x7ff0_0000;
        assert!(event(&mut ram, 3, &s).starts_with("\"cpu\":3,\"by\":1234,"));
        assert!(event(&mut ram, 3, &s).ends_with(",\"stack\":[]"));
        // A chain that goes nowhere, and one that leaves what is mapped.
        s.rbp = at(0x9200);
        ram.write_u64(0x9200, at(0x9200)).unwrap();
        ram.write_u64(0x9208, 0xffff_ffff_8000_3333).unwrap();
        assert!(event(&mut ram, 0, &s).ends_with(",\"stack\":[18446744071562081075]"));
        s.rbp = at(8 << 20);
        assert!(event(&mut ram, 0, &s).ends_with(",\"stack\":[]"));
    }

    #[test]
    fn a_sample_in_a_program() {
        let (mut ram, cr3) = machine();
        ram.write_u64(0x8000 + CLIENT, 8).unwrap();
        let gs = [0x7ffe_0000, KERNEL_HALF + 0x8000];
        let s = Stopped { user: true, rip: 0x7ff6_0000_1000, rbp: 1, cr3, gs };
        assert_eq!(
            event(&mut ram, 1, &s),
            "\"cpu\":1,\"by\":8,\"ev\":\"sample\",\"mode\":\"user\",\"rip\":140694538686464"
        );
    }

    #[test]
    fn the_ticker_keeps_its_rate() {
        let ticks = Arc::new(AtomicU32::new(0));
        let count = ticks.clone();
        let ticker = Ticker::start(500, move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        std::thread::sleep(Duration::from_millis(200));
        drop(ticker);
        let n = ticks.load(Ordering::Relaxed);
        // 100 in 200 ms; a busy host may stop either thread for a while.
        assert!((20..=400).contains(&n), "{n}");
    }
}
