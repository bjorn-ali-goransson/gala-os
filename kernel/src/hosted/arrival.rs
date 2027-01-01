//! Says when something comes from outside: a thread of the host's waits for
//! the serial lines (`serial`) and the network card (`wire`), and tells the
//! layer, as a device's interrupt does in the kernel: a line's bytes go into
//! its port's queue, a frame wakes the `net` thread. Edge triggered: once for what comes, whether or not it is read
//! yet.

use std::os::fd::RawFd;
use std::sync::Mutex;
use std::vec::Vec;

/// A descriptor, and who is told.
type Watched = (RawFd, fn());

static WATCHED: Mutex<Vec<Watched>> = Mutex::new(Vec::new());

/// `tell` is called each time something comes at `fd` (an open descriptor
/// for the rest of the run). Before `start`.
pub fn watch(fd: RawFd, tell: fn()) {
    WATCHED.lock().unwrap_or_else(|e| e.into_inner()).push((fd, tell));
}

/// Starts the thread, if there is anything to wait for. Not under `--sim`,
/// where only the simulation's clock wakes: the readers' own looks, every
/// millisecond, find what came.
pub fn start() {
    let watched = core::mem::take(&mut *WATCHED.lock().unwrap_or_else(|e| e.into_inner()));
    if watched.is_empty() || super::sim::on() {
        return;
    }
    // SAFETY: no preconditions.
    let all = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    for (n, (fd, _)) in watched.iter().enumerate() {
        let mut wanted =
            libc::epoll_event { events: (libc::EPOLLIN | libc::EPOLLET) as u32, u64: n as u64 };
        // SAFETY: reads `wanted`; a descriptor that is not one is refused.
        if unsafe { libc::epoll_ctl(all, libc::EPOLL_CTL_ADD, *fd, &mut wanted) } != 0 {
            let e = std::io::Error::last_os_error();
            crate::warn!(
                "gala-um: nothing says what comes at descriptor {fd} ({e}): looked at every millisecond"
            );
        }
    }
    let _host = super::HostCode::enter();
    let _ = std::thread::Builder::new().name("arrival".into()).spawn(move || {
        loop {
            let mut came = [libc::epoll_event { events: 0, u64: 0 }; 8];
            // SAFETY: fills at most `came`.
            let n = unsafe { libc::epoll_wait(all, came.as_mut_ptr(), came.len() as i32, -1) };
            if n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return;
            }
            for e in came.iter().take(n.max(0) as usize) {
                let n = e.u64 as usize;
                if let Some((_, tell)) = watched.get(n) {
                    super::nt_code(tell);
                }
            }
        }
    });
}
