//! galavm's standard output, written by a thread of its own. The kernel's
//! log goes there, and the guest's processor stands still while galavm
//! does something with a piece of it: 5 us for a write to a file, ten
//! times that for one to a console window. So a piece is only put in a
//! row here, and the thread writes whatever the row has grown to.
//!
//! Everything galavm says on standard output goes through this (`Writer`,
//! `say`), which keeps it in order; `flush` waits until it is out, before
//! the program ends.

use std::io::Write;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

/// How much may wait: past this, whoever writes waits, as a pipe that
/// nobody reads makes it.
const LIMIT: usize = 1 << 20;

/// The row of bytes to write.
struct Row {
    waiting: Mutex<Waiting>,
    /// There are bytes to write.
    ready: Condvar,
    /// Bytes were written.
    written: Condvar,
}

struct Waiting {
    bytes: Vec<u8>,
    /// The thread is writing some that it took.
    writing: bool,
}

impl Row {
    const fn new() -> Row {
        let waiting = Waiting { bytes: Vec::new(), writing: false };
        Row { waiting: Mutex::new(waiting), ready: Condvar::new(), written: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, bytes: &[u8]) {
        let mut w = self.lock();
        while w.bytes.len() >= LIMIT {
            w = self.written.wait(w).unwrap_or_else(PoisonError::into_inner);
        }
        // Not asleep if there were some: it looks again before it sleeps.
        let asleep = w.bytes.is_empty() && !w.writing;
        w.bytes.extend_from_slice(bytes);
        drop(w);
        if asleep {
            self.ready.notify_one();
        }
    }

    /// Waits until all that was added is written.
    fn flush(&self) {
        let mut w = self.lock();
        while w.writing || !w.bytes.is_empty() {
            w = self.written.wait(w).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Writes what is added to `out`, for ever.
    fn serve(&self, out: &mut dyn Write) -> ! {
        let mut taken = Vec::new();
        loop {
            let mut w = self.lock();
            while w.bytes.is_empty() {
                w = self.ready.wait(w).unwrap_or_else(PoisonError::into_inner);
            }
            std::mem::swap(&mut taken, &mut w.bytes);
            w.writing = true;
            drop(w);
            // Nobody reads it any more: the machine runs on.
            let _ = out.write_all(&taken).and_then(|()| out.flush());
            taken.clear();
            self.lock().writing = false;
            self.written.notify_all();
        }
    }
}

/// The program's, and whether its thread runs (else nobody would write
/// what is added: `Writer` writes itself).
static ROW: Row = Row::new();
static SERVED: OnceLock<bool> = OnceLock::new();

/// Writes to standard output, in order with every other.
#[derive(Clone, Copy, Debug, Default)]
pub struct Writer;

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let serve = || -> () { ROW.serve(&mut std::io::stdout()) };
        let served = SERVED
            .get_or_init(|| std::thread::Builder::new().name("output".into()).spawn(serve).is_ok());
        if !served {
            return std::io::stdout().write(bytes);
        }
        ROW.add(bytes);
        Ok(bytes.len())
    }

    /// Nothing: what is added is written as soon as it can be, and nobody
    /// need wait for it (`flush` does).
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Says a line on standard output.
pub fn say(line: std::fmt::Arguments) {
    // One piece, so that it lands between two others.
    let _ = Writer.write_all(format!("{line}\n").as_bytes());
}

/// Waits until all that was said is written.
pub fn flush() {
    if SERVED.get() == Some(&true) {
        ROW.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Says when it is written to, then waits to be let go.
    struct Slow {
        at: Sender<Vec<u8>>,
        go: Receiver<()>,
    }

    impl Write for Slow {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.at.send(b.to_vec()).unwrap();
            self.go.recv().unwrap();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn what_comes_while_it_writes_goes_out_at_once_after_it() {
        let row = Arc::new(Row::new());
        let ((at, written), (go, wait)) = (channel(), channel());
        let served = row.clone();
        std::thread::spawn(move || served.serve(&mut Slow { at, go: wait }));
        row.add(b"one ");
        assert_eq!(written.recv().unwrap(), b"one ");
        // It stands in the write: these wait, and nobody waits for them.
        row.add(b"two ");
        row.add(b"three");
        go.send(()).unwrap();
        assert_eq!(written.recv().unwrap(), b"two three");
        // `flush` waits for a write that began.
        let (done, finished) = channel();
        let flushed = row.clone();
        std::thread::spawn(move || {
            flushed.flush();
            done.send(()).unwrap();
        });
        assert!(finished.recv_timeout(std::time::Duration::from_millis(30)).is_err());
        go.send(()).unwrap();
        finished.recv().unwrap();
        // With nothing waiting it returns at once.
        row.flush();
    }
}
