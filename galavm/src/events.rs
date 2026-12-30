//! The guest's event stream (QEMU's debug console, port 0xe9; OBSERVABILITY
//! "Event stream") on its way to a file, and galavm's own lines in it: the
//! samples of `--samples`.
//!
//! The guest writes a line in pieces, so a line of galavm's waits until the
//! guest is between two of its own. And it carries the guest's time: each
//! event says when it was (`"t"`, nanoseconds on the kernel's clock), so the
//! first one to arrive says when that clock was 0.

use std::io::Write;
use std::time::{Duration, Instant};

pub struct Events {
    out: Box<dyn Write + Send>,
    /// The guest's line so far, up to where its time must have come (only
    /// until that is known).
    head: Vec<u8>,
    /// Whether the guest is between two lines.
    between: bool,
    /// When the guest's clock was 0.
    zero: Option<Instant>,
    /// Lines that wait: when they are of, and what follows the time.
    held: Vec<(Instant, String)>,
}

/// `{"t":<nanoseconds>,`: what a line's beginning says.
fn time_of(line: &[u8]) -> Option<Duration> {
    let digits = line.strip_prefix(b"{\"t\":")?;
    let end = digits.iter().position(|b| !b.is_ascii_digit())?;
    std::str::from_utf8(&digits[..end]).ok()?.parse().ok().map(Duration::from_nanos)
}

impl Events {
    pub fn new(out: Box<dyn Write + Send>) -> Events {
        Events { out, head: Vec::new(), between: true, zero: None, held: Vec::new() }
    }

    /// Bytes the guest wrote.
    pub fn guest(&mut self, data: &[u8]) {
        if self.zero.is_none() {
            let now = Instant::now();
            for &b in data {
                if self.between {
                    self.head.clear();
                }
                self.between = b == b'\n';
                if self.head.len() < 32 {
                    self.head.push(b);
                }
                if let Some(t) = time_of(&self.head) {
                    self.zero = now.checked_sub(t);
                    break;
                }
            }
        }
        let _ = self.out.write_all(data);
        self.between = data.last().map_or(self.between, |&b| b == b'\n');
        if self.between && self.zero.is_some() {
            self.release();
        }
    }

    /// A line of galavm's: an event at `at`, `fields` all but its time.
    pub fn add(&mut self, at: Instant, fields: String) {
        self.held.push((at, fields));
        if self.between && self.zero.is_some() {
            self.release();
        }
    }

    fn release(&mut self) {
        for (at, fields) in self.held.drain(..) {
            let t = self.zero.map_or(0, |zero| at.saturating_duration_since(zero).as_nanos());
            // One write: the file has no buffer, so that what the guest
            // said last is in it when galavm is killed.
            let _ = self.out.write_all(format!("{{\"t\":{t},{fields}}}\n").as_bytes());
        }
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        // A guest that never wrote an event has no clock to go by.
        if let (None, Some((first, _))) = (self.zero, self.held.first()) {
            self.zero = Some(*first);
        }
        if !self.between {
            let _ = self.out.write_all(b"\n");
        }
        self.release();
        let _ = self.out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn galavms_lines_go_between_the_guests_and_on_its_clock() {
        let out = Shared::default();
        let mut e = Events::new(Box::new(out.clone()));
        let start = Instant::now();
        // Before the guest's first event: held, as its clock is unknown.
        e.add(start, "\"n\":1".into());
        e.guest(b"{\"t\":500");
        e.guest(b"0000000,\"ev\":\"x\"");
        // The guest is in the middle of a line.
        e.add(Instant::now(), "\"n\":2".into());
        e.guest(b"}\n{\"t\":5000000001}\n");
        e.add(Instant::now(), "\"n\":3".into());
        drop(e);
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "{\"t\":5000000000,\"ev\":\"x\"}", "{text}");
        assert_eq!(lines[1], "{\"t\":5000000001}");
        let time = |line: &str| time_of(line.as_bytes()).unwrap().as_nanos() as i128;
        // The first was made just before the guest's 5 s, the others after.
        assert!((0..100_000_000).contains(&(5_000_000_000 - time(lines[2]))), "{text}");
        assert!((0..100_000_000).contains(&(time(lines[3]) - 5_000_000_000)), "{text}");
        assert!(lines[4].ends_with(",\"n\":3}") && time(lines[4]) >= time(lines[3]), "{text}");
        assert_eq!(lines.len(), 5);
    }

    #[test]
    fn a_guest_with_no_events() {
        let out = Shared::default();
        let mut e = Events::new(Box::new(out.clone()));
        e.guest(b"garbage without an end");
        e.add(Instant::now(), "\"n\":1".into());
        drop(e);
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text, "garbage without an end\n{\"t\":0,\"n\":1}\n");
    }
}
