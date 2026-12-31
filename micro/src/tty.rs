//! The console as a terminal: termios(3)'s line discipline between the
//! board's bytes and a program. No system calls here: either personality
//! can read lines (or keys, in raw mode) through it.

use lx_abi::termios::*;

const QUEUE: usize = 256;
/// Marks on a queued byte: it ends a line; it is an end of file, no byte.
const END: u16 = 0x100;
const EOF: u16 = 0x200;

pub struct Tty {
    pub termios: Termios,
    pub size: Winsize,
    queue: [u16; QUEUE],
    len: usize,
    /// When the last byte came (VTIME).
    last: u64,
    /// The next byte is data (^V).
    literal: bool,
}

/// What a typed byte meant beyond itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// A signal for the foreground programs (its Linux number).
    Signal(u32),
    /// ^S or ^Q, which nothing here obeys.
    FlowControl,
    /// No room: the byte is lost.
    Full,
}

/// What a read finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Got(usize),
    /// Nothing yet: ask again when more comes, or at that time.
    Wait(Option<u64>),
}

impl Default for Tty {
    fn default() -> Self {
        Self::new()
    }
}

impl Tty {
    pub const fn new() -> Self {
        Tty {
            termios: Termios::fresh_pty(),
            size: Winsize {
                row: crate::ROWS as u16,
                col: crate::COLUMNS as u16,
                xpixel: 0,
                ypixel: 0,
            },
            queue: [0; QUEUE],
            len: 0,
            last: 0,
            literal: false,
        }
    }

    fn has(&self, lflag: u32) -> bool {
        self.termios.lflag & lflag != 0
    }

    /// The control character `which` is set and is `byte`.
    fn is(&self, which: usize, byte: u8) -> bool {
        byte != 0 && self.termios.cc[which] == byte
    }

    // --- From the program ----------------------------------------------

    /// What the program writes, as the screen gets it.
    pub fn output(&self, mut data: &[u8], out: &mut dyn FnMut(&[u8])) {
        if self.termios.oflag & (OPOST | ONLCR) == OPOST | ONLCR {
            while let Some(i) = data.iter().position(|&b| b == b'\n') {
                out(&data[..i]);
                out(b"\r\n");
                data = &data[i + 1..];
            }
        }
        out(data);
    }

    // --- From the keyboard ---------------------------------------------

    /// How many more bytes `input` wants now.
    pub fn room(&self) -> usize {
        // One even when it is full: a line can still end, and ^C be heard.
        (QUEUE - 1).saturating_sub(self.len).max(1)
    }

    /// A byte was typed at `now`; `out` gets its echo.
    pub fn input(&mut self, byte: u8, now: u64, out: &mut dyn FnMut(&[u8])) -> Event {
        let iflag = self.termios.iflag;
        let mut byte = if iflag & ISTRIP != 0 { byte & 0x7f } else { byte };
        if core::mem::take(&mut self.literal) {
            return self.queue_byte(byte.into(), now, out);
        }
        if self.has(IEXTEN) && self.has(ICANON) && self.is(VLNEXT, byte) {
            self.literal = true;
            return Event::None;
        }
        match byte {
            b'\r' if iflag & IGNCR != 0 => return Event::None,
            b'\r' if iflag & ICRNL != 0 => byte = b'\n',
            b'\n' if iflag & INLCR != 0 => byte = b'\r',
            _ => {}
        }
        if iflag & IXON != 0 && (self.is(VSTOP, byte) || self.is(VSTART, byte)) {
            return Event::FlowControl;
        }
        if self.has(ISIG) {
            let signals = [(VINTR, 2), (VQUIT, 3), (VSUSP, 20)];
            if let Some((_, signal)) = signals.into_iter().find(|&(cc, _)| self.is(cc, byte)) {
                if !self.has(NOFLSH) {
                    self.flush();
                }
                self.echo(byte, out);
                return Event::Signal(signal);
            }
        }
        if !self.has(ICANON) {
            return self.queue_byte(byte.into(), now, out);
        }
        if self.is(VERASE, byte) {
            self.erase(out);
        } else if self.is(VKILL, byte) {
            while self.erase(out) {}
        } else if self.has(IEXTEN) && self.is(VWERASE, byte) {
            while self.edited().last() == Some(&b' '.into()) && self.erase(out) {}
            while self.edited().last().is_some_and(|&b| b != b' '.into()) && self.erase(out) {}
        } else if self.is(VEOF, byte) {
            return self.queue_byte(END | EOF, now, out);
        } else if byte == b'\n' || self.is(VEOL, byte) || self.is(VEOL2, byte) {
            return self.queue_byte(END | u16::from(byte), now, out);
        } else {
            return self.queue_byte(byte.into(), now, out);
        }
        Event::None
    }

    fn queue_byte(&mut self, entry: u16, now: u64, out: &mut dyn FnMut(&[u8])) -> Event {
        // The last place is a line end's.
        if self.len >= if entry & END != 0 { QUEUE } else { QUEUE - 1 } {
            return Event::Full;
        }
        self.queue[self.len] = entry;
        self.len += 1;
        self.last = now;
        if entry & EOF == 0 {
            self.echo(entry as u8, out);
        }
        Event::None
    }

    fn echo(&self, byte: u8, out: &mut dyn FnMut(&[u8])) {
        if byte == b'\n' && (self.has(ECHO) || self.has(ICANON) && self.has(ECHONL)) {
            self.output(b"\n", out);
        } else if byte != b'\n' && self.has(ECHO) {
            if self.has(ECHOCTL) && is_control(byte) && byte != b'\t' {
                out(&[b'^', byte ^ 0x40]);
            } else {
                out(&[byte]);
            }
        }
    }

    /// The line being typed: what follows the last line end.
    fn edited(&self) -> &[u16] {
        let queue = &self.queue[..self.len];
        &queue[queue.iter().rposition(|b| b & END != 0).map_or(0, |i| i + 1)..]
    }

    /// Takes the last character of the line back; false: there was none.
    fn erase(&mut self, out: &mut dyn FnMut(&[u8])) -> bool {
        while let Some(&b) = self.edited().last() {
            self.len -= 1;
            let b = b as u8;
            if self.termios.iflag & IUTF8 != 0 && b & 0xc0 == 0x80 {
                continue; // a character's later byte
            }
            if self.has(ECHO) && self.has(ECHOE) {
                let wide = self.has(ECHOCTL) && is_control(b);
                out(if wide { b"\x08 \x08\x08 \x08" } else { b"\x08 \x08" });
            }
            return true;
        }
        false
    }

    pub fn flush(&mut self) {
        self.len = 0;
    }

    // --- To the program ------------------------------------------------

    fn line_end(&self) -> Option<usize> {
        self.queue[..self.len].iter().position(|b| b & END != 0)
    }

    /// Bytes a read would find (FIONREAD).
    pub fn available(&self) -> usize {
        let edited = if self.has(ICANON) { self.edited().len() } else { 0 };
        self.queue[..self.len - edited].iter().filter(|&b| b & EOF == 0).count()
    }

    /// A read would not wait (poll).
    pub fn is_ready(&self) -> bool {
        if self.has(ICANON) { self.line_end().is_some() } else { self.len > 0 }
    }

    /// A program reads, and has waited since `since`.
    pub fn read(&mut self, buf: &mut [u8], now: u64, since: u64) -> Input {
        if buf.is_empty() {
            return Input::Got(0);
        }
        let mut n = self.len.min(buf.len());
        let mut taken = n;
        if self.has(ICANON) {
            let Some(end) = self.line_end() else { return Input::Wait(None) };
            let eof = self.queue[end] & EOF != 0;
            n = buf.len().min(if eof { end } else { end + 1 });
            taken = if eof && n == end { end + 1 } else { n };
        } else {
            let [min, time] = [VMIN, VTIME].map(|i| self.termios.cc[i]);
            // VTIME is in tenths of a second.
            let after = |t: u64| Some(t + u64::from(time) * 1_000_000);
            if n < usize::from(min).min(buf.len()) || n == 0 {
                let until = match (min, time) {
                    (0, 0) => return Input::Got(0),
                    (0, _) => after(since),
                    (_, 0) => None,
                    _ => after(self.last).filter(|_| n > 0),
                };
                if until.is_none_or(|t| t > now) {
                    return Input::Wait(until);
                }
            }
        }
        for (to, from) in buf[..n].iter_mut().zip(&self.queue) {
            *to = *from as u8;
        }
        self.queue.copy_within(taken..self.len, 0);
        self.len -= taken;
        Input::Got(n)
    }
}

fn is_control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Types `keys`: what the screen got, and the last event.
    fn type_into(t: &mut Tty, keys: &[u8], screen: &mut [u8; 64]) -> (usize, Event) {
        let mut n = 0;
        let mut event = Event::None;
        for &k in keys {
            event = t.input(k, 5, &mut |b| {
                screen[n..n + b.len()].copy_from_slice(b);
                n += b.len();
            });
        }
        (n, event)
    }

    #[test]
    fn a_line_is_edited_and_read_whole() {
        let mut t = Tty::new();
        let mut s = [0; 64];
        let mut buf = [0; 8];
        let (n, _) = type_into(&mut t, b"ax\x7fb c d\x17e", &mut s);
        assert_eq!(&s[..n], b"ax\x08 \x08b c d\x08 \x08e");
        assert_eq!((t.read(&mut buf, 9, 0), t.is_ready()), (Input::Wait(None), false));
        let (n, _) = type_into(&mut t, b"\r2\x04", &mut s);
        assert_eq!(&s[..n], b"\r\n2");
        assert_eq!(t.available(), 8);
        assert_eq!(t.read(&mut buf[..3], 9, 0), Input::Got(3));
        assert_eq!(&buf[..3], b"ab ");
        assert_eq!(t.read(&mut buf, 9, 0), Input::Got(4));
        assert_eq!(&buf[..4], b"c e\n");
        assert_eq!(t.read(&mut buf, 9, 0), Input::Got(1));
        assert_eq!(t.read(&mut buf, 9, 0), Input::Wait(None));
        type_into(&mut t, b"\x04", &mut s);
        assert_eq!(t.read(&mut buf, 9, 0), Input::Got(0)); // end of file
        let (n, event) = type_into(&mut t, b"zz\x03", &mut s);
        assert_eq!((&s[..n], event), (&b"zz^C"[..], Event::Signal(2)));
        type_into(&mut t, b"\n", &mut s);
        assert_eq!(t.read(&mut buf, 9, 0), Input::Got(1)); // ^C dropped the line
    }

    #[test]
    fn raw_reads_follow_min_and_time() {
        let mut t = Tty::new();
        let mut s = [0; 64];
        let mut buf = [0; 8];
        t.termios.make_raw();
        assert_eq!(type_into(&mut t, b"\x03\r", &mut s), (0, Event::None));
        assert_eq!(t.read(&mut buf, 9, 0), Input::Got(2));
        assert_eq!(&buf[..2], b"\x03\r");
        assert_eq!(t.read(&mut buf, 9, 0), Input::Wait(None));
        t.termios.cc[VMIN] = 3;
        t.termios.cc[VTIME] = 2;
        type_into(&mut t, b"q", &mut s);
        assert_eq!(t.read(&mut buf, 9, 0), Input::Wait(Some(2_000_005)));
        assert_eq!(t.read(&mut buf, 2_000_005, 0), Input::Got(1));
        t.termios.cc[VMIN] = 0;
        assert_eq!(t.read(&mut buf, 10, 7), Input::Wait(Some(2_000_007)));
        assert_eq!(t.read(&mut buf, 2_000_007, 7), Input::Got(0));
    }

    /// A line longer than the queue is cut, and still ends.
    #[test]
    fn an_endless_line_does_not_block_the_terminal() {
        let mut t = Tty::new();
        t.termios.lflag &= !ECHO;
        for _ in 0..1000 {
            assert!(t.room() > 0);
            t.input(b'x', 0, &mut |_| {});
        }
        t.input(b'\n', 0, &mut |_| {});
        assert_eq!(t.read(&mut [0; 512], 0, 0), Input::Got(QUEUE));
    }
}
