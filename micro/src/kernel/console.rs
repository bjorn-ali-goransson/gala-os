//! The console's input: what the terminal sent and nobody has read yet.
//! The console is signaled while there is some, as on Windows; a read
//! without any waits for it. It hands out raw bytes: lines and echo are
//! the DLL's.

use super::*;

pub(super) struct Typed {
    bytes: [u8; 64],
    len: usize,
}

impl Typed {
    pub const NONE: Self = Typed { bytes: [0; 64], len: 0 };

    #[cfg(feature = "graphics")]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// `pointer::follow`.
    #[cfg(feature = "graphics")]
    pub fn follow(&mut self) -> Option<(u16, u16)> {
        crate::pointer::follow(&mut self.bytes, &mut self.len)
    }
}

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn has_input(&self) -> bool {
        self.typed.len > 0
    }

    /// Takes what was typed. Only when a program looks: keys typed by the
    /// clock (`script`) come no sooner.
    pub(super) fn poll_console(&mut self) {
        if self.typed.len == 0 {
            let n = self.platform.read(&mut self.typed.bytes);
            self.has_typed(n);
        }
    }

    /// `n` bytes more were read behind those there.
    pub(super) fn has_typed(&mut self, n: usize) {
        let from = self.typed.len;
        self.typed.len = (from + n).min(self.typed.bytes.len());
        self.watch_close(from);
        if from == 0
            && self.typed.len > 0
            && let Some(console) = self.objects.iter().position(|o| matches!(o.body, Body::Console))
        {
            self.signaled(console as u8);
        }
    }

    /// Reads what a person did meanwhile, if there is room for `most`
    /// bytes: whether there was any.
    #[cfg(feature = "graphics")]
    pub(super) fn read_ahead(&mut self, most: usize) -> bool {
        let room = &mut self.typed.bytes[self.typed.len..];
        let n = if room.len() < most { 0 } else { self.platform.read_ahead(room) };
        if n > 0 {
            self.has_typed(n);
        }
        n > 0
    }

    /// `w` ends when something is typed.
    pub(super) fn is_for_input(&self, w: &Wait) -> bool {
        let console = |&o: &u8| matches!(self.objects[usize::from(o)].body, Body::Console);
        !w.all && w.objects[..w.count].iter().any(console)
    }

    /// Some thread waits for the console.
    pub(super) fn console_awaited(&self) -> bool {
        self.threads.iter().flatten().filter_map(|t| t.wait.as_ref()).any(|w| self.is_for_input(w))
    }

    /// NtReadFile of the console: what there is, or the call is made again
    /// once something was typed.
    pub(super) fn read_console(
        &mut self,
        i: usize,
        object: u8,
        iosb: u64,
        buffer: u64,
        length: u32,
    ) -> Call<Answer> {
        self.poll_console();
        let n = self.typed.len.min(length as usize);
        if n == 0 && length > 0 {
            let mut objects = [0; MAX_WAIT];
            objects[0] = object;
            self.objects[usize::from(object)].refs += 1;
            if let Some(t) = &mut self.threads[i] {
                let late = STATUS_TIMEOUT;
                t.wait = Some(Wait {
                    objects,
                    count: 1,
                    all: false,
                    alertable: false,
                    late,
                    until: None,
                });
                t.again = true;
            }
            self.platform.awaited();
            return Ok(Answer::Nothing);
        }
        let bytes = self.typed.bytes;
        self.put(buffer, &bytes[..n])?;
        self.put(iosb, &0u64.to_le_bytes())?;
        self.put(iosb.wrapping_add(8), &(n as u64).to_le_bytes())?;
        self.typed.bytes.copy_within(n.., 0);
        self.typed.len -= n;
        Ok(Answer::Status(STATUS_SUCCESS))
    }
}
