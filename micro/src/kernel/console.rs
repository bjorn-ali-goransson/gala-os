//! The console's input: what the terminal sent and nobody has read yet.
//! The console is signaled while there is some, as on Windows; a read
//! without any waits for it. It hands out raw bytes: lines and echo are
//! the DLL's.

use super::*;

#[derive(Default)]
pub(super) struct Typed {
    bytes: [u8; 32],
    len: usize,
}

impl<P: Platform> Kernel<'_, P> {
    pub(super) fn has_input(&self) -> bool {
        self.typed.len > 0
    }

    /// Takes what was typed. True: some thread may go on.
    pub(super) fn poll_console(&mut self) {
        if self.typed.len == 0 {
            let n = self.platform.read(&mut self.typed.bytes);
            self.typed.len = n.min(self.typed.bytes.len());
            if self.typed.len > 0
                && let Some(console) =
                    self.objects.iter().position(|o| matches!(o.body, Body::Console))
            {
                self.signaled(console as u8);
            }
        }
    }

    /// Some thread waits for the console.
    pub(super) fn console_awaited(&self) -> bool {
        self.threads.iter().flatten().filter_map(|t| t.wait.as_ref()).any(|w| {
            let console = |&o: &u8| matches!(self.objects[usize::from(o)].body, Body::Console);
            w.objects[..w.count].iter().any(console)
        })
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
        let n = self.typed.len.min(length as usize);
        if n == 0 && length > 0 {
            let mut objects = [0; MAX_WAIT];
            objects[0] = object;
            self.objects[usize::from(object)].refs += 1;
            if let Some(t) = &mut self.threads[i] {
                let late = STATUS_TIMEOUT;
                t.wait = Some(Wait { objects, count: 1, all: false, late, until: None });
                t.again = true;
            }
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
