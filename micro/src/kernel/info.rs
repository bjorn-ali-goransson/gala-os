//! The program's parameters, and the information classes that ask for more
//! than the basics.

use super::names::Text;
use super::*;

/// The environment, sorted by name as Windows keeps it.
const ENVIRONMENT: [&str; 5] = [
    "Path=C:\\",
    "SystemDrive=C:",
    "SystemRoot=C:\\Windows",
    "TEMP=C:\\Users\\Public",
    "TMP=C:\\Users\\Public",
];
/// The parameters' structure; the strings follow it.
const PARAMS_SIZE: u64 = 0x410;
/// The PEB's page, and one more for a long command line.
const PEB_SIZE: u64 = 2 * PAGE as u64;

/// Writes the strings one after the other.
struct Strings<'k, 'a> {
    space: &'k mut Space<'a>,
    at: u64,
}

impl Strings<'_, '_> {
    fn put(&mut self, s: &str) -> Result<(), &'static str> {
        for c in s.encode_utf16() {
            if self.at + 2 > PEB + PEB_SIZE {
                return Err("its command line is too long");
            }
            let written = self.space.write(self.at, &c.to_le_bytes());
            written.map_err(|_| "no memory for its parameters")?;
            self.at += 2;
        }
        Ok(())
    }

    /// A UNICODE_STRING at `field` of `parts`, with a terminator.
    fn string(&mut self, field: u64, parts: &[&str]) -> Result<(), &'static str> {
        let start = self.at;
        for p in parts {
            self.put(p)?;
        }
        let len = (self.at - start) as u16; // below PEB_SIZE
        self.put("\0")?;
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&(len + 2).to_le_bytes());
        b[8..].copy_from_slice(&start.to_le_bytes());
        self.space.write(PARAMS + field, &b).map_err(|_| "no memory for its parameters")
    }
}

impl<'a, P: Platform> Kernel<'a, P> {
    /// The PEB and the process parameters (public x64 offsets).
    pub(super) fn parameters(
        &mut self,
        image: &Image,
        [stdin, stdout]: [u64; 2],
    ) -> Result<(), &'static str> {
        const FULL: &str = "no memory for its process";
        self.space.allocate(PEB, PEB_SIZE, MEM_RESERVE | MEM_COMMIT, 4).map_err(|_| FULL)?;
        let current = self.current_directory().map_err(|_| FULL)?;
        let (subsystem, [major, minor]) = image.subsystem();
        let length = PARAMS_SIZE as u32;
        for (at, value) in [
            (PEB + 0xb8, 1u32),
            (PEB + 0x118, 10),
            (PEB + 0x120, BUILD),
            (PEB + 0x124, 2),
            (PEB + 0x128, subsystem),
            (PEB + 0x12c, major),
            (PEB + 0x130, minor),
            (PARAMS, length),
            (PARAMS + 4, length),
            (PARAMS + 8, 1),                        // normalized
            (PARAMS + 0x98, crate::COLUMNS as u32), // CountCharsX
            (PARAMS + 0x9c, crate::ROWS as u32),
        ] {
            self.space.write(at, &value.to_le_bytes()).map_err(|_| FULL)?;
        }
        let mut s = Strings { space: &mut self.space, at: PARAMS + PARAMS_SIZE };
        s.string(0x38, &["C:\\"])?;
        s.string(0x60, &["C:\\", self.name])?;
        let quote = if self.name.contains(' ') { "\"" } else { "" };
        let space = if self.args.is_empty() { "" } else { " " };
        s.string(0x70, &[quote, "C:\\", self.name, quote, space, self.args])?;
        let environment = s.at;
        for e in ENVIRONMENT {
            s.put(e)?;
            s.put("\0")?;
        }
        s.put("\0")?;
        let size = s.at - environment;
        for (at, value) in [
            (PEB + 0x10, image.base),
            (PEB + 0x20, PARAMS),
            (PARAMS + 0x20, stdin),
            (PARAMS + 0x28, stdout),
            (PARAMS + 0x30, stdout),
            (PARAMS + 0x48, current),
            (PARAMS + 0x80, environment),
            (PARAMS + 0x3f0, size),
        ] {
            self.space.write(at, &value.to_le_bytes()).map_err(|_| FULL)?;
        }
        Ok(())
    }

    /// The program's file as Windows names it.
    pub(super) fn program_path(&self, text: &mut Text) -> Call<()> {
        text.push_ascii(file::VOLUME)?;
        text.push_ascii(b"\\")?;
        self.name.encode_utf16().try_for_each(|c| text.push(c))
    }

    /// NtSetInformationThread(thread, class, in, length).
    pub(super) fn set_thread(
        &mut self,
        i: usize,
        handle: u64,
        class: u32,
        at: u64,
        len: u32,
    ) -> Call<()> {
        let (_, slot) = self.thread(i, handle)?;
        let need = match class {
            2 | 3 => 4,
            4 => 8,
            17 => 0,
            _ => {
                return self.no_class(0x0d, class, "a thread information class to set");
            }
        };
        if len != need {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        match class {
            // ThreadPriority; the process may not ask for real time.
            2 => {
                let p = i32::from_le_bytes(self.get(at)?);
                match p {
                    1..=15 => self.priorities(slot, |t| t.priority = p as u8),
                    16..=31 => return Err(STATUS_PRIVILEGE_NOT_HELD),
                    _ => return Err(STATUS_INVALID_PARAMETER),
                }
            }
            // ThreadBasePriority: over the process's 8.
            3 => {
                let p = i32::from_le_bytes(self.get(at)?);
                if !matches!(p, -2..=2 | -15 | 15) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                self.priorities(slot, |t| {
                    t.increment = p as i8;
                    t.priority = t.priority.max((8 + p).clamp(1, 15) as u8);
                });
            }
            // ThreadAffinityMask: there is one processor.
            4 if self.get_u64(at)? != 1 => return Err(STATUS_INVALID_PARAMETER),
            _ => {} // ThreadHideFromDebugger: there is none
        }
        Ok(())
    }

    /// Priorities are kept but give no thread more turns than another.
    fn priorities(&mut self, slot: Option<usize>, set: impl Fn(&mut Thread)) {
        const SAID: u32 = 0x0d00;
        if !self.reported.contains(&SAID) {
            self.unknown(SAID, "thread priorities do not change the threads' turns");
        }
        if let Some(t) = slot.and_then(|i| self.threads[i].as_mut()) {
            set(t);
        }
    }

    pub(super) fn thread_info(&mut self, object: u8, class: u32, to: [u64; 3]) -> Call<()> {
        let Body::Thread { exit, life, .. } = self.objects[usize::from(object)].body else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let [out, room, returned] = to;
        let room = room as u32;
        let flag = |v: bool| u32::from(v).to_le_bytes();
        match class {
            // ThreadTimes: what ran is all its own, the kernel's share is
            // not told apart.
            1 => {
                let ended = if exit.is_some() { EPOCH + u64::from(life.ended) } else { 0 };
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&(EPOCH + u64::from(life.created)).to_le_bytes());
                b[8..16].copy_from_slice(&ended.to_le_bytes());
                b[24..].copy_from_slice(&u64::from(life.ran).to_le_bytes());
                self.answer(out, room, returned, &b)
            }
            9 => self.answer(out, room, returned, &u64::from(life.start).to_le_bytes()),
            12 => {
                let last = self.threads.iter().flatten().count() == 1;
                self.answer(out, room, returned, &flag(last))
            }
            20 => self.answer(out, room, returned, &flag(exit.is_some())),
            _ => self.no_class(0x25, class, "a thread information class"),
        }
    }

    pub(super) fn process_info(&mut self, class: u32, to: [u64; 3]) -> Call<()> {
        let [out, room, returned] = to;
        match class {
            // No debugger; not a 32-bit process; session 0.
            7 | 26 => self.answer(out, room as u32, returned, &[0; 8]),
            24 => self.answer(out, room as u32, returned, &[0; 4]),
            // ProcessImageFileName.
            27 => {
                let mut text = Text::EMPTY;
                self.program_path(&mut text)?;
                let length = 18 + 2 * text.units().len() as u32;
                self.put_if(returned, &length.to_le_bytes())?;
                self.string(out, room, &text)
            }
            // ProcessMitigationPolicy: the buffer names the policy, and its
            // flags come back after it. No program here has given up
            // anything.
            52 => {
                let policy: [u8; 4] = self.get(out)?;
                let info = u64::from(u32::from_le_bytes(policy));
                self.answer(out, room as u32, returned, &info.to_le_bytes())
            }
            _ => self.no_class(0x19, class, "a process information class"),
        }
    }

    pub(super) fn system_info(&mut self, class: u32, to: [u64; 3]) -> Call<()> {
        let [out, room, returned] = to;
        let room = room as u32;
        match class {
            // SYSTEM_PERFORMANCE_INFORMATION: the memory's counts, in pages.
            2 => {
                let frames = self.space.frames();
                let free = self.space.free_frames();
                let mut b = [0u8; 0x158];
                for (at, v) in
                    [(0x2c, free), (0x30, frames - free), (0x34, frames), (0x38, self.space.peak)]
                {
                    b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
                }
                self.answer(out, room, returned, &b)
            }
            // SYSTEM_TIMEOFDAY_INFORMATION: UTC.
            3 => {
                let mut b = [0u8; 48];
                b[..8].copy_from_slice(&EPOCH.to_le_bytes());
                b[8..16].copy_from_slice(&(EPOCH + self.space.now).to_le_bytes());
                self.answer(out, room, returned, &b)
            }
            // SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION: a system call,
            // not the processor's counter. The caller gives the version.
            124 => {
                self.put_if(returned, &12u32.to_le_bytes())?;
                if room < 12 {
                    return Err(STATUS_INFO_LENGTH_MISMATCH);
                }
                if u32::from_le_bytes(self.get(out)?) != 1 {
                    return Err(STATUS_NOT_SUPPORTED);
                }
                self.put(out, &[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0])
            }
            _ => self.no_class(0x36, class, "a system information class"),
        }
    }
}
