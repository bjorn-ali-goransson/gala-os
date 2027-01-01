//! Console sessions across a kernel handover (ROADMAP R9 "Next" 2;
//! ARCHITECTURE "Console windows across a handover"): the record's format
//! for what the kernel keeps of each console window (`nt::conhost`). Plain
//! data, host-tested; `carry` fills it and gives it back to the next
//! kernel. REQUIRED, written only when a session is carried.
//!
//! ```text
//! CONSOLE_SESSIONS a header entry: the next session id (u32); then an
//!                  entry per session:
//!   id u32, pseudo u32, owner u64, origin u32, user (0, or 1, the SID
//!   padded to 68 bytes and the integrity level u32), the output not
//!   taken (blob), table of key records (Key, 20 bytes), host u64, the
//!   host's event id (0: none), the line being typed (wide), the finished
//!   lines (blob), input mode, Ctrl+C count, table of takers (pid u64,
//!   taken u32, handled u32), output mode, after CR, columns, rows,
//!   closed, its events' states (bits), table of member pids (u64)
//! ```

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::conhost::{Carried, Key};
use alloc::vec::Vec;

const KEY_STRIDE: u32 = 20;
const TAKER_STRIDE: u32 = 16;

/// The sessions and the next session id, objects named by ids.
#[derive(Debug, PartialEq, Eq)]
pub struct Consoles {
    pub next_id: u32,
    pub sessions: Vec<Carried<u32>>,
}

pub fn write(w: &mut Writer, c: &Consoles) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(c.next_id)?;
    w.end_entry(e)?;
    for s in &c.sessions {
        let e = w.begin_entry()?;
        w.u32(s.id)?;
        w.u32(u32::from(s.pseudo))?;
        w.u64(s.owner)?;
        w.u32(u32::from(s.origin))?;
        match &s.user {
            Some((sid, level)) => {
                w.u32(1)?;
                w.bytes(sid)?;
                w.u32(*level)?;
            }
            None => w.u32(0)?,
        }
        w.blob(&s.output)?;
        w.table(s.input.len() as u32, KEY_STRIDE)?;
        for k in &s.input {
            let (cols, rows) = k.size.unwrap_or((0, 0));
            w.u32(u32::from(k.down) | u32::from(k.size.is_some()) << 1)?;
            w.u32(u32::from(k.repeat) | u32::from(k.vk) << 16)?;
            w.u32(u32::from(k.scan) | u32::from(k.ch) << 16)?;
            w.u32(k.control)?;
            w.u32(u32::from(cols) | u32::from(rows) << 16)?;
        }
        w.u64(s.host)?;
        w.u32(s.event.unwrap_or(0))?;
        w.wide(&s.editing)?;
        w.blob(&s.ready)?;
        w.u32(s.mode)?;
        w.u32(s.ctrl_count)?;
        w.table(s.takers.len() as u32, TAKER_STRIDE)?;
        for &(pid, taken, handled) in &s.takers {
            w.u64(pid)?;
            w.u32(taken)?;
            w.u32(handled)?;
        }
        w.u32(s.output_mode)?;
        w.u32(u32::from(s.after_cr))?;
        w.u32(u32::from(s.size.0) | u32::from(s.size.1) << 16)?;
        w.u32(u32::from(s.closed))?;
        w.u32(s.signals)?;
        w.table(s.members.len() as u32, 8)?;
        for &pid in &s.members {
            w.u64(pid)?;
        }
        w.end_entry(e)?;
    }
    Ok(())
}

pub fn read(mut r: Reader<'_>) -> Result<Consoles, AllocError> {
    let next_id = r.entry().map_or(0, |mut h| h.u32());
    let mut sessions = Vec::new();
    while let Some(mut e) = r.entry() {
        let id = e.u32();
        let pseudo = e.u32() != 0;
        let owner = e.u64();
        let origin = e.u32() as u8;
        let user = if e.u32() != 0 {
            let sid = e.array::<68>();
            Some((sid, e.u32()))
        } else {
            None
        };
        let mut output = Vec::new();
        output.try_extend_from_slice(e.blob())?;
        let mut input = Vec::new();
        for mut k in e.table().iter() {
            let (flags, a, b, control, size) = (k.u32(), k.u32(), k.u32(), k.u32(), k.u32());
            input.try_push(Key {
                down: flags & 1 != 0,
                size: (flags & 2 != 0).then_some((size as u16, (size >> 16) as u16)),
                repeat: a as u16,
                vk: (a >> 16) as u16,
                scan: b as u16,
                ch: (b >> 16) as u16,
                control,
            })?;
        }
        let host = e.u64();
        let event = Some(e.u32()).filter(|&o| o != 0);
        let editing = e.wide().to_vec()?;
        let mut ready = Vec::new();
        ready.try_extend_from_slice(e.blob())?;
        let (mode, ctrl_count) = (e.u32(), e.u32());
        let mut takers = Vec::new();
        for mut t in e.table().iter() {
            takers.try_push((t.u64(), t.u32(), t.u32()))?;
        }
        let output_mode = e.u32();
        let after_cr = e.u32() != 0;
        let size = e.u32();
        let closed = e.u32() != 0;
        let signals = e.u32();
        let mut members = Vec::new();
        for mut m in e.table().iter() {
            members.try_push(m.u64())?;
        }
        sessions.try_push(Carried {
            id,
            pseudo,
            owner,
            origin,
            user,
            output,
            input,
            host,
            event,
            editing,
            ready,
            mode,
            ctrl_count,
            takers,
            output_mode,
            after_cr,
            size: (size as u16, (size >> 16) as u16),
            closed,
            signals,
            members,
        })?;
    }
    Ok(Consoles { next_id, sessions })
}

#[cfg(test)]
mod tests;
