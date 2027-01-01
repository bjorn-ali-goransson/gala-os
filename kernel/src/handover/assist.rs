//! Remote assistance across a kernel handover (ROADMAP RS B5, R9 "Next"
//! 2; ARCHITECTURE "Desktops across a handover"): the record's format for
//! what the kernel keeps of an assistance under way (`nt::desktop`'s
//! `Assist`: who helps, the helper's frame). Plain data, host-tested;
//! `carry` fills it and the next kernel makes the helper's frame and the
//! banner again from it. REQUIRED (a kernel that does not know it would
//! end the assistance without a word), written only when one is under
//! way.
//!
//! ```text
//! ASSIST an entry per assistance:
//!   session u32, the frame's width u32 and height u32, the frames shown
//!   so far u64, the helper's name (blob, ASCII)
//! ```
//!
//! The frame's pixels are not carried: they are the screen's, which the
//! next kernel draws whole into the new frame (the RDP server's next
//! SESSION_DAMAGE is the whole screen).

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::status::NtStatus;
use alloc::vec::Vec;

/// One assistance under way.
#[derive(Debug, PartialEq, Eq)]
pub struct Assist {
    pub session: u32,
    pub size: (u32, u32),
    pub flushes: u64,
    pub helper: Vec<u8>,
}

pub fn write(w: &mut Writer, all: &[Assist]) -> Result<(), AllocError> {
    for a in all {
        let e = w.begin_entry()?;
        w.u32(a.session)?;
        w.u32(a.size.0)?;
        w.u32(a.size.1)?;
        w.u64(a.flushes)?;
        w.blob(&a.helper)?;
        w.end_entry(e)?;
    }
    Ok(())
}

pub fn read(mut r: Reader<'_>) -> Result<Vec<Assist>, AllocError> {
    let mut all = Vec::new();
    while let Some(mut e) = r.entry() {
        let session = e.u32();
        let size = (e.u32(), e.u32());
        let flushes = e.u64();
        let mut helper = Vec::new();
        helper.try_extend_from_slice(e.blob())?;
        all.try_push(Assist { session, size, flushes, helper })?;
    }
    Ok(all)
}

/// Every session's assistance under way, the programs stopped (so the
/// RDP server asks nothing meanwhile), each logged.
pub fn collect() -> Result<Vec<Assist>, AllocError> {
    let desks = crate::nt::session::desks().map_err(|_| AllocError)?;
    let mut all = Vec::new();
    for desk in &desks {
        let Some((name, size, flushes)) = crate::nt::desktop::carry_assist(&desk.shell) else {
            continue;
        };
        crate::info!(
            "handover: carrying session {}'s remote assistance: {} sees and controls it ({}x{}, \
             {flushes} frame(s) shown; the helper's frame and the banner are made again)",
            desk.session,
            name.as_str(),
            size.0,
            size.1
        );
        let mut helper = Vec::new();
        helper.try_extend_from_slice(name.as_str().as_bytes())?;
        all.try_push(Assist { session: desk.session, size, flushes, helper })?;
    }
    Ok(all)
}

/// ASSIST, after the desktops are live again: each assistance goes on
/// (`desktop::resume_assist`), or ends with its reason logged (the RDP
/// server then finds it gone and closes its connection).
pub fn restore(r: Reader<'_>) -> Result<(), NtStatus> {
    for a in read(r).map_err(|_| NtStatus::NO_MEMORY)? {
        let helper = core::str::from_utf8(&a.helper).unwrap_or("?");
        let resumed = match crate::nt::session::desk(a.session) {
            Some(desk) => crate::nt::desktop::resume_assist(&desk.shell, helper, a.size, a.flushes),
            None => Err("its session is not in this kernel"),
        };
        match resumed {
            Ok(()) => crate::info!(
                "handover: session {}'s remote assistance resumed: {helper} sees and controls it \
                 ({}x{}, {} frame(s) shown before; the banner's End ends it)",
                a.session,
                a.size.0,
                a.size.1,
                a.flushes
            ),
            Err(why) => crate::nt::desktop::note_assist_lost(a.session, helper, why),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handover::record::{self, REQUIRED, tag};

    #[test]
    fn assistance_round_trip() {
        let all = alloc::vec![
            Assist { session: 1, size: (1280, 800), flushes: 57, helper: b"galatest".to_vec() },
            Assist { session: 3, size: (640, 480), flushes: 0, helper: alloc::vec![] },
        ];
        let mut w = record::Writer::new(1).unwrap();
        w.section(tag::ASSIST, 1, REQUIRED).unwrap();
        write(&mut w, &all).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::ASSIST).unwrap()).unwrap(), all);
    }

    #[test]
    fn an_entry_cut_short_reads_its_missing_fields_as_zero() {
        // An older writer's shorter entry (the growth rules): the fields
        // it has, zeros after.
        let mut w = record::Writer::new(1).unwrap();
        w.section(tag::ASSIST, 1, REQUIRED).unwrap();
        let e = w.begin_entry().unwrap();
        w.u32(1).unwrap();
        w.u32(1280).unwrap();
        w.end_entry(e).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        let back = read(rec.section(tag::ASSIST).unwrap()).unwrap();
        assert_eq!(
            back,
            [Assist { session: 1, size: (1280, 0), flushes: 0, helper: alloc::vec![] }]
        );
    }
}
