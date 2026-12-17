//! Programs' sound streams (ROADMAP SND, ARCHITECTURE "Sound"): the
//! handle GalaSound's OPEN gives (`ObjectBody::SoundStream`), which owns
//! one of the device's streams until its last handle closes, and the
//! event a stream's program waits on, set each time the device finishes
//! a period of it (`moved`, from the `sound` thread).
//!
//! The device's side is `crate::sound`; GalaSound itself is
//! `syscalls::sound_calls`.

use super::object::ObjectRef;
use crate::sound::driver::MAX_STREAMS;
use crate::sync::IrqMutex;

/// An open stream: the device stream it owns, its direction, who opened
/// it. Dropped with the last handle: the device's stream is stopped and
/// released.
pub struct File {
    pub id: u32,
    pub input: bool,
    pub pid: u64,
}

impl Drop for File {
    fn drop(&mut self) {
        // The event goes outside the table's lock.
        let entry = EVENTS.lock().get_mut(self.id as usize).and_then(Option::take);
        drop(entry);
        if let Err(e) = crate::sound::close(self.id) {
            warn!("sound: stream {} of pid {}: closed with an error ({e:?})", self.id, self.pid);
        }
    }
}

/// Each device stream's program event (None: the program gave none).
static EVENTS: IrqMutex<[Option<ObjectRef>; MAX_STREAMS]> =
    IrqMutex::named("sound.events", [const { None }; MAX_STREAMS]);

/// Records the event stream `id`'s program waits on.
pub fn set_event(id: u32, event: Option<ObjectRef>) {
    let old = EVENTS.lock().get_mut(id as usize).map(|slot| core::mem::replace(slot, event));
    drop(old);
}

/// The streams in `mask` (bits of device stream ids) moved: their
/// programs' events are set.
pub fn moved(mask: u64) {
    for id in 0..MAX_STREAMS {
        if mask & 1 << id == 0 {
            continue;
        }
        let event = EVENTS.lock()[id].clone();
        if let Some(e) = event {
            super::wait::set_signal(&e, 1);
        }
    }
}
