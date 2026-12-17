//! GalaSound: gala's sound service (ROADMAP SND; ARCHITECTURE "Sound"),
//! the kernel interface gala's audio DLLs use (mmdevapi.dll lists the
//! endpoints, audioses.dll's shared streams are the mixer's clients,
//! through gala's ntdll) and user/sound_test calls directly. Not
//! Windows': on Windows the number reaches win32k's table.

use alloc::vec::Vec;

use super::super::object::{HandleEntry, KObject, ObjectBody};
use super::super::sound::File;
use super::super::status::NtStatus;
use super::{Call, Handle};
use crate::sound::driver::{Error, Format};
use crate::sound::mix::{Program, UNITY};

/// GalaSound's operations.
pub const SOUND_ENDPOINTS: u64 = 0;
pub const SOUND_OPEN: u64 = 1;
pub const SOUND_WRITE: u64 = 2;
pub const SOUND_READ: u64 = 3;
pub const SOUND_START: u64 = 4;
pub const SOUND_STOP: u64 = 5;
pub const SOUND_POSITION: u64 = 6;
pub const SOUND_MIX_FORMAT: u64 = 7;
pub const SOUND_SHARE: u64 = 8;
pub const SOUND_RESET: u64 = 9;
pub const SOUND_VOLUME: u64 = 10;
pub const SOUND_EVENT: u64 = 11;

const ENDPOINT_RECORD: u64 = 24;
const OPEN_RECORD: u64 = 40;
const POSITION_RECORD: u64 = 88;
const MIX_FORMAT_RECORD: u64 = 24;
const SHARE_RECORD: u64 = 48;
/// The most bytes one WRITE or READ moves (a second of 48 kHz stereo
/// 32-bit float is 384 000).
const MAX_IO: u64 = 64 * 1024;

fn status(e: Error) -> NtStatus {
    match e {
        Error::NoStream => NtStatus::NO_SUCH_DEVICE,
        Error::Busy => NtStatus::DEVICE_BUSY,
        Error::NotSupported => NtStatus::NOT_SUPPORTED,
        Error::WrongState => NtStatus::INVALID_DEVICE_STATE,
        Error::NoMemory => NtStatus::NO_MEMORY,
        Error::Transport(_) | Error::Device(_) | Error::Lost => NtStatus::IO_DEVICE_ERROR,
    }
}

/// GalaSound(Operation, Handle, Argument, Buffer, Length):
/// - SOUND_ENDPOINTS: the device's streams, a 24-byte record each into
///   Buffer (as many as Length holds): id, direction (0 playback, 1
///   capture) (u32 each), channels min and max, open now (u8 each), a
///   reserved byte, formats (bits: 1 8-bit, 2 16-bit, 4 24-bit in 32,
///   8 32-bit, 16 32-bit float), rates (bits of virtio's rate list:
///   bit 7 is 48000 Hz), reserved (u32 each). Argument points to a u32
///   that gets how many there are (0 without a sound device).
/// - SOUND_OPEN: Buffer is a 40-byte record (Length at least 40):
///   version 1, the endpoint's id, the rate in Hz (u32 each), channels,
///   bits per sample (u16 each), flags (bit 0: float), frames per
///   period, periods in the buffer (2 to 16), reserved (u32 each), and
///   an event handle (u64, 0 for none) set each time the device finishes
///   a period. Argument points to a u64 that gets the stream's handle;
///   closing its last handle stops and releases the stream.
///   STATUS_NO_SUCH_DEVICE for an id the device does not have (or no
///   device), STATUS_DEVICE_BUSY for one open already,
///   STATUS_NOT_SUPPORTED for a format, rate, channel count or period the
///   device cannot take.
/// - SOUND_WRITE (playback) / SOUND_READ (capture): frames from Buffer
///   into the stream's buffer, or out of it into Buffer (Length bytes,
///   whole frames, at most 64 KiB), as many as there are room or frames
///   for; Argument (optional) points to a u32 that gets the bytes moved.
///   STATUS_INVALID_DEVICE_REQUEST in the wrong direction.
/// - SOUND_START / SOUND_STOP: the stream starts (a playback stream's
///   periods written so far go to the device first) or stops.
///   STATUS_INVALID_DEVICE_STATE when it already is.
/// - SOUND_POSITION: Buffer gets an 88-byte record: version 1, state (0
///   prepared, 1 running, 2 stopped) (u32 each); then u64s: the
///   program's frames (written, or read), the device's (played, or
///   captured), queued (written and not played, or captured and not
///   read), room (what a write takes now), the played position of the
///   first underrun (u64::MAX: none), frames dropped by a capture
///   overrun, frames lost in a device reset; then u32s: underruns, the
///   device's latency in bytes, frames per period, frames in the buffer,
///   I/O errors, reserved.
///
/// The shared mode (step 2: the mixer's client streams, which several
/// programs have on one endpoint at once; `crate::sound::mix`):
/// - SOUND_MIX_FORMAT: Argument is an endpoint's id; Buffer gets a
///   24-byte record: version 1, the mix's rate (u32 each), channels, the
///   device's bits per sample (u16 each), flags (bit 0: the device's
///   samples are float, bit 1: the mix runs now), frames per period,
///   periods at the device (u32 each). A client's frames are always the
///   mix's rate and channels, each sample a little-endian i32 (full
///   scale the i32 range).
/// - SOUND_SHARE: Buffer is a 48-byte record: version 1, the endpoint's
///   id, the buffer in mix frames (u32 each), flags (u32; bit 0:
///   event-driven, bit 1: the DLL converts the program's format), an
///   event handle (u64, 0 for none yet), and what the program asked for
///   (logs and the state dump only): its rate (u32), channels, bits (u16
///   each), float (u32, bit 0), reserved (u32, u64). Argument points to
///   a u64 that gets the client's handle; its last close takes it out of
///   the mix. STATUS_DEVICE_BUSY when a program opened the endpoint's
///   device stream itself (OPEN) or every client slot is taken.
/// - WRITE, READ, START, STOP and POSITION on a client's handle: as on
///   a stream's, in mix frames; POSITION's device frames are what the
///   mixer took (or gave), its period the mix's.
/// - SOUND_RESET (a client, stopped): its buffer emptied, its counts
///   back to 0. SOUND_VOLUME: Argument is the client's gain, Q16 (65536
///   full volume, at most that). SOUND_EVENT: Argument is the event set
///   each period from now on (replacing any earlier one).
pub(super) fn gala_sound(call: &mut Call<'_>) -> NtStatus {
    let (op, handle, arg, buffer, length) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    match op {
        SOUND_ENDPOINTS => endpoints(call, arg, buffer, length),
        SOUND_OPEN => open(call, arg, buffer, length),
        SOUND_MIX_FORMAT => mix_format(call, arg, buffer, length),
        SOUND_SHARE => share(call, arg, buffer, length),
        SOUND_WRITE | SOUND_READ | SOUND_START | SOUND_STOP | SOUND_POSITION | SOUND_RESET
        | SOUND_VOLUME | SOUND_EVENT => {
            let entry = tri!(call.handle(Handle(handle)));
            let ObjectBody::SoundStream(file) = &entry.object.body else {
                return NtStatus::OBJECT_TYPE_MISMATCH;
            };
            let (id, input, client) = (file.id, file.input, file.client);
            let done = |r: Result<(), Error>| r.map_or_else(status, |()| NtStatus::SUCCESS);
            if client {
                return match op {
                    SOUND_WRITE | SOUND_READ => {
                        client_io(call, id, input, op == SOUND_READ, arg, buffer, length)
                    }
                    SOUND_START => done(crate::sound::client_start(id)),
                    SOUND_STOP => done(crate::sound::client_stop(id)),
                    SOUND_RESET => done(crate::sound::client_reset(id)),
                    SOUND_VOLUME => {
                        if arg > u64::from(UNITY) {
                            return NtStatus::INVALID_PARAMETER;
                        }
                        done(crate::sound::client_gain(id, arg as u32))
                    }
                    SOUND_EVENT => {
                        let event = tri!(super::event_object(
                            call,
                            Handle(arg),
                            super::super::object::EVENT_MODIFY_STATE
                        ));
                        super::super::sound::set_client_event(id, Some(event));
                        NtStatus::SUCCESS
                    }
                    _ => match crate::sound::client_position(id) {
                        Ok(p) => write_position(call, &p, buffer, length),
                        Err(e) => status(e),
                    },
                };
            }
            match op {
                SOUND_WRITE | SOUND_READ => {
                    io(call, id, input, op == SOUND_READ, arg, buffer, length)
                }
                SOUND_START => done(crate::sound::start(id)),
                SOUND_STOP => done(crate::sound::stop(id)),
                SOUND_POSITION => position(call, id, buffer, length),
                // The shared mode's own: a device stream has none.
                _ => NtStatus::INVALID_DEVICE_REQUEST,
            }
        }
        _ => {
            super::super::ledger::record("GalaSound", "operation", op);
            NtStatus::INVALID_PARAMETER
        }
    }
}

fn endpoints(call: &Call<'_>, count_at: u64, buffer: u64, length: u64) -> NtStatus {
    let mut records: Vec<[u8; ENDPOINT_RECORD as usize]> = Vec::new();
    let mut failed = false;
    crate::sound::endpoints(|e| {
        let mut r = [0u8; ENDPOINT_RECORD as usize];
        r[0..4].copy_from_slice(&e.id.to_le_bytes());
        r[4..8].copy_from_slice(&u32::from(e.input).to_le_bytes());
        r[8] = e.channels_min;
        r[9] = e.channels_max;
        r[10] = u8::from(e.busy);
        r[12..16].copy_from_slice(&e.formats.to_le_bytes());
        r[16..20].copy_from_slice(&e.rates.to_le_bytes());
        if crate::mm::heap::TryVec::try_push(&mut records, r).is_err() {
            failed = true;
        }
    });
    if failed {
        return NtStatus::NO_MEMORY;
    }
    let fit = (length / ENDPOINT_RECORD) as usize;
    for (i, r) in records.iter().take(fit).enumerate() {
        if call.process.write(buffer + i as u64 * ENDPOINT_RECORD, r).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    tri!(call.write_u32(count_at, records.len() as u32));
    NtStatus::SUCCESS
}

fn open(call: &Call<'_>, handle_at: u64, buffer: u64, length: u64) -> NtStatus {
    if length < OPEN_RECORD {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut r = [0u8; OPEN_RECORD as usize];
    if call.process.read(buffer, &mut r).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let u32_at = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
    let u16_at = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
    if u32_at(0) != 1 {
        return NtStatus::INVALID_PARAMETER;
    }
    let (id, channels) = (u32_at(4), u16_at(12));
    let format = Format {
        rate: u32_at(8),
        channels: u8::try_from(channels).unwrap_or(u8::MAX),
        bits: u16_at(14),
        float: u32_at(16) & 1 != 0,
    };
    let (period_frames, periods) = (u32_at(20), u32_at(24));
    let event_handle = u64::from_le_bytes(r[32..40].try_into().unwrap_or([0; 8]));
    let event = if event_handle == 0 {
        None
    } else {
        Some(tri!(super::event_object(
            call,
            Handle(event_handle),
            super::super::object::EVENT_MODIFY_STATE
        )))
    };
    let mut input = None;
    crate::sound::endpoints(|e| {
        if e.id == id {
            input = Some(e.input);
        }
    });
    let Some(input) = input else { return NtStatus::NO_SUCH_DEVICE };
    let pid = call.process.id;
    tri!(crate::sound::open(id, format, period_frames, periods, pid).map_err(status));
    let file = File { id, input, pid, client: false };
    let object = match KObject::new(ObjectBody::SoundStream(file)) {
        Ok(o) => o,
        // The File was dropped with the failed allocation: the stream is
        // released.
        Err(_) => return NtStatus::NO_MEMORY,
    };
    super::super::sound::set_event(id, event);
    let access = object.mapping().all;
    let inserted =
        call.process.handles.lock().insert(HandleEntry { object, access, attributes: 0 });
    let h = tri!(inserted);
    if call.write_u64(handle_at, h.0).is_err() {
        let closed = call.process.handles.lock().close(h);
        drop(closed);
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

fn io(
    call: &Call<'_>,
    id: u32,
    input: bool,
    read: bool,
    moved_at: u64,
    buffer: u64,
    length: u64,
) -> NtStatus {
    if input != read {
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    let len = length.min(MAX_IO) as usize;
    let mut data = Vec::new();
    if data.try_reserve_exact(len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    data.resize(len, 0);
    let moved = if read {
        let n = tri!(crate::sound::read(id, &mut data).map_err(status));
        if call.process.write(buffer, &data[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        n
    } else {
        // The program's bytes are copied before the device's lock is
        // taken (a copy may fault a page in).
        if call.process.read(buffer, &mut data).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(crate::sound::write(id, &data).map_err(status))
    };
    if moved_at != 0 {
        tri!(call.write_u32(moved_at, moved as u32));
    }
    NtStatus::SUCCESS
}

fn position(call: &Call<'_>, id: u32, buffer: u64, length: u64) -> NtStatus {
    let p = tri!(crate::sound::position(id).map_err(status));
    write_position(call, &p, buffer, length)
}

fn write_position(
    call: &Call<'_>,
    p: &crate::sound::Position,
    buffer: u64,
    length: u64,
) -> NtStatus {
    if length < POSITION_RECORD {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let mut r = [0u8; POSITION_RECORD as usize];
    r[0..4].copy_from_slice(&1u32.to_le_bytes());
    r[4..8].copy_from_slice(&p.state.to_le_bytes());
    for (i, v) in [
        p.program_frames,
        p.device_frames,
        p.queued_frames,
        p.room_frames,
        p.first_underrun.unwrap_or(u64::MAX),
        p.overrun_frames,
        p.lost_frames,
    ]
    .iter()
    .enumerate()
    {
        r[8 + 8 * i..16 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [p.underruns, p.latency_bytes, p.period_frames, p.buffer_frames, p.io_errors]
        .iter()
        .enumerate()
    {
        r[64 + 4 * i..68 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    if call.process.write(buffer, &r).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

fn mix_format(call: &Call<'_>, id: u64, buffer: u64, length: u64) -> NtStatus {
    if length < MIX_FORMAT_RECORD {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let id = tri!(u32::try_from(id).map_err(|_| NtStatus::NO_SUCH_DEVICE));
    let (format, period, periods, open) = tri!(crate::sound::mix_info(id).map_err(status));
    let mut r = [0u8; MIX_FORMAT_RECORD as usize];
    r[0..4].copy_from_slice(&1u32.to_le_bytes());
    r[4..8].copy_from_slice(&format.rate.to_le_bytes());
    r[8..10].copy_from_slice(&u16::from(format.channels).to_le_bytes());
    r[10..12].copy_from_slice(&format.bits.to_le_bytes());
    r[12..16].copy_from_slice(&(u32::from(format.float) | u32::from(open) << 1).to_le_bytes());
    r[16..20].copy_from_slice(&period.to_le_bytes());
    r[20..24].copy_from_slice(&periods.to_le_bytes());
    if call.process.write(buffer, &r).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

fn share(call: &Call<'_>, handle_at: u64, buffer: u64, length: u64) -> NtStatus {
    if length < SHARE_RECORD {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut r = [0u8; SHARE_RECORD as usize];
    if call.process.read(buffer, &mut r).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let u32_at = |at: usize| u32::from_le_bytes([r[at], r[at + 1], r[at + 2], r[at + 3]]);
    let u16_at = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
    if u32_at(0) != 1 {
        return NtStatus::INVALID_PARAMETER;
    }
    let (id, buffer_frames, flags) = (u32_at(4), u32_at(8), u32_at(12));
    let event_handle = u64::from_le_bytes(r[16..24].try_into().unwrap_or([0; 8]));
    let program = Program {
        rate: u32_at(24),
        channels: u16_at(28),
        bits: u16_at(30),
        float: u32_at(32) & 1 != 0,
        flags,
    };
    let event = if event_handle == 0 {
        None
    } else {
        Some(tri!(super::event_object(
            call,
            Handle(event_handle),
            super::super::object::EVENT_MODIFY_STATE
        )))
    };
    let mut input = None;
    crate::sound::endpoints(|e| {
        if e.id == id {
            input = Some(e.input);
        }
    });
    let Some(input) = input else { return NtStatus::NO_SUCH_DEVICE };
    let pid = call.process.id;
    let client = tri!(crate::sound::share(id, pid, program, buffer_frames).map_err(status));
    let file = File { id: client, input, pid, client: true };
    let object = match KObject::new(ObjectBody::SoundStream(file)) {
        Ok(o) => o,
        // The File was dropped with the failed allocation: the client
        // left the mix.
        Err(_) => return NtStatus::NO_MEMORY,
    };
    super::super::sound::set_client_event(client, event);
    let access = object.mapping().all;
    let inserted =
        call.process.handles.lock().insert(HandleEntry { object, access, attributes: 0 });
    let h = tri!(inserted);
    if call.write_u64(handle_at, h.0).is_err() {
        let closed = call.process.handles.lock().close(h);
        drop(closed);
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

fn client_io(
    call: &Call<'_>,
    id: u32,
    input: bool,
    read: bool,
    moved_at: u64,
    buffer: u64,
    length: u64,
) -> NtStatus {
    if input != read {
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    let len = length.min(MAX_IO) as usize;
    let mut data = Vec::new();
    if data.try_reserve_exact(len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    data.resize(len, 0);
    let moved = if read {
        let n = tri!(crate::sound::client_read(id, &mut data).map_err(status));
        if call.process.write(buffer, &data[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        n
    } else {
        if call.process.read(buffer, &mut data).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(crate::sound::client_write(id, &data).map_err(status))
    };
    if moved_at != 0 {
        tri!(call.write_u32(moved_at, moved as u32));
    }
    NtStatus::SUCCESS
}
