//! Sound (ROADMAP SND step 1, ARCHITECTURE "Sound"): a known tone played
//! through the sound device, or a capture, through gala's own GalaSound
//! service (the kernel interface the audio DLLs of step 2 use). The
//! service is gala's, so the expected results are gala's spec
//! (kernel/src/nt/sound_calls.rs), not Windows': elsewhere (`on_gala`
//! false) the test does not call it and reports itself skipped (exit 0).
//!
//! Booted by xtask's `sound_test` scenario with QEMU's virtio-sound-pci
//! on a `wav` audiodev, which writes what is played to a file: xtask
//! then checks that file (`xtask/src/sound.rs`): one second of a 1000 Hz
//! sine, 48 kHz, 16-bit stereo, amplitude 16384, sample for sample with
//! no gap and nothing repeated.
//!
//! Playback: the endpoints are listed (a playback and a capture stream);
//! open refuses a rate the device does not have, one period, a second
//! open of the same stream and a read from a playback stream; the
//! buffer (8 periods of 480 frames, 10 ms each) is filled before the
//! start and takes no more than that; the stream starts, and each time
//! its event is set (a period played) what there is room for is
//! written, until 48000 frames are, then one buffer of silence
//! (TAIL_FRAMES says why); then it waits until the device has played
//! them all. Every wait is bounded (2 s): a stream that stops moving
//! fails its check instead of hanging. The device must not have starved
//! before the last frame (the first underrun's position is the last
//! frame's or none), and no frame may be lost or answered with an error.
//!
//! Argument `capture` (scenario `sound_capture`, QEMU's `none` audiodev,
//! whose input is silence; the wav audiodev has none): 0.5 s (24000
//! frames) read from the capture stream as its event says periods
//! arrive; every sample must be 0, and nothing dropped.
//!
//! Argument `none` (scenario `sound_none`: no sound device): no
//! endpoints, and an open fails with STATUS_NO_SUCH_DEVICE.
//!
//! Prints `sound_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use ntrt::*;

const SOUND_ENDPOINTS: u64 = 0;
const SOUND_OPEN: u64 = 1;
const SOUND_WRITE: u64 = 2;
const SOUND_READ: u64 = 3;
const SOUND_START: u64 = 4;
const SOUND_STOP: u64 = 5;
const SOUND_POSITION: u64 = 6;

const STATUS_NO_SUCH_DEVICE: NtStatus = 0xc000_000e;
const STATUS_DEVICE_BUSY: NtStatus = 0x8000_0011;
const STATUS_NOT_SUPPORTED: NtStatus = 0xc000_00bb;
const STATUS_INVALID_DEVICE_REQUEST: NtStatus = 0xc000_0010;
const STATUS_INVALID_DEVICE_STATE: NtStatus = 0xc000_0184;
const EVENT_ALL_ACCESS: u32 = 0x1f_0003;
const SYNCHRONIZATION_EVENT: u32 = 1;

const RATE: u32 = 48000;
const CHANNELS: u16 = 2;
const FRAME: usize = 4;
const PERIOD: u32 = 480;
const PERIODS: u32 = 8;
const TONE_FRAMES: u64 = 48000;
/// Silence played after the tone, one buffer (80 ms): the device
/// completes a period once it has taken it, and QEMU's wav backend
/// writes what it took on its audio timer (every 10 ms), so a run
/// ending as the tone's last period completes would cut the file short
/// of it. The device's position counts what it consumed; what the
/// host's side still holds is not counted (QEMU answers a latency of 0).
const TAIL_FRAMES: u64 = (PERIOD * PERIODS) as u64;
const PLAYED_FRAMES: u64 = TONE_FRAMES + TAIL_FRAMES;
const CAPTURE_FRAMES: u64 = 24000;

/// One cycle of the 1000 Hz tone at 48 kHz: round(16384 sin(2 pi k / 48)).
const SINE: [i16; 48] = [
    0, 2139, 4240, 6270, 8192, 9974, 11585, 12998, 14189, 15137, 15826, 16244, 16384, 16244, 15826,
    15137, 14189, 12998, 11585, 9974, 8192, 6270, 4240, 2139, 0, -2139, -4240, -6270, -8192, -9974,
    -11585, -12998, -14189, -15137, -15826, -16244, -16384, -16244, -15826, -15137, -14189, -12998,
    -11585, -9974, -8192, -6270, -4240, -2139,
];

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("sound_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32((got >> 32) as u32));
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn sound(op: u64, handle: u64, arg: u64, buffer: u64, length: u64) -> NtStatus {
    gala_sound(op, handle, arg, buffer, length)
}

/// GalaSound's OPEN record.
fn open(endpoint: u32, rate: u32, period: u32, periods: u32, event: Handle) -> (NtStatus, u64) {
    let mut r = [0u8; 40];
    r[0..4].copy_from_slice(&1u32.to_le_bytes());
    r[4..8].copy_from_slice(&endpoint.to_le_bytes());
    r[8..12].copy_from_slice(&rate.to_le_bytes());
    r[12..14].copy_from_slice(&CHANNELS.to_le_bytes());
    r[14..16].copy_from_slice(&16u16.to_le_bytes());
    r[20..24].copy_from_slice(&period.to_le_bytes());
    r[24..28].copy_from_slice(&periods.to_le_bytes());
    r[32..40].copy_from_slice(&(event.0 as u64).to_le_bytes());
    let mut h = 0u64;
    let st = sound(SOUND_OPEN, 0, &mut h as *mut u64 as u64, r.as_ptr() as u64, 40);
    (st, h)
}

/// GalaSound's POSITION record, decoded.
#[derive(Default)]
struct Position {
    state: u32,
    program: u64,
    device: u64,
    queued: u64,
    room: u64,
    first_underrun: u64,
    overrun: u64,
    lost: u64,
    underruns: u32,
    buffer_frames: u32,
    io_errors: u32,
}

fn position(c: &mut Checks, h: u64) -> Result<Position, u32> {
    let mut r = [0u8; 88];
    c.eq(sound(SOUND_POSITION, h, 0, r.as_mut_ptr() as u64, 88).into(), 0)?;
    let q = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap_or([0; 8]));
    let d = |at: usize| u32::from_le_bytes(r[at..at + 4].try_into().unwrap_or([0; 4]));
    c.eq(d(0).into(), 1)?;
    Ok(Position {
        state: d(4),
        program: q(8),
        device: q(16),
        queued: q(24),
        room: q(32),
        first_underrun: q(40),
        overrun: q(48),
        lost: q(56),
        underruns: d(64),
        buffer_frames: d(76),
        io_errors: d(80),
    })
}

/// Frames `from..from + n` of the tone and the silence after it,
/// interleaved stereo, into `out`.
fn tone(from: u64, out: &mut [u8]) {
    for (i, frame) in out.chunks_exact_mut(FRAME).enumerate() {
        let k = from + i as u64;
        let s = if k < TONE_FRAMES { SINE[(k % 48) as usize] } else { 0 }.to_le_bytes();
        frame.copy_from_slice(&[s[0], s[1], s[0], s[1]]);
    }
}

/// Writes the tone (and the silence after it) from frame `from` while
/// there is room; the frames written.
fn write_tone(c: &mut Checks, h: u64, from: u64) -> Result<u64, u32> {
    let mut written = from;
    let mut buf = [0u8; 960 * FRAME];
    while written < PLAYED_FRAMES {
        let n = (PLAYED_FRAMES - written).min(960) as usize;
        tone(written, &mut buf[..n * FRAME]);
        let mut took = 0u32;
        let st = sound(
            SOUND_WRITE,
            h,
            &mut took as *mut u32 as u64,
            buf.as_ptr() as u64,
            (n * FRAME) as u64,
        );
        c.eq(st.into(), 0)?;
        c.eq(u64::from(took) % FRAME as u64, 0)?;
        if took == 0 {
            break;
        }
        written += u64::from(took) / FRAME as u64;
    }
    Ok(written)
}

/// Waits for the stream's event (a period done); a stream that stops
/// moving fails here.
fn wait_period(c: &mut Checks, event: Handle) -> Result<(), u32> {
    c.eq(wait(event, Some(relative_ms(2000))).into(), 0)
}

fn endpoints(c: &mut Checks) -> Result<(u32, [[u8; 24]; 8]), u32> {
    let mut recs = [[0u8; 24]; 8];
    let mut count = 0u32;
    let st =
        sound(SOUND_ENDPOINTS, 0, &mut count as *mut u32 as u64, recs.as_mut_ptr() as u64, 192);
    c.eq(st.into(), 0)?;
    Ok((count, recs))
}

fn playback(c: &mut Checks, id: u32) -> Result<(), u32> {
    let (st, event) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(st.into(), 0)?;
    // What the device cannot take.
    c.eq(open(id, 12345, PERIOD, PERIODS, event).0.into(), STATUS_NOT_SUPPORTED.into())?;
    c.eq(open(id, RATE, PERIOD, 1, event).0.into(), STATUS_NOT_SUPPORTED.into())?;
    let (st, h) = open(id, RATE, PERIOD, PERIODS, event);
    c.eq(st.into(), 0)?;
    c.eq(open(id, RATE, PERIOD, PERIODS, event).0.into(), STATUS_DEVICE_BUSY.into())?;
    let mut b = [0u8; 16];
    c.eq(
        sound(SOUND_READ, h, 0, b.as_mut_ptr() as u64, 16).into(),
        STATUS_INVALID_DEVICE_REQUEST.into(),
    )?;
    // The buffer filled before the start: 8 periods, no more.
    let mut written = write_tone(c, h, 0)?;
    c.eq(written, u64::from(PERIOD * PERIODS))?;
    let p = position(c, h)?;
    c.eq(p.state.into(), 0)?;
    c.eq(p.room, 0)?;
    c.eq(p.queued, written)?;
    c.eq(p.buffer_frames.into(), u64::from(PERIOD * PERIODS))?;
    c.eq(sound(SOUND_START, h, 0, 0, 0).into(), 0)?;
    c.eq(sound(SOUND_START, h, 0, 0, 0).into(), STATUS_INVALID_DEVICE_STATE.into())?;
    while written < PLAYED_FRAMES {
        wait_period(c, event)?;
        written = write_tone(c, h, written)?;
    }
    // Until the device played everything written.
    let mut p = position(c, h)?;
    while p.device < PLAYED_FRAMES {
        wait_period(c, event)?;
        p = position(c, h)?;
    }
    c.eq(p.state.into(), 1)?;
    c.eq(p.program, PLAYED_FRAMES)?;
    c.eq(p.device, PLAYED_FRAMES)?;
    c.ok(p.first_underrun == u64::MAX || p.first_underrun >= PLAYED_FRAMES, p.first_underrun)?;
    c.ok(p.underruns <= 1, p.underruns.into())?;
    c.eq(p.lost, 0)?;
    c.eq(p.io_errors.into(), 0)?;
    c.eq(sound(SOUND_STOP, h, 0, 0, 0).into(), 0)?;
    let stopped = position(c, h)?.state;
    c.eq(stopped.into(), 2)?;
    c.eq(close(Handle(h as usize)).into(), 0)?;
    // Closed: the stream may be opened again.
    let (st, h) = open(id, RATE, PERIOD, PERIODS, event);
    c.eq(st.into(), 0)?;
    c.eq(close(Handle(h as usize)).into(), 0)?;
    c.eq(close(event).into(), 0)?;
    print("sound_test: played 48000 frames of a 1000 Hz tone (48000 Hz, 2 channels, 16 bits)\r\n");
    Ok(())
}

fn capture(c: &mut Checks, id: u32) -> Result<(), u32> {
    let (st, event) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(st.into(), 0)?;
    let (st, h) = open(id, RATE, PERIOD, PERIODS, event);
    c.eq(st.into(), 0)?;
    let b = [0u8; 16];
    c.eq(
        sound(SOUND_WRITE, h, 0, b.as_ptr() as u64, 16).into(),
        STATUS_INVALID_DEVICE_REQUEST.into(),
    )?;
    c.eq(sound(SOUND_START, h, 0, 0, 0).into(), 0)?;
    let mut read = 0u64;
    let mut nonzero = 0u64;
    let mut buf = [0u8; 960 * FRAME];
    while read < CAPTURE_FRAMES {
        wait_period(c, event)?;
        loop {
            let mut got = 0u32;
            let st = sound(
                SOUND_READ,
                h,
                &mut got as *mut u32 as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            );
            c.eq(st.into(), 0)?;
            if got == 0 {
                break;
            }
            nonzero += buf[..got as usize].iter().filter(|&&x| x != 0).count() as u64;
            read += u64::from(got) / FRAME as u64;
        }
    }
    let p = position(c, h)?;
    c.ok(p.device >= read, p.device)?;
    c.eq(p.program, read)?;
    c.eq(p.overrun, 0)?;
    c.eq(p.io_errors.into(), 0)?;
    // QEMU's wav audiodev has no input: the device records silence.
    c.eq(nonzero, 0)?;
    c.eq(sound(SOUND_STOP, h, 0, 0, 0).into(), 0)?;
    c.eq(close(Handle(h as usize)).into(), 0)?;
    c.eq(close(event).into(), 0)?;
    print("sound_test: captured 0.5 s of silence (24000 frames or more)\r\n");
    Ok(())
}

fn run() -> Result<&'static str, u32> {
    let mut c = Checks(0);
    // Not on gala: the service's number would reach Windows' win32k table.
    if !on_gala() {
        return Ok("skipped (GalaSound is gala's own)");
    }
    let (count, recs) = endpoints(&mut c)?;
    if last_arg_is("none") {
        c.eq(count.into(), 0)?;
        let (st, _) = open(0, RATE, PERIOD, PERIODS, Handle(0));
        c.eq(st.into(), STATUS_NO_SUCH_DEVICE.into())?;
        return Ok("ok (no device)");
    }
    let find = |input: u32| {
        recs.iter()
            .take(count as usize)
            .find(|r| u32::from_le_bytes([r[4], r[5], r[6], r[7]]) == input)
            .map(|r| u32::from_le_bytes([r[0], r[1], r[2], r[3]]))
    };
    let (out, inp) = (find(0), find(1));
    c.ok(out.is_some(), count.into())?;
    c.ok(inp.is_some(), count.into())?;
    // 16-bit stereo at 48 kHz offered by both.
    for r in recs.iter().take(count as usize) {
        c.eq((u32::from_le_bytes([r[12], r[13], r[14], r[15]]) & 2).into(), 2)?;
        c.eq((u32::from_le_bytes([r[16], r[17], r[18], r[19]]) & 1 << 7).into(), 1 << 7)?;
        c.ok(r[8] <= 2 && r[9] >= 2, r[9].into())?;
    }
    if last_arg_is("capture") {
        capture(&mut c, inp.unwrap_or(1))?;
    } else {
        playback(&mut c, out.unwrap_or(0))?;
    }
    Ok("ok")
}

fn main() -> u32 {
    match run() {
        Ok(what) => {
            print("sound_test: ");
            print(what);
            print("\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// Whether the command line's last word is `word`.
fn last_arg_is(word: &str) -> bool {
    // SAFETY: PEB+0x20 is ProcessParameters; its CommandLine is a
    // UNICODE_STRING at +0x70.
    let cmd = unsafe {
        let pp = *(peb().add(0x20) as *const *const u8);
        let len = usize::from(*(pp.add(0x70) as *const u16)) / 2;
        core::slice::from_raw_parts(*(pp.add(0x78) as *const *const u16), len)
    };
    let cmd = match cmd.iter().rposition(|&ch| ch != u16::from(b' ')) {
        Some(end) => &cmd[..=end],
        None => return false,
    };
    let word = word.as_bytes();
    cmd.len() > word.len()
        && cmd[cmd.len() - word.len() - 1] == u16::from(b' ')
        && cmd[cmd.len() - word.len()..].iter().zip(word).all(|(&a, &b)| a == u16::from(b))
}

/// ` (line L)`: the source line of the failing check.
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    print(core::str::from_utf8(&b[..8 + len]).unwrap_or(""));
}
