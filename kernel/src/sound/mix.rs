//! The shared mode's mixer (ROADMAP SND step 2, ARCHITECTURE "Sound",
//! "The mixer"): several programs' streams onto one device stream.
//!
//! A program's shared stream is a *client*: a ring of frames in the mix
//! format (the device stream's rate and channels, each sample a signed
//! 32-bit integer whose full scale is the i32 range), which the audio
//! DLL fills after converting the program's own format (audioses.dll,
//! `user/gala_audio`). Each device period, [`Mixer::mix_period`] takes
//! up to a period from every running client of the endpoint, scales it
//! by the client's gain, sums the clients in 64 bits and converts the
//! sum to the device's sample format (saturating). A capture endpoint
//! goes the other way: each period the device recorded is converted to
//! the mix format and copied into every running capture client's ring
//! ([`Mixer::capture_period`]).
//!
//! Integer arithmetic only: the kernel has no floating point unit
//! state of its own to spend (x86-64's kernel target is soft-float), so
//! the program's float samples become integers in user mode. A float
//! sample `s` becomes `s * 2^31`; a 16-bit device takes the sum's top 16
//! bits, rounded, which gives back exactly the 16-bit value a float
//! `k / 32768` stood for: one client at unit gain plays sample for
//! sample, and two clients' sum is exact while it does not clip.
//!
//! Plain data, host-tested (`tests` below); the kernel's side
//! (`super::kernel_side`) owns the one mixer under the `sound.mix`
//! lock, opens each endpoint's device stream for it and feeds it.

/// The kernel's log (host unit tests have no serial port to write to).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        crate::$level!($($arg)*);
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

use super::driver::{Error, Format, Ring};
use super::proto::{self, PcmInfo};
use alloc::vec::Vec;

/// The most client streams at once, over every endpoint (their ids are
/// bits of the u64 masks the mixer answers).
pub const MAX_CLIENTS: usize = 32;
/// A client's gain at full volume (Q16).
pub const UNITY: u32 = 1 << 16;
/// Bytes of one mix sample.
pub const SAMPLE: usize = 4;
/// The most a client's buffer holds: two seconds at 384 kHz.
pub const MAX_BUFFER_FRAMES: u32 = 768_000;

/// What the program asked for, as its DLL describes it (logs, events,
/// the state dump; the mixer itself only sees mix frames).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Program {
    pub rate: u32,
    pub channels: u16,
    pub bits: u16,
    pub float: bool,
    /// Bit 0: event-driven; bit 1: converted to the mix format (rate or
    /// channels differ).
    pub flags: u32,
}

/// The device format a mix runs at on stream `info`: 48 kHz if the
/// stream has it, else 44.1 kHz, else its highest rate; two channels if
/// it takes them, else the nearest it does; 16-bit samples, else 32-bit,
/// 24-bit, float, 8-bit (the first it has).
pub fn mix_format(info: &PcmInfo) -> Option<Format> {
    let has_rate = |hz: u32| proto::rate_index(hz).is_some_and(|i| info.rates & 1 << i != 0);
    let rate = if has_rate(48000) {
        48000
    } else if has_rate(44100) {
        44100
    } else {
        *proto::RATES.iter().enumerate().rev().find(|(i, _)| info.rates & 1 << i != 0)?.1
    };
    let lo = info.channels_min.max(1);
    let channels = 2u8.clamp(lo, info.channels_max.max(lo));
    let (bits, float) = [
        (proto::FMT_S16, 16, false),
        (proto::FMT_S32, 32, false),
        (proto::FMT_S24, 24, false),
        (proto::FMT_FLOAT, 32, true),
        (proto::FMT_U8, 8, false),
    ]
    .iter()
    .find(|(fmt, _, _)| info.formats & 1 << fmt != 0)
    .map(|&(_, bits, float)| (bits, float))?;
    Some(Format { rate, channels, bits, float })
}

/// Bytes of one sample in the device format.
pub fn device_sample_bytes(format: Format) -> usize {
    if format.bits == 8 {
        1
    } else if format.bits == 16 {
        2
    } else {
        4
    }
}

/// A mix sum (Q31 scaled, 64 bits) as a device sample, saturating.
pub fn to_device(acc: i64, format: Format, out: &mut [u8]) {
    match (format.bits, format.float) {
        (8, _) => {
            let v = ((acc + (1 << 23)) >> 24).clamp(-128, 127);
            out[0] = (v + 128) as u8;
        }
        (16, _) => {
            let v = ((acc + (1 << 15)) >> 16).clamp(i64::from(i16::MIN), i64::from(i16::MAX));
            out[..2].copy_from_slice(&(v as i16).to_le_bytes());
        }
        (24, _) => {
            let v = ((acc + (1 << 7)) >> 8).clamp(-(1 << 23), (1 << 23) - 1);
            out[..4].copy_from_slice(&(v as i32).to_le_bytes());
        }
        (_, true) => {
            let v = acc.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            // Soft-float in the kernel: only a device that offers float
            // samples alone comes here.
            let f = v as f32 * (1.0 / 2_147_483_648.0);
            out[..4].copy_from_slice(&f.to_le_bytes());
        }
        _ => {
            let v = acc.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
            out[..4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// A device sample as a mix sample.
pub fn from_device(b: &[u8], format: Format) -> i32 {
    match (format.bits, format.float) {
        (8, _) => (i32::from(b[0]) - 128) << 24,
        (16, _) => i32::from(i16::from_le_bytes([b[0], b[1]])) << 16,
        (24, _) => (i32::from_le_bytes([b[0], b[1], b[2], b[3]]) << 8 >> 8) << 8,
        (_, true) => {
            let f = f32::from_le_bytes([b[0], b[1], b[2], b[3]]) * 2_147_483_648.0;
            if f >= 2_147_483_647.0 {
                i32::MAX
            } else if f <= -2_147_483_648.0 {
                i32::MIN
            } else {
                f as i32
            }
        }
        _ => i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
    }
}

/// One endpoint's mix: the device stream it runs (the endpoint's id)
/// and its format.
pub struct Mix {
    pub endpoint: u32,
    pub input: bool,
    pub format: Format,
    pub period_frames: u32,
    pub periods: u32,
    /// Device frames mixed (playback) or captured (capture) so far.
    pub frames: u64,
    /// No client left: the device stream plays what it holds and is
    /// then released (playback), unless a client comes first.
    pub draining: bool,
    /// One period of sums, and of samples taken from one client.
    acc: Vec<i64>,
    take: Vec<u8>,
    /// One device period: what [`Mixer::mix_period`] made (playback),
    /// or room for what the device recorded (capture).
    pub out: Vec<u8>,
}

impl Mix {
    /// A mix of `format`, `periods` periods of `period_frames` at the
    /// device.
    pub fn new(
        endpoint: u32,
        input: bool,
        format: Format,
        period_frames: u32,
        periods: u32,
    ) -> Result<Self, Error> {
        let samples = period_frames as usize * usize::from(format.channels);
        let mut acc = Vec::new();
        acc.try_reserve_exact(samples).map_err(|_| Error::NoMemory)?;
        acc.resize(samples, 0);
        let mut take = Vec::new();
        take.try_reserve_exact(samples * SAMPLE).map_err(|_| Error::NoMemory)?;
        take.resize(samples * SAMPLE, 0);
        let mut out = Vec::new();
        let out_bytes = samples * device_sample_bytes(format);
        out.try_reserve_exact(out_bytes).map_err(|_| Error::NoMemory)?;
        out.resize(out_bytes, 0);
        Ok(Self {
            endpoint,
            input,
            format,
            period_frames,
            periods,
            frames: 0,
            draining: false,
            acc,
            take,
            out,
        })
    }

    /// Bytes of one device period.
    pub fn period_bytes(&self) -> usize {
        self.period_frames as usize
            * usize::from(self.format.channels)
            * device_sample_bytes(self.format)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientState {
    /// Initialized, never started.
    Prepared,
    Running,
    Stopped,
}

/// A program's shared stream.
pub struct Client {
    pub endpoint: u32,
    pub input: bool,
    pub pid: u64,
    pub program: Program,
    /// Channels of a mix frame (the device stream's).
    pub channels: u8,
    pub rate: u32,
    pub buffer_frames: u32,
    ring: Ring,
    pub state: ClientState,
    /// Started once: Windows' engine goes on setting the stream's event
    /// every period after a Stop, until the stream is released.
    pub started: bool,
    /// Playback: frames the program wrote. Capture: frames it read.
    pub program_frames: u64,
    /// Playback: frames the mixer took. Capture: frames the mixer gave
    /// (kept, or dropped in an overrun).
    pub mixed_frames: u64,
    /// Playback: the mixer found less than a period while the stream
    /// ran (the program was late), counted once until it caught up.
    pub underruns: u32,
    pub first_underrun: Option<u64>,
    starved: bool,
    /// Capture: frames dropped because the program left its buffer full.
    pub overrun_frames: u64,
    /// The gain applied in the mix (Q16; [`UNITY`] is full volume).
    pub gain: u32,
}

impl Client {
    fn frame_bytes(&self) -> usize {
        usize::from(self.channels) * SAMPLE
    }

    /// Playback: written and not mixed yet. Capture: captured and not
    /// read yet.
    pub fn queued_frames(&self) -> u64 {
        (self.ring.len() / self.frame_bytes()) as u64
    }

    /// What a write takes now (playback).
    pub fn room_frames(&self) -> u64 {
        u64::from(self.buffer_frames).saturating_sub(self.queued_frames())
    }
}

/// What the mixer counts (the state dump, the `sound:` line at the end
/// of a boot).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub clients: u64,
    pub periods_mixed: u64,
    pub periods_captured: u64,
    pub underruns: u64,
    pub overruns: u64,
}

/// Every mix and client.
pub struct Mixer {
    pub mixes: Vec<Mix>,
    clients: [Option<Client>; MAX_CLIENTS],
    pub stats: Stats,
}

impl Default for Mixer {
    fn default() -> Self {
        Self::new()
    }
}

impl Mixer {
    pub const fn new() -> Self {
        Self {
            mixes: Vec::new(),
            clients: [const { None }; MAX_CLIENTS],
            stats: Stats {
                clients: 0,
                periods_mixed: 0,
                periods_captured: 0,
                underruns: 0,
                overruns: 0,
            },
        }
    }

    pub fn mix(&self, endpoint: u32) -> Option<&Mix> {
        self.mixes.iter().find(|m| m.endpoint == endpoint)
    }

    pub fn mix_mut(&mut self, endpoint: u32) -> Option<&mut Mix> {
        self.mixes.iter_mut().find(|m| m.endpoint == endpoint)
    }

    pub fn client(&self, id: u32) -> Option<&Client> {
        self.clients.get(id as usize)?.as_ref()
    }

    fn client_mut(&mut self, id: u32) -> Result<&mut Client, Error> {
        self.clients.get_mut(id as usize).and_then(Option::as_mut).ok_or(Error::NoStream)
    }

    /// Every client, with its id.
    pub fn clients(&self) -> impl Iterator<Item = (u32, &Client)> {
        self.clients.iter().enumerate().filter_map(|(i, c)| Some((i as u32, c.as_ref()?)))
    }

    /// How many clients endpoint `endpoint` has, and how many run.
    pub fn count(&self, endpoint: u32) -> (u32, u32) {
        self.clients()
            .filter(|(_, c)| c.endpoint == endpoint)
            .fold((0, 0), |(n, r), (_, c)| (n + 1, r + u32::from(c.state == ClientState::Running)))
    }

    /// A new client of endpoint `endpoint`'s mix (which must exist):
    /// its id. `buffer_frames` mix frames of room.
    pub fn add(
        &mut self,
        endpoint: u32,
        pid: u64,
        program: Program,
        buffer_frames: u32,
    ) -> Result<u32, Error> {
        let mix = self.mix(endpoint).ok_or(Error::NoStream)?;
        if buffer_frames == 0 || buffer_frames > MAX_BUFFER_FRAMES {
            return Err(Error::NotSupported);
        }
        let (input, channels, rate) = (mix.input, mix.format.channels, mix.format.rate);
        let slot = self.clients.iter().position(Option::is_none).ok_or(Error::Busy)?;
        let bytes = buffer_frames as usize * usize::from(channels) * SAMPLE;
        let ring = Ring::new(bytes).ok_or(Error::NoMemory)?;
        self.clients[slot] = Some(Client {
            endpoint,
            input,
            pid,
            program,
            channels,
            rate,
            buffer_frames,
            ring,
            state: ClientState::Prepared,
            started: false,
            program_frames: 0,
            mixed_frames: 0,
            underruns: 0,
            first_underrun: None,
            starved: false,
            overrun_frames: 0,
            gain: UNITY,
        });
        if let Some(m) = self.mix_mut(endpoint) {
            m.draining = false;
        }
        self.stats.clients += 1;
        Ok(slot as u32)
    }

    /// Takes client `id` away.
    pub fn remove(&mut self, id: u32) -> Option<Client> {
        self.clients.get_mut(id as usize)?.take()
    }

    /// Playback: mix frames into client `id`'s buffer, as many whole
    /// frames as there is room for; the bytes taken.
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<usize, Error> {
        let c = self.client_mut(id)?;
        if c.input {
            return Err(Error::WrongState);
        }
        let fb = c.frame_bytes();
        let frames = ((data.len() / fb) as u64).min(c.room_frames()) as usize;
        let n = c.ring.push(&data[..frames * fb]);
        c.program_frames += (n / fb) as u64;
        Ok(n)
    }

    /// Capture: client `id`'s frames out of its buffer; the bytes given.
    pub fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize, Error> {
        let c = self.client_mut(id)?;
        if !c.input {
            return Err(Error::WrongState);
        }
        let fb = c.frame_bytes();
        let whole = out.len() / fb * fb;
        let n = c.ring.pop(&mut out[..whole]);
        c.program_frames += (n / fb) as u64;
        Ok(n)
    }

    pub fn start(&mut self, id: u32) -> Result<(), Error> {
        let c = self.client_mut(id)?;
        if c.state == ClientState::Running {
            return Err(Error::WrongState);
        }
        c.state = ClientState::Running;
        c.started = true;
        c.starved = false;
        Ok(())
    }

    pub fn stop(&mut self, id: u32) -> Result<(), Error> {
        let c = self.client_mut(id)?;
        if c.state != ClientState::Running {
            return Err(Error::WrongState);
        }
        c.state = ClientState::Stopped;
        Ok(())
    }

    /// A stopped client's buffer emptied and its position back to 0
    /// (IAudioClient::Reset).
    pub fn reset(&mut self, id: u32) -> Result<(), Error> {
        let c = self.client_mut(id)?;
        if c.state == ClientState::Running {
            return Err(Error::WrongState);
        }
        c.ring.clear();
        c.program_frames = 0;
        c.mixed_frames = 0;
        c.starved = false;
        Ok(())
    }

    pub fn set_gain(&mut self, id: u32, gain: u32) -> Result<(), Error> {
        self.client_mut(id)?.gain = gain.min(UNITY);
        Ok(())
    }

    /// One device period of endpoint `endpoint`'s playback mix into the
    /// mix's `out`: every running client's next period, scaled and
    /// summed. The clients whose events are due (every client started
    /// once), as a mask of their ids.
    pub fn mix_period(&mut self, endpoint: u32) -> u64 {
        let Some(mi) = self.mixes.iter().position(|m| m.endpoint == endpoint && !m.input) else {
            return 0;
        };
        let mix = &mut self.mixes[mi];
        let (format, period) = (mix.format, mix.period_frames as usize);
        let channels = usize::from(format.channels);
        mix.acc.fill(0);
        let mut due = 0u64;
        for (id, slot) in self.clients.iter_mut().enumerate() {
            let Some(c) = slot.as_mut() else { continue };
            if c.endpoint != endpoint || c.input {
                continue;
            }
            if c.started {
                due |= 1 << id;
            }
            if c.state != ClientState::Running {
                continue;
            }
            let want = period * channels * SAMPLE;
            let n = c.ring.pop(&mut mix.take[..want]);
            let frames = n / (channels * SAMPLE);
            c.mixed_frames += frames as u64;
            if frames < period {
                if c.program_frames > 0 && !c.starved {
                    c.starved = true;
                    c.underruns += 1;
                    self.stats.underruns += 1;
                    c.first_underrun.get_or_insert(c.mixed_frames);
                    log!(
                        info,
                        "sound: client {id} (pid {}): underrun at frame {} (the program was late, or done)",
                        c.pid,
                        c.mixed_frames
                    );
                    crate::events::emit(
                        crate::events::Category::Sound,
                        "sound client underrun",
                        format_args!(
                            r#""client":{id},"pid":{},"position":{},"queued":0"#,
                            c.pid, c.mixed_frames
                        ),
                    );
                }
            } else {
                c.starved = false;
            }
            let gain = i64::from(c.gain);
            for (i, s) in mix.take[..n].chunks_exact(SAMPLE).enumerate() {
                let v = i64::from(i32::from_le_bytes([s[0], s[1], s[2], s[3]]));
                mix.acc[i] += if gain == i64::from(UNITY) { v } else { (v * gain) >> 16 };
            }
        }
        let sb = device_sample_bytes(format);
        for (i, &acc) in mix.acc.iter().enumerate().take(period * channels) {
            to_device(acc, format, &mut mix.out[i * sb..(i + 1) * sb]);
        }
        mix.frames += period as u64;
        self.stats.periods_mixed += 1;
        due
    }

    /// Frames endpoint `endpoint`'s capture stream recorded (`data`, the
    /// device's format, whole frames) into every running capture
    /// client's buffer; the clients whose events are due.
    pub fn capture_period(&mut self, endpoint: u32, data: &[u8]) -> u64 {
        let Some(mi) = self.mixes.iter().position(|m| m.endpoint == endpoint && m.input) else {
            return 0;
        };
        let mix = &mut self.mixes[mi];
        let format = mix.format;
        let channels = usize::from(format.channels);
        let sb = device_sample_bytes(format);
        let frames = data.len() / (sb * channels);
        let mut due = 0u64;
        // In pieces of at most a period (the buffer `take` holds).
        let mut at = 0;
        while at < frames {
            let n = (frames - at).min(mix.period_frames as usize);
            for (i, s) in
                data[at * sb * channels..(at + n) * sb * channels].chunks_exact(sb).enumerate()
            {
                mix.take[i * SAMPLE..(i + 1) * SAMPLE]
                    .copy_from_slice(&from_device(s, format).to_le_bytes());
            }
            let bytes = n * channels * SAMPLE;
            for (id, slot) in self.clients.iter_mut().enumerate() {
                let Some(c) = slot.as_mut() else { continue };
                if c.endpoint != endpoint || !c.input {
                    continue;
                }
                if c.started {
                    due |= 1 << id;
                }
                if c.state != ClientState::Running {
                    continue;
                }
                let kept = c.ring.push(&mix.take[..bytes]);
                c.mixed_frames += n as u64;
                if kept < bytes {
                    let dropped = ((bytes - kept) / (channels * SAMPLE)) as u64;
                    if c.overrun_frames == 0 {
                        log!(
                            warn,
                            "sound: client {id} (pid {}): capture overrun (the program left its buffer full); frames dropped",
                            c.pid
                        );
                    }
                    c.overrun_frames += dropped;
                    self.stats.overruns += 1;
                    crate::events::emit(
                        crate::events::Category::Sound,
                        "sound client overrun",
                        format_args!(
                            r#""client":{id},"pid":{},"position":{},"dropped":{dropped}"#,
                            c.pid, c.mixed_frames
                        ),
                    );
                }
            }
            mix.frames += n as u64;
            at += n;
        }
        self.stats.periods_captured += 1;
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S16: Format = Format { rate: 48000, channels: 2, bits: 16, float: false };

    fn mixer(input: bool) -> Mixer {
        let mut m = Mixer::new();
        m.mixes.push(Mix::new(0, input, S16, 4, 4).unwrap());
        m
    }

    /// Mix frames from 16-bit stereo samples (what the DLL makes of a
    /// float `k / 32768`).
    fn frames(samples: &[i16]) -> Vec<u8> {
        samples.iter().flat_map(|&s| (i32::from(s) << 16).to_le_bytes()).collect()
    }

    fn s16(out: &[u8]) -> Vec<i16> {
        out.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect()
    }

    #[test]
    fn the_mix_format_prefers_48k_stereo_16_bits() {
        let info = PcmInfo {
            nid: 0,
            features: 0,
            formats: 1 << proto::FMT_S16 | 1 << proto::FMT_FLOAT,
            rates: 1 << 6 | 1 << 7,
            direction: proto::D_OUTPUT,
            channels_min: 1,
            channels_max: 2,
        };
        assert_eq!(mix_format(&info), Some(S16));
        let mono_44k = PcmInfo {
            formats: 1 << proto::FMT_S32,
            rates: 1 << 6 | 1 << 2,
            channels_min: 1,
            channels_max: 1,
            ..info
        };
        assert_eq!(
            mix_format(&mono_44k),
            Some(Format { rate: 44100, channels: 1, bits: 32, float: false })
        );
        let high = PcmInfo { rates: 1 << 10 | 1 << 1, channels_min: 4, channels_max: 8, ..info };
        assert_eq!(mix_format(&high).map(|f| (f.rate, f.channels)), Some((96000, 4)));
        assert_eq!(mix_format(&PcmInfo { formats: 0, ..info }), None);
    }

    #[test]
    fn one_client_plays_sample_for_sample() {
        let mut m = mixer(false);
        let id = m.add(0, 7, Program::default(), 8).unwrap();
        let tone = [0i16, 0, 2139, 2139, -16384, -16384, 32767, -32768];
        assert_eq!(m.write(id, &frames(&tone)).unwrap(), 32);
        // Not started: silence, no event.
        assert_eq!(m.mix_period(0), 0);
        assert_eq!(s16(&m.mix(0).unwrap().out), [0; 8]);
        m.start(id).unwrap();
        assert_eq!(m.mix_period(0), 1);
        assert_eq!(s16(&m.mix(0).unwrap().out), tone);
        let c = m.client(id).unwrap();
        assert_eq!((c.program_frames, c.mixed_frames, c.queued_frames()), (4, 4, 0));
        assert_eq!(c.underruns, 0);
    }

    #[test]
    fn two_clients_sum_and_clip() {
        let mut m = mixer(false);
        let a = m.add(0, 1, Program::default(), 8).unwrap();
        let b = m.add(0, 2, Program::default(), 8).unwrap();
        m.write(a, &frames(&[100, -100, 8192, 8192, 30000, -30000, 0, 0])).unwrap();
        m.write(b, &frames(&[1, 1, -8192, 4096, 30000, -30000, 5, -5])).unwrap();
        m.start(a).unwrap();
        m.start(b).unwrap();
        assert_eq!(m.mix_period(0), 0b11);
        assert_eq!(s16(&m.mix(0).unwrap().out), [101, -99, 0, 12288, 32767, -32768, 5, -5]);
        assert_eq!(m.count(0), (2, 2));
    }

    #[test]
    fn gain_scales_and_mute_silences() {
        let mut m = mixer(false);
        let id = m.add(0, 1, Program::default(), 8).unwrap();
        m.write(id, &frames(&[16384, -16384, 1000, 2, 0, 0, 0, 0])).unwrap();
        m.set_gain(id, UNITY / 2).unwrap();
        m.start(id).unwrap();
        m.mix_period(0);
        assert_eq!(s16(&m.mix(0).unwrap().out), [8192, -8192, 500, 1, 0, 0, 0, 0]);
        m.write(id, &frames(&[16384; 8])).unwrap();
        m.set_gain(id, 0).unwrap();
        m.mix_period(0);
        assert_eq!(s16(&m.mix(0).unwrap().out), [0; 8]);
        // More than unity is unity.
        m.set_gain(id, 3 * UNITY).unwrap();
        assert_eq!(m.client(id).unwrap().gain, UNITY);
    }

    #[test]
    fn a_late_client_underruns_once_and_is_counted_where() {
        let mut m = mixer(false);
        let id = m.add(0, 1, Program::default(), 8).unwrap();
        m.start(id).unwrap();
        // Never fed: no underrun.
        m.mix_period(0);
        assert_eq!(m.client(id).unwrap().underruns, 0);
        m.write(id, &frames(&[5; 12])).unwrap();
        m.mix_period(0);
        // Two frames left of a four-frame period: the rest silence.
        m.mix_period(0);
        assert_eq!(s16(&m.mix(0).unwrap().out), [5, 5, 5, 5, 0, 0, 0, 0]);
        m.mix_period(0);
        let c = m.client(id).unwrap();
        assert_eq!((c.underruns, c.first_underrun), (1, Some(6)));
        m.write(id, &frames(&[5; 8])).unwrap();
        m.mix_period(0);
        m.mix_period(0);
        assert_eq!(m.client(id).unwrap().underruns, 2);
    }

    #[test]
    fn writes_take_what_the_buffer_holds_and_reset_empties_it() {
        let mut m = mixer(false);
        let id = m.add(0, 1, Program::default(), 3).unwrap();
        // Five frames offered, three taken; half a frame is not a frame.
        assert_eq!(m.write(id, &frames(&[1; 10])).unwrap(), 24);
        assert_eq!(m.write(id, &frames(&[1; 2])[..4]).unwrap(), 0);
        assert_eq!(m.client(id).unwrap().room_frames(), 0);
        m.start(id).unwrap();
        assert_eq!(m.start(id), Err(Error::WrongState));
        assert_eq!(m.reset(id), Err(Error::WrongState));
        m.stop(id).unwrap();
        assert_eq!(m.stop(id), Err(Error::WrongState));
        m.reset(id).unwrap();
        let c = m.client(id).unwrap();
        assert_eq!((c.program_frames, c.mixed_frames, c.queued_frames()), (0, 0, 0));
        assert_eq!(m.read(id, &mut [0; 8]), Err(Error::WrongState));
    }

    #[test]
    fn stopped_clients_keep_their_frames_and_their_events() {
        let mut m = mixer(false);
        let id = m.add(0, 1, Program::default(), 8).unwrap();
        m.write(id, &frames(&[7; 16])).unwrap();
        m.start(id).unwrap();
        m.mix_period(0);
        m.stop(id).unwrap();
        assert_eq!(m.mix_period(0), 1);
        assert_eq!(s16(&m.mix(0).unwrap().out), [0; 8]);
        assert_eq!(m.client(id).unwrap().queued_frames(), 4);
    }

    #[test]
    fn capture_goes_to_every_running_client_and_overruns_drop() {
        let mut m = mixer(true);
        let a = m.add(0, 1, Program::default(), 6).unwrap();
        let b = m.add(0, 2, Program::default(), 8).unwrap();
        m.start(a).unwrap();
        let rec: Vec<u8> = [1i16, -1, 300, -300, 0, 0, 32767, -32768]
            .iter()
            .flat_map(|s| s.to_le_bytes())
            .collect();
        assert_eq!(m.capture_period(0, &rec), 0b01);
        m.capture_period(0, &rec);
        let c = m.client(a).unwrap();
        assert_eq!((c.mixed_frames, c.queued_frames(), c.overrun_frames), (8, 6, 2));
        assert_eq!(m.client(b).unwrap().queued_frames(), 0);
        let mut out = [0u8; 16];
        assert_eq!(m.read(a, &mut out).unwrap(), 16);
        let got: Vec<i32> =
            out.chunks_exact(4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
        assert_eq!(got, [1 << 16, -1 << 16, 300 << 16, -300 << 16]);
        assert_eq!(m.client(a).unwrap().program_frames, 2);
        assert_eq!(m.write(a, &out), Err(Error::WrongState));
    }

    #[test]
    fn device_samples_both_ways() {
        let f = |bits, float| Format { rate: 48000, channels: 1, bits, float };
        let mut b = [0u8; 4];
        for (fmt, v) in [(f(8, false), 0x7f00_0000i64), (f(24, false), -(1 << 31))] {
            to_device(v, fmt, &mut b);
            assert_eq!(i64::from(from_device(&b, fmt)), v, "{fmt:?}");
        }
        to_device(1 << 40, f(32, false), &mut b);
        assert_eq!(i32::from_le_bytes(b), i32::MAX);
        to_device(-(1 << 30), f(32, true), &mut b);
        assert_eq!(f32::from_le_bytes(b), -0.5);
        assert_eq!(from_device(&b, f(32, true)), -(1 << 30));
        assert_eq!(from_device(&2.0f32.to_le_bytes(), f(32, true)), i32::MAX);
        to_device(-(1 << 31), f(8, false), &mut b);
        assert_eq!(b[0], 0);
        // 16 bits round to nearest.
        to_device((5 << 16) + (1 << 15), f(16, false), &mut b);
        assert_eq!(i16::from_le_bytes([b[0], b[1]]), 6);
    }

    #[test]
    fn clients_are_bounded() {
        let mut m = mixer(false);
        for _ in 0..MAX_CLIENTS {
            m.add(0, 1, Program::default(), 4).unwrap();
        }
        assert_eq!(m.add(0, 1, Program::default(), 4), Err(Error::Busy));
        assert_eq!(m.add(9, 1, Program::default(), 4), Err(Error::NoStream));
        m.remove(3);
        assert_eq!(m.add(0, 1, Program::default(), 0), Err(Error::NotSupported));
        assert_eq!(m.add(0, 1, Program::default(), 4), Ok(3));
    }
}
