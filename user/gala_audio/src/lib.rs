//! The audio formats gala's audio DLLs convert between (ROADMAP SND step
//! 2, ARCHITECTURE "Sound"): a program's `WAVEFORMATEX` or
//! `WAVEFORMATEXTENSIBLE` read ([`Wave::parse`]), the mix format the
//! kernel's mixer runs at written ([`mix_format_bytes`]), and a
//! program's frames converted to the mixer's and back ([`Converter`]).
//!
//! The mixer's frames (`kernel/src/sound/mix.rs`) are the device
//! stream's rate and channels, each sample a little-endian i32 whose
//! full scale is the i32 range. A float sample `x` is `x * 2^31`
//! (clamped), a 16-bit sample `s` is `s << 16`: both exact, so a float
//! `k / 32768` and the 16-bit `k` are the same mix sample, and the
//! kernel's 16-bit device gets `k` back. Channels are mapped (mono to
//! every channel, several to mono as their mean, otherwise channel for
//! channel with the missing ones silent) and rates converted by linear
//! interpolation (AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM's "default
//! quality"); a stream at the mix's rate and channels is converted
//! sample by sample with nothing held back.
//!
//! Layouts from Microsoft's documentation of WAVEFORMATEX and
//! WAVEFORMATEXTENSIBLE (mmreg.h, ksmedia.h).

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub const WAVE_FORMAT_PCM: u16 = 1;
pub const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
pub const WAVE_FORMAT_EXTENSIBLE: u16 = 0xfffe;
/// KSDATAFORMAT_SUBTYPE_PCM and _IEEE_FLOAT: {0000000N-0000-0010-8000-00AA00389B71}.
pub const SUBTYPE_PCM: [u8; 16] = subtype(1);
pub const SUBTYPE_IEEE_FLOAT: [u8; 16] = subtype(3);
/// sizeof(WAVEFORMATEX) and sizeof(WAVEFORMATEXTENSIBLE).
pub const WAVEFORMATEX_SIZE: usize = 18;
pub const WAVEFORMATEXTENSIBLE_SIZE: usize = 40;
/// Bytes of one mix sample.
pub const MIX_SAMPLE: usize = 4;

const fn subtype(tag: u8) -> [u8; 16] {
    [tag, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71]
}

/// How a sample is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    /// Unsigned 8-bit.
    U8,
    S16,
    /// Packed 24-bit (three bytes).
    S24,
    /// 32-bit container (with `valid` bits of it significant, the top
    /// ones).
    S32,
    F32,
}

impl Sample {
    pub fn bytes(self) -> usize {
        match self {
            Sample::U8 => 1,
            Sample::S16 => 2,
            Sample::S24 => 3,
            Sample::S32 | Sample::F32 => 4,
        }
    }
}

/// A program's format, as far as gala converts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wave {
    pub tag: u16,
    pub channels: u16,
    pub rate: u32,
    pub bits: u16,
    pub block_align: u16,
    pub sample: Sample,
    /// WAVEFORMATEXTENSIBLE's dwChannelMask (0 for the others).
    pub channel_mask: u32,
}

/// Why a format is not one gala converts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// Shorter than its own header says.
    Truncated,
    /// A tag, sub-format or sample size gala has no conversion for.
    Kind,
    /// Channels, rate or block size out of range or not agreeing.
    Shape,
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Wave {
    /// Reads a WAVEFORMATEX (`bytes` from its start: 18 bytes and, for
    /// WAVE_FORMAT_EXTENSIBLE, the 22 after it).
    pub fn parse(bytes: &[u8]) -> Result<Self, Unsupported> {
        if bytes.len() < WAVEFORMATEX_SIZE - 2 {
            return Err(Unsupported::Truncated);
        }
        let tag = le16(bytes, 0);
        let channels = le16(bytes, 2);
        let rate = le32(bytes, 4);
        let avg = le32(bytes, 8);
        let block_align = le16(bytes, 12);
        let bits = le16(bytes, 14);
        let (float, valid, channel_mask) = match tag {
            WAVE_FORMAT_PCM => (false, bits, 0),
            WAVE_FORMAT_IEEE_FLOAT => (true, bits, 0),
            WAVE_FORMAT_EXTENSIBLE => {
                if bytes.len() < WAVEFORMATEXTENSIBLE_SIZE || le16(bytes, 16) < 22 {
                    return Err(Unsupported::Truncated);
                }
                let sub: [u8; 16] = bytes[24..40].try_into().map_err(|_| Unsupported::Truncated)?;
                let float = if sub == SUBTYPE_IEEE_FLOAT {
                    true
                } else if sub == SUBTYPE_PCM {
                    false
                } else {
                    return Err(Unsupported::Kind);
                };
                let valid = le16(bytes, 18);
                (float, if valid == 0 { bits } else { valid }, le32(bytes, 20))
            }
            _ => return Err(Unsupported::Kind),
        };
        let sample = match (float, bits) {
            (true, 32) => Sample::F32,
            (false, 8) => Sample::U8,
            (false, 16) => Sample::S16,
            (false, 24) => Sample::S24,
            (false, 32) => Sample::S32,
            _ => return Err(Unsupported::Kind),
        };
        if valid > bits || (float && valid != 32) {
            return Err(Unsupported::Kind);
        }
        if !(1..=8).contains(&channels)
            || !(1000..=384_000).contains(&rate)
            || usize::from(block_align) != usize::from(channels) * sample.bytes()
            || avg != rate * u32::from(block_align)
        {
            return Err(Unsupported::Shape);
        }
        Ok(Self { tag, channels, rate, bits, block_align, sample, channel_mask })
    }

    pub fn is_float(&self) -> bool {
        self.sample == Sample::F32
    }
}

/// The speakers Windows names for `channels` channels (ksmedia.h's
/// KSAUDIO_SPEAKER_*): mono is the front centre, stereo front left and
/// right, and so on to 7.1.
pub fn channel_mask(channels: u16) -> u32 {
    match channels {
        1 => 0x4,
        2 => 0x3,
        3 => 0x7,
        4 => 0x33,
        5 => 0x37,
        6 => 0x3f,
        7 => 0x13f,
        8 => 0x63f,
        _ => 0,
    }
}

/// The mix format as GetMixFormat answers it: a WAVEFORMATEXTENSIBLE of
/// 32-bit float samples at the mix's rate and channels.
pub fn mix_format_bytes(rate: u32, channels: u16) -> [u8; WAVEFORMATEXTENSIBLE_SIZE] {
    let mut b = [0u8; WAVEFORMATEXTENSIBLE_SIZE];
    let block = channels * 4;
    b[0..2].copy_from_slice(&WAVE_FORMAT_EXTENSIBLE.to_le_bytes());
    b[2..4].copy_from_slice(&channels.to_le_bytes());
    b[4..8].copy_from_slice(&rate.to_le_bytes());
    b[8..12].copy_from_slice(&(rate * u32::from(block)).to_le_bytes());
    b[12..14].copy_from_slice(&block.to_le_bytes());
    b[14..16].copy_from_slice(&32u16.to_le_bytes());
    b[16..18].copy_from_slice(&22u16.to_le_bytes());
    b[18..20].copy_from_slice(&32u16.to_le_bytes());
    b[20..24].copy_from_slice(&channel_mask(channels).to_le_bytes());
    b[24..40].copy_from_slice(&SUBTYPE_IEEE_FLOAT);
    b
}

/// A float sample as a mix sample (`x * 2^31`, clamped; NaN is 0).
pub fn float_to_mix(x: f32) -> i32 {
    let v = x * 2_147_483_648.0;
    if v.is_nan() {
        0
    } else if v >= 2_147_483_647.0 {
        i32::MAX
    } else if v <= -2_147_483_648.0 {
        i32::MIN
    } else {
        v as i32
    }
}

/// A mix sample as a float sample.
pub fn mix_to_float(v: i32) -> f32 {
    v as f32 * (1.0 / 2_147_483_648.0)
}

/// One sample of `sample`'s kind as a mix sample.
pub fn decode(sample: Sample, b: &[u8]) -> i32 {
    match sample {
        Sample::U8 => (i32::from(b[0]) - 128) << 24,
        Sample::S16 => i32::from(i16::from_le_bytes([b[0], b[1]])) << 16,
        Sample::S24 => i32::from_le_bytes([0, b[0], b[1], b[2]]),
        Sample::S32 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        Sample::F32 => float_to_mix(f32::from_le_bytes([b[0], b[1], b[2], b[3]])),
    }
}

/// A mix sample in `sample`'s kind (rounded to nearest, saturating).
pub fn encode(sample: Sample, v: i32, out: &mut [u8]) {
    let round = |shift: u32| -> i64 { (i64::from(v) + (1 << (shift - 1))) >> shift };
    match sample {
        Sample::U8 => out[0] = (round(24).clamp(-128, 127) + 128) as u8,
        Sample::S16 => {
            out[..2].copy_from_slice(&(round(16).clamp(-32768, 32767) as i16).to_le_bytes())
        }
        Sample::S24 => {
            let s = round(8).clamp(-(1 << 23), (1 << 23) - 1) as i32;
            out[..3].copy_from_slice(&s.to_le_bytes()[..3]);
        }
        Sample::S32 => out[..4].copy_from_slice(&v.to_le_bytes()),
        Sample::F32 => out[..4].copy_from_slice(&mix_to_float(v).to_le_bytes()),
    }
}

/// A side of a conversion: its rate, channels and sample kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub rate: u32,
    pub channels: u16,
    pub sample: Sample,
}

impl Layout {
    /// The mixer's frames at `rate` and `channels`.
    pub fn mix(rate: u32, channels: u16) -> Self {
        Self { rate, channels, sample: Sample::S32 }
    }

    pub fn of(w: &Wave) -> Self {
        Self { rate: w.rate, channels: w.channels, sample: w.sample }
    }

    pub fn frame_bytes(&self) -> usize {
        usize::from(self.channels) * self.sample.bytes()
    }
}

/// Frames of a stream at `from` Hz as frames at `to` Hz, rounded up.
pub fn frames_at(frames: u64, from: u32, to: u32) -> u64 {
    (frames * u64::from(to)).div_ceil(u64::from(from.max(1)))
}

/// A stream's conversion from one layout to another, rate conversion
/// state included (it holds the last input frame back until the next
/// arrives, which is what interpolating between them needs).
/// A conversion ran out of memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfMemory;

pub struct Converter {
    pub from: Layout,
    pub to: Layout,
    /// The next output frame's time, in input frames (Q32), counted from
    /// the first frame of the next chunk; -1.0 is `prev`.
    t: i64,
    /// Input frames per output frame (Q32).
    step: i64,
    /// The last input frame of the previous chunk, in `to`'s channels.
    prev: Vec<i32>,
    have_prev: bool,
    /// One input frame mapped to `to`'s channels.
    cur: Vec<i32>,
}

impl Converter {
    pub fn new(from: Layout, to: Layout) -> Option<Self> {
        let n = usize::from(to.channels);
        let mut prev = Vec::new();
        prev.try_reserve_exact(n).ok()?;
        prev.resize(n, 0);
        let mut cur = Vec::new();
        cur.try_reserve_exact(n).ok()?;
        cur.resize(n, 0);
        Some(Self {
            from,
            to,
            t: 0,
            step: ((u64::from(from.rate) << 32) / u64::from(to.rate.max(1))) as i64,
            prev,
            have_prev: false,
            cur,
        })
    }

    /// Whether frames go through one for one (same rate).
    pub fn same_rate(&self) -> bool {
        self.from.rate == self.to.rate
    }

    /// Forgets the held frame (a stream reset).
    pub fn reset(&mut self) {
        self.t = 0;
        self.have_prev = false;
    }

    /// Input frame `i` of `input`, mapped to `to`'s channels, into `cur`.
    fn map(&mut self, input: &[u8], i: usize) {
        let (fc, tc) = (usize::from(self.from.channels), usize::from(self.to.channels));
        let kind = self.from.sample;
        let sb = kind.bytes();
        let frame = &input[i * fc * sb..(i + 1) * fc * sb];
        let s = |c: usize| decode(kind, &frame[c * sb..(c + 1) * sb]);
        if fc == tc {
            for c in 0..tc {
                self.cur[c] = s(c);
            }
        } else if fc == 1 {
            let v = s(0);
            self.cur.fill(v);
        } else if tc == 1 {
            let sum: i64 = (0..fc).map(|c| i64::from(s(c))).sum();
            self.cur[0] = (sum / fc as i64) as i32;
        } else {
            for c in 0..tc {
                self.cur[c] = if c < fc { s(c) } else { 0 };
            }
        }
    }

    fn push_frame(&self, frame: &[i32], out: &mut Vec<u8>) -> Result<(), OutOfMemory> {
        let sb = self.to.sample.bytes();
        out.try_reserve(frame.len() * sb).map_err(|_| OutOfMemory)?;
        let mut b = [0u8; 4];
        for &v in frame {
            encode(self.to.sample, v, &mut b);
            out.extend_from_slice(&b[..sb]);
        }
        Ok(())
    }

    /// Converts `input` (whole frames of `from`) and appends the result
    /// to `out`; Err when memory ran out (nothing is half-appended
    /// within a frame).
    pub fn convert(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), OutOfMemory> {
        let n = input.len() / self.from.frame_bytes();
        if self.same_rate() {
            for i in 0..n {
                self.map(input, i);
                let frame = core::mem::take(&mut self.cur);
                let r = self.push_frame(&frame, out);
                self.cur = frame;
                r?;
            }
            return Ok(());
        }
        let one = 1i64 << 32;
        let mut next = Vec::new();
        next.try_reserve_exact(self.cur.len()).map_err(|_| OutOfMemory)?;
        next.resize(self.cur.len(), 0);
        let mut mixed = Vec::new();
        mixed.try_reserve_exact(self.cur.len()).map_err(|_| OutOfMemory)?;
        mixed.resize(self.cur.len(), 0);
        for i in 0..n {
            self.map(input, i);
            if !self.have_prev {
                // The stream's first frame is its time 0.
                self.prev.copy_from_slice(&self.cur);
                self.have_prev = true;
                self.t -= one;
                continue;
            }
            next.copy_from_slice(&self.cur);
            // Output frames between prev (time -1) and next (time 0).
            while self.t < 0 {
                let frac = self.t + one;
                for c in 0..mixed.len() {
                    let (a, b) = (i64::from(self.prev[c]), i64::from(next[c]));
                    mixed[c] = (a + (((b - a) * frac) >> 32)) as i32;
                }
                self.push_frame(&mixed, out)?;
                self.t += self.step;
            }
            self.t -= one;
            self.prev.copy_from_slice(&next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn ex(tag: u16, channels: u16, rate: u32, bits: u16) -> Vec<u8> {
        let block = channels * bits / 8;
        let mut b = vec![0u8; 18];
        b[0..2].copy_from_slice(&tag.to_le_bytes());
        b[2..4].copy_from_slice(&channels.to_le_bytes());
        b[4..8].copy_from_slice(&rate.to_le_bytes());
        b[8..12].copy_from_slice(&(rate * u32::from(block)).to_le_bytes());
        b[12..14].copy_from_slice(&block.to_le_bytes());
        b[14..16].copy_from_slice(&bits.to_le_bytes());
        b
    }

    #[test]
    fn the_mix_format_is_extensible_float() {
        let b = mix_format_bytes(48000, 2);
        let w = Wave::parse(&b).unwrap();
        assert_eq!((w.tag, w.channels, w.rate, w.bits, w.block_align), (0xfffe, 2, 48000, 32, 8));
        assert_eq!((w.sample, w.channel_mask), (Sample::F32, 3));
        assert_eq!(le32(&b, 8), 384_000);
        assert_eq!(le16(&b, 16), 22);
    }

    #[test]
    fn formats_parse_or_say_why_not() {
        assert_eq!(Wave::parse(&ex(1, 2, 44100, 16)).unwrap().sample, Sample::S16);
        assert_eq!(Wave::parse(&ex(3, 1, 48000, 32)).unwrap().sample, Sample::F32);
        assert_eq!(Wave::parse(&ex(1, 2, 48000, 24)).unwrap().sample, Sample::S24);
        assert_eq!(Wave::parse(&ex(3, 2, 48000, 64)), Err(Unsupported::Kind));
        assert_eq!(Wave::parse(&ex(2, 2, 48000, 16)), Err(Unsupported::Kind));
        assert_eq!(Wave::parse(&ex(1, 0, 48000, 16)), Err(Unsupported::Shape));
        let mut bad = ex(1, 2, 48000, 16);
        bad[12] = 3;
        assert_eq!(Wave::parse(&bad), Err(Unsupported::Shape));
        let mut pcm = mix_format_bytes(48000, 2);
        pcm[24..40].copy_from_slice(&SUBTYPE_PCM);
        assert_eq!(Wave::parse(&pcm).unwrap().sample, Sample::S32);
        pcm[24] = 9;
        assert_eq!(Wave::parse(&pcm), Err(Unsupported::Kind));
        assert_eq!(Wave::parse(&pcm[..20]), Err(Unsupported::Truncated));
    }

    #[test]
    fn samples_are_exact_where_they_can_be() {
        for k in [-32768i32, -16384, -2139, -1, 0, 1, 2139, 16384, 32767] {
            let f = k as f32 / 32768.0;
            assert_eq!(float_to_mix(f), k << 16);
            assert_eq!(decode(Sample::S16, &(k as i16).to_le_bytes()), k << 16);
            let mut b = [0u8; 4];
            encode(Sample::S16, k << 16, &mut b);
            assert_eq!(i16::from_le_bytes([b[0], b[1]]), k as i16);
            encode(Sample::F32, k << 16, &mut b);
            assert_eq!(f32::from_le_bytes(b), f);
        }
        assert_eq!(float_to_mix(1.0), i32::MAX);
        assert_eq!(float_to_mix(-4.0), i32::MIN);
        assert_eq!(float_to_mix(f32::NAN), 0);
        assert_eq!(decode(Sample::U8, &[255]), 127 << 24);
        assert_eq!(decode(Sample::S24, &[0x56, 0x34, 0x92]), 0x9234_5600u32 as i32);
        let mut b = [0u8; 3];
        encode(Sample::S24, 0x9234_5600u32 as i32, &mut b);
        assert_eq!(b, [0x56, 0x34, 0x92]);
    }

    fn s16(v: &[i16]) -> Vec<u8> {
        v.iter().flat_map(|s| s.to_le_bytes()).collect()
    }

    fn mix(b: &[u8]) -> Vec<i32> {
        b.chunks_exact(4).map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
    }

    #[test]
    fn channels_map() {
        let mono = Layout { rate: 48000, channels: 1, sample: Sample::S16 };
        let mut c = Converter::new(mono, Layout::mix(48000, 2)).unwrap();
        let mut out = Vec::new();
        c.convert(&s16(&[1, -2]), &mut out).unwrap();
        assert_eq!(mix(&out), [1 << 16, 1 << 16, -2 << 16, -2 << 16]);
        let stereo = Layout { rate: 48000, channels: 2, sample: Sample::S16 };
        let mut c = Converter::new(stereo, Layout::mix(48000, 1)).unwrap();
        out.clear();
        c.convert(&s16(&[100, 300]), &mut out).unwrap();
        assert_eq!(mix(&out), [200 << 16]);
        let quad = Layout { rate: 48000, channels: 4, sample: Sample::S16 };
        let mut c = Converter::new(quad, Layout::mix(48000, 2)).unwrap();
        out.clear();
        c.convert(&s16(&[1, 2, 3, 4]), &mut out).unwrap();
        assert_eq!(mix(&out), [1 << 16, 2 << 16]);
        // Back to the program: float, then 16 bits.
        let mut c = Converter::new(
            Layout::mix(48000, 2),
            Layout { rate: 48000, channels: 2, sample: Sample::F32 },
        )
        .unwrap();
        out.clear();
        let input: Vec<u8> = [1i32 << 30, -1 << 30].iter().flat_map(|v| v.to_le_bytes()).collect();
        c.convert(&input, &mut out).unwrap();
        assert_eq!(out, [0.5f32.to_le_bytes(), (-0.5f32).to_le_bytes()].concat());
    }

    #[test]
    fn rates_convert_by_interpolation_across_chunks() {
        let from = Layout { rate: 24000, channels: 1, sample: Sample::S16 };
        let mut c = Converter::new(from, Layout::mix(48000, 1)).unwrap();
        let mut out = Vec::new();
        // A ramp in two chunks: twice the frames, the midpoints between.
        c.convert(&s16(&[0, 100, 200]), &mut out).unwrap();
        c.convert(&s16(&[300]), &mut out).unwrap();
        assert_eq!(mix(&out), [0, 50 << 16, 100 << 16, 150 << 16, 200 << 16, 250 << 16]);
        // 44.1 kHz to 48 kHz: a second in, a second out (to the frame
        // the held frame costs).
        let from = Layout { rate: 44100, channels: 2, sample: Sample::S16 };
        let mut c = Converter::new(from, Layout::mix(48000, 2)).unwrap();
        out.clear();
        for _ in 0..10 {
            c.convert(&s16(&[1000; 8820]), &mut out).unwrap();
        }
        let frames = out.len() / 8;
        assert!((47_998..=48_000).contains(&frames), "{frames}");
        assert!(mix(&out).iter().all(|&v| v == 1000 << 16));
        assert_eq!(frames_at(44100, 44100, 48000), 48000);
        assert_eq!(frames_at(1, 44100, 48000), 2);
        c.reset();
        out.clear();
        c.convert(&s16(&[7, 7]), &mut out).unwrap();
        assert!(out.is_empty());
    }
}
