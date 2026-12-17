//! The sound scenarios' check (ROADMAP SND): QEMU's `wav` audiodev writes
//! everything the guest's virtio-sound device played to a WAV file, and
//! this reads it back and compares it with what `user/sound_test` plays:
//! one second (48000 frames) of a 1000 Hz sine, 48 kHz, 16-bit stereo,
//! `round(16384 sin(2 pi k / 48))` on both channels, sample for sample.
//! A gap, a repeated or dropped period, a wrong rate or format all show
//! as the first frame that differs; the zero crossings say what frequency
//! the file holds, which tells a wrong rate from a glitch.
//!
//! The two-program scenario (`audio_mix`: two processes playing through
//! the kernel's mixer at once, ARCHITECTURE "Sound") is checked by
//! `check_mix`: the file must be the sum of two tones at half amplitude,
//! each starting where it starts, sample for sample (the mixer's sum of
//! 16-bit samples is exact while it does not clip).
//!
//! The verdict is a line of the run's output (`xtask: sound: ...`),
//! which the scenario's `expect` names.

use std::fs;
use std::path::Path;

pub const RATE: u32 = 48000;
pub const TONE_FRAMES: usize = 48000;
pub const TONE_HZ: u32 = 1000;
const AMPLITUDE: f64 = 16384.0;

/// QEMU's arguments for a virtio-sound device whose output goes to `wav`.
/// The wav audiodev has no input: QEMU cannot open the capture stream's
/// voice ("no host audio driver") and the device completes no capture
/// period after the first few, so capture is `capture_args`' scenario.
pub fn qemu_args(wav: &Path) -> Vec<String> {
    vec![
        "-audiodev".into(),
        format!(
            "wav,id=gala_snd,path={},out.frequency={RATE},out.channels=2,out.format=s16",
            wav.display()
        ),
        "-device".into(),
        "virtio-sound-pci,audiodev=gala_snd".into(),
    ]
}

/// QEMU's arguments for a virtio-sound device on the `none` audiodev,
/// whose input is silence at the pace of QEMU's clock: what a capture
/// records is known (every sample 0) without a microphone on the host.
pub fn capture_args() -> Vec<String> {
    vec![
        "-audiodev".into(),
        format!(
            "none,id=gala_snd,in.frequency={RATE},in.channels=2,in.format=s16,out.frequency={RATE},out.channels=2,out.format=s16"
        ),
        "-device".into(),
        "virtio-sound-pci,audiodev=gala_snd".into(),
    ]
}

/// Sample `k` of the tone.
pub fn tone(k: usize) -> i16 {
    let period = (RATE / TONE_HZ) as usize;
    (AMPLITUDE * (2.0 * std::f64::consts::PI * (k % period) as f64 / period as f64).sin()).round()
        as i16
}

/// The stereo frames of a 16-bit PCM WAV file, after checking its format.
fn frames(bytes: &[u8]) -> Result<Vec<(i16, i16)>, String> {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(format!("not a WAV file ({} bytes)", bytes.len()));
    }
    let mut at = 12;
    let mut format = None;
    while at + 8 <= bytes.len() {
        let id = &bytes[at..at + 4];
        let len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        let body = at + 8;
        if id == b"fmt " && body + 16 <= bytes.len() {
            let u16_at = |o: usize| u16::from_le_bytes([bytes[body + o], bytes[body + o + 1]]);
            let rate = u32::from_le_bytes(bytes[body + 4..body + 8].try_into().unwrap());
            format = Some((u16_at(0), u16_at(2), rate, u16_at(14)));
        } else if id == b"data" {
            let Some((tag, channels, rate, bits)) = format else {
                return Err("a data chunk before the format".into());
            };
            if (tag, channels, rate, bits) != (1, 2, RATE, 16) {
                return Err(format!(
                    "format {tag}, {channels} channel(s), {rate} Hz, {bits} bits (wanted PCM, 2, {RATE}, 16)"
                ));
            }
            // A file whose writer did not finish has no length here: what
            // is there counts.
            let end = if len == 0 || body + len > bytes.len() { bytes.len() } else { body + len };
            return Ok(bytes[body..end]
                .chunks_exact(4)
                .map(|f| (i16::from_le_bytes([f[0], f[1]]), i16::from_le_bytes([f[2], f[3]])))
                .collect());
        }
        at = body + len + (len & 1);
    }
    Err("no data chunk".into())
}

/// The frequency the left channel's zero crossings give (Hz): half the
/// sign changes between the first and the last, over the time between
/// them.
fn crossings_hz(frames: &[(i16, i16)]) -> f64 {
    let mut last_sign = None;
    let mut changes = Vec::new();
    for (k, f) in frames.iter().enumerate().filter(|(_, f)| f.0 != 0) {
        let sign = f.0 > 0;
        if last_sign.is_some_and(|s| s != sign) {
            changes.push(k);
        }
        last_sign = Some(sign);
    }
    match (changes.first(), changes.last()) {
        (Some(&a), Some(&b)) if b > a => {
            (changes.len() - 1) as f64 / 2.0 / ((b - a) as f64 / f64::from(RATE))
        }
        _ => 0.0,
    }
}

/// The verdict on what QEMU wrote to `wav`.
pub fn check_wav(wav: &Path) -> String {
    match fs::read(wav) {
        Ok(bytes) => verdict(&bytes),
        Err(e) => format!("xtask: sound: no WAV file at {} ({e})\n", wav.display()),
    }
}

pub fn verdict(bytes: &[u8]) -> String {
    let frames = match frames(bytes) {
        Ok(f) => f,
        Err(e) => return format!("xtask: sound: wav bad: {e}\n"),
    };
    // The tone's first sample is 0: it starts the frame before the first
    // that is not silence.
    let Some(first) = frames.iter().position(|&f| f != (0, 0)) else {
        return format!("xtask: sound: wav bad: {} frames, all silence\n", frames.len());
    };
    let start = first.saturating_sub(1);
    let body = &frames[start..frames.len().min(start + TONE_FRAMES)];
    let hz = crossings_hz(body);
    let mismatch =
        (0..TONE_FRAMES).find(|&k| body.get(k).is_none_or(|&(l, r)| l != tone(k) || r != tone(k)));
    if let Some(k) = mismatch {
        let got = body.get(k).map_or("the end of the file".to_string(), |f| format!("{f:?}"));
        let bad = (0..body.len()).filter(|&k| body[k] != (tone(k), tone(k))).count();
        return format!(
            "xtask: sound: wav bad: the tone from frame {start} differs at its frame {k}: got {got}, wanted {}; {bad} of {} frames differ; {:.1} Hz by zero crossings; {} frames in the file\n",
            tone(k),
            body.len(),
            hz,
            frames.len()
        );
    }
    let after = &frames[start + TONE_FRAMES..];
    if let Some(k) = after.iter().position(|&f| f != (0, 0)) {
        return format!(
            "xtask: sound: wav bad: sound after the tone, at its frame {} ({:?})\n",
            TONE_FRAMES + k,
            after[k]
        );
    }
    format!(
        "xtask: sound: wav ok: {TONE_FRAMES} frames of the {TONE_HZ} Hz tone at {RATE} Hz, stereo 16-bit, sample for sample ({hz:.1} Hz by zero crossings; {start} frames of silence before, {} after)\n",
        after.len()
    )
}

/// The first of `audio_test`'s two mixed tones: the 1000 Hz tone at half
/// amplitude (`tone(k) >> 1`).
pub fn tone_a(k: usize) -> i16 {
    tone(k) >> 1
}

/// The second: each sample of `tone_a` held for two frames (a 500 Hz
/// tone).
pub fn tone_b(k: usize) -> i16 {
    tone(k / 2) >> 1
}

/// A tone: its sample at a frame.
type Tone = fn(usize) -> i16;

/// Frame `k` of a tone `f` started at `start` (silence outside it).
fn at(f: Tone, start: usize, k: usize) -> i16 {
    if k >= start && k - start < TONE_FRAMES { f(k - start) } else { 0 }
}

/// The verdict on what QEMU wrote in the two-program scenario.
pub fn check_mix(wav: &Path) -> String {
    match fs::read(wav) {
        Ok(bytes) => mix_verdict(&bytes),
        Err(e) => format!("xtask: sound: no WAV file at {} ({e})\n", wav.display()),
    }
}

/// The two tones must overlap at least this much (half of each): the
/// two programs start together, so less is a mixer that played them one
/// after the other.
pub const MIX_OVERLAP: usize = TONE_FRAMES / 2;

pub fn mix_verdict(bytes: &[u8]) -> String {
    let frames = match frames(bytes) {
        Ok(f) => f,
        Err(e) => return format!("xtask: sound: mix bad: {e}\n"),
    };
    let Some(first) = frames.iter().position(|&f| f != (0, 0)) else {
        return format!("xtask: sound: mix bad: {} frames, all silence\n", frames.len());
    };
    // Each tone and the frame its first sound is at.
    let tones: [(Tone, usize); 2] = [(tone_a, 1), (tone_b, 2)];
    // Each tone's first sample that is not 0 is its frame 1 (tone_a) or
    // 2 (tone_b): whichever starts first starts that much before the
    // first sound, and the other one where what is left after taking the
    // first away begins.
    let mut best: Option<(usize, String)> = None;
    for (i, &(f, lead)) in tones.iter().enumerate() {
        let Some(s1) = first.checked_sub(lead) else { continue };
        let (_, glead) = tones[1 - i];
        let rest = (0..frames.len()).find(|&k| frames[k].0 != at(f, s1, k));
        let Some(s2) = rest.and_then(|k| k.checked_sub(glead)) else { continue };
        let (sa, sb) = if i == 0 { (s1, s2) } else { (s2, s1) };
        let want = |k: usize| at(tone_a, sa, k) + at(tone_b, sb, k);
        let bad = (0..frames.len()).find(|&k| frames[k] != (want(k), want(k)));
        let end = sa.max(sb) + TONE_FRAMES;
        let short = frames.len() < end;
        match bad {
            None if !short => {
                let overlap = (sa.min(sb) + TONE_FRAMES).saturating_sub(sa.max(sb));
                if overlap < MIX_OVERLAP {
                    return format!(
                        "xtask: sound: mix bad: the 1000 Hz tone from frame {sa} and the 500 Hz one from frame {sb} overlap only {overlap} frames (wanted {MIX_OVERLAP} or more)\n"
                    );
                }
                return format!(
                    "xtask: sound: mix ok: the 1000 Hz tone (from frame {sa}) and the 500 Hz tone (from frame {sb}) summed sample for sample, {overlap} frames together, {} frames in the file\n",
                    frames.len()
                );
            }
            _ => {
                let k = bad.unwrap_or(frames.len());
                if best.as_ref().is_none_or(|(b, _)| k > *b) {
                    let got =
                        frames.get(k).map_or("the end of the file".into(), |f| format!("{f:?}"));
                    best = Some((
                        k,
                        format!(
                            "the 1000 Hz tone from frame {sa} plus the 500 Hz one from frame {sb} differs at frame {k}: got {got}, wanted {}",
                            want(k)
                        ),
                    ));
                }
            }
        }
    }
    let why = best.map_or("no second tone after the first".into(), |(_, w)| w);
    format!(
        "xtask: sound: mix bad: {why} (first sound at frame {first}, {} frames in the file)\n",
        frames.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav(frames: &[(i16, i16)], data_len: Option<u32>) -> Vec<u8> {
        let mut b = Vec::new();
        let n = (frames.len() * 4) as u32;
        b.extend_from_slice(b"RIFF");
        b.extend_from_slice(&(36 + n).to_le_bytes());
        b.extend_from_slice(b"WAVEfmt ");
        b.extend_from_slice(&16u32.to_le_bytes());
        for v in [1u16, 2] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&RATE.to_le_bytes());
        b.extend_from_slice(&(RATE * 4).to_le_bytes());
        for v in [4u16, 16] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(b"data");
        b.extend_from_slice(&data_len.unwrap_or(n).to_le_bytes());
        for &(l, r) in frames {
            b.extend_from_slice(&l.to_le_bytes());
            b.extend_from_slice(&r.to_le_bytes());
        }
        b
    }

    fn played(silence_before: usize, silence_after: usize) -> Vec<(i16, i16)> {
        let mut f = vec![(0, 0); silence_before];
        f.extend((0..TONE_FRAMES).map(|k| (tone(k), tone(k))));
        f.extend(vec![(0, 0); silence_after]);
        f
    }

    #[test]
    fn the_table_is_the_test_program_s() {
        let first: Vec<i16> = (0..13).map(tone).collect();
        assert_eq!(
            first,
            [0, 2139, 4240, 6270, 8192, 9974, 11585, 12998, 14189, 15137, 15826, 16244, 16384]
        );
        assert_eq!(tone(36), -16384);
    }

    #[test]
    fn a_whole_tone_passes() {
        let v = verdict(&wav(&played(960, 480), None));
        assert!(v.starts_with("xtask: sound: wav ok: 48000 frames of the 1000 Hz tone"), "{v}");
        assert!(v.contains("1000.0 Hz by zero crossings"), "{v}");
        assert!(v.contains("960 frames of silence before, 480 after"), "{v}");
        // A writer that never wrote the length: what is there counts.
        assert!(verdict(&wav(&played(0, 0), Some(0))).contains("wav ok"));
    }

    #[test]
    fn a_gap_fails() {
        let mut f = played(100, 0);
        // A period of silence in the middle, the rest later.
        f.splice(100 + 24000..100 + 24000, vec![(0, 0); 480]);
        let v = verdict(&wav(&f, None));
        assert!(v.contains("wav bad: the tone from frame 100 differs at its frame 24001"), "{v}");
    }

    #[test]
    fn a_dropped_period_fails() {
        let mut f = played(0, 0);
        f.drain(4800..4800 + 480);
        let v = verdict(&wav(&f, None));
        // 480 frames is ten cycles: dropping it keeps the phase, so the
        // tone ends early instead.
        assert!(v.contains("differs at its frame 47520: got the end of the file"), "{v}");
        let mut f = played(0, 0);
        f.drain(4800..4800 + 100);
        assert!(verdict(&wav(&f, None)).contains("differs at its frame 4800"));
    }

    #[test]
    fn a_wrong_format_or_nothing_fails() {
        assert!(verdict(b"nope").contains("not a WAV file"));
        assert!(verdict(&wav(&[(0, 0); 10], None)).contains("all silence"));
        let mut b = wav(&played(0, 0), None);
        b[24..28].copy_from_slice(&44100u32.to_le_bytes());
        assert!(verdict(&b).contains("44100 Hz"));
    }

    #[test]
    fn sound_after_the_tone_fails() {
        let mut f = played(0, 10);
        f[TONE_FRAMES + 5] = (3, 3);
        assert!(verdict(&wav(&f, None)).contains("sound after the tone, at its frame 48005"));
    }

    fn mixed(sa: usize, sb: usize, len: usize) -> Vec<(i16, i16)> {
        (0..len)
            .map(|k| {
                let v = at(tone_a, sa, k) + at(tone_b, sb, k);
                (v, v)
            })
            .collect()
    }

    #[test]
    fn two_tones_summed_pass() {
        for (sa, sb) in [(1000, 1300), (1300, 1000), (500, 500), (2, 0), (0, 7)] {
            let v = mix_verdict(&wav(&mixed(sa, sb, 60000), None));
            assert!(v.starts_with("xtask: sound: mix ok:"), "{sa} {sb}: {v}");
            assert!(v.contains(&format!("(from frame {sa})")), "{v}");
            assert!(v.contains(&format!("(from frame {sb})")), "{v}");
        }
    }

    #[test]
    fn a_mix_glitch_fails() {
        let mut f = mixed(1000, 1200, 60000);
        f[30000] = (0, 0);
        let v = mix_verdict(&wav(&f, None));
        assert!(v.contains("mix bad:") && v.contains("differs at frame 30000"), "{v}");
        // One program's period lost (a gap in one tone only).
        let mut f = mixed(1000, 1200, 60000);
        for k in 20000..20480 {
            let v = at(tone_a, 1000, k);
            f[k] = (v, v);
        }
        assert!(mix_verdict(&wav(&f, None)).contains("mix bad:"));
    }

    #[test]
    fn tones_one_after_the_other_fail() {
        let v = mix_verdict(&wav(&mixed(0, TONE_FRAMES + 100, 2 * TONE_FRAMES + 200), None));
        assert!(v.contains("overlap only 0 frames"), "{v}");
        // One tone alone is no mix.
        let one: Vec<_> = (0..50000).map(|k| (at(tone_a, 10, k), at(tone_a, 10, k))).collect();
        assert!(mix_verdict(&wav(&one, None)).contains("mix bad:"));
        // Cut short.
        assert!(mix_verdict(&wav(&mixed(0, 100, 30000), None)).contains("mix bad:"));
    }
}
