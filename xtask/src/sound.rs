//! The sound scenarios' check (ROADMAP SND): QEMU's `wav` audiodev writes
//! everything the guest's virtio-sound device played to a WAV file, and
//! this reads it back and compares it with what `user/sound_test` plays:
//! one second (48000 frames) of a 1000 Hz sine, 48 kHz, 16-bit stereo,
//! `round(16384 sin(2 pi k / 48))` on both channels, sample for sample.
//! A gap, a repeated or dropped period, a wrong rate or format all show
//! as the first frame that differs; the zero crossings say what frequency
//! the file holds, which tells a wrong rate from a glitch.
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
}
