//! The virtio sound device's messages (virtio 1.2, "Sound Device",
//! OASIS; THIRD_PARTY.md): plain data, encoded and decoded here so the
//! driver (`super::Sound`) and its fake device (`tests.rs`) share them.
//! All fields are little-endian.

/// Request and event codes, and the status codes answers carry.
pub const R_JACK_INFO: u32 = 1;
pub const R_PCM_INFO: u32 = 0x0100;
pub const R_PCM_SET_PARAMS: u32 = 0x0101;
pub const R_PCM_PREPARE: u32 = 0x0102;
pub const R_PCM_RELEASE: u32 = 0x0103;
pub const R_PCM_START: u32 = 0x0104;
pub const R_PCM_STOP: u32 = 0x0105;
pub const R_CHMAP_INFO: u32 = 0x0200;
pub const EVT_JACK_CONNECTED: u32 = 0x1000;
pub const EVT_JACK_DISCONNECTED: u32 = 0x1001;
pub const EVT_PCM_PERIOD_ELAPSED: u32 = 0x1100;
pub const EVT_PCM_XRUN: u32 = 0x1101;
pub const S_OK: u32 = 0x8000;
pub const S_BAD_MSG: u32 = 0x8001;
pub const S_NOT_SUPP: u32 = 0x8002;
pub const S_IO_ERR: u32 = 0x8003;

/// Directions (`VIRTIO_SND_D_*`).
pub const D_OUTPUT: u8 = 0;
pub const D_INPUT: u8 = 1;

/// PCM features (`VIRTIO_SND_PCM_F_*`, bit numbers).
pub const PCM_F_EVT_XRUNS: u32 = 4;

/// Sample formats (`VIRTIO_SND_PCM_FMT_*`) gala uses.
pub const FMT_U8: u8 = 4;
pub const FMT_S16: u8 = 5;
pub const FMT_S24: u8 = 15;
pub const FMT_S32: u8 = 17;
pub const FMT_FLOAT: u8 = 19;

/// The frame rates of `VIRTIO_SND_PCM_RATE_*`, by index.
pub const RATES: [u32; 14] = [
    5512, 8000, 11025, 16000, 22050, 32000, 44100, 48000, 64000, 88200, 96000, 176400, 192000,
    384000,
];

/// Sizes of the structures.
pub const HDR: usize = 4;
pub const QUERY_INFO: usize = 16;
pub const JACK_INFO: usize = 24;
pub const PCM_INFO: usize = 32;
pub const CHMAP_INFO: usize = 24;
pub const SET_PARAMS: usize = 24;
pub const PCM_HDR: usize = 8;
pub const XFER: usize = 4;
pub const STATUS: usize = 8;
pub const EVENT: usize = 8;
/// The most channel positions a map has.
pub const CHMAP_MAX: usize = 18;

/// The device configuration's fields (offsets).
pub const CONFIG_JACKS: u16 = 0;
pub const CONFIG_STREAMS: u16 = 4;
pub const CONFIG_CHMAPS: u16 = 8;

pub fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// `virtio_snd_query_info`: `count` items of `size` bytes from `start`.
pub fn query_info(code: u32, start: u32, count: u32, size: u32) -> [u8; QUERY_INFO] {
    let mut b = [0; QUERY_INFO];
    put32(&mut b, 0, code);
    put32(&mut b, 4, start);
    put32(&mut b, 8, count);
    put32(&mut b, 12, size);
    b
}

/// `virtio_snd_pcm_hdr`: PREPARE, RELEASE, START, STOP of `stream`.
pub fn pcm_hdr(code: u32, stream: u32) -> [u8; PCM_HDR] {
    let mut b = [0; PCM_HDR];
    put32(&mut b, 0, code);
    put32(&mut b, 4, stream);
    b
}

/// What a stream is set to (`virtio_snd_pcm_set_params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub buffer_bytes: u32,
    pub period_bytes: u32,
    pub features: u32,
    pub channels: u8,
    pub format: u8,
    /// An index into RATES.
    pub rate: u8,
}

pub fn set_params(stream: u32, p: &Params) -> [u8; SET_PARAMS] {
    let mut b = [0; SET_PARAMS];
    put32(&mut b, 0, R_PCM_SET_PARAMS);
    put32(&mut b, 4, stream);
    put32(&mut b, 8, p.buffer_bytes);
    put32(&mut b, 12, p.period_bytes);
    put32(&mut b, 16, p.features);
    b[20] = p.channels;
    b[21] = p.format;
    b[22] = p.rate;
    b
}

/// Decodes a SET_PARAMS request (the fake device's side).
pub fn parse_set_params(b: &[u8]) -> Option<(u32, Params)> {
    (b.len() >= SET_PARAMS).then(|| {
        (
            le32(b, 4),
            Params {
                buffer_bytes: le32(b, 8),
                period_bytes: le32(b, 12),
                features: le32(b, 16),
                channels: b[20],
                format: b[21],
                rate: b[22],
            },
        )
    })
}

/// One PCM stream as the device describes it (`virtio_snd_pcm_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcmInfo {
    pub nid: u32,
    pub features: u32,
    pub formats: u64,
    pub rates: u64,
    pub direction: u8,
    pub channels_min: u8,
    pub channels_max: u8,
}

pub fn parse_pcm_info(b: &[u8]) -> PcmInfo {
    PcmInfo {
        nid: le32(b, 0),
        features: le32(b, 4),
        formats: le64(b, 8),
        rates: le64(b, 16),
        direction: b.get(24).copied().unwrap_or(0),
        channels_min: b.get(25).copied().unwrap_or(0),
        channels_max: b.get(26).copied().unwrap_or(0),
    }
}

pub fn encode_pcm_info(i: &PcmInfo) -> [u8; PCM_INFO] {
    let mut b = [0; PCM_INFO];
    put32(&mut b, 0, i.nid);
    put32(&mut b, 4, i.features);
    b[8..16].copy_from_slice(&i.formats.to_le_bytes());
    b[16..24].copy_from_slice(&i.rates.to_le_bytes());
    b[24] = i.direction;
    b[25] = i.channels_min;
    b[26] = i.channels_max;
    b
}

/// One jack (`virtio_snd_jack_info`): its HDA pin configuration and
/// whether something is plugged in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JackInfo {
    pub nid: u32,
    pub defconf: u32,
    pub connected: bool,
}

pub fn parse_jack_info(b: &[u8]) -> JackInfo {
    JackInfo { nid: le32(b, 0), defconf: le32(b, 8), connected: b.get(16) == Some(&1) }
}

pub fn encode_jack_info(j: &JackInfo) -> [u8; JACK_INFO] {
    let mut b = [0; JACK_INFO];
    put32(&mut b, 0, j.nid);
    put32(&mut b, 8, j.defconf);
    b[16] = u8::from(j.connected);
    b
}

/// One channel map (`virtio_snd_chmap_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChmapInfo {
    pub nid: u32,
    pub direction: u8,
    pub channels: u8,
    pub positions: [u8; CHMAP_MAX],
}

pub fn parse_chmap_info(b: &[u8]) -> ChmapInfo {
    let mut positions = [0; CHMAP_MAX];
    if let Some(p) = b.get(6..6 + CHMAP_MAX) {
        positions.copy_from_slice(p);
    }
    ChmapInfo {
        nid: le32(b, 0),
        direction: b.get(4).copied().unwrap_or(0),
        channels: b.get(5).copied().unwrap_or(0).min(CHMAP_MAX as u8),
        positions,
    }
}

pub fn encode_chmap_info(c: &ChmapInfo) -> [u8; CHMAP_INFO] {
    let mut b = [0; CHMAP_INFO];
    put32(&mut b, 0, c.nid);
    b[4] = c.direction;
    b[5] = c.channels;
    b[6..].copy_from_slice(&c.positions);
    b
}

/// A sample format as programs name it (WAVEFORMATEX's bits per sample,
/// integer or IEEE float): the device's format, and the bytes one
/// sample takes in a frame.
pub fn format_for(bits: u16, float: bool) -> Option<(u8, u32)> {
    match (bits, float) {
        (8, false) => Some((FMT_U8, 1)),
        (16, false) => Some((FMT_S16, 2)),
        // 24 valid bits in a 32-bit container (WAVE_FORMAT_EXTENSIBLE's
        // usual 24-bit layout; packed 24-bit is not offered).
        (24, false) => Some((FMT_S24, 4)),
        (32, false) => Some((FMT_S32, 4)),
        (32, true) => Some((FMT_FLOAT, 4)),
        _ => None,
    }
}

/// The index of `hz` in RATES.
pub fn rate_index(hz: u32) -> Option<u8> {
    RATES.iter().position(|&r| r == hz).map(|i| i as u8)
}

/// A name for a status code (logs, events).
pub fn status_name(code: u32) -> &'static str {
    match code {
        S_OK => "OK",
        S_BAD_MSG => "BAD_MSG",
        S_NOT_SUPP => "NOT_SUPP",
        S_IO_ERR => "IO_ERR",
        _ => "unknown status",
    }
}

/// A name for a request code (logs, events).
pub fn request_name(code: u32) -> &'static str {
    match code {
        R_JACK_INFO => "JACK_INFO",
        R_PCM_INFO => "PCM_INFO",
        R_PCM_SET_PARAMS => "PCM_SET_PARAMS",
        R_PCM_PREPARE => "PCM_PREPARE",
        R_PCM_RELEASE => "PCM_RELEASE",
        R_PCM_START => "PCM_START",
        R_PCM_STOP => "PCM_STOP",
        R_CHMAP_INFO => "CHMAP_INFO",
        _ => "unknown request",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_are_the_specification_s() {
        let p = Params {
            buffer_bytes: 7680,
            period_bytes: 1920,
            features: 1 << PCM_F_EVT_XRUNS,
            channels: 2,
            format: FMT_S16,
            rate: 7,
        };
        let b = set_params(3, &p);
        assert_eq!(&b[..8], &[0x01, 0x01, 0, 0, 3, 0, 0, 0]);
        assert_eq!(le32(&b, 8), 7680);
        assert_eq!(le32(&b, 12), 1920);
        assert_eq!(&b[20..24], &[2, 5, 7, 0]);
        assert_eq!(parse_set_params(&b), Some((3, p)));
        assert_eq!(query_info(R_PCM_INFO, 0, 2, 32), {
            let mut q = [0u8; 16];
            q[0] = 0;
            q[1] = 1;
            q[8] = 2;
            q[12] = 32;
            q
        });
        let info = PcmInfo {
            nid: 1,
            features: 1 << PCM_F_EVT_XRUNS,
            formats: 1 << FMT_S16,
            rates: 1 << 7,
            direction: D_INPUT,
            channels_min: 1,
            channels_max: 2,
        };
        let e = encode_pcm_info(&info);
        assert_eq!(e[24..27], [1, 1, 2]);
        assert_eq!(parse_pcm_info(&e), info);
        let c = ChmapInfo { nid: 0, direction: 0, channels: 2, positions: [0; 18] };
        assert_eq!(parse_chmap_info(&encode_chmap_info(&c)), c);
        let j = JackInfo { nid: 0, defconf: 0x0101_0010, connected: true };
        assert_eq!(parse_jack_info(&encode_jack_info(&j)), j);
    }

    #[test]
    fn formats_and_rates() {
        assert_eq!(format_for(16, false), Some((FMT_S16, 2)));
        assert_eq!(format_for(32, true), Some((FMT_FLOAT, 4)));
        assert_eq!(format_for(24, false), Some((FMT_S24, 4)));
        assert_eq!(format_for(64, true), None);
        assert_eq!(rate_index(48000), Some(7));
        assert_eq!(rate_index(44100), Some(6));
        assert_eq!(rate_index(12345), None);
    }
}
