//! The driver against a fake virtio sound device: a host-side model of
//! the device (its jacks, streams and channel maps, each stream's
//! lifecycle as the specification gives it, the tx and rx queues, events,
//! resets) that decodes the driver's requests and answers them, and that
//! a test "plays" and "records" through.

use super::driver::*;
use super::proto::{self, ChmapInfo, JackInfo, PcmInfo};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const SLOTS: u16 = 8;
const MAX_PERIOD: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Life {
    Idle,
    Params,
    Prepared,
    Running,
    Stopped,
}

#[derive(Default)]
struct Dev {
    pcm: Vec<PcmInfo>,
    jacks: Vec<JackInfo>,
    chmaps: Vec<ChmapInfo>,
    life: Vec<Option<Life>>,
    params: Vec<Option<proto::Params>>,
    /// Requests seen, by code and stream.
    requests: Vec<(u32, u32)>,
    /// tx messages the device holds: (slot, stream, frames).
    tx: VecDeque<(u16, u32, Vec<u8>)>,
    tx_done: VecDeque<(u16, u32)>,
    /// What each stream played, in order.
    played: Vec<Vec<u8>>,
    /// rx messages the device holds: (slot, stream, room).
    rx: VecDeque<(u16, u32, usize)>,
    rx_done: VecDeque<(u16, Vec<u8>, u32)>,
    events: VecDeque<(u32, u32)>,
    /// Reset under the driver: requests fail until reinit.
    reset: bool,
    reinits: u32,
    /// Answer this request with this status once.
    fail: Option<(u32, u32)>,
    used_slots_tx: Vec<bool>,
    used_slots_rx: Vec<bool>,
}

impl Dev {
    fn handle(&mut self, req: &[u8], resp: &mut [u8]) -> usize {
        let code = proto::le32(req, 0);
        let stream = proto::le32(req, 4);
        let answer = |s: u32, resp: &mut [u8]| {
            resp[..4].copy_from_slice(&s.to_le_bytes());
            proto::HDR
        };
        if let Some((c, s)) = self.fail
            && c == code
        {
            self.fail = None;
            return answer(s, resp);
        }
        match code {
            proto::R_JACK_INFO | proto::R_PCM_INFO | proto::R_CHMAP_INFO => {
                let (start, count, size) =
                    (proto::le32(req, 4), proto::le32(req, 8), proto::le32(req, 12) as usize);
                let items: Vec<Vec<u8>> = match code {
                    proto::R_JACK_INFO => {
                        self.jacks.iter().map(|j| proto::encode_jack_info(j).to_vec()).collect()
                    }
                    proto::R_PCM_INFO => {
                        self.pcm.iter().map(|p| proto::encode_pcm_info(p).to_vec()).collect()
                    }
                    _ => self.chmaps.iter().map(|c| proto::encode_chmap_info(c).to_vec()).collect(),
                };
                if (start + count) as usize > items.len()
                    || resp.len() < proto::HDR + count as usize * size
                {
                    return answer(proto::S_BAD_MSG, resp);
                }
                for (i, item) in items[start as usize..(start + count) as usize].iter().enumerate()
                {
                    let at = proto::HDR + i * size;
                    resp[at..at + size].copy_from_slice(&item[..size]);
                }
                answer(proto::S_OK, resp);
                proto::HDR + count as usize * size
            }
            _ => {
                self.requests.push((code, stream));
                let s = stream as usize;
                if s >= self.pcm.len() {
                    return answer(proto::S_BAD_MSG, resp);
                }
                let life = self.life[s].unwrap_or(Life::Idle);
                let next = match (code, life) {
                    (proto::R_PCM_SET_PARAMS, Life::Idle | Life::Params | Life::Prepared) => {
                        let Some((_, p)) = proto::parse_set_params(req) else {
                            return answer(proto::S_BAD_MSG, resp);
                        };
                        let info = self.pcm[s];
                        if p.buffer_bytes % p.period_bytes != 0
                            || info.formats & 1 << p.format == 0
                            || info.rates & 1 << p.rate == 0
                            || p.channels < info.channels_min
                            || p.channels > info.channels_max
                        {
                            return answer(proto::S_NOT_SUPP, resp);
                        }
                        self.params[s] = Some(p);
                        Life::Params
                    }
                    (proto::R_PCM_PREPARE, Life::Params | Life::Prepared) => Life::Prepared,
                    (proto::R_PCM_START, Life::Prepared | Life::Stopped) => Life::Running,
                    (proto::R_PCM_STOP, Life::Running) => Life::Stopped,
                    (proto::R_PCM_RELEASE, Life::Prepared | Life::Stopped) => {
                        // Every message of the stream comes back first.
                        while let Some(i) = self.tx.iter().position(|m| m.1 == stream) {
                            let (slot, st, _) = self.tx.remove(i).unwrap();
                            self.tx_done.push_back((slot, st));
                        }
                        while let Some(i) = self.rx.iter().position(|m| m.1 == stream) {
                            let (slot, _, _) = self.rx.remove(i).unwrap();
                            self.rx_done.push_back((slot, Vec::new(), proto::S_OK));
                        }
                        Life::Idle
                    }
                    _ => return answer(proto::S_BAD_MSG, resp),
                };
                self.life[s] = Some(next);
                answer(proto::S_OK, resp)
            }
        }
    }

    /// The device plays `n` of the tx messages it holds.
    fn play(&mut self, n: usize) {
        for _ in 0..n {
            let Some((slot, stream, data)) = self.tx.pop_front() else { return };
            assert_eq!(self.life[stream as usize], Some(Life::Running), "played while not running");
            self.played[stream as usize].extend_from_slice(&data);
            self.tx_done.push_back((slot, stream));
        }
    }

    /// The device fills `n` rx messages, byte i of the stream's capture
    /// being `i as u8`.
    fn record(&mut self, n: usize, counter: &mut u64) {
        for _ in 0..n {
            let Some((slot, stream, room)) = self.rx.pop_front() else { return };
            assert_eq!(self.life[stream as usize], Some(Life::Running));
            let data: Vec<u8> = (0..room)
                .map(|_| {
                    *counter += 1;
                    (*counter - 1) as u8
                })
                .collect();
            self.rx_done.push_back((slot, data, proto::S_OK));
        }
    }
}

#[derive(Clone)]
struct Fake(Rc<RefCell<Dev>>);

impl Transport for Fake {
    fn control(&mut self, req: &[u8], resp: &mut [u8]) -> Result<usize, TransportError> {
        let mut d = self.0.borrow_mut();
        if d.reset {
            return Err(TransportError::DeviceReset);
        }
        Ok(d.handle(req, resp))
    }
    fn config_u32(&self, offset: u16) -> u32 {
        let d = self.0.borrow();
        match offset {
            proto::CONFIG_JACKS => d.jacks.len() as u32,
            proto::CONFIG_STREAMS => d.pcm.len() as u32,
            proto::CONFIG_CHMAPS => d.chmaps.len() as u32,
            _ => 0,
        }
    }
    fn needs_reset(&self) -> bool {
        self.0.borrow().reset
    }
    fn reinit(&mut self) -> Result<(), TransportError> {
        let mut d = self.0.borrow_mut();
        d.reset = false;
        d.reinits += 1;
        d.tx.clear();
        d.rx.clear();
        d.tx_done.clear();
        d.rx_done.clear();
        d.used_slots_tx.iter_mut().for_each(|s| *s = false);
        d.used_slots_rx.iter_mut().for_each(|s| *s = false);
        d.life.iter_mut().for_each(|l| *l = None);
        Ok(())
    }
    fn io_slots(&self, _input: bool) -> u16 {
        SLOTS
    }
    fn max_period_bytes(&self) -> usize {
        MAX_PERIOD
    }
    fn post_tx(&mut self, stream: u32, data: &[u8]) -> Result<u16, TransportError> {
        let mut d = self.0.borrow_mut();
        let slot = d.used_slots_tx.iter().position(|u| !u).ok_or(TransportError::NoSlot)?;
        d.used_slots_tx[slot] = true;
        d.tx.push_back((slot as u16, stream, data.to_vec()));
        Ok(slot as u16)
    }
    fn post_rx(&mut self, stream: u32, len: usize) -> Result<u16, TransportError> {
        let mut d = self.0.borrow_mut();
        let slot = d.used_slots_rx.iter().position(|u| !u).ok_or(TransportError::NoSlot)?;
        d.used_slots_rx[slot] = true;
        d.rx.push_back((slot as u16, stream, len));
        Ok(slot as u16)
    }
    fn pop_tx(&mut self) -> Option<(u16, u32, u32)> {
        let mut d = self.0.borrow_mut();
        let (slot, _) = d.tx_done.pop_front()?;
        d.used_slots_tx[usize::from(slot)] = false;
        Some((slot, proto::S_OK, 0))
    }
    fn pop_rx(&mut self, out: &mut [u8]) -> Option<(u16, usize, u32, u32)> {
        let mut d = self.0.borrow_mut();
        let (slot, data, status) = d.rx_done.pop_front()?;
        d.used_slots_rx[usize::from(slot)] = false;
        out[..data.len()].copy_from_slice(&data);
        Some((slot, data.len(), status, 0))
    }
    fn pop_event(&mut self) -> Option<(u32, u32)> {
        self.0.borrow_mut().events.pop_front()
    }
}

const S16: u64 = 1 << proto::FMT_S16;
const R48: u64 = 1 << 7;

/// QEMU's default: one playback and one capture stream, 1-2 channels,
/// S16 at 44.1 and 48 kHz (and more), a jack, a channel map.
fn device() -> (Fake, Sound<Fake>) {
    let dev = Dev {
        pcm: vec![
            PcmInfo {
                nid: 0,
                features: 0,
                formats: S16 | 1 << proto::FMT_FLOAT,
                rates: R48 | 1 << 6,
                direction: proto::D_OUTPUT,
                channels_min: 1,
                channels_max: 2,
            },
            PcmInfo {
                nid: 0,
                features: 0,
                formats: S16,
                rates: R48,
                direction: proto::D_INPUT,
                channels_min: 1,
                channels_max: 2,
            },
        ],
        jacks: vec![JackInfo { nid: 0, defconf: 0x0101_0010, connected: true }],
        chmaps: vec![ChmapInfo { nid: 0, direction: 0, channels: 2, positions: [0; 18] }],
        life: vec![None, None],
        params: vec![None, None],
        played: vec![Vec::new(), Vec::new()],
        used_slots_tx: vec![false; usize::from(SLOTS)],
        used_slots_rx: vec![false; usize::from(SLOTS)],
        ..Dev::default()
    };
    let fake = Fake(Rc::new(RefCell::new(dev)));
    let sound = Sound::start(fake.clone()).unwrap();
    (fake, sound)
}

const STEREO_48K: Format = Format { rate: 48000, channels: 2, bits: 16, float: false };
/// 10 ms of 48 kHz stereo 16-bit.
const PERIOD: u32 = 480;
const PERIOD_BYTES: usize = 480 * 4;

/// `n` bytes counting up from `from` (wrapping at 256).
fn bytes(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(|i| i as u8).collect()
}

#[test]
fn reads_what_the_device_has() {
    let (_, s) = device();
    assert_eq!(s.pcm.len(), 2);
    assert_eq!(s.pcm[1].direction, proto::D_INPUT);
    assert_eq!(s.jacks.len(), 1);
    assert!(s.jacks[0].connected);
    assert_eq!(s.chmaps[0].channels, 2);
}

#[test]
fn negotiation() {
    let (_, s) = device();
    let out = s.pcm[0];
    let ok = Sound::<Fake>::negotiate(&out, STEREO_48K, PERIOD, 4, MAX_PERIOD, SLOTS).unwrap();
    assert_eq!(ok.1, 4);
    assert_eq!(ok.0.period_bytes, 1920);
    assert_eq!(ok.0.buffer_bytes, 4 * 1920);
    assert_eq!((ok.0.format, ok.0.rate, ok.0.channels), (proto::FMT_S16, 7, 2));
    let float = Format { bits: 32, float: true, ..STEREO_48K };
    assert_eq!(Sound::<Fake>::negotiate(&out, float, PERIOD, 4, MAX_PERIOD, SLOTS).unwrap().1, 8);
    let bad = |f: Format, period: u32, periods: u32| {
        Sound::<Fake>::negotiate(&out, f, period, periods, MAX_PERIOD, SLOTS).err()
    };
    let ns = Some(Error::NotSupported);
    assert_eq!(bad(Format { rate: 12345, ..STEREO_48K }, PERIOD, 4), ns);
    assert_eq!(bad(Format { rate: 96000, ..STEREO_48K }, PERIOD, 4), ns);
    assert_eq!(bad(Format { bits: 24, ..STEREO_48K }, PERIOD, 4), ns);
    assert_eq!(bad(Format { channels: 6, ..STEREO_48K }, PERIOD, 4), ns);
    assert_eq!(bad(Format { channels: 0, ..STEREO_48K }, PERIOD, 4), ns);
    assert_eq!(bad(STEREO_48K, PERIOD, 1), ns);
    assert_eq!(bad(STEREO_48K, PERIOD, 9), ns, "more periods than slots");
    assert_eq!(bad(STEREO_48K, 2048, 4), ns, "a period larger than a slot");
    assert_eq!(bad(STEREO_48K, 0, 4), ns);
}

#[test]
fn ring_wraps() {
    let mut r = Ring::new(10).unwrap();
    assert_eq!(r.push(&[1, 2, 3, 4, 5, 6, 7]), 7);
    let mut out = [0; 5];
    assert_eq!(r.pop(&mut out), 5);
    assert_eq!(out, [1, 2, 3, 4, 5]);
    // 2 left; 8 of 9 fit, across the end.
    assert_eq!(r.push(&[8, 9, 10, 11, 12, 13, 14, 15, 16]), 8);
    assert_eq!(r.room(), 0);
    let mut all = [0; 10];
    assert_eq!(r.pop(&mut all), 10);
    assert_eq!(all, [6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    assert!(r.is_empty());
    assert_eq!(r.pop(&mut all), 0);
}

#[test]
fn playback_in_periods_without_gaps() {
    let (fake, mut s) = device();
    s.open(0, STEREO_48K, PERIOD, 4, 7).unwrap();
    assert_eq!(fake.0.borrow().life[0], Some(Life::Prepared));
    // A period and a half: one goes to the device before the start.
    let data = bytes(0, 6 * PERIOD_BYTES);
    assert_eq!(s.write(0, &data[..PERIOD_BYTES * 3 / 2]).unwrap(), PERIOD_BYTES * 3 / 2);
    assert_eq!(fake.0.borrow().tx.len(), 1);
    // The buffer is four periods: the rest of four fit, no more.
    let n = s.write(0, &data[PERIOD_BYTES * 3 / 2..]).unwrap();
    assert_eq!(n, PERIOD_BYTES * 5 / 2);
    assert_eq!(s.stream(0).unwrap().room_frames(), 0);
    assert_eq!(fake.0.borrow().tx.len(), 4);
    s.start_stream(0).unwrap();
    assert_eq!(s.start_stream(0), Err(Error::WrongState));
    fake.0.borrow_mut().play(2);
    assert_eq!(s.poll(), 1);
    let st = s.stream(0).unwrap();
    assert_eq!((st.device_frames, st.program_frames, st.room_frames()), (960, 1920, 960));
    assert_eq!(st.underruns, 0);
    assert_eq!(s.write(0, &data[4 * PERIOD_BYTES..]).unwrap(), 2 * PERIOD_BYTES);
    fake.0.borrow_mut().play(4);
    s.poll();
    assert_eq!(fake.0.borrow().played[0], data, "every byte played once, in order");
    let st = s.stream(0).unwrap();
    assert_eq!(st.device_frames, 6 * u64::from(PERIOD));
    // It played all it was given: the device starved, at the end.
    assert_eq!((st.underruns, st.first_underrun), (1, Some(2880)));
    s.poll();
    assert_eq!(s.stream(0).unwrap().underruns, 1, "counted once per starvation");
    assert_eq!(s.stats.periods_played, 6);
}

#[test]
fn an_underrun_in_the_middle() {
    let (fake, mut s) = device();
    s.open(0, STEREO_48K, PERIOD, 2, 7).unwrap();
    s.write(0, &bytes(0, 2 * PERIOD_BYTES)).unwrap();
    s.start_stream(0).unwrap();
    fake.0.borrow_mut().play(2);
    s.poll();
    s.write(0, &bytes(0, PERIOD_BYTES)).unwrap();
    fake.0.borrow_mut().play(1);
    s.poll();
    let st = s.stream(0).unwrap();
    assert_eq!((st.underruns, st.first_underrun), (2, Some(960)));
}

#[test]
fn capture() {
    let (fake, mut s) = device();
    s.open(1, STEREO_48K, PERIOD, 4, 9).unwrap();
    assert_eq!(s.write(1, &[0; 4]), Err(Error::WrongState));
    // Nothing is asked of the device before the start.
    assert!(fake.0.borrow().rx.is_empty());
    s.start_stream(1).unwrap();
    assert_eq!(fake.0.borrow().rx.len(), 4);
    let mut counter = 0;
    fake.0.borrow_mut().record(2, &mut counter);
    assert_eq!(s.poll(), 2);
    // Reposted at once.
    assert_eq!(fake.0.borrow().rx.len(), 4);
    let mut out = vec![0; 3 * PERIOD_BYTES];
    // Whole frames only.
    assert_eq!(s.read(1, &mut out[..7]).unwrap(), 4);
    assert_eq!(s.read(1, &mut out[4..]).unwrap(), 2 * PERIOD_BYTES - 4);
    assert_eq!(out[..2 * PERIOD_BYTES], bytes(0, 2 * PERIOD_BYTES)[..]);
    let st = s.stream(1).unwrap();
    assert_eq!((st.device_frames, st.program_frames, st.queued_frames()), (960, 960, 0));
    // The program reads nothing for six periods: two are dropped.
    for _ in 0..6 {
        fake.0.borrow_mut().record(1, &mut counter);
        s.poll();
    }
    let st = s.stream(1).unwrap();
    assert_eq!(st.overrun_frames, 960);
    assert_eq!(st.queued_frames(), 4 * u64::from(PERIOD));
    assert_eq!(s.stats.periods_captured, 8);
}

#[test]
fn one_open_per_stream_and_close_releases() {
    let (fake, mut s) = device();
    assert_eq!(s.open(5, STEREO_48K, PERIOD, 4, 1), Err(Error::NoStream));
    s.open(0, STEREO_48K, PERIOD, 4, 1).unwrap();
    assert_eq!(s.open(0, STEREO_48K, PERIOD, 4, 2), Err(Error::Busy));
    s.write(0, &bytes(0, 4 * PERIOD_BYTES)).unwrap();
    s.start_stream(0).unwrap();
    fake.0.borrow_mut().play(1);
    s.close(0).unwrap();
    let d = fake.0.borrow();
    let codes: Vec<u32> = d.requests.iter().map(|r| r.0).collect();
    assert_eq!(
        codes,
        [
            proto::R_PCM_SET_PARAMS,
            proto::R_PCM_PREPARE,
            proto::R_PCM_START,
            proto::R_PCM_STOP,
            proto::R_PCM_RELEASE
        ]
    );
    // Every slot came back.
    assert!(d.used_slots_tx.iter().all(|u| !u));
    drop(d);
    assert!(s.stream(0).is_none());
    s.open(0, STEREO_48K, PERIOD, 4, 2).unwrap();
}

#[test]
fn device_errors_are_reported() {
    let (fake, mut s) = device();
    fake.0.borrow_mut().fail = Some((proto::R_PCM_SET_PARAMS, proto::S_NOT_SUPP));
    assert_eq!(s.open(0, STEREO_48K, PERIOD, 4, 1), Err(Error::Device(proto::S_NOT_SUPP)));
    assert_eq!(s.stats.errors, 1);
    assert_eq!(
        s.stats.last_error,
        Some((proto::R_PCM_SET_PARAMS, Error::Device(proto::S_NOT_SUPP)))
    );
    assert!(s.stream(0).is_none(), "a stream the device refused is not open");
    s.open(0, STEREO_48K, PERIOD, 4, 1).unwrap();
}

#[test]
fn a_reset_device_is_set_up_again() {
    let (fake, mut s) = device();
    s.open(0, STEREO_48K, PERIOD, 4, 1).unwrap();
    s.write(0, &bytes(0, 4 * PERIOD_BYTES)).unwrap();
    s.start_stream(0).unwrap();
    fake.0.borrow_mut().play(1);
    s.poll();
    fake.0.borrow_mut().reset = true;
    s.poll();
    let d = fake.0.borrow();
    assert_eq!(d.reinits, 1);
    assert_eq!(d.life[0], Some(Life::Running));
    let tail: Vec<u32> = d.requests.iter().rev().take(3).map(|r| r.0).collect();
    assert_eq!(tail, [proto::R_PCM_START, proto::R_PCM_PREPARE, proto::R_PCM_SET_PARAMS]);
    drop(d);
    let st = s.stream(0).unwrap();
    assert_eq!(st.lost_frames, 3 * u64::from(PERIOD));
    assert_eq!(st.device_frames, st.program_frames);
    assert_eq!(st.state, State::Running);
    assert_eq!(s.stats.resets, 1);
    // It plays again.
    s.write(0, &bytes(0, PERIOD_BYTES)).unwrap();
    assert_eq!(fake.0.borrow().tx.len(), 1);
}

#[test]
fn events() {
    let (fake, mut s) = device();
    s.open(0, STEREO_48K, PERIOD, 4, 1).unwrap();
    fake.0.borrow_mut().events.push_back((proto::EVT_PCM_XRUN, 0));
    fake.0.borrow_mut().events.push_back((proto::EVT_JACK_DISCONNECTED, 0));
    s.poll();
    assert_eq!(s.stream(0).unwrap().device_xruns, 1);
    assert_eq!(s.stats.device_xruns, 1);
    assert!(!s.jacks[0].connected);
}

#[test]
fn stop_and_start_again() {
    let (fake, mut s) = device();
    s.open(0, STEREO_48K, PERIOD, 4, 1).unwrap();
    assert_eq!(s.stop_stream(0), Err(Error::WrongState));
    s.write(0, &bytes(0, 2 * PERIOD_BYTES)).unwrap();
    s.start_stream(0).unwrap();
    s.stop_stream(0).unwrap();
    assert_eq!(fake.0.borrow().life[0], Some(Life::Stopped));
    s.start_stream(0).unwrap();
    fake.0.borrow_mut().play(2);
    s.poll();
    assert_eq!(fake.0.borrow().played[0], bytes(0, 2 * PERIOD_BYTES));
}
