//! The virtio sound driver's logic (virtio 1.2 "Sound Device"): what the
//! device has (jacks, PCM streams, channel maps), each stream's life
//! (SET_PARAMS, PREPARE, START, STOP, RELEASE) and its data, one period
//! per I/O message on the tx queue (playback) or the rx queue (capture).
//!
//! The device is reached through [`Transport`], so all of this runs on the
//! host against a fake device (`tests.rs`); the kernel's transport is
//! modern virtio-pci (`super::pci`). Nothing here waits: the `sound`
//! thread calls [`Sound::poll`] every few milliseconds while a stream
//! runs, and the program's calls push and pull frames through a stream's
//! ring.
//!
//! The period model: a stream's buffer is `periods` periods of
//! `period_frames` frames. A playing stream's frames go from the
//! program into the ring, and from the ring to the device a whole period
//! at a time, as soon as one is there; the device gives each message back
//! once it has played it, which is the stream's position. A capturing
//! stream keeps one empty message per period at the device, and each one
//! it fills goes into the ring for the program to read. What the program
//! may still write is the buffer less what is written and not yet
//! played, as WASAPI's padding counts it.

/// The kernel's log (host unit tests have no serial port to write to).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        crate::$level!($($arg)*);
        #[cfg(test)]
        let _ = format_args!($($arg)*);
    };
}

use super::proto::{self, ChmapInfo, JackInfo, Params, PcmInfo};
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

/// Why the transport could not carry a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// No answer in time.
    Timeout,
    /// The device gave up or was reset (DRIVER_OK gone).
    DeviceReset,
    /// The request (or its answer) does not fit the queue's buffer.
    TooLarge,
    /// No free slot on the queue, or the queue is not set up.
    NoSlot,
}

/// The device as the driver sees it: the control queue (a request and
/// its answer), the tx and rx queues (one period per slot), the event
/// queue (the transport keeps it filled) and the configuration.
pub trait Transport {
    /// Sends `req` on the control queue and waits for the answer, written
    /// into `resp`; how many bytes the device wrote.
    fn control(&mut self, req: &[u8], resp: &mut [u8]) -> Result<usize, TransportError>;
    fn config_u32(&self, offset: u16) -> u32;
    /// Whether the device must be set up again.
    fn needs_reset(&self) -> bool;
    /// Resets the device and sets it up again (same queues, emptied).
    fn reinit(&mut self) -> Result<(), TransportError>;
    /// The slots of the tx (`input` false) or rx queue.
    fn io_slots(&self, input: bool) -> u16;
    /// The most PCM bytes one slot carries.
    fn max_period_bytes(&self) -> usize;
    /// Posts `data` for `stream` on the tx queue; the slot it took.
    fn post_tx(&mut self, stream: u32, data: &[u8]) -> Result<u16, TransportError>;
    /// Posts room for `len` bytes of `stream`'s frames on the rx queue.
    fn post_rx(&mut self, stream: u32, len: usize) -> Result<u16, TransportError>;
    /// The next tx slot the device is done with: (slot, status, latency
    /// in bytes).
    fn pop_tx(&mut self) -> Option<(u16, u32, u32)>;
    /// The next rx slot the device filled: (slot, frames' bytes copied
    /// into `out`, status, latency in bytes).
    fn pop_rx(&mut self, out: &mut [u8]) -> Option<(u16, usize, u32, u32)>;
    /// The next event (its code and data); the transport gives the
    /// device the buffer back.
    fn pop_event(&mut self) -> Option<(u32, u32)>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Transport(TransportError),
    /// The device answered a request with this status.
    Device(u32),
    NoMemory,
    /// No such stream on the device.
    NoStream,
    /// The stream is open already (one open per device stream).
    Busy,
    /// A format, rate, channel count or period the stream cannot take.
    NotSupported,
    /// Not in a state the request is for (a write to a capture stream,
    /// a start of a started one).
    WrongState,
    /// The device was reset and the stream could not be set up again.
    Lost,
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

/// The most items of each kind read from the device.
pub const MAX_ITEMS: u32 = 16;
/// The most PCM streams the driver drives (stream ids are bits of a
/// u64 mask in [`Sound::poll`]'s answer).
pub const MAX_STREAMS: usize = 16;
/// The fewest and most periods in a stream's buffer.
pub const MIN_PERIODS: u32 = 2;
pub const MAX_PERIODS: u32 = 16;

/// A format a program asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub rate: u32,
    pub channels: u8,
    pub bits: u16,
    pub float: bool,
}

/// What the driver counts (the state dump, the `sound:` line at the end
/// of a boot).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub commands: u64,
    pub errors: u64,
    pub resets: u64,
    pub periods_played: u64,
    pub periods_captured: u64,
    pub underruns: u64,
    pub overruns: u64,
    pub device_xruns: u64,
    pub io_errors: u64,
    /// The last failed command and why.
    pub last_error: Option<(u32, Error)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Set up and prepared; a playing stream may be given frames first.
    Prepared,
    Running,
    Stopped,
}

/// A byte ring: `head` bytes went in since it was made, `tail` came out.
pub struct Ring {
    buf: Vec<u8>,
    head: u64,
    tail: u64,
}

impl Ring {
    pub fn new(capacity: usize) -> Option<Self> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity).ok()?;
        buf.resize(capacity, 0);
        Some(Self { buf, head: 0, tail: 0 })
    }

    pub fn len(&self) -> usize {
        (self.head - self.tail) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    pub fn room(&self) -> usize {
        self.buf.len() - self.len()
    }

    /// Copies in as much of `data` as fits; how much.
    pub fn push(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.room());
        let cap = self.buf.len();
        if n == 0 {
            return 0;
        }
        let at = (self.head % cap as u64) as usize;
        let first = n.min(cap - at);
        self.buf[at..at + first].copy_from_slice(&data[..first]);
        self.buf[..n - first].copy_from_slice(&data[first..n]);
        self.head += n as u64;
        n
    }

    /// Copies out up to `out.len()` bytes; how many.
    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len());
        let cap = self.buf.len();
        if n == 0 {
            return 0;
        }
        let at = (self.tail % cap as u64) as usize;
        let first = n.min(cap - at);
        out[..first].copy_from_slice(&self.buf[at..at + first]);
        out[first..n].copy_from_slice(&self.buf[..n - first]);
        self.tail += n as u64;
        n
    }

    /// Lets everything in it go.
    pub fn clear(&mut self) {
        self.tail = self.head;
    }
}

/// An open stream.
pub struct Stream {
    pub id: u32,
    pub input: bool,
    pub format: Format,
    pub params: Params,
    pub frame_bytes: u32,
    pub period_frames: u32,
    pub periods: u32,
    pub state: State,
    /// Who opened it (the state dump).
    pub owner: u64,
    ring: Ring,
    /// Messages at the device.
    pub in_flight: u32,
    /// Playback: frames the program wrote. Capture: frames the program
    /// read.
    pub program_frames: u64,
    /// Playback: frames the device played. Capture: frames it captured
    /// (into the ring, or dropped when the ring was full).
    pub device_frames: u64,
    /// Playback: the device held none of the stream's messages while it
    /// ran (it starved), counted once per time it happened.
    pub underruns: u32,
    /// The played position where the first underrun happened.
    pub first_underrun: Option<u64>,
    starved: bool,
    fed: bool,
    /// Capture: frames dropped because the program left the ring full.
    pub overrun_frames: u64,
    /// The device's XRUN events for the stream.
    pub device_xruns: u32,
    /// Messages the device answered with IO_ERR.
    pub io_errors: u32,
    /// The device's latency in bytes, from its last answer.
    pub latency_bytes: u32,
    /// Frames lost in a device reset (in flight at the time).
    pub lost_frames: u64,
}

impl Stream {
    pub fn period_bytes(&self) -> usize {
        (self.period_frames * self.frame_bytes) as usize
    }

    pub fn buffer_frames(&self) -> u32 {
        self.period_frames * self.periods
    }

    /// Frames between the program and the device: playback, written and
    /// not yet played; capture, captured and not yet read.
    pub fn queued_frames(&self) -> u64 {
        if self.input {
            (self.ring.len() / self.frame_bytes as usize) as u64
        } else {
            self.program_frames - self.device_frames
        }
    }

    /// Frames the program may write now (playback).
    pub fn room_frames(&self) -> u64 {
        u64::from(self.buffer_frames()).saturating_sub(self.queued_frames())
    }
}

/// The driver. Field order matters: the transport is dropped first (the
/// kernel's resets the device), then the streams' memory.
pub struct Sound<T: Transport> {
    t: T,
    pub jacks: Vec<JackInfo>,
    pub pcm: Vec<PcmInfo>,
    pub chmaps: Vec<ChmapInfo>,
    streams: Vec<Option<Stream>>,
    /// Which stream each tx and rx slot carries.
    tx_owner: [Option<u32>; 64],
    rx_owner: [Option<u32>; 64],
    /// One period's bytes on their way between a ring and a slot.
    scratch: Vec<u8>,
    pub stats: Stats,
}

impl<T: Transport> Sound<T> {
    /// Takes over the device: reads what it has (jacks, streams, channel
    /// maps).
    pub fn start(t: T) -> Result<Self, Error> {
        let mut scratch = Vec::new();
        scratch.try_reserve_exact(t.max_period_bytes()).map_err(|_| Error::NoMemory)?;
        scratch.resize(t.max_period_bytes(), 0);
        let mut s = Self {
            t,
            jacks: Vec::new(),
            pcm: Vec::new(),
            chmaps: Vec::new(),
            streams: Vec::new(),
            tx_owner: [None; 64],
            rx_owner: [None; 64],
            scratch,
            stats: Stats::default(),
        };
        let jacks = s.t.config_u32(proto::CONFIG_JACKS).min(MAX_ITEMS);
        let streams = s.t.config_u32(proto::CONFIG_STREAMS).min(MAX_STREAMS as u32);
        let chmaps = s.t.config_u32(proto::CONFIG_CHMAPS).min(MAX_ITEMS);
        for raw in s.query(proto::R_JACK_INFO, jacks, proto::JACK_INFO)?.chunks(proto::JACK_INFO) {
            s.jacks.try_push(proto::parse_jack_info(raw)).map_err(|_| Error::NoMemory)?;
        }
        for raw in s.query(proto::R_PCM_INFO, streams, proto::PCM_INFO)?.chunks(proto::PCM_INFO) {
            s.pcm.try_push(proto::parse_pcm_info(raw)).map_err(|_| Error::NoMemory)?;
            s.streams.try_push(None).map_err(|_| Error::NoMemory)?;
        }
        for raw in
            s.query(proto::R_CHMAP_INFO, chmaps, proto::CHMAP_INFO)?.chunks(proto::CHMAP_INFO)
        {
            s.chmaps.try_push(proto::parse_chmap_info(raw)).map_err(|_| Error::NoMemory)?;
        }
        Ok(s)
    }

    /// `count` items of `size` bytes each (none: no request).
    fn query(&mut self, code: u32, count: u32, size: usize) -> Result<Vec<u8>, Error> {
        let mut resp = Vec::new();
        if count == 0 {
            return Ok(resp);
        }
        let len = proto::HDR + count as usize * size;
        resp.try_reserve_exact(len).map_err(|_| Error::NoMemory)?;
        resp.resize(len, 0);
        let req = proto::query_info(code, 0, count, size as u32);
        self.exchange(&req, &mut resp)?;
        resp.drain(..proto::HDR);
        Ok(resp)
    }

    /// One control request: sent, answered, its status checked.
    fn exchange(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), Error> {
        self.stats.commands += 1;
        let code = proto::le32(req, 0);
        let result = match self.t.control(req, resp) {
            Ok(n) if n < proto::HDR => Err(Error::Device(proto::S_BAD_MSG)),
            Ok(_) if proto::le32(resp, 0) != proto::S_OK => {
                Err(Error::Device(proto::le32(resp, 0)))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(Error::Transport(e)),
        };
        if let Err(e) = result {
            self.stats.errors += 1;
            self.stats.last_error = Some((code, e));
            log!(warn, "sound: {} failed: {e:?}", proto::request_name(code));
            crate::events::emit(
                crate::events::Category::Sound,
                "sound error",
                format_args!(r#""request":"{}","error":"{e:?}""#, proto::request_name(code)),
            );
        }
        result
    }

    fn simple(&mut self, code: u32, stream: u32) -> Result<(), Error> {
        let mut resp = [0; proto::HDR];
        self.exchange(&proto::pcm_hdr(code, stream), &mut resp)
    }

    /// Device streams of a direction, in id order (the endpoints programs
    /// see).
    pub fn info(&self, id: u32) -> Option<&PcmInfo> {
        self.pcm.get(id as usize)
    }

    pub fn stream(&self, id: u32) -> Option<&Stream> {
        self.streams.get(id as usize)?.as_ref()
    }

    fn stream_mut(&mut self, id: u32) -> Result<&mut Stream, Error> {
        self.streams.get_mut(id as usize).and_then(Option::as_mut).ok_or(Error::NoStream)
    }

    pub fn streams(&self) -> impl Iterator<Item = &Stream> {
        self.streams.iter().flatten()
    }

    /// The parameters for `format` on device stream `info`, `periods`
    /// periods of `period_frames` (format and period negotiation).
    pub fn negotiate(
        info: &PcmInfo,
        format: Format,
        period_frames: u32,
        periods: u32,
        max_period_bytes: usize,
        slots: u16,
    ) -> Result<(Params, u32), Error> {
        let (fmt, sample) =
            proto::format_for(format.bits, format.float).ok_or(Error::NotSupported)?;
        let rate = proto::rate_index(format.rate).ok_or(Error::NotSupported)?;
        if info.formats & 1 << fmt == 0
            || info.rates & 1 << rate == 0
            || format.channels < info.channels_min.max(1)
            || format.channels > info.channels_max
            || !(MIN_PERIODS..=MAX_PERIODS).contains(&periods)
            || periods > u32::from(slots)
            || period_frames == 0
        {
            return Err(Error::NotSupported);
        }
        let frame_bytes = sample * u32::from(format.channels);
        let period_bytes = period_frames.checked_mul(frame_bytes).ok_or(Error::NotSupported)?;
        if period_bytes as usize > max_period_bytes {
            return Err(Error::NotSupported);
        }
        let features = info.features & 1 << proto::PCM_F_EVT_XRUNS;
        Ok((
            Params {
                buffer_bytes: period_bytes * periods,
                period_bytes,
                features,
                channels: format.channels,
                format: fmt,
                rate,
            },
            frame_bytes,
        ))
    }

    /// Opens device stream `id` in `format`: SET_PARAMS and PREPARE.
    pub fn open(
        &mut self,
        id: u32,
        format: Format,
        period_frames: u32,
        periods: u32,
        owner: u64,
    ) -> Result<(), Error> {
        let info = *self.info(id).ok_or(Error::NoStream)?;
        if self.stream(id).is_some() {
            return Err(Error::Busy);
        }
        let input = info.direction == proto::D_INPUT;
        let (params, frame_bytes) = Self::negotiate(
            &info,
            format,
            period_frames,
            periods,
            self.t.max_period_bytes(),
            self.t.io_slots(input),
        )?;
        let ring = Ring::new(params.buffer_bytes as usize).ok_or(Error::NoMemory)?;
        let mut resp = [0; proto::HDR];
        self.exchange(&proto::set_params(id, &params), &mut resp)?;
        self.simple(proto::R_PCM_PREPARE, id)?;
        self.streams[id as usize] = Some(Stream {
            id,
            input,
            format,
            params,
            frame_bytes,
            period_frames,
            periods,
            state: State::Prepared,
            owner,
            ring,
            in_flight: 0,
            program_frames: 0,
            device_frames: 0,
            underruns: 0,
            first_underrun: None,
            starved: false,
            fed: false,
            overrun_frames: 0,
            device_xruns: 0,
            io_errors: 0,
            latency_bytes: 0,
            lost_frames: 0,
        });
        log!(
            info,
            "sound: stream {id} ({}) set up: {} Hz, {} channel(s), {} bits{}, {} periods of {period_frames} frames",
            if input { "capture" } else { "playback" },
            format.rate,
            format.channels,
            format.bits,
            if format.float { " float" } else { "" },
            periods
        );
        crate::events::emit(
            crate::events::Category::Sound,
            "sound open",
            format_args!(
                r#""stream":{id},"input":{input},"pid":{owner},"rate":{},"channels":{},"bits":{},"float":{},"period_frames":{period_frames},"periods":{periods}"#,
                format.rate, format.channels, format.bits, format.float
            ),
        );
        Ok(())
    }

    /// A playing stream's frames from the program (whole frames, as many
    /// as there is room for); the bytes taken. Whole periods go to the
    /// device at once.
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<usize, Error> {
        let s = self.stream_mut(id)?;
        if s.input {
            return Err(Error::WrongState);
        }
        let frames = (data.len() / s.frame_bytes as usize) as u64;
        let take = frames.min(s.room_frames()) as usize * s.frame_bytes as usize;
        let n = s.ring.push(&data[..take]);
        s.program_frames += (n / s.frame_bytes as usize) as u64;
        self.feed(id)?;
        Ok(n)
    }

    /// A capturing stream's frames for the program; the bytes given.
    pub fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize, Error> {
        let s = self.stream_mut(id)?;
        if !s.input {
            return Err(Error::WrongState);
        }
        let whole = out.len() / s.frame_bytes as usize * s.frame_bytes as usize;
        let n = s.ring.pop(&mut out[..whole]);
        s.program_frames += (n / s.frame_bytes as usize) as u64;
        Ok(n)
    }

    /// Gives the device what it can take: a playing stream's whole
    /// periods, a capturing stream's empty periods while it runs.
    fn feed(&mut self, id: u32) -> Result<(), Error> {
        let Some(s) = self.streams.get_mut(id as usize).and_then(Option::as_mut) else {
            return Ok(());
        };
        let period = s.period_bytes();
        if s.input {
            if s.state != State::Running {
                return Ok(());
            }
            while s.in_flight < s.periods {
                let slot = self.t.post_rx(id, period)?;
                self.rx_owner[usize::from(slot) % 64] = Some(id);
                s.in_flight += 1;
            }
            return Ok(());
        }
        if s.state == State::Stopped {
            return Ok(());
        }
        while s.ring.len() >= period && s.in_flight < s.periods {
            let n = s.ring.pop(&mut self.scratch[..period]);
            let slot = self.t.post_tx(id, &self.scratch[..n])?;
            self.tx_owner[usize::from(slot) % 64] = Some(id);
            s.in_flight += 1;
            s.fed = true;
            s.starved = false;
        }
        Ok(())
    }

    /// PCM_START: a playing stream's periods written so far go first.
    pub fn start_stream(&mut self, id: u32) -> Result<(), Error> {
        let s = self.stream_mut(id)?;
        if s.state == State::Running {
            return Err(Error::WrongState);
        }
        if s.state == State::Stopped {
            // STOP leaves the stream started-capable (START again).
            s.fed = false;
        }
        let input = s.input;
        if !input {
            self.feed(id)?;
        }
        self.simple(proto::R_PCM_START, id)?;
        let s = self.stream_mut(id)?;
        s.state = State::Running;
        s.starved = false;
        let (played, owner) = (s.device_frames, s.owner);
        if input {
            self.feed(id)?;
        }
        crate::events::emit(
            crate::events::Category::Sound,
            "sound start",
            format_args!(r#""stream":{id},"input":{input},"pid":{owner},"position":{played}"#),
        );
        Ok(())
    }

    /// PCM_STOP: the device stops; what it holds comes back as it
    /// gives it back.
    pub fn stop_stream(&mut self, id: u32) -> Result<(), Error> {
        let s = self.stream_mut(id)?;
        if s.state != State::Running {
            return Err(Error::WrongState);
        }
        self.simple(proto::R_PCM_STOP, id)?;
        let s = self.stream_mut(id)?;
        s.state = State::Stopped;
        let (input, owner, at, written) = (s.input, s.owner, s.device_frames, s.program_frames);
        let latency = s.latency_bytes;
        crate::events::emit(
            crate::events::Category::Sound,
            "sound stop",
            format_args!(
                r#""stream":{id},"input":{input},"pid":{owner},"position":{at},"program_frames":{written},"latency_bytes":{latency}"#
            ),
        );
        Ok(())
    }

    /// Closes a stream: STOP if it runs, RELEASE (the device gives back
    /// every message of the stream first), and the slots taken back.
    pub fn close(&mut self, id: u32) -> Result<(), Error> {
        let s = self.stream_mut(id)?;
        let running = s.state == State::Running;
        let (input, owner, at) = (s.input, s.owner, s.device_frames);
        let stopped = if running { self.simple(proto::R_PCM_STOP, id) } else { Ok(()) };
        let released = self.simple(proto::R_PCM_RELEASE, id);
        // RELEASE is answered once the device gave every message back:
        // take them now, so no slot stays owned by a stream that is gone.
        self.poll();
        for owner in self.tx_owner.iter_mut().chain(self.rx_owner.iter_mut()) {
            if *owner == Some(id) {
                *owner = None;
            }
        }
        let frames = self.streams[id as usize].take().map_or(0, |s| s.program_frames);
        crate::events::emit(
            crate::events::Category::Sound,
            "sound close",
            format_args!(
                r#""stream":{id},"input":{input},"pid":{owner},"position":{at},"program_frames":{frames}"#
            ),
        );
        stopped.and(released)
    }

    /// Takes what the device finished (played periods, captured ones,
    /// events), feeds the streams again and notes underruns; the streams
    /// that moved, as a mask of their ids (their programs' events are
    /// set). A device that was reset is set up again first.
    pub fn poll(&mut self) -> u64 {
        if self.t.needs_reset() {
            self.recover();
        }
        let mut moved = 0u64;
        while let Some((slot, status, latency)) = self.t.pop_tx() {
            let Some(id) = self.tx_owner[usize::from(slot) % 64].take() else { continue };
            let Some(s) = self.streams.get_mut(id as usize).and_then(Option::as_mut) else {
                continue;
            };
            s.in_flight = s.in_flight.saturating_sub(1);
            s.device_frames = (s.device_frames + u64::from(s.period_frames)).min(s.program_frames);
            s.latency_bytes = latency;
            if status != proto::S_OK {
                s.io_errors += 1;
                self.stats.io_errors += 1;
            }
            self.stats.periods_played += 1;
            moved |= 1 << (id % 64);
        }
        while let Some((slot, n, status, latency)) = self.t.pop_rx(&mut self.scratch) {
            let Some(id) = self.rx_owner[usize::from(slot) % 64].take() else { continue };
            let Some(s) = self.streams.get_mut(id as usize).and_then(Option::as_mut) else {
                continue;
            };
            s.in_flight = s.in_flight.saturating_sub(1);
            s.latency_bytes = latency;
            if status != proto::S_OK {
                s.io_errors += 1;
                self.stats.io_errors += 1;
            }
            let fb = s.frame_bytes as usize;
            let whole = n / fb * fb;
            let kept = s.ring.push(&self.scratch[..whole]);
            s.device_frames += (whole / fb) as u64;
            if kept < whole {
                let dropped = ((whole - kept) / fb) as u64;
                if s.overrun_frames == 0 {
                    log!(
                        warn,
                        "sound: stream {id}: capture overrun (the program left the buffer full); frames dropped"
                    );
                }
                s.overrun_frames += dropped;
                self.stats.overruns += 1;
                crate::events::emit(
                    crate::events::Category::Sound,
                    "sound overrun",
                    format_args!(
                        r#""stream":{id},"pid":{},"position":{},"dropped":{dropped}"#,
                        s.owner, s.device_frames
                    ),
                );
            }
            self.stats.periods_captured += 1;
            moved |= 1 << (id % 64);
        }
        while let Some((code, data)) = self.t.pop_event() {
            self.event(code, data);
        }
        for id in 0..self.streams.len() as u32 {
            self.check_starved(id);
            if let Err(e) = self.feed(id) {
                log!(warn, "sound: stream {id}: the device took no more messages ({e:?})");
            }
        }
        moved
    }

    /// A running playback stream the device holds nothing of has starved:
    /// an underrun, counted once until it is fed again.
    fn check_starved(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(id as usize).and_then(Option::as_mut) else { return };
        if s.input || s.state != State::Running || !s.fed || s.starved || s.in_flight != 0 {
            return;
        }
        // Frames still to go out: the device starved while the program
        // had some (a late feed), or it played everything written.
        s.starved = true;
        s.underruns += 1;
        s.first_underrun.get_or_insert(s.device_frames);
        self.stats.underruns += 1;
        crate::events::emit(
            crate::events::Category::Sound,
            "sound underrun",
            format_args!(
                r#""stream":{id},"pid":{},"position":{},"queued":{}"#,
                s.owner,
                s.device_frames,
                s.queued_frames()
            ),
        );
    }

    fn event(&mut self, code: u32, data: u32) {
        match code {
            proto::EVT_PCM_XRUN => {
                self.stats.device_xruns += 1;
                if let Some(s) = self.streams.get_mut(data as usize).and_then(Option::as_mut) {
                    s.device_xruns += 1;
                }
                crate::events::emit(
                    crate::events::Category::Sound,
                    "sound xrun",
                    format_args!(r#""stream":{data}"#),
                );
            }
            proto::EVT_JACK_CONNECTED | proto::EVT_JACK_DISCONNECTED => {
                let on = code == proto::EVT_JACK_CONNECTED;
                if let Some(j) = self.jacks.get_mut(data as usize) {
                    j.connected = on;
                }
                log!(info, "sound: jack {data} {}", if on { "connected" } else { "disconnected" });
                crate::events::emit(
                    crate::events::Category::Sound,
                    "sound jack",
                    format_args!(r#""jack":{data},"connected":{on}"#),
                );
            }
            _ => {}
        }
    }

    /// Sets the device up again after it was reset or gave up: every open
    /// stream's parameters again, PREPARE, and START for those that ran.
    /// What the device held is lost (counted in `lost_frames`; the
    /// position moves past it so the program's counts stay whole).
    fn recover(&mut self) {
        self.stats.resets += 1;
        log!(warn, "sound: the device was reset or gave up; setting it up again");
        crate::events::emit(
            crate::events::Category::Sound,
            "sound reset",
            format_args!(r#""resets":{}"#, self.stats.resets),
        );
        self.tx_owner = [None; 64];
        self.rx_owner = [None; 64];
        if let Err(e) = self.t.reinit() {
            log!(error, "sound: the device could not be set up again ({e:?})");
            return;
        }
        for id in 0..self.streams.len() as u32 {
            let Some(s) = self.streams[id as usize].as_mut() else { continue };
            if !s.input {
                let lost = u64::from(s.in_flight) * u64::from(s.period_frames);
                s.lost_frames += lost;
                s.device_frames = (s.device_frames + lost).min(s.program_frames);
            }
            s.in_flight = 0;
            let (params, state) = (s.params, s.state);
            let mut resp = [0; proto::HDR];
            let again = self
                .exchange(&proto::set_params(id, &params), &mut resp)
                .and_then(|()| self.simple(proto::R_PCM_PREPARE, id))
                .and_then(|()| {
                    if state == State::Running {
                        if let Some(s) = self.streams[id as usize].as_mut() {
                            s.state = State::Prepared;
                        }
                        self.start_stream(id)
                    } else {
                        Ok(())
                    }
                });
            if let Err(e) = again {
                log!(error, "sound: stream {id} could not be set up again ({e:?}); stopped");
                if let Some(s) = self.streams[id as usize].as_mut() {
                    s.state = State::Stopped;
                }
            }
        }
    }
}
