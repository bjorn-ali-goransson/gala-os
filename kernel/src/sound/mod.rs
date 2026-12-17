//! Sound (ROADMAP SND, ARCHITECTURE "Sound"): the virtio sound device
//! (virtio 1.2's sound device; QEMU's `virtio-sound-pci`).
//!
//! The driver's logic is `driver` (plain data and a `Transport` trait,
//! tested on the host against a fake device in `tests.rs`); `proto` is the
//! device's messages; `pci` is the kernel's transport. The rest of this
//! file is the kernel's side: the one device found at boot, the `sound`
//! thread that polls it while a stream is open, and the calls
//! `nt::sound` (GalaSound) makes for programs.

pub mod driver;
pub mod mix;
pub mod pci;
pub mod proto;

#[cfg(test)]
mod tests;

pub use kernel_side::*;

mod kernel_side {
    use super::driver::{Error, Format, Sound, State};
    use super::mix::{self, ClientState, Mix, Mixer, Program};
    use super::pci::VirtioSoundPci;
    use super::proto;
    use crate::mm::heap::TryVec;
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// The device. Taken after MIX when both are (the `sound` thread,
    /// the shared streams' calls).
    static DEV: IrqMutex<Option<Sound<VirtioSoundPci>>> = IrqMutex::named("sound.dev", None);
    /// The shared mode's mixes and clients (`mix`).
    static MIX: IrqMutex<Mixer> = IrqMutex::named("sound.mix", Mixer::new());
    /// A mix's device period (10 ms, Windows' shared-mode engine period)
    /// and how many periods the device stream holds: the 80 ms step 1's
    /// `sound_test` measured as comfortably fed under TCG.
    const MIX_PERIOD_MS: u32 = 10;
    const MIX_PERIODS: u32 = 8;
    /// The owner a mix's device stream is recorded under (no process).
    pub const MIXER_OWNER: u64 = 0;
    /// The `sound` thread runs (it ends when no stream is open).
    static THREAD: AtomicBool = AtomicBool::new(false);
    /// How often the thread polls the device while a stream is open.
    const POLL_MS: u64 = 2;

    /// Finds and starts the sound device, if the machine has one.
    pub fn init() {
        let transport = match VirtioSoundPci::probe() {
            Ok(t) => t,
            Err(super::pci::Error::NotFound) => return,
            Err(e) => {
                warn!("sound: virtio-sound not usable ({e:?})");
                return;
            }
        };
        let at = transport.at;
        match Sound::start(transport) {
            Ok(dev) => {
                info!(
                    "sound: virtio-sound at {at}: {} jack(s), {} stream(s), {} channel map(s)",
                    dev.jacks.len(),
                    dev.pcm.len(),
                    dev.chmaps.len()
                );
                for (id, s) in dev.pcm.iter().enumerate() {
                    let rates = proto::RATES
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| s.rates & 1 << i != 0)
                        .map(|(_, r)| *r);
                    let (lo, hi) = (rates.clone().min().unwrap_or(0), rates.max().unwrap_or(0));
                    info!(
                        "sound: stream {id}: {}, {}-{} channel(s), formats {:#x}, rates {lo}-{hi} Hz, features {:#x}",
                        if s.direction == proto::D_INPUT { "capture" } else { "playback" },
                        s.channels_min,
                        s.channels_max,
                        s.formats,
                        s.features
                    );
                }
                for (id, j) in dev.jacks.iter().enumerate() {
                    info!(
                        "sound: jack {id}: {}, configuration {:#010x}",
                        if j.connected { "connected" } else { "disconnected" },
                        j.defconf
                    );
                }
                *DEV.lock() = Some(dev);
            }
            Err(e) => warn!("sound: virtio-sound at {at} did not start ({e:?})"),
        }
    }

    pub fn present() -> bool {
        DEV.lock().is_some()
    }

    /// A device stream as programs see it (an endpoint).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Endpoint {
        pub id: u32,
        pub input: bool,
        pub channels_min: u8,
        pub channels_max: u8,
        /// Bits: 1 8-bit, 2 16-bit, 4 24-bit (in 32), 8 32-bit, 16 float.
        pub formats: u32,
        /// Bits of `proto::RATES`.
        pub rates: u32,
        /// Open by a program now.
        pub busy: bool,
    }

    /// The device's streams (`f` once each).
    pub fn endpoints(mut f: impl FnMut(Endpoint)) {
        let dev = DEV.lock();
        let Some(dev) = dev.as_ref() else { return };
        for (id, s) in dev.pcm.iter().enumerate() {
            let mut formats = 0;
            for (bit, fmt) in
                [proto::FMT_U8, proto::FMT_S16, proto::FMT_S24, proto::FMT_S32, proto::FMT_FLOAT]
                    .iter()
                    .enumerate()
            {
                if s.formats & 1 << fmt != 0 {
                    formats |= 1 << bit;
                }
            }
            f(Endpoint {
                id: id as u32,
                input: s.direction == proto::D_INPUT,
                channels_min: s.channels_min,
                channels_max: s.channels_max,
                formats,
                rates: s.rates as u32,
                busy: dev.stream(id as u32).is_some(),
            });
        }
    }

    fn with<R>(f: impl FnOnce(&mut Sound<VirtioSoundPci>) -> Result<R, Error>) -> Result<R, Error> {
        let mut dev = DEV.lock();
        let dev = dev.as_mut().ok_or(Error::NoStream)?;
        f(dev)
    }

    /// Opens device stream `id` for process `owner`; the `sound` thread
    /// polls from now on.
    pub fn open(
        id: u32,
        format: Format,
        period_frames: u32,
        periods: u32,
        owner: u64,
    ) -> Result<(), Error> {
        with(|d| d.open(id, format, period_frames, periods, owner))?;
        ensure_thread();
        Ok(())
    }

    /// The `sound` thread runs from now on (an open stream needs it).
    fn ensure_thread() {
        if !THREAD.swap(true, Ordering::AcqRel)
            && let Err(e) = crate::runtime::spawn("sound", thread, 0)
        {
            THREAD.store(false, Ordering::Release);
            warn!("sound: the sound thread could not start ({e:?}); the stream does not move");
        }
    }

    pub fn write(id: u32, data: &[u8]) -> Result<usize, Error> {
        with(|d| d.write(id, data))
    }

    pub fn read(id: u32, out: &mut [u8]) -> Result<usize, Error> {
        with(|d| d.read(id, out))
    }

    pub fn start(id: u32) -> Result<(), Error> {
        with(|d| d.start_stream(id))
    }

    pub fn stop(id: u32) -> Result<(), Error> {
        with(|d| d.stop_stream(id))
    }

    pub fn close(id: u32) -> Result<(), Error> {
        with(|d| d.close(id))
    }

    /// A stream's position as GalaSound's POSITION answers it.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Position {
        pub state: u32,
        pub program_frames: u64,
        pub device_frames: u64,
        pub queued_frames: u64,
        pub room_frames: u64,
        pub underruns: u32,
        pub first_underrun: Option<u64>,
        pub overrun_frames: u64,
        pub latency_bytes: u32,
        pub period_frames: u32,
        pub buffer_frames: u32,
        pub lost_frames: u64,
        pub io_errors: u32,
    }

    pub fn position(id: u32) -> Result<Position, Error> {
        with(|d| {
            let s = d.stream(id).ok_or(Error::NoStream)?;
            Ok(Position {
                state: match s.state {
                    State::Prepared => 0,
                    State::Running => 1,
                    State::Stopped => 2,
                },
                program_frames: s.program_frames,
                device_frames: s.device_frames,
                queued_frames: s.queued_frames(),
                room_frames: if s.input { 0 } else { s.room_frames() },
                underruns: s.underruns,
                first_underrun: s.first_underrun,
                overrun_frames: s.overrun_frames,
                latency_bytes: s.latency_bytes,
                period_frames: s.period_frames,
                buffer_frames: s.buffer_frames(),
                lost_frames: s.lost_frames,
                io_errors: s.io_errors,
            })
        })
    }

    /// The `sound` thread: every POLL_MS while a stream is open, takes
    /// what the device finished, feeds the streams and sets the events of
    /// those that moved (`nt::sound::moved`). Ends when none is open.
    fn thread(_: usize) {
        loop {
            crate::runtime::sleep_ms(POLL_MS);
            let (moved, due, open) = {
                let mut mixer = MIX.lock();
                let mut dev = DEV.lock();
                let Some(dev) = dev.as_mut() else { break };
                let moved = dev.poll();
                let due = pump(&mut mixer, dev);
                (moved, due, dev.streams().next().is_some())
            };
            if moved != 0 {
                crate::nt::sound::moved(moved);
            }
            if due != 0 {
                crate::nt::sound::clients_moved(due);
            }
            if !open {
                THREAD.store(false, Ordering::Release);
                // A stream opened after the check above found the flag
                // still set and started no thread: go on for it.
                let again = DEV.lock().as_ref().is_some_and(|d| d.streams().next().is_some());
                if !again || THREAD.swap(true, Ordering::AcqRel) {
                    return;
                }
            }
        }
        THREAD.store(false, Ordering::Release);
    }

    // ---- The shared mode (ROADMAP SND step 2): programs' client streams
    // mixed onto one device stream per endpoint (`mix`). ----

    /// The mix format of endpoint `id`: (format, frames per period,
    /// periods at the device, a mix runs now). The running mix's if
    /// there is one, else what one would run at.
    pub fn mix_info(id: u32) -> Result<(Format, u32, u32, bool), Error> {
        let mixer = MIX.lock();
        if let Some(m) = mixer.mix(id) {
            return Ok((m.format, m.period_frames, m.periods, true));
        }
        drop(mixer);
        let (format, _) = planned_mix(id)?;
        Ok((format, period_frames(format), MIX_PERIODS, false))
    }

    /// What a mix on endpoint `id` would run at, and whether it captures.
    fn planned_mix(id: u32) -> Result<(Format, bool), Error> {
        let dev = DEV.lock();
        let dev = dev.as_ref().ok_or(Error::NoStream)?;
        let info = dev.info(id).ok_or(Error::NoStream)?;
        let format = mix::mix_format(info).ok_or(Error::NotSupported)?;
        Ok((format, info.direction == proto::D_INPUT))
    }

    /// A mix's period: 10 ms, fewer frames if a period of that many would
    /// not fit a queue slot (8192 bytes).
    fn period_frames(format: Format) -> u32 {
        let frame = mix::device_sample_bytes(format) as u32 * u32::from(format.channels);
        (format.rate * MIX_PERIOD_MS / 1000).min(8192 / frame.max(1)).max(1)
    }

    /// A new client stream of process `pid` on endpoint `id`, holding
    /// `buffer_frames` mix frames; its id. The endpoint's mix (its
    /// device stream) is opened by its first client.
    pub fn share(id: u32, pid: u64, program: Program, buffer_frames: u32) -> Result<u32, Error> {
        let mut mixer = MIX.lock();
        if mixer.mix(id).is_none() {
            let (format, input) = planned_mix(id)?;
            let period = period_frames(format);
            let m = Mix::new(id, input, format, period, MIX_PERIODS)?;
            mixer.mixes.try_reserve(1).map_err(|_| Error::NoMemory)?;
            with(|d| d.open(id, format, period, MIX_PERIODS, MIXER_OWNER))?;
            mixer.mixes.try_push(m).map_err(|_| Error::NoMemory)?;
            info!(
                "sound: mix on stream {id} ({}): {} Hz, {} channel(s), {} bits{}, {} periods of {period} frames",
                if input { "capture" } else { "playback" },
                format.rate,
                format.channels,
                format.bits,
                if format.float { " float" } else { "" },
                MIX_PERIODS
            );
            crate::events::emit(
                crate::events::Category::Sound,
                "sound mix open",
                format_args!(
                    r#""stream":{id},"input":{input},"rate":{},"channels":{},"bits":{},"float":{},"period_frames":{period},"periods":{MIX_PERIODS}"#,
                    format.rate, format.channels, format.bits, format.float
                ),
            );
            ensure_thread();
        }
        let client = match mixer.add(id, pid, program, buffer_frames) {
            Ok(c) => c,
            Err(e) => {
                release_unused(&mut mixer, id);
                return Err(e);
            }
        };
        let Some(m) = mixer.mix(id) else { return Err(Error::NoStream) };
        let (input, format, period) = (m.input, m.format, m.period_frames);
        let (clients, running) = mixer.count(id);
        info!(
            "sound: client {client} (pid {pid}) on stream {id} ({}): the program's format {} Hz, {} channel(s), {} bits{}{}{}; {buffer_frames} frames of buffer at the mix's {} Hz, {} channel(s); {clients} client(s)",
            if input { "capture" } else { "playback" },
            program.rate,
            program.channels,
            program.bits,
            if program.float { " float" } else { "" },
            if program.flags & 1 != 0 { ", event-driven" } else { "" },
            if program.flags & 2 != 0 { ", converted" } else { "" },
            format.rate,
            format.channels
        );
        crate::events::emit(
            crate::events::Category::Sound,
            "sound client open",
            format_args!(
                r#""client":{client},"stream":{id},"input":{input},"pid":{pid},"rate":{},"channels":{},"bits":{},"float":{},"event_driven":{},"converted":{},"buffer_frames":{buffer_frames},"period_frames":{period},"clients":{clients},"running":{running}"#,
                program.rate,
                program.channels,
                program.bits,
                program.float,
                program.flags & 1 != 0,
                program.flags & 2 != 0
            ),
        );
        Ok(client)
    }

    /// Endpoint `id`'s mix with no client left: a capture's device stream
    /// is released now, a playback's once it has played what it holds
    /// (the `sound` thread), or now if it never started.
    fn release_unused(mixer: &mut Mixer, id: u32) {
        if mixer.count(id).0 != 0 {
            return;
        }
        let Some(at) = mixer.mixes.iter().position(|m| m.endpoint == id) else { return };
        let started = DEV
            .lock()
            .as_ref()
            .and_then(|d| d.stream(id))
            .is_some_and(|s| s.state == State::Running && !s.input && s.queued_frames() > 0);
        if started {
            mixer.mixes[at].draining = true;
            return;
        }
        let m = mixer.mixes.swap_remove(at);
        close_mix(&m);
    }

    /// Releases a mix's device stream.
    fn close_mix(m: &Mix) {
        let id = m.endpoint;
        if let Err(e) = with(|d| d.close(id)) {
            warn!("sound: the mix on stream {id}: its device stream closed with an error ({e:?})");
        }
        info!("sound: mix on stream {id} closed after {} frames", m.frames);
        crate::events::emit(
            crate::events::Category::Sound,
            "sound mix close",
            format_args!(r#""stream":{id},"input":{},"frames":{}"#, m.input, m.frames),
        );
    }

    /// Client stream `client` goes (its handle's last close).
    pub fn unshare(client: u32) {
        let mut mixer = MIX.lock();
        let Some(c) = mixer.remove(client) else { return };
        let (clients, running) = mixer.count(c.endpoint);
        crate::events::emit(
            crate::events::Category::Sound,
            "sound client close",
            format_args!(
                r#""client":{client},"stream":{},"input":{},"pid":{},"program_frames":{},"position":{},"underruns":{},"overrun_frames":{},"clients":{clients},"running":{running}"#,
                c.endpoint,
                c.input,
                c.pid,
                c.program_frames,
                c.mixed_frames,
                c.underruns,
                c.overrun_frames
            ),
        );
        release_unused(&mut mixer, c.endpoint);
    }

    pub fn client_write(client: u32, data: &[u8]) -> Result<usize, Error> {
        MIX.lock().write(client, data)
    }

    pub fn client_read(client: u32, out: &mut [u8]) -> Result<usize, Error> {
        MIX.lock().read(client, out)
    }

    /// A client starts; the mix's device stream starts with its first
    /// (a playback's periods mixed first, the starting client's frames
    /// among them, so its sound begins with the device's).
    pub fn client_start(client: u32) -> Result<(), Error> {
        let mut mixer = MIX.lock();
        mixer.start(client)?;
        let Some(c) = mixer.client(client) else { return Err(Error::NoStream) };
        let (id, pid, position) = (c.endpoint, c.pid, c.mixed_frames);
        // DEV is released before MIX (the order they were taken in,
        // reversed: lockdep's rule).
        let due = {
            let mut dev = DEV.lock();
            let dev = dev.as_mut().ok_or(Error::NoStream)?;
            let prepared = dev.stream(id).is_some_and(|s| s.state != State::Running);
            let mut due = 0;
            if prepared {
                due = pump_playback(&mut mixer, dev, id);
                if let Err(e) = dev.start_stream(id) {
                    // The client is not running if its sound cannot be.
                    let _ = mixer.stop(client);
                    return Err(e);
                }
            }
            due
        };
        let (clients, running) = mixer.count(id);
        crate::events::emit(
            crate::events::Category::Sound,
            "sound client start",
            format_args!(
                r#""client":{client},"stream":{id},"pid":{pid},"position":{position},"clients":{clients},"running":{running}"#
            ),
        );
        drop(mixer);
        if due != 0 {
            crate::nt::sound::clients_moved(due);
        }
        Ok(())
    }

    pub fn client_stop(client: u32) -> Result<(), Error> {
        let mut mixer = MIX.lock();
        mixer.stop(client)?;
        let Some(c) = mixer.client(client) else { return Err(Error::NoStream) };
        let (id, pid, position, written) = (c.endpoint, c.pid, c.mixed_frames, c.program_frames);
        let (clients, running) = mixer.count(id);
        crate::events::emit(
            crate::events::Category::Sound,
            "sound client stop",
            format_args!(
                r#""client":{client},"stream":{id},"pid":{pid},"position":{position},"program_frames":{written},"clients":{clients},"running":{running}"#
            ),
        );
        Ok(())
    }

    pub fn client_reset(client: u32) -> Result<(), Error> {
        MIX.lock().reset(client)
    }

    pub fn client_gain(client: u32, gain: u32) -> Result<(), Error> {
        MIX.lock().set_gain(client, gain)
    }

    /// A client's position, as GalaSound's POSITION answers it.
    pub fn client_position(client: u32) -> Result<Position, Error> {
        let mixer = MIX.lock();
        let c = mixer.client(client).ok_or(Error::NoStream)?;
        let m = mixer.mix(c.endpoint).ok_or(Error::NoStream)?;
        let dev = DEV.lock();
        let s = dev.as_ref().and_then(|d| d.stream(c.endpoint));
        Ok(Position {
            state: match c.state {
                ClientState::Prepared => 0,
                ClientState::Running => 1,
                ClientState::Stopped => 2,
            },
            program_frames: c.program_frames,
            device_frames: c.mixed_frames,
            queued_frames: c.queued_frames(),
            room_frames: if c.input { 0 } else { c.room_frames() },
            underruns: c.underruns,
            first_underrun: c.first_underrun,
            overrun_frames: c.overrun_frames,
            latency_bytes: s.map_or(0, |s| s.latency_bytes),
            period_frames: m.period_frames,
            buffer_frames: c.buffer_frames,
            lost_frames: 0,
            io_errors: s.map_or(0, |s| s.io_errors),
        })
    }

    /// Feeds endpoint `id`'s playback device stream a mixed period while
    /// it has room for one; the clients whose events are due.
    fn pump_playback(mixer: &mut Mixer, dev: &mut Sound<VirtioSoundPci>, id: u32) -> u64 {
        let mut due = 0;
        while let Some(m) = mixer.mix(id) {
            if m.input || m.draining {
                break;
            }
            let period = u64::from(m.period_frames);
            if dev.stream(id).is_none_or(|s| s.room_frames() < period) {
                break;
            }
            due |= mixer.mix_period(id);
            let Some(m) = mixer.mix(id) else { break };
            match dev.write(id, &m.out) {
                Ok(n) if n == m.out.len() => {}
                Ok(n) => {
                    warn!(
                        "sound: the mix on stream {id}: the device took {n} of a period's {} bytes",
                        m.out.len()
                    );
                    break;
                }
                Err(e) => {
                    warn!("sound: the mix on stream {id}: a period not taken ({e:?})");
                    break;
                }
            }
        }
        due
    }

    /// The mixes' work at each poll: playback mixed into the device's
    /// room, capture handed to the clients, drained mixes released. The
    /// clients whose events are due.
    fn pump(mixer: &mut Mixer, dev: &mut Sound<VirtioSoundPci>) -> u64 {
        let mut due = 0;
        let mut at = 0;
        while at < mixer.mixes.len() {
            let (id, input, draining) =
                (mixer.mixes[at].endpoint, mixer.mixes[at].input, mixer.mixes[at].draining);
            let running = dev.stream(id).is_some_and(|s| s.state == State::Running);
            if input {
                if running {
                    let mut buf = core::mem::take(&mut mixer.mixes[at].out);
                    while let Ok(n) = dev.read(id, &mut buf) {
                        if n == 0 {
                            break;
                        }
                        due |= mixer.capture_period(id, &buf[..n]);
                    }
                    mixer.mixes[at].out = buf;
                }
            } else if draining {
                if !running || dev.stream(id).is_none_or(|s| s.queued_frames() == 0) {
                    let m = mixer.mixes.swap_remove(at);
                    let closed = dev.close(id);
                    info!("sound: mix on stream {id} closed after {} frames (drained)", m.frames);
                    crate::events::emit(
                        crate::events::Category::Sound,
                        "sound mix close",
                        format_args!(
                            r#""stream":{id},"input":false,"frames":{},"drained":true,"ok":{}"#,
                            m.frames,
                            closed.is_ok()
                        ),
                    );
                    continue;
                }
            } else if running {
                due |= pump_playback(mixer, dev, id);
            }
            at += 1;
        }
        due
    }

    /// The device and its open streams, for the state dump.
    pub fn dump() {
        dump_device();
        dump_mixes();
    }

    fn dump_device() {
        // Not waited for: the dump may come while a request holds it
        // (a device that stopped answering).
        let Some(dev) = DEV.try_lock() else {
            info!("statedump: sound: the device's lock is held (a request in progress)");
            return;
        };
        let Some(dev) = dev.as_ref() else { return };
        let s = dev.stats;
        info!(
            "statedump: sound: virtio-sound, {} stream(s): {} commands, {} errors, {} resets, {} periods played, {} captured, {} underruns, {} overruns, {} device xruns, {} I/O errors",
            dev.pcm.len(),
            s.commands,
            s.errors,
            s.resets,
            s.periods_played,
            s.periods_captured,
            s.underruns,
            s.overruns,
            s.device_xruns,
            s.io_errors
        );
        if let Some((code, e)) = s.last_error {
            info!("statedump: sound: last error: {} {e:?}", proto::request_name(code));
        }
        for st in dev.streams() {
            info!(
                "statedump: sound: stream {} ({}) of pid {}: {:?}, {} Hz {} ch {} bits, {} x {} frames; program {} frames, device {} frames, {} queued, {} at the device; {} underrun(s) (first at {:?}), {} frames overrun, {} lost, latency {} bytes",
                st.id,
                if st.input { "capture" } else { "playback" },
                st.owner,
                st.state,
                st.format.rate,
                st.format.channels,
                st.format.bits,
                st.periods,
                st.period_frames,
                st.program_frames,
                st.device_frames,
                st.queued_frames(),
                st.in_flight,
                st.underruns,
                st.first_underrun,
                st.overrun_frames,
                st.lost_frames,
                st.latency_bytes
            );
        }
    }

    /// The mixes and their clients, for the state dump.
    fn dump_mixes() {
        let Some(mixer) = MIX.try_lock() else {
            info!("statedump: sound: the mixer's lock is held");
            return;
        };
        let st = mixer.stats;
        info!(
            "statedump: sound: mixer: {} mix(es), {} client(s) opened since boot, {} periods mixed, {} captured, {} client underruns, {} client overruns",
            mixer.mixes.len(),
            st.clients,
            st.periods_mixed,
            st.periods_captured,
            st.underruns,
            st.overruns
        );
        for m in &mixer.mixes {
            let (clients, running) = mixer.count(m.endpoint);
            info!(
                "statedump: sound: mix on stream {} ({}): {} Hz {} ch {} bits{}, {} x {} frames; {} frames so far; {clients} client(s), {running} running{}",
                m.endpoint,
                if m.input { "capture" } else { "playback" },
                m.format.rate,
                m.format.channels,
                m.format.bits,
                if m.format.float { " float" } else { "" },
                m.periods,
                m.period_frames,
                m.frames,
                if m.draining { "; draining" } else { "" }
            );
        }
        for (id, c) in mixer.clients() {
            info!(
                "statedump: sound: client {id} of pid {} on stream {} ({}): {:?}; the program's format {} Hz {} ch {} bits{}{}{}; buffer {} frames, gain {}/65536; program {} frames, mixer {} frames, {} queued; {} underrun(s) (first at {:?}), {} frames overrun",
                c.pid,
                c.endpoint,
                if c.input { "capture" } else { "playback" },
                c.state,
                c.program.rate,
                c.program.channels,
                c.program.bits,
                if c.program.float { " float" } else { "" },
                if c.program.flags & 1 != 0 { ", event-driven" } else { "" },
                if c.program.flags & 2 != 0 { ", converted" } else { "" },
                c.buffer_frames,
                c.gain,
                c.program_frames,
                c.mixed_frames,
                c.queued_frames(),
                c.underruns,
                c.first_underrun,
                c.overrun_frames
            );
        }
    }

    /// The end of a run: waits for the playback mixes whose last client
    /// has gone to play out what the device still holds, so that their
    /// close (the `sound mix close` event, the device stream released) is
    /// part of the run rather than racing the end-of-boot lines. Bounded
    /// by the audio held: twice its duration and a period, after which
    /// what is left is said and the run goes on.
    pub fn settle() {
        let held_ms = |id: u32| -> u64 {
            DEV.lock().as_ref().and_then(|d| d.stream(id)).map_or(0, |s| {
                s.queued_frames().saturating_mul(1000) / u64::from(s.format.rate.max(1))
            })
        };
        let draining =
            || -> Option<u32> { MIX.lock().mixes.iter().find(|m| m.draining).map(|m| m.endpoint) };
        let Some(first) = draining() else { return };
        let bound = held_ms(first) * 2 + u64::from(MIX_PERIOD_MS);
        let mut waited = 0;
        while let Some(id) = draining() {
            if waited >= bound {
                warn!(
                    "sound: the run ends with the mix on stream {id} still draining ({} ms held, {waited} ms waited)",
                    held_ms(id)
                );
                return;
            }
            crate::sched::sleep_ms(u64::from(MIX_PERIOD_MS));
            waited += u64::from(MIX_PERIOD_MS);
        }
        info!("sound: draining mixes closed {waited} ms after the run");
    }

    /// The `sound:` line at the end of a boot.
    pub fn log_stats() {
        // Not under DEV: MIX is taken first, or not while DEV is held.
        let Some(s) = DEV.lock().as_ref().map(|d| d.stats) else { return };
        info!(
            "sound: virtio-sound: {} commands, {} errors, {} resets, {} periods played, {} captured, {} underruns, {} overruns",
            s.commands,
            s.errors,
            s.resets,
            s.periods_played,
            s.periods_captured,
            s.underruns,
            s.overruns
        );
        let st = MIX.lock().stats;
        if st.clients != 0 {
            info!(
                "sound: mixer: {} client stream(s), {} periods mixed, {} captured, {} client underruns, {} client overruns",
                st.clients, st.periods_mixed, st.periods_captured, st.underruns, st.overruns
            );
        }
    }
}
