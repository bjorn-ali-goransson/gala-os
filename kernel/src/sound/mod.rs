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
pub mod pci;
pub mod proto;

#[cfg(test)]
mod tests;

pub use kernel_side::*;

mod kernel_side {
    use super::driver::{Error, Format, Sound, State};
    use super::pci::VirtioSoundPci;
    use super::proto;
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, Ordering};

    static DEV: IrqMutex<Option<Sound<VirtioSoundPci>>> = IrqMutex::named("sound.dev", None);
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
        if !THREAD.swap(true, Ordering::AcqRel)
            && let Err(e) = crate::runtime::spawn("sound", thread, 0)
        {
            THREAD.store(false, Ordering::Release);
            warn!("sound: the sound thread could not start ({e:?}); the stream does not move");
        }
        Ok(())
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
            let (moved, open) = {
                let mut dev = DEV.lock();
                let Some(dev) = dev.as_mut() else { break };
                let moved = dev.poll();
                (moved, dev.streams().next().is_some())
            };
            if moved != 0 {
                crate::nt::sound::moved(moved);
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

    /// The device and its open streams, for the state dump.
    pub fn dump() {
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

    /// The `sound:` line at the end of a boot.
    pub fn log_stats() {
        let dev = DEV.lock();
        let Some(dev) = dev.as_ref() else { return };
        let s = dev.stats;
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
    }
}
