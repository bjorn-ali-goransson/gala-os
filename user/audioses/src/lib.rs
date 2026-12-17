//! gala's audioses.dll: WASAPI's audio client (ROADMAP SND step 2,
//! ARCHITECTURE "Sound"), which mmdevapi.dll's IMMDevice::Activate
//! hands out (`GalaAudioClientCreate`): IAudioClient, IAudioClient2 and
//! IAudioClient3 in shared mode, and its services IAudioRenderClient,
//! IAudioCaptureClient, IAudioClock and ISimpleAudioVolume.
//!
//! A shared stream is one of the kernel mixer's clients (GalaSound's
//! SHARE): the program writes into this DLL's buffer (GetBuffer and
//! ReleaseBuffer), each release is converted to the mix's frames
//! (`gala_audio`) and written to the client's ring in the kernel, and
//! the kernel mixes every client of the endpoint onto the device
//! stream, setting the stream's event each period. Capture is the same
//! the other way: what the device recorded reaches every capture
//! client's ring, and GetBuffer hands it out a period (a packet) at a
//! time, converted to the program's format.
//!
//! The mix format is 32-bit float at the device stream's rate and
//! channels, as Windows reports one (GetMixFormat). A program's format
//! may differ in its samples (8, 16, 24 or 32-bit PCM, float) as
//! Windows' engine allows in shared mode; its rate and channels only
//! with AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM (linear interpolation for
//! the rate). The position (IAudioClock) is what the mixer has taken,
//! which is what the written frames less the padding are, as Windows'
//! shared streams keep it; the clock's frequency is the program's bytes
//! per second.
//!
//! Behaviour follows Microsoft's documentation and Wine's conformance
//! tests (dlls/mmdevapi/tests/render.c and capture.c, which run on
//! Windows). Not served yet, each recorded in the ledger when asked:
//! exclusive mode (AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED), loopback
//! capture, offload, the session interfaces (IAudioSessionControl,
//! IAudioStreamVolume, IChannelAudioVolume) and IAudioClockAdjustment;
//! ISimpleAudioVolume is the stream's own rather than its session's.

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use gala_audio::{Converter, Layout, MIX_SAMPLE, Sample, Wave};
use gala_heap as _;
use gala_lock::Lock;

const DLL_PREFIX: &[u8] = b"audioses.dll!";
include!("../../audio_common.rs");

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CloseHandle(h: usize) -> i32;
    fn QueryPerformanceCounter(count: *mut i64) -> i32;
    fn QueryPerformanceFrequency(freq: *mut i64) -> i32;
}

const IID_IAUDIOCLIENT: Guid =
    guid(0x1cb9_ad4c, 0xdbfa, 0x4c32, [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2]);
const IID_IAUDIOCLIENT2: Guid =
    guid(0x7267_78cd, 0xf60a, 0x4eda, [0x82, 0xde, 0xe4, 0x76, 0x10, 0xcd, 0x78, 0xaa]);
const IID_IAUDIOCLIENT3: Guid =
    guid(0x7ed4_ee07, 0x8e67, 0x4cd4, [0x8c, 0x1a, 0x2b, 0x7a, 0x59, 0x87, 0xad, 0x42]);
const IID_IAUDIORENDERCLIENT: Guid =
    guid(0xf294_acfc, 0x3146, 0x4483, [0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2]);
const IID_IAUDIOCAPTURECLIENT: Guid =
    guid(0xc8ad_bd64, 0xe71e, 0x48a0, [0xa4, 0xde, 0x18, 0x5c, 0x39, 0x5c, 0xd3, 0x17]);
const IID_IAUDIOCLOCK: Guid =
    guid(0xcd63_314f, 0x3fba, 0x4a1b, [0x81, 0x2c, 0xef, 0x96, 0x35, 0x87, 0x28, 0xe7]);
const IID_ISIMPLEAUDIOVOLUME: Guid =
    guid(0x87ce_5498, 0x68d6, 0x44e5, [0x92, 0x15, 0x6d, 0xa4, 0x7e, 0xf8, 0x83, 0xd8]);

const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const AUDCLNT_SHAREMODE_EXCLUSIVE: u32 = 1;
const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
const AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM: u32 = 0x8000_0000;
/// Every flag Initialize knows: the stream flags and the session flags.
const KNOWN_FLAGS: u32 = 0x0001_0000
    | AUDCLNT_STREAMFLAGS_LOOPBACK
    | AUDCLNT_STREAMFLAGS_EVENTCALLBACK
    | 0x0008_0000 // NOPERSIST
    | 0x0010_0000 // RATEADJUST
    | 0x0100_0000 // PREVENT_LOOPBACK_CAPTURE
    | 0x0800_0000 // SRC_DEFAULT_QUALITY
    | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
    | 0x1000_0000 // SESSIONFLAGS_EXPIREWHENUNOWNED
    | 0x2000_0000 // SESSIONFLAGS_DISPLAY_HIDE
    | 0x4000_0000; // SESSIONFLAGS_DISPLAY_HIDEWHENEXPIRED
const AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY: u32 = 1;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 2;
const AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ: u32 = 1;

const fn audclnt(code: u32) -> HResult {
    (0x8889_0000 | code) as i32
}
const AUDCLNT_E_NOT_INITIALIZED: HResult = audclnt(0x001);
const AUDCLNT_E_ALREADY_INITIALIZED: HResult = audclnt(0x002);
const AUDCLNT_E_WRONG_ENDPOINT_TYPE: HResult = audclnt(0x003);
const AUDCLNT_E_DEVICE_INVALIDATED: HResult = audclnt(0x004);
const AUDCLNT_E_NOT_STOPPED: HResult = audclnt(0x005);
const AUDCLNT_E_BUFFER_TOO_LARGE: HResult = audclnt(0x006);
const AUDCLNT_E_OUT_OF_ORDER: HResult = audclnt(0x007);
const AUDCLNT_E_UNSUPPORTED_FORMAT: HResult = audclnt(0x008);
const AUDCLNT_E_INVALID_SIZE: HResult = audclnt(0x009);
const AUDCLNT_E_DEVICE_IN_USE: HResult = audclnt(0x00a);
const AUDCLNT_E_BUFFER_OPERATION_PENDING: HResult = audclnt(0x00b);
const AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED: HResult = audclnt(0x00e);
const AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED: HResult = audclnt(0x011);
const AUDCLNT_E_EVENTHANDLE_NOT_SET: HResult = audclnt(0x014);
const AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE: HResult = audclnt(0x022);
const AUDCLNT_S_BUFFER_EMPTY: HResult = 0x0889_0001;

/// NTSTATUS codes GalaSound answers with.
const STATUS_NO_SUCH_DEVICE: u32 = 0xc000_000e;
const STATUS_DEVICE_BUSY: u32 = 0x8000_0011;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;

/// 100-nanosecond units per second (REFERENCE_TIME).
const HNS: u64 = 10_000_000;

/// An HRESULT for a GalaSound failure.
fn from_status(st: u32) -> HResult {
    match st {
        STATUS_NO_SUCH_DEVICE => AUDCLNT_E_DEVICE_INVALIDATED,
        STATUS_DEVICE_BUSY => AUDCLNT_E_DEVICE_IN_USE,
        STATUS_NOT_SUPPORTED => AUDCLNT_E_UNSUPPORTED_FORMAT,
        STATUS_NO_MEMORY => E_OUTOFMEMORY,
        _ => {
            record(b"GalaSound failed", LEDGER_OTHER, u64::from(st));
            E_UNEXPECTED
        }
    }
}

/// The QPC position in 100-ns units, as the clock and capture answer it.
fn qpc_hns() -> u64 {
    let (mut c, mut f) = (0i64, 0i64);
    // SAFETY: plain outputs.
    unsafe {
        QueryPerformanceCounter(&mut c);
        QueryPerformanceFrequency(&mut f);
    }
    if f <= 0 {
        return 0;
    }
    ((c as u128 * u128::from(HNS)) / f as u128) as u64
}

/// GalaSound's POSITION record, the parts a client reads.
#[derive(Default, Clone, Copy)]
struct Position {
    /// Mix frames the mixer took (render) or gave (capture).
    mixed: u64,
    /// Mix frames in the kernel's ring.
    queued: u64,
    overrun: u64,
}

fn position(handle: u64) -> Option<Position> {
    let mut r = [0u8; 88];
    if sound(SOUND_POSITION, handle, 0, r.as_mut_ptr() as usize as u64, 88) != 0 {
        return None;
    }
    let q = |at: usize| u64::from_le_bytes(r[at..at + 8].try_into().unwrap_or([0; 8]));
    Some(Position { mixed: q(16), queued: q(24), overrun: q(48) })
}

// ---- The client's state ----

/// What Initialize set up.
struct Stream {
    handle: u64,
    flags: u32,
    wave: Wave,
    /// The program's buffer, in its frames.
    buffer_frames: u32,
    /// Program to mix (render), or mix to program (capture).
    conv: Converter,
    /// The buffer GetBuffer hands out (render) or the packet it hands
    /// out (capture), in the program's format.
    data: Vec<u8>,
    /// Converted bytes on their way to or from the kernel.
    staged: Vec<u8>,
    running: bool,
    event: bool,
    /// Render: frames a GetBuffer handed out and not released yet.
    pending: Option<u32>,
    /// Program frames released (render) or handed out (capture).
    frames: u64,
    /// Capture: the packet in `data` (frames, flags, device position,
    /// QPC position), and whether GetBuffer gave it out.
    packet: Option<(u32, u32, u64, u64)>,
    given: bool,
    /// Capture: the first packet carries DATA_DISCONTINUITY, and so does
    /// the first after frames were dropped.
    first: bool,
    overrun_seen: u64,
}

struct State {
    stream: Option<Stream>,
    volume: f32,
    mute: bool,
    /// IAudioClient2::SetClientProperties' category (kept, unused).
    category: u32,
}

#[repr(C)]
struct Client {
    vtable: *const VTable<21>,
    refs: AtomicU32,
    endpoint: u32,
    input: bool,
    mix: MixFormat,
    lock: Lock,
    state: UnsafeCell<State>,
}

impl Client {
    /// Runs `f` on the state under the client's lock. `f` makes only
    /// GalaSound calls, none of which waits.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let _held = self.lock.hold();
        // SAFETY: the lock is held, so this is the only reference.
        f(unsafe { &mut *self.state.get() })
    }

    fn mix_layout(&self) -> Layout {
        Layout::mix(self.mix.rate, self.mix.channels)
    }

    /// The mix's period in 100-ns units.
    fn period_hns(&self) -> i64 {
        (u64::from(self.mix.period_frames) * HNS / u64::from(self.mix.rate.max(1))) as i64
    }
}

fn client<'a>(this: *mut c_void) -> &'a Client {
    // SAFETY: a live client this DLL made.
    unsafe { &*this.cast::<Client>() }
}

/// Creates an audio client on endpoint `endpoint` (mmdevapi.dll's
/// IMMDevice::Activate): IAudioClient, 2 or 3 at `out`.
#[unsafe(no_mangle)]
pub extern "system" fn GalaAudioClientCreate(
    endpoint: u32,
    input: u32,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let mix = match mix_format(endpoint) {
        Ok(m) => m,
        Err(st) => return from_status(st),
    };
    let Some(p) = try_box(Client {
        vtable: &CLIENT_VTABLE,
        refs: AtomicU32::new(1),
        endpoint,
        input: input != 0,
        mix,
        lock: Lock::new(b"audioses.dll!audio client"),
        state: UnsafeCell::new(State { stream: None, volume: 1.0, mute: false, category: 0 }),
    }) else {
        return E_OUTOFMEMORY;
    };
    let hr = client_query(p.cast(), riid, out);
    client_release(p.cast());
    hr
}

/// DllGetClassObject: audioses.dll serves no class gala knows a program
/// to ask for; recorded, CLASS_E_CLASSNOTAVAILABLE.
#[unsafe(no_mangle)]
pub extern "system" fn DllGetClassObject(
    clsid: *const Guid,
    _riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let c = iid_at(clsid).unwrap_or([0; 16]);
    record(b"DllGetClassObject(class)", LEDGER_UNSUPPORTED, data1(&c));
    CLASS_E_CLASSNOTAVAILABLE
}

// ---- IAudioClient3 (and so 2 and 1) ----

static CLIENT_VTABLE: VTable<21> = VTable([
    client_query as *const (),
    client_add_ref as *const (),
    client_release as *const (),
    initialize as *const (),
    get_buffer_size as *const (),
    get_stream_latency as *const (),
    get_current_padding as *const (),
    is_format_supported as *const (),
    get_mix_format as *const (),
    get_device_period as *const (),
    start as *const (),
    stop as *const (),
    reset as *const (),
    set_event_handle as *const (),
    get_service as *const (),
    is_offload_capable as *const (),
    set_client_properties as *const (),
    get_buffer_size_limits as *const (),
    get_shared_mode_engine_period as *const (),
    get_current_shared_mode_engine_period as *const (),
    initialize_shared_audio_stream as *const (),
]);

extern "system" fn client_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    if iid == IID_IUNKNOWN
        || iid == IID_IAUDIOCLIENT
        || iid == IID_IAUDIOCLIENT2
        || iid == IID_IAUDIOCLIENT3
    {
        client_add_ref(this);
        put(out, this);
        return S_OK;
    }
    // IAudioClock is a service, not an interface of the client (as on
    // Windows); IAudioClockAdjustment is not served yet.
    if iid != IID_IAUDIOCLOCK {
        record_iid("QI? IAudioClient", &iid);
    }
    E_NOINTERFACE
}

extern "system" fn client_add_ref(this: *mut c_void) -> u32 {
    client(this).refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn client_release(this: *mut c_void) -> u32 {
    let c = this.cast::<Client>();
    // SAFETY: a live client.
    let left = unsafe { (*c).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        // SAFETY: the last reference: nothing else reaches the state.
        if let Some(s) = unsafe { &mut *(*c).state.get() }.stream.take() {
            // The kernel takes the client out of the mix.
            // SAFETY: the stream's own handle.
            unsafe { CloseHandle(s.handle as usize) };
        }
        // SAFETY: from `try_box`, and nothing reaches it after this.
        unsafe { free_box(c) };
    }
    left
}

/// The format a caller passed, as bytes (a WAVEFORMATEX and, if it says
/// so, the rest of a WAVEFORMATEXTENSIBLE).
fn format_bytes<'a>(p: *const u8) -> &'a [u8] {
    // SAFETY: the caller's WAVEFORMATEX: 18 bytes, cbSize more after.
    let extra = unsafe { u16::from_le_bytes([*p.add(16), *p.add(17)]) };
    let len = gala_audio::WAVEFORMATEX_SIZE + usize::from(extra).min(22);
    // SAFETY: as above.
    unsafe { core::slice::from_raw_parts(p, len) }
}

extern "system" fn initialize(
    this: *mut c_void,
    mode: u32,
    flags: u32,
    duration: i64,
    _periodicity: i64,
    format: *const u8,
    _session: *const Guid,
) -> HResult {
    let c = client(this);
    c.with(|st| {
        if st.stream.is_some() {
            return AUDCLNT_E_ALREADY_INITIALIZED;
        }
        if mode != AUDCLNT_SHAREMODE_SHARED && mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
            return E_INVALIDARG;
        }
        if flags & !KNOWN_FLAGS != 0 {
            return E_INVALIDARG;
        }
        if format.is_null() {
            return E_POINTER;
        }
        if mode == AUDCLNT_SHAREMODE_EXCLUSIVE {
            record(b"IAudioClient::Initialize(exclusive mode)", LEDGER_UNSUPPORTED, 0);
            return AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
        }
        if flags & AUDCLNT_STREAMFLAGS_LOOPBACK != 0 {
            if c.input {
                return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
            }
            record(b"IAudioClient::Initialize(loopback capture)", LEDGER_UNSUPPORTED, 0);
            return E_NOTIMPL;
        }
        let Ok(wave) = Wave::parse(format_bytes(format)) else {
            return AUDCLNT_E_UNSUPPORTED_FORMAT;
        };
        let converts = wave.rate != c.mix.rate || wave.channels != c.mix.channels;
        if converts && flags & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM == 0 {
            return AUDCLNT_E_UNSUPPORTED_FORMAT;
        }
        // Shared mode: the duration in the stream's frames (rounded to
        // nearest), at least two engine periods.
        let min = gala_audio::frames_at(u64::from(c.mix.period_frames) * 2, c.mix.rate, wave.rate);
        let asked = (duration.max(0) as u64 * u64::from(wave.rate) + HNS / 2) / HNS;
        let buffer_frames = asked.max(min).min(u64::from(wave.rate) * 10) as u32;
        // The kernel's ring: the same frames at the mix's rate, and the
        // frame interpolation holds back.
        let mix_buffer = if converts {
            gala_audio::frames_at(u64::from(buffer_frames), wave.rate, c.mix.rate) as u32 + 2
        } else {
            buffer_frames
        };
        let (from, to) = if c.input {
            (c.mix_layout(), Layout::of(&wave))
        } else {
            (Layout::of(&wave), c.mix_layout())
        };
        let Some(conv) = Converter::new(from, to) else { return E_OUTOFMEMORY };
        let mut data = Vec::new();
        let bytes = buffer_frames as usize * usize::from(wave.block_align);
        if data.try_reserve_exact(bytes).is_err() {
            return E_OUTOFMEMORY;
        }
        data.resize(bytes, 0);
        let mut r = [0u8; 48];
        r[0..4].copy_from_slice(&1u32.to_le_bytes());
        r[4..8].copy_from_slice(&c.endpoint.to_le_bytes());
        r[8..12].copy_from_slice(&mix_buffer.to_le_bytes());
        let kflags =
            u32::from(flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK != 0) | u32::from(converts) << 1;
        r[12..16].copy_from_slice(&kflags.to_le_bytes());
        r[24..28].copy_from_slice(&wave.rate.to_le_bytes());
        r[28..30].copy_from_slice(&wave.channels.to_le_bytes());
        r[30..32].copy_from_slice(&wave.bits.to_le_bytes());
        r[32..36].copy_from_slice(&u32::from(wave.is_float()).to_le_bytes());
        let mut handle = 0u64;
        let status = sound(
            SOUND_SHARE,
            0,
            (&raw mut handle) as usize as u64,
            r.as_ptr() as usize as u64,
            48,
        );
        if status != 0 {
            return from_status(status);
        }
        let gain = if st.mute { 0 } else { (st.volume * 65536.0) as u64 };
        if gain != 65536 {
            sound(SOUND_VOLUME, handle, gain, 0, 0);
        }
        st.stream = Some(Stream {
            handle,
            flags,
            wave,
            buffer_frames,
            conv,
            data,
            staged: Vec::new(),
            running: false,
            event: false,
            pending: None,
            frames: 0,
            packet: None,
            given: false,
            first: true,
            overrun_seen: 0,
        });
        S_OK
    })
}

/// Runs `f` on an initialized stream, AUDCLNT_E_NOT_INITIALIZED without.
fn with_stream(this: *mut c_void, f: impl FnOnce(&Client, &mut Stream) -> HResult) -> HResult {
    let c = client(this);
    c.with(|st| match st.stream.as_mut() {
        Some(s) => f(c, s),
        None => AUDCLNT_E_NOT_INITIALIZED,
    })
}

extern "system" fn get_buffer_size(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    with_stream(this, |_, s| {
        put(out, s.buffer_frames);
        S_OK
    })
}

extern "system" fn get_stream_latency(this: *mut c_void, out: *mut i64) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    with_stream(this, |c, _| {
        // What the device holds after the mixer: its periods.
        put(out, c.period_hns() * i64::from(c.mix.periods));
        S_OK
    })
}

/// The padding in the program's frames: render, written and not taken
/// by the mixer yet; capture, captured and not read yet (the packet
/// held here among them).
fn padding(c: &Client, s: &Stream) -> u32 {
    let queued = position(s.handle).map_or(0, |p| p.queued);
    let frames = if s.conv.same_rate() {
        queued
    } else if c.input {
        gala_audio::frames_at(queued, c.mix.rate, s.wave.rate)
    } else {
        (queued * u64::from(s.wave.rate)) / u64::from(c.mix.rate.max(1))
    };
    let packet = if c.input { s.packet.map_or(0, |p| p.0) } else { 0 };
    (frames + u64::from(packet)).min(u64::from(s.buffer_frames)) as u32
}

extern "system" fn get_current_padding(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    with_stream(this, |c, s| {
        put(out, padding(c, s));
        S_OK
    })
}

extern "system" fn is_format_supported(
    this: *mut c_void,
    mode: u32,
    format: *const u8,
    closest: *mut *mut u8,
) -> HResult {
    let c = client(this);
    put(closest, ptr::null_mut());
    if mode != AUDCLNT_SHAREMODE_SHARED && mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
        return E_INVALIDARG;
    }
    if format.is_null() || (mode == AUDCLNT_SHAREMODE_SHARED && closest.is_null()) {
        return E_POINTER;
    }
    if mode == AUDCLNT_SHAREMODE_EXCLUSIVE {
        return AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED;
    }
    let Ok(wave) = Wave::parse(format_bytes(format)) else {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    };
    if wave.rate == c.mix.rate && wave.channels == c.mix.channels {
        return S_OK;
    }
    // Another rate or channel count: the mix format is the closest.
    let p = task_copy(&gala_audio::mix_format_bytes(c.mix.rate, c.mix.channels));
    if p.is_null() {
        return E_OUTOFMEMORY;
    }
    put(closest, p);
    S_FALSE
}

extern "system" fn get_mix_format(this: *mut c_void, out: *mut *mut u8) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    let c = client(this);
    let p = task_copy(&gala_audio::mix_format_bytes(c.mix.rate, c.mix.channels));
    put(out, p);
    if p.is_null() { E_OUTOFMEMORY } else { S_OK }
}

extern "system" fn get_device_period(
    this: *mut c_void,
    default: *mut i64,
    min: *mut i64,
) -> HResult {
    if default.is_null() && min.is_null() {
        return E_POINTER;
    }
    // One period: the engine's, which exclusive mode (not served) would
    // be the only reason to go under.
    let p = client(this).period_hns();
    put(default, p);
    put(min, p);
    S_OK
}

extern "system" fn start(this: *mut c_void) -> HResult {
    with_stream(this, |_, s| {
        if s.running {
            return AUDCLNT_E_NOT_STOPPED;
        }
        if s.flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK != 0 && !s.event {
            return AUDCLNT_E_EVENTHANDLE_NOT_SET;
        }
        let st = sound(SOUND_START, s.handle, 0, 0, 0);
        if st != 0 {
            return from_status(st);
        }
        s.running = true;
        S_OK
    })
}

extern "system" fn stop(this: *mut c_void) -> HResult {
    with_stream(this, |_, s| {
        if !s.running {
            return S_FALSE;
        }
        let st = sound(SOUND_STOP, s.handle, 0, 0, 0);
        if st != 0 {
            return from_status(st);
        }
        s.running = false;
        S_OK
    })
}

extern "system" fn reset(this: *mut c_void) -> HResult {
    with_stream(this, |_, s| {
        if s.running {
            return AUDCLNT_E_NOT_STOPPED;
        }
        if s.pending.is_some() || s.given {
            return AUDCLNT_E_BUFFER_OPERATION_PENDING;
        }
        let st = sound(SOUND_RESET, s.handle, 0, 0, 0);
        if st != 0 {
            return from_status(st);
        }
        s.conv.reset();
        s.frames = 0;
        s.packet = None;
        s.overrun_seen = position(s.handle).map_or(0, |p| p.overrun);
        S_OK
    })
}

extern "system" fn set_event_handle(this: *mut c_void, event: usize) -> HResult {
    with_stream(this, |_, s| {
        if event == 0 {
            return E_INVALIDARG;
        }
        if s.flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK == 0 {
            return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
        }
        if s.event {
            // Windows 10's answer to a second handle.
            return E_UNEXPECTED;
        }
        let st = sound(SOUND_EVENT, s.handle, event as u64, 0, 0);
        if st != 0 {
            return E_INVALIDARG;
        }
        s.event = true;
        S_OK
    })
}

extern "system" fn get_service(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    let c = client(this);
    if c.with(|st| st.stream.is_none()) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    let vtable: *const () = if iid == IID_IAUDIORENDERCLIENT {
        if c.input {
            return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        }
        (&raw const RENDER_VTABLE).cast()
    } else if iid == IID_IAUDIOCAPTURECLIENT {
        if !c.input {
            return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        }
        (&raw const CAPTURE_VTABLE).cast()
    } else if iid == IID_IAUDIOCLOCK {
        (&raw const CLOCK_VTABLE).cast()
    } else if iid == IID_ISIMPLEAUDIOVOLUME {
        (&raw const VOLUME_VTABLE).cast()
    } else {
        // IAudioStreamVolume, IAudioSessionControl, IChannelAudioVolume,
        // IAudioClockAdjustment, IAudioClock2: not served yet.
        record_iid("GetService? IAudioClient", &iid);
        return E_NOINTERFACE;
    };
    let Some(p) = try_box(Service { vtable, refs: AtomicU32::new(1), iid, owner: this }) else {
        return E_OUTOFMEMORY;
    };
    client_add_ref(this);
    put(out, p.cast());
    S_OK
}

extern "system" fn is_offload_capable(
    _this: *mut c_void,
    _category: u32,
    out: *mut i32,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, 0);
    S_OK
}

/// AudioClientProperties: cbSize, bIsOffload, eCategory, Options (the
/// last since Windows 8.1).
extern "system" fn set_client_properties(this: *mut c_void, props: *const u32) -> HResult {
    if props.is_null() {
        return E_POINTER;
    }
    // SAFETY: the caller's structure, its size read first.
    let size = unsafe { *props };
    if size != 12 && size != 16 {
        return E_INVALIDARG;
    }
    // SAFETY: at least 12 bytes, as its size says.
    let (offload, category) = unsafe { (*props.add(1), *props.add(2)) };
    if offload != 0 {
        return AUDCLNT_E_ENDPOINT_OFFLOAD_NOT_CAPABLE;
    }
    client(this).with(|st| st.category = category);
    S_OK
}

extern "system" fn get_buffer_size_limits(
    _this: *mut c_void,
    _format: *const u8,
    _event_driven: i32,
    _min: *mut i64,
    _max: *mut i64,
) -> HResult {
    not_implemented(b"IAudioClient2::GetBufferSizeLimits")
}

extern "system" fn get_shared_mode_engine_period(
    this: *mut c_void,
    format: *const u8,
    default: *mut u32,
    fundamental: *mut u32,
    min: *mut u32,
    max: *mut u32,
) -> HResult {
    if format.is_null()
        || default.is_null()
        || fundamental.is_null()
        || min.is_null()
        || max.is_null()
    {
        return E_POINTER;
    }
    let c = client(this);
    let Ok(wave) = Wave::parse(format_bytes(format)) else {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    };
    // One period, in the format's frames: the engine's period is fixed.
    let p = gala_audio::frames_at(u64::from(c.mix.period_frames), c.mix.rate, wave.rate) as u32;
    for out in [default, fundamental, min, max] {
        put(out, p);
    }
    S_OK
}

extern "system" fn get_current_shared_mode_engine_period(
    this: *mut c_void,
    format: *mut *mut u8,
    period: *mut u32,
) -> HResult {
    if format.is_null() || period.is_null() {
        return E_POINTER;
    }
    let c = client(this);
    let p = task_copy(&gala_audio::mix_format_bytes(c.mix.rate, c.mix.channels));
    put(format, p);
    if p.is_null() {
        return E_OUTOFMEMORY;
    }
    put(period, c.mix.period_frames);
    S_OK
}

extern "system" fn initialize_shared_audio_stream(
    this: *mut c_void,
    flags: u32,
    period: u32,
    format: *const u8,
    session: *const Guid,
) -> HResult {
    let c = client(this);
    if !format.is_null()
        && let Ok(wave) = Wave::parse(format_bytes(format))
    {
        let engine = gala_audio::frames_at(u64::from(c.mix.period_frames), c.mix.rate, wave.rate);
        if u64::from(period) != engine {
            record(
                b"IAudioClient3::InitializeSharedAudioStream(another period)",
                LEDGER_UNSUPPORTED,
                period.into(),
            );
        }
    }
    // The buffer: the smallest a shared stream gets.
    initialize(this, AUDCLNT_SHAREMODE_SHARED, flags, 0, 0, format, session)
}

// ---- The services: each holds a reference on its client ----

#[repr(C)]
struct Service {
    vtable: *const (),
    refs: AtomicU32,
    iid: Guid,
    owner: *mut c_void,
}

fn owner(this: *mut c_void) -> *mut c_void {
    // SAFETY: a live service this DLL made.
    unsafe { (*this.cast::<Service>()).owner }
}

extern "system" fn service_query(
    this: *mut c_void,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, ptr::null_mut());
    let Some(iid) = iid_at(riid) else { return E_POINTER };
    // SAFETY: a live service.
    let own = unsafe { (*this.cast::<Service>()).iid };
    if iid == IID_IUNKNOWN || iid == own {
        service_add_ref(this);
        put(out, this);
        return S_OK;
    }
    record_iid("QI? audio client service", &iid);
    E_NOINTERFACE
}

extern "system" fn service_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: a live service.
    unsafe { &*this.cast::<Service>() }.refs.fetch_add(1, Ordering::Relaxed) + 1
}

extern "system" fn service_release(this: *mut c_void) -> u32 {
    let s = this.cast::<Service>();
    // SAFETY: a live service.
    let left = unsafe { (*s).refs.fetch_sub(1, Ordering::Release) } - 1;
    if left == 0 {
        fence(Ordering::Acquire);
        let owner = owner(this);
        // SAFETY: from `try_box`, the last reference.
        unsafe { free_box(s) };
        client_release(owner);
    }
    left
}

// ---- IAudioRenderClient ----

static RENDER_VTABLE: VTable<5> = VTable([
    service_query as *const (),
    service_add_ref as *const (),
    service_release as *const (),
    render_get_buffer as *const (),
    render_release_buffer as *const (),
]);

extern "system" fn render_get_buffer(
    this: *mut c_void,
    frames: u32,
    data: *mut *mut u8,
) -> HResult {
    if data.is_null() {
        return E_POINTER;
    }
    put(data, ptr::null_mut());
    with_stream(owner(this), |c, s| {
        if s.pending.is_some() {
            return AUDCLNT_E_OUT_OF_ORDER;
        }
        if frames == 0 {
            return S_OK;
        }
        if frames > s.buffer_frames - padding(c, s) {
            return AUDCLNT_E_BUFFER_TOO_LARGE;
        }
        s.pending = Some(frames);
        put(data, s.data.as_mut_ptr());
        S_OK
    })
}

extern "system" fn render_release_buffer(this: *mut c_void, frames: u32, flags: u32) -> HResult {
    with_stream(owner(this), |_, s| {
        let Some(pending) = s.pending else {
            return if frames == 0 { S_OK } else { AUDCLNT_E_OUT_OF_ORDER };
        };
        if frames > pending {
            return AUDCLNT_E_INVALID_SIZE;
        }
        if flags & !AUDCLNT_BUFFERFLAGS_SILENT != 0 {
            return E_INVALIDARG;
        }
        s.pending = None;
        if frames == 0 {
            return S_OK;
        }
        let bytes = frames as usize * usize::from(s.wave.block_align);
        if flags & AUDCLNT_BUFFERFLAGS_SILENT != 0 {
            s.data[..bytes].fill(if s.wave.sample == Sample::U8 { 0x80 } else { 0 });
        }
        s.staged.clear();
        if s.conv.convert(&s.data[..bytes], &mut s.staged).is_err() {
            return E_OUTOFMEMORY;
        }
        // GetBuffer checked the room: the kernel takes it all.
        let mut at = 0;
        while at < s.staged.len() {
            let chunk = (s.staged.len() - at).min(64 * 1024);
            let mut took = 0u32;
            let st = sound(
                SOUND_WRITE,
                s.handle,
                (&raw mut took) as usize as u64,
                s.staged[at..].as_ptr() as usize as u64,
                chunk as u64,
            );
            if st != 0 {
                return from_status(st);
            }
            if took == 0 {
                record(
                    b"IAudioRenderClient::ReleaseBuffer(the mixer's ring had no room)",
                    LEDGER_OTHER,
                    (s.staged.len() - at) as u64,
                );
                break;
            }
            at += took as usize;
        }
        s.frames += u64::from(frames);
        S_OK
    })
}

// ---- IAudioCaptureClient ----

static CAPTURE_VTABLE: VTable<6> = VTable([
    service_query as *const (),
    service_add_ref as *const (),
    service_release as *const (),
    capture_get_buffer as *const (),
    capture_release_buffer as *const (),
    capture_next_packet_size as *const (),
]);

/// Makes the next packet (a period of the mix, converted) if there is
/// none and the kernel has one; its frames.
fn next_packet(c: &Client, s: &mut Stream) -> u32 {
    if let Some(p) = s.packet {
        return p.0;
    }
    let block = usize::from(s.wave.block_align);
    let mix_frame = usize::from(c.mix.channels) * MIX_SAMPLE;
    let mut raw = [0u8; 8192];
    let want = (c.mix.period_frames as usize * mix_frame).min(raw.len() / mix_frame * mix_frame);
    s.staged.clear();
    // A packet: what one period of the mix makes (the rate converter may
    // hold a frame back; then the next period is read too).
    while s.staged.len() < block {
        let mut got = 0u32;
        let st = sound(
            SOUND_READ,
            s.handle,
            (&raw mut got) as usize as u64,
            raw.as_mut_ptr() as usize as u64,
            want as u64,
        );
        if st != 0 || got == 0 {
            break;
        }
        if s.conv.convert(&raw[..got as usize], &mut s.staged).is_err() {
            return 0;
        }
    }
    let frames = (s.staged.len() / block).min(s.data.len() / block);
    if frames == 0 {
        return 0;
    }
    s.data[..frames * block].copy_from_slice(&s.staged[..frames * block]);
    let mut flags = 0;
    let overrun = position(s.handle).map_or(0, |p| p.overrun);
    if s.first || overrun != s.overrun_seen {
        flags |= AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY;
        // Frames dropped are frames of the device's time all the same.
        s.frames +=
            gala_audio::frames_at(overrun - s.overrun_seen.min(overrun), c.mix.rate, s.wave.rate);
    }
    s.first = false;
    s.overrun_seen = overrun;
    s.packet = Some((frames as u32, flags, s.frames, qpc_hns()));
    frames as u32
}

extern "system" fn capture_get_buffer(
    this: *mut c_void,
    data: *mut *mut u8,
    frames: *mut u32,
    flags: *mut u32,
    devpos: *mut u64,
    qpcpos: *mut u64,
) -> HResult {
    if data.is_null() || frames.is_null() || flags.is_null() {
        return E_POINTER;
    }
    put(data, ptr::null_mut());
    with_stream(owner(this), |c, s| {
        if s.given {
            return AUDCLNT_E_OUT_OF_ORDER;
        }
        if next_packet(c, s) == 0 {
            put(frames, 0);
            return AUDCLNT_S_BUFFER_EMPTY;
        }
        let Some((n, f, pos, qpc)) = s.packet else { return E_UNEXPECTED };
        s.given = true;
        put(data, s.data.as_mut_ptr());
        put(frames, n);
        put(flags, f);
        put(devpos, pos);
        put(qpcpos, qpc);
        S_OK
    })
}

extern "system" fn capture_release_buffer(this: *mut c_void, frames: u32) -> HResult {
    with_stream(owner(this), |_, s| {
        if !s.given {
            return if frames == 0 { S_OK } else { AUDCLNT_E_OUT_OF_ORDER };
        }
        let n = s.packet.map_or(0, |p| p.0);
        if frames != 0 && frames != n {
            return AUDCLNT_E_INVALID_SIZE;
        }
        s.given = false;
        if frames == n {
            s.packet = None;
            s.frames += u64::from(n);
        }
        S_OK
    })
}

extern "system" fn capture_next_packet_size(this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    with_stream(owner(this), |c, s| {
        put(out, next_packet(c, s));
        S_OK
    })
}

// ---- IAudioClock ----

static CLOCK_VTABLE: VTable<6> = VTable([
    service_query as *const (),
    service_add_ref as *const (),
    service_release as *const (),
    clock_frequency as *const (),
    clock_position as *const (),
    clock_characteristics as *const (),
]);

extern "system" fn clock_frequency(this: *mut c_void, out: *mut u64) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    with_stream(owner(this), |_, s| {
        // Shared mode: the stream's bytes per second.
        put(out, u64::from(s.wave.rate) * u64::from(s.wave.block_align));
        S_OK
    })
}

extern "system" fn clock_position(this: *mut c_void, pos: *mut u64, qpc: *mut u64) -> HResult {
    if pos.is_null() {
        return E_POINTER;
    }
    with_stream(owner(this), |c, s| {
        let Some(p) = position(s.handle) else { return E_UNEXPECTED };
        let frames = if s.conv.same_rate() {
            p.mixed
        } else {
            p.mixed * u64::from(s.wave.rate) / u64::from(c.mix.rate.max(1))
        };
        // Render: never past what was written.
        let frames = if c.input { frames } else { frames.min(s.frames) };
        put(pos, frames * u64::from(s.wave.block_align));
        put(qpc, qpc_hns());
        S_OK
    })
}

extern "system" fn clock_characteristics(_this: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ);
    S_OK
}

// ---- ISimpleAudioVolume: applied in the mix (the client's gain) ----

static VOLUME_VTABLE: VTable<7> = VTable([
    service_query as *const (),
    service_add_ref as *const (),
    service_release as *const (),
    volume_set as *const (),
    volume_get as *const (),
    mute_set as *const (),
    mute_get as *const (),
]);

/// Sends the client's gain to the kernel's mix.
fn apply_gain(st: &State) {
    if let Some(s) = st.stream.as_ref() {
        let gain = if st.mute { 0 } else { (st.volume * 65536.0 + 0.5) as u64 };
        sound(SOUND_VOLUME, s.handle, gain.min(65536), 0, 0);
    }
}

extern "system" fn volume_set(this: *mut c_void, level: f32, _context: *const Guid) -> HResult {
    if !(0.0..=1.0).contains(&level) {
        return E_INVALIDARG;
    }
    client(owner(this)).with(|st| {
        st.volume = level;
        apply_gain(st);
    });
    S_OK
}

extern "system" fn volume_get(this: *mut c_void, out: *mut f32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, client(owner(this)).with(|st| st.volume));
    S_OK
}

extern "system" fn mute_set(this: *mut c_void, mute: i32, _context: *const Guid) -> HResult {
    client(owner(this)).with(|st| {
        st.mute = mute != 0;
        apply_gain(st);
    });
    S_OK
}

extern "system" fn mute_get(this: *mut c_void, out: *mut i32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, i32::from(client(owner(this)).with(|st| st.mute)));
    S_OK
}
