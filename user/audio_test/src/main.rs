//! WASAPI in shared mode (ROADMAP SND step 2, ARCHITECTURE "Sound"):
//! mmdevapi.dll's endpoints and audioses.dll's audio client, through
//! COM as programs use them. Expected results are those of Microsoft's
//! documentation and of Wine's conformance tests, which run on Windows
//! (dlls/mmdevapi/tests/mmdevenum.c, render.c, capture.c, propstore.c):
//! - CoCreateInstance(CLSID_MMDeviceEnumerator) gives the process's one
//!   enumerator (a second call gives the same pointer); GetDevice of an
//!   unknown id is E_INVALIDARG, a NULL argument E_POINTER;
//!   EnumAudioEndpoints of an unknown flow or state mask E_INVALIDARG
//!   (the collection NULL); a notification client registers (twice too),
//!   unregisters, and a second unregister is E_NOTFOUND;
//! - the collection: Item past the end E_INVALIDARG and NULL, NULL
//!   outputs E_POINTER, no IMMDeviceEnumerator; each endpoint is active,
//!   has an id, a data flow (IMMEndpoint) and a friendly name;
//! - IAudioClient before Initialize: AUDCLNT_E_NOT_INITIALIZED for every
//!   call that needs a stream; IAudioClock is a service, not an
//!   interface (E_NOINTERFACE); the device period (10 ms by default);
//!   the mix format, float WAVEFORMATEXTENSIBLE, supported as it is and
//!   as 32-bit PCM; NULL formats E_POINTER, an unknown share mode or
//!   flag E_INVALIDARG; Initialize once (AUDCLNT_E_ALREADY_INITIALIZED
//!   after), the buffer the duration asked for (MulDiv(duration, rate,
//!   10^7) frames); SetEventHandle(NULL) E_INVALIDARG; Start of an
//!   event-driven stream without its event AUDCLNT_E_EVENTHANDLE_NOT_SET;
//!   the capture service of a render stream AUDCLNT_E_WRONG_ENDPOINT_TYPE;
//! - IAudioRenderClient: GetBuffer of more than the buffer
//!   AUDCLNT_E_BUFFER_TOO_LARGE, a second GetBuffer before the release
//!   AUDCLNT_E_OUT_OF_ORDER, Reset meanwhile
//!   AUDCLNT_E_BUFFER_OPERATION_PENDING, a release of more than asked
//!   AUDCLNT_E_INVALID_SIZE, a release without a GetBuffer
//!   AUDCLNT_E_OUT_OF_ORDER (of 0 frames S_OK);
//! - IAudioClock: the frequency is the stream's bytes per second, the
//!   position 0 before the start, never past what was written, moving
//!   while it plays and 0 again after Reset; Start twice
//!   AUDCLNT_E_NOT_STOPPED, Stop twice S_FALSE;
//! - a stream at another rate and channel count (44100 Hz mono 16-bit):
//!   refused (AUDCLNT_E_UNSUPPORTED_FORMAT, IsFormatSupported S_FALSE
//!   with the mix format as the closest) unless the flag
//!   AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM asks for the conversion; timer
//!   driven (no event); ISimpleAudioVolume: mute and volume kept,
//!   a volume outside 0..1 E_INVALIDARG;
//! - IAudioCaptureClient (`capture`): GetBuffer with nothing captured
//!   AUDCLNT_S_BUFFER_EMPTY leaving the outputs alone; a packet is what
//!   GetNextPacketSize said, the first one flagged
//!   AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY and no later one; the device
//!   positions follow each other; a release of 0 frames keeps the packet,
//!   of another size AUDCLNT_E_INVALID_SIZE; Reset while running
//!   AUDCLNT_E_NOT_STOPPED.
//!
//! Arguments (gala's scenarios; xtask checks what QEMU's `wav` audiodev
//! wrote, `xtask/src/sound.rs`):
//! - `play` (`audio_test`): the 1000 Hz tone of step 1 (one second,
//!   `round(16384 sin(2 pi k / 48))`), event driven in float at the mix
//!   format, after the muted converted stream: the file must hold the
//!   tone sample for sample (one client at unit gain is exact);
//! - `mix` (`audio_mix`): this program plays the tone at half amplitude
//!   while a second process (`mix2`) plays a 500 Hz tone (each sample of
//!   the first held two frames), both started together: the file must
//!   be their sum, sample for sample;
//! - `capture` (`audio_capture`, QEMU's `none` audiodev): 0.5 s captured,
//!   all silence;
//! - `none` (`audio_none`, no sound device): no endpoint, and
//!   GetDefaultAudioEndpoint is E_NOTFOUND (Windows' answer without one).
//!
//! With no argument (Windows; CI's runner may have no audio endpoint)
//! whichever applies: `play` and `capture` on the endpoints there are,
//! or the E_NOTFOUND path, and says which ran.
//!
//! Prints `audio_test: ok` or `audio_test: check N got X (line L)` and
//! exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;

use ntrt::*;

type HResult = i32;
type Guid = [u8; 16];
type Obj = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateEventW(security: usize, manual: i32, initial: i32, name: *const u16) -> usize;
    fn SetEvent(h: usize) -> i32;
    fn WaitForSingleObject(h: usize, ms: u32) -> u32;
    fn CloseHandle(h: usize) -> i32;
    fn Sleep(ms: u32);
    fn GetModuleFileNameW(module: usize, buf: *mut u16, size: u32) -> u32;
    fn CreateProcessW(
        app: *const u16,
        cmdline: *mut u16,
        psec: usize,
        tsec: usize,
        inherit: i32,
        flags: u32,
        env: usize,
        dir: *const u16,
        si: *const StartupInfo,
        pi: *mut ProcessInformation,
    ) -> i32;
    fn GetExitCodeProcess(h: usize, code: *mut u32) -> i32;
}

#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, flags: u32) -> HResult;
    fn CoCreateInstance(
        clsid: *const Guid,
        outer: Obj,
        context: u32,
        iid: *const Guid,
        out: *mut Obj,
    ) -> HResult;
    fn CoTaskMemFree(p: *mut c_void);
    fn CoUninitialize();
    fn PropVariantClear(pv: *mut PropVariant) -> HResult;
}

#[repr(C)]
struct StartupInfo {
    cb: u32,
    rest: [u8; 100],
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    process: usize,
    thread: usize,
    pid: u32,
    tid: u32,
}

/// PROPVARIANT: the type, three reserved words, then the value.
#[repr(C)]
#[derive(Default)]
struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

#[repr(C)]
struct PropertyKey {
    fmtid: Guid,
    pid: u32,
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

const GUID_NULL: Guid = [0; 16];
const IID_IUNKNOWN: Guid = guid(0, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
const CLSID_MMDEVICEENUMERATOR: Guid =
    guid(0xbcde_0395, 0xe52f, 0x467c, [0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e]);
const IID_IMMDEVICEENUMERATOR: Guid =
    guid(0xa956_64d2, 0x9614, 0x4f35, [0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6]);
const IID_IMMNOTIFICATIONCLIENT: Guid =
    guid(0x7991_eec9, 0x7e89, 0x4d85, [0x83, 0x90, 0x6c, 0x70, 0x3c, 0xec, 0x60, 0xc0]);
const IID_IMMENDPOINT: Guid =
    guid(0x1be0_9788, 0x6894, 0x4089, [0x85, 0x86, 0x9a, 0x2a, 0x6c, 0x26, 0x5a, 0xc5]);
const IID_IAUDIOCLIENT: Guid =
    guid(0x1cb9_ad4c, 0xdbfa, 0x4c32, [0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2]);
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
const PKEY_DEVICE_FRIENDLYNAME: PropertyKey = PropertyKey {
    fmtid: guid(0xa45c_254e, 0xdf1c, 0x4efd, [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0]),
    pid: 14,
};
const PKEY_AUDIOENGINE_DEVICEFORMAT: PropertyKey = PropertyKey {
    fmtid: guid(0xf19f_064d, 0x082c, 0x4e27, [0xbc, 0x73, 0x68, 0x82, 0xa1, 0xbb, 0x8e, 0x4c]),
    pid: 0,
};
const KSDATAFORMAT_SUBTYPE_PCM: Guid = guid(1, 0, 0x10, [0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71]);
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: Guid =
    guid(3, 0, 0x10, [0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71]);

const S_OK: HResult = 0;
const S_FALSE: HResult = 1;
const E_POINTER: HResult = 0x8000_4003u32 as i32;
const E_NOINTERFACE: HResult = 0x8000_4002u32 as i32;
const E_INVALIDARG: HResult = 0x8007_0057u32 as i32;
const E_NOTFOUND: HResult = 0x8007_0490u32 as i32;
const fn audclnt(code: u32) -> HResult {
    (0x8889_0000 | code) as i32
}
const AUDCLNT_E_NOT_INITIALIZED: HResult = audclnt(0x001);
const AUDCLNT_E_ALREADY_INITIALIZED: HResult = audclnt(0x002);
const AUDCLNT_E_WRONG_ENDPOINT_TYPE: HResult = audclnt(0x003);
const AUDCLNT_E_NOT_STOPPED: HResult = audclnt(0x005);
const AUDCLNT_E_BUFFER_TOO_LARGE: HResult = audclnt(0x006);
const AUDCLNT_E_OUT_OF_ORDER: HResult = audclnt(0x007);
const AUDCLNT_E_UNSUPPORTED_FORMAT: HResult = audclnt(0x008);
const AUDCLNT_E_INVALID_SIZE: HResult = audclnt(0x009);
const AUDCLNT_E_BUFFER_OPERATION_PENDING: HResult = audclnt(0x00b);
const AUDCLNT_E_EVENTHANDLE_NOT_SET: HResult = audclnt(0x014);
const AUDCLNT_E_INVALID_STREAM_FLAG: HResult = audclnt(0x021);
const AUDCLNT_S_BUFFER_EMPTY: HResult = 0x0889_0001;

const COINIT_MULTITHREADED: u32 = 0;
const CLSCTX_INPROC_SERVER: u32 = 1;
const CLSCTX_ALL: u32 = 0x17;
const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_ALL: u32 = 2;
const E_CONSOLE: u32 = 0;
const DEVICE_STATE_ACTIVE: u32 = 1;
const DEVICE_STATEMASK_ALL: u32 = 0xf;
const STGM_READ: u32 = 0;
const VT_LPWSTR: u16 = 31;
const VT_BLOB: u16 = 65;
const SHARED: u32 = 0;
const EVENTCALLBACK: u32 = 0x0004_0000;
const NOPERSIST: u32 = 0x0008_0000;
const SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
const AUTOCONVERTPCM: u32 = 0x8000_0000;
const DATA_DISCONTINUITY: u32 = 1;
const SILENT: u32 = 2;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xfffe;
/// 100-ns units: 200 ms, the event-driven streams' buffer.
const BUFFER_HNS: i64 = 2_000_000;
const WAIT_MS: u32 = 2000;

// IUnknown
const QUERY_INTERFACE: usize = 0;
const RELEASE: usize = 2;
// IMMDeviceEnumerator
const ENUM_AUDIO_ENDPOINTS: usize = 3;
const GET_DEFAULT_AUDIO_ENDPOINT: usize = 4;
const GET_DEVICE: usize = 5;
const REGISTER: usize = 6;
const UNREGISTER: usize = 7;
// IMMDeviceCollection
const GET_COUNT: usize = 3;
const ITEM: usize = 4;
// IMMDevice
const ACTIVATE: usize = 3;
const OPEN_PROPERTY_STORE: usize = 4;
const GET_ID: usize = 5;
const GET_STATE: usize = 6;
// IMMEndpoint
const GET_DATA_FLOW: usize = 3;
// IPropertyStore
const GET_VALUE: usize = 5;
// IAudioClient
const INITIALIZE: usize = 3;
const GET_BUFFER_SIZE: usize = 4;
const GET_STREAM_LATENCY: usize = 5;
const GET_CURRENT_PADDING: usize = 6;
const IS_FORMAT_SUPPORTED: usize = 7;
const GET_MIX_FORMAT: usize = 8;
const GET_DEVICE_PERIOD: usize = 9;
const START: usize = 10;
const STOP: usize = 11;
const RESET: usize = 12;
const SET_EVENT_HANDLE: usize = 13;
const GET_SERVICE: usize = 14;
// IAudioRenderClient, IAudioCaptureClient
const GET_BUFFER: usize = 3;
const RELEASE_BUFFER: usize = 4;
const GET_NEXT_PACKET_SIZE: usize = 5;
// IAudioClock
const GET_FREQUENCY: usize = 3;
const GET_POSITION: usize = 4;
// ISimpleAudioVolume
const SET_MASTER_VOLUME: usize = 3;
const GET_MASTER_VOLUME: usize = 4;
const SET_MUTE: usize = 5;
const GET_MUTE: usize = 6;

/// One cycle of the 1000 Hz tone at 48 kHz: round(16384 sin(2 pi k / 48))
/// (sound_test's, which xtask/src/sound.rs checks).
const SINE: [i16; 48] = [
    0, 2139, 4240, 6270, 8192, 9974, 11585, 12998, 14189, 15137, 15826, 16244, 16384, 16244, 15826,
    15137, 14189, 12998, 11585, 9974, 8192, 6270, 4240, 2139, 0, -2139, -4240, -6270, -8192, -9974,
    -11585, -12998, -14189, -15137, -15826, -16244, -16384, -16244, -15826, -15137, -14189, -12998,
    -11585, -9974, -8192, -6270, -4240, -2139,
];
const TONE_FRAMES: u64 = 48000;
/// Silence written after a tone: two of the device's buffers (8 periods
/// of 10 ms each). The clock reaches the last frame written once the
/// mixer took it, while the device still holds a buffer of what it
/// took; the silence keeps the tone's end out of that buffer when the
/// program ends (and QEMU's wav backend writes on its 10 ms timer).
const TAIL_FRAMES: u64 = 2 * 3840;
const CAPTURE_FRAMES: u64 = 24000;

/// The step 1 tone (`play`).
fn tone_full(k: u64) -> i16 {
    SINE[(k % 48) as usize]
}

/// The first of the two mixed tones (`mix`): the same at half amplitude.
fn tone_a(k: u64) -> i16 {
    SINE[(k % 48) as usize] >> 1
}

/// The second (`mix2`): each sample of `tone_a` held two frames, 500 Hz.
fn tone_b(k: u64) -> i16 {
    SINE[((k / 2) % 48) as usize] >> 1
}

/// Calls slot `slot` of `obj`'s vtable as `$ty`.
macro_rules! call {
    ($obj:expr, $slot:expr, fn($($t:ty),*) $(-> $r:ty)?, $($arg:expr),*) => {{
        let obj: Obj = $obj;
        // SAFETY: a live COM object whose vtable has this slot with this
        // signature (mmdeviceapi.h, audioclient.h, propsys.h).
        unsafe {
            let vtable = *(obj as *const *const usize);
            let f: extern "system" fn(Obj $(, $t)*) $(-> $r)? =
                core::mem::transmute(*vtable.add($slot));
            f(obj $(, $arg)*)
        }
    }};
}

fn release(obj: Obj) -> u32 {
    call!(obj, RELEASE, fn() -> u32,)
}

fn query(obj: Obj, iid: &Guid) -> (HResult, Obj) {
    let mut out: Obj = core::ptr::dangling_mut();
    let hr = call!(obj, QUERY_INTERFACE, fn(*const Guid, *mut Obj) -> HResult, iid, &mut out);
    (hr, out)
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn hr(&mut self, got: HResult, want: HResult) -> Result<(), u32> {
        self.ok(got == want, got as u32 as u64)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("audio_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32((got >> 32) as u32));
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

/// A line of output, built in place.
struct Line {
    buf: [u8; 200],
    len: usize,
}

impl Line {
    fn new() -> Self {
        let mut l = Line { buf: [0; 200], len: 0 };
        l.s("audio_test: ");
        l
    }

    fn s(&mut self, s: &str) -> &mut Self {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        self
    }

    fn n(&mut self, v: u64) -> &mut Self {
        let mut d = [0u8; 20];
        let (mut v, mut i) = (v, d.len());
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(core::str::from_utf8(&d[i..]).unwrap_or("?"))
    }

    /// A NUL-terminated wide string, its ASCII (others as `?`).
    fn w(&mut self, p: *const u16) -> &mut Self {
        if p.is_null() {
            return self.s("(null)");
        }
        let mut i = 0;
        // SAFETY: a NUL-terminated string the call gave.
        while unsafe { *p.add(i) } != 0 && i < 100 {
            // SAFETY: as above, before the NUL.
            let ch = unsafe { *p.add(i) };
            let b = if (0x20..0x7f).contains(&ch) { ch as u8 } else { b'?' };
            self.s(core::str::from_utf8(&[b]).unwrap_or("?"));
            i += 1;
        }
        self
    }

    fn print(&mut self) {
        self.s("\r\n");
        write_file(stdout(), &self.buf[..self.len]);
    }
}

// ---- A notification client (IMMNotificationClient) that does nothing ----

#[repr(C)]
struct Notify {
    vtable: *const Vt,
}

// SAFETY: immutable after construction (a vtable pointer).
unsafe impl Sync for Notify {}

extern "system" fn notify_query(this: Obj, riid: *const Guid, out: *mut Obj) -> HResult {
    // SAFETY: the caller's IID and output.
    unsafe {
        if *riid == IID_IUNKNOWN || *riid == IID_IMMNOTIFICATIONCLIENT {
            *out = this;
            return S_OK;
        }
        *out = null_mut();
    }
    E_NOINTERFACE
}
extern "system" fn notify_ref(_this: Obj) -> u32 {
    1
}
extern "system" fn notify_state(_this: Obj, _id: *const u16, _state: u32) -> HResult {
    S_OK
}
extern "system" fn notify_id(_this: Obj, _id: *const u16) -> HResult {
    S_OK
}
extern "system" fn notify_default(_this: Obj, _flow: u32, _role: u32, _id: *const u16) -> HResult {
    S_OK
}
extern "system" fn notify_property(_this: Obj, _id: *const u16, _key: *const u8) -> HResult {
    S_OK
}

/// A vtable: function pointers, never written.
struct Vt(#[allow(dead_code)] [*const (); 8]);

// SAFETY: immutable function pointers.
unsafe impl Sync for Vt {}

static NOTIFY_VTABLE: Vt = Vt([
    notify_query as *const (),
    notify_ref as *const (),
    notify_ref as *const (),
    notify_state as *const (),
    notify_id as *const (),
    notify_id as *const (),
    notify_default as *const (),
    notify_property as *const (),
]);
static NOTIFY: Notify = Notify { vtable: &NOTIFY_VTABLE };
static NOTIFY2: Notify = Notify { vtable: &NOTIFY_VTABLE };

fn notify(n: &'static Notify) -> Obj {
    (n as *const Notify).cast_mut().cast()
}

// ---- The enumerator, the collection and the devices ----

fn enumerator(c: &mut Checks) -> Result<Obj, u32> {
    let mut mme: Obj = null_mut();
    // SAFETY: valid GUIDs and output.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MMDEVICEENUMERATOR,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IMMDEVICEENUMERATOR,
            &mut mme,
        )
    };
    c.hr(hr, S_OK)?;
    c.ok(!mme.is_null(), 0)?;
    let mut mme2: Obj = null_mut();
    // SAFETY: as above.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_MMDEVICEENUMERATOR,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IMMDEVICEENUMERATOR,
            &mut mme2,
        )
    };
    c.hr(hr, S_OK)?;
    release(mme2);
    // The process's one enumerator.
    c.ok(mme == mme2, mme2 as u64)?;
    let (hr, unk) = query(mme, &IID_IUNKNOWN);
    c.hr(hr, S_OK)?;
    c.ok(unk == mme, unk as u64)?;
    release(unk);
    let (hr, unk) = query(mme, &GUID_NULL);
    c.hr(hr, E_NOINTERFACE)?;
    c.ok(unk.is_null(), unk as u64)?;
    let bad: [u16; 11] = [
        b'n' as u16,
        b'o' as u16,
        b't' as u16,
        b'a' as u16,
        b'd' as u16,
        b'e' as u16,
        b'v' as u16,
        b'i' as u16,
        b'c' as u16,
        b'e' as u16,
        0,
    ];
    let get_device = |id: *const u16, out: *mut Obj| {
        call!(mme, GET_DEVICE, fn(*const u16, *mut Obj) -> HResult, id, out)
    };
    let mut dev: Obj = null_mut();
    c.hr(get_device(bad.as_ptr(), null_mut()), E_POINTER)?;
    c.hr(get_device(null_mut(), &mut dev), E_POINTER)?;
    c.hr(get_device(bad.as_ptr(), &mut dev), E_INVALIDARG)?;
    let enum_ = |flow: u32, mask: u32, out: *mut Obj| {
        call!(mme, ENUM_AUDIO_ENDPOINTS, fn(u32, u32, *mut Obj) -> HResult, flow, mask, out)
    };
    let mut col: Obj = core::ptr::dangling_mut();
    c.hr(enum_(0xffff, DEVICE_STATEMASK_ALL, &mut col), E_INVALIDARG)?;
    c.ok(col.is_null(), col as u64)?;
    c.hr(enum_(E_ALL, DEVICE_STATEMASK_ALL + 1, &mut col), E_INVALIDARG)?;
    c.hr(enum_(E_ALL, DEVICE_STATEMASK_ALL, null_mut()), E_POINTER)?;
    // Notification clients: registered (twice too), unregistered once
    // per registration, then unknown.
    let reg = |n: Obj| call!(mme, REGISTER, fn(Obj) -> HResult, n);
    let unreg = |n: Obj| call!(mme, UNREGISTER, fn(Obj) -> HResult, n);
    c.hr(reg(null_mut()), E_POINTER)?;
    c.hr(unreg(null_mut()), E_POINTER)?;
    c.hr(unreg(notify(&NOTIFY2)), E_NOTFOUND)?;
    c.hr(reg(notify(&NOTIFY)), S_OK)?;
    c.hr(reg(notify(&NOTIFY)), S_OK)?;
    c.hr(unreg(notify(&NOTIFY)), S_OK)?;
    c.hr(unreg(notify(&NOTIFY)), S_OK)?;
    c.hr(unreg(notify(&NOTIFY)), E_NOTFOUND)?;
    Ok(mme)
}

/// The friendly name of `dev` (CoTaskMemAlloc'd; NULL without one).
fn friendly_name(c: &mut Checks, dev: Obj) -> Result<PropVariant, u32> {
    let mut store: Obj = null_mut();
    let hr = call!(dev, OPEN_PROPERTY_STORE, fn(u32, *mut Obj) -> HResult, STGM_READ, &mut store);
    c.hr(hr, S_OK)?;
    let mut pv = PropVariant::default();
    let hr = call!(
        store,
        GET_VALUE,
        fn(*const PropertyKey, *mut PropVariant) -> HResult,
        &PKEY_DEVICE_FRIENDLYNAME,
        &mut pv
    );
    c.hr(hr, S_OK)?;
    c.eq(pv.vt.into(), VT_LPWSTR.into())?;
    c.ok(pv.value[0] != 0, 0)?;
    // The device's own format: a WAVEFORMATEX in a blob.
    let mut fmt = PropVariant::default();
    let hr = call!(
        store,
        GET_VALUE,
        fn(*const PropertyKey, *mut PropVariant) -> HResult,
        &PKEY_AUDIOENGINE_DEVICEFORMAT,
        &mut fmt
    );
    c.hr(hr, S_OK)?;
    c.eq(fmt.vt.into(), VT_BLOB.into())?;
    c.ok(fmt.value[0] as u32 >= 18, fmt.value[0] as u64)?;
    // SAFETY: a PROPVARIANT the store filled in.
    unsafe { PropVariantClear(&mut fmt) };
    release(store);
    Ok(pv)
}

/// Lists the endpoints; how many there are of each flow.
fn endpoints(c: &mut Checks, mme: Obj) -> Result<[u32; 2], u32> {
    let mut col: Obj = null_mut();
    let hr = call!(
        mme,
        ENUM_AUDIO_ENDPOINTS,
        fn(u32, u32, *mut Obj) -> HResult,
        E_ALL,
        DEVICE_STATE_ACTIVE,
        &mut col
    );
    c.hr(hr, S_OK)?;
    let (hr, other) = query(col, &IID_IMMDEVICEENUMERATOR);
    c.hr(hr, E_NOINTERFACE)?;
    c.ok(other.is_null(), other as u64)?;
    c.hr(call!(col, GET_COUNT, fn(*mut u32) -> HResult, null_mut()), E_POINTER)?;
    let mut count = 0u32;
    c.hr(call!(col, GET_COUNT, fn(*mut u32) -> HResult, &mut count), S_OK)?;
    let mut dev: Obj = core::ptr::dangling_mut();
    c.hr(call!(col, ITEM, fn(u32, *mut Obj) -> HResult, count, &mut dev), E_INVALIDARG)?;
    c.ok(dev.is_null(), dev as u64)?;
    c.hr(call!(col, ITEM, fn(u32, *mut Obj) -> HResult, 0, null_mut()), E_POINTER)?;
    let mut flows = [0u32; 2];
    for i in 0..count {
        let mut dev: Obj = null_mut();
        c.hr(call!(col, ITEM, fn(u32, *mut Obj) -> HResult, i, &mut dev), S_OK)?;
        let mut state = 0u32;
        c.hr(call!(dev, GET_STATE, fn(*mut u32) -> HResult, &mut state), S_OK)?;
        c.eq(state.into(), DEVICE_STATE_ACTIVE.into())?;
        let mut id: *mut u16 = null_mut();
        c.hr(call!(dev, GET_ID, fn(*mut *mut u16) -> HResult, &mut id), S_OK)?;
        c.ok(!id.is_null(), 0)?;
        // The same device by its id.
        let mut again: Obj = null_mut();
        let hr = call!(mme, GET_DEVICE, fn(*const u16, *mut Obj) -> HResult, id, &mut again);
        c.hr(hr, S_OK)?;
        release(again);
        let (hr, ep) = query(dev, &IID_IMMENDPOINT);
        c.hr(hr, S_OK)?;
        let mut flow = 9u32;
        c.hr(call!(ep, GET_DATA_FLOW, fn(*mut u32) -> HResult, &mut flow), S_OK)?;
        c.ok(flow < 2, flow.into())?;
        release(ep);
        flows[flow as usize] += 1;
        let mut name = friendly_name(c, dev)?;
        Line::new()
            .s("endpoint ")
            .s(if flow == E_RENDER { "render " } else { "capture " })
            .w(name.value[0] as *const u16)
            .print();
        // SAFETY: a PROPVARIANT GetValue filled in; the id GetId gave.
        unsafe {
            PropVariantClear(&mut name);
            CoTaskMemFree(id.cast());
        }
        release(dev);
    }
    release(col);
    Ok(flows)
}

/// The default endpoint of `flow` (Err(hr) without one).
fn default_endpoint(mme: Obj, flow: u32) -> Result<Obj, HResult> {
    let mut dev: Obj = core::ptr::dangling_mut();
    let hr = call!(
        mme,
        GET_DEFAULT_AUDIO_ENDPOINT,
        fn(u32, u32, *mut Obj) -> HResult,
        flow,
        E_CONSOLE,
        &mut dev
    );
    if hr == S_OK { Ok(dev) } else { Err(hr) }
}

fn activate(c: &mut Checks, dev: Obj, iid: &Guid) -> Result<Obj, u32> {
    let mut client: Obj = null_mut();
    let hr = call!(
        dev,
        ACTIVATE,
        fn(*const Guid, u32, *const u8, *mut Obj) -> HResult,
        iid,
        CLSCTX_ALL,
        core::ptr::null(),
        &mut client
    );
    c.hr(hr, S_OK)?;
    c.ok(!client.is_null(), 0)?;
    Ok(client)
}

// ---- Formats ----

/// The mix format (GetMixFormat), as its WAVEFORMATEXTENSIBLE's bytes.
#[derive(Clone, Copy)]
struct Format {
    bytes: [u8; 40],
}

impl Format {
    fn tag(&self) -> u16 {
        u16::from_le_bytes([self.bytes[0], self.bytes[1]])
    }
    fn channels(&self) -> u16 {
        u16::from_le_bytes([self.bytes[2], self.bytes[3]])
    }
    fn rate(&self) -> u32 {
        u32::from_le_bytes([self.bytes[4], self.bytes[5], self.bytes[6], self.bytes[7]])
    }
    fn block(&self) -> u16 {
        u16::from_le_bytes([self.bytes[12], self.bytes[13]])
    }
    fn ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }
}

fn mix_format(c: &mut Checks, client: Obj) -> Result<Format, u32> {
    let mut p: *mut u8 = null_mut();
    c.hr(call!(client, GET_MIX_FORMAT, fn(*mut *mut u8) -> HResult, &mut p), S_OK)?;
    c.ok(!p.is_null(), 0)?;
    let mut f = Format { bytes: [0; 40] };
    // SAFETY: the WAVEFORMATEXTENSIBLE GetMixFormat allocated (40 bytes
    // when its tag says so, checked next).
    unsafe {
        core::ptr::copy_nonoverlapping(p, f.bytes.as_mut_ptr(), 18);
        if u16::from_le_bytes([*p, *p.add(1)]) == WAVE_FORMAT_EXTENSIBLE {
            core::ptr::copy_nonoverlapping(p, f.bytes.as_mut_ptr(), 40);
        }
        CoTaskMemFree(p.cast());
    }
    // Float, WAVEFORMATEXTENSIBLE, a sample of 4 bytes per channel.
    c.eq(f.tag().into(), WAVE_FORMAT_EXTENSIBLE.into())?;
    c.eq(u16::from_le_bytes([f.bytes[16], f.bytes[17]]).into(), 22)?;
    c.eq(u16::from_le_bytes([f.bytes[14], f.bytes[15]]).into(), 32)?;
    c.ok(f.bytes[24..40] == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT, 0)?;
    c.eq(f.block().into(), u64::from(f.channels()) * 4)?;
    let avg = u32::from_le_bytes([f.bytes[8], f.bytes[9], f.bytes[10], f.bytes[11]]);
    c.eq(avg.into(), u64::from(f.rate()) * u64::from(f.block()))?;
    Ok(f)
}

/// A WAVEFORMATEX of 16-bit PCM.
fn pcm16(rate: u32, channels: u16) -> [u8; 18] {
    let mut b = [0u8; 18];
    let block = channels * 2;
    b[0..2].copy_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    b[2..4].copy_from_slice(&channels.to_le_bytes());
    b[4..8].copy_from_slice(&rate.to_le_bytes());
    b[8..12].copy_from_slice(&(rate * u32::from(block)).to_le_bytes());
    b[12..14].copy_from_slice(&block.to_le_bytes());
    b[14..16].copy_from_slice(&16u16.to_le_bytes());
    b
}

fn initialize(client: Obj, flags: u32, duration: i64, format: *const u8) -> HResult {
    call!(
        client,
        INITIALIZE,
        fn(u32, u32, i64, i64, *const u8, *const Guid) -> HResult,
        SHARED,
        flags,
        duration,
        0,
        format,
        core::ptr::null()
    )
}

fn hr_of(client: Obj, slot: usize) -> HResult {
    call!(client, slot, fn() -> HResult,)
}

fn service(c: &mut Checks, client: Obj, iid: &Guid) -> Result<Obj, u32> {
    let mut s: Obj = null_mut();
    let hr = call!(client, GET_SERVICE, fn(*const Guid, *mut Obj) -> HResult, iid, &mut s);
    c.hr(hr, S_OK)?;
    c.ok(!s.is_null(), 0)?;
    Ok(s)
}

fn padding(c: &mut Checks, client: Obj) -> Result<u32, u32> {
    let mut p = u32::MAX;
    c.hr(call!(client, GET_CURRENT_PADDING, fn(*mut u32) -> HResult, &mut p), S_OK)?;
    Ok(p)
}

fn position(c: &mut Checks, clock: Obj) -> Result<u64, u32> {
    let (mut pos, mut qpc) = (u64::MAX, 0u64);
    let hr = call!(clock, GET_POSITION, fn(*mut u64, *mut u64) -> HResult, &mut pos, &mut qpc);
    c.hr(hr, S_OK)?;
    c.ok(qpc != 0, 0)?;
    Ok(pos)
}

// ---- IAudioClient's checks before and around Initialize ----

/// Everything that needs no stream, then Initialize's refusals.
fn client_checks(c: &mut Checks, client: Obj, mix: &Format) -> Result<(), u32> {
    let mut u = 0u32;
    let mut t = 0i64;
    let mut o: Obj = null_mut();
    c.hr(
        call!(client, GET_BUFFER_SIZE, fn(*mut u32) -> HResult, &mut u),
        AUDCLNT_E_NOT_INITIALIZED,
    )?;
    c.hr(
        call!(client, GET_STREAM_LATENCY, fn(*mut i64) -> HResult, &mut t),
        AUDCLNT_E_NOT_INITIALIZED,
    )?;
    c.hr(
        call!(client, GET_CURRENT_PADDING, fn(*mut u32) -> HResult, &mut u),
        AUDCLNT_E_NOT_INITIALIZED,
    )?;
    c.hr(hr_of(client, START), AUDCLNT_E_NOT_INITIALIZED)?;
    c.hr(hr_of(client, STOP), AUDCLNT_E_NOT_INITIALIZED)?;
    c.hr(hr_of(client, RESET), AUDCLNT_E_NOT_INITIALIZED)?;
    c.hr(call!(client, SET_EVENT_HANDLE, fn(usize) -> HResult, 1), AUDCLNT_E_NOT_INITIALIZED)?;
    let hr = call!(
        client,
        GET_SERVICE,
        fn(*const Guid, *mut Obj) -> HResult,
        &IID_IAUDIORENDERCLIENT,
        &mut o
    );
    c.hr(hr, AUDCLNT_E_NOT_INITIALIZED)?;
    let (hr, x) = query(client, &IID_IAUDIOCLOCK);
    c.hr(hr, E_NOINTERFACE)?;
    c.ok(x.is_null(), x as u64)?;
    let (hr, x) = query(client, &GUID_NULL);
    c.hr(hr, E_NOINTERFACE)?;
    c.ok(x.is_null(), x as u64)?;
    // The device period: 10 ms by default, the minimum no more.
    let (mut def, mut min) = (0i64, 0i64);
    c.hr(
        call!(client, GET_DEVICE_PERIOD, fn(*mut i64, *mut i64) -> HResult, null_mut(), null_mut()),
        E_POINTER,
    )?;
    c.hr(
        call!(client, GET_DEVICE_PERIOD, fn(*mut i64, *mut i64) -> HResult, &mut def, &mut min),
        S_OK,
    )?;
    c.ok(min > 0 && min <= def, min as u64)?;
    if strict() {
        c.eq(def as u64, 100_000)?;
    }
    // The mix format is supported as it is, and as 32-bit PCM.
    let support = |fmt: *const u8, closest: *mut *mut u8| {
        call!(
            client,
            IS_FORMAT_SUPPORTED,
            fn(u32, *const u8, *mut *mut u8) -> HResult,
            SHARED,
            fmt,
            closest
        )
    };
    let mut closest: *mut u8 = core::ptr::dangling_mut();
    c.hr(support(mix.ptr(), &mut closest), S_OK)?;
    c.ok(closest.is_null(), closest as u64)?;
    let mut pcm = *mix;
    pcm.bytes[24..40].copy_from_slice(&KSDATAFORMAT_SUBTYPE_PCM);
    closest = core::ptr::dangling_mut();
    c.hr(support(pcm.ptr(), &mut closest), S_OK)?;
    c.ok(closest.is_null(), closest as u64)?;
    closest = core::ptr::dangling_mut();
    c.hr(support(null_mut(), &mut closest), E_POINTER)?;
    c.ok(closest.is_null(), closest as u64)?;
    c.hr(support(mix.ptr(), null_mut()), E_POINTER)?;
    let hr = call!(
        client,
        IS_FORMAT_SUPPORTED,
        fn(u32, *const u8, *mut *mut u8) -> HResult,
        0xffff_ffff,
        mix.ptr(),
        &mut closest
    );
    c.hr(hr, E_INVALIDARG)?;
    // Initialize's refusals.
    let hr = call!(
        client,
        INITIALIZE,
        fn(u32, u32, i64, i64, *const u8, *const Guid) -> HResult,
        3,
        0,
        BUFFER_HNS,
        0,
        mix.ptr(),
        core::ptr::null()
    );
    c.hr(hr, E_INVALIDARG)?;
    let hr = initialize(client, 0xffff_ffff, BUFFER_HNS, mix.ptr());
    c.ok(hr == E_INVALIDARG || hr == AUDCLNT_E_INVALID_STREAM_FLAG, hr as u32 as u64)?;
    c.hr(initialize(client, 0, BUFFER_HNS, null_mut()), E_POINTER)?;
    Ok(())
}

// ---- Playback ----

/// An event-driven render stream at the mix format.
struct Render {
    client: Obj,
    render: Obj,
    clock: Obj,
    event: usize,
    format: Format,
    buffer: u32,
    written: u64,
    total: u64,
    tone: fn(u64) -> i16,
}

impl Render {
    /// Writes the tone (then the silence after it) while there is room.
    fn fill(&mut self, c: &mut Checks) -> Result<(), u32> {
        let free = self.buffer - padding(c, self.client)?;
        let n = (self.total - self.written).min(u64::from(free)) as u32;
        if n == 0 {
            return Ok(());
        }
        let mut data: *mut u8 = null_mut();
        let hr = call!(self.render, GET_BUFFER, fn(u32, *mut *mut u8) -> HResult, n, &mut data);
        c.hr(hr, S_OK)?;
        c.ok(!data.is_null(), 0)?;
        let ch = usize::from(self.format.channels());
        let mut silent = true;
        for i in 0..n as usize {
            let k = self.written + i as u64;
            let v = if k < TONE_FRAMES { (self.tone)(k) } else { 0 };
            silent &= v == 0;
            let x = (f32::from(v) / 32768.0).to_le_bytes();
            for j in 0..ch {
                // SAFETY: GetBuffer gave `n` frames of `ch` floats.
                unsafe {
                    core::ptr::copy_nonoverlapping(x.as_ptr(), data.add((i * ch + j) * 4), 4)
                };
            }
        }
        // The silence after the tone goes as AUDCLNT_BUFFERFLAGS_SILENT.
        let flags = if silent { SILENT } else { 0 };
        let hr = call!(self.render, RELEASE_BUFFER, fn(u32, u32) -> HResult, n, flags);
        c.hr(hr, S_OK)?;
        self.written += u64::from(n);
        Ok(())
    }

    /// Plays until everything written was taken; the clock must move.
    fn play(&mut self, c: &mut Checks) -> Result<(), u32> {
        let mut last = 0u64;
        let mut moved = false;
        let block = u64::from(self.format.block());
        let mut waits = 0;
        loop {
            // SAFETY: an event handle this program made.
            c.eq(unsafe { WaitForSingleObject(self.event, WAIT_MS) }.into(), 0)?;
            self.fill(c)?;
            let pos = position(c, self.clock)?;
            c.ok(pos >= last, pos)?;
            c.ok(pos <= self.written * block, pos)?;
            moved |= pos > last;
            last = pos;
            if self.written == self.total && padding(c, self.client)? == 0 {
                break;
            }
            waits += 1;
            // Every wait is a period (10 ms): far more than the run needs.
            c.ok(waits < 2000, waits)?;
        }
        c.ok(moved, last)?;
        if on_gala() {
            // gala's position is what the mixer took: all of it.
            c.eq(last, self.written * block)?;
        }
        Ok(())
    }

    fn close(self) {
        release(self.render);
        release(self.clock);
        release(self.client);
        // SAFETY: the event this stream made.
        unsafe { CloseHandle(self.event) };
    }
}

/// Sets up an event-driven stream on `dev` that will play `tone`: with
/// every check of `client_checks` and the render client's on the way
/// when `checks`.
fn render_stream(
    c: &mut Checks,
    dev: Obj,
    tone: fn(u64) -> i16,
    checks: bool,
) -> Result<Render, u32> {
    let client = activate(c, dev, &IID_IAUDIOCLIENT)?;
    let mix = mix_format(c, client)?;
    if checks {
        client_checks(c, client, &mix)?;
    }
    c.hr(initialize(client, EVENTCALLBACK, BUFFER_HNS, mix.ptr()), S_OK)?;
    c.hr(initialize(client, EVENTCALLBACK, BUFFER_HNS, mix.ptr()), AUDCLNT_E_ALREADY_INITIALIZED)?;
    let mut buffer = 0u32;
    c.hr(call!(client, GET_BUFFER_SIZE, fn(*mut u32) -> HResult, &mut buffer), S_OK)?;
    // MulDiv(duration, rate, 10^7).
    let want = (BUFFER_HNS as u64 * u64::from(mix.rate()) + 5_000_000) / 10_000_000;
    c.eq(buffer.into(), want)?;
    // SAFETY: plain call.
    let event = unsafe { CreateEventW(0, 0, 0, null_mut()) };
    c.ok(event != 0, 0)?;
    if checks {
        c.hr(hr_of(client, START), AUDCLNT_E_EVENTHANDLE_NOT_SET)?;
        c.hr(call!(client, SET_EVENT_HANDLE, fn(usize) -> HResult, 0), E_INVALIDARG)?;
        let mut o: Obj = core::ptr::dangling_mut();
        let hr = call!(
            client,
            GET_SERVICE,
            fn(*const Guid, *mut Obj) -> HResult,
            &IID_IAUDIOCAPTURECLIENT,
            &mut o
        );
        c.hr(hr, AUDCLNT_E_WRONG_ENDPOINT_TYPE)?;
        let mut latency = 0i64;
        c.hr(call!(client, GET_STREAM_LATENCY, fn(*mut i64) -> HResult, &mut latency), S_OK)?;
    }
    c.hr(call!(client, SET_EVENT_HANDLE, fn(usize) -> HResult, event), S_OK)?;
    let render = service(c, client, &IID_IAUDIORENDERCLIENT)?;
    let clock = service(c, client, &IID_IAUDIOCLOCK)?;
    let mut freq = 0u64;
    c.hr(call!(clock, GET_FREQUENCY, fn(*mut u64) -> HResult, &mut freq), S_OK)?;
    c.eq(freq, u64::from(mix.rate()) * u64::from(mix.block()))?;
    let got = position(c, clock)?;
    c.eq(got, 0)?;
    let s = Render {
        client,
        render,
        clock,
        event,
        format: mix,
        buffer,
        written: 0,
        total: TONE_FRAMES + TAIL_FRAMES,
        tone,
    };
    if checks {
        render_checks(c, &s)?;
    }
    Ok(s)
}

/// The render client's order and size rules (nothing is written).
fn render_checks(c: &mut Checks, s: &Render) -> Result<(), u32> {
    let get = |n: u32, data: *mut *mut u8| {
        call!(s.render, GET_BUFFER, fn(u32, *mut *mut u8) -> HResult, n, data)
    };
    let rel = |n: u32| call!(s.render, RELEASE_BUFFER, fn(u32, u32) -> HResult, n, 0);
    let call_hr = |slot: usize| hr_of(s.client, slot);
    c.hr(
        call!(s.clock, GET_POSITION, fn(*mut u64, *mut u64) -> HResult, null_mut(), null_mut()),
        E_POINTER,
    )?;
    let mut data: *mut u8 = core::ptr::dangling_mut();
    c.hr(get(s.buffer + 1, &mut data), AUDCLNT_E_BUFFER_TOO_LARGE)?;
    c.hr(get(0, &mut data), S_OK)?;
    c.hr(rel(5), AUDCLNT_E_OUT_OF_ORDER)?;
    c.hr(rel(0), S_OK)?;
    let n = s.buffer / 2;
    c.hr(get(n, &mut data), S_OK)?;
    c.ok(!data.is_null(), 0)?;
    let mut again: *mut u8 = core::ptr::dangling_mut();
    c.hr(get(n, &mut again), AUDCLNT_E_OUT_OF_ORDER)?;
    c.ok(again.is_null(), again as u64)?;
    c.hr(call_hr(RESET), AUDCLNT_E_BUFFER_OPERATION_PENDING)?;
    c.hr(rel(n + 1), AUDCLNT_E_INVALID_SIZE)?;
    // Nothing written: a release of none ends the operation.
    c.hr(rel(0), S_OK)?;
    let got = padding(c, s.client)?;
    c.eq(got.into(), 0)?;
    Ok(())
}

/// Starts `s` (prefilled) and plays it to the end; Stop, Reset after.
fn run_stream(c: &mut Checks, s: &mut Render, checks: bool) -> Result<(), u32> {
    s.fill(c)?;
    let got = padding(c, s.client)?;
    c.eq(got.into(), s.buffer.into())?;
    c.hr(hr_of(s.client, START), S_OK)?;
    if checks {
        c.hr(hr_of(s.client, START), AUDCLNT_E_NOT_STOPPED)?;
    }
    s.play(c)?;
    c.hr(hr_of(s.client, STOP), S_OK)?;
    c.hr(hr_of(s.client, STOP), S_FALSE)?;
    c.hr(hr_of(s.client, RESET), S_OK)?;
    c.hr(hr_of(s.client, RESET), S_OK)?;
    let got = padding(c, s.client)?;
    c.eq(got.into(), 0)?;
    let got = position(c, s.clock)?;
    c.eq(got, 0)?;
    Ok(())
}

/// A muted stream at 44100 Hz mono 16-bit, converted by the audio
/// client (AUTOCONVERTPCM), timer driven: it must play (its clock moves)
/// and add nothing to the output.
fn converted(c: &mut Checks, dev: Obj) -> Result<(), u32> {
    const RATE: u32 = 44100;
    let client = activate(c, dev, &IID_IAUDIOCLIENT3)?;
    let mix = mix_format(c, client)?;
    let fmt = pcm16(RATE, 1);
    if mix.rate() != RATE || mix.channels() != 1 {
        let mut closest: *mut u8 = null_mut();
        let hr = call!(
            client,
            IS_FORMAT_SUPPORTED,
            fn(u32, *const u8, *mut *mut u8) -> HResult,
            SHARED,
            fmt.as_ptr(),
            &mut closest
        );
        c.hr(hr, S_FALSE)?;
        c.ok(!closest.is_null(), 0)?;
        // SAFETY: the format IsFormatSupported allocated.
        unsafe { CoTaskMemFree(closest.cast()) };
        c.hr(initialize(client, 0, 1_000_000, fmt.as_ptr()), AUDCLNT_E_UNSUPPORTED_FORMAT)?;
    }
    let flags = AUTOCONVERTPCM | SRC_DEFAULT_QUALITY | NOPERSIST;
    c.hr(initialize(client, flags, 1_000_000, fmt.as_ptr()), S_OK)?;
    let mut buffer = 0u32;
    c.hr(call!(client, GET_BUFFER_SIZE, fn(*mut u32) -> HResult, &mut buffer), S_OK)?;
    c.eq(buffer.into(), u64::from(RATE / 10))?;
    let volume = service(c, client, &IID_ISIMPLEAUDIOVOLUME)?;
    let set_mute =
        |m: i32| call!(volume, SET_MUTE, fn(i32, *const Guid) -> HResult, m, core::ptr::null());
    let set_volume = |v: f32| {
        call!(volume, SET_MASTER_VOLUME, fn(f32, *const Guid) -> HResult, v, core::ptr::null())
    };
    c.hr(set_mute(1), S_OK)?;
    let mut mute = 0i32;
    c.hr(call!(volume, GET_MUTE, fn(*mut i32) -> HResult, &mut mute), S_OK)?;
    c.eq(mute as u64, 1)?;
    c.hr(set_volume(1.5), E_INVALIDARG)?;
    c.hr(set_volume(0.25), S_OK)?;
    let mut v = 0f32;
    c.hr(call!(volume, GET_MASTER_VOLUME, fn(*mut f32) -> HResult, &mut v), S_OK)?;
    c.ok(v == 0.25, u64::from(v.to_bits()))?;
    let render = service(c, client, &IID_IAUDIORENDERCLIENT)?;
    let clock = service(c, client, &IID_IAUDIOCLOCK)?;
    let mut freq = 0u64;
    c.hr(call!(clock, GET_FREQUENCY, fn(*mut u64) -> HResult, &mut freq), S_OK)?;
    c.eq(freq, u64::from(RATE) * 2)?;
    // A square wave: loud, were it not muted.
    let mut data: *mut u8 = null_mut();
    let hr = call!(render, GET_BUFFER, fn(u32, *mut *mut u8) -> HResult, buffer, &mut data);
    c.hr(hr, S_OK)?;
    for i in 0..buffer as usize {
        let s: i16 = if (i / 22) % 2 == 0 { 8000 } else { -8000 };
        // SAFETY: GetBuffer gave `buffer` frames of one 16-bit sample.
        unsafe { core::ptr::copy_nonoverlapping(s.to_le_bytes().as_ptr(), data.add(i * 2), 2) };
    }
    c.hr(call!(render, RELEASE_BUFFER, fn(u32, u32) -> HResult, buffer, 0), S_OK)?;
    c.hr(hr_of(client, START), S_OK)?;
    // Timer driven: polled.
    let mut polls = 0;
    while padding(c, client)? != 0 {
        // SAFETY: plain call.
        unsafe { Sleep(10) };
        polls += 1;
        c.ok(polls < 300, polls)?;
    }
    let pos = position(c, clock)?;
    c.ok(pos > 0 && pos <= u64::from(buffer) * 2, pos)?;
    c.hr(hr_of(client, STOP), S_OK)?;
    // As it was (Windows keeps a session's volume).
    c.hr(set_mute(0), S_OK)?;
    c.hr(set_volume(1.0), S_OK)?;
    release(render);
    release(clock);
    release(volume);
    release(client);
    print("audio_test: converted stream played (44100 Hz mono 16-bit, muted)\r\n");
    Ok(())
}

fn playback(c: &mut Checks, dev: Obj) -> Result<(), u32> {
    converted(c, dev)?;
    let mut s = render_stream(c, dev, tone_full, true)?;
    let mix = s.format;
    Line::new()
        .s("mix format ")
        .n(mix.rate().into())
        .s(" Hz, ")
        .n(mix.channels().into())
        .s(" channel(s), 32-bit float")
        .print();
    run_stream(c, &mut s, true)?;
    s.close();
    print("audio_test: played 48000 frames of a 1000 Hz tone (event driven, float)\r\n");
    Ok(())
}

// ---- Two processes at once ----

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (i, b) in s.bytes().enumerate().take(N - 1) {
        w[i] = u16::from(b);
    }
    w
}

const READY: &str = "gala_audio_test_ready";
const GO: &str = "gala_audio_test_go";

/// `mix`: this program's tone while a second process plays its own.
fn mix_parent(c: &mut Checks, dev: Obj) -> Result<(), u32> {
    let ready_name: [u16; 32] = wide(READY);
    let go_name: [u16; 32] = wide(GO);
    // SAFETY: plain calls with NUL-terminated names.
    let (ready, go) = unsafe {
        (CreateEventW(0, 1, 0, ready_name.as_ptr()), CreateEventW(0, 1, 0, go_name.as_ptr()))
    };
    c.ok(ready != 0 && go != 0, 0)?;
    let mut s = render_stream(c, dev, tone_a, false)?;
    let mut path = [0u16; 300];
    // SAFETY: the buffer and its size.
    let len = unsafe { GetModuleFileNameW(0, path.as_mut_ptr().add(1), 260) } as usize;
    c.ok(len > 0 && len < 260, len as u64)?;
    path[0] = u16::from(b'"');
    let tail: [u16; 8] = wide("\" mix2");
    path[len + 1..len + 1 + 7].copy_from_slice(&tail[..7]);
    let si = StartupInfo { cb: core::mem::size_of::<StartupInfo>() as u32, rest: [0; 100] };
    let mut pi = ProcessInformation::default();
    // SAFETY: a NUL-terminated, writable command line and the outputs.
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            path.as_mut_ptr(),
            0,
            0,
            0,
            0,
            0,
            core::ptr::null(),
            &si,
            &mut pi,
        )
    };
    c.ok(ok != 0, 0)?;
    // Both streams set up and prefilled: both start now.
    // SAFETY: the events made above.
    c.eq(unsafe { WaitForSingleObject(ready, 20_000) }.into(), 0)?;
    // SAFETY: as above.
    unsafe { SetEvent(go) };
    run_stream(c, &mut s, false)?;
    s.close();
    // SAFETY: the child's handle.
    c.eq(unsafe { WaitForSingleObject(pi.process, 20_000) }.into(), 0)?;
    let mut code = u32::MAX;
    // SAFETY: as above.
    unsafe { GetExitCodeProcess(pi.process, &mut code) };
    c.eq(code.into(), 0)?;
    // SAFETY: handles this program owns.
    unsafe {
        CloseHandle(pi.process);
        CloseHandle(pi.thread);
        CloseHandle(ready);
        CloseHandle(go);
    }
    print("audio_test: played the 1000 Hz tone while a second process played the 500 Hz one\r\n");
    Ok(())
}

/// `mix2`: the second process.
fn mix_child(c: &mut Checks, dev: Obj) -> Result<(), u32> {
    let ready_name: [u16; 32] = wide(READY);
    let go_name: [u16; 32] = wide(GO);
    // SAFETY: plain calls with NUL-terminated names (the parent's events).
    let (ready, go) = unsafe {
        (CreateEventW(0, 1, 0, ready_name.as_ptr()), CreateEventW(0, 1, 0, go_name.as_ptr()))
    };
    c.ok(ready != 0 && go != 0, 0)?;
    let mut s = render_stream(c, dev, tone_b, false)?;
    s.fill(c)?;
    // SAFETY: the events made above.
    unsafe { SetEvent(ready) };
    // SAFETY: as above.
    c.eq(unsafe { WaitForSingleObject(go, 20_000) }.into(), 0)?;
    run_stream(c, &mut s, false)?;
    s.close();
    // SAFETY: handles this program owns.
    unsafe {
        CloseHandle(ready);
        CloseHandle(go);
    }
    Ok(())
}

// ---- Capture ----

fn capture(c: &mut Checks, dev: Obj, silence: bool) -> Result<(), u32> {
    let client = activate(c, dev, &IID_IAUDIOCLIENT)?;
    let mix = mix_format(c, client)?;
    c.hr(initialize(client, EVENTCALLBACK, 1_000_000, mix.ptr()), S_OK)?;
    // SAFETY: plain call.
    let event = unsafe { CreateEventW(0, 0, 0, null_mut()) };
    c.hr(call!(client, SET_EVENT_HANDLE, fn(usize) -> HResult, event), S_OK)?;
    let mut o: Obj = core::ptr::dangling_mut();
    let hr = call!(
        client,
        GET_SERVICE,
        fn(*const Guid, *mut Obj) -> HResult,
        &IID_IAUDIORENDERCLIENT,
        &mut o
    );
    c.hr(hr, AUDCLNT_E_WRONG_ENDPOINT_TYPE)?;
    let cap = service(c, client, &IID_IAUDIOCAPTURECLIENT)?;
    let next = |out: *mut u32| call!(cap, GET_NEXT_PACKET_SIZE, fn(*mut u32) -> HResult, out);
    let get =
        |data: *mut *mut u8, frames: *mut u32, flags: *mut u32, dp: *mut u64, qp: *mut u64| {
            call!(
                cap,
                GET_BUFFER,
                fn(*mut *mut u8, *mut u32, *mut u32, *mut u64, *mut u64) -> HResult,
                data,
                frames,
                flags,
                dp,
                qp
            )
        };
    let rel = |n: u32| call!(cap, RELEASE_BUFFER, fn(u32) -> HResult, n);
    c.hr(next(null_mut()), E_POINTER)?;
    let (mut data, mut frames, mut flags, mut dp, mut qp) = (null_mut(), 0u32, 0u32, 0u64, 0u64);
    c.hr(get(null_mut(), &mut frames, &mut flags, &mut dp, &mut qp), E_POINTER)?;
    c.hr(get(&mut data, null_mut(), &mut flags, &mut dp, &mut qp), E_POINTER)?;
    c.hr(get(&mut data, &mut frames, null_mut(), &mut dp, &mut qp), E_POINTER)?;
    // Not started: nothing captured, the outputs left alone.
    flags = 0xdead_f11d;
    dp = 0x1234;
    c.hr(get(&mut data, &mut frames, &mut flags, &mut dp, &mut qp), AUDCLNT_S_BUFFER_EMPTY)?;
    c.ok(data.is_null(), data as u64)?;
    c.eq(flags.into(), 0xdead_f11d)?;
    c.eq(dp, 0x1234)?;
    c.hr(rel(0), S_OK)?;
    c.hr(rel(1), AUDCLNT_E_OUT_OF_ORDER)?;
    c.hr(hr_of(client, START), S_OK)?;
    c.hr(hr_of(client, RESET), AUDCLNT_E_NOT_STOPPED)?;
    let block = u64::from(mix.block());
    let (mut read, mut packets, mut nonzero) = (0u64, 0u64, 0u64);
    let mut expected = 0u64;
    let mut waits = 0;
    while read < CAPTURE_FRAMES {
        let mut size = u32::MAX;
        c.hr(next(&mut size), S_OK)?;
        if size == 0 {
            // SAFETY: the stream's event.
            c.eq(unsafe { WaitForSingleObject(event, WAIT_MS) }.into(), 0)?;
            waits += 1;
            c.ok(waits < 2000, waits)?;
            continue;
        }
        c.hr(get(&mut data, &mut frames, &mut flags, &mut dp, &mut qp), S_OK)?;
        c.eq(frames.into(), size.into())?;
        let got = padding(c, client)?;
        c.ok(got >= frames, frames.into())?;
        // The first packet after Initialize is a discontinuity; none later.
        c.eq((flags & DATA_DISCONTINUITY).into(), u64::from(packets == 0))?;
        if packets > 0 {
            c.eq(dp, expected)?;
        }
        let mut again: *mut u8 = core::ptr::dangling_mut();
        let mut f2 = 0xdead_f11d_u32;
        c.hr(get(&mut again, &mut frames, &mut f2, &mut dp, &mut qp), AUDCLNT_E_OUT_OF_ORDER)?;
        c.ok(again.is_null(), again as u64)?;
        c.eq(f2.into(), 0xdead_f11d)?;
        // Released with nothing read: the packet stays.
        c.hr(rel(0), S_OK)?;
        c.hr(rel(0), S_OK)?;
        c.hr(rel(frames), AUDCLNT_E_OUT_OF_ORDER)?;
        c.hr(next(&mut size), S_OK)?;
        c.eq(size.into(), frames.into())?;
        let mut f3 = 0u32;
        c.hr(get(&mut data, &mut frames, &mut f3, &mut dp, &mut qp), S_OK)?;
        if frames > 1 {
            c.hr(rel(frames - 1), AUDCLNT_E_INVALID_SIZE)?;
        }
        if silence && f3 & SILENT == 0 {
            // SAFETY: the packet GetBuffer gave: `frames` frames.
            let bytes =
                unsafe { core::slice::from_raw_parts(data, (u64::from(frames) * block) as usize) };
            nonzero += bytes.iter().filter(|&&b| b != 0).count() as u64;
        }
        c.hr(rel(frames), S_OK)?;
        expected = dp + u64::from(frames);
        read += u64::from(frames);
        packets += 1;
    }
    c.hr(hr_of(client, STOP), S_OK)?;
    c.hr(hr_of(client, RESET), S_OK)?;
    c.eq(nonzero, 0)?;
    release(cap);
    release(client);
    // SAFETY: the event made above.
    unsafe { CloseHandle(event) };
    Line::new().s("captured ").n(read).s(" frames in ").n(packets).s(" packets").print();
    Ok(())
}

// ---- The run ----

/// gala's own scenario asked for this run (an argument): what only
/// gala's device and mixer promise (10 ms periods, a sample-exact
/// position) is checked too.
fn strict() -> bool {
    on_gala() && ["play", "mix", "mix2", "capture"].iter().any(|w| last_arg_is(w))
}

fn run() -> Result<&'static str, u32> {
    let mut c = Checks(0);
    // SAFETY: plain call.
    c.hr(unsafe { CoInitializeEx(null_mut(), COINIT_MULTITHREADED) }, S_OK)?;
    let mme = enumerator(&mut c)?;
    let child = last_arg_is("mix2");
    let flows = if child { [1, 0] } else { endpoints(&mut c, mme)? };
    let render = default_endpoint(mme, E_RENDER);
    let capture_ep = default_endpoint(mme, E_CAPTURE);
    if last_arg_is("none") {
        c.eq(u64::from(flows[0] + flows[1]), 0)?;
        c.hr(render.err().unwrap_or(S_OK), E_NOTFOUND)?;
        c.hr(capture_ep.err().unwrap_or(S_OK), E_NOTFOUND)?;
        release(mme);
        return Ok("ok (no endpoint: E_NOTFOUND)");
    }
    let what = if child {
        let dev = render.map_err(|hr| c.hr(hr, S_OK).err().unwrap_or(1))?;
        mix_child(&mut c, dev)?;
        release(dev);
        "ok (second process)"
    } else if last_arg_is("mix") {
        let dev = render.map_err(|hr| c.hr(hr, S_OK).err().unwrap_or(1))?;
        mix_parent(&mut c, dev)?;
        release(dev);
        "ok"
    } else if last_arg_is("capture") {
        let dev = capture_ep.map_err(|hr| c.hr(hr, S_OK).err().unwrap_or(1))?;
        capture(&mut c, dev, true)?;
        release(dev);
        "ok"
    } else if last_arg_is("play") {
        let dev = render.map_err(|hr| c.hr(hr, S_OK).err().unwrap_or(1))?;
        playback(&mut c, dev)?;
        release(dev);
        "ok"
    } else {
        // Windows: what the machine has.
        match render {
            Ok(dev) => {
                playback(&mut c, dev)?;
                release(dev);
            }
            Err(hr) => {
                c.hr(hr, E_NOTFOUND)?;
                c.eq(flows[0].into(), 0)?;
                print("audio_test: no render endpoint (E_NOTFOUND)\r\n");
            }
        }
        match capture_ep {
            Ok(dev) => {
                capture(&mut c, dev, false)?;
                release(dev);
            }
            Err(hr) => {
                c.hr(hr, E_NOTFOUND)?;
                c.eq(flows[1].into(), 0)?;
                print("audio_test: no capture endpoint (E_NOTFOUND)\r\n");
            }
        }
        "ok"
    };
    release(mme);
    // SAFETY: balances CoInitializeEx.
    unsafe { CoUninitialize() };
    Ok(what)
}

fn main() -> u32 {
    match run() {
        Ok(what) => {
            print("audio_test: ");
            print(what);
            print("\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// Whether the command line's last word is `word`.
fn last_arg_is(word: &str) -> bool {
    // SAFETY: PEB+0x20 is ProcessParameters; its CommandLine is a
    // UNICODE_STRING at +0x70.
    let cmd = unsafe {
        let pp = *(peb().add(0x20) as *const *const u8);
        let len = usize::from(*(pp.add(0x70) as *const u16)) / 2;
        core::slice::from_raw_parts(*(pp.add(0x78) as *const *const u16), len)
    };
    let cmd = match cmd.iter().rposition(|&ch| ch != u16::from(b' ')) {
        Some(end) => &cmd[..=end],
        None => return false,
    };
    let word = word.as_bytes();
    cmd.len() > word.len()
        && cmd[cmd.len() - word.len() - 1] == u16::from(b' ')
        && cmd[cmd.len() - word.len()..].iter().zip(word).all(|(&a, &b)| a == u16::from(b))
}

/// ` (line L)`: the source line of the failing check.
fn check_line(line: u32) {
    let mut l = Line { buf: [0; 200], len: 0 };
    l.s(" (line ").n(line.into()).s(")");
    write_file(stdout(), &l.buf[..l.len]);
}
