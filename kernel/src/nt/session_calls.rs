//! GalaSession: gala's session service (ROADMAP RS; ARCHITECTURE
//! "Presenters (B3a)"). So far what shows a session's desktop: a query, a
//! presenter attached (None, Console, Test; Console on another session
//! is the console switch, `gala attach`), a Test frame's pixels read back
//! and input brought to the desktop a Test frame shows (screen checks
//! inside the guest, without the PS/2 devices). B4's session manager adds
//! create, logoff and list here. Every operation needs SeTcbPrivilege
//! (another session's pixels and input are its users').

use alloc::vec::Vec;

use super::super::desktop::{self, Kind, Rect};
use super::super::status::NtStatus;
use super::Call;

/// GalaSession's operations.
pub const SESSION_QUERY: u64 = 0;
pub const SESSION_PRESENT: u64 = 1;
pub const SESSION_FRAME: u64 = 2;
pub const SESSION_INPUT: u64 = 3;
pub const SESSION_USER_TOKEN: u64 = 4;
pub const SESSION_DAMAGE: u64 = 5;
pub const SESSION_ASSIST: u64 = 6;

/// SESSION_ASSIST's helper name, at most (UTF-16 units).
const ASSIST_NAME: u64 = 64;

/// SESSION_INPUT's record kinds.
const INPUT_POINTER: u32 = 0;
const INPUT_KEY: u32 = 1;
const INPUT_WHEEL: u32 = 2;

/// SeTcbPrivilege's LUID.
const SE_TCB: u64 = 7;

/// The largest area SESSION_FRAME copies at once (a 4096 x 4096 frame).
const MAX_PIXELS: u64 = 4096 * 4096;

/// GalaSession(Operation, Session, Argument, Buffer, Length):
/// - SESSION_QUERY: Buffer gets five u32 (Length at least 20): what shows
///   the desktop (0 none, 1 console, 2 test), whether it is live, its
///   width and height (0 before it is live), its windows.
/// - SESSION_PRESENT: attaches presenter Argument (0 none, 1 console, 2
///   test, 3 remote); Buffer is a Test or Remote frame's size, width |
///   height << 32 (0: the desktop's; the desktop takes the frame's). Console on a machine with a screen only; on another
///   session than the one the console shows it is the console switch
///   (`desktop::switch_console`: that desktop goes to none, keeping its
///   windows; input and ActiveConsoleId follow); never session 0
///   (STATUS_NOT_SUPPORTED).
/// - SESSION_FRAME: Argument points to a 32-byte record, in: x, y, width,
///   height (u32) of an area of the Test frame showing the desktop; out:
///   the frame's width and height (u32) and its flushes (u64). Buffer gets
///   the area's 0x00RRGGBB pixels row after row (Length bytes, at least 4
///   x width x height). STATUS_INVALID_DEVICE_STATE when no Test or Remote
///   presenter shows the desktop; STATUS_INVALID_PARAMETER for an area
///   outside it.
/// - SESSION_INPUT: Argument points to a 16-byte record of four u32: a
///   kind and its values. 0: the pointer to (x, y) (i32, desktop
///   coordinates) with buttons held (bit 0 left, 1 right); 1: a key, its
///   virtual key (0: the scan code's, set 1, US layout), scan code and
///   flags (bit 0 E0-prefixed, bit 1 up); 2:
///   the wheel, notches (i32, positive away from the user). The desktop
///   gets it as from the keyboard and mouse. STATUS_INVALID_DEVICE_STATE
///   unless a Test or Remote presenter shows the desktop;
///   STATUS_INVALID_PARAMETER for another kind.
/// - SESSION_DAMAGE: Buffer gets 32 bytes (Length at least 32): the area
///   of the Remote frame changed since the last call, x, y, width, height
///   (u32; width 0: nothing changed), then the frame's width and height
///   (u32) and its flushes (u64); the area is then forgotten. Attaching a
///   Remote presenter draws the desktop whole, so the first call gives
///   the whole frame. Argument, when not 0, is an event handle
///   (EVENT_MODIFY_STATE) the kernel sets whenever the frame gets damage
///   from then on (in place of the one an earlier call gave; attaching a
///   presenter forgets it): the caller sleeps until the desktop changes
///   rather than asking on a timer. STATUS_INVALID_DEVICE_STATE unless a Remote
///   presenter shows the desktop, or remote assistance is under way on
///   it (SESSION_ASSIST).
/// - SESSION_ASSIST: remote assistance (`desktop::start_assist`):
///   Argument 1 begins it on the desktop the Console presenter shows,
///   Buffer the helper's name (UTF-16, Length bytes, at most 64 units),
///   shown on the screen's banner; SESSION_DAMAGE, SESSION_FRAME and
///   SESSION_INPUT then work on the desktop as with a Remote presenter
///   (at the screen's size; the elevation prompt excepted), until the
///   owner's End on the banner or the console leaving the desktop ends
///   it (SESSION_DAMAGE: STATUS_INVALID_DEVICE_STATE from then on).
///   Argument 0 ends it (the helper's connection closed).
///   STATUS_INVALID_DEVICE_STATE unless the Console presenter shows the
///   desktop, STATUS_DEVICE_BUSY while someone else is helping,
///   STATUS_NOT_FOUND to end one that is not under way.
///
/// - SESSION_USER_TOKEN: a new primary token of the user logged on to the
///   session (TOKEN_ALL_ACCESS, its TokenSessionId the session) to the
///   handle (a ULONG64, also for a 32-bit caller) Argument points to:
///   wtsapi32's WTSQueryUserToken. The
///   console session's user is the boot user (the desktop's); session 0
///   has none (STATUS_NO_TOKEN), and nor, so far, do the other sessions
///   (gala's remote logons do not record their user yet: recorded).
///
/// STATUS_PRIVILEGE_NOT_HELD without SeTcbPrivilege, STATUS_NOT_FOUND for
/// a session that does not exist. Where nothing shows desktops (the server
/// kernel, the server profile, no screen and no `presenter=`) a desktop is
/// shown by none and stays so: SESSION_PRESENT takes none alone
/// (STATUS_NOT_SUPPORTED for Test and Console).
pub(super) fn gala_session(call: &mut Call<'_>) -> NtStatus {
    let (op, id, arg, buffer, length) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3), arg!(call, 4));
    if !super::security_calls::effective_privilege(call, SE_TCB) {
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let Some(desk) = super::super::session::desk(id) else { return NtStatus::NOT_FOUND };
    let shell = &desk.shell;
    match op {
        SESSION_QUERY => {
            if length < 20 {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            let (kind, live, (w, h), windows) = desktop::query(shell);
            let mut out = [0u8; 20];
            for (i, v) in [kind as u32, u32::from(live), w, h, windows as u32].iter().enumerate() {
                out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
            }
            if call.process.write(buffer, &out).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        SESSION_PRESENT => {
            let Some(kind) = Kind::from_number(arg) else { return NtStatus::INVALID_PARAMETER };
            let size = match (buffer as u32, (buffer >> 32) as u32) {
                (0, 0) => None,
                (w, h)
                    if w > 0
                        && h > 0
                        && w <= desktop::MAX_FRAME_SIDE
                        && h <= desktop::MAX_FRAME_SIDE =>
                {
                    Some((w, h))
                }
                _ => return NtStatus::INVALID_PARAMETER,
            };
            if size.is_some() && !kind.has_frame() {
                return NtStatus::INVALID_PARAMETER;
            }
            match desktop::attach(shell, kind, size) {
                Ok(_) => NtStatus::SUCCESS,
                Err(e) => {
                    crate::warn!(
                        "desktop: pid {} could not show session {id} by {}: {e:?}",
                        call.process.id,
                        kind.name()
                    );
                    e
                }
            }
        }
        SESSION_FRAME => {
            let mut record = [0u8; 32];
            if call.process.read(arg, &mut record[..16]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let field = |i: usize| {
                u32::from_le_bytes([
                    record[4 * i],
                    record[4 * i + 1],
                    record[4 * i + 2],
                    record[4 * i + 3],
                ])
            };
            let r = Rect {
                x: i64::from(field(0)),
                y: i64::from(field(1)),
                w: i64::from(field(2)),
                h: i64::from(field(3)),
            };
            let n = r.w as u64 * r.h as u64;
            if n == 0 || n > MAX_PIXELS {
                return NtStatus::INVALID_PARAMETER;
            }
            if length < 4 * n {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            let mut pixels: Vec<u32> = Vec::new();
            if pixels.try_reserve_exact(n as usize).is_err() {
                return NtStatus::NO_MEMORY;
            }
            pixels.resize(n as usize, 0);
            let ((w, h), flushes) = tri!(desktop::read_frame(shell, r, &mut pixels));
            let mut bytes: Vec<u8> = Vec::new();
            if bytes.try_reserve_exact(4 * n as usize).is_err() {
                return NtStatus::NO_MEMORY;
            }
            bytes.extend(pixels.iter().flat_map(|p| p.to_le_bytes()));
            if call.process.write(buffer, &bytes).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            record[16..20].copy_from_slice(&w.to_le_bytes());
            record[20..24].copy_from_slice(&h.to_le_bytes());
            record[24..32].copy_from_slice(&flushes.to_le_bytes());
            if call.process.write(arg + 16, &record[16..]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        SESSION_INPUT => {
            let mut record = [0u8; 16];
            if call.process.read(arg, &mut record).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let field = |i: usize| {
                u32::from_le_bytes([
                    record[4 * i],
                    record[4 * i + 1],
                    record[4 * i + 2],
                    record[4 * i + 3],
                ])
            };
            let (a, b, c) = (field(1), field(2), field(3));
            let input = match field(0) {
                INPUT_POINTER => desktop::Injected::Pointer {
                    x: i64::from(a as i32),
                    y: i64::from(b as i32),
                    buttons: (c & 3) as u8,
                },
                // Virtual key 0: the scan code's (set 1, US layout, as the
                // PS/2 keyboard's), for a presenter that has scan codes
                // alone (an RDP client's keyboard).
                INPUT_KEY if a <= 0xff && b <= 0xff => desktop::Injected::Key {
                    vk: if a == 0 { crate::scancode::vk_of(b as u8, c & 1 != 0) } else { a as u8 },
                    scan: b as u8,
                    extended: c & 1 != 0,
                    down: c & 2 == 0,
                },
                INPUT_WHEEL => desktop::Injected::Wheel(i64::from(a as i32)),
                _ => return NtStatus::INVALID_PARAMETER,
            };
            match desktop::inject(shell, input) {
                Ok(launch) => {
                    if let Some(program) = launch {
                        super::super::action::start_from_menu(id, program);
                    }
                    NtStatus::SUCCESS
                }
                Err(e) => {
                    note_input_refused(call.process.id, id, e);
                    e
                }
            }
        }
        SESSION_DAMAGE => {
            if length < 32 {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            let listener = match arg {
                0 => None,
                h => Some(tri!(super::event_object(
                    call,
                    super::Handle(h),
                    super::EVENT_MODIFY_STATE
                ))),
            };
            let desktop::Damage { area, size: (w, h), flushes } =
                tri!(desktop::take_damage(shell, listener));
            let r = area.unwrap_or(Rect { x: 0, y: 0, w: 0, h: 0 });
            let mut out = [0u8; 32];
            for (i, v) in [r.x as u32, r.y as u32, r.w as u32, r.h as u32, w, h].iter().enumerate()
            {
                out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
            }
            out[24..].copy_from_slice(&flushes.to_le_bytes());
            if call.process.write(buffer, &out).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        SESSION_ASSIST => match arg {
            1 => {
                if length == 0 || length % 2 != 0 || length > 2 * ASSIST_NAME {
                    return NtStatus::INVALID_PARAMETER;
                }
                let mut raw = [0u8; 2 * ASSIST_NAME as usize];
                let raw = &mut raw[..length as usize];
                if call.process.read(buffer, raw).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                let mut name = [0u8; 4 * ASSIST_NAME as usize];
                let mut n = 0;
                let units = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
                for ch in char::decode_utf16(units) {
                    let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
                    n += ch.encode_utf8(&mut name[n..]).len();
                }
                let helper = core::str::from_utf8(&name[..n]).unwrap_or("");
                match desktop::start_assist(shell, helper) {
                    Ok(_) => NtStatus::SUCCESS,
                    Err(e) => {
                        crate::warn!(
                            "desktop: pid {} could not begin remote assistance on session {id}: {:#010x}",
                            call.process.id,
                            e.0
                        );
                        e
                    }
                }
            }
            0 => {
                if desktop::end_assist(shell, "its RDP connection closed") {
                    NtStatus::SUCCESS
                } else {
                    NtStatus::NOT_FOUND
                }
            }
            _ => NtStatus::INVALID_PARAMETER,
        },
        SESSION_USER_TOKEN => {
            if id != super::super::session::CONSOLE {
                if id != 0 {
                    super::super::ledger::record(
                        "GalaSession",
                        "user token of a session other than the console's",
                        id.into(),
                    );
                }
                return NtStatus::NO_TOKEN;
            }
            let mut data = tri!(super::super::token::TokenData::boot_user());
            data.session = id;
            let object = tri!(super::super::token::object(data));
            call.return_handle(arg, object, super::super::token::TOKEN_ALL_ACCESS, 0)
        }
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// How many SESSION_INPUT requests were refused (the first few are
/// logged: a screen check whose input goes nowhere says why).
static INPUT_REFUSED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn note_input_refused(pid: u64, session: u32, e: NtStatus) {
    if INPUT_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 8 {
        crate::info!(
            "desktop: pid {pid}'s input for session {session} refused: {:#010x} (only a desktop a Test or Remote presenter shows, or one under remote assistance, takes injected input)",
            e.0
        );
    }
}
