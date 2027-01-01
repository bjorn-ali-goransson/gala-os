//! A user's session on this machine (ARCHITECTURE "Plan: sessions and
//! remote desktops"): made by starting its initial program with the
//! user's token moved to a free session id (the kernel makes the session
//! and its desktop), shown through GalaSession's Remote presenter, whose
//! frame and damage rdpsrv reads and to which it brings input.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

use super::ffi::*;
use super::wide;

pub const SESSION_QUERY: u64 = 0;
pub const SESSION_PRESENT: u64 = 1;
pub const SESSION_FRAME: u64 = 2;
pub const SESSION_INPUT: u64 = 3;
pub const SESSION_DAMAGE: u64 = 5;
pub const SESSION_ASSIST: u64 = 6;
pub const PRESENTER_NONE: u64 = 0;
pub const PRESENTER_CONSOLE: u64 = 1;
pub const PRESENTER_REMOTE: u64 = 3;
pub const STATUS_NOT_FOUND: u32 = 0xc000_0225;

/// SESSION_QUERY: [presenter, live, width, height, windows].
pub fn query(session: u32) -> Result<[u32; 5], u32> {
    let mut out = [0u32; 5];
    // SAFETY: a 20-byte output.
    let st = unsafe { GalaSession(SESSION_QUERY, session, 0, out.as_mut_ptr() as u64, 20) };
    if st == 0 { Ok(out) } else { Err(st) }
}

/// The first session id from 2 that no session has.
pub fn free_id() -> Option<u32> {
    (2..64).find(|&id| query(id) == Err(STATUS_NOT_FOUND))
}

/// Attaches presenter `kind` to `session` at `w` x `h`.
pub fn present(session: u32, kind: u64, w: u16, h: u16) -> u32 {
    let size = u64::from(w) | u64::from(h) << 32;
    // SAFETY: no buffer (the size is a value).
    unsafe { GalaSession(SESSION_PRESENT, session, kind, size, 0) }
}

/// What changed in the Remote frame since the last call, and the
/// frame's size (out[6..8], its flushes, is not used).
pub struct Damage {
    pub area: Option<(u32, u32, u32, u32)>,
    pub size: (u32, u32),
}

/// The damage, forgotten then; `event` is set when the frame gets more
/// (GalaSession registers it on the session's desktop, until another).
pub fn damage(session: u32, event: Handle) -> Result<Damage, u32> {
    let mut out = [0u32; 8];
    // SAFETY: a 32-byte output; our event's handle.
    let st =
        unsafe { GalaSession(SESSION_DAMAGE, session, event as u64, out.as_mut_ptr() as u64, 32) };
    if st != 0 {
        return Err(st);
    }
    Ok(Damage {
        area: (out[2] != 0 && out[3] != 0).then_some((out[0], out[1], out[2], out[3])),
        size: (out[4], out[5]),
    })
}

/// Area (x, y, w, h) of the frame, 0x00RRGGBB rows.
pub fn frame(session: u32, area: (u32, u32, u32, u32), pixels: &mut Vec<u32>) -> u32 {
    let (x, y, w, h) = area;
    pixels.clear();
    pixels.resize((w * h) as usize, 0);
    let mut record = [x, y, w, h, 0, 0, 0, 0];
    // SAFETY: the 32-byte record and the pixel buffer of its size.
    unsafe {
        GalaSession(
            SESSION_FRAME,
            session,
            record.as_mut_ptr() as u64,
            pixels.as_mut_ptr() as u64,
            4 * pixels.len() as u64,
        )
    }
}

/// SESSION_ASSIST: remote assistance of `session` (the console's)
/// begins for `helper` (`on`) or ends.
pub fn assist(session: u32, on: bool, helper: &str) -> u32 {
    let name: Vec<u16> = helper.encode_utf16().take(64).collect();
    // SAFETY: the name's UTF-16 units, their byte length.
    unsafe {
        GalaSession(
            SESSION_ASSIST,
            session,
            u64::from(on),
            name.as_ptr() as u64,
            if on { 2 * name.len() as u64 } else { 0 },
        )
    }
}

/// SESSION_INPUT: kind and its three values.
pub fn input(session: u32, record: [u32; 4]) -> u32 {
    // SAFETY: a 16-byte record.
    unsafe { GalaSession(SESSION_INPUT, session, record.as_ptr() as u64, 0, 0) }
}

/// Starts `program` (its command line) under `token` in session `id`
/// (the token's session is moved there first: SeTcbPrivilege), on
/// winsta0\default, with the user's environment: its process handle.
pub fn start(token: Handle, id: u32, program: &str) -> Result<Handle, (&'static str, u32)> {
    // SAFETY: advapi32, userenv and kernel32 with our token, buffers and
    // structures.
    unsafe {
        if SetTokenInformation(token, TOKEN_SESSION_ID, (&raw const id).cast(), 4) == 0 {
            return Err(("SetTokenInformation(TokenSessionId)", GetLastError()));
        }
        let mut env: *mut c_void = null_mut();
        if CreateEnvironmentBlock(&mut env, token, 0) == 0 {
            env = null_mut();
        }
        let mut line = wide(program);
        let desktop = wide("winsta0\\default");
        // STARTUPINFOW: cb, then lpDesktop at 16 (8 on 32-bit).
        let mut startup = [0usize; 13];
        startup[0] = if size_of::<usize>() == 8 { 104 } else { 68 };
        startup[2] = desktop.as_ptr() as usize;
        let mut info = [0usize; 3];
        let ok = CreateProcessAsUserW(
            token,
            core::ptr::null(),
            line.as_mut_ptr(),
            null_mut(),
            null_mut(),
            0,
            if env.is_null() { 0 } else { CREATE_UNICODE_ENVIRONMENT },
            env,
            core::ptr::null(),
            startup.as_ptr().cast(),
            &mut info,
        );
        let error = GetLastError();
        if !env.is_null() {
            DestroyEnvironmentBlock(env);
        }
        if ok == 0 {
            return Err(("CreateProcessAsUserW", error));
        }
        CloseHandle(info[1] as Handle);
        Ok(info[0] as Handle)
    }
}
