//! Requests the host carries (ARCHITECTURE "HTTP carried by the host"):
//! where the kernel offers it (gala in a browser: the page's fetch), a
//! connection is the kernel's exchange instead of a socket. The engine
//! writes the same HTTP/1.1 message and reads the same HTTP/1.1 response;
//! the kernel (nt::hosthttp) has the host make the request, with its own
//! name lookup, TLS and redirects. The message goes once it is whole (its
//! head and Content-Length's body), so a server nobody answers for fails
//! the send, as a refused connection does.
//!
//! GalaHttpOpen with no message asks whether the kernel offers it at all
//! (asked once per process: `offered`) and, with an origin, whether it
//! carries that origin's requests (`Exchange::carried`, each connection):
//! a loopback host's are this machine's, which the engine reaches over its
//! own sockets (gala's loopback stack), as on any other platform.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::err::{CANNOT_CONNECT, CONNECTION_ERROR, NOT_ENOUGH_MEMORY, NOT_SUPPORTED, TIMEOUT};
use crate::{Dll, failed, put};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaHttpOpen(
        handle: *mut usize,
        origin: *const u8,
        origin_len: u32,
        message: *const u8,
        message_len: u32,
        timeout_ms: u32,
    ) -> u32;
    fn GalaHttpRead(handle: usize, buf: *mut u8, len: u32, count: *mut u32, timeout_ms: u32)
    -> u32;
    fn NtClose(handle: usize) -> u32;
}

const STATUS_SUCCESS: u32 = 0;
const STATUS_IO_TIMEOUT: u32 = 0xc000_00b5;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_CONNECTION_REFUSED: u32 = 0xc000_0236;
const STATUS_NOT_SUPPORTED: u32 = 0xc000_00bb;

/// 0: not asked yet, 1: offered, 2: not.
static OFFERED: AtomicU8 = AtomicU8::new(0);

/// Whether the kernel carries this process's requests.
pub fn offered() -> bool {
    match OFFERED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            // SAFETY: the question form (no handle, no message).
            let status = unsafe {
                GalaHttpOpen(core::ptr::null_mut(), core::ptr::null(), 0, core::ptr::null(), 0, 0)
            };
            let yes = status == STATUS_SUCCESS;
            OFFERED.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
            yes
        }
    }
}

/// An exchange the host carries.
pub struct Exchange {
    dll: Dll,
    /// `http://host:port` or `https://host:port`.
    origin: Vec<u8>,
    /// The message so far, until it is whole and sent.
    message: Vec<u8>,
    /// The kernel's handle once sent (0 before).
    handle: usize,
    pub timeout_ms: u32,
}

/// The engine's error for a kernel status.
fn error(dll: Dll, step: &[u8], status: u32) -> u32 {
    failed(dll, step, status.into());
    match status {
        STATUS_CONNECTION_REFUSED => CANNOT_CONNECT,
        STATUS_IO_TIMEOUT => TIMEOUT,
        STATUS_NO_MEMORY => NOT_ENOUGH_MEMORY,
        STATUS_NOT_SUPPORTED => NOT_SUPPORTED,
        _ => CONNECTION_ERROR,
    }
}

/// The length of a whole message in `m` (its head and its body as
/// Content-Length says), if it is whole.
fn whole(m: &[u8]) -> Option<usize> {
    let end = m.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let mut length = 0usize;
    for line in m[..end].split(|&b| b == b'\n') {
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && line[..colon].trim_ascii().eq_ignore_ascii_case(b"Content-Length")
        {
            length = core::str::from_utf8(line[colon + 1..].trim_ascii()).ok()?.parse().ok()?;
        }
    }
    (m.len() >= end + length).then_some(end + length)
}

impl Exchange {
    pub fn new(
        dll: Dll,
        secure: bool,
        host: &[u16],
        port: u16,
        timeout_ms: u32,
    ) -> Result<Exchange, u32> {
        let mut origin = Vec::new();
        put(&mut origin, if secure { b"https://" } else { b"http://" })?;
        // An IPv6 address in brackets, as a URL has it (`[::1]:8080`).
        let v6 = host.contains(&u16::from(b':'));
        if v6 {
            put(&mut origin, b"[")?;
        }
        for &c in host {
            // Hosts are ASCII by the time they are on the wire (IDNs are
            // the caller's to encode).
            put(&mut origin, &[if c < 0x80 { c as u8 } else { b'?' }])?;
        }
        if v6 {
            put(&mut origin, b"]")?;
        }
        if port != if secure { 443 } else { 80 } {
            let mut d = [0u8; 5];
            let mut i = d.len();
            let mut p = port;
            loop {
                i -= 1;
                d[i] = b'0' + (p % 10) as u8;
                p /= 10;
                if p == 0 {
                    break;
                }
            }
            put(&mut origin, b":")?;
            put(&mut origin, &d[i..])?;
        }
        Ok(Exchange { dll, origin, message: Vec::new(), handle: 0, timeout_ms })
    }

    /// Whether the kernel carries this exchange's origin: not a loopback
    /// host's (this machine: the engine connects to it over Winsock).
    pub fn carried(&self) -> bool {
        // SAFETY: the question form (no handle, no message), our origin.
        let status = unsafe {
            GalaHttpOpen(
                core::ptr::null_mut(),
                self.origin.as_ptr(),
                self.origin.len() as u32,
                core::ptr::null(),
                0,
                0,
            )
        };
        status == STATUS_SUCCESS
    }

    /// More of the message; sent once it is whole.
    pub fn write(&mut self, data: &[u8]) -> Result<(), u32> {
        if self.handle != 0 {
            // A second message on it: the host's exchanges carry one.
            failed(self.dll, b"GalaHttpOpen (a second request on one exchange)", 0);
            return Err(CONNECTION_ERROR);
        }
        put(&mut self.message, data)?;
        if whole(&self.message).is_some() { self.send() } else { Ok(()) }
    }

    fn send(&mut self) -> Result<(), u32> {
        let mut handle = 0usize;
        // SAFETY: our buffers; the handle out.
        let status = unsafe {
            GalaHttpOpen(
                &mut handle,
                self.origin.as_ptr(),
                self.origin.len() as u32,
                self.message.as_ptr(),
                self.message.len() as u32,
                self.timeout_ms,
            )
        };
        self.message = Vec::new();
        if status != STATUS_SUCCESS {
            return Err(error(self.dll, b"GalaHttpOpen", status));
        }
        self.handle = handle;
        Ok(())
    }

    /// Appends the next of the response to `out`; Ok(true) at its end.
    pub fn read(&mut self, out: &mut Vec<u8>) -> Result<bool, u32> {
        if self.handle == 0 {
            // Read before the message was whole: it goes as it is.
            self.send()?;
        }
        let mut buf = [0u8; 16384];
        let mut got = 0u32;
        // SAFETY: our buffer and count.
        let status = unsafe {
            GalaHttpRead(self.handle, buf.as_mut_ptr(), buf.len() as u32, &mut got, self.timeout_ms)
        };
        if status != STATUS_SUCCESS {
            return Err(error(self.dll, b"GalaHttpRead", status));
        }
        if got == 0 {
            return Ok(true);
        }
        put(out, &buf[..got as usize])?;
        Ok(false)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: our handle.
            unsafe { NtClose(self.handle) };
        }
    }
}
