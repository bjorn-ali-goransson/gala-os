//! SSPI's NTLM package as a program on one machine uses it for both
//! sides of a connection, with the results Windows documents: the
//! package's information (QuerySecurityPackageInfoW: RPC id 10,
//! cbMaxToken 2888; integrity, privacy, connection), its listing,
//! credentials of the current user both ways, the three-message exchange
//! (NEGOTIATE from InitializeSecurityContextW, CHALLENGE from
//! AcceptSecurityContext, AUTHENTICATE, accepted), the client's name as
//! the server sees it, signatures (MakeSignature/VerifySignature;
//! SEC_E_MESSAGE_ALTERED when the message changed), sealing
//! (EncryptMessage/DecryptMessage), and a wrong password
//! (SEC_E_LOGON_DENIED). Kerberos on a machine in a workgroup: the
//! package (RPC id 16) and credentials exist, but a context cannot start
//! (SEC_E_NO_CREDENTIALS, as on Windows off a domain). Negotiate (RPC
//! id 9, cbMaxToken 48256) wraps NTLM in SPNEGO: both sides in turn until
//! each is done, however many legs that takes; the client's first token a
//! GSS-API InitialContextToken (0x60, OID 1.3.6.1.5.5.2) whose
//! NegTokenInit lists NTLMSSP, the server's first answer a NegTokenResp
//! (0xa1), accept-incomplete, naming NTLMSSP (what a Windows machine in a
//! workgroup chooses; whether Windows' own loop takes NEGOEX first is not
//! measured); the attributes asked for granted, NTLM as the negotiated
//! package (NEGOTIATION_INFO complete, PACKAGE_INFO), the client's name,
//! signatures and sealing both ways. A Negotiate server takes NTLM's own
//! tokens as well. A client preferring Kerberos (MS-KRB5 and KRB5 before
//! NTLMSSP, with an optimistic Kerberos token, as Windows' clients on a
//! domain send): request-mic, supportedMech NTLM, no token (Windows 11's
//! answer); NTLM
//! (the NTLM package's tokens here) then runs inside NegTokenResps, and
//! the mechListMIC (NTLM's MakeSignature over the DER mechTypes) is
//! answered with the server's, which VerifySignature takes; an altered
//! mechListMIC fails (Windows' status not measured), a missing one is
//! answered SEC_I_CONTINUE_NEEDED (Windows 11's answer).
//! Schannel's package information
//! (RPC id 14). The ANSI dispatch table (InitSecurityInterfaceA,
//! version 1 on Windows 11 25H2, as programs built without UNICODE use it: curl for
//! Windows): its QuerySecurityPackageInfoA and EnumerateSecurityPackagesA
//! give SecPkgInfoA with ANSI names; an unknown package is
//! SEC_E_SECPKG_NOT_FOUND. security.dll (the older name) forwards to the
//! same functions.
//!
//! Prints `sspi_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct SecHandle {
    lower: usize,
    upper: usize,
}

const NO_HANDLE: SecHandle = SecHandle { lower: 0, upper: 0 };

#[repr(C)]
struct SecPkgInfo {
    capabilities: u32,
    version: u16,
    rpc_id: u16,
    max_token: u32,
    name: *const u16,
    comment: *const u16,
}

/// SecurityFunctionTableA: dwVersion, then 31 function pointers.
#[repr(C)]
struct FunctionTable {
    version: u32,
    functions: [usize; 31],
}

/// SecurityFunctionTableA's QuerySecurityPackageInfoA (slot 16).
type QueryPackageA = unsafe extern "system" fn(*const u8, *mut *mut SecPkgInfoA) -> i32;

/// SecPkgInfoA.
#[repr(C)]
struct SecPkgInfoA {
    capabilities: u32,
    version: u16,
    rpc_id: u16,
    max_token: u32,
    name: *const u8,
    comment: *const u8,
}

#[repr(C)]
struct SecBuffer {
    size: u32,
    kind: u32,
    data: *mut u8,
}

#[repr(C)]
struct SecBufferDesc {
    version: u32,
    count: u32,
    buffers: *mut SecBuffer,
}

/// SEC_WINNT_AUTH_IDENTITY_W.
#[repr(C)]
struct Identity {
    user: *const u16,
    user_length: u32,
    domain: *const u16,
    domain_length: u32,
    password: *const u16,
    password_length: u32,
    flags: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn LoadLibraryA(name: *const u8) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
}

#[link(name = "secur32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetUserNameExW(format: u32, buf: *mut u16, size: *mut u32) -> u8;
    fn QuerySecurityPackageInfoW(name: *const u16, info: *mut *mut SecPkgInfo) -> i32;
    fn EnumerateSecurityPackagesW(count: *mut u32, info: *mut *mut SecPkgInfo) -> i32;
    fn EnumerateSecurityPackagesA(count: *mut u32, info: *mut *mut SecPkgInfoA) -> i32;
    fn InitSecurityInterfaceA() -> *const FunctionTable;
    fn FreeContextBuffer(buffer: *mut c_void) -> i32;
    fn AcquireCredentialsHandleW(
        principal: *const u16,
        package: *const u16,
        usage: u32,
        logon_id: *mut c_void,
        auth: *const Identity,
        get_key: usize,
        arg: usize,
        credential: *mut SecHandle,
        expiry: *mut i64,
    ) -> i32;
    fn FreeCredentialsHandle(credential: *mut SecHandle) -> i32;
    fn InitializeSecurityContextW(
        credential: *mut SecHandle,
        context: *mut SecHandle,
        target: *const u16,
        flags: u32,
        reserved: u32,
        representation: u32,
        input: *mut SecBufferDesc,
        reserved2: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        attributes: *mut u32,
        expiry: *mut i64,
    ) -> i32;
    fn AcceptSecurityContext(
        credential: *mut SecHandle,
        context: *mut SecHandle,
        input: *mut SecBufferDesc,
        flags: u32,
        representation: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        attributes: *mut u32,
        expiry: *mut i64,
    ) -> i32;
    fn DeleteSecurityContext(context: *mut SecHandle) -> i32;
    fn QueryContextAttributesW(context: *mut SecHandle, attribute: u32, buffer: *mut c_void)
    -> i32;
    fn MakeSignature(
        context: *mut SecHandle,
        qop: u32,
        message: *mut SecBufferDesc,
        seq: u32,
    ) -> i32;
    fn VerifySignature(
        context: *mut SecHandle,
        message: *mut SecBufferDesc,
        seq: u32,
        qop: *mut u32,
    ) -> i32;
    fn EncryptMessage(
        context: *mut SecHandle,
        qop: u32,
        message: *mut SecBufferDesc,
        seq: u32,
    ) -> i32;
    fn DecryptMessage(
        context: *mut SecHandle,
        message: *mut SecBufferDesc,
        seq: u32,
        qop: *mut u32,
    ) -> i32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"sspi_test: check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

const SEC_E_OK: u64 = 0;
const SEC_I_CONTINUE_NEEDED: u64 = 0x0009_0312;
const SEC_E_LOGON_DENIED: u64 = 0x8009_030c;
const SEC_E_MESSAGE_ALTERED: u64 = 0x8009_030f;
const SEC_E_SECPKG_NOT_FOUND: u64 = 0x8009_0305;
const SECPKG_CRED_INBOUND: u32 = 1;
const SECPKG_CRED_OUTBOUND: u32 = 2;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECURITY_NATIVE_DREP: u32 = 0x10;
/// ISC_REQ_/ASC_REQ_ CONFIDENTIALITY | INTEGRITY | CONNECTION.
const ISC_FLAGS: u32 = 0x10 | 0x1_0000 | 0x800;
const ASC_FLAGS: u32 = 0x10 | 0x2_0000 | 0x800;

/// A NUL-terminated UTF-16 copy of an ASCII string.
fn w(s: &str) -> [u16; 48] {
    let mut b = [0u16; 48];
    for (d, c) in b.iter_mut().zip(s.bytes()) {
        *d = c.into();
    }
    b
}

/// The NUL-terminated ANSI string at `p` equals `want`.
fn same_a(p: *const u8, want: &[u8]) -> bool {
    // SAFETY: a NUL-terminated string from SSPI.
    !p.is_null()
        && unsafe {
            want.iter().enumerate().all(|(i, &b)| *p.add(i) == b) && *p.add(want.len()) == 0
        }
}

/// The NUL-terminated string at `p` equals `want` (UTF-16, no NUL).
fn same_w(p: *const u16, want: &[u16]) -> bool {
    // SAFETY: callers pass a NUL-terminated string.
    !p.is_null()
        && unsafe {
            want.iter().enumerate().all(|(i, &u)| *p.add(i) == u) && *p.add(want.len()) == 0
        }
}

/// The NUL-terminated string at `p` equals `want`.
fn same(p: *const u16, want: &str) -> bool {
    // SAFETY: callers pass NUL-terminated strings.
    unsafe {
        want.bytes().enumerate().all(|(i, b)| *p.add(i) == u16::from(b)) && *p.add(want.len()) == 0
    }
}

/// A token buffer and its descriptor.
struct Token {
    bytes: [u8; 2888],
    buffer: SecBuffer,
}

impl Token {
    fn new() -> Token {
        Token {
            bytes: [0; 2888],
            buffer: SecBuffer { size: 0, kind: SECBUFFER_TOKEN, data: core::ptr::null_mut() },
        }
    }

    /// A descriptor for output (the whole buffer) or input (`size` bytes).
    fn desc(&mut self, size: u32) -> SecBufferDesc {
        self.buffer = SecBuffer { size, kind: SECBUFFER_TOKEN, data: self.bytes.as_mut_ptr() };
        SecBufferDesc { version: 0, count: 1, buffers: &mut self.buffer }
    }

    fn message_type(&self) -> u32 {
        if &self.bytes[..8] != b"NTLMSSP\0" {
            return 0;
        }
        u32::from_le_bytes([self.bytes[8], self.bytes[9], self.bytes[10], self.bytes[11]])
    }
}

/// Runs the exchange with client credentials `client`; returns the final
/// AcceptSecurityContext status and the two contexts.
fn exchange(
    c: &mut Checks,
    client: &mut SecHandle,
    server: &mut SecHandle,
) -> Result<(u64, SecHandle, SecHandle), u32> {
    let null: *mut c_void = core::ptr::null_mut();
    let target = w("gala");
    let (mut ctx_c, mut ctx_s) = (NO_HANDLE, NO_HANDLE);
    let (mut attrs, mut expiry) = (0u32, 0i64);
    let (mut t1, mut t2, mut t3) = (Token::new(), Token::new(), Token::new());
    // SAFETY: SSPI calls with buffers and handles of ours.
    unsafe {
        let mut out = t1.desc(2888);
        let r = InitializeSecurityContextW(
            client,
            null.cast(),
            target.as_ptr(),
            ISC_FLAGS,
            0,
            SECURITY_NATIVE_DREP,
            null.cast(),
            0,
            &mut ctx_c,
            &mut out,
            &mut attrs,
            &mut expiry,
        );
        c.eq(r as u32 as u64, SEC_I_CONTINUE_NEEDED)?;
        let n1 = t1.buffer.size;
        c.eq(t1.message_type().into(), 1)?;

        let mut input = t1.desc(n1);
        let mut out = t2.desc(2888);
        let r = AcceptSecurityContext(
            server,
            null.cast(),
            &mut input,
            ASC_FLAGS,
            SECURITY_NATIVE_DREP,
            &mut ctx_s,
            &mut out,
            &mut attrs,
            &mut expiry,
        );
        c.eq(r as u32 as u64, SEC_I_CONTINUE_NEEDED)?;
        let n2 = t2.buffer.size;
        c.eq(t2.message_type().into(), 2)?;

        let mut input = t2.desc(n2);
        let mut out = t3.desc(2888);
        let r = InitializeSecurityContextW(
            client,
            &mut ctx_c,
            target.as_ptr(),
            ISC_FLAGS,
            0,
            SECURITY_NATIVE_DREP,
            &mut input,
            0,
            &mut ctx_c,
            &mut out,
            &mut attrs,
            &mut expiry,
        );
        c.eq(r as u32 as u64, SEC_E_OK)?;
        let n3 = t3.buffer.size;
        c.eq(t3.message_type().into(), 3)?;

        let mut input = t3.desc(n3);
        let mut out = t2.desc(2888);
        let r = AcceptSecurityContext(
            server,
            &mut ctx_s,
            &mut input,
            ASC_FLAGS,
            SECURITY_NATIVE_DREP,
            &mut ctx_s,
            &mut out,
            &mut attrs,
            &mut expiry,
        );
        Ok((r as u32 as u64, ctx_c, ctx_s))
    }
}

/// The DER OID of SPNEGO (1.3.6.1.5.5.2) and NTLMSSP (1.3.6.1.4.1.311.2.2.10).
const SPNEGO_OID: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const NTLMSSP_OID: [u8; 12] =
    [0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// negState accept-incomplete (1) and accept-completed (0), RFC 4178.
const ACCEPT_INCOMPLETE: [u8; 5] = [0xa0, 0x03, 0x0a, 0x01, 0x01];
const ACCEPT_COMPLETED: [u8; 5] = [0xa0, 0x03, 0x0a, 0x01, 0x00];

/// Where `needle` is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A DER encoding being built.
struct Der {
    bytes: [u8; 2888],
    len: usize,
}

impl Der {
    fn new() -> Der {
        Der { bytes: [0; 2888], len: 0 }
    }

    fn put(&mut self, b: &[u8]) -> &mut Der {
        self.bytes[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        self
    }

    /// A TLV of `tag` around `content`.
    fn tlv(&mut self, tag: u8, content: &[u8]) -> &mut Der {
        let n = content.len();
        match n {
            0..0x80 => self.put(&[tag, n as u8]),
            0x80..0x100 => self.put(&[tag, 0x81, n as u8]),
            _ => self.put(&[tag, 0x82, (n >> 8) as u8, n as u8]),
        };
        self.put(content)
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Negotiate on both sides of one process: InitializeSecurityContextW and
/// AcceptSecurityContext in turn until both are done, each token handed
/// to the other side (however many legs the package takes). Checks the
/// tokens' shapes (NTLM's own, as Windows' Negotiate sends off a
/// domain), what the contexts report, and messages both ways.
fn negotiate_both(
    c: &mut Checks,
    client: &mut SecHandle,
    server: &mut SecHandle,
) -> Result<(), u32> {
    let null: *mut c_void = core::ptr::null_mut();
    let target = w("gala");
    let (mut ctx_c, mut ctx_s) = (NO_HANDLE, NO_HANDLE);
    let (mut c_attrs, mut s_attrs, mut expiry) = (0u32, 0u32, 0i64);
    let (mut ct, mut st) = (Token::new(), Token::new());
    let (mut first_c, mut first_s) = (Der::new(), Der::new());
    let (mut c_done, mut s_done) = (false, false);
    let mut pending: Option<u32> = None;
    // SAFETY: SSPI calls with buffers and handles of ours.
    unsafe {
        for round in 0u32..8 {
            let mut n = 0;
            if !c_done {
                let mut input = st.desc(pending.unwrap_or(0));
                let mut out = ct.desc(2888);
                let r = InitializeSecurityContextW(
                    client,
                    if round == 0 { null.cast() } else { &mut ctx_c },
                    target.as_ptr(),
                    ISC_FLAGS,
                    0,
                    SECURITY_NATIVE_DREP,
                    if round == 0 { null.cast() } else { &mut input },
                    0,
                    &mut ctx_c,
                    &mut out,
                    &mut c_attrs,
                    &mut expiry,
                ) as u32 as u64;
                c.ok(r == SEC_E_OK || r == SEC_I_CONTINUE_NEEDED, r)?;
                c_done = r == SEC_E_OK;
                n = ct.buffer.size;
                if round == 0 {
                    first_c.put(&ct.bytes[..n as usize]);
                }
            } else {
                c.ok(pending.is_none(), round.into())?;
            }
            pending = None;
            if n > 0 {
                let mut input = ct.desc(n);
                let mut out = st.desc(2888);
                let r = AcceptSecurityContext(
                    server,
                    if round == 0 { null.cast() } else { &mut ctx_s },
                    &mut input,
                    ASC_FLAGS,
                    SECURITY_NATIVE_DREP,
                    &mut ctx_s,
                    &mut out,
                    &mut s_attrs,
                    &mut expiry,
                ) as u32 as u64;
                c.ok(r == SEC_E_OK || r == SEC_I_CONTINUE_NEEDED, r)?;
                s_done = r == SEC_E_OK;
                if round == 0 {
                    first_s.put(&st.bytes[..st.buffer.size as usize]);
                }
                if st.buffer.size > 0 {
                    pending = Some(st.buffer.size);
                }
            }
            if c_done && pending.is_none() {
                break;
            }
        }
        c.ok(c_done && s_done, 0)?;

        // The client's first token: NTLM's own NEGOTIATE, not SPNEGO's
        // InitialContextToken: off a domain Windows' Negotiate client has
        // no Kerberos to offer and sends NTLMSSP as it is (measured on
        // Windows 11). The server answers in kind: NTLM's CHALLENGE.
        let t = first_c.get();
        c.ok(t.starts_with(b"NTLMSSP\0") && t.get(8) == Some(&1), t[0].into())?;
        let t = first_s.get();
        c.ok(t.starts_with(b"NTLMSSP\0") && t.get(8) == Some(&2), t[0].into())?;

        // The client is granted confidentiality and integrity, mutual
        // authentication, replay and sequence detection unasked, and not
        // the connection it asked for (measured on Windows 11: 0x1001e).
        c.eq(c_attrs.into(), 0x1_001e)?;
        // The server likewise: confidentiality and integrity, replay and
        // sequence detection unasked, no connection (Windows 11: 0x2001c).
        c.eq(s_attrs.into(), 0x2_001c)?;
        // The package Negotiate chose: NTLM, negotiation complete
        // (SECPKG_ATTR_NEGOTIATION_INFO, SECPKG_ATTR_PACKAGE_INFO).
        let mut negotiation: [usize; 2] = [0, 0xff];
        let r = QueryContextAttributesW(&mut ctx_s, 12, negotiation.as_mut_ptr().cast());
        c.eq(r as u64, SEC_E_OK)?;
        let chosen = negotiation[0] as *mut SecPkgInfo;
        c.ok(!chosen.is_null() && same((*chosen).name, "NTLM"), 0)?;
        c.eq((negotiation[1] as u32).into(), 0)?; // SECPKG_NEGOTIATION_COMPLETE
        FreeContextBuffer(chosen.cast());
        let mut package: *mut SecPkgInfo = null.cast();
        let r =
            QueryContextAttributesW(&mut ctx_c, 10, (&mut package as *mut *mut SecPkgInfo).cast());
        c.eq(r as u64, SEC_E_OK)?;
        c.ok(same((*package).name, "NTLM"), 0)?;
        FreeContextBuffer(package.cast());
        // The client's name, as the server sees it.
        let mut name: *mut u16 = null.cast();
        c.eq(QueryContextAttributesW(&mut ctx_s, 1, (&raw mut name).cast()) as u64, SEC_E_OK)?;
        let mut own = [0u16; 256];
        let mut size = 256u32;
        c.ok(GetUserNameExW(2, own.as_mut_ptr(), &mut size) != 0, 0)?;
        c.ok(same_w(name, &own[..size as usize]), 0)?;
        FreeContextBuffer(name.cast());

        // Signatures and sealing both ways.
        let mut qop = 0;
        for (from, to) in [(&raw mut ctx_c, &raw mut ctx_s), (&raw mut ctx_s, &raw mut ctx_c)] {
            let mut data = *b"hello, gala";
            let mut sig = [0u8; 16];
            let mut buffers = [
                SecBuffer {
                    size: data.len() as u32,
                    kind: SECBUFFER_DATA,
                    data: data.as_mut_ptr(),
                },
                SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
            ];
            let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
            c.eq(MakeSignature(from, 0, &mut desc, 0) as u64, SEC_E_OK)?;
            c.eq(VerifySignature(to, &mut desc, 0, &mut qop) as u64, SEC_E_OK)?;
            c.eq(MakeSignature(from, 0, &mut desc, 1) as u64, SEC_E_OK)?;
            *buffers[0].data = b'j';
            c.eq(VerifySignature(to, &mut desc, 1, &mut qop) as u32 as u64, SEC_E_MESSAGE_ALTERED)?;
            let mut data = *b"secret data";
            let mut buffers = [
                SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
                SecBuffer {
                    size: data.len() as u32,
                    kind: SECBUFFER_DATA,
                    data: data.as_mut_ptr(),
                },
            ];
            let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
            c.eq(EncryptMessage(from, 0, &mut desc, 2) as u64, SEC_E_OK)?;
            c.ok(&data != b"secret data", 0)?;
            c.eq(DecryptMessage(to, &mut desc, 2, &mut qop) as u64, SEC_E_OK)?;
            c.ok(&data == b"secret data", data[0].into())?;
        }
        c.eq(DeleteSecurityContext(&mut ctx_c) as u64, SEC_E_OK)?;
        c.eq(DeleteSecurityContext(&mut ctx_s) as u64, SEC_E_OK)?;
    }
    Ok(())
}

/// The client's mechListMIC in `kerberos_first`.
#[derive(Clone, Copy, PartialEq)]
enum Mic {
    Right,
    Altered,
    Missing,
}

/// One AcceptSecurityContext step with `token`; its status, the answer in
/// `answer`.
fn accept_step(
    server: &mut SecHandle,
    ctx: &mut SecHandle,
    first: bool,
    token: &[u8],
    answer: &mut Token,
) -> i32 {
    let mut copy = Token::new();
    copy.bytes[..token.len()].copy_from_slice(token);
    let mut input = copy.desc(token.len() as u32);
    let mut out = answer.desc(2888);
    let (mut attrs, mut expiry) = (0u32, 0i64);
    // SAFETY: SSPI with our handles and buffers.
    unsafe {
        AcceptSecurityContext(
            server,
            if first { core::ptr::null_mut() } else { ctx },
            &mut input,
            ASC_FLAGS,
            SECURITY_NATIVE_DREP,
            ctx,
            &mut out,
            &mut attrs,
            &mut expiry,
        )
    }
}

/// One InitializeSecurityContextW step of NTLM with `input` (none
/// first); its status, the token in `out`.
fn ntlm_step(
    ntlm: &mut SecHandle,
    ctx: &mut SecHandle,
    input: Option<&[u8]>,
    out: &mut Token,
) -> i32 {
    let target = w("gala");
    let mut copy = Token::new();
    let mut input_desc = copy.desc(0);
    if let Some(t) = input {
        copy.bytes[..t.len()].copy_from_slice(t);
        input_desc = copy.desc(t.len() as u32);
    }
    let mut out_desc = out.desc(2888);
    let (mut attrs, mut expiry) = (0u32, 0i64);
    // SAFETY: SSPI with our handles and buffers.
    unsafe {
        InitializeSecurityContextW(
            ntlm,
            if input.is_none() { core::ptr::null_mut() } else { ctx },
            target.as_ptr(),
            ISC_FLAGS,
            0,
            SECURITY_NATIVE_DREP,
            if input.is_none() { core::ptr::null_mut() } else { &mut input_desc },
            0,
            ctx,
            &mut out_desc,
            &mut attrs,
            &mut expiry,
        )
    }
}

/// A NegTokenInit as Windows' clients send one on a domain: Kerberos
/// first (MS-KRB5, KRB5), then NTLM, with an optimistic Kerberos token.
/// The server chooses NTLM: request-mic, supportedMech NTLM and no
/// token of its own; the client's NTLM (the NTLM package's tokens, put in
/// NegTokenResps here) runs, its AUTHENTICATE with the mechListMIC
/// (MakeSignature over the DER mechTypes: the NTLM signature [MS-SPNG]
/// 3.3.5.1 describes) as `mic` says. A right MIC is answered by
/// accept-completed and the server's MIC, which VerifySignature takes; an
/// altered one fails the logon (Windows' status not measured: any failure
/// passes); a missing one is answered SEC_I_CONTINUE_NEEDED, as Windows
/// 11 answers, its token written out.
fn kerberos_first(
    c: &mut Checks,
    ntlm: &mut SecHandle,
    server: &mut SecHandle,
    mic: Mic,
) -> Result<(), u32> {
    let (mut ctx_n, mut ctx_s) = (NO_HANDLE, NO_HANDLE);
    let mut oids = Der::new();
    oids.tlv(0x06, &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02]);
    oids.tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02]);
    oids.put(&NTLMSSP_OID);
    let mut mech_types = Der::new();
    mech_types.tlv(0x30, oids.get());
    // An AP-REQ-shaped optimistic token (no ticket a KDC issued).
    let mut krb = Der::new();
    krb.tlv(
        0x60,
        &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00, 0x6e, 0x00],
    );
    let mut fields = Der::new();
    fields.tlv(0xa0, mech_types.get());
    let mut octets = Der::new();
    octets.tlv(0x04, krb.get());
    fields.tlv(0xa2, octets.get());
    let mut seq = Der::new();
    seq.tlv(0x30, fields.get());
    let mut body = Der::new();
    body.put(&SPNEGO_OID).tlv(0xa0, seq.get());
    let mut init = Der::new();
    init.tlv(0x60, body.get());

    let mut answer = Token::new();
    let r = accept_step(server, &mut ctx_s, true, init.get(), &mut answer);
    c.eq(r as u32 as u64, SEC_I_CONTINUE_NEEDED)?;
    let a = &answer.bytes[..answer.buffer.size as usize];
    c.eq(a[0].into(), 0xa1)?;
    // The answer whole on standard output (what a mismatch on Windows is
    // read from), then its negState: request-mic (3), as Windows 11
    // answers (its whole answer: a1153013a0030a0103a10c06 0a2b0601040182
    // 3702020a).
    out(b"sspi_test: kerberos-first answer:");
    for b in a {
        out(&hex(u32::from(*b))[6..]);
    }
    out(b"\r\n");
    let state = find(a, &ACCEPT_INCOMPLETE[..4]).and_then(|i| a.get(i + 4)).copied();
    c.eq(state.map_or(0xff, u64::from), 3)?;
    c.ok(find(a, &NTLMSSP_OID).is_some(), 0)?;
    // No responseToken [2]: nothing of NTLM's yet.
    c.ok(find(a, b"NTLMSSP\0").is_none(), 0)?;

    // NTLM's NEGOTIATE in a NegTokenResp; the CHALLENGE back.
    let mut t = Token::new();
    c.eq(ntlm_step(ntlm, &mut ctx_n, None, &mut t) as u32 as u64, SEC_I_CONTINUE_NEEDED)?;
    let resp = |token: &[u8], mic: Option<&[u8]>| {
        let mut f = Der::new();
        let mut o = Der::new();
        o.tlv(0x04, token);
        f.tlv(0xa2, o.get());
        if let Some(m) = mic {
            let mut o = Der::new();
            o.tlv(0x04, m);
            f.tlv(0xa3, o.get());
        }
        let mut s = Der::new();
        s.tlv(0x30, f.get());
        let mut r = Der::new();
        r.tlv(0xa1, s.get());
        r
    };
    let r = accept_step(
        server,
        &mut ctx_s,
        false,
        resp(&t.bytes[..t.buffer.size as usize], None).get(),
        &mut answer,
    );
    c.eq(r as u32 as u64, SEC_I_CONTINUE_NEEDED)?;
    let a = &answer.bytes[..answer.buffer.size as usize];
    c.eq(a[0].into(), 0xa1)?;
    let Some(at) = find(a, b"NTLMSSP\0") else { return c.ok(false, 0) };
    let mut challenge = Der::new();
    challenge.put(&a[at..]);
    c.eq(ntlm_step(ntlm, &mut ctx_n, Some(challenge.get()), &mut t) as u32 as u64, SEC_E_OK)?;
    c.eq(t.message_type().into(), 3)?;

    // The mechListMIC: NTLM's signature of the DER mechTypes.
    let mut types = Der::new();
    types.put(mech_types.get());
    let mut sig = [0u8; 16];
    let mut buffers = [
        SecBuffer { size: types.len as u32, kind: SECBUFFER_DATA, data: types.bytes.as_mut_ptr() },
        SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
    ];
    let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
    // SAFETY: our context and buffers.
    c.eq(unsafe { MakeSignature(&mut ctx_n, 0, &mut desc, 0) } as u64, SEC_E_OK)?;
    if mic == Mic::Altered {
        sig[6] ^= 0x5a;
    }
    let authenticate = &t.bytes[..t.buffer.size as usize];
    let last = resp(authenticate, (mic != Mic::Missing).then_some(&sig[..]));
    let r = accept_step(server, &mut ctx_s, false, last.get(), &mut answer) as u32 as u64;
    if mic == Mic::Right {
        c.eq(r, SEC_E_OK)?;
        let a = &answer.bytes[..answer.buffer.size as usize];
        c.eq(a[0].into(), 0xa1)?;
        c.ok(find(a, &ACCEPT_COMPLETED).is_some(), 0)?;
        // The server's mechListMIC (the last 16 bytes: [3] OCTET STRING),
        // checked as NTLM's signature of the same list.
        c.ok(a.len() > 20 && a[a.len() - 18..a.len() - 16] == [0x04, 16], a.len() as u64)?;
        sig.copy_from_slice(&a[a.len() - 16..]);
        let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
        let mut qop = 0;
        // SAFETY: as above.
        c.eq(unsafe { VerifySignature(&mut ctx_n, &mut desc, 0, &mut qop) } as u64, SEC_E_OK)?;
    } else if mic == Mic::Missing {
        // A missing mechListMIC is not refused: Windows 11 answers
        // SEC_I_CONTINUE_NEEDED (measured), its answer written out whole.
        c.eq(r, SEC_I_CONTINUE_NEEDED)?;
        let a = &answer.bytes[..answer.buffer.size as usize];
        out(b"sspi_test: missing-MIC answer:");
        for b in a {
            out(&hex(u32::from(*b))[6..]);
        }
        out(b"\r\n");
        c.eq(a[0].into(), 0xa1)?;
    } else {
        c.ok(r != SEC_E_OK && r != SEC_I_CONTINUE_NEEDED, r)?;
    }
    // SAFETY: our contexts.
    unsafe {
        DeleteSecurityContext(&mut ctx_n);
        DeleteSecurityContext(&mut ctx_s);
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let null: *mut c_void = core::ptr::null_mut();
    // SAFETY: SSPI calls with buffers and handles of ours; the package
    // information is what secur32 returns.
    unsafe {
        let ntlm = w("NTLM");
        let mut info: *mut SecPkgInfo = null.cast();
        c.eq(QuerySecurityPackageInfoW(ntlm.as_ptr(), &mut info) as u64, SEC_E_OK)?;
        c.ok(same((*info).name, "NTLM"), 0)?;
        c.eq((*info).rpc_id.into(), 10)?; // RPC_C_AUTHN_WINNT
        c.eq((*info).max_token.into(), 2888)?;
        c.eq((*info).version.into(), 1)?;
        // SECPKG_FLAG_INTEGRITY | PRIVACY | CONNECTION.
        c.eq(((*info).capabilities & 0x13).into(), 0x13)?;
        c.eq(FreeContextBuffer(info.cast()) as u64, SEC_E_OK)?;

        let mut count = 0;
        c.eq(EnumerateSecurityPackagesW(&mut count, &mut info) as u64, SEC_E_OK)?;
        let listed = (0..count as usize).any(|i| same((*info.add(i)).name, "NTLM"));
        c.ok(listed, count.into())?;
        c.eq(FreeContextBuffer(info.cast()) as u64, SEC_E_OK)?;

        // Credentials of the current user, both ways.
        let (mut client, mut server) = (NO_HANDLE, NO_HANDLE);
        let mut expiry = 0i64;
        let r = AcquireCredentialsHandleW(
            null.cast(),
            ntlm.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            null,
            null.cast(),
            0,
            0,
            &mut client,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;
        let r = AcquireCredentialsHandleW(
            null.cast(),
            ntlm.as_ptr(),
            SECPKG_CRED_INBOUND,
            null,
            null.cast(),
            0,
            0,
            &mut server,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;

        let (status, mut ctx_c, mut ctx_s) = exchange(&mut c, &mut client, &mut server)?;
        c.eq(status, SEC_E_OK)?;

        // The client's name, as the server sees it.
        let mut name: *mut u16 = null.cast();
        c.eq(QueryContextAttributesW(&mut ctx_s, 1, (&raw mut name).cast()) as u64, SEC_E_OK)?;
        // This process's own account (NameSamCompatible: GALA\gala on
        // gala, MACHINE\user on a real machine).
        let mut own = [0u16; 256];
        let mut size = 256u32;
        c.ok(GetUserNameExW(2, own.as_mut_ptr(), &mut size) != 0, 0)?;
        c.ok(same_w(name, &own[..size as usize]), 0)?;
        FreeContextBuffer(name.cast());
        // SecPkgContext_Sizes: cbMaxToken, cbMaxSignature, cbBlockSize,
        // cbSecurityTrailer.
        let mut sizes = [0u32; 4];
        c.eq(QueryContextAttributesW(&mut ctx_c, 0, sizes.as_mut_ptr().cast()) as u64, SEC_E_OK)?;
        c.ok(sizes[1] == 16 && sizes[3] == 16, sizes[1].into())?;

        // A signature, checked by the other side; a changed message is not.
        let mut data = *b"hello, gala";
        let mut sig = [0u8; 16];
        let mut buffers = [
            SecBuffer { size: data.len() as u32, kind: SECBUFFER_DATA, data: data.as_mut_ptr() },
            SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
        ];
        let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
        c.eq(MakeSignature(&mut ctx_c, 0, &mut desc, 0) as u64, SEC_E_OK)?;
        let mut qop = 0;
        c.eq(VerifySignature(&mut ctx_s, &mut desc, 0, &mut qop) as u64, SEC_E_OK)?;
        c.eq(MakeSignature(&mut ctx_c, 0, &mut desc, 1) as u64, SEC_E_OK)?;
        *buffers[0].data = b'j';
        c.eq(
            VerifySignature(&mut ctx_s, &mut desc, 1, &mut qop) as u32 as u64,
            SEC_E_MESSAGE_ALTERED,
        )?;

        // Sealed: the data changes, and the other side recovers it.
        let mut data = *b"secret data";
        let mut buffers = [
            SecBuffer { size: 16, kind: SECBUFFER_TOKEN, data: sig.as_mut_ptr() },
            SecBuffer { size: data.len() as u32, kind: SECBUFFER_DATA, data: data.as_mut_ptr() },
        ];
        let mut desc = SecBufferDesc { version: 0, count: 2, buffers: buffers.as_mut_ptr() };
        c.eq(EncryptMessage(&mut ctx_c, 0, &mut desc, 2) as u64, SEC_E_OK)?;
        c.ok(&data != b"secret data", 0)?;
        c.eq(DecryptMessage(&mut ctx_s, &mut desc, 2, &mut qop) as u64, SEC_E_OK)?;
        c.ok(&data == b"secret data", data[0].into())?;

        c.eq(DeleteSecurityContext(&mut ctx_c) as u64, SEC_E_OK)?;
        c.eq(DeleteSecurityContext(&mut ctx_s) as u64, SEC_E_OK)?;

        // Explicit credentials with a wrong password: denied.
        let (user, domain, password) = (w("gala"), w("GALA"), w("not the password"));
        let identity = Identity {
            user: user.as_ptr(),
            user_length: 4,
            domain: domain.as_ptr(),
            domain_length: 4,
            password: password.as_ptr(),
            password_length: 16,
            flags: 2, // SEC_WINNT_AUTH_IDENTITY_UNICODE
        };
        let mut wrong = NO_HANDLE;
        let r = AcquireCredentialsHandleW(
            null.cast(),
            ntlm.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            null,
            &identity,
            0,
            0,
            &mut wrong,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;
        let (status, mut ctx_c, mut ctx_s) = exchange(&mut c, &mut wrong, &mut server)?;
        c.eq(status, SEC_E_LOGON_DENIED)?;
        DeleteSecurityContext(&mut ctx_c);
        DeleteSecurityContext(&mut ctx_s);

        c.eq(FreeCredentialsHandle(&mut wrong) as u64, SEC_E_OK)?;

        let kerberos = w("Kerberos");
        c.eq(QuerySecurityPackageInfoW(kerberos.as_ptr(), &mut info) as u64, SEC_E_OK)?;
        c.ok(same((*info).name, "Kerberos"), 0)?;
        c.eq((*info).rpc_id.into(), 16)?; // RPC_C_AUTHN_GSS_KERBEROS
        FreeContextBuffer(info.cast());
        let mut krb = NO_HANDLE;
        let r = AcquireCredentialsHandleW(
            null.cast(),
            kerberos.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            null,
            null.cast(),
            0,
            0,
            &mut krb,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;
        let mut t = Token::new();
        let mut out = t.desc(2888);
        let (mut ctx, mut attrs) = (NO_HANDLE, 0u32);
        let target = w("MSSQLSvc/gala");
        let r = InitializeSecurityContextW(
            &mut krb,
            null.cast(),
            target.as_ptr(),
            ISC_FLAGS,
            0,
            SECURITY_NATIVE_DREP,
            null.cast(),
            0,
            &mut ctx,
            &mut out,
            &mut attrs,
            &mut expiry,
        );
        // On a workgroup machine (gala's model): SEC_E_NO_CREDENTIALS
        // (Windows 11 25H2, not joined to a domain).
        c.eq(r as u32 as u64, 0x8009_030e)?;
        c.eq(FreeCredentialsHandle(&mut krb) as u64, SEC_E_OK)?;

        let negotiate = w("Negotiate");
        c.eq(QuerySecurityPackageInfoW(negotiate.as_ptr(), &mut info) as u64, SEC_E_OK)?;
        c.ok(same((*info).name, "Negotiate"), 0)?;
        c.eq((*info).rpc_id.into(), 9)?; // RPC_C_AUTHN_GSS_NEGOTIATE
        c.eq((*info).max_token.into(), 48256)?;
        FreeContextBuffer(info.cast());
        let (mut nc, mut ns) = (NO_HANDLE, NO_HANDLE);
        let r = AcquireCredentialsHandleW(
            null.cast(),
            negotiate.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            null,
            null.cast(),
            0,
            0,
            &mut nc,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;
        let r = AcquireCredentialsHandleW(
            null.cast(),
            negotiate.as_ptr(),
            SECPKG_CRED_INBOUND,
            null,
            null.cast(),
            0,
            0,
            &mut ns,
            &mut expiry,
        );
        c.eq(r as u64, SEC_E_OK)?;
        negotiate_both(&mut c, &mut nc, &mut ns)?;
        // NTLM's own tokens to a Negotiate server: taken as they are.
        let (status, mut ctx_c, mut ctx_s) = exchange(&mut c, &mut client, &mut ns)?;
        c.eq(status, SEC_E_OK)?;
        DeleteSecurityContext(&mut ctx_c);
        DeleteSecurityContext(&mut ctx_s);
        // A client preferring Kerberos (mstsc's NegTokenInit): NTLM is
        // chosen, the mechanism lists' MICs are then required.
        for mic in [Mic::Right, Mic::Altered, Mic::Missing] {
            kerberos_first(&mut c, &mut client, &mut ns, mic)?;
        }
        FreeCredentialsHandle(&mut nc);
        FreeCredentialsHandle(&mut ns);

        let schannel = w("Microsoft Unified Security Protocol Provider");
        c.eq(QuerySecurityPackageInfoW(schannel.as_ptr(), &mut info) as u64, SEC_E_OK)?;
        c.ok(same((*info).name, "Microsoft Unified Security Protocol Provider"), 0)?;
        c.eq((*info).rpc_id.into(), 14)?; // RPC_C_AUTHN_GSS_SCHANNEL
        FreeContextBuffer(info.cast());

        // The ANSI table and package information.
        let table = InitSecurityInterfaceA();
        c.ok(!table.is_null(), 0)?;
        // SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION (1) (Windows 11
        // 25H2; the Unicode table's version is not measured).
        c.eq((*table).version.into(), 1)?;
        c.ok((*table).functions[16] != 0, 0)?;
        let query_a: QueryPackageA = core::mem::transmute((*table).functions[16]);
        let mut info_a: *mut SecPkgInfoA = core::ptr::null_mut();
        let unisp = c"Microsoft Unified Security Protocol Provider";
        c.eq(query_a(unisp.as_ptr().cast(), &mut info_a) as u64, SEC_E_OK)?;
        c.ok(same_a((*info_a).name, unisp.to_bytes()), 0)?;
        c.eq((*info_a).rpc_id.into(), 14)?;
        FreeContextBuffer(info_a.cast());
        let r = query_a(c"NoSuchPackage".as_ptr().cast(), &mut info_a);
        c.eq(r as u32 as u64, SEC_E_SECPKG_NOT_FOUND)?;
        let mut count = 0u32;
        c.eq(EnumerateSecurityPackagesA(&mut count, &mut info_a) as u64, SEC_E_OK)?;
        let ntlm = (0..count as usize).any(|i| same_a((*info_a.add(i)).name, b"NTLM"));
        c.ok(ntlm, count.into())?;
        FreeContextBuffer(info_a.cast());

        let security = LoadLibraryA(c"security.dll".as_ptr().cast());
        let secur32 = LoadLibraryA(c"secur32.dll".as_ptr().cast());
        c.ok(security != 0 && secur32 != 0, 0)?;
        for name in [c"InitSecurityInterfaceW", c"AcquireCredentialsHandleW", c"FreeContextBuffer"]
        {
            let a = GetProcAddress(security, name.as_ptr().cast());
            c.ok(a != 0 && a == GetProcAddress(secur32, name.as_ptr().cast()), a as u64)?;
        }
        c.eq(FreeCredentialsHandle(&mut client) as u64, SEC_E_OK)?;
        c.eq(FreeCredentialsHandle(&mut server) as u64, SEC_E_OK)?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"sspi_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    out(&b[..8 + len]);
}
