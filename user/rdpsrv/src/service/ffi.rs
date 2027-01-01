//! The Windows calls rdpsrv.exe makes, as their SDK headers declare them.

#![allow(clippy::upper_case_acronyms)]

use core::ffi::c_void;

pub type Bool = i32;
pub type Handle = *mut c_void;
pub type Socket = usize;

pub const INVALID_SOCKET: Socket = usize::MAX;
pub const INVALID_HANDLE: Handle = usize::MAX as Handle;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn GetStdHandle(which: u32) -> Handle;
    pub fn WriteFile(
        h: Handle,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        ov: *mut c_void,
    ) -> Bool;
    pub fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    pub fn FlushFileBuffers(h: Handle) -> Bool;
    pub fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    pub fn GetFileSize(h: Handle, high: *mut u32) -> u32;
    pub fn DeleteFileW(name: *const u16) -> Bool;
    pub fn CreateDirectoryW(path: *const u16, sa: *const SecurityAttributes) -> Bool;
    pub fn CloseHandle(h: Handle) -> Bool;
    pub fn ExitProcess(code: u32) -> !;
    pub fn GetLastError() -> u32;
    pub fn GetTickCount64() -> u64;
    pub fn GetComputerNameW(name: *mut u16, size: *mut u32) -> Bool;
    pub fn GetSystemTime(time: *mut [u16; 8]) -> ();
    pub fn LocalFree(p: *mut c_void) -> *mut c_void;
    pub fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    pub fn CreateEventW(
        sa: *const SecurityAttributes,
        manual: Bool,
        initial: Bool,
        name: *const u16,
    ) -> Handle;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "advapi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "advapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn RegOpenKeyExW(
        key: usize,
        sub: *const u16,
        options: u32,
        access: u32,
        out: *mut usize,
    ) -> u32;
    pub fn RegQueryValueExW(
        key: usize,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> u32;
    pub fn RegCloseKey(key: usize) -> u32;
    pub fn LogonUserW(
        user: *const u16,
        domain: *const u16,
        password: *const u16,
        kind: u32,
        provider: u32,
        token: *mut Handle,
    ) -> Bool;
    pub fn SetTokenInformation(token: Handle, class: u32, info: *const u8, len: u32) -> Bool;
    #[allow(clippy::too_many_arguments)]
    pub fn CreateProcessAsUserW(
        token: Handle,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> Bool;
    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "userenv", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "userenv", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn CreateEnvironmentBlock(env: *mut *mut c_void, token: Handle, inherit: Bool) -> Bool;
    pub fn DestroyEnvironmentBlock(env: *mut c_void) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn GalaSession(op: u64, session: u32, arg: u64, buffer: u64, length: u64) -> u32;
}

// The C runtime's memory functions, which the compiler's code calls:
// ntdll's (as gala.exe and taskmgr.exe take them).
#[allow(dead_code)]
#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// The unwind tables of `alloc` name it; this program aborts on panic, so
/// nothing unwinds to it.
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "bcrypt", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "bcrypt", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn BCryptGenRandom(alg: usize, buf: *mut u8, len: u32, flags: u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ncrypt", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ncrypt", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn NCryptImportKey(
        provider: usize,
        import_key: usize,
        blob_type: *const u16,
        params: *const NCryptBufferDesc,
        key: *mut usize,
        data: *const u8,
        size: u32,
        flags: u32,
    ) -> i32;
    pub fn NCryptFreeObject(object: usize) -> i32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "crypt32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "crypt32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn CertCreateCertificateContext(encoding: u32, data: *const u8, size: u32)
    -> *const c_void;
    pub fn CertSetCertificateContextProperty(
        cert: *const c_void,
        prop: u32,
        flags: u32,
        data: *const c_void,
    ) -> Bool;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "secur32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "secur32", kind = "raw-dylib"))]
unsafe extern "system" {
    #[allow(clippy::too_many_arguments)]
    pub fn AcquireCredentialsHandleW(
        principal: *const u16,
        package: *const u16,
        usage: u32,
        logon_id: *mut c_void,
        auth: *const c_void,
        get_key: usize,
        get_key_arg: usize,
        cred: *mut SecHandle,
        expiry: *mut i64,
    ) -> u32;
    #[allow(clippy::too_many_arguments)]
    pub fn AcceptSecurityContext(
        cred: *mut SecHandle,
        context: *mut SecHandle,
        input: *mut SecBufferDesc,
        flags: u32,
        rep: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        attributes: *mut u32,
        expiry: *mut i64,
    ) -> u32;
    pub fn QueryContextAttributesW(
        context: *mut SecHandle,
        attribute: u32,
        buffer: *mut c_void,
    ) -> u32;
    pub fn EncryptMessage(
        context: *mut SecHandle,
        qop: u32,
        message: *mut SecBufferDesc,
        seq: u32,
    ) -> u32;
    pub fn DecryptMessage(
        context: *mut SecHandle,
        message: *mut SecBufferDesc,
        seq: u32,
        qop: *mut u32,
    ) -> u32;
    pub fn DeleteSecurityContext(context: *mut SecHandle) -> u32;
    pub fn FreeCredentialsHandle(cred: *mut SecHandle) -> u32;
    pub fn FreeContextBuffer(buffer: *mut c_void) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ws2_32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ws2_32", kind = "raw-dylib"))]
unsafe extern "system" {
    pub fn WSAStartup(version: u16, data: *mut WsaData) -> i32;
    pub fn WSAGetLastError() -> i32;
    pub fn socket(af: i32, kind: i32, protocol: i32) -> Socket;
    pub fn bind(s: Socket, addr: *const SockaddrIn, len: i32) -> i32;
    pub fn listen(s: Socket, backlog: i32) -> i32;
    pub fn accept(s: Socket, addr: *mut SockaddrIn, len: *mut i32) -> Socket;
    pub fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    pub fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    pub fn WSAPoll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
    pub fn closesocket(s: Socket) -> i32;
    pub fn setsockopt(s: Socket, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    pub fn ioctlsocket(s: Socket, cmd: i32, arg: *mut u32) -> i32;
    pub fn WSAEventSelect(s: Socket, event: Handle, events: i32) -> i32;
    pub fn WSAWaitForMultipleEvents(
        count: u32,
        events: *const Handle,
        all: Bool,
        ms: u32,
        alertable: Bool,
    ) -> u32;
}

/// WSAEventSelect's network events.
pub const FD_READ: i32 = 1;
pub const FD_WRITE: i32 = 2;
pub const FD_ACCEPT: i32 = 8;
pub const FD_CLOSE: i32 = 32;

#[repr(C)]
pub struct SecurityAttributes {
    pub length: u32,
    pub descriptor: *mut c_void,
    pub inherit: Bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SecHandle {
    pub lower: usize,
    pub upper: usize,
}

pub const NO_HANDLE: SecHandle = SecHandle { lower: 0, upper: 0 };

#[repr(C)]
pub struct SecBuffer {
    pub size: u32,
    pub kind: u32,
    pub data: *mut u8,
}

#[repr(C)]
pub struct SecBufferDesc {
    pub version: u32,
    pub count: u32,
    pub buffers: *mut SecBuffer,
}

impl SecBufferDesc {
    pub fn of(buffers: &mut [SecBuffer]) -> SecBufferDesc {
        SecBufferDesc { version: 0, count: buffers.len() as u32, buffers: buffers.as_mut_ptr() }
    }
}

/// SCHANNEL_CRED.
#[repr(C)]
pub struct SchannelCred {
    pub version: u32,
    pub creds: u32,
    pub cred: *const *const c_void,
    pub root_store: Handle,
    pub mappers: u32,
    pub mapper: *const c_void,
    pub algs: u32,
    pub alg: *const u32,
    pub enabled_protocols: u32,
    pub min_strength: u32,
    pub max_strength: u32,
    pub lifespan: u32,
    pub flags: u32,
    pub format: u32,
}

/// CRYPT_KEY_PROV_INFO.
#[repr(C)]
pub struct KeyProvInfo {
    pub container: *const u16,
    pub provider: *const u16,
    pub provider_type: u32,
    pub flags: u32,
    pub params: u32,
    pub param: *const c_void,
    pub key_spec: u32,
}

#[repr(C)]
pub struct NCryptBuffer {
    pub size: u32,
    pub kind: u32,
    pub data: *const c_void,
}

#[repr(C)]
pub struct NCryptBufferDesc {
    pub version: u32,
    pub count: u32,
    pub buffers: *const NCryptBuffer,
}

#[repr(C)]
pub struct WsaData {
    pub version: u16,
    pub high_version: u16,
    pub max_sockets: u16,
    pub max_udp_dg: u16,
    pub vendor_info: *mut u8,
    pub description: [u8; 257],
    pub system_status: [u8; 129],
}

#[repr(C)]
pub struct PollFd {
    pub fd: Socket,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn {
    pub family: u16,
    pub port: u16,
    pub addr: [u8; 4],
    pub zero: [u8; 8],
}

pub const SECBUFFER_EMPTY: u32 = 0;
pub const SECBUFFER_DATA: u32 = 1;
pub const SECBUFFER_TOKEN: u32 = 2;
pub const SECBUFFER_EXTRA: u32 = 5;
pub const SECBUFFER_STREAM_TRAILER: u32 = 6;
pub const SECBUFFER_STREAM_HEADER: u32 = 7;
pub const SEC_E_OK: u32 = 0;
pub const SEC_I_CONTINUE_NEEDED: u32 = 0x0009_0312;
pub const SEC_I_CONTEXT_EXPIRED: u32 = 0x0009_0317;
pub const SEC_E_INCOMPLETE_MESSAGE: u32 = 0x8009_0318;
pub const SECPKG_CRED_INBOUND: u32 = 1;
pub const SECPKG_ATTR_NAMES: u32 = 1;
pub const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
pub const SECPKG_ATTR_CONNECTION_INFO: u32 = 0x5a;
pub const SCHANNEL_CRED_VERSION: u32 = 4;
pub const SP_PROT_TLS1_2_SERVER: u32 = 0x400;
pub const SP_PROT_TLS1_3_SERVER: u32 = 0x1000;
/// ASC_REQ_ SEQUENCE_DETECT, REPLAY_DETECT, CONFIDENTIALITY,
/// ALLOCATE_MEMORY, STREAM.
pub const ASC_TLS: u32 = 0x4 | 0x8 | 0x10 | 0x100 | 0x1_0000;
/// ASC_REQ_ CONFIDENTIALITY, ALLOCATE_MEMORY, INTEGRITY (CredSSP's NTLM:
/// sealing).
pub const ASC_NTLM: u32 = 0x10 | 0x100 | 0x2_0000;
pub const X509_ASN_ENCODING: u32 = 1;
pub const PKCS_7_ASN_ENCODING: u32 = 0x1_0000;
pub const CERT_KEY_PROV_INFO_PROP_ID: u32 = 2;
pub const NCRYPTBUFFER_PKCS_KEY_NAME: u32 = 45;
pub const NCRYPT_OVERWRITE_KEY_FLAG: u32 = 0x80;
pub const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
pub const KEY_READ: u32 = 0x2_0019;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_APPEND_DATA: u32 = 4;
pub const FILE_SHARE_READ: u32 = 1;
pub const CREATE_NEW: u32 = 1;
pub const OPEN_EXISTING: u32 = 3;
pub const OPEN_ALWAYS: u32 = 4;
pub const POLLRDNORM: i16 = 0x100;
pub const POLLWRNORM: i16 = 0x10;
pub const FIONBIO: i32 = 0x8004_667e_u32 as i32;
pub const WSAEWOULDBLOCK: i32 = 10035;
pub const LOGON32_LOGON_INTERACTIVE: u32 = 2;
pub const TOKEN_SESSION_ID: u32 = 12;
pub const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
pub const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
