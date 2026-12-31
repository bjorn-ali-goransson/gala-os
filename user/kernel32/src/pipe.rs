//! Anonymous pipes and handle flags. CreatePipe makes a uniquely named
//! byte-mode pipe below `\Device\NamedPipe` (`Win32Pipes.<pid>.<n>`, the
//! name Windows uses): the server end, created with NtCreateNamedPipeFile,
//! is the read end; the client end, opened with NtOpenFile, the write end.
//! Both are synchronous, so ReadFile/WriteFile on them block.

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateNamedPipeFile(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2],
        share: u32,
        disposition: u32,
        options: u32,
        kind: u32,
        read_mode: u32,
        completion: u32,
        instances: u32,
        inbound: u32,
        outbound: u32,
        timeout: *const i64,
    ) -> u32;
    fn NtOpenFile(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2],
        share: u32,
        options: u32,
    ) -> u32;
    fn NtFsControlFile(
        h: Handle,
        event: usize,
        apc: usize,
        context: usize,
        iosb: *mut [usize; 2],
        code: u32,
        input: *const u8,
        input_length: u32,
        output: *mut u8,
        output_length: u32,
    ) -> u32;
    fn NtQueryObject(h: Handle, class: u32, buffer: *mut u8, length: u32, ret: *mut u32) -> u32;
    fn NtSetInformationObject(h: Handle, class: u32, buffer: *const u8, length: u32) -> u32;
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FILE_CREATE: u32 = 2;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const OBJ_INHERIT: u32 = 0x02;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
/// FSCTL_PIPE_TRANSCEIVE (TransactNamedPipe).
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_c017;
const FSCTL_PIPE_PEEK: u32 = 0x0011_400c;
const FSCTL_PIPE_WAIT: u32 = 0x0011_0018;
const FSCTL_PIPE_GET_PIPE_ATTRIBUTE: u32 = 0x0011_0028;
const FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: u32 = 0x0011_0030;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const OBJECT_HANDLE_FLAG_INFORMATION: u32 = 4;
const HANDLE_FLAG_INHERIT: u32 = 1;
const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 2;

/// Numbers the pipes of this process (the name's second part).
static PIPE_SERIAL: AtomicU32 = AtomicU32::new(0);

/// `\Device\NamedPipe\Win32Pipes.<pid>.<serial>` (hex, 8 digits each).
/// An app container's program has its pipes below `LOCAL`.
fn pipe_name(out: &mut [u16; 64]) -> usize {
    let mut at = 0;
    let mut put = |s: &[u8]| {
        for &b in s {
            out[at] = u16::from(b);
            at += 1;
        }
    };
    put(b"\\Device\\NamedPipe\\");
    if super::container::own_directory().is_some() {
        put(b"LOCAL\\");
    }
    put(b"Win32Pipes.");
    let hex8 = |v: u32| {
        let mut s = [0u8; 8];
        for (i, c) in s.iter_mut().enumerate() {
            let d = (v >> (28 - 4 * i)) & 0xf;
            *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
        }
        s
    };
    put(&hex8(GetCurrentProcessId()));
    put(b".");
    put(&hex8(PIPE_SERIAL.fetch_add(1, Ordering::Relaxed)));
    at
}

/// CreatePipe(*hReadPipe, *hWritePipe, lpPipeAttributes, nSize).
#[unsafe(no_mangle)]
pub extern "system" fn CreatePipe(
    read: *mut Handle,
    write: *mut Handle,
    attributes: *mut c_void,
    size: u32,
) -> Bool {
    if read.is_null() || write.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut name = [0u16; 64];
    let len = pipe_name(&mut name);
    let unicode = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: (len * 2) as u16,
        buffer: name.as_ptr(),
    };
    let inherit = super::sync::inheritable(attributes);
    let object = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &unicode,
        attributes: OBJ_CASE_INSENSITIVE | if inherit { OBJ_INHERIT } else { 0 },
        security_descriptor: super::security_descriptor(attributes),
        security_quality_of_service: 0,
    };
    let (mut server, mut client) = (core::ptr::null_mut(), core::ptr::null_mut());
    let mut iosb = [0usize; 2];
    let timeout: i64 = -1_200_000_000; // 120 s, as Windows passes
    // SAFETY: valid output pointers and attributes.
    let status = unsafe {
        NtCreateNamedPipeFile(
            &mut server,
            GENERIC_READ | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            &object,
            &mut iosb,
            3, // FILE_SHARE_READ | FILE_SHARE_WRITE
            FILE_CREATE,
            FILE_SYNCHRONOUS_IO_NONALERT,
            0, // byte stream
            0, // byte read mode
            0, // blocking
            1, // one instance
            if size == 0 { 4096 } else { size },
            if size == 0 { 4096 } else { size },
            &timeout,
        )
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    // SAFETY: as above.
    let status = unsafe {
        NtOpenFile(
            &mut client,
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &object,
            &mut iosb,
            1, // FILE_SHARE_READ
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        )
    };
    if status != STATUS_SUCCESS {
        CloseHandle(server);
        return fail(status, FALSE);
    }
    // SAFETY: the caller's output pointers (checked above).
    unsafe {
        *read = server;
        *write = client;
    }
    TRUE
}

/// CreateNamedPipeW(lpName, dwOpenMode, dwPipeMode, nMaxInstances,
/// nOutBufferSize, nInBufferSize, nDefaultTimeOut, lpSecurityAttributes):
/// an instance of `\\.\pipe\<name>` (NtCreateNamedPipeFile). The access
/// follows PIPE_ACCESS_INBOUND/OUTBOUND (plus WRITE_DAC, WRITE_OWNER and
/// ACCESS_SYSTEM_SECURITY); FILE_FLAG_OVERLAPPED makes it asynchronous,
/// FILE_FLAG_FIRST_PIPE_INSTANCE asks for FILE_CREATE; PIPE_TYPE_MESSAGE,
/// PIPE_READMODE_MESSAGE and PIPE_NOWAIT become the pipe type, read
/// mode and completion mode; 255 instances is unlimited.
#[unsafe(no_mangle)]
pub extern "system" fn CreateNamedPipeW(
    name: *const u16,
    open_mode: u32,
    pipe_mode: u32,
    max_instances: u32,
    out_size: u32,
    in_size: u32,
    default_timeout: u32,
    attributes: *mut c_void,
) -> Handle {
    const INVALID: Handle = usize::MAX as Handle;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_OPEN_IF: u32 = 3;
    const FILE_WRITE_THROUGH: u32 = 0x2;
    if name.is_null() || open_mode & 3 == 0 || max_instances == 0 || max_instances > 255 {
        return fail_with(ERROR_INVALID_PARAMETER, INVALID);
    }
    let mut access = SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
    // WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY.
    access |= open_mode & (0x0004_0000 | 0x0008_0000 | 0x0100_0000);
    let mut share = 0;
    if open_mode & 1 != 0 {
        access |= GENERIC_READ;
        share |= 2; // FILE_SHARE_WRITE: the client writes
    }
    if open_mode & 2 != 0 {
        access |= GENERIC_WRITE;
        share |= 1; // FILE_SHARE_READ: the client reads
    }
    let mut options = 0;
    if open_mode & FILE_FLAG_OVERLAPPED == 0 {
        options |= FILE_SYNCHRONOUS_IO_NONALERT;
    }
    if open_mode & FILE_FLAG_WRITE_THROUGH != 0 {
        options |= FILE_WRITE_THROUGH;
    }
    let disposition =
        if open_mode & FILE_FLAG_FIRST_PIPE_INSTANCE != 0 { FILE_CREATE } else { FILE_OPEN_IF };
    let instances = if max_instances == 255 { u32::MAX } else { max_instances };
    // The default timeout for WaitNamedPipe: 50 ms unless given.
    let ms = if default_timeout == 0 { 50 } else { default_timeout };
    let timeout = -10_000 * i64::from(ms);
    let inherit = super::sync::inheritable(attributes);
    let mut handle = core::ptr::null_mut();
    let result = with_object_attributes(name, |object| {
        let mut object = *object;
        if inherit {
            object.attributes |= OBJ_INHERIT;
        }
        object.security_descriptor = super::security_descriptor(attributes);
        let mut iosb = [0usize; 2];
        // SAFETY: valid output pointers and attributes.
        unsafe {
            NtCreateNamedPipeFile(
                &mut handle,
                access,
                &object,
                &mut iosb,
                share,
                disposition,
                options,
                (pipe_mode >> 2) & 1,
                (pipe_mode >> 1) & 1,
                pipe_mode & 1,
                instances,
                in_size,
                out_size,
                &timeout,
            )
        }
    });
    match result {
        Ok(STATUS_SUCCESS) => handle,
        Ok(status) => fail(status, INVALID),
        Err(e) => fail_with(e, INVALID),
    }
}

/// SetNamedPipeHandleState(hNamedPipe, lpMode, lpMaxCollectionCount,
/// lpCollectDataTimeout): the read and completion modes
/// (FilePipeInformation). The collection settings only matter for
/// remote byte pipes; they are accepted.
#[unsafe(no_mangle)]
pub extern "system" fn SetNamedPipeHandleState(
    h: Handle,
    mode: *const u32,
    _max_collection: *const u32,
    _timeout: *const u32,
) -> Bool {
    if mode.is_null() {
        return TRUE;
    }
    // SAFETY: the caller's mode.
    let mode = unsafe { *mode };
    if mode & !3 != 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut info = [0u8; 8];
    info[0..4].copy_from_slice(&((mode >> 1) & 1).to_le_bytes());
    info[4..8].copy_from_slice(&(mode & 1).to_le_bytes());
    match set_file(h, 23, &info) {
        Ok(()) => TRUE,
        Err(e) => fail_with(e, FALSE),
    }
}

/// GetNamedPipeHandleStateW(hNamedPipe, lpState, lpCurInstances,
/// lpMaxCollectionCount, lpCollectDataTimeout, lpUserName,
/// nMaxUserNameSize): the handle's modes (PIPE_NOWAIT,
/// PIPE_READMODE_MESSAGE; FilePipeInformation) and the pipe's instance
/// count (FilePipeLocalInformation). The collection settings belong to
/// remote byte pipes (none here: 0); the client's user name is not kept
/// (an empty string, recorded).
#[unsafe(no_mangle)]
pub extern "system" fn GetNamedPipeHandleStateW(
    h: Handle,
    state: *mut u32,
    instances: *mut u32,
    max_collection: *mut u32,
    timeout: *mut u32,
    user: *mut u16,
    user_size: u32,
) -> Bool {
    if !state.is_null() {
        // FILE_PIPE_INFORMATION { ReadMode, CompletionMode }.
        let mut info = [0u32; 2];
        if let Err(e) = query_file(h, 23, &mut info) {
            return fail_with(e, FALSE);
        }
        // SAFETY: the caller's output.
        unsafe { *state = (info[0] << 1) | info[1] };
    }
    if !instances.is_null() {
        // FILE_PIPE_LOCAL_INFORMATION: ten ULONGs, CurrentInstances fourth.
        let mut info = [0u32; 10];
        if let Err(e) = query_file(h, 24, &mut info) {
            return fail_with(e, FALSE);
        }
        // SAFETY: the caller's output.
        unsafe { *instances = info[3] };
    }
    // SAFETY: the caller's outputs.
    unsafe {
        if !max_collection.is_null() {
            *max_collection = 0;
        }
        if !timeout.is_null() {
            *timeout = 0;
        }
        if !user.is_null() && user_size > 0 {
            unsupported(b"kernel32.dll!GetNamedPipeHandleStateW(user name)", 0);
            *user = 0;
        }
    }
    TRUE
}

/// GetNamedPipeInfo(pipe, flags, out_size, in_size, max_instances): which
/// end the handle is (PIPE_SERVER_END), the pipe's type
/// (PIPE_TYPE_MESSAGE), the buffer sizes as its creator asked for them and
/// how many instances it may have (255: PIPE_UNLIMITED_INSTANCES).
#[unsafe(no_mangle)]
pub extern "system" fn GetNamedPipeInfo(
    pipe: Handle,
    flags: *mut u32,
    out_size: *mut u32,
    in_size: *mut u32,
    max_instances: *mut u32,
) -> Bool {
    // FILE_PIPE_LOCAL_INFORMATION: NamedPipeType, ..., MaximumInstances,
    // CurrentInstances, InboundQuota, ReadDataAvailable, OutboundQuota,
    // WriteQuotaAvailable, NamedPipeState, NamedPipeEnd.
    let mut info = [0u32; 10];
    if let Err(e) = query_file(pipe, 24, &mut info) {
        return fail_with(e, FALSE);
    }
    let values = [info[9] & 1 | info[0] << 2, info[6], info[4], info[2].min(255)];
    for (out, value) in [flags, out_size, in_size, max_instances].into_iter().zip(values) {
        if !out.is_null() {
            // SAFETY: the caller's output.
            unsafe { out.write(value) };
        }
    }
    TRUE
}

/// The ULONG attribute `name` (NUL-terminated) of a pipe or its connection.
fn attribute(pipe: Handle, code: u32, name: &[u8], value: *mut u32) -> Bool {
    let mut iosb = [0usize; 2];
    // SAFETY: our name and the caller's output.
    let status = unsafe {
        NtFsControlFile(
            pipe,
            0,
            0,
            0,
            &mut iosb,
            code,
            name.as_ptr(),
            name.len() as u32,
            value.cast(),
            4,
        )
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    TRUE
}

/// GetNamedPipeServerProcessId: the process that created the instance.
#[unsafe(no_mangle)]
pub extern "system" fn GetNamedPipeServerProcessId(pipe: Handle, id: *mut u32) -> Bool {
    attribute(pipe, FSCTL_PIPE_GET_PIPE_ATTRIBUTE, b"ServerProcessId\0", id)
}

/// GetNamedPipeClientProcessId: the process that opened the client's end
/// (ERROR_NOT_FOUND before one did and after DisconnectNamedPipe).
#[unsafe(no_mangle)]
pub extern "system" fn GetNamedPipeClientProcessId(pipe: Handle, id: *mut u32) -> Bool {
    attribute(pipe, FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE, b"ClientProcessId\0", id)
}

/// WaitNamedPipeW(name, timeout): TRUE once an instance of
/// `\\.\pipe\<name>` listens (another client may still take it first),
/// ERROR_SEM_TIMEOUT when none did in `timeout` ms (NMPWAIT_USE_DEFAULT_WAIT,
/// 0: the time the pipe was created with; NMPWAIT_WAIT_FOREVER),
/// ERROR_FILE_NOT_FOUND without an instance. FSCTL_PIPE_WAIT on the pipes'
/// directory.
#[unsafe(no_mangle)]
pub extern "system" fn WaitNamedPipeW(name: *const u16, timeout: u32) -> Bool {
    const ERROR_BAD_NETPATH: u32 = 53;
    const ERROR_BAD_PATHNAME: u32 = 161;
    /// FILE_PIPE_WAIT_FOR_BUFFER before its name: the timeout, the name's
    /// length in bytes, whether the timeout counts.
    const HEAD: usize = 14;
    /// `\\.\pipe\`, the longest a pipe's name may be with it.
    const LONGEST: usize = 256;
    if name.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's NUL-terminated name.
    let name = unsafe { core::slice::from_raw_parts(name, wide_len(name)) };
    let is = |a: &[u16], b: &[u8]| {
        a.len() == b.len()
            && a.iter().zip(b).all(|(&a, b)| {
                u8::try_from(a)
                    .is_ok_and(|a| a.eq_ignore_ascii_case(b) || (a == b'/' && *b == b'\\'))
            })
    };
    // \\<computer>\pipe\<name>
    let slash = |c: &u16| *c == u16::from(b'\\') || *c == u16::from(b'/');
    let split = name
        .split_at_checked(2)
        .filter(|(head, _)| is(head, b"\\\\"))
        .and_then(|(_, rest)| rest.iter().position(slash).map(|n| rest.split_at(n)))
        .and_then(|(computer, rest)| rest.split_at_checked(6).map(|(p, name)| (computer, p, name)))
        .filter(|(_, p, name)| is(p, b"\\pipe\\") && !name.is_empty());
    let Some((computer, _, pipe)) = split else { return fail_with(ERROR_BAD_PATHNAME, FALSE) };
    if !is(computer, b".") && !is(computer, b"?") {
        unsupported(b"kernel32.dll!WaitNamedPipeW(another computer's)", 0);
        return fail_with(ERROR_BAD_NETPATH, FALSE);
    }
    let mut request = [0u8; HEAD + 2 * LONGEST];
    if pipe.len() > LONGEST {
        return fail_with(ERROR_BAD_PATHNAME, FALSE);
    }
    let wait = if timeout == u32::MAX { i64::MIN } else { -10_000 * i64::from(timeout) };
    request[..8].copy_from_slice(&wait.to_le_bytes());
    request[8..12].copy_from_slice(&(2 * pipe.len() as u32).to_le_bytes());
    request[12] = u8::from(timeout != 0);
    for (to, c) in request[HEAD..].chunks_exact_mut(2).zip(pipe) {
        to.copy_from_slice(&c.to_le_bytes());
    }
    let directory: [u16; 10] =
        core::array::from_fn(|i| b"\\\\.\\pipe\\\0".get(i).map_or(0, |&b| u16::from(b)));
    let mut device = core::ptr::null_mut();
    let opened = with_object_attributes(directory.as_ptr(), |object| {
        let mut iosb = [0usize; 2];
        // SAFETY: valid output pointers and attributes.
        unsafe {
            NtOpenFile(
                &mut device,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                object,
                &mut iosb,
                3, // FILE_SHARE_READ | FILE_SHARE_WRITE
                FILE_SYNCHRONOUS_IO_NONALERT,
            )
        }
    });
    match opened {
        Ok(STATUS_SUCCESS) => {}
        Ok(status) => return fail(status, FALSE),
        Err(e) => return fail_with(e, FALSE),
    }
    let mut iosb = [0usize; 2];
    // SAFETY: our request; the directory just opened, closed after.
    let status = unsafe {
        let status = NtFsControlFile(
            device,
            0,
            0,
            0,
            &mut iosb,
            FSCTL_PIPE_WAIT,
            request.as_ptr(),
            (HEAD + 2 * pipe.len()) as u32,
            core::ptr::null_mut(),
            0,
        );
        NtClose(device);
        status
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    TRUE
}

/// WaitNamedPipeA: WaitNamedPipeW with the name converted.
#[unsafe(no_mangle)]
pub extern "system" fn WaitNamedPipeA(name: *const u8, timeout: u32) -> Bool {
    let mut wide = [0u16; 512];
    if super::sync::ansi_to_wide(name, &mut wide[..511]).is_none() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    WaitNamedPipeW(wide.as_ptr(), timeout)
}

/// NtQueryInformationFile of class `class` into `out` (ULONGs).
fn query_file<const N: usize>(h: Handle, class: u32, out: &mut [u32; N]) -> Result<(), u32> {
    let mut iosb = [0usize; 2];
    // SAFETY: our buffer of its size.
    let status = unsafe {
        NtQueryInformationFile(h, &mut iosb, out.as_mut_ptr().cast(), (4 * N) as u32, class)
    };
    if status != STATUS_SUCCESS {
        // SAFETY: plain call.
        return Err(unsafe { RtlNtStatusToDosError(status) });
    }
    Ok(())
}

/// PeekNamedPipe(hNamedPipe, lpBuffer, nBufferSize, *lpBytesRead,
/// *lpTotalBytesAvail, *lpBytesLeftThisMessage): FSCTL_PIPE_PEEK.
#[unsafe(no_mangle)]
pub extern "system" fn PeekNamedPipe(
    h: Handle,
    buffer: *mut u8,
    size: u32,
    read: *mut u32,
    available: *mut u32,
    left: *mut u32,
) -> Bool {
    let size = if buffer.is_null() { 0 } else { size };
    let total = 16 + size as usize;
    // FILE_PIPE_PEEK_BUFFER: on the stack when small, else allocated.
    let mut small = [0u8; 1024];
    let peek = if total <= small.len() {
        small.as_mut_ptr()
    } else {
        let p = VirtualAlloc(core::ptr::null_mut(), total, 0x3000, 4).cast::<u8>();
        if p.is_null() {
            return FALSE;
        }
        p
    };
    let mut iosb = [0usize; 2];
    // SAFETY: an output buffer of `total` bytes.
    let status = unsafe {
        NtFsControlFile(
            h,
            0,
            0,
            0,
            &mut iosb,
            FSCTL_PIPE_PEEK,
            core::ptr::null(),
            0,
            peek,
            total as u32,
        )
    };
    let ok = status == STATUS_SUCCESS || status == STATUS_BUFFER_OVERFLOW;
    if ok {
        let copied = iosb[1].saturating_sub(16).min(size as usize);
        // SAFETY: `peek` holds the 16-byte header and `copied` bytes; the
        // caller's buffer and output pointers.
        unsafe {
            if copied > 0 {
                core::ptr::copy_nonoverlapping(peek.add(16), buffer, copied);
            }
            if !read.is_null() {
                *read = copied as u32;
            }
            if !available.is_null() {
                *available = peek.add(4).cast::<u32>().read_unaligned();
            }
            if !left.is_null() {
                // MessageLength (the first message's; 0 in byte mode) less
                // what was read, without regard to the mode: Windows 11
                // 25H2 gives 0xfffffffd after peeking 3 bytes of a byte
                // pipe (the docs say 0).
                let message = peek.add(12).cast::<u32>().read_unaligned();
                *left = message.wrapping_sub(copied as u32);
            }
        }
    }
    if total > small.len() {
        VirtualFree(peek.cast(), 0, 0x8000);
    }
    if ok { TRUE } else { fail(status, FALSE) }
}

fn handle_flags(h: Handle) -> Result<[u8; 2], u32> {
    let mut flags = [0u8; 2];
    // SAFETY: a 2-byte OBJECT_HANDLE_FLAG_INFORMATION buffer.
    let status = unsafe {
        NtQueryObject(
            h,
            OBJECT_HANDLE_FLAG_INFORMATION,
            flags.as_mut_ptr(),
            2,
            core::ptr::null_mut(),
        )
    };
    if status == STATUS_SUCCESS { Ok(flags) } else { Err(status) }
}

/// GetHandleInformation(hObject, *lpdwFlags): HANDLE_FLAG_INHERIT and
/// HANDLE_FLAG_PROTECT_FROM_CLOSE.
#[unsafe(no_mangle)]
pub extern "system" fn GetHandleInformation(h: Handle, flags: *mut u32) -> Bool {
    match handle_flags(h) {
        Ok(f) => {
            if flags.is_null() {
                return fail_with(ERROR_INVALID_PARAMETER, FALSE);
            }
            let value = if f[0] != 0 { HANDLE_FLAG_INHERIT } else { 0 }
                | if f[1] != 0 { HANDLE_FLAG_PROTECT_FROM_CLOSE } else { 0 };
            // SAFETY: the caller's output pointer.
            unsafe { *flags = value };
            TRUE
        }
        Err(status) => fail(status, FALSE),
    }
}

/// SetHandleInformation(hObject, dwMask, dwFlags): the masked flags.
#[unsafe(no_mangle)]
pub extern "system" fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool {
    let mut f = match handle_flags(h) {
        Ok(f) => f,
        Err(status) => return fail(status, FALSE),
    };
    if mask & HANDLE_FLAG_INHERIT != 0 {
        f[0] = u8::from(flags & HANDLE_FLAG_INHERIT != 0);
    }
    if mask & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
        f[1] = u8::from(flags & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0);
    }
    // SAFETY: a 2-byte OBJECT_HANDLE_FLAG_INFORMATION buffer.
    let status =
        unsafe { NtSetInformationObject(h, OBJECT_HANDLE_FLAG_INFORMATION, f.as_ptr(), 2) };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

/// CallNamedPipeW(name, in, in_size, out, out_size, read, timeout):
/// connects to a message-type pipe (WaitNamedPipeW with `timeout` while
/// every instance is busy), switches to message reads, writes one message,
/// reads one, closes. A longer answer: ERROR_MORE_DATA with the part that
/// fits.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn CallNamedPipeW(
    name: *const u16,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
    read: *mut u32,
    timeout: u32,
) -> Bool {
    const ERROR_PIPE_BUSY: u32 = 231;
    const GENERIC_READ_WRITE: u32 = 0xc000_0000;
    let h = loop {
        let h = super::CreateFileW(
            name,
            GENERIC_READ_WRITE,
            0,
            core::ptr::null_mut(),
            3,
            0,
            core::ptr::null_mut(),
        );
        if h != INVALID_HANDLE_VALUE {
            break h;
        }
        if GetLastError() != ERROR_PIPE_BUSY || WaitNamedPipeW(name, timeout) == FALSE {
            return FALSE;
        }
    };
    let mode = 2u32; // PIPE_READMODE_MESSAGE
    let ok = SetNamedPipeHandleState(h, &mode, core::ptr::null(), core::ptr::null()) != 0
        && TransactNamedPipe(
            h,
            input,
            input_size,
            output,
            output_size,
            read,
            core::ptr::null_mut(),
        ) != 0;
    let error = GetLastError();
    super::CloseHandle(h);
    if ok { TRUE } else { fail_with(error, FALSE) }
}

/// CallNamedPipeA: CallNamedPipeW with the name converted.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn CallNamedPipeA(
    name: *const u8,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
    read: *mut u32,
    timeout: u32,
) -> Bool {
    let mut wide = [0u16; 512];
    if super::sync::ansi_to_wide(name, &mut wide[..511]).is_none() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    CallNamedPipeW(wide.as_ptr(), input, input_size, output, output_size, read, timeout)
}

/// TransactNamedPipe(hNamedPipe, lpInBuffer, nInBufferSize, lpOutBuffer,
/// nOutBufferSize, lpBytesRead, lpOverlapped): writes one message and reads
/// one on a message-mode pipe as one operation (FSCTL_PIPE_TRANSCEIVE: the
/// read is in place before the write, so an answer the server writes just
/// before disconnecting is not lost). ERROR_MORE_DATA when the answer is
/// longer than the buffer, ERROR_PIPE_BUSY with unread data in the pipe,
/// ERROR_BAD_PIPE outside message read mode; with an OVERLAPPED it may
/// complete later, as ReadFile does.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn TransactNamedPipe(
    pipe: Handle,
    input: *const u8,
    input_size: u32,
    output: *mut u8,
    output_size: u32,
    read: *mut u32,
    overlapped: *mut c_void,
) -> Bool {
    let transceive = |event: usize, context: usize, iosb: *mut [usize; 2]| {
        // SAFETY: the caller's buffers of the given sizes; `iosb` valid.
        unsafe {
            NtFsControlFile(
                pipe,
                event,
                0,
                context,
                iosb,
                FSCTL_PIPE_TRANSCEIVE,
                input,
                input_size,
                output,
                output_size,
            )
        }
    };
    if !overlapped.is_null() {
        return super::overlapped_request(read, overlapped, |event, context, iosb, _| {
            transceive(event, context, iosb)
        });
    }
    let mut iosb = [0usize; 2];
    let mut status = transceive(0, 0, &mut iosb);
    if status == super::STATUS_PENDING {
        // An asynchronous handle used synchronously: wait for it.
        // SAFETY: plain call.
        status = unsafe { super::NtWaitForSingleObject(pipe, 0, core::ptr::null()) };
        if status == STATUS_SUCCESS {
            status = iosb[0] as u32;
        }
    }
    if !read.is_null() {
        // SAFETY: the caller's output.
        unsafe { *read = iosb[1] as u32 };
    }
    if status == STATUS_SUCCESS {
        return TRUE;
    }
    fail(status, FALSE)
}
