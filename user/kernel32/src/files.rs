//! More file functions: sizes, locks, device control, change
//! notification (ReadDirectoryChangesW and the
//! FindFirstChangeNotification family), named pipe servers.

use super::*;

/// SetFileShortNameW(hFile, lpShortName): the 8.3 short name the file is
/// to have beside its long one, or no short name at all where the name is
/// empty (NtSetInformationFile's FileShortNameInformation,
/// ARCHITECTURE "Short names"). The handle must have been opened with
/// DELETE access; Windows asks for no privilege beyond it. A name longer
/// than an 8.3 name can be is ERROR_INVALID_PARAMETER, the kernel's
/// answer for a name that is not 8.3 (both measured:
/// `office_k32_test`'s SetFileShortNameW).
#[unsafe(no_mangle)]
pub extern "system" fn SetFileShortNameW(h: Handle, name: *const u16) -> Bool {
    /// FILE_NAME_INFORMATION: ULONG FileNameLength, then the name.
    const HEADER: usize = 4;
    /// The longest an 8.3 name can be: eight, a dot and three.
    const LONGEST: usize = 12;
    const FILE_SHORT_NAME_INFORMATION: u32 = 40;
    // No name at all: nothing to set it from (Windows' answer to a
    // missing argument; not measured).
    if name.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let short = wide_slice(name);
    if short.len() > LONGEST {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut info = [0u8; HEADER + 2 * LONGEST];
    info[..HEADER].copy_from_slice(&((short.len() * 2) as u32).to_le_bytes());
    for (i, c) in short.iter().enumerate() {
        info[HEADER + 2 * i..HEADER + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    match set_file(h, FILE_SHORT_NAME_INFORMATION, &info[..HEADER + 2 * short.len()]) {
        Ok(()) => TRUE,
        Err(e) => fail_with(e, FALSE),
    }
}

/// GetFileSize(hFile, *lpFileSizeHigh): the low half, the high half
/// through the pointer.
#[unsafe(no_mangle)]
pub extern "system" fn GetFileSize(h: Handle, high: *mut u32) -> u32 {
    let mut size = 0i64;
    if GetFileSizeEx(h, &mut size) == FALSE {
        return u32::MAX; // INVALID_FILE_SIZE, error set
    }
    if !high.is_null() {
        // SAFETY: the caller's output pointer.
        unsafe { *high = (size >> 32) as u32 };
    }
    SetLastError(0);
    size as u32
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    pub(crate) fn NtDeviceIoControlFile(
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
    fn NtNotifyChangeDirectoryFile(
        h: Handle,
        event: usize,
        apc: usize,
        apc_context: usize,
        iosb: *mut [usize; 2],
        buffer: *mut u8,
        length: u32,
        filter: u32,
        tree: u8,
    ) -> u32;
    fn NtLockFile(
        h: Handle,
        event: Handle,
        apc: usize,
        apc_context: usize,
        iosb: *mut usize,
        offset: *const u64,
        length: *const u64,
        key: u32,
        fail_immediately: u8,
        exclusive: u8,
    ) -> u32;
    fn NtUnlockFile(
        h: Handle,
        iosb: *mut usize,
        offset: *const u64,
        length: *const u64,
        key: u32,
    ) -> u32;
}

const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;

/// The byte offset in an OVERLAPPED.
fn overlapped_offset(overlapped: *const c_void) -> u64 {
    // SAFETY: the caller's OVERLAPPED.
    unsafe { (*overlapped.cast::<Overlapped>()).position() }
}

/// LockFileEx: a byte-range lock at the OVERLAPPED's offset, shared or
/// exclusive, waiting unless LOCKFILE_FAIL_IMMEDIATELY (then
/// ERROR_LOCK_VIOLATION on a conflict). The OVERLAPPED receives the status.
#[unsafe(no_mangle)]
pub extern "system" fn LockFileEx(
    h: Handle,
    flags: u32,
    _reserved: u32,
    low: u32,
    high: u32,
    overlapped: *mut c_void,
) -> Bool {
    if overlapped.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let (offset, length) = (overlapped_offset(overlapped), u64::from(low) | u64::from(high) << 32);
    // SAFETY: the caller's OVERLAPPED (its hEvent), which is also the
    // IO_STATUS_BLOCK.
    let status = unsafe {
        let event = (*overlapped.cast::<Overlapped>()).event as Handle;
        NtLockFile(
            h,
            event,
            0,
            0,
            overlapped.cast(),
            &offset,
            &length,
            0,
            u8::from(flags & LOCKFILE_FAIL_IMMEDIATELY != 0),
            u8::from(flags & LOCKFILE_EXCLUSIVE_LOCK != 0),
        )
    };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

/// LockFile: an exclusive lock, failing at once on a conflict.
#[unsafe(no_mangle)]
pub extern "system" fn LockFile(
    h: Handle,
    offset_low: u32,
    offset_high: u32,
    low: u32,
    high: u32,
) -> Bool {
    let offset = u64::from(offset_low) | u64::from(offset_high) << 32;
    let length = u64::from(low) | u64::from(high) << 32;
    let mut iosb = [0usize; 2];
    // SAFETY: valid pointers.
    let status = unsafe {
        NtLockFile(h, core::ptr::null_mut(), 0, 0, iosb.as_mut_ptr(), &offset, &length, 0, 1, 1)
    };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

fn unlock(h: Handle, offset: u64, length: u64) -> Bool {
    let mut iosb = [0usize; 2];
    // SAFETY: valid pointers.
    let status = unsafe { NtUnlockFile(h, iosb.as_mut_ptr(), &offset, &length, 0) };
    if status == STATUS_SUCCESS { TRUE } else { fail(status, FALSE) }
}

/// UnlockFile: releases exactly a range LockFile(Ex) took on this handle
/// (ERROR_NOT_LOCKED otherwise).
#[unsafe(no_mangle)]
pub extern "system" fn UnlockFile(
    h: Handle,
    offset_low: u32,
    offset_high: u32,
    low: u32,
    high: u32,
) -> Bool {
    unlock(
        h,
        u64::from(offset_low) | u64::from(offset_high) << 32,
        u64::from(low) | u64::from(high) << 32,
    )
}

/// UnlockFileEx: UnlockFile with the offset in an OVERLAPPED.
#[unsafe(no_mangle)]
pub extern "system" fn UnlockFileEx(
    h: Handle,
    _reserved: u32,
    low: u32,
    high: u32,
    overlapped: *mut c_void,
) -> Bool {
    if overlapped.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    unlock(h, overlapped_offset(overlapped), u64::from(low) | u64::from(high) << 32)
}

/// DeviceIoControl: NtFsControlFile for FILE_DEVICE_FILE_SYSTEM codes,
/// NtDeviceIoControlFile for the rest; with an OVERLAPPED it may pend
/// (ERROR_IO_PENDING), the byte count then in its InternalHigh.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn DeviceIoControl(
    h: Handle,
    code: u32,
    input: *const c_void,
    input_size: u32,
    output: *mut c_void,
    output_size: u32,
    returned: *mut u32,
    overlapped: *mut c_void,
) -> Bool {
    // FILE_DEVICE_FILE_SYSTEM codes are file system controls.
    let fsctl = code >> 16 == 9;
    let issue = |event: usize, context: usize, iosb: *mut [usize; 2]| {
        let (input, output) = (input.cast::<u8>(), output.cast::<u8>());
        // SAFETY: the caller's buffers; a status block valid until the
        // request completes.
        unsafe {
            if fsctl {
                NtFsControlFile(
                    h,
                    event,
                    0,
                    context,
                    iosb,
                    code,
                    input,
                    input_size,
                    output,
                    output_size,
                )
            } else {
                NtDeviceIoControlFile(
                    h,
                    event,
                    0,
                    context,
                    iosb,
                    code,
                    input,
                    input_size,
                    output,
                    output_size,
                )
            }
        }
    };
    if !overlapped.is_null() {
        return crate::overlapped_request(returned, overlapped, |event, context, iosb, _| {
            issue(event, context, iosb)
        });
    }
    let mut iosb = [0usize; 2];
    let mut status = issue(0, 0, &mut iosb);
    if status == crate::STATUS_PENDING {
        // SAFETY: waits on the handle, signaled when the request completes.
        status = unsafe { crate::NtWaitForSingleObject(h, 0, core::ptr::null()) };
        if status == STATUS_SUCCESS {
            status = iosb[0] as u32;
        }
    }
    if !returned.is_null() {
        // SAFETY: the caller's output pointer.
        unsafe { *returned = iosb[1] as u32 };
    }
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    TRUE
}

/// ReadDirectoryChangesW(hDirectory, lpBuffer, nBufferLength,
/// bWatchSubtree, dwNotifyFilter, lpBytesReturned, lpOverlapped,
/// lpCompletionRoutine), over NtNotifyChangeDirectoryFile. Without an
/// OVERLAPPED it waits for a change; with one it returns at once (TRUE),
/// the OVERLAPPED being the status block, its hEvent the event and,
/// unless its low bit is set, the completion packet's context; a
/// completion routine runs as an APC. A buffer overflow
/// (STATUS_NOTIFY_ENUM_DIR) succeeds with 0 bytes: the caller rescans.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn ReadDirectoryChangesW(
    h: Handle,
    buffer: *mut c_void,
    length: u32,
    subtree: Bool,
    filter: u32,
    returned: *mut u32,
    overlapped: *mut c_void,
    routine: usize,
) -> Bool {
    const STATUS_NOTIFY_ENUM_DIR: u32 = 0x10c;
    let tree = u8::from(subtree != 0);
    if overlapped.is_null() {
        let mut iosb = [0usize; 2];
        // SAFETY: the caller's buffer of `length` bytes; our status block.
        let mut status = unsafe {
            NtNotifyChangeDirectoryFile(h, 0, 0, 0, &mut iosb, buffer.cast(), length, filter, tree)
        };
        if status == STATUS_PENDING {
            // SAFETY: waits for the request on an asynchronous handle.
            unsafe { NtWaitForSingleObject(h, 0, core::ptr::null()) };
            status = iosb[0] as u32;
        }
        if status != STATUS_SUCCESS && status != STATUS_NOTIFY_ENUM_DIR {
            return fail(status, FALSE);
        }
        if !returned.is_null() {
            // SAFETY: the caller's output.
            unsafe { *returned = iosb[1] as u32 };
        }
        return TRUE;
    }
    let ov = overlapped.cast::<Overlapped>();
    // SAFETY: the caller's OVERLAPPED, valid until the request completes.
    let event = unsafe {
        (*ov).internal = STATUS_PENDING as usize;
        (*ov).internal_high = 0;
        (*ov).event
    };
    let (apc, context) = if routine != 0 {
        (io_completion_trampoline as *const () as usize, routine)
    } else {
        (0, if event & 1 != 0 { 0 } else { ov as usize })
    };
    // SAFETY: as above; the caller's buffer of `length` bytes.
    let status = unsafe {
        NtNotifyChangeDirectoryFile(
            h,
            event & !1,
            apc,
            context,
            ov.cast(),
            buffer.cast(),
            length,
            filter,
            tree,
        )
    };
    match status {
        STATUS_SUCCESS | STATUS_PENDING | STATUS_NOTIFY_ENUM_DIR => TRUE,
        _ => fail(status, FALSE),
    }
}

/// An I/O completion APC (ApcContext = the caller's
/// LPOVERLAPPED_COMPLETION_ROUTINE, the IO_STATUS_BLOCK = its OVERLAPPED):
/// calls routine(error code, bytes, overlapped).
extern "system" fn io_completion_trampoline(routine: usize, iosb: *mut usize, _reserved: usize) {
    // SAFETY: the routine the caller gave and its OVERLAPPED.
    unsafe {
        let routine: extern "system" fn(u32, u32, *mut usize) = core::mem::transmute(routine);
        let status = *iosb as u32;
        let error = if status == STATUS_SUCCESS { 0 } else { RtlNtStatusToDosError(status) };
        routine(error, *iosb.add(1) as u32, iosb);
    }
}

/// What FindFirstChangeNotification left open: the directory handle it
/// returned and the filter and subtree flag FindNextChangeNotification
/// has to ask with again, which nothing in the NT interface gives back.
#[derive(Clone, Copy)]
struct Notification {
    handle: usize,
    filter: u32,
    tree: u8,
}

/// Limit: that many directories can be watched at a time through
/// FindFirstChangeNotification (Windows has no such limit); the table
/// filling up is recorded in the ledger, not passed over in silence.
const NOTIFICATIONS: usize = 64;

struct Notifications {
    lock: core::sync::atomic::AtomicBool,
    slots: core::cell::UnsafeCell<[Notification; NOTIFICATIONS]>,
}

// SAFETY: `slots` is only used under `lock`.
unsafe impl Sync for Notifications {}

static WATCHED: Notifications = Notifications {
    lock: core::sync::atomic::AtomicBool::new(false),
    slots: core::cell::UnsafeCell::new(
        [const { Notification { handle: 0, filter: 0, tree: 0 } }; NOTIFICATIONS],
    ),
};

impl Notifications {
    fn with<R>(&self, f: impl FnOnce(&mut [Notification; NOTIFICATIONS]) -> R) -> R {
        use core::sync::atomic::Ordering;
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: under the lock.
        let r = f(unsafe { &mut *self.slots.get() });
        self.lock.store(false, Ordering::Release);
        r
    }

    /// Keeps what a new notification needs; false if the table is full.
    fn add(&self, handle: Handle, filter: u32, tree: u8) -> bool {
        self.with(|slots| match slots.iter_mut().find(|s| s.handle == 0) {
            Some(slot) => {
                *slot = Notification { handle: handle as usize, filter, tree };
                true
            }
            None => false,
        })
    }

    /// The filter and subtree flag of `handle`, if it is one of ours.
    fn find(&self, handle: Handle) -> Option<(u32, u8)> {
        self.with(|slots| {
            slots
                .iter()
                .find(|s| s.handle == handle as usize && s.handle != 0)
                .map(|s| (s.filter, s.tree))
        })
    }

    fn remove(&self, handle: Handle) {
        self.with(|slots| {
            if let Some(slot) = slots.iter_mut().find(|s| s.handle == handle as usize) {
                slot.handle = 0;
            }
        });
    }
}

/// Whether an NTSTATUS says the request was accepted: STATUS_PENDING
/// while nothing has changed, STATUS_SUCCESS or STATUS_NOTIFY_ENUM_DIR
/// (0x10c, "rescan") for one that completed at once because a change was
/// already waiting, which leaves the handle signaled. Every one is a
/// success code; only an error means the handle was not armed.
fn armed(status: u32) -> bool {
    status as i32 >= 0
}

/// Asks for the next change on a directory opened for notification. The
/// request has no IO_STATUS_BLOCK and no buffer: the handle becoming
/// signaled is the whole answer this interface gives, so there is nothing
/// for the completion to write (and the records it would have held are
/// what ReadDirectoryChangesW is for).
fn ask_for_change(h: Handle, filter: u32, tree: u8) -> u32 {
    // SAFETY: a directory handle of ours; no caller memory is passed.
    unsafe {
        NtNotifyChangeDirectoryFile(
            h,
            0,
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            filter,
            tree,
        )
    }
}

/// FindFirstChangeNotificationW(lpPathName, bWatchSubtree,
/// dwNotifyFilter): a handle on the directory that is signaled when a
/// change matching the filter happens (the object is the directory
/// itself, as `dirchange_test` measured on Windows: NtQueryObject names
/// its type File). It is opened asynchronously so that the request
/// completing signals the handle, and the wait says only that something
/// changed. INVALID_HANDLE_VALUE and the error of the open on failure: a
/// path that is not there is ERROR_PATH_NOT_FOUND, a file
/// ERROR_DIRECTORY, a filter of 0 or with unknown bits
/// ERROR_INVALID_PARAMETER (the kernel's check).
#[unsafe(no_mangle)]
pub extern "system" fn FindFirstChangeNotificationW(
    path: *const u16,
    subtree: Bool,
    filter: u32,
) -> Handle {
    let tree = u8::from(subtree != 0);
    let (h, _) = match open_path(
        path,
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        SHARE_ALL,
        1, // FILE_OPEN
        FILE_DIRECTORY_FILE,
        0,
    ) {
        Ok(opened) => opened,
        Err(e) => return fail_with(e, INVALID_HANDLE_VALUE),
    };
    let close = |h| {
        // SAFETY: our own handle.
        unsafe { NtClose(h) };
    };
    if !WATCHED.add(h, filter, tree) {
        unsupported(
            b"kernel32.dll!FindFirstChangeNotificationW(watching too many)",
            NOTIFICATIONS as u64,
        );
        close(h);
        return fail_with(ERROR_NOT_ENOUGH_MEMORY, INVALID_HANDLE_VALUE);
    }
    let status = ask_for_change(h, filter, tree);
    if armed(status) {
        return h;
    }
    WATCHED.remove(h);
    close(h);
    fail(status, INVALID_HANDLE_VALUE)
}

/// FindNextChangeNotification(hChangeHandle): asks for the next change,
/// which leaves the handle unsignaled until one happens. A handle that is
/// not one of FindFirstChangeNotification's is ERROR_INVALID_HANDLE.
#[unsafe(no_mangle)]
pub extern "system" fn FindNextChangeNotification(h: Handle) -> Bool {
    let Some((filter, tree)) = WATCHED.find(h) else {
        return fail_with(ERROR_INVALID_HANDLE, FALSE);
    };
    let status = ask_for_change(h, filter, tree);
    if armed(status) { TRUE } else { fail(status, FALSE) }
}

/// FindCloseChangeNotification(hChangeHandle): closes the handle, which
/// ends the request waiting on it (STATUS_NOTIFY_CLEANUP), and forgets
/// what FindNextChangeNotification would have needed. Closing it twice is
/// ERROR_INVALID_HANDLE, as closing any handle twice is.
#[unsafe(no_mangle)]
pub extern "system" fn FindCloseChangeNotification(h: Handle) -> Bool {
    WATCHED.remove(h);
    // SAFETY: the caller's handle.
    match unsafe { NtClose(h) } {
        STATUS_SUCCESS => TRUE,
        status => fail(status, FALSE),
    }
}

/// SetFileAttributesA: changing attributes is not there yet; recorded.
#[unsafe(no_mangle)]
pub extern "system" fn SetFileAttributesA(_path: *const u8, attributes: u32) -> Bool {
    unsupported(b"kernel32.dll!SetFileAttributesA", attributes.into());
    fail_with(ERROR_NOT_SUPPORTED, FALSE)
}

/// SetFilePointer(hFile, lDistanceToMove, *lpDistanceToMoveHigh, method):
/// the low half of the new position (INVALID_SET_FILE_POINTER and an
/// error on failure); the high half through the pointer.
#[unsafe(no_mangle)]
pub extern "system" fn SetFilePointer(h: Handle, low: i32, high: *mut i32, method: u32) -> u32 {
    let distance = if high.is_null() {
        i64::from(low)
    } else {
        // SAFETY: the caller's high half.
        (i64::from(unsafe { *high }) << 32) | i64::from(low as u32)
    };
    let mut new = 0i64;
    if SetFilePointerEx(h, distance, &mut new, method) == FALSE {
        return u32::MAX;
    }
    if !high.is_null() {
        // SAFETY: as above.
        unsafe { *high = (new >> 32) as i32 };
    }
    SetLastError(0);
    new as u32
}

/// SetSystemTime: programs may not set the clock here.
#[unsafe(no_mangle)]
pub extern "system" fn SetSystemTime(_time: *const u16) -> Bool {
    fail_with(1314, FALSE) // ERROR_PRIVILEGE_NOT_HELD
}

/// SleepEx(ms, alertable): WAIT_IO_COMPLETION (0xc0) if an APC ran.
#[unsafe(no_mangle)]
pub extern "system" fn SleepEx(ms: u32, alertable: Bool) -> u32 {
    let t: i64 = if ms == u32::MAX { i64::MIN } else { -(i64::from(ms) * 10_000) };
    // SAFETY: a valid interval.
    let status = unsafe { NtDelayExecution(u8::from(alertable != 0), &t) };
    if status == 0xc0 { 0xc0 } else { 0 } // STATUS_USER_APC
}

/// GetFinalPathNameByHandleW(hFile, lpszFilePath, cchFilePath, dwFlags):
/// the file's path from FileNameInformation (from the volume root) after
/// the volume: VOLUME_NAME_DOS (0) `\\?\C:`, VOLUME_NAME_NT (2) the
/// volume device, VOLUME_NAME_NONE (4) nothing. Returns the length, or
/// the size needed (with the NUL) if the buffer is too small.
#[unsafe(no_mangle)]
pub extern "system" fn GetFinalPathNameByHandleW(
    h: Handle,
    out: *mut u16,
    size: u32,
    flags: u32,
) -> u32 {
    // FILE_NAME_INFORMATION: FileNameLength, then the name.
    let mut info = [0u16; 2 + 1024];
    let mut iosb = [0usize; 2];
    // SAFETY: a buffer of the given size.
    let status = unsafe {
        NtQueryInformationFile(h, &mut iosb, info.as_mut_ptr().cast(), (info.len() * 2) as u32, 9)
    };
    if status != STATUS_SUCCESS {
        return fail(status, 0);
    }
    let name_len = ((u32::from(info[0]) | (u32::from(info[1]) << 16)) / 2) as usize;
    let name = &info[2..2 + name_len.min(1024)];
    let volume: &[u8] = match flags & 7 {
        0 => b"\\\\?\\C:",
        // VOLUME_NAME_GUID: the GUID path without its final backslash.
        1 => &super::volume::VOLUME_GUID_PATH[..super::volume::VOLUME_GUID_PATH.len() - 1],
        2 => b"\\Device\\HarddiskVolume1",
        4 => b"",
        _ => return fail_with(ERROR_INVALID_PARAMETER, 0),
    };
    let total = volume.len() + name.len();
    if out.is_null() || (size as usize) <= total {
        return total as u32 + 1;
    }
    // SAFETY: the caller's buffer of `size` > total characters.
    unsafe {
        for (i, &b) in volume.iter().enumerate() {
            *out.add(i) = u16::from(b);
        }
        core::ptr::copy_nonoverlapping(name.as_ptr(), out.add(volume.len()), name.len());
        *out.add(total) = 0;
    }
    total as u32
}

/// GetFinalPathNameByHandleA: the W function, converted to UTF-8.
#[unsafe(no_mangle)]
pub extern "system" fn GetFinalPathNameByHandleA(
    h: Handle,
    out: *mut u8,
    size: u32,
    flags: u32,
) -> u32 {
    let mut w = [0u16; 1100];
    let n = GetFinalPathNameByHandleW(h, w.as_mut_ptr(), w.len() as u32, flags) as usize;
    if n == 0 || n >= w.len() {
        return 0;
    }
    let needed = super::text::WideCharToMultiByte(
        65001,
        0,
        w.as_ptr(),
        n as i32,
        core::ptr::null_mut(),
        0,
        core::ptr::null(),
        core::ptr::null_mut(),
    );
    if needed <= 0 {
        return 0;
    }
    if out.is_null() || size as usize <= needed as usize {
        return needed as u32 + 1;
    }
    super::text::WideCharToMultiByte(
        65001,
        0,
        w.as_ptr(),
        n as i32,
        out,
        needed,
        core::ptr::null(),
        core::ptr::null_mut(),
    );
    // SAFETY: needed < size bytes were written.
    unsafe { *out.add(needed as usize) = 0 };
    needed as u32
}

const ERROR_FILE_NOT_FOUND_: u32 = 2;

/// Characters of SearchPath's candidate buffer (on the stack: frames
/// stay under 4 KiB, there is no __chkstk).
const SEARCH_CHARS: usize = 520;

/// Appends `parts` to `out` at `*n`; false if they do not fit (with a NUL).
fn append(out: &mut [u16; SEARCH_CHARS], n: &mut usize, parts: &[&[u16]]) -> bool {
    for part in parts {
        if *n + part.len() >= SEARCH_CHARS {
            return false;
        }
        out[*n..*n + part.len()].copy_from_slice(part);
        *n += part.len();
    }
    out[*n] = 0;
    true
}

/// Whether `dir` + `\\` + `name` + `ext` names an existing file; if so its
/// full path goes to the caller's buffer as SearchPathW returns it.
#[inline(never)] // its own frame: SearchPathW's stays under 4 KiB
fn try_candidate(
    dir: &[u16],
    name: &[u16],
    ext: &[u16],
    size: u32,
    buf: *mut u16,
    file_part: *mut *mut u16,
) -> Option<u32> {
    let mut c = [0u16; SEARCH_CHARS];
    let mut n = 0;
    let sep: &[u16] =
        if dir.is_empty() || dir.last().is_some_and(|&ch| is_sep(ch)) { &[] } else { &[BACKSLASH] };
    if !append(&mut c, &mut n, &[dir, sep, name, ext]) {
        return None;
    }
    let attributes = GetFileAttributesW(c.as_ptr());
    if attributes == u32::MAX || attributes & 0x10 != 0 {
        return None; // missing, or a directory
    }
    Some(GetFullPathNameW(c.as_ptr(), size, buf, file_part))
}

/// Where the activation contexts say `name` + `ext` is, returned as
/// SearchPathW returns it; None if they name no such file.
#[inline(never)] // its own frame: SearchPathW's stays under 4 KiB
fn redirected_candidate(
    name: &[u16],
    ext: &[u16],
    size: u32,
    buf: *mut u16,
    file_part: *mut *mut u16,
) -> Option<u32> {
    let mut whole = super::buf::Buf::<u16>::new();
    let place = if whole.push_all(name) && whole.push_all(ext) {
        super::actctx::redirected(whole.as_slice())
    } else {
        Err(ERROR_NOT_ENOUGH_MEMORY)
    };
    let mut place = match place {
        Ok(place) => place?,
        Err(e) => return Some(fail_with(e, 0)),
    };
    if !place.push(0) {
        return Some(fail_with(ERROR_NOT_ENOUGH_MEMORY, 0));
    }
    Some(GetFullPathNameW(place.as_slice().as_ptr(), size, buf, file_part))
}

/// SearchPathW(path, file, extension, size, buf, file_part): the full path
/// of `file` (with `extension` if it has none) in the `;`-separated `path`,
/// or by default in the program's directory, System32, the Windows
/// directory, the current directory and PATH; before those, where the
/// activation contexts say a DLL is, be it there or not (`sxs_test`). The
/// length without the NUL, the size needed if `buf` is too small, or 0
/// (ERROR_FILE_NOT_FOUND_).
#[unsafe(no_mangle)]
pub extern "system" fn SearchPathW(
    path: *const u16,
    file: *const u16,
    extension: *const u16,
    size: u32,
    buf: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    if file.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, 0);
    }
    let name = wide_slice(file);
    let base = name.iter().rposition(|&c| is_sep(c) || c == u16::from(b':')).map_or(0, |i| i + 1);
    let ext: &[u16] = if extension.is_null() || name[base..].contains(&u16::from(b'.')) {
        &[]
    } else {
        wide_slice(extension)
    };
    // A name with a directory is only looked up there.
    if base > 0 {
        return try_candidate(&[], name, ext, size, buf, file_part)
            .unwrap_or_else(|| fail_with(ERROR_FILE_NOT_FOUND_, 0));
    }
    if path.is_null()
        && let Some(r) = redirected_candidate(name, ext, size, buf, file_part)
    {
        return r;
    }
    let mut list = [0u16; 1536];
    let dirs: &[u16] = if !path.is_null() {
        wide_slice(path)
    } else {
        // The default order: the program's directory, the system
        // directories, the current directory, then PATH (safe search
        // mode, Windows' default); without safe search mode
        // (SetSearchPathMode) the current directory comes before the
        // system directories.
        let mut n =
            super::process::GetModuleFileNameW(core::ptr::null_mut(), list.as_mut_ptr(), 520)
                as usize;
        n = list[..n.min(520)].iter().rposition(|&c| is_sep(c)).unwrap_or(0);
        let (system, windows, current) = (
            &ascii16::<19>(b"C:\\Windows\\System32")[..],
            &ascii16::<10>(b"C:\\Windows")[..],
            &[u16::from(b'.')][..],
        );
        let order = if safe_search_mode() {
            [system, windows, current]
        } else {
            [current, system, windows]
        };
        for s in order {
            list[n] = u16::from(b';');
            list[n + 1..n + 1 + s.len()].copy_from_slice(s);
            n += 1 + s.len();
        }
        list[n] = u16::from(b';');
        n += 1;
        let name_path = ascii16::<5>(b"PATH\0");
        let room = (list.len() - n) as u32;
        let len = GetEnvironmentVariableW(name_path.as_ptr(), list[n..].as_mut_ptr(), room);
        if len < room {
            n += len as usize;
        }
        &list[..n]
    };
    for dir in dirs.split(|&c| c == u16::from(b';')) {
        if let Some(r) = try_candidate(dir, name, ext, size, buf, file_part) {
            return r;
        }
    }
    fail_with(ERROR_FILE_NOT_FOUND_, 0)
}

/// SetSearchPathMode's state: 0 not set (Windows' default, safe search
/// mode), else SEARCH_SAFE or SEARCH_UNSAFE, with SEARCH_PERMANENT.
static SEARCH_MODE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const SEARCH_SAFE: u32 = 1;
const SEARCH_UNSAFE: u32 = 2;
const SEARCH_PERMANENT: u32 = 4;
const ERROR_ACCESS_DENIED: u32 = 5;

fn safe_search_mode() -> bool {
    SEARCH_MODE.load(core::sync::atomic::Ordering::Acquire) & SEARCH_UNSAFE == 0
}

/// SetSearchPathMode: the process's search mode for SearchPath
/// (BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE 1, DISABLE 0x10000, PERMANENT
/// 0x8000 with ENABLE only): exactly one of enable and disable, else
/// ERROR_INVALID_PARAMETER; once made permanent, a change is
/// ERROR_ACCESS_DENIED.
#[unsafe(no_mangle)]
pub extern "system" fn SetSearchPathMode(flags: u32) -> Bool {
    use core::sync::atomic::Ordering;
    const ENABLE: u32 = 0x1;
    const DISABLE: u32 = 0x1_0000;
    const PERMANENT: u32 = 0x8000;
    let valid = matches!(flags, ENABLE | DISABLE) || flags == ENABLE | PERMANENT;
    if !valid {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let want = if flags & ENABLE != 0 { SEARCH_SAFE } else { SEARCH_UNSAFE };
    let permanent = if flags & PERMANENT != 0 { SEARCH_PERMANENT } else { 0 };
    let old = SEARCH_MODE.load(Ordering::Acquire);
    if old & SEARCH_PERMANENT != 0 && want != SEARCH_SAFE {
        return fail_with(ERROR_ACCESS_DENIED, FALSE);
    }
    SEARCH_MODE.store(want | permanent | (old & SEARCH_PERMANENT), Ordering::Release);
    TRUE
}

/// ASCII `s` as UTF-16.
const fn ascii16<const N: usize>(s: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

/// RtlAddFunctionTable (kernel32 forwards it to ntdll): registers unwind
/// data for generated code (tcc -run). gala's exception dispatch only
/// reads images' .pdata: the table is accepted and not consulted (ledger).
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddFunctionTable(_table: *const c_void, _count: u32, _base: u64) -> u8 {
    unsupported(b"kernel32.dll!RtlAddFunctionTable", 0);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn RtlDeleteFunctionTable(_table: *const c_void) -> u8 {
    1
}

/// WaitForSingleObjectEx: WaitForSingleObject, alertable on request
/// (WAIT_IO_COMPLETION when an APC ran).
#[unsafe(no_mangle)]
pub extern "system" fn WaitForSingleObjectEx(h: Handle, ms: u32, alertable: Bool) -> u32 {
    let t = timeout(ms);
    let p = t.as_ref().map_or(core::ptr::null(), |t| t as *const i64);
    // SAFETY: valid or null timeout pointer.
    let status = unsafe { NtWaitForSingleObject(h, u8::from(alertable != 0), p) };
    match status {
        0 | 0x80 | 0xc0 | STATUS_TIMEOUT => status, // 0xc0: STATUS_USER_APC
        _ => fail(status, 0xffff_ffff),
    }
}

/// GetOverlappedResult(file, overlapped, &bytes, wait): the result of an
/// overlapped operation from OVERLAPPED.Internal (status) and
/// InternalHigh (bytes), waiting for it (on hEvent, or the file) if asked.
#[unsafe(no_mangle)]
pub extern "system" fn GetOverlappedResult(
    file: Handle,
    overlapped: *mut usize,
    bytes: *mut u32,
    wait: Bool,
) -> Bool {
    const ERROR_IO_INCOMPLETE: u32 = 996;
    // SAFETY: the caller's OVERLAPPED (Internal, InternalHigh, offsets,
    // hEvent).
    unsafe {
        let status = || core::ptr::read_volatile(overlapped) as u32;
        if status() == STATUS_PENDING {
            if wait == FALSE {
                return fail_with(ERROR_IO_INCOMPLETE, FALSE);
            }
            let event = (*overlapped.cast::<Overlapped>()).event as Handle;
            if event.is_null() {
                // The file handle is signaled by any of its I/Os ending:
                // wait until this one has.
                while status() == STATUS_PENDING {
                    if NtWaitForSingleObject(file, 0, core::ptr::null()) != 0 {
                        break;
                    }
                }
            } else {
                // The caller's event: one wait. A caller may set it
                // itself, for a request that failed in its call and so
                // never wrote the OVERLAPPED (asyncio after
                // ConnectNamedPipe's ERROR_PIPE_CONNECTED); the status
                // still reads pending then, which is not an error.
                NtWaitForSingleObject(event, 0, core::ptr::null());
            }
        }
        if !bytes.is_null() {
            *bytes = *overlapped.add(1) as u32;
        }
        // NT_SUCCESS: success, and a pending status the caller's own event
        // ended the wait for; warnings (STATUS_BUFFER_OVERFLOW: part of a
        // message, ERROR_MORE_DATA) and errors fail.
        match status() {
            s if s < 0x8000_0000 => TRUE,
            s => fail(s, FALSE),
        }
    }
}

/// FlushViewOfFile: views of files are the file's own pages here, so
/// there is nothing to write back.
#[unsafe(no_mangle)]
pub extern "system" fn FlushViewOfFile(_base: *const c_void, _size: usize) -> Bool {
    TRUE
}

/// OutputDebugStringA/W: without a debugger attached, nothing happens.
#[unsafe(no_mangle)]
pub extern "system" fn OutputDebugStringA(_text: *const u8) {}

#[unsafe(no_mangle)]
pub extern "system" fn OutputDebugStringW(_text: *const u16) {}

/// AreFileApisANSI: the A functions use the ANSI code page (UTF-8 here).
#[unsafe(no_mangle)]
pub extern "system" fn AreFileApisANSI() -> Bool {
    TRUE
}

/// The Windows directory, KUSER_SHARED_DATA.NtSystemRoot (`C:\\Windows`),
/// as bytes in `out`, then `sub` (`\\system32`, as Windows spells it, or
/// `\\SysWOW64`); the length.
fn system_root(out: &mut [u8; 280], sub: &[u8]) -> usize {
    let mut n = 0;
    // SAFETY: KUSER_SHARED_DATA.NtSystemRoot, a NUL-terminated WCHAR[260].
    unsafe {
        while n < 260 {
            let c = core::ptr::read_volatile((0x7ffe_0030 + 2 * n) as *const u16);
            if c == 0 {
                break;
            }
            out[n] = if c < 0x80 { c as u8 } else { b'?' };
            n += 1;
        }
    }
    for &b in sub {
        out[n] = b;
        n += 1;
    }
    n
}

/// The Windows directory's subdirectories these functions return. The
/// system directory is System32 for 32-bit programs too (Windows 11 25H2:
/// "C:\WINDOWS\system32"): the file system redirector, below this layer
/// (wow64.dll), makes their opens of it reach SysWOW64.
const SYSTEM32: &[u8] = b"\\system32";
const SYSWOW64: &[u8] = b"\\SysWOW64";

/// GetWindowsDirectoryW / A, GetSystemWindowsDirectoryW, GetSystemDirectoryW
/// / A: the length without the NUL, or the size needed with it if `buf` is
/// too small.
fn put_directory<T: From<u8> + Copy>(sub: &[u8], buf: *mut T, size: u32) -> u32 {
    let mut path = [0u8; 280];
    let n = system_root(&mut path, sub);
    if buf.is_null() || (size as usize) <= n {
        return n as u32 + 1;
    }
    // SAFETY: the caller's buffer of `size` > n characters.
    unsafe {
        for (i, &c) in path[..n].iter().enumerate() {
            *buf.add(i) = T::from(c);
        }
        *buf.add(n) = T::from(0);
    }
    n as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32 {
    put_directory(b"", buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetWindowsDirectoryA(buf: *mut u8, size: u32) -> u32 {
    put_directory(b"", buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemWindowsDirectoryW(buf: *mut u16, size: u32) -> u32 {
    put_directory(b"", buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32 {
    put_directory(SYSTEM32, buf, size)
}

/// GetSystemWow64DirectoryW / A: where the 32-bit system DLLs are
/// (`<Windows>\SysWOW64`; gala runs x86 programs through WOW64,
/// ARCHITECTURE "Plan: WOW64").
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemWow64DirectoryW(buf: *mut u16, size: u32) -> u32 {
    put_directory(SYSWOW64, buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemWow64DirectoryA(buf: *mut u8, size: u32) -> u32 {
    put_directory(SYSWOW64, buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetSystemDirectoryA(buf: *mut u8, size: u32) -> u32 {
    put_directory(SYSTEM32, buf, size)
}

// ---- WOW64 file system redirection (the 32-bit kernel32's) ----
//
// Per thread, in wow64.dll's file thunks (ARCHITECTURE "Plan: WOW64"): the
// 32-bit ntdll's RtlWow64EnableFsRedirection(Ex) turn it off and on.

#[cfg(target_arch = "x86")]
#[link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")]
unsafe extern "system" {
    fn RtlWow64EnableFsRedirectionEx(disable: usize, old: *mut usize) -> u32;
    fn RtlWow64EnableFsRedirection(enable: u8) -> u32;
}

/// Wow64DisableWow64FsRedirection(*OldValue): turns redirection off for
/// this thread; *OldValue gets what Wow64RevertWow64FsRedirection restores.
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "system" fn Wow64DisableWow64FsRedirection(old: *mut usize) -> Bool {
    let mut previous = 0;
    // SAFETY: our output; ntdll sets this thread's state.
    let status = unsafe { RtlWow64EnableFsRedirectionEx(1, &mut previous) };
    if status != 0 {
        return fail(status, FALSE);
    }
    if !old.is_null() {
        // SAFETY: the caller's output.
        unsafe { *old = previous };
    }
    TRUE
}

/// Wow64RevertWow64FsRedirection(OldValue): back to the state
/// Wow64DisableWow64FsRedirection saved.
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "system" fn Wow64RevertWow64FsRedirection(old: usize) -> Bool {
    let mut previous = 0;
    // SAFETY: our output; ntdll sets this thread's state.
    let status = unsafe { RtlWow64EnableFsRedirectionEx(old, &mut previous) };
    if status != 0 { fail(status, FALSE) } else { TRUE }
}

/// Wow64EnableWow64FsRedirection(Enable): redirection on or off for this
/// thread (a BOOLEAN result).
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "system" fn Wow64EnableWow64FsRedirection(enable: u8) -> u8 {
    // SAFETY: ntdll sets this thread's state.
    let status = unsafe { RtlWow64EnableFsRedirection(enable) };
    if status != 0 { fail(status, 0) } else { 1 }
}

/// Wow64DisableWow64FsRedirection in a 64-bit process: there is no
/// redirector; FALSE with ERROR_INVALID_FUNCTION, as ntdll's
/// RtlWow64EnableFsRedirectionEx answers outside WOW64
/// (STATUS_NOT_IMPLEMENTED; Wine's contract, `office_api_test`'s info
/// line records Windows'). App-V's DLLs import it in both builds.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub extern "system" fn Wow64DisableWow64FsRedirection(_old: *mut usize) -> Bool {
    fail_with(ERROR_INVALID_FUNCTION, FALSE)
}

/// Wow64RevertWow64FsRedirection in a 64-bit process: as Disable.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub extern "system" fn Wow64RevertWow64FsRedirection(_old: usize) -> Bool {
    fail_with(ERROR_INVALID_FUNCTION, FALSE)
}

#[cfg(not(target_arch = "x86"))]
const ERROR_INVALID_FUNCTION: u32 = 1;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn LdrAddDllDirectory(dir: *const UnicodeString, cookie: *mut usize) -> u32;
    safe fn LdrRemoveDllDirectory(cookie: usize) -> u32;
}

/// AddDllDirectory(path): a full path searched by LoadLibraryEx with
/// LOAD_LIBRARY_SEARCH_USER_DIRS or _DEFAULT_DIRS (for the DLL and its
/// dependencies), kept by the loader (LdrAddDllDirectory); a cookie for
/// RemoveDllDirectory. ERROR_INVALID_PARAMETER for anything but a full
/// path.
#[unsafe(no_mangle)]
pub extern "system" fn AddDllDirectory(path: *const u16) -> *mut c_void {
    if path.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, core::ptr::null_mut());
    }
    let p = wide_slice(path);
    let us = UnicodeString {
        length: (p.len() * 2) as u16,
        maximum_length: (p.len() * 2) as u16,
        buffer: p.as_ptr(),
    };
    let mut cookie = 0usize;
    // SAFETY: a valid UNICODE_STRING and cookie.
    match unsafe { LdrAddDllDirectory(&us, &mut cookie) } {
        0 => cookie as *mut c_void,
        status => fail(status, core::ptr::null_mut()),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn RemoveDllDirectory(cookie: *mut c_void) -> Bool {
    match LdrRemoveDllDirectory(cookie as usize) {
        0 => TRUE,
        status => fail(status, FALSE),
    }
}
