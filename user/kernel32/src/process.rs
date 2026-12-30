//! CreateProcessW/A on gala's process creation service (GalaCreateProcess,
//! docs/ARCHITECTURE.md "Processes started by programs"), and
//! GetModuleFileNameW.

use super::sync::ansi_to_wide;
use super::*;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaCreateProcess(parameters: *mut u8) -> u32;
}

const CREATE_SUSPENDED: u32 = 0x4;
const DETACHED_PROCESS: u32 = 0x8;
const CREATE_NEW_CONSOLE: u32 = 0x10;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x400;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// CREATE_DEFAULT_ERROR_MODE: the child starts with the default error
/// mode instead of the caller's (gala's processes always do: the error
/// mode is not inherited yet). NSIS uninstallers pass it.
const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
/// NORMAL_PRIORITY_CLASS: the class a new process gets anyway (ODT's
/// setup.exe passes it when it starts its copy).
const NORMAL_PRIORITY_CLASS: u32 = 0x20;
/// Flags that change nothing on gala (one console, no windows).
const IGNORED_FLAGS: u32 = DETACHED_PROCESS
    | CREATE_NEW_CONSOLE
    | CREATE_NEW_PROCESS_GROUP
    | CREATE_NO_WINDOW
    | CREATE_DEFAULT_ERROR_MODE
    | NORMAL_PRIORITY_CLASS;
const STARTF_USESTDHANDLES: u32 = 0x100;

/// STARTUPINFOW (and STARTUPINFOA, the same layout) followed by
/// STARTUPINFOEXW's lpAttributeList.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct StartupInfoEx {
    pub cb: u32,
    reserved: usize,
    desktop: usize,
    title: usize,
    position_and_size: [u32; 7],
    pub flags: u32,
    show_window: u16,
    reserved2_len: u16,
    reserved2: usize,
    /// hStdInput, hStdOutput, hStdError.
    pub std: [usize; 3],
    pub attribute_list: usize,
}

/// sizeof(STARTUPINFOW): 104 on x64, 68 on x86.
const STARTUPINFO_SIZE: usize = core::mem::offset_of!(StartupInfoEx, attribute_list);

/// The most handles a 32-bit caller's PROC_THREAD_ATTRIBUTE_HANDLE_LIST
/// or _JOB_LIST may name (widened for GalaCreateProcess on the stack).
const MAX_HANDLE_LIST: usize = 64;

/// A start-up attribute's array of handles for GalaCreateProcess's block,
/// which holds 64-bit ones: its address and count. A 32-bit caller's are
/// sign-extended into `wide`; None: more than there is room for.
fn handle_array(
    (handles, size): (usize, usize),
    wide: &mut [u64; MAX_HANDLE_LIST],
) -> Option<(u64, u32)> {
    let count = size / size_of::<usize>();
    if size_of::<usize>() == 8 {
        return Some((handles as u64, count as u32));
    }
    if count > MAX_HANDLE_LIST {
        unsupported(b"kernel32.dll!CreateProcess(handle list)", count as u64);
        return None;
    }
    // SAFETY: the attribute's array of `count` handles.
    let list = unsafe { core::slice::from_raw_parts(handles as *const usize, count) };
    for (w, &h) in wide.iter_mut().zip(list) {
        *w = h as isize as u64;
    }
    Some((wide.as_ptr() as u64, count as u32))
}

/// STARTUPINFO.dwFlags.
///
/// # Safety
/// `startup` is the caller's STARTUPINFO.
unsafe fn startup_flags(startup: *const u8) -> u32 {
    // SAFETY: as the caller promises.
    unsafe { (*startup.cast::<StartupInfoEx>()).flags }
}
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x2_0002;
const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x2_0007;
/// An array of jobs, which the child joins one after the other.
const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x2_000d;
/// An HPCON (CreatePseudoConsole): the child is attached to it.
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x2_0016;
/// GROUP_AFFINITY (16 bytes), for threads.
const PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY: usize = 0x3_0003;
/// PROCESSOR_NUMBER (4 bytes), for threads.
const PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR: usize = 0x3_0005;
/// Attributes a list holds at most (enough for every documented one).
const MAX_ATTRIBUTES: u32 = 16;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_FILE_NOT_FOUND: u32 = 2;

/// `token` as a program name: `.exe` appended if its file name has no
/// extension.
fn program_name(token: &[u16], out: &mut PathBuf) -> Result<(), u32> {
    out.push(token)?;
    let name_start = token.iter().rposition(|&c| is_sep(c)).map_or(0, |i| i + 1);
    if !token[name_start..].contains(&u16::from(b'.')) {
        out.push(&[u16::from(b'.'), u16::from(b'e'), u16::from(b'x'), u16::from(b'e')])?;
    }
    Ok(())
}

fn is_blank(c: u16) -> bool {
    c == u16::from(b' ') || c == u16::from(b'\t')
}

/// Where a program name is: as given when it names a directory (or a
/// drive), else searched for.
fn locate(name: PathBuf) -> Result<PathBuf, u32> {
    if name.as_slice().iter().any(|&c| is_sep(c) || c == u16::from(b':')) {
        Ok(name)
    } else {
        search(&name)
    }
}

/// The program CreateProcess starts: the application name, or without
/// one the command line's first token. A quoted token is the name; an
/// unquoted one may contain spaces, and the documented candidates are
/// tried in order -- the line up to each blank, then all of it (for
/// `c:\program files\sub dir\program name`: c:\program.exe, c:\program
/// files\sub.exe, c:\program files\sub dir\program.exe, then c:\program
/// files\sub dir\program name.exe) -- each with `.exe` appended if it
/// has no extension, the first that is a file winning. When none is, the
/// first candidate stands, failing as it always did. `quote` is set to
/// the end of the line's part that named the program when a candidate
/// after the first won (0 otherwise): Windows hands the child that part
/// quoted (measured: `c:\a b\prog name arg` reaches the child as
/// `"c:\a b\prog name" arg`).
fn find_program(
    application: *const u16,
    command_line: *const u16,
    quote: &mut usize,
) -> Result<PathBuf, u32> {
    *quote = 0;
    let mut name = PathBuf::new();
    if !application.is_null() {
        name.push(wide_slice(application))?;
        return locate(name);
    }
    if command_line.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let line = wide_slice(command_line);
    if line.first() == Some(&u16::from(b'"')) {
        let end =
            line[1..].iter().position(|&c| c == u16::from(b'"')).map_or(line.len(), |i| i + 1);
        program_name(&line[1..end], &mut name)?;
        return locate(name);
    }
    let first_end = line.iter().position(|&c| is_blank(c)).unwrap_or(line.len());
    // Each candidate ends at a blank that follows a non-blank (or at the
    // line's end).
    let ends = (first_end..=line.len())
        .filter(|&i| (i == line.len() || is_blank(line[i])) && i > 0 && !is_blank(line[i - 1]));
    for end in ends {
        let mut candidate = PathBuf::new();
        program_name(&line[..end], &mut candidate)?;
        if end == first_end {
            // The first candidate: what the token alone gives, kept for
            // the error when no candidate is a file.
            match locate(candidate) {
                Ok(p) if is_file(&p) || end == line.len() => return Ok(p),
                Ok(p) => name = p,
                Err(e) if end == line.len() => return Err(e),
                Err(_) => {}
            }
            continue;
        }
        if let Ok(p) = locate(candidate)
            && is_file(&p)
        {
            *quote = end;
            return Ok(p);
        }
    }
    if name.as_slice().is_empty() {
        // The first candidate had no directory and was not found.
        program_name(&line[..first_end], &mut name)?;
        return search(&name);
    }
    Ok(name)
}

/// `line` with its first `end` units in quotes, NUL-terminated, in
/// pages of its own (VirtualFree's): None without the memory.
fn quote_program(line: &[u16], end: usize) -> Option<*mut u16> {
    let units = line.len() + 3;
    let w = VirtualAlloc(core::ptr::null_mut(), units * 2, 0x3000, 4).cast::<u16>();
    if w.is_null() {
        return None;
    }
    let quote = u16::from(b'"');
    // SAFETY: `units` zeroed units of ours: a quote, the program's part,
    // a quote, the rest and the NUL.
    unsafe {
        let out = core::slice::from_raw_parts_mut(w, units);
        out[0] = quote;
        out[1..=end].copy_from_slice(&line[..end]);
        out[end + 1] = quote;
        out[end + 2..units - 1].copy_from_slice(&line[end..]);
    }
    Some(w)
}

/// Whether `path` names an existing file (not a directory).
fn is_file(path: &PathBuf) -> bool {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    let mut z = PathBuf::new();
    if z.push(path.as_slice()).is_err() || z.push(&[0]).is_err() {
        return false;
    }
    let attributes = GetFileAttributesW(z.chars.as_ptr());
    attributes != u32::MAX && attributes & FILE_ATTRIBUTE_DIRECTORY == 0
}

/// Whether a file exists at `path` (NUL-terminated).
fn exists(path: &PathBuf) -> bool {
    let mut z = PathBuf::new();
    if z.push(path.as_slice()).is_err() || z.push(&[0]).is_err() {
        return false;
    }
    GetFileAttributesW(z.chars.as_ptr()) != u32::MAX
}

/// Where Windows looks for a program named without a directory: the
/// directory of the executable, the current directory, System32, Windows,
/// then the directories of the PATH variable in order (CreateProcess's
/// documented search; `gala install`'s Links directory is found so).
fn search(name: &PathBuf) -> Result<PathBuf, u32> {
    let mut exe = [0u16; MAX_PATH_CHARS];
    let n =
        GetModuleFileNameW(core::ptr::null_mut(), exe.as_mut_ptr(), MAX_PATH_CHARS as u32) as usize;
    let exe_dir = exe[..n].iter().rposition(|&c| is_sep(c)).map_or(0, |i| i + 1);
    let mut cwd = [0u16; MAX_PATH_CHARS];
    let c = GetCurrentDirectoryW(MAX_PATH_CHARS as u32, cwd.as_mut_ptr()) as usize;
    let system32: [u16; 20] = wide20("C:\\Windows\\System32\\");
    let windows: [u16; 20] = wide20("C:\\Windows\\");
    let dirs: [&[u16]; 4] =
        [&exe[..exe_dir], &cwd[..c.min(MAX_PATH_CHARS)], &system32[..20], &windows[..11]];
    for dir in dirs {
        let mut candidate = PathBuf::new();
        candidate.push(dir)?;
        if !dir.last().is_some_and(|&ch| is_sep(ch)) {
            candidate.push(&[BACKSLASH])?;
        }
        candidate.push(name.as_slice())?;
        if exists(&candidate) {
            return Ok(candidate);
        }
    }
    let mut path = [0u16; 4096];
    let n = GetEnvironmentVariableW(wide20("PATH").as_ptr(), path.as_mut_ptr(), 4096) as usize;
    if n == 0 || n >= path.len() {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    for dir in path[..n].split(|&c| c == u16::from(b';')) {
        // Quotes around an entry are allowed (as cmd.exe writes them).
        let dir: &[u16] = match dir {
            [q, inner @ .., e] if *q == u16::from(b'"') && *e == u16::from(b'"') => inner,
            _ => dir,
        };
        if dir.is_empty() {
            continue;
        }
        let mut candidate = PathBuf::new();
        if candidate.push(dir).is_err()
            || (!dir.last().is_some_and(|&ch| is_sep(ch)) && candidate.push(&[BACKSLASH]).is_err())
            || candidate.push(name.as_slice()).is_err()
        {
            continue;
        }
        if exists(&candidate) {
            return Ok(candidate);
        }
    }
    Err(ERROR_FILE_NOT_FOUND)
}

/// Up to 20 ASCII characters as UTF-16 (zero-padded).
fn wide20(s: &str) -> [u16; 20] {
    let mut out = [0u16; 20];
    for (o, b) in out.iter_mut().zip(s.bytes()) {
        *o = u16::from(b);
    }
    out
}

/// The length in characters of an environment block, through its final
/// empty string.
fn block_len(block: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: an environment block ends with two NULs.
    unsafe {
        loop {
            if *block.add(n) == 0 && (n == 0 || *block.add(n - 1) == 0) {
                return n + 1;
            }
            n += 1;
        }
    }
}

/// An ANSI (UTF-8 here) environment block as UTF-16, in memory that
/// FreeEnvironmentStringsW frees; None if out of memory.
fn ansi_block_to_wide(block: *const u8) -> Option<*mut u16> {
    let mut n = 0;
    // SAFETY: an environment block ends with two NULs (or is one NUL
    // pair when empty).
    unsafe {
        while !(*block.add(n) == 0 && (n == 0 || *block.add(n - 1) == 0)) {
            n += 1;
        }
    }
    let n = n + 1; // bytes, with the final NUL
    // UTF-8 never needs more UTF-16 units than bytes, plus one NUL pair
    // for an empty block.
    let units = n + 1;
    let w = VirtualAlloc(core::ptr::null_mut(), units * 2, 0x3000, 4).cast::<u16>();
    if w.is_null() {
        return None;
    }
    let got = super::text::MultiByteToWideChar(65001, 0, block, n as i32, w, units as i32);
    if got <= 0 {
        FreeEnvironmentStringsW(w);
        return None;
    }
    // SAFETY: inside the zeroed allocation of `units` units: an empty
    // block ("\0") gets its second NUL.
    unsafe { *w.add(got as usize) = 0 };
    Some(w)
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateProcessW(
    application: *const u16,
    command_line: *mut u16,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: Bool,
    flags: u32,
    environment: *mut c_void,
    directory: *const u16,
    startup: *const u8,
    info: *mut usize,
) -> Bool {
    create_process(
        0,
        application,
        command_line,
        process_attributes,
        thread_attributes,
        inherit,
        flags,
        environment,
        directory,
        startup,
        info,
    )
}

/// CreateProcessAsUserW (kernel32 exports it, as Windows' does;
/// advapi32's forwards here): CreateProcessW with `token` as the new
/// process's primary token. The kernel checks it (a primary token the
/// caller may assign: ERROR_BAD_TOKEN_TYPE, ERROR_PRIVILEGE_NOT_HELD).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn CreateProcessAsUserW(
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
    info: *mut usize,
) -> Bool {
    if token.is_null() {
        return fail_with(ERROR_INVALID_HANDLE, FALSE);
    }
    // SeAssignPrimaryTokenPrivilege enabled for the call (a service holds
    // it disabled), then restored.
    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    unsafe extern "system" {
        fn NtOpenProcessToken(process: isize, access: u32, token: *mut usize) -> u32;
        fn NtAdjustPrivilegesToken(
            token: usize,
            disable_all: u8,
            new: *const u32,
            length: u32,
            previous: *mut u32,
            ret: *mut u32,
        ) -> u32;
    }
    let mut own = 0usize;
    let mut previous = [0u32; 4];
    let mut ret = 0;
    // SAFETY: plain calls with our buffers (TOKEN_ADJUST_PRIVILEGES |
    // TOKEN_QUERY; SeAssignPrimaryTokenPrivilege is LUID 3).
    let adjusted = unsafe {
        NtOpenProcessToken(-1, 0x28, &mut own) == 0
            && NtAdjustPrivilegesToken(
                own,
                0,
                [1, 3, 0, 2].as_ptr(),
                16,
                previous.as_mut_ptr(),
                &mut ret,
            ) == 0
    };
    let r = create_process(
        token as usize,
        application,
        command_line,
        process_attributes,
        thread_attributes,
        inherit,
        flags,
        environment,
        directory,
        startup,
        info,
    );
    if own != 0 {
        // SAFETY: our token handle; the previous state (empty when the
        // privilege was already enabled).
        unsafe {
            if adjusted && previous[0] != 0 {
                NtAdjustPrivilegesToken(
                    own,
                    0,
                    previous.as_ptr(),
                    0,
                    core::ptr::null_mut(),
                    &mut ret,
                );
            }
            NtClose(own as Handle);
        }
    }
    r
}

const ERROR_ELEVATION_REQUIRED: u32 = 740;

/// A program whose manifest asks for run `level` cannot start with
/// `token` (0: the caller's) without an elevation: requireAdministrator
/// (3) with a token that is not elevated, highestAvailable (2) with an
/// administrator's filtered token (TokenElevationTypeLimited; a standard
/// user's highest is the token it has). A token that cannot be queried
/// is not refused: the kernel checks it as it would any other.
fn needs_elevation(token: usize, level: u32) -> bool {
    const TOKEN_QUERY: u32 = 8;
    const TOKEN_ELEVATION_TYPE: u32 = 18;
    const TOKEN_ELEVATION: u32 = 20;
    const LIMITED: u32 = 3;
    #[cfg_attr(
        target_arch = "x86",
        link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
    )]
    #[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
    unsafe extern "system" {
        fn NtOpenProcessToken(process: isize, access: u32, token: *mut usize) -> u32;
        fn NtQueryInformationToken(
            token: usize,
            class: u32,
            info: *mut u32,
            length: u32,
            returned: *mut u32,
        ) -> u32;
    }
    if level < 2 {
        return false;
    }
    let mut own = 0usize;
    let queried = if token != 0 {
        token
    } else {
        // SAFETY: our handle slot; GetCurrentProcess's pseudo handle.
        if unsafe { NtOpenProcessToken(-1, TOKEN_QUERY, &mut own) } != STATUS_SUCCESS {
            return false;
        }
        own
    };
    let (mut elevated, mut kind, mut n) = (0u32, 0u32, 0u32);
    // SAFETY: a token handle; 4-byte results of ours.
    let ok = unsafe {
        NtQueryInformationToken(queried, TOKEN_ELEVATION, &mut elevated, 4, &mut n)
            == STATUS_SUCCESS
            && NtQueryInformationToken(queried, TOKEN_ELEVATION_TYPE, &mut kind, 4, &mut n)
                == STATUS_SUCCESS
    };
    if own != 0 {
        // SAFETY: our token handle.
        unsafe { NtClose(own as Handle) };
    }
    ok && if level >= 3 { elevated == 0 } else { kind == LIMITED }
}

/// CreateProcessW and CreateProcessAsUserW (`token` 0: the caller's).
#[allow(clippy::too_many_arguments)]
fn create_process(
    token: usize,
    application: *const u16,
    command_line: *mut u16,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: Bool,
    flags: u32,
    environment: *mut c_void,
    directory: *const u16,
    startup: *const u8,
    info: *mut usize,
) -> Bool {
    if !process_attributes.is_null() || !thread_attributes.is_null() {
        unsupported(b"kernel32.dll!CreateProcessW(security attributes)", 0);
    }
    let unknown = flags
        & !(CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | EXTENDED_STARTUPINFO_PRESENT
            | CREATE_BREAKAWAY_FROM_JOB
            | IGNORED_FLAGS);
    if unknown != 0 {
        unsupported(b"kernel32.dll!CreateProcessW(flags)", unknown.into());
    }
    // The image: as given (with a directory), or searched for.
    let mut quote = 0;
    let program = match find_program(application, command_line, &mut quote) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    let mut program_z = PathBuf::new();
    if program_z.push(program.as_slice()).is_err() || program_z.push(&[0]).is_err() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let image = match nt_path(program_z.chars.as_ptr()) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    // The run level its manifest asks for, against the token it would
    // run with: CreateProcess cannot elevate (ShellExecute can, through
    // UAC's prompt), so a program that needs more is not started. Nor is
    // one whose activation context cannot be made.
    let level = match super::actctx::requested_run_level(program_z.as_slice()) {
        Ok(level) => level,
        Err(e) => {
            super::record_named(
                b"kernel32.dll!CreateProcessW: manifest refused ",
                program_z.chars.as_ptr(),
                5,
                e.into(),
            );
            return fail_with(e, FALSE);
        }
    };
    if needs_elevation(token, level) {
        super::record_named(
            b"kernel32.dll!CreateProcessW: elevation required ",
            program_z.chars.as_ptr(),
            5,
            level.into(),
        );
        return fail_with(ERROR_ELEVATION_REQUIRED, FALSE);
    }
    // The command line (the application name if there is none).
    let given: &[u16] =
        if command_line.is_null() { wide_slice(application) } else { wide_slice(command_line) };
    // The current directory, with a trailing backslash.
    let mut cwd = PathBuf::new();
    let pushed = if directory.is_null() {
        let mut buf = [0u16; MAX_PATH_CHARS];
        let n = GetCurrentDirectoryW(MAX_PATH_CHARS as u32, buf.as_mut_ptr()) as usize;
        cwd.push(&buf[..n.min(MAX_PATH_CHARS)])
    } else {
        full_path(wide_slice(directory)).and_then(|p| cwd.push(p.as_slice()))
    };
    if let Err(e) = pushed {
        return fail_with(e, FALSE);
    }
    if !cwd.as_slice().last().is_some_and(|&c| is_sep(c)) && cwd.push(&[BACKSLASH]).is_err() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // The environment: the given UTF-16 block, or ours.
    let (env, own_env) = if environment.is_null() {
        (GetEnvironmentStringsW(), true)
    } else if flags & CREATE_UNICODE_ENVIRONMENT != 0 {
        (environment.cast::<u16>(), false)
    } else {
        match ansi_block_to_wide(environment.cast::<u8>()) {
            Some(w) => (w, true),
            None => return fail_with(ERROR_NOT_ENOUGH_MEMORY, FALSE),
        }
    };
    // Standard handles: from STARTUPINFO if it says so, else ours.
    // SAFETY: the caller's STARTUPINFOW.
    let std = unsafe {
        if !startup.is_null() && startup_flags(startup) & STARTF_USESTDHANDLES != 0 {
            (*startup.cast::<StartupInfoEx>()).std
        } else {
            [
                GetStdHandle(-10i32 as u32) as usize,
                GetStdHandle(-11i32 as u32) as usize,
                GetStdHandle(-12i32 as u32) as usize,
            ]
        }
    };
    // STARTUPINFOEXW: lpAttributeList after the STARTUPINFOW.
    let list = if flags & EXTENDED_STARTUPINFO_PRESENT != 0 && !startup.is_null() {
        // SAFETY: the caller's STARTUPINFOEXW.
        unsafe { (*startup.cast::<StartupInfoEx>()).attribute_list as *const AttributeList }
    } else {
        core::ptr::null()
    };
    // The handles and the jobs it names.
    let (mut wide, mut wide_jobs) = ([0u64; MAX_HANDLE_LIST], [0u64; MAX_HANDLE_LIST]);
    let mut handle_list = None;
    let mut job_list = None;
    for (which, wide, out) in [
        (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &mut wide, &mut handle_list),
        (PROC_THREAD_ATTRIBUTE_JOB_LIST, &mut wide_jobs, &mut job_list),
    ] {
        let Some(given) = attribute(list, which) else { continue };
        *out = handle_array(given, wide);
        if out.is_none() {
            if own_env {
                FreeEnvironmentStringsW(env);
            }
            return fail_with(ERROR_NOT_SUPPORTED, FALSE);
        }
    }
    // The pseudo console's session (the HPCON's first field).
    let pseudo_console = attribute(list, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE)
        // SAFETY: an HPCON from CreatePseudoConsole (a PseudoConsole).
        .map(|(value, _)| unsafe { *(value as *const u32) });
    // SAFETY: the caller's STARTUPINFOW.
    let own_std =
        !startup.is_null() && unsafe { startup_flags(startup) } & STARTF_USESTDHANDLES != 0;
    // A program found past the first blank of an unquoted line: the
    // child's line has that part quoted, as on Windows.
    let quoted = if quote > 0 {
        match quote_program(given, quote) {
            Some(q) => q,
            None => {
                if own_env {
                    FreeEnvironmentStringsW(env);
                }
                return fail_with(ERROR_NOT_ENOUGH_MEMORY, FALSE);
            }
        }
    } else {
        core::ptr::null_mut()
    };
    let line: &[u16] = if quoted.is_null() {
        given
    } else {
        // SAFETY: quote_program wrote given.len() + 2 units and a NUL.
        unsafe { core::slice::from_raw_parts(quoted, given.len() + 2) }
    };
    let mut p = [0u8; 216];
    let mut put = |at: usize, v: u64| p[at..at + 8].copy_from_slice(&v.to_le_bytes());
    put(0, image.chars.as_ptr() as u64);
    put(16, line.as_ptr() as u64);
    put(32, cwd.chars.as_ptr() as u64);
    put(48, env as u64);
    // Handles sign-extended (a 32-bit caller's INVALID_HANDLE_VALUE).
    put(64, std[0] as isize as u64);
    put(72, std[1] as isize as u64);
    put(80, std[2] as isize as u64);
    let lens = [(8, image.len), (24, line.len()), (40, cwd.len), (56, block_len(env))];
    for (at, len) in lens {
        p[at..at + 4].copy_from_slice(&(len as u32).to_le_bytes());
    }
    let mut bits = 0u32;
    if inherit != 0 {
        bits |= 1;
    }
    if flags & CREATE_SUSPENDED != 0 {
        bits |= 2;
    }
    // STARTUPINFO cbReserved2 / lpReserved2: the C runtime's inherited
    // descriptors, for the child's RuntimeData.
    // SAFETY: the caller's STARTUPINFO.
    let (reserved_len, reserved) = if startup.is_null() {
        (0, 0)
    } else {
        let s = unsafe { &*startup.cast::<StartupInfoEx>() };
        (s.reserved2_len, s.reserved2 as u64)
    };
    if reserved_len != 0 && reserved != 0 {
        bits |= 8;
        p[136..144].copy_from_slice(&reserved.to_le_bytes());
        p[144..148].copy_from_slice(&u32::from(reserved_len).to_le_bytes());
    }
    // Flag 4: only these handles are inherited; flag 1024: jobs the child
    // joins.
    for (list, bit, at) in [(handle_list, 4, 120), (job_list, 1024, 200)] {
        if let Some((handles, count)) = list {
            bits |= bit;
            p[at..at + 8].copy_from_slice(&handles.to_le_bytes());
            p[at + 8..at + 12].copy_from_slice(&count.to_le_bytes());
        }
    }
    // Flag 2048: outside of the caller's jobs, if they let it.
    if flags & CREATE_BREAKAWAY_FROM_JOB != 0 {
        bits |= 2048;
    }
    if token != 0 {
        bits |= 16;
        p[152..160].copy_from_slice(&(token as isize as u64).to_le_bytes());
    }
    // Flag 32: attached to a pseudo console; 64: with its own standard
    // handles (the documented default without STARTF_USESTDHANDLES).
    if let Some(session) = pseudo_console {
        bits |= 32;
        if !own_std {
            bits |= 64;
        }
        p[160..164].copy_from_slice(&session.to_le_bytes());
    } else if flags & DETACHED_PROCESS != 0 {
        // Flag 128: no console at all.
        bits |= 128;
    }
    // Flag 256: STARTUPINFO.lpDesktop, the window station and desktop the
    // child connects to (else it inherits the caller's).
    // SAFETY: the caller's STARTUPINFOW.
    let desktop = if startup.is_null() {
        core::ptr::null()
    } else {
        unsafe { (*startup.cast::<StartupInfoEx>()).desktop as *const u16 }
    };
    if !desktop.is_null() {
        bits |= 256;
        let name = wide_slice(desktop);
        p[168..176].copy_from_slice(&(name.as_ptr() as u64).to_le_bytes());
        p[176..180].copy_from_slice(&(name.len() as u32).to_le_bytes());
    }
    // Flag 512: SetDllDirectory's directory, which the child's loader
    // searches too, from its first import on.
    let mut own = [0u16; 261];
    let own_len = GetDllDirectoryW(own.len() as u32, own.as_mut_ptr());
    if own_len != 0 {
        bits |= 512;
        p[184..192].copy_from_slice(&(own.as_ptr() as u64).to_le_bytes());
        p[192..196].copy_from_slice(&own_len.to_le_bytes());
    }
    p[12..16].copy_from_slice(&bits.to_le_bytes());
    // SAFETY: the 216-byte parameter block; its pointers live through
    // the call.
    let status = unsafe { GalaCreateProcess(p.as_mut_ptr()) };
    if own_env {
        FreeEnvironmentStringsW(env);
    }
    if !quoted.is_null() {
        VirtualFree(quoted.cast(), 0, 0x8000);
    }
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    // PROCESS_INFORMATION {hProcess, hThread, dwProcessId, dwThreadId}.
    let read = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().unwrap_or([0; 8]));
    if !info.is_null() {
        // SAFETY: the caller's PROCESS_INFORMATION.
        unsafe {
            *info = read(88) as usize;
            *info.add(1) = read(96) as usize;
            let ids = info.add(2).cast::<u32>();
            *ids = read(104) as u32;
            *ids.add(1) = read(112) as u32;
        }
    }
    TRUE
}

/// CreateProcessA: the strings converted to UTF-16 (STARTUPINFOA has the
/// same layout where it matters: dwFlags and the handles).
#[unsafe(no_mangle)]
pub extern "system" fn CreateProcessA(
    application: *const u8,
    command_line: *mut u8,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: Bool,
    flags: u32,
    environment: *mut c_void,
    directory: *const u8,
    startup: *const u8,
    info: *mut usize,
) -> Bool {
    create_process_a(
        None,
        application,
        command_line,
        process_attributes,
        thread_attributes,
        inherit,
        flags,
        environment,
        directory,
        startup,
        info,
    )
}

/// CreateProcessAsUserA: CreateProcessAsUserW with the strings converted.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn CreateProcessAsUserA(
    token: Handle,
    application: *const u8,
    command_line: *mut u8,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: Bool,
    flags: u32,
    environment: *mut c_void,
    directory: *const u8,
    startup: *const u8,
    info: *mut usize,
) -> Bool {
    create_process_a(
        Some(token),
        application,
        command_line,
        process_attributes,
        thread_attributes,
        inherit,
        flags,
        environment,
        directory,
        startup,
        info,
    )
}

/// The ANSI process creation functions: the strings as UTF-16, then
/// CreateProcessW or (with a token) CreateProcessAsUserW. STARTUPINFOA has
/// STARTUPINFOW's layout where it matters (dwFlags and the handles).
#[allow(clippy::too_many_arguments)]
fn create_process_a(
    token: Option<Handle>,
    application: *const u8,
    command_line: *mut u8,
    process_attributes: *mut c_void,
    thread_attributes: *mut c_void,
    inherit: Bool,
    flags: u32,
    environment: *mut c_void,
    directory: *const u8,
    startup: *const u8,
    info: *mut usize,
) -> Bool {
    let (mut app, mut line, mut dir) = ([0u16; 512], [0u16; 2048], [0u16; 512]);
    let convert = |s: *const u8, buf: &mut [u16]| -> Result<*const u16, u32> {
        if s.is_null() {
            return Ok(core::ptr::null());
        }
        ansi_to_wide(s, buf).ok_or(ERROR_INVALID_PARAMETER)?;
        Ok(buf.as_ptr())
    };
    let app_w = match convert(application, &mut app) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    let line_w = match convert(command_line, &mut line) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    let dir_w = match convert(directory, &mut dir) {
        Ok(p) => p,
        Err(e) => return fail_with(e, FALSE),
    };
    // STARTUPINFOA's lpDesktop as UTF-16, in a copy of the structure
    // (STARTUPINFOEXA's, with its attribute list).
    let mut desktop = [0u16; 260];
    // SAFETY: an all-zero STARTUPINFOEX is a valid bit pattern.
    let mut startup_w: StartupInfoEx = unsafe { core::mem::zeroed() };
    let startup = if startup.is_null() {
        startup
    } else {
        let size = if flags & EXTENDED_STARTUPINFO_PRESENT != 0 {
            size_of::<StartupInfoEx>()
        } else {
            STARTUPINFO_SIZE
        };
        // SAFETY: the caller's STARTUPINFO(EX)A of `size` bytes; our copy.
        unsafe {
            core::ptr::copy_nonoverlapping(startup, (&raw mut startup_w).cast::<u8>(), size);
        }
        let name = startup_w.desktop as *const u8;
        match convert(name, &mut desktop) {
            Ok(p) => startup_w.desktop = p as usize,
            Err(e) => return fail_with(e, FALSE),
        }
        (&raw const startup_w).cast::<u8>()
    };
    match token {
        Some(token) => CreateProcessAsUserW(
            token,
            app_w,
            line_w.cast_mut(),
            process_attributes,
            thread_attributes,
            inherit,
            flags,
            environment,
            dir_w,
            startup,
            info,
        ),
        None => CreateProcessW(
            app_w,
            line_w.cast_mut(),
            process_attributes,
            thread_attributes,
            inherit,
            flags,
            environment,
            dir_w,
            startup,
            info,
        ),
    }
}

/// GetModuleFileNameW: the executable's path (other modules: reported).
#[unsafe(no_mangle)]
pub extern "system" fn GetModuleFileNameW(module: Handle, buf: *mut u16, size: u32) -> u32 {
    let (path, len) = match module_path(module) {
        Ok(p) => p,
        Err(e) => return fail_with(e, 0),
    };
    let path = &path[..len];
    if size == 0 {
        return fail_with(122, 0);
    }
    let n = path.len().min(size as usize - 1);
    // SAFETY: the caller's buffer of `size` characters.
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    if n < path.len() {
        // Truncated, as documented: the buffer size and this error.
        return fail_with(122, size);
    }
    n as u32
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn LdrGetDllFullName(module: Handle, name: *mut UnicodeString) -> u32;
    fn LdrSetDllDirectory(dir: *const UnicodeString) -> u32;
    fn LdrGetDllDirectory(dir: *mut UnicodeString) -> u32;
}

/// SetDllDirectoryW: a directory searched for DLLs after the executable's,
/// in place of the current one (empty: just without the current one; null:
/// the default search again).
#[unsafe(no_mangle)]
pub extern "system" fn SetDllDirectoryW(dir: *const u16) -> Bool {
    let mut n = 0;
    if !dir.is_null() {
        // SAFETY: the caller's NUL-terminated string, read up to its NUL.
        while unsafe { *dir.add(n) } != 0 {
            n += 1;
        }
    }
    if n >= 32767 {
        return fail_with(206, 0); // ERROR_FILENAME_EXCED_RANGE
    }
    let us = UnicodeString { length: (2 * n) as u16, maximum_length: (2 * n) as u16, buffer: dir };
    // SAFETY: a UNICODE_STRING over the caller's string.
    match unsafe { LdrSetDllDirectory(&us) } {
        STATUS_SUCCESS => 1,
        _ => fail_with(206, 0),
    }
}

/// GetDllDirectoryW: SetDllDirectoryW's directory (characters copied, no
/// NUL counted; 0 and an empty string if none); a buffer too small gets
/// nothing and the return value is the size needed, NUL included.
#[unsafe(no_mangle)]
pub extern "system" fn GetDllDirectoryW(size: u32, buffer: *mut u16) -> u32 {
    let mut local = [0u16; 261];
    let mut us = UnicodeString {
        length: 0,
        maximum_length: (2 * local.len()) as u16,
        // ntdll writes the directory here.
        buffer: local.as_mut_ptr().cast_const(),
    };
    // SAFETY: a UNICODE_STRING over our buffer.
    if unsafe { LdrGetDllDirectory(&mut us) } != STATUS_SUCCESS {
        return 0;
    }
    let n = usize::from(us.length) / 2;
    if n + 1 > size as usize || buffer.is_null() {
        return (n + 1) as u32;
    }
    // SAFETY: the caller's buffer of `size` characters (n + 1 fit).
    unsafe {
        core::ptr::copy_nonoverlapping(local.as_ptr(), buffer, n);
        buffer.add(n).write(0);
    }
    n as u32
}

/// The file a module was loaded from: the executable's ImagePathName for
/// null or the executable, else the loader's record (LdrGetDllFullName);
/// ERROR_MOD_NOT_FOUND for an unknown handle.
pub(crate) fn module_path(module: Handle) -> Result<([u16; 520], usize), u32> {
    let mut out = [0u16; 520];
    let image = mapping::image_base();
    if module.is_null() || module == image {
        // RTL_USER_PROCESS_PARAMETERS.ImagePathName (a UNICODE_STRING).
        // SAFETY: the PEB's process parameters are always set.
        let path = unsafe {
            let params = process_parameters() + PARAMS_IMAGE_PATH;
            let len = usize::from(*(params as *const u16)) / 2;
            core::slice::from_raw_parts(*((params + US_BUFFER) as *const *const u16), len)
        };
        let n = path.len().min(out.len());
        out[..n].copy_from_slice(&path[..n]);
        return Ok((out, n));
    }
    // ntdll writes the path here.
    let mut us = UnicodeString {
        length: 0,
        maximum_length: (2 * out.len()) as u16,
        buffer: out.as_mut_ptr().cast_const(),
    };
    // SAFETY: a UNICODE_STRING over our buffer.
    let status = unsafe { LdrGetDllFullName(module, &mut us) };
    if status != STATUS_SUCCESS {
        return Err(126); // ERROR_MOD_NOT_FOUND
    }
    Ok((out, usize::from(us.length) / 2))
}

/// gala's PROC_THREAD_ATTRIBUTE_LIST (opaque to programs, which only get
/// its size): a count and the attributes as (attribute, value, size).
#[repr(C)]
pub struct AttributeList {
    capacity: u32,
    count: u32,
    entries: [(usize, usize, usize); MAX_ATTRIBUTES as usize],
}

/// The (value, size) of `attribute` in `list`, if it is there.
fn attribute(list: *const AttributeList, attribute: usize) -> Option<(usize, usize)> {
    if list.is_null() {
        return None;
    }
    // SAFETY: a list initialised by InitializeProcThreadAttributeList.
    let list = unsafe { &*list };
    list.entries[..list.count.min(list.capacity) as usize]
        .iter()
        .find(|e| e.0 == attribute)
        .map(|e| (e.1, e.2))
}

/// InitializeProcThreadAttributeList(lpAttributeList, dwAttributeCount,
/// dwFlags, *lpSize): with a null list, the size it needs
/// (ERROR_INSUFFICIENT_BUFFER).
#[unsafe(no_mangle)]
pub extern "system" fn InitializeProcThreadAttributeList(
    list: *mut AttributeList,
    count: u32,
    flags: u32,
    size: *mut usize,
) -> Bool {
    if flags != 0 || count > MAX_ATTRIBUTES || size.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let needed = core::mem::size_of::<AttributeList>();
    // SAFETY: the caller's size and list (of *size bytes).
    unsafe {
        if list.is_null() || *size < needed {
            *size = needed;
            return fail_with(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        list.write(AttributeList { capacity: count, count: 0, entries: [(0, 0, 0); 16] });
    }
    TRUE
}

/// UpdateProcThreadAttribute(lpAttributeList, dwFlags, Attribute, lpValue,
/// cbSize, lpPreviousValue, lpReturnSize): the value is kept by pointer,
/// as on Windows (it must live until CreateProcess).
#[unsafe(no_mangle)]
pub extern "system" fn UpdateProcThreadAttribute(
    list: *mut AttributeList,
    flags: u32,
    attribute: usize,
    value: usize,
    size: usize,
    _previous: *mut c_void,
    _return_size: *mut usize,
) -> Bool {
    if list.is_null() || flags != 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    if attribute == PROC_THREAD_ATTRIBUTE_HANDLE_LIST || attribute == PROC_THREAD_ATTRIBUTE_JOB_LIST
    {
        if size == 0 || !size.is_multiple_of(size_of::<Handle>()) {
            return fail_with(24, FALSE); // ERROR_BAD_LENGTH
        }
    } else if attribute == PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE {
        // The value is the HPCON itself.
        if size != size_of::<Handle>() {
            return fail_with(24, FALSE); // ERROR_BAD_LENGTH
        }
        if value == 0 {
            return fail_with(ERROR_INVALID_PARAMETER, FALSE);
        }
    } else if attribute == PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY {
        // A DWORD64, or two (the second word: the newer policies). Kept
        // in the list; the child is not given them (mitigation policies
        // are kept, not enforced, on gala: ROADMAP BR stage 3), recorded.
        if size != 8 && size != 16 {
            return fail_with(24, FALSE); // ERROR_BAD_LENGTH
        }
        unsupported(b"kernel32.dll!UpdateProcThreadAttribute(mitigation policy, not applied)", 0);
    } else if attribute == PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR
        || attribute == PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY
    {
        let want = if attribute == PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR { 4 } else { 16 };
        if size != want {
            return fail_with(24, FALSE); // ERROR_BAD_LENGTH
        }
    } else {
        // Recorded so the ledger shows which attributes programs use.
        unsupported(b"kernel32.dll!UpdateProcThreadAttribute(attribute)", attribute as u64);
        return fail_with(ERROR_NOT_SUPPORTED, FALSE);
    }
    // SAFETY: a list initialised by InitializeProcThreadAttributeList.
    let list = unsafe { &mut *list };
    if list.count >= list.capacity {
        return fail_with(ERROR_INSUFFICIENT_BUFFER, FALSE);
    }
    list.entries[list.count as usize] = (attribute, value, size);
    list.count += 1;
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteProcThreadAttributeList(_list: *mut AttributeList) {}

/// CreateRemoteThreadEx: a thread in this process (as CreateThread), with
/// the attribute list's ideal processor (a hint) and group affinity
/// applied before it runs. Threads in other processes are not supported
/// (recorded).
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn CreateRemoteThreadEx(
    process: Handle,
    security: *mut c_void,
    stack_size: usize,
    start: extern "system" fn(*mut c_void) -> u32,
    param: *mut c_void,
    flags: u32,
    list: *const AttributeList,
    thread_id: *mut u32,
) -> Handle {
    const CREATE_SUSPENDED: u32 = 0x4;
    if !process.is_null()
        && process != super::GetCurrentProcess()
        && GetProcessId(process) != super::GetCurrentProcessId()
    {
        unsupported(b"kernel32.dll!CreateRemoteThreadEx(another process)", 0);
        return fail_with(ERROR_NOT_SUPPORTED, core::ptr::null_mut());
    }
    if !list.is_null() {
        // SAFETY: a list initialised by InitializeProcThreadAttributeList.
        let l = unsafe { &*list };
        let known = [PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY];
        if let Some(&(other, ..)) =
            l.entries[..l.count.min(l.capacity) as usize].iter().find(|e| !known.contains(&e.0))
        {
            unsupported(b"kernel32.dll!CreateRemoteThreadEx(attribute)", other as u64);
            return fail_with(ERROR_NOT_SUPPORTED, core::ptr::null_mut());
        }
    }
    // Suspended until the attributes are applied.
    let thread = super::CreateThread(
        security,
        stack_size,
        start,
        param,
        flags | CREATE_SUSPENDED,
        thread_id,
    );
    if thread.is_null() {
        return thread;
    }
    if let Some((value, _)) = attribute(list, PROC_THREAD_ATTRIBUTE_GROUP_AFFINITY) {
        let affinity = value as *const super::processor::GroupAffinity;
        if super::processor::SetThreadGroupAffinity(thread, affinity, core::ptr::null_mut())
            == FALSE
        {
            // SAFETY: the thread just created (suspended).
            unsafe { super::NtTerminateThread(thread as isize, 0) };
            CloseHandle(thread);
            return core::ptr::null_mut();
        }
    }
    if let Some((value, _)) = attribute(list, PROC_THREAD_ATTRIBUTE_IDEAL_PROCESSOR) {
        let ideal = value as *const super::processor::ProcessorNumber;
        if super::processor::SetThreadIdealProcessorEx(thread, ideal, core::ptr::null_mut())
            == FALSE
        {
            // SAFETY: the thread just created (suspended).
            unsafe { super::NtTerminateThread(thread as isize, 0) };
            CloseHandle(thread);
            return core::ptr::null_mut();
        }
    }
    if flags & CREATE_SUSPENDED == 0 {
        super::ResumeThread(thread);
    }
    thread
}

/// GetProcessTimes(hProcess, *lpCreationTime, *lpExitTime, *lpKernelTime,
/// *lpUserTime): ProcessTimes (KERNEL_USER_TIMES).
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessTimes(
    process: Handle,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> Bool {
    let mut t = [0u64; 4];
    // SAFETY: a 32-byte KERNEL_USER_TIMES buffer.
    let status = unsafe {
        NtQueryInformationProcess(
            process as isize,
            4,
            t.as_mut_ptr().cast(),
            32,
            core::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    for (out, v) in [creation, exit, kernel, user].into_iter().zip(t) {
        if !out.is_null() {
            // SAFETY: the caller's FILETIME (8 bytes, maybe unaligned).
            unsafe { out.write_unaligned(v) };
        }
    }
    TRUE
}

/// GetProcessId: PROCESS_BASIC_INFORMATION.UniqueProcessId.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessId(process: Handle) -> u32 {
    match process_basic(process) {
        Ok(b) => b.pid as u32,
        Err(status) => fail(status, 0),
    }
}

/// ProcessIdToSessionId(pid, *session): the caller's own from its PEB;
/// another process's through OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)
/// and ProcessSessionInformation (an id that is no process:
/// ERROR_INVALID_PARAMETER; a process the caller may not query:
/// ERROR_ACCESS_DENIED).
#[unsafe(no_mangle)]
pub extern "system" fn ProcessIdToSessionId(pid: u32, session: *mut u32) -> Bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_SESSION_INFORMATION: u32 = 24;
    if session.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let id = if pid == super::GetCurrentProcessId() {
        super::sync::session_id()
    } else {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if process.is_null() {
            return FALSE; // OpenProcess set the error
        }
        let mut id = 0u32;
        // SAFETY: a 4-byte buffer; our handle.
        let status = unsafe {
            let status = NtQueryInformationProcess(
                process as isize,
                PROCESS_SESSION_INFORMATION,
                (&raw mut id).cast(),
                4,
                core::ptr::null_mut(),
            );
            NtClose(process);
            status
        };
        if status != STATUS_SUCCESS {
            return fail(status, FALSE);
        }
        id
    };
    // SAFETY: the caller's output.
    unsafe { session.write_unaligned(id) };
    TRUE
}

/// WTSGetActiveConsoleSessionId: the session the console shows
/// (KUSER_SHARED_DATA.ActiveConsoleId at 0x7ffe02d8; 1 under gala).
#[unsafe(no_mangle)]
pub extern "system" fn WTSGetActiveConsoleSessionId() -> u32 {
    // SAFETY: KUSER_SHARED_DATA is mapped read-only in every process.
    unsafe { core::ptr::read_volatile(0x7ffe_02d8 as *const u32) }
}

/// Whether `process` is a 32-bit (WOW64) process: ProcessWow64Information
/// (its PEB32, 0 for a 64-bit process); the status on failure.
pub(crate) fn is_wow64(process: Handle) -> Result<bool, u32> {
    let mut peb32 = 0usize;
    // SAFETY: a ULONG_PTR buffer.
    let status = unsafe {
        NtQueryInformationProcess(
            process as isize,
            26,
            (&raw mut peb32).cast(),
            size_of::<usize>() as u32,
            core::ptr::null_mut(),
        )
    };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    Ok(peb32 != 0)
}

/// IsWow64Process: whether `process` is a 32-bit program running through
/// WOW64 (ARCHITECTURE "Plan: WOW64").
#[unsafe(no_mangle)]
pub extern "system" fn IsWow64Process(process: Handle, wow64: *mut Bool) -> Bool {
    let answer = match is_wow64(process) {
        Ok(w) => w,
        Err(status) => return fail(status, FALSE),
    };
    if !wow64.is_null() {
        // SAFETY: the caller's output pointer.
        unsafe { *wow64 = Bool::from(answer) };
    }
    TRUE
}

/// OpenProcess(access, inherit, id): NtOpenProcess with the id as
/// CLIENT_ID.UniqueProcess; an id that is no process fails with
/// ERROR_INVALID_PARAMETER.
#[unsafe(no_mangle)]
pub extern "system" fn OpenProcess(access: u32, inherit: Bool, id: u32) -> Handle {
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: core::ptr::null(),
        attributes: if inherit != 0 { 2 } else { 0 }, // OBJ_INHERIT
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let client_id = [id as usize, 0];
    let mut h = 0usize;
    // SAFETY: valid output, attributes and CLIENT_ID.
    let status = unsafe { NtOpenProcess(&mut h, access, &attributes, &client_id) };
    if status != STATUS_SUCCESS {
        return fail(status, core::ptr::null_mut());
    }
    h as Handle
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtReadVirtualMemory(
        p: Handle,
        base: usize,
        buf: *mut u8,
        size: usize,
        done: *mut usize,
    ) -> u32;
    fn NtWriteVirtualMemory(
        p: Handle,
        base: usize,
        buf: *const u8,
        size: usize,
        done: *mut usize,
    ) -> u32;
}

/// ReadProcessMemory: copies from another process's memory (the handle
/// needs PROCESS_VM_READ); *read (optional) gets the bytes copied, also
/// when it fails part of the way (ERROR_PARTIAL_COPY).
#[unsafe(no_mangle)]
pub extern "system" fn ReadProcessMemory(
    process: Handle,
    address: *const c_void,
    buffer: *mut c_void,
    size: usize,
    read: *mut usize,
) -> Bool {
    let mut done = 0usize;
    // SAFETY: the caller's buffer of `size` bytes; the kernel checks both.
    let status =
        unsafe { NtReadVirtualMemory(process, address as usize, buffer.cast(), size, &mut done) };
    if !read.is_null() {
        // SAFETY: the caller's output.
        unsafe { *read = done };
    }
    if status != 0 { fail(status, FALSE) } else { TRUE }
}

/// WriteProcessMemory: copies into another process's memory (the handle
/// needs PROCESS_VM_WRITE).
#[unsafe(no_mangle)]
pub extern "system" fn WriteProcessMemory(
    process: Handle,
    address: *mut c_void,
    buffer: *const c_void,
    size: usize,
    written: *mut usize,
) -> Bool {
    let mut done = 0usize;
    // SAFETY: the caller's buffer of `size` bytes; the kernel checks both.
    let status =
        unsafe { NtWriteVirtualMemory(process, address as usize, buffer.cast(), size, &mut done) };
    if !written.is_null() {
        // SAFETY: the caller's output.
        unsafe { *written = done };
    }
    if status != 0 { fail(status, FALSE) } else { TRUE }
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateRemoteThread(
    _process: Handle,
    _attributes: *mut c_void,
    _stack: usize,
    _start: usize,
    _parameter: *mut c_void,
    _flags: u32,
    _id: *mut u32,
) -> Handle {
    unsupported(b"kernel32.dll!CreateRemoteThread", 0);
    fail_with(ERROR_NOT_SUPPORTED, core::ptr::null_mut())
}

/// GetStartupInfoW: from the process parameters: the standard handles
/// (STARTF_USESTDHANDLES) and cbReserved2/lpReserved2 (RuntimeData, the
/// C runtime's inherited descriptors).
#[unsafe(no_mangle)]
pub extern "system" fn GetStartupInfoW(info: *mut u8) {
    let params = process_parameters();
    // SAFETY: our parameters: the standard handles, RuntimeData (a
    // UNICODE_STRING's Length and Buffer).
    let (std, len, data) = unsafe {
        (
            *((params + PARAMS_STANDARD_INPUT) as *const [usize; 3]),
            *((params + PARAMS_RUNTIME_DATA) as *const u16),
            *((params + PARAMS_RUNTIME_DATA + US_BUFFER) as *const usize),
        )
    };
    // SAFETY: an all-zero STARTUPINFO is a valid bit pattern.
    let mut s: StartupInfoEx = unsafe { core::mem::zeroed() };
    s.cb = STARTUPINFO_SIZE as u32;
    s.flags = STARTF_USESTDHANDLES;
    s.std = std;
    if len != 0 && data != 0 {
        s.reserved2_len = len;
        s.reserved2 = data;
    }
    // SAFETY: the caller's STARTUPINFOW (without the EX part).
    unsafe { core::ptr::copy_nonoverlapping((&raw const s).cast::<u8>(), info, STARTUPINFO_SIZE) };
}

/// GetStartupInfoA: the same fields (the string fields stay null).
#[unsafe(no_mangle)]
pub extern "system" fn GetStartupInfoA(info: *mut u8) {
    GetStartupInfoW(info);
}

// ---- Small thread and processor functions ----

/// The process's pointer-encoding secret, chosen at first use.
static POINTER_COOKIE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn pointer_cookie() -> usize {
    use core::sync::atomic::Ordering;
    let c = POINTER_COOKIE.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    let fresh = cycles() as usize | 1;
    match POINTER_COOKIE.compare_exchange(0, fresh, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => fresh,
        Err(other) => other,
    }
}

/// EncodePointer: an opaque form of `p` (XOR with a per-process secret,
/// rotated by it), undone by DecodePointer.
#[unsafe(no_mangle)]
pub extern "system" fn EncodePointer(p: *mut c_void) -> *mut c_void {
    let c = pointer_cookie();
    ((p as usize ^ c).rotate_right(c as u32 % usize::BITS)) as *mut c_void
}

#[unsafe(no_mangle)]
pub extern "system" fn DecodePointer(p: *mut c_void) -> *mut c_void {
    let c = pointer_cookie();
    ((p as usize).rotate_left(c as u32 % usize::BITS) ^ c) as *mut c_void
}

#[unsafe(no_mangle)]
pub extern "system" fn EncodeSystemPointer(p: *mut c_void) -> *mut c_void {
    EncodePointer(p)
}

#[unsafe(no_mangle)]
pub extern "system" fn DecodeSystemPointer(p: *mut c_void) -> *mut c_void {
    DecodePointer(p)
}

/// IsDebuggerPresent: PEB.BeingDebugged.
#[unsafe(no_mangle)]
pub extern "system" fn IsDebuggerPresent() -> Bool {
    // SAFETY: the PEB's BeingDebugged byte.
    unsafe { Bool::from(*((peb() + PEB_BEING_DEBUGGED) as *const u8)) }
}

/// DebugBreak: a breakpoint exception (int3; ARM64: `brk #0xf000`, what
/// Microsoft documents __debugbreak to emit there).
#[unsafe(no_mangle)]
pub extern "system" fn DebugBreak() {
    // SAFETY: raises STATUS_BREAKPOINT in this thread.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    unsafe {
        core::arch::asm!("int3")
    };
    // SAFETY: as above.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("brk #0xf000")
    };
}

/// IsProcessorFeaturePresent: KUSER_SHARED_DATA.ProcessorFeatures, the
/// machine's. x86 code on a machine that is not x86 (an x64 process on
/// ARM64, its code translated) runs on the emulated processor instead,
/// whose instruction-set features are its CPUID's: those are answered
/// from CPUID (`emulated_feature`), the rest (NX, ...) from KUSER.
#[unsafe(no_mangle)]
pub extern "system" fn IsProcessorFeaturePresent(feature: u32) -> Bool {
    if feature >= 64 {
        return FALSE;
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(present) = emulated_feature(feature) {
        return Bool::from(present);
    }
    // SAFETY: KUSER_SHARED_DATA is mapped read-only at 0x7ffe0000;
    // ProcessorFeatures[64] is at +0x274.
    Bool::from(unsafe { *((0x7ffe_0274 + feature as usize) as *const u8) })
}

/// An x86 instruction-set feature (PF_* of winnt.h) as the processor this
/// code runs on has it, when that is an emulated one (KUSER's native
/// machine, ImageNumberLow at +0x2c, is neither AMD64 nor I386): CPUID
/// leaf 1's bits (the translator's profile, `x64emu::cpuid`). None: the
/// machine's own answer stands (KUSER).
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn emulated_feature(feature: u32) -> Option<bool> {
    // SAFETY: KUSER_SHARED_DATA is mapped read-only at 0x7ffe0000.
    let native = unsafe { (0x7ffe_002c as *const u16).read_volatile() };
    if native == 0x8664 || native == 0x14c {
        return None;
    }
    // CPUID leaf 1 exists on every x86-64 processor (and on the x86 ones
    // Windows runs on).
    let leaf1 = super::arch::cpuid(1);
    let (edx, ecx) = (leaf1.edx, leaf1.ecx);
    Some(match feature {
        6 => edx & (1 << 25) != 0,  // PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE)
        8 => edx & (1 << 4) != 0,   // PF_RDTSC_INSTRUCTION_AVAILABLE
        10 => edx & (1 << 26) != 0, // PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2)
        13 => ecx & 1 != 0,         // PF_SSE3_INSTRUCTIONS_AVAILABLE
        14 => ecx & (1 << 13) != 0, // PF_COMPARE_EXCHANGE128 (CX16)
        _ => return None,
    })
}

/// GetCurrentProcessorNumber: the processor running this thread, as the
/// kernel tells it (`arch::current_processor`).
#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentProcessorNumber() -> u32 {
    current_processor()
}

/// FlushProcessWriteBuffers: a full fence (gala's processors are kept
/// coherent; TODO: an IPI to serialize the other processors, as Windows).
#[unsafe(no_mangle)]
pub extern "system" fn FlushProcessWriteBuffers() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// IsThreadAFiber: gala has no fibers.
#[unsafe(no_mangle)]
pub extern "system" fn IsThreadAFiber() -> Bool {
    FALSE
}

/// DisableThreadLibraryCalls: no DLL_THREAD_ATTACH/DETACH to the DLL's
/// DllMain (LdrDisableThreadCalloutsForDll).
#[unsafe(no_mangle)]
pub extern "system" fn DisableThreadLibraryCalls(module: Handle) -> Bool {
    // SAFETY: a plain call.
    let status = unsafe { super::LdrDisableThreadCalloutsForDll(module) };
    if status != STATUS_SUCCESS { fail(status, FALSE) } else { TRUE }
}

#[unsafe(no_mangle)]
pub extern "system" fn FreeLibraryAndExitThread(module: Handle, code: u32) -> ! {
    FreeLibrary(module);
    ExitThread(code)
}

/// GetThreadTimes: ThreadTimes (creation, exit, kernel, user).
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadTimes(
    h: Handle,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> Bool {
    let mut times = [0u64; 4];
    let mut ret = 0;
    // SAFETY: a 32-byte KERNEL_USER_TIMES buffer.
    let status = unsafe { NtQueryInformationThread(h, 1, times.as_mut_ptr().cast(), 32, &mut ret) };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    for (p, v) in [creation, exit, kernel, user].into_iter().zip(times) {
        if !p.is_null() {
            // SAFETY: the caller's FILETIME.
            unsafe { p.write_unaligned(v) };
        }
    }
    TRUE
}

/// GetThreadId: from ThreadBasicInformation's ClientId.
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadId(h: Handle) -> u32 {
    match thread_basic(h) {
        Ok(b) => b.client_id[1] as u32,
        Err(status) => fail(status, 0),
    }
}

/// OpenThread: NtOpenThread on the thread's id (ERROR_INVALID_PARAMETER
/// for an id no thread has).
#[unsafe(no_mangle)]
pub extern "system" fn OpenThread(access: u32, inherit: Bool, id: u32) -> Handle {
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: core::ptr::null(),
        attributes: if inherit != 0 { 2 } else { 0 }, // OBJ_INHERIT
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let client_id = [0usize, id as usize];
    let mut h = 0usize;
    // SAFETY: valid output, attributes and CLIENT_ID.
    let status = unsafe { NtOpenThread(&mut h, access, &attributes, &client_id) };
    if status != STATUS_SUCCESS {
        return fail(status, core::ptr::null_mut());
    }
    h as Handle
}

/// SetProcessDEPPolicy: for 32-bit processes only; a 64-bit process (all
/// of gala's: DEP is always on for them) gets ERROR_NOT_SUPPORTED, as
/// documented.
#[unsafe(no_mangle)]
pub extern "system" fn SetProcessDEPPolicy(_flags: u32) -> Bool {
    fail_with(ERROR_NOT_SUPPORTED, FALSE)
}

/// GetThreadIOPendingFlag(thread, &pending): whether the thread has I/O
/// requests outstanding: NtQueryInformationThread's ThreadIsIoPending
/// (its socket, pipe and directory-watch requests not yet complete; file
/// I/O completes inside its call).
#[unsafe(no_mangle)]
pub extern "system" fn GetThreadIOPendingFlag(thread: Handle, pending: *mut Bool) -> Bool {
    if pending.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let mut value = 0u32;
    // SAFETY: a ULONG buffer; ThreadIsIoPending (16).
    let status = unsafe {
        NtQueryInformationThread(thread, 16, (&raw mut value).cast(), 4, core::ptr::null_mut())
    };
    if status != STATUS_SUCCESS {
        return fail(status, FALSE);
    }
    // SAFETY: the caller's BOOL.
    unsafe { *pending = Bool::from(value != 0) };
    TRUE
}

/// WinExec(lpCmdLine, uCmdShow): CreateProcessA of the command line with
/// uCmdShow as the window's show state; then, as Microsoft documents, it
/// waits (up to 30 s) for the program's first GetMessage through
/// user32's WaitForInputIdle when user32 is loaded and has it. Above 31
/// on success; else the error when it is below 32 (ERROR_FILE_NOT_FOUND,
/// ERROR_PATH_NOT_FOUND, ...), ERROR_BAD_FORMAT for the others, 0 out of
/// memory.
#[unsafe(no_mangle)]
pub extern "system" fn WinExec(command_line: *const u8, show: u32) -> u32 {
    const STARTF_USESHOWWINDOW: u32 = 1;
    const ERROR_BAD_FORMAT: u32 = 11;
    const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
    if command_line.is_null() {
        return ERROR_FILE_NOT_FOUND;
    }
    // CreateProcessA may write to the command line: a copy.
    let mut line = [0u8; 2048];
    // SAFETY: the caller's NUL-terminated command line.
    let n = unsafe { super::strlen(command_line) };
    if n >= line.len() {
        unsupported(b"kernel32.dll!WinExec(command line length)", n as u64);
        return ERROR_BAD_FORMAT;
    }
    // SAFETY: n bytes of the caller's string into our larger buffer.
    unsafe { core::ptr::copy_nonoverlapping(command_line, line.as_mut_ptr(), n) };
    // SAFETY: an all-zero STARTUPINFO is a valid bit pattern.
    let mut startup: StartupInfoEx = unsafe { core::mem::zeroed() };
    startup.cb = STARTUPINFO_SIZE as u32;
    startup.flags = STARTF_USESHOWWINDOW;
    startup.show_window = show as u16;
    // PROCESS_INFORMATION: hProcess, hThread, dwProcessId, dwThreadId.
    let mut info = [0usize; 4];
    let created = CreateProcessA(
        core::ptr::null(),
        line.as_mut_ptr(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        FALSE,
        0,
        core::ptr::null_mut(),
        core::ptr::null(),
        (&raw const startup).cast(),
        info.as_mut_ptr(),
    );
    if created == FALSE {
        return match GetLastError() {
            ERROR_NOT_ENOUGH_MEMORY => 0,
            e if e < 32 => e,
            _ => ERROR_BAD_FORMAT,
        };
    }
    let (process, thread) = (info[0] as Handle, info[1] as Handle);
    type WaitForInputIdle = unsafe extern "system" fn(Handle, u32) -> u32;
    let user32 = super::mapping::GetModuleHandleA(c"user32.dll".as_ptr().cast());
    if !user32.is_null() {
        let wait = super::GetProcAddress(user32, c"WaitForInputIdle".as_ptr().cast());
        if !wait.is_null() {
            // SAFETY: user32's WaitForInputIdle, by its documented type.
            unsafe { core::mem::transmute::<*mut c_void, WaitForInputIdle>(wait)(process, 30_000) };
        }
    }
    CloseHandle(thread);
    CloseHandle(process);
    33
}
