//! App containers' profiles (ARCHITECTURE "App containers"): a package's
//! folders below `%LOCALAPPDATA%\Packages`, its registry key, and its place in
//! the user's list of packages, which is kernelbase's. All return HRESULTs;
//! what each makes and refuses is Windows' (`appcontainer_test`).

use super::{
    CloseHandle, ConvertSidToStringSidW, CreateDirectoryW, ERROR_ALREADY_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, GetCurrentProcess, GetEnvironmentVariableW,
    GetLastError, GetTokenInformation, KEY_ALL_ACCESS, LocalFree, OpenProcessToken, RegCloseKey,
    RegCreateKeyExW, SecurityAttributes, W, sddl,
};

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernelbase", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernelbase", kind = "raw-dylib"))]
unsafe extern "system" {
    fn AppContainerDeriveSidFromMoniker(name: *const u16, sid: *mut *mut u8) -> i32;
    fn AppContainerRegisterSid(sid: *const u8, name: *const u16, title: *const u16) -> i32;
    fn AppContainerUnregisterSid(sid: *const u8) -> i32;
    fn AppContainerLookupMoniker(sid: *const u8, name: *mut *mut u16) -> i32;
    fn AppContainerFreeMemory(p: *mut u16);
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn FindFirstFileW(pattern: *const u16, found: *mut FindData) -> usize;
    fn FindNextFileW(h: usize, found: *mut FindData) -> i32;
    fn FindClose(h: usize) -> i32;
    fn DeleteFileW(path: *const u16) -> i32;
    fn RemoveDirectoryW(path: *const u16) -> i32;
    fn SetFileAttributesW(path: *const u16, attributes: u32) -> i32;
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, size: usize) -> *mut u16;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "advapi32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "advapi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ConvertStringSidToSidW(text: *const u16, sid: *mut *mut u8) -> i32;
    fn RegDeleteTreeW(key: usize, sub: *const u16) -> i32;
    fn RegDeleteKeyW(key: usize, sub: *const u16) -> i32;
    fn RegOpenKeyExW(
        key: usize,
        sub: *const u16,
        options: u32,
        access: u32,
        out: *mut usize,
    ) -> i32;
}

/// WIN32_FIND_DATAW.
#[repr(C)]
struct FindData {
    attributes: u32,
    rest: [u32; 10],
    name: [u16; 260],
    short: [u16; 14],
}

const HKEY_CURRENT_USER: usize = 0x8000_0001;
const E_UNEXPECTED: i32 = 0x8000_ffff_u32 as i32;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_INVALID_SID: u32 = 1337;

/// The packages' keys below HKEY_CURRENT_USER.
const KEYS: &str = "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\
                    \\CurrentVersion\\AppContainer\\";

/// HRESULT_FROM_WIN32.
fn hresult(error: u32) -> i32 {
    if error == 0 { 0 } else { (0x8007_0000 | error) as i32 }
}

fn last_error() -> u32 {
    // SAFETY: a plain call.
    unsafe { GetLastError() }
}

/// Memory of advapi32's or kernelbase's, freed with this.
struct Local<T>(*mut T);

impl<T> Drop for Local<T> {
    fn drop(&mut self) {
        // SAFETY: from LocalAlloc (or null).
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// A package's name from the user's list.
struct Name(*mut u16);

impl Name {
    fn of(sid: *const u8) -> Result<Name, i32> {
        let mut name = core::ptr::null_mut();
        // SAFETY: a SID, and our output.
        match unsafe { AppContainerLookupMoniker(sid, &mut name) } {
            0 => Ok(Name(name)),
            error => Err(error),
        }
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        // SAFETY: from AppContainerLookupMoniker.
        unsafe { AppContainerFreeMemory(self.0) };
    }
}

/// A SID as text.
fn text_of(sid: *const u8) -> Result<Local<u16>, i32> {
    let mut text = core::ptr::null_mut();
    // SAFETY: a SID, and our output.
    match unsafe { ConvertSidToStringSidW(sid, &mut text) } {
        0 => Err(hresult(last_error())),
        _ => Ok(Local(text)),
    }
}

/// `<the user's local folder>\Packages\<name>`. In a container LOCALAPPDATA
/// itself is its package's folder within that.
fn folder(name: *const u16) -> Result<W, i32> {
    let variable = W::new().s("LOCALAPPDATA");
    let mut value = [0u16; 300];
    // SAFETY: our strings.
    let n = unsafe { GetEnvironmentVariableW(variable.p(), value.as_mut_ptr(), 300) } as usize;
    if n == 0 || n >= value.len() {
        return Err(hresult(ERROR_FILE_NOT_FOUND));
    }
    let packages = "\\Packages\\";
    let within = value[..n].windows(packages.len()).position(|w| {
        w.iter().zip(packages.bytes()).all(|(&c, b)| c | 0x20 == u16::from(b | 0x20))
    });
    value[within.unwrap_or(n)] = 0;
    Ok(W::new().w(value.as_ptr()).s(packages).w(name))
}

fn make_folder(path: &W, descriptor: *mut u8) -> Result<(), i32> {
    let length = size_of::<SecurityAttributes>() as u32;
    let sa = SecurityAttributes { length, descriptor, inherit: 0 };
    // SAFETY: our string and attributes.
    if unsafe { CreateDirectoryW(path.p(), &sa) } != 0 {
        return Ok(());
    }
    match last_error() {
        ERROR_ALREADY_EXISTS => Ok(()),
        error => Err(hresult(error)),
    }
}

/// Creates key `path` of the user's, and one within it called `Children`.
fn make_key(path: W, descriptor: *mut u8) -> Result<(), i32> {
    let length = size_of::<SecurityAttributes>() as u32;
    let sa = SecurityAttributes { length, descriptor, inherit: 0 };
    let own = path.n;
    for mut path in [W { b: path.b, n: own }, path.s("\\Children")] {
        path.b[path.n] = 0;
        let (mut key, mut disposition) = (0, 0);
        // SAFETY: our strings and outputs.
        let error = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.p(),
                0,
                core::ptr::null(),
                0,
                KEY_ALL_ACCESS,
                &sa,
                &mut key,
                &mut disposition,
            )
        };
        if error != 0 {
            return Err(hresult(error as u32));
        }
        // SAFETY: ours.
        unsafe { RegCloseKey(key) };
    }
    Ok(())
}

/// Deletes folder `path` with all in it; what a link leads to stays.
fn delete_folder(path: &W) -> Result<(), u32> {
    const DIRECTORY: u32 = 0x10;
    const REPARSE_POINT: u32 = 0x400;
    const READ_ONLY: u32 = 0x1;
    const NORMAL: u32 = 0x80;
    let pattern = W::new().w(path.p()).s("\\*");
    let mut found = FindData { attributes: 0, rest: [0; 10], name: [0; 260], short: [0; 14] };
    // SAFETY: our strings and structure.
    let h = unsafe { FindFirstFileW(pattern.p(), &mut found) };
    if h == usize::MAX {
        return Err(last_error());
    }
    let mut result = Ok(());
    loop {
        let dot = u16::from(b'.');
        let itself = matches!(found.name, [a, 0, ..] if a == dot)
            || matches!(found.name, [a, b, 0, ..] if a == dot && b == dot);
        if !itself {
            let one = W::new().w(path.p()).s("\\").w(found.name.as_ptr());
            if found.attributes & READ_ONLY != 0 {
                // SAFETY: our string.
                unsafe { SetFileAttributesW(one.p(), NORMAL) };
            }
            let gone = match found.attributes & (DIRECTORY | REPARSE_POINT) {
                DIRECTORY => delete_folder(&one),
                // SAFETY: our string.
                kind => match unsafe {
                    if kind & DIRECTORY != 0 {
                        RemoveDirectoryW(one.p())
                    } else {
                        DeleteFileW(one.p())
                    }
                } {
                    0 => Err(last_error()),
                    _ => Ok(()),
                },
            };
            result = result.and(gone);
        }
        // SAFETY: our handle and structure.
        if unsafe { FindNextFileW(h, &mut found) } == 0 {
            break;
        }
    }
    // SAFETY: our handle and string.
    unsafe {
        FindClose(h);
        if RemoveDirectoryW(path.p()) == 0 {
            result = result.and(Err(GetLastError()));
        }
    }
    result
}

/// DeriveAppContainerSidFromAppContainerName(name, *sid): freed with FreeSid.
#[unsafe(no_mangle)]
pub extern "system" fn DeriveAppContainerSidFromAppContainerName(
    name: *const u16,
    sid: *mut *mut u8,
) -> i32 {
    // SAFETY: the caller's string and output.
    unsafe { AppContainerDeriveSidFromMoniker(name, sid) }
}

/// CreateAppContainerProfile(name, title, description, capabilities, count,
/// *sid): the package's folders, keys and place in the list. The capabilities
/// are given to each program as it starts, not kept here.
#[unsafe(no_mangle)]
pub extern "system" fn CreateAppContainerProfile(
    name: *const u16,
    title: *const u16,
    description: *const u16,
    _capabilities: *const u8,
    _count: u32,
    out: *mut *mut u8,
) -> i32 {
    if out.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: the caller's output, and strings with a first character.
    unsafe {
        *out = core::ptr::null_mut();
        if [name, title, description].iter().any(|p| p.is_null() || **p == 0) {
            return hresult(ERROR_INVALID_PARAMETER);
        }
        if W::new().w(name).b.iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/')) {
            return hresult(ERROR_PATH_NOT_FOUND);
        }
    }
    let mut sid = core::ptr::null_mut();
    // SAFETY: the caller's strings, our output, then the SID it made.
    unsafe {
        let error = AppContainerDeriveSidFromMoniker(name, &mut sid);
        if error != 0 {
            return error;
        }
        let sid = Local(sid);
        let error = AppContainerRegisterSid(sid.0, name, title);
        if error != 0 {
            return error;
        }
        if let Err(error) = make_profile(name, sid.0) {
            // As if never begun.
            remove_profile(name);
            AppContainerUnregisterSid(sid.0);
            return error;
        }
        *out = sid.0;
        core::mem::forget(sid);
    }
    0
}

fn make_profile(name: *const u16, sid: *const u8) -> Result<(), i32> {
    let text = text_of(sid)?;
    let own = folder(name)?;
    let mut above = W::new().w(own.p());
    above.n = own.b[..own.n].iter().rposition(|&c| c == u16::from(b'\\')).unwrap_or(0);
    above.b[above.n] = 0;
    let none = core::ptr::null_mut();
    make_folder(&above, none)?;
    make_folder(&own, none)?;
    // The package's entry is marked critical, which only a kernel that knows
    // containers may pass over; the label lets its Low programs write.
    let inside = W::new().s("D:(A;OICICR;FA;;;").w(text.0).s(")S:(ML;OICI;NW;;;LW)");
    let descriptor = Local(sddl(&inside));
    if descriptor.0.is_null() {
        return Err(hresult(last_error()));
    }
    let inside = own.s("\\AC");
    make_folder(&inside, descriptor.0)?;
    for name in ["\\INetCache", "\\INetCookies", "\\INetHistory", "\\Temp"] {
        make_folder(&W::new().w(inside.p()).s(name), none)?;
    }
    let descriptor = Local(sddl(&W::new().s("D:(A;OICICR;KA;;;").w(text.0).s(")")));
    if descriptor.0.is_null() {
        return Err(hresult(last_error()));
    }
    make_key(W::new().s(KEYS).s("Storage\\").w(name), descriptor.0)?;
    make_key(W::new().s(KEYS).s("Mappings\\").w(text.0), none)
}

/// Deletes the package's folders and its key of storage.
fn remove_profile(name: *const u16) -> i32 {
    let folders = folder(name).and_then(|path| match delete_folder(&path) {
        Ok(()) | Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => Ok(()),
        Err(error) => Err(hresult(error)),
    });
    let key = W::new().s(KEYS).s("Storage\\").w(name);
    // SAFETY: our string.
    let error = unsafe {
        match RegDeleteTreeW(HKEY_CURRENT_USER, key.p()) as u32 {
            0 => RegDeleteKeyW(HKEY_CURRENT_USER, key.p()) as u32,
            error => error,
        }
    };
    match (folders, error) {
        (Err(error), _) => error,
        (_, ERROR_FILE_NOT_FOUND) => 0,
        (_, error) => hresult(error),
    }
}

/// DeleteAppContainerProfile(name): 0 also when there is none.
#[unsafe(no_mangle)]
pub extern "system" fn DeleteAppContainerProfile(name: *const u16) -> i32 {
    let mut sid = core::ptr::null_mut();
    // SAFETY: the caller's string and our output.
    let error = unsafe { AppContainerDeriveSidFromMoniker(name, &mut sid) };
    if error != 0 {
        return error;
    }
    let sid = Local(sid);
    let error = remove_profile(name);
    // SAFETY: the SID made.
    match unsafe { AppContainerUnregisterSid(sid.0) } {
        gone if error == 0 && gone != hresult(ERROR_FILE_NOT_FOUND) => gone,
        _ => error,
    }
}

/// GetAppContainerFolderPath(sid as text, *path): the folder of a package in
/// the list, freed with CoTaskMemFree.
#[unsafe(no_mangle)]
pub extern "system" fn GetAppContainerFolderPath(text: *const u16, out: *mut *mut u16) -> i32 {
    const E_OUTOFMEMORY: i32 = 0x8007_000e_u32 as i32;
    if text.is_null() || out.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    let mut sid = core::ptr::null_mut();
    // SAFETY: the caller's string and our output.
    if unsafe { ConvertStringSidToSidW(text, &mut sid) } == 0 {
        return hresult(ERROR_INVALID_SID);
    }
    let sid = Local(sid);
    let path = match Name::of(sid.0).and_then(|name| folder(name.0)) {
        Ok(path) => path.s("\\AC"),
        Err(error) => return error,
    };
    // SAFETY: CoTaskMemAlloc's memory is the process heap's; the caller's
    // output.
    unsafe {
        let p = HeapAlloc(GetProcessHeap(), 0, 2 * (path.n + 1));
        if p.is_null() {
            return E_OUTOFMEMORY;
        }
        core::ptr::copy_nonoverlapping(path.p(), p, path.n + 1);
        *out = p;
    }
    0
}

/// GetAppContainerRegistryLocation(access, *key): the key of the package of
/// the calling program, which is in a container.
#[unsafe(no_mangle)]
pub extern "system" fn GetAppContainerRegistryLocation(access: u32, out: *mut usize) -> i32 {
    const TOKEN_QUERY: u32 = 8;
    const TOKEN_PACKAGE: u32 = 31;
    if out.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    #[repr(C, align(8))]
    struct Info([u8; 128]);
    let mut info = Info([0; 128]);
    let (mut token, mut needed) = (0, 0);
    // SAFETY: our outputs; what the class gives starts with a pointer.
    let package = unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return hresult(GetLastError());
        }
        let p = info.0.as_mut_ptr();
        let read = GetTokenInformation(token, TOKEN_PACKAGE, p, 128, &mut needed);
        CloseHandle(token);
        if read == 0 { core::ptr::null() } else { *p.cast::<*const u8>() }
    };
    if package.is_null() {
        return E_UNEXPECTED;
    }
    let name = match Name::of(package) {
        Ok(name) => name,
        Err(error) => return error,
    };
    let key = W::new().s(KEYS).s("Storage\\").w(name.0);
    // SAFETY: our string, the caller's output.
    hresult(unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key.p(), 0, access, out) } as u32)
}
