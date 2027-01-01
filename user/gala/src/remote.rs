//! `gala remote allow`: a remote session from a browser (ROADMAP RS;
//! ARCHITECTURE "Remote sessions from a browser"). The work is
//! galaremote.exe's, beside gala.exe: this runs it in the same console
//! with the command's options and answers with its exit code (gala's
//! codes: 3 when the network accepts no incoming connections, 6 without
//! an administrator).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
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
}

const INFINITE: u32 = u32::MAX;
const ERROR_FILE_NOT_FOUND: u32 = 2;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// galaremote.exe's path: gala.exe's directory.
fn program() -> String {
    let mut name = [0u16; 520];
    // SAFETY: our buffer and its size.
    let n =
        unsafe { GetModuleFileNameW(core::ptr::null_mut(), name.as_mut_ptr(), name.len() as u32) }
            as usize;
    let path = String::from_utf16_lossy(&name[..n.min(name.len())]);
    match path.rfind('\\') {
        Some(i) => format!("{}\\galaremote.exe", &path[..i]),
        None => String::from("C:\\gala\\galaremote.exe"),
    }
}

/// `gala remote allow [options]`.
pub fn allow(a: &super::Args) -> u32 {
    let exe = program();
    let mut line = format!("\"{exe}\"");
    for i in 3..a.count {
        let w = String::from_utf16_lossy(a.get(i));
        if w.contains(' ') || w.is_empty() {
            line.push_str(&format!(" \"{w}\""));
        } else {
            line.push(' ');
            line.push_str(&w);
        }
    }
    let mut line = wide(&line);
    let exe_w = wide(&exe);
    let mut startup = [0u8; 104];
    startup[0] = 104;
    let mut info = [0usize; 3];
    // SAFETY: our buffers; the handles CreateProcessW gives are closed.
    unsafe {
        if CreateProcessW(
            exe_w.as_ptr(),
            line.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            1,
            0,
            core::ptr::null_mut(),
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        ) == 0
        {
            let e = GetLastError();
            if e == ERROR_FILE_NOT_FOUND {
                return super::fail(
                    super::EXIT_NOT_SUPPORTED,
                    &["gala remote: ", &exe, " is not installed"],
                );
            }
            return super::fail(
                super::EXIT_FAILED,
                &["gala remote: ", &exe, &format!(" did not start (error {e})")],
            );
        }
        let (process, thread) = (info[0] as Handle, info[1] as Handle);
        WaitForSingleObject(process, INFINITE);
        let mut code = 0u32;
        GetExitCodeProcess(process, &mut code);
        CloseHandle(thread);
        CloseHandle(process);
        code
    }
}
