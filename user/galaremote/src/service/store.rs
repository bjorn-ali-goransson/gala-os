//! gala's DTLS certificate for remote sessions: made once (rdpsrv's
//! self-signed P-256 certificate, `rdpsrv::cert`), kept in
//! %ProgramData%\gala\remote (remote.cer, the DER certificate;
//! remote.key, the key as an ECCPRIVATEBLOB), readable by SYSTEM and
//! Administrators alone. Long-lived: its fingerprint is in every link,
//! and a page that sees another certificate refuses it.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use super::ffi::*;
use super::{log, random, wide};

pub const DIR: &str = "C:\\ProgramData\\gala\\remote";
const CERT_FILE: &str = "C:\\ProgramData\\gala\\remote\\remote.cer";
const KEY_FILE: &str = "C:\\ProgramData\\gala\\remote\\remote.key";
/// SYSTEM and Administrators, full control; nothing inherited.
const PRIVATE: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// BCRYPT_ECCKEY_BLOB's header and the public point before the scalar.
const SCALAR_AT: usize = 8 + 64;

fn read(path: &str) -> Option<Vec<u8>> {
    // SAFETY: kernel32 with our name and buffer.
    unsafe {
        let h = CreateFileW(
            wide(path).as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if h == INVALID_HANDLE {
            return None;
        }
        let n = GetFileSize(h, null_mut()) as usize;
        let mut data = alloc::vec![0u8; n];
        let mut got = 0;
        let ok = ReadFile(h, data.as_mut_ptr(), n as u32, &mut got, null_mut()) != 0
            && got as usize == n;
        CloseHandle(h);
        ok.then_some(data)
    }
}

fn descriptor(sddl: &str) -> *mut c_void {
    let mut sd = null_mut();
    // SAFETY: advapi32 with our text; the descriptor is returned to us.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    };
    sd
}

fn write_new(path: &str, data: &[u8], sd: *mut c_void) -> Result<(), u32> {
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd,
        inherit: 0,
    };
    // SAFETY: kernel32 with our name, attributes and data.
    unsafe {
        let h = CreateFileW(wide(path).as_ptr(), GENERIC_WRITE, 0, &sa, CREATE_NEW, 0, null_mut());
        if h == INVALID_HANDLE {
            return Err(GetLastError());
        }
        let mut written = 0;
        let ok = WriteFile(h, data.as_ptr(), data.len() as u32, &mut written, null_mut()) != 0;
        FlushFileBuffers(h);
        CloseHandle(h);
        if ok { Ok(()) } else { Err(GetLastError()) }
    }
}

/// The certificate (DER) and its key's scalar: those kept, or new ones.
/// Err: why not, and whether it is for want of an administrator.
pub fn certificate(name: &str) -> Result<(Vec<u8>, [u8; 32]), (String, bool)> {
    if let (Some(c), Some(k)) = (read(CERT_FILE), read(KEY_FILE)) {
        if let Some(d) = k.get(SCALAR_AT..SCALAR_AT + 32) {
            log!("remote: certificate {CERT_FILE} (kept from an earlier offer)");
            return Ok((c, d.try_into().expect("32")));
        }
        log!("remote: {KEY_FILE} is not a P-256 key blob: a new certificate is made");
    }
    let sd = descriptor(PRIVATE);
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd,
        inherit: 0,
    };
    // SAFETY: kernel32 with our names and attributes.
    unsafe {
        CreateDirectoryW(wide("C:\\ProgramData\\gala").as_ptr(), null());
        CreateDirectoryW(wide(DIR).as_ptr(), &sa);
    }
    let mut t = [0u16; 8];
    // SAFETY: SYSTEMTIME, eight WORDs.
    unsafe { GetSystemTime(&mut t) };
    let from = rdpsrv::cert::Date { year: t[0], month: t[1] as u8, day: t[3] as u8 };
    let (made, secret) = loop {
        let secret = random::<32>();
        // A scalar of zero or past the order fails: draw again (2^-128).
        if let Ok(c) = rdpsrv::cert::generate(&secret, &random::<16>(), name, from, 10) {
            break (c, secret);
        }
    };
    let r = write_new(KEY_FILE, &made.private_blob, sd)
        .and_then(|()| write_new(CERT_FILE, &made.der, sd));
    // SAFETY: the descriptor advapi32 gave us.
    unsafe { LocalFree(sd) };
    match r {
        Ok(()) => log!(
            "remote: certificate made: self-signed, CN={name}, ECDSA P-256, valid 10 years from {}-{:02}-{:02}; kept in {DIR}",
            from.year,
            from.month,
            from.day
        ),
        Err(5) => {
            return Err((
                alloc::format!(
                    "{DIR} cannot be written (access denied): allowing a remote session needs an administrator \
                     (the certificate's key is kept where only administrators can read it)"
                ),
                true,
            ));
        }
        Err(e) => {
            return Err((
                alloc::format!("the certificate could not be kept in {DIR} (error {e})"),
                false,
            ));
        }
    }
    Ok((made.der, secret))
}

/// Remote assistance's one-use ticket (`rdpsrv::assist`): `text` in
/// `rdpsrv::assist::TICKET`, beside the certificate, where only SYSTEM
/// and Administrators can write (the directory's ACL, inherited). Err:
/// the error.
pub fn write_ticket(text: &str) -> Result<(), u32> {
    // SAFETY: kernel32 with our name and data.
    unsafe {
        let path = wide(rdpsrv::assist::TICKET);
        let h = CreateFileW(path.as_ptr(), GENERIC_WRITE, 0, null(), CREATE_ALWAYS, 0, null_mut());
        if h == INVALID_HANDLE {
            return Err(GetLastError());
        }
        let mut written = 0;
        let ok = WriteFile(h, text.as_ptr(), text.len() as u32, &mut written, null_mut()) != 0;
        FlushFileBuffers(h);
        CloseHandle(h);
        if ok { Ok(()) } else { Err(GetLastError()) }
    }
}
