//! The server's certificate and key: made on first start
//! (`rdpsrv::cert`), kept in %ProgramData%\gala\rdp (server.cer, the
//! DER certificate; server.key, the key as an ECCPRIVATEBLOB, readable
//! by SYSTEM and Administrators alone), and given to Schannel as a
//! certificate context whose key is a named CNG key.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use rdpsrv::cert;

use super::ffi::*;
use super::{log, wide};

pub const DIR: &str = "C:\\ProgramData\\gala\\rdp";
const CERT_FILE: &str = "C:\\ProgramData\\gala\\rdp\\server.cer";
const KEY_FILE: &str = "C:\\ProgramData\\gala\\rdp\\server.key";
/// The CNG key's name.
const KEY_NAME: &str = "gala-rdp-server";
/// SYSTEM and Administrators, full control; nothing inherited.
const PRIVATE: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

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

/// The file at `path`, deleted once read (a one-use ticket); None when
/// there is none or it cannot be read.
pub fn take(path: &str) -> Option<Vec<u8>> {
    let data = read(path);
    // SAFETY: kernel32 with our name.
    if data.is_some() && unsafe { DeleteFileW(wide(path).as_ptr()) } == 0 {
        // SAFETY: an error code, read at once.
        let e = unsafe { GetLastError() };
        log!("rdpsrv: {path} could not be deleted after it was read: error {e}");
    }
    data
}

/// A security descriptor for SDDL `sddl`, LocalAlloc'd (freed by the
/// caller), or null.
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

/// %ProgramData%\gala\rdp, SYSTEM's and Administrators' alone (the
/// key and the log are in it).
pub fn prepare_dir() {
    let sd = descriptor(PRIVATE);
    let sa = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: sd,
        inherit: 0,
    };
    // SAFETY: kernel32 with our names and attributes; the descriptor
    // advapi32 gave us.
    unsafe {
        CreateDirectoryW(wide("C:\\ProgramData\\gala").as_ptr(), null());
        CreateDirectoryW(wide(DIR).as_ptr(), &sa);
        LocalFree(sd);
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    // SAFETY: bcrypt with our buffer.
    unsafe { BCryptGenRandom(0, out.as_mut_ptr(), N as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    out
}

fn computer_name() -> String {
    let mut name = [0u16; 32];
    let mut n = name.len() as u32;
    // SAFETY: kernel32 with our buffer.
    if unsafe { GetComputerNameW(name.as_mut_ptr(), &mut n) } == 0 {
        return String::from("GALA");
    }
    String::from_utf16_lossy(&name[..n as usize])
}

/// The certificate (DER) and the key blob: those kept, or new ones.
fn load_or_make() -> Result<(Vec<u8>, Vec<u8>), String> {
    if let (Some(c), Some(k)) = (read(CERT_FILE), read(KEY_FILE)) {
        log!("rdpsrv: certificate {CERT_FILE} (kept from an earlier start)");
        return Ok((c, k));
    }
    let sd = descriptor(PRIVATE);
    let mut t = [0u16; 8];
    // SAFETY: SYSTEMTIME, eight WORDs.
    unsafe { GetSystemTime(&mut t) };
    let from = cert::Date { year: t[0], month: t[1] as u8, day: t[3] as u8 };
    let name = computer_name();
    let made = loop {
        // A scalar of zero or past the order fails: draw again (2^-128).
        if let Ok(c) = cert::generate(&random::<32>(), &random::<16>(), &name, from, 5) {
            break c;
        }
    };
    let r = write_new(KEY_FILE, &made.private_blob, sd)
        .and_then(|()| write_new(CERT_FILE, &made.der, sd));
    // SAFETY: the descriptor advapi32 gave us.
    unsafe { LocalFree(sd) };
    match r {
        Ok(()) => log!(
            "rdpsrv: certificate made: self-signed, CN={name}, ECDSA P-256, valid 5 years from {}-{:02}-{:02}; \
             kept in {DIR}",
            from.year,
            from.month,
            from.day
        ),
        Err(e) => {
            log!("rdpsrv: certificate made but not kept in {DIR} (error {e}): a new one next start")
        }
    }
    Ok((made.der, made.private_blob))
}

/// The certificate context Schannel serves (its key a named CNG key) and
/// the certificate's DER.
pub fn certificate() -> Result<(*const c_void, Vec<u8>), String> {
    let (der, blob) = load_or_make()?;
    let provider_name = wide("Microsoft Software Key Storage Provider");
    let key_name = wide(KEY_NAME);
    // SAFETY: CNG and crypt32 with buffers of ours.
    unsafe {
        let mut provider = 0;
        let r = NCryptOpenStorageProvider(&mut provider, provider_name.as_ptr(), 0);
        if r != 0 {
            return Err(alloc::format!("NCryptOpenStorageProvider: 0x{r:08x}"));
        }
        let name = NCryptBuffer {
            size: 2 * key_name.len() as u32,
            kind: NCRYPTBUFFER_PKCS_KEY_NAME,
            data: key_name.as_ptr().cast(),
        };
        let params = NCryptBufferDesc { version: 0, count: 1, buffers: &name };
        let mut key = 0;
        let r = NCryptImportKey(
            provider,
            0,
            wide("ECCPRIVATEBLOB").as_ptr(),
            &params,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            NCRYPT_OVERWRITE_KEY_FLAG,
        );
        NCryptFreeObject(provider);
        if r != 0 {
            return Err(alloc::format!("NCryptImportKey of {KEY_FILE}: 0x{r:08x}"));
        }
        NCryptFreeObject(key);
        let cert = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            der.as_ptr(),
            der.len() as u32,
        );
        if cert.is_null() {
            return Err(alloc::format!(
                "CertCreateCertificateContext of {CERT_FILE}: {}",
                GetLastError()
            ));
        }
        // Kept for the life of the process: the names the property points to.
        let provider_name = alloc::boxed::Box::leak(provider_name.into_boxed_slice());
        let key_name = alloc::boxed::Box::leak(key_name.into_boxed_slice());
        let info = KeyProvInfo {
            container: key_name.as_ptr(),
            provider: provider_name.as_ptr(),
            provider_type: 0,
            flags: 0,
            params: 0,
            param: null(),
            key_spec: 0,
        };
        if CertSetCertificateContextProperty(
            cert,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            (&info as *const KeyProvInfo).cast(),
        ) == 0
        {
            return Err(alloc::format!("CertSetCertificateContextProperty: {}", GetLastError()));
        }
        Ok((cert, der))
    }
}
