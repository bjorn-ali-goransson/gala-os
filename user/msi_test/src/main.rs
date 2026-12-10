//! msi.dll's functions the Office Deployment Tool's setup.exe imports
//! (ROADMAP OF; it imports them by ordinal), with Windows' answers on a
//! machine where the products and components asked about are not
//! installed. The expected values are those of Wine's conformance tests
//! (dlls/msi/tests/msi.c, run against Windows), and of real Windows on
//! CI's runner (this program's run there):
//! - the ordinals: #8 MsiCloseHandle, #32 MsiDatabaseOpenViewW, #39
//!   MsiEnumComponentQualifiersW, #45 MsiEnumProductsW, #88
//!   MsiInstallProductW, #90 MsiLocateComponentW, #92
//!   MsiOpenDatabaseW, #113
//!   MsiQueryProductStateW, #115 MsiRecordGetFieldCount, #116
//!   MsiRecordGetInteger, #118 MsiRecordGetStringW, #119
//!   MsiRecordIsNull, #141 MsiSetInternalUI, #158 MsiViewClose, #159
//!   MsiViewExecute, #160 MsiViewFetch, #165
//!   MsiDatabaseIsTablePersistentW, #173 MsiGetComponentPathW, #190
//!   MsiConfigureProductExW, #203 MsiProvideQualifiedComponentExW
//!   (GetProcAddress by ordinal gives the named export);
//! - MsiCloseHandle(0) is ERROR_SUCCESS, a handle never opened
//!   ERROR_INVALID_HANDLE;
//! - MsiSetInternalUI returns the previous level: INSTALLUILEVEL_DEFAULT
//!   first, the level set after; INSTALLUILEVEL_NOCHANGE leaves it; an
//!   invalid level is INSTALLUILEVEL_NOCHANGE and changes nothing; the
//!   window handle passed is swapped with the previous one;
//! - MsiQueryProductStateW: INSTALLSTATE_INVALIDARG for NULL, "" and a
//!   string that is not a braced GUID; INSTALLSTATE_UNKNOWN with last
//!   error 0 for a product not installed;
//! - MsiEnumProductsW: ERROR_INVALID_PARAMETER without a buffer; from
//!   index 0 every product is a braced GUID of 38 characters, ending
//!   with ERROR_NO_MORE_ITEMS;
//! - MsiGetComponentPathW and MsiLocateComponentW: INSTALLSTATE_INVALIDARG
//!   without a product or component, with a malformed GUID, or with a
//!   buffer but no size; INSTALLSTATE_UNKNOWN for one not installed (the
//!   size unchanged), with or without a buffer;
//! - MsiConfigureProductExW: ERROR_INVALID_PARAMETER for NULL or a
//!   malformed product, ERROR_UNKNOWN_PRODUCT for one not installed;
//! - MsiProvideQualifiedComponentExW and MsiEnumComponentQualifiersW:
//!   ERROR_UNKNOWN_COMPONENT for a component not installed;
//!   MsiEnumComponentQualifiersW ERROR_INVALID_PARAMETER without one;
//! - MsiOpenDatabaseW: ERROR_INVALID_PARAMETER without a path, with an
//!   empty one, or without a handle; ERROR_OPEN_FAILED, whichever of
//!   the read, transact and direct modes is asked, both for a path that
//!   is not there and for a file that is not an installer database
//!   (this program's own image); ERROR_CREATE_FAILED for a create mode
//!   that cannot create one (a path in a directory that is not there).
//!   The handle is set to 0 unless the call is refused for the pointer
//!   itself (a NULL path), which Windows answers before it touches the
//!   handle. The create modes on a path that can be created make a
//!   database, which gala cannot: not checked here, since the two
//!   answer differently by design (ROADMAP OF).
//! - MsiInstallProductW: ERROR_INVALID_PARAMETER for a NULL package;
//!   ERROR_PATH_NOT_FOUND for an empty path and for one whose directory
//!   is not there; ERROR_FILE_NOT_FOUND for a path that is not there in
//!   a directory that is; ERROR_INSTALL_PACKAGE_OPEN_FAILED for a
//!   directory; ERROR_INSTALL_PACKAGE_INVALID for a file that is there
//!   and is not a package (this program's own image). A package it
//!   could install is not asked for here: Windows would install it and
//!   gala cannot, so the two answer differently by design, as with the
//!   database create modes above (ROADMAP OF).
//!
//! Word's own shared code (MSO.DLL, Mso30win32client.dll,
//! Mso40UIwin32client.dll and Mso98win32client.dll) delay-loads eleven
//! more by ordinal, and `office` asks those of a machine where the
//! product, component and feature named are not installed:
//! - the ordinals: #37 MsiEnumClientsW, #65 MsiGetProductCodeA, #66
//!   MsiGetProductCodeW, #82 MsiGetUserInfoW, #109
//!   MsiProvideQualifiedComponentW, #111 MsiQueryFeatureStateW, #129
//!   MsiReinstallFeatureW, #137 MsiSetExternalUIW, #155 MsiUseFeatureW,
//!   #172 MsiGetComponentPathA, #193 MsiUseFeatureExW;
//! - MsiSetExternalUIW returns the handler set before it, NULL in a
//!   process that has set none, and takes the handler away when given
//!   NULL; the message filter and the context are kept with it and
//!   nothing is called back until an install runs;
//! - MsiQueryFeatureStateW, MsiUseFeatureW and MsiUseFeatureExW:
//!   INSTALLSTATE_INVALIDARG without a product or a feature and for a
//!   product that is not a braced GUID, INSTALLSTATE_UNKNOWN for a
//!   product not installed; MsiUseFeatureExW's install mode must be
//!   INSTALLMODE_NODETECTION, and INSTALLMODE_EXISTING (which
//!   MsiProvideQualifiedComponentExW takes) is INSTALLSTATE_INVALIDARG;
//! - MsiGetUserInfoW: USERINFOSTATE_INVALIDARG without a product, for a
//!   malformed one, or without the three sizes, USERINFOSTATE_UNKNOWN
//!   for a product not installed;
//! - MsiEnumClientsW: ERROR_INVALID_PARAMETER without a component or a
//!   buffer, ERROR_UNKNOWN_COMPONENT for a component not installed;
//! - MsiGetProductCodeW and MsiGetProductCodeA:
//!   ERROR_INVALID_PARAMETER without a component or a buffer,
//!   ERROR_UNKNOWN_COMPONENT for a component not installed;
//! - MsiReinstallFeatureW: ERROR_INVALID_PARAMETER without a product or
//!   a feature, ERROR_UNKNOWN_PRODUCT for a product not installed (a
//!   reinstall of an installed one is not asked for here: Windows would
//!   do it);
//! - MsiProvideQualifiedComponentW: ERROR_UNKNOWN_COMPONENT for a
//!   component not installed, ERROR_INVALID_PARAMETER without one;
//! - MsiGetComponentPathA answers as the W form does.
//!
//! Four components registered the way Windows Installer registers one
//! (`components.regseed`, laid down for `msi_test` and
//! `wow64_msi_test`) are what `registered` reads back. A component's key
//! is named for the packed ("squished") GUID of the component and holds
//! one value per product that installed it, named for the product's
//! squished GUID, whose data is the component's key path. The
//! expectations are real Windows' own, measured against its
//! registration of Office and of the 28079 components of this machine's
//! other products:
//! - MsiGetProductCodeW and MsiEnumClientsW hand a product code back in
//!   the spelling it was registered with, not an upper-cased one, while
//!   the codes a program asks about are matched without regard to case;
//! - MsiEnumClientsW gives each client product once, from index 0, and
//!   ERROR_NO_MORE_ITEMS past the last; which product is which index is
//!   not laid down, nor which one MsiGetProductCodeW answers with;
//! - MsiGetComponentPathW answers INSTALLSTATE_LOCAL and the key path
//!   that one product registered, so two products on one component
//!   answer differently, with the size in characters without the NUL; a
//!   size too small is INSTALLSTATE_MOREDATA and the whole length, and
//!   no buffer at all is INSTALLSTATE_LOCAL and the whole length;
//!   MsiLocateComponentW answers the same without being given a product;
//! - a key path carrying Windows Installer's `?` marker right after the
//!   drive comes back with the marker taken away, and a key path that
//!   names a registry value rather than a file comes back exactly as
//!   stored;
//! - MsiGetProductCodeA and MsiGetComponentPathA answer as the W forms do.
//!
//! Whether the registered file is there is not asked, because it could
//! not be measured: of the 27886 plain registrations on the machine the
//! answers come from, every one names a file that is there (`user/msi`
//! says so as its own limit). The fixture is gala's registry, so
//! elsewhere `registered` prints
//! `msi_test: info registered components skipped` and checks nothing.
//!
//! Reading a database is in `db`, over a fixture this program writes
//! beside its own image (`user/galapkg/testdata/msi/basic.msi`, built
//! with wixl and checked in), so the one program asks Windows and gala
//! the same questions of the same file.
//!
//! The same source builds `wow64_msi_test`, the 32-bit (x86) program.
//! Prints `msi_test: ok` (`wow64_msi_test: ok`), or `<name>: check N got
//! X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ptr::{null, null_mut, without_provenance};

use ntrt as _;

mod db;

#[cfg(not(target_arch = "x86"))]
const NAME: &str = "msi_test";
#[cfg(target_arch = "x86")]
const NAME: &str = "wow64_msi_test";

type Handle = usize;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn SetLastError(e: u32);
    fn LoadLibraryW(name: *const u16) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
    fn GetModuleFileNameW(module: usize, path: *mut u16, size: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> Handle;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "msi", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "msi", kind = "raw-dylib"))]
unsafe extern "system" {
    fn MsiCloseHandle(handle: u32) -> u32;
    fn MsiOpenDatabaseW(path: *const u16, persist: *const u16, database: *mut u32) -> u32;
    fn MsiInstallProductW(package: *const u16, command_line: *const u16) -> u32;
    fn MsiSetInternalUI(level: u32, window: *mut usize) -> u32;
    fn MsiQueryProductStateW(product: *const u16) -> i32;
    fn MsiEnumProductsW(index: u32, product: *mut u16) -> u32;
    fn MsiGetComponentPathW(
        product: *const u16,
        component: *const u16,
        path: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn MsiLocateComponentW(component: *const u16, path: *mut u16, size: *mut u32) -> i32;
    fn MsiConfigureProductExW(
        product: *const u16,
        level: i32,
        state: i32,
        command_line: *const u16,
    ) -> u32;
    fn MsiProvideQualifiedComponentExW(
        component: *const u16,
        qualifier: *const u16,
        mode: u32,
        product: *const u16,
        unused1: u32,
        unused2: u32,
        path: *mut u16,
        size: *mut u32,
    ) -> u32;
    fn MsiEnumComponentQualifiersW(
        component: *const u16,
        index: u32,
        qualifier: *mut u16,
        qualifier_size: *mut u32,
        data: *mut u16,
        data_size: *mut u32,
    ) -> u32;
    fn MsiEnumClientsW(component: *const u16, index: u32, product: *mut u16) -> u32;
    fn MsiGetProductCodeW(component: *const u16, product: *mut u16) -> u32;
    fn MsiGetProductCodeA(component: *const u8, product: *mut u8) -> u32;
    fn MsiGetUserInfoW(
        product: *const u16,
        user: *mut u16,
        user_size: *mut u32,
        organization: *mut u16,
        organization_size: *mut u32,
        serial: *mut u16,
        serial_size: *mut u32,
    ) -> i32;
    fn MsiProvideQualifiedComponentW(
        component: *const u16,
        qualifier: *const u16,
        mode: u32,
        path: *mut u16,
        size: *mut u32,
    ) -> u32;
    fn MsiQueryFeatureStateW(product: *const u16, feature: *const u16) -> i32;
    fn MsiReinstallFeatureW(product: *const u16, feature: *const u16, mode: u32) -> u32;
    fn MsiSetExternalUIW(
        handler: Option<UiHandler>,
        filter: u32,
        context: *mut u8,
    ) -> Option<UiHandler>;
    fn MsiUseFeatureW(product: *const u16, feature: *const u16) -> i32;
    fn MsiUseFeatureExW(product: *const u16, feature: *const u16, mode: u32, reserved: u32) -> i32;
    fn MsiGetComponentPathA(
        product: *const u8,
        component: *const u8,
        path: *mut u8,
        size: *mut u32,
    ) -> i32;
}

/// An INSTALLUI_HANDLERW: what MsiSetExternalUIW is given and gives back.
/// Nothing calls it here (no install runs), so the two below are only
/// addresses to tell apart.
type UiHandler = extern "system" fn(context: *mut u8, message: u32, record: *const u16) -> i32;

/// Two handlers with bodies of their own, so the linker cannot fold them
/// into one address (what they return is never read: no install runs).
#[inline(never)]
extern "system" fn first_handler(_: *mut u8, _: u32, _: *const u16) -> i32 {
    0
}

#[inline(never)]
extern "system" fn second_handler(_: *mut u8, _: u32, _: *const u16) -> i32 {
    1
}

/// A handler as a number, to compare with another: 0 for none.
fn handler_address(handler: Option<UiHandler>) -> u64 {
    handler.map_or(0, |f| f as usize as u64)
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_OPEN_FAILED: u32 = 110;
const ERROR_INSTALL_PACKAGE_OPEN_FAILED: u32 = 1619;
const ERROR_INSTALL_PACKAGE_INVALID: u32 = 1620;
const ERROR_CREATE_FAILED: u32 = 1631;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_UNKNOWN_PRODUCT: u32 = 1605;
const ERROR_UNKNOWN_COMPONENT: u32 = 1607;
const INSTALLSTATE_MOREDATA: i32 = -3;
const INSTALLSTATE_INVALIDARG: i32 = -2;
const INSTALLSTATE_UNKNOWN: i32 = -1;
const INSTALLSTATE_LOCAL: i32 = 3;
const INSTALLSTATE_DEFAULT: i32 = 5;
const INSTALLLEVEL_DEFAULT: i32 = 0;
const INSTALLUILEVEL_NOCHANGE: u32 = 0;
const INSTALLUILEVEL_DEFAULT: u32 = 1;
const INSTALLUILEVEL_NONE: u32 = 2;
const INSTALLUILEVEL_FULL: u32 = 5;
const INSTALLMODE_EXISTING: u32 = -1i32 as u32;
const INSTALLMODE_NODETECTION: u32 = -2i32 as u32;
const USERINFOSTATE_INVALIDARG: i32 = -2;
const USERINFOSTATE_UNKNOWN: i32 = -1;
/// INSTALLLOGMODE_FATALEXIT | ERROR | WARNING | USER | INFO: a filter a
/// handler would be called with, kept with it and never used here.
const INSTALL_LOG_MODE: u32 = 0x3e;
/// REINSTALLMODE_FILEMISSING | MACHINEDATA | USERDATA | SHORTCUT: what a
/// program asks a reinstall for; the product is not installed, so nothing
/// is reinstalled.
const REINSTALLMODE: u32 = 0x2 | 0x40 | 0x80 | 0x100;

/// The persistence modes: a small integer passed where a string pointer
/// goes, standing for a mode and not a path (msiquery.h), so an address
/// with no provenance is exactly what each one is.
const MSIDBOPEN_READONLY: *const u16 = null();
const MSIDBOPEN_TRANSACT: *const u16 = without_provenance(1);
const MSIDBOPEN_DIRECT: *const u16 = without_provenance(2);
const MSIDBOPEN_CREATE: *const u16 = without_provenance(3);
const MSIDBOPEN_CREATEDIRECT: *const u16 = without_provenance(4);

/// A database no machine has. MsiOpenDatabaseW answers
/// ERROR_OPEN_FAILED whether or not the directory above it is there
/// (measured on Windows 11 26100: 110 for both of these), so naming a
/// directory of gala's own costs nothing here. MsiInstallProductW does
/// tell the two apart, which is why `installs` builds its paths from a
/// directory it knows is there instead.
const MISSING_DATABASE: &str = r"C:\gala\no-such-database.msi";

/// A database in a directory no machine has: a create mode cannot make
/// one there.
const MISSING_DIRECTORY_DATABASE: &str = r"C:\gala\no-such-directory\no-such-database.msi";

/// A product and a component no machine has (made-up GUIDs).
const PRODUCT: &str = "{6700E8CF-95AB-4D9C-BC2C-15840DEA7A5D}";
const COMPONENT: &str = "{A9D5E2C4-31B7-4F0E-9C6A-2E8D7B1F4A03}";

/// The component `user/msi_test/components.regseed` registers for two
/// products, each with a key path of its own, and the two products. The
/// second is stored in lower case, which is the spelling Windows hands
/// back; `SECOND_PRODUCT_UPPER` is the same product asked about in
/// upper case, which must find it all the same.
const REGISTERED_COMPONENT: &str = "{A1B2C3D4-E5F6-47A8-B9CA-0D1E2F3A4B5C}";
const FIRST_PRODUCT: &str = "{11223344-5566-4788-9A0B-C1D2E3F40506}";
const SECOND_PRODUCT: &str = "{0fedcba9-8765-4321-a0b1-c2d3e4f50607}";
const SECOND_PRODUCT_UPPER: &str = "{0FEDCBA9-8765-4321-A0B1-C2D3E4F50607}";
const FIRST_PATH: &str = r"C:\gala\msi_test\first.dll";
const SECOND_PATH: &str = r"C:\gala\msi_test\second.dll";

/// A component whose key path carries Windows Installer's `?` marker
/// right after the drive, and the path with the marker taken away.
const MARKED_COMPONENT: &str = "{BBBBBBBB-CCCC-4DDD-AEEE-FFF000111222}";
const MARKED_PATH: &str = r"C:\gala\msi_test\marked.dll";

/// A component whose key path is a registry value, not a file (the two
/// digits are the root): handed back exactly as stored.
const REGISTRY_COMPONENT: &str = "{CCCCCCCC-DDDD-4EEE-AFFF-000111222333}";
const REGISTRY_KEYPATH: &str = r"02:\Software\gala\msi_test\Version";

struct Line {
    buf: [u8; 160],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 160], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    /// An INSTALLSTATE (a signed value) that should be `want`.
    #[track_caller]
    fn state(&mut self, got: i32, want: i32) -> Result<(), u32> {
        self.ok(got == want, got as u32 as u64)
    }
}

/// `text` as a NUL-terminated UTF-16 string.
fn wide<const N: usize>(text: &str) -> [u16; N] {
    let mut out = [0u16; N];
    for (slot, b) in out.iter_mut().zip(text.bytes()) {
        *slot = u16::from(b);
    }
    out
}

/// `text` as a NUL-terminated ANSI string.
fn ansi<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (slot, b) in out.iter_mut().zip(text.bytes()) {
        *slot = b;
    }
    out
}

/// Whether `buf` holds exactly `text` and then a NUL: the spelling as
/// well as the characters, since a product code comes back in the case
/// it was registered with.
fn is_wide(buf: &[u16], text: &str) -> bool {
    let mut n = 0;
    for b in text.bytes() {
        if buf.get(n) != Some(&u16::from(b)) {
            return false;
        }
        n += 1;
    }
    buf.get(n) == Some(&0)
}

/// `is_wide` for an ANSI buffer.
fn is_ansi(buf: &[u8], text: &str) -> bool {
    let mut n = 0;
    for b in text.bytes() {
        if buf.get(n) != Some(&b) {
            return false;
        }
        n += 1;
    }
    buf.get(n) == Some(&0)
}

/// The first four characters of a string that came back, so a failure
/// line says what it got instead of only that it did not match.
fn head(buf: &[u16]) -> u64 {
    buf.iter().take(4).fold(0u64, |acc, &u| (acc << 16) | u64::from(u))
}

/// `head` for an ANSI buffer.
fn head_ansi(buf: &[u8]) -> u64 {
    buf.iter().take(4).fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

/// A line printed where a check cannot be made, so a run that skipped
/// one says so instead of passing quietly.
fn info(what: &[u8]) {
    Line::new().s(NAME.as_bytes()).s(b": info ").s(what).s(b"\r\n").print();
}

/// Whether this runs on gala: no ntdll is loaded, or the loaded one is
/// gala's (it exports GalaConsoleCreate), as `ntrt::on_gala` decides.
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleW(wide::<6>("ntdll").as_ptr());
        ntdll == 0 || GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()) != 0
    }
}

/// A NUL-terminated path: `directory` itself, or `tail` inside it.
/// `directory` carries no separator of its own; None if the result
/// would not fit in `N` units, the NUL included.
fn path_in<const N: usize>(directory: &[u16], tail: Option<&str>) -> Option<[u16; N]> {
    let tail = tail.unwrap_or("");
    let end = if tail.is_empty() { directory.len() } else { directory.len() + 1 + tail.len() };
    if end + 1 > N {
        return None;
    }
    let mut out = [0u16; N];
    out[..directory.len()].copy_from_slice(directory);
    if !tail.is_empty() {
        out[directory.len()] = u16::from(b'\\');
        for (slot, b) in out[directory.len() + 1..].iter_mut().zip(tail.bytes()) {
            *slot = u16::from(b);
        }
    }
    Some(out)
}

/// The ordinals setup.exe, integrator.exe and Word's mso chain import:
/// GetProcAddress by ordinal is the export of that name.
fn ordinals(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: a NUL-terminated name.
    let module = unsafe { LoadLibraryW(wide::<8>("msi.dll").as_ptr()) };
    // SAFETY: plain call.
    c.ok(module != 0, u64::from(unsafe { GetLastError() }))?;
    let named: [(u16, &core::ffi::CStr); 22] = [
        (8, c"MsiCloseHandle"),
        (37, c"MsiEnumClientsW"),
        (39, c"MsiEnumComponentQualifiersW"),
        (45, c"MsiEnumProductsW"),
        (88, c"MsiInstallProductW"),
        (90, c"MsiLocateComponentW"),
        (92, c"MsiOpenDatabaseW"),
        (113, c"MsiQueryProductStateW"),
        (141, c"MsiSetInternalUI"),
        (173, c"MsiGetComponentPathW"),
        (190, c"MsiConfigureProductExW"),
        (203, c"MsiProvideQualifiedComponentExW"),
        (65, c"MsiGetProductCodeA"),
        (66, c"MsiGetProductCodeW"),
        (82, c"MsiGetUserInfoW"),
        (109, c"MsiProvideQualifiedComponentW"),
        (111, c"MsiQueryFeatureStateW"),
        (129, c"MsiReinstallFeatureW"),
        (137, c"MsiSetExternalUIW"),
        (155, c"MsiUseFeatureW"),
        (172, c"MsiGetComponentPathA"),
        (193, c"MsiUseFeatureExW"),
    ];
    for (ordinal, name) in named.into_iter().chain(db::ORDINALS) {
        // SAFETY: a loaded module; an ordinal (MAKEINTRESOURCE) and a name.
        let (by_ordinal, by_name) = unsafe {
            (
                GetProcAddress(module, usize::from(ordinal) as *const u8),
                GetProcAddress(module, name.as_ptr().cast()),
            )
        };
        c.ok(by_name != 0 && by_ordinal == by_name, u64::from(ordinal))?;
    }
    Ok(())
}

fn handles_and_ui(c: &mut Checks) -> Result<(), u32> {
    // SAFETY: documented calls with our arguments.
    unsafe {
        c.eq(MsiCloseHandle(0).into(), ERROR_SUCCESS.into())?;
        c.eq(MsiCloseHandle(0x1234_5678).into(), ERROR_INVALID_HANDLE.into())?;

        c.eq(
            MsiSetInternalUI(INSTALLUILEVEL_FULL, null_mut()).into(),
            INSTALLUILEVEL_DEFAULT.into(),
        )?;
        c.eq(
            MsiSetInternalUI(INSTALLUILEVEL_DEFAULT, null_mut()).into(),
            INSTALLUILEVEL_FULL.into(),
        )?;
        c.eq(
            MsiSetInternalUI(INSTALLUILEVEL_NOCHANGE, null_mut()).into(),
            INSTALLUILEVEL_DEFAULT.into(),
        )?;
        c.eq(MsiSetInternalUI(0xdead_beef, null_mut()).into(), INSTALLUILEVEL_NOCHANGE.into())?;
        // An invalid level changes nothing but its known flags: Windows
        // leaves DEFAULT with 0xdeadbeef's UACONLY | ENDDIALOG |
        // PROGRESSONLY | HIDECANCEL (0x2e0). The window: swapped with the
        // previous one (what a process starts with is not documented, so
        // only the swap is checked).
        let mut window = 0x1_0000usize;
        c.eq(
            MsiSetInternalUI(INSTALLUILEVEL_NONE, &mut window).into(),
            (INSTALLUILEVEL_DEFAULT | 0x2e0).into(),
        )?;
        let mut back = 0usize;
        c.eq(
            MsiSetInternalUI(INSTALLUILEVEL_DEFAULT, &mut back).into(),
            INSTALLUILEVEL_NONE.into(),
        )?;
        c.eq(back as u64, 0x1_0000)?;
    }
    Ok(())
}

fn products(c: &mut Checks) -> Result<(), u32> {
    let product = wide::<39>(PRODUCT);
    let empty = [0u16; 1];
    let garbage = wide::<8>("garbage");
    let unbraced = wide::<37>("6700E8CF-95AB-4D9C-BC2C-15840DEA7A5D");
    // SAFETY: documented calls with our arguments.
    unsafe {
        SetLastError(0xdead_beef);
        c.state(MsiQueryProductStateW(null()), INSTALLSTATE_INVALIDARG)?;
        // Windows clears the last error here too (the CI runner's answer).
        c.eq(GetLastError().into(), ERROR_SUCCESS.into())?;
        c.state(MsiQueryProductStateW(empty.as_ptr()), INSTALLSTATE_INVALIDARG)?;
        c.state(MsiQueryProductStateW(garbage.as_ptr()), INSTALLSTATE_INVALIDARG)?;
        c.state(MsiQueryProductStateW(unbraced.as_ptr()), INSTALLSTATE_INVALIDARG)?;
        SetLastError(0xdead_beef);
        c.state(MsiQueryProductStateW(product.as_ptr()), INSTALLSTATE_UNKNOWN)?;
        c.eq(GetLastError().into(), ERROR_SUCCESS.into())?;

        c.eq(MsiEnumProductsW(0, null_mut()).into(), ERROR_INVALID_PARAMETER.into())?;
        let mut index = 0;
        loop {
            let mut guid = [0xffffu16; 39];
            let r = MsiEnumProductsW(index, guid.as_mut_ptr());
            if r == ERROR_NO_MORE_ITEMS {
                break;
            }
            c.eq(r.into(), ERROR_SUCCESS.into())?;
            let braced = guid[0] == u16::from(b'{') && guid[37] == u16::from(b'}') && guid[38] == 0;
            c.ok(braced, index.into())?;
            index += 1;
            c.ok(index < 10_000, index.into())?;
        }

        c.eq(
            MsiConfigureProductExW(null(), INSTALLLEVEL_DEFAULT, INSTALLSTATE_DEFAULT, null())
                .into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiConfigureProductExW(
                garbage.as_ptr(),
                INSTALLLEVEL_DEFAULT,
                INSTALLSTATE_DEFAULT,
                null(),
            )
            .into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiConfigureProductExW(
                product.as_ptr(),
                INSTALLLEVEL_DEFAULT,
                INSTALLSTATE_DEFAULT,
                null(),
            )
            .into(),
            ERROR_UNKNOWN_PRODUCT.into(),
        )?;
    }
    Ok(())
}

fn components(c: &mut Checks) -> Result<(), u32> {
    let product = wide::<39>(PRODUCT);
    let component = wide::<39>(COMPONENT);
    let short = wide::<34>("{00000000-0000-0000-000000000000}");
    let qualifier = wide::<10>("qualifier");
    // A qualifier shaped like the ones Office asks about (`x64\1033`),
    // with a quote as well: the two characters a ledger row's name may
    // not carry, which the row has to say what was asked about despite.
    let awkward = wide::<10>("x64\\10\"33");
    let mut path = [0u16; 260];
    // SAFETY: documented calls with our arguments.
    unsafe {
        let mut size = 260u32;
        c.state(
            MsiGetComponentPathW(null(), component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetComponentPathW(product.as_ptr(), null(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetComponentPathW(product.as_ptr(), short.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetComponentPathW(
                product.as_ptr(),
                component.as_ptr(),
                path.as_mut_ptr(),
                null_mut(),
            ),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetComponentPathW(product.as_ptr(), component.as_ptr(), null_mut(), &mut size),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.state(
            MsiGetComponentPathW(
                product.as_ptr(),
                component.as_ptr(),
                path.as_mut_ptr(),
                &mut size,
            ),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.eq(size.into(), 260)?;

        c.state(
            MsiLocateComponentW(null(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiLocateComponentW(component.as_ptr(), path.as_mut_ptr(), null_mut()),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiLocateComponentW(component.as_ptr(), null_mut(), &mut size),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.state(
            MsiLocateComponentW(component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.eq(size.into(), 260)?;

        c.eq(
            MsiProvideQualifiedComponentExW(
                component.as_ptr(),
                qualifier.as_ptr(),
                INSTALLMODE_EXISTING,
                product.as_ptr(),
                0,
                0,
                path.as_mut_ptr(),
                &mut size,
            )
            .into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;
        c.eq(
            MsiProvideQualifiedComponentExW(
                component.as_ptr(),
                awkward.as_ptr(),
                INSTALLMODE_EXISTING,
                product.as_ptr(),
                0,
                0,
                path.as_mut_ptr(),
                &mut size,
            )
            .into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;

        let (mut qualifier_buf, mut data) = ([0u16; 64], [0u16; 64]);
        let (mut qualifier_size, mut data_size) = (64u32, 64u32);
        c.eq(
            MsiEnumComponentQualifiersW(
                null(),
                0,
                qualifier_buf.as_mut_ptr(),
                &mut qualifier_size,
                data.as_mut_ptr(),
                &mut data_size,
            )
            .into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiEnumComponentQualifiersW(
                component.as_ptr(),
                0,
                qualifier_buf.as_mut_ptr(),
                &mut qualifier_size,
                data.as_mut_ptr(),
                &mut data_size,
            )
            .into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;
    }
    Ok(())
}

/// The components `components.regseed` registers. This is what Office's
/// own resource loader asks msi.dll for: the install path of the
/// component whose key file is WINWORD.EXE, which is its own directory
/// (ROADMAP OF). Only gala is given the fixture, so on another machine
/// this prints a line and checks nothing.
fn registered(c: &mut Checks) -> Result<(), u32> {
    if !on_gala() {
        info(b"registered components skipped: the fixture is gala's registry");
        return Ok(());
    }
    let component = wide::<39>(REGISTERED_COMPONENT);
    let first = wide::<39>(FIRST_PRODUCT);
    let second = wide::<39>(SECOND_PRODUCT);
    let second_upper = wide::<39>(SECOND_PRODUCT_UPPER);
    let marked = wide::<39>(MARKED_COMPONENT);
    let in_registry = wide::<39>(REGISTRY_COMPONENT);
    let mut product = [0u16; 39];
    let mut path = [0u16; 260];
    let mut size;
    // SAFETY: documented calls with our arguments.
    unsafe {
        // A component that is registered has a product code, in the
        // case it was registered with. Which of the two clients it is
        // is not laid down, so either stands.
        c.eq(
            MsiGetProductCodeW(component.as_ptr(), product.as_mut_ptr()).into(),
            ERROR_SUCCESS.into(),
        )?;
        c.ok(
            is_wide(&product, FIRST_PRODUCT) || is_wide(&product, SECOND_PRODUCT),
            head(&product),
        )?;

        // Both clients, once each, and nothing past them. Their order
        // is not laid down either, so the pair is read as a set.
        let mut clients = [[0u16; 39]; 2];
        for (index, client) in [0u32, 1].into_iter().zip(clients.iter_mut()) {
            c.eq(
                MsiEnumClientsW(component.as_ptr(), index, client.as_mut_ptr()).into(),
                ERROR_SUCCESS.into(),
            )?;
        }
        let both = (is_wide(&clients[0], FIRST_PRODUCT) && is_wide(&clients[1], SECOND_PRODUCT))
            || (is_wide(&clients[0], SECOND_PRODUCT) && is_wide(&clients[1], FIRST_PRODUCT));
        c.ok(both, head(&clients[0]))?;
        c.eq(
            MsiEnumClientsW(component.as_ptr(), 2, product.as_mut_ptr()).into(),
            ERROR_NO_MORE_ITEMS.into(),
        )?;

        // Each product's own key path, which is what proves the lookup
        // picked by product instead of taking the first value it found.
        size = 260;
        c.state(
            MsiGetComponentPathW(first.as_ptr(), component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, FIRST_PATH), head(&path))?;
        c.eq(size.into(), FIRST_PATH.len() as u64)?;
        size = 260;
        c.state(
            MsiGetComponentPathW(second.as_ptr(), component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, SECOND_PATH), head(&path))?;
        c.eq(size.into(), SECOND_PATH.len() as u64)?;

        // The same product in upper case is the same product: the codes
        // a program asks about are matched without regard to case.
        size = 260;
        c.state(
            MsiGetComponentPathW(
                second_upper.as_ptr(),
                component.as_ptr(),
                path.as_mut_ptr(),
                &mut size,
            ),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, SECOND_PATH), head(&path))?;

        // A size too small is the whole length; no buffer at all is the
        // whole length and the component is local all the same.
        size = 8;
        c.state(
            MsiGetComponentPathW(first.as_ptr(), component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_MOREDATA,
        )?;
        c.eq(size.into(), FIRST_PATH.len() as u64)?;
        size = 0;
        c.state(
            MsiGetComponentPathW(first.as_ptr(), component.as_ptr(), null_mut(), &mut size),
            INSTALLSTATE_LOCAL,
        )?;
        c.eq(size.into(), FIRST_PATH.len() as u64)?;

        // Without a product: whichever client the component is found
        // through, so both paths stand.
        size = 260;
        c.state(
            MsiLocateComponentW(component.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, FIRST_PATH) || is_wide(&path, SECOND_PATH), head(&path))?;

        // The `?` marker right after the drive is taken away.
        size = 260;
        c.state(
            MsiGetComponentPathW(first.as_ptr(), marked.as_ptr(), path.as_mut_ptr(), &mut size),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, MARKED_PATH), head(&path))?;
        c.eq(size.into(), MARKED_PATH.len() as u64)?;

        // A key path that names a registry value, not a file, comes
        // back exactly as stored.
        size = 260;
        c.state(
            MsiGetComponentPathW(
                first.as_ptr(),
                in_registry.as_ptr(),
                path.as_mut_ptr(),
                &mut size,
            ),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_wide(&path, REGISTRY_KEYPATH), head(&path))?;
        c.eq(size.into(), REGISTRY_KEYPATH.len() as u64)?;

        // The ANSI forms answer as the wide ones do.
        let component_a = ansi::<39>(REGISTERED_COMPONENT);
        let first_a = ansi::<39>(FIRST_PRODUCT);
        let mut product_a = [0u8; 39];
        let mut path_a = [0u8; 260];
        c.eq(
            MsiGetProductCodeA(component_a.as_ptr(), product_a.as_mut_ptr()).into(),
            ERROR_SUCCESS.into(),
        )?;
        c.ok(
            is_ansi(&product_a, FIRST_PRODUCT) || is_ansi(&product_a, SECOND_PRODUCT),
            head_ansi(&product_a),
        )?;
        size = 260;
        c.state(
            MsiGetComponentPathA(
                first_a.as_ptr(),
                component_a.as_ptr(),
                path_a.as_mut_ptr(),
                &mut size,
            ),
            INSTALLSTATE_LOCAL,
        )?;
        c.ok(is_ansi(&path_a, FIRST_PATH), head_ansi(&path_a))?;
        c.eq(size.into(), FIRST_PATH.len() as u64)?;
    }
    Ok(())
}

/// What Word's shared code (the mso chain) delay-loads: the external UI
/// handler, the feature queries, the user information, a component's
/// clients and product, and the ANSI forms of two functions the W side
/// already has. Nothing here is installed, which is what makes these
/// answers safe to ask of the host's own Windows as well as of gala.
fn office(c: &mut Checks) -> Result<(), u32> {
    let product = wide::<39>(PRODUCT);
    let component = wide::<39>(COMPONENT);
    let feature = wide::<8>("Feature");
    let garbage = wide::<8>("garbage");
    let empty = [0u16; 1];
    let qualifier = wide::<10>("qualifier");
    let mut path = [0u16; 260];
    let mut size;
    // SAFETY: documented calls with our arguments.
    unsafe {
        // The external UI handler: given back the next time, and taken
        // away by a NULL one. A process has none to begin with.
        c.eq(
            handler_address(MsiSetExternalUIW(Some(first_handler), INSTALL_LOG_MODE, null_mut())),
            0,
        )?;
        c.eq(
            handler_address(MsiSetExternalUIW(Some(second_handler), INSTALL_LOG_MODE, null_mut())),
            first_handler as UiHandler as usize as u64,
        )?;
        c.eq(
            handler_address(MsiSetExternalUIW(None, 0, null_mut())),
            second_handler as UiHandler as usize as u64,
        )?;
        c.eq(handler_address(MsiSetExternalUIW(None, 0, null_mut())), 0)?;

        // The features of a product nothing installed.
        c.state(MsiQueryFeatureStateW(null(), feature.as_ptr()), INSTALLSTATE_INVALIDARG)?;
        c.state(MsiQueryFeatureStateW(product.as_ptr(), null()), INSTALLSTATE_INVALIDARG)?;
        c.state(
            MsiQueryFeatureStateW(garbage.as_ptr(), feature.as_ptr()),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(MsiQueryFeatureStateW(product.as_ptr(), feature.as_ptr()), INSTALLSTATE_UNKNOWN)?;
        c.state(MsiUseFeatureW(null(), feature.as_ptr()), INSTALLSTATE_INVALIDARG)?;
        c.state(MsiUseFeatureW(product.as_ptr(), null()), INSTALLSTATE_INVALIDARG)?;
        c.state(MsiUseFeatureW(product.as_ptr(), feature.as_ptr()), INSTALLSTATE_UNKNOWN)?;
        // The Ex form takes an install mode, and measured on Windows it
        // is the one place these calls differ: INSTALLMODE_EXISTING, which
        // MsiProvideQualifiedComponentExW takes, is INSTALLSTATE_INVALIDARG
        // here, while INSTALLMODE_NODETECTION -- the mode msiquery.h
        // documents for it -- answers for the product as the plain form
        // does.
        c.state(
            MsiUseFeatureExW(product.as_ptr(), feature.as_ptr(), INSTALLMODE_EXISTING, 0),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.state(
            MsiUseFeatureExW(product.as_ptr(), feature.as_ptr(), INSTALLMODE_NODETECTION, 0),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.state(
            MsiUseFeatureExW(null(), feature.as_ptr(), INSTALLMODE_NODETECTION, 0),
            INSTALLSTATE_INVALIDARG,
        )?;
        c.eq(
            MsiReinstallFeatureW(null(), feature.as_ptr(), REINSTALLMODE).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiReinstallFeatureW(product.as_ptr(), null(), REINSTALLMODE).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiReinstallFeatureW(product.as_ptr(), feature.as_ptr(), REINSTALLMODE).into(),
            ERROR_UNKNOWN_PRODUCT.into(),
        )?;

        // Who the product was registered to.
        let (mut user, mut organization, mut serial) = ([0u16; 64], [0u16; 64], [0u16; 64]);
        let (mut user_size, mut organization_size, mut serial_size) = (64u32, 64u32, 64u32);
        c.state(
            MsiGetUserInfoW(
                null(),
                user.as_mut_ptr(),
                &mut user_size,
                organization.as_mut_ptr(),
                &mut organization_size,
                serial.as_mut_ptr(),
                &mut serial_size,
            ),
            USERINFOSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetUserInfoW(
                garbage.as_ptr(),
                user.as_mut_ptr(),
                &mut user_size,
                organization.as_mut_ptr(),
                &mut organization_size,
                serial.as_mut_ptr(),
                &mut serial_size,
            ),
            USERINFOSTATE_INVALIDARG,
        )?;
        c.state(
            MsiGetUserInfoW(
                product.as_ptr(),
                user.as_mut_ptr(),
                &mut user_size,
                organization.as_mut_ptr(),
                &mut organization_size,
                serial.as_mut_ptr(),
                &mut serial_size,
            ),
            USERINFOSTATE_UNKNOWN,
        )?;
        // A buffer whose size it was not given is refused.
        c.state(
            MsiGetUserInfoW(
                product.as_ptr(),
                user.as_mut_ptr(),
                null_mut(),
                organization.as_mut_ptr(),
                &mut organization_size,
                serial.as_mut_ptr(),
                &mut serial_size,
            ),
            USERINFOSTATE_INVALIDARG,
        )?;

        // A component's clients and the product that installed it.
        let mut client = [0u16; 39];
        c.eq(
            MsiEnumClientsW(null(), 0, client.as_mut_ptr()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiEnumClientsW(component.as_ptr(), 0, null_mut()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiEnumClientsW(component.as_ptr(), 0, client.as_mut_ptr()).into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;
        c.eq(
            MsiGetProductCodeW(null(), client.as_mut_ptr()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiGetProductCodeW(component.as_ptr(), null_mut()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiGetProductCodeW(empty.as_ptr(), client.as_mut_ptr()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiGetProductCodeW(component.as_ptr(), client.as_mut_ptr()).into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;

        // A qualified component without the product the Ex form takes.
        size = 260;
        c.eq(
            MsiProvideQualifiedComponentW(
                null(),
                qualifier.as_ptr(),
                INSTALLMODE_EXISTING,
                path.as_mut_ptr(),
                &mut size,
            )
            .into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(
            MsiProvideQualifiedComponentW(
                component.as_ptr(),
                qualifier.as_ptr(),
                INSTALLMODE_EXISTING,
                path.as_mut_ptr(),
                &mut size,
            )
            .into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;

        // The ANSI forms: the same answers, asked with narrow strings.
        let (product_a, component_a) = (ansi::<39>(PRODUCT), ansi::<39>(COMPONENT));
        let mut product_code = [0u8; 39];
        c.eq(
            MsiGetProductCodeA(component_a.as_ptr(), product_code.as_mut_ptr()).into(),
            ERROR_UNKNOWN_COMPONENT.into(),
        )?;
        c.eq(
            MsiGetProductCodeA(null(), product_code.as_mut_ptr()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        let mut narrow_path = [0u8; 260];
        size = 260;
        c.state(
            MsiGetComponentPathA(
                product_a.as_ptr(),
                component_a.as_ptr(),
                narrow_path.as_mut_ptr(),
                &mut size,
            ),
            INSTALLSTATE_UNKNOWN,
        )?;
        c.eq(size.into(), 260)?;
        c.state(
            MsiGetComponentPathA(null(), component_a.as_ptr(), narrow_path.as_mut_ptr(), &mut size),
            INSTALLSTATE_INVALIDARG,
        )?;
    }
    Ok(())
}

/// MsiOpenDatabaseW (#92), which integrator.exe imports: no database
/// opens here. Windows gives the same answer for a path that is not
/// there and for a file that is not an installer database, whichever
/// mode that only opens is asked, and ERROR_CREATE_FAILED for a create
/// mode that cannot create one. It sets the handle to 0 before it looks
/// at the path, so only the call it refuses for the pointer itself (a
/// NULL path) leaves the handle as it was.
fn databases(c: &mut Checks) -> Result<(), u32> {
    let missing = wide::<29>(MISSING_DATABASE);
    let uncreatable = wide::<47>(MISSING_DIRECTORY_DATABASE);
    let empty = [0u16; 1];
    let mut own = [0u16; 260];
    // SAFETY: our buffer, its length in units.
    let n = unsafe { GetModuleFileNameW(0, own.as_mut_ptr(), own.len() as u32) };
    c.ok(n > 0 && (n as usize) < own.len(), u64::from(n))?;
    let mut handle;
    // SAFETY: documented calls with our arguments.
    unsafe {
        handle = 0xdead_beef;
        c.eq(
            MsiOpenDatabaseW(null(), MSIDBOPEN_READONLY, &mut handle).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(handle.into(), 0xdead_beef)?;

        handle = 0xdead_beef;
        c.eq(
            MsiOpenDatabaseW(empty.as_ptr(), MSIDBOPEN_READONLY, &mut handle).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;
        c.eq(handle.into(), 0)?;

        c.eq(
            MsiOpenDatabaseW(missing.as_ptr(), MSIDBOPEN_READONLY, null_mut()).into(),
            ERROR_INVALID_PARAMETER.into(),
        )?;

        for mode in [MSIDBOPEN_READONLY, MSIDBOPEN_TRANSACT, MSIDBOPEN_DIRECT] {
            handle = 0xdead_beef;
            c.eq(
                MsiOpenDatabaseW(missing.as_ptr(), mode, &mut handle).into(),
                ERROR_OPEN_FAILED.into(),
            )?;
            c.eq(handle.into(), 0)?;
        }

        for mode in [MSIDBOPEN_CREATE, MSIDBOPEN_CREATEDIRECT] {
            handle = 0xdead_beef;
            c.eq(
                MsiOpenDatabaseW(uncreatable.as_ptr(), mode, &mut handle).into(),
                ERROR_CREATE_FAILED.into(),
            )?;
            c.eq(handle.into(), 0)?;
        }

        // This program's own image: a file that is there and is not a
        // database.
        handle = 0xdead_beef;
        c.eq(
            MsiOpenDatabaseW(own.as_ptr(), MSIDBOPEN_READONLY, &mut handle).into(),
            ERROR_OPEN_FAILED.into(),
        )?;
        c.eq(handle.into(), 0)?;
    }
    Ok(())
}

/// MsiInstallProductW (#88), which integrator.exe imports: nothing is
/// installed here. Every path named is one no package could be read
/// from, so the call is refused before an install could begin -- which
/// is what makes these answers safe to ask of the host's own Windows
/// (and of CI's runner) as well as of gala. Windows tells apart what the
/// path failed on: the file, its directory, that it is a directory, and
/// that it is a file which is not a package.
///
/// They are all built inside the directory this program was loaded
/// from, which is there wherever the program runs at all. Whether the
/// directory is there is exactly what tells ERROR_FILE_NOT_FOUND from
/// ERROR_PATH_NOT_FOUND, so a path under a hard-coded `C:\gala` would
/// ask the host, not msi.dll: gala lays that directory down and a
/// machine this project has run on has one, while a stock Windows has
/// none and answers ERROR_PATH_NOT_FOUND for every path in it.
fn installs(c: &mut Checks) -> Result<(), u32> {
    let empty = [0u16; 1];
    let mut own = [0u16; 260];
    // SAFETY: our buffer, its length in units.
    let n = unsafe { GetModuleFileNameW(0, own.as_mut_ptr(), own.len() as u32) };
    c.ok(n > 0 && (n as usize) < own.len(), u64::from(n))?;
    let separator = own[..n as usize].iter().rposition(|&u| u == u16::from(b'\\'));
    let paths = (
        separator.and_then(|i| path_in::<320>(&own[..i], Some("no-such-database.msi"))),
        separator.and_then(|i| {
            path_in::<320>(&own[..i], Some(r"no-such-directory\no-such-database.msi"))
        }),
        separator.and_then(|i| path_in::<320>(&own[..i], None)),
    );
    let (Some(missing), Some(missing_directory), Some(directory)) = paths else {
        return c.ok(false, u64::from(n));
    };
    // SAFETY: documented calls with our arguments; a NULL command line
    // is a package installed with no properties set.
    unsafe {
        c.eq(MsiInstallProductW(null(), null()).into(), ERROR_INVALID_PARAMETER.into())?;
        c.eq(MsiInstallProductW(empty.as_ptr(), null()).into(), ERROR_PATH_NOT_FOUND.into())?;
        c.eq(MsiInstallProductW(missing.as_ptr(), null()).into(), ERROR_FILE_NOT_FOUND.into())?;
        // The command line makes no difference to a path that fails.
        c.eq(
            MsiInstallProductW(missing.as_ptr(), empty.as_ptr()).into(),
            ERROR_FILE_NOT_FOUND.into(),
        )?;
        c.eq(
            MsiInstallProductW(missing_directory.as_ptr(), null()).into(),
            ERROR_PATH_NOT_FOUND.into(),
        )?;
        c.eq(
            MsiInstallProductW(directory.as_ptr(), null()).into(),
            ERROR_INSTALL_PACKAGE_OPEN_FAILED.into(),
        )?;
        // This program's own image: a file that is there and is not a
        // package.
        c.eq(
            MsiInstallProductW(own.as_ptr(), null()).into(),
            ERROR_INSTALL_PACKAGE_INVALID.into(),
        )?;
    }
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    ordinals(&mut c)?;
    handles_and_ui(&mut c)?;
    products(&mut c)?;
    components(&mut c)?;
    registered(&mut c)?;
    office(&mut c)?;
    databases(&mut c)?;
    installs(&mut c)?;
    db::reading(&mut c)?;
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
