//! Pagefile-backed sections and views, with results expected to match real
//! Windows; among them which protection goes with which: a section's with
//! its views', a view's with what its pages are changed to, a handle's
//! access with the view it maps (`protections`). Prints `section_test: ok`
//! or exits with the failing check.

#![no_std]
#![no_main]

use ntrt::*;

const MEM_MAPPED: u32 = 0x4_0000;
const STATUS_NOT_MAPPED_VIEW: NtStatus = 0xc000_0019;
const STATUS_UNABLE_TO_DELETE_SECTION: NtStatus = 0xc000_001b;
const STATUS_INVALID_VIEW_SIZE: NtStatus = 0xc000_001f;
const STATUS_SECTION_PROTECTION: NtStatus = 0xc000_004e;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_NOCACHE: u32 = 0x200;

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("section_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn peek(addr: usize) -> u64 {
    // SAFETY: callers only pass addresses inside mapped views.
    unsafe { (addr as *const u64).read_volatile() }
}

fn poke(addr: usize, v: u64) {
    // SAFETY: callers only pass addresses inside writable views.
    unsafe { (addr as *mut u64).write_volatile(v) }
}

const PEB_SESSION_ID: usize = 0x2c0;

/// The caller's session's BaseNamedObjects followed by `rest`:
/// `\BaseNamedObjects` in session 0, `\Sessions\<n>\BaseNamedObjects`
/// in session n. Outside session 0 an ordinary user may not create sections
/// in the global directory (SeCreateGlobalPrivilege) (STATUS_ACCESS_DENIED on Windows).
fn session_bno(rest: &str) -> ([u16; 160], usize) {
    // SAFETY: SessionId in the PEB.
    let session = unsafe { *(peb().add(PEB_SESSION_ID) as *const u32) };
    let mut digits = [0u8; 10];
    let (mut v, mut k) = (session, 10);
    loop {
        k -= 1;
        digits[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let prefix: [&[u8]; 3] =
        if session == 0 { [b"", b"", b""] } else { [b"\\Sessions\\", &digits[k..], b""] };
    let mut path = [0u16; 160];
    let mut n = 0;
    for part in prefix.into_iter().chain([&b"\\BaseNamedObjects"[..], rest.as_bytes()]) {
        for &b in part {
            path[n] = u16::from(b);
            n += 1;
        }
    }
    (path, n)
}

/// Every protection, and which of them (a bit each, the lowest for
/// PAGE_NOACCESS) go with it: a section's, for its views; a view's, for
/// what its pages are changed to. A copy-on-write one only reads the
/// section, and to execute is not to read.
const GOES_WITH: [(u32, u8); 8] = [
    (PAGE_NOACCESS, 0b0000_0001),
    (PAGE_READONLY, 0b0000_1011),
    (PAGE_READWRITE, 0b0000_1111),
    (PAGE_WRITECOPY, 0b0000_1011),
    (PAGE_EXECUTE, 0b0001_0001),
    (PAGE_EXECUTE_READ, 0b1011_1011),
    (PAGE_EXECUTE_READWRITE, 0b1111_1111),
    (PAGE_EXECUTE_WRITECOPY, 0b1011_1011),
];

/// A section handle's access (SECTION_QUERY 1, SECTION_MAP_WRITE 2,
/// SECTION_MAP_READ 4, SECTION_MAP_EXECUTE 8) and the protections it maps
/// views with, as above. To map a view for writing takes no
/// SECTION_MAP_READ, though the view can be read.
const ACCESS_MAPS: [(u32, u8); 8] = [
    (1, 0),
    (2, 0b0000_0100),
    (4, 0b0000_1011),
    (8, 0b0001_0000),
    (2 | 4, 0b0000_1111),
    (4 | 8, 0b1011_1011),
    (2 | 8, 0b0101_0100),
    (2 | 4 | 8, 0b1111_1111),
];

fn protections(c: &mut Checks) -> Result<(), u32> {
    let status = |allowed: u8, i: usize, refused: NtStatus| {
        u64::from(if allowed & 1 << i != 0 { STATUS_SUCCESS } else { refused })
    };
    let all = |i: usize| GOES_WITH[i].0;
    for (made, views) in GOES_WITH {
        // No section is made with PAGE_NOACCESS or PAGE_EXECUTE here.
        if matches!(made, PAGE_NOACCESS | PAGE_EXECUTE) {
            continue;
        }
        let (st, section) = create_section(None, Some(0x1000), made);
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        for i in 0..8 {
            let (st, view, _) = map_view(section, 0, 0, all(i));
            c.eq(st.into(), status(views, i, STATUS_SECTION_PROTECTION))?;
            if st == STATUS_SUCCESS {
                c.eq(query(view).1.allocation_protect.into(), all(i).into())?;
                unmap_view(view);
            }
        }
        close(section);
    }
    let (_, section) = create_section(None, Some(0x1000), PAGE_EXECUTE_READWRITE);
    for (mapped, changes) in GOES_WITH {
        let (st, view, _) = map_view(section, 0, 0, mapped);
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        for i in 0..8 {
            let (st, _) = protect(view, 0x1000, all(i));
            c.eq(st.into(), status(changes, i, STATUS_SECTION_PROTECTION))?;
        }
        unmap_view(view);
    }
    for (access, maps) in ACCESS_MAPS {
        let (st, copy) = duplicate_with(section, access);
        c.eq(st.into(), STATUS_SUCCESS.into())?;
        for i in 0..8 {
            let (st, view, _) = map_view(copy, 0, 0, all(i));
            c.eq(st.into(), status(maps, i, STATUS_ACCESS_DENIED))?;
            unmap_view(view);
        }
        close(copy);
    }
    // What is written to a view that copies stays in it, in a section for
    // reading too.
    let (_, read) = create_section(None, Some(0x1000), PAGE_READONLY);
    let (_, copies, _) = map_view(read, 0, 0, PAGE_WRITECOPY);
    let (_, view, _) = map_view(read, 0, 0, PAGE_READONLY);
    poke(copies, 0x99);
    c.eq(peek(copies), 0x99)?;
    c.eq(peek(view), 0)?;
    c.eq(protect(view, 0x1000, PAGE_WRITECOPY).0.into(), STATUS_SUCCESS.into())?;
    poke(view, 0x55);
    c.eq(peek(copies), 0x99)?;
    let (_, third, _) = map_view(read, 0, 0, PAGE_READONLY);
    c.eq(peek(third), 0)?;
    c.eq(protect(view, 0x1000, PAGE_READWRITE).0.into(), STATUS_SECTION_PROTECTION.into())?;
    for v in [copies, view, third] {
        unmap_view(v);
    }
    close(read);
    close(section);
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    protections(&mut c)?;
    let ok = u64::from(STATUS_SUCCESS);

    // Size is required for pagefile-backed sections.
    c.eq(create_section(None, None, PAGE_READWRITE).0.into(), STATUS_INVALID_PARAMETER_4.into())?;

    let (st, sec) = create_section(None, Some(0x3000), PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    c.eq(query_section(sec).0.into(), ok)?;
    c.eq(query_section(sec).1.into(), SEC_COMMIT.into())?;
    c.eq(query_section(sec).2, 0x3000)?;

    // Two views of the same memory.
    let (st, a, size) = map_view(sec, 0, 0, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    c.eq((a % 0x10000) as u64, 0)?;
    c.eq(size as u64, 0x3000)?;
    let (st, b, _) = map_view(sec, 0, 0, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    c.ok(a != b, b as u64)?;
    c.eq(peek(a + 0x2ff8), 0)?;
    poke(a, 0x1111);
    poke(a + 0x2000, 0x2222);
    c.eq(peek(b), 0x1111)?;
    c.eq(peek(b + 0x2000), 0x2222)?;
    poke(b + 0x1000, 0x3333);
    c.eq(peek(a + 0x1000), 0x3333)?;

    let (st, mbi) = query(a + 0x10);
    c.eq(st.into(), ok)?;
    c.eq(mbi.kind.into(), MEM_MAPPED.into())?;
    c.eq(mbi.state.into(), MEM_COMMIT.into())?;
    c.eq(mbi.protect.into(), PAGE_READWRITE.into())?;
    c.eq(mbi.allocation_base as u64, a as u64)?;
    c.eq(mbi.region_size as u64, 0x3000)?;

    // A read-only view sees the same data.
    let (st, r, _) = map_view(sec, 0, 0, PAGE_READONLY);
    c.eq(st.into(), ok)?;
    c.eq(peek(r + 0x1000), 0x3333)?;
    c.eq(query(r).1.protect.into(), PAGE_READONLY.into())?;

    // Views are not freed with NtFreeVirtualMemory.
    c.eq(free(a, 0, MEM_RELEASE).0.into(), STATUS_UNABLE_TO_DELETE_SECTION.into())?;

    // Unmapping one view leaves the others; views outlive the handle.
    c.eq(unmap_view(a + 0x1234).into(), ok)?;
    c.eq(query(a).1.state.into(), MEM_FREE.into())?;
    c.eq(unmap_view(a).into(), STATUS_NOT_MAPPED_VIEW.into())?;
    c.eq(close(sec).into(), ok)?;
    c.eq(peek(b), 0x1111)?;
    poke(b + 8, 0x4444);
    c.eq(peek(r + 8), 0x4444)?;
    c.eq(unmap_view(b).into(), ok)?;
    c.eq(unmap_view(r).into(), ok)?;

    // Protection and size limits.
    let (_, ro) = create_section(None, Some(0x1000), PAGE_READONLY);
    c.eq(map_view(ro, 0, 0, PAGE_READWRITE).0.into(), STATUS_SECTION_PROTECTION.into())?;
    c.eq(map_view(ro, 0, 0x2000, PAGE_READONLY).0.into(), STATUS_INVALID_VIEW_SIZE.into())?;
    // A read-only view of a read-only section cannot be made writable.
    let (st, rov, _) = map_view(ro, 0, 0, PAGE_READONLY);
    c.eq(st.into(), ok)?;
    c.eq(protect(rov, 0x1000, PAGE_READWRITE).0.into(), STATUS_SECTION_PROTECTION.into())?;
    c.eq(query(rov).1.protect.into(), PAGE_READONLY.into())?;
    c.eq(unmap_view(rov).into(), ok)?;
    close(ro);

    // A view's protection is the most it can be given (VirtualProtect: a
    // mapped view's new protection "must be compatible with the access
    // protection specified when the view was mapped"): a read-only view
    // of a read-write section stays read-only, and MEM_COMMIT in the
    // view of a SEC_COMMIT section (committed whole) changes nothing.
    let (_, rw) = create_section(None, Some(0x2000), PAGE_READWRITE);
    let (st, w, _) = map_view(rw, 0, 0, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    poke(w, 0x7777);
    let (st, r, _) = map_view(rw, 0, 0, PAGE_READONLY);
    c.eq(st.into(), ok)?;
    c.eq(protect(r, 0x1000, PAGE_READWRITE).0.into(), STATUS_SECTION_PROTECTION.into())?;
    c.eq(protect(r, 0x1000, PAGE_EXECUTE_READ).0.into(), STATUS_SECTION_PROTECTION.into())?;
    c.eq(query(r).1.protect.into(), PAGE_READONLY.into())?;
    c.eq(
        allocate(r, 0x1000, MEM_COMMIT, PAGE_READWRITE).0.into(),
        STATUS_SECTION_PROTECTION.into(),
    )?;
    c.eq(query(r).1.protect.into(), PAGE_READONLY.into())?;
    // Less than the view's protection, and back, is allowed.
    c.eq(protect(r, 0x1000, PAGE_NOACCESS).0.into(), ok)?;
    c.eq(protect(r, 0x1000, PAGE_READONLY).0.into(), ok)?;
    c.eq(peek(r), 0x7777)?;
    c.eq(protect(w, 0x1000, PAGE_READONLY).0.into(), ok)?;
    c.eq(protect(w, 0x1000, PAGE_READWRITE).0.into(), ok)?;
    poke(w, 0x8888);
    c.eq(peek(r), 0x8888)?;
    // Caching modifiers are for private memory only (Memory Protection
    // Constants: PAGE_NOCACHE "can be used only when allocating private
    // memory").
    let nocache = PAGE_READWRITE | PAGE_NOCACHE;
    c.eq(protect(w, 0x1000, nocache).0.into(), STATUS_INVALID_PARAMETER_4.into())?;
    c.eq(query(w).1.protect.into(), PAGE_READWRITE.into())?;
    c.eq(unmap_view(w).into(), ok)?;
    c.eq(unmap_view(r).into(), ok)?;
    close(rw);

    // A view at an offset.
    let (_, big) = create_section(None, Some(0x20000), PAGE_READWRITE);
    let (st, whole, _) = map_view(big, 0, 0, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    poke(whole + 0x10008, 0x5555);
    let (st, part, part_size) = map_view(big, 0x10000, 0x1000, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    c.eq(part_size as u64, 0x1000)?;
    c.eq(peek(part + 8), 0x5555)?;
    unmap_view(part);
    unmap_view(whole);
    close(big);

    // Named sections are shared through the object namespace.
    let (name, n) = session_bno("\\gala_section_test");
    let name = UnicodeString::new(&name[..n]);
    let attrs = ObjectAttributes::new(&name, Handle(0), OBJ_CASE_INSENSITIVE);
    let (st, named) = create_section(Some(&attrs), Some(0x1000), PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    let (st, v1, _) = map_view(named, 0, 0, PAGE_READWRITE);
    c.eq(st.into(), ok)?;
    poke(v1, 0x6666);
    let (st, opened) = open_section(&attrs);
    c.eq(st.into(), ok)?;
    let (st, v2, _) = map_view(opened, 0, 0, PAGE_READONLY);
    c.eq(st.into(), ok)?;
    c.eq(peek(v2), 0x6666)?;
    unmap_view(v1);
    unmap_view(v2);
    close(named);
    close(opened);
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("section_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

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
    print(core::str::from_utf8(&b[..8 + len]).unwrap_or(""));
}
