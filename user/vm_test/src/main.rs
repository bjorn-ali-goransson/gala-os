//! Virtual memory services, with results expected to match real Windows.
//! Prints `vm_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use ntrt::*;

const MEM_RESET: u32 = 0x8_0000;
const STATUS_INVALID_PARAMETER: NtStatus = 0xc000_000d;
const PAGE_NOCACHE: u32 = 0x200;
const PAGE_WRITECOMBINE: u32 = 0x400;

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq<T: PartialEq + Copy + Into<u64>>(&mut self, got: T, want: T) -> Result<(), u32> {
        self.0 += 1;
        if got == want {
            return Ok(());
        }
        print("vm_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got.into() as u32));
        print(" want ");
        write_file(stdout(), &hex32(want.into() as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);

    // Reserve + commit 64 KiB anywhere.
    let (st, base, size) = allocate(0, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq((base % 0x10000) as u64, 0)?;
    c.eq(size as u64, 0x10000)?;

    // Fresh memory reads as zero and is writable.
    let mem = base as *mut u64;
    for i in 0..(0x10000 / 8) {
        // SAFETY: inside the committed read-write region.
        unsafe {
            if mem.add(i).read_volatile() != 0 {
                return Err(100);
            }
            mem.add(i).write_volatile(i as u64);
        }
    }
    // SAFETY: as above.
    c.eq(unsafe { mem.add(0x1fff).read_volatile() }, 0x1fff)?;

    let (st, mbi) = query(base + 0x10);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(mbi.base_address as u64, base as u64)?;
    c.eq(mbi.allocation_base as u64, base as u64)?;
    c.eq(mbi.region_size as u64, 0x10000)?;
    c.eq(mbi.state, MEM_COMMIT)?;
    c.eq(mbi.protect, PAGE_READWRITE)?;
    c.eq(mbi.kind, MEM_PRIVATE)?;

    // Read-only first page; the old protection comes back.
    let (st, old) = protect(base, 0x1000, PAGE_READONLY);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(old, PAGE_READWRITE)?;
    let (_, mbi) = query(base);
    c.eq(mbi.protect, PAGE_READONLY)?;
    c.eq(mbi.region_size as u64, 0x1000)?;
    // SAFETY: still readable.
    c.eq(unsafe { mem.read_volatile() }, 0)?;

    // Decommit the second page.
    let (st, _, _) = free(base + 0x1000, 0x1000, MEM_DECOMMIT);
    c.eq(st, STATUS_SUCCESS)?;
    let (_, mbi) = query(base + 0x1000);
    c.eq(mbi.state, MEM_RESERVE)?;
    c.eq(mbi.region_size as u64, 0x1000)?;

    // Recommitting gives zeroed memory again.
    let (st, _, _) = allocate(base + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    c.eq(st, STATUS_SUCCESS)?;
    // SAFETY: committed again.
    c.eq(unsafe { mem.add(0x1000 / 8).read_volatile() }, 0)?;

    // Release the whole reservation.
    let (st, _, _) = free(base, 0, MEM_RELEASE);
    c.eq(st, STATUS_SUCCESS)?;
    let (_, mbi) = query(base);
    c.eq(mbi.state, MEM_FREE)?;

    // Fixed-address reservations and conflicts.
    let (st, b, _) = allocate(0x5000_0000, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(b as u64, 0x5000_0000)?;
    let (st, _, _) = allocate(0x5001_0000, 0x1000, MEM_RESERVE, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;

    // MEM_COMMIT alongside MEM_RESERVE does not excuse the reservation:
    // a fixed base needs the whole range free. Part of the reservation,
    // all of it and a range across its end are refused alike, and the
    // pages already being committed makes no difference; only
    // MEM_COMMIT on its own commits inside a reservation. Office's
    // allocators probe a preferred address this way, so such a refusal
    // in a Word run is an answer and not a gap (ROADMAP OT3b).
    let both = MEM_RESERVE | MEM_COMMIT;
    let (st, _, _) = allocate(0x5000_0000, 0x1000, both, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;
    let (st, _, _) = allocate(0x5000_0000, 0x20000, both, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;
    let (st, _, _) = allocate(0x5000_1000, 0x1000, both, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;
    let (st, _, _) = allocate(0x5001_f000, 0x2000, both, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;
    let (st, _, _) = allocate(0x5000_0000, 0x20000, MEM_COMMIT, PAGE_READWRITE);
    c.eq(st, STATUS_SUCCESS)?;
    let (st, _, _) = allocate(0x5000_0000, 0x1000, both, PAGE_READWRITE);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;

    let (st, _, _) = free(0x5000_0000, 0, MEM_RELEASE);
    c.eq(st, STATUS_SUCCESS)?;

    // Invalid protection.
    let (st, _, _) = allocate(0, 0x1000, MEM_RESERVE | MEM_COMMIT, 0);
    c.eq(st, STATUS_INVALID_PAGE_PROTECTION)?;
    // PAGE_NOCACHE and PAGE_WRITECOMBINE "cannot be used with the
    // PAGE_GUARD" flag (Memory Protection Constants).
    for modifier in [PAGE_NOCACHE, PAGE_WRITECOMBINE] {
        let guarded = PAGE_READWRITE | PAGE_GUARD | modifier;
        let (st, _, _) = allocate(0, 0x1000, MEM_RESERVE | MEM_COMMIT, guarded);
        c.eq(st, STATUS_INVALID_PAGE_PROTECTION)?;
    }

    // MEM_RESET: on committed memory it succeeds (the contents may go);
    // it "cannot be used with any other value", its protection must still
    // be a valid one, and a size that runs past the address space fails.
    let (st, base, _) = allocate(0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    c.eq(st, STATUS_SUCCESS)?;
    // At a base that is not page aligned it is refused (measured on
    // Windows: STATUS_CONFLICTING_ADDRESSES).
    let (st, _, _) = allocate(base + 0x10, 0x1000, MEM_RESET, PAGE_NOACCESS);
    c.eq(st, STATUS_CONFLICTING_ADDRESSES)?;
    let (st, b, n) = allocate(base, 0x2000, MEM_RESET, PAGE_NOACCESS);
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(b as u64, base as u64)?;
    c.eq(n as u64, 0x2000)?;
    let (st, _, _) = allocate(base, 0x1000, MEM_RESET | MEM_COMMIT, PAGE_READWRITE);
    c.eq(st, STATUS_INVALID_PARAMETER)?;
    let (st, _, _) = allocate(base, 0x1000, MEM_RESET, 0);
    c.eq(st, STATUS_INVALID_PAGE_PROTECTION)?;
    let (st, _, _) = allocate(base, usize::MAX, MEM_RESET, PAGE_READWRITE);
    c.eq(st & 0xc000_0000 == 0xc000_0000, true)?;
    let (st, _, _) = allocate(base, usize::MAX - base + 1, MEM_RESET, PAGE_READWRITE);
    c.eq(st & 0xc000_0000 == 0xc000_0000, true)?;
    let (st, _, _) = free(base, 0, MEM_RELEASE);
    c.eq(st, STATUS_SUCCESS)?;

    // The image is MEM_IMAGE; its headers are read-only.
    let (st, mbi) = query(image_base());
    c.eq(st, STATUS_SUCCESS)?;
    c.eq(mbi.kind, MEM_IMAGE)?;
    c.eq(mbi.state, MEM_COMMIT)?;
    c.eq(mbi.protect, PAGE_READONLY)?;
    c.eq(mbi.allocation_protect, PAGE_EXECUTE_WRITECOPY)?;

    // Our own stack is committed private read-write memory.
    let local = 0u64;
    let (_, mbi) = query(&raw const local as usize);
    c.eq(mbi.state, MEM_COMMIT)?;
    c.eq(mbi.protect, PAGE_READWRITE)?;
    c.eq(mbi.kind, MEM_PRIVATE)?;
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("vm_test: ok\r\n");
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
