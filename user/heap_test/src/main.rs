//! The heap, with the results real Windows gives: a block the heap
//! carves out of memory it does not give back leaves its pages behind
//! when it is freed, so a program that writes into a block it has freed
//! finds the memory still there. Measured on Windows 11 24H2: the
//! process heap and a heap of the program's own making keep a freed
//! block's pages committed for every size up to and including 0xfe000;
//! from 0xff000 upwards a block has an allocation of its own whose
//! address space HeapFree gives back. A freed block is readable and
//! writable, the next request of the same size is the same block and a
//! smaller request takes it too, HeapReAlloc past what a block can hold
//! moves it and leaves the old pages committed and writable, and
//! HeapDestroy takes everything.
//!
//! This is what WINWORD's DXVK depends on (ROADMAP OF): it writes into
//! a block of a few hundred KiB that it has already freed, which is
//! fatal only to a heap that hands the address space back at once.
//! Prints `heap_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::{read_volatile, write_volatile};

type Bool = i32;
type Handle = *mut c_void;

const MEM_COMMIT: u32 = 0x1000;
const MEM_FREE: u32 = 0x10000;

/// The largest block Windows keeps when it is freed, and the smallest
/// one whose address space it gives back.
const KEPT: usize = 0xfe000;
const RELEASED: usize = 0xff000;

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u32,
    region_size: u64,
    state: u32,
    protect: u32,
    kind: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetProcessHeap() -> Handle;
    fn HeapCreate(options: u32, initial: usize, maximum: usize) -> Handle;
    fn HeapDestroy(heap: Handle) -> Bool;
    fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut c_void;
    fn HeapReAlloc(heap: Handle, flags: u32, p: *mut c_void, bytes: usize) -> *mut c_void;
    fn HeapFree(heap: Handle, flags: u32, p: *mut c_void) -> Bool;
    fn HeapSize(heap: Handle, flags: u32, p: *const c_void) -> usize;
    fn VirtualQuery(at: *const c_void, info: *mut MemoryBasicInformation, len: usize) -> usize;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn GetLastError() -> u32;
    fn ExitProcess(code: u32) -> !;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

fn out(s: &[u8]) {
    let mut written = 0;
    // SAFETY: writes `s` to the standard output.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            s.as_ptr(),
            s.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

fn hex(mut v: u64) {
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in (2..18).rev() {
        buf[i] = b"0123456789abcdef"[(v & 15) as usize];
        v >>= 4;
    }
    out(&buf);
}

/// What VirtualQuery says of the page a pointer is in: MEM_COMMIT,
/// MEM_RESERVE, MEM_FREE, or 0 when the query itself failed.
fn state_of(p: *const c_void) -> u32 {
    let mut m = MemoryBasicInformation::default();
    // SAFETY: a buffer of the length given.
    let n = unsafe { VirtualQuery(p, &mut m, core::mem::size_of::<MemoryBasicInformation>()) };
    if n == 0 { 0 } else { m.state }
}

/// The 32 bits 0x20 into a block: where DXVK's write into a block it has
/// freed lands, and far enough in to be past any bookkeeping a heap
/// leaves in a free block's first bytes.
fn inside(p: *mut c_void) -> *mut u32 {
    // SAFETY: a block of at least 0x24 bytes, 16-byte aligned as every
    // heap block is.
    unsafe { p.cast::<u8>().add(0x20).cast::<u32>() }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"heap_test: check ");
        hex(self.0.into());
        out(b" failed, got ");
        hex(got);
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0)
    }
}

fn run() -> Result<(), u32> {
    let c = &mut Checks(0);
    // SAFETY: the heap API; every block is the test's own, and the two
    // writes into freed blocks are the behaviour under test.
    unsafe {
        // The process heap, with whatever else the program has
        // allocated in it: a block of a few hundred KiB, the size asked
        // for, its pages still there after the free, and a write into
        // the freed block that lands.
        let h = GetProcessHeap();
        c.ok(!h.is_null(), 0)?;
        let p = HeapAlloc(h, 0, 0x34000);
        c.ok(!p.is_null(), GetLastError().into())?;
        let told = HeapSize(h, 0, p);
        c.ok(told == 0x34000, told as u64)?;
        let state = state_of(p);
        c.ok(state == MEM_COMMIT, state.into())?;
        c.ok(HeapFree(h, 0, p) != 0, GetLastError().into())?;
        let state = state_of(p);
        c.ok(state == MEM_COMMIT, state.into())?;
        write_volatile(inside(p), 0x1234_5678);
        c.ok(read_volatile(inside(p)) == 0x1234_5678, read_volatile(inside(p)).into())?;

        // The boundary: the largest block whose pages the free leaves
        // behind.
        let keep = HeapAlloc(h, 0, KEPT);
        c.ok(!keep.is_null(), GetLastError().into())?;
        c.ok(HeapFree(h, 0, keep) != 0, GetLastError().into())?;
        let state = state_of(keep);
        c.ok(state == MEM_COMMIT, state.into())?;

        // And the smallest whose address space the free gives back.
        let gone = HeapAlloc(h, 0, RELEASED);
        c.ok(!gone.is_null(), GetLastError().into())?;
        c.ok(HeapFree(h, 0, gone) != 0, GetLastError().into())?;
        let state = state_of(gone);
        c.ok(state == MEM_FREE, state.into())?;

        // A block grown past what it can hold moves, and the pages it
        // leaves behind are still there and still writable.
        let old = HeapAlloc(h, 0, 0x34000);
        c.ok(!old.is_null(), GetLastError().into())?;
        let grown = HeapReAlloc(h, 0, old, 0x200000);
        c.ok(!grown.is_null(), GetLastError().into())?;
        c.ok(grown != old, grown as u64)?;
        let state = state_of(old);
        c.ok(state == MEM_COMMIT, state.into())?;
        write_volatile(inside(old), 0xfeed_face);
        c.ok(read_volatile(inside(old)) == 0xfeed_face, read_volatile(inside(old)).into())?;
        c.ok(HeapFree(h, 0, grown) != 0, GetLastError().into())?;

        // A heap of the program's own making, where nothing allocated
        // before the test is in the way of what comes back.
        let own = HeapCreate(0, 0, 0);
        c.ok(!own.is_null(), GetLastError().into())?;
        let a = HeapAlloc(own, 0, 0x34000);
        c.ok(!a.is_null(), GetLastError().into())?;
        let told = HeapSize(own, 0, a);
        c.ok(told == 0x34000, told as u64)?;
        c.ok(HeapFree(own, 0, a) != 0, GetLastError().into())?;
        let state = state_of(a);
        c.ok(state == MEM_COMMIT, state.into())?;

        // The same size again is the same block.
        let b = HeapAlloc(own, 0, 0x34000);
        c.ok(b == a, b as u64)?;
        let told = HeapSize(own, 0, b);
        c.ok(told == 0x34000, told as u64)?;

        // A smaller request takes the block the heap kept, and is told
        // the size it asked for, not the block's.
        c.ok(HeapFree(own, 0, b) != 0, GetLastError().into())?;
        let smaller = HeapAlloc(own, 0, 0x20000);
        c.ok(smaller == a, smaller as u64)?;
        let told = HeapSize(own, 0, smaller);
        c.ok(told == 0x20000, told as u64)?;
        c.ok(HeapFree(own, 0, smaller) != 0, GetLastError().into())?;

        // A block over the boundary, in this heap too.
        let big = HeapAlloc(own, 0, 0x100000);
        c.ok(!big.is_null(), GetLastError().into())?;
        let told = HeapSize(own, 0, big);
        c.ok(told == 0x100000, told as u64)?;
        c.ok(HeapFree(own, 0, big) != 0, GetLastError().into())?;
        let state = state_of(big);
        c.ok(state == MEM_FREE, state.into())?;

        // A small block: its pages outlive the free as well, and the
        // same size again is the same block.
        let small = HeapAlloc(own, 0, 0x1000);
        c.ok(!small.is_null(), GetLastError().into())?;
        c.ok(HeapFree(own, 0, small) != 0, GetLastError().into())?;
        let state = state_of(small);
        c.ok(state == MEM_COMMIT, state.into())?;
        let again = HeapAlloc(own, 0, 0x1000);
        c.ok(again == small, again as u64)?;

        // HeapDestroy takes both the block the heap kept and the memory
        // the small block was carved out of.
        let last = HeapAlloc(own, 0, 0x34000);
        c.ok(last == a, last as u64)?;
        c.ok(HeapDestroy(own) != 0, GetLastError().into())?;
        let state = state_of(last);
        c.ok(state == MEM_FREE, state.into())?;
        let state = state_of(again);
        c.ok(state == MEM_FREE, state.into())?;
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"heap_test: ok\r\n");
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
    unsafe { ExitProcess(0xdead) }
}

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
    out(&b[..8 + len]);
}
