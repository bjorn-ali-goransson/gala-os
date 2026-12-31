//! Several threads reading and writing one disk at once, each through its
//! own handle on `\\.\PhysicalDrive0` with OVERLAPPED offsets (documented
//! contracts: CreateFile's "Physical Disks and Volumes", ReadFile and
//! WriteFile on a synchronous handle with an OVERLAPPED's offset). Runs
//! as SYSTEM. xtask attaches a fresh 16 MiB disk whose sector 0 starts
//! with `gala disk_stress_test disk`, and checks afterwards that the
//! region below holds the second pattern.
//!
//! The region is 1 MiB to 9 MiB: 128 chunks of 64 KiB, chunk c belonging
//! to thread c % 8. Every 4 KiB block's words are a pattern of its number
//! and a generation.
//!
//! - Write: the eight threads at once write generation 1 into their
//!   chunks; even threads a chunk at a time (64 KiB), odd ones a block at
//!   a time.
//! - Cross read: each thread reads the chunks the thread before it wrote,
//!   4 KiB at a time, and checks them.
//! - Mixed: each thread writes generation 2 into each of its blocks and
//!   reads it straight back, while the others do the same.
//! - Final: one thread reads the whole region (64 KiB at a time) and
//!   checks generation 2.
//! - Measured, not asserted: 512 reads of 4 KiB by one thread, then by
//!   eight threads at once (512 each), printed as microseconds per read
//!   and KiB/s (`disk_stress_test: 1 thread: ...`, `8 threads: ...`).
//!
//! Before any of it, the disk must be that scratch disk (its length and
//! sector 0's mark): otherwise the program writes nothing and exits with
//! 0xd15c (`disk_stress_test: refused`). A standard user, who may not
//! open the disk, is told `skipped`.
//!
//! Prints `disk_stress_test: ok` or exits with the failing check: phase
//! in bits 31:24 (1 write, 2 cross read, 3 mixed, 4 final, 5 measured),
//! the thread in 23:16, the block in 15:0.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CloseHandle(h: Handle) -> Bool;
    fn DeviceIoControl(
        h: Handle,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut Overlapped,
    ) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut Overlapped) -> Bool;
    fn WriteFile(
        h: Handle,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        ov: *mut Overlapped,
    ) -> Bool;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn ExitProcess(code: u32) -> !;
    fn CreateThread(
        security: *const c_void,
        stack: usize,
        start: extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn WaitForMultipleObjects(count: u32, handles: *const Handle, all: Bool, ms: u32) -> u32;
    fn GetExitCodeThread(h: Handle, code: *mut u32) -> Bool;
    fn VirtualAlloc(at: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn QueryPerformanceCounter(count: *mut i64) -> Bool;
    fn QueryPerformanceFrequency(frequency: *mut i64) -> Bool;
}

// The compiler's memcpy/memset/memcmp, from ntdll.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
const ERROR_ACCESS_DENIED: u32 = 5;
const MEM_COMMIT_RESERVE: u32 = 0x3000;
const PAGE_READWRITE: u32 = 4;
const INFINITE: u32 = u32::MAX;

const DISK_SIZE: u64 = 16 << 20;
const MARK: &[u8] = b"gala disk_stress_test disk";
const THREADS: usize = 8;
const BLOCK: usize = 4096;
const CHUNK: usize = 64 << 10;
const BLOCKS_PER_CHUNK: usize = CHUNK / BLOCK;
const REGION: u64 = 1 << 20;
const CHUNKS: usize = 128;
/// Reads of 4 KiB per thread in the measured phase.
const MEASURED: usize = 512;
const REFUSED: u32 = 0xd15c;
const SKIPPED: u32 = u32::MAX;

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn decimal(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &buf[at..];
        }
    }
}

fn number(v: u64) {
    let mut buf = [0u8; 20];
    out(decimal(v, &mut buf));
}

fn hex(v: u32) {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    out(&s);
}

/// The word at `i` of block `block` in generation `generation`.
fn pattern(block: usize, generation: u32, i: usize) -> u32 {
    (block as u32) << 16 ^ generation << 12 ^ (i as u32).wrapping_mul(0x9e37_79b9)
}

fn fill(buf: &mut [u8], block: usize, generation: u32) {
    for (i, w) in buf.chunks_exact_mut(4).enumerate() {
        w.copy_from_slice(&pattern(block, generation, i).to_le_bytes());
    }
}

fn holds(buf: &[u8], block: usize, generation: u32) -> bool {
    buf.chunks_exact(4)
        .enumerate()
        .all(|(i, w)| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == pattern(block, generation, i))
}

fn open() -> Handle {
    let name = wide_drive0();
    // SAFETY: a valid name.
    unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    }
}

fn wide_drive0() -> [u16; 20] {
    let mut w = [0u16; 20];
    for (d, b) in w.iter_mut().zip("\\\\.\\PhysicalDrive0".bytes()) {
        *d = u16::from(b);
    }
    w
}

fn overlapped(at: u64) -> Overlapped {
    Overlapped {
        internal: 0,
        internal_high: 0,
        offset: at as u32,
        offset_high: (at >> 32) as u32,
        event: core::ptr::null_mut(),
    }
}

/// Reads `buf.len()` bytes at `at`: whether all were read.
fn read_at(disk: Handle, at: u64, buf: &mut [u8]) -> bool {
    let (mut n, mut ov) = (0, overlapped(at));
    // SAFETY: valid buffer, count and OVERLAPPED.
    let ok = unsafe { ReadFile(disk, buf.as_mut_ptr(), buf.len() as u32, &mut n, &mut ov) };
    ok != 0 && n as usize == buf.len()
}

fn write_at(disk: Handle, at: u64, buf: &[u8]) -> bool {
    let (mut n, mut ov) = (0, overlapped(at));
    // SAFETY: valid buffer, count and OVERLAPPED.
    let ok = unsafe { WriteFile(disk, buf.as_ptr(), buf.len() as u32, &mut n, &mut ov) };
    ok != 0 && n as usize == buf.len()
}

fn block_at(block: usize) -> u64 {
    REGION + (block * BLOCK) as u64
}

/// One thread's work: its number, the phase, and its handle and buffer.
struct Job {
    thread: usize,
    phase: u32,
    disk: Handle,
    buf: *mut u8,
}

fn failed(job: &Job, block: usize) -> u32 {
    job.phase << 24 | (job.thread as u32) << 16 | block as u32
}

fn work(job: &Job) -> Result<(), u32> {
    // SAFETY: each job has its own CHUNK-sized buffer.
    let buf = unsafe { core::slice::from_raw_parts_mut(job.buf, CHUNK) };
    let mine = (0..CHUNKS).filter(|c| c % THREADS == job.thread);
    match job.phase {
        1 => {
            for chunk in mine {
                let first = chunk * BLOCKS_PER_CHUNK;
                for (i, b) in buf.chunks_exact_mut(BLOCK).enumerate() {
                    fill(b, first + i, 1);
                }
                if job.thread.is_multiple_of(2) {
                    if !write_at(job.disk, block_at(first), buf) {
                        return Err(failed(job, first));
                    }
                } else {
                    for (i, b) in buf.chunks_exact(BLOCK).enumerate() {
                        if !write_at(job.disk, block_at(first + i), b) {
                            return Err(failed(job, first + i));
                        }
                    }
                }
            }
        }
        2 => {
            let before = (job.thread + THREADS - 1) % THREADS;
            for chunk in (0..CHUNKS).filter(|c| c % THREADS == before) {
                let first = chunk * BLOCKS_PER_CHUNK;
                for i in (0..BLOCKS_PER_CHUNK).rev() {
                    let b = &mut buf[..BLOCK];
                    if !read_at(job.disk, block_at(first + i), b) || !holds(b, first + i, 1) {
                        return Err(failed(job, first + i));
                    }
                }
            }
        }
        3 => {
            for chunk in mine {
                for block in chunk * BLOCKS_PER_CHUNK..(chunk + 1) * BLOCKS_PER_CHUNK {
                    let (w, r) = buf.split_at_mut(BLOCK);
                    fill(w, block, 2);
                    let r = &mut r[..BLOCK];
                    if !write_at(job.disk, block_at(block), w)
                        || !read_at(job.disk, block_at(block), r)
                        || !holds(r, block, 2)
                    {
                        return Err(failed(job, block));
                    }
                }
            }
        }
        _ => {
            // Measured: blocks spread over the region, a stride apart.
            let b = &mut buf[..BLOCK];
            for i in 0..MEASURED {
                let block = (i * 37 + job.thread * 101) % (CHUNKS * BLOCKS_PER_CHUNK);
                if !read_at(job.disk, block_at(block), b) || !holds(b, block, 2) {
                    return Err(failed(job, block));
                }
            }
        }
    }
    Ok(())
}

extern "system" fn thread_main(param: *mut c_void) -> u32 {
    // SAFETY: the Job the creator keeps alive until this thread ends.
    let job = unsafe { &*param.cast::<Job>() };
    match work(job) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

/// Runs `phase` on `count` threads at once: the first failure.
fn phase(jobs: &mut [Job], phase: u32, count: usize) -> Result<(), u32> {
    let mut threads = [core::ptr::null_mut(); THREADS];
    for (job, t) in jobs.iter_mut().zip(threads.iter_mut()).take(count) {
        job.phase = phase;
        let param = (job as *mut Job).cast();
        // SAFETY: the job outlives the thread (waited for below).
        *t = unsafe {
            CreateThread(core::ptr::null(), 0, thread_main, param, 0, core::ptr::null_mut())
        };
        if t.is_null() {
            return Err(phase << 24 | 0xff_ffff);
        }
    }
    let mut result = Ok(());
    // SAFETY: valid thread handles, closed after.
    unsafe {
        WaitForMultipleObjects(count as u32, threads.as_ptr(), 1, INFINITE);
        for &t in &threads[..count] {
            let mut code = 0;
            if GetExitCodeThread(t, &mut code) == 0 || code != 0 {
                result = result.and(Err(if code == 0 { phase << 24 | 0xff_fffe } else { code }));
            }
            CloseHandle(t);
        }
    }
    result
}

fn now() -> i64 {
    let mut t = 0;
    // SAFETY: a valid output pointer.
    unsafe { QueryPerformanceCounter(&mut t) };
    t
}

/// Prints `<threads> thread(s): <reads> reads of 4 KiB, <us> us each,
/// <KiB/s> KiB/s`.
fn measured(jobs: &mut [Job], count: usize, frequency: i64) -> Result<(), u32> {
    let start = now();
    phase(jobs, 5, count)?;
    let ticks = (now() - start).max(1) as u64;
    let reads = (count * MEASURED) as u64;
    let us = ticks * 1_000_000 / frequency as u64;
    out(b"disk_stress_test: ");
    number(count as u64);
    out(if count == 1 { b" thread: " } else { b" threads: " });
    number(reads);
    out(b" reads of 4 KiB, ");
    number(us / reads);
    out(b" us each, ");
    number(reads * 4 * frequency as u64 / ticks);
    out(b" KiB/s\r\n");
    Ok(())
}

fn scratch_disk(disk: Handle, buf: &mut [u8]) -> bool {
    let (mut length, mut n) = (0u64, 0u32);
    // SAFETY: an 8-byte output buffer.
    let ok = unsafe {
        DeviceIoControl(
            disk,
            IOCTL_DISK_GET_LENGTH_INFO,
            core::ptr::null(),
            0,
            (&raw mut length).cast(),
            8,
            &mut n,
            core::ptr::null_mut(),
        )
    };
    ok != 0 && length == DISK_SIZE && read_at(disk, 0, &mut buf[..512]) && buf.starts_with(MARK)
}

fn run() -> Result<(), u32> {
    let first = open();
    if first as isize == -1 {
        // SAFETY: no arguments.
        let error = unsafe { GetLastError() };
        if error == ERROR_ACCESS_DENIED {
            return Err(SKIPPED);
        }
        out(b"disk_stress_test: PhysicalDrive0 does not open, error ");
        hex(error);
        out(b"\r\n");
        return Err(0xffff_ffff - 1);
    }
    // SAFETY: plain allocation of every thread's buffer.
    let buffers = unsafe {
        VirtualAlloc(core::ptr::null_mut(), CHUNK * THREADS, MEM_COMMIT_RESERVE, PAGE_READWRITE)
    };
    if buffers.is_null() {
        return Err(0xffff_ffff - 2);
    }
    let buffers = buffers.cast::<u8>();
    // SAFETY: the first CHUNK of the allocation.
    let check = unsafe { core::slice::from_raw_parts_mut(buffers, CHUNK) };
    if !scratch_disk(first, check) {
        out(b"disk_stress_test: refused: PhysicalDrive0 is not xtask's 16 MiB scratch disk\r\n");
        // SAFETY: the handle opened above.
        unsafe { CloseHandle(first) };
        return Err(REFUSED);
    }
    let mut jobs: [Job; THREADS] = core::array::from_fn(|thread| Job {
        thread,
        phase: 0,
        disk: if thread == 0 { first } else { open() },
        // SAFETY: within the allocation of THREADS chunks.
        buf: unsafe { buffers.add(thread * CHUNK) },
    });
    if jobs.iter().any(|j| j.disk as isize == -1) {
        return Err(0xffff_ffff - 3);
    }
    phase(&mut jobs, 1, THREADS)?;
    phase(&mut jobs, 2, THREADS)?;
    phase(&mut jobs, 3, THREADS)?;
    // Final: the whole region, 64 KiB at a time.
    for chunk in 0..CHUNKS {
        let first = chunk * BLOCKS_PER_CHUNK;
        if !read_at(jobs[0].disk, block_at(first), check) {
            return Err(4 << 24 | first as u32);
        }
        for (i, b) in check.chunks_exact(BLOCK).enumerate() {
            if !holds(b, first + i, 2) {
                return Err(4 << 24 | (first + i) as u32);
            }
        }
    }
    let mut frequency = 0;
    // SAFETY: a valid output pointer.
    unsafe { QueryPerformanceFrequency(&mut frequency) };
    measured(&mut jobs, 1, frequency.max(1))?;
    measured(&mut jobs, THREADS, frequency.max(1))?;
    for job in &jobs {
        // SAFETY: the handles opened above.
        unsafe { CloseHandle(job.disk) };
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            out(b"disk_stress_test: ok\r\n");
            0
        }
        Err(SKIPPED) => {
            out(b"disk_stress_test: skipped (needs an administrator)\r\n");
            0
        }
        Err(code) => {
            if code != REFUSED {
                out(b"disk_stress_test: failed ");
                hex(code);
                out(b"\r\n");
            }
            code
        }
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
