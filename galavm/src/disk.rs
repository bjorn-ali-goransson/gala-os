//! The machine's disks: virtio block devices (Virtual I/O Device
//! specification 1.2, 5.2) whose sectors are a file of the host's, byte for
//! byte, so that anything that reads a raw image reads it.
//!
//! A disk's requests are served by a thread of its own. The guest's
//! processor that asks goes on meanwhile, and while requests keep coming the
//! thread looks for the next one itself for a moment (`LINGER`), which is
//! sooner than being woken for it.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::output::say;
use crate::virtio::{Backend, Chain, Piece, Queue, split, total};

const SECTOR: u64 = 512;

// Features (5.2.3).
const F_RO: u64 = 1 << 5;
const F_FLUSH: u64 = 1 << 9;

// Requests and their results (5.2.6).
const IN: u32 = 0;
const OUT: u32 = 1;
const FLUSH: u32 = 4;
const GET_ID: u32 = 8;
const HEADER: u32 = 16;
const OK: u8 = 0;
const IOERR: u8 = 1;
const UNSUPP: u8 = 2;

/// How long a disk's thread looks for another request after the last one
/// before it sleeps.
const LINGER: Duration = Duration::from_micros(50);

/// The most bytes that go between the file and the guest at a time.
const AT_ONCE: usize = 1 << 20;

/// Failures of the file that are told one by one.
const TOLD: u64 = 8;

/// A new disk's size unless asked otherwise.
pub const USUAL: u64 = 64 << 30;

pub struct Disk {
    file: Arc<File>,
    name: String,
    sectors: u64,
    read_only: bool,
    worker: Mutex<Option<Worker>>,
}

struct Worker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Disk {
    /// The disk in the file at `path`. If there is none it is made, of
    /// `size` bytes, which take no room until something is written there.
    pub fn open(path: &Path, size: u64) -> Result<Disk, String> {
        let name = path.display().to_string();
        let failed = |e: io::Error| format!("the disk {name}: {e}");
        let new = !path.try_exists().map_err(failed)?;
        let mut options = File::options();
        options.read(true).write(true).create_new(new);
        // One machine at a time: two would write over each other.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0);
        let mut read_only = false;
        let file = options.open(path).or_else(|e| {
            read_only = e.kind() == io::ErrorKind::PermissionDenied && !new;
            if read_only { File::open(path) } else { Err(e) }
        });
        let file = file.map_err(failed)?;
        #[cfg(not(windows))]
        file.try_lock().map_err(|e| format!("the disk {name}: {e} (another machine has it?)"))?;
        if new {
            #[cfg(windows)]
            sparse(&file).map_err(failed)?;
            file.set_len(size).map_err(failed)?;
        }
        let sectors = file.metadata().map_err(failed)?.len() / SECTOR;
        say(format_args!(
            "galavm: disk: {name}: {} MiB{}{}",
            (sectors * SECTOR) >> 20,
            if new { ", new" } else { "" },
            if read_only { ", read-only: this program may not write the file" } else { "" }
        ));
        Ok(Disk { file: Arc::new(file), name, sectors, read_only, worker: Mutex::default() })
    }
}

/// Has a file take room only where it is written.
#[cfg(windows)]
fn sparse(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    let (handle, none, mut written) = (file.as_raw_handle() as isize, std::ptr::null(), 0);
    // SAFETY: a file that is open, and a request with no input and no
    // output, made on a handle that is not overlapped.
    let done = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_SPARSE,
            none,
            0,
            none.cast_mut(),
            0,
            &raw mut written,
            std::ptr::null_mut(),
        )
    };
    if done == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn read_at(file: &File, mut out: &mut [u8], mut at: u64) -> io::Result<()> {
    while !out.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, out, at)?;
        #[cfg(not(windows))]
        let n = std::os::unix::fs::FileExt::read_at(file, out, at)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        (out, at) = (&mut out[n..], at + n as u64);
    }
    Ok(())
}

fn write_at(file: &File, mut data: &[u8], mut at: u64) -> io::Result<()> {
    while !data.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(file, data, at)?;
        #[cfg(not(windows))]
        let n = std::os::unix::fs::FileExt::write_at(file, data, at)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        (data, at) = (&data[n..], at + n as u64);
    }
    Ok(())
}

impl Backend for Disk {
    fn kind(&self) -> u16 {
        2
    }

    fn class(&self) -> [u8; 3] {
        // Mass storage, of no kind that PCI names.
        [0x01, 0x80, 0x00]
    }

    fn features(&self) -> u64 {
        F_FLUSH | if self.read_only { F_RO } else { 0 }
    }

    fn config(&self) -> Vec<u8> {
        // The capacity; of what follows (5.2.4) nothing is offered.
        let mut config = self.sectors.to_le_bytes().to_vec();
        config.resize(64, 0);
        config
    }

    fn queues(&self) -> usize {
        1
    }

    fn start(&self, _features: u64, queues: Vec<Option<Queue>>) {
        let Some(queue) = queues.into_iter().next().flatten() else { return };
        let stop = Arc::new(AtomicBool::new(false));
        let mut serving = Serving {
            file: self.file.clone(),
            name: self.name.clone(),
            bytes: self.sectors * SECTOR,
            read_only: self.read_only,
            queue,
            buffer: Vec::new(),
            done: Done::default(),
        };
        let stopped = stop.clone();
        let work = move || serving.run(&stopped);
        match std::thread::Builder::new().name("disk".into()).spawn(work) {
            Ok(thread) => {
                let mut worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
                *worker = Some(Worker { stop, thread });
            }
            Err(e) => say(format_args!("galavm: disk: {}: no thread for it: {e}", self.name)),
        }
    }

    fn notified(&self, _index: usize) {
        let worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = &*worker {
            w.thread.thread().unpark();
        }
    }

    fn stop(&self) {
        let worker = self.worker.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(w) = worker {
            w.stop.store(true, Ordering::Release);
            w.thread.thread().unpark();
            let _ = w.thread.join();
        }
    }
}

/// What a disk's thread did, by kind of request: how many, their bytes,
/// and the time they took.
#[derive(Default)]
struct Done {
    reads: (u64, u64, Duration),
    writes: (u64, u64, Duration),
    flushes: (u64, u64, Duration),
    failed: u64,
    /// Times it had to be woken.
    slept: u64,
}

/// A disk's thread.
struct Serving {
    file: Arc<File>,
    name: String,
    bytes: u64,
    read_only: bool,
    queue: Queue,
    buffer: Vec<u8>,
    done: Done,
}

impl Serving {
    fn run(&mut self, stop: &AtomicBool) {
        let mut last = Instant::now();
        while !stop.load(Ordering::Acquire) {
            if let Some(chain) = self.queue.take() {
                let written = self.serve(&chain);
                self.queue.give_back(&chain, written);
                last = Instant::now();
            } else if last.elapsed() < LINGER {
                std::hint::spin_loop();
            } else {
                self.queue.ask_for_notifications(true);
                if !self.queue.waiting() {
                    self.done.slept += 1;
                    std::thread::park();
                }
                self.queue.ask_for_notifications(false);
                last = Instant::now();
            }
        }
        let d = &self.done;
        let of = |(n, bytes, took): (u64, u64, Duration)| {
            format!("{n} ({} MiB) in {} ms", bytes >> 20, took.as_millis())
        };
        say(format_args!(
            "galavm: disk: {}: reads {}, writes {}, flushes {} in {} ms, {} failed; woken {} times",
            self.name,
            of(d.reads),
            of(d.writes),
            d.flushes.0,
            d.flushes.2.as_millis(),
            d.failed,
            d.slept
        ));
    }

    /// Does the request in `chain`, and says how much it wrote into the
    /// guest's memory.
    fn serve(&mut self, chain: &Chain) -> u32 {
        let since = Instant::now();
        // The header, then a write's data; a read's data, then the status.
        let (header, out) = split(&chain.reads, HEADER);
        let Some(room) = total(&chain.writes).checked_sub(1) else { return 0 };
        let (into, status) = split(&chain.writes, room);
        let mut h = Vec::new();
        header.iter().for_each(|&(at, n)| h.extend(self.queue.ram().read(at, n.into())));
        let h = h.concat();
        let field = |at: usize, n: usize| {
            let mut wide = [0; 8];
            h.get(at..at + n).inspect(|b| wide[..n].copy_from_slice(b));
            u64::from_le_bytes(wide)
        };
        let at = field(8, 8).saturating_mul(SECTOR);
        let (done, moved, kind) = match field(0, 4) as u32 {
            _ if h.len() != HEADER as usize => (Ok(IOERR), 0, None),
            IN => (self.transfer(&into, at, false), room, Some(&mut self.done.reads)),
            OUT if self.read_only => (Ok(IOERR), 0, None),
            OUT => (self.transfer(&out, at, true), total(&out), Some(&mut self.done.writes)),
            FLUSH => (self.file.sync_data().map(|()| OK), 0, Some(&mut self.done.flushes)),
            GET_ID => {
                let id = b"galavm\0";
                let to = into.first().map_or(0, |p| p.0);
                (Ok(self.queue.ram().write(to, id).map_or(IOERR, |()| OK)), 0, None)
            }
            _ => (Ok(UNSUPP), 0, None),
        };
        if let Some((count, bytes, took)) = kind {
            (*count, *bytes, *took) =
                (*count + 1, *bytes + u64::from(moved), *took + since.elapsed());
        }
        let code = done.unwrap_or_else(|e| {
            self.done.failed += 1;
            if self.done.failed <= TOLD {
                say(format_args!("galavm: disk: {}: at byte {at}: {e}", self.name));
            }
            IOERR
        });
        if let Some(&(gpa, _)) = status.first() {
            let _ = self.queue.ram().write(gpa, &[code]);
        }
        room + 1
    }

    /// Moves the guest's `pieces` to (`write`) or from the file from byte
    /// `at` on.
    fn transfer(&mut self, pieces: &[Piece], mut at: u64, write: bool) -> io::Result<u8> {
        let end = at.saturating_add(total(pieces).into());
        if end > self.bytes || !end.is_multiple_of(SECTOR) {
            return Err(io::Error::other(format!("a request that ends at byte {end}")));
        }
        for &(mut gpa, len) in pieces {
            let mut left = len as usize;
            while left != 0 {
                let n = left.min(AT_ONCE);
                self.buffer.resize(self.buffer.len().max(n), 0);
                let part = &mut self.buffer[..n];
                let nowhere = || io::Error::other(format!("{gpa:#x} is not RAM"));
                if write {
                    self.queue.ram().read_into(gpa, part).ok_or_else(nowhere)?;
                    write_at(&self.file, part, at)?;
                } else {
                    read_at(&self.file, part, at)?;
                    self.queue.ram().write(gpa, part).map_err(|_| nowhere())?;
                }
                (gpa, at, left) = (gpa + n as u64, at + n as u64, left - n);
            }
        }
        Ok(OK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::Ram;
    use crate::virtio::tests::Driver;

    /// A path for a file of a test's own, gone when dropped.
    struct Temporary(std::path::PathBuf);

    impl Temporary {
        fn new(name: &str) -> Temporary {
            let path = std::env::temp_dir().join(format!("galavm-{}-{name}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            Temporary(path)
        }
    }

    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    const DATA: u64 = 0x1_0000;

    /// A guest that asks one request at a time.
    struct Guest<'a> {
        ram: Arc<Ram>,
        driver: Driver,
        disk: &'a Disk,
    }

    impl<'a> Guest<'a> {
        fn new(disk: &'a Disk) -> Guest<'a> {
            let ram = Arc::new(Ram::zeroed(4 << 20));
            let driver = Driver::new(&ram, 0x4000, 16);
            disk.start(0, vec![Some(driver.device())]);
            Guest { ram, driver, disk }
        }

        /// The status and how much was written.
        fn ask(&mut self, kind: u32, sector: u64, data: Option<(Piece, bool)>) -> (u8, u32) {
            let mut header = u64::from(kind).to_le_bytes().to_vec();
            header.extend(sector.to_le_bytes());
            self.ram.write(0x3000, &header).unwrap();
            self.ram.write(0x3010, &[0xee]).unwrap();
            let mut pieces = vec![((0x3000, 16), false)];
            pieces.extend(data);
            pieces.push(((0x3010, 1), true));
            self.driver.post(0, &pieces);
            self.disk.notified(0);
            let written = loop {
                match self.driver.used() {
                    Some((0, written)) => break written,
                    Some(other) => panic!("{other:?}"),
                    None => std::thread::yield_now(),
                }
            };
            (self.ram.read(0x3010, 1).unwrap()[0], written)
        }
    }

    #[test]
    fn what_is_written_is_read_back_by_another_machine() {
        let path = Temporary::new("disk.img");
        let disk = Disk::open(&path.0, 8 << 20).unwrap();
        assert_eq!((disk.sectors, disk.features()), (16384, F_FLUSH));
        assert_eq!(disk.config()[..8], 16384u64.to_le_bytes());
        // One machine at a time.
        assert!(Disk::open(&path.0, 0).is_err());
        let mut guest = Guest::new(&disk);
        let text: Vec<u8> = (0..0x3000u32).map(|i| (i * 7) as u8).collect();
        guest.ram.write(DATA, &text).unwrap();
        assert_eq!(guest.ask(OUT, 5, Some(((DATA, 0x3000), false))), (OK, 1));
        assert_eq!(guest.ask(FLUSH, 0, None), (OK, 1));
        // After the thread went to sleep.
        std::thread::sleep(10 * LINGER);
        assert_eq!(guest.ask(IN, 6, Some(((DATA + 0x8000, 0x400), true))), (OK, 0x401));
        assert_eq!(guest.ram.read(DATA + 0x8000, 0x400).unwrap(), text[0x200..0x600]);
        // Nothing past the end, and no part of a sector.
        assert_eq!(guest.ask(IN, 16383, Some(((DATA, 0x400), true))).0, IOERR);
        assert_eq!(guest.ask(OUT, 0, Some(((DATA, 0x100), false))).0, IOERR);
        assert_eq!(guest.ask(OUT, u64::MAX, Some(((DATA, 0x200), false))).0, IOERR);
        // Memory that is not there.
        assert_eq!(guest.ask(OUT, 0, Some(((1 << 40, 0x200), false))).0, IOERR);
        assert_eq!(guest.ask(99, 0, None).0, UNSUPP);
        assert_eq!(guest.ask(GET_ID, 0, Some(((DATA, 20), true))).0, OK);
        assert_eq!(guest.ram.read(DATA, 7).unwrap(), b"galavm\0");
        disk.stop();
        drop(disk);
        assert_eq!(std::fs::read(&path.0).unwrap()[5 * 512..][..0x3000], text);

        // Another machine, and the size asked for is not that of a disk
        // that is there.
        let disk = Disk::open(&path.0, 1 << 30).unwrap();
        assert_eq!(disk.sectors, 16384);
        let mut guest = Guest::new(&disk);
        assert_eq!(guest.ask(IN, 5, Some(((DATA, 0x200), true))), (OK, 0x201));
        assert_eq!(guest.ram.read(DATA, 0x200).unwrap(), text[..0x200]);
        disk.stop();
    }

    /// A disk of 1 TiB takes no more of the host's than what is on it.
    #[test]
    fn a_new_disk_takes_no_room() {
        let path = Temporary::new("large.img");
        let disk = Disk::open(&path.0, 1 << 40).unwrap();
        let mut guest = Guest::new(&disk);
        guest.ram.write(DATA, &[7; 0x200]).unwrap();
        let last = (1 << 31) - 1;
        assert_eq!(guest.ask(OUT, last, Some(((DATA, 0x200), false))).0, OK);
        assert_eq!(guest.ask(IN, last - 1, Some(((DATA, 0x400), true))).0, OK);
        let read = guest.ram.read(DATA, 0x400).unwrap();
        assert_eq!((read[0x1ff], read[0x200], read[0x3ff]), (0, 7, 7));
        disk.stop();
    }

    #[test]
    fn a_disk_that_cannot_be_written_is_read_only() {
        let path = Temporary::new("read-only.img");
        std::fs::write(&path.0, vec![9; 0x1200]).unwrap();
        let writable = std::fs::metadata(&path.0).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        std::fs::set_permissions(&path.0, read_only).unwrap();
        let disk = Disk::open(&path.0, 0).unwrap();
        // The administrator may write any file.
        if disk.read_only {
            assert_eq!((disk.sectors, disk.features()), (9, F_FLUSH | F_RO));
            let mut guest = Guest::new(&disk);
            assert_eq!(guest.ask(OUT, 0, Some(((DATA, 0x200), false))).0, IOERR);
            assert_eq!(guest.ask(IN, 8, Some(((DATA, 0x200), true))).0, OK);
            assert_eq!(guest.ram.read(DATA, 2).unwrap(), [9, 9]);
            disk.stop();
        }
        drop(disk);
        std::fs::set_permissions(&path.0, writable).unwrap();
    }
}
