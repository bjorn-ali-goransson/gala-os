//! The machine's processors at work. Each has a thread of the host's
//! (`Shared::run`): the hypervisor runs the guest on it until the guest
//! needs something of galavm, which the backend then does. What belongs to
//! the whole machine is in `Shared`: the ports, how each processor starts,
//! and how the machine ended.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::boot::{Entry, Report, read_virtual};
use crate::devices::Ports;
use crate::memory::Ram;
use crate::output;
use crate::pci::Pci;

/// The most `--cpus` can ask for: what the kernel runs (`MAX_CPUS`).
pub const MOST: u32 = 64;

/// The machine's processors when nothing says how many: half of the host's,
/// so that it stays usable and one that holds a lock of the kernel's keeps
/// running; 8 at most, since more make even a browser's start slower
/// (PERF "Processors").
pub fn usual() -> u32 {
    let host = std::thread::available_parallelism().map_or(1, |n| n.get());
    (host / 2).clamp(1, 8) as u32
}

/// How long a processor that only an NMI can wake is left alone before it
/// is run again.
const DEAD_WAIT: Duration = Duration::from_millis(10);

/// How many times an NMI to every processor was asked for (`ask_nmi`), and
/// how often the machine looks.
static NMI_ASKED: AtomicU64 = AtomicU64::new(0);
const NMI_LOOK: Duration = Duration::from_millis(20);

/// Sends an NMI to every processor that runs, a moment later: the kernel
/// answers with a state dump.
pub fn ask_nmi() {
    NMI_ASKED.fetch_add(1, Ordering::AcqRel);
}

/// The most of the guest's memory read at once (`guest_memory`).
const MOST_READ: usize = 64 << 20;

/// What `guest_memory` asked for and what came of it.
enum Wanted {
    Nothing,
    Read { va: u64, len: usize },
    Done(Result<Vec<u8>, String>),
}

static WANTED: Mutex<Wanted> = Mutex::new(Wanted::Nothing);
static WANTS: AtomicBool = AtomicBool::new(false);
static DONE: Condvar = Condvar::new();

/// The `len` bytes at the guest's virtual address `va`, as the machine's
/// first processor maps them, which reads them between two entries of the
/// guest. Asked by one thread at a time (the monitor's).
pub fn guest_memory(va: u64, len: usize, within: Duration) -> Result<Vec<u8>, String> {
    if len > MOST_READ {
        return Err(format!("{len} bytes are more than {MOST_READ} at once"));
    }
    let mut wanted = lock(&WANTED);
    *wanted = Wanted::Read { va, len };
    WANTS.store(true, Ordering::Release);
    let waiting = |w: &mut Wanted| !matches!(w, Wanted::Done(_));
    let mut wanted =
        DONE.wait_timeout_while(wanted, within, waiting).unwrap_or_else(PoisonError::into_inner).0;
    WANTS.store(false, Ordering::Release);
    match std::mem::replace(&mut *wanted, Wanted::Nothing) {
        Wanted::Done(read) => read,
        _ => Err("the first processor did not come out of the guest".into()),
    }
}

pub struct Shared<'a> {
    pub ram: &'a Ram,
    /// How the processors enter the kernel.
    loaded: &'a Report,
    ports: Mutex<&'a mut Ports>,
    pci: Option<&'a Pci>,
    /// How the machine ended: the first word on it.
    over: Mutex<Option<Result<i32, String>>>,
    ended: Condvar,
    /// That it ended, for a look at every exit.
    is_over: AtomicBool,
    /// Processors that have entered the kernel, and those of them halted
    /// with interrupts off just now.
    started: AtomicU32,
    dead: AtomicU32,
    /// A bit for each processor that has entered the kernel, and for each
    /// that is still to be sent an NMI.
    entered: AtomicU64,
    nmi: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<'a> Shared<'a> {
    pub fn new(
        ram: &'a Ram,
        loaded: &'a Report,
        ports: &'a mut Ports,
        pci: Option<&'a Pci>,
    ) -> Shared<'a> {
        Shared {
            ram,
            loaded,
            ports: Mutex::new(ports),
            pci,
            over: Mutex::new(None),
            ended: Condvar::new(),
            is_over: AtomicBool::new(false),
            started: AtomicU32::new(0),
            dead: AtomicU32::new(0),
            entered: AtomicU64::new(0),
            nmi: AtomicU64::new(0),
        }
    }

    /// How many processors the machine has.
    pub fn count(&self) -> u32 {
        1 + self.loaded.parked.len() as u32
    }

    /// Does `act` on the ports, one processor at a time, and says what they
    /// had to say.
    pub fn ports<T>(&self, act: impl FnOnce(&mut Ports) -> T) -> T {
        let mut ports = lock(&self.ports);
        let done = act(&mut ports);
        for note in ports.take_notes() {
            output::say(format_args!("{note}"));
        }
        done
    }

    /// What a device's registers say at `gpa`; None: no device is there.
    pub fn device_read(&self, gpa: u64, len: usize) -> Option<Vec<u8>> {
        self.pci?.read(gpa, len)
    }

    /// The guest wrote `data` at `gpa`, which is not its memory: whether a
    /// device is there.
    pub fn device_write(&self, gpa: u64, data: &[u8]) -> bool {
        self.pci.is_some_and(|pci| pci.write(gpa, data))
    }

    /// Ends the machine: `how`, unless it had ended already.
    pub fn end(&self, how: Result<i32, String>) {
        lock(&self.over).get_or_insert(how);
        self.is_over.store(true, Ordering::Release);
        self.ended.notify_all();
    }

    pub fn over(&self) -> bool {
        self.is_over.load(Ordering::Acquire)
    }

    /// The registers processor `index` enters the kernel with: the first
    /// one's at once, another's when the kernel has sent it on its way.
    /// None: the machine ended before that.
    pub fn entry(&self, index: u32) -> Option<Entry> {
        let entry = match index.checked_sub(1) {
            None => self.loaded.entry,
            Some(other) => {
                let parked = self.loaded.parked.get(other as usize)?;
                let since = Instant::now();
                loop {
                    if self.over() {
                        return None;
                    }
                    if let Some(entry) = parked.sent(self.ram) {
                        break entry;
                    }
                    // Nothing says that the word was written, so it is
                    // looked at: late by a hundredth of the time it took
                    // the kernel to get there, and seldom when it never
                    // does.
                    std::thread::sleep((since.elapsed() / 100).min(Duration::from_millis(10)));
                }
            }
        };
        self.started.fetch_add(1, Ordering::AcqRel);
        self.entered.fetch_or(1 << index, Ordering::AcqRel);
        Some(entry)
    }

    /// Whether processor `index` was made to leave the guest for an NMI.
    pub fn nmi_waits(&self, index: u32) -> bool {
        self.nmi.load(Ordering::Acquire) & 1 << index != 0
    }

    /// The same, once: its backend then sends it.
    pub fn take_nmi(&self, index: u32) -> bool {
        self.nmi_waits(index)
            && self.nmi.fetch_and(!(1 << index), Ordering::AcqRel) & 1 << index != 0
    }

    /// Whether processor `index` was made to leave the guest for
    /// `guest_memory`.
    pub fn memory_wanted(&self, index: u32) -> bool {
        index == 0 && WANTS.load(Ordering::Acquire)
    }

    /// Reads what `guest_memory` wants, with the page tables at `cr3`.
    pub fn read_wanted(&self, cr3: u64) {
        let mut wanted = lock(&WANTED);
        if let Wanted::Read { va, len } = *wanted {
            let mut data = vec![0; len];
            let read = read_virtual(self.ram, cr3, va, &mut data);
            *wanted = Wanted::Done(if read == len {
                Ok(data)
            } else {
                Err(format!("{:#x} is no memory of the guest's", va.wrapping_add(read as u64)))
            });
            DONE.notify_all();
        }
        WANTS.store(false, Ordering::Release);
    }

    /// Whether a kick made processor `index` leave the guest for one of
    /// the machine's own reasons, and not for the ticker's sample.
    pub fn has_errand(&self, index: u32) -> bool {
        self.over() || self.nmi_waits(index) || self.memory_wanted(index)
    }

    /// A processor halted with interrupts off (a panic's halt): only an NMI
    /// can wake it. It waits here before it is run again. Whether that is
    /// so of every processor: nothing can happen any more.
    pub fn halted_for_good(&self) -> bool {
        let dead = self.dead.fetch_add(1, Ordering::AcqRel) + 1;
        let all = dead == self.started.load(Ordering::Acquire);
        if !all {
            let over = lock(&self.over);
            if over.is_none() {
                let _ = self.ended.wait_timeout(over, DEAD_WAIT);
            }
        }
        self.dead.fetch_sub(1, Ordering::AcqRel);
        all
    }

    /// Runs every processor, `processor(index)` on a thread of its own,
    /// until the machine has ended (`end`, or one failed) and all of them
    /// have returned. `kick(index)` makes that processor leave the guest,
    /// so that it sees that it is over: more than once if need be, as it
    /// does nothing to one just about to enter.
    pub fn run(
        &self,
        processor: impl Fn(u32) -> Result<(), String> + Sync,
        kick: impl Fn(u32),
    ) -> Result<i32, String> {
        let asked = NMI_ASKED.load(Ordering::Acquire);
        let here = Here { count: Mutex::new(self.count()), fewer: Condvar::new() };
        std::thread::scope(|s| {
            for index in 0..self.count() {
                let (here, processor) = (&here, &processor);
                let work = move || {
                    let _gone = Gone { shared: self, here, index };
                    if let Err(e) = processor(index) {
                        self.end(Err(self.name(index) + &e));
                    }
                };
                let thread = std::thread::Builder::new().name(format!("processor {index}"));
                if let Err(e) = thread.spawn_scoped(s, work) {
                    self.end(Err(format!("no thread for processor {index}: {e}")));
                    *lock(&here.count) -= 1;
                }
            }
            let mut asked = asked;
            let mut over = lock(&self.over);
            while over.is_none() {
                let waited = self.ended.wait_timeout(over, NMI_LOOK);
                over = waited.unwrap_or_else(PoisonError::into_inner).0;
                let now = NMI_ASKED.load(Ordering::Acquire);
                if std::mem::replace(&mut asked, now) != now {
                    self.nmi.store(self.entered.load(Ordering::Acquire), Ordering::Release);
                }
                // Again until it has: a kick just before it enters does
                // nothing.
                (0..self.count()).filter(|&index| self.has_errand(index)).for_each(&kick);
            }
            drop(over);
            let mut count = lock(&here.count);
            while *count != 0 {
                (0..self.count()).for_each(&kick);
                let waited = here.fewer.wait_timeout(count, Duration::from_millis(1));
                count = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
        });
        lock(&self.over).take().unwrap_or_else(|| Err("the machine never ended".into()))
    }

    /// Which processor a message is about, on a machine with several.
    fn name(&self, index: u32) -> String {
        if self.count() == 1 { String::new() } else { format!("processor {index}: ") }
    }
}

/// The processors whose threads have not returned.
struct Here {
    count: Mutex<u32>,
    fewer: Condvar,
}

/// Dropped when a processor's thread returns, however it does.
struct Gone<'a, 'b> {
    shared: &'a Shared<'b>,
    here: &'a Here,
    index: u32,
}

impl Drop for Gone<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let index = self.index;
            self.shared.end(Err(format!("galavm itself failed at processor {index}'s work")));
        }
        *lock(&self.here.count) -= 1;
        self.here.fewer.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine of `cpus` processors, whose kernel sends processor n on
    /// from guest address 0x1000 * n.
    fn loaded(cpus: u32) -> Report {
        let entry = Entry { rip: 0x40, ..Entry::default() };
        let parked = |n| crate::boot::Parked::at(Entry { rdi: n, ..entry }, 0x1000 * n);
        Report { entry, parked: (1..u64::from(cpus)).map(parked).collect(), ..Report::default() }
    }

    fn ports() -> Ports {
        Ports::new(Box::new(std::io::sink()), None)
    }

    #[test]
    fn the_first_end_counts_and_the_others_are_stopped() {
        let (ram, report, mut ports) = (Ram::zeroed(1 << 20), loaded(4), ports());
        let shared = Shared::new(&ram, &report, &mut ports, None);
        let kicked: [AtomicBool; 4] = Default::default();
        let ran = shared.run(
            |index| {
                let entry = shared.entry(index).ok_or("not started")?;
                assert_eq!(entry.rdi, u64::from(index));
                if index == 0 {
                    assert_eq!(entry.rip, 0x40);
                    for n in 1..4 {
                        ram.write_u64(0x1000 * n, 0x100 + n).unwrap();
                    }
                } else {
                    assert_eq!(entry.rip, 0x100 + u64::from(index));
                }
                if index == 2 {
                    shared.end(Ok(33));
                    shared.end(Ok(1));
                    return Ok(());
                }
                // In the guest until kicked.
                while !kicked[index as usize].load(Ordering::Relaxed) {
                    std::thread::yield_now();
                }
                assert!(shared.over());
                Ok(())
            },
            |index| kicked[index as usize].store(true, Ordering::Relaxed),
        );
        assert_eq!(ran, Ok(33));
    }

    #[test]
    fn an_nmi_goes_once_to_each_that_runs() {
        let (ram, report, mut ports) = (Ram::zeroed(1 << 20), loaded(3), ports());
        let shared = Shared::new(&ram, &report, &mut ports, None);
        ram.write_u64(0x1000, 0x99).unwrap();
        let sent = AtomicU32::new(0);
        let ran = shared.run(
            |index| {
                let Some(_) = shared.entry(index) else { return Ok(()) };
                while shared.started.load(Ordering::Relaxed) != 2 {
                    std::thread::yield_now();
                }
                if index == 0 {
                    ask_nmi();
                }
                while !shared.take_nmi(index) {
                    std::thread::yield_now();
                }
                assert!(!shared.take_nmi(index));
                // The third never entered the kernel.
                if sent.fetch_add(1, Ordering::Relaxed) == 1 {
                    assert!(!shared.nmi_waits(2));
                    shared.end(Ok(0));
                }
                Ok(())
            },
            |_| {},
        );
        assert_eq!(ran, Ok(0));
    }

    #[test]
    fn the_first_processor_reads_memory_for_the_monitor() {
        let ram = Ram::zeroed(64 << 20);
        // A page table of one 2 MiB page: virtual 0 is physical 2 MiB.
        for (at, entry) in [(0x1000, 0x2003), (0x2000, 0x3003), (0x3000, 0x20_0083)] {
            ram.write_u64(at, entry).unwrap();
        }
        ram.write(0x20_0ffe, b"over a page").unwrap();
        let (report, mut ports) = (loaded(1), ports());
        let shared = Shared::new(&ram, &report, &mut ports, None);
        let long = Duration::from_secs(20);
        std::thread::scope(|s| {
            let machine = s.spawn(|| {
                shared.run(
                    |index| {
                        shared.entry(index).ok_or("not started")?;
                        while !shared.over() {
                            if shared.memory_wanted(index) {
                                shared.read_wanted(0x1000);
                            }
                            std::thread::yield_now();
                        }
                        Ok(())
                    },
                    |_| {},
                )
            });
            assert_eq!(guest_memory(0xffe, 11, long).unwrap(), b"over a page");
            assert!(guest_memory(0x1f_fff0, 32, long).unwrap_err().starts_with("0x200000 is no"));
            assert!(guest_memory(0, MOST_READ + 1, long).is_err());
            shared.end(Ok(0));
            assert_eq!(machine.join().unwrap(), Ok(0));
        });
        assert!(guest_memory(0, 1, Duration::from_millis(1)).is_err());
    }

    #[test]
    fn a_failure_names_its_processor_and_the_parked_need_not_have_started() {
        for (cpus, said) in [(1, "no way on"), (3, "processor 0: no way on")] {
            let (ram, report, mut ports) = (Ram::zeroed(1 << 20), loaded(cpus), ports());
            let shared = Shared::new(&ram, &report, &mut ports, None);
            let ran = shared.run(
                |index| match shared.entry(index) {
                    Some(_) => Err("no way on".into()),
                    None => Ok(()),
                },
                |_| {},
            );
            assert_eq!(ran, Err(said.into()));
        }
    }

    #[test]
    fn dead_only_when_every_started_processor_is() {
        let (ram, report, mut ports) = (Ram::zeroed(1 << 20), loaded(3), ports());
        let shared = Shared::new(&ram, &report, &mut ports, None);
        assert!(shared.entry(0).is_some());
        // Alone: the others wait to be started.
        assert!(shared.halted_for_good());
        ram.write_u64(0x1000, 0x99).unwrap();
        assert!(shared.entry(1).is_some());
        assert!(!shared.halted_for_good());
        // Both, each seen again and again.
        let found = AtomicU32::new(0);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    while found.load(Ordering::Relaxed) == 0 {
                        if shared.halted_for_good() {
                            found.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert!(found.load(Ordering::Relaxed) > 0);
    }
}
