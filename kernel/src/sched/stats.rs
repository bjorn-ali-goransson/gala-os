//! Scheduling statistics per thread (ROADMAP TM step 3; ARCHITECTURE
//! "The task manager", Statistics): how long a thread waits to get a
//! processor, how long it keeps one, and how long it spends blocked --
//! split by **what** it waits on, which is what makes a hang legible.
//!
//! Three distributions per thread, each a fixed [`Hist`] written in
//! place by the scheduler under its own lock (no allocation, no new
//! lock, two clock reads per wake-up and none per sample beyond the one
//! `switch_away` already takes):
//!
//! - **latency**: from the moment a thread became runnable to the moment
//!   a processor took it (`make_ready` to `pick`);
//! - **slice**: how long a turn on a processor lasted, from the switch to
//!   the thread to the switch away from it;
//! - **blocked**: how long it stayed off the processor after it gave it
//!   up to wait, sleep or join, with the span also added to the total of
//!   the [`WaitClass`] it was waiting in.
//!
//! The counts are **cumulative** for the thread's life, as OpenTelemetry's
//! exponential histograms are (ROADMAP OT): the viewer differences two
//! samples to get any window it likes (`taskmgr`'s 1, 10 and 60 s) and
//! the kernel keeps no epochs. That is why a bucket is a `u32` counter
//! and nothing here decays.

/// A value is counted in units of this many nanoseconds (1 << 10): a
/// scheduling span under a microsecond is not worth a bucket of its own.
const UNIT_SHIFT: u32 = 10;
/// Octaves of the unit that have buckets of their own; everything at or
/// over `1 << OCTAVES` units (about 8.6 s) falls in the last bucket.
const OCTAVES: u32 = 23;
/// How many buckets a histogram has: one for everything under the unit,
/// one for the unit itself (the octave with only one value in it), two
/// per octave after that, and one for everything over the top octave.
pub const BUCKETS: usize = 2 * OCTAVES as usize + 1;
/// The last bucket.
const OVER: usize = BUCKETS - 1;

/// A distribution of nanosecond spans in fixed log buckets: bucket 0 is
/// everything under a microsecond, then two buckets an octave (so a
/// reading is within about a quarter of the truth), then one bucket for
/// everything over about 8.6 s.
///
/// `size_of::<Hist>()` is 192 bytes, and a histogram is written in place:
/// a thread's three cost 576 bytes for its whole life, whatever it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hist {
    buckets: [u32; BUCKETS],
    /// Every span added, in nanoseconds (the mean, and the share a wait
    /// class has of a thread's blocked time, are read from this and not
    /// from the buckets).
    total_ns: u64,
    count: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self::new()
    }
}

impl Hist {
    pub const fn new() -> Hist {
        Hist { buckets: [0; BUCKETS], total_ns: 0, count: 0 }
    }

    /// The bucket `ns` is counted in: 0 under the unit, 1 for the unit
    /// itself, then `2 * octave + half` for the halves of every octave
    /// after it, and [`OVER`] for everything over the top one.
    pub fn bucket_of(ns: u64) -> usize {
        let v = ns >> UNIT_SHIFT;
        if v == 0 {
            return 0;
        }
        let e = 63 - v.leading_zeros();
        if e == 0 {
            return 1;
        }
        if e >= OCTAVES {
            return OVER;
        }
        // The bit below the leading one says which half of the octave.
        let half = (v >> (e - 1)) & 1;
        2 * e as usize + half as usize
    }

    /// The largest span bucket `k` holds, in nanoseconds; `u64::MAX` for
    /// the last one, which has no top.
    pub fn top_of(k: usize) -> u64 {
        match k {
            0 => (1 << UNIT_SHIFT) - 1,
            1 => (2 << UNIT_SHIFT) - 1,
            k if k >= OVER => u64::MAX,
            k => {
                let (e, half) = (k as u32 / 2, k as u32 % 2);
                let step = 1u64 << (e - 1);
                (((1u64 << e) + (half as u64 + 1) * step) << UNIT_SHIFT) - 1
            }
        }
    }

    /// Counts a span of `ns`.
    pub fn add(&mut self, ns: u64) {
        self.buckets[Hist::bucket_of(ns)] = self.buckets[Hist::bucket_of(ns)].saturating_add(1);
        self.total_ns = self.total_ns.saturating_add(ns);
        self.count = self.count.saturating_add(1);
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn total_ns(&self) -> u64 {
        self.total_ns
    }

    pub fn buckets(&self) -> &[u32; BUCKETS] {
        &self.buckets
    }

    /// The `per_mille`th percentile: the top of the bucket the sample at
    /// that rank falls in, so a reading never understates (the usual
    /// reading of a histogram quantile). 0 when nothing is counted.
    pub fn quantile(&self, per_mille: u32) -> u64 {
        quantile_of(&self.buckets, per_mille)
    }
}

/// `quantile` over bare buckets: what a viewer that has differenced two
/// cumulative samples reads them with, so the kernel and the viewer
/// answer the same number from the same counts.
pub fn quantile_of(buckets: &[u32; BUCKETS], per_mille: u32) -> u64 {
    let total: u64 = buckets.iter().map(|&c| u64::from(c)).sum();
    if total == 0 {
        return 0;
    }
    // The rank of the sample asked for, counting from 1: p50 of 4
    // samples is the 2nd, p99 of 100 the 99th, p100 the last.
    let rank = (total * u64::from(per_mille.min(1000))).div_ceil(1000).max(1);
    let mut seen = 0u64;
    for (k, &c) in buckets.iter().enumerate() {
        seen += u64::from(c);
        if seen >= rank {
            return Hist::top_of(k);
        }
    }
    Hist::top_of(BUCKETS - 1)
}

/// The most of a wait's object a [`WaitNote`] keeps.
pub const NOTE: usize = 72;

/// Which object a wait is on, for the state dump: the kind of the first
/// object the wait names, its name where it has one, and how many
/// objects there are in all -- so a thread that is stuck says what it is
/// stuck on and not only that it is stuck on an event.
///
/// The text is built where the wait is prepared and copied into the
/// thread, because the object itself is gone from the dump's reach by
/// then (the dump runs under the scheduler's lock, which may not take an
/// object's). It is a fixed buffer for the same reason the histograms
/// are: a thread's statistics never allocate.
#[derive(Clone, Copy)]
pub struct WaitNote {
    text: [u8; NOTE],
    len: u8,
}

impl WaitNote {
    pub const fn new() -> WaitNote {
        WaitNote { text: [0; NOTE], len: 0 }
    }

    /// Its text, empty when no object was named.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len as usize]).unwrap_or("")
    }

    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.len as usize == NOTE {
                return;
            }
            // Printable ASCII only: a name comes from a program, and the
            // log is read as text. Anything else stands as `?`.
            self.text[self.len as usize] = if (0x20..0x7f).contains(&b) { b } else { b'?' };
            self.len += 1;
        }
    }

    fn number(&mut self, mut n: usize) {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 || at == 0 {
                break;
            }
        }
        self.push(&digits[at..]);
    }
}

impl Default for WaitNote {
    fn default() -> Self {
        WaitNote::new()
    }
}

/// The note for a wait on `count` objects whose first is of kind `kind`
/// and named `name` (UTF-16, as the namespace keeps it; `None` when the
/// object has no name): `Event "\BaseNamedObjects\..."` and, for a wait
/// on a set, `1 of 7`. `signals` is how often that object has become
/// signaled, which says whether anybody signals it at all -- the one
/// thing a thread stuck on an anonymous event cannot otherwise tell.
/// Separate from the objects themselves so the shape of the line is
/// settled by a test and not by a boot run.
pub fn note_for(kind: &str, name: Option<&[u16]>, count: usize, signals: Option<u32>) -> WaitNote {
    let mut note = WaitNote::new();
    note.push(kind.as_bytes());
    if let Some(name) = name {
        note.push(b" \"");
        for &unit in name {
            let b = if unit < 0x80 { unit as u8 } else { b'?' };
            note.push(&[b]);
        }
        note.push(b"\"");
    }
    if count > 1 {
        note.push(b" (1 of ");
        note.number(count);
        note.push(b")");
    }
    match signals {
        Some(0) => note.push(b", never signaled"),
        Some(n) => {
            note.push(b", signaled ");
            note.number(n as usize);
            note.push(b"x");
        }
        None => {}
    }
    note
}

/// What a thread is waiting on. Derived from the object a wait names
/// where the waiter knows it (`nt::wait`), else from the module the wait
/// was prepared in ([`WaitClass::of_site`]), which the scheduler already
/// records for the state dump.
///
/// Windows' own answer is no use for this: SYSTEM_THREAD_INFORMATION's
/// WaitReason reads `UserRequest` (6) for a thread blocked on an event
/// and for one in a sleep alike, and keeps the last wait's value while
/// the thread runs (measured on a Windows 11 machine build 26200,
/// ARCHITECTURE "The task manager"). So where a thread waits is gala's
/// own account of itself, not an ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum WaitClass {
    /// Not waiting, or nothing recorded yet.
    None = 0,
    /// A dispatcher object: an event, a semaphore, a mutant, a job.
    Event = 1,
    /// A sleep, a timer, a timed wait with no object.
    Timer = 2,
    Pipe = 3,
    Socket = 4,
    /// A file, a volume or the disk.
    Disk = 5,
    /// A keyed event (a critical section, SRW lock or condition
    /// variable), or one of the kernel's own locks.
    Lock = 6,
    /// The desktop's input queue, a window message, a Wayland client.
    Input = 7,
    /// Another process or thread: a join, an exit, a fork.
    Process = 8,
    /// Something else (the class is the module's; `of_site`).
    Other = 9,
}

/// How many classes there are (the per-class totals' length).
pub const CLASSES: usize = 10;

impl WaitClass {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn from_index(i: usize) -> WaitClass {
        use WaitClass::*;
        [None, Event, Timer, Pipe, Socket, Disk, Lock, Input, Process, Other][i.min(CLASSES - 1)]
    }

    /// Its name as the task manager's Wait column shows it.
    pub fn name(self) -> &'static str {
        match self {
            WaitClass::None => "-",
            WaitClass::Event => "Event",
            WaitClass::Timer => "Timer",
            WaitClass::Pipe => "Pipe",
            WaitClass::Socket => "Socket",
            WaitClass::Disk => "Disk",
            WaitClass::Lock => "Lock",
            WaitClass::Input => "Input",
            WaitClass::Process => "Process",
            WaitClass::Other => "Other",
        }
    }

    /// The class of a wait prepared in source file `file`: the module
    /// says what the wait is about wherever one module serves one kind of
    /// wait. `nt/wait.rs` and `nt/thread.rs` serve every kind, so a
    /// waiter there names the class itself (`sched::wait_as`) and this is
    /// only what is left when none did.
    ///
    /// A path is matched by what it ends with, so it reads the same under
    /// every build directory and on both path separators.
    pub fn of_site(file: &str) -> WaitClass {
        let has = |part: &str| ends_with_path(file, part);
        if has("nt/pipe.rs") || has("nt/conhost.rs") {
            WaitClass::Pipe
        } else if has("nt/afd.rs") || has("net/tcp.rs") || has("net/socket.rs") {
            WaitClass::Socket
        } else if has("nt/file.rs")
            || has("nt/disk.rs")
            || has("nt/pagefile.rs")
            || has("disk.rs")
            || has("disk/mod.rs")
        {
            WaitClass::Disk
        } else if has("nt/locks.rs") || has("nt/keyed_event.rs") || has("sync/mod.rs") {
            WaitClass::Lock
        } else if has("nt/timer.rs") || has("lx/timerfd.rs") || has("time.rs") {
            WaitClass::Timer
        } else if has("nt/window.rs")
            || has("nt/winsta.rs")
            || has("wayland/mod.rs")
            || has("nt/desktop/mod.rs")
        {
            WaitClass::Input
        } else if has("nt/process.rs") || has("lx/fork.rs") || has("sched/mod.rs") {
            WaitClass::Process
        } else {
            WaitClass::Other
        }
    }
}

/// Whether `path` ends with `tail` at a path separator (`/` or `\`), so
/// `kernel/src/nt/pipe.rs` ends with `nt/pipe.rs` and `snt/pipe.rs`
/// does not.
fn ends_with_path(path: &str, tail: &str) -> bool {
    let normalized = |b: u8| if b == b'\\' { b'/' } else { b };
    let (p, t) = (path.as_bytes(), tail.as_bytes());
    if p.len() < t.len() {
        return false;
    }
    let at = p.len() - t.len();
    if !p[at..].iter().zip(t).all(|(&a, &b)| normalized(a) == normalized(b)) {
        return false;
    }
    at == 0 || normalized(p[at - 1]) == b'/'
}

/// One thread's statistics as a reader sees them ([`crate::sched::thread_stats`]).
#[derive(Clone, Copy, Debug)]
pub struct ThreadStats {
    /// The scheduler's id (its slot and generation).
    pub id: usize,
    /// The kernel's name for it (`"nt thread"`, `"reaper"`, ...).
    pub name: &'static str,
    /// Nanoseconds it has run on a processor, the turn in progress
    /// included.
    pub cpu_ns: u64,
    /// Times a processor switched to it (wraps, as
    /// SYSTEM_THREAD_INFORMATION's ContextSwitches does).
    pub switches: u32,
    /// Its state as the state dump names it (`"running"`, `"waiting"`...),
    /// or `"idle"` while a processor is idling on it.
    pub state: &'static str,
    /// It is a processor's idle thread, whether it is on that processor
    /// at this moment or not: its processor time is the machine's
    /// idleness and not a thread's work.
    pub idle: bool,
    /// What it is waiting on now ([`WaitClass::None`] when it is not).
    pub wait: WaitClass,
    /// Where the wait it is in now was prepared (`file:line`; empty when
    /// it is not waiting or no site was recorded).
    pub wait_file: &'static str,
    pub wait_line: u32,
    /// How long it has been off the processor in the wait it is in now,
    /// in nanoseconds (0 when it is not waiting).
    pub waiting_ns: u64,
    pub latency: Hist,
    pub slice: Hist,
    pub blocked: Hist,
    /// Blocked nanoseconds by [`WaitClass`] (indexed by `WaitClass::index`).
    pub blocked_by_class: [u64; CLASSES],
}

/// The counters a thread carries; `Hist`s are written in place, so a
/// thread's statistics never allocate after it is made.
pub struct Counters {
    /// When it last became runnable (`make_ready`); 0 when it has not.
    pub ready_at: u64,
    /// When it last gave up a processor to wait; 0 when it did not.
    pub blocked_since: u64,
    /// What that wait is on.
    pub wait: WaitClass,
    /// The class the next wait of this thread is on, set by the waiter
    /// before it prepares the wait (`sched::wait_as`); taken when the
    /// wait begins.
    pub next_wait: Option<WaitClass>,
    /// Which object the wait it is in now is on ([`WaitNote`]); empty
    /// where the waiter named none.
    pub note: WaitNote,
    /// The note for the next wait, set beside `next_wait`
    /// (`sched::waiting_for`) and taken with it.
    pub next_note: WaitNote,
    pub latency: Hist,
    pub slice: Hist,
    pub blocked: Hist,
    pub blocked_by_class: [u64; CLASSES],
}

impl Counters {
    pub const fn new() -> Counters {
        Counters {
            ready_at: 0,
            blocked_since: 0,
            wait: WaitClass::None,
            next_wait: None,
            note: WaitNote::new(),
            next_note: WaitNote::new(),
            latency: Hist::new(),
            slice: Hist::new(),
            blocked: Hist::new(),
            blocked_by_class: [0; CLASSES],
        }
    }

    /// The thread became runnable at `now`: the wait it was in, if any,
    /// is over and counted.
    pub fn became_ready(&mut self, now: u64) {
        if self.blocked_since != 0 {
            let span = now.saturating_sub(self.blocked_since);
            self.blocked.add(span);
            let k = self.wait.index();
            self.blocked_by_class[k] = self.blocked_by_class[k].saturating_add(span);
            self.blocked_since = 0;
            self.wait = WaitClass::None;
        }
        self.ready_at = now;
    }

    /// A processor took it at `now`.
    pub fn took_cpu(&mut self, now: u64) {
        if self.ready_at != 0 {
            self.latency.add(now.saturating_sub(self.ready_at));
            self.ready_at = 0;
        }
    }

    /// It gave up a processor at `now` to wait. `site` is the class of
    /// the module the wait was prepared in, which wins wherever that
    /// module says what the wait is about; a class the waiter named
    /// ([`Counters::next_wait`]) is used only where it does not
    /// (`nt/wait.rs` serves every kind of object from one place), so a
    /// class named by a wait that then did not block cannot be read as a
    /// later wait's.
    pub fn began_wait(&mut self, now: u64, site: WaitClass) {
        self.blocked_since = now.max(1);
        let named = self.next_wait.take();
        self.wait = if site == WaitClass::Other { named.unwrap_or(site) } else { site };
        self.note = core::mem::take(&mut self.next_note);
    }
}

impl Default for Counters {
    fn default() -> Self {
        Counters::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait on one named object says its kind and its name; a wait on
    /// a set says how many it is on, so a thread stuck on a set is not
    /// read as stuck on its first object alone. An unnamed object says
    /// its kind only.
    #[test]
    fn a_note_names_the_object_a_wait_is_on() {
        let name: Vec<u16> = "\\BaseNamedObjects\\Local\\thing".encode_utf16().collect();
        assert_eq!(
            note_for("Event", Some(&name), 1, None).as_str(),
            "Event \"\\BaseNamedObjects\\Local\\thing\""
        );
        assert_eq!(
            note_for("Event", Some(&name), 7, None).as_str().split(" (").nth(1),
            Some("1 of 7)")
        );
        assert_eq!(note_for("Mutant", None, 1, None).as_str(), "Mutant");
        assert_eq!(note_for("Thread", None, 2, None).as_str(), "Thread (1 of 2)");
    }

    /// A thread stuck on an anonymous event is told whether anybody has
    /// ever signaled it: that, and not a name, is what says the signaler
    /// is missing (a program's own events usually have no names).
    #[test]
    fn a_note_says_whether_anybody_signals_it() {
        assert_eq!(note_for("Event", None, 1, Some(0)).as_str(), "Event, never signaled");
        assert_eq!(note_for("Event", None, 1, Some(12)).as_str(), "Event, signaled 12x");
        assert_eq!(note_for("Event", None, 6, Some(3)).as_str(), "Event (1 of 6), signaled 3x");
    }

    /// A name longer than the buffer is cut, not spilled, and what is
    /// kept is still readable text (a name comes from a program).
    #[test]
    fn a_note_is_bounded_and_printable() {
        let long: Vec<u16> = core::iter::repeat_n(b'x' as u16, NOTE * 2).collect();
        let note = note_for("Event", Some(&long), 1, None);
        assert_eq!(note.as_str().len(), NOTE);
        assert!(note.as_str().starts_with("Event \"xxx"));
        let odd: Vec<u16> = vec![0x41, 0x9, 0x1f, 0x7f, 0x4e2d, 0x42];
        assert_eq!(note_for("Event", Some(&odd), 1, None).as_str(), "Event \"A????B\"");
    }

    /// Every bucket's top is above the bucket's own values and below the
    /// next bucket's, and a value lands in the bucket whose top is the
    /// first at or above it.
    #[test]
    fn buckets_are_ordered_and_cover_every_span() {
        let mut last = 0;
        for k in 0..BUCKETS - 1 {
            let top = Hist::top_of(k);
            assert!(top > last, "bucket {k} top {top} after {last}");
            last = top;
        }
        assert_eq!(Hist::top_of(BUCKETS - 1), u64::MAX);
        for ns in [0, 1, 1023, 1024, 2047, 4096, 1_000_000, 50_000_000, 1_000_000_000] {
            let k = Hist::bucket_of(ns);
            assert!(ns <= Hist::top_of(k), "{ns} in bucket {k} (top {})", Hist::top_of(k));
            assert!(k == 0 || ns > Hist::top_of(k - 1), "{ns} is not in bucket {}", k - 1);
        }
    }

    /// A reading is within a quarter of the truth over the whole range
    /// (two buckets an octave), which is what the view's percentiles are
    /// worth.
    #[test]
    fn a_bucket_is_at_most_a_quarter_above_its_values() {
        for e in 1..OCTAVES {
            for ns in [1u64 << (e + UNIT_SHIFT), 3 << (e + UNIT_SHIFT - 1)] {
                let top = Hist::top_of(Hist::bucket_of(ns));
                assert!(top < ns + ns / 2, "{ns} reads as {top}");
            }
        }
        // The first two buckets are coarser on purpose: everything under
        // a microsecond is one bucket and everything under two is the
        // next, since a scheduling span that short says nothing.
        assert_eq!(Hist::top_of(Hist::bucket_of(0)), (1 << UNIT_SHIFT) - 1);
        assert_eq!(Hist::top_of(Hist::bucket_of(1 << UNIT_SHIFT)), (2 << UNIT_SHIFT) - 1);
        // Everything over the top octave falls in the last bucket, whose
        // own top is about 8.6 s.
        assert_eq!(Hist::bucket_of(1 << (OCTAVES + UNIT_SHIFT)), OVER);
        assert_eq!(Hist::bucket_of(u64::MAX), OVER);
        assert!(Hist::top_of(OVER - 1) > 8_000_000_000, "the last octave reaches seconds");
    }

    #[test]
    fn nothing_counted_has_no_percentiles() {
        let h = Hist::new();
        assert_eq!((h.count(), h.total_ns(), h.quantile(500)), (0, 0, 0));
    }

    /// p50, p95 and p99 of a hundred equal spans are that span's bucket,
    /// and the total and count are exact however coarse the buckets are.
    #[test]
    fn equal_spans_read_as_their_own_bucket() {
        let mut h = Hist::new();
        for _ in 0..100 {
            h.add(50_000_000);
        }
        let top = Hist::top_of(Hist::bucket_of(50_000_000));
        assert_eq!((h.quantile(500), h.quantile(950), h.quantile(990)), (top, top, top));
        assert_eq!((h.count(), h.total_ns()), (100, 5_000_000_000));
        assert!((50_000_000..75_000_000).contains(&top), "50 ms reads as {top}");
    }

    /// One slow span in a hundred fast ones moves p99 and leaves p50
    /// where it was: the point of keeping a distribution and not a mean.
    #[test]
    fn a_tail_moves_p99_and_not_p50() {
        let mut h = Hist::new();
        for _ in 0..99 {
            h.add(10_000);
        }
        h.add(2_000_000_000);
        let fast = Hist::top_of(Hist::bucket_of(10_000));
        assert_eq!(h.quantile(500), fast);
        assert_eq!(h.quantile(950), fast);
        assert!(h.quantile(1000) >= 2_000_000_000);
        // The rank rounds up, so p99 of 100 samples is the 99th and the
        // single slow one is the 100th.
        assert_eq!(h.quantile(990), fast);
        let mut h2 = h;
        h2.add(2_000_000_000);
        assert!(h2.quantile(990) >= 2_000_000_000, "two slow in 101 move p99");
    }

    /// A viewer that differences two cumulative samples reads the same
    /// percentile the kernel would from the difference.
    #[test]
    fn differencing_two_samples_gives_the_window() {
        let mut h = Hist::new();
        for _ in 0..50 {
            h.add(1_000_000);
        }
        let before = *h.buckets();
        for _ in 0..50 {
            h.add(100_000_000);
        }
        let mut window = [0u32; BUCKETS];
        for (k, w) in window.iter_mut().enumerate() {
            *w = h.buckets()[k] - before[k];
        }
        assert_eq!(quantile_of(&window, 500), Hist::top_of(Hist::bucket_of(100_000_000)));
        assert_eq!(quantile_of(&before, 500), Hist::top_of(Hist::bucket_of(1_000_000)));
    }

    /// A class the waiter named is used where the site says nothing, and
    /// the site's own class wins where it does -- so a class left over
    /// from a wait that never blocked cannot be read as a later wait's.
    #[test]
    fn the_site_wins_over_a_class_left_over() {
        let mut c = Counters::new();
        c.next_wait = Some(WaitClass::Event);
        c.began_wait(1_000, WaitClass::Pipe);
        assert_eq!(c.wait, WaitClass::Pipe);
        assert!(c.next_wait.is_none(), "the class is taken either way");
        c.became_ready(2_000);
        c.began_wait(3_000, WaitClass::Other);
        assert_eq!(c.wait, WaitClass::Other, "and is not kept for the next wait");
    }

    #[test]
    fn a_counted_span_is_added_to_its_wait_class() {
        let mut c = Counters::new();
        c.next_wait = Some(WaitClass::Pipe);
        c.began_wait(1_000, WaitClass::Other);
        assert_eq!(c.wait, WaitClass::Pipe);
        c.became_ready(1_000 + 7_000_000);
        assert_eq!(c.blocked_by_class[WaitClass::Pipe.index()], 7_000_000);
        assert_eq!(c.blocked.count(), 1);
        assert_eq!(c.wait, WaitClass::None);
        // With no class named, the site's class is used.
        c.began_wait(10_000_000, WaitClass::Socket);
        assert_eq!(c.wait, WaitClass::Socket);
        c.became_ready(12_000_000);
        assert_eq!(c.blocked_by_class[WaitClass::Socket.index()], 2_000_000);
        // Becoming ready without a wait counts nothing.
        c.became_ready(20_000_000);
        assert_eq!(c.blocked.count(), 2);
    }

    #[test]
    fn latency_is_the_wait_for_a_processor() {
        let mut c = Counters::new();
        c.became_ready(1_000_000);
        c.took_cpu(1_500_000);
        assert_eq!(c.latency.count(), 1);
        assert_eq!(c.latency.total_ns(), 500_000);
        // A second turn without becoming ready again counts nothing.
        c.took_cpu(2_000_000);
        assert_eq!(c.latency.count(), 1);
    }

    /// The module a wait was prepared in says what the wait is about,
    /// under any build directory and on either separator.
    #[test]
    fn a_site_names_its_class() {
        for (file, class) in [
            ("kernel/src/nt/pipe.rs", WaitClass::Pipe),
            ("/home/x/gala-os/kernel/src/nt/afd.rs", WaitClass::Socket),
            ("kernel\\src\\nt\\file.rs", WaitClass::Disk),
            ("kernel/src/disk/mod.rs", WaitClass::Disk),
            ("kernel/src/nt/locks.rs", WaitClass::Lock),
            ("kernel/src/wayland/mod.rs", WaitClass::Input),
            ("kernel/src/lx/fork.rs", WaitClass::Process),
            ("kernel/src/nt/wait.rs", WaitClass::Other),
            ("kernel/src/selftest.rs", WaitClass::Other),
        ] {
            assert_eq!(WaitClass::of_site(file), class, "{file}");
        }
        // A tail must meet a separator: `snt/pipe.rs` is not `nt/pipe.rs`.
        assert_eq!(WaitClass::of_site("kernel/src/snt/pipe.rs"), WaitClass::Other);
        assert_eq!(WaitClass::of_site("nt/pipe.rs"), WaitClass::Pipe);
    }

    #[test]
    fn every_class_has_an_index_and_a_name() {
        for i in 0..CLASSES {
            let c = WaitClass::from_index(i);
            assert_eq!(c.index(), i);
            assert!(!c.name().is_empty());
        }
    }
}
