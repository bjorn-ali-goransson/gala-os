//! gala's Task Manager (ROADMAP TM; ARCHITECTURE "The task manager"):
//! the parts without system calls, so they run under `cargo test` on the
//! host.
//!
//! - [`parse_processes`] and [`parse_perf`]: the kernel's records
//!   (GalaTasks ops 0 and 1, `kernel/src/nt/tasks.rs`);
//! - [`Shares`]: each process's share of the processors between two
//!   samples, as Windows' Task Manager shows it (of all processors);
//! - [`rows`]: the Processes view's rows, grouped as Windows groups them
//!   (Apps, Background processes) with the Linux processes grouped by
//!   WSL distribution (gala's UI says "Linux": ARCHITECTURE "The WSL
//!   facade"), each group sorted by the chosen column and filtered by
//!   the search (a name, a PID); [`details`] the Details view's flat
//!   rows;
//! - the numbers' formats ([`memory`], [`percent`], [`cpu_time`],
//!   [`speed`]);
//! - [`History`], a fixed ring of samples, [`line`], its points in a
//!   box (a Performance graph's, a row's sparkline), and [`Trails`],
//!   one ring pair per process behind the CPU and Memory columns'
//!   sparklines;
//! - [`parse_threads`], [`Hist`] and [`Stats`]: the kernel's per-thread
//!   scheduling statistics (GalaTasks op 4), the percentiles read out of
//!   its cumulative histograms over a chosen [`Window`], and
//!   [`Stats::waits`], the blocked time split by what is waited on --
//!   the Statistics view's model;
//! - [`copy_text`]: what a view's Copy button puts on the clipboard, so
//!   a view can be pasted to a person or an agent.
//!
//! `no_std` with `alloc`: `taskmgr.exe` is freestanding (`gala_heap`).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write;

/// The kernel's record flags (nt::tasks).
pub const FLAG_LINUX: u32 = 1;
pub const FLAG_WINDOW: u32 = 2;
pub const FLAG_ELEVATED: u32 = 4;
pub const FLAG_WOW64: u32 = 8;
pub const FLAG_HUNG: u32 = 16;
pub const FLAG_UNINTERRUPTIBLE: u32 = 32;

/// The layout version this program reads.
pub const VERSION: u32 = 1;

/// One process as the kernel lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u64,
    pub parent: u64,
    /// NT time (100 ns since 1601).
    pub create_time: u64,
    pub cpu_ns: u64,
    pub working_set: u64,
    pub commit: u64,
    pub hwnd: u64,
    pub threads: u32,
    /// Handles (Windows) or open fds (Linux).
    pub handles: u32,
    pub session: u32,
    pub flags: u32,
    pub uid: u32,
    pub image: String,
    pub command_line: String,
    pub user: String,
    /// The WSL distribution (empty: none).
    pub distro: String,
    /// Its taskbar window's title (empty: none).
    pub title: String,
}

impl Proc {
    pub fn is_linux(&self) -> bool {
        self.flags & FLAG_LINUX != 0
    }

    /// Not responding: a window that does not answer, or a Linux
    /// process in an uninterruptible wait.
    pub fn not_responding(&self) -> bool {
        self.flags & (FLAG_HUNG | FLAG_UNINTERRUPTIBLE) != 0
    }

    /// The name the Processes view shows: an app's window title (no
    /// version resource gives a description here), else its image.
    pub fn name(&self) -> &str {
        if self.group() == Group::Apps && !self.title.is_empty() {
            &self.title
        } else {
            &self.image
        }
    }

    pub fn group(&self) -> Group {
        if self.is_linux() {
            Group::Linux(self.distro.clone())
        } else if self.flags & FLAG_WINDOW != 0 {
            Group::Apps
        } else {
            Group::Background
        }
    }

    /// Its platform as the Details view says it.
    pub fn platform(&self) -> &'static str {
        if self.is_linux() {
            "Linux"
        } else if self.flags & FLAG_WOW64 != 0 {
            "Windows (32-bit)"
        } else {
            "Windows"
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The processes' answer: (the monotonic time in ns, the processors,
/// the processes). None for another layout or a short buffer.
pub fn parse_processes(b: &[u8]) -> Option<(u64, u32, Vec<Proc>)> {
    if u32_at(b, 0)? != VERSION {
        return None;
    }
    let count = u32_at(b, 4)? as usize;
    let size = u32_at(b, 8)? as usize;
    let cpus = u32_at(b, 12)?;
    let now = u64_at(b, 16)?;
    let mut out = Vec::new();
    for i in 0..count {
        let r = 32 + size * i;
        let text = |k: usize| -> Option<String> {
            let at = u32_at(b, r + 80 + 8 * k)? as usize;
            let n = u32_at(b, r + 84 + 8 * k)? as usize;
            Some(String::from_utf8_lossy(b.get(at..at + n)?).into_owned())
        };
        out.push(Proc {
            pid: u64_at(b, r)?,
            parent: u64_at(b, r + 8)?,
            create_time: u64_at(b, r + 16)?,
            cpu_ns: u64_at(b, r + 24)?,
            working_set: u64_at(b, r + 32)?,
            commit: u64_at(b, r + 40)?,
            hwnd: u64_at(b, r + 48)?,
            threads: u32_at(b, r + 56)?,
            handles: u32_at(b, r + 60)?,
            session: u32_at(b, r + 64)?,
            flags: u32_at(b, r + 68)?,
            uid: u32_at(b, r + 72)?,
            image: text(0)?,
            command_line: text(1)?,
            user: text(2)?,
            distro: text(3)?,
            title: text(4)?,
        });
    }
    Some((now, cpus, out))
}

/// The machine's load as the kernel gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Perf {
    pub now_ns: u64,
    pub memory_total: u64,
    pub memory_used: u64,
    pub commit: u64,
    pub disk_read: u64,
    pub disk_written: u64,
    pub net_received: u64,
    pub net_sent: u64,
    pub has_disk: bool,
    pub has_network: bool,
    pub processes: u32,
    pub threads: u32,
    pub handles: u32,
    /// Per processor: (busy, idle) ns.
    pub cpus: Vec<(u64, u64)>,
}

pub fn parse_perf(b: &[u8]) -> Option<Perf> {
    if u32_at(b, 0)? != VERSION {
        return None;
    }
    let n = u32_at(b, 4)? as usize;
    let devices = u32_at(b, 72)?;
    let mut cpus = Vec::new();
    for i in 0..n {
        cpus.push((u64_at(b, 128 + 16 * i)?, u64_at(b, 136 + 16 * i)?));
    }
    Some(Perf {
        now_ns: u64_at(b, 8)?,
        memory_total: u64_at(b, 16)?,
        memory_used: u64_at(b, 24)?,
        commit: u64_at(b, 32)?,
        disk_read: u64_at(b, 40)?,
        disk_written: u64_at(b, 48)?,
        net_received: u64_at(b, 56)?,
        net_sent: u64_at(b, 64)?,
        has_disk: devices & 1 != 0,
        has_network: devices & 2 != 0,
        processes: u32_at(b, 76)?,
        threads: u32_at(b, 80)?,
        handles: u32_at(b, 84)?,
        cpus,
    })
}

/// Busy share of a processor between two samples, in per mille.
pub fn cpu_busy(before: (u64, u64), after: (u64, u64)) -> u32 {
    let busy = after.0.saturating_sub(before.0);
    let idle = after.1.saturating_sub(before.1);
    ((busy * 1000).checked_div(busy + idle).unwrap_or(0)).min(1000) as u32
}

/// Each process's CPU share between the previous sample and this one,
/// in per mille of all processors (Windows' Task Manager: 100% is every
/// processor busy).
#[derive(Default)]
pub struct Shares {
    before: Vec<(u64, u64)>,
    before_ns: u64,
}

impl Shares {
    /// The shares for `procs` (sampled at `now_ns` on `cpus`
    /// processors), in their order; the sample is kept for the next
    /// call. The first call (no sample before) gives zeros.
    pub fn update(&mut self, now_ns: u64, cpus: u32, procs: &[Proc]) -> Vec<u32> {
        let span = now_ns.saturating_sub(self.before_ns) * u64::from(cpus.max(1));
        let first = self.before.is_empty() && self.before_ns == 0;
        let shares = procs
            .iter()
            .map(|p| {
                let was = self.before.iter().find(|(pid, _)| *pid == p.pid).map(|&(_, ns)| ns);
                match was {
                    Some(was) if !first && span > 0 => {
                        ((p.cpu_ns.saturating_sub(was) * 1000) / span).min(1000) as u32
                    }
                    // A new process: its time so far since the sample.
                    None if !first && span > 0 => ((p.cpu_ns * 1000) / span).min(1000) as u32,
                    _ => 0,
                }
            })
            .collect();
        self.before = procs.iter().map(|p| (p.pid, p.cpu_ns)).collect();
        self.before_ns = now_ns;
        shares
    }
}

/// A group of the Processes view.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Apps,
    Background,
    /// Linux processes of a WSL distribution (named), or of the Linux
    /// personality itself (empty name).
    Linux(String),
}

impl Group {
    /// Its heading (without the count).
    pub fn heading(&self) -> String {
        match self {
            Group::Apps => String::from("Apps"),
            Group::Background => String::from("Background processes"),
            Group::Linux(d) if d.is_empty() => String::from("Linux"),
            Group::Linux(d) => {
                let mut s = String::from("Linux: ");
                s.push_str(d);
                s
            }
        }
    }
}

/// The Processes and Details views' columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Pid,
    Status,
    User,
    Cpu,
    Memory,
    CpuTime,
    Commit,
    Threads,
    Handles,
    Platform,
    CommandLine,
}

impl Column {
    pub fn title(self) -> &'static str {
        match self {
            Column::Name => "Name",
            Column::Pid => "PID",
            Column::Status => "Status",
            Column::User => "User name",
            Column::Cpu => "CPU",
            Column::Memory => "Memory",
            Column::CpuTime => "CPU time",
            Column::Commit => "Commit size",
            Column::Threads => "Threads",
            Column::Handles => "Handles",
            Column::Platform => "Platform",
            Column::CommandLine => "Command line",
        }
    }

    /// Numbers sort largest first at the first click, as Windows does.
    pub fn descending_first(self) -> bool {
        matches!(
            self,
            Column::Cpu
                | Column::Memory
                | Column::CpuTime
                | Column::Commit
                | Column::Threads
                | Column::Handles
        )
    }
}

/// How the rows are sorted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort {
    pub column: Column,
    pub descending: bool,
}

impl Sort {
    /// A click on `column`'s header: the same column flips, another
    /// starts in its first direction.
    pub fn clicked(self, column: Column) -> Sort {
        if self.column == column {
            Sort { column, descending: !self.descending }
        } else {
            Sort { column, descending: column.descending_first() }
        }
    }
}

/// The text a cell shows.
pub fn cell(p: &Proc, share: u32, column: Column, processes_view: bool) -> String {
    let mut s = String::new();
    match column {
        Column::Name => s.push_str(if processes_view { p.name() } else { &p.image }),
        Column::Pid => {
            let _ = write!(s, "{}", p.pid);
        }
        Column::Status => s.push_str(if p.not_responding() {
            "Not responding"
        } else if processes_view {
            ""
        } else {
            "Running"
        }),
        Column::User => s.push_str(&p.user),
        Column::Cpu => s = percent(share),
        Column::Memory => s = memory(p.working_set),
        Column::CpuTime => s = cpu_time(p.cpu_ns),
        Column::Commit => s = memory(p.commit),
        Column::Threads => {
            let _ = write!(s, "{}", p.threads);
        }
        Column::Handles => {
            let _ = write!(s, "{}", p.handles);
        }
        Column::Platform => {
            s.push_str(p.platform());
            if !p.distro.is_empty() {
                s.push_str(" (");
                s.push_str(&p.distro);
                s.push(')');
            }
        }
        Column::CommandLine => s.push_str(&p.command_line),
    }
    s
}

fn compare(a: &Proc, sa: u32, b: &Proc, sb: u32, column: Column, processes_view: bool) -> Ordering {
    let lower = |s: &str| -> String { s.chars().flat_map(char::to_lowercase).collect() };
    let by = match column {
        Column::Name => {
            let (x, y) = if processes_view { (a.name(), b.name()) } else { (&*a.image, &*b.image) };
            lower(x).cmp(&lower(y))
        }
        Column::Pid => a.pid.cmp(&b.pid),
        Column::Status => a.not_responding().cmp(&b.not_responding()),
        Column::User => lower(&a.user).cmp(&lower(&b.user)),
        Column::Cpu => sa.cmp(&sb),
        Column::Memory => a.working_set.cmp(&b.working_set),
        Column::CpuTime => a.cpu_ns.cmp(&b.cpu_ns),
        Column::Commit => a.commit.cmp(&b.commit),
        Column::Threads => a.threads.cmp(&b.threads),
        Column::Handles => a.handles.cmp(&b.handles),
        Column::Platform => a.platform().cmp(b.platform()).then(a.distro.cmp(&b.distro)),
        Column::CommandLine => lower(&a.command_line).cmp(&lower(&b.command_line)),
    };
    // Ties in PID order, whichever way.
    by.then(a.pid.cmp(&b.pid))
}

/// Whether `p` matches the search `filter` (empty: everything): a part
/// of its shown name or image (any case), or its PID's digits.
pub fn matches(p: &Proc, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    let lower = |s: &str| -> String { s.chars().flat_map(char::to_lowercase).collect() };
    let f = lower(filter);
    if lower(p.name()).contains(&f) || lower(&p.image).contains(&f) {
        return true;
    }
    let mut pid = String::new();
    let _ = write!(pid, "{}", p.pid);
    pid.starts_with(&f)
}

/// A row of the Processes view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Row {
    /// A group's heading and how many processes it shows.
    Heading(Group, usize),
    /// A process (its index in the list).
    Process(usize),
}

/// The Processes view's rows: the groups in Windows' order (Apps,
/// Background processes, then the Linux groups by name, the Linux
/// personality's own first), each heading followed by its processes
/// sorted by `sort`; only what `filter` matches, and no empty group.
pub fn rows(procs: &[Proc], shares: &[u32], sort: Sort, filter: &str) -> Vec<Row> {
    let mut groups: Vec<Group> = Vec::new();
    for p in procs {
        let g = p.group();
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    groups.sort();
    let mut out = Vec::new();
    for g in groups {
        let mut members: Vec<usize> = (0..procs.len())
            .filter(|&i| procs[i].group() == g && matches(&procs[i], filter))
            .collect();
        if members.is_empty() {
            continue;
        }
        sort_indices(&mut members, procs, shares, sort, true);
        out.push(Row::Heading(g, members.len()));
        out.extend(members.into_iter().map(Row::Process));
    }
    out
}

/// The Details view's rows: every process that `filter` matches, sorted.
pub fn details(procs: &[Proc], shares: &[u32], sort: Sort, filter: &str) -> Vec<usize> {
    let mut all: Vec<usize> = (0..procs.len()).filter(|&i| matches(&procs[i], filter)).collect();
    sort_indices(&mut all, procs, shares, sort, false);
    all
}

fn sort_indices(v: &mut [usize], procs: &[Proc], shares: &[u32], sort: Sort, processes_view: bool) {
    let share = |i: usize| shares.get(i).copied().unwrap_or(0);
    v.sort_by(|&a, &b| {
        let o = compare(&procs[a], share(a), &procs[b], share(b), sort.column, processes_view);
        if sort.descending { o.reverse() } else { o }
    });
}

/// Bytes as Task Manager shows memory: "0.1 MB" up to a gigabyte, then
/// "1.2 GB".
pub fn memory(bytes: u64) -> String {
    let mut s = String::new();
    let mb10 = bytes * 10 / (1024 * 1024);
    if mb10 < 10240 {
        let _ = write!(s, "{}.{} MB", mb10 / 10, mb10 % 10);
    } else {
        let gb10 = bytes * 10 / (1024 * 1024 * 1024);
        let _ = write!(s, "{}.{} GB", gb10 / 10, gb10 % 10);
    }
    s
}

/// Per mille as a percent: "0%", "4.5%"... as Task Manager's CPU column
/// ("0%" for nothing, one decimal otherwise).
pub fn percent(per_mille: u32) -> String {
    let mut s = String::new();
    if per_mille == 0 {
        s.push_str("0%");
    } else {
        let _ = write!(s, "{}.{}%", per_mille / 10, per_mille % 10);
    }
    s
}

/// CPU time as the Details view shows it: hours, minutes, seconds.
pub fn cpu_time(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    let mut s = String::new();
    let _ = write!(s, "{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60);
    s
}

/// A rate in bytes per second as "12 KB/s".
pub fn speed(bytes_per_second: u64) -> String {
    let mut s = String::new();
    if bytes_per_second < 1024 {
        let _ = write!(s, "{bytes_per_second} B/s");
    } else if bytes_per_second < 1024 * 1024 {
        let _ = write!(s, "{} KB/s", bytes_per_second / 1024);
    } else {
        let _ =
            write!(s, "{}.{} MB/s", bytes_per_second >> 20, ((bytes_per_second * 10) >> 20) % 10);
    }
    s
}

/// A history of samples for a graph or a sparkline: a fixed ring of
/// `cap` of them (a minute at one a second), the newest last. Its
/// buffer is taken once, when the ring is made, and written in place
/// from then on, so a row's line costs nothing per sample however long
/// its process lives.
pub struct History {
    values: Vec<u32>,
    /// The oldest sample's place once the ring is full (0 until then).
    head: usize,
    cap: usize,
}

impl History {
    pub fn new(cap: usize) -> History {
        let cap = cap.max(1);
        History { values: Vec::with_capacity(cap), head: 0, cap }
    }

    /// How many samples it holds at most: the line's width in samples.
    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn push(&mut self, v: u32) {
        if self.values.len() < self.cap {
            self.values.push(v);
        } else {
            self.values[self.head] = v;
            self.head = (self.head + 1) % self.cap;
        }
    }

    /// The samples it holds, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.values[self.head..].iter().chain(&self.values[..self.head]).copied()
    }

    pub fn last(&self) -> u32 {
        let n = self.values.len();
        if n == 0 { 0 } else { self.values[(self.head + n - 1) % n] }
    }

    pub fn max(&self) -> u32 {
        self.values.iter().copied().max().unwrap_or(0)
    }
}

/// A history's points in a box `w` by `height` (its own coordinates, y
/// down from its top left corner): one per sample held, the newest at
/// the box's right edge, each point's height its sample's share of
/// `scale` (clamped to it).
///
/// `over` is how many samples the box is wide. A graph passes the
/// ring's whole `cap`, so a history still filling draws at the right of
/// the box and grows leftwards as Windows' Performance graphs do, under
/// gridlines that mark the minute. A row's cell passes the samples it
/// holds, which spreads them over the cell: a minute at a sample every
/// pixel-and-a-bit would be a dot in the corner for the first seconds,
/// and a cell has no axis to read the time off anyway.
///
/// A history with no samples has no points: nothing is drawn for it,
/// where a history of zeroes is a flat line on the floor. A box one
/// sample wide is that sample, flat from edge to edge.
pub fn line(h: &History, scale: u32, w: i32, height: i32, over: usize) -> Vec<(i32, i32)> {
    if w < 1 || height < 1 {
        return Vec::new();
    }
    let n = h.len();
    let columns = i64::from(w - 1);
    let floor = u64::try_from(height - 1).unwrap_or(0);
    let up = |v: u32| (u64::from(v.min(scale)) * floor / u64::from(scale.max(1))) as i32;
    let mut points = Vec::with_capacity(n.max(2));
    if over < 2 {
        if !h.is_empty() {
            let y = height - 1 - up(h.last());
            points.push((0, y));
            points.push((w - 1, y));
        }
        return points;
    }
    for (k, v) in h.iter().enumerate() {
        let x = ((over.saturating_sub(n) + k) as i64 * columns / (over - 1) as i64) as i32;
        points.push((x, height - 1 - up(v)));
    }
    points
}

/// The steps a pixel is divided into when a line is drawn smoothly:
/// `line` over a box `SUB` times as high gives each point's height in
/// these, and [`stroke`] turns a column of them into pixels.
pub const SUB: i32 = 16;

/// What one column of a sparkline paints ([`stroke`]).
#[derive(Debug, PartialEq, Eq)]
pub struct Stroke {
    /// The first and last pixel row the line itself covers. The rows
    /// between them are wholly its own.
    pub top: i32,
    pub bottom: i32,
    /// How much of `top` and of `bottom` the line covers, in per mille,
    /// and how much of `bottom` lies under it (the area under the line).
    /// In `top`, what is neither is what was behind the line.
    pub covers_top: u32,
    pub covers_bottom: u32,
    pub under: u32,
}

/// What a column paints, from the line's height at its left and right
/// edge (`a` and `b`, in `SUB`ths of a pixel down from the box's top:
/// the centre of the line there, which the caller takes from [`line`]
/// over a box `SUB` times as high but a pixel shorter, half a pixel
/// down) in a box `height` pixels high.
///
/// The line is a pixel thick about the samples it joins, and a column
/// where it climbs covers every row it passes: a line that rises
/// steeply is a line and not a dotted trail. A row the line covers only
/// in part is for the caller to blend, which is what keeps a shallow
/// slope from looking like a staircase.
pub fn stroke(a: i32, b: i32, height: i32) -> Stroke {
    let floor = height.max(1) * SUB;
    let half = SUB / 2;
    let top = (a.min(b) - half).clamp(0, floor - 1);
    let bottom = (a.max(b) + half).clamp(top + 1, floor);
    let row_top = top / SUB;
    let row_bottom = (bottom - 1) / SUB;
    let covers = |row: i32| {
        let (start, end) = (row * SUB, (row + 1) * SUB);
        u32::try_from((bottom.min(end) - top.max(start)).max(0) * 1000 / SUB).unwrap_or(0)
    };
    let end = (row_bottom + 1) * SUB;
    let under = u32::try_from((end - bottom).max(0) * 1000 / SUB).unwrap_or(0);
    Stroke {
        top: row_top,
        bottom: row_bottom,
        covers_top: covers(row_top),
        covers_bottom: covers(row_bottom),
        under,
    }
}

/// The CPU and Memory columns' sample rings, one pair per process: made
/// when a process is first listed and dropped when it is gone, so they
/// never outlast the list and a long session's cost is the rows it
/// shows. A pid and its start time name a row, since a pid given out
/// again is another process and not the one whose line was being drawn.
#[derive(Default)]
pub struct Trails {
    cap: usize,
    of: Vec<Trail>,
}

struct Trail {
    pid: u64,
    create_time: u64,
    cpu: History,
    memory: History,
}

impl Trails {
    pub fn new(cap: usize) -> Trails {
        Trails { cap, of: Vec::new() }
    }

    /// A sample for every process listed -- its share of the processors
    /// (`shares`, by the same index) and its working set as a per mille
    /// of `memory_total` -- and the rows that have ended dropped.
    pub fn update(&mut self, procs: &[Proc], shares: &[u32], memory_total: u64) {
        self.of.retain(|t| procs.iter().any(|p| p.pid == t.pid && p.create_time == t.create_time));
        for (i, p) in procs.iter().enumerate() {
            let share = shares.get(i).copied().unwrap_or(0);
            let used = (p.working_set.saturating_mul(1000) / memory_total.max(1)) as u32;
            let trail = match self.of.iter_mut().position(|t| t.is(p)) {
                Some(k) => &mut self.of[k],
                None => {
                    self.of.push(Trail {
                        pid: p.pid,
                        create_time: p.create_time,
                        cpu: History::new(self.cap),
                        memory: History::new(self.cap),
                    });
                    self.of.last_mut().unwrap_or_else(|| unreachable!())
                }
            };
            trail.cpu.push(share);
            trail.memory.push(used);
        }
    }

    /// `p`'s CPU ring, none before its first sample.
    pub fn cpu(&self, p: &Proc) -> Option<&History> {
        self.of.iter().find(|t| t.is(p)).map(|t| &t.cpu)
    }

    /// `p`'s memory ring (per mille of the machine's memory).
    pub fn memory(&self, p: &Proc) -> Option<&History> {
        self.of.iter().find(|t| t.is(p)).map(|t| &t.memory)
    }

    /// The Memory column's scale: the largest sample the processes
    /// listed hold, at least `floor` per mille, so their lines are
    /// comparable with each other. 100 % of the machine's memory is no
    /// use here: gala's processes are megabytes of a machine that has
    /// gigabytes, which would leave every line on the floor.
    pub fn memory_scale<'a>(&self, listed: impl Iterator<Item = &'a Proc>, floor: u32) -> u32 {
        listed.filter_map(|p| self.memory(p)).map(History::max).max().unwrap_or(0).max(floor)
    }

    /// How many processes have rings.
    pub fn len(&self) -> usize {
        self.of.len()
    }

    pub fn is_empty(&self) -> bool {
        self.of.is_empty()
    }
}

impl Trail {
    fn is(&self, p: &Proc) -> bool {
        self.pid == p.pid && self.create_time == p.create_time
    }
}

/// What End task does with a selected row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// TerminateProcess.
    Windows(u64),
    /// SIGTERM, then SIGKILL if it is still there after the grace time.
    Linux(u64),
    /// The distribution's whole tree.
    Distribution(String),
    /// Nothing to end (Apps, Background processes, the Linux
    /// personality's own group).
    Nothing,
}

/// End task's target for `row`.
pub fn end_of(row: &Row, procs: &[Proc]) -> End {
    match row {
        Row::Heading(Group::Linux(d), _) if !d.is_empty() => End::Distribution(d.clone()),
        Row::Heading(..) => End::Nothing,
        Row::Process(i) => match procs.get(*i) {
            Some(p) if p.is_linux() => End::Linux(p.pid),
            Some(p) => End::Windows(p.pid),
            None => End::Nothing,
        },
    }
}

/// How long a Linux process has after SIGTERM before SIGKILL, in ms.
pub const SIGTERM_GRACE_MS: u64 = 3000;

// ---- Statistics (ROADMAP TM step 3) ----------------------------------------

/// How many buckets a histogram the kernel sends has
/// (`sched::stats::BUCKETS`), and how many wait classes there are.
pub const BUCKETS: usize = 47;
pub const CLASSES: usize = 10;
/// A thread record's flags (`nt::tasks`).
pub const TFLAG_LINUX: u32 = 1;
pub const TFLAG_IDLE: u32 = 2;
/// A thread record's size and the offsets inside it (`nt::tasks`).
const THREAD_HEADER: usize = 32;
const THREAD_FIXED: usize = 96;
const HIST_BYTES: usize = 208;

/// What a thread waits on, by the index the kernel sends
/// (`sched::stats::WaitClass`).
pub const WAIT_NAMES: [&str; CLASSES] =
    ["-", "Event", "Timer", "Pipe", "Socket", "Disk", "Lock", "Input", "Process", "Other"];

/// The name of wait class `k` ("?" for one this build does not know).
pub fn wait_name(k: u32) -> &'static str {
    WAIT_NAMES.get(k as usize).copied().unwrap_or("?")
}

/// A distribution of nanosecond spans as the kernel keeps it: counts in
/// fixed log buckets, cumulative for the thread's life. Two samples are
/// differenced ([`Hist::since`]) for the window a view shows, and the
/// percentiles are read from the difference exactly as the kernel would
/// read them from its own buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hist {
    pub count: u64,
    pub total_ns: u64,
    pub buckets: [u32; BUCKETS],
}

impl Default for Hist {
    fn default() -> Self {
        Hist { count: 0, total_ns: 0, buckets: [0; BUCKETS] }
    }
}

/// The largest span bucket `k` holds, in nanoseconds; `u64::MAX` for the
/// last one, which has no top. The same reading as the kernel's
/// (`sched::stats::Hist::top_of`): one bucket under a microsecond, one
/// for the microsecond itself, then two an octave.
pub fn bucket_top(k: usize) -> u64 {
    match k {
        0 => 1023,
        1 => 2047,
        k if k >= BUCKETS - 1 => u64::MAX,
        k => {
            let (e, half) = (k as u32 / 2, k as u32 % 2);
            let step = 1u64 << (e - 1);
            (((1u64 << e) + (half as u64 + 1) * step) << 10) - 1
        }
    }
}

impl Hist {
    /// What this sample holds that `before` did not: the window between
    /// the two. A counter that went backwards (a thread whose slot was
    /// reused) contributes nothing rather than a huge count.
    pub fn since(&self, before: &Hist) -> Hist {
        let mut out = Hist {
            count: self.count.saturating_sub(before.count),
            total_ns: self.total_ns.saturating_sub(before.total_ns),
            buckets: [0; BUCKETS],
        };
        for (k, b) in out.buckets.iter_mut().enumerate() {
            *b = self.buckets[k].saturating_sub(before.buckets[k]);
        }
        out
    }

    /// How many spans the buckets hold (the count field is the kernel's
    /// own and matches it unless a counter saturated).
    pub fn counted(&self) -> u64 {
        self.buckets.iter().map(|&c| u64::from(c)).sum()
    }

    /// The `per_mille`th percentile in nanoseconds: the top of the
    /// bucket the sample at that rank falls in, so a reading never
    /// understates. 0 when nothing is counted.
    pub fn quantile(&self, per_mille: u32) -> u64 {
        let total = self.counted();
        if total == 0 {
            return 0;
        }
        let rank = (total * u64::from(per_mille.min(1000))).div_ceil(1000).max(1);
        let mut seen = 0u64;
        for (k, &c) in self.buckets.iter().enumerate() {
            seen += u64::from(c);
            if seen >= rank {
                return bucket_top(k);
            }
        }
        bucket_top(BUCKETS - 1)
    }

    /// The mean span, in nanoseconds (0 with nothing counted).
    pub fn mean_ns(&self) -> u64 {
        self.total_ns.checked_div(self.count).unwrap_or(0)
    }
}

/// One thread as the kernel lists it (GalaTasks op 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Thread {
    /// The scheduler's id, which names the thread in the kernel's own
    /// log lines and state dumps.
    pub sched_id: u64,
    /// 0 for a thread of the kernel's own.
    pub pid: u64,
    pub tid: u64,
    pub cpu_ns: u64,
    /// How long it has been in the wait it is in now (0: not waiting).
    pub waiting_ns: u64,
    pub switches: u32,
    pub wait: u32,
    pub wait_line: u32,
    pub flags: u32,
    /// The kernel's name for it.
    pub name: String,
    pub state: String,
    /// The wait site's file, from `src/` on (empty: not waiting).
    pub wait_file: String,
    pub latency: Hist,
    pub slice: Hist,
    pub blocked: Hist,
    pub blocked_by_class: [u64; CLASSES],
}

impl Thread {
    pub fn is_linux(&self) -> bool {
        self.flags & TFLAG_LINUX != 0
    }

    pub fn is_idle(&self) -> bool {
        self.flags & TFLAG_IDLE != 0
    }

    /// `nt/pipe.rs:1234`, or empty when it is not waiting.
    pub fn where_waiting(&self) -> String {
        let mut s = String::new();
        if self.wait_file.is_empty() {
            return s;
        }
        s.push_str(&self.wait_file);
        let _ = write!(s, ":{}", self.wait_line);
        s
    }
}

/// The threads' answer: (the monotonic time in ns, the processors, the
/// threads). None for another layout, another bucket count or a short
/// buffer: a program built against one layout never reads another's
/// numbers as its own.
pub fn parse_threads(b: &[u8]) -> Option<(u64, u32, Vec<Thread>)> {
    if u32_at(b, 0)? != VERSION {
        return None;
    }
    let count = u32_at(b, 4)? as usize;
    let size = u32_at(b, 8)? as usize;
    let cpus = u32_at(b, 12)?;
    let now = u64_at(b, 16)?;
    if u32_at(b, 24)? as usize != BUCKETS || u32_at(b, 28)? as usize != CLASSES {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..count {
        let r = THREAD_HEADER + size * i;
        let text = |k: usize| -> Option<String> {
            let at = u32_at(b, r + 56 + 8 * k)? as usize;
            let n = u32_at(b, r + 60 + 8 * k)? as usize;
            Some(String::from_utf8_lossy(b.get(at..at + n)?).into_owned())
        };
        let hist = |k: usize| -> Option<Hist> {
            let at = r + THREAD_FIXED + HIST_BYTES * k;
            let mut h =
                Hist { count: u64_at(b, at)?, total_ns: u64_at(b, at + 8)?, ..Hist::default() };
            for (j, bucket) in h.buckets.iter_mut().enumerate() {
                *bucket = u32_at(b, at + 16 + 4 * j)?;
            }
            Some(h)
        };
        let classes = r + THREAD_FIXED + 3 * HIST_BYTES;
        let mut by_class = [0u64; CLASSES];
        for (k, ns) in by_class.iter_mut().enumerate() {
            *ns = u64_at(b, classes + 8 * k)?;
        }
        out.push(Thread {
            sched_id: u64_at(b, r)?,
            pid: u64_at(b, r + 8)?,
            tid: u64_at(b, r + 16)?,
            cpu_ns: u64_at(b, r + 24)?,
            waiting_ns: u64_at(b, r + 32)?,
            switches: u32_at(b, r + 40)?,
            wait: u32_at(b, r + 44)?,
            wait_line: u32_at(b, r + 48)?,
            flags: u32_at(b, r + 52)?,
            name: text(0)?,
            state: text(1)?,
            wait_file: text(2)?,
            latency: hist(0)?,
            slice: hist(1)?,
            blocked: hist(2)?,
            blocked_by_class: by_class,
        });
    }
    Some((now, cpus, out))
}

/// The window the Statistics view reads its numbers over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Second,
    TenSeconds,
    Minute,
}

/// Every window, in the order the view offers them.
pub const WINDOWS: [Window; 3] = [Window::Second, Window::TenSeconds, Window::Minute];

impl Window {
    pub fn label(self) -> &'static str {
        match self {
            Window::Second => "1 s",
            Window::TenSeconds => "10 s",
            Window::Minute => "60 s",
        }
    }

    /// How long it asks for, in nanoseconds.
    pub fn ns(self) -> u64 {
        match self {
            Window::Second => 1_000_000_000,
            Window::TenSeconds => 10_000_000_000,
            Window::Minute => 60_000_000_000,
        }
    }

    fn index(self) -> usize {
        match self {
            Window::Second => 0,
            Window::TenSeconds => 1,
            Window::Minute => 2,
        }
    }
}

/// One thread's row of the Statistics view, over a window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatRow {
    pub sched_id: u64,
    pub pid: u64,
    pub tid: u64,
    pub name: String,
    pub state: String,
    /// Its share of all the processors over the window, in per mille.
    pub cpu: u32,
    /// Context switches a second over the window.
    pub switches: u32,
    pub latency: Hist,
    pub slice: Hist,
    pub blocked: Hist,
    /// What it waits on now, and for how long.
    pub wait: u32,
    pub waiting_ns: u64,
    /// `nt/pipe.rs:1234` (empty: not waiting).
    pub site: String,
    pub flags: u32,
}

impl StatRow {
    pub fn is_linux(&self) -> bool {
        self.flags & TFLAG_LINUX != 0
    }

    /// A processor's idle thread: it runs when nothing else can, so its
    /// processor time is the machine's idleness and not a busy thread.
    pub fn is_idle(&self) -> bool {
        self.flags & TFLAG_IDLE != 0
    }
}

/// Blocked time by wait class over a window: the "where they wait" half.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitRow {
    pub class: u32,
    /// Nanoseconds the threads shown spent blocked in this class.
    pub ns: u64,
    /// Its share of all their blocked time, in per mille.
    pub share: u32,
    /// How many of them are waiting in it now.
    pub waiting: u32,
}

/// The Statistics view's samples: the newest one, and one reference per
/// window to difference it against.
///
/// The kernel's counters are cumulative, so a window is one subtraction
/// (`Hist::since`) and the program keeps no ring of samples. A reference
/// is replaced once it is older than its window, so the span a window
/// actually covers runs from the window's length down to one refresh and
/// is always said in the view and in the Copy text
/// ([`Stats::rows`] returns it): the windows tumble rather than slide,
/// which is what keeps the cost one sample per window instead of sixty.
#[derive(Default)]
pub struct Stats {
    now_ns: u64,
    threads: Vec<Thread>,
    /// Per window: when the reference was taken, and it.
    refs: [(u64, Vec<Thread>); 3],
}

impl Stats {
    /// A new sample. The reference of every window older than it is
    /// replaced by the sample it replaces, so each window keeps the
    /// oldest sample still inside it.
    pub fn update(&mut self, now_ns: u64, threads: Vec<Thread>) {
        for window in WINDOWS {
            let slot = &mut self.refs[window.index()];
            let stale = slot.1.is_empty() || now_ns.saturating_sub(slot.0) > window.ns();
            // Every window that ages out in this refresh takes the sample
            // before it, so it is copied, not taken: a second window
            // aging out with the first would otherwise find nothing and
            // start over from this sample, a span of zero.
            if stale {
                *slot = (self.now_ns, self.threads.clone());
            }
        }
        // The first sample is every window's reference, so nothing is
        // read over a span of zero.
        for window in WINDOWS {
            if self.refs[window.index()].1.is_empty() {
                self.refs[window.index()] = (now_ns, threads.clone());
            }
        }
        self.now_ns = now_ns;
        self.threads = threads;
    }

    /// The newest sample's threads.
    pub fn threads(&self) -> &[Thread] {
        &self.threads
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// The span `window` actually covers now, in nanoseconds (0 before
    /// the second sample).
    pub fn span_ns(&self, window: Window) -> u64 {
        self.now_ns.saturating_sub(self.refs[window.index()].0)
    }

    /// The rows for `window` on `cpus` processors, sorted by `sort` and
    /// filtered by `filter` (a thread's name, its process's PID or its
    /// TID, its state, its wait class or its wait site).
    pub fn rows(&self, window: Window, cpus: u32, sort: StatSort, filter: &str) -> Vec<StatRow> {
        let span = self.span_ns(window);
        let before = &self.refs[window.index()].1;
        let mut out: Vec<StatRow> = Vec::new();
        for t in &self.threads {
            let was = before.iter().find(|b| b.sched_id == t.sched_id);
            let zero = Thread::default();
            let was = was.unwrap_or(&zero);
            let cpu_ns = t.cpu_ns.saturating_sub(was.cpu_ns);
            let all = span.saturating_mul(u64::from(cpus.max(1)));
            let row = StatRow {
                sched_id: t.sched_id,
                pid: t.pid,
                tid: t.tid,
                name: t.name.clone(),
                state: t.state.clone(),
                cpu: (cpu_ns * 1000).checked_div(all).unwrap_or(0).min(1000) as u32,
                switches: (u64::from(t.switches.wrapping_sub(was.switches)) * 1_000_000_000)
                    .checked_div(span)
                    .unwrap_or(0)
                    .min(u64::from(u32::MAX)) as u32,
                latency: t.latency.since(&was.latency),
                slice: t.slice.since(&was.slice),
                blocked: t.blocked.since(&was.blocked),
                wait: t.wait,
                waiting_ns: t.waiting_ns,
                site: t.where_waiting(),
                flags: t.flags,
            };
            if stat_matches(&row, filter) {
                out.push(row);
            }
        }
        sort_stats(&mut out, sort);
        out
    }

    /// Blocked time by wait class over `window`, for the threads in
    /// `rows`: every class that has any, largest first, with its share
    /// and how many of the rows are waiting in it now.
    pub fn waits(&self, window: Window, rows: &[StatRow]) -> Vec<WaitRow> {
        let before = &self.refs[window.index()].1;
        let mut ns = [0u64; CLASSES];
        let mut waiting = [0u32; CLASSES];
        for row in rows {
            let Some(t) = self.threads.iter().find(|t| t.sched_id == row.sched_id) else {
                continue;
            };
            let zero = Thread::default();
            let was = before.iter().find(|b| b.sched_id == t.sched_id).unwrap_or(&zero);
            for (k, total) in ns.iter_mut().enumerate() {
                *total = total
                    .saturating_add(t.blocked_by_class[k].saturating_sub(was.blocked_by_class[k]));
            }
            if t.waiting_ns != 0 {
                let k = (t.wait as usize).min(CLASSES - 1);
                waiting[k] += 1;
            }
        }
        let total: u64 = ns.iter().sum();
        let mut out: Vec<WaitRow> = (0..CLASSES)
            .filter(|&k| ns[k] != 0 || waiting[k] != 0)
            .map(|k| WaitRow {
                class: k as u32,
                ns: ns[k],
                share: (ns[k] * 1000).checked_div(total).unwrap_or(0) as u32,
                waiting: waiting[k],
            })
            .collect();
        out.sort_by(|a, b| b.ns.cmp(&a.ns).then(a.class.cmp(&b.class)));
        out
    }
}

/// The Statistics view's columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatColumn {
    Thread,
    Pid,
    Cpu,
    Switches,
    LatencyP50,
    LatencyP95,
    LatencyP99,
    SliceP50,
    BlockedP50,
    BlockedP95,
    BlockedP99,
    Wait,
    Waiting,
    Site,
}

impl StatColumn {
    pub fn title(self) -> &'static str {
        match self {
            StatColumn::Thread => "Thread",
            StatColumn::Pid => "PID",
            StatColumn::Cpu => "CPU",
            StatColumn::Switches => "Switch/s",
            StatColumn::LatencyP50 => "Lat p50",
            StatColumn::LatencyP95 => "Lat p95",
            StatColumn::LatencyP99 => "Lat p99",
            StatColumn::SliceP50 => "Slice p50",
            StatColumn::BlockedP50 => "Blk p50",
            StatColumn::BlockedP95 => "Blk p95",
            StatColumn::BlockedP99 => "Blk p99",
            StatColumn::Wait => "Wait",
            StatColumn::Waiting => "Waiting",
            StatColumn::Site => "Where",
        }
    }

    /// The unit the column's numbers are in, for the Copy text's header.
    /// A span carries its own in the cell (`span`: "400 us", "1.5 ms",
    /// "2.3 s"), since a thread's waits run from microseconds to
    /// minutes and one unit for the column would print either zeroes or
    /// a wall of digits.
    pub fn unit(self) -> &'static str {
        match self {
            StatColumn::Cpu => "%",
            StatColumn::Switches => "per second",
            _ => "",
        }
    }

    /// Numbers sort largest first at the first click, as Windows does.
    pub fn descending_first(self) -> bool {
        !matches!(self, StatColumn::Thread | StatColumn::Wait | StatColumn::Site)
    }

    pub fn is_number(self) -> bool {
        !matches!(self, StatColumn::Thread | StatColumn::Wait | StatColumn::Site)
    }
}

/// Every column, in the order the view shows them.
pub const STAT_COLUMNS: [StatColumn; 14] = [
    StatColumn::Thread,
    StatColumn::Pid,
    StatColumn::Cpu,
    StatColumn::Switches,
    StatColumn::LatencyP50,
    StatColumn::LatencyP95,
    StatColumn::LatencyP99,
    StatColumn::SliceP50,
    StatColumn::BlockedP50,
    StatColumn::BlockedP95,
    StatColumn::BlockedP99,
    StatColumn::Wait,
    StatColumn::Waiting,
    StatColumn::Site,
];

/// How the Statistics view's rows are sorted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatSort {
    pub column: StatColumn,
    pub descending: bool,
}

impl Default for StatSort {
    /// The busiest threads first, which is what the view is for.
    fn default() -> Self {
        StatSort { column: StatColumn::Cpu, descending: true }
    }
}

impl StatSort {
    pub fn clicked(self, column: StatColumn) -> StatSort {
        if self.column == column {
            StatSort { column, descending: !self.descending }
        } else {
            StatSort { column, descending: column.descending_first() }
        }
    }
}

/// A thread's name as a row shows it: the kernel's name for it with its
/// TID, or its scheduler id for a thread of the kernel's own (which has
/// no TID).
pub fn thread_label(row: &StatRow) -> String {
    let mut s = String::from(if row.name.is_empty() { "?" } else { &row.name });
    if row.tid != 0 {
        let _ = write!(s, " ({})", row.tid);
    } else {
        let _ = write!(s, " [#{}]", row.sched_id & 0xffff_ffff);
    }
    s
}

/// The text a Statistics cell shows.
pub fn stat_cell(row: &StatRow, column: StatColumn) -> String {
    let mut s = String::new();
    match column {
        StatColumn::Thread => s = thread_label(row),
        StatColumn::Pid => {
            let _ = write!(s, "{}", row.pid);
        }
        StatColumn::Cpu => s = percent(row.cpu),
        StatColumn::Switches => {
            let _ = write!(s, "{}", row.switches);
        }
        StatColumn::LatencyP50 => s = span(row.latency.quantile(500)),
        StatColumn::LatencyP95 => s = span(row.latency.quantile(950)),
        StatColumn::LatencyP99 => s = span(row.latency.quantile(990)),
        StatColumn::SliceP50 => s = span(row.slice.quantile(500)),
        StatColumn::BlockedP50 => s = span(row.blocked.quantile(500)),
        StatColumn::BlockedP95 => s = span(row.blocked.quantile(950)),
        StatColumn::BlockedP99 => s = span(row.blocked.quantile(990)),
        StatColumn::Wait => s.push_str(wait_name(row.wait)),
        StatColumn::Waiting => s = span(row.waiting_ns),
        StatColumn::Site => s.push_str(&row.site),
    }
    s
}

/// What a column sorts by.
fn stat_key(row: &StatRow, column: StatColumn) -> u64 {
    match column {
        StatColumn::Thread | StatColumn::Site | StatColumn::Wait => 0,
        StatColumn::Pid => row.pid,
        StatColumn::Cpu => u64::from(row.cpu),
        StatColumn::Switches => u64::from(row.switches),
        StatColumn::LatencyP50 => row.latency.quantile(500),
        StatColumn::LatencyP95 => row.latency.quantile(950),
        StatColumn::LatencyP99 => row.latency.quantile(990),
        StatColumn::SliceP50 => row.slice.quantile(500),
        StatColumn::BlockedP50 => row.blocked.quantile(500),
        StatColumn::BlockedP95 => row.blocked.quantile(950),
        StatColumn::BlockedP99 => row.blocked.quantile(990),
        StatColumn::Waiting => row.waiting_ns,
    }
}

fn sort_stats(rows: &mut [StatRow], sort: StatSort) {
    let lower = |s: &str| -> String { s.chars().flat_map(char::to_lowercase).collect() };
    rows.sort_by(|a, b| {
        let by = match sort.column {
            StatColumn::Thread => lower(&a.name).cmp(&lower(&b.name)),
            StatColumn::Wait => wait_name(a.wait).cmp(wait_name(b.wait)),
            StatColumn::Site => a.site.cmp(&b.site),
            c => stat_key(a, c).cmp(&stat_key(b, c)),
        };
        // Ties by the scheduler's id, which is fixed while a thread
        // lives, so two rows with the same number keep their order
        // between refreshes (the Processes view's ties are its PIDs).
        let o = by.then(a.sched_id.cmp(&b.sched_id));
        let o = if sort.descending { o.reverse() } else { o };
        // A processor's idle thread goes last whichever way the rest is
        // sorted: its processor time is the machine's idleness, and a
        // "busiest threads" list that an idle processor heads would
        // answer the wrong question. It is listed all the same, since
        // where the machine's time went is part of the answer.
        a.is_idle().cmp(&b.is_idle()).then(o)
    });
}

/// Whether `row` matches the search `filter` (empty: everything): a part
/// of its thread name, state, wait class or wait site (any case), or the
/// start of its PID or TID.
pub fn stat_matches(row: &StatRow, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    let lower = |s: &str| -> String { s.chars().flat_map(char::to_lowercase).collect() };
    let f = lower(filter);
    if lower(&row.name).contains(&f)
        || lower(&row.state).contains(&f)
        || lower(wait_name(row.wait)).contains(&f)
        || lower(&row.site).contains(&f)
    {
        return true;
    }
    let mut ids = String::new();
    let _ = write!(ids, "{} {}", row.pid, row.tid);
    ids.split(' ').any(|id| id.starts_with(&f))
}

/// A span as the Statistics view shows it: microseconds under a
/// millisecond, then milliseconds with a decimal, then seconds. Nothing
/// counted is "-", so an empty distribution is not read as a fast one.
pub fn span(ns: u64) -> String {
    let mut s = String::new();
    if ns == 0 {
        s.push('-');
    } else if ns < 1_000_000 {
        let _ = write!(s, "{} us", ns / 1000);
    } else if ns < 1_000_000_000 {
        let _ = write!(s, "{}.{} ms", ns / 1_000_000, ns / 100_000 % 10);
    } else {
        let _ = write!(s, "{}.{} s", ns / 1_000_000_000, ns / 100_000_000 % 10);
    }
    s
}

// ---- Copy (ROADMAP TM step 4) -----------------------------------------------

/// What a view says about itself at the top of its Copy text.
pub struct CopyHead<'a> {
    /// The view's name ("Processes", "Statistics", ...).
    pub view: &'a str,
    /// The build the view came from (the perf answer's `BUILD`).
    pub build: &'a str,
    /// The machine's uptime when the view was taken, in nanoseconds (the
    /// monotonic time: no wall clock is needed to tell two views apart,
    /// and none of the machine's own time leaves with the text).
    pub at_ns: u64,
    /// The window the numbers cover, in nanoseconds (0: none, the view
    /// shows what is true now).
    pub span_ns: u64,
    pub sort: &'a str,
    pub filter: &'a str,
    /// Only the selected rows are in the text.
    pub selected_only: bool,
}

/// The text a view's Copy button puts on the clipboard: what the view
/// is, when it was taken and over what window, which build, how it is
/// sorted and filtered, then its visible rows as a Markdown table with
/// their units in the header -- ready to paste to a person or an agent,
/// which is what this is for (ROADMAP TM step 4).
///
/// `columns` are `(title, unit)`; a unit is written in the header as
/// `Title (unit)`. `rows` are the cells in the columns' order, and a row
/// shorter than the columns is padded, so a caller cannot write a table
/// whose rows and header disagree.
pub fn copy_text(head: &CopyHead<'_>, columns: &[(&str, &str)], rows: &[Vec<String>]) -> String {
    let mut s = String::new();
    let _ = write!(s, "# gala Task Manager -- {}\n\n", head.view);
    let _ = writeln!(s, "- build: {}", head.build);
    let _ = writeln!(s, "- at: {} since boot", span(head.at_ns.max(1)));
    if head.span_ns != 0 {
        let _ = writeln!(s, "- window: {}", span(head.span_ns));
    }
    let _ = writeln!(s, "- sort: {}", head.sort);
    let _ =
        writeln!(s, "- filter: {}", if head.filter.is_empty() { "(none)" } else { head.filter });
    let _ = write!(
        s,
        "- rows: {} {}\n\n",
        rows.len(),
        if head.selected_only { "(the selection)" } else { "(what the view shows)" }
    );
    if columns.is_empty() {
        return s;
    }
    s.push('|');
    for (title, unit) in columns {
        if unit.is_empty() {
            let _ = write!(s, " {title} |");
        } else {
            let _ = write!(s, " {title} ({unit}) |");
        }
    }
    s.push_str("\n|");
    for _ in columns {
        s.push_str(" --- |");
    }
    s.push('\n');
    for row in rows {
        s.push('|');
        for i in 0..columns.len() {
            let cell = row.get(i).map(String::as_str).unwrap_or("");
            // A pipe in a cell would end the column early (a command
            // line has them); an empty cell keeps the table's shape.
            let escaped: String = cell.chars().map(|c| if c == '|' { '/' } else { c }).collect();
            let _ = write!(s, " {} |", if escaped.is_empty() { " " } else { &escaped });
        }
        s.push('\n');
    }
    s
}

/// How a sort reads in the Copy text ("CPU, descending").
pub fn sort_text(column: &str, descending: bool) -> String {
    let mut s = String::from(column);
    s.push_str(if descending { ", descending" } else { ", ascending" });
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn p(pid: u64, image: &str, flags: u32, distro: &str) -> Proc {
        Proc {
            pid,
            image: image.into(),
            flags,
            distro: distro.into(),
            title: if flags & FLAG_WINDOW != 0 { "A window".into() } else { String::new() },
            ..Proc::default()
        }
    }

    /// The kernel's encoding (nt::tasks::encode, whose host test checks
    /// the same offsets) built by hand.
    fn record(b: &mut Vec<u8>, texts_at: &mut Vec<u8>, p: &Proc) {
        let base = b.len();
        b.resize(base + 128, 0);
        let mut put = |at: usize, v: &[u8]| b[base + at..base + at + v.len()].copy_from_slice(v);
        put(0, &p.pid.to_le_bytes());
        put(8, &p.parent.to_le_bytes());
        put(24, &p.cpu_ns.to_le_bytes());
        put(32, &p.working_set.to_le_bytes());
        put(56, &p.threads.to_le_bytes());
        put(68, &p.flags.to_le_bytes());
        for (k, t) in [&p.image, &p.command_line, &p.user, &p.distro, &p.title].iter().enumerate() {
            texts_at.extend_from_slice(t.as_bytes());
            let _ = (k, t);
        }
    }

    #[test]
    fn parses_the_kernels_records() {
        let procs = [
            Proc {
                pid: 4,
                parent: 1,
                cpu_ns: 9,
                working_set: 4096,
                threads: 2,
                flags: FLAG_WINDOW,
                ..p(4, "a.exe", FLAG_WINDOW, "")
            },
            Proc {
                command_line: "sleep 600".into(),
                user: "gala".into(),
                ..p(9, "sleep", FLAG_LINUX, "bb")
            },
        ];
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&VERSION.to_le_bytes());
        b[4..8].copy_from_slice(&2u32.to_le_bytes());
        b[8..12].copy_from_slice(&128u32.to_le_bytes());
        b[12..16].copy_from_slice(&4u32.to_le_bytes());
        b[16..24].copy_from_slice(&123u64.to_le_bytes());
        let mut texts = Vec::new();
        for q in &procs {
            record(&mut b, &mut texts, q);
        }
        // The text slots: offsets from the buffer's start.
        let mut at = b.len();
        for (i, q) in procs.iter().enumerate() {
            for (k, t) in
                [&q.image, &q.command_line, &q.user, &q.distro, &q.title].iter().enumerate()
            {
                let r = 32 + 128 * i + 80 + 8 * k;
                b[r..r + 4].copy_from_slice(&(at as u32).to_le_bytes());
                b[r + 4..r + 8].copy_from_slice(&(t.len() as u32).to_le_bytes());
                at += t.len();
            }
        }
        b.extend_from_slice(&texts);
        let (now, cpus, got) = parse_processes(&b).unwrap();
        assert_eq!((now, cpus), (123, 4));
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].pid, got[0].parent, got[0].cpu_ns, got[0].working_set), (4, 1, 9, 4096));
        assert_eq!(got[0].image, "a.exe");
        assert_eq!(got[0].title, "A window");
        assert_eq!(got[1].command_line, "sleep 600");
        assert_eq!(got[1].distro, "bb");
        assert_eq!(got[1].user, "gala");
        assert!(parse_processes(&b[..20]).is_none());
        let mut other = b.clone();
        other[0] = 2;
        assert!(parse_processes(&other).is_none());
    }

    #[test]
    fn groups_as_windows_does_with_linux_by_distribution() {
        let procs = vec![
            p(10, "sleep", FLAG_LINUX, "bb"),
            p(4, "taskmgr.exe", FLAG_WINDOW, ""),
            p(5, "svc.exe", 0, ""),
            p(11, "sh", FLAG_LINUX, "alpine"),
            p(12, "init", FLAG_LINUX, ""),
            p(6, "cmd.exe", 0, ""),
        ];
        let shares = vec![0; procs.len()];
        let sort = Sort { column: Column::Name, descending: false };
        let r = rows(&procs, &shares, sort, "");
        assert_eq!(
            r,
            vec![
                Row::Heading(Group::Apps, 1),
                Row::Process(1),
                Row::Heading(Group::Background, 2),
                Row::Process(5), // cmd.exe
                Row::Process(2), // svc.exe
                Row::Heading(Group::Linux(String::new()), 1),
                Row::Process(4),
                Row::Heading(Group::Linux("alpine".into()), 1),
                Row::Process(3),
                Row::Heading(Group::Linux("bb".into()), 1),
                Row::Process(0),
            ]
        );
        assert_eq!(Group::Linux("bb".into()).heading(), "Linux: bb");
        assert_eq!(Group::Linux(String::new()).heading(), "Linux");
        // A filter keeps only matching processes and their groups.
        let r = rows(&procs, &shares, sort, "SLE");
        assert_eq!(r, vec![Row::Heading(Group::Linux("bb".into()), 1), Row::Process(0)]);
        // An app matches by its window title too, and by PID.
        assert_eq!(rows(&procs, &shares, sort, "a win").len(), 2);
        assert_eq!(
            rows(&procs, &shares, sort, "11"),
            vec![Row::Heading(Group::Linux("alpine".into()), 1), Row::Process(3)]
        );
    }

    #[test]
    fn sorting_within_groups() {
        let mut procs = vec![p(5, "b.exe", 0, ""), p(6, "a.exe", 0, ""), p(7, "c.exe", 0, "")];
        procs[0].working_set = 300;
        procs[1].working_set = 100;
        procs[2].working_set = 200;
        let shares = vec![5, 50, 0];
        let by = |column, descending| {
            rows(&procs, &shares, Sort { column, descending }, "")
                .into_iter()
                .filter_map(|r| match r {
                    Row::Process(i) => Some(procs[i].pid),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(by(Column::Name, false), vec![6, 5, 7]);
        assert_eq!(by(Column::Memory, true), vec![5, 7, 6]);
        assert_eq!(by(Column::Cpu, true), vec![6, 5, 7]);
        assert_eq!(by(Column::Pid, true), vec![7, 6, 5]);
        // The first click on a number column sorts largest first; a
        // second click flips.
        let s = Sort { column: Column::Name, descending: false }.clicked(Column::Cpu);
        assert_eq!(s, Sort { column: Column::Cpu, descending: true });
        assert_eq!(s.clicked(Column::Cpu), Sort { column: Column::Cpu, descending: false });
        assert_eq!(s.clicked(Column::Name), Sort { column: Column::Name, descending: false });
        // Details: flat.
        assert_eq!(
            details(&procs, &shares, Sort { column: Column::Pid, descending: false }, ""),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn shares_of_all_processors() {
        let mut s = Shares::default();
        let mut procs = vec![p(1, "a", 0, ""), p(2, "b", 0, "")];
        assert_eq!(s.update(1_000_000_000, 2, &procs), vec![0, 0]);
        // One second later on two processors: a ran 1 s (one processor
        // busy: 50%), b 0.2 s (10%).
        procs[0].cpu_ns = 1_000_000_000;
        procs[1].cpu_ns = 200_000_000;
        assert_eq!(s.update(2_000_000_000, 2, &procs), vec![500, 100]);
        // A new process counts its time so far.
        procs.push(Proc { cpu_ns: 100_000_000, ..p(3, "c", 0, "") });
        assert_eq!(s.update(3_000_000_000, 2, &procs), vec![0, 0, 50]);
        // A process whose time went back (an ended thread counted twice
        // for a moment) shows 0, not a wrap.
        procs[0].cpu_ns = 900_000_000;
        assert_eq!(s.update(4_000_000_000, 2, &procs)[0], 0);
    }

    #[test]
    fn processor_busy_share() {
        assert_eq!(cpu_busy((0, 0), (250, 750)), 250);
        assert_eq!(cpu_busy((250, 750), (250, 750)), 0);
        assert_eq!(cpu_busy((100, 0), (1100, 0)), 1000);
    }

    #[test]
    fn performance_record() {
        let mut b = vec![0u8; 128 + 32];
        b[0..4].copy_from_slice(&VERSION.to_le_bytes());
        b[4..8].copy_from_slice(&2u32.to_le_bytes());
        b[16..24].copy_from_slice(&(512u64 << 20).to_le_bytes());
        b[72..76].copy_from_slice(&2u32.to_le_bytes());
        b[76..80].copy_from_slice(&7u32.to_le_bytes());
        b[144..152].copy_from_slice(&5u64.to_le_bytes());
        let perf = parse_perf(&b).unwrap();
        assert_eq!(perf.memory_total, 512 << 20);
        assert!(!perf.has_disk && perf.has_network);
        assert_eq!(perf.processes, 7);
        assert_eq!(perf.cpus, vec![(0, 0), (5, 0)]);
    }

    #[test]
    fn formats() {
        assert_eq!(memory(0), "0.0 MB");
        assert_eq!(memory(1536 * 1024), "1.5 MB");
        assert_eq!(memory(3 << 30), "3.0 GB");
        assert_eq!(percent(0), "0%");
        assert_eq!(percent(45), "4.5%");
        assert_eq!(percent(1000), "100.0%");
        assert_eq!(cpu_time(3_725_000_000_000), "1:02:05");
        assert_eq!(speed(500), "500 B/s");
        assert_eq!(speed(2048), "2 KB/s");
        assert_eq!(speed(3 << 20), "3.0 MB/s");
    }

    #[test]
    fn end_task_targets() {
        let procs = vec![p(4, "a.exe", 0, ""), p(9, "sleep", FLAG_LINUX, "bb")];
        assert_eq!(end_of(&Row::Process(0), &procs), End::Windows(4));
        assert_eq!(end_of(&Row::Process(1), &procs), End::Linux(9));
        assert_eq!(
            end_of(&Row::Heading(Group::Linux("bb".into()), 1), &procs),
            End::Distribution("bb".into())
        );
        assert_eq!(end_of(&Row::Heading(Group::Linux(String::new()), 1), &procs), End::Nothing);
        assert_eq!(end_of(&Row::Heading(Group::Apps, 1), &procs), End::Nothing);
    }

    #[test]
    fn graph_history() {
        let mut h = History::new(3);
        for v in [1, 5, 2, 9] {
            h.push(v);
        }
        assert_eq!(h.iter().collect::<Vec<u32>>(), vec![5, 2, 9]);
        assert_eq!((h.len(), h.cap(), h.last(), h.max()), (3, 3, 9, 9));
    }

    /// The ring writes in place once it is full: the samples it hands
    /// out are the newest `cap`, oldest first, however many have gone
    /// through it.
    #[test]
    fn the_ring_keeps_the_newest_samples_in_order() {
        let mut h = History::new(4);
        assert!(h.is_empty());
        assert_eq!(h.iter().next(), None);
        for v in 1..=10 {
            h.push(v);
            assert_eq!(h.last(), v);
            assert_eq!(h.len(), (v as usize).min(4));
            let want: Vec<u32> = (v.saturating_sub(3).max(1)..=v).collect();
            assert_eq!(h.iter().collect::<Vec<u32>>(), want, "after {v}");
        }
    }

    #[test]
    fn a_line_rises_with_its_samples() {
        let mut h = History::new(5);
        for v in [0, 250, 500, 750, 1000] {
            h.push(v);
        }
        // A box 5 wide and 5 high: a column per sample, the floor at 4,
        // the top at 0.
        assert_eq!(line(&h, 1000, 5, 5, h.cap()), vec![(0, 4), (1, 3), (2, 2), (3, 1), (4, 0)]);
    }

    #[test]
    fn an_idle_line_is_flat_on_the_floor() {
        let mut h = History::new(5);
        for _ in 0..5 {
            h.push(0);
        }
        let points = line(&h, 1000, 5, 5, h.cap());
        assert!(points.iter().all(|&(_, y)| y == 4), "{points:?}");
    }

    /// A history that is still filling draws at the right of its box,
    /// as the Performance graphs do: the newest sample is always at the
    /// right edge, and a history with no samples draws nothing at all
    /// (an empty line and a line of zeroes are not the same picture).
    #[test]
    fn a_filling_line_grows_from_the_right() {
        let mut h = History::new(5);
        assert_eq!(line(&h, 1000, 9, 5, h.cap()), vec![]);
        h.push(1000);
        assert_eq!(line(&h, 1000, 9, 5, h.cap()), vec![(8, 0)]);
        h.push(0);
        assert_eq!(line(&h, 1000, 9, 5, h.cap()), vec![(6, 0), (8, 4)]);
    }

    /// A line level in its box is a pixel thick, and the rows it
    /// covers in part are left for the caller to blend: that is what
    /// keeps a shallow slope from looking like a staircase.
    #[test]
    fn a_level_line_is_a_pixel_thick() {
        // Half way down a box 4 pixels high, exactly on a pixel's
        // boundary: one row covered whole, the rest under it.
        let s = stroke(2 * SUB, 2 * SUB, 4);
        assert_eq!((s.top, s.bottom), (1, 2));
        assert_eq!((s.covers_top, s.covers_bottom, s.under), (500, 500, 500));
        // Half a pixel lower: one row, half of it under the line.
        let s = stroke(2 * SUB + SUB / 2, 2 * SUB + SUB / 2, 4);
        assert_eq!((s.top, s.bottom), (2, 2));
        assert_eq!((s.covers_top, s.covers_bottom, s.under), (1000, 1000, 0));
    }

    /// A column where the line climbs covers every row it passes, so
    /// the line is joined.
    #[test]
    fn a_climbing_column_is_joined() {
        let s = stroke(3 * SUB, 0, 4);
        assert_eq!((s.top, s.bottom), (0, 3));
        assert_eq!(s.under, 500);
    }

    /// The floor and the ceiling hold the line, a whole pixel of it:
    /// an idle history is a line along the bottom row with nothing
    /// under it, a full one a line along the top row.
    #[test]
    fn the_box_holds_the_line() {
        let s = stroke(3 * SUB + SUB / 2, 3 * SUB + SUB / 2, 4);
        assert_eq!((s.top, s.bottom), (3, 3));
        assert_eq!((s.covers_top, s.under), (1000, 0));
        let s = stroke(SUB / 2, SUB / 2, 4);
        assert_eq!((s.top, s.bottom), (0, 0));
        assert_eq!((s.covers_top, s.under), (1000, 0));
    }

    /// A cell's line is as wide as the samples it holds, so it is a
    /// line from the first seconds and not a dot in the corner; the
    /// newest sample is still at the right edge.
    #[test]
    fn a_cells_line_spreads_the_samples_it_holds() {
        let mut h = History::new(60);
        h.push(1000);
        // One sample: the whole cell is that sample.
        assert_eq!(line(&h, 1000, 9, 5, h.len()), vec![(0, 0), (8, 0)]);
        h.push(0);
        assert_eq!(line(&h, 1000, 9, 5, h.len()), vec![(0, 0), (8, 4)]);
        h.push(1000);
        assert_eq!(line(&h, 1000, 9, 5, h.len()), vec![(0, 0), (4, 4), (8, 0)]);
    }

    #[test]
    fn a_line_is_clamped_to_its_scale() {
        let mut h = History::new(2);
        h.push(4000);
        h.push(2000);
        assert_eq!(line(&h, 1000, 2, 5, h.cap()), vec![(0, 0), (1, 0)]);
    }

    /// A row's rings are made when its process is first listed and
    /// dropped when it ends, so the rings never outlast the list.
    #[test]
    fn a_rows_samples_are_dropped_with_it() {
        let mut t = Trails::new(3);
        let mut procs = vec![p(4, "a.exe", 0, ""), p(9, "sleep", FLAG_LINUX, "bb")];
        procs[0].working_set = 50 << 20;
        t.update(&procs, &[250, 0], 1000 << 20);
        assert_eq!(t.len(), 2);
        assert_eq!(t.cpu(&procs[0]).map(|h| h.last()), Some(250));
        assert_eq!(t.memory(&procs[0]).map(|h| h.last()), Some(50));
        t.update(&procs, &[500, 0], 1000 << 20);
        assert_eq!(t.cpu(&procs[0]).unwrap().iter().collect::<Vec<u32>>(), vec![250, 500]);
        // sleep ends: its rings go with it, the other's stay.
        procs.pop();
        t.update(&procs, &[500, 0], 1000 << 20);
        assert_eq!(t.len(), 1);
        assert!(t.cpu(&p(9, "sleep", FLAG_LINUX, "bb")).is_none());
        assert_eq!(t.cpu(&procs[0]).unwrap().len(), 3);
        // The ring is fixed: a fourth sample drops the first.
        t.update(&procs, &[600, 0], 1000 << 20);
        assert_eq!(t.cpu(&procs[0]).unwrap().iter().collect::<Vec<u32>>(), vec![500, 500, 600]);
    }

    /// A pid Windows or Linux has given out again is another process,
    /// not the one whose line was being drawn (the key is the pid and
    /// its start time, as every other list of processes keys them).
    #[test]
    fn a_reused_pid_starts_its_own_line() {
        let mut t = Trails::new(3);
        let mut procs = vec![p(4, "a.exe", 0, "")];
        procs[0].create_time = 100;
        t.update(&procs, &[250], 1000 << 20);
        procs[0].create_time = 200;
        t.update(&procs, &[700], 1000 << 20);
        assert_eq!(t.len(), 1);
        assert_eq!(t.cpu(&procs[0]).unwrap().iter().collect::<Vec<u32>>(), vec![700]);
    }

    /// The Memory column's scale is the largest sample of the rows
    /// listed, so their lines are comparable with each other; 100 % of
    /// the machine's memory would leave every line on the floor.
    #[test]
    fn the_memory_column_scales_to_the_rows_shown() {
        let mut t = Trails::new(3);
        let mut procs = vec![p(4, "a.exe", 0, ""), p(9, "sleep", FLAG_LINUX, "bb")];
        procs[0].working_set = 100 << 20;
        procs[1].working_set = 4 << 20;
        t.update(&procs, &[0, 0], 1000 << 20);
        assert_eq!(t.memory_scale(procs.iter(), 10), 100);
        assert_eq!(t.memory_scale(procs[1..].iter(), 10), 10);
        assert_eq!(t.memory_scale(core::iter::empty(), 10), 10);
    }
}

#[cfg(test)]
mod stats_tests {
    use super::*;
    use alloc::vec;

    const THREAD_RECORD: usize = THREAD_FIXED + 3 * HIST_BYTES + 8 * CLASSES;

    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn put64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// The kernel's op-4 bytes for `threads` (`nt::tasks::encode_threads`),
    /// so the parser is tested against the layout it documents.
    fn encode(now: u64, cpus: u32, threads: &[Thread]) -> Vec<u8> {
        let fixed = THREAD_HEADER + THREAD_RECORD * threads.len();
        let mut b = vec![0u8; fixed];
        put32(&mut b, 0, VERSION);
        put32(&mut b, 4, threads.len() as u32);
        put32(&mut b, 8, THREAD_RECORD as u32);
        put32(&mut b, 12, cpus);
        put64(&mut b, 16, now);
        put32(&mut b, 24, BUCKETS as u32);
        put32(&mut b, 28, CLASSES as u32);
        for (i, t) in threads.iter().enumerate() {
            let r = THREAD_HEADER + THREAD_RECORD * i;
            put64(&mut b, r, t.sched_id);
            put64(&mut b, r + 8, t.pid);
            put64(&mut b, r + 16, t.tid);
            put64(&mut b, r + 24, t.cpu_ns);
            put64(&mut b, r + 32, t.waiting_ns);
            put32(&mut b, r + 40, t.switches);
            put32(&mut b, r + 44, t.wait);
            put32(&mut b, r + 48, t.wait_line);
            put32(&mut b, r + 52, t.flags);
            for (k, text) in [&t.name, &t.state, &t.wait_file].into_iter().enumerate() {
                let at = b.len();
                b.extend_from_slice(text.as_bytes());
                put32(&mut b, r + 56 + 8 * k, at as u32);
                put32(&mut b, r + 60 + 8 * k, text.len() as u32);
            }
            for (k, h) in [&t.latency, &t.slice, &t.blocked].into_iter().enumerate() {
                let at = r + THREAD_FIXED + HIST_BYTES * k;
                put64(&mut b, at, h.count);
                put64(&mut b, at + 8, h.total_ns);
                for (j, &c) in h.buckets.iter().enumerate() {
                    put32(&mut b, at + 16 + 4 * j, c);
                }
            }
            let at = r + THREAD_FIXED + 3 * HIST_BYTES;
            for (k, &ns) in t.blocked_by_class.iter().enumerate() {
                put64(&mut b, at + 8 * k, ns);
            }
        }
        b
    }

    fn hist(spans: &[u64]) -> Hist {
        let mut h = Hist::default();
        for &ns in spans {
            let mut k = 0;
            while k < BUCKETS - 1 && ns > bucket_top(k) {
                k += 1;
            }
            h.buckets[k] += 1;
            h.count += 1;
            h.total_ns += ns;
        }
        h
    }

    fn thread(sched: u64, pid: u64, tid: u64, name: &str) -> Thread {
        Thread {
            sched_id: sched,
            pid,
            tid,
            name: name.into(),
            state: "running".into(),
            ..Thread::default()
        }
    }

    /// A bucket's top is the kernel's (`sched::stats::Hist::top_of`):
    /// rising, a microsecond at the bottom, and seconds at the top.
    #[test]
    fn bucket_tops_match_the_kernels() {
        assert_eq!(bucket_top(0), 1023);
        assert_eq!(bucket_top(1), 2047);
        assert_eq!(bucket_top(2), 3071);
        assert_eq!(bucket_top(3), 4095);
        assert_eq!(bucket_top(4), 6143);
        assert_eq!(bucket_top(BUCKETS - 1), u64::MAX);
        let mut last = 0;
        for k in 0..BUCKETS - 1 {
            assert!(bucket_top(k) > last);
            last = bucket_top(k);
        }
        assert!(last > 8_000_000_000, "the last octave reaches seconds");
    }

    #[test]
    fn a_distribution_reads_its_percentiles() {
        let h = hist(&[50_000_000; 100]);
        let top = bucket_top(h.buckets.iter().position(|&c| c != 0).unwrap());
        assert_eq!((h.quantile(500), h.quantile(950), h.quantile(990)), (top, top, top));
        assert!((50_000_000..75_000_000).contains(&top));
        // Nothing counted has no percentile, and `span` says so rather
        // than showing a zero that reads as "fast".
        assert_eq!(Hist::default().quantile(500), 0);
        assert_eq!(span(0), "-");
    }

    /// Differencing two samples gives the window's distribution, and a
    /// counter that went backwards gives nothing instead of a huge count.
    #[test]
    fn a_window_is_one_subtraction() {
        let before = hist(&[1_000_000; 50]);
        let mut after = before;
        for _ in 0..50 {
            let k = (0..BUCKETS).find(|&k| 100_000_000 <= bucket_top(k)).unwrap();
            after.buckets[k] += 1;
            after.count += 1;
            after.total_ns += 100_000_000;
        }
        let window = after.since(&before);
        assert_eq!(window.count, 50);
        assert_eq!(
            window.quantile(500),
            bucket_top(Hist::default().buckets.len() - 1)
                .min(bucket_top((0..BUCKETS).find(|&k| 100_000_000 <= bucket_top(k)).unwrap()))
        );
        assert_eq!(before.since(&after).count, 0);
        assert!(before.since(&after).buckets.iter().all(|&c| c == 0));
    }

    /// The parser reads back what the kernel wrote, and refuses a buffer
    /// of another layout rather than reading its numbers as its own.
    #[test]
    fn threads_are_parsed_back() {
        let mut t = thread(9, 4, 8, "nt thread");
        t.cpu_ns = 1_234_000;
        t.waiting_ns = 9_000_000;
        t.switches = 77;
        t.wait = 3;
        t.wait_line = 1234;
        t.flags = TFLAG_LINUX;
        t.state = "waiting".into();
        t.wait_file = "nt/pipe.rs".into();
        t.latency = hist(&[400_000]);
        t.blocked = hist(&[50_000_000]);
        t.blocked_by_class[3] = 50_000_000;
        let idle = Thread { flags: TFLAG_IDLE, ..thread(1, 0, 0, "idle") };
        let b = encode(55, 2, &[t.clone(), idle.clone()]);
        let (now, cpus, got) = parse_threads(&b).expect("the threads");
        assert_eq!((now, cpus), (55, 2));
        assert_eq!(got, vec![t.clone(), idle.clone()]);
        assert_eq!(got[0].where_waiting(), "nt/pipe.rs:1234");
        assert!(got[0].is_linux() && !got[0].is_idle());
        assert!(got[1].is_idle() && got[1].where_waiting().is_empty());
        // Another version, another bucket count, another class count, a
        // short buffer: none of them is read.
        let mut other = b.clone();
        put32(&mut other, 0, VERSION + 1);
        assert!(parse_threads(&other).is_none());
        let mut other = b.clone();
        put32(&mut other, 24, BUCKETS as u32 + 1);
        assert!(parse_threads(&other).is_none());
        let mut other = b.clone();
        put32(&mut other, 28, CLASSES as u32 - 1);
        assert!(parse_threads(&other).is_none());
        assert!(parse_threads(&b[..b.len() - 4]).is_none());
        assert!(parse_threads(&[]).is_none());
    }

    /// The window's CPU share, switch rate and percentiles come from the
    /// difference between the sample and the window's reference.
    #[test]
    fn rows_are_read_over_the_window() {
        let mut stats = Stats::default();
        let mut a = thread(9, 4, 8, "nt thread");
        a.cpu_ns = 1_000_000_000;
        a.switches = 100;
        a.latency = hist(&[20_000; 10]);
        let idle = thread(1, 0, 0, "idle");
        stats.update(0, vec![a.clone(), idle.clone()]);
        // The first sample is every window's reference: nothing is read
        // over a span of zero.
        assert_eq!(stats.span_ns(Window::Second), 0);
        assert_eq!(stats.rows(Window::Second, 2, StatSort::default(), "")[0].cpu, 0);
        // A second later: half a processor of two is 25%.
        let mut b = a.clone();
        b.cpu_ns += 500_000_000;
        b.switches += 50;
        b.latency = hist(&[20_000; 10]);
        for _ in 0..5 {
            let k = (0..BUCKETS).find(|&k| 3_000_000 <= bucket_top(k)).unwrap();
            b.latency.buckets[k] += 1;
            b.latency.count += 1;
        }
        stats.update(1_000_000_000, vec![b, idle]);
        assert_eq!(stats.span_ns(Window::Second), 1_000_000_000);
        let rows = stats.rows(Window::Second, 2, StatSort::default(), "");
        // The busiest first (the default sort).
        assert_eq!(rows[0].tid, 8);
        assert_eq!(rows[0].cpu, 250);
        assert_eq!(rows[0].switches, 50);
        // Only the five slow latencies are in the window.
        assert_eq!(rows[0].latency.count, 5);
        assert_eq!(
            rows[0].latency.quantile(500),
            bucket_top((0..BUCKETS).find(|&k| 3_000_000 <= bucket_top(k)).unwrap())
        );
        assert_eq!(rows[1].cpu, 0);
        assert_eq!(stat_cell(&rows[0], StatColumn::Cpu), "25.0%");
        assert_eq!(stat_cell(&rows[0], StatColumn::Thread), "nt thread (8)");
        // A thread of the kernel's own has no TID: its scheduler id,
        // which is what the kernel's own lines name it by.
        assert_eq!(stat_cell(&rows[1], StatColumn::Thread), "idle [#1]");
    }

    /// A window's reference is replaced only once it is older than the
    /// window, so the span runs up to the window's length and the view
    /// can say what it really covers.
    #[test]
    fn a_window_keeps_its_reference_until_it_ages_out() {
        let mut stats = Stats::default();
        let t = thread(9, 4, 8, "nt thread");
        stats.update(0, vec![t.clone()]);
        for k in 1..=5u64 {
            stats.update(k * 1_000_000_000, vec![t.clone()]);
            assert_eq!(stats.span_ns(Window::Second), 1_000_000_000, "the 1 s window at {k} s");
            assert_eq!(stats.span_ns(Window::TenSeconds), k * 1_000_000_000);
            assert_eq!(stats.span_ns(Window::Minute), k * 1_000_000_000);
        }
        // Past ten seconds the ten-second window takes a new reference
        // and covers one refresh again.
        for k in 6..=12u64 {
            stats.update(k * 1_000_000_000, vec![t.clone()]);
        }
        assert!(stats.span_ns(Window::TenSeconds) <= 10_000_000_000);
        assert!(stats.span_ns(Window::TenSeconds) >= 1_000_000_000);
        assert_eq!(stats.span_ns(Window::Minute), 12_000_000_000);
    }

    /// Windows that age out in the same refresh each keep the sample
    /// before it as their reference: a refresh is a little over a second
    /// apart, so the one-second window ages out at every refresh and the
    /// ten-second one with it every tenth, which must not leave the
    /// longer window reading over a span of nothing (its numbers blank,
    /// the Copy text with no window).
    #[test]
    fn windows_that_age_out_together_each_keep_a_reference() {
        let mut stats = Stats::default();
        let t = thread(9, 4, 8, "nt thread");
        stats.update(0, vec![t.clone()]);
        for k in 1..=130u64 {
            let now = k * 1_050_000_000;
            let mut t = t.clone();
            t.cpu_ns = now / 2;
            stats.update(now, vec![t]);
            for window in WINDOWS {
                let span = stats.span_ns(window);
                assert!(span >= 1_050_000_000, "{window:?} at sample {k} covers {span} ns");
                assert!(span <= window.ns() + 1_050_000_000, "{window:?} at sample {k}: {span} ns");
                let rows = stats.rows(window, 1, StatSort::default(), "");
                let row = rows.iter().find(|r| r.sched_id == 9).map(|r| r.cpu);
                assert_eq!(row, Some(500), "{window:?} at sample {k}: half a processor");
            }
        }
    }

    /// Blocked time split by what is waited on: the classes that have
    /// any, largest first, with their share and who waits in them now.
    #[test]
    fn waits_split_the_blocked_time_by_class() {
        let mut stats = Stats::default();
        let mut a = thread(9, 4, 8, "reader");
        a.wait = 3; // Pipe
        a.waiting_ns = 5_000_000;
        a.state = "waiting".into();
        let mut b = thread(10, 4, 12, "waiter");
        b.wait = 1; // Event
        b.waiting_ns = 1_000_000;
        stats.update(0, vec![a.clone(), b.clone()]);
        a.blocked_by_class[3] = 900_000_000;
        b.blocked_by_class[1] = 100_000_000;
        b.blocked_by_class[2] = 0;
        stats.update(1_000_000_000, vec![a, b]);
        let rows = stats.rows(Window::Second, 1, StatSort::default(), "");
        let waits = stats.waits(Window::Second, &rows);
        assert_eq!(waits.len(), 2);
        assert_eq!((waits[0].class, waits[0].ns, waits[0].share), (3, 900_000_000, 900));
        assert_eq!((waits[1].class, waits[1].ns, waits[1].share), (1, 100_000_000, 100));
        assert_eq!((waits[0].waiting, waits[1].waiting), (1, 1));
        assert_eq!(wait_name(waits[0].class), "Pipe");
        assert_eq!(wait_name(99), "?");
    }

    /// The search keeps the threads whose name, state, wait class or
    /// wait site has the text, or whose PID or TID starts with it.
    #[test]
    fn the_search_finds_a_thread_by_what_it_shows() {
        let mut stats = Stats::default();
        let mut a = thread(9, 400, 812, "nt thread");
        a.wait = 3;
        a.wait_file = "nt/pipe.rs".into();
        a.wait_line = 77;
        a.state = "waiting".into();
        let b = thread(10, 500, 912, "reaper");
        stats.update(0, vec![a.clone(), b.clone()]);
        stats.update(1_000_000_000, vec![a, b]);
        let found = |f: &str| -> Vec<u64> {
            stats
                .rows(Window::Second, 1, StatSort::default(), f)
                .into_iter()
                .map(|r| r.tid)
                .collect()
        };
        // The default sort is CPU, descending; neither has run, so the
        // tie is their scheduler ids, the newer one first.
        assert_eq!(found(""), vec![912, 812]);
        assert_eq!(found("reap"), vec![912]);
        assert_eq!(found("PIPE"), vec![812]);
        assert_eq!(found("pipe.rs:77"), vec![812]);
        assert_eq!(found("waiting"), vec![812]);
        assert_eq!(found("40"), vec![812]);
        assert_eq!(found("912"), vec![912]);
        assert_eq!(found("nothing"), Vec::<u64>::new());
    }

    /// A processor's idle thread is listed, but after every thread that
    /// runs, whichever way the list is sorted: a "busiest threads" list
    /// an idle processor heads would answer the wrong question.
    #[test]
    fn the_idle_threads_come_last() {
        let mut stats = Stats::default();
        let mut idle = Thread { flags: TFLAG_IDLE, ..thread(1, 0, 0, "idle") };
        let mut busy = thread(9, 4, 8, "nt thread");
        stats.update(0, vec![idle.clone(), busy.clone()]);
        // A second in which the idle thread had a whole processor and
        // the other half of one.
        idle.cpu_ns = 1_000_000_000;
        busy.cpu_ns = 500_000_000;
        stats.update(1_000_000_000, vec![idle, busy]);
        for descending in [true, false] {
            let sort = StatSort { column: StatColumn::Cpu, descending };
            let rows = stats.rows(Window::Second, 1, sort, "");
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].tid, 8, "the thread that ran is first");
            assert!(rows[1].is_idle());
            assert_eq!(rows[1].cpu, 1000, "the idle thread's own time is still shown");
        }
    }

    #[test]
    fn a_click_sorts_by_the_column_then_the_other_way() {
        let sort = StatSort::default();
        assert_eq!(sort, StatSort { column: StatColumn::Cpu, descending: true });
        let sort = sort.clicked(StatColumn::Cpu);
        assert!(!sort.descending);
        let sort = sort.clicked(StatColumn::Thread);
        assert_eq!(sort, StatSort { column: StatColumn::Thread, descending: false });
        let sort = sort.clicked(StatColumn::BlockedP99);
        assert_eq!(sort, StatSort { column: StatColumn::BlockedP99, descending: true });
        for c in STAT_COLUMNS {
            assert!(!c.title().is_empty());
            assert_eq!(c.is_number(), c.descending_first());
        }
    }

    #[test]
    fn spans_read_in_the_unit_that_fits() {
        assert_eq!(span(0), "-");
        assert_eq!(span(999), "0 us");
        assert_eq!(span(400_000), "400 us");
        assert_eq!(span(1_500_000), "1.5 ms");
        assert_eq!(span(50_000_000), "50.0 ms");
        assert_eq!(span(2_300_000_000), "2.3 s");
    }

    /// The Copy text: what the view is, the build, the window, the sort
    /// and the filter, then a Markdown table whose header carries the
    /// units. A pipe in a cell cannot break the table.
    #[test]
    fn the_copy_text_is_a_markdown_table_with_its_units() {
        let head = CopyHead {
            view: "Statistics",
            build: "gala-os 0.1.0",
            at_ns: 12_300_000_000,
            span_ns: 10_000_000_000,
            sort: "CPU, descending",
            filter: "pipe",
            selected_only: false,
        };
        let columns = [("Thread", ""), ("CPU", "%"), ("Blk p99", "ms")];
        let rows = vec![
            vec!["nt thread (8)".into(), "25.0%".into(), "50.0 ms".into()],
            vec!["sh | cat".into()],
        ];
        let text = copy_text(&head, &columns, &rows);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "# gala Task Manager -- Statistics");
        assert!(text.contains("- build: gala-os 0.1.0\n"));
        assert!(text.contains("- at: 12.3 s since boot\n"));
        assert!(text.contains("- window: 10.0 s\n"));
        assert!(text.contains("- sort: CPU, descending\n"));
        assert!(text.contains("- filter: pipe\n"));
        assert!(text.contains("- rows: 2 (what the view shows)\n"));
        assert!(text.contains("| Thread | CPU (%) | Blk p99 (ms) |\n"));
        assert!(text.contains("| --- | --- | --- |\n"));
        assert!(text.contains("| nt thread (8) | 25.0% | 50.0 ms |\n"));
        // A short row is padded, and a pipe in a cell becomes a slash.
        assert!(text.contains("| sh / cat |   |   |\n"));
        // No window and no filter say so rather than being left out.
        let head = CopyHead { span_ns: 0, filter: "", selected_only: true, ..head };
        let text = copy_text(&head, &columns, &rows);
        assert!(!text.contains("- window:"));
        assert!(text.contains("- filter: (none)\n"));
        assert!(text.contains("- rows: 2 (the selection)\n"));
        assert_eq!(sort_text("CPU", true), "CPU, descending");
        assert_eq!(sort_text("Name", false), "Name, ascending");
    }
}
