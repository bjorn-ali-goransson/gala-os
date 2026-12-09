//! gala's `taskmgr.exe` (ROADMAP TM step 2; ARCHITECTURE "The task
//! manager"): one window that lists every process gala runs, Windows and
//! Linux together, as Windows 11's Task Manager does, from the kernel's
//! one query (GalaTasks, `kernel/src/nt/tasks.rs`; the model is this
//! crate's library).
//!
//! - **Processes**: grouped as Windows groups them (Apps: a process with
//!   a window on the taskbar; Background processes), then the Linux
//!   processes grouped by WSL distribution ("Linux: <name>"; the Linux
//!   personality's own under "Linux"); columns Name, PID, Status, User
//!   name, CPU (each process's share of all processors, its cell tinted
//!   by it), Memory (the working set); the CPU and Memory cells carry
//!   the process's last minute as a sparkline behind the number; a click on a column's header sorts
//!   by it (again: the other way); the search box (typing anywhere goes
//!   there; Esc clears it) keeps the processes whose name or image has
//!   the text, or whose PID starts with it.
//! - **End task** (the button, or Delete) for the selected row: a Windows
//!   process gets TerminateProcess (exit code 1, as Windows' Task
//!   Manager); a Linux process SIGTERM, then SIGKILL if it is still there
//!   after `SIGTERM_GRACE_MS`; a distribution's heading its whole tree
//!   (`wsl --terminate`'s SIGKILL).
//! - **Performance**: a graph per processor (busy time from the
//!   scheduler), memory in use, disk and network throughput (the
//!   drivers' byte counters), a minute of history each, refreshed every
//!   second; a list on the left gives every metric its value and the
//!   same minute as a sparkline (as Windows' Performance sidebar),
//!   including the process, thread and handle counts.
//! - **Details**: every process in one flat list with the full columns
//!   (CPU time, commit size, threads, handles or fds, platform with the
//!   distribution, command line), sortable and searchable too.
//! - **Statistics**: the busiest threads of both personalities over a
//!   chosen window (1, 10 or 60 s) with their CPU share, context
//!   switches a second and the p50/p95/p99 of how long they wait for a
//!   processor, how long they keep one and how long they stay blocked;
//!   what each is waiting on now and where in the kernel it is waiting;
//!   and under the list the window's blocked time split by what was
//!   waited on, which is what makes a hang legible. The percentiles come
//!   from the kernel's cumulative histograms differenced over the
//!   window (`taskmgr::Stats`).
//! - **Copy** (the button, or Ctrl+C) in every view: what the view shows
//!   as text on the clipboard -- the view, the build, the window, the
//!   sort and the filter, then the rows as a Markdown table -- ready to
//!   paste to a person or an agent (`taskmgr::copy_text`). With a row
//!   selected it is that row alone.
//!
//! One instance: a second start brings the first one's window forward.
//! Not shown (the kernel has no counter for them: recorded in the
//! ledger as `taskmgr.exe!Processes(<column>)` at start): per-process disk,
//! network, GPU and power columns.

#![no_std]
#![no_main]

extern crate alloc;

use gala_heap as _;

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write;

use taskmgr::{
    Column, CopyHead, End, Group, History, Perf, Proc, Row, Shares, Sort, StatColumn, StatRow,
    StatSort, Stats, Trails, Window,
};

type Bool = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;

#[repr(C)]
struct WndClassW {
    style: u32,
    proc_: extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
    private: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: Handle,
    erase: i32,
    paint: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn OpenProcess(access: u32, inherit: Bool, id: u32) -> Handle;
    fn TerminateProcess(h: Handle, code: u32) -> Bool;
    fn GetTickCount() -> u32;
    fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    fn GlobalLock(mem: Handle) -> *mut c_void;
    fn GlobalUnlock(mem: Handle) -> Bool;
    fn GlobalFree(mem: Handle) -> Handle;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn OpenClipboard(owner: Hwnd) -> Bool;
    fn EmptyClipboard() -> Bool;
    fn SetClipboardData(format: u32, memory: usize) -> usize;
    fn CloseClipboard() -> Bool;
    fn GetKeyState(vk: i32) -> i16;
    fn RegisterClassW(class: *const WndClassW) -> u16;
    #[allow(clippy::too_many_arguments)]
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: Bool) -> Bool;
    fn SetTimer(hwnd: Hwnd, id: usize, ms: u32, f: *const c_void) -> usize;
    fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd;
    fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateSolidBrush(color: u32) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch: u32,
        face: *const u16,
    ) -> Handle;
    fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    fn DeleteObject(object: Handle) -> Bool;
    fn SetTextColor(hdc: Handle, color: u32) -> u32;
    fn SetBkMode(hdc: Handle, mode: i32) -> i32;
    fn TextOutW(hdc: Handle, x: i32, y: i32, text: *const u16, n: i32) -> Bool;
    fn GetTextExtentPoint32W(hdc: Handle, text: *const u16, n: i32, size: *mut [i32; 2]) -> Bool;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaTasks(op: u32, arg: usize, buffer: *mut u8, length: u32, returned: *mut u32) -> u32;
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strlen(s: *const u8) -> usize;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000f;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CHAR: u32 = 0x0102;
const WM_TIMER: u32 = 0x0113;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_MOUSEWHEEL: u32 = 0x020a;
const VK_DELETE: usize = 0x2e;
const VK_C: usize = 0x43;
const VK_CONTROL: i32 = 0x11;
/// GMEM_MOVEABLE, and CF_UNICODETEXT: what the clipboard takes text in.
const GMEM_MOVEABLE: u32 = 0x0002;
const CF_UNICODETEXT: u32 = 13;
const VK_UP: usize = 0x26;
const VK_DOWN: usize = 0x28;
const TRANSPARENT: i32 = 1;
const PROCESS_TERMINATE: u32 = 0x0001;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const SIGTERM: u32 = 15;
const SIGKILL: u32 = 9;

// Windows 11's light look (COLORREF: 0x00BBGGRR).
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | g << 8 | b << 16
}
const BACKGROUND: u32 = rgb(0xf3, 0xf3, 0xf3);
const CONTENT: u32 = rgb(0xfb, 0xfb, 0xfb);
const TEXT: u32 = rgb(0x1b, 0x1b, 0x1b);
const TEXT_DIM: u32 = rgb(0x5d, 0x5d, 0x5d);
const LINE: u32 = rgb(0xe5, 0xe5, 0xe5);
const ACCENT: u32 = rgb(0x00, 0x5f, 0xb8);
const SELECTED: u32 = rgb(0xcc, 0xe4, 0xf7);
const NAV_SELECTED: u32 = rgb(0xe3, 0xe3, 0xe3);
const HEADING: u32 = rgb(0xf0, 0xf0, 0xf0);
const WINDOWS_TILE: u32 = rgb(0x00, 0x78, 0xd4);
const LINUX_TILE: u32 = rgb(0xe9, 0x54, 0x20);
const HUNG: u32 = rgb(0xc4, 0x2b, 0x1c);
const CPU_COLOR: u32 = rgb(0x11, 0x7d, 0xbb);
const MEMORY_COLOR: u32 = rgb(0x8b, 0x12, 0xae);
const DISK_COLOR: u32 = rgb(0x4d, 0xa6, 0x0c);
const NETWORK_COLOR: u32 = rgb(0xa7, 0x4f, 0x01);

// The layout (client coordinates).
const TOP_H: i32 = 48;
const NAV_W: i32 = 176;
const NAV_Y: i32 = 56;
const NAV_H: i32 = 40;
const PAGE_Y: i32 = 56;
const COLS_Y: i32 = 100;
const COLS_H: i32 = 28;
const ROWS_Y: i32 = COLS_Y + COLS_H;
const ROW_H: i32 = 24;
const SEARCH: Rect = Rect { left: 260, top: 8, right: 640, bottom: 40 };
const BUTTON_W: i32 = 120;
const HISTORY: usize = 60;
// Performance's list of metrics on the left: the name, the value and the
// peak in the first 100 pixels of a row, the last minute in the rest.
const SIDE_W: i32 = 196;
const SIDE_ROW_H: i32 = 56;
/// The Memory column's smallest scale, in per mille of the machine's
/// memory: below this the rows' lines stay on the floor instead of
/// magnifying a megabyte into a mountain.
const MEMORY_FLOOR: u32 = 10;
/// How far a graph's area under its line is mixed towards white, in per
/// mille, and the same for a row's cell, where the row's number is read
/// over it.
const GRAPH_SHADE: u32 = 600;
const CELL_SHADE: u32 = 820;

/// The Copy button, left of End task, and how long it says it has
/// copied (ms).
const COPIED_MS: u32 = 1500;
/// The Statistics view: the window buttons, and the strip under the list
/// that splits the window's blocked time by what was waited on.
const WINDOW_X: i32 = NAV_W + 320;
const WINDOW_W: i32 = 54;
const WAITS_H: i32 = 116;
const WAITS_ROW_H: i32 = 18;
/// The widest bar a wait class's share is drawn as.
const WAITS_BAR_W: i32 = 300;

const STAT_COLUMNS: &[(StatColumn, i32)] = &[
    (StatColumn::Thread, 130),
    (StatColumn::Pid, 42),
    (StatColumn::Cpu, 44),
    (StatColumn::Switches, 50),
    (StatColumn::LatencyP50, 50),
    (StatColumn::LatencyP95, 50),
    (StatColumn::LatencyP99, 50),
    (StatColumn::SliceP50, 54),
    (StatColumn::BlockedP50, 50),
    (StatColumn::BlockedP95, 50),
    (StatColumn::BlockedP99, 50),
    (StatColumn::Wait, 52),
    (StatColumn::Waiting, 52),
    (StatColumn::Site, 112),
];

const PROCESS_COLUMNS: &[(Column, i32)] = &[
    (Column::Name, 300),
    (Column::Pid, 70),
    (Column::Status, 120),
    (Column::User, 110),
    (Column::Cpu, 80),
    (Column::Memory, 110),
];
const DETAIL_COLUMNS: &[(Column, i32)] = &[
    (Column::Name, 126),
    (Column::Pid, 48),
    (Column::Status, 70),
    (Column::User, 64),
    (Column::Cpu, 52),
    (Column::CpuTime, 68),
    (Column::Memory, 72),
    (Column::Commit, 76),
    (Column::Threads, 56),
    (Column::Handles, 58),
    (Column::Platform, 120),
    (Column::CommandLine, 400),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Processes,
    Performance,
    Details,
    Statistics,
}

const VIEWS: [(View, &str); 4] = [
    (View::Processes, "Processes"),
    (View::Performance, "Performance"),
    (View::Details, "Details"),
    (View::Statistics, "Statistics"),
];

/// What is selected: a process (by PID), a group's heading, or a thread
/// of the Statistics view (by the scheduler's id).
#[derive(Clone, PartialEq, Eq)]
enum Selection {
    None,
    Process(u64),
    Group(Group),
    Thread(u64),
}

struct State {
    hwnd: Hwnd,
    size: (i32, i32),
    view: View,
    procs: Vec<Proc>,
    shares: Vec<u32>,
    sampler: Shares,
    sort: Sort,
    detail_sort: Sort,
    search: String,
    selection: Selection,
    scroll: usize,
    perf: Option<Perf>,
    cpu_total: History,
    cpus: Vec<History>,
    memory: History,
    disk: History,
    network: History,
    processes: History,
    threads: History,
    handles: History,
    /// The CPU and Memory columns' sparklines, a ring per process.
    trails: Trails,
    /// Linux processes sent SIGTERM: (pid, when SIGKILL follows).
    pending: Vec<(u64, u32)>,
    /// The Statistics view: the samples, the processors they were taken
    /// on, the window and the sort.
    stats: Stats,
    stat_cpus: u32,
    window: Window,
    stat_sort: StatSort,
    /// The build the kernel's load answer names (the Copy text says
    /// which build a pasted view came from).
    build: String,
    /// GetTickCount when Copy last put a view on the clipboard, and
    /// whether it worked: the button says so for `COPIED_MS`.
    copied_at: u32,
    copied_ok: bool,
    font: Handle,
    bold: Handle,
    title_font: Handle,
}

struct Global(core::cell::UnsafeCell<Option<State>>);
// SAFETY: only the window's thread (the program's only one) touches it.
unsafe impl Sync for Global {}
static STATE: Global = Global(core::cell::UnsafeCell::new(None));

fn state() -> &'static mut State {
    // SAFETY: set before the window exists, used by its thread only, never
    // re-entered while borrowed (the window procedure takes it once per
    // message and calls nothing that dispatches messages).
    match unsafe { (*STATE.0.get()).as_mut() } {
        Some(s) => s,
        // SAFETY: ends the process.
        None => unsafe { ExitProcess(3) },
    }
}

fn wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// The ledger's line for a column this program cannot show
/// (`taskmgr.exe!Processes(<column>)`, unsupported).
fn record_missing(column: &str) {
    let mut name = String::from("taskmgr.exe!Processes(");
    name.push_str(column);
    name.push(')');
    // SAFETY: a valid buffer with its length; a recording call.
    unsafe { GalaRecordMissing(name.as_ptr(), name.len(), 2, 0) };
}

// ---- The kernel's data ------------------------------------------------------

/// GalaTasks op `op`'s answer.
fn query(op: u32) -> Option<Vec<u8>> {
    let mut size = 32 * 1024;
    for _ in 0..4 {
        let mut buf = alloc::vec![0u8; size];
        let mut needed = 0;
        // SAFETY: a buffer of its stated size and an out pointer.
        let s = unsafe { GalaTasks(op, 0, buf.as_mut_ptr(), size as u32, &mut needed) };
        if s == STATUS_BUFFER_TOO_SMALL {
            size = needed as usize + 8192;
            continue;
        }
        if s != 0 {
            return None;
        }
        buf.truncate(needed as usize);
        return Some(buf);
    }
    None
}

impl State {
    /// A new sample: the processes, their shares, the load's histories.
    fn refresh(&mut self) {
        if let Some((now, cpus, procs)) = query(0).as_deref().and_then(taskmgr::parse_processes) {
            self.shares = self.sampler.update(now, cpus, &procs);
            self.procs = procs;
        }
        if let Some((now, cpus, threads)) = query(4).as_deref().and_then(taskmgr::parse_threads) {
            self.stats.update(now, threads);
            self.stat_cpus = cpus;
        }
        let load = query(1);
        // The build, from the free bytes of the load's header
        // (`nt::tasks`: PERF_BUILD, NUL-padded UTF-8). It does not
        // change, so it is read once.
        if self.build.is_empty()
            && let Some(bytes) = load.as_deref().and_then(|raw| raw.get(88..120))
        {
            let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            if let Ok(text) = core::str::from_utf8(&bytes[..n]) {
                self.build.push_str(text);
            }
        }
        if let Some(perf) = load.as_deref().and_then(taskmgr::parse_perf) {
            if let Some(before) = &self.perf {
                let secs_ms = perf.now_ns.saturating_sub(before.now_ns) / 1_000_000;
                let mut total = 0u32;
                for (i, (a, b)) in before.cpus.iter().zip(&perf.cpus).enumerate() {
                    let busy = taskmgr::cpu_busy(*a, *b);
                    total += busy;
                    if self.cpus.len() <= i {
                        self.cpus.push(History::new(HISTORY));
                    }
                    self.cpus[i].push(busy);
                }
                self.cpu_total.push(total / perf.cpus.len().max(1) as u32);
                let used = perf.memory_used.saturating_mul(1000) / perf.memory_total.max(1);
                self.memory.push(used as u32);
                let per_second = |a: u64, b: u64| -> u32 {
                    (b.saturating_sub(a).saturating_mul(1000) / secs_ms.max(1))
                        .min(u64::from(u32::MAX)) as u32
                };
                self.disk.push(per_second(
                    before.disk_read + before.disk_written,
                    perf.disk_read + perf.disk_written,
                ));
                self.network.push(per_second(
                    before.net_received + before.net_sent,
                    perf.net_received + perf.net_sent,
                ));
                self.processes.push(perf.processes);
                self.threads.push(perf.threads);
                self.handles.push(perf.handles);
            }
            self.perf = Some(perf);
        }
        // The rows' own rings, the ended ones dropped with their rows.
        let total = self.perf.as_ref().map_or(0, |p| p.memory_total);
        self.trails.update(&self.procs, &self.shares, total);
        // SIGKILL for a Linux process still there after its grace time.
        // SAFETY: a plain call.
        let now = unsafe { GetTickCount() };
        let procs = &self.procs;
        self.pending.retain(|&(pid, at)| {
            if !procs.iter().any(|p| p.pid == pid) {
                return false;
            }
            if now.wrapping_sub(at) < 0x8000_0000 {
                // SAFETY: no buffer.
                unsafe {
                    GalaTasks(
                        2,
                        pid as usize,
                        core::ptr::null_mut(),
                        SIGKILL,
                        core::ptr::null_mut(),
                    )
                };
                return false;
            }
            true
        });
    }

    fn rows(&self) -> Vec<Row> {
        taskmgr::rows(&self.procs, &self.shares, self.sort, &self.search)
    }

    fn details(&self) -> Vec<usize> {
        taskmgr::details(&self.procs, &self.shares, self.detail_sort, &self.search)
    }

    /// The Statistics view's rows for the window it shows.
    fn stat_rows(&self) -> Vec<StatRow> {
        self.stats.rows(self.window, self.stat_cpus, self.stat_sort, &self.search)
    }

    /// The selected row, if it is still listed.
    fn selected_row(&self) -> Option<Row> {
        match &self.selection {
            // A thread of the Statistics view is no row to end: End task
            // ends a process, and a thread is not one (its process is
            // ended from the Processes or Details view).
            Selection::None | Selection::Thread(_) => None,
            Selection::Process(pid) => {
                self.procs.iter().position(|p| p.pid == *pid).map(Row::Process)
            }
            Selection::Group(g) => {
                self.rows().into_iter().find(|r| matches!(r, Row::Heading(h, _) if h == g))
            }
        }
    }

    /// End task on the selected row.
    fn end_task(&mut self) {
        let Some(row) = self.selected_row() else { return };
        match taskmgr::end_of(&row, &self.procs) {
            End::Windows(pid) => {
                // SAFETY: plain calls; the handle is closed.
                unsafe {
                    let h = OpenProcess(PROCESS_TERMINATE, 0, pid as u32);
                    if !h.is_null() {
                        TerminateProcess(h, 1);
                        CloseHandle(h);
                    }
                }
            }
            End::Linux(pid) => {
                // SAFETY: no buffer.
                let s = unsafe {
                    GalaTasks(
                        2,
                        pid as usize,
                        core::ptr::null_mut(),
                        SIGTERM,
                        core::ptr::null_mut(),
                    )
                };
                if s == 0 {
                    // SAFETY: a plain call.
                    let at =
                        unsafe { GetTickCount() }.wrapping_add(taskmgr::SIGTERM_GRACE_MS as u32);
                    self.pending.push((pid, at));
                }
            }
            End::Distribution(name) => {
                let mut n = 0;
                // SAFETY: the name's bytes with their length.
                unsafe { GalaTasks(3, 0, name.as_ptr().cast_mut(), name.len() as u32, &mut n) };
            }
            End::Nothing => return,
        }
        self.selection = Selection::None;
        self.refresh();
    }
}

/// Puts `text` on the clipboard as CF_UNICODETEXT; whether it worked.
/// The block is the clipboard's once SetClipboardData takes it, so it is
/// freed only when it does not (Windows' rule, which gala's clipboard
/// keeps: `nt::clipboard`).
fn to_clipboard(hwnd: Hwnd, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    // SAFETY: the clipboard is opened, filled and closed here; the block
    // is the size the copy below writes.
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return false;
        }
        EmptyClipboard();
        let bytes = core::mem::size_of_val(&wide[..]);
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if mem.is_null() {
            CloseClipboard();
            return false;
        }
        let at = GlobalLock(mem);
        if at.is_null() {
            GlobalFree(mem);
            CloseClipboard();
            return false;
        }
        core::ptr::copy_nonoverlapping(wide.as_ptr(), at.cast::<u16>(), wide.len());
        GlobalUnlock(mem);
        let taken = SetClipboardData(CF_UNICODETEXT, mem as usize) != 0;
        if !taken {
            GlobalFree(mem);
        }
        CloseClipboard();
        taken
    }
}

impl State {
    /// The Copy text of the view that is showing: its header, its
    /// columns with their units and its rows (only the selected row when
    /// one is selected, as Windows' own Ctrl+C copies the selection).
    fn copy_view(&self) -> String {
        // What "the selection" is belongs to the view: a thread in
        // Statistics, a process or a group in the lists, nothing in
        // Performance. A selection the view does not use leaves the
        // text saying what it shows, not "the selection".
        let selected_only = matches!(
            (self.view, &self.selection),
            (View::Statistics, Selection::Thread(_))
                | (View::Processes | View::Details, Selection::Process(_) | Selection::Group(_))
        );
        let (view, sort) = match self.view {
            View::Processes => {
                ("Processes", taskmgr::sort_text(self.sort.column.title(), self.sort.descending))
            }
            View::Details => (
                "Details",
                taskmgr::sort_text(self.detail_sort.column.title(), self.detail_sort.descending),
            ),
            View::Performance => ("Performance", String::from("(the metrics' own order)")),
            View::Statistics => (
                "Statistics",
                taskmgr::sort_text(self.stat_sort.column.title(), self.stat_sort.descending),
            ),
        };
        let span = if self.view == View::Statistics { self.stats.span_ns(self.window) } else { 0 };
        let head = CopyHead {
            view,
            build: &self.build,
            at_ns: self.stats.now_ns(),
            span_ns: span,
            sort: &sort,
            filter: &self.search,
            selected_only,
        };
        match self.view {
            View::Statistics => {
                let columns: Vec<(&str, &str)> =
                    STAT_COLUMNS.iter().map(|&(c, _)| (c.title(), c.unit())).collect();
                let rows: Vec<Vec<String>> = self
                    .stat_rows()
                    .iter()
                    .filter(|r| match &self.selection {
                        Selection::Thread(id) => r.sched_id == *id,
                        _ => true,
                    })
                    .map(|r| STAT_COLUMNS.iter().map(|&(c, _)| taskmgr::stat_cell(r, c)).collect())
                    .collect();
                let mut text = taskmgr::copy_text(&head, &columns, &rows);
                // The waits under the list are part of what the view
                // shows, so they are part of what it copies.
                let shown = self.stat_rows();
                let waits = self.stats.waits(self.window, &shown);
                if !waits.is_empty() {
                    text.push_str("\nWhere they wait (the window's blocked time):\n\n");
                    text.push_str(
                        "| Wait | Blocked | Share (%) | Waiting now |\n| --- | --- | --- | --- |\n",
                    );
                    for w in &waits {
                        let _ = writeln!(
                            text,
                            "| {} | {} | {} | {} |",
                            taskmgr::wait_name(w.class),
                            taskmgr::span(w.ns),
                            taskmgr::percent(w.share),
                            w.waiting
                        );
                    }
                }
                text
            }
            View::Performance => {
                let columns = [("Metric", ""), ("Value", ""), ("Peak", "")];
                let rows = self.performance_rows();
                taskmgr::copy_text(&head, &columns, &rows)
            }
            _ => {
                let processes_view = self.view == View::Processes;
                let columns: Vec<(&str, &str)> = if processes_view {
                    PROCESS_COLUMNS.iter().map(|&(c, _)| (c.title(), "")).collect()
                } else {
                    DETAIL_COLUMNS.iter().map(|&(c, _)| (c.title(), "")).collect()
                };
                let mut rows: Vec<Vec<String>> = Vec::new();
                let cells = |i: usize| -> Vec<String> {
                    let p = &self.procs[i];
                    let share = self.shares.get(i).copied().unwrap_or(0);
                    let set = if processes_view { PROCESS_COLUMNS } else { DETAIL_COLUMNS };
                    set.iter().map(|&(c, _)| taskmgr::cell(p, share, c, processes_view)).collect()
                };
                if processes_view {
                    for row in self.rows() {
                        match row {
                            Row::Heading(g, n) => {
                                if selected_only && self.selection != Selection::Group(g.clone()) {
                                    continue;
                                }
                                let mut head = g.heading();
                                let _ = write!(head, " ({n})");
                                rows.push(alloc::vec![head]);
                            }
                            Row::Process(i) => {
                                if selected_only
                                    && self.selection != Selection::Process(self.procs[i].pid)
                                {
                                    continue;
                                }
                                rows.push(cells(i));
                            }
                        }
                    }
                } else {
                    for i in self.details() {
                        if selected_only && self.selection != Selection::Process(self.procs[i].pid)
                        {
                            continue;
                        }
                        rows.push(cells(i));
                    }
                }
                taskmgr::copy_text(&head, &columns, &rows)
            }
        }
    }

    /// Performance's metrics as the Copy text lists them: the same rows
    /// its list on the left shows, with their values behind the lines.
    fn performance_rows(&self) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = Vec::new();
        let mut row =
            |name: String, value: String, peak: String| out.push(alloc::vec![name, value, peak]);
        let Some(perf) = &self.perf else { return out };
        row(
            String::from("CPU"),
            taskmgr::percent(self.cpu_total.last()),
            taskmgr::percent(self.cpu_total.max()),
        );
        for (i, history) in self.cpus.iter().enumerate() {
            let mut name = String::from("CPU ");
            let _ = write!(name, "{i}");
            row(name, taskmgr::percent(history.last()), taskmgr::percent(history.max()));
        }
        let mut used = taskmgr::percent(self.memory.last());
        let _ = write!(used, " ({})", taskmgr::memory(perf.memory_used));
        row(String::from("Memory"), used, taskmgr::memory(perf.memory_total));
        for (name, history, present) in
            [("Disk", &self.disk, perf.has_disk), ("Network", &self.network, perf.has_network)]
        {
            let value = if present {
                taskmgr::speed(u64::from(history.last()))
            } else {
                String::from("not there")
            };
            row(String::from(name), value, taskmgr::speed(u64::from(history.max())));
        }
        for (name, history) in
            [("Processes", &self.processes), ("Threads", &self.threads), ("Handles", &self.handles)]
        {
            let mut value = String::new();
            let _ = write!(value, "{}", history.last());
            let mut peak = String::new();
            let _ = write!(peak, "{}", history.max());
            row(String::from(name), value, peak);
        }
        out
    }

    /// Copy: the view's text on the clipboard. Says so on the button for
    /// `COPIED_MS`, and logs a refusal, which is the only way a user
    /// would know the clipboard said no.
    fn copy(&mut self) {
        let text = self.copy_view();
        self.copied_ok = to_clipboard(self.hwnd, &text);
        // SAFETY: a plain call.
        self.copied_at = unsafe { GetTickCount() };
    }
}

// ---- Drawing ----------------------------------------------------------------

struct Dc(Handle);

impl Dc {
    fn fill(&self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        let r = Rect { left: x, top: y, right: x + w, bottom: y + h };
        // SAFETY: a brush made and freed here.
        unsafe {
            let b = CreateSolidBrush(color);
            FillRect(self.0, &r, b);
            DeleteObject(b);
        }
    }

    fn frame(&self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        self.fill(x, y, w, 1, color);
        self.fill(x, y + h - 1, w, 1, color);
        self.fill(x, y, 1, h, color);
        self.fill(x + w - 1, y, 1, h, color);
    }

    fn width(&self, text: &[u16]) -> i32 {
        let mut size = [0i32; 2];
        // SAFETY: a valid string with its length.
        unsafe { GetTextExtentPoint32W(self.0, text.as_ptr(), text.len() as i32, &mut size) };
        size[0]
    }

    /// `text` at (x, y) in `font` and `color`, cut with "..." to `max`
    /// pixels; right-aligned in `max` with `right`.
    #[allow(clippy::too_many_arguments)]
    fn text(&self, x: i32, y: i32, max: i32, text: &str, font: Handle, color: u32, right: bool) {
        // SAFETY: plain calls on our DC.
        unsafe {
            SelectObject(self.0, font);
            SetTextColor(self.0, color);
        }
        let mut t: Vec<u16> = text.encode_utf16().collect();
        if self.width(&t) > max {
            let dots: [u16; 3] = [46, 46, 46];
            while !t.is_empty() && self.width(&t) + self.width(&dots) > max {
                t.pop();
            }
            t.extend_from_slice(&dots);
        }
        let x = if right { x + max - self.width(&t) } else { x };
        // SAFETY: a valid string with its length.
        unsafe { TextOutW(self.0, x, y, t.as_ptr(), t.len() as i32) };
    }
}

/// A colour between `a` and `b` (`t` of 1000 towards `b`).
fn mix(a: u32, b: u32, t: u32) -> u32 {
    let t = t.min(1000);
    let ch = |s: u32| {
        let (x, y) = ((a >> s) & 0xff, (b >> s) & 0xff);
        ((x * (1000 - t) + y * t) / 1000) << s
    };
    ch(0) | ch(8) | ch(16)
}

fn paint(s: &State, dc: &Dc) {
    let (w, h) = s.size;
    dc.fill(0, 0, w, h, BACKGROUND);
    // The title and the search box.
    dc.text(16, 14, 200, "Task Manager", s.bold, TEXT, false);
    let r = SEARCH;
    dc.fill(r.left, r.top, r.right - r.left, r.bottom - r.top, rgb(0xff, 0xff, 0xff));
    dc.frame(r.left, r.top, r.right - r.left, r.bottom - r.top, rgb(0xd0, 0xd0, 0xd0));
    dc.fill(
        r.left + 1,
        r.bottom - 2,
        r.right - r.left - 2,
        1,
        if s.search.is_empty() { LINE } else { ACCENT },
    );
    if s.search.is_empty() {
        dc.text(
            r.left + 12,
            r.top + 8,
            356,
            "Type a name or PID to search",
            s.font,
            TEXT_DIM,
            false,
        );
    } else {
        let mut t = s.search.clone();
        t.push('|');
        dc.text(r.left + 12, r.top + 8, 356, &t, s.font, TEXT, false);
    }
    // The navigation.
    for (i, (view, name)) in VIEWS.iter().enumerate() {
        let y = NAV_Y + NAV_H * i as i32;
        if *view == s.view {
            dc.fill(6, y, NAV_W - 12, NAV_H - 4, NAV_SELECTED);
            dc.fill(6, y + 10, 3, NAV_H - 24, ACCENT);
        }
        dc.text(24, y + 11, NAV_W - 32, name, s.font, TEXT, false);
    }
    // The page.
    dc.fill(NAV_W, TOP_H, w - NAV_W, h - TOP_H, CONTENT);
    dc.fill(NAV_W, TOP_H, 1, h - TOP_H, LINE);
    dc.fill(NAV_W, TOP_H, w - NAV_W, 1, LINE);
    let title = VIEWS.iter().find(|(v, _)| *v == s.view).map_or("", |(_, n)| n);
    dc.text(NAV_W + 20, PAGE_Y + 4, 300, title, s.title_font, TEXT, false);
    paint_copy_button(s, dc);
    match s.view {
        View::Processes => paint_processes(s, dc),
        View::Details => paint_details(s, dc),
        View::Performance => paint_performance(s, dc),
        View::Statistics => paint_statistics(s, dc),
    }
}

/// The Copy button, left of End task in every view: it says what it did
/// for `COPIED_MS` after a copy, so a refusal by the clipboard is seen
/// and not silently taken for a copy.
fn paint_copy_button(s: &State, dc: &Dc) {
    let (w, _) = s.size;
    let x = copy_button_x(w);
    // SAFETY: a plain call.
    let now = unsafe { GetTickCount() };
    let said = now.wrapping_sub(s.copied_at) < COPIED_MS && s.copied_at != 0;
    let label = match (said, s.copied_ok) {
        (true, true) => "Copied",
        (true, false) => "No clipboard",
        _ => "Copy",
    };
    let face = if said && !s.copied_ok { HUNG } else { LINE };
    let color = if said && !s.copied_ok { rgb(0xff, 0xff, 0xff) } else { TEXT };
    dc.fill(x, PAGE_Y, BUTTON_W, 32, face);
    dc.text(x + 20, PAGE_Y + 8, BUTTON_W - 24, label, s.font, color, false);
}

/// Where the Copy button starts in a client area `w` wide (End task is
/// right of it, where it has always been).
fn copy_button_x(w: i32) -> i32 {
    w - 2 * BUTTON_W - 28
}

/// The End task button (enabled with a selection that can end).
fn paint_button(s: &State, dc: &Dc) {
    let (w, _) = s.size;
    let x = w - BUTTON_W - 20;
    let enabled = s.selected_row().is_some_and(|r| taskmgr::end_of(&r, &s.procs) != End::Nothing);
    let (face, color) = if enabled { (ACCENT, rgb(0xff, 0xff, 0xff)) } else { (LINE, TEXT_DIM) };
    dc.fill(x, PAGE_Y, BUTTON_W, 32, face);
    dc.text(x + 28, PAGE_Y + 8, BUTTON_W - 28, "End task", s.font, color, false);
}

fn paint_header(s: &State, dc: &Dc, columns: &[(Column, i32)], sort: Sort, x0: i32) {
    let (w, _) = s.size;
    dc.fill(NAV_W + 1, COLS_Y, w - NAV_W - 1, COLS_H, CONTENT);
    dc.fill(NAV_W + 1, COLS_Y + COLS_H - 1, w - NAV_W - 1, 1, LINE);
    let mut x = x0;
    for &(column, width) in columns {
        if x >= w {
            break;
        }
        let mut t = String::from(column.title());
        if column == Column::Cpu && s.view == View::Processes && !s.cpu_total.is_empty() {
            let _ = write!(t, " {}%", s.cpu_total.last() / 10);
        }
        if sort.column == column {
            t.push_str(if sort.descending { " v" } else { " ^" });
        }
        let right = is_number(column);
        dc.text(x + 6, COLS_Y + 6, width - 12, &t, s.font, TEXT_DIM, right);
        dc.fill(x + width - 1, COLS_Y + 4, 1, COLS_H - 8, LINE);
        x += width;
    }
}

fn is_number(c: Column) -> bool {
    matches!(
        c,
        Column::Pid
            | Column::Cpu
            | Column::Memory
            | Column::CpuTime
            | Column::Commit
            | Column::Threads
            | Column::Handles
    )
}

/// One process's cells from `x0` on row `y` over `back` (the row's
/// own background, which its sparklines are drawn over), the Memory
/// column's sparklines scaled to `memory_scale` (the largest row
/// listed).
#[allow(clippy::too_many_arguments)]
fn paint_cells(
    s: &State,
    dc: &Dc,
    i: usize,
    columns: &[(Column, i32)],
    x0: i32,
    y: i32,
    processes_view: bool,
    memory_scale: u32,
    back: u32,
) {
    let (w, _) = s.size;
    let p = &s.procs[i];
    let share = s.shares.get(i).copied().unwrap_or(0);
    let mut x = x0;
    for &(column, width) in columns {
        if x >= w {
            break;
        }
        let width = width.min(w - x);
        // CPU and memory cells tinted by their weight, as Windows does.
        let mut cell = back;
        if column == Column::Cpu && share > 0 {
            cell = mix(rgb(0xff, 0xf4, 0xc4), rgb(0xff, 0xd3, 0x4f), share * 4);
            dc.fill(x, y, width, ROW_H, cell);
        }
        // The process's last minute behind its number (ROADMAP TM):
        // the CPU against all the processors and the memory against the
        // largest row listed, so the rows are comparable with each
        // other. A row with no samples yet draws nothing, where an idle
        // one is a flat line on the cell's floor.
        let line = match column {
            Column::Cpu => s.trails.cpu(p).map(|h| (h, 1000, CPU_COLOR)),
            Column::Memory => s.trails.memory(p).map(|h| (h, memory_scale, MEMORY_COLOR)),
            _ => None,
        };
        if let Some((history, scale, color)) = line {
            let (cw, ch) = (width - 4, ROW_H - 6);
            spark(dc, x + 2, y + 3, cw, ch, history, scale, color, cell, CELL_SHADE, history.len());
        }
        let mut text = taskmgr::cell(p, share, column, processes_view);
        let mut color = TEXT;
        if column == Column::Status && p.not_responding() {
            color = HUNG;
        }
        if column == Column::Name {
            // A tile with the first letter: blue for Windows, orange for Linux.
            let tile = if p.is_linux() { LINUX_TILE } else { WINDOWS_TILE };
            let indent = if processes_view { 22 } else { 6 };
            dc.fill(x + indent, y + 4, 16, 16, tile);
            let letter: String =
                text.chars().next().map(|c| c.to_ascii_uppercase()).into_iter().collect();
            dc.text(x + indent + 4, y + 4, 12, &letter, s.bold, rgb(0xff, 0xff, 0xff), false);
            let off = indent + 24;
            dc.text(x + off, y + 4, width - off - 6, &text, s.font, color, false);
        } else {
            if text.is_empty() {
                text.push(' ');
            }
            dc.text(x + 6, y + 4, width - 12, &text, s.font, color, is_number(column));
        }
        x += width;
    }
}

fn paint_processes(s: &State, dc: &Dc) {
    let (w, h) = s.size;
    paint_button(s, dc);
    let x0 = NAV_W + 8;
    paint_header(s, dc, PROCESS_COLUMNS, s.sort, x0);
    let rows = s.rows();
    let visible = ((h - ROWS_Y) / ROW_H).max(0) as usize;
    let selected = s.selected_row();
    let memory_scale = s.trails.memory_scale(
        rows.iter().filter_map(|r| match r {
            Row::Process(i) => s.procs.get(*i),
            Row::Heading(..) => None,
        }),
        MEMORY_FLOOR,
    );
    for (k, row) in rows.iter().skip(s.scroll).take(visible).enumerate() {
        let y = ROWS_Y + ROW_H * k as i32;
        let is_selected = selected.as_ref() == Some(row);
        match row {
            Row::Heading(g, n) => {
                dc.fill(
                    NAV_W + 1,
                    y,
                    w - NAV_W - 1,
                    ROW_H,
                    if is_selected { SELECTED } else { HEADING },
                );
                let mut t = g.heading();
                let _ = write!(t, " ({n})");
                dc.text(
                    x0 + 6,
                    y + 4,
                    420,
                    &t,
                    s.bold,
                    if matches!(g, Group::Linux(_)) { LINUX_TILE } else { ACCENT },
                    false,
                );
            }
            Row::Process(i) => {
                if is_selected {
                    dc.fill(NAV_W + 1, y, w - NAV_W - 1, ROW_H, SELECTED);
                }
                let back = if is_selected { SELECTED } else { CONTENT };
                paint_cells(s, dc, *i, PROCESS_COLUMNS, x0, y, true, memory_scale, back);
            }
        }
    }
    if rows.is_empty() {
        dc.text(x0 + 6, ROWS_Y + 8, 400, "No results", s.font, TEXT_DIM, false);
    }
}

fn paint_details(s: &State, dc: &Dc) {
    let (w, h) = s.size;
    paint_button(s, dc);
    let x0 = NAV_W + 8;
    paint_header(s, dc, DETAIL_COLUMNS, s.detail_sort, x0);
    let list = s.details();
    let visible = ((h - ROWS_Y) / ROW_H).max(0) as usize;
    let memory_scale =
        s.trails.memory_scale(list.iter().filter_map(|&i| s.procs.get(i)), MEMORY_FLOOR);
    for (k, &i) in list.iter().skip(s.scroll).take(visible).enumerate() {
        let y = ROWS_Y + ROW_H * k as i32;
        let selected = s.selection == Selection::Process(s.procs[i].pid);
        if selected {
            dc.fill(NAV_W + 1, y, w - NAV_W - 1, ROW_H, SELECTED);
        }
        let back = if selected { SELECTED } else { CONTENT };
        paint_cells(s, dc, i, DETAIL_COLUMNS, x0, y, false, memory_scale, back);
    }
}

/// `history` as a line in the box (x, y, w, h) over `back`, what is
/// behind it there: the area under the line in `color` mixed `shade`
/// per mille towards white, the line itself in `color`, a pixel thick
/// and joined from column to column (where it climbs it covers every
/// row it passes, so there are no gaps). `over` is how many samples the
/// box is wide (`taskmgr::line`).
///
/// A graph's area is the shade Windows' are; a row's cell is lighter,
/// since the cell's number is read over it.
///
/// The line is drawn in `taskmgr::SUB`ths of a pixel and a row it
/// covers in part is blended with what is behind it
/// (`taskmgr::stroke`): a minute in 94 pixels moves by a fraction of a
/// pixel a sample, and whole pixels would draw that as a staircase.
#[allow(clippy::too_many_arguments)]
fn spark(
    dc: &Dc,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    history: &History,
    scale: u32,
    color: u32,
    back: u32,
    shade: u32,
    over: usize,
) {
    // A sample's height is a pixel's centre, so the whole pixel is the
    // line where the samples around it are level: `line` over the
    // centres (a pixel fewer) and half a pixel down.
    let half = taskmgr::SUB / 2;
    let points = taskmgr::line(history, scale, w, (h - 1) * taskmgr::SUB + 1, over);
    let (Some(&(first, _)), Some(&(last, _))) = (points.first(), points.last()) else {
        return;
    };
    let light = mix(color, rgb(0xff, 0xff, 0xff), shade);
    // The line's height where each column meets the next, from the
    // samples it joins; a column is what `stroke` makes of its two.
    let mut edge: Vec<i32> = Vec::new();
    edge.resize(w as usize + 1, points[0].1);
    for pair in points.windows(2) {
        let ((ax, ay), (bx, by)) = (pair[0], pair[1]);
        for px in ax..=bx {
            edge[px as usize] = ay + (by - ay) * (px - ax) / (bx - ax).max(1);
        }
    }
    // A row the line covers in part keeps the rest of what is in it:
    // the area under the line below, what was behind it above.
    let blend = |covers: u32, under: u32| {
        // What is left of the row is the area under the line and what
        // was behind it, in the proportion the two have there; a row
        // the line covers whole has none of either.
        let rest = 1000 - covers.min(1000);
        let base = match (under * 1000).checked_div(rest) {
            Some(share) => mix(back, light, share),
            None => light,
        };
        mix(base, color, covers)
    };
    for px in first..=last {
        let a = edge[px as usize] + half;
        let b = if px < last { edge[px as usize + 1] + half } else { a };
        let s = taskmgr::stroke(a, b, h);
        if s.top == s.bottom {
            dc.fill(x + px, y + s.top, 1, 1, blend(s.covers_top, s.under));
        } else {
            dc.fill(x + px, y + s.top, 1, 1, mix(back, color, s.covers_top));
            if s.bottom > s.top + 1 {
                dc.fill(x + px, y + s.top + 1, 1, s.bottom - s.top - 1, color);
            }
            dc.fill(x + px, y + s.bottom, 1, 1, blend(s.covers_bottom, s.under));
        }
        if s.bottom + 1 < h {
            dc.fill(x + px, y + s.bottom + 1, 1, h - s.bottom - 1, light);
        }
    }
}

/// A graph of `history` (per mille of `scale`) in (x, y, w, h): the
/// minute its ring holds, under gridlines, filling from the right.
#[allow(clippy::too_many_arguments)]
fn graph(
    dc: &Dc,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    history: Option<&History>,
    scale: u32,
    color: u32,
) {
    dc.fill(x, y, w, h, rgb(0xff, 0xff, 0xff));
    for k in 1..4 {
        dc.fill(x, y + h * k / 4, w, 1, rgb(0xf0, 0xf0, 0xf0));
    }
    for k in 1..6 {
        dc.fill(x + w * k / 6, y, 1, h, rgb(0xf0, 0xf0, 0xf0));
    }
    dc.frame(x, y, w, h, color);
    if let Some(history) = history {
        let white = rgb(0xff, 0xff, 0xff);
        spark(
            dc,
            x + 1,
            y + 1,
            w - 2,
            h - 2,
            history,
            scale,
            color,
            white,
            GRAPH_SHADE,
            history.cap(),
        );
    }
}

/// Performance's list of metrics on the left (`SIDE_W` wide from `x`,
/// a row every `SIDE_ROW_H` from `top`): each processor, memory, disk,
/// network and the process, thread and handle counts, each with its
/// value and the last minute beside it as a sparkline, as Windows'
/// Performance sidebar. CPU and memory are scaled to 100 %, the
/// throughputs and the counts to their own peak, which is written under
/// the value.
fn paint_side(s: &State, dc: &Dc, x: i32, top: i32, h: i32, perf: &Perf) {
    type Metric<'a> = (String, String, Option<String>, &'a History, u32, u32);
    let mut rows: Vec<Metric> = Vec::new();
    rows.push((
        String::from("CPU"),
        taskmgr::percent(s.cpu_total.last()),
        None,
        &s.cpu_total,
        1000,
        CPU_COLOR,
    ));
    for (i, history) in s.cpus.iter().enumerate() {
        let mut name = String::from("CPU ");
        let _ = write!(name, "{i}");
        rows.push((name, taskmgr::percent(history.last()), None, history, 1000, CPU_COLOR));
    }
    let mut in_use = taskmgr::percent(s.memory.last());
    let _ = write!(in_use, " ({})", taskmgr::memory(perf.memory_used));
    rows.push((String::from("Memory"), in_use, None, &s.memory, 1000, MEMORY_COLOR));
    for (name, history, color, present, missing) in [
        ("Disk", &s.disk, DISK_COLOR, perf.has_disk, "No disk"),
        ("Network", &s.network, NETWORK_COLOR, perf.has_network, "No network adapter"),
    ] {
        let mut peak = String::from("peak ");
        peak.push_str(&taskmgr::speed(u64::from(history.max())));
        let value =
            if present { taskmgr::speed(u64::from(history.last())) } else { String::from(missing) };
        rows.push((
            String::from(name),
            value,
            present.then_some(peak),
            history,
            history.max().max(1),
            color,
        ));
    }
    for (name, history) in
        [("Processes", &s.processes), ("Threads", &s.threads), ("Handles", &s.handles)]
    {
        let mut value = String::new();
        let _ = write!(value, "{}", history.last());
        let mut peak = String::from("peak ");
        let _ = write!(peak, "{}", history.max());
        rows.push((String::from(name), value, Some(peak), history, history.max().max(1), ACCENT));
    }
    let rh = SIDE_ROW_H.min((h - top - 8) / rows.len().max(1) as i32);
    for (k, (name, value, peak, history, scale, color)) in rows.iter().enumerate() {
        let ry = top + rh * k as i32;
        let bh = rh - 18;
        if bh < 8 {
            break;
        }
        dc.text(x, ry, 96, name, s.bold, TEXT, false);
        dc.text(x, ry + 17, 96, value, s.font, TEXT_DIM, false);
        if let Some(peak) = peak {
            dc.text(x, ry + 32, 96, peak, s.font, TEXT_DIM, false);
        }
        let (bx, bw) = (x + 100, SIDE_W - 100);
        dc.fill(bx, ry, bw, bh, rgb(0xff, 0xff, 0xff));
        dc.frame(bx, ry, bw, bh, mix(*color, rgb(0xff, 0xff, 0xff), 700));
        spark(
            dc,
            bx + 1,
            ry + 1,
            bw - 2,
            bh - 2,
            history,
            *scale,
            *color,
            rgb(0xff, 0xff, 0xff),
            GRAPH_SHADE,
            history.cap(),
        );
    }
}

fn paint_performance(s: &State, dc: &Dc) {
    let (w, h) = s.size;
    let sx = NAV_W + 20;
    let x0 = sx + SIDE_W + 12;
    let width = w - x0 - 20;
    let Some(perf) = &s.perf else { return };
    paint_side(s, dc, sx, COLS_Y + 44, h, perf);
    // CPU: the whole width, a graph per processor.
    let mut t = String::from("CPU");
    let _ = write!(t, "   {}%   {} processors", s.cpu_total.last() / 10, perf.cpus.len());
    dc.text(x0, COLS_Y, width, &t, s.bold, TEXT, false);
    let mut t = String::new();
    let _ = write!(
        t,
        "Processes {}   Threads {}   Handles {}",
        perf.processes, perf.threads, perf.handles
    );
    dc.text(x0, COLS_Y + 20, width, &t, s.font, TEXT_DIM, false);
    let n = perf.cpus.len().max(1) as i32;
    let per_row = n.min(4);
    let rows = (n + per_row - 1) / per_row;
    let top = COLS_Y + 44;
    let cpu_h = (h - top) / 2 - 24;
    let gw = (width - 8 * (per_row - 1)) / per_row;
    let gh = (cpu_h - 8 * (rows - 1)) / rows;
    for i in 0..n {
        let (col, row) = (i % per_row, i / per_row);
        let gx = x0 + col * (gw + 8);
        let gy = top + row * (gh + 8);
        graph(dc, gx, gy, gw, gh, s.cpus.get(i as usize), 1000, CPU_COLOR);
        let mut t = String::from("CPU ");
        let _ = write!(t, "{}  {}%", i, s.cpus.get(i as usize).map_or(0, |h| h.last()) / 10);
        dc.text(gx + 6, gy + 4, gw - 12, &t, s.font, TEXT_DIM, false);
    }
    // Memory, disk, network side by side below.
    let by = top + cpu_h + 16;
    let bw = (width - 16) / 3;
    let bh = h - by - 52;
    let panels: [(&str, u32, &History, u32, String, bool); 3] = [
        (
            "Memory",
            MEMORY_COLOR,
            &s.memory,
            1000,
            {
                let mut t = taskmgr::memory(perf.memory_used);
                t.push_str(" of ");
                t.push_str(&taskmgr::memory(perf.memory_total));
                t.push_str(" in use");
                t
            },
            true,
        ),
        (
            "Disk",
            DISK_COLOR,
            &s.disk,
            s.disk.max().max(1 << 20),
            taskmgr::speed(u64::from(s.disk.last())),
            perf.has_disk,
        ),
        (
            "Network",
            NETWORK_COLOR,
            &s.network,
            s.network.max().max(64 << 10),
            taskmgr::speed(u64::from(s.network.last())),
            perf.has_network,
        ),
    ];
    for (k, (name, color, history, scale, value, present)) in panels.iter().enumerate() {
        let px = x0 + k as i32 * (bw + 8);
        dc.text(px, by, bw, name, s.bold, TEXT, false);
        let shown = if *present {
            value.clone()
        } else if k == 1 {
            String::from("No disk")
        } else {
            String::from("No network adapter")
        };
        dc.text(px, by + 20, bw, &shown, s.font, TEXT_DIM, false);
        graph(dc, px, by + 44, bw, bh, Some(*history), *scale, *color);
    }
}

/// The Statistics view (ROADMAP TM step 3): the window's buttons, the
/// busiest threads with their percentiles, and under them the window's
/// blocked time split by what was waited on.
fn paint_statistics(s: &State, dc: &Dc) {
    let (w, h) = s.size;
    let x0 = NAV_W + 8;
    // The window: three buttons, the chosen one in the accent colour,
    // and the span the numbers really cover beside them (a window takes
    // its length to fill: `taskmgr::Stats`).
    for (i, window) in taskmgr::WINDOWS.iter().enumerate() {
        let x = WINDOW_X + (WINDOW_W + 4) * i as i32;
        let chosen = *window == s.window;
        dc.fill(x, PAGE_Y + 4, WINDOW_W, 24, if chosen { ACCENT } else { LINE });
        let color = if chosen { rgb(0xff, 0xff, 0xff) } else { TEXT };
        dc.text(x + 12, PAGE_Y + 8, WINDOW_W - 14, window.label(), s.font, color, false);
    }
    let span = s.stats.span_ns(s.window);
    let mut over = String::from("over ");
    over.push_str(&taskmgr::span(span));
    dc.text(WINDOW_X + 3 * (WINDOW_W + 4) + 8, PAGE_Y + 8, 90, &over, s.font, TEXT_DIM, false);
    paint_stat_header(s, dc, x0);
    let rows = s.stat_rows();
    let bottom = h - WAITS_H;
    let visible = ((bottom - ROWS_Y) / ROW_H).max(0) as usize;
    for (k, row) in rows.iter().skip(s.scroll).take(visible).enumerate() {
        let y = ROWS_Y + ROW_H * k as i32;
        let selected = s.selection == Selection::Thread(row.sched_id);
        if selected {
            dc.fill(NAV_W + 1, y, w - NAV_W - 1, ROW_H, SELECTED);
        }
        let mut x = x0;
        for &(column, width) in STAT_COLUMNS {
            if x >= w {
                break;
            }
            let width = width.min(w - x);
            // The CPU cell tinted by its weight, as the other views'.
            if column == StatColumn::Cpu && row.cpu > 0 {
                let cell = mix(rgb(0xff, 0xf4, 0xc4), rgb(0xff, 0xd3, 0x4f), row.cpu * 4);
                dc.fill(x, y, width, ROW_H, cell);
            }
            let mut text = taskmgr::stat_cell(row, column);
            if text.is_empty() {
                text.push(' ');
            }
            // A thread that is waiting has its wait class and its site
            // in the wait colour, so a stuck list is read at a glance.
            let color = match column {
                StatColumn::Wait | StatColumn::Site | StatColumn::Waiting
                    if row.waiting_ns != 0 =>
                {
                    NETWORK_COLOR
                }
                _ => TEXT,
            };
            dc.text(x + 6, y + 4, width - 12, &text, s.font, color, column.is_number());
            x += width;
        }
    }
    if rows.is_empty() {
        dc.text(x0 + 6, ROWS_Y + 8, 400, "No results", s.font, TEXT_DIM, false);
    }
    paint_waits(s, dc, x0, bottom, &rows);
}

fn paint_stat_header(s: &State, dc: &Dc, x0: i32) {
    let (w, _) = s.size;
    dc.fill(NAV_W + 1, COLS_Y, w - NAV_W - 1, COLS_H, CONTENT);
    dc.fill(NAV_W + 1, COLS_Y + COLS_H - 1, w - NAV_W - 1, 1, LINE);
    let mut x = x0;
    for &(column, width) in STAT_COLUMNS {
        if x >= w {
            break;
        }
        let mut t = String::from(column.title());
        if s.stat_sort.column == column {
            t.push_str(if s.stat_sort.descending { " v" } else { " ^" });
        }
        dc.text(x + 6, COLS_Y + 6, width - 12, &t, s.font, TEXT_DIM, column.is_number());
        dc.fill(x + width - 1, COLS_Y + 4, 1, COLS_H - 8, LINE);
        x += width;
    }
}

/// Under the list: the window's blocked time by wait class, each with a
/// bar of its share and how many of the threads shown are waiting in it
/// now. This is the half that makes a hang legible -- a program that
/// stops with its time in Pipe and three threads waiting there is a
/// different fault from one whose time is in Lock.
fn paint_waits(s: &State, dc: &Dc, x0: i32, top: i32, rows: &[StatRow]) {
    let (w, _) = s.size;
    dc.fill(NAV_W + 1, top, w - NAV_W - 1, 1, LINE);
    let waits = s.stats.waits(s.window, rows);
    let mut title = String::from("Where they wait");
    let _ = write!(title, " (over {})", taskmgr::span(s.stats.span_ns(s.window)));
    dc.text(x0 + 6, top + 6, 360, &title, s.bold, TEXT, false);
    if waits.is_empty() {
        dc.text(x0 + 6, top + 26, 400, "Nothing waited", s.font, TEXT_DIM, false);
        return;
    }
    for (k, row) in waits.iter().take(5).enumerate() {
        let y = top + 26 + WAITS_ROW_H * k as i32;
        dc.text(x0 + 6, y, 70, taskmgr::wait_name(row.class), s.font, TEXT, false);
        dc.text(x0 + 76, y, 70, &taskmgr::span(row.ns), s.font, TEXT, true);
        let bar = (WAITS_BAR_W * row.share as i32 / 1000).max(if row.ns > 0 { 1 } else { 0 });
        dc.fill(x0 + 156, y + 4, WAITS_BAR_W, 10, mix(CONTENT, LINE, 600));
        dc.fill(x0 + 156, y + 4, bar, 10, NETWORK_COLOR);
        dc.text(
            x0 + 156 + WAITS_BAR_W + 8,
            y,
            50,
            &taskmgr::percent(row.share),
            s.font,
            TEXT,
            true,
        );
        let mut now = String::new();
        let _ = write!(now, "{} waiting now", row.waiting);
        dc.text(x0 + 156 + WAITS_BAR_W + 66, y, 140, &now, s.font, TEXT_DIM, false);
    }
}

// ---- Input ------------------------------------------------------------------

/// A click at (x, y).
fn click(s: &mut State, x: i32, y: i32) {
    let (w, _) = s.size;
    for (i, (view, _)) in VIEWS.iter().enumerate() {
        let top = NAV_Y + NAV_H * i as i32;
        if x < NAV_W && y >= top && y < top + NAV_H {
            s.view = *view;
            s.scroll = 0;
            return;
        }
    }
    let bx = copy_button_x(w);
    if (bx..bx + BUTTON_W).contains(&x) && (PAGE_Y..PAGE_Y + 32).contains(&y) {
        s.copy();
        return;
    }
    if s.view == View::Statistics {
        for (i, window) in taskmgr::WINDOWS.iter().enumerate() {
            let wx = WINDOW_X + (WINDOW_W + 4) * i as i32;
            if (wx..wx + WINDOW_W).contains(&x) && (PAGE_Y + 4..PAGE_Y + 28).contains(&y) {
                s.window = *window;
                return;
            }
        }
        if (COLS_Y..COLS_Y + COLS_H).contains(&y) {
            let mut cx = NAV_W + 8;
            for &(column, width) in STAT_COLUMNS {
                if x >= cx && x < cx + width {
                    s.stat_sort = s.stat_sort.clicked(column);
                    return;
                }
                cx += width;
            }
            return;
        }
        let (_, h) = s.size;
        if y >= ROWS_Y && y < h - WAITS_H && x > NAV_W {
            let k = ((y - ROWS_Y) / ROW_H) as usize + s.scroll;
            s.selection = match s.stat_rows().get(k) {
                Some(row) => Selection::Thread(row.sched_id),
                None => Selection::None,
            };
        }
        return;
    }
    if s.view == View::Performance {
        return;
    }
    let bx = w - BUTTON_W - 20;
    if (bx..bx + BUTTON_W).contains(&x) && (PAGE_Y..PAGE_Y + 32).contains(&y) {
        s.end_task();
        return;
    }
    let (columns, processes_view) =
        if s.view == View::Processes { (PROCESS_COLUMNS, true) } else { (DETAIL_COLUMNS, false) };
    if (COLS_Y..COLS_Y + COLS_H).contains(&y) {
        let mut cx = NAV_W + 8;
        for &(column, width) in columns {
            if x >= cx && x < cx + width {
                if processes_view {
                    s.sort = s.sort.clicked(column);
                } else {
                    s.detail_sort = s.detail_sort.clicked(column);
                }
                return;
            }
            cx += width;
        }
        return;
    }
    if y >= ROWS_Y && x > NAV_W {
        let k = ((y - ROWS_Y) / ROW_H) as usize + s.scroll;
        s.selection = if processes_view {
            match s.rows().get(k) {
                Some(Row::Heading(g, _)) => Selection::Group(g.clone()),
                Some(Row::Process(i)) => Selection::Process(s.procs[*i].pid),
                None => Selection::None,
            }
        } else {
            s.details().get(k).map_or(Selection::None, |&i| Selection::Process(s.procs[i].pid))
        };
    }
}

fn row_count(s: &State) -> usize {
    match s.view {
        View::Processes => s.rows().len(),
        View::Details => s.details().len(),
        View::Statistics => s.stat_rows().len(),
        View::Performance => 0,
    }
}

extern "system" fn window_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_CREATE => {
            // SAFETY: a plain call.
            unsafe { SetTimer(hwnd, 1, 1000, core::ptr::null()) };
            0
        }
        WM_SIZE => {
            let s = state();
            s.size = ((lparam & 0xffff) as i32, ((lparam >> 16) & 0xffff) as i32);
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let s = state();
            let mut r = Rect::default();
            // SAFETY: our window.
            unsafe { GetClientRect(hwnd, &mut r) };
            s.size = (r.right, r.bottom);
            // SAFETY: a paint structure for our window.
            let mut ps: PaintStruct = unsafe { core::mem::zeroed() };
            // SAFETY: our window.
            let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
            // SAFETY: our DC.
            unsafe { SetBkMode(hdc, TRANSPARENT) };
            paint(s, &Dc(hdc));
            // SAFETY: the paint structure BeginPaint filled.
            unsafe { EndPaint(hwnd, &ps) };
            0
        }
        WM_TIMER => {
            state().refresh();
            redraw(hwnd);
            0
        }
        WM_LBUTTONDOWN => {
            let (x, y) = ((lparam & 0xffff) as i16 as i32, ((lparam >> 16) & 0xffff) as i16 as i32);
            click(state(), x, y);
            redraw(hwnd);
            0
        }
        WM_MOUSEWHEEL => {
            let s = state();
            let delta = ((wparam >> 16) & 0xffff) as i16;
            let max = row_count(s).saturating_sub(1);
            s.scroll = if delta > 0 { s.scroll.saturating_sub(3) } else { (s.scroll + 3).min(max) };
            redraw(hwnd);
            0
        }
        WM_KEYDOWN => {
            let s = state();
            match wparam {
                // SAFETY: a plain call.
                VK_C if unsafe { GetKeyState(VK_CONTROL) } < 0 => s.copy(),
                VK_DELETE => s.end_task(),
                VK_UP => s.scroll = s.scroll.saturating_sub(1),
                VK_DOWN => s.scroll = (s.scroll + 1).min(row_count(s).saturating_sub(1)),
                _ => return 0,
            }
            redraw(hwnd);
            0
        }
        WM_CHAR => {
            let s = state();
            match wparam {
                0x08 => {
                    s.search.pop();
                }
                0x1b => s.search.clear(),
                0x20..=0x7e if s.search.len() < 40 => s.search.push(wparam as u8 as char),
                _ => return 0,
            }
            s.scroll = 0;
            redraw(hwnd);
            0
        }
        WM_DESTROY => {
            // SAFETY: a plain call.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: the default procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn redraw(hwnd: Hwnd) {
    // SAFETY: our window.
    unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
}

fn font(height: i32, weight: i32) -> Handle {
    let face = wide("Segoe UI");
    // SAFETY: a valid face name.
    unsafe { CreateFontW(height, 0, 0, 0, weight, 0, 0, 0, 0, 0, 0, 0, 0, face.as_ptr()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let class = wide("TaskManagerWindow");
    let title = wide("Task Manager");
    // One instance: a second start brings the first forward.
    // SAFETY: valid strings; plain calls.
    unsafe {
        let other = FindWindowW(class.as_ptr(), core::ptr::null());
        if !other.is_null() {
            ShowWindow(other, 9);
            SetForegroundWindow(other);
            ExitProcess(0);
        }
    }
    let sort = Sort { column: Column::Name, descending: false };
    // SAFETY: the window does not exist yet: nothing else touches STATE.
    unsafe {
        *STATE.0.get() = Some(State {
            hwnd: core::ptr::null_mut(),
            size: (0, 0),
            view: View::Processes,
            procs: Vec::new(),
            shares: Vec::new(),
            sampler: Shares::default(),
            sort,
            detail_sort: sort,
            search: String::new(),
            selection: Selection::None,
            scroll: 0,
            perf: None,
            cpu_total: History::new(HISTORY),
            cpus: Vec::new(),
            memory: History::new(HISTORY),
            disk: History::new(HISTORY),
            network: History::new(HISTORY),
            processes: History::new(HISTORY),
            threads: History::new(HISTORY),
            handles: History::new(HISTORY),
            trails: Trails::new(HISTORY),
            pending: Vec::new(),
            stats: Stats::default(),
            stat_cpus: 1,
            window: Window::Second,
            stat_sort: StatSort::default(),
            build: String::new(),
            copied_at: 0,
            copied_ok: false,
            font: font(-13, 400),
            bold: font(-13, 600),
            title_font: font(-20, 600),
        });
    }
    let s = state();
    s.refresh();
    for column in ["Disk", "Network", "GPU", "Power usage"] {
        record_missing(column);
    }
    let wc = WndClassW {
        style: 0,
        proc_: window_proc,
        class_extra: 0,
        window_extra: 0,
        instance: core::ptr::null_mut(),
        icon: core::ptr::null_mut(),
        // SAFETY: the stock arrow (IDC_ARROW).
        cursor: unsafe { LoadCursorW(core::ptr::null_mut(), 32512 as *const u16) },
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: class.as_ptr(),
    };
    let null = core::ptr::null_mut();
    // SAFETY: a valid class and strings; the message loop.
    unsafe {
        RegisterClassW(&wc);
        // WS_OVERLAPPEDWINDOW at a fixed place (the screen checks click in it).
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0x00cf_0000,
            120,
            40,
            1040,
            700,
            null,
            null,
            null,
            null,
        );
        if hwnd.is_null() {
            ExitProcess(2);
        }
        state().hwnd = hwnd;
        ShowWindow(hwnd, 5);
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    // SAFETY: ends the process.
    unsafe { ExitProcess(0) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process (no console to say it on: the kernel logs
    // the exit status).
    unsafe { ExitProcess(0xdead) }
}
