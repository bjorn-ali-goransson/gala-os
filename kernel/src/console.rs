//! Kernel console: the COM1 serial port (the log of record, read by the
//! test harness) and, once the bootloader's framebuffer is attached, the
//! same text on screen.
//!
//! By default the screen shows a splash instead of the text: the Masmak
//! fortress over the wordmark قلعة on a dark background, with a progress
//! bar the log's lines advance (the boot option `bootlog` shows the text;
//! a panic switches to it). Without a desktop to come (`profile=server`)
//! it shows the text below the fort of [`banner`], which stays.
//!
//! The screen console wraps around instead of scrolling (scrolling copies
//! the whole framebuffer for every line, which is slow under emulation):
//! the line being written is cleared first, and the next one is marked.

use core::fmt::{self, Write};

use noto_sans_mono_bitmap::{FontWeight, RasterHeight, get_raster, get_raster_width};

#[cfg(metal)]
use crate::arch::serial;
use crate::boot::Framebuffer;
use crate::sync::IrqMutex;

const FONT: FontWeight = FontWeight::Regular;
const SIZE: RasterHeight = RasterHeight::Size16;
const BACKGROUND: u32 = 0x00_10_20_40;
const TEXT: u32 = 0x00_d8_de_e9;
const WARNING: u32 = 0x00_f0_c0_50;
const ERROR: u32 = 0x00_ff_60_60;
/// Header bar: Saudi green.
const HEADER: u32 = 0x00_00_6c_35;
const HEADER_TEXT: u32 = 0x00_ff_ff_ff;
const FORT_INK: u32 = 0x00_ff_ff_ff;
const HEADER_HEIGHT: u64 = 24;
const MARGIN: u64 = 8;

/// The splash's pictures (baked by `cargo xtask bake-icons`): the
/// fortress, 160 x 160 coverage bytes; the wordmark, width and height
/// (u16 each) then coverage bytes.
static FORTRESS: &[u8] = include_bytes!("../assets/fortress-160.alpha");
static WORDMARK: &[u8] = include_bytes!("../assets/wordmark-220.alpha");
const SPLASH_TOP: u32 = 0x00_0c_16_2c;
const SPLASH_BOTTOM: u32 = 0x00_03_07_12;
const SPLASH_INK: u32 = 0x00_f2_f5_fa;
const BAR_TRACK: u32 = 0x00_26_32_4c;
const BAR_FILL: u32 = 0x00_4c_c2_ff;
const BAR_W: u64 = 240;
/// About how many log lines a boot writes before the desktop or the
/// program takes over (the bar stops short of full until then).
const BOOT_LINES: u64 = 60;

/// The splash's progress bar.
struct Splash {
    x: u64,
    y: u64,
    lines: u64,
    filled: u64,
    /// Nothing drawn: the screen keeps the picture it had (a kernel
    /// handover from a desktop, until the desktop is shown again).
    held: bool,
}

struct Screen {
    fb: Framebuffer,
    /// Some: the splash shows instead of the text.
    splash: Option<Splash>,
    // gala-um (`hosted`) has no screen: the panic path never reads it.
    #[cfg_attr(host_std, allow(dead_code))]
    title: &'static str,
    /// The y of the text's first row: below the header, and the fort if
    /// it is there.
    top: u64,
    cell_w: u64,
    cell_h: u64,
    cols: u64,
    rows: u64,
    col: u64,
    row: u64,
    /// Colour of the current line (chosen by its first characters).
    color: u32,
    line_start: [u8; 7],
    line_len: usize,
}

impl Screen {
    fn origin(&self, col: u64, row: u64) -> (u64, u64) {
        (MARGIN + col * self.cell_w, self.top + row * self.cell_h)
    }

    fn clear_row(&mut self, row: u64) {
        let (_, y) = self.origin(0, row);
        self.fb.fill_rect(0, y, self.fb.width(), self.cell_h, BACKGROUND);
    }

    /// A thin marker on the row after the cursor, where wrapped-around
    /// output continues, so old and new text can be told apart.
    fn mark_next_row(&mut self) {
        let next = (self.row + 1) % self.rows;
        self.clear_row(next);
        let (_, y) = self.origin(0, next);
        self.fb.fill_rect(0, y + self.cell_h / 2, self.fb.width(), 1, 0x00_30_50_80);
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row = (self.row + 1) % self.rows;
        self.clear_row(self.row);
        self.mark_next_row();
        self.color = TEXT;
        self.line_len = 0;
    }

    /// The splash: a dark vertical gradient, the fortress and the
    /// wordmark centred, the progress bar's track under them.
    fn draw_splash(&mut self) {
        let (w, h) = (self.fb.width(), self.fb.height());
        for y in 0..h {
            self.fb.fill_rect(
                0,
                y,
                w,
                1,
                mix(SPLASH_TOP, SPLASH_BOTTOM, (y * 255 / h.max(1)) as u32),
            );
        }
        let (ww, wh) = (
            u64::from(u16::from_le_bytes([WORDMARK[0], WORDMARK[1]])),
            u64::from(u16::from_le_bytes([WORDMARK[2], WORDMARK[3]])),
        );
        let total = 160 + 28 + wh + 48 + 4;
        let top = h.saturating_sub(total) / 2;
        self.mask((w.saturating_sub(160)) / 2, top, 160, 160, FORTRESS, h);
        let wy = top + 160 + 28;
        self.mask(w.saturating_sub(ww) / 2, wy, ww, wh, WORDMARK.get(4..).unwrap_or(&[]), h);
        let (bx, by) = (w.saturating_sub(BAR_W) / 2, wy + wh + 48);
        self.fb.fill_rect(bx, by, BAR_W, 4, BAR_TRACK);
        self.splash = Some(Splash { x: bx, y: by, lines: 0, filled: 0, held: false });
    }

    /// Draws coverage `alpha` (w x h) at (x, y) in the splash's ink over
    /// its gradient (of a screen `screen_h` high).
    fn mask(&mut self, x: u64, y: u64, w: u64, h: u64, alpha: &[u8], screen_h: u64) {
        let mut row = [0u32; 256];
        let w = w.min(256);
        for j in 0..h {
            let bg = mix(SPLASH_TOP, SPLASH_BOTTOM, ((y + j) * 255 / screen_h.max(1)) as u32);
            for (i, px) in row.iter_mut().enumerate().take(w as usize) {
                let a = alpha.get((j * w + i as u64) as usize).copied().unwrap_or(0);
                *px = mix(bg, SPLASH_INK, u32::from(a));
            }
            self.fb.write_row(x, y + j, &row[..w as usize]);
        }
    }

    /// The splash's bar after one more log line.
    fn advance(&mut self) {
        let Some(s) = self.splash.as_mut().filter(|s| !s.held) else { return };
        s.lines += 1;
        let target = (s.lines * BAR_W / BOOT_LINES).min(BAR_W * 9 / 10);
        if target > s.filled {
            self.fb.fill_rect(s.x + s.filled, s.y, target - s.filled, 4, BAR_FILL);
            s.filled = target;
        }
    }

    /// Leaves the splash for the text console (a panic).
    #[cfg_attr(host_std, allow(dead_code))]
    fn show_text(&mut self) {
        if self.splash.take().is_some() {
            self.fb.fill(BACKGROUND);
            self.header(self.title);
            self.col = 0;
            self.row = 0;
        }
    }

    fn put_char(&mut self, c: char) {
        if self.splash.is_some() {
            if c == '\n' {
                self.advance();
            }
            return;
        }
        match c {
            '\n' => return self.newline(),
            '\r' => return,
            '\t' => {
                // To the next multiple of 8 columns.
                for _ in 0..8 - self.col % 8 {
                    self.put_char(' ');
                }
                return;
            }
            _ => {}
        }
        if self.line_len < self.line_start.len() && self.col == self.line_len as u64 {
            self.line_start[self.line_len] = c as u8;
            self.line_len += 1;
            let start = &self.line_start[..self.line_len];
            let color = if start.starts_with(b"[warn") {
                WARNING
            } else if start.starts_with(b"[error") || start.starts_with(b"KERNEL") {
                ERROR
            } else {
                self.color
            };
            if color != self.color {
                // Redraw what this line already shows in its colour.
                self.color = color;
                for (i, &b) in self.line_start[..self.line_len - 1].iter().enumerate() {
                    if let Some(glyph) = get_raster(char::from(b), FONT, SIZE) {
                        let (x, y) = self.origin(i as u64, self.row);
                        self.fb.draw_glyph(x, y, glyph.raster(), color, BACKGROUND);
                    }
                }
            }
        }
        if self.col == self.cols {
            self.newline();
        }
        let glyph = get_raster(c, FONT, SIZE).or_else(|| get_raster('?', FONT, SIZE));
        if let Some(glyph) = glyph {
            let (x, y) = self.origin(self.col, self.row);
            self.fb.draw_glyph(x, y, glyph.raster(), self.color, BACKGROUND);
        }
        self.col += 1;
    }

    fn header(&mut self, text: &str) {
        self.fb.fill_rect(0, 0, self.fb.width(), HEADER_HEIGHT, HEADER);
        self.label(MARGIN, 4, text, HEADER_TEXT, HEADER);
    }

    /// One line of text at (x, y), apart from the log's.
    fn label(&mut self, x: u64, y: u64, text: &str, ink: u32, paper: u32) {
        for (c, x) in text.chars().zip((x..).step_by(self.cell_w as usize)) {
            if let Some(glyph) = get_raster(c, FONT, SIZE) {
                self.fb.draw_glyph(x, y, glyph.raster(), ink, paper);
            }
        }
    }

    /// The fort under the header, in the middle, for good: the log goes
    /// round below it. Not where it would take half of the screen's rows.
    fn fort(&mut self) {
        let (lines, width) = FORT.lines().fold((0, 0), |(n, w), l| (n + 1, w.max(l.len() as u64)));
        let taken = lines + 1;
        if self.rows < 2 * taken || self.cols < width {
            return;
        }
        let x = (self.fb.width() - width * self.cell_w) / 2;
        for (line, y) in FORT.lines().zip((self.top..).step_by(self.cell_h as usize)) {
            self.label(x, y, line, FORT_INK, BACKGROUND);
        }
        self.top += taken * self.cell_h;
        self.rows -= taken;
    }
}

impl Write for Screen {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().for_each(|c| self.put_char(c));
        Ok(())
    }
}

static SCREEN: IrqMutex<Option<Screen>> = IrqMutex::new(None);

/// Takes the framebuffer away from the console (the desktop draws on it
/// from then on; the console keeps the serial line).
#[cfg(metal)]
pub fn take_framebuffer() -> Option<Framebuffer> {
    SCREEN.lock().take().map(|s| s.fb)
}

/// The size of the framebuffer the console draws on, if it has one.
#[cfg(metal)]
pub fn framebuffer_size() -> Option<(u32, u32)> {
    SCREEN.lock().as_ref().map(|s| (s.fb.width() as u32, s.fb.height() as u32))
}

pub fn init() {
    #[cfg(metal)]
    serial::COM1.lock().init();
}

/// `a` to `b` by `t` (0-255), per channel.
fn mix(a: u32, b: u32, t: u32) -> u32 {
    let ch = |s: u32| ((((a >> s) & 0xff) * (255 - t) + ((b >> s) & 0xff) * t) / 255) << s;
    ch(16) | ch(8) | ch(0)
}

/// What the screen shows from `attach_framebuffer` on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Show {
    /// The splash, until the desktop takes the screen.
    Splash,
    /// The log, in as many rows as there are (`bootlog`).
    Log,
    /// The fort, and the log below it: no desktop comes (`profile=server`).
    Fort,
    /// Nothing: the screen keeps the previous kernel's desktop until this
    /// one shows it again (a panic still shows the text).
    Hold,
}

/// Shows the console on `fb` from now on; the log is under a header bar
/// with `title`.
pub fn attach_framebuffer(fb: Framebuffer, title: &'static str, show: Show) {
    let cell_w = get_raster_width(FONT, SIZE) as u64;
    let cell_h = SIZE.val() as u64;
    let cols = (fb.width().saturating_sub(2 * MARGIN) / cell_w).max(1);
    let rows = (fb.height().saturating_sub(HEADER_HEIGHT + 2 * MARGIN) / cell_h).max(2);
    let mut screen = Screen {
        fb,
        splash: None,
        title,
        top: HEADER_HEIGHT + MARGIN,
        cell_w,
        cell_h,
        cols,
        rows,
        col: 0,
        row: 0,
        color: TEXT,
        line_start: [0; 7],
        line_len: 0,
    };
    match show {
        Show::Splash => screen.draw_splash(),
        Show::Hold => {
            screen.splash = Some(Splash { x: 0, y: 0, lines: 0, filled: 0, held: true });
        }
        Show::Log | Show::Fort => {
            screen.fb.fill(BACKGROUND);
            screen.header(title);
            if show == Show::Fort {
                screen.fort();
            }
        }
    }
    *SCREEN.lock() = Some(screen);
}

#[doc(hidden)]
#[cfg(host_std)]
pub fn print(args: fmt::Arguments) {
    // A host platform: the log goes to the host's (gala-um: stderr).
    crate::host::console_print(args);
}

/// A host platform: user-mode output goes to the host's (gala-um: stdout;
/// web: the log's stream, under its own line discipline).
#[cfg(host_std)]
pub fn write_bytes(pid: u64, bytes: &[u8]) {
    crate::host::console_write_bytes(pid, bytes);
}

#[cfg(host_std)]
pub fn emergency_println(args: fmt::Arguments) {
    crate::host::console_emergency(args, true);
}

#[cfg(host_std)]
pub fn emergency_line(args: fmt::Arguments) {
    crate::host::console_emergency(args, false);
}

/// The serial line discipline: while a program's output line is open
/// (the last user byte written to the port was not a newline), kernel
/// lines are held here and go out when the program ends its line, so a
/// log line never lands inside a program's line (a test looking for
/// that line would miss it: msvcrt writes a line in pieces). A program
/// cannot hold the log back: after [`HOLD_NS`] the next kernel print or
/// timer tick breaks the line and releases what is held, and so does
/// the program's exit ([`end_program_line`]) and a full buffer.
/// One line state for all programs: two programs writing at once can
/// still share a line (each has its own console on Windows); a
/// program's exit ends only the line it opened ([`exit_ends_line`]).
#[cfg(metal)]
struct Held {
    bytes: [u8; HELD_BYTES],
    len: usize,
}

#[cfg(metal)]
const HELD_BYTES: usize = 4096;
/// How long an open program line holds kernel lines back.
#[cfg(metal)]
const HOLD_NS: u64 = 100_000_000;

/// When the open program line began (monotonic ns; 0: none). Written
/// only under the COM1 lock; read without it by the tick's check.
#[cfg(metal)]
static LINE_OPEN_SINCE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The process whose output opened that line (its id; set with it).
#[cfg(metal)]
static LINE_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Whether `exiting`'s exit ends the open program line: only its own
/// line. Another program's exit leaves it open (a chrome.exe exiting
/// between the two writes msvcrt made of uia_chromium_test's last line
/// broke it, and the scenario missed the line).
pub fn exit_ends_line(open: bool, owner: u64, exiting: u64) -> bool {
    open && owner == exiting
}

/// Kernel lines waiting for the program's line to end. Taken only under
/// the COM1 lock.
#[cfg(metal)]
static HELD: IrqMutex<Held> = IrqMutex::new(Held { bytes: [0; HELD_BYTES], len: 0 });

#[cfg(metal)]
impl Held {
    /// Ends the program's line (a newline if it is still open: the
    /// program did not end it) and writes the held kernel lines.
    fn release(&mut self, port: &mut serial::SerialPort) {
        use core::sync::atomic::Ordering;
        if LINE_OPEN_SINCE.swap(0, Ordering::Relaxed) != 0 {
            port.write_bytes(b"\r\n");
        }
        port.write_bytes(self.bytes.get(..self.len).unwrap_or(&[]));
        self.len = 0;
    }
}

/// Text on its way to the port, gathered: a log line is formatted in a
/// dozen pieces, and each would leave a virtual machine for its
/// hypervisor on its own.
#[cfg(metal)]
struct Gathered {
    bytes: [u8; GATHER],
    len: usize,
}

#[cfg(metal)]
const GATHER: usize = 256;

#[cfg(metal)]
impl Gathered {
    fn new() -> Gathered {
        Gathered { bytes: [0; GATHER], len: 0 }
    }

    /// Adds `s`, with a carriage return before each newline.
    fn add(&mut self, port: &mut serial::SerialPort, s: &str) {
        for &b in s.as_bytes() {
            if self.len + 2 > GATHER {
                self.write(port);
            }
            if b == b'\n' {
                self.bytes[self.len] = b'\r';
                self.len += 1;
            }
            self.bytes[self.len] = b;
            self.len += 1;
        }
    }

    /// Writes what is gathered.
    fn write(&mut self, port: &mut serial::SerialPort) {
        port.write_bytes(self.bytes.get(..self.len).unwrap_or(&[]));
        self.len = 0;
    }
}

/// A kernel print under the line discipline (`finish` ends it).
#[cfg(metal)]
struct KernelOut<'a> {
    port: &'a mut serial::SerialPort,
    held: &'a mut Held,
    text: Gathered,
}

#[cfg(metal)]
impl KernelOut<'_> {
    fn finish(mut self) {
        self.text.write(self.port);
    }
}

#[cfg(metal)]
impl fmt::Write for KernelOut<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        use core::sync::atomic::Ordering;
        if LINE_OPEN_SINCE.load(Ordering::Relaxed) != 0 {
            let start = self.held.len;
            let mut end = start;
            for &b in s.as_bytes() {
                let extra = usize::from(b == b'\n');
                if end + extra + 1 > HELD_BYTES {
                    // Full: the program's line is broken after all.
                    self.held.len = start;
                    self.held.release(self.port);
                    self.text.add(self.port, s);
                    return Ok(());
                }
                if extra == 1 {
                    self.held.bytes[end] = b'\r';
                }
                self.held.bytes[end + extra] = b;
                end += extra + 1;
            }
            self.held.len = end;
            return Ok(());
        }
        self.text.add(self.port, s);
        Ok(())
    }
}

/// True if the open program line has held kernel lines long enough.
#[cfg(metal)]
fn line_overdue() -> bool {
    use core::sync::atomic::Ordering;
    let since = LINE_OPEN_SINCE.load(Ordering::Relaxed);
    since != 0 && crate::time::raw_monotonic_ns().saturating_sub(since) > HOLD_NS
}

/// From the timer tick: releases kernel lines an open program line has
/// held past [`HOLD_NS`] (a prompt waiting for input never ends its
/// line). Skips the tick if the port is busy.
#[cfg(metal)]
pub fn release_overdue() {
    if !line_overdue() {
        return;
    }
    if let Some(mut port) = serial::COM1.try_lock()
        && let Some(mut held) = HELD.try_lock()
        && held.len != 0
    {
        held.release(&mut port);
    }
}

/// Process `pid` is gone: the line it left open ends (a newline) and held
/// kernel lines go out. Another program's open line stays.
#[cfg(metal)]
pub fn end_program_line(pid: u64) {
    use core::sync::atomic::Ordering;
    let open = LINE_OPEN_SINCE.load(Ordering::Relaxed) != 0;
    if !exit_ends_line(open, LINE_OWNER.load(Ordering::Relaxed), pid) {
        return;
    }
    let mut port = serial::COM1.lock();
    HELD.lock().release(&mut port);
}

#[cfg(host_std)]
pub fn end_program_line(pid: u64) {
    crate::host::console_end_line(pid);
}

#[cfg(host_std)]
pub fn release_overdue() {}

#[doc(hidden)]
#[cfg(metal)]
pub fn print(args: fmt::Arguments) {
    {
        let mut port = serial::COM1.lock();
        let mut held = HELD.lock();
        if line_overdue() {
            held.release(&mut port);
        }
        let mut out = KernelOut { port: &mut port, held: &mut held, text: Gathered::new() };
        let _ = out.write_fmt(args);
        out.finish();
    }
    crate::hwreport::capture_fmt(args);
    if let Some(screen) = SCREEN.lock().as_mut() {
        let _ = screen.write_fmt(args);
    }
}

/// Writes raw bytes (no newline translation): process `pid`'s output.
#[cfg(metal)]
pub fn write_bytes(pid: u64, bytes: &[u8]) {
    use core::sync::atomic::Ordering;
    {
        let mut port = serial::COM1.lock();
        port.write_bytes(bytes);
        if let Some(&last) = bytes.last() {
            if last == b'\n' {
                LINE_OPEN_SINCE.store(0, Ordering::Relaxed);
                HELD.lock().release(&mut port);
            } else if LINE_OPEN_SINCE.load(Ordering::Relaxed) == 0 || bytes.contains(&b'\n') {
                // A new line opened (0 before the clock runs: no holding).
                LINE_OPEN_SINCE.store(crate::time::raw_monotonic_ns(), Ordering::Relaxed);
                LINE_OWNER.store(pid, Ordering::Relaxed);
            }
        }
    }
    crate::hwreport::capture(bytes);
    if let Some(screen) = SCREEN.lock().as_mut() {
        for &b in bytes {
            screen.put_char(if b.is_ascii() { char::from(b) } else { '?' });
        }
    }
}

/// Prints even if the console lock is held, e.g. when a panic happened while
/// printing.
#[cfg(metal)]
pub fn emergency_println(args: fmt::Arguments) {
    emergency_write(format_args!("\n{args}\n"));
    emergency_screen(args);
}

/// `emergency_println` without the blank line before (the next lines of
/// a dump that began with one).
#[cfg(metal)]
pub fn emergency_line(args: fmt::Arguments) {
    emergency_write(format_args!("{args}\n"));
    emergency_screen(args);
}

/// Writes to the serial port under its lock when that comes free within
/// 10 ms, else without it. A watchdog report or a dump written without
/// the lock landed inside other CPUs' lines (a program's output line was
/// cut in two and a test missed it: gala_cli 2026-11-03); the lock may
/// be held by the very code this CPU interrupted, hence the limit.
#[cfg(metal)]
fn emergency_write(args: fmt::Arguments) {
    let start = crate::time::raw_monotonic_ns();
    loop {
        if let Some(mut port) = serial::COM1.try_lock_untracked() {
            // Kernel lines held for a program's line go first (a panic
            // may come before anything else releases them).
            if let Some(mut held) = HELD.try_lock_untracked() {
                held.release(&mut port);
            }
            let _ = port.write_fmt(args);
            return;
        }
        let now = crate::time::raw_monotonic_ns();
        // No clock yet (0): do not wait.
        if now == 0 || now.saturating_sub(start) > 10_000_000 {
            let _ = serial::com1_emergency().write_fmt(args);
            return;
        }
        core::hint::spin_loop();
    }
}

#[cfg(metal)]
fn emergency_screen(args: fmt::Arguments) {
    // On screen only if nobody holds it (the panic may come from inside).
    if let Some(mut guard) = SCREEN.try_lock()
        && let Some(screen) = guard.as_mut()
    {
        screen.show_text();
        screen.newline();
        screen.color = ERROR;
        let _ = screen.write_fmt(format_args!("{args}"));
        screen.newline();
    }
}

/// gala's fort, in the characters a serial line is sure to carry: the
/// qal'a of `docs/images/gala-banner.png`, its parapet cut into
/// triangles, the name in its wall and the gate below. gala micro opens
/// with the same file.
const FORT: &str = include_str!("../assets/fort.txt");

/// Draw the fort, before the kernel's first word. A log that begins
/// with it is one of gala's, whole from its first line: logs are read
/// concatenated, pasted and cut, and the banner is what says where a
/// boot started and that nothing before it was lost.
pub fn banner() {
    for line in FORT.lines() {
        crate::kprintln!("{line}");
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::console::print(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::kprint!("\n") };
    ($($arg:tt)*) => { $crate::console::print(format_args!("{}\n", format_args!($($arg)*))) };
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::kprintln!("[info ] {}", format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::kprintln!("[warn ] {}", format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::kprintln!("[error] {}", format_args!($($arg)*)) };
}

#[cfg(test)]
mod line_tests {
    use super::exit_ends_line;

    #[test]
    fn only_the_programs_own_exit_ends_its_open_line() {
        // uia_chromium_test (pid 4) has half a line out; a chrome.exe
        // (pid 12) exits: the line stays open for the rest of it.
        assert!(!exit_ends_line(true, 4, 12));
        assert!(exit_ends_line(true, 4, 4));
        assert!(!exit_ends_line(false, 4, 4));
    }
}
