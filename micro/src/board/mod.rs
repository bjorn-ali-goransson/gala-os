//! gala micro on a board: what every Cortex-M33 board shares. Start-up,
//! faults and panics, the kernel's stack, and the run of the programs in
//! flash. A board's module supplies
//!
//! - `init()`: its clocks, its console and its timer;
//! - `write_byte(u8)` and `read_byte() -> Option<u8>`: the console;
//! - `now() -> u64`: 100 ns since the start, never going back;
//! - `idle(until: Option<u64>)`: sleep until then, or less;
//! - `exit(ok: bool) -> !`: the run's end.
//!
//! The processor starts on the vector table's stack, which stays the fault
//! handlers' own (MSP); the kernel runs on the process stack (PSP). Each
//! has its limit register, so a stack that overflows faults before it
//! writes anything, and the handler can still say so.

/// A line of the kernel's own.
macro_rules! log {
    ($($arg:tt)*) => {
        // The console's writes do not fail.
        let _ = write!($crate::board::Console, "micro: {}\r\n", format_args!($($arg)*));
    };
}

#[cfg(not(feature = "rp2350"))]
mod an505;
#[cfg(feature = "bluetooth")]
mod keyboard;
#[cfg(feature = "rp2350")]
mod rp2350;
#[cfg(feature = "demo")]
mod show;
#[cfg_attr(feature = "rp2350", allow(dead_code))]
mod systick;

#[cfg(not(feature = "rp2350"))]
use an505 as chip;
#[cfg(feature = "rp2350")]
use rp2350 as chip;

use core::arch::{asm, naked_asm};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
use gala_micro::BOARD_PAGES;
#[cfg(not(feature = "demo"))]
use gala_micro::bar::Bar;
#[cfg(feature = "graphics")]
use gala_micro::gfx::TilePage;
use gala_micro::jit::{Code, Jit, Processor, Translator};
use gala_micro::kernel::{KERNEL32, Kernel, Platform};
use gala_micro::mem::{CodeCache, PAGE, Page};
use gala_micro::script::{Script, Step};
use gala_micro::store::{Files, ROOT, Store};
use gala_micro::{demo, linux};
use x64emu::Cpu;

/// A program in flash: Windows', or BusyBox.
struct Program {
    name: &'static str,
    file: &'static [u8],
}

// `PROGRAMS` and `NTDLL`, made by build.rs.
include!(concat!(env!("OUT_DIR"), "/programs.rs"));

/// What the stack holds where nothing has used it.
const PAINT: u32 = 0x6761_6c61;

// --- The processor ------------------------------------------------------

/// Reads a register of the chip. (Inline: the RP2350's second processor
/// must not come here through the flash.)
#[inline(always)]
fn read(register: usize) -> u32 {
    // SAFETY: callers pass the address of a memory-mapped register, never
    // of memory Rust knows, and none of the registers read here is harmed
    // by a read.
    unsafe { (register as *const u32).read_volatile() }
}

/// Writes a register of the chip.
#[inline(always)]
fn write(register: usize, value: u32) {
    // SAFETY: as `read`; no register written here moves memory or the
    // stack.
    unsafe { (register as *mut u32).write_volatile(value) }
}

/// Interrupts masked (PRIMASK) while it lives.
struct Masked(u32);

impl Masked {
    fn new() -> Self {
        let before: u32;
        // SAFETY: masking interrupts touches no memory; not `nomem`, so
        // that no access moves out of the masked part.
        unsafe { asm!("mrs {}, primask", "cpsid i", out(reg) before) };
        Masked(before)
    }
}

impl Drop for Masked {
    fn drop(&mut self) {
        // SAFETY: puts PRIMASK back as `new` found it.
        unsafe { asm!("msr primask, {}", in(reg) self.0) };
    }
}

fn wait_for_interrupt() {
    // SAFETY: a hint; it returns at the next interrupt.
    unsafe { asm!("dsb", "wfi") };
}

type Handler = unsafe extern "C" fn();

union Vector {
    code: Handler,
    word: u32,
}

unsafe extern "C" {
    // Addresses the linker script gives (sections.ld).
    static __handler_stack_top: u32;
    static __stack_bottom: u32;
    static __stack_top: u32;
    static __data_start: u32;
    static __bss_end: u32;
    static __flash_start: u32;
    static __flash_end: u32;
}

#[repr(C, align(512))]
struct Vectors {
    stack: *const u32,
    exceptions: [Vector; 15],
    interrupts: [Vector; 64],
}

// SAFETY: a constant table in flash that only the processor reads.
unsafe impl Sync for Vectors {}

const FAULT: Vector = Vector { code: fault_entry };

/// The vector table (Armv8-M ARM, B3.30). The one interrupt a board has
/// is the RP2350's USB port's; any other is reported as a fault.
#[unsafe(link_section = ".vectors")]
#[used]
static VECTORS: Vectors = Vectors {
    stack: &raw const __handler_stack_top,
    exceptions: [
        Vector { code: reset },
        FAULT, // NMI
        FAULT, // HardFault
        FAULT, // MemManage
        FAULT, // BusFault
        FAULT, // UsageFault
        FAULT, // SecureFault
        Vector { word: 0 },
        Vector { word: 0 },
        Vector { word: 0 },
        FAULT, // SVCall
        FAULT, // DebugMonitor
        Vector { word: 0 },
        FAULT, // PendSV
        Vector { code: systick::handler },
    ],
    interrupts: {
        #[allow(unused_mut)]
        let mut interrupts = [FAULT; 64];
        #[cfg(feature = "rp2350")]
        {
            interrupts[chip::INTERRUPT.0] = Vector { code: chip::INTERRUPT.1 };
        }
        interrupts
    },
};

/// The first code to run: memory as Rust expects it, the stack painted,
/// the two stacks and their limits; then `main`. In assembly because Rust
/// has no memory to stand on yet.
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn reset() {
    naked_asm!(
        // The handlers' stack. A boot ROM may have left another limit.
        "movs r0, #0",
        "msr msplim, r0",
        "ldr r0, =__handler_stack_top",
        "msr msp, r0",
        "ldr r0, =__handler_stack_bottom",
        "msr msplim, r0",
        // VTOR.
        "ldr r0, ={vtor}",
        "ldr r1, ={vectors}",
        "str r1, [r0]",
        // .data out of flash.
        "ldr r0, =__data_start",
        "ldr r1, =__data_end",
        "ldr r2, =__data_load",
        "2: cmp r0, r1",
        "bhs 3f",
        "ldr r3, [r2], #4",
        "str r3, [r0], #4",
        "b 2b",
        // .bss.
        "3: ldr r0, =__bss_start",
        "ldr r1, =__bss_end",
        "movs r3, #0",
        "4: cmp r0, r1",
        "bhs 5f",
        "str r3, [r0], #4",
        "b 4b",
        // The kernel's stack, which starts where .bss ends.
        "5: ldr r1, =__stack_top",
        "ldr r3, ={paint}",
        "6: cmp r0, r1",
        "bhs 7f",
        "str r3, [r0], #4",
        "b 6b",
        "7: movs r0, #0",
        "msr psplim, r0",
        "msr psp, r1",
        "ldr r0, =__stack_bottom",
        "msr psplim, r0",
        "movs r0, #2", // CONTROL.SPSEL: this code runs on PSP
        "msr control, r0",
        "isb",
        "bl {main}",
        "udf #0",
        ".ltorg",
        vtor = const 0xe000_ed08u32,
        vectors = sym VECTORS,
        paint = const PAINT,
        main = sym main,
    )
}

// --- The run --------------------------------------------------------------

/// The page pool: the program's memory.
#[repr(C, align(4))]
struct Pool(UnsafeCell<[Page; BOARD_PAGES]>);

// SAFETY: `main` alone takes it, once.
unsafe impl Sync for Pool {}

static POOL: Pool = Pool(UnsafeCell::new([[0; PAGE]; BOARD_PAGES]));

/// The decoded instructions.
struct Decoded(UnsafeCell<CodeCache>);

// SAFETY: `main` alone takes it, once.
unsafe impl Sync for Decoded {}

/// Empty, they are zeros: this is in .bss, and takes no flash.
static DECODED: Decoded = Decoded(UnsafeCell::new(CodeCache::new()));

/// The translator, zeros as well.
struct Translations(UnsafeCell<Jit>);

// SAFETY: `main` alone takes it, once.
unsafe impl Sync for Translations {}

static JIT: Translations = Translations(UnsafeCell::new(Jit::new()));

/// Generated code runs here.
struct Thumb;

impl Processor for Thumb {
    fn places(&self, pool: &[Page], jit: &Jit) -> [u32; 2] {
        [pool.as_ptr() as u32, core::ptr::from_ref(jit) as u32]
    }
    fn place(&self, bytes: &[u8]) -> Option<u32> {
        Some(bytes.as_ptr() as u32)
    }
    fn enter(&mut self, jit: &mut Jit, pool: &mut [Page], cpu: &mut Cpu) {
        jit.ctx.set_cpu(core::ptr::from_mut(cpu) as u32);
        let entry = jit.entry();
        let ctx = &raw mut jit.ctx;
        let _ = pool.as_mut_ptr();
        // SAFETY: `entry` is a function of the C ABI with one argument
        // (x64thumb's `Thunk::Enter`; `Jit::reset` was given these places).
        // It and the blocks it runs read and write `ctx` and `cpu` within
        // their bounds, and of the pool and the files' pages in flash what
        // `Space::reach` gave them, each access checked against the page's
        // size; this function has the only references to them. They jump
        // to code in the pool that `Jit` wrote and to nothing else, and
        // they come back with the stack as it was. The barriers: what was
        // written as data is fetched as code (no cache lies between).
        unsafe {
            asm!(
                "dsb",
                "isb",
                "blx {entry}",
                entry = in(reg) entry,
                inout("r0") ctx => _,
                clobber_abi("C"),
            );
        }
    }
}

/// What programs may write in files, all of them, in bytes.
const ROOM: usize = 512;
type Drive = Store<'static, ROOM>;

struct Board {
    /// The Bluetooth one, if there is a radio.
    #[cfg(feature = "bluetooth")]
    keyboard: Option<&'static mut keyboard::Keyboard>,
}

impl Board {
    /// `radio`: with the Bluetooth keyboard, on a board that can.
    #[cfg_attr(not(feature = "bluetooth"), allow(unused_variables))]
    fn new(radio: bool) -> Self {
        Board {
            #[cfg(feature = "bluetooth")]
            keyboard: if radio { keyboard::start() } else { None },
        }
    }
}

impl Platform for Board {
    fn now(&mut self) -> u64 {
        chip::now()
    }
    #[cfg(not(feature = "demo"))]
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| chip::write_byte(b));
    }
    #[cfg(feature = "demo")]
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| chip::write_terminal(b));
    }
    #[cfg(feature = "demo")]
    fn log(&mut self, bytes: &[u8]) {
        chip::write_log(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        #[cfg(feature = "bluetooth")]
        let until = if let Some(keyboard) = &mut self.keyboard {
            if !keyboard.work() {
                return;
            }
            Some(until.map_or(keyboard.next(), |u| u.min(keyboard.next())))
        } else {
            until
        };
        chip::idle(until);
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let typed = core::iter::from_fn(chip::read_byte);
        let n = buf.iter_mut().zip(typed).map(|(to, key)| *to = key).count();
        #[cfg(feature = "bluetooth")]
        if let (0, Some(keyboard)) = (n, &mut self.keyboard) {
            return keyboard.read(buf);
        }
        n
    }
    #[cfg(feature = "bluetooth")]
    fn notice(&mut self, seen: &mut u32, text: &mut [u8]) -> Option<usize> {
        self.keyboard.as_mut()?.notice(seen, text)
    }
    /// The demonstration starts again for a terminal that has just come.
    #[cfg(feature = "demo")]
    fn stopped(&mut self) -> bool {
        chip::opened()
    }
    #[cfg(feature = "graphics")]
    fn screen(&mut self) -> Option<&'static gala_micro::vt::Screen> {
        Some(&chip::screen::TEXT)
    }
    #[cfg(feature = "graphics")]
    fn tiles<'a>(&mut self, page: &'a mut Page) -> Option<&'a TilePage> {
        let page: *mut Page = page;
        if !chip::screen::give(page as usize) {
            return None;
        }
        // SAFETY: the page's own bytes, which `give` found aligned for the
        // words; the exclusive borrow is given up for this one, and any bits
        // are a word. The second processor only reads them, as words too.
        Some(unsafe { &*page.cast::<TilePage>() })
    }
    #[cfg(feature = "graphics")]
    fn untile(&mut self) {
        chip::screen::take_back();
    }
    /// One on the USB port; the monitor's (`vt`) answers else.
    #[cfg(feature = "dvi")]
    fn answers(&mut self) -> bool {
        chip::open()
    }
}

/// The console, for the kernel's own lines: in the demonstration they go
/// to its log, and to the screen as well once the kernel has failed.
struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        #[cfg(feature = "demo")]
        {
            chip::write_log(s.as_bytes());
            if REPORTING.load(Relaxed) != 0 {
                s.bytes().for_each(chip::write_terminal);
                #[cfg(feature = "dvi")]
                s.bytes().for_each(chip::screen::report);
            }
        }
        #[cfg(not(feature = "demo"))]
        s.bytes().for_each(chip::write_byte);
        Ok(())
    }
}

/// The program that runs, from 1 (0: none), for the report of a fault.
static RUNNING: AtomicU32 = AtomicU32::new(0);

fn running() -> &'static str {
    let n = RUNNING.load(Relaxed) as usize;
    n.checked_sub(1).and_then(|n| PROGRAMS.get(n)).map_or("no program", |p| p.name)
}

/// The kernel's stack: the most bytes ever used, and its size.
fn stack_use() -> (usize, usize) {
    let (bottom, top) = (&raw const __stack_bottom, &raw const __stack_top);
    let words = (top as usize - bottom as usize) / 4;
    // SAFETY: the stack's own words, all of them initialized by `reset`;
    // volatile, as the part in use changes behind the compiler's back.
    let unused = (0..words).take_while(|&n| unsafe { bottom.add(n).read_volatile() } == PAINT);
    (words * 4 - unused.count() * 4, words * 4)
}

extern "C" fn main() -> ! {
    // Each fault to its own handler, not all to HardFault (SHCSR).
    const SHCSR: usize = 0xe000_ed24;
    write(SHCSR, read(SHCSR) | 0b1111 << 16);
    chip::init();

    // The addresses alone.
    let at = |symbol: *const u32| symbol as usize;
    let flash = at(&raw const __flash_end) - at(&raw const __flash_start);
    let data = at(&raw const __bss_end) - at(&raw const __data_start);
    let programs: usize = PROGRAMS.iter().map(|p| p.file.len()).sum();
    log!(
        "gala micro: {} programs ({programs} bytes) in {flash} bytes of flash; {BOARD_PAGES} pages for the program, {} bytes of other data and of code in RAM, {} of stack",
        PROGRAMS.len(),
        data - BOARD_PAGES * PAGE,
        stack_use().1
    );
    trip();

    // SAFETY: the one reference to it; `main` runs once.
    let pool = unsafe { &mut *POOL.0.get() };
    // SAFETY: as the pool.
    let cache = unsafe { &mut *DECODED.0.get() };
    // SAFETY: as the pool.
    let jit = unsafe { &mut *JIT.0.get() };
    #[cfg(feature = "demo")]
    show::run((pool, cache, jit));
    #[cfg(not(feature = "demo"))]
    test((pool, cache, jit))
}

/// Every program in flash once: the tests' run.
#[cfg(not(feature = "demo"))]
fn test((pool, cache, jit): Memory<'_>) -> ! {
    let mut failed = 0;
    // GALA_MICRO_FAULT=keyboard: only the Bluetooth keyboard types, into
    // the first runs of Edit and vi.
    let by_hand = core::hint::black_box(option_env!("GALA_MICRO_FAULT")) == Some("keyboard");
    let mut board = Board::new(by_hand);
    let mut bar = Bar::new(&mut board, 520);
    // The demonstration's files: what one program writes the next one reads.
    let mut files = Drive::new();
    for (path, contents) in demo::FILES {
        if files.add(path, contents).is_err() {
            log!("no room for the file {path}");
            failed += 1;
        }
    }
    for (n, program) in PROGRAMS.iter().enumerate() {
        RUNNING.store(n as u32 + 1, Relaxed);
        failed += if program.file.starts_with(b"\x7fELF") {
            let run = |run| {
                let memory: Memory<'_> = (&mut *pool, &mut *cache, &mut *jit);
                run_linux(memory, &mut bar, &mut files, program, run, !by_hand) != 0
            };
            demo::LINUX.iter().map(run).map(u32::from).sum()
        } else if program.name == "edit.exe" {
            // The second run only shows what the first one saved.
            let run = |(n, run)| {
                let memory: Memory<'_> = (&mut *pool, &mut *cache, &mut *jit);
                let typed = n > 0 || !by_hand;
                run_windows(memory, &mut bar, &mut files, program, run, typed) != 0
            };
            demo::EDIT.iter().enumerate().map(run).map(u32::from).sum()
        } else {
            let run = &demo::Run { args: &[], keys: &[] };
            let memory: Memory<'_> = (&mut *pool, &mut *cache, &mut *jit);
            u32::from(run_windows(memory, &mut bar, &mut files, program, run, true) != 0)
        };
        bar.settle();
        let (used, size) = stack_use();
        log!("{}: stack: {used} of {size} bytes used at most so far", program.name);
    }
    RUNNING.store(0, Relaxed);
    log!("{} programs ran, {failed} failed", PROGRAMS.len());
    chip::exit(failed == 0)
}

/// The pages for a program, the decoded instructions and the translator.
type Memory<'a> = (&'a mut [Page], &'a mut CodeCache, &'a mut Jit);

// Either personality's tables are on the stack while it runs, and not the
// other's: hence functions of their own. Both have the script for a
// platform, keys or none: a second type would be a second copy of the
// interpreter, in flash and (micro/rp2350/hot.ld) in RAM. `typed`: the run's
// keys are typed by the script.

#[inline(never)]
fn run_windows(
    memory: Memory<'_>,
    board: &mut impl Platform,
    files: &mut Drive,
    program: &'static Program,
    run: &'static demo::Run,
    typed: bool,
) -> u32 {
    let (pool, cache, jit) = memory;
    // Of the files it gets the one it is started with, as a copy: it may
    // well write it.
    let mut text = [0; ROOM];
    let name = run.args.first().copied();
    let node = name.and_then(|n| files.child(ROOT, n.as_bytes(), true));
    let len = node.map_or(0, |n| files.read(n, 0, &mut text));
    let disk = [(name.unwrap_or(""), &text[..len])];

    let mut typist = script(board, if typed { run.keys } else { &[] });
    let mut thumb = Thumb;
    let mut kernel = Kernel::new(pool, &mut typist);
    let translator = Some(Translator { jit, processor: &mut thumb });
    kernel.code(Code { cache: Some(cache), translator });
    if let Some(file) = NTDLL {
        kernel.ntdll(file);
    }
    kernel.dll(KERNEL32).args(name.unwrap_or(""));
    if node.is_some() {
        kernel.files(&disk);
    }
    let status = kernel.run(program.name, program.file).status;
    let mut lost = false;
    kernel.written(|path, size, read| lost |= name == Some(path) && !keep(files, path, size, read));
    say_end(program.name, run.keys, &mut typist);
    if lost {
        log!("{}: no room to keep {}", program.name, name.unwrap_or(""));
        return 1;
    }
    status
}

/// What types: a person, too, in the demonstration.
fn script<'a, P: Platform>(board: &'a mut P, keys: &'static [Step<'static>]) -> Script<'a, P> {
    let script = Script::new(board, keys);
    if cfg!(feature = "demo") { script.hands_over(demo::PATIENCE) } else { script }
}

/// How long the program worked for each of the script's keys, and what the
/// script did not do itself.
fn say_end<P: Platform>(name: &str, keys: &[Step<'_>], script: &mut Script<'_, P>) {
    script.rest();
    if !keys.is_empty() {
        let keys = keys.iter().map(|k| k.1);
        for (keys, ms) in core::iter::once(&b"(start)"[..]).chain(keys).zip(script.times()) {
            log!("{name}: worked {ms} ms for {}", keys.escape_ascii());
        }
    }
    let (person, given_up) = script.end();
    if person {
        log!("{name}: a person typed, and the script stopped");
    }
    if given_up {
        log!("{name}: ended: no key for {} s", demo::PATIENCE / 1000);
    }
}

/// A file a Windows program wrote, for the next programs.
fn keep(files: &mut Drive, path: &str, size: u32, read: &dyn Fn(u32, &mut [u8])) -> bool {
    let there = files.child(ROOT, path.as_bytes(), true);
    let Some(node) = there.or_else(|| files.create(ROOT, path.as_bytes(), false).ok()) else {
        return false;
    };
    let mut part = [0; 64];
    let mut done = files.resize(node, 0).is_ok();
    for at in (0..size).step_by(part.len()) {
        let n = part.len().min((size - at) as usize);
        read(at, &mut part[..n]);
        done = done && files.write(node, at.into(), &part[..n]).is_ok();
    }
    done
}

#[inline(never)]
fn run_linux(
    memory: Memory<'_>,
    board: &mut impl Platform,
    files: &mut Drive,
    program: &'static Program,
    run: &'static demo::Run,
    typed: bool,
) -> u32 {
    let (pool, cache, jit) = memory;
    let mut typist = script(board, if typed { run.keys } else { &[] }).pace(demo::PACE);
    let mut thumb = Thumb;
    let translator = Some(Translator { jit, processor: &mut thumb });
    let code = Code { cache: Some(cache), translator };
    let name = run.args.first().unwrap_or(&program.name);
    let start = linux::Program { args: run.args, ..linux::Program::new(name, program.file) };
    let status = linux::run(pool, code, &mut typist, files, &start).status;
    say_end(name, run.keys, &mut typist);
    status
}

/// A build with GALA_MICRO_FAULT=<panic|stack|fault> breaks on purpose:
/// `cargo xtask micro-test` reads the reports. With `asked`, QEMU's command
/// line names one of them, or none: one build for them all. `echo`,
/// `bluetooth` and `keyboard` (`test`) are the RP2350's trials.
fn trip() {
    // Opaque, so that the rest of such a build is the ordinary one.
    let what = core::hint::black_box(option_env!("GALA_MICRO_FAULT"));
    #[cfg(not(feature = "rp2350"))]
    let mut line = [0; 32];
    #[cfg(not(feature = "rp2350"))]
    let what = if what == Some("asked") { an505::argument(&mut line) } else { what };
    match what {
        #[cfg(feature = "rp2350")]
        Some("echo") => chip::echo(),
        #[cfg(feature = "bluetooth")]
        Some("bluetooth") => chip::cyw43::show(),
        Some("panic") => panic!("on purpose"),
        Some("stack") => {
            #[allow(unconditional_recursion)]
            fn deeper(n: u32) -> u32 {
                core::hint::black_box([n; 64])[n as usize % 64] + deeper(n + 1)
            }
            deeper(0);
        }
        // Nothing is there on either board.
        Some("fault") => {
            read(0xf000_0000);
        }
        _ => {}
    }
}

// --- What a failure leaves behind -------------------------------------------

/// Set by the first report: a failure inside a report ends the run.
static REPORTING: AtomicU32 = AtomicU32::new(0);

fn first_report() {
    if REPORTING.swap(1, Relaxed) != 0 {
        log!("a failure while reporting a failure");
        chip::exit(false);
    }
    // A program may have left the terminal inside a string or a line.
    let _ = Console.write_str("\x1b[!p\x1b[0m\r\n");
}

fn say_context() {
    let (used, size) = stack_use();
    log!("  while running {}; stack: {used} of {size} bytes used at most", running());
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    first_report();
    let (file, line) = info.location().map_or(("?", 0), |l| (l.file(), l.line()));
    log!("kernel panic at {file}:{line}: {}", info.message());
    say_context();
    chip::exit(false)
}

/// Every fault and unexpected exception: the registers it interrupted, for
/// `fault`.
#[unsafe(naked)]
unsafe extern "C" fn fault_entry() {
    naked_asm!(
        "tst lr, #4", // EXC_RETURN.SPSEL: the stack its frame is on
        "ite eq",
        "mrseq r0, msp",
        "mrsne r0, psp",
        "push {{r4-r11}}",
        "mov r1, sp",
        "bl {fault}",
        "udf #0",
        fault = sym fault,
    )
}

/// Reports the exception that is active: `frame` is what the processor
/// stacked, `saved` r4 to r11.
unsafe extern "C" fn fault(frame: *const [u32; 8], saved: &[u32; 8]) -> ! {
    first_report();
    let exception: u32;
    // SAFETY: reads a register.
    unsafe { asm!("mrs {}, ipsr", out(reg) exception, options(nomem, nostack)) };
    // Armv8-M ARM, D1.2: the fault status and address registers.
    let [cfsr, hfsr, mmfar, bfar, sfsr, sfar] =
        [0x28, 0x2c, 0x34, 0x38, 0xe4, 0xe8].map(|r| read(0xe000_ed00 + r));
    let name = match exception {
        2 => "NMI",
        3 => "HardFault",
        4 => "MemManage fault",
        5 => "BusFault",
        6 => "UsageFault",
        7 => "SecureFault",
        _ => "unexpected exception",
    };
    log!("kernel {name} (exception {exception})");
    for (bits, what) in [
        (cfsr & 0xff, "a memory protection violation"),
        (cfsr >> 8 & 1, "an instruction fetch the bus refused"),
        (cfsr >> 9 & 1, "an access the bus refused, precise"),
        (cfsr >> 10 & 1, "an access the bus refused, some instructions before pc"),
        (cfsr >> 16 & 1, "an undefined instruction"),
        (cfsr >> 17 & 1, "a jump to an address without the Thumb bit"),
        (cfsr >> 18 & 1, "an exception return that is not valid"),
        (cfsr >> 19 & 1, "a coprocessor or FPU instruction with none enabled"),
        (cfsr >> 20 & 1, "STACK OVERFLOW: the stack reached its limit"),
        (cfsr >> 24 & 1, "an unaligned access"),
        (cfsr >> 25 & 1, "a division by zero"),
        (hfsr >> 30 & 1, "a fault while no fault handler could run"),
        (sfsr & 0x7f, "a violation of the secure state's rules"),
    ] {
        if bits != 0 {
            log!("  {what}");
        }
    }
    // The registers' frame was not written if the stack had no room.
    let (bottom, top) = (&raw const __stack_bottom as usize, &raw const __stack_top as usize);
    let on_stack = frame as usize >= bottom && frame as usize + 32 <= top;
    let overflow = cfsr >> 20 & 1 != 0;
    if on_stack && !(overflow && frame as usize - bottom < 8) {
        // SAFETY: 32 bytes of the kernel's stack, checked above.
        let [r0, r1, r2, r3, r12, lr, pc, xpsr] = unsafe { frame.read() };
        // xPSR's bit 9: the processor left out a word to align the frame.
        let sp = frame as usize + 32 + 4 * (xpsr >> 9 & 1) as usize;
        log!("  pc={pc:#010x} lr={lr:#010x} xpsr={xpsr:#010x} sp={sp:#010x}");
        log!("  r0={r0:#010x} r1={r1:#010x} r2={r2:#010x} r3={r3:#010x} r12={r12:#010x}");
    } else {
        log!("  its registers are lost: no frame on the stack at {frame:?}");
    }
    let [r4, r5, r6, r7, r8, r9, r10, r11] = saved;
    log!("  r4={r4:#010x} r5={r5:#010x} r6={r6:#010x} r7={r7:#010x}");
    log!("  r8={r8:#010x} r9={r9:#010x} r10={r10:#010x} r11={r11:#010x}");
    log!("  cfsr={cfsr:#010x} hfsr={hfsr:#010x} mmfar={mmfar:#010x} bfar={bfar:#010x}");
    log!("  sfsr={sfsr:#010x} sfar={sfar:#010x}");
    say_context();
    chip::exit(false)
}
