//! The machine's power source and battery, as a program reads them:
//! kernel32's GetSystemPowerStatus and powrprof's
//! CallNtPowerInformation(SystemBatteryState) (ROADMAP HW step 5;
//! ARCHITECTURE "ACPI in the kernel"). The answers come from the
//! firmware's AML: the AC adapter's `_PSR`, each battery's `_STA`,
//! `_BIX` (or `_BIF`) and `_BST`.
//!
//! Expected results are Microsoft's documentation of SYSTEM_POWER_STATUS
//! and SYSTEM_BATTERY_STATE, which the program holds every machine's
//! answer to:
//!
//! - ACLineStatus is 0 (offline), 1 (online) or 255 (unknown);
//!   SystemStatusFlag 0 or 1 (battery saver).
//! - No system battery: BatteryFlag 128, BatteryLifePercent 255 (unknown),
//!   BatteryLifeTime and BatteryFullLifeTime -1; SYSTEM_BATTERY_STATE's
//!   BatteryPresent FALSE.
//! - A battery: BatteryFlag is 255 (unknown) or its bits: high (1) above
//!   66 percent, low (2) below 33, critical (4) below 5, charging (8);
//!   none of the three capacity bits between 33 and 66. The percent is at
//!   most 100 (or 255). On AC power the life times are -1 ("or if the
//!   device is connected to AC power"). SYSTEM_BATTERY_STATE's
//!   BatteryPresent is TRUE, its RemainingCapacity at most MaxCapacity,
//!   and the percent their ratio (rounded either way).
//! - The two calls agree: AcOnLine is ACLineStatus 1, Charging the
//!   charging bit.
//!
//! The argument `nobattery` or `battery` says which shape the machine
//! must have (xtask's scenarios: QEMU's machine has no battery;
//! `acpi_battery`'s SSDT gives one battery of 40000 mWh last full charge,
//! 30000 remaining, discharging at 10000 mW, AC offline, so 75 percent,
//! high, 3 hours left of 4 at full charge); without one the program
//! accepts both shapes and prints the machine's answer, as on Windows.
//! `button` then waits a minute for the power button (`acpi_power_button`
//! presses it: the machine shuts down, as Windows' default action is).
//! `ec` is `battery`'s machine with the battery behind an embedded
//! controller (`acpi_ec`: gala's EC SSDT on `ec=sim`), and then waits a
//! minute for the AC adapter to be plugged in (the host's event: the
//! EC's query and the adapter's and battery's Notify): on AC, charging
//! at 20000 mW, the life times unknown (-1) as Microsoft documents for a
//! machine on AC power.
//! `backlight` is `ec`'s machine read for its panel's brightness, as
//! Windows offers it (ntddvdeo.h: `\\.\LCD`'s
//! IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS, the levels in percent, one
//! byte each, the returned length their count;
//! IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS and
//! IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS, DISPLAY_BRIGHTNESS's policy and
//! its levels for AC power and battery): the EC SSDT's panel lists
//! 0, 10, ..., 100 and starts at 80 on AC power and 40 on battery; a set
//! of both (DISPLAYPOLICY_BOTH) reads back; then it waits half a minute
//! for the brightness-up key (the host's event: the EC's query 0x53, the
//! panel's Notify 0x86), which moves the battery's level one step up.
//! The structure's policy in the answer is the power source's (battery:
//! DISPLAYPOLICY_DC) and the levels ascending: gala's reading of the
//! documentation, not checked against Windows yet.
//! `lid` is `ec`'s machine whose lid the host closes (the EC's query
//! 0x52, the lid's Notify): Windows' default action is to sleep (S3),
//! and the program goes on after the wake. It waits in steps of 100 ms
//! (Sleep) for up to a minute: the step the sleep falls in ends only
//! after the wake, and the clock (GetTickCount64, which counts the time
//! asleep) says it took over a second (the host keeps the machine asleep
//! for two: xtask's `system_wakeup` step); then it reads the battery
//! again.
//!
//! Prints `power_test: ok` and exits with 0, or prints `power_test: check
//! N got X (line L)` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

const NAME: &str = "power_test";

type Handle = *mut c_void;
type Bool = i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: usize,
        disposition: u32,
        flags: u32,
        template: usize,
    ) -> Handle;
    fn DeviceIoControl(
        h: Handle,
        code: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
        returned: *mut u32,
        ov: usize,
    ) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: usize) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> Bool;
    fn Sleep(ms: u32);
    fn GetTickCount64() -> u64;
}

#[link(name = "powrprof", kind = "raw-dylib")]
unsafe extern "system" {
    fn CallNtPowerInformation(
        level: u32,
        input: *const u8,
        input_length: u32,
        output: *mut SystemBatteryState,
        output_length: u32,
    ) -> u32;
}

#[repr(C)]
#[derive(Default)]
struct SystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[repr(C)]
#[derive(Default)]
struct SystemBatteryState {
    ac_on_line: u8,
    battery_present: u8,
    charging: u8,
    discharging: u8,
    spare: [u8; 3],
    tag: u8,
    max_capacity: u32,
    remaining_capacity: u32,
    rate: u32,
    estimated_time: u32,
    default_alert1: u32,
    default_alert2: u32,
}

const SYSTEM_BATTERY_STATE: u32 = 5;
const NO_BATTERY: u8 = 128;
const UNKNOWN: u8 = 255;
const HIGH: u8 = 1;
const LOW: u8 = 2;
const CRITICAL: u8 = 4;
const CHARGING: u8 = 8;

fn print(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid arguments.
    unsafe {
        WriteFile(GetStdHandle(-11i32 as u32), text.as_ptr(), text.len() as u32, &mut written, 0)
    };
}

struct Line {
    buf: [u8; 200],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 200], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        print(&self.buf[..self.n]);
    }
}

/// An `info` line: what the machine answered, for the record.
fn info(what: &str, v: u64) {
    Line::new()
        .s(NAME.as_bytes())
        .s(b": info ")
        .s(what.as_bytes())
        .s(b" ")
        .hex(v)
        .s(b"\r\n")
        .print();
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" got ")
            .hex(got)
            .s(b" (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b")\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }
}

/// What the command line asks: its last word.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Either,
    NoBattery,
    Battery,
    Button,
    Ec,
    Backlight,
    Lid,
}

fn asked() -> Ask {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    };
    let ends = |word: &str| {
        line.len() >= word.len()
            && line[line.len() - word.len()..]
                .iter()
                .zip(word.bytes())
                .all(|(&c, b)| c == u16::from(b))
    };
    if ends(" nobattery") {
        Ask::NoBattery
    } else if ends(" battery") {
        Ask::Battery
    } else if ends(" button") {
        Ask::Button
    } else if ends(" ec") {
        Ask::Ec
    } else if ends(" backlight") {
        Ask::Backlight
    } else if ends(" lid") {
        Ask::Lid
    } else {
        Ask::Either
    }
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let ask = asked();
    let (s, b) = read_and_check(&mut c)?;
    match ask {
        Ask::Either => {}
        Ask::NoBattery => {
            c.eq(u64::from(s.ac_line_status), 1)?;
            c.eq(u64::from(s.battery_flag), u64::from(NO_BATTERY))?;
        }
        Ask::Battery | Ask::Ec | Ask::Backlight | Ask::Lid => {
            c.eq(u64::from(s.ac_line_status), 0)?;
            c.eq(u64::from(s.battery_flag), u64::from(HIGH))?;
            c.eq(u64::from(s.battery_life_percent), 75)?;
            c.eq(u64::from(s.battery_life_time), 3 * 3600)?;
            c.eq(u64::from(s.battery_full_life_time), 4 * 3600)?;
            c.eq(u64::from(b.max_capacity), 40000)?;
            c.eq(u64::from(b.remaining_capacity), 30000)?;
            c.eq(u64::from(b.rate), u64::from((-10000i32) as u32))?;
            c.eq(u64::from(b.discharging), 1)?;
        }
        Ask::Button => {
            Line::new().s(NAME.as_bytes()).s(b": waiting for the power button\r\n").print();
            // SAFETY: plain call.
            unsafe { Sleep(60_000) };
            // The machine should have shut down meanwhile.
            c.ok(false, 0)?;
        }
    }
    if ask == Ask::Backlight {
        backlight(&mut c)?;
    }
    if ask == Ask::Lid {
        // Windows sleeps; the program goes on after the wake.
        Line::new().s(NAME.as_bytes()).s(b": close the lid\r\n").print();
        let mut slept = 0;
        for _ in 0..600 {
            // SAFETY: plain calls.
            let (before, after) = unsafe {
                let before = GetTickCount64();
                Sleep(100);
                (before, GetTickCount64())
            };
            if after - before >= 1000 {
                slept = after - before;
                break;
            }
        }
        c.ok(slept >= 1000, slept)?;
        Line::new()
            .s(NAME.as_bytes())
            .s(b": the machine slept: a 100 ms wait took ")
            .dec(slept)
            .s(b" ms\r\n")
            .print();
        let (s, _) = read_and_check(&mut c)?;
        c.eq(u64::from(s.ac_line_status), 0)?;
        Line::new().s(NAME.as_bytes()).s(b": awake again\r\n").print();
    }
    if ask == Ask::Ec {
        Line::new().s(NAME.as_bytes()).s(b": plug in the AC adapter\r\n").print();
        let mut now = SystemPowerStatus::default();
        for _ in 0..600 {
            // SAFETY: an output of the structure's size.
            unsafe { GetSystemPowerStatus(&mut now) };
            if now.ac_line_status == 1 {
                break;
            }
            // SAFETY: plain call.
            unsafe { Sleep(100) };
        }
        c.eq(u64::from(now.ac_line_status), 1)?;
        Line::new().s(NAME.as_bytes()).s(b": on AC power\r\n").print();
        let (s, b) = read_and_check(&mut c)?;
        c.eq(u64::from(s.battery_flag), u64::from(HIGH | CHARGING))?;
        c.eq(u64::from(s.battery_life_percent), 75)?;
        c.eq(u64::from(s.battery_life_time), u64::from(u32::MAX))?;
        c.eq(u64::from(b.charging), 1)?;
        c.eq(u64::from(b.discharging), 0)?;
        c.eq(u64::from(b.rate), 20000)?;
    }
    Ok(())
}

const IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS: u32 = 0x0023_0494;
const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = 0x0023_0498;
const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: u32 = 0x0023_049c;
const DISPLAYPOLICY_AC: u8 = 1;
const DISPLAYPOLICY_DC: u8 = 2;
const DISPLAYPOLICY_BOTH: u8 = 3;

/// One request on `\\.\LCD`: (it succeeded, the bytes returned).
fn lcd(h: Handle, code: u32, input: &[u8], output: &mut [u8]) -> (bool, u32) {
    let mut returned = 0;
    // SAFETY: buffers of the lengths given.
    let ok = unsafe {
        DeviceIoControl(
            h,
            code,
            input.as_ptr(),
            input.len() as u32,
            output.as_mut_ptr(),
            output.len() as u32,
            &mut returned,
            0,
        )
    };
    (ok != 0, returned)
}

/// The panel's brightness through `\\.\LCD`.
fn backlight(c: &mut Checks) -> Result<(), u32> {
    let name: [u16; 8] = [
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        b'L' as u16,
        b'C' as u16,
        b'D' as u16,
        0,
    ];
    // SAFETY: a NUL-terminated name; GENERIC_READ | GENERIC_WRITE, shared
    // reads and writes, OPEN_EXISTING.
    let h = unsafe { CreateFileW(name.as_ptr(), 0xc000_0000, 3, 0, 3, 0, 0) };
    // SAFETY: plain call.
    let e = unsafe { GetLastError() };
    c.ok(h as isize != -1, u64::from(e))?;
    let mut levels = [0u8; 256];
    let (ok, n) = lcd(h, IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS, &[], &mut levels);
    c.ok(ok, 0)?;
    c.eq(u64::from(n), 11)?;
    for (i, &l) in levels[..11].iter().enumerate() {
        c.eq(u64::from(l), 10 * i as u64)?;
    }
    let query = |c: &mut Checks| -> Result<[u8; 3], u32> {
        let mut b = [0u8; 3];
        let (ok, n) = lcd(h, IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS, &[], &mut b);
        c.ok(ok, 0)?;
        c.eq(u64::from(n), 3)?;
        info("DisplayPolicy", u64::from(b[0]));
        info("ACBrightness", u64::from(b[1]));
        info("DCBrightness", u64::from(b[2]));
        Ok(b)
    };
    let b = query(c)?;
    c.eq(u64::from(b[0]), u64::from(DISPLAYPOLICY_DC))?;
    c.eq(u64::from(b[1]), 80)?;
    c.eq(u64::from(b[2]), 40)?;
    let (ok, _) =
        lcd(h, IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS, &[DISPLAYPOLICY_BOTH, 70, 60], &mut []);
    c.ok(ok, 0)?;
    let b = query(c)?;
    c.eq(u64::from(b[1]), 70)?;
    c.eq(u64::from(b[2]), 60)?;
    // Only the AC level: the battery's stays.
    let (ok, _) = lcd(h, IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS, &[DISPLAYPOLICY_AC, 90, 0], &mut []);
    c.ok(ok, 0)?;
    let b = query(c)?;
    c.eq(u64::from(b[1]), 90)?;
    c.eq(u64::from(b[2]), 60)?;
    Line::new().s(NAME.as_bytes()).s(b": press the brightness-up key\r\n").print();
    let mut now = b;
    for _ in 0..300 {
        let mut b = [0u8; 3];
        lcd(h, IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS, &[], &mut b);
        now = b;
        if now[2] != 60 {
            break;
        }
        // SAFETY: plain call.
        unsafe { Sleep(100) };
    }
    c.eq(u64::from(now[2]), 70)?;
    c.eq(u64::from(now[1]), 90)?;
    Line::new().s(NAME.as_bytes()).s(b": the brightness went up\r\n").print();
    // SAFETY: the handle opened above.
    unsafe { CloseHandle(h) };
    Ok(())
}

/// Both calls' answers, with what every machine's must hold.
fn read_and_check(c: &mut Checks) -> Result<(SystemPowerStatus, SystemBatteryState), u32> {
    let mut s = SystemPowerStatus::default();
    // SAFETY: an output of the structure's size.
    let r = unsafe { GetSystemPowerStatus(&mut s) };
    // SAFETY: plain call.
    let e = unsafe { GetLastError() };
    c.ok(r != 0, u64::from(e))?;
    info("ACLineStatus", u64::from(s.ac_line_status));
    info("BatteryFlag", u64::from(s.battery_flag));
    info("BatteryLifePercent", u64::from(s.battery_life_percent));
    info("SystemStatusFlag", u64::from(s.system_status_flag));
    info("BatteryLifeTime", u64::from(s.battery_life_time));
    info("BatteryFullLifeTime", u64::from(s.battery_full_life_time));
    let mut b = SystemBatteryState::default();
    // SAFETY: no input; an output of the structure's size.
    let status = unsafe {
        CallNtPowerInformation(
            SYSTEM_BATTERY_STATE,
            core::ptr::null(),
            0,
            &mut b,
            core::mem::size_of::<SystemBatteryState>() as u32,
        )
    };
    c.eq(u64::from(status), 0)?;
    info("AcOnLine", u64::from(b.ac_on_line));
    info("BatteryPresent", u64::from(b.battery_present));
    info("Charging", u64::from(b.charging));
    info("Discharging", u64::from(b.discharging));
    info("MaxCapacity", u64::from(b.max_capacity));
    info("RemainingCapacity", u64::from(b.remaining_capacity));
    info("Rate", u64::from(b.rate));
    info("EstimatedTime", u64::from(b.estimated_time));

    // Every machine's answer.
    c.ok(matches!(s.ac_line_status, 0 | 1 | UNKNOWN), u64::from(s.ac_line_status))?;
    c.ok(s.system_status_flag <= 1, u64::from(s.system_status_flag))?;
    c.eq(u64::from(b.ac_on_line != 0), u64::from(s.ac_line_status == 1))?;
    let present = s.battery_flag != NO_BATTERY;
    c.eq(u64::from(b.battery_present != 0), u64::from(present))?;
    if !present {
        c.eq(u64::from(s.battery_life_percent), u64::from(UNKNOWN))?;
        c.eq(u64::from(s.battery_life_time), u64::from(u32::MAX))?;
        c.eq(u64::from(s.battery_full_life_time), u64::from(u32::MAX))?;
    } else {
        c.ok(s.battery_life_percent <= 100 || s.battery_life_percent == UNKNOWN, 0)?;
        if s.battery_flag != UNKNOWN {
            c.ok(s.battery_flag & !(HIGH | LOW | CRITICAL | CHARGING) == 0, 0)?;
            c.eq(u64::from(b.charging != 0), u64::from(s.battery_flag & CHARGING != 0))?;
            let p = s.battery_life_percent;
            if p != UNKNOWN {
                let bits = s.battery_flag & (HIGH | LOW | CRITICAL);
                let want = if p > 66 {
                    HIGH
                } else if p < 5 {
                    LOW | CRITICAL
                } else if p < 33 {
                    LOW
                } else {
                    0
                };
                // Critical alone below 5 percent is as good as low and
                // critical (the documentation lists each as its own).
                c.ok(bits == want || (p < 5 && bits == CRITICAL), u64::from(bits))?;
            }
        }
        if s.ac_line_status == 1 {
            c.eq(u64::from(s.battery_life_time), u64::from(u32::MAX))?;
            c.eq(u64::from(s.battery_full_life_time), u64::from(u32::MAX))?;
        }
        c.ok(b.remaining_capacity <= b.max_capacity, u64::from(b.remaining_capacity))?;
        if b.max_capacity != 0 && s.battery_life_percent != UNKNOWN {
            let ratio = u64::from(b.remaining_capacity) * 100 / u64::from(b.max_capacity);
            let p = u64::from(s.battery_life_percent);
            c.ok(p == ratio || p == ratio + 1, ratio)?;
        }
    }
    Ok((s, b))
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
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
    unsafe { ExitProcess(0xc000_0409) }
}
