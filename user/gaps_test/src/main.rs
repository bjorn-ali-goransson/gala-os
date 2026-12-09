//! Gap reports (ROADMAP GR): a program that hits gaps and does not end
//! well must leave exactly one report in `C:\gala\reports`, holding the
//! ledger's lines of that program -- and **redacted**, so that nothing
//! in the file says which machine it came from or whose it was
//! (ARCHITECTURE "Gap reports").
//!
//! The program runs twice in one boot, told apart by its command line:
//!
//! - `make` reports a gap for each kind of machine-local datum the
//!   redaction list names, every value invented, and then exits with
//!   [`MADE_GAPS`] -- the "did not end well" a report is for.
//! - `check` reads the reports the machine now has and asserts, of the
//!   file the kernel actually wrote: the planted datum is gone and the
//!   row that carried it is still there in its redacted form, the
//!   report names the program and the status it ended with, and it says
//!   what it took out of itself.
//!
//! This is gala's own facility, so both halves ask for nothing on
//! Windows (`on_gala`), as `ledger_test`'s own filling of the table
//! does: there is no Windows answer to compare with. Prints
//! `gaps_test: ok` (from the `check` run) or exits with the number of
//! the failing check.

#![no_std]
#![no_main]

use ntrt::*;

/// What the `make` run exits with: not a check number, so a reader of a
/// failing run is never sent looking for check 0x9a95.
const MADE_GAPS: u32 = 0x9a95;

/// GalaRecordMissing(Name, NameLength, What, Detail), gala's own service
/// for a gap found in user mode (kernel/src/nt/syscalls.rs).
const GALA_RECORD_MISSING: u32 = 0x7f00;
/// What a report is about: 2 is "unsupported" (`ledger::user_what`), a
/// gap and not one of the three kinds that are not
/// (`gapreport::NOT_GAPS`), so these rows make the report happen.
const WHAT_UNSUPPORTED: u64 = 2;

const SYNC: u32 = FILE_SYNCHRONOUS_IO_NONALERT;
const FILE: u32 = SYNC | FILE_NON_DIRECTORY_FILE;
const DIR: u32 = SYNC | FILE_DIRECTORY_FILE;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// The reports the ring may hold (`gapreport::MAX_REPORTS`), which is
/// how many ids this program looks for.
const MAX_REPORTS: u32 = 8;

/// One planted gap: the name it is recorded under, what the report must
/// say in its place, and the datum that must be nowhere in the file.
/// Every value is invented. The `make` run records the names; the
/// `check` run asserts the other two of the file the kernel wrote.
struct Planted {
    name: &'static [u8],
    redacted: &'static str,
    datum: &'static [&'static str],
}

/// A row for each kind of machine-local datum a ledger name can carry
/// whose *shape* gives it away, so the expectations hold on any machine
/// (ARCHITECTURE "What a gap report must not carry"). The account name,
/// which is known by value and not by shape, is checked separately
/// below with the name this machine's own boot user has.
///
/// A ledger name is printable ASCII without quotes or backslashes
/// (`ledger::plain_text`), which is why the paths here are written with
/// forward slashes, as gala's own DLLs write them.
const PLANTED: &[Planted] = &[
    // The owner's name in a path a program asked for: the most common
    // way one reaches a row at all.
    Planted {
        name: b"gaps_test.exe!CreateFileW(C:/Users/fulanah/Desktop/notes.docx)",
        redacted: "gaps_test.exe!CreateFileW(C:/Users/<user>/Desktop/notes.docx)",
        datum: &["fulanah"],
    },
    // The machine's network: where it is and whose network it is on.
    Planted {
        name: b"gaps_test.exe!GetAdaptersAddresses(192.168.7.42, 00:1a:2b:3c:4d:5e)",
        redacted: "gaps_test.exe!GetAdaptersAddresses(<ip>, <mac>)",
        datum: &["192.168.7.42", "00:1a:2b:3c:4d:5e"],
    },
    // The fonts a machine has, which fingerprint it.
    Planted {
        name: b"gaps_test.exe!CreateFontFace(Windows/Fonts/majlis-bold.ttf)",
        redacted: "gaps_test.exe!CreateFontFace(Windows/Fonts/<font>)",
        datum: &["majlis-bold.ttf"],
    },
    // A window station and its desktop.
    Planted {
        name: b"gaps_test.exe!SetProcessWindowStation(WinSta0/Default)",
        redacted: "gaps_test.exe!SetProcessWindowStation(<window station>/<desktop>)",
        datum: &["WinSta0"],
    },
    // The ids that are only numbers to a reader: the report gives each
    // its own, so two rows about one process still read as one.
    Planted {
        name: b"gaps_test.exe!OpenProcess(pid 918273645 thread 567890123 handle 0xfeedface session 30091)",
        redacted: "gaps_test.exe!OpenProcess(pid <pid ",
        datum: &["918273645", "567890123", "0xfeedface", "30091"],
    },
    // The screen, the language and the code page.
    Planted {
        name: b"gaps_test.exe!GetDeviceCaps(3440x1440, ar-SA, cp1251)",
        redacted: "gaps_test.exe!GetDeviceCaps(<screen>, <locale>, <code page>)",
        datum: &["3440x1440", "ar-SA", "cp1251"],
    },
    // A local SID: the machine's own id, with the RID kept.
    Planted {
        name: b"gaps_test.exe!RegQueryValue(registry:USER/S-1-5-21-1734926105-882431007-4095338211-1001/X)",
        redacted: "gaps_test.exe!RegQueryValue(registry:USER/S-1-5-21-<machine>-1001/X)",
        datum: &["1734926105-882431007"],
    },
    // A credential's name: which service and account the owner has.
    Planted {
        name: b"gaps_test.exe!CredReadW(git:https://majlis.example)",
        redacted: "gaps_test.exe!CredReadW(<credential>)",
        datum: &["majlis.example"],
    },
];

/// The account-name case. `gala` is this machine's boot user
/// (SECURITY "Accounts and logon"), and an account's name is known to
/// redaction by value and not by shape, so this row is the one that
/// says the machine's own values reached the report.
const ACCOUNT_NAME: &[u8] = b"gaps_test.exe!LogonUserW(WORKGROUP/gala)";
const ACCOUNT_REDACTED: &str = "gaps_test.exe!LogonUserW(WORKGROUP/<user>)";

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("gaps_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

/// Four arguments in the system-call convention (x64's r10, rdx, r8, r9;
/// ARM64's x0-x3), as `ledger_test` makes them: every volatile register
/// is the kernel's to change, which is what `clobber_abi` says, so the
/// next call in a loop does not find an argument register holding what
/// the last one left behind.
#[cfg(target_arch = "x86_64")]
fn raw_syscall4<const N: u32>(a: u64, b: u64, c: u64, d: u64) -> NtStatus {
    let status: u64;
    // SAFETY: GalaRecordMissing reads `a` for `b` bytes and returns a
    // status in rax; the pointer is a slice this program owns.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") u64::from(N) => status,
            inlateout("r10") a => _,
            inlateout("rdx") b => _,
            inlateout("r8") c => _,
            inlateout("r9") d => _,
            clobber_abi("win64"),
            options(nostack)
        )
    };
    status as NtStatus
}

#[cfg(target_arch = "aarch64")]
fn raw_syscall4<const N: u32>(a: u64, b: u64, c: u64, d: u64) -> NtStatus {
    let status: u64;
    // SAFETY: as x64's; the status comes in x0.
    unsafe {
        core::arch::asm!(
            "svc #{n}",
            n = const N,
            inlateout("x0") a => status,
            inlateout("x1") b => _,
            inlateout("x2") c => _,
            inlateout("x3") d => _,
            clobber_abi("C"),
            options(nostack)
        )
    };
    status as NtStatus
}

/// Records one gap under `name`.
fn record(name: &[u8]) -> NtStatus {
    raw_syscall4::<GALA_RECORD_MISSING>(
        name.as_ptr() as u64,
        name.len() as u64,
        WHAT_UNSUPPORTED,
        0,
    )
}

/// The report read whole. One report is at most
/// `gapreport::MAX_REPORT`; the buffer is static because a frame of
/// this size is not what a test program's stack is for.
static mut REPORT: [u8; 40 * 1024] = [0; 40 * 1024];

/// Reads report `id`, if the machine has it: how many bytes.
fn read_report(dir: Handle, id: u32) -> Option<usize> {
    let mut name = [0u16; 24];
    let mut digits = [0u8; 10];
    let (mut rest, mut len) = (id, 0);
    loop {
        digits[len] = b'0' + (rest % 10) as u8;
        len += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let mut n = 0;
    for i in (0..len).rev() {
        name[n] = u16::from(digits[i]);
        n += 1;
    }
    for b in b".json" {
        name[n] = u16::from(*b);
        n += 1;
    }
    let name = UnicodeString::new(&name[..n]);
    let attrs = ObjectAttributes::new(&name, dir, OBJ_CASE_INSENSITIVE);
    let (status, file, _) = open_file(&attrs, GENERIC_READ, SHARE_ALL, FILE);
    if status != STATUS_SUCCESS {
        return None;
    }
    // SAFETY: one thread, and the buffer is read back only through the
    // same raw pointer below.
    let buffer = unsafe { &mut *core::ptr::addr_of_mut!(REPORT) };
    let (status, read) = read_file(file, buffer, Some(0));
    close(file);
    (status == STATUS_SUCCESS).then_some(read)
}

/// Whether `text` holds `want`.
fn holds(text: &[u8], want: &str) -> bool {
    let want = want.as_bytes();
    text.len() >= want.len() && text.windows(want.len()).any(|at| at == want)
}

/// The `make` run: a gap for each kind, then an exit that is not a
/// clean one.
fn make() -> u32 {
    if !on_gala() {
        return 0;
    }
    for planted in PLANTED {
        if record(planted.name) != STATUS_SUCCESS {
            return 1;
        }
    }
    if record(ACCOUNT_NAME) != STATUS_SUCCESS {
        return 2;
    }
    print("gaps_test: gaps reported\r\n");
    MADE_GAPS
}

/// The `check` run: what the kernel wrote for the run before it.
fn check() -> Result<(), u32> {
    let mut c = Checks(0);
    if !on_gala() {
        return Ok(());
    }
    let path = wide!("\\??\\C:\\gala\\reports");
    let path = UnicodeString::new(&path);
    let attrs = ObjectAttributes::new(&path, Handle(0), OBJ_CASE_INSENSITIVE);
    let (status, dir, _) = open_file(&attrs, GENERIC_READ, SHARE_ALL, DIR);
    c.ok(status == STATUS_SUCCESS, status.into())?;

    // Every report the machine has: the planted datum may be in none of
    // them, and one of them is the `make` run's.
    let mut held = 0;
    let mut ours = 0;
    for id in 1..=MAX_REPORTS {
        let Some(read) = read_report(dir, id) else { continue };
        held += 1;
        // SAFETY: filled by `read_report` just now; one thread.
        let whole = unsafe { &*core::ptr::addr_of!(REPORT) };
        let text = &whole[..read];
        for planted in PLANTED {
            for datum in planted.datum {
                c.ok(!holds(text, datum), u64::from(id))?;
            }
        }
        if holds(text, "\"program\":\"gaps_test.exe\"") {
            ours = id;
            // The run it is of: the program, and the status it ended
            // with, which is why there is a report at all.
            c.ok(holds(text, "\"status\":\"0x00009a95\""), u64::from(id))?;
            c.ok(holds(text, "\"how\":\"exited with a status\""), u64::from(id))?;
            // Each planted row, in the form redaction left it: the row
            // is still there and still says which call it was.
            for planted in PLANTED {
                c.ok(holds(text, planted.redacted), u64::from(id))?;
            }
            // The account name, which redaction knows by value.
            c.ok(holds(text, ACCOUNT_REDACTED), u64::from(id))?;
            // And the report says what it took out of itself, so a
            // reader of a thin report knows why it is thin.
            c.ok(holds(text, "\"kind\":\"user name\""), u64::from(id))?;
            c.ok(holds(text, "\"kind\":\"ip address\""), u64::from(id))?;
            c.ok(holds(text, "\"values_left_out\":0"), u64::from(id))?;
            // The machine's shape, which says how big a machine the gap
            // was found on and never which machine.
            c.ok(holds(text, "\"cpus\":"), u64::from(id))?;
            c.ok(holds(text, "\"memory_mib\":"), u64::from(id))?;
        }
    }
    c.ok(held > 0, held)?;
    c.ok(ours > 0, u64::from(ours))?;
    close(dir);
    Ok(())
}

/// Whether this run's command line asks for the checking half.
fn checking() -> bool {
    // SAFETY: PEB+0x20 is ProcessParameters, whose CommandLine is a
    // UNICODE_STRING at +0x70 (+0x40 on 32-bit, which this program is
    // not built for).
    let cmd = unsafe {
        let pp = *(peb().add(0x20) as *const *const u8);
        let len = usize::from(*(pp.add(0x70) as *const u16)) / 2;
        core::slice::from_raw_parts(*(pp.add(0x78) as *const *const u16), len)
    };
    // The word, not an argument list: the two runs differ by one word,
    // and `args_test` is where the splitting rules are tested.
    let want = wide!("check");
    cmd.windows(want.len()).any(|at| at == want)
}

fn main() -> u32 {
    if !checking() {
        return make();
    }
    match check() {
        Ok(()) => {
            print("gaps_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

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
    write_file(stdout(), &b[..8 + len]);
}
