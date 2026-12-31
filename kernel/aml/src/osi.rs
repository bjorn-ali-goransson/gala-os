//! What gala answers as an operating system to the firmware's AML: the
//! _OSI strings Windows 11 answers, \_OS and \_REV.
//!
//! _OSI (ACPI 6.5, 5.7.2): Microsoft's "How to Identify the Windows
//! Version in ACPI by Using _OSI" (learn.microsoft.com, windows-hardware
//! drivers/acpi/winacpi-osi) lists one string per Windows version, says a
//! Windows answers 0xFFFFFFFF (Ones) for its own string and every earlier
//! version's, and that Windows supports _OSI only to identify its version:
//! any other string (feature strings, "Linux", "Darwin") is answered 0.
//! The pinned build is Windows 11 24H2; the newest string the page lists
//! is "Windows 2022" (Windows 11 22H2), so gala answers that one and all
//! before it (a string a later page adds for 24H2 belongs here when it is
//! published).

/// \_OS (5.7.3): the Windows NT family's name.
pub const OS_NAME: &[u8] = b"Microsoft Windows NT";

/// \_REV (5.7.4): 2, the ACPI 2.0 (and later) interpreter with 64-bit
/// integers.
pub const REVISION: u64 = 2;

/// The Revision opcode's answer: gala's interpreter, first version.
pub const INTERPRETER_REVISION: u64 = 1;

/// Microsoft's table, oldest first.
pub const WINDOWS: &[&[u8]] = &[
    b"Windows 2000",
    b"Windows 2001",
    b"Windows 2001 SP1",
    b"Windows 2001.1",
    b"Windows 2001 SP2",
    b"Windows 2001.1 SP1",
    b"Windows 2006",
    b"Windows 2006 SP1",
    b"Windows 2006.1",
    b"Windows 2009",
    b"Windows 2012",
    b"Windows 2013",
    b"Windows 2015",
    b"Windows 2016",
    b"Windows 2017",
    b"Windows 2017.2",
    b"Windows 2018",
    b"Windows 2018.2",
    b"Windows 2019",
    b"Windows 2020",
    b"Windows 2021",
    b"Windows 2022",
];

pub fn supported(s: &[u8]) -> bool {
    WINDOWS.contains(&s)
}

#[cfg(test)]
mod tests {
    #[test]
    fn windows_eleven_answers() {
        assert!(super::supported(b"Windows 2022"));
        assert!(super::supported(b"Windows 2009"));
        assert!(!super::supported(b"Linux"));
        assert!(!super::supported(b"Module Device"));
        assert!(!super::supported(b"Windows 2006 SP2"));
    }
}
