//! The report's pure pieces: what is left out of the log, how the
//! stick's report volume is recognised, the reports' names and the
//! SMBIOS strings.

use super::*;
use std::string::String;
use std::vec;

fn redacted(line: &str) -> String {
    let mut out = vec![];
    redact(line.as_bytes(), &mut |b| out.extend_from_slice(b));
    String::from_utf8(out).unwrap()
}

#[test]
fn serial_numbers_and_mac_addresses_are_left_out() {
    assert_eq!(
        redacted(
            "disk: NVMe at 00:04.0 (NVMe 1.4), QEMU NVMe Ctrl serial gala-nvme0 firmware 9.1.0, namespace 1"
        ),
        "disk: NVMe at 00:04.0 (NVMe 1.4), QEMU NVMe Ctrl serial [left out] firmware 9.1.0, namespace 1"
    );
    // A serial with spaces in it, before "firmware".
    assert_eq!(redacted("x serial S4 ABC 12 firmware 1"), "x serial [left out] firmware 1");
    assert_eq!(redacted("usb serial 42"), "usb serial [left out]");
    assert_eq!(
        redacted("net: adapter 52:54:00:12:34:56 up, peer 0A-1b-2C-3d-4E-5f."),
        "net: adapter [MAC left out] up, peer [MAC left out]."
    );
    // Not addresses: a time, a longer hex run, the word in another one.
    for same in ["at 12:34:56", "id 0011:2233:4455:6677", "deserial x", "aa:bb:cc:dd:ee:ff0"] {
        assert_eq!(redacted(same), same);
    }
}

/// A disk with an xorriso-like hybrid layout: a protective MBR entry,
/// an appended FAT32 partition in the MBR and the GPT.
fn disk() -> Vec<[u8; 512]> {
    let mut d = vec![[0u8; 512]; 64];
    let m = &mut d[0];
    m[440..444].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    m[446 + 4] = 0xee;
    m[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    m[446 + 12..446 + 16].copy_from_slice(&63u32.to_le_bytes());
    m[462 + 4] = 0x0c;
    m[462 + 8..462 + 12].copy_from_slice(&40u32.to_le_bytes());
    m[462 + 12..462 + 16].copy_from_slice(&20u32.to_le_bytes());
    m[510] = 0x55;
    m[511] = 0xaa;
    let h = &mut d[1];
    h[..8].copy_from_slice(b"EFI PART");
    h[72..80].copy_from_slice(&2u64.to_le_bytes());
    h[80..84].copy_from_slice(&8u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    // Entry 0: an ESP at 4..=9; entry 3: the same partition as the MBR's.
    let e = &mut d[2];
    e[0] = 0x28;
    e[32..40].copy_from_slice(&4u64.to_le_bytes());
    e[40..48].copy_from_slice(&9u64.to_le_bytes());
    let e = &mut d[2][384..];
    e[0] = 0xa2;
    e[32..40].copy_from_slice(&40u64.to_le_bytes());
    e[40..48].copy_from_slice(&59u64.to_le_bytes());
    // The volume.
    let v = &mut d[40];
    v[22] = 0;
    v[66] = 0x29;
    v[67..71].copy_from_slice(&0x1234_abcdu32.to_le_bytes());
    v[71..82].copy_from_slice(LABEL);
    v[510] = 0x55;
    v[511] = 0xaa;
    d
}

#[test]
fn the_report_volume_is_found_by_its_partition_id_and_label() {
    let d = disk();
    let mut parts = vec![];
    let sig = partitions(
        &d[0],
        64,
        |s, b| -> Result<(), ()> {
            *b = d[s as usize];
            Ok(())
        },
        |p| parts.push(p),
    )
    .unwrap();
    assert_eq!(sig, Some(0xdead_beef));
    assert_eq!(
        parts,
        [
            Part { start: 40, sectors: 20 },
            Part { start: 4, sectors: 6 },
            Part { start: 40, sectors: 20 }
        ]
    );
    assert!(is_report_volume(&d[40], 0x1234_abcd));
    assert!(!is_report_volume(&d[40], 0x1234_abce));
    let mut other = d[40];
    other[71..82].copy_from_slice(b"NO NAME    ");
    assert!(!is_report_volume(&other, 0x1234_abcd));
    // A partition past the disk's end is left out; no signature, no table.
    let mut parts = vec![];
    partitions(
        &d[0],
        50,
        |s, b| -> Result<(), ()> {
            *b = d[s as usize];
            Ok(())
        },
        |p| parts.push(p),
    )
    .unwrap();
    assert_eq!(parts, [Part { start: 4, sectors: 6 }]);
    assert_eq!(partitions(&[0u8; 512], 64, |_, _| -> Result<(), ()> { Ok(()) }, |_| {}), Ok(None));
}

#[test]
fn report_names_are_numbered() {
    let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    assert_eq!(report_number(&units("report-12.txt")), Some(12));
    assert_eq!(report_number(&units("REPORT-3.TXT")), Some(3));
    for not in ["report-.txt", "report-x.txt", "README.txt", "report-1.txt.bak"] {
        assert_eq!(report_number(&units(not)), None, "{not}");
    }
}

#[test]
fn smbios_structures_and_their_strings_are_read() {
    let mut t = vec![];
    // Type 0: vendor 1, version 2, date 3.
    t.extend_from_slice(&[0, 0x12, 0, 0, 1, 2, 0, 0, 3]);
    t.extend_from_slice(&[0; 9]);
    t.extend_from_slice(b"Vendor\0V1.0\x0001/02/2026\0\0");
    // Type 1 with no strings.
    t.extend_from_slice(&[1, 8, 1, 0, 0, 0, 0, 0, 0, 0]);
    t.extend_from_slice(&[127, 4, 2, 0, 0, 0]);
    let mut seen = vec![];
    smbios_structures(&t, |ty, f, s| {
        let strings: Vec<String> = [4usize, 5, 8]
            .iter()
            .map(|&i| String::from_utf8_lossy(s(f.get(i).copied().unwrap_or(0))).into_owned())
            .collect();
        seen.push((ty, strings));
    });
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0], (0, vec!["Vendor".into(), "V1.0".into(), "01/02/2026".into()]));
    assert_eq!(seen[1].0, 1);
    assert_eq!(seen[1].1[0], "");
    assert_eq!(seen[2].0, 127);
}

#[test]
fn the_log_is_kept_from_when_it_is_turned_on() {
    capture(b"not kept\n");
    enable();
    capture(b"line one\n");
    capture_fmt(format_args!("line {}\n", "two"));
    assert!(grow());
    capture(b"line three serial X1 firmware 2\n");
    let mut log = vec![];
    copy_log(&mut log).unwrap();
    // Other tests' lines may come between (the capture is the kernel's).
    let mut t = Text::new();
    assert_eq!(put_log(&mut t, &log, |l| l.starts_with(b"line ") || l.starts_with(b"not kept")), 3);
    assert_eq!(t.bytes, b"line one\nline two\nline three serial [left out] firmware 2\n");
}
