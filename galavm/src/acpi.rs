//! The ACPI tables galavm's machine has (ACPI specification 6.5: "Root
//! System Description Pointer", "Extended System Description Table",
//! "Multiple APIC Description Table", "Fixed ACPI Description Table"):
//! what the kernel reads of a machine's firmware (`kernel/src/boot/acpi.rs`)
//! and nothing more. The processors (MADT, one local APIC each) and the
//! ACPI PM timer (FADT, an I/O port, 32 bits) the kernel calibrates its
//! clocks against. No DSDT: gala interprets no AML.

/// The PM timer's I/O port (the PM1 block's timer register).
pub const PM_TIMER_PORT: u16 = 0x608;
/// The local APIC's MMIO base every processor sees.
pub const LAPIC_BASE: u32 = 0xfee0_0000;

const OEM_ID: &[u8; 6] = b"GALAVM";

fn checksum(b: &[u8]) -> u8 {
    0u8.wrapping_sub(b.iter().fold(0u8, |a, &x| a.wrapping_add(x)))
}

/// A table with its 36-byte header (signature, length, revision,
/// checksum, OEM fields) around `body`.
fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let len = 36 + body.len();
    let mut t = Vec::with_capacity(len);
    t.extend_from_slice(signature);
    t.extend_from_slice(&(len as u32).to_le_bytes());
    t.push(revision);
    t.push(0); // checksum, below
    t.extend_from_slice(OEM_ID);
    t.extend_from_slice(b"GALAVM  "); // OEM table id
    t.extend_from_slice(&1u32.to_le_bytes()); // OEM revision
    t.extend_from_slice(b"GALA"); // creator id
    t.extend_from_slice(&1u32.to_le_bytes()); // creator revision
    t.extend_from_slice(body);
    t[9] = checksum(&t);
    t
}

fn madt(cpus: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&LAPIC_BASE.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // flags: no 8259 pair
    for id in 0..cpus {
        // Type 0, length 8: processor UID, APIC id, flags (bit 0 enabled).
        b.extend_from_slice(&[0, 8, id as u8, id as u8]);
        b.extend_from_slice(&1u32.to_le_bytes());
    }
    table(b"APIC", 5, &b)
}

fn fadt() -> Vec<u8> {
    // The body after the header: 276 - 36 bytes, offsets below are the
    // table's (header included).
    let mut t = vec![0u8; 276];
    let mut put = |at: usize, bytes: &[u8]| t[at..at + bytes.len()].copy_from_slice(bytes);
    put(76, &u32::from(PM_TIMER_PORT).to_le_bytes()); // PM_TMR_BLK
    put(91, &[4]); // PM_TMR_LEN
    put(112, &(1u32 << 8).to_le_bytes()); // flags: TMR_VAL_EXT (32 bits)
    put(131, &[5]); // FADT minor version
    // X_PM_TMR_BLK: a Generic Address Structure: I/O space, 32 bits wide,
    // offset 0, dword access, the port.
    put(208, &[1, 32, 0, 3]);
    put(212, &u64::from(PM_TIMER_PORT).to_le_bytes());
    table(b"FACP", 6, &t[36..])
}

/// The tables laid out from guest-physical `base`: (the bytes, the RSDP's
/// offset in them). The RSDP comes first, 16-byte aligned with `base`.
pub fn build(base: u64, cpus: u32) -> (Vec<u8>, usize) {
    let madt = madt(cpus);
    let fadt = fadt();
    let xsdt_at = 48u64; // after the 36-byte RSDP, aligned
    let madt_at = xsdt_at + 36 + 16;
    let fadt_at = (madt_at + madt.len() as u64).next_multiple_of(8);
    let mut entries = Vec::new();
    entries.extend_from_slice(&(base + madt_at).to_le_bytes());
    entries.extend_from_slice(&(base + fadt_at).to_le_bytes());
    let xsdt = table(b"XSDT", 1, &entries);

    let mut rsdp = Vec::with_capacity(36);
    rsdp.extend_from_slice(b"RSD PTR ");
    rsdp.push(0); // checksum of the first 20 bytes
    rsdp.extend_from_slice(OEM_ID);
    rsdp.push(2); // revision: ACPI 2.0+, with an XSDT
    rsdp.extend_from_slice(&0u32.to_le_bytes()); // no RSDT
    rsdp.extend_from_slice(&36u32.to_le_bytes());
    rsdp.extend_from_slice(&(base + xsdt_at).to_le_bytes());
    rsdp.push(0); // extended checksum
    rsdp.extend_from_slice(&[0; 3]);
    rsdp[8] = checksum(&rsdp[..20]);
    rsdp[32] = checksum(&rsdp);

    let mut out = vec![0u8; (fadt_at as usize) + fadt.len()];
    out[..36].copy_from_slice(&rsdp);
    out[xsdt_at as usize..xsdt_at as usize + xsdt.len()].copy_from_slice(&xsdt);
    out[madt_at as usize..madt_at as usize + madt.len()].copy_from_slice(&madt);
    out[fadt_at as usize..].copy_from_slice(&fadt);
    (out, 0)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use kernel::boot::acpi;

    /// The kernel's own parsers read what galavm writes.
    #[test]
    fn the_kernel_reads_the_tables() {
        let base = 0x9_0000u64;
        let (bytes, rsdp_at) = super::build(base, 3);
        let at = |phys: u64| &bytes[(phys - base) as usize..];
        let (xsdt, is_xsdt) = acpi::parse_rsdp(&bytes[rsdp_at..]).unwrap();
        assert!(is_xsdt);
        let root = &at(xsdt)[..acpi::table_len(at(xsdt)).unwrap()];
        let tables: Vec<u64> = acpi::root_entries(root, true).unwrap().collect();
        assert_eq!(tables.len(), 2);
        let madt = &at(tables[0])[..acpi::table_len(at(tables[0])).unwrap()];
        assert_eq!(acpi::parse_madt(madt).unwrap().ids(), &[0, 1, 2]);
        let fadt = &at(tables[1])[..acpi::table_len(at(tables[1])).unwrap()];
        assert_eq!(
            acpi::parse_fadt(fadt),
            Some(acpi::PmTimer { port: super::PM_TIMER_PORT, bits32: true })
        );
    }
}
