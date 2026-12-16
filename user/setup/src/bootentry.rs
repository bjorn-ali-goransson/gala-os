//! The firmware's boot entry for gala's loader (ROADMAP IN step 3;
//! ARCHITECTURE "Installing gala onto a disk"), as Windows' BCDBoot makes
//! one for its boot manager: a `Boot####` variable holding an
//! EFI_LOAD_OPTION that names the loader by the EFI system partition it is
//! on and its path there, put first in `BootOrder` ("By default, this
//! entry is placed as the first item in the boot list", Microsoft's
//! BCDBoot documentation; an entry of gala's that is there already is
//! reused and moved first, as BCDBoot moves its own).
//!
//! Written from the UEFI specification (2.10): 3.1.3 Load Options
//! (EFI_LOAD_OPTION: Attributes, FilePathListLength, Description, the
//! device path list, no OptionalData), 3.3 Globally Defined Variables
//! (Boot####: four upper-case hex digits; BootOrder: an array of UINT16;
//! both non-volatile with boot-service and runtime access), 10.3.5.1 the
//! Hard Drive media device path (type 4, subtype 1, 42 bytes: partition
//! number, start and size in LBAs, the GPT partition's GUID, MBRType 2
//! for GPT, SignatureType 2 for a GUID), 10.3.5.4 the File Path media
//! device path (type 4, subtype 4: a NUL-terminated UTF-16 path with
//! backslashes) and the End of Entire Device Path node (0x7f, 0xff, 4).
//! Firmware expands such a short-form path (one that starts at the hard
//! drive node) by finding the partition with that GUID (3.1.2).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// EFI_GLOBAL_VARIABLE's namespace, as the Windows functions take it.
pub const GLOBAL: &str = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
/// NV | BS | RT: what Boot#### and BootOrder are written with.
pub const ATTRIBUTES: u32 = 7;
/// LOAD_OPTION_ACTIVE.
pub const ACTIVE: u32 = 1;
/// The description the firmware's boot menu shows.
pub const DESCRIPTION: &str = "gala";
/// ERROR_ENVVAR_NOT_FOUND: no such variable.
pub const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
/// ERROR_INVALID_FUNCTION: a machine without UEFI variables.
pub const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_INVALID_DATA: u32 = 13;

/// Where the loader is: the EFI system partition (its number, first LBA,
/// length in LBAs and GPT partition GUID, as the partition entry has it)
/// and the loader's path in it (`\EFI\gala\BOOTX64.EFI`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub partition: u32,
    pub start_lba: u64,
    pub size_lba: u64,
    pub guid: [u8; 16],
    pub path: String,
}

/// The device path list naming `t`: a hard drive node, a file path node,
/// the end node.
pub fn device_path(t: &Target) -> Vec<u8> {
    let mut p = Vec::new();
    // Hard Drive media device path.
    p.extend_from_slice(&[4, 1]);
    p.extend_from_slice(&42u16.to_le_bytes());
    p.extend_from_slice(&t.partition.to_le_bytes());
    p.extend_from_slice(&t.start_lba.to_le_bytes());
    p.extend_from_slice(&t.size_lba.to_le_bytes());
    p.extend_from_slice(&t.guid);
    p.push(2); // MBRType: a GUID partition table.
    p.push(2); // SignatureType: a GUID.
    // File Path media device path.
    let path: Vec<u16> = t.path.encode_utf16().chain(core::iter::once(0)).collect();
    p.extend_from_slice(&[4, 4]);
    p.extend_from_slice(&((4 + 2 * path.len()) as u16).to_le_bytes());
    for u in path {
        p.extend_from_slice(&u.to_le_bytes());
    }
    // End of Entire Device Path.
    p.extend_from_slice(&[0x7f, 0xff, 4, 0]);
    p
}

/// The EFI_LOAD_OPTION for `t`: active, described as `description`.
pub fn load_option(t: &Target, description: &str) -> Vec<u8> {
    let path = device_path(t);
    let mut o = Vec::new();
    o.extend_from_slice(&ACTIVE.to_le_bytes());
    o.extend_from_slice(&(path.len() as u16).to_le_bytes());
    for u in description.encode_utf16().chain(core::iter::once(0)) {
        o.extend_from_slice(&u.to_le_bytes());
    }
    o.extend_from_slice(&path);
    o
}

/// An EFI_LOAD_OPTION's device path list (None: not a load option).
pub fn option_path(o: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes([*o.get(4)?, *o.get(5)?]));
    let mut at = 6;
    while (*o.get(at)?, *o.get(at + 1)?) != (0, 0) {
        at += 2;
    }
    o.get(at + 2..at + 2 + len)
}

/// `Boot####` for option `n`.
pub fn boot_name(n: u16) -> String {
    format!("Boot{n:04X}")
}

/// BootOrder's options.
pub fn order(raw: &[u8]) -> Vec<u16> {
    raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

/// `n` first, then the others as they were (without `n`).
pub fn first(n: u16, order: &[u16]) -> Vec<u8> {
    core::iter::once(n)
        .chain(order.iter().copied().filter(|&o| o != n))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The firmware's variables, as an install reaches them (Windows'
/// GetFirmwareEnvironmentVariableExW and SetFirmwareEnvironmentVariableExW
/// on gala and Windows, a store in memory in the host tests). Errors are
/// Windows error codes.
pub trait Variables {
    /// Reads `name` of namespace `guid` into `buf`: its size.
    fn get(&mut self, name: &str, guid: &str, buf: &mut [u8]) -> Result<usize, u32>;
    /// Writes `name` of `guid` with `attributes`.
    fn set(&mut self, name: &str, guid: &str, data: &[u8], attributes: u32) -> Result<(), u32>;
}

/// What `create` did: the option's number, whether an option of gala's
/// that was there was reused, and the boot order's length after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Created {
    pub number: u16,
    pub reused: bool,
    pub options: usize,
}

/// Why `create` stopped: the Windows error and the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub error: u32,
    pub why: String,
}

fn refused(error: u32, why: String) -> Refused {
    Refused { error, why }
}

/// Reads a variable that may be missing (None), into a buffer of 4 KiB
/// (a boot option or order larger than that is not one gala writes or
/// compares with).
fn read<V: Variables>(v: &mut V, name: &str) -> Result<Option<Vec<u8>>, u32> {
    let mut buf = alloc::vec![0u8; 4096];
    match v.get(name, GLOBAL, &mut buf) {
        Ok(n) => {
            buf.truncate(n);
            Ok(Some(buf))
        }
        Err(ERROR_ENVVAR_NOT_FOUND) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The most option numbers looked at for one of gala's or a free one.
const SCAN: u16 = 0x100;

/// Makes the boot option for `t` and puts it first in BootOrder: an
/// existing option whose device path is the same is reused (rewritten
/// and moved first); otherwise the lowest free `Boot####` number is
/// taken. Nothing is written before every read is done; a failed write
/// of the option leaves BootOrder as it was.
pub fn create<V: Variables>(v: &mut V, t: &Target) -> Result<Created, Refused> {
    let option = load_option(t, DESCRIPTION);
    let path = device_path(t);
    let order_raw = match read(v, "BootOrder") {
        Ok(o) => o.unwrap_or_default(),
        Err(ERROR_INVALID_FUNCTION) => {
            return Err(refused(
                ERROR_INVALID_FUNCTION,
                String::from("this machine has no UEFI variables (booted by a BIOS?)"),
            ));
        }
        Err(e) => return Err(refused(e, format!("reading BootOrder failed (error {e})"))),
    };
    if order_raw.len() % 2 != 0 {
        return Err(refused(
            ERROR_INVALID_DATA,
            format!("BootOrder is {} bytes, not an array of options", order_raw.len()),
        ));
    }
    let order = order(&order_raw);
    // gala's own option, if one is there: among those BootOrder names,
    // then among the others from Boot0000 up, until the first free number,
    // which is taken otherwise.
    let mut mine = None;
    let mut free = None;
    let is_mine = |o: &[u8]| option_path(o) == Some(&path[..]);
    for &n in &order {
        match read(v, &boot_name(n)) {
            Ok(Some(o)) if is_mine(&o) => {
                mine = Some(n);
                break;
            }
            Ok(_) => {}
            Err(e) => {
                return Err(refused(e, format!("reading {} failed (error {e})", boot_name(n))));
            }
        }
    }
    if mine.is_none() {
        for n in (0..SCAN).filter(|n| !order.contains(n)) {
            match read(v, &boot_name(n)) {
                Ok(Some(o)) if is_mine(&o) => {
                    mine = Some(n);
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    free = Some(n);
                    break;
                }
                Err(e) => {
                    return Err(refused(e, format!("reading {} failed (error {e})", boot_name(n))));
                }
            }
        }
    }
    let (number, reused) = match (mine, free) {
        (Some(n), _) => (n, true),
        (None, Some(n)) => (n, false),
        (None, None) => {
            return Err(refused(
                ERROR_INVALID_DATA,
                format!("no free boot option number below {SCAN:04X}"),
            ));
        }
    };
    let name = boot_name(number);
    v.set(&name, GLOBAL, &option, ATTRIBUTES)
        .map_err(|e| refused(e, format!("writing {name} failed (error {e})")))?;
    let new_order = first(number, &order);
    v.set("BootOrder", GLOBAL, &new_order, ATTRIBUTES).map_err(|e| {
        refused(e, format!("{name} written, but writing BootOrder failed (error {e})"))
    })?;
    Ok(Created { number, reused, options: new_order.len() / 2 })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use alloc::vec;

    /// A store of variables in memory (only EFI_GLOBAL_VARIABLE's).
    #[derive(Default)]
    pub(crate) struct Store {
        pub(crate) vars: BTreeMap<String, (Vec<u8>, u32)>,
        /// No UEFI variables at all (a BIOS machine).
        pub(crate) bios: bool,
        /// A write of this name fails with this error.
        pub(crate) failing: Option<(String, u32)>,
        pub(crate) writes: Vec<String>,
    }

    impl Variables for Store {
        fn get(&mut self, name: &str, guid: &str, buf: &mut [u8]) -> Result<usize, u32> {
            assert_eq!(guid, GLOBAL);
            if self.bios {
                return Err(ERROR_INVALID_FUNCTION);
            }
            let (data, _) = self.vars.get(name).ok_or(ERROR_ENVVAR_NOT_FOUND)?;
            if data.len() > buf.len() {
                return Err(122);
            }
            buf[..data.len()].copy_from_slice(data);
            Ok(data.len())
        }
        fn set(&mut self, name: &str, guid: &str, data: &[u8], attributes: u32) -> Result<(), u32> {
            assert_eq!(guid, GLOBAL);
            if self.bios {
                return Err(ERROR_INVALID_FUNCTION);
            }
            if let Some((n, e)) = &self.failing
                && n == name
            {
                return Err(*e);
            }
            self.writes.push(name.to_string());
            self.vars.insert(name.to_string(), (data.to_vec(), attributes));
            Ok(())
        }
    }

    pub(crate) fn target() -> Target {
        Target {
            partition: 1,
            start_lba: 2048,
            size_lba: 239_616 - 2048,
            guid: [7; 16],
            path: String::from("\\EFI\\gala\\BOOTX64.EFI"),
        }
    }

    #[test]
    fn a_load_option_is_laid_out_as_the_specification_says() {
        let o = load_option(&target(), "gala");
        assert_eq!(&o[0..4], &1u32.to_le_bytes());
        let path = option_path(&o).unwrap();
        assert_eq!(u16::from_le_bytes([o[4], o[5]]) as usize, path.len());
        // "gala" and its NUL.
        assert_eq!(&o[6..16], &[b'g', 0, b'a', 0, b'l', 0, b'a', 0, 0, 0]);
        // The hard drive node: 42 bytes, partition 1 at LBA 2048, its GUID,
        // GPT and GUID signature.
        assert_eq!(&path[0..4], &[4, 1, 42, 0]);
        assert_eq!(&path[4..8], &1u32.to_le_bytes());
        assert_eq!(&path[8..16], &2048u64.to_le_bytes());
        assert_eq!(&path[16..24], &(239_616u64 - 2048).to_le_bytes());
        assert_eq!(&path[24..40], &[7; 16]);
        assert_eq!(&path[40..42], &[2, 2]);
        // The file path node: 4 + 2 * 22 ("\EFI\gala\BOOTX64.EFI" and NUL).
        assert_eq!(&path[42..46], &[4, 4, 48, 0]);
        assert_eq!(&path[46..48], &[b'\\', 0]);
        // The end.
        assert_eq!(&path[path.len() - 4..], &[0x7f, 0xff, 4, 0]);
        assert_eq!(path.len(), 42 + 48 + 4);
        assert_eq!(boot_name(0x1a), "Boot001A");
    }

    #[test]
    fn the_option_takes_a_free_number_and_goes_first() {
        let mut s = Store::default();
        s.vars.insert("BootOrder".into(), (vec![1, 0, 0, 0, 2, 0], 7));
        for n in 0..3 {
            s.vars.insert(
                boot_name(n),
                (load_option(&Target { partition: 9, ..target() }, "other"), 7),
            );
        }
        let c = create(&mut s, &target()).unwrap();
        assert_eq!(c, Created { number: 3, reused: false, options: 4 });
        assert_eq!(s.vars["BootOrder"].0, vec![3, 0, 1, 0, 0, 0, 2, 0]);
        assert_eq!(s.vars["Boot0003"], (load_option(&target(), "gala"), 7));
        assert_eq!(s.writes, ["Boot0003", "BootOrder"]);
        // Again: the same option is found, rewritten and stays first.
        let c = create(&mut s, &target()).unwrap();
        assert_eq!(c, Created { number: 3, reused: true, options: 4 });
        assert_eq!(s.vars["BootOrder"].0, vec![3, 0, 1, 0, 0, 0, 2, 0]);
        // An option of gala's further down the order is moved first.
        s.vars.insert("BootOrder".into(), (vec![1, 0, 3, 0, 0, 0], 7));
        let c = create(&mut s, &target()).unwrap();
        assert_eq!((c.number, c.reused), (3, true));
        assert_eq!(s.vars["BootOrder"].0, vec![3, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn a_hole_in_the_numbers_is_taken_and_no_order_is_an_empty_one() {
        let mut s = Store::default();
        s.vars.insert(boot_name(0), (load_option(&Target { partition: 9, ..target() }, "x"), 7));
        s.vars.insert(boot_name(2), (load_option(&Target { partition: 8, ..target() }, "y"), 7));
        let c = create(&mut s, &target()).unwrap();
        assert_eq!(c, Created { number: 1, reused: false, options: 1 });
        assert_eq!(s.vars["BootOrder"].0, vec![1, 0]);
    }

    #[test]
    fn refusals_say_why_and_leave_the_order() {
        let mut bios = Store { bios: true, ..Store::default() };
        let r = create(&mut bios, &target()).unwrap_err();
        assert_eq!(r.error, ERROR_INVALID_FUNCTION);
        let mut s = Store::default();
        s.vars.insert("BootOrder".into(), (vec![0, 0], 7));
        s.failing = Some(("Boot0001".into(), 1314));
        let r = create(&mut s, &target()).unwrap_err();
        assert_eq!(r, Refused { error: 1314, why: "writing Boot0001 failed (error 1314)".into() });
        assert_eq!(s.vars["BootOrder"].0, vec![0, 0]);
        let mut odd = Store::default();
        odd.vars.insert("BootOrder".into(), (vec![0, 0, 1], 7));
        assert_eq!(create(&mut odd, &target()).unwrap_err().error, ERROR_INVALID_DATA);
    }
}
