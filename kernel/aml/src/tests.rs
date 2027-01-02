//! The interpreter against tables compiled from gala's own ASL
//! (fixtures/*.asl, iasl) and against hand-assembled AML for what a
//! compiler will not write (broken, endless or hostile code).

use crate::namespace::{PciAddress, space};
use crate::platform::{Platform, Refused};
use crate::value::Value;
use crate::{ErrorKind, Interpreter, ROOT};
use std::collections::BTreeMap;
use std::vec::Vec;

#[derive(Default)]
struct Model {
    /// The index/data pair at 0x10c/0x10d reaches a register file of
    /// its own (as a chip's indexed registers do).
    index: u64,
    indexed: BTreeMap<u64, u8>,
    /// Each byte of each space (PCI: segment/bus/device/function in the
    /// high bits of the key).
    bytes: BTreeMap<(u8, u64), u8>,
    log: Vec<(bool, u8, u64, u8, u64)>,
    debug: Vec<Vec<u8>>,
    slept_ms: u64,
    /// The EmbeddedControl space: the EC driver over gala's model of an
    /// EC's firmware (crate::ec), when a test gives one.
    ec: Option<crate::ec::Ec<crate::ec::model::Model>>,
}

fn key(space: u8, address: u64, pci: Option<PciAddress>) -> u64 {
    match pci {
        Some(p) => {
            (u64::from(p.bus) << 24 | u64::from(p.device) << 19 | u64::from(p.function) << 16)
                | address
        }
        None if space == space::PCI_CONFIG => u64::MAX,
        None => address,
    }
}

impl Platform for Model {
    fn read(
        &mut self,
        space: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
    ) -> Result<u64, Refused> {
        let k = key(space, address, pci);
        if space == space::EMBEDDED_CONTROL {
            let ec = self.ec.as_mut().ok_or(Refused)?;
            return ec.read_bits(address, width).map_err(|_| Refused);
        }
        if space == space::SYSTEM_IO && address == 0x10d {
            let v = u64::from(*self.indexed.get(&self.index).unwrap_or(&0));
            self.log.push((false, space, k, width, v));
            return Ok(v);
        }
        let mut v = 0;
        for i in 0..u64::from(width / 8) {
            v |= u64::from(*self.bytes.get(&(space, k + i)).unwrap_or(&0)) << (8 * i);
        }
        self.log.push((false, space, k, width, v));
        Ok(v)
    }

    fn write(
        &mut self,
        space: u8,
        address: u64,
        pci: Option<PciAddress>,
        width: u8,
        value: u64,
    ) -> Result<(), Refused> {
        let k = key(space, address, pci);
        if space == space::EMBEDDED_CONTROL {
            let ec = self.ec.as_mut().ok_or(Refused)?;
            return ec.write_bits(address, width, value).map_err(|_| Refused);
        }
        if space == space::SYSTEM_IO && address == 0x10c {
            self.index = value;
        }
        if space == space::SYSTEM_IO && address == 0x10d {
            self.indexed.insert(self.index, value as u8);
            self.log.push((true, space, k, width, value));
            return Ok(());
        }
        for i in 0..u64::from(width / 8) {
            self.bytes.insert((space, k + i), (value >> (8 * i)) as u8);
        }
        self.log.push((true, space, k, width, value));
        Ok(())
    }

    fn stall_us(&mut self, _us: u64) {}

    fn sleep_ms(&mut self, ms: u64) {
        self.slept_ms += ms;
    }

    fn timer_100ns(&mut self) -> u64 {
        42
    }

    fn debug(&mut self, text: &[u8]) {
        self.debug.push(text.to_vec());
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/fixtures/{name}.aml", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn loaded(name: &str) -> Interpreter<Model> {
    let mut it = Interpreter::new(Model::default()).unwrap();
    let s = it.load_table(&fixture(name)).unwrap();
    assert!(s.checksum_ok);
    assert_eq!(s.errors, 0, "{name}: {:?}", it.last_errors().collect::<Vec<_>>());
    it
}

fn eval(it: &mut Interpreter<Model>, path: &str) -> Value {
    it.evaluate(path, &mut [])
        .unwrap_or_else(|e| panic!("{path}: {e:?}"))
        .unwrap_or_else(|| panic!("{path} missing"))
}

fn ints(v: &Value) -> Vec<u64> {
    let Value::Package(p) = v else { panic!("not a package: {v:?}") };
    p.iter().map(|e| e.as_integer().unwrap_or(u64::MAX - 1)).collect()
}

fn elem(v: &Value, i: usize) -> &Value {
    let Value::Package(p) = v else { panic!("not a package: {v:?}") };
    &p[i]
}

fn s(b: &[u8]) -> Value {
    Value::String(b.to_vec())
}

#[test]
fn arithmetic_and_logic() {
    let mut it = loaded("ops");
    assert_eq!(ints(&eval(&mut it, "ARIT")), [12, 36, 30, 7, 2, 7, 2]);
    assert_eq!(
        ints(&eval(&mut it, "BITS")),
        [0x30, 0xff, 0xf0, 16, 16, 8, 8, 0, !0x0f, u64::MAX, u64::MAX]
    );
    assert_eq!(eval(&mut it, "LOGI"), Value::Integer(0x1fd));
    assert_eq!(it.evaluate("LOOP", &mut [Value::Integer(100)]).unwrap(), Some(Value::Integer(25)));
    assert_eq!(
        it.evaluate("FACT", &mut [Value::Integer(10)]).unwrap(),
        Some(Value::Integer(3_628_800))
    );
}

#[test]
fn conversions_and_strings() {
    let mut it = loaded("ops");
    let v = eval(&mut it, "CONV");
    assert_eq!(elem(&v, 0), &Value::Integer(123));
    assert_eq!(elem(&v, 1), &Value::Integer(0x1f));
    assert_eq!(elem(&v, 2), &Value::Buffer(vec![1, 2, 0, 0, 0, 0, 0, 0]));
    assert_eq!(elem(&v, 3), &s(b"42"));
    assert_eq!(elem(&v, 4), &s(b"00000000000000AB"));
    assert_eq!(elem(&v, 5), &s(b"AB"));
    assert_eq!(elem(&v, 6), &s(b"abcd"));
    assert_eq!(elem(&v, 7), &Value::Buffer(vec![1, 2]));
    assert_eq!(elem(&v, 8), &Value::Buffer(vec![1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(elem(&v, 9), &Value::Integer(0x1234));
    assert_eq!(elem(&v, 10), &Value::Integer(1234));
    assert_eq!(elem(&v, 11), &s(b"cde"));
    assert_eq!(ints(&v)[12..], [5, 4, 4]);
}

#[test]
fn references_and_stores() {
    let mut it = loaded("ops");
    let v = eval(&mut it, "REFS");
    assert_eq!(elem(&v, 0), &s(b"two"));
    assert_eq!(ints(&v)[1..], [5, 0x33, 0x1234, 2, 1, 4, 8]);
    assert_eq!(eval(&mut it, "BUF1"), Value::Buffer(vec![1, 2, 0x33, 4]));
    let v = eval(&mut it, "STOR");
    assert_eq!(elem(&v, 0), &Value::Integer(0x55));
    assert_eq!(elem(&v, 1), &Value::Integer(0x77));
    assert_eq!(elem(&v, 2), &s(b"0000000000000041"));
    assert_eq!(elem(&v, 3), &Value::Integer(3));
    assert_eq!(elem(&v, 4), &s(b"x"));
    assert_eq!(eval(&mut it, "CNT"), Value::Integer(0x55));
    assert_eq!(eval(&mut it, "ALIS"), Value::Integer(0x77));
}

#[test]
fn buffer_fields() {
    let mut it = loaded("ops");
    let before = it.ns.len();
    let v = eval(&mut it, "FLDS");
    assert_eq!(ints(&v)[..3], [0x4433_2211, 0x77, 0x21]);
    assert_eq!(elem(&v, 3), &Value::Buffer(vec![0x11, 0x22, 0x33, 0x44, 0xef, 0xbe, 0x77, 0x08]));
    // The method's own names are gone once it returned.
    assert_eq!(it.ns.len(), before);
    assert_eq!(eval(&mut it, "SER"), Value::Integer(5));
    assert_eq!(it.ns.len(), before);
}

#[test]
fn windows_answers() {
    let mut it = loaded("ops");
    let v = eval(&mut it, "OSIQ");
    assert_eq!(elem(&v, 0), &Value::Integer(3));
    assert_eq!(elem(&v, 1), &s(b"Microsoft Windows NT"));
    assert_eq!(elem(&v, 2), &Value::Integer(2));
    let asked: Vec<_> = it.osi_queries().iter().map(|q| (q.text().to_vec(), q.answer)).collect();
    assert_eq!(asked[0], (b"Windows 2009".to_vec(), true));
    assert_eq!(asked[2], (b"Linux".to_vec(), false));
}

#[test]
fn match_sync_debug_notify() {
    let mut it = loaded("ops");
    assert_eq!(ints(&eval(&mut it, "MTCH")), [1, 3, u64::MAX]);
    let v = ints(&eval(&mut it, "SYNC"));
    assert_eq!(v[..2], [0, 0]);
    assert_ne!(v[2], 0);
    eval(&mut it, "DBUG");
    assert_eq!(it.platform.debug, [b"debug text".to_vec()]);
    let n = it.take_notifications();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].value, 0x80);
    assert_eq!(format!("{}", it.ns.path(n[0].node)), "\\_SB_");
}

#[test]
fn errors_name_where() {
    let mut it = loaded("ops");
    let e = it.evaluate("MOD0", &mut []).unwrap_err();
    assert_eq!(e.kind, ErrorKind::DivideByZero);
    let m = e.method.unwrap();
    assert_eq!(format!("{}", it.ns.path(m)), "\\MOD0");
    assert_eq!(e.table, 0);
    assert!(e.offset > 36);
    assert_eq!(it.last_errors().count(), 1);
    // A name in a package is a reference; one never defined is its path.
    let v = eval(&mut it, "PKGN");
    assert!(matches!(elem(&v, 0), Value::Ref(_)));
    assert_eq!(it.evaluate("NOTH", &mut []).unwrap(), None);
}

#[test]
fn regions_and_fields() {
    let mut it = loaded("regions");
    eval(&mut it, "WRIT");
    let io = |it: &Interpreter<Model>, a: u64| {
        *it.platform.bytes.get(&(space::SYSTEM_IO, a)).unwrap_or(&0)
    };
    assert_eq!(io(&it, 0x100), 0xaa);
    assert_eq!(io(&it, 0x101), 0x55);
    assert_eq!(io(&it, 0x102), 0xf0);
    assert_eq!(
        [io(&it, 0x104), io(&it, 0x105), io(&it, 0x106), io(&it, 0x107)],
        [0x78, 0x56, 0x34, 0x12]
    );
    // A DWordAcc field written as one dword, WriteAsZeros around its bits.
    assert!(it.platform.log.iter().any(|&(w, sp, a, width, v)| w
        && sp == space::SYSTEM_IO
        && a == 0x108
        && width == 32
        && v == 0xff0));
    // The IndexField: the index register got the byte offset, the data
    // register the value; IFB (4 bits) preserved the rest of its byte.
    assert!(it.platform.log.iter().any(|&(w, _, a, _, v)| w && a == 0x10c && v == 2));
    assert!(it.platform.log.iter().any(|&(w, _, a, _, v)| w && a == 0x10d && v == 0x77));
    // The BankField: bank 1 selected, then its register.
    let bank =
        it.platform.log.iter().position(|&(w, _, a, _, v)| w && a == 0x10e && v == 1).unwrap();
    assert!(it.platform.log[bank..].iter().any(|&(w, _, a, _, v)| w && a == 0x10f && v == 0x99));
    // QWordAcc: one 64-bit write.
    assert!(it.platform.log.iter().any(|&(w, sp, a, width, _)| w
        && sp == space::SYSTEM_MEMORY
        && a == 0xfed0_0000
        && width == 64));
    // PCI_Config: 00:1f.0 (its _ADR), offset 0x60.
    let lpc = 0x1f << 19 | 0x60;
    assert_eq!(*it.platform.bytes.get(&(space::PCI_CONFIG, lpc)).unwrap(), 0x0b);
    let v = eval(&mut it, "READ");
    assert_eq!(ints(&v)[..7], [0xaa, 0x0f, 0x1234_5678, 0x1122_3344_5566_7788, 0x77, 0x99, 0x0b]);
    assert_eq!(elem(&v, 7), &Value::Buffer(vec![0; 16]));
    let e = it.evaluate("PAST", &mut []).unwrap_err();
    assert_eq!(e.kind, ErrorKind::RegionBounds);
}

#[test]
fn devices_initialize_in_order() {
    let mut it = loaded("devices");
    let s = it.initialize();
    let mut order = vec![1, 2, 3, 4, 5];
    order.resize(16, 0);
    assert_eq!(eval(&mut it, "ORDR"), Value::Buffer(order));
    assert_eq!(s.ini_run, 4);
    assert_eq!(s.ini_failed, 1);
    assert_eq!(s.devices, 6);
    let found = it.find_devices(b"PNP0C0A").unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(format!("{}", it.ns.path(found[0])), "\\_SB_.DEVA.DEVB");
    assert!(it.has_id(found[0], b"PNP0C0A").unwrap());
    let deva = it.find_devices(b"GALA0001").unwrap()[0];
    assert_eq!(it.status(deva).unwrap(), 0x0f);
}

#[test]
fn pci_routing_through_a_link() {
    let mut it = loaded("prt");
    it.platform.bytes.insert((space::PCI_CONFIG, 1 << 19 | 0x60), 0x80);
    it.evaluate("_PIC", &mut [Value::Integer(1)]).unwrap();
    let pci0 = it.find_devices(b"PNP0A03").unwrap()[0];
    let routes = it.pci_routing(pci0).unwrap();
    assert_eq!(routes.len(), 3);
    assert_eq!((routes[0].device, routes[0].pin, routes[1].index), (3, 0, 22));
    assert_eq!(routes[0].source, routes[2].source);
    let direct = it.pci_irq(&routes[1]).unwrap();
    assert_eq!((direct.gsi, direct.level, direct.active_low), (22, true, true));
    // Disabled (0x80): the first possible IRQ is set with _SRS, then read.
    let link = it.pci_irq(&routes[0]).unwrap();
    assert_eq!((link.gsi, link.level, link.active_low, link.assigned), (5, true, false, true));
    assert_eq!(*it.platform.bytes.get(&(space::PCI_CONFIG, 1 << 19 | 0x60)).unwrap(), 5);
    let again = it.pci_irq(&routes[0]).unwrap();
    assert_eq!((again.gsi, again.assigned), (5, false));
}

#[test]
fn power_devices() {
    let mut it = loaded("power");
    let s = it.initialize();
    assert_eq!(s.ini_run, 1);
    let lid = it.find_devices(b"PNP0C0D").unwrap()[0];
    // LID0's _INI said its state changed.
    let n = it.take_notifications();
    assert_eq!(n.len(), 1);
    assert_eq!((n[0].node, n[0].value), (lid, 0x80));
    assert_eq!(it.lid_open(lid).unwrap(), Some(false));
    let adapter = it.find_devices(b"ACPI0003").unwrap()[0];
    assert_eq!(it.power_source(adapter).unwrap(), Some(false));
    let bat = it.find_devices(b"PNP0C0A").unwrap()[0];
    assert_eq!(it.status(bat).unwrap() & crate::sta::BATTERY, crate::sta::BATTERY);
    let info = it.battery_info(bat).unwrap().unwrap();
    assert_eq!(
        info,
        crate::power::BatteryInfo {
            milliwatts: true,
            design: 50000,
            last_full: 40000,
            voltage: 11100,
            warning: 4000,
            low: 2000,
            extended: true,
        }
    );
    let st = it.battery_status(bat).unwrap().unwrap();
    assert_eq!(st.state, crate::power::state::DISCHARGING);
    assert_eq!((st.rate, st.remaining, st.voltage), (10000, 30000, 11100));
    // mAh at 11.1 V: 1000 mAh is 11100 mWh; unknown stays unknown.
    let mah = crate::power::BatteryInfo { milliwatts: false, ..info };
    assert_eq!(mah.to_milliwatts(1000), Some(11100));
    assert_eq!(mah.to_milliwatts(crate::power::UNKNOWN), None);
    // A lid with no _LID, a battery with neither _BIX nor _BIF.
    assert_eq!(it.lid_open(adapter).unwrap(), None);
    assert_eq!(it.battery_info(lid).unwrap(), None);
    // \_TTS then \_PTS say they ran.
    it.evaluate("\\_TTS", &mut [Value::Integer(5)]).unwrap();
    it.evaluate("\\_PTS", &mut [Value::Integer(5)]).unwrap();
    let said: Vec<String> =
        it.platform.debug.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect();
    assert_eq!(said[0], "gala SSDT: _TTS");
    assert_eq!(said[2], "gala SSDT: _PTS");
}

/// A Generic Event Device (fixtures/ged.asl): its interrupts from `_CRS`,
/// and `_EVT` with the one that came, which reads the event selector and
/// notifies the power button only when its bit says so.
#[test]
fn generic_event_device() {
    let mut it = loaded("ged");
    let ged = it.find_devices(b"ACPI0013").unwrap()[0];
    let pwrb = it.find_devices(b"PNP0C0C").unwrap()[0];
    let slpb = it.find_devices(b"PNP0C0E").unwrap()[0];
    let irqs = it.event_interrupts(ged).unwrap();
    assert_eq!(irqs.len(), 2);
    assert_eq!((irqs[0].list(), irqs[0].edge, irqs[0].extended), (&[41][..], true, true));
    assert_eq!((irqs[1].list(), irqs[1].edge), (&[42][..], false));
    // The selector says nothing: no Notify.
    assert!(it.generic_event(ged, 41).unwrap());
    assert!(it.take_notifications().is_empty());
    // A power button press.
    it.platform.bytes.insert((space::SYSTEM_MEMORY, 0x0908_0000), 2);
    assert!(it.generic_event(ged, 41).unwrap());
    let n = it.take_notifications();
    assert_eq!(n.iter().map(|n| (n.node, n.value)).collect::<Vec<_>>(), [(pwrb, 0x80)]);
    let read = it.platform.log.iter().filter(|l| !l.0 && l.2 == 0x0908_0000).count();
    assert_eq!(read, 2, "_EVT(41) reads the selector each time");
    assert!(it.generic_event(ged, 42).unwrap());
    let n = it.take_notifications();
    assert_eq!(n.iter().map(|n| (n.node, n.value)).collect::<Vec<_>>(), [(slpb, 0x80)]);
    // A device without _EVT or _CRS.
    assert!(!it.generic_event(pwrb, 41).unwrap());
    assert!(it.event_interrupts(pwrb).unwrap().is_empty());
}

/// A laptop's battery, AC adapter and lid behind an embedded controller
/// (fixtures/ec.asl, whose space the kernel's `ec=sim` fills the same
/// way): nothing read from the EC before `_REG(3, 1)`; then `_BST`,
/// `_PSR`, `_LID` and `_BIX` through RD_EC on the model, without a byte
/// the EC would lose; a query's `_Qxx` notifies the devices.
#[test]
fn a_battery_behind_an_embedded_controller() {
    use crate::ec::Ec;
    let mut it = Interpreter::new(Model::default()).unwrap();
    let mut ec = Ec::new(crate::ec::model::Model::new(3));
    ec.port.ram[0] = 0b110; // a battery, the lid open, off line
    ec.port.ram[1] = 1; // discharging
    ec.port.ram[2..4].copy_from_slice(&1000u16.to_le_bytes());
    ec.port.ram[4..6].copy_from_slice(&3000u16.to_le_bytes());
    ec.port.ram[6..8].copy_from_slice(&11100u16.to_le_bytes());
    ec.port.ram[8..10].copy_from_slice(&4000u16.to_le_bytes());
    ec.port.ram[10..12].copy_from_slice(&5000u16.to_le_bytes());
    it.platform.ec = Some(ec);
    let s = it.load_table(&fixture("ec")).unwrap();
    assert_eq!(s.errors, 0);
    let ecdev = it.find_devices(b"PNP0C09").unwrap()[0];
    let bat = it.find_devices(b"PNP0C0A").unwrap()[0];
    let adp = it.find_devices(b"ACPI0003").unwrap()[0];
    let lid = it.find_devices(b"PNP0C0D").unwrap()[0];
    // Before _REG: the firmware does not touch the EC.
    assert_eq!(it.status(bat).unwrap() & crate::sta::BATTERY, 0);
    assert_eq!(it.platform.ec.as_ref().unwrap().stats.reads, 0);
    it.call(ecdev, *b"_REG", &mut [Value::Integer(3), Value::Integer(1)]).unwrap();
    assert_eq!(it.status(bat).unwrap() & crate::sta::BATTERY, crate::sta::BATTERY);
    let st = it.battery_status(bat).unwrap().unwrap();
    assert_eq!((st.state, st.rate, st.remaining, st.voltage), (1, 10000, 30000, 11100));
    let info = it.battery_info(bat).unwrap().unwrap();
    assert_eq!((info.design, info.last_full), (50000, 40000));
    assert_eq!(it.power_source(adp).unwrap(), Some(false));
    assert_eq!(it.lid_open(lid).unwrap(), Some(true));
    // Every access went through the protocol without a lost byte.
    let e = it.platform.ec.as_ref().unwrap();
    assert!(e.stats.reads > 10);
    assert_eq!((e.port.overruns, e.port.underruns, e.port.strays, e.port.unknown), (0, 0, 0, 0));
    // The AC adapter plugged in: query 0x50, its _Q50.
    let ec = it.platform.ec.as_mut().unwrap();
    ec.port.ram[0] |= 1;
    ec.port.raise(0x50);
    assert!(ec.event_pending());
    assert_eq!(ec.query(), Ok(0x50));
    assert!(!ec.event_pending());
    it.call(ecdev, *b"_Q50", &mut []).unwrap().unwrap();
    let n = it.take_notifications();
    assert_eq!(n.iter().map(|n| (n.node, n.value)).collect::<Vec<_>>(), [(adp, 0x80), (bat, 0x80)]);
    assert_eq!(it.power_source(adp).unwrap(), Some(true));
}

// ---- Hand-assembled AML ------------------------------------------------

/// A DSDT around `body` (revision 2), its checksum right.
fn table(body: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(b"DSDT");
    t.extend_from_slice(&((36 + body.len()) as u32).to_le_bytes());
    t.push(2);
    t.push(0);
    t.extend_from_slice(b"GALA  TEST    ");
    t.extend_from_slice(&[0; 12]);
    assert_eq!(t.len(), 36);
    t.extend_from_slice(body);
    let sum = t.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

/// Method (name, args) { body }: one-byte package length when it fits.
fn method(name: &[u8; 4], args: u8, body: &[u8]) -> Vec<u8> {
    let len = 1 + 4 + 1 + body.len();
    let mut m = vec![0x14];
    if len < 0x3f {
        m.push(len as u8);
    } else {
        let len = len + 1;
        m.push(0x40 | (len & 0xf) as u8);
        m.push((len >> 4) as u8);
    }
    m.extend_from_slice(name);
    m.push(args);
    m.extend_from_slice(body);
    m
}

#[test]
fn endless_loops_end() {
    // While (One) {}
    let t = table(&method(b"SPIN", 0, &[0xa2, 0x02, 0x01]));
    let mut it = Interpreter::new(Model::default()).unwrap();
    it.load_table(&t).unwrap();
    let e = it.evaluate("SPIN", &mut []).unwrap_err();
    assert_eq!(e.kind, ErrorKind::LoopLimit);
    // While (One) { Sleep (1000) }: the sleeps are bounded by the budget.
    it.limits.loop_iterations = u64::MAX;
    let e = it.evaluate("SPIN", &mut []).unwrap_err();
    assert_eq!(e.kind, ErrorKind::StepBudget);
}

#[test]
fn recursion_ends() {
    // Method (DEEP) { DEEP () }
    let t = table(&method(b"DEEP", 0, b"DEEP"));
    let mut it = Interpreter::new(Model::default()).unwrap();
    it.load_table(&t).unwrap();
    let e = it.evaluate("DEEP", &mut []).unwrap_err();
    assert_eq!(e.kind, ErrorKind::TooDeep);
    // Operands nested past the depth limit: Add (Add (Add (...))).
    let mut body = vec![0xa4];
    body.extend(std::iter::repeat_n([0x72], 200).flatten());
    body.push(0x01);
    for _ in 0..200 {
        body.extend_from_slice(&[0x01, 0x00]);
    }
    let t = table(&method(b"NEST", 0, &body));
    it.load_table(&t).unwrap();
    assert_eq!(it.evaluate("NEST", &mut []).unwrap_err().kind, ErrorKind::TooDeep);
}

#[test]
fn a_broken_term_skips_only_its_scope() {
    // Scope (\_SB) { Device (DEV0) { <bad opcode> } Name (OKAY, 1) }, then
    // Name (LAST, 2) at the root.
    let dev = [0x5b, 0x82, 0x07, b'D', b'E', b'V', b'0', 0xf4, 0xf5];
    let mut sb = vec![0x10, 0, b'\\', b'_', b'S', b'B', b'_'];
    sb.extend_from_slice(&dev);
    sb.extend_from_slice(&[0x08, b'O', b'K', b'A', b'Y', 0x01]);
    sb[1] = (sb.len() - 1) as u8;
    let mut body = sb;
    body.extend_from_slice(&[0x08, b'L', b'A', b'S', b'T', 0x0a, 0x02]);
    let mut it = Interpreter::new(Model::default()).unwrap();
    let s = it.load_table(&table(&body)).unwrap();
    assert_eq!(s.errors, 1);
    let e = it.last_errors().next().copied().unwrap();
    assert_eq!(e.kind, ErrorKind::BadOpcode(0xf4));
    assert_eq!(e.offset, 36 + 7 + 7);
    assert_eq!(eval(&mut it, "\\_SB.OKAY"), Value::Integer(1));
    assert_eq!(eval(&mut it, "LAST"), Value::Integer(2));
    assert!(
        it.ns.lookup(ROOT, &crate::name::NamePath::parse_text("\\_SB.DEV0").unwrap()).is_some()
    );
}

#[test]
fn malformed_lengths_and_names() {
    let mut it = Interpreter::new(Model::default()).unwrap();
    // A package length past the table, a truncated name, a huge buffer.
    for body in [
        &[0x10, 0x3f, b'\\'][..],
        &[0x08, b'A', b'B'][..],
        &[0x08, b'B', b'U', b'F', b'F', 0x11, 0x06, 0x0c, 0xff, 0xff, 0xff, 0x7f][..],
        &[0x5b][..],
        &[0x14, 0x80][..],
    ] {
        let s = it.load_table(&table(body)).unwrap();
        assert_eq!(s.errors, 1, "{body:x?}");
    }
    assert!(it.load_table(&[0; 10]).is_err());
    let mut t = table(&[0x08, b'X', b'X', b'X', b'X', 0x01]);
    t[9] ^= 1;
    assert!(!it.load_table(&t).unwrap().checksum_ok);
}

/// Every fixture with bytes changed at random (a fixed seed): loading
/// and running every method must end without a panic.
#[test]
fn mutated_tables_never_panic() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for name in ["ops", "regions", "devices", "prt", "power", "ged", "ec"] {
        let original = fixture(name);
        for _ in 0..150 {
            let mut t = original.clone();
            for _ in 0..1 + next() % 6 {
                let i = 36 + (next() as usize) % (t.len() - 36);
                t[i] = next() as u8;
            }
            let mut it = Interpreter::new(Model::default()).unwrap();
            it.limits.steps = 20_000;
            if it.load_table(&t).is_err() {
                continue;
            }
            let mut methods = Vec::new();
            it.ns.walk(ROOT, |n, _| {
                if matches!(it.ns.object(n), Some(crate::Object::Method(_))) {
                    methods.push(n);
                }
                true
            });
            for m in methods {
                let _ = it.evaluate_node(m, &mut [Value::Integer(3), Value::Integer(1)]);
            }
            let _ = it.initialize();
        }
    }
}

/// The deepest nesting the default limits allow fits in 64 KiB of stack
/// (the kernel runs the interpreter on a thread with 124 KiB; Cargo.toml
/// builds this crate at opt-level 1 in test builds as in the kernel's).
/// `AML_STACK_KB` measures another size.
#[test]
fn the_limits_fit_a_kernel_stack() {
    let worst = || {
        // Method (DEEP) { While (One) { If (One) { Return (Add (1, DEEP (), )) } } }
        let body =
            [0xa2, 0x0c, 0x01, 0xa0, 0x09, 0x01, 0xa4, 0x72, 0x01, b'D', b'E', b'E', b'P', 0x00];
        let mut t = method(b"DEEP", 0, &body);
        let mut nest = vec![0xa4];
        nest.extend(std::iter::repeat_n([0x72], 200).flatten());
        nest.push(0x01);
        for _ in 0..200 {
            nest.extend_from_slice(&[0x01, 0x00]);
        }
        t.extend(method(b"NEST", 0, &nest));
        let mut it = Interpreter::new(Model::default()).unwrap();
        assert_eq!(it.load_table(&table(&t)).unwrap().errors, 0);
        assert_eq!(it.evaluate("DEEP", &mut []).unwrap_err().kind, ErrorKind::TooDeep);
        assert_eq!(it.evaluate("NEST", &mut []).unwrap_err().kind, ErrorKind::TooDeep);
    };
    std::thread::Builder::new()
        .stack_size(std::env::var("AML_STACK_KB").map_or(64, |v| v.parse().unwrap()) * 1024)
        .spawn(worst)
        .unwrap()
        .join()
        .unwrap();
}

/// The panel behind the EC (fixtures/ec.asl's GFX0.DD1F, appendix B):
/// `_BCL`'s two defaults and its levels, ascending and each once though
/// the table repeats one and lists them out of order; `_BCM` writes the
/// EC's BKLV, `_BQC` reads it; the brightness keys' queries notify the
/// panel 0x86 and 0x87.
#[test]
fn a_panel_behind_an_embedded_controller() {
    use crate::ec::Ec;
    let mut it = Interpreter::new(Model::default()).unwrap();
    let mut ec = Ec::new(crate::ec::model::Model::new(1));
    ec.port.ram[0x10] = 50;
    it.platform.ec = Some(ec);
    it.load_table(&fixture("ec")).unwrap();
    let ecdev = it.find_devices(b"PNP0C09").unwrap()[0];
    let mut panel = None;
    it.ns.walk(ROOT, |n, _| {
        if it.ns.child(n, *b"_BCL").is_some() {
            panel = Some(n);
        }
        true
    });
    let panel = panel.unwrap();
    // Before _REG: the level the table keeps itself.
    assert_eq!(it.brightness_now(panel).unwrap(), Some(50));
    it.call(ecdev, *b"_REG", &mut [Value::Integer(3), Value::Integer(1)]).unwrap();
    let b = it.brightness_levels(panel).unwrap().unwrap();
    assert_eq!((b.full_power, b.on_battery), (80, 40));
    assert_eq!(b.levels, [0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
    assert_eq!(it.brightness_now(panel).unwrap(), Some(50));
    assert!(it.set_brightness(panel, 70).unwrap());
    assert_eq!(it.platform.ec.as_ref().unwrap().port.ram[0x10], 70);
    assert_eq!(it.brightness_now(panel).unwrap(), Some(70));
    it.call(ecdev, *b"_Q53", &mut []).unwrap().unwrap();
    it.call(ecdev, *b"_Q54", &mut []).unwrap().unwrap();
    let n = it.take_notifications();
    assert_eq!(
        n.iter().map(|n| (n.node, n.value)).collect::<Vec<_>>(),
        [(panel, 0x86), (panel, 0x87)]
    );
}

/// Wake devices (fixtures/ec.asl; ACPI 6.5 7.3.13 `_PRW`, 7.3.1 `_DSW`,
/// 7.3.14 `_PSW`): each device with a `_PRW` found, its GPE, deepest
/// sleep state and power resources read; the lid's wake set through
/// `_DSW` (not its `_PSW`), the keyboard's through `_PSW`; a device with
/// neither needs its GPE alone.
#[test]
fn wake_devices() {
    use crate::power::{WakeEvent, WakeMethod};
    let mut it = loaded("ec");
    let path = |it: &Interpreter<Model>, n| std::format!("{}", it.ns.path(n));
    let found: Vec<String> = it.wake_devices().unwrap().into_iter().map(|n| path(&it, n)).collect();
    assert_eq!(found, ["\\_SB_.KBD1", "\\_SB_.SLPB", "\\_SB_.GWK0", "\\_SB_.LID0"]);
    let lid = it.find_devices(b"PNP0C0D").unwrap()[0];
    let kbd = it.find_devices(b"PNP0303").unwrap()[0];
    let slpb = it.find_devices(b"PNP0C0E").unwrap()[0];
    let w = it.wake_info(lid).unwrap().unwrap();
    assert_eq!((w.event, w.deepest), (WakeEvent::Gpe(0x17), 3));
    assert_eq!(w.resources.len(), 1);
    assert_eq!(path(&it, w.resources[0]), "\\_SB_.WKPR");
    let w = it.wake_info(kbd).unwrap().unwrap();
    assert_eq!((w.event, w.deepest, w.resources.len()), (WakeEvent::Gpe(0x18), 3, 0));
    let w = it.wake_info(slpb).unwrap().unwrap();
    assert_eq!((w.event, w.deepest), (WakeEvent::Gpe(0x19), 1));
    let bat = it.find_devices(b"PNP0C0A").unwrap()[0];
    assert_eq!(it.wake_info(bat).unwrap(), None);
    // The lid's power resource on, then its wake enabled for S3 (D3).
    let wkpr = it.wake_info(lid).unwrap().unwrap().resources[0];
    assert!(it.power_resource_on(wkpr).unwrap());
    assert_eq!(eval(&mut it, "\\_SB.WKPR._STA"), Value::Integer(1));
    assert!(!it.power_resource_on(lid).unwrap());
    assert_eq!(it.set_wake(lid, true, 3, 3).unwrap(), WakeMethod::Dsw);
    assert_eq!(eval(&mut it, "\\_SB.LID0.WAKE"), Value::Integer(1));
    assert_eq!(eval(&mut it, "\\_SB.LID0.DSWS"), Value::Integer(3));
    assert_eq!(it.set_wake(kbd, true, 3, 3).unwrap(), WakeMethod::Psw);
    assert_eq!(eval(&mut it, "\\_SB.KBD1.WAKE"), Value::Integer(1));
    assert_eq!(it.set_wake(slpb, true, 3, 3).unwrap(), WakeMethod::None);
    // Disabled after the wake.
    assert_eq!(it.set_wake(lid, false, 0, 0).unwrap(), WakeMethod::Dsw);
    assert_eq!(eval(&mut it, "\\_SB.LID0.WAKE"), Value::Integer(0));
    assert_eq!(it.set_wake(kbd, false, 0, 0).unwrap(), WakeMethod::Psw);
    assert_eq!(eval(&mut it, "\\_SB.KBD1.WAKE"), Value::Integer(0));
}
