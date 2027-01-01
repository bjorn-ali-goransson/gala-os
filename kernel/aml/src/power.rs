//! What the kernel asks of power devices (ACPI 6.5 chapter 10, "Power
//! Source and Power Meter Devices", and chapter 9's Control Method Lid
//! Device; 5.6.9's Generic Event Device; appendix B's display output
//! devices): a battery's static information (`_BIX`, else `_BIF`) and its
//! status (`_BST`), an AC adapter's `_PSR`, a lid's `_LID`, a Generic
//! Event Device's interrupts (`_CRS`) and its `_EVT`, a panel's
//! brightness levels (`_BCL`), its level (`_BQC`) and setting it
//! (`_BCM`). Each reads
//! one object and checks its shape; what it means for a program
//! (SYSTEM_BATTERY_STATE) is the kernel's.

use crate::error::{Error, ErrorKind};
use crate::interp::Interpreter;
use crate::mem::TryPush;
use crate::namespace::NodeId;
use crate::platform::Platform;
use crate::resource::Interrupts;
use crate::value::Value;
use alloc::vec::Vec;

/// A value the battery does not know (0xFFFFFFFF in `_BIF`/`_BIX`/`_BST`).
pub const UNKNOWN: u32 = u32::MAX;

/// `_BST`'s state bits.
pub mod state {
    pub const DISCHARGING: u32 = 1 << 0;
    pub const CHARGING: u32 = 1 << 1;
    pub const CRITICAL: u32 = 1 << 2;
}

/// A battery's static information: capacities in mWh (`milliwatts`) or
/// mAh, the design voltage in mV.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatteryInfo {
    pub milliwatts: bool,
    pub design: u32,
    pub last_full: u32,
    pub voltage: u32,
    pub warning: u32,
    pub low: u32,
    /// Read from `_BIX` (else `_BIF`).
    pub extended: bool,
}

impl BatteryInfo {
    /// `value` (a capacity in this battery's unit, or a rate in mW or mA)
    /// in mWh or mW; None when unknown (or in mAh with no voltage known).
    pub fn to_milliwatts(&self, value: u32) -> Option<u32> {
        if value == UNKNOWN {
            return None;
        }
        if self.milliwatts {
            return Some(value);
        }
        if self.voltage == 0 || self.voltage == UNKNOWN {
            return None;
        }
        u32::try_from(u64::from(value) * u64::from(self.voltage) / 1000).ok()
    }
}

/// A battery's present status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatteryStatus {
    pub state: u32,
    /// Present rate (mW or mA), remaining capacity (mWh or mAh), present
    /// voltage (mV); UNKNOWN where the battery does not say.
    pub rate: u32,
    pub remaining: u32,
    pub voltage: u32,
}

fn integer(p: &[Value], i: usize) -> Result<u32, ErrorKind> {
    p.get(i).and_then(Value::as_integer).map(|v| v as u32).ok_or(ErrorKind::WrongType)
}

impl<P: Platform> Interpreter<P> {
    /// A battery's information: `_BIX` (10.2.2.2: its revision first, so
    /// every field one later than `_BIF`'s) when it has one, else `_BIF`
    /// (10.2.2.1); None with neither.
    pub fn battery_info(&mut self, battery: NodeId) -> Result<Option<BatteryInfo>, Error> {
        let (v, at) = match self.child(battery, *b"_BIX")? {
            Some(v) => (v, 1),
            None => match self.child(battery, *b"_BIF")? {
                Some(v) => (v, 0),
                None => return Ok(None),
            },
        };
        let shape = |p: &[Value]| -> Result<BatteryInfo, ErrorKind> {
            Ok(BatteryInfo {
                milliwatts: integer(p, at)? == 0,
                design: integer(p, at + 1)?,
                last_full: integer(p, at + 2)?,
                voltage: integer(p, at + 4)?,
                warning: integer(p, at + 5)?,
                low: integer(p, at + 6)?,
                extended: at == 1,
            })
        };
        match &v {
            Value::Package(p) => shape(p).map(Some).map_err(|k| self.fail(k)),
            _ => Err(self.fail(ErrorKind::WrongType)),
        }
    }

    /// A battery's status (`_BST`: state, present rate, remaining
    /// capacity, present voltage); None without one.
    pub fn battery_status(&mut self, battery: NodeId) -> Result<Option<BatteryStatus>, Error> {
        let Some(v) = self.child(battery, *b"_BST")? else { return Ok(None) };
        let shape = |p: &[Value]| -> Result<BatteryStatus, ErrorKind> {
            Ok(BatteryStatus {
                state: integer(p, 0)?,
                rate: integer(p, 1)?,
                remaining: integer(p, 2)?,
                voltage: integer(p, 3)?,
            })
        };
        match &v {
            Value::Package(p) => shape(p).map(Some).map_err(|k| self.fail(k)),
            _ => Err(self.fail(ErrorKind::WrongType)),
        }
    }

    /// An AC adapter's `_PSR` (on line: nonzero); None without one.
    pub fn power_source(&mut self, adapter: NodeId) -> Result<Option<bool>, Error> {
        self.flag(adapter, *b"_PSR")
    }

    /// A Generic Event Device's interrupts (ACPI 6.5 5.6.9,
    /// "Interrupt-signaled Events"): every Interrupt descriptor of its
    /// `_CRS`, in order; empty without one.
    pub fn event_interrupts(&mut self, ged: NodeId) -> Result<Vec<Interrupts>, Error> {
        let mut out = Vec::new();
        let Some(v) = self.child(ged, *b"_CRS")? else { return Ok(out) };
        let Value::Buffer(b) = &v else { return Err(self.fail(ErrorKind::WrongType)) };
        for i in crate::resource::all_interrupts(b) {
            out.try_push(i).map_err(Error::from)?;
        }
        Ok(out)
    }

    /// One of a Generic Event Device's interrupts came: its `_EVT` with
    /// the interrupt's GSIV (5.6.9.1); false without an `_EVT`. The
    /// Notify operations it makes are queued as any method's.
    pub fn generic_event(&mut self, ged: NodeId, gsiv: u32) -> Result<bool, Error> {
        let r = self.call(ged, *b"_EVT", &mut [Value::Integer(u64::from(gsiv))])?;
        Ok(r.is_some())
    }

    /// A lid's `_LID` (open: nonzero); None without one.
    pub fn lid_open(&mut self, lid: NodeId) -> Result<Option<bool>, Error> {
        self.flag(lid, *b"_LID")
    }

    fn flag(&mut self, node: NodeId, seg: [u8; 4]) -> Result<Option<bool>, Error> {
        match self.child(node, seg)? {
            None => Ok(None),
            Some(v) => match v.to_integer(true) {
                Ok(i) => Ok(Some(i != 0)),
                Err(k) => Err(self.fail(k)),
            },
        }
    }
}

/// A display output device's brightness levels (ACPI 6.5 B.6.2 `_BCL`):
/// the level it takes on full power and on battery, then the levels it
/// supports, in percent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Brightness {
    pub full_power: u8,
    pub on_battery: u8,
    /// The supported levels, ascending, each once (`_BCL` lists them in
    /// any order, and may repeat one).
    pub levels: Vec<u8>,
}

impl<P: Platform> Interpreter<P> {
    /// A display output device's `_BCL` (B.6.2); None without one. A level
    /// above 100 percent, or fewer than the two defaults and one level, is
    /// a wrong shape.
    pub fn brightness_levels(&mut self, output: NodeId) -> Result<Option<Brightness>, Error> {
        let Some(v) = self.child(output, *b"_BCL")? else { return Ok(None) };
        let Value::Package(p) = &v else { return Err(self.fail(ErrorKind::WrongType)) };
        let percent = |i: usize| -> Result<u8, ErrorKind> {
            u8::try_from(integer(p, i)?).ok().filter(|&l| l <= 100).ok_or(ErrorKind::WrongType)
        };
        let shape = || -> Result<Brightness, ErrorKind> {
            if p.len() < 3 {
                return Err(ErrorKind::WrongType);
            }
            let mut seen = [false; 101];
            for i in 2..p.len() {
                seen[usize::from(percent(i)?)] = true;
            }
            let mut levels = Vec::new();
            for l in (0..=100u8).filter(|&l| seen[usize::from(l)]) {
                levels.try_push(l).map_err(|_| ErrorKind::OutOfMemory)?;
            }
            Ok(Brightness { full_power: percent(0)?, on_battery: percent(1)?, levels })
        };
        shape().map(Some).map_err(|k| self.fail(k))
    }

    /// `_BCM(level)` (B.6.3): the panel set to `level` percent; false
    /// without a `_BCM`.
    pub fn set_brightness(&mut self, output: NodeId, level: u8) -> Result<bool, Error> {
        let r = self.call(output, *b"_BCM", &mut [Value::Integer(u64::from(level))])?;
        Ok(r.is_some())
    }

    /// `_BQC` (B.6.4): the level the panel is at; None without one. A value
    /// above 100 is a wrong shape.
    pub fn brightness_now(&mut self, output: NodeId) -> Result<Option<u8>, Error> {
        let Some(v) = self.child(output, *b"_BQC")? else { return Ok(None) };
        match v.to_integer(true).ok().and_then(|l| u8::try_from(l).ok()).filter(|&l| l <= 100) {
            Some(l) => Ok(Some(l)),
            None => Err(self.fail(ErrorKind::WrongType)),
        }
    }
}
