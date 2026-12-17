//! A port as the Plug and Play tree describes it: a device of the Ports
//! setup class (GUID_DEVCLASS_PORTS) under `SYSTEM\CurrentControlSet\
//! Enum`, with the properties a port lister reads (FriendlyName ending
//! in `(COM<n>)`, HardwareID, Mfg, LocationInformation) and its
//! `Device Parameters\PortName`, and a GUID_DEVINTERFACE_COMPORT
//! interface under `Control\DeviceClasses` pointing back at it. gala's
//! setupapi.dll and cfgmgr32.dll read the tree (`user/gala_pnp`), which
//! is how SetupDiGetClassDevs lists the ports to pyserial's
//! `list_ports` and .NET (ARCHITECTURE "Serial ports").
//!
//! The keys are volatile, as the devices are: written when a port is
//! named (`publish`, `publish_usb`) and removed when its adapter goes
//! (`let_go`), so the tree holds the ports there are and no other. The
//! names and values are worked out here ([`Entry`]) apart from the
//! registry, so that the host tests check them.

use alloc::vec::Vec;
use core::fmt;

use super::super::registry::{self, KeyId, REG_OPTION_VOLATILE, ROOT};
use super::super::status::NtStatus;
use crate::mm::heap::TryVec;
use crate::usb::serial::Model;

/// GUID_DEVCLASS_PORTS (devguid.h): the Ports (COM & LPT) setup class,
/// whose `Control\Class` key the registry seed has.
pub const PORTS_CLASS: &str = "{4d36e978-e325-11ce-bfc1-08002be10318}";
/// GUID_DEVINTERFACE_COMPORT (ntddser.h).
pub const COMPORT: &str = "{86e0d1e0-8089-11d0-9ce4-08003e301f73}";

const ENUM: &str = "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Enum";
const DEVICE_CLASSES: &str =
    "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceClasses";

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

/// What the port is, which is what its device's names say.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// A PC's 16550, an ACPI device (PNP0501, a 16550A-compatible port).
    Uart { com: u32 },
    /// A USB serial adapter on root port `usb_port`.
    Usb { model: Model, vendor: u16, product: u16, usb_port: u8 },
}

/// A port's device: its names and the values its key holds.
#[derive(Clone, Copy)]
pub struct Entry {
    pub kind: Kind,
    /// `COM3`.
    pub port_name: super::Text,
}

/// Text built in a buffer of its own (the longest here is an interface
/// key's name, under 100 bytes); text that does not fit is cut, which
/// the host tests would see.
pub struct Line {
    buf: [u8; 160],
    len: usize,
}

impl Line {
    fn of(args: fmt::Arguments) -> Line {
        let mut line = Line { buf: [0; 160], len: 0 };
        let _ = fmt::write(&mut line, args);
        line
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?")
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Entry {
    /// The enumerator and the hardware id: the device key's two parents.
    pub fn enumerator(&self) -> &'static str {
        match self.kind {
            Kind::Uart { .. } => "ACPI",
            Kind::Usb { .. } => "USB",
        }
    }

    pub fn hardware(&self) -> Line {
        match self.kind {
            Kind::Uart { .. } => Line::of(format_args!("PNP0501")),
            Kind::Usb { vendor, product, .. } => {
                Line::of(format_args!("VID_{vendor:04X}&PID_{product:04X}"))
            }
        }
    }

    /// The instance's own key name: the port's number for a 16550 (as
    /// ACPI numbers its _UID), the root port for an adapter, which has
    /// no serial number gala reads.
    pub fn instance(&self) -> Line {
        match self.kind {
            Kind::Uart { com } => Line::of(format_args!("{com}")),
            Kind::Usb { usb_port, .. } => Line::of(format_args!("1&gala&0&{usb_port}")),
        }
    }

    /// The device instance id: `USB\VID_0403&PID_6001\1&gala&0&1`.
    pub fn instance_id(&self) -> Line {
        Line::of(format_args!("{}\\{}\\{}", self.enumerator(), self.hardware(), self.instance()))
    }

    /// The interface key's name: the device path `\\?\USB#VID_...#{guid}`
    /// with `##?#` for its head.
    pub fn interface(&self) -> Line {
        Line::of(format_args!(
            "##?#{}#{}#{}#{COMPORT}",
            self.enumerator(),
            self.hardware(),
            self.instance()
        ))
    }

    /// DeviceDesc, and the FriendlyName that is it with the port's name:
    /// the text Device Manager shows and port listers print.
    pub fn description(&self) -> &'static str {
        match self.kind {
            Kind::Uart { .. } => "Communications Port",
            Kind::Usb { model: Model::Ftdi, .. } => "USB Serial Port",
            Kind::Usb { model: Model::Acm, .. } => "USB Serial Device",
        }
    }

    pub fn friendly_name(&self) -> Line {
        Line::of(format_args!("{} ({})", self.description(), self.port_name))
    }

    /// Mfg: the maker the driver's INF names.
    pub fn manufacturer(&self) -> &'static str {
        match self.kind {
            Kind::Uart { .. } => "(Standard port types)",
            Kind::Usb { model: Model::Ftdi, .. } => "FTDI",
            Kind::Usb { model: Model::Acm, .. } => "Microsoft",
        }
    }

    /// HardwareID's strings, most specific first: `ACPI\PNP0501` and
    /// `*PNP0501`, or `USB\VID_0403&PID_6001`.
    pub fn hardware_ids(&self) -> (Line, Option<Line>) {
        match self.kind {
            Kind::Uart { .. } => {
                (Line::of(format_args!("ACPI\\PNP0501")), Some(Line::of(format_args!("*PNP0501"))))
            }
            Kind::Usb { .. } => (Line::of(format_args!("USB\\{}", self.hardware())), None),
        }
    }

    /// LocationInformation: the hub port an adapter is on, as Windows
    /// writes it for a USB device; none for a 16550.
    pub fn location(&self) -> Option<Line> {
        match self.kind {
            Kind::Uart { .. } => None,
            Kind::Usb { usb_port, .. } => {
                Some(Line::of(format_args!("Port_#{usb_port:04}.Hub_#0001")))
            }
        }
    }

    /// The driver service: `Serial` for a 16550, `usbser` for a CDC-ACM
    /// function; an FTDI's is its vendor's driver, which gala does not
    /// name.
    pub fn service(&self) -> Option<&'static str> {
        match self.kind {
            Kind::Uart { .. } => Some("Serial"),
            Kind::Usb { model: Model::Acm, .. } => Some("usbser"),
            Kind::Usb { model: Model::Ftdi, .. } => None,
        }
    }
}

/// Registry data: the parts as UTF-16, each ended by a NUL, with one
/// more NUL after them for a REG_MULTI_SZ.
fn data(parts: &[&str], multi: bool) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    let mut push = |unit: u16| -> Result<(), NtStatus> {
        for b in unit.to_le_bytes() {
            out.try_push(b).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    };
    for part in parts {
        for unit in part.encode_utf16() {
            push(unit)?;
        }
        push(0)?;
    }
    if multi {
        push(0)?;
    }
    Ok(out)
}

fn wide(text: &str) -> Result<Vec<u16>, NtStatus> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.try_push(unit).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

/// Opens or creates `name` (one component) below `at`, volatile.
fn child(r: &mut registry::Registry, at: KeyId, name: &str, now: u64) -> Result<KeyId, NtStatus> {
    Ok(r.create(at, &wide(name)?, REG_OPTION_VOLATILE, &[], now)?.0)
}

fn set(
    r: &mut registry::Registry,
    at: KeyId,
    name: &str,
    kind: u32,
    bytes: &[u8],
    now: u64,
) -> Result<(), NtStatus> {
    r.set_value(at, &wide(name)?, kind, bytes, now)
}

/// Writes the port's device and its COMPORT interface. A failure leaves
/// what was written for [`remove`] to take away.
pub fn add(entry: &Entry, now: u64) -> Result<(), NtStatus> {
    let (first, second) = entry.hardware_ids();
    let ids = match &second {
        Some(s) => data(&[first.as_str(), s.as_str()], true)?,
        None => data(&[first.as_str()], true)?,
    };
    let friendly = entry.friendly_name();
    let instance_id = entry.instance_id();
    let location = entry.location();
    let (enum_root, classes) = (wide(ENUM)?, wide(DEVICE_CLASSES)?);
    registry::with(|r| {
        let at = r.lookup(ROOT, registry::Registry::absolute(&enum_root)?)?;
        let at = child(r, at, entry.enumerator(), now)?;
        let at = child(r, at, entry.hardware().as_str(), now)?;
        let device = child(r, at, entry.instance().as_str(), now)?;
        set(r, device, "DeviceDesc", REG_SZ, &data(&[entry.description()], false)?, now)?;
        set(r, device, "FriendlyName", REG_SZ, &data(&[friendly.as_str()], false)?, now)?;
        set(r, device, "HardwareID", REG_MULTI_SZ, &ids, now)?;
        set(r, device, "ClassGUID", REG_SZ, &data(&[PORTS_CLASS], false)?, now)?;
        set(r, device, "Class", REG_SZ, &data(&["Ports"], false)?, now)?;
        set(r, device, "Mfg", REG_SZ, &data(&[entry.manufacturer()], false)?, now)?;
        set(r, device, "ConfigFlags", REG_DWORD, &0u32.to_le_bytes(), now)?;
        if let Some(service) = entry.service() {
            set(r, device, "Service", REG_SZ, &data(&[service], false)?, now)?;
        }
        if let Some(location) = &location {
            let bytes = data(&[location.as_str()], false)?;
            set(r, device, "LocationInformation", REG_SZ, &bytes, now)?;
        }
        let parameters = child(r, device, "Device Parameters", now)?;
        let port = data(&[entry.port_name.as_str()], false)?;
        set(r, parameters, "PortName", REG_SZ, &port, now)?;
        let at = r.lookup(ROOT, registry::Registry::absolute(&classes)?)?;
        let at = child(r, at, COMPORT, now)?;
        let interface = child(r, at, entry.interface().as_str(), now)?;
        let bytes = data(&[instance_id.as_str()], false)?;
        set(r, interface, "DeviceInstance", REG_SZ, &bytes, now)?;
        let at = child(r, interface, "#", now)?;
        let control = child(r, at, "Control", now)?;
        set(r, control, "Linked", REG_DWORD, &1u32.to_le_bytes(), now)
    })
}

/// Removes the port's device and interface keys, the deepest first (a
/// key with subkeys cannot be deleted); keys already gone are passed
/// over. The enumerator's and hardware id's keys stay, empty, as
/// Windows keeps a device's keys after it is unplugged.
pub fn remove(entry: &Entry, now: u64) -> Result<(), NtStatus> {
    let device = Line::of(format_args!(
        "{ENUM}\\{}\\{}\\{}",
        entry.enumerator(),
        entry.hardware(),
        entry.instance()
    ));
    let interface = Line::of(format_args!("{DEVICE_CLASSES}\\{COMPORT}\\{}", entry.interface()));
    let keys = [
        Line::of(format_args!("{device}\\Device Parameters")),
        device,
        Line::of(format_args!("{interface}\\#\\Control")),
        Line::of(format_args!("{interface}\\#")),
        interface,
    ];
    let mut first = Ok(());
    for key in &keys {
        let path = wide(key.as_str())?;
        let r = registry::with(|r| match r.lookup(ROOT, registry::Registry::absolute(&path)?) {
            Ok(at) => r.delete_key(at, now),
            Err(_) => Ok(()),
        });
        if first.is_ok() {
            first = r;
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> super::super::Text {
        super::super::Text::of(format_args!("{s}"))
    }

    #[test]
    fn a_16550_is_an_acpi_pnp0501_port() {
        let e = Entry { kind: Kind::Uart { com: 2 }, port_name: text("COM2") };
        assert_eq!(e.instance_id().as_str(), "ACPI\\PNP0501\\2");
        assert_eq!(e.friendly_name().as_str(), "Communications Port (COM2)");
        assert_eq!(
            e.interface().as_str(),
            "##?#ACPI#PNP0501#2#{86e0d1e0-8089-11d0-9ce4-08003e301f73}"
        );
        let (a, b) = e.hardware_ids();
        assert_eq!((a.as_str(), b.as_ref().map(Line::as_str)), ("ACPI\\PNP0501", Some("*PNP0501")));
        assert!(e.location().is_none());
        assert_eq!(e.service(), Some("Serial"));
    }

    #[test]
    fn a_usb_adapter_is_named_by_its_vendor_and_product() {
        let kind = Kind::Usb { model: Model::Ftdi, vendor: 0x0403, product: 0x6001, usb_port: 3 };
        let e = Entry { kind, port_name: text("COM3") };
        assert_eq!(e.instance_id().as_str(), "USB\\VID_0403&PID_6001\\1&gala&0&3");
        assert_eq!(e.friendly_name().as_str(), "USB Serial Port (COM3)");
        assert_eq!(e.manufacturer(), "FTDI");
        assert_eq!(e.hardware_ids().0.as_str(), "USB\\VID_0403&PID_6001");
        assert_eq!(e.location().unwrap().as_str(), "Port_#0003.Hub_#0001");
        let kind = Kind::Usb { model: Model::Acm, vendor: 0x2e8a, product: 0x000a, usb_port: 1 };
        let e = Entry { kind, port_name: text("COM4") };
        assert_eq!(e.friendly_name().as_str(), "USB Serial Device (COM4)");
        assert_eq!(
            e.interface().as_str(),
            "##?#USB#VID_2E8A&PID_000A#1&gala&0&1#{86e0d1e0-8089-11d0-9ce4-08003e301f73}"
        );
        assert_eq!(e.service(), Some("usbser"));
    }

    #[test]
    fn registry_data_ends_as_its_kind_does() {
        assert_eq!(data(&["A"], false).unwrap(), [b'A', 0, 0, 0]);
        assert_eq!(data(&["A", "B"], true).unwrap(), [b'A', 0, 0, 0, b'B', 0, 0, 0, 0, 0]);
    }
}
