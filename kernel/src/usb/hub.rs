//! USB hubs: the hub class of USB 2.0 chapter 11 (a USB 2.0 hub, full or
//! high speed, with its transaction translators) and of USB 3.2 chapter
//! 10 (a SuperSpeed hub), as `xhci` drives them: the hub's interface and
//! its status change endpoint (`find`), its descriptor (`Descriptor`,
//! USB 2.0 11.23.2.1, USB 3.2 10.15.2.1), the class requests on its ports
//! (11.24.2, 10.16.2) and what a port's status says (`PortStatus`, Tables
//! 11-21 and 11-22, 10-10 and 10-11); and where a device behind hubs is
//! (`route`, `tier`: xHCI 1.2, 8.9 "Route String"; `transaction_translator`:
//! xHCI 1.2, 6.2.2 "TT Hub Slot ID", "TT Port Number"). See THIRD_PARTY.md
//! (specifications only).
//!
//! Everything here is logic on bytes and numbers: `xhci` sends the
//! requests and follows each port's state.

/// The hub class (bDeviceClass, bInterfaceClass).
pub const CLASS: u8 = 9;

/// Hub class requests (USB 2.0 Table 11-16, USB 3.2 Table 10-8).
pub const GET_STATUS: u8 = 0;
pub const CLEAR_FEATURE: u8 = 1;
pub const SET_FEATURE: u8 = 3;
pub const GET_DESCRIPTOR: u8 = 6;
pub const SET_HUB_DEPTH: u8 = 12;

/// bmRequestType: class, to the hub or one of its ports, each way.
pub const TO_HUB: u8 = 0x20;
pub const TO_PORT: u8 = 0x23;
pub const FROM_HUB: u8 = 0xa0;
pub const FROM_PORT: u8 = 0xa3;

/// The hub descriptor's types: USB 2.0's and the SuperSpeed hub's.
pub const DESC_HUB: u8 = 0x29;
pub const DESC_SS_HUB: u8 = 0x2a;

/// Feature selectors (USB 2.0 Table 11-17, USB 3.2 Table 10-9).
pub const C_HUB_LOCAL_POWER: u16 = 0;
pub const C_HUB_OVER_CURRENT: u16 = 1;
pub const PORT_RESET: u16 = 4;
pub const PORT_POWER: u16 = 8;
pub const C_PORT_CONNECTION: u16 = 16;
pub const C_PORT_ENABLE: u16 = 17;
pub const C_PORT_SUSPEND: u16 = 18;
pub const C_PORT_OVER_CURRENT: u16 = 19;
pub const C_PORT_RESET: u16 = 20;
pub const C_PORT_LINK_STATE: u16 = 25;
pub const C_PORT_CONFIG_ERROR: u16 = 26;
pub const C_BH_PORT_RESET: u16 = 29;

/// A hub's ports gala follows (the route string's nibble names ports 1
/// to 15; a port above 15 is reached as 15: xHCI 1.2, 8.9).
pub const MAX_HUB_PORTS: usize = 15;
/// Hubs in a row below the root port at most (a route string has five
/// tiers: USB 2.0 4.1.1, xHCI 1.2, 8.9).
pub const MAX_TIERS: u8 = 5;

// xHCI's default speed IDs (xHCI 1.2, Table 7-13), which a hub's port
// status is turned into.
const SPEED_FULL: u32 = 1;
const SPEED_LOW: u32 = 2;
const SPEED_HIGH: u32 = 3;
const SPEED_SUPER: u32 = 4;

/// A hub's interface in a configuration descriptor: class 9, setting 0,
/// and its status change endpoint (interrupt IN).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interface {
    pub configuration: u8,
    pub number: u8,
    /// bInterfaceProtocol: 0 a full-speed hub or a single-TT one, 1 the
    /// single-TT setting of a multi-TT hub, 2 its multi-TT setting, 3 a
    /// SuperSpeed hub (USB 2.0 11.23.1, USB 3.2 10.15.1).
    pub protocol: u8,
    pub endpoint: u8,
    pub max_packet: u16,
    pub interval: u8,
}

/// The first hub interface (setting 0) with an interrupt IN endpoint.
pub fn find(desc: &[u8]) -> Option<Interface> {
    let mut configuration = None;
    let mut current: Option<Interface> = None;
    let mut at = 0;
    while at + 2 <= desc.len() {
        let len = usize::from(desc[at]);
        if len < 2 || at + len > desc.len() {
            break;
        }
        let d = &desc[at..at + len];
        match d[1] {
            2 if len >= 9 => configuration = Some(d[5]),
            4 if len >= 9 => {
                if let Some(i) = current
                    && i.endpoint != 0
                {
                    return Some(i);
                }
                current = (d[5] == CLASS && d[3] == 0).then_some(Interface {
                    configuration: configuration?,
                    number: d[2],
                    protocol: d[7],
                    endpoint: 0,
                    max_packet: 0,
                    interval: 0,
                });
            }
            5 if len >= 7 => {
                if let Some(i) = current.as_mut()
                    && i.endpoint == 0
                    && d[2] & 0x80 != 0
                    && d[3] & 3 == 3
                {
                    i.endpoint = d[2];
                    i.max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                    i.interval = d[6];
                }
            }
            _ => {}
        }
        at += len;
    }
    current.filter(|i| i.endpoint != 0)
}

/// What a hub's descriptor says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// bNbrPorts.
    pub ports: u8,
    /// wHubCharacteristics.
    pub characteristics: u16,
    /// bPwrOn2PwrGood, in milliseconds (the descriptor's unit is 2 ms).
    pub power_good_ms: u32,
    /// A SuperSpeed hub's (type 0x2a).
    pub usb3: bool,
}

impl Descriptor {
    /// Reads a hub descriptor (USB 2.0 Table 11-13, USB 3.2 Table 10-3).
    pub fn parse(d: &[u8], usb3: bool) -> Option<Self> {
        let want = if usb3 { DESC_SS_HUB } else { DESC_HUB };
        if d.len() < 7 || usize::from(d[0]) < 7 || d[1] != want {
            return None;
        }
        Some(Self {
            ports: d[2],
            characteristics: u16::from_le_bytes([d[3], d[4]]),
            power_good_ms: u32::from(d[5]) * 2,
            usb3,
        })
    }

    /// The ports gala follows (at most `MAX_HUB_PORTS`).
    pub fn followed(&self) -> u8 {
        self.ports.min(MAX_HUB_PORTS as u8)
    }

    /// How its ports' power is switched (wHubCharacteristics bits 1:0).
    pub fn power_switching(&self) -> &'static str {
        match self.characteristics & 3 {
            0 => "ganged power switching",
            1 => "power switched per port",
            _ => "no power switching",
        }
    }

    /// A high-speed hub's TT think time (bits 6:5), as the slot
    /// context's TTT field holds it (8, 16, 24 or 32 FS bit times).
    pub fn think_time(&self) -> u8 {
        if self.usb3 { 0 } else { (self.characteristics >> 5 & 3) as u8 }
    }

    /// Part of a compound device (bit 2).
    pub fn compound(&self) -> bool {
        self.characteristics & 1 << 2 != 0
    }
}

/// A port's status and its changes (GetPortStatus, USB 2.0 11.24.2.7,
/// USB 3.2 10.16.2.6), read the hub's way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortStatus {
    pub status: u16,
    pub change: u16,
    pub usb3: bool,
}

impl PortStatus {
    /// The four bytes GetPortStatus answers.
    pub fn parse(d: &[u8], usb3: bool) -> Option<Self> {
        if d.len() < 4 {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([d[0], d[1]]),
            change: u16::from_le_bytes([d[2], d[3]]),
            usb3,
        })
    }

    pub fn connected(&self) -> bool {
        self.status & 1 != 0
    }

    pub fn enabled(&self) -> bool {
        self.status & 1 << 1 != 0
    }

    pub fn over_current(&self) -> bool {
        self.status & 1 << 3 != 0
    }

    /// Being reset (PORT_RESET still set).
    pub fn resetting(&self) -> bool {
        self.status & 1 << 4 != 0
    }

    /// Powered (PORT_POWER: bit 8 of a USB 2.0 hub's status, bit 9 of a
    /// SuperSpeed hub's).
    pub fn powered(&self) -> bool {
        self.status & if self.usb3 { 1 << 9 } else { 1 << 8 } != 0
    }

    /// The connection changed since C_PORT_CONNECTION was last cleared.
    pub fn connect_changed(&self) -> bool {
        self.change & 1 != 0
    }

    /// The attached device's speed, as an xHCI speed ID: a USB 2.0 hub's
    /// low (bit 9) or high (bit 10) speed bit, else full speed; a
    /// SuperSpeed hub's devices are SuperSpeed.
    pub fn speed(&self) -> u32 {
        if self.usb3 {
            SPEED_SUPER
        } else if self.status & 1 << 9 != 0 {
            SPEED_LOW
        } else if self.status & 1 << 10 != 0 {
            SPEED_HIGH
        } else {
            SPEED_FULL
        }
    }

    /// The change bits set, as the feature selectors that clear them
    /// (ClearPortFeature), in bit order.
    pub fn clears(&self) -> impl Iterator<Item = u16> + '_ {
        let map: &[(u16, u16)] = if self.usb3 {
            &[
                (0, C_PORT_CONNECTION),
                (3, C_PORT_OVER_CURRENT),
                (4, C_PORT_RESET),
                (5, C_BH_PORT_RESET),
                (6, C_PORT_LINK_STATE),
                (7, C_PORT_CONFIG_ERROR),
            ]
        } else {
            &[
                (0, C_PORT_CONNECTION),
                (1, C_PORT_ENABLE),
                (2, C_PORT_SUSPEND),
                (3, C_PORT_OVER_CURRENT),
                (4, C_PORT_RESET),
            ]
        };
        map.iter().filter(move |(bit, _)| self.change & 1 << bit != 0).map(|(_, f)| *f)
    }
}

impl core::fmt::Display for PortStatus {
    /// What the status says, for the log: `connected, enabled, powered`
    /// and the changes (`changed: connection, reset`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.connected() { "connected" } else { "not connected" })?;
        if self.enabled() {
            f.write_str(", enabled")?;
        }
        if self.resetting() {
            f.write_str(", resetting")?;
        }
        if self.over_current() {
            f.write_str(", over current")?;
        }
        f.write_str(if self.powered() { ", powered" } else { ", not powered" })?;
        let mut first = true;
        for c in self.clears() {
            let name = match c {
                C_PORT_CONNECTION => "connection",
                C_PORT_ENABLE => "enable",
                C_PORT_SUSPEND => "suspend",
                C_PORT_OVER_CURRENT => "over current",
                C_PORT_RESET => "reset",
                C_BH_PORT_RESET => "warm reset",
                C_PORT_LINK_STATE => "link state",
                _ => "config error",
            };
            f.write_str(if first { "; changed: " } else { ", " })?;
            f.write_str(name)?;
            first = false;
        }
        Ok(())
    }
}

/// How many hubs are above a device with route string `route`: its
/// tier below the root port, the number of its route's ports (a hub on
/// a root port is at depth 0, its devices' routes have one port).
pub fn tier(route: u32) -> u8 {
    (0..MAX_TIERS).take_while(|t| route >> (4 * t) & 0xf != 0).count() as u8
}

/// The route string of a device on port `port` of the hub whose route
/// is `hub_route`; None past the fifth tier.
pub fn route(hub_route: u32, port: u8) -> Option<u32> {
    let t = tier(hub_route);
    if t >= MAX_TIERS || port == 0 {
        return None;
    }
    Some(hub_route | u32::from(port.min(15)) << (4 * t))
}

/// A hub as its devices see it: its slot, speed, and the translator it
/// is itself behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub slot: u8,
    pub speed: u32,
    /// The TT (hub slot, port) that serves the hub, (0, 0) for none.
    pub tt: (u8, u8),
}

/// The transaction translator (its hub's slot and port) of a device at
/// `speed` on port `port` of hub `hub`: a full- or low-speed device below
/// a high-speed hub is reached through that hub's TT on that port; below
/// a full-speed hub, through whatever TT serves that hub (none on a root
/// port); a high-speed or SuperSpeed device needs none. (0, 0) for none.
pub fn transaction_translator(hub: Upstream, port: u8, speed: u32) -> (u8, u8) {
    if !matches!(speed, SPEED_FULL | SPEED_LOW) {
        (0, 0)
    } else if hub.speed == SPEED_HIGH {
        (hub.slot, port)
    } else {
        hub.tt
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A USB 2.0 high-speed hub's configuration: one interface, class 9,
    /// its status change endpoint 0x81 (1 byte, bInterval 12).
    pub const HS_HUB_CONFIG: &[u8] = &[
        9, 2, 25, 0, 1, 1, 0, 0xe0, 0, //
        9, 4, 0, 0, 1, 9, 0, 1, 0, //
        7, 5, 0x81, 3, 1, 0, 12,
    ];

    #[test]
    fn the_hub_interface_is_found() {
        let i = find(HS_HUB_CONFIG).unwrap();
        assert_eq!((i.configuration, i.number, i.protocol), (1, 0, 1));
        assert_eq!((i.endpoint, i.max_packet, i.interval), (0x81, 1, 12));
        // A HID interface is no hub's.
        let mut not = HS_HUB_CONFIG.to_vec();
        not[9 + 5] = 3;
        assert_eq!(find(&not), None);
        // Nor one without its interrupt endpoint.
        assert_eq!(find(&HS_HUB_CONFIG[..18]), None);
    }

    #[test]
    fn descriptors_both_ways() {
        // Four ports, individual power switching and over-current, TT
        // think time 01 (16 FS bit times), 50 ms (25 * 2) to power good.
        let d = Descriptor::parse(&[9, 0x29, 4, 0x29, 0x00, 25, 0, 0, 0xff], false).unwrap();
        assert_eq!((d.ports, d.power_good_ms, d.usb3), (4, 50, false));
        assert_eq!(d.power_switching(), "power switched per port");
        assert_eq!(d.think_time(), 1);
        assert!(!d.compound());
        // A SuperSpeed hub's descriptor: type 0x2a, its own layout after
        // the first seven bytes.
        let ss = [12, 0x2a, 4, 0x09, 0, 50, 0, 0, 0, 0, 0, 0];
        let d = Descriptor::parse(&ss, true).unwrap();
        assert_eq!((d.ports, d.power_good_ms, d.think_time()), (4, 100, 0));
        // The wrong type for the hub's kind, or too short: not read.
        assert_eq!(Descriptor::parse(&ss, false), None);
        assert_eq!(Descriptor::parse(&[9, 0x29, 4, 0], false), None);
        // Ports past the route string's 15 are not followed.
        let big = Descriptor::parse(&[9, 0x29, 20, 0, 0, 0, 0, 0, 0], false).unwrap();
        assert_eq!(big.followed(), 15);
    }

    #[test]
    fn a_usb2_port_status() {
        // Connected, enabled, powered, high speed; connection and reset
        // changed.
        let s = PortStatus::parse(&[0x03, 0x05, 0x11, 0x00], false).unwrap();
        assert!(s.connected() && s.enabled() && s.powered() && !s.resetting());
        assert_eq!(s.speed(), SPEED_HIGH);
        assert_eq!(s.clears().collect::<std::vec::Vec<_>>(), [C_PORT_CONNECTION, C_PORT_RESET]);
        assert_eq!(std::format!("{s}"), "connected, enabled, powered; changed: connection, reset");
        // Low speed, being reset.
        let s = PortStatus::parse(&[0x11, 0x03, 0, 0], false).unwrap();
        assert_eq!((s.speed(), s.resetting()), (SPEED_LOW, true));
        // Neither speed bit: full speed. Powered off.
        let s = PortStatus::parse(&[0x01, 0x00, 0x01, 0], false).unwrap();
        assert_eq!((s.speed(), s.powered()), (SPEED_FULL, false));
        assert_eq!(std::format!("{s}"), "connected, not powered; changed: connection");
    }

    #[test]
    fn a_superspeed_port_status() {
        // Connected, enabled, U0, powered (bit 9 on a SuperSpeed hub);
        // link state and warm reset changed.
        let s = PortStatus::parse(&[0x03, 0x02, 0x60, 0x00], true).unwrap();
        assert!(s.connected() && s.enabled() && s.powered());
        assert_eq!(s.speed(), SPEED_SUPER);
        assert_eq!(s.clears().collect::<std::vec::Vec<_>>(), [C_BH_PORT_RESET, C_PORT_LINK_STATE]);
        // Bit 8 is no power bit there.
        let s = PortStatus::parse(&[0x01, 0x01, 0, 0], true).unwrap();
        assert!(!s.powered());
    }

    #[test]
    fn route_strings_nest_a_port_per_tier() {
        assert_eq!(tier(0), 0);
        // A hub on the root port: its device on port 3 is route 3.
        assert_eq!(route(0, 3), Some(0x3));
        // Behind a hub on that hub's port 2: tier 2.
        let hub2 = route(0, 2).unwrap();
        assert_eq!(route(hub2, 5), Some(0x52));
        assert_eq!(tier(0x52), 2);
        // A port past 15 is 15.
        assert_eq!(route(0x52, 20), Some(0xf52));
        // Five tiers at most.
        assert_eq!(route(0x1_1111, 1), None);
        assert_eq!(route(0x1111, 1), Some(0x1_1111));
        assert_eq!(route(0, 0), None);
    }

    #[test]
    fn transaction_translators() {
        let hs = Upstream { slot: 4, speed: SPEED_HIGH, tt: (0, 0) };
        // A full- or low-speed device behind a high-speed hub: its TT.
        assert_eq!(transaction_translator(hs, 2, SPEED_FULL), (4, 2));
        assert_eq!(transaction_translator(hs, 3, SPEED_LOW), (4, 3));
        // A high-speed device needs none.
        assert_eq!(transaction_translator(hs, 2, SPEED_HIGH), (0, 0));
        // Behind a full-speed hub that is itself behind the TT of hub 4
        // port 1: that TT.
        let fs = Upstream { slot: 6, speed: SPEED_FULL, tt: (4, 1) };
        assert_eq!(transaction_translator(fs, 2, SPEED_LOW), (4, 1));
        // A full-speed hub on a root port: none.
        let root_fs = Upstream { slot: 1, speed: SPEED_FULL, tt: (0, 0) };
        assert_eq!(transaction_translator(root_fs, 1, SPEED_FULL), (0, 0));
        // SuperSpeed: none.
        let ss = Upstream { slot: 2, speed: SPEED_SUPER, tt: (0, 0) };
        assert_eq!(transaction_translator(ss, 1, SPEED_SUPER), (0, 0));
    }
}
