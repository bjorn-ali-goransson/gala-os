//! What the kernel asks of the namespace once the tables are loaded:
//! the devices initialized in the order the specification gives, a
//! device's status and ids, the PCI interrupt routing and its link
//! devices.

use crate::error::{Error, ErrorKind};
use crate::interp::Interpreter;
use crate::mem::TryPush;
use crate::name::Seg;
use crate::namespace::{NodeId, Object, ROOT};
use crate::platform::Platform;
use crate::resource::{self, Interrupts};
use crate::value::{Base, Value};
use alloc::vec::Vec;

/// _STA's bits (6.3.7): present, enabled, shown in the UI, functioning,
/// a battery present.
pub mod sta {
    pub const PRESENT: u32 = 1 << 0;
    pub const ENABLED: u32 = 1 << 1;
    pub const SHOWN: u32 = 1 << 2;
    pub const FUNCTIONING: u32 = 1 << 3;
    pub const BATTERY: u32 = 1 << 4;
    /// A device without _STA is all of the first four.
    pub const DEFAULT: u32 = 0x0f;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InitSummary {
    /// Device and Processor objects looked at.
    pub devices: u32,
    pub present: u32,
    pub ini_run: u32,
    pub ini_failed: u32,
    pub sta_failed: u32,
}

/// Where a PCI interrupt pin goes (6.2.13 _PRT): a link device and its
/// resource index, or (no source) the global system interrupt itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciRoute {
    /// The device number (the address's high word; its low word is 0xffff,
    /// every function).
    pub device: u16,
    /// 0 is INTA, 3 INTD.
    pub pin: u8,
    pub source: Option<NodeId>,
    pub index: u32,
}

/// The interrupt a PCI pin reaches: its GSI and how it signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciIrq {
    pub gsi: u32,
    pub level: bool,
    pub active_low: bool,
    /// The link device had none set and was given this one (_SRS).
    pub assigned: bool,
}

impl<P: Platform> Interpreter<P> {
    fn outside<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ErrorKind>,
    ) -> Result<T, Error> {
        self.steps_reset();
        let r = f(self);
        self.steps_done();
        r.map_err(|kind| self.fail(kind))
    }

    /// A device's _STA (DEFAULT without one).
    pub fn status(&mut self, node: NodeId) -> Result<u32, Error> {
        self.outside(|it| it.status_inner(node))
    }

    fn status_inner(&mut self, node: NodeId) -> Result<u32, ErrorKind> {
        match self.child_value(node, *b"_STA")? {
            Some(v) => Ok(v.to_integer(true)? as u32),
            None => Ok(sta::DEFAULT),
        }
    }

    /// Whether the device's _HID or one of its _CIDs is `id`.
    pub fn has_id(&mut self, node: NodeId, id: &[u8]) -> Result<bool, Error> {
        self.outside(|it| crate::ids::has_id(it, node, id))
    }

    /// The value of the device's child `seg` (a method run without
    /// arguments); None without one.
    pub fn child(&mut self, node: NodeId, seg: Seg) -> Result<Option<Value>, Error> {
        self.outside(|it| it.child_value(node, seg))
    }

    /// Calls the device's method `seg` with `args`; None without one.
    pub fn call(
        &mut self,
        node: NodeId,
        seg: Seg,
        args: &mut [Value],
    ) -> Result<Option<Value>, Error> {
        let Some(c) = self.ns.child(node, seg) else { return Ok(None) };
        let c = self.ns.resolve_alias(c);
        self.evaluate_node(c, args).map(Some)
    }

    /// Every Device whose _HID or _CID is `id`, in namespace order.
    pub fn find_devices(&mut self, id: &[u8]) -> Result<Vec<NodeId>, Error> {
        let mut all = Vec::new();
        let mut oom = false;
        self.ns.walk(ROOT, |n, _| {
            if matches!(self.ns.object(n), Some(Object::Device)) && all.try_push(n).is_err() {
                oom = true;
            }
            true
        });
        if oom {
            return Err(Error::from(ErrorKind::OutOfMemory));
        }
        let mut out = Vec::new();
        for n in all {
            if self.has_id(n, id).unwrap_or(false) {
                out.try_push(n).map_err(Error::from)?;
            }
        }
        Ok(out)
    }

    /// Initializes the devices (6.5.1 _INI): \_SB._INI first, then each
    /// Device and Processor in namespace order: its _STA (none: present
    /// and functioning), its _INI when present; the devices under one
    /// are looked at when it is present or functioning, and not
    /// otherwise. A failed _STA counts as present (and is counted).
    pub fn initialize(&mut self) -> InitSummary {
        let mut s = InitSummary::default();
        if let Some(sb) = self.ns.child(ROOT, *b"_SB_")
            && self.ns.child(sb, *b"_INI").is_some()
        {
            match self.call(sb, *b"_INI", &mut []) {
                Ok(_) => s.ini_run += 1,
                Err(_) => s.ini_failed += 1,
            }
        }
        let sb = self.ns.child(ROOT, *b"_SB_");
        let mut stack: Vec<NodeId> = Vec::new();
        let push_children = |it: &Self, stack: &mut Vec<NodeId>, n: NodeId| {
            if let Some(node) = it.ns.node(n) {
                for &c in node.children.iter().rev() {
                    let _ = stack.try_push(c);
                }
            }
        };
        push_children(self, &mut stack, ROOT);
        while let Some(n) = stack.pop() {
            match self.ns.object(n) {
                Some(Object::Device | Object::Processor { .. }) => {
                    s.devices += 1;
                    let status = match self.status(n) {
                        Ok(v) => v,
                        Err(_) => {
                            s.sta_failed += 1;
                            sta::DEFAULT
                        }
                    };
                    if status & sta::PRESENT != 0 {
                        s.present += 1;
                        if Some(n) != sb && self.ns.child(n, *b"_INI").is_some() {
                            match self.call(n, *b"_INI", &mut []) {
                                Ok(_) => s.ini_run += 1,
                                Err(_) => s.ini_failed += 1,
                            }
                        }
                    }
                    if status & (sta::PRESENT | sta::FUNCTIONING) != 0 {
                        push_children(self, &mut stack, n);
                    }
                }
                Some(Object::Scope | Object::ThermalZone | Object::PowerResource { .. }) => {
                    push_children(self, &mut stack, n)
                }
                _ => {}
            }
        }
        s
    }

    /// The bridge's PCI interrupt routing (6.2.13 _PRT): a package of
    /// packages {address, pin, source, source index}. A source that is
    /// a name not defined is an error for that entry only (left out).
    pub fn pci_routing(&mut self, bridge: NodeId) -> Result<Vec<PciRoute>, Error> {
        let Some(table) = self.child(bridge, *b"_PRT")? else { return Ok(Vec::new()) };
        let Value::Package(entries) = table else { return Err(Error::from(ErrorKind::WrongType)) };
        let mut out = Vec::new();
        for e in &entries {
            let Value::Package(f) = e else { continue };
            let (
                Some(Value::Integer(addr)),
                Some(Value::Integer(pin)),
                Some(src),
                Some(Value::Integer(index)),
            ) = (f.first(), f.get(1), f.get(2), f.get(3))
            else {
                continue;
            };
            let source = match src {
                Value::Integer(_) => None,
                Value::Ref(r) => match r.base {
                    Base::Node(n) if r.depth == 0 => Some(n),
                    _ => continue,
                },
                Value::String(s) => {
                    let Ok(text) = core::str::from_utf8(s) else { continue };
                    let Ok(p) = crate::name::NamePath::parse_text(text) else { continue };
                    match self.ns.lookup(bridge, &p) {
                        Some(n) => Some(n),
                        None => continue,
                    }
                }
                _ => continue,
            };
            let route = PciRoute {
                device: (*addr >> 16) as u16,
                pin: *pin as u8,
                source,
                index: *index as u32,
            };
            out.try_push(route).map_err(Error::from)?;
        }
        Ok(out)
    }

    /// The interrupt a route reaches: the GSI itself for a route without
    /// a source (level, active low: PCI's own signalling), else its link
    /// device's current one (_CRS); a link with none set (an IRQ of 0, or
    /// no descriptor) is given the first of its possible ones (_PRS)
    /// with _SRS, and read back.
    pub fn pci_irq(&mut self, route: &PciRoute) -> Result<PciIrq, Error> {
        let Some(link) = route.source else {
            return Ok(PciIrq { gsi: route.index, level: true, active_low: true, assigned: false });
        };
        let current = self.interrupts_of(link, *b"_CRS")?;
        if let Some(i) = current.filter(|i| i.list().iter().any(|&q| q != 0)) {
            let gsi = i.list().iter().copied().find(|&q| q != 0).unwrap_or(0);
            return Ok(PciIrq { gsi, level: !i.edge, active_low: i.active_low, assigned: false });
        }
        let possible = self
            .interrupts_of(link, *b"_PRS")?
            .ok_or(Error::from(ErrorKind::NotFound(*b"_PRS")))?;
        let &irq = possible.list().first().ok_or(Error::from(ErrorKind::NotFound(*b"_PRS")))?;
        let buf = resource::choose(&possible, irq).map_err(Error::from)?;
        self.call(link, *b"_SRS", &mut [Value::Buffer(buf)])?
            .ok_or(Error::from(ErrorKind::NotFound(*b"_SRS")))?;
        let now = self.interrupts_of(link, *b"_CRS")?.unwrap_or(possible);
        let gsi = now.list().iter().copied().find(|&q| q != 0).unwrap_or(irq);
        Ok(PciIrq { gsi, level: !now.edge, active_low: now.active_low, assigned: true })
    }

    fn interrupts_of(&mut self, node: NodeId, seg: Seg) -> Result<Option<Interrupts>, Error> {
        match self.child(node, seg)? {
            Some(Value::Buffer(b)) => Ok(resource::first_interrupts(&b)),
            Some(_) => Err(Error::from(ErrorKind::WrongType)),
            None => Ok(None),
        }
    }
}
