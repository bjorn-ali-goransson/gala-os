//! The ACPI namespace (ACPI 6.5, 5.3 "ACPI Namespace"): a tree of named
//! objects kept as an arena of nodes (`NodeId` its index, the root 0),
//! each with its parent, its children in definition order and its
//! object. A node removed (a method's own names when it returns) goes on
//! a free list and is used again; nothing points into the arena but ids.

use crate::error::ErrorKind;
use crate::mem::{MemResult, TryPush};
use crate::name::{NamePath, Seg, SegText};
use crate::value::Value;
use alloc::vec::Vec;
use core::fmt;

pub type NodeId = u32;
pub const ROOT: NodeId = 0;

/// The most nodes the namespace holds (a laptop's tables make a few
/// thousand).
pub const MAX_NODES: usize = 1 << 16;

/// Where a method's or a definition's AML is: its table and the range in
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code {
    pub table: u16,
    pub start: u32,
    pub end: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    pub code: Code,
    pub args: u8,
    pub serialized: bool,
    pub sync_level: u8,
}

/// The methods the interpreter answers itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Native {
    /// \_OSI (ACPI 6.5, 5.7.2): which interfaces the OS supports.
    Osi,
}

/// Operation region address spaces (ACPI 6.5, 19.6.100 "OperationRegion").
pub mod space {
    pub const SYSTEM_MEMORY: u8 = 0;
    pub const SYSTEM_IO: u8 = 1;
    pub const PCI_CONFIG: u8 = 2;
    pub const EMBEDDED_CONTROL: u8 = 3;
    pub const SMBUS: u8 = 4;
    pub const SYSTEM_CMOS: u8 = 5;
    pub const PCI_BAR_TARGET: u8 = 6;
    pub const IPMI: u8 = 7;
    pub const GPIO: u8 = 8;
    pub const GENERIC_SERIAL_BUS: u8 = 9;
    pub const PCC: u8 = 10;

    pub fn name(space: u8) -> &'static str {
        match space {
            SYSTEM_MEMORY => "SystemMemory",
            SYSTEM_IO => "SystemIO",
            PCI_CONFIG => "PCI_Config",
            EMBEDDED_CONTROL => "EmbeddedControl",
            SMBUS => "SMBus",
            SYSTEM_CMOS => "SystemCMOS",
            PCI_BAR_TARGET => "PciBarTarget",
            IPMI => "IPMI",
            GPIO => "GeneralPurposeIO",
            GENERIC_SERIAL_BUS => "GenericSerialBus",
            PCC => "PCC",
            0x80..=0xff => "OEM",
            _ => "reserved",
        }
    }
}

/// A PCI function's configuration space, as a PCI_Config region's device
/// names it (its `_ADR`, its host bridge's `_BBN` and `_SEG`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciAddress {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub space: u8,
    pub offset: u64,
    pub length: u64,
    /// For PCI_Config: found on the first access.
    pub pci: Option<PciAddress>,
}

/// How a field is reached (19.6.48 "Field", 19.6.64 "IndexField",
/// 19.6.7 "BankField").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Normal { region: NodeId },
    Index { index: NodeId, data: NodeId },
    Bank { region: NodeId, bank: NodeId, value: u64 },
}

/// FieldFlags' AccessType (bits 0-3).
pub mod access {
    pub const ANY: u8 = 0;
    pub const BYTE: u8 = 1;
    pub const WORD: u8 = 2;
    pub const DWORD: u8 = 3;
    pub const QWORD: u8 = 4;
    pub const BUFFER: u8 = 5;
}

/// FieldFlags' UpdateRule (bits 5-6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateRule {
    Preserve,
    WriteAsOnes,
    WriteAsZeros,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub kind: FieldKind,
    pub bit_offset: u64,
    pub bit_len: u64,
    pub access: u8,
    pub lock: bool,
    pub update: UpdateRule,
}

pub enum Object {
    /// A free node (on the free list).
    Free,
    /// A scope with nothing else to it (\_SB, \_GPE, Scope()).
    Scope,
    Device,
    Processor {
        id: u8,
        pblk: u32,
        plen: u8,
    },
    PowerResource {
        level: u8,
        order: u16,
    },
    ThermalZone,
    Method(Method),
    Native(Native),
    /// Name(): data.
    Name(Value),
    Mutex {
        sync_level: u8,
        depth: u32,
    },
    Event {
        count: u32,
    },
    Region(Region),
    Field(Field),
    /// CreateXField: bits of the buffer `source` refers to.
    BufferField {
        source: crate::value::Ref,
        bit_offset: u64,
        bit_len: u64,
    },
    Alias(NodeId),
    /// External(): declared, defined elsewhere (or never).
    External {
        object_type: u8,
        args: u8,
    },
}

impl Object {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Object::Free => "free",
            Object::Scope => "scope",
            Object::Device => "device",
            Object::Processor { .. } => "processor",
            Object::PowerResource { .. } => "power resource",
            Object::ThermalZone => "thermal zone",
            Object::Method(_) | Object::Native(_) => "method",
            Object::Name(_) => "name",
            Object::Mutex { .. } => "mutex",
            Object::Event { .. } => "event",
            Object::Region(_) => "operation region",
            Object::Field(_) => "field",
            Object::BufferField { .. } => "buffer field",
            Object::Alias(_) => "alias",
            Object::External { .. } => "external",
        }
    }

    /// Whether names are defined inside it (a scope for the search rules).
    pub fn is_scope(&self) -> bool {
        matches!(
            self,
            Object::Scope
                | Object::Device
                | Object::Processor { .. }
                | Object::PowerResource { .. }
                | Object::ThermalZone
                | Object::Method(_)
        )
    }
}

pub struct Node {
    pub name: Seg,
    pub parent: NodeId,
    pub children: Vec<NodeId>,
    pub object: Object,
}

pub struct Namespace {
    nodes: Vec<Node>,
    free: Vec<NodeId>,
    live: usize,
}

impl Namespace {
    pub fn new() -> MemResult<Namespace> {
        let mut nodes = Vec::new();
        nodes.try_push(Node {
            name: *b"\\___",
            parent: ROOT,
            children: Vec::new(),
            object: Object::Scope,
        })?;
        Ok(Namespace { nodes, free: Vec::new(), live: 1 })
    }

    /// How many nodes are in use.
    pub fn len(&self) -> usize {
        self.live
    }

    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(id as usize).filter(|n| !matches!(n.object, Object::Free))
    }

    pub fn node_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(id as usize).filter(|n| !matches!(n.object, Object::Free))
    }

    pub fn object(&self, id: NodeId) -> Option<&Object> {
        self.node(id).map(|n| &n.object)
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        (id != ROOT).then(|| self.node(id).map(|n| n.parent)).flatten()
    }

    pub fn child(&self, scope: NodeId, name: Seg) -> Option<NodeId> {
        let n = self.node(scope)?;
        n.children.iter().copied().find(|&c| self.nodes[c as usize].name == name)
    }

    /// Follows aliases (at most a few: a loop of them ends).
    pub fn resolve_alias(&self, mut id: NodeId) -> NodeId {
        for _ in 0..8 {
            match self.object(id) {
                Some(Object::Alias(target)) => id = *target,
                _ => break,
            }
        }
        id
    }

    /// The node a name reaches from `scope`, by the search rules (5.3): a
    /// single relative segment is looked for in `scope` and then each
    /// scope above it; any other name is followed from where it starts.
    pub fn lookup(&self, scope: NodeId, path: &NamePath) -> Option<NodeId> {
        if path.is_null() {
            return None;
        }
        if path.searches_up() {
            let mut s = scope;
            loop {
                if let Some(c) = self.child(s, path.segs[0]) {
                    return Some(self.resolve_alias(c));
                }
                if s == ROOT {
                    return None;
                }
                s = self.parent(s)?;
            }
        }
        let mut at = self.start(scope, path)?;
        for seg in path.segments() {
            at = self.resolve_alias(self.child(at, *seg)?);
        }
        Some(at)
    }

    /// Where a name's walk starts: the root, or `scope` and its parent
    /// prefixes.
    fn start(&self, scope: NodeId, path: &NamePath) -> Option<NodeId> {
        if path.absolute {
            return Some(ROOT);
        }
        let mut at = scope;
        for _ in 0..path.parents {
            at = self.parent(at)?;
        }
        Some(at)
    }

    /// The scope a new name goes in (all of the path but its last
    /// segment) and the segment.
    pub fn parent_of_new(
        &self,
        scope: NodeId,
        path: &NamePath,
    ) -> Result<(NodeId, Seg), ErrorKind> {
        let segs = path.segments();
        let (&last, rest) = segs.split_last().ok_or(ErrorKind::BadName)?;
        let mut at = self.start(scope, path).ok_or(ErrorKind::NoParent)?;
        for seg in rest {
            at = self.resolve_alias(self.child(at, *seg).ok_or(ErrorKind::NotFound(*seg))?);
        }
        Ok((at, last))
    }

    /// Adds `object` as `name` in `parent`. An existing External is
    /// replaced; any other existing name is an error.
    pub fn add(&mut self, parent: NodeId, name: Seg, object: Object) -> Result<NodeId, ErrorKind> {
        if let Some(existing) = self.child(parent, name) {
            let n = &mut self.nodes[existing as usize];
            if matches!(n.object, Object::External { .. }) {
                n.object = object;
                return Ok(existing);
            }
            return Err(ErrorKind::AlreadyExists(name));
        }
        if self.node(parent).is_none() {
            return Err(ErrorKind::NoParent);
        }
        self.nodes[parent as usize].children.try_reserve(1).map_err(|_| ErrorKind::OutOfMemory)?;
        let id = match self.free.pop() {
            Some(id) => {
                self.nodes[id as usize] = Node { name, parent, children: Vec::new(), object };
                id
            }
            None => {
                if self.nodes.len() >= MAX_NODES {
                    return Err(ErrorKind::TooLarge);
                }
                let id = self.nodes.len() as NodeId;
                self.nodes.try_push(Node { name, parent, children: Vec::new(), object })?;
                id
            }
        };
        // Room was reserved above.
        self.nodes[parent as usize].children.try_push(id)?;
        self.live += 1;
        Ok(id)
    }

    /// Removes `id` and everything under it. Reserves the free list's
    /// room first, so a removal cannot fail half way.
    pub fn remove(&mut self, id: NodeId) {
        if id == ROOT || self.node(id).is_none() {
            return;
        }
        let parent = self.nodes[id as usize].parent;
        if let Some(p) = self.nodes.get_mut(parent as usize) {
            p.children.retain(|&c| c != id);
        }
        self.free_subtree(id);
    }

    fn free_subtree(&mut self, id: NodeId) {
        // Iterative: a deep tree cannot exhaust the stack.
        let mut stack = core::mem::take(&mut self.nodes[id as usize].children);
        self.release(id);
        while let Some(c) = stack.pop() {
            let mut kids = core::mem::take(&mut self.nodes[c as usize].children);
            self.release(c);
            if stack.try_reserve(kids.len()).is_ok() {
                stack.append(&mut kids);
            }
            // Without room the grandchildren stay allocated but
            // unreachable: a leak, never a fault.
        }
    }

    fn release(&mut self, id: NodeId) {
        let n = &mut self.nodes[id as usize];
        n.object = Object::Free;
        self.live = self.live.saturating_sub(1);
        // A full free list leaves the node unused, not reachable.
        let _ = self.free.try_push(id);
    }

    /// Every live node under `scope`, depth first, in definition order,
    /// handed to `f` with its depth. Stops descending where `f` says no.
    pub fn walk(&self, scope: NodeId, mut f: impl FnMut(NodeId, usize) -> bool) {
        let mut stack: Vec<(NodeId, usize)> = Vec::new();
        let Some(n) = self.node(scope) else { return };
        for &c in n.children.iter().rev() {
            if stack.try_push((c, 1)).is_err() {
                return;
            }
        }
        while let Some((id, depth)) = stack.pop() {
            let Some(n) = self.node(id) else { continue };
            if !f(id, depth) {
                continue;
            }
            for &c in n.children.iter().rev() {
                if stack.try_push((c, depth + 1)).is_err() {
                    return;
                }
            }
        }
    }

    /// The node's absolute path, for logs (`\_SB_.PCI0.SATA`).
    pub fn path(&self, id: NodeId) -> PathText<'_> {
        PathText { ns: self, id }
    }
}

/// A node's path, written when formatted.
pub struct PathText<'a> {
    ns: &'a Namespace,
    id: NodeId,
}

impl fmt::Display for PathText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut segs = [[0u8; 4]; 32];
        let mut n = 0;
        let mut at = self.id;
        while at != ROOT && n < segs.len() {
            let Some(node) = self.ns.nodes.get(at as usize) else { break };
            segs[n] = node.name;
            n += 1;
            at = node.parent;
        }
        f.write_str("\\")?;
        for (i, s) in segs[..n].iter().rev().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{}", SegText(*s))?;
        }
        Ok(())
    }
}
