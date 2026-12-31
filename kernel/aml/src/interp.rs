//! The interpreter: definition blocks loaded (their code run as it is
//! read: ACPI 6.5, 5.5.2 "Control Method Execution", 20 "ACPI Machine
//! Language Specification"), methods evaluated, operation regions'
//! fields read and written through the `Platform`.
//!
//! The code is executed straight from the table's bytes: no tree is
//! built. A term with a package length (Scope, Device, Method, If, While,
//! Field, ...) says where it ends, so a body not taken is skipped and a
//! method's body is found again when it is called.
//!
//! Limits, so a broken or hostile table can neither hang nor crash the
//! kernel (`Limits`): a step budget per evaluation (each term and each
//! operand one step), nested expressions and calls bounded, each While's
//! iterations bounded, Sleep and Stall capped. Every error ends the
//! method it is in (and those that called it), is recorded with the
//! table, the offset of the term and the method (`last_errors`), and
//! leaves the namespace as it was but for what the method had changed.
//! While a table is loaded, an error inside a Scope, Device or other
//! named body skips to that body's end and the load goes on.

use crate::error::{Error, ErrorKind};
use crate::mem::{MemResult, TryPush, copy_bytes, try_box, zeroes};
use crate::name::{self, NamePath, Seg};
use crate::namespace::{
    Code, Field, FieldKind, Method, Namespace, Native, NodeId, Object, PciAddress, ROOT, Region,
    UpdateRule, access, space,
};
use crate::platform::Platform;
use crate::value::{Base, MAX_OBJECT, Ref, Value, mask, object_type, ones};
use alloc::vec::Vec;

pub(crate) type R<T> = Result<T, ErrorKind>;

/// The bounds on one evaluation (a load, a method called from outside).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Terms and operands evaluated.
    pub steps: u64,
    /// Operands nested in operands (each level a Rust frame).
    pub depth: u32,
    /// Method calls nested.
    pub calls: u32,
    /// Iterations of one While.
    pub loop_iterations: u64,
    /// The longest Sleep (ms) and Stall (us) honoured; longer ones are cut.
    pub sleep_ms: u64,
    pub stall_us: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            steps: 2_000_000,
            depth: 32,
            calls: 10,
            loop_iterations: 100_000,
            sleep_ms: 2_000,
            stall_us: 1_000,
        }
    }
}

/// A definition block as kept.
pub struct Table {
    pub signature: [u8; 4],
    pub oem_table_id: [u8; 8],
    pub revision: u8,
    pub data: Vec<u8>,
    pub checksum_ok: bool,
}

/// What loading one table gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadSummary {
    pub index: u16,
    pub nodes_before: usize,
    pub nodes_after: usize,
    pub errors: u32,
    pub checksum_ok: bool,
}

/// A Notify a method made (ACPI 6.5, 5.6.6 "Device Object Notifications"),
/// queued for the kernel to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notification {
    pub node: NodeId,
    pub value: u8,
}

/// The longest queue of notifications kept; more are counted as dropped.
pub const MAX_NOTIFICATIONS: usize = 64;
/// How many errors are kept for the state dump.
pub const KEPT_ERRORS: usize = 8;
/// The _OSI strings asked for that are kept (with their answers).
pub const KEPT_OSI: usize = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OsiQuery {
    pub text: [u8; 32],
    pub len: u8,
    pub answer: bool,
}

impl OsiQuery {
    pub fn text(&self) -> &[u8] {
        &self.text[..usize::from(self.len)]
    }
}

const ARGS: usize = 7;
const LOCALS: usize = 8;

struct Frame {
    serial: u32,
    method: NodeId,
    /// Arg0-Arg6, then Local0-Local7 (on the heap: a call's frame on the
    /// stack would cost a kilobyte of it).
    slots: Vec<Value>,
    /// Names the method made, removed when it returns.
    created: Vec<NodeId>,
}

#[derive(Clone, Copy)]
pub(crate) struct Ctx {
    table: u16,
    pos: usize,
    end: usize,
    scope: NodeId,
    wide: bool,
    /// The method's frame (an index in `frames`); None for a table's own code.
    frame: Option<usize>,
}

enum Flow {
    Normal,
    Return(Value),
    Break,
    Continue,
}

enum Target {
    Null,
    Debug,
    Ref(Ref),
}

pub struct Interpreter<P: Platform> {
    pub platform: P,
    pub ns: Namespace,
    pub limits: Limits,
    tables: Vec<Table>,
    frames: Vec<Frame>,
    serial: u32,
    steps: u64,
    depth: u32,
    notifications: Vec<Notification>,
    pub notifications_dropped: u64,
    errors: [Option<Error>; KEPT_ERRORS],
    pub error_count: u64,
    /// The table and offset of the opcode last decoded (where an error is).
    at: (u16, u32),
    /// The innermost method an error went through, with where.
    fault: Option<Error>,
    osi: [OsiQuery; KEPT_OSI],
    osi_count: usize,
    /// Methods run (calls from AML included), since the start.
    pub methods_run: u64,
    /// The most steps an evaluation took.
    pub max_steps: u64,
}

/// ExtOpPrefix's opcodes are 0x5bNN here.
const EXT: u16 = 0x5b00;

fn pkg_length_at(code: &[u8], at: usize) -> R<(usize, usize)> {
    let lead = *code.get(at).ok_or(ErrorKind::Truncated)?;
    let follow = usize::from(lead >> 6);
    if follow == 0 {
        return Ok((usize::from(lead & 0x3f), at + 1));
    }
    let mut len = usize::from(lead & 0x0f);
    for i in 0..follow {
        let b = *code.get(at + 1 + i).ok_or(ErrorKind::Truncated)?;
        len |= usize::from(b) << (4 + 8 * i);
    }
    Ok((len, at + 1 + follow))
}

impl<P: Platform> Interpreter<P> {
    /// An empty namespace with what the specification predefines (5.3.1
    /// "Predefined Root Namespaces", 5.7 "Predefined Objects"): \_GPE,
    /// \_PR, \_SB, \_SI, \_TZ, the global lock \_GL, \_OS, \_OSI, \_REV.
    pub fn new(platform: P) -> Result<Self, ErrorKind> {
        let mut it = Interpreter {
            platform,
            ns: Namespace::new()?,
            limits: Limits::default(),
            tables: Vec::new(),
            frames: Vec::new(),
            serial: 0,
            steps: 0,
            depth: 0,
            notifications: Vec::new(),
            notifications_dropped: 0,
            errors: [None; KEPT_ERRORS],
            error_count: 0,
            at: (0, 0),
            fault: None,
            osi: [OsiQuery::default(); KEPT_OSI],
            osi_count: 0,
            methods_run: 0,
            max_steps: 0,
        };
        for s in [b"_GPE", b"_PR_", b"_SB_", b"_SI_", b"_TZ_"] {
            it.ns.add(ROOT, *s, Object::Scope)?;
        }
        it.ns.add(ROOT, *b"_GL_", Object::Mutex { sync_level: 0, depth: 0 })?;
        it.ns.add(ROOT, *b"_OS_", Object::Name(Value::string(crate::osi::OS_NAME)?))?;
        it.ns.add(ROOT, *b"_OSI", Object::Native(Native::Osi))?;
        it.ns.add(ROOT, *b"_REV", Object::Name(Value::Integer(crate::osi::REVISION)))?;
        Ok(it)
    }

    pub fn tables(&self) -> &[Table] {
        &self.tables
    }

    /// The errors kept, oldest first.
    pub fn last_errors(&self) -> impl Iterator<Item = &Error> {
        let n = self.error_count as usize;
        let start = n.saturating_sub(KEPT_ERRORS);
        (start..n).filter_map(move |i| self.errors[i % KEPT_ERRORS].as_ref())
    }

    /// The _OSI strings asked for, each with its answer.
    pub fn osi_queries(&self) -> &[OsiQuery] {
        &self.osi[..self.osi_count]
    }

    /// Hands over (and forgets) the queued notifications.
    pub fn take_notifications(&mut self) -> Vec<Notification> {
        core::mem::take(&mut self.notifications)
    }

    fn record(&mut self, e: Error) {
        self.errors[(self.error_count % KEPT_ERRORS as u64) as usize] = Some(e);
        self.error_count += 1;
    }

    /// `kind` with where it happened: the innermost method it went
    /// through, else the last opcode decoded.
    fn located(&mut self, kind: ErrorKind) -> Error {
        match self.fault.take() {
            Some(e) if e.kind == kind => e,
            _ => Error { kind, table: self.at.0, offset: self.at.1, method: None },
        }
    }

    fn begin(&mut self) {
        self.steps = 0;
        self.depth = 0;
        self.fault = None;
    }

    fn end(&mut self) {
        self.max_steps = self.max_steps.max(self.steps);
    }

    // ---- Loading -------------------------------------------------------

    /// Loads a definition block (a DSDT or SSDT with its 36-byte header):
    /// its code runs at the root, defining its objects. A checksum that
    /// does not add up is reported and the table still loaded (firmware
    /// that gets it wrong is not rare; nothing here trusts the bytes
    /// more for it).
    pub fn load_table(&mut self, bytes: &[u8]) -> Result<LoadSummary, Error> {
        let header = bytes.get(..36).ok_or(Error::from(ErrorKind::Truncated))?;
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let data =
            bytes.get(..len).filter(|_| len >= 36).ok_or(Error::from(ErrorKind::Truncated))?;
        if self.tables.len() >= usize::from(u16::MAX) {
            return Err(Error::from(ErrorKind::TooLarge));
        }
        let checksum_ok = data.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0;
        let mut sig = [0; 4];
        sig.copy_from_slice(&data[..4]);
        let mut oem = [0; 8];
        oem.copy_from_slice(&data[16..24]);
        let table = Table {
            signature: sig,
            oem_table_id: oem,
            revision: data[8],
            data: copy_bytes(data).map_err(Error::from)?,
            checksum_ok,
        };
        let index = self.tables.len() as u16;
        self.tables.try_push(table).map_err(Error::from)?;
        let before = self.ns.len();
        let errors_before = self.error_count;
        self.begin();
        let mut ctx = Ctx {
            table: index,
            pos: 36,
            end: len,
            scope: ROOT,
            wide: self.tables[usize::from(index)].revision >= 2,
            frame: None,
        };
        self.load_list(&mut ctx);
        self.end();
        Ok(LoadSummary {
            index,
            nodes_before: before,
            nodes_after: self.ns.len(),
            errors: (self.error_count - errors_before) as u32,
            checksum_ok,
        })
    }

    /// A term list of a table's own code: an error in a term with a
    /// package length skips to its end, any other ends the list.
    fn load_list(&mut self, ctx: &mut Ctx) {
        while ctx.pos < ctx.end {
            let skip_to = self.term_end(ctx);
            match self.term(ctx) {
                Ok(_) => {}
                Err(kind) => {
                    let e = self.located(kind);
                    self.record(e);
                    if kind == ErrorKind::StepBudget {
                        return;
                    }
                    match skip_to {
                        Some(end) => ctx.pos = end,
                        None => return,
                    }
                    // A fresh budget for the rest of the table.
                    self.steps = 0;
                    self.depth = 0;
                }
            }
        }
    }

    /// Where the term at `ctx.pos` ends, when it has a package length.
    fn term_end(&self, ctx: &Ctx) -> Option<usize> {
        let code = self.code(ctx.table);
        let b = *code.get(ctx.pos)?;
        let at = match b {
            0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0xa0 | 0xa1 | 0xa2 => ctx.pos + 1,
            0x5b => match *code.get(ctx.pos + 1)? {
                0x81..=0x87 => ctx.pos + 2,
                _ => return None,
            },
            _ => return None,
        };
        let (len, _) = pkg_length_at(code, at).ok()?;
        let end = at + len;
        (end <= ctx.end && len > 0).then_some(end)
    }

    // ---- Evaluation from outside ---------------------------------------

    /// Evaluates the object `path` names (from the root, or relative to
    /// `scope`): a method is called with `args`, a field read, a name's
    /// data copied; any other object is a reference to it. Ok(None) when
    /// nothing has that name.
    pub fn evaluate_at(
        &mut self,
        scope: NodeId,
        path: &str,
        args: &mut [Value],
    ) -> Result<Option<Value>, Error> {
        let p = NamePath::parse_text(path).map_err(Error::from)?;
        // A relative name is looked for in `scope` only, as a child: the
        // search rules would find a parent's _STA for a device without one.
        let found = if p.searches_up() {
            self.ns.child(scope, p.segs[0]).map(|c| self.ns.resolve_alias(c))
        } else {
            self.ns.lookup(scope, &p)
        };
        let Some(id) = found else { return Ok(None) };
        self.evaluate_node(id, args).map(Some)
    }

    pub fn evaluate(&mut self, path: &str, args: &mut [Value]) -> Result<Option<Value>, Error> {
        self.evaluate_at(ROOT, path, args)
    }

    pub fn evaluate_node(&mut self, id: NodeId, args: &mut [Value]) -> Result<Value, Error> {
        self.begin();
        let r = self.value_of_node(id, args, true);
        self.end();
        self.frames.clear();
        r.map_err(|kind| {
            let mut e = self.located(kind);
            if e.method.is_none() && matches!(self.ns.object(id), Some(Object::Method(_))) {
                e.method = Some(id);
            }
            self.record(e);
            e
        })
    }

    /// The value of node `id`: a method called (with `args`), a field
    /// read, a name's data copied, else a reference to it.
    fn value_of_node(&mut self, id: NodeId, args: &mut [Value], wide: bool) -> R<Value> {
        match self.ns.object(id) {
            Some(Object::Method(_)) | Some(Object::Native(_)) => {
                if args.len() > ARGS {
                    return Err(ErrorKind::ArgCount);
                }
                let mut a = Vec::new();
                a.try_reserve_exact(ARGS + LOCALS).map_err(|_| ErrorKind::OutOfMemory)?;
                for v in args.iter_mut() {
                    a.try_push(core::mem::replace(v, Value::Uninit))?;
                }
                self.invoke(id, a, wide)
            }
            _ => self.read_node(id),
        }
    }

    // ---- Code reading --------------------------------------------------

    fn code(&self, table: u16) -> &[u8] {
        self.tables.get(usize::from(table)).map_or(&[], |t| &t.data)
    }

    fn peek(&self, ctx: &Ctx) -> R<u8> {
        if ctx.pos >= ctx.end {
            return Err(ErrorKind::Truncated);
        }
        self.code(ctx.table).get(ctx.pos).copied().ok_or(ErrorKind::Truncated)
    }

    fn byte(&mut self, ctx: &mut Ctx) -> R<u8> {
        let b = self.peek(ctx)?;
        ctx.pos += 1;
        Ok(b)
    }

    fn bytes<const N: usize>(&mut self, ctx: &mut Ctx) -> R<[u8; N]> {
        if ctx.pos + N > ctx.end {
            return Err(ErrorKind::Truncated);
        }
        let s = self.code(ctx.table).get(ctx.pos..ctx.pos + N).ok_or(ErrorKind::Truncated)?;
        let mut out = [0; N];
        out.copy_from_slice(s);
        ctx.pos += N;
        Ok(out)
    }

    fn opcode(&mut self, ctx: &mut Ctx) -> R<u16> {
        self.at = (ctx.table, ctx.pos as u32);
        let b = self.byte(ctx)?;
        if b == 0x5b {
            return Ok(EXT | u16::from(self.byte(ctx)?));
        }
        Ok(u16::from(b))
    }

    /// A PkgLength: the end it gives (from where it starts).
    fn pkg_end(&mut self, ctx: &mut Ctx) -> R<usize> {
        let start = ctx.pos;
        let (len, after) = pkg_length_at(self.code(ctx.table), start)?;
        let end = start.checked_add(len).ok_or(ErrorKind::BadLength)?;
        if end > ctx.end || end < after {
            return Err(ErrorKind::BadLength);
        }
        ctx.pos = after;
        Ok(end)
    }

    /// A PkgLength-encoded number (a field's width in bits).
    fn pkg_number(&mut self, ctx: &mut Ctx) -> R<u64> {
        let (len, after) = pkg_length_at(self.code(ctx.table), ctx.pos)?;
        if after > ctx.end {
            return Err(ErrorKind::Truncated);
        }
        ctx.pos = after;
        Ok(len as u64)
    }

    fn name_string(&mut self, ctx: &mut Ctx) -> R<NamePath> {
        let code = self.code(ctx.table);
        let (p, after) = name::decode(&code[..ctx.end.min(code.len())], ctx.pos)?;
        ctx.pos = after;
        Ok(p)
    }

    fn step(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > self.limits.steps {
            return Err(ErrorKind::StepBudget);
        }
        Ok(())
    }

    // ---- Frames --------------------------------------------------------

    fn frame_of(&self, serial: u32) -> Option<usize> {
        self.frames.iter().rposition(|f| f.serial == serial)
    }

    fn slot(&self, base: &Base) -> R<&Value> {
        match base {
            Base::Local { frame, index } => {
                let f = self.frame_of(*frame).ok_or(ErrorKind::StaleReference)?;
                self.frames[f].slots.get(ARGS + usize::from(*index)).ok_or(ErrorKind::WrongType)
            }
            Base::Arg { frame, index } => {
                let f = self.frame_of(*frame).ok_or(ErrorKind::StaleReference)?;
                self.frames[f].slots.get(usize::from(*index)).ok_or(ErrorKind::WrongType)
            }
            _ => Err(ErrorKind::WrongType),
        }
    }

    fn slot_mut(&mut self, base: &Base) -> R<&mut Value> {
        match base {
            Base::Local { frame, index } => {
                let f = self.frame_of(*frame).ok_or(ErrorKind::StaleReference)?;
                self.frames[f].slots.get_mut(ARGS + usize::from(*index)).ok_or(ErrorKind::WrongType)
            }
            Base::Arg { frame, index } => {
                let f = self.frame_of(*frame).ok_or(ErrorKind::StaleReference)?;
                self.frames[f].slots.get_mut(usize::from(*index)).ok_or(ErrorKind::WrongType)
            }
            _ => Err(ErrorKind::WrongType),
        }
    }

    /// LocalN or ArgN of the running method (the opcode `op`).
    fn frame_base(&self, ctx: &Ctx, op: u16) -> R<Base> {
        let f = ctx.frame.ok_or(ErrorKind::WrongType)?;
        let serial = self.frames.get(f).ok_or(ErrorKind::StaleReference)?.serial;
        Ok(match op {
            0x60..=0x67 => Base::Local { frame: serial, index: (op - 0x60) as u8 },
            _ => Base::Arg { frame: serial, index: (op - 0x68) as u8 },
        })
    }

    // ---- Methods -------------------------------------------------------

    /// Calls method `id` with `args` (as many as were given; room for
    /// all the slots is best reserved by the caller).
    #[inline(never)]
    fn invoke(&mut self, id: NodeId, mut args: Vec<Value>, wide: bool) -> R<Value> {
        let given = args.len();
        let m = match self.ns.object(id) {
            Some(Object::Method(m)) => *m,
            Some(Object::Native(n)) => {
                let n = *n;
                return self.native(n, args, given, wide);
            }
            _ => return Err(ErrorKind::WrongType),
        };
        if given > usize::from(m.args) {
            return Err(ErrorKind::ArgCount);
        }
        if self.frames.len() >= self.limits.calls as usize {
            return Err(ErrorKind::TooDeep);
        }
        self.serial = self.serial.wrapping_add(1);
        args.try_reserve_exact((ARGS + LOCALS).saturating_sub(given))
            .map_err(|_| ErrorKind::OutOfMemory)?;
        while args.len() < ARGS + LOCALS {
            args.try_push(Value::Uninit)?;
        }
        let frame = Frame { serial: self.serial, method: id, slots: args, created: Vec::new() };
        self.frames.try_push(frame)?;
        self.methods_run += 1;
        let mut ctx = Ctx {
            table: m.code.table,
            pos: m.code.start as usize,
            end: m.code.end as usize,
            scope: id,
            wide: self.tables.get(usize::from(m.code.table)).is_some_and(|t| t.revision >= 2),
            frame: Some(self.frames.len() - 1),
        };
        let r = self.term_list(&mut ctx);
        if let Some(frame) = self.frames.pop() {
            for &n in frame.created.iter().rev() {
                self.ns.remove(n);
            }
        }
        match r {
            Ok(Flow::Return(v)) => Ok(v),
            Ok(_) => Ok(Value::Integer(0)),
            Err(kind) => {
                if self.fault.is_none() {
                    self.fault =
                        Some(Error { kind, table: self.at.0, offset: self.at.1, method: Some(id) });
                }
                Err(kind)
            }
        }
    }

    fn native(&mut self, n: Native, args: Vec<Value>, given: usize, wide: bool) -> R<Value> {
        match n {
            Native::Osi => {
                if given < 1 {
                    return Err(ErrorKind::ArgCount);
                }
                let Value::String(s) = &args[0] else { return Err(ErrorKind::WrongType) };
                let yes = crate::osi::supported(s);
                self.note_osi(s, yes);
                Ok(Value::Integer(if yes { ones(wide) } else { 0 }))
            }
        }
    }

    fn note_osi(&mut self, s: &[u8], answer: bool) {
        let len = s.len().min(32);
        if self.osi[..self.osi_count].iter().any(|q| q.text() == &s[..len])
            || self.osi_count >= KEPT_OSI
        {
            return;
        }
        let mut q = OsiQuery { text: [0; 32], len: len as u8, answer };
        q.text[..len].copy_from_slice(&s[..len]);
        self.osi[self.osi_count] = q;
        self.osi_count += 1;
    }

    // ---- Term lists ----------------------------------------------------

    #[inline(never)]
    fn term_list(&mut self, ctx: &mut Ctx) -> R<Flow> {
        while ctx.pos < ctx.end {
            let flow = self.term(ctx)?;
            if !matches!(flow, Flow::Normal) {
                return Ok(flow);
            }
        }
        Ok(Flow::Normal)
    }

    /// A named object's body: with recovery while a table loads.
    fn body(&mut self, ctx: &mut Ctx) -> R<()> {
        if ctx.frame.is_none() {
            self.load_list(ctx);
            Ok(())
        } else {
            match self.term_list(ctx)? {
                Flow::Normal => Ok(()),
                // Return, Break or Continue in a Device inside a method:
                // nothing to return to.
                _ => Err(ErrorKind::WrongType),
            }
        }
    }

    fn sub(ctx: &Ctx, end: usize, scope: NodeId) -> Ctx {
        Ctx { table: ctx.table, pos: ctx.pos, end, scope, wide: ctx.wide, frame: ctx.frame }
    }

    /// Defines `path` (relative to `ctx.scope`) as `object`; a method's
    /// names are noted to be removed when it returns.
    fn define(&mut self, ctx: &Ctx, path: &NamePath, object: Object) -> R<NodeId> {
        let (parent, seg) = self.ns.parent_of_new(ctx.scope, path)?;
        let id = self.ns.add(parent, seg, object)?;
        if let Some(f) = ctx.frame
            && let Some(frame) = self.frames.get_mut(f)
            && frame.created.try_push(id).is_err()
        {
            self.ns.remove(id);
            return Err(ErrorKind::OutOfMemory);
        }
        Ok(id)
    }

    // ---- Terms ---------------------------------------------------------

    #[inline(never)]
    fn term(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.step()?;
        let b = self.peek(ctx)?;
        let op = if b == 0x5b {
            let code = self.code(ctx.table);
            EXT | u16::from(
                *code
                    .get(ctx.pos + 1)
                    .filter(|_| ctx.pos + 1 < ctx.end)
                    .ok_or(ErrorKind::Truncated)?,
            )
        } else {
            u16::from(b)
        };
        match op {
            0x08 => self.def_name(ctx),
            0x10 => self.def_scope(ctx),
            0x14 => self.def_method(ctx),
            0x06 => self.def_alias(ctx),
            0x15 => self.def_external(ctx),
            0x5b80 => self.def_region(ctx),
            0x5b81 | 0x5b86 | 0x5b87 => self.def_field(ctx),
            0x5b82..=0x5b85 => self.def_container(ctx),
            0x5b01 => {
                self.opcode(ctx)?;
                let p = self.name_string(ctx)?;
                let flags = self.byte(ctx)?;
                self.define(ctx, &p, Object::Mutex { sync_level: flags & 0x0f, depth: 0 })?;
                Ok(Flow::Normal)
            }
            0x5b02 => {
                self.opcode(ctx)?;
                let p = self.name_string(ctx)?;
                self.define(ctx, &p, Object::Event { count: 0 })?;
                Ok(Flow::Normal)
            }
            0x5b88 => {
                self.opcode(ctx)?;
                Err(ErrorKind::Unsupported("DataTableRegion"))
            }
            0x8a | 0x8b | 0x8c | 0x8d | 0x8f | 0x5b13 => self.def_buffer_field(ctx),
            0xa0 => self.def_if(ctx),
            0xa1 => {
                // An Else whose If was not just run: skipped.
                self.opcode(ctx)?;
                ctx.pos = self.pkg_end(ctx)?;
                Ok(Flow::Normal)
            }
            0xa2 => self.def_while(ctx),
            0xa4 => {
                self.opcode(ctx)?;
                let v = self.eval(ctx)?;
                Ok(Flow::Return(v))
            }
            0xa5 => {
                self.opcode(ctx)?;
                Ok(Flow::Break)
            }
            0x9f => {
                self.opcode(ctx)?;
                Ok(Flow::Continue)
            }
            0xa3 | 0xcc => {
                self.opcode(ctx)?;
                Ok(Flow::Normal)
            }
            0x86 => {
                self.opcode(ctx)?;
                let t = self.supername(ctx)?;
                let value = self.eval_integer(ctx)?;
                let Target::Ref(Ref { base: Base::Node(node), depth: 0, .. }) = t else {
                    return Err(ErrorKind::WrongType);
                };
                if self.notifications.len() >= MAX_NOTIFICATIONS
                    || self
                        .notifications
                        .try_push(Notification { node, value: value as u8 })
                        .is_err()
                {
                    self.notifications_dropped += 1;
                }
                Ok(Flow::Normal)
            }
            0x5b27 | 0x5b26 | 0x5b24 => {
                self.opcode(ctx)?;
                let id = self.supername_node(ctx)?;
                match (op, self.ns.node_mut(id).map(|n| &mut n.object)) {
                    (0x5b27, Some(Object::Mutex { depth, .. })) => *depth = depth.saturating_sub(1),
                    (0x5b26, Some(Object::Event { count })) => *count = 0,
                    (0x5b24, Some(Object::Event { count })) => *count = count.saturating_add(1),
                    _ => return Err(ErrorKind::WrongType),
                }
                Ok(Flow::Normal)
            }
            0x5b22 => {
                self.opcode(ctx)?;
                let ms = self.eval_integer(ctx)?;
                self.platform.sleep_ms(ms.min(self.limits.sleep_ms));
                Ok(Flow::Normal)
            }
            0x5b21 => {
                self.opcode(ctx)?;
                let us = self.eval_integer(ctx)?;
                self.platform.stall_us(us.min(self.limits.stall_us));
                Ok(Flow::Normal)
            }
            0x5b32 => {
                self.opcode(ctx)?;
                let ty = self.byte(ctx)?;
                let code = u32::from_le_bytes(self.bytes::<4>(ctx)?);
                let _arg = self.eval(ctx)?;
                Err(ErrorKind::Fatal(ty, code))
            }
            0x5b20 => {
                self.opcode(ctx)?;
                Err(ErrorKind::Unsupported("Load"))
            }
            0x5b2a => {
                self.opcode(ctx)?;
                Err(ErrorKind::Unsupported("Unload"))
            }
            _ => {
                self.eval(ctx)?;
                Ok(Flow::Normal)
            }
        }
    }

    #[inline(never)]
    fn def_name(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let p = self.name_string(ctx)?;
        let v = self.eval(ctx)?;
        self.define(ctx, &p, Object::Name(v))?;
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_scope(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let p = self.name_string(ctx)?;
        let id = if p.is_null() && p.absolute {
            ROOT
        } else {
            self.ns.lookup(ctx.scope, &p).ok_or(ErrorKind::NotFound(p.last()))?
        };
        match self.ns.object(id) {
            Some(o) if o.is_scope() || matches!(o, Object::External { .. }) => {}
            _ => return Err(ErrorKind::WrongType),
        }
        let mut sub = Self::sub(ctx, end, id);
        let r = self.body(&mut sub);
        ctx.pos = end;
        r.map(|()| Flow::Normal)
    }

    #[inline(never)]
    fn def_method(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let p = self.name_string(ctx)?;
        let flags = self.byte(ctx)?;
        let m = Method {
            code: Code { table: ctx.table, start: ctx.pos as u32, end: end as u32 },
            args: flags & 7,
            serialized: flags & 8 != 0,
            sync_level: flags >> 4,
        };
        ctx.pos = end;
        self.define(ctx, &p, Object::Method(m))?;
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_alias(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let source = self.name_string(ctx)?;
        let alias = self.name_string(ctx)?;
        let target =
            self.ns.lookup(ctx.scope, &source).ok_or(ErrorKind::NotFound(source.last()))?;
        self.define(ctx, &alias, Object::Alias(target))?;
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_external(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let p = self.name_string(ctx)?;
        let object_type = self.byte(ctx)?;
        let args = self.byte(ctx)?;
        if self.ns.lookup(ctx.scope, &p).is_none() {
            // Declared before it is defined (or in a table not loaded):
            // a placeholder the definition replaces. A scope that does not
            // exist yet is no error for a declaration.
            let _ = self.define(ctx, &p, Object::External { object_type, args: args & 7 });
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_region(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let p = self.name_string(ctx)?;
        let sp = self.byte(ctx)?;
        let offset = self.eval_integer(ctx)?;
        let length = self.eval_integer(ctx)?;
        self.define(ctx, &p, Object::Region(Region { space: sp, offset, length, pci: None }))?;
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_field(&mut self, ctx: &mut Ctx) -> R<Flow> {
        let op = self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let mut sub = Self::sub(ctx, end, ctx.scope);
        let lookup = |it: &mut Self, sub: &mut Ctx| -> R<NodeId> {
            let p = it.name_string(sub)?;
            it.ns.lookup(sub.scope, &p).ok_or(ErrorKind::NotFound(p.last()))
        };
        let kind = match op {
            0x5b81 => {
                let region = lookup(self, &mut sub)?;
                if !matches!(self.ns.object(region), Some(Object::Region(_))) {
                    return Err(ErrorKind::WrongType);
                }
                FieldKind::Normal { region }
            }
            0x5b86 => {
                let index = lookup(self, &mut sub)?;
                let data = lookup(self, &mut sub)?;
                FieldKind::Index { index, data }
            }
            _ => {
                let region = lookup(self, &mut sub)?;
                let bank = lookup(self, &mut sub)?;
                let value = self.eval_integer(&mut sub)?;
                FieldKind::Bank { region, bank, value }
            }
        };
        let flags = self.byte(&mut sub)?;
        let r = self.field_list(&mut sub, kind, flags);
        ctx.pos = end;
        r.map(|()| Flow::Normal)
    }

    #[inline(never)]
    fn field_list(&mut self, ctx: &mut Ctx, kind: FieldKind, flags: u8) -> R<()> {
        let mut bit: u64 = 0;
        let mut acc = flags & 0x0f;
        let update = match (flags >> 5) & 3 {
            1 => UpdateRule::WriteAsOnes,
            2 => UpdateRule::WriteAsZeros,
            _ => UpdateRule::Preserve,
        };
        while ctx.pos < ctx.end {
            self.step()?;
            self.at = (ctx.table, ctx.pos as u32);
            match self.peek(ctx)? {
                0x00 => {
                    ctx.pos += 1;
                    bit = bit.saturating_add(self.pkg_number(ctx)?);
                }
                0x01 => {
                    ctx.pos += 1;
                    acc = self.byte(ctx)? & 0x0f;
                    self.byte(ctx)?;
                }
                0x03 => {
                    ctx.pos += 1;
                    acc = self.byte(ctx)? & 0x0f;
                    self.byte(ctx)?;
                    self.byte(ctx)?;
                }
                0x02 => {
                    // Connection (GPIO, serial buses): not used by gala's
                    // regions; read past it.
                    ctx.pos += 1;
                    if self.peek(ctx)? == 0x11 {
                        self.eval(ctx)?;
                    } else {
                        self.name_string(ctx)?;
                    }
                }
                b if name::is_lead_char(b) => {
                    let seg: Seg = self.bytes::<4>(ctx)?;
                    if !seg[1..].iter().all(|&c| name::is_name_char(c)) {
                        return Err(ErrorKind::BadName);
                    }
                    let len = self.pkg_number(ctx)?;
                    let mut p = NamePath::NULL;
                    p.push(seg)?;
                    let f = Field {
                        kind,
                        bit_offset: bit,
                        bit_len: len,
                        access: acc,
                        lock: flags & 0x10 != 0,
                        update,
                    };
                    self.define(ctx, &p, Object::Field(f))?;
                    bit = bit.saturating_add(len);
                }
                b => return Err(ErrorKind::BadOpcode(u16::from(b))),
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn def_container(&mut self, ctx: &mut Ctx) -> R<Flow> {
        let op = self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let mut sub = Self::sub(ctx, end, ctx.scope);
        let p = self.name_string(&mut sub)?;
        let object = match op {
            0x5b82 => Object::Device,
            0x5b83 => {
                let id = self.byte(&mut sub)?;
                let pblk = u32::from_le_bytes(self.bytes::<4>(&mut sub)?);
                let plen = self.byte(&mut sub)?;
                Object::Processor { id, pblk, plen }
            }
            0x5b84 => {
                let level = self.byte(&mut sub)?;
                let order = u16::from_le_bytes(self.bytes::<2>(&mut sub)?);
                Object::PowerResource { level, order }
            }
            _ => Object::ThermalZone,
        };
        let id = self.define(ctx, &p, object)?;
        sub.scope = id;
        let r = self.body(&mut sub);
        ctx.pos = end;
        r.map(|()| Flow::Normal)
    }

    #[inline(never)]
    fn def_buffer_field(&mut self, ctx: &mut Ctx) -> R<Flow> {
        let op = self.opcode(ctx)?;
        let source = self.ref_operand(ctx)?;
        let index = self.eval_integer(ctx)?;
        let (bit_offset, bit_len) = match op {
            0x8d => (index, 1),
            0x8c => (index.saturating_mul(8), 8),
            0x8b => (index.saturating_mul(8), 16),
            0x8a => (index.saturating_mul(8), 32),
            0x8f => (index.saturating_mul(8), 64),
            _ => (index, self.eval_integer(ctx)?),
        };
        let p = self.name_string(ctx)?;
        if bit_len == 0 || bit_len > (MAX_OBJECT as u64) * 8 {
            return Err(ErrorKind::TooLarge);
        }
        self.define(ctx, &p, Object::BufferField { source, bit_offset, bit_len })?;
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn def_if(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let mut sub = Self::sub(ctx, end, ctx.scope);
        let taken = self.eval_integer(&mut sub)? != 0;
        let mut flow = Flow::Normal;
        if taken {
            flow = self.term_list(&mut sub)?;
        }
        ctx.pos = end;
        if ctx.pos < ctx.end && self.peek(ctx)? == 0xa1 {
            self.opcode(ctx)?;
            let else_end = self.pkg_end(ctx)?;
            if !taken {
                let mut sub = Self::sub(ctx, else_end, ctx.scope);
                flow = self.term_list(&mut sub)?;
            }
            ctx.pos = else_end;
        }
        Ok(flow)
    }

    #[inline(never)]
    fn def_while(&mut self, ctx: &mut Ctx) -> R<Flow> {
        self.opcode(ctx)?;
        let end = self.pkg_end(ctx)?;
        let start = ctx.pos;
        let mut iterations: u64 = 0;
        loop {
            let mut sub = Self::sub(ctx, end, ctx.scope);
            sub.pos = start;
            if self.eval_integer(&mut sub)? == 0 {
                break;
            }
            iterations += 1;
            if iterations > self.limits.loop_iterations {
                return Err(ErrorKind::LoopLimit);
            }
            match self.term_list(&mut sub)? {
                Flow::Break => break,
                Flow::Return(v) => {
                    ctx.pos = end;
                    return Ok(Flow::Return(v));
                }
                Flow::Normal | Flow::Continue => {}
            }
        }
        ctx.pos = end;
        Ok(Flow::Normal)
    }

    // ---- Operands ------------------------------------------------------

    #[inline(never)]
    fn eval(&mut self, ctx: &mut Ctx) -> R<Value> {
        self.step()?;
        if self.depth >= self.limits.depth {
            return Err(ErrorKind::TooDeep);
        }
        self.depth += 1;
        let r = self.eval_inner(ctx);
        self.depth -= 1;
        r
    }

    fn eval_integer(&mut self, ctx: &mut Ctx) -> R<u64> {
        let v = self.eval(ctx)?;
        self.integer_of(&v, ctx.wide)
    }

    /// An operand as an integer (a reference read first).
    fn integer_of(&mut self, v: &Value, wide: bool) -> R<u64> {
        match v {
            Value::Ref(r) => {
                let inner = self.read_ref(r)?;
                match inner {
                    Value::Ref(_) => Err(ErrorKind::WrongType),
                    other => other.to_integer(wide),
                }
            }
            other => other.to_integer(wide),
        }
    }

    /// An operand with references read (one level).
    fn data(&mut self, v: Value) -> R<Value> {
        match v {
            Value::Ref(r) => self.read_ref(&r),
            other => Ok(other),
        }
    }

    fn eval_data(&mut self, ctx: &mut Ctx) -> R<Value> {
        let v = self.eval(ctx)?;
        self.data(v)
    }

    #[inline(never)]
    fn eval_inner(&mut self, ctx: &mut Ctx) -> R<Value> {
        let b = self.peek(ctx)?;
        if name::starts_name(b) {
            return self.name_term(ctx);
        }
        let op = self.opcode(ctx)?;
        let wide = ctx.wide;
        Ok(match op {
            0x00 => Value::Integer(0),
            0x01 => Value::Integer(1),
            0xff => Value::Integer(ones(wide)),
            0x0a => Value::Integer(u64::from(self.byte(ctx)?)),
            0x0b => Value::Integer(u64::from(u16::from_le_bytes(self.bytes::<2>(ctx)?))),
            0x0c => Value::Integer(u64::from(u32::from_le_bytes(self.bytes::<4>(ctx)?))),
            0x0e => Value::Integer(mask(u64::from_le_bytes(self.bytes::<8>(ctx)?), wide)),
            0x0d => {
                let code = self.code(ctx.table);
                let rest = code.get(ctx.pos..ctx.end).ok_or(ErrorKind::Truncated)?;
                let n = rest.iter().position(|&c| c == 0).ok_or(ErrorKind::Truncated)?;
                let s = copy_bytes(&rest[..n])?;
                ctx.pos += n + 1;
                Value::String(s)
            }
            0x5b30 => Value::Integer(crate::osi::INTERPRETER_REVISION),
            0x60..=0x6e => {
                let base = self.frame_base(ctx, op)?;
                let v = self.slot(&base)?.try_clone()?;
                // An argument holding a reference reads as what it refers to.
                match (op, v) {
                    (0x68..=0x6e, Value::Ref(r)) => self.read_ref(&r)?,
                    (_, v) => v,
                }
            }
            0x11 => self.buffer(ctx)?,
            0x12 | 0x13 => self.package(ctx, op == 0x13)?,
            0x70 | 0x9d | 0x71 | 0x5b12 => self.op_store(op, ctx)?,
            0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x85 | 0x78
            | 0x80 | 0x81 | 0x82 | 0x5b28 | 0x5b29 | 0x75 | 0x76 => self.op_integer(op, ctx)?,
            0x73 | 0x84 | 0x96 | 0x99 | 0x97 | 0x98 | 0x9c | 0x9e => self.op_data(op, ctx)?,
            0x83 | 0x87 | 0x88 | 0x8e => self.op_refs(op, ctx)?,
            0x90..=0x95 => self.op_logic(op, ctx)?,
            0x89 | 0x5b23 | 0x5b25 | 0x5b33 | 0x5b1f | 0x5b31 => self.op_misc(op, ctx)?,
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_store(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x70 => {
                // A reference is stored as one (Store (RefOf (X), Local0)).
                let v = self.eval(ctx)?;
                let t = self.target(ctx)?;
                self.store(&t, v.try_clone()?, wide)?;
                v
            }
            0x9d => {
                let v = self.eval(ctx)?;
                let t = self.target(ctx)?;
                self.copy_object(&t, v.try_clone()?)?;
                v
            }
            0x71 => match self.supername(ctx)? {
                Target::Ref(r) => Value::Ref(r),
                _ => return Err(ErrorKind::WrongType),
            },
            0x5b12 => {
                let found = self.supername_opt(ctx)?;
                let t = self.target(ctx)?;
                match found {
                    Some(Target::Ref(r)) => {
                        self.store(&t, Value::Ref(r), wide)?;
                        Value::Integer(ones(wide))
                    }
                    _ => Value::Integer(0),
                }
            }
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_integer(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x72 | 0x74 | 0x77 | 0x79 | 0x7a | 0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x85 => {
                let a = self.eval_integer(ctx)?;
                let b = self.eval_integer(ctx)?;
                let r = match op {
                    0x72 => a.wrapping_add(b),
                    0x74 => a.wrapping_sub(b),
                    0x77 => a.wrapping_mul(b),
                    0x79 => a.checked_shl(u32::try_from(b).unwrap_or(u32::MAX)).unwrap_or(0),
                    0x7a => a.checked_shr(u32::try_from(b).unwrap_or(u32::MAX)).unwrap_or(0),
                    0x7b => a & b,
                    0x7c => !(a & b),
                    0x7d => a | b,
                    0x7e => !(a | b),
                    0x7f => a ^ b,
                    _ => a.checked_rem(b).ok_or(ErrorKind::DivideByZero)?,
                };
                self.result(ctx, Value::Integer(mask(r, wide)))?
            }
            0x78 => {
                let a = self.eval_integer(ctx)?;
                let b = self.eval_integer(ctx)?;
                let q = a.checked_div(b).ok_or(ErrorKind::DivideByZero)?;
                let rem = a % b;
                let t = self.target(ctx)?;
                self.store(&t, Value::Integer(rem), wide)?;
                self.result(ctx, Value::Integer(q))?
            }
            0x80 => {
                let a = self.eval_integer(ctx)?;
                self.result(ctx, Value::Integer(mask(!a, wide)))?
            }
            0x81 | 0x82 => {
                let a = self.eval_integer(ctx)?;
                let r = if a == 0 {
                    0
                } else if op == 0x81 {
                    64 - u64::from(a.leading_zeros())
                } else {
                    u64::from(a.trailing_zeros()) + 1
                };
                self.result(ctx, Value::Integer(r))?
            }
            0x5b28 | 0x5b29 => {
                let a = self.eval_integer(ctx)?;
                let r = if op == 0x5b28 { from_bcd(a) } else { to_bcd(a) };
                self.result(ctx, Value::Integer(mask(r, wide)))?
            }
            0x75 | 0x76 => {
                let t = self.supername(ctx)?;
                let Target::Ref(r) = &t else { return Err(ErrorKind::WrongType) };
                let v = self.read_ref(r)?;
                let v = self.integer_of(&v, wide)?;
                let n = mask(if op == 0x75 { v.wrapping_add(1) } else { v.wrapping_sub(1) }, wide);
                self.store(&t, Value::Integer(n), wide)?;
                Value::Integer(n)
            }
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_data(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x73 => {
                let a = self.eval_data(ctx)?;
                let b = self.eval_data(ctx)?;
                let r = concatenate(a, b, wide)?;
                self.result(ctx, r)?
            }
            0x84 => {
                let a = self.eval_data(ctx)?;
                let b = self.eval_data(ctx)?;
                let (Value::Buffer(a), Value::Buffer(b)) = (a, b) else {
                    return Err(ErrorKind::WrongType);
                };
                let r = concat_resources(&a, &b)?;
                self.result(ctx, Value::Buffer(r))?
            }
            0x96 => {
                let a = self.eval_data(ctx)?;
                let r = Value::Buffer(a.to_buffer(wide)?);
                self.result(ctx, r)?
            }
            0x99 => {
                let a = self.eval_data(ctx)?;
                let r = Value::Integer(a.to_integer_explicit(wide)?);
                self.result(ctx, r)?
            }
            0x97 | 0x98 => {
                let a = self.eval_data(ctx)?;
                let r = Value::String(to_text(&a, op == 0x98, wide)?);
                self.result(ctx, r)?
            }
            0x9c => {
                let a = self.eval_data(ctx)?;
                let len = self.eval_integer(ctx)?;
                let Value::Buffer(b) = a else { return Err(ErrorKind::WrongType) };
                let n = b
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(b.len())
                    .min(usize::try_from(len).unwrap_or(usize::MAX));
                let r = Value::String(copy_bytes(&b[..n])?);
                self.result(ctx, r)?
            }
            0x9e => {
                let a = self.eval_data(ctx)?;
                let index = self.eval_integer(ctx)?;
                let len = self.eval_integer(ctx)?;
                let cut = |s: &[u8]| -> MemResult<Vec<u8>> {
                    let start = usize::try_from(index).unwrap_or(usize::MAX).min(s.len());
                    let end = start
                        .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                        .min(s.len());
                    copy_bytes(&s[start..end])
                };
                let r = match &a {
                    Value::String(s) => Value::String(cut(s)?),
                    Value::Buffer(b) => Value::Buffer(cut(b)?),
                    _ => return Err(ErrorKind::WrongType),
                };
                self.result(ctx, r)?
            }
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_refs(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x83 => {
                let v = self.eval(ctx)?;
                match v {
                    Value::Ref(r) => self.read_ref(&r)?,
                    Value::String(s) => {
                        let text = core::str::from_utf8(&s).map_err(|_| ErrorKind::BadName)?;
                        let p = NamePath::parse_text(text)?;
                        let id =
                            self.ns.lookup(ctx.scope, &p).ok_or(ErrorKind::NotFound(p.last()))?;
                        self.read_node(id)?
                    }
                    _ => return Err(ErrorKind::WrongType),
                }
            }
            0x87 => {
                let t = self.supername(ctx)?;
                let Target::Ref(r) = &t else { return Err(ErrorKind::WrongType) };
                let v = self.read_ref(r)?;
                let v = self.data(v)?;
                Value::Integer(match &v {
                    Value::String(s) => s.len() as u64,
                    Value::Buffer(b) => b.len() as u64,
                    Value::Package(p) => p.len() as u64,
                    _ => return Err(ErrorKind::WrongType),
                })
            }
            0x88 => {
                let base = self.ref_operand(ctx)?;
                let i = self.eval_integer(ctx)?;
                let r =
                    base.element(usize::try_from(i).map_err(|_| ErrorKind::IndexOutOfRange)?)?;
                // The element must exist now (19.6.63 "Index").
                self.read_ref(&r)?;
                let t = self.target(ctx)?;
                if !matches!(t, Target::Null) {
                    self.store(&t, Value::Ref(r.try_clone()?), wide)?;
                }
                Value::Ref(r)
            }
            0x8e => {
                let t = self.supername(ctx)?;
                Value::Integer(match &t {
                    Target::Debug => object_type::DEBUG,
                    Target::Null => object_type::UNINIT,
                    Target::Ref(Ref { base: Base::Node(id), depth: 0, .. }) => self.node_type(*id),
                    Target::Ref(r) => {
                        let v = self.read_ref(r)?;
                        match v {
                            Value::Ref(Ref { base: Base::Node(id), depth: 0, .. }) => {
                                self.node_type(id)
                            }
                            v => v.type_number(),
                        }
                    }
                })
            }
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_logic(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x90 | 0x91 => {
                let a = self.eval_integer(ctx)? != 0;
                let b = self.eval_integer(ctx)? != 0;
                let r = if op == 0x90 { a && b } else { a || b };
                Value::Integer(if r { ones(wide) } else { 0 })
            }
            0x92 => {
                let a = self.eval_integer(ctx)?;
                Value::Integer(if a == 0 { ones(wide) } else { 0 })
            }
            0x93..=0x95 => {
                let a = self.eval_data(ctx)?;
                let b = self.eval_data(ctx)?;
                let ord = compare(&a, &b, wide)?;
                let r = match op {
                    0x93 => ord == core::cmp::Ordering::Equal,
                    0x94 => ord == core::cmp::Ordering::Greater,
                    _ => ord == core::cmp::Ordering::Less,
                };
                Value::Integer(if r { ones(wide) } else { 0 })
            }
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    #[inline(never)]
    fn op_misc(&mut self, op: u16, ctx: &mut Ctx) -> R<Value> {
        let wide = ctx.wide;
        Ok(match op {
            0x89 => self.match_op(ctx)?,
            0x5b23 => {
                let id = self.supername_node(ctx)?;
                let _timeout = self.bytes::<2>(ctx)?;
                match self.ns.node_mut(id).map(|n| &mut n.object) {
                    Some(Object::Mutex { depth, .. }) => *depth = depth.saturating_add(1),
                    _ => return Err(ErrorKind::WrongType),
                }
                // Acquired (one thread runs AML at a time).
                Value::Integer(0)
            }
            0x5b25 => {
                let id = self.supername_node(ctx)?;
                let _timeout = self.eval_integer(ctx)?;
                match self.ns.node_mut(id).map(|n| &mut n.object) {
                    Some(Object::Event { count }) if *count > 0 => {
                        *count -= 1;
                        Value::Integer(0)
                    }
                    // Nothing signals it while this method runs: timed out.
                    Some(Object::Event { .. }) => Value::Integer(ones(wide)),
                    _ => return Err(ErrorKind::WrongType),
                }
            }
            0x5b33 => Value::Integer(self.platform.timer_100ns()),
            0x5b1f => return Err(ErrorKind::Unsupported("LoadTable")),
            0x5b31 => return Err(ErrorKind::WrongType),
            op => return Err(ErrorKind::BadOpcode(op)),
        })
    }

    /// Stores an operator's result in its Target operand (read next) and
    /// gives it back.
    fn result(&mut self, ctx: &mut Ctx, v: Value) -> R<Value> {
        let t = self.target(ctx)?;
        if !matches!(t, Target::Null) {
            self.store(&t, v.try_clone()?, ctx.wide)?;
        }
        Ok(v)
    }

    fn node_type(&self, id: NodeId) -> u64 {
        use object_type::*;
        match self.ns.object(id) {
            Some(Object::Name(v)) => v.type_number(),
            Some(Object::Device) => DEVICE,
            Some(Object::Processor { .. }) => PROCESSOR,
            Some(Object::PowerResource { .. }) => POWER_RESOURCE,
            Some(Object::ThermalZone) => THERMAL_ZONE,
            Some(Object::Method(_) | Object::Native(_)) => METHOD,
            Some(Object::Mutex { .. }) => MUTEX,
            Some(Object::Event { .. }) => EVENT,
            Some(Object::Region(_)) => REGION,
            Some(Object::Field(_)) => FIELD_UNIT,
            Some(Object::BufferField { .. }) => BUFFER_FIELD,
            _ => UNINIT,
        }
    }

    /// A NameString as an operand: a method called with its arguments,
    /// a name's data, a field read, else a reference to the object.
    #[inline(never)]
    fn name_term(&mut self, ctx: &mut Ctx) -> R<Value> {
        self.at = (ctx.table, ctx.pos as u32);
        let p = self.name_string(ctx)?;
        let Some(id) = self.ns.lookup(ctx.scope, &p) else {
            return Err(ErrorKind::NotFound(p.last()));
        };
        let wanted = match self.ns.object(id) {
            Some(Object::Method(m)) => Some(m.args),
            Some(Object::Native(Native::Osi)) => Some(1),
            Some(Object::External { object_type: 8, .. }) => {
                return Err(ErrorKind::NotFound(p.last()));
            }
            _ => None,
        };
        let Some(n) = wanted else { return self.read_node(id) };
        let mut args = Vec::new();
        args.try_reserve_exact(ARGS + LOCALS).map_err(|_| ErrorKind::OutOfMemory)?;
        // References go in as they are: the method reads through them
        // (an ArgN holding one reads as what it refers to) and stores
        // through them.
        for _ in 0..n {
            let v = self.eval(ctx)?;
            args.try_push(v)?;
        }
        self.invoke(id, args, ctx.wide)
    }

    /// The value of a named object (no call for a method: an error).
    #[inline(never)]
    fn read_node(&mut self, id: NodeId) -> R<Value> {
        match self.ns.object(id) {
            Some(Object::Name(v)) => Ok(v.try_clone()?),
            Some(Object::Field(f)) => {
                let f = *f;
                self.read_field(&f)
            }
            Some(Object::BufferField { .. }) => self.read_buffer_field(id),
            Some(Object::Method(_) | Object::Native(_)) => self.invoke(id, Vec::new(), true),
            Some(Object::Free) | None => Err(ErrorKind::StaleReference),
            Some(_) => Ok(Value::Ref(Ref::node(id))),
        }
    }

    /// The operand Index, CreateXField and the like take a buffer,
    /// string or package from: a reference to the object itself when it
    /// has a name or is a method's local or argument, so a store through
    /// the result changes it.
    #[inline(never)]
    fn ref_operand(&mut self, ctx: &mut Ctx) -> R<Ref> {
        let b = self.peek(ctx)?;
        if (0x60..=0x6e).contains(&b) {
            self.opcode(ctx)?;
            let base = self.frame_base(ctx, u16::from(b))?;
            if let Value::Ref(r) = self.slot(&base)? {
                return r.try_clone();
            }
            return Ok(Ref::to(base));
        }
        if name::starts_name(b) {
            let save = ctx.pos;
            let p = self.name_string(ctx)?;
            let id = self.ns.lookup(ctx.scope, &p).ok_or(ErrorKind::NotFound(p.last()))?;
            if matches!(self.ns.object(id), Some(Object::Name(_))) {
                return Ok(Ref::node(id));
            }
            ctx.pos = save;
        }
        match self.eval(ctx)? {
            Value::Ref(r) => Ok(r),
            v => Ok(Ref::to(Base::Temp(try_box(v)?))),
        }
    }

    /// A SuperName (an object to act on, not its value).
    fn supername(&mut self, ctx: &mut Ctx) -> R<Target> {
        self.supername_opt(ctx)?.ok_or(ErrorKind::NotFound([0; 4]))
    }

    /// A SuperName; None for a name that resolves to nothing (CondRefOf).
    #[inline(never)]
    fn supername_opt(&mut self, ctx: &mut Ctx) -> R<Option<Target>> {
        let b = self.peek(ctx)?;
        if name::starts_name(b) {
            let p = self.name_string(ctx)?;
            let Some(id) = self.ns.lookup(ctx.scope, &p) else { return Ok(None) };
            // A method's name is the method itself here (ObjectType,
            // RefOf, CondRefOf (\_OSI)): not a call.
            return Ok(Some(Target::Ref(Ref::node(id))));
        }
        if (0x60..=0x6e).contains(&b) {
            self.opcode(ctx)?;
            let base = self.frame_base(ctx, u16::from(b))?;
            if matches!(base, Base::Arg { .. })
                && let Value::Ref(r) = self.slot(&base)?
            {
                return Ok(Some(Target::Ref(r.try_clone()?)));
            }
            return Ok(Some(Target::Ref(Ref::to(base))));
        }
        if b == 0x5b && self.code(ctx.table).get(ctx.pos + 1) == Some(&0x31) {
            ctx.pos += 2;
            return Ok(Some(Target::Debug));
        }
        if b == 0x00 {
            ctx.pos += 1;
            return Ok(Some(Target::Null));
        }
        match self.eval(ctx)? {
            Value::Ref(r) => Ok(Some(Target::Ref(r))),
            _ => Err(ErrorKind::WrongType),
        }
    }

    fn supername_node(&mut self, ctx: &mut Ctx) -> R<NodeId> {
        match self.supername(ctx)? {
            Target::Ref(Ref { base: Base::Node(id), depth: 0, .. }) => Ok(id),
            _ => Err(ErrorKind::WrongType),
        }
    }

    /// A Target operand: a SuperName or the null name.
    fn target(&mut self, ctx: &mut Ctx) -> R<Target> {
        let b = self.peek(ctx)?;
        if b == 0x00 {
            ctx.pos += 1;
            return Ok(Target::Null);
        }
        self.supername(ctx)
    }

    // ---- References ----------------------------------------------------

    /// What a reference refers to, copied (an element of a buffer or
    /// string is its byte as an integer).
    #[inline(never)]
    fn read_ref(&mut self, r: &Ref) -> R<Value> {
        if r.depth == 0 {
            return match &r.base {
                Base::Node(id) => self.read_node(*id),
                Base::Temp(v) => Ok(v[0].try_clone()?),
                base => Ok(self.slot(base)?.try_clone()?),
            };
        }
        // The object the path starts in: a name's data is read in place,
        // a field's value (or another reference's) first.
        let owned = match &r.base {
            Base::Node(id) => match self.ns.object(*id) {
                Some(Object::Name(Value::Ref(inner))) => {
                    let inner = inner.try_clone()?;
                    Some(self.read_ref(&inner)?)
                }
                Some(Object::Name(_)) => None,
                _ => Some(self.read_node(*id)?),
            },
            Base::Temp(_) => None,
            base => match self.slot(base)? {
                Value::Ref(inner) => {
                    let inner = inner.try_clone()?;
                    Some(self.read_ref(&inner)?)
                }
                _ => None,
            },
        };
        let root: &Value = match (&owned, &r.base) {
            (Some(v), _) => v,
            (None, Base::Node(id)) => match self.ns.object(*id) {
                Some(Object::Name(v)) => v,
                _ => return Err(ErrorKind::StaleReference),
            },
            (None, Base::Temp(v)) => &v[0],
            (None, base) => self.slot(base)?,
        };
        element_of(root, r.indices())
    }

    /// Stores `v` where the target says (19.3.5.8 "Data Type Conversion
    /// Rules" for a named object: the value converted to the name's
    /// type; a local or argument takes the value as it is).
    #[inline(never)]
    fn store(&mut self, t: &Target, v: Value, wide: bool) -> R<()> {
        match t {
            Target::Null => Ok(()),
            Target::Debug => {
                let text = debug_text(&v, wide)?;
                self.platform.debug(&text);
                Ok(())
            }
            Target::Ref(r) => self.write_ref(r, v, wide, false),
        }
    }

    /// CopyObject: as Store, without converting to the target's type.
    fn copy_object(&mut self, t: &Target, v: Value) -> R<()> {
        match t {
            Target::Ref(r) => self.write_ref(r, v, true, true),
            other => self.store(other, v, true),
        }
    }

    #[inline(never)]
    fn write_ref(&mut self, r: &Ref, v: Value, wide: bool, copy: bool) -> R<()> {
        if r.depth == 0 {
            return match &r.base {
                Base::Node(id) => self.store_node(*id, v, wide, copy),
                Base::Temp(_) => Ok(()),
                base => {
                    *self.slot_mut(base)? = v;
                    Ok(())
                }
            };
        }
        // An element: a package's replaced, a buffer's or string's byte set.
        let byte = match &v {
            Value::Integer(_) | Value::Buffer(_) | Value::String(_) => v.to_integer(wide).ok(),
            _ => None,
        };
        let inner = match &r.base {
            Base::Node(id) => match self.ns.object(*id) {
                Some(Object::Name(Value::Ref(inner))) => Some(inner.try_clone()?),
                Some(Object::Name(_)) => None,
                _ => return Err(ErrorKind::WrongType),
            },
            Base::Temp(_) => return Ok(()),
            base => match self.slot(base)? {
                Value::Ref(inner) => Some(inner.try_clone()?),
                _ => None,
            },
        };
        if let Some(mut inner) = inner {
            for &i in r.indices() {
                inner = inner.element(i)?;
            }
            return self.write_ref(&inner, v, wide, copy);
        }
        let root: &mut Value = match &r.base {
            Base::Node(id) => match self.ns.node_mut(*id).map(|n| &mut n.object) {
                Some(Object::Name(v)) => v,
                _ => return Err(ErrorKind::StaleReference),
            },
            base => self.slot_mut(base)?,
        };
        let (last, path) = r.indices().split_last().ok_or(ErrorKind::WrongType)?;
        let mut at = root;
        for &i in path {
            at = match at {
                Value::Package(p) => p.get_mut(i).ok_or(ErrorKind::IndexOutOfRange)?,
                _ => return Err(ErrorKind::WrongType),
            };
        }
        match at {
            Value::Package(p) => *p.get_mut(*last).ok_or(ErrorKind::IndexOutOfRange)? = v,
            Value::Buffer(b) => {
                *b.get_mut(*last).ok_or(ErrorKind::IndexOutOfRange)? =
                    byte.ok_or(ErrorKind::WrongType)? as u8
            }
            Value::String(s) => {
                *s.get_mut(*last).ok_or(ErrorKind::IndexOutOfRange)? =
                    byte.ok_or(ErrorKind::WrongType)? as u8
            }
            _ => return Err(ErrorKind::WrongType),
        }
        Ok(())
    }

    #[inline(never)]
    fn store_node(&mut self, id: NodeId, v: Value, wide: bool, copy: bool) -> R<()> {
        match self.ns.object(id) {
            Some(Object::Field(f)) => {
                let f = *f;
                self.write_field(&f, &v)
            }
            Some(Object::BufferField { .. }) => self.write_buffer_field(id, &v, wide),
            Some(Object::Name(Value::Ref(inner))) if !copy => {
                // A name holding a reference: the store goes through it.
                let inner = inner.try_clone()?;
                self.write_ref(&inner, v, wide, copy)
            }
            Some(Object::Name(existing))
                if !copy && matches!(v, Value::Ref(_)) && !matches!(existing, Value::Uninit) =>
            {
                // Converted to the name's type: what the reference refers to.
                let Value::Ref(r) = v else { return Err(ErrorKind::WrongType) };
                let inner = self.read_ref(&r)?;
                if matches!(inner, Value::Ref(_)) {
                    return Err(ErrorKind::WrongType);
                }
                self.store_node(id, inner, wide, copy)
            }
            Some(Object::Name(existing)) => {
                let new = if copy {
                    v
                } else {
                    match (existing, v) {
                        (Value::Integer(_), v) => Value::Integer(v.to_integer(wide)?),
                        (Value::String(_), v) => Value::String(v.to_string(wide)?),
                        (Value::Buffer(old), v) => {
                            // The buffer keeps its length (the value cut
                            // or zero-filled to it).
                            let src = v.to_buffer(wide)?;
                            let mut b = zeroes(old.len())?;
                            let n = b.len().min(src.len());
                            b[..n].copy_from_slice(&src[..n]);
                            Value::Buffer(b)
                        }
                        (_, v) => v,
                    }
                };
                if let Some(Object::Name(slot)) = self.ns.node_mut(id).map(|n| &mut n.object) {
                    *slot = new;
                }
                Ok(())
            }
            _ => Err(ErrorKind::WrongType),
        }
    }

    // ---- Data objects --------------------------------------------------

    #[inline(never)]
    fn buffer(&mut self, ctx: &mut Ctx) -> R<Value> {
        let end = self.pkg_end(ctx)?;
        let mut sub = Self::sub(ctx, end, ctx.scope);
        let size = self.eval_integer(&mut sub)?;
        let size = usize::try_from(size).map_err(|_| ErrorKind::TooLarge)?;
        let init = self.code(ctx.table).get(sub.pos..end).ok_or(ErrorKind::Truncated)?;
        let len = size.max(init.len());
        if len > MAX_OBJECT {
            return Err(ErrorKind::TooLarge);
        }
        let mut b = zeroes(len)?;
        b[..init.len()].copy_from_slice(init);
        ctx.pos = end;
        Ok(Value::Buffer(b))
    }

    #[inline(never)]
    fn package(&mut self, ctx: &mut Ctx, variable: bool) -> R<Value> {
        let end = self.pkg_end(ctx)?;
        let mut sub = Self::sub(ctx, end, ctx.scope);
        let count =
            if variable { self.eval_integer(&mut sub)? } else { u64::from(self.byte(&mut sub)?) };
        let count = usize::try_from(count).map_err(|_| ErrorKind::TooLarge)?;
        if count > MAX_OBJECT / 16 {
            return Err(ErrorKind::TooLarge);
        }
        let mut elements = Vec::new();
        elements.try_reserve_exact(count).map_err(|_| ErrorKind::OutOfMemory)?;
        while sub.pos < end {
            self.step()?;
            let b = self.peek(&sub)?;
            let e = if name::starts_name(b) {
                // A name in a package is a reference to the object (not
                // its value); one not defined (yet) is kept as its path.
                let p = self.name_string(&mut sub)?;
                match self.ns.lookup(sub.scope, &p) {
                    Some(id) => Value::Ref(Ref::node(id)),
                    None => {
                        let mut text = Vec::new();
                        write_path(&mut text, &p)?;
                        Value::String(text)
                    }
                }
            } else {
                self.eval(&mut sub)?
            };
            if elements.len() >= MAX_OBJECT / 16 {
                return Err(ErrorKind::TooLarge);
            }
            elements.try_push(e)?;
        }
        while elements.len() < count {
            elements.try_push(Value::Uninit)?;
        }
        ctx.pos = end;
        Ok(Value::Package(elements))
    }

    #[inline(never)]
    fn match_op(&mut self, ctx: &mut Ctx) -> R<Value> {
        let pkg = self.eval_data(ctx)?;
        let op1 = self.byte(ctx)?;
        let obj1 = self.eval_data(ctx)?;
        let op2 = self.byte(ctx)?;
        let obj2 = self.eval_data(ctx)?;
        let start = self.eval_integer(ctx)?;
        let Value::Package(p) = pkg else { return Err(ErrorKind::WrongType) };
        let test = |op: u8, e: &Value, o: &Value| -> bool {
            use core::cmp::Ordering::*;
            if op == 0 {
                return true;
            }
            let Ok(ord) = compare(e, o, ctx.wide) else { return false };
            match op {
                1 => ord == Equal,
                2 => ord != Greater,
                3 => ord == Less,
                4 => ord != Less,
                5 => ord == Greater,
                _ => false,
            }
        };
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        for (i, e) in p.iter().enumerate().skip(start) {
            if matches!(e, Value::Integer(_) | Value::String(_) | Value::Buffer(_))
                && test(op1, e, &obj1)
                && test(op2, e, &obj2)
            {
                return Ok(Value::Integer(i as u64));
            }
        }
        Ok(Value::Integer(ones(ctx.wide)))
    }

    // ---- Fields --------------------------------------------------------

    /// The access unit in bytes: the field's AccessType, or for AnyAcc the
    /// smallest naturally aligned unit holding the whole field (bytes for
    /// one longer than 64 bits).
    fn access_bytes(f: &Field) -> u64 {
        match f.access {
            access::WORD => 2,
            access::DWORD => 4,
            access::QWORD => 8,
            access::ANY => {
                let last = f.bit_offset.saturating_add(f.bit_len.max(1) - 1);
                [1u64, 2, 4, 8]
                    .into_iter()
                    .find(|w| f.bit_offset / (w * 8) == last / (w * 8))
                    .unwrap_or(1)
            }
            _ => 1,
        }
    }

    #[inline(never)]
    fn read_field(&mut self, f: &Field) -> R<Value> {
        if f.bit_len > (MAX_OBJECT as u64) * 8 {
            return Err(ErrorKind::TooLarge);
        }
        let w = Self::access_bytes(f);
        let unit_bits = w * 8;
        let mut out = zeroes(f.bit_len.div_ceil(8) as usize)?;
        let end = f.bit_offset.saturating_add(f.bit_len);
        let (mut bit, mut done) = (f.bit_offset, 0);
        while bit < end {
            self.step()?;
            let in_unit = bit % unit_bits;
            let take = (unit_bits - in_unit).min(end - bit);
            let raw = self.unit_read(f, (bit / unit_bits) * w, w)?;
            put_bits(&mut out, done, take, (raw >> in_unit) & low_mask(take));
            bit += take;
            done += take;
        }
        Ok(if f.bit_len <= 64 {
            Value::Integer(crate::value::le_integer(&out, 8))
        } else {
            Value::Buffer(out)
        })
    }

    #[inline(never)]
    fn write_field(&mut self, f: &Field, v: &Value) -> R<()> {
        let src = match v {
            Value::Integer(i) => copy_bytes(&i.to_le_bytes())?,
            Value::Buffer(b) | Value::String(b) => copy_bytes(b)?,
            Value::Ref(r) => {
                let inner = self.read_ref(r)?;
                return match inner {
                    Value::Ref(_) => Err(ErrorKind::WrongType),
                    inner => self.write_field(f, &inner),
                };
            }
            _ => return Err(ErrorKind::WrongType),
        };
        let w = Self::access_bytes(f);
        let unit_bits = w * 8;
        let end = f.bit_offset.saturating_add(f.bit_len);
        let (mut bit, mut done) = (f.bit_offset, 0);
        while bit < end {
            self.step()?;
            let in_unit = bit % unit_bits;
            let take = (unit_bits - in_unit).min(end - bit);
            let at = (bit / unit_bits) * w;
            let chunk = get_bits(&src, done, take);
            let value = if take == unit_bits {
                chunk
            } else {
                let base = match f.update {
                    UpdateRule::Preserve => self.unit_read(f, at, w)?,
                    UpdateRule::WriteAsOnes => low_mask(unit_bits),
                    UpdateRule::WriteAsZeros => 0,
                };
                let m = low_mask(take) << in_unit;
                (base & !m) | (chunk << in_unit)
            };
            self.unit_write(f, at, w, value)?;
            bit += take;
            done += take;
        }
        Ok(())
    }

    fn nest(&mut self) -> R<()> {
        if self.depth >= self.limits.depth {
            return Err(ErrorKind::TooDeep);
        }
        self.depth += 1;
        Ok(())
    }

    fn unit_read(&mut self, f: &Field, at: u64, w: u64) -> R<u64> {
        self.nest()?;
        let r = match f.kind {
            FieldKind::Normal { region } => self.region_read(region, at, w),
            FieldKind::Bank { region, bank, value } => self
                .store_node(bank, Value::Integer(value), true, false)
                .and_then(|()| self.region_read(region, at, w)),
            FieldKind::Index { index, data } => self
                .store_node(index, Value::Integer(at), true, false)
                .and_then(|()| self.read_node(data))
                .and_then(|v| v.to_integer(true)),
        };
        self.depth -= 1;
        r
    }

    fn unit_write(&mut self, f: &Field, at: u64, w: u64, value: u64) -> R<()> {
        self.nest()?;
        let r = match f.kind {
            FieldKind::Normal { region } => self.region_write(region, at, w, value),
            FieldKind::Bank { region, bank, value: bv } => self
                .store_node(bank, Value::Integer(bv), true, false)
                .and_then(|()| self.region_write(region, at, w, value)),
            FieldKind::Index { index, data } => self
                .store_node(index, Value::Integer(at), true, false)
                .and_then(|()| self.store_node(data, Value::Integer(value), true, false)),
        };
        self.depth -= 1;
        r
    }

    fn region_of(&mut self, id: NodeId, at: u64, w: u64) -> R<(Region, u64, Option<PciAddress>)> {
        let Some(Object::Region(reg)) = self.ns.object(id) else {
            return Err(ErrorKind::WrongType);
        };
        let reg = *reg;
        if at.checked_add(w).is_none_or(|e| e > reg.length) {
            return Err(ErrorKind::RegionBounds);
        }
        let pci = if reg.space == space::PCI_CONFIG { Some(self.pci_address(id)?) } else { None };
        Ok((reg, reg.offset.wrapping_add(at), pci))
    }

    fn region_read(&mut self, id: NodeId, at: u64, w: u64) -> R<u64> {
        let (reg, address, pci) = self.region_of(id, at, w)?;
        self.platform
            .read(reg.space, address, pci, (w * 8) as u8)
            .map_err(|_| ErrorKind::Access(reg.space))
    }

    fn region_write(&mut self, id: NodeId, at: u64, w: u64, value: u64) -> R<()> {
        let (reg, address, pci) = self.region_of(id, at, w)?;
        self.platform
            .write(reg.space, address, pci, (w * 8) as u8, value)
            .map_err(|_| ErrorKind::Access(reg.space))
    }

    /// A child's value (a method called without arguments); None when
    /// there is no such child.
    pub(crate) fn child_value(&mut self, node: NodeId, seg: Seg) -> R<Option<Value>> {
        let Some(c) = self.ns.child(node, seg) else { return Ok(None) };
        let c = self.ns.resolve_alias(c);
        self.value_of_node(c, &mut [], true).map(Some)
    }

    /// A PCI_Config region's function (ACPI 6.5, 6.5.1 _ADR, 6.5.5 _BBN,
    /// 6.5.6 _SEG): the device it is in names it with _ADR (device in the
    /// high word, function in the low), its host bridge (PNP0A03 or
    /// PNP0A08) the bus with _BBN and the segment with _SEG (0 when they
    /// are absent). Found once and kept with the region.
    fn pci_address(&mut self, region: NodeId) -> R<PciAddress> {
        if let Some(Object::Region(Region { pci: Some(p), .. })) = self.ns.object(region) {
            return Ok(*p);
        }
        let mut addr = PciAddress::default();
        let mut at = self.ns.parent(region);
        let mut found_adr = false;
        while let Some(n) = at {
            if !found_adr && let Some(v) = self.child_value(n, *b"_ADR")? {
                let a = v.to_integer(true)?;
                addr.device = (a >> 16) as u8;
                addr.function = a as u8;
                found_adr = true;
            }
            if crate::ids::is_host_bridge(self, n)? {
                if let Some(v) = self.child_value(n, *b"_BBN")? {
                    addr.bus = v.to_integer(true)? as u8;
                }
                if let Some(v) = self.child_value(n, *b"_SEG")? {
                    addr.segment = v.to_integer(true)? as u16;
                }
                break;
            }
            if n == ROOT {
                break;
            }
            at = self.ns.parent(n);
        }
        if let Some(Object::Region(r)) = self.ns.node_mut(region).map(|n| &mut n.object) {
            r.pci = Some(addr);
        }
        Ok(addr)
    }

    fn read_buffer_field(&mut self, id: NodeId) -> R<Value> {
        let Some(Object::BufferField { source, bit_offset, bit_len }) = self.ns.object(id) else {
            return Err(ErrorKind::WrongType);
        };
        let (source, off, len) = (source.try_clone()?, *bit_offset, *bit_len);
        let buf = self.read_ref(&source)?;
        let (Value::Buffer(b) | Value::String(b)) = &buf else { return Err(ErrorKind::WrongType) };
        if off.saturating_add(len) > (b.len() as u64) * 8 {
            return Err(ErrorKind::IndexOutOfRange);
        }
        let mut out = zeroes(len.div_ceil(8) as usize)?;
        let mut done = 0;
        while done < len {
            let take = (len - done).min(64);
            put_bits(&mut out, done, take, get_bits(b, off + done, take));
            done += take;
        }
        Ok(if len <= 64 {
            Value::Integer(crate::value::le_integer(&out, 8))
        } else {
            Value::Buffer(out)
        })
    }

    fn write_buffer_field(&mut self, id: NodeId, v: &Value, wide: bool) -> R<()> {
        let Some(Object::BufferField { source, bit_offset, bit_len }) = self.ns.object(id) else {
            return Err(ErrorKind::WrongType);
        };
        let (source, off, len) = (source.try_clone()?, *bit_offset, *bit_len);
        let src = match v {
            Value::Integer(i) => copy_bytes(&i.to_le_bytes())?,
            Value::Ref(r) => {
                let inner = self.read_ref(r)?;
                inner.to_buffer(wide)?
            }
            other => other.to_buffer(wide)?,
        };
        let mut buf = match self.read_ref(&source)? {
            Value::Buffer(b) => b,
            _ => return Err(ErrorKind::WrongType),
        };
        if off.saturating_add(len) > (buf.len() as u64) * 8 {
            return Err(ErrorKind::IndexOutOfRange);
        }
        let mut done = 0;
        while done < len {
            let take = (len - done).min(64);
            let chunk = get_bits(&src, done, take);
            for i in 0..take {
                let at = off + done + i;
                let byte = &mut buf[(at / 8) as usize];
                if chunk >> i & 1 != 0 {
                    *byte |= 1 << (at % 8);
                } else {
                    *byte &= !(1 << (at % 8));
                }
            }
            done += take;
        }
        self.write_ref(&source, Value::Buffer(buf), wide, true)
    }

    /// The method a frame runs (for the state dump).
    pub fn running(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.frames.iter().map(|f| f.method)
    }
}

fn low_mask(n: u64) -> u64 {
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

/// Sets `n` (<= 64) bits of `out` from bit `at` to `value`'s low bits.
fn put_bits(out: &mut [u8], at: u64, n: u64, value: u64) {
    for i in 0..n {
        if value >> i & 1 != 0
            && let Some(b) = out.get_mut(((at + i) / 8) as usize)
        {
            *b |= 1 << ((at + i) % 8);
        }
    }
}

/// `n` (<= 64) bits of `src` from bit `at` (zero past its end).
fn get_bits(src: &[u8], at: u64, n: u64) -> u64 {
    let mut v = 0;
    for i in 0..n {
        let bit = at + i;
        if src.get((bit / 8) as usize).is_some_and(|&b| b >> (bit % 8) & 1 != 0) {
            v |= 1 << i;
        }
    }
    v
}

fn element_of(root: &Value, path: &[usize]) -> R<Value> {
    let (last, path) = path.split_last().ok_or(ErrorKind::WrongType)?;
    let mut at = root;
    for &i in path {
        at = match at {
            Value::Package(p) => p.get(i).ok_or(ErrorKind::IndexOutOfRange)?,
            _ => return Err(ErrorKind::WrongType),
        };
    }
    match at {
        Value::Package(p) => Ok(p.get(*last).ok_or(ErrorKind::IndexOutOfRange)?.try_clone()?),
        Value::Buffer(b) | Value::String(b) => {
            Ok(Value::Integer(u64::from(*b.get(*last).ok_or(ErrorKind::IndexOutOfRange)?)))
        }
        _ => Err(ErrorKind::WrongType),
    }
}

/// The logical comparisons (19.6.70 "LEqual" and the others): the first
/// operand's type decides, the second is converted to it.
fn compare(a: &Value, b: &Value, wide: bool) -> R<core::cmp::Ordering> {
    match a {
        Value::Integer(x) => Ok(mask(*x, wide).cmp(&b.to_integer(wide)?)),
        Value::String(x) => Ok(x.as_slice().cmp(b.to_string(wide)?.as_slice())),
        Value::Buffer(x) => Ok(x.as_slice().cmp(b.to_buffer(wide)?.as_slice())),
        _ => Err(ErrorKind::WrongType),
    }
}

/// Concatenate (19.6.12): the result has the first operand's type (an
/// integer's is a buffer of both integers' bytes); anything else is
/// turned into a string first.
fn concatenate(a: Value, b: Value, wide: bool) -> R<Value> {
    let join = |mut x: Vec<u8>, y: Vec<u8>| -> R<Vec<u8>> {
        if x.len() + y.len() > MAX_OBJECT {
            return Err(ErrorKind::TooLarge);
        }
        x.try_reserve(y.len()).map_err(|_| ErrorKind::OutOfMemory)?;
        for c in y {
            x.try_push(c)?;
        }
        Ok(x)
    };
    Ok(match &a {
        Value::Integer(_) => Value::Buffer(join(
            a.to_buffer(wide)?,
            Value::Integer(b.to_integer(wide)?).to_buffer(wide)?,
        )?),
        Value::Buffer(x) => Value::Buffer(join(copy_bytes(x)?, b.to_buffer(wide)?)?),
        Value::String(x) => {
            let tail = match &b {
                Value::Integer(_) | Value::String(_) | Value::Buffer(_) => b.to_string(wide)?,
                other => debug_text(other, wide)?,
            };
            Value::String(join(copy_bytes(x)?, tail)?)
        }
        other => {
            let head = debug_text(other, wide)?;
            Value::String(join(head, debug_text(&b, wide)?)?)
        }
    })
}

/// ConcatenateResTemplate (19.6.13): the first template without its end
/// tag, then the second (with its own).
fn concat_resources(a: &[u8], b: &[u8]) -> R<Vec<u8>> {
    let a = if a.len() >= 2 && a[a.len() - 2] == 0x79 { &a[..a.len() - 2] } else { a };
    let mut out = copy_bytes(a)?;
    out.try_reserve(b.len()).map_err(|_| ErrorKind::OutOfMemory)?;
    for &c in b {
        out.try_push(c)?;
    }
    if !(out.len() >= 2 && out[out.len() - 2] == 0x79) {
        out.try_push(0x79)?;
        out.try_push(0)?;
    }
    Ok(out)
}

/// ToDecimalString and ToHexString (19.6.137, 19.6.138).
fn to_text(v: &Value, hex: bool, wide: bool) -> R<Vec<u8>> {
    let mut out = Vec::new();
    match v {
        Value::Integer(i) => {
            if hex {
                // As the implicit conversion writes an integer.
                crate::value::push_hex(&mut out, mask(*i, wide), if wide { 16 } else { 8 })?;
            } else {
                crate::value::push_decimal(&mut out, mask(*i, wide))?;
            }
        }
        Value::Buffer(b) => {
            if hex {
                return crate::value::hex_string_of_buffer(b);
            }
            for (i, &x) in b.iter().enumerate() {
                if i > 0 {
                    out.try_push(b',')?;
                }
                crate::value::push_decimal(&mut out, u64::from(x))?;
            }
        }
        Value::String(s) => return copy_bytes(s),
        _ => return Err(ErrorKind::WrongType),
    }
    Ok(out)
}

/// A value as the Debug object's text.
fn debug_text(v: &Value, wide: bool) -> R<Vec<u8>> {
    let mut out = Vec::new();
    let text = |out: &mut Vec<u8>, s: &[u8]| -> MemResult<()> {
        for &c in s {
            out.try_push(c)?;
        }
        Ok(())
    };
    match v {
        Value::Uninit => text(&mut out, b"[uninitialized]")?,
        Value::Integer(i) => {
            text(&mut out, b"0x")?;
            crate::value::push_hex(&mut out, mask(*i, wide), if wide { 16 } else { 8 })?;
        }
        Value::String(s) => text(&mut out, s)?,
        Value::Buffer(b) => {
            text(&mut out, b"[buffer ")?;
            text(&mut out, &crate::value::hex_string_of_buffer(b)?)?;
            text(&mut out, b"]")?;
        }
        Value::Package(p) => {
            text(&mut out, b"[package of ")?;
            crate::value::push_decimal(&mut out, p.len() as u64)?;
            text(&mut out, b"]")?;
        }
        Value::Ref(_) => text(&mut out, b"[reference]")?,
    }
    Ok(out)
}

fn from_bcd(mut v: u64) -> u64 {
    let (mut out, mut scale) = (0u64, 1u64);
    while v != 0 {
        out = out.wrapping_add((v & 0xf).wrapping_mul(scale));
        scale = scale.wrapping_mul(10);
        v >>= 4;
    }
    out
}

fn to_bcd(mut v: u64) -> u64 {
    let (mut out, mut shift) = (0u64, 0u32);
    while v != 0 && shift < 64 {
        out |= (v % 10) << shift;
        shift += 4;
        v /= 10;
    }
    out
}

fn write_path(out: &mut Vec<u8>, p: &NamePath) -> MemResult<()> {
    if p.absolute {
        out.try_push(b'\\')?;
    }
    for _ in 0..p.parents {
        out.try_push(b'^')?;
    }
    for (i, s) in p.segments().iter().enumerate() {
        if i > 0 {
            out.try_push(b'.')?;
        }
        for &c in s {
            out.try_push(c)?;
        }
    }
    Ok(())
}

impl<P: Platform> Interpreter<P> {
    pub(crate) fn steps_reset(&mut self) {
        self.begin();
    }

    pub(crate) fn steps_done(&mut self) {
        self.end();
        self.frames.clear();
    }

    /// An error from outside a method, located and recorded.
    pub(crate) fn fail(&mut self, kind: ErrorKind) -> Error {
        let e = self.located(kind);
        self.record(e);
        e
    }
}
