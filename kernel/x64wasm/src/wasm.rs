//! A WebAssembly binary encoder: the module format of the WebAssembly
//! Core Specification (release 2.0, chapter 5 "Binary Format"), the parts
//! translated code needs: function types, an imported shared memory
//! (the threads proposal's `0x03` limits flag), functions, exports and
//! code; the numeric, memory, local and control instructions of chapter
//! 5.4, the threads proposal's atomic accesses and the vector
//! instructions (5.4.8, the `0xFD` prefix) translated SSE needs.
//!
//! Allocation is fallible: a builder that cannot grow remembers it
//! (`failed`) and ignores what follows, and `finish` reports it, so the
//! emitters need no `?` on every instruction.

use alloc::vec::Vec;

/// Out of memory while encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Oom;

/// A value type (5.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Val {
    I32,
    I64,
    F64,
    /// The fixed-width SIMD proposal's 128-bit vector (spec 2.0, 5.3.2).
    V128,
}

impl Val {
    fn code(self) -> u8 {
        match self {
            Val::I32 => 0x7f,
            Val::I64 => 0x7e,
            Val::F64 => 0x7c,
            Val::V128 => 0x7b,
        }
    }
}

/// A block type (5.4.1): empty, or one result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockType {
    Empty,
    Value(Val),
}

/// A growable byte buffer whose failures are sticky.
#[derive(Default)]
pub struct Bytes {
    buf: Vec<u8>,
    failed: bool,
}

impl Bytes {
    pub fn new() -> Self {
        Bytes { buf: Vec::new(), failed: false }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Drops what was written after `len` bytes.
    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        if self.failed {
            return;
        }
        if self.buf.try_reserve(b.len()).is_err() {
            self.failed = true;
            return;
        }
        // Room reserved above: `extend` does not allocate.
        self.buf.extend(b.iter().copied());
    }

    pub fn byte(&mut self, b: u8) {
        self.bytes(&[b]);
    }

    /// An unsigned LEB128 (5.2.2).
    pub fn u32(&mut self, mut v: u32) {
        let mut out = [0u8; 5];
        let mut n = 0;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out[n] = b;
                n += 1;
                break;
            }
            out[n] = b | 0x80;
            n += 1;
        }
        self.bytes(&out[..n]);
    }

    /// A signed LEB128 of up to 64 bits.
    pub fn s64(&mut self, mut v: i64) {
        let mut out = [0u8; 10];
        let mut n = 0;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
            out[n] = if done { b } else { b | 0x80 };
            n += 1;
            if done {
                break;
            }
        }
        self.bytes(&out[..n]);
    }

    /// A name or a byte vector: its length, then its bytes.
    pub fn vec_bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.bytes(b);
    }

    /// Takes the bytes (Err if any write failed).
    pub fn finish(self) -> Result<Vec<u8>, Oom> {
        if self.failed { Err(Oom) } else { Ok(self.buf) }
    }
}

/// A function type: parameters and results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuncType<'a> {
    pub params: &'a [Val],
    pub results: &'a [Val],
}

/// The body of one function, with the depth of its control stack kept,
/// so a branch names its target by the label it opened (`Label`) and the
/// relative depth is worked out here.
pub struct Func {
    pub code: Bytes,
    /// Open blocks, loops and ifs (the function's own body is not one).
    depth: u32,
}

/// A structured control instruction's label: its depth when opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(u32);

impl Label {
    /// The label of the construct opened at depth `d` (for code emitted
    /// on its own at a known depth: `Func::with_depth`).
    pub const fn at(d: u32) -> Label {
        Label(d)
    }
}

/// Where a function's code stood (`Func::mark`), to undo what followed.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    len: usize,
    depth: u32,
}

/// A memory access's alignment hint and offset (5.4.6). The hint is
/// the access's natural one: x86 accesses may be unaligned, which wasm
/// allows for every plain access (the hint is only a hint).
#[derive(Clone, Copy)]
struct MemArg {
    align: u32,
    offset: u32,
}

macro_rules! simple {
    ($($name:ident = $code:expr),* $(,)?) => {
        $(
            #[inline]
            pub fn $name(&mut self) {
                self.code.byte($code);
            }
        )*
    };
}

macro_rules! load_store {
    ($($name:ident = $code:expr, $align:expr),* $(,)?) => {
        $(
            /// At the address on the stack plus `offset`.
            #[inline]
            pub fn $name(&mut self, offset: u32) {
                self.mem($code, MemArg { align: $align, offset });
            }
        )*
    };
}

impl Default for Func {
    fn default() -> Self {
        Self::new()
    }
}

impl Func {
    pub fn new() -> Self {
        Func { code: Bytes::new(), depth: 0 }
    }

    /// A body that will be placed inside `depth` open constructs.
    pub fn with_depth(depth: u32) -> Self {
        Func { code: Bytes::new(), depth }
    }

    pub fn mark(&self) -> Mark {
        Mark { len: self.code.len(), depth: self.depth }
    }

    pub fn undo(&mut self, m: Mark) {
        self.code.truncate(m.len);
        self.depth = m.depth;
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    fn open(&mut self, op: u8, bt: BlockType) -> Label {
        self.code.byte(op);
        match bt {
            BlockType::Empty => self.code.byte(0x40),
            BlockType::Value(v) => self.code.byte(v.code()),
        }
        let l = Label(self.depth);
        self.depth += 1;
        l
    }

    pub fn block(&mut self) -> Label {
        self.open(0x02, BlockType::Empty)
    }

    pub fn loop_(&mut self) -> Label {
        self.open(0x03, BlockType::Empty)
    }

    /// `if` on the i32 on the stack.
    pub fn if_(&mut self) -> Label {
        self.open(0x04, BlockType::Empty)
    }

    /// `if` with a result.
    pub fn if_val(&mut self, v: Val) -> Label {
        self.open(0x04, BlockType::Value(v))
    }

    pub fn else_(&mut self) {
        self.code.byte(0x05);
    }

    pub fn end(&mut self) {
        self.code.byte(0x0b);
        self.depth = self.depth.saturating_sub(1);
    }

    fn rel(&self, l: Label) -> u32 {
        self.depth - 1 - l.0
    }

    pub fn br(&mut self, l: Label) {
        let d = self.rel(l);
        self.code.byte(0x0c);
        self.code.u32(d);
    }

    pub fn br_if(&mut self, l: Label) {
        let d = self.rel(l);
        self.code.byte(0x0d);
        self.code.u32(d);
    }

    /// `br_table` with the targets as labels.
    pub fn br_table(&mut self, targets: &[Label], default: Label) {
        self.code.byte(0x0e);
        self.code.u32(targets.len() as u32);
        for &t in targets {
            let d = self.rel(t);
            self.code.u32(d);
        }
        let d = self.rel(default);
        self.code.u32(d);
    }

    pub fn call(&mut self, func: u32) {
        self.code.byte(0x10);
        self.code.u32(func);
    }

    pub fn local_get(&mut self, i: u32) {
        self.code.byte(0x20);
        self.code.u32(i);
    }

    pub fn local_set(&mut self, i: u32) {
        self.code.byte(0x21);
        self.code.u32(i);
    }

    pub fn local_tee(&mut self, i: u32) {
        self.code.byte(0x22);
        self.code.u32(i);
    }

    pub fn i32_const(&mut self, v: i32) {
        self.code.byte(0x41);
        self.code.s64(i64::from(v));
    }

    pub fn i64_const(&mut self, v: i64) {
        self.code.byte(0x42);
        self.code.s64(v);
    }

    /// An i64 constant given as its bits.
    pub fn u64_const(&mut self, v: u64) {
        self.i64_const(v as i64);
    }

    fn mem(&mut self, op: u8, m: MemArg) {
        self.code.byte(op);
        self.code.u32(m.align);
        self.code.u32(m.offset);
    }

    load_store! {
        i32_load = 0x28, 2,
        i64_load = 0x29, 3,
        i32_load8_u = 0x2d, 0,
        i32_load16_u = 0x2f, 1,
        i64_load8_u = 0x31, 0,
        i64_load16_u = 0x33, 1,
        i64_load32_u = 0x35, 2,
        i32_store = 0x36, 2,
        i64_store = 0x37, 3,
        i64_store8 = 0x3c, 0,
        i64_store16 = 0x3d, 1,
        i64_store32 = 0x3e, 2,
    }

    /// `i32.atomic.load` (threads proposal: 0xFE 0x10; the address
    /// must be 4-aligned or it traps).
    pub fn i32_atomic_load(&mut self, offset: u32) {
        self.code.byte(0xfe);
        self.mem(0x10, MemArg { align: 2, offset });
    }

    /// A load of `size` bytes (1, 2, 4, 8), zero-extended to i64.
    pub fn i64_load_n(&mut self, size: u8, offset: u32) {
        match size {
            1 => self.i64_load8_u(offset),
            2 => self.i64_load16_u(offset),
            4 => self.i64_load32_u(offset),
            _ => self.i64_load(offset),
        }
    }

    /// A store of the i64's low `size` bytes.
    pub fn i64_store_n(&mut self, size: u8, offset: u32) {
        match size {
            1 => self.i64_store8(offset),
            2 => self.i64_store16(offset),
            4 => self.i64_store32(offset),
            _ => self.i64_store(offset),
        }
    }

    // ---- atomics (threads proposal: the 0xFE prefix) ----------------------

    fn atomic(&mut self, op: u8, align: u32, offset: u32) {
        self.code.byte(0xfe);
        self.mem(op, MemArg { align, offset });
    }

    /// A sequentially consistent load of `size` bytes (1, 2, 4, 8),
    /// zero-extended to i64: `i64.atomic.load{8,16,32}_u`/`i64.atomic.load`.
    /// The address must be a multiple of `size` (else it traps).
    pub fn i64_atomic_load_n(&mut self, size: u8, offset: u32) {
        match size {
            1 => self.atomic(0x14, 0, offset),
            2 => self.atomic(0x15, 1, offset),
            4 => self.atomic(0x16, 2, offset),
            _ => self.atomic(0x11, 3, offset),
        }
    }

    /// A sequentially consistent store of the i64's low `size` bytes.
    pub fn i64_atomic_store_n(&mut self, size: u8, offset: u32) {
        match size {
            1 => self.atomic(0x1b, 0, offset),
            2 => self.atomic(0x1c, 1, offset),
            4 => self.atomic(0x1d, 2, offset),
            _ => self.atomic(0x18, 3, offset),
        }
    }

    /// An atomic read-modify-write of `size` bytes: `kind` 0 add, 1 sub,
    /// 2 and, 3 or, 4 xor, 5 xchg (`i64.atomic.rmw*.{add,...}_u`); the old
    /// value (zero-extended) is left on the stack.
    pub fn i64_atomic_rmw_n(&mut self, kind: u8, size: u8, offset: u32) {
        // i32.atomic.rmw.add is 0x1e; per operation 7 opcodes: i32, i64,
        // i32 8_u, i32 16_u, i64 8_u, i64 16_u, i64 32_u.
        let base = 0x1e + 7 * u32::from(kind);
        let (op, align) = match size {
            1 => (base + 4, 0),
            2 => (base + 5, 1),
            4 => (base + 6, 2),
            _ => (base + 1, 3),
        };
        self.atomic(op as u8, align, offset);
    }

    /// An atomic compare-exchange of `size` bytes (expected, replacement
    /// on the stack, i64): the old value, zero-extended.
    pub fn i64_atomic_cmpxchg_n(&mut self, size: u8, offset: u32) {
        match size {
            1 => self.atomic(0x4c, 0, offset),
            2 => self.atomic(0x4d, 1, offset),
            4 => self.atomic(0x4e, 2, offset),
            _ => self.atomic(0x49, 3, offset),
        }
    }

    /// `atomic.fence` (0xFE 0x03 0x00).
    pub fn atomic_fence(&mut self) {
        self.code.bytes(&[0xfe, 0x03, 0x00]);
    }

    /// A saturating truncation (the 0xFC prefix): `i64.trunc_sat_f32_s`
    /// (4), `i64.trunc_sat_f64_s` (6).
    pub fn trunc_sat(&mut self, op: u32) {
        self.code.byte(0xfc);
        self.code.u32(op);
    }

    /// `memory.copy` (dst, src, len: i32), memory 0 to memory 0: as if
    /// through a buffer (overlap allowed).
    pub fn memory_copy(&mut self) {
        self.code.bytes(&[0xfc, 0x0a, 0x00, 0x00]);
    }

    /// `memory.fill` (dst, byte, len: i32), memory 0.
    pub fn memory_fill(&mut self) {
        self.code.bytes(&[0xfc, 0x0b, 0x00]);
    }

    // ---- vectors (the 0xFD prefix, a LEB128 opcode) --------------------------

    /// A vector instruction without immediates.
    pub fn simd(&mut self, op: u32) {
        self.code.byte(0xfd);
        self.code.u32(op);
    }

    fn simd_mem(&mut self, op: u32, align: u32, offset: u32) {
        self.simd(op);
        self.code.u32(align);
        self.code.u32(offset);
    }

    /// `v128.load` (unaligned allowed: the hint is 1 byte).
    pub fn v128_load(&mut self, offset: u32) {
        self.simd_mem(0x00, 0, offset);
    }

    pub fn v128_store(&mut self, offset: u32) {
        self.simd_mem(0x0b, 0, offset);
    }

    /// `v128.load32_zero`, `v128.load64_zero`: the rest of the vector 0.
    pub fn v128_load32_zero(&mut self, offset: u32) {
        self.simd_mem(0x5c, 0, offset);
    }

    pub fn v128_load64_zero(&mut self, offset: u32) {
        self.simd_mem(0x5d, 0, offset);
    }

    /// A 16-byte constant, little-endian.
    pub fn v128_const(&mut self, v: u128) {
        self.simd(0x0c);
        self.code.bytes(&v.to_le_bytes());
    }

    /// `i8x16.shuffle`: lane k of the result is byte `lanes[k]` of the
    /// two vectors (0-15 the first, 16-31 the second).
    pub fn i8x16_shuffle(&mut self, lanes: [u8; 16]) {
        self.simd(0x0d);
        self.code.bytes(&lanes);
    }

    /// A lane instruction (`extract_lane`, `replace_lane`) and its lane.
    pub fn simd_lane(&mut self, op: u32, lane: u8) {
        self.simd(op);
        self.code.byte(lane);
    }

    simple! {
        unreachable = 0x00,
        nop = 0x01,
        return_ = 0x0f,
        drop_ = 0x1a,
        select = 0x1b,
        i32_eqz = 0x45,
        i32_eq = 0x46,
        i32_ne = 0x47,
        i32_lt_s = 0x48,
        i32_lt_u = 0x49,
        i32_gt_s = 0x4a,
        i32_gt_u = 0x4b,
        i32_le_s = 0x4c,
        i32_le_u = 0x4d,
        i32_ge_s = 0x4e,
        i32_ge_u = 0x4f,
        i64_eqz = 0x50,
        i64_eq = 0x51,
        i64_ne = 0x52,
        i64_lt_s = 0x53,
        i64_lt_u = 0x54,
        i64_gt_s = 0x55,
        i64_gt_u = 0x56,
        i64_le_s = 0x57,
        i64_le_u = 0x58,
        i64_ge_s = 0x59,
        i64_ge_u = 0x5a,
        i32_clz = 0x67,
        i32_ctz = 0x68,
        i32_popcnt = 0x69,
        i32_add = 0x6a,
        i32_sub = 0x6b,
        i32_mul = 0x6c,
        i32_and = 0x71,
        i32_or = 0x72,
        i32_xor = 0x73,
        i32_shl = 0x74,
        i32_shr_s = 0x75,
        i32_shr_u = 0x76,
        i32_rotl = 0x77,
        i32_rotr = 0x78,
        i64_clz = 0x79,
        i64_ctz = 0x7a,
        i64_popcnt = 0x7b,
        i64_add = 0x7c,
        i64_sub = 0x7d,
        i64_mul = 0x7e,
        i64_div_s = 0x7f,
        i64_div_u = 0x80,
        i64_rem_s = 0x81,
        i64_rem_u = 0x82,
        i64_and = 0x83,
        i64_or = 0x84,
        i64_xor = 0x85,
        i64_shl = 0x86,
        i64_shr_s = 0x87,
        i64_shr_u = 0x88,
        i64_rotl = 0x89,
        i64_rotr = 0x8a,
        i32_wrap_i64 = 0xa7,
        i64_extend_i32_s = 0xac,
        i64_extend_i32_u = 0xad,
        f32_eq = 0x5b,
        f32_ne = 0x5c,
        f32_lt = 0x5d,
        f32_gt = 0x5e,
        f32_le = 0x5f,
        f32_ge = 0x60,
        f64_eq = 0x61,
        f64_ne = 0x62,
        f64_lt = 0x63,
        f64_gt = 0x64,
        f64_le = 0x65,
        f64_ge = 0x66,
        f64_neg = 0x9a,
        f64_trunc = 0x9d,
        f64_nearest = 0x9e,
        f64_add = 0xa0,
        f64_sub = 0xa1,
        f64_mul = 0xa2,
        f64_div = 0xa3,
        i64_trunc_f64_s = 0xb0,
        f32_convert_i64_s = 0xb4,
        f32_demote_f64 = 0xb6,
        f64_convert_i64_s = 0xb9,
        f64_promote_f32 = 0xbb,
        i32_reinterpret_f32 = 0xbc,
        i64_reinterpret_f64 = 0xbd,
        f32_reinterpret_i32 = 0xbe,
        f64_reinterpret_i64 = 0xbf,
        i32_extend8_s = 0xc0,
        i32_extend16_s = 0xc1,
        i64_extend8_s = 0xc2,
        i64_extend16_s = 0xc3,
        i64_extend32_s = 0xc4,
    }
}

/// One function of a module: its type's index, its locals after the
/// parameters (runs of one type), its body (without the final `end`).
pub struct FuncDef<'a> {
    pub ty: u32,
    pub locals: &'a [(u32, Val)],
    pub body: &'a [u8],
}

/// The limits of the imported memory: in 64 KiB pages, shared. An
/// import matches a memory whose minimum is at least `min` and whose
/// maximum is at most `max` (spec 4.5.4 "Limits"; shared must match).
#[derive(Clone, Copy, Debug)]
pub struct MemoryImport<'a> {
    pub module: &'a str,
    pub name: &'a str,
    pub min: u32,
    pub max: u32,
    pub shared: bool,
}

/// A module: types, the one memory import, functions, function exports.
pub fn module(
    types: &[FuncType<'_>],
    memory: Option<MemoryImport<'_>>,
    funcs: &[FuncDef<'_>],
    exports: &[(&str, u32)],
) -> Result<Vec<u8>, Oom> {
    let mut m = Bytes::new();
    m.bytes(b"\0asm");
    m.bytes(&[1, 0, 0, 0]);
    // Type section (1).
    let mut s = Bytes::new();
    s.u32(types.len() as u32);
    for t in types {
        s.byte(0x60);
        s.u32(t.params.len() as u32);
        for p in t.params {
            s.byte(p.code());
        }
        s.u32(t.results.len() as u32);
        for r in t.results {
            s.byte(r.code());
        }
    }
    section(&mut m, 1, s)?;
    // Import section (2).
    if let Some(mem) = memory {
        let mut s = Bytes::new();
        s.u32(1);
        s.vec_bytes(mem.module.as_bytes());
        s.vec_bytes(mem.name.as_bytes());
        s.byte(0x02);
        s.byte(if mem.shared { 0x03 } else { 0x01 });
        s.u32(mem.min);
        s.u32(mem.max);
        section(&mut m, 2, s)?;
    }
    // Function section (3).
    let mut s = Bytes::new();
    s.u32(funcs.len() as u32);
    for f in funcs {
        s.u32(f.ty);
    }
    section(&mut m, 3, s)?;
    // Export section (7).
    let mut s = Bytes::new();
    s.u32(exports.len() as u32);
    for (name, func) in exports {
        s.vec_bytes(name.as_bytes());
        s.byte(0x00);
        s.u32(*func);
    }
    section(&mut m, 7, s)?;
    // Code section (10).
    let mut s = Bytes::new();
    s.u32(funcs.len() as u32);
    for f in funcs {
        let mut body = Bytes::new();
        body.u32(f.locals.len() as u32);
        for (n, v) in f.locals {
            body.u32(*n);
            body.byte(v.code());
        }
        body.bytes(f.body);
        body.byte(0x0b);
        let body = body.finish()?;
        s.vec_bytes(&body);
    }
    section(&mut m, 10, s)?;
    m.finish()
}

fn section(m: &mut Bytes, id: u8, s: Bytes) -> Result<(), Oom> {
    let s = s.finish()?;
    m.byte(id);
    m.vec_bytes(&s);
    if m.failed() { Err(Oom) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(f: impl FnOnce(&mut Bytes)) -> Vec<u8> {
        let mut b = Bytes::new();
        f(&mut b);
        b.finish().unwrap()
    }

    #[test]
    fn leb128() {
        // The spec's examples and the edges.
        assert_eq!(bytes(|b| b.u32(0)), [0]);
        assert_eq!(bytes(|b| b.u32(127)), [0x7f]);
        assert_eq!(bytes(|b| b.u32(128)), [0x80, 1]);
        assert_eq!(bytes(|b| b.u32(624485)), [0xe5, 0x8e, 0x26]);
        assert_eq!(bytes(|b| b.u32(u32::MAX)), [0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(bytes(|b| b.s64(0)), [0]);
        assert_eq!(bytes(|b| b.s64(-1)), [0x7f]);
        assert_eq!(bytes(|b| b.s64(63)), [0x3f]);
        assert_eq!(bytes(|b| b.s64(64)), [0xc0, 0]);
        assert_eq!(bytes(|b| b.s64(-64)), [0x40]);
        assert_eq!(bytes(|b| b.s64(-65)), [0xbf, 0x7f]);
        assert_eq!(bytes(|b| b.s64(-123456)), [0xc0, 0xbb, 0x78]);
        assert_eq!(bytes(|b| b.s64(i64::MIN)).len(), 10);
        assert_eq!(bytes(|b| b.s64(i64::MAX)).len(), 10);
    }

    #[test]
    fn branch_depths() {
        let mut f = Func::new();
        let a = f.block();
        let b = f.loop_();
        let c = f.block();
        f.br(c);
        f.br(b);
        f.br(a);
        f.end();
        f.br(a);
        f.end();
        f.end();
        assert_eq!(
            f.code.as_slice(),
            [
                0x02, 0x40, 0x03, 0x40, 0x02, 0x40, 0x0c, 0, 0x0c, 1, 0x0c, 2, 0x0b, 0x0c, 1, 0x0b,
                0x0b
            ]
        );
        assert_eq!(f.depth(), 0);
    }
}
