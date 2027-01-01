//! The guest processor's state, the bus it reaches memory through, and
//! how a run of instructions ends.

use crate::flags::Flags;

/// A register index (ModRM/REX numbering).
pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RBX: usize = 3;
pub const RSP: usize = 4;
pub const RBP: usize = 5;
pub const RSI: usize = 6;
pub const RDI: usize = 7;

/// The x87 unit's state: the registers as 80-bit values in physical order
/// (R0-R7; ST(i) is R((TOP + i) mod 8), TOP in the status word's bits
/// 11-13), control, status, the abridged tag word (bit i: Ri in use), the
/// last instruction's opcode and pointers. FXSAVE's image has the
/// registers in stack order.
#[derive(Clone, Copy, Debug)]
pub struct X87 {
    pub regs: [[u8; 10]; 8],
    pub fcw: u16,
    pub fsw: u16,
    pub ftw: u8,
    pub fop: u16,
    pub fip: u64,
    pub fdp: u64,
}

impl Default for X87 {
    /// FNINIT's state.
    fn default() -> Self {
        X87 { regs: [[0; 10]; 8], fcw: 0x37f, fsw: 0, ftw: 0, fop: 0, fip: 0, fdp: 0 }
    }
}

/// MXCSR's bits a program may set (DAZ included: the profile has it).
pub const MXCSR_MASK: u32 = 0xffff;
/// MXCSR at reset.
pub const MXCSR_DEFAULT: u32 = 0x1f80;

/// Counters of what a processor did (per thread; the platform sums them).
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Instructions retired (each iteration of a REP string instruction
    /// counts as one).
    pub retired: u64,
    pub syscalls: u64,
    /// Exceptions delivered (faults, traps, unimplemented instructions).
    pub exceptions: u64,
    pub unimplemented: u64,
}

/// Windows' user code segments: 64-bit code, and 32-bit code
/// (compatibility mode, a WOW64 thread's).
pub const CS64: u16 = 0x33;
pub const CS32: u16 = 0x23;

/// A user-mode x86-64 processor. (In C's order: the registers first, where
/// a load reaches them with the shortest offset, the XMM registers last.)
#[derive(Clone, Debug)]
#[repr(C)]
pub struct Cpu {
    pub gpr: [u64; 16],
    pub rip: u64,
    /// The code segment: `CS64`, or `CS32` in compatibility mode (32-bit
    /// code: `decode32`, 32-bit addresses and stack). Only far transfers
    /// (far CALL, JMP, RET, IRET) and the platform change it. The other
    /// segments are Windows' flat ones, FS and GS by their bases.
    pub cs: u16,
    pub flags: Flags,
    pub fs_base: u64,
    pub gs_base: u64,
    pub mxcsr: u32,
    pub x87: X87,
    pub stats: Stats,
    /// The last branch targets (a ring), for the report of an
    /// unimplemented instruction: how the program got there.
    pub branch_at: u8,
    #[cfg(feature = "trail")]
    pub branches: [u64; 16],
    pub xmm: [u128; 16],
}

impl Default for Cpu {
    fn default() -> Self {
        Cpu {
            gpr: [0; 16],
            rip: 0,
            cs: CS64,
            flags: Flags::new(0x202),
            fs_base: 0,
            gs_base: 0,
            xmm: [0; 16],
            mxcsr: MXCSR_DEFAULT,
            x87: X87::default(),
            stats: Stats::default(),
            #[cfg(feature = "trail")]
            branches: [0; 16],
            branch_at: 0,
        }
    }
}

/// FXSAVE's 512-byte image (SDM Vol. 1 10.5.1, 64-bit format).
pub const FXSAVE_SIZE: usize = 512;

impl Cpu {
    /// Running 32-bit code (compatibility mode).
    pub fn compat(&self) -> bool {
        self.cs == CS32
    }

    pub fn rflags(&self) -> u64 {
        self.flags.get()
    }

    pub fn set_rflags(&mut self, value: u64) {
        self.flags.put(value);
    }

    /// The x87 and SSE state as FXSAVE writes it (REX.W form: 64-bit
    /// instruction and data pointers).
    pub fn fxsave(&self, out: &mut [u8; FXSAVE_SIZE]) {
        let x = &self.x87;
        out[0..2].copy_from_slice(&x.fcw.to_le_bytes());
        out[2..4].copy_from_slice(&x.fsw.to_le_bytes());
        out[4] = x.ftw;
        out[5] = 0;
        out[6..8].copy_from_slice(&x.fop.to_le_bytes());
        out[8..16].copy_from_slice(&x.fip.to_le_bytes());
        out[16..24].copy_from_slice(&x.fdp.to_le_bytes());
        out[24..28].copy_from_slice(&self.mxcsr.to_le_bytes());
        out[28..32].copy_from_slice(&MXCSR_MASK.to_le_bytes());
        let top = usize::from((x.fsw >> 11) & 7);
        for i in 0..8 {
            let at = 32 + 16 * i;
            out[at..at + 10].copy_from_slice(&x.regs[(top + i) & 7]);
            out[at + 10..at + 16].fill(0);
        }
        for (i, v) in self.xmm.iter().enumerate() {
            out[160 + 16 * i..176 + 16 * i].copy_from_slice(&v.to_le_bytes());
        }
    }

    /// Loads an FXSAVE image (FXRSTOR). The caller checks MXCSR's reserved
    /// bits (#GP) first.
    pub fn fxrstor(&mut self, img: &[u8; FXSAVE_SIZE]) {
        let w = |at: usize| u16::from_le_bytes([img[at], img[at + 1]]);
        let q = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&img[at..at + 8]);
            u64::from_le_bytes(b)
        };
        self.x87.fcw = w(0);
        self.x87.fsw = w(2);
        self.x87.ftw = img[4];
        self.x87.fop = w(6);
        self.x87.fip = q(8);
        self.x87.fdp = q(16);
        self.mxcsr = u32::from_le_bytes([img[24], img[25], img[26], img[27]]) & MXCSR_MASK;
        let top = usize::from((self.x87.fsw >> 11) & 7);
        for i in 0..8 {
            self.x87.regs[(top + i) & 7].copy_from_slice(&img[32 + 16 * i..42 + 16 * i]);
        }
        for (i, v) in self.xmm.iter_mut().enumerate() {
            let mut b = [0u8; 16];
            b.copy_from_slice(&img[160 + 16 * i..176 + 16 * i]);
            *v = u128::from_le_bytes(b);
        }
    }

    #[cfg(not(feature = "trail"))]
    pub(crate) fn note_branch(&mut self, _target: u64) {}

    #[cfg(feature = "trail")]
    pub(crate) fn note_branch(&mut self, target: u64) {
        self.branches[usize::from(self.branch_at & 15)] = target;
        self.branch_at = self.branch_at.wrapping_add(1);
    }

    /// The last branch targets, oldest first.
    #[cfg(feature = "trail")]
    pub fn recent_branches(&self) -> impl Iterator<Item = u64> + '_ {
        (0..16u8).map(move |i| self.branches[usize::from(self.branch_at.wrapping_add(i) & 15)])
    }
}

/// A memory access that faulted: a page fault (#PF) at `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemFault {
    pub addr: u64,
    /// The page is mapped (a protection fault, not a missing page).
    pub present: bool,
    pub write: bool,
    /// An instruction fetch.
    pub fetch: bool,
}

impl MemFault {
    /// The page-fault error code (SDM Vol. 3 4.7): P, W/R, U/S (always
    /// user), I/D.
    pub fn error_code(&self) -> u64 {
        u64::from(self.present) | u64::from(self.write) << 1 | 1 << 2 | u64::from(self.fetch) << 4
    }
}

/// The guest's memory as the interpreter sees it. Addresses are the
/// program's own (FS/GS bases already added). A store either happens
/// whole or faults without changing memory (the platform translates every
/// page it touches first), so an instruction that faults leaves no trace.
pub trait Bus {
    /// Reads `buf.len()` bytes at `addr`.
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault>;
    /// Writes `data` at `addr`, all of it or nothing.
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault>;
    /// Reads up to `buf.len()` bytes of code at `addr`: how many could be
    /// read before an unmapped or non-executable page (with its fault).
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>);
    /// Atomically: if the `size` bytes at `addr` (1, 2, 4, 8 or 16) hold
    /// `expected`, writes `new`. Returns the value found. A locked
    /// read-modify-write is a loop over this.
    fn cmpxchg(&mut self, addr: u64, size: u8, expected: u128, new: u128)
    -> Result<u128, MemFault>;
    /// MFENCE: every access before it is seen by the other processors
    /// before any after it. Nothing to do where loads are not made ahead
    /// of earlier stores (a platform running one thread at a time).
    fn fence(&mut self) {}
    /// The time-stamp counter (RDTSC).
    fn rdtsc(&mut self) -> u64;
    /// RDTSCP's TSC_AUX (the processor number).
    fn tsc_aux(&mut self) -> u32 {
        0
    }
    /// A random number for RDRAND/RDSEED (None: CF=0, "try again").
    fn rdrand(&mut self) -> Option<u64> {
        None
    }
    /// REP MOVS going up, many at once: copies the first bytes of
    /// [from, from + len) to `to` as if `unit` bytes at a time, one after
    /// the other (what was written may be read again where the two
    /// overlap), and says how many: whole units, none that would fault.
    /// 0, always allowed: the interpreter moves the next unit itself.
    fn copy(&mut self, _to: u64, _from: u64, _len: usize, _unit: usize) -> usize {
        0
    }
    /// REP STOS going up, the same way: writes `unit` over and over.
    fn fill(&mut self, _to: u64, _unit: &[u8], _len: usize) -> usize {
        0
    }
}

/// Why `run` returned. `Cpu::rip` is where the program resumes: after
/// SYSCALL, at a faulting instruction, after a trap (INT3, single step).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// SYSCALL: the number in RAX, rip after the instruction, and as the
    /// instruction leaves them rip in RCX and RFLAGS in R11.
    Syscall,
    /// A processor exception for the program's handler: `vector` with its
    /// error code (#PF's `cr2` the faulting address).
    Exception { vector: u8, error: u64, cr2: Option<u64> },
    /// The instruction budget is spent (the platform looks at what is
    /// pending for the thread and calls `run` again), or a far transfer
    /// changed `Cpu::cs` (the platform runs the other mode's code as it
    /// runs that mode: the x64 JIT translates only 64-bit code).
    Budget,
    /// An instruction the interpreter does not implement yet: its bytes
    /// (`len` of them decoded; 0 if it did not decode either), rip at it.
    /// The platform records it and delivers #UD.
    Unimplemented { bytes: [u8; 15], len: u8 },
}

/// Exception vectors.
pub const DE: u8 = 0;
pub const DB: u8 = 1;
pub const BP: u8 = 3;
pub const UD: u8 = 6;
pub const NM: u8 = 7;
pub const GP: u8 = 13;
pub const PF: u8 = 14;
pub const MF: u8 = 16;
pub const AC: u8 = 17;
pub const XM: u8 = 19;
