//! The x87 unit: its control and status words and FNINIT (what the C
//! runtimes' startup and floating-point environment functions use). The
//! arithmetic, loads and stores of values are not implemented yet: they
//! end as `Exit::Unimplemented` (a ledger row and #UD).

use crate::cpu::{Bus, Cpu, X87};
use crate::decode::{Insn, MAX_LEN};
use crate::exec::{R, Step, ea, load, set_reg, store};

/// D8-DF.
pub(crate) fn exec<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
) -> R<Step> {
    let unimpl = || Err(crate::exec::unimplemented(code, i.len));
    match (i.op, i.mem.is_some(), i.ext(), i.modrm) {
        // FLDCW m16.
        (0xd9, true, 5, _) => c.x87.fcw = load(bus, ea(c, i, next), 2)? as u16,
        // FNSTCW m16.
        (0xd9, true, 7, _) => store(bus, ea(c, i, next), 2, u64::from(c.x87.fcw))?,
        // FNSTSW m16.
        (0xdd, true, 7, _) => store(bus, ea(c, i, next), 2, u64::from(c.x87.fsw))?,
        // FNSTSW AX.
        (0xdf, false, _, 0xe0) => set_reg(c, 0, 2, u64::from(c.x87.fsw), true),
        // FNCLEX.
        (0xdb, false, _, 0xe2) => c.x87.fsw &= 0x7f00,
        // FNINIT.
        (0xdb, false, _, 0xe3) => c.x87 = X87::default(),
        _ => return unimpl(),
    }
    Ok(Step::Next)
}
