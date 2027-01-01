//! Sleep (S3) on x86-64, the machine's side (ROADMAP HW step 5 (i);
//! ARCHITECTURE "Sleep (S3)"): the waking entry the FACS's waking vector
//! names, the state it keeps below 1 MiB, and the display registers a
//! sleep loses.
//!
//! S3 keeps memory and loses the rest: the firmware wakes the boot
//! processor in real mode at the FACS's waking vector (ACPI 6.5 section
//! 5.2.10: `FIRMWARE_WAKING_VECTOR`, entered with CS = vector >> 4 and
//! IP = vector & 0xf) with the chipset set up again and every device
//! reset. gala goes back through the kernel handover's entry: the stub
//! here goes from real mode to protected mode to long mode (its own GDT,
//! PAE, 4-level tables of its own below 1 MiB that map the first 2 MiB,
//! EFER.LME and NXE), switches to the handover's new page tables (which
//! map the stub's page at its own address too) and jumps to the
//! handover trampoline with the record, so a fresh copy of the kernel
//! starts from the record as after any handover and sets up the GDT,
//! IDT, TSS, MSRs, the interrupt controllers and timers and every driver
//! itself.
//!
//! The stub's page (offset 0: the code; `D_*`: its data):
//!
//! ```text
//! D_GDT     null, 0x08 32-bit code, 0x10 data, 0x18 64-bit code
//! D_GDTR    limit, 32-bit base
//! D_FAR32   far pointer to the 32-bit code; D_FAR64 to the 64-bit code
//! D_CR3     the stub's own PML4 (32-bit, below 1 MiB)
//! D_ROOT .. the handover's: new CR3, trampoline, entry, stack top,
//!           record, HHDM offset, magic
//! D_REACHED how far the stub got (1 real mode, 2 protected mode, 3 long
//!           mode, 4 into the trampoline; 0: never entered)
//! D_SLEPT_* the TSC, the clock and the RTC when SLP_EN was written
//! D_PORT    the serial port the stub says where it is on (0: none)
//! ```
//!
//! On the serial port the stub says each mode it reaches (`gala: wake:
//! real mode`, ...): a wake that stops before the kernel leaves there
//! how far it got.

use core::arch::global_asm;

use super::port::Port;

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;

const D_GDT: u64 = 0x800;
const D_GDTR: u64 = 0x820;
const D_FAR32: u64 = 0x828;
const D_FAR64: u64 = 0x830;
const D_CR3: u64 = 0x838;
const D_ROOT: u64 = 0x840;
const D_JUMP: u64 = 0x848;
const D_ENTRY: u64 = 0x850;
const D_STACK: u64 = 0x858;
const D_RECORD: u64 = 0x860;
const D_HHDM: u64 = 0x868;
const D_MAGIC: u64 = 0x870;
const D_REACHED: u64 = 0x878;
const D_SLEPT_TSC: u64 = 0x880;
const D_SLEPT_NS: u64 = 0x888;
const D_SLEPT_RTC: u64 = 0x890;
const D_PORT: u64 = 0x898;
const GDT: [u64; 4] = [0, 0x00cf_9a00_0000_ffff, 0x00cf_9200_0000_ffff, 0x00af_9a00_0000_ffff];

// The waking stub (copied to its page below 1 MiB, position independent:
// real mode addresses its data from DS = CS, the other modes from EBX =
// the page). Each mode says itself on the serial port (`D_PORT`; the
// line status register's "transmitter empty" waited for a bounded time,
// so a machine without a UART goes on).
global_asm!(
    ".pushsection .rodata.gala_wake, \"a\"",
    ".balign 16",
    ".globl gala_wake_start",
    "gala_wake_start:",
    ".code16",
    "cli",
    "cld",
    "movw %cs, %ax",
    "movw %ax, %ds",
    "movzwl %ax, %ebx",
    "shll $4, %ebx",
    "movl $1, {reached}",
    "movw $(gala_wake_m16 - gala_wake_start), %si",
    "11:",
    "movb (%si), %ah",
    "testb %ah, %ah",
    "jz 12f",
    "movw {port}, %dx",
    "testw %dx, %dx",
    "jz 12f",
    "addw $5, %dx",
    "movl $100000, %ecx",
    "13:",
    "inb %dx, %al",
    "testb $0x20, %al",
    "jnz 14f",
    "decl %ecx",
    "jnz 13b",
    "14:",
    "subw $5, %dx",
    "movb %ah, %al",
    "outb %al, %dx",
    "incw %si",
    "jmp 11b",
    "12:",
    "lgdtl {gdtr}",
    "movl $0x11, %eax", // PE, ET
    "movl %eax, %cr0",
    "ljmpl *{far32}",
    ".code32",
    ".globl gala_wake_32",
    "gala_wake_32:",
    "movw $0x10, %ax",
    "movw %ax, %ds",
    "movw %ax, %es",
    "movw %ax, %ss",
    "movw %ax, %fs",
    "movw %ax, %gs",
    "movl $2, {reached}(%ebx)",
    "leal (gala_wake_m32 - gala_wake_start)(%ebx), %esi",
    "21:",
    "movb (%esi), %ah",
    "testb %ah, %ah",
    "jz 22f",
    "movw {port}(%ebx), %dx",
    "testw %dx, %dx",
    "jz 22f",
    "addw $5, %dx",
    "movl $100000, %ecx",
    "23:",
    "inb %dx, %al",
    "testb $0x20, %al",
    "jnz 24f",
    "decl %ecx",
    "jnz 23b",
    "24:",
    "subw $5, %dx",
    "movb %ah, %al",
    "outb %al, %dx",
    "incl %esi",
    "jmp 21b",
    "22:",
    "movl %cr4, %eax",
    "orl $0x20, %eax", // PAE
    "movl %eax, %cr4",
    "movl {cr3}(%ebx), %eax",
    "movl %eax, %cr3",
    "movl $0xc0000080, %ecx", // EFER: LME, NXE
    "rdmsr",
    "orl $0x900, %eax",
    "wrmsr",
    "movl %cr0, %eax",
    "orl $0x80010000, %eax", // PG, WP
    "movl %eax, %cr0",
    "ljmpl *{far64}(%ebx)",
    ".code64",
    ".globl gala_wake_64",
    "gala_wake_64:",
    "movl %ebx, %ebx",
    "movl $3, {reached}(%rbx)",
    "leaq (gala_wake_m64 - gala_wake_start)(%rbx), %rsi",
    "31:",
    "movb (%rsi), %ah",
    "testb %ah, %ah",
    "jz 32f",
    "movw {port}(%rbx), %dx",
    "testw %dx, %dx",
    "jz 32f",
    "addw $5, %dx",
    "movl $100000, %ecx",
    "33:",
    "inb %dx, %al",
    "testb $0x20, %al",
    "jnz 34f",
    "decl %ecx",
    "jnz 33b",
    "34:",
    "subw $5, %dx",
    "movb %ah, %al",
    "outb %al, %dx",
    "incq %rsi",
    "jmp 31b",
    "32:",
    // The handover's tables map this page at its own address as well.
    "movq {root}(%rbx), %rdi",
    "movq %rdi, %cr3",
    "movq {entry}(%rbx), %rsi",
    "movq {stack}(%rbx), %rdx",
    "movq {record}(%rbx), %rcx",
    "movq {hhdm}(%rbx), %r8",
    "movq {magic}(%rbx), %r9",
    "movq {jump}(%rbx), %rax",
    "movl $4, {reached}(%rbx)",
    "jmpq *%rax",
    "gala_wake_m16:",
    ".asciz \"gala: wake: real mode\\r\\n\"",
    "gala_wake_m32:",
    ".asciz \"gala: wake: protected mode\\r\\n\"",
    "gala_wake_m64:",
    ".asciz \"gala: wake: long mode, into the kernel\\r\\n\"",
    ".globl gala_wake_end",
    "gala_wake_end:",
    ".popsection",
    reached = const D_REACHED,
    port = const D_PORT,
    gdtr = const D_GDTR,
    far32 = const D_FAR32,
    far64 = const D_FAR64,
    cr3 = const D_CR3,
    root = const D_ROOT,
    entry = const D_ENTRY,
    stack = const D_STACK,
    record = const D_RECORD,
    hhdm = const D_HHDM,
    magic = const D_MAGIC,
    jump = const D_JUMP,
    options(att_syntax),
);

unsafe extern "C" {
    static gala_wake_start: u8;
    static gala_wake_32: u8;
    static gala_wake_64: u8;
    static gala_wake_end: u8;
}

/// Four usable pages below 1 MiB for the waking entry: the stub, then its
/// tables (PML4, PDPT, PD). The frame allocator never hands these out
/// (`boot::LOW_MEMORY_END`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakePages(pub [u64; 4]);

impl WakePages {
    /// The stub's page: the waking vector.
    pub fn stub(&self) -> u64 {
        self.0[0]
    }
}

/// The highest four usable pages below 1 MiB of `map`, leaving at least
/// the lowest four to the kernel's own AP trampoline (`smp::low_pages`,
/// which the next kernel uses to start the processors again after the
/// wake, while these still hold what the stub left).
pub fn wake_pages(map: impl Iterator<Item = crate::mm::memmap::MemoryRegion>) -> Option<WakePages> {
    let mut pages = [0u64; 8];
    let mut n = 0;
    let mut low = |p: u64| {
        if n < pages.len() {
            pages[n] = p;
            n += 1;
        } else {
            pages.copy_within(1.., 0);
            pages[pages.len() - 1] = p;
        }
    };
    for r in map.filter(|r| r.kind == crate::mm::memmap::RegionKind::Usable) {
        let start = r.base.max(0x1000).next_multiple_of(4096);
        let end = r.end().min(crate::boot::LOW_MEMORY_END) & !0xfff;
        let mut p = start;
        while p < end {
            low(p);
            p += 4096;
        }
    }
    // The map is in address order: the last four seen are the highest.
    (n == pages.len()).then(|| WakePages([pages[4], pages[5], pages[6], pages[7]]))
}

/// Where the stub goes once in long mode: the handover's trampoline with
/// its registers (`handover::quiesce_and_jump`'s).
#[derive(Clone, Copy, Debug)]
pub struct WakeTarget {
    pub root: u64,
    pub jump: u64,
    pub entry: u64,
    pub stack_top: u64,
    pub record: u64,
    pub hhdm: u64,
    pub magic: u64,
}

fn write_u64(hhdm: u64, phys: u64, value: u64) {
    // SAFETY: callers pass addresses in the wake pages (usable RAM below
    // 1 MiB, which the frame allocator never hands out and only the
    // sleeping kernel writes), mapped in the HHDM.
    unsafe {
        core::ptr::with_exposed_provenance_mut::<u64>((hhdm + phys) as usize).write_volatile(value)
    }
}

fn read_u64(hhdm: u64, phys: u64) -> u64 {
    // SAFETY: as in `write_u64`: the wake pages the previous kernel named
    // in the record, read by the kernel it woke into.
    unsafe { core::ptr::with_exposed_provenance::<u64>((hhdm + phys) as usize).read_volatile() }
}

/// Copies the stub into its page, builds its tables (an identity map of
/// the first 2 MiB) and writes where it goes. Returns the waking vector
/// (the stub page's physical address), or None if the pages or the stub
/// do not fit.
pub fn prepare_stub(hhdm: u64, pages: WakePages, t: &WakeTarget) -> Option<u32> {
    let [stub, pml4, pdpt, pd] = pages.0;
    if pages.0.iter().any(|&p| p >= crate::boot::LOW_MEMORY_END || p % 4096 != 0) {
        return None;
    }
    let start = &raw const gala_wake_start as u64;
    let len = &raw const gala_wake_end as u64 - start;
    if len > D_GDT {
        return None;
    }
    for p in pages.0 {
        for i in 0..512 {
            write_u64(hhdm, p + i * 8, 0);
        }
    }
    // SAFETY: the stub's bytes are read-only data of the kernel image; the
    // destination is the stub's page (see `write_u64`).
    unsafe {
        core::ptr::copy_nonoverlapping(
            start as *const u8,
            core::ptr::with_exposed_provenance_mut::<u8>((hhdm + stub) as usize),
            len as usize,
        );
    }
    for (i, d) in GDT.iter().enumerate() {
        write_u64(hhdm, stub + D_GDT + i as u64 * 8, *d);
    }
    write_u64(hhdm, stub + D_GDTR, (GDT.len() as u64 * 8 - 1) | (stub + D_GDT) << 16);
    let off32 = &raw const gala_wake_32 as u64 - start;
    let off64 = &raw const gala_wake_64 as u64 - start;
    write_u64(hhdm, stub + D_FAR32, (stub + off32) | 0x08 << 32);
    write_u64(hhdm, stub + D_FAR64, (stub + off64) | 0x18 << 32);
    write_u64(hhdm, stub + D_CR3, pml4);
    write_u64(hhdm, stub + D_ROOT, t.root);
    write_u64(hhdm, stub + D_JUMP, t.jump);
    write_u64(hhdm, stub + D_ENTRY, t.entry);
    write_u64(hhdm, stub + D_STACK, t.stack_top);
    write_u64(hhdm, stub + D_RECORD, t.record);
    write_u64(hhdm, stub + D_HHDM, t.hhdm);
    write_u64(hhdm, stub + D_MAGIC, t.magic);
    write_u64(hhdm, stub + D_PORT, u64::from(super::serial::COM1_BASE));
    write_u64(hhdm, pml4, pdpt | PRESENT | WRITABLE);
    write_u64(hhdm, pdpt, pd | PRESENT | WRITABLE);
    write_u64(hhdm, pd, PRESENT | WRITABLE | HUGE);
    u32::try_from(stub).ok()
}

/// What the sleeping kernel noted when it wrote SLP_EN, and how far the
/// stub got after the wake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StubState {
    /// 0: the stub never ran (the machine did not sleep); 1 real mode, 2
    /// protected mode, 3 long mode, 4 into the trampoline.
    pub reached: u32,
    /// The TSC when SLP_EN was written.
    pub tsc: u64,
    /// The kernel's clock (ns) then.
    pub monotonic_ns: u64,
    /// The RTC (seconds since 1970, UTC as the RTC keeps it) then; 0 if
    /// it could not be read.
    pub rtc: u64,
}

/// Notes the TSC, the clock and the RTC as the machine goes to sleep.
pub fn note_sleep(hhdm: u64, pages: WakePages, s: &StubState) {
    let stub = pages.stub();
    write_u64(hhdm, stub + D_REACHED, 0);
    write_u64(hhdm, stub + D_SLEPT_TSC, s.tsc);
    write_u64(hhdm, stub + D_SLEPT_NS, s.monotonic_ns);
    write_u64(hhdm, stub + D_SLEPT_RTC, s.rtc);
}

/// What the stub's page holds (the kernel woken reads it).
pub fn stub_state(hhdm: u64, stub: u64) -> StubState {
    StubState {
        reached: read_u64(hhdm, stub + D_REACHED) as u32,
        tsc: read_u64(hhdm, stub + D_SLEPT_TSC),
        monotonic_ns: read_u64(hhdm, stub + D_SLEPT_NS),
        rtc: read_u64(hhdm, stub + D_SLEPT_RTC),
    }
}

/// Writes back and invalidates the caches (ACPI 6.5 section 16.1.6: the
/// processor's caches are lost in S3; memory must hold everything).
pub fn flush_caches() {
    // SAFETY: WBINVD writes modified lines back to memory and invalidates
    // the caches; it changes no architectural state the kernel relies on.
    unsafe { core::arch::asm!("wbinvd", options(nostack, preserves_flags)) };
}

// The Bochs VBE display interface ("DISPI", the Bochs documentation's
// vbe_display_api), which QEMU's standard VGA (PCI 1234:1111) has: an
// index port and a data port, 16-bit registers. The mode the bootloader
// set is in them; a sleep resets the device to VGA text mode.
const DISPI_INDEX: u16 = 0x1ce;
const DISPI_DATA: u16 = 0x1cf;
const DISPI_ID: u16 = 0;
const DISPI_ENABLE: u16 = 4;
const DISPI_ENABLED: u16 = 0x01;
const DISPI_NOCLEARMEM: u16 = 0x80;
/// The registers kept: XRES, YRES, BPP, ENABLE, BANK, VIRT_WIDTH,
/// VIRT_HEIGHT, X_OFFSET, Y_OFFSET (indices 1 to 9).
pub const DISPI_REGS: usize = 9;

fn dispi_read(index: u16) -> u16 {
    // SAFETY: the DISPI index and data ports of the machine's standard
    // VGA (the caller checked its PCI id); selecting and reading a
    // register has no side effect.
    unsafe {
        Port::<u16>::new(DISPI_INDEX).write(index);
        Port::<u16>::new(DISPI_DATA).read()
    }
}

fn dispi_write(index: u16, value: u16) {
    // SAFETY: as in `dispi_read`; the registers written are the display's
    // mode, which only the screen's owner (the kernel) sets.
    unsafe {
        Port::<u16>::new(DISPI_INDEX).write(index);
        Port::<u16>::new(DISPI_DATA).write(value);
    }
}

/// The display's mode registers (None: no DISPI answers: its id is not
/// 0xB0C0 to 0xB0C5).
pub fn dispi_save() -> Option<[u16; DISPI_REGS]> {
    if !(0xb0c0..=0xb0c5).contains(&dispi_read(DISPI_ID)) {
        return None;
    }
    let mut regs = [0u16; DISPI_REGS];
    for (i, r) in regs.iter_mut().enumerate() {
        *r = dispi_read(i as u16 + 1);
    }
    Some(regs)
}

/// Sets the mode `dispi_save` read again (the display off, the geometry,
/// then on with the linear framebuffer as before and its memory kept),
/// and turns on the VGA attribute controller's palette address source
/// (port 0x3c0's bit 5, after a read of 0x3da resets its flip-flop),
/// without which the VGA shows nothing. Returns the id and the ENABLE
/// register read back.
pub fn dispi_restore(regs: &[u16; DISPI_REGS]) -> (u16, u16) {
    let id = dispi_read(DISPI_ID);
    let enable = regs[DISPI_ENABLE as usize - 1];
    dispi_write(DISPI_ENABLE, 0);
    for i in [1u16, 2, 3, 5] {
        dispi_write(i, regs[i as usize - 1]);
    }
    dispi_write(DISPI_ENABLE, enable | DISPI_NOCLEARMEM);
    for i in 6u16..=9 {
        dispi_write(i, regs[i as usize - 1]);
    }
    // SAFETY: the VGA's input status and attribute ports (legacy VGA I/O,
    // decoded by the same display); a read of 0x3da only resets the
    // attribute controller's index/data flip-flop.
    unsafe {
        let _ = Port::<u8>::new(0x3da).read();
        Port::<u8>::new(0x3c0).write(0x20);
    }
    (id, dispi_read(DISPI_ENABLE) & (DISPI_ENABLED | 0x40))
}

/// How long a sleep lasted, as the woken kernel decides it
/// (`handover::sleep::clock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slept {
    /// The TSC counted on through the sleep and agrees with the RTC
    /// within `RTC_SLACK_NS` (or there is no RTC to ask): its count (ns),
    /// the clock's zero kept.
    Counted(u64),
    /// The TSC started again (or disagrees with the RTC): the RTC's
    /// length (ns), whole seconds.
    ByRtc(u64),
    /// Neither: the sleep is not counted.
    Unknown,
}

/// How far the TSC's count through a sleep may be from the RTC's and
/// still be taken (the RTC counts whole seconds: up to one off at each
/// end).
pub const RTC_SLACK_NS: u64 = 2_000_000_000;

/// The decision: `counted` the TSC's ns from SLP_EN to now (None: it went
/// back, restarted by the wake), `rtc` the RTC's ns (None: no reading).
pub fn slept(counted: Option<u64>, rtc: Option<u64>) -> Slept {
    match (counted, rtc) {
        (Some(c), Some(r)) if c.abs_diff(r) <= RTC_SLACK_NS => Slept::Counted(c),
        (_, Some(r)) => Slept::ByRtc(r),
        (Some(c), None) => Slept::Counted(c),
        (None, None) => Slept::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::memmap::{MemoryRegion, RegionKind};

    fn usable(base: u64, length: u64) -> MemoryRegion {
        MemoryRegion { base, len: length, kind: RegionKind::Usable }
    }

    #[test]
    fn the_waking_entry_takes_the_highest_four_low_pages() {
        let map = [
            usable(0x1000, 0x3000),
            MemoryRegion { base: 0x4000, len: 0x1000, kind: RegionKind::Reserved },
            usable(0x60000, 0x3f000),
            usable(0x100000, 0x100000),
        ];
        let w = wake_pages(map.into_iter()).unwrap();
        assert_eq!(w.0, [0x9b000, 0x9c000, 0x9d000, 0x9e000]);
        assert_eq!(w.stub(), 0x9b000);
    }

    #[test]
    fn fewer_than_eight_low_pages_leave_no_room() {
        let map = [usable(0x1000, 0x7000), usable(0x100000, 0x100000)];
        assert!(wake_pages(map.into_iter()).is_none());
    }

    #[test]
    fn the_sleep_is_the_tsc_when_it_agrees_with_the_rtc() {
        assert_eq!(slept(Some(2_400_000_000), Some(2_000_000_000)), Slept::Counted(2_400_000_000));
        assert_eq!(slept(Some(100), Some(60_000_000_000)), Slept::ByRtc(60_000_000_000));
        assert_eq!(slept(None, Some(3_000_000_000)), Slept::ByRtc(3_000_000_000));
        assert_eq!(slept(Some(5), None), Slept::Counted(5));
        assert_eq!(slept(None, None), Slept::Unknown);
    }
}
