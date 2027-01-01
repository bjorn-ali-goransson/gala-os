//! galavm's Linux backend: the machine on KVM (through rust-vmm's
//! `kvm-ioctls`). KVM's in-kernel interrupt controller gives every
//! processor its local APIC (the kernel's timer and IPIs) and handles HLT;
//! port I/O comes back here (`devices::Ports`), on the processor's thread.
//! The Windows backend is `whp`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use kvm_bindings::{
    CpuId, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, KVM_MAX_CPUID_ENTRIES, KVM_MEM_LOG_DIRTY_PAGES,
    KVM_MEM_READONLY, KVM_MP_STATE_RUNNABLE, Msrs, kvm_cpuid_entry2, kvm_mp_state, kvm_msi,
    kvm_msr_entry, kvm_segment, kvm_userspace_memory_region,
};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd};

use crate::boot::{Entry, Report};
use crate::devices::{Action, DEBUGCON, Ports};
use crate::memory::Ram;
use crate::output::say;
use crate::pci::Pci;
use crate::processors::Shared;
use crate::samples::{self, Stopped, Ticker};
use crate::screen::{self, Screen};

const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Anonymous host memory for the guest's RAM (zeroed by the host).
pub struct Mapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is owned by one `Mapping` and only reached through
// it (or by the guest).
unsafe impl Send for Mapping {}

impl Mapping {
    pub fn new(len: usize) -> Result<Mapping, String> {
        // SAFETY: a fresh private anonymous mapping; the result is checked.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("mapping {} MiB for the guest's RAM failed", len >> 20));
        }
        Ok(Mapping { ptr: ptr.cast(), len })
    }
}

impl AsMut<[u8]> for Mapping {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: our mapping of `len` bytes, alive as long as `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, unmapped once.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

fn segment(selector: u16, code: bool) -> kvm_segment {
    kvm_segment {
        base: 0,
        limit: 0xffff_ffff,
        selector,
        // Execute/read accessed code, read/write accessed data.
        type_: if code { 11 } else { 3 },
        present: 1,
        dpl: 0,
        db: u8::from(!code),
        s: 1,
        l: u8::from(code),
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

fn set_entry(vcpu: &VcpuFd, e: &Entry) -> Result<(), String> {
    let mut s = vcpu.get_sregs().map_err(|e| format!("KVM_GET_SREGS: {e}"))?;
    s.cs = segment(e.code_selector, true);
    let data = segment(e.data_selector, false);
    s.ds = data;
    s.es = data;
    s.fs = data;
    s.gs = data;
    s.ss = data;
    // A busy 64-bit TSS and an unusable LDT: what VM entry wants of a
    // long-mode guest that has loaded neither yet.
    s.tr = kvm_segment { selector: 0, type_: 11, present: 1, limit: 0xffff, ..Default::default() };
    s.ldt = kvm_segment { type_: 2, present: 1, unusable: 1, ..Default::default() };
    s.gdt.base = e.gdt_base;
    s.gdt.limit = e.gdt_limit;
    s.idt.base = 0;
    s.idt.limit = 0;
    s.cr0 = e.cr0;
    s.cr3 = e.cr3;
    s.cr4 = e.cr4;
    s.efer = e.efer;
    vcpu.set_sregs(&s).map_err(|e| format!("KVM_SET_SREGS: {e}"))?;
    let regs = kvm_bindings::kvm_regs {
        rip: e.rip,
        rsp: e.rsp,
        rdi: e.rdi,
        rflags: 0x2,
        ..Default::default()
    };
    vcpu.set_regs(&regs).map_err(|e| format!("KVM_SET_REGS: {e}"))
}

/// Where the processor was, for a failure's message.
fn state(vcpu: &VcpuFd) -> String {
    match (vcpu.get_regs(), vcpu.get_sregs()) {
        (Ok(r), Ok(s)) => format!(
            "rip {:#x} rsp {:#x} rflags {:#x} cr0 {:#x} cr2 {:#x} cr3 {:#x} cr4 {:#x} efer {:#x}",
            r.rip, r.rsp, r.rflags, s.cr0, s.cr2, s.cr3, s.cr4, s.efer
        ),
        _ => "registers unreadable".into(),
    }
}

/// The threads the processors run on, each while it is in `Threads::on`:
/// a signal makes KVM_RUN return.
struct Threads(Vec<Mutex<Option<libc::pthread_t>>>);

impl Threads {
    fn new(count: u32) -> Threads {
        extern "C" fn nothing(_: libc::c_int) {}
        let handler: extern "C" fn(libc::c_int) = nothing;
        // SAFETY: an all-zero sigaction is a valid one (no flags, so not
        // SA_RESTART: the call it interrupts returns), its handler of the
        // type a handler without SA_SIGINFO has.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handler as libc::sighandler_t;
        // SAFETY: a complete action, and nothing that the old one is
        // wanted in.
        unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, std::ptr::null_mut()) };
        Threads((0..count).map(|_| Mutex::new(None)).collect())
    }

    fn of(&self, index: u32) -> MutexGuard<'_, Option<libc::pthread_t>> {
        self.0[index as usize].lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does `work`, processor `index`'s, which `kick` may interrupt.
    fn on<T>(&self, index: u32, work: impl FnOnce() -> T) -> T {
        struct Off<'a>(&'a Threads, u32);
        impl Drop for Off<'_> {
            fn drop(&mut self) {
                *self.0.of(self.1) = None;
            }
        }
        let _off = Off(self, index);
        // SAFETY: always this thread's own id.
        *self.of(index) = Some(unsafe { libc::pthread_self() });
        work()
    }

    fn kick(&self, index: u32) {
        if let Some(thread) = *self.of(index) {
            // SAFETY: the thread is there while its id is (`on`), which it
            // is for as long as the lock is held.
            unsafe { libc::pthread_kill(thread, libc::SIGUSR1) };
        }
    }
}

/// Where the processor was stopped.
fn stopped(vcpu: &VcpuFd) -> Result<Stopped, String> {
    let r = vcpu.get_regs().map_err(|e| format!("KVM_GET_REGS: {e}"))?;
    let s = vcpu.get_sregs().map_err(|e| format!("KVM_GET_SREGS: {e}"))?;
    let mut kernel_gs =
        Msrs::from_entries(&[kvm_msr_entry { index: IA32_KERNEL_GS_BASE, ..Default::default() }])
            .map_err(|e| format!("a list of one MSR: {e:?}"))?;
    vcpu.get_msrs(&mut kernel_gs).map_err(|e| format!("KVM_GET_MSRS: {e}"))?;
    let kernel_gs = kernel_gs.as_slice().first().map_or(0, |m| m.data);
    let user = s.cs.dpl == 3;
    Ok(Stopped { user, rip: r.rip, rbp: r.rbp, cr3: s.cr3, gs: [s.gs.base, kernel_gs] })
}

/// The CPUID leaves of processor `index` of `count`: what KVM supports,
/// with who it is and how many there are (Intel SDM, CPUID leaves 1, 0xB
/// and 0x1F): each a core with one thread, all in one package.
fn cpuid(supported: &[kvm_cpuid_entry2], index: u32, count: u32) -> Vec<kvm_cpuid_entry2> {
    let mut leaves: Vec<kvm_cpuid_entry2> =
        supported.iter().filter(|l| !matches!(l.function, 0xb | 0x1f)).copied().collect();
    for leaf in &mut leaves {
        if leaf.function == 1 {
            leaf.ebx = leaf.ebx & 0xffff | count << 16 | index << 24;
            // HTT: that the count is there.
            leaf.edx |= u32::from(count > 1) << 28;
        }
    }
    // Bits of an APIC id below the package's.
    let bits = count.next_power_of_two().trailing_zeros();
    // (shift to the next level's id, processors at this level, its type).
    let levels = [(0, 1, 1), (bits, count, 2), (0, 0, 0)];
    let last = supported.iter().map(|l| l.function).filter(|f| *f < 0x4000_0000).max();
    for function in [0xb, 0x1f].into_iter().filter(|f| last.is_some_and(|last| *f <= last)) {
        for (level, (eax, ebx, kind)) in (0..).zip(levels) {
            leaves.push(kvm_cpuid_entry2 {
                function,
                index: level,
                flags: KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
                eax,
                ebx,
                ecx: level | kind << 8,
                edx: index,
                ..Default::default()
            });
        }
    }
    leaves
}

/// Runs the machine until the guest exits through isa-debug-exit (its
/// status) or the machine fails (the reason, with the processor's state).
pub fn run(
    ram: &Ram,
    loaded: &Report,
    ports: &mut Ports,
    pci: Option<&Pci>,
    screen: Option<&Screen>,
    samples: Option<u32>,
) -> Result<i32, String> {
    let kvm = Kvm::new().map_err(|e| format!("/dev/kvm: {e} (galavm needs KVM on Linux)"))?;
    let vm = kvm.create_vm().map_err(|e| format!("KVM_CREATE_VM: {e}"))?;
    // Intel's VMX needs three pages for the real-mode TSS, out of RAM's way.
    vm.set_tss_address(0xfffb_d000).map_err(|e| format!("KVM_SET_TSS_ADDR: {e}"))?;
    vm.create_irq_chip().map_err(|e| format!("KVM_CREATE_IRQCHIP: {e}"))?;
    let ranges = ram.ranges();
    for (slot, &(gpa, off, len)) in ranges.iter().enumerate() {
        let region = kvm_userspace_memory_region {
            slot: slot as u32,
            flags: 0,
            guest_phys_addr: gpa,
            memory_size: len,
            // SAFETY: inside the host allocation (ranges cover it).
            userspace_addr: unsafe { ram.host().add(off as usize) } as u64,
        };
        // SAFETY: the memory stays mapped as long as `ram`, which outlives
        // the VM (dropped at the end of this function).
        unsafe { vm.set_user_memory_region(region) }
            .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION: {e}"))?;
    }
    // The devices' registers: the guest reads them by itself, its writes
    // come here.
    for (slot, (gpa, registers)) in
        (ranges.len() as u32 + 1..).zip(pci.iter().flat_map(|p| p.registers()))
    {
        let region = kvm_userspace_memory_region {
            slot,
            flags: KVM_MEM_READONLY,
            guest_phys_addr: gpa,
            memory_size: registers.size(),
            userspace_addr: registers.host() as u64,
        };
        // SAFETY: the registers' own mapping, which outlives the VM: `pci`
        // is borrowed for this whole function.
        unsafe { vm.set_user_memory_region(region) }
            .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION of a device: {e}"))?;
    }
    let vm = Arc::new(vm);
    // The devices' interrupts, as the message each is.
    let machine = vm.clone();
    let _connected = pci.map(|p| {
        p.interrupts().connect(Box::new(move |address, data| {
            let msi = kvm_msi {
                address_lo: address as u32,
                address_hi: (address >> 32) as u32,
                data,
                ..Default::default()
            };
            if let Err(e) = machine.signal_msi(msi) {
                say(format_args!("galavm: KVM_SIGNAL_MSI of {data:#x} to {address:#x}: {e}"));
            }
        }))
    });
    let mut _shown = None;
    if let Some(s) = screen {
        let (slot, len) = (ranges.len() as u32, s.mode().bytes());
        let region = kvm_userspace_memory_region {
            slot,
            flags: KVM_MEM_LOG_DIRTY_PAGES,
            guest_phys_addr: screen::BASE,
            memory_size: len,
            userspace_addr: s.host() as u64,
        };
        // SAFETY: the screen's own mapping, which outlives the VM: `screen`
        // is borrowed for this whole function, and what is attached to it
        // (the other owner of the VM) is dropped at its end.
        unsafe { vm.set_user_memory_region(region) }
            .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION of the screen: {e}"))?;
        let machine = vm.clone();
        _shown = Some(s.attach(Box::new(move |pages| {
            let log = machine
                .get_dirty_log(slot, len as usize)
                .map_err(|e| format!("KVM_GET_DIRTY_LOG: {e}"))?;
            pages.iter_mut().zip(log).for_each(|(p, l)| *p = l);
            Ok(())
        })));
    }
    let shared = Shared::new(ram, loaded, ports, pci);
    let count = shared.count();
    let supported = kvm
        .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
        .map_err(|e| format!("KVM_GET_SUPPORTED_CPUID: {e}"))?;
    // A processor's number is its APIC id. All are there before the first
    // runs: an IPI to one that is not is lost.
    let mut vcpus = Vec::new();
    for index in 0..count {
        let vcpu = vm.create_vcpu(index.into()).map_err(|e| format!("KVM_CREATE_VCPU: {e}"))?;
        let leaves = CpuId::from_entries(&cpuid(supported.as_slice(), index, count))
            .map_err(|e| format!("the CPUID leaves: {e:?}"))?;
        vcpu.set_cpuid2(&leaves).map_err(|e| format!("KVM_SET_CPUID2: {e}"))?;
        // Not waiting for the startup IPI that a processor other than the
        // first begins with on a PC.
        let runs = kvm_mp_state { mp_state: KVM_MP_STATE_RUNNABLE };
        vcpu.set_mp_state(runs).map_err(|e| format!("KVM_SET_MP_STATE: {e}"))?;
        vcpus.push(Mutex::new(vcpu));
    }
    say(format_args!(
        "galavm: KVM: {count} processor{}, {} MiB, entering the kernel at {:#x}",
        if count == 1 { "" } else { "s" },
        ram.size() >> 20,
        loaded.entry.rip
    ));
    let threads = Arc::new(Threads::new(count));
    let _ticker = samples.map(|hz| {
        let threads = threads.clone();
        Ticker::start(hz, move || (0..count).for_each(|index| threads.kick(index)))
    });
    shared.run(
        |index| {
            let mut vcpu = vcpus[index as usize].lock().unwrap_or_else(PoisonError::into_inner);
            threads.on(index, || processor(&mut vcpu, index, &shared))
        },
        |index| threads.kick(index),
    )
}

/// Runs the guest on processor `index` until the machine is over.
fn processor(vcpu: &mut VcpuFd, index: u32, shared: &Shared) -> Result<(), String> {
    let Some(entry) = shared.entry(index) else { return Ok(()) };
    set_entry(vcpu, &entry)?;
    while !shared.over() {
        if shared.take_nmi(index) {
            vcpu.nmi().map_err(|e| format!("KVM_NMI: {e}"))?;
        }
        if shared.memory_wanted(index) {
            shared.read_wanted(vcpu.get_sregs().map_err(|e| format!("KVM_GET_SREGS: {e}"))?.cr3);
        }
        match vcpu.run() {
            Ok(VcpuExit::IoOut(DEBUGCON, &[a, b, c, d])) => {
                let line = u32::from_le_bytes([a, b, c, d]);
                let cr3 = || vcpu.get_sregs().map(|s| s.cr3).map_err(|e| e.to_string());
                shared.ports(|ports| ports.line(line, shared.ram, cr3))?;
            }
            Ok(VcpuExit::IoOut(port, data)) => {
                if let Action::Exit(status) = shared.ports(|ports| ports.write(port, data)) {
                    shared.end(Ok(status));
                }
            }
            Ok(VcpuExit::IoIn(port, data)) => shared.ports(|ports| ports.read(port, data)),
            Ok(VcpuExit::MmioRead(addr, data)) => {
                say(format_args!(
                    "galavm: MMIO read of {} byte(s) at {addr:#x}: nothing there (all ones)",
                    data.len()
                ));
                data.fill(0xff);
            }
            Ok(VcpuExit::MmioWrite(addr, data)) => {
                if !shared.device_write(addr, data) {
                    say(format_args!(
                        "galavm: MMIO write of {} byte(s) at {addr:#x}: nothing there (ignored)",
                        data.len()
                    ));
                }
            }
            Ok(VcpuExit::Shutdown) => {
                return Err(format!("shut down (a triple fault): {}", state(vcpu)));
            }
            Ok(VcpuExit::Hlt) => {
                return Err(format!("halted with nothing to wake it: {}", state(vcpu)));
            }
            Ok(VcpuExit::SystemEvent(kind, _)) => {
                return Err(format!("asked for system event {kind} (reset or power off)"));
            }
            Ok(VcpuExit::FailEntry(reason, cpu)) => {
                return Err(format!(
                    "VM entry failed on the host's processor {cpu}: hardware reason {reason:#x}: {}",
                    state(vcpu)
                ));
            }
            Ok(VcpuExit::InternalError) => {
                return Err(format!("KVM internal error: {}", state(vcpu)));
            }
            Ok(other) => {
                let what = format!("{other:?}");
                return Err(format!("an exit galavm does not handle ({what}): {}", state(vcpu)));
            }
            // A kick: the machine is over, has something for this
            // processor to do, or it is the ticker's, a sample.
            Err(e) if e.errno() == libc::EINTR => {
                let at = Instant::now();
                if !shared.has_errand(index) {
                    let sample = samples::event(shared.ram, index, &stopped(vcpu)?);
                    shared.ports(|ports| ports.event(at, sample));
                }
            }
            Err(e) if e.errno() == libc::EAGAIN => {}
            Err(e) => return Err(format!("KVM_RUN: {e}: {}", state(vcpu))),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_says_which_processor_it_is() {
        let leaf =
            |function, ebx, edx| kvm_cpuid_entry2 { function, ebx, edx, ..Default::default() };
        let host = [leaf(0, 1, 2), leaf(1, 0x0710_0800, 0x1), leaf(0xb, 9, 9), leaf(0x16, 3, 4)];
        let of = |index, count| cpuid(&host, index, count);
        let find = |leaves: &[kvm_cpuid_entry2], function, index| {
            let l = leaves.iter().find(|l| l.function == function && l.index == index);
            l.map(|l| [l.eax, l.ebx, l.ecx, l.edx])
        };
        let leaves = of(5, 6);
        assert_eq!(find(&leaves, 0, 0), Some([0, 1, 0, 2]));
        assert_eq!(find(&leaves, 1, 0), Some([0, 0x0506_0800, 0, 1 | 1 << 28]));
        assert_eq!(find(&leaves, 0xb, 0), Some([0, 1, 0x100, 5]));
        assert_eq!(find(&leaves, 0xb, 1), Some([3, 6, 0x201, 5]));
        assert_eq!(find(&leaves, 0xb, 2), Some([0, 0, 2, 5]));
        // Past the last leaf there is.
        assert_eq!(find(&leaves, 0x1f, 0), None);
        let alone = of(0, 1);
        assert_eq!(find(&alone, 1, 0), Some([0, 0x0001_0800, 0, 1]));
        assert_eq!(find(&alone, 0xb, 1), Some([0, 1, 0x201, 0]));
    }
}
