//! galavm's Linux backend: the machine on KVM (through rust-vmm's
//! `kvm-ioctls`). KVM's in-kernel interrupt controller gives every
//! processor its local APIC (the kernel's timer and IPIs) and handles HLT;
//! port I/O comes back here (`devices::Ports`). The Windows backend (WHP)
//! is ROADMAP HV step 2.

use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use kvm_bindings::{
    KVM_MAX_CPUID_ENTRIES, KVM_MEM_LOG_DIRTY_PAGES, Msrs, kvm_msr_entry, kvm_segment,
    kvm_userspace_memory_region,
};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd};

use crate::boot::Entry;
use crate::devices::{Action, Ports};
use crate::memory::Ram;
use crate::samples::{self, Stopped, Ticker};
use crate::screen::{self, Screen};

const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Anonymous host memory for the guest's RAM (zeroed by the host).
pub struct Mapping {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is owned by one `Mapping` and only reached through
// it (or by the guest, which KVM runs on this process's threads).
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
    let regs = kvm_bindings::kvm_regs { rip: e.rip, rsp: e.rsp, rflags: 0x2, ..Default::default() };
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

/// Stops this thread's KVM_RUN `hz` times a second, with a signal that
/// does nothing else.
fn sampler(hz: u32) -> Ticker {
    extern "C" fn nothing(_: libc::c_int) {}
    let handler: extern "C" fn(libc::c_int) = nothing;
    // SAFETY: an all-zero sigaction is a valid one (no flags, so not
    // SA_RESTART: the call it interrupts returns), its handler of the type
    // a handler without SA_SIGINFO has.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler as libc::sighandler_t;
    // SAFETY: a complete action, and nothing that the old one is wanted in.
    unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, std::ptr::null_mut()) };
    // SAFETY: always this thread's own id.
    let thread = unsafe { libc::pthread_self() };
    // SAFETY: the thread runs the machine, and joins this ticker's thread
    // before it goes on to anything else.
    Ticker::start(hz, move || _ = unsafe { libc::pthread_kill(thread, libc::SIGUSR1) })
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

/// Runs the machine until the guest exits through isa-debug-exit (its
/// status) or the machine fails (the reason, with the processor's state).
pub fn run(
    ram: &mut Ram,
    entry: &Entry,
    ports: &mut Ports,
    screen: Option<&Screen>,
    samples: Option<u32>,
    log: &mut dyn Write,
) -> Result<i32, String> {
    let kvm = Kvm::new().map_err(|e| format!("/dev/kvm: {e} (galavm needs KVM on Linux)"))?;
    let vm = kvm.create_vm().map_err(|e| format!("KVM_CREATE_VM: {e}"))?;
    // Intel's VMX needs three pages for the real-mode TSS, out of RAM's way.
    vm.set_tss_address(0xfffb_d000).map_err(|e| format!("KVM_SET_TSS_ADDR: {e}"))?;
    vm.create_irq_chip().map_err(|e| format!("KVM_CREATE_IRQCHIP: {e}"))?;
    let ranges = ram.ranges();
    let host = ram.host().as_mut_ptr();
    for (slot, &(gpa, off, len)) in ranges.iter().enumerate() {
        let region = kvm_userspace_memory_region {
            slot: slot as u32,
            flags: 0,
            guest_phys_addr: gpa,
            memory_size: len,
            // SAFETY: inside the host allocation (ranges cover it).
            userspace_addr: unsafe { host.add(off as usize) } as u64,
        };
        // SAFETY: the memory stays mapped as long as `ram`, which outlives
        // the VM (dropped at the end of this function).
        unsafe { vm.set_user_memory_region(region) }
            .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION: {e}"))?;
    }
    let vm = Arc::new(vm);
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
    let mut vcpu = vm.create_vcpu(0).map_err(|e| format!("KVM_CREATE_VCPU: {e}"))?;
    let cpuid = kvm
        .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
        .map_err(|e| format!("KVM_GET_SUPPORTED_CPUID: {e}"))?;
    vcpu.set_cpuid2(&cpuid).map_err(|e| format!("KVM_SET_CPUID2: {e}"))?;
    set_entry(&vcpu, entry)?;
    let _ = writeln!(
        log,
        "galavm: KVM: 1 processor, {} MiB, entering the kernel at {:#x}",
        ram.size() >> 20,
        entry.rip
    );
    let _ticker = samples.map(sampler);
    loop {
        let exit = match vcpu.run() {
            Ok(VcpuExit::IoOut(port, data)) => ports.write(port, data),
            Ok(VcpuExit::IoIn(port, data)) => {
                ports.read(port, data);
                Action::Continue
            }
            Ok(VcpuExit::MmioRead(addr, data)) => {
                let _ = writeln!(
                    log,
                    "galavm: MMIO read of {} byte(s) at {addr:#x}: nothing there (all ones)",
                    data.len()
                );
                data.fill(0xff);
                Action::Continue
            }
            Ok(VcpuExit::MmioWrite(addr, data)) => {
                let _ = writeln!(
                    log,
                    "galavm: MMIO write of {} byte(s) at {addr:#x}: nothing there (ignored)",
                    data.len()
                );
                Action::Continue
            }
            Ok(VcpuExit::Shutdown) => {
                return Err(format!("the processor shut down (a triple fault): {}", state(&vcpu)));
            }
            Ok(VcpuExit::Hlt) => {
                return Err(format!(
                    "the processor halted with nothing to wake it: {}",
                    state(&vcpu)
                ));
            }
            Ok(VcpuExit::SystemEvent(kind, _)) => {
                return Err(format!(
                    "the machine asked for system event {kind} (reset or power off)"
                ));
            }
            Ok(VcpuExit::FailEntry(reason, cpu)) => {
                return Err(format!(
                    "VM entry failed on processor {cpu}: hardware reason {reason:#x}: {}",
                    state(&vcpu)
                ));
            }
            Ok(VcpuExit::InternalError) => {
                return Err(format!("KVM internal error: {}", state(&vcpu)));
            }
            Ok(other) => {
                let what = format!("{other:?}");
                return Err(format!("an exit galavm does not handle ({what}): {}", state(&vcpu)));
            }
            // Only the sampler's signal comes to this thread.
            Err(e) if e.errno() == libc::EINTR && samples.is_some() => {
                let at = Instant::now();
                ports.event(at, samples::event(ram, 0, &stopped(&vcpu)?));
                Action::Continue
            }
            Err(e) if e.errno() == libc::EINTR || e.errno() == libc::EAGAIN => Action::Continue,
            Err(e) => return Err(format!("KVM_RUN: {e}: {}", state(&vcpu))),
        };
        for note in ports.take_notes() {
            let _ = writeln!(log, "{note}");
        }
        if let Action::Exit(status) = exit {
            return Ok(status);
        }
    }
}
