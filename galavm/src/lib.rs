//! galavm: gala's own virtual machine program (ROADMAP HV,
//! ARCHITECTURE "galavm"). It boots the kernel of an image tree (what
//! xtask's `make_iso` stages, or a release's) without firmware or a
//! bootloader: galavm reads `limine.conf`, checks the files' BLAKE2B as
//! Limine does, loads the kernel and its modules and enters it in the
//! state the Limine protocol describes (`boot`), on a machine of RAM, local
//! APICs and the few I/O ports the kernel touches (`devices`, `acpi`).
//! KVM runs it on Linux (`kvm`), Windows Hypervisor Platform on Windows
//! (`whp`, port I/O emulated by `portio`, writes to devices decoded by
//! `mmio`), each processor on a thread of its own (`processors`). A PCI bus
//! (`pci`) has virtio devices (`virtio`): disks (`disk`), a network card
//! (`net`). The screen is a framebuffer
//! (`screen`), shown in a window on Windows (`window`) and saved for
//! tests through `monitor`; the mouse's pointer is the host's to draw
//! (`pointer`); the keyboard and mouse are a PS/2
//! controller's (`input`), fed by the window and the monitor. The kernel's
//! event stream goes to a file (`events`), with a profiler's samples among
//! its events if asked (`samples`).

pub mod acpi;
pub mod blake2b;
pub mod boot;
pub mod config;
pub mod devices;
pub mod disk;
pub mod elf;
pub mod events;
pub mod input;
#[cfg(target_os = "linux")]
pub mod kvm;
pub mod memory;
pub mod mmio;
pub mod monitor;
pub mod net;
pub mod output;
pub mod p2p;
pub mod pci;
pub mod pointer;
pub mod portio;
pub mod processors;
pub mod rdp;
pub mod samples;
pub mod screen;
pub mod smbios;
pub mod times;
pub mod together;
pub mod virtio;
#[cfg(windows)]
pub mod whp;
pub mod whpbits;
#[cfg(windows)]
pub mod window;

use std::path::Path;

/// The image tree at `root` as a bootable image (kernel, command line,
/// modules). `boot::load` reads the modules, each into its place in the
/// guest's memory, and checks them against limine.conf's digests.
pub fn read_tree(root: &Path) -> Result<boot::Image, String> {
    let conf = root.join("boot/limine/limine.conf");
    let text = std::fs::read_to_string(&conf).map_err(|e| format!("{}: {e}", conf.display()))?;
    let entry = config::parse(&text)?;
    let check = entry.hash_mismatch_panic;
    let kernel_ref = entry.kernel.as_ref().ok_or("no kernel")?;
    let kernel = config::Source::new(root, kernel_ref, check)?.bytes()?;
    let mut modules = Vec::new();
    for (file, string) in &entry.modules {
        modules.push(boot::Module {
            path: file.path.clone(),
            string: string.clone(),
            data: boot::Data::File(config::Source::new(root, file, check)?),
        });
    }
    let unix_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    Ok(boot::Image {
        kernel,
        kernel_path: kernel_ref.path.clone(),
        cmdline: entry.cmdline,
        modules,
        unix_time,
        screen: None,
        cpus: 1,
    })
}
