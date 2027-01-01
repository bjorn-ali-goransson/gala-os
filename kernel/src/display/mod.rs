//! The screen's device when it is not the bootloader's framebuffer:
//! virtio-gpu (ARCHITECTURE "Plan: graphics and GPU", stage G1). Chosen
//! with the boot option `display=virtio` (default `display=fb`: the
//! Limine framebuffer, as before); without a virtio-gpu the framebuffer is
//! used. `platform::Display` reaches it through `size`, `write_row`,
//! `flush` and `poll`.
//!
//! The driver's logic is `virtio_gpu` (plain data and a `Transport`
//! trait, tested on the host against a fake device); `pci` is the kernel's
//! transport.

pub mod dpi;
pub mod edid;
pub mod pci;
pub mod pixel;
pub mod virtio_gpu;

pub use kernel_side::*;

/// The bootloader's framebuffer described, drawable or not (`boot`): its
/// mode, the format gala draws it in or why it cannot, the modes offered
/// and the screen's EDID; read by the boot's `framebuffer:` lines and the
/// hardware report's `[display]`. A static and not a field of
/// `BootInfo`, which the boot stack pays for each time it is moved
/// (WORKFLOW "The boot information stays small"): the mode list alone
/// is 4 KiB.
pub static BOOT_SCREEN: crate::sync::IrqMutex<Option<pixel::Screen>> =
    crate::sync::IrqMutex::named("display.boot_screen", None);

mod kernel_side {
    use super::pci::VirtioGpuPci;
    use super::virtio_gpu::{Gpu, proto::Rect};
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicU64, Ordering};

    static GPU: IrqMutex<Option<Gpu<VirtioGpuPci>>> = IrqMutex::named("display.gpu", None);

    /// `gpureset=<n>`: the device is reset under the driver after the n-th
    /// flush (the recovery test; 0: never).
    pub static RESET_AT: AtomicU64 = AtomicU64::new(0);

    /// What `display=` asked for.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Choice {
        /// The bootloader's framebuffer (the default).
        Framebuffer,
        /// virtio-gpu if there is one, else the framebuffer.
        Virtio,
    }

    impl Choice {
        pub fn parse(value: Option<&str>) -> Self {
            match value {
                Some("virtio") => Self::Virtio,
                _ => Self::Framebuffer,
            }
        }
    }

    /// Finds and starts the display device `choice` names (`trace`:
    /// `gputrace`, every command logged).
    pub fn init(choice: Choice, trace: bool) {
        if choice != Choice::Virtio {
            return;
        }
        let transport = match VirtioGpuPci::probe() {
            Ok(t) => t,
            Err(super::pci::Error::NotFound) => {
                warn!("display: no virtio-gpu; using the framebuffer");
                return;
            }
            Err(e) => {
                warn!("display: virtio-gpu not usable ({e:?}); using the framebuffer");
                return;
            }
        };
        let at = transport.at;
        match Gpu::start(transport, trace) {
            Ok(gpu) => {
                let (w, h) = gpu.size().unwrap_or((0, 0));
                info!("display: virtio-gpu at {at}, {w}x{h}, features {:#x}", gpu.features());
                if let Some(e) = gpu.edid {
                    info!("display: EDID {e}");
                }
                *GPU.lock() = Some(gpu);
            }
            Err(e) => warn!("display: virtio-gpu did not start ({e:?}); using the framebuffer"),
        }
    }

    /// The screen's EDID: virtio-gpu's when it is the screen, else the
    /// bootloader's framebuffer's (none on a UEFI boot under QEMU, whose
    /// firmware passes none), with the screen's size.
    pub fn panel() -> Option<(super::edid::EdidInfo, (u32, u32))> {
        if let Some(gpu) = GPU.lock().as_ref() {
            return gpu.edid.map(|e| (e, gpu.size().unwrap_or((0, 0))));
        }
        let screen = super::BOOT_SCREEN.lock();
        let s = screen.as_ref()?;
        s.edid.map(|e| (e, (s.current.width as u32, s.current.height as u32)))
    }

    /// Whether virtio-gpu is the screen.
    pub fn present() -> bool {
        GPU.lock().is_some()
    }

    pub fn size() -> Option<(u32, u32)> {
        GPU.lock().as_ref().and_then(Gpu::size)
    }

    pub fn write_row(x: u32, y: u32, rgb: &[u32]) {
        if let Some(gpu) = GPU.lock().as_mut() {
            gpu.write_row(x, y, rgb);
        }
    }

    /// Shows what was written in the area (x, y, w, h).
    pub fn flush(x: u32, y: u32, w: u32, h: u32) {
        let mut gpu = GPU.lock();
        let Some(gpu) = gpu.as_mut() else { return };
        if let Err(e) = gpu.flush(Rect::new(x, y, w, h)) {
            warn!("display: flush failed: {e:?}");
        }
        let at = RESET_AT.load(Ordering::Relaxed);
        if at != 0 && gpu.stats.flushes == at {
            warn!("display: resetting virtio-gpu under the driver (gpureset={at})");
            gpu.transport_mut().reset_now();
        }
    }

    /// Checks the device's events (the input thread, every second): the
    /// new screen size after a display change.
    pub fn poll() -> Option<(u32, u32)> {
        let mut gpu = GPU.lock();
        let gpu = gpu.as_mut()?;
        match gpu.poll() {
            Ok(Some((w, h))) => {
                info!("display: the screen is now {w}x{h}");
                Some((w, h))
            }
            Ok(None) => None,
            Err(e) => {
                warn!("display: poll failed: {e:?}");
                None
            }
        }
    }

    /// The `display:` line at the end of a boot.
    pub fn log_stats() {
        let gpu = GPU.lock();
        let Some(gpu) = gpu.as_ref() else { return };
        let s = gpu.stats;
        let (w, h) = gpu.size().unwrap_or((0, 0));
        info!(
            "display: virtio-gpu {w}x{h}: {} commands, {} flushes, {} mode changes, {} errors, {} resets",
            s.commands, s.flushes, s.mode_changes, s.errors, s.resets
        );
        if let Some((kind, e)) = s.last_error {
            info!("display: last error: {} {e:?}", super::virtio_gpu::proto::name(kind));
        }
    }
}
