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
    use super::virtio_gpu::{Gpu, Transport, proto::Rect};
    use crate::handover::scanout;
    use crate::sync::IrqMutex;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static GPU: IrqMutex<Option<Gpu<VirtioGpuPci>>> = IrqMutex::named("display.gpu", None);

    /// A kernel handover has written down the screen's memory
    /// (`keep_for_handover`): nothing is drawn, flushed or resized until
    /// it jumps or gives up (`thaw_after_handover`), so the memory the
    /// record names stays the device's.
    static FROZEN: AtomicBool = AtomicBool::new(false);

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
    /// `gputrace`, every command logged). `kept`: the virtio-gpu the
    /// previous kernel left running (SCANOUT), taken over with its
    /// picture, or reset and let go.
    pub fn init(choice: Choice, trace: bool, kept: Option<scanout::Kept>) {
        if let Some(k) = kept {
            if choice == Choice::Virtio && take_over(&k, trace) {
                return;
            }
            let at = address(k.at);
            if !GPU.lock().as_ref().is_some_and(|g| g.transport().at == at)
                && !VirtioGpuPci::reset_at(at)
            {
                warn!("display: the previous kernel's virtio-gpu at {at} is not there to reset");
            }
            let freed = free_ranges(k.ranges.iter().map(|r| (r.base, r.len)));
            info!(
                "display: the previous kernel's virtio-gpu at {at} reset; its memory freed ({} \
                 KiB)",
                freed / 1024
            );
            if GPU.lock().is_some() {
                return;
            }
        }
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

    fn address((bus, device, function): (u8, u8, u8)) -> crate::arch::pci::Address {
        crate::arch::pci::Address { bus, device, function }
    }

    /// Frees memory a previous kernel gave a device that is reset now;
    /// the bytes freed.
    fn free_ranges(ranges: impl Iterator<Item = (u64, u64)>) -> u64 {
        let mut bytes = 0;
        for (base, len) in ranges {
            // Dropped at once: the frames go back to the allocator.
            if crate::arch::dma::DmaRegion::adopt(base, len, None).is_some() {
                bytes += len;
            }
        }
        bytes
    }

    /// Takes the previous kernel's running virtio-gpu over: reset (the
    /// screen dark from here), the screen's resource made again on the
    /// memory with its last picture, shown; the rest of its memory freed.
    /// False: not taken over (said why; the caller resets and frees).
    fn take_over(k: &scanout::Kept, trace: bool) -> bool {
        let at = address(k.at);
        let t0 = crate::time::raw_monotonic_ns();
        let transport = match VirtioGpuPci::probe() {
            Ok(t) if t.at == at => t,
            Ok(t) => {
                warn!(
                    "display: the previous kernel's virtio-gpu was at {at}, the first one now at \
                     {}: not taken over",
                    t.at
                );
                return false;
            }
            Err(e) => {
                warn!("display: the previous kernel's virtio-gpu at {at} not found ({e:?})");
                return false;
            }
        };
        // Reset now: the memory it was given is this kernel's to use.
        let Some(memory) = transport.adopt_memory(k.screen(), k.screen_bytes as usize) else {
            warn!("display: the previous kernel's screen memory could not be taken over");
            return false;
        };
        match Gpu::adopt(transport, trace, k.scanout, k.size, memory) {
            Ok(gpu) => {
                let t1 = crate::time::raw_monotonic_ns();
                let freed = free_ranges(k.device());
                let (w, h) = k.size;
                info!(
                    "display: virtio-gpu at {at}, {w}x{h}, taken over from the previous kernel: \
                     the screen was dark {} us (from the device's reset to its last picture \
                     shown again; no redraw); {} KiB of its queues' memory freed",
                    t1.saturating_sub(t0) / 1000,
                    freed / 1024
                );
                *GPU.lock() = Some(gpu);
                true
            }
            Err(e) => {
                warn!("display: the previous kernel's screen could not be shown again ({e:?})");
                false
            }
        }
    }

    /// Before a kernel handover's record is written (`handover::go`):
    /// the virtio-gpu is left running, showing its last picture, when
    /// the next kernel can take it over (`next_knows`: it reads
    /// SCANOUT) and the device reaches memory by its physical address
    /// (no IOMMU domain of its own, whose tables go at the handover).
    /// Drawing stops until the jump or `thaw_after_handover`. None: no
    /// virtio-gpu, or it is reset with the other devices (said why). A
    /// sleep (`sleeping`, S3) never keeps it: the machine powers the
    /// device down, so there is no picture to take over at the wake, and
    /// the woken kernel sets it up as at boot.
    pub fn keep_for_handover(next_knows: bool, sleeping: bool) -> Option<scanout::Kept> {
        use crate::mm::heap::TryVec;
        let mut gpu = GPU.lock();
        let gpu = gpu.as_mut()?;
        let at = gpu.transport().at;
        let why = if sleeping {
            Some(
                "the machine sleeps (S3 powers the device down; the woken kernel sets it up again)",
            )
        } else if !next_knows {
            Some("the next kernel cannot take it over (it does not read SCANOUT)")
        } else if gpu.transport().in_domain() {
            Some("it is in an IOMMU domain of its own, whose tables go at the handover")
        } else if gpu.transport().needs_reset() {
            Some("it needs a reset already")
        } else {
            None
        };
        let screen = gpu.screen();
        let (Some((scanout, size, memory)), None) = (screen, why) else {
            info!(
                "handover: the virtio-gpu at {at} is reset with the other devices: {} (the \
                 screen is dark until the next kernel's desktop draws)",
                why.unwrap_or("no screen resource")
            );
            return None;
        };
        let mut ranges = alloc::vec::Vec::new();
        let mut full = false;
        for i in 0..memory.chunks() {
            let (base, len) = memory.chunk(i);
            let r = scanout::Range { what: scanout::SCREEN, base, len: len.into() };
            full |= ranges.try_push(r).is_err();
        }
        gpu.transport().queue_memory(|base, len| {
            let r = scanout::Range { what: scanout::DEVICE, base, len };
            full |= ranges.try_push(r).is_err();
        });
        if let Some(c) = gpu.cursor_memory() {
            for i in 0..c.chunks() {
                let (base, len) = c.chunk(i);
                let r = scanout::Range { what: scanout::DEVICE, base, len: len.into() };
                full |= ranges.try_push(r).is_err();
            }
        }
        if full {
            warn!("handover: the virtio-gpu at {at} is reset: no memory for its list of memory");
            return None;
        }
        let screen_bytes = u64::from(size.0) * u64::from(size.1) * 4;
        let kept = scanout::Kept {
            at: (at.bus, at.device, at.function),
            scanout,
            size,
            screen_bytes,
            ranges,
        };
        FROZEN.store(true, Ordering::Release);
        gpu.transport().keep_running_across_handover(true);
        info!(
            "handover: leaving the virtio-gpu at {at} running, showing its last picture ({}x{}, \
             scanout {scanout}; {} KiB of memory kept for the next kernel)",
            size.0,
            size.1,
            kept.bytes() / 1024
        );
        Some(kept)
    }

    /// A handover given up after `keep_for_handover`: the device is reset
    /// with the others again at the next one, and drawing goes on.
    pub fn thaw_after_handover() {
        if let Some(gpu) = GPU.lock().as_ref() {
            gpu.transport().keep_running_across_handover(false);
        }
        FROZEN.store(false, Ordering::Release);
    }

    fn frozen() -> bool {
        FROZEN.load(Ordering::Acquire)
    }

    /// Whether virtio-gpu is the screen.
    pub fn present() -> bool {
        GPU.lock().is_some()
    }

    pub fn size() -> Option<(u32, u32)> {
        GPU.lock().as_ref().and_then(Gpu::size)
    }

    pub fn write_row(x: u32, y: u32, rgb: &[u32]) {
        let mut gpu = GPU.lock();
        // Read under the lock `keep_for_handover` sets it under.
        if frozen() {
            return;
        }
        if let Some(gpu) = gpu.as_mut() {
            gpu.write_row(x, y, rgb);
        }
    }

    /// Shows what was written in the area (x, y, w, h).
    pub fn flush(x: u32, y: u32, w: u32, h: u32) {
        let mut gpu = GPU.lock();
        if frozen() {
            return;
        }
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
        if frozen() {
            return None;
        }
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
