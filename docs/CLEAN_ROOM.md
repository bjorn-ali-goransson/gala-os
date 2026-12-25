# Clean-room process

These rules are mandatory for all contributions, human or AI.

## Never
- Use disassembly or decompiled output of any Microsoft binary.
- Look at leaked Windows source code.
- Paste code from a source whose provenance is unknown.

## Allowed sources
- Microsoft's public documentation (learn.microsoft.com, SDK/WDK docs).
- The *Windows Internals* books.
- mingw-w64 headers (struct layouts, constants; used via `bindgen`).
- Wine and ReactOS source. These are LGPL/GPL: record anything borrowed or
  adapted in `THIRD_PARTY.md` in the same commit.
- Black-box behavior observed on real Windows (running test programs and
  recording their results, error codes and side effects).

## Linux (for the Linux personality)
Allowed: the Linux man-pages project, POSIX, the System V AMD64 ABI and
the ELF specifications, black-box behaviour observed on real Linux
(test programs run there and their results recorded, `strace` traces of
target programs), and gVisor (Apache-2.0) as reference and borrowable
code, recorded in `THIRD_PARTY.md` like any borrowed code. **Not** the
Linux kernel source (GPL-2.0): copying from it would constrain how gala
can be licensed, so it is not used as a source (the MIT-licensed
amdgpu files below are the one exception).

## WSL (for the WSL facade, ROADMAP CT)
Allowed: Microsoft's published WSL source (github.com/microsoft/WSL,
MIT) as reference and borrowable code, recorded in `THIRD_PARTY.md` like
any borrowed code; WSL's documentation on learn.microsoft.com; black-box
behaviour of WSL on real Windows (`wsl.exe` transcripts, what Podman
for Windows and Docker Desktop do through it). Parts of WSL that are not published
stay black-box: the "Never" rules above apply to them.

## AMD GPUs (for gala's AMD compute driver, ROADMAP AMD)
Allowed: the files of Linux's amdgpu driver (`drivers/gpu/drm/amd/`,
its register headers and `include/uapi/drm/amdgpu_drm.h`) that carry
AMD's MIT (X11) permission notice, as reference and as code ported into
gala, each recorded in `THIRD_PARTY.md`; this is the one exception to
"not the Linux kernel source" above, and it covers those files only: a
file of the Linux tree licensed GPL-2.0 only (the DRM core's, for one)
is not read. The DRM UAPI headers that carry an MIT notice
(`include/uapi/drm/drm.h`, `drm_mode.h`: the ioctl numbers and structs
every DRM driver's user space sees), libdrm (MIT), Mesa (MIT: RADV,
ACO, `src/amd`, the drm-shim), AMD's public
documentation (the RDNA instruction set guides, GPUOpen) and black-box
behaviour of Linux with stock amdgpu and RADV on the same card. The
firmware (linux-firmware's `amdgpu/`, `LICENSE.amdgpu`) is shipped
unmodified and is never reverse engineered, decompiled or disassembled,
which its licence forbids as well.

## How work flows
1. **Spec**: describe the behavior (a doc, or better a test). Wine's
   conformance tests, which are validated on real Windows, are the primary
   spec.
2. **Test**: tests run on real Windows *and* on this kernel; results are
   compared (differential testing).
3. **Implementation**: written only from the spec and tests, never from
   Windows internals.

## ABI boundary only
Compatibility lives at the user-mode ABI: syscall numbers, struct layouts
(TEB, PEB, KUSER_SHARED_DATA, ...), handle and object semantics as
applications observe them. Internal kernel design is our own; do not mirror
NT's internal structures or algorithms.
