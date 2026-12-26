//! amdgpu's own user-space interface, as Linux programs reach it through
//! a render node: the DRM core's ioctls that libdrm and RADV make
//! (version, capabilities, GEM close, PRIME, sync objects) and amdgpu's
//! driver ioctls, their numbers and the layout of their arguments.
//!
//! Sources (both MIT, THIRD_PARTY.md): Linux 6.18's
//! `include/uapi/drm/amdgpu_drm.h` and `include/uapi/drm/drm.h` (the
//! copies Mesa 26 carries in `include/drm-uapi/` are the same layouts),
//! and the `_IOC` encoding of `asm-generic/ioctl.h` as glibc's
//! `<sys/ioctl.h>` documents it (x86-64 and aarch64 share it). Only the
//! numbers, field offsets and sizes are taken; the decoding is gala's.
//!
//! Every argument is decoded from, and encoded into, a byte buffer the
//! front end copied from the caller ([`Ioctl::size`] bytes, zero-extended
//! to the kernel's size: DRM's rule for an argument that grew, so an older
//! program's shorter struct reads as the newer one with zeros at its end,
//! and only the caller's size is copied back). Nothing here touches user
//! memory: arrays an argument points at (CS chunks, sync object handles)
//! are read by the front end through the addresses decoded here.

/// The ioctl number's fields (`_IOC(dir, type, nr, size)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ioctl {
    /// `_IOC_WRITE` (1: the caller passes data in) and `_IOC_READ` (2: the
    /// kernel writes data back).
    pub dir: u32,
    pub kind: u32,
    pub nr: u32,
    pub size: usize,
}

pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;
/// DRM's ioctl type, 'd'.
pub const DRM_IOCTL_BASE: u32 = b'd' as u32;
/// Driver ioctls are numbered from here (`DRM_COMMAND_BASE`) up to
/// `DRM_COMMAND_END` (exclusive).
pub const DRM_COMMAND_BASE: u32 = 0x40;
pub const DRM_COMMAND_END: u32 = 0xa0;

impl Ioctl {
    pub fn decode(cmd: u32) -> Ioctl {
        Ioctl {
            dir: cmd >> 30,
            kind: (cmd >> 8) & 0xff,
            nr: cmd & 0xff,
            size: ((cmd >> 16) & 0x3fff) as usize,
        }
    }

    pub const fn encode(dir: u32, nr: u32, size: usize) -> u32 {
        (dir << 30) | ((size as u32 & 0x3fff) << 16) | (DRM_IOCTL_BASE << 8) | nr
    }

    /// One of amdgpu's (`DRM_COMMAND_BASE + DRM_AMDGPU_*`): its number.
    pub fn driver(&self) -> Option<u32> {
        (DRM_COMMAND_BASE..DRM_COMMAND_END).contains(&self.nr).then(|| self.nr - DRM_COMMAND_BASE)
    }
}

// ---- The DRM core's ioctl numbers (drm.h) ----------------------------------

pub const DRM_VERSION: u32 = 0x00;
pub const DRM_GET_UNIQUE: u32 = 0x01;
pub const DRM_GET_MAGIC: u32 = 0x02;
pub const DRM_SET_VERSION: u32 = 0x07;
pub const DRM_GEM_CLOSE: u32 = 0x09;
pub const DRM_GEM_FLINK: u32 = 0x0a;
pub const DRM_GEM_OPEN: u32 = 0x0b;
pub const DRM_GET_CAP: u32 = 0x0c;
pub const DRM_SET_CLIENT_CAP: u32 = 0x0d;
pub const DRM_AUTH_MAGIC: u32 = 0x11;
pub const DRM_PRIME_HANDLE_TO_FD: u32 = 0x2d;
pub const DRM_PRIME_FD_TO_HANDLE: u32 = 0x2e;
pub const DRM_SYNCOBJ_CREATE: u32 = 0xbf;
pub const DRM_SYNCOBJ_DESTROY: u32 = 0xc0;
pub const DRM_SYNCOBJ_HANDLE_TO_FD: u32 = 0xc1;
pub const DRM_SYNCOBJ_FD_TO_HANDLE: u32 = 0xc2;
pub const DRM_SYNCOBJ_WAIT: u32 = 0xc3;
pub const DRM_SYNCOBJ_RESET: u32 = 0xc4;
pub const DRM_SYNCOBJ_SIGNAL: u32 = 0xc5;
pub const DRM_SYNCOBJ_TIMELINE_WAIT: u32 = 0xca;
pub const DRM_SYNCOBJ_QUERY: u32 = 0xcb;
pub const DRM_SYNCOBJ_TRANSFER: u32 = 0xcc;
pub const DRM_SYNCOBJ_TIMELINE_SIGNAL: u32 = 0xcd;
pub const DRM_SYNCOBJ_EVENTFD: u32 = 0xcf;

/// GET_CAP's capabilities (drm.h).
pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
pub const DRM_CAP_PRIME: u64 = 0x5;
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
pub const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
pub const DRM_CAP_SYNCOBJ: u64 = 0x13;
pub const DRM_CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
/// DRM_CAP_PRIME's bits.
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x1;
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x2;

/// PRIME_HANDLE_TO_FD's flags: O_RDWR and O_CLOEXEC (Linux's values).
pub const DRM_RDWR: u32 = 0o2;
pub const DRM_CLOEXEC: u32 = 0o2000000;

pub const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE: u32 = 1 << 3;
pub const DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED: u32 = 1 << 0;

// ---- amdgpu's ioctl numbers (amdgpu_drm.h, from DRM_COMMAND_BASE) ---------

pub const AMDGPU_GEM_CREATE: u32 = 0x00;
pub const AMDGPU_GEM_MMAP: u32 = 0x01;
pub const AMDGPU_CTX: u32 = 0x02;
pub const AMDGPU_BO_LIST: u32 = 0x03;
pub const AMDGPU_CS: u32 = 0x04;
pub const AMDGPU_INFO: u32 = 0x05;
pub const AMDGPU_GEM_METADATA: u32 = 0x06;
pub const AMDGPU_GEM_WAIT_IDLE: u32 = 0x07;
pub const AMDGPU_GEM_VA: u32 = 0x08;
pub const AMDGPU_WAIT_CS: u32 = 0x09;
pub const AMDGPU_GEM_OP: u32 = 0x10;
pub const AMDGPU_GEM_USERPTR: u32 = 0x11;
pub const AMDGPU_WAIT_FENCES: u32 = 0x12;
pub const AMDGPU_VM: u32 = 0x13;
pub const AMDGPU_FENCE_TO_HANDLE: u32 = 0x14;
pub const AMDGPU_SCHED: u32 = 0x15;
pub const AMDGPU_USERQ: u32 = 0x16;
pub const AMDGPU_USERQ_SIGNAL: u32 = 0x17;
pub const AMDGPU_USERQ_WAIT: u32 = 0x18;
pub const AMDGPU_GEM_LIST_HANDLES: u32 = 0x19;

/// The kernel's size of each argument this module decodes (the one in the
/// ioctl number amdgpu_drm.h and drm.h define), by the ioctl's number:
/// core numbers as they are, amdgpu's as `DRM_COMMAND_BASE + n`.
pub fn kernel_size(nr: u32) -> Option<usize> {
    let core = match nr {
        DRM_VERSION => 64,
        DRM_GET_UNIQUE => 16,
        DRM_GET_MAGIC => 4,
        DRM_SET_VERSION => 16,
        DRM_GEM_CLOSE => 8,
        DRM_GEM_FLINK => 8,
        DRM_GEM_OPEN => 16,
        DRM_GET_CAP | DRM_SET_CLIENT_CAP => 16,
        DRM_AUTH_MAGIC => 4,
        DRM_PRIME_HANDLE_TO_FD | DRM_PRIME_FD_TO_HANDLE => 12,
        DRM_SYNCOBJ_CREATE | DRM_SYNCOBJ_DESTROY => 8,
        DRM_SYNCOBJ_HANDLE_TO_FD | DRM_SYNCOBJ_FD_TO_HANDLE => 24,
        DRM_SYNCOBJ_WAIT => 40,
        DRM_SYNCOBJ_RESET | DRM_SYNCOBJ_SIGNAL => 16,
        DRM_SYNCOBJ_TIMELINE_WAIT => 48,
        DRM_SYNCOBJ_QUERY | DRM_SYNCOBJ_TIMELINE_SIGNAL => 24,
        DRM_SYNCOBJ_TRANSFER => 32,
        DRM_SYNCOBJ_EVENTFD => 24,
        _ => 0,
    };
    if core != 0 {
        return Some(core);
    }
    let n = nr.checked_sub(DRM_COMMAND_BASE)?;
    Some(match n {
        AMDGPU_GEM_CREATE => 32,
        AMDGPU_GEM_MMAP => 8,
        AMDGPU_CTX => 16,
        AMDGPU_BO_LIST => 24,
        AMDGPU_CS => 24,
        AMDGPU_INFO => 32,
        AMDGPU_GEM_METADATA => 288,
        AMDGPU_GEM_WAIT_IDLE => 16,
        AMDGPU_GEM_VA => 64,
        AMDGPU_WAIT_CS => 32,
        AMDGPU_GEM_OP => 16,
        AMDGPU_GEM_USERPTR => 24,
        AMDGPU_WAIT_FENCES => 24,
        AMDGPU_VM => 8,
        AMDGPU_FENCE_TO_HANDLE => 32,
        AMDGPU_SCHED => 16,
        _ => return None,
    })
}

/// The name of ioctl `nr` (core or `DRM_COMMAND_BASE + n`), for logs and
/// ledger rows.
pub fn name(nr: u32) -> &'static str {
    match nr {
        DRM_VERSION => "VERSION",
        DRM_GET_UNIQUE => "GET_UNIQUE",
        DRM_GET_MAGIC => "GET_MAGIC",
        DRM_SET_VERSION => "SET_VERSION",
        DRM_GEM_CLOSE => "GEM_CLOSE",
        DRM_GEM_FLINK => "GEM_FLINK",
        DRM_GEM_OPEN => "GEM_OPEN",
        DRM_GET_CAP => "GET_CAP",
        DRM_SET_CLIENT_CAP => "SET_CLIENT_CAP",
        DRM_AUTH_MAGIC => "AUTH_MAGIC",
        DRM_PRIME_HANDLE_TO_FD => "PRIME_HANDLE_TO_FD",
        DRM_PRIME_FD_TO_HANDLE => "PRIME_FD_TO_HANDLE",
        DRM_SYNCOBJ_CREATE => "SYNCOBJ_CREATE",
        DRM_SYNCOBJ_DESTROY => "SYNCOBJ_DESTROY",
        DRM_SYNCOBJ_HANDLE_TO_FD => "SYNCOBJ_HANDLE_TO_FD",
        DRM_SYNCOBJ_FD_TO_HANDLE => "SYNCOBJ_FD_TO_HANDLE",
        DRM_SYNCOBJ_WAIT => "SYNCOBJ_WAIT",
        DRM_SYNCOBJ_RESET => "SYNCOBJ_RESET",
        DRM_SYNCOBJ_SIGNAL => "SYNCOBJ_SIGNAL",
        DRM_SYNCOBJ_TIMELINE_WAIT => "SYNCOBJ_TIMELINE_WAIT",
        DRM_SYNCOBJ_QUERY => "SYNCOBJ_QUERY",
        DRM_SYNCOBJ_TRANSFER => "SYNCOBJ_TRANSFER",
        DRM_SYNCOBJ_TIMELINE_SIGNAL => "SYNCOBJ_TIMELINE_SIGNAL",
        DRM_SYNCOBJ_EVENTFD => "SYNCOBJ_EVENTFD",
        n if (DRM_COMMAND_BASE..DRM_COMMAND_END).contains(&n) => match n - DRM_COMMAND_BASE {
            AMDGPU_GEM_CREATE => "AMDGPU_GEM_CREATE",
            AMDGPU_GEM_MMAP => "AMDGPU_GEM_MMAP",
            AMDGPU_CTX => "AMDGPU_CTX",
            AMDGPU_BO_LIST => "AMDGPU_BO_LIST",
            AMDGPU_CS => "AMDGPU_CS",
            AMDGPU_INFO => "AMDGPU_INFO",
            AMDGPU_GEM_METADATA => "AMDGPU_GEM_METADATA",
            AMDGPU_GEM_WAIT_IDLE => "AMDGPU_GEM_WAIT_IDLE",
            AMDGPU_GEM_VA => "AMDGPU_GEM_VA",
            AMDGPU_WAIT_CS => "AMDGPU_WAIT_CS",
            AMDGPU_GEM_OP => "AMDGPU_GEM_OP",
            AMDGPU_GEM_USERPTR => "AMDGPU_GEM_USERPTR",
            AMDGPU_WAIT_FENCES => "AMDGPU_WAIT_FENCES",
            AMDGPU_VM => "AMDGPU_VM",
            AMDGPU_FENCE_TO_HANDLE => "AMDGPU_FENCE_TO_HANDLE",
            AMDGPU_SCHED => "AMDGPU_SCHED",
            AMDGPU_USERQ => "AMDGPU_USERQ",
            AMDGPU_USERQ_SIGNAL => "AMDGPU_USERQ_SIGNAL",
            AMDGPU_USERQ_WAIT => "AMDGPU_USERQ_WAIT",
            AMDGPU_GEM_LIST_HANDLES => "AMDGPU_GEM_LIST_HANDLES",
            _ => "AMDGPU_?",
        },
        // gala's mmap(2) for the NT front end (nt::gpu).
        0xf0 => "GALA_GPU_MMAP",
        _ => "?",
    }
}

// ---- amdgpu's constants ------------------------------------------------------

pub const AMDGPU_GEM_DOMAIN_CPU: u64 = 0x1;
pub const AMDGPU_GEM_DOMAIN_GTT: u64 = 0x2;
pub const AMDGPU_GEM_DOMAIN_VRAM: u64 = 0x4;
pub const AMDGPU_GEM_DOMAIN_GDS: u64 = 0x8;
pub const AMDGPU_GEM_DOMAIN_GWS: u64 = 0x10;
pub const AMDGPU_GEM_DOMAIN_OA: u64 = 0x20;
pub const AMDGPU_GEM_DOMAIN_DOORBELL: u64 = 0x40;
pub const AMDGPU_GEM_DOMAIN_MMIO_REMAP: u64 = 0x80;
pub const AMDGPU_GEM_DOMAIN_MASK: u64 = 0xff;

pub const AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED: u64 = 1 << 0;
pub const AMDGPU_GEM_CREATE_NO_CPU_ACCESS: u64 = 1 << 1;
pub const AMDGPU_GEM_CREATE_CPU_GTT_USWC: u64 = 1 << 2;
pub const AMDGPU_GEM_CREATE_VRAM_CLEARED: u64 = 1 << 3;
pub const AMDGPU_GEM_CREATE_VM_ALWAYS_VALID: u64 = 1 << 6;
pub const AMDGPU_GEM_CREATE_EXPLICIT_SYNC: u64 = 1 << 7;
pub const AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE: u64 = 1 << 9;
pub const AMDGPU_GEM_CREATE_ENCRYPTED: u64 = 1 << 10;
pub const AMDGPU_GEM_CREATE_DISCARDABLE: u64 = 1 << 12;
pub const AMDGPU_GEM_CREATE_COHERENT: u64 = 1 << 13;
pub const AMDGPU_GEM_CREATE_UNCACHED: u64 = 1 << 14;
pub const AMDGPU_GEM_CREATE_EXT_COHERENT: u64 = 1 << 15;
pub const AMDGPU_GEM_CREATE_GFX12_DCC: u64 = 1 << 16;
/// The flags a program may ask for (amdgpu_gem.h's
/// AMDGPU_GEM_CREATE_SETTABLE_MASK); any other is EINVAL.
pub const AMDGPU_GEM_CREATE_SETTABLE_MASK: u64 = AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED
    | AMDGPU_GEM_CREATE_NO_CPU_ACCESS
    | AMDGPU_GEM_CREATE_CPU_GTT_USWC
    | AMDGPU_GEM_CREATE_VRAM_CLEARED
    | AMDGPU_GEM_CREATE_VM_ALWAYS_VALID
    | AMDGPU_GEM_CREATE_EXPLICIT_SYNC
    | AMDGPU_GEM_CREATE_VRAM_WIPE_ON_RELEASE
    | AMDGPU_GEM_CREATE_ENCRYPTED
    | AMDGPU_GEM_CREATE_GFX12_DCC
    | AMDGPU_GEM_CREATE_DISCARDABLE
    | AMDGPU_GEM_CREATE_COHERENT
    | AMDGPU_GEM_CREATE_UNCACHED
    | AMDGPU_GEM_CREATE_EXT_COHERENT;

pub const AMDGPU_BO_LIST_OP_CREATE: u32 = 0;
pub const AMDGPU_BO_LIST_OP_DESTROY: u32 = 1;
pub const AMDGPU_BO_LIST_OP_UPDATE: u32 = 2;

pub const AMDGPU_CTX_OP_ALLOC_CTX: u32 = 1;
pub const AMDGPU_CTX_OP_FREE_CTX: u32 = 2;
pub const AMDGPU_CTX_OP_QUERY_STATE: u32 = 3;
pub const AMDGPU_CTX_OP_QUERY_STATE2: u32 = 4;
pub const AMDGPU_CTX_OP_GET_STABLE_PSTATE: u32 = 5;
pub const AMDGPU_CTX_OP_SET_STABLE_PSTATE: u32 = 6;
pub const AMDGPU_CTX_NO_RESET: u32 = 0;
pub const AMDGPU_CTX_GUILTY_RESET: u32 = 1;
pub const AMDGPU_CTX_INNOCENT_RESET: u32 = 2;
pub const AMDGPU_CTX_QUERY2_FLAGS_RESET: u64 = 1 << 0;
pub const AMDGPU_CTX_QUERY2_FLAGS_VRAMLOST: u64 = 1 << 1;
pub const AMDGPU_CTX_QUERY2_FLAGS_GUILTY: u64 = 1 << 2;
pub const AMDGPU_CTX_PRIORITY_UNSET: i32 = -2048;
pub const AMDGPU_CTX_PRIORITY_VERY_LOW: i32 = -1023;
pub const AMDGPU_CTX_PRIORITY_NORMAL: i32 = 0;
pub const AMDGPU_CTX_PRIORITY_HIGH: i32 = 512;
pub const AMDGPU_CTX_PRIORITY_VERY_HIGH: i32 = 1023;
pub const AMDGPU_CTX_STABLE_PSTATE_FLAGS_MASK: u32 = 0xf;

pub const AMDGPU_VA_OP_MAP: u32 = 1;
pub const AMDGPU_VA_OP_UNMAP: u32 = 2;
pub const AMDGPU_VA_OP_CLEAR: u32 = 3;
pub const AMDGPU_VA_OP_REPLACE: u32 = 4;
pub const AMDGPU_VM_DELAY_UPDATE: u32 = 1 << 0;
pub const AMDGPU_VM_PAGE_READABLE: u32 = 1 << 1;
pub const AMDGPU_VM_PAGE_WRITEABLE: u32 = 1 << 2;
pub const AMDGPU_VM_PAGE_EXECUTABLE: u32 = 1 << 3;
pub const AMDGPU_VM_PAGE_PRT: u32 = 1 << 4;
pub const AMDGPU_VM_MTYPE_MASK: u32 = 0xf << 5;
pub const AMDGPU_VM_PAGE_NOALLOC: u32 = 1 << 9;
/// GEM_VA's flags for a mapping of an object (amdgpu_gem_va_ioctl's
/// `valid_flags`) and for a partially resident one (`prt_flags`).
pub const AMDGPU_VA_VALID_FLAGS: u32 = AMDGPU_VM_DELAY_UPDATE
    | AMDGPU_VM_PAGE_READABLE
    | AMDGPU_VM_PAGE_WRITEABLE
    | AMDGPU_VM_PAGE_EXECUTABLE
    | AMDGPU_VM_MTYPE_MASK
    | AMDGPU_VM_PAGE_NOALLOC;
pub const AMDGPU_VA_PRT_FLAGS: u32 = AMDGPU_VM_DELAY_UPDATE | AMDGPU_VM_PAGE_PRT;

pub const AMDGPU_HW_IP_GFX: u32 = 0;
pub const AMDGPU_HW_IP_COMPUTE: u32 = 1;
pub const AMDGPU_HW_IP_DMA: u32 = 2;
pub const AMDGPU_HW_IP_VCN_JPEG: u32 = 8;
pub const AMDGPU_HW_IP_NUM: u32 = 10;

/// The most IBs one submission may carry for one ring of IP type `ip`,
/// what INFO's MAX_IBS answers for each type (amdgpu_ring_max_ibs in
/// Linux 6.18's amdgpu_ring.c, MIT; THIRD_PARTY.md: the ring type is the
/// IP type for these). The same for every device: it is the size amdgpu
/// reserves on a ring for one job's IB packets, not the hardware's.
pub const fn max_ibs(ip: u32) -> u32 {
    match ip {
        // "Need to keep at least 192 on GFX7+ for old radv."
        AMDGPU_HW_IP_GFX => 192,
        AMDGPU_HW_IP_COMPUTE => 125,
        AMDGPU_HW_IP_VCN_JPEG => 16,
        _ => 49,
    }
}

/// The most rings one submission's IBs may name (AMDGPU_CS_GANG_SIZE,
/// amdgpu_cs.h): each ring's IBs are one job of the gang.
pub const AMDGPU_CS_GANG_SIZE: usize = 4;
pub const AMDGPU_HW_IP_INSTANCE_MAX_COUNT: u32 = 1;

pub const AMDGPU_CHUNK_ID_IB: u32 = 0x01;
pub const AMDGPU_CHUNK_ID_FENCE: u32 = 0x02;
pub const AMDGPU_CHUNK_ID_DEPENDENCIES: u32 = 0x03;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_IN: u32 = 0x04;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_OUT: u32 = 0x05;
pub const AMDGPU_CHUNK_ID_BO_HANDLES: u32 = 0x06;
pub const AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES: u32 = 0x07;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT: u32 = 0x08;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL: u32 = 0x09;
pub const AMDGPU_CHUNK_ID_CP_GFX_SHADOW: u32 = 0x0a;
/// IB flags gala refuses: the constant engine (gfx12 has none; amdgpu
/// refuses it without a debug option).
pub const AMDGPU_IB_FLAG_CE: u32 = 1 << 0;

pub const AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ: u32 = 0;
pub const AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ_FD: u32 = 1;
pub const AMDGPU_FENCE_TO_HANDLE_GET_SYNC_FILE_FD: u32 = 2;

pub const AMDGPU_VM_OP_RESERVE_VMID: u32 = 1;
pub const AMDGPU_VM_OP_UNRESERVE_VMID: u32 = 2;

pub const AMDGPU_GEM_OP_GET_GEM_CREATE_INFO: u32 = 0;
pub const AMDGPU_GEM_OP_SET_PLACEMENT: u32 = 1;
pub const AMDGPU_GEM_METADATA_OP_SET_METADATA: u32 = 1;
pub const AMDGPU_GEM_METADATA_OP_GET_METADATA: u32 = 2;

// INFO's queries.
pub const AMDGPU_INFO_ACCEL_WORKING: u32 = 0x00;
pub const AMDGPU_INFO_CRTC_FROM_ID: u32 = 0x01;
pub const AMDGPU_INFO_HW_IP_INFO: u32 = 0x02;
pub const AMDGPU_INFO_HW_IP_COUNT: u32 = 0x03;
pub const AMDGPU_INFO_TIMESTAMP: u32 = 0x05;
pub const AMDGPU_INFO_FW_VERSION: u32 = 0x0e;
pub const AMDGPU_INFO_NUM_BYTES_MOVED: u32 = 0x0f;
pub const AMDGPU_INFO_VRAM_USAGE: u32 = 0x10;
pub const AMDGPU_INFO_GTT_USAGE: u32 = 0x11;
pub const AMDGPU_INFO_GDS_CONFIG: u32 = 0x13;
pub const AMDGPU_INFO_VRAM_GTT: u32 = 0x14;
pub const AMDGPU_INFO_READ_MMR_REG: u32 = 0x15;
pub const AMDGPU_INFO_DEV_INFO: u32 = 0x16;
pub const AMDGPU_INFO_VIS_VRAM_USAGE: u32 = 0x17;
pub const AMDGPU_INFO_NUM_EVICTIONS: u32 = 0x18;
pub const AMDGPU_INFO_MEMORY: u32 = 0x19;
pub const AMDGPU_INFO_VBIOS: u32 = 0x1b;
pub const AMDGPU_INFO_SENSOR: u32 = 0x1d;
pub const AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS: u32 = 0x1e;
pub const AMDGPU_INFO_VRAM_LOST_COUNTER: u32 = 0x1f;
pub const AMDGPU_INFO_RAS_ENABLED_FEATURES: u32 = 0x20;
pub const AMDGPU_INFO_VIDEO_CAPS: u32 = 0x21;
pub const AMDGPU_INFO_MAX_IBS: u32 = 0x22;
pub const AMDGPU_INFO_GPUVM_FAULT: u32 = 0x23;
pub const AMDGPU_INFO_UQ_FW_AREAS: u32 = 0x24;
/// FW_VERSION's firmware types, the highest known.
pub const AMDGPU_INFO_FW_GFX_ME: u32 = 0x04;
pub const AMDGPU_INFO_FW_GFX_PFP: u32 = 0x05;
pub const AMDGPU_INFO_FW_GFX_RLC: u32 = 0x07;
pub const AMDGPU_INFO_FW_GFX_MEC: u32 = 0x08;
pub const AMDGPU_INFO_FW_SMC: u32 = 0x0a;
pub const AMDGPU_INFO_FW_SDMA: u32 = 0x0b;
pub const AMDGPU_INFO_FW_SOS: u32 = 0x0c;
pub const AMDGPU_INFO_FW_TOC: u32 = 0x15;
pub const AMDGPU_INFO_FW_MES_KIQ: u32 = 0x19;
pub const AMDGPU_INFO_FW_MES: u32 = 0x1a;
pub const AMDGPU_INFO_FW_IMU: u32 = 0x1b;
pub const AMDGPU_INFO_FW_VPE: u32 = 0x1c;
/// SENSOR's types (amdgpu_drm.h), the highest known.
pub const AMDGPU_INFO_SENSOR_GFX_SCLK: u32 = 0x1;
pub const AMDGPU_INFO_SENSOR_GFX_MCLK: u32 = 0x2;
pub const AMDGPU_INFO_SENSOR_GPU_TEMP: u32 = 0x3;
pub const AMDGPU_INFO_SENSOR_GPU_LOAD: u32 = 0x4;
pub const AMDGPU_INFO_SENSOR_GPU_AVG_POWER: u32 = 0x5;
pub const AMDGPU_INFO_SENSOR_GPU_INPUT_POWER: u32 = 0xc;
/// The video caps' codec count (8 entries of 24 bytes).
pub const AMDGPU_INFO_VIDEO_CAPS_CODEC_IDX_COUNT: usize = 8;

/// Sizes of INFO's answers.
pub const DEV_INFO_SIZE: usize = dev_info::SIZE;
pub const HW_IP_INFO_SIZE: usize = 32;
pub const MEMORY_INFO_SIZE: usize = 96;
pub const VRAM_GTT_SIZE: usize = 24;
pub const FIRMWARE_INFO_SIZE: usize = 8;
pub const VIDEO_CAPS_SIZE: usize = 192;
pub const GPUVM_FAULT_SIZE: usize = 16;

// ---- reading and writing the buffers -----------------------------------------

pub fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .map_or(0, |s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub fn put_u32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

pub fn put_u64(b: &mut [u8], at: usize, v: u64) {
    if let Some(s) = b.get_mut(at..at + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

// ---- the arguments ---------------------------------------------------------

/// `struct drm_version`'s buffers (64-bit layout): what the caller's
/// buffers can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionIn {
    pub name: (u64, u64),
    pub date: (u64, u64),
    pub desc: (u64, u64),
}

impl VersionIn {
    /// (length at offset, pointer at offset + 8) for name, date, desc.
    pub const NAME_LEN: usize = 16;
    pub const DATE_LEN: usize = 32;
    pub const DESC_LEN: usize = 48;

    pub fn decode(b: &[u8]) -> VersionIn {
        let pair = |at: usize| (u64_at(b, at), u64_at(b, at + 8));
        VersionIn {
            name: pair(Self::NAME_LEN),
            date: pair(Self::DATE_LEN),
            desc: pair(Self::DESC_LEN),
        }
    }

    /// Writes the version and each text's whole length (as the kernel
    /// does: a caller passes lengths 0 first to learn them).
    pub fn encode(b: &mut [u8], version: (u32, u32, u32), name: usize, date: usize, desc: usize) {
        put_u32(b, 0, version.0);
        put_u32(b, 4, version.1);
        put_u32(b, 8, version.2);
        put_u64(b, Self::NAME_LEN, name as u64);
        put_u64(b, Self::DATE_LEN, date as u64);
        put_u64(b, Self::DESC_LEN, desc as u64);
    }
}

/// `union drm_amdgpu_gem_create`'s input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemCreate {
    pub size: u64,
    pub alignment: u64,
    pub domains: u64,
    pub flags: u64,
}

impl GemCreate {
    pub fn decode(b: &[u8]) -> GemCreate {
        GemCreate {
            size: u64_at(b, 0),
            alignment: u64_at(b, 8),
            domains: u64_at(b, 16),
            flags: u64_at(b, 24),
        }
    }
}

/// `struct drm_amdgpu_gem_va`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemVa {
    pub handle: u32,
    pub operation: u32,
    pub flags: u32,
    pub va: u64,
    pub offset: u64,
    pub size: u64,
    pub timeline_point: u64,
    pub timeline_syncobj: u32,
    pub num_syncobjs: u32,
    pub syncobjs: u64,
}

impl GemVa {
    pub fn decode(b: &[u8]) -> GemVa {
        GemVa {
            handle: u32_at(b, 0),
            operation: u32_at(b, 8),
            flags: u32_at(b, 12),
            va: u64_at(b, 16),
            offset: u64_at(b, 24),
            size: u64_at(b, 32),
            timeline_point: u64_at(b, 40),
            timeline_syncobj: u32_at(b, 48),
            num_syncobjs: u32_at(b, 52),
            syncobjs: u64_at(b, 56),
        }
    }
}

/// `struct drm_amdgpu_info`: where the answer goes, its size, the query
/// and the query's four words of parameters (offset 16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub out: u64,
    pub out_size: u32,
    pub query: u32,
    pub args: [u32; 4],
}

impl Info {
    pub fn decode(b: &[u8]) -> Info {
        Info {
            out: u64_at(b, 0),
            out_size: u32_at(b, 8),
            query: u32_at(b, 12),
            args: [u32_at(b, 16), u32_at(b, 20), u32_at(b, 24), u32_at(b, 28)],
        }
    }
}

/// `struct drm_amdgpu_ctx_in`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtxIn {
    pub op: u32,
    pub flags: u32,
    pub ctx: u32,
    pub priority: i32,
}

impl CtxIn {
    pub fn decode(b: &[u8]) -> CtxIn {
        CtxIn {
            op: u32_at(b, 0),
            flags: u32_at(b, 4),
            ctx: u32_at(b, 8),
            priority: u32_at(b, 12) as i32,
        }
    }
}

/// `struct drm_amdgpu_cs_in`: the context, a BO list, the chunks (an
/// array of `num_chunks` user pointers, each to a `drm_amdgpu_cs_chunk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CsIn {
    pub ctx: u32,
    pub bo_list: u32,
    pub num_chunks: u32,
    pub flags: u32,
    pub chunks: u64,
}

impl CsIn {
    pub fn decode(b: &[u8]) -> CsIn {
        CsIn {
            ctx: u32_at(b, 0),
            bo_list: u32_at(b, 4),
            num_chunks: u32_at(b, 8),
            flags: u32_at(b, 12),
            chunks: u64_at(b, 16),
        }
    }
}

/// `struct drm_amdgpu_cs_chunk` (16 bytes): its id, its data's length in
/// dwords and where the data is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub id: u32,
    pub length_dw: u32,
    pub data: u64,
}

impl Chunk {
    pub const SIZE: usize = 16;

    pub fn decode(b: &[u8]) -> Chunk {
        Chunk { id: u32_at(b, 0), length_dw: u32_at(b, 4), data: u64_at(b, 8) }
    }
}

/// `struct drm_amdgpu_cs_chunk_ib` (32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkIb {
    pub flags: u32,
    pub va: u64,
    pub bytes: u32,
    pub ip_type: u32,
    pub ip_instance: u32,
    pub ring: u32,
}

impl ChunkIb {
    pub const SIZE: usize = 32;

    pub fn decode(b: &[u8]) -> ChunkIb {
        ChunkIb {
            flags: u32_at(b, 4),
            va: u64_at(b, 8),
            bytes: u32_at(b, 16),
            ip_type: u32_at(b, 20),
            ip_instance: u32_at(b, 24),
            ring: u32_at(b, 28),
        }
    }
}

/// `struct drm_amdgpu_cs_chunk_dep` (24 bytes) and `struct
/// drm_amdgpu_fence` (the same fields in another order: ctx first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceRef {
    pub ctx: u32,
    pub ip_type: u32,
    pub ip_instance: u32,
    pub ring: u32,
    pub seq: u64,
}

impl FenceRef {
    pub const SIZE: usize = 24;

    /// A dependency chunk's entry (ip_type, ip_instance, ring, ctx_id,
    /// handle).
    pub fn decode_dep(b: &[u8]) -> FenceRef {
        FenceRef {
            ip_type: u32_at(b, 0),
            ip_instance: u32_at(b, 4),
            ring: u32_at(b, 8),
            ctx: u32_at(b, 12),
            seq: u64_at(b, 16),
        }
    }

    /// A `struct drm_amdgpu_fence` (ctx_id, ip_type, ip_instance, ring,
    /// seq_no).
    pub fn decode_fence(b: &[u8]) -> FenceRef {
        FenceRef {
            ctx: u32_at(b, 0),
            ip_type: u32_at(b, 4),
            ip_instance: u32_at(b, 8),
            ring: u32_at(b, 12),
            seq: u64_at(b, 16),
        }
    }
}

/// `union drm_amdgpu_wait_cs`'s input: the submission's sequence number,
/// an absolute CLOCK_MONOTONIC timeout and where it ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitCs {
    pub timeout: u64,
    pub fence: FenceRef,
}

impl WaitCs {
    pub fn decode(b: &[u8]) -> WaitCs {
        WaitCs {
            timeout: u64_at(b, 8),
            fence: FenceRef {
                seq: u64_at(b, 0),
                ip_type: u32_at(b, 16),
                ip_instance: u32_at(b, 20),
                ring: u32_at(b, 24),
                ctx: u32_at(b, 28),
            },
        }
    }
}

/// `struct drm_amdgpu_bo_list_in`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoListIn {
    pub op: u32,
    pub list: u32,
    pub count: u32,
    pub entry_size: u32,
    pub entries: u64,
}

impl BoListIn {
    pub const SIZE: usize = 24;

    pub fn decode(b: &[u8]) -> BoListIn {
        BoListIn {
            op: u32_at(b, 0),
            list: u32_at(b, 4),
            count: u32_at(b, 8),
            entry_size: u32_at(b, 12),
            entries: u64_at(b, 16),
        }
    }
}

/// `struct drm_syncobj_wait` and `struct drm_syncobj_timeline_wait` as
/// one: handles, points (0 for the binary wait), the absolute timeout,
/// the count and the flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncobjWait {
    pub handles: u64,
    pub points: u64,
    pub timeout: i64,
    pub count: u32,
    pub flags: u32,
}

impl SyncobjWait {
    /// Where `first_signaled` is in each layout.
    pub const FIRST_BINARY: usize = 24;
    pub const FIRST_TIMELINE: usize = 32;

    pub fn decode(b: &[u8], timeline: bool) -> SyncobjWait {
        if timeline {
            SyncobjWait {
                handles: u64_at(b, 0),
                points: u64_at(b, 8),
                timeout: u64_at(b, 16) as i64,
                count: u32_at(b, 24),
                flags: u32_at(b, 28),
            }
        } else {
            SyncobjWait {
                handles: u64_at(b, 0),
                points: 0,
                timeout: u64_at(b, 8) as i64,
                count: u32_at(b, 16),
                flags: u32_at(b, 20),
            }
        }
    }
}

/// `struct drm_syncobj_array` and `struct drm_syncobj_timeline_array`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncobjArray {
    pub handles: u64,
    pub points: u64,
    pub count: u32,
    pub flags: u32,
}

impl SyncobjArray {
    pub fn decode(b: &[u8], timeline: bool) -> SyncobjArray {
        if timeline {
            SyncobjArray {
                handles: u64_at(b, 0),
                points: u64_at(b, 8),
                count: u32_at(b, 16),
                flags: u32_at(b, 20),
            }
        } else {
            SyncobjArray {
                handles: u64_at(b, 0),
                points: 0,
                count: u32_at(b, 8),
                flags: u32_at(b, 12),
            }
        }
    }
}

/// `struct drm_syncobj_transfer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncobjTransfer {
    pub src: u32,
    pub dst: u32,
    pub src_point: u64,
    pub dst_point: u64,
    pub flags: u32,
}

impl SyncobjTransfer {
    pub fn decode(b: &[u8]) -> SyncobjTransfer {
        SyncobjTransfer {
            src: u32_at(b, 0),
            dst: u32_at(b, 4),
            src_point: u64_at(b, 8),
            dst_point: u64_at(b, 16),
            flags: u32_at(b, 24),
        }
    }
}

/// `struct drm_amdgpu_info_hw_ip` (32 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwIp {
    pub major: u32,
    pub minor: u32,
    pub capabilities: u64,
    pub ib_start_alignment: u32,
    pub ib_size_alignment: u32,
    pub available_rings: u32,
    pub ip_discovery_version: u32,
}

impl HwIp {
    pub fn encode(&self, b: &mut [u8]) {
        put_u32(b, 0, self.major);
        put_u32(b, 4, self.minor);
        put_u64(b, 8, self.capabilities);
        put_u32(b, 16, self.ib_start_alignment);
        put_u32(b, 20, self.ib_size_alignment);
        put_u32(b, 24, self.available_rings);
        put_u32(b, 28, self.ip_discovery_version);
    }
}

/// `struct drm_amdgpu_heap_info`, three of which make `struct
/// drm_amdgpu_memory_info` (VRAM, its CPU-visible part, GTT).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heap {
    pub total: u64,
    pub usable: u64,
    pub usage: u64,
    pub max_allocation: u64,
}

pub fn encode_memory(b: &mut [u8], heaps: [Heap; 3]) {
    for (i, h) in heaps.iter().enumerate() {
        let at = i * 32;
        put_u64(b, at, h.total);
        put_u64(b, at + 8, h.usable);
        put_u64(b, at + 16, h.usage);
        put_u64(b, at + 24, h.max_allocation);
    }
}

/// `struct drm_amdgpu_info_device`'s fields at their offsets (392 bytes:
/// the layout of Linux 6.18's amdgpu_drm.h, through `userq_ip_mask` and
/// its pad). A table of (offset, width) with the value, so the device's
/// description is data (`sim::DEV_INFO`) and the encoder one loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    U32(usize, u32),
    U64(usize, u64),
}

pub fn encode_fields(b: &mut [u8], fields: &[Field]) {
    for f in fields {
        match *f {
            Field::U32(at, v) => put_u32(b, at, v),
            Field::U64(at, v) => put_u64(b, at, v),
        }
    }
}

/// Offsets of `struct drm_amdgpu_info_device`'s fields.
pub mod dev_info {
    pub const DEVICE_ID: usize = 0;
    pub const CHIP_REV: usize = 4;
    pub const EXTERNAL_REV: usize = 8;
    pub const PCI_REV: usize = 12;
    pub const FAMILY: usize = 16;
    pub const NUM_SHADER_ENGINES: usize = 20;
    pub const NUM_SHADER_ARRAYS_PER_ENGINE: usize = 24;
    pub const GPU_COUNTER_FREQ: usize = 28;
    pub const MAX_ENGINE_CLOCK: usize = 32;
    pub const MAX_MEMORY_CLOCK: usize = 40;
    pub const CU_ACTIVE_NUMBER: usize = 48;
    pub const CU_AO_MASK: usize = 52;
    /// `cu_bitmap[4][4]`: 64 bytes.
    pub const CU_BITMAP: usize = 56;
    pub const ENABLED_RB_PIPES_MASK: usize = 120;
    pub const NUM_RB_PIPES: usize = 124;
    pub const NUM_HW_GFX_CONTEXTS: usize = 128;
    pub const PCIE_GEN: usize = 132;
    pub const IDS_FLAGS: usize = 136;
    pub const VIRTUAL_ADDRESS_OFFSET: usize = 144;
    pub const VIRTUAL_ADDRESS_MAX: usize = 152;
    pub const VIRTUAL_ADDRESS_ALIGNMENT: usize = 160;
    pub const PTE_FRAGMENT_SIZE: usize = 164;
    pub const GART_PAGE_SIZE: usize = 168;
    pub const CE_RAM_SIZE: usize = 172;
    pub const VRAM_TYPE: usize = 176;
    pub const VRAM_BIT_WIDTH: usize = 180;
    pub const VCE_HARVEST_CONFIG: usize = 184;
    pub const GC_DOUBLE_OFFCHIP_LDS_BUF: usize = 188;
    pub const PRIM_BUF_GPU_ADDR: usize = 192;
    pub const POS_BUF_GPU_ADDR: usize = 200;
    pub const CNTL_SB_BUF_GPU_ADDR: usize = 208;
    pub const PARAM_BUF_GPU_ADDR: usize = 216;
    pub const PRIM_BUF_SIZE: usize = 224;
    pub const POS_BUF_SIZE: usize = 228;
    pub const CNTL_SB_BUF_SIZE: usize = 232;
    pub const PARAM_BUF_SIZE: usize = 236;
    pub const WAVE_FRONT_SIZE: usize = 240;
    pub const NUM_SHADER_VISIBLE_VGPRS: usize = 244;
    pub const NUM_CU_PER_SH: usize = 248;
    pub const NUM_TCC_BLOCKS: usize = 252;
    pub const GS_VGT_TABLE_DEPTH: usize = 256;
    pub const GS_PRIM_BUFFER_DEPTH: usize = 260;
    pub const MAX_GS_WAVES_PER_VGT: usize = 264;
    pub const PCIE_NUM_LANES: usize = 268;
    /// `cu_ao_bitmap[4][4]`: 64 bytes.
    pub const CU_AO_BITMAP: usize = 272;
    pub const HIGH_VA_OFFSET: usize = 336;
    pub const HIGH_VA_MAX: usize = 344;
    pub const PA_SC_TILE_STEERING_OVERRIDE: usize = 352;
    pub const TCC_DISABLED_MASK: usize = 360;
    pub const MIN_ENGINE_CLOCK: usize = 368;
    pub const MIN_MEMORY_CLOCK: usize = 376;
    pub const TCP_CACHE_SIZE: usize = 384;
    pub const NUM_SQC_PER_WGP: usize = 388;
    pub const SQC_DATA_CACHE_SIZE: usize = 392;
    pub const SQC_INST_CACHE_SIZE: usize = 396;
    pub const GL1C_CACHE_SIZE: usize = 400;
    pub const GL2C_CACHE_SIZE: usize = 404;
    pub const MALL_SIZE: usize = 408;
    pub const ENABLED_RB_PIPES_MASK_HI: usize = 416;
    pub const SHADOW_SIZE: usize = 420;
    pub const SHADOW_ALIGNMENT: usize = 424;
    pub const CSA_SIZE: usize = 428;
    pub const CSA_ALIGNMENT: usize = 432;
    pub const USERQ_IP_MASK: usize = 436;
    /// The whole struct, its last pad included (`sizeof` is 448).
    pub const SIZE: usize = 448;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers libdrm and RADV pass, as amdgpu_drm.h's and drm.h's
    /// `DRM_IOW*` macros make them on x86-64 (checked against the values
    /// `printf("%#lx", DRM_IOCTL_...)` gives with Linux 6.18's headers).
    #[test]
    fn ioctl_numbers_decode_as_the_headers_make_them() {
        // DRM_IOCTL_VERSION: _IOWR('d', 0x00, struct drm_version) = 0xc0406400.
        let v = Ioctl::decode(0xc040_6400);
        assert_eq!(v, Ioctl { dir: 3, kind: DRM_IOCTL_BASE, nr: DRM_VERSION, size: 64 });
        // DRM_IOCTL_GEM_CLOSE: _IOW('d', 0x09, struct drm_gem_close) = 0x40086409.
        assert_eq!(Ioctl::decode(0x4008_6409).size, 8);
        assert_eq!(Ioctl::decode(0x4008_6409).dir, IOC_WRITE);
        // DRM_IOCTL_AMDGPU_INFO: _IOW('d', 0x45, struct drm_amdgpu_info) = 0x40206445.
        let info = Ioctl::decode(0x4020_6445);
        assert_eq!(info.driver(), Some(AMDGPU_INFO));
        assert_eq!(Some(info.size), kernel_size(info.nr));
        // DRM_IOCTL_AMDGPU_CS: _IOWR('d', 0x44, union drm_amdgpu_cs) = 0xc0186444.
        let cs = Ioctl::decode(0xc018_6444);
        assert_eq!((cs.driver(), cs.size), (Some(AMDGPU_CS), 24));
        // DRM_IOCTL_AMDGPU_GEM_VA: _IOW('d', 0x48, struct drm_amdgpu_gem_va) = 0x40406448.
        assert_eq!(Ioctl::decode(0x4040_6448).size, 64);
        // DRM_IOCTL_AMDGPU_GEM_METADATA: _IOWR('d', 0x46, ...) = 0xc1206446.
        assert_eq!(Ioctl::decode(0xc120_6446).size, 288);
        // DRM_IOCTL_SYNCOBJ_WAIT = 0xc02864c3, TIMELINE_WAIT = 0xc03064ca.
        assert_eq!(Ioctl::decode(0xc028_64c3).size, kernel_size(DRM_SYNCOBJ_WAIT).unwrap());
        assert_eq!(
            Ioctl::decode(0xc030_64ca).size,
            kernel_size(DRM_SYNCOBJ_TIMELINE_WAIT).unwrap()
        );
        assert_eq!(Ioctl::encode(3, DRM_VERSION, 64), 0xc040_6400);
        assert_eq!(name(DRM_COMMAND_BASE + AMDGPU_GEM_VA), "AMDGPU_GEM_VA");
    }

    #[test]
    fn arguments_decode_at_their_offsets() {
        let mut b = [0u8; 64];
        put_u32(&mut b, 0, 7);
        put_u32(&mut b, 8, AMDGPU_VA_OP_MAP);
        put_u32(&mut b, 12, AMDGPU_VM_PAGE_READABLE);
        put_u64(&mut b, 16, 0x1_0000_0000);
        put_u64(&mut b, 24, 0x1000);
        put_u64(&mut b, 32, 0x2000);
        let va = GemVa::decode(&b);
        assert_eq!(
            (va.handle, va.operation, va.flags, va.va, va.offset, va.size),
            (7, AMDGPU_VA_OP_MAP, AMDGPU_VM_PAGE_READABLE, 0x1_0000_0000, 0x1000, 0x2000)
        );
        let mut ib = [0u8; 32];
        put_u32(&mut ib, 4, 0);
        put_u64(&mut ib, 8, 0x40_0000);
        put_u32(&mut ib, 16, 256);
        put_u32(&mut ib, 20, AMDGPU_HW_IP_COMPUTE);
        put_u32(&mut ib, 28, 3);
        let ib = ChunkIb::decode(&ib);
        assert_eq!(
            (ib.va, ib.bytes, ib.ip_type, ib.ring),
            (0x40_0000, 256, AMDGPU_HW_IP_COMPUTE, 3)
        );
        let mut w = [0u8; 48];
        put_u64(&mut w, 0, 0x1000);
        put_u64(&mut w, 8, 0x2000);
        put_u64(&mut w, 16, u64::MAX >> 1);
        put_u32(&mut w, 24, 2);
        put_u32(&mut w, 28, DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL);
        let t = SyncobjWait::decode(&w, true);
        assert_eq!((t.handles, t.points, t.count, t.flags), (0x1000, 0x2000, 2, 1));
        let bin = SyncobjWait::decode(&w, false);
        assert_eq!(
            (bin.handles, bin.points, bin.timeout, bin.count),
            (0x1000, 0, 0x2000, u32::MAX)
        );
        // A short buffer reads as zeros past its end.
        assert_eq!(u64_at(&[1, 2, 3], 0), 0);
    }

    #[test]
    fn dev_info_offsets_follow_the_struct() {
        // The last u64 (mall_size) is 8-aligned and the struct ends 8-aligned.
        assert_eq!(dev_info::MALL_SIZE % 8, 0);
        // userq_ip_mask and its pad, then the struct's 8-byte alignment.
        assert_eq!((dev_info::USERQ_IP_MASK + 8).next_multiple_of(8), dev_info::SIZE);
        assert_eq!(dev_info::TCC_DISABLED_MASK, 360);
        assert_eq!(dev_info::CU_BITMAP + 64, dev_info::ENABLED_RB_PIPES_MASK);
        assert_eq!(dev_info::CU_AO_BITMAP + 64, dev_info::HIGH_VA_OFFSET);
    }
}
