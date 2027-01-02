//! NTSTATUS values (from the public ntstatus.h definitions in mingw-w64).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtStatus(pub u32);

impl NtStatus {
    pub const SUCCESS: NtStatus = NtStatus(0x0000_0000);
    pub const IO_DEVICE_ERROR: NtStatus = NtStatus(0xc000_0185);
    pub const DISK_CORRUPT_ERROR: NtStatus = NtStatus(0xc000_0032);
    pub const DISK_FULL: NtStatus = NtStatus(0xc000_007f);
    pub const MEDIA_WRITE_PROTECTED: NtStatus = NtStatus(0xc000_00a2);
    pub const TIMEOUT: NtStatus = NtStatus(0x0000_0102);
    pub const ACCESS_DENIED: NtStatus = NtStatus(0xc000_0022);
    pub const INVALID_PARAMETER_1: NtStatus = NtStatus(0xc000_00ef);
    pub const OBJECT_NAME_EXISTS: NtStatus = NtStatus(0x4000_0000);
    pub const OBJECT_NAME_INVALID: NtStatus = NtStatus(0xc000_0033);
    pub const OBJECT_NAME_NOT_FOUND: NtStatus = NtStatus(0xc000_0034);
    pub const OBJECT_NAME_COLLISION: NtStatus = NtStatus(0xc000_0035);
    pub const OBJECT_PATH_INVALID: NtStatus = NtStatus(0xc000_0039);
    pub const OBJECT_PATH_NOT_FOUND: NtStatus = NtStatus(0xc000_003a);
    pub const OBJECT_PATH_SYNTAX_BAD: NtStatus = NtStatus(0xc000_003b);
    pub const PENDING: NtStatus = NtStatus(0x0000_0103);
    pub const THREAD_IS_TERMINATING: NtStatus = NtStatus(0xc000_004b);
    pub const FILE_LOCK_CONFLICT: NtStatus = NtStatus(0xc000_0054);
    pub const LOCK_NOT_GRANTED: NtStatus = NtStatus(0xc000_0055);
    /// The clipboard is not open by the calling thread (gala's clipboard
    /// services; user32 makes it ERROR_CLIPBOARD_NOT_OPEN).
    pub const INVALID_LOCK_SEQUENCE: NtStatus = NtStatus(0xc000_001e);
    pub const RANGE_NOT_LOCKED: NtStatus = NtStatus(0xc000_007e);
    pub const NOT_MAPPED_VIEW: NtStatus = NtStatus(0xc000_0019);
    pub const UNABLE_TO_DELETE_SECTION: NtStatus = NtStatus(0xc000_001b);
    pub const INVALID_VIEW_SIZE: NtStatus = NtStatus(0xc000_001f);
    pub const SECTION_PROTECTION: NtStatus = NtStatus(0xc000_004e);
    /// MEM_COMMIT in a view committed whole (an image's, a SEC_COMMIT
    /// section's): `vm::allocate`.
    pub const ALREADY_COMMITTED: NtStatus = NtStatus(0xc000_0021);
    pub const SECTION_TOO_BIG: NtStatus = NtStatus(0xc000_0040);
    pub const MAPPED_ALIGNMENT: NtStatus = NtStatus(0xc000_0220);
    pub const END_OF_FILE: NtStatus = NtStatus(0xc000_0011);
    pub const INVALID_DEVICE_REQUEST: NtStatus = NtStatus(0xc000_0010);
    pub const SHARING_VIOLATION: NtStatus = NtStatus(0xc000_0043);
    pub const DELETE_PENDING: NtStatus = NtStatus(0xc000_0056);
    pub const CANNOT_DELETE: NtStatus = NtStatus(0xc000_0121);
    pub const FILE_IS_A_DIRECTORY: NtStatus = NtStatus(0xc000_00ba);
    pub const DIRECTORY_NOT_EMPTY: NtStatus = NtStatus(0xc000_0101);
    pub const NOT_A_DIRECTORY: NtStatus = NtStatus(0xc000_0103);
    pub const NOT_IMPLEMENTED: NtStatus = NtStatus(0xc000_0002);
    /// NtSetTimer's ResumeTimer on a machine that cannot wake for a timer
    /// (informational: the timer is set).
    pub const TIMER_RESUME_IGNORED: NtStatus = NtStatus(0x4000_0025);
    pub const ACCESS_VIOLATION: NtStatus = NtStatus(0xc000_0005);
    /// A mapped file's page could not be brought in (a Linux file
    /// mapping's page past the file's end: SIGBUS).
    pub const IN_PAGE_ERROR: NtStatus = NtStatus(0xc000_0006);
    pub const INVALID_CID: NtStatus = NtStatus(0xc000_000b);
    pub const INVALID_PARAMETER_MIX: NtStatus = NtStatus(0xc000_0030);
    pub const INVALID_HANDLE: NtStatus = NtStatus(0xc000_0008);
    pub const NOT_SAME_OBJECT: NtStatus = NtStatus(0xc000_01ac);
    /// A move or link to another volume (MoveFile across drives).
    pub const NOT_SAME_DEVICE: NtStatus = NtStatus(0xc000_00d4);
    pub const INVALID_PARAMETER: NtStatus = NtStatus(0xc000_000d);
    pub const NO_MEMORY: NtStatus = NtStatus(0xc000_0017);
    /// The commit limit (system, job or process) would be exceeded.
    pub const COMMITMENT_LIMIT: NtStatus = NtStatus(0xc000_012d);
    pub const ILLEGAL_INSTRUCTION: NtStatus = NtStatus(0xc000_001d);
    pub const INVALID_SYSTEM_SERVICE: NtStatus = NtStatus(0xc000_001c);
    pub const OBJECT_TYPE_MISMATCH: NtStatus = NtStatus(0xc000_0024);
    pub const INTEGER_DIVIDE_BY_ZERO: NtStatus = NtStatus(0xc000_0094);
    /// An x87 exception's (#MF), by the unmasked exception pending.
    pub const FLOAT_DENORMAL_OPERAND: NtStatus = NtStatus(0xc000_008d);
    pub const FLOAT_DIVIDE_BY_ZERO: NtStatus = NtStatus(0xc000_008e);
    pub const FLOAT_INEXACT_RESULT: NtStatus = NtStatus(0xc000_008f);
    pub const FLOAT_INVALID_OPERATION: NtStatus = NtStatus(0xc000_0090);
    pub const FLOAT_OVERFLOW: NtStatus = NtStatus(0xc000_0091);
    pub const FLOAT_STACK_CHECK: NtStatus = NtStatus(0xc000_0092);
    pub const FLOAT_UNDERFLOW: NtStatus = NtStatus(0xc000_0093);
    /// An SSE exception's (#XM) in 32-bit code: one found before the
    /// result (MULTIPLE_TRAPS) or in it (MULTIPLE_FAULTS).
    pub const FLOAT_MULTIPLE_FAULTS: NtStatus = NtStatus(0xc000_02b4);
    pub const FLOAT_MULTIPLE_TRAPS: NtStatus = NtStatus(0xc000_02b5);
    pub const PRIVILEGED_INSTRUCTION: NtStatus = NtStatus(0xc000_0096);
    pub const BREAKPOINT: NtStatus = NtStatus(0x8000_0003);
    pub const SINGLE_STEP: NtStatus = NtStatus(0x8000_0004);
    pub const ASSERTION_FAILURE: NtStatus = NtStatus(0xc000_0420);
    /// A fast fail's (`__fastfail`) status.
    pub const STACK_BUFFER_OVERRUN: NtStatus = NtStatus(0xc000_0409);
    pub const USER_APC: NtStatus = NtStatus(0x0000_00c0);
    pub const MORE_ENTRIES: NtStatus = NtStatus(0x0000_0105);
    pub const NO_MORE_ENTRIES: NtStatus = NtStatus(0x8000_001a);
    pub const PARTIAL_COPY: NtStatus = NtStatus(0x8000_000d);
    pub const BUFFER_TOO_SMALL: NtStatus = NtStatus(0xc000_0023);
    pub const ABANDONED_WAIT_0: NtStatus = NtStatus(0x0000_0080);
    pub const MUTANT_NOT_OWNED: NtStatus = NtStatus(0xc000_0046);
    pub const SUSPEND_COUNT_EXCEEDED: NtStatus = NtStatus(0xc000_004a);
    pub const SEMAPHORE_LIMIT_EXCEEDED: NtStatus = NtStatus(0xc000_0047);
    pub const UNSUCCESSFUL: NtStatus = NtStatus(0xc000_0001);
    pub const GUARD_PAGE_VIOLATION: NtStatus = NtStatus(0x8000_0001);
    pub const BUFFER_OVERFLOW: NtStatus = NtStatus(0x8000_0005);
    pub const NO_MORE_FILES: NtStatus = NtStatus(0x8000_0006);
    pub const DEVICE_BUSY: NtStatus = NtStatus(0x8000_0011);
    pub const HANDLE_NOT_CLOSABLE: NtStatus = NtStatus(0xc000_0235);
    pub const NO_SUCH_DEVICE: NtStatus = NtStatus(0xc000_000e);
    pub const NO_SUCH_FILE: NtStatus = NtStatus(0xc000_000f);
    pub const FILE_DELETED: NtStatus = NtStatus(0xc000_0123);
    pub const INVALID_ADDRESS: NtStatus = NtStatus(0xc000_0141);
    pub const USER_MAPPED_FILE: NtStatus = NtStatus(0xc000_0243);
    /// A reparse point no file system filter handles (a Linux symbolic
    /// link opened without FILE_OPEN_REPARSE_POINT, as Windows answers a
    /// WSL symlink).
    pub const IO_REPARSE_TAG_NOT_HANDLED: NtStatus = NtStatus(0xc000_0279);
    /// Reparse points (FSCTL_SET/GET/DELETE_REPARSE_POINT, following a
    /// link): a reserved tag; a tag other than the one there; data that
    /// does not fit its header or the node; no reparse point; a lookup
    /// that met too many links (or a loop).
    pub const IO_REPARSE_TAG_INVALID: NtStatus = NtStatus(0xc000_0276);
    pub const IO_REPARSE_TAG_MISMATCH: NtStatus = NtStatus(0xc000_0277);
    pub const IO_REPARSE_DATA_INVALID: NtStatus = NtStatus(0xc000_0278);
    pub const NOT_A_REPARSE_POINT: NtStatus = NtStatus(0xc000_0275);
    pub const REPARSE_POINT_NOT_RESOLVED: NtStatus = NtStatus(0xc000_0280);
    /// A UNC path's server is not reachable (ERROR_BAD_NETPATH).
    pub const BAD_NETWORK_PATH: NtStatus = NtStatus(0xc000_00be);
    /// A UNC path's share does not exist (ERROR_BAD_NET_NAME).
    pub const BAD_NETWORK_NAME: NtStatus = NtStatus(0xc000_00cc);
    /// FSCTL_GET_REPARSE_POINT without an output buffer.
    pub const INVALID_USER_BUFFER: NtStatus = NtStatus(0xc000_00e8);
    pub const MAPPED_FILE_SIZE_ZERO: NtStatus = NtStatus(0xc000_011e);
    pub const STACK_OVERFLOW: NtStatus = NtStatus(0xc000_00fd);
    pub const CONFLICTING_ADDRESSES: NtStatus = NtStatus(0xc000_0018);
    pub const UNABLE_TO_FREE_VM: NtStatus = NtStatus(0xc000_001a);
    pub const NOT_COMMITTED: NtStatus = NtStatus(0xc000_002d);
    pub const INVALID_PAGE_PROTECTION: NtStatus = NtStatus(0xc000_0045);
    pub const FREE_VM_NOT_AT_BASE: NtStatus = NtStatus(0xc000_009f);
    pub const MEMORY_NOT_ALLOCATED: NtStatus = NtStatus(0xc000_00a0);
    pub const INVALID_INFO_CLASS: NtStatus = NtStatus(0xc000_0003);
    pub const INFO_LENGTH_MISMATCH: NtStatus = NtStatus(0xc000_0004);
    pub const PROCESS_IS_TERMINATING: NtStatus = NtStatus(0xc000_010a);
    // Named pipes.
    pub const INSTANCE_NOT_AVAILABLE: NtStatus = NtStatus(0xc000_00ab);
    pub const PIPE_NOT_AVAILABLE: NtStatus = NtStatus(0xc000_00ac);
    pub const INVALID_PIPE_STATE: NtStatus = NtStatus(0xc000_00ad);
    pub const PIPE_BUSY: NtStatus = NtStatus(0xc000_00ae);
    pub const PIPE_CLOSING: NtStatus = NtStatus(0xc000_00b1);
    pub const PIPE_DISCONNECTED: NtStatus = NtStatus(0xc000_00b0);
    pub const PIPE_CONNECTED: NtStatus = NtStatus(0xc000_00b2);
    pub const PIPE_LISTENING: NtStatus = NtStatus(0xc000_00b3);
    pub const ILLEGAL_FUNCTION: NtStatus = NtStatus(0xc000_00af);
    pub const CANNOT_IMPERSONATE: NtStatus = NtStatus(0xc000_010d);
    // Tokens.
    pub const NOT_ALL_ASSIGNED: NtStatus = NtStatus(0x0000_0106);
    pub const NO_IMPERSONATION_TOKEN: NtStatus = NtStatus(0xc000_005c);
    pub const NO_TOKEN: NtStatus = NtStatus(0xc000_007c);
    pub const INVALID_SID: NtStatus = NtStatus(0xc000_0078);
    pub const BAD_IMPERSONATION_LEVEL: NtStatus = NtStatus(0xc000_00a5);
    pub const BAD_TOKEN_TYPE: NtStatus = NtStatus(0xc000_00a8);
    pub const INVALID_PACKAGE_SID_LENGTH: NtStatus = NtStatus(0xc000_a202);
    // Security descriptors.
    pub const UNKNOWN_REVISION: NtStatus = NtStatus(0xc000_0058);
    pub const PRIVILEGE_NOT_HELD: NtStatus = NtStatus(0xc000_0061);
    pub const INVALID_LABEL: NtStatus = NtStatus(0xc000_0446);
    pub const VARIABLE_NOT_FOUND: NtStatus = NtStatus(0xc000_0100);
    pub const NO_SUCH_LOGON_SESSION: NtStatus = NtStatus(0xc000_005f);
    pub const INVALID_OWNER: NtStatus = NtStatus(0xc000_005a);
    pub const INVALID_PRIMARY_GROUP: NtStatus = NtStatus(0xc000_005b);
    pub const INVALID_ACL: NtStatus = NtStatus(0xc000_0077);
    pub const GENERIC_NOT_MAPPED: NtStatus = NtStatus(0xc000_00e6);
    pub const INVALID_SECURITY_DESCR: NtStatus = NtStatus(0xc000_0079);
    pub const PIPE_BROKEN: NtStatus = NtStatus(0xc000_014b);
    pub const INVALID_PARAMETER_2: NtStatus = NtStatus(0xc000_00f0);
    pub const INVALID_PARAMETER_3: NtStatus = NtStatus(0xc000_00f1);
    pub const INVALID_PARAMETER_4: NtStatus = NtStatus(0xc000_00f2);
    pub const INVALID_PARAMETER_5: NtStatus = NtStatus(0xc000_00f3);
    pub const INVALID_PARAMETER_6: NtStatus = NtStatus(0xc000_00f4);
    pub const INVALID_IMAGE_FORMAT: NtStatus = NtStatus(0xc000_007b);
    pub const INVALID_IMAGE_NOT_MZ: NtStatus = NtStatus(0xc000_012f);
    /// The file is not the image it was (a kernel handover checks digests).
    pub const INVALID_IMAGE_HASH: NtStatus = NtStatus(0xc000_0428);
    /// A signature does not verify, or is by another key (GalaUpdate's
    /// refused manifest).
    pub const INVALID_SIGNATURE: NtStatus = NtStatus(0xc000_a000);
    /// A release below the rollback floor, or not newer (GalaUpdate).
    pub const REVISION_MISMATCH: NtStatus = NtStatus(0xc000_0059);
    pub const INTERNAL_ERROR: NtStatus = NtStatus(0xc000_00e5);
    pub const INVALID_FILE_FOR_SECTION: NtStatus = NtStatus(0xc000_0020);
    pub const IMAGE_NOT_AT_BASE: NtStatus = NtStatus(0x4000_0003);
    pub const IMAGE_MACHINE_TYPE_MISMATCH: NtStatus = NtStatus(0x4000_000e);
    // Network (AFD) statuses.
    pub const NOT_SUPPORTED: NtStatus = NtStatus(0xc000_00bb);
    // What a process gave up (nt::mitigation).
    pub const DYNAMIC_CODE_BLOCKED: NtStatus = NtStatus(0xc000_0604);
    pub const CHILD_PROCESS_BLOCKED: NtStatus = NtStatus(0xc000_049d);
    pub const INVALID_BUFFER_SIZE: NtStatus = NtStatus(0xc000_0206);
    pub const CANCELLED: NtStatus = NtStatus(0xc000_0120);
    pub const DEVICE_NOT_READY: NtStatus = NtStatus(0xc000_00a3);
    pub const INVALID_DEVICE_STATE: NtStatus = NtStatus(0xc000_0184);
    pub const NOT_FOUND: NtStatus = NtStatus(0xc000_0225);
    /// A console program ended by its console closing (Ctrl+C, close).
    pub const CONTROL_C_EXIT: NtStatus = NtStatus(0xc000_013a);
    pub const INSUFFICIENT_RESOURCES: NtStatus = NtStatus(0xc000_009a);
    /// Over a pool quota (nt::quota) or a job's process limit.
    pub const QUOTA_EXCEEDED: NtStatus = NtStatus(0xc000_0044);
    pub const INVALID_CONNECTION: NtStatus = NtStatus(0xc000_0140);
    pub const INVALID_ADDRESS_COMPONENT: NtStatus = NtStatus(0xc000_0207);
    pub const ADDRESS_ALREADY_EXISTS: NtStatus = NtStatus(0xc000_020a);
    /// STATUS_IO_TIMEOUT: a TCP peer that did not answer in time (AFD;
    /// ws2_32's WSAETIMEDOUT).
    pub const IO_TIMEOUT: NtStatus = NtStatus(0xc000_00b5);
    pub const CONNECTION_RESET: NtStatus = NtStatus(0xc000_020d);
    pub const CONNECTION_REFUSED: NtStatus = NtStatus(0xc000_0236);
    pub const NETWORK_UNREACHABLE: NtStatus = NtStatus(0xc000_023c);
}
