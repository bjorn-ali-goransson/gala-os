//! System service dispatch with the Windows x64 calling convention.
//!
//! Service numbers follow the pinned Windows build (see
//! `docs/ARCHITECTURE.md`, "NT personality"). They are black-box observable
//! values and must be verified against syscall traces from that build.

use super::platform;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use super::abi::{
    ArgSlot, create_wow64_thread, deliver_apc_after, gala_unhandled_exception, nt_continue,
    nt_get_context_thread, nt_set_context_thread,
};
use super::file;
use super::mitigation;
use super::namespace;
use super::object::{
    DIRECTORY_CREATE_OBJECT, DIRECTORY_TRAVERSE, EVENT_MODIFY_STATE, EVENT_QUERY_STATE, Event,
    EventType, Handle, HandleEntry, KObject, NamePin, ObjectBody, ObjectRef, PROCESS_ALL_ACCESS,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_TERMINATE, SYNCHRONIZE, THREAD_ALL_ACCESS, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME, THREAD_TERMINATE,
};
use super::object::{OBJ_OWN_CLOSE, OBJ_PROTECT_CLOSE};
use super::object::{SECTION_MAP_EXECUTE, SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_QUERY};
use super::platform::{SyscallFrame, UserRegs};
use super::process::{self, Process};
use super::section;
use super::status::NtStatus;
use super::thread;
use super::vad;
use super::vm;
use super::wait::{self, Dispatcher, Timeout};
use crate::callcosts::{Part, Path};
use crate::console;
use crate::mm::heap::KArc;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

pub const NT_WAIT_FOR_SINGLE_OBJECT: u32 = 0x0004;
pub const NT_READ_FILE: u32 = 0x0006;
pub const NT_DEVICE_IO_CONTROL_FILE: u32 = 0x0007;
/// gala's number for NtCancelIoFileEx until verified (not Windows').
pub const NT_CANCEL_IO_FILE_EX: u32 = 0x7f01;
/// gala's process creation service (docs/ARCHITECTURE.md, "Processes
/// started by programs").
pub const GALA_CREATE_PROCESS: u32 = 0x7f02;
/// gala's numbers for these until verified on the pinned build (they are
/// reached through ntdll's exports, see docs/ARCHITECTURE.md).
pub const NT_CREATE_NAMED_PIPE_FILE: u32 = 0x7f03;
pub const NT_FS_CONTROL_FILE: u32 = 0x7f04;
pub const NT_SET_INFORMATION_OBJECT: u32 = 0x7f05;
// The registry. 0x12, 0x13, 0x16, 0x17, 0x1d and 0x32 are long-stable on
// x64; NtSetValueKey's 0x60 is to be verified on the pinned build; the
// others are gala's numbers until verified (reached through ntdll).
pub const NT_OPEN_KEY: u32 = 0x0012;
pub const NT_ENUMERATE_VALUE_KEY: u32 = 0x0013;
pub const NT_QUERY_KEY: u32 = 0x0016;
pub const NT_QUERY_VALUE_KEY: u32 = 0x0017;
pub const NT_CREATE_KEY: u32 = 0x001d;
pub const NT_ENUMERATE_KEY: u32 = 0x0032;
pub const NT_SET_VALUE_KEY: u32 = 0x0060;
pub const NT_OPEN_KEY_EX: u32 = 0x7f06;
pub const NT_DELETE_KEY: u32 = 0x7f07;
pub const NT_DELETE_VALUE_KEY: u32 = 0x7f08;
pub const NT_FLUSH_KEY: u32 = 0x7f09;
/// gala's number for NtFlushInstructionCache until verified (reached
/// through ntdll's export).
pub const NT_FLUSH_INSTRUCTION_CACHE: u32 = 0x7f2e;
/// gala's number for NtSetInformationKey until verified.
pub const NT_SET_INFORMATION_KEY: u32 = 0x7fd6;
/// gala's numbers for the registry's change notification and rename
/// until verified (nt::regnotify).
pub const NT_NOTIFY_CHANGE_KEY: u32 = 0x7f25;
pub const NT_NOTIFY_CHANGE_MULTIPLE_KEYS: u32 = 0x7f26;
pub const NT_RENAME_KEY: u32 = 0x7f27;
// gala's own: the private-object descriptor rules (advapi32's
// CreatePrivateObjectSecurity* and SetPrivateObjectSecurity*).
pub const GALA_NEW_SECURITY_OBJECT: u32 = 0x7f28;
pub const GALA_SET_SECURITY_OBJECT: u32 = 0x7f29;
// Job objects: gala's numbers until verified (reached through ntdll).
pub const NT_CREATE_JOB_OBJECT: u32 = 0x7f0a;
pub const NT_ASSIGN_PROCESS_TO_JOB_OBJECT: u32 = 0x7f0b;
pub const NT_SET_INFORMATION_JOB_OBJECT: u32 = 0x7f0c;
pub const NT_QUERY_INFORMATION_JOB_OBJECT: u32 = 0x7f0d;
pub const NT_IS_PROCESS_IN_JOB: u32 = 0x7f0e;
pub const NT_OPEN_JOB_OBJECT: u32 = 0x7f64;
pub const NT_TERMINATE_JOB_OBJECT: u32 = 0x7f65;
// Keyed events: gala's numbers until verified (reached through ntdll).
pub const NT_CREATE_KEYED_EVENT: u32 = 0x7f0f;
pub const NT_OPEN_KEYED_EVENT: u32 = 0x7f10;
pub const NT_WAIT_FOR_KEYED_EVENT: u32 = 0x7f11;
pub const NT_RELEASE_KEYED_EVENT: u32 = 0x7f12;
/// gala's number until verified (reached through ntdll).
pub const NT_NOTIFY_CHANGE_DIRECTORY_FILE: u32 = 0x7f13;
pub const NT_READ_FILE_SCATTER: u32 = 0x7f14;
pub const NT_WRITE_FILE_GATHER: u32 = 0x7f15;
// Tokens (docs/SECURITY.md): gala's numbers until verified (reached
// through ntdll).
pub const NT_OPEN_PROCESS_TOKEN: u32 = 0x7f16;
pub const NT_OPEN_PROCESS_TOKEN_EX: u32 = 0x7f17;
pub const NT_OPEN_THREAD_TOKEN: u32 = 0x7f18;
pub const NT_OPEN_THREAD_TOKEN_EX: u32 = 0x7f19;
pub const NT_QUERY_INFORMATION_TOKEN: u32 = 0x7f1a;
pub const NT_ADJUST_PRIVILEGES_TOKEN: u32 = 0x7f1b;
pub const NT_DUPLICATE_TOKEN: u32 = 0x7f1c;
pub const NT_FILTER_TOKEN: u32 = 0x7f1d;
pub const NT_CREATE_LOW_BOX_TOKEN: u32 = 0x7f57;
pub const NT_PRIVILEGE_CHECK: u32 = 0x7f1e;
pub const NT_ACCESS_CHECK: u32 = 0x7f59;
pub const NT_IMPERSONATE_ANONYMOUS_TOKEN: u32 = 0x7f66;
pub const NT_SIGNAL_AND_WAIT_FOR_SINGLE_OBJECT: u32 = 0x7f67;
pub const NT_QUERY_FULL_ATTRIBUTES_FILE: u32 = 0x7f5f;
// Security descriptors (docs/SECURITY.md S2): gala's numbers until verified.
pub const NT_QUERY_SECURITY_OBJECT: u32 = 0x7f1f;
pub const NT_SET_SECURITY_OBJECT: u32 = 0x7f20;
/// gala's logon service (LogonUserW; docs/SECURITY.md S3).
pub const GALA_LOGON_USER: u32 = 0x7f21;
/// gala's account lookups (LSA's role for LookupAccountName/Sid; docs/SECURITY.md S4).
pub const GALA_ACCOUNT_NAMES: u32 = 0x7f2f;
/// gala's network logon: an NTLMv2 response checked against an account
/// (MSV1_0's role for secur32's NTLM server; docs/SECURITY.md S3).
pub const GALA_LOGON_NETWORK: u32 = 0x7fb1;
/// NtAllocateLocallyUniqueId: gala's number until verified.
pub const NT_ALLOCATE_LOCALLY_UNIQUE_ID: u32 = 0x7f22;
/// NtSetInformationToken: gala's number until verified.
pub const NT_SET_INFORMATION_TOKEN: u32 = 0x7f23;
/// NtCreateDirectoryObject: gala's number, UNVERIFIED.
pub const NT_CREATE_DIRECTORY_OBJECT: u32 = 0x7f24;
/// gala's own services (not Windows'): the desktop's windows (nt::desktop),
/// for gala's user32.
pub const GALA_WINDOW_CREATE: u32 = 0x7f30;
pub const GALA_WINDOW_SHOW: u32 = 0x7f31;
pub const GALA_WINDOW_PRESENT: u32 = 0x7f32;
pub const GALA_WINDOW_DESTROY: u32 = 0x7f33;
pub const GALA_WINDOW_LISTEN: u32 = 0x7f34;
pub const GALA_WINDOW_INPUT: u32 = 0x7f35;
pub const GALA_SCREEN_INFO: u32 = 0x7f36;
pub const GALA_WINDOW_PLACE: u32 = 0x7f37;
pub const GALA_WINDOW_SET_TITLE: u32 = 0x7f38;
pub const GALA_WINDOW_CAPTURE: u32 = 0x7f39;
pub const GALA_CONSOLE_HOST: u32 = 0x7f3a;
pub const GALA_CONSOLE_READ: u32 = 0x7f3b;
pub const GALA_CONSOLE_INPUT: u32 = 0x7f3c;
pub const GALA_CONSOLE_INPUT_EVENTS: u32 = 0x7f3d;
pub const GALA_WINDOW_SET_ICON: u32 = 0x7f3e;
pub const GALA_CONSOLE_MODE: u32 = 0x7f3f;
pub const GALA_CONSOLE_CTRL: u32 = 0x7f40;
/// HTTP carried by the host (nt::hosthttp): the browser's fetch.
pub const GALA_HTTP_OPEN: u32 = 0x7f60;
pub const GALA_HTTP_READ: u32 = 0x7f61;
/// Pseudo consoles (ConPTY; nt::conhost): a session made by a program
/// (kernel32's CreatePseudoConsole, conhost.exe --headless), its size,
/// its end, and the host's VT trace (`conpty=trace`).
pub const GALA_CONSOLE_CREATE: u32 = 0x7f80;
pub const GALA_CONSOLE_SIZE: u32 = 0x7f81;
pub const GALA_CONSOLE_CLOSE: u32 = 0x7f82;
pub const GALA_CONSOLE_TRACE: u32 = 0x7f83;
/// Moving a process between consoles (nt::conattach): FreeConsole,
/// AllocConsole, AttachConsole, `gala console attach` and `detach`.
pub const GALA_CONSOLE_ATTACH: u32 = 0x7f84;
/// NtCompareObjects (kernelbase's CompareObjectHandles; gala's number,
/// unverified; BR: Chromium's handle checks).
pub const NT_COMPARE_OBJECTS: u32 = 0x7f90;
/// NtSuspendProcess and NtResumeProcess (gala's numbers, unverified;
/// Crashpad's handler suspends a crashing client while it dumps it).
pub const NT_SUSPEND_PROCESS: u32 = 0x7f91;
pub const NT_RESUME_PROCESS: u32 = 0x7f92;
/// NtOpenThread (gala's number, unverified; Crashpad's handler opens a
/// crashed client's threads for their contexts).
pub const NT_OPEN_THREAD: u32 = 0x7f93;
/// Window stations and desktops (nt::winsta), for gala's user32:
/// OpenWindowStation/OpenDesktop/OpenInputDesktop, the process's and
/// threads' handles, SetProcessWindowStation/SetThreadDesktop,
/// CloseWindowStation/CloseDesktop, GetUserObjectInformation, the name
/// lists.
pub const GALA_USER_OBJECT_OPEN: u32 = 0x7fa0;
pub const GALA_USER_OBJECT_CONNECTION: u32 = 0x7fa1;
pub const GALA_USER_OBJECT_SET: u32 = 0x7fa2;
pub const GALA_USER_OBJECT_CLOSE: u32 = 0x7fa3;
pub const GALA_USER_OBJECT_INFORMATION: u32 = 0x7fa4;
pub const GALA_USER_OBJECT_ENUM: u32 = 0x7fa5;
/// CreateWindowStation, CreateDesktop.
pub const GALA_USER_OBJECT_CREATE: u32 = 0x7fa6;
/// gala's session service (session_calls; ROADMAP RS): what shows a
/// session's desktop (presenters) and a Test frame's pixels.
pub const GALA_SESSION: u32 = 0x7fb0;
/// gala's sound service (sound_calls; ROADMAP SND): the sound device's
/// streams for the audio DLLs.
pub const GALA_SOUND: u32 = 0x7fb8;
/// The window station's clipboard (gala's own; nt::clipboard,
/// clipboard_calls.rs), for user32.
pub const GALA_CLIPBOARD_OPEN: u32 = 0x7fc0;
pub const GALA_CLIPBOARD_CLOSE: u32 = 0x7fc1;
pub const GALA_CLIPBOARD_EMPTY: u32 = 0x7fc2;
pub const GALA_CLIPBOARD_SET: u32 = 0x7fc3;
pub const GALA_CLIPBOARD_GET: u32 = 0x7fc4;
pub const GALA_CLIPBOARD_INFO: u32 = 0x7fc5;
pub const GALA_CLIPBOARD_FORMATS: u32 = 0x7fc6;
pub const GALA_CLIPBOARD_LISTENER: u32 = 0x7fc7;
/// The service control manager (nt::scm, scm_calls): OpenSCManager,
/// OpenService, CreateService, the status and configuration queries,
/// EnumServicesStatusEx, CloseServiceHandle/DeleteService/StartService/
/// ControlService, for advapi32.
pub const GALA_SCM_OPEN: u32 = 0x7fd0;
pub const GALA_SERVICE_OPEN: u32 = 0x7fd1;
pub const GALA_SERVICE_CREATE: u32 = 0x7fd2;
pub const GALA_SERVICE_QUERY: u32 = 0x7fd3;
pub const GALA_SERVICE_ENUM: u32 = 0x7fd4;
pub const GALA_SERVICE_CONTROL: u32 = 0x7fd5;
/// ChangeServiceConfig2 (0x7fd6 is NtSetInformationKey).
pub const GALA_SERVICE_CONFIGURE: u32 = 0x7fd7;
/// A service process's control dispatcher and SetServiceStatus.
pub const GALA_SERVICE_DISPATCH: u32 = 0x7fd8;
/// The WSL facade (gala's own; nt::wsl_calls), for gala's wsl.exe.
pub const GALA_LX_NODE: u32 = 0x7fe0;
pub const GALA_LX_SPAWN: u32 = 0x7fe1;
pub const GALA_LX_DISTRO: u32 = 0x7fe2;
/// The task manager's data (gala's own; nt::tasks): every process of
/// both personalities, the machine's load, End task for Linux ones.
pub const GALA_TASKS: u32 = 0x7fe8;
/// The hot swap scenarios' probe of a kernel change (gala's own;
/// nt::hotswap_probe, ROADMAP SN step 1e).
pub const GALA_HOTSWAP_PROBE: u32 = 0x7ff0;
/// The firmware's variables (nt::syscalls::fwenv_calls): gala's numbers
/// until verified on the pinned build (reached through ntdll's exports).
pub const NT_QUERY_SYSTEM_ENVIRONMENT_VALUE_EX: u32 = 0x7f62;
pub const NT_SET_SYSTEM_ENVIRONMENT_VALUE_EX: u32 = 0x7f63;
/// Power (nt::syscalls::power_calls): gala's number until verified on
/// the pinned build (reached through ntdll's export).
pub const NT_SHUTDOWN_SYSTEM: u32 = 0x7f79;
pub const NT_POWER_INFORMATION: u32 = 0x7f7a;
/// NtInitiatePowerAction (gala's number until verified).
pub const NT_INITIATE_POWER_ACTION: u32 = 0x7f7b;
pub const GALA_WINDOW_REGISTER: u32 = 0x7f41;
pub const GALA_WINDOW_UPDATE: u32 = 0x7f42;
pub const GALA_WINDOW_UNREGISTER: u32 = 0x7f43;
pub const GALA_WINDOW_QUERY: u32 = 0x7f44;
pub const GALA_WINDOW_CHILDREN: u32 = 0x7f45;
pub const GALA_WINDOW_POST: u32 = 0x7f46;
pub const GALA_WINDOW_POSTED: u32 = 0x7f47;
pub const GALA_WINDOW_SEND: u32 = 0x7f48;
pub const GALA_WINDOW_SEND_WAIT: u32 = 0x7f49;
pub const GALA_WINDOW_RECEIVE: u32 = 0x7f4a;
pub const GALA_WINDOW_REPLY: u32 = 0x7f4b;
pub const GALA_WINDOW_POST_THREAD: u32 = 0x7f50;
pub const GALA_WINDOW_SEND_ABANDON: u32 = 0x7f51;
/// Window surfaces: a top-level window's pixels in a section another
/// process of the desktop can map (GetDC of another process's window).
pub const GALA_WINDOW_SURFACE: u32 = 0x7f52;
pub const GALA_WINDOW_SURFACE_OPEN: u32 = 0x7f53;
pub const GALA_WINDOW_COMPOSE: u32 = 0x7f68;
/// A window that draws its own caption asks the desktop to drag it.
pub const GALA_WINDOW_DRAG: u32 = 0x7f54;
/// ... or resize it by its own border.
pub const GALA_WINDOW_RESIZE: u32 = 0x7f55;
/// The search behind FindWindow and FindWindowEx.
pub const GALA_WINDOW_FIND: u32 = 0x7f56;
/// UIPI's message filters (ChangeWindowMessageFilter(Ex)).
pub const GALA_WINDOW_FILTER: u32 = 0x7f6a;
/// The caller is input idle (user32's message wait), and waiting for
/// another process to be (WaitForInputIdle).
pub const GALA_WINDOW_IDLE: u32 = 0x7f6b;
pub const GALA_WINDOW_WAIT_IDLE: u32 = 0x7f6c;
/// UAC's elevation: a program started with the caller's full token once
/// the user has said yes (shell32's "runas"; nt::elevate).
pub const GALA_ELEVATE: u32 = 0x7f6d;
/// How a window lies over what is behind it (layered windows, windows
/// that only composition layers show in; `Blend`).
pub const GALA_WINDOW_BLEND: u32 = 0x7f6f;
/// GalaDisplayDpi: the screen's DPI, and the user's change of it.
pub const GALA_DISPLAY_DPI: u32 = 0x7f6e;
/// WinEvents across processes (SetWinEventHook, UnhookWinEvent,
/// NotifyWinEvent, the hooking thread's records; nt::winevent).
pub const GALA_WIN_EVENT_HOOK: u32 = 0x7f70;
pub const GALA_WIN_EVENT_UNHOOK: u32 = 0x7f71;
pub const GALA_WIN_EVENT_NOTIFY: u32 = 0x7f72;
pub const GALA_WIN_EVENT_TAKE: u32 = 0x7f73;
/// The notification area (Shell_NotifyIcon; ARCHITECTURE "The
/// notification area").
pub const GALA_TRAY_ICON: u32 = 0x7f74;
/// The touch screens attached (GetSystemMetrics' SM_DIGITIZER and
/// SM_MAXIMUMTOUCHES, GetPointerDevices; ARCHITECTURE "Touch").
pub const GALA_POINTER_DEVICES: u32 = 0x7f75;
/// The keyed mutex a Direct3D runtime hands a shared surface over with
/// (gdi32's nine D3DKMT calls; nt::keyed_mutex). One service for all of
/// them: the op is its first argument.
pub const GALA_KEYED_MUTEX: u32 = 0x7f78;
/// gala's test-only clock control (`clock=control`; ARCHITECTURE "Clock
/// control"), also in user/ntrt.
pub const GALA_CLOCK_CONTROL: u32 = 0x7f4c;
/// gala's random numbers when the random source is mocked (record/replay,
/// the simulation; ARCHITECTURE "Record/replay"), for gala's ProcessPrng.
pub const GALA_RANDOM: u32 = 0x7f4d;
/// The shell's named actions (nt::action; 0x7f4c-0x7f56 are another
/// agent's).
pub const GALA_DESKTOP_ACTION: u32 = 0x7f58;
/// gala's test-only request for a kernel handover (ROADMAP R9 (b); allowed
/// with `handover=` on the command line), also in user/ntrt.
pub const GALA_REQUEST_HANDOVER: u32 = 0x7f5a;
/// gala's test-only report of the last kernel handover's pause (how long
/// the programs were stopped), also in user/ntrt.
pub const GALA_HANDOVER_PAUSE: u32 = 0x7f5b;
/// gala's updater (ROADMAP R8 and R9; nt::update_calls): a staged
/// release's manifest and kernel checked and held, its handover started,
/// the rollback floor kept once it passed its self-check.
pub const GALA_UPDATE: u32 = 0x7f5e;
/// gala's own: ntdll reports the exception no handler took (its record
/// and context), or none when the top-level filter continued execution
/// (nt::crashreport).
pub const GALA_UNHANDLED_EXCEPTION: u32 = 0x7f5c;
/// gala's own: ntdll reports an exception a handler of the program's own
/// took, which nothing else in the system sees (nt::crashreport's
/// handled account, OBSERVABILITY "Handled exceptions").
pub const GALA_HANDLED_EXCEPTION: u32 = 0x7f5d;
/// gala's own: ntdll's startup reports a DLL it loads for the process
/// whatever the executable imports (kernel32, which Windows loads into
/// every process but a native one), when no import of the executable
/// names it or when it did not load (ARCHITECTURE "The module graph").
pub const GALA_STARTUP_MODULE: u32 = 0x7f76;
pub const NT_WRITE_FILE: u32 = 0x0008;
pub const NT_QUERY_INFORMATION_FILE: u32 = 0x0011;
pub const NT_SET_INFORMATION_FILE: u32 = 0x0027;
pub const NT_OPEN_FILE: u32 = 0x0033;
pub const NT_QUERY_ATTRIBUTES_FILE: u32 = 0x003d;
pub const NT_CREATE_FILE: u32 = 0x0055;
pub const NT_QUERY_DIRECTORY_FILE: u32 = 0x0035;
pub const NT_QUERY_VOLUME_INFORMATION_FILE: u32 = 0x0049;
pub const NT_FLUSH_BUFFERS_FILE: u32 = 0x004b;
// Byte-range locks: gala's own numbers, UNVERIFIED for 26100 (kernel32
// reaches them through ntdll's exports).
pub const NT_LOCK_FILE: u32 = 0x0123;
pub const NT_UNLOCK_FILE: u32 = 0x01c5;
pub const NT_CONTINUE: u32 = 0x0043;
pub const NT_QUERY_SYSTEM_INFORMATION: u32 = 0x0036;
// NtSetSystemInformation: gala's own number, UNVERIFIED for 26100 (it is
// reached through ntdll's export, never by number).
pub const NT_SET_SYSTEM_INFORMATION: u32 = 0x01c6;
pub const NT_SET_INFORMATION_THREAD: u32 = 0x000d;
pub const NT_YIELD_EXECUTION: u32 = 0x0046;
pub const NT_QUEUE_APC_THREAD: u32 = 0x0045;
/// gala's number for the service QueueUserAPC2 queues a special user APC
/// through, until the pinned build's is verified; its arguments are
/// Windows' own (`apc_test` calls the pinned build's export with them).
pub const NT_QUEUE_APC_THREAD_EX2: u32 = 0x7f4e;
// Mutants and semaphores. NtReleaseSemaphore (0x0a) and NtReleaseMutant
// (0x20) are long-stable on x64; the create/open/query numbers vary by build
// and these are gala's own, UNVERIFIED for 26100 (tests reach them through
// ntdll's exports, see docs/ARCHITECTURE.md).
pub const NT_RELEASE_SEMAPHORE: u32 = 0x000a;
pub const NT_RELEASE_MUTANT: u32 = 0x0020;
pub const NT_CREATE_MUTANT: u32 = 0x00c3;
pub const NT_CREATE_SEMAPHORE: u32 = 0x00cf;
pub const NT_OPEN_MUTANT: u32 = 0x012c;
pub const NT_OPEN_SEMAPHORE: u32 = 0x012f;
pub const NT_QUERY_MUTANT: u32 = 0x0146;
pub const NT_QUERY_SEMAPHORE: u32 = 0x015a;
pub const NT_CREATE_SYMBOLIC_LINK_OBJECT: u32 = 0x00d1;
pub const NT_OPEN_SYMBOLIC_LINK_OBJECT: u32 = 0x0137;
pub const NT_QUERY_SYMBOLIC_LINK_OBJECT: u32 = 0x016a;
pub const NT_QUERY_DIRECTORY_OBJECT: u32 = 0x014a;
// I/O completion ports: NtRemoveIoCompletion (0x09) is long-stable on x64;
// the others are gala's own, UNVERIFIED.
pub const NT_REMOVE_IO_COMPLETION: u32 = 0x0009;
pub const NT_CREATE_IO_COMPLETION: u32 = 0x00c9;
pub const NT_QUERY_IO_COMPLETION: u32 = 0x014f;
pub const NT_SET_IO_COMPLETION: u32 = 0x01b0;
// Thread suspension and context: gala's own numbers, UNVERIFIED.
pub const NT_GET_CONTEXT_THREAD: u32 = 0x00f2;
pub const NT_GET_CURRENT_PROCESSOR_NUMBER: u32 = 0x00f8;
// (0x7e00 is gala micro's GalaMicroGui, micro/src/kernel/gui.rs: not here.)
/// gala's own service (not Windows'): gala's user-mode DLLs report
/// unsupported functions and missing exports to the ledger.
pub const GALA_RECORD_MISSING: u32 = 0x7f00;
pub const NT_SET_CONTEXT_THREAD: u32 = 0x018d;
pub const NT_SUSPEND_THREAD: u32 = 0x01bc;
// Waitable timers: gala's own numbers, UNVERIFIED.
pub const NT_CREATE_TIMER: u32 = 0x00d9;
pub const NT_OPEN_TIMER: u32 = 0x013d;
pub const NT_QUERY_TIMER: u32 = 0x015f;
pub const NT_SET_TIMER: u32 = 0x019e;
pub const NT_CANCEL_TIMER: u32 = 0x00bd;
pub const NT_MAP_VIEW_OF_SECTION: u32 = 0x0028;
pub const NT_UNMAP_VIEW_OF_SECTION: u32 = 0x002a;
pub const NT_OPEN_SECTION: u32 = 0x0037;
pub const NT_CREATE_SECTION: u32 = 0x004a;
pub const NT_QUERY_SECTION: u32 = 0x0051;
pub const NT_QUERY_INFORMATION_PROCESS: u32 = 0x0019;
pub const NT_SET_INFORMATION_PROCESS: u32 = 0x001c;
pub const NT_QUERY_INFORMATION_THREAD: u32 = 0x0025;
pub const NT_CREATE_THREAD: u32 = 0x004e;
pub const NT_RESUME_THREAD: u32 = 0x0052;
pub const NT_TERMINATE_THREAD: u32 = 0x0053;
pub const NT_QUERY_OBJECT: u32 = 0x0010;
pub const NT_OPEN_EVENT: u32 = 0x0040;
pub const NT_WRITE_VIRTUAL_MEMORY: u32 = 0x003a;
pub const NT_READ_VIRTUAL_MEMORY: u32 = 0x003f;
pub const NT_OPEN_DIRECTORY_OBJECT: u32 = 0x0058;
pub const NT_SET_EVENT: u32 = 0x000e;
pub const NT_QUERY_PERFORMANCE_COUNTER: u32 = 0x0031;
pub const NT_DELAY_EXECUTION: u32 = 0x0034;
pub const NT_DUPLICATE_OBJECT: u32 = 0x003c;
pub const NT_CLEAR_EVENT: u32 = 0x003e;
/// NtPulseEvent: gala's number, UNVERIFIED.
pub const NT_PULSE_EVENT: u32 = 0x7f2a;
/// GalaTrace: gala's own service, not part of Windows.
pub const GALA_TRACE: u32 = 0x7f2b;
/// GalaImports: gala's own service, not part of Windows.
pub const GALA_IMPORTS: u32 = 0x7f2c;
/// GalaEtw: gala's own service, not part of Windows.
pub const GALA_ETW: u32 = 0x7f2d;
pub const NT_CREATE_EVENT: u32 = 0x0048;
pub const NT_QUERY_EVENT: u32 = 0x0056;
pub const NT_QUERY_SYSTEM_TIME: u32 = 0x005a;
pub const NT_WAIT_FOR_MULTIPLE_OBJECTS: u32 = 0x005b;
pub const NT_CLOSE: u32 = 0x000f;
pub const NT_ALLOCATE_VIRTUAL_MEMORY: u32 = 0x0018;
pub const NT_FREE_VIRTUAL_MEMORY: u32 = 0x001e;
pub const NT_QUERY_VIRTUAL_MEMORY: u32 = 0x0023;
pub const NT_TERMINATE_PROCESS: u32 = 0x002c;
pub const NT_OPEN_PROCESS: u32 = 0x0026;
pub const NT_PROTECT_VIRTUAL_MEMORY: u32 = 0x0050;

type Handler = fn(&mut Call<'_>) -> NtStatus;

/// (number, name, argument count, handler) of every system service.
const TABLE: &[(u32, &str, usize, Handler)] = &[
    (NT_WAIT_FOR_SINGLE_OBJECT, "NtWaitForSingleObject", 3, nt_wait_for_single_object),
    (
        NT_SIGNAL_AND_WAIT_FOR_SINGLE_OBJECT,
        "NtSignalAndWaitForSingleObject",
        4,
        nt_signal_and_wait_for_single_object,
    ),
    (NT_READ_FILE, "NtReadFile", 9, nt_read_file),
    (NT_WRITE_FILE, "NtWriteFile", 9, nt_write_file),
    (NT_QUERY_INFORMATION_FILE, "NtQueryInformationFile", 5, nt_query_information_file),
    (NT_SET_INFORMATION_FILE, "NtSetInformationFile", 5, nt_set_information_file),
    (NT_OPEN_FILE, "NtOpenFile", 6, nt_open_file),
    (NT_QUERY_ATTRIBUTES_FILE, "NtQueryAttributesFile", 2, nt_query_attributes_file),
    (NT_QUERY_FULL_ATTRIBUTES_FILE, "NtQueryFullAttributesFile", 2, nt_query_full_attributes_file),
    (NT_CREATE_FILE, "NtCreateFile", 11, nt_create_file),
    (NT_QUERY_DIRECTORY_FILE, "NtQueryDirectoryFile", 11, nt_query_directory_file),
    (
        NT_QUERY_VOLUME_INFORMATION_FILE,
        "NtQueryVolumeInformationFile",
        5,
        nt_query_volume_information_file,
    ),
    (NT_FLUSH_BUFFERS_FILE, "NtFlushBuffersFile", 2, nt_flush_buffers_file),
    (NT_LOCK_FILE, "NtLockFile", 10, nt_lock_file),
    (NT_UNLOCK_FILE, "NtUnlockFile", 5, nt_unlock_file),
    (NT_CONTINUE, "NtContinue", 2, nt_continue),
    (NT_QUERY_SYSTEM_INFORMATION, "NtQuerySystemInformation", 4, nt_query_system_information),
    (NT_SET_SYSTEM_INFORMATION, "NtSetSystemInformation", 3, nt_set_system_information),
    (
        NT_QUERY_SYSTEM_ENVIRONMENT_VALUE_EX,
        "NtQuerySystemEnvironmentValueEx",
        5,
        fwenv_calls::nt_query_system_environment_value_ex,
    ),
    (
        NT_SET_SYSTEM_ENVIRONMENT_VALUE_EX,
        "NtSetSystemEnvironmentValueEx",
        5,
        fwenv_calls::nt_set_system_environment_value_ex,
    ),
    (NT_SHUTDOWN_SYSTEM, "NtShutdownSystem", 1, power_calls::nt_shutdown_system),
    (NT_POWER_INFORMATION, "NtPowerInformation", 5, power_calls::nt_power_information),
    (NT_INITIATE_POWER_ACTION, "NtInitiatePowerAction", 4, power_calls::nt_initiate_power_action),
    (NT_SET_INFORMATION_THREAD, "NtSetInformationThread", 4, nt_set_information_thread),
    (NT_YIELD_EXECUTION, "NtYieldExecution", 0, nt_yield_execution),
    (NT_QUEUE_APC_THREAD, "NtQueueApcThread", 5, nt_queue_apc_thread),
    (NT_QUEUE_APC_THREAD_EX2, "NtQueueApcThreadEx2", 7, nt_queue_apc_thread_ex2),
    (NT_RELEASE_SEMAPHORE, "NtReleaseSemaphore", 3, nt_release_semaphore),
    (NT_RELEASE_MUTANT, "NtReleaseMutant", 2, nt_release_mutant),
    (NT_CREATE_MUTANT, "NtCreateMutant", 4, nt_create_mutant),
    (NT_CREATE_SEMAPHORE, "NtCreateSemaphore", 5, nt_create_semaphore),
    (NT_OPEN_MUTANT, "NtOpenMutant", 3, nt_open_mutant),
    (NT_OPEN_SEMAPHORE, "NtOpenSemaphore", 3, nt_open_semaphore),
    (NT_QUERY_MUTANT, "NtQueryMutant", 5, nt_query_mutant),
    (NT_QUERY_SEMAPHORE, "NtQuerySemaphore", 5, nt_query_semaphore),
    (NT_CREATE_SYMBOLIC_LINK_OBJECT, "NtCreateSymbolicLinkObject", 4, nt_create_symbolic_link),
    (NT_OPEN_SYMBOLIC_LINK_OBJECT, "NtOpenSymbolicLinkObject", 3, nt_open_symbolic_link),
    (NT_QUERY_SYMBOLIC_LINK_OBJECT, "NtQuerySymbolicLinkObject", 3, nt_query_symbolic_link),
    (NT_QUERY_DIRECTORY_OBJECT, "NtQueryDirectoryObject", 7, nt_query_directory_object),
    (NT_REMOVE_IO_COMPLETION, "NtRemoveIoCompletion", 5, nt_remove_io_completion),
    (NT_CREATE_IO_COMPLETION, "NtCreateIoCompletion", 4, nt_create_io_completion),
    (NT_QUERY_IO_COMPLETION, "NtQueryIoCompletion", 5, nt_query_io_completion),
    (NT_SET_IO_COMPLETION, "NtSetIoCompletion", 5, nt_set_io_completion),
    (NT_GET_CONTEXT_THREAD, "NtGetContextThread", 2, nt_get_context_thread),
    (GALA_RECORD_MISSING, "GalaRecordMissing", 4, gala_record_missing),
    (GALA_TRACE, "GalaTrace", 4, gala_trace),
    (GALA_IMPORTS, "GalaImports", 4, gala_imports),
    (GALA_ETW, "GalaEtw", 4, gala_etw),
    (
        NT_GET_CURRENT_PROCESSOR_NUMBER,
        "NtGetCurrentProcessorNumber",
        0,
        nt_get_current_processor_number,
    ),
    (NT_SET_CONTEXT_THREAD, "NtSetContextThread", 2, nt_set_context_thread),
    (NT_SUSPEND_THREAD, "NtSuspendThread", 2, nt_suspend_thread),
    (NT_CREATE_TIMER, "NtCreateTimer", 4, nt_create_timer),
    (NT_OPEN_TIMER, "NtOpenTimer", 3, nt_open_timer),
    (NT_QUERY_TIMER, "NtQueryTimer", 5, nt_query_timer),
    (NT_SET_TIMER, "NtSetTimer", 7, nt_set_timer),
    (NT_CANCEL_TIMER, "NtCancelTimer", 2, nt_cancel_timer),
    (NT_MAP_VIEW_OF_SECTION, "NtMapViewOfSection", 10, nt_map_view_of_section),
    (NT_UNMAP_VIEW_OF_SECTION, "NtUnmapViewOfSection", 2, nt_unmap_view_of_section),
    (NT_OPEN_SECTION, "NtOpenSection", 3, nt_open_section),
    (NT_CREATE_SECTION, "NtCreateSection", 7, nt_create_section),
    (NT_QUERY_SECTION, "NtQuerySection", 5, nt_query_section),
    (NT_QUERY_INFORMATION_PROCESS, "NtQueryInformationProcess", 5, nt_query_information_process),
    (NT_SET_INFORMATION_PROCESS, "NtSetInformationProcess", 4, nt_set_information_process),
    (NT_QUERY_INFORMATION_THREAD, "NtQueryInformationThread", 5, nt_query_information_thread),
    (NT_CREATE_THREAD, "NtCreateThread", 8, nt_create_thread),
    (NT_RESUME_THREAD, "NtResumeThread", 2, nt_resume_thread),
    (NT_TERMINATE_THREAD, "NtTerminateThread", 2, nt_terminate_thread),
    (NT_QUERY_OBJECT, "NtQueryObject", 5, nt_query_object),
    (NT_SET_INFORMATION_OBJECT, "NtSetInformationObject", 4, nt_set_information_object),
    (NT_CREATE_NAMED_PIPE_FILE, "NtCreateNamedPipeFile", 14, nt_create_named_pipe_file),
    (NT_FS_CONTROL_FILE, "NtFsControlFile", 10, nt_fs_control_file),
    (NT_OPEN_EVENT, "NtOpenEvent", 3, nt_open_event),
    (NT_READ_VIRTUAL_MEMORY, "NtReadVirtualMemory", 5, nt_read_virtual_memory),
    (NT_WRITE_VIRTUAL_MEMORY, "NtWriteVirtualMemory", 5, nt_write_virtual_memory),
    (NT_OPEN_DIRECTORY_OBJECT, "NtOpenDirectoryObject", 3, nt_open_directory_object),
    (NT_CREATE_DIRECTORY_OBJECT, "NtCreateDirectoryObject", 3, nt_create_directory_object),
    (GALA_WINDOW_CREATE, "GalaWindowCreate", 8, gala_window_create),
    (GALA_WINDOW_SHOW, "GalaWindowShow", 2, gala_window_show),
    (GALA_WINDOW_PRESENT, "GalaWindowPresent", 7, gala_window_present),
    (GALA_WINDOW_DESTROY, "GalaWindowDestroy", 1, gala_window_destroy),
    (GALA_WINDOW_LISTEN, "GalaWindowListen", 1, gala_window_listen),
    (GALA_WINDOW_INPUT, "GalaWindowInput", 3, gala_window_input),
    (GALA_SCREEN_INFO, "GalaScreenInfo", 1, gala_screen_info),
    (GALA_DISPLAY_DPI, "GalaDisplayDpi", 2, gala_display_dpi),
    (GALA_WINDOW_PLACE, "GalaWindowPlace", 5, gala_window_place),
    (GALA_WINDOW_SET_TITLE, "GalaWindowSetTitle", 3, gala_window_set_title),
    (GALA_WINDOW_CAPTURE, "GalaWindowCapture", 1, gala_window_capture),
    (GALA_CONSOLE_HOST, "GalaConsoleHost", 2, gala_console_host),
    (GALA_CONSOLE_READ, "GalaConsoleRead", 4, gala_console_read),
    (GALA_CONSOLE_INPUT, "GalaConsoleInput", 3, gala_console_input),
    (GALA_CONSOLE_INPUT_EVENTS, "GalaConsoleInputEvents", 4, gala_console_input_events),
    (GALA_WINDOW_SET_ICON, "GalaWindowSetIcon", 3, gala_window_set_icon),
    (GALA_CONSOLE_MODE, "GalaConsoleMode", 2, gala_console_mode),
    (GALA_HTTP_OPEN, "GalaHttpOpen", 6, gala_http_open),
    (GALA_HTTP_READ, "GalaHttpRead", 5, gala_http_read),
    (GALA_CONSOLE_CTRL, "GalaConsoleCtrl", 1, gala_console_ctrl),
    (GALA_CONSOLE_CREATE, "GalaConsoleCreate", 3, gala_console_create),
    (GALA_CONSOLE_SIZE, "GalaConsoleSize", 3, gala_console_size),
    (GALA_CONSOLE_CLOSE, "GalaConsoleClose", 1, gala_console_close),
    (GALA_CONSOLE_TRACE, "GalaConsoleTrace", 4, gala_console_trace),
    (GALA_CONSOLE_ATTACH, "GalaConsoleAttach", 4, conattach_calls::gala_console_attach),
    (NT_COMPARE_OBJECTS, "NtCompareObjects", 2, nt_compare_objects),
    (NT_SUSPEND_PROCESS, "NtSuspendProcess", 1, nt_suspend_process),
    (NT_RESUME_PROCESS, "NtResumeProcess", 1, nt_resume_process),
    (GALA_WINDOW_REGISTER, "GalaWindowRegister", 2, gala_window_register),
    (GALA_WINDOW_UPDATE, "GalaWindowUpdate", 1, gala_window_update),
    (GALA_WINDOW_UNREGISTER, "GalaWindowUnregister", 1, gala_window_unregister),
    (GALA_WINDOW_QUERY, "GalaWindowQuery", 2, gala_window_query),
    (GALA_WINDOW_CHILDREN, "GalaWindowChildren", 4, gala_window_children),
    (GALA_WINDOW_POST, "GalaWindowPost", 4, gala_window_post),
    (GALA_WINDOW_POSTED, "GalaWindowPosted", 3, gala_window_posted),
    (GALA_WINDOW_SEND, "GalaWindowSend", 2, gala_window_send),
    (GALA_WINDOW_SEND_WAIT, "GalaWindowSendWait", 5, gala_window_send_wait),
    (GALA_WINDOW_RECEIVE, "GalaWindowReceive", 4, gala_window_receive),
    (GALA_WINDOW_REPLY, "GalaWindowReply", 4, gala_window_reply),
    (GALA_WINDOW_POST_THREAD, "GalaWindowPostThread", 4, gala_window_post_thread),
    (GALA_WINDOW_SEND_ABANDON, "GalaWindowSendAbandon", 1, gala_window_send_abandon),
    (GALA_WINDOW_SURFACE, "GalaWindowSurface", 5, gala_window_surface),
    (GALA_WINDOW_SURFACE_OPEN, "GalaWindowSurfaceOpen", 3, gala_window_surface_open),
    (GALA_WINDOW_COMPOSE, "GalaWindowCompose", 4, gala_window_compose),
    (GALA_WINDOW_BLEND, "GalaWindowBlend", 4, gala_window_blend),
    (GALA_WINDOW_DRAG, "GalaWindowDrag", 1, gala_window_drag),
    (GALA_WINDOW_RESIZE, "GalaWindowResize", 2, gala_window_resize),
    (GALA_WINDOW_FIND, "GalaWindowFind", 5, gala_window_find),
    (GALA_WINDOW_FILTER, "GalaWindowFilter", 4, gala_window_filter),
    (GALA_WINDOW_IDLE, "GalaWindowIdle", 0, gala_window_idle),
    (GALA_WINDOW_WAIT_IDLE, "GalaWindowWaitIdle", 2, gala_window_wait_idle),
    (GALA_ELEVATE, "GalaElevate", 5, gala_elevate),
    (GALA_WIN_EVENT_HOOK, "GalaWinEventHook", 6, gala_win_event_hook),
    (GALA_WIN_EVENT_UNHOOK, "GalaWinEventUnhook", 1, gala_win_event_unhook),
    (GALA_WIN_EVENT_NOTIFY, "GalaWinEventNotify", 4, gala_win_event_notify),
    (GALA_WIN_EVENT_TAKE, "GalaWinEventTake", 3, gala_win_event_take),
    (GALA_TRAY_ICON, "GalaTrayIcon", 4, gala_tray_icon),
    (GALA_POINTER_DEVICES, "GalaPointerDevices", 1, gala_pointer_devices),
    (GALA_KEYED_MUTEX, "GalaKeyedMutex", 4, gala_keyed_mutex),
    (GALA_CLOCK_CONTROL, "GalaClockControl", 4, gala_clock_control),
    (GALA_RANDOM, "GalaRandom", 2, gala_random),
    (GALA_DESKTOP_ACTION, "GalaDesktopAction", 5, gala_desktop_action),
    (GALA_REQUEST_HANDOVER, "GalaRequestHandover", 0, gala_request_handover),
    (GALA_HANDOVER_PAUSE, "GalaHandoverPause", 1, gala_handover_pause),
    (GALA_UPDATE, "GalaUpdate", 5, update_calls::gala_update),
    (GALA_UNHANDLED_EXCEPTION, "GalaUnhandledException", 3, gala_unhandled_exception),
    (GALA_HANDLED_EXCEPTION, "GalaHandledException", 4, gala_handled_exception),
    (GALA_STARTUP_MODULE, "GalaStartupModule", 4, gala_startup_module),
    (GALA_USER_OBJECT_OPEN, "GalaUserObjectOpen", 6, winsta_calls::gala_user_object_open),
    (
        GALA_USER_OBJECT_CONNECTION,
        "GalaUserObjectConnection",
        3,
        winsta_calls::gala_user_object_connection,
    ),
    (GALA_USER_OBJECT_SET, "GalaUserObjectSet", 2, winsta_calls::gala_user_object_set),
    (GALA_USER_OBJECT_CLOSE, "GalaUserObjectClose", 2, winsta_calls::gala_user_object_close),
    (
        GALA_USER_OBJECT_INFORMATION,
        "GalaUserObjectInformation",
        5,
        winsta_calls::gala_user_object_information,
    ),
    (GALA_USER_OBJECT_ENUM, "GalaUserObjectEnum", 4, winsta_calls::gala_user_object_enum),
    (GALA_USER_OBJECT_CREATE, "GalaUserObjectCreate", 6, winsta_calls::gala_user_object_create),
    (GALA_SESSION, "GalaSession", 5, session_calls::gala_session),
    (GALA_SOUND, "GalaSound", 5, sound_calls::gala_sound),
    (GALA_CLIPBOARD_OPEN, "GalaClipboardOpen", 1, clipboard_calls::gala_clipboard_open),
    (GALA_CLIPBOARD_CLOSE, "GalaClipboardClose", 1, clipboard_calls::gala_clipboard_close),
    (GALA_CLIPBOARD_EMPTY, "GalaClipboardEmpty", 0, clipboard_calls::gala_clipboard_empty),
    (GALA_CLIPBOARD_SET, "GalaClipboardSet", 5, clipboard_calls::gala_clipboard_set),
    (GALA_CLIPBOARD_GET, "GalaClipboardGet", 4, clipboard_calls::gala_clipboard_get),
    (GALA_CLIPBOARD_INFO, "GalaClipboardInfo", 1, clipboard_calls::gala_clipboard_info),
    (GALA_CLIPBOARD_FORMATS, "GalaClipboardFormats", 3, clipboard_calls::gala_clipboard_formats),
    (GALA_CLIPBOARD_LISTENER, "GalaClipboardListener", 2, clipboard_calls::gala_clipboard_listener),
    (GALA_SCM_OPEN, "GalaScmOpen", 2, scm_calls::gala_scm_open),
    (GALA_SERVICE_OPEN, "GalaServiceOpen", 5, scm_calls::gala_service_open),
    (GALA_SERVICE_CREATE, "GalaServiceCreate", 5, scm_calls::gala_service_create),
    (GALA_SERVICE_QUERY, "GalaServiceQuery", 5, scm_calls::gala_service_query),
    (GALA_SERVICE_ENUM, "GalaServiceEnum", 6, scm_calls::gala_service_enum),
    (GALA_SERVICE_CONTROL, "GalaServiceControl", 4, scm_calls::gala_service_control),
    (GALA_SERVICE_CONFIGURE, "GalaServiceConfigure", 4, scm_calls::gala_service_configure),
    (GALA_SERVICE_DISPATCH, "GalaServiceDispatch", 5, scm_calls::gala_service_dispatch),
    (GALA_LX_NODE, "GalaLxNode", 3, wsl_calls::gala_lx_node),
    (GALA_LX_SPAWN, "GalaLxSpawn", 3, wsl_calls::gala_lx_spawn),
    (GALA_LX_DISTRO, "GalaLxDistro", 5, wsl_calls::gala_lx_distro),
    (GALA_TASKS, "GalaTasks", 5, gala_tasks),
    (GALA_HOTSWAP_PROBE, "GalaHotswapProbe", 3, gala_hotswap_probe),
    (NT_SET_EVENT, "NtSetEvent", 2, nt_set_event),
    (NT_QUERY_PERFORMANCE_COUNTER, "NtQueryPerformanceCounter", 2, nt_query_performance_counter),
    (NT_DELAY_EXECUTION, "NtDelayExecution", 2, nt_delay_execution),
    (NT_DUPLICATE_OBJECT, "NtDuplicateObject", 7, nt_duplicate_object),
    (NT_CLEAR_EVENT, "NtClearEvent", 1, nt_clear_event),
    (NT_PULSE_EVENT, "NtPulseEvent", 2, nt_pulse_event),
    (NT_CREATE_EVENT, "NtCreateEvent", 5, nt_create_event),
    (NT_QUERY_EVENT, "NtQueryEvent", 5, nt_query_event),
    (NT_QUERY_SYSTEM_TIME, "NtQuerySystemTime", 1, nt_query_system_time),
    (NT_WAIT_FOR_MULTIPLE_OBJECTS, "NtWaitForMultipleObjects", 5, nt_wait_for_multiple_objects),
    (NT_CLOSE, "NtClose", 1, nt_close),
    (NT_DEVICE_IO_CONTROL_FILE, "NtDeviceIoControlFile", 10, nt_device_io_control_file),
    (NT_CANCEL_IO_FILE_EX, "NtCancelIoFileEx", 3, nt_cancel_io_file_ex),
    (GALA_CREATE_PROCESS, "GalaCreateProcess", 1, gala_create_process),
    (NT_ALLOCATE_VIRTUAL_MEMORY, "NtAllocateVirtualMemory", 6, nt_allocate_virtual_memory),
    (NT_FREE_VIRTUAL_MEMORY, "NtFreeVirtualMemory", 4, nt_free_virtual_memory),
    (NT_QUERY_VIRTUAL_MEMORY, "NtQueryVirtualMemory", 6, nt_query_virtual_memory),
    (NT_TERMINATE_PROCESS, "NtTerminateProcess", 2, nt_terminate_process),
    (NT_OPEN_PROCESS, "NtOpenProcess", 4, nt_open_process),
    (NT_OPEN_THREAD, "NtOpenThread", 4, nt_open_thread),
    (NT_PROTECT_VIRTUAL_MEMORY, "NtProtectVirtualMemory", 5, nt_protect_virtual_memory),
    (NT_FLUSH_INSTRUCTION_CACHE, "NtFlushInstructionCache", 3, nt_flush_instruction_cache),
    (NT_OPEN_KEY, "NtOpenKey", 3, registry_calls::nt_open_key),
    (NT_OPEN_KEY_EX, "NtOpenKeyEx", 4, registry_calls::nt_open_key_ex),
    (NT_CREATE_KEY, "NtCreateKey", 7, registry_calls::nt_create_key),
    (NT_QUERY_KEY, "NtQueryKey", 5, registry_calls::nt_query_key),
    (NT_ENUMERATE_KEY, "NtEnumerateKey", 6, registry_calls::nt_enumerate_key),
    (NT_QUERY_VALUE_KEY, "NtQueryValueKey", 6, registry_calls::nt_query_value_key),
    (NT_ENUMERATE_VALUE_KEY, "NtEnumerateValueKey", 6, registry_calls::nt_enumerate_value_key),
    (NT_SET_VALUE_KEY, "NtSetValueKey", 6, registry_calls::nt_set_value_key),
    (NT_DELETE_KEY, "NtDeleteKey", 1, registry_calls::nt_delete_key),
    (NT_DELETE_VALUE_KEY, "NtDeleteValueKey", 2, registry_calls::nt_delete_value_key),
    (NT_FLUSH_KEY, "NtFlushKey", 1, registry_calls::nt_flush_key),
    (NT_SET_INFORMATION_KEY, "NtSetInformationKey", 4, registry_calls::nt_set_information_key),
    (NT_NOTIFY_CHANGE_KEY, "NtNotifyChangeKey", 10, registry_calls::nt_notify_change_key),
    (
        NT_NOTIFY_CHANGE_MULTIPLE_KEYS,
        "NtNotifyChangeMultipleKeys",
        12,
        registry_calls::nt_notify_change_multiple_keys,
    ),
    (NT_RENAME_KEY, "NtRenameKey", 2, registry_calls::nt_rename_key),
    (NT_CREATE_JOB_OBJECT, "NtCreateJobObject", 3, job_calls::nt_create_job_object),
    (NT_OPEN_PROCESS_TOKEN, "NtOpenProcessToken", 3, token_calls::nt_open_process_token),
    (NT_OPEN_PROCESS_TOKEN_EX, "NtOpenProcessTokenEx", 4, token_calls::nt_open_process_token_ex),
    (NT_OPEN_THREAD_TOKEN, "NtOpenThreadToken", 4, token_calls::nt_open_thread_token),
    (NT_OPEN_THREAD_TOKEN_EX, "NtOpenThreadTokenEx", 5, token_calls::nt_open_thread_token_ex),
    (
        NT_QUERY_INFORMATION_TOKEN,
        "NtQueryInformationToken",
        5,
        token_calls::nt_query_information_token,
    ),
    (
        NT_ADJUST_PRIVILEGES_TOKEN,
        "NtAdjustPrivilegesToken",
        6,
        token_calls::nt_adjust_privileges_token,
    ),
    (NT_DUPLICATE_TOKEN, "NtDuplicateToken", 6, token_calls::nt_duplicate_token),
    (NT_FILTER_TOKEN, "NtFilterToken", 6, token_calls::nt_filter_token),
    (NT_CREATE_LOW_BOX_TOKEN, "NtCreateLowBoxToken", 9, token_calls::nt_create_low_box_token),
    (NT_PRIVILEGE_CHECK, "NtPrivilegeCheck", 3, token_calls::nt_privilege_check),
    (NT_ACCESS_CHECK, "NtAccessCheck", 8, security_calls::nt_access_check),
    (
        NT_IMPERSONATE_ANONYMOUS_TOKEN,
        "NtImpersonateAnonymousToken",
        1,
        token_calls::nt_impersonate_anonymous_token,
    ),
    (
        NT_QUERY_SECURITY_OBJECT,
        "NtQuerySecurityObject",
        5,
        security_calls::nt_query_security_object,
    ),
    (NT_SET_SECURITY_OBJECT, "NtSetSecurityObject", 3, security_calls::nt_set_security_object),
    (GALA_LOGON_USER, "GalaLogonUser", 5, token_calls::gala_logon_user),
    (GALA_ACCOUNT_NAMES, "GalaAccountNames", 4, token_calls::gala_account_names),
    (GALA_LOGON_NETWORK, "GalaLogonNetwork", 6, token_calls::gala_logon_network),
    (
        GALA_NEW_SECURITY_OBJECT,
        "GalaNewSecurityObject",
        9,
        security_calls::gala_new_security_object,
    ),
    (
        GALA_SET_SECURITY_OBJECT,
        "GalaSetSecurityObject",
        9,
        security_calls::gala_set_security_object,
    ),
    (
        NT_ALLOCATE_LOCALLY_UNIQUE_ID,
        "NtAllocateLocallyUniqueId",
        1,
        token_calls::nt_allocate_locally_unique_id,
    ),
    (NT_SET_INFORMATION_TOKEN, "NtSetInformationToken", 4, token_calls::nt_set_information_token),
    (
        NT_ASSIGN_PROCESS_TO_JOB_OBJECT,
        "NtAssignProcessToJobObject",
        2,
        job_calls::nt_assign_process_to_job_object,
    ),
    (
        NT_SET_INFORMATION_JOB_OBJECT,
        "NtSetInformationJobObject",
        4,
        job_calls::nt_set_information_job_object,
    ),
    (
        NT_QUERY_INFORMATION_JOB_OBJECT,
        "NtQueryInformationJobObject",
        5,
        job_calls::nt_query_information_job_object,
    ),
    (NT_IS_PROCESS_IN_JOB, "NtIsProcessInJob", 2, job_calls::nt_is_process_in_job),
    (NT_OPEN_JOB_OBJECT, "NtOpenJobObject", 3, job_calls::nt_open_job_object),
    (NT_TERMINATE_JOB_OBJECT, "NtTerminateJobObject", 2, job_calls::nt_terminate_job_object),
    (NT_CREATE_KEYED_EVENT, "NtCreateKeyedEvent", 4, nt_create_keyed_event),
    (NT_OPEN_KEYED_EVENT, "NtOpenKeyedEvent", 3, nt_open_keyed_event),
    (NT_WAIT_FOR_KEYED_EVENT, "NtWaitForKeyedEvent", 4, nt_wait_for_keyed_event),
    (NT_RELEASE_KEYED_EVENT, "NtReleaseKeyedEvent", 4, nt_release_keyed_event),
    (
        NT_NOTIFY_CHANGE_DIRECTORY_FILE,
        "NtNotifyChangeDirectoryFile",
        9,
        nt_notify_change_directory_file,
    ),
    (NT_READ_FILE_SCATTER, "NtReadFileScatter", 9, nt_read_file_scatter),
    (NT_WRITE_FILE_GATHER, "NtWriteFileGather", 9, nt_write_file_gather),
];

/// How many services there are.
pub const SERVICES: usize = TABLE.len();

/// The name of the service at `index` in the table (`nt::stats` counts by
/// it); None past its end.
pub fn service_at(index: usize) -> Option<&'static str> {
    TABLE.get(index).map(|&(_, name, ..)| name)
}

/// Where each service is in `TABLE`, by its number: Windows' numbers are
/// small, gala's own are the 256 from `OWN_FIRST` on. Made at build time;
/// a number in neither range, or one two services have, does not build.
struct Index {
    windows: [u16; 512],
    own: [u16; 256],
}

const OWN_FIRST: u32 = 0x7f00;
const NO_SERVICE: u16 = u16::MAX;

static INDEX: Index = {
    let mut index = Index { windows: [NO_SERVICE; 512], own: [NO_SERVICE; 256] };
    let mut i = 0;
    while i < TABLE.len() {
        let number = TABLE[i].0;
        let slot = if number >= OWN_FIRST {
            &mut index.own[(number - OWN_FIRST) as usize]
        } else {
            &mut index.windows[number as usize]
        };
        assert!(*slot == NO_SERVICE, "two services have this number");
        *slot = i as u16;
        i += 1;
    }
    index
};

/// Where service `number` is in `TABLE`.
#[inline]
fn index_of(number: u32) -> Option<usize> {
    let slot = match number.checked_sub(OWN_FIRST) {
        Some(own) => INDEX.own.get(own as usize),
        None => INDEX.windows.get(number as usize),
    };
    slot.copied().filter(|&i| i != NO_SERVICE).map(usize::from)
}

/// Which services mostly sleep (`stats::is_wait`), by their place in
/// `TABLE`: asked on every call, so not by comparing names.
static WAITS: [bool; SERVICES] = {
    let mut waits = [false; SERVICES];
    let mut i = 0;
    while i < SERVICES {
        waits[i] = super::stats::is_wait(TABLE[i].1);
        i += 1;
    }
    waits
};

/// The name of service `number` (for diagnostics).
pub fn service_name(number: u32) -> &'static str {
    index_of(number).and_then(service_at).unwrap_or("an unknown service")
}

/// One system call in progress.
pub struct Call<'a> {
    pub(in crate::nt) frame: &'a SyscallFrame,
    pub(in crate::nt) process: KArc<Process>,
}

impl Call<'_> {
    /// Argument `i` (0-based), where the architecture's ABI has it
    /// (`abi::syscall_arg`; x64: r10, rdx, r8, r9, then the user stack).
    pub(in crate::nt) fn arg(&self, i: usize) -> Result<u64, NtStatus> {
        Ok(match super::abi::syscall_arg(self.process.guest, self.frame, i) {
            ArgSlot::Value(v) => v,
            ArgSlot::Stack(addr) => {
                self.process.read_u64(addr).map_err(|_| NtStatus::ACCESS_VIOLATION)?
            }
        })
    }
}

impl Call<'_> {
    pub(in crate::nt) fn read_u64(&self, addr: u64) -> Result<u64, NtStatus> {
        self.process.read_u64(addr).map_err(|_| NtStatus::ACCESS_VIOLATION)
    }

    fn write_u64(&self, addr: u64, value: u64) -> Result<(), NtStatus> {
        self.process.write_u64(addr, value).map_err(|_| NtStatus::ACCESS_VIOLATION)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, NtStatus> {
        let mut v = [0u8; 4];
        self.process.read(addr, &mut v).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        Ok(u32::from_le_bytes(v))
    }

    fn write_u32(&self, addr: u64, value: u32) -> Result<(), NtStatus> {
        self.process.write(addr, &value.to_le_bytes()).map_err(|_| NtStatus::ACCESS_VIOLATION)
    }

    /// Looks up a handle in the current process.
    fn handle(&self, h: Handle) -> Result<HandleEntry, NtStatus> {
        match h {
            Handle::CURRENT_PROCESS => {
                let object = KObject::new(ObjectBody::Process(self.process.clone()))
                    .map_err(|_| NtStatus::NO_MEMORY)?;
                Ok(HandleEntry { object, access: PROCESS_ALL_ACCESS, attributes: 0 })
            }
            Handle::CURRENT_THREAD => {
                let object = thread::current().ok_or(NtStatus::INVALID_HANDLE)?;
                Ok(HandleEntry { object, access: THREAD_ALL_ACCESS, attributes: 0 })
            }
            _ => self.process.handles.lock().get(h).ok_or(NtStatus::INVALID_HANDLE),
        }
    }

    /// Reads an optional `PLARGE_INTEGER` timeout. A call reissued after a
    /// kernel handover keeps the deadline it had (invariant 2: the user's
    /// relative timeout is not started again).
    fn timeout(&self, ptr: u64) -> Result<Timeout, NtStatus> {
        if let Some(deadline) = thread::take_restart_deadline() {
            return Ok(deadline.map_or(Timeout::Infinite, Timeout::Tick));
        }
        let value = if ptr == 0 { None } else { Some(self.read_u64(ptr)? as i64) };
        Ok(Timeout::from_nt(value))
    }

    /// A timeout in milliseconds passed by value (gala's window waits;
    /// `u32::MAX`: INFINITE), kept across a kernel handover as `timeout`
    /// keeps a `PLARGE_INTEGER` one.
    fn timeout_ms(&self, ms: u32) -> Timeout {
        if let Some(deadline) = thread::take_restart_deadline() {
            return deadline.map_or(Timeout::Infinite, Timeout::Tick);
        }
        if ms == u32::MAX {
            Timeout::from_nt(None)
        } else {
            Timeout::from_nt(Some(-(i64::from(ms) * 10_000)))
        }
    }

    /// The process a process handle names (the current process for
    /// NtCurrentProcess()), if the handle grants `access`.
    fn dup_process(&self, h: u64, access: u32) -> Result<KArc<Process>, NtStatus> {
        if Handle(h) == Handle::CURRENT_PROCESS {
            return Ok(self.process.clone());
        }
        let entry = self.handle(Handle(h))?;
        match &entry.object.body {
            ObjectBody::Process(p) => {
                entry.require(access)?;
                Ok(p.clone())
            }
            _ => Err(NtStatus::OBJECT_TYPE_MISMATCH),
        }
    }

    /// Only the current process can be targeted so far.
    fn check_current_process(&self, handle: Handle) -> Result<(), NtStatus> {
        if handle == Handle::CURRENT_PROCESS { Ok(()) } else { Err(NtStatus::INVALID_HANDLE) }
    }
}

/// Evaluates a `Result<_, NtStatus>`, returning the error status.
macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(status) => return status,
        }
    };
}

macro_rules! arg {
    ($call:expr, $i:expr) => {
        match $call.arg($i) {
            Ok(v) => v,
            Err(status) => return status,
        }
    };
}

fn dispatch(frame: &mut SyscallFrame) {
    // Compiled twice, so that the path nobody measures has no marks in it.
    if crate::callcosts::armed() { serve::<true>(frame) } else { serve::<false>(frame) }
}

fn serve<const COSTS: bool>(frame: &mut SyscallFrame) {
    let mut path = Path::<COSTS>::start();
    let number = frame.number() as u32;
    let Some(me) = thread::current() else {
        panic!("syscall {number:#x} from a thread without a process");
    };
    let ObjectBody::Thread(t) = &me.body else { unreachable!("thread objects are threads") };
    let process = t.process.clone();
    path.mark(Part::Caller);
    let index = index_of(number);
    let service = index.and_then(|i| TABLE.get(i));
    let waits = index.is_some_and(|i| WAITS[i]);
    path.mark(Part::Lookup);
    // The clock is read once here and once when the service is done: for
    // the flight recorder's two records, the call's time and the thread's
    // time in the kernel.
    let started = platform::enter_kernel();
    crate::flight::record_at(
        started,
        crate::flight::Kind::Syscall,
        u64::from(number) | (process.id << 32),
        t.id,
    );
    let mut call = Call { frame, process };
    // The registers as the call was made: its arguments where the ABI
    // put them (ARM64's first is x0, which `caller_regs` sets to the
    // result), for the thread dump and a restart.
    thread::entered_syscall(t, number, &call.frame.return_regs());
    // A wait may never return: its event is written when it starts too
    // ("wait", status 0), so a thread blocked for good shows in the log.
    if waits
        && let Some(&(_, name, argc, _)) = service
        && crate::events::enabled(crate::events::Category::Syscall)
        && crate::events::syscall_pid_wanted(call.process.id)
    {
        syscall_event(&call, number, Some((name, argc)), NtStatus::SUCCESS, started, "wait");
    }
    // `stack_at=`: who called this service, while the stack is still
    // the caller's (nt::stack_at).
    if super::stack_at::armed()
        && let Some(&(_, name, ..)) = service
    {
        super::stack_at::on_call(&call, name);
    }
    // `events_from=call:<service>`: the stream opens at the first such
    // call, which is a place in the program's own run and not a second
    // of the clock (crate::events). The armed check is one relaxed load,
    // and it is false for every run that did not ask for the form.
    if crate::events::start_call_armed()
        && let Some(&(_, name, ..)) = service
        && crate::events::syscall_pid_wanted(call.process.id)
    {
        crate::events::note_call(name);
    }
    path.mark(Part::Before);
    let status = match service {
        Some((.., handler)) => handler(&mut call),
        None => {
            warn!(
                "{}: unimplemented system service {number:#x} (dispatcher {DISPATCHER}, \
                 personality {})",
                call.process.name, call.process.personality
            );
            super::ledger::record("?", "unknown service", u64::from(number));
            NtStatus::INVALID_SYSTEM_SERVICE
        }
    };
    path.mark(if waits { Part::Wait } else { Part::Service });
    thread::left_syscall(t);
    // A special user APC runs on the way back to user mode, whatever the
    // call was (QueueUserAPC2). A wait that ended with STATUS_USER_APC has
    // delivered one already, in `deliver_apc_after`.
    if status != NtStatus::USER_APC && thread::has_special_user_apc(t) {
        super::abi::deliver_special_apc(&call, status);
    }
    let mut ended = platform::leave_kernel();
    crate::flight::record_at(
        ended,
        crate::flight::Kind::SyscallDone,
        u64::from(number) | (t.id << 32),
        u64::from(status.0),
    );
    // C:'s changes are written back lazily; a writer past the dirty limit
    // writes back here (throttling), which is time of its call.
    if super::persist::to_do_after_call() {
        platform::enter_kernel();
        super::persist::after_call();
        ended = platform::leave_kernel();
    }
    path.mark(Part::After);
    super::stats::called(index, ended.saturating_sub(started));
    // Unsupported requests go to the missing-features ledger.
    if let Some(&(_, name, ..)) = service {
        match status {
            // (NtQueryInformationToken records its own: a primary token's
            // TokenImpersonationLevel is an answer, not a gap.)
            NtStatus::INVALID_INFO_CLASS if name != "NtQueryInformationToken" => {
                let class = super::ledger::class_argument(name)
                    .and_then(|i| call.arg(i).ok())
                    .map_or(u64::MAX, |c| c & 0xffff_ffff);
                super::ledger::record(name, "info class", class);
            }
            NtStatus::NOT_IMPLEMENTED => super::ledger::record(name, "not implemented", 0),
            _ => {}
        }
    }
    if crate::events::enabled(crate::events::Category::Syscall)
        && crate::events::syscall_pid_wanted(call.process.id)
    {
        syscall_event(
            &call,
            number,
            service.map(|&(_, name, argc, _)| (name, argc)),
            status,
            started,
            "syscall",
        );
    }
    if TRACE.load(Ordering::Relaxed) {
        trace(&call, number, service.map(|&(_, name, argc, _)| (name, argc)), status);
    }
    frame.set_result(u64::from(status.0));
    path.mark(Part::Count);
}

/// Set by the `trace` kernel command-line flag: log every system call.
static TRACE: AtomicBool = AtomicBool::new(false);

/// Whether the `trace` flag is on (system calls and user faults logged).
pub fn tracing() -> bool {
    TRACE.load(Ordering::Relaxed)
}

pub fn set_trace(on: bool) {
    TRACE.store(on, Ordering::Relaxed);
}

/// The most arguments a service in `TABLE` takes.
const MAX_ARGS: usize = 14;

/// How much of a named object's name an event carries.
const ON_NAME: usize = 64;

/// Where the handle of the object a call acts on is: one of its
/// arguments, or the first entry of the array an argument points to (a
/// multiple wait, whose handles are in the program's memory).
enum Acts {
    Arg(usize),
    Array(usize),
}

/// Which argument holds the handle of the object this call waits on
/// (`event` "wait", written when the wait starts) or signals (its
/// finished call), or None where it acts on no object the stream names.
/// One list, so that what the stream can be asked is one thing to read
/// and one thing to add to.
fn acts_on(name: &str, event: &str) -> Option<Acts> {
    if event == "wait" {
        return Some(match name {
            "NtWaitForMultipleObjects" | "NtWaitForMultipleObjects32" => Acts::Array(1),
            "NtSignalAndWaitForSingleObject" => Acts::Arg(1),
            _ => Acts::Arg(0),
        });
    }
    match name {
        "NtSetEvent"
        | "NtSetEventBoostPriority"
        | "NtClearEvent"
        | "NtResetEvent"
        | "NtPulseEvent"
        | "NtReleaseSemaphore"
        | "NtReleaseMutant"
        | "NtSignalAndWaitForSingleObject" => Some(Acts::Arg(0)),
        _ => None,
    }
}

/// The `syscall` event for a finished call (unreadable arguments: null).
fn syscall_event(
    call: &Call<'_>,
    number: u32,
    service: Option<(&str, usize)>,
    status: NtStatus,
    started: u64,
    event: &str,
) {
    let (name, argc) = service.unwrap_or(("?", 0));
    // What the event takes from the program's memory is read here, before
    // the event is written: writing one holds the debug console's lock,
    // and a read whose page is not there waits for the disk
    // (`sync::lockdep::none_held_at_user_memory`).
    let mut args = [None; MAX_ARGS];
    for (i, slot) in args.iter_mut().enumerate().take(argc.min(MAX_ARGS)) {
        *slot = call.arg(i).ok();
    }
    struct Args([Option<u64>; MAX_ARGS], usize);
    impl fmt::Display for Args {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for i in 0..self.1 {
                if i > 0 {
                    f.write_str(",")?;
                }
                match self.0.get(i).copied().flatten() {
                    Some(v) => write!(f, "{v}")?,
                    None => f.write_str("null")?,
                }
            }
            Ok(())
        }
    }
    // The calling thread (kept per CPU: no search of the thread table).
    let tid = crate::events::current_client();
    // What the call acted on, named: the object's type and identity (its
    // address, the same in every process), the handle it was given, and
    // the name it has in the namespace where it has one. A wait names
    // what it waits on (the first object, for several) and a call that
    // signals one names what it signals, which is what makes a wait that
    // never ends answerable -- the call that should have signalled that
    // `oid` is in the stream beside it, or no call is, which is the
    // answer. Read here, before the event is written, because the handle
    // table and the object's name have locks of their own and writing an
    // event holds the debug console's
    // (`sync::lockdep::none_held_at_user_memory`).
    let on = acts_on(name, event)
        .and_then(|acts| match acts {
            Acts::Arg(i) => call.arg(i).ok(),
            Acts::Array(i) => call.arg(i).and_then(|a| call.read_u64(a)).ok(),
        })
        .and_then(|handle| {
            let entry = call.process.handles.lock().get(super::object::Handle(handle))?;
            let (mut name, mut len) = ([0u16; ON_NAME], 0);
            if let Some(named) = entry.object.name.lock().as_ref() {
                len = named.name.len().min(ON_NAME);
                name[..len].copy_from_slice(&named.name[..len]);
            }
            Some(On {
                type_name: entry.object.type_name(),
                oid: &*entry.object as *const _ as usize,
                handle,
                name,
                len,
            })
        });
    /// What a call acted on, as the event carries it. The name is copied
    /// rather than borrowed because it is read under the object's own
    /// lock, which is not held while the event is written.
    struct On {
        type_name: &'static str,
        oid: usize,
        handle: u64,
        name: [u16; ON_NAME],
        len: usize,
    }
    struct Acted(Option<On>);
    impl fmt::Display for Acted {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let Some(on) = &self.0 else { return Ok(()) };
            let (type_name, oid) = (on.type_name, on.oid);
            write!(f, r#","obj":"{type_name}","oid":{oid}"#)?;
            if on.len != 0 {
                write!(f, r#","on":{}"#, crate::events::Utf16(&on.name[..on.len]))?;
            }
            write!(f, r#","h":{}"#, on.handle)
        }
    }
    crate::events::emit(
        crate::events::Category::Syscall,
        event,
        format_args!(
            r#""pid":{},"tid":{tid},"nr":{number},"name":{}{},"args":[{}],"status":{},"ns":{}"#,
            call.process.id,
            crate::events::Str(name),
            Acted(on),
            Args(args, argc),
            status.0,
            crate::flight::now_ns().saturating_sub(started)
        ),
    );
}

/// Logs one finished system call (arguments as passed; unreadable stack
/// arguments show as `?`).
fn trace(call: &Call<'_>, number: u32, service: Option<(&str, usize)>, status: NtStatus) {
    let mut args = [None; 12];
    let (name, argc) = service.unwrap_or(("", 0));
    for (i, slot) in args.iter_mut().enumerate().take(argc) {
        *slot = Some(call.arg(i).ok());
    }
    let tid = thread::current().and_then(|t| match &t.body {
        ObjectBody::Thread(t) => Some(t.id),
        _ => None,
    });
    let line = TraceLine {
        pid: call.process.id,
        tid: tid.unwrap_or(0),
        number,
        name,
        args: &args,
        status,
    };
    kprintln!("{line}");
}

/// One trace line: `trace: pid P tid T NtName(arg, ...) -> 0xSTATUS`.
pub struct TraceLine<'a> {
    pub pid: u64,
    pub tid: u64,
    pub number: u32,
    /// Empty for an unknown service.
    pub name: &'a str,
    /// `Some(None)` is an argument that could not be read.
    pub args: &'a [Option<Option<u64>>],
    pub status: NtStatus,
}

impl fmt::Display for TraceLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "trace: pid {} tid {} ", self.pid, self.tid)?;
        if self.name.is_empty() {
            write!(f, "service {:#x}(", self.number)?;
        } else {
            write!(f, "{}(", self.name)?;
        }
        for (i, arg) in self.args.iter().flatten().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            match arg {
                Some(v) => write!(f, "{v:#x}")?,
                None => f.write_str("?")?,
            }
        }
        write!(f, ") -> {:#010x}", self.status.0)
    }
}

/// This dispatcher's name in logs ("unknown system call", the platform's
/// registration line).
pub const DISPATCHER: &str = "nt::syscalls";

pub fn init() {
    platform::set_syscall_handler(platform::Personality::Nt, DISPATCHER, dispatch);
}

/// NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
///             Buffer, Length, ByteOffset, Key)
fn nt_write_file(call: &mut Call<'_>) -> NtStatus {
    let handle = Handle(arg!(call, 0));
    let io_status = arg!(call, 4);
    let buffer = arg!(call, 5);
    let length = arg!(call, 6) as u32;
    let entry = tri!(call.handle(handle));
    if let ObjectBody::File(file) = &entry.object.body {
        let offset_ptr = arg!(call, 7);
        let apc = tri!(io_apc(call, io_status));
        let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
        let status = file_write(call, &entry, file, io_status, buffer, length, offset_ptr);
        finish_io(&entry.object, event.as_ref(), apc, status);
        post_completion(call, file, io_status, status);
        return status;
    }
    if let ObjectBody::Pipe(end) = &entry.object.body {
        return pipe_io(call, &entry, end, io_status, buffer, length, true);
    }
    if let ObjectBody::Disk(disk) = &entry.object.body {
        let offset_ptr = arg!(call, 7);
        return disk_io(call, &entry, disk, io_status, buffer, length, offset_ptr, true);
    }
    if let ObjectBody::SerialFile(port) = &entry.object.body {
        return serial_io(call, &entry, port, io_status, buffer, length, true);
    }
    if let ObjectBody::Null(_) = &entry.object.body {
        tri!(call.write_iosb(io_status, NtStatus::SUCCESS, u64::from(length)));
        return NtStatus::SUCCESS;
    }
    if !matches!(entry.object.body, ObjectBody::ConsoleOutput) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let mut chunk = [0u8; 256];
    let mut done = 0u64;
    while done < u64::from(length) {
        let n = (u64::from(length) - done).min(chunk.len() as u64) as usize;
        if call.process.read(buffer + done, &mut chunk[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        // A pseudo console's output goes to its terminal only (an ssh
        // session's would interleave with the log); `conpty=trace` logs it.
        let session = call.process.console();
        let pseudo = session.as_ref().is_some_and(|s| s.pseudo);
        if !pseudo {
            console::write_bytes(call.process.id, &chunk[..n]);
        }
        // A console window's session sees it too.
        if let Some(session) = &session
            && let Some(event) = session.write(&chunk[..n])
        {
            wait::set_signal(&event, 1);
        }
        done += n as u64;
    }
    tri!(call.write_iosb(io_status, NtStatus::SUCCESS, done));
    NtStatus::SUCCESS
}

/// NtReadFile/NtWriteFile on a pipe end. A write completes once all of
/// it is in the pipe; a read on a synchronous end waits for data, on an
/// asynchronous one it may pend (see nt/pipe.rs). The event, the end
/// itself and (asynchronous ends) the completion port and APC report it.
fn pipe_io(
    call: &Call<'_>,
    entry: &HandleEntry,
    end: &super::pipe::PipeEnd,
    iosb: u64,
    buffer: u64,
    length: u32,
    write: bool,
) -> NtStatus {
    let needed = if write { file::FILE_WRITE_DATA } else { file::FILE_READ_DATA };
    if entry.access & needed == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let request = tri!(pipe_request(call, end, event.clone(), iosb, buffer, length));
    let outcome = if write {
        let mut data = Vec::new();
        if data.try_reserve_exact(length as usize).is_err() {
            return NtStatus::NO_MEMORY;
        }
        data.resize(length as usize, 0);
        if call.process.read(buffer, &mut data).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        // An asynchronous end's write that does not fit pends instead of
        // blocking its thread (Chromium writes to its children on its IO
        // thread); a synchronous end's waits for room.
        if end.synchronous {
            match end.write(&data) {
                Ok(()) => (NtStatus::SUCCESS, data.len() as u64, Vec::new()),
                Err(e) => (e, 0, Vec::new()),
            }
        } else {
            match end.write_async(&data, request.clone()) {
                Ok(None) => return NtStatus::PENDING,
                Ok(Some(n)) => (NtStatus::SUCCESS, n as u64, Vec::new()),
                Err(e) => (e, 0, Vec::new()),
            }
        }
    } else {
        match end.read(length as usize, Some(request.clone())) {
            Ok(super::pipe::Outcome::Pending) => return NtStatus::PENDING,
            Ok(super::pipe::Outcome::Done(status, data)) => (status, data.len() as u64, data),
            Err(e) => (e, 0, Vec::new()),
        }
    };
    pipe_finish(call, entry, end, request, event.as_ref(), outcome)
}

/// Reports a pipe request that completed in its call: through the
/// completion port and APC too on an asynchronous end (not for errors).
fn pipe_finish(
    call: &Call<'_>,
    entry: &HandleEntry,
    end: &super::pipe::PipeEnd,
    request: super::notify::Request,
    event: Option<&ObjectRef>,
    (status, done, data): (NtStatus, u64, Vec<u8>),
) -> NtStatus {
    if !end.synchronous && status.0 < 0xc000_0000 {
        let mut request = request;
        // FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: no packet for an I/O that
        // completed in its call.
        if end.modes.load(core::sync::atomic::Ordering::Acquire) & 1 != 0 {
            request.port = None;
        }
        // Writes copied nothing out; reads hand their bytes over here.
        if data.is_empty() && done > 0 {
            super::notify::complete_count(request, status, done);
        } else {
            super::notify::complete(request, status, &data);
        }
        return status;
    }
    if status.0 >= 0xc000_0000 {
        // A request that fails in its call (STATUS_PIPE_CONNECTED for a
        // client already there, STATUS_PIPE_BROKEN, ...) is only its
        // return value, as in NT: no status block written, the caller's
        // event left alone, no completion packet (asyncio sets the event
        // itself after ERROR_PIPE_CONNECTED, then asks
        // GetOverlappedResult). The file object is signaled again, as
        // start_io left it unsignaled.
        wait::set_signal(&entry.object, 1);
        return status;
    }
    if !data.is_empty() && call.process.write(request.buffer, &data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    finish_io(&entry.object, event, None, status);
    tri!(call.write_iosb(request.iosb, status, done));
    status
}

/// The request of an I/O on pipe end `end` (arguments as NtReadFile's:
/// ApcRoutine 2, ApcContext 3).
fn pipe_request(
    call: &Call<'_>,
    end: &super::pipe::PipeEnd,
    event: Option<ObjectRef>,
    iosb: u64,
    buffer: u64,
    length: u32,
) -> Result<super::notify::Request, NtStatus> {
    let routine = call.arg(2)?;
    // On a synchronous end as on an asynchronous one, as for files (the
    // I/O manager queues it at completion whatever the handle's mode).
    let apc = if routine == 0 {
        None
    } else {
        let apc = thread::UserApc::new(routine, [call.arg(3)?, iosb, 0], false);
        thread::current().map(|t| (t, apc))
    };
    super::notify::Request {
        process: call.process.clone(),
        iosb,
        buffer,
        length,
        event,
        port: end.completion.lock().clone(),
        apc_context: call.arg(3)?,
        apc,
        // FILE_SKIP_SET_EVENT_ON_HANDLE: the end's own signal is left alone.
        file_signal: if end.modes.load(core::sync::atomic::Ordering::Acquire) & 2 != 0 {
            KArc::try_new(Dispatcher::new(0)).map_err(|_| NtStatus::NO_MEMORY)?
        } else {
            end.dispatcher.clone()
        },
        done: None,
        reserved: None,
    }
    .reserve()
}

/// NtClose(Handle)
fn nt_close(call: &mut Call<'_>) -> NtStatus {
    let handle = Handle(arg!(call, 0));
    // The process's window station and its threads' desktop handles
    // (nt::winsta) stay open while in use, as on Windows.
    if call.process.ui.holds(handle.0) {
        return NtStatus::HANDLE_NOT_CLOSABLE;
    }
    let closed = call.process.handles.lock().close_unprotected(handle);
    let entry = tri!(closed);
    let was_process = matches!(entry.object.body, ObjectBody::Process(_) | ObjectBody::Thread(_));
    drop(entry);
    if was_process {
        // Perhaps the last reference to an exited process (a thread holds
        // its process): free it now.
        process::prune();
    }
    NtStatus::SUCCESS
}

/// NtCompareObjects(FirstObjectHandle, SecondObjectHandle): SUCCESS if
/// both handles refer to the same object, STATUS_NOT_SAME_OBJECT if not.
fn nt_compare_objects(call: &mut Call<'_>) -> NtStatus {
    let first = tri!(call.handle(Handle(arg!(call, 0)))).object.clone();
    let second = tri!(call.handle(Handle(arg!(call, 1)))).object.clone();
    if KArc::ptr_eq(&first, &second) { NtStatus::SUCCESS } else { NtStatus::NOT_SAME_OBJECT }
}

/// The threads of the process `handle` names (PROCESS_SUSPEND_RESUME),
/// the calling thread left out (a process suspending itself goes on
/// running the call).
fn process_threads_for_suspend(call: &Call<'_>, handle: u64) -> Result<Vec<ObjectRef>, NtStatus> {
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    let entry = call.handle(Handle(handle))?;
    let object = entry.require(PROCESS_SUSPEND_RESUME)?;
    let ObjectBody::Process(p) = &object.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let mut threads = p.threads().map_err(|_| NtStatus::NO_MEMORY)?;
    if let Some(me) = thread::current() {
        threads.retain(|t| !KArc::ptr_eq(t, &me));
    }
    Ok(threads)
}

/// NtSuspendProcess(ProcessHandle): suspends every thread of the process
/// (threads already ending are left alone).
fn nt_suspend_process(call: &mut Call<'_>) -> NtStatus {
    for t in tri!(process_threads_for_suspend(call, arg!(call, 0))) {
        let _ = thread::suspend(&t);
    }
    NtStatus::SUCCESS
}

/// NtResumeProcess(ProcessHandle): resumes every thread of the process
/// once.
fn nt_resume_process(call: &mut Call<'_>) -> NtStatus {
    for t in tri!(process_threads_for_suspend(call, arg!(call, 0))) {
        thread::resume(&t);
    }
    NtStatus::SUCCESS
}

/// NtTerminateProcess(ProcessHandle, ExitStatus)
fn nt_terminate_process(call: &mut Call<'_>) -> NtStatus {
    let handle = Handle(arg!(call, 0));
    let status = NtStatus(arg!(call, 1) as u32);
    if handle == Handle(0) || handle == Handle::CURRENT_PROCESS {
        ctrl_exit_ordered(call);
    }
    if handle == Handle(0) {
        // NULL: terminate every other thread of the current process.
        process::terminate(&call.process, status, false);
        return NtStatus::SUCCESS;
    }
    if handle == Handle::CURRENT_PROCESS {
        // Ending one's own process never returns on Windows, so it must
        // not fail: no object for the pseudo-handle (an allocation failure
        // there once returned STATUS_NO_MEMORY to an exiting program).
        process::terminate(&call.process, status, true);
        return NtStatus::SUCCESS;
    }
    let entry = tri!(call.handle(handle));
    let object = tri!(entry.require(PROCESS_TERMINATE));
    let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if p.id != call.process.id && p.exit_status().is_none() {
        // Who ended whom (Task Manager's End task, `gala kill`, a job's
        // owner): the ended process's own exit line does not say.
        crate::info!(
            "process: pid {} ({}) terminates pid {} ({}) with status {:#010x}",
            call.process.id,
            call.process.name,
            p.id,
            p.name,
            status.0
        );
        crate::events::emit(
            crate::events::Category::Process,
            "process terminate",
            format_args!(r#""by":{},"pid":{},"status":{}"#, call.process.id, p.id, status.0),
        );
    }
    // Includes the caller if it belongs to `p`; it exits on its way out.
    process::terminate(p, status, true);
    NtStatus::SUCCESS
}

/// NtOpenProcess(*ProcessHandle, DesiredAccess, ObjectAttributes, ClientId):
/// the process with CLIENT_ID.UniqueProcess (or, if that is 0, the
/// process of UniqueThread); STATUS_INVALID_CID if there is none. The
/// open is checked against the process's descriptor (its token's default
/// DACL and integrity label; SeDebugPrivilege opens any:
/// `security_calls::check_object`).
fn nt_open_process(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs, cid) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    if cid == 0 {
        return NtStatus::INVALID_PARAMETER_MIX;
    }
    let attributes = tri!(call.handle_attributes(attrs));
    let pid = tri!(call.read_u64(cid));
    let tid = tri!(call.read_u64(cid + 8));
    let found = if pid != 0 {
        process::by_id(pid)
    } else if tid != 0 {
        thread::process_of(tid)
    } else {
        None
    };
    let Some(p) = found else { return NtStatus::INVALID_CID };
    let Ok(object) = KObject::new(ObjectBody::Process(p)) else { return NtStatus::NO_MEMORY };
    call.return_opened(out, object, access, attributes)
}

/// NtOpenThread(*ThreadHandle, DesiredAccess, ObjectAttributes, ClientId):
/// a handle to the thread ClientId.UniqueThread names (its process, when
/// ClientId.UniqueProcess is not 0, must be that one): the thread's own
/// object, so waiting on it waits for the thread. STATUS_INVALID_CID for
/// a thread that does not exist (or not in that process). Checked as
/// NtOpenProcess is, against the thread's descriptor.
fn nt_open_thread(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs, cid) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    if cid == 0 {
        return NtStatus::INVALID_PARAMETER_MIX;
    }
    let attributes = tri!(call.handle_attributes(attrs));
    let pid = tri!(call.read_u64(cid));
    let tid = tri!(call.read_u64(cid + 8));
    let Some(object) = thread::object_by_id(tid) else { return NtStatus::INVALID_CID };
    if pid != 0 && thread::process_of(tid).is_none_or(|p| p.id != pid) {
        return NtStatus::INVALID_CID;
    }
    call.return_opened(out, object, access, attributes)
}

/// PROCESS_VM_OPERATION: what changing another process's memory needs.
const PROCESS_VM_OPERATION: u32 = 0x0008;

/// NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits,
///                         *RegionSize, AllocationType, Protect)
/// (another process's with PROCESS_VM_OPERATION, as VirtualAllocEx)
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;

/// NtReadVirtualMemory/NtWriteVirtualMemory: copies between the caller's
/// memory and process `ProcessHandle`'s (PROCESS_VM_READ / PROCESS_VM_WRITE),
/// 4 KiB at a time; *NumberOfBytes (optional) gets how much was copied.
/// A copy that stops part of the way is STATUS_PARTIAL_COPY, one that
/// copies nothing STATUS_ACCESS_VIOLATION.
fn copy_virtual_memory(call: &mut Call<'_>, write: bool) -> NtStatus {
    let access = if write { PROCESS_VM_WRITE } else { PROCESS_VM_READ };
    let target = tri!(call.dup_process(arg!(call, 0), access));
    let (base, buffer, size, done_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    let mut chunk = [0u8; 4096];
    let mut done = 0u64;
    // A process that has exited has given its address space up
    // (process::release_space), so nothing can be copied: Windows'
    // ReadProcessMemory through a handle held past the exit fails with
    // ERROR_PARTIAL_COPY having copied nothing (measured on 11 26100),
    // which is this status, not the STATUS_ACCESS_VIOLATION of an
    // unreadable address in a process that is still there.
    let gone = target.space_now().is_none();
    let mut status = if gone { NtStatus::PARTIAL_COPY } else { NtStatus::SUCCESS };
    while !gone && done < size {
        let n = (size - done).min(4096) as usize;
        let ok = if write {
            call.process.read(buffer + done, &mut chunk[..n]).is_ok()
                && target.write(base + done, &chunk[..n]).is_ok()
        } else {
            target.read(base + done, &mut chunk[..n]).is_ok()
                && call.process.write(buffer + done, &chunk[..n]).is_ok()
        };
        if !ok {
            status = if done == 0 { NtStatus::ACCESS_VIOLATION } else { NtStatus::PARTIAL_COPY };
            break;
        }
        done += n as u64;
    }
    if done_ptr != 0 {
        tri!(call.write_u64(done_ptr, done));
    }
    status
}

fn nt_read_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    copy_virtual_memory(call, false)
}

fn nt_write_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    copy_virtual_memory(call, true)
}

fn nt_allocate_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    let target = tri!(call.dup_process(arg!(call, 0), PROCESS_VM_OPERATION));
    let (base_ptr, zero_bits, size_ptr) = (arg!(call, 1), arg!(call, 2), arg!(call, 3));
    let (kind, protect) = (arg!(call, 4) as u32, arg!(call, 5) as u32);
    let base = tri!(call.read_u64(base_ptr));
    let size = tri!(call.read_u64(size_ptr));
    if zero_bits > 53 {
        return NtStatus::INVALID_PARAMETER_3;
    }
    if vad::access_of(protect).is_ok_and(|a| a.execute) && !mitigation::may_make_code(&call.process)
    {
        return no_new_code(call, format_args!("allocating {size:#x} bytes to run from"));
    }
    // TODO: honour ZeroBits (address limit) when non-zero.
    let (base, size) = tri!(vm::allocate(&target, base, size, kind, protect));
    tri!(call.write_u64(base_ptr, base));
    tri!(call.write_u64(size_ptr, size));
    NtStatus::SUCCESS
}

/// The caller's process gave up making code (nt::mitigation): it is kept
/// from `what`.
fn no_new_code(call: &Call<'_>, what: core::fmt::Arguments<'_>) -> NtStatus {
    mitigation::refused(&call.process, mitigation::DYNAMIC_CODE, what);
    NtStatus::DYNAMIC_CODE_BLOCKED
}

/// NtFreeVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, FreeType)
fn nt_free_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    let target = tri!(call.dup_process(arg!(call, 0), PROCESS_VM_OPERATION));
    let (base_ptr, size_ptr, free_type) = (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32);
    let base = tri!(call.read_u64(base_ptr));
    let size = tri!(call.read_u64(size_ptr));
    let by = vad::By::User {
        at: super::abi::stub_return_address(&call.process, &caller_regs(call)).unwrap_or(0),
        pid: call.process.id,
    };
    let (base, size) = tri!(vm::free(&target, base, size, free_type, by));
    tri!(call.write_u64(base_ptr, base));
    tri!(call.write_u64(size_ptr, size));
    NtStatus::SUCCESS
}

/// NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *NumberOfBytes,
///                        NewProtect, *OldProtect)
fn nt_protect_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    let target = tri!(call.dup_process(arg!(call, 0), PROCESS_VM_OPERATION));
    let (base_ptr, size_ptr) = (arg!(call, 1), arg!(call, 2));
    let (new, old_ptr) = (arg!(call, 3) as u32, arg!(call, 4));
    let base = tri!(call.read_u64(base_ptr));
    let size = tri!(call.read_u64(size_ptr));
    let new_code = mitigation::may_make_code(&call.process);
    let (old, base, size) = match vm::protect(&target, base, size, new, new_code) {
        Err(NtStatus::DYNAMIC_CODE_BLOCKED) => {
            return no_new_code(call, format_args!("protection {new:#x} at {base:#x}"));
        }
        r => tri!(r),
    };
    tri!(call.write_u64(base_ptr, base));
    tri!(call.write_u64(size_ptr, size));
    tri!(call.write_u32(old_ptr, old));
    NtStatus::SUCCESS
}

/// NtFlushInstructionCache(ProcessHandle, BaseAddress, Length): code in
/// the process changed in a way its processor's instruction fetch may not
/// see by itself. What caches code for a process is the platform's
/// (`UserSpace::flush_code`: the x64 JIT's translations on the aarch64
/// kernel); a NULL BaseAddress or a zero Length is the whole process.
fn nt_flush_instruction_cache(call: &mut Call<'_>) -> NtStatus {
    let target = tri!(call.dup_process(arg!(call, 0), PROCESS_VM_WRITE));
    let (base, length) = (arg!(call, 1), arg!(call, 2));
    if let Some(space) = target.space_now() {
        space.lock().flush_code(base, length);
    }
    NtStatus::SUCCESS
}

const MEMORY_BASIC_INFORMATION: u64 = 0;
const MEMORY_MAPPED_FILENAME_INFORMATION: u64 = 2;

/// MemoryMappedFilenameInformation: a UNICODE_STRING followed by the NT
/// path of the file mapped at `addr` (a section view or the executable).
fn query_mapped_file_name(
    call: &Call<'_>,
    addr: u64,
    buffer: u64,
    length: u64,
    ret_ptr: u64,
) -> NtStatus {
    let name = match section::mapped_file_name(&call.process, addr) {
        Some(name) => tri!(name),
        None => {
            let (base, size) = call.process.image;
            if !(base..base + size).contains(&addr) {
                return NtStatus::INVALID_ADDRESS;
            }
            tri!(call.process.image_nt_path())
        }
    };
    // As the process whose view it is sees the file (nt::sysview).
    let mut name = name;
    super::sysview::shown(call.process.guest, &mut name);
    let bytes = name.len() * 2;
    let needed = 16 + bytes + 2;
    if ret_ptr != 0 {
        tri!(call.write_u64(ret_ptr, needed as u64));
    }
    if (length as usize) < needed {
        return NtStatus::BUFFER_OVERFLOW;
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(needed).is_err() {
        return NtStatus::NO_MEMORY;
    }
    out.resize(needed, 0u8);
    out[0..2].copy_from_slice(&(bytes as u16).to_le_bytes());
    out[2..4].copy_from_slice(&((bytes + 2) as u16).to_le_bytes());
    out[8..16].copy_from_slice(&(buffer + 16).to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        out[16 + 2 * i..18 + 2 * i].copy_from_slice(&c.to_le_bytes());
    }
    match call.process.write(buffer, &out) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}
const MBI_SIZE: usize = 48;

/// NtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass,
///                      Buffer, Length, *ReturnLength)
/// (another process's with PROCESS_QUERY_LIMITED_INFORMATION, as
/// VirtualQueryEx)
fn nt_query_virtual_memory(call: &mut Call<'_>) -> NtStatus {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let target = tri!(call.dup_process(arg!(call, 0), PROCESS_QUERY_LIMITED_INFORMATION));
    // Nothing to describe once the exit has released the address space
    // (process::release_space): Windows' VirtualQueryEx through such a
    // handle fails with ERROR_ACCESS_DENIED, which this status is.
    tri!(target.live_space());
    let (addr, class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4), arg!(call, 5));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    if class == MEMORY_MAPPED_FILENAME_INFORMATION {
        if !KArc::ptr_eq(&target, &call.process) {
            super::ledger::record("NtQueryVirtualMemory", "another process's file name", class);
            return NtStatus::NOT_SUPPORTED;
        }
        return query_mapped_file_name(call, addr, buffer, length, ret_ptr);
    }
    if class != MEMORY_BASIC_INFORMATION {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if (length as usize) < MBI_SIZE {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let info = tri!(target.vad.lock().query(addr));
    // MEMORY_BASIC_INFORMATION (x64): BaseAddress, AllocationBase,
    // AllocationProtect (u32), PartitionId (u16), pad, RegionSize, State,
    // Protect, Type (u32 each), pad.
    let mut mbi = [0u8; MBI_SIZE];
    mbi[0..8].copy_from_slice(&info.base.to_le_bytes());
    mbi[8..16].copy_from_slice(&info.allocation_base.to_le_bytes());
    mbi[16..20].copy_from_slice(&info.allocation_protect.to_le_bytes());
    mbi[24..32].copy_from_slice(&info.size.to_le_bytes());
    mbi[32..36].copy_from_slice(&info.state.to_le_bytes());
    mbi[36..40].copy_from_slice(&info.protect.to_le_bytes());
    mbi[40..44].copy_from_slice(&info.kind.to_le_bytes());
    if call.process.write(buffer, &mbi).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if ret_ptr != 0 {
        tri!(call.write_u64(ret_ptr, MBI_SIZE as u64));
    }
    NtStatus::SUCCESS
}

const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;
/// sizeof(OBJECT_ATTRIBUTES) on x64.
const OBJECT_ATTRIBUTES_SIZE: u32 = 48;
/// Longest name accepted (UNICODE_STRING lengths are u16 byte counts).
const MAX_NAME_CHARS: usize = 0x7fff;

/// Captured OBJECT_ATTRIBUTES.
struct Attributes {
    root: Option<ObjectRef>,
    /// Empty if there is no name.
    name: Vec<u16>,
    attributes: u32,
}

impl Attributes {
    fn case_insensitive(&self) -> bool {
        self.attributes & OBJ_CASE_INSENSITIVE != 0
    }
}

impl Call<'_> {
    /// Copies a UNICODE_STRING from user memory.
    fn unicode_string(&self, ptr: u64) -> Result<Vec<u16>, NtStatus> {
        let mut header = [0u8; 16];
        self.process.read(ptr, &mut header).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let length = usize::from(u16::from_le_bytes([header[0], header[1]]));
        let maximum = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let buffer = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
        if length % 2 != 0 || length > maximum || length / 2 > MAX_NAME_CHARS {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| NtStatus::NO_MEMORY)?;
        bytes.resize(length, 0u8);
        self.process.read(buffer, &mut bytes).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let mut name = Vec::new();
        name.try_reserve_exact(length / 2).map_err(|_| NtStatus::NO_MEMORY)?;
        for pair in bytes.chunks_exact(2) {
            let _ = name.try_push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        Ok(name)
    }

    /// Captures OBJECT_ATTRIBUTES; a RootDirectory handle must grant
    /// `root_access` on a directory.
    fn object_attributes(
        &self,
        ptr: u64,
        root_access: u32,
    ) -> Result<Option<Attributes>, NtStatus> {
        let Some((root, name, attributes)) = self.raw_object_attributes(ptr)? else {
            return Ok(None);
        };
        let root = match root {
            0 => None,
            h => {
                let entry = self.handle(Handle(h))?;
                let object = entry.require(root_access)?.clone();
                if object.as_directory().is_none() {
                    return Err(NtStatus::OBJECT_TYPE_MISMATCH);
                }
                Some(object)
            }
        };
        Ok(Some(Attributes { root, name, attributes }))
    }

    /// Captures OBJECT_ATTRIBUTES as (RootDirectory handle, name, Attributes).
    fn raw_object_attributes(&self, ptr: u64) -> Result<Option<(u64, Vec<u16>, u32)>, NtStatus> {
        if ptr == 0 {
            return Ok(None);
        }
        let mut raw = [0u8; OBJECT_ATTRIBUTES_SIZE as usize];
        self.process.read(ptr, &mut raw).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let field = |off: usize| u64::from_le_bytes(raw[off..off + 8].try_into().unwrap_or([0; 8]));
        if u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != OBJECT_ATTRIBUTES_SIZE {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let name = match field(16) {
            0 => Vec::new(),
            p => self.unicode_string(p)?,
        };
        Ok(Some((field(8), name, field(24) as u32)))
    }

    /// return_handle for an open of an existing object, after the access
    /// check (docs/SECURITY.md S3).
    fn return_opened(&self, out: u64, object: ObjectRef, access: u32, attributes: u32) -> NtStatus {
        match security_calls::check_object(self, &object, access) {
            Ok(granted) => self.return_handle(out, object, granted, attributes),
            Err(e) => e,
        }
    }

    /// Inserts a handle for `object` and stores its value at `out`.
    fn return_handle(&self, out: u64, object: ObjectRef, access: u32, attributes: u32) -> NtStatus {
        let entry = HandleEntry { access: object.mapping().map(access), object, attributes };
        let inserted = self.process.handles.lock().insert(entry);
        let handle = match inserted {
            Ok(h) => h,
            Err(e) => return e,
        };
        if self.write_u64(out, handle.0).is_err() {
            let closed = self.process.handles.lock().close(handle);
            drop(closed);
            return NtStatus::ACCESS_VIOLATION;
        }
        NtStatus::SUCCESS
    }

    /// Opens the named object described by `attrs_ptr`, checking its type.
    fn open_named(
        &self,
        attrs_ptr: u64,
        is_type: fn(&KObject) -> bool,
    ) -> Result<(NamePin, u32), NtStatus> {
        self.open_named_with(attrs_ptr, is_type, true)
    }

    /// `open_named`; with `follow_final` false a symbolic link named by
    /// the full path is opened itself.
    fn open_named_with(
        &self,
        attrs_ptr: u64,
        is_type: fn(&KObject) -> bool,
        follow_final: bool,
    ) -> Result<(NamePin, u32), NtStatus> {
        let attrs = self
            .object_attributes(attrs_ptr, DIRECTORY_TRAVERSE)?
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        if attrs.name.is_empty() && attrs.root.is_none() {
            return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
        }
        let ci = attrs.case_insensitive();
        // Pinned until the caller's handle exists (`NamePin`).
        let object = namespace::lookup_pinned(attrs.root.as_ref(), &attrs.name, ci, follow_final)?;
        if !is_type(&object) {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        Ok((object, attrs.attributes))
    }
}

/// Handle attribute bits that are kept on the handle.
const HANDLE_ATTRIBUTES: u32 = 0x02; // OBJ_INHERIT

/// NtCreateEvent(*EventHandle, DesiredAccess, ObjectAttributes, EventType,
///               InitialState)
fn nt_create_event(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let kind = match arg!(call, 3) as u32 {
        0 => EventType::Notification,
        1 => EventType::Synchronization,
        // Windows names no parameter here (unlike NtCreateTimer's).
        _ => return NtStatus::INVALID_PARAMETER,
    };
    let initial = arg!(call, 4) as u8 != 0;
    let attrs = tri!(call.object_attributes(attrs_ptr, DIRECTORY_CREATE_OBJECT));
    let event = Event { kind, dispatcher: Dispatcher::new(i32::from(initial)) };
    let Ok(object) = KObject::new(ObjectBody::Event(event)) else { return NtStatus::NO_MEMORY };
    tri!(security_calls::assign_object(call, &object, attrs_ptr));
    // `_pin`: the name stays until the handle exists (`NamePin`).
    let (object, existed, handle_attributes, _pin) = match attrs {
        Some(a) if !a.name.is_empty() || a.root.is_some() => {
            let open_if = a.attributes & OBJ_OPENIF != 0;
            // As `link_new_object`: the directory's rules for a new name.
            if let Ok((dir, false)) =
                namespace::parent(a.root.as_ref(), &a.name, a.case_insensitive())
            {
                tri!(security_calls::may_create_in(call, &dir, &object));
            }
            let (pin, existed) = tri!(namespace::create_pinned(
                a.root.as_ref(),
                &a.name,
                object,
                a.case_insensitive(),
                open_if
            ));
            if existed && !matches!(pin.body, ObjectBody::Event(_)) {
                return NtStatus::OBJECT_TYPE_MISMATCH;
            }
            (pin.clone(), existed, a.attributes & HANDLE_ATTRIBUTES, Some(pin))
        }
        Some(a) => (object, false, a.attributes & HANDLE_ATTRIBUTES, None),
        None => (object, false, 0, None),
    };
    let status = if existed {
        call.return_opened(out, object, access, handle_attributes)
    } else {
        call.return_handle(out, object, access, handle_attributes)
    };
    if status == NtStatus::SUCCESS && existed { NtStatus::OBJECT_NAME_EXISTS } else { status }
}

/// NtOpenEvent(*EventHandle, DesiredAccess, ObjectAttributes)
fn nt_open_event(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) =
        tri!(call.open_named(arg!(call, 2), |o| matches!(o.body, ObjectBody::Event(_))));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtOpenDirectoryObject(*DirectoryHandle, DesiredAccess, ObjectAttributes)
fn nt_open_directory_object(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), |o| o.as_directory().is_some()));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// GalaWindowCreate(x, y, width, height, *title, title_length, *id, style):
/// a hidden top-level window of that outer size on the desktop (gala's own
/// service; its frame is the desktop's; style 1: a frameless popup, all
/// client area); kept whether or not anything shows the desktop.
/// STATUS_NOT_SUPPORTED on a desktop that does not get the input (nt::winsta:
/// a service's, a sandbox's own): the screen never shows it.
fn gala_window_create(call: &mut Call<'_>) -> NtStatus {
    let on = tri!(call.own_desktop());
    if !super::winsta::desktop_of(&on).is_some_and(|d| d.receives_input()) {
        return NtStatus::NOT_SUPPORTED;
    }
    let (x, y) = (arg!(call, 0) as u32 as i32, arg!(call, 1) as u32 as i32);
    let (w, h) = (arg!(call, 2) as u32, arg!(call, 3) as u32);
    let (title_ptr, title_len, out) =
        (arg!(call, 4), (arg!(call, 5) as usize).min(256), arg!(call, 6));
    let style = arg!(call, 7) as u32;
    let mut bytes = [0u8; 512];
    if call.process.read(title_ptr, &mut bytes[..2 * title_len]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut title = [0u16; 256];
    for (i, t) in title[..title_len].iter_mut().enumerate() {
        *t = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
    }
    let owner = call.process.id;
    let (program, k) = super::desktop::program_name(owner);
    let id = tri!(super::desktop::with(&call.process.desk.shell, |d| {
        let id = d.create(owner, x, y, w, h, &title[..title_len], style)?;
        d.set_program(id, owner, &program[..k])?;
        Ok((id, None))
    }));
    tri!(call.write_u32(out, id));
    NtStatus::SUCCESS
}

/// GalaWindowShow(id, show): 0 hides, 1 shows, 2 shows minimized (on the
/// taskbar only: user32's SC_MINIMIZE), 3 shows without activating
/// (ShowWindow's SW_SHOWNOACTIVATE and SW_SHOWNA: the keyboard stays with
/// the active window), 4 makes a shown one the foreground window
/// (SetForegroundWindow), 5 puts it above the others and 6 below them
/// without activating it (SetWindowPos's HWND_TOP and HWND_BOTTOM).
fn gala_window_show(call: &mut Call<'_>) -> NtStatus {
    let (id, show) = (arg!(call, 0) as u32, arg!(call, 1) as u8);
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| {
        let r = match show {
            2 => d.show_minimized(id, owner)?,
            3 => d.show_inactive(id, owner)?,
            4 => d.foreground(id, owner)?,
            5 | 6 => d.restack(id, owner, show == 5)?,
            _ => d.show(id, owner, show != 0)?,
        };
        Ok(((), Some(r)))
    }));
    NtStatus::SUCCESS
}

/// GalaWindowPresent(id, x, y, width, height, *pixels, stride): copies that
/// rectangle of the client area from the caller's 0x00RRGGBB pixels (rows
/// `stride` bytes apart) and shows it. Any process of the desktop may
/// present into any window, as any may draw into any window's DC on
/// Windows (it maps the window's surface first: GalaWindowSurfaceOpen).
fn gala_window_present(call: &mut Call<'_>) -> NtStatus {
    use super::desktop::Rect;
    let id = arg!(call, 0) as u32;
    let r = Rect {
        x: i64::from(arg!(call, 1) as u32 as i32),
        y: i64::from(arg!(call, 2) as u32 as i32),
        w: i64::from(arg!(call, 3) as u32),
        h: i64::from(arg!(call, 4) as u32),
    };
    let (ptr, stride) = (arg!(call, 5), arg!(call, 6) as usize);
    if r.w <= 0
        || r.h <= 0
        || r.w > 4096
        || r.h > 4096
        || stride % 4 != 0
        || stride / 4 < r.w as usize
    {
        return NtStatus::INVALID_PARAMETER;
    }
    // The rows, read from the caller (whole rows of `stride`, the last one
    // only as wide as the rectangle).
    let n = (r.h as usize - 1) * stride / 4 + r.w as usize;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(4 * n).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(4 * n, 0u8);
    if call.process.read(ptr, &mut bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut pixels: Vec<u32> = Vec::new();
    if pixels.try_reserve_exact(n).is_err() {
        return NtStatus::NO_MEMORY;
    }
    pixels.extend(bytes.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok((
        (),
        Some(d.present(id, r, &pixels, stride / 4)?)
    ))));
    NtStatus::SUCCESS
}

/// GalaWindowDestroy(id).
fn gala_window_destroy(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok(((), Some(d.destroy(id, owner)?)))));
    NtStatus::SUCCESS
}

/// GalaWindowListen(EventHandle): the desktop signals this event
/// (EVENT_MODIFY_STATE needed) when input arrives for the calling
/// process's windows.
fn gala_window_listen(call: &mut Call<'_>) -> NtStatus {
    let event = tri!(event_object(call, Handle(arg!(call, 0)), EVENT_MODIFY_STATE));
    // Messages posted from other processes arrive with or without a
    // screen.
    tri!(call.process.desk.windows.listen(call.process.id as u32, event.clone()));
    if super::desktop::screen(&call.process.desk.shell).is_none() {
        return NtStatus::NOT_SUPPORTED;
    }
    tri!(super::desktop::listen(&call.process.desk.shell, call.process.id, event));
    NtStatus::SUCCESS
}

/// GalaWindowPlace(id, x, y, w, h): moves and resizes a window (its outer
/// rectangle).
fn gala_window_place(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let (x, y) = (arg!(call, 1) as u32 as i32, arg!(call, 2) as u32 as i32);
    let (w, h) = (arg!(call, 3) as u32, arg!(call, 4) as u32);
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok((
        (),
        Some(d.place(id, owner, x, y, w, h)?)
    ))));
    NtStatus::SUCCESS
}

/// GalaConsoleHost(id, EventHandle): the caller hosts console session
/// `id` (draws it: gala's conhost.exe); the event is set when output
/// arrives. Another process than the first host is refused.
fn gala_console_host(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let event = tri!(event_object(call, Handle(arg!(call, 1)), EVENT_MODIFY_STATE));
    let Some(session) = super::conhost::find(id) else { return NtStatus::INVALID_PARAMETER };
    if !session.may_use(&call.process) {
        return console_refused(call, id, "host");
    }
    if let Some(e) = tri!(session.set_host(call.process.id, event)) {
        wait::set_signal(&e, 1);
    }
    NtStatus::SUCCESS
}

/// A console session the caller may not host or start a program in
/// (`conhost::Session::may_use`): a `security:` warning and a `console
/// denied` event; STATUS_ACCESS_DENIED.
fn console_refused(call: &Call<'_>, id: u32, what: &str) -> NtStatus {
    crate::warn!(
        "security: pid {} ({}) may not {what} console {id}: not its creator's, its user's or \
         SYSTEM's",
        call.process.id,
        call.process.name
    );
    crate::events::emit(
        crate::events::Category::Console,
        "console denied",
        format_args!(r#""id":{id},"pid":{},"what":"{what}""#, call.process.id),
    );
    NtStatus::ACCESS_DENIED
}

/// The session `id` if the caller hosts it.
fn hosted_session(call: &Call<'_>, id: u32) -> Result<KArc<super::conhost::Session>, NtStatus> {
    let session = super::conhost::find(id).ok_or(NtStatus::INVALID_PARAMETER)?;
    if session.host() != call.process.id {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(session)
}

/// GalaHttpOpen(*Handle, Origin, OriginLength, Message, MessageLength,
/// TimeoutMs): has the host carry an HTTP/1.1 request message for the
/// origin (`https://host:port`), waiting at most TimeoutMs for the
/// response's head; the handle reads the response (GalaHttpRead). With no
/// Handle and no Message, a question: STATUS_SUCCESS if the host carries
/// requests at all (no Origin) or those for Origin (not a loopback host's:
/// `hosthttp::carries`), else STATUS_NOT_SUPPORTED (nt::hosthttp).
fn gala_http_open(call: &mut Call<'_>) -> NtStatus {
    let (out, origin, origin_len) = (arg!(call, 0), arg!(call, 1), arg!(call, 2) as u32 as usize);
    let (message, message_len) = (arg!(call, 3), arg!(call, 4) as u32 as usize);
    let timeout_ms = arg!(call, 5) as u32;
    if !super::platform::http_offered() {
        return NtStatus::NOT_SUPPORTED;
    }
    if origin_len > 300 {
        return NtStatus::INVALID_PARAMETER;
    }
    if out == 0 && message == 0 {
        if origin == 0 || origin_len == 0 {
            return NtStatus::SUCCESS;
        }
        let mut o = [0u8; 300];
        if call.process.read(origin, &mut o[..origin_len]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        return if super::hosthttp::carries(&o[..origin_len]) {
            NtStatus::SUCCESS
        } else {
            NtStatus::NOT_SUPPORTED
        };
    }
    if out == 0 || message_len > super::hosthttp::MAX_MESSAGE {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(origin_len + message_len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(origin_len + message_len, 0u8);
    let (o, m) = bytes.split_at_mut(origin_len);
    if call.process.read(origin, o).is_err() || call.process.read(message, m).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let exchange =
        tri!(super::hosthttp::open(&bytes[..origin_len], &bytes[origin_len..], timeout_ms));
    let Ok(object) = KObject::new(ObjectBody::HostHttp(exchange)) else {
        return NtStatus::NO_MEMORY;
    };
    // FILE_ALL_ACCESS: the request is the caller's own.
    call.return_handle(out, object, 0x001f_01ff, 0)
}

/// GalaHttpRead(Handle, *Buffer, Length, *Count, TimeoutMs): the next of
/// the response (its head, then its body chunked) as HTTP/1.1 bytes;
/// *Count 0 at its end. Waits at most TimeoutMs for the host.
fn gala_http_read(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::HostHttp(exchange) = &entry.object.body else {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    };
    let (buf, length, count) =
        (arg!(call, 1), (arg!(call, 2) as u32 as usize).min(1 << 20), arg!(call, 3));
    let timeout_ms = arg!(call, 4) as u32;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(length).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(length, 0u8);
    let n = tri!(exchange.read(&mut bytes, timeout_ms));
    if n > 0 && call.process.write(buf, &bytes[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// GalaConsoleRead(id, *Buffer, Length, *Count): takes the session's
/// output (UTF-8 as its programs wrote it, oldest first) without waiting.
fn gala_console_read(call: &mut Call<'_>) -> NtStatus {
    let session = tri!(hosted_session(call, arg!(call, 0) as u32));
    let (buf, length, count) = (arg!(call, 1), (arg!(call, 2) as usize).min(4096), arg!(call, 3));
    let mut bytes = [0u8; 4096];
    let n = session.read(&mut bytes[..length]);
    // A closed session's last output was taken: its host may go.
    if n == 0 && session.is_closed() {
        return NtStatus::PIPE_BROKEN;
    }
    if n > 0 && call.process.write(buf, &bytes[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// GalaConsoleInput(id, *Records, Count): queues key records
/// (KEY_EVENT_RECORD, 16 bytes each) typed in the host's window.
fn gala_console_input(call: &mut Call<'_>) -> NtStatus {
    use super::conhost::Key;
    let session = tri!(hosted_session(call, arg!(call, 0) as u32));
    let (ptr, count) = (arg!(call, 1), (arg!(call, 2) as usize).min(64));
    let mut raw = [0u8; 16 * 64];
    if call.process.read(ptr, &mut raw[..16 * count]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut keys = [Key::default(); 64];
    for (k, r) in keys.iter_mut().zip(raw.chunks_exact(16)).take(count) {
        let w = |at: usize| u16::from_le_bytes([r[at], r[at + 1]]);
        *k = Key {
            down: u32::from_le_bytes([r[0], r[1], r[2], r[3]]) != 0,
            repeat: w(4),
            vk: w(6),
            scan: w(8),
            ch: w(10),
            control: u32::from_le_bytes([r[12], r[13], r[14], r[15]]),
            size: None,
        };
    }
    let (queued, ctrl) = session.push_input(&keys[..count]);
    if queued > 0 {
        wait::set_signal(&session.input_ready, 1);
    }
    if ctrl {
        use core::sync::atomic::Ordering::Relaxed;
        session.ctrl_raised_ns.store(platform::monotonic_ns(), Relaxed);
        let count = session.ctrl_count();
        info!("console {}: Ctrl+C {count}: a control event for its processes", session.id);
        crate::events::emit(
            crate::events::Category::Console,
            "console ctrl",
            format_args!(r#""id":{},"count":{count}"#, session.id),
        );
        wait::set_signal(&session.ctrl_event, 1);
    }
    NtStatus::SUCCESS
}

/// GalaConsoleInputEvents(*Records, Max, *Count, Flags): the calling
/// process's console session's key records (KEY_EVENT_RECORD, 16 bytes):
/// taken, or copied with flag 1 (peek); flag 2 waits for one; with Max 0
/// the number queued. STATUS_NOT_FOUND without a session.
fn gala_console_input_events(call: &mut Call<'_>) -> NtStatus {
    use super::conhost::Key;
    let Some(session) = call.process.console() else { return NtStatus::NOT_FOUND };
    let (ptr, max, count, flags) =
        (arg!(call, 0), (arg!(call, 1) as usize).min(64), arg!(call, 2), arg!(call, 3));
    if max == 0 {
        tri!(call.write_u32(count, session.input_count() as u32));
        return NtStatus::SUCCESS;
    }
    let mut keys = [Key::default(); 64];
    let n = loop {
        let n = if flags & 1 != 0 {
            session.peek_input(&mut keys[..max])
        } else {
            session.take_input(&mut keys[..max])
        };
        if n > 0 || flags & 2 == 0 {
            break n;
        }
        let ready = core::slice::from_ref(&session.input_ready);
        let waited = wait::wait_for(ready, false, wait::Timeout::Infinite);
        if waited == NtStatus::THREAD_IS_TERMINATING {
            return waited;
        }
        // Left the session while it waited (its input event is set then).
        if !call.process.in_console(&session) {
            return NtStatus::NOT_FOUND;
        }
    };
    if flags & 1 == 0 {
        session.settle();
    }
    let mut raw = [0u8; 16 * 64];
    for (k, r) in keys[..n].iter().zip(raw.chunks_exact_mut(16)) {
        if let Some((cols, rows)) = k.size {
            // A WINDOW_BUFFER_SIZE_EVENT (gala's encoding, nt::conhost::Key).
            r.fill(0);
            r[0..4].copy_from_slice(&0x8000_0004u32.to_le_bytes());
            r[4..6].copy_from_slice(&cols.to_le_bytes());
            r[6..8].copy_from_slice(&rows.to_le_bytes());
            continue;
        }
        r[0..4].copy_from_slice(&u32::from(k.down).to_le_bytes());
        r[4..6].copy_from_slice(&k.repeat.to_le_bytes());
        r[6..8].copy_from_slice(&k.vk.to_le_bytes());
        r[8..10].copy_from_slice(&k.scan.to_le_bytes());
        r[10..12].copy_from_slice(&k.ch.to_le_bytes());
        r[12..16].copy_from_slice(&k.control.to_le_bytes());
    }
    if call.process.write(ptr, &raw[..16 * n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// GalaConsoleMode(Mode, Set): the calling process's console session's
/// input mode (ENABLE_PROCESSED/LINE/ECHO/WINDOW_INPUT; kernel32 keeps the
/// others): set when Set is 1; with Set 2 the output mode
/// (ENABLE_PROCESSED_OUTPUT, DISABLE_NEWLINE_AUTO_RETURN: a pseudo
/// console's LF translation). STATUS_NOT_FOUND without a session.
fn gala_console_mode(call: &mut Call<'_>) -> NtStatus {
    let Some(session) = call.process.console() else { return NtStatus::NOT_FOUND };
    if arg!(call, 1) == 2 {
        session.set_output_mode(arg!(call, 0) as u32);
    } else if arg!(call, 1) == 1 {
        session.set_mode(arg!(call, 0) as u32);
        // Keys waiting for a cooked line may be ready now.
        wait::set_signal(&session.input_ready, 1);
    }
    NtStatus::SUCCESS
}

/// GalaConsoleCtrl(*Seen): waits until the calling process's console
/// session has had more Ctrl+C events than *Seen, then writes their count
/// there (the caller then runs its control handlers once per new event);
/// with *Seen u32::MAX the count at once. STATUS_NOT_FOUND without a
/// session.
fn gala_console_ctrl(call: &mut Call<'_>) -> NtStatus {
    let Some(session) = call.process.console() else { return NtStatus::NOT_FOUND };
    let seen_ptr = arg!(call, 0);
    let mut seen = [0u8; 4];
    if call.process.read(seen_ptr, &mut seen).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let seen = u32::from_le_bytes(seen);
    if seen != u32::MAX {
        // Back to wait: the handlers for every Ctrl+C up to `seen` have
        // returned (kernel32's thread), which a process ending with one
        // waits for (`ctrl_exit_ordered`).
        session.handled(call.process.id, seen);
        wait::set_signal(&session.ctrl_taken, 1);
    }
    if seen == u32::MAX {
        // The count so far, at once; the process's handler thread is a
        // taker from now on (`ctrl_exit_ordered`).
        let count = session.ctrl_count();
        tri!(session.took(call.process.id, count));
        tri!(call.write_u32(seen_ptr, count));
        return NtStatus::SUCCESS;
    }
    loop {
        // Reset first, then look: an event raised in between is seen in
        // the count, one raised after sets the event again. A set
        // satisfies every wait pending then, even one that looks only
        // after another process's thread reset the event here (nt::wait's
        // `Waiter`); the timeout is a backstop.
        wait::set_signal(&session.ctrl_event, 0);
        let count = session.ctrl_count();
        if count != seen {
            tri!(call.write_u32(seen_ptr, count));
            tri!(session.took(call.process.id, count));
            wait::set_signal(&session.ctrl_taken, 1);
            note_ctrl_taken(call, &session, count);
            return NtStatus::SUCCESS;
        }
        let event = core::slice::from_ref(&session.ctrl_event);
        let waited = wait::wait_for(event, false, wait::Timeout::from_nt(Some(-10_000_000)));
        if waited == NtStatus::THREAD_IS_TERMINATING {
            return waited;
        }
        // The process left the session (FreeConsole, `gala console
        // detach`): its handler thread ends; AllocConsole and
        // AttachConsole start another for the next one.
        if !call.process.in_console(&session) {
            session.forget_taker(call.process.id);
            return NtStatus::NOT_FOUND;
        }
    }
}

/// How long a process ending while it handles a Ctrl+C waits for the
/// session's other processes to be done with it: a backstop for a handler
/// that blocks, logged when reached.
const CTRL_EXIT_BACKSTOP_MS: i64 = 1000;

/// A process ending itself after its handler thread took Ctrl+C k (the
/// default handler's STATUS_CONTROL_C_EXIT, or a handler that exits, as
/// busybox-w32's does with its own status) is seen to end only once every
/// other process of its console session with a handler thread is done
/// with Ctrl+C k (its handlers returned, or it is ending too): on Windows
/// the parent's handler starts about 12 ms before a handler-less child's
/// end is visible (6 of 6 runs, #33), so a shell's handler has run before
/// the shell sees its child end and prompts (sshd_shell; busybox-w32
/// clears its "got a signal" flag before reading the next line, so a
/// handler that runs after that, as a thread scheduled late on a busy
/// host did, shows as ^C at the next key, which it eats). "Taken" (the
/// handler thread woke) is not enough: its handlers have not run yet. A
/// process that took no Ctrl+C, or ends long after the others handled
/// it, does not wait.
fn ctrl_exit_ordered(call: &Call<'_>) {
    let Some(session) = call.process.console() else { return };
    let me = call.process.id;
    // The Ctrl+C it is ending with: the last one its handler took.
    let Some(count) = session.taken_by(me).filter(|&c| c != 0) else { return };
    // Ending is being done with it: another process ending with it does
    // not wait for this one.
    session.handled(me, count);
    wait::set_signal(&session.ctrl_taken, 1);
    let start = platform::monotonic_ns();
    let mut late = [0u64; 4];
    loop {
        // Reset first, then look (as GalaConsoleCtrl does).
        wait::set_signal(&session.ctrl_taken, 0);
        let n = session.not_yet_handled(me, count, &mut late);
        if n == 0 {
            return;
        }
        let waited_ms = ((platform::monotonic_ns() - start) / 1_000_000) as i64;
        if waited_ms >= CTRL_EXIT_BACKSTOP_MS {
            warn!(
                "console {}: pid {me} ({}) ends with Ctrl+C {count} before {n} other process(es) handled it (first pid {}): {waited_ms} ms backstop",
                session.id, call.process.name, late[0]
            );
            return;
        }
        let left = CTRL_EXIT_BACKSTOP_MS - waited_ms;
        let event = core::slice::from_ref(&session.ctrl_taken);
        if wait::wait_for(event, false, wait::Timeout::from_nt(Some(-left * 10_000)))
            == NtStatus::THREAD_IS_TERMINATING
        {
            return;
        }
    }
}

/// A process's control-handler thread took Ctrl+C `count`: logged with
/// how long after it came (late is a lost wake-up: the shell then sees
/// its Ctrl+C in the next command line; sshd_shell).
fn note_ctrl_taken(call: &Call<'_>, session: &super::conhost::Session, count: u32) {
    use core::sync::atomic::Ordering::Relaxed;
    let raised = session.ctrl_raised_ns.load(Relaxed);
    let ms = platform::monotonic_ns().saturating_sub(raised) / 1_000_000;
    let (pid, tid) = (call.process.id, thread::current_id().unwrap_or(0));
    if ms >= 250 {
        warn!(
            "console {}: pid {pid} tid {tid} ({}) took Ctrl+C {count} late: {ms} ms after it came",
            session.id, call.process.name
        );
    } else {
        info!(
            "console {}: pid {pid} tid {tid} ({}) takes Ctrl+C {count} after {ms} ms",
            session.id, call.process.name
        );
    }
    crate::events::emit(
        crate::events::Category::Console,
        "console ctrl taken",
        format_args!(r#""id":{},"pid":{pid},"tid":{tid},"count":{count},"ms":{ms}"#, session.id),
    );
}

/// GalaConsoleCreate(Flags, Size, *Info): a new console session made by
/// the caller; flag 1: a pseudo console (ConPTY). Size: columns in the
/// low word, rows in the high one (each 1..=32767). Info receives the id
/// (u32) and flags (u32; 1: `conpty=trace` is on, the host passes its VT
/// traffic to GalaConsoleTrace).
fn gala_console_create(call: &mut Call<'_>) -> NtStatus {
    let (flags, size, info) = (arg!(call, 0) as u32, arg!(call, 1) as u32, arg!(call, 2));
    let size = (size as u16, (size >> 16) as u16);
    if flags & !1 != 0 || !(1..=0x7fff).contains(&size.0) || !(1..=0x7fff).contains(&size.1) {
        return NtStatus::INVALID_PARAMETER;
    }
    let pseudo = flags & 1 != 0;
    let session = tri!(super::conhost::create_with(pseudo, call.process.id, size));
    session.set_user_of(&call.process.token.lock().clone());
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&session.id.to_le_bytes());
    out[4..8].copy_from_slice(&u32::from(super::conhost::tracing()).to_le_bytes());
    if call.process.write(info, &out).is_err() {
        super::conhost::close(&session);
        return NtStatus::ACCESS_VIOLATION;
    }
    crate::events::emit(
        crate::events::Category::Console,
        "console create",
        format_args!(
            r#""id":{},"pid":{},"pseudo":{pseudo},"cols":{},"rows":{}"#,
            session.id, call.process.id, size.0, size.1
        ),
    );
    NtStatus::SUCCESS
}

/// The session `id` if the caller hosts or created it.
fn owned_session(call: &Call<'_>, id: u32) -> Result<KArc<super::conhost::Session>, NtStatus> {
    let session = super::conhost::find(id).ok_or(NtStatus::INVALID_PARAMETER)?;
    let pid = call.process.id;
    if session.host() != pid && session.owner != pid {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(session)
}

/// GalaConsoleSize(Id, *Size, Set): with Set 0, the size (columns low,
/// rows high, u32) of session Id, or with Id 0 of the caller's own
/// (STATUS_NOT_FOUND without one); with Set 1 the session's host or
/// creator gives it a new size (ResizePseudoConsole, the window's).
fn gala_console_size(call: &mut Call<'_>) -> NtStatus {
    let (id, ptr, set) = (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2));
    if set == 0 {
        let session = if id == 0 {
            match call.process.console() {
                Some(s) => s,
                None => return NtStatus::NOT_FOUND,
            }
        } else {
            tri!(super::conhost::find(id).ok_or(NtStatus::INVALID_PARAMETER))
        };
        let (cols, rows) = session.size();
        tri!(call.write_u32(ptr, u32::from(cols) | (u32::from(rows) << 16)));
        return NtStatus::SUCCESS;
    }
    let session = tri!(owned_session(call, id));
    let mut raw = [0u8; 4];
    if call.process.read(ptr, &mut raw).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let size = u32::from_le_bytes(raw);
    let size = (size as u16, (size >> 16) as u16);
    if !(1..=0x7fff).contains(&size.0) || !(1..=0x7fff).contains(&size.1) {
        return NtStatus::INVALID_PARAMETER;
    }
    if session.size() != size {
        crate::events::emit(
            crate::events::Category::Console,
            "console resize",
            format_args!(r#""id":{id},"cols":{},"rows":{}"#, size.0, size.1),
        );
    }
    if session.resize(size) {
        wait::set_signal(&session.input_ready, 1);
    }
    NtStatus::SUCCESS
}

/// GalaConsoleClose(Id): the session's host or creator closes it
/// (ClosePseudoConsole): its programs end (STATUS_CONTROL_C_EXIT) and its
/// host's event is set.
fn gala_console_close(call: &mut Call<'_>) -> NtStatus {
    let session = tri!(owned_session(call, arg!(call, 0) as u32));
    super::conhost::close(&session);
    NtStatus::SUCCESS
}

/// GalaConsoleTrace(Id, Direction, *Bytes, Length): with `conpty=trace`,
/// the host's VT traffic (Direction 0: from the terminal, 1: to it, 2: a
/// note) is logged, escaped (`conpty <id> in|out|note: ...`); else
/// STATUS_NOT_SUPPORTED.
fn gala_console_trace(call: &mut Call<'_>) -> NtStatus {
    if !super::conhost::tracing() {
        return NtStatus::NOT_SUPPORTED;
    }
    let (id, direction, ptr) = (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2));
    let len = (arg!(call, 3) as usize).min(1024);
    let mut bytes = [0u8; 1024];
    if call.process.read(ptr, &mut bytes[..len]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let what = match direction {
        0 => "in",
        1 => "out",
        _ => "note",
    };
    info!("conpty {id} {what}: {}", super::conhost::Escaped(&bytes[..len]));
    NtStatus::SUCCESS
}

/// A window record (nt::window::Info) from the caller.
fn read_window_info(call: &Call<'_>, ptr: u64) -> Result<super::window::Info, NtStatus> {
    use super::window::{INFO_SIZE, INFO_SIZE_V1, INFO_SIZE_V2};
    // Version 1's size first (a version 1 caller's buffer is no larger),
    // then the rest of a later version's record.
    let mut bytes = [0u8; INFO_SIZE];
    call.process.read(ptr, &mut bytes[..INFO_SIZE_V1]).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    let size = match bytes[84] {
        2 => INFO_SIZE_V2,
        3 => INFO_SIZE,
        _ => INFO_SIZE_V1,
    };
    if size > INFO_SIZE_V1 {
        call.process
            .read(ptr + INFO_SIZE_V1 as u64, &mut bytes[INFO_SIZE_V1..size])
            .map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    }
    super::window::Info::from_bytes(&bytes).ok_or(NtStatus::INVALID_PARAMETER)
}

/// GalaWindowRegister(*Info, *Hwnd): registers one of the caller's
/// windows (its record: the process id is the caller's); its HWND.
fn gala_window_register(call: &mut Call<'_>) -> NtStatus {
    let mut info = tri!(read_window_info(call, arg!(call, 0)));
    info.on = tri!(call.own_desktop_id());
    let hwnd = tri!(call.process.desk.windows.register(call.process.id as u32, info));
    // A thread that makes a window has a message queue.
    tri!(note_queue(call));
    if call.process.write(arg!(call, 1), &hwnd.to_le_bytes()).is_err() {
        let _ = call.process.desk.windows.unregister(call.process.id as u32, hwnd);
        return NtStatus::ACCESS_VIOLATION;
    }
    crate::events::emit(
        crate::events::Category::Window,
        "window",
        format_args!(
            r#""op":"create","hwnd":{hwnd},"parent":{},"pid":{},"session":{},"desktop":{}"#,
            info.parent, call.process.id, call.process.session, info.on
        ),
    );
    NtStatus::SUCCESS
}

/// GalaWindowUpdate(*Info): the caller's window Info.hwnd's new record.
fn gala_window_update(call: &mut Call<'_>) -> NtStatus {
    let info = tri!(read_window_info(call, arg!(call, 0)));
    let (described, before) = tri!(call.process.desk.windows.update(call.process.id as u32, info));
    // A top-level window's focus took or left something that takes text:
    // the desktop's window learns it (the on-screen keyboard follows).
    let text = super::window::FLAG_TEXT_FOCUS;
    if info.parent == 0 && info.desktop != 0 && (before ^ info.flags) & text != 0 {
        let owner = call.process.id;
        if let Err(e) = super::desktop::with(&call.process.desk.shell, |d| {
            Ok((d.set_text_focus(info.desktop, owner, info.flags & text != 0)?, None))
        }) {
            crate::warn!(
                "window: pid {owner}'s window {} (screen window {}): its text focus is not the desktop's ({e:?})",
                info.hwnd,
                info.desktop
            );
        }
    }
    follow_layers(call);
    if described {
        // Its class and text, once user32 knows them.
        crate::events::emit(
            crate::events::Category::Window,
            "window",
            format_args!(
                r#""op":"describe","hwnd":{},"parent":{},"pid":{},"tid":{},"session":{},"class":{},"text":{}"#,
                info.hwnd,
                info.parent,
                call.process.id,
                info.tid,
                call.process.session,
                crate::events::Utf16(&info.class[..info.class_len as usize]),
                crate::events::Utf16(&info.text[..info.text_len as usize])
            ),
        );
    }
    NtStatus::SUCCESS
}

/// GalaWindowUnregister(Hwnd): the caller's window is gone.
fn gala_window_unregister(call: &mut Call<'_>) -> NtStatus {
    let hwnd = arg!(call, 0);
    tri!(call.process.desk.windows.unregister(call.process.id as u32, hwnd));
    if super::desktop::layered(&call.process.desk.shell) {
        let _ = super::desktop::with(&call.process.desk.shell, |d| {
            d.drop_layers(|h, _, _| h == hwnd);
            Ok(((), None))
        });
        follow_layers(call);
    }
    crate::events::emit(
        crate::events::Category::Window,
        "window",
        format_args!(
            r#""op":"destroy","hwnd":{hwnd},"pid":{},"session":{}"#,
            call.process.id, call.process.session
        ),
    );
    NtStatus::SUCCESS
}

/// The caller asked (`what`) for window `hwnd`, which its session's
/// registry does not hold: STATUS_INVALID_HANDLE, and the log says so if
/// another session holds it (nt::session::note_window_elsewhere).
fn no_window(call: &Call<'_>, hwnd: u64, what: &str) -> NtStatus {
    super::session::note_window_elsewhere(hwnd, call.process.id, call.process.session, what);
    NtStatus::INVALID_HANDLE
}

/// The process of window `hwnd` of the caller's session, if there is such
/// a window for the caller: a job's interface limits may keep it from
/// other programs' (nt::job).
fn window_owner(call: &Call<'_>, hwnd: u64) -> Option<u32> {
    let owner = call.process.desk.windows.owner_pid(hwnd)?;
    super::job::may_use_windows_of(&call.process, owner.into()).then_some(owner)
}

/// GalaWindowQuery(Hwnd, *Info): any process's window's record;
/// STATUS_INVALID_HANDLE when there is none. The caller names the format
/// it reads in the buffer's version field (bytes 84..88): 2 and 3 get
/// that version, anything else (a zeroed buffer) version 1.
fn gala_window_query(call: &mut Call<'_>) -> NtStatus {
    let hwnd = arg!(call, 0);
    let known = window_owner(call, hwnd).and_then(|_| call.process.desk.windows.query(hwnd));
    let Some(info) = known else { return no_window(call, hwnd, "asked about") };
    let mut asked = [0u8; 4];
    if call.process.read(arg!(call, 1) + 84, &mut asked).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut bytes = [0u8; super::window::INFO_SIZE];
    let n = info.to_bytes_as(u32::from_le_bytes(asked), &mut bytes);
    if call.process.write(arg!(call, 1), &bytes[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// A window moved, changed parent, was shown, hidden or is gone: the
/// composition layers on the desktop go where their windows are now.
fn follow_layers(call: &Call<'_>) {
    let desk = &call.process.desk;
    if !super::desktop::layered(&desk.shell) {
        return;
    }
    let placed = super::desktop::with(&desk.shell, |d| {
        for hwnd in d.layered()? {
            d.place_layers(hwnd, desk.windows.place(hwnd))?;
        }
        Ok(((), None))
    });
    if let Err(e) = placed {
        crate::warn!("window: composition layers not moved with their windows ({e:?})");
    }
}

/// GalaWindowCompose(Hwnd, *Request, *Pixels, Stride): a part of the
/// picture DirectComposition shows in the client area of one of the
/// caller's windows, over what is painted there (`winstate::layers`). The
/// request is ten u32: its size (40), flags (1: above the window's
/// children, else below; 2: that picture goes), the picture's width and
/// height, the part's x, y, width and height, and two reserved (zero).
/// Pixels are premultiplied 0xAARRGGBB, the part's first one at *Pixels,
/// rows Stride bytes apart. STATUS_INVALID_HANDLE for a window that is
/// not the caller's.
fn gala_window_compose(call: &mut Call<'_>) -> NtStatus {
    use super::winstate::layers::{Level, Part};
    const REQUEST: usize = 40;
    let (hwnd, stride) = (arg!(call, 0), arg!(call, 3) as usize);
    let mut b = [0u8; REQUEST];
    if call.process.read(arg!(call, 1), &mut b).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut f = [0u32; REQUEST / 4];
    for (v, b) in f.iter_mut().zip(b.chunks_exact(4)) {
        *v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    }
    let [size, flags, w, h, x, y, pw, ph, r0, r1] = f;
    if size as usize != REQUEST || flags & !3 != 0 || r0 != 0 || r1 != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let desk = call.process.desk.clone();
    let owner = call.process.id;
    if desk.windows.owner_pid(hwnd).map(u64::from) != Some(owner) {
        return NtStatus::INVALID_HANDLE;
    }
    let level = if flags & 1 != 0 { Level::Above } else { Level::Below };
    if flags & 2 != 0 {
        tri!(super::desktop::with(&desk.shell, |d| {
            d.drop_layers(|h, _, l| h == hwnd && l == level);
            Ok(((), None))
        }));
        return NtStatus::SUCCESS;
    }
    let side = super::winstate::MAX_SIDE;
    let row = 4 * pw as usize;
    if pw == 0 || ph == 0 || pw > side || ph > side || stride < row || stride > 1 << 20 {
        return NtStatus::INVALID_PARAMETER;
    }
    let n = (ph as usize - 1) * stride + row;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(n).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(n, 0u8);
    if call.process.read(arg!(call, 2), &mut bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let r = super::desktop::Rect { x: x.into(), y: y.into(), w: pw.into(), h: ph.into() };
    super::desktop::note_layers(&desk.shell);
    tri!(super::desktop::with(&desk.shell, |d| {
        d.compose_layer(hwnd, owner, level, &Part { w, h, r, bytes: &bytes, stride })?;
        d.place_layers(hwnd, desk.windows.place(hwnd))?;
        Ok(((), None))
    }));
    NtStatus::SUCCESS
}

/// GalaWindowSurface(Hwnd, SectionHandle, Offset, Width, Height): the
/// caller's top-level window Hwnd keeps its client pixels (0x00RRGGBB,
/// rows Width pixels apart) in the section from byte Offset (a resize
/// names a new one). The handle needs SECTION_MAP_READ and _WRITE.
fn gala_window_surface(call: &mut Call<'_>) -> NtStatus {
    let (hwnd, offset) = (arg!(call, 0), arg!(call, 2));
    let (width, height) = (arg!(call, 3) as u32, arg!(call, 4) as u32);
    let entry = tri!(call.handle(Handle(arg!(call, 1))));
    let section = tri!(entry.require(SECTION_MAP_READ | SECTION_MAP_WRITE)).clone();
    if !is_section(&section) || width == 0 || height == 0 || width > 16384 || height > 16384 {
        return NtStatus::INVALID_PARAMETER;
    }
    let surface = super::window::Surface {
        pid: call.process.id as u32,
        hwnd,
        section,
        offset,
        width,
        height,
        generation: 0,
    };
    tri!(call.process.desk.windows.set_surface(surface));
    NtStatus::SUCCESS
}

/// GalaWindowSurfaceOpen(Hwnd, *SectionHandle, *Info): a handle (map
/// read and write) to the section any process's top-level window Hwnd of
/// the caller's desktop keeps its pixels in; Info (24 bytes) gets the
/// client area's byte offset (u64), width, height, the window's id on
/// shasha's screen and the surface's generation (u32 each: a new section
/// after a resize has a new one). STATUS_INVALID_HANDLE
/// for a window without one (a child, another session's).
fn gala_window_surface_open(call: &mut Call<'_>) -> NtStatus {
    let hwnd = arg!(call, 0);
    let surface = window_owner(call, hwnd).and_then(|_| call.process.desk.windows.surface(hwnd));
    let Some((section, offset, width, height, desktop, generation)) = surface else {
        return no_window(call, hwnd, "asked for the surface of");
    };
    let mut info = [0u8; 24];
    info[..8].copy_from_slice(&offset.to_le_bytes());
    info[8..12].copy_from_slice(&width.to_le_bytes());
    info[12..16].copy_from_slice(&height.to_le_bytes());
    info[16..20].copy_from_slice(&desktop.to_le_bytes());
    info[20..24].copy_from_slice(&generation.to_le_bytes());
    if call.process.write(arg!(call, 2), &info).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let entry = HandleEntry {
        object: section,
        access: SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE,
        attributes: 0,
    };
    let inserted = call.process.handles.lock().insert(entry);
    let handle = match inserted {
        Ok(h) => h,
        Err(e) => return e,
    };
    if call.write_u64(arg!(call, 1), handle.0).is_err() {
        let closed = call.process.handles.lock().close(handle);
        drop(closed);
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaWindowBlend(id, flags, opacity, key): how the caller's window `id`
/// lies over what is behind it. Flags 1: its pixels are premultiplied
/// 0xAARRGGBB (else their fourth byte means nothing); 2: the pointer goes
/// through where they show nothing; 4: a pixel of colour `key`
/// (0x00RRGGBB) is not there. `opacity` is the whole window's, 255 a plain
/// one's. Setting or dropping flag 1 drops the pixels it has: the caller
/// presents them again.
fn gala_window_blend(call: &mut Call<'_>) -> NtStatus {
    let (id, flags) = (arg!(call, 0) as u32, arg!(call, 1) as u32);
    let (opacity, key) = (arg!(call, 2) as u32, arg!(call, 3) as u32);
    if flags & !7 != 0 || opacity > 255 || key >> 24 != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let blend = super::desktop::Blend {
        see_through: flags & 1 != 0,
        pointer_through: flags & 2 != 0,
        faint: 255 - opacity as u8,
        key: (flags & 4 != 0).then_some(key),
    };
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| {
        d.set_blend(id, owner, blend)?;
        Ok(((), None))
    }));
    crate::events::emit(
        crate::events::Category::Window,
        "window",
        format_args!(
            r#""op":"blend","id":{id},"flags":{flags},"opacity":{opacity},"key":{key},"pid":{owner},"session":{}"#,
            call.process.session
        ),
    );
    NtStatus::SUCCESS
}

/// GalaWindowDrag(id): the caller's window `id` (on shasha's screen)
/// follows the pointer while the left button stays down (user32: a click
/// where the window's WM_NCHITTEST says HTCAPTION, in a frame the program
/// draws itself). STATUS_INVALID_DEVICE_STATE when the button is up.
fn gala_window_drag(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| {
        d.begin_drag(id, owner)?;
        Ok(((), None))
    }));
    NtStatus::SUCCESS
}

/// GalaWindowResize(id, edges): the caller's window `id` is resized from
/// `edges` (1 left, 2 top, 4 right, 8 bottom) by the pointer while the
/// left button stays down; the program gets the rectangle (GALA_WM_PLACE)
/// when it goes up. STATUS_INVALID_DEVICE_STATE when the button is up.
fn gala_window_resize(call: &mut Call<'_>) -> NtStatus {
    let (id, edges) = (arg!(call, 0) as u32, arg!(call, 1) as u32);
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| {
        d.begin_resize(id, owner, edges)?;
        Ok(((), None))
    }));
    NtStatus::SUCCESS
}

/// GalaWindowChildren(Parent, *Hwnds, Max, *Count): the windows whose
/// parent is Parent (0: every process's top-level windows on the calling
/// thread's desktop; HWND_MESSAGE: its message-only ones), the highest first; Count says how many there are
/// (more than Max when the array is short).
fn gala_window_children(call: &mut Call<'_>) -> NtStatus {
    let (parent, ptr, max, count) =
        (arg!(call, 0), arg!(call, 1), (arg!(call, 2) as usize).min(1024), arg!(call, 3));
    let mut hwnds = Vec::new();
    if hwnds.try_reserve_exact(max).is_err() {
        return NtStatus::NO_MEMORY;
    }
    hwnds.resize(max, 0u64);
    let on = if super::window::of_desktop(parent) { tri!(call.own_desktop_id()) } else { 0 };
    let n = call.process.desk.windows.children(parent, on, &mut hwnds);
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(8 * max).is_err() {
        return NtStatus::NO_MEMORY;
    }
    for h in &hwnds[..n.min(max)] {
        bytes.extend(h.to_le_bytes());
    }
    if call.process.write(ptr, &bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// GalaWindowFind(Parent, After, *Class, *Title, *Hwnd): the highest window
/// below After (0: from the top) whose parent is Parent (0: every process's
/// top-level windows on the calling thread's desktop; HWND_MESSAGE: its
/// message-only ones) and whose class and
/// title are those of the UNICODE_STRINGs (NULL: any); 0 when there is none,
/// STATUS_INVALID_HANDLE when After is no window. A job's limits on window
/// handles do not apply to a search, as on Windows.
fn gala_window_find(call: &mut Call<'_>) -> NtStatus {
    let name = |ptr: u64| (ptr != 0).then(|| call.unicode_string(ptr)).transpose();
    let (class, title) = (tri!(name(arg!(call, 2))), tri!(name(arg!(call, 3))));
    let of_desktop = super::window::of_desktop(arg!(call, 0));
    let on = if of_desktop { tri!(call.own_desktop_id()) } else { 0 };
    let from = (arg!(call, 0), arg!(call, 1), on);
    let found = call.process.desk.windows.find(from, class.as_deref(), title.as_deref());
    if call.process.write(arg!(call, 4), &tri!(found).to_le_bytes()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// The caller as UIPI sees it: its process and its primary token's
/// integrity level.
fn uipi_sender(call: &Call<'_>) -> super::window::Sender {
    super::window::Sender { pid: call.process.id as u32, level: call.process.integrity_level() }
}

/// The integrity level of process `pid` (UIPI's receiver; 0 for one that
/// has ended: its windows are going, and the call fails on them anyway).
fn uipi_level(pid: Option<u32>) -> u32 {
    pid.and_then(|p| process::integrity_level(u64::from(p))).unwrap_or(0)
}

/// GalaWindowPost(Hwnd, Message, wParam, lParam): posts a message to any
/// process's window (user32 posts to its own windows itself); its
/// owner's queue event is set. STATUS_INVALID_HANDLE for no window,
/// STATUS_ACCESS_DENIED when UIPI blocks it (a lower integrity level than
/// the window's process, a message no filter lets through).
fn gala_window_post(call: &mut Call<'_>) -> NtStatus {
    let (hwnd, message) = (arg!(call, 0), arg!(call, 1) as u32);
    let Some(owner) = window_owner(call, hwnd) else { return no_window(call, hwnd, "posted to") };
    let to_level = uipi_level(Some(owner));
    let from = uipi_sender(call);
    let posted =
        call.process.desk.windows.post(from, to_level, hwnd, message, arg!(call, 2), arg!(call, 3));
    let event = match posted {
        Err(NtStatus::INVALID_HANDLE) => return no_window(call, hwnd, "posted to"),
        r => tri!(r),
    };
    if let Some(e) = event {
        wait::set_signal(&e, 1);
    }
    NtStatus::SUCCESS
}

/// GalaWindowPostThread(Tid, Message, wParam, lParam): posts a message
/// to any process's thread (PostThreadMessage); its process's queue event
/// is set. STATUS_INVALID_CID when the thread has no message queue,
/// STATUS_ACCESS_DENIED when UIPI blocks it.
fn gala_window_post_thread(call: &mut Call<'_>) -> NtStatus {
    let (tid, message) = (arg!(call, 0) as u32, arg!(call, 1) as u32);
    let to_level = uipi_level(call.process.desk.windows.queue_owner(tid));
    let from = uipi_sender(call);
    let event = tri!(call.process.desk.windows.post_thread(
        from,
        to_level,
        tid,
        message,
        arg!(call, 2),
        arg!(call, 3)
    ));
    if let Some(e) = event {
        wait::set_signal(&e, 1);
    }
    NtStatus::SUCCESS
}

/// GalaWinEventHook(Min, Max, Pid, Tid, Flags, *Id): SetWinEventHook
/// (out of context) for the calling thread: events Min..=Max raised by
/// process Pid and thread Tid (0: any), WINEVENT_SKIPOWNTHREAD (1) and
/// SKIPOWNPROCESS (2) as documented. The thread gets a message queue.
/// STATUS_INVALID_PARAMETER for Min > Max.
fn gala_win_event_hook(call: &mut Call<'_>) -> NtStatus {
    let (min, max) = (arg!(call, 0) as u32, arg!(call, 1) as u32);
    let (of_pid, of_tid, flags, out) =
        (arg!(call, 2) as u32, arg!(call, 3) as u32, arg!(call, 4) as u32, arg!(call, 5));
    tri!(note_queue(call));
    let tid = thread::current_id().unwrap_or(0) as u32;
    let id = tri!(call.process.desk.hooks.hook(
        call.process.id as u32,
        tid,
        min,
        max,
        of_pid,
        of_tid,
        flags
    ));
    tri!(call.write_u32(out, id));
    NtStatus::SUCCESS
}

/// GalaWinEventUnhook(Id): UnhookWinEvent of the caller's hook Id
/// (STATUS_INVALID_HANDLE for none).
fn gala_win_event_unhook(call: &mut Call<'_>) -> NtStatus {
    tri!(call.process.desk.hooks.unhook(call.process.id as u32, arg!(call, 0) as u32));
    NtStatus::SUCCESS
}

/// GalaWinEventNotify(Event, Hwnd, idObject, idChild): NotifyWinEvent
/// from the calling thread: queued for every hook that wants it, whose
/// processes' queue events are set.
fn gala_win_event_notify(call: &mut Call<'_>) -> NtStatus {
    let (event, hwnd) = (arg!(call, 0) as u32, arg!(call, 1));
    let (object, child) = (arg!(call, 2) as u32 as i32, arg!(call, 3) as u32 as i32);
    let tid = thread::current_id().unwrap_or(0) as u32;
    let time = (platform::monotonic_ns() / 1_000_000) as u32;
    let mut wake = [0u32; 16];
    let n = call.process.desk.hooks.notify(
        call.process.id as u32,
        tid,
        event,
        hwnd,
        object,
        child,
        time,
        &mut wake,
    );
    let mut events = Vec::new();
    super::winevent::listeners(&call.process.desk.windows, &wake[..n], &mut events);
    for e in &events {
        wait::set_signal(e, 1);
    }
    NtStatus::SUCCESS
}

/// GalaWinEventTake(*Records, Max, *Count): takes the events waiting for
/// the caller's hooks (any of its threads'), oldest first: 40-byte
/// records (nt::winevent::Record::to_bytes; the hooking thread at 32).
fn gala_win_event_take(call: &mut Call<'_>) -> NtStatus {
    use super::winevent::{RECORD_SIZE, Record};
    let (ptr, max, count) = (arg!(call, 0), (arg!(call, 1) as usize).min(32), arg!(call, 2));
    let mut got = [Record::EMPTY; 32];
    let n = call.process.desk.hooks.take(call.process.id as u32, &mut got[..max]);
    let mut raw = [0u8; RECORD_SIZE * 32];
    for (r, b) in got[..n].iter().zip(raw.chunks_exact_mut(RECORD_SIZE)) {
        r.to_bytes(b);
    }
    if call.process.write(ptr, &raw[..RECORD_SIZE * n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// The calling thread has a message queue (PostThreadMessage reaches it).
fn note_queue(call: &Call<'_>) -> Result<(), NtStatus> {
    let tid = thread::current_id().unwrap_or(0) as u32;
    call.process.desk.windows.has_queue(call.process.id as u32, tid)
}

/// GalaWindowPosted(*Records, Max, *Count): takes the messages posted to
/// the caller's windows and threads from other processes (and its own
/// thread messages), oldest first: 32-byte records (hwnd u64, message
/// u32, thread id u32 (hwnd 0: a thread message; else 0), wParam u64,
/// lParam u64).
fn gala_window_posted(call: &mut Call<'_>) -> NtStatus {
    use super::window::Posted;
    let (ptr, max, count) = (arg!(call, 0), (arg!(call, 1) as usize).min(64), arg!(call, 2));
    let mut got = [Posted::EMPTY; 64];
    let n = call.process.desk.windows.take_posted(call.process.id as u32, &mut got[..max]);
    let mut raw = [0u8; 32 * 64];
    for (m, r) in got[..n].iter().zip(raw.chunks_exact_mut(32)) {
        r[0..8].copy_from_slice(&m.hwnd.to_le_bytes());
        r[8..12].copy_from_slice(&m.message.to_le_bytes());
        r[12..16].copy_from_slice(&m.tid.to_le_bytes());
        r[16..24].copy_from_slice(&m.wparam.to_le_bytes());
        r[24..32].copy_from_slice(&m.lparam.to_le_bytes());
    }
    if call.process.write(ptr, &raw[..32 * n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(count, n as u32));
    NtStatus::SUCCESS
}

/// `len` bytes of the caller's memory at `ptr` (at most MAX_SENT_DATA).
fn read_vec(call: &Call<'_>, ptr: u64, len: usize) -> Result<Vec<u8>, NtStatus> {
    let len = len.min(super::window::MAX_SENT_DATA);
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
    v.resize(len, 0u8);
    if len > 0 {
        call.process.read(ptr, &mut v).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    }
    Ok(v)
}

/// GalaWindowSend(*Request, *Id): sends a message to another thread's
/// window (any process's). Request (48 bytes): hwnd u64, message u32,
/// out_max u32 (room the receiver may fill), wParam u64, lParam u64,
/// input pointer u64, input length u32, flags u32 (nt::window::SEND_*:
/// notify, callback, abort if hung). The window's thread gets it from
/// GalaWindowReceive; the caller waits with GalaWindowSendWait(Id) (not
/// for SEND_NOTIFY). STATUS_INVALID_HANDLE for no window (a thread's
/// windows go when it ends), STATUS_ACCESS_DENIED when UIPI blocks it,
/// STATUS_TIMEOUT for a hung receiver with SEND_ABORT_IF_HUNG.
fn gala_window_send(call: &mut Call<'_>) -> NtStatus {
    let mut req = [0u8; 48];
    if call.process.read(arg!(call, 0), &mut req).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let u64_at = |at: usize| u64::from_le_bytes(req[at..at + 8].try_into().unwrap_or([0; 8]));
    let u32_at = |at: usize| u32::from_le_bytes(req[at..at + 4].try_into().unwrap_or([0; 4]));
    let data = tri!(read_vec(call, u64_at(32), u32_at(40) as usize));
    let Some(owner) = window_owner(call, u64_at(0)) else {
        return no_window(call, u64_at(0), "sent to");
    };
    let to_level = uipi_level(Some(owner));
    let sent = call.process.desk.windows.send(super::window::Request {
        from_pid: call.process.id as u32,
        from_level: call.process.integrity_level(),
        to_level,
        from_tid: thread::current_id().unwrap_or(0) as u32,
        hwnd: u64_at(0),
        message: u32_at(8),
        wparam: u64_at(16),
        lparam: u64_at(24),
        data,
        out_max: u32_at(12),
        flags: u32_at(44),
        now: platform::monotonic_ns() / 1_000_000,
    });
    let (id, wake) = match sent {
        Err(NtStatus::INVALID_HANDLE) => return no_window(call, u64_at(0), "sent to"),
        r => tri!(r),
    };
    if let Some(e) = wake {
        wait::set_signal(&e, 1);
    }
    if call.process.write(arg!(call, 1), &id.to_le_bytes()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaWindowSendWait(Id, Milliseconds, *Result, Output, *OutputLength):
/// waits up to Milliseconds for the reply to sent message Id: then the
/// result (i64) and the receiver's output (at most the out_max asked
/// for) and STATUS_SUCCESS; STATUS_TIMEOUT while it has not replied (the
/// caller handles messages sent to it, then waits again);
/// STATUS_INVALID_HANDLE when the receiver ended without replying.
fn gala_window_send_wait(call: &mut Call<'_>) -> NtStatus {
    let (id, ms) = (arg!(call, 0), arg!(call, 1) as i64);
    let pid = call.process.id as u32;
    // A negative or huge count waits as long as it says (as before), not
    // for ever: only INFINITE's u32 value is that.
    let timeout = call.timeout_ms(ms.clamp(0, i64::from(u32::MAX - 1)) as u32);
    if let Some(e) = call.process.desk.windows.sent_event(pid, id) {
        let waited = wait::wait_for(core::slice::from_ref(&e), false, timeout);
        if waited == NtStatus::THREAD_IS_TERMINATING {
            return waited;
        }
    }
    match call.process.desk.windows.take_reply(pid, id) {
        None => NtStatus::TIMEOUT,
        Some(Err(e)) => e,
        Some(Ok((result, out))) => {
            if call.process.write(arg!(call, 2), &result.to_le_bytes()).is_err()
                || (!out.is_empty() && call.process.write(arg!(call, 3), &out).is_err())
            {
                return NtStatus::ACCESS_VIOLATION;
            }
            tri!(call.write_u32(arg!(call, 4), out.len() as u32));
            NtStatus::SUCCESS
        }
    }
}

/// GalaWindowIdle(): the calling process has waited on an empty message
/// queue, so it is "input idle" from now on and the threads waiting for
/// it wake (user32's message wait reports it once per process; the latch
/// is never cleared, as on Windows). The first report is logged with the
/// time since the process started: a GUI program's time to be ready for
/// input (its first paint done), which a screen check can wait for.
/// STATUS_NO_MEMORY is the only failure.
fn gala_window_idle(call: &mut Call<'_>) -> NtStatus {
    let pid = call.process.id as u32;
    match call.process.desk.windows.mark_idle(pid) {
        Ok(first) => {
            if first {
                let ms = platform::system_time().saturating_sub(call.process.create_time) / 10_000;
                crate::info!(
                    "window: {} is input idle {ms} ms after its start (pid {pid})",
                    call.process.name
                );
                // A console host's window is ready: the program waiting
                // for it starts.
                super::action::console_host_idle(call.process.id);
            }
            NtStatus::SUCCESS
        }
        Err(e) => e,
    }
}

/// GalaWindowWaitIdle(ProcessHandle, Milliseconds): waits until that
/// process has been input idle -- a thread of it waiting on an empty
/// message queue -- which is what user32's WaitForInputIdle is.
/// STATUS_SUCCESS once it has, at once when it already had (the latch is
/// never cleared); STATUS_TIMEOUT while it has not, including a process
/// with no message queue at all, which Windows also waits out rather
/// than refusing; STATUS_NOT_SUPPORTED for a process whose image is not
/// a GUI one, which is what Windows answers ERROR_NOT_GUI_PROCESS for --
/// the subsystem byte in the PE header decides it and nothing else, even
/// with a window up and a queue being pumped (`waitidle_test`), and a
/// process of another personality has no PE image at all;
/// STATUS_PROCESS_IS_TERMINATING for a process that has ended. The
/// handle wants PROCESS_QUERY_INFORMATION or the limited one (which the
/// full one implies), and Windows answers through either; a thread
/// handle is STATUS_OBJECT_TYPE_MISMATCH.
fn gala_window_wait_idle(call: &mut Call<'_>) -> NtStatus {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let (handle, ms) = (arg!(call, 0), arg!(call, 1) as u32);
    let target = tri!(call.dup_process(handle, PROCESS_QUERY_LIMITED_INFORMATION));
    let pid = target.id as u32;
    // A GUI image, or there is nothing here to wait for.
    let subsystem = target.layout().map(|l| l.info.subsystem);
    if !matches!(subsystem, Some(s) if s != super::pe::IMAGE_SUBSYSTEM_WINDOWS_CUI) {
        return NtStatus::NOT_SUPPORTED;
    }
    let windows = &target.desk.windows;
    let timeout = call.timeout_ms(ms);
    let (event, already) = tri!(windows.idle_event(pid));
    if !already {
        let waited = wait::wait_for(core::slice::from_ref(&event), false, timeout);
        if waited == NtStatus::THREAD_IS_TERMINATING {
            return waited;
        }
    }
    if windows.is_idle(pid) {
        return NtStatus::SUCCESS;
    }
    // Woken by the process's end, or not woken at all.
    if target.exit_status().is_some() {
        NtStatus::PROCESS_IS_TERMINATING
    } else {
        NtStatus::TIMEOUT
    }
}

/// GalaWindowFilter(Hwnd, Message, Action, *ExtStatus): UIPI's message
/// filter of the caller's window Hwnd (ChangeWindowMessageFilterEx), or
/// with Hwnd 0 the caller's process-wide one (ChangeWindowMessageFilter):
/// Action 0 resets the window's, 1 allows Message from lower integrity
/// levels, 2 disallows it; ExtStatus (may be 0) gets CHANGEFILTERSTRUCT's
/// value. STATUS_ACCESS_DENIED for a caller at or below Low or another
/// process's window, STATUS_INVALID_HANDLE for no window.
fn gala_window_filter(call: &mut Call<'_>) -> NtStatus {
    let (hwnd, message, action, ext) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2) as u32, arg!(call, 3));
    let from = uipi_sender(call);
    let status =
        tri!(call.process.desk.windows.change_filter(from.pid, from.level, hwnd, message, action));
    if ext != 0 {
        tri!(call.write_u32(ext, status));
    }
    NtStatus::SUCCESS
}

/// GalaWindowSendAbandon(Id): the caller stops waiting for sent message
/// Id (SendMessageTimeout's time-out); the receiver still handles it.
fn gala_window_send_abandon(call: &mut Call<'_>) -> NtStatus {
    tri!(call.process.desk.windows.abandon(call.process.id as u32, arg!(call, 0)));
    NtStatus::SUCCESS
}

/// GalaWindowReceive(Tid, *Header, Input, InputMax): the oldest message
/// sent to the caller's thread Tid by another thread. Header (48 bytes):
/// id u64, hwnd u64, message u32, out_max u32, wParam u64, lParam u64,
/// input length u32, flags u32 (how it was sent: nt::window::SEND_*); the
/// input into Input (cut at InputMax). STATUS_NO_MORE_ENTRIES when none
/// waits. With no Header, only whether one waits (nothing taken). The
/// calling thread has a message queue from then on.
fn gala_window_receive(call: &mut Call<'_>) -> NtStatus {
    let (tid, head, input, max) =
        (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2), arg!(call, 3) as usize);
    tri!(note_queue(call));
    if head == 0 {
        return if call.process.desk.windows.sent_waiting(call.process.id as u32, tid) {
            NtStatus::SUCCESS
        } else {
            NtStatus::NO_MORE_ENTRIES
        };
    }
    let Some(m) = call.process.desk.windows.receive(call.process.id as u32, tid) else {
        return NtStatus::NO_MORE_ENTRIES;
    };
    let n = m.data.len().min(max);
    let mut h = [0u8; 48];
    h[0..8].copy_from_slice(&m.id.to_le_bytes());
    h[8..16].copy_from_slice(&m.hwnd.to_le_bytes());
    h[16..20].copy_from_slice(&m.message.to_le_bytes());
    h[20..24].copy_from_slice(&m.out_max.to_le_bytes());
    h[24..32].copy_from_slice(&m.wparam.to_le_bytes());
    h[32..40].copy_from_slice(&m.lparam.to_le_bytes());
    h[40..44].copy_from_slice(&(n as u32).to_le_bytes());
    h[44..48].copy_from_slice(&m.flags.to_le_bytes());
    if call.process.write(head, &h).is_err()
        || (n > 0 && call.process.write(input, &m.data[..n]).is_err())
    {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaWindowReply(Id, Result, Output, OutputLength): the caller's answer
/// to sent message Id; its sender wakes.
fn gala_window_reply(call: &mut Call<'_>) -> NtStatus {
    let (id, result) = (arg!(call, 0), arg!(call, 1) as i64);
    let out = tri!(read_vec(call, arg!(call, 2), arg!(call, 3) as usize));
    let wake = tri!(call.process.desk.windows.reply(call.process.id as u32, id, result, out));
    for e in wake.iter().flatten() {
        wait::set_signal(e, 1);
    }
    NtStatus::SUCCESS
}

/// GalaWindowCapture(id): the caller's window gets all mouse input,
/// wherever the pointer is (0: the caller's capture ends).
fn gala_window_capture(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok((d.capture(id, owner)?, None))));
    NtStatus::SUCCESS
}

/// GalaTrayIcon's request (shell32 builds it from NOTIFYICONDATA, the
/// same bytes for 32- and 64-bit callers): version (1), flags (NIF_*),
/// hWnd (u64), uID, uCallbackMessage, dwState, dwStateMask, uVersion,
/// dwInfoFlags, guidItem (16 bytes), the icon's side (0: none, at most
/// TRAY_MAX_SIDE; the desktop scales it to 16 x 16), zero, then szTip
/// (128 UTF-16 units), szInfoTitle (64), szInfo (256) and the icon (side
/// x side 0xAARRGGBB, straight alpha, in room for the largest).
pub const TRAY_REQUEST_VERSION: u32 = 1;
pub const TRAY_TEXT_AT: usize = 64;
pub const TRAY_ICON_AT: usize = TRAY_TEXT_AT
    + 2 * (super::desktop::tray::TIP_LEN
        + super::desktop::tray::TITLE_LEN
        + super::desktop::tray::INFO_LEN);
pub const TRAY_MAX_SIDE: usize = 64;
pub const TRAY_REQUEST: usize = TRAY_ICON_AT + 4 * TRAY_MAX_SIDE * TRAY_MAX_SIDE;
/// GalaTrayIcon's operation besides NIM_*: the icon's screen rectangle
/// (Shell_NotifyIconGetRect) into `rect` (x, y, width, height as i32).
pub const TRAY_RECT: u32 = 0x10;

/// Decodes GalaTrayIcon's request (`TRAY_REQUEST` bytes):
/// STATUS_INVALID_PARAMETER for another version or icon size.
pub fn tray_request(b: &[u8]) -> Result<super::desktop::tray::Data, NtStatus> {
    use super::desktop::tray;
    if b.len() < TRAY_REQUEST {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let u32_at = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    if u32_at(0) != TRAY_REQUEST_VERSION {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let side = u32_at(56) as usize;
    if side > TRAY_MAX_SIDE {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let text = |at: usize, n: usize| -> Result<Vec<u16>, NtStatus> {
        let units = &b[at..at + 2 * n];
        let len = units.chunks_exact(2).position(|u| u == [0, 0]).unwrap_or(n);
        let mut v = Vec::new();
        v.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
        v.extend(units[..2 * len].chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])));
        Ok(v)
    };
    let tip_at = TRAY_TEXT_AT;
    let title_at = tip_at + 2 * tray::TIP_LEN;
    let info_at = title_at + 2 * tray::TITLE_LEN;
    let mut given = Vec::new();
    given.try_reserve_exact(side * side).map_err(|_| NtStatus::NO_MEMORY)?;
    given.extend(
        b[TRAY_ICON_AT..TRAY_ICON_AT + 4 * side * side]
            .chunks_exact(4)
            .map(|p| u32::from_le_bytes([p[0], p[1], p[2], p[3]])),
    );
    let icon = if side == 0 {
        Vec::new()
    } else {
        super::desktop::scale_icon_to(&given, side, tray::ICON).ok_or(NtStatus::NO_MEMORY)?
    };
    let mut hwnd = [0u8; 8];
    hwnd.copy_from_slice(&b[8..16]);
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&b[40..56]);
    Ok(tray::Data {
        flags: u32_at(4),
        hwnd: u64::from_le_bytes(hwnd),
        uid: u32_at(16),
        callback: u32_at(20),
        state: u32_at(24),
        state_mask: u32_at(28),
        version: u32_at(32),
        info_flags: u32_at(36),
        guid,
        tip: text(tip_at, tray::TIP_LEN)?,
        title: text(title_at, tray::TITLE_LEN)?,
        info: text(info_at, tray::INFO_LEN)?,
        icon,
    })
}

/// GalaTrayIcon(op, *request, length, *rect): Shell_NotifyIcon's
/// message `op` (NIM_ADD, NIM_MODIFY, NIM_DELETE, NIM_SETFOCUS,
/// NIM_SETVERSION) on the caller's session's notification area, or
/// TRAY_RECT (the icon's screen rectangle into `rect`). Fails with
/// STATUS_NOT_SUPPORTED where no shell runs (a bare desktop),
/// OBJECT_NAME_COLLISION for an icon added twice, OBJECT_NAME_NOT_FOUND
/// for one that is not there.
fn gala_tray_icon(call: &mut Call<'_>) -> NtStatus {
    use super::desktop::tray;
    let op = arg!(call, 0) as u32;
    let (ptr, len, out) = (arg!(call, 1), arg!(call, 2) as usize, arg!(call, 3));
    if len != TRAY_REQUEST {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut raw = Vec::new();
    if raw.try_reserve_exact(TRAY_REQUEST).is_err() {
        return NtStatus::NO_MEMORY;
    }
    raw.resize(TRAY_REQUEST, 0u8);
    if call.process.read(ptr, &mut raw).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let data = tri!(tray_request(&raw));
    let shell = &call.process.desk.shell;
    if op == TRAY_RECT {
        let r = tri!(super::desktop::tray_rect(shell, tray::Key::of(&data)));
        let mut b = [0u8; 16];
        for (i, v) in [r.x, r.y, r.w, r.h].into_iter().enumerate() {
            b[4 * i..4 * i + 4].copy_from_slice(&(v as i32).to_le_bytes());
        }
        if call.process.write(out, &b).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        return NtStatus::SUCCESS;
    }
    tri!(super::desktop::tray_op(shell, call.process.id, op, &data));
    NtStatus::SUCCESS
}

/// GalaWindowSetIcon(id, *pixels, size): the window's icon, `size` x
/// `size` 0xAARRGGBB pixels (straight alpha, at most 64; 0 or no pixels:
/// none), shown on its taskbar button.
fn gala_window_set_icon(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let (ptr, size) = (arg!(call, 1), arg!(call, 2) as usize);
    if size > 64 {
        return NtStatus::INVALID_PARAMETER;
    }
    let n = if ptr == 0 { 0 } else { size * size };
    let mut raw = Vec::new();
    if raw.try_reserve_exact(4 * n).is_err() {
        return NtStatus::NO_MEMORY;
    }
    raw.resize(4 * n, 0u8);
    if call.process.read(ptr, &mut raw).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut pixels = Vec::new();
    if pixels.try_reserve_exact(n).is_err() {
        return NtStatus::NO_MEMORY;
    }
    pixels.extend(raw.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok((
        d.set_icon(id, owner, &pixels, size)?,
        None
    ))));
    NtStatus::SUCCESS
}

/// GalaWindowSetTitle(id, *title, length): the caption's text (UTF-16,
/// at most 256 characters).
fn gala_window_set_title(call: &mut Call<'_>) -> NtStatus {
    let id = arg!(call, 0) as u32;
    let (ptr, len) = (arg!(call, 1), (arg!(call, 2) as usize).min(256));
    let mut bytes = [0u8; 512];
    if call.process.read(ptr, &mut bytes[..2 * len]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut title = [0u16; 256];
    for (i, t) in title.iter_mut().take(len).enumerate() {
        *t = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
    }
    let owner = call.process.id;
    tri!(super::desktop::with(&call.process.desk.shell, |d| Ok((
        (),
        Some(d.set_title(id, owner, &title[..len])?)
    ))));
    NtStatus::SUCCESS
}

/// GalaPointerDevices(*Info): the touch screens attached (USB HID
/// digitizers and virtio-input multi-touch devices) as four u32: how many,
/// the most contacts any follows at once, and two reserved (0).
fn gala_pointer_devices(call: &mut Call<'_>) -> NtStatus {
    #[cfg(metal)]
    let (n, max) = crate::input::touch_screens();
    // gala-um and the web platform read no input devices of their own.
    #[cfg(not(metal))]
    let (n, max) = (0u32, 0u32);
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&n.to_le_bytes());
    out[4..8].copy_from_slice(&max.to_le_bytes());
    if call.process.write(arg!(call, 0), &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaScreenInfo(*Info): the screen and its work area (without the
/// taskbar; the whole screen in kiosk mode) as two RECTs (left, top, right, bottom as i32); DEFAULT_SIZE
/// for a desktop nothing shows; STATUS_NOT_SUPPORTED only when it cannot
/// be laid out.
fn gala_screen_info(call: &mut Call<'_>) -> NtStatus {
    let Some((w, h, work_bottom)) = super::desktop::screen_work(&call.process.desk.shell) else {
        return NtStatus::NOT_SUPPORTED;
    };
    let mut out = [0u8; 32];
    for (i, v) in [0, 0, w, h, 0, 0, w, work_bottom].iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    if call.process.write(arg!(call, 0), &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaDisplayDpi(*Info, Set): the caller's desktop's DPI
/// (ARCHITECTURE "Display scaling (DPI)"), as eight u32: the DPI it shows
/// at, the session's system DPI, the DPI recommended for the panel, the
/// panel's density in tenths of a pixel an inch (0: not known), where
/// the DPI came from (0 nothing to measure, 1 the recommendation, 2 the
/// user's), then zeros. `Set` not 0: the console's desktop shows at that
/// DPI from now on (96-192; its caller, `gala display scale`, keeps the
/// choice in the registry), and `*Info` is what it is then.
/// STATUS_INVALID_PARAMETER for a DPI out of range, STATUS_NOT_SUPPORTED
/// for a desktop the screen does not show.
fn gala_display_dpi(call: &mut Call<'_>) -> NtStatus {
    let (out, set) = (arg!(call, 0), arg!(call, 1) as u32);
    let shell = &call.process.desk.shell;
    if set != 0 {
        if set != super::desktop::dpi::SET_RECOMMENDED
            && crate::display::dpi::accepted(set).is_none()
        {
            return NtStatus::INVALID_PARAMETER;
        }
        let (dpi, source) = super::desktop::dpi::target(set);
        let was = super::desktop::dpi::screen();
        let (stretched, told) = tri!(super::desktop::set_dpi(shell, dpi, source));
        let whose = if source == super::desktop::dpi::SOURCE_USER {
            "the user's"
        } else {
            "the recommended"
        };
        crate::info!(
            "display: DPI {dpi} ({}%, was {was}), {whose}, set by pid {}: {stretched} window(s) stretched anew, {told} per-monitor-aware window(s) told",
            crate::display::dpi::percent_of(dpi),
            call.process.id
        );
    }
    let Some((dpi, system)) = super::desktop::dpi_of(shell) else {
        return NtStatus::NOT_SUPPORTED;
    };
    let [_, recommended, ppi, source] = super::desktop::dpi::info();
    let mut bytes = [0u8; 32];
    for (i, v) in [dpi, system, recommended, ppi, source].iter().enumerate() {
        bytes[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    if call.process.write(out, &bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaWindowInput(*Records, MaxRecords, *Count): takes the input waiting
/// for the calling process's windows, oldest first, without waiting. A
/// record is 32 bytes: the window's id (u32), the message (u32), wParam
/// (u64), lParam (u64), and what the message carries beside them (u64:
/// a WM_POINTER message's pointer type and frame, `InputEvent::extra`).
fn gala_window_input(call: &mut Call<'_>) -> NtStatus {
    use super::desktop::InputEvent;
    let (buf, max, count_ptr) =
        (arg!(call, 0), (arg!(call, 1) as u32).min(64) as usize, arg!(call, 2));
    let mut events = [InputEvent::NONE; 64];
    let n =
        super::desktop::take_input(&call.process.desk.shell, call.process.id, &mut events[..max]);
    for (i, e) in events[..n].iter().enumerate() {
        let mut record = [0u8; 32];
        record[0..4].copy_from_slice(&e.window.to_le_bytes());
        record[4..8].copy_from_slice(&e.message.to_le_bytes());
        record[8..16].copy_from_slice(&e.wparam.to_le_bytes());
        record[16..24].copy_from_slice(&e.lparam.to_le_bytes());
        record[24..32].copy_from_slice(&e.extra.to_le_bytes());
        if call.process.write(buf + 32 * i as u64, &record).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    tri!(call.write_u32(count_ptr, n as u32));
    NtStatus::SUCCESS
}

/// NtCreateDirectoryObject(*DirectoryHandle, DesiredAccess,
///   ObjectAttributes): a new object directory (gone with its last handle);
/// an existing name is STATUS_OBJECT_NAME_COLLISION unless OBJ_OPENIF.
fn nt_create_directory_object(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let directory = ObjectBody::Directory(super::object::Directory::default());
    let Ok(object) = KObject::new(directory) else { return NtStatus::NO_MEMORY };
    create_object(call, out, access, attrs_ptr, object, |o| o.as_directory().is_some())
}

const OBJECT_BASIC_INFORMATION: u64 = 0;
const OBJECT_NAME_INFORMATION: u64 = 1;
const OBJECT_TYPE_INFORMATION: u64 = 2;
const OBJECT_TYPE_INFORMATION_SIZE: usize = 0x68;
/// OBJECT_HANDLE_FLAG_INFORMATION { BOOLEAN Inherit; BOOLEAN ProtectFromClose; }
const OBJECT_HANDLE_FLAG_INFORMATION: u64 = 4;
const OBJECT_BASIC_INFORMATION_SIZE: usize = 56;

/// The name of `object`: its place in the object directory or, for a file,
/// its device's followed by its path there (the hard link it was opened by).
pub fn object_name(object: &ObjectRef) -> Result<Vec<u16>, NtStatus> {
    let (device, path) = match &object.body {
        ObjectBody::File(f) => (file::VOLUME_DEVICE, file::handle_path(f)?),
        ObjectBody::VolumeFile(_) => (file::VOLUME_DEVICE, Vec::new()),
        ObjectBody::Null(_) => ("\\Device\\Null", Vec::new()),
        _ => return namespace::full_name(object).map_err(|_| NtStatus::NO_MEMORY),
    };
    let mut name = Vec::new();
    name.try_reserve_exact(device.len() + path.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    name.extend(device.encode_utf16());
    name.try_extend_from_slice(&path).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(name)
}

/// NtQueryObject(Handle, ObjectInformationClass, Buffer, Length, *ReturnLength)
fn nt_query_object(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as usize, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    let mut out = Vec::new();
    match class {
        OBJECT_BASIC_INFORMATION => {
            // Attributes, GrantedAccess, HandleCount, PointerCount, pool
            // charges, reserved, info sizes, CreationTime.
            if out.try_reserve(OBJECT_BASIC_INFORMATION_SIZE).is_err() {
                return NtStatus::NO_MEMORY;
            }
            out.resize(OBJECT_BASIC_INFORMATION_SIZE, 0u8);
            let put = |out: &mut Vec<u8>, off: usize, v: u32| {
                out[off..off + 4].copy_from_slice(&v.to_le_bytes())
            };
            put(&mut out, 0, entry.attributes & !OBJ_OWN_CLOSE);
            put(&mut out, 4, entry.access);
            put(&mut out, 8, entry.object.handle_count() as u32);
            put(&mut out, 12, KArc::strong_count(&entry.object) as u32);
        }
        OBJECT_HANDLE_FLAG_INFORMATION => {
            let flags = [
                u8::from(entry.attributes & HANDLE_ATTRIBUTES != 0),
                u8::from(entry.attributes & OBJ_PROTECT_CLOSE != 0),
            ];
            if out.try_extend_from_slice(&flags).is_err() {
                return NtStatus::NO_MEMORY;
            }
        }
        OBJECT_NAME_INFORMATION => {
            let mut name = tri!(object_name(&entry.object));
            if matches!(entry.object.body, ObjectBody::File(_)) {
                super::sysview::shown(call.process.guest, &mut name);
            }
            // A pipe is named below its file system; one without a name
            // (CreatePipe's) has none to tell.
            if let ObjectBody::Pipe(end) = &entry.object.body {
                if end.name().is_empty() {
                    return NtStatus::OBJECT_PATH_INVALID;
                }
                let device = "\\Device\\NamedPipe".encode_utf16();
                let slash = (end.name()[0] != u16::from(b'\\')).then_some(u16::from(b'\\'));
                for c in device.chain(slash).chain(end.name().iter().copied()) {
                    if name.try_push(c).is_err() {
                        return NtStatus::NO_MEMORY;
                    }
                }
            }
            // OBJECT_NAME_INFORMATION { UNICODE_STRING Name; } followed by
            // the NUL-terminated string the Buffer field points to.
            let bytes = name.len() * 2;
            let total = 16 + if name.is_empty() { 0 } else { bytes + 2 };
            if out.try_reserve(total).is_err() {
                return NtStatus::NO_MEMORY;
            }
            out.resize(total, 0u8);
            if !name.is_empty() {
                out[0..2].copy_from_slice(&(bytes as u16).to_le_bytes());
                out[2..4].copy_from_slice(&(bytes as u16 + 2).to_le_bytes());
                out[8..16].copy_from_slice(&(buffer + 16).to_le_bytes());
                for (i, c) in name.iter().enumerate() {
                    out[16 + 2 * i..18 + 2 * i].copy_from_slice(&c.to_le_bytes());
                }
            }
        }
        OBJECT_TYPE_INFORMATION => {
            // OBJECT_TYPE_INFORMATION (0x68 bytes: TypeName, counts and
            // pool usage, InvalidAttributes, GenericMapping at 0x44,
            // ValidAccessMask at 0x54, ...) followed by the NUL-terminated
            // type name TypeName.Buffer points to.
            let name = entry.object.type_name();
            let total = OBJECT_TYPE_INFORMATION_SIZE + 2 * name.len() + 2;
            if out.try_reserve(total).is_err() {
                return NtStatus::NO_MEMORY;
            }
            out.resize(total, 0u8);
            let bytes = 2 * name.len() as u16;
            out[0..2].copy_from_slice(&bytes.to_le_bytes());
            out[2..4].copy_from_slice(&(bytes + 2).to_le_bytes());
            let at = buffer + OBJECT_TYPE_INFORMATION_SIZE as u64;
            out[8..16].copy_from_slice(&at.to_le_bytes());
            let m = entry.object.mapping();
            for (i, v) in [m.read, m.write, m.execute, m.all, m.all].iter().enumerate() {
                out[0x44 + 4 * i..0x48 + 4 * i].copy_from_slice(&v.to_le_bytes());
            }
            for (i, c) in name.bytes().enumerate() {
                let at = OBJECT_TYPE_INFORMATION_SIZE + 2 * i;
                out[at..at + 2].copy_from_slice(&u16::from(c).to_le_bytes());
            }
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, out.len() as u32));
    }
    if length < out.len() {
        // Room for a name's UNICODE_STRING but not for the name is another
        // status.
        let string = class == OBJECT_NAME_INFORMATION && length >= 16;
        return if string { NtStatus::BUFFER_OVERFLOW } else { NtStatus::INFO_LENGTH_MISMATCH };
    }
    if call.process.write(buffer, &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// NtSetInformationObject(Handle, ObjectInformationClass, Buffer, Length):
/// ObjectHandleFlagInformation (SetHandleInformation) only.
fn nt_set_information_object(call: &mut Call<'_>) -> NtStatus {
    let handle = Handle(arg!(call, 0));
    let (class, buffer, length) =
        (arg!(call, 1) as u32 as u64, arg!(call, 2), arg!(call, 3) as u32);
    if class != OBJECT_HANDLE_FLAG_INFORMATION {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if length < 2 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut flags = [0u8; 2];
    if call.process.read(buffer, &mut flags).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let attributes = if flags[0] != 0 { HANDLE_ATTRIBUTES } else { 0 }
        | if flags[1] != 0 { OBJ_PROTECT_CLOSE } else { 0 };
    let mut table = call.process.handles.lock();
    let Some(entry) = table.get(handle) else { return NtStatus::INVALID_HANDLE };
    table.set_attributes(handle, attributes | entry.attributes & OBJ_OWN_CLOSE);
    drop(table);
    NtStatus::SUCCESS
}

fn event_object(call: &Call<'_>, h: Handle, access: u32) -> Result<ObjectRef, NtStatus> {
    let entry = call.handle(h)?;
    let object = entry.require(access)?.clone();
    match object.body {
        ObjectBody::Event(_) => Ok(object),
        _ => Err(NtStatus::OBJECT_TYPE_MISMATCH),
    }
}

/// NtSetEvent(EventHandle, *PreviousState)
fn nt_set_event(call: &mut Call<'_>) -> NtStatus {
    let event = tri!(event_object(call, Handle(arg!(call, 0)), EVENT_MODIFY_STATE));
    let previous = wait::set_signal(&event, 1);
    let prev_ptr = arg!(call, 1);
    if prev_ptr != 0 {
        tri!(call.write_u32(prev_ptr, previous as u32));
    }
    NtStatus::SUCCESS
}

/// NtClearEvent(EventHandle)
/// NtPulseEvent(EventHandle, PreviousState): signal the event, release
/// the threads waiting on it now, leave it unsignaled (`wait::pulse`).
fn nt_pulse_event(call: &mut Call<'_>) -> NtStatus {
    let event = tri!(event_object(call, Handle(arg!(call, 0)), EVENT_MODIFY_STATE));
    let previous = wait::pulse(&event);
    let prev_ptr = arg!(call, 1);
    if prev_ptr != 0 {
        tri!(call.write_u32(prev_ptr, previous as u32));
    }
    NtStatus::SUCCESS
}

fn nt_clear_event(call: &mut Call<'_>) -> NtStatus {
    let event = tri!(event_object(call, Handle(arg!(call, 0)), EVENT_MODIFY_STATE));
    wait::set_signal(&event, 0);
    NtStatus::SUCCESS
}

/// NtQueryEvent(EventHandle, EventInformationClass, Buffer, Length, *ReturnLength)
fn nt_query_event(call: &mut Call<'_>) -> NtStatus {
    let event = tri!(event_object(call, Handle(arg!(call, 0)), EVENT_QUERY_STATE));
    // Length is a ULONG: only the low 32 bits are defined.
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    if class != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if length < 8 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let ObjectBody::Event(e) = &event.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    // EVENT_BASIC_INFORMATION { EVENT_TYPE EventType; LONG EventState; }
    let kind = match e.kind {
        EventType::Notification => 0u32,
        EventType::Synchronization => 1,
    };
    tri!(call.write_u32(buffer, kind));
    tri!(call.write_u32(buffer + 4, e.dispatcher.signal_state() as u32));
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, 8));
    }
    NtStatus::SUCCESS
}

/// Resolves a handle to a waitable object the handle may synchronize on.
fn waitable(call: &Call<'_>, h: Handle) -> Result<ObjectRef, NtStatus> {
    let entry = call.handle(h)?;
    let object = entry.require(SYNCHRONIZE)?.clone();
    if object.dispatcher().is_none() {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(object)
}

/// NtWaitForSingleObject(Handle, Alertable, *Timeout)
fn nt_wait_for_single_object(call: &mut Call<'_>) -> NtStatus {
    let object = tri!(waitable(call, Handle(arg!(call, 0))));
    let timeout = tri!(call.timeout(arg!(call, 2)));
    let alertable = arg!(call, 1) as u8 != 0;
    wait_for_one(call, object, timeout, alertable)
}

fn wait_for_one(
    call: &mut Call<'_>,
    object: ObjectRef,
    timeout: Timeout,
    alertable: bool,
) -> NtStatus {
    let objects = [object];
    let status = wait::wait_for_alertable(
        &objects,
        false,
        timeout,
        alertable,
        wait::WaitReason::UserRequest,
    );
    drop(objects);
    deliver_apc_after(call, status)
}

/// NtSignalAndWaitForSingleObject(SignalHandle, WaitHandle, Alertable,
/// *Timeout): sets an event, releases a semaphore by one or a mutex, then
/// waits. Nothing is signaled unless everything asked for is right, and
/// signaling a mutex needs no right to it, as on Windows. Another thread
/// may run between the two, which Windows documents too. A handover goes
/// on with the wait alone (`restart_as`).
fn nt_signal_and_wait_for_single_object(call: &mut Call<'_>) -> NtStatus {
    use super::object::{SEMAPHORE_MODIFY_STATE, semaphore_release};
    let timeout = tri!(call.timeout(arg!(call, 3)));
    let signal = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(waitable(call, Handle(arg!(call, 1))));
    let alertable = arg!(call, 2) as u8 != 0;
    match &signal.object.body {
        ObjectBody::Event(_) => {
            wait::set_signal(tri!(signal.require(EVENT_MODIFY_STATE)), 1);
        }
        ObjectBody::Semaphore(s) => {
            let semaphore = tri!(signal.require(SEMAPHORE_MODIFY_STATE));
            tri!(wait::update_signal(semaphore, |count| semaphore_release(count, s.maximum, 1)));
        }
        ObjectBody::Mutant(_) => {
            tri!(release_mutant(&signal.object));
        }
        _ => return NtStatus::OBJECT_TYPE_MISMATCH,
    }
    drop(signal);
    wait_for_one(call, object, timeout, alertable)
}

const MAXIMUM_WAIT_OBJECTS: u64 = 64;

/// NtWaitForMultipleObjects(Count, Handles[], WaitType, Alertable, *Timeout)
fn nt_wait_for_multiple_objects(call: &mut Call<'_>) -> NtStatus {
    let (count, array, wait_type) =
        (arg!(call, 0) as u32 as u64, arg!(call, 1), arg!(call, 2) as u32);
    if count == 0 || count > MAXIMUM_WAIT_OBJECTS {
        return NtStatus::INVALID_PARAMETER_1;
    }
    let wait_all = match wait_type {
        0 => true,
        1 => false,
        _ => return NtStatus::INVALID_PARAMETER_3,
    };
    let timeout = tri!(call.timeout(arg!(call, 4)));
    let mut objects = Vec::new();
    if objects.try_reserve(count as usize).is_err() {
        return NtStatus::NO_MEMORY;
    }
    for i in 0..count {
        let h = Handle(tri!(call.read_u64(array + 8 * i)));
        let _ = objects.try_push(tri!(waitable(call, h)));
    }
    // WaitAll may not name an object twice (the same handle or two handles
    // to it): a satisfied wait would consume it twice (a semaphore's count
    // 1 became -1). Windows refuses it (smprace_test); WaitAny is fine.
    if wait_all && wait::has_duplicates(&objects) {
        return NtStatus::INVALID_PARAMETER_MIX;
    }
    let alertable = arg!(call, 3) as u8 != 0;
    let status = wait::wait_for_alertable(
        &objects,
        wait_all,
        timeout,
        alertable,
        wait::WaitReason::UserRequest,
    );
    drop(objects);
    deliver_apc_after(call, status)
}

/// NtDelayExecution(Alertable, *DelayInterval)
fn nt_delay_execution(call: &mut Call<'_>) -> NtStatus {
    let ptr = arg!(call, 1);
    if ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let status = wait::delay(tri!(call.timeout(ptr)), arg!(call, 0) as u8 != 0);
    deliver_apc_after(call, status)
}

fn is_timer(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::Timer(_))
}

fn timer_object(call: &Call<'_>, h: u64, access: u32) -> Result<ObjectRef, NtStatus> {
    let entry = call.handle(Handle(h))?;
    let object = entry.require(access)?.clone();
    if is_timer(&object) { Ok(object) } else { Err(NtStatus::OBJECT_TYPE_MISMATCH) }
}

/// NtCreateTimer(*TimerHandle, DesiredAccess, ObjectAttributes, TimerType)
fn nt_create_timer(call: &mut Call<'_>) -> NtStatus {
    use super::object::{Timer, TimerState};
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let synchronization = match arg!(call, 3) as u32 {
        0 => false, // NotificationTimer
        1 => true,  // SynchronizationTimer
        _ => return NtStatus::INVALID_PARAMETER_4,
    };
    let timer = Timer {
        dispatcher: Dispatcher::new(0),
        synchronization,
        state: IrqMutex::new(TimerState::default()),
        serial: Timer::serial(),
    };
    let Ok(object) = KObject::new(ObjectBody::Timer(timer)) else { return NtStatus::NO_MEMORY };
    create_object(call, out, access, attrs_ptr, object, is_timer)
}

/// NtOpenTimer(*TimerHandle, DesiredAccess, ObjectAttributes)
fn nt_open_timer(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_timer));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtSetTimer(TimerHandle, *DueTime, TimerApcRoutine, TimerContext,
///            ResumeTimer, Period (ms), *PreviousState)
fn nt_set_timer(call: &mut Call<'_>) -> NtStatus {
    use super::timer;
    let object = tri!(timer_object(call, arg!(call, 0), super::object::TIMER_MODIFY_STATE));
    let due_ptr = arg!(call, 1);
    if due_ptr == 0 {
        return NtStatus::INVALID_PARAMETER_2;
    }
    let due = tri!(call.read_u64(due_ptr)) as i64;
    let period = arg!(call, 5) as u32 as i32;
    if period < 0 {
        return NtStatus::INVALID_PARAMETER_6;
    }
    let (routine, context) = (arg!(call, 2), arg!(call, 3));
    let apc = (routine != 0).then_some((routine, context));
    let now = platform::system_time();
    let due_time = timer::due_system_time(due, now);
    let ticks = timer::due_tick(due, platform::ticks(), now);
    // A wake timer: armed as one where the machine can be woken by a
    // timer, else an ordinary timer and STATUS_TIMER_RESUME_IGNORED
    // (SetWaitableTimer: TRUE with ERROR_NOT_SUPPORTED).
    let asked_resume = arg!(call, 4) as u8 != 0;
    let resume = asked_resume && wake_timer_offered(call, due_time.saturating_sub(now));
    let previous = tri!(timer::arm(
        &object,
        ticks,
        due_time,
        timer::period_ticks(period as u32),
        due > 0,
        apc,
        resume
    ));
    let ptr = arg!(call, 6);
    if ptr != 0 && call.process.write(ptr, &[u8::from(previous)]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if asked_resume && !resume {
        return NtStatus::TIMER_RESUME_IGNORED;
    }
    NtStatus::SUCCESS
}

/// A program asks for a wake timer due `due` (100 ns units) from now:
/// whether this machine can wake for it (logged: the first 16 wake timers
/// set, every refusal's first of a process).
fn wake_timer_offered(call: &Call<'_>, due: u64) -> bool {
    use core::sync::atomic::{AtomicU32, Ordering};
    static SAID: AtomicU32 = AtomicU32::new(0);
    let (pid, name) = (call.process.id, call.process.name);
    match platform::wake_timers() {
        Ok(()) => {
            if SAID.fetch_add(1, Ordering::Relaxed) < 16 {
                crate::info!(
                    "timer: pid {pid} ({name}) sets a wake timer (fResume) due in {} ms",
                    due / 10_000
                );
            }
            true
        }
        Err(why) => {
            if SAID.fetch_add(1, Ordering::Relaxed) < 16 {
                crate::info!(
                    "timer: pid {pid} ({name}) asks for a wake timer (fResume): this machine wakes by no timer ({why}): STATUS_TIMER_RESUME_IGNORED"
                );
            }
            false
        }
    }
}

/// NtCancelTimer(TimerHandle, *CurrentState)
fn nt_cancel_timer(call: &mut Call<'_>) -> NtStatus {
    let object = tri!(timer_object(call, arg!(call, 0), super::object::TIMER_MODIFY_STATE));
    let current = tri!(super::timer::cancel(&object));
    let ptr = arg!(call, 1);
    if ptr != 0 && call.process.write(ptr, &[u8::from(current)]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// NtQueryTimer(TimerHandle, Class, Buffer, Length, *ReturnLength):
/// TIMER_BASIC_INFORMATION { RemainingTime, TimerState }.
fn nt_query_timer(call: &mut Call<'_>) -> NtStatus {
    let object = tri!(timer_object(call, arg!(call, 0), super::object::TIMER_QUERY_STATE));
    if arg!(call, 1) as u32 != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let signaled = object.dispatcher().is_some_and(|d| d.signal_state() > 0);
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&super::timer::remaining(&object).to_le_bytes());
    b[8] = u8::from(signaled);
    call.return_info(&b, arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4))
}

pub(in crate::nt) const THREAD_GET_CONTEXT: u32 = 0x0008;
pub(in crate::nt) const THREAD_SET_CONTEXT: u32 = 0x0010;

/// A thread, of any process, from a handle with `access`.
fn thread_object(call: &Call<'_>, h: u64, access: u32) -> Result<ObjectRef, NtStatus> {
    let entry = call.handle(Handle(h))?;
    let object = entry.require(access)?.clone();
    match &object.body {
        ObjectBody::Thread(_) => Ok(object),
        _ => Err(NtStatus::OBJECT_TYPE_MISMATCH),
    }
}

/// The thread whose CONTEXT NtGetContextThread or NtSetContextThread is
/// for: one whose program has the caller's kind of registers (an x64
/// program's thread and an ARM64 program's exchange no CONTEXT).
pub(in crate::nt) fn context_object(
    call: &Call<'_>,
    h: u64,
    access: u32,
) -> Result<ObjectRef, NtStatus> {
    let object = thread_object(call, h, access)?;
    match &object.body {
        ObjectBody::Thread(t) if t.process.guest != call.process.guest => {
            super::ledger::record("NtGetContextThread", "a thread of another machine", h);
            Err(NtStatus::NOT_SUPPORTED)
        }
        _ => Ok(object),
    }
}

/// The calling thread's user registers as they will be when this system
/// call returns (the result STATUS_SUCCESS).
pub(in crate::nt) fn caller_regs(call: &Call<'_>) -> UserRegs {
    let mut regs = call.frame.return_regs();
    regs.set_syscall_result(0);
    regs
}

/// NtSuspendThread(ThreadHandle, *PreviousSuspendCount)
fn nt_suspend_thread(call: &mut Call<'_>) -> NtStatus {
    let h = arg!(call, 0);
    // kernel32's SuspendThread answers (DWORD)-1 whatever the reason and
    // a program may take that as fatal, leaving nothing of its own
    // behind: the refusal is recorded here, the ones `thread::suspend`
    // makes itself in there (nt/thread.rs).
    let object = match thread_object(call, h, THREAD_SUSPEND_RESUME) {
        Ok(object) => object,
        Err(status) => {
            thread::refused("suspension", None, h, status);
            return status;
        }
    };
    let previous = tri!(thread::suspend(&object));
    let ptr = arg!(call, 1);
    if ptr != 0 {
        tri!(call.write_u32(ptr, previous));
    }
    NtStatus::SUCCESS
}

/// NtQueueApcThreadEx2(ThreadHandle, ReserveHandle, ApcFlags,
/// ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3) as QueueUserAPC2
/// calls it: `ApcFlags` 1 (QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC) queues
/// an APC every return to user mode runs, 0 one that waits for an
/// alertable wait. Windows refuses every other flag with
/// STATUS_INVALID_PARAMETER (measured on the pinned build:
/// ERROR_INVALID_PARAMETER from QueueUserAPC2).
///
/// `ReserveHandle` names an APC reserve object (NtAllocateReserveObject),
/// which gala has none of. QueueUserAPC2 passes zero; anything else is
/// STATUS_INVALID_PARAMETER, as the pinned build answers for a handle to
/// another type and for one that names nothing alike (`apc_test`), so
/// the reserve is refused before the thread handle is looked at.
fn nt_queue_apc_thread_ex2(call: &mut Call<'_>) -> NtStatus {
    let flags = arg!(call, 2);
    if flags > 1 || arg!(call, 1) != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    // The type comes before the rights, as ObReferenceObjectByHandle
    // checks them: a handle to something that is not a thread is
    // STATUS_OBJECT_TYPE_MISMATCH whatever it grants (an event's
    // EVENT_ALL_ACCESS does not grant THREAD_SET_CONTEXT, so the other
    // order would answer STATUS_ACCESS_DENIED).
    if !matches!(entry.object.body, ObjectBody::Thread(_)) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let object = tri!(entry.require(THREAD_SET_CONTEXT));
    let apc = thread::UserApc::new(
        arg!(call, 3),
        [arg!(call, 4), arg!(call, 5), arg!(call, 6)],
        flags == 1,
    );
    match thread::queue_user_apc(object, apc) {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => e,
    }
}

/// NtQueueApcThread(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2,
///                  ApcArgument3)
fn nt_queue_apc_thread(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    // The type comes before the rights, as ObReferenceObjectByHandle
    // checks them: a handle to something that is not a thread is
    // STATUS_OBJECT_TYPE_MISMATCH whatever it grants (an event's
    // EVENT_ALL_ACCESS does not grant THREAD_SET_CONTEXT, so the other
    // order would answer STATUS_ACCESS_DENIED).
    if !matches!(entry.object.body, ObjectBody::Thread(_)) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let object = tri!(entry.require(THREAD_SET_CONTEXT));
    let apc =
        thread::UserApc::new(arg!(call, 1), [arg!(call, 2), arg!(call, 3), arg!(call, 4)], false);
    match thread::queue_user_apc(object, apc) {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => e,
    }
}

const DUPLICATE_CLOSE_SOURCE: u32 = 1;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const DUPLICATE_SAME_ATTRIBUTES: u32 = 4;

/// NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess,
///                   *TargetHandle, DesiredAccess, HandleAttributes, Options)
fn nt_duplicate_object(call: &mut Call<'_>) -> NtStatus {
    let source_process = tri!(call.dup_process(arg!(call, 0), PROCESS_DUP_HANDLE));
    let source = Handle(arg!(call, 1));
    let (target_process, out, access, attributes, options) = (
        arg!(call, 2),
        arg!(call, 3),
        arg!(call, 4) as u32,
        arg!(call, 5) as u32,
        arg!(call, 6) as u32,
    );
    // A source that NtClose would refuse stays open, and the call goes on
    // as if it had closed (Windows 11: a desktop's handle).
    let close_source = |p: &KArc<Process>| {
        if p.ui.holds(source.0) {
            return true;
        }
        let closed = p.handles.lock().close_unprotected(source);
        !matches!(closed, Err(NtStatus::INVALID_HANDLE))
    };
    // DUPLICATE_CLOSE_SOURCE closes the source whatever else happens (the
    // DuplicateHandle docs); with no target process or no target handle it
    // only closes (Go's os/exec closes handles this way).
    let close_only = target_process == 0 || out == 0;
    if options & DUPLICATE_CLOSE_SOURCE != 0 && close_only {
        return if close_source(&source_process) {
            NtStatus::SUCCESS
        } else {
            NtStatus::INVALID_HANDLE
        };
    }
    let target = match call.dup_process(target_process, PROCESS_DUP_HANDLE) {
        Ok(p) => p,
        Err(status) => {
            if options & DUPLICATE_CLOSE_SOURCE != 0 {
                close_source(&source_process);
            }
            return status;
        }
    };
    if out == 0 {
        // Nowhere to return a duplicate: nothing to do.
        return NtStatus::SUCCESS;
    }
    // The pseudo-handles name the caller's own process and thread.
    let entry = if KArc::ptr_eq(&source_process, &call.process) {
        tri!(call.handle(source))
    } else {
        tri!(source_process.handles.lock().get(source).ok_or(NtStatus::INVALID_HANDLE))
    };
    // Access within the source handle's is granted as asked; more than it
    // has goes through an access check against the object's security
    // descriptor (an object with an empty DACL grants nothing more:
    // Chromium tells its read-only shared memory handles so).
    let access = if options & DUPLICATE_SAME_ACCESS != 0 {
        entry.access
    } else {
        let wanted = entry.object.mapping().map(access);
        if wanted & !entry.access == 0 {
            wanted
        } else {
            match security_calls::check_object(call, &entry.object, wanted) {
                Ok(granted) => granted,
                Err(e) => {
                    if options & DUPLICATE_CLOSE_SOURCE != 0 {
                        close_source(&source_process);
                    }
                    return e;
                }
            }
        }
    };
    let new = HandleEntry {
        access,
        attributes: if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
            entry.attributes & !OBJ_OWN_CLOSE
        } else {
            attributes
        },
        object: entry.object.clone(),
    };
    let inserted = target.handles.lock().insert(new);
    let handle = match inserted {
        Ok(h) => h,
        Err(e) => return e,
    };
    if options & DUPLICATE_CLOSE_SOURCE != 0 {
        close_source(&source_process);
    }
    if call.write_u64(out, handle.0).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

use super::platform::PERFORMANCE_FREQUENCY;

/// NtQueryPerformanceCounter(*Counter, *Frequency)
fn nt_query_performance_counter(call: &mut Call<'_>) -> NtStatus {
    let (counter, frequency) = (arg!(call, 0), arg!(call, 1));
    tri!(call.write_u64(counter, platform::monotonic_ns() / 100));
    if frequency != 0 {
        tri!(call.write_u64(frequency, PERFORMANCE_FREQUENCY));
    }
    NtStatus::SUCCESS
}

/// NtQuerySystemTime(*SystemTime)
fn nt_query_system_time(call: &mut Call<'_>) -> NtStatus {
    tri!(call.write_u64(arg!(call, 0), platform::system_time()));
    NtStatus::SUCCESS
}

/// NtCreateThread(*ThreadHandle, DesiredAccess, ObjectAttributes,
///                ProcessHandle, *ClientId, *ThreadContext, *InitialTeb,
///                CreateSuspended)
fn nt_create_thread(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    tri!(call.check_current_process(Handle(arg!(call, 3))));
    let (cid_ptr, ctx_ptr, teb_ptr) = (arg!(call, 4), arg!(call, 5), arg!(call, 6));
    let suspended = arg!(call, 7) as u8 != 0;
    if ctx_ptr == 0 || teb_ptr == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    // The CONTEXT of the process's ABI (`abi::Guest`).
    let mut ctx = [0u8; super::abi::MAX_CONTEXT_SIZE];
    let ctx = &mut ctx[..super::abi::context_size(call.process.guest)];
    if call.process.read(ctx_ptr, ctx).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let ctx = &*ctx;
    let (regs, win32_start) = super::abi::thread_start(call.process.guest, ctx);
    // INITIAL_TEB { OldStackBase, OldStackLimit, StackBase, StackLimit,
    // StackAllocationBase }, read whole: a pointer near the top of the
    // address space is a failed read, never arithmetic past its end.
    let mut initial_teb = [0u8; 40];
    if call.process.read(teb_ptr, &mut initial_teb).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let word = |i: usize| {
        let mut w = [0u8; 8];
        w.copy_from_slice(&initial_teb[8 * i..8 * i + 8]);
        u64::from_le_bytes(w)
    };
    let (stack_base, stack_limit, stack_bottom) = (word(2), word(3), word(4));
    // OBJECT_ATTRIBUTES' descriptor, taken before the thread exists: a
    // bad pointer fails the call with nothing made, as on Windows.
    let security = tri!(security_calls::capture_object_security(call, attrs));
    let object = if call.process.wow64.is_some() {
        tri!(create_wow64_thread(call, ctx, (stack_base, stack_limit, stack_bottom), suspended))
    } else {
        tri!(thread::create(
            &call.process,
            regs,
            win32_start,
            (stack_base, stack_limit, stack_bottom),
            suspended
        ))
    };
    let ObjectBody::Thread(t) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let tid = t.id;
    // OBJECT_ATTRIBUTES: the thread's descriptor and OBJ_INHERIT.
    tri!(security_calls::assign_captured(call, &object, security));
    let handle_attributes = tri!(call.handle_attributes(attrs));
    let status = call.return_handle(out, object.clone(), access, handle_attributes);
    if status != NtStatus::SUCCESS {
        thread::request_termination(&object, status);
        thread::resume(&object);
        return status;
    }
    if cid_ptr != 0 {
        tri!(call.write_u64(cid_ptr, call.process.id));
        tri!(call.write_u64(cid_ptr + 8, tid));
    }
    NtStatus::SUCCESS
}

/// NtResumeThread(ThreadHandle, *PreviousSuspendCount)
fn nt_resume_thread(call: &mut Call<'_>) -> NtStatus {
    let h = arg!(call, 0);
    // A resume that does not happen is how a thread stays suspended
    // forever, so it is recorded as the suspension is (nt/thread.rs).
    let object =
        match call.handle(Handle(h)).and_then(|e| e.require(THREAD_SUSPEND_RESUME).cloned()) {
            Ok(object) if matches!(object.body, ObjectBody::Thread(_)) => object,
            Ok(_) => {
                thread::refused("resume", None, h, NtStatus::OBJECT_TYPE_MISMATCH);
                return NtStatus::OBJECT_TYPE_MISMATCH;
            }
            Err(status) => {
                thread::refused("resume", None, h, status);
                return status;
            }
        };
    let previous = thread::resume(&object);
    let prev_ptr = arg!(call, 1);
    if prev_ptr != 0 {
        tri!(call.write_u32(prev_ptr, previous));
    }
    NtStatus::SUCCESS
}

/// NtTerminateThread(ThreadHandle, ExitStatus)
fn nt_terminate_thread(call: &mut Call<'_>) -> NtStatus {
    let handle = match Handle(arg!(call, 0)) {
        Handle(0) => Handle::CURRENT_THREAD,
        h => h,
    };
    let status = NtStatus(arg!(call, 1) as u32);
    let entry = tri!(call.handle(handle));
    let object = tri!(entry.require(THREAD_TERMINATE));
    if !matches!(object.body, ObjectBody::Thread(_)) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    if thread::current().is_some_and(|me| KArc::ptr_eq(&me, object)) {
        thread::exit_current_on_return(status);
    } else {
        thread::request_termination(object, status);
    }
    NtStatus::SUCCESS
}

const BASIC_INFORMATION_SIZE: usize = 48;

impl Call<'_> {
    /// Writes an information-class result, honouring Length/ReturnLength.
    fn return_info(&self, data: &[u8], buffer: u64, length: u64, ret_ptr: u64) -> NtStatus {
        if ret_ptr != 0 {
            tri!(self.write_u32(ret_ptr, data.len() as u32));
        }
        if (length as usize) != data.len() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        match self.process.write(buffer, data) {
            Ok(()) => NtStatus::SUCCESS,
            Err(_) => NtStatus::ACCESS_VIOLATION,
        }
    }
}

/// NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength)
fn nt_query_information_thread(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    if class == THREAD_WOW64_CONTEXT {
        let object = tri!(entry.require(THREAD_GET_CONTEXT));
        return super::abi::wow64_context(call, object, (buffer, length, ret_ptr), false);
    }
    let object = tri!(entry.require(THREAD_QUERY_LIMITED_INFORMATION));
    let ObjectBody::Thread(t) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    match class {
        0 => {}
        THREAD_DYNAMIC_CODE_POLICY | THREAD_PAGE_PRIORITY | THREAD_ACTUAL_BASE_PRIORITY => {
            if length != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let v = match class {
                THREAD_DYNAMIC_CODE_POLICY => u32::from(t.makes_code()),
                THREAD_PAGE_PRIORITY => t.hints.memory_priority(),
                _ => t.priority.lock().1 as u32,
            };
            return call.return_info(&v.to_le_bytes(), buffer, length, ret_ptr);
        }
        THREAD_POWER_THROTTLING => {
            tri!(entry.require(THREAD_QUERY_INFORMATION));
            return throttling_of(call, &t.hints, buffer, length, ret_ptr);
        }
        THREAD_TIMES => {
            let times = kernel_user_times(t.create_time, *t.exit_time.lock(), t.cpu_times());
            return call.return_info(&times, buffer, length, ret_ptr);
        }
        THREAD_WIN32_START_ADDRESS => {
            return call.return_info(&t.win32_start.to_le_bytes(), buffer, length, ret_ptr);
        }
        THREAD_AM_I_LAST_THREAD => {
            let last = u32::from(t.process.thread_count() == 1);
            return call.return_info(&last.to_le_bytes(), buffer, length, ret_ptr);
        }
        THREAD_IDEAL_PROCESSOR_EX => {
            // PROCESSOR_NUMBER { Group, Number, Reserved }: gala has one
            // group.
            let cpu = t.ideal_processor() as u8;
            return call.return_info(&[0, 0, cpu, 0], buffer, length, ret_ptr);
        }
        THREAD_IS_TERMINATED => {
            let done = u32::from(t.has_exited());
            return call.return_info(&done.to_le_bytes(), buffer, length, ret_ptr);
        }
        THREAD_IS_IO_PENDING => {
            // A ULONG: its socket, pipe and directory-watch requests
            // outstanding (thread::IoPending).
            let pending = u32::from(t.io_pending());
            return call.return_info(&pending.to_le_bytes(), buffer, length, ret_ptr);
        }
        THREAD_NAME_INFORMATION => {
            // THREAD_NAME_INFORMATION { UNICODE_STRING ThreadName }, the
            // characters right after it (Buffer points there).
            //
            // The whole answer is built while the name is locked and the
            // lock let go before any of it reaches the program's memory:
            // a copy waits for a page that is not there, and no lock may
            // be held across a wait.
            let mut out = Vec::new();
            {
                let name = t.name.lock();
                let bytes = name.len() * 2;
                if out.try_reserve_exact(16 + bytes).is_err() {
                    return NtStatus::NO_MEMORY;
                }
                out.resize(16 + bytes, 0);
                out[0..2].copy_from_slice(&(bytes as u16).to_le_bytes());
                out[2..4].copy_from_slice(&(bytes as u16).to_le_bytes());
                out[8..16].copy_from_slice(&(buffer + 16).to_le_bytes());
                for (i, ch) in name.iter().enumerate() {
                    out[16 + 2 * i..18 + 2 * i].copy_from_slice(&ch.to_le_bytes());
                }
            }
            let need = out.len() as u64;
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, need as u32));
            }
            if length < need {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            if call.process.write(buffer, &out).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            return NtStatus::SUCCESS;
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    // THREAD_BASIC_INFORMATION { ExitStatus, TebBaseAddress, ClientId,
    // AffinityMask, Priority, BasePriority }
    let (priority, base) = *t.priority.lock();
    let mut b = [0u8; BASIC_INFORMATION_SIZE];
    b[0..4].copy_from_slice(&t.exit_status().0.to_le_bytes());
    // A thread that has ended has no TEB: NULL (Windows 11 25H2, which
    // frees it on exit; gala's stays mapped until the process ends).
    let teb = if t.has_exited() { 0 } else { t.teb };
    b[8..16].copy_from_slice(&teb.to_le_bytes());
    b[16..24].copy_from_slice(&t.process.id.to_le_bytes());
    b[24..32].copy_from_slice(&t.id.to_le_bytes());
    b[32..40].copy_from_slice(&t.affinity().to_le_bytes());
    b[40..44].copy_from_slice(&priority.to_le_bytes());
    // BasePriority is the increment over the process's base (Windows 11
    // 25H2: 1 after ThreadBasePriority 1), the saturated ones as set.
    let as_such = t.base_as_such.load(core::sync::atomic::Ordering::Relaxed);
    let increment = super::thread::base_increment(base, as_such);
    b[44..48].copy_from_slice(&increment.to_le_bytes());
    call.return_info(&b, buffer, length, ret_ptr)
}

/// PROCESS_POWER_THROTTLING_STATE and THREAD_POWER_THROTTLING_STATE
/// { Version, ControlMask, StateMask }: the caller says which version it
/// knows, 1.
fn throttling_of(
    call: &Call<'_>,
    hints: &super::hints::Hints,
    buffer: u64,
    length: u64,
    ret_ptr: u64,
) -> NtStatus {
    if length != 12 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    if tri!(call.read_u32(buffer)) != 1 {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut out = [0u8; 12];
    for (to, v) in out.chunks_exact_mut(4).zip(hints.throttling()) {
        to.copy_from_slice(&v.to_le_bytes());
    }
    call.return_info(&out, buffer, length, ret_ptr)
}

/// Sets it: `known` are the bits there are. A thread's may leave the
/// version at 0.
fn set_throttling(
    call: &Call<'_>,
    hints: &super::hints::Hints,
    (buffer, length): (u64, u32),
    known: u32,
    version_0: bool,
) -> NtStatus {
    if length != 12 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let version = tri!(call.read_u32(buffer));
    if version != 1 && !(version_0 && version == 0) {
        return NtStatus::INVALID_PARAMETER;
    }
    let (control, state) = (tri!(call.read_u32(buffer + 4)), tri!(call.read_u32(buffer + 8)));
    tri!(hints.set_throttling(control, state, known));
    NtStatus::SUCCESS
}

/// KERNEL_USER_TIMES { CreateTime, ExitTime, KernelTime, UserTime }, the
/// last two in 100 ns units.
fn kernel_user_times(created: u64, ended: u64, ran: platform::CpuTimes) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (to, time) in
        out.chunks_exact_mut(8).zip([created, ended, ran.kernel / 100, ran.user / 100])
    {
        to.copy_from_slice(&time.to_le_bytes());
    }
    out
}

const THREAD_TIMES: u64 = 1;
const THREAD_PRIORITY: u64 = 2;
const THREAD_BASE_PRIORITY: u64 = 3;
const THREAD_AFFINITY_MASK: u64 = 4;
const THREAD_IMPERSONATION_TOKEN: u64 = 5;
const THREAD_WIN32_START_ADDRESS: u64 = 9;
const THREAD_AM_I_LAST_THREAD: u64 = 12;
const THREAD_IDEAL_PROCESSOR: u64 = 13;
const THREAD_IDEAL_PROCESSOR_EX: u64 = 33;
/// MAXIMUM_PROCESSORS (64-bit): ThreadIdealProcessor's "only ask".
const MAXIMUM_PROCESSORS: u32 = 64;
const THREAD_IS_IO_PENDING: u64 = 16;
const THREAD_HIDE_FROM_DEBUGGER: u64 = 17;
const THREAD_IS_TERMINATED: u64 = 20;
const THREAD_WOW64_CONTEXT: u64 = 29;
const THREAD_PAGE_PRIORITY: u64 = 24;
const THREAD_ACTUAL_BASE_PRIORITY: u64 = 25;
const THREAD_NAME_INFORMATION: u64 = 38;
const THREAD_DYNAMIC_CODE_POLICY: u64 = 42;
const THREAD_POWER_THROTTLING: u64 = 49;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const THREAD_SET_LIMITED_INFORMATION: u32 = 0x0400;
/// The longest thread name kept, in characters.
const MAX_THREAD_NAME: usize = 256;
const THREAD_SET_INFORMATION: u32 = 0x0020;
/// Highest priority (real-time range ends at 31).
const MAXIMUM_PRIORITY: i32 = 31;

/// NtSetInformationThread(ThreadHandle, Class, Buffer, Length)
fn nt_set_information_thread(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length) =
        (arg!(call, 1) as u32 as u64, arg!(call, 2), arg!(call, 3) as u32);
    if class == THREAD_IMPERSONATION_TOKEN {
        return token_calls::set_thread_token(call, &entry, buffer, length);
    }
    if class == THREAD_WOW64_CONTEXT {
        let object = tri!(entry.require(THREAD_SET_CONTEXT));
        return super::abi::wow64_context(call, object, (buffer, length.into(), 0), true);
    }
    if class == THREAD_NAME_INFORMATION {
        // THREAD_NAME_INFORMATION { UNICODE_STRING ThreadName }
        // (SetThreadDescription); kept up to MAX_THREAD_NAME characters.
        let object = tri!(entry.require(THREAD_SET_LIMITED_INFORMATION));
        let ObjectBody::Thread(t) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
        if length != 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let mut name = tri!(call.unicode_string(buffer));
        name.truncate(MAX_THREAD_NAME);
        crate::events::emit(
            crate::events::Category::Thread,
            "thread name",
            format_args!(
                r#""pid":{},"tid":{},"name":{}"#,
                t.process.id,
                t.id,
                crate::events::Utf16(&name)
            ),
        );
        *t.name.lock() = name;
        return NtStatus::SUCCESS;
    }
    // The base priority itself takes less.
    let need = if class == THREAD_ACTUAL_BASE_PRIORITY
        && entry.access & THREAD_SET_LIMITED_INFORMATION != 0
    {
        THREAD_SET_LIMITED_INFORMATION
    } else {
        THREAD_SET_INFORMATION
    };
    let object = tri!(entry.require(need));
    let ObjectBody::Thread(t) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if class == THREAD_POWER_THROTTLING {
        // THREAD_POWER_THROTTLING_EXECUTION_SPEED.
        return set_throttling(call, &t.hints, (buffer, length), 1, true);
    }
    let need = match class {
        THREAD_HIDE_FROM_DEBUGGER => 0,
        THREAD_PRIORITY | THREAD_BASE_PRIORITY | THREAD_IDEAL_PROCESSOR => 4,
        THREAD_IDEAL_PROCESSOR_EX | THREAD_DYNAMIC_CODE_POLICY => 4,
        THREAD_PAGE_PRIORITY | THREAD_ACTUAL_BASE_PRIORITY => 4,
        THREAD_AFFINITY_MASK => 8,
        _ => return NtStatus::INVALID_INFO_CLASS,
    };
    if length != need {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    if class == THREAD_HIDE_FROM_DEBUGGER {
        return NtStatus::SUCCESS; // there is no debugger to hide from
    }
    if class == THREAD_IDEAL_PROCESSOR || class == THREAD_IDEAL_PROCESSOR_EX {
        return set_ideal_processor(call, t, class, buffer);
    }
    if class == THREAD_AFFINITY_MASK {
        let mut v = [0u8; 8];
        if call.process.read(buffer, &mut v).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        // Non-empty and within the process's affinity (all online CPUs).
        let mask = u64::from_le_bytes(v);
        if mask == 0 || mask & !platform::online_mask() != 0 {
            return NtStatus::INVALID_PARAMETER;
        }
        t.set_affinity(mask);
        return NtStatus::SUCCESS;
    }
    let mut v = [0u8; 4];
    if call.process.read(buffer, &mut v).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let value = i32::from_le_bytes(v);
    if class == THREAD_DYNAMIC_CODE_POLICY {
        // A thread's own choice, by its pseudo handle: whether to make
        // code though its process gave that up (nt::mitigation), where it
        // left its threads the choice.
        const CURRENT_THREAD: u64 = -2i64 as u64;
        if arg!(call, 0) != CURRENT_THREAD || !matches!(value, 0 | 1) {
            return NtStatus::INVALID_PARAMETER;
        }
        if value == 1 && !call.process.mitigation.threads_may_opt_out() {
            return NtStatus::ACCESS_DENIED;
        }
        t.set_makes_code(value == 1);
        return NtStatus::SUCCESS;
    }
    if class == THREAD_PAGE_PRIORITY {
        tri!(t.hints.set_memory_priority(value as u32));
        return NtStatus::SUCCESS;
    }
    // A real-time priority (16 and above, LOW_REALTIME_PRIORITY) takes
    // SeIncreaseBasePriorityPrivilege, as the REALTIME class does.
    const LOW_REALTIME_PRIORITY: i32 = 16;
    if matches!(class, THREAD_PRIORITY | THREAD_ACTUAL_BASE_PRIORITY)
        && (LOW_REALTIME_PRIORITY..=MAXIMUM_PRIORITY).contains(&value)
        && !security_calls::holds_privilege(call, 14)
    {
        crate::info!(
            "security: pid {} ({}) may not set thread priority {value}: no \
             SeIncreaseBasePriorityPrivilege",
            call.process.id,
            call.process.name
        );
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let mut p = t.priority.lock();
    match class {
        THREAD_PRIORITY => {
            // KPRIORITY: 1..31.
            if !(1..=MAXIMUM_PRIORITY).contains(&value) {
                return NtStatus::INVALID_PARAMETER;
            }
            p.0 = value;
        }
        THREAD_ACTUAL_BASE_PRIORITY => {
            if !(1..=MAXIMUM_PRIORITY).contains(&value) {
                return NtStatus::INVALID_PARAMETER;
            }
            *p = (value, value);
            t.base_as_such.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        _ => {
            let Some(base) = thread::base_priority(value) else {
                return NtStatus::INVALID_PARAMETER;
            };
            p.1 = base;
            p.0 = p.0.max(base);
            t.base_as_such.store(false, core::sync::atomic::Ordering::Relaxed);
        }
    }
    NtStatus::SUCCESS
}

/// ThreadIdealProcessor (a ULONG: the previous ideal processor is the
/// returned status, as Windows returns it; MAXIMUM_PROCESSORS only asks)
/// and ThreadIdealProcessorEx (a PROCESSOR_NUMBER, the previous one
/// written back). A processor number up to 63 is kept whether or not it
/// is online (Windows accepts them: Wine's thread.c, a WOW64 process's
/// 33); above, or another group, STATUS_INVALID_PARAMETER.
fn set_ideal_processor(call: &Call<'_>, t: &thread::NtThread, class: u64, buffer: u64) -> NtStatus {
    let mut v = [0u8; 4];
    if call.process.read(buffer, &mut v).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if class == THREAD_IDEAL_PROCESSOR {
        let cpu = u32::from_le_bytes(v);
        return match cpu {
            MAXIMUM_PROCESSORS => NtStatus(t.ideal_processor()),
            c if c < MAXIMUM_PROCESSORS => NtStatus(t.set_ideal_processor(c)),
            _ => NtStatus::INVALID_PARAMETER,
        };
    }
    let (group, cpu) = (u16::from_le_bytes([v[0], v[1]]), u32::from(v[2]));
    if group != 0 || cpu >= MAXIMUM_PROCESSORS {
        return NtStatus::INVALID_PARAMETER;
    }
    let previous = t.set_ideal_processor(cpu) as u8;
    if call.process.write(buffer, &[0, 0, previous, 0]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaTrace(Op, A, B, C): the DLL half of `trace_from=`
/// (nt::tracecall). Op 0 asks for the value: A is a buffer of B bytes
/// and C takes the length written as a `u64` (0: nothing is traced, or
/// the buffer is too short for all of it). Op 1 records one call: A is
/// the method's ASCII name, B its length, and C a `[u64; 1 + ARGS]`
/// whose first word says how many argument words follow. Op 2 records
/// what one call answered: A and B name the method as op 1 does, and C
/// is the answer itself, one word by value.
///
/// The answer to op 1 and op 2 is what stops a trace: NO_MORE_ENTRIES
/// once the budget is spent, or once this process is not one
/// `events_pid=` wants, so a DLL that would otherwise make a system call
/// a call stops making them. SUCCESS means the line was written and more
/// are wanted.
fn gala_trace(call: &mut Call<'_>) -> NtStatus {
    const WORDS: usize = 1 + super::tracecall::ARGS;
    match arg!(call, 0) {
        0 => {
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut value = [0u8; super::tracecall::NAME_LEN];
            let len = len.min(value.len());
            let written = super::tracecall::value(&mut value[..len]);
            if call.process.write(arg!(call, 3), &(written as u64).to_ne_bytes()).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            if written != 0 && call.process.write(ptr, &value[..written]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        1 => {
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut name = [0u8; super::tracecall::NAME_LEN];
            let len = len.min(name.len());
            if call.process.read(ptr, &mut name[..len]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let mut bytes = [0u8; WORDS * 8];
            if call.process.read(arg!(call, 3), &mut bytes).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let mut words = [0u64; WORDS];
            for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
                *word = u64::from_ne_bytes(chunk.try_into().unwrap_or_default());
            }
            let count = (words[0] as usize).min(super::tracecall::ARGS);
            let keep = super::tracecall::record(
                call.process.name,
                call.process.id,
                &name[..len],
                &words[1..1 + count],
            );
            if keep { NtStatus::SUCCESS } else { NtStatus::NO_MORE_ENTRIES }
        }
        2 => {
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut name = [0u8; super::tracecall::NAME_LEN];
            let len = len.min(name.len());
            if call.process.read(ptr, &mut name[..len]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let keep = super::tracecall::record_answer(
                call.process.name,
                call.process.id,
                &name[..len],
                arg!(call, 3),
            );
            if keep { NtStatus::SUCCESS } else { NtStatus::NO_MORE_ENTRIES }
        }
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// GalaKeyedMutex(Op, Args, Timeout, Private): the kernel half of
/// gdi32's nine D3DKMT keyed-mutex calls (nt::keyed_mutex), where Op is
/// one of `keyed_mutex::OP_*`. Args is the 40-byte block the ops read
/// and write (`keyed_mutex::ARGS_LEN`, laid out alike in x86 and x64),
/// Timeout the caller's `PLARGE_INTEGER` (the acquire's, so a call
/// reissued after a kernel handover keeps its deadline) and Private the
/// private runtime data of the size the block gives: copied in by a
/// create and a release, out by an acquire that succeeded.
///
/// One service for nine calls because they are one object's operations
/// and the v1 and v2 forms differ only in what they carry; gdi32 does
/// the marshalling, so a WOW64 program needs one argument-shape row
/// (wow64::generic).
fn gala_keyed_mutex(call: &mut Call<'_>) -> NtStatus {
    use super::keyed_mutex;

    let (op, args_ptr) = (arg!(call, 0), arg!(call, 1));
    let (timeout_ptr, private_ptr) = (arg!(call, 2), arg!(call, 3));
    let mut args = [0u8; keyed_mutex::ARGS_LEN];
    if call.process.read(args_ptr, &mut args).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let at32 = |at: usize| u32::from_le_bytes(args[at..at + 4].try_into().unwrap_or_default());
    let at64 = |at: usize| u64::from_le_bytes(args[at..at + 8].try_into().unwrap_or_default());
    let (handle, shared) = (at32(0), at32(4));
    let (key, fence, initial) = (at64(8), at64(16), at64(24));
    let (flags, size) = (at32(32), at32(36) as usize);
    // gala's bound on the private data, and a size with no buffer, which
    // Windows refuses too.
    if size > keyed_mutex::PRIVATE_MAX || (size != 0 && private_ptr == 0) {
        return NtStatus::INVALID_PARAMETER;
    }
    // The data on this frame, both ways: the table's lock is held while
    // it is copied, and the caller's memory is not under it.
    let mut data = [0u8; keyed_mutex::PRIVATE_MAX];
    let pid = call.process.id;
    match op {
        keyed_mutex::OP_CREATE => {
            if size != 0 && call.process.read(private_ptr, &mut data[..size]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let private = if size == 0 { None } else { Some(&data[..size]) };
            match keyed_mutex::create(pid, initial, flags, private) {
                Ok((mutex, shared)) => {
                    tri!(call.write_u32(args_ptr, mutex));
                    tri!(call.write_u32(args_ptr.wrapping_add(4), shared));
                    NtStatus::SUCCESS
                }
                Err(status) => status,
            }
        }
        keyed_mutex::OP_OPEN => match keyed_mutex::open(pid, shared) {
            Ok(mutex) => {
                tri!(call.write_u32(args_ptr, mutex));
                NtStatus::SUCCESS
            }
            Err(status) => status,
        },
        keyed_mutex::OP_ACQUIRE => {
            let timeout = tri!(call.timeout(timeout_ptr));
            let private = if size == 0 { None } else { Some(&mut data[..size]) };
            let (status, fence) = keyed_mutex::acquire(pid, handle, key, timeout, private);
            if status != NtStatus::SUCCESS {
                // The fence the caller already has is 0 and stays it:
                // only a successful acquire reads one.
                return status;
            }
            if size != 0 && call.process.write(private_ptr, &data[..size]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            tri!(call.write_u64(args_ptr.wrapping_add(16), fence));
            NtStatus::SUCCESS
        }
        keyed_mutex::OP_RELEASE => {
            if size != 0 && call.process.read(private_ptr, &mut data[..size]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let private = if size == 0 { None } else { Some(&data[..size]) };
            keyed_mutex::release(pid, handle, key, fence, private)
        }
        keyed_mutex::OP_DESTROY => keyed_mutex::destroy(pid, handle),
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// GalaEtw(Op, A, B, C): the DLL half of `etw=` (nt::etw). Op 0 asks
/// what the run wants of a trace session: A is a buffer of B bytes and C
/// takes the length written as a `u64` (0: no session was asked for, and
/// the DLL asks nothing more for the life of the process). Op 1 hands
/// over one event a session kept: A is the record and B its length
/// (`etw::RECORD_HEAD` and the three blobs it gives the lengths of: the
/// provider's metadata, the event's, and the values).
///
/// The answer to op 1 is what ends a session: NO_MORE_ENTRIES once the
/// budget is spent, so a program whose events nobody is reading any more
/// stops building payloads for them.
fn gala_etw(call: &mut Call<'_>) -> NtStatus {
    match arg!(call, 0) {
        0 => {
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut ask = [0u8; super::etw::ASK_LEN];
            let written = if len >= ask.len() && super::etw::ask(&mut ask, call.process.name) {
                ask.len()
            } else {
                0
            };
            if call.process.write(arg!(call, 3), &(written as u64).to_ne_bytes()).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            if written != 0 && call.process.write(ptr, &ask).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        1 => {
            const HEAD: usize = super::etw::RECORD_HEAD;
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            if !(HEAD..=super::etw::RECORD_MAX).contains(&len) {
                return NtStatus::INVALID_PARAMETER;
            }
            // The whole record on this frame: the decoder reads it
            // without a lock held and without the program's memory
            // under it, so nothing a program does while its line is
            // written can change what the line says.
            let mut record = [0u8; super::etw::RECORD_MAX];
            if call.process.read(ptr, &mut record[..len]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&record[..16]);
            // EVENT_DESCRIPTOR, as the program built it: Level at 4 and
            // Keyword at 8 of the sixteen bytes after the provider id.
            let level = record[16 + 4];
            let keyword =
                u64::from_le_bytes(record[16 + 8..16 + 16].try_into().unwrap_or_default());
            let bytes = u32::from_le_bytes(record[32..36].try_into().unwrap_or_default());
            let length = |at: usize| usize::from(u16::from_le_bytes([record[at], record[at + 1]]));
            let (provider_len, event_len, data_len) = (length(36), length(38), length(40));
            let flags = u16::from_le_bytes([record[42], record[43]]);
            // The DLL's lengths and the length it gave must agree: they
            // are written by one function from one buffer, so a record
            // where they do not is a bug in that function and not an
            // event to report.
            let Some(end) = HEAD
                .checked_add(provider_len)
                .and_then(|n| n.checked_add(event_len))
                .and_then(|n| n.checked_add(data_len))
                .filter(|&n| n <= len)
            else {
                return NtStatus::INVALID_PARAMETER;
            };
            let (provider_meta, rest) = record[HEAD..end].split_at(provider_len);
            let (event_meta, data) = rest.split_at(event_len);
            let logged = super::etw::record(&super::etw::Written {
                process: call.process.name,
                guid: &guid,
                level,
                keyword,
                bytes,
                provider_meta,
                event_meta,
                data,
                flags,
            });
            // The capture at a line the program logged (`stack_at=etw`)
            // is here because this is the one moment the program's own
            // words and its own stack are both in reach: it is the
            // logging thread that is in this call. It follows every
            // event, logged or not, and keeps the session alive when
            // the stream's budget would end it: the budget bounds the
            // log, not the trigger.
            super::stack_at::on_logged(call, data);
            if logged || super::stack_at::wants_events() {
                NtStatus::SUCCESS
            } else {
                NtStatus::NO_MORE_ENTRIES
            }
        }
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// GalaImports(Op, A, B, C): the loader's half of `imports=`
/// (nt::traceimports). Op 0 asks whether this process's imports are
/// armed: A is a buffer of B bytes taking the DLL they must come from
/// and C a `[u64; 2]` taking its length (0: every DLL) and a word of
/// flags, bit 0 of which says that the returns of those calls are
/// trapped as well (`imports_answers=`, so op 2 is worth making). The
/// answer is SUCCESS when they are armed and OBJECT_NAME_NOT_FOUND when
/// they are not, so a process that is not the one named pays one system
/// call for its whole life. Op 1 reports imports the loader has just
/// bound: A is an array of B entries of four words each (the import
/// slot's address, the export's address, the name's address and its
/// length), and C a
/// `[u64; 3]` holding the base and size of the region the loader
/// reserved for their trap addresses and the index in it the chunk
/// starts at (so that one region serves several calls). Each entry that
/// the budget covers has its slot written with `base + index * STRIDE`,
/// so the next call through it faults there. Op 2 says that a walk of
/// the calling thread's frames begins at the stack pointer A with the pc
/// B, so that the returns its calls through armed slots are still
/// waiting for go back where those calls left them; C takes a `u64`, the
/// return address of the call the walk begins in where B is that call's
/// return trap and 0 where it is not. Only the program knows a walk has
/// begun, an exception raised in user mode reaching no kernel path. Op 3
/// asks of `imports_in=` what op 0 asks of the supplying DLL: A is a
/// buffer of B bytes taking the one image whose slots are to be armed
/// and C a `u64` taking its length (0: every image of the process). Its
/// own op rather than another word of op 0's answer, so that each name
/// is read into a buffer of its own.
fn gala_imports(call: &mut Call<'_>) -> NtStatus {
    /// One reported import: slot, target, name, name length.
    const ENTRY: u64 = 4 * 8;
    match arg!(call, 0) {
        0 => {
            if !super::traceimports::program_wanted(call.process.name) {
                return NtStatus::OBJECT_NAME_NOT_FOUND;
            }
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut name = [0u8; super::traceimports::NAME_LEN];
            let len = len.min(name.len());
            let written = super::traceimports::dll(&mut name[..len]);
            let mut answer = [0u8; 16];
            answer[..8].copy_from_slice(&(written as u64).to_ne_bytes());
            let trapped = u64::from(super::traceimports::answers_trapped());
            answer[8..].copy_from_slice(&trapped.to_ne_bytes());
            if call.process.write(arg!(call, 3), &answer).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            if written != 0 && call.process.write(ptr, &name[..written]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        1 => {
            let (entries, count) = (arg!(call, 1), arg!(call, 2));
            let mut region = [0u8; 24];
            if call.process.read(arg!(call, 3), &mut region).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let word = |bytes: &[u8], n: usize| {
                u64::from_ne_bytes(bytes[n * 8..n * 8 + 8].try_into().unwrap_or_default())
            };
            let (base, size, first) = (word(&region, 0), word(&region, 1), word(&region, 2));
            // The region holds the chunks before this one as well, so
            // what it must cover is where this one ends.
            let end = first.saturating_add(count);
            if !super::traceimports::region(&call.process, base, size, end) {
                return NtStatus::INVALID_PARAMETER;
            }
            for index in 0..count {
                let mut entry = [0u8; ENTRY as usize];
                if call.process.read(entries + index * ENTRY, &mut entry).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                let mut name = [0u8; super::traceimports::NAME_LEN];
                let len = (word(&entry, 3) as usize).min(name.len());
                if call.process.read(word(&entry, 2), &mut name[..len]).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                super::traceimports::arm(
                    &call.process,
                    base,
                    first + index,
                    word(&entry, 0),
                    word(&entry, 1),
                    &name[..len],
                );
                // The budget is what stops this: the imports past it
                // keep the export's address, as they would with no
                // option at all.
                if super::traceimports::spent() {
                    break;
                }
            }
            NtStatus::SUCCESS
        }
        2 => {
            let pc = arg!(call, 2);
            let ret = super::traceimports::unwinding(&call.process, arg!(call, 1), pc);
            if call.process.write(arg!(call, 3), &ret.to_ne_bytes()).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        3 => {
            if !super::traceimports::program_wanted(call.process.name) {
                return NtStatus::OBJECT_NAME_NOT_FOUND;
            }
            let (ptr, len) = (arg!(call, 1), arg!(call, 2) as usize);
            let mut name = [0u8; super::traceimports::NAME_LEN];
            let len = len.min(name.len());
            let written = super::traceimports::in_image(&mut name[..len]);
            if call.process.write(arg!(call, 3), &(written as u64).to_ne_bytes()).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            if written != 0 && call.process.write(ptr, &name[..written]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        }
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// GalaRecordMissing(Name, NameLength, What, Detail): counts a gap that
/// gala's user-mode DLLs ran into (ASCII name such as
/// `kernel32.dll!CreateFileW`; What: 1 missing export, 2 unsupported, 3
/// not implemented, 12 a run-time lookup; `ledger::user_what` has them
/// all) in the missing-features ledger.
fn gala_record_missing(call: &mut Call<'_>) -> NtStatus {
    let (ptr, len) = (arg!(call, 0), arg!(call, 1) as usize);
    // As long as the ledger itself keeps: a shorter buffer here would
    // cut names the ledger had room for -- an endpoint's GUID
    // (`rpcrt4.dll!no server at pipe(...)`), a long interface name --
    // and the name is what the entry is about.
    let mut name = [0u8; super::ledger::USER_NAME_LEN];
    let len = len.min(name.len());
    if call.process.read(ptr, &mut name[..len]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let what = super::ledger::user_what(arg!(call, 2) as u32);
    if matches!(what, "stub" | "not implemented" | "stub refused") {
        // Say it now, with the number it was handed, because the ledger
        // is dumped when the `run=` program ends -- which may be never,
        // and is never in a run cut short by a snapshot. Only a stub
        // ends its process; a gap the caller lives with says so without
        // that clause, or the log would name a death that never
        // happened -- a refused stub among them, whose asker is told the
        // name is absent and carries on. The detail goes last so triage
        // still recognizes the line (xtask/src/triage.rs).
        let text = core::str::from_utf8(&name[..len]).unwrap_or("?");
        let ending = if what == "stub" { ", ending the process" } else { "" };
        warn!(
            "{}: {} not implemented{} (detail {:#x})",
            call.process.name,
            text,
            ending,
            arg!(call, 3)
        );
    }
    // A run-time lookup comes in bulk -- a DLL probes for a dozen
    // optional exports as it initializes, and every DLL of a program
    // does -- and it is not a gap, so it takes the bulk share of the
    // ledger's tables like the registry's absent keys: a rarer gap (a
    // missing DLL) still finds room for its name between two dumps, and
    // a lookup the cap keeps out is one the `?bulk` line accounts for.
    // The gap behind a lookup that found nothing has a row of its own
    // from the loader (`missing export`, `stub refused`), which is not
    // bulk and is not lost with it.
    let kind = arg!(call, 2) as u32;
    let record = if what == "looked up" {
        super::ledger::record_user_bulk_kind(&name[..len], what, arg!(call, 3), kind)
    } else {
        super::ledger::record_user_kind(&name[..len], what, arg!(call, 3), kind)
    };
    // The gap in the flight recorder as well as in the ledger, by the
    // handle of the row that holds its name. The ledger answers "which
    // gaps did this boot run into"; it aggregates by service over the
    // whole boot and every process, so it cannot answer "which gap did
    // this thread record just now" -- and that is the question a crash
    // report's account of the calls before an exception asks, where
    // these calls are otherwise printed as a bare `GalaRecordMissing`
    // and say that something was missing, not what (ROADMAP OF). A gap
    // the ledger could not name (a name that is not text, a table with
    // no room) has no handle and leaves no record: there would be
    // nothing to read back.
    //
    // A report the ledger had no room for keeps its name in the
    // recorder's own ring instead: the ledger's caps bound what a boot's
    // rows cost and are right for that, and a bulk report past the cap
    // -- an absent registry value, a run-time lookup -- would otherwise
    // be a gap in the account with nothing to name it. The reason comes
    // back from the recorder rather than being asked for again, because
    // the filter counts what it keeps out (`ledger::Recorded`).
    use super::ledger::Recorded;
    let name = &name[..len];
    let handle = match record {
        Recorded::Row(handle) => Some(handle),
        Recorded::NoRoom => Some(crate::flight::keep_name(name, kind)),
        // No name to keep, and a record with no name still says a call
        // was made here; the filter's means it should not be recorded.
        Recorded::NotText => Some(0),
        Recorded::Excluded => None,
    };
    if let Some(handle) = handle
        && let Some(tid) = super::thread::current_id()
    {
        crate::flight::record(crate::flight::Kind::Gap, tid, handle);
    }
    NtStatus::SUCCESS
}

/// GalaStartupModule(Name, NameLength, Status, Imported): ntdll's
/// startup loaded (Status 0) or failed to load the DLL `Name` (ASCII,
/// as the loader names modules: `kernel32.dll`) for the process rather
/// than for an import -- Windows' startup loads kernel32 into every
/// process but a native one, whatever the executable imports -- and
/// `Imported` says whether an import of the executable names it too.
/// Only the log hears of it: a program that imports nothing and finds
/// kernel32 in its address space is told why, and a process that dies
/// of that load is told which load it was (the loader's `missing dll` or
/// `load failed` row names the DLL, not that no import asked for it).
fn gala_startup_module(call: &mut Call<'_>) -> NtStatus {
    let (ptr, len) = (arg!(call, 0), arg!(call, 1) as usize);
    let (status, imported) = (arg!(call, 2) as u32, arg!(call, 3) != 0);
    let mut name = [0u8; 64];
    let len = len.min(name.len());
    if call.process.read(ptr, &mut name[..len]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let dll = match core::str::from_utf8(&name[..len]) {
        Ok(text) if text.bytes().all(|b| b.is_ascii_graphic()) => text,
        _ => return NtStatus::INVALID_PARAMETER,
    };
    let why = "every process but a native one gets it, as on Windows";
    if status != 0 {
        warn!(
            "loader: {} (pid {}): {dll}, which the startup loads for the process ({why}), did \
             not load (status {status:#010x}): the process ends",
            call.process.name, call.process.id
        );
    } else if imported {
        crate::info!(
            "loader: {} (pid {}): {dll} loaded for the process by its startup ({why}); the \
             executable imports it too",
            call.process.name,
            call.process.id
        );
    } else {
        crate::info!(
            "loader: {} (pid {}): {dll} loaded for the process by its startup, not by an import \
             ({why})",
            call.process.name,
            call.process.id
        );
    }
    NtStatus::SUCCESS
}

/// GalaHandledException(Record, Resume, Count, Ptr32): reports an
/// exception the program's own handlers took and the dispatcher is
/// about to resume the thread past (ntdll's `handled` module, which
/// calls for the first of a (code, place) pair and then at each tenfold
/// of its count). Nothing else in the system sees such an exception:
/// the kernel's exception path sees only what the kernel delivered, and
/// a raise is dispatched entirely in user mode, so no fault, no note
/// and no crash report. Decoding what was thrown happens here, where a
/// read of the thrown object that goes wrong is a refused read and not
/// a nested fault inside the dispatcher. `Resume` and `Ptr32` come from
/// ntdll so that the kernel needs neither the CONTEXT's layout nor a
/// guess at which one it is.
fn gala_handled_exception(call: &mut Call<'_>) -> NtStatus {
    let (record, resume) = (arg!(call, 0), arg!(call, 1));
    let (count, ptr32) = (arg!(call, 2), arg!(call, 3) != 0);
    // EXCEPTION_RECORD: code, flags, the inner record, the address, the
    // parameter count, the parameters -- its pointer-sized fields four
    // bytes wide in a 32-bit process.
    let (at_off, n_off, params_off, width) =
        if ptr32 { (0x0c, 0x10, 0x14, 4) } else { (0x10, 0x18, 0x20, 8) };
    let mut four = [0u8; 4];
    if call.process.read(record, &mut four).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let code = u32::from_le_bytes(four);
    let word = |addr: u64| {
        let mut b = [0u8; 8];
        call.process.read(addr, &mut b[..width as usize]).is_ok().then(|| u64::from_le_bytes(b))
    };
    let Some(raised_at) = word(record + at_off) else {
        return NtStatus::ACCESS_VIOLATION;
    };
    let params_count = match call.process.read(record + n_off, &mut four) {
        Ok(()) => u32::from_le_bytes(four) as usize,
        Err(_) => 0,
    };
    let mut params = [0u64; 4];
    let mut params_len = 0;
    for (i, slot) in params.iter_mut().enumerate().take(params_count.min(4)) {
        let Some(w) = word(record + params_off + i as u64 * width) else { break };
        *slot = w;
        params_len = i + 1;
    }
    let read = |addr: u64, out: &mut [u8]| call.process.read(addr, out).is_ok();
    let handled = super::crashreport::Handled {
        process: &call.process,
        code,
        raised_at,
        resume,
        count,
        params,
        params_len,
        ptr32,
    };
    super::crashreport::handled(&handled, &read);
    NtStatus::SUCCESS
}

/// GalaClockControl(Operation, A, B, *State): gala's test-only clock
/// control (ARCHITECTURE "Clock control"; `crate::clockctl`). Operations:
/// 0 query, 1 advance by A (100 ns units, > 0), 2 run at rate A/B (A = 0:
/// frozen), 3 move the system time alone by A (100 ns, signed), 4 set
/// the system time alone to A. Writes the version-1 state record (40
/// bytes) to State if it is not null. STATUS_NOT_SUPPORTED unless booted
/// with `clock=control`. Every change is logged (and an event `clock`).
fn gala_clock_control(call: &mut Call<'_>) -> NtStatus {
    use crate::clockctl;
    if !clockctl::control_allowed() {
        return NtStatus::NOT_SUPPORTED;
    }
    let (op, a, b, out) =
        (arg!(call, 0) as u32, arg!(call, 1) as i64, arg!(call, 2) as i64, arg!(call, 3));
    let op = match clockctl::Op::decode(op, a, b) {
        Ok(op) => op,
        Err(1) => return NtStatus::INVALID_PARAMETER_1,
        Err(2) => return NtStatus::INVALID_PARAMETER_2,
        Err(_) => return NtStatus::INVALID_PARAMETER_3,
    };
    // Under the shared page's lock, so a timer tick cannot write the
    // clock as it was before the change after the page shows it after.
    let state = super::kuser::refresh_after(|| platform::clock_control(op));
    if op != clockctl::Op::Query {
        info!("clock: {} asked to {op}: now {state}", call.process.name);
        // Absolute timeouts and timers follow the system time.
        if matches!(op, clockctl::Op::ShiftSystem(_) | clockctl::Op::SetSystem(_)) {
            let woken = super::wait::system_time_changed();
            info!("clock: the system time moved: {woken} absolute waits and the timers look again");
        }
        crate::events::emit(
            crate::events::Category::Mock,
            "clock",
            format_args!(
                r#""process":{},"op":{},"a":{a},"b":{b}"#,
                crate::events::Str(call.process.name),
                arg!(call, 0) as u32
            ),
        );
    }
    if out != 0 && call.process.write(out, &state.encode()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// Set when this boot takes handover requests (every boot but
/// `handover=0`'s): the event that tells the kernel one came
/// (`take_handover_requests`).
static HANDOVER_REQUEST: IrqMutex<Option<ObjectRef>> = IrqMutex::new(None);

/// Whether any program may ask (GalaRequestHandover): a test boot's
/// `handover=<n>`, until n handovers are done. Otherwise only the updater
/// may, for the release it staged (GalaUpdate's UPDATE_APPLY: elevated,
/// with a release the kernel verified and holds).
static TEST_REQUESTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Takes handover requests from here on: the updater's, and with `tests`
/// (`handover=<n>`) any program's GalaRequestHandover. Returns the event
/// they set (an auto-reset event the boot thread waits on).
pub fn take_handover_requests(tests: bool) -> Result<ObjectRef, NtStatus> {
    let event = KObject::new(ObjectBody::Event(Event {
        kind: EventType::Synchronization,
        dispatcher: Dispatcher::new(0),
    }))
    .map_err(|_| NtStatus::NO_MEMORY)?;
    TEST_REQUESTS.store(tests, core::sync::atomic::Ordering::Relaxed);
    *HANDOVER_REQUEST.lock() = Some(event.clone());
    Ok(event)
}

/// Whether this boot takes handover requests (all but `handover=0`;
/// GalaUpdate's status).
fn handover_offered() -> bool {
    HANDOVER_REQUEST.lock().is_some()
}

/// Asks for a kernel handover for the updater (UPDATE_APPLY, which has
/// checked its caller and the staged release): false where this boot
/// takes none.
fn request_handover() -> bool {
    let event = HANDOVER_REQUEST.lock().clone();
    match event {
        Some(event) => {
            wait::set_signal(&event, 1);
            true
        }
        None => false,
    }
}

/// The system calls a kernel handover can carry a thread blocked in: while
/// they are blocked they have done nothing yet, so making them again with
/// the same arguments and the same absolute deadline is the same call
/// (ARCHITECTURE invariant 2). The waits; NtRemoveIoCompletion (the
/// packet is taken after the wait); the keyed event calls (the pairing is
/// done by the partner: `handover::carry` checks the thread is still
/// unpaired); NtReadFile on a synchronous pipe end (`restart_as`).
/// NtSignalAndWaitForSingleObject is none of them: blocked, it has
/// signaled, and `restart_as` makes the wait it is in of it.
pub fn restartable(number: u32) -> bool {
    matches!(
        number,
        NT_WAIT_FOR_SINGLE_OBJECT
            | NT_WAIT_FOR_MULTIPLE_OBJECTS
            | NT_DELAY_EXECUTION
            | NT_REMOVE_IO_COMPLETION
            | NT_WAIT_FOR_KEYED_EVENT
            | NT_RELEASE_KEYED_EVENT
            | NT_READ_FILE
            // A wait for a sent message's reply and one for a process to
            // be input idle: each waits, then looks at the registry, which
            // the handover carries (ARCHITECTURE "Desktops across a
            // handover").
            | GALA_WINDOW_SEND_WAIT
            | GALA_WINDOW_WAIT_IDLE
            // A console's key records (ReadConsoleInput's wait: nothing is
            // taken until one is queued) and a control-handler thread's
            // wait for Ctrl+C (what it does before waiting, noting the
            // handlers done up to *Seen, is the same when made again): the
            // console session is carried (ARCHITECTURE "Console windows
            // across a handover").
            | GALA_CONSOLE_INPUT_EVENTS
            | GALA_CONSOLE_CTRL
            // A wlanapi session's wait for its next notification
            // (IOCTL_WAIT, `restart_as` checks it is that): the queue
            // is carried, and a notification is taken only as the call
            // returns (ARCHITECTURE "The Wi-Fi agent across a handover").
            | NT_DEVICE_IO_CONTROL_FILE
    )
}

/// Whether a thread of `process` blocked in system call `number` (user
/// registers `regs` at the `syscall`) can be carried by making a call
/// again, and which, with what registers: its own if `restartable`, for
/// NtReadFile a read of a synchronous pipe end (it waits in the call for
/// data, and takes none until it returns) or of a console's input (a
/// cooked read edits keys into the session's line, which is carried, and
/// takes a line only as it returns; a read made again finds the line
/// where the first left it; a read of anything else may have done part
/// of its work); for NtSignalAndWaitForSingleObject, which has signaled
/// when it blocks, the wait for its second object.
pub fn restart_as(process: &Process, number: u32, regs: &UserRegs) -> Option<(u32, UserRegs)> {
    if number == NT_SIGNAL_AND_WAIT_FOR_SINGLE_OBJECT {
        let regs = super::abi::without_first_arg(process.guest, regs);
        return Some((NT_WAIT_FOR_SINGLE_OBJECT, regs));
    }
    if !restartable(number) {
        return None;
    }
    if number == NT_DEVICE_IO_CONTROL_FILE {
        // Only IOCTL_WAIT on a wlanapi session (any other request may
        // have done part of its work).
        let ArgSlot::Value(handle) = super::abi::saved_arg(process.guest, regs, 0) else {
            return None;
        };
        let entry = process.handles.lock().get(Handle(handle))?;
        if !matches!(&entry.object.body, ObjectBody::WlanFile(_)) {
            return None;
        }
        let code = match super::abi::saved_arg(process.guest, regs, 5) {
            ArgSlot::Value(v) => v as u32,
            ArgSlot::Stack(at) => {
                let mut b = [0u8; 4];
                process.read(at, &mut b).ok()?;
                u32::from_le_bytes(b)
            }
        };
        return (code == super::wlan::IOCTL_WAIT).then_some((number, *regs));
    }
    if number == NT_READ_FILE {
        let ArgSlot::Value(handle) = super::abi::saved_arg(process.guest, regs, 0) else {
            return None;
        };
        let entry = process.handles.lock().get(Handle(handle));
        // A synchronous pipe end's read, or a console's cooked read:
        // blocked, each has taken nothing (a console read edits the keys
        // typed into the session's line, which is carried, and takes a
        // line only when one is finished, returning at once).
        if !matches!(entry.map(|e| e.object), Some(o) if matches!(&o.body,
            ObjectBody::Pipe(end) if end.synchronous) || matches!(&o.body, ObjectBody::ConsoleInput))
        {
            return None;
        }
    }
    Some((number, *regs))
}

/// Whether system call `number` is NtWaitForKeyedEvent (false) or
/// NtReleaseKeyedEvent (true).
pub fn keyed_event_kind(number: u32) -> Option<bool> {
    match number {
        NT_WAIT_FOR_KEYED_EVENT => Some(false),
        NT_RELEASE_KEYED_EVENT => Some(true),
        _ => None,
    }
}

/// Asks the boot thread for a sleep (S3), which it takes as a handover
/// (`acpi::sleep::request` has noted the cause): false where this boot
/// takes no handover requests (`handover=0`).
pub fn request_sleep() -> bool {
    request_handover()
}

/// GalaRequestHandover(): asks the kernel to hand the machine over to a
/// fresh copy of itself (test-only, `handover=<n>`); it happens once every
/// thread of every program is at a safe point (ROADMAP R9 (b)).
/// STATUS_ACCESS_DENIED, logged with the caller, on any other boot: only
/// the updater asks for a handover there (GalaUpdate's UPDATE_APPLY).
fn gala_request_handover(call: &mut Call<'_>) -> NtStatus {
    if request_test_handover(call.process.name, call.process.id) {
        NtStatus::SUCCESS
    } else {
        NtStatus::ACCESS_DENIED
    }
}

/// A program's own request for a kernel handover (GalaRequestHandover,
/// the Linux personality's too: `lx::carry`): served in a test run
/// (`handover=1`), refused and logged otherwise.
pub fn request_test_handover(name: &str, pid: u64) -> bool {
    let event = HANDOVER_REQUEST.lock().clone();
    match event {
        Some(event) if TEST_REQUESTS.load(core::sync::atomic::Ordering::Relaxed) => {
            wait::set_signal(&event, 1);
            true
        }
        _ => {
            crate::warn!(
                "handover: {name} (pid {pid}) asked for a handover: refused: only the updater \
                 asks for one (gala system update apply, for the release it staged)"
            );
            crate::events::emit(
                crate::events::Category::Update,
                "update",
                format_args!(
                    r#""pid":{pid},"step":"request handover","outcome":"not the updater","release":0"#
                ),
            );
            false
        }
    }
}

/// The last handover that carried programs: its generation and pause
/// (ms) (GalaHandoverPause's answer).
pub fn handover_pause() -> (u64, u64) {
    use core::sync::atomic::Ordering;
    let generation = HANDOVER_PAUSE[0].load(Ordering::Acquire);
    (generation, HANDOVER_PAUSE[1].load(Ordering::Relaxed))
}

/// The last kernel handover that carried programs: the generation it
/// made and how long its programs were stopped (ms of the tick count,
/// from the record to their threads going on). Set by
/// `handover::carry::restore`.
static HANDOVER_PAUSE: [core::sync::atomic::AtomicU64; 2] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 2];

/// Notes the handover that brought the programs here (see
/// GalaHandoverPause).
pub fn set_handover_pause(generation: u64, ms: u64) {
    use core::sync::atomic::Ordering;
    HANDOVER_PAUSE[1].store(ms, Ordering::Relaxed);
    HANDOVER_PAUSE[0].store(generation, Ordering::Release);
}

/// GalaHandoverPause(*Info): Info receives { ULONG64 Generation; ULONG64
/// PauseMs }: the kernel generation (handovers so far) and how long the
/// last handover stopped the programs, from the record to their threads
/// going on, in ms of the tick count (0, 0 before any). A wait that spans
/// a handover ends up to that much late (its deadline is kept: it ends
/// at the deadline or when the threads go on, whichever is later); tests
/// bound their sleeps by it instead of guessing the handover's time.
fn gala_handover_pause(call: &mut Call<'_>) -> NtStatus {
    let (generation, ms) = handover_pause();
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&generation.to_le_bytes());
    out[8..].copy_from_slice(&ms.to_le_bytes());
    if call.process.write(arg!(call, 0), &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaRandom(*Buffer, Length): random bytes from the kernel when its
/// random source is mocked (gala-um's simulation: from the seed; a
/// recording: recorded; a replay: from the recording), or when user mode
/// has no generator of its own (ARM64: from RNDR); STATUS_NOT_SUPPORTED
/// otherwise, and the caller (gala's ProcessPrng) uses the CPU's
/// generator itself. At most 1 MiB per call.
fn gala_random(call: &mut Call<'_>) -> NtStatus {
    use crate::replay::{self, Kind};
    // Served when the source is the kernel's to give (seeded, recorded or
    // replayed), or when user mode has no generator of its own (ARM64).
    if !(platform::entropy_seeded() || replay::on() || !platform::USER_HW_RANDOM) {
        return NtStatus::NOT_SUPPORTED;
    }
    let (buffer, length) = (arg!(call, 0), arg!(call, 1) as usize);
    if length > 1 << 20 {
        return NtStatus::INVALID_PARAMETER_2;
    }
    let mut chunk = [0u8; 256];
    let mut done = 0;
    // A thread's requests replay in order whatever the others do; threads
    // are told apart by their number in the process (the same on every
    // run and platform).
    let stream = thread::current_ordinal();
    while done < length {
        let n = (length - done).min(chunk.len());
        let mut ok = true;
        replay::bytes_input(Kind::Random, stream, &mut chunk[..n], |b| {
            ok = platform::fill_entropy(b)
        });
        if !ok {
            return NtStatus::NOT_SUPPORTED;
        }
        if call.process.write(buffer + done as u64, &chunk[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        done += n;
    }
    NtStatus::SUCCESS
}

/// NtGetCurrentProcessorNumber(): the caller's processor (it may move
/// right after); the return value is the number, not a status.
fn nt_get_current_processor_number(_call: &mut Call<'_>) -> NtStatus {
    NtStatus(platform::current_cpu())
}

/// NtYieldExecution(): lets another ready thread run.
fn nt_yield_execution(_call: &mut Call<'_>) -> NtStatus {
    platform::yield_now();
    NtStatus::SUCCESS
}

/// NtQueryInformationProcess(ProcessHandle, Class, Buffer, Length, *ReturnLength)
fn nt_query_information_process(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    let object = tri!(entry.require(PROCESS_QUERY_LIMITED_INFORMATION));
    let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    match class {
        0 => {}
        PROCESS_DEBUG_PORT => {
            // No debugger.
            return call.return_info(&0u64.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_EXECUTE_FLAGS => {
            // MEM_EXECUTE_OPTION_DISABLE, _DISABLE_THUNK_EMULATION and
            // _PERMANENT: what has no right to run never runs.
            tri!(entry.require(PROCESS_QUERY_INFORMATION));
            if length != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            return call.return_info(&0xdu32.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_PAGE_PRIORITY => {
            if length != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let priority = p.hints.memory_priority();
            return call.return_info(&priority.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_POWER_THROTTLING => {
            return throttling_of(call, &p.hints, buffer, length, ret_ptr);
        }
        PROCESS_MITIGATION_POLICY => {
            // { ULONG Policy; ULONG Flags }: the policy asked for.
            if length != 8 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let policy = tri!(call.read_u32(buffer));
            let flags = tri!(p.mitigation.get(policy as usize));
            let info = u64::from(policy) | u64::from(flags) << 32;
            return call.return_info(&info.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_WOW64_INFORMATION => {
            // A ULONG_PTR: a WOW64 process's PEB32, 0 for a 64-bit one.
            let peb32 = p.wow64.as_ref().map_or(0, |w| w.peb32);
            return call.return_info(&peb32.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_TIMES => {
            let times = kernel_user_times(p.create_time, *p.exit_time.lock(), p.cpu_times());
            return call.return_info(&times, buffer, length, ret_ptr);
        }
        PROCESS_PRIORITY_CLASS => {
            // PROCESS_PRIORITY_CLASS { BOOLEAN Foreground; UCHAR PriorityClass }.
            let class = p.priority_class.load(core::sync::atomic::Ordering::Relaxed);
            return call.return_info(&[0, class], buffer, length, ret_ptr);
        }
        PROCESS_HANDLE_COUNT => {
            // A ULONG (PROCESS_HANDLE_INFORMATION's first field).
            let n = p.handles.lock().iter().count() as u32;
            return call.return_info(&n.to_le_bytes(), buffer, length, ret_ptr);
        }
        PROCESS_HANDLE_TABLE => return handle_table(call, &entry, p, buffer, length, ret_ptr),
        PROCESS_QUOTA_LIMITS => {
            // QUOTA_LIMITS { PagedPoolLimit, NonPagedPoolLimit,
            // MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit,
            // TimeLimit } (nt::quota; the working set as set, else 0; no
            // time limit: 0; no page file: the commit limit).
            use super::quota::Pool;
            let mut q = [0u8; 48];
            q[0..8].copy_from_slice(&p.quota.pool(Pool::Paged).2.to_le_bytes());
            q[8..16].copy_from_slice(&p.quota.pool(Pool::NonPaged).2.to_le_bytes());
            let (ws_min, ws_max) = p.quota.working_set();
            q[16..24].copy_from_slice(&ws_min.to_le_bytes());
            q[24..32].copy_from_slice(&ws_max.to_le_bytes());
            q[32..40].copy_from_slice(&(super::charge::limit() * 4096).to_le_bytes());
            return call.return_info(&q, buffer, length, ret_ptr);
        }
        PROCESS_VM_COUNTERS => {
            // VM_COUNTERS (88 bytes) or VM_COUNTERS_EX (96, with
            // PrivateUsage): the reserved bytes (VirtualSize), the
            // committed ones (WorkingSetSize: committed pages stay
            // resident) with their peaks, the pool quota usage and the
            // commit charge (PagefileUsage, as Windows reports it); page
            // faults are not counted (0).
            use super::quota::Pool;
            let size = if length == 96 { 96 } else { 88 };
            let mut v = [0u8; 96];
            let (paged, paged_peak, _) = p.quota.pool(Pool::Paged);
            let (nonpaged, nonpaged_peak, _) = p.quota.pool(Pool::NonPaged);
            let commit = p.commit.load(core::sync::atomic::Ordering::Relaxed) * 4096;
            let commit_peak = p.commit_peak.load(core::sync::atomic::Ordering::Relaxed) * 4096;
            let ((reserved, resident), (reserved_peak, resident_peak)) = p.vad.lock().sizes();
            for (at, value) in [
                (0, reserved_peak),
                (8, reserved),
                (24, resident_peak),
                (32, resident),
                (40, paged_peak),
                (48, paged),
                (56, nonpaged_peak),
                (64, nonpaged),
                (72, commit),
                (80, commit_peak),
                (88, commit),
            ] {
                v[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            return call.return_info(&v[..size], buffer, length, ret_ptr);
        }
        PROCESS_SESSION_INFORMATION => {
            // PROCESS_SESSION_INFORMATION { ULONG SessionId }.
            let session = p.session.to_le_bytes();
            return call.return_info(&session, buffer, length, ret_ptr);
        }
        PROCESS_IMAGE_FILE_NAME | PROCESS_IMAGE_FILE_NAME_WIN32 => {
            // A UNICODE_STRING and its text: the NT path, or the Win32 one
            // (`C:\\...`, QueryFullProcessImageNameW's default form).
            let name = if class == PROCESS_IMAGE_FILE_NAME {
                tri!(p.image_nt_path())
            } else {
                let mut w = Vec::new();
                tri!(w.try_reserve_exact(p.path.len()).map_err(|_| NtStatus::NO_MEMORY));
                w.extend(p.path.bytes().map(u16::from));
                w
            };
            let Some(info) = super::sysinfo::unicode_string_in_place(&name, buffer) else {
                return NtStatus::NO_MEMORY;
            };
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, info.len() as u32));
            }
            if (length as usize) < info.len() {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            return match call.process.write(buffer, &info) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::ACCESS_VIOLATION,
            };
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    // PROCESS_BASIC_INFORMATION { ExitStatus, PebBaseAddress, AffinityMask,
    // BasePriority, UniqueProcessId, InheritedFromUniqueProcessId }
    let mut b = [0u8; BASIC_INFORMATION_SIZE];
    b[0..4].copy_from_slice(&p.exit_status().unwrap_or(NtStatus::PENDING).0.to_le_bytes());
    b[8..16].copy_from_slice(&super::layout::PEB_ADDRESS.to_le_bytes());
    b[16..24].copy_from_slice(&platform::online_mask().to_le_bytes());
    b[24..28].copy_from_slice(&8u32.to_le_bytes());
    b[32..40].copy_from_slice(&p.id.to_le_bytes());
    // InheritedFromUniqueProcessId: the creator (0 for processes the
    // kernel started).
    b[40..48].copy_from_slice(&p.parent_id.to_le_bytes());
    call.return_info(&b, buffer, length, ret_ptr)
}

const PROCESS_QUOTA_LIMITS: u64 = 1;
const PROCESS_VM_COUNTERS: u64 = 3;
const PROCESS_TIMES: u64 = 4;
const PROCESS_DEBUG_PORT: u64 = 7;
const PROCESS_PRIORITY_CLASS: u64 = 18;
const PROCESS_HANDLE_COUNT: u64 = 20;
const PROCESS_SESSION_INFORMATION: u64 = 24;
const PROCESS_WOW64_INFORMATION: u64 = 26;
const PROCESS_IMAGE_FILE_NAME: u64 = 27;
const PROCESS_EXECUTE_FLAGS: u64 = 34;
const PROCESS_PAGE_PRIORITY: u64 = 39;
const PROCESS_MITIGATION_POLICY: u64 = 52;
const PROCESS_HANDLE_TABLE: u64 = 58;
const PROCESS_DUP_HANDLE: u32 = 0x40;
const PROCESS_POWER_THROTTLING: u64 = 77;
const PROCESS_SET_LIMITED_INFORMATION: u32 = 0x2000;
const PROCESS_IMAGE_FILE_NAME_WIN32: u64 = 43;

/// ProcessHandleTable: the values of the process's handles as ULONGs,
/// ascending, as many as there is room for (that it was too short for the
/// rest shows only in the count beside it). It takes both rights to look
/// into the process and to duplicate its handles.
fn handle_table(
    call: &Call<'_>,
    entry: &super::object::HandleEntry,
    p: &Process,
    buffer: u64,
    length: u64,
    ret_ptr: u64,
) -> NtStatus {
    tri!(entry.require(PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE));
    if length < 4 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut values: Vec<u8> = Vec::new();
    {
        let handles = p.handles.lock();
        let room = (length / 4) as usize;
        for (h, _) in handles.iter().take(room) {
            tri!(
                values
                    .try_extend_from_slice(&(h.0 as u32).to_le_bytes())
                    .map_err(|_| NtStatus::NO_MEMORY)
            );
        }
    }
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, values.len() as u32));
    }
    if p.exit_status().is_some() {
        return NtStatus::PROCESS_IS_TERMINATING;
    }
    match call.process.write(buffer, &values) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// SystemProcessInformation for a buffer at user address `buffer`: the
/// idle process (id 0), then each running process with its threads.
/// Windows' contents only: a Linux process (a WSL distribution's, the
/// Linux personality's) is no Windows process, and Windows programs see
/// it nowhere (GalaTasks lists both: `nt::tasks`).
fn process_information(buffer: u64) -> Result<Vec<u8>, NtStatus> {
    use super::sysinfo::{ProcessRecord, ThreadRecord, push_process};
    let no_memory = |_| NtStatus::NO_MEMORY;
    let mut out = Vec::new();
    // The idle process has run for as long as the processors idled.
    let idled = processor_loads().map(|load| load.idle).sum();
    let idle = ProcessRecord {
        id: 0,
        parent_id: 0,
        create_time: 0,
        ran: platform::CpuTimes { kernel: idled, user: 0 },
        handle_count: 0,
        name: "",
    };
    push_process(&mut out, &idle, &[], buffer).map_err(no_memory)?;
    for p in process::running().map_err(no_memory)? {
        if p.personality != platform::Personality::Nt {
            continue;
        }
        let mut threads = Vec::new();
        for t in p.threads().map_err(no_memory)? {
            if let ObjectBody::Thread(t) = &t.body {
                let record = ThreadRecord {
                    id: t.id,
                    start: t.win32_start,
                    create_time: t.create_time,
                    ran: t.cpu_times(),
                    context_switches: t.context_switches(),
                    wait_reason: t.wait_reason(),
                    state: t.nt_state(),
                };
                threads.try_push(record).map_err(no_memory)?;
            }
        }
        let record = ProcessRecord {
            id: p.id,
            parent_id: p.parent_id,
            create_time: p.create_time,
            ran: p.cpu_times(),
            handle_count: p.handles.lock().iter().count() as u32,
            name: p.name,
        };
        push_process(&mut out, &record, &threads, buffer).map_err(no_memory)?;
    }
    Ok(out)
}

/// GalaTasks(op, arg, buffer, length, *returned) (`nt::tasks`): op 0
/// lists every process of both personalities, op 1 the machine's load,
/// op 4 every thread with its scheduling statistics, op 5 the GPU's
/// `gala gpu` text (`gpu::report`)
/// (each into `buffer`, `*returned` the size it takes:
/// STATUS_BUFFER_TOO_SMALL when it does not fit, as the lists change
/// between calls); op 2 signals Linux process `arg` with signal
/// `length`; op 3 ends the WSL distribution named by the
/// UTF-8 `buffer` (`*returned` how many processes ended).
/// GalaHotswapProbe(Op, Value, *Out): nt::hotswap_probe.
fn gala_hotswap_probe(call: &mut Call<'_>) -> NtStatus {
    let (op, value, out) = (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2));
    let values = tri!(super::hotswap_probe::probe(op, value));
    if out != 0 {
        for (i, v) in values.into_iter().enumerate() {
            tri!(call.write_u64(out + 8 * i as u64, v));
        }
    }
    NtStatus::SUCCESS
}

fn gala_tasks(call: &mut Call<'_>) -> NtStatus {
    let (op, arg, buffer, length, returned) =
        (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32, arg!(call, 4));
    let data = match op {
        0 => tri!(super::tasks::processes(&call.process)),
        1 => tri!(super::tasks::perf()),
        4 => tri!(super::tasks::threads(&call.process)),
        5 => tri!(crate::gpu::report()),
        2 => return super::tasks::signal(&call.process, arg, length),
        3 => {
            let mut name = [0u8; 256];
            let Some(name) = name.get_mut(..length as usize) else {
                return NtStatus::INVALID_PARAMETER;
            };
            if call.process.read(buffer, name).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let n = tri!(super::tasks::end_distribution(&call.process, name));
            if returned != 0 {
                tri!(call.write_u32(returned, n as u32));
            }
            return NtStatus::SUCCESS;
        }
        _ => return NtStatus::INVALID_PARAMETER,
    };
    if returned != 0 {
        tri!(call.write_u32(returned, data.len() as u32));
    }
    if (length as usize) < data.len() {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match call.process.write(buffer, &data) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// The time of each processor so far. Where it is not counted (gala-um:
/// the host schedules) each has idled since the start.
fn processor_loads() -> impl Iterator<Item = platform::CpuLoad> {
    let online = platform::online_mask();
    (0..64usize).filter(move |cpu| online & (1 << cpu) != 0).map(|cpu| {
        let idle = || platform::CpuLoad { idle: platform::monotonic_ns(), kernel: 0, user: 0 };
        platform::cpu_load(cpu).unwrap_or_else(idle)
    })
}

/// NtQuerySystemInformation(Class, Buffer, Length, *ReturnLength)
fn nt_query_system_information(call: &mut Call<'_>) -> NtStatus {
    use super::sysinfo;
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2) as u32 as u64, arg!(call, 3));
    match class {
        sysinfo::SYSTEM_BASIC_INFORMATION => {
            let (_, total) = platform::frame_stats();
            // The timer ticks at TICK_HZ (100 ns units).
            let resolution = (10_000_000 / platform::TICK_HZ) as u32;
            let cpus = platform::online_count().min(64) as u8;
            let info = sysinfo::basic_information(total, platform::frame_span(), cpus, resolution);
            call.return_info(&info, buffer, length, ret_ptr)
        }
        sysinfo::SYSTEM_PERFORMANCE_INFORMATION => {
            let (free, _) = platform::frame_stats();
            let (committed, peak) = super::charge::committed();
            let info =
                sysinfo::performance_information(free, committed, super::charge::limit(), peak);
            call.return_info(&info, buffer, length, ret_ptr)
        }
        sysinfo::SYSTEM_PAGEFILE_INFORMATION => {
            // One entry per page file; none: nothing returned.
            let (total, used, peak) = crate::mm::swap::stats();
            if total == 0 {
                if ret_ptr != 0 {
                    tri!(call.write_u32(ret_ptr, 0));
                }
                return NtStatus::SUCCESS;
            }
            let name: [u16; 19] = super::pagefile::NT_NAME;
            let Some(info) = sysinfo::pagefile_information((total, used, peak), &name, buffer)
            else {
                return NtStatus::NO_MEMORY;
            };
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, info.len() as u32));
            }
            if (length as usize) < info.len() {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match call.process.write(buffer, &info) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::ACCESS_VIOLATION,
            }
        }
        sysinfo::SYSTEM_TIME_OF_DAY_INFORMATION => {
            let info = sysinfo::time_of_day(platform::boot_system_time(), platform::system_time());
            call.return_info(&info, buffer, length, ret_ptr)
        }
        sysinfo::SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION => {
            // The caller fills in Version = 1 first: without it
            // STATUS_NOT_SUPPORTED whatever the length; with it any
            // buffer of 12 bytes or more gets the 12 (Windows 11 25H2:
            // lengths 8, 12, 16, 24 measured).
            let mut version = [0u8; 4];
            if length < 4 || call.process.read(buffer, &mut version).is_err() {
                return NtStatus::NOT_SUPPORTED;
            }
            if u32::from_le_bytes(version) != 1 {
                return NtStatus::NOT_SUPPORTED;
            }
            let info = sysinfo::query_performance_counter_information();
            let length = if length >= info.len() as u64 { info.len() as u64 } else { length };
            call.return_info(&info, buffer, length, ret_ptr)
        }
        sysinfo::SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION => {
            // As many of the processors as there is room for, one at least.
            let entry = sysinfo::PROCESSOR_PERFORMANCE_ENTRY;
            let mut size = 0;
            for load in processor_loads().take(length as usize / entry) {
                let info = sysinfo::processor_performance(load);
                if call.process.write(buffer + size as u64, &info).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                size += entry;
            }
            if size == 0 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, size as u32));
            }
            NtStatus::SUCCESS
        }
        sysinfo::SYSTEM_PROCESS_INFORMATION => {
            let info = tri!(process_information(buffer));
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, info.len() as u32));
            }
            // Any buffer large enough (the list changes between calls).
            if (length as usize) < info.len() {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match call.process.write(buffer, &info) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::ACCESS_VIOLATION,
            }
        }
        sysinfo::SYSTEM_FIRMWARE_TABLE_INFORMATION => firmware_table(call, buffer, length, ret_ptr),
        sysinfo::GALA_SESSIONS => {
            let records = tri!(sysinfo::sessions());
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, records.len() as u32));
            }
            if (length as usize) < records.len() {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match call.process.write(buffer, &records) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::ACCESS_VIOLATION,
            }
        }
        sysinfo::GALA_NETWORK_INTERFACES => {
            let mut cards = [crate::net::tcp::Ethernet::default(); crate::net::tcp::MAX_CARDS];
            let count = crate::net::tcp::ethernets(&mut cards);
            let (records, n) = sysinfo::interfaces(&cards[..count]);
            if ret_ptr != 0 {
                tri!(call.write_u32(ret_ptr, n as u32));
            }
            if (length as usize) < n {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match call.process.write(buffer, &records[..n]) {
                Ok(()) => NtStatus::SUCCESS,
                Err(_) => NtStatus::ACCESS_VIOLATION,
            }
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

/// SystemFirmwareTableInformation: a firmware table, in and out through
/// one buffer — the caller writes the provider, the action, the table's id
/// and the room it has, and reads back the length the table needs and,
/// where it fits, the table. gala has one provider, SMBIOS ('RSMB') with
/// one table (id 0), from the machine's firmware (ARCHITECTURE "Firmware
/// tables"); any other provider, action or id is STATUS_NOT_IMPLEMENTED
/// with the provider in the ledger, which kernel32 reports as
/// ERROR_INVALID_FUNCTION — Windows' answer for a provider nobody has.
fn firmware_table(call: &mut Call<'_>, buffer: u64, length: u64, ret_ptr: u64) -> NtStatus {
    use super::sysinfo::{FIRMWARE_PROVIDER_RSMB, FIRMWARE_TABLE_GET, FIRMWARE_TABLE_HEADER};
    if (length as usize) < FIRMWARE_TABLE_HEADER {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut head = [0u8; FIRMWARE_TABLE_HEADER];
    if call.process.read(buffer, &mut head).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let word = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap_or([0; 4]));
    let (provider, action, id, room) = (word(0), word(4), word(8), word(12) as usize);
    let table = super::platform::smbios()
        .filter(|_| provider == FIRMWARE_PROVIDER_RSMB && action == FIRMWARE_TABLE_GET && id == 0);
    let Some(table) = table else {
        super::ledger::record("NtQuerySystemInformation", "firmware table", u64::from(provider));
        return NtStatus::NOT_IMPLEMENTED;
    };
    let data =
        tri!(super::sysinfo::raw_smbios((table.major, table.minor, table.docrev), table.table));
    // The length the table needs, whether or not it fits: the caller's
    // own field, which is what GetSystemFirmwareTable answers with.
    tri!(call.write_u32(buffer + 12, data.len() as u32));
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, (FIRMWARE_TABLE_HEADER + data.len()) as u32));
    }
    if room < data.len() || (length as usize) < FIRMWARE_TABLE_HEADER + data.len() {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match call.process.write(buffer + FIRMWARE_TABLE_HEADER as u64, &data) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// NtSetSystemInformation(Class, Buffer, Length). What asks for it here
/// is the system file cache's size, which Word tries to trim as it
/// starts: SystemFileCacheInformation, and the Ex form a caller with
/// flags uses. Changing it needs SeIncreaseQuotaPrivilege, and a caller
/// without it is answered STATUS_ACCESS_DENIED rather than
/// STATUS_PRIVILEGE_NOT_HELD -- measured on the pinned build, and what
/// every program that is not elevated sees (`kernel32_system_test`).
/// gala keeps no file cache working set to size, so a caller that does
/// hold the privilege is a gap, recorded rather than answered. So is
/// every other class.
fn nt_set_system_information(call: &mut Call<'_>) -> NtStatus {
    use super::sysinfo;
    /// SeIncreaseQuotaPrivilege, as `set_quota_limits` names it.
    const SE_INCREASE_QUOTA: u64 = 5;
    let class = arg!(call, 0) as u32;
    let cache = class == sysinfo::SYSTEM_FILE_CACHE_INFORMATION
        || class == sysinfo::SYSTEM_FILE_CACHE_INFORMATION_EX;
    if cache && !security_calls::effective_privilege(call, SE_INCREASE_QUOTA) {
        return NtStatus::ACCESS_DENIED;
    }
    let what = if cache { "file cache size" } else { "class" };
    super::ledger::record("NtSetSystemInformation", what, u64::from(class));
    NtStatus::NOT_IMPLEMENTED
}

/// NtSetInformationProcess(ProcessHandle, Class, Buffer, Length):
/// ProcessQuotaLimits, ProcessMitigationPolicy (nt::mitigation),
/// ProcessPagePriority and ProcessPowerThrottlingState (nt::hints), and
/// ProcessPriorityClass (PROCESS_PRIORITY_CLASS, classes 1-6, recorded:
/// gala's scheduler gives every process the normal base priority); other
/// classes are STATUS_INVALID_INFO_CLASS (and go to the ledger).
fn nt_set_information_process(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length) = (arg!(call, 1) as u32 as u64, arg!(call, 2), arg!(call, 3));
    if class == PROCESS_QUOTA_LIMITS {
        return set_quota_limits(call, &entry, buffer, length);
    }
    if class == PROCESS_MITIGATION_POLICY {
        // Its own only.
        if length as u32 != 8 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let object = tri!(entry.require(PROCESS_SET_INFORMATION));
        if !matches!(&object.body, ObjectBody::Process(p) if p.id == call.process.id) {
            return NtStatus::INVALID_PARAMETER;
        }
        let (policy, flags) = (tri!(call.read_u32(buffer)), tri!(call.read_u32(buffer + 4)));
        let policies = &call.process.mitigation;
        tri!(policies.set(&call.process, policy as usize, flags));
        return NtStatus::SUCCESS;
    }
    if class == PROCESS_POWER_THROTTLING {
        let limited = entry.access & PROCESS_SET_LIMITED_INFORMATION != 0;
        let need = if limited { PROCESS_SET_LIMITED_INFORMATION } else { PROCESS_SET_INFORMATION };
        let object = tri!(entry.require(need));
        let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
        // PROCESS_POWER_THROTTLING_EXECUTION_SPEED, one there is no name
        // for, and _IGNORE_TIMER_RESOLUTION.
        return set_throttling(call, &p.hints, (buffer, length as u32), 7, false);
    }
    if class == PROCESS_PAGE_PRIORITY {
        let object = tri!(entry.require(PROCESS_SET_INFORMATION));
        let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
        if length as u32 != 4 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        tri!(p.set_memory_priority(tri!(call.read_u32(buffer))));
        return NtStatus::SUCCESS;
    }
    if class != PROCESS_PRIORITY_CLASS {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let object = tri!(entry.require(PROCESS_SET_INFORMATION));
    let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if length as u32 != 2 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut info = [0u8; 2];
    if call.process.read(buffer, &mut info).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if !(1..=6).contains(&info[1]) {
        return NtStatus::INVALID_PARAMETER;
    }
    // REALTIME (4) needs SeIncreaseBasePriorityPrivilege (14) held, enabled
    // or not (kernel32 turns the refusal into HIGH, as Windows'
    // SetPriorityClass reports for a caller without it; the NT status is
    // gala's).
    const SE_INCREASE_BASE_PRIORITY: u64 = 14;
    if info[1] == 4 && !security_calls::holds_privilege(call, SE_INCREASE_BASE_PRIORITY) {
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    p.priority_class.store(info[1], core::sync::atomic::Ordering::Relaxed);
    NtStatus::SUCCESS
}

/// NtSetInformationProcess(ProcessQuotaLimits): QUOTA_LIMITS (48 bytes)
/// or QUOTA_LIMITS_EX (64; its first six fields), with PROCESS_SET_QUOTA.
/// A nonzero PagedPoolLimit or NonPagedPoolLimit becomes the process's
/// pool limit (nt::quota), which needs SeIncreaseQuotaPrivilege ("Required
/// to adjust the memory quota for a process", Privilege Constants) else
/// STATUS_PRIVILEGE_NOT_HELD; what is charged already stays charged.
/// MinimumWorkingSetSize and MaximumWorkingSetSize are kept and reported
/// (both (SIZE_T)-1 trims, which changes nothing: gala keeps no working
/// sets; a minimum over the maximum is STATUS_INVALID_PARAMETER).
/// PagefileLimit and TimeLimit are ledgered and ignored.
fn set_quota_limits(call: &Call<'_>, entry: &HandleEntry, buffer: u64, length: u64) -> NtStatus {
    use super::quota::Pool;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const SE_INCREASE_QUOTA: u64 = 5;
    let object = tri!(entry.require(PROCESS_SET_QUOTA));
    let ObjectBody::Process(p) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if length != 48 && length != 64 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut b = [0u8; 48];
    if call.process.read(buffer, &mut b).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let field = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    let (paged, nonpaged, ws_min, ws_max) = (field(0), field(1), field(2), field(3));
    if (paged != 0 || nonpaged != 0)
        && !security_calls::effective_privilege(call, SE_INCREASE_QUOTA)
    {
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let trim = ws_min == u64::MAX && ws_max == u64::MAX;
    if !trim && ws_max != 0 && ws_min > ws_max {
        return NtStatus::INVALID_PARAMETER;
    }
    if field(4) != 0 || field(5) != 0 {
        super::ledger::record("NtSetInformationProcess", "quota pagefile or time limit", field(4));
    }
    for (pool, limit) in [(Pool::Paged, paged), (Pool::NonPaged, nonpaged)] {
        if limit != 0 {
            p.quota.set_limit(pool, limit);
            crate::info!(
                "quota: pid {} ({}) {pool:?} pool limit set to {limit} (in use {})",
                p.quota.pid,
                p.quota.name,
                p.quota.pool(pool).0
            );
        }
    }
    if !trim && (ws_min != 0 || ws_max != 0) {
        p.quota.set_working_set(ws_min, ws_max);
    }
    NtStatus::SUCCESS
}

/// Creates or opens-if `object` under the name in `attrs` (if named), for
/// the create services. Returns the object to hand out (new or existing),
/// whether it already existed, the handle attributes, and the pin that
/// keeps its name until the caller's handle exists (`NamePin`).
fn link_new_object(
    call: &Call<'_>,
    attrs: Option<Attributes>,
    object: ObjectRef,
    same_type: fn(&KObject) -> bool,
) -> Result<(ObjectRef, bool, u32, Option<NamePin>), NtStatus> {
    match attrs {
        Some(a) if !a.name.is_empty() || a.root.is_some() => {
            let open_if = a.attributes & OBJ_OPENIF != 0;
            // A new name: the directory's rules for who creates there
            // (an existing one is an open, checked as such). A walk that
            // fails is left to `create_pinned` to report.
            if let Ok((dir, false)) =
                namespace::parent(a.root.as_ref(), &a.name, a.case_insensitive())
            {
                security_calls::may_create_in(call, &dir, &object)?;
            }
            let (pin, existed) = namespace::create_pinned(
                a.root.as_ref(),
                &a.name,
                object,
                a.case_insensitive(),
                open_if,
            )?;
            if existed && !same_type(&pin) {
                return Err(NtStatus::OBJECT_TYPE_MISMATCH);
            }
            Ok((pin.clone(), existed, a.attributes & HANDLE_ATTRIBUTES, Some(pin)))
        }
        Some(a) => Ok((object, false, a.attributes & HANDLE_ATTRIBUTES, None)),
        None => Ok((object, false, 0, None)),
    }
}

fn is_mutant(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::Mutant(_))
}

fn is_semaphore(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::Semaphore(_))
}

/// Links a new object under its name (if any) and returns a handle.
fn create_object(
    call: &mut Call<'_>,
    out: u64,
    access: u32,
    attrs_ptr: u64,
    object: ObjectRef,
    same: fn(&KObject) -> bool,
) -> NtStatus {
    tri!(security_calls::assign_object(call, &object, attrs_ptr));
    create_secured(call, out, access, attrs_ptr, object, same)
}

/// `create_object` for an object that has its descriptor.
fn create_secured(
    call: &mut Call<'_>,
    out: u64,
    access: u32,
    attrs_ptr: u64,
    object: ObjectRef,
    same: fn(&KObject) -> bool,
) -> NtStatus {
    let attrs = tri!(call.object_attributes(attrs_ptr, DIRECTORY_CREATE_OBJECT));
    let (object, existed, handle_attributes, _pin) =
        tri!(link_new_object(call, attrs, object, same));
    let status = if existed {
        call.return_opened(out, object, access, handle_attributes)
    } else {
        call.return_handle(out, object, access, handle_attributes)
    };
    if status == NtStatus::SUCCESS && existed { NtStatus::OBJECT_NAME_EXISTS } else { status }
}

/// NtCreateMutant(*MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner)
fn nt_create_mutant(call: &mut Call<'_>) -> NtStatus {
    use super::object::{Mutant, MutantState};
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let owned = arg!(call, 3) as u8 != 0;
    let state = match owned {
        true => MutantState { owner: thread::current_id(), count: 1, abandoned: false },
        false => MutantState::default(),
    };
    let mutant =
        Mutant { dispatcher: Dispatcher::new(i32::from(!owned)), state: IrqMutex::new(state) };
    let Ok(object) = KObject::new(ObjectBody::Mutant(mutant)) else { return NtStatus::NO_MEMORY };
    if owned {
        thread::note_mutant_owned(&object);
    }
    create_object(call, out, access, attrs_ptr, object, is_mutant)
}

/// NtOpenMutant(*MutantHandle, DesiredAccess, ObjectAttributes)
fn nt_open_mutant(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_mutant));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtReleaseMutant(MutantHandle, *PreviousCount)
fn nt_release_mutant(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let previous = tri!(release_mutant(&entry.object));
    let ptr = arg!(call, 1);
    if ptr != 0 {
        tri!(call.write_u32(ptr, previous as u32));
    }
    NtStatus::SUCCESS
}

/// Releases the mutant once for the calling thread: its count before.
fn release_mutant(object: &ObjectRef) -> Result<i32, NtStatus> {
    let me = thread::current_id();
    // Checked, changed and signaled in one hold of the dispatcher lock.
    let released = wait::change_mutant(object, |state| {
        if state.owner.is_none() || state.owner != me {
            return Err(NtStatus::MUTANT_NOT_OWNED);
        }
        let previous = state.current_count();
        state.count -= 1;
        if state.count == 0 {
            state.owner = None;
        }
        Ok((previous, state.count == 0))
    });
    let (previous, free) = released.ok_or(NtStatus::OBJECT_TYPE_MISMATCH)??;
    if free {
        thread::note_mutant_released(object);
    }
    Ok(previous)
}

/// NtQueryMutant(MutantHandle, Class, Buffer, Length, *ReturnLength):
/// MUTANT_BASIC_INFORMATION { CurrentCount, OwnedByCaller, AbandonedState }.
fn nt_query_mutant(call: &mut Call<'_>) -> NtStatus {
    use super::object::MUTANT_QUERY_STATE;
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(entry.require(MUTANT_QUERY_STATE));
    let ObjectBody::Mutant(m) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if arg!(call, 1) as u32 != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let state = *m.state.lock();
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&state.current_count().to_le_bytes());
    b[4] = u8::from(state.owner.is_some() && state.owner == thread::current_id());
    b[5] = u8::from(state.abandoned);
    call.return_info(&b, arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4))
}

/// NtCreateSemaphore(*SemaphoreHandle, DesiredAccess, ObjectAttributes,
///                   InitialCount, MaximumCount)
fn nt_create_semaphore(call: &mut Call<'_>) -> NtStatus {
    use super::object::{Semaphore, semaphore_counts_valid};
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let (initial, maximum) = (arg!(call, 3) as u32 as i32, arg!(call, 4) as u32 as i32);
    if !semaphore_counts_valid(initial, maximum) {
        return NtStatus::INVALID_PARAMETER;
    }
    let semaphore = Semaphore { dispatcher: Dispatcher::new(initial), maximum };
    let Ok(object) = KObject::new(ObjectBody::Semaphore(semaphore)) else {
        return NtStatus::NO_MEMORY;
    };
    create_object(call, out, access, attrs_ptr, object, is_semaphore)
}

/// NtOpenSemaphore(*SemaphoreHandle, DesiredAccess, ObjectAttributes)
fn nt_open_semaphore(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_semaphore));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtReleaseSemaphore(SemaphoreHandle, ReleaseCount, *PreviousCount)
fn nt_release_semaphore(call: &mut Call<'_>) -> NtStatus {
    use super::object::{SEMAPHORE_MODIFY_STATE, semaphore_release};
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(entry.require(SEMAPHORE_MODIFY_STATE)).clone();
    let ObjectBody::Semaphore(s) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let release = arg!(call, 1) as u32 as i32;
    // Read, checked and changed under one hold of the dispatcher lock.
    let previous =
        tri!(wait::update_signal(&object, |count| semaphore_release(count, s.maximum, release)));
    let ptr = arg!(call, 2);
    if ptr != 0 {
        tri!(call.write_u32(ptr, previous as u32));
    }
    NtStatus::SUCCESS
}

/// NtQuerySemaphore(SemaphoreHandle, Class, Buffer, Length, *ReturnLength):
/// SEMAPHORE_BASIC_INFORMATION { CurrentCount, MaximumCount }.
fn nt_query_semaphore(call: &mut Call<'_>) -> NtStatus {
    use super::object::SEMAPHORE_QUERY_STATE;
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(entry.require(SEMAPHORE_QUERY_STATE));
    let ObjectBody::Semaphore(s) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if arg!(call, 1) as u32 != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&s.dispatcher.signal_state().to_le_bytes());
    b[4..8].copy_from_slice(&s.maximum.to_le_bytes());
    call.return_info(&b, arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4))
}

fn is_symbolic_link(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::SymbolicLink(_))
}

/// NtCreateSymbolicLinkObject(*LinkHandle, DesiredAccess, ObjectAttributes,
///                            *LinkTarget)
fn nt_create_symbolic_link(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs_ptr, target_ptr) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    if target_ptr == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let target = tri!(call.unicode_string(target_ptr));
    let link = super::object::SymbolicLink { target };
    let Ok(object) = KObject::new(ObjectBody::SymbolicLink(link)) else {
        return NtStatus::NO_MEMORY;
    };
    create_object(call, out, access, attrs_ptr, object, is_symbolic_link)
}

/// NtOpenSymbolicLinkObject(*LinkHandle, DesiredAccess, ObjectAttributes)
fn nt_open_symbolic_link(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    // Opening a symbolic link opens the link, not its target.
    let (object, attributes) = tri!(call.open_named_with(arg!(call, 2), is_symbolic_link, false));
    // Checked against the link's descriptor, as every named object's open.
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtQuerySymbolicLinkObject(LinkHandle, *LinkTarget, *ReturnedLength): the
/// target goes into the caller's UNICODE_STRING buffer (NUL-terminated if
/// there is room); ReturnedLength is the size needed with the terminator.
fn nt_query_symbolic_link(call: &mut Call<'_>) -> NtStatus {
    use super::object::SYMBOLIC_LINK_QUERY;
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(entry.require(SYMBOLIC_LINK_QUERY));
    let Some(target) = object.as_symbolic_link() else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let (string, ret_ptr) = (arg!(call, 1), arg!(call, 2));
    let mut header = [0u8; 16];
    if call.process.read(string, &mut header).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let maximum = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let buffer = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
    let bytes = target.len() * 2;
    let needed = bytes + 2;
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, needed as u32));
    }
    if maximum < bytes {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let mut data = Vec::new();
    if data.try_reserve_exact(needed).is_err() {
        return NtStatus::NO_MEMORY;
    }
    for c in target {
        let _ = data.try_extend_from_slice(&c.to_le_bytes());
    }
    if maximum >= needed {
        let _ = data.try_extend_from_slice(&[0, 0]);
    }
    if call.process.write(buffer, &data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if call.process.write(string, &(bytes as u16).to_le_bytes()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// NtQueryDirectoryObject(DirectoryHandle, Buffer, Length, ReturnSingleEntry,
///                        RestartScan, *Context, *ReturnLength): entries
/// from index *Context on (0 with RestartScan); *Context moves past those
/// returned.
fn nt_query_directory_object(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let object = tri!(entry.require(super::object::DIRECTORY_QUERY)).clone();
    let (buffer, length) = (arg!(call, 1), arg!(call, 2) as u32 as usize);
    let (single, restart) = (arg!(call, 3) as u8 != 0, arg!(call, 4) as u8 != 0);
    let (context_ptr, ret_ptr) = (arg!(call, 5), arg!(call, 6));
    if context_ptr == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut ctx = [0u8; 4];
    if call.process.read(context_ptr, &mut ctx).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let from = if restart { 0 } else { u32::from_le_bytes(ctx) as usize };
    let entries = tri!(namespace::directory_entries(&object, from));
    if entries.is_empty() {
        return NtStatus::NO_MORE_ENTRIES;
    }
    let Some((data, count)) = tri!(namespace::encode_directory(&entries, single, length, buffer))
    else {
        return NtStatus::BUFFER_TOO_SMALL;
    };
    if call.process.write(buffer, &data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_u32(context_ptr, (from + count) as u32));
    if ret_ptr != 0 {
        tri!(call.write_u32(ret_ptr, data.len() as u32));
    }
    if count < entries.len() && !single { NtStatus::MORE_ENTRIES } else { NtStatus::SUCCESS }
}

fn is_section(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::Section(_))
}

/// NtCreateSection(*SectionHandle, DesiredAccess, ObjectAttributes,
///                 *MaximumSize, SectionPageProtection, AllocationAttributes,
///                 FileHandle)
fn nt_create_section(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs_ptr, size_ptr) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    let (protect, attributes, file) = (arg!(call, 4) as u32, arg!(call, 5) as u32, arg!(call, 6));
    if attributes & section::SEC_IMAGE != 0 {
        let no_execute = attributes & section::SEC_NOCACHE != 0;
        let body = tri!(image_section(call, file, protect, no_execute));
        return finish_create_section(call, out, access, attrs_ptr, body);
    }
    if file != 0 {
        let size = if size_ptr == 0 { 0 } else { tri!(call.read_u64(size_ptr)) };
        let body = tri!(file_section(call, file, size, protect));
        return finish_create_section(call, out, access, attrs_ptr, body);
    }
    if size_ptr == 0 {
        return NtStatus::INVALID_PARAMETER_4;
    }
    let size = tri!(call.read_u64(size_ptr));
    if size == 0 || size as i64 <= 0 {
        return NtStatus::INVALID_PARAMETER_4;
    }
    let body = tri!(section::Section::new(size, protect, attributes));
    finish_create_section(call, out, access, attrs_ptr, body)
}

/// A data section on an open file (a memory-mapped file): `size` 0 means
/// the file's size; a larger size extends the file (writable handles
/// only). The handle must allow what the protection allows.
fn file_section(
    call: &Call<'_>,
    file: u64,
    size: u64,
    protect: u32,
) -> Result<section::Section, NtStatus> {
    let entry = call.handle(Handle(file))?;
    let ObjectBody::File(f) = &entry.object.body else {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    };
    if f.directory {
        return Err(NtStatus::INVALID_FILE_FOR_SECTION);
    }
    may_make_section(call, &entry, protect)?;
    let file_size = file::with_fs(|fs| fs.node(f.node).map_or(0, |n| n.size()));
    let size = if size == 0 { file_size } else { size };
    if size == 0 {
        return Err(NtStatus::MAPPED_FILE_SIZE_ZERO);
    }
    if size > file_size {
        if entry.access & file::FILE_WRITE_DATA == 0 {
            return Err(NtStatus::SECTION_TOO_BIG);
        }
        let now = platform::system_time();
        file::set_size(f.node, size, now).map_err(file::fs_status)?;
    }
    section::Section::new_file(entry.object.clone(), f.node, size, protect)
}

const FILE_EXECUTE: u32 = 0x0020;

/// The rights to a file that a section on it with `protect` takes, an
/// image's too: PAGE_EXECUTE takes FILE_EXECUTE alone, which is how a
/// program is mapped from a handle that may not read it (Windows 11's whole
/// table: ntdll_test).
fn file_rights(protect: u32) -> Result<u32, NtStatus> {
    let a = vad::section_access(protect)?;
    let read = if a.read { file::FILE_READ_DATA } else { 0 };
    let write = if a.write { file::FILE_WRITE_DATA } else { 0 };
    let execute = if a.execute { FILE_EXECUTE } else { 0 };
    match read | write | execute {
        0 => Err(NtStatus::INVALID_PAGE_PROTECTION),
        need => Ok(need),
    }
}

/// Whether the handle `entry` to a file has them.
fn may_make_section(call: &Call<'_>, entry: &HandleEntry, protect: u32) -> Result<(), NtStatus> {
    let need = file_rights(protect)?;
    if entry.access & need != need {
        security_calls::section_denied(call, &entry.object, need);
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(())
}

/// Builds a SEC_IMAGE section from the whole contents of an open file; one
/// whose views never run (SEC_IMAGE_NO_EXECUTE) can only be asked for
/// read-only.
fn image_section(
    call: &Call<'_>,
    file: u64,
    protect: u32,
    no_execute: bool,
) -> Result<section::Section, NtStatus> {
    if no_execute && protect != vad::PAGE_READONLY {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    if file == 0 {
        return Err(NtStatus::INVALID_FILE_FOR_SECTION);
    }
    let entry = call.handle(Handle(file))?;
    let ObjectBody::File(f) = &entry.object.body else {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    };
    if f.directory {
        return Err(NtStatus::INVALID_FILE_FOR_SECTION);
    }
    may_make_section(call, &entry, protect)?;
    section::Section::of_image(f.node, no_execute)
}

fn finish_create_section(
    call: &mut Call<'_>,
    out: u64,
    access: u32,
    attrs_ptr: u64,
    body: section::Section,
) -> NtStatus {
    let attrs = tri!(call.object_attributes(attrs_ptr, DIRECTORY_CREATE_OBJECT));
    let Ok(object) = KObject::new(ObjectBody::Section(body)) else { return NtStatus::NO_MEMORY };
    tri!(security_calls::assign_object(call, &object, attrs_ptr));
    let (object, existed, handle_attributes, _pin) =
        tri!(link_new_object(call, attrs, object, is_section));
    let status = if existed {
        call.return_opened(out, object, access, handle_attributes)
    } else {
        call.return_handle(out, object, access, handle_attributes)
    };
    if status == NtStatus::SUCCESS && existed { NtStatus::OBJECT_NAME_EXISTS } else { status }
}

/// NtOpenSection(*SectionHandle, DesiredAccess, ObjectAttributes)
fn nt_open_section(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_section));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

const MEM_TOP_DOWN: u32 = 0x10_0000;

/// The rights a section's handle needs for a view with `protect`: to
/// write to the section SECTION_MAP_WRITE alone, though the view can be
/// read too; for PAGE_EXECUTE SECTION_MAP_EXECUTE alone; else
/// SECTION_MAP_READ, PAGE_NOACCESS and copy-on-write included, and to
/// execute SECTION_MAP_EXECUTE with it (Windows 11's whole table:
/// section_test).
fn view_access(protect: u32) -> Result<u32, NtStatus> {
    let a = vad::section_access(protect)?;
    let execute = if a.execute { SECTION_MAP_EXECUTE } else { 0 };
    Ok(match (a.write, a.read || execute == 0) {
        (true, _) => execute | SECTION_MAP_WRITE,
        (false, true) => execute | SECTION_MAP_READ,
        (false, false) => execute,
    })
}

/// NtMapViewOfSection(SectionHandle, ProcessHandle, *BaseAddress, ZeroBits,
///                    CommitSize, *SectionOffset, *ViewSize,
///                    InheritDisposition, AllocationType, Win32Protect)
fn nt_map_view_of_section(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    tri!(call.check_current_process(Handle(arg!(call, 1))));
    let (base_ptr, offset_ptr, size_ptr) = (arg!(call, 2), arg!(call, 5), arg!(call, 6));
    let (allocation, protect) = (arg!(call, 8) as u32, arg!(call, 9) as u32);
    if base_ptr == 0 || size_ptr == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let object = tri!(entry.require(tri!(view_access(protect))));
    // A GPU buffer object exported as a section (nt::gpu): its memory.
    let object = match &object.body {
        ObjectBody::GpuExport(super::gpu::Export::Buffer(bo)) => &bo.memory,
        _ => object,
    };
    if !is_section(object) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    if let ObjectBody::Section(s) = &object.body {
        tri!(policies_let_map(call, s, protect));
    }
    let base = tri!(call.read_u64(base_ptr));
    let offset = if offset_ptr == 0 { 0 } else { tri!(call.read_u64(offset_ptr)) };
    let size = tri!(call.read_u64(size_ptr));
    let top_down = allocation & MEM_TOP_DOWN != 0;
    let view =
        tri!(section::map_view(&call.process, object, base, offset, size, protect, top_down));
    tri!(call.write_u64(base_ptr, view.base));
    tri!(call.write_u64(size_ptr, view.size));
    // The machine mismatch wins over the relocation (Windows 11 25H2: a
    // PE32 DLL in a 64-bit process gives 0x4000000E whether its preferred
    // base is free or taken, and the view is mapped).
    if view.foreign {
        NtStatus::IMAGE_MACHINE_TYPE_MISMATCH
    } else if view.relocated {
        NtStatus::IMAGE_NOT_AT_BASE
    } else {
        NtStatus::SUCCESS
    }
}

/// Whether the caller's policies (nt::mitigation) let it map `section`
/// with `protect`: data to run from is new code; an image to run may be
/// one it does without.
fn policies_let_map(
    call: &Call<'_>,
    section: &section::Section,
    protect: u32,
) -> Result<(), NtStatus> {
    let name = || crate::events::Utf16(section.file_name.as_deref().unwrap_or(&[]));
    if section.image.is_none() {
        let runs = vad::access_of(protect).is_ok_and(|a| a.execute);
        if runs && !mitigation::may_make_code(&call.process) {
            return Err(no_new_code(call, format_args!("mapping data to run from {}", name())));
        }
        return Ok(());
    }
    let section::ImageUse { no_execute, barred_by } = section.image_use;
    if no_execute || !call.process.mitigation.holds(mitigation::IMAGE_LOAD, barred_by) {
        return Ok(());
    }
    let why = if barred_by & mitigation::NO_LOW_IMAGES != 0 {
        "its label is low"
    } else {
        "it is another machine's"
    };
    let what = format_args!("loading {}: {why}", name());
    mitigation::refused(&call.process, mitigation::IMAGE_LOAD, what);
    Err(NtStatus::ACCESS_DENIED)
}

/// NtUnmapViewOfSection(ProcessHandle, BaseAddress)
fn nt_unmap_view_of_section(call: &mut Call<'_>) -> NtStatus {
    tri!(call.check_current_process(Handle(arg!(call, 0))));
    let by = vad::By::User {
        at: super::abi::stub_return_address(&call.process, &caller_regs(call)).unwrap_or(0),
        pid: call.process.id,
    };
    match section::unmap_view(&call.process, arg!(call, 1), by) {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => e,
    }
}

/// NtQuerySection(SectionHandle, SectionInformationClass, Buffer, Length,
///                *ReturnLength)
fn nt_query_section(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (class, buffer, length, ret_ptr) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    let object = tri!(entry.require(SECTION_QUERY));
    let object = match &object.body {
        ObjectBody::GpuExport(super::gpu::Export::Buffer(bo)) => &bo.memory,
        _ => object,
    };
    let ObjectBody::Section(s) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if class != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    // SECTION_BASIC_INFORMATION { BaseAddress, AllocationAttributes, MaximumSize }
    let mut b = [0u8; 24];
    b[8..12].copy_from_slice(&s.attributes.to_le_bytes());
    b[16..24].copy_from_slice(&s.size.to_le_bytes());
    // ResultLength is a ULONG.
    if ret_ptr != 0 && call.process.write(ret_ptr, &(b.len() as u32).to_le_bytes()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if (length as usize) < b.len() {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    match call.process.write(buffer, &b) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

impl Call<'_> {
    /// Writes an IO_STATUS_BLOCK { Status (pointer-sized), Information }.
    /// (x86: 8 bytes in a WOW64 process, `Process::write_iosb`).
    fn write_iosb(&self, ptr: u64, status: NtStatus, information: u64) -> Result<(), NtStatus> {
        self.process.write_iosb(ptr, status, information).map_err(|_| NtStatus::ACCESS_VIOLATION)
    }

    /// Resolves OBJECT_ATTRIBUTES naming a file to a path on the volume.
    fn file_path(&self, attrs_ptr: u64) -> Result<file::FilePath, NtStatus> {
        let (root, name, attributes) =
            self.raw_object_attributes(attrs_ptr)?.ok_or(NtStatus::INVALID_PARAMETER)?;
        self.resolve_file_name(root, name, attributes)
    }

    /// Resolves `name` relative to `root` (0, an object directory or an
    /// open directory file) to a path on the volume.
    fn resolve_file_name(
        &self,
        root: u64,
        name: Vec<u16>,
        attributes: u32,
    ) -> Result<file::FilePath, NtStatus> {
        let root = match root {
            0 => None,
            h => {
                let entry = self.handle(Handle(h))?;
                if let ObjectBody::File(f) = &entry.object.body {
                    // Relative to an open directory: no access needed on it.
                    if !f.directory {
                        return Err(NtStatus::INVALID_PARAMETER);
                    }
                    return Ok(file::FilePath { start: f.node, name, linux: None });
                }
                let object = entry.require(DIRECTORY_TRAVERSE)?.clone();
                if object.as_directory().is_none() {
                    return Err(NtStatus::OBJECT_TYPE_MISMATCH);
                }
                Some(object)
            }
        };
        if name.is_empty() && root.is_none() {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        let attrs = Attributes { root, name, attributes };
        // File names are case-insensitive on our volume regardless of
        // OBJ_CASE_INSENSITIVE; the object directory part follows the flag.
        let (device, rest) =
            namespace::lookup_parse(attrs.root.as_ref(), &attrs.name, attrs.case_insensitive())?;
        if matches!(device.body, ObjectBody::MupDevice) {
            // `\\wsl.localhost\<distro>\...` (nt::wslfs), for the caller's user.
            return super::wslfs::share_path(&self.user_sid_string()?, &rest);
        }
        if !matches!(device.body, ObjectBody::Volume) {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        let path = file::FilePath { start: crate::fs::ramfs::ROOT, name: rest, linux: None };
        // A program of a Click-to-Run package finds the package's own
        // files at the paths its manifest's tokens name, when the
        // machine itself has nothing there (nt::pkgview).
        if let Some(root) = self.process.package
            && let Some(served) = super::pkgview::redirect(root, &path, self.process.id)
        {
            return Ok(served);
        }
        // An x64 process on the aarch64 kernel finds the system's x64
        // DLLs under System32's names (nt::sysview).
        if let Some(served) = super::sysview::redirect(self.process.guest, &path, self.process.id) {
            return Ok(served);
        }
        Ok(path)
    }

    /// The string form of the caller's token user's SID (`S-1-5-21-...`):
    /// the thread's impersonation token's, else the process's.
    fn user_sid_string(&self) -> Result<Vec<u8>, NtStatus> {
        let impersonation = super::thread::current().and_then(|me| match &me.body {
            ObjectBody::Thread(t) => t.impersonation.lock().clone(),
            _ => None,
        });
        let token = impersonation.unwrap_or_else(|| self.process.token.lock().clone());
        let ObjectBody::Token(t) = &token.body else { return Err(NtStatus::NO_TOKEN) };
        let sid = t.data.lock().user.sid;
        let mut binary = [0u8; 68];
        sid.write(&mut binary);
        let mut out = Vec::new();
        super::tasks::sid_string(&binary[..sid.len()], &mut out)
            .map_err(|_| NtStatus::NO_MEMORY)?;
        Ok(out)
    }

    /// Whether OBJECT_ATTRIBUTES name something below `\Device\Afd`.
    fn names_afd(&self, attrs_ptr: u64) -> Result<bool, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(false);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(namespace::lookup_parse(None, &name, ci)
            .is_ok_and(|(device, _)| matches!(device.body, ObjectBody::AfdDevice)))
    }

    /// The pipe name if OBJECT_ATTRIBUTES name something below
    /// `\Device\NamedPipe`.
    fn pipe_name(&self, attrs_ptr: u64) -> Result<Option<Vec<u16>>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        match namespace::lookup_parse(None, &name, ci) {
            Ok((device, rest)) if matches!(device.body, ObjectBody::NamedPipeDevice) => {
                security_calls::pipe_name(self, rest).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Whether OBJECT_ATTRIBUTES name `\Device\Null` (`\??\NUL`).
    /// The console object `\??\CONOUT$` or `\??\CONIN$` names (what
    /// Win32 opens for those names), if the attributes name one.
    fn names_console(&self, attrs_ptr: u64) -> Result<Option<ObjectBody>, NtStatus> {
        let Some((0, name, _)) = self.raw_object_attributes(attrs_ptr)? else { return Ok(None) };
        let is = |text: &str| {
            name.len() == text.len()
                && name
                    .iter()
                    .zip(text.bytes())
                    .all(|(&c, b)| u8::try_from(c).is_ok_and(|c| c.eq_ignore_ascii_case(&b)))
        };
        Ok(if is("\\??\\CONOUT$") {
            Some(ObjectBody::ConsoleOutput)
        } else if is("\\??\\CONIN$") {
            Some(ObjectBody::ConsoleInput)
        } else {
            None
        })
    }

    /// The volume device, if OBJECT_ATTRIBUTES name it with nothing below
    /// it (`\??\C:`, `\??\Volume{...}`; `\??\C:\` is the root directory).
    fn names_volume(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(match namespace::lookup_parse(None, &name, ci) {
            Ok((device, rest)) if matches!(device.body, ObjectBody::Volume) && rest.is_empty() => {
                Some(device)
            }
            _ => None,
        })
    }

    /// The disk device, if OBJECT_ATTRIBUTES name it (`\??\PhysicalDrive0`).
    fn names_disk(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(match namespace::lookup_parse(None, &name, ci) {
            Ok((device, rest)) if matches!(device.body, ObjectBody::DiskDevice(_)) => {
                // Nothing below the device: it has no file system.
                if !rest.is_empty() {
                    return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                }
                Some(device)
            }
            _ => None,
        })
    }

    fn names_null(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        self.names_device(attrs_ptr, |b| matches!(b, ObjectBody::NullDevice))
    }

    /// The device of the kind OBJECT_ATTRIBUTES name, with nothing below it.
    fn names_device(
        &self,
        attrs_ptr: u64,
        is: fn(&ObjectBody) -> bool,
    ) -> Result<Option<ObjectRef>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(namespace::lookup_parse(None, &name, ci)
            .ok()
            .filter(|(device, rest)| is(&device.body) && rest.is_empty())
            .map(|(device, _)| device))
    }

    /// Whether OBJECT_ATTRIBUTES name `\Device\SharedGpuResource`
    /// (`\\.\SharedGpuResource`) itself, with nothing below it.
    fn names_shared_gpu(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        self.names_device(attrs_ptr, |b| matches!(b, ObjectBody::SharedGpuDevice))
    }

    /// The GPU device OBJECT_ATTRIBUTES names (`\Device\Gpu0`,
    /// `\??\Gpu0`; nt::gpu), if it names it. Nothing below it.
    fn names_gpu(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(match namespace::lookup_parse(None, &name, ci) {
            Ok((device, rest)) if matches!(device.body, ObjectBody::GpuDevice) => {
                if !rest.is_empty() {
                    return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                }
                Some(device)
            }
            _ => None,
        })
    }

    /// Whether OBJECT_ATTRIBUTES names `\Device\GalaWlan` (nt::wlan).
    fn names_wlan(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        self.names_device(attrs_ptr, |b| matches!(b, ObjectBody::WlanDevice))
    }

    /// Whether OBJECT_ATTRIBUTES names `\Device\LCD` (nt::lcd).
    fn names_lcd(&self, attrs_ptr: u64) -> Result<Option<ObjectRef>, NtStatus> {
        self.names_device(attrs_ptr, |b| matches!(b, ObjectBody::LcdDevice))
    }

    /// The serial port OBJECT_ATTRIBUTES names (`\Device\Serial1`,
    /// `\??\COM2`; nt::serial), if it names one. Nothing below a port.
    fn names_serial(&self, attrs_ptr: u64) -> Result<Option<(ObjectRef, u8)>, NtStatus> {
        let Some((0, name, attributes)) = self.raw_object_attributes(attrs_ptr)? else {
            return Ok(None);
        };
        let ci = attributes & OBJ_CASE_INSENSITIVE != 0;
        Ok(match namespace::lookup_parse(None, &name, ci) {
            Ok((device, rest)) => match device.body {
                ObjectBody::SerialDevice(_) if !rest.is_empty() => {
                    return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                }
                ObjectBody::SerialDevice(index) => Some((device, index)),
                _ => None,
            },
            Err(_) => None,
        })
    }

    /// The handle attributes (OBJ_INHERIT) asked for in OBJECT_ATTRIBUTES.
    fn handle_attributes(&self, attrs_ptr: u64) -> Result<u32, NtStatus> {
        Ok(self.raw_object_attributes(attrs_ptr)?.map_or(0, |(_, _, a)| a & HANDLE_ATTRIBUTES))
    }

    /// Reads NtCreateFile's EA buffer (at most 4 KiB).
    fn ea_buffer(&self, ptr: u64, len: u64) -> Result<Vec<u8>, NtStatus> {
        if ptr == 0 || len == 0 {
            return Ok(Vec::new());
        }
        if len > 4096 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut ea = Vec::new();
        ea.try_reserve_exact(len as usize).map_err(|_| NtStatus::NO_MEMORY)?;
        ea.resize(len as usize, 0);
        self.process.read(ptr, &mut ea).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        Ok(ea)
    }

    fn open_or_create(&self, r: OpenRequest) -> NtStatus {
        let OpenRequest {
            out,
            access,
            attrs_ptr,
            iosb,
            share,
            disposition,
            options,
            ea,
            file_attributes,
        } = r;
        let mut granted = super::object::FILE_MAPPING.map(access);
        let (object, information) = if tri!(self.names_afd(attrs_ptr)) {
            let ea = tri!(self.ea_buffer(ea.0, ea.1));
            (tri!(super::afd::open(&ea, &self.process.quota)), file::FILE_OPENED)
        } else if let Some(body) = tri!(self.names_console(attrs_ptr)) {
            // Without a console (FreeConsole) there is none to open, as
            // Windows answers (ERROR_INVALID_HANDLE).
            if self.process.console_freed.load(core::sync::atomic::Ordering::Acquire) {
                return NtStatus::INVALID_HANDLE;
            }
            let Ok(object) = KObject::new(body) else { return NtStatus::NO_MEMORY };
            (object, file::FILE_OPENED)
        } else if let Some(volume) = tri!(self.names_volume(attrs_ptr)) {
            // The volume itself: its descriptor decides.
            granted = tri!(security_calls::check_object(self, &volume, access));
            let Ok(object) = KObject::new(ObjectBody::VolumeFile(Dispatcher::new(1))) else {
                return NtStatus::NO_MEMORY;
            };
            (object, file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_disk(attrs_ptr)) {
            // Raw disk access: the device's descriptor decides.
            granted = tri!(security_calls::check_object(self, &device, access));
            let synchronous = options
                & (file::FILE_SYNCHRONOUS_IO_ALERT | file::FILE_SYNCHRONOUS_IO_NONALERT)
                != 0;
            let ObjectBody::DiskDevice(range) = device.body else {
                return NtStatus::OBJECT_TYPE_MISMATCH;
            };
            let disk = super::disk::DiskFile::new(synchronous, range);
            let Ok(object) = KObject::new(ObjectBody::Disk(disk)) else {
                return NtStatus::NO_MEMORY;
            };
            (object, file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_null(attrs_ptr)) {
            granted = tri!(security_calls::check_object(self, &device, access));
            let Ok(object) = KObject::new(ObjectBody::Null(Dispatcher::new(1))) else {
                return NtStatus::NO_MEMORY;
            };
            (object, file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_shared_gpu(attrs_ptr)) {
            granted = tri!(security_calls::check_object(self, &device, access));
            (tri!(super::sharedgpu::open()), file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_wlan(attrs_ptr)) {
            granted = tri!(security_calls::check_object(self, &device, access));
            (tri!(super::wlan::open(self.process.id)), file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_lcd(attrs_ptr)) {
            granted = tri!(security_calls::check_object(self, &device, access));
            (tri!(super::lcd::open(self.process.id)), file::FILE_OPENED)
        } else if let Some(device) = tri!(self.names_gpu(attrs_ptr)) {
            // The device's descriptor decides (nt::gpu); each open is one
            // DrmFile.
            let (object, rights) = tri!(gpu_calls::open(self, &device, access));
            granted = rights;
            (object, file::FILE_OPENED)
        } else if let Some((device, port)) = tri!(self.names_serial(attrs_ptr)) {
            granted = tri!(security_calls::check_object(self, &device, access));
            // One open at a time (STATUS_ACCESS_DENIED for a second).
            let synchronous = options
                & (file::FILE_SYNCHRONOUS_IO_ALERT | file::FILE_SYNCHRONOUS_IO_NONALERT)
                != 0;
            let port = usize::from(port);
            (
                tri!(super::serial::open(
                    port,
                    self.process.id,
                    super::serial::Opener::Nt { synchronous }
                )),
                file::FILE_OPENED,
            )
        } else if let Some(name) = tri!(self.pipe_name(attrs_ptr)) {
            let synchronous = options
                & (file::FILE_SYNCHRONOUS_IO_ALERT | file::FILE_SYNCHRONOUS_IO_NONALERT)
                != 0;
            let body = if matches!(name[..], [] | [namespace::BACKSLASH]) {
                // The pipes' file system itself, for FSCTL_PIPE_WAIT.
                ObjectBody::NamedPipeDevice
            } else {
                let client = tri!(token_calls::client_token(self, attrs_ptr));
                let id = self.process.id as u32;
                ObjectBody::Pipe(tri!(super::pipe::open_client(
                    &name,
                    synchronous,
                    Some(client),
                    id,
                    |security| security_calls::may_open_pipe(self, &name, security, access)
                )))
            };
            let Ok(object) = KObject::new(body) else { return NtStatus::NO_MEMORY };
            (object, file::FILE_OPENED)
        } else {
            // Links on the way are followed, and at the end unless the
            // link itself is opened or created.
            let follow_final =
                options & file::FILE_OPEN_REPARSE_POINT == 0 && disposition != file::FILE_CREATE;
            let path = tri!(file::resolve_links(tri!(self.file_path(attrs_ptr)), follow_final));
            // The access check (docs/SECURITY.md S3).
            granted = tri!(security_calls::file_access(self, &path, access, disposition, options));
            let created = tri!(file::create(&path, granted, share, disposition, options));
            if created.information == file::FILE_CREATED {
                tri!(security_calls::assign_file(self, &created.object, attrs_ptr));
                tri!(file::set_created_attributes(&created.object, file_attributes));
            }
            (created.object, created.information)
        };
        let attributes = tri!(self.handle_attributes(attrs_ptr));
        let entry = HandleEntry { object, access: granted, attributes };
        let inserted = self.process.handles.lock().insert(entry);
        let handle = match inserted {
            Ok(h) => h,
            Err(e) => return e,
        };
        if self.write_u64(out, handle.0).is_err() {
            let closed = self.process.handles.lock().close(handle);
            drop(closed);
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(self.write_iosb(iosb, NtStatus::SUCCESS, information));
        NtStatus::SUCCESS
    }
}

/// Arguments shared by NtCreateFile and NtOpenFile.
struct OpenRequest {
    out: u64,
    access: u32,
    attrs_ptr: u64,
    iosb: u64,
    share: u32,
    disposition: u32,
    options: u32,
    /// EaBuffer and EaLength (NtCreateFile only; the AFD open packet).
    ea: (u64, u64),
    /// NtCreateFile's FileAttributes: what a file it creates starts with.
    file_attributes: u32,
}

/// NtCreateNamedPipeFile(*FileHandle, DesiredAccess, ObjectAttributes,
///   *IoStatusBlock, ShareAccess, CreateDisposition, CreateOptions,
///   NamedPipeType, ReadMode, CompletionMode, MaximumInstances,
///   InboundQuota, OutboundQuota, *DefaultTimeout): an instance below
///   `\Device\NamedPipe` (see nt/pipe.rs). CompletionMode
///   (FILE_PIPE_COMPLETE_OPERATION) is accepted and not used.
fn nt_create_named_pipe_file(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs_ptr, iosb) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    let (disposition, create_options) = (arg!(call, 5) as u32, arg!(call, 6) as u32);
    let (kind, read_mode) = (arg!(call, 7) as u32, arg!(call, 8) as u32);
    let max_instances = arg!(call, 10) as u32;
    let (inbound, outbound) = (arg!(call, 11) as u32, arg!(call, 12) as u32);
    if kind > 1 || read_mode > 1 || !(file::FILE_CREATE..=file::FILE_OPEN_IF).contains(&disposition)
    {
        return NtStatus::INVALID_PARAMETER;
    }
    let default_wait = match arg!(call, 13) {
        0 => 0,
        p => match call.read_u64(p) {
            Ok(v) => v as i64,
            Err(_) => return NtStatus::ACCESS_VIOLATION,
        },
    };
    let options = super::pipe::ServerOptions {
        default_wait: if default_wait == 0 { super::pipe::DEFAULT_WAIT } else { default_wait },
        process: call.process.id as u32,
        inbound,
        outbound,
        max_instances,
        message_type: kind == 1,
        message_reads: read_mode == 1,
        first: disposition == file::FILE_CREATE,
        synchronous: create_options
            & (file::FILE_SYNCHRONOUS_IO_ALERT | file::FILE_SYNCHRONOUS_IO_NONALERT)
            != 0,
    };
    let Some(name) = tri!(call.pipe_name(attrs_ptr)) else {
        return NtStatus::OBJECT_NAME_INVALID;
    };
    if matches!(name[..], [] | [namespace::BACKSLASH]) {
        return NtStatus::OBJECT_NAME_INVALID;
    }
    let (end, security) = loop {
        let (security, new) = tri!(security_calls::new_pipe(call, &name, attrs_ptr));
        if let Some(end) = tri!(super::pipe::create_server(&name, &options, &security, new)) {
            break (end, security);
        }
    };
    let Ok(object) = KObject::new(ObjectBody::Pipe(end)) else { return NtStatus::NO_MEMORY };
    // Also the end's, which a kernel handover carries.
    *object.security.lock() = Some(security);
    let attributes = tri!(call.handle_attributes(attrs_ptr));
    let granted = super::object::FILE_MAPPING.map(access);
    let entry = HandleEntry { object, access: granted, attributes };
    let inserted = call.process.handles.lock().insert(entry);
    let handle = match inserted {
        Ok(h) => h,
        Err(e) => return e,
    };
    if call.write_u64(out, handle.0).is_err() {
        let closed = call.process.handles.lock().close(handle);
        drop(closed);
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, file::FILE_CREATED));
    NtStatus::SUCCESS
}

/// FSCTL_PIPE_PEEK: FILE_PIPE_PEEK_BUFFER { NamedPipeState,
/// ReadDataAvailable, NumberOfMessages, MessageLength, Data[] }.
const FSCTL_PIPE_PEEK: u32 = 0x0011_400c;

/// FSCTL_PIPE_DISCONNECT (DisconnectNamedPipe), FSCTL_PIPE_LISTEN
/// (ConnectNamedPipe).
const FSCTL_PIPE_DISCONNECT: u32 = 0x0011_0004;
const FSCTL_PIPE_LISTEN: u32 = 0x0011_0008;
/// FSCTL_PIPE_IMPERSONATE (ImpersonateNamedPipeClient).
const FSCTL_PIPE_IMPERSONATE: u32 = 0x0011_001c;
/// FSCTL_PIPE_TRANSCEIVE (TransactNamedPipe): the input buffer written as
/// one message, one message read into the output buffer.
const FSCTL_PIPE_TRANSCEIVE: u32 = 0x0011_c017;
/// FSCTL_PIPE_WAIT (WaitNamedPipe), on `\Device\NamedPipe\` itself.
const FSCTL_PIPE_WAIT: u32 = 0x0011_0018;
/// FSCTL_PIPE_GET_PIPE_ATTRIBUTE and FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE:
/// the value of the attribute the input names.
const FSCTL_PIPE_GET_PIPE_ATTRIBUTE: u32 = 0x0011_0028;
const FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE: u32 = 0x0011_0030;

/// FSCTL_SET_REPARSE_POINT, FSCTL_GET_REPARSE_POINT and
/// FSCTL_DELETE_REPARSE_POINT: a file's or directory's reparse point
/// (REPARSE_DATA_BUFFER; REPARSE_GUID_DATA_BUFFER for a tag not
/// Microsoft's).
const FSCTL_GET_COMPRESSION: u32 = 0x0009_003c;
const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00a4;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00a8;
const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00ac;
/// MAXIMUM_REPARSE_DATA_BUFFER_SIZE.
const MAX_REPARSE_BUFFER: usize = 16 * 1024;
/// REPARSE_GUID_DATA_BUFFER_HEADER_SIZE: a GUID tag's header; also the
/// exact size FSCTL_DELETE_REPARSE_POINT takes.
const REPARSE_GUID_HEADER: usize = 24;
/// sizeof(REPARSE_GUID_DATA_BUFFER): the least FSCTL_GET_REPARSE_POINT
/// writes into.
const REPARSE_GUID_BUFFER_SIZE: usize = 28;
/// SeCreateSymbolicLinkPrivilege.
const SE_CREATE_SYMBOLIC_LINK_PRIVILEGE: u64 = 35;

/// The reparse point controls on an open file (`code`), as NTFS answers
/// them (Wine's ntdll test_reparse_points, run on Windows: the statuses
/// for each malformed buffer).
fn reparse_fsctl(
    call: &mut Call<'_>,
    entry: &HandleEntry,
    node: crate::fs::ramfs::NodeId,
    code: u32,
) -> NtStatus {
    let (iosb, input, in_len) = (arg!(call, 4), arg!(call, 6), arg!(call, 7) as u32 as usize);
    let (out, out_len) = (arg!(call, 8), arg!(call, 9) as u32 as usize);
    let read_input = |call: &Call<'_>| -> Result<Vec<u8>, NtStatus> {
        if input == 0 || in_len == 0 {
            return Err(NtStatus::INVALID_BUFFER_SIZE);
        }
        if !(8..=MAX_REPARSE_BUFFER).contains(&in_len) {
            return Err(NtStatus::IO_REPARSE_DATA_INVALID);
        }
        let mut b = Vec::new();
        b.try_reserve_exact(in_len).map_err(|_| NtStatus::NO_MEMORY)?;
        b.resize(in_len, 0);
        call.process.read(input, &mut b).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        Ok(b)
    };
    let tag_of = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let data_len_of = |b: &[u8]| usize::from(u16::from_le_bytes([b[4], b[5]]));
    let writable = entry.access & (file::FILE_WRITE_DATA | file::FILE_WRITE_ATTRIBUTES) != 0;
    match code {
        FSCTL_SET_REPARSE_POINT => {
            if !writable {
                return NtStatus::ACCESS_DENIED;
            }
            let b = tri!(read_input(call));
            let tag = tag_of(&b);
            if tag <= 1 {
                return NtStatus::IO_REPARSE_TAG_INVALID;
            }
            // A Microsoft tag (bit 31) has no GUID in its header.
            let header = if tag & 0x8000_0000 != 0 { 8 } else { REPARSE_GUID_HEADER };
            if b.len() < header || data_len_of(&b) + header != b.len() {
                return NtStatus::IO_REPARSE_DATA_INVALID;
            }
            let reparse = crate::fs::ramfs::Reparse { tag, data: Vec::new() };
            let is_dir = file::with_fs(|fs| fs.node(node).is_some_and(|n| n.is_dir()));
            match tag {
                crate::fs::ramfs::TAG_MOUNT_POINT if !is_dir => return NtStatus::NOT_A_DIRECTORY,
                crate::fs::ramfs::TAG_SYMLINK | crate::fs::ramfs::TAG_MOUNT_POINT => {
                    // Its names must lie in the buffer.
                    let r = crate::fs::ramfs::Reparse { data: tri!(owned(&b[8..])), ..reparse };
                    tri!(file::link_target(&r).map(drop));
                }
                _ => {}
            }
            if tag == crate::fs::ramfs::TAG_SYMLINK
                && !security_calls::effective_privilege(call, SE_CREATE_SYMBOLIC_LINK_PRIVILEGE)
            {
                return NtStatus::PRIVILEGE_NOT_HELD;
            }
            let set = file::with_fs(|fs| fs.set_reparse(node, tag, &b[8..]));
            tri!(set.map_err(file::fs_status));
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
            NtStatus::SUCCESS
        }
        FSCTL_DELETE_REPARSE_POINT => {
            if !writable {
                return NtStatus::ACCESS_DENIED;
            }
            let b = tri!(read_input(call));
            if b.len() != REPARSE_GUID_HEADER || data_len_of(&b) != 0 {
                return NtStatus::IO_REPARSE_DATA_INVALID;
            }
            let tag = tag_of(&b);
            if tag <= 1 {
                return NtStatus::IO_REPARSE_TAG_INVALID;
            }
            let deleted = file::with_fs(|fs| fs.delete_reparse(node, tag));
            tri!(deleted.map_err(file::fs_status));
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
            NtStatus::SUCCESS
        }
        _ => {
            // FSCTL_GET_REPARSE_POINT.
            if out == 0 || out_len == 0 {
                return NtStatus::INVALID_USER_BUFFER;
            }
            let found = file::with_fs(|fs| {
                fs.node(node).and_then(|n| n.reparse()).map(|r| (r.tag, owned(&r.data)))
            });
            let Some((tag, data)) = found else { return NtStatus::NOT_A_REPARSE_POINT };
            let data = tri!(data);
            if out_len < REPARSE_GUID_BUFFER_SIZE {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            let header_len = if tag & 0x8000_0000 != 0 { 0 } else { REPARSE_GUID_HEADER - 8 };
            let data_len = (data.len() - header_len.min(data.len())) as u16;
            let mut b = Vec::new();
            let built = b
                .try_extend_from_slice(&tag.to_le_bytes())
                .and_then(|()| b.try_extend_from_slice(&data_len.to_le_bytes()))
                .and_then(|()| b.try_extend_from_slice(&[0, 0]))
                .and_then(|()| b.try_extend_from_slice(&data));
            tri!(built.map_err(|_| NtStatus::NO_MEMORY));
            let n = b.len().min(out_len);
            if call.process.write(out, &b[..n]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let status = if n < b.len() { NtStatus::BUFFER_OVERFLOW } else { NtStatus::SUCCESS };
            tri!(call.write_iosb(iosb, status, n as u64));
            status
        }
    }
}

/// FSCTL_PIPE_WAIT: FILE_PIPE_WAIT_FOR_BUFFER { LARGE_INTEGER Timeout;
/// ULONG NameLength; BOOLEAN TimeoutSpecified; WCHAR Name[]; }, the name
/// relative to the pipes' directory. It waits in the call, whatever the
/// handle was opened for.
fn pipe_wait(call: &Call<'_>, iosb: u64) -> NtStatus {
    const NAME: usize = 14;
    let (input, length) = (arg!(call, 6), arg!(call, 7) as u32 as usize);
    let mut head = [0u8; NAME];
    if length < NAME {
        return NtStatus::INVALID_PARAMETER;
    }
    if call.process.read(input, &mut head).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let timeout = i64::from_le_bytes([
        head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
    ]);
    let bytes = u32::from_le_bytes([head[8], head[9], head[10], head[11]]) as usize;
    if bytes == 0 || bytes % 2 == 1 || bytes > length - NAME || bytes > usize::from(u16::MAX) {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut raw = Vec::new();
    let mut name = Vec::new();
    if raw.try_reserve_exact(bytes).is_err() || name.try_reserve_exact(bytes / 2 + 1).is_err() {
        return NtStatus::NO_MEMORY;
    }
    raw.resize(bytes, 0);
    if call.process.read(input + NAME as u64, &mut raw).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    // An instance's name has the `\\` that follows the device's.
    if raw[..2] != namespace::BACKSLASH.to_le_bytes() {
        tri!(name.try_push(namespace::BACKSLASH).map_err(|_| NtStatus::NO_MEMORY));
    }
    name.extend(raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])));
    let name = tri!(security_calls::pipe_name(call, name));
    let timeout = (head[12] != 0).then(|| super::wait::Timeout::from_nt(Some(timeout)));
    let status = super::pipe::wait_for_instance(&name, timeout);
    if status == NtStatus::SUCCESS {
        tri!(call.write_iosb(iosb, status, 0));
    }
    status
}

/// FSCTL_PIPE_GET_PIPE_ATTRIBUTE (`connection` false: ServerProcessId) and
/// FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE (ClientProcessId): a ULONG, named by
/// a NUL-terminated string.
fn pipe_attribute(
    call: &Call<'_>,
    end: &super::pipe::PipeEnd,
    connection: bool,
    iosb: u64,
) -> NtStatus {
    let (input, length) = (arg!(call, 6), arg!(call, 7) as u32 as usize);
    let (out, out_len) = (arg!(call, 8), arg!(call, 9) as u32 as usize);
    let mut name = [0u8; 32];
    let Some(name) = name.get_mut(..length) else { return NtStatus::NOT_FOUND };
    if call.process.read(input, name).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let Some(name) = name.strip_suffix(b"\0") else { return NtStatus::INVALID_PARAMETER };
    let value = match (connection, name) {
        (false, b"ServerProcessId") => Some(end.server_process()),
        (true, b"ClientProcessId") => end.client_process(),
        // One session's programs reach each other's pipes.
        (false, b"ServerSessionId") => Some(call.process.session),
        (true, b"ClientSessionId") => end.client_process().map(|_| call.process.session),
        _ => {
            super::ledger::record("NtFsControlFile", "pipe attribute", length as u64);
            None
        }
    };
    let Some(value) = value else { return NtStatus::NOT_FOUND };
    if out_len < 4 {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    if call.process.write(out, &value.to_le_bytes()).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 4));
    NtStatus::SUCCESS
}

/// A copy of `b`.
fn owned(b: &[u8]) -> Result<Vec<u8>, NtStatus> {
    crate::mm::heap::try_to_vec(b).map_err(|_| NtStatus::NO_MEMORY)
}

/// NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext,
///   *IoStatusBlock, FsControlCode, InputBuffer, InputBufferLength,
///   OutputBuffer, OutputBufferLength): FSCTL_PIPE_PEEK, _LISTEN,
///   _DISCONNECT, _IMPERSONATE, _TRANSCEIVE and the attributes on pipes,
///   _WAIT on their device.
fn nt_fs_control_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, code, out, out_len) =
        (arg!(call, 4), arg!(call, 5) as u32, arg!(call, 8), arg!(call, 9) as u32 as usize);
    // The policy leaves pipes theirs.
    if !matches!(entry.object.body, ObjectBody::Pipe(_) | ObjectBody::NamedPipeDevice)
        && call.process.mitigation.holds(mitigation::SYSTEM_CALLS, mitigation::NO_FILE_CONTROLS)
    {
        let what = format_args!("file system control {code:#x}");
        mitigation::refused(&call.process, mitigation::SYSTEM_CALLS, what);
        return NtStatus::ACCESS_DENIED;
    }
    if matches!(entry.object.body, ObjectBody::File(_)) && code == FSCTL_GET_COMPRESSION {
        // COMPRESSION_FORMAT_NONE: no file is compressed.
        return match out_len {
            0 => NtStatus::INVALID_USER_BUFFER,
            1 => NtStatus::INVALID_PARAMETER,
            _ if call.process.write(out, &0u16.to_le_bytes()).is_err() => {
                NtStatus::ACCESS_VIOLATION
            }
            _ => {
                tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 2));
                NtStatus::SUCCESS
            }
        };
    }
    if let ObjectBody::File(f) = &entry.object.body
        && matches!(
            code,
            FSCTL_SET_REPARSE_POINT | FSCTL_GET_REPARSE_POINT | FSCTL_DELETE_REPARSE_POINT
        )
    {
        let node = f.node;
        return reparse_fsctl(call, &entry, node, code);
    }
    if matches!(entry.object.body, ObjectBody::VolumeFile(_)) && code == FSCTL_GET_REPARSE_POINT {
        // A volume cannot be a reparse point.
        return NtStatus::NOT_A_REPARSE_POINT;
    }
    if matches!(entry.object.body, ObjectBody::NamedPipeDevice) && code == FSCTL_PIPE_WAIT {
        return pipe_wait(call, iosb);
    }
    let ObjectBody::Pipe(end) = &entry.object.body else {
        super::ledger::record("NtFsControlFile", "file system control", u64::from(code));
        return NtStatus::INVALID_DEVICE_REQUEST;
    };
    match code {
        FSCTL_PIPE_LISTEN => {
            let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
            let request = tri!(pipe_request(call, end, event.clone(), iosb, 0, 0));
            let outcome = match end.listen(Some(request.clone())) {
                Ok(super::pipe::Outcome::Pending) => return NtStatus::PENDING,
                Ok(super::pipe::Outcome::Done(status, _)) => (status, 0, Vec::new()),
                Err(e) => (e, 0, Vec::new()),
            };
            return pipe_finish(call, &entry, end, request, event.as_ref(), outcome);
        }
        FSCTL_PIPE_TRANSCEIVE => {
            let (input, in_len) = (arg!(call, 6), arg!(call, 7) as u32 as usize);
            if entry.access & (file::FILE_READ_DATA | file::FILE_WRITE_DATA)
                != file::FILE_READ_DATA | file::FILE_WRITE_DATA
            {
                return NtStatus::ACCESS_DENIED;
            }
            let mut data = Vec::new();
            if data.try_reserve_exact(in_len).is_err() {
                return NtStatus::NO_MEMORY;
            }
            data.resize(in_len, 0);
            if call.process.read(input, &mut data).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
            let request = tri!(pipe_request(call, end, event.clone(), iosb, out, out_len as u32));
            let outcome = match end.transceive(&data, out_len, Some(request.clone())) {
                Ok(super::pipe::Outcome::Pending) => return NtStatus::PENDING,
                Ok(super::pipe::Outcome::Done(status, data)) => (status, data.len() as u64, data),
                Err(e) => (e, 0, Vec::new()),
            };
            return pipe_finish(call, &entry, end, request, event.as_ref(), outcome);
        }
        FSCTL_PIPE_DISCONNECT => {
            tri!(end.disconnect());
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
            return NtStatus::SUCCESS;
        }
        FSCTL_PIPE_IMPERSONATE => {
            // A server end with a client (gala has one user, so there is
            // nothing more to hand over).
            let state = end.state();
            let status = if !end.is_server() {
                NtStatus::ILLEGAL_FUNCTION
            } else if state == super::pipe::FILE_PIPE_CONNECTED_STATE
                || state == super::pipe::FILE_PIPE_CLOSING_STATE
            {
                NtStatus::SUCCESS
            } else {
                NtStatus::CANNOT_IMPERSONATE
            };
            if status == NtStatus::SUCCESS {
                let impersonated = token_calls::impersonate_pipe_client(call, end);
                if impersonated != NtStatus::SUCCESS {
                    return impersonated;
                }
                tri!(call.write_iosb(iosb, status, 0));
            }
            return status;
        }
        FSCTL_PIPE_PEEK => {}
        FSCTL_PIPE_GET_PIPE_ATTRIBUTE | FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE => {
            let connection = code == FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE;
            return pipe_attribute(call, end, connection, iosb);
        }
        // Not an instance's: the device's.
        FSCTL_PIPE_WAIT => return NtStatus::ILLEGAL_FUNCTION,
        _ => {
            super::ledger::record("NtFsControlFile", "pipe control", u64::from(code));
            return NtStatus::INVALID_DEVICE_REQUEST;
        }
    }
    if out_len < 16 {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let (state, available, messages, message, data) = tri!(end.peek(out_len - 16));
    let mut header = [0u8; 16];
    header[0..4].copy_from_slice(&state.to_le_bytes());
    header[4..8].copy_from_slice(&(available as u32).to_le_bytes());
    header[8..12].copy_from_slice(&(messages as u32).to_le_bytes());
    header[12..16].copy_from_slice(&(message as u32).to_le_bytes());
    if call.process.write(out, &header).is_err() || call.process.write(out + 16, &data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let limit = if message > 0 { message } else { available };
    let status = if data.len() < limit { NtStatus::BUFFER_OVERFLOW } else { NtStatus::SUCCESS };
    tri!(call.write_iosb(iosb, status, 16 + data.len() as u64));
    status
}

/// NtCreateFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
///              *AllocationSize, FileAttributes, ShareAccess,
///              CreateDisposition, CreateOptions, EaBuffer, EaLength)
fn nt_create_file(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs, iosb) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    let (share, disposition, options) =
        (arg!(call, 6) as u32, arg!(call, 7) as u32, arg!(call, 8) as u32);
    // EaLength is a ULONG: on the stack its upper half is garbage.
    let ea = (arg!(call, 9), arg!(call, 10) as u32 as u64);
    let status = call.open_or_create(OpenRequest {
        out,
        access,
        attrs_ptr: attrs,
        iosb,
        share,
        disposition,
        options,
        ea,
        file_attributes: arg!(call, 5) as u32,
    });
    emit_open(call, attrs, out, status);
    status
}

/// The `file` event of an open (`events=file`): the name as given (and
/// its root directory handle), the handle made, the status. What a
/// program opened and failed to open, in order (BR: Chromium's start-up
/// opens files no ledger line names).
fn emit_open(call: &Call<'_>, attrs: u64, out: u64, status: NtStatus) {
    use crate::events::{Category, Str, emit, enabled};
    if !enabled(Category::File) {
        return;
    }
    let Ok(Some((root, name, _))) = call.raw_object_attributes(attrs) else { return };
    let mut text = [0u8; 512];
    let mut n = 0;
    for c in char::decode_utf16(name.iter().copied()) {
        let c = c.unwrap_or('?');
        if n + c.len_utf8() > text.len() {
            break;
        }
        n += c.encode_utf8(&mut text[n..]).len();
    }
    let path = core::str::from_utf8(&text[..n]).unwrap_or("?");
    let handle = if status == NtStatus::SUCCESS { call.read_u64(out).unwrap_or(0) } else { 0 };
    emit(
        Category::File,
        "open",
        format_args!(
            r#""pid":{},"path":{},"root":{root},"handle":{handle},"status":{}"#,
            call.process.id,
            Str(path),
            status.0
        ),
    );
}

/// NtOpenFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
///            ShareAccess, OpenOptions)
fn nt_open_file(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs, iosb) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3));
    let (share, options) = (arg!(call, 4) as u32, arg!(call, 5) as u32);
    let status = call.open_or_create(OpenRequest {
        out,
        access,
        attrs_ptr: attrs,
        iosb,
        share,
        disposition: file::FILE_OPEN,
        options,
        ea: (0, 0),
        file_attributes: 0,
    });
    emit_open(call, attrs, out, status);
    status
}

/// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
///   *IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength,
///   OutputBuffer, OutputBufferLength). Only AFD endpoints have device
/// controls so far. Requests complete before returning (see
/// docs/ARCHITECTURE.md, "AFD"): the IO_STATUS_BLOCK is written and the
/// event set on success.
/// A request to `\Device\SharedGpuResource` (nt::sharedgpu): DXVK's
/// three and gala's eleven, all METHOD_BUFFERED. All but one are
/// answered before the call returns; a wait on a shared fence is the
/// one that blocks, and it blocks the calling thread the way an acquire
/// of a keyed mutex does. Gives back the Information to report.
fn shared_gpu_control(
    call: &Call<'_>,
    file: &super::sharedgpu::File,
    code: u32,
    input: (u64, u32),
    output: (u64, u32),
) -> Result<u64, NtStatus> {
    use super::sharedgpu;
    // Every input this device takes is small and of a fixed shape; a
    // longer one is the caller describing something else.
    let read_input = |most: usize| -> Result<Vec<u8>, NtStatus> {
        let len = input.1 as usize;
        if len > most {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
        buf.resize(len, 0);
        if !buf.is_empty() {
            call.process.read(input.0, &mut buf).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        }
        Ok(buf)
    };
    match code {
        // DXVK's three: open the KMT handle a program handed it, then
        // write or read the metadata that says what texture it is.
        sharedgpu::IOCTL_OPEN => {
            let packet = read_input(sharedgpu::OPEN_MAX)?;
            sharedgpu::bind(file, sharedgpu::global_handle(&packet)?)?;
            Ok(0)
        }
        sharedgpu::IOCTL_SET_METADATA => {
            sharedgpu::set_metadata(file, &read_input(sharedgpu::METADATA_MAX)?)?;
            Ok(0)
        }
        sharedgpu::IOCTL_GET_METADATA => {
            let data = sharedgpu::metadata(file)?;
            if data.len() > output.1 as usize {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            call.process.write(output.0, &data).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            Ok(data.len() as u64)
        }
        // gala's three, which no Windows driver has and only gala's
        // Vulkan layer asks for: a section becomes a resource, a
        // resource's section is handed back, a registration is let go.
        sharedgpu::IOCTL_REGISTER => {
            let packet = read_input(8)?;
            if packet.len() < 8 || (output.1 as usize) < 4 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let handle = u64::from_le_bytes(packet[..8].try_into().unwrap());
            let entry = call.handle(Handle(handle))?;
            let section = entry.require(SECTION_MAP_READ | SECTION_MAP_WRITE)?;
            if !is_section(section) {
                return Err(NtStatus::OBJECT_TYPE_MISMATCH);
            }
            let global = sharedgpu::register(section.clone())?;
            call.process
                .write(output.0, &global.to_le_bytes())
                .map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            Ok(4)
        }
        sharedgpu::IOCTL_SECTION => {
            let global = sharedgpu::global_handle(&read_input(4)?)?;
            if (output.1 as usize) < 8 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let entry = HandleEntry {
                object: sharedgpu::section_of(global)?,
                access: SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE,
                attributes: 0,
            };
            let handle = call.process.handles.lock().insert(entry)?;
            if call.process.write(output.0, &handle.0.to_le_bytes()).is_err() {
                let closed = call.process.handles.lock().close(handle);
                drop(closed);
                return Err(NtStatus::ACCESS_VIOLATION);
            }
            Ok(8)
        }
        sharedgpu::IOCTL_RELEASE => {
            sharedgpu::release(sharedgpu::global_handle(&read_input(4)?)?)?;
            Ok(0)
        }
        // gala's other two, gdi32's: the private runtime data that
        // describes a shared texture, written and read back by the
        // global handle in the input (the D3DKMT calls that carry it
        // name a resource and never open one).
        sharedgpu::IOCTL_SET_RUNTIME => {
            let packet = read_input(sharedgpu::SET_RUNTIME_MAX)?;
            let global = sharedgpu::global_handle(&packet)?;
            sharedgpu::set_runtime(global, &packet[4..])?;
            Ok(0)
        }
        sharedgpu::IOCTL_GET_RUNTIME => {
            let data = sharedgpu::runtime(sharedgpu::global_handle(&read_input(4)?)?)?;
            if data.len() > output.1 as usize {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            call.process.write(output.0, &data).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            Ok(data.len() as u64)
        }
        // And the shared timeline's six, the Vulkan layer's: a shared
        // Vulkan timeline semaphore is an object of gala's, because
        // lavapipe exports none of any Windows handle type.
        sharedgpu::IOCTL_FENCE_CREATE => {
            let packet = read_input(8)?;
            if packet.len() < 8 || (output.1 as usize) < 4 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let initial = u64::from_le_bytes(packet[..8].try_into().unwrap());
            let global = sharedgpu::fence_create(initial)?;
            call.process
                .write(output.0, &global.to_le_bytes())
                .map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            Ok(4)
        }
        sharedgpu::IOCTL_FENCE_OPEN => {
            let global = sharedgpu::global_handle(&read_input(4)?)?;
            // The room is checked before the fence is held open, so a
            // caller with nowhere to put the answer has not taken one.
            if (output.1 as usize) < 8 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let value = sharedgpu::fence_open(global)?;
            if call.process.write(output.0, &value.to_le_bytes()).is_err() {
                let _ = sharedgpu::fence_release(global);
                return Err(NtStatus::ACCESS_VIOLATION);
            }
            Ok(8)
        }
        sharedgpu::IOCTL_FENCE_SIGNAL => {
            let packet = read_input(sharedgpu::FENCE_SIGNAL_LEN)?;
            if packet.len() < sharedgpu::FENCE_SIGNAL_LEN {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let global = sharedgpu::global_handle(&packet)?;
            let value = u64::from_le_bytes(packet[8..16].try_into().unwrap());
            sharedgpu::fence_signal(global, value)?;
            Ok(0)
        }
        sharedgpu::IOCTL_FENCE_VALUE => {
            let global = sharedgpu::global_handle(&read_input(4)?)?;
            if (output.1 as usize) < 8 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let value = sharedgpu::fence_value(global)?;
            call.process
                .write(output.0, &value.to_le_bytes())
                .map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            Ok(8)
        }
        sharedgpu::IOCTL_FENCE_WAIT => {
            let packet = read_input(sharedgpu::FENCE_WAIT_LEN)?;
            if packet.len() < sharedgpu::FENCE_WAIT_LEN {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let global = sharedgpu::global_handle(&packet)?;
            let flags = u32::from_le_bytes(packet[4..8].try_into().unwrap());
            let value = u64::from_le_bytes(packet[8..16].try_into().unwrap());
            let until = i64::from_le_bytes(packet[16..24].try_into().unwrap());
            let timeout = super::wait::Timeout::from_nt((flags & 1 != 0).then_some(until));
            let status = sharedgpu::fence_wait(global, value, timeout);
            if status != NtStatus::SUCCESS {
                // STATUS_TIMEOUT among them, which the caller tells
                // apart from a refusal and answers VK_TIMEOUT for.
                return Err(status);
            }
            Ok(0)
        }
        sharedgpu::IOCTL_FENCE_RELEASE => {
            sharedgpu::fence_release(sharedgpu::global_handle(&read_input(4)?)?)?;
            Ok(0)
        }
        _ => {
            super::ledger::record("NtDeviceIoControlFile", "shared gpu resource", u64::from(code));
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        }
    }
}

/// A request to `\Device\GalaWlan` (nt::wlan), all METHOD_BUFFERED:
/// the input read whole (at most `wlan::INPUT_MAX`), the answer written
/// to the output if it fits (STATUS_BUFFER_TOO_SMALL, and nothing
/// written, if not: wlanapi asks again with room). IOCTL_WAIT is the one
/// that blocks, until a notification is due or the session is
/// registered for nothing. Gives back the Information to report.
fn wlan_control(
    call: &Call<'_>,
    file: &super::wlan::File,
    code: u32,
    input: (u64, u32),
    output: (u64, u32),
) -> Result<u64, NtStatus> {
    use super::wlan;
    let len = input.1 as usize;
    if len > wlan::INPUT_MAX {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // Up to two profiles' worth of XML: on the heap, not the stack.
    let mut packet = wlan::zeroed(len)?;
    if len > 0 {
        call.process.read(input.0, &mut packet[..]).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    }
    let packet = &packet[..];
    let answer = |data: &[u8]| -> Result<u64, NtStatus> {
        if data.len() > output.1 as usize {
            return Err(NtStatus::BUFFER_TOO_SMALL);
        }
        call.process.write(output.0, data).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        Ok(data.len() as u64)
    };
    match code {
        wlan::IOCTL_ENUM_INTERFACES => answer(&wlan::enum_interfaces(file)?),
        wlan::IOCTL_QUERY => answer(&wlan::query(file, packet)?),
        wlan::IOCTL_SCAN => wlan::scan(file, packet).map(|()| 0),
        wlan::IOCTL_AVAILABLE => answer(&wlan::available(file, packet)?),
        wlan::IOCTL_BSS_LIST => answer(&wlan::bss_list(file, packet)?),
        wlan::IOCTL_PROFILES => answer(&wlan::profiles(file, packet)?),
        wlan::IOCTL_REGISTER => {
            if (output.1 as usize) < 4 {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            answer(&wlan::register(file, packet)?.to_le_bytes())
        }
        wlan::IOCTL_WAIT => {
            if (output.1 as usize) < wlan::NOTE_LEN {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            answer(&wlan::wait_note(file)?)
        }
        wlan::IOCTL_CONNECT => answer(&wlan::connect(file, packet)?),
        wlan::IOCTL_DISCONNECT => wlan::disconnect(file, packet).map(|()| 0),
        wlan::IOCTL_GET_PROFILE => {
            let elevated = security_calls::effective_elevated(call);
            let mut out = wlan::get_profile(file, packet, elevated)?;
            // It may hold a plaintext key: wiped once copied out.
            let r = answer(&out);
            zeroize::Zeroize::zeroize(&mut out[..]);
            r
        }
        wlan::IOCTL_SET_PROFILE => answer(&wlan::set_profile(file, packet)?),
        wlan::IOCTL_DELETE_PROFILE => wlan::delete_profile(file, packet).map(|()| 0),
        wlan::IOCTL_SET_PROFILE_LIST => wlan::set_profile_list(file, packet).map(|()| 0),
        wlan::IOCTL_TRIAL => answer(&wlan::trial(file, packet)?),
        wlan::IOCTL_TRIAL_STATUS => answer(&wlan::trial_status(packet)?),
        _ => {
            super::ledger::record("NtDeviceIoControlFile", "wlan", u64::from(code));
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        }
    }
}

fn nt_device_io_control_file(call: &mut Call<'_>) -> NtStatus {
    let (handle, event, apc, iosb, code) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2), arg!(call, 4), arg!(call, 5) as u32);
    let (input, input_len, output, output_len) =
        (arg!(call, 6), arg!(call, 7) as u32, arg!(call, 8), arg!(call, 9) as u32);
    let entry = tri!(call.handle(Handle(handle)));
    if matches!(entry.object.body, ObjectBody::VolumeFile(_)) {
        let _ = apc;
        if code != super::disk::IOCTL_STORAGE_QUERY_PROPERTY {
            super::ledger::record("NtDeviceIoControlFile", "volume", u64::from(code));
            return NtStatus::INVALID_DEVICE_REQUEST;
        }
        let mut query = [0u8; 12];
        let n = (input_len as usize).min(query.len());
        if call.process.read(input, &mut query[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let out = tri!(super::disk::storage_property(&query[..n]));
        // A buffer for the header only (Version, Size) gets the header.
        let give = out.len().min(output_len as usize);
        if give < out.len() && give < 8 {
            return NtStatus::BUFFER_TOO_SMALL;
        }
        if call.process.write(output, &out[..give]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let event = tri!(start_io(call, &entry.object, event));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, give as u64));
        finish_io(&entry.object, event.as_ref(), None, NtStatus::SUCCESS);
        return NtStatus::SUCCESS;
    }
    if let ObjectBody::Disk(disk) = &entry.object.body {
        let _ = apc;
        let disk_range = disk.range;
        if super::disk::needs_read(code) && entry.access & file::FILE_READ_DATA == 0 {
            return NtStatus::ACCESS_DENIED;
        }
        if super::disk::needs_write(code) && entry.access & file::FILE_WRITE_DATA == 0 {
            return NtStatus::ACCESS_DENIED;
        }
        if code == super::disk::IOCTL_STORAGE_QUERY_PROPERTY {
            // What the disk is (its model: StorageDeviceProperty), as the
            // volume's answer for the rest; a buffer for the header only
            // (Version, Size) gets the header.
            let mut query = [0u8; 12];
            let n = (input_len as usize).min(query.len());
            if call.process.read(input, &mut query[..n]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let identity = platform::disk_identity(disk_range.disk);
            let (bus, model) = match &identity {
                Some((bus, model)) => (*bus, model.as_str()),
                None => (0, ""),
            };
            let out = tri!(super::disk::disk_property(&query[..n], bus, model));
            let give = out.len().min(output_len as usize);
            if give < out.len() && give < 8 {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            if call.process.write(output, &out[..give]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let event = tri!(start_io(call, &entry.object, event));
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, give as u64));
            finish_io(&entry.object, event.as_ref(), None, NtStatus::SUCCESS);
            return NtStatus::SUCCESS;
        }
        let out = if code == super::disk::IOCTL_STORAGE_GET_DEVICE_NUMBER {
            // Which disk, and which partition of it (0: the whole disk).
            let mut out = Vec::new();
            tri!(
                out.try_extend_from_slice(&super::disk::device_number(disk_range))
                    .map_err(|_| NtStatus::NO_MEMORY)
            );
            out
        } else if super::disk::is_layout(code) {
            // A layout's input: a header and its partitions (at most the
            // 4096 entries a table holds).
            let len = (input_len as usize)
                .min(super::gpt::LAYOUT_HEADER + 4096 * super::gpt::PARTITION_INFO);
            let mut buf = Vec::new();
            if buf.try_reserve_exact(len).is_err() {
                return NtStatus::NO_MEMORY;
            }
            buf.resize(len, 0);
            if call.process.read(input, &mut buf).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            tri!(super::disk::layout(code, &buf, disk_range))
        } else if code == super::disk::IOCTL_DISK_GET_LENGTH_INFO {
            // A partition's length; the geometry is the disk's.
            tri!(super::disk::control(code, disk_range.sectors))
        } else {
            tri!(super::disk::control(code, platform::disk_sectors(disk_range.disk)))
        };
        if out.len() > output_len as usize {
            return NtStatus::BUFFER_TOO_SMALL;
        }
        if call.process.write(output, &out).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let event = tri!(start_io(call, &entry.object, event));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, out.len() as u64));
        finish_io(&entry.object, event.as_ref(), None, NtStatus::SUCCESS);
        return NtStatus::SUCCESS;
    }
    if let ObjectBody::Lcd(_) = &entry.object.body {
        // nt::lcd: every request completes in the call.
        let apc = tri!(io_apc(call, iosb));
        let mut data = [0u8; 3];
        let n = (input_len as usize).min(data.len());
        if input != 0 && call.process.read(input, &mut data[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let event = tri!(start_io(call, &entry.object, event));
        let (status, information) =
            match super::lcd::control(call.process.id, code, &data[..n], output_len as usize) {
                Ok(a) if a.len > 0 && call.process.write(output, &a.bytes[..a.len]).is_err() => {
                    (NtStatus::ACCESS_VIOLATION, 0)
                }
                Ok(a) => (NtStatus::SUCCESS, a.len as u64),
                Err(e) => (e, 0),
            };
        tri!(call.write_iosb(iosb, status, information));
        finish_io(&entry.object, event.as_ref(), apc, status);
        return status;
    }
    if let ObjectBody::SharedGpuFile(file) = &entry.object.body {
        let _ = apc;
        let information =
            tri!(shared_gpu_control(call, file, code, (input, input_len), (output, output_len)));
        let event = tri!(start_io(call, &entry.object, event));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, information));
        finish_io(&entry.object, event.as_ref(), None, NtStatus::SUCCESS);
        return NtStatus::SUCCESS;
    }
    if let ObjectBody::SerialFile(port) = &entry.object.body {
        // An overlapped handle's WaitCommEvent may pend.
        if code == super::serial::IOCTL_SERIAL_WAIT_ON_MASK && !port.synchronous {
            if output_len < 4 {
                return NtStatus::BUFFER_TOO_SMALL;
            }
            let event = tri!(start_io(call, &entry.object, event));
            let request = tri!(serial_request(call, port, event, iosb, output, 4));
            let status = super::serial::start(port, super::serial::Start::Wait, request);
            if status.0 >= 0xc000_0000 {
                // Failed in its call: only the return value (the handle
                // signaled again, as start_io left it unsignaled).
                wait::set_signal(&entry.object, 1);
            }
            return status;
        }
        // The structures of ntddser.h hold no pointers: a 32-bit caller's
        // are the same. Every other request completes in the call
        // (a synchronous handle's WAIT_ON_MASK waits here).
        let apc = tri!(io_apc(call, iosb));
        let mut data = [0u8; 64];
        let n = (input_len as usize).min(data.len());
        if input != 0 && call.process.read(input, &mut data[..n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let event = tri!(start_io(call, &entry.object, event));
        let (status, information) =
            match super::serial::control(port, code, &data[..n], output_len as usize) {
                Ok(answer) => {
                    let out = answer.bytes();
                    if !out.is_empty() && call.process.write(output, out).is_err() {
                        (NtStatus::ACCESS_VIOLATION, 0)
                    } else {
                        (NtStatus::SUCCESS, out.len() as u64)
                    }
                }
                Err(e) => (e, 0),
            };
        tri!(call.write_iosb(iosb, status, information));
        finish_io(&entry.object, event.as_ref(), apc, status);
        return status;
    }
    if let ObjectBody::GpuFile(gpu) = &entry.object.body {
        // GalaGpu (nt::gpu): every call completes in it; a wait a user
        // APC ended is EINTR's STATUS_USER_APC, the APC run on the way out.
        let apc = tri!(io_apc(call, iosb));
        let (status, information) =
            gpu_calls::control(call, &entry, gpu, code, (input, input_len), (output, output_len));
        if status == NtStatus::USER_APC {
            return deliver_apc_after(call, status);
        }
        if status != NtStatus::SUCCESS {
            return status;
        }
        let event = tri!(start_io(call, &entry.object, event));
        tri!(call.write_iosb(iosb, status, information));
        finish_io(&entry.object, event.as_ref(), apc, status);
        return status;
    }
    if let ObjectBody::WlanFile(file) = &entry.object.body {
        let _ = apc;
        let information =
            tri!(wlan_control(call, file, code, (input, input_len), (output, output_len)));
        let event = tri!(start_io(call, &entry.object, event));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, information));
        finish_io(&entry.object, event.as_ref(), None, NtStatus::SUCCESS);
        return NtStatus::SUCCESS;
    }
    if !matches!(entry.object.body, ObjectBody::Socket(_)) {
        super::ledger::record("NtDeviceIoControlFile", "device", u64::from(code));
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    // WSAEventSelect / WSAEnumNetworkEvents: an event handle in, or the
    // events out (afd_event_select_params {event, mask};
    // afd_get_events_params {flags, status[13]}, its input the event to
    // reset with the copy); done at once.
    if code == super::afd::IOCTL_AFD_EVENT_SELECT || code == super::afd::IOCTL_AFD_GET_EVENTS {
        let status = if code == super::afd::IOCTL_AFD_EVENT_SELECT {
            // {HANDLE event; int mask} of the caller's width (afd_abi).
            let l = if call.process.wow64.is_some() {
                afd_abi::Layout::X86
            } else {
                afd_abi::Layout::X64
            };
            if (input_len as usize) < l.event_select_mask() + 4 {
                return NtStatus::INVALID_PARAMETER;
            }
            let mut b = [0u8; 16];
            let n = l.event_select_mask() + 4;
            if call.process.read(input, &mut b[..n]).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let h = l.get_handle(&b, 0);
            let mask = u32::from_le_bytes([b[n - 4], b[n - 3], b[n - 2], b[n - 1]]);
            let event = match h {
                0 => None,
                h => Some(tri!(event_object(call, Handle(h), EVENT_MODIFY_STATE))),
            };
            super::afd::event_select(&entry.object, event, mask)
        } else {
            if output_len < 56 {
                return NtStatus::INVALID_PARAMETER;
            }
            // The event to reset with the copy (a HANDLE of the caller's
            // width; none: no input or 0).
            let width = if call.process.wow64.is_some() { 4 } else { 8 };
            let event = if (input_len as usize) >= width {
                let mut b = [0u8; 8];
                if call.process.read(input, &mut b[..width]).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                match u64::from_le_bytes(b) {
                    0 => None,
                    h => Some(tri!(event_object(call, Handle(h), EVENT_MODIFY_STATE))),
                }
            } else {
                None
            };
            let (flags, failure) = tri!(super::afd::get_events(&entry.object, event.as_ref()));
            // afd_get_events_params: the flags, then a status per event
            // bit (AFD_POLL_CONNECT_ERR is bit 8).
            let mut out = [0u8; 56];
            out[0..4].copy_from_slice(&flags.to_le_bytes());
            if let Some(status) = failure {
                out[4 + 4 * 8..][..4].copy_from_slice(&status.0.to_le_bytes());
            }
            if call.process.write(output, &out).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            NtStatus::SUCCESS
        };
        if iosb != 0 {
            tri!(call.write_iosb(iosb, status, 0));
        }
        return status;
    }
    // ApcRoutine (WSARecv's lpCompletionRoutine): queued to this thread
    // when the request completes, with (ApcContext, IoStatusBlock).
    let apc = if apc == 0 {
        None
    } else {
        let me = tri!(thread::current().ok_or(NtStatus::INVALID_HANDLE));
        Some((me, thread::UserApc::new(apc, [arg!(call, 3), iosb, 0], false)))
    };
    let event = match event {
        0 => None,
        h => Some(tri!(event_object(call, Handle(h), EVENT_MODIFY_STATE))),
    };
    if let Some(e) = &event {
        super::wait::set_signal(e, 0);
    }
    let request = super::afd::Request {
        process: &call.process,
        object: &entry.object,
        code,
        input,
        input_len,
        output,
        output_len,
    };
    let io = super::afd::Io {
        process: call.process.clone(),
        iosb,
        event,
        context: arg!(call, 3),
        apc,
        reserved: super::notify::Reserved::none(),
    };
    super::afd::ioctl(&request, io)
}

/// NtCancelIoFileEx(FileHandle, *IoRequestToCancel, *IoStatusBlock): cancels
/// the caller's pending I/O on a socket (the one whose IO_STATUS_BLOCK is
/// given, or all). gala's service number until verified on the pinned
/// build (docs/ARCHITECTURE.md, "AFD").
fn nt_cancel_io_file_ex(call: &mut Call<'_>) -> NtStatus {
    let (handle, request, iosb) = (arg!(call, 0), arg!(call, 1), arg!(call, 2));
    let entry = tri!(call.handle(Handle(handle)));
    let target = (request != 0).then_some(request);
    let cancelled = match &entry.object.body {
        ObjectBody::Socket(endpoint) => {
            super::afd::cancel(&endpoint.state, Some(&call.process), target)
        }
        // A directory's waiting change notifications; other file I/O
        // completes inside its call.
        ObjectBody::File(f) if f.directory => {
            super::notify::cancel(f.lock_owner(), &call.process, target)
        }
        ObjectBody::Pipe(end) => end.cancel(&call.process, target),
        // An overlapped serial port's pending reads, writes and waits.
        ObjectBody::SerialFile(port) => super::serial::cancel(port, call.process.id, target),
        _ => 0,
    };
    if cancelled == 0 {
        return NtStatus::NOT_FOUND;
    }
    if iosb != 0 {
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
    }
    NtStatus::SUCCESS
}

impl Call<'_> {
    /// `len` UTF-16 characters at `ptr` (at most 32 Ki).
    fn read_wide(&self, ptr: u64, len: u64) -> Result<Vec<u16>, NtStatus> {
        if len > 32 * 1024 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len as usize * 2).map_err(|_| NtStatus::NO_MEMORY)?;
        bytes.resize(len as usize * 2, 0u8);
        self.process.read(ptr, &mut bytes).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let mut out = Vec::new();
        out.try_reserve_exact(len as usize).map_err(|_| NtStatus::NO_MEMORY)?;
        for pair in bytes.chunks_exact(2) {
            let _ = out.try_push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        Ok(out)
    }
}

/// UTF-16 to UTF-8 (unpaired surrogates become U+FFFD).
fn utf8_of(wide: &[u16]) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    for c in char::decode_utf16(wide.iter().copied()) {
        let mut b = [0u8; 4];
        let s = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b);
        out.try_extend_from_slice(s.as_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

/// GalaCreateProcess(*Parameters): gala's process creation (layout in
/// docs/ARCHITECTURE.md). Reads the image from the volume, builds the
/// process with the parent's inheritable and standard handles, and returns
/// handles to the process and its main thread.
fn gala_create_process(call: &mut Call<'_>) -> NtStatus {
    let ptr = arg!(call, 0);
    let mut b = [0u8; 120];
    if call.process.read(ptr, &mut b).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
    let u32_at =
        |at: usize| u64::from(u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4])));
    let flags = u32_at(12);
    let (inherit, suspended) = (flags & 1 != 0, flags & 2 != 0);
    // Flag 32: the child is attached to the console session whose id is
    // at 160 (PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE); flag 64 with it: its
    // standard handles are new handles to that console (no
    // STARTF_USESTDHANDLES), not the ones at 64..88; without 64, a NULL
    // one there is a new handle to the console too.
    let console = if flags & 32 != 0 {
        let mut id = [0u8; 4];
        if call.process.read(ptr + 160, &mut id).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let id = u32::from_le_bytes(id);
        match super::conhost::find(id) {
            Some(s) if !s.is_closed() && !s.may_use(&call.process) => {
                return console_refused(call, id, "start a program in");
            }
            Some(s) if !s.is_closed() => Some(s),
            _ => return NtStatus::INVALID_HANDLE,
        }
    } else if flags & 128 != 0 {
        // DETACHED_PROCESS: no console.
        None
    } else {
        call.process.console()
    };
    let image = tri!(call.read_wide(u64_at(0), u32_at(8)));
    let command_line = tri!(utf8_of(&tri!(call.read_wide(u64_at(16), u32_at(24)))));
    let directory = tri!(utf8_of(&tri!(call.read_wide(u64_at(32), u32_at(40)))));
    let environment = tri!(utf8_of(&tri!(call.read_wide(u64_at(48), u32_at(56)))));
    let mut std = [u64_at(64), u64_at(72), u64_at(80)];
    if flags & 96 == 96 {
        std = [0; 3];
    }
    // Flag 4: only the handles listed at 120 (count at 128) are inherited
    // (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), and nothing where NULL is among
    // them. Each is there once, and one to inherit.
    let mut list: Vec<u64> = Vec::new();
    if flags & 4 != 0 {
        let mut ext = [0u8; 16];
        if call.process.read(ptr + 120, &mut ext).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let at = u64::from_le_bytes(ext[0..8].try_into().unwrap_or([0; 8]));
        let count = u32::from_le_bytes(ext[8..12].try_into().unwrap_or([0; 4]));
        if count > 256 {
            return NtStatus::INVALID_PARAMETER;
        }
        for i in 0..u64::from(count) {
            let h = tri!(call.read_u64(at + 8 * i));
            if list.contains(&h) {
                return NtStatus::INVALID_PARAMETER;
            }
            if list.try_push(h).is_err() {
                return NtStatus::NO_MEMORY;
            }
        }
        if !inherit {
            return NtStatus::INVALID_PARAMETER;
        }
    }

    // Flag 8: the C runtime's block (lpReserved2) at 136, length at 144,
    // for the child's RuntimeData.
    let mut runtime_data: Vec<u8> = Vec::new();
    if flags & 8 != 0 {
        let mut ext = [0u8; 16];
        if call.process.read(ptr + 136, &mut ext).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let at = u64::from_le_bytes(ext[0..8].try_into().unwrap_or([0; 8]));
        let len = u32::from_le_bytes(ext[8..12].try_into().unwrap_or([0; 4])) as usize;
        if len > 8192 {
            return NtStatus::INVALID_PARAMETER;
        }
        if runtime_data.try_reserve_exact(len).is_err() {
            return NtStatus::NO_MEMORY;
        }
        runtime_data.resize(len, 0);
        if call.process.read(at, &mut runtime_data).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }

    // Flag 512: SetDllDirectory's directory of the caller at 184, its
    // length at 192.
    let mut dll_path: Vec<u8> = Vec::new();
    if flags & 512 != 0 {
        let mut ext = [0u8; 16];
        if call.process.read(ptr + 184, &mut ext).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let at = u64::from_le_bytes(ext[0..8].try_into().unwrap_or([0; 8]));
        let len = u32::from_le_bytes(ext[8..12].try_into().unwrap_or([0; 4]));
        dll_path = tri!(utf8_of(&tri!(call.read_wide(at, u64::from(len)))));
    }

    // Open and read the image (missing: STATUS_OBJECT_NAME_NOT_FOUND).
    let copy = tri!(crate::mm::heap::try_to_vec(&image).map_err(|_| NtStatus::NO_MEMORY));
    let path = tri!(call.resolve_file_name(0, copy, OBJ_CASE_INSENSITIVE));
    let path = tri!(file::resolve_links(path, true));
    // The caller must be allowed to execute the image (CreateProcess opens
    // it for FILE_EXECUTE to map it), as its own open would be checked.
    if let Err(e) = security_calls::file_access(
        call,
        &path,
        FILE_EXECUTE,
        file::FILE_OPEN,
        file::FILE_NON_DIRECTORY_FILE,
    ) {
        crate::warn!(
            "security: pid {} ({}) may not execute {}: {:#010x}",
            call.process.id,
            call.process.name,
            core::str::from_utf8(&tri!(utf8_of(&image))).unwrap_or("?"),
            e.0
        );
        return e;
    }
    let opened = tri!(file::create(
        &path,
        file::FILE_READ_DATA,
        file::FILE_SHARE_READ,
        file::FILE_OPEN,
        file::FILE_NON_DIRECTORY_FILE
    ));
    let ObjectBody::File(f) = &opened.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let layout = match section::image_layout(f.node) {
        Ok(layout) => layout,
        Err(NtStatus::NO_MEMORY) => return NtStatus::NO_MEMORY,
        Err(_) => return NtStatus::INVALID_IMAGE_FORMAT,
    };

    if call.process.mitigation.holds(mitigation::CHILD_PROCESS, mitigation::NO_CHILDREN) {
        let what = format_args!("starting {}", crate::events::Utf16(&image));
        mitigation::refused(&call.process, mitigation::CHILD_PROCESS, what);
        return NtStatus::CHILD_PROCESS_BLOCKED;
    }
    // Flag 4096: the policies the child is given, the two words of
    // PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY at 216 and 224 and
    // PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY's at 232. It has some of
    // the caller's without them.
    let mut ext = [0u8; 20];
    if flags & 4096 != 0 && call.process.read(ptr + 216, &mut ext).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let options = [0, 8].map(|i| u64::from_le_bytes(ext[i..i + 8].try_into().unwrap_or([0; 8])));
    let children = u32::from_le_bytes(ext[16..20].try_into().unwrap_or([0; 4]));
    let policies = tri!(mitigation::for_child(&call.process.mitigation, options, children));

    // Names: the Win32 path (without `\??\`) and the file name.
    let win32 = tri!(utf8_of(image.strip_prefix(&[0x5c, 0x3f, 0x3f, 0x5c][..]).unwrap_or(&image)));
    let win32 = core::str::from_utf8(&win32).unwrap_or("?");
    let file_name = win32.rsplit('\\').next().unwrap_or(win32);
    let (Ok(path_static), Ok(name)) = (process::intern(win32), process::intern(file_name)) else {
        return NtStatus::NO_MEMORY;
    };

    // The child's handles: inheritable ones, at the parent's values. Its
    // standard handles (Windows: user/stdhandles_test):
    // - bInheritHandles TRUE: the values it is given, each a handle there
    //   if it was one to inherit;
    // - FALSE, the caller's own (no STARTF_USESTDHANDLES, flag 16384):
    //   copies of them for a console program that shares the caller's
    //   console, none for a GUI program. One that kept the caller's pipe
    //   would keep its reader waiting for as long as it runs: an
    //   installer's browser, started and left running;
    // - FALSE, named in STARTUPINFO: none;
    // - a console of its own (flag 32768) or none at all (128): never the
    //   caller's own.
    let named = flags & 16384 != 0;
    let console_program = layout.info.subsystem == super::pe::IMAGE_SUBSYSTEM_WINDOWS_CUI;
    let new_console = flags & (32 | 32768) != 0;
    let shares = console_program && !new_console && flags & 128 == 0;
    let copied = !inherit && !named && shares;
    if !copied && (!inherit || (!named && (new_console || flags & 128 != 0))) {
        std = [0; 3];
    }
    let mut table = super::object::HandleTable::default();
    let none = list.contains(&0);
    let mut missing = list.iter().filter(|h| **h != 0).count();
    {
        let parent = call.process.handles.lock();
        for (h, entry) in parent.iter() {
            let inheritable = entry.attributes & HANDLE_ATTRIBUTES != 0;
            let listed = list.contains(&h.0);
            missing -= usize::from(listed && (inheritable || none));
            let wanted = inherit && inheritable && !none && (flags & 4 == 0 || listed);
            let mut copy = entry.clone();
            copy.attributes &= !OBJ_OWN_CLOSE;
            if wanted && table.insert_at(h, copy).is_err() {
                return NtStatus::NO_MEMORY;
            }
        }
        if copied {
            // Standard output and error are often one handle, and stay one.
            let own = std;
            for i in 0..3 {
                std[i] = match own[..i].iter().position(|h| *h == own[i]) {
                    Some(same) => std[same],
                    None => match parent.iter().find(|(h, _)| h.0 == own[i]) {
                        Some((_, entry)) => {
                            let mut copy = entry.clone();
                            copy.attributes &= !OBJ_OWN_CLOSE;
                            tri!(table.insert(copy)).0
                        }
                        None => 0,
                    },
                };
            }
        }
    }
    if missing != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    // A new console's own standard handles (CONIN$, CONOUT$ twice), for a
    // console program: all three without STARTF_USESTDHANDLES (zeroed
    // above), and each one given as NULL with it. A GUI program that starts
    // one has no console to share, so that one is new too. Microsoft's ConPTY samples pass
    // STARTF_USESTDHANDLES with NULL handles so that the child does not
    // take the parent's (Windows 11 25H2: conpty_test's child is then
    // attached to the pseudo console).
    let caller_shares = call.process.layout().map(|l| l.info.subsystem)
        == Some(super::pe::IMAGE_SUBSYSTEM_WINDOWS_CUI);
    let fills = console_program && flags & 128 == 0 && (new_console || (!caller_shares && !named));
    if fills && std.contains(&0) {
        let input = KObject::new(ObjectBody::ConsoleInput).map_err(|_| NtStatus::NO_MEMORY);
        let output = KObject::new(ObjectBody::ConsoleOutput).map_err(|_| NtStatus::NO_MEMORY);
        let (input, output) = (tri!(input), tri!(output));
        for (i, object) in [input, output.clone(), output].into_iter().enumerate() {
            if std[i] == 0 {
                std[i] = tri!(table.insert_console(object)).0;
            }
        }
    }

    // `NAME=value\0...\0\0` to a list of strings.
    let env_text = core::str::from_utf8(&environment).unwrap_or("");
    let mut vars: Vec<&str> = Vec::new();
    for var in env_text.split('\0').filter(|v| !v.is_empty()) {
        if vars.try_push(var).is_err() {
            return NtStatus::NO_MEMORY;
        }
    }
    let command_line = core::str::from_utf8(&command_line).unwrap_or("");
    let directory = core::str::from_utf8(&directory).unwrap_or("C:\\");
    // The caller's jobs: whether the child may leave them (flag 2048,
    // CREATE_BREAKAWAY_FROM_JOB) or has a place in them, and the one it
    // starts in. Then flag 1024, those it joins after it
    // (PROC_THREAD_ATTRIBUTE_JOB_LIST): their handles at 200, their number
    // at 208.
    let job = tri!(super::job::for_child(&call.process, flags & 2048 != 0));
    let mut job_list = Vec::new();
    if flags & 1024 != 0 {
        let mut ext = [0u8; 12];
        if call.process.read(ptr + 200, &mut ext).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let at = u64::from_le_bytes(ext[0..8].try_into().unwrap_or([0; 8]));
        let count = u32::from_le_bytes(ext[8..12].try_into().unwrap_or([0; 4]));
        job_list = tri!(job_calls::job_list(call, at, count));
    }
    let parent_token = call.process.token.lock().clone();
    // Flag 16: the primary token at 152 (CreateProcessAsUserW): TOKEN_QUERY,
    // TOKEN_DUPLICATE and TOKEN_ASSIGN_PRIMARY on the handle, a primary
    // token, and the caller may assign it (Token::may_assign).
    let source = if flags & 16 != 0 {
        let h = tri!(call.read_u64(ptr + 152));
        tri!(token_calls::token_for_process(call, h, &parent_token))
    } else {
        parent_token
    };
    let token = tri!(super::token::for_new_process(Some(&source)));
    // Flag 8192: PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY's
    // opt out: a less privileged app container, if it is one.
    if flags & 8192 != 0 {
        super::token::opt_out_of_all_packages(&token);
    }
    let (desktop_origin, desktop_spec, inherited_station) =
        tri!(child_desktop(call, ptr, flags, &table, super::token::session_of(&token)));
    let spawned = process::spawn(process::Spawn {
        name,
        path: path_static,
        image: layout,
        command_line,
        current_directory: directory,
        environment: (!vars.is_empty()).then_some(&vars[..]),
        handles: Some((table, std)),
        // Started once the caller has its handles (below).
        suspended: true,
        runtime_data: &runtime_data,
        dll_path: core::str::from_utf8(&dll_path).unwrap_or(""),
        parent_id: call.process.id,
        token: Some(token),
        console,
        mitigation: policies,
    });
    let (child, thread_object) = match spawned {
        Ok(p) => p,
        // A 32-bit program without wow64.dll: as a Windows without WOW64.
        Err(process::LoadError::Pe(_) | process::LoadError::NoWow64) => {
            return NtStatus::INVALID_IMAGE_FORMAT;
        }
        Err(_) => return NtStatus::NO_MEMORY,
    };
    if let Err(e) = super::job::start(&call.process, &child, job.as_ref(), &job_list) {
        process::terminate(&child, e, false);
        return e;
    }
    child.ui.request(desktop_origin, desktop_spec, inherited_station);
    mitigation::started(&child);
    // The creator's, which it can only have set right.
    let _ = child.set_memory_priority(call.process.hints.memory_priority());
    let thread_id = match &thread_object.body {
        ObjectBody::Thread(t) => t.id,
        _ => 0,
    };
    let child_id = child.id;
    // The handles to the child; without memory or quota for them, the
    // child (which has not run yet) ends and the call fails with that
    // status, as if never created.
    let handles = KObject::new(ObjectBody::Process(child.clone()))
        .map_err(|_| NtStatus::NO_MEMORY)
        .and_then(|object| {
            let mut table = call.process.handles.lock();
            let ph =
                table.insert(HandleEntry { object, access: PROCESS_ALL_ACCESS, attributes: 0 })?;
            let entry = HandleEntry {
                object: thread_object.clone(),
                access: THREAD_ALL_ACCESS,
                attributes: 0,
            };
            match table.insert(entry) {
                Ok(th) => Ok((ph, th)),
                Err(e) => {
                    let entry = table.close(ph);
                    drop(table);
                    drop(entry);
                    Err(e)
                }
            }
        });
    let (ph, th) = match handles {
        Ok(h) => h,
        Err(e) => {
            process::terminate(&child, e, false);
            return e;
        }
    };
    if !suspended {
        thread::resume(&thread_object);
    }
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&ph.0.to_le_bytes());
    out[8..16].copy_from_slice(&th.0.to_le_bytes());
    out[16..24].copy_from_slice(&child_id.to_le_bytes());
    out[24..32].copy_from_slice(&thread_id.to_le_bytes());
    if call.process.write(ptr + 88, &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// The window station and desktop a new process is to connect to
/// (nt::winsta; "Process Connection to a Window Station"): a window
/// station handle it inherits (in `table`), else STARTUPINFO.lpDesktop
/// (flag 256: its UTF-16 at 168, length at 176), else the station and
/// desktop its creator started on (whatever station that has set since;
/// or what it was asked for, if it is not connected), else nothing (its
/// logon session's default). A creator in another session than the
/// child's `session` has no station the child could be on: the names are
/// looked up in the child's session.
fn child_desktop(
    call: &Call<'_>,
    ptr: u64,
    flags: u64,
    table: &super::object::HandleTable,
    session: u32,
) -> Result<super::winsta::Request, NtStatus> {
    use super::winsta::{self, Origin};
    let inherited = table
        .iter()
        .find(|(_, e)| {
            e.attributes & HANDLE_ATTRIBUTES != 0 && winsta::station_of(&e.object).is_some()
        })
        .map(|(_, e)| (e.object.clone(), e.access));
    let named = if flags & 256 != 0 {
        let mut ext = [0u8; 12];
        call.process.read(ptr + 168, &mut ext).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let at = u64::from_le_bytes(ext[0..8].try_into().unwrap_or([0; 8]));
        let len = u32::from_le_bytes(ext[8..12].try_into().unwrap_or([0; 4]));
        if len > 512 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Some(call.read_wide(at, u64::from(len))?)
    } else {
        None
    };
    if let Some(station) = inherited {
        return Ok((Origin::Handle, named.unwrap_or_default(), Some(station)));
    }
    if let Some(spec) = named {
        return Ok((Origin::StartupInfo, spec, None));
    }
    let parent = call.process.id;
    if session != call.process.session {
        return Ok((Origin::OtherSession(parent), Vec::new(), None));
    }
    // A caller that was told nothing itself passes nothing on: a child of
    // another logon is then on its own logon's station, not the caller's
    // (Windows Server 2025: SYSTEM's child as LOCAL SERVICE).
    let (_, spec, inherited) = call.process.ui.request_of()?;
    if spec.is_empty() && inherited.is_none() {
        return Ok((Origin::Logon, spec, None));
    }
    match call.process.ui.startup() {
        Some(Ok((s, d))) => Ok((Origin::Parent(parent), winsta::spec_of(&s, &d)?, None)),
        _ => Ok((Origin::Parent(parent), spec, inherited)),
    }
}

/// ByteOffset values meaning "end of file" and "current position".
const FILE_WRITE_TO_END_OF_FILE: i64 = -1;
const FILE_USE_FILE_POINTER_POSITION: i64 = -2;

/// Chooses the offset of a read/write: explicit, or the file position for
/// synchronous handles (asynchronous handles must pass one).
fn io_offset(
    call: &Call<'_>,
    file: &file::FileObject,
    offset_ptr: u64,
    end: u64,
) -> Result<u64, NtStatus> {
    let explicit = if offset_ptr == 0 { None } else { Some(call.read_u64(offset_ptr)? as i64) };
    match explicit {
        Some(FILE_WRITE_TO_END_OF_FILE) => Ok(end),
        Some(FILE_USE_FILE_POINTER_POSITION) | None if file.synchronous => {
            Ok(*file.position.lock())
        }
        Some(o) if o >= 0 => Ok(o as u64),
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

fn file_write(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &file::FileObject,
    iosb: u64,
    buffer: u64,
    length: u32,
    offset_ptr: u64,
) -> NtStatus {
    if file.directory {
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    if entry.access & (file::FILE_WRITE_DATA | file::FILE_APPEND_DATA) == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let size = file::with_fs(|fs| fs.node(file.node).map_or(0, |n| n.size()));
    let mut offset = tri!(io_offset(call, file, offset_ptr, size));
    if entry.access & file::FILE_WRITE_DATA == 0 {
        offset = size; // append-only handles always write at the end
    }
    tri!(unbuffered_check(file, offset, length));
    tri!(super::locks::check_io(file.node, file.lock_owner(), offset, u64::from(length), true));
    let done = tri!(write_range(call, file, buffer, length, offset));
    if file.synchronous {
        *file.position.lock() = offset + done;
    }
    // A write-through or unbuffered handle's data is on the disk before
    // the call returns (CreateFile's FILE_FLAG_WRITE_THROUGH and
    // FILE_FLAG_NO_BUFFERING).
    if file.mode & (file::FILE_WRITE_THROUGH | file::FILE_NO_INTERMEDIATE_BUFFERING) != 0 {
        super::persist::flush(super::persist::Cause::WriteThrough);
    }
    if super::logtee::active() {
        logtee_write(call, file, buffer, done);
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, done));
    NtStatus::SUCCESS
}

/// A read or write on a handle opened without buffering
/// (FILE_NO_INTERMEDIATE_BUFFERING) moves whole sectors at sector offsets
/// (FILE_FLAG_NO_BUFFERING's documented rule, 512-byte logical sectors:
/// FileFsSectorSizeInformation); anything else is
/// STATUS_INVALID_PARAMETER (ERROR_INVALID_PARAMETER), as on Windows.
/// (The buffer's alignment, also documented, is not checked.)
fn unbuffered_check(file: &file::FileObject, offset: u64, length: u32) -> Result<(), NtStatus> {
    const SECTOR: u64 = 512;
    if file.mode & file::FILE_NO_INTERMEDIATE_BUFFERING != 0
        && (!offset.is_multiple_of(SECTOR) || !u64::from(length).is_multiple_of(SECTOR))
    {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(())
}

/// `logtee=`: a write to a file below the logged directory goes to the
/// log too (its first 4 KiB).
fn logtee_write(call: &Call<'_>, file: &file::FileObject, buffer: u64, done: u64) {
    let Ok(path) = file::volume_path(file.node) else { return };
    let Some(name) = super::logtee::below(&path) else { return };
    let mut bytes = [0u8; 4096];
    let n = (done as usize).min(bytes.len());
    if call.process.read(buffer, &mut bytes[..n]).is_ok() {
        super::logtee::log(name, &bytes[..n]);
    }
}

/// Writes `length` bytes from the caller's `buffer` at `offset`.
fn write_range(
    call: &Call<'_>,
    file: &file::FileObject,
    buffer: u64,
    length: u32,
    offset: u64,
) -> Result<u64, NtStatus> {
    // On a disk-backed C: a write that cannot have all its clusters
    // fails as a whole (STATUS_DISK_FULL), as on Windows. Clusters given
    // up and waiting for the write-back count as free (what free space
    // reports): a write-back first makes them so.
    let room = || file::with_fs(|fs| fs.room_for(file.node, offset, u64::from(length)));
    if room() == Err(crate::fs::ramfs::FsError::DiskFull)
        && file::with_fs(|fs| fs.area_reclaimable()) > 0
    {
        super::persist::flush(super::persist::Cause::Reclaim);
    }
    room().map_err(file::fs_status)?;
    let mut big = Vec::new();
    let mut small = [0u8; 512];
    let chunk = io_chunk(&mut big, &mut small, length);
    let mut done = 0u64;
    while done < u64::from(length) {
        let n = (u64::from(length) - done).min(chunk.len() as u64) as usize;
        if call.process.read(buffer + done, &mut chunk[..n]).is_err() {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        let now = platform::system_time();
        file::write(file.node, offset + done, &chunk[..n], now).map_err(file::fs_status)?;
        done += n as u64;
    }
    Ok(done)
}

/// A buffer for moving file data between the caller and the file system:
/// up to 64 KiB from the heap (a disk-backed file's pages then change a
/// cluster run at a time, one change record per call), else 512 bytes.
fn io_chunk<'a>(big: &'a mut Vec<u8>, small: &'a mut [u8; 512], length: u32) -> &'a mut [u8] {
    let want = (length as usize).clamp(512, 64 * 1024);
    if want > 512 && big.try_reserve_exact(want).is_ok() {
        big.resize(want, 0);
        big
    } else {
        small
    }
}

/// Reads up to `length` bytes at `offset` into the caller's `buffer`
/// (fewer at the end of the file).
fn read_range(
    call: &Call<'_>,
    file: &file::FileObject,
    buffer: u64,
    length: u32,
    offset: u64,
) -> Result<u64, NtStatus> {
    let mut big = Vec::new();
    let mut small = [0u8; 512];
    let chunk = io_chunk(&mut big, &mut small, length);
    let mut done = 0u64;
    while done < u64::from(length) {
        let want = (u64::from(length) - done).min(chunk.len() as u64) as usize;
        let n =
            file::read(file.node, offset + done, &mut chunk[..want]).map_err(file::fs_status)?;
        if n == 0 {
            break;
        }
        if call.process.write(buffer + done, &chunk[..n]).is_err() {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        done += n as u64;
    }
    Ok(done)
}

/// NtWriteFileGather / NtReadFileScatter(FileHandle, Event, ApcRoutine,
/// ApcContext, *IoStatusBlock, SegmentArray, Length, *ByteOffset, *Key):
/// NtWriteFile/NtReadFile with the data in page-sized buffers (the
/// FILE_SEGMENT_ELEMENT array: one 64-bit pointer per page), completed the
/// same way (IO_STATUS_BLOCK, event, APC, completion port). gala's
/// numbers (unverified).
fn nt_file_segments(call: &mut Call<'_>, write: bool) -> NtStatus {
    const PAGE: u32 = 4096;
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let (iosb, segments, length, offset_ptr) =
        (arg!(call, 4), arg!(call, 5), arg!(call, 6) as u32, arg!(call, 7));
    if file.directory {
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    let needed = if write { file::FILE_WRITE_DATA } else { file::FILE_READ_DATA };
    if entry.access & needed == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    if offset_ptr == 0 || segments == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let offset = tri!(call.read_u64(offset_ptr));
    let size = file::with_fs(|fs| fs.node(file.node).map_or(0, |n| n.size()));
    tri!(super::locks::check_io(file.node, file.lock_owner(), offset, u64::from(length), write));
    let apc = tri!(io_apc(call, iosb));
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let transfer = || -> Result<u64, NtStatus> {
        if !write && offset >= size && length > 0 {
            return Err(NtStatus::END_OF_FILE);
        }
        let mut done = 0u64;
        let mut page = 0u64;
        while done < u64::from(length) {
            let buffer = call.read_u64(segments + 8 * page)?;
            let n = (u64::from(length) - done).min(u64::from(PAGE)) as u32;
            let moved = if write {
                write_range(call, file, buffer, n, offset + done)?
            } else {
                read_range(call, file, buffer, n, offset + done)?
            };
            done += moved;
            page += 1;
            if moved < u64::from(n) {
                break; // the end of the file
            }
        }
        Ok(done)
    };
    let status = match transfer() {
        Ok(done) => {
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, done));
            NtStatus::SUCCESS
        }
        Err(e) => {
            if e == NtStatus::END_OF_FILE {
                tri!(call.write_iosb(iosb, e, 0));
            }
            e
        }
    };
    finish_io(&entry.object, event.as_ref(), apc, status);
    post_completion(call, file, iosb, status);
    status
}

fn nt_write_file_gather(call: &mut Call<'_>) -> NtStatus {
    nt_file_segments(call, true)
}

fn nt_read_file_scatter(call: &mut Call<'_>) -> NtStatus {
    nt_file_segments(call, false)
}

/// NtLockFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock,
///            *ByteOffset, *Length, Key, FailImmediately, ExclusiveLock):
/// a byte-range lock (`locks`). A request that has to wait sleeps in the
/// call, whatever the handle's mode.
fn nt_lock_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if file.directory {
        return NtStatus::INVALID_PARAMETER;
    }
    if entry.access & (file::FILE_READ_DATA | file::FILE_WRITE_DATA) == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let iosb = arg!(call, 4);
    let (start, len) = (tri!(call.read_u64(arg!(call, 5))), tri!(call.read_u64(arg!(call, 6))));
    let key = arg!(call, 7) as u32;
    let (fail_now, exclusive) = (arg!(call, 8) as u8 != 0, arg!(call, 9) as u8 != 0);
    let apc = tri!(io_apc(call, iosb));
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let owner = file.lock_owner();
    let status = match super::locks::lock(file.node, owner, key, start, len, exclusive, !fail_now) {
        Ok(()) => {
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
            NtStatus::SUCCESS
        }
        Err(e) => e,
    };
    finish_io(&entry.object, event.as_ref(), apc, status);
    post_completion(call, file, iosb, status);
    status
}

/// NtUnlockFile(FileHandle, *IoStatusBlock, *ByteOffset, *Length, Key):
/// releases exactly a range this file object locked with that key
/// (STATUS_RANGE_NOT_LOCKED otherwise).
fn nt_unlock_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let (start, len) = (tri!(call.read_u64(arg!(call, 2))), tri!(call.read_u64(arg!(call, 3))));
    let key = arg!(call, 4) as u32;
    tri!(super::locks::unlock(file.node, file.lock_owner(), key, start, len));
    tri!(call.write_iosb(arg!(call, 1), NtStatus::SUCCESS, 0));
    NtStatus::SUCCESS
}

/// NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock,
///            Buffer, Length, *ByteOffset, *Key)
fn nt_read_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, buffer, length, offset_ptr) =
        (arg!(call, 4), arg!(call, 5), arg!(call, 6) as u32, arg!(call, 7));
    if let ObjectBody::Pipe(end) = &entry.object.body {
        return pipe_io(call, &entry, end, iosb, buffer, length, false);
    }
    if let ObjectBody::Disk(disk) = &entry.object.body {
        return disk_io(call, &entry, disk, iosb, buffer, length, offset_ptr, false);
    }
    if let ObjectBody::SerialFile(port) = &entry.object.body {
        return serial_io(call, &entry, port, iosb, buffer, length, false);
    }
    if let ObjectBody::Null(_) = &entry.object.body {
        let status = if length == 0 { NtStatus::SUCCESS } else { NtStatus::END_OF_FILE };
        tri!(call.write_iosb(iosb, status, 0));
        return status;
    }
    // A console window's input: a cooked line (waits for Enter). The
    // process's session is looked at again after each wait: one that
    // left it while it waited (`gala console detach`, FreeConsole; the
    // session's input event is set then) reads from the one it is in
    // now, or, in none, is refused as below.
    if matches!(entry.object.body, ObjectBody::ConsoleInput) {
        let mut bytes = [0u8; 4096];
        let want = (length as usize).min(bytes.len());
        while let Some(session) = call.process.console() {
            // The keys typed so far are edited (and echoed) now.
            if let Some(event) = session.cook() {
                wait::set_signal(&event, 1);
            }
            session.settle();
            let n = session.read_line(&mut bytes[..want]);
            if n > 0 || want == 0 {
                if call.process.write(buffer, &bytes[..n]).is_err() {
                    return NtStatus::ACCESS_VIOLATION;
                }
                tri!(call.write_iosb(iosb, NtStatus::SUCCESS, n as u64));
                return NtStatus::SUCCESS;
            }
            let ready = core::slice::from_ref(&session.input_ready);
            let waited = wait::wait_for(ready, false, wait::Timeout::Infinite);
            if waited == NtStatus::THREAD_IS_TERMINATING {
                return waited;
            }
        }
    }
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let apc = tri!(io_apc(call, iosb));
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let status = file_read(call, &entry, file, iosb, buffer, length, offset_ptr);
    finish_io(&entry.object, event.as_ref(), apc, status);
    post_completion(call, file, iosb, status);
    status
}

/// NtReadFile/NtWriteFile on the disk: whole sectors at a sector offset
/// (the explicit one, else a synchronous handle's file pointer, which
/// moves on), done in the call.
#[allow(clippy::too_many_arguments)]
fn disk_io(
    call: &Call<'_>,
    entry: &HandleEntry,
    disk: &super::disk::DiskFile,
    iosb: u64,
    buffer: u64,
    length: u32,
    offset_ptr: u64,
    write: bool,
) -> NtStatus {
    let needed = if write { file::FILE_WRITE_DATA } else { file::FILE_READ_DATA };
    if entry.access & needed == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let explicit =
        if offset_ptr == 0 { None } else { Some(tri!(call.read_u64(offset_ptr)) as i64) };
    let offset = match explicit {
        Some(FILE_USE_FILE_POINTER_POSITION) | None if disk.synchronous => *disk.position.lock(),
        Some(o) if o >= 0 => o as u64,
        _ => return NtStatus::INVALID_PARAMETER,
    };
    // A partition's offsets are its own; nothing past its end.
    let first = tri!(super::disk::sector_of(offset));
    let count = u64::from(length).div_ceil(super::disk::SECTOR_BYTES);
    if first.saturating_add(count) > disk.range.sectors {
        return NtStatus::INVALID_PARAMETER;
    }
    let first = disk.range.first + first;
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let mut data = Vec::new();
    if data.try_reserve_exact(length as usize).is_err() {
        return NtStatus::NO_MEMORY;
    }
    data.resize(length as usize, 0);
    let result = if write {
        match call.process.read(buffer, &mut data) {
            Ok(()) => {
                platform::disk_write(disk.range.disk, first, &data).map_err(super::disk::status)
            }
            Err(_) => Err(NtStatus::ACCESS_VIOLATION),
        }
    } else {
        platform::disk_read(disk.range.disk, first, &mut data)
            .map_err(super::disk::status)
            .and_then(|()| {
                call.process.write(buffer, &data).map_err(|_| NtStatus::ACCESS_VIOLATION)
            })
    };
    let status = match result {
        Ok(()) => {
            if disk.synchronous {
                *disk.position.lock() = offset + u64::from(length);
            }
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, u64::from(length)));
            NtStatus::SUCCESS
        }
        Err(e) => e,
    };
    finish_io(&entry.object, event.as_ref(), None, status);
    status
}

/// NtReadFile/NtWriteFile on a serial port (nt::serial): done in the
/// call, under the port's timeouts. A read or write the timeouts end
/// early completes with STATUS_TIMEOUT (a success: ReadFile returns TRUE)
/// and the bytes moved; the event, the file and the completion routine
/// report it.
fn serial_io(
    call: &Call<'_>,
    entry: &HandleEntry,
    port: &super::serial::File,
    iosb: u64,
    buffer: u64,
    length: u32,
    write: bool,
) -> NtStatus {
    let needed = if write { file::FILE_WRITE_DATA } else { file::FILE_READ_DATA };
    if entry.access & needed == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    if !port.synchronous {
        let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
        let op = if write {
            // Its bytes are copied now: the request may outlive the call.
            let mut data = Vec::new();
            if data.try_reserve_exact(length as usize).is_err() {
                return NtStatus::INSUFFICIENT_RESOURCES;
            }
            data.resize(length as usize, 0);
            if call.process.read(buffer, &mut data).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            super::serial::Start::Write(data)
        } else {
            super::serial::Start::Read(length as usize)
        };
        let request = tri!(serial_request(call, port, event, iosb, buffer, length));
        let status = super::serial::start(port, op, request);
        if status.0 >= 0xc000_0000 {
            wait::set_signal(&entry.object, 1);
        }
        return status;
    }
    let apc = tri!(io_apc(call, iosb));
    let event = tri!(start_io(call, &entry.object, arg!(call, 1)));
    let (status, done) = if write {
        super::serial::write(port, length as usize, &mut |at, chunk| {
            call.process.read(buffer + at as u64, chunk).map_err(|_| NtStatus::ACCESS_VIOLATION)
        })
    } else {
        let mut at = 0u64;
        super::serial::read(port, length as usize, &mut |chunk| {
            call.process.write(buffer + at, chunk).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
            at += chunk.len() as u64;
            Ok(())
        })
    };
    if status.0 < 0x8000_0000 || done > 0 {
        tri!(call.write_iosb(iosb, status, done as u64));
    }
    finish_io(&entry.object, event.as_ref(), apc, status);
    status
}

/// The request of an overlapped I/O on serial port `port` (arguments as
/// NtReadFile's: ApcRoutine 2, ApcContext 3; NtDeviceIoControlFile's
/// are in the same places), which may pend (nt::serial::start).
fn serial_request(
    call: &Call<'_>,
    port: &super::serial::File,
    event: Option<ObjectRef>,
    iosb: u64,
    buffer: u64,
    length: u32,
) -> Result<super::notify::Request, NtStatus> {
    let routine = call.arg(2)?;
    let apc = if routine == 0 {
        None
    } else {
        let apc = thread::UserApc::new(routine, [call.arg(3)?, iosb, 0], false);
        thread::current().map(|t| (t, apc))
    };
    let modes = port.modes.load(core::sync::atomic::Ordering::Acquire);
    super::notify::Request {
        process: call.process.clone(),
        iosb,
        buffer,
        length,
        event,
        port: port.completion.lock().clone(),
        apc_context: call.arg(3)?,
        apc,
        // FILE_SKIP_SET_EVENT_ON_HANDLE: the handle's own signal is left
        // alone.
        file_signal: if modes & 2 != 0 {
            KArc::try_new(Dispatcher::new(0)).map_err(|_| NtStatus::NO_MEMORY)?
        } else {
            port.dispatcher.clone()
        },
        done: None,
        reserved: None,
    }
    .reserve()
}

/// Posts a completed I/O to the file's completion port, if it has one:
/// (key, ApcContext, status, IoStatus.Information). An I/O that failed at
/// once posts nothing.
fn post_completion(call: &Call<'_>, file: &file::FileObject, iosb: u64, status: NtStatus) {
    if status.0 >= 0xc000_0000 {
        return;
    }
    let Some((port, key)) = file.completion.lock().clone() else { return };
    let information = iosb.checked_add(8).and_then(|at| call.read_u64(at).ok()).unwrap_or(0);
    let packet =
        super::object::CompletionPacket::new(key, call.arg(3).unwrap_or(0), status.0, information);
    post_packet(&port, packet);
}

/// Queues `packet` on completion port `port` and wakes who waits there.
pub(super) fn post_packet(port: &ObjectRef, packet: super::object::CompletionPacket) -> NtStatus {
    let ObjectBody::IoCompletion(c) = &port.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if c.queue.lock().push(packet).is_err() {
        return NtStatus::NO_MEMORY;
    }
    wait::set_signal(port, 1);
    NtStatus::SUCCESS
}

fn is_io_completion(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::IoCompletion(_))
}

fn io_completion_object(call: &Call<'_>, h: u64, access: u32) -> Result<ObjectRef, NtStatus> {
    let entry = call.handle(Handle(h))?;
    let object = entry.require(access)?.clone();
    if is_io_completion(&object) { Ok(object) } else { Err(NtStatus::OBJECT_TYPE_MISMATCH) }
}

/// NtCreateIoCompletion(*Handle, DesiredAccess, ObjectAttributes, Count)
fn nt_create_io_completion(call: &mut Call<'_>) -> NtStatus {
    use super::object::{CompletionQueue, IoCompletion};
    let (out, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    // TODO: the concurrency limit (Count) once there is more than one CPU.
    let port = IoCompletion {
        dispatcher: Dispatcher::new(0),
        // Its packets are charged to its creator (nt::quota).
        queue: IrqMutex::new(CompletionQueue::charged_to(call.process.quota.clone())),
    };
    let Ok(object) = KObject::new(ObjectBody::IoCompletion(port)) else {
        return NtStatus::NO_MEMORY;
    };
    create_object(call, out, access, attrs_ptr, object, is_io_completion)
}

/// NtSetIoCompletion(Handle, KeyContext, ApcContext, IoStatus, Information)
fn nt_set_io_completion(call: &mut Call<'_>) -> NtStatus {
    let port =
        tri!(io_completion_object(call, arg!(call, 0), super::object::IO_COMPLETION_MODIFY_STATE));
    let packet = super::object::CompletionPacket::new(
        arg!(call, 1),
        arg!(call, 2),
        arg!(call, 3) as u32,
        arg!(call, 4),
    );
    let ObjectBody::IoCompletion(c) = &port.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    // Within the port creator's quota: a program that posts without
    // taking fails here (STATUS_QUOTA_EXCEEDED), not the kernel's heap.
    tri!(c.queue.lock().post(packet));
    wait::set_signal(&port, 1);
    NtStatus::SUCCESS
}

/// NtRemoveIoCompletion(Handle, *KeyContext, *ApcContext, *IoStatusBlock,
///                      *Timeout): the oldest packet, waiting for one.
fn nt_remove_io_completion(call: &mut Call<'_>) -> NtStatus {
    let port =
        tri!(io_completion_object(call, arg!(call, 0), super::object::IO_COMPLETION_MODIFY_STATE));
    let ObjectBody::IoCompletion(c) = &port.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let (key_ptr, context_ptr, iosb) = (arg!(call, 1), arg!(call, 2), arg!(call, 3));
    let timeout = tri!(call.timeout(arg!(call, 4)));
    let objects = [port.clone()];
    loop {
        // The outputs are written (probed) before a packet is taken: a bad
        // pointer fails the call and leaves the packet queued, as on
        // Windows (taken first, the packet was lost).
        tri!(call.write_u64(key_ptr, 0));
        tri!(call.write_u64(context_ptr, 0));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        // The packet leaves the queue on this line (`take` moves it out
        // of the queue): the writes below copy the program's memory,
        // which waits for a page that is not there, and no lock may be
        // held across a wait.
        let taken = c.queue.lock().take();
        if let Some(p) = taken {
            tri!(call.write_u64(key_ptr, p.key));
            tri!(call.write_u64(context_ptr, p.context));
            tri!(call.write_iosb(iosb, NtStatus(p.status), p.information));
            return NtStatus::SUCCESS;
        }
        // The port's last handle closed: the wait is abandoned (no packet
        // was taken; GetQueuedCompletionStatus: ERROR_ABANDONED_WAIT_0).
        if port.handle_count() == 0 {
            return NtStatus::ABANDONED_WAIT_0;
        }
        match wait::wait_for_alertable(&objects, false, timeout, false, wait::WaitReason::WrQueue) {
            NtStatus::TIMEOUT => return NtStatus::TIMEOUT,
            NtStatus::SUCCESS => {}
            other => return other,
        }
    }
}

/// NtQueryIoCompletion(Handle, Class, Buffer, Length, *ReturnLength):
/// IO_COMPLETION_BASIC_INFORMATION { Depth }.
fn nt_query_io_completion(call: &mut Call<'_>) -> NtStatus {
    let port =
        tri!(io_completion_object(call, arg!(call, 0), super::object::IO_COMPLETION_QUERY_STATE));
    let ObjectBody::IoCompletion(c) = &port.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if arg!(call, 1) as u32 != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    let depth = c.queue.lock().len() as u32;
    call.return_info(
        &depth.to_le_bytes(),
        arg!(call, 2),
        arg!(call, 3) as u32 as u64,
        arg!(call, 4),
    )
}

/// The I/O completion APC of a read or write (ApcRoutine, ApcContext):
/// queued to the calling thread when the I/O completes successfully, as
/// ApcRoutine(ApcContext, IoStatusBlock, 0), on a synchronous handle too.
fn io_apc(call: &Call<'_>, iosb: u64) -> Result<Option<thread::UserApc>, NtStatus> {
    let routine = call.arg(2)?;
    if routine == 0 {
        return Ok(None);
    }
    // A synchronous handle takes one too: the I/O completes inline and
    // the routine still runs at the thread's next alertable wait (Windows
    // 11, ioapc_test).
    Ok(Some(thread::UserApc::new(routine, [call.arg(3)?, iosb, 0], false)))
}

/// The start of an I/O on `file`: the event (if any; it must be an event
/// the caller may modify) and the file object are reset; they are signaled
/// again by `finish_io` when the I/O completes (which also queues the
/// completion APC; `post_completion` the port's packet).
fn start_io(call: &Call<'_>, file: &ObjectRef, event: u64) -> Result<Option<ObjectRef>, NtStatus> {
    let event = match event {
        0 => None,
        h => Some(event_object(call, Handle(h), EVENT_MODIFY_STATE)?),
    };
    if let Some(e) = &event {
        wait::set_signal(e, 0);
    }
    wait::set_signal(file, 0);
    Ok(event)
}

fn finish_io(
    file: &ObjectRef,
    event: Option<&ObjectRef>,
    apc: Option<thread::UserApc>,
    status: NtStatus,
) {
    wait::set_signal(file, 1);
    if let Some(e) = event {
        wait::set_signal(e, 1);
    }
    // A failed I/O queues no completion routine (ReadFileEx documents it).
    if let (Some(apc), Some(me)) = (apc, thread::current())
        && status.0 < 0x8000_0000
    {
        let _ = thread::queue_user_apc(&me, apc);
    }
}

fn file_read(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &file::FileObject,
    iosb: u64,
    buffer: u64,
    length: u32,
    offset_ptr: u64,
) -> NtStatus {
    if file.directory {
        return NtStatus::INVALID_DEVICE_REQUEST;
    }
    if entry.access & file::FILE_READ_DATA == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let size = file::with_fs(|fs| fs.node(file.node).map_or(0, |n| n.size()));
    let offset = tri!(io_offset(call, file, offset_ptr, size));
    tri!(unbuffered_check(file, offset, length));
    tri!(super::locks::check_io(file.node, file.lock_owner(), offset, u64::from(length), false));
    if offset >= size && length > 0 {
        tri!(call.write_iosb(iosb, NtStatus::END_OF_FILE, 0));
        return NtStatus::END_OF_FILE;
    }
    let done = tri!(read_range(call, file, buffer, length, offset));
    if file.synchronous {
        *file.position.lock() = offset + done;
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, done));
    NtStatus::SUCCESS
}

const FILE_BASIC_INFORMATION: u64 = 4;
const FILE_STANDARD_INFORMATION: u64 = 5;
const FILE_INTERNAL_INFORMATION: u64 = 6;
/// FILE_ID_INFORMATION (GetFileInformationByHandleEx's FileIdInfo).
const FILE_ID_INFORMATION: u64 = 59;
const FILE_NAME_INFORMATION: u64 = 9;
const FILE_ATTRIBUTE_TAG_INFORMATION: u64 = 35;
const FILE_RENAME_INFORMATION: u64 = 10;
/// FileRenameInformationEx: FILE_RENAME_INFORMATION with Flags for the
/// BOOLEAN.
const FILE_RENAME_INFORMATION_EX: u64 = 65;
const FILE_LINK_INFORMATION: u64 = 11;
/// FileLinkInformationEx: FILE_LINK_INFORMATION with Flags.
const FILE_LINK_INFORMATION_EX: u64 = 72;
const FILE_DISPOSITION_INFORMATION: u64 = 13;
/// FileDispositionInformationEx: FILE_DISPOSITION_INFORMATION_EX { Flags }.
const FILE_DISPOSITION_INFORMATION_EX: u64 = 64;
const FILE_POSITION_INFORMATION: u64 = 14;
/// FileStatLxInformation (70): FILE_STAT_LX_INFORMATION, a file's Linux
/// metadata as WSL's file systems give it (nt::file::stat_lx_information).
const FILE_STAT_LX_INFORMATION: u64 = 70;
const FILE_MODE_INFORMATION: u64 = 16;
const FILE_COMPLETION_INFORMATION: u64 = 30;
/// FileIoCompletionNotificationInformation (SetFileCompletionNotificationModes).
const FILE_IO_COMPLETION_NOTIFICATION_INFORMATION: u64 = 41;
const FILE_END_OF_FILE_INFORMATION: u64 = 20;
/// FileShortNameInformation (kernel32's SetFileShortNameW).
const FILE_SHORT_NAME_INFORMATION: u64 = 40;

/// FILE_NAME_INFORMATION { FileNameLength, FileName[] } for `name`: what
/// fits, with STATUS_BUFFER_OVERFLOW.
fn return_file_name(
    call: &Call<'_>,
    name: &[u16],
    buffer: u64,
    length: usize,
    iosb: u64,
) -> NtStatus {
    if length < 4 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let bytes = name.len() * 2;
    tri!(call.write_u32(buffer, bytes as u32));
    let fit = bytes.min(length - 4) / 2;
    for (i, c) in name[..fit].iter().enumerate() {
        if call.process.write(buffer + 4 + 2 * i as u64, &c.to_le_bytes()).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    let status = if fit * 2 < bytes { NtStatus::BUFFER_OVERFLOW } else { NtStatus::SUCCESS };
    tri!(call.write_iosb(iosb, status, 4 + 2 * fit as u64));
    status
}

/// NtQueryInformationFile(FileHandle, *IoStatusBlock, Buffer, Length, Class)
fn nt_query_information_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, buffer, length, class) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as usize, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    if let ObjectBody::Disk(disk) = &entry.object.body {
        // The file pointer, and the disk's size as its length.
        let mut out = [0u8; 24];
        let size = match class {
            FILE_POSITION_INFORMATION => {
                out[..8].copy_from_slice(&disk.position.lock().to_le_bytes());
                8
            }
            FILE_STANDARD_INFORMATION => {
                let bytes = super::disk::size(disk.range.disk).to_le_bytes();
                out[..8].copy_from_slice(&bytes);
                out[8..16].copy_from_slice(&bytes);
                out[16..20].copy_from_slice(&1u32.to_le_bytes()); // NumberOfLinks
                24
            }
            _ => return NtStatus::INVALID_INFO_CLASS,
        };
        if length < size {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if call.process.write(buffer, &out[..size]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, size as u64));
        return NtStatus::SUCCESS;
    }
    if let ObjectBody::Pipe(end) = &entry.object.body
        && (class == FILE_PIPE_INFORMATION || class == FILE_PIPE_LOCAL_INFORMATION)
    {
        // FILE_PIPE_INFORMATION (2 ULONGs) or FILE_PIPE_LOCAL_INFORMATION
        // (10): GetNamedPipeHandleState, GetNamedPipeInfo.
        let mut words = [0u32; 10];
        let n = if class == FILE_PIPE_INFORMATION {
            words[..2].copy_from_slice(&end.pipe_information());
            2
        } else {
            words = end.local_information();
            10
        };
        let mut out = [0u8; 40];
        for (i, w) in words[..n].iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        if length < 4 * n {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if call.process.write(buffer, &out[..4 * n]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, (4 * n) as u64));
        return NtStatus::SUCCESS;
    }
    if let ObjectBody::Pipe(end) = &entry.object.body
        && class == FILE_NAME_INFORMATION
    {
        // A named pipe's name on the pipe file system, `\<name>` (what
        // follows `\\.\pipe`: Crashpad's handler finds its pipe so).
        let mut name = Vec::new();
        tri!(name.try_reserve_exact(end.name().len() + 1).map_err(|_| NtStatus::NO_MEMORY));
        if end.name().first() != Some(&u16::from(b'\\')) {
            tri!(name.try_push(u16::from(b'\\')).map_err(|_| NtStatus::NO_MEMORY));
        }
        tri!(name.try_extend_from_slice(end.name()).map_err(|_| NtStatus::NO_MEMORY));
        return return_file_name(call, &name, buffer, length, iosb);
    }
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if class == FILE_NAME_INFORMATION {
        let mut name = tri!(file::handle_path(file));
        super::sysview::shown(call.process.guest, &mut name);
        return return_file_name(call, &name, buffer, length, iosb);
    }
    if class == FILE_PROCESS_IDS_USING_FILE_INFORMATION {
        return return_processes_using(call, file.node, arg!(call, 0), buffer, length, iosb);
    }
    if class == FILE_STAT_LX_INFORMATION {
        if entry.access & file::FILE_READ_ATTRIBUTES == 0 {
            return NtStatus::ACCESS_DENIED;
        }
        let ids = crate::lx::identity::of_process(&call.process);
        let out = tri!(file::stat_lx_information(file.node, entry.access, (ids.uid, ids.gid)));
        if length < out.len() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if call.process.write(buffer, &out).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, out.len() as u64));
        return NtStatus::SUCCESS;
    }
    let mut out = [0u8; 40];
    let size = match class {
        FILE_BASIC_INFORMATION => {
            if entry.access & file::FILE_READ_ATTRIBUTES == 0 {
                return NtStatus::ACCESS_DENIED;
            }
            out = tri!(file::basic_information(file.node));
            40
        }
        FILE_STANDARD_INFORMATION => {
            out[..24].copy_from_slice(&tri!(file::standard_information(file.node)));
            24
        }
        FILE_MODE_INFORMATION => {
            out[..4].copy_from_slice(&file.mode.to_le_bytes());
            4
        }
        FILE_INTERNAL_INFORMATION => {
            // IndexNumber: the file's node, unique on the volume.
            out[..8].copy_from_slice(&file::index_number(file.node).to_le_bytes());
            8
        }
        FILE_ID_INFORMATION => {
            // VolumeSerialNumber (the volume's serial, as
            // FileFsVolumeInformation gives it), FileId: the 64-bit index
            // number in a 128-bit id (as an NTFS file's).
            out[..8].copy_from_slice(&u64::from(file::VOLUME_SERIAL).to_le_bytes());
            out[8..16].copy_from_slice(&file::index_number(file.node).to_le_bytes());
            out[16..24].fill(0);
            24
        }
        FILE_ATTRIBUTE_TAG_INFORMATION => {
            // FileAttributes, ReparseTag.
            let basic = tri!(file::basic_information(file.node));
            out[..4].copy_from_slice(&basic[32..36]);
            let tag = file::with_fs(|fs| fs.node(file.node).map_or(0, |n| n.reparse_tag()));
            out[4..8].copy_from_slice(&tag.to_le_bytes());
            8
        }
        FILE_POSITION_INFORMATION => {
            out[..8].copy_from_slice(&file.position.lock().to_le_bytes());
            8
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    };
    if length < size {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    if call.process.write(buffer, &out[..size]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, size as u64));
    NtStatus::SUCCESS
}

/// FileProcessIdsUsingFileInformation (47): FILE_PROCESS_IDS_USING_FILE_
/// INFORMATION { ULONG NumberOfProcessIdsInList; ULONG_PTR
/// ProcessIdList[]; } (ntifs.h), what the Restart Manager asks of each
/// file registered with it (rstrtmgr's RmGetList).
const FILE_PROCESS_IDS_USING_FILE_INFORMATION: u64 = 47;

/// FileProcessIdsUsingFileInformation for file `node` asked through
/// `handle`: the processes `file::processes_using` finds, in the caller's
/// layout (a WOW64 caller's ULONG_PTR is 4 bytes: the 32-bit ntdll passes
/// the buffer through). STATUS_INFO_LENGTH_MISMATCH when the buffer holds
/// less than the header and every id.
fn return_processes_using(
    call: &mut Call<'_>,
    node: crate::fs::ramfs::NodeId,
    handle: u64,
    buffer: u64,
    length: usize,
    iosb: u64,
) -> NtStatus {
    let ids = tri!(file::processes_using(node, (call.process.id, handle)));
    let width = if call.process.wow64.is_some() { 4 } else { 8 };
    let size = width + width * ids.len().max(1);
    if length < size {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut out = Vec::new();
    tri!(out.try_reserve_exact(size).map_err(|_| NtStatus::NO_MEMORY));
    out.resize(size, 0u8);
    out[..4].copy_from_slice(&(ids.len() as u32).to_le_bytes());
    for (i, id) in ids.iter().enumerate() {
        let at = width * (i + 1);
        out[at..at + width].copy_from_slice(&id.to_le_bytes()[..width]);
    }
    let used = width + width * ids.len();
    if call.process.write(buffer, &out[..used]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, used as u64));
    NtStatus::SUCCESS
}

/// NtSetInformationFile(FileHandle, *IoStatusBlock, Buffer, Length, Class)
/// NtSetInformationFile on a socket: the completion port
/// (CreateIoCompletionPort) and the notification modes
/// (SetFileCompletionNotificationModes).
fn set_socket_information(
    call: &Call<'_>,
    state: &super::afd::EndpointState,
    iosb: u64,
    buffer: u64,
    length: usize,
    class: u64,
) -> NtStatus {
    match class {
        FILE_COMPLETION_INFORMATION => {
            // FILE_COMPLETION_INFORMATION { HANDLE Port; PVOID Key; }
            if length < 16 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let (port, key) = (tri!(call.read_u64(buffer)), tri!(call.read_u64(buffer + 8)));
            let port =
                tri!(io_completion_object(call, port, super::object::IO_COMPLETION_MODIFY_STATE));
            *state.completion.lock() = Some((port, key));
        }
        FILE_IO_COMPLETION_NOTIFICATION_INFORMATION => {
            // FILE_IO_COMPLETION_NOTIFICATION_INFORMATION { ULONG Flags; }:
            // modes can be added, not removed.
            if length < 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let mut b = [0u8; 4];
            if call.process.read(buffer, &mut b).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let flags = u32::from_le_bytes(b);
            if flags & !3 != 0 {
                super::ledger::record("NtSetInformationFile", "completion mode", u64::from(flags));
                return NtStatus::INVALID_PARAMETER;
            }
            state.modes.fetch_or(flags, core::sync::atomic::Ordering::AcqRel);
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
    NtStatus::SUCCESS
}

/// NtSetInformationFile on a serial port: the completion port
/// (CreateIoCompletionPort) and the notification modes
/// (SetFileCompletionNotificationModes).
fn set_serial_information(
    call: &Call<'_>,
    port: &super::serial::File,
    iosb: u64,
    buffer: u64,
    length: usize,
    class: u64,
) -> NtStatus {
    match class {
        FILE_COMPLETION_INFORMATION => {
            if length < 16 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let (p, key) = (tri!(call.read_u64(buffer)), tri!(call.read_u64(buffer + 8)));
            let p = tri!(io_completion_object(call, p, super::object::IO_COMPLETION_MODIFY_STATE));
            *port.completion.lock() = Some((p, key));
        }
        FILE_IO_COMPLETION_NOTIFICATION_INFORMATION => {
            // ULONG Flags: modes can be added, not removed.
            if length < 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let mut b = [0u8; 4];
            if call.process.read(buffer, &mut b).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let flags = u32::from_le_bytes(b);
            if flags & !3 != 0 {
                super::ledger::record("NtSetInformationFile", "completion mode", u64::from(flags));
                return NtStatus::INVALID_PARAMETER;
            }
            port.modes.fetch_or(flags, core::sync::atomic::Ordering::AcqRel);
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
    NtStatus::SUCCESS
}

/// FilePipeInformation (23): FILE_PIPE_INFORMATION { ReadMode,
/// CompletionMode } (SetNamedPipeHandleState).
const FILE_PIPE_INFORMATION: u64 = 23;
/// FilePipeLocalInformation (24): FILE_PIPE_LOCAL_INFORMATION, ten ULONGs.
const FILE_PIPE_LOCAL_INFORMATION: u64 = 24;

/// NtSetInformationFile on a pipe end: the completion port, the
/// notification modes and the read mode (the completion mode is accepted:
/// no non-blocking pipes yet).
fn set_pipe_information(
    call: &Call<'_>,
    end: &super::pipe::PipeEnd,
    iosb: u64,
    buffer: u64,
    length: usize,
    class: u64,
) -> NtStatus {
    match class {
        FILE_COMPLETION_INFORMATION => {
            if length < 16 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let (port, key) = (tri!(call.read_u64(buffer)), tri!(call.read_u64(buffer + 8)));
            let port =
                tri!(io_completion_object(call, port, super::object::IO_COMPLETION_MODIFY_STATE));
            *end.completion.lock() = Some((port, key));
        }
        FILE_IO_COMPLETION_NOTIFICATION_INFORMATION => {
            // ULONG Flags: modes can be added, not removed.
            if length < 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let mut b = [0u8; 4];
            if call.process.read(buffer, &mut b).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let flags = u32::from_le_bytes(b);
            if flags & !3 != 0 {
                super::ledger::record("NtSetInformationFile", "completion mode", u64::from(flags));
                return NtStatus::INVALID_PARAMETER;
            }
            end.modes.fetch_or(flags, core::sync::atomic::Ordering::AcqRel);
        }
        FILE_PIPE_INFORMATION => {
            if length < 8 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            let mut b = [0u8; 8];
            if call.process.read(buffer, &mut b).is_err() {
                return NtStatus::ACCESS_VIOLATION;
            }
            let read_mode = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let completion = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            if read_mode > 1 || completion > 1 {
                return NtStatus::INVALID_PARAMETER;
            }
            if completion == 1 {
                super::ledger::record("NtSetInformationFile", "pipe nowait", 1);
            }
            tri!(end.set_read_mode(read_mode == 1));
        }
        _ => return NtStatus::INVALID_INFO_CLASS,
    }
    tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
    NtStatus::SUCCESS
}

fn nt_set_information_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, buffer, length, class) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as usize, arg!(call, 4));
    // The class is a ULONG: only the low 32 bits are defined.
    let class = class as u32 as u64;
    if let ObjectBody::Socket(endpoint) = &entry.object.body {
        return set_socket_information(call, &endpoint.state, iosb, buffer, length, class);
    }
    if let ObjectBody::Pipe(end) = &entry.object.body {
        return set_pipe_information(call, end, iosb, buffer, length, class);
    }
    if let ObjectBody::SerialFile(port) = &entry.object.body {
        return set_serial_information(call, port, iosb, buffer, length, class);
    }
    if let ObjectBody::Disk(disk) = &entry.object.body {
        if class != FILE_POSITION_INFORMATION {
            return NtStatus::INVALID_INFO_CLASS;
        }
        if length < 8 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        *disk.position.lock() = tri!(call.read_u64(buffer));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        return NtStatus::SUCCESS;
    }
    let ObjectBody::File(file) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if class == FILE_COMPLETION_INFORMATION {
        // FILE_COMPLETION_INFORMATION { HANDLE Port; PVOID Key; }
        if length < 16 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        let (port, key) = (tri!(call.read_u64(buffer)), tri!(call.read_u64(buffer + 8)));
        let port =
            tri!(io_completion_object(call, port, super::object::IO_COMPLETION_MODIFY_STATE));
        *file.completion.lock() = Some((port, key));
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        return NtStatus::SUCCESS;
    }
    if class == FILE_BASIC_INFORMATION {
        // FILE_BASIC_INFORMATION { CreationTime, LastAccessTime,
        // LastWriteTime, ChangeTime, FileAttributes }: 0 (and -1, "stop
        // updating") keep a value. The change time is the write time here.
        if length < 40 {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if entry.access & file::FILE_WRITE_ATTRIBUTES == 0 {
            return NtStatus::ACCESS_DENIED;
        }
        let mut b = [0u8; 40];
        if call.process.read(buffer, &mut b).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        let time = |at: usize| {
            let t = i64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
            (t > 0).then_some(t as u64)
        };
        let attributes = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
        let attributes = (attributes != 0).then_some(attributes);
        let times =
            crate::fs::ramfs::Times { created: time(0), accessed: time(8), written: time(16) };
        return match file::with_fs(|fs| fs.set_basic(file.node, times, attributes)) {
            Ok(()) => {
                tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
                NtStatus::SUCCESS
            }
            Err(e) => file::fs_status(e),
        };
    }
    if matches!(
        class,
        FILE_RENAME_INFORMATION
            | FILE_RENAME_INFORMATION_EX
            | FILE_LINK_INFORMATION
            | FILE_LINK_INFORMATION_EX
    ) {
        let status = name_file(call, &entry, file, buffer, length, class);
        if status == NtStatus::SUCCESS {
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        }
        return status;
    }
    if class == FILE_SHORT_NAME_INFORMATION {
        let status = short_name_file(call, &entry, file, buffer, length);
        if status == NtStatus::SUCCESS {
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        }
        return status;
    }
    if class == FILE_DISPOSITION_INFORMATION_EX {
        let status = dispose_file(call, &entry, file, buffer, length);
        if status == NtStatus::SUCCESS {
            tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
        }
        return status;
    }
    let need = match class {
        FILE_POSITION_INFORMATION | FILE_END_OF_FILE_INFORMATION => 8,
        FILE_DISPOSITION_INFORMATION => 1,
        _ => return NtStatus::INVALID_INFO_CLASS,
    };
    if length < need {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut data = [0u8; 8];
    if call.process.read(buffer, &mut data[..need]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let value = u64::from_le_bytes(data);
    let status = match class {
        FILE_POSITION_INFORMATION => {
            *file.position.lock() = value;
            NtStatus::SUCCESS
        }
        FILE_END_OF_FILE_INFORMATION => {
            if entry.access & file::FILE_WRITE_DATA == 0 {
                return NtStatus::ACCESS_DENIED;
            }
            let now = platform::system_time();
            match file::set_size(file.node, value, now) {
                Ok(()) => NtStatus::SUCCESS,
                Err(e) => file::fs_status(e),
            }
        }
        _ => {
            // FILE_DISPOSITION_INFORMATION { BOOLEAN DeleteFile; }
            if entry.access & file::DELETE == 0 {
                return NtStatus::ACCESS_DENIED;
            }
            set_disposition(file, data[0] != 0, false)
        }
    };
    if status == NtStatus::SUCCESS {
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 0));
    }
    status
}

/// NT's delete of `file`'s name (`delete`) or its reset: a read-only
/// file is STATUS_CANNOT_DELETE unless `ignore_readonly`.
fn set_disposition(file: &file::FileObject, delete: bool, ignore_readonly: bool) -> NtStatus {
    let readonly = file::with_fs(|fs| {
        fs.node(file.node).is_some_and(|n| n.attributes & crate::fs::ramfs::ATTRIBUTE_READONLY != 0)
    });
    if delete && readonly && !ignore_readonly {
        return NtStatus::CANNOT_DELETE;
    }
    match file::set_delete_pending(file, delete) {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => file::fs_status(e),
    }
}

/// FileDispositionInformationEx: FILE_DISPOSITION_INFORMATION_EX { ULONG
/// Flags; }: FILE_DISPOSITION_DELETE (0 resets), POSIX_SEMANTICS (the
/// name goes when this handle closes: `FileObject::set_posix_delete`),
/// ON_CLOSE (sets or clears FILE_DELETE_ON_CLOSE instead),
/// IGNORE_READONLY_ATTRIBUTE; FORCE_IMAGE_SECTION_CHECK changes nothing
/// here (a mapped image's file is not deleted under it either way).
fn dispose_file(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &file::FileObject,
    buffer: u64,
    length: usize,
) -> NtStatus {
    const DELETE: u32 = 0x1;
    const POSIX_SEMANTICS: u32 = 0x2;
    const FORCE_IMAGE_SECTION_CHECK: u32 = 0x4;
    const ON_CLOSE: u32 = 0x8;
    const IGNORE_READONLY_ATTRIBUTE: u32 = 0x10;
    const KNOWN: u32 =
        DELETE | POSIX_SEMANTICS | FORCE_IMAGE_SECTION_CHECK | ON_CLOSE | IGNORE_READONLY_ATTRIBUTE;
    if length < 4 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    if entry.access & file::DELETE == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    let mut raw = [0u8; 4];
    if call.process.read(buffer, &mut raw).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let flags = u32::from_le_bytes(raw);
    if flags & !KNOWN != 0 {
        super::ledger::record(
            "NtSetInformationFile",
            "FileDispositionInformationEx flags",
            flags.into(),
        );
        return NtStatus::INVALID_PARAMETER;
    }
    let delete = flags & DELETE != 0;
    if flags & ON_CLOSE != 0 {
        if delete
            && file::with_fs(|fs| fs.node(file.node).is_some_and(|n| n.is_dir()))
            && !file::with_fs(|fs| fs.is_empty_dir(file.node)).unwrap_or(false)
        {
            return NtStatus::DIRECTORY_NOT_EMPTY;
        }
        file.set_delete_on_close(delete);
        return NtStatus::SUCCESS;
    }
    let status = set_disposition(file, delete, flags & IGNORE_READONLY_ATTRIBUTE != 0);
    if status == NtStatus::SUCCESS {
        file.set_posix_delete(delete && flags & POSIX_SEMANTICS != 0);
    }
    status
}

/// FileShortNameInformation: FILE_NAME_INFORMATION { ULONG
/// FileNameLength; WCHAR FileName[]; } -- the 8.3 name the file is to
/// have in its directory beside its long one (`ramfs::Node::short`), or
/// no name at all (a length of 0) to take the one it has away. The handle
/// must have DELETE access, as a rename does, and nothing more: Windows
/// sets a short name without SeRestorePrivilege (measured unelevated,
/// `office_k32_test`'s SetFileShortNameW). A name that is not 8.3 is
/// STATUS_INVALID_PARAMETER, and one another entry of the directory
/// holds STATUS_OBJECT_NAME_COLLISION (both measured).
fn short_name_file(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &file::FileObject,
    buffer: u64,
    length: usize,
) -> NtStatus {
    const HEADER: usize = 4;
    if entry.access & file::DELETE == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    if length < HEADER {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut header = [0u8; HEADER];
    if call.process.read(buffer, &mut header).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let name_len = u32::from_le_bytes(header) as usize;
    if !name_len.is_multiple_of(2) || HEADER + name_len > length {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(name_len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(name_len, 0u8);
    if call.process.read(buffer + HEADER as u64, &mut bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut short = Vec::new();
    if short.try_reserve_exact(name_len / 2).is_err() {
        return NtStatus::NO_MEMORY;
    }
    for pair in bytes.chunks_exact(2) {
        let _ = short.try_push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    if !short.is_empty() && !file::is_short_name(&short) {
        super::ledger::record("NtSetInformationFile", "short name not 8.3", short.len() as u64);
        return NtStatus::INVALID_PARAMETER;
    }
    match file::with_fs(|fs| fs.set_short_name(file.node, &short)) {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => file::fs_status(e),
    }
}

/// FileRenameInformation(Ex) and FileLinkInformation(Ex): FILE_RENAME_INFORMATION
/// and FILE_LINK_INFORMATION share a layout, { BOOLEAN ReplaceIfExists
/// (the Ex classes: ULONG Flags); HANDLE RootDirectory; ULONG
/// FileNameLength; WCHAR FileName[]; } (24 bytes with padding). A bare
/// name without a RootDirectory is in the file's own directory. A rename
/// moves the name the handle was opened by; a link adds a name to the
/// file (none to a directory: STATUS_FILE_IS_A_DIRECTORY) and needs no
/// access to it.
fn name_file(
    call: &Call<'_>,
    entry: &HandleEntry,
    file: &file::FileObject,
    buffer: u64,
    length: usize,
    class: u64,
) -> NtStatus {
    const HEADER: usize = 20;
    /// FILE_RENAME_/FILE_LINK_REPLACE_IF_EXISTS.
    const REPLACE_IF_EXISTS: u32 = 0x1;
    /// FILE_RENAME_/FILE_LINK_POSIX_SEMANTICS: an open target may be
    /// replaced.
    const POSIX_SEMANTICS: u32 = 0x2;
    /// FILE_RENAME_/FILE_LINK_IGNORE_READONLY_ATTRIBUTE.
    const IGNORE_READONLY_ATTRIBUTE: u32 = 0x40;
    /// The storage-reserve and pin-state bits: about features gala has
    /// not (no storage reserves, no cloud files), nothing to do.
    const NO_EFFECT: u32 = 0x4 | 0x8 | 0x10 | 0x20 | 0x80 | 0x100;
    let link = matches!(class, FILE_LINK_INFORMATION | FILE_LINK_INFORMATION_EX);
    let ex = matches!(class, FILE_RENAME_INFORMATION_EX | FILE_LINK_INFORMATION_EX);
    if link && file.directory {
        return NtStatus::FILE_IS_A_DIRECTORY;
    }
    if !link && entry.access & file::DELETE == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    if length < 24 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut header = [0u8; HEADER];
    if call.process.read(buffer, &mut header).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let flags = if ex {
        u32::from_le_bytes(header[0..4].try_into().unwrap_or([0; 4]))
    } else {
        u32::from(header[0] != 0)
    };
    let known = REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE | NO_EFFECT;
    if flags & !known != 0 {
        super::ledger::record("NtSetInformationFile", "rename/link flags", flags.into());
        return NtStatus::INVALID_PARAMETER;
    }
    if flags & POSIX_SEMANTICS != 0 {
        // Replacing a target others hold open is not there yet: such a
        // target is refused as without the flag.
        super::ledger::record("NtSetInformationFile", "rename/link POSIX_SEMANTICS", class);
    }
    let replace = flags & REPLACE_IF_EXISTS != 0;
    let ignore_readonly = flags & IGNORE_READONLY_ATTRIBUTE != 0;
    let root = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
    let name_len = u32::from_le_bytes(header[16..20].try_into().unwrap_or([0; 4])) as usize;
    if name_len == 0 || !name_len.is_multiple_of(2) || HEADER + name_len > length {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(name_len).is_err() {
        return NtStatus::NO_MEMORY;
    }
    bytes.resize(name_len, 0u8);
    if call.process.read(buffer + HEADER as u64, &mut bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut name = Vec::new();
    if name.try_reserve_exact(name_len / 2).is_err() {
        return NtStatus::NO_MEMORY;
    }
    for pair in bytes.chunks_exact(2) {
        let _ = name.try_push(u16::from_le_bytes([pair[0], pair[1]]));
    }
    let node = file.node;
    // The target's directory and last name.
    let (parent, last) = if root == 0 && !name.contains(&u16::from(b'\\')) {
        let parent = match file::with_fs(|fs| fs.node(node).map(|n| n.parent())) {
            Some(p) => p,
            None => return NtStatus::OBJECT_NAME_NOT_FOUND,
        };
        // The handle's own directory when opened by a hard link.
        let parent = file.via.lock().as_ref().map_or(parent, |(d, _)| *d);
        (parent, name)
    } else {
        let path = tri!(call.resolve_file_name(root, name, OBJ_CASE_INSENSITIVE));
        // A link at the end is replaced, not followed.
        let path = tri!(file::resolve_links(path, false));
        let relative = path.start != crate::fs::ramfs::ROOT;
        let parts = tri!(file::components(&path.name, relative));
        let Some(last) = parts.last() else { return NtStatus::INVALID_PARAMETER };
        let parent = match file::with_fs(|fs| fs.parent_of(path.start, &parts)) {
            Ok(p) => p,
            Err(e) => return file::fs_status(e),
        };
        let mut owned = Vec::new();
        if owned.try_extend_from_slice(last).is_err() {
            return NtStatus::NO_MEMORY;
        }
        (parent, owned)
    };
    let result = if link {
        file::with_fs(|fs| fs.link_replacing(node, parent, &last, replace, ignore_readonly))
    } else {
        if ignore_readonly {
            super::ledger::record(
                "NtSetInformationFile",
                "rename IGNORE_READONLY_ATTRIBUTE",
                class,
            );
        }
        file::rename_open(file, parent, &last, replace)
    };
    match result {
        Ok(()) => NtStatus::SUCCESS,
        Err(e) => file::fs_status(e),
    }
}

/// NtNotifyChangeDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
///     IoStatusBlock, Buffer, Length, CompletionFilter, WatchTree): see
/// nt::notify. A synchronous handle's call waits for the result.
fn nt_notify_change_directory_file(call: &mut Call<'_>) -> NtStatus {
    use super::notify;
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::File(dir) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if !dir.directory {
        return NtStatus::INVALID_PARAMETER;
    }
    if entry.access & file::FILE_READ_DATA == 0 {
        // FILE_LIST_DIRECTORY
        return NtStatus::ACCESS_DENIED;
    }
    let (event_handle, iosb, buffer) = (arg!(call, 1), arg!(call, 4), arg!(call, 5));
    let (length, filter, tree) =
        (arg!(call, 6) as u32, arg!(call, 7) as u32, arg!(call, 8) as u8 != 0);
    if filter == 0 || filter & !0x17f != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let event = tri!(start_io(call, &entry.object, event_handle));
    let apc = tri!(io_apc(call, iosb)).and_then(|apc| thread::current().map(|t| (t, apc)));
    let done = if dir.synchronous {
        let e = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
        match KObject::new(ObjectBody::Event(e)) {
            Ok(o) => Some(o),
            Err(_) => return NtStatus::NO_MEMORY,
        }
    } else {
        None
    };
    let request = notify::Request {
        process: call.process.clone(),
        iosb,
        buffer,
        length,
        event,
        port: dir.completion.lock().clone(),
        apc_context: arg!(call, 3),
        apc,
        file_signal: dir.dispatcher.clone(),
        done: done.clone(),
        reserved: None,
    };
    let request = tri!(request.reserve());
    let key = dir.lock_owner();
    let node = dir.node;
    drop(entry);
    let status = notify::request(key, node, filter, tree, request);
    match (status, done) {
        (NtStatus::PENDING, Some(done)) => {
            let objects = [done];
            wait::wait_for(&objects, false, Timeout::Infinite);
            // The result is in the caller's IO_STATUS_BLOCK.
            let mut b = [0u8; 4];
            match call.process.read(iosb, &mut b) {
                Ok(()) => NtStatus(u32::from_le_bytes(b)),
                Err(_) => NtStatus::ACCESS_VIOLATION,
            }
        }
        (status, _) => status,
    }
}

/// NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext,
///                      *IoStatusBlock, FileInformation, Length,
///                      FileInformationClass, ReturnSingleEntry, *FileName,
///                      RestartScan)
// TODO: asynchronous handles (Event/APC completion).
fn nt_query_directory_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, buffer, length, class) =
        (arg!(call, 4), arg!(call, 5), arg!(call, 6) as u32 as usize, arg!(call, 7) as u32);
    let (single, mask_ptr, restart) =
        (arg!(call, 8) as u8 != 0, arg!(call, 9), arg!(call, 10) as u8 != 0);
    let Some((fixed, _)) = file::directory_class_layout(class) else {
        return NtStatus::INVALID_INFO_CLASS;
    };
    if length < fixed {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let ObjectBody::File(dir) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if !dir.directory {
        return NtStatus::INVALID_PARAMETER;
    }
    if entry.access & file::FILE_READ_DATA == 0 {
        // FILE_LIST_DIRECTORY
        return NtStatus::ACCESS_DENIED;
    }
    let mask = if mask_ptr == 0 { None } else { Some(tri!(call.unicode_string(mask_ptr))) };
    let listing = {
        let mut scan = dir.scan.lock();
        match scan.as_mut() {
            None => {
                let mask = match mask {
                    Some(m) if !m.is_empty() => m,
                    _ => {
                        let mut star = Vec::new();
                        if star.try_push(u16::from(b'*')).is_err() {
                            return NtStatus::NO_MEMORY;
                        }
                        star
                    }
                };
                *scan = Some(file::DirScan::new(mask));
            }
            Some(state) if restart => {
                state.restart();
                if let Some(m) = mask.filter(|m| !m.is_empty()) {
                    state.mask = m;
                }
            }
            Some(_) => {}
        }
        let Some(state) = scan.as_mut() else { return NtStatus::NO_MEMORY };
        tri!(file::list_directory(dir.node, state, class, length, single))
    };
    if call.process.write(buffer, &listing.data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if listing.status.0 < 0xc000_0000 {
        tri!(call.write_iosb(iosb, listing.status, listing.data.len() as u64));
    }
    listing.status
}

/// NtQueryVolumeInformationFile(FileHandle, *IoStatusBlock, FsInformation,
///                              Length, FsInformationClass)
fn nt_query_volume_information_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let (iosb, buffer, length, class) =
        (arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32 as usize, arg!(call, 4) as u32);
    // FILE_FS_DEVICE_INFORMATION { DeviceType, Characteristics: 0 } of
    // console handles (FILE_DEVICE_CONSOLE) and pipes (FILE_DEVICE_NAMED_PIPE).
    let device = match entry.object.body {
        ObjectBody::ConsoleInput | ObjectBody::ConsoleOutput => Some(0x50u32),
        ObjectBody::Pipe(_) => Some(0x11),
        ObjectBody::Null(_) => Some(0x15), // FILE_DEVICE_NULL
        ObjectBody::Disk(_) => Some(super::disk::FILE_DEVICE_DISK),
        ObjectBody::SerialFile(_) => Some(super::serial::FILE_DEVICE_SERIAL_PORT),
        ObjectBody::Lcd(_) => Some(super::lcd::FILE_DEVICE_VIDEO),
        ObjectBody::VolumeFile(_) if class == file::FILE_FS_DEVICE_INFORMATION => {
            Some(super::disk::FILE_DEVICE_DISK)
        }
        _ => None,
    };
    if let Some(device) = device
        && class == file::FILE_FS_DEVICE_INFORMATION
    {
        let mut info = [0u8; 8];
        info[0..4].copy_from_slice(&device.to_le_bytes());
        if length < info.len() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
        if call.process.write(buffer, &info).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        tri!(call.write_iosb(iosb, NtStatus::SUCCESS, 8));
        return NtStatus::SUCCESS;
    }
    if !matches!(entry.object.body, ObjectBody::File(_) | ObjectBody::VolumeFile(_)) {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let (info, min) = tri!(file::volume_information(class));
    if length < min {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let n = info.len().min(length);
    if call.process.write(buffer, &info[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let status = if n < info.len() { NtStatus::BUFFER_OVERFLOW } else { NtStatus::SUCCESS };
    tri!(call.write_iosb(iosb, status, n as u64));
    status
}

/// NtFlushBuffersFile(FileHandle, *IoStatusBlock): a file's or the
/// volume's: what C: has pending is on the disk before it returns
/// (everything pending, a superset of the file's own data and metadata:
/// the change log is one sequence).
fn nt_flush_buffers_file(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    if entry.access & (file::FILE_WRITE_DATA | file::FILE_APPEND_DATA) == 0 {
        return NtStatus::ACCESS_DENIED;
    }
    match &entry.object.body {
        ObjectBody::File(_) | ObjectBody::VolumeFile(_) => {
            super::persist::flush(super::persist::Cause::FlushBuffers);
        }
        ObjectBody::Pipe(end) => tri!(end.flush()),
        ObjectBody::Disk(disk) => {
            tri!(platform::disk_flush(disk.range.disk).map_err(super::disk::status))
        }
        // FlushFileBuffers: until what was written has left the UART.
        ObjectBody::SerialFile(port) => {
            let status = super::serial::flush(port);
            if status != NtStatus::SUCCESS {
                return status;
            }
        }
        _ => return NtStatus::OBJECT_TYPE_MISMATCH,
    }
    tri!(call.write_iosb(arg!(call, 1), NtStatus::SUCCESS, 0));
    NtStatus::SUCCESS
}

/// The file a query by name is about, if the caller may read its
/// attributes: what an open for them would find (a link's own, as Windows).
fn file_to_describe(call: &Call<'_>, attrs: u64) -> Result<crate::fs::ramfs::NodeId, NtStatus> {
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let path = file::resolve_links(call.file_path(attrs)?, false)?;
    let relative = path.start != crate::fs::ramfs::ROOT;
    let parts = file::components(&path.name, relative)?;
    let node = file::with_fs(|fs| fs.resolve(path.start, &parts)).map_err(file::fs_status)?;
    security_calls::file_access(call, &path, FILE_READ_ATTRIBUTES, file::FILE_OPEN, 0)?;
    Ok(node)
}

/// NtQueryFullAttributesFile(ObjectAttributes, *FileInformation): the
/// FILE_NETWORK_OPEN_INFORMATION (56 bytes) of the file named: its four
/// times, allocation size, end of file and attributes.
fn nt_query_full_attributes_file(call: &mut Call<'_>) -> NtStatus {
    let (attrs, out) = (arg!(call, 0), arg!(call, 1));
    let node = tri!(file_to_describe(call, attrs));
    let (basic, standard) =
        (tri!(file::basic_information(node)), tri!(file::standard_information(node)));
    let mut info = [0u8; 56];
    info[..32].copy_from_slice(&basic[..32]);
    info[32..48].copy_from_slice(&standard[..16]);
    info[48..52].copy_from_slice(&basic[32..36]);
    match call.process.write(out, &info) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// NtQueryAttributesFile(ObjectAttributes, *FileInformation)
fn nt_query_attributes_file(call: &mut Call<'_>) -> NtStatus {
    let (attrs, out) = (arg!(call, 0), arg!(call, 1));
    let info = tri!(file::basic_information(tri!(file_to_describe(call, attrs))));
    match call.process.write(out, &info) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

#[cfg(test)]
mod tests {
    use super::{Acts, acts_on};

    #[test]
    fn a_call_that_waits_or_signals_says_where_its_handle_is() {
        assert!(matches!(acts_on("NtWaitForSingleObject", "wait"), Some(Acts::Arg(0))));
        assert!(matches!(acts_on("NtWaitForMultipleObjects", "wait"), Some(Acts::Array(1))));
        assert!(matches!(acts_on("NtSignalAndWaitForSingleObject", "wait"), Some(Acts::Arg(1))));
        // The same call, finished, names what it signalled instead.
        assert!(matches!(acts_on("NtSignalAndWaitForSingleObject", "syscall"), Some(Acts::Arg(0))));
        assert!(matches!(acts_on("NtSetEvent", "syscall"), Some(Acts::Arg(0))));
        assert!(matches!(acts_on("NtReleaseMutant", "syscall"), Some(Acts::Arg(0))));
        // A call that acts on no object is not looked up at all.
        assert!(acts_on("NtReadFile", "syscall").is_none());
        assert!(acts_on("NtSetEvent", "wait").is_some());
    }
    use super::*;

    #[test]
    fn trace_line_format() {
        let args = [Some(Some(0x24)), Some(None), Some(Some(0)), None];
        let line = TraceLine {
            pid: 4,
            tid: 8,
            number: 8,
            name: "NtWriteFile",
            args: &args,
            status: NtStatus::SUCCESS,
        };
        assert_eq!(line.to_string(), "trace: pid 4 tid 8 NtWriteFile(0x24, ?, 0x0) -> 0x00000000");
        let unknown = TraceLine {
            pid: 4,
            tid: 8,
            number: 0xfff,
            name: "",
            args: &[],
            status: NtStatus(0xc000_001c),
        };
        assert_eq!(unknown.to_string(), "trace: pid 4 tid 8 service 0xfff() -> 0xc000001c");
    }
}

#[path = "registry_calls.rs"]
pub(crate) mod registry_calls;

fn is_keyed_event(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::KeyedEvent(_))
}

/// NtCreateKeyedEvent(*KeyedEventHandle, DesiredAccess, ObjectAttributes,
///                    Flags)
fn nt_create_keyed_event(call: &mut Call<'_>) -> NtStatus {
    use super::keyed_event::KeyedEvent;
    let (out, access, attrs) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let Ok(object) = KObject::new(ObjectBody::KeyedEvent(KeyedEvent::default())) else {
        return NtStatus::NO_MEMORY;
    };
    create_object(call, out, access, attrs, object, is_keyed_event)
}

/// NtOpenKeyedEvent(*KeyedEventHandle, DesiredAccess, ObjectAttributes)
fn nt_open_keyed_event(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_keyed_event));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtWaitForKeyedEvent / NtReleaseKeyedEvent(KeyedEventHandle, Key,
/// Alertable, *Timeout): a null handle is the system's keyed event.
fn keyed_event_call(call: &mut Call<'_>, release: bool) -> NtStatus {
    use super::keyed_event::{self, KEYEDEVENT_WAIT, KEYEDEVENT_WAKE};
    let h = arg!(call, 0);
    let object = if h == 0 {
        tri!(keyed_event::system())
    } else {
        let entry = tri!(call.handle(Handle(h)));
        tri!(entry.require(if release { KEYEDEVENT_WAKE } else { KEYEDEVENT_WAIT })).clone()
    };
    let (key, alertable) = (arg!(call, 1), arg!(call, 2) as u8 != 0);
    let timeout = tri!(call.timeout(arg!(call, 3)));
    let status = keyed_event::meet(&object, key, release, call.process.id, timeout, alertable);
    drop(object);
    deliver_apc_after(call, status)
}

fn nt_wait_for_keyed_event(call: &mut Call<'_>) -> NtStatus {
    keyed_event_call(call, false)
}

fn nt_release_keyed_event(call: &mut Call<'_>) -> NtStatus {
    keyed_event_call(call, true)
}

#[path = "job_calls.rs"]
mod job_calls;

/// GalaDesktopAction(*Request, RequestLength, *Output, OutputLength,
/// *ReturnLength): one of the shell's named actions (nt::action has the
/// request's layout): start a program, list the taskbar's windows or the
/// start menu's programs, act on a window named by its HWND, choose the
/// wallpaper. The window actions are STATUS_NOT_SUPPORTED without shasha
/// on the screen. Output that does not fit is cut at a whole entry
/// (ReturnLength says how much was written).
fn gala_desktop_action(call: &mut Call<'_>) -> NtStatus {
    use super::action;
    let len = (arg!(call, 1) as u32 as usize).min(action::REQUEST_HEADER + 2 * action::MAX_TEXT);
    let request = tri!(read_vec(call, arg!(call, 0), len));
    let request = tri!(action::Request::parse(&request));
    // Start runs the program as the caller (a copy of its primary token,
    // as CreateProcess); window actions pass UIPI against the window's
    // process.
    let token = if request.action == action::ACTION_START {
        let own = call.process.token.lock().clone();
        Some(tri!(super::token::for_new_process(Some(&own))))
    } else {
        None
    };
    let caller = action::Caller {
        pid: call.process.id as u32,
        level: call.process.integrity_level(),
        elevated: call.process.elevated(),
        token,
        desk: call.process.desk.clone(),
    };
    let out = tri!(action::run(&request, &caller, |pid| process::integrity_level(u64::from(pid))));
    // A Wi-Fi password the flyout took is wiped once copied out (or not).
    let out = Wiped(out, request.action == action::ACTION_WIFI_SECRET);
    let out = &out.0;
    let (ptr, room, ret) = (arg!(call, 2), arg!(call, 3) as u32 as usize, arg!(call, 4));
    let entry = match request.action {
        action::ACTION_WINDOWS => action::WINDOW_ENTRY,
        action::ACTION_PROGRAMS => action::PROGRAM_ENTRY,
        _ => out.len().max(1),
    };
    let n = if out.len() <= room {
        out.len()
    } else if entry < out.len() && room >= action::LIST_HEADER {
        action::LIST_HEADER + (room - action::LIST_HEADER) / entry * entry
    } else {
        return NtStatus::BUFFER_TOO_SMALL;
    };
    if n > 0 && call.process.write(ptr, &out[..n]).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if ret != 0 {
        tri!(call.write_u32(ret, n as u32));
    }
    NtStatus::SUCCESS
}

/// An output that is zeroed when dropped when its flag is set.
struct Wiped(Vec<u8>, bool);

impl Drop for Wiped {
    fn drop(&mut self) {
        if self.1 {
            zeroize::Zeroize::zeroize(self.0.as_mut_slice());
        }
    }
}

/// GalaElevate(Program, ProgramLength, Parameters, ParametersLength,
/// *ProcessHandle): shell32's "runas" for a caller that is not elevated.
/// The program (a full Win32 path, ProgramLength UTF-16 units) is to
/// start with the full half of the caller's split token, Parameters
/// after its path on the command line: UAC's consent prompt asks the
/// user (nt::elevate), and the call waits for the answer. Yes: the
/// program starts (a console program in a console window of its own)
/// and ProcessHandle gets a handle to it (SYNCHRONIZE and
/// PROCESS_QUERY_LIMITED_INFORMATION: enough to wait for it and read its
/// exit code). No: STATUS_CANCELLED. STATUS_NO_SUCH_LOGON_SESSION for a
/// caller whose token is not a split token's filtered half (Windows
/// would ask for an administrator's credentials, which gala does not);
/// STATUS_NOT_SUPPORTED or STATUS_INVALID_DEVICE_STATE when no prompt
/// can be shown (nothing shows the caller's desktop);
/// STATUS_OBJECT_NAME_NOT_FOUND for no such program (or one whose path
/// is not ASCII).
fn gala_elevate(call: &mut Call<'_>) -> NtStatus {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let (program, program_len) = (arg!(call, 0), arg!(call, 1) as u32);
    let (params, params_len, out) = (arg!(call, 2), arg!(call, 3) as u32, arg!(call, 4));
    if out == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let program = tri!(call.read_wide(program, u64::from(program_len)));
    let params =
        if params == 0 { Vec::new() } else { tri!(call.read_wide(params, u64::from(params_len))) };
    let mut path = Vec::new();
    for &u in &program {
        let Some(b) = u8::try_from(u).ok().filter(|b| b.is_ascii() && *b != 0) else {
            return NtStatus::OBJECT_NAME_NOT_FOUND;
        };
        tri!(path.try_push(b).map_err(|_| NtStatus::NO_MEMORY));
    }
    let mut args = Vec::new();
    for &u in &params {
        let b = u8::try_from(u).ok().filter(u8::is_ascii).unwrap_or(b'?');
        tri!(args.try_push(b).map_err(|_| NtStatus::NO_MEMORY));
    }
    let (Ok(path), Ok(args)) = (core::str::from_utf8(&path), core::str::from_utf8(&args)) else {
        return NtStatus::OBJECT_NAME_NOT_FOUND;
    };
    if !process::program_exists(path) {
        return NtStatus::OBJECT_NAME_NOT_FOUND;
    }
    let Ok(path) = process::intern(path) else { return NtStatus::NO_MEMORY };
    let own = call.process.token.lock().clone();
    let token = tri!(super::elevate::full_token(&own));
    let reply = tri!(super::elevate::Reply::new());
    let asker = call.process.id;
    let id = tri!(super::elevate::ask(
        &call.process.desk,
        path,
        args,
        token,
        asker,
        Some(reply.clone())
    ));
    let waited =
        wait::wait_for(core::slice::from_ref(reply.event()), false, wait::Timeout::from_nt(None));
    let Some(outcome) = reply.take() else {
        // Woken without an answer: the thread is ending.
        super::elevate::withdraw(id);
        return if waited == NtStatus::THREAD_IS_TERMINATING {
            waited
        } else {
            NtStatus::CANCELLED
        };
    };
    let process = tri!(outcome);
    let Ok(object) = KObject::new(ObjectBody::Process(process)) else { return NtStatus::NO_MEMORY };
    call.return_handle(out, object, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0)
}

#[path = "token_calls.rs"]
mod token_calls;

#[path = "security_calls.rs"]
mod security_calls;
pub use security_calls::file_level;

#[path = "winsta_calls.rs"]
mod winsta_calls;

#[path = "conattach_calls.rs"]
mod conattach_calls;
#[path = "session_calls.rs"]
mod session_calls;

#[path = "update_calls.rs"]
mod update_calls;
pub use update_calls::waiting as update_waiting;

#[path = "sound_calls.rs"]
mod sound_calls;

#[path = "gpu_calls.rs"]
mod gpu_calls;

#[path = "fwenv_calls.rs"]
mod fwenv_calls;

#[path = "power_calls.rs"]
mod power_calls;

#[path = "clipboard_calls.rs"]
mod clipboard_calls;

#[path = "scm_calls.rs"]
mod scm_calls;

#[path = "wsl_calls.rs"]
mod wsl_calls;
