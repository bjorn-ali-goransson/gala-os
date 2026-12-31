//! Start-up attributes (PROC_THREAD_ATTRIBUTE_LIST): what CreateProcess
//! and CreateRemoteThreadEx are told beyond their arguments. Which there
//! are, the sizes of their values and the errors are Windows' (measured:
//! `startattr_test`). A value is kept by its address, as on Windows, and
//! read when the list is used.

use super::processor::{GroupAffinity, ProcessorNumber};
use super::*;

const PARENT_PROCESS: usize = 0x2_0000;
const HANDLE_LIST: usize = 0x2_0002;
const PREFERRED_NODE: usize = 0x2_0004;
const MITIGATION_POLICY: usize = 0x2_0007;
const SECURITY_CAPABILITIES: usize = 0x2_0009;
const PROTECTION_LEVEL: usize = 0x2_000b;
const JOB_LIST: usize = 0x2_000d;
const CHILD_PROCESS_POLICY: usize = 0x2_000e;
const ALL_APPLICATION_PACKAGES_POLICY: usize = 0x2_000f;
const WIN32K_FILTER: usize = 0x2_0010;
const DESKTOP_APP_POLICY: usize = 0x2_0012;
const PSEUDOCONSOLE: usize = 0x2_0016;
const MITIGATION_AUDIT_POLICY: usize = 0x2_0018;
const MACHINE_TYPE: usize = 0x2_0019;
const COMPONENT_FILTER: usize = 0x2_001a;
const GROUP_AFFINITY: usize = 0x3_0003;
const IDEAL_PROCESSOR: usize = 0x3_0005;

const ERROR_BAD_LENGTH: u32 = 24;
const ERROR_GEN_FAILURE: u32 = 31;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_OBJECT_NAME_EXISTS: u32 = 698;
const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;

const POINTER: usize = size_of::<usize>();

/// The size a value has.
enum Size {
    Bytes(usize),
    /// Of handles, one at least.
    Array,
    /// Of the bits of the mitigation policies: 32, 64 or 128.
    Options,
}

/// The attributes there are, and whether gala does what they ask for: else
/// a list does not take them (ERROR_NOT_SUPPORTED) and the ledger has a
/// row.
const ATTRIBUTES: [(usize, Size, bool); 17] = [
    (PARENT_PROCESS, Size::Bytes(POINTER), false),
    (HANDLE_LIST, Size::Array, true),
    (PREFERRED_NODE, Size::Bytes(2), true),
    (MITIGATION_POLICY, Size::Options, true),
    (SECURITY_CAPABILITIES, Size::Bytes(2 * POINTER + 8), true),
    (PROTECTION_LEVEL, Size::Bytes(4), false),
    (JOB_LIST, Size::Array, true),
    (CHILD_PROCESS_POLICY, Size::Bytes(4), true),
    (ALL_APPLICATION_PACKAGES_POLICY, Size::Bytes(4), true),
    (WIN32K_FILTER, Size::Bytes(8), false),
    (DESKTOP_APP_POLICY, Size::Bytes(4), true),
    (PSEUDOCONSOLE, Size::Bytes(POINTER), true),
    (MITIGATION_AUDIT_POLICY, Size::Options, false),
    (MACHINE_TYPE, Size::Bytes(2), false),
    (COMPONENT_FILTER, Size::Bytes(4), true),
    (GROUP_AFFINITY, Size::Bytes(size_of::<GroupAffinity>()), true),
    (IDEAL_PROCESSOR, Size::Bytes(size_of::<ProcessorNumber>()), true),
];

/// A PROC_THREAD_ATTRIBUTE_LIST: opaque to programs, which only learn how
/// long one is, 24 (x86: 20) bytes and three words for each attribute it
/// has room for (`Entry`), right after this.
#[repr(C)]
pub struct AttributeList {
    capacity: u32,
    count: u32,
    spare: [usize; if POINTER == 8 { 2 } else { 3 }],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    attribute: usize,
    value: usize,
    size: usize,
}

/// Room for a list of `N` attributes.
#[repr(C)]
pub(crate) struct Room<const N: usize> {
    list: AttributeList,
    entries: [Entry; N],
}

/// The most a list has room for.
const MAX_ATTRIBUTES: u32 = 37;

/// The attributes in `list` (null: none).
fn entries<'a>(list: *const AttributeList) -> &'a [Entry] {
    if list.is_null() {
        return &[];
    }
    // SAFETY: a list InitializeProcThreadAttributeList made, with room for
    // `capacity` entries, `count` of them set.
    unsafe {
        let count = (*list).count.min((*list).capacity);
        core::slice::from_raw_parts(list.add(1).cast(), count as usize)
    }
}

/// InitializeProcThreadAttributeList(lpAttributeList, dwAttributeCount,
/// dwFlags, *lpSize): a list too short, or none, gets the size it needs
/// (ERROR_INSUFFICIENT_BUFFER).
#[unsafe(no_mangle)]
pub extern "system" fn InitializeProcThreadAttributeList(
    list: *mut AttributeList,
    count: u32,
    flags: u32,
    size: *mut usize,
) -> Bool {
    if flags != 0 || size.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: the caller's size, and list of that size.
    unsafe {
        if count > MAX_ATTRIBUTES {
            *size = 0;
            return fail_with(ERROR_INVALID_PARAMETER, FALSE);
        }
        let needed = size_of::<AttributeList>() + count as usize * size_of::<Entry>();
        let given = core::mem::replace(&mut *size, needed);
        if list.is_null() || given < needed {
            return fail_with(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        list.write(AttributeList { capacity: count, count: 0, spare: Default::default() });
    }
    TRUE
}

/// UpdateProcThreadAttribute(lpAttributeList, dwFlags, Attribute, lpValue,
/// cbSize, lpPreviousValue, lpReturnSize): adds an attribute, once.
#[unsafe(no_mangle)]
pub extern "system" fn UpdateProcThreadAttribute(
    list: *mut AttributeList,
    flags: u32,
    attribute: usize,
    value: usize,
    size: usize,
    previous: *mut c_void,
    return_size: *mut usize,
) -> Bool {
    if list.is_null() || flags != 0 || !previous.is_null() || !return_size.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: a list InitializeProcThreadAttributeList made.
    let (capacity, count) = unsafe { ((*list).capacity, (*list).count) };
    if count >= capacity {
        return fail_with(ERROR_GEN_FAILURE, FALSE);
    }
    let Some((_, needed, done)) = ATTRIBUTES.iter().find(|a| a.0 == attribute) else {
        unsupported(b"kernel32.dll!UpdateProcThreadAttribute(attribute)", attribute as u64);
        return fail_with(ERROR_NOT_SUPPORTED, FALSE);
    };
    if entries(list).iter().any(|e| e.attribute == attribute) {
        return fail_with(ERROR_OBJECT_NAME_EXISTS, FALSE);
    }
    let right = match needed {
        Size::Bytes(n) => size == *n,
        Size::Array => size != 0 && size.is_multiple_of(POINTER),
        Size::Options => matches!(size, 4 | 8 | 16),
    };
    if !right {
        let odd_one = attribute == SECURITY_CAPABILITIES;
        return fail_with(if odd_one { ERROR_INVALID_PARAMETER } else { ERROR_BAD_LENGTH }, FALSE);
    }
    if !done {
        unsupported(b"kernel32.dll!UpdateProcThreadAttribute(attribute)", attribute as u64);
        return fail_with(ERROR_NOT_SUPPORTED, FALSE);
    }
    // SECURITY_CAPABILITIES ends with a reserved number.
    // SAFETY: the caller's value of `size` bytes.
    if attribute == SECURITY_CAPABILITIES
        && value != 0
        && unsafe { ((value + size - 4) as *const u32).read_unaligned() } != 0
    {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    // SAFETY: there is room for one more after those there are.
    unsafe {
        list.add(1).cast::<Entry>().add(count as usize).write(Entry { attribute, value, size });
        (*list).count = count + 1;
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteProcThreadAttributeList(_list: *mut AttributeList) {}

impl<const N: usize> Room<N> {
    pub(crate) const fn new() -> Self {
        let none = Entry { attribute: 0, value: 0, size: 0 };
        let list = AttributeList {
            capacity: N as u32,
            count: 0,
            spare: [0; if POINTER == 8 { 2 } else { 3 }],
        };
        Self { list, entries: [none; N] }
    }

    /// The list, with `handles` as those a child inherits.
    pub(crate) fn with_handles(&mut self, handles: &[Handle]) -> *const AttributeList {
        let list = (&raw mut *self).cast::<AttributeList>();
        UpdateProcThreadAttribute(
            list,
            0,
            HANDLE_LIST,
            handles.as_ptr() as usize,
            size_of_val(handles),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        list
    }
}

/// What a list asks of CreateProcess.
#[derive(Default)]
pub(crate) struct ForProcess {
    /// The arrays of handles it names: their addresses and sizes.
    pub handles: Option<(usize, usize)>,
    pub jobs: Option<(usize, usize)>,
    /// The session of the pseudo console the child is attached to.
    pub console: Option<u32>,
    /// The mitigation policies the child is given: the 128 bits of
    /// PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY and the 32 of
    /// PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY.
    pub policies: Option<([u64; 2], u32)>,
    /// The app container it is started in: a SECURITY_CAPABILITIES.
    pub container: Option<usize>,
    /// Whether that is a less privileged one, which what is for all packages
    /// is not for.
    pub less_privileged: bool,
}

/// Reads `list` for CreateProcess, which inherits handles if `inherit`;
/// the error it fails with where the list asks for what cannot be.
pub(crate) fn for_process(list: *const AttributeList, inherit: bool) -> Result<ForProcess, u32> {
    let mut out = ForProcess::default();
    for &Entry { attribute, value, size } in entries(list) {
        let number = || {
            let mut v = 0u32;
            // SAFETY: the attribute's value, `size` (2 or 4) bytes long.
            unsafe {
                let to = (&raw mut v).cast::<u8>();
                core::ptr::copy_nonoverlapping(value as *const u8, to, size.min(4));
            }
            v
        };
        match attribute {
            HANDLE_LIST if inherit => out.handles = Some((value, size)),
            JOB_LIST => out.jobs = Some((value, size)),
            // An HPCON is where CreatePseudoConsole's session is.
            PSEUDOCONSOLE if value != 0 => {
                // SAFETY: CreatePseudoConsole's.
                out.console = Some(unsafe { *(value as *const u32) });
            }
            MITIGATION_POLICY => {
                let words = &mut out.policies.get_or_insert_default().0;
                // SAFETY: the value, of 16 bytes at most.
                unsafe {
                    let to = words.as_mut_ptr().cast::<u8>();
                    core::ptr::copy_nonoverlapping(value as *const u8, to, size.min(16));
                }
            }
            CHILD_PROCESS_POLICY => out.policies.get_or_insert_default().1 = number(),
            // gala has one node.
            PREFERRED_NODE if number() == 0 => {}
            SECURITY_CAPABILITIES => out.container = Some(value),
            // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT.
            ALL_APPLICATION_PACKAGES_POLICY => out.less_privileged = number() & 1 != 0,
            // Whether the children of a packaged program are of its
            // package too, which bit 0 and bit 1 cannot both say: gala
            // runs none.
            DESKTOP_APP_POLICY if number() & 8 != 0 => return Err(ERROR_PRIVILEGE_NOT_HELD),
            DESKTOP_APP_POLICY if number() & 3 != 3 => {}
            // COMPONENT_KTM: does without kernel transactions, which gala
            // has none of.
            COMPONENT_FILTER if number() <= 1 => {}
            _ => return Err(ERROR_INVALID_PARAMETER),
        }
    }
    Ok(out)
}

/// What a list asks of CreateRemoteThreadEx.
#[derive(Default)]
pub(crate) struct ForThread {
    pub affinity: Option<*const GroupAffinity>,
    pub ideal: Option<*const ProcessorNumber>,
}

pub(crate) fn for_thread(list: *const AttributeList) -> Result<ForThread, u32> {
    let mut out = ForThread::default();
    for e in entries(list) {
        match e.attribute {
            GROUP_AFFINITY => out.affinity = Some(e.value as *const GroupAffinity),
            IDEAL_PROCESSOR => out.ideal = Some(e.value as *const ProcessorNumber),
            _ => return Err(ERROR_INVALID_PARAMETER),
        }
    }
    Ok(out)
}
