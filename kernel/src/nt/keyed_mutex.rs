//! The keyed mutex a Direct3D 11 runtime hands a shared surface over
//! with (`D3DKMTCreateKeyedMutex` and the eight calls around it, which
//! gdi32 exports; `user/keyedmutex_test` is the measured contract).
//!
//! One object with four pieces of state: the key it sits at, the fence
//! the next acquirer reads, the handle holding it (or none), and private
//! runtime data whose size is fixed when it is created. It is acquired
//! *at a key*: a caller asking for key K waits until the mutex is free
//! and at K, and takes the fence the release carried with it. That is
//! how two devices hand a texture back and forth, and it is what DXVK's
//! keyed mutex is built on.
//!
//! What owns the object is the *handle*, not the thread: a thread that
//! acquires and exits leaves it held, and an acquire on a handle that
//! already holds it is refused rather than waited on. Destroying a
//! handle that holds it abandons the object for good -- every later
//! acquire and release, on any handle and for any key, answers
//! STATUS_ABANDONED with fence 0 -- because the surface the fence
//! described is in an unknown state and no later fence can say
//! otherwise.
//!
//! Each blocked caller waits on an event of its own, queued on the mutex
//! with the key it asked for. A release decides who gets the mutex
//! *under the table's lock*, writing the fence into that waiter's entry
//! and making it the holder before it signals anything, so which of two
//! waiters wins does not depend on the order the woken threads run in. A
//! wait that ended otherwise (a timeout) still takes a handover that
//! arrived: the grant is in the entry, not in the wake.
//!
//! Handle values are a counter with a tag, so a process handle can never
//! be mistaken for a shared one: the shared handle offered where a
//! process handle belongs is STATUS_INVALID_PARAMETER by construction,
//! as is any handle no call issued.
//!
//! gala has no display driver, so nothing here shares a surface between
//! processes yet (ROADMAP GPU G2); the object and its handles are the
//! whole of it. A kernel handover is refused while one is open
//! (`any_open`), because this state is not carried.

use alloc::vec::Vec;

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// Mutexes open at once, and the handles and waiters one of them may
/// have: what one program can make the kernel hold is bounded, and past
/// a bound the call answers STATUS_INSUFFICIENT_RESOURCES rather than
/// allocating without end.
const MUTEX_MAX: usize = 256;
const HANDLE_MAX: usize = 64;
const WAITER_MAX: usize = 64;

/// The largest private runtime data gala carries. A Direct3D runtime's
/// is a descriptor of tens of bytes; this bound is gala's, and a create
/// asking for more is refused and says so in gdi32's ledger.
pub const PRIVATE_MAX: usize = 2048;

/// The argument block the service reads and writes (`GalaKeyedMutex` in
/// syscalls.rs), laid out alike in x86 and x64:
/// handle `u32` at 0, shared `u32` at 4, key `u64` at 8, fence `u64` at
/// 16, the initial value `u64` at 24, flags `u32` at 32 and the private
/// data's size `u32` at 36.
pub const ARGS_LEN: usize = 40;

/// The tags that tell the two kinds of handle apart (above any counter
/// value `ISSUED_MAX` allows).
const PROCESS_TAG: u32 = 0x4000_0000;
const SHARED_TAG: u32 = 0x8000_0000;
/// Handles issued over the life of the kernel.
const ISSUED_MAX: u32 = 0x1000_0000;

/// D3DKMT_CREATEKEYEDMUTEX2_FLAG_NtSecuritySharing: the mutex is shared
/// by an NT handle instead, so no shared D3DKMT handle is issued and
/// `hSharedHandle` comes back 0 (measured).
pub const FLAG_NT_SECURITY_SHARING: u32 = 1;

/// The ops of the service, in the order gdi32's exports take them.
pub const OP_CREATE: u64 = 1;
pub const OP_OPEN: u64 = 2;
pub const OP_ACQUIRE: u64 = 3;
pub const OP_RELEASE: u64 = 4;
pub const OP_DESTROY: u64 = 5;

/// The kernel log (host unit tests have no console: nothing), as in
/// nt::session.
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
    };
}

/// One process handle on a mutex.
struct Handle {
    process: u64,
    value: u32,
}

/// A caller blocked in an acquire. `granted` is the fence a release
/// wrote when it chose this waiter, which also made it the holder;
/// `abandoned` says the holding handle was destroyed while it waited.
struct Waiter {
    key: u64,
    handle: u32,
    wake: ObjectRef,
    granted: Option<u64>,
    abandoned: bool,
}

struct Mutex {
    /// The shared handle any process may open, or 0 with
    /// `FLAG_NT_SECURITY_SHARING`.
    shared: u32,
    key: u64,
    fence: u64,
    holder: Option<u32>,
    abandoned: bool,
    private: Vec<u8>,
    handles: Vec<Handle>,
    waiters: Vec<Waiter>,
}

#[derive(Default)]
struct Table {
    mutexes: Vec<Mutex>,
    /// Handles issued so far, which handle values count up from.
    issued: u32,
}

static TABLE: IrqMutex<Table> = IrqMutex::new(Table { mutexes: Vec::new(), issued: 0 });

impl Table {
    /// The mutex a process handle names.
    fn find(&self, process: u64, handle: u32) -> Option<usize> {
        self.mutexes
            .iter()
            .position(|m| m.handles.iter().any(|h| h.process == process && h.value == handle))
    }

    /// The mutex a shared handle names (0 names none: a mutex shared by
    /// NT security has no shared handle).
    fn find_shared(&self, shared: u32) -> Option<usize> {
        if shared == 0 {
            return None;
        }
        self.mutexes.iter().position(|m| m.shared == shared)
    }

    /// The waiter entry a wake event belongs to, which is how an acquire
    /// finds its own entry again however the wait ended.
    fn find_waiter(&self, wake: &ObjectRef) -> Option<(usize, usize)> {
        self.mutexes.iter().enumerate().find_map(|(i, m)| {
            m.waiters.iter().position(|w| KArc::ptr_eq(&w.wake, wake)).map(|j| (i, j))
        })
    }

    fn issue(&mut self, tag: u32) -> Result<u32, NtStatus> {
        if self.issued >= ISSUED_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        self.issued += 1;
        Ok(tag | self.issued)
    }

    /// The object lives while a handle refers to it or a caller waits on
    /// it, and goes when neither does.
    fn drop_if_unused(&mut self, i: usize) {
        if self.mutexes[i].handles.is_empty() && self.mutexes[i].waiters.is_empty() {
            self.mutexes.remove(i);
        }
    }
}

/// What an acquire does, from the state it finds. Pure, so the contract
/// it decides can be covered on the host.
#[derive(Debug, PartialEq, Eq)]
enum Take {
    /// Free and at the key asked for: take it.
    Have,
    /// This handle holds it already, which is not a wait but an error.
    Refuse,
    /// Held, or free at another key.
    Wait,
    /// The holding handle was destroyed.
    Abandoned,
}

fn decide(abandoned: bool, holder: Option<u32>, at: u64, handle: u32, key: u64) -> Take {
    if abandoned {
        return Take::Abandoned;
    }
    if holder == Some(handle) {
        return Take::Refuse;
    }
    if holder.is_none() && at == key {
        return Take::Have;
    }
    Take::Wait
}

fn event(what: &str, process: u64, handle: u32, key: u64, fence: u64, shared: u32) {
    crate::events::emit(
        crate::events::Category::Display,
        "keyed mutex",
        format_args!(
            r#""what":"{what}","pid":{process},"handle":{handle},"key":{key},"fence":{fence},"shared":{shared}"#
        ),
    );
}

/// D3DKMTCreateKeyedMutex(2): a new object held by nobody, sitting at
/// `initial` with `initial` as its fence, and the private runtime data
/// whose size is fixed here. Hands back the creating process's handle
/// and the shared handle another process would open (0 with
/// `FLAG_NT_SECURITY_SHARING`).
pub fn create(
    process: u64,
    initial: u64,
    flags: u32,
    private: Option<&[u8]>,
) -> Result<(u32, u32), NtStatus> {
    if private.is_some_and(|b| b.len() > PRIVATE_MAX) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let (value, shared) = {
        let mut table = TABLE.lock();
        if table.mutexes.len() >= MUTEX_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let value = table.issue(PROCESS_TAG)?;
        let shared =
            if flags & FLAG_NT_SECURITY_SHARING != 0 { 0 } else { table.issue(SHARED_TAG)? };
        let mut data = Vec::new();
        if let Some(b) = private {
            data.try_extend_from_slice(b).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        let mut handles = Vec::new();
        handles.try_push(Handle { process, value }).map_err(|_| NtStatus::NO_MEMORY)?;
        let m = Mutex {
            shared,
            key: initial,
            fence: initial,
            holder: None,
            abandoned: false,
            private: data,
            handles,
            waiters: Vec::new(),
        };
        table.mutexes.try_push(m).map_err(|_| NtStatus::NO_MEMORY)?;
        (value, shared)
    };
    event("created", process, value, initial, initial, shared);
    Ok((value, shared))
}

/// D3DKMTOpenKeyedMutex(2): another process handle on the object a
/// shared handle names.
pub fn open(process: u64, shared: u32) -> Result<u32, NtStatus> {
    let value = {
        let mut table = TABLE.lock();
        let Some(i) = table.find_shared(shared) else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        if table.mutexes[i].handles.len() >= HANDLE_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let value = table.issue(PROCESS_TAG)?;
        table.mutexes[i]
            .handles
            .try_push(Handle { process, value })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        value
    };
    event("opened", process, value, 0, 0, shared);
    Ok(value)
}

/// D3DKMTAcquireKeyedMutex(2) on `handle` for `key`: the status and the
/// fence (0 with anything but SUCCESS). `private` is a buffer of exactly
/// the size the create fixed, or None; any other size is refused before
/// the mutex is touched, so a refused acquire does not take it.
pub fn acquire(
    process: u64,
    handle: u32,
    key: u64,
    timeout: Timeout,
    mut private: Option<&mut [u8]>,
) -> (NtStatus, u64) {
    let wake = {
        let mut table = TABLE.lock();
        let Some(i) = table.find(process, handle) else {
            return (NtStatus::INVALID_PARAMETER, 0);
        };
        let m = &mut table.mutexes[i];
        if private.as_ref().is_some_and(|b| b.len() != m.private.len()) {
            return (NtStatus::INVALID_PARAMETER, 0);
        }
        match decide(m.abandoned, m.holder, m.key, handle, key) {
            Take::Abandoned => return (NtStatus::ABANDONED_WAIT_0, 0),
            Take::Refuse => return (NtStatus::INVALID_PARAMETER, 0),
            Take::Have => {
                m.holder = Some(handle);
                let fence = m.fence;
                if let Some(b) = private.as_mut() {
                    b.copy_from_slice(&m.private);
                }
                drop(table);
                event("acquired", process, handle, key, fence, 0);
                return (NtStatus::SUCCESS, fence);
            }
            Take::Wait => {}
        }
        if timeout == Timeout::Poll {
            return (NtStatus::TIMEOUT, 0);
        }
        if m.waiters.len() >= WAITER_MAX {
            return (NtStatus::INSUFFICIENT_RESOURCES, 0);
        }
        let notify = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
        let Ok(wake) = KObject::new(ObjectBody::Event(notify)) else {
            return (NtStatus::NO_MEMORY, 0);
        };
        let entry = Waiter { key, handle, wake: wake.clone(), granted: None, abandoned: false };
        if m.waiters.try_push(entry).is_err() {
            return (NtStatus::NO_MEMORY, 0);
        }
        wake
    };
    event("waiting", process, handle, key, 0, 0);
    let objects = [wake];
    let status =
        wait::wait_for_alertable(&objects, false, timeout, false, wait::WaitReason::Executive);
    let mut table = TABLE.lock();
    let Some((i, j)) = table.find_waiter(&objects[0]) else {
        // Nothing withdraws an entry but the waiter itself, so this
        // cannot happen; answering the wait's own status says so
        // without pretending the mutex was taken.
        return (status, 0);
    };
    let w = table.mutexes[i].waiters.remove(j);
    let answer = match (w.granted, w.abandoned) {
        // A release chose this waiter and made it the holder: that wins
        // whatever ended the wait.
        (Some(fence), _) => {
            if let Some(b) = private.as_mut() {
                let m = &table.mutexes[i];
                if b.len() == m.private.len() {
                    b.copy_from_slice(&m.private);
                }
            }
            (NtStatus::SUCCESS, fence)
        }
        (None, true) => (NtStatus::ABANDONED_WAIT_0, 0),
        (None, false) => (status, 0),
    };
    table.drop_if_unused(i);
    drop(table);
    event("woke", process, handle, w.key, answer.1, 0);
    answer
}

/// D3DKMTReleaseKeyedMutex(2): sets the key and the fence and frees the
/// mutex. Only the handle holding it may. The waiter that asked for that
/// key, if there is one, is chosen here, under the lock.
pub fn release(
    process: u64,
    handle: u32,
    key: u64,
    fence: u64,
    private: Option<&[u8]>,
) -> NtStatus {
    let wake = {
        let mut table = TABLE.lock();
        let Some(i) = table.find(process, handle) else { return NtStatus::INVALID_PARAMETER };
        let m = &mut table.mutexes[i];
        if m.abandoned {
            return NtStatus::ABANDONED_WAIT_0;
        }
        if private.is_some_and(|b| b.len() != m.private.len()) {
            return NtStatus::INVALID_PARAMETER;
        }
        if m.holder != Some(handle) {
            return NtStatus::INVALID_PARAMETER;
        }
        if let Some(b) = private {
            m.private.copy_from_slice(b);
        }
        m.key = key;
        m.fence = fence;
        m.holder = None;
        match m.waiters.iter().position(|w| w.key == key && w.granted.is_none()) {
            Some(j) => {
                m.waiters[j].granted = Some(fence);
                m.holder = Some(m.waiters[j].handle);
                Some(m.waiters[j].wake.clone())
            }
            None => None,
        }
    };
    event("released", process, handle, key, fence, 0);
    if let Some(wake) = wake {
        wait::set_signal(&wake, 1);
    }
    NtStatus::SUCCESS
}

/// D3DKMTDestroyKeyedMutex: drops one process handle. A handle holding
/// the mutex abandons the object for good on its way out, and every
/// caller waiting on it is woken to hear so.
pub fn destroy(process: u64, handle: u32) -> NtStatus {
    let (woken, abandoned) = {
        let mut table = TABLE.lock();
        let Some(i) = table.find(process, handle) else { return NtStatus::INVALID_PARAMETER };
        let m = &mut table.mutexes[i];
        let mut woken = Vec::new();
        let abandoned = m.holder == Some(handle);
        if abandoned {
            // Room for every wake first: nothing is changed by a call
            // that cannot then tell the waiters what happened.
            if woken.try_reserve(m.waiters.len()).is_err() {
                return NtStatus::INSUFFICIENT_RESOURCES;
            }
            m.abandoned = true;
            m.holder = None;
            for w in m.waiters.iter_mut() {
                w.abandoned = true;
                // The room is reserved above, so this cannot fail.
                if woken.try_push(w.wake.clone()).is_err() {
                    break;
                }
            }
        }
        if let Some(j) = m.handles.iter().position(|h| h.process == process && h.value == handle) {
            m.handles.remove(j);
        }
        table.drop_if_unused(i);
        (woken, abandoned)
    };
    event(if abandoned { "abandoned" } else { "destroyed" }, process, handle, 0, 0, 0);
    for wake in &woken {
        wait::set_signal(wake, 1);
    }
    NtStatus::SUCCESS
}

/// The first handle a process still has, if any.
fn first_handle_of(process: u64) -> Option<u32> {
    let table = TABLE.lock();
    table
        .mutexes
        .iter()
        .find_map(|m| m.handles.iter().find(|h| h.process == process).map(|h| h.value))
}

/// A process that ended drops its handles, and one that held a mutex
/// abandons it, exactly as destroying that handle would (process.rs,
/// `finish`).
pub fn process_ended(process: u64) {
    // Bounded: every round drops one handle, and no process can have
    // more than the table allows.
    for _ in 0..MUTEX_MAX * HANDLE_MAX {
        let Some(handle) = first_handle_of(process) else { return };
        let status = destroy(process, handle);
        if status != NtStatus::SUCCESS {
            log!(
                warn,
                "keyed mutex: handle {handle:#x} of process {process} stays, {:#x}",
                status.0
            );
            return;
        }
    }
    log!(warn, "keyed mutex: process {process} had more handles than the table allows");
}

/// The process of the first keyed mutex still open, for a kernel
/// handover's refusal (handover::carry): this state is not carried.
pub fn any_open() -> Option<u64> {
    let table = TABLE.lock();
    table.mutexes.iter().find_map(|m| m.handles.first().map(|h| h.process))
}

/// For the state dump: how many callers wait on the mutex `handle` names
/// for `key`, and how many handles the object has; None if the table is
/// busy or the handle is not this process's (so a dump never blocks and
/// never guesses).
pub fn waiting_on(process: u64, handle: u32, key: u64) -> Option<(usize, usize)> {
    let table = TABLE.try_lock()?;
    let i = table.find(process, handle)?;
    let m = &table.mutexes[i];
    Some((m.waiters.iter().filter(|w| w.key == key).count(), m.handles.len()))
}

#[cfg(test)]
mod tests {
    use super::{Take, decide};

    #[test]
    fn free_and_at_the_key_is_taken() {
        assert_eq!(decide(false, None, 4, 1, 4), Take::Have);
    }

    #[test]
    fn free_at_another_key_waits() {
        assert_eq!(decide(false, None, 4, 1, 5), Take::Wait);
    }

    #[test]
    fn another_handle_holding_it_waits_even_at_the_key() {
        assert_eq!(decide(false, Some(2), 4, 1, 4), Take::Wait);
    }

    #[test]
    fn the_holding_handle_is_refused_for_any_key() {
        // Owned by the handle, not the thread: not a wait but an error.
        assert_eq!(decide(false, Some(1), 4, 1, 4), Take::Refuse);
        assert_eq!(decide(false, Some(1), 4, 1, 99), Take::Refuse);
    }

    #[test]
    fn abandoned_comes_before_everything() {
        assert_eq!(decide(true, None, 4, 1, 4), Take::Abandoned);
        assert_eq!(decide(true, Some(1), 4, 1, 4), Take::Abandoned);
        assert_eq!(decide(true, Some(2), 4, 1, 9), Take::Abandoned);
    }
}
