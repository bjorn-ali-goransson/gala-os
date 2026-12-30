//! The job object services over `nt::job`.

use super::super::job::{
    self, JOB_OBJECT_ASSIGN_PROCESS, JOB_OBJECT_QUERY, JOB_OBJECT_SET_ATTRIBUTES,
    JOB_OBJECT_TERMINATE, Job,
};
use super::super::ledger;
use super::super::object::{
    Handle, IO_COMPLETION_MODIFY_STATE, KObject, ObjectBody, ObjectRef,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use super::super::platform;
use super::super::process::Process;
use super::super::status::NtStatus;
use super::{Call, HANDLE_ATTRIBUTES, security_calls};
use crate::mm::heap::{KArc, TryVec};
use alloc::vec::Vec;

/// PROCESS_SET_QUOTA | PROCESS_TERMINATE: what assigning a process needs.
const PROCESS_SET_QUOTA: u32 = 0x0100;
const PROCESS_TERMINATE: u32 = 0x0001;
/// SeIncreaseBasePriorityPrivilege.
const SE_INCREASE_BASE_PRIORITY: u64 = 14;

/// The most jobs PROC_THREAD_ATTRIBUTE_JOB_LIST may name.
const MAX_JOB_LIST: u32 = 64;

fn is_job(o: &KObject) -> bool {
    matches!(o.body, ObjectBody::Job(_))
}

impl Call<'_> {
    fn job(&self, h: u64, access: u32) -> Result<ObjectRef, NtStatus> {
        let entry = self.handle(Handle(h))?;
        let object = entry.require(access)?.clone();
        if !is_job(&object) {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        Ok(object)
    }

    /// The job of `h`; 0: the innermost one the caller is in.
    fn job_or_own(&self, h: u64) -> Result<ObjectRef, NtStatus> {
        if h != 0 {
            return self.job(h, JOB_OBJECT_QUERY);
        }
        self.process.job.lock().clone().ok_or(NtStatus::ACCESS_DENIED)
    }

    fn process_of(&self, h: u64, access: u32) -> Result<KArc<Process>, NtStatus> {
        let entry = self.handle(Handle(h))?;
        let object = entry.require(access)?;
        match &object.body {
            ObjectBody::Process(p) => Ok(p.clone()),
            _ => Err(NtStatus::OBJECT_TYPE_MISMATCH),
        }
    }
}

/// The jobs whose handles are the `count` at `at` in the caller's memory
/// (PROC_THREAD_ATTRIBUTE_JOB_LIST).
pub fn job_list(call: &Call<'_>, at: u64, count: u32) -> Result<Vec<ObjectRef>, NtStatus> {
    if count > MAX_JOB_LIST {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut jobs = Vec::new();
    for i in 0..u64::from(count) {
        let job = call.job(call.read_u64(at + 8 * i)?, JOB_OBJECT_ASSIGN_PROCESS)?;
        jobs.try_push(job).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(jobs)
}

/// NtCreateJobObject(*JobHandle, DesiredAccess, ObjectAttributes)
pub(super) fn nt_create_job_object(call: &mut Call<'_>) -> NtStatus {
    let (out, access, attrs) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let Ok(object) = KObject::new(ObjectBody::Job(Job::new())) else {
        return NtStatus::NO_MEMORY;
    };
    // (Unlike other objects a job always has a mandatory label.)
    tri!(security_calls::assign_labelled(call, &object, attrs));
    super::create_secured(call, out, access, attrs, object, is_job)
}

/// NtOpenJobObject(*JobHandle, DesiredAccess, ObjectAttributes)
pub(super) fn nt_open_job_object(call: &mut Call<'_>) -> NtStatus {
    let (out, access) = (arg!(call, 0), arg!(call, 1) as u32);
    let (object, attributes) = tri!(call.open_named(arg!(call, 2), is_job));
    call.return_opened(out, object.clone(), access, attributes & HANDLE_ATTRIBUTES)
}

/// NtAssignProcessToJobObject(JobHandle, ProcessHandle)
pub(super) fn nt_assign_process_to_job_object(call: &mut Call<'_>) -> NtStatus {
    let job = tri!(call.job(arg!(call, 0), JOB_OBJECT_ASSIGN_PROCESS));
    let process = tri!(call.process_of(arg!(call, 1), PROCESS_SET_QUOTA | PROCESS_TERMINATE));
    match job::assign(&process, &job) {
        Ok(()) => NtStatus::SUCCESS,
        Err(status) => status,
    }
}

/// NtTerminateJobObject(JobHandle, ExitStatus)
pub(super) fn nt_terminate_job_object(call: &mut Call<'_>) -> NtStatus {
    let job = tri!(call.job(arg!(call, 0), JOB_OBJECT_TERMINATE));
    job::terminate(&job, NtStatus(arg!(call, 1) as u32));
    NtStatus::SUCCESS
}

/// NtSetInformationJobObject(JobHandle, Class, Information, Length)
pub(super) fn nt_set_information_job_object(call: &mut Call<'_>) -> NtStatus {
    let job = tri!(call.job(arg!(call, 0), JOB_OBJECT_SET_ATTRIBUTES));
    let (class, buffer, length) = (arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3) as u32);
    let mut data = [0u8; job::EXTENDED_LIMIT_SIZE];
    let Some(data) = data.get_mut(..length as usize) else {
        return NtStatus::INFO_LENGTH_MISMATCH;
    };
    if call.process.read(buffer, data).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if class == job::COMPLETION_PORT {
        return associate(call, &job, data);
    }
    let raise = security_calls::effective_privilege(call, SE_INCREASE_BASE_PRIORITY);
    let result = job::set(&job, class, data, platform::online_mask(), raise);
    if result == Err(NtStatus::INVALID_INFO_CLASS) {
        ledger::record("NtSetInformationJobObject", "info class", class.into());
    }
    if result.is_ok() {
        // What gala keeps and does not enforce.
        let word =
            |at| data.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let not_enforced = match class {
            job::BASIC_LIMIT | job::EXTENDED_LIMIT => word(16) & job::NOT_ENFORCED,
            job::CPU_RATE_CONTROL => word(0),
            _ => 0,
        };
        if not_enforced != 0 {
            let what = if class == job::CPU_RATE_CONTROL {
                "processor rate, not enforced"
            } else {
                "limits, not enforced"
            };
            ledger::record("NtSetInformationJobObject", what, not_enforced.into());
        }
    }
    result.err().unwrap_or(NtStatus::SUCCESS)
}

/// JOBOBJECT_ASSOCIATE_COMPLETION_PORT { CompletionKey, CompletionPort }: a
/// null port ends the association.
fn associate(call: &Call<'_>, job: &ObjectRef, data: &[u8]) -> NtStatus {
    let Ok(data) = <[u8; 16]>::try_from(data) else { return NtStatus::INFO_LENGTH_MISMATCH };
    let data = u128::from_le_bytes(data);
    let (key, port) = (data as u64, (data >> 64) as u64);
    let port = if port == 0 {
        None
    } else {
        let port = super::io_completion_object(call, port, IO_COMPLETION_MODIFY_STATE);
        Some((tri!(port), key))
    };
    job::associate(job, port).err().unwrap_or(NtStatus::SUCCESS)
}

/// NtQueryInformationJobObject(JobHandle, Class, Information, Length,
/// *ReturnLength): a null handle is the caller's own job.
pub(super) fn nt_query_information_job_object(call: &mut Call<'_>) -> NtStatus {
    let class = arg!(call, 1) as u32;
    let (buffer, length, ret) = (arg!(call, 2), arg!(call, 3) as u32 as u64, arg!(call, 4));
    let job = tri!(call.job_or_own(arg!(call, 0)));
    if class == job::PROCESS_ID_LIST {
        return process_id_list(call, &job, buffer, length, ret);
    }
    let mut out = [0u8; job::EXTENDED_LIMIT_SIZE];
    let Some(n) = job::query(&job, class, &mut out) else {
        ledger::record("NtQueryInformationJobObject", "info class", class.into());
        return NtStatus::INVALID_INFO_CLASS;
    };
    if length != n as u64 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    call.return_info(&out[..n], buffer, length, ret)
}

/// JOBOBJECT_BASIC_PROCESS_ID_LIST { NumberOfAssignedProcesses,
/// NumberOfProcessIdsInList, ProcessIdList[] }: as many ids as fit, and
/// STATUS_BUFFER_OVERFLOW with the whole list's size if not all do.
fn process_id_list(
    call: &Call<'_>,
    job: &ObjectRef,
    buffer: u64,
    length: u64,
    ret: u64,
) -> NtStatus {
    if length < 16 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let ids = tri!(job::process_ids(job));
    let fit = ids.len().min((length as usize - 8) / 8);
    let mut out = Vec::new();
    if out.try_reserve_exact(8 + 8 * fit).is_err() {
        return NtStatus::NO_MEMORY;
    }
    let _ = out.try_extend_from_slice(&(ids.len() as u32).to_le_bytes());
    let _ = out.try_extend_from_slice(&(fit as u32).to_le_bytes());
    for id in &ids[..fit] {
        let _ = out.try_extend_from_slice(&id.to_le_bytes());
    }
    if call.process.write(buffer, &out).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    if ret != 0 {
        tri!(call.write_u32(ret, 8 + 8 * ids.len() as u32));
    }
    if fit < ids.len() { NtStatus::BUFFER_OVERFLOW } else { NtStatus::SUCCESS }
}

/// NtIsProcessInJob(ProcessHandle, JobHandle): STATUS_PROCESS_IN_JOB or
/// STATUS_PROCESS_NOT_IN_JOB; a null job means any job.
pub(super) fn nt_is_process_in_job(call: &mut Call<'_>) -> NtStatus {
    let process = tri!(call.process_of(arg!(call, 0), PROCESS_QUERY_LIMITED_INFORMATION));
    let mut jobs = job::jobs_of(&process);
    let inside = match arg!(call, 1) {
        0 => jobs.next().is_some(),
        h => {
            let job = tri!(call.job(h, JOB_OBJECT_QUERY));
            jobs.any(|j| KArc::ptr_eq(&j, &job))
        }
    };
    if inside { job::PROCESS_IN_JOB } else { job::PROCESS_NOT_IN_JOB }
}
