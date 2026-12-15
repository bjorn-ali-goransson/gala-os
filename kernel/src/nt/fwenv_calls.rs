//! The firmware's variables (UEFI's; ARCHITECTURE "UEFI runtime
//! services"): NtQuerySystemEnvironmentValueEx and
//! NtSetSystemEnvironmentValueEx, the system calls under kernel32's
//! GetFirmwareEnvironmentVariableExW and SetFirmwareEnvironmentVariableExW.
//!
//! Their arguments are those of the kernel's documented
//! ExGetFirmwareEnvironmentVariable and ExSetFirmwareEnvironmentVariable
//! (Wine's winternl.h has the query's): the name as a UNICODE_STRING,
//! the vendor GUID, the value, its length (in and out for the query) and
//! the attributes. The order of the checks: a machine without the
//! firmware's variables (a BIOS, gala-um, the browser, a kernel that
//! came up through a handover) answers STATUS_NOT_IMPLEMENTED whoever
//! asks, as Windows on a BIOS machine; then the caller needs
//! SeSystemEnvironmentPrivilege enabled (STATUS_PRIVILEGE_NOT_HELD,
//! SECURITY "Privileges"); then the firmware answers, its EFI_STATUS
//! turned into the statuses ExGetFirmwareEnvironmentVariable documents.

use alloc::vec::Vec;

use super::super::platform;
use super::super::status::NtStatus;
use super::Call;
use crate::boot::efi::{GuidText, status};
use crate::events::{self, Category, Utf16};

/// SeSystemEnvironmentPrivilege's LUID.
const SE_SYSTEM_ENVIRONMENT: u64 = 22;
/// The most a value may hold here: what one call to the firmware passes
/// (`arch::efi`'s bounce buffer less the name). Larger is
/// STATUS_INSUFFICIENT_RESOURCES, said in the log.
const MAX_VALUE: usize = 63 * 1024;

/// The NTSTATUS an EFI_STATUS becomes: the ones the documentation of
/// ExGetFirmwareEnvironmentVariable lists (not found, too small, a
/// parameter, resources, no such routine) by their meaning; a write
/// the firmware protects is STATUS_MEDIA_WRITE_PROTECTED, one it refuses
/// for security (an authenticated variable) STATUS_ACCESS_DENIED; any
/// other STATUS_UNSUCCESSFUL ("the firmware returned an unrecognized
/// error").
pub(super) fn status_of(efi: u64) -> NtStatus {
    match efi {
        status::SUCCESS => NtStatus::SUCCESS,
        status::NOT_FOUND => NtStatus::VARIABLE_NOT_FOUND,
        status::BUFFER_TOO_SMALL => NtStatus::BUFFER_TOO_SMALL,
        status::INVALID_PARAMETER | status::BAD_BUFFER_SIZE => NtStatus::INVALID_PARAMETER,
        status::OUT_OF_RESOURCES => NtStatus::INSUFFICIENT_RESOURCES,
        status::UNSUPPORTED => NtStatus::NOT_IMPLEMENTED,
        status::WRITE_PROTECTED => NtStatus::MEDIA_WRITE_PROTECTED,
        status::ACCESS_DENIED | status::SECURITY_VIOLATION => NtStatus::ACCESS_DENIED,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

/// The checks every call starts with: the firmware's variables are
/// there, the caller holds the privilege enabled.
fn admitted(call: &Call<'_>) -> Result<(), NtStatus> {
    if !platform::firmware_variables() {
        return Err(NtStatus::NOT_IMPLEMENTED);
    }
    if !super::security_calls::effective_privilege(call, SE_SYSTEM_ENVIRONMENT) {
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    Ok(())
}

/// The name (a UNICODE_STRING) and the GUID the caller passed.
fn name_and_guid(call: &Call<'_>, name: u64, guid: u64) -> Result<(Vec<u16>, [u8; 16]), NtStatus> {
    if name == 0 || guid == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let name = call.unicode_string(name)?;
    let mut g = [0u8; 16];
    call.process.read(guid, &mut g).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    Ok((name, g))
}

/// Says a call to the firmware: the `efivar` event always, and a
/// `efi:` line for a write and for a read the firmware failed in a way
/// that is not the caller's (not found and too small are answers).
fn report(
    call: &Call<'_>,
    op: &str,
    name: &[u16],
    guid: &[u8; 16],
    attributes: u32,
    bytes: usize,
    efi: u64,
) {
    let pid = call.process.id;
    let nt = status_of(efi);
    events::emit(
        Category::Firmware,
        "efivar",
        format_args!(
            r#""pid":{pid},"op":"{op}","name":{},"guid":"{}","attributes":{attributes},"bytes":{bytes},"efi":"{}","status":"{:#010x}""#,
            Utf16(name),
            GuidText(guid),
            status::name(efi),
            nt.0
        ),
    );
    let answer = matches!(efi, status::SUCCESS | status::NOT_FOUND | status::BUFFER_TOO_SMALL);
    if op == "get" && answer {
        return;
    }
    let what = match op {
        "set" if bytes == 0 => "deletes",
        "set" => "sets",
        _ => "reads",
    };
    if efi == status::SUCCESS {
        crate::info!(
            "efi: pid {pid} {what} {} {} ({bytes} bytes, attributes {attributes:#x})",
            Utf16(name),
            GuidText(guid)
        );
    } else {
        crate::warn!(
            "efi: pid {pid} {what} {} {} ({bytes} bytes, attributes {attributes:#x}): {} ({:#010x})",
            Utf16(name),
            GuidText(guid),
            status::name(efi),
            nt.0
        );
    }
}

/// NtQuerySystemEnvironmentValueEx(Name, VendorGuid, Value, *ValueLength,
/// *Attributes): the variable's value into Value, its length into
/// *ValueLength (the length it needs, with STATUS_BUFFER_TOO_SMALL, when
/// Value is too small), its attributes into *Attributes if given.
pub(super) fn nt_query_system_environment_value_ex(call: &mut Call<'_>) -> NtStatus {
    let (name_ptr, guid_ptr, value, length_ptr, attributes_ptr) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2), arg!(call, 3), arg!(call, 4));
    if let Err(e) = admitted(call) {
        return e;
    }
    let (name, guid) = match name_and_guid(call, name_ptr, guid_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if length_ptr == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    let mut room = [0u8; 4];
    if call.process.read(length_ptr, &mut room).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let room = if value == 0 { 0 } else { u32::from_le_bytes(room) as usize };
    let mut data = Vec::new();
    if data.try_reserve_exact(room.min(MAX_VALUE)).is_err() {
        return NtStatus::NO_MEMORY;
    }
    data.resize(room.min(MAX_VALUE), 0u8);
    let (efi, size, attributes) = platform::get_variable(&name, &guid, &mut data);
    report(call, "get", &name, &guid, attributes, size, efi);
    let status = status_of(efi);
    if status == NtStatus::SUCCESS {
        if call.process.write(value, &data[..size.min(data.len())]).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
        if attributes_ptr != 0 && call.write_u32(attributes_ptr, attributes).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    if matches!(status, NtStatus::SUCCESS | NtStatus::BUFFER_TOO_SMALL)
        && call.write_u32(length_ptr, size as u32).is_err()
    {
        return NtStatus::ACCESS_VIOLATION;
    }
    status
}

/// NtSetSystemEnvironmentValueEx(Name, VendorGuid, Value, ValueLength,
/// Attributes): writes the variable; a length of 0 deletes it.
pub(super) fn nt_set_system_environment_value_ex(call: &mut Call<'_>) -> NtStatus {
    let (name_ptr, guid_ptr, value, length, attributes) = (
        arg!(call, 0),
        arg!(call, 1),
        arg!(call, 2),
        arg!(call, 3) as u32 as usize,
        arg!(call, 4) as u32,
    );
    if let Err(e) = admitted(call) {
        return e;
    }
    let (name, guid) = match name_and_guid(call, name_ptr, guid_ptr) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if length > MAX_VALUE {
        crate::warn!(
            "efi: pid {} sets {} {} with {length} bytes: more than the {MAX_VALUE} one call to the firmware passes",
            call.process.id,
            Utf16(&name),
            GuidText(&guid)
        );
        return NtStatus::INSUFFICIENT_RESOURCES;
    }
    let mut data = Vec::new();
    if data.try_reserve_exact(length).is_err() {
        return NtStatus::NO_MEMORY;
    }
    data.resize(length, 0u8);
    if length != 0 && (value == 0 || call.process.read(value, &mut data).is_err()) {
        return NtStatus::ACCESS_VIOLATION;
    }
    let efi = platform::set_variable(&name, &guid, attributes, &data);
    report(call, "set", &name, &guid, attributes, length, efi);
    status_of(efi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_statuses_become_the_documented_ones() {
        assert_eq!(status_of(status::SUCCESS), NtStatus::SUCCESS);
        assert_eq!(status_of(status::NOT_FOUND), NtStatus::VARIABLE_NOT_FOUND);
        assert_eq!(status_of(status::BUFFER_TOO_SMALL), NtStatus::BUFFER_TOO_SMALL);
        assert_eq!(status_of(status::UNSUPPORTED), NtStatus::NOT_IMPLEMENTED);
        assert_eq!(status_of(status::INVALID_PARAMETER), NtStatus::INVALID_PARAMETER);
        assert_eq!(status_of(status::DEVICE_ERROR), NtStatus::UNSUCCESSFUL);
    }
}
