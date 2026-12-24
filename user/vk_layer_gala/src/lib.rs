//! gala's Vulkan layer, `vk_layer_gala.dll`: `VK_KHR_external_memory_win32`
//! over a software ICD that has not got it.
//!
//! Who asks: gala's Direct3D 11 *is* DXVK (THIRD_PARTY.md), and a
//! Direct3D program that shares a texture between devices -- Word, for
//! the surface its compositor hands Direct2D -- makes DXVK ask the
//! Vulkan device for `VK_KHR_external_memory_win32`. gala's Vulkan is
//! the real Khronos loader over Mesa's lavapipe, and no redistributable
//! software ICD implements that extension on Windows: lavapipe answers
//! the image-format query for an OPAQUE_WIN32_KMT handle `VK_SUCCESS`
//! with `externalMemoryFeatures 0x0` (measured on gala -- success is
//! not support), so DXVK's `canShareImage` refuses the image, writes
//! `VK_KHR_EXTERNAL_MEMORY_WIN32 not supported` to its log, and
//! `OpenSharedResourceGeneric` gives the program `E_INVALIDARG`.
//!
//! The extension is a *Windows* extension, so it is gala's to provide,
//! and a Khronos implicit layer is the mechanism the loader publishes
//! for exactly this: the loader unions a layer's declared
//! `device_extensions` with the drivers' own, so a device extension can
//! come from a layer. `vk_layer_gala.json` declares it and
//! `vk_layer_gala.regseed` names that manifest under
//! `HKLM\SOFTWARE\Khronos\Vulkan\ImplicitLayers`, which gala's loader
//! reads (ARCHITECTURE "Sharing a texture").
//!
//! How the memory is shared, and why it works at all: lavapipe
//! implements `VK_EXT_external_memory_host` unconditionally
//! (`lvp_AllocateMemory`'s first branch takes `pHostPointer` as the
//! allocation's memory, with no size check and no objection to a
//! dedicated allocation; `minImportedHostPointerAlignment` is 4096 and
//! `vkGetMemoryHostPointerPropertiesEXT` answers `memoryTypeBits 1`).
//! So the layer owns the memory and lavapipe borrows it: an *export*
//! allocation becomes a gala section mapped into this process and
//! registered with `\\.\SharedGpuResource` (nt::sharedgpu), whose
//! 32-bit global handle is what `vkGetMemoryWin32HandleKHR` answers; an
//! *import* allocation asks that device for the section the global
//! handle names and maps it. Either way the allocation goes down to
//! lavapipe as `VkImportMemoryHostPointerInfoEXT`, and the two
//! processes' mappings are the same pages.
//!
//! What the layer does *not* do, and why:
//!
//! * Images and buffers are created unchanged. DXVK pushes
//!   `VkExternalMemoryImageCreateInfo` onto the create info, and Mesa
//!   records its handle types without acting on them -- the handle type
//!   matters only when memory is bound, and by then the memory is a
//!   host pointer.
//! * External *semaphores* are not provided. DXVK's `DxvkFence` only
//!   warns (`Exporting semaphores of type 4 not supported by device`)
//!   and degrades to a non-shared fence, which is the
//!   `ID3D11Device5::CreateFence` path and not the texture path. The
//!   keyed mutex Office actually uses is D3DKMT's, which gala
//!   implements (user/gdi32's `keyedmutex`).
//! * `D3DKMTEscape` is left failing. DXVK's creator tests it as
//!   `if (!D3DKMTEscape(&escape)) return;` -- an NTSTATUS, so *success*
//!   makes DXVK skip the legacy path -- and a failing escape is what
//!   sends it down the `\\.\SharedGpuResource` path this layer is the
//!   other half of.
//!
//! Observability: every decision leaves a ledger row. A shared
//! image-format or buffer query that the layer answered leaves a
//! "reached" row with the handle type as its detail; an export or an
//! import leaves one with its global handle; and every way either can
//! fail -- the device not there, the section refused, the registration
//! refused, a handle that is not this process's, a table full, a pNext
//! structure the layer would have dropped -- leaves an "unsupported"
//! row with the status or the structure type, so a texture that is not
//! shared says which step said no. The whole of it is measured by
//! `user/vk_share_test`, whose expected results are real Windows' as
//! far as Windows goes (a current discrete driver reports
//! `externalMemoryFeatures 0x6` and `compatibleHandleTypes 0x4` for an
//! OPAQUE_WIN32_KMT image, which is what this layer reports).
//!
//! The layer also sits under every `vkWaitSemaphores`, and a wait that
//! ends in VK_TIMEOUT leaves a "reached" row with the timeout it was
//! asked for: `wait timed out` with the nanoseconds as its detail, or
//! `wait not done at a zero timeout` for a poll. DXVK treats a timeout
//! of its GPU watchdog as a lost device and releases the command list's
//! resources while the driver still runs it, so the reads that follow
//! see the memory as it was before -- a frame of zeros with no error
//! anywhere a program looks. The row is what says that the wait gave
//! up, and after how long it was asked to (DXVK 3.2's queue race asked
//! for 0 where it meant 5 s; THIRD_PARTY.md, `xtask/src/pins/prebuilt.rs`).

#![no_std]
#![allow(non_snake_case)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use gala_lock::Lock;

// The 32-bit build takes the memory routines, 64-bit division helpers
// and unwind personality from ntrt's x86 runtime (ARCHITECTURE "Plan:
// WOW64").
#[cfg(target_arch = "x86")]
use ntrt as _;

/// DllMain (the entry point our link flags name).
#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup(_instance: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

// The x64 build's memory routines come from gala's ntdll.
#[cfg(not(target_arch = "x86"))]
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
    // MSVC-target unwind tables reference it (gala's ntdll provides it).
    fn __CxxFrameHandler3();
    // The stack probe for frames over a page (ntdll exports it).
    fn __chkstk();
}

/// MSVC-target codegen references this marker symbol directly, so it cannot
/// come from an import.
#[cfg(not(target_arch = "x86"))]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateSection(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
        size: *const i64,
        protect: u32,
        allocation: u32,
        file: usize,
    ) -> u32;
    fn NtMapViewOfSection(
        section: usize,
        process: isize,
        base: *mut *mut c_void,
        zero_bits: usize,
        commit: usize,
        offset: *const i64,
        size: *mut usize,
        inherit: u32,
        allocation: u32,
        protect: u32,
    ) -> u32;
    fn NtUnmapViewOfSection(process: isize, base: *mut c_void) -> u32;
    fn NtClose(h: usize) -> u32;
}

/// OBJECT_ATTRIBUTES, which this DLL only ever passes as a null
/// pointer: it creates sections, which take no name. `object_name` is
/// the one field whose type is another structure, and naming it as the
/// bytes it is keeps that structure out of a DLL that has no use for it
/// (`gala_sharedgpu` has, and names it).
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: usize,
    object_name: *const u8,
    attributes: u32,
    security_descriptor: usize,
    security_quality_of_service: usize,
}

const STATUS_SUCCESS: u32 = 0;
const CURRENT_PROCESS: isize = -1;
const VIEW_SHARE: u32 = 1;
const SECTION_ALL_ACCESS: u32 = 0xf_001f;
const SEC_COMMIT: u32 = 0x800_0000;
const PAGE_READWRITE: u32 = 0x04;

/// GalaRecordMissing's kinds (user/gdi32 names them the same way): a gap
/// the caller is told about, and a row saying a program got this far
/// with an answer only gala can see.
const UNSUPPORTED: u32 = 2;
const REACHED: u32 = 9;

// The loader's own two calls, which resolve gala's recorder below.
#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const u8) -> usize;
    fn GetProcAddress(module: usize, name: *const u8) -> usize;
}

/// `GalaRecordMissing`, as `record` calls it.
type PfnRecordMissing = unsafe extern "system" fn(*const u8, usize, u32, u64) -> u32;

/// gala's recorder, looked up at the first row instead of imported, so
/// that this same binary also loads on a real Windows -- which is how a
/// run here is compared with the one Windows gives (WORKFLOW "Comparing
/// a run with Windows"). On gala the lookup always finds it. 0 is "not
/// looked up yet" and `RECORDER_ABSENT` "there is no recorder": a
/// Windows, not a per-call failure, so the rows are dropped there and
/// what records such a run is the test program's own output.
static RECORDER: AtomicUsize = AtomicUsize::new(0);
const RECORDER_ABSENT: usize = usize::MAX;

/// ntdll's name and the recorder's, NUL-terminated for the loader.
const NTDLL_NAME: &core::ffi::CStr = c"ntdll.dll";
const RECORDER_NAME: &core::ffi::CStr = c"GalaRecordMissing";

/// Writes one row, if there is anywhere to write it to.
fn record(what: &[u8], kind: u32, detail: u64) {
    let mut found = RECORDER.load(Ordering::Acquire);
    if found == 0 {
        // SAFETY: both names are NUL-terminated literals, and the
        // module handle is one this process already holds.
        let address = unsafe {
            let module = GetModuleHandleA(NTDLL_NAME.as_ptr().cast());
            if module == 0 { 0 } else { GetProcAddress(module, RECORDER_NAME.as_ptr().cast()) }
        };
        found = if address == 0 { RECORDER_ABSENT } else { address };
        RECORDER.store(found, Ordering::Release);
    }
    if found == RECORDER_ABSENT {
        return;
    }
    // SAFETY: the address ntdll gave for this very name, called with a
    // valid buffer the service only reads.
    unsafe {
        let write = core::mem::transmute::<usize, PfnRecordMissing>(found);
        write(what.as_ptr(), what.len(), kind, detail);
    }
}

/// A gap: what the layer could not do, and the status or value that says
/// why.
fn unsupported(what: &[u8], detail: u64) {
    record(what, UNSUPPORTED, detail);
}

/// An answer the layer gave, which the caller cannot tell from a
/// measurement of a real driver.
fn reached(what: &[u8], detail: u64) {
    record(what, REACHED, detail);
}

// ---------------------------------------------------------------------
// The Vulkan ABI, transcribed from the pinned Vulkan-Headers (v1.4.341,
// THIRD_PARTY.md): the structure types, the layouts and the flag bits
// this layer reads or writes, and nothing else.
// ---------------------------------------------------------------------

type VkResult = i32;
type VkFlags = u32;

const VK_SUCCESS: VkResult = 0;
const VK_TIMEOUT: VkResult = 2;
const VK_INCOMPLETE: VkResult = 5;
const VK_ERROR_OUT_OF_HOST_MEMORY: VkResult = -1;
const VK_ERROR_INITIALIZATION_FAILED: VkResult = -3;
const VK_ERROR_INVALID_EXTERNAL_HANDLE: VkResult = -1_000_072_003;

const ST_DEVICE_CREATE_INFO: u32 = 3;
const ST_MEMORY_ALLOCATE_INFO: u32 = 5;
const ST_LOADER_INSTANCE_CREATE_INFO: u32 = 47;
const ST_LOADER_DEVICE_CREATE_INFO: u32 = 48;
const ST_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES: u32 = 50;
const ST_PHYSICAL_DEVICE_ID_PROPERTIES: u32 = 1_000_071_004;
const ST_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO: u32 = 1_000_071_000;
const ST_EXTERNAL_IMAGE_FORMAT_PROPERTIES: u32 = 1_000_071_001;
const ST_SEMAPHORE_TYPE_CREATE_INFO: u32 = 1_000_207_002;
const ST_SEMAPHORE_SIGNAL_INFO: u32 = 1_000_207_005;
const ST_EXPORT_SEMAPHORE_CREATE_INFO: u32 = 1_000_077_000;
const ST_EXTERNAL_MEMORY_IMAGE_CREATE_INFO: u32 = 1_000_072_001;
const ST_EXPORT_MEMORY_ALLOCATE_INFO: u32 = 1_000_072_002;
const ST_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR: u32 = 1_000_073_000;
const ST_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR: u32 = 1_000_073_001;
const ST_MEMORY_WIN32_HANDLE_PROPERTIES_KHR: u32 = 1_000_073_002;
const ST_IMPORT_MEMORY_HOST_POINTER_INFO_EXT: u32 = 1_000_178_000;
const ST_MEMORY_DEDICATED_ALLOCATE_INFO: u32 = 1_000_127_001;
const ST_MEMORY_ALLOCATE_FLAGS_INFO: u32 = 1_000_060_000;
const ST_IMAGE_CREATE_INFO: u32 = 14;
const ST_IMAGE_VIEW_CREATE_INFO: u32 = 15;
const ST_IMAGE_VIEW_USAGE_CREATE_INFO: u32 = 1_000_117_002;
const ST_IMAGE_DESCRIPTOR_INFO_EXT: u32 = 1_000_135_001;
const ST_RESOURCE_DESCRIPTOR_INFO_EXT: u32 = 1_000_135_002;

/// `VkDescriptorType`: the ones that name an image, and so ask the image
/// for a usage bit of its own. A `COMBINED_IMAGE_SAMPLER` asks for the
/// same bit a plain sampled image does.
const DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER: u32 = 1;
const DESCRIPTOR_TYPE_SAMPLED_IMAGE: u32 = 2;
const DESCRIPTOR_TYPE_STORAGE_IMAGE: u32 = 3;
const DESCRIPTOR_TYPE_INPUT_ATTACHMENT: u32 = 10;

/// `VkImageUsageFlagBits`: the three bits a descriptor of an image can
/// be built out of.
const IMAGE_USAGE_SAMPLED: VkFlags = 0x4;
const IMAGE_USAGE_STORAGE: VkFlags = 0x8;
const IMAGE_USAGE_INPUT_ATTACHMENT: VkFlags = 0x80;

/// `VkImageCreateFlagBits`: `VK_IMAGE_CREATE_EXTENDED_USAGE_BIT`, which
/// says an image may be viewed with usages its own creation usage does
/// not list, the view's legality resting on the view format's features
/// instead. It legalises exactly the case the descriptor check below
/// names, so a check that did not read it would call a program's right
/// a program's mistake.
const IMAGE_CREATE_EXTENDED_USAGE: VkFlags = 0x100;

/// `VkExternalMemoryHandleTypeFlagBits`: the two Windows handle types a
/// Direct3D runtime shares by, and the host allocation lavapipe takes.
const HANDLE_TYPE_OPAQUE_WIN32: VkFlags = 0x2;
const HANDLE_TYPE_OPAQUE_WIN32_KMT: VkFlags = 0x4;

/// `VkSemaphoreType`: a timeline, which is the only kind of semaphore
/// this layer shares (a binary one is not what a Direct3D hand-over
/// uses).
const SEMAPHORE_TYPE_TIMELINE: u32 = 1;

/// `VkExternalSemaphoreFeatureFlagBits`, the two a shared timeline has.
const SEMAPHORE_FEATURE_EXPORTABLE: VkFlags = 0x1;
const SEMAPHORE_FEATURE_IMPORTABLE: VkFlags = 0x2;

/// The status a fence wait gets when its timeout ran out, which is
/// Vulkan's VK_TIMEOUT and not a failure.
const STATUS_TIMEOUT: u32 = 0x0000_0102;
const HANDLE_TYPE_HOST_ALLOCATION: VkFlags = 0x80;
const HANDLE_TYPE_WIN32_ANY: VkFlags = HANDLE_TYPE_OPAQUE_WIN32 | HANDLE_TYPE_OPAQUE_WIN32_KMT;

/// `VkExternalMemoryFeatureFlagBits`: what a driver that can share says.
/// A current discrete Windows driver reports both for an
/// OPAQUE_WIN32_KMT image (measured), and DXVK's `canShareImage`
/// requires EXPORTABLE.
const FEATURE_EXPORTABLE: VkFlags = 0x2;
const FEATURE_IMPORTABLE: VkFlags = 0x4;

/// `VkLayerFunction::VK_LAYER_LINK_INFO`.
const VK_LAYER_LINK_INFO: u32 = 0;
/// `CURRENT_LOADER_LAYER_INTERFACE_VERSION`, and the negotiation
/// structure's one type.
const LAYER_INTERFACE_VERSION: u32 = 2;
const LAYER_NEGOTIATE_INTERFACE_STRUCT: u32 = 1;

/// The host pointer alignment lavapipe asks for
/// (`minImportedHostPointerAlignment`), which an allocation's size is
/// rounded up to.
const HOST_POINTER_ALIGNMENT: u64 = 4096;

/// `PFN_vkVoidFunction` is a pointer, so every proc-address answer is
/// carried as one: nothing in this layer has to transmute a function to
/// hand one back.
type PfnGetInstanceProcAddr = unsafe extern "system" fn(usize, *const u8) -> usize;
type PfnGetDeviceProcAddr = unsafe extern "system" fn(usize, *const u8) -> usize;

/// The head of a read-only pNext chain: every input structure begins
/// this way (`VkBaseInStructure`).
#[repr(C)]
struct VkBaseInStructure {
    s_type: u32,
    p_next: *const VkBaseInStructure,
}

/// The head of a writable pNext chain (`VkBaseOutStructure`).
#[repr(C)]
struct VkBaseOutStructure {
    s_type: u32,
    p_next: *mut VkBaseOutStructure,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    p_application_info: *const c_void,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const u8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkDeviceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    queue_create_info_count: u32,
    p_queue_create_infos: *const c_void,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const u8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const u8,
    p_enabled_features: *const c_void,
}

#[repr(C)]
struct VkLayerInstanceLink {
    p_next: *mut VkLayerInstanceLink,
    pfn_next_get_instance_proc_addr: usize,
    pfn_next_get_physical_device_proc_addr: usize,
}

/// `VkLayerInstanceCreateInfo`. The union's other members are a loader
/// callback, a pair of callbacks and a flag word; this layer only ever
/// reads and advances `u.pLayerInfo`, the first, and never makes one of
/// these, so naming that member alone is enough.
#[repr(C)]
struct VkLayerInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    function: u32,
    u: *mut VkLayerInstanceLink,
}

#[repr(C)]
struct VkLayerDeviceLink {
    p_next: *mut VkLayerDeviceLink,
    pfn_next_get_instance_proc_addr: usize,
    pfn_next_get_device_proc_addr: usize,
}

#[repr(C)]
struct VkLayerDeviceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    function: u32,
    u: *mut VkLayerDeviceLink,
}

#[repr(C)]
pub struct VkNegotiateLayerInterface {
    s_type: u32,
    p_next: *mut c_void,
    loader_layer_interface_version: u32,
    pfn_get_instance_proc_addr: usize,
    pfn_get_device_proc_addr: usize,
    pfn_get_physical_device_proc_addr: usize,
}

/// `VK_MAX_EXTENSION_NAME_SIZE` is 256.
#[repr(C)]
#[derive(Clone, Copy)]
struct VkExtensionProperties {
    extension_name: [u8; 256],
    spec_version: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkExternalMemoryProperties {
    external_memory_features: VkFlags,
    export_from_imported_handle_types: VkFlags,
    compatible_handle_types: VkFlags,
}

#[repr(C)]
struct VkExternalImageFormatProperties {
    s_type: u32,
    p_next: *mut c_void,
    external_memory_properties: VkExternalMemoryProperties,
}

#[repr(C)]
struct VkPhysicalDeviceExternalImageFormatInfo {
    s_type: u32,
    p_next: *const c_void,
    handle_type: VkFlags,
}

#[repr(C)]
struct VkPhysicalDeviceExternalBufferInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    usage: VkFlags,
    handle_type: VkFlags,
}

#[repr(C)]
struct VkExternalBufferProperties {
    s_type: u32,
    p_next: *mut c_void,
    external_memory_properties: VkExternalMemoryProperties,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    allocation_size: u64,
    memory_type_index: u32,
}

#[repr(C)]
struct VkExportMemoryAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    handle_types: VkFlags,
}

#[repr(C)]
struct VkImportMemoryWin32HandleInfoKHR {
    s_type: u32,
    p_next: *const c_void,
    handle_type: VkFlags,
    handle: usize,
    name: *const u16,
}

#[repr(C)]
struct VkImportMemoryHostPointerInfoEXT {
    s_type: u32,
    p_next: *const c_void,
    handle_type: VkFlags,
    p_host_pointer: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryDedicatedAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    image: u64,
    buffer: u64,
}

/// `VkMemoryAllocateFlagsInfo`: the device mask, and the
/// `VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT` DXVK asks for whenever it
/// allocates. The layer has no use for either and reads neither; it
/// keeps the structure so that the chain it writes instead of the
/// caller's drops nothing the driver was meant to see.
#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryAllocateFlagsInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    device_mask: u32,
}

#[repr(C)]
struct VkMemoryGetWin32HandleInfoKHR {
    s_type: u32,
    p_next: *const c_void,
    memory: u64,
    handle_type: VkFlags,
}

#[repr(C)]
struct VkMemoryWin32HandlePropertiesKHR {
    s_type: u32,
    p_next: *mut c_void,
    memory_type_bits: u32,
}

/// `VkImageCreateInfo`. The layer creates no image and changes none;
/// it reads what a program asked for, because the usage an image was
/// created with is the only thing that says what a descriptor of it can
/// be built from.
#[repr(C)]
struct VkImageCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    image_type: u32,
    format: u32,
    extent: [u32; 3],
    mip_levels: u32,
    array_layers: u32,
    samples: VkFlags,
    tiling: u32,
    usage: VkFlags,
    sharing_mode: u32,
    queue_family_index_count: u32,
    p_queue_family_indices: *const u32,
    initial_layout: u32,
}

/// `VkImageViewCreateInfo`. On the descriptor-heap path this is not a
/// view's own create info but part of a descriptor: the image it names
/// is what the check looks up.
#[repr(C)]
struct VkImageViewCreateInfo {
    s_type: u32,
    p_next: *const VkBaseInStructure,
    flags: VkFlags,
    image: u64,
    view_type: u32,
    format: u32,
    components: [u32; 4],
    subresource_range: [u32; 5],
}

/// `VkImageViewUsageCreateInfo`: the usage a view is for, where a
/// program wants less than the image's own. The spec allows only a
/// subset of what the image was created with, so a bit here that the
/// image has not got is the mistake itself, named in the caller's own
/// terms.
#[repr(C)]
struct VkImageViewUsageCreateInfo {
    s_type: u32,
    p_next: *const VkBaseInStructure,
    usage: VkFlags,
}

/// `VkExternalMemoryImageCreateInfo`: what a program chains onto an
/// image it means to share. The layer acts on none of it -- the handle
/// type matters only when memory is bound, and by then the memory is a
/// host pointer -- but its presence is the one create-time fact that
/// tells a shared texture from a local image of the same shape.
#[repr(C)]
struct VkExternalMemoryImageCreateInfo {
    s_type: u32,
    p_next: *const VkBaseInStructure,
    handle_types: VkFlags,
}

/// `VkImageDescriptorInfoEXT`: a descriptor of an image, which carries
/// the view's create info instead of a `VkImageView` -- the driver
/// creates the view inside the write.
#[repr(C)]
struct VkImageDescriptorInfoEXT {
    s_type: u32,
    p_next: *const c_void,
    p_view: *const VkImageViewCreateInfo,
    layout: u32,
}

/// `VkResourceDescriptorInfoEXT`. `data` is a union of pointers, one per
/// kind of resource, and `descriptor_type` says which; the only kinds
/// this layer reads are the image ones, so it is kept as the pointer it
/// is and cast where the type says it may be.
#[repr(C)]
struct VkResourceDescriptorInfoEXT {
    s_type: u32,
    p_next: *const c_void,
    descriptor_type: u32,
    data: *const c_void,
}

/// `VkHostAddressRangeEXT`: where a descriptor is written. The layer
/// passes it on and reads nothing of it.
#[repr(C)]
struct VkHostAddressRangeEXT {
    address: *mut c_void,
    size: usize,
}

/// The layer's name (the manifest's), and the one device extension it
/// provides.
const LAYER_NAME: &[u8] = b"VK_LAYER_GALA_shared_memory\0";
const EXT_EXTERNAL_MEMORY_WIN32: &[u8] = b"VK_KHR_external_memory_win32\0";
const EXT_EXTERNAL_MEMORY_HOST: &[u8] = b"VK_EXT_external_memory_host\0";
const EXT_EXTERNAL_SEMAPHORE_WIN32: &[u8] = b"VK_KHR_external_semaphore_win32\0";

/// `VK_KHR_EXTERNAL_MEMORY_WIN32_SPEC_VERSION`.
const EXT_EXTERNAL_MEMORY_WIN32_VERSION: u32 = 1;
const EXT_EXTERNAL_SEMAPHORE_WIN32_VERSION: u32 = 1;

// ---------------------------------------------------------------------
// The layer's tables. Fixed size, no allocation: what a program can make
// this DLL hold is bounded, and past a bound the call fails with a row
// that says so rather than growing without end.
// ---------------------------------------------------------------------

const INSTANCES: usize = 4;
const PHYSICAL_DEVICES: usize = 16;
const DEVICES: usize = 8;
/// Shared allocations at once. DXVK makes one per shared texture, and
/// Word's compositor shares a handful of surfaces.
const ALLOCATIONS: usize = 128;
/// The device extensions `vkCreateDevice` can rewrite. DXVK enables
/// about thirty.
const ENABLED_EXTENSIONS: usize = 96;

/// The device extensions this layer provides, which the loader reports
/// in the union a program sees: Windows' external memory, and Windows'
/// external semaphores for the shared timeline a hand-over needs.
const OURS: usize = 2;
/// Images alive at once whose creation usage is written down. A
/// Direct3D program makes one per texture, render target and swapchain
/// image; Word's start-up makes a few hundred. Past the bound the
/// record says so and the images are still the driver's: what is lost
/// is the ability to name one in a descriptor row, which that row says
/// of itself.
const IMAGES: usize = 512;
/// Live images of a refused descriptor's shape that get a row of
/// their own. The aggregate row counts them all; these name them, and
/// past the bound the count is still right while the naming stops.
const SHAPE_ROWS: usize = 8;

/// Distinct descriptor cases the ledger carries. A program draws the
/// same scene every frame, so each case -- a descriptor type over an
/// image usage -- is recorded once and the ledger stays as short as the
/// number of different answers.
const DESCRIPTOR_CASES: usize = 32;

/// Shared timelines a process may hold at once. A Direct3D runtime makes
/// one per shared keyed-mutex texture and one more for every texture it
/// opens, so this is the number of hand-overs in flight.
const SEMAPHORES: usize = 64;

#[derive(Clone, Copy)]
struct InstanceSlot {
    instance: usize,
    gipa: usize,
}

#[derive(Clone, Copy)]
struct PhysicalSlot {
    physical: usize,
    instance: usize,
}

#[derive(Clone, Copy)]
struct DeviceSlot {
    device: usize,
    gdpa: usize,
}

/// One shared allocation: the Vulkan memory lavapipe gave for it, the
/// global handle `\\.\SharedGpuResource` issued, the view this process
/// holds, and whether this process is the one that registered it (only
/// the registrant releases it).
#[derive(Clone, Copy)]
struct AllocationSlot {
    device: usize,
    memory: u64,
    global: u32,
    owner: bool,
    base: usize,
}

/// One image a program created: what it was created with, which is
/// what a descriptor of it can be built out of, and enough of its shape
/// to say which image it is in a ledger row.
#[derive(Clone, Copy)]
struct ImageSlot {
    device: usize,
    image: u64,
    /// Which image of a shape this is, counted over the device's whole
    /// life: a program widens an image by creating another and moving
    /// the contents across, so the order two images of one shape were
    /// created in says which of them the program had finished with.
    seq: u32,
    /// The external handle types the create info chained, and 0 where
    /// it chained none. Non-zero is a texture created to be shared,
    /// which is what DXVK makes of a Direct3D shared surface and of
    /// nothing else.
    external: VkFlags,
    usage: VkFlags,
    /// The create flags, for the one bit of them that decides what a
    /// descriptor the usage does not allow means:
    /// `VK_IMAGE_CREATE_EXTENDED_USAGE_BIT`.
    flags: VkFlags,
    format: u32,
    width: u32,
    height: u32,
}

/// One shared timeline: the semaphore lavapipe gave for it and the
/// global handle of the kernel's fence behind it, with whether this
/// process is the one that made the fence (only the maker lets it go,
/// as with a shared allocation).
#[derive(Clone, Copy)]
struct SemaphoreSlot {
    device: usize,
    semaphore: u64,
    global: u32,
    owner: bool,
}

const NO_INSTANCE: InstanceSlot = InstanceSlot { instance: 0, gipa: 0 };
const NO_PHYSICAL: PhysicalSlot = PhysicalSlot { physical: 0, instance: 0 };
const NO_DEVICE: DeviceSlot = DeviceSlot { device: 0, gdpa: 0 };
const NO_ALLOCATION: AllocationSlot =
    AllocationSlot { device: 0, memory: 0, global: 0, owner: false, base: 0 };
const NO_SEMAPHORE: SemaphoreSlot =
    SemaphoreSlot { device: 0, semaphore: 0, global: 0, owner: false };
const NO_IMAGE: ImageSlot = ImageSlot {
    device: 0,
    image: 0,
    seq: 0,
    external: 0,
    usage: 0,
    flags: 0,
    format: 0,
    width: 0,
    height: 0,
};

struct State {
    instances: [InstanceSlot; INSTANCES],
    physical: [PhysicalSlot; PHYSICAL_DEVICES],
    devices: [DeviceSlot; DEVICES],
    allocations: [AllocationSlot; ALLOCATIONS],
    semaphores: [SemaphoreSlot; SEMAPHORES],
    images: [ImageSlot; IMAGES],
    /// Whether the image table has run out at least once, so that the
    /// row saying so is left once and not once a create.
    images_full: bool,
    /// Whether a descriptor has named an image this layer never saw
    /// created, so that row too is left once.
    image_unknown: bool,
    /// Images created so far, which is where an image's sequence number
    /// comes from. It counts creations and not live images, so a number
    /// is never reused and two rows of one shape can always be ordered.
    images_created: u32,
    descriptor_cases: [u64; DESCRIPTOR_CASES],
}

struct Tables {
    lock: Lock,
    state: UnsafeCell<State>,
}

// SAFETY: `state` is only touched under `lock`.
unsafe impl Sync for Tables {}

static TABLES: Tables = Tables {
    lock: Lock::new(b"vk_layer_gala.dll!the layer's tables"),
    state: UnsafeCell::new(State {
        instances: [NO_INSTANCE; INSTANCES],
        physical: [NO_PHYSICAL; PHYSICAL_DEVICES],
        devices: [NO_DEVICE; DEVICES],
        allocations: [NO_ALLOCATION; ALLOCATIONS],
        semaphores: [NO_SEMAPHORE; SEMAPHORES],
        images: [NO_IMAGE; IMAGES],
        images_full: false,
        image_unknown: false,
        images_created: 0,
        descriptor_cases: [0; DESCRIPTOR_CASES],
    }),
};

/// Runs `f` over the tables under the lock. Nothing it reaches calls
/// into Vulkan, into a program or into a waiting system call (gala_lock's
/// rule).
fn with_tables<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let _held = TABLES.lock.hold();
    // SAFETY: the lock is held for the whole of `f`, and `State` is
    // reached no other way.
    let state = unsafe { &mut *TABLES.state.get() };
    f(state)
}

/// One request to the device: the input bytes in, the output bytes out.
/// The plumbing is `gala_sharedgpu`, shared with gdi32; the row that
/// says this DLL found no such device is this DLL's own, and it is left
/// once rather than per call, because an absent device is a boot without
/// it and not something a retry changes.
fn control(code: u32, input: &[u8], output: &mut [u8]) -> Result<(), u32> {
    match gala_sharedgpu::control(code, input, output) {
        Ok(_) => Ok(()),
        Err(status) => {
            if status == gala_sharedgpu::STATUS_OBJECT_NAME_NOT_FOUND {
                static SAID: AtomicBool = AtomicBool::new(false);
                if !SAID.swap(true, Ordering::Relaxed) {
                    unsupported(b"vk_layer_gala.dll!no shared gpu device", u64::from(status));
                }
            }
            Err(status)
        }
    }
}

// ---------------------------------------------------------------------
// Sections: the memory a shared allocation is made of.
// ---------------------------------------------------------------------

/// A section mapped into this process.
struct Mapping {
    base: usize,
}

/// Creates a section of `size` bytes and maps it. The handle is given
/// back with it: the caller registers the section by that handle and
/// then closes it.
fn create_section(size: u64) -> Result<(usize, Mapping), u32> {
    let maximum = size as i64;
    let mut section = 0usize;
    // SAFETY: valid out pointer; a pagefile-backed section (no file).
    let status = unsafe {
        NtCreateSection(
            &mut section,
            SECTION_ALL_ACCESS,
            core::ptr::null(),
            &maximum,
            PAGE_READWRITE,
            SEC_COMMIT,
            0,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    match map_section(section) {
        Ok(mapping) => Ok((section, mapping)),
        Err(status) => {
            // SAFETY: a handle this call opened.
            unsafe { NtClose(section) };
            Err(status)
        }
    }
}

/// Maps the whole of a section into this process, read-write.
fn map_section(section: usize) -> Result<Mapping, u32> {
    let mut at: *mut c_void = core::ptr::null_mut();
    let mut size = 0usize;
    // SAFETY: valid in and out pointers; size 0 maps the whole section.
    let status = unsafe {
        NtMapViewOfSection(
            section,
            CURRENT_PROCESS,
            &mut at,
            0,
            0,
            core::ptr::null(),
            &mut size,
            VIEW_SHARE,
            0,
            PAGE_READWRITE,
        )
    };
    if status != STATUS_SUCCESS { Err(status) } else { Ok(Mapping { base: at as usize }) }
}

/// Gives a view back.
fn unmap(base: usize) {
    if base != 0 {
        // SAFETY: a view this DLL mapped and has not unmapped.
        unsafe { NtUnmapViewOfSection(CURRENT_PROCESS, base as *mut c_void) };
    }
}

/// Registers a section and answers the global handle the kernel issued.
fn register(section: usize) -> Result<u32, u32> {
    let input = (section as u64).to_le_bytes();
    let mut output = [0u8; 4];
    control(gala_sharedgpu::IOCTL_REGISTER, &input, &mut output)?;
    Ok(u32::from_le_bytes(output))
}

/// Asks for the section a global handle names.
fn section_of(global: u32) -> Result<usize, u32> {
    let input = global.to_le_bytes();
    let mut output = [0u8; 8];
    control(gala_sharedgpu::IOCTL_SECTION, &input, &mut output)?;
    Ok(u64::from_le_bytes(output) as usize)
}

/// Lets a registration go (the registrant's to call, not an importer's).
fn release(global: u32) {
    let input = global.to_le_bytes();
    if let Err(status) = control(gala_sharedgpu::IOCTL_RELEASE, &input, &mut []) {
        unsupported(b"vk_layer_gala.dll!release refused", u64::from(status));
    }
}

// ---------------------------------------------------------------------
// Names and pNext chains.
// ---------------------------------------------------------------------

/// A NUL-terminated name, copied into a buffer of its own: every Vulkan
/// entry point and extension name fits.
struct Name {
    bytes: [u8; 128],
    length: usize,
}

impl Name {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

/// Reads a NUL-terminated name. None for a null pointer or a name longer
/// than any Vulkan name is.
fn read_name(p: *const u8) -> Option<Name> {
    if p.is_null() {
        return None;
    }
    let mut name = Name { bytes: [0; 128], length: 0 };
    while name.length < name.bytes.len() {
        // SAFETY: the caller's NUL-terminated string, read one byte at a
        // time up to its NUL.
        let byte = unsafe { *p.add(name.length) };
        if byte == 0 {
            return Some(name);
        }
        name.bytes[name.length] = byte;
        name.length += 1;
    }
    None
}

/// Whether a NUL-terminated name is `literal` (which carries its own
/// NUL).
fn name_is(p: *const u8, literal: &[u8]) -> bool {
    match read_name(p) {
        Some(name) => name.as_slice() == &literal[..literal.len() - 1],
        None => false,
    }
}

/// The first structure of type `s_type` in a read-only pNext chain.
fn find_in(mut next: *const VkBaseInStructure, s_type: u32) -> *const VkBaseInStructure {
    while !next.is_null() {
        // SAFETY: a pNext chain the caller built, whose every element
        // begins with VkBaseInStructure.
        let node = unsafe { &*next };
        if node.s_type == s_type {
            return next;
        }
        next = node.p_next;
    }
    core::ptr::null()
}

/// How many structures a read-only pNext chain holds: a detail for a
/// row about a chain this layer could not carry over whole.
fn chain_len(mut next: *const VkBaseInStructure) -> u64 {
    let mut n = 0;
    while !next.is_null() {
        // SAFETY: as `find_in`.
        next = unsafe { (*next).p_next };
        n += 1;
    }
    n
}

/// The first structure of type `s_type` in a writable pNext chain.
fn find_out(mut next: *mut VkBaseOutStructure, s_type: u32) -> *mut VkBaseOutStructure {
    while !next.is_null() {
        // SAFETY: as `find_in`, for the output chain.
        let node = unsafe { &mut *next };
        if node.s_type == s_type {
            return next;
        }
        next = node.p_next;
    }
    core::ptr::null_mut()
}

/// The pNext of a structure whose head this layer knows (every input
/// structure's first two members are `VkBaseInStructure`'s).
fn chain_of<T>(p: *const T) -> *const VkBaseInStructure {
    if p.is_null() {
        return core::ptr::null();
    }
    // SAFETY: `T` is a Vulkan input structure, so its first two members
    // are a structure type and a pNext pointer.
    unsafe { (*p.cast::<VkBaseInStructure>()).p_next }
}

/// What a driver that can share an OPAQUE_WIN32 or OPAQUE_WIN32_KMT
/// handle of this type reports (a current discrete Windows driver's
/// numbers, measured).
fn shareable(handle_type: VkFlags) -> VkExternalMemoryProperties {
    VkExternalMemoryProperties {
        external_memory_features: FEATURE_EXPORTABLE | FEATURE_IMPORTABLE,
        export_from_imported_handle_types: handle_type,
        compatible_handle_types: handle_type,
    }
}

// ---------------------------------------------------------------------
// The chain down: the next layer's (or the driver's) entry points.
// ---------------------------------------------------------------------

/// Reads an address the next `vkGetInstanceProcAddr` or
/// `vkGetDeviceProcAddr` answered for this very name as the function it
/// is.
///
/// # Safety
///
/// `address` must be what the next link answered for a name whose
/// signature is `F`, and `F` must be a function pointer.
unsafe fn typed<F: Copy>(address: usize) -> F {
    // SAFETY: the caller promises `F` is the signature of the function
    // at `address`; a function pointer is pointer-sized.
    unsafe { core::mem::transmute_copy(&address) }
}

/// The next link's `vkGetInstanceProcAddr` for an instance this layer
/// created.
fn instance_down(instance: usize) -> Option<usize> {
    with_tables(|state| {
        state.instances.iter().find(|s| s.instance == instance && s.gipa != 0).map(|s| s.gipa)
    })
}

/// The next link's `vkGetDeviceProcAddr` for a device this layer
/// created.
fn device_down(device: usize) -> Option<usize> {
    with_tables(|state| {
        state.devices.iter().find(|s| s.device == device && s.gdpa != 0).map(|s| s.gdpa)
    })
}

/// The instance a physical device belongs to (recorded by
/// `vkEnumeratePhysicalDevices`), and that instance's
/// `vkGetInstanceProcAddr`. When only one instance exists the physical
/// device is its, which is the usual case and also the answer when a
/// program got its physical devices some other way.
fn physical_down(physical: usize) -> Option<(usize, usize)> {
    let found = with_tables(|state| {
        if let Some(slot) = state.physical.iter().find(|s| s.physical == physical) {
            let instance = slot.instance;
            let gipa = state
                .instances
                .iter()
                .find(|s| s.instance == instance)
                .map(|s| s.gipa)
                .unwrap_or(0);
            return Some((instance, gipa, true));
        }
        let mut only = None;
        for slot in state.instances.iter().filter(|s| s.instance != 0) {
            if only.is_some() {
                return None;
            }
            only = Some((slot.instance, slot.gipa, false));
        }
        only
    });
    match found {
        Some((_, 0, _)) | None => {
            unsupported(b"vk_layer_gala.dll!physical device unknown", physical as u64);
            None
        }
        Some((instance, gipa, known)) => {
            if !known {
                reached(b"vk_layer_gala.dll!physical device assumed", instance as u64);
            }
            Some((instance, gipa))
        }
    }
}

/// An instance-level function of the next link, by the name the caller
/// used.
fn instance_proc(gipa: usize, instance: usize, name: &[u8]) -> usize {
    // SAFETY: the address came from a layer link the loader gave us.
    let get: PfnGetInstanceProcAddr = unsafe { typed(gipa) };
    // SAFETY: a NUL-terminated name that outlives the call.
    unsafe { get(instance, name.as_ptr()) }
}

/// A device-level function of the next link.
fn device_proc(gdpa: usize, device: usize, name: &[u8]) -> usize {
    // SAFETY: the address came from a layer link the loader gave us.
    let get: PfnGetDeviceProcAddr = unsafe { typed(gdpa) };
    // SAFETY: a NUL-terminated name that outlives the call.
    unsafe { get(device, name.as_ptr()) }
}

// ---------------------------------------------------------------------
// The loader's negotiation and the two proc-address entry points.
// ---------------------------------------------------------------------

/// `vkNegotiateLoaderLayerInterfaceVersion`: the one symbol the loader
/// looks up in a layer built to interface version 2. It answers the
/// version it speaks and the two proc-address functions the loader
/// chains through; the physical-device one is not needed, because every
/// physical-device function this layer intercepts is reachable through
/// `vkGetInstanceProcAddr`.
#[unsafe(no_mangle)]
pub extern "system" fn vkNegotiateLoaderLayerInterfaceVersion(
    version: *mut VkNegotiateLayerInterface,
) -> VkResult {
    if version.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the loader's structure, which it has filled with the
    // version it speaks.
    let v = unsafe { &mut *version };
    if v.s_type != LAYER_NEGOTIATE_INTERFACE_STRUCT {
        unsupported(b"vk_layer_gala.dll!negotiation structure", u64::from(v.s_type));
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if v.loader_layer_interface_version > LAYER_INTERFACE_VERSION {
        v.loader_layer_interface_version = LAYER_INTERFACE_VERSION;
    }
    v.pfn_get_instance_proc_addr = vkGetInstanceProcAddr as *const () as usize;
    v.pfn_get_device_proc_addr = vkGetDeviceProcAddr as *const () as usize;
    v.pfn_get_physical_device_proc_addr = 0;
    reached(b"vk_layer_gala.dll!layer negotiated", u64::from(v.loader_layer_interface_version));
    VK_SUCCESS
}

/// The functions this layer answers for itself. A device-level name is
/// here too: the loader's trampoline asks `vkGetInstanceProcAddr` for
/// device functions as well.
fn hook(name: &[u8], device_only: bool) -> usize {
    let device = match name {
        b"vkGetDeviceProcAddr" => vkGetDeviceProcAddr as *const () as usize,
        b"vkDestroyDevice" => vkDestroyDevice as *const () as usize,
        b"vkAllocateMemory" => vkAllocateMemory as *const () as usize,
        b"vkFreeMemory" => vkFreeMemory as *const () as usize,
        b"vkCreateImage" => vkCreateImage as *const () as usize,
        b"vkDestroyImage" => vkDestroyImage as *const () as usize,
        b"vkWriteResourceDescriptorsEXT" => vkWriteResourceDescriptorsEXT as *const () as usize,
        b"vkCreateSemaphore" => vkCreateSemaphore as *const () as usize,
        b"vkDestroySemaphore" => vkDestroySemaphore as *const () as usize,
        b"vkGetSemaphoreCounterValue" => vkGetSemaphoreCounterValue as *const () as usize,
        b"vkGetSemaphoreCounterValueKHR" => vkGetSemaphoreCounterValueKHR as *const () as usize,
        b"vkSignalSemaphore" => vkSignalSemaphore as *const () as usize,
        b"vkSignalSemaphoreKHR" => vkSignalSemaphoreKHR as *const () as usize,
        b"vkWaitSemaphores" => vkWaitSemaphores as *const () as usize,
        b"vkWaitSemaphoresKHR" => vkWaitSemaphoresKHR as *const () as usize,
        b"vkGetSemaphoreWin32HandleKHR" => vkGetSemaphoreWin32HandleKHR as *const () as usize,
        b"vkImportSemaphoreWin32HandleKHR" => vkImportSemaphoreWin32HandleKHR as *const () as usize,
        b"vkGetMemoryWin32HandleKHR" => vkGetMemoryWin32HandleKHR as *const () as usize,
        b"vkGetMemoryWin32HandlePropertiesKHR" => {
            vkGetMemoryWin32HandlePropertiesKHR as *const () as usize
        }
        _ => 0,
    };
    if device != 0 || device_only {
        return device;
    }
    match name {
        b"vkGetInstanceProcAddr" => vkGetInstanceProcAddr as *const () as usize,
        b"vkCreateInstance" => vkCreateInstance as *const () as usize,
        b"vkDestroyInstance" => vkDestroyInstance as *const () as usize,
        b"vkEnumeratePhysicalDevices" => vkEnumeratePhysicalDevices as *const () as usize,
        b"vkCreateDevice" => vkCreateDevice as *const () as usize,
        b"vkEnumerateDeviceExtensionProperties" => {
            vkEnumerateDeviceExtensionProperties as *const () as usize
        }
        b"vkGetPhysicalDeviceImageFormatProperties2" => {
            vkGetPhysicalDeviceImageFormatProperties2 as *const () as usize
        }
        b"vkGetPhysicalDeviceImageFormatProperties2KHR" => {
            vkGetPhysicalDeviceImageFormatProperties2KHR as *const () as usize
        }
        b"vkGetPhysicalDeviceExternalBufferProperties" => {
            vkGetPhysicalDeviceExternalBufferProperties as *const () as usize
        }
        b"vkGetPhysicalDeviceExternalBufferPropertiesKHR" => {
            vkGetPhysicalDeviceExternalBufferPropertiesKHR as *const () as usize
        }
        b"vkGetPhysicalDeviceExternalSemaphoreProperties" => {
            vkGetPhysicalDeviceExternalSemaphoreProperties as *const () as usize
        }
        b"vkGetPhysicalDeviceExternalSemaphorePropertiesKHR" => {
            vkGetPhysicalDeviceExternalSemaphorePropertiesKHR as *const () as usize
        }
        b"vkGetPhysicalDeviceProperties2" => vkGetPhysicalDeviceProperties2 as *const () as usize,
        b"vkGetPhysicalDeviceProperties2KHR" => {
            vkGetPhysicalDeviceProperties2KHR as *const () as usize
        }
        _ => 0,
    }
}

/// `vkGetInstanceProcAddr`: this layer's own functions, and everything
/// else from the next link.
#[unsafe(no_mangle)]
pub extern "system" fn vkGetInstanceProcAddr(instance: usize, name: *const u8) -> usize {
    let Some(read) = read_name(name) else {
        return 0;
    };
    let mine = hook(read.as_slice(), false);
    if mine != 0 {
        return mine;
    }
    match instance_down(instance) {
        Some(gipa) => instance_proc(gipa, instance, read.bytes.as_slice()),
        None => 0,
    }
}

/// `vkGetDeviceProcAddr`: this layer's own device functions, and
/// everything else from the next link.
#[unsafe(no_mangle)]
pub extern "system" fn vkGetDeviceProcAddr(device: usize, name: *const u8) -> usize {
    let Some(read) = read_name(name) else {
        return 0;
    };
    let mine = hook(read.as_slice(), true);
    if mine != 0 {
        // Every device function this layer answers for is either core
        // Vulkan, which every driver has, or the extension this layer
        // provides itself -- save one. The descriptor write belongs to
        // an extension of the driver's, and a layer that answered for
        // it where the driver has not got it would tell a program the
        // extension was there. So that name is answered only when the
        // next link answers it too.
        if read.as_slice() == DESCRIPTOR_WRITE {
            let Some(gdpa) = device_down(device) else {
                return 0;
            };
            if device_proc(gdpa, device, read.bytes.as_slice()) == 0 {
                return 0;
            }
        }
        return mine;
    }
    match device_down(device) {
        Some(gdpa) => device_proc(gdpa, device, read.bytes.as_slice()),
        None => 0,
    }
}

// ---------------------------------------------------------------------
// Instances and devices: the chain, and the extension rewrite.
// ---------------------------------------------------------------------

/// `vkCreateInstance`: takes the next link out of the chain (the loader
/// requires the chain be advanced before the call goes down), creates
/// the instance and remembers how to reach the next link for it.
extern "system" fn vkCreateInstance(
    create_info: *const VkInstanceCreateInfo,
    allocator: *const c_void,
    instance: *mut usize,
) -> VkResult {
    let chain = find_in(chain_of(create_info), ST_LOADER_INSTANCE_CREATE_INFO)
        as *mut VkLayerInstanceCreateInfo;
    let gipa;
    let mut found = core::ptr::null_mut::<VkLayerInstanceCreateInfo>();
    let mut at = chain;
    while !at.is_null() {
        // SAFETY: a loader structure in the create info's chain.
        let node = unsafe { &mut *at };
        if node.function == VK_LAYER_LINK_INFO && !node.u.is_null() {
            found = at;
            break;
        }
        at = find_in(node.p_next.cast(), ST_LOADER_INSTANCE_CREATE_INFO)
            as *mut VkLayerInstanceCreateInfo;
    }
    if found.is_null() {
        unsupported(b"vk_layer_gala.dll!no instance layer link", 0);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the loader's structure and the link it points at.
    unsafe {
        let link = (*found).u;
        gipa = (*link).pfn_next_get_instance_proc_addr;
        // The next layer down reads its own link from the same place.
        (*found).u = (*link).p_next;
    }
    if gipa == 0 {
        unsupported(b"vk_layer_gala.dll!no instance layer link", 1);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let down = instance_proc(gipa, 0, b"vkCreateInstance\0");
    if down == 0 {
        unsupported(b"vk_layer_gala.dll!no vkCreateInstance below", 0);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type PfnCreateInstance = unsafe extern "system" fn(
        *const VkInstanceCreateInfo,
        *const c_void,
        *mut usize,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let create: PfnCreateInstance = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    let result = unsafe { create(create_info, allocator, instance) };
    if result != VK_SUCCESS {
        return result;
    }
    // SAFETY: a successful vkCreateInstance filled it.
    let created = unsafe { *instance };
    let room = with_tables(|state| match state.instances.iter_mut().find(|s| s.instance == 0) {
        Some(slot) => {
            *slot = InstanceSlot { instance: created, gipa };
            true
        }
        None => false,
    });
    if !room {
        // Without a slot the layer cannot reach the next link for this
        // instance, which would make every later call answer nothing.
        unsupported(b"vk_layer_gala.dll!instance table full", INSTANCES as u64);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    VK_SUCCESS
}

/// `vkDestroyInstance`: the instance goes, and with it the physical
/// devices recorded for it.
extern "system" fn vkDestroyInstance(instance: usize, allocator: *const c_void) {
    let Some(gipa) = instance_down(instance) else {
        return;
    };
    let down = instance_proc(gipa, instance, b"vkDestroyInstance\0");
    if down != 0 {
        type PfnDestroyInstance = unsafe extern "system" fn(usize, *const c_void);
        // SAFETY: the next link answered for this very name.
        let destroy: PfnDestroyInstance = unsafe { typed(down) };
        // SAFETY: the caller's arguments, passed on unchanged.
        unsafe { destroy(instance, allocator) };
    }
    with_tables(|state| {
        for slot in state.instances.iter_mut().filter(|s| s.instance == instance) {
            *slot = NO_INSTANCE;
        }
        for slot in state.physical.iter_mut().filter(|s| s.instance == instance) {
            *slot = NO_PHYSICAL;
        }
    });
}

/// `vkEnumeratePhysicalDevices`: the answer is the next link's; what the
/// layer keeps is which instance each physical device belongs to, so
/// that a physical-device call can be sent down the right chain.
extern "system" fn vkEnumeratePhysicalDevices(
    instance: usize,
    count: *mut u32,
    devices: *mut usize,
) -> VkResult {
    let Some(gipa) = instance_down(instance) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = instance_proc(gipa, instance, b"vkEnumeratePhysicalDevices\0");
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(usize, *mut u32, *mut usize) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let enumerate: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    let result = unsafe { enumerate(instance, count, devices) };
    if devices.is_null() || count.is_null() {
        return result;
    }
    if result != VK_SUCCESS && result != VK_INCOMPLETE {
        return result;
    }
    // SAFETY: a successful call filled `count` with how many it wrote.
    let written = unsafe { *count } as usize;
    for i in 0..written {
        // SAFETY: `devices` holds `written` handles.
        let physical = unsafe { *devices.add(i) };
        with_tables(|state| {
            if state.physical.iter().any(|s| s.physical == physical) {
                return;
            }
            if let Some(slot) = state.physical.iter_mut().find(|s| s.physical == 0) {
                *slot = PhysicalSlot { physical, instance };
            } else {
                unsupported(
                    b"vk_layer_gala.dll!physical device table full",
                    PHYSICAL_DEVICES as u64,
                );
            }
        });
    }
    result
}

/// `vkCreateDevice`: the extension list is rewritten on the way down --
/// `VK_KHR_external_memory_win32` is taken out, because the driver has
/// not got it and the device would not be created, and
/// `VK_EXT_external_memory_host` is put in, because the driver has it
/// and the caller does not know to ask.
extern "system" fn vkCreateDevice(
    physical: usize,
    create_info: *const VkDeviceCreateInfo,
    allocator: *const c_void,
    device: *mut usize,
) -> VkResult {
    let gipa;
    let gdpa;
    let mut found = core::ptr::null_mut::<VkLayerDeviceCreateInfo>();
    let mut at = find_in(chain_of(create_info), ST_LOADER_DEVICE_CREATE_INFO)
        as *mut VkLayerDeviceCreateInfo;
    while !at.is_null() {
        // SAFETY: a loader structure in the create info's chain.
        let node = unsafe { &mut *at };
        if node.function == VK_LAYER_LINK_INFO && !node.u.is_null() {
            found = at;
            break;
        }
        at = find_in(node.p_next.cast(), ST_LOADER_DEVICE_CREATE_INFO)
            as *mut VkLayerDeviceCreateInfo;
    }
    if found.is_null() {
        unsupported(b"vk_layer_gala.dll!no device layer link", 0);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: the loader's structure and the link it points at.
    unsafe {
        let link = (*found).u;
        gipa = (*link).pfn_next_get_instance_proc_addr;
        gdpa = (*link).pfn_next_get_device_proc_addr;
        (*found).u = (*link).p_next;
    }
    if gipa == 0 || gdpa == 0 {
        unsupported(b"vk_layer_gala.dll!no device layer link", 1);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Some((instance, _)) = physical_down(physical) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = instance_proc(gipa, instance, b"vkCreateDevice\0");
    if down == 0 {
        unsupported(b"vk_layer_gala.dll!no vkCreateDevice below", 0);
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type PfnCreateDevice = unsafe extern "system" fn(
        usize,
        *const VkDeviceCreateInfo,
        *const c_void,
        *mut usize,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let create: PfnCreateDevice = unsafe { typed(down) };

    // SAFETY: the caller's create info.
    let asked = unsafe { &*create_info };
    let mut names = [core::ptr::null::<u8>(); ENABLED_EXTENSIONS];
    let mut n = 0usize;
    let mut host_asked = false;
    let mut overflow = asked.enabled_extension_count as usize >= names.len();
    if !overflow {
        for i in 0..asked.enabled_extension_count as usize {
            // SAFETY: the caller's array of that many names.
            let p = unsafe { *asked.pp_enabled_extension_names.add(i) };
            if name_is(p, EXT_EXTERNAL_MEMORY_WIN32) || name_is(p, EXT_EXTERNAL_SEMAPHORE_WIN32) {
                continue;
            }
            if name_is(p, EXT_EXTERNAL_MEMORY_HOST) {
                host_asked = true;
            }
            names[n] = p;
            n += 1;
        }
        if !host_asked {
            if n < names.len() {
                names[n] = EXT_EXTERNAL_MEMORY_HOST.as_ptr();
                n += 1;
            } else {
                overflow = true;
            }
        }
    }
    let result = if overflow {
        // The rewrite is what makes sharing work; without it the device
        // is still a device, so the call goes down as it came.
        unsupported(
            b"vk_layer_gala.dll!extension list too long",
            u64::from(asked.enabled_extension_count),
        );
        // SAFETY: the caller's arguments, passed on unchanged.
        unsafe { create(physical, create_info, allocator, device) }
    } else {
        let mut rewritten = *asked;
        rewritten.s_type = ST_DEVICE_CREATE_INFO;
        rewritten.enabled_extension_count = n as u32;
        rewritten.pp_enabled_extension_names = names.as_ptr();
        // SAFETY: the caller's arguments with an extension list of this
        // call's own, which outlives the call.
        unsafe { create(physical, &rewritten, allocator, device) }
    };
    if result != VK_SUCCESS {
        return result;
    }
    // SAFETY: a successful vkCreateDevice filled it.
    let created = unsafe { *device };
    let room = with_tables(|state| match state.devices.iter_mut().find(|s| s.device == 0) {
        Some(slot) => {
            *slot = DeviceSlot { device: created, gdpa };
            true
        }
        None => false,
    });
    if !room {
        unsupported(b"vk_layer_gala.dll!device table full", DEVICES as u64);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    reached(b"vk_layer_gala.dll!device created", u64::from(n as u32));
    VK_SUCCESS
}

/// `vkDestroyDevice`: the device goes, and so does every shared
/// allocation still recorded for it (a program that leaks one would
/// otherwise leak this process's view of it too).
extern "system" fn vkDestroyDevice(device: usize, allocator: *const c_void) {
    let Some(gdpa) = device_down(device) else {
        return;
    };
    let down = device_proc(gdpa, device, b"vkDestroyDevice\0");
    if down != 0 {
        type PfnDestroyDevice = unsafe extern "system" fn(usize, *const c_void);
        // SAFETY: the next link answered for this very name.
        let destroy: PfnDestroyDevice = unsafe { typed(down) };
        // SAFETY: the caller's arguments, passed on unchanged.
        unsafe { destroy(device, allocator) };
    }
    let mut left = [NO_ALLOCATION; ALLOCATIONS];
    let mut count = 0usize;
    with_tables(|state| {
        for slot in state.allocations.iter_mut().filter(|s| s.device == device) {
            left[count] = *slot;
            count += 1;
            *slot = NO_ALLOCATION;
        }
        for slot in state.devices.iter_mut().filter(|s| s.device == device) {
            *slot = NO_DEVICE;
        }
        // The image records are records and nothing else: an image that
        // outlived its device is the program's business, and keeping
        // its row would only make a later image's handle read as it.
        for slot in state.images.iter_mut().filter(|s| s.device == device) {
            *slot = NO_IMAGE;
        }
    });
    for slot in left.iter().take(count) {
        unsupported(b"vk_layer_gala.dll!shared memory outlived its device", u64::from(slot.global));
        unmap(slot.base);
        if slot.owner {
            release(slot.global);
        }
    }
}

// ---------------------------------------------------------------------
// The extension's own answers: what the device can share.
// ---------------------------------------------------------------------

/// `vkEnumerateDeviceExtensionProperties`: the driver's list, with
/// `VK_KHR_external_memory_win32` after it. The loader also unions a
/// layer's declared `device_extensions` with the drivers', so a program
/// may see the name from either; a name set takes it once.
extern "system" fn vkEnumerateDeviceExtensionProperties(
    physical: usize,
    layer_name: *const u8,
    count: *mut u32,
    properties: *mut VkExtensionProperties,
) -> VkResult {
    let mut ours = [VkExtensionProperties { extension_name: [0; 256], spec_version: 0 }; OURS];
    for (entry, (bytes, version)) in ours.iter_mut().zip([
        (EXT_EXTERNAL_MEMORY_WIN32, EXT_EXTERNAL_MEMORY_WIN32_VERSION),
        (EXT_EXTERNAL_SEMAPHORE_WIN32, EXT_EXTERNAL_SEMAPHORE_WIN32_VERSION),
    ]) {
        entry.extension_name[..bytes.len()].copy_from_slice(bytes);
        entry.spec_version = version;
    }

    if count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // Asked for this layer's own list: the one extension it provides,
    // and no driver's.
    if name_is(layer_name, LAYER_NAME) {
        if properties.is_null() {
            // SAFETY: the caller's output.
            unsafe { *count = OURS as u32 };
            return VK_SUCCESS;
        }
        // SAFETY: the caller's output.
        let room = (unsafe { *count } as usize).min(OURS);
        // SAFETY: the caller's array of at least that many entries.
        unsafe {
            core::ptr::copy_nonoverlapping(ours.as_ptr(), properties, room);
            *count = room as u32;
        }
        if room < OURS { VK_INCOMPLETE } else { VK_SUCCESS }
    } else {
        device_extension_properties(physical, layer_name, count, properties, &ours)
    }
}

/// The driver's list with this layer's entries after it, which is what
/// `vkEnumerateDeviceExtensionProperties` answers when no layer is
/// named.
fn device_extension_properties(
    physical: usize,
    layer_name: *const u8,
    count: *mut u32,
    properties: *mut VkExtensionProperties,
    ours: &[VkExtensionProperties; OURS],
) -> VkResult {
    let Some((instance, gipa)) = physical_down(physical) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = instance_proc(gipa, instance, b"vkEnumerateDeviceExtensionProperties\0");
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const u8,
        *mut u32,
        *mut VkExtensionProperties,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let enumerate: Pfn = unsafe { typed(down) };

    // Another layer's list is that layer's business.
    if !layer_name.is_null() {
        // SAFETY: the caller's arguments, passed on unchanged.
        return unsafe { enumerate(physical, layer_name, count, properties) };
    }

    if properties.is_null() {
        let mut theirs = 0u32;
        // SAFETY: a count-only call.
        let result = unsafe { enumerate(physical, layer_name, &mut theirs, core::ptr::null_mut()) };
        if result != VK_SUCCESS {
            return result;
        }
        // SAFETY: the caller's output.
        unsafe { *count = theirs + OURS as u32 };
        return VK_SUCCESS;
    }

    // SAFETY: the caller's output, which says how much room there is.
    let room = unsafe { *count } as usize;
    if room <= OURS {
        // Not even room for this layer's own entries: the caller is told
        // there is more, as a short buffer is told anywhere else.
        // SAFETY: the caller's array of that many entries.
        unsafe {
            core::ptr::copy_nonoverlapping(ours.as_ptr(), properties, room);
            *count = room as u32;
        }
        return VK_INCOMPLETE;
    }
    let mut theirs = (room - OURS) as u32;
    // SAFETY: the caller's array, OURS entries of which are kept back.
    let result = unsafe { enumerate(physical, layer_name, &mut theirs, properties) };
    if result != VK_SUCCESS && result != VK_INCOMPLETE {
        return result;
    }
    // SAFETY: `theirs` is at most `room - OURS`, so these entries are in
    // range.
    unsafe {
        core::ptr::copy_nonoverlapping(ours.as_ptr(), properties.add(theirs as usize), OURS);
        *count = theirs + OURS as u32;
    }
    result
}

/// The shared answer of both `vkGetPhysicalDeviceImageFormatProperties2`
/// spellings: the driver's answer for the image, with this layer's for
/// the sharing.
fn image_format_properties2(
    physical: usize,
    info: *const c_void,
    properties: *mut c_void,
    name: &[u8],
) -> VkResult {
    let Some((instance, gipa)) = physical_down(physical) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = instance_proc(gipa, instance, name);
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(usize, *const c_void, *mut c_void) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let query: Pfn = unsafe { typed(down) };

    // What handle type the caller asked about, if any.
    let external = find_in(chain_of(info), ST_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO)
        .cast::<VkPhysicalDeviceExternalImageFormatInfo>();
    let handle_type = if external.is_null() {
        0
    } else {
        // SAFETY: a structure of that type in the caller's chain.
        unsafe { (*external).handle_type }
    };

    // The query goes down as it came: lavapipe reads the external info
    // and answers VK_SUCCESS with no features, which is the answer this
    // layer replaces (measured).
    // SAFETY: the caller's arguments, passed on unchanged.
    let result = unsafe { query(physical, info, properties) };
    if handle_type & HANDLE_TYPE_WIN32_ANY == 0 {
        return result;
    }
    if result != VK_SUCCESS {
        unsupported(b"vk_layer_gala.dll!shared image format refused", result as u32 as u64);
        return result;
    }
    let out = find_out(properties.cast(), ST_EXTERNAL_IMAGE_FORMAT_PROPERTIES)
        .cast::<VkExternalImageFormatProperties>();
    if out.is_null() {
        // The caller asked about a handle type without asking for the
        // answer; nothing to fill in.
        return result;
    }
    // SAFETY: a structure of that type in the caller's output chain.
    unsafe { (*out).external_memory_properties = shareable(handle_type) };
    reached(b"vk_layer_gala.dll!shared image format", u64::from(handle_type));
    result
}

extern "system" fn vkGetPhysicalDeviceImageFormatProperties2(
    physical: usize,
    info: *const c_void,
    properties: *mut c_void,
) -> VkResult {
    image_format_properties2(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceImageFormatProperties2\0",
    )
}

extern "system" fn vkGetPhysicalDeviceImageFormatProperties2KHR(
    physical: usize,
    info: *const c_void,
    properties: *mut c_void,
) -> VkResult {
    image_format_properties2(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceImageFormatProperties2KHR\0",
    )
}

/// The shared answer of both `vkGetPhysicalDeviceExternalBufferProperties`
/// spellings.
fn external_buffer_properties(
    physical: usize,
    info: *const VkPhysicalDeviceExternalBufferInfo,
    properties: *mut VkExternalBufferProperties,
    name: &[u8],
) {
    let Some((instance, gipa)) = physical_down(physical) else {
        return;
    };
    let down = instance_proc(gipa, instance, name);
    if down == 0 {
        return;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const VkPhysicalDeviceExternalBufferInfo,
        *mut VkExternalBufferProperties,
    );
    // SAFETY: the next link answered for this very name.
    let query: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { query(physical, info, properties) };
    if info.is_null() || properties.is_null() {
        return;
    }
    // SAFETY: the caller's input.
    let handle_type = unsafe { (*info).handle_type };
    if handle_type & HANDLE_TYPE_WIN32_ANY == 0 {
        return;
    }
    // SAFETY: the caller's output.
    unsafe { (*properties).external_memory_properties = shareable(handle_type) };
    reached(b"vk_layer_gala.dll!shared buffer", u64::from(handle_type));
}

extern "system" fn vkGetPhysicalDeviceExternalBufferProperties(
    physical: usize,
    info: *const VkPhysicalDeviceExternalBufferInfo,
    properties: *mut VkExternalBufferProperties,
) {
    external_buffer_properties(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceExternalBufferProperties\0",
    );
}

extern "system" fn vkGetPhysicalDeviceExternalBufferPropertiesKHR(
    physical: usize,
    info: *const VkPhysicalDeviceExternalBufferInfo,
    properties: *mut VkExternalBufferProperties,
) {
    external_buffer_properties(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceExternalBufferPropertiesKHR\0",
    );
}

/// The head `VkPhysicalDeviceIDProperties` and
/// `VkPhysicalDeviceVulkan11Properties` share: the same five fields in
/// the same order, the adapter's LUID among them. A program asks for
/// whichever of the two it knows, so the layer answers in both.
#[repr(C)]
struct VkPhysicalDeviceIdHead {
    s_type: u32,
    p_next: *mut core::ffi::c_void,
    device_uuid: [u8; 16],
    driver_uuid: [u8; 16],
    device_luid: [u8; 8],
    device_node_mask: u32,
    device_luid_valid: u32,
}

/// gala's one adapter, as a Windows LUID. lavapipe reports none -- "the
/// LUID is for Windows", its own source says, and it leaves
/// `deviceLUIDValid` false -- and without one a Direct3D runtime cannot
/// open the display adapter the LUID names, which is where everything
/// about a shared resource is asked. gdi32 answers for these eight
/// bytes and no others (`user/gdi32/src/d3dkmt.rs`, the same constant):
/// gala has one adapter, so one LUID names it.
const GALA_ADAPTER_LUID: [u8; 8] = *b"gala\0\0\0\0";

/// The shared answer of both `vkGetPhysicalDeviceProperties2`
/// spellings: the driver's own properties, with the adapter's LUID
/// written into whichever of the two structures carries it.
fn physical_device_properties2(physical: usize, properties: *mut core::ffi::c_void, name: &[u8]) {
    let Some((instance, gipa)) = physical_down(physical) else {
        return;
    };
    let down = instance_proc(gipa, instance, name);
    if down == 0 {
        return;
    }
    type Pfn = unsafe extern "system" fn(usize, *mut core::ffi::c_void);
    // SAFETY: the next link answered for this very name.
    let query: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { query(physical, properties) };
    if properties.is_null() {
        return;
    }
    let chain = chain_of(properties);
    let mut answered = 0u64;
    for (bit, s_type) in
        [(1u64, ST_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES), (2u64, ST_PHYSICAL_DEVICE_ID_PROPERTIES)]
    {
        let at = find_in(chain, s_type) as *mut VkPhysicalDeviceIdHead;
        if at.is_null() {
            continue;
        }
        // SAFETY: a structure of that type in the caller's chain, which
        // is at least this head long: both of them begin with it.
        unsafe {
            (*at).device_luid = GALA_ADAPTER_LUID;
            (*at).device_luid_valid = 1;
        }
        answered |= bit;
    }
    // Always a row, and the detail says which of the two structures the
    // caller asked with: 0 means it asked for neither, so a program
    // looking for the LUID is reading some third structure and the
    // layer is the wrong place to look for the gap.
    reached(b"vk_layer_gala.dll!adapter luid given", answered);
}

extern "system" fn vkGetPhysicalDeviceProperties2(
    physical: usize,
    properties: *mut core::ffi::c_void,
) {
    physical_device_properties2(physical, properties, b"vkGetPhysicalDeviceProperties2\0");
}

extern "system" fn vkGetPhysicalDeviceProperties2KHR(
    physical: usize,
    properties: *mut core::ffi::c_void,
) {
    physical_device_properties2(physical, properties, b"vkGetPhysicalDeviceProperties2KHR\0");
}

// ---------------------------------------------------------------------
// The memory itself.
// ---------------------------------------------------------------------

/// What the allocation's pNext chain says: a dedicated allocation to
/// keep, and an export or an import to answer.
struct Request {
    dedicated: Option<VkMemoryDedicatedAllocateInfo>,
    flags: Option<VkMemoryAllocateFlagsInfo>,
    export: VkFlags,
    import: VkFlags,
    handle: usize,
}

/// Reads the chain, and records any structure the layer would have to
/// drop to rewrite it (DXVK's chain is a dedicated allocation and one of
/// the two; anything else would be dropped silently, which is the kind
/// of gap that takes a day to find).
fn read_request(info: *const VkMemoryAllocateInfo) -> Request {
    let mut request = Request { dedicated: None, flags: None, export: 0, import: 0, handle: 0 };
    let mut next = chain_of(info);
    while !next.is_null() {
        // SAFETY: a pNext chain the caller built.
        let node = unsafe { &*next };
        match node.s_type {
            ST_MEMORY_DEDICATED_ALLOCATE_INFO => {
                // SAFETY: the type says what it is.
                let d = unsafe { *next.cast::<VkMemoryDedicatedAllocateInfo>() };
                request.dedicated = Some(VkMemoryDedicatedAllocateInfo {
                    s_type: d.s_type,
                    p_next: core::ptr::null(),
                    image: d.image,
                    buffer: d.buffer,
                });
            }
            ST_MEMORY_ALLOCATE_FLAGS_INFO => {
                // SAFETY: the type says what it is.
                let f = unsafe { *next.cast::<VkMemoryAllocateFlagsInfo>() };
                request.flags = Some(VkMemoryAllocateFlagsInfo {
                    s_type: f.s_type,
                    p_next: core::ptr::null(),
                    flags: f.flags,
                    device_mask: f.device_mask,
                });
            }
            ST_EXPORT_MEMORY_ALLOCATE_INFO => {
                // SAFETY: the type says what it is.
                request.export =
                    unsafe { (*next.cast::<VkExportMemoryAllocateInfo>()).handle_types };
            }
            ST_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR => {
                // SAFETY: the type says what it is.
                let i = unsafe { &*next.cast::<VkImportMemoryWin32HandleInfoKHR>() };
                request.import = i.handle_type;
                request.handle = i.handle;
            }
            // The security attributes and name of an NT handle, which a
            // global handle has not got.
            ST_EXPORT_MEMORY_WIN32_HANDLE_INFO_KHR => {}
            other => unsupported(b"vk_layer_gala.dll!allocation chain structure", u64::from(other)),
        }
        next = node.p_next;
    }
    request
}

/// `vkAllocateMemory`: a shared allocation is this layer's memory, lent
/// to the driver as a host pointer; every other allocation is the
/// driver's as before.
extern "system" fn vkAllocateMemory(
    device: usize,
    info: *const VkMemoryAllocateInfo,
    allocator: *const c_void,
    memory: *mut u64,
) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = device_proc(gdpa, device, b"vkAllocateMemory\0");
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const VkMemoryAllocateInfo,
        *const c_void,
        *mut u64,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let allocate: Pfn = unsafe { typed(down) };

    if info.is_null() {
        // SAFETY: the caller's arguments, passed on unchanged.
        return unsafe { allocate(device, info, allocator, memory) };
    }
    let request = read_request(info);
    let exporting = request.export & HANDLE_TYPE_WIN32_ANY != 0;
    let importing = request.import & HANDLE_TYPE_WIN32_ANY != 0;
    if !exporting && !importing {
        // SAFETY: the caller's arguments, passed on unchanged.
        return unsafe { allocate(device, info, allocator, memory) };
    }

    // SAFETY: the caller's allocate info.
    let asked = unsafe { *info };
    // The spec's rule for an imported host pointer, and the alignment
    // lavapipe asks for.
    let size = asked.allocation_size.next_multiple_of(HOST_POINTER_ALIGNMENT);

    let (global, owner, section, mapping) = if exporting {
        match create_section(size) {
            Ok((section, mapping)) => match register(section) {
                Ok(global) => (global, true, section, mapping),
                Err(status) => {
                    unsupported(b"vk_layer_gala.dll!registration refused", u64::from(status));
                    unmap(mapping.base);
                    // SAFETY: a handle this call opened.
                    unsafe { NtClose(section) };
                    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                }
            },
            Err(status) => {
                unsupported(b"vk_layer_gala.dll!section refused", u64::from(status));
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        }
    } else {
        let global = request.handle as u32;
        match section_of(global) {
            Ok(section) => match map_section(section) {
                Ok(mapping) => (global, false, section, mapping),
                Err(status) => {
                    unsupported(b"vk_layer_gala.dll!view refused", u64::from(status));
                    // SAFETY: a handle this call was given.
                    unsafe { NtClose(section) };
                    return VK_ERROR_INVALID_EXTERNAL_HANDLE;
                }
            },
            Err(status) => {
                unsupported(b"vk_layer_gala.dll!handle not shared", u64::from(status));
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
        }
    };
    // The section is reached from here on through the kernel's
    // registration and this process's view; the handle has no further
    // use.
    // SAFETY: a handle this call owns and nothing else holds.
    unsafe { NtClose(section) };

    // The chain going down: the host pointer, then everything the
    // caller's chain had that the driver is still meant to see -- the
    // dedicated allocation if the caller asked for one (lavapipe's
    // host-pointer branch does not object to one) and the allocate
    // flags. Only the export or the import this layer answered itself
    // is left out.
    let flags = request.flags;
    let flags_next: *const c_void = match flags.as_ref() {
        Some(f) => (f as *const VkMemoryAllocateFlagsInfo).cast(),
        None => core::ptr::null(),
    };
    let mut dedicated = request.dedicated;
    if let Some(d) = dedicated.as_mut() {
        d.p_next = flags_next;
    }
    let host = VkImportMemoryHostPointerInfoEXT {
        s_type: ST_IMPORT_MEMORY_HOST_POINTER_INFO_EXT,
        p_next: match dedicated.as_ref() {
            Some(d) => (d as *const VkMemoryDedicatedAllocateInfo).cast(),
            None => flags_next,
        },
        handle_type: HANDLE_TYPE_HOST_ALLOCATION,
        p_host_pointer: mapping.base as *mut c_void,
    };
    let mut lent = asked;
    lent.s_type = ST_MEMORY_ALLOCATE_INFO;
    lent.p_next = (&host as *const VkImportMemoryHostPointerInfoEXT).cast();
    lent.allocation_size = size;
    // lavapipe has one memory type, host visible, and
    // `vkGetMemoryHostPointerPropertiesEXT` answers `memoryTypeBits 1`:
    // an imported host pointer can only be that one.
    if lent.memory_type_index != 0 {
        unsupported(b"vk_layer_gala.dll!memory type forced", u64::from(lent.memory_type_index));
        lent.memory_type_index = 0;
    }
    // SAFETY: the caller's arguments with a chain of this call's own,
    // which outlives the call.
    let result = unsafe { allocate(device, &lent, allocator, memory) };
    if result != VK_SUCCESS {
        unsupported(b"vk_layer_gala.dll!host pointer refused", result as u32 as u64);
        unmap(mapping.base);
        if owner {
            release(global);
        }
        return result;
    }
    // SAFETY: a successful vkAllocateMemory filled it.
    let allocated = unsafe { *memory };
    let room = with_tables(|state| match state.allocations.iter_mut().find(|s| s.memory == 0) {
        Some(slot) => {
            *slot = AllocationSlot { device, memory: allocated, global, owner, base: mapping.base };
            true
        }
        None => false,
    });
    if !room {
        // Without a slot `vkGetMemoryWin32HandleKHR` could not answer
        // for this allocation, and `vkFreeMemory` could not give the
        // view back: the allocation is undone rather than left
        // unaccounted for.
        unsupported(b"vk_layer_gala.dll!allocation table full", ALLOCATIONS as u64);
        let free = device_proc(gdpa, device, b"vkFreeMemory\0");
        if free != 0 {
            type PfnFree = unsafe extern "system" fn(usize, u64, *const c_void);
            // SAFETY: the next link answered for this very name.
            let release_memory: PfnFree = unsafe { typed(free) };
            // SAFETY: memory this call allocated.
            unsafe { release_memory(device, allocated, allocator) };
        }
        unmap(mapping.base);
        if owner {
            release(global);
        }
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    if owner {
        reached(b"vk_layer_gala.dll!memory exported", u64::from(global));
    } else {
        reached(b"vk_layer_gala.dll!memory imported", u64::from(global));
    }
    VK_SUCCESS
}

/// `vkGetMemoryWin32HandleKHR`: the global handle the allocation was
/// registered under. It is what Windows calls a D3DKMT global handle,
/// and it is what a Direct3D runtime hands the program and the program
/// hands the other process.
extern "system" fn vkGetMemoryWin32HandleKHR(
    device: usize,
    info: *const VkMemoryGetWin32HandleInfoKHR,
    handle: *mut usize,
) -> VkResult {
    if info.is_null() || handle.is_null() {
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    // SAFETY: the caller's input.
    let (memory, handle_type) = unsafe { ((*info).memory, (*info).handle_type) };
    if handle_type & HANDLE_TYPE_WIN32_ANY == 0 {
        unsupported(b"vk_layer_gala.dll!handle type", u64::from(handle_type));
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    let global = with_tables(|state| {
        state
            .allocations
            .iter()
            .find(|s| s.device == device && s.memory == memory)
            .map(|s| s.global)
    });
    match global {
        Some(global) => {
            // SAFETY: the caller's output.
            unsafe { *handle = global as usize };
            reached(b"vk_layer_gala.dll!handle given", u64::from(global));
            VK_SUCCESS
        }
        None => {
            // Memory allocated without an export: the caller asked for
            // a handle on something that was never shared.
            unsupported(b"vk_layer_gala.dll!memory not shared", memory);
            VK_ERROR_INVALID_EXTERNAL_HANDLE
        }
    }
}

/// `vkGetMemoryWin32HandlePropertiesKHR`: which memory types a handle's
/// memory can be imported into. lavapipe has one, host visible, and an
/// imported host pointer can only be that one.
extern "system" fn vkGetMemoryWin32HandlePropertiesKHR(
    _device: usize,
    handle_type: VkFlags,
    handle: usize,
    properties: *mut VkMemoryWin32HandlePropertiesKHR,
) -> VkResult {
    if properties.is_null() {
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    if handle_type & HANDLE_TYPE_WIN32_ANY == 0 {
        unsupported(b"vk_layer_gala.dll!handle type", u64::from(handle_type));
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    // SAFETY: the caller's output.
    unsafe {
        (*properties).s_type = ST_MEMORY_WIN32_HANDLE_PROPERTIES_KHR;
        (*properties).memory_type_bits = 1;
    }
    reached(b"vk_layer_gala.dll!handle properties", handle as u64);
    VK_SUCCESS
}

/// `vkFreeMemory`: the driver gives the memory up first, then this layer
/// gives the view back and, if this process registered the resource,
/// lets it go. The pages themselves live as long as anyone's mapping,
/// which is what a refcounted Windows resource does.
extern "system" fn vkFreeMemory(device: usize, memory: u64, allocator: *const c_void) {
    let Some(gdpa) = device_down(device) else {
        return;
    };
    let down = device_proc(gdpa, device, b"vkFreeMemory\0");
    if down != 0 {
        type Pfn = unsafe extern "system" fn(usize, u64, *const c_void);
        // SAFETY: the next link answered for this very name.
        let free: Pfn = unsafe { typed(down) };
        // SAFETY: the caller's arguments, passed on unchanged.
        unsafe { free(device, memory, allocator) };
    }
    if memory == 0 {
        return;
    }
    let shared = with_tables(|state| {
        let slot =
            state.allocations.iter_mut().find(|s| s.device == device && s.memory == memory)?;
        let was = *slot;
        *slot = NO_ALLOCATION;
        Some(was)
    });
    if let Some(slot) = shared {
        unmap(slot.base);
        if slot.owner {
            release(slot.global);
        }
    }
}

// ---------------------------------------------------------------------
// The invariant a descriptor must meet.
//
// Every image descriptor a program writes names a usage bit the
// `VkImage` was actually created with. That is the Vulkan spec's own
// rule -- a storage-image descriptor's view must come from an image
// created with `VK_IMAGE_USAGE_STORAGE_BIT`, a sampled-image
// descriptor's with `VK_IMAGE_USAGE_SAMPLED_BIT`, an input attachment's
// with `VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT` -- and not a property of
// one driver: a descriptor is built out of what the image's creation
// usage made, so a type whose bit was never asked for has nothing to be
// built from.
//
// The one exception is the spec's own.
// `VK_IMAGE_CREATE_EXTENDED_USAGE_BIT` at creation says the image may be
// viewed with usages its creation usage does not list, and rests the
// view's legality on the view format's features instead. A descriptor of
// such an image is the program's right and building it is the driver's
// job, so it gets a row of its own -- what the driver was asked to widen
// to -- and not the row that names a mistake. The two cases do occur in
// one run: DXVK sets the flag itself when it relocates an image for a
// usage the image's own format cannot report
// (`DxvkContext::ensureImageCompatibility`), and lavapipe reads neither
// the flag nor the view's usage, deriving an image's bindings from the
// creation usage alone. A check that read only the usage would call one
// case by the other's name, which is the difference between a bug to
// report upstream and a driver limit for gala to answer.
//
// Why the layer is where it is checked, and why a check is worth its
// place at all: on `VK_EXT_descriptor_heap`'s path a descriptor carries
// a `VkImageViewCreateInfo` instead of a `VkImageView`, so the driver
// creates the view inside the write and no `vkCreateImageView` result
// is left for the caller to fail on. Nor does the write itself have an
// answer to give: its result covers the whole array, and a driver that
// cannot build one descriptor of it has no way to say which. A software
// driver may then build the descriptor out of nothing and read it --
// lavapipe's `lvp_WriteResourceDescriptorsEXT` takes the view's image
// handle, which `lvp_CreateImageView` fills only for an image whose
// creation usage asked for it, and hands a null `pipe_resource` to
// `lp_jit_image_from_pipe` (ROADMAP OF). The thread dies inside a third
// party's DLL, and nothing on the way there says whose image it was.
//
// So the check reads the rule, not the symptom: the one place in gala
// that sees both an image's creation and every descriptor written of it
// is this layer, and it names the image, its usage and the type asked
// of it before the call that would fault goes down. It changes nothing
// -- the write is passed on as it came, because a layer that quietly
// substituted a null descriptor would hide the mistake it is there to
// name.
// ---------------------------------------------------------------------

/// The one hooked device name that belongs to an extension of the
/// driver's rather than to core Vulkan or to this layer: as a
/// proc-address caller spells it, and with the NUL the next link's
/// lookup needs.
const DESCRIPTOR_WRITE: &[u8] = b"vkWriteResourceDescriptorsEXT";
const DESCRIPTOR_WRITE_NAME: &[u8] = b"vkWriteResourceDescriptorsEXT\0";

/// The usage bit a descriptor of this type needs the image to have been
/// created with, and 0 for a type that names no image.
fn required_usage(descriptor_type: u32) -> VkFlags {
    match descriptor_type {
        DESCRIPTOR_TYPE_SAMPLED_IMAGE | DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER => {
            IMAGE_USAGE_SAMPLED
        }
        DESCRIPTOR_TYPE_STORAGE_IMAGE => IMAGE_USAGE_STORAGE,
        DESCRIPTOR_TYPE_INPUT_ATTACHMENT => IMAGE_USAGE_INPUT_ATTACHMENT,
        _ => 0,
    }
}

/// What a descriptor row carries, and what tells two cases apart: the
/// usage the image was created with, the descriptor type asked of it,
/// the bit the type needed that the image had not, and whether the
/// image was created with extended usage, which says whose case it is.
fn descriptor_detail(
    descriptor_type: u32,
    usage: VkFlags,
    missing: VkFlags,
    extended: bool,
) -> u64 {
    u64::from(extended) << 48
        | u64::from(missing & 0xff) << 40
        | u64::from(descriptor_type & 0xff) << 32
        | u64::from(usage)
}

/// What an image row carries: which image it was, in the terms a
/// compositor's own log uses.
fn image_detail(format: u32, width: u32, height: u32) -> u64 {
    u64::from(format) << 32 | u64::from(width & 0xffff) << 16 | u64::from(height & 0xffff)
}

/// What a view row carries: the view's own format and shape, which is
/// what tells one caller's view of an image from another's -- a copy
/// path that views a colour image in another format, a shader that
/// views one mip of it, a compositor that views the whole.
fn view_detail(view: &VkImageViewCreateInfo) -> u64 {
    u64::from(view.format) << 32
        | u64::from(view.view_type & 0xff) << 24
        | u64::from(view.subresource_range[0] & 0xff) << 16
        | u64::from(view.subresource_range[2] & 0xff) << 8
        | u64::from(view.subresource_range[4] & 0xff)
}

/// What an image-of-that-shape row carries: which image of the shape
/// it is, whether it was created to be shared, and what it was created
/// with. The same three fields for the image a descriptor named and for
/// every live image of its shape, so the rows read against each other.
fn shape_detail(seq: u32, external: VkFlags, usage: VkFlags) -> u64 {
    u64::from(seq) << 40 | u64::from(external & 0xff) << 32 | u64::from(usage)
}

/// Records a descriptor case and says whether it is new.
fn descriptor_case_is_new(detail: u64) -> bool {
    with_tables(|state| {
        if state.descriptor_cases.contains(&detail) {
            return false;
        }
        match state.descriptor_cases.iter_mut().find(|c| **c == 0) {
            Some(room) => {
                *room = detail;
                true
            }
            // Past the bound a case is reported again rather than
            // dropped: a repeated row is a worse ledger, a missing one
            // a worse answer.
            None => true,
        }
    })
}

/// The usage a view asks for, where the caller chained
/// `VkImageViewUsageCreateInfo` onto the view's create info, and 0
/// where it did not.
fn view_usage(view: &VkImageViewCreateInfo) -> VkFlags {
    let found = find_in(view.p_next, ST_IMAGE_VIEW_USAGE_CREATE_INFO);
    if found.is_null() {
        return 0;
    }
    // SAFETY: a chain element whose s_type says it is this structure.
    unsafe { (*found.cast::<VkImageViewUsageCreateInfo>()).usage }
}

/// One descriptor of a write: if it names an image, whether the image
/// was created with the usage the descriptor type needs.
fn check_descriptor(device: usize, resource: &VkResourceDescriptorInfoEXT) {
    if resource.s_type != ST_RESOURCE_DESCRIPTOR_INFO_EXT {
        return;
    }
    let needs = required_usage(resource.descriptor_type);
    if needs == 0 {
        return;
    }
    let info = resource.data.cast::<VkImageDescriptorInfoEXT>();
    if info.is_null() {
        // A null descriptor: `data` left zero is how the extension
        // writes "nothing here", and DXVK writes one per descriptor
        // type when it builds its null descriptors.
        return;
    }
    // SAFETY: a non-null `data` of a resource whose type says it is an
    // image descriptor.
    let info = unsafe { &*info };
    if info.s_type != ST_IMAGE_DESCRIPTOR_INFO_EXT || info.p_view.is_null() {
        return;
    }
    // SAFETY: the view create info the caller put in the descriptor.
    let view = unsafe { &*info.p_view };
    if view.s_type != ST_IMAGE_VIEW_CREATE_INFO || view.image == 0 {
        return;
    }
    let known = with_tables(|state| {
        state
            .images
            .iter()
            .find(|s| s.device == device && s.image == view.image)
            .map(|s| (s.seq, s.external, s.usage, s.flags, s.format, s.width, s.height))
    });
    let Some((seq, external, usage, flags, format, width, height)) = known else {
        let first = with_tables(|state| {
            let first = !state.image_unknown;
            state.image_unknown = true;
            first
        });
        if first {
            unsupported(b"vk_layer_gala.dll!descriptor of an image never seen created", view.image);
        }
        return;
    };
    let missing = needs & !usage;
    let extended = flags & IMAGE_CREATE_EXTENDED_USAGE != 0;
    let detail = descriptor_detail(resource.descriptor_type, usage, missing, extended);
    if !descriptor_case_is_new(detail) {
        return;
    }
    if missing == 0 {
        reached(b"vk_layer_gala.dll!descriptor of an image", detail);
        return;
    }
    if extended {
        // The image was created saying it would be viewed this way, so
        // the write is legal and what cannot build the descriptor is
        // the driver.
        unsupported(b"vk_layer_gala.dll!descriptor of an image the driver must widen", detail);
    } else {
        unsupported(b"vk_layer_gala.dll!descriptor the image's usage does not allow", detail);
    }
    reached(
        b"vk_layer_gala.dll!the image a descriptor could not be built from",
        image_detail(format, width, height),
    );
    reached(b"vk_layer_gala.dll!the view a descriptor could not be built from", view_detail(view));
    reached(
        b"vk_layer_gala.dll!the image a descriptor named, of that shape",
        shape_detail(seq, external, usage),
    );
    // A twin carrying the missing bit is only the program's own
    // widening of this image if it was made for this very write, and
    // the shape rows give each image's sequence number but not where
    // the refusal sits among them. The count of images created when the
    // descriptor was refused places it: a newest twin one or two behind
    // the count is a widening that had just happened, and one far behind
    // belongs to another surface of the same size.
    reached(
        b"vk_layer_gala.dll!images created when a descriptor was refused",
        u64::from(with_tables(|state| state.images_created)),
    );
    // A program that widens an image's usage does it by creating
    // another image and moving the contents across, so whether an
    // image of this one's shape is alive with the usage this descriptor
    // needed says which of two mistakes it is: a usage never asked for
    // anywhere, or a descriptor written against the image the program
    // had already replaced. The aggregate says such a twin exists; a
    // row per twin says which it is, because the mistakes differ in
    // which image carries the bit and not in whether one does.
    let (twins, widened, named) = with_tables(|state| {
        let mut twins = 0u32;
        let mut widened = 0;
        let mut named = [0u64; SHAPE_ROWS];
        let mut count = 0;
        for other in state.images.iter() {
            if other.image != 0
                && other.image != view.image
                && other.device == device
                && other.format == format
                && other.width == width
                && other.height == height
            {
                twins += 1;
                widened |= other.usage;
                if count < SHAPE_ROWS {
                    named[count] = shape_detail(other.seq, other.external, other.usage);
                    count += 1;
                }
            }
        }
        // In creation order, so the rows of one shape read as the
        // sequence of images the program made of it.
        named[..count].sort_unstable();
        (twins, widened, named)
    });
    if twins != 0 {
        reached(
            b"vk_layer_gala.dll!another live image of that shape",
            u64::from(twins) << 32 | u64::from(widened),
        );
    }
    for detail in named.iter().copied().take_while(|d| *d != 0) {
        reached(b"vk_layer_gala.dll!a live image of that shape", detail);
    }
    let asked = view_usage(view);
    if asked != 0 && asked & !usage != 0 {
        // The caller said what the view was for, and said more than the
        // image was created with: without extended usage the spec
        // allows only a subset, so this names the mistake in the
        // caller's own terms; with it, what the driver was asked for.
        reached(b"vk_layer_gala.dll!the view usage a descriptor asked for", u64::from(asked));
    }
}

/// `vkCreateImage`: the image is created unchanged, and what it was
/// created with is written down -- the only record of it a descriptor
/// write can be read against.
extern "system" fn vkCreateImage(
    device: usize,
    info: *const VkImageCreateInfo,
    allocator: *const c_void,
    image: *mut u64,
) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = device_proc(gdpa, device, b"vkCreateImage\0");
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const VkImageCreateInfo,
        *const c_void,
        *mut u64,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let create: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    let result = unsafe { create(device, info, allocator, image) };
    if result != VK_SUCCESS || info.is_null() || image.is_null() {
        return result;
    }
    // SAFETY: the caller's create info, and the image a successful call
    // filled in.
    let (asked, created) = unsafe { (&*info, *image) };
    if asked.s_type != ST_IMAGE_CREATE_INFO || created == 0 {
        return result;
    }
    // The handle types the create info chained, which is what says the
    // image was created to be shared. Read here and not at a bind,
    // because a descriptor row needs it whether memory was ever bound.
    let external = {
        let found = find_in(asked.p_next.cast(), ST_EXTERNAL_MEMORY_IMAGE_CREATE_INFO);
        if found.is_null() {
            0
        } else {
            // SAFETY: a chain element whose s_type says it is this
            // structure.
            unsafe { (*found.cast::<VkExternalMemoryImageCreateInfo>()).handle_types }
        }
    };
    let slot = ImageSlot {
        device,
        image: created,
        seq: 0,
        external,
        usage: asked.usage,
        flags: asked.flags,
        format: asked.format,
        width: asked.extent[0],
        height: asked.extent[1],
    };
    let (first_full, stale) = with_tables(|state| {
        // The number counts creations, so it is taken whether or not
        // there is room to write the slot down: two images of one shape
        // can then always be ordered, and a number is never reused.
        state.images_created = state.images_created.saturating_add(1);
        let seq = state.images_created;
        // A record of this very handle standing while the driver hands
        // it out again means a destroy of it was missed, and leaving
        // both would make the older one answer for the new image: the
        // reading a descriptor row is built on would then be another
        // image's. The new record takes the old one's place, and the
        // old one's shape is left in the ledger so that no measurement
        // taken while it stood is believed.
        let standing = state
            .images
            .iter_mut()
            .find(|s| s.image != 0 && s.device == device && s.image == created);
        if let Some(stood) = standing {
            let was = shape_detail(stood.seq, stood.external, stood.usage);
            *stood = ImageSlot { seq, ..slot };
            return (false, was);
        }
        match state.images.iter_mut().find(|s| s.image == 0) {
            Some(room) => {
                *room = ImageSlot { seq, ..slot };
                (false, 0)
            }
            None => {
                let first = !state.images_full;
                state.images_full = true;
                (first, 0)
            }
        }
    });
    if first_full {
        unsupported(b"vk_layer_gala.dll!image table full", IMAGES as u64);
    }
    if stale != 0 {
        unsupported(b"vk_layer_gala.dll!an image record stood where one was created", stale);
    }
    result
}

/// `vkDestroyImage`: the image goes, and so does its record. A driver
/// is free to hand the same handle value out again as soon as it is
/// free, so a row left behind would make one image's usage read as
/// another's.
extern "system" fn vkDestroyImage(device: usize, image: u64, allocator: *const c_void) {
    // The record goes first and whatever happens below: this is the
    // layer's own bookkeeping, and a record left standing because the
    // device could not be looked up would answer for the next image
    // the driver gives that handle to.
    if image != 0 {
        with_tables(|state| {
            if let Some(slot) =
                state.images.iter_mut().find(|s| s.device == device && s.image == image)
            {
                *slot = NO_IMAGE;
            }
        });
    }
    let Some(gdpa) = device_down(device) else {
        return;
    };
    let down = device_proc(gdpa, device, b"vkDestroyImage\0");
    if down != 0 {
        type Pfn = unsafe extern "system" fn(usize, u64, *const c_void);
        // SAFETY: the next link answered for this very name.
        let destroy: Pfn = unsafe { typed(down) };
        // SAFETY: the caller's arguments, passed on unchanged.
        unsafe { destroy(device, image, allocator) };
    }
}

/// `vkWriteResourceDescriptorsEXT` (`VK_EXT_descriptor_heap`): every
/// image descriptor of the write is read against the invariant, and
/// then the write goes down exactly as it came. The reading comes
/// first, so that a driver which faults building a descriptor faults
/// with the row already written.
extern "system" fn vkWriteResourceDescriptorsEXT(
    device: usize,
    count: u32,
    resources: *const VkResourceDescriptorInfoEXT,
    descriptors: *const VkHostAddressRangeEXT,
) -> VkResult {
    if !resources.is_null() {
        for i in 0..count as usize {
            // SAFETY: the caller's array of `count` resources.
            let resource = unsafe { &*resources.add(i) };
            check_descriptor(device, resource);
        }
    }
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = device_proc(gdpa, device, DESCRIPTOR_WRITE_NAME);
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        u32,
        *const VkResourceDescriptorInfoEXT,
        *const VkHostAddressRangeEXT,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let write: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { write(device, count, resources, descriptors) }
}

// ---------------------------------------------------------------------
// The shared timeline: a Vulkan timeline semaphore two devices share.
// ---------------------------------------------------------------------

/// `VkPhysicalDeviceExternalSemaphoreInfo`: which handle type a program
/// is asking about, with the semaphore's own type chained in front.
#[repr(C)]
struct VkPhysicalDeviceExternalSemaphoreInfo {
    s_type: u32,
    p_next: *const c_void,
    handle_type: VkFlags,
}

/// `VkExternalSemaphoreProperties`: what can be done with that type.
#[repr(C)]
struct VkExternalSemaphoreProperties {
    s_type: u32,
    p_next: *mut c_void,
    export_from_imported_handle_types: VkFlags,
    compatible_handle_types: VkFlags,
    external_semaphore_features: VkFlags,
}

/// `VkSemaphoreTypeCreateInfo`: binary or timeline, and where a
/// timeline starts.
#[repr(C)]
#[derive(Clone, Copy)]
struct VkSemaphoreTypeCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    semaphore_type: u32,
    initial_value: u64,
}

/// `VkExportSemaphoreCreateInfo`: the handle types the semaphore is to
/// be exportable as.
#[repr(C)]
struct VkExportSemaphoreCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    handle_types: VkFlags,
}

/// `VkSemaphoreCreateInfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct VkSemaphoreCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
}

/// `VkSemaphoreGetWin32HandleInfoKHR`.
#[repr(C)]
struct VkSemaphoreGetWin32HandleInfoKHR {
    s_type: u32,
    p_next: *const c_void,
    semaphore: u64,
    handle_type: VkFlags,
}

/// `VkImportSemaphoreWin32HandleInfoKHR`.
#[repr(C)]
struct VkImportSemaphoreWin32HandleInfoKHR {
    s_type: u32,
    p_next: *const c_void,
    semaphore: u64,
    flags: VkFlags,
    handle_type: VkFlags,
    handle: usize,
    name: *const u16,
}

/// `VkSemaphoreWaitInfo`.
#[repr(C)]
struct VkSemaphoreWaitInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: VkFlags,
    semaphore_count: u32,
    semaphores: *const u64,
    values: *const u64,
}

/// `VkSemaphoreSignalInfo`.
#[repr(C)]
struct VkSemaphoreSignalInfo {
    s_type: u32,
    p_next: *const c_void,
    semaphore: u64,
    value: u64,
}

/// The global handle a shared semaphore of this device is, and whether
/// this process made the timeline (only the maker lets it go, as with a
/// shared allocation).
fn semaphore_of(device: usize, semaphore: u64) -> Option<(u32, bool)> {
    with_tables(|state| {
        state
            .semaphores
            .iter()
            .find(|s| s.device == device && s.semaphore == semaphore && s.global != 0)
            .map(|s| (s.global, s.owner))
    })
}

/// What a shared semaphore's timeline stands at, straight from the
/// kernel: the layer keeps no copy of it, because the other side moves
/// it and a copy would be a guess.
fn timeline_value(global: u32) -> Result<u64, u32> {
    let mut out = [0u8; 8];
    control(gala_sharedgpu::IOCTL_FENCE_VALUE, &global.to_le_bytes(), &mut out)?;
    Ok(u64::from_le_bytes(out))
}

/// Moves a shared timeline to `value` (the kernel refuses a value at or
/// below where it stands, as Vulkan does).
fn timeline_signal(global: u32, value: u64) -> Result<(), u32> {
    let mut input = [0u8; gala_sharedgpu::FENCE_SIGNAL_LEN];
    input[..4].copy_from_slice(&global.to_le_bytes());
    input[8..16].copy_from_slice(&value.to_le_bytes());
    control(gala_sharedgpu::IOCTL_FENCE_SIGNAL, &input, &mut [])?;
    Ok(())
}

/// Waits for a shared timeline to reach `value`. `timeout` is Vulkan's
/// nanoseconds, of which `u64::MAX` is for ever; the kernel takes an NT
/// timeout, so a finite one goes down as a negative 100 ns count.
fn timeline_wait(global: u32, value: u64, timeout: u64) -> Result<(), u32> {
    let mut input = [0u8; gala_sharedgpu::FENCE_WAIT_LEN];
    input[..4].copy_from_slice(&global.to_le_bytes());
    if timeout != u64::MAX {
        let hundred_ns = (timeout / 100).min(i64::MAX as u64) as i64;
        input[4..8].copy_from_slice(&1u32.to_le_bytes());
        input[16..24].copy_from_slice(&(-hundred_ns).to_le_bytes());
    }
    input[8..16].copy_from_slice(&value.to_le_bytes());
    control(gala_sharedgpu::IOCTL_FENCE_WAIT, &input, &mut [])?;
    Ok(())
}

/// Brings the driver's own semaphore up to `value`, so a wait or a
/// submit that goes to lavapipe sees what the shared timeline says. A
/// timeline only goes up, so this is a no-op once it is there.
fn catch_up(device: usize, gdpa: usize, semaphore: u64, value: u64) {
    let read = device_proc(gdpa, device, b"vkGetSemaphoreCounterValue\0");
    let signal = device_proc(gdpa, device, b"vkSignalSemaphore\0");
    if read == 0 || signal == 0 {
        return;
    }
    type PfnRead = unsafe extern "system" fn(usize, u64, *mut u64) -> VkResult;
    type PfnSignal = unsafe extern "system" fn(usize, *const VkSemaphoreSignalInfo) -> VkResult;
    // SAFETY: the next link answered for these very names.
    let (read, signal): (PfnRead, PfnSignal) = unsafe { (typed(read), typed(signal)) };
    let mut here = 0u64;
    // SAFETY: the device below and a valid out pointer.
    if unsafe { read(device, semaphore, &mut here) } != VK_SUCCESS || here >= value {
        return;
    }
    let info = VkSemaphoreSignalInfo {
        s_type: ST_SEMAPHORE_SIGNAL_INFO,
        p_next: core::ptr::null(),
        semaphore,
        value,
    };
    // SAFETY: the device below and a structure of this call's own.
    unsafe { signal(device, &info) };
}

/// The shared answer of both
/// `vkGetPhysicalDeviceExternalSemaphoreProperties` spellings: the
/// driver's answer, with this layer's for a shared timeline.
///
/// The layer answers for the KMT handle type and a timeline semaphore
/// and for nothing else: an NT-handle share would have to hand out a
/// real NT handle, and a binary semaphore is not what a Direct3D
/// hand-over uses. lavapipe answers 0 for every Windows type, so
/// without this a program is told its semaphore cannot be shared and
/// goes on without one.
fn external_semaphore_properties(
    physical: usize,
    info: *const VkPhysicalDeviceExternalSemaphoreInfo,
    properties: *mut VkExternalSemaphoreProperties,
    name: &[u8],
) {
    let Some((instance, gipa)) = physical_down(physical) else {
        return;
    };
    let down = instance_proc(gipa, instance, name);
    if down == 0 {
        return;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const VkPhysicalDeviceExternalSemaphoreInfo,
        *mut VkExternalSemaphoreProperties,
    );
    // SAFETY: the next link answered for this very name.
    let query: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { query(physical, info, properties) };
    if info.is_null() || properties.is_null() {
        return;
    }
    // SAFETY: the caller's structures.
    let (asked, answer) = unsafe { (&*info, &mut *properties) };
    let at =
        find_in(chain_of(info), ST_SEMAPHORE_TYPE_CREATE_INFO) as *const VkSemaphoreTypeCreateInfo;
    // SAFETY: a structure of that type in the caller's chain, or none.
    let timeline = !at.is_null() && unsafe { (*at).semaphore_type } == SEMAPHORE_TYPE_TIMELINE;
    if !timeline || asked.handle_type != HANDLE_TYPE_OPAQUE_WIN32_KMT {
        return;
    }
    answer.export_from_imported_handle_types = HANDLE_TYPE_OPAQUE_WIN32_KMT;
    answer.compatible_handle_types = HANDLE_TYPE_OPAQUE_WIN32_KMT;
    answer.external_semaphore_features =
        SEMAPHORE_FEATURE_EXPORTABLE | SEMAPHORE_FEATURE_IMPORTABLE;
    reached(b"vk_layer_gala.dll!shared timeline offered", u64::from(asked.handle_type));
}

extern "system" fn vkGetPhysicalDeviceExternalSemaphoreProperties(
    physical: usize,
    info: *const VkPhysicalDeviceExternalSemaphoreInfo,
    properties: *mut VkExternalSemaphoreProperties,
) {
    external_semaphore_properties(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceExternalSemaphoreProperties\0",
    );
}

extern "system" fn vkGetPhysicalDeviceExternalSemaphorePropertiesKHR(
    physical: usize,
    info: *const VkPhysicalDeviceExternalSemaphoreInfo,
    properties: *mut VkExternalSemaphoreProperties,
) {
    external_semaphore_properties(
        physical,
        info,
        properties,
        b"vkGetPhysicalDeviceExternalSemaphorePropertiesKHR\0",
    );
}

/// `vkCreateSemaphore`: a timeline asked to be exportable as a KMT
/// handle becomes a shared timeline of gala's, and the export structure
/// comes out of the chain because lavapipe would refuse the create.
/// Every other semaphore goes down untouched.
extern "system" fn vkCreateSemaphore(
    device: usize,
    create_info: *const VkSemaphoreCreateInfo,
    allocator: *const c_void,
    semaphore: *mut u64,
) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = device_proc(gdpa, device, b"vkCreateSemaphore\0");
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(
        usize,
        *const VkSemaphoreCreateInfo,
        *const c_void,
        *mut u64,
    ) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let create: Pfn = unsafe { typed(down) };

    let type_at = find_in(chain_of(create_info), ST_SEMAPHORE_TYPE_CREATE_INFO)
        as *const VkSemaphoreTypeCreateInfo;
    let export_at = find_in(chain_of(create_info), ST_EXPORT_SEMAPHORE_CREATE_INFO)
        as *const VkExportSemaphoreCreateInfo;
    // SAFETY: structures of those types in the caller's chain, or none.
    let shared = unsafe {
        !type_at.is_null()
            && (*type_at).semaphore_type == SEMAPHORE_TYPE_TIMELINE
            && !export_at.is_null()
            && (*export_at).handle_types & HANDLE_TYPE_OPAQUE_WIN32_KMT != 0
    };
    if !shared {
        // SAFETY: the caller's arguments, passed on unchanged.
        return unsafe { create(device, create_info, allocator, semaphore) };
    }
    // SAFETY: the caller's create info and the type structure found in
    // its chain.
    let (asked, asked_type) = unsafe { (*create_info, *type_at) };
    let mut input = [0u8; 8];
    input.copy_from_slice(&asked_type.initial_value.to_le_bytes());
    let mut out = [0u8; 4];
    if let Err(status) = control(gala_sharedgpu::IOCTL_FENCE_CREATE, &input, &mut out) {
        unsupported(b"vk_layer_gala.dll!no shared timeline", u64::from(status));
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let global = u32::from_le_bytes(out);
    // The chain goes down without the export structure, the only one of
    // the three the driver cannot answer for: the type structure is
    // copied and relinked past it. A caller that chains anything else
    // would have it dropped here, so the row says so rather than the
    // driver quietly not seeing it.
    let mut rewritten_type = asked_type;
    // SAFETY: the export structure found in the caller's chain.
    let after_export = unsafe { (*export_at).p_next };
    if asked_type.p_next == export_at.cast() {
        rewritten_type.p_next = after_export;
    } else {
        rewritten_type.p_next = core::ptr::null();
    }
    if !rewritten_type.p_next.is_null() || asked.p_next != type_at.cast() {
        unsupported(b"vk_layer_gala.dll!semaphore chain", chain_len(chain_of(create_info)));
        rewritten_type.p_next = core::ptr::null();
    }
    let mut rewritten = asked;
    rewritten.p_next = (&rewritten_type as *const VkSemaphoreTypeCreateInfo).cast();
    // SAFETY: the caller's arguments with a chain of this call's own,
    // which outlives the call.
    let result = unsafe { create(device, &rewritten, allocator, semaphore) };
    if result != VK_SUCCESS {
        timeline_release(global);
        return result;
    }
    // SAFETY: a successful create filled it.
    let made = unsafe { *semaphore };
    let room = with_tables(|state| match state.semaphores.iter_mut().find(|s| s.global == 0) {
        Some(slot) => {
            *slot = SemaphoreSlot { device, semaphore: made, global, owner: true };
            true
        }
        None => false,
    });
    if !room {
        unsupported(b"vk_layer_gala.dll!semaphore table full", SEMAPHORES as u64);
        timeline_release(global);
        // SAFETY: a semaphore this call made and no one else has.
        unsafe { destroy_semaphore_below(device, gdpa, made, allocator) };
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    reached(b"vk_layer_gala.dll!shared timeline made", asked_type.initial_value);
    VK_SUCCESS
}

/// Lets a shared timeline go, saying so if the kernel refuses.
fn timeline_release(global: u32) {
    if let Err(status) =
        control(gala_sharedgpu::IOCTL_FENCE_RELEASE, &global.to_le_bytes(), &mut [])
    {
        unsupported(b"vk_layer_gala.dll!timeline release refused", u64::from(status));
    }
}

/// `vkDestroySemaphore` on the next link down.
///
/// # Safety
/// `semaphore` is one the device below made and nothing else holds.
unsafe fn destroy_semaphore_below(
    device: usize,
    gdpa: usize,
    semaphore: u64,
    allocator: *const c_void,
) {
    let down = device_proc(gdpa, device, b"vkDestroySemaphore\0");
    if down == 0 {
        return;
    }
    type Pfn = unsafe extern "system" fn(usize, u64, *const c_void);
    // SAFETY: the next link answered for this very name.
    let destroy: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's promise about `semaphore`.
    unsafe { destroy(device, semaphore, allocator) };
}

/// `vkDestroySemaphore`: the shared timeline behind it, if there is
/// one, is let go first.
extern "system" fn vkDestroySemaphore(device: usize, semaphore: u64, allocator: *const c_void) {
    let Some(gdpa) = device_down(device) else {
        return;
    };
    let held = with_tables(|state| {
        match state
            .semaphores
            .iter_mut()
            .find(|s| s.device == device && s.semaphore == semaphore && s.global != 0)
        {
            Some(slot) => {
                let global = slot.global;
                *slot = NO_SEMAPHORE;
                Some(global)
            }
            None => None,
        }
    });
    if let Some(global) = held {
        timeline_release(global);
    }
    // SAFETY: the caller's semaphore, which is its own to destroy.
    unsafe { destroy_semaphore_below(device, gdpa, semaphore, allocator) };
}

/// `vkGetSemaphoreWin32HandleKHR`: the global handle of the shared
/// timeline behind a semaphore, which is what a Direct3D runtime hands
/// the other device.
extern "system" fn vkGetSemaphoreWin32HandleKHR(
    device: usize,
    info: *const VkSemaphoreGetWin32HandleInfoKHR,
    handle: *mut usize,
) -> VkResult {
    if info.is_null() || handle.is_null() {
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    // SAFETY: the caller's structure.
    let asked = unsafe { &*info };
    if asked.handle_type != HANDLE_TYPE_OPAQUE_WIN32_KMT {
        unsupported(b"vk_layer_gala.dll!semaphore handle type", u64::from(asked.handle_type));
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    let Some((global, _)) = semaphore_of(device, asked.semaphore) else {
        unsupported(b"vk_layer_gala.dll!semaphore not shared", 0);
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    };
    // SAFETY: the caller's output.
    unsafe { *handle = global as usize };
    reached(b"vk_layer_gala.dll!timeline handle given", u64::from(global));
    VK_SUCCESS
}

/// `vkImportSemaphoreWin32HandleKHR`: this semaphore now stands for the
/// shared timeline the handle names. The timeline this layer made for it
/// a moment ago (a program asks for an exportable semaphore and then
/// imports into it) is let go, and the driver's own semaphore is brought
/// up to where the shared timeline stands.
extern "system" fn vkImportSemaphoreWin32HandleKHR(
    device: usize,
    info: *const VkImportSemaphoreWin32HandleInfoKHR,
) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    if info.is_null() {
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    // SAFETY: the caller's structure.
    let asked = unsafe { &*info };
    if asked.handle_type != HANDLE_TYPE_OPAQUE_WIN32_KMT {
        unsupported(b"vk_layer_gala.dll!semaphore import type", u64::from(asked.handle_type));
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    let global = asked.handle as u32;
    let mut out = [0u8; 8];
    if let Err(status) = control(gala_sharedgpu::IOCTL_FENCE_OPEN, &global.to_le_bytes(), &mut out)
    {
        unsupported(b"vk_layer_gala.dll!timeline not there", u64::from(status));
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    }
    let value = u64::from_le_bytes(out);
    let made = with_tables(|state| {
        match state
            .semaphores
            .iter_mut()
            .find(|s| s.device == device && s.semaphore == asked.semaphore && s.global != 0)
        {
            Some(slot) => {
                let previous = slot.owner.then_some(slot.global);
                slot.global = global;
                slot.owner = false;
                Some(previous)
            }
            None => None,
        }
    });
    let made = match made {
        Some(previous) => previous,
        None => {
            let room =
                with_tables(|state| match state.semaphores.iter_mut().find(|s| s.global == 0) {
                    Some(slot) => {
                        *slot = SemaphoreSlot {
                            device,
                            semaphore: asked.semaphore,
                            global,
                            owner: false,
                        };
                        true
                    }
                    None => false,
                });
            if !room {
                unsupported(b"vk_layer_gala.dll!semaphore table full", SEMAPHORES as u64);
                timeline_release(global);
                return VK_ERROR_OUT_OF_HOST_MEMORY;
            }
            None
        }
    };
    if let Some(previous) = made {
        timeline_release(previous);
    }
    catch_up(device, gdpa, asked.semaphore, value);
    reached(b"vk_layer_gala.dll!timeline imported", value);
    VK_SUCCESS
}

/// The shared answer of `vkGetSemaphoreCounterValue` and its KHR
/// spelling: for a shared semaphore, where the shared timeline stands.
fn semaphore_counter_value(
    device: usize,
    semaphore: u64,
    value: *mut u64,
    name: &[u8],
) -> VkResult {
    if let Some((global, _)) = semaphore_of(device, semaphore) {
        return match timeline_value(global) {
            Ok(at) if !value.is_null() => {
                // SAFETY: the caller's output.
                unsafe { *value = at };
                VK_SUCCESS
            }
            Ok(_) => VK_ERROR_INVALID_EXTERNAL_HANDLE,
            Err(_) => VK_ERROR_INVALID_EXTERNAL_HANDLE,
        };
    }
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let down = device_proc(gdpa, device, name);
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(usize, u64, *mut u64) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let read: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { read(device, semaphore, value) }
}

extern "system" fn vkGetSemaphoreCounterValue(
    device: usize,
    semaphore: u64,
    value: *mut u64,
) -> VkResult {
    semaphore_counter_value(device, semaphore, value, b"vkGetSemaphoreCounterValue\0")
}

extern "system" fn vkGetSemaphoreCounterValueKHR(
    device: usize,
    semaphore: u64,
    value: *mut u64,
) -> VkResult {
    semaphore_counter_value(device, semaphore, value, b"vkGetSemaphoreCounterValueKHR\0")
}

/// The shared answer of `vkSignalSemaphore` and its KHR spelling: a
/// shared timeline moves in the kernel, where the other side sees it,
/// and the driver's own semaphore is moved with it.
fn signal_semaphore(device: usize, info: *const VkSemaphoreSignalInfo, name: &[u8]) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    if !info.is_null() {
        // SAFETY: the caller's structure.
        let asked = unsafe { &*info };
        if let Some((global, _)) = semaphore_of(device, asked.semaphore) {
            if let Err(status) = timeline_signal(global, asked.value) {
                unsupported(b"vk_layer_gala.dll!timeline signal refused", u64::from(status));
                return VK_ERROR_INVALID_EXTERNAL_HANDLE;
            }
            catch_up(device, gdpa, asked.semaphore, asked.value);
            return VK_SUCCESS;
        }
    }
    let down = device_proc(gdpa, device, name);
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(usize, *const VkSemaphoreSignalInfo) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let signal: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    unsafe { signal(device, info) }
}

extern "system" fn vkSignalSemaphore(
    device: usize,
    info: *const VkSemaphoreSignalInfo,
) -> VkResult {
    signal_semaphore(device, info, b"vkSignalSemaphore\0")
}

extern "system" fn vkSignalSemaphoreKHR(
    device: usize,
    info: *const VkSemaphoreSignalInfo,
) -> VkResult {
    signal_semaphore(device, info, b"vkSignalSemaphoreKHR\0")
}

/// The shared answer of `vkWaitSemaphores` and its KHR spelling. A wait
/// on one shared timeline is the kernel's to answer; a wait naming more
/// than one semaphore with a shared one among them is not something any
/// caller here makes, and the row says so rather than the layer
/// guessing at which of them to wait on in what order.
fn wait_semaphores(
    device: usize,
    info: *const VkSemaphoreWaitInfo,
    timeout: u64,
    name: &[u8],
) -> VkResult {
    let Some(gdpa) = device_down(device) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    if !info.is_null() {
        // SAFETY: the caller's structure.
        let asked = unsafe { &*info };
        let count = asked.semaphore_count as usize;
        if count != 0 && !asked.semaphores.is_null() && !asked.values.is_null() {
            // SAFETY: the caller's arrays of that many entries.
            let (semaphores, values) = unsafe {
                (
                    core::slice::from_raw_parts(asked.semaphores, count),
                    core::slice::from_raw_parts(asked.values, count),
                )
            };
            let shared = semaphores.iter().filter(|s| semaphore_of(device, **s).is_some()).count();
            if shared == 1 && count == 1 {
                let (global, _) = semaphore_of(device, semaphores[0]).unwrap_or((0, false));
                return match timeline_wait(global, values[0], timeout) {
                    Ok(()) => {
                        catch_up(device, gdpa, semaphores[0], values[0]);
                        VK_SUCCESS
                    }
                    Err(STATUS_TIMEOUT) => {
                        wait_timed_out(timeout);
                        VK_TIMEOUT
                    }
                    Err(status) => {
                        unsupported(b"vk_layer_gala.dll!timeline wait refused", u64::from(status));
                        VK_ERROR_INVALID_EXTERNAL_HANDLE
                    }
                };
            }
            if shared != 0 {
                unsupported(b"vk_layer_gala.dll!wait over several semaphores", count as u64);
            }
        }
    }
    let down = device_proc(gdpa, device, name);
    if down == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    type Pfn = unsafe extern "system" fn(usize, *const VkSemaphoreWaitInfo, u64) -> VkResult;
    // SAFETY: the next link answered for this very name.
    let wait: Pfn = unsafe { typed(down) };
    // SAFETY: the caller's arguments, passed on unchanged.
    let result = unsafe { wait(device, info, timeout) };
    if result == VK_TIMEOUT {
        wait_timed_out(timeout);
    }
    result
}

/// The row of a `vkWaitSemaphores` that ended in VK_TIMEOUT: the
/// timeout it was asked for (ns), a poll's apart, since a wait that a
/// caller meant to last and that came with a timeout of 0 is a bug of
/// the caller's that nothing else shows (the crate's doc).
fn wait_timed_out(timeout: u64) {
    if timeout == 0 {
        reached(b"vk_layer_gala.dll!vkWaitSemaphores not done at a zero timeout", 0);
    } else {
        reached(b"vk_layer_gala.dll!vkWaitSemaphores timed out", timeout);
    }
}

extern "system" fn vkWaitSemaphores(
    device: usize,
    info: *const VkSemaphoreWaitInfo,
    timeout: u64,
) -> VkResult {
    wait_semaphores(device, info, timeout, b"vkWaitSemaphores\0")
}

extern "system" fn vkWaitSemaphoresKHR(
    device: usize,
    info: *const VkSemaphoreWaitInfo,
    timeout: u64,
) -> VkResult {
    wait_semaphores(device, info, timeout, b"vkWaitSemaphoresKHR\0")
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
