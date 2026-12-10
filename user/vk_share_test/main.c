/* Sharing a Vulkan allocation between two devices of one process by a
 * win32 KMT handle, and the metadata channel beside it (ROADMAP GPU G2):
 * the sequence gala's shipped D3D11, DXVK 3.2, performs for a
 * D3D11_RESOURCE_MISC_SHARED texture, which is how Office's compositor
 * gets the frames Word draws.
 *
 * Two halves, measured from two different authorities, and the header
 * says which is which because they are not the same kind of claim:
 *
 * 1. The Vulkan half is the Vulkan specification's (1.1 core plus
 *    VK_KHR_external_memory_win32) and is what a real Windows machine
 *    with a GPU driver does, so this program is worth running there:
 *    - vkEnumerateDeviceExtensionProperties with a NULL layer name
 *      reports VK_KHR_external_memory_win32. The loader documents this
 *      list as the union of the drivers' extensions and the implicit
 *      layers' (LoaderApplicationInterface.md), which is how gala
 *      provides it over a software driver that has none.
 *    - vkGetPhysicalDeviceImageFormatProperties2 for B8G8R8A8_UNORM,
 *      OPTIMAL, COLOR_ATTACHMENT | SAMPLED, asked about
 *      OPAQUE_WIN32_KMT, reports externalFeatures with both
 *      EXPORTABLE and IMPORTABLE. This is the gate DXVK's
 *      DxvkImage::canShareImage reads; without it DXVK refuses the
 *      texture with "VK_KHR_EXTERNAL_MEMORY_WIN32 not supported".
 *      Measured on a current discrete-GPU driver: 0x6 (both bits, not
 *      DEDICATED_ONLY) with compatibleHandleTypes the KMT bit alone.
 *      Drivers differ, and an older integrated one answers
 *      VK_ERROR_FORMAT_NOT_SUPPORTED for the same format, so the
 *      program picks the first adapter that answers rather than the
 *      first adapter.
 *    - Memory allocated with VkExportMemoryAllocateInfo yields a
 *      handle from vkGetMemoryWin32HandleKHR; a KMT handle fits in 32
 *      bits and is not an NT handle, so it is never closed.
 *    - A second device importing that handle with
 *      VkImportMemoryWin32HandleInfoKHR gets the same pages: a pattern
 *      written through one mapping is read through the other, and a
 *      word written back through the second is seen by the first.
 *    - An image the second device describes the same way, bound to the
 *      imported allocation, can be written as a descriptor through
 *      VK_EXT_descriptor_heap's vkWriteResourceDescriptorsEXT with no
 *      VkImageView ever created. That is DXVK 3.2's descriptor path
 *      for a shader-resource view (src/dxvk/dxvk_memory.cpp,
 *      DxvkResourceImageViewMap::createImageView), and the one it
 *      takes on a software driver: its allow-list of drivers to enable
 *      heaps for names VK_DRIVER_ID_MESA_LLVMPIPE. So this is the call
 *      that turns a shared image into something a draw can read, and
 *      the place a driver that cannot build the descriptor finds out.
 *      Two cases here ask only for a descriptor type the image's own
 *      usage allows, which is what the specification requires of a
 *      view and what a driver is entitled to assume. The third asks
 *      for one it does not, on an image created with
 *      VK_IMAGE_CREATE_EXTENDED_USAGE_BIT -- the specification's own
 *      exception, which says an image may be viewed with usages it
 *      does not list and rests the view's legality on the view
 *      format's features instead. So that write is legal and the
 *      driver is what has to widen; a driver that honours the flag
 *      builds the descriptor, while lavapipe derives an image's
 *      bindings from the creation usage alone
 *      (src/gallium/frontends/lavapipe/lvp_image.c). The case is here
 *      to be named rather than assumed, and its image is created
 *      VK_IMAGE_USAGE_TRANSFER_SRC_BIT so a sampler view exists for
 *      lavapipe to hand back either way: the measurement is a row in
 *      the ledger, not a crash.
 *
 * 2. The metadata half is DXVK's own protocol, published in its source
 *    (src/util/util_shared_res.cpp), not anything Windows has. DXVK
 *    carries a shared texture's description out of band through a
 *    device it opens as "\\.\SharedGpuResource": IOCTL 1 names the KMT
 *    handle the open refers to, IOCTL 4 stores the description and
 *    IOCTL 5 reads it back. D3D11Device::OpenSharedResourceGeneric has
 *    no other path on win32, so a program that opens a shared texture
 *    fails without it. gala answers it because gala's D3D11 *is* DXVK;
 *    a real Windows machine has no such device and stops at the open of
 *    it, which is the measurement, not a failure of this program.
 *
 * Prints "vk_share_test: ok", or exits with the number of the failing
 * check. Without vulkan-1.dll or a Vulkan driver it prints
 * "vk_share_test: skipped (...)" and exits 0, as vk_test does. */
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <winioctl.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <string.h>

static int check;
static VkResult last;
#define CHECK(cond) do { check++; if (!(cond)) { printf("vk_share_test: check %d (line %d) failed (VkResult %d, last error %lu)\n", check, __LINE__, (int)last, GetLastError()); fflush(stdout); ExitProcess(check); } } while (0)
#define VK(call) do { last = (call); CHECK(last == VK_SUCCESS); } while (0)

/* DXVK's shared-resource device, src/util/util_shared_res.cpp. */
#define IOCTL_SHARED_GPU_RESOURCE_OPEN         CTL_CODE(FILE_DEVICE_VIDEO, 1, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_SHARED_GPU_RESOURCE_SET_METADATA CTL_CODE(FILE_DEVICE_VIDEO, 4, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_SHARED_GPU_RESOURCE_GET_METADATA CTL_CODE(FILE_DEVICE_VIDEO, 5, METHOD_BUFFERED, FILE_READ_ACCESS)

/* IOCTL 1's input, DXVK's anonymous struct spelled out. */
struct shared_resource_open {
    unsigned int kmt_handle;
    WCHAR name[1];
};

/* The size of DxvkSharedTextureMetadata (twelve UINTs: Width, Height,
 * MipLevels, ArraySize, Format, SampleDesc.Count, SampleDesc.Quality,
 * Usage, BindFlags, CPUAccessFlags, MiscFlags, TextureLayout). This
 * program stores a pattern of that size: the device keeps a blob and
 * does not read it. */
#define METADATA_SIZE 48

#define HANDLE_TYPE VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_KMT_BIT
#define SHARED_SIZE 4096

static PFN_vkGetInstanceProcAddr get_instance_proc;
static VkInstance instance;

/* Set when the adapter offers VK_EXT_descriptor_heap, cleared again if
 * a device would not take it. The descriptor size is a property of the
 * physical device, so it comes from the instance's dispatch; the write
 * itself is a device function and lives in struct dev. */
static int descriptor_heap;
static PFN_vkGetPhysicalDeviceDescriptorSizeEXT get_descriptor_size;

#define INSTANCE_FNS(X) \
    X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkGetPhysicalDeviceProperties) \
    X(vkGetPhysicalDeviceMemoryProperties) X(vkGetPhysicalDeviceQueueFamilyProperties) \
    X(vkEnumerateDeviceExtensionProperties) X(vkGetPhysicalDeviceImageFormatProperties2) \
    X(vkGetPhysicalDeviceFeatures2) X(vkCreateDevice) X(vkGetDeviceProcAddr)
#define DECLARE(f) static PFN_##f f;
INSTANCE_FNS(DECLARE)

/* One device and the functions of its own dispatch: a layer between the
 * program and the driver gives each device its own pointers, so the two
 * devices must not share a table. */
struct dev {
    VkDevice handle;
    PFN_vkDestroyDevice destroy_device;
    PFN_vkAllocateMemory allocate_memory;
    PFN_vkFreeMemory free_memory;
    PFN_vkMapMemory map_memory;
    PFN_vkUnmapMemory unmap_memory;
    PFN_vkCreateImage create_image;
    PFN_vkDestroyImage destroy_image;
    PFN_vkGetImageMemoryRequirements image_requirements;
    PFN_vkBindImageMemory bind_image_memory;
    PFN_vkGetMemoryWin32HandleKHR get_win32_handle;
    /* Resolved only where VK_EXT_descriptor_heap was enabled. */
    PFN_vkWriteResourceDescriptorsEXT write_resource_descriptors;
};

static PFN_vkVoidFunction instance_fn(const char *name) {
    PFN_vkVoidFunction f = get_instance_proc(instance, name);
    if (!f)
        printf("vk_share_test: no %s\n", name);
    CHECK(f != NULL);
    return f;
}

static PFN_vkVoidFunction device_fn(VkDevice d, const char *name) {
    PFN_vkVoidFunction f = vkGetDeviceProcAddr(d, name);
    if (!f)
        printf("vk_share_test: no %s\n", name);
    CHECK(f != NULL);
    return f;
}

static void skipped(const char *why) {
    printf("vk_share_test: skipped (%s)\n", why);
    fflush(stdout);
    ExitProcess(0);
}

/* A host-visible, host-coherent memory type, so a mapping of the shared
 * allocation reads what the other device wrote without a flush. */
static uint32_t memory_type(VkPhysicalDevice phys, uint32_t bits) {
    VkPhysicalDeviceMemoryProperties props;
    uint32_t i;
    vkGetPhysicalDeviceMemoryProperties(phys, &props);
    for (i = 0; i < props.memoryTypeCount; i++) {
        VkMemoryPropertyFlags f = props.memoryTypes[i].propertyFlags;
        if ((bits & (1u << i)) &&
            (f & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) &&
            (f & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT))
            return i;
    }
    return ~0u;
}

/* Any memory type the resource allows: an OPTIMAL image on a discrete
 * adapter is device-local only, so the dedicated allocation below must
 * not ask for a mappable one. */
static uint32_t any_memory_type(VkPhysicalDevice phys, uint32_t bits) {
    VkPhysicalDeviceMemoryProperties props;
    uint32_t i;
    vkGetPhysicalDeviceMemoryProperties(phys, &props);
    for (i = 0; i < props.memoryTypeCount; i++)
        if (bits & (1u << i))
            return i;
    return ~0u;
}

static void open_device(VkPhysicalDevice phys, uint32_t family, struct dev *d) {
    const char *exts[] = { VK_KHR_EXTERNAL_MEMORY_WIN32_EXTENSION_NAME,
                           VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME };
    float priority = 1.0f;
    VkDeviceQueueCreateInfo queue = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO };
    VkPhysicalDeviceDescriptorHeapFeaturesEXT heap = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_HEAP_FEATURES_EXT
    };
    VkPhysicalDeviceFeatures2 features = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2 };
    VkDeviceCreateInfo info = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO };
    queue.queueFamilyIndex = family;
    queue.queueCount = 1;
    queue.pQueuePriorities = &priority;
    info.queueCreateInfoCount = 1;
    info.pQueueCreateInfos = &queue;
    info.enabledExtensionCount = 1;
    info.ppEnabledExtensionNames = exts;
    /* The descriptor heap is a feature as well as an extension, so a
     * device that is to use it must be told to turn it on. A device
     * that will not take it is a measurement and not a failure: it
     * says the descriptor route is not open here, and the step that
     * needs it says so and measures nothing. */
    if (descriptor_heap) {
        heap.descriptorHeap = VK_TRUE;
        features.pNext = &heap;
        info.pNext = &features;
        info.enabledExtensionCount = 2;
        last = vkCreateDevice(phys, &info, NULL, &d->handle);
        if (last != VK_SUCCESS) {
            printf("vk_share_test: no device with %s (VkResult %d)\n",
                   VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME, (int)last);
            descriptor_heap = 0;
            info.pNext = NULL;
            info.enabledExtensionCount = 1;
        }
    }
    if (!descriptor_heap)
        VK(vkCreateDevice(phys, &info, NULL, &d->handle));
    d->destroy_device = (PFN_vkDestroyDevice)device_fn(d->handle, "vkDestroyDevice");
    d->allocate_memory = (PFN_vkAllocateMemory)device_fn(d->handle, "vkAllocateMemory");
    d->free_memory = (PFN_vkFreeMemory)device_fn(d->handle, "vkFreeMemory");
    d->map_memory = (PFN_vkMapMemory)device_fn(d->handle, "vkMapMemory");
    d->unmap_memory = (PFN_vkUnmapMemory)device_fn(d->handle, "vkUnmapMemory");
    d->create_image = (PFN_vkCreateImage)device_fn(d->handle, "vkCreateImage");
    d->destroy_image = (PFN_vkDestroyImage)device_fn(d->handle, "vkDestroyImage");
    d->image_requirements =
        (PFN_vkGetImageMemoryRequirements)device_fn(d->handle, "vkGetImageMemoryRequirements");
    d->bind_image_memory =
        (PFN_vkBindImageMemory)device_fn(d->handle, "vkBindImageMemory");
    d->get_win32_handle =
        (PFN_vkGetMemoryWin32HandleKHR)device_fn(d->handle, "vkGetMemoryWin32HandleKHR");
    d->write_resource_descriptors = NULL;
    if (descriptor_heap)
        d->write_resource_descriptors = (PFN_vkWriteResourceDescriptorsEXT)device_fn(
            d->handle, "vkWriteResourceDescriptorsEXT");
}

/* DXVK's openKmtHandle: a fresh open of the device, told which KMT
 * handle it refers to. */
static HANDLE open_kmt_handle(HANDLE kmt) {
    struct shared_resource_open input;
    HANDLE h = CreateFileA("\\\\.\\SharedGpuResource", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return h;
    memset(&input, 0, sizeof(input));
    input.kmt_handle = (unsigned int)(uintptr_t)kmt;
    if (!DeviceIoControl(h, IOCTL_SHARED_GPU_RESOURCE_OPEN, &input, sizeof(input), NULL, 0, NULL,
                         NULL)) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

/* Step 8's body: one shared image of the given usage, created on `w`,
 * exported as a KMT handle, imported on `r` as an image described the
 * same way, and a descriptor written for it -- without a VkImageView,
 * which is how DXVK's descriptor-heap path describes a shader-resource
 * view. With `want` negative the descriptor type follows the usage the
 * way DXVK chooses it (STORAGE before INPUT_ATTACHMENT before SAMPLED),
 * so the type asked for is one the image was created for; a `want` names
 * a type instead, which is how the extended-usage case asks for one the
 * usage does not list. `flags` are the image's create flags.
 *
 * Returns the write's VkResult, or VK_ERROR_FORMAT_NOT_SUPPORTED when
 * the adapter does not offer the usage as a shareable image at all --
 * which is an answer about the adapter, not a failure of the program. */
static VkResult shared_image_descriptor(VkPhysicalDevice gpu, struct dev *w, struct dev *r,
                                        VkImageUsageFlags usage, VkImageCreateFlags flags,
                                        int want) {
    VkPhysicalDeviceExternalImageFormatInfo external_info = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO
    };
    VkPhysicalDeviceImageFormatInfo2 format_info = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2
    };
    VkExternalImageFormatProperties external_props = {
        VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES
    };
    VkImageFormatProperties2 format_props = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2 };
    VkExternalMemoryImageCreateInfo image_external = {
        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO
    };
    VkImageCreateInfo image_info = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO };
    VkMemoryDedicatedAllocateInfo dedicated = {
        VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO
    };
    VkExportMemoryAllocateInfo export_info = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO };
    VkImportMemoryWin32HandleInfoKHR import_info = {
        VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR
    };
    VkMemoryAllocateInfo alloc = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO };
    VkMemoryGetWin32HandleInfoKHR get_handle = {
        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR
    };
    VkImageViewUsageCreateInfo view_usage = { VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO };
    VkImageViewCreateInfo view_info = { VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, &view_usage };
    VkImageDescriptorInfoEXT image_desc = { VK_STRUCTURE_TYPE_IMAGE_DESCRIPTOR_INFO_EXT };
    VkResourceDescriptorInfoEXT resource = { VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT };
    VkHostAddressRangeEXT range;
    VkMemoryRequirements requirements;
    VkImage source = VK_NULL_HANDLE, target = VK_NULL_HANDLE;
    VkImage widened = VK_NULL_HANDLE;
    VkDeviceMemory source_memory = VK_NULL_HANDLE, target_memory = VK_NULL_HANDLE;
    HANDLE kmt = INVALID_HANDLE_VALUE;
    unsigned char descriptor[256];
    VkDeviceSize size;
    VkDescriptorType type;
    VkResult written;
    uint32_t mem_type;

    type = want >= 0 ? (VkDescriptorType)want
         : (usage & VK_IMAGE_USAGE_STORAGE_BIT) ? VK_DESCRIPTOR_TYPE_STORAGE_IMAGE
         : (usage & VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT) ? VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT
         : VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;

    /* DXVK's canShareImage gate again, for this usage: an adapter that
     * will not share an image of it has nothing further to say. */
    external_info.handleType = HANDLE_TYPE;
    format_info.pNext = &external_info;
    format_info.format = VK_FORMAT_B8G8R8A8_UNORM;
    format_info.type = VK_IMAGE_TYPE_2D;
    format_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    format_info.usage = usage;
    format_info.flags = flags;
    format_props.pNext = &external_props;
    if (vkGetPhysicalDeviceImageFormatProperties2(gpu, &format_info, &format_props) != VK_SUCCESS)
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    if (!(external_props.externalMemoryProperties.externalMemoryFeatures &
          VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT))
        return VK_ERROR_FORMAT_NOT_SUPPORTED;

    image_external.handleTypes = HANDLE_TYPE;
    image_info.pNext = &image_external;
    image_info.flags = flags;
    image_info.imageType = VK_IMAGE_TYPE_2D;
    image_info.format = VK_FORMAT_B8G8R8A8_UNORM;
    image_info.extent.width = 64;
    image_info.extent.height = 64;
    image_info.extent.depth = 1;
    image_info.mipLevels = 1;
    image_info.arrayLayers = 1;
    image_info.samples = VK_SAMPLE_COUNT_1_BIT;
    image_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    image_info.usage = usage;
    image_info.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

    VK(w->create_image(w->handle, &image_info, NULL, &source));
    w->image_requirements(w->handle, source, &requirements);
    mem_type = any_memory_type(gpu, requirements.memoryTypeBits);
    CHECK(mem_type != ~0u);
    dedicated.image = source;
    export_info.handleTypes = HANDLE_TYPE;
    export_info.pNext = &dedicated;
    alloc.pNext = &export_info;
    alloc.allocationSize = requirements.size;
    alloc.memoryTypeIndex = mem_type;
    VK(w->allocate_memory(w->handle, &alloc, NULL, &source_memory));
    VK(w->bind_image_memory(w->handle, source, source_memory, 0));
    get_handle.memory = source_memory;
    get_handle.handleType = HANDLE_TYPE;
    VK(w->get_win32_handle(w->handle, &get_handle, &kmt));
    CHECK(kmt != INVALID_HANDLE_VALUE && kmt != NULL);

    /* The importing side describes the image the same way and binds the
     * exported allocation to it, which is what OpenSharedResource does
     * once the description has come through the metadata channel. */
    VK(r->create_image(r->handle, &image_info, NULL, &target));
    r->image_requirements(r->handle, target, &requirements);
    mem_type = any_memory_type(gpu, requirements.memoryTypeBits);
    CHECK(mem_type != ~0u);
    dedicated.image = target;
    import_info.handleType = HANDLE_TYPE;
    import_info.handle = kmt;
    import_info.pNext = &dedicated;
    alloc.pNext = &import_info;
    alloc.allocationSize = requirements.size;
    alloc.memoryTypeIndex = mem_type;
    VK(r->allocate_memory(r->handle, &alloc, NULL, &target_memory));
    VK(r->bind_image_memory(r->handle, target, target_memory, 0));

    /* The descriptor, with no view object of its own: the size the
     * adapter reports for the type is the room the write needs. */
    size = get_descriptor_size(gpu, type);
    printf("vk_share_test: descriptor type %u is %u bytes\n", (unsigned)type, (unsigned)size);
    CHECK(size != 0 && size <= sizeof(descriptor));
    memset(descriptor, 0, sizeof(descriptor));
    /* DXVK names the view for the one bit it picked the descriptor type
     * from (src/dxvk/dxvk_image.h, DxvkImageViewKey::usage), so this
     * does too: with the extended-usage flag that is a bit the image
     * does not list, which is the whole of what the case measures. */
    view_usage.usage = type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE ? VK_IMAGE_USAGE_STORAGE_BIT
                     : type == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT
                           ? VK_IMAGE_USAGE_INPUT_ATTACHMENT_BIT
                           : VK_IMAGE_USAGE_SAMPLED_BIT;
    view_info.image = target;
    view_info.viewType = VK_IMAGE_VIEW_TYPE_2D;
    view_info.format = VK_FORMAT_B8G8R8A8_UNORM;
    view_info.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    view_info.subresourceRange.levelCount = 1;
    view_info.subresourceRange.layerCount = 1;
    image_desc.pView = &view_info;
    image_desc.layout = type == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE
                            ? VK_IMAGE_LAYOUT_GENERAL
                            : VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
    resource.type = type;
    resource.data.pImage = &image_desc;
    range.address = descriptor;
    range.size = (size_t)size;
    /* A program that needs an image it cannot have widens it by
     * creating another of the same shape with the usage it wanted and
     * moving the contents across, which leaves two live images of one
     * shape whose usages differ. The case that asks for a type its
     * image does not list is where telling them apart matters, so that
     * case creates the widened image and keeps it alive across the
     * write: the layer's rows must then say which of the two the
     * descriptor named. It is local and not shared, and no memory is
     * bound to it, because what the rows read is what an image was
     * created with. */
    if (want >= 0) {
        VkImageCreateInfo widened_info = image_info;
        widened_info.pNext = NULL;
        widened_info.flags = 0;
        widened_info.usage = usage | view_usage.usage;
        VK(r->create_image(r->handle, &widened_info, NULL, &widened));
    }
    written = r->write_resource_descriptors(r->handle, 1u, &resource, &range);

    if (widened != VK_NULL_HANDLE) {
        r->destroy_image(r->handle, widened, NULL);
    }
    r->destroy_image(r->handle, target, NULL);
    r->free_memory(r->handle, target_memory, NULL);
    w->destroy_image(w->handle, source, NULL);
    w->free_memory(w->handle, source_memory, NULL);
    return written;
}

int main(void) {
    HMODULE loader;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO };
    VkInstanceCreateInfo instance_info = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO };
    PFN_vkCreateInstance create_instance;
    VkPhysicalDevice phys[8];
    VkPhysicalDevice gpu = VK_NULL_HANDLE;
    VkPhysicalDeviceProperties props;
    VkQueueFamilyProperties families[16];
    VkExtensionProperties *exts;
    VkPhysicalDeviceExternalImageFormatInfo external_info = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO
    };
    VkPhysicalDeviceImageFormatInfo2 format_info = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2
    };
    VkExternalImageFormatProperties external_props = {
        VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES
    };
    VkImageFormatProperties2 format_props = { VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2 };
    VkExternalMemoryFeatureFlags features;
    VkExternalMemoryHandleTypeFlags compatible;
    VkExportMemoryAllocateInfo export_info = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO };
    VkImportMemoryWin32HandleInfoKHR import_info = {
        VK_STRUCTURE_TYPE_IMPORT_MEMORY_WIN32_HANDLE_INFO_KHR
    };
    VkMemoryAllocateInfo alloc = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO };
    VkMemoryGetWin32HandleInfoKHR get_handle = {
        VK_STRUCTURE_TYPE_MEMORY_GET_WIN32_HANDLE_INFO_KHR
    };
    VkExternalMemoryImageCreateInfo image_external = {
        VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO
    };
    VkImageCreateInfo image_info = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO };
    VkMemoryDedicatedAllocateInfo dedicated = {
        VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO
    };
    VkMemoryRequirements requirements;
    VkImage image = VK_NULL_HANDLE;
    VkDeviceMemory exported = VK_NULL_HANDLE, imported = VK_NULL_HANDLE;
    VkDeviceMemory image_memory = VK_NULL_HANDLE;
    struct dev writer, reader;
    HANDLE kmt = INVALID_HANDLE_VALUE, image_kmt = INVALID_HANDLE_VALUE, device_file;
    unsigned char metadata[METADATA_SIZE], read_back[METADATA_SIZE];
    uint32_t count, family = ~0u, type, i;
    DWORD returned;
    volatile uint32_t *write_view, *read_view;

    loader = LoadLibraryW(L"vulkan-1.dll");
    if (!loader)
        skipped("no vulkan-1.dll");
    get_instance_proc = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(loader,
                                                                         "vkGetInstanceProcAddr");
    CHECK(get_instance_proc != NULL);
    create_instance = (PFN_vkCreateInstance)get_instance_proc(NULL, "vkCreateInstance");
    CHECK(create_instance != NULL);

    app.pApplicationName = "vk_share_test";
    app.apiVersion = VK_API_VERSION_1_1;
    instance_info.pApplicationInfo = &app;
    last = create_instance(&instance_info, NULL, &instance);
    if (last == VK_ERROR_INCOMPATIBLE_DRIVER)
        skipped("no Vulkan driver");
    CHECK(last == VK_SUCCESS);
#define LOOKUP(f) f = (PFN_##f)instance_fn(#f);
    INSTANCE_FNS(LOOKUP)

    count = 8;
    last = vkEnumeratePhysicalDevices(instance, &count, phys);
    CHECK(last == VK_SUCCESS || last == VK_INCOMPLETE);
    if (!count)
        skipped("no physical device");
    /* 1. The adapter, by DXVK's canShareImage gate: the format must be
     * exportable and importable as a KMT handle, which is the handle
     * type DXVK asks for when a shared texture has no NTHANDLE flag.
     * This is a choice and not gpu because real drivers differ: a
     * current discrete-GPU driver reports EXPORTABLE | IMPORTABLE (0x6)
     * with KMT among the compatible handle types, while an older
     * integrated one answers VK_ERROR_FORMAT_NOT_SUPPORTED for the same
     * format. On gala there is one adapter, lavapipe. */
    external_info.handleType = HANDLE_TYPE;
    format_info.pNext = &external_info;
    format_info.format = VK_FORMAT_B8G8R8A8_UNORM;
    format_info.type = VK_IMAGE_TYPE_2D;
    format_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    format_info.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT;
    format_props.pNext = &external_props;
    for (i = 0; i < count; i++) {
        VkResult r;
        memset(&external_props.externalMemoryProperties, 0,
               sizeof(external_props.externalMemoryProperties));
        vkGetPhysicalDeviceProperties(phys[i], &props);
        r = vkGetPhysicalDeviceImageFormatProperties2(phys[i], &format_info, &format_props);
        features = external_props.externalMemoryProperties.externalMemoryFeatures;
        compatible = external_props.externalMemoryProperties.compatibleHandleTypes;
        printf("vk_share_test: device \"%s\" api %u.%u.%u type %u: KMT result %d"
               " features 0x%x compatible 0x%x\n", props.deviceName,
               VK_API_VERSION_MAJOR(props.apiVersion), VK_API_VERSION_MINOR(props.apiVersion),
               VK_API_VERSION_PATCH(props.apiVersion), (unsigned)props.deviceType, (int)r,
               (unsigned)features, (unsigned)compatible);
        if (gpu == VK_NULL_HANDLE && r == VK_SUCCESS &&
            (features & VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT) &&
            (features & VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) &&
            (compatible & HANDLE_TYPE))
            gpu = phys[i];
    }
    CHECK(gpu != VK_NULL_HANDLE);

    /* 2. The extension reaches the program through the loader's union of
     * the driver's device extensions and the implicit layers'. */
    VK(vkEnumerateDeviceExtensionProperties(gpu, NULL, &count, NULL));
    exts = HeapAlloc(GetProcessHeap(), 0, count * sizeof(*exts));
    CHECK(exts != NULL);
    VK(vkEnumerateDeviceExtensionProperties(gpu, NULL, &count, exts));
    for (i = 0; i < count; i++)
        if (!strcmp(exts[i].extensionName, VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME))
            descriptor_heap = 1;
    for (i = 0; i < count; i++)
        if (!strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_MEMORY_WIN32_EXTENSION_NAME))
            break;
    if (i == count)
        printf("vk_share_test: %s absent from %u device extensions\n",
               VK_KHR_EXTERNAL_MEMORY_WIN32_EXTENSION_NAME, count);
    CHECK(i < count);
    HeapFree(GetProcessHeap(), 0, exts);
    /* VK_EXT_descriptor_heap is DXVK 3.2's descriptor path and the one
     * it takes over a software driver, so where the adapter offers it
     * step 8 has something to measure and where it does not, nothing. */
    printf("vk_share_test: %s %s\n", VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME,
           descriptor_heap ? "offered" : "not offered");
    if (descriptor_heap) {
        get_descriptor_size = (PFN_vkGetPhysicalDeviceDescriptorSizeEXT)get_instance_proc(
            instance, "vkGetPhysicalDeviceDescriptorSizeEXT");
        CHECK(get_descriptor_size != NULL);
    }

    count = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(gpu, &count, families);
    for (i = 0; i < count; i++)
        if (families[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
            family = i;
            break;
        }
    CHECK(family != ~0u);

    /* Two devices of the one physical device, as two D3D11 devices of one
     * process are: one exports, the other imports. */
    open_device(gpu, family, &writer);
    open_device(gpu, family, &reader);

    /* 3. Exported memory yields a KMT handle: 32 bits wide, and not an
     * NT handle, so it is never closed. */
    alloc.allocationSize = SHARED_SIZE;
    type = memory_type(gpu, ~0u);
    CHECK(type != ~0u);
    alloc.memoryTypeIndex = type;
    export_info.handleTypes = HANDLE_TYPE;
    alloc.pNext = &export_info;
    VK(writer.allocate_memory(writer.handle, &alloc, NULL, &exported));
    get_handle.memory = exported;
    get_handle.handleType = HANDLE_TYPE;
    VK(writer.get_win32_handle(writer.handle, &get_handle, &kmt));
    printf("vk_share_test: kmt handle %s\n", kmt == INVALID_HANDLE_VALUE ? "invalid" : "given");
    CHECK(kmt != INVALID_HANDLE_VALUE && kmt != NULL);
    CHECK(((uintptr_t)kmt >> 32) == 0);
    /* The shape of a D3DKMT global handle: 32 bits with the top two
     * never both zero. Measured on a Windows machine with a current
     * driver, a shared D3D11 texture's handle has one of those bits set
     * (the same request answered with a 0x4... value and then a 0x8...
     * one), and a Direct3D runtime uses them to tell a global handle
     * from an NT handle: DXVK refuses one with neither set before it
     * asks the kernel anything. */
    printf("vk_share_test: kmt handle shape %s\n",
           ((uintptr_t)kmt & 0xc0000000u) ? "global" : "not a global handle");
    CHECK(((uintptr_t)kmt & 0xc0000000u) != 0);

    /* 4. The second device imports it and the two mappings are the same
     * pages, in both directions. */
    import_info.handleType = HANDLE_TYPE;
    import_info.handle = kmt;
    alloc.pNext = &import_info;
    VK(reader.allocate_memory(reader.handle, &alloc, NULL, &imported));
    VK(writer.map_memory(writer.handle, exported, 0, SHARED_SIZE, 0, (void **)&write_view));
    VK(reader.map_memory(reader.handle, imported, 0, SHARED_SIZE, 0, (void **)&read_view));
    for (i = 0; i < SHARED_SIZE / sizeof(*write_view); i++)
        write_view[i] = 0x5a000000u + i;
    for (i = 0; i < SHARED_SIZE / sizeof(*read_view); i++)
        if (read_view[i] != 0x5a000000u + i) {
            printf("vk_share_test: word %u reads 0x%08x, not 0x%08x\n", i, read_view[i],
                   0x5a000000u + i);
            break;
        }
    CHECK(i == SHARED_SIZE / sizeof(*read_view));
    read_view[7] = 0xa5a5a5a5u;
    CHECK(write_view[7] == 0xa5a5a5a5u);
    writer.unmap_memory(writer.handle, exported);
    reader.unmap_memory(reader.handle, imported);

    /* 5. An image's dedicated allocation exports too: the shape DXVK
     * uses for a shared texture. */
    image_external.handleTypes = HANDLE_TYPE;
    image_info.pNext = &image_external;
    image_info.imageType = VK_IMAGE_TYPE_2D;
    image_info.format = VK_FORMAT_B8G8R8A8_UNORM;
    image_info.extent.width = 64;
    image_info.extent.height = 64;
    image_info.extent.depth = 1;
    image_info.mipLevels = 1;
    image_info.arrayLayers = 1;
    image_info.samples = VK_SAMPLE_COUNT_1_BIT;
    image_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    image_info.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT;
    image_info.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    VK(writer.create_image(writer.handle, &image_info, NULL, &image));
    writer.image_requirements(writer.handle, image, &requirements);
    type = any_memory_type(gpu, requirements.memoryTypeBits);
    CHECK(type != ~0u);
    dedicated.image = image;
    export_info.pNext = &dedicated;
    alloc.pNext = &export_info;
    alloc.allocationSize = requirements.size;
    alloc.memoryTypeIndex = type;
    VK(writer.allocate_memory(writer.handle, &alloc, NULL, &image_memory));
    VK(writer.bind_image_memory(writer.handle, image, image_memory, 0));
    get_handle.memory = image_memory;
    VK(writer.get_win32_handle(writer.handle, &get_handle, &image_kmt));
    CHECK(image_kmt != INVALID_HANDLE_VALUE && image_kmt != NULL);
    export_info.pNext = NULL;

    /* 6. DXVK's metadata channel: a device named by the KMT handle keeps
     * the texture's description. A real Windows machine has no such
     * device and stops here. */
    device_file = open_kmt_handle(image_kmt);
    if (device_file == INVALID_HANDLE_VALUE)
        printf("vk_share_test: no \\\\.\\SharedGpuResource for the handle\n");
    CHECK(device_file != INVALID_HANDLE_VALUE);
    for (i = 0; i < METADATA_SIZE; i++)
        metadata[i] = (unsigned char)(0x10 + i);
    CHECK(DeviceIoControl(device_file, IOCTL_SHARED_GPU_RESOURCE_SET_METADATA, metadata,
                          METADATA_SIZE, NULL, 0, &returned, NULL));
    CloseHandle(device_file);

    /* A fresh open of the same handle reads the same bytes back, which is
     * what OpenSharedResource does. */
    device_file = open_kmt_handle(image_kmt);
    CHECK(device_file != INVALID_HANDLE_VALUE);
    memset(read_back, 0, sizeof(read_back));
    returned = 0;
    CHECK(DeviceIoControl(device_file, IOCTL_SHARED_GPU_RESOURCE_GET_METADATA, NULL, 0, read_back,
                          METADATA_SIZE, &returned, NULL));
    CHECK(returned == METADATA_SIZE);
    CHECK(memcmp(metadata, read_back, METADATA_SIZE) == 0);
    CloseHandle(device_file);

    /* 7. An unknown handle is not openable: the open names the resource,
     * so a handle nothing exported has nothing to name. */
    device_file = open_kmt_handle((HANDLE)(uintptr_t)0x0badf00d);
    CHECK(device_file == INVALID_HANDLE_VALUE);

    /* 8. A shared image, imported and described: the one call that
     * turns a shared texture into something a draw can read, and the
     * step a Word window's panes wait on. Two cases ask only for what
     * their image was created for: a sampled image, which is what a
     * compositor reads a scene texture as, and a storage image, which
     * is what a compute pass writes one as. The third asks for a
     * sampled image of an image created without that usage but with
     * VK_IMAGE_CREATE_EXTENDED_USAGE_BIT, which says it may be viewed
     * that way anyway -- legal, and the one case where a refusal is
     * the driver's and not the program's. */
    if (!descriptor_heap) {
        printf("vk_share_test: no descriptor heap, step 8 not measured\n");
    } else {
        static const VkImageUsageFlags cases[3] = {
            VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT,
            VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT |
                VK_IMAGE_USAGE_STORAGE_BIT,
            VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT
        };
        static const VkImageCreateFlags case_flags[3] = {
            0, 0, VK_IMAGE_CREATE_EXTENDED_USAGE_BIT
        };
        static const int case_types[3] = { -1, -1, (int)VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE };
        static const char *const names[3] = { "sampled", "storage",
                                              "extended-usage sampled" };
        for (i = 0; i < 3; i++) {
            VkResult written = shared_image_descriptor(gpu, &writer, &reader, cases[i],
                                                       case_flags[i], case_types[i]);
            if (written == VK_ERROR_FORMAT_NOT_SUPPORTED) {
                printf("vk_share_test: no shareable %s image of this format\n", names[i]);
                continue;
            }
            printf("vk_share_test: %s descriptor of a shared image -> %d\n", names[i],
                   (int)written);
            last = written;
            CHECK(written == VK_SUCCESS);
        }
    }

    writer.destroy_image(writer.handle, image, NULL);
    writer.free_memory(writer.handle, image_memory, NULL);
    reader.free_memory(reader.handle, imported, NULL);
    writer.free_memory(writer.handle, exported, NULL);
    reader.destroy_device(reader.handle, NULL);
    writer.destroy_device(writer.handle, NULL);
    vkDestroyInstance(instance, NULL);
    printf("vk_share_test: ok\n");
    fflush(stdout);
    return 0;
}
