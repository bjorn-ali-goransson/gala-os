/* radv_test: Mesa's RADV, the Vulkan driver for AMD GPUs, as a Linux
 * program loads it (ROADMAP GPU, stage A0 of the AMD compute driver),
 * with no GPU: the Khronos loader (libvulkan.so.1, dlopen()ed as most
 * programs do) finds RADV through its manifest in
 * /usr/share/vulkan/icd.d, and RADV talks to the amdgpu kernel driver's
 * interface through libdrm -- here answered by Mesa's amdgpu drm-shim
 * (libamdgpu_noop_drm_shim.so, LD_PRELOAD), which fakes a render node in
 * user space and describes the GPU named by AMDGPU_GPU_ID (gfx1201, Navi
 * 48: the Radeon RX 9070 XT entry of Mesa's table, the same chip as the
 * Radeon AI PRO R9700). Mesa removed RADV's null winsys and
 * AMD_FORCE_FAMILY for the shim; it executes nothing (command
 * submission is a no-op, every fence is signalled), so the test goes as
 * far as a driver goes without hardware:
 *
 * - the instance, the one physical device and its properties (name,
 *   vendor and device ID, API and driver version, subgroup sizes, the
 *   compute limits), queue families, memory heaps and types, and the
 *   device extensions llama.cpp's Vulkan backend asks for;
 * - a logical device with a compute queue, a host-visible storage
 *   buffer, and a compute pipeline from the SPIR-V below compiled by
 *   ACO, RADV's shader compiler, with VK_KHR_pipeline_executable_properties'
 *   statistics (registers, instructions, code size: what ACO made of it)
 *   and internal representations (their names);
 * - a dispatch of 256 invocations, submitted and waited for: on the shim
 *   the buffer keeps what the host wrote ("not executed"); on a GPU it
 *   would hold v * 2 + i.
 *
 * The shader (SPIR-V 1.0, assembled with SPIRV-Tools' spirv-as and
 * checked with spirv-val --target-env vulkan1.0; the words below are its
 * output) is, in GLSL:
 *
 *     layout(local_size_x = 64) in;
 *     layout(std430, set = 0, binding = 0) buffer Data { uint v[]; };
 *     void main() { uint i = gl_GlobalInvocationID.x; v[i] = v[i] * 2u + i; }
 *
 * Expected results are real Linux's (`cargo xtask lx-expect`, which runs
 * it against the same Ubuntu packages, LINUX_ROOTS "radv", with the
 * environment the gala scenario `lx_radv` gives it: LD_PRELOAD of the
 * shim, AMDGPU_GPU_ID=gfx1201, MESA_SHADER_CACHE_DISABLE=true so that
 * every run compiles with ACO). Every step prints a line; a failing
 * check prints its step and VkResult and exits with the check's number.
 *
 * Built by user/lx/build.sh with the host's gcc against glibc
 * (dynamically) and Khronos' Vulkan-Headers at a pinned commit; it links
 * against nothing of Vulkan's (dlopen). */
#define _GNU_SOURCE
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The SPIR-V module:
 *
 *            OpCapability Shader
 *            OpMemoryModel Logical GLSL450
 *            OpEntryPoint GLCompute %main "main" %gid
 *            OpExecutionMode %main LocalSize 64 1 1
 *            OpDecorate %gid BuiltIn GlobalInvocationId
 *            OpDecorate %arr ArrayStride 4
 *            OpDecorate %blk BufferBlock
 *            OpMemberDecorate %blk 0 Offset 0
 *            OpDecorate %buf DescriptorSet 0
 *            OpDecorate %buf Binding 0
 *    %void = OpTypeVoid
 *      %fn = OpTypeFunction %void
 *    %uint = OpTypeInt 32 0
 *   %uint3 = OpTypeVector %uint 3
 *  %in_ptr = OpTypePointer Input %uint3
 *     %gid = OpVariable %in_ptr Input
 *     %arr = OpTypeRuntimeArray %uint
 *     %blk = OpTypeStruct %arr
 * %blk_ptr = OpTypePointer Uniform %blk
 *     %buf = OpVariable %blk_ptr Uniform
 * %elem_ptr = OpTypePointer Uniform %uint
 *  %uint_0 = OpConstant %uint 0
 *  %uint_2 = OpConstant %uint 2
 *    %main = OpFunction %void None %fn
 *   %entry = OpLabel
 *   %gid_v = OpLoad %uint3 %gid
 *       %i = OpCompositeExtract %uint %gid_v 0
 *       %p = OpAccessChain %elem_ptr %buf %uint_0 %i
 *       %x = OpLoad %uint %p
 *      %x2 = OpIMul %uint %x %uint_2
 *       %y = OpIAdd %uint %x2 %i
 *            OpStore %p %y
 *            OpReturn
 *            OpFunctionEnd
 */
static const uint32_t shader_spv[] = {
	0x07230203, 0x00010000, 0x00070000, 0x00000016, 0x00000000, 0x00020011,
	0x00000001, 0x0003000e, 0x00000000, 0x00000001, 0x0006000f, 0x00000005,
	0x00000001, 0x6e69616d, 0x00000000, 0x00000002, 0x00060010, 0x00000001,
	0x00000011, 0x00000040, 0x00000001, 0x00000001, 0x00040047, 0x00000002,
	0x0000000b, 0x0000001c, 0x00040047, 0x00000003, 0x00000006, 0x00000004,
	0x00030047, 0x00000004, 0x00000003, 0x00050048, 0x00000004, 0x00000000,
	0x00000023, 0x00000000, 0x00040047, 0x00000005, 0x00000022, 0x00000000,
	0x00040047, 0x00000005, 0x00000021, 0x00000000, 0x00020013, 0x00000006,
	0x00030021, 0x00000007, 0x00000006, 0x00040015, 0x00000008, 0x00000020,
	0x00000000, 0x00040017, 0x00000009, 0x00000008, 0x00000003, 0x00040020,
	0x0000000a, 0x00000001, 0x00000009, 0x0004003b, 0x0000000a, 0x00000002,
	0x00000001, 0x0003001d, 0x00000003, 0x00000008, 0x0003001e, 0x00000004,
	0x00000003, 0x00040020, 0x0000000b, 0x00000002, 0x00000004, 0x0004003b,
	0x0000000b, 0x00000005, 0x00000002, 0x00040020, 0x0000000c, 0x00000002,
	0x00000008, 0x0004002b, 0x00000008, 0x0000000d, 0x00000000, 0x0004002b,
	0x00000008, 0x0000000e, 0x00000002, 0x00050036, 0x00000006, 0x00000001,
	0x00000000, 0x00000007, 0x000200f8, 0x0000000f, 0x0004003d, 0x00000009,
	0x00000010, 0x00000002, 0x00050051, 0x00000008, 0x00000011, 0x00000010,
	0x00000000, 0x00060041, 0x0000000c, 0x00000012, 0x00000005, 0x0000000d,
	0x00000011, 0x0004003d, 0x00000008, 0x00000013, 0x00000012, 0x00050084,
	0x00000008, 0x00000014, 0x00000013, 0x0000000e, 0x00050080, 0x00000008,
	0x00000015, 0x00000014, 0x00000011, 0x0003003e, 0x00000012, 0x00000015,
	0x000100fd, 0x00010038,
};

#define ELEMENTS 256
#define LOCAL_SIZE 64

static int check;
static VkResult last;

static void fail(const char *what, int line)
{
	printf("radv_test: check %d (line %d) failed: %s (VkResult %d)\n", check, line, what,
	       (int)last);
	fflush(stdout);
	exit(check);
}

#define CHECK(cond)                                  \
	do {                                         \
		check++;                             \
		if (!(cond))                         \
			fail(#cond, __LINE__);       \
	} while (0)
#define VK(call)                                   \
	do {                                       \
		check++;                           \
		last = (call);                     \
		if (last != VK_SUCCESS)            \
			fail(#call, __LINE__);     \
	} while (0)

static PFN_vkGetInstanceProcAddr get_instance_proc;
static VkInstance instance;
static VkDevice device;

#define GLOBAL_FNS(X) X(vkEnumerateInstanceVersion) X(vkCreateInstance)
#define INSTANCE_FNS(X)                                                                       \
	X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkGetPhysicalDeviceProperties2)  \
	X(vkGetPhysicalDeviceQueueFamilyProperties) X(vkGetPhysicalDeviceMemoryProperties)    \
	X(vkEnumerateDeviceExtensionProperties) X(vkGetPhysicalDeviceFeatures2)               \
	X(vkCreateDevice) X(vkGetDeviceProcAddr)
#define DEVICE_FNS(X)                                                                      \
	X(vkDestroyDevice) X(vkGetDeviceQueue) X(vkCreateBuffer) X(vkDestroyBuffer)          \
	X(vkGetBufferMemoryRequirements) X(vkAllocateMemory) X(vkFreeMemory)                 \
	X(vkBindBufferMemory) X(vkMapMemory) X(vkUnmapMemory) X(vkCreateShaderModule)        \
	X(vkDestroyShaderModule) X(vkCreateDescriptorSetLayout)                              \
	X(vkDestroyDescriptorSetLayout) X(vkCreatePipelineLayout) X(vkDestroyPipelineLayout) \
	X(vkCreateComputePipelines) X(vkDestroyPipeline) X(vkCreateDescriptorPool)          \
	X(vkDestroyDescriptorPool) X(vkAllocateDescriptorSets) X(vkUpdateDescriptorSets)     \
	X(vkCreateCommandPool) X(vkDestroyCommandPool) X(vkAllocateCommandBuffers)           \
	X(vkBeginCommandBuffer) X(vkEndCommandBuffer) X(vkCmdBindPipeline)                   \
	X(vkCmdBindDescriptorSets) X(vkCmdDispatch) X(vkCmdPipelineBarrier)                  \
	X(vkCreateFence) X(vkDestroyFence) X(vkQueueSubmit) X(vkWaitForFences)               \
	X(vkDeviceWaitIdle) X(vkGetPipelineExecutablePropertiesKHR)                          \
	X(vkGetPipelineExecutableStatisticsKHR)                                              \
	X(vkGetPipelineExecutableInternalRepresentationsKHR)

#define DECLARE(name) static PFN_##name name;
GLOBAL_FNS(DECLARE)
INSTANCE_FNS(DECLARE)
DEVICE_FNS(DECLARE)

static const char *yes(int b) { return b ? "yes" : "no"; }

static void version(const char *what, uint32_t v)
{
	printf("%s = %u.%u.%u\n", what, VK_API_VERSION_MAJOR(v), VK_API_VERSION_MINOR(v),
	       VK_API_VERSION_PATCH(v));
}

static void queue_flags(VkQueueFlags f)
{
	static const struct {
		VkQueueFlags bit;
		const char *name;
	} names[] = {
		{VK_QUEUE_GRAPHICS_BIT, "graphics"},
		{VK_QUEUE_COMPUTE_BIT, "compute"},
		{VK_QUEUE_TRANSFER_BIT, "transfer"},
		{VK_QUEUE_SPARSE_BINDING_BIT, "sparse"},
		{VK_QUEUE_PROTECTED_BIT, "protected"},
		{VK_QUEUE_VIDEO_DECODE_BIT_KHR, "video-decode"},
		{VK_QUEUE_VIDEO_ENCODE_BIT_KHR, "video-encode"},
	};
	const char *sep = "";
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		if (f & names[i].bit) {
			printf("%s%s", sep, names[i].name);
			sep = "|";
			f &= ~names[i].bit;
		}
	}
	if (f)
		printf("%s0x%x", sep, (unsigned)f);
}

static void memory_flags(VkMemoryPropertyFlags f)
{
	static const struct {
		VkMemoryPropertyFlags bit;
		const char *name;
	} names[] = {
		{VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, "device-local"},
		{VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, "host-visible"},
		{VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, "host-coherent"},
		{VK_MEMORY_PROPERTY_HOST_CACHED_BIT, "host-cached"},
		{VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT, "lazy"},
		{VK_MEMORY_PROPERTY_PROTECTED_BIT, "protected"},
		{VK_MEMORY_PROPERTY_DEVICE_COHERENT_BIT_AMD, "device-coherent"},
		{VK_MEMORY_PROPERTY_DEVICE_UNCACHED_BIT_AMD, "device-uncached"},
	};
	const char *sep = "";
	if (!f)
		printf("none");
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		if (f & names[i].bit) {
			printf("%s%s", sep, names[i].name);
			sep = "|";
			f &= ~names[i].bit;
		}
	}
	if (f)
		printf("%s0x%x", sep, (unsigned)f);
}

static void statistic(const VkPipelineExecutableStatisticKHR *s)
{
	printf("  statistic %s = ", s->name);
	switch (s->format) {
	case VK_PIPELINE_EXECUTABLE_STATISTIC_FORMAT_BOOL32_KHR:
		printf("%s\n", s->value.b32 ? "true" : "false");
		break;
	case VK_PIPELINE_EXECUTABLE_STATISTIC_FORMAT_INT64_KHR:
		printf("%" PRId64 "\n", s->value.i64);
		break;
	case VK_PIPELINE_EXECUTABLE_STATISTIC_FORMAT_UINT64_KHR:
		printf("%" PRIu64 "\n", s->value.u64);
		break;
	case VK_PIPELINE_EXECUTABLE_STATISTIC_FORMAT_FLOAT64_KHR:
		printf("%g\n", s->value.f64);
		break;
	default:
		printf("(format %d)\n", (int)s->format);
	}
}

/* The device extensions llama.cpp's Vulkan backend looks for (its
 * ggml-vulkan.cpp), in that order. */
static const char *const wanted_extensions[] = {
	"VK_KHR_16bit_storage",
	"VK_KHR_8bit_storage",
	"VK_KHR_shader_float16_int8",
	"VK_KHR_shader_integer_dot_product",
	"VK_KHR_cooperative_matrix",
	"VK_KHR_shader_bfloat16",
	"VK_EXT_subgroup_size_control",
	"VK_KHR_maintenance4",
	"VK_EXT_memory_budget",
	"VK_EXT_pipeline_robustness",
	"VK_KHR_pipeline_executable_properties",
};

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);

	void *loader = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
	check++;
	if (!loader) {
		printf("radv_test: check %d failed: dlopen(libvulkan.so.1): %s\n", check, dlerror());
		return check;
	}
	get_instance_proc = (PFN_vkGetInstanceProcAddr)dlsym(loader, "vkGetInstanceProcAddr");
	CHECK(get_instance_proc != NULL);
	printf("loader: libvulkan.so.1 loaded\n");

#define LOAD_GLOBAL(name) \
	name = (PFN_##name)get_instance_proc(NULL, #name); \
	CHECK(name != NULL);
	GLOBAL_FNS(LOAD_GLOBAL)

	uint32_t api = 0;
	VK(vkEnumerateInstanceVersion(&api));
	CHECK(api >= VK_API_VERSION_1_3);
	printf("instance: version 1.3 or later = yes\n");

	VkApplicationInfo app = {
		.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
		.pApplicationName = "radv_test",
		.apiVersion = VK_API_VERSION_1_3,
	};
	VkInstanceCreateInfo ici = {
		.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
		.pApplicationInfo = &app,
	};
	VK(vkCreateInstance(&ici, NULL, &instance));
	printf("instance: created\n");

#define LOAD_INSTANCE(name) \
	name = (PFN_##name)get_instance_proc(instance, #name); \
	CHECK(name != NULL);
	INSTANCE_FNS(LOAD_INSTANCE)

	uint32_t count = 0;
	VK(vkEnumeratePhysicalDevices(instance, &count, NULL));
	printf("physical devices = %u\n", count);
	CHECK(count == 1);
	VkPhysicalDevice pdev;
	VK(vkEnumeratePhysicalDevices(instance, &count, &pdev));

	VkPhysicalDeviceVulkan13Properties p13 = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_PROPERTIES,
	};
	VkPhysicalDeviceVulkan12Properties p12 = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES,
		.pNext = &p13,
	};
	VkPhysicalDeviceVulkan11Properties p11 = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES,
		.pNext = &p12,
	};
	VkPhysicalDeviceProperties2 props = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
		.pNext = &p11,
	};
	vkGetPhysicalDeviceProperties2(pdev, &props);
	const VkPhysicalDeviceProperties *p = &props.properties;
	printf("deviceName = %s\n", p->deviceName);
	printf("vendorID = 0x%04x\n", p->vendorID);
	printf("deviceID = 0x%04x\n", p->deviceID);
	printf("deviceType = %s\n",
	       p->deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU     ? "discrete"
	       : p->deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU ? "integrated"
								    : "other");
	version("apiVersion", p->apiVersion);
	version("driverVersion", p->driverVersion);
	printf("driverID = %d (%s)\n", (int)p12.driverID,
	       p12.driverID == VK_DRIVER_ID_MESA_RADV ? "MESA_RADV" : "other");
	printf("driverName = %s\n", p12.driverName);
	printf("driverInfo = %s\n", p12.driverInfo);
	CHECK(p->vendorID == 0x1002);
	CHECK(p12.driverID == VK_DRIVER_ID_MESA_RADV);
	CHECK(strstr(p->deviceName, "GFX1201") != NULL);
	printf("subgroupSize = %u\n", p11.subgroupSize);
	printf("subgroup sizes = %u..%u\n", p13.minSubgroupSize, p13.maxSubgroupSize);
	printf("subgroup in compute = %s\n",
	       yes(p11.subgroupSupportedStages & VK_SHADER_STAGE_COMPUTE_BIT));
	printf("subgroup operations = 0x%x\n", (unsigned)p11.subgroupSupportedOperations);
	printf("maxComputeSharedMemorySize = %u\n", p->limits.maxComputeSharedMemorySize);
	printf("maxComputeWorkGroupInvocations = %u\n", p->limits.maxComputeWorkGroupInvocations);
	printf("maxComputeWorkGroupSize = %u %u %u\n", p->limits.maxComputeWorkGroupSize[0],
	       p->limits.maxComputeWorkGroupSize[1], p->limits.maxComputeWorkGroupSize[2]);
	printf("maxStorageBufferRange = %u\n", p->limits.maxStorageBufferRange);
	printf("maxMemoryAllocationSize = %" PRIu64 "\n", (uint64_t)p11.maxMemoryAllocationSize);

	uint32_t nfam = 0;
	vkGetPhysicalDeviceQueueFamilyProperties(pdev, &nfam, NULL);
	VkQueueFamilyProperties fams[16];
	CHECK(nfam > 0 && nfam <= 16);
	vkGetPhysicalDeviceQueueFamilyProperties(pdev, &nfam, fams);
	/* A compute family without graphics (the GPU's compute rings), as
	 * llama.cpp prefers; else any with compute. */
	uint32_t family = UINT32_MAX;
	for (uint32_t i = 0; i < nfam; i++) {
		printf("queue family %u: ", i);
		queue_flags(fams[i].queueFlags);
		printf(", %u queues, timestamp bits %u\n", fams[i].queueCount,
		       fams[i].timestampValidBits);
		int compute = (fams[i].queueFlags & VK_QUEUE_COMPUTE_BIT) != 0;
		int graphics = (fams[i].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0;
		if (compute && !graphics && family == UINT32_MAX)
			family = i;
	}
	for (uint32_t i = 0; i < nfam && family == UINT32_MAX; i++)
		if (fams[i].queueFlags & VK_QUEUE_COMPUTE_BIT)
			family = i;
	CHECK(family != UINT32_MAX);
	printf("compute queue family = %u\n", family);

	VkPhysicalDeviceMemoryProperties mem;
	vkGetPhysicalDeviceMemoryProperties(pdev, &mem);
	for (uint32_t i = 0; i < mem.memoryHeapCount; i++)
		printf("memory heap %u: %" PRIu64 " MiB%s\n", i,
		       (uint64_t)(mem.memoryHeaps[i].size >> 20),
		       mem.memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT ? ", device-local"
										   : "");
	for (uint32_t i = 0; i < mem.memoryTypeCount; i++) {
		printf("memory type %u: heap %u, ", i, mem.memoryTypes[i].heapIndex);
		memory_flags(mem.memoryTypes[i].propertyFlags);
		printf("\n");
	}

	uint32_t next = 0;
	VK(vkEnumerateDeviceExtensionProperties(pdev, NULL, &next, NULL));
	VkExtensionProperties *exts = calloc(next, sizeof *exts);
	CHECK(exts != NULL);
	VK(vkEnumerateDeviceExtensionProperties(pdev, NULL, &next, exts));
	for (size_t w = 0; w < sizeof wanted_extensions / sizeof wanted_extensions[0]; w++) {
		int found = 0;
		for (uint32_t i = 0; i < next; i++)
			found |= strcmp(exts[i].extensionName, wanted_extensions[w]) == 0;
		printf("extension %s = %s\n", wanted_extensions[w], yes(found));
	}
	free(exts);

	VkPhysicalDevicePipelineExecutablePropertiesFeaturesKHR exec_features = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PIPELINE_EXECUTABLE_PROPERTIES_FEATURES_KHR,
	};
	VkPhysicalDeviceFeatures2 features = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
		.pNext = &exec_features,
	};
	vkGetPhysicalDeviceFeatures2(pdev, &features);
	CHECK(exec_features.pipelineExecutableInfo);

	float priority = 1.0f;
	VkDeviceQueueCreateInfo qci = {
		.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
		.queueFamilyIndex = family,
		.queueCount = 1,
		.pQueuePriorities = &priority,
	};
	const char *dev_exts[] = {"VK_KHR_pipeline_executable_properties"};
	VkPhysicalDevicePipelineExecutablePropertiesFeaturesKHR enable_exec = {
		.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PIPELINE_EXECUTABLE_PROPERTIES_FEATURES_KHR,
		.pipelineExecutableInfo = VK_TRUE,
	};
	VkDeviceCreateInfo dci = {
		.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
		.pNext = &enable_exec,
		.queueCreateInfoCount = 1,
		.pQueueCreateInfos = &qci,
		.enabledExtensionCount = 1,
		.ppEnabledExtensionNames = dev_exts,
	};
	VK(vkCreateDevice(pdev, &dci, NULL, &device));
	printf("device: created\n");

#define LOAD_DEVICE(name) \
	name = (PFN_##name)vkGetDeviceProcAddr(device, #name); \
	CHECK(name != NULL);
	DEVICE_FNS(LOAD_DEVICE)

	VkQueue queue;
	vkGetDeviceQueue(device, family, 0, &queue);
	CHECK(queue != VK_NULL_HANDLE);

	/* The storage buffer, host-visible and coherent. */
	VkBufferCreateInfo bci = {
		.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
		.size = ELEMENTS * sizeof(uint32_t),
		.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
		.sharingMode = VK_SHARING_MODE_EXCLUSIVE,
	};
	VkBuffer buffer;
	VK(vkCreateBuffer(device, &bci, NULL, &buffer));
	VkMemoryRequirements req;
	vkGetBufferMemoryRequirements(device, buffer, &req);
	const VkMemoryPropertyFlags want =
		VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
	uint32_t type = UINT32_MAX;
	for (uint32_t i = 0; i < mem.memoryTypeCount && type == UINT32_MAX; i++)
		if ((req.memoryTypeBits & (1u << i)) &&
		    (mem.memoryTypes[i].propertyFlags & want) == want)
			type = i;
	CHECK(type != UINT32_MAX);
	VkMemoryAllocateInfo mai = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
		.allocationSize = req.size,
		.memoryTypeIndex = type,
	};
	VkDeviceMemory memory;
	VK(vkAllocateMemory(device, &mai, NULL, &memory));
	VK(vkBindBufferMemory(device, buffer, memory, 0));
	uint32_t *data;
	VK(vkMapMemory(device, memory, 0, VK_WHOLE_SIZE, 0, (void **)&data));
	for (uint32_t i = 0; i < ELEMENTS; i++)
		data[i] = i;
	printf("buffer: %u elements in memory type %u, mapped, written\n", ELEMENTS, type);

	VkShaderModuleCreateInfo smci = {
		.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
		.codeSize = sizeof shader_spv,
		.pCode = shader_spv,
	};
	VkShaderModule module;
	VK(vkCreateShaderModule(device, &smci, NULL, &module));
	VkDescriptorSetLayoutBinding binding = {
		.binding = 0,
		.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
		.descriptorCount = 1,
		.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
	};
	VkDescriptorSetLayoutCreateInfo dslci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
		.bindingCount = 1,
		.pBindings = &binding,
	};
	VkDescriptorSetLayout set_layout;
	VK(vkCreateDescriptorSetLayout(device, &dslci, NULL, &set_layout));
	VkPipelineLayoutCreateInfo plci = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
		.setLayoutCount = 1,
		.pSetLayouts = &set_layout,
	};
	VkPipelineLayout layout;
	VK(vkCreatePipelineLayout(device, &plci, NULL, &layout));
	VkComputePipelineCreateInfo cpci = {
		.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
		.flags = VK_PIPELINE_CREATE_CAPTURE_STATISTICS_BIT_KHR |
			 VK_PIPELINE_CREATE_CAPTURE_INTERNAL_REPRESENTATIONS_BIT_KHR,
		.stage =
			{
				.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
				.stage = VK_SHADER_STAGE_COMPUTE_BIT,
				.module = module,
				.pName = "main",
			},
		.layout = layout,
	};
	VkPipeline pipeline;
	VK(vkCreateComputePipelines(device, VK_NULL_HANDLE, 1, &cpci, NULL, &pipeline));
	printf("pipeline: compiled\n");

	VkPipelineInfoKHR pinfo = {
		.sType = VK_STRUCTURE_TYPE_PIPELINE_INFO_KHR,
		.pipeline = pipeline,
	};
	uint32_t nexec = 0;
	VK(vkGetPipelineExecutablePropertiesKHR(device, &pinfo, &nexec, NULL));
	VkPipelineExecutablePropertiesKHR execs[4];
	CHECK(nexec > 0 && nexec <= 4);
	for (uint32_t i = 0; i < nexec; i++)
		execs[i] = (VkPipelineExecutablePropertiesKHR){
			.sType = VK_STRUCTURE_TYPE_PIPELINE_EXECUTABLE_PROPERTIES_KHR,
		};
	VK(vkGetPipelineExecutablePropertiesKHR(device, &pinfo, &nexec, execs));
	for (uint32_t i = 0; i < nexec; i++) {
		printf("executable %u: %s (%s), compute = %s, subgroup size %u\n", i, execs[i].name,
		       execs[i].description, yes(execs[i].stages & VK_SHADER_STAGE_COMPUTE_BIT),
		       execs[i].subgroupSize);
		VkPipelineExecutableInfoKHR einfo = {
			.sType = VK_STRUCTURE_TYPE_PIPELINE_EXECUTABLE_INFO_KHR,
			.pipeline = pipeline,
			.executableIndex = i,
		};
		uint32_t nstat = 0;
		VK(vkGetPipelineExecutableStatisticsKHR(device, &einfo, &nstat, NULL));
		VkPipelineExecutableStatisticKHR *stats = calloc(nstat, sizeof *stats);
		CHECK(stats != NULL);
		for (uint32_t s = 0; s < nstat; s++)
			stats[s].sType = VK_STRUCTURE_TYPE_PIPELINE_EXECUTABLE_STATISTIC_KHR;
		VK(vkGetPipelineExecutableStatisticsKHR(device, &einfo, &nstat, stats));
		for (uint32_t s = 0; s < nstat; s++) {
			/* The hash is of the driver's build and the pipeline:
			 * printed as present, not by value. */
			if (strcmp(stats[s].name, "Driver pipeline hash") == 0) {
				printf("  statistic %s = (present)\n", stats[s].name);
				continue;
			}
			statistic(&stats[s]);
		}
		free(stats);
		uint32_t nrep = 0;
		VK(vkGetPipelineExecutableInternalRepresentationsKHR(device, &einfo, &nrep, NULL));
		VkPipelineExecutableInternalRepresentationKHR reps[8];
		CHECK(nrep <= 8);
		for (uint32_t r = 0; r < nrep; r++)
			reps[r] = (VkPipelineExecutableInternalRepresentationKHR){
				.sType = VK_STRUCTURE_TYPE_PIPELINE_EXECUTABLE_INTERNAL_REPRESENTATION_KHR,
			};
		last = vkGetPipelineExecutableInternalRepresentationsKHR(device, &einfo, &nrep,
									  reps);
		CHECK(last == VK_SUCCESS || last == VK_INCOMPLETE);
		for (uint32_t r = 0; r < nrep; r++)
			printf("  representation %s (%s), text = %s, non-empty = %s\n", reps[r].name,
			       reps[r].description, yes(reps[r].isText), yes(reps[r].dataSize > 1));
	}

	/* The dispatch: 256 invocations in groups of 64. */
	VkDescriptorPoolSize pool_size = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1};
	VkDescriptorPoolCreateInfo dpci = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
		.maxSets = 1,
		.poolSizeCount = 1,
		.pPoolSizes = &pool_size,
	};
	VkDescriptorPool dpool;
	VK(vkCreateDescriptorPool(device, &dpci, NULL, &dpool));
	VkDescriptorSetAllocateInfo dsai = {
		.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
		.descriptorPool = dpool,
		.descriptorSetCount = 1,
		.pSetLayouts = &set_layout,
	};
	VkDescriptorSet set;
	VK(vkAllocateDescriptorSets(device, &dsai, &set));
	VkDescriptorBufferInfo dbi = {buffer, 0, VK_WHOLE_SIZE};
	VkWriteDescriptorSet wds = {
		.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
		.dstSet = set,
		.dstBinding = 0,
		.descriptorCount = 1,
		.descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
		.pBufferInfo = &dbi,
	};
	vkUpdateDescriptorSets(device, 1, &wds, 0, NULL);
	VkCommandPoolCreateInfo cpoolci = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
		.queueFamilyIndex = family,
	};
	VkCommandPool cpool;
	VK(vkCreateCommandPool(device, &cpoolci, NULL, &cpool));
	VkCommandBufferAllocateInfo cbai = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
		.commandPool = cpool,
		.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
		.commandBufferCount = 1,
	};
	VkCommandBuffer cmd;
	VK(vkAllocateCommandBuffers(device, &cbai, &cmd));
	VkCommandBufferBeginInfo cbbi = {
		.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
		.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
	};
	VK(vkBeginCommandBuffer(cmd, &cbbi));
	vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
	vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &set, 0, NULL);
	vkCmdDispatch(cmd, ELEMENTS / LOCAL_SIZE, 1, 1);
	VkMemoryBarrier barrier = {
		.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
		.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
		.dstAccessMask = VK_ACCESS_HOST_READ_BIT,
	};
	vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
			     0, 1, &barrier, 0, NULL, 0, NULL);
	VK(vkEndCommandBuffer(cmd));
	VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
	VkFence fence;
	VK(vkCreateFence(device, &fci, NULL, &fence));
	VkSubmitInfo si = {
		.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
		.commandBufferCount = 1,
		.pCommandBuffers = &cmd,
	};
	VK(vkQueueSubmit(queue, 1, &si, fence));
	printf("dispatch: submitted\n");
	VK(vkWaitForFences(device, 1, &fence, VK_TRUE, 5000000000ull));
	printf("dispatch: fence signalled\n");
	uint32_t computed = 0, unchanged = 0;
	for (uint32_t i = 0; i < ELEMENTS; i++) {
		computed += data[i] == i * 3;
		unchanged += data[i] == i;
	}
	/* Element 0 is 0 either way. */
	printf("dispatch: %s (%u of %u elements v * 2 + i, %u as written)\n",
	       computed == ELEMENTS	? "executed"
	       : unchanged == ELEMENTS ? "not executed"
				       : "partly executed",
	       computed, ELEMENTS, unchanged);

	VK(vkDeviceWaitIdle(device));
	vkDestroyFence(device, fence, NULL);
	vkDestroyCommandPool(device, cpool, NULL);
	vkDestroyDescriptorPool(device, dpool, NULL);
	vkDestroyPipeline(device, pipeline, NULL);
	vkDestroyPipelineLayout(device, layout, NULL);
	vkDestroyDescriptorSetLayout(device, set_layout, NULL);
	vkDestroyShaderModule(device, module, NULL);
	vkUnmapMemory(device, memory);
	vkFreeMemory(device, memory, NULL);
	vkDestroyBuffer(device, buffer, NULL);
	vkDestroyDevice(device, NULL);
	vkDestroyInstance(instance, NULL);
	printf("radv_test: ok\n");
	return 0;
}
