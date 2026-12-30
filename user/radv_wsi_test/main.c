/* radv_wsi_test: a Vulkan driver's swapchain presenting to a window
 * (ROADMAP AMD, "RADV for Windows presenting to a window"), as a Windows
 * program uses it: the Khronos loader (vulkan-1.dll, loaded at run time)
 * finds the installed driver, the program creates a VK_KHR_win32_surface
 * on a window, a swapchain smaller than the window's client area, and
 * presents two frames, each cleared with vkCmdClearColorImage. Then it
 * reads the window back through GDI (GetDC, GetPixel) itself, and xtask
 * reads the screen.
 *
 * What the window shows depends on whether the device executes what is
 * submitted to it, which the program measures first: vkCmdFillBuffer
 * into a host-visible buffer, submitted and waited for, then read on the
 * CPU. On a GPU (and on a software driver such as lavapipe) it does:
 * the buffer holds the fill's value, and each frame reaches the window
 * in its clear colour. On gala's sim device (`amdgpu=sim`) submissions
 * are accepted and their fences signalled but nothing is executed: the
 * buffer keeps what the host wrote, and the frame is what the CPU-visible
 * copy of the swapchain image holds, which no command ever wrote: zeros,
 * so black. Either way the swapchain's rectangle is the swapchain's
 * extent at the client's top left, and the rest of the client keeps the
 * class's background brush: the geometry of the copy is checked whatever
 * its contents.
 *
 * Expected values are the Vulkan specification's (1.4) and the Win32
 * WSI's documented behaviour (a surface's currentExtent is the window's
 * client size; any extent from 1 x 1 up to the device's limit can be
 * presented, and lands at the client's origin unscaled when the surface
 * is the Win32 GDI one, which is what a driver without DXGI presents
 * through):
 *
 * - an instance with VK_KHR_surface and VK_KHR_win32_surface, a physical
 *   device (its name printed) with a graphics queue family, a device
 *   with VK_KHR_swapchain;
 * - "submissions executed: yes|no" from the fill (0x5a5a5a5a over the
 *   host's 0x01020304);
 * - the surface supports presenting from that family, has
 *   B8G8R8A8_UNORM and FIFO, and its currentExtent is the client size;
 * - a swapchain of 200 x 120 (two images or more, TRANSFER_DST usage);
 *   frame 1 cleared to 0x336699, frame 2 to 0xffcc00, each acquired,
 *   cleared, presented (VK_SUCCESS) and read back from the window:
 *   inside the rectangle the frame's colour (or 0x000000 when nothing
 *   executes), outside it the background, 0x804020;
 * - a click in the window ends the program (it waits up to 60 s for
 *   one: without one, a failure); everything is destroyed in order.
 *
 * Without vulkan-1.dll or a Vulkan driver it prints "radv_wsi_test:
 * skipped" and exits with 0; gala's scenarios expect "radv_wsi_test: ok".
 * Prints "radv_wsi_test: presented" once the second frame is on the
 * screen (xtask then checks it and clicks), or exits with the number of
 * the failing check, its line and the VkResult. */
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <string.h>

static int check;
static VkResult last;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        check++;                                                                                   \
        if (!(cond)) {                                                                             \
            printf("radv_wsi_test: check %d (line %d) failed (VkResult %d)\n", check, __LINE__,    \
                   (int)last);                                                                     \
            fflush(stdout);                                                                        \
            ExitProcess(check);                                                                    \
        }                                                                                          \
    } while (0)
#define VK(call)                                                                                   \
    do {                                                                                           \
        last = (call);                                                                             \
        CHECK(last == VK_SUCCESS);                                                                 \
    } while (0)

/* The swapchain's extent, smaller than the window's client area. */
#define SWAP_W 200
#define SWAP_H 120
/* The window class's background, as 0xRRGGBB. */
#define BACKGROUND 0x804020

static PFN_vkGetInstanceProcAddr get_instance_proc;
static VkInstance instance;
static VkDevice device;

#define INSTANCE_FNS(X)                                                                            \
    X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkGetPhysicalDeviceProperties)           \
    X(vkGetPhysicalDeviceQueueFamilyProperties) X(vkGetPhysicalDeviceMemoryProperties)             \
    X(vkCreateDevice) X(vkGetDeviceProcAddr) X(vkCreateWin32SurfaceKHR) X(vkDestroySurfaceKHR)     \
    X(vkGetPhysicalDeviceSurfaceSupportKHR) X(vkGetPhysicalDeviceSurfaceCapabilitiesKHR)           \
    X(vkGetPhysicalDeviceSurfaceFormatsKHR) X(vkGetPhysicalDeviceSurfacePresentModesKHR)
#define DEVICE_FNS(X)                                                                              \
    X(vkDestroyDevice) X(vkGetDeviceQueue) X(vkCreateBuffer) X(vkDestroyBuffer)                    \
    X(vkGetBufferMemoryRequirements) X(vkBindBufferMemory) X(vkAllocateMemory) X(vkFreeMemory)     \
    X(vkMapMemory) X(vkUnmapMemory) X(vkCreateCommandPool) X(vkDestroyCommandPool)                 \
    X(vkAllocateCommandBuffers) X(vkBeginCommandBuffer) X(vkEndCommandBuffer)                      \
    X(vkResetCommandBuffer) X(vkCmdFillBuffer) X(vkCmdPipelineBarrier) X(vkCmdClearColorImage)     \
    X(vkQueueSubmit) X(vkQueueWaitIdle) X(vkCreateFence) X(vkDestroyFence) X(vkWaitForFences)      \
    X(vkResetFences) X(vkCreateSemaphore) X(vkDestroySemaphore) X(vkDeviceWaitIdle)                \
    X(vkCreateSwapchainKHR) X(vkDestroySwapchainKHR) X(vkGetSwapchainImagesKHR)                    \
    X(vkAcquireNextImageKHR) X(vkQueuePresentKHR)
#define DECLARE(f) static PFN_##f f;
INSTANCE_FNS(DECLARE)
DEVICE_FNS(DECLARE)

static PFN_vkVoidFunction instance_fn(const char *name) {
    PFN_vkVoidFunction f = get_instance_proc(instance, name);
    if (!f)
        printf("radv_wsi_test: no %s\n", name);
    CHECK(f != NULL);
    return f;
}

static PFN_vkVoidFunction device_fn(const char *name) {
    PFN_vkVoidFunction f = vkGetDeviceProcAddr(device, name);
    if (!f)
        printf("radv_wsi_test: no %s\n", name);
    CHECK(f != NULL);
    return f;
}

static VkPhysicalDeviceMemoryProperties memory_props;

static uint32_t memory_type(uint32_t bits, VkMemoryPropertyFlags flags) {
    for (uint32_t i = 0; i < memory_props.memoryTypeCount; i++)
        if ((bits & (1u << i)) && (memory_props.memoryTypes[i].propertyFlags & flags) == flags)
            return i;
    CHECK(0);
    return 0;
}

static VkQueue queue;
static VkCommandBuffer cmd;
static VkFence fence;

/* Ends `cmd`, submits it (waiting for `wait` at the transfer stage and
 * signalling `done`, either optional) and waits for the fence. */
static void submit(VkSemaphore wait, VkSemaphore done) {
    VK(vkEndCommandBuffer(cmd));
    VkPipelineStageFlags stage = VK_PIPELINE_STAGE_TRANSFER_BIT;
    VkSubmitInfo si = {VK_STRUCTURE_TYPE_SUBMIT_INFO};
    si.waitSemaphoreCount = wait ? 1 : 0;
    si.pWaitSemaphores = &wait;
    si.pWaitDstStageMask = &stage;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    si.signalSemaphoreCount = done ? 1 : 0;
    si.pSignalSemaphores = &done;
    VK(vkResetFences(device, 1, &fence));
    VK(vkQueueSubmit(queue, 1, &si, fence));
    VK(vkWaitForFences(device, 1, &fence, VK_TRUE, 30ull * 1000 * 1000 * 1000));
}

static void begin(void) {
    VK(vkResetCommandBuffer(cmd, 0));
    VkCommandBufferBeginInfo bi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    VK(vkBeginCommandBuffer(cmd, &bi));
}

static void barrier(VkImage image, VkImageLayout from, VkImageLayout to, VkAccessFlags src,
                    VkAccessFlags dst, VkPipelineStageFlags src_stage, VkPipelineStageFlags dst_stage) {
    VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};
    b.srcAccessMask = src;
    b.dstAccessMask = dst;
    b.oldLayout = from;
    b.newLayout = to;
    b.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b.image = image;
    b.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    b.subresourceRange.levelCount = 1;
    b.subresourceRange.layerCount = 1;
    vkCmdPipelineBarrier(cmd, src_stage, dst_stage, 0, 0, NULL, 0, NULL, 1, &b);
}

/* A window DC's pixel as 0xRRGGBB (COLORREF is 0x00BBGGRR). */
static unsigned window_pixel(HDC dc, int x, int y) {
    COLORREF c = GetPixel(dc, x, y);
    CHECK(c != CLR_INVALID);
    return (unsigned)GetRValue(c) << 16 | (unsigned)GetGValue(c) << 8 | GetBValue(c);
}

static volatile LONG clicked;

static LRESULT CALLBACK proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_LBUTTONUP:
        /* The program ends on the release, not the press: xtask sends
         * both, and QEMU must still be there for the second. */
        clicked = 1;
        PostQuitMessage(0);
        return 0;
    case WM_TIMER:
        PostQuitMessage(1);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void skipped(const char *why) {
    printf("radv_wsi_test: skipped (%s)\n", why);
    fflush(stdout);
    ExitProcess(0);
}

int main(void) {
    HMODULE loader = LoadLibraryW(L"vulkan-1.dll");
    if (!loader)
        skipped("no vulkan-1.dll");
    get_instance_proc = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(loader, "vkGetInstanceProcAddr");
    CHECK(get_instance_proc != NULL);
    PFN_vkCreateInstance create_instance = (PFN_vkCreateInstance)get_instance_proc(NULL, "vkCreateInstance");
    CHECK(create_instance != NULL);

    VkApplicationInfo app = {VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.pApplicationName = "radv_wsi_test";
    app.apiVersion = VK_API_VERSION_1_1;
    const char *extensions[] = {VK_KHR_SURFACE_EXTENSION_NAME, VK_KHR_WIN32_SURFACE_EXTENSION_NAME};
    VkInstanceCreateInfo ici = {VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = 2;
    ici.ppEnabledExtensionNames = extensions;
    last = create_instance(&ici, NULL, &instance);
    /* No driver (-9), or none with the two surface extensions (-7): the
     * line says which, since a driver that is there but offers no
     * VK_KHR_win32_surface is a skip too. */
    if (last == VK_ERROR_INCOMPATIBLE_DRIVER)
        skipped("no Vulkan driver: vkCreateInstance -9");
    if (last == VK_ERROR_EXTENSION_NOT_PRESENT)
        skipped("no Vulkan driver with VK_KHR_win32_surface: vkCreateInstance -7");
    CHECK(last == VK_SUCCESS);
#define LOAD_INSTANCE(f) f = (PFN_##f)instance_fn(#f);
    INSTANCE_FNS(LOAD_INSTANCE)

    uint32_t count = 1;
    VkPhysicalDevice phys;
    last = vkEnumeratePhysicalDevices(instance, &count, &phys);
    CHECK((last == VK_SUCCESS || last == VK_INCOMPLETE) && count >= 1);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(phys, &props);
    printf("radv_wsi_test: device %s\n", props.deviceName);
    fflush(stdout);
    vkGetPhysicalDeviceMemoryProperties(phys, &memory_props);
    VkQueueFamilyProperties families[16];
    uint32_t nfamilies = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &nfamilies, families);
    uint32_t family = UINT32_MAX;
    for (uint32_t i = 0; i < nfamilies && family == UINT32_MAX; i++)
        if (families[i].queueFlags & VK_QUEUE_GRAPHICS_BIT)
            family = i;
    CHECK(family != UINT32_MAX);

    float priority = 1.0f;
    VkDeviceQueueCreateInfo qi = {VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
    qi.queueFamilyIndex = family;
    qi.queueCount = 1;
    qi.pQueuePriorities = &priority;
    const char *device_extensions[] = {VK_KHR_SWAPCHAIN_EXTENSION_NAME};
    VkDeviceCreateInfo di = {VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO};
    di.queueCreateInfoCount = 1;
    di.pQueueCreateInfos = &qi;
    di.enabledExtensionCount = 1;
    di.ppEnabledExtensionNames = device_extensions;
    VK(vkCreateDevice(phys, &di, NULL, &device));
#define LOAD_DEVICE(f) f = (PFN_##f)device_fn(#f);
    DEVICE_FNS(LOAD_DEVICE)
    vkGetDeviceQueue(device, family, 0, &queue);
    printf("radv_wsi_test: device created, graphics family %u\n", family);
    fflush(stdout);

    VkCommandPoolCreateInfo pi = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};
    pi.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    pi.queueFamilyIndex = family;
    VkCommandPool pool;
    VK(vkCreateCommandPool(device, &pi, NULL, &pool));
    VkCommandBufferAllocateInfo ai = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
    ai.commandPool = pool;
    ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    ai.commandBufferCount = 1;
    VK(vkAllocateCommandBuffers(device, &ai, &cmd));
    VkFenceCreateInfo fci = {VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    VK(vkCreateFence(device, &fci, NULL, &fence));

    /* Does the device execute what it is given? A fill of a host-visible
     * buffer the host wrote first. */
    VkBufferCreateInfo bci = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};
    bci.size = 4096;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    VkBuffer probe;
    VK(vkCreateBuffer(device, &bci, NULL, &probe));
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(device, probe, &req);
    VkMemoryAllocateInfo mai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};
    mai.allocationSize = req.size;
    mai.memoryTypeIndex = memory_type(req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                                              VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    VkDeviceMemory probe_mem;
    VK(vkAllocateMemory(device, &mai, NULL, &probe_mem));
    VK(vkBindBufferMemory(device, probe, probe_mem, 0));
    volatile uint32_t *words;
    VK(vkMapMemory(device, probe_mem, 0, VK_WHOLE_SIZE, 0, (void **)&words));
    for (int i = 0; i < 1024; i++)
        words[i] = 0x01020304;
    begin();
    vkCmdFillBuffer(cmd, probe, 0, VK_WHOLE_SIZE, 0x5a5a5a5a);
    VkMemoryBarrier mb = {VK_STRUCTURE_TYPE_MEMORY_BARRIER};
    mb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    mb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &mb, 0, NULL, 0,
                         NULL);
    submit(VK_NULL_HANDLE, VK_NULL_HANDLE);
    uint32_t first = words[0], lastw = words[1023];
    CHECK((first == 0x5a5a5a5a && lastw == 0x5a5a5a5a) || (first == 0x01020304 && lastw == 0x01020304));
    int executes = first == 0x5a5a5a5a;
    printf("radv_wsi_test: submissions executed: %s (0x%08x)\n", executes ? "yes" : "no", first);
    fflush(stdout);
    vkUnmapMemory(device, probe_mem);
    vkDestroyBuffer(device, probe, NULL);
    vkFreeMemory(device, probe_mem, NULL);

    /* The window, its background a brush of its class. */
    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(BACKGROUND >> 16, (BACKGROUND >> 8) & 0xff, BACKGROUND & 0xff));
    wc.lpszClassName = L"radv_wsi_test";
    CHECK(wc.hbrBackground != NULL);
    CHECK(RegisterClassW(&wc) != 0);
    HWND hwnd = CreateWindowExW(0, L"radv_wsi_test", L"Vulkan WSI", WS_OVERLAPPEDWINDOW, 100, 100, 400, 300, NULL,
                                NULL, inst, NULL);
    CHECK(hwnd != NULL);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    HDC dc = GetDC(hwnd);
    CHECK(dc != NULL);
    unsigned before = window_pixel(dc, 4, 4);
    printf("radv_wsi_test: window background 0x%06x\n", before);
    CHECK(before == BACKGROUND);

    VkWin32SurfaceCreateInfoKHR sci = {VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR};
    sci.hinstance = inst;
    sci.hwnd = hwnd;
    VkSurfaceKHR surface;
    VK(vkCreateWin32SurfaceKHR(instance, &sci, NULL, &surface));
    VkBool32 supported = VK_FALSE;
    VK(vkGetPhysicalDeviceSurfaceSupportKHR(phys, family, surface, &supported));
    CHECK(supported);
    VkSurfaceCapabilitiesKHR caps;
    VK(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(phys, surface, &caps));
    RECT client;
    CHECK(GetClientRect(hwnd, &client));
    printf("radv_wsi_test: client %ldx%ld, surface %ux%u, extents %ux%u to %ux%u, images %u to %u\n", client.right,
           client.bottom, caps.currentExtent.width, caps.currentExtent.height, caps.minImageExtent.width,
           caps.minImageExtent.height, caps.maxImageExtent.width, caps.maxImageExtent.height, caps.minImageCount,
           caps.maxImageCount);
    CHECK(caps.currentExtent.width == (uint32_t)client.right && caps.currentExtent.height == (uint32_t)client.bottom);
    CHECK(client.right > SWAP_W + 8 && client.bottom > SWAP_H + 8);
    CHECK(caps.minImageExtent.width <= SWAP_W && caps.minImageExtent.height <= SWAP_H);
    CHECK(caps.supportedUsageFlags & VK_IMAGE_USAGE_TRANSFER_DST_BIT);
    VkSurfaceFormatKHR formats[32];
    uint32_t nformats = 32;
    VK(vkGetPhysicalDeviceSurfaceFormatsKHR(phys, surface, &nformats, formats));
    int bgra = 0;
    for (uint32_t i = 0; i < nformats; i++)
        bgra |= formats[i].format == VK_FORMAT_B8G8R8A8_UNORM;
    CHECK(bgra);
    VkPresentModeKHR modes[8];
    uint32_t nmodes = 8;
    VK(vkGetPhysicalDeviceSurfacePresentModesKHR(phys, surface, &nmodes, modes));
    int fifo = 0;
    for (uint32_t i = 0; i < nmodes; i++)
        fifo |= modes[i] == VK_PRESENT_MODE_FIFO_KHR;
    CHECK(fifo);

    VkSwapchainCreateInfoKHR sw = {VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR};
    sw.surface = surface;
    sw.minImageCount = caps.minImageCount > 2 ? caps.minImageCount : 2;
    if (caps.maxImageCount && sw.minImageCount > caps.maxImageCount)
        sw.minImageCount = caps.maxImageCount;
    sw.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
    sw.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    sw.imageExtent.width = SWAP_W;
    sw.imageExtent.height = SWAP_H;
    sw.imageArrayLayers = 1;
    sw.imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    sw.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
    sw.preTransform = caps.currentTransform;
    sw.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    sw.presentMode = VK_PRESENT_MODE_FIFO_KHR;
    sw.clipped = VK_TRUE;
    VkSwapchainKHR swapchain;
    VK(vkCreateSwapchainKHR(device, &sw, NULL, &swapchain));
    VkImage images[8];
    uint32_t nimages = 8;
    VK(vkGetSwapchainImagesKHR(device, swapchain, &nimages, images));
    printf("radv_wsi_test: swapchain %ux%u, %u images\n", SWAP_W, SWAP_H, nimages);
    fflush(stdout);
    CHECK(nimages >= 1);

    VkSemaphoreCreateInfo semi = {VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
    VkSemaphore acquired, rendered;
    VK(vkCreateSemaphore(device, &semi, NULL, &acquired));
    VK(vkCreateSemaphore(device, &semi, NULL, &rendered));

    static const unsigned colours[2] = {0x336699, 0xffcc00};
    for (int frame = 0; frame < 2; frame++) {
        uint32_t index;
        VK(vkAcquireNextImageKHR(device, swapchain, 10ull * 1000 * 1000 * 1000, acquired, VK_NULL_HANDLE, &index));
        CHECK(index < nimages);
        begin();
        barrier(images[index], VK_IMAGE_LAYOUT_UNDEFINED, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 0,
                VK_ACCESS_TRANSFER_WRITE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT);
        VkClearColorValue clear;
        clear.float32[0] = (float)(colours[frame] >> 16) / 255.0f;
        clear.float32[1] = (float)((colours[frame] >> 8) & 0xff) / 255.0f;
        clear.float32[2] = (float)(colours[frame] & 0xff) / 255.0f;
        clear.float32[3] = 1.0f;
        VkImageSubresourceRange range = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        vkCmdClearColorImage(cmd, images[index], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &clear, 1, &range);
        barrier(images[index], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                VK_ACCESS_TRANSFER_WRITE_BIT, 0, VK_PIPELINE_STAGE_TRANSFER_BIT,
                VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT);
        submit(acquired, rendered);
        VkPresentInfoKHR present = {VK_STRUCTURE_TYPE_PRESENT_INFO_KHR};
        present.waitSemaphoreCount = 1;
        present.pWaitSemaphores = &rendered;
        present.swapchainCount = 1;
        present.pSwapchains = &swapchain;
        present.pImageIndices = &index;
        VK(vkQueuePresentKHR(queue, &present));
        VK(vkQueueWaitIdle(queue));
        unsigned want = executes ? colours[frame] : 0x000000;
        unsigned in0 = window_pixel(dc, 4, 4), in1 = window_pixel(dc, SWAP_W - 1, SWAP_H - 1);
        unsigned right = window_pixel(dc, SWAP_W + 4, 4), below = window_pixel(dc, 4, SWAP_H + 4);
        /* Which image is acquired is the driver's choice (the GDI path
         * hands back the first idle one, and a presented image is idle
         * again at once), so the index is printed on a line of its own. */
        printf("radv_wsi_test: frame %d: image %u\n", frame + 1, index);
        printf("radv_wsi_test: frame %d: window 0x%06x 0x%06x, outside 0x%06x 0x%06x (want 0x%06x)\n", frame + 1,
               in0, in1, right, below, want);
        fflush(stdout);
        CHECK(in0 == want && in1 == want);
        CHECK(right == BACKGROUND && below == BACKGROUND);
    }
    ReleaseDC(hwnd, dc);
    printf("radv_wsi_test: presented\n");
    fflush(stdout);

    SetTimer(hwnd, 1, 60000, NULL);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CHECK(clicked);

    VK(vkDeviceWaitIdle(device));
    vkDestroySemaphore(device, acquired, NULL);
    vkDestroySemaphore(device, rendered, NULL);
    vkDestroySwapchainKHR(device, swapchain, NULL);
    vkDestroySurfaceKHR(instance, surface, NULL);
    vkDestroyFence(device, fence, NULL);
    vkDestroyCommandPool(device, pool, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroyInstance(instance, NULL);
    DestroyWindow(hwnd);
    printf("radv_wsi_test: ok\n");
    return 0;
}
