/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * libdrm's core calls for RADV on gala's Windows, over GalaGpu
 * (ARCHITECTURE "The NT side: `\Device\Gpu0` and GalaGpu"; the gala
 * winsys, ARCHITECTURE "RADV for Windows"):
 *
 * - a descriptor is msvcrt's, wrapping an NT handle (_open_osfhandle):
 *   the device's open, or a handle the device gave where Linux gives an
 *   fd (an exported buffer's section, a sync object, a sync file);
 * - ioctl(fd, request) on the device is NtDeviceIoControlFile with
 *   IOCTL_GALA_GPU(_IOC_NR(request)), the argument struct as both
 *   buffers (in when Linux's request writes, out when it reads), the
 *   answer's NTSTATUS turned back into the errno amdgpu gives on Linux;
 * - the fd fields of PRIME and the sync object calls carry handles: a
 *   descriptor going in is its handle, a handle coming out becomes a
 *   descriptor;
 * - mmap of a GEM_MMAP offset is GALA_GPU_MMAP, munmap of its view
 *   NtUnmapViewOfSection.
 *
 * Every failure writes one line, `radv_gala: <call> failed: NTSTATUS
 * 0x<status> (errno <n>)` (or the reason, when there is no NTSTATUS), to
 * stderr and to the debugger (OutputDebugStringA): what explains a
 * device RADV did not find or a call it gave up on. A STATUS_USER_APC
 * (Linux's EINTR, the wait interrupted) is not a failure: the caller
 * asks again, as on Linux. */
#include <windows.h>
#include <winternl.h>

#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "xf86drm.h"
#include "drm-uapi/amdgpu_drm.h"
#include "poll.h"
#include "sys/ioctl.h"
#include "sys/mman.h"

#include "util/os_time.h"

#include "gala_drm_internal.h"

/* CTL_CODE(FILE_DEVICE_VIDEO 0x23, 0x900 + nr, METHOD_BUFFERED,
 * FILE_READ_ACCESS | FILE_WRITE_ACCESS). */
#define IOCTL_GALA_GPU(nr) (0x0023E400u + 4u * (unsigned)(nr))
/* gala's mmap: {u64 offset; u64 length; u32 prot; u32 flags} in,
 * {u64 address} out at offset 0 of the same 24 bytes. */
#define GALA_GPU_MMAP 0xf0u

#define STATUS_USER_APC_VALUE 0x000000C0L

void
gala_log(const char *fmt, ...)
{
   char line[512];
   va_list ap;
   int n = snprintf(line, sizeof(line), "radv_gala: ");
   va_start(ap, fmt);
   vsnprintf(line + n, sizeof(line) - n, fmt, ap);
   va_end(ap);
   size_t len = strlen(line);
   if (len + 2 <= sizeof(line)) {
      line[len] = '\n';
      line[len + 1] = 0;
   }
   fputs(line, stderr);
   fflush(stderr);
   OutputDebugStringA(line);
}

/* The errno an NTSTATUS of the device's stands for: the table of
 * ARCHITECTURE "The NT side" one to one, a customer status
 * 0xE0470000 | errno for the rest; any other status (one the device does
 * not give, e.g. the I/O manager's) is EIO. */
int
gala_errno_of_status(uint32_t st)
{
   static const struct {
      uint32_t status;
      int err;
   } table[] = {
      {0xC0000061u, EPERM},     {0xC0000225u, ENOENT},   {0x000000C0u, EINTR},
      {0xC0000185u, EIO},       {0xC0000008u, EBADF},    {0xC000022Du, EAGAIN},
      {0xC0000017u, ENOMEM},    {0xC0000022u, EACCES},   {0xC0000005u, EFAULT},
      {0x80000011u, EBUSY},     {0xC000000Eu, ENODEV},   {0xC000000Du, EINVAL},
      {0xC0000010u, ENOTTY},    {0xC000009Au, ENOSPC},   {0xC0000194u, EDEADLK},
      {0xC0000002u, ENOSYS},    {0xC00000B5u, ETIME},    {0xC00000BBu, EOPNOTSUPP},
      {0xC0000120u, ECANCELED},
   };
   for (unsigned i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
      if (table[i].status == st)
         return table[i].err;
   }
   if ((st & 0xFFFF0000u) == 0xE0470000u)
      return (int)(st & 0xFFFFu);
   return EIO;
}

/* The name of a DRM request's number, for the failure lines. */
static const char *
drm_nr_name(unsigned nr)
{
   switch (nr) {
   case 0x00: return "VERSION";
   case 0x01: return "GET_UNIQUE";
   case 0x09: return "GEM_CLOSE";
   case 0x0c: return "GET_CAP";
   case 0x2d: return "PRIME_HANDLE_TO_FD";
   case 0x2e: return "PRIME_FD_TO_HANDLE";
   case 0xbf: return "SYNCOBJ_CREATE";
   case 0xc0: return "SYNCOBJ_DESTROY";
   case 0xc1: return "SYNCOBJ_HANDLE_TO_FD";
   case 0xc2: return "SYNCOBJ_FD_TO_HANDLE";
   case 0xc3: return "SYNCOBJ_WAIT";
   case 0xc4: return "SYNCOBJ_RESET";
   case 0xc5: return "SYNCOBJ_SIGNAL";
   case 0xca: return "SYNCOBJ_TIMELINE_WAIT";
   case 0xcb: return "SYNCOBJ_QUERY";
   case 0xcc: return "SYNCOBJ_TRANSFER";
   case 0xcd: return "SYNCOBJ_TIMELINE_SIGNAL";
   case 0x40: return "AMDGPU_GEM_CREATE";
   case 0x41: return "AMDGPU_GEM_MMAP";
   case 0x42: return "AMDGPU_CTX";
   case 0x43: return "AMDGPU_BO_LIST";
   case 0x44: return "AMDGPU_CS";
   case 0x45: return "AMDGPU_INFO";
   case 0x46: return "AMDGPU_GEM_METADATA";
   case 0x47: return "AMDGPU_GEM_WAIT_IDLE";
   case 0x48: return "AMDGPU_GEM_VA";
   case 0x49: return "AMDGPU_WAIT_CS";
   case 0x50: return "AMDGPU_GEM_OP";
   case 0x51: return "AMDGPU_GEM_USERPTR";
   case 0x52: return "AMDGPU_WAIT_FENCES";
   case 0x53: return "AMDGPU_VM";
   case 0x54: return "AMDGPU_FENCE_TO_HANDLE";
   case 0x55: return "AMDGPU_SCHED";
   case 0x56: return "AMDGPU_USERQ";
   case 0x57: return "AMDGPU_USERQ_SIGNAL";
   case 0x58: return "AMDGPU_USERQ_WAIT";
   case 0xf0: return "GALA_GPU_MMAP";
   default: return "DRM";
   }
}

/* The NT handle of descriptor `fd`, or NULL (EBADF). */
static HANDLE
handle_of(int fd)
{
   intptr_t h = _get_osfhandle(fd);
   if (h == -1 || h == 0)
      return NULL;
   return (HANDLE)h;
}

int
gala_fd_to_nt(int fd)
{
   HANDLE h = handle_of(fd);
   if (!h)
      return -1;
   /* The fd fields are 32 bits wide; NT handle values fit (they are
    * small multiples of four, sign-extended when they are pseudo
    * handles, which these are not). */
   return (int)(intptr_t)h;
}

int
gala_nt_to_fd(int nt, const char *what)
{
   int fd = _open_osfhandle((intptr_t)(uint32_t)nt, _O_RDWR);
   if (fd < 0) {
      gala_log("%s: no descriptor for handle 0x%x (errno %d)", what, (unsigned)nt, errno);
      CloseHandle((HANDLE)(intptr_t)(uint32_t)nt);
      errno = EMFILE;
      return -1;
   }
   return fd;
}

/* One GalaGpu call: the NTSTATUS. */
static NTSTATUS
gala_call(HANDLE h, unsigned nr, void *arg, unsigned long in_len, unsigned long out_len)
{
   IO_STATUS_BLOCK iosb;
   memset(&iosb, 0, sizeof(iosb));
   return NtDeviceIoControlFile(h, NULL, NULL, NULL, &iosb, IOCTL_GALA_GPU(nr), arg, in_len, arg,
                                out_len);
}

int
gala_ioctl(int fd, unsigned long request, void *arg)
{
   unsigned nr = _IOC_NR(request);
   if (_IOC_TYPE(request) != DRM_IOCTL_BASE) {
      gala_log("ioctl 0x%lx on fd %d failed: not a DRM request (errno %d)", request, fd, ENOTTY);
      errno = ENOTTY;
      return -1;
   }
   HANDLE h = handle_of(fd);
   if (!h) {
      gala_log("%s on fd %d failed: not a descriptor (errno %d)", drm_nr_name(nr), fd, EBADF);
      errno = EBADF;
      return -1;
   }
   unsigned dir = _IOC_DIR(request);
   unsigned long size = _IOC_SIZE(request);
   unsigned long in_len = (dir & _IOC_WRITE) ? size : 0;
   unsigned long out_len = (dir & _IOC_READ) ? size : 0;
   NTSTATUS st = gala_call(h, nr, arg, in_len, out_len);
   if (st == 0)
      return 0;
   int err = gala_errno_of_status((uint32_t)st);
   if ((uint32_t)st != STATUS_USER_APC_VALUE)
      gala_log("%s (nr 0x%02x, %lu bytes) failed: NTSTATUS 0x%08lx (errno %d)", drm_nr_name(nr), nr,
               size, (unsigned long)(uint32_t)st, err);
   errno = err;
   return -1;
}

int
gala_drm_open(const char *path)
{
   HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          NULL, OPEN_EXISTING, 0, NULL);
   if (h == INVALID_HANDLE_VALUE) {
      DWORD e = GetLastError();
      int err = e == ERROR_ACCESS_DENIED ? EACCES : e == ERROR_FILE_NOT_FOUND ? ENOENT : EIO;
      gala_log("open %s failed: Win32 error %lu (errno %d)", path, (unsigned long)e, err);
      errno = err;
      return -1;
   }
   int fd = _open_osfhandle((intptr_t)h, _O_RDWR);
   if (fd < 0) {
      gala_log("open %s: no descriptor for its handle (errno %d)", path, errno);
      CloseHandle(h);
      return -1;
   }
   return fd;
}

/* The device's monotonic clock in nanoseconds: the interrupt time
 * (KUSER_SHARED_DATA.InterruptTime, 100 ns units; what QueryInterruptTime
 * reads) times 100, the clock amdgpu's absolute timeouts are on
 * (ARCHITECTURE "The NT side": Waits). */
static int64_t
device_now_ns(void)
{
   volatile const uint32_t *it = (volatile const uint32_t *)(uintptr_t)0x7ffe0008u;
   uint32_t low, high1, high2;
   do {
      high1 = it[1];
      low = it[0];
      high2 = it[2];
   } while (high1 != high2);
   return (int64_t)((((uint64_t)high1 << 32) | low) * 100u);
}

/* POSIX's clock_gettime, which ac_linux_drm.c reads for the absolute
 * timeouts it gives the device (WAIT_CS, GEM_WAIT_IDLE): CLOCK_MONOTONIC
 * is the device's clock. mingw-w64 13's time.h defines clock_gettime
 * itself, inline, as a call of winpthreads' clock_gettime64 (its sign:
 * WINPTHREADS_TIME_BITS, 64 on x86-64), so there the definition is
 * clock_gettime64's; older headers only declare clock_gettime. Either
 * way the call resolves in this DLL, which imports no winpthreads. */
#ifdef WINPTHREADS_TIME_BITS
_Static_assert(WINPTHREADS_TIME_BITS == 64, "x86-64's time_t is 64-bit");
#define GALA_CLOCK_GETTIME clock_gettime64
#define GALA_TIMESPEC struct _timespec64
#else
#define GALA_CLOCK_GETTIME clock_gettime
#define GALA_TIMESPEC struct timespec
#endif
int
GALA_CLOCK_GETTIME(clockid_t clock, GALA_TIMESPEC *tp)
{
   if (clock != CLOCK_MONOTONIC) {
      gala_log("clock_gettime of clock %d failed: only CLOCK_MONOTONIC is had (errno %d)",
               (int)clock, EINVAL);
      errno = EINVAL;
      return -1;
   }
   int64_t ns = device_now_ns();
   tp->tv_sec = ns / 1000000000;
   tp->tv_nsec = (long)(ns % 1000000000);
   return 0;
}

/* POSIX's sched_yield (vk_drm_syncobj.c's spin before a sync file
 * exists). */
int
sched_yield(void)
{
   SwitchToThread();
   return 0;
}

/* An absolute timeout of Mesa's monotonic clock (os_time_get_nano: on
 * Windows the performance counter's, on Linux CLOCK_MONOTONIC, which the
 * kernel's is) on the device's clock, for libdrm's sync object waits.
 * 0 (poll) and the largest values (no timeout) stay as they are. */
static int64_t
device_timeout(int64_t mesa_abs_ns)
{
   if (mesa_abs_ns <= 0 || mesa_abs_ns >= INT64_MAX / 2)
      return mesa_abs_ns;
   int64_t left = mesa_abs_ns - (int64_t)os_time_get_nano();
   if (left < 0)
      left = 0;
   return device_now_ns() + left;
}

int
getpagesize(void)
{
   SYSTEM_INFO si;
   GetSystemInfo(&si);
   return (int)si.dwPageSize;
}

int
drmIoctl(int fd, unsigned long request, void *arg)
{
   int ret;
   do {
      ret = gala_ioctl(fd, request, arg);
   } while (ret == -1 && (errno == EINTR || errno == EAGAIN));
   return ret;
}

int
drmCommandWrite(int fd, unsigned long drm_command_index, void *data, unsigned long size)
{
   unsigned long request =
      DRM_IOC(DRM_IOC_WRITE, DRM_IOCTL_BASE, DRM_COMMAND_BASE + drm_command_index, size);
   return drmIoctl(fd, request, data) ? -errno : 0;
}

int
drmCommandWriteRead(int fd, unsigned long drm_command_index, void *data, unsigned long size)
{
   unsigned long request =
      DRM_IOC(DRM_IOC_READWRITE, DRM_IOCTL_BASE, DRM_COMMAND_BASE + drm_command_index, size);
   return drmIoctl(fd, request, data) ? -errno : 0;
}

int
drmGetCap(int fd, uint64_t capability, uint64_t *value)
{
   struct drm_get_cap cap;
   memset(&cap, 0, sizeof(cap));
   cap.capability = capability;
   int ret = drmIoctl(fd, DRM_IOCTL_GET_CAP, &cap);
   if (ret)
      return ret;
   *value = cap.value;
   return 0;
}

drmVersionPtr
drmGetVersion(int fd)
{
   struct drm_version v;
   memset(&v, 0, sizeof(v));
   if (drmIoctl(fd, DRM_IOCTL_VERSION, &v))
      return NULL;
   drmVersionPtr out = calloc(1, sizeof(*out));
   char *name = calloc(1, v.name_len + 1);
   char *date = calloc(1, v.date_len + 1);
   char *desc = calloc(1, v.desc_len + 1);
   if (!out || !name || !date || !desc)
      goto fail;
   v.name = name;
   v.date = date;
   v.desc = desc;
   if (drmIoctl(fd, DRM_IOCTL_VERSION, &v))
      goto fail;
   out->version_major = v.version_major;
   out->version_minor = v.version_minor;
   out->version_patchlevel = v.version_patchlevel;
   out->name_len = (int)v.name_len;
   out->name = name;
   out->date_len = (int)v.date_len;
   out->date = date;
   out->desc_len = (int)v.desc_len;
   out->desc = desc;
   return out;
fail:
   free(out);
   free(name);
   free(date);
   free(desc);
   return NULL;
}

void
drmFreeVersion(drmVersionPtr v)
{
   if (!v)
      return;
   free(v->name);
   free(v->date);
   free(v->desc);
   free(v);
}

/* The device behind `fd`, as libdrm's drmGetDevice2 makes it from sysfs:
 * its PCI address from GET_UNIQUE (`[pci:]DDDD:BB:DD.F`), its IDs from
 * AMDGPU_INFO_DEV_INFO (amdgpu's vendor is AMD's 0x1002). */
int
drmGetDevice2(int fd, uint32_t flags, drmDevicePtr *device)
{
   (void)flags;
   char slot[64];
   struct drm_unique u;
   memset(&u, 0, sizeof(u));
   memset(slot, 0, sizeof(slot));
   u.unique_len = sizeof(slot) - 1;
   u.unique = slot;
   if (drmIoctl(fd, DRM_IOCTL_GET_UNIQUE, &u))
      return -errno;
   const char *s = slot;
   if (strncmp(s, "pci:", 4) == 0)
      s += 4;
   unsigned domain, bus, dev, func;
   if (sscanf(s, "%x:%x:%x.%x", &domain, &bus, &dev, &func) != 4) {
      gala_log("GET_UNIQUE answered \"%s\", not a PCI address (errno %d)", slot, EINVAL);
      return -EINVAL;
   }
   struct drm_amdgpu_info_device info;
   memset(&info, 0, sizeof(info));
   if (gala_query_info(fd, AMDGPU_INFO_DEV_INFO, sizeof(info), &info))
      return -errno;

   struct {
      drmDevice d;
      char *nodes[DRM_NODE_MAX];
      char render[16];
      drmPciBusInfo bus;
      drmPciDeviceInfo info;
   } *all = calloc(1, sizeof(*all));
   if (!all)
      return -ENOMEM;
   strcpy(all->render, "\\\\.\\Gpu0");
   all->nodes[DRM_NODE_RENDER] = all->render;
   all->d.nodes = all->nodes;
   all->d.available_nodes = 1 << DRM_NODE_RENDER;
   all->d.bustype = DRM_BUS_PCI;
   all->bus.domain = (uint16_t)domain;
   all->bus.bus = (uint8_t)bus;
   all->bus.dev = (uint8_t)dev;
   all->bus.func = (uint8_t)func;
   all->info.vendor_id = 0x1002;
   all->info.device_id = (uint16_t)info.device_id;
   all->info.revision_id = (uint8_t)info.pci_rev;
   all->d.businfo.pci = &all->bus;
   all->d.deviceinfo.pci = &all->info;
   *device = &all->d;
   return 0;
}

void
drmFreeDevice(drmDevicePtr *device)
{
   if (device && *device) {
      free(*device);
      *device = NULL;
   }
}

/* The GPUs: `\\.\Gpu0` when it opens (only while there is a GPU), none
 * otherwise. */
int
drmGetDevices2(uint32_t flags, drmDevicePtr devices[], int max_devices)
{
   int fd = gala_drm_open("\\\\.\\Gpu0");
   if (fd < 0)
      return 0;
   drmDevicePtr d = NULL;
   int r = drmGetDevice2(fd, flags, &d);
   _close(fd);
   if (r)
      return 0;
   if (!devices || max_devices < 1) {
      drmFreeDevice(&d);
      return 1;
   }
   devices[0] = d;
   return 1;
}

void
drmFreeDevices(drmDevicePtr devices[], int count)
{
   for (int i = 0; i < count; i++)
      drmFreeDevice(&devices[i]);
}

char *
drmGetFormatModifierName(uint64_t modifier)
{
   (void)modifier;
   return NULL;
}

int
drmCloseBufferHandle(int fd, uint32_t handle)
{
   struct drm_gem_close args;
   memset(&args, 0, sizeof(args));
   args.handle = handle;
   return drmIoctl(fd, DRM_IOCTL_GEM_CLOSE, &args);
}

int
drmPrimeHandleToFD(int fd, uint32_t handle, uint32_t flags, int *prime_fd)
{
   struct drm_prime_handle args;
   memset(&args, 0, sizeof(args));
   args.fd = -1;
   args.handle = handle;
   args.flags = flags;
   int ret = drmIoctl(fd, DRM_IOCTL_PRIME_HANDLE_TO_FD, &args);
   if (ret)
      return ret;
   int out = gala_nt_to_fd(args.fd, "PRIME_HANDLE_TO_FD");
   if (out < 0)
      return -1;
   *prime_fd = out;
   return 0;
}

int
drmPrimeFDToHandle(int fd, int prime_fd, uint32_t *handle)
{
   struct drm_prime_handle args;
   memset(&args, 0, sizeof(args));
   args.fd = gala_fd_to_nt(prime_fd);
   int ret = drmIoctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &args);
   if (ret)
      return ret;
   *handle = args.handle;
   return 0;
}

int
drmSyncobjCreate(int fd, uint32_t flags, uint32_t *handle)
{
   struct drm_syncobj_create args;
   memset(&args, 0, sizeof(args));
   args.flags = flags;
   int ret = drmIoctl(fd, DRM_IOCTL_SYNCOBJ_CREATE, &args);
   if (ret)
      return ret;
   *handle = args.handle;
   return 0;
}

int
drmSyncobjDestroy(int fd, uint32_t handle)
{
   struct drm_syncobj_destroy args;
   memset(&args, 0, sizeof(args));
   args.handle = handle;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_DESTROY, &args);
}

static int
syncobj_to_fd(int fd, uint32_t handle, uint32_t flags, int *out, const char *what)
{
   struct drm_syncobj_handle args;
   memset(&args, 0, sizeof(args));
   args.fd = -1;
   args.handle = handle;
   args.flags = flags;
   int ret = drmIoctl(fd, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, &args);
   if (ret)
      return ret;
   int d = gala_nt_to_fd(args.fd, what);
   if (d < 0)
      return -1;
   *out = d;
   return 0;
}

int
drmSyncobjHandleToFD(int fd, uint32_t handle, int *obj_fd)
{
   return syncobj_to_fd(fd, handle, 0, obj_fd, "SYNCOBJ_HANDLE_TO_FD");
}

int
drmSyncobjExportSyncFile(int fd, uint32_t handle, int *sync_file_fd)
{
   return syncobj_to_fd(fd, handle, DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE, sync_file_fd,
                        "SYNCOBJ_HANDLE_TO_FD (sync file)");
}

int
drmSyncobjFDToHandle(int fd, int obj_fd, uint32_t *handle)
{
   struct drm_syncobj_handle args;
   memset(&args, 0, sizeof(args));
   args.fd = gala_fd_to_nt(obj_fd);
   int ret = drmIoctl(fd, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &args);
   if (ret)
      return ret;
   *handle = args.handle;
   return 0;
}

int
drmSyncobjImportSyncFile(int fd, uint32_t handle, int sync_file_fd)
{
   struct drm_syncobj_handle args;
   memset(&args, 0, sizeof(args));
   args.fd = gala_fd_to_nt(sync_file_fd);
   args.handle = handle;
   args.flags = DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, &args);
}

int
drmSyncobjWait(int fd, uint32_t *handles, unsigned num_handles, int64_t timeout_nsec,
               unsigned flags, uint32_t *first_signaled)
{
   struct drm_syncobj_wait args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.timeout_nsec = device_timeout(timeout_nsec);
   args.count_handles = num_handles;
   args.flags = flags;
   int ret = drmIoctl(fd, DRM_IOCTL_SYNCOBJ_WAIT, &args);
   if (ret < 0)
      return -errno;
   if (first_signaled)
      *first_signaled = args.first_signaled;
   return ret;
}

int
drmSyncobjReset(int fd, const uint32_t *handles, uint32_t handle_count)
{
   struct drm_syncobj_array args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.count_handles = handle_count;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_RESET, &args);
}

int
drmSyncobjSignal(int fd, const uint32_t *handles, uint32_t handle_count)
{
   struct drm_syncobj_array args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.count_handles = handle_count;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_SIGNAL, &args);
}

int
drmSyncobjTimelineSignal(int fd, const uint32_t *handles, uint64_t *points, uint32_t handle_count)
{
   struct drm_syncobj_timeline_array args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.points = (uintptr_t)points;
   args.count_handles = handle_count;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &args);
}

int
drmSyncobjTimelineWait(int fd, uint32_t *handles, uint64_t *points, unsigned num_handles,
                       int64_t timeout_nsec, unsigned flags, uint32_t *first_signaled)
{
   struct drm_syncobj_timeline_wait args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.points = (uintptr_t)points;
   args.timeout_nsec = device_timeout(timeout_nsec);
   args.count_handles = num_handles;
   args.flags = flags;
   int ret = drmIoctl(fd, DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT, &args);
   if (ret < 0)
      return -errno;
   if (first_signaled)
      *first_signaled = args.first_signaled;
   return ret;
}

int
drmSyncobjQuery(int fd, uint32_t *handles, uint64_t *points, uint32_t handle_count)
{
   return drmSyncobjQuery2(fd, handles, points, handle_count, 0);
}

int
drmSyncobjQuery2(int fd, uint32_t *handles, uint64_t *points, uint32_t handle_count,
                 uint32_t flags)
{
   struct drm_syncobj_timeline_array args;
   memset(&args, 0, sizeof(args));
   args.handles = (uintptr_t)handles;
   args.points = (uintptr_t)points;
   args.count_handles = handle_count;
   args.flags = flags;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_QUERY, &args);
}

int
drmSyncobjTransfer(int fd, uint32_t dst_handle, uint64_t dst_point, uint32_t src_handle,
                   uint64_t src_point, uint32_t flags)
{
   struct drm_syncobj_transfer args;
   memset(&args, 0, sizeof(args));
   args.src_handle = src_handle;
   args.dst_handle = dst_handle;
   args.src_point = src_point;
   args.dst_point = dst_point;
   args.flags = flags;
   return drmIoctl(fd, DRM_IOCTL_SYNCOBJ_TRANSFER, &args);
}

int
gala_query_info(int fd, uint32_t query, uint32_t size, void *value)
{
   struct drm_amdgpu_info request;
   memset(&request, 0, sizeof(request));
   request.return_pointer = (uintptr_t)value;
   request.return_size = size;
   request.query = query;
   return drmCommandWrite(fd, DRM_AMDGPU_INFO, &request, sizeof(request));
}

void *
gala_mmap(void *addr, size_t length, int prot, int flags, int fd, uint64_t offset)
{
   if (addr || (flags & (MAP_FIXED | MAP_ANONYMOUS)) || !(flags & MAP_SHARED)) {
      gala_log("mmap of %zu bytes at %p with flags 0x%x failed: only shared maps of a GEM_MMAP "
               "offset at an address of the system's choosing are had (errno %d)",
               length, addr, flags, EINVAL);
      errno = EINVAL;
      return MAP_FAILED;
   }
   HANDLE h = handle_of(fd);
   if (!h) {
      gala_log("GALA_GPU_MMAP on fd %d failed: not a descriptor (errno %d)", fd, EBADF);
      errno = EBADF;
      return MAP_FAILED;
   }
   uint64_t rec[3];
   rec[0] = offset;
   rec[1] = length;
   rec[2] = (uint32_t)(prot & (PROT_READ | PROT_WRITE)); /* prot, then flags 0 */
   NTSTATUS st = gala_call(h, GALA_GPU_MMAP, rec, sizeof(rec), sizeof(rec));
   if (st != 0) {
      int err = gala_errno_of_status((uint32_t)st);
      gala_log("GALA_GPU_MMAP of %zu bytes at offset 0x%llx failed: NTSTATUS 0x%08lx (errno %d)",
               length, (unsigned long long)offset, (unsigned long)(uint32_t)st, err);
      errno = err;
      return MAP_FAILED;
   }
   return (void *)(uintptr_t)rec[0];
}

int
gala_munmap(void *addr, size_t length)
{
   (void)length;
   NTSTATUS st = NtUnmapViewOfSection(GetCurrentProcess(), addr);
   if (st != 0) {
      int err = st == (NTSTATUS)0xC0000019L /* NOT_MAPPED_VIEW */ ? EINVAL
                                                                 : gala_errno_of_status((uint32_t)st);
      gala_log("munmap of %p failed: NtUnmapViewOfSection NTSTATUS 0x%08lx (errno %d)", addr,
               (unsigned long)(uint32_t)st, err);
      errno = err;
      return -1;
   }
   return 0;
}

int
gala_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
   (void)timeout;
   gala_log("poll of %lu descriptors (first %d) failed: sync files are not waitable handles "
            "(errno %d)",
            (unsigned long)nfds, nfds ? fds[0].fd : -1, ENOSYS);
   errno = ENOSYS;
   return -1;
}
