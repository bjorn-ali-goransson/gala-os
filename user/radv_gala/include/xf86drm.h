/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * The part of libdrm's xf86drm.h that RADV, ac_linux_drm.c and Mesa's
 * DRM sync provider call, for gala's Windows, with libdrm's signatures
 * and meanings: each call is the DRM ioctl Linux makes, sent as the
 * GalaGpu call of its number on the descriptor's handle (gala_drm.c;
 * ARCHITECTURE "The NT side: `\Device\Gpu0` and GalaGpu"). Descriptors
 * are msvcrt's: the device's handle (gala_drm_open) and the handles that
 * stand for Linux's fds (sync objects, sync files, exported buffers)
 * each wrapped by _open_osfhandle, so close() and dup() are CloseHandle
 * and DuplicateHandle. Every call that fails returns -errno (or -1 with
 * errno, as libdrm's do) and writes a `radv_gala:` line naming the call
 * and its NTSTATUS to stderr and the debugger. */
#ifndef GALA_XF86DRM_H
#define GALA_XF86DRM_H

#include <fcntl.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/ioccom.h>

/* drm.h's DRM_CLOEXEC is O_CLOEXEC, a flag the device reads as Linux's
 * (PRIME_HANDLE_TO_FD: the handle is not inheritable). */
#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif

#include "drm-uapi/drm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DRM_IOCTL_NR(n) _IOC_NR(n)
#define DRM_IOC_VOID _IOC_NONE
#define DRM_IOC_READ _IOC_READ
#define DRM_IOC_WRITE _IOC_WRITE
#define DRM_IOC_READWRITE (_IOC_READ | _IOC_WRITE)
#define DRM_IOC(dir, group, nr, size) _IOC(dir, group, nr, size)

#define DRM_NODE_PRIMARY 0
#define DRM_NODE_CONTROL 1
#define DRM_NODE_RENDER 2
#define DRM_NODE_MAX 3

#define DRM_BUS_PCI 0
#define DRM_BUS_USB 1
#define DRM_BUS_PLATFORM 2
#define DRM_BUS_HOST1X 3

#define DRM_DEVICE_GET_PCI_REVISION (1 << 0)

typedef struct _drmPciBusInfo {
   uint16_t domain;
   uint8_t bus;
   uint8_t dev;
   uint8_t func;
} drmPciBusInfo, *drmPciBusInfoPtr;

typedef struct _drmPciDeviceInfo {
   uint16_t vendor_id;
   uint16_t device_id;
   uint16_t subvendor_id;
   uint16_t subdevice_id;
   uint8_t revision_id;
} drmPciDeviceInfo, *drmPciDeviceInfoPtr;

typedef struct _drmDevice {
   char **nodes; /* DRM_NODE_MAX names; the render node's is \\.\Gpu0 */
   int available_nodes; /* DRM_NODE_* bits */
   int bustype;
   union {
      drmPciBusInfoPtr pci;
      void *other;
   } businfo;
   union {
      drmPciDeviceInfoPtr pci;
      void *other;
   } deviceinfo;
} drmDevice, *drmDevicePtr;

typedef struct _drmVersion {
   int version_major;
   int version_minor;
   int version_patchlevel;
   int name_len;
   char *name;
   int date_len;
   char *date;
   int desc_len;
   char *desc;
} drmVersion, *drmVersionPtr;

/* gala's: the device `path` names (\\.\Gpu0), opened for reading and
 * writing (CreateFileA) as a descriptor; -1 with errno when it cannot
 * be (ENOENT: no GPU, `amdgpu=sim` not given; EACCES: refused by the
 * device's descriptor), with a `radv_gala:` line. */
int gala_drm_open(const char *path);

/* POSIX's getpagesize (ac_linux_drm.c's buffer sizes, reached through
 * this header on Linux too): GetSystemInfo's page size. */
int getpagesize(void);

int drmIoctl(int fd, unsigned long request, void *arg);
int drmCommandWrite(int fd, unsigned long drm_command_index, void *data, unsigned long size);
int drmCommandWriteRead(int fd, unsigned long drm_command_index, void *data, unsigned long size);
int drmGetCap(int fd, uint64_t capability, uint64_t *value);
drmVersionPtr drmGetVersion(int fd);
void drmFreeVersion(drmVersionPtr v);
int drmGetDevices2(uint32_t flags, drmDevicePtr devices[], int max_devices);
void drmFreeDevices(drmDevicePtr devices[], int count);
int drmGetDevice2(int fd, uint32_t flags, drmDevicePtr *device);
void drmFreeDevice(drmDevicePtr *device);
char *drmGetFormatModifierName(uint64_t modifier);
int drmCloseBufferHandle(int fd, uint32_t handle);
int drmPrimeHandleToFD(int fd, uint32_t handle, uint32_t flags, int *prime_fd);
int drmPrimeFDToHandle(int fd, int prime_fd, uint32_t *handle);

int drmSyncobjCreate(int fd, uint32_t flags, uint32_t *handle);
int drmSyncobjDestroy(int fd, uint32_t handle);
int drmSyncobjHandleToFD(int fd, uint32_t handle, int *obj_fd);
int drmSyncobjFDToHandle(int fd, int obj_fd, uint32_t *handle);
int drmSyncobjImportSyncFile(int fd, uint32_t handle, int sync_file_fd);
int drmSyncobjExportSyncFile(int fd, uint32_t handle, int *sync_file_fd);
int drmSyncobjWait(int fd, uint32_t *handles, unsigned num_handles, int64_t timeout_nsec,
                   unsigned flags, uint32_t *first_signaled);
int drmSyncobjReset(int fd, const uint32_t *handles, uint32_t handle_count);
int drmSyncobjSignal(int fd, const uint32_t *handles, uint32_t handle_count);
int drmSyncobjTimelineSignal(int fd, const uint32_t *handles, uint64_t *points,
                             uint32_t handle_count);
int drmSyncobjTimelineWait(int fd, uint32_t *handles, uint64_t *points, unsigned num_handles,
                           int64_t timeout_nsec, unsigned flags, uint32_t *first_signaled);
int drmSyncobjQuery(int fd, uint32_t *handles, uint64_t *points, uint32_t handle_count);
int drmSyncobjQuery2(int fd, uint32_t *handles, uint64_t *points, uint32_t handle_count,
                     uint32_t flags);
int drmSyncobjTransfer(int fd, uint32_t dst_handle, uint64_t dst_point, uint32_t src_handle,
                       uint64_t src_point, uint32_t flags);

#ifdef __cplusplus
}
#endif

#endif
