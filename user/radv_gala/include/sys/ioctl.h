/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * ioctl() for RADV on gala's Windows: a DRM request on a descriptor of
 * `\\.\Gpu0` (gala_drm_open) is the GalaGpu call of its number
 * (gala_drm.c); anything else fails with ENOTTY and a `radv_gala:` line. */
#ifndef GALA_SYS_IOCTL_H
#define GALA_SYS_IOCTL_H

#include <sys/ioccom.h>

#ifdef __cplusplus
extern "C" {
#endif

int gala_ioctl(int fd, unsigned long request, void *arg);
#define ioctl(fd, request, arg) gala_ioctl((fd), (unsigned long)(request), (void *)(arg))

#ifdef __cplusplus
}
#endif

#endif
