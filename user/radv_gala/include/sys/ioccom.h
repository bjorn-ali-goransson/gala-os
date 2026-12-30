/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * The ioctl request encoding drm.h uses on systems that are not Linux
 * (its "BSD" branch includes this header). gala's GalaGpu calls are
 * numbered by the Linux request's `_IOC_NR` and sized by its `_IOC_SIZE`
 * (ARCHITECTURE "The NT side: `\Device\Gpu0` and GalaGpu"), so the
 * encoding here is Linux's: nr bits 0-7, type 8-15, size 16-29,
 * direction 30-31 (write 1, read 2). Winsock's macros of the same names
 * (BSD's encoding) are replaced. */
#ifndef GALA_SYS_IOCCOM_H
#define GALA_SYS_IOCCOM_H

#undef _IOC
#undef _IO
#undef _IOR
#undef _IOW
#undef _IOWR
#undef IOC_VOID
#undef IOC_OUT
#undef IOC_IN
#undef IOC_INOUT

#define _IOC_NRBITS 8
#define _IOC_TYPEBITS 8
#define _IOC_SIZEBITS 14
#define _IOC_NRSHIFT 0
#define _IOC_TYPESHIFT 8
#define _IOC_SIZESHIFT 16
#define _IOC_DIRSHIFT 30

#define _IOC_NONE 0U
#define _IOC_WRITE 1U
#define _IOC_READ 2U

#define _IOC(dir, type, nr, size)                                                                  \
   ((unsigned long)(((dir) << _IOC_DIRSHIFT) | ((type) << _IOC_TYPESHIFT) |                       \
                    ((nr) << _IOC_NRSHIFT) | ((unsigned long)(size) << _IOC_SIZESHIFT)))
#define _IO(type, nr) _IOC(_IOC_NONE, (type), (nr), 0)
#define _IOR(type, nr, t) _IOC(_IOC_READ, (type), (nr), sizeof(t))
#define _IOW(type, nr, t) _IOC(_IOC_WRITE, (type), (nr), sizeof(t))
#define _IOWR(type, nr, t) _IOC(_IOC_READ | _IOC_WRITE, (type), (nr), sizeof(t))

#define _IOC_DIR(r) (((r) >> _IOC_DIRSHIFT) & 3U)
#define _IOC_TYPE(r) (((r) >> _IOC_TYPESHIFT) & 0xffU)
#define _IOC_NR(r) (((r) >> _IOC_NRSHIFT) & 0xffU)
#define _IOC_SIZE(r) (((r) >> _IOC_SIZESHIFT) & 0x3fffU)

#endif
