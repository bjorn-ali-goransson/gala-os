/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * mmap and munmap for RADV on gala's Windows. A shared map of a
 * `\\.\Gpu0` descriptor at a GEM_MMAP offset is GALA_GPU_MMAP (a view of
 * the buffer object's section); munmap of such a view is
 * NtUnmapViewOfSection. Fixed and anonymous maps are not had (EINVAL,
 * with a `radv_gala:` line). */
#ifndef GALA_SYS_MMAN_H
#define GALA_SYS_MMAN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4

#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20

#define MAP_FAILED ((void *)-1)

void *gala_mmap(void *addr, size_t length, int prot, int flags, int fd, uint64_t offset);
int gala_munmap(void *addr, size_t length);
#define mmap gala_mmap
#define munmap gala_munmap

#ifdef __cplusplus
}
#endif

#endif
