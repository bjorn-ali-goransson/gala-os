/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * What gala_drm.c and gala_amdgpu.c share. */
#ifndef GALA_DRM_INTERNAL_H
#define GALA_DRM_INTERNAL_H

#include <stdint.h>

#include <windows.h>
#include <winternl.h>

/* ntdll's calls the SDK headers do not declare. */
typedef struct {
   PVOID BaseAddress;
   ULONG AllocationAttributes;
   LARGE_INTEGER MaximumSize;
} GALA_SECTION_BASIC_INFORMATION;
#define GALA_SECTION_BASIC_INFORMATION_CLASS 0
NTSTATUS NTAPI NtQuerySection(HANDLE section, int information_class, PVOID information,
                              SIZE_T length, PSIZE_T result_length);
NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE process, PVOID base);

/* One `radv_gala: ...` line on stderr and the debugger. */
void gala_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* The errno of a GalaGpu NTSTATUS (ARCHITECTURE "The NT side"). */
int gala_errno_of_status(uint32_t status);
/* The NT handle value of descriptor `fd` for an fd field, -1 if none. */
int gala_fd_to_nt(int fd);
/* A descriptor for handle value `nt` from an fd field (the handle is
 * closed if none can be made); -1 with errno. */
int gala_nt_to_fd(int nt, const char *what);
/* AMDGPU_INFO `query` into `value`: 0 or -errno. */
int gala_query_info(int fd, uint32_t query, uint32_t size, void *value);

#endif
