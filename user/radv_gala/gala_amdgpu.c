/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * The part of libdrm_amdgpu that Mesa's ac_linux_drm.c calls, for RADV
 * on gala's Windows, with libdrm_amdgpu's signatures (its amdgpu.h, the
 * pinned libdrm-dev's) and behaviour, over the calls of gala_drm.c:
 *
 * - a device holds its own descriptor of the open (a duplicate, as
 *   libdrm's F_DUPFD_CLOEXEC), the answer of AMDGPU_INFO_DEV_INFO and
 *   the four GPU virtual address managers libdrm keeps (the low 32-bit
 *   range, the rest of the low range, and the same two of the high
 *   range), each a list of holes with libdrm's first-fit from the bottom
 *   (from the top for AMDGPU_VA_RANGE_REPLAYABLE) and its fallback from
 *   a full 64-bit range to the 32-bit one;
 * - a buffer object is its GEM handle, size and CPU mapping (GEM_MMAP's
 *   offset mapped by GALA_GPU_MMAP), counted as libdrm counts them; an
 *   import of a section handle (PRIME_FD_TO_HANDLE) finds the object
 *   the open has already, sized by NtQuerySection where Linux seeks to
 *   the dma-buf's end;
 * - the marketing name is the line of libdrm's amdgpu.ids (installed
 *   beside this DLL) that has the device's ID and PCI revision, or
 *   libdrm's "AMD Radeon Graphics".
 *
 * Failures write a `radv_gala:` line (gala_log) besides the -errno. */
#include <windows.h>
#include <winternl.h>

#include <ctype.h>
#include <errno.h>
#include <io.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "amdgpu.h"
#include "drm-uapi/amdgpu_drm.h"
#include "sys/mman.h"
#include "xf86drm.h"

#include "gala_drm_internal.h"

#define AMDGPU_INVALID_VA_ADDRESS 0xffffffffffffffffULL

struct gala_hole {
   struct gala_hole *prev, *next;
   uint64_t offset;
   uint64_t size;
};

/* A VA manager: holes in a circular list headed by `head`, highest
 * offset first (as libdrm's list). */
struct gala_vamgr {
   struct gala_hole head;
   uint64_t va_max;
   uint64_t va_alignment;
   SRWLOCK lock;
};

struct amdgpu_va {
   uint64_t address;
   uint64_t size;
   enum amdgpu_gpu_va_range range;
   struct gala_vamgr *vamgr;
};

struct amdgpu_bo {
   struct amdgpu_device *dev;
   struct amdgpu_bo *next;
   uint32_t handle;
   uint64_t alloc_size;
   int refcount;
   void *cpu_ptr;
   int cpu_map_count;
};

struct amdgpu_device {
   int fd;
   uint32_t major_version;
   uint32_t minor_version;
   struct drm_amdgpu_info_device dev_info;
   struct gala_vamgr vamgr_32, vamgr_low, vamgr_high_32, vamgr_high;
   char *marketing_name;
   /* The open's buffer objects (for imports), under bo_lock. */
   struct amdgpu_bo *bos;
   SRWLOCK bo_lock;
};

#define MAX2(a, b) ((a) > (b) ? (a) : (b))
#define MIN2(a, b) ((a) < (b) ? (a) : (b))
#define ALIGN_UP(v, a) (((v) + (a) - 1) / (a) * (a))

static void
list_add_after(struct gala_hole *n, struct gala_hole *at)
{
   n->prev = at;
   n->next = at->next;
   at->next->prev = n;
   at->next = n;
}

static void
list_del(struct gala_hole *n)
{
   n->prev->next = n->next;
   n->next->prev = n->prev;
}

static void
vamgr_init(struct gala_vamgr *mgr, uint64_t start, uint64_t max, uint64_t alignment)
{
   mgr->va_max = max;
   mgr->va_alignment = alignment;
   mgr->head.next = mgr->head.prev = &mgr->head;
   InitializeSRWLock(&mgr->lock);
   struct gala_hole *n = calloc(1, sizeof(*n));
   if (!n) {
      gala_log("VA manager [0x%llx, 0x%llx): no memory for its hole", (unsigned long long)start,
               (unsigned long long)max);
      return;
   }
   n->size = mgr->va_max - start;
   n->offset = start;
   list_add_after(n, &mgr->head);
}

static void
vamgr_deinit(struct gala_vamgr *mgr)
{
   struct gala_hole *h = mgr->head.next;
   while (h != &mgr->head) {
      struct gala_hole *next = h->next;
      free(h);
      h = next;
   }
   mgr->head.next = mgr->head.prev = &mgr->head;
}

static int
vamgr_subtract_hole(struct gala_hole *hole, uint64_t start_va, uint64_t end_va)
{
   if (start_va > hole->offset && end_va - hole->offset < hole->size) {
      struct gala_hole *n = calloc(1, sizeof(*n));
      if (!n)
         return -ENOMEM;
      n->size = start_va - hole->offset;
      n->offset = hole->offset;
      list_add_after(n, hole);
      hole->size -= (end_va - hole->offset);
      hole->offset = end_va;
   } else if (start_va > hole->offset) {
      hole->size = start_va - hole->offset;
   } else if (end_va - hole->offset < hole->size) {
      hole->size -= (end_va - hole->offset);
      hole->offset = end_va;
   } else {
      list_del(hole);
      free(hole);
   }
   return 0;
}

static int
vamgr_find_va(struct gala_vamgr *mgr, uint64_t size, uint64_t alignment, uint64_t base_required,
              bool search_from_top, uint64_t *va_out)
{
   uint64_t offset = 0;
   int ret;

   alignment = MAX2(alignment, mgr->va_alignment);
   size = ALIGN_UP(size, mgr->va_alignment);

   if (base_required % alignment)
      return -EINVAL;

   AcquireSRWLockExclusive(&mgr->lock);
   if (!search_from_top) {
      /* From the lowest hole up: the list's tail first. */
      for (struct gala_hole *hole = mgr->head.prev, *n = hole->prev; hole != &mgr->head;
           hole = n, n = hole->prev) {
         if (base_required) {
            if (hole->offset > base_required ||
                (hole->offset + hole->size) < (base_required + size))
               continue;
            offset = base_required;
         } else {
            uint64_t waste = hole->offset % alignment;
            waste = waste ? alignment - waste : 0;
            offset = hole->offset + waste;
            if (offset >= (hole->offset + hole->size) ||
                size > (hole->offset + hole->size) - offset)
               continue;
         }
         ret = vamgr_subtract_hole(hole, offset, offset + size);
         ReleaseSRWLockExclusive(&mgr->lock);
         *va_out = offset;
         return ret;
      }
   } else {
      for (struct gala_hole *hole = mgr->head.next, *n = hole->next; hole != &mgr->head;
           hole = n, n = hole->next) {
         if (base_required) {
            if (hole->offset > base_required ||
                (hole->offset + hole->size) < (base_required + size))
               continue;
            offset = base_required;
         } else {
            if (size > hole->size)
               continue;
            offset = hole->offset + hole->size - size;
            offset -= offset % alignment;
            if (offset < hole->offset)
               continue;
         }
         ret = vamgr_subtract_hole(hole, offset, offset + size);
         ReleaseSRWLockExclusive(&mgr->lock);
         *va_out = offset;
         return ret;
      }
   }
   ReleaseSRWLockExclusive(&mgr->lock);
   return -ENOMEM;
}

static void
vamgr_free_va(struct gala_vamgr *mgr, uint64_t va, uint64_t size)
{
   if (va == AMDGPU_INVALID_VA_ADDRESS)
      return;

   size = ALIGN_UP(size, mgr->va_alignment);

   AcquireSRWLockExclusive(&mgr->lock);
   /* `hole`: the lowest hole above `va` (or the head); `next`: the first
    * hole below it (or the head). */
   struct gala_hole *hole = &mgr->head, *next;
   for (next = mgr->head.next; next != &mgr->head; next = next->next) {
      if (next->offset < va)
         break;
      hole = next;
   }

   if (hole != &mgr->head) {
      /* Grow the upper hole if it is adjacent. */
      if (hole->offset == (va + size)) {
         hole->offset = va;
         hole->size += size;
         /* Merge the lower hole if it is adjacent. */
         if (next != hole && next != &mgr->head && (next->offset + next->size) == va) {
            next->size += hole->size;
            list_del(hole);
            free(hole);
         }
         goto out;
      }
   }

   /* Grow the lower hole if it is adjacent. */
   if (next != hole && next != &mgr->head && (next->offset + next->size) == va) {
      next->size += size;
      goto out;
   }

   struct gala_hole *n = calloc(1, sizeof(*n));
   if (n) {
      n->size = size;
      n->offset = va;
      list_add_after(n, hole);
   } else {
      gala_log("VA range 0x%llx+0x%llx lost: no memory for its hole", (unsigned long long)va,
               (unsigned long long)size);
   }
out:
   ReleaseSRWLockExclusive(&mgr->lock);
}

/* The directory of this DLL (with its separator), for amdgpu.ids. */
static bool
module_dir(char *out, size_t len)
{
   HMODULE self = NULL;
   if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                              GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)(void *)&module_dir, &self))
      return false;
   DWORD n = GetModuleFileNameA(self, out, (DWORD)len);
   if (n == 0 || n >= len)
      return false;
   char *slash = strrchr(out, '\\');
   if (!slash)
      return false;
   slash[1] = 0;
   return true;
}

/* libdrm's amdgpu.ids: a version line, then `device_id, revision_id,
 * name` lines (hexadecimal IDs), `#` comments and empty lines. */
static void
parse_asic_ids(struct amdgpu_device *dev)
{
   char path[MAX_PATH + 16];
   if (!module_dir(path, MAX_PATH)) {
      gala_log("amdgpu.ids: this DLL's directory not found (Win32 error %lu)",
               (unsigned long)GetLastError());
      return;
   }
   strcat(path, "amdgpu.ids");
   FILE *fp = fopen(path, "r");
   if (!fp) {
      gala_log("%s: %s (errno %d); the device's name stays \"AMD Radeon Graphics\"", path,
               strerror(errno), errno);
      return;
   }
   char line[512];
   bool version_seen = false;
   int line_num = 0;
   while (fgets(line, sizeof(line), fp)) {
      line_num++;
      size_t n = strlen(line);
      while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
         line[--n] = 0;
      if (n == 0 || line[0] == '#')
         continue;
      if (!version_seen) {
         version_seen = true;
         continue;
      }
      char *end;
      uint32_t did = strtoul(line, &end, 16);
      if (*end != ',') {
         gala_log("Invalid format: %s: line %d: %s", path, line_num, line);
         break;
      }
      if (did != dev->dev_info.device_id)
         continue;
      uint32_t rid = strtoul(end + 1, &end, 16);
      if (*end != ',') {
         gala_log("Invalid format: %s: line %d: %s", path, line_num, line);
         break;
      }
      if (rid != dev->dev_info.pci_rev)
         continue;
      char *name = end + 1;
      while (*name == ' ' || *name == '\t')
         name++;
      if (*name)
         dev->marketing_name = strdup(name);
      break;
   }
   fclose(fp);
}

int
amdgpu_device_initialize(int fd, uint32_t *major_version, uint32_t *minor_version,
                         amdgpu_device_handle *device_handle)
{
   *device_handle = NULL;

   drmVersionPtr version = drmGetVersion(fd);
   if (!version) {
      gala_log("amdgpu_device_initialize: DRM VERSION of fd %d failed (errno %d)", fd, errno);
      return -errno ? -errno : -EBADF;
   }
   if (version->version_major != 3) {
      gala_log("amdgpu_device_initialize: DRM version is %d.%d.%d but this driver is only "
               "compatible with 3.x.x",
               version->version_major, version->version_minor, version->version_patchlevel);
      drmFreeVersion(version);
      return -EBADF;
   }

   struct amdgpu_device *dev = calloc(1, sizeof(*dev));
   if (!dev) {
      drmFreeVersion(version);
      return -ENOMEM;
   }
   dev->major_version = version->version_major;
   dev->minor_version = version->version_minor;
   drmFreeVersion(version);
   InitializeSRWLock(&dev->bo_lock);

   dev->fd = _dup(fd);
   if (dev->fd < 0) {
      gala_log("amdgpu_device_initialize: dup of fd %d failed (errno %d)", fd, errno);
      free(dev);
      return -EBADF;
   }

   uint32_t accel_working = 0;
   int r = gala_query_info(dev->fd, AMDGPU_INFO_ACCEL_WORKING, sizeof(accel_working),
                           &accel_working);
   if (r)
      goto fail;
   if (!accel_working) {
      gala_log("amdgpu_device_initialize: AMDGPU_INFO_ACCEL_WORKING = 0");
      r = -EBADF;
      goto fail;
   }
   r = gala_query_info(dev->fd, AMDGPU_INFO_DEV_INFO, sizeof(dev->dev_info), &dev->dev_info);
   if (r)
      goto fail;

   /* libdrm's amdgpu_va_manager_init. */
   uint64_t start, max;
   uint32_t align = dev->dev_info.virtual_address_alignment;
   start = dev->dev_info.virtual_address_offset;
   max = MIN2(dev->dev_info.virtual_address_max, 0x100000000ULL);
   vamgr_init(&dev->vamgr_32, start, max, align);
   start = max;
   max = MAX2(dev->dev_info.virtual_address_max, 0x100000000ULL);
   vamgr_init(&dev->vamgr_low, start, max, align);
   start = dev->dev_info.high_va_offset;
   max = MIN2(dev->dev_info.high_va_max, (start & ~0xffffffffULL) + 0x100000000ULL);
   vamgr_init(&dev->vamgr_high_32, start, max, align);
   start = max;
   max = MAX2(dev->dev_info.high_va_max, (start & ~0xffffffffULL) + 0x100000000ULL);
   vamgr_init(&dev->vamgr_high, start, max, align);

   parse_asic_ids(dev);

   *major_version = dev->major_version;
   *minor_version = dev->minor_version;
   *device_handle = dev;
   return 0;

fail:
   _close(dev->fd);
   free(dev);
   return r;
}

int
amdgpu_device_deinitialize(amdgpu_device_handle dev)
{
   if (!dev)
      return 0;
   vamgr_deinit(&dev->vamgr_32);
   vamgr_deinit(&dev->vamgr_low);
   vamgr_deinit(&dev->vamgr_high_32);
   vamgr_deinit(&dev->vamgr_high);
   struct amdgpu_bo *bo = dev->bos;
   while (bo) {
      struct amdgpu_bo *next = bo->next;
      gala_log("amdgpu_device_deinitialize: buffer object %u (%llu bytes) still held",
               bo->handle, (unsigned long long)bo->alloc_size);
      free(bo);
      bo = next;
   }
   free(dev->marketing_name);
   _close(dev->fd);
   free(dev);
   return 0;
}

int
amdgpu_device_get_fd(amdgpu_device_handle dev)
{
   return dev->fd;
}

const char *
amdgpu_get_marketing_name(amdgpu_device_handle dev)
{
   return dev->marketing_name ? dev->marketing_name : "AMD Radeon Graphics";
}

int
amdgpu_query_sw_info(amdgpu_device_handle dev, enum amdgpu_sw_info info, void *value)
{
   uint32_t *val32 = (uint32_t *)value;
   switch (info) {
   case amdgpu_sw_info_address32_hi:
      if (dev->vamgr_high_32.va_max)
         *val32 = (uint32_t)((dev->vamgr_high_32.va_max - 1) >> 32);
      else
         *val32 = (uint32_t)((dev->vamgr_32.va_max - 1) >> 32);
      return 0;
   }
   return -EINVAL;
}

/* A new buffer object for GEM handle `handle` (bo_lock held). */
static int
bo_create(struct amdgpu_device *dev, uint64_t size, uint32_t handle, amdgpu_bo_handle *out)
{
   struct amdgpu_bo *bo = calloc(1, sizeof(*bo));
   if (!bo)
      return -ENOMEM;
   bo->dev = dev;
   bo->alloc_size = size;
   bo->handle = handle;
   bo->refcount = 1;
   bo->next = dev->bos;
   dev->bos = bo;
   *out = bo;
   return 0;
}

int
amdgpu_bo_alloc(amdgpu_device_handle dev, struct amdgpu_bo_alloc_request *alloc_buffer,
                amdgpu_bo_handle *buf_handle)
{
   if (!alloc_buffer || !buf_handle)
      return -EINVAL;

   union drm_amdgpu_gem_create args;
   memset(&args, 0, sizeof(args));
   args.in.bo_size = alloc_buffer->alloc_size;
   args.in.alignment = alloc_buffer->phys_alignment;
   args.in.domains = alloc_buffer->preferred_heap;
   args.in.domain_flags = alloc_buffer->flags;
   int r = drmCommandWriteRead(dev->fd, DRM_AMDGPU_GEM_CREATE, &args, sizeof(args));
   if (r)
      return r;

   AcquireSRWLockExclusive(&dev->bo_lock);
   r = bo_create(dev, alloc_buffer->alloc_size, args.out.handle, buf_handle);
   ReleaseSRWLockExclusive(&dev->bo_lock);
   if (r)
      drmCloseBufferHandle(dev->fd, args.out.handle);
   return r;
}

int
amdgpu_bo_export(amdgpu_bo_handle bo, enum amdgpu_bo_handle_type type, uint32_t *shared_handle)
{
   switch (type) {
   case amdgpu_bo_handle_type_kms:
   case amdgpu_bo_handle_type_kms_noimport:
      *shared_handle = bo->handle;
      return 0;
   case amdgpu_bo_handle_type_dma_buf_fd:
      return drmPrimeHandleToFD(bo->dev->fd, bo->handle, DRM_CLOEXEC | DRM_RDWR,
                                (int *)shared_handle);
   case amdgpu_bo_handle_type_gem_flink_name:
      /* GEM names are the primary node's (FLINK); gala has the render
       * node alone, as RADV uses on Linux. */
      gala_log("amdgpu_bo_export of buffer object %u as a GEM name failed: no FLINK (errno %d)",
               bo->handle, EINVAL);
      return -EINVAL;
   }
   return -EINVAL;
}

int
amdgpu_bo_import(amdgpu_device_handle dev, enum amdgpu_bo_handle_type type,
                 uint32_t shared_handle, struct amdgpu_bo_import_result *output)
{
   if (type != amdgpu_bo_handle_type_dma_buf_fd) {
      gala_log("amdgpu_bo_import of type %d failed: only sections (dma-buf fds) are imported "
               "(errno %d)",
               (int)type, type == amdgpu_bo_handle_type_kms ? EPERM : EINVAL);
      return type == amdgpu_bo_handle_type_kms || type == amdgpu_bo_handle_type_kms_noimport
                ? -EPERM
                : -EINVAL;
   }

   AcquireSRWLockExclusive(&dev->bo_lock);
   uint32_t handle = 0;
   int r = drmPrimeFDToHandle(dev->fd, (int)shared_handle, &handle);
   if (r) {
      r = -errno;
      goto unlock;
   }
   for (struct amdgpu_bo *bo = dev->bos; bo; bo = bo->next) {
      if (bo->handle == handle) {
         bo->refcount++;
         output->buf_handle = bo;
         output->alloc_size = bo->alloc_size;
         goto unlock;
      }
   }

   /* The section's size, where Linux seeks to the dma-buf's end. */
   GALA_SECTION_BASIC_INFORMATION sbi;
   memset(&sbi, 0, sizeof(sbi));
   HANDLE section = (HANDLE)_get_osfhandle((int)shared_handle);
   NTSTATUS st = NtQuerySection(section, GALA_SECTION_BASIC_INFORMATION_CLASS, &sbi, sizeof(sbi), NULL);
   if (st != 0) {
      int err = gala_errno_of_status((uint32_t)st);
      gala_log("amdgpu_bo_import: NtQuerySection of fd %u failed: NTSTATUS 0x%08lx (errno %d)",
               shared_handle, (unsigned long)(uint32_t)st, err);
      drmCloseBufferHandle(dev->fd, handle);
      r = -err;
      goto unlock;
   }
   amdgpu_bo_handle bo;
   r = bo_create(dev, (uint64_t)sbi.MaximumSize.QuadPart, handle, &bo);
   if (r) {
      drmCloseBufferHandle(dev->fd, handle);
      goto unlock;
   }
   output->buf_handle = bo;
   output->alloc_size = bo->alloc_size;
unlock:
   ReleaseSRWLockExclusive(&dev->bo_lock);
   return r;
}

int
amdgpu_create_bo_from_user_mem(amdgpu_device_handle dev, void *cpu, uint64_t size,
                               amdgpu_bo_handle *buf_handle)
{
   struct drm_amdgpu_gem_userptr args;
   memset(&args, 0, sizeof(args));
   args.addr = (uintptr_t)cpu;
   args.flags =
      AMDGPU_GEM_USERPTR_ANONONLY | AMDGPU_GEM_USERPTR_REGISTER | AMDGPU_GEM_USERPTR_VALIDATE;
   args.size = size;
   int r = drmCommandWriteRead(dev->fd, DRM_AMDGPU_GEM_USERPTR, &args, sizeof(args));
   if (r)
      return r;
   AcquireSRWLockExclusive(&dev->bo_lock);
   r = bo_create(dev, size, args.handle, buf_handle);
   ReleaseSRWLockExclusive(&dev->bo_lock);
   if (r)
      drmCloseBufferHandle(dev->fd, args.handle);
   return r;
}

int
amdgpu_bo_cpu_unmap(amdgpu_bo_handle bo)
{
   if (bo->cpu_map_count == 0)
      return -EINVAL;
   if (--bo->cpu_map_count > 0)
      return 0;
   int r = munmap(bo->cpu_ptr, bo->alloc_size) == 0 ? 0 : -errno;
   bo->cpu_ptr = NULL;
   return r;
}

int
amdgpu_bo_free(amdgpu_bo_handle bo)
{
   struct amdgpu_device *dev = bo->dev;
   AcquireSRWLockExclusive(&dev->bo_lock);
   if (--bo->refcount == 0) {
      for (struct amdgpu_bo **p = &dev->bos; *p; p = &(*p)->next) {
         if (*p == bo) {
            *p = bo->next;
            break;
         }
      }
      if (bo->cpu_map_count > 0) {
         bo->cpu_map_count = 1;
         amdgpu_bo_cpu_unmap(bo);
      }
      drmCloseBufferHandle(dev->fd, bo->handle);
      free(bo);
   }
   ReleaseSRWLockExclusive(&dev->bo_lock);
   return 0;
}

int
amdgpu_bo_cpu_map(amdgpu_bo_handle bo, void **cpu)
{
   if (bo->cpu_ptr) {
      bo->cpu_map_count++;
      *cpu = bo->cpu_ptr;
      return 0;
   }
   union drm_amdgpu_gem_mmap args;
   memset(&args, 0, sizeof(args));
   args.in.handle = bo->handle;
   int r = drmCommandWriteRead(bo->dev->fd, DRM_AMDGPU_GEM_MMAP, &args, sizeof(args));
   if (r)
      return r;
   void *ptr = mmap(NULL, bo->alloc_size, PROT_READ | PROT_WRITE, MAP_SHARED, bo->dev->fd,
                    args.out.addr_ptr);
   if (ptr == MAP_FAILED)
      return -errno;
   bo->cpu_ptr = ptr;
   bo->cpu_map_count = 1;
   *cpu = ptr;
   return 0;
}

int
amdgpu_va_range_alloc(amdgpu_device_handle dev, enum amdgpu_gpu_va_range va_range_type,
                      uint64_t size, uint64_t va_base_alignment, uint64_t va_base_required,
                      uint64_t *va_base_allocated, amdgpu_va_handle *va_range_handle,
                      uint64_t flags)
{
   struct gala_vamgr *vamgr;
   bool search_from_top = !!(flags & AMDGPU_VA_RANGE_REPLAYABLE);

   if ((flags & AMDGPU_VA_RANGE_HIGH) && !dev->vamgr_high_32.va_max)
      flags &= ~AMDGPU_VA_RANGE_HIGH;

   if (flags & AMDGPU_VA_RANGE_HIGH)
      vamgr = (flags & AMDGPU_VA_RANGE_32_BIT) ? &dev->vamgr_high_32 : &dev->vamgr_high;
   else
      vamgr = (flags & AMDGPU_VA_RANGE_32_BIT) ? &dev->vamgr_32 : &dev->vamgr_low;

   va_base_alignment = MAX2(va_base_alignment, vamgr->va_alignment);
   size = ALIGN_UP(size, vamgr->va_alignment);

   int ret = vamgr_find_va(vamgr, size, va_base_alignment, va_base_required, search_from_top,
                           va_base_allocated);
   if (!(flags & AMDGPU_VA_RANGE_32_BIT) && ret) {
      /* Fall back to the 32-bit range, as libdrm. */
      vamgr = (flags & AMDGPU_VA_RANGE_HIGH) ? &dev->vamgr_high_32 : &dev->vamgr_32;
      ret = vamgr_find_va(vamgr, size, va_base_alignment, va_base_required, search_from_top,
                          va_base_allocated);
   }
   if (ret) {
      gala_log("amdgpu_va_range_alloc of 0x%llx bytes (flags 0x%llx) failed (errno %d)",
               (unsigned long long)size, (unsigned long long)flags, -ret);
      return ret;
   }
   struct amdgpu_va *va = calloc(1, sizeof(*va));
   if (!va) {
      vamgr_free_va(vamgr, *va_base_allocated, size);
      return -ENOMEM;
   }
   va->address = *va_base_allocated;
   va->size = size;
   va->range = va_range_type;
   va->vamgr = vamgr;
   *va_range_handle = va;
   return 0;
}

int
amdgpu_va_range_free(amdgpu_va_handle va)
{
   if (!va || !va->address)
      return 0;
   vamgr_free_va(va->vamgr, va->address, va->size);
   free(va);
   return 0;
}

int
amdgpu_va_range_query(amdgpu_device_handle dev, enum amdgpu_gpu_va_range type, uint64_t *start,
                      uint64_t *end)
{
   if (type != amdgpu_gpu_va_range_general)
      return -EINVAL;
   *start = dev->dev_info.virtual_address_offset;
   *end = dev->dev_info.virtual_address_max;
   return 0;
}
