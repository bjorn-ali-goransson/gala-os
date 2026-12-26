/* drm_test: an AMD GPU's render node as libdrm and RADV reach it, through
 * the raw system calls: /dev/dri/renderD128 and the sysfs entries libdrm
 * reads to find it, then amdgpu's ioctls -- the DRM version and
 * capabilities, INFO, GEM objects (create, mmap, close), GPU virtual
 * address mappings, a context and a command submission whose sync object
 * is signalled, sync objects (binary and timeline), and the error cases
 * of each: bad handles, overlapping or misplaced mappings, a submission
 * on a context or address that is not there. Then the newer parts of the
 * interface: INFO's MAX_IBS (amdgpu_ring_max_ibs's limits per IP), a
 * submission whose IBs are on more than one ring (a gang: its sequence
 * number is the last IB's ring's, at most four rings and MAX_IBS IBs a
 * ring), GEM_VA's sync objects (a timeline point or a binary fence out
 * when the page tables are updated, input sync objects waited for first)
 * and SYNCOBJ_EVENTFD (an eventfd counted up once when a point
 * signals). Then isolation: a child
 * process's own open of the node, which names none of the parent's
 * objects, and the two ways an object does cross (a PRIME dma-buf fd, a
 * sync object fd).
 *
 * The expectations are amdgpu's own (Linux 6.18: amdgpu_gem.c,
 * amdgpu_cs.c, amdgpu_ctx.c, amdgpu_bo_list.c and amdgpu_kms.c, read for
 * their checks and error codes) and the DRM interface drm.h documents
 * (handles the lowest free from 1, per open; a render node refusing what
 * needs a DRM master with EACCES). Three places are gala's own and say so
 * in the transcript: an indirect buffer outside the open's mappings is
 * refused (EINVAL; amdgpu leaves it to the GPU's page fault), the
 * device is gala's sim backend, a gfx1201 (device id 0x7550), and the
 * node's owner, group and mode are those gala reads from the GPU's
 * device descriptor (root, users, 0660). Real Linux
 * cannot record this without that GPU (lx_expect.rs NOT_RECORDED); the
 * scenario lx_drm checks it. No address or mmap offset is printed. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

typedef unsigned int u32;

/* drm.h and amdgpu_drm.h's layouts (Linux 6.18 UAPI, MIT), the fields
 * this test uses. */
struct drm_version {
	int major, minor, patch;
	int pad;
	u64 name_len;
	u64 name;
	u64 date_len;
	u64 date;
	u64 desc_len;
	u64 desc;
};
struct drm_get_cap {
	u64 capability, value;
};
struct drm_gem_close {
	u32 handle, pad;
};
struct drm_prime_handle {
	u32 handle, flags;
	int fd;
};
struct drm_syncobj_create {
	u32 handle, flags;
};
struct drm_syncobj_destroy {
	u32 handle, pad;
};
struct drm_syncobj_handle {
	u32 handle, flags;
	int fd;
	u32 pad;
	u64 point;
};
struct drm_syncobj_wait {
	u64 handles;
	i64 timeout_nsec;
	u32 count_handles, flags, first_signaled, pad;
	u64 deadline_nsec;
};
struct drm_syncobj_array {
	u64 handles;
	u32 count_handles, pad;
};
struct drm_syncobj_timeline_array {
	u64 handles, points;
	u32 count_handles, flags;
};
struct amdgpu_gem_create {
	u64 bo_size, alignment, domains, domain_flags;
};
struct amdgpu_gem_mmap {
	u64 handle_or_addr;
};
struct amdgpu_gem_va {
	u32 handle, pad, operation, flags;
	u64 va_address, offset_in_bo, map_size, vm_timeline_point;
	u32 vm_timeline_syncobj_out, num_syncobj_handles;
	u64 input_fence_syncobj_handles;
};
struct amdgpu_info {
	u64 return_pointer;
	u32 return_size, query;
	u32 args[4];
};
struct amdgpu_ctx {
	u32 op, flags, ctx_id;
	int priority;
};
struct amdgpu_cs {
	u32 ctx_id, bo_list_handle, num_chunks, flags;
	u64 chunks;
};
struct amdgpu_cs_chunk {
	u32 chunk_id, length_dw;
	u64 chunk_data;
};
struct amdgpu_cs_chunk_ib {
	u32 pad, flags;
	u64 va_start;
	u32 ib_bytes, ip_type, ip_instance, ring;
};
struct amdgpu_wait_cs {
	u64 handle, timeout;
	u32 ip_type, ip_instance, ring, ctx_id;
};
struct drm_syncobj_timeline_wait {
	u64 handles, points;
	i64 timeout_nsec;
	u32 count_handles, flags, first_signaled, pad;
	u64 deadline_nsec;
};
struct drm_syncobj_eventfd {
	u32 handle, flags;
	u64 point;
	int fd;
	u32 pad;
};

#define DRM_IOWR_(nr, t) _IOWR('d', nr, t)
#define DRM_IOW_(nr, t) _IOW('d', nr, t)
#define IOCTL_VERSION DRM_IOWR_(0x00, struct drm_version)
#define IOCTL_GEM_CLOSE DRM_IOW_(0x09, struct drm_gem_close)
#define IOCTL_GEM_FLINK DRM_IOWR_(0x0a, struct drm_gem_close)
#define IOCTL_GET_CAP DRM_IOWR_(0x0c, struct drm_get_cap)
#define IOCTL_PRIME_HANDLE_TO_FD DRM_IOWR_(0x2d, struct drm_prime_handle)
#define IOCTL_PRIME_FD_TO_HANDLE DRM_IOWR_(0x2e, struct drm_prime_handle)
#define IOCTL_SYNCOBJ_CREATE DRM_IOWR_(0xbf, struct drm_syncobj_create)
#define IOCTL_SYNCOBJ_DESTROY DRM_IOWR_(0xc0, struct drm_syncobj_destroy)
#define IOCTL_SYNCOBJ_HANDLE_TO_FD DRM_IOWR_(0xc1, struct drm_syncobj_handle)
#define IOCTL_SYNCOBJ_FD_TO_HANDLE DRM_IOWR_(0xc2, struct drm_syncobj_handle)
#define IOCTL_SYNCOBJ_WAIT DRM_IOWR_(0xc3, struct drm_syncobj_wait)
#define IOCTL_SYNCOBJ_SIGNAL DRM_IOWR_(0xc5, struct drm_syncobj_array)
#define IOCTL_SYNCOBJ_TIMELINE_WAIT DRM_IOWR_(0xca, struct drm_syncobj_timeline_wait)
#define IOCTL_SYNCOBJ_QUERY DRM_IOWR_(0xcb, struct drm_syncobj_timeline_array)
#define IOCTL_SYNCOBJ_TIMELINE_SIGNAL DRM_IOWR_(0xcd, struct drm_syncobj_timeline_array)
#define IOCTL_SYNCOBJ_EVENTFD DRM_IOWR_(0xcf, struct drm_syncobj_eventfd)
#define IOCTL_AMDGPU_GEM_CREATE DRM_IOWR_(0x40, struct amdgpu_gem_create)
#define IOCTL_AMDGPU_GEM_MMAP DRM_IOWR_(0x41, struct amdgpu_gem_mmap)
#define IOCTL_AMDGPU_CTX DRM_IOWR_(0x42, struct amdgpu_ctx)
#define IOCTL_AMDGPU_CS DRM_IOWR_(0x44, struct amdgpu_cs)
#define IOCTL_AMDGPU_INFO DRM_IOW_(0x45, struct amdgpu_info)
#define IOCTL_AMDGPU_GEM_VA DRM_IOW_(0x48, struct amdgpu_gem_va)
#define IOCTL_AMDGPU_WAIT_CS DRM_IOWR_(0x49, struct amdgpu_wait_cs)

#define CAP_PRIME 0x5
#define CAP_SYNCOBJ 0x13
#define CAP_SYNCOBJ_TIMELINE 0x14
#define DOMAIN_GTT 0x2
#define DOMAIN_VRAM 0x4
#define VA_OP_MAP 1
#define VA_OP_UNMAP 2
#define VA_OP_CLEAR 3
#define VM_DELAY_UPDATE 1
#define PAGE_READABLE 2
#define PAGE_WRITEABLE 4
#define PAGE_EXECUTABLE 8
#define INFO_DEV_INFO 0x16
#define INFO_HW_IP_INFO 0x02
#define INFO_MEMORY 0x19
#define INFO_MAX_IBS 0x22
#define HW_IP_GFX 0
#define HW_IP_COMPUTE 1
#define HW_IP_DMA 2
#define HW_IP_VCN_JPEG 8
#define HW_IP_VPE 9
#define HW_IP_NUM 10
#define CHUNK_IB 1
#define CHUNK_SYNCOBJ_OUT 5
#define CTX_ALLOC 1
#define CTX_FREE 2
#define WAIT_ALL 1
#define WAIT_FOR_SUBMIT 2
#define WAIT_AVAILABLE 4
#define EFD_NONBLOCK 04000

static int fd;

static i64 io(int f, unsigned long cmd, void *arg)
{
	return sys3(SYS_ioctl, f, cmd, arg);
}

/* say_ret, with the two errnos more.h does not name (ETIME: a sync
 * object wait's timeout; ECANCELED). */
static void say_errno(const char *name, i64 r)
{
	if (r == -62 || r == -125) {
		put(name);
		put(r == -62 ? " = -62 (ETIME)" : " = -125 (ECANCELED)");
		end_line();
		return;
	}
	say_ret(name, r);
}

static i64 create(int f, u64 size, u64 domains, u32 *handle)
{
	struct amdgpu_gem_create c = { size, 0, domains, 0 };
	i64 r = io(f, IOCTL_AMDGPU_GEM_CREATE, &c);
	*handle = (u32)c.bo_size;
	return r;
}

static i64 va(int f, u32 handle, u32 op, u64 addr, u64 size)
{
	struct amdgpu_gem_va v = { 0 };
	v.handle = handle;
	v.operation = op;
	v.flags = PAGE_READABLE | PAGE_WRITEABLE | PAGE_EXECUTABLE;
	v.va_address = addr;
	v.map_size = size;
	return io(f, IOCTL_AMDGPU_GEM_VA, &v);
}

/* GEM_VA of 4 KiB of `handle` at `addr` with GEM_VA's sync objects: the
 * page table update's fence out to `out` at `point` (0: none), after the
 * `nin` sync objects at `in` are signalled. */
static i64 va_sync(int f, u32 handle, u32 op, u32 flags, u64 addr, u32 out, u64 point, u32 *in, u32 nin)
{
	struct amdgpu_gem_va v = { 0 };
	v.handle = handle;
	v.operation = op;
	v.flags = PAGE_READABLE | PAGE_WRITEABLE | PAGE_EXECUTABLE | flags;
	v.va_address = addr;
	v.map_size = 4096;
	v.vm_timeline_point = point;
	v.vm_timeline_syncobj_out = out;
	v.num_syncobj_handles = nin;
	v.input_fence_syncobj_handles = (u64)in;
	return io(f, IOCTL_AMDGPU_GEM_VA, &v);
}

static i64 mmap_offset(int f, u32 handle, u64 *offset)
{
	struct amdgpu_gem_mmap m = { handle };
	i64 r = io(f, IOCTL_AMDGPU_GEM_MMAP, &m);
	*offset = m.handle_or_addr;
	return r;
}

static i64 map(int f, u64 offset, u64 len)
{
	return sys6(NR_mmap, 0, (i64)len, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, f, (i64)offset);
}

static i64 syncobj_create(int f, u32 flags, u32 *handle)
{
	struct drm_syncobj_create c = { 0, flags };
	i64 r = io(f, IOCTL_SYNCOBJ_CREATE, &c);
	*handle = c.handle;
	return r;
}

static i64 syncobj_wait(int f, u32 handle, i64 timeout, u32 flags)
{
	struct drm_syncobj_wait w = { 0 };
	w.handles = (u64)&handle;
	w.timeout_nsec = timeout;
	w.count_handles = 1;
	w.flags = flags;
	return io(f, IOCTL_SYNCOBJ_WAIT, &w);
}

/* One compute IB at `ib_va` (16 bytes) on context `ctx`, signalling
 * `syncobj`; the sequence number in *seq. */
static i64 submit(int f, u32 ctx, u64 ib_va, u32 syncobj, u64 *seq)
{
	struct amdgpu_cs_chunk_ib ib = { 0, 0, ib_va, 16, HW_IP_COMPUTE, 0, 0 };
	struct amdgpu_cs_chunk chunks[2] = {
		{ CHUNK_IB, sizeof(ib) / 4, (u64)&ib },
		{ CHUNK_SYNCOBJ_OUT, 1, (u64)&syncobj },
	};
	u64 pointers[2] = { (u64)&chunks[0], (u64)&chunks[1] };
	struct amdgpu_cs cs = { ctx, 0, 2, 0, (u64)pointers };
	i64 r = io(f, IOCTL_AMDGPU_CS, &cs);
	*seq = ((u64 *)&cs)[0];
	return r;
}

/* `n` IBs of 16 bytes at `ib_va` on context `ctx`, the i-th on ring
 * rings[i] of IP ips[i], signalling `syncobj`; the sequence number in
 * *seq. */
#define MAX_TEST_IBS 126
static struct amdgpu_cs_chunk_ib gang_ibs[MAX_TEST_IBS];
static struct amdgpu_cs_chunk gang_chunks[MAX_TEST_IBS + 1];
static u64 gang_pointers[MAX_TEST_IBS + 1];

static i64 submit_gang(int f, u32 ctx, u64 ib_va, const u32 *ips, const u32 *rings, u32 n, u32 syncobj, u64 *seq)
{
	for (u32 i = 0; i < n; i++) {
		struct amdgpu_cs_chunk_ib ib = { 0, 0, ib_va, 16, ips[i], 0, rings[i] };
		gang_ibs[i] = ib;
		struct amdgpu_cs_chunk c = { CHUNK_IB, sizeof(ib) / 4, (u64)&gang_ibs[i] };
		gang_chunks[i] = c;
		gang_pointers[i] = (u64)&gang_chunks[i];
	}
	struct amdgpu_cs_chunk out = { CHUNK_SYNCOBJ_OUT, 1, (u64)&syncobj };
	gang_chunks[n] = out;
	gang_pointers[n] = (u64)&gang_chunks[n];
	struct amdgpu_cs cs = { ctx, 0, n + 1, 0, (u64)gang_pointers };
	i64 r = io(f, IOCTL_AMDGPU_CS, &cs);
	*seq = ((u64 *)&cs)[0];
	return r;
}

static void read_file(const char *path)
{
	char buf[512];
	i64 f = sys2(SYS_open, path, O_RDONLY);
	if (f < 0) {
		say_ret(path, f);
		return;
	}
	i64 n = sys3(SYS_read, f, buf, sizeof buf - 1);
	sys1(SYS_close, f);
	if (n < 0) {
		say_ret(path, n);
		return;
	}
	buf[n] = 0;
	/* One line per line of the file, the path first. */
	char *line = buf;
	for (i64 i = 0; i <= n; i++) {
		if (buf[i] == '\n' || buf[i] == 0) {
			if (&buf[i] == line && buf[i] == 0)
				break;
			buf[i] = 0;
			put(path);
			put(": ");
			put(line);
			end_line();
			line = &buf[i + 1];
		}
	}
}

static void link_of(const char *path)
{
	char buf[256];
	i64 n = sys3(SYS_readlink, path, buf, sizeof buf - 1);
	if (n < 0) {
		say_ret(path, n);
		return;
	}
	buf[n] = 0;
	put(path);
	put(" -> ");
	put(buf);
	end_line();
}

static void node(void)
{
	put("-- the node");
	end_line();
	char buf[1024];
	i64 d = sys2(SYS_open, "/dev/dri", O_RDONLY | O_DIRECTORY);
	say_ok("open(/dev/dri)", d);
	if (d >= 0) {
		i64 n = sys3(SYS_getdents64, d, buf, sizeof buf);
		for (i64 at = 0; at < n;) {
			unsigned short reclen = *(unsigned short *)&buf[at + 16];
			const char *name = &buf[at + 19];
			if (!lx_streq(name, ".") && !lx_streq(name, "..")) {
				put("  entry ");
				put(name);
				end_line();
			}
			at += reclen;
		}
		sys1(SYS_close, d);
	}
	struct stat st;
	say_ret("stat(/dev/dri/renderD128)", sys2(SYS_stat, "/dev/dri/renderD128", &st));
	say_bool("  a character device", S_ISCHR(st.st_mode));
	say("  major", (i64)((st.st_rdev >> 8) & 0xfff));
	say("  minor", (i64)((st.st_rdev & 0xff) | ((st.st_rdev >> 12) & ~0xffUL)));
	/* gala's: the GPU device descriptor's, read as a mode (root, users,
	 * 0660; SECURITY "GPU objects"). */
	say_oct("  permissions", st.st_mode & 07777);
	say("  owner uid", st.st_uid);
	say("  group gid", st.st_gid);
	fd = (int)sys2(SYS_open, "/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
	say_ok("open(/dev/dri/renderD128, O_RDWR)", fd);
	if (fd < 0)
		lx_exit(1);
	say_ret("fstat", sys2(SYS_fstat, fd, &st));
	say_bool("  the same device", S_ISCHR(st.st_mode) && ((st.st_rdev >> 8) & 0xfff) == 226);
	put("-- sysfs, as libdrm reads it");
	end_line();
	link_of("/sys/dev/char/226:128/device/subsystem");
	read_file("/sys/dev/char/226:128/uevent");
	read_file("/sys/dev/char/226:128/device/vendor");
	read_file("/sys/dev/char/226:128/device/device");
	read_file("/sys/dev/char/226:128/device/revision");
	read_file("/sys/dev/char/226:128/device/uevent");
	say_ret("stat(.../device/drm)", sys2(SYS_stat, "/sys/dev/char/226:128/device/drm", &st));
	say_bool("  a directory", S_ISDIR(st.st_mode));
}

static void version(void)
{
	put("-- version and capabilities");
	end_line();
	char name[32] = { 0 };
	struct drm_version v = { 0 };
	say_ret("VERSION (lengths)", io(fd, IOCTL_VERSION, &v));
	say("  name_len", (i64)v.name_len);
	v.name = (u64)name;
	v.name_len = sizeof name - 1;
	v.date_len = v.desc_len = 0;
	say_ret("VERSION", io(fd, IOCTL_VERSION, &v));
	put("  name ");
	put(name);
	end_line();
	say("  major", v.major);
	struct drm_get_cap c = { CAP_PRIME, 0 };
	say_ret("GET_CAP(PRIME)", io(fd, IOCTL_GET_CAP, &c));
	say("  value", (i64)c.value);
	c.capability = CAP_SYNCOBJ_TIMELINE;
	say_ret("GET_CAP(SYNCOBJ_TIMELINE)", io(fd, IOCTL_GET_CAP, &c));
	say("  value", (i64)c.value);
	struct drm_gem_close fl = { 1, 0 };
	say_errno("GEM_FLINK on a render node", io(fd, IOCTL_GEM_FLINK, &fl));
}

static void info(void)
{
	put("-- INFO");
	end_line();
	u32 dev[112] = { 0 };
	struct amdgpu_info q = { (u64)dev, sizeof dev, INFO_DEV_INFO, { 0 } };
	say_ret("INFO(DEV_INFO)", io(fd, IOCTL_AMDGPU_INFO, &q));
	say_hex("  device_id", dev[0]);
	say("  family", dev[4]);
	u32 small[2] = { 0, 0xdeadbeef };
	q.return_pointer = (u64)small;
	q.return_size = 4;
	say_ret("INFO(DEV_INFO, 4 bytes)", io(fd, IOCTL_AMDGPU_INFO, &q));
	say_bool("  only 4 bytes written", small[0] == 0x7550 && small[1] == 0xdeadbeef);
	u32 ip[8] = { 0 };
	struct amdgpu_info h = { (u64)ip, sizeof ip, INFO_HW_IP_INFO, { HW_IP_COMPUTE, 0, 0, 0 } };
	say_ret("INFO(HW_IP_INFO, compute)", io(fd, IOCTL_AMDGPU_INFO, &h));
	say("  version", ip[0]);
	say_hex("  available_rings", ip[6]);
	/* amdgpu_ring_max_ibs, one u32 per IP type (AMDGPU_HW_IP_NUM). */
	u32 max_ibs[HW_IP_NUM + 1];
	for (int i = 0; i <= HW_IP_NUM; i++)
		max_ibs[i] = 0xdeadbeef;
	struct amdgpu_info m = { (u64)max_ibs, HW_IP_NUM * 4, INFO_MAX_IBS, { 0 } };
	say_ret("INFO(MAX_IBS)", io(fd, IOCTL_AMDGPU_INFO, &m));
	say("  gfx", max_ibs[HW_IP_GFX]);
	say("  compute", max_ibs[HW_IP_COMPUTE]);
	say("  dma", max_ibs[HW_IP_DMA]);
	say("  vcn_jpeg", max_ibs[HW_IP_VCN_JPEG]);
	say("  vpe", max_ibs[HW_IP_VPE]);
	say_bool("  nothing past the ten written", max_ibs[HW_IP_NUM] == 0xdeadbeef);
	for (int i = 0; i <= HW_IP_NUM; i++)
		max_ibs[i] = 0xdeadbeef;
	m.return_size = 8;
	say_ret("INFO(MAX_IBS, 8 bytes)", io(fd, IOCTL_AMDGPU_INFO, &m));
	say_bool("  only gfx and compute written",
		 max_ibs[0] == 192 && max_ibs[1] == 125 && max_ibs[2] == 0xdeadbeef);
	q.return_size = 0;
	say_errno("INFO with return_size 0", io(fd, IOCTL_AMDGPU_INFO, &q));
	q.return_size = 8;
	q.return_pointer = 0;
	say_errno("INFO with no return_pointer", io(fd, IOCTL_AMDGPU_INFO, &q));
}

static u32 bo;
static u64 bo_offset;

static void gem(void)
{
	put("-- GEM objects");
	end_line();
	u32 h2;
	say_ret("GEM_CREATE(64 KiB, GTT)", create(fd, 65536, DOMAIN_GTT, &bo));
	say("  handle", bo);
	say_ret("GEM_CREATE(4 KiB, VRAM)", create(fd, 4096, DOMAIN_VRAM, &h2));
	say("  handle", h2);
	struct amdgpu_gem_create c = { 4096, 0, DOMAIN_GTT, 1UL << 40 };
	say_errno("GEM_CREATE with an unknown flag", io(fd, IOCTL_AMDGPU_GEM_CREATE, &c));
	struct amdgpu_gem_create d = { 4096, 0, 0x100, 0 };
	say_errno("GEM_CREATE with an unknown domain", io(fd, IOCTL_AMDGPU_GEM_CREATE, &d));
	say_ret("GEM_MMAP", mmap_offset(fd, bo, &bo_offset));
	u64 dummy;
	say_errno("GEM_MMAP of handle 9", mmap_offset(fd, 9, &dummy));
	i64 p = map(fd, bo_offset, 65536);
	say_ok("mmap(the object)", p);
	if (p > 0) {
		u32 *w = (u32 *)p;
		w[0] = 0x12345678;
		w[16383] = 0x9abcdef0;
		i64 q = map(fd, bo_offset, 4096);
		say_ok("mmap(the object) again", q);
		if (q > 0)
			say_hex("  the first word, through the second mapping", ((u32 *)q)[0]);
	}
	say_errno("mmap(past the object's end)", map(fd, bo_offset, 65536 + 4096));
	say_errno("mmap(an offset of no object)", map(fd, 4096, 4096));
	struct drm_gem_close cl = { h2, 0 };
	say_ret("GEM_CLOSE(the VRAM object)", io(fd, IOCTL_GEM_CLOSE, &cl));
	say_errno("GEM_CLOSE(it again)", io(fd, IOCTL_GEM_CLOSE, &cl));
	say_ret("GEM_CREATE(4 KiB, VRAM) again", create(fd, 4096, DOMAIN_VRAM, &h2));
	say("  handle (the lowest free)", h2);
}

#define IB_VA 0x400000UL

static void vm(void)
{
	put("-- GPU addresses");
	end_line();
	say_ret("GEM_VA MAP(64 KiB at 0x400000)", va(fd, bo, VA_OP_MAP, IB_VA, 65536));
	say_errno("GEM_VA MAP(overlapping it)", va(fd, bo, VA_OP_MAP, IB_VA + 4096, 4096));
	say_errno("GEM_VA MAP(at 0x1000, the reserved bottom)", va(fd, bo, VA_OP_MAP, 0x1000, 4096));
	say_errno("GEM_VA MAP(not page aligned)", va(fd, bo, VA_OP_MAP, 0x800800, 4096));
	say_errno("GEM_VA MAP(past the object)", va(fd, bo, VA_OP_MAP, 0x800000, 65536 + 4096));
	say_errno("GEM_VA MAP(in the hole)", va(fd, bo, VA_OP_MAP, 0x0000800000000000UL, 4096));
	say_errno("GEM_VA MAP(handle 9)", va(fd, 9, VA_OP_MAP, 0x800000, 4096));
	say_errno("GEM_VA UNMAP(not where it starts)", va(fd, bo, VA_OP_UNMAP, IB_VA + 4096, 4096));
	say_ret("GEM_VA MAP(a second range)", va(fd, bo, VA_OP_MAP, 0x800000, 4096));
	say_ret("GEM_VA UNMAP(it)", va(fd, bo, VA_OP_UNMAP, 0x800000, 4096));
	say_ret("GEM_VA CLEAR(an empty range)", va(fd, 0, VA_OP_CLEAR, 0x900000, 4096));
	say_errno("GEM_VA op 9", va(fd, bo, 9, 0x800000, 4096));
}

static u32 ctx, out_sync;

static void cs(void)
{
	put("-- a submission");
	end_line();
	struct amdgpu_ctx c = { CTX_ALLOC, 0, 0, 0 };
	say_ret("CTX ALLOC", io(fd, IOCTL_AMDGPU_CTX, &c));
	ctx = c.op;
	say("  ctx_id", ctx);
	say_ret("SYNCOBJ_CREATE", syncobj_create(fd, 0, &out_sync));
	say("  handle", out_sync);
	say_errno("SYNCOBJ_WAIT(no fence yet)", syncobj_wait(fd, out_sync, 0, WAIT_ALL));
	say_errno("SYNCOBJ_WAIT(no fence yet, WAIT_FOR_SUBMIT, timeout now)",
		  syncobj_wait(fd, out_sync, now_ns(1), WAIT_ALL | WAIT_FOR_SUBMIT));
	u64 seq = 0;
	say_ret("CS(one compute IB, a sync object out)", submit(fd, ctx, IB_VA, out_sync, &seq));
	say("  sequence number", (i64)seq);
	say_ret("SYNCOBJ_WAIT(its fence)", syncobj_wait(fd, out_sync, now_ns(1) + 1000000000L, WAIT_ALL));
	struct amdgpu_wait_cs w = { seq, (u64)(now_ns(1) + 1000000000L), HW_IP_COMPUTE, 0, 0, ctx };
	say_ret("WAIT_CS", io(fd, IOCTL_AMDGPU_WAIT_CS, &w));
	say("  status (0: signalled)", (i64)w.handle);
	struct amdgpu_wait_cs w2 = { seq + 1, 0, HW_IP_COMPUTE, 0, 0, ctx };
	say_errno("WAIT_CS(a sequence number not submitted)", io(fd, IOCTL_AMDGPU_WAIT_CS, &w2));
	say_ret("CS again", submit(fd, ctx, IB_VA, out_sync, &seq));
	say("  sequence number", (i64)seq);
	say_errno("CS(context 9)", submit(fd, 9, IB_VA, out_sync, &seq));
	say_errno("CS(an IB outside every mapping: gala's check)", submit(fd, ctx, 0x20000000, out_sync, &seq));
	say_errno("CS(sync object 9 out)", submit(fd, ctx, IB_VA, 9, &seq));
	struct amdgpu_cs none = { ctx, 0, 0, 0, 0 };
	say_errno("CS(no chunks)", io(fd, IOCTL_AMDGPU_CS, &none));
	struct amdgpu_ctx f = { CTX_FREE, 0, 9, 0 };
	say_errno("CTX FREE(9)", io(fd, IOCTL_AMDGPU_CTX, &f));
}

static void syncobjs(void)
{
	put("-- sync objects");
	end_line();
	u32 s;
	say_ret("SYNCOBJ_CREATE(SIGNALED)", syncobj_create(fd, 1, &s));
	say_ret("SYNCOBJ_WAIT(it, timeout now)", syncobj_wait(fd, s, 0, WAIT_ALL));
	u32 t;
	syncobj_create(fd, 0, &t);
	u64 point = 5;
	struct drm_syncobj_timeline_array ts = { (u64)&t, (u64)&point, 1, 0 };
	say_ret("SYNCOBJ_TIMELINE_SIGNAL(point 5)", io(fd, IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ts));
	u64 got = 0;
	struct drm_syncobj_timeline_array tq = { (u64)&t, (u64)&got, 1, 0 };
	say_ret("SYNCOBJ_QUERY", io(fd, IOCTL_SYNCOBJ_QUERY, &tq));
	say("  point", (i64)got);
	struct drm_syncobj_destroy d = { 9, 0 };
	say_errno("SYNCOBJ_DESTROY(9)", io(fd, IOCTL_SYNCOBJ_DESTROY, &d));
	d.handle = s;
	say_ret("SYNCOBJ_DESTROY(the signalled one)", io(fd, IOCTL_SYNCOBJ_DESTROY, &d));
	u32 nine = 9;
	struct drm_syncobj_array sa = { (u64)&nine, 1, 0 };
	say_errno("SYNCOBJ_SIGNAL(9)", io(fd, IOCTL_SYNCOBJ_SIGNAL, &sa));
}

static void gang(void)
{
	put("-- a submission to more than one ring");
	end_line();
	u32 s;
	syncobj_create(fd, 0, &s);
	u64 seq = 0;
	u32 compute2[2] = { HW_IP_COMPUTE, HW_IP_COMPUTE }, rings01[2] = { 0, 1 };
	say_ret("CS(compute rings 0 and 1)", submit_gang(fd, ctx, IB_VA, compute2, rings01, 2, s, &seq));
	say("  sequence number (ring 1's: the last IB's ring leads)", (i64)seq);
	say_ret("SYNCOBJ_WAIT(its sync object)", syncobj_wait(fd, s, 0, WAIT_ALL));
	struct amdgpu_wait_cs w = { seq, (u64)(now_ns(1) + 1000000000L), HW_IP_COMPUTE, 0, 1, ctx };
	say_ret("WAIT_CS(ring 1, it)", io(fd, IOCTL_AMDGPU_WAIT_CS, &w));
	say("  status (0: signalled)", (i64)w.handle);
	struct amdgpu_wait_cs w0 = { 3, 0, HW_IP_COMPUTE, 0, 0, ctx };
	say_errno("WAIT_CS(ring 0, sequence number 3: the gang gave ring 0 none)", io(fd, IOCTL_AMDGPU_WAIT_CS, &w0));
	u32 mixed[2] = { HW_IP_GFX, HW_IP_COMPUTE }, rings00[2] = { 0, 0 };
	say_ret("CS(the graphics ring, then compute ring 0)", submit_gang(fd, ctx, IB_VA, mixed, rings00, 2, s, &seq));
	say("  sequence number (compute ring 0's)", (i64)seq);
	struct amdgpu_wait_cs wg = { 1, 0, HW_IP_GFX, 0, 0, ctx };
	say_errno("WAIT_CS(the graphics ring, sequence number 1)", io(fd, IOCTL_AMDGPU_WAIT_CS, &wg));
	u32 five_ips[5] = { HW_IP_GFX, HW_IP_COMPUTE, HW_IP_COMPUTE, HW_IP_COMPUTE, HW_IP_COMPUTE };
	u32 five_rings[5] = { 0, 0, 1, 2, 3 };
	say_errno("CS(five rings: a gang has four at most)", submit_gang(fd, ctx, IB_VA, five_ips, five_rings, 5, s, &seq));
	static u32 ips[MAX_TEST_IBS], rings[MAX_TEST_IBS];
	for (int i = 0; i < MAX_TEST_IBS; i++) {
		ips[i] = HW_IP_COMPUTE;
		rings[i] = 0;
	}
	say_ret("CS(125 IBs on compute ring 0: MAX_IBS)", submit_gang(fd, ctx, IB_VA, ips, rings, 125, s, &seq));
	say("  sequence number", (i64)seq);
	say_errno("CS(126 IBs on compute ring 0: past MAX_IBS)", submit_gang(fd, ctx, IB_VA, ips, rings, 126, s, &seq));
	ips[125] = HW_IP_GFX;
	say_ret("CS(125 IBs on compute ring 0, one on the graphics ring)", submit_gang(fd, ctx, IB_VA, ips, rings, 126, s, &seq));
	say("  sequence number (the graphics ring's)", (i64)seq);
}

static i64 query_point(u32 t, u64 *point)
{
	struct drm_syncobj_timeline_array q = { (u64)&t, (u64)point, 1, 0 };
	return io(fd, IOCTL_SYNCOBJ_QUERY, &q);
}

static void va_syncobjs(void)
{
	put("-- GEM_VA's sync objects");
	end_line();
	u32 t, b, d, empty;
	say_ret("SYNCOBJ_CREATE(the mappings' timeline)", syncobj_create(fd, 0, &t));
	syncobj_create(fd, 0, &b);
	syncobj_create(fd, 0, &d);
	syncobj_create(fd, 0, &empty);
	u64 point = 0;
	say_ret("GEM_VA MAP(out: the timeline at point 3)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa00000, t, 3, 0, 0));
	say_ret("SYNCOBJ_QUERY", query_point(t, &point));
	say("  point", (i64)point);
	u64 p3 = 3;
	struct drm_syncobj_timeline_wait tw = { (u64)&t, (u64)&p3, 0, 1, WAIT_ALL, 0, 0, 0 };
	say_ret("SYNCOBJ_TIMELINE_WAIT(point 3, timeout now)", io(fd, IOCTL_SYNCOBJ_TIMELINE_WAIT, &tw));
	say_errno("GEM_VA MAP(overlapping it, out: point 5)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa00000, t, 5, 0, 0));
	say_ret("SYNCOBJ_QUERY", query_point(t, &point));
	say("  point (a refused mapping signals nothing)", (i64)point);
	say_ret("GEM_VA UNMAP(out: point 4)", va_sync(fd, bo, VA_OP_UNMAP, 0, 0xa00000, t, 4, 0, 0));
	say_ret("SYNCOBJ_QUERY", query_point(t, &point));
	say("  point", (i64)point);
	say_ret("GEM_VA MAP(out: a binary sync object, point 0)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa10000, b, 0, 0, 0));
	say_ret("SYNCOBJ_WAIT(it, timeout now)", syncobj_wait(fd, b, 0, WAIT_ALL));
	say_ret("GEM_VA MAP(DELAY_UPDATE, out: a fresh sync object)", va_sync(fd, bo, VA_OP_MAP, VM_DELAY_UPDATE, 0xa20000, d, 0, 0, 0));
	say_errno("SYNCOBJ_WAIT(it: no update, so no fence)", syncobj_wait(fd, d, 0, WAIT_ALL));
	say_errno("GEM_VA MAP(out: sync object 9)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa30000, 9, 0, 0, 0));
	say_ret("GEM_VA MAP(the same range: nothing was mapped)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa30000, 0, 0, 0, 0));
	u32 in[2] = { out_sync, b };
	say_ret("GEM_VA MAP(in: two signalled sync objects)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa40000, 0, 0, in, 2));
	u32 zero = 0, nine = 9;
	say_errno("GEM_VA MAP(in: handle 0)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa50000, 0, 0, &zero, 1));
	say_errno("GEM_VA MAP(in: sync object 9)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa50000, 0, 0, &nine, 1));
	say_errno("GEM_VA MAP(in: a sync object with no fence)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa50000, 0, 0, &empty, 1));
	say_errno("GEM_VA MAP(in: an unreadable array)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa50000, 0, 0, (u32 *)8, 1));
	say_ret("GEM_VA MAP(the same range: nothing was mapped)", va_sync(fd, bo, VA_OP_MAP, 0, 0xa50000, 0, 0, 0, 0));
}

static i64 eventfd_count(int e)
{
	u64 v = 0;
	i64 r = sys3(SYS_read, e, &v, 8);
	return r < 0 ? r : (i64)v;
}

static i64 watch(u32 handle, u32 flags, u64 point, int efd, u32 pad)
{
	struct drm_syncobj_eventfd a = { handle, flags, point, efd, pad };
	return io(fd, IOCTL_SYNCOBJ_EVENTFD, &a);
}

static void eventfds(void)
{
	put("-- SYNCOBJ_EVENTFD");
	end_line();
	int e = (int)sys2(SYS_eventfd2, 0, EFD_NONBLOCK);
	say_ok("eventfd2(0, EFD_NONBLOCK)", e);
	u32 sig, t, b;
	syncobj_create(fd, 1, &sig);
	syncobj_create(fd, 0, &t);
	syncobj_create(fd, 0, &b);
	say_ret("SYNCOBJ_EVENTFD(a signalled sync object)", watch(sig, 0, 0, e, 0));
	say_errno("  read: its count", eventfd_count(e));
	say_ret("SYNCOBJ_EVENTFD(a timeline at point 2)", watch(t, 0, 2, e, 0));
	say_errno("  read, before", eventfd_count(e));
	u64 point = 1;
	struct drm_syncobj_timeline_array ts = { (u64)&t, (u64)&point, 1, 0 };
	say_ret("SYNCOBJ_TIMELINE_SIGNAL(point 1)", io(fd, IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ts));
	say_errno("  read, at point 1", eventfd_count(e));
	point = 2;
	say_ret("SYNCOBJ_TIMELINE_SIGNAL(point 2)", io(fd, IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ts));
	say_errno("  read, at point 2: its count", eventfd_count(e));
	say_ret("SYNCOBJ_EVENTFD(WAIT_AVAILABLE, point 3)", watch(t, WAIT_AVAILABLE, 3, e, 0));
	point = 3;
	say_ret("SYNCOBJ_TIMELINE_SIGNAL(point 3)", io(fd, IOCTL_SYNCOBJ_TIMELINE_SIGNAL, &ts));
	say_errno("  read: its count", eventfd_count(e));
	say_ret("SYNCOBJ_EVENTFD(an empty binary sync object), twice", watch(b, 0, 0, e, 0) | watch(b, 0, 0, e, 0));
	say_errno("  read, before", eventfd_count(e));
	u64 seq;
	say_ret("CS(signalling it)", submit(fd, ctx, IB_VA, b, &seq));
	say_errno("  read: its count (one for each)", eventfd_count(e));
	say_ret("CS(signalling it again)", submit(fd, ctx, IB_VA, b, &seq));
	say_errno("  read (each fires once)", eventfd_count(e));
	say_errno("SYNCOBJ_EVENTFD(an unknown flag)", watch(b, 1, 0, e, 0));
	say_errno("SYNCOBJ_EVENTFD(pad not zero)", watch(b, 0, 0, e, 1));
	say_errno("SYNCOBJ_EVENTFD(sync object 99)", watch(99, 0, 0, e, 0));
	say_errno("SYNCOBJ_EVENTFD(fd 999)", watch(b, 0, 0, 999, 0));
	say_errno("SYNCOBJ_EVENTFD(the render node's fd: no eventfd)", watch(b, 0, 0, fd, 0));
	sys1(SYS_close, e);
}

static void isolation(void)
{
	put("-- another process");
	end_line();
	struct drm_prime_handle ph = { bo, 02000000 | 02 /* O_CLOEXEC|O_RDWR */, -1 };
	say_ret("PRIME_HANDLE_TO_FD", io(fd, IOCTL_PRIME_HANDLE_TO_FD, &ph));
	struct drm_syncobj_handle sh = { out_sync, 0, -1, 0, 0 };
	say_ret("SYNCOBJ_HANDLE_TO_FD", io(fd, IOCTL_SYNCOBJ_HANDLE_TO_FD, &sh));
	i64 pid = lx_fork();
	if (pid == 0) {
		int mine = (int)sys2(SYS_open, "/dev/dri/renderD128", O_RDWR);
		say_ok("child: open(/dev/dri/renderD128)", mine);
		u64 off;
		say_errno("child: GEM_MMAP(the parent's handle) on its own open", mmap_offset(mine, bo, &off));
		say_errno("child: mmap(the parent's offset) on its own open", map(mine, bo_offset, 4096));
		struct drm_gem_close cl = { bo, 0 };
		say_errno("child: GEM_CLOSE(the parent's handle) on its own open", io(mine, IOCTL_GEM_CLOSE, &cl));
		say_errno("child: GEM_VA MAP(the parent's handle)", va(mine, bo, VA_OP_MAP, IB_VA, 4096));
		say_errno("child: SYNCOBJ_WAIT(the parent's handle)", syncobj_wait(mine, out_sync, 0, WAIT_ALL));
		u64 shared;
		say_ret("child: GEM_MMAP on the inherited descriptor (the same open)", mmap_offset(fd, bo, &shared));
		struct drm_prime_handle imp = { 0, 0, ph.fd };
		say_ret("child: PRIME_FD_TO_HANDLE", io(mine, IOCTL_PRIME_FD_TO_HANDLE, &imp));
		say("  handle", imp.handle);
		u64 o;
		say_ret("child: GEM_MMAP(it)", mmap_offset(mine, imp.handle, &o));
		i64 p = map(mine, o, 65536);
		say_ok("child: mmap(it)", p);
		if (p > 0)
			say_hex("  the last word the parent wrote", ((u32 *)p)[16383]);
		struct drm_syncobj_handle si = { 0, 0, sh.fd, 0, 0 };
		say_ret("child: SYNCOBJ_FD_TO_HANDLE", io(mine, IOCTL_SYNCOBJ_FD_TO_HANDLE, &si));
		say_ret("child: SYNCOBJ_WAIT(it)", syncobj_wait(mine, si.handle, 0, WAIT_ALL));
		sys1(SYS_close, mine);
		lx_exit(0);
	}
	say_status("child", wait_for(pid, 0));
	sys1(SYS_close, ph.fd);
	sys1(SYS_close, sh.fd);
}

int main(void)
{
	lx_init();
	node();
	version();
	info();
	gem();
	vm();
	cs();
	syncobjs();
	gang();
	va_syncobjs();
	eventfds();
	isolation();
	say_ret("close", sys1(SYS_close, fd));
	put("drm_test: done");
	end_line();
	return 0;
}
