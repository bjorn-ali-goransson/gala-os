/* mapcarry_test: a dynamically linked program's mapped files across a
 * kernel handover (ROADMAP LX "Next" 8, R9). Linked against glibc, so
 * ld.so maps libc.so.6 and the program's own library (libmapc.so) from
 * their files: code and read-only data are the files' pages, written
 * data private copies. Before the handover it maps files as programs
 * do:
 * - libmapc.so MAP_PRIVATE read-only, with its fd closed after;
 * - libmapc.so MAP_PRIVATE writable, one page written (a private copy),
 *   and three pages with the middle one unmapped (two pieces of one
 *   mapping);
 * - libmapc.so MAP_SHARED read-only;
 * - a memfd MAP_SHARED writable twice (what one writes the other and
 *   read(2) see) and MAP_PRIVATE with a page written (the memfd keeps
 *   its bytes);
 * - a forked child holding the shared memfd mapping, blocked in read(2)
 *   on a pipe; after the handover it writes through the mapping and the
 *   parent sees it.
 * After the handover every mapping still holds what it held, the written
 * pages their writes and the others the files' bytes, the library's
 * calls and data go on, and dlopen of libm.so.6 maps a library anew.
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records.
 *
 * Built by user/lx/build.sh with the host's gcc and glibc (GLIBC_TESTS),
 * libmapc.so beside it. It prints only relations, never an address or a
 * size. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "libmapc.h"

#define GALA_REQUEST_HANDOVER 0x7f5a
#define GALA_HANDOVER_PAUSE 0x7f5b
#define PAGE 4096

static const char *yes(int b) { return b ? "yes" : "no"; }

/* Asks gala for a kernel handover and waits until it is done; on Linux
 * (no such call) nothing happens. Nothing is printed either way. */
static void handover(void)
{
	unsigned long long info[2] = { 0, 0 };
	if (syscall(GALA_HANDOVER_PAUSE, info) < 0)
		return;
	unsigned long long generation = info[0];
	if (syscall(GALA_REQUEST_HANDOVER) < 0)
		return;
	for (int i = 0; i < 6000; i++) {
		struct timespec ts = { 0, 10 * 1000 * 1000 };
		nanosleep(&ts, NULL);
		if (syscall(GALA_HANDOVER_PAUSE, info) < 0 || info[0] > generation)
			return;
	}
}

/* Whether `len` bytes at `p` are the file's at `offset`. */
static int same_as_file(int fd, const unsigned char *p, size_t len, off_t offset)
{
	static unsigned char buf[3 * PAGE];
	if (len > sizeof buf || pread(fd, buf, len, offset) != (ssize_t)len)
		return 0;
	return memcmp(buf, p, len) == 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("-- before the handover\n");
	printf("mapc_add = %d\n", mapc_add(2, 3));
	mapc_bump();
	printf("mapc_value = %d\n", mapc_value);

	/* The library's file: every mapping below is of it. */
	int lib = open("libmapc.so", O_RDONLY | O_CLOEXEC);
	printf("open lib = %s\n", yes(lib >= 0));
	struct stat st;
	printf("lib has 3 pages = %s\n", yes(fstat(lib, &st) == 0 && st.st_size >= 3 * PAGE));

	/* Private, read-only, its fd closed after. */
	int fd = open("libmapc.so", O_RDONLY);
	unsigned char *ro = mmap(NULL, 2 * PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
	printf("mmap private ro = %s\n", yes(ro != MAP_FAILED));
	printf("close its fd = %d\n", close(fd));
	printf("private ro is ELF = %s\n", yes(memcmp(ro, "\177ELF", 4) == 0));

	/* Private, writable: page 0 written (a copy), page 1 the file's. */
	unsigned char *rw = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, lib, 0);
	printf("mmap private rw = %s\n", yes(rw != MAP_FAILED));
	memcpy(rw + 100, "private copy", 12);
	printf("written page has the write = %s\n", yes(memcmp(rw + 100, "private copy", 12) == 0));
	printf("written page differs from the file = %s\n", yes(!same_as_file(lib, rw, PAGE, 0)));

	/* Three pages from offset PAGE, the middle one unmapped. */
	unsigned char *cut = mmap(NULL, 3 * PAGE, PROT_READ, MAP_PRIVATE, lib, 0);
	printf("mmap three pages = %s\n", yes(cut != MAP_FAILED));
	printf("munmap the middle = %d\n", munmap(cut + PAGE, PAGE));

	/* Shared, read-only. */
	unsigned char *sro = mmap(NULL, 2 * PAGE, PROT_READ, MAP_SHARED, lib, 0);
	printf("mmap shared ro = %s\n", yes(sro != MAP_FAILED));

	/* A memfd: two shared writable mappings and a private one. */
	int mfd = memfd_create("mapcarry", MFD_CLOEXEC);
	printf("memfd = %s\n", yes(mfd >= 0));
	static unsigned char fill[2 * PAGE];
	for (size_t i = 0; i < sizeof fill; i++)
		fill[i] = (unsigned char)(i * 7);
	printf("write memfd = %zd\n", write(mfd, fill, sizeof fill));
	unsigned char *m1 = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	unsigned char *m2 = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	unsigned char *mp = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, mfd, 0);
	printf("mmap memfd = %s\n", yes(m1 != MAP_FAILED && m2 != MAP_FAILED && mp != MAP_FAILED));
	memcpy(m1 + 10, "shared before", 13);
	printf("other mapping sees it = %s\n", yes(memcmp(m2 + 10, "shared before", 13) == 0));
	memcpy(mp + PAGE + 10, "private", 7);
	printf("memfd has the shared write = %s\n", yes(same_as_file(mfd, m1, 2 * PAGE, 0)));
	printf("memfd without the private one = %s\n", yes(!same_as_file(mfd, mp, 2 * PAGE, 0)));

	/* A child with the shared mapping, blocked in read(2). */
	int p[2];
	printf("pipe = %d\n", pipe(p));
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		char c;
		close(p[1]);
		if (read(p[0], &c, 1) != 1)
			_exit(2);
		memcpy(m1 + PAGE, "from the child", 14);
		_exit(m2[10] == 's' ? 7 : 3);
	}
	printf("fork = %s\n", yes(child > 0));
	close(p[0]);

	handover();

	printf("-- after the handover\n");
	printf("mapc_add = %d\n", mapc_add(20, 22));
	printf("mapc_value = %d\n", mapc_value);
	mapc_bump();
	printf("mapc_value bumped = %d\n", mapc_value);
	printf("mapc_text = %s\n", mapc_text());
	printf("mapc_table = %d %d %d\n", mapc_table[0], mapc_table[2], mapc_table[3 * 4096 - 1]);
	printf("private ro is the file = %s\n", yes(same_as_file(lib, ro, 2 * PAGE, 0)));
	printf("written page has the write = %s\n", yes(memcmp(rw + 100, "private copy", 12) == 0));
	printf("unwritten page is the file = %s\n", yes(same_as_file(lib, rw + PAGE, PAGE, PAGE)));
	memcpy(rw + PAGE + 5, "again", 5);
	printf("second page written now = %s\n", yes(memcmp(rw + PAGE + 5, "again", 5) == 0));
	printf("second page differs from the file = %s\n", yes(!same_as_file(lib, rw + PAGE, PAGE, PAGE)));
	printf("first piece is the file = %s\n", yes(same_as_file(lib, cut, PAGE, 0)));
	printf("last piece is the file = %s\n", yes(same_as_file(lib, cut + 2 * PAGE, PAGE, 2 * PAGE)));
	printf("shared ro is the file = %s\n", yes(same_as_file(lib, sro, 2 * PAGE, 0)));
	printf("memfd mappings agree = %s\n", yes(memcmp(m1, m2, 2 * PAGE) == 0));
	printf("shared write kept = %s\n", yes(memcmp(m2 + 10, "shared before", 13) == 0));
	printf("private write kept = %s\n", yes(memcmp(mp + PAGE + 10, "private", 7) == 0));
	memcpy(m2 + 30, "shared after", 12);
	printf("other mapping sees a new write = %s\n", yes(memcmp(m1 + 30, "shared after", 12) == 0));
	printf("memfd has it = %s\n", yes(same_as_file(mfd, m1, 2 * PAGE, 0)));
	printf("private one's unwritten page sees it = %s\n", yes(memcmp(mp + 30, "shared after", 12) == 0));
	printf("write to the child = %zd\n", write(p[1], "x", 1));
	int status = 0;
	printf("waitpid = %s\n", yes(waitpid(child, &status, 0) == child));
	printf("child exit = %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	printf("child's write seen = %s\n", yes(memcmp(m2 + PAGE, "from the child", 14) == 0));
	printf("memfd has the child's = %s\n", yes(same_as_file(mfd, m1, 2 * PAGE, 0)));
	void *m = dlopen("libm.so.6", RTLD_NOW);
	printf("dlopen libm = %s\n", yes(m != NULL));
	double (*cosine)(double) = m ? (double (*)(double))dlsym(m, "cos") : NULL;
	printf("cos(0) = %d\n", cosine ? (int)cosine(0.0) : -1);
	printf("munmap all = %d\n",
	       munmap(ro, 2 * PAGE) | munmap(rw, 2 * PAGE) | munmap(cut, PAGE) | munmap(cut + 2 * PAGE, PAGE) |
		       munmap(sro, 2 * PAGE) | munmap(m1, 2 * PAGE) | munmap(m2, 2 * PAGE) | munmap(mp, 2 * PAGE));
	printf("mapcarry_test: ok\n");
	return 0;
}
