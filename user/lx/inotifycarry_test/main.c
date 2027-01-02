/* inotifycarry_test: a Linux program's inotify instance across a kernel
 * handover (ROADMAP LX "Next" 8, R9), linked against glibc.
 *
 * It watches its working directory (a directory the next kernel finds)
 * for entries made, written and removed, and the root directory for
 * entries made; it makes, writes and removes a file before the handover
 * and reads nothing. After it the events queued before are read in
 * order, a watch asked for again keeps its number and a new one gets the
 * next, and a file made, written and removed after it is reported too.
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define GALA_REQUEST_HANDOVER 0x7f5a
#define GALA_HANDOVER_PAUSE 0x7f5b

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

static const char *what(unsigned mask)
{
	if (mask & IN_CREATE)
		return "IN_CREATE";
	if (mask & IN_MODIFY)
		return "IN_MODIFY";
	if (mask & IN_DELETE)
		return "IN_DELETE";
	return "other";
}

/* Reads what is queued and prints each event (the wd as which watch). */
static void drain(int in, int cwd_wd)
{
	char buf[4096] __attribute__((aligned(8)));
	struct pollfd p = { in, POLLIN, 0 };
	if (poll(&p, 1, 0) != 1) {
		printf("  (nothing queued)\n");
		return;
	}
	ssize_t n = read(in, buf, sizeof buf);
	for (char *at = buf; at < buf + n;) {
		struct inotify_event *e = (struct inotify_event *)at;
		printf("  %s %s %s\n", e->wd == cwd_wd ? "cwd" : "other", what(e->mask),
		       e->len ? e->name : "(no name)");
		at += sizeof *e + e->len;
	}
}

static void touch(const char *name, const char *data)
{
	int f = open(name, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (f >= 0) {
		if (write(f, data, strlen(data)) < 0)
			printf("write failed\n");
		close(f);
	}
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	unlink("before.txt");
	unlink("after.txt");
	printf("-- before the handover\n");
	int in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
	printf("inotify = %s\n", yes(in >= 0));
	int cwd = inotify_add_watch(in, ".", IN_CREATE | IN_MODIFY | IN_DELETE);
	int root = inotify_add_watch(in, "/", IN_CREATE);
	printf("watches = %s, numbered 1 and 2 = %s\n", yes(cwd > 0 && root > 0), yes(cwd == 1 && root == 2));
	touch("before.txt", "before");
	printf("unlink = %d\n", unlink("before.txt"));
	int queued = -1;
	ioctl(in, FIONREAD, &queued);
	printf("queued before = %s\n", yes(queued > 0));

	handover();

	printf("-- after the handover\n");
	int again = -1;
	ioctl(in, FIONREAD, &again);
	printf("queued the same = %s\n", yes(again == queued));
	printf("events from before:\n");
	drain(in, cwd);
	printf("watch again = %s\n", yes(inotify_add_watch(in, ".", IN_CREATE | IN_MODIFY | IN_DELETE) == cwd));
	int tmp = inotify_add_watch(in, "/", IN_CREATE | IN_DELETE);
	printf("root's again = %s\n", yes(tmp == root));
	touch("after.txt", "after");
	printf("unlink = %d\n", unlink("after.txt"));
	printf("events from after:\n");
	drain(in, cwd);
	printf("rm_watch root = %d\n", inotify_rm_watch(in, root));
	printf("rm_watch root again = %s\n", inotify_rm_watch(in, root) < 0 && errno == EINVAL ? "EINVAL" : "other");
	close(in);
	printf("inotifycarry_test: ok\n");
	return 0;
}
