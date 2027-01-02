/* pidcarry_test: a Linux program's pidfds across a kernel handover
 * (ROADMAP LX "Next" 8, R9), linked against glibc.
 *
 * Before the handover it holds a pidfd of a child that is running
 * (blocked in read(2) on a pipe), of one that ended and is a zombie not
 * waited for, and of one already reaped. After it the running child's is
 * not readable and takes a signal 0, the ended ones are readable, the
 * reaped one's signal is ESRCH; then the running child is told to end,
 * poll(2) on its pidfd waits for it, and waitid(P_PIDFD) reaps both
 * children with their statuses (the reaped one's ECHILD).
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records. It
 * prints relations, never a pid. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

static int pidfd_open_(pid_t pid)
{
	return (int)syscall(SYS_pidfd_open, pid, 0);
}

static int send0(int fd)
{
	if (syscall(SYS_pidfd_send_signal, fd, 0, NULL, 0) == 0)
		return 0;
	return -errno;
}

static int readable(int fd, int ms)
{
	struct pollfd p = { fd, POLLIN, 0 };
	return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

static const char *err(int e)
{
	return e == 0 ? "0" : e == -ESRCH ? "ESRCH" : e == -ECHILD ? "ECHILD" : "other";
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("-- before the handover\n");
	int tell[2];
	if (pipe(tell) != 0)
		return 1;
	fflush(stdout);
	pid_t running = fork();
	if (running == 0) {
		char c = 0;
		close(tell[1]);
		if (read(tell[0], &c, 1) != 1)
			_exit(1);
		_exit(c - '0');
	}
	close(tell[0]);
	int a = pidfd_open_(running);
	printf("running's pidfd = %s\n", yes(a >= 0));

	pid_t zombie = fork();
	if (zombie == 0)
		_exit(3);
	int b = pidfd_open_(zombie);
	printf("zombie's pidfd = %s\n", yes(b >= 0));
	/* Ended once its pidfd is readable; not waited for. */
	printf("zombie ended = %s\n", yes(readable(b, 5000)));

	pid_t reaped = fork();
	if (reaped == 0)
		_exit(4);
	int c = pidfd_open_(reaped);
	int status = 0;
	printf("reaped = %s\n", yes(c >= 0 && waitpid(reaped, &status, 0) == reaped));

	handover();

	printf("-- after the handover\n");
	printf("running's readable = %s\n", yes(readable(a, 0)));
	printf("running's signal 0 = %s\n", err(send0(a)));
	printf("zombie's readable = %s\n", yes(readable(b, 0)));
	printf("zombie's signal 0 = %s\n", err(send0(b)));
	printf("reaped's readable = %s\n", yes(readable(c, 0)));
	printf("reaped's signal 0 = %s\n", err(send0(c)));
	printf("tell it to end = %zd\n", write(tell[1], "5", 1));
	printf("running's readable once it ends = %s\n", yes(readable(a, -1)));
	siginfo_t in;
	memset(&in, 0, sizeof in);
	int r = waitid(P_PIDFD, (id_t)a, &in, WEXITED);
	printf("waitid running = %d, pid %s, code %s, status %d\n", r, yes(in.si_pid == running),
	       in.si_code == CLD_EXITED ? "CLD_EXITED" : "other", in.si_status);
	memset(&in, 0, sizeof in);
	r = waitid(P_PIDFD, (id_t)b, &in, WEXITED);
	printf("waitid zombie = %d, pid %s, code %s, status %d\n", r, yes(in.si_pid == zombie),
	       in.si_code == CLD_EXITED ? "CLD_EXITED" : "other", in.si_status);
	r = waitid(P_PIDFD, (id_t)c, &in, WEXITED | WNOHANG);
	printf("waitid reaped = %s\n", r == 0 ? "0" : err(-errno));
	close(a);
	close(b);
	close(c);
	close(tell[1]);
	printf("pidcarry_test: ok\n");
	return 0;
}
