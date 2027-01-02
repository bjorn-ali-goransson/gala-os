/* ptycarry_test: a Linux program's pseudo-terminals across a kernel
 * handover (ROADMAP LX "Next" 8, R9), linked against glibc.
 *
 * It holds what a terminal emulator and the shell on it hold:
 * - a pty whose slave is a child's controlling terminal (the child
 *   leads its own session, its group in the foreground), with the
 *   terminal's size set, echo off, a line typed but not ended in the
 *   line discipline, and output the child wrote that the master has not
 *   read; the child is blocked in read(2) on the slave, and has
 *   /dev/tty open;
 * - a second pty in raw mode (cfmakeraw) with bytes typed, not read;
 * - a third pty still locked.
 * After the handover the master reads what was queued, the line is
 * ended and the child reads it whole, the child finds its terminal as it
 * was (termios, size, foreground group, session, /dev/tty), a change of
 * size raises SIGWINCH in the child's group, the raw bytes are read, the
 * locked pty is still locked and the names are the same. When the child
 * ends, the master reads the hang-up (EIO).
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records. It
 * prints relations, never a pty's number. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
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

/* Prints `what`, then the bytes with \r and \n spelled out. */
static void show(const char *what, const char *buf, ssize_t n)
{
	printf("%s = %zd \"", what, n);
	for (ssize_t i = 0; i < n; i++) {
		if (buf[i] == '\r')
			printf("\\r");
		else if (buf[i] == '\n')
			printf("\\n");
		else
			putchar(buf[i]);
	}
	printf("\"\n");
}

/* Reads from the master until `want` bytes, or the end. */
static ssize_t read_master(int m, char *buf, size_t want)
{
	size_t done = 0;
	while (done < want) {
		ssize_t k = read(m, buf + done, want - done);
		if (k <= 0)
			break;
		done += (size_t)k;
	}
	return (ssize_t)done;
}

static int open_pty(char *name, size_t len, int unlock)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	if (m < 0)
		return -1;
	if (unlock && (grantpt(m) != 0 || unlockpt(m) != 0))
		return -1;
	int n = -1;
	if (ioctl(m, TIOCGPTN, &n) != 0)
		return -1;
	snprintf(name, len, "/dev/pts/%d", n);
	return m;
}

/* A write whose result the child has no one to report to. */
static void put(int fd, const void *buf, size_t n)
{
	if (write(fd, buf, n) != (ssize_t)n)
		_exit(5);
}

static volatile sig_atomic_t winched;

static void on_winch(int sig)
{
	(void)sig;
	winched = 1;
}

/* The child: a shell's place. It leads a session whose controlling
 * terminal is the slave, and reports on the slave. */
static void child(const char *name, int ready)
{
	sigset_t block;
	sigemptyset(&block);
	sigaddset(&block, SIGWINCH);
	sigprocmask(SIG_BLOCK, &block, NULL);
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_winch;
	sigaction(SIGWINCH, &sa, NULL);
	if (setsid() < 0)
		_exit(2);
	int s = open(name, O_RDWR);
	if (s < 0)
		_exit(3);
	struct termios t;
	tcgetattr(s, &t);
	t.c_lflag &= ~(tcflag_t)ECHO;
	t.c_cc[VERASE] = '#';
	tcsetattr(s, TCSANOW, &t);
	int tty = open("/dev/tty", O_RDWR);
	if (tty < 0)
		_exit(4);
	put(s, "ready\n", 6);
	put(ready, "1", 1);
	close(ready);

	/* Blocked here across the handover. */
	char line[64];
	memset(line, 0, sizeof line);
	ssize_t n = read(s, line, sizeof line - 1);
	if (n > 0 && line[n - 1] == '\n')
		line[--n] = 0;
	struct termios now;
	tcgetattr(tty, &now);
	struct winsize ws;
	ioctl(tty, TIOCGWINSZ, &ws);
	pid_t sid = -1;
	ioctl(tty, TIOCGSID, &sid);
	char report[256];
	int len = snprintf(report, sizeof report,
			   "line \"%s\" echo %s erase %c size %dx%d foreground %s session %s\n", line,
			   (now.c_lflag & ECHO) ? "on" : "off", now.c_cc[VERASE], ws.ws_row, ws.ws_col,
			   yes(tcgetpgrp(tty) == getpgrp()), yes(sid == getsid(0)));
	put(s, report, (size_t)len);

	/* The master changes the size: SIGWINCH for the foreground group. */
	sigset_t none;
	sigemptyset(&none);
	while (!winched)
		sigsuspend(&none);
	ioctl(s, TIOCGWINSZ, &ws);
	len = snprintf(report, sizeof report, "winch %dx%d\n", ws.ws_row, ws.ws_col);
	put(s, report, (size_t)len);
	_exit(7);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("-- before the handover\n");
	char name[32], name2[32], name3[32];
	int m = open_pty(name, sizeof name, 1);
	printf("pty = %s\n", yes(m >= 0));
	struct winsize ws = { .ws_row = 40, .ws_col = 100 };
	printf("set size = %d\n", ioctl(m, TIOCSWINSZ, &ws));

	int sync[2];
	if (pipe(sync) != 0)
		return 1;
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		close(sync[0]);
		close(m);
		child(name, sync[1]);
	}
	close(sync[1]);
	char c;
	printf("child ready = %s\n", yes(read(sync[0], &c, 1) == 1));
	close(sync[0]);
	/* A line typed, not ended (the child reads lines: canonical). */
	printf("type = %zd\n", write(m, "partial lx#i", 12));
	int pgrp = -1;
	printf("foreground is the child's = %s\n",
	       yes(ioctl(m, TIOCGPGRP, &pgrp) == 0 && pgrp == pid));

	int m2 = open_pty(name2, sizeof name2, 1);
	int s2 = open(name2, O_RDWR | O_NOCTTY);
	struct termios raw;
	tcgetattr(s2, &raw);
	cfmakeraw(&raw);
	printf("raw = %d\n", tcsetattr(s2, TCSANOW, &raw));
	printf("type raw = %zd\n", write(m2, "raw\r bytes", 10));

	int m3 = open_pty(name3, sizeof name3, 0);
	printf("locked one = %s\n", yes(m3 >= 0));

	handover();

	printf("-- after the handover\n");
	char buf[256];
	memset(buf, 0, sizeof buf);
	show("master reads", buf, read_master(m, buf, 7));
	printf("end the line = %zd\n", write(m, "ne\n", 3));
	memset(buf, 0, sizeof buf);
	ssize_t n = 0;
	while (n == 0 || buf[n - 1] != '\n') {
		ssize_t k = read(m, buf + n, sizeof buf - 1 - (size_t)n);
		if (k <= 0)
			break;
		n += k;
	}
	show("child reports", buf, n);
	ws.ws_row = 50;
	ws.ws_col = 120;
	printf("resize = %d\n", ioctl(m, TIOCSWINSZ, &ws));
	memset(buf, 0, sizeof buf);
	n = 0;
	while (n == 0 || buf[n - 1] != '\n') {
		ssize_t k = read(m, buf + n, sizeof buf - 1 - (size_t)n);
		if (k <= 0)
			break;
		n += k;
	}
	show("child after the resize", buf, n);
	int status = 0;
	printf("waitpid = %s\n", yes(waitpid(pid, &status, 0) == pid));
	printf("child exit = %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	errno = 0;
	n = read(m, buf, sizeof buf);
	printf("master after the child = %zd %s\n", n, n < 0 && errno == EIO ? "EIO" : "other");

	memset(buf, 0, sizeof buf);
	n = read(s2, buf, sizeof buf);
	show("raw reads", buf, n);
	char again[32];
	int k = -1;
	ioctl(m2, TIOCGPTN, &k);
	snprintf(again, sizeof again, "/dev/pts/%d", k);
	printf("raw name kept = %s\n", yes(strcmp(again, name2) == 0));
	struct termios r2;
	tcgetattr(s2, &r2);
	printf("raw kept = %s\n", yes(!(r2.c_lflag & ICANON) && !(r2.c_lflag & ECHO) && !(r2.c_iflag & ICRNL)));
	errno = 0;
	int s3 = open(name3, O_RDWR | O_NOCTTY);
	printf("locked still = %s\n", yes(s3 < 0 && errno == EIO));
	printf("unlock = %d\n", unlockpt(m3));
	s3 = open(name3, O_RDWR | O_NOCTTY);
	printf("opens now = %s\n", yes(s3 >= 0));
	printf("type on it = %zd\n", write(m3, "x\n", 2));
	memset(buf, 0, sizeof buf);
	show("reads on it", buf, read(s3, buf, sizeof buf));
	close(s3);
	close(m3);
	close(s2);
	close(m2);
	close(m);
	printf("ptycarry_test: ok\n");
	return 0;
}
