/* flock_test: flock(2)'s locks belong to an open file description, not to
 * a process or a file descriptor: dup and fork share one, two opens of the
 * same file do not. Shared and exclusive, converting one, waiting for one,
 * and what frees it: LOCK_UN and the description's last close, also by its
 * holder's end. On a file, and on a pseudo-terminal as programs lock a
 * serial line. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"

enum { SH = 1, EX = 2, NB = 4, UN = 8 };
#define AT_FDCWD (-100)
#define RDWR_CREAT (2 | 0100)
#define NAME "/tmp/flock_test.lock"

static i64 flock_(i64 fd, int how) { return sys2(SYS_flock, fd, how); }
static i64 open_(const char *path, int flags) { return sys4(SYS_openat, AT_FDCWD, path, flags, 0600); }

static int got;
static void on_alarm(int sig) { got = sig; }

int main(void)
{
	int ends[2];
	char c = 'x';
	lx_init();
	i64 a = open_(NAME, RDWR_CREAT), b = open_(NAME, RDWR_CREAT);
	say_text("-- two opens of a file");
	say_ret("a: EX", flock_(a, EX));
	say_ret("a: EX again", flock_(a, EX));
	say_ret("b: EX|NB", flock_(b, EX | NB));
	say_ret("b: SH|NB", flock_(b, SH | NB));
	say_ret("a: to SH", flock_(a, SH));
	say_ret("b: SH|NB", flock_(b, SH | NB));
	say_ret("a: back to EX|NB", flock_(a, EX | NB));
	say_ret("b: UN", flock_(b, UN));
	say_ret("b: UN without a lock", flock_(b, UN));
	say_ret("a: EX|NB", flock_(a, EX | NB));
	say_text("-- a dup shares it");
	i64 d = sys1(SYS_dup, a);
	say_ret("dup: EX|NB", flock_(d, EX | NB));
	say_ret("close a", sys1(SYS_close, a));
	say_ret("b: EX|NB, while the dup is open", flock_(b, EX | NB));
	say_ret("dup: UN", flock_(d, UN));
	say_ret("b: EX|NB", flock_(b, EX | NB));
	say_ret("dup: SH|NB", flock_(d, SH | NB));
	say_ret("close b, and with it its lock", sys1(SYS_close, b));
	say_ret("dup: SH|NB", flock_(d, SH | NB));
	say_ret("dup: UN", flock_(d, UN));
	say_text("-- a child shares it, and waiting for one");
	say_ret("dup: EX", flock_(d, EX));
	sys2(SYS_pipe2, ends, 0);
	i64 child = lx_fork();
	if (child == 0) {
		i64 own = open_(NAME, 2);
		i64 r = flock_(d, EX | NB);			/* the parent's: it has it too */
		i64 no = flock_(own, EX | NB);
		sys3(SYS_write, ends[1], &c, 1);
		i64 waited = flock_(own, EX);
		exit_group(r == 0 && no == -11 && waited == 0 ? 7 : 1);
	}
	sys3(SYS_read, ends[0], &c, 1);
	sleep_ms(50);
	say_ret("the child still waits", sys4(SYS_wait4, child, 0, 1, 0));
	say_ret("UN", flock_(d, UN));
	say_status("the child got it", wait_for(child, 0));
	say_ret("its end freed it: EX|NB", flock_(d, EX | NB));
	say_text("-- a signal ends the wait");
	i64 e = open_(NAME, 2);
	set_action(14, (void *)on_alarm, 0, 0);
	struct { i64 is, ius, s, us; } in = { 0, 0, 0, 30000 };
	sys3(SYS_setitimer, 0, &in, 0);
	say_ret("EX", flock_(e, EX));
	say("signal", got);
	say_text("-- refused for what they say");
	say_ret("no kind", flock_(e, 0));
	say_ret("NB alone", flock_(e, NB));
	say_ret("SH|EX", flock_(e, SH | EX));
	say_ret("closed fd", flock_(99, EX));
	say_ret("a pipe", flock_(ends[0], EX | NB));
	say_ret("another end of it", flock_(ends[1], EX | NB));
	say_text("-- a pseudo-terminal");
	int unlocked = 0, number = -1;
	i64 m = open_("/dev/ptmx", 2 | 0400);
	sys3(SYS_ioctl, m, 0x40045431, &unlocked);
	sys3(SYS_ioctl, m, 0x80045430, &number);
	char path[32] = "/dev/pts/";
	int n = 9;
	if (number >= 100) path[n++] = '0' + number / 100;
	if (number >= 10) path[n++] = '0' + number / 10 % 10;
	path[n++] = '0' + number % 10;
	i64 s = open_(path, 2 | 0400), t = open_(path, 2 | 0400);
	say_ret("first: EX|NB", flock_(s, EX | NB));
	say_ret("second: EX|NB", flock_(t, EX | NB));
	sys1(SYS_close, s);
	say_ret("second, once the first is closed", flock_(t, EX | NB));
	sys3(SYS_unlinkat, AT_FDCWD, NAME, 0);
	say_text("flock_test: ok");
	exit_group(0);
}
