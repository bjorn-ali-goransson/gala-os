/* alarm_test: waits of a fraction of a millisecond end when they are due,
 * not at a timer tick: clock_nanosleep (relative and absolute), a futex's
 * timeout, ppoll's, a timerfd's expiry, and two processes that sleep at
 * the same time. For each way, ROUNDS waits, and none may end early.
 *
 * How soon they end is judged over the four ways marked TELLS together: of
 * all their waits at least one in thirty ends before the next whole
 * millisecond, counted from its start. Only so few: a slow or busy machine
 * makes waits longer. A kernel that rounds waits up to whole ticks of 1 ms
 * and one more ends almost none that soon: under an emulator on a slow
 * host 1 or 2 of 404, and this one at least 68. The other three ways do not
 * tell the two apart there: they set their time before the kernel sees the
 * wait, or got up to 33 of 101 right with ticks as well. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include <poll.h>
#include <time.h>

#define MONOTONIC 1
#define ABSTIME 1
#define ROUNDS 101
#define TELLS 1
#define MS 1000000

static int told, soon;

static struct lx_ts ts(i64 ns)
{
	struct lx_ts t = { ns / 1000000000, ns % 1000000000 };
	return t;
}

/* Waits `ns` in way `how`; returns how late it ended (negative: early). */
static i64 one(int how, i64 ns, int fd)
{
	static int word;
	i64 start = now_ns(MONOTONIC);
	struct lx_ts t = ts(how == 1 ? start + ns : ns);
	struct { struct lx_ts interval, value; } set = { { 0, 0 }, t };
	u64 count;
	switch (how) {
	case 0: sys4(SYS_clock_nanosleep, MONOTONIC, 0, &t, 0); break;
	case 1: sys4(SYS_clock_nanosleep, MONOTONIC, ABSTIME, &t, 0); break;
	case 2: sys4(SYS_futex, &word, 128 /* WAIT | PRIVATE */, 0, &t); break;
	case 3: sys5(SYS_ppoll, 0, 0, &t, 0, 8); break;
	default:
		sys4(SYS_timerfd_settime, fd, 0, &set, 0);
		sys3(SYS_read, fd, &count, 8);
	}
	return now_ns(MONOTONIC) - start - ns;
}

static void way(const char *name, int how, i64 ns, int fd, int tells)
{
	int early = 0;
	for (int i = 0; i < ROUNDS; i++) {
		i64 late = one(how, ns, fd);
		early += late < 0;
		told += tells;
		soon += tells && late < MS - ns % MS;
	}
	say_text(name);
	say("  ended early", early);
}

int main(void)
{
	lx_init();
	int fd = sys2(SYS_timerfd_create, MONOTONIC, 0);
	way("clock_nanosleep(100 us)", 0, 100000, fd, TELLS);
	way("clock_nanosleep(ABSTIME, in 400 us)", 1, 400000, fd, 0);
	way("clock_nanosleep(2.1 ms)", 0, 2100000, fd, TELLS);
	way("futex(WAIT, 120 us)", 2, 120000, fd, 0);
	way("ppoll(no files, 150 us)", 3, 150000, fd, TELLS);
	way("timerfd read (400 us)", 4, 400000, fd, 0);
	say_text("-- while another process sleeps 170 us at a time");
	i64 child = lx_fork();
	if (child == 0)
		for (;;)
			one(0, 170000, fd);
	way("clock_nanosleep(140 us)", 0, 140000, fd, TELLS);
	sys2(SYS_kill, child, 9);
	sys4(SYS_wait4, child, 0, 0, 0);
	say_bool("enough ended before the next whole millisecond", soon * 30 >= told);
	say_text("alarm_test: ok");
	exit_group(0);
}
