/* alarm_test: waits of a fraction of a millisecond end when they are due,
 * not at a timer tick: clock_nanosleep (relative and absolute), a futex's
 * timeout, ppoll's, a timerfd's expiry, and two processes that sleep at
 * the same time. For each way, ROUNDS waits: none may end early, and a
 * quarter of them end within HALF_MS of their time. Not all: a busy
 * machine holds wake-ups back after they are due. A kernel that rounds
 * waits up to whole ticks of 1 ms and one more ends hardly any of these
 * within HALF_MS, however idle the machine (gala's did: a quarter took
 * at least 0.9 ms): that is what the test tells apart. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include <poll.h>
#include <time.h>

#define MONOTONIC 1
#define ABSTIME 1
#define ROUNDS 101
#define HALF_MS 500000

static i64 late[ROUNDS];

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

static void way(const char *name, int how, i64 ns, int fd)
{
	int early = 0;
	for (int i = 0; i < ROUNDS; i++) {
		i64 l = one(how, ns, fd);
		early += l < 0;
		int k = i;
		for (; k > 0 && late[k - 1] > l; k--)
			late[k] = late[k - 1];
		late[k] = l;
	}
	say_text(name);
	say("  ended early", early);
	say_bool("  a quarter within half a millisecond", late[ROUNDS / 4] < HALF_MS);
}

int main(void)
{
	lx_init();
	int fd = sys2(SYS_timerfd_create, MONOTONIC, 0);
	way("clock_nanosleep(200 us)", 0, 200000, fd);
	way("clock_nanosleep(ABSTIME, in 300 us)", 1, 300000, fd);
	way("clock_nanosleep(2.3 ms)", 0, 2300000, fd);
	way("futex(WAIT, 250 us)", 2, 250000, fd);
	way("ppoll(no files, 400 us)", 3, 400000, fd);
	way("timerfd read (350 us)", 4, 350000, fd);
	say_text("-- while another process sleeps 170 us at a time");
	i64 child = lx_fork();
	if (child == 0)
		for (;;)
			one(0, 170000, fd);
	way("clock_nanosleep(230 us)", 0, 230000, fd);
	sys2(SYS_kill, child, 9);
	sys4(SYS_wait4, child, 0, 0, 0);
	say_text("alarm_test: ok");
	exit_group(0);
}
