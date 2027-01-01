/* urgent_test: threads that go before others (SCHED_FIFO, SCHED_RR), which
 * a privileged program may ask for (uid 0; sched_test is the ordinary
 * half). First what the calls answer and what a thread and a child
 * inherit. Then what it is for: with more busy ordinary threads than
 * processors, an urgent one that sleeps 1 ms at a time still gets a
 * processor at once, and the others still get on.
 *
 * Judged so that a slow machine does not spoil it. Of ROUNDS waits, half
 * are over within 3 ms; or, where the machine itself is held up (an
 * emulator on a busy host), the middle one takes at most a third of what
 * the same wait takes without urgency among the same busy threads. A
 * kernel without urgency gives both their turn after the busy ones. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"

enum { OTHER = 0, FIFO = 1, RR = 2, RESET_ON_FORK = 0x40000000 };
#define ROUNDS 200
#define ORDINARY_ROUNDS 31
#define MS 1000000
#define MAX_BUSY 64

static i64 set(i64 pid, int policy, int priority)
{
	return sys3(SYS_sched_setscheduler, pid, policy, &priority);
}

static int priority_of(i64 pid)
{
	int priority = -1;
	sys2(SYS_sched_getparam, pid, &priority);
	return priority;
}

static void child_has(const char *name)
{
	i64 child = lx_fork();
	if (child == 0)
		exit_group(sys1(SYS_sched_getscheduler, 0) * 10 + priority_of(0));
	say_status(name, wait_for(child, 0));
}

static int cpus(void)
{
	u64 mask[16] = { 0 };
	int n = 0;
	sys3(SYS_sched_getaffinity, 0, sizeof mask, mask);
	for (int i = 0; i < 1024; i++)
		n += mask[i / 64] >> (i % 64) & 1;
	return n;
}

/* The middle one of `rounds` waits of 1 ms, in ns. */
static i64 wait_takes(int rounds)
{
	static i64 took[ROUNDS];
	for (int i = 0; i < rounds; i++) {
		struct lx_ts t = { 0, MS };
		i64 start = now_ns(1);
		sys4(SYS_clock_nanosleep, 1, 0, &t, 0);
		i64 ns = now_ns(1) - start;
		int k = i;
		for (; k > 0 && took[k - 1] > ns; k--)
			took[k] = took[k - 1];
		took[k] = ns;
	}
	return took[rounds / 2];
}

int main(void)
{
	lx_init();
	say("uid", sys0(SYS_getuid));
	say_text("-- asking");
	say_ret("setscheduler(0, FIFO, 2)", set(0, FIFO, 2));
	say_ret("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	say("priority", priority_of(0));
	int priority = 3;
	say_ret("setparam(0, 3)", sys2(SYS_sched_setparam, 0, &priority));
	say("priority", priority_of(0));
	priority = 0;
	say_ret("setparam(0, 0)", sys2(SYS_sched_setparam, 0, &priority));
	child_has("a child's policy and priority");
	say_ret("setscheduler(0, RR | RESET_ON_FORK, 1)", set(0, RR | RESET_ON_FORK, 1));
	say_hex("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	say("priority", priority_of(0));
	child_has("a child of it");
	say_ret("setscheduler(0, OTHER, 0)", set(0, OTHER, 0));
	say_text("-- another process");
	i64 child = lx_fork();
	if (child == 0) {
		for (;;)
			sleep_ms(100);
	}
	say_ret("setscheduler(child, FIFO, 5)", set(child, FIFO, 5));
	say_ret("getscheduler(child)", sys1(SYS_sched_getscheduler, child));
	say("its priority", priority_of(child));
	say_ret("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	sys2(SYS_kill, child, 9);
	sys4(SYS_wait4, child, 0, 0, 0);
	say_text("-- among busy ones");
	int busy = 3 * cpus();
	if (busy > MAX_BUSY)
		busy = MAX_BUSY;
	/* Each counts its rounds in memory all of them share. */
	volatile u64 *count = (void *)sys6(SYS_mmap, 0, 4096, 3, 0x21, -1, 0);
	static i64 pids[MAX_BUSY];
	for (int i = 0; i < busy; i++) {
		pids[i] = lx_fork();
		if (pids[i] == 0)
			for (;;)
				count[i]++;
	}
	i64 ordinary = wait_takes(ORDINARY_ROUNDS);
	say_ret("setscheduler(0, FIFO, 10)", set(0, FIFO, 10));
	i64 urgent = wait_takes(ROUNDS);
	say_bool("the urgent one got its turn at once", urgent < 3 * MS || urgent * 3 <= ordinary);
	int alive = 0;
	for (int i = 0; i < busy; i++)
		alive += count[i] > 0;
	say_bool("most busy ones got on", alive * 2 >= busy);
	for (int i = 0; i < busy; i++) {
		sys2(SYS_kill, pids[i], 9);
		sys4(SYS_wait4, pids[i], 0, 0, 0);
	}
	say_text("urgent_test: ok");
	exit_group(0);
}
