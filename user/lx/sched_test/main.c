/* sched_test: how a program asks for its turns and for its memory to stay,
 * and what an ordinary user (uid not 0) is refused: the policies and their
 * priorities, sched_setscheduler's and sched_setparam's checks, and mlock,
 * munlock, mlockall and munlockall. urgent_test is the privileged half.
 * The calls are made directly: musl's sched_* functions fail without asking
 * the kernel. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"

enum { OTHER = 0, FIFO = 1, RR = 2, BATCH = 3, IDLE = 5, RESET_ON_FORK = 0x40000000 };

static i64 set(i64 pid, int policy, int priority)
{
	return sys3(SYS_sched_setscheduler, pid, policy, &priority);
}

static void limits(const char *name, int policy)
{
	say_text(name);
	say_ret("  min", sys1(SYS_sched_get_priority_min, policy));
	say_ret("  max", sys1(SYS_sched_get_priority_max, policy));
}

int main(void)
{
	static char page[3 * 4096] __attribute__((aligned(4096)));
	int priority = -1;
	lx_init();
	limits("SCHED_OTHER", OTHER);
	limits("SCHED_FIFO", FIFO);
	limits("SCHED_RR", RR);
	limits("SCHED_BATCH", BATCH);
	limits("SCHED_IDLE", IDLE);
	limits("policy 77", 77);
	say_text("-- as it starts");
	say_ret("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	say_ret("getscheduler(own pid)", sys1(SYS_sched_getscheduler, sys0(SYS_getpid)));
	say_ret("getparam(0)", sys2(SYS_sched_getparam, 0, &priority));
	say("  priority", priority);
	say_text("-- refused for what they say");
	say_ret("getscheduler(-1)", sys1(SYS_sched_getscheduler, -1));
	say_ret("getscheduler(no such pid)", sys1(SYS_sched_getscheduler, 0x3ffffff));
	say_ret("getparam(-1)", sys2(SYS_sched_getparam, -1, &priority));
	say_ret("getparam(no such pid)", sys2(SYS_sched_getparam, 0x3ffffff, &priority));
	say_ret("getparam(0, NULL)", sys2(SYS_sched_getparam, 0, 0));
	say_ret("getparam(0, bad pointer)", sys2(SYS_sched_getparam, 0, 8));
	say_ret("setscheduler(0, FIFO, NULL)", sys3(SYS_sched_setscheduler, 0, FIFO, 0));
	say_ret("setscheduler(0, FIFO, bad pointer)", sys3(SYS_sched_setscheduler, 0, FIFO, 8));
	say_ret("setscheduler(-1, FIFO, 1)", set(-1, FIFO, 1));
	say_ret("setscheduler(0, -1, 0)", set(0, -1, 0));
	say_ret("setscheduler(0, 77, 0)", set(0, 77, 0));
	say_ret("setscheduler(0, FIFO, 0)", set(0, FIFO, 0));
	say_ret("setscheduler(0, FIFO, 100)", set(0, FIFO, 100));
	say_ret("setscheduler(0, OTHER, 1)", set(0, OTHER, 1));
	say_ret("setscheduler(no such pid, OTHER, 0)", set(0x3ffffff, OTHER, 0));
	priority = 1;
	say_ret("setparam(0, 1) as OTHER", sys2(SYS_sched_setparam, 0, &priority));
	say_text("-- refused to an ordinary user");
	say_ret("setscheduler(0, FIFO, 1)", set(0, FIFO, 1));
	say_ret("setscheduler(0, RR, 99)", set(0, RR, 99));
	say_ret("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	say_text("-- allowed");
	say_ret("setscheduler(0, OTHER, 0)", set(0, OTHER, 0));
	say_ret("setscheduler(0, OTHER | RESET_ON_FORK, 0)", set(0, OTHER | RESET_ON_FORK, 0));
	say_ret("getscheduler(0) has RESET_ON_FORK", sys1(SYS_sched_getscheduler, 0) == RESET_ON_FORK);
	i64 child = lx_fork();
	if (child == 0)
		exit_group(sys1(SYS_sched_getscheduler, 0) == 0 ? 0 : 1);
	say_status("the child has it no more", wait_for(child, 0));
	say_ret("setscheduler(0, BATCH, 0), without it", set(0, BATCH, 0));
	say_ret("setscheduler(0, BATCH | RESET_ON_FORK, 0)", set(0, BATCH | RESET_ON_FORK, 0));
	say_hex("getscheduler(0)", sys1(SYS_sched_getscheduler, 0));
	say_text("-- memory that stays");
	page[0] = 1;
	say_ret("mlock(one page)", sys2(SYS_mlock, page, 4096));
	say_ret("mlock(part of two pages)", sys2(SYS_mlock, page + 4000, 200));
	say_ret("mlock(nothing)", sys2(SYS_mlock, page, 0));
	say_ret("munlock(one page)", sys2(SYS_munlock, page, 4096));
	say_ret("munlock(never locked)", sys2(SYS_munlock, page + 8192, 4096));
	say_ret("mlock(not mapped)", sys2(SYS_mlock, 0x10000, 4096));
	say_ret("munlock(not mapped)", sys2(SYS_munlock, 0x10000, 4096));
	say_ret("mlock(past the end)", sys2(SYS_mlock, -4096, 8192));
	say_ret("mlockall(0)", sys1(SYS_mlockall, 0));
	say_ret("mlockall(8)", sys1(SYS_mlockall, 8));
	say_ret("mlockall(ONFAULT alone)", sys1(SYS_mlockall, 4));
	say_ret("mlockall(CURRENT)", sys1(SYS_mlockall, 1));
	say_ret("munlockall()", sys0(SYS_munlockall));
	say_text("sched_test: ok");
	exit_group(0);
}
