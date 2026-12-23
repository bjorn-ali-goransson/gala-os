/* badhandler_test: a signal handler at an address no user code can run
 * at (rt_sigaction(2) takes any value). Linux delivers the signal, the
 * return to the handler faults, and the program dies of SIGSEGV
 * (signal(7): its default action); the kernel goes on.
 *
 * Each case is a forked child, so the parent prints how it ended: a
 * handler in the kernel's half, one above the 47-bit user space (not
 * canonical on a 4-level machine; above any mapping on a 5-level one),
 * and an unmapped page in the low half for comparison. */
#include "../common/lx.h"
#include "../common/more.h"

#define SIGUSR1 10

static void case_at(const char *name, u64 handler)
{
	i64 child = lx_fork();
	if (child == 0) {
		set_action(SIGUSR1, (void *)handler, 0, 0);
		sys2(SYS_kill, sys0(SYS_getpid), SIGUSR1);
		/* Not reached: the handler is entered on the way back. */
		lx_exit(1);
	}
	say_status(name, wait_for(child, 0));
}

int main(void)
{
	lx_init();
	case_at("a handler in the kernel's half", 0xffff800000000000ull);
	case_at("a handler above user space", 0x0000800000000000ull);
	case_at("a handler on an unmapped page", 0x1000ull);
	say_text("badhandler_test: ok");
	return 0;
}
