/* carry_test: a Linux program across a kernel handover (ROADMAP LX
 * "Next" 8, layer 1; R9). It sets up each kind of Linux state gala
 * carries, asks for a handover, and after it checks that everything is
 * as it was and goes on working:
 * - a pipe with bytes in it, its write end non-blocking;
 * - a memfd with contents, read at an offset a dup shares, close-on-exec
 *   on the dup;
 * - a unix stream socketpair with bytes queued and a descriptor in flight
 *   (SCM_RIGHTS, the pipe it names has bytes of its own), a datagram pair
 *   with two messages queued (their boundaries), a listener on an
 *   abstract name with a connection waiting to be accepted and its bytes;
 * - an epoll set that reports the pipe and an eventfd, and a thread
 *   blocked in epoll_wait that wakes on the eventfd written after;
 * - a thread blocked in read(2) on an empty pipe, which completes with
 *   the byte written after (its tid the same), and one blocked in
 *   FUTEX_WAIT, woken after;
 * - a handler for SIGUSR1, which is blocked and pending: after the
 *   handover it is still pending, and unblocked its handler runs; a
 *   sigaltstack;
 * - a forked child blocked in read(2) on a pipe it shares with its
 *   parent, which exits with the status the parent writes after, still
 *   its parent's child for waitpid; a second child that ended before the
 *   handover, a zombie reaped after it;
 * - an ITIMER_REAL and a timerfd armed for an hour (still armed), the
 *   cwd, the umask, RLIMIT_NOFILE, the session and process group, a
 *   child's own group, the pid.
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"

#define GALA_REQUEST_HANDOVER 0x7f5a
#define GALA_HANDOVER_PAUSE 0x7f5b

#define AF_UNIX_ 1
#define SOCK_STREAM_ 1
#define SOCK_DGRAM_ 2
#define SOL_SOCKET_ 1
#define SCM_RIGHTS_ 1
#define MSG_DONTWAIT_ 0x40
#define O_NONBLOCK_ 04000
#define F_GETFD_ 1
#define F_SETFD_ 2
#define F_GETFL_ 3
#define F_SETFL_ 4
#define EPOLLIN_ 1
#define EPOLL_CTL_ADD_ 1
#define FUTEX_WAIT_ 0
#define FUTEX_WAKE_ 1
#define LX_SIGUSR1 10
#define ITIMER_REAL_ 0
#define CLOCK_MONOTONIC_ 1
#define RLIMIT_NOFILE_ 7
#define SS_ONSTACK_ 1
#define SS_DISABLE_ 2

#define CLONE_VM 0x100
#define CLONE_FS 0x200
#define CLONE_FILES 0x400
#define CLONE_SIGHAND 0x800
#define CLONE_THREAD 0x10000
#define CLONE_SYSVSEM 0x40000
#define CLONE_SETTLS 0x80000
#define CLONE_PARENT_SETTID 0x100000
#define CLONE_CHILD_CLEARTID 0x200000
#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | \
		      CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

struct lx_sockaddr_un {
	unsigned short family;
	char path[108];
};

struct lx_iovec {
	void *base;
	u64 len;
};

struct lx_msghdr {
	void *name;
	unsigned namelen;
	struct lx_iovec *iov;
	u64 iovlen;
	void *control;
	u64 controllen;
	int flags;
};

struct lx_cmsghdr {
	u64 len;
	int level, type;
};

struct epoll_event {
	unsigned events;
	u64 data;
} LX_EPOLL_PACKED;

struct lx_itimerval {
	i64 isec, iusec, sec, usec;
};

struct lx_itimerspec {
	i64 isec, insec, sec, nsec;
};

struct lx_rlimit {
	u64 cur, max;
};

struct lx_stack {
	void *sp;
	int flags;
	u64 size;
};

/* A thread by clone(2) with its own stack and TLS, running fn(arg) with
 * raw system calls only (epoll_test's and thread_test's). */
i64 clone_thread(u64 flags, void *stack, int *ptid, int *ctid, void *tls, int (*fn)(void *), void *arg);
#if defined(__x86_64__)
__asm__(".text\n"
	".globl clone_thread\n"
	"clone_thread:\n"
	"	mov 8(%rsp), %rax\n"
	"	sub $16, %rsi\n"
	"	mov %r9, (%rsi)\n"
	"	mov %rax, 8(%rsi)\n"
	"	mov %rcx, %r10\n"
	"	mov $56, %eax\n"
	"	syscall\n"
	"	test %rax, %rax\n"
	"	jnz 1f\n"
	"	xor %ebp, %ebp\n"
	"	pop %rax\n"
	"	pop %rdi\n"
	"	call *%rax\n"
	"	mov %eax, %edi\n"
	"	mov $60, %eax\n"
	"	syscall\n"
	"	hlt\n"
	"1:	ret\n");
#else
__asm__(".text\n"
	".globl clone_thread\n"
	"clone_thread:\n"
	"	and x1, x1, #-16\n"
	"	stp x5, x6, [x1, #-16]!\n"
	"	mov x7, x3\n"
	"	mov x3, x4\n"
	"	mov x4, x7\n"
	"	mov x8, #220\n"
	"	svc #0\n"
	"	cbnz x0, 1f\n"
	"	ldp x1, x0, [sp], #16\n"
	"	mov x29, #0\n"
	"	blr x1\n"
	"	mov x8, #93\n"
	"	svc #0\n"
	"	brk #0\n"
	"1:	ret\n");
#endif

static char stacks[3][65536] __attribute__((aligned(16)));
static u64 tls_blocks[3][64] __attribute__((aligned(64)));
static volatile int ctids[3];
static int ptids[3];

static void join(volatile int *ctid)
{
	for (int v; (v = *ctid) != 0;)
		sys6(SYS_futex, (i64)ctid, FUTEX_WAIT_, v, 0, 0, 0);
}

/* The reader: blocked in read(2) until the main thread writes, after
 * the handover. */
static volatile int reader_fd;
static volatile i64 reader_got, reader_tid_before, reader_tid_after;
static char reader_buf[16];

static int reader(void *arg)
{
	(void)arg;
	reader_tid_before = sys0(SYS_gettid);
	reader_got = sys3(SYS_read, reader_fd, reader_buf, sizeof reader_buf);
	reader_tid_after = sys0(SYS_gettid);
	return 0;
}

/* The futex waiter: waits while the word is 0 (woken after the
 * handover). */
static volatile int futex_word;
static volatile i64 waiter_woken;

static int waiter(void *arg)
{
	(void)arg;
	while (futex_word == 0)
		sys6(SYS_futex, (i64)&futex_word, FUTEX_WAIT_, 0, 0, 0, 0);
	waiter_woken = 1;
	return 0;
}

/* The epoll waiter: blocked in epoll_wait on a set with an eventfd. */
static volatile int poller_ep;
static volatile i64 poller_n;
static volatile u64 poller_data;

static int poller(void *arg)
{
	(void)arg;
	struct epoll_event ev[2];
	poller_n = sys4(SYS_epoll_wait, poller_ep, ev, 2, -1);
	if (poller_n > 0)
		poller_data = ev[0].data;
	return 0;
}

static volatile int usr1_handled;
static void on_usr1(int sig)
{
	(void)sig;
	usr1_handled++;
}

/* Asks gala for a kernel handover and waits until it is done; on Linux
 * (no such call) nothing happens. Nothing is printed either way. */
static void handover(void)
{
	u64 info[2] = { 0, 0 };
	if (sys1(GALA_HANDOVER_PAUSE, info) < 0)
		return;
	u64 generation = info[0];
	if (sys0(GALA_REQUEST_HANDOVER) < 0)
		return;
	for (int i = 0; i < 6000; i++) {
		sleep_ms(10);
		if (sys1(GALA_HANDOVER_PAUSE, info) < 0 || info[0] > generation)
			return;
	}
}

static unsigned abstract_addr(struct lx_sockaddr_un *a, const char *name)
{
	lx_memset(a, 0, sizeof *a);
	a->family = AF_UNIX_;
	u64 n = lx_strlen(name);
	lx_memcpy(a->path + 1, name, n);
	return 2 + 1 + n;
}

/* sendmsg of `text` with `fd` passed along (SCM_RIGHTS). */
static i64 send_fd(int sock, const char *text, int fd)
{
	union {
		char buf[24];
		u64 align;
	} c;
	lx_memset(&c, 0, sizeof c);
	struct lx_cmsghdr *h = (struct lx_cmsghdr *)c.buf;
	h->len = sizeof *h + sizeof(int);
	h->level = SOL_SOCKET_;
	h->type = SCM_RIGHTS_;
	lx_memcpy(c.buf + sizeof *h, &fd, sizeof fd);
	struct lx_iovec iov = { (void *)text, lx_strlen(text) };
	struct lx_msghdr m = { 0, 0, &iov, 1, c.buf, sizeof c.buf, 0 };
	return sys3(SYS_sendmsg, sock, &m, 0);
}

/* recvmsg into `buf`; the descriptor received (or -1) in *fd. */
static i64 recv_fd(int sock, char *buf, u64 n, int *fd)
{
	union {
		char buf[24];
		u64 align;
	} c;
	lx_memset(&c, 0, sizeof c);
	struct lx_iovec iov = { buf, n };
	struct lx_msghdr m = { 0, 0, &iov, 1, c.buf, sizeof c.buf, 0 };
	i64 r = sys3(SYS_recvmsg, sock, &m, 0);
	struct lx_cmsghdr *h = (struct lx_cmsghdr *)c.buf;
	*fd = -1;
	if (r >= 0 && m.controllen >= sizeof *h + sizeof(int) && h->level == SOL_SOCKET_ &&
	    h->type == SCM_RIGHTS_)
		lx_memcpy(fd, c.buf + sizeof *h, sizeof *fd);
	return r;
}

int main(void)
{
	char buf[64];
	lx_init();
	i64 pid = sys0(SYS_getpid);

	say_text("-- before the handover");
	/* A pipe with bytes in it; its write end non-blocking. */
	int a[2];
	say_ret("pipe a", sys1(SYS_pipe, a));
	say_ret("write a", write_str(a[1], "in the pipe"));
	say_ret("fcntl a nonblock", sys3(SYS_fcntl, a[1], F_SETFL_, O_NONBLOCK_));

	/* A memfd with contents, its offset at 3 through a dup. */
	i64 m = sys2(SYS_memfd_create, "carry", 0);
	say_ok("memfd", m);
	say_ret("write memfd", write_str(m, "memfd contents"));
	i64 md = sys1(SYS_dup, m);
	say_ok("dup memfd", md);
	say_ret("lseek dup", sys3(SYS_lseek, md, 3, 0));
	say_ret("cloexec dup", sys3(SYS_fcntl, md, F_SETFD_, 1));

	/* A stream pair with bytes queued and a descriptor in flight. */
	int sv[2], b[2];
	say_ret("socketpair stream", sys4(SYS_socketpair, AF_UNIX_, SOCK_STREAM_, 0, sv));
	say_ret("pipe b", sys1(SYS_pipe, b));
	say_ret("write b", write_str(b[1], "through the socket"));
	say_ret("write stream", write_str(sv[0], "queued"));
	say_ret("sendmsg fd", send_fd(sv[0], "+fd", b[0]));
	say_ret("close b[0]", sys1(SYS_close, b[0]));
	/* A datagram pair with two messages queued. */
	int dv[2];
	say_ret("socketpair dgram", sys4(SYS_socketpair, AF_UNIX_, SOCK_DGRAM_, 0, dv));
	say_ret("send one", write_str(dv[0], "one"));
	say_ret("send two", write_str(dv[0], "two"));
	/* A listener with a connection waiting, and its bytes. */
	struct lx_sockaddr_un la;
	unsigned lalen = abstract_addr(&la, "gala-carry_test");
	i64 l = sys3(SYS_socket, AF_UNIX_, SOCK_STREAM_, 0);
	say_ok("listener", l);
	say_ret("bind", sys3(SYS_bind, l, &la, lalen));
	say_ret("listen", sys2(SYS_listen, l, 4));
	i64 c = sys3(SYS_socket, AF_UNIX_, SOCK_STREAM_, 0);
	say_ret("connect", sys3(SYS_connect, c, &la, lalen));
	say_ret("write client", write_str(c, "hello listener"));

	/* An epoll set over the pipe and an eventfd; a second set a thread
	 * waits on. */
	i64 ev = sys2(SYS_eventfd2, 5, 0);
	say_ok("eventfd", ev);
	i64 ep = sys1(SYS_epoll_create1, 0);
	say_ok("epoll", ep);
	struct epoll_event e = { EPOLLIN_, 0xa };
	say_ret("epoll add pipe", sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD_, a[0], &e));
	e.data = 0xe;
	say_ret("epoll add eventfd", sys4(SYS_epoll_ctl, ep, EPOLL_CTL_ADD_, ev, &e));
	i64 ev2 = sys2(SYS_eventfd2, 0, 0);
	i64 ep2 = sys1(SYS_epoll_create1, 0);
	e.data = 0x77;
	say_ret("epoll add waited", sys4(SYS_epoll_ctl, ep2, EPOLL_CTL_ADD_, ev2, &e));

	/* A signal handler, its signal blocked and pending; an alternate
	 * stack. */
	say_ret("sigaction usr1", set_action(LX_SIGUSR1, on_usr1, 0, 0));
	u64 usr1 = 1UL << (LX_SIGUSR1 - 1);
	say_ret("block usr1", sys4(SYS_rt_sigprocmask, 0 /* SIG_BLOCK */, &usr1, 0, 8));
	say_ret("kill usr1", sys2(SYS_kill, pid, LX_SIGUSR1));
	static char alt[16384];
	struct lx_stack ss = { alt, 0, sizeof alt };
	say_ret("sigaltstack", sys2(SYS_sigaltstack, &ss, 0));

	/* Timers armed for an hour. */
	struct lx_itimerval it = { 0, 0, 3600, 0 };
	say_ret("setitimer", sys3(SYS_setitimer, ITIMER_REAL_, &it, 0));
	i64 tfd = sys2(SYS_timerfd_create, CLOCK_MONOTONIC_, 0);
	say_ok("timerfd", tfd);
	struct lx_itimerspec ts = { 0, 0, 3600, 0 };
	say_ret("timerfd_settime", sys4(SYS_timerfd_settime, tfd, 0, &ts, 0));

	/* The process's own settings. */
	say_ret("chdir /", sys1(SYS_chdir, "/"));
	sys1(SYS_umask, 027);
	/* Lowered (raising the hard limit needs privilege). */
	struct lx_rlimit rl = { 256, 512 };
	say_ret("setrlimit", sys2(SYS_setrlimit, RLIMIT_NOFILE_, &rl));
	i64 sid = sys1(SYS_getsid, 0);
	i64 pgid = sys1(SYS_getpgid, 0);

	/* A child blocked in read on a pipe its parent writes after, and
	 * one that ends before (a zombie). */
	int d[2];
	say_ret("pipe d", sys1(SYS_pipe, d));
	i64 child = lx_fork();
	if (child == 0) {
		char code = 0;
		/* Its own process group (the parent sets it too: either
		 * may run first). */
		sys2(SYS_setpgid, 0, 0);
		sys1(SYS_close, d[1]);
		i64 r = sys3(SYS_read, d[0], &code, 1);
		lx_exit(r == 1 ? code : 99);
	}
	say_ok("fork", child);
	say_ret("setpgid child", sys2(SYS_setpgid, child, child));
	sys1(SYS_close, d[0]);
	int z[2];
	sys1(SYS_pipe, z);
	i64 zombie = lx_fork();
	if (zombie == 0) {
		sys1(SYS_close, z[0]);
		lx_exit(3);
	}
	say_ok("fork zombie", zombie);
	sys1(SYS_close, z[1]);
	/* EOF once the zombie's descriptors are closed (its end). */
	say_ret("zombie ended", sys3(SYS_read, z[0], buf, 1));
	sys1(SYS_close, z[0]);

	/* The threads: blocked in read, in a futex wait, in epoll_wait. */
	int c3[2];
	sys1(SYS_pipe, c3);
	reader_fd = c3[0];
	poller_ep = ep2;
	for (int i = 0; i < 3; i++) {
		ctids[i] = -1;
		tls_blocks[i][0] = (u64)tls_blocks[i];
	}
	clone_thread(THREAD_FLAGS, stacks[0] + sizeof stacks[0], &ptids[0], (int *)&ctids[0], tls_blocks[0],
		     reader, 0);
	clone_thread(THREAD_FLAGS, stacks[1] + sizeof stacks[1], &ptids[1], (int *)&ctids[1], tls_blocks[1],
		     waiter, 0);
	clone_thread(THREAD_FLAGS, stacks[2] + sizeof stacks[2], &ptids[2], (int *)&ctids[2], tls_blocks[2],
		     poller, 0);
	/* Give them (and the child) time to block: correct either way. */
	sleep_ms(50);

	handover();

	say_text("-- after the handover");
	say_bool("pid kept", sys0(SYS_getpid) == pid);
	/* The epoll set still reports the pipe and the eventfd. */
	struct epoll_event out[4];
	i64 n = sys4(SYS_epoll_wait, ep, out, 4, 0);
	say_ret("epoll_wait", n);
	for (i64 i = 0; i < n; i++)
		say_hex("epoll data", out[i].data);
	/* The pipe. */
	say_read("read a", sys3(SYS_read, a[0], buf, sizeof buf), buf);
	say_bool("a nonblock", (sys2(SYS_fcntl, a[1], F_GETFL_) & O_NONBLOCK_) != 0);
	/* The memfd: the dup's offset is the memfd's. */
	say_read("read memfd at 3", sys3(SYS_read, m, buf, sizeof buf), buf);
	say_ret("lseek dup (shared offset)", sys3(SYS_lseek, md, 0, 1 /* SEEK_CUR */));
	say_ret("cloexec dup", sys2(SYS_fcntl, md, F_GETFD_));
	say_ret("cloexec memfd", sys2(SYS_fcntl, m, F_GETFD_));
	/* The sockets. */
	say_read("read stream", sys3(SYS_read, sv[1], buf, 6), buf);
	int got = -1;
	say_read("recvmsg fd", recv_fd(sv[1], buf, sizeof buf, &got), buf);
	say_bool("fd received", got >= 0);
	if (got >= 0)
		say_read("read received pipe", sys3(SYS_read, got, buf, sizeof buf), buf);
	say_read("recv dgram", sys3(SYS_read, dv[1], buf, sizeof buf), buf);
	say_read("recv dgram", sys3(SYS_read, dv[1], buf, sizeof buf), buf);
	say_ret("recv dgram (empty)", sys6(SYS_recvfrom, dv[1], (i64)buf, sizeof buf, MSG_DONTWAIT_, 0, 0));
	i64 s = sys3(SYS_accept, l, 0, 0);
	say_ok("accept", s);
	say_read("read accepted", sys3(SYS_read, s, buf, sizeof buf), buf);
	say_ret("write back", write_str(s, "hello client"));
	say_read("read client", sys3(SYS_read, c, buf, sizeof buf), buf);
	u64 count = 0;
	say_ret("read eventfd", sys3(SYS_read, ev, &count, 8));
	say("eventfd count", count);
	/* The threads. */
	say_ret("write c3", write_str(c3[1], "r"));
	join(&ctids[0]);
	say_read("reader read", reader_got, reader_buf);
	say_bool("reader tid kept", reader_tid_before == reader_tid_after && reader_tid_after == ptids[0]);
	futex_word = 1;
	sys6(SYS_futex, (i64)&futex_word, FUTEX_WAKE_, 1, 0, 0, 0);
	join(&ctids[1]);
	say("futex waiter woken", waiter_woken);
	u64 one = 1;
	say_ret("write eventfd 2", sys3(SYS_write, ev2, &one, 8));
	join(&ctids[2]);
	say_ret("poller epoll_wait", poller_n);
	say_hex("poller data", poller_data);
	/* Signals. */
	u64 pending = 0;
	sys2(SYS_rt_sigpending, &pending, 8);
	say_bool("usr1 pending", (pending & usr1) != 0);
	say("usr1 handled before unblock", usr1_handled);
	sys4(SYS_rt_sigprocmask, 1 /* SIG_UNBLOCK */, &usr1, 0, 8);
	say("usr1 handled after unblock", usr1_handled);
	struct lx_stack now;
	sys2(SYS_sigaltstack, 0, &now);
	say_bool("sigaltstack kept", now.sp == alt && now.size == sizeof alt && now.flags == 0);
	/* Timers. */
	struct lx_itimerval left;
	sys2(SYS_getitimer, ITIMER_REAL_, &left);
	say_bool("itimer armed", left.sec > 0 && left.sec <= 3600);
	struct lx_itimerspec tleft;
	sys2(SYS_timerfd_gettime, tfd, &tleft);
	say_bool("timerfd armed", tleft.sec > 0 && tleft.sec <= 3600);
	/* The process's settings. */
	char cwd[64];
	i64 cl = sys2(SYS_getcwd, cwd, sizeof cwd);
	say_read("getcwd", cl > 0 ? cl - 1 : cl, cwd);
	say_oct("umask", sys1(SYS_umask, 022));
	struct lx_rlimit rl2;
	sys2(SYS_getrlimit, RLIMIT_NOFILE_, &rl2);
	say("rlimit nofile cur", rl2.cur);
	say("rlimit nofile max", rl2.max);
	say_bool("session kept", sys1(SYS_getsid, 0) == sid);
	say_bool("process group kept", sys1(SYS_getpgid, 0) == pgid);
	say_bool("child's own group", sys1(SYS_getpgid, child) == child);
	/* The children. */
	char code = 7;
	say_ret("write d", sys3(SYS_write, d[1], &code, 1));
	say_status("waitpid child", wait_for(child, 0));
	say_status("waitpid zombie", wait_for(zombie, 0));
	say_ret("waitpid (none left)", wait_for(-1, 1 /* WNOHANG */));
	say_text("carry_test: ok");
	return 0;
}
