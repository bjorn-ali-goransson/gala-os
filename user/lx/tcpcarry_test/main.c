/* tcpcarry_test: a Linux program's TCP sockets across a kernel handover
 * (ROADMAP LX "Next" 8, R9), linked against glibc.
 *
 * Without arguments it holds, over loopback, what a server and its
 * clients hold:
 * - a listener with options set (SO_REUSEADDR, SO_KEEPALIVE, SO_RCVBUF,
 *   SO_LINGER, SO_RCVTIMEO) and a connection waiting in its backlog,
 *   not accepted, with bytes its client sent;
 * - an accepted connection and its client, bytes in flight both ways
 *   (written, not read), TCP_NODELAY on one end, one end shut down for
 *   writing (its peer reads the end after the bytes);
 * - a socket bound and not listening, a fresh one with options set, a
 *   non-blocking one;
 * - a forked child blocked in recv(2) on a connection it shares.
 * After the handover the bytes arrive, the backlog's connection is
 * accepted with its bytes, the options read back, the ports are the
 * same, a new connection is made to the listener, the child gets its
 * bytes and ends.
 *
 * With `host` it serves xtask's client on port 7 (the line protocol of
 * user/handover_net_test, TCP only: each line answered with the count of
 * lines so far; `handover` asks for the handover and answers at once), a
 * connection established across the handover and one waiting in the
 * backlog.
 *
 * With `handover` it only asks for one and waits for it: a shell
 * script's way to ask (user/lx/busybox/httpd_handover.sh).
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records (and
 * handover_lx_tcp_host.txt, with a client doing what xtask's does). It
 * prints relations, never a port or an address. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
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

static unsigned short port_of(int s)
{
	struct sockaddr_in a;
	socklen_t len = sizeof a;
	if (getsockname(s, (struct sockaddr *)&a, &len) != 0)
		return 0;
	return ntohs(a.sin_port);
}

static int connect_to(unsigned short port)
{
	int s = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(s, (struct sockaddr *)&a, sizeof a) != 0)
		return -1;
	return s;
}

/* Reads exactly `n` bytes (the peer wrote them before). */
static int read_all(int s, char *buf, size_t n)
{
	size_t done = 0;
	while (done < n) {
		ssize_t k = recv(s, buf + done, n - done, 0);
		if (k <= 0)
			return (int)done;
		done += (size_t)k;
	}
	return (int)done;
}

static int opt(int s, int level, int name)
{
	int v = -1;
	socklen_t len = sizeof v;
	if (getsockopt(s, level, name, &v, &len) != 0)
		return -errno;
	return v;
}

static int loopback(void)
{
	printf("-- before the handover\n");
	int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int one = 1, rcvbuf = 32768;
	struct linger lg = { 1, 5 };
	struct timeval tv = { 7, 0 };
	printf("setsockopt listener = %d\n",
	       setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) |
		       setsockopt(l, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one) |
		       setsockopt(l, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf) |
		       setsockopt(l, SOL_SOCKET, SO_LINGER, &lg, sizeof lg) |
		       setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = 0 };
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	printf("bind listener = %d\n", bind(l, (struct sockaddr *)&a, sizeof a));
	printf("listen = %d\n", listen(l, 8));
	unsigned short port = port_of(l);

	/* A connection and its accepted end, bytes both ways unread. */
	int c = connect_to(port);
	printf("connect = %s\n", yes(c >= 0));
	int s = accept(l, NULL, NULL);
	printf("accept = %s\n", yes(s >= 0));
	printf("nodelay = %d\n", setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
	printf("send to server = %zd\n", send(c, "to the server", 13, 0));
	printf("send to client = %zd\n", send(s, "to the client, then the end", 27, 0));
	printf("shutdown server's writing = %d\n", shutdown(s, SHUT_WR));

	/* Bound only; fresh with options; non-blocking. */
	int b = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in ba = a;
	printf("bind only = %d\n", bind(b, (struct sockaddr *)&ba, sizeof ba));
	unsigned short bport = port_of(b);
	int f = socket(AF_INET, SOCK_STREAM, 0);
	printf("fresh options = %d\n",
	       setsockopt(f, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) |
		       setsockopt(f, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
	int n = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	printf("non-blocking = %s\n", yes(n >= 0));

	int cc = connect_to(port);
	int cs = accept(l, NULL, NULL);
	printf("child's connection = %s\n", yes(cc >= 0 && cs >= 0));
	/* A connection waiting in the backlog, with bytes. */
	int w = connect_to(port);
	printf("connect waiting = %s\n", yes(w >= 0));
	printf("send waiting = %zd\n", send(w, "waited", 6, 0));

	/* A child blocked in recv on the connection made above, which it
	 * shares. */
	fflush(stdout);
	pid_t child = fork();
	if (child == 0) {
		char buf[16];
		int got = read_all(cs, buf, 5);
		_exit(got == 5 && memcmp(buf, "child", 5) == 0 ? 9 : 1);
	}
	printf("fork = %s\n", yes(child > 0));

	handover();

	printf("-- after the handover\n");
	char buf[64];
	memset(buf, 0, sizeof buf);
	printf("server reads = %d\n", read_all(s, buf, 13));
	printf("server's bytes = %s\n", buf);
	memset(buf, 0, sizeof buf);
	printf("client reads = %d\n", read_all(c, buf, 27));
	printf("client's bytes = %s\n", buf);
	printf("client reads the end = %zd\n", recv(c, buf, sizeof buf, 0));
	printf("client sends more = %zd\n", send(c, "more", 4, 0));
	memset(buf, 0, sizeof buf);
	printf("server reads more = %d %s\n", read_all(s, buf, 4), buf);
	int ws = accept(l, NULL, NULL);
	printf("accept waiting = %s\n", yes(ws >= 0));
	memset(buf, 0, sizeof buf);
	printf("waiting's bytes = %d %s\n", read_all(ws, buf, 6), buf);
	printf("port kept = %s\n", yes(port_of(l) == port));
	printf("bound port kept = %s\n", yes(port_of(b) == bport));
	printf("reuseaddr = %d\n", opt(l, SOL_SOCKET, SO_REUSEADDR));
	printf("keepalive = %d\n", opt(l, SOL_SOCKET, SO_KEEPALIVE));
	printf("rcvbuf = %d\n", opt(l, SOL_SOCKET, SO_RCVBUF));
	printf("acceptconn = %d\n", opt(l, SOL_SOCKET, SO_ACCEPTCONN));
	struct linger lg2 = { 0, 0 };
	socklen_t lglen = sizeof lg2;
	getsockopt(l, SOL_SOCKET, SO_LINGER, &lg2, &lglen);
	printf("linger = %d %d\n", lg2.l_onoff, lg2.l_linger);
	struct timeval tv2 = { 0, 0 };
	socklen_t tvlen = sizeof tv2;
	getsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &tv2, &tvlen);
	printf("rcvtimeo = %ld\n", (long)tv2.tv_sec);
	printf("nodelay = %d\n", opt(c, IPPROTO_TCP, TCP_NODELAY));
	printf("fresh nodelay = %d\n", opt(f, IPPROTO_TCP, TCP_NODELAY));
	printf("non-blocking kept = %s\n", yes(fcntl(n, F_GETFL) & O_NONBLOCK));
	printf("fresh connects = %s\n", yes(connect(f, (struct sockaddr *)&(struct sockaddr_in){
		.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) },
		sizeof(struct sockaddr_in)) == 0));
	int fs = accept(l, NULL, NULL);
	printf("accept fresh = %s\n", yes(fs >= 0));
	printf("fresh sends = %zd\n", send(f, "new", 3, 0));
	memset(buf, 0, sizeof buf);
	printf("fresh's bytes = %d %s\n", read_all(fs, buf, 3), buf);
	printf("send to the child = %zd\n", send(cc, "child", 5, 0));
	int status = 0;
	printf("waitpid = %s\n", yes(waitpid(child, &status, 0) == child));
	printf("child exit = %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	close(c);
	printf("server reads the client's end = %zd\n", recv(s, buf, sizeof buf, 0));
	close(s);
	close(w);
	close(ws);
	close(cc);
	close(cs);
	close(f);
	close(fs);
	close(b);
	close(n);
	close(l);
	printf("tcpcarry_test: ok\n");
	return 0;
}

/* One connection of `host` mode: answers each line with the count so
 * far and the line, until `bye`. */
static int lines;

static int serve(int s, int number, int *asked)
{
	char line[256];
	size_t len = 0;
	int mine = 0;
	for (;;) {
		char ch;
		ssize_t k = recv(s, &ch, 1, 0);
		if (k <= 0)
			return -1;
		if (ch != '\n') {
			if (len < sizeof line - 1)
				line[len++] = ch;
			continue;
		}
		line[len] = 0;
		len = 0;
		lines++;
		mine++;
		char reply[300];
		int bye = strcmp(line, "bye") == 0;
		int ask = strcmp(line, "handover") == 0;
		int n = snprintf(reply, sizeof reply, "%d %s%s\n", lines, line, ask ? " requested" : "");
		send(s, reply, (size_t)n, MSG_NOSIGNAL);
		if (ask && !*asked) {
			*asked = 1;
			/* Asked, not waited for: the connection goes on being served
			 * across it. */
			syscall(GALA_REQUEST_HANDOVER);
		}
		if (bye) {
			printf("tcpcarry_test: connection %d: %d line(s), %d in all\n", number, mine, lines);
			close(s);
			return 0;
		}
	}
}

static int host(void)
{
	int l = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(7) };
	if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 4) != 0) {
		printf("tcpcarry_test: cannot listen on port 7: %s\n", strerror(errno));
		return 1;
	}
	printf("tcpcarry_test: listening on port 7\n");
	int asked = 0;
	for (int i = 1; i <= 3; i++) {
		int s = accept(l, NULL, NULL);
		if (s < 0 || serve(s, i, &asked) != 0) {
			printf("tcpcarry_test: connection %d failed\n", i);
			return 1;
		}
	}
	close(l);
	printf("tcpcarry_test: ok\n");
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1 && strcmp(argv[1], "host") == 0)
		return host();
	/* A handover for a shell script to ask for (user/lx/busybox/
	 * httpd_handover.sh): nothing printed, status 0 either way. */
	if (argc > 1 && strcmp(argv[1], "handover") == 0) {
		handover();
		return 0;
	}
	return loopback();
}
