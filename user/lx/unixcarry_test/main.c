/* unixcarry_test: a Linux program's unix sockets with path names across
 * a kernel handover (ROADMAP LX "Next" 8, R9), linked against glibc.
 *
 * In its working directory (a directory the next kernel finds) it binds
 * a stream listener to a path (its file's mode changed after), connects
 * to it by the path (bytes queued both ways, a connection waiting in the
 * backlog with its bytes), binds a datagram socket to another path (gala
 * has no datagram to a name yet: lx::unix "Not yet"), and binds a
 * listener whose file it then unlinks. After the handover the files are
 * there again with their modes, the names read back, the queues are read,
 * a new connection reaches the listener by its path, the path of the
 * unlinked one is free and unreachable (its name kept), and a second bind
 * to a carried path is EADDRINUSE. The files are removed at the end.
 *
 * The handover is asked for through gala's request (0x7f5a, as NT's
 * GalaRequestHandover; GalaHandoverPause, 0x7f5b, tells when it is done).
 * On Linux both are ENOSYS and the program goes on at once: the
 * transcript is the same there, which is what expected.txt records. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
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

static socklen_t addr_of(struct sockaddr_un *a, const char *path)
{
	memset(a, 0, sizeof *a);
	a->sun_family = AF_UNIX;
	strcpy(a->sun_path, path);
	return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1);
}

static int bound(int type, const char *path)
{
	int s = socket(AF_UNIX, type, 0);
	struct sockaddr_un a;
	socklen_t len = addr_of(&a, path);
	if (s < 0 || bind(s, (struct sockaddr *)&a, len) != 0)
		return -1;
	return s;
}

static int connect_to(const char *path)
{
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un a;
	socklen_t len = addr_of(&a, path);
	if (connect(s, (struct sockaddr *)&a, len) != 0) {
		int e = errno;
		close(s);
		errno = e;
		return -1;
	}
	return s;
}

static const char *name_of(int s, int peer)
{
	static struct sockaddr_un a;
	socklen_t len = sizeof a;
	memset(&a, 0, sizeof a);
	int r = peer ? getpeername(s, (struct sockaddr *)&a, &len) : getsockname(s, (struct sockaddr *)&a, &len);
	if (r != 0)
		return "(error)";
	if (len <= offsetof(struct sockaddr_un, sun_path))
		return "(unnamed)";
	return a.sun_path;
}

static void file(const char *path)
{
	struct stat st;
	if (stat(path, &st) != 0) {
		printf("%s: %s\n", path, errno == ENOENT ? "ENOENT" : "other");
		return;
	}
	printf("%s: socket %s, mode %03o\n", path, yes(S_ISSOCK(st.st_mode)), st.st_mode & 0777);
}

static void got(const char *what, int s, size_t n)
{
	char buf[64];
	memset(buf, 0, sizeof buf);
	size_t done = 0;
	while (done < n) {
		ssize_t k = recv(s, buf + done, n - done, 0);
		if (k <= 0)
			break;
		done += (size_t)k;
	}
	printf("%s = %zu \"%s\"\n", what, done, buf);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	unlink("carry.sock");
	unlink("dgram.sock");
	unlink("gone.sock");
	printf("-- before the handover\n");
	int l = bound(SOCK_STREAM, "carry.sock");
	printf("bind listener = %s\n", yes(l >= 0));
	printf("chmod = %d\n", chmod("carry.sock", 0640));
	printf("listen = %d\n", listen(l, 4));
	int c = connect_to("carry.sock");
	int s = accept(l, NULL, NULL);
	printf("connect and accept = %s\n", yes(c >= 0 && s >= 0));
	printf("send to server = %zd\n", send(c, "to the server", 13, 0));
	printf("send to client = %zd\n", send(s, "to the client", 13, 0));
	int w = connect_to("carry.sock");
	printf("connect waiting = %s\n", yes(w >= 0));
	printf("send waiting = %zd\n", send(w, "waited", 6, 0));

	int d = bound(SOCK_DGRAM, "dgram.sock");
	printf("datagram socket = %s\n", yes(d >= 0));

	int g = bound(SOCK_STREAM, "gone.sock");
	printf("listen gone = %d\n", listen(g, 1));
	printf("unlink gone = %d\n", unlink("gone.sock"));

	handover();

	printf("-- after the handover\n");
	file("carry.sock");
	file("dgram.sock");
	file("gone.sock");
	printf("listener's name = %s\n", name_of(l, 0));
	printf("server's name = %s\n", name_of(s, 0));
	printf("client's peer = %s\n", name_of(c, 1));
	printf("client's name = %s\n", name_of(c, 0));
	printf("gone's name = %s\n", name_of(g, 0));
	printf("datagram's name = %s\n", name_of(d, 0));
	got("server reads", s, 13);
	got("client reads", c, 13);
	int ws = accept(l, NULL, NULL);
	printf("accept waiting = %s\n", yes(ws >= 0));
	got("waiting's bytes", ws, 6);
	int n = connect_to("carry.sock");
	int ns = accept(l, NULL, NULL);
	printf("new connection by the path = %s\n", yes(n >= 0 && ns >= 0));
	printf("send new = %zd\n", send(n, "new", 3, 0));
	got("new's bytes", ns, 3);

	errno = 0;
	int x = connect_to("gone.sock");
	printf("connect to gone = %s\n", x < 0 && errno == ENOENT ? "ENOENT" : "other");
	printf("bind again where gone was = %s\n", yes((x = bound(SOCK_STREAM, "gone.sock")) >= 0));
	errno = 0;
	int y = bound(SOCK_STREAM, "carry.sock");
	printf("bind carry.sock again = %s\n", y < 0 && errno == EADDRINUSE ? "EADDRINUSE" : "other");

	close(x);
	close(g);
	close(n);
	close(ns);
	close(ws);
	close(w);
	close(c);
	close(s);
	close(l);
	close(d);
	printf("unlink = %d %d %d\n", unlink("carry.sock"), unlink("dgram.sock"), unlink("gone.sock"));
	printf("unixcarry_test: ok\n");
	return 0;
}
