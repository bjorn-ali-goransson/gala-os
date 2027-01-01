/* udp_test: datagram sockets (AF_INET, SOCK_DGRAM) on the loopback
 * interface: what a fresh one answers, bind and its refusals,
 * datagrams that keep their boundaries and senders, what does not fit,
 * connect as a default peer and a filter, sendmsg and recvmsg, waiting,
 * and a socket kept to one interface.
 *
 * Ports are the kernel's and printed only as relations. IPv6 is left out:
 * the recording machine's kernel has none. Not printed, because gala
 * differs (ARCHITECTURE "Linux layer", "UDP sockets"): the
 * ECONNREFUSED that follows a datagram to a port nobody has, and
 * datagrams larger than an interface's MTU. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include "../common/net.h"

#define LO 0x7f000001

struct msg {
	void *name;
	unsigned namelen;
	struct {
		void *base;
		u64 len;
	} *iov;
	u64 iovlen;
	void *control;
	u64 controllen;
	int flags;
};

static i64 late_from, late_port;

/* The signal's handler sends a datagram: what a waiting thread gets. */
static void send_late(int sig)
{
	(void)sig;
	send_to(late_from, "late", 4, LO, late_port);
}

static void only_wake(int sig)
{
	(void)sig;
}

static void alarm_in(i64 ms)
{
	i64 t[4] = { 0, 0, ms / 1000, ms % 1000 * 1000 };
	sys3(SYS_setitimer, 0, t, 0);
}

/* recvfrom into `room` bytes: the count, the bytes, and whether the
 * sender is `from`. */
static void say_from(const char *what, i64 s, u64 room, int flags, int from)
{
	char buf[64];
	struct in_name a;
	unsigned len = sizeof a;
	lx_memset(&a, 0, sizeof a);
	lx_memset(buf, 0, sizeof buf);
	i64 n = SYS6(SYS_recvfrom, s, buf, room, flags, &a, &len);
	put(what);
	put(" = ");
	put_ret(n);
	if (n >= 0) {
		put(" ");
		put_quoted(buf, n < (i64)room ? n : (i64)room);
		put(port_of(&a) == from ? ", from its sender" : ", from another");
		put(", name of ");
		put_dec(len);
	}
	end_line();
}

static void fresh(void)
{
	char b[8];
	int v = 0;
	unsigned len = sizeof v;
	struct in_name n;
	say_text("-- a new socket");
	say_ret("protocol 6", sys3(SYS_socket, INET, DGRAM, 6));
	i64 s = sys3(SYS_socket, INET, DGRAM | NONBLOCK, 17);
	say_ok("protocol 17", s);
	sys5(SYS_getsockopt, s, SOL, SO_TYPE_, &v, &len);
	say("  SO_TYPE", v);
	n = own_name(s);
	say("  its port", port_of(&n));
	say_poll("  poll", s, 0);
	say_ret("  recv", SYS6(SYS_recvfrom, s, b, 8, 0, 0, 0));
	say_ret("  send", SYS6(SYS_sendto, s, "x", 1, 0, 0, 0));
	say_ret("  write", sys3(SYS_write, s, "x", 1));
	say_ret("  getpeername", sys3(SYS_getpeername, s, &n, &len));
	say_ret("  listen", sys2(SYS_listen, s, 1));
	say_ret("  accept", sys3(SYS_accept, s, 0, 0));
	say_ret("  send from nowhere", send_to(s, (void *)8, 1, LO, 9));
	say_ret("  shutdown", sys2(SYS_shutdown, s, 2));
	say_ret("  send to port 0", send_to(s, "x", 1, LO, 0));
	n = name_of(LO, 9);
	say_ret("  send to a short name", SYS6(SYS_sendto, s, "x", 1, 0, &n, 8));
	n.family = 77;
	say_ret("  send to family 77", SYS6(SYS_sendto, s, "x", 1, 0, &n, sizeof n));
	say_ret("  send after it", send_to(s, "x", 1, LO, 9));
	sys1(SYS_close, s);
}

static void datagrams(void)
{
	char buf[64];
	int v = -1;
	struct in_name n;
	say_text("-- datagrams");
	i64 a = udp(0), b = udp(NONBLOCK), c = udp(0);
	say_ret("bind", bind_to(a, LO, 0));
	say_ret("bind another", bind_to(b, LO, 0));
	n = own_name(a);
	int pa = port_of(&n);
	n = own_name(b);
	int pb = port_of(&n);
	say_ret("they have ports of their own", pa && pb && pa != pb);
	say_ret("bind twice", bind_to(a, LO, 0));
	say_ret("bind a port in use", bind_to(c, LO, pa));
	say_ret("bind an address of nobody here", bind_to(c, 0xc0000201, 0));
	say_poll("poll with nothing there", b, 0);
	say_ret("send 3", send_to(a, "one", 3, LO, pb));
	say_ret("send 4", send_to(a, "two!", 4, LO, pb));
	say_ret("send 0", send_to(a, "", 0, LO, pb));
	say_ret("send 5", send_to(a, "three", 5, LO, pb));
	say_ret("it can be read", readable(b));
	say_poll("poll", b, 0);
	say_ret("FIONREAD", sys3(SYS_ioctl, b, 0x541b, &v));
	say("  the next one's length", v);
	say_from("look", b, 64, PEEK, pa);
	say_from("take", b, 64, 0, pa);
	say_from("take 2 bytes of the next", b, 2, 0, pa);
	say_from("take the empty one", b, 64, 0, pa);
	say_from("take 2 bytes with MSG_TRUNC", b, 2, TRUNC, pa);
	say_from("nothing left", b, 64, 0, pa);
	say_ret("too long", send_to(a, buf, 65508, LO, pb));

	say_text("-- in pieces");
	struct msg m;
	__typeof__(*m.iov) iov[2] = { { "ab", 2 }, { "cde", 3 } };
	n = name_of(LO, pb);
	lx_memset(&m, 0, sizeof m);
	m.name = &n;
	m.namelen = sizeof n;
	m.iov = iov;
	m.iovlen = 2;
	say_ret("sendmsg", sys3(SYS_sendmsg, a, &m, 0));
	say_ret("sendmsg again", sys3(SYS_sendmsg, a, &m, 0));
	readable(b);
	iov[0].base = buf;
	iov[1].base = buf + 2;
	lx_memset(&n, 0, sizeof n);
	m.flags = -1;
	say_read("recvmsg", sys3(SYS_recvmsg, b, &m, 0), buf);
	say_ret("  from its sender", port_of(&n) == pa);
	say("  name of", m.namelen);
	say("  flags", m.flags);
	iov[1].len = 1;
	say_read("recvmsg with too little room", sys3(SYS_recvmsg, b, &m, 0), buf);
	say("  flags", m.flags);

	say_text("-- connected");
	say_ret("connect", connect_to(a, LO, pb));
	say_ret("write", sys3(SYS_write, a, "by write", 8));
	iov[0].base = "by ";
	iov[0].len = 3;
	iov[1].base = "writev";
	iov[1].len = 6;
	say_ret("writev", sys3(SYS_writev, a, iov, 2));
	readable(b);
	say_read("read", sys3(SYS_read, b, buf, 64), buf);
	iov[0].base = buf;
	iov[1].base = buf + 3;
	iov[1].len = 20;
	say_read("readv", sys3(SYS_readv, b, iov, 2), buf);
	say_ret("connect back", connect_to(b, LO, pa));
	say_ret("a stranger sends", send_to(c, "stranger", 8, LO, pb));
	say_ret("the peer sends", sys3(SYS_write, a, "peer", 4));
	readable(b);
	say_from("only the peer's comes", b, 64, 0, pa);
	say_from("nothing more", b, 64, 0, pa);
	unsigned len = sizeof n;
	say_ret("getpeername", sys3(SYS_getpeername, b, &n, &len));
	say_ret("  is the peer", port_of(&n) == pa);
	struct in_name no = { 0 };
	say_ret("connect to nobody", sys3(SYS_connect, b, &no, sizeof no));
	say_ret("getpeername", sys3(SYS_getpeername, b, &n, &len));
	say_ret("write", sys3(SYS_write, b, "x", 1));
	i64 d = udp(0);
	say_ret("connect without bind", connect_to(d, LO, pb));
	n = own_name(d);
	put("  its address = ");
	put_addr(n.addr);
	put(port_of(&n) ? ", with a port" : ", without a port");
	end_line();
	say_ret("shutdown for writing", sys2(SYS_shutdown, d, 1));
	set_action(LX_SIGPIPE, (void *)1, 0, 0);
	say_ret("write", sys3(SYS_write, d, "x", 1));
	say_ret("shutdown for reading", sys2(SYS_shutdown, d, 0));
	say_ret("read", sys3(SYS_read, d, buf, 8));

	say_text("-- waiting");
	i64 t[2] = { 0, 30000 };
	i64 w = udp(0);
	bind_to(w, 0, 0);
	n = own_name(w);
	late_from = a;
	late_port = port_of(&n);
	say_ret("SO_RCVTIMEO", sys5(SYS_setsockopt, w, SOL, SO_RCVTIMEO_, t, sizeof t));
	say_ret("read for 30 ms", sys3(SYS_read, w, buf, 8));
	t[1] = 0;
	sys5(SYS_setsockopt, w, SOL, SO_RCVTIMEO_, t, sizeof t);
	set_action(14, send_late, 0x10000000 /* SA_RESTART */, 0);
	alarm_in(30);
	say_read("read until it comes", sys3(SYS_read, w, buf, 8), buf);
	alarm_in(30);
	struct lx_pollfd p = { w, EV_IN, 0 };
	i64 r;
	while ((r = sys3(SYS_poll, &p, 1, 5000)) == -4)
		;
	say_ret("poll until it comes", r);
	sys3(SYS_read, w, buf, 8);
	set_action(14, only_wake, 0, 0);
	alarm_in(30);
	say_ret("read, and a signal", sys3(SYS_read, w, buf, 8));
	sys1(SYS_close, a);
	sys1(SYS_close, b);
	sys1(SYS_close, c);
	sys1(SYS_close, d);
	sys1(SYS_close, w);
}

/* A socket kept to one interface (SO_BINDTODEVICE). */
static void one_interface(void)
{
	char buf[32];
	unsigned len = sizeof buf;
	say_text("-- kept to an interface");
	i64 a = udp(0), b = udp(NONBLOCK);
	say_ret("no such interface",
		sys5(SYS_setsockopt, a, SOL, SO_BINDTODEVICE_, "nowhere0", 9));
	say_ret("lo", sys5(SYS_setsockopt, a, SOL, SO_BINDTODEVICE_, "lo", 3));
	say_ret("asked", sys5(SYS_getsockopt, a, SOL, SO_BINDTODEVICE_, buf, &len));
	say_read("  its name", len, buf);
	bind_to(b, 0, 0);
	struct in_name n = own_name(b);
	say_ret("send", send_to(a, "on lo", 5, LO, port_of(&n)));
	say_ret("it can be read", readable(b));
	n = own_name(a);
	say_from("take", b, 32, 0, port_of(&n));
	sys1(SYS_close, a);
	sys1(SYS_close, b);
}

int main(void)
{
	lx_init();
	fresh();
	datagrams();
	one_interface();
	say_text("udp_test: ok");
	exit_group(0);
}
