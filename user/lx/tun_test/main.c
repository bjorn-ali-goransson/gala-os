/* tun_test: a network interface whose packets a program reads and writes
 * (/dev/net/tun with IFF_TUN), as uid 0: making one and what is refused,
 * its address, mask, MTU and flags (netdevice(7)'s requests), the
 * system's own UDP and TCP sockets through it, its answers to a ping and
 * to ports nobody has, packets' boundaries, what does not fit in the
 * queue, waiting, the four bytes before a packet, and its end with the
 * last close. netif_test is the ordinary user's half.
 *
 * The far end, 10.77.0.2, is the program itself: it takes the packets
 * apart and makes the answers by hand.
 *
 * Recorded as root in a network of its own:
 *   unshare -n sh -c 'ip link set lo up; exec ./tun_test first "" "third arg"'
 * on a kernel without IPv6, so that only the program's own packets come
 * (one with it announces an interface by IPv6 packets: first
 * echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6 there). */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include "../common/net.h"

#define SETIFF 0x400454caUL
#define GETIFF 0x800454d2UL
#define GETFEATURES 0x800454cfUL
enum { TUN = 1, NO_PI = 0x1000 };
#define HERE 0x0a4d0001u
#define THERE 0x0a4d0002u
#define MASK 0xffffff00u
#define RDWR 2

typedef unsigned char u8;
static u8 packet[70000];
static i64 net; /* the socket the requests go to */

static i64 open_tun(int flags)
{
	return sys3(SYS_open, "/dev/net/tun", RDWR | flags, 0);
}

static i64 attach(i64 fd, const char *name, int flags, struct ifreq_ *r)
{
	*r = ifr_of(name);
	r->u.flags = flags;
	return sys3(SYS_ioctl, fd, SETIFF, r);
}

static unsigned get(const u8 *p, int n)
{
	unsigned v = 0;
	while (n--)
		v = v << 8 | *p++;
	return v;
}

static void set(u8 *p, int n, unsigned v)
{
	while (n--) {
		p[n] = v;
		v >>= 8;
	}
}

static unsigned add_up(const u8 *p, int n, unsigned sum)
{
	for (int i = 0; i < n; i += 2)
		sum += p[i] << 8 | (i + 1 < n ? p[i + 1] : 0);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return sum;
}

/* The checksum over a UDP or TCP segment and its pseudo header. */
static unsigned segment_sum(const u8 *ip, int n)
{
	return add_up(ip + 20, n, add_up(ip + 12, 8, ip[9] + n));
}

/* An IPv4 packet of protocol `proto` in `packet`, its `n` bytes after the
 * header in place already; its checksums made. Returns its length. */
static int make(int proto, unsigned from, unsigned to, int n)
{
	static int id;
	u8 *p = packet;
	lx_memset(p, 0, 20);
	p[0] = 0x45;
	set(p + 2, 2, 20 + n);
	set(p + 4, 2, ++id);
	p[8] = 64;
	p[9] = proto;
	set(p + 12, 4, from);
	set(p + 16, 4, to);
	set(p + 10, 2, ~add_up(p, 20, 0));
	int at = proto == 1 ? 2 : proto == 17 ? 6 : 16;
	set(p + 20 + at, 2, 0);
	set(p + 20 + at, 2, proto == 1 ? ~add_up(p + 20, n, 0) : ~segment_sum(p, n));
	return 20 + n;
}

static int make_udp(unsigned from, int from_port, unsigned to, int to_port, const char *data)
{
	int n = lx_strlen(data);
	u8 *u = packet + 20;
	set(u, 2, from_port);
	set(u + 2, 2, to_port);
	set(u + 4, 2, 8 + n);
	lx_memcpy(u + 8, data, n);
	return make(17, from, to, 8 + n);
}

static int make_tcp(int from_port, int to_port, unsigned seq, unsigned ack, int flags,
		    const char *data)
{
	int n = lx_strlen(data);
	u8 *t = packet + 20;
	lx_memset(t, 0, 20);
	set(t, 2, from_port);
	set(t + 2, 2, to_port);
	set(t + 4, 4, seq);
	set(t + 8, 4, ack);
	t[12] = 0x50;
	t[13] = flags;
	set(t + 14, 2, 4096);
	lx_memcpy(t + 20, data, n);
	return make(6, THERE, HERE, 20 + n);
}

/* Reads one packet (waiting up to 5 s for it) and says what it is. Ports
 * and numbers the kernel chose are not printed. */
static i64 take(const char *what, i64 fd)
{
	lx_memset(packet, 0, 128);
	i64 n = readable(fd) ? sys3(SYS_read, fd, packet, sizeof packet) : -11;
	const u8 *p = packet, *t = packet + 20;
	put(what);
	put(" = ");
	put_ret(n);
	if (n >= 28 && p[0] == 0x45) {
		int size = n - 20;
		put(get(p + 2, 2) == n ? " IPv4 " : " IPv4 of another length ");
		put_addr(p + 12);
		put(" > ");
		put_addr(p + 16);
		put(", ttl ");
		put_dec(p[8]);
		if (add_up(p, 20, 0) != 0xffff)
			put(", bad header sum");
		if (p[9] == 17) {
			put(", UDP to ");
			put_dec(get(t + 2, 2));
			put(" ");
			put_quoted((const char *)t + 8, size - 8 < 40 ? size - 8 : 40);
			if (get(t + 6, 2) && segment_sum(p, size) != 0xffff)
				put(", bad sum");
		} else if (p[9] == 6) {
			put(", TCP to ");
			put_dec(get(t + 2, 2));
			static const char *const names[] = { " FIN", " SYN", " RST", " PSH", " ACK" };
			for (int i = 0; i < 5; i++)
				if (t[13] >> i & 1)
					put(names[i]);
			int head = (t[12] >> 4) * 4;
			if (size > head) {
				put(" ");
				put_quoted((const char *)t + head, size - head);
			}
			if (segment_sum(p, size) != 0xffff)
				put(", bad sum");
		} else if (p[9] == 1) {
			put(", ICMP type ");
			put_dec(t[0]);
			put(" code ");
			put_dec(t[1]);
			if (add_up(t, size, 0) != 0xffff)
				put(", bad sum");
		}
	}
	end_line();
	return n;
}

static void before(i64 fd)
{
	unsigned features = 0;
	struct ifreq_ r;
	say_text("-- open, and no interface yet");
	say_ret("read", sys3(SYS_read, fd, packet, 100));
	say_ret("write", sys3(SYS_write, fd, packet, 100));
	say_poll("poll", fd, 0);
	say_ret("TUNGETIFF", sys3(SYS_ioctl, fd, GETIFF, &r));
	say_ret("TUNGETFEATURES", sys3(SYS_ioctl, fd, GETFEATURES, &features));
	say_ret("  has IFF_TUN and IFF_NO_PI", (features & (TUN | NO_PI)) == (TUN | NO_PI));
	say_ret("lseek", sys3(SYS_lseek, fd, 0, 1));
	say_ret("TUNSETIFF, no structure", sys3(SYS_ioctl, fd, SETIFF, 8));
	say_ret("TUNSETIFF, neither TUN nor TAP", attach(fd, "gala0", NO_PI, &r));
	say_ret("TUNSETIFF, a name with a slash", attach(fd, "a/b", TUN | NO_PI, &r));
	say_ret("TUNSETIFF, the name of another kind", attach(fd, "lo", TUN | NO_PI, &r));
}

static void made(i64 fd)
{
	struct ifreq_ r;
	say_text("-- made");
	say_ret("TUNSETIFF gala%d", attach(fd, "gala%d", TUN | NO_PI, &r));
	say_read("  name", lx_strlen(r.name), r.name);
	say_ret("TUNSETIFF again", attach(fd, "gala5", TUN | NO_PI, &r));
	i64 other = open_tun(0);
	say_ret("another takes the same", attach(other, "gala0", TUN | NO_PI, &r));
	say_ret("another takes gala%d", attach(other, "gala%d", TUN | NO_PI, &r));
	say_read("  name", lx_strlen(r.name), r.name);
	sys1(SYS_close, other);
	say_if_int("closed, it is gone", net, GIFFLAGS, "gala1");
	lx_memset(&r, 0, sizeof r);
	say_ret("TUNGETIFF", sys3(SYS_ioctl, fd, GETIFF, &r));
	say_read("  name", lx_strlen(r.name), r.name);
	say_hex("  flags", r.u.flags & (TUN | NO_PI));
	say_if_flags("flags", net, "gala0");
	say_if_addr("address", net, GIFADDR, "gala0");
	say_if_addr("mask", net, GIFNETMASK, "gala0");
	say_if_int("MTU", net, GIFMTU, "gala0");
	say_if_int("queue", net, GIFTXQLEN, "gala0");
	r = ifr_of("gala0");
	sys3(SYS_ioctl, net, GIFHWADDR, &r);
	say("hardware's kind", (unsigned short)r.u.flags);
	r = ifr_of("gala0");
	say_ret("number", sys3(SYS_ioctl, net, GIFINDEX, &r));
	say_ret("  after lo's", r.u.value > 1);
	say_poll("poll", fd, 0);
	say_ret("read", sys3(SYS_read, fd, packet, 100));
	int n = make_udp(THERE, 4000, HERE, 4001, "early");
	say_ret("write while it is down", sys3(SYS_write, fd, packet, n));
}

static void configured(i64 fd)
{
	i64 s = udp(0);
	say_text("-- its address");
	say_ret("mask before an address", set_addr(net, SIFNETMASK, "gala0", MASK));
	say_ret("address", set_addr(net, SIFADDR, "gala0", HERE));
	say_if_addr("  address", net, GIFADDR, "gala0");
	say_if_addr("  mask", net, GIFNETMASK, "gala0");
	say_ret("mask with a hole", set_addr(net, SIFNETMASK, "gala0", 0xff00ff00));
	say_ret("mask", set_addr(net, SIFNETMASK, "gala0", MASK));
	say_if_addr("  mask", net, GIFNETMASK, "gala0");
	say_ret("MTU 20", set_int(net, SIFMTU, "gala0", 20));
	say_ret("MTU 70000", set_int(net, SIFMTU, "gala0", 70000));
	say_ret("MTU 1400", set_int(net, SIFMTU, "gala0", 1400));
	say_if_int("  MTU", net, GIFMTU, "gala0");
	say_ret("send while it is down", send_to(s, "down", 4, THERE, 4000));
	say_ret("up", set_int(net, SIFFLAGS, "gala0", UP | RUNNING));
	say_if_flags("  flags", net, "gala0");
	say_poll("poll", fd, 0);
	say_ret("read", sys3(SYS_read, fd, packet, 100));
	sys1(SYS_close, s);
}

static void datagrams(i64 fd)
{
	char buf[64];
	say_text("-- datagrams");
	i64 s = udp(0);
	say_ret("send", send_to(s, "hello", 5, THERE, 4000));
	take("the packet", fd);
	int port = get(packet + 20, 2);
	struct in_name n = own_name(s);
	say_ret("  from the socket's port", port == port_of(&n));
	int len = make_udp(THERE, 4000, HERE, port, "hello yourself");
	say_ret("the answer", sys3(SYS_write, fd, packet, len));
	say_ret("it can be read", readable(s));
	unsigned size = sizeof n;
	lx_memset(&n, 0, sizeof n);
	say_read("recvfrom", SYS6(SYS_recvfrom, s, buf, 64, 0, &n, &size), buf);
	put("  from ");
	put_addr(n.addr);
	put(" ");
	put_dec(port_of(&n));
	end_line();
	say_ret("as long as the MTU", send_to(s, packet, 1400 - 28, THERE, 4000));
	say_ret("  read", sys3(SYS_read, fd, packet, sizeof packet));
	send_to(s, "the first", 9, THERE, 4000);
	send_to(s, "the second", 10, THERE, 4000);
	readable(fd);
	say_ret("read 30 bytes of a packet", sys3(SYS_read, fd, packet, 30));
	take("the next is whole", fd);
	struct {
		void *base;
		u64 len;
	} iov[2] = { { packet, 20 }, { packet + 20, 1000 } };
	send_to(s, "in pieces", 9, THERE, 4000);
	send_to(s, "another", 7, THERE, 4000);
	readable(fd);
	say_ret("readv takes one", sys3(SYS_readv, fd, iov, 2));
	say_read("  its data", 9, (char *)packet + 28);
	take("the next", fd);
	len = make_udp(THERE, 4000, HERE, port, "gathered");
	iov[1].len = len - 20;
	say_ret("writev", sys3(SYS_writev, fd, iov, 2));
	readable(s);
	say_read("recv", sys3(SYS_read, s, buf, 64), buf);
	say_ret("read with nothing there", sys3(SYS_read, fd, packet, 100));

	say_text("-- to itself");
	i64 a = udp(0), b = udp(NONBLOCK);
	say_ret("bind its address", bind_to(b, HERE, 0));
	n = own_name(b);
	say_ret("send to it", send_to(a, "to myself", 9, HERE, port_of(&n)));
	say_ret("it can be read", readable(b));
	say_read("recv", sys3(SYS_read, b, buf, 64), buf);
	say_ret("no packet for it", sys3(SYS_read, fd, packet, 100));
	sys1(SYS_close, a);
	sys1(SYS_close, b);
	sys1(SYS_close, s);
}

static void answers(i64 fd)
{
	say_text("-- the system's answers");
	u8 *p = packet + 20;
	lx_memset(p, 0, 8);
	p[0] = 8;
	set(p + 4, 2, 0x1234);
	set(p + 6, 2, 7);
	lx_memcpy(p + 8, "abcdefgh", 8);
	int n = make(1, THERE, HERE, 16);
	say_ret("a ping", sys3(SYS_write, fd, packet, n));
	lx_memset(packet, 0, 64);
	take("  the answer is there at once", fd);
	say_ret("  for the same ping", get(p + 4, 2) == 0x1234 && get(p + 6, 2) == 7);
	say_read("  its data", 8, (char *)p + 8);
	n = make_udp(THERE, 4000, HERE, 4999, "anyone?");
	say_ret("a port nobody has", sys3(SYS_write, fd, packet, n));
	take("  the answer", fd);
	n = make_tcp(4000, 4999, 1, 0, 2, "");
	say_ret("a connection nobody takes", sys3(SYS_write, fd, packet, n));
	take("  the answer", fd);
	n = make_udp(THERE, 4000, 0x0a4d0009, 4999, "not you");
	say_ret("a packet for somebody else", sys3(SYS_write, fd, packet, n));
	say_ret("  no answer", sys3(SYS_read, fd, packet, 100));
	n = make_udp(THERE, 4000, HERE, 4999, "broken");
	packet[10] ^= 1;
	say_ret("a packet with a bad sum", sys3(SYS_write, fd, packet, n));
	say_ret("  no answer", sys3(SYS_read, fd, packet, 100));
	say_ret("no packet", sys3(SYS_write, fd, packet, 0));
	lx_memset(packet, 0x50, 40);
	say_ret("neither IPv4 nor IPv6", sys3(SYS_write, fd, packet, 40));
	packet[0] = 0x45;
	say_ret("one byte of IPv4", sys3(SYS_write, fd, packet, 1));
	say_ret("from nowhere", sys3(SYS_write, fd, 8, 40));
}

static void connection(i64 fd)
{
	char buf[64];
	say_text("-- a connection");
	i64 l = sys3(SYS_socket, INET, STREAM, 0);
	say_ret("bind", bind_to(l, HERE, 5000));
	say_ret("listen", sys2(SYS_listen, l, 1));
	int n = make_tcp(4000, 5000, 100, 0, 2, "");
	say_ret("SYN", sys3(SYS_write, fd, packet, n));
	take("  answered", fd);
	unsigned theirs = get(packet + 24, 4) + 1;
	say("  acknowledges", get(packet + 28, 4));
	int mss = 0;
	for (int i = 40; i < 20 + (packet[32] >> 4) * 4 && packet[i];) {
		if (packet[i] == 2)
			mss = get(packet + i + 2, 2);
		i += packet[i] == 1 ? 1 : packet[i + 1];
	}
	say("  largest segment", mss);
	n = make_tcp(4000, 5000, 101, theirs, 0x10, "");
	sys3(SYS_write, fd, packet, n);
	i64 c = sys3(SYS_accept, l, 0, 0);
	say_ok("accept", c);
	n = make_tcp(4000, 5000, 101, theirs, 0x18, "question");
	sys3(SYS_write, fd, packet, n);
	say_read("  read", sys3(SYS_read, c, buf, 64), buf);
	say_ret("  write", sys3(SYS_write, c, "answer", 6));
	do { /* the acknowledgement, alone or with the answer */
		if (!readable(fd))
			break;
		n = sys3(SYS_read, fd, packet, sizeof packet);
	} while (n == 20 + (packet[32] >> 4) * 4);
	say_read("  the packet's data", 6, (char *)packet + n - 6);
	n = make_tcp(4000, 5000, 109, theirs + 6, 0x14, "");
	say_ret("RST", sys3(SYS_write, fd, packet, n));
	sys1(SYS_close, c);
	sys1(SYS_close, l);
}

static void full(i64 fd)
{
	say_text("-- nobody reads");
	i64 s = udp(0);
	int sent = 0, got = 0, in_order = 1;
	for (u8 i = 0; sent < 600; sent++, i++)
		if (send_to(s, &i, 1, THERE, 4000) != 1)
			break;
	say("sent", sent);
	while (sys3(SYS_read, fd, packet, sizeof packet) == 29)
		in_order &= packet[28] == (u8)got++;
	/* Linux's ring keeps up to 15 places of packets read before. */
	say_ret("  485 to 500 of them wait", got >= 485 && got <= 500);
	say_ret("  the first ones, in order", in_order);
	send_to(s, "after", 5, THERE, 4000);
	take("then it goes on", fd);
	sys1(SYS_close, s);
}

static i64 late;

static void send_late(int sig)
{
	(void)sig;
	send_to(late, "late", 4, THERE, 4000);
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

static void waiting(i64 fd)
{
	say_text("-- waiting");
	late = udp(0);
	set_action(14, send_late, 0x10000000 /* SA_RESTART */, 0);
	sys3(SYS_fcntl, fd, 4 /* F_SETFL */, 0);
	alarm_in(30);
	say_ret("read until one comes", sys3(SYS_read, fd, packet, 100));
	say_read("  its data", 4, (char *)packet + 28);
	alarm_in(30);
	struct lx_pollfd p = { fd, EV_IN, 0 };
	i64 r;
	while ((r = sys3(SYS_poll, &p, 1, 5000)) == -4)
		;
	say_ret("poll until one comes", r);
	sys3(SYS_read, fd, packet, 100);
	struct {
		unsigned events;
		u64 data;
	} LX_EPOLL_PACKED e = { EV_IN | 0x80000000u /* EPOLLET */, 7 };
	i64 ep = sys1(SYS_epoll_create1, 0);
	say_ret("epoll", sys4(SYS_epoll_ctl, ep, 1, fd, &e));
	say_ret("  nothing yet", sys4(SYS_epoll_wait, ep, &e, 1, 0));
	send_to(late, "one", 3, THERE, 4000);
	say_ret("  one came", sys4(SYS_epoll_wait, ep, &e, 1, 5000));
	say_ret("  nothing new", sys4(SYS_epoll_wait, ep, &e, 1, 0));
	send_to(late, "two", 3, THERE, 4000);
	say_ret("  another came", sys4(SYS_epoll_wait, ep, &e, 1, 5000));
	sys3(SYS_read, fd, packet, 100);
	sys3(SYS_read, fd, packet, 100);
	sys1(SYS_close, ep);
	set_action(14, only_wake, 0, 0);
	alarm_in(30);
	say_ret("read, and a signal", sys3(SYS_read, fd, packet, 100));
	sys3(SYS_fcntl, fd, 4, NONBLOCK);
	sys1(SYS_close, late);
}

static void down(i64 fd)
{
	i64 s = udp(0);
	say_text("-- down and up");
	send_to(s, "waits", 5, THERE, 4000);
	say_ret("down", set_int(net, SIFFLAGS, "gala0", 0));
	say_if_flags("  flags", net, "gala0");
	say_if_addr("  address", net, GIFADDR, "gala0");
	say_ret("  send", send_to(s, "x", 1, THERE, 4000));
	int n = make_udp(THERE, 4000, HERE, 4999, "x");
	say_ret("  write", sys3(SYS_write, fd, packet, n));
	say_ret("up", set_int(net, SIFFLAGS, "gala0", UP));
	say_ret("  send", send_to(s, "again", 5, THERE, 4000));
	say_text("-- another address");
	say_ret("address", set_addr(net, SIFADDR, "gala0", 0x0a4e0001));
	say_if_addr("  address", net, GIFADDR, "gala0");
	say_if_addr("  mask", net, GIFNETMASK, "gala0");
	set_addr(net, SIFNETMASK, "gala0", MASK);
	while (sys3(SYS_read, fd, packet, 100) > 0)
		;
	say_ret("send to the old net", send_to(s, "x", 1, THERE, 4000));
	say_ret("send to the new one", send_to(s, "new", 3, 0x0a4e0002, 4000));
	take("  the packet", fd);
	say_ret("no address", set_addr(net, SIFADDR, "gala0", 0));
	say_if_addr("  address", net, GIFADDR, "gala0");
	say_ret("send", send_to(s, "x", 1, 0x0a4e0002, 4000));
	sys1(SYS_close, s);
}

/* Without IFF_NO_PI four bytes stand before each packet. */
static void with_head(void)
{
	struct ifreq_ r;
	say_text("-- four bytes before each packet");
	i64 fd = open_tun(NONBLOCK), s = udp(0);
	say_ret("TUNSETIFF", attach(fd, "galap", TUN, &r));
	set_addr(net, SIFADDR, "galap", HERE);
	set_addr(net, SIFNETMASK, "galap", MASK);
	set_int(net, SIFFLAGS, "galap", UP);
	send_to(s, "headed", 6, THERE, 4000);
	readable(fd);
	say_ret("read", sys3(SYS_read, fd, packet, 100));
	say_hex("  the four bytes", get(packet, 4));
	say_hex("  then IPv4", packet[4]);
	send_to(s, "headed", 6, THERE, 4000);
	readable(fd);
	say_ret("read 20 bytes of one", sys3(SYS_read, fd, packet, 20));
	say_hex("  the four bytes", get(packet, 4));
	send_to(s, "headed", 6, THERE, 4000);
	readable(fd);
	say_ret("read 3 bytes of one", sys3(SYS_read, fd, packet, 3));
	lx_memset(packet, 0, 4);
	say_ret("write 3 bytes", sys3(SYS_write, fd, packet, 3));
	struct in_name n = own_name(s);
	int len = make_udp(THERE, 4000, HERE, port_of(&n), "headed too");
	u8 head[4] = { 0, 0, 8, 0 };
	char buf[32];
	struct {
		void *base;
		u64 len;
	} iov[2] = { { head, 4 }, { packet, len } };
	say_ret("write", sys3(SYS_writev, fd, iov, 2));
	readable(s);
	say_read("recv", sys3(SYS_read, s, buf, 32), buf);
	sys1(SYS_close, fd);
	sys1(SYS_close, s);
}

/* Two at once: each network's packets come by its own, and a socket kept
 * to one stays there. */
static void two(void)
{
	struct ifreq_ r;
	say_text("-- two");
	i64 a = open_tun(NONBLOCK), b = open_tun(NONBLOCK), s = udp(0);
	attach(a, "gala0", TUN | NO_PI, &r);
	attach(b, "gala1", TUN | NO_PI, &r);
	set_addr(net, SIFADDR, "gala0", HERE);
	set_addr(net, SIFNETMASK, "gala0", MASK);
	set_int(net, SIFFLAGS, "gala0", UP);
	set_addr(net, SIFADDR, "gala1", 0x0a4e0001);
	set_addr(net, SIFNETMASK, "gala1", MASK);
	set_int(net, SIFFLAGS, "gala1", UP);
	send_to(s, "for 0", 5, THERE, 4000);
	send_to(s, "for 1", 5, 0x0a4e0002, 4000);
	take("the first's", a);
	take("the second's", b);
	say_ret("nothing more", sys3(SYS_read, a, packet, 100));
	say_ret("SO_BINDTODEVICE gala0",
		sys5(SYS_setsockopt, s, SOL, SO_BINDTODEVICE_, "gala0", 6));
	struct in_name n = own_name(s);
	int len = make_udp(0x0a4e0002, 4000, 0x0a4e0001, port_of(&n), "by the second");
	sys3(SYS_write, b, packet, len);
	len = make_udp(THERE, 4000, HERE, port_of(&n), "by the first");
	sys3(SYS_write, a, packet, len);
	char buf[32];
	readable(s);
	say_read("only the first's comes", sys3(SYS_read, s, buf, 32), buf);
	say_ret("  nothing more", SYS6(SYS_recvfrom, s, buf, 32, DONTWAIT, 0, 0));
	sys1(SYS_close, a);
	sys1(SYS_close, b);
	sys1(SYS_close, s);
}

static void end(i64 fd)
{
	struct ifreq_ r;
	say_text("-- its end");
	set_addr(net, SIFADDR, "gala0", HERE);
	set_addr(net, SIFNETMASK, "gala0", MASK);
	i64 s = udp(0), t = udp(0);
	say_ret("bind its address", bind_to(s, HERE, 0));
	i64 two = sys1(SYS_dup, fd);
	sys1(SYS_close, fd);
	say_ret("one of two closed, send", send_to(s, "still", 5, THERE, 4000));
	take("  the packet", two);
	sys1(SYS_close, two);
	say_if_int("the last closed: flags", net, GIFFLAGS, "gala0");
	say_ret("  send", send_to(t, "x", 1, THERE, 4000));
	fd = open_tun(NONBLOCK);
	say_ret("made anew", attach(fd, "gala0", TUN | NO_PI, &r));
	say_if_addr("  address", net, GIFADDR, "gala0");
	say_if_int("  MTU", net, GIFMTU, "gala0");
	sys1(SYS_close, fd);
	sys1(SYS_close, s);
	sys1(SYS_close, t);
}

int main(void)
{
	lx_init();
	net = udp(0);
	i64 fd = open_tun(NONBLOCK);
	say_ok("open", fd);
	before(fd);
	made(fd);
	configured(fd);
	datagrams(fd);
	answers(fd);
	connection(fd);
	full(fd);
	waiting(fd);
	down(fd);
	end(fd);
	with_head();
	two();
	say_text("tun_test: ok");
	exit_group(0);
}
