/* What the network tests share (udp_test, netif_test, tun_test): IPv4
 * addresses, datagram sockets, `struct ifreq` and its requests, and
 * poll's answers in words. Needs more.h. */
#ifndef LX_NET_H
#define LX_NET_H

#define SYS6(n, a, b, c, d, e, f) \
	sys6(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))

enum { INET = 2, INET6 = 10, STREAM = 1, DGRAM = 2, NONBLOCK = 04000 };
enum { SOL = 1, SO_TYPE_ = 3, SO_RCVTIMEO_ = 20, SO_BINDTODEVICE_ = 25 };
enum { PEEK = 2, DONTWAIT = 0x40, TRUNC = 0x20 };
enum { EV_IN = 1, EV_OUT = 4, EV_ERR = 8, EV_HUP = 16, EV_RDNORM = 0x40, EV_WRNORM = 0x100 };

struct in_name {
	unsigned short family;
	unsigned char port[2];
	unsigned char addr[4];
	unsigned char zero[8];
};

struct lx_pollfd {
	int fd;
	short events, revents;
};

static struct in_name name_of(unsigned addr, int port)
{
	struct in_name a;
	lx_memset(&a, 0, sizeof a);
	a.family = INET;
	a.port[0] = port >> 8;
	a.port[1] = port;
	for (int i = 0; i < 4; i++)
		a.addr[i] = addr >> (24 - 8 * i);
	return a;
}

static int port_of(const struct in_name *a)
{
	return a->port[0] << 8 | a->port[1];
}

static void put_addr(const unsigned char *a)
{
	for (int i = 0; i < 4; i++) {
		if (i)
			put_char('.');
		put_dec(a[i]);
	}
}

static i64 udp(int flags)
{
	return sys3(SYS_socket, INET, DGRAM | flags, 0);
}

static i64 bind_to(i64 s, unsigned addr, int port)
{
	struct in_name a = name_of(addr, port);
	return sys3(SYS_bind, s, &a, sizeof a);
}

static i64 connect_to(i64 s, unsigned addr, int port)
{
	struct in_name a = name_of(addr, port);
	return sys3(SYS_connect, s, &a, sizeof a);
}

static i64 send_to(i64 s, const void *data, u64 n, unsigned addr, int port)
{
	struct in_name a = name_of(addr, port);
	return SYS6(SYS_sendto, s, data, n, 0, &a, sizeof a);
}

static struct in_name own_name(i64 s)
{
	struct in_name a;
	unsigned len = sizeof a;
	lx_memset(&a, 0, sizeof a);
	sys3(SYS_getsockname, s, &a, &len);
	return a;
}

/* "name = r, revents IN OUT ...": what poll says of `fd`. */
static void say_poll(const char *name, i64 fd, int timeout)
{
	static const struct {
		int bit;
		const char *name;
	} bits[] = { { EV_IN, " IN" }, { EV_OUT, " OUT" }, { EV_ERR, " ERR" }, { EV_HUP, " HUP" },
		     { EV_RDNORM, " RDNORM" }, { EV_WRNORM, " WRNORM" } };
	struct lx_pollfd p = { fd, EV_IN | EV_OUT | EV_RDNORM | EV_WRNORM, 0 };
	i64 r = sys3(SYS_poll, &p, 1, timeout);
	put(name);
	put(" = ");
	put_ret(r);
	put(", revents");
	for (unsigned i = 0; i < sizeof bits / sizeof *bits; i++)
		if (p.revents & bits[i].bit)
			put(bits[i].name);
	if (!p.revents)
		put(" none");
	end_line();
}

/* Waits up to 5 s until `fd` can be read: whether it can. */
static int readable(i64 fd)
{
	struct lx_pollfd p = { fd, EV_IN, 0 };
	return sys3(SYS_poll, &p, 1, 5000) == 1 && p.revents & EV_IN;
}

/* struct ifreq: an interface's name, and what is asked or told of it. */
struct ifreq_ {
	char name[16];
	union {
		struct in_name addr;
		short flags;
		int value;
		unsigned char raw[24];
	} u;
};

enum {
	GIFNAME = 0x8910,
	GIFCONF = 0x8912,
	GIFFLAGS = 0x8913,
	SIFFLAGS = 0x8914,
	GIFADDR = 0x8915,
	SIFADDR = 0x8916,
	GIFNETMASK = 0x891b,
	SIFNETMASK = 0x891c,
	GIFMTU = 0x8921,
	SIFMTU = 0x8922,
	GIFHWADDR = 0x8927,
	GIFINDEX = 0x8933,
	GIFTXQLEN = 0x8942,
};
enum { UP = 1, LOOPBACK = 8, POINTOPOINT = 0x10, RUNNING = 0x40, NOARP = 0x80, MULTICAST = 0x1000 };

static struct ifreq_ ifr_of(const char *name)
{
	struct ifreq_ r;
	lx_memset(&r, 0, sizeof r);
	lx_memcpy(r.name, name, lx_strlen(name));
	return r;
}

static i64 set_int(i64 s, u64 request, const char *name, int value)
{
	struct ifreq_ r = ifr_of(name);
	r.u.value = value;
	return sys3(SYS_ioctl, s, request, &r);
}

static i64 set_addr(i64 s, u64 request, const char *name, unsigned addr)
{
	struct ifreq_ r = ifr_of(name);
	r.u.addr = name_of(addr, 0);
	return sys3(SYS_ioctl, s, request, &r);
}

static void say_if_addr(const char *what, i64 s, u64 request, const char *name)
{
	struct ifreq_ r = ifr_of(name);
	i64 e = sys3(SYS_ioctl, s, request, &r);
	put(what);
	put(" = ");
	put_ret(e);
	if (e == 0) {
		put(" family ");
		put_dec(r.u.addr.family);
		put(" ");
		put_addr(r.u.addr.addr);
	}
	end_line();
}

static void say_if_int(const char *what, i64 s, u64 request, const char *name)
{
	struct ifreq_ r = ifr_of(name);
	i64 e = sys3(SYS_ioctl, s, request, &r);
	put(what);
	put(" = ");
	put_ret(e);
	if (e == 0) {
		put(" ");
		put_dec(r.u.value);
	}
	end_line();
}

static void say_if_flags(const char *what, i64 s, const char *name)
{
	static const struct {
		int bit;
		const char *name;
	} bits[] = { { UP, " UP" }, { LOOPBACK, " LOOPBACK" }, { POINTOPOINT, " POINTOPOINT" },
		     { RUNNING, " RUNNING" }, { NOARP, " NOARP" }, { MULTICAST, " MULTICAST" } };
	struct ifreq_ r = ifr_of(name);
	i64 e = sys3(SYS_ioctl, s, GIFFLAGS, &r);
	put(what);
	put(" = ");
	put_ret(e);
	for (unsigned i = 0; e == 0 && i < sizeof bits / sizeof *bits; i++)
		if (r.u.flags & bits[i].bit)
			put(bits[i].name);
	end_line();
}

#endif
