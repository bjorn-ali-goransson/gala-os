/* What the tests of TUN interfaces share (tun_test, forward_test): opening
 * and making one, and IPv4 packets made and summed by hand in `packet`.
 * Needs net.h. */
#ifndef LX_PACKET_H
#define LX_PACKET_H

#define SETIFF 0x400454caUL
enum { TUN = 1, NO_PI = 0x1000 };
#define RDWR 2

typedef unsigned char u8;
static u8 packet[70000];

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

#endif
