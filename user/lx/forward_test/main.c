/* forward_test: packets that come in by one network interface and leave by
 * another, as uid 0: the switches under /proc/sys/net/ipv4, what becomes of
 * a packet on the way (its time to live, one that is too long, one that
 * goes nowhere, a broken one), and an interface that shares its address
 * with what is behind the others (source NAT): UDP, TCP, pings, ICMP
 * errors and packets in pieces there and back, and what nobody asked for.
 *
 * The program is both ends: whatever is behind "in0", "aux0" and "out0"
 * (TUN interfaces) is packets it writes and reads.
 *
 * Gala shares an address by a file of its own (share_address). On Linux
 * that is not there, and netfilter's rules do it, made before by root in a
 * network of its own (unshare -n):
 *   iptables -t nat -A POSTROUTING -o out0 -j MASQUERADE
 *   iptables -A FORWARD -i out0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
 *   iptables -A FORWARD -i out0 -j DROP
 *   iptables -t mangle -A FORWARD -o out0 -p tcp --tcp-flags SYN,RST SYN \
 *            -j TCPMSS --clamp-mss-to-pmtu
 *   the same with -i out0
 *   echo 1 > /proc/sys/net/ipv4/conf/default/rp_filter
 * on a kernel without IPv6, or with it off in that network.
 *
 * "forward_test speed [packets]" prints no transcript: it has UDP packets
 * forwarded through the shared address, and back, and says how many a
 * second. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include "../common/net.h"
#include "../common/packet.h"

#define DIR "/proc/sys/net/ipv4/"
#define IN 0x0a010001u   /* 10.1.0.1: in0, 1400 bytes */
#define PHONE 0x0a010002u
#define OTHER 0x0a010003u
#define AUX 0x0a020001u  /* 10.2.0.1: aux0, 1000 bytes, which does not share */
#define BEYOND 0x0a020002u
#define OUT 0xc0000202u  /* 192.0.2.2: out0, 1500 bytes */
#define WEB 0xc0000201u
#define LAPTOP 0xc0000203u
#define NOWHERE 0xcb007109u /* 203.0.113.9 */
#define CREATE_TRUNC 01101 /* O_WRONLY | O_CREAT | O_TRUNC */

static i64 in, aux, out;
static int hide_port; /* ports and numbers that the kernel chose */
/* What the system itself says: its "whole only" and kind of service are
 * its own affair here (Gala's stack says and quotes others than Linux). */
static int from_system;

static i64 tun(const char *name, unsigned addr, int mtu)
{
	struct ifreq_ r;
	i64 fd = open_tun(NONBLOCK), s = udp(0);
	if (attach(fd, name, TUN | NO_PI, &r) != 0)
		say_ret(name, -1);
	set_addr(s, SIFADDR, name, addr);
	set_addr(s, SIFNETMASK, name, 0xffffff00u);
	set_int(s, SIFMTU, name, mtu);
	set_int(s, SIFFLAGS, name, UP);
	sys1(SYS_close, s);
	return fd;
}

static i64 write_file(const char *path, const char *text)
{
	i64 fd = sys3(SYS_open, path, CREATE_TRUNC, 0644);
	if (fd < 0)
		return fd;
	i64 r = sys3(SYS_write, fd, text, lx_strlen(text));
	sys1(SYS_close, fd);
	return r;
}

static void show(const char *path)
{
	char buf[16];
	i64 fd = sys3(SYS_open, path, 0, 0);
	i64 n = fd < 0 ? fd : sys3(SYS_read, fd, buf, sizeof buf);
	say_read(path + sizeof DIR - 1, n, buf);
	sys1(SYS_close, fd);
}

static void show_all(void)
{
	show(DIR "ip_forward");
	show(DIR "conf/all/forwarding");
	show(DIR "conf/default/forwarding");
	show(DIR "conf/lo/forwarding");
	show(DIR "conf/in0/forwarding");
}

static void switches(void)
{
	char buf[16];
	say_text("-- the switches");
	show_all();
	say_ret("ip_forward on", write_file(DIR "ip_forward", "1\n"));
	show_all();
	say_ret("in0 off", write_file(DIR "conf/in0/forwarding", "0"));
	show(DIR "ip_forward");
	show(DIR "conf/in0/forwarding");
	say_ret("ip_forward on again", write_file(DIR "ip_forward", "1"));
	show(DIR "conf/in0/forwarding");
	say_ret("all off", write_file(DIR "conf/all/forwarding", "0\n"));
	show_all();
	say_ret("default on", write_file(DIR "conf/default/forwarding", "1\n"));
	show(DIR "ip_forward");
	i64 fd = tun("new0", 0x0a030001, 1500);
	show(DIR "conf/new0/forwarding");
	show(DIR "conf/in0/forwarding");
	sys1(SYS_close, fd);
	show(DIR "conf/new0/forwarding");
	say_ret("default off", write_file(DIR "conf/default/forwarding", "0\n"));
	say_ret("not a number", write_file(DIR "ip_forward", "x\n"));
	say_ret("a number and more", write_file(DIR "ip_forward", "1x\n"));
	say_ret("blanks", write_file(DIR "ip_forward", " 0 \n"));
	show(DIR "ip_forward");
	fd = sys3(SYS_open, DIR "ip_forward", RDWR, 0);
	say_read("read one byte", sys3(SYS_read, fd, buf, 1), buf);
	say_ret("  the rest", sys3(SYS_read, fd, buf, sizeof buf));
	say_ret("  back to the start", sys3(SYS_lseek, fd, 0, 0));
	say_read("  and again", sys3(SYS_read, fd, buf, sizeof buf), buf);
	say_ret("  write nothing", sys3(SYS_write, fd, "", 0));
	sys1(SYS_close, fd);
	fd = sys3(SYS_open, DIR "ip_forward", 0, 0);
	say_ret("write one open for reading", sys3(SYS_write, fd, "1", 1));
	sys1(SYS_close, fd);
	say_ret("access to read and write", sys2(SYS_access, DIR "ip_forward", 6));
	say_ret("  to run", sys2(SYS_access, DIR "ip_forward", 1));
}

/* One IPv4 packet in `p`, of which `n` bytes are there. */
static void tell(const u8 *p, int n, int quoted)
{
	const u8 *t = p + 20;
	int size = n - 20;
	put_addr(p + 12);
	put(" > ");
	put_addr(p + 16);
	put(", ttl ");
	put_dec(p[8]);
	if (p[1] && !from_system) {
		put(", tos ");
		put_hex(p[1]);
	}
	if (get(p + 2, 2) != (unsigned)n && !quoted) {
		put(", another length ");
		put_dec(get(p + 2, 2));
	}
	if (add_up(p, 20, 0) != 0xffff)
		put(", bad header sum");
	unsigned pieces = get(p + 6, 2);
	if (pieces & 0x4000 && !from_system)
		put(", whole only");
	if (pieces & 0x3fff) {
		put(", piece at ");
		put_dec((pieces & 0x1fff) * 8);
		if (pieces & 0x2000)
			put(" of more");
		if (pieces & 0x1fff)
			return;
	}
	int whole = !quoted && !(pieces & 0x3fff);
	if (p[9] == 17 || p[9] == 6) {
		put(p[9] == 17 ? ", UDP " : ", TCP ");
		for (int i = 0; i < 2; i++) {
			if (i)
				put(" > ");
			int port = get(t + 2 * i, 2);
			if (hide_port && (i == 0 ? get(p + 12, 4) : get(p + 16, 4)) == OUT)
				put("?");
			else
				put_dec(port);
		}
	}
	if (p[9] == 17 && !quoted) {
		put(" ");
		if (size - 8 > 40)
			put("...");
		else
			put_quoted((const char *)t + 8, size - 8);
		if (!get(t + 6, 2))
			put(", no sum");
		else if (whole && segment_sum(p, size) != 0xffff)
			put(", bad sum");
	} else if (p[9] == 6 && !quoted) {
		static const char *const names[] = { " FIN", " SYN", " RST", " PSH", " ACK" };
		for (int i = 0; i < 5; i++)
			if (t[13] >> i & 1)
				put(names[i]);
		int head = (t[12] >> 4) * 4;
		if (head > 20 && t[20] == 2) {
			put(" mss ");
			put_dec(get(t + 22, 2));
		}
		if (size > head) {
			put(" ");
			put_quoted((const char *)t + head, size - head);
		}
		if (segment_sum(p, size) != 0xffff)
			put(", bad sum");
	} else if (p[9] == 1) {
		put(", ICMP ");
		put_dec(t[0]);
		put(" ");
		put_dec(t[1]);
		if (!quoted && add_up(t, size, 0) != 0xffff)
			put(", bad sum");
		if (t[0] == 0 || t[0] == 8) {
			put(" number ");
			if (hide_port && (get(p + 12, 4) == OUT || get(p + 16, 4) == OUT))
				put("?");
			else
				put_dec(get(t + 4, 2));
		} else if (!quoted) {
			if (t[0] == 3 && t[1] == 4) {
				put(" mtu ");
				put_dec(get(t + 6, 2));
			}
			put(", about ");
			put_dec(size - 8);
			put(" bytes [");
			tell(t + 8, size - 8, 1);
			put("]");
		}
	}
}

/* Takes what came to `fd`, waiting for it, and tells it. */
static i64 came(const char *what, i64 fd)
{
	lx_memset(packet, 0, 128);
	i64 n = readable(fd) ? sys3(SYS_read, fd, packet, sizeof packet) : -11;
	put(what);
	put(" = ");
	put_ret(n);
	if (n >= 20) {
		put(" ");
		tell(packet, n, 0);
	}
	end_line();
	return n;
}

/* Nothing is at any interface, 50 ms later either. */
static void nothing(const char *what)
{
	struct lx_pollfd p[3] = { { in, EV_IN, 0 }, { aux, EV_IN, 0 }, { out, EV_IN, 0 } };
	say_ret(what, sys3(SYS_poll, p, 3, 50));
	for (int i = 0; i < 3; i++)
		if (p[i].revents)
			came("  but", p[i].fd);
}

static void send(i64 fd, int n)
{
	i64 r = sys3(SYS_write, fd, packet, n);
	if (r != n)
		say_ret("  write", r);
}

static void seal(void)
{
	set(packet + 10, 2, 0);
	set(packet + 10, 2, ~add_up(packet, (packet[0] & 15) * 4, 0));
}

/* `n` bytes of data in a UDP packet. */
static int long_udp(unsigned from, int from_port, unsigned to, int to_port, int n)
{
	u8 *u = packet + 20;
	set(u, 2, from_port);
	set(u + 2, 2, to_port);
	set(u + 4, 2, 8 + n);
	for (int i = 0; i < n; i++)
		u[8 + i] = i * 7;
	return make(17, from, to, 8 + n);
}

static int echo(int type, unsigned from, unsigned to, int number)
{
	u8 *t = packet + 20;
	t[0] = type;
	t[1] = 0;
	set(t + 4, 2, number);
	set(t + 6, 2, 1);
	lx_memcpy(t + 8, "ping", 4);
	return make(1, from, to, 12);
}

static int segment(unsigned from, int from_port, unsigned to, int to_port, int flags, int mss,
		   const char *data)
{
	int n = lx_strlen(data), head = mss ? 24 : 20;
	u8 *t = packet + 20;
	lx_memset(t, 0, 24);
	set(t, 2, from_port);
	set(t + 2, 2, to_port);
	set(t + 4, 4, from == PHONE ? 1001 - (flags >> 1 & 1) : 5001 - (flags >> 1 & 1));
	if (flags & 16)
		set(t + 8, 4, from == PHONE ? 5001 : 1001);
	t[12] = head << 2;
	t[13] = flags;
	set(t + 14, 2, 8192);
	if (mss)
		set(t + 20, 4, 0x02040000 | mss);
	lx_memcpy(t + head, data, n);
	return make(6, from, to, head + n);
}

/* An ICMP error from `from` to `to` about the packet that was just taken. */
static int error_about(unsigned from, unsigned to, int type, int code, int mtu)
{
	u8 quoted[28], *t = packet + 20;
	lx_memcpy(quoted, packet, 28);
	t[0] = type;
	t[1] = code;
	set(t + 4, 4, mtu);
	lx_memcpy(t + 8, quoted, 28);
	return make(1, from, to, 36);
}

static void off(void)
{
	say_text("-- forwarding off");
	send(in, make_udp(PHONE, 4000, BEYOND, 53, "off"));
	nothing("nothing comes");
}

static void plain(void)
{
	say_text("-- forwarding on");
	write_file(DIR "ip_forward", "1");
	send(in, make_udp(PHONE, 4000, BEYOND, 53, "there"));
	came("there", aux);
	send(aux, make_udp(BEYOND, 53, PHONE, 4000, "back"));
	came("back", in);
	send(in, echo(8, PHONE, BEYOND, 7));
	came("a ping", aux);
	send(in, segment(PHONE, 4000, BEYOND, 80, 2, 1460, ""));
	came("a SYN, as it is", aux);
	say_text("-- the time to live");
	int n = make_udp(PHONE, 4000, BEYOND, 53, "one hop");
	packet[8] = 1;
	seal();
	send(in, n);
	came("1", in);
	n = make_udp(PHONE, 4000, BEYOND, 53, "two hops");
	packet[8] = 2;
	seal();
	send(in, n);
	came("2", aux);
	say_text("-- to nowhere");
	send(in, make_udp(PHONE, 4000, NOWHERE, 53, "where"));
	came("no route", in);
	n = error_about(PHONE, NOWHERE, 3, 1, 0);
	send(in, n);
	nothing("an ICMP error gets none");
	say_text("-- too long");
	n = long_udp(PHONE, 4000, BEYOND, 53, 1300);
	packet[6] = 0x40;
	seal();
	send(in, n);
	came("whole only", in);
	send(in, long_udp(PHONE, 4000, BEYOND, 53, 1300));
	came("in pieces", aux);
	int whole = 1;
	for (int i = 28; i < 996; i++)
		whole &= packet[i] == (u8)((i - 28) * 7);
	came("  the next", aux);
	for (int i = 20; i < 352; i++)
		whole &= packet[i] == (u8)((i - 20 + 968) * 7);
	say_ret("  the data is the same", whole);
	say_text("-- not sent on");
	n = make_udp(PHONE, 4000, BEYOND, 53, "broken");
	packet[11] ^= 1;
	send(in, n);
	nothing("a bad header sum");
	n = make_udp(PHONE, 4000, BEYOND, 53, "short");
	send(in, n - 3);
	nothing("shorter than it says");
	send(in, make_udp(BEYOND, 4000, WEB, 53, "strange"));
	nothing("from an address of another side");
	send(in, make_udp(AUX, 4000, BEYOND, 53, "gala's"));
	nothing("from the system's own address");
	send(in, make_udp(PHONE, 4000, 0x0a0200ff, 53, "all"));
	nothing("to everybody behind aux0");
	send(in, make_udp(PHONE, 4000, 0xe0000105, 53, "group"));
	nothing("to a group");
	send(in, make_udp(PHONE, 4000, IN, 4999, "hello"));
	from_system = 1;
	came("to the system itself", in);
	from_system = 0;
}

static void shared(void)
{
	int n;
	say_text("-- a shared address");
	send(in, make_udp(PHONE, 40000, WEB, 53, "ask"));
	came("UDP out", out);
	send(out, make_udp(WEB, 53, OUT, 40000, "answer"));
	came("  back", in);
	n = make_udp(PHONE, 40000, WEB, 53, "no sum");
	set(packet + 26, 2, 0);
	send(in, n);
	came("  without a sum", out);
	send(in, make_udp(PHONE, 40000, LAPTOP, 53, "also"));
	came("  to another", out);
	send(in, echo(8, PHONE, WEB, 20000));
	came("ping out", out);
	send(out, echo(0, WEB, OUT, 20000));
	came("  back", in);
	send(in, segment(PHONE, 40001, WEB, 80, 2, 1460, ""));
	came("SYN out", out);
	send(out, segment(WEB, 80, OUT, 40001, 0x12, 1460, ""));
	came("  back", in);
	send(in, segment(PHONE, 40001, WEB, 80, 0x10, 0, ""));
	came("  acknowledged", out);
	send(in, segment(PHONE, 40001, WEB, 80, 0x18, 0, "GET /"));
	came("  asked", out);
	send(out, segment(WEB, 80, OUT, 40001, 0x18, 0, "page"));
	came("  answered", in);

	say_text("-- two with the same port");
	hide_port = 1;
	send(in, make_udp(OTHER, 40000, WEB, 53, "me too"));
	came("the other's", out);
	int port = get(packet + 20, 2);
	say_ret("  under another port", port != 40000 && port >= 1024);
	send(out, make_udp(WEB, 53, OUT, port, "for the other"));
	came("  back", in);
	hide_port = 0;
	send(out, make_udp(WEB, 53, OUT, 40000, "for the first"));
	came("  the first's", in);

	say_text("-- ICMP errors");
	send(in, make_udp(PHONE, 40000, WEB, 53, "refused"));
	came("out", out);
	send(out, error_about(WEB, OUT, 3, 3, 0));
	came("  no such port", in);
	send(in, make_udp(PHONE, 40000, WEB, 53, "far"));
	came("out", out);
	send(out, error_about(LAPTOP, OUT, 11, 0, 0));
	came("  a router's, time exceeded", in);
	send(in, segment(PHONE, 40001, WEB, 80, 0x10, 0, "long"));
	came("out", out);
	send(out, error_about(LAPTOP, OUT, 3, 4, 1280));
	came("  too long", in);
	send(in, echo(8, PHONE, WEB, 20000));
	came("out", out);
	send(out, error_about(WEB, OUT, 3, 1, 0));
	came("  no such host", in);
	send(out, make_udp(WEB, 53, OUT, 40000, "closed by now"));
	came("in", in);
	send(in, error_about(PHONE, WEB, 3, 3, 0));
	came("  no such port", out);

	say_text("-- in pieces");
	n = long_udp(PHONE, 40000, WEB, 53, 1200);
	static u8 whole[1400];
	lx_memcpy(whole, packet, n);
	for (int way = 0; way < 2; way++) {
		if (way) {
			n = long_udp(WEB, 53, OUT, 40000, 1200);
			lx_memcpy(whole, packet, n);
		}
		for (int i = 0; i < 2; i++) {
			int from = i * 800, size = i ? n - 820 : 800;
			lx_memcpy(packet, whole, 20);
			lx_memcpy(packet + 20, whole + 20 + from, size);
			set(packet + 2, 2, 20 + size);
			set(packet + 6, 2, from / 8 | (i ? 0 : 0x2000));
			seal();
			send(way ? out : in, 20 + size);
		}
		came(way ? "back" : "out", way ? in : out);
		lx_memcpy(whole + 20, packet + 20, 800);
		came("  the rest", way ? in : out);
		lx_memcpy(whole + 820, packet + 20, n - 820);
		lx_memcpy(whole + 12, packet + 12, 8);
		say_ret("  its sum is right", segment_sum(whole, n - 20) == 0xffff);
	}

	say_text("-- from outside, unasked");
	send(out, make_udp(WEB, 53, PHONE, 40000, "straight in"));
	nothing("to the address inside");
	send(out, segment(LAPTOP, 80, PHONE, 40001, 2, 0, ""));
	nothing("a SYN");
	send(out, make_udp(LAPTOP, 54, OUT, 40000, "another's port"));
	from_system = 1;
	came("to the shared address", out);
	send(out, echo(8, WEB, OUT, 5));
	came("a ping to it", out);
	from_system = 0;
	n = make_udp(OUT, 40000, WEB, 99, "never sent");
	send(out, error_about(WEB, OUT, 3, 3, 0));
	nothing("an error about nothing");
}

static void speed(int packets, int size)
{
	i64 from = now_ns(1);
	int there = 0, back = 0;
	for (int i = 0; i < packets; i++) {
		int n = long_udp(PHONE, 40000 + i % 1000, WEB, 53, size);
		sys3(SYS_write, in, packet, n);
		there += sys3(SYS_read, out, packet, sizeof packet) == n;
		int port = get(packet + 20, 2);
		n = long_udp(WEB, 53, OUT, port, size);
		sys3(SYS_write, out, packet, n);
		back += sys3(SYS_read, in, packet, sizeof packet) == n;
	}
	i64 took = now_ns(1) - from;
	put("UDP of ");
	put_dec(size);
	put(" bytes: ");
	put_dec(there);
	put(" out and ");
	put_dec(back);
	put(" back in ");
	put_dec(took / 1000000);
	put(" ms, ");
	put_dec((there + back) * 1000000000LL / took);
	put(" packets a second");
	end_line();
}

int main(int argc, char **argv)
{
	lx_init();
	int fast = argc > 1 && argv[1][0] == 's';
	write_file(DIR "ip_forward", "0");
	in = tun("in0", IN, 1400);
	aux = tun("aux0", AUX, 1000);
	out = tun("out0", OUT, 1500);
	if (fast) {
		write_file(DIR "ip_forward", "1");
		sys3(SYS_open, DIR "conf/out0/share_address", 0, 0);
		write_file(DIR "conf/out0/share_address", "1");
		speed(200000, 32);
		speed(200000, 1300);
		exit_group(0);
	}
	switches();
	off();
	plain();
	write_file(DIR "conf/out0/share_address", "1");
	shared();
	say_text("-- off again");
	write_file(DIR "ip_forward", "0");
	send(in, make_udp(PHONE, 40000, WEB, 53, "off"));
	nothing("nothing comes");
	say_text("forward_test: ok");
	exit_group(0);
}
