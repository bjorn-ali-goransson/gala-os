/* netif_test: network interfaces as an ordinary user (uid not 0) sees
 * them, through the requests of netdevice(7) on a socket: the loopback
 * interface's name, number, flags, address and mask, the list, and what
 * is refused, making an interface with /dev/net/tun among it. tun_test
 * is the privileged half.
 *
 * Recorded as an ordinary user who may open /dev/net/tun (mode 0666, as
 * udev and gala make it). lo's MTU is not printed: it is the system's. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include "../common/net.h"

int main(void)
{
	lx_init();
	say_text("-- lo");
	i64 s = udp(0), t = sys3(SYS_socket, INET, STREAM, 0);
	struct ifreq_ r = ifr_of("lo");
	say_if_flags("flags", s, "lo");
	say_if_int("index", s, GIFINDEX, "lo");
	say_if_addr("address", s, GIFADDR, "lo");
	say_if_addr("mask", s, GIFNETMASK, "lo");
	say_if_addr("address, asked on a TCP socket", t, GIFADDR, "lo");
	say_ret("MTU", sys3(SYS_ioctl, s, GIFMTU, &r));
	say_ret("  at least 1500", r.u.value >= 1500);
	say_ret("hardware", sys3(SYS_ioctl, s, GIFHWADDR, &r));
	say("  its kind", r.u.flags);
	lx_memset(&r, 0, sizeof r);
	r.u.value = 1;
	say_ret("the name of number 1", sys3(SYS_ioctl, s, GIFNAME, &r));
	say_read("  name", lx_strlen(r.name), r.name);
	r.u.value = 99999;
	say_ret("the name of number 99999", sys3(SYS_ioctl, s, GIFNAME, &r));

	say_text("-- the list");
	static struct ifreq_ list[64];
	struct {
		int len;
		void *list;
	} conf = { sizeof list, 0 };
	say_ret("how long", sys3(SYS_ioctl, s, GIFCONF, &conf));
	int whole = conf.len;
	say_ret("  some", whole > 0 && whole % sizeof *list == 0);
	conf.len = sizeof list;
	conf.list = list;
	say_ret("the list", sys3(SYS_ioctl, s, GIFCONF, &conf));
	say_ret("  as long", conf.len == whole);
	for (unsigned i = 0; i < conf.len / sizeof *list; i++)
		if (lx_streq(list[i].name, "lo")) {
			put("  lo has ");
			put_addr(list[i].u.addr.addr);
			end_line();
		}

	say_text("-- refused");
	say_if_int("no such interface: flags", s, GIFFLAGS, "nowhere0");
	say_if_int("no such interface: index", s, GIFINDEX, "nowhere0");
	say_if_addr("no such interface: address", s, GIFADDR, "nowhere0");
	say_if_int("no such interface: MTU", s, GIFMTU, "nowhere0");
	say_ret("no structure", sys3(SYS_ioctl, s, GIFFLAGS, 8));
	say_ret("set an address", set_addr(s, SIFADDR, "lo", 0x7f000001));
	say_ret("set a mask", set_addr(s, SIFNETMASK, "lo", 0xff000000));
	say_ret("set an MTU", set_int(s, SIFMTU, "lo", 1500));
	say_ret("set flags", set_int(s, SIFFLAGS, "lo", UP));
	say_ret("set an address of no interface", set_addr(s, SIFADDR, "nowhere0", 0x0a000001));
	say_ret("set flags of no interface", set_int(s, SIFFLAGS, "nowhere0", UP));

	say_text("-- an interface of one's own");
	i64 f = sys3(SYS_open, "/dev/net/tun", 2, 0);
	say_ok("open", f);
	r = ifr_of("gala0");
	r.u.flags = 0x1001;
	say_ret("make one", sys3(SYS_ioctl, f, 0x400454ca, &r));
	say_if_int("it is not there", s, GIFFLAGS, "gala0");
	say_text("netif_test: ok");
	exit_group(0);
}
