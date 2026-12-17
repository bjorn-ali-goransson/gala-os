/* serial_test: a serial port as a Linux program reaches it, through the
 * raw system calls: open(2) of /dev/ttyS1 (or the device named by the
 * first argument: /dev/ttyUSB0, /dev/ttyACM0), its termios (TCGETS,
 * TCSETS, TCSETSW, TCSETSF and the termios2 forms with a BOTHER speed),
 * raw mode (cfmakeraw's flags), VMIN and VTIME, canonical mode, the data
 * bits, parity and stop bits, CRTSCTS, the modem lines (TIOCMGET,
 * TIOCMSET, TIOCMBIS, TIOCMBIC), TCFLSH, FIONREAD/TIOCINQ, TIOCOUTQ,
 * TIOCSBRK and TIOCCBRK, tcdrain (TCSBRK with an argument), IXON and
 * IXOFF with tcflow (TCXONC), poll(2) and
 * select(2) readiness, O_NONBLOCK, and the settings kept from one open
 * to the next.
 *
 * The far end of the port is xtask's serial peer, which answers each
 * line it receives (up to its \n) with the same line in upper case: what
 * the test reads back proves both directions at the settings in effect.
 *
 * The expectations are termios(3), tty_ioctl(4), ioctl_tty(2) (TIOCM_*,
 * TCFLSH, TIOCINQ, TIOCSBRK), poll(2) and the defaults stty(1) shows for
 * a serial port that nothing has set (9600 baud, cs8 cread hupcl clocal,
 * icrnl ixon, opost onlcr, isig icanon iexten echo echoe echok echoctl
 * echoke). Real Linux cannot record this transcript without a port and
 * a peer (lx_expect.rs NOT_RECORDED): the scenarios lx_serial (the
 * 16550, /dev/ttyS1) and lx_usb_serial (QEMU's FTDI, /dev/ttyUSB0) check
 * it. Nothing timed is printed: waits are checked against bounds. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"
#include <fcntl.h>
#include <sys/stat.h>

#define TCGETS 0x5401
#define TCSETS 0x5402
#define TCSETSW 0x5403
#define TCSETSF 0x5404
#define TCSBRK 0x5409
#define TCFLSH 0x540B
#define TIOCOUTQ 0x5411
#define TIOCGWINSZ 0x5413
#define TIOCMGET 0x5415
#define TIOCMBIS 0x5416
#define TIOCMBIC 0x5417
#define TIOCMSET 0x5418
#define FIONREAD 0x541B
#define TIOCINQ FIONREAD
#define TIOCSBRK 0x5427
#define TIOCCBRK 0x5428
#define TCXONC 0x540A
#define TIOCGPTN 0x80045430
#define TCGETS2 0x802c542a
#define TCSETS2 0x402c542b

#define TCOOFF 0
#define TCOON 1
#define TCIOFF 2
#define TCION 3

#define TIOCM_DTR 0x002
#define TIOCM_RTS 0x004

/* Linux's struct termios (TCGETS/TCSETS; not musl's larger one), and
 * struct termios2 (TCGETS2/TCSETS2). */
struct kterm {
	unsigned iflag, oflag, cflag, lflag;
	unsigned char line;
	unsigned char cc[19];
};

struct kterm2 {
	struct kterm t;
	unsigned ispeed, ospeed;
};

#define IGNBRK_ 0000001
#define BRKINT_ 0000002
#define PARMRK_ 0000010
#define ISTRIP_ 0000040
#define INLCR_ 0000100
#define IGNCR_ 0000200
#define ICRNL_ 0000400
#define IXON_ 0002000
#define IXOFF_ 0010000
#define OPOST_ 0000001
#define CBAUD_ 0010017
#define BOTHER_ 0010000
#define B9600_ 0000015
#define B19200_ 0000016
#define B57600_ 0010001
#define B115200_ 0010002
#define CSIZE_ 0000060
#define CS7_ 0000040
#define CS8_ 0000060
#define CSTOPB_ 0000100
#define CREAD_ 0000200
#define PARENB_ 0000400
#define PARODD_ 0001000
#define HUPCL_ 0002000
#define CLOCAL_ 0004000
#define CRTSCTS_ 020000000000u
#define ISIG_ 0000001
#define ICANON_ 0000002
#define ECHO_ 0000010
#define ECHONL_ 0000100
#define IEXTEN_ 0100000
#define VTIME_ 5
#define VMIN_ 6

static int fd = -1;

static void say_term(const char *name, struct kterm *t)
{
	put(name);
	put(": iflag ");
	put_hex(t->iflag);
	put(", oflag ");
	put_hex(t->oflag);
	put(", cflag ");
	put_hex(t->cflag);
	put(", lflag ");
	put_hex(t->lflag);
	put(", line ");
	put_dec(t->line);
	end_line();
	put(name);
	put(": c_cc");
	for (int i = 0; i < 19; i++) {
		put(" ");
		put_dec(t->cc[i]);
	}
	end_line();
}

static i64 poll_in(int ms)
{
	struct {
		int fd;
		short events, revents;
	} p = { fd, 1 /* POLLIN */, 0 };
	i64 r = sys3(SYS_poll, &p, 1, ms);
	return r > 0 ? p.revents : r;
}

/* Reads until a \n came (or 3 s of quiet). */
static i64 read_line(char *buf, i64 size)
{
	i64 n = 0;
	while (n < size) {
		if (poll_in(3000) <= 0)
			break;
		i64 r = sys3(SYS_read, fd, buf + n, size - n);
		if (r <= 0)
			break;
		n += r;
		if (buf[n - 1] == '\n')
			break;
	}
	return n;
}

static void say_answer(const char *name, const char *line)
{
	char buf[128];
	i64 w = write_str(fd, line);
	say(name, w);
	i64 n = read_line(buf, sizeof buf);
	put("  answer = ");
	put_quoted(buf, n);
	end_line();
}

static int get(struct kterm *t)
{
	return sys3(SYS_ioctl, fd, TCGETS, t);
}

static int lines(void)
{
	int m = -1;
	if (sys3(SYS_ioctl, fd, TIOCMGET, &m) != 0)
		return -1;
	return m;
}

static void say_lines(const char *name)
{
	int m = lines();
	put(name);
	put(": DTR ");
	put(m & TIOCM_DTR ? "on" : "off");
	put(", RTS ");
	put(m & TIOCM_RTS ? "on" : "off");
	end_line();
}

/* Waits up to 3 s for FIONREAD to reach `want`. */
static int queued_reaches(int want)
{
	for (int i = 0; i < 300; i++) {
		int n = -1;
		sys3(SYS_ioctl, fd, FIONREAD, &n);
		if (n >= want)
			return n;
		sleep_ms(10);
	}
	int n = -1;
	sys3(SYS_ioctl, fd, FIONREAD, &n);
	return n;
}

static void raw(struct kterm *t)
{
	t->iflag &= ~(IGNBRK_ | BRKINT_ | PARMRK_ | ISTRIP_ | INLCR_ | IGNCR_ | ICRNL_ | IXON_);
	t->oflag &= ~OPOST_;
	t->lflag &= ~(ECHO_ | ECHONL_ | ICANON_ | ISIG_ | IEXTEN_);
	t->cflag &= ~(CSIZE_ | PARENB_);
	t->cflag |= CS8_;
	t->cc[VMIN_] = 1;
	t->cc[VTIME_] = 0;
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "/dev/ttyS1";
	struct kterm t, t0;
	struct kterm2 t2;
	struct stat st;
	char buf[128];
	lx_init();
	sys1(SYS_alarm, 30); /* a hang ends as "killed by 14" */

	say_text("-- open");
	say_ret("open(/dev/ttyACM9)", sys4(SYS_openat, AT_FDCWD, "/dev/ttyACM9", O_RDWR | O_NOCTTY, 0));
	fd = sys4(SYS_openat, AT_FDCWD, path, O_RDWR | O_NOCTTY | O_NONBLOCK, 0);
	if (fd < 0) {
		say_ret("open(the port, O_RDWR|O_NOCTTY|O_NONBLOCK)", fd);
		lx_exit(1);
	}
	say_ok("open(the port, O_RDWR|O_NOCTTY|O_NONBLOCK)", fd);
	say_ret("fstat", sys2(SYS_fstat, fd, &st));
	say_bool("  a character device", S_ISCHR(st.st_mode));
	struct {
		unsigned short row, col, x, y;
	} ws;
	say_ret("TIOCGWINSZ (isatty)", sys3(SYS_ioctl, fd, TIOCGWINSZ, &ws));
	say_ret("TIOCGPTN (not a pty)", sys3(SYS_ioctl, fd, TIOCGPTN, buf));
	say_ret("read with nothing there (O_NONBLOCK)", sys3(SYS_read, fd, buf, sizeof buf));
	say_ret("fcntl(F_SETFL, O_RDWR) (blocking from here)", sys3(SYS_fcntl, fd, F_SETFL, O_RDWR));

	say_text("-- a port nothing has set");
	say_ret("TCGETS", get(&t0));
	say_term("termios", &t0);
	say("  speed code", t0.cflag & CBAUD_);
	say_ret("TCGETS2", sys3(SYS_ioctl, fd, TCGETS2, &t2));
	say("  c_ospeed", t2.ospeed);
	say("  c_ispeed", t2.ispeed);
	say_lines("lines after the open");

	say_text("-- raw, 115200 8N1");
	t = t0;
	raw(&t);
	t.cflag = (t.cflag & ~CBAUD_) | B115200_;
	say_ret("TCSETSF(raw, B115200)", sys3(SYS_ioctl, fd, TCSETSF, &t));
	struct kterm back;
	get(&back);
	say_bool("  TCGETS gives it back", lx_memeq(&back, &t, sizeof t));
	say_ret("TCGETS2", sys3(SYS_ioctl, fd, TCGETS2, &t2));
	say("  c_ospeed", t2.ospeed);
	say_answer("write(\"gala lx serial ping\\n\")", "gala lx serial ping\n");
	int n = -1;
	say_ret("FIONREAD after the answer", sys3(SYS_ioctl, fd, FIONREAD, &n));
	say("  bytes", n);
	say_ret("TIOCOUTQ", sys3(SYS_ioctl, fd, TIOCOUTQ, &n));
	say("  bytes", n);

	say_text("-- the modem lines");
	say_ret("TIOCMGET", sys3(SYS_ioctl, fd, TIOCMGET, &n));
	int m = TIOCM_DTR;
	say_ret("TIOCMBIC(DTR)", sys3(SYS_ioctl, fd, TIOCMBIC, &m));
	say_lines("  now");
	say_ret("TIOCMBIS(DTR)", sys3(SYS_ioctl, fd, TIOCMBIS, &m));
	say_lines("  now");
	m = TIOCM_DTR;
	say_ret("TIOCMSET(DTR)", sys3(SYS_ioctl, fd, TIOCMSET, &m));
	say_lines("  now");
	m = TIOCM_DTR | TIOCM_RTS;
	say_ret("TIOCMSET(DTR|RTS)", sys3(SYS_ioctl, fd, TIOCMSET, &m));
	say_lines("  now");

	say_text("-- readiness");
	say("poll(POLLIN, 0) with nothing there", poll_in(0));
	write_str(fd, "p2\n");
	say("poll(POLLIN, 3000) once the answer comes", poll_in(3000));
	say("FIONREAD reaches 3", queued_reaches(3));
	n = -1;
	say_ret("TIOCINQ", sys3(SYS_ioctl, fd, TIOCINQ, &n));
	say("  bytes", n);
	say_ret("TCFLSH(TCIFLUSH)", sys3(SYS_ioctl, fd, TCFLSH, 0));
	n = -1;
	sys3(SYS_ioctl, fd, FIONREAD, &n);
	say("  FIONREAD after it", n);
	say("poll(POLLIN, 0) after it", poll_in(0));
	{
		u64 rd[16] = { 0 }, wr[16] = { 0 };
		rd[fd / 64] |= 1UL << (fd % 64);
		wr[fd / 64] |= 1UL << (fd % 64);
		struct lx_tv {
			i64 s, us;
		} zero = { 0, 0 };
		say("select(read, write, 0 s): ready", sys5(SYS_select, fd + 1, rd, wr, 0, &zero));
		say_bool("  writable", (wr[fd / 64] >> (fd % 64)) & 1);
		say_bool("  readable", (rd[fd / 64] >> (fd % 64)) & 1);
	}
	say_ret("TCFLSH(3) (not a queue)", sys3(SYS_ioctl, fd, TCFLSH, 3));

	say_text("-- VMIN and VTIME");
	t.cc[VMIN_] = 0;
	t.cc[VTIME_] = 2;
	say_ret("TCSETS(VMIN 0, VTIME 2)", sys3(SYS_ioctl, fd, TCSETS, &t));
	i64 t_start = now_ns(1 /* CLOCK_MONOTONIC */);
	say_ret("read with nothing there", sys3(SYS_read, fd, buf, sizeof buf));
	i64 waited = (now_ns(1 /* CLOCK_MONOTONIC */) - t_start) / 1000000;
	say_bool("  waited 0.15 to 1 s", waited >= 150 && waited < 1000);
	t.cc[VTIME_] = 0;
	say_ret("TCSETS(VMIN 0, VTIME 0)", sys3(SYS_ioctl, fd, TCSETS, &t));
	t_start = now_ns(1 /* CLOCK_MONOTONIC */);
	say_ret("read with nothing there", sys3(SYS_read, fd, buf, sizeof buf));
	waited = (now_ns(1 /* CLOCK_MONOTONIC */) - t_start) / 1000000;
	say_bool("  returned within 0.1 s", waited < 100);
	t.cc[VMIN_] = 6;
	say_ret("TCSETS(VMIN 6, VTIME 0)", sys3(SYS_ioctl, fd, TCSETS, &t));
	write_str(fd, "vmin\n");
	write_str(fd, "x\n");
	i64 r = sys3(SYS_read, fd, buf, 6);
	say_read("read(6) waits for 6 bytes", r, buf);
	t.cc[VMIN_] = 1;
	sys3(SYS_ioctl, fd, TCSETS, &t);
	r = read_line(buf, sizeof buf);
	say_read("  and the rest", r, buf);

	say_text("-- canonical mode");
	struct kterm c = t;
	c.lflag |= ICANON_;
	c.iflag |= ICRNL_;
	say_ret("TCSETSW(ICANON, no echo)", sys3(SYS_ioctl, fd, TCSETSW, &c));
	write_str(fd, "line one\nline two\n");
	r = sys3(SYS_read, fd, buf, sizeof buf);
	say_read("read", r, buf);
	r = sys3(SYS_read, fd, buf, sizeof buf);
	say_read("read", r, buf);
	say_ret("TCSETSF(raw again)", sys3(SYS_ioctl, fd, TCSETSF, &t));

	say_text("-- the line");
	struct kterm l = t;
	l.cflag = (l.cflag & ~(CBAUD_ | CSIZE_)) | B19200_ | CS7_ | PARENB_ | CSTOPB_;
	say_ret("TCSETSW(19200 7E2)", sys3(SYS_ioctl, fd, TCSETSW, &l));
	get(&back);
	say_bool("  TCGETS gives it back", lx_memeq(&back, &l, sizeof l));
	say_answer("write(\"seven\\n\")", "seven\n");
	l.cflag = (l.cflag & ~(CSIZE_ | CSTOPB_)) | CS8_ | PARODD_;
	say_ret("TCSETSW(19200 8O1)", sys3(SYS_ioctl, fd, TCSETSW, &l));
	say_answer("write(\"odd\\n\")", "odd\n");
	l.cflag |= CRTSCTS_;
	say_ret("TCSETSW(CRTSCTS)", sys3(SYS_ioctl, fd, TCSETSW, &l));
	get(&back);
	say_bool("  TCGETS has CRTSCTS", (back.cflag & CRTSCTS_) != 0);
	say_ret("TCSETSW(back to raw 115200 8N1)", sys3(SYS_ioctl, fd, TCSETSW, &t));
	sys3(SYS_ioctl, fd, TCGETS2, &t2);
	t2.t.cflag = (t2.t.cflag & ~CBAUD_) | BOTHER_;
	t2.ospeed = t2.ispeed = 57600;
	say_ret("TCSETS2(BOTHER 57600)", sys3(SYS_ioctl, fd, TCSETS2, &t2));
	get(&back);
	say_bool("  TCGETS has B57600", (back.cflag & CBAUD_) == B57600_);
	say_answer("write(\"bother\\n\")", "bother\n");
	say_ret("TCSETSW(back to 115200)", sys3(SYS_ioctl, fd, TCSETSW, &t));

	say_text("-- XON/XOFF");
	/* The peer answers "@xoff" with an XOFF before the line and "@xon"
	 * with an XOFF and an XON inside it: under IXON both are the
	 * output's start and stop, not input (termios(3)), and output
	 * stopped by the XOFF goes on after tcflow(TCOON). It answers
	 * "@flow" with the XOFF and XON it was sent since its last answer. */
	struct kterm x = t;
	x.iflag |= IXON_;
	say_ret("TCSETSW(IXON)", sys3(SYS_ioctl, fd, TCSETSW, &x));
	get(&back);
	say_bool("  TCGETS has IXON", (back.iflag & IXON_) != 0);
	say_answer("write(\"@xoff\\n\")", "@xoff\n");
	say_ret("TCXONC(TCOON)", sys3(SYS_ioctl, fd, TCXONC, TCOON));
	say_answer("write(\"after\\n\")", "after\n");
	say_answer("write(\"@xon\\n\")", "@xon\n");
	say_answer("write(\"still\\n\")", "still\n");
	say_ret("TCXONC(TCOOFF)", sys3(SYS_ioctl, fd, TCXONC, TCOOFF));
	say_ret("TCXONC(TCOON)", sys3(SYS_ioctl, fd, TCXONC, TCOON));
	say_ret("TCXONC(TCIOFF)", sys3(SYS_ioctl, fd, TCXONC, TCIOFF));
	say_ret("TCXONC(TCION)", sys3(SYS_ioctl, fd, TCXONC, TCION));
	say_answer("write(\"@flow\\n\")", "@flow\n");
	say_ret("TCXONC(4) (no such action)", sys3(SYS_ioctl, fd, TCXONC, 4));
	x.iflag |= IXOFF_;
	say_ret("TCSETSW(IXON|IXOFF)", sys3(SYS_ioctl, fd, TCSETSW, &x));
	say_answer("write(\"both\\n\")", "both\n");
	say_ret("TCSETSW(back to raw)", sys3(SYS_ioctl, fd, TCSETSW, &t));

	say_text("-- break and drain");
	say_ret("TIOCSBRK", sys3(SYS_ioctl, fd, TIOCSBRK, 0));
	say_ret("TIOCCBRK", sys3(SYS_ioctl, fd, TIOCCBRK, 0));
	write_str(fd, "drained\n");
	say_ret("TCSBRK(1) (tcdrain)", sys3(SYS_ioctl, fd, TCSBRK, 1));
	r = read_line(buf, sizeof buf);
	say_read("  the answer", r, buf);

	say_text("-- closed and opened again");
	say_ret("close", sys1(SYS_close, fd));
	fd = sys4(SYS_openat, AT_FDCWD, path, O_RDWR | O_NOCTTY, 0);
	say_ok("open(the port)", fd);
	get(&back);
	say_bool("  the settings are kept", lx_memeq(&back, &t, sizeof t));
	say_lines("  lines");
	say_answer("write(\"again\\n\")", "again\n");
	say_ret("close", sys1(SYS_close, fd));
	say_text("serial_test: ok");
	return 0;
}
