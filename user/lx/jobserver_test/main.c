/* jobserver_test: several processes reading one pipe at once, as GNU
 * make's jobserver does (each sub-make reads one-byte tokens from a pipe
 * all of them share). pipe(7): a read takes the bytes it returns out of
 * the pipe, so every byte written reaches exactly one reader, whatever
 * the number of readers and however their reads interleave.
 *
 * Each round forks WORKERS readers of one pipe. Each reads `size` bytes
 * at a time until end of file and forwards what it got, in one write of
 * at most PIPE_BUF bytes (atomic), to a results pipe. The parent writes
 * TOKENS bytes (byte i is i % 256) a few at a time, closes its write
 * end, waits for the workers and counts what came back: each value must
 * have come back exactly TOKENS / 256 times. What a reader got and in
 * which order depends on timing, so only the totals are printed. */
#define _GNU_SOURCE
#include "../common/lx.h"
#include "../common/more.h"

#define WORKERS 4
#define TOKENS 8192

static int worker(int in, int out, int size)
{
	char buf[64];
	for (;;) {
		i64 n = sys3(SYS_read, in, buf, size);
		if (n == 0)
			return 0;
		if (n < 0)
			return 1;
		if (sys3(SYS_write, out, buf, n) != n)
			return 2;
	}
}

static void round_of(const char *name, int size, int burst)
{
	int tokens[2], results[2];
	i64 pids[WORKERS];
	static unsigned counts[256];
	static char buf[4096];
	say_text(name);
	if (sys2(SYS_pipe2, tokens, 0) != 0 || sys2(SYS_pipe2, results, 0) != 0) {
		say_text("pipe2 failed");
		return;
	}
	for (int w = 0; w < WORKERS; w++) {
		i64 pid = lx_fork();
		if (pid == 0) {
			sys1(SYS_close, tokens[1]);
			sys1(SYS_close, results[0]);
			sys1(SYS_exit_group, worker(tokens[0], results[1], size));
		}
		pids[w] = pid;
	}
	sys1(SYS_close, tokens[0]);
	sys1(SYS_close, results[1]);
	/* The results pipe (64 KiB) holds all TOKENS bytes: no worker
	 * blocks on it while the parent is still writing. */
	int written = 0;
	while (written < TOKENS) {
		char chunk[16];
		int n = TOKENS - written < burst ? TOKENS - written : burst;
		for (int i = 0; i < n; i++)
			chunk[i] = (char)((written + i) & 0xff);
		i64 r = sys3(SYS_write, tokens[1], chunk, n);
		if (r <= 0)
			break;
		written += (int)r;
	}
	sys1(SYS_close, tokens[1]);
	say("  bytes written", written);
	int exited = 0;
	for (int w = 0; w < WORKERS; w++)
		if (wait_for(pids[w], 0) == 0)
			exited++;
	say("  workers that exited 0", exited);
	for (int i = 0; i < 256; i++)
		counts[i] = 0;
	int got = 0;
	for (;;) {
		i64 n = sys3(SYS_read, results[0], buf, sizeof buf);
		if (n <= 0)
			break;
		for (i64 i = 0; i < n; i++)
			counts[(unsigned char)buf[i]]++;
		got += (int)n;
	}
	sys1(SYS_close, results[0]);
	say("  bytes the workers read", got);
	int once = 1;
	for (int i = 0; i < 256; i++)
		if (counts[i] != TOKENS / 256)
			once = 0;
	say_bool("  each byte read by exactly one worker", once);
}

int main(void)
{
	lx_init();
	round_of("-- one-byte reads, one-byte writes (make's jobserver)", 1, 1);
	round_of("-- one-byte reads, writes of 5", 1, 5);
	round_of("-- reads of up to 64 bytes, writes of 16", 64, 16);
	say_text("jobserver_test: ok");
	return 0;
}
