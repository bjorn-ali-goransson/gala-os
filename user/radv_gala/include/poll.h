/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * poll() as Mesa's util/libsync.h uses it (sync_wait on a sync file).
 * gala's sync files are handles that are not waitable (ARCHITECTURE "The
 * NT side: `\Device\Gpu0` and GalaGpu": a wait goes through SYNCOBJ_WAIT
 * on the imported handle), so poll fails with ENOSYS and a `radv_gala:`
 * line; RADV waits on sync objects. */
#ifndef GALA_POLL_H
#define GALA_POLL_H

#ifdef __cplusplus
extern "C" {
#endif

#define POLLIN 0x001
#define POLLPRI 0x002
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLNVAL 0x020

struct pollfd {
   int fd;
   short events;
   short revents;
};
typedef unsigned long nfds_t;

int gala_poll(struct pollfd *fds, nfds_t nfds, int timeout);
#define poll gala_poll

#ifdef __cplusplus
}
#endif

#endif
