/* SPDX-License-Identifier: MIT (user/radv_gala/LICENSE)
 *
 * <libsync.h> as RADV's winsys includes it: Mesa's own (util/libsync.h),
 * whose sync file calls are ioctls and polls on the sync file's
 * descriptor; on gala they fail with a `radv_gala:` line (sys/ioctl.h,
 * poll.h), as gala's sync files are handles a wait cannot take. */
#include "util/libsync.h"
