/* user/radv_win_test: <dlfcn.h> for user/lx/radv_test/main.c built as a
 * Windows program. The program dlopen()s the Khronos loader by its Linux
 * name; on Windows the loader is vulkan-1.dll, so dlopen loads that
 * (LoadLibraryA) whatever it is asked for, dlsym is GetProcAddress, and
 * dlerror the Win32 error. The line the program prints after it,
 * "loader: libvulkan.so.1 loaded", keeps the Linux name: the rest of
 * the transcript is compared with Linux's line for line. */
#ifndef RADV_WIN_TEST_DLFCN_H
#define RADV_WIN_TEST_DLFCN_H

#include <stdio.h>
#include <windows.h>

#define RTLD_NOW 2
#define RTLD_LOCAL 0

static char radv_win_dlerror_text[64];

static inline void *dlopen(const char *name, int flags)
{
	(void)name;
	(void)flags;
	HMODULE m = LoadLibraryA("vulkan-1.dll");
	if (!m)
		snprintf(radv_win_dlerror_text, sizeof radv_win_dlerror_text,
			 "LoadLibraryA(vulkan-1.dll): Win32 error %lu", (unsigned long)GetLastError());
	return (void *)m;
}

static inline void *dlsym(void *module, const char *name)
{
	return (void *)GetProcAddress((HMODULE)module, name);
}

static inline char *dlerror(void)
{
	return radv_win_dlerror_text;
}

#endif
