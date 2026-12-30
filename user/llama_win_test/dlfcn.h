/* user/llama_win_test: <dlfcn.h> for user/lx/llama_test/main.c built as a
 * Windows program (ROADMAP AMD: llama.cpp's Vulkan backend for Windows
 * programs; scenario llama_win_vulkan). The program dlopen()s libllama
 * by its Linux name and loads ggml's backends by their Linux file names;
 * on Windows they are mingw-w64's names for the same libraries
 * (`cargo xtask llama`: libllama.dll, ggml-cpu-x64.dll, ggml-vulkan.dll),
 * so:
 *
 * - dlopen loads libllama.dll (LoadLibraryA: the program's directory
 *   first) whatever it is asked for;
 * - dlsym is GetProcAddress in the DLL that exports the name (dlsym on
 *   Linux searches libllama's dependencies too; GetProcAddress searches
 *   one module): llama_* in libllama.dll, ggml's registry functions
 *   (ggml_backend_load, ggml_backend_dev_count, ggml_backend_dev_get) in
 *   ggml.dll, the other ggml_* in ggml-base.dll, both loaded with
 *   libllama.dll; a lookup that fails on Windows is a lookup gala's
 *   ledger records, so none is made on the wrong DLL. ggml_backend_load
 *   is wrapped:
 *   a `lib<name>.so` asked for is `<name>.dll` (the lines the program
 *   prints keep the Linux names, so the transcript is compared with
 *   Linux's line for line, as user/radv_win_test's loader line is);
 * - dlerror is the Win32 error of the failed call, with its name.
 *
 * A file the program cannot load is said on standard output with the
 * Win32 error (the step's failure line follows it), so a missing DLL or
 * export names itself. */
#ifndef LLAMA_WIN_TEST_DLFCN_H
#define LLAMA_WIN_TEST_DLFCN_H

#include <stdio.h>
#include <string.h>
#include <windows.h>

#define RTLD_NOW 2
#define RTLD_LOCAL 0
#define RTLD_GLOBAL 0x100

static char llama_win_dlerror_text[160];

static inline void *dlopen(const char *name, int flags)
{
	(void)name;
	(void)flags;
	HMODULE m = LoadLibraryA("libllama.dll");
	if (!m)
		snprintf(llama_win_dlerror_text, sizeof llama_win_dlerror_text,
			 "LoadLibraryA(libllama.dll): Win32 error %lu", (unsigned long)GetLastError());
	return (void *)m;
}

/* ggml_backend_load's type (ggml-backend.h's ggml_backend_reg_t is a
 * pointer to an opaque struct). */
typedef void *(*llama_win_backend_load_fn)(const char *path);
static llama_win_backend_load_fn llama_win_backend_load;

/* ggml_backend_load with a Linux file name, `lib<name>.so`, as the
 * Windows one, `<name>.dll`. */
static void *llama_win_backend_load_wrapper(const char *path)
{
	char dll[MAX_PATH];
	size_t n = strlen(path);
	if (n > 6 && n < sizeof dll && strncmp(path, "lib", 3) == 0 &&
	    strcmp(path + n - 3, ".so") == 0) {
		memcpy(dll, path + 3, n - 6);
		memcpy(dll + n - 6, ".dll", 5);
		path = dll;
	}
	void *reg = llama_win_backend_load(path);
	if (!reg)
		printf("llama_win_test: ggml_backend_load(%s) failed (LoadLibraryW's Win32 error "
		       "%lu)\n",
		       path, (unsigned long)GetLastError());
	return reg;
}

/* The DLL of llama.cpp's build that exports `name`. */
static const char *llama_win_exporter(const char *name)
{
	static const char *const in_ggml[] = { "ggml_backend_load", "ggml_backend_dev_count",
					       "ggml_backend_dev_get" };
	if (strncmp(name, "llama_", 6) == 0)
		return "libllama.dll";
	for (size_t i = 0; i < sizeof in_ggml / sizeof in_ggml[0]; i++)
		if (strcmp(name, in_ggml[i]) == 0)
			return "ggml.dll";
	return "ggml-base.dll";
}

static inline void *dlsym(void *module, const char *name)
{
	(void)module;
	const char *dll = llama_win_exporter(name);
	HMODULE m = GetModuleHandleA(dll);
	FARPROC f = m ? GetProcAddress(m, name) : NULL;
	if (!f) {
		snprintf(llama_win_dlerror_text, sizeof llama_win_dlerror_text,
			 "GetProcAddress(%s, %s): Win32 error %lu", dll, name,
			 (unsigned long)GetLastError());
		return NULL;
	}
	if (strcmp(name, "ggml_backend_load") == 0) {
		llama_win_backend_load = (llama_win_backend_load_fn)(void *)f;
		return (void *)llama_win_backend_load_wrapper;
	}
	return (void *)f;
}

static inline char *dlerror(void)
{
	return llama_win_dlerror_text;
}

#endif
