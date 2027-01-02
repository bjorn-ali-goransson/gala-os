/* libmapc.so, mapcarry_test's shared library (DT_NEEDED, found through
 * the program's DT_RUNPATH $ORIGIN): its code and read-only data are
 * pages of the file ld.so maps, its data a private copy of a mapped
 * page once written. */
#include "libmapc.h"

int mapc_value = 10;
static const char text[] = "libmapc's read-only text";
/* Read-only data that makes the file at least three pages long on every
 * toolchain (the program maps three pages of it). */
const unsigned char mapc_table[3 * 4096] = { 1, 2, 3 };

int mapc_add(int a, int b) { return a + b; }
void mapc_bump(void) { mapc_value++; }
const char *mapc_text(void) { return text; }
