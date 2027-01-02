/* libmapc.so, mapcarry_test's shared library. */
int mapc_add(int a, int b);
/* An exported variable the library changes (its data page is copied on
 * the first write). */
extern int mapc_value;
void mapc_bump(void);
const char *mapc_text(void);
/* Three pages of read-only data (the file is at least that long). */
extern const unsigned char mapc_table[3 * 4096];
