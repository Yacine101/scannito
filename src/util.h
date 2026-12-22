/* Small portable helpers: memory, strings, buffers, files. */
#ifndef SC_UTIL_H
#define SC_UTIL_H
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SC_VERSION "0.1.0"

#if defined(__GNUC__)
#define SC_PRINTF(a, b) __attribute__((format(printf, a, b)))
#else
#define SC_PRINTF(a, b)
#endif

typedef struct { char *p; size_t n, cap; } Buf; /* p is NUL-terminated once written to */

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *xasprintf(const char *fmt, ...) SC_PRINTF(1, 2);

void buf_add(Buf *b, const void *d, size_t n);
void buf_addc(Buf *b, char c);
void buf_puts(Buf *b, const char *s);
void buf_printf(Buf *b, const char *fmt, ...) SC_PRINTF(2, 3);
void buf_reset(Buf *b);
void buf_free(Buf *b);

int sc_lower(int c);
int sc_isalnum(int c);
int sc_isdigit(int c);
int sc_isspace(int c);
int sc_ieq(const char *a, const char *b);
int sc_ieqn(const char *a, const char *b, size_t n);
int sc_starts(const char *s, const char *prefix);
int sc_ends(const char *s, const char *suffix);
const char *sc_memmem(const char *h, size_t hn, const char *n, size_t nn);
char *sc_trim(char *s); /* in place, returns new start */

char *read_file(const char *path, size_t *len, size_t max); /* NULL on error or when over max */
int file_exists(const char *path);
int make_dirs(const char *path);
char *data_dir(void);

/* Depth-first walk in sorted order. Links are not followed. Returns -1 if path cannot be opened. */
typedef void (*walk_cb)(const char *path, const char *base, void *ud);
int walk(const char *path, const char *const *skip_dirs, walk_cb cb, void *ud);

void sleep_ms(int ms);
const char *sc_env(const char *name); /* NULL when unset or empty */

/* Next CVE identifier at or after s; writes it upper-cased to out[32]. Returns the end, or NULL. */
const char *next_cve(const char *s, char out[32]);
#endif
