#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "util.h"
#include <errno.h>
#include <sys/stat.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#else
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#endif

static void oom(void) { fputs("scannito: out of memory\n", stderr); exit(2); }
void *xmalloc(size_t n) { void *p = malloc(n ? n : 1); if (!p) oom(); return p; }
void *xcalloc(size_t n, size_t s) { void *p = calloc(n ? n : 1, s ? s : 1); if (!p) oom(); return p; }
void *xrealloc(void *q, size_t n) { void *p = realloc(q, n ? n : 1); if (!p) oom(); return p; }
char *xstrndup(const char *s, size_t n) { char *p = xmalloc(n + 1); memcpy(p, s, n); p[n] = 0; return p; }
char *xstrdup(const char *s) { return xstrndup(s, strlen(s)); }

void buf_add(Buf *b, const void *d, size_t n) {
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n + 1) c *= 2;
        b->p = xrealloc(b->p, c);
        b->cap = c;
    }
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
}
void buf_addc(Buf *b, char c) { buf_add(b, &c, 1); }
void buf_puts(Buf *b, const char *s) { buf_add(b, s, strlen(s)); }
static void buf_vprintf(Buf *b, const char *fmt, va_list ap) {
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap2);
    va_end(ap2);
    if (n < 0) return;
    char *t = xmalloc((size_t)n + 1);
    vsnprintf(t, (size_t)n + 1, fmt, ap);
    buf_add(b, t, (size_t)n);
    free(t);
}
void buf_printf(Buf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    buf_vprintf(b, fmt, ap);
    va_end(ap);
}
char *xasprintf(const char *fmt, ...) {
    Buf b = {0};
    va_list ap;
    va_start(ap, fmt);
    buf_vprintf(&b, fmt, ap);
    va_end(ap);
    return b.p ? b.p : xstrdup("");
}
void buf_reset(Buf *b) { b->n = 0; if (b->p) b->p[0] = 0; }
void buf_free(Buf *b) { free(b->p); memset(b, 0, sizeof *b); }

/* Locale-independent and safe for negative chars. */
int sc_lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
int sc_isdigit(int c) { return c >= '0' && c <= '9'; }
int sc_isalnum(int c) { return sc_isdigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
int sc_isspace(int c) { return c == ' ' || (c >= 9 && c <= 13); }
int sc_ieqn(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (sc_lower(a[i]) != sc_lower(b[i])) return 0;
        if (!a[i]) return 1;
    }
    return 1;
}
int sc_ieq(const char *a, const char *b) { return strlen(a) == strlen(b) && sc_ieqn(a, b, strlen(a)); }
int sc_starts(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }
int sc_ends(const char *s, const char *x) {
    size_t a = strlen(s), b = strlen(x);
    return a >= b && memcmp(s + a - b, x, b) == 0;
}
const char *sc_memmem(const char *h, size_t hn, const char *n, size_t nn) {
    if (!nn) return h;
    while (hn >= nn) {
        const char *p = memchr(h, n[0], hn - nn + 1);
        if (!p) return NULL;
        if (memcmp(p, n, nn) == 0) return p;
        hn -= (size_t)(p + 1 - h);
        h = p + 1;
    }
    return NULL;
}
char *sc_trim(char *s) {
    while (sc_isspace(*s)) s++;
    size_t n = strlen(s);
    while (n && sc_isspace(s[n - 1])) s[--n] = 0;
    return s;
}

char *read_file(const char *path, size_t *len, size_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    Buf b = {0};
    char tmp[65536];
    size_t n;
    buf_add(&b, "", 0);
    while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) {
        if (b.n + n > max) { buf_free(&b); fclose(f); return NULL; }
        buf_add(&b, tmp, n);
    }
    int bad = ferror(f);
    fclose(f);
    if (bad) { buf_free(&b); return NULL; }
    if (len) *len = b.n;
    return b.p;
}

const char *sc_env(const char *n) { const char *v = getenv(n); return v && *v ? v : NULL; }

#ifdef _WIN32
int file_exists(const char *p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }
static int make_dir(const char *p) { return _mkdir(p) == 0 || errno == EEXIST ? 0 : -1; }
void sleep_ms(int ms) { Sleep((DWORD)ms); }
#else
int file_exists(const char *p) { struct stat st; return stat(p, &st) == 0; }
static int make_dir(const char *p) { return mkdir(p, 0700) == 0 || errno == EEXIST ? 0 : -1; }
void sleep_ms(int ms) { struct timespec t = {ms / 1000, (ms % 1000) * 1000000L}; nanosleep(&t, NULL); }
#endif

int make_dirs(const char *path) {
    char *p = xstrdup(path);
    for (char *s = p + 1; *s; s++) {
        if ((*s == '/' || *s == '\\') && s[-1] != ':') {
            char c = *s;
            *s = 0;
            make_dir(p); /* intermediate failures surface in the final check */
            *s = c;
        }
    }
    make_dir(p);
    int ok = file_exists(p);
    free(p);
    return ok ? 0 : -1;
}

char *data_dir(void) {
    const char *e = sc_env("SCANNITO_HOME");
    if (e) return xstrdup(e);
#ifdef _WIN32
    e = sc_env("LOCALAPPDATA");
    return e ? xasprintf("%s\\scannito", e) : xstrdup("scannito-data");
#else
    const char *h = sc_env("HOME");
#ifdef __APPLE__
    if (h) return xasprintf("%s/Library/Application Support/scannito", h);
#else
    e = sc_env("XDG_DATA_HOME");
    if (e) return xasprintf("%s/scannito", e);
    if (h) return xasprintf("%s/.local/share/scannito", h);
#endif
    return xstrdup("scannito-data");
#endif
}

typedef struct { char *name; int dir; } Ent;
static int ent_cmp(const void *a, const void *b) { return strcmp(((const Ent *)a)->name, ((const Ent *)b)->name); }

static int list_dir(const char *path, Ent **out, size_t *count) {
    Ent *v = NULL;
    size_t n = 0, cap = 0;
#ifdef _WIN32
    char *pat = xasprintf("%s\\*", path);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    free(pat);
    if (h == INVALID_HANDLE_VALUE) return -1;
    do {
        const char *nm = fd.cFileName;
        if (!strcmp(nm, ".") || !strcmp(nm, "..") || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        int dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d))) {
        const char *nm = de->d_name;
        if (!strcmp(nm, ".") || !strcmp(nm, "..")) continue;
        char *full = xasprintf("%s/%s", path, nm);
        struct stat st;
        int r = lstat(full, &st);
        free(full);
        if (r || !(S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) continue;
        int dir = S_ISDIR(st.st_mode);
#endif
        if (n == cap) { cap = cap ? cap * 2 : 32; v = xrealloc(v, cap * sizeof *v); }
        v[n].name = xstrdup(nm);
        v[n++].dir = dir;
#ifdef _WIN32
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    }
    closedir(d);
#endif
    if (n) qsort(v, n, sizeof *v, ent_cmp);
    *out = v;
    *count = n;
    return 0;
}

int walk(const char *path, const char *const *skip, walk_cb cb, void *ud) {
    Ent *v;
    size_t n;
    if (list_dir(path, &v, &n) != 0) {
        FILE *f = fopen(path, "rb");
        if (!f) return -1;
        fclose(f);
        const char *b = path;
        for (const char *s = path; *s; s++) if (*s == '/' || *s == '\\') b = s + 1;
        cb(path, b, ud);
        return 0;
    }
    size_t pl = strlen(path);
    const char *sep = pl && (path[pl - 1] == '/' || path[pl - 1] == '\\') ? "" : "/";
    for (size_t i = 0; i < n; i++) {
        char *full = xasprintf("%s%s%s", path, sep, v[i].name);
        if (v[i].dir) {
            int s = 0;
            for (const char *const *k = skip; k && *k; k++) if (!strcmp(*k, v[i].name)) s = 1;
            if (!s && walk(full, skip, cb, ud) != 0) fprintf(stderr, "warning: cannot read %s\n", full);
        } else {
            cb(full, v[i].name, ud);
        }
        free(full);
        free(v[i].name);
    }
    free(v);
    return 0;
}

const char *next_cve(const char *s, char out[32]) {
    for (; *s; s++) {
        if ((*s != 'C' && *s != 'c') || !sc_ieqn(s, "CVE-", 4)) continue;
        size_t i = 4;
        while (sc_isdigit(s[i])) i++;
        if (i != 8 || (s[8] != '-' && s[8] != '_')) continue;
        i = 9;
        while (sc_isdigit(s[i]) && i < 30) i++;
        if (i < 13) continue;
        memcpy(out, s, i);
        out[i] = 0;
        memcpy(out, "CVE", 3);
        out[8] = '-';
        return s + i;
    }
    return NULL;
}
