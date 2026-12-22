#include "version.h"
#include "util.h"

/* Rank of an alphabetic component relative to "end of version" (0). */
static int tag_rank(const char *s, size_t n) {
    static const struct { const char *t; int r; } T[] = {
        {"dev", -7}, {"alpha", -6}, {"a", -6}, {"beta", -5}, {"b", -5}, {"milestone", -4}, {"m", -4},
        {"rc", -3}, {"c", -3}, {"cr", -3}, {"pre", -3}, {"preview", -3}, {"snapshot", -2},
        {"final", 0}, {"ga", 0}, {"release", 0}, {"stable", 0},
        {"sp", 2}, {"post", 2}, {"p", 2}, {"pl", 2}, {"patch", 2}, {"r", 2}, {"rev", 2}};
    for (size_t i = 0; i < sizeof T / sizeof *T; i++)
        if (strlen(T[i].t) == n && sc_ieqn(T[i].t, s, n)) return T[i].r;
    return 1;
}

typedef struct { int kind, rank; const char *s; size_t n; } Part; /* kind 0 end, 1 number, 2 tag */
static Part next(const char **p) {
    Part r = {0, 0, NULL, 0};
    while (**p && !sc_isalnum(**p) && **p != '+') (*p)++;
    if (!**p || **p == '+') return r; /* build metadata does not order */
    r.s = *p;
    if (sc_isdigit(**p)) {
        while (**p == '0' && sc_isdigit((*p)[1])) (*p)++;
        r.s = *p;
        while (sc_isdigit(**p)) (*p)++;
        r.kind = 1;
    } else {
        while (sc_isalnum(**p) && !sc_isdigit(**p)) (*p)++;
        r.kind = 2;
    }
    r.n = (size_t)(*p - r.s);
    if (r.kind == 2) r.rank = tag_rank(r.s, r.n);
    return r;
}
static int zero(Part p) { return p.n == 1 && *p.s == '0'; }

int ver_cmp(const char *a, const char *b) {
    while (*a == 'v' || *a == 'V' || *a == '=' || *a == ' ') a++;
    while (*b == 'v' || *b == 'V' || *b == '=' || *b == ' ') b++;
    for (;;) {
        Part x = next(&a), y = next(&b);
        if (!x.kind && !y.kind) return 0;
        if (x.kind == 1 && y.kind == 1) {
            int c = x.n != y.n ? (x.n < y.n ? -1 : 1) : strncmp(x.s, y.s, x.n);
            if (c) return c;
        } else if (x.kind == 2 && y.kind == 2) {
            if (x.rank != y.rank) return x.rank - y.rank;
            if (x.rank == 1) {
                size_t m = x.n < y.n ? x.n : y.n;
                for (size_t i = 0; i < m; i++) { int c = sc_lower(x.s[i]) - sc_lower(y.s[i]); if (c) return c; }
                if (x.n != y.n) return x.n < y.n ? -1 : 1;
            }
        } else if (x.kind == 1) { /* number vs end, or number vs tag */
            if (!zero(x)) return 1;
            if (y.kind == 2 && y.rank) return -y.rank;
            if (y.kind == 2) continue;
        } else if (y.kind == 1) {
            if (!zero(y)) return -1;
            if (x.kind == 2 && x.rank) return x.rank;
        } else {
            int r = x.kind == 2 ? x.rank : -y.rank;
            if (r) return r;
        }
    }
}

int ver_in_range(const char *v, const char *in, const char *fix, const char *last) {
    if (in && *in && strcmp(in, "0") && ver_cmp(v, in) < 0) return 0;
    if (fix && *fix) return ver_cmp(v, fix) < 0;
    if (last && *last) return ver_cmp(v, last) <= 0;
    return 1;
}
