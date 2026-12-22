#include "regex.h"

enum { CHAR, ANY, SET, BOL, EOL, WB, NWB, SPLIT, JMP, SAVE, MATCH };
#define MAXPROG 6000
#define WINDOW 4096 /* longer inputs are searched in overlapping windows */
#define OVERLAP 512

typedef struct { int op, x, y; } Inst;
typedef struct { int pc, sp, slot, old; } Job;
struct Regex {
    Inst *prog;
    int n;
    unsigned char (*sets)[32];
    int nsets, icase, ngroups;
    char *lit; /* text every match must contain, for a cheap pre-check */
    size_t litn;
    unsigned char first[32]; /* bytes a match can start with */
    int any_first;           /* set when a match may be empty */
    uint32_t *vis;
    size_t visn;
    Job *stack;
    size_t scap;
};

typedef struct { Regex *r; const char *p; const char *err; int depth; Buf run, best; } C;

static int emit(C *c, int op, int x, int y) {
    if (c->r->n >= MAXPROG) { c->err = "pattern too large"; return 0; }
    c->r->prog[c->r->n] = (Inst){op, x, y};
    return c->r->n++;
}
static int new_set(C *c) {
    c->r->sets = xrealloc(c->r->sets, (size_t)(c->r->nsets + 1) * 32);
    memset(c->r->sets[c->r->nsets], 0, 32);
    return c->r->nsets++;
}
static void set_add(unsigned char *s, int ch) { s[(ch & 255) >> 3] |= (unsigned char)(1 << (ch & 7)); }
static int set_has(const unsigned char *s, int ch) { return s[(ch & 255) >> 3] >> (ch & 7) & 1; }
static int is_word(int c) { return sc_isalnum(c) || c == '_'; }
static int in_class(int cls, int c) {
    int l = sc_lower(cls), v = l == 'd' ? sc_isdigit(c) : l == 'w' ? is_word(c) : sc_isspace(c);
    return cls == l ? v : !v;
}
static int esc_char(int c) { return c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c; }

static void lit_flush(C *c) {
    if (c->run.n > c->best.n) { buf_reset(&c->best); buf_add(&c->best, c->run.p, c->run.n); }
    buf_reset(&c->run);
}

static void alt(C *c);
static void atom(C *c) {
    char ch = *c->p++;
    if (ch == '(') {
        int cap = 1, g = 0;
        if (c->p[0] == '?' && c->p[1] == ':') { cap = 0; c->p += 2; }
        if (cap) g = ++c->r->ngroups;
        if (g == 1) emit(c, SAVE, 2, 0);
        if (++c->depth > 50) { c->err = "nesting too deep"; return; }
        alt(c);
        c->depth--;
        if (*c->p != ')') { c->err = "missing )"; return; }
        c->p++;
        if (g == 1) emit(c, SAVE, 3, 0);
    } else if (ch == '[') {
        int s = new_set(c), neg = 0;
        unsigned char *set = c->r->sets[s];
        if (*c->p == '^') { neg = 1; c->p++; }
        for (int first = 1; *c->p && (first || *c->p != ']'); first = 0) {
            int a = (unsigned char)*c->p++;
            if (a == '\\' && *c->p) {
                a = *c->p++;
                if (strchr("dwsDWS", a)) { for (int i = 0; i < 256; i++) if (in_class(a, i)) set_add(set, i); continue; }
                a = esc_char(a);
            }
            int b = a;
            if (c->p[0] == '-' && c->p[1] && c->p[1] != ']') {
                b = (unsigned char)c->p[1];
                c->p += 2;
                if (b == '\\' && *c->p) b = esc_char(*c->p++);
            }
            for (int i = a; i <= b; i++) {
                set_add(set, i);
                if (c->r->icase && i < 128 && sc_isalnum(i) && !sc_isdigit(i)) set_add(set, i ^ 32);
            }
        }
        if (*c->p != ']') { c->err = "missing ]"; return; }
        c->p++;
        if (neg) for (int i = 0; i < 32; i++) set[i] = (unsigned char)~set[i];
        emit(c, SET, s, 0);
    } else if (ch == '.') emit(c, ANY, 0, 0);
    else if (ch == '^') emit(c, BOL, 0, 0);
    else if (ch == '$') emit(c, EOL, 0, 0);
    else if (ch == '\\') {
        char e = *c->p;
        if (!e) { c->err = "trailing backslash"; return; }
        c->p++;
        if (e == 'b') emit(c, WB, 0, 0);
        else if (e == 'B') emit(c, NWB, 0, 0);
        else if (strchr("dwsDWS", e)) {
            int s = new_set(c);
            for (int i = 0; i < 256; i++) if (in_class(e, i)) set_add(c->r->sets[s], i);
            emit(c, SET, s, 0);
        } else emit(c, CHAR, esc_char(e), 0);
    } else if (strchr("*+?", ch)) c->err = "nothing to repeat";
    else emit(c, CHAR, c->r->icase ? sc_lower(ch) : ch, 0);
}

static void insert(C *c, int at) {
    if (c->r->n >= MAXPROG) { c->err = "pattern too large"; return; }
    memmove(c->r->prog + at + 1, c->r->prog + at, (size_t)(c->r->n - at) * sizeof(Inst));
    c->r->n++;
    for (int i = at + 1; i < c->r->n; i++) {
        Inst *in = &c->r->prog[i];
        if (in->op == SPLIT) { in->x++; in->y++; }
        if (in->op == JMP) in->x++;
    }
}
static void opt(C *c, int at) { /* wrap prog[at..] in ?; the insert shifts everything by one */
    insert(c, at);
    if (!c->err) c->r->prog[at] = (Inst){SPLIT, at + 1, c->r->n};
}
static void star(C *c, int at) {
    opt(c, at);
    emit(c, JMP, at, 0);
    if (!c->err) c->r->prog[at].y = c->r->n;
}

static void seq(C *c) {
    while (*c->p && *c->p != '|' && *c->p != ')' && !c->err) {
        int at = c->r->n;
        atom(c);
        if (c->err) return;
        int end = c->r->n, m = 1, x = 1; /* x < 0: unbounded */
        char q = *c->p;
        if (q == '*') { m = 0; x = -1; c->p++; }
        else if (q == '+') { x = -1; c->p++; }
        else if (q == '?') { m = 0; c->p++; }
        else if (q == '{' && sc_isdigit(c->p[1])) {
            char *e;
            m = x = (int)strtol(c->p + 1, &e, 10);
            if (*e == ',') { e++; x = *e == '}' ? -1 : (int)strtol(e, &e, 10); }
            if (*e != '}' || m > 500 || x > 500 || (x >= 0 && x < m)) { c->err = "bad repeat"; return; }
            c->p = e + 1;
        }
        if (c->depth == 0) { /* gather required literals */
            if (end == at + 1 && c->r->prog[at].op == CHAR && m == 1 && x == 1) buf_addc(&c->run, (char)c->r->prog[at].x);
            else if (end == at + 1 && (c->r->prog[at].op == WB || c->r->prog[at].op == BOL)) { /* zero width */ }
            else lit_flush(c);
        }
        if (m == 1 && x == 1) continue;
        /* expand from a pristine copy of the atom */
        int len = end - at;
        Inst *copy = xmalloc((size_t)(len ? len : 1) * sizeof *copy);
        memcpy(copy, c->r->prog + at, (size_t)len * sizeof *copy);
        c->r->n = at;
        int total = x < 0 ? (m ? m : 1) : x;
        for (int i = 0; i < total && !c->err; i++) {
            int s = c->r->n;
            for (int k = 0; k < len && !c->err; k++) {
                Inst in = copy[k];
                if (in.op == SPLIT) { in.x += s - at; in.y += s - at; }
                if (in.op == JMP) in.x += s - at;
                emit(c, in.op, in.x, in.y);
            }
            if (c->err) break;
            if (x < 0 && i == total - 1) {
                if (m == 0) star(c, s);
                else emit(c, SPLIT, s, c->r->n + 1);
            } else if (i >= m) opt(c, s);
        }
        free(copy);
    }
}

static void alt(C *c) {
    int at = c->r->n;
    seq(c);
    if (*c->p != '|' || c->err) return;
    c->p++;
    insert(c, at);
    int j = emit(c, JMP, 0, 0);
    if (c->err) return;
    c->r->prog[at] = (Inst){SPLIT, at + 1, c->r->n};
    alt(c);
    if (!c->err) c->r->prog[j].x = c->r->n;
}

static void first_set(Regex *r, int pc, unsigned char *seen) {
    for (;; pc++) {
        if (seen[pc]) return;
        seen[pc] = 1;
        const Inst *in = &r->prog[pc];
        switch (in->op) {
        case CHAR: set_add(r->first, in->x); if (r->icase && in->x >= 'a' && in->x <= 'z') set_add(r->first, in->x - 32); return;
        case ANY: memset(r->first, 255, 32); return;
        case SET: for (int i = 0; i < 32; i++) r->first[i] |= r->sets[in->x][i]; return;
        case JMP: pc = in->x - 1; break;
        case SPLIT: first_set(r, in->y, seen); pc = in->x - 1; break;
        case MATCH: r->any_first = 1; return;
        default: break; /* zero width */
        }
    }
}

Regex *re_compile(const char *pat, const char **err) {
    Regex *r = xcalloc(1, sizeof *r);
    r->prog = xmalloc((MAXPROG + 1) * sizeof(Inst));
    C c = {r, pat, NULL, 0, {0}, {0}};
    if (sc_starts(pat, "(?i)")) { r->icase = 1; c.p += 4; }
    /* a top-level | is compiled as if inside a group, where alternation is handled */
    int depth = 0, top = 0;
    for (const char *s = c.p; *s; s++) {
        if (*s == '\\' && s[1]) s++;
        else if (*s == '[') { s++; if (*s == '^') s++; if (*s == ']') s++; while (*s && *s != ']') s += *s == '\\' && s[1] ? 2 : 1; if (!*s) break; }
        else if (*s == '(') depth++;
        else if (*s == ')') depth--;
        else if (*s == '|' && depth == 0) top = 1;
    }
    c.depth = top;
    alt(&c);
    if (*c.p && !c.err) c.err = "unmatched )";
    emit(&c, MATCH, 0, 0);
    lit_flush(&c);
    if (!top && c.best.n) { r->lit = xstrndup(c.best.p, c.best.n); r->litn = c.best.n; }
    buf_free(&c.run);
    buf_free(&c.best);
    if (err) *err = c.err;
    if (c.err) { re_free(r); return NULL; }
    unsigned char *seen = xcalloc((size_t)r->n, 1);
    first_set(r, 0, seen);
    free(seen);
    return r;
}
void re_free(Regex *r) {
    if (!r) return;
    free(r->prog); free(r->sets); free(r->lit); free(r->vis); free(r->stack); free(r);
}

static int has_lit(const Regex *r, const char *s, size_t n) {
    if (!r->lit) return 1;
    if (!r->icase) return sc_memmem(s, n, r->lit, r->litn) != NULL;
    for (size_t i = 0; i + r->litn <= n; i++) {
        size_t k = 0;
        while (k < r->litn && sc_lower(s[i + k]) == r->lit[k]) k++;
        if (k == r->litn) return 1;
    }
    return 0;
}

static void push(Regex *r, size_t *sn, int pc, int sp, int slot, int old) {
    if (*sn == r->scap) { r->scap = r->scap ? r->scap * 2 : 256; r->stack = xrealloc(r->stack, r->scap * sizeof *r->stack); }
    r->stack[(*sn)++] = (Job){pc, sp, slot, old};
}

/* s[0..n) is the window; `full`/`base` give access to context for anchors. */
static int run(Regex *r, const char *full, size_t fulln, size_t base, int n, int cap[4]) {
    const char *s = full + base;
    int st = 0;
    if (!r->any_first) while (st < n && !set_has(r->first, s[st])) st++;
    if (st == n && !r->any_first) return 0;
    size_t words = ((size_t)r->n * (size_t)(n + 1) + 31) / 32;
    if (words > r->visn) { r->vis = xrealloc(r->vis, words * 4); r->visn = words; }
    memset(r->vis, 0, words * 4);
    for (; st <= n; st++) {
        if (!r->any_first && (st == n || !set_has(r->first, s[st]))) continue;
        size_t sn = 0;
        int c4[4] = {st, -1, -1, -1};
        push(r, &sn, 0, st, -1, 0);
        while (sn) {
            Job j = r->stack[--sn];
            if (j.slot >= 0) { c4[j.slot] = j.old; continue; }
            int pc = j.pc, sp = j.sp;
            for (;;) {
                size_t bit = (size_t)pc * (size_t)(n + 1) + (size_t)sp;
                if (r->vis[bit >> 5] >> (bit & 31) & 1) break;
                r->vis[bit >> 5] |= 1u << (bit & 31);
                const Inst *in = &r->prog[pc];
                size_t ap = base + (size_t)sp;
                int ch = sp < n ? (unsigned char)s[sp] : -1, ok = 0, adv = 0;
                switch (in->op) {
                case CHAR: ok = ch >= 0 && (r->icase ? sc_lower(ch) : ch) == (in->x & 255); adv = 1; break;
                case ANY: ok = ch >= 0 && ch != '\n'; adv = 1; break;
                case SET: ok = ch >= 0 && set_has(r->sets[in->x], ch); adv = 1; break;
                case BOL: ok = ap == 0 || full[ap - 1] == '\n'; break;
                case EOL: ok = ap == fulln || full[ap] == '\n'; break;
                case WB: case NWB: {
                    int a = ap > 0 && is_word(full[ap - 1]), b = ap < fulln && is_word(full[ap]);
                    ok = (a != b) == (in->op == WB);
                    break;
                }
                case JMP: pc = in->x; continue;
                case SPLIT: push(r, &sn, in->y, sp, -1, 0); pc = in->x; continue;
                case SAVE: push(r, &sn, 0, 0, in->x, c4[in->x]); c4[in->x] = sp; ok = 1; break;
                case MATCH:
                    c4[1] = sp;
                    if (cap) for (int i = 0; i < 4; i++) cap[i] = c4[i] < 0 ? -1 : c4[i] + (int)base;
                    return 1;
                }
                if (!ok) break;
                pc++;
                sp += adv;
            }
        }
    }
    return 0;
}

int re_search(Regex *r, const char *s, size_t n, int cap[4]) {
    if (!has_lit(r, s, n)) return 0;
    for (size_t b = 0;; b += WINDOW - OVERLAP) {
        size_t w = n - b > WINDOW ? WINDOW : n - b;
        if (run(r, s, n, b, (int)w, cap)) return 1;
        if (b + w >= n) return 0;
    }
}
int re_has(Regex *r, const char *s, size_t n) { return re_search(r, s, n, NULL); }
