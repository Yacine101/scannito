#include "hcl.h"

#define MAX_DEPTH 120       /* nesting accepted in source and in evaluation */
#define MAX_TEXT (1u << 20) /* longest string built */
#define MAX_ITEMS 20000     /* largest collection built */
#define MAX_COPIES 256      /* instances of one count or for_each */
#define MAX_MODULES 2000
#define MAX_STEPS 5000000   /* evaluation steps per root module */

/* Everything here lives until the process exits, so allocation is a bump pointer. */
static void *mem(size_t n) {
    static char *cur;
    static size_t left;
    n = (n + 15) & ~(size_t)15;
    if (n > left) {
        if (n > 32768) return xcalloc(1, n);
        cur = xcalloc(1, left = 1 << 18);
    }
    void *p = cur;
    cur += n;
    left -= n;
    return p;
}
static char *strn(const char *s, size_t n) { char *p = mem(n + 1); memcpy(p, s, n); return p; }
static char *str(const char *s) { return strn(s, strlen(s)); }

/* ---------- parser ---------- */

typedef struct { TFile *f; const char *s; size_t p, end; int depth, nl, err, json; } P;

static Pos pos_at(TFile *f, size_t off) {
    const Lexed *x = &f->x;
    int a = 0, b = x->nlines - 1;
    while (a < b) { int m = (a + b + 1) / 2; if ((size_t)x->line_off[m] <= off) a = m; else b = m - 1; }
    return (Pos){f, a + 1, (int)(off - (size_t)x->line_off[a]) + 1};
}
static void fail(P *p) { if (!p->err) p->err = pos_at(p->f, p->p < p->end ? p->p : p->end).line; }
static int ch(const P *p, size_t o) { return p->p + o < p->end ? (unsigned char)p->s[p->p + o] : 0; }
static void ws(P *p) {
    while (p->p < p->end && (p->s[p->p] == ' ' || p->s[p->p] == '\t' || p->s[p->p] == '\r' || (p->nl && p->s[p->p] == '\n'))) p->p++;
}
static void ws_nl(P *p) { int k = p->nl; p->nl = 1; ws(p); p->nl = k; }
static int eat(P *p, const char *t) {
    ws(p);
    size_t n = strlen(t);
    if (p->end - p->p < n || memcmp(p->s + p->p, t, n)) return 0;
    p->p += n;
    return 1;
}
static void need(P *p, const char *t) { if (!eat(p, t)) fail(p); }
static int name_start(int c) { return (sc_isalnum(c) && !sc_isdigit(c)) || c == '_' || c >= 128; }
static int name_char(int c) { return sc_isalnum(c) || c == '_' || c == '-' || c >= 128; }
static const char *name(P *p) {
    ws(p);
    size_t a = p->p;
    if (!name_start(ch(p, 0))) return NULL;
    while (name_char(ch(p, 0))) p->p++;
    return strn(p->s + a, p->p - a);
}
static Expr *node(P *p, EType t, size_t at) { Expr *e = mem(sizeof *e); e->t = t; e->at = pos_at(p->f, at); return e; }
static void kid(Expr *e, Expr *k) {
    if (!(e->n & (e->n - 1))) { Expr **v = mem((size_t)(e->n ? e->n * 2 : 1) * sizeof *v); if (e->n) memcpy(v, e->v, (size_t)e->n * sizeof *v); e->v = v; }
    e->v[e->n++] = k;
}

static Expr *expr(P *p);

static void put_utf8(Buf *b, unsigned c) {
    if (c < 128) buf_addc(b, (char)c);
    else if (c < 0x800) { buf_addc(b, (char)(0xC0 | c >> 6)); buf_addc(b, (char)(0x80 | (c & 63))); }
    else { buf_addc(b, (char)(0xE0 | (c >> 12 & 15))); buf_addc(b, (char)(0x80 | (c >> 6 & 63))); buf_addc(b, (char)(0x80 | (c & 63))); }
}

/* Template text up to the closing quote (quoted) or the end of the range (heredoc, file). */
static Expr *template(P *p, int quoted) {
    size_t start = p->p;
    Expr *t = node(p, E_TMPL, quoted && start ? start - 1 : start);
    Buf b = {0};
    size_t lit = p->p;
#define FLUSH() do { if (b.n) { Expr *l = node(p, E_LIT, lit); l->s = strn(b.p, b.n); kid(t, l); buf_reset(&b); } } while (0)
    while (p->p < p->end && !p->err) {
        int c = ch(p, 0);
        if (quoted && c == '"') break;
        if (quoted && c == '\n' && !p->json) { fail(p); break; }
        if (quoted && c == '\\') {
            int e = ch(p, 1);
            p->p += 2;
            if (e == 'u' || e == 'U') {
                unsigned v = 0;
                for (int i = 0; i < (e == 'u' ? 4 : 8); i++) {
                    int h = sc_lower(ch(p, 0));
                    if (!sc_isdigit(h) && !(h >= 'a' && h <= 'f')) break;
                    v = v << 4 | (unsigned)(sc_isdigit(h) ? h - '0' : h - 'a' + 10);
                    p->p++;
                }
                put_utf8(&b, v ? v : '?');
            } else if (e) buf_addc(&b, (char)(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e));
            continue;
        }
        if ((c == '$' || c == '%') && ch(p, 1) == c && ch(p, 2) == '{') { buf_addc(&b, (char)c); buf_addc(&b, '{'); p->p += 3; continue; }
        if ((c == '$' || c == '%') && ch(p, 1) == '{') {
            FLUSH();
            size_t at = p->p;
            p->p += 2;
            if (ch(p, 0) == '~') p->p++;
            if (c == '$') {
                int nl = p->nl;
                p->nl = 1;
                kid(t, expr(p));
                eat(p, "~");
                need(p, "}");
                p->nl = nl;
            } else { /* %{ if } and %{ for }: both branches are kept */
                while (p->p < p->end && p->s[p->p] != '}') p->p++;
                p->p++;
                kid(t, node(p, E_UNKNOWN, at));
            }
            lit = p->p;
            continue;
        }
        if (!b.n) lit = p->p;
        buf_addc(&b, (char)c);
        p->p++;
    }
    FLUSH();
#undef FLUSH
    buf_free(&b);
    if (quoted) { if (ch(p, 0) == '"') p->p++; else fail(p); }
    if (!t->n) { t->t = E_LIT; t->s = ""; }
    else if (t->n == 1 && t->v[0]->t == E_LIT) { Pos at = t->at; t = t->v[0]; t->at = at; }
    return t;
}

/* Text of a file or heredoc: a template, and its structure too when it is JSON. */
static Expr *document(TFile *f, size_t a, size_t b, int depth) {
    P p = {f, f->x.code, a, b, depth, 0, 0, 0};
    Expr *t = template(&p, 0);
    size_t i = a;
    while (i < b && sc_isspace(p.s[i])) i++;
    if (i < b && (p.s[i] == '{' || p.s[i] == '[')) {
        P j = {f, f->x.code, i, b, depth, 1, 0, 1};
        Expr *d = expr(&j);
        ws(&j);
        if (!j.err && j.p >= b) {
            if (t->t != E_TMPL) { Expr *w = node(&p, E_TMPL, a); kid(w, t); t = w; }
            t->doc = d;
        }
    }
    return t;
}

static Expr *object(P *p, size_t at) {
    int nl = p->nl;
    p->nl = 0;
    ws_nl(p);
    size_t save = p->p;
    const char *w = name(p);
    Expr *o;
    if (w && !strcmp(w, "for") && (ch(p, 0) == ' ' || ch(p, 0) == '\n')) {
        p->nl = 1;
        o = node(p, E_FOR, at);
        o->s = "{";
        o->k1 = name(p);
        if (eat(p, ",")) o->k2 = name(p);
        w = name(p);
        if (!w || strcmp(w, "in")) fail(p);
        kid(o, expr(p)); need(p, ":"); kid(o, expr(p)); need(p, "=>"); kid(o, expr(p));
        if (eat(p, "...")) o->each = 1;
        save = p->p;
        w = name(p);
        if (w && !strcmp(w, "if")) kid(o, expr(p)); else p->p = save;
        need(p, "}");
        p->nl = nl;
        return o;
    }
    p->p = save;
    o = node(p, E_OBJ, at);
    while (!p->err) {
        ws_nl(p);
        if (eat(p, "}")) break;
        size_t k = p->p;
        const char *id = name(p);
        Expr *key;
        ws_nl(p);
        if (id && (ch(p, 0) == '=' || ch(p, 0) == ':') && ch(p, 1) != '=') { key = node(p, E_LIT, k); key->s = id; }
        else { p->p = k; key = expr(p); ws_nl(p); }
        if (!eat(p, "=") && !eat(p, ":")) { fail(p); break; }
        ws_nl(p);
        kid(o, key);
        kid(o, expr(p));
        ws(p);
        if (ch(p, 0) == '\n') ws_nl(p);
        if (eat(p, ",")) continue;
        if (ch(p, 0) != '}' && p->p && !memchr(p->s + k, '\n', p->p - k)) fail(p);
    }
    p->nl = nl;
    return o;
}

static Expr *primary(P *p) {
    ws(p);
    size_t at = p->p;
    int c = ch(p, 0);
    if (c == '"') { p->p++; return template(p, 1); }
    if (c == '<' && ch(p, 1) == '<') {
        size_t a, b, e;
        if (!heredoc_span(p->s, p->end, p->p, &a, &b, &e)) { fail(p); return node(p, E_UNKNOWN, at); }
        Expr *d = document(p->f, a, b, p->depth);
        d->at = pos_at(p->f, at);
        p->p = e;
        return d;
    }
    if (c == '(') {
        int nl = p->nl;
        p->p++;
        p->nl = 1;
        Expr *e = expr(p);
        need(p, ")");
        p->nl = nl;
        return e;
    }
    if (c == '{') { p->p++; return object(p, at); }
    if (c == '[') {
        int nl = p->nl;
        p->p++;
        p->nl = 1;
        ws(p);
        size_t save = p->p;
        const char *w = name(p);
        Expr *l;
        if (w && !strcmp(w, "for")) {
            l = node(p, E_FOR, at);
            l->s = "[";
            l->k1 = name(p);
            if (eat(p, ",")) l->k2 = name(p);
            w = name(p);
            if (!w || strcmp(w, "in")) fail(p);
            kid(l, expr(p)); need(p, ":"); kid(l, expr(p));
            save = p->p;
            w = name(p);
            if (w && !strcmp(w, "if")) kid(l, expr(p)); else p->p = save;
            need(p, "]");
        } else {
            p->p = save;
            l = node(p, E_LIST, at);
            while (!p->err && !eat(p, "]")) {
                kid(l, expr(p));
                if (!eat(p, ",")) { need(p, "]"); break; }
            }
        }
        p->nl = nl;
        return l;
    }
    if (sc_isdigit(c)) {
        while (sc_isdigit(ch(p, 0)) || (ch(p, 0) == '.' && sc_isdigit(ch(p, 1))) || ((ch(p, 0) | 32) == 'e' && (sc_isdigit(ch(p, 1)) || ch(p, 1) == '-' || ch(p, 1) == '+'))) p->p += (ch(p, 0) | 32) == 'e' ? 2 : 1;
        Expr *e = node(p, E_NUM, at);
        e->s = strn(p->s + at, p->p - at);
        return e;
    }
    const char *id = name(p);
    if (!id) { fail(p); return node(p, E_UNKNOWN, at); }
    while (ch(p, 0) == ':' && ch(p, 1) == ':') { /* provider::aws::fn() */
        p->p += 2;
        const char *more = name(p);
        if (!more) { fail(p); break; }
        id = more;
    }
    if (ch(p, 0) == '(') {
        int nl = p->nl;
        p->p++;
        p->nl = 1;
        Expr *e = node(p, E_CALL, at);
        e->s = id;
        while (!p->err && !eat(p, ")")) {
            kid(e, expr(p));
            if (eat(p, "...")) e->each = 1;
            if (!eat(p, ",")) { need(p, ")"); break; }
        }
        p->nl = nl;
        return e;
    }
    Expr *e = node(p, E_NAME, at);
    e->s = id;
    return e;
}

static Expr *postfix(P *p) {
    Expr *e = primary(p);
    int splat = 0;
    for (int links = 0; !p->err; links++) {
        if (links > MAX_DEPTH) { fail(p); break; } /* evaluation recurses along the chain */
        size_t at = p->p;
        Expr *n;
        if (ch(p, 0) == '.' && ch(p, 1) == '*') { p->p += 2; n = node(p, E_SPLAT, at); splat = 1; }
        else if (ch(p, 0) == '[' && ch(p, 1) == '*' && ch(p, 2) == ']') { p->p += 3; n = node(p, E_SPLAT, at); splat = 1; }
        else if (ch(p, 0) == '.' && sc_isdigit(ch(p, 1))) {
            p->p++;
            Expr *k = node(p, E_NUM, p->p);
            size_t a = p->p;
            while (sc_isdigit(ch(p, 0))) p->p++;
            k->s = strn(p->s + a, p->p - a);
            n = node(p, E_INDEX, at);
            kid(n, e); kid(n, k);
            n->each = splat;
            n->at = e->at;
            e = n;
            continue;
        } else if (ch(p, 0) == '.' && name_start(ch(p, 1))) { p->p++; n = node(p, E_ATTR, at); n->s = name(p); n->each = splat; }
        else if (ch(p, 0) == '[') {
            int nl = p->nl;
            p->p++;
            p->nl = 1;
            Expr *k = expr(p);
            need(p, "]");
            p->nl = nl;
            n = node(p, E_INDEX, at);
            kid(n, e); kid(n, k);
            n->each = splat;
            n->at = e->at;
            e = n;
            continue;
        } else break;
        kid(n, e);
        n->at = e->at;
        e = n;
    }
    return e;
}

static Expr *unary(P *p) {
    ws(p);
    size_t at = p->p;
    if (++p->depth > MAX_DEPTH) { fail(p); p->depth--; return node(p, E_UNKNOWN, at); }
    Expr *e;
    if (ch(p, 0) == '!' || ch(p, 0) == '-') { e = node(p, p->s[p->p] == '!' ? E_NOT : E_NEG, at); p->p++; kid(e, unary(p)); }
    else e = postfix(p);
    p->depth--;
    return e;
}

static Expr *binary(P *p, int level) {
    static const char *const OPS[6][5] = {{"||"}, {"&&"}, {"==", "!="}, {"<=", ">=", "<", ">"}, {"+", "-"}, {"*", "/", "%"}};
    if (level == 6) return unary(p);
    Expr *l = binary(p, level + 1);
    for (int links = 0; !p->err; links++) {
        const char *op = NULL;
        ws(p);
        for (int i = 0; i < 5 && OPS[level][i] && !op; i++) if (eat(p, OPS[level][i])) op = OPS[level][i];
        if (!op) break;
        if (links > MAX_DEPTH) { fail(p); break; }
        if (*op == '%' && ch(p, 0) == '{') { p->p--; break; }
        Expr *b = node(p, E_BIN, p->p);
        b->s = op;
        b->at = l->at;
        ws_nl(p);
        kid(b, l);
        kid(b, binary(p, level + 1));
        l = b;
    }
    return l;
}

static Expr *expr(P *p) {
    if (p->err) return node(p, E_UNKNOWN, p->p < p->end ? p->p : p->end);
    if (++p->depth > MAX_DEPTH) { fail(p); p->depth--; return node(p, E_UNKNOWN, p->p); }
    Expr *c = binary(p, 0);
    size_t save = p->p;
    ws(p);
    if (ch(p, 0) == '\n') { /* a condition may continue on the next line */
        size_t k = p->p;
        while (k < p->end && sc_isspace(p->s[k])) k++;
        if (k < p->end && p->s[k] == '?') p->p = k;
    }
    if (ch(p, 0) == '?') {
        p->p++;
        Expr *t = node(p, E_COND, save);
        t->at = c->at;
        kid(t, c);
        ws_nl(p);
        kid(t, expr(p));
        ws_nl(p);
        need(p, ":");
        ws_nl(p);
        kid(t, expr(p));
        c = t;
    } else p->p = save;
    p->depth--;
    return c;
}

static Body *new_body(void) { Body *b = mem(sizeof *b); b->atail = &b->attrs; b->btail = &b->blocks; return b; }
static void skip_line(P *p) { while (p->p < p->end && p->s[p->p] != '\n') p->p++; }

static Body *body(P *p, int top) {
    Body *b = new_body();
    if (++p->depth > MAX_DEPTH) { fail(p); p->p = p->end; p->depth--; return b; }
    for (;;) {
        ws_nl(p);
        if (p->p >= p->end) { if (!top) fail(p); break; }
        if (ch(p, 0) == '}') { p->p++; if (top) { fail(p); continue; } break; }
        size_t at = p->p;
        const char *id = name(p);
        P q = *p;
        q.err = 0;
        ws(&q);
        if (!id && ch(p, 0) == '"') { Expr *k = primary(&q); if (k->t == E_LIT) id = k->s; ws(&q); } /* "key" = value in tfvars */
        if (id && ch(&q, 0) == '=' && ch(&q, 1) != '=') {
            q.p++;
            Attr *a = mem(sizeof *a);
            a->name = id;
            a->at = pos_at(p->f, at);
            a->e = expr(&q);
            *b->atail = a;
            b->atail = &a->next;
            ws(&q);
            if (!q.err && ch(&q, 0) && ch(&q, 0) != '\n' && ch(&q, 0) != '}') fail(&q);
        } else if (id) {
            Block *k = mem(sizeof *k);
            k->type = id;
            k->at = pos_at(p->f, at);
            for (;;) {
                ws(&q);
                const char *l = NULL;
                if (ch(&q, 0) == '"') { Expr *e = primary(&q); l = e->t == E_LIT ? e->s : "?"; }
                else if (name_start(ch(&q, 0))) l = name(&q);
                if (!l || q.err) break;
                if (k->nlabel < 3) k->label[k->nlabel++] = l;
            }
            if (!q.err && eat(&q, "{")) {
                k->body = body(&q, 0);
                *b->btail = k;
                b->btail = &k->next;
            } else fail(&q);
        } else fail(&q);
        if (q.err) { if (!p->err) p->err = q.err; if (q.p <= at) q.p = at + 1; p->p = q.p < q.end ? q.p : q.end; skip_line(p); }
        else p->p = q.p;
    }
    p->depth--;
    return b;
}

/* ---------- files and directories ---------- */

static TFile *g_files, **g_tail = &g_files;
static Dir *g_dirs;
static struct Note { char *path; TFile *f; struct Note *next; } *g_notes[1024];
static int g_modules;
static long g_steps;

TFile *hcl_files(void) { return g_files; }
int hcl_is_var_file(const TFile *f) { return sc_ends(f->path, ".tfvars"); }

/* Resolves "." and ".." textually. */
static char *normal(const char *path) {
    char *in = xstrdup(path), *out = mem(strlen(path) + 4);
    size_t part[256];
    int np = 0, abs = 0;
    for (char *c = in; *c; c++) if (*c == '\\') *c = '/';
    size_t n = 0;
    if (*in == '/') { out[n++] = '/'; abs = 1; }
    for (char *c = in; *c;) {
        size_t l = strcspn(c, "/");
        if (l == 2 && !memcmp(c, "..", 2) && np && strncmp(out + part[np - 1], "..", 2)) n = part[--np];
        else if (l == 2 && !memcmp(c, "..", 2) && abs && !np) { /* above the root */ }
        else if (l && !(l == 1 && *c == '.') && np < 256) {
            part[np++] = n;
            memmove(out + n, c, l);
            n += l;
            out[n++] = '/';
        }
        c += l + (c[l] == '/');
    }
    if (np) n--;
    else if (!abs) out[n++] = '.';
    out[n] = 0;
    free(in);
    return out;
}
static char *dir_of(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s == path ? str("/") : strn(path, (size_t)(s - path)) : str(".");
}
static char *join_path(const char *d, const char *rel) { char *j = xasprintf("%s/%s", d, rel), *n = normal(j); free(j); return n; }
static unsigned hash(const char *s) { unsigned h = 5381; while (*s) h = h * 33 ^ (unsigned char)*s++; return h; }

void hcl_note_path(const char *path) {
    static const char *const EXT[] = {".json", ".tpl", ".tftpl", ".tmpl", ".template", ".sh", ".yaml", ".yml", ".txt", ".pem", ".key", NULL};
    int ok = 0;
    for (int i = 0; EXT[i]; i++) ok |= sc_ends(path, EXT[i]);
    if (!ok) return;
    struct Note *n = mem(sizeof *n);
    n->path = normal(path);
    unsigned h = hash(n->path) % 1024;
    n->next = g_notes[h];
    g_notes[h] = n;
}
/* Only files met during the scan can be read, so a configuration cannot point us elsewhere. */
static TFile *data_file(const char *path) {
    for (struct Note *n = g_notes[hash(path) % 1024]; n; n = n->next) {
        if (strcmp(n->path, path)) continue;
        if (n->f) return n->f;
        size_t len;
        char *t = read_file(path, &len, MAX_TEXT);
        if (!t) return NULL;
        for (size_t i = 0; i < len; i++) if (!t[i]) t[i] = ' ';
        n->f = mem(sizeof *n->f);
        n->f->path = n->path;
        n->f->show = n->path;
        n->f->src = t;
        lex_file(&n->f->x, L_BASH, t, len);
        memcpy(n->f->x.code, t, len); /* no comments in data */
        n->f->x.lang = L_TF;
        return n->f;
    }
    return NULL;
}

void hcl_add_file(char *path, char *src, Lexed *x) {
    TFile *f = mem(sizeof *f);
    f->path = normal(path);
    f->show = path;
    f->src = src;
    f->x = *x;
    P p = {f, x->code, 0, x->len, 0, 0, 0, 0};
    if (x->len >= 3 && !memcmp(src, "\xEF\xBB\xBF", 3)) p.p = 3;
    f->body = body(&p, 1);
    if (p.err) fprintf(stderr, "warning: %s:%d: cannot parse, part of the file was not checked\n", path, p.err);
    *g_tail = f;
    g_tail = &f->next;
}

static Dir *find_dir(const char *path) { for (Dir *d = g_dirs; d; d = d->next) if (!strcmp(d->path, path)) return d; return NULL; }
const Attr *body_attr(const Body *b, const char *nm) { for (const Attr *a = b ? b->attrs : NULL; a; a = a->next) if (!strcmp(a->name, nm)) return a; return NULL; }
int hcl_local_source(const Block *b, const char **src) {
    const Attr *a = body_attr(b->body, "source");
    *src = a && a->e->t == E_LIT ? a->e->s : NULL;
    return *src && (sc_starts(*src, "./") || sc_starts(*src, "../") || !strcmp(*src, ".") || !strcmp(*src, ".."));
}
static int same_block(const Block *a, const Block *b) {
    if (strcmp(a->type, b->type) || a->nlabel != b->nlabel) return 0;
    for (int i = 0; i < a->nlabel; i++) if (strcmp(a->label[i], b->label[i])) return 0;
    return 1;
}
static void override(Body *all, const Block *o) {
    for (Block *b = all->blocks; b; b = b->next) {
        if (!same_block(b, o)) continue;
        Body *m = new_body();
        for (const Attr *a = b->body->attrs; a; a = a->next) if (!body_attr(o->body, a->name)) { Attr *c = mem(sizeof *c); *c = *a; c->next = NULL; *m->atail = c; m->atail = &c->next; }
        for (const Attr *a = o->body->attrs; a; a = a->next) { Attr *c = mem(sizeof *c); *c = *a; c->next = NULL; *m->atail = c; m->atail = &c->next; }
        for (const Block *k = b->body->blocks; k; k = k->next) {
            int replaced = 0;
            for (const Block *n = o->body->blocks; n; n = n->next) replaced |= !strcmp(n->type, k->type);
            if (!replaced) { Block *c = mem(sizeof *c); *c = *k; c->next = NULL; *m->btail = c; m->btail = &c->next; }
        }
        for (const Block *n = o->body->blocks; n; n = n->next) { Block *c = mem(sizeof *c); *c = *n; c->next = NULL; *m->btail = c; m->btail = &c->next; }
        b->body = m;
        return;
    }
}

Dir *hcl_link(void) {
    for (int pass = 0; pass < 2; pass++)
        for (TFile *f = g_files; f; f = f->next) {
            if (hcl_is_var_file(f)) continue;
            const char *base = strrchr(f->path, '/');
            base = base ? base + 1 : f->path;
            int over = !strcmp(base, "override.tf") || sc_ends(base, "_override.tf");
            if (over != pass) continue;
            char *dp = dir_of(f->path);
            Dir *d = find_dir(dp);
            if (!d) { d = mem(sizeof *d); d->path = dp; d->all.btail = &d->all.blocks; d->all.atail = &d->all.attrs; d->next = g_dirs; g_dirs = d; }
            for (const Block *b = f->body->blocks; b; b = b->next) {
                if (over && strcmp(b->type, "locals")) {
                    int have = 0;
                    for (const Block *o = d->all.blocks; o; o = o->next) have |= same_block(o, b);
                    if (have) { override(&d->all, b); continue; }
                }
                Block *c = mem(sizeof *c);
                *c = *b;
                c->next = NULL;
                *d->all.btail = c;
                d->all.btail = &c->next;
            }
        }
    for (Dir *d = g_dirs; d; d = d->next)
        for (const Block *b = d->all.blocks; b; b = b->next) {
            const char *s;
            if (strcmp(b->type, "module")) continue;
            Dir *t = hcl_local_source(b, &s) ? find_dir(join_path(d->path, s)) : NULL;
            if (t && t != d) t->called = 1;
        }
    return g_dirs;
}

/* ---------- values ---------- */

struct Memo { const void *key; Value *v; struct Memo *next; };
#define NMEMO 256
static Value BUSY;

Value *hcl_new(VType t, Pos at) { Value *v = mem(sizeof *v); v->t = t; v->at = at; return v; }
Value *hcl_str(Pos at, const char *s) { Value *v = hcl_new(V_STR, at); v->s = str(s); return v; }
static Value *boolean(Pos at, int b) { Value *v = hcl_new(V_BOOL, at); v->num = b; v->s = b ? "true" : "false"; return v; }
static Value *number(Pos at, double d) { char t[40]; snprintf(t, sizeof t, "%.15g", d); Value *v = hcl_new(V_NUM, at); v->num = d; v->s = str(t); return v; }
static Value *copy(const Value *v) { Value *c = mem(sizeof *c); *c = *v; return c; }
static int scalar(const Value *v) { return v->t == V_BOOL || v->t == V_NUM || v->t == V_STR; }
int hcl_known(const Value *v) { return v && scalar(v) && !(v->flags & VF_PART); }

void hcl_push(Value *c, const char *key, Pos kp, Value *v) {
    if (c->n >= MAX_ITEMS) { c->flags |= VF_OPEN; return; }
    if (key) for (int i = 0; i < c->n; i++) if (!strcmp(c->k[i], key)) { c->v[i] = v; c->kp[i] = kp; return; }
    if (!(c->n & (c->n - 1))) {
        size_t n = c->n ? (size_t)c->n * 2 : 1;
        Value **nv = mem(n * sizeof *nv);
        if (c->n) memcpy(nv, c->v, (size_t)c->n * sizeof *nv);
        c->v = nv;
        if (key) {
            const char **nk = mem(n * sizeof *nk);
            Pos *np = mem(n * sizeof *np);
            if (c->n) { memcpy(nk, c->k, (size_t)c->n * sizeof *nk); memcpy(np, c->kp, (size_t)c->n * sizeof *np); }
            c->k = nk;
            c->kp = np;
        }
    }
    if (key) { c->k[c->n] = key; c->kp[c->n] = kp; }
    c->v[c->n++] = v;
}
static Value *lookup(const Value *o, const char *key, Pos *at) {
    for (int i = 0; o && o->t == V_OBJ && i < o->n; i++) if (!strcmp(o->k[i], key)) { if (at) *at = o->kp[i]; return o->v[i]; }
    return NULL;
}
Value *hcl_get(const Value *o, const char *key, Pos *at) { Value *v = lookup(o, key, at); return v && v->t != V_NULL ? v : NULL; }

static void add_ref(Value *v, Res *r, Mod *m, const char *text) {
    int n = 0;
    for (Ref *k = v->refs; k; k = k->next, n++) if (k->res == r && k->mod == m && !strcmp(k->text, text)) return;
    if (n >= 24) return;
    Ref *k = mem(sizeof *k);
    *k = (Ref){r, m, text, v->refs};
    v->refs = k;
}
static void take_refs(Value *v, const Value *from) { if (from && from != v) for (const Ref *k = from->refs; k; k = k->next) add_ref(v, k->res, k->mod, k->text); }
static int refs_in(const Value *v, const Res *r, int depth, int *left) {
    if (!v || depth > 12 || --*left < 0) return 0;
    for (const Ref *k = v->refs; k; k = k->next) if (k->res == r) return 1;
    if (v->doc && refs_in(v->doc, r, depth + 1, left)) return 1;
    for (int i = 0; i < v->n; i++) if (refs_in(v->v[i], r, depth + 1, left)) return 1;
    return 0;
}
int hcl_refs(const Value *v, const Res *r) { int left = 20000; return refs_in(v, r, 0, &left); }
char *hcl_address(const Res *r) {
    Buf b = {0};
    const char *path[32];
    int n = 0;
    for (const Mod *m = r->mod; m && m->call && n < 32; m = m->parent) path[n++] = m->call->label[0];
    while (n--) buf_printf(&b, "module.%s.", path[n]);
    buf_printf(&b, "%s%s.%s", r->data ? "data." : "", r->type, r->name);
    return b.p;
}

/* ---------- evaluation ---------- */

static Value *eval(Mod *m, const Expr *e, Scope *sc, int depth);
static Value *unknown(Pos at) { return hcl_new(V_UNKNOWN, at); }
static void add_text(Buf *b, const Value *v, int *part) {
    if (scalar(v)) { buf_puts(b, v->s); if (v->flags & VF_PART) *part = 1; return; }
    *part = 1;
    buf_printf(b, "${%s}", v->refs ? v->refs->text : "?");
}

static Scope *bind(Scope *next, const char *nm, Value *v) { Scope *s = mem(sizeof *s); *s = (Scope){nm, v, next}; return s; }

static Value *memo(Mod *m, const void *key, Value *set) {
    if (!m->memo) m->memo = mem(NMEMO * sizeof *m->memo);
    struct Memo *b = &m->memo[((uintptr_t)key >> 4) % NMEMO];
    for (; b->key; b = b->next) {
        if (b->key == key) { if (set) b->v = set; return b->v; }
        if (!b->next) b->next = mem(sizeof *b);
    }
    if (set) { b->key = key; b->v = set; }
    return set;
}
static Value *eval_once(Mod *m, const Expr *e, int depth) {
    Value *v = memo(m, e, NULL);
    if (v == &BUSY) return NULL; /* cycle */
    if (v) return v;
    memo(m, e, &BUSY);
    v = eval(m, e, NULL, depth + 1);
    memo(m, e, v);
    return v;
}

static const Block *find_block(const Mod *m, const char *type, const char *l0) {
    for (const Block *b = m->dir ? m->dir->all.blocks : NULL; b; b = b->next) if (!strcmp(b->type, type) && b->nlabel && !strcmp(b->label[0], l0)) return b;
    return NULL;
}
static Value *via(Value *v) { v = copy(v); v->flags |= VF_VIA; return v; }

static Value *variable(Mod *m, const char *nm, Pos at, int depth) {
    for (Scope *s = m->inputs; s; s = s->next) {
        if (strcmp(s->name, nm)) continue;
        if (!s->v) { /* module argument, evaluated on first use in the caller's scope */
            s->v = unknown(at);
            s->v = eval(m->parent, body_attr(m->call->body, nm)->e, m->scope, depth + 1);
        }
        return via(s->v);
    }
    const Block *b = find_block(m, "variable", nm);
    const Attr *d = b ? body_attr(b->body, "default") : NULL;
    Value *v = d ? eval_once(m, d->e, depth) : NULL;
    if (v) return via(v);
    v = unknown(at);
    char *t = xasprintf("var.%s", nm);
    add_ref(v, NULL, m, str(t));
    free(t);
    return v;
}

/* Structure of the policy behind data "aws_iam_policy_document", in the shape of its JSON. */
static Value *policy_document(Res *r, int depth);
static Res *find_res(Mod *m, int data, const char *type, const char *nm) {
    for (int i = 0; i < m->nres; i++) if (m->res[i].data == data && !strcmp(m->res[i].name, nm) && !strcmp(m->res[i].type, type)) return &m->res[i];
    return NULL;
}
static Mod *g_mods, **g_mtail;

static Value *resource(Mod *m, int data, const char *type, const char *nm, const char *attr, Pos at, int depth) {
    Res *r = find_res(m, data, type, nm);
    char *t = xasprintf("%s%s.%s%s%s", data ? "data." : "", type, nm, attr ? "." : "", attr ? attr : "");
    const char *text = str(t);
    free(t);
    Value *v = NULL;
    if (r && attr && depth < MAX_DEPTH) {
        const Attr *a = body_attr(r->b->body, attr);
        int plain = a && !body_attr(r->b->body, "for_each") && !body_attr(r->b->body, "count");
        if (plain && (v = eval_once(m, a->e, depth))) v = via(v);
        else if (data && !strcmp(attr, "json") && !strcmp(type, "aws_iam_policy_document") && !r->busy) {
            r->busy = 1;
            Value *d = policy_document(r, depth);
            r->busy = 0;
            v = hcl_str(at, "");
            v->flags |= VF_PART | VF_VIA;
            v->doc = d;
        } else if (data && !strcmp(type, "template_file") && !strcmp(attr, "rendered") && (a = body_attr(r->b->body, "template")) && (v = eval_once(m, a->e, depth))) v = via(v);
        else if (data && !strcmp(type, "aws_caller_identity")) { v = hcl_str(at, "${self}"); v->flags |= VF_PART; }
    }
    if (!v) v = unknown(at);
    add_ref(v, r, m, text);
    return v;
}

static Value *step(Value *v, const char *key, double idx, int is_idx, Pos at) {
    if (v->t == V_STR && v->doc) v = v->doc;
    Value *r = NULL;
    if (v->t == V_OBJ && key) r = lookup(v, key, NULL);
    else if (v->t == V_LIST && is_idx && idx >= 0 && idx < v->n) r = v->v[(int)idx];
    if (!r) { r = unknown(at); take_refs(r, v); return r; }
    if (v->flags & VF_VIA || v->refs) { r = copy(r); r->flags |= v->flags & VF_VIA; take_refs(r, v); }
    return r;
}
static Value *apply(Mod *m, Value *v, const Expr *e, Scope *sc, int depth) { /* one trailing .x or [x] of e */
    if (e->t == E_SPLAT) {
        if (v->t == V_LIST || v->t == V_UNKNOWN) return v;
        Value *l = hcl_new(V_LIST, v->at);
        if (v->t != V_NULL) hcl_push(l, NULL, l->at, v);
        return l;
    }
    Value *k = e->t == E_INDEX ? eval(m, e->v[1], sc, depth) : NULL;
    if (k && !hcl_known(k)) { Value *u = unknown(e->at); take_refs(u, v); take_refs(u, k); return u; }
    const char *key = k ? k->s : e->s;
    int is_idx = k && (k->t == V_NUM || (*key && strspn(key, "0123456789") == strlen(key)));
    double idx = is_idx ? strtod(key, NULL) : 0;
    if (e->each && v->t == V_LIST) {
        Value *l = hcl_new(V_LIST, v->at);
        l->flags = v->flags;
        take_refs(l, v);
        for (int i = 0; i < v->n; i++) hcl_push(l, NULL, l->at, step(v->v[i], key, idx, is_idx, e->at));
        return l;
    }
    return step(v, key, idx, is_idx, e->at);
}

static Value *traverse(Mod *m, const Expr *e, Scope *sc, int depth) {
    const Expr *link[MAX_DEPTH + 2];
    int n = 0, i;
    const Expr *root = e;
    while ((root->t == E_ATTR || root->t == E_INDEX || root->t == E_SPLAT) && n <= MAX_DEPTH) { link[n++] = root; root = root->v[0]; }
    for (i = 0; i < n / 2; i++) { const Expr *t = link[i]; link[i] = link[n - 1 - i]; link[n - 1 - i] = t; }
    i = 0;
    Value *v = NULL;
    if (root->t != E_NAME) v = eval(m, root, sc, depth);
    else {
        const char *w = root->s;
#define NEXT_NAME() (i < n && link[i]->t == E_ATTR ? link[i++]->s : NULL)
#define SKIP_INDEX() while (i < n && link[i]->t != E_ATTR) i++
        for (const Scope *s = sc; s && !v; s = s->next) if (!strcmp(s->name, w)) v = s->v;
        if (v) { /* loop variable */ }
        else if (!strcmp(w, "true") || !strcmp(w, "false")) v = boolean(root->at, *w == 't');
        else if (!strcmp(w, "null")) v = hcl_new(V_NULL, root->at);
        else if (!m->dir) v = unknown(root->at);
        else if (!strcmp(w, "var")) { const char *k = NEXT_NAME(); v = k ? variable(m, k, root->at, depth) : unknown(root->at); }
        else if (!strcmp(w, "local")) {
            const char *k = NEXT_NAME();
            for (const Block *b = m->dir->all.blocks; k && b && !v; b = b->next) {
                const Attr *a = !strcmp(b->type, "locals") ? body_attr(b->body, k) : NULL;
                if (a && (v = eval_once(m, a->e, depth))) v = via(v);
            }
            if (!v) v = unknown(root->at);
        } else if (!strcmp(w, "module")) {
            const char *k = NEXT_NAME();
            SKIP_INDEX();
            const char *o = NEXT_NAME();
            for (Mod *c = g_mods; k && o && c; c = c->next) {
                if (c->parent != m || strcmp(c->call->label[0], k)) continue;
                const Block *b = find_block(c, "output", o);
                const Attr *a = b ? body_attr(b->body, "value") : NULL;
                if (a && (v = eval_once(c, a->e, depth))) { v = via(v); break; }
            }
            if (!v) {
                v = unknown(root->at);
                char *t = xasprintf("module.%s.%s", k ? k : "?", o ? o : "?");
                add_ref(v, NULL, m, str(t));
                free(t);
            }
        } else if (!strcmp(w, "path")) {
            const char *k = NEXT_NAME();
            v = k && !strcmp(k, "module") ? hcl_str(root->at, m->dir->path) : unknown(root->at);
            if (k && !strcmp(k, "root")) { Mod *top = m; while (top->parent) top = top->parent; v = hcl_str(root->at, top->dir->path); }
        } else if (!strcmp(w, "terraform") || !strcmp(w, "self") || !strcmp(w, "each") || !strcmp(w, "count")) { NEXT_NAME(); v = unknown(root->at); }
        else {
            int data = !strcmp(w, "data");
            const char *type = data ? NEXT_NAME() : w, *nm = NEXT_NAME();
            if (type && nm) { SKIP_INDEX(); const char *a = NEXT_NAME(); v = resource(m, data, type, nm, a, root->at, depth); }
            else v = unknown(root->at);
        }
    }
    for (; i < n; i++) v = apply(m, v, link[i], sc, depth);
    return v;
}

static void relocate(Value *v, Pos at) {
    v->at = at;
    for (int i = 0; i < v->n; i++) { if (v->kp) v->kp[i] = at; relocate(v->v[i], at); }
}

Value *hcl_doc(Value *v) {
    if (!v) return NULL;
    if (v->t == V_OBJ || v->t == V_LIST) return v;
    if (v->doc) return hcl_doc(v->doc);
    if (v->t != V_STR || (v->flags & VF_PART)) return NULL;
    const char *s = v->s;
    while (sc_isspace(*s)) s++;
    if (*s != '{' && *s != '[') return NULL;
    TFile *f = mem(sizeof *f); /* JSON built by string functions: parse the text, keep the position */
    size_t n = strlen(s);
    lex_file(&f->x, L_BASH, s, n);
    memcpy(f->x.code, s, n);
    f->path = f->show = v->at.f ? v->at.f->path : str("?");
    P p = {f, f->x.code, 0, n, 0, 1, 0, 1};
    Expr *e = expr(&p);
    if (!p.err) { Mod none = {0}; v->doc = eval(&none, e, NULL, 0); }
    if (v->doc) relocate(v->doc, v->at);
    lex_free(&f->x);
    return v->doc;
}

static Value *text_value(Pos at, Buf *b, int part) {
    Value *v = hcl_new(V_STR, at);
    if (b->n > MAX_TEXT) { b->n = 0; part = 1; }
    v->s = b->n ? strn(b->p, b->n) : "";
    if (part) v->flags |= VF_PART;
    buf_free(b);
    return v;
}

static Value *template_value(Mod *m, const Expr *e, Scope *sc, int depth) {
    if (e->n == 1 && !e->doc && e->v[0]->t != E_LIT) { /* "${x}" is x */
        Value *v = eval(m, e->v[0], sc, depth);
        if (v->t != V_NULL && v->t != V_UNKNOWN) return v;
    }
    Buf b = {0};
    int part = 0;
    Value *refs = unknown(e->at);
    for (int i = 0; i < e->n && b.n <= MAX_TEXT; i++) { Value *k = eval(m, e->v[i], sc, depth); add_text(&b, k, &part); take_refs(refs, k); }
    Value *v = text_value(e->at, &b, part);
    v->refs = refs->refs;
    if (e->doc) v->doc = eval(m, e->doc, sc, depth);
    return v;
}

static Value *read_text(Mod *m, const char *path, Pos at, int render, Scope *sc, int depth) {
    TFile *f = data_file(normal(path));
    if (!f) { char *rel = m->dir ? join_path(m->dir->path, path) : NULL; f = rel ? data_file(rel) : NULL; }
    if (!f) return unknown(at);
    Expr *d = document(f, 0, f->x.len, 0);
    d->at = (Pos){f, 1, 1};
    if (render) return template_value(m, d, sc, depth);
    Value *v = hcl_new(V_STR, d->at);
    v->s = f->src;
    if (d->doc) { Mod none = {0}; v->doc = eval(&none, d->doc, NULL, depth); }
    return v;
}

static int truth(const Value *v) { return !hcl_known(v) ? -1 : v->t == V_NUM ? v->num != 0 : !strcmp(v->s, "true"); }
static int equal(const Value *a, const Value *b) { /* -1: cannot tell */
    if (a->t == V_UNKNOWN || b->t == V_UNKNOWN) return -1;
    if (a->t == V_NULL || b->t == V_NULL) return a->t == b->t;
    if (hcl_known(a) && hcl_known(b)) return !strcmp(a->s, b->s);
    if ((a->t == V_LIST || a->t == V_OBJ) && (b->t == V_LIST || b->t == V_OBJ) && !(a->flags & VF_OPEN) && !(b->flags & VF_OPEN) && (!a->n || !b->n)) return a->n == b->n;
    return -1;
}

static void flatten(Value *out, const Value *v, int depth) {
    if (v->t != V_LIST || depth > 8) { hcl_push(out, NULL, out->at, (Value *)v); return; }
    out->flags |= v->flags & VF_OPEN;
    for (int i = 0; i < v->n && out->n < MAX_ITEMS; i++) flatten(out, v->v[i], depth + 1);
}

static Value *call(Mod *m, const Expr *e, Scope *sc, int depth) {
    const char *f = e->s;
    int n = e->n, known = 1;
    Value *a[16];
    if (n > 16) n = 16;
    for (int i = 0; i < n; i++) { a[i] = eval(m, e->v[i], sc, depth); if (a[i]->t == V_UNKNOWN) known = 0; }
    if (e->each && n && a[n - 1]->t == V_LIST) { /* f(list...) */
        Value *l = a[--n];
        for (int i = 0; i < l->n && n < 16; i++) a[n++] = l->v[i];
    }
    Value *r = NULL;
#define IS(x) (!strcmp(f, x))
    if (n && (IS("sensitive") || IS("nonsensitive") || IS("base64encode") || IS("base64gzip") || IS("tostring") || IS("trimspace") || IS("chomp") || IS("tolist") || IS("toset") ||
              IS("tomap") || IS("distinct") || IS("sort") || IS("tobool") || IS("tonumber") || IS("ephemeralasnull") || IS("textencodebase64") || IS("unsensitive"))) return a[0];
    if (n && (IS("jsonencode") || IS("yamlencode"))) { r = hcl_str(e->at, ""); r->flags = VF_PART; r->doc = a[0]; take_refs(r, a[0]); return r; }
    if (n && (IS("jsondecode") || IS("yamldecode"))) { if ((r = hcl_doc(a[0]))) return r; }
    if (IS("try")) { for (int i = 0; i < n; i++) if (a[i]->t != V_UNKNOWN) return a[i]; }
    if (IS("coalesce")) { for (int i = 0; i < n && a[i]->t != V_UNKNOWN; i++) if (a[i]->t != V_NULL && !(scalar(a[i]) && !*a[i]->s)) return a[i]; }
    if (IS("coalescelist")) { for (int i = 0; i < n && a[i]->t == V_LIST; i++) if (a[i]->n) return a[i]; }
    if (n && (IS("file") || IS("filebase64")) && hcl_known(a[0])) return read_text(m, a[0]->s, e->at, 0, NULL, depth);
    if (n > 1 && IS("templatefile") && hcl_known(a[0])) {
        Scope *in = NULL;
        for (int i = 0; a[1]->t == V_OBJ && i < a[1]->n; i++) in = bind(in, a[1]->k[i], a[1]->v[i]);
        Mod none = {0};
        none.dir = NULL;
        r = read_text(&none, a[0]->s, e->at, 1, in, depth);
        if (r->t == V_UNKNOWN && m->dir) { char *j = join_path(m->dir->path, a[0]->s); r = read_text(&none, j, e->at, 1, in, depth); }
        return r;
    }
    if (IS("concat") || IS("flatten") || IS("setunion") || IS("compact")) {
        r = hcl_new(V_LIST, n ? a[0]->at : e->at);
        for (int i = 0; i < n; i++) {
            take_refs(r, a[i]);
            r->flags |= a[i]->flags & VF_VIA;
            if (a[i]->t != V_LIST) { r->flags |= VF_OPEN; continue; }
            r->flags |= a[i]->flags & VF_OPEN;
            if (IS("flatten")) { flatten(r, a[i], 0); continue; }
            for (int k = 0; k < a[i]->n; k++) if (!IS("compact") || !(a[i]->v[k]->t == V_NULL || (hcl_known(a[i]->v[k]) && !*a[i]->v[k]->s))) hcl_push(r, NULL, r->at, a[i]->v[k]);
        }
        return r;
    }
    if (IS("merge")) {
        r = hcl_new(V_OBJ, n ? a[0]->at : e->at);
        for (int i = 0; i < n; i++) {
            take_refs(r, a[i]);
            if (a[i]->t == V_NULL) continue;
            if (a[i]->t != V_OBJ) { r->flags |= VF_OPEN; continue; }
            r->flags |= a[i]->flags & VF_OPEN;
            for (int k = 0; k < a[i]->n; k++) hcl_push(r, a[i]->k[k], a[i]->kp[k], a[i]->v[k]);
        }
        return r;
    }
    if (n > 1 && IS("lookup") && a[0]->t == V_OBJ && hcl_known(a[1])) {
        if ((r = lookup(a[0], a[1]->s, NULL))) return r;
        if (n > 2 && !(a[0]->flags & VF_OPEN)) return a[2];
    }
    if (n && known) {
        int list = a[0]->t == V_LIST && !(a[0]->flags & VF_OPEN), obj = a[0]->t == V_OBJ && !(a[0]->flags & VF_OPEN);
        if (IS("length") && (list || obj)) return number(e->at, a[0]->n);
        if (IS("length") && hcl_known(a[0])) return number(e->at, (double)strlen(a[0]->s));
        if (n > 1 && IS("contains") && list) {
            int open = 0;
            for (int i = 0; i < a[0]->n; i++) { int q = equal(a[0]->v[i], a[1]); if (q == 1) return boolean(e->at, 1); open |= q < 0; }
            if (!open) return boolean(e->at, 0);
        }
        if ((IS("keys") || IS("values")) && a[0]->t == V_OBJ) {
            r = hcl_new(V_LIST, a[0]->at);
            r->flags = a[0]->flags;
            for (int i = 0; i < a[0]->n; i++) hcl_push(r, NULL, r->at, IS("keys") ? hcl_str(a[0]->kp[i], a[0]->k[i]) : a[0]->v[i]);
            return r;
        }
        if (n > 1 && IS("element") && list && a[0]->n && a[1]->t == V_NUM && a[1]->num >= 0) return a[0]->v[(long)a[1]->num % a[0]->n];
        if (IS("one") && list) return a[0]->n ? a[0]->v[0] : hcl_new(V_NULL, e->at);
        if (IS("reverse") && list) { r = hcl_new(V_LIST, a[0]->at); for (int i = a[0]->n; i--;) hcl_push(r, NULL, r->at, a[0]->v[i]); return r; }
        if ((IS("anytrue") || IS("alltrue")) && list) {
            int want = IS("anytrue"), open = 0;
            for (int i = 0; i < a[0]->n; i++) { int t = truth(a[0]->v[i]); if (t == want) return boolean(e->at, want); open |= t < 0; }
            if (!open) return boolean(e->at, !want);
        }
        if ((IS("lower") || IS("upper")) && scalar(a[0])) {
            r = copy(a[0]);
            char *s = str(a[0]->s);
            for (char *c = s; *c; c++) *c = (char)(IS("lower") ? sc_lower(*c) : *c >= 'a' && *c <= 'z' ? *c - 32 : *c);
            r->s = s;
            r->t = V_STR;
            return r;
        }
        if (n > 1 && (IS("startswith") || IS("endswith")) && hcl_known(a[0]) && hcl_known(a[1])) return boolean(e->at, IS("startswith") ? sc_starts(a[0]->s, a[1]->s) : sc_ends(a[0]->s, a[1]->s));
        if (n > 1 && IS("split") && hcl_known(a[0]) && hcl_known(a[1]) && *a[0]->s) {
            r = hcl_new(V_LIST, a[1]->at);
            const char *s = a[1]->s, *q;
            for (; (q = strstr(s, a[0]->s)) && r->n < MAX_ITEMS; s = q + strlen(a[0]->s)) { Value *k = hcl_new(V_STR, r->at); k->s = strn(s, (size_t)(q - s)); hcl_push(r, NULL, r->at, k); }
            hcl_push(r, NULL, r->at, hcl_str(r->at, s));
            return r;
        }
        if (n > 2 && IS("replace") && hcl_known(a[0]) && hcl_known(a[1]) && hcl_known(a[2]) && *a[1]->s && *a[1]->s != '/') {
            Buf b = {0};
            const char *s = a[0]->s, *q;
            for (; (q = strstr(s, a[1]->s)) && b.n <= MAX_TEXT; s = q + strlen(a[1]->s)) { buf_add(&b, s, (size_t)(q - s)); buf_puts(&b, a[2]->s); }
            buf_puts(&b, s);
            return text_value(a[0]->at, &b, 0);
        }
    }
    if (n > 1 && IS("join") && hcl_known(a[0]) && a[1]->t == V_LIST) {
        Buf b = {0};
        int part = (a[1]->flags & VF_OPEN) != 0;
        for (int i = 0; i < a[1]->n && b.n <= MAX_TEXT; i++) { if (i) buf_puts(&b, a[0]->s); add_text(&b, a[1]->v[i], &part); }
        r = text_value(e->at, &b, part);
        for (int i = 0; i < a[1]->n; i++) take_refs(r, a[1]->v[i]);
        return r;
    }
    if (n && IS("format") && hcl_known(a[0])) {
        Buf b = {0};
        int part = 0, next = 1;
        for (const char *s = a[0]->s; *s && b.n <= MAX_TEXT; s++) {
            if (*s != '%') { buf_addc(&b, *s); continue; }
            if (*++s == '%') { buf_addc(&b, '%'); continue; }
            while (*s && strchr("-+ #0123456789.", *s)) s++;
            if (!*s) break;
            if (next < n) add_text(&b, a[next++], &part); else part = 1;
        }
        r = text_value(e->at, &b, part);
        for (int i = 1; i < n; i++) take_refs(r, a[i]);
        return r;
    }
#undef IS
    r = unknown(e->at);
    for (int i = 0; i < n; i++) { take_refs(r, a[i]); for (int k = 0; k < a[i]->n && k < 24; k++) take_refs(r, a[i]->v[k]); }
    return r;
}

static Value *eval_bin(const Expr *e, Value *a, Value *b) {
    const char *o = e->s;
    int ta = truth(a), tb = truth(b);
    if (*o == '|') { if (ta == 1 || tb == 1) return boolean(e->at, 1); if (!ta && !tb) return boolean(e->at, 0); }
    else if (*o == '&') { if (!ta || !tb) return boolean(e->at, 0); if (ta == 1 && tb == 1) return boolean(e->at, 1); }
    else if (!strcmp(o, "==") || !strcmp(o, "!=")) { int q = equal(a, b); if (q >= 0) return boolean(e->at, q == (*o == '=')); }
    else if (hcl_known(a) && hcl_known(b)) {
        double x = strtod(a->s, NULL), y = strtod(b->s, NULL);
        if (*o == '+') return number(e->at, x + y);
        if (*o == '-') return number(e->at, x - y);
        if (*o == '*') return number(e->at, x * y);
        if (*o == '/' && y != 0) return number(e->at, x / y);
        if (*o == '<') return boolean(e->at, o[1] ? x <= y : x < y);
        if (*o == '>') return boolean(e->at, o[1] ? x >= y : x > y);
    }
    Value *u = unknown(e->at);
    take_refs(u, a);
    take_refs(u, b);
    return u;
}

static Value *eval_for(Mod *m, const Expr *e, Scope *sc, int depth) {
    Value *c = eval(m, e->v[0], sc, depth);
    int obj = *e->s == '{', cond = obj ? 3 : 2;
    Value *out = hcl_new(obj ? V_OBJ : V_LIST, e->at);
    out->flags |= c->flags & (VF_OPEN | VF_VIA);
    take_refs(out, c);
    int n = c->t == V_LIST || c->t == V_OBJ ? c->n : 0, blind = c->t == V_UNKNOWN;
    if (blind) { n = 1; out->flags |= VF_OPEN; } /* once with unknown items, to see literals in the body */
    for (int i = 0; i < n && out->n < MAX_ITEMS && g_steps > 0; i++) {
        Value *item = blind ? unknown(e->at) : c->v[i], *key = blind ? unknown(e->at) : c->t == V_OBJ ? hcl_str(c->kp[i], c->k[i]) : number(e->at, i);
        if (blind) { take_refs(item, c); take_refs(key, c); }
        Scope *in = e->k2 ? bind(bind(sc, e->k1 ? e->k1 : "?", key), e->k2, item) : bind(sc, e->k1 ? e->k1 : "?", item);
        if (e->n > cond) {
            int t = truth(eval(m, e->v[cond], in, depth));
            if (!t) continue;
            if (t < 0) out->flags |= VF_OPEN;
        }
        Value *k = eval(m, e->v[1], in, depth);
        if (!obj) { hcl_push(out, NULL, out->at, k); continue; }
        Value *v = eval(m, e->v[2], in, depth);
        if (hcl_known(k)) hcl_push(out, k->s, k->at, v);
        else { out->flags |= VF_OPEN; hcl_push(out, "?", v->at, v); }
    }
    return out;
}

static Value *eval(Mod *m, const Expr *e, Scope *sc, int depth) {
    if (depth > MAX_DEPTH || --g_steps < 0) return unknown(e->at);
    depth++;
    Value *v;
    switch (e->t) {
    case E_LIT: v = hcl_new(V_STR, e->at); v->s = e->s; return v;
    case E_NUM: v = hcl_new(V_NUM, e->at); v->s = e->s; v->num = strtod(e->s, NULL); return v;
    case E_TMPL: return template_value(m, e, sc, depth);
    case E_NAME: case E_ATTR: case E_INDEX: case E_SPLAT: return traverse(m, e, sc, depth);
    case E_LIST:
        v = hcl_new(V_LIST, e->at);
        for (int i = 0; i < e->n; i++) hcl_push(v, NULL, v->at, eval(m, e->v[i], sc, depth));
        return v;
    case E_OBJ:
        v = hcl_new(V_OBJ, e->at);
        for (int i = 0; i + 1 < e->n; i += 2) {
            Value *k = e->v[i]->t == E_NAME ? hcl_str(e->v[i]->at, e->v[i]->s) : eval(m, e->v[i], sc, depth), *x = eval(m, e->v[i + 1], sc, depth);
            if (k->t != V_STR && !hcl_known(k)) { v->flags |= VF_OPEN; hcl_push(v, "?", k->at, x); }
            else hcl_push(v, k->s, e->v[i]->at, x);
        }
        return v;
    case E_CALL: return call(m, e, sc, depth);
    case E_COND: {
        Value *c = eval(m, e->v[0], sc, depth);
        int t = truth(c);
        if (t >= 0) return eval(m, e->v[t ? 1 : 2], sc, depth);
        v = unknown(e->at);
        take_refs(v, eval(m, e->v[1], sc, depth));
        take_refs(v, eval(m, e->v[2], sc, depth));
        return v;
    }
    case E_BIN: return eval_bin(e, eval(m, e->v[0], sc, depth), eval(m, e->v[1], sc, depth));
    case E_NOT: { Value *a = eval(m, e->v[0], sc, depth); int t = truth(a); if (t >= 0) return boolean(e->at, !t); v = unknown(e->at); take_refs(v, a); return v; }
    case E_NEG: { Value *a = eval(m, e->v[0], sc, depth); return hcl_known(a) ? number(e->at, -strtod(a->s, NULL)) : unknown(e->at); }
    case E_FOR: return eval_for(m, e, sc, depth);
    case E_UNKNOWN: break;
    }
    return unknown(e->at);
}
static Value *block_value(Mod *m, const Body *b, Pos at, Scope *sc, int depth);
Value *hcl_const(TFile *f, Expr *e) { (void)f; Mod none = {0}; g_steps = MAX_STEPS; return eval(&none, e, NULL, 0); }
Value *hcl_attr(Mod *m, const Expr *e) { return eval(m, e, NULL, 0); }
Value *hcl_block(Mod *m, const Block *b) { return block_value(m, b->body, b->at, NULL, 0); }

/* ---------- blocks ---------- */

static void push_block(Value *o, const char *type, Pos at, Value *v) {
    Value *l = lookup(o, type, NULL);
    if (!l || l->t != V_LIST) { l = hcl_new(V_LIST, at); hcl_push(o, type, at, l); }
    hcl_push(l, NULL, at, v);
}
static Value *pair(Pos at, Value *k, Value *v) { Value *o = hcl_new(V_OBJ, at); hcl_push(o, "key", at, k); hcl_push(o, "value", at, v); return o; }

/* Elements of a for_each or count. Unknown collections give one element with unknown content. */
static int elements(const Value *c, Pos at, Value *out[MAX_COPIES]) {
    int n = 0;
    if (c->t == V_LIST || c->t == V_OBJ) {
        for (int i = 0; i < c->n && n < MAX_COPIES; i++) {
            Value *k = c->t == V_OBJ ? hcl_str(c->kp[i], c->k[i]) : c->v[i], *v = c->v[i];
            if (c->refs) { v = copy(v); take_refs(v, c); }
            out[n++] = pair(at, k, v);
        }
        if (n || !(c->flags & VF_OPEN)) return n;
    }
    if (c->t == V_NULL) return 0;
    Value *u = unknown(at);
    take_refs(u, c);
    out[0] = pair(at, u, u);
    return 1;
}

static Value *block_value(Mod *m, const Body *b, Pos at, Scope *sc, int depth) {
    Value *o = hcl_new(V_OBJ, at);
    if (depth > MAX_DEPTH) return o;
    for (const Attr *a = b->attrs; a; a = a->next) hcl_push(o, a->name, a->at, eval(m, a->e, sc, depth + 1));
    for (const Block *k = b->blocks; k; k = k->next) {
        if (strcmp(k->type, "dynamic") || !k->nlabel) { push_block(o, k->type, k->at, block_value(m, k->body, k->at, sc, depth + 1)); continue; }
        const Attr *fe = body_attr(k->body, "for_each"), *it = body_attr(k->body, "iterator");
        const char *var = it && it->e->t == E_NAME ? it->e->s : k->label[0];
        Value *c = fe ? eval(m, fe->e, sc, depth + 1) : unknown(k->at), *el[MAX_COPIES];
        int n = elements(c, k->at, el);
        for (const Block *in = k->body->blocks; in; in = in->next)
            if (!strcmp(in->type, "content"))
                for (int i = 0; i < n && g_steps > 0; i++) push_block(o, k->label[0], k->at, block_value(m, in->body, k->at, bind(sc, var, el[i]), depth + 1));
    }
    return o;
}

static int instances(Mod *m, const Block *b, Scope *out[MAX_COPIES]) {
    const Attr *fe = body_attr(b->body, "for_each"), *ct = body_attr(b->body, "count");
    if (fe) {
        Value *el[MAX_COPIES];
        int n = elements(eval(m, fe->e, NULL, 0), fe->at, el);
        for (int i = 0; i < n; i++) out[i] = bind(NULL, "each", el[i]);
        return n;
    }
    if (ct) {
        Value *c = eval(m, ct->e, NULL, 0);
        double want = hcl_known(c) ? strtod(c->s, NULL) : 1;
        int known = hcl_known(c), n = want >= MAX_COPIES ? MAX_COPIES : want > 0 ? (int)want : 0;
        if (known && c->t == V_BOOL) n = c->num != 0;
        for (int i = 0; i < n; i++) {
            Value *o = hcl_new(V_OBJ, ct->at);
            hcl_push(o, "index", ct->at, known ? number(ct->at, i) : unknown(ct->at));
            out[i] = bind(NULL, "count", o);
        }
        return n;
    }
    out[0] = NULL;
    return 1;
}

static void raise_case(Value *o, const char *from, const char *to, Value *stmt) { Pos at; Value *v = hcl_get(o, from, &at); if (v) hcl_push(stmt, to, at, v); }

static Value *policy_document(Res *r, int depth) {
    Mod *m = r->mod;
    Value *o = block_value(m, r->b->body, r->b->at, NULL, depth), *doc = hcl_new(V_OBJ, r->b->at), *list = hcl_new(V_LIST, r->b->at), *st = hcl_get(o, "statement", NULL);
    static const char *const FROM[] = {"source_policy_documents", "override_policy_documents", "source_json", "override_json", NULL};
    for (int i = 0; FROM[i]; i++) {
        Value *s = hcl_get(o, FROM[i], NULL);
        if (!s) continue;
        if (s->t == V_UNKNOWN) list->flags |= VF_OPEN;
        for (int k = 0; k < (s->t == V_LIST ? s->n : 1); k++) {
            Value *d = hcl_doc(s->t == V_LIST ? s->v[k] : s), *in = d ? hcl_get(d, "Statement", NULL) : NULL;
            if (!in) list->flags |= VF_OPEN;
            else if (in->t == V_LIST) for (int q = 0; q < in->n; q++) hcl_push(list, NULL, list->at, in->v[q]);
            else hcl_push(list, NULL, list->at, in);
        }
    }
    for (int i = 0; st && i < st->n; i++) {
        Value *s = st->v[i], *j = hcl_new(V_OBJ, s->at);
        Value *eff = hcl_get(s, "effect", NULL);
        hcl_push(j, "Effect", eff ? eff->at : s->at, eff ? eff : hcl_str(s->at, "Allow"));
        raise_case(s, "sid", "Sid", j);
        raise_case(s, "actions", "Action", j);
        raise_case(s, "not_actions", "NotAction", j);
        raise_case(s, "resources", "Resource", j);
        raise_case(s, "not_resources", "NotResource", j);
        for (int neg = 0; neg < 2; neg++) {
            Pos at;
            Value *ps = hcl_get(s, neg ? "not_principals" : "principals", &at);
            if (!ps) continue;
            Value *p = hcl_new(V_OBJ, at);
            for (int k = 0; k < ps->n; k++) {
                Value *t = hcl_get(ps->v[k], "type", NULL), *ids = hcl_get(ps->v[k], "identifiers", NULL);
                if (!t || !ids || !hcl_known(t)) { p->flags |= VF_OPEN; continue; }
                Value *old = lookup(p, t->s, NULL);
                if (old && old->t == V_LIST && ids->t == V_LIST) { Value *c = hcl_new(V_LIST, old->at); for (int q = 0; q < old->n; q++) hcl_push(c, NULL, c->at, old->v[q]); for (int q = 0; q < ids->n; q++) hcl_push(c, NULL, c->at, ids->v[q]); ids = c; }
                hcl_push(p, t->s, ps->v[k]->at, ids);
            }
            hcl_push(j, neg ? "NotPrincipal" : "Principal", at, p);
        }
        Pos at;
        Value *cs = hcl_get(s, "condition", &at);
        if (cs) {
            Value *c = hcl_new(V_OBJ, at);
            for (int k = 0; k < cs->n; k++) {
                Value *t = hcl_get(cs->v[k], "test", NULL), *var = hcl_get(cs->v[k], "variable", NULL), *vals = hcl_get(cs->v[k], "values", NULL);
                if (!t || !var || !hcl_known(t) || !scalar(var) || !vals) { c->flags |= VF_OPEN; continue; }
                Value *in = lookup(c, t->s, NULL);
                if (!in) { in = hcl_new(V_OBJ, cs->v[k]->at); hcl_push(c, t->s, in->at, in); }
                hcl_push(in, var->s, cs->v[k]->at, vals);
            }
            hcl_push(j, "Condition", at, c);
        }
        hcl_push(list, NULL, list->at, j);
    }
    hcl_push(doc, "Statement", r->b->at, list);
    return doc;
}

Value *hcl_policy(Res *r) { return policy_document(r, 0); }

/* ---------- modules ---------- */

static Mod *load(Dir *d, Mod *parent, const Block *call, Scope *sc) {
    Mod *m = mem(sizeof *m);
    d->seen = 1;
    m->dir = d; m->parent = parent; m->call = call; m->scope = sc;
    *g_mtail = m;
    g_mtail = &m->next;
    g_modules++;
    for (const Block *b = d->all.blocks; b; b = b->next) m->nres += (!strcmp(b->type, "resource") || !strcmp(b->type, "data")) && b->nlabel == 2;
    m->res = mem((size_t)(m->nres ? m->nres : 1) * sizeof *m->res);
    int i = 0;
    for (const Block *b = d->all.blocks; b; b = b->next)
        if ((!strcmp(b->type, "resource") || !strcmp(b->type, "data")) && b->nlabel == 2) {
            Res *r = &m->res[i++];
            r->mod = m; r->b = b; r->type = b->label[0]; r->name = b->label[1]; r->data = *b->type == 'd';
        }
    return m;
}

Mod *hcl_eval(Dir *root, TFile *const *vars, int nvars) {
    g_mods = NULL;
    g_mtail = &g_mods;
    g_modules = 0;
    g_steps = MAX_STEPS;
    Mod *top = load(root, NULL, NULL, NULL);
    for (int i = 0; i < nvars; i++) /* later files win: bind() puts them first */
        for (const Attr *a = vars[i]->body->attrs; a; a = a->next) { Mod none = {0}; top->inputs = bind(top->inputs, a->name, eval(&none, a->e, NULL, 0)); }
    for (Mod *m = g_mods; m; m = m->next) /* the list grows while we walk it */
        for (const Block *b = m->dir->all.blocks; b; b = b->next) {
            const char *s;
            if (strcmp(b->type, "module") || !b->nlabel || !hcl_local_source(b, &s)) continue;
            Dir *d = find_dir(join_path(m->dir->path, s));
            int cycle = 0;
            for (const Mod *u = m; u; u = u->parent) cycle |= u->dir == d;
            if (!d || cycle) continue;
            Scope *in[MAX_COPIES];
            int n = instances(m, b, in);
            for (int i = 0; i < n; i++) {
                if (g_modules >= MAX_MODULES) { fprintf(stderr, "warning: more than %d module calls below %s, the rest was not checked\n", MAX_MODULES, root->path); goto loaded; }
                Mod *c = load(d, m, b, in[i]);
                for (const Attr *a = b->body->attrs; a; a = a->next) {
                    static const char *const META[] = {"source", "version", "count", "for_each", "providers", "depends_on", NULL};
                    int meta = 0;
                    for (int k = 0; META[k]; k++) meta |= !strcmp(a->name, META[k]);
                    if (!meta) c->inputs = bind(c->inputs, a->name, NULL);
                }
            }
        }
loaded:
    /* values computed for count while loading may have missed outputs of modules not loaded yet */
    for (Mod *m = g_mods; m; m = m->next) {
        m->memo = NULL;
        for (Scope *s = m->inputs; s && m->call; s = s->next) s->v = NULL;
    }
    for (Mod *m = g_mods; m; m = m->next)
        for (int i = 0; i < m->nres; i++) {
            Scope *in[MAX_COPIES];
            Res *r = &m->res[i];
            r->ninst = instances(m, r->b, in);
            r->inst = mem((size_t)(r->ninst ? r->ninst : 1) * sizeof *r->inst);
            for (int k = 0; k < r->ninst; k++) r->inst[k] = block_value(m, r->b->body, r->b->at, in[k], 0);
        }
    if (g_steps < 0) fprintf(stderr, "warning: %s is too complex to evaluate fully, some values were not checked\n", root->path);
    return g_mods;
}
