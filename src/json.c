#include "json.h"

#define MAX_DEPTH 200
#define MAX_OBJECT ((size_t)256 << 20)

typedef struct ABlock { struct ABlock *next; size_t used, cap; double data[1]; } ABlock;

static void *aalloc(Arena *a, size_t n) {
    n = (n + 15) & ~(size_t)15;
    if (!a->head || a->head->used + n > a->head->cap) {
        size_t cap = n > 65536 ? n : 65536;
        ABlock *b = xmalloc(offsetof(ABlock, data) + cap);
        b->next = a->head; b->used = 0; b->cap = cap;
        a->head = b;
    }
    void *p = (char *)a->head->data + a->head->used;
    a->head->used += n;
    return p;
}
void arena_free(Arena *a) {
    for (ABlock *b = a->head, *n; b; b = n) { n = b->next; free(b); }
    a->head = NULL;
}

typedef struct { Arena *a; const char *p, *e; } P;
static void ws(P *p) { while (p->p < p->e && (*p->p == ' ' || *p->p == '\n' || *p->p == '\r' || *p->p == '\t')) p->p++; }

static int hex4(const char *s, unsigned *o) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        int c = sc_lower(s[i]);
        if (sc_isdigit(c)) v = v * 16 + (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v = v * 16 + (unsigned)(c - 'a' + 10);
        else return 0;
    }
    *o = v;
    return 1;
}

static char *parse_str(P *p) {
    if (p->p >= p->e || *p->p != '"') return NULL;
    const char *s = ++p->p;
    while (p->p < p->e && *p->p != '"') p->p += *p->p == '\\' ? 2 : 1;
    if (p->p >= p->e) return NULL;
    const char *e = p->p++;
    char *out = aalloc(p->a, (size_t)(e - s) + 1), *o = out; /* decoding never grows the text */
    while (s < e) {
        if (*s != '\\') { *o++ = *s++; continue; }
        s++;
        char c = *s++;
        switch (c) {
        case 'n': *o++ = '\n'; break;
        case 't': *o++ = '\t'; break;
        case 'r': *o++ = '\r'; break;
        case 'b': *o++ = '\b'; break;
        case 'f': *o++ = '\f'; break;
        case 'u': {
            unsigned u, v;
            if (e - s < 4 || !hex4(s, &u)) return NULL;
            s += 4;
            if (u >= 0xD800 && u < 0xDC00) {
                if (e - s >= 6 && s[0] == '\\' && s[1] == 'u' && hex4(s + 2, &v) && v >= 0xDC00 && v < 0xE000) {
                    u = 0x10000 + ((u - 0xD800) << 10) + (v - 0xDC00);
                    s += 6;
                } else u = 0xFFFD;
            } else if (u >= 0xDC00 && u < 0xE000) u = 0xFFFD;
            if (u == 0) u = ' '; /* keep C strings intact */
            if (u < 0x80) *o++ = (char)u;
            else if (u < 0x800) { *o++ = (char)(0xC0 | u >> 6); *o++ = (char)(0x80 | (u & 63)); }
            else if (u < 0x10000) { *o++ = (char)(0xE0 | u >> 12); *o++ = (char)(0x80 | (u >> 6 & 63)); *o++ = (char)(0x80 | (u & 63)); }
            else { *o++ = (char)(0xF0 | u >> 18); *o++ = (char)(0x80 | (u >> 12 & 63)); *o++ = (char)(0x80 | (u >> 6 & 63)); *o++ = (char)(0x80 | (u & 63)); }
            break;
        }
        default: *o++ = c;
        }
    }
    *o = 0;
    return out;
}

static JNode *parse_val(P *p, int depth) {
    ws(p);
    if (p->p >= p->e || depth > MAX_DEPTH) return NULL;
    JNode *n = aalloc(p->a, sizeof *n);
    memset(n, 0, sizeof *n);
    char c = *p->p;
    if (c == '{' || c == '[') {
        char close = c == '{' ? '}' : ']';
        n->type = c == '{' ? J_OBJ : J_ARR;
        p->p++;
        ws(p);
        if (p->p < p->e && *p->p == close) { p->p++; return n; }
        JNode **tail = &n->child;
        for (;;) {
            char *k = NULL;
            ws(p);
            if (c == '{') {
                if (!(k = parse_str(p))) return NULL;
                ws(p);
                if (p->p >= p->e || *p->p++ != ':') return NULL;
            }
            JNode *v = parse_val(p, depth + 1);
            if (!v) return NULL;
            v->key = k;
            *tail = v;
            tail = &v->next;
            ws(p);
            if (p->p >= p->e) return NULL;
            if (*p->p == ',') { p->p++; continue; }
            if (*p->p == close) { p->p++; return n; }
            return NULL;
        }
    }
    if (c == '"') { n->type = J_STR; n->str = parse_str(p); return n->str ? n : NULL; }
    if (p->e - p->p >= 4 && !memcmp(p->p, "true", 4)) { n->type = J_BOOL; n->num = 1; p->p += 4; return n; }
    if (p->e - p->p >= 5 && !memcmp(p->p, "false", 5)) { n->type = J_BOOL; p->p += 5; return n; }
    if (p->e - p->p >= 4 && !memcmp(p->p, "null", 4)) { p->p += 4; return n; }
    const char *s = p->p;
    while (p->p < p->e && (sc_isdigit(*p->p) || strchr("+-.eE", *p->p))) p->p++;
    if (p->p == s) return NULL;
    char *t = aalloc(p->a, (size_t)(p->p - s) + 1);
    memcpy(t, s, (size_t)(p->p - s));
    t[p->p - s] = 0;
    n->type = J_NUM; n->str = t; n->num = strtod(t, NULL);
    return n;
}

JNode *json_parse(Arena *a, const char *s, size_t n) {
    P p = {a, s, s + n};
    if (n >= 3 && !memcmp(s, "\xEF\xBB\xBF", 3)) p.p += 3;
    JNode *r = parse_val(&p, 0);
    ws(&p);
    return r && p.p == p.e ? r : NULL;
}

const JNode *jget(const JNode *o, const char *k) {
    if (!o || o->type != J_OBJ) return NULL;
    for (const JNode *c = o->child; c; c = c->next) if (!strcmp(c->key, k)) return c;
    return NULL;
}
const JNode *jpath(const JNode *o, const char *path) {
    char k[128];
    while (o && *path) {
        size_t n = strcspn(path, ".");
        if (n >= sizeof k) return NULL;
        memcpy(k, path, n);
        k[n] = 0;
        path += n + (path[n] == '.');
        if (o->type == J_ARR) {
            int i = atoi(k);
            const JNode *c = o->child;
            while (c && i-- > 0) c = c->next;
            o = c;
        } else o = jget(o, k);
    }
    return o;
}
const char *jstr(const JNode *o, const char *path) {
    const JNode *n = jpath(o, path);
    return n && (n->type == J_STR || n->type == J_NUM) ? n->str : NULL;
}
double jnum(const JNode *o, const char *path, double d) {
    const JNode *n = jpath(o, path);
    if (!n) return d;
    if (n->type == J_NUM || n->type == J_BOOL) return n->num;
    if (n->type == J_STR) { char *e; double v = strtod(n->str, &e); if (e != n->str) return v; }
    return d;
}

static int utf8_len(const unsigned char *s) {
    int n = s[0] < 0x80 ? 1 : s[0] >= 0xC2 && s[0] < 0xE0 ? 2 : s[0] >= 0xE0 && s[0] < 0xF0 ? 3 : s[0] >= 0xF0 && s[0] < 0xF5 ? 4 : 0;
    for (int i = 1; i < n; i++) if ((s[i] & 0xC0) != 0x80) return 0;
    if (n == 3 && ((s[0] == 0xE0 && s[1] < 0xA0) || (s[0] == 0xED && s[1] >= 0xA0))) return 0;
    if (n == 4 && ((s[0] == 0xF0 && s[1] < 0x90) || (s[0] == 0xF4 && s[1] >= 0x90))) return 0;
    return n;
}
void json_escape(Buf *b, const char *str) {
    const unsigned char *s = (const unsigned char *)str;
    buf_addc(b, '"');
    while (*s) {
        int n = utf8_len(s);
        if (n == 0) { buf_puts(b, "\\ufffd"); s++; continue; }
        if (n > 1) { buf_add(b, s, (size_t)n); s += n; continue; }
        if (*s == '"' || *s == '\\') { buf_addc(b, '\\'); buf_addc(b, (char)*s); }
        else if (*s == '\n') buf_puts(b, "\\n");
        else if (*s == '\t') buf_puts(b, "\\t");
        else if (*s < 0x20 || *s == 0x7F) buf_printf(b, "\\u%04x", *s);
        else buf_addc(b, (char)*s);
        s++;
    }
    buf_addc(b, '"');
}

void jsplit_init(JSplit *s, int target, split_cb cb, void *ud) {
    memset(s, 0, sizeof *s);
    s->target = target; s->cb = cb; s->ud = ud;
}
int jsplit_feed(JSplit *s, const char *d, size_t n) {
    size_t start = 0;
    for (size_t i = 0; i < n; i++) {
        char c = d[i];
        if (s->instr) {
            if (s->esc) s->esc = 0;
            else if (c == '\\') s->esc = 1;
            else if (c == '"') s->instr = 0;
            continue;
        }
        if (c == '"') s->instr = 1;
        else if (c == '{' || c == '[') {
            if (c == '{' && !s->cap && s->depth == s->target) { s->cap = 1; start = i; buf_reset(&s->buf); }
            s->depth++;
        } else if (c == '}' || c == ']') {
            if (--s->depth < 0) { s->failed = 1; return -1; }
            if (s->cap && s->depth == s->target) {
                buf_add(&s->buf, d + start, i + 1 - start);
                s->cap = 0;
                if (s->cb(s->buf.p, s->buf.n, s->ud)) return 1;
            }
        }
    }
    if (s->cap) {
        buf_add(&s->buf, d + start, n - start);
        if (s->buf.n > MAX_OBJECT) { s->failed = 1; return -1; }
    }
    return 0;
}
int jsplit_end(JSplit *s) {
    int ok = !s->failed && s->depth == 0 && !s->instr;
    buf_free(&s->buf);
    return ok ? 0 : -1;
}
