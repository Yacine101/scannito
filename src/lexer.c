/* One tolerant lexer for all supported languages. It never fails: malformed input yields odd tokens. */
#include "lexer.h"

int lang_of(const char *b) {
    static const struct { const char *e; int l; } E[] = {
        {".c", L_C}, {".h", L_CPP}, {".cc", L_CPP}, {".cpp", L_CPP}, {".cxx", L_CPP}, {".hpp", L_CPP}, {".hh", L_CPP},
        {".hxx", L_CPP}, {".ipp", L_CPP}, {".java", L_JAVA}, {".jsp", L_JAVA}, {".cs", L_CS}, {".cshtml", L_CS},
        {".razor", L_CS}, {".vb", L_VB}, {".php", L_PHP}, {".phtml", L_PHP}, {".inc", L_PHP}, {".php5", L_PHP},
        {".rb", L_RUBY}, {".rake", L_RUBY}, {".ru", L_RUBY}, {".gemspec", L_RUBY}, {".py", L_PY}, {".pyw", L_PY},
        {".sh", L_BASH}, {".bash", L_BASH}, {".ksh", L_BASH}, {".zsh", L_BASH},
        {".tf", L_TF}, {".tofu", L_TF}, {".tfvars", L_TF}};
    const char *d = strrchr(b, '.');
    for (size_t i = 0; d && i < sizeof E / sizeof *E; i++) if (sc_ieq(d, E[i].e)) return E[i].l;
    if (!strcmp(b, "Rakefile") || !strcmp(b, "Gemfile")) return L_RUBY;
    return 0;
}
int lang_of_shebang(const char *s, size_t n) {
    static const struct { const char *k; int l; } K[] = {{"python", L_PY}, {"ruby", L_RUBY}, {"php", L_PHP}, {"bash", L_BASH},
                                                         {"/sh", L_BASH}, {" sh", L_BASH}, {"zsh", L_BASH}, {"ksh", L_BASH}, {"dash", L_BASH}};
    if (n < 4 || s[0] != '#' || s[1] != '!') return 0;
    const char *e = memchr(s, '\n', n);
    size_t k = e ? (size_t)(e - s) : n;
    for (size_t i = 0; i < sizeof K / sizeof *K; i++) if (sc_memmem(s, k, K[i].k, strlen(K[i].k))) return K[i].l;
    return 0;
}
const char *lang_name(int l) {
    switch (l) {
    case L_C: return "C"; case L_CPP: return "C++"; case L_JAVA: return "Java"; case L_CS: return "C#"; case L_VB: return "VB.NET";
    case L_PHP: return "PHP"; case L_RUBY: return "Ruby"; case L_PY: return "Python"; case L_BASH: return "Bash"; case L_TF: return "Terraform";
    }
    return "?";
}

typedef struct { Lexed *x; size_t p, end; int depth, flags; size_t skip_from, skip_to; } Lx;

static int line_at(const Lexed *x, size_t off) {
    int lo = 0, hi = x->nlines - 1;
    while (lo < hi) { int m = (lo + hi + 1) / 2; if ((size_t)x->line_off[m] <= off) lo = m; else hi = m - 1; }
    return lo;
}
static void add(Lx *l, TokType ty, size_t a, size_t b, int fl) {
    Lexed *x = l->x;
    if (x->nt == x->cap) { x->cap = x->cap ? x->cap * 2 : 1024; x->t = xrealloc(x->t, (size_t)x->cap * sizeof *x->t); }
    int ln = line_at(x, a);
    x->t[x->nt++] = (Tok){ty, fl | l->flags, ln + 1, (int)(a - (size_t)x->line_off[ln]) + 1, x->src + a, (int)(b - a)};
}
static void add_lit(Lx *l, TokType ty, size_t at, const char *s) { /* synthetic token */
    add(l, ty, at, at, 0);
    l->x->t[l->x->nt - 1].s = s;
    l->x->t[l->x->nt - 1].n = (int)strlen(s);
}
static void blank(Lx *l, size_t a, size_t b) { for (; a < b; a++) if (l->x->code[a] != '\n' && l->x->code[a] != '\r') l->x->code[a] = ' '; }
static int id_start(int lang, int c) {
    return (sc_isalnum(c) && !sc_isdigit(c)) || c == '_' || (c & 0x80) || (lang == L_PHP && c == '$') || (lang == L_RUBY && (c == '@' || c == '$'));
}
static int id_char(int c) { return sc_isalnum(c) || c == '_' || (c & 0x80); }

static void lex_range(Lx *l);
static void sub_lex(Lx *l, size_t a, size_t b) {
    if (l->flags & 0x1000) return; /* bound recursion on nested interpolation */
    Lx k = {l->x, a, b, 1, TF_INSTR | 0x1000, 0, 0};
    lex_range(&k);
}
/* Emits the string token for body [a,b), then tokens for expressions embedded in it. */
static void string_tok(Lx *l, size_t a, size_t b, int interp, int fl) {
    const char *s = l->x->src;
    int lang = l->x->lang, at = l->x->nt, found = 0;
    add(l, T_STR, a, b, fl);
    if (!interp) return;
    for (size_t i = a; i < b; i++) {
        if (s[i] == '\\' && lang != L_PY && lang != L_CS) { i++; continue; }
        size_t o = 0;
        if (lang == L_RUBY && s[i] == '#' && i + 1 < b && s[i + 1] == '{') o = i + 2;
        else if (lang == L_PHP && s[i] == '{' && i + 1 < b && s[i + 1] == '$') o = i + 1;
        else if ((lang == L_PY || lang == L_CS || lang == L_VB) && s[i] == '{') {
            if (i + 1 < b && s[i + 1] == '{') { i++; continue; }
            o = i + 1;
        } else if (lang == L_PHP && s[i] == '$' && i + 1 < b && id_char(s[i + 1]) && !sc_isdigit(s[i + 1])) {
            size_t e = i + 1;
            while (e < b && id_char(s[e])) e++;
            sub_lex(l, i, e);
            found = 1;
            i = e - 1;
            continue;
        }
        if (!o) continue;
        int d = 1;
        size_t e = o;
        while (e < b) { if (s[e] == '{') d++; else if (s[e] == '}' && --d == 0) break; e++; }
        if (e > o) { sub_lex(l, o, e); found = 1; }
        i = e;
    }
    if (found) l->x->t[at].flags |= TF_INTERP;
}

static size_t find(Lx *l, size_t from, const char *needle) {
    const char *r = from < l->end ? sc_memmem(l->x->src + from, l->end - from, needle, strlen(needle)) : NULL;
    return r ? (size_t)(r - l->x->src) : l->end;
}
static size_t eol(Lx *l, size_t p) { while (p < l->end && l->x->src[p] != '\n') p++; return p; }

/* Heredoc: emits the body as a string now and arranges for the main loop to jump over it. */
static int heredoc(Lx *l, size_t p) {
    const char *s = l->x->src;
    size_t i = p;
    if (l->x->lang == L_RUBY && i < l->end && (s[i] == '~' || s[i] == '-')) i++;
    while (l->x->lang == L_PHP && i < l->end && s[i] == ' ') i++;
    char q = 0;
    if (i < l->end && (s[i] == '\'' || s[i] == '"')) q = s[i++];
    size_t a = i;
    while (i < l->end && id_char(s[i])) i++;
    size_t n = i - a;
    if (!n || (!q && l->x->lang == L_RUBY && !(s[a] >= 'A' && s[a] <= 'Z'))) return 0;
    if (q) { if (i >= l->end || s[i] != q) return 0; i++; }
    size_t b = l->skip_to > i ? l->skip_to : eol(l, i) + 1, ls = b, e = l->end;
    while (ls < l->end) {
        size_t k = ls;
        while (k < l->end && (s[k] == ' ' || s[k] == '\t')) k++;
        if (k + n <= l->end && !memcmp(s + k, s + a, n) && (k + n == l->end || !id_char(s[k + n]))) { e = ls; break; }
        ls = eol(l, ls) + 1;
    }
    if (b > l->end) return 0;
    string_tok(l, b, e, q != '\'', 0);
    l->p = i;
    if (!l->skip_from) l->skip_from = eol(l, i);
    if (l->x->lang == L_PHP) { size_t k = e; while (k < l->end && !id_char(s[k])) k++; l->skip_to = k + n; }
    else l->skip_to = eol(l, e);
    if (l->skip_to > l->end) l->skip_to = l->end;
    return 1;
}

static int regex_ok(const Lexed *x) { /* can a Ruby '/' start a regex here? */
    if (!x->nt) return 1;
    const Tok *t = &x->t[x->nt - 1];
    if (t->type == T_NUM || t->type == T_STR) return 0;
    if (t->type == T_IDENT) return tok_is(t, "if") || tok_is(t, "unless") || tok_is(t, "when") || tok_is(t, "and") || tok_is(t, "or") || tok_is(t, "not") || tok_is(t, "return");
    return !(t->type == T_PUNCT && (*t->s == ')' || *t->s == ']' || *t->s == '}'));
}

static void lex_range(Lx *l) {
    Lexed *x = l->x;
    const char *s = x->src;
    int lang = x->lang, nl = (lang & (L_PY | L_RUBY | L_VB)) != 0;
    int bol = 1; /* only whitespace so far on this line */
    while (l->p < l->end) {
        size_t p = l->p;
        char c = s[p], d = p + 1 < l->end ? s[p + 1] : 0;
        if (l->skip_from && p >= l->skip_from) { l->p = l->skip_to; l->skip_from = l->skip_to = 0; if (nl) add(l, T_NL, p, p, 0); continue; }
        if (c == '\n') { if (nl && l->depth <= 0) add(l, T_NL, p, p + 1, 0); l->p++; bol = 1; continue; }
        if (sc_isspace(c)) { l->p++; continue; }
        int was_bol = bol;
        bol = 0;
        if (c == '\\' && nl && (d == '\n' || d == '\r')) { l->p = eol(l, p) + 1; continue; }
        /* comments */
        int lc = (c == '#' && (lang & (L_PY | L_RUBY | L_PHP)) && !(lang == L_PHP && d == '[')) ||
                 (c == '/' && d == '/' && (lang & (L_NATIVE | L_JAVA | L_CS | L_PHP))) || (c == '\'' && lang == L_VB);
        if (lc) {
            size_t e = eol(l, p);
            if (lang == L_PHP) { size_t q = find(l, p, "?>"); if (q < e) e = q; }
            blank(l, p, e);
            l->p = e;
            continue;
        }
        if (c == '/' && d == '*' && !(lang & (L_PY | L_RUBY | L_VB))) {
            size_t e = find(l, p + 2, "*/") + 2;
            if (e > l->end) e = l->end;
            blank(l, p, e);
            l->p = e;
            continue;
        }
        if (lang == L_RUBY && was_bol && c == '=' && l->end - p >= 6 && !memcmp(s + p, "=begin", 6)) {
            size_t e = find(l, p, "\n=end");
            e = e < l->end ? eol(l, e + 1) : l->end;
            blank(l, p, e);
            l->p = e;
            continue;
        }
        if ((lang & L_NATIVE) && was_bol && c == '#') { /* #include has no code; other directives are lexed */
            size_t q = p + 1;
            while (q < l->end && (s[q] == ' ' || s[q] == '\t')) q++;
            if (l->end - q >= 7 && !memcmp(s + q, "include", 7)) { l->p = eol(l, p); continue; }
        }
        if (lang == L_PHP && c == '?' && d == '>') {
            add_lit(l, T_PUNCT, p, ";");
            size_t e = find(l, p, "<?");
            l->p = e;
            goto php_open;
        }
        if (lang == L_JAVA && c == '%' && d == '>') { add_lit(l, T_PUNCT, p, ";"); l->p = find(l, p, "<%"); goto jsp_open; }
        /* strings */
        if (lang == L_PHP && l->end - p > 3 && !memcmp(s + p, "<<<", 3) && heredoc(l, p + 3)) continue;
        if (lang == L_RUBY && c == '<' && d == '<' && heredoc(l, p + 2)) continue;
        {
            size_t q = p;
            int raw = 0, interp = 0, at = 0;
            if (lang == L_PY) {
                while (q < l->end && q < p + 2 && strchr("rRbBfFuU", s[q])) { int k = sc_lower(s[q]); raw |= k == 'r'; interp |= k == 'f'; q++; }
            } else if (lang & L_NET) {
                while (q < l->end && (s[q] == '@' || s[q] == '$')) { if (s[q] == '@') at = 1; else interp = 1; q++; }
                if (lang == L_VB) at = 1;
            } else if (lang & L_NATIVE) {
                if (l->end - q > 2 && s[q] == 'u' && s[q + 1] == '8') q += 2;
                else if (c == 'L' || c == 'u' || c == 'U') q++;
                if (q < l->end && s[q] == 'R' && q + 1 < l->end && s[q + 1] == '"') { raw = 1; q++; }
            }
            char qc = q < l->end ? s[q] : 0;
            if (qc == '"' || (qc == '\'' && lang != L_VB) || (qc == '`' && (lang & (L_PHP | L_RUBY)))) {
                size_t a = q + 1, e;
                if ((lang & L_NATIVE) && raw) {
                    size_t o = a;
                    char close[24] = ")";
                    while (o < l->end && s[o] != '(' && o - a < 17) o++;
                    snprintf(close + 1, sizeof close - 1, "%.*s\"", (int)(o - a), s + a);
                    a = o + 1;
                    e = find(l, a < l->end ? a : l->end, close);
                    add(l, T_STR, a < e ? a : e, e, 0);
                    l->p = e + strlen(close);
                    continue;
                }
                if (l->end - q >= 3 && s[q + 1] == qc && s[q + 2] == qc && ((lang & (L_PY | L_CS)) || (lang == L_JAVA && qc == '"'))) {
                    char t3[4] = {qc, qc, qc, 0};
                    a = q + 3;
                    e = a;
                    for (;;) { e = find(l, e, t3); size_t bs = e; while (bs > a && s[bs - 1] == '\\') bs--; if (e >= l->end || (e - bs) % 2 == 0) break; e++; }
                    /* a bare triple-quoted string is documentation */
                    int doc = lang == L_PY && was_bol && !interp;
                    if (doc) blank(l, p, e + 3 < l->end ? e + 3 : l->end);
                    string_tok(l, a, e, interp, 0);
                    l->p = e + 3 < l->end ? e + 3 : l->end;
                    continue;
                }
                int multi = (lang & (L_PHP | L_RUBY)) || at;
                e = a;
                while (e < l->end && (multi || s[e] != '\n')) {
                    if (s[e] == '\\' && !at) { e += 2; continue; }
                    if (s[e] == qc) { if (at && e + 1 < l->end && s[e + 1] == qc) { e += 2; continue; } break; }
                    e++;
                }
                if (e > l->end) e = l->end;
                if (qc != '\'' && (lang & (L_PHP | L_RUBY))) interp = 1;
                string_tok(l, a, e, interp, qc == '`' ? TF_TICK : 0);
                l->p = e < l->end && s[e] == qc ? e + 1 : e;
                continue;
            }
        }
        if (lang == L_RUBY && c == '%' && d && (strchr("qQwWiIxr", d) || strchr("({[", d))) {
            size_t q = p + 1;
            char k = 'Q';
            if (sc_isalnum(s[q])) k = s[q++];
            char o = q < l->end ? s[q] : 0, z = o == '(' ? ')' : o == '[' ? ']' : o == '{' ? '}' : o == '<' ? '>' : o;
            int opnd = x->nt && (x->t[x->nt - 1].type == T_NUM || x->t[x->nt - 1].type == T_STR || x->t[x->nt - 1].type == T_IDENT) && !sc_isalnum(d);
            if (o && !sc_isalnum(o) && !sc_isspace(o) && o != '=' && !opnd) {
                size_t e = q + 1;
                int dep = 1;
                for (; e < l->end; e++) {
                    if (s[e] == '\\') { e++; continue; }
                    if (s[e] == z && --dep == 0) break;
                    if (s[e] == o && o != z) dep++;
                }
                if (e > l->end) e = l->end;
                string_tok(l, q + 1, e, strchr("QWIxr", k) != NULL, k == 'x' ? TF_TICK : 0);
                l->p = e < l->end ? e + 1 : e;
                continue;
            }
        }
        if (lang == L_RUBY && c == '/' && regex_ok(x)) {
            size_t e = p + 1;
            while (e < l->end && s[e] != '/' && s[e] != '\n') e += s[e] == '\\' ? 2 : 1;
            if (e < l->end && s[e] == '/') { string_tok(l, p + 1, e, 1, 0); l->p = e + 1; continue; }
        }
        if (lang == L_RUBY && c == '$' && !id_char(d)) { l->p += 2; continue; } /* $` $~ $! */
        if (id_start(lang, c)) {
            size_t e = p + 1;
            if (lang == L_RUBY && c == '@' && e < l->end && s[e] == '@') e++;
            while (e < l->end && id_char(s[e])) e++;
            if (lang == L_RUBY && e + 1 < l->end && (s[e] == '?' || s[e] == '!') && s[e + 1] != '=') e++;
            add(l, T_IDENT, p, e, 0);
            l->p = e;
            continue;
        }
        if (sc_isdigit(c)) {
            size_t e = p + 1;
            while (e < l->end && (id_char(s[e]) || (s[e] == '.' && e + 1 < l->end && sc_isdigit(s[e + 1])))) e++;
            add(l, T_NUM, p, e, 0);
            l->p = e;
            continue;
        }
        {
            static const char *const OPS[] = {"<=>", "===", "!==", "<<=", ">>=", "**=", "||=", "&&=", "?\?=", "...", "->", "=>", "::", "?.", "==", "!=", "<=", ">=",
                                              "+=", "-=", "*=", "/=", ".=", "%=", "|=", "&=", "^=", ":=", "&&", "||", "<<", ">>", "++", "--", "=~", "??", NULL};
            size_t n = 1;
            for (int i = 0; OPS[i]; i++) { size_t k = strlen(OPS[i]); if (l->end - p >= k && !memcmp(s + p, OPS[i], k)) { n = k; break; } }
            if (n == 1 && strchr("([{", c)) l->depth += !(lang == L_RUBY && c == '{'); /* Ruby blocks span statements */
            if (n == 1 && strchr(")]}", c)) l->depth -= !(lang == L_RUBY && c == '}');
            if (l->depth < 0) l->depth = 0;
            add(l, T_PUNCT, p, p + n, 0);
            l->p = p + n;
            continue;
        }
    php_open:
        if (l->p < l->end) {
            size_t q = l->p + 2;
            blank(l, p + 2 < l->p ? p + 2 : l->p, l->p);
            if (l->end - q >= 3 && sc_ieqn(s + q, "php", 3)) q += 3;
            else if (q < l->end && s[q] == '=') { add_lit(l, T_IDENT, q, "echo"); q++; }
            else if (l->end - q >= 3 && sc_ieqn(s + q, "xml", 3)) { l->p = find(l, q, "?>"); continue; }
            l->p = q;
        }
        continue;
    jsp_open:
        if (l->p < l->end) {
            size_t q = l->p + 2;
            if (q < l->end && s[q] == '=') { add_lit(l, T_IDENT, q, "jsp_echo"); q++; }
            else if (q < l->end && (s[q] == '@' || s[q] == '-')) { q = find(l, q, s[q] == '@' ? "%>" : "--%>"); }
            l->p = q;
        }
    }
}

/* Bash gets no tokens: quoting rules make words more useful than tokens, so rules match on `code`. */
static void mask_bash(Lexed *x) {
    char *s = x->code;
    size_t n = x->len;
    char q = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\\' && q != '\'') { i++; continue; }
        if (q) { if (s[i] == q) q = 0; continue; }
        if (s[i] == '\'' || s[i] == '"') q = s[i];
        else if (s[i] == '#' && (i == 0 || sc_isspace(s[i - 1]) || s[i - 1] == ';')) while (i < n && s[i] != '\n') s[i++] = ' ';
        else if (s[i] == '<' && i + 2 < n && s[i + 1] == '<' && s[i + 2] != '<' && (i == 0 || s[i - 1] != '<')) {
            size_t a = i + 2;
            if (s[a] == '-') a++;
            while (a < n && s[a] == ' ') a++;
            int quoted = a < n && (s[a] == '\'' || s[a] == '"');
            if (quoted) a++;
            size_t e = a;
            while (e < n && id_char(s[e])) e++;
            if (e == a || sc_isdigit(s[a])) continue;
            size_t ls = e;
            while (ls < n && s[ls] != '\n') ls++;
            size_t body = ++ls;
            for (; ls < n;) {
                size_t k = ls;
                while (k < n && s[k] == '\t') k++;
                size_t le = ls;
                while (le < n && s[le] != '\n') le++;
                if (le - k == e - a && !memcmp(s + k, s + a, e - a)) break;
                ls = le + 1;
            }
            /* a heredoc body is data, not commands */
            for (size_t k = body; k < ls && k < n; k++) if (s[k] != '\n') s[k] = ' ';
            i = ls < n ? ls : n;
        }
    }
}

int heredoc_span(const char *s, size_t n, size_t p, size_t *a, size_t *b, size_t *e) {
    size_t i = p + 2;
    if (i < n && s[i] == '-') i++;
    size_t w = i;
    while (i < n && (id_char(s[i]) || s[i] == '-')) i++;
    size_t wn = i - w;
    while (i < n && (s[i] == '\r' || s[i] == ' ')) i++;
    if (!wn || i >= n || s[i] != '\n') return 0;
    *a = ++i;
    while (i < n) {
        size_t k = i, le = i;
        while (le < n && s[le] != '\n') le++;
        while (k < le && (s[k] == ' ' || s[k] == '\t')) k++;
        size_t t = le;
        while (t > k && sc_isspace(s[t - 1])) t--;
        if (t - k == wn && !memcmp(s + k, s + w, wn)) { *b = i; *e = t; return 1; }
        i = le + 1;
    }
    *b = *e = n;
    return 0;
}

/* Blanks comments. kind 0: file, 1: inside ${ }, 2: inside a quoted string. Returns where it ends. */
static size_t mask_tf(Lexed *x, size_t i, int kind, int depth) {
    char *s = x->code;
    size_t n = x->len, a, b, e;
    int braces = 0;
    for (; i < n; i++) {
        char d = i + 1 < n ? s[i + 1] : 0;
        if (kind == 2) {
            if (s[i] == '\\') i++;
            else if (s[i] == '"' || s[i] == '\n') return i;
            else if ((s[i] == '$' || s[i] == '%') && d == s[i] && i + 2 < n && s[i + 2] == '{') i += 2;
            else if ((s[i] == '$' || s[i] == '%') && d == '{' && depth < 100) i = mask_tf(x, i + 2, 1, depth + 1);
            continue;
        }
        if (s[i] == '"' && depth < 100) i = mask_tf(x, i + 1, 2, depth + 1);
        else if (s[i] == '#' || (s[i] == '/' && d == '/')) { while (i < n && s[i] != '\n') s[i++] = ' '; }
        else if (s[i] == '/' && d == '*') {
            const char *z = sc_memmem(s + i + 2, n - i - 2, "*/", 2);
            size_t end = z ? (size_t)(z - s) + 2 : n;
            for (; i < end; i++) if (s[i] != '\n') s[i] = ' ';
            i--;
        } else if (s[i] == '<' && d == '<' && heredoc_span(s, n, i, &a, &b, &e)) i = e - 1;
        else if (kind == 1 && s[i] == '{') braces++;
        else if (kind == 1 && s[i] == '}' && braces-- == 0) return i;
    }
    return i;
}

void lex_file(Lexed *x, int lang, const char *src, size_t len) {
    memset(x, 0, sizeof *x);
    x->lang = lang; x->src = src; x->len = len;
    x->code = xstrndup(src, len);
    int cap = 256;
    x->line_off = xmalloc((size_t)cap * sizeof(int));
    x->line_off[x->nlines++] = 0;
    for (size_t i = 0; i < len; i++)
        if (src[i] == '\n') {
            if (x->nlines == cap) { cap *= 2; x->line_off = xrealloc(x->line_off, (size_t)cap * sizeof(int)); }
            x->line_off[x->nlines++] = (int)i + 1;
        }
    if (lang == L_BASH) { mask_bash(x); return; }
    if (lang == L_TF) { mask_tf(x, 0, 0, 0); return; } /* parsed in hcl.c */
    Lx l = {x, 0, len, 0, 0, 0, 0};
    if (lang == L_PHP || (lang == L_JAVA && sc_memmem(src, len, "<%", 2) && len && src[strspn(src, " \t\r\n")] == '<')) {
        /* template file: start outside code */
        const char *o = lang == L_PHP ? "<?" : "<%";
        size_t e = find(&l, 0, o);
        if (e >= len) return;
        if (lang == L_PHP) blank(&l, 0, e);
        l.p = e + 2;
        if (lang == L_PHP) {
            if (len - l.p >= 3 && sc_ieqn(src + l.p, "php", 3)) l.p += 3;
            else if (l.p < len && src[l.p] == '=') { add_lit(&l, T_IDENT, l.p, "echo"); l.p++; }
        } else if (l.p < len && src[l.p] == '=') { add_lit(&l, T_IDENT, l.p, "jsp_echo"); l.p++; }
        else if (l.p < len && (src[l.p] == '@' || src[l.p] == '-')) l.p = find(&l, l.p, "%>");
    }
    lex_range(&l);
    for (int i = 0; i < x->nt; i++) x->t[i].flags &= ~0x1000;
}
void lex_free(Lexed *x) { free(x->code); free(x->t); free(x->line_off); memset(x, 0, sizeof *x); }
