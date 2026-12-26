/* Source analysis: a single forward pass per file that tracks which variables hold user input,
 * and checks calls against RULES. It is intraprocedural and approximate by design. */
#include "regex.h"
#include "scan.h"

/* Same pattern syntax as Rule.pat, plus a trailing '(' for "must be a call". */
#define X_CLI (X_ALL & ~(X_PATH | X_URL | X_HTML)) /* opening the file named on the command line is normal */
static const struct { int langs; const char *pat; int taints; } SOURCES[] = {
    {L_PHP, "$argv", X_CLI},
    {L_PY, "sys.argv|input(|raw_input(|sys.stdin", X_CLI},
    {L_JAVA, "System.getenv(|.nextLine(", X_CLI},
    {L_NET, "Console.ReadLine(", X_CLI},
    {L_RUBY, "ARGV|gets|STDIN.read|$stdin.read", X_CLI},
    {L_NATIVE, "argv|getenv(|std.getenv(|optarg|getchar(", X_CLI},
    {L_PHP, "$_GET|$_POST|$_REQUEST|$_COOKIE|$_SERVER|$_FILES|$HTTP_RAW_POST_DATA|*getQueryParams(|*getParsedBody(|Request.input(|.input(|filter_input(", X_ALL},
    {L_PY, "request.args|request.form|request.values|request.json|request.data|request.cookies|request.headers|request.files|request.GET|request.POST|"
           "request.COOKIES|request.META|request.body|request.query_params|request.get_json(|request.path|request.FILES|request.get_data(|self.request|flask.request", X_ALL},
    {L_JAVA, ".getParameter(|.getParameterValues(|.getParameterMap(|.getHeader(|.getQueryString(|.getCookies(|.getInputStream(|.getReader(|.getRequestURI(|.getPathInfo(|"
             ".getOriginalFilename(|.getPart(", X_ALL},
    {L_NET, "Request.QueryString|Request.Form|Request.Params|Request.Cookies|Request.Headers|Request.Query|Request.Body|Request.InputStream|Request.Path|Request.RawUrl|Request|"
            ".FileName", X_ALL},
    {L_RUBY, "params|cookies|request.params|request.env|request.headers|request.body|request.query_string", X_ALL},
};
/* Calls that fill an argument with outside data. */
static const struct { const char *fn; int arg; } FILLS[] = {{"fgets", 0}, {"gets", 0}, {"read", 1}, {"recv", 1}, {"recvfrom", 1}, {"fread", 0},
                                                            {"getline", 0}, {"scanf", -1}, {"fscanf", -2}, {"getdelim", 0}, {"ReadFile", 1}};
/* Calls that copy later arguments into the first. */
static const char *const COPIES[] = {"strcpy", "strcat", "strncpy", "strncat", "sprintf", "snprintf", "memcpy", "memmove", "sscanf", NULL};

static const struct { int langs; const char *pat; int clears; } CLEAN[] = {
    {L_PHP, "intval|floatval|count|strlen|is_numeric|isset|empty|in_array|ctype_digit|md5|sha1|hash|password_hash|password_verify|hash_equals|strcmp|bin2hex|crc32|abs|round|array_key_exists|ctype_alnum|base64_encode|preg_match", X_ALL},
    {L_PHP, "htmlspecialchars|htmlentities|strip_tags|esc_html|esc_attr|json_encode|e", X_HTML},
    {L_PHP, "mysqli_real_escape_string|.real_escape_string|.quote|pg_escape_string|pg_escape_literal|.prepare|addslashes", X_SQL},
    {L_PHP, "escapeshellarg", X_CMD},
    {L_PHP, "basename", X_PATH},
    {L_PHP, "urlencode|rawurlencode|http_build_query", X_URL | X_HTML | X_PATH},
    {L_PY, "int|float|len|bool|uuid.UUID|UUID|hash|isinstance|ord|round|.isdigit|.isalnum|.hexdigest", X_ALL},
    {L_PY, "html.escape|escape|bleach.clean|jsonify|json.dumps|render_template|render", X_HTML},
    {L_PY, "shlex.quote|pipes.quote", X_CMD},
    {L_PY, "secure_filename|os.path.basename|safe_join", X_PATH},
    {L_PY, "quote|urllib.parse.quote|quote_plus|urlencode|url_for", X_URL | X_HTML | X_PATH},
    {L_JAVA, "Integer.parseInt|Integer.valueOf|Long.parseLong|Long.valueOf|Double.parseDouble|Boolean.parseBoolean|UUID.fromString|.length|.size|.equals|.matches|.isEmpty|.hashCode|.contains|.startsWith|.equalsIgnoreCase", X_ALL},
    {L_JAVA, "Encode.forHtml|Encode.forHtmlAttribute|StringEscapeUtils.escapeHtml4|HtmlUtils.htmlEscape|Encode.forJavaScript", X_HTML},
    {L_JAVA, "FilenameUtils.getName", X_PATH},
    {L_JAVA, "URLEncoder.encode", X_URL | X_HTML | X_PATH},
    {L_NET, "int.Parse|Int32.Parse|long.Parse|Convert.ToInt32|Convert.ToInt64|CInt|CLng|Guid.Parse|decimal.Parse|double.Parse|bool.Parse|string.IsNullOrEmpty|String.IsNullOrEmpty|string.IsNullOrWhiteSpace|.Equals|.Contains|.StartsWith", X_ALL},
    {L_NET, "HtmlEncode|.HtmlEncode|Html.Encode|HttpUtility.HtmlEncode|WebUtility.HtmlEncode|AntiXssEncoder.HtmlEncode", X_HTML},
    {L_NET, ".Encode|HttpUtility.UrlEncode|Uri.EscapeDataString", X_URL | X_HTML | X_PATH},
    {L_NET, "Path.GetFileName", X_PATH},
    {L_RUBY, "Integer|Float|.to_i|.to_f|.length|.size|.count|.nil?|.present?|.blank?|.empty?|.include?|Digest.SHA256.hexdigest", X_ALL},
    {L_RUBY, "h|html_escape|ERB.Util.html_escape|CGI.escapeHTML|sanitize|strip_tags", X_HTML},
    {L_RUBY, "Shellwords.escape|.shellescape|Shellwords.shellescape", X_CMD},
    {L_RUBY, "File.basename", X_PATH},
    {L_RUBY, "*sanitize_sql|*sanitize_sql_like|.quote|*sanitize_sql_array", X_SQL},
    {L_NATIVE, "strlen|atoi|strtol|strtoul|strcmp|strncmp|atol|sizeof|strcasecmp|isdigit", X_ALL & ~X_SIZE},
    {L_NATIVE, "strlen|sizeof|strcmp|strncmp|strcasecmp|isdigit", X_ALL},
    {L_NATIVE, "sqlite3_mprintf|mysql_real_escape_string|PQescapeLiteral", X_SQL},
};

typedef struct { const char *s; int n, taint, dyn, line, depth; } Var; /* dyn: 0 literal, 1 unknown, 2 assembled string */
typedef struct { int base, depth, indent, col; } Scope;
typedef struct { int taint, dyn, line; } Val;
typedef struct { int at, var_tok, append, weak; Val v; } Pending;
typedef struct { const char *s; int n, depth, line; } Freed;

typedef struct {
    Scan *out;
    const char *file;
    const Lexed *x;
    const Tok *t;
    int nt, lang, icase;
    Var *v; int nv, cv;
    Scope sc[32]; int nsc;
    Pending pd[64]; int npd;
    Freed fr[64]; int nfr;
    int depth, indent, web_next; /* web_next: the coming function is a request handler */
} An;

static int is_acc(const Tok *t) { return t->type == T_PUNCT && (tok_is(t, ".") || tok_is(t, "->") || tok_is(t, "::") || tok_is(t, "?.")); }
static int same(const An *a, const Tok *t, const char *s, size_t n) {
    return (size_t)t->n == n && (a->icase ? sc_ieqn(t->s, s, n) : !memcmp(t->s, s, n));
}
static int is_p(const An *a, int i, const char *s) { return i >= 0 && i < a->nt && a->t[i].type == T_PUNCT && tok_is(&a->t[i], s); }
static int is_id(const An *a, int i, const char *s) { return i >= 0 && i < a->nt && a->t[i].type == T_IDENT && same(a, &a->t[i], s, strlen(s)); }

/* Matches one alternative of a pattern at token i. Returns the index after it, or 0. */
static int match_one(const An *a, int i, const char *p, size_t n) {
    int prev = i > 0 && is_acc(&a->t[i - 1]) && !(a->lang == L_PHP && a->t[i - 1].s[0] == '.'), call = n && p[n - 1] == '(';
    if (call) n--;
    if (*p == '.') { if (!prev) return 0; p++; n--; }
    else if (*p == '*') { p++; n--; }
    else if (prev && !(i >= 2 && (is_id(a, i - 2, "std") || is_id(a, i - 2, "Kernel") || is_id(a, i - 2, "builtins")))) {
        /* namespace-qualified names such as System.IO.File.Delete still count when p is itself qualified */
        if (!memchr(p, '.', n) || !(a->lang & (L_NET | L_JAVA))) return 0;
    }
    while (n) {
        const char *d = memchr(p, '.', n);
        size_t k = d ? (size_t)(d - p) : n;
        if (i >= a->nt || a->t[i].type != T_IDENT || !same(a, &a->t[i], p, k)) return 0;
        i++;
        p += k; n -= k;
        if (n) { p++; n--; if (i >= a->nt || !is_acc(&a->t[i])) return 0; i++; }
    }
    if (a->lang == L_JAVA && is_p(a, i, "<")) { /* generics: new Foo<Bar>( */
        int j = i;
        while (j < a->nt && j < i + 12 && !is_p(a, j, ">")) j++;
        if (is_p(a, j + 1, "(")) i = j + 1;
    }
    return call && !is_p(a, i, "(") ? 0 : i;
}
static int match(const An *a, int i, const char *pat) {
    int c = sc_lower(a->t[i].s[0]);
    for (const char *p = pat; *p;) {
        size_t n = strcspn(p, "|");
        const char *f = p + (*p == '.' || *p == '*');
        if (sc_lower(*f) == c) { int r = match_one(a, i, p, n); if (r) return r; }
        p += n + (p[n] == '|');
    }
    return 0;
}
static int close_of(const An *a, int i) { /* index of the bracket matching t[i] */
    int d = 0;
    for (; i < a->nt; i++) {
        if (a->t[i].type != T_PUNCT || a->t[i].n != 1 || (a->t[i].flags & TF_INSTR)) continue;
        if (strchr("([{", *a->t[i].s)) d++;
        else if (strchr(")]}", *a->t[i].s) && --d <= 0) return i;
    }
    return a->nt;
}

static Var *lookup(An *a, const Tok *t) {
    for (int i = a->nv - 1; i >= 0; i--) if (same(a, t, a->v[i].s, (size_t)a->v[i].n)) return &a->v[i];
    return NULL;
}
static void set_var(An *a, const Tok *t, Val v, int append, int weak) {
    int base = a->nsc ? a->sc[a->nsc - 1].base : 0, here = a->x->lang & L_PY ? a->indent : a->depth;
    Var *o = NULL;
    for (int i = a->nv - 1; i >= base; i--) if (same(a, t, a->v[i].s, (size_t)a->v[i].n)) { o = &a->v[i]; break; }
    if (!o) {
        if (a->nv == a->cv) { a->cv = a->cv ? a->cv * 2 : 64; a->v = xrealloc(a->v, (size_t)a->cv * sizeof *a->v); }
        o = &a->v[a->nv++];
        *o = (Var){t->s, t->n, v.taint, v.dyn, v.line, here};
        return;
    }
    if (append || weak || here > o->depth) { /* the old value may survive */
        if (v.taint && !o->taint) o->line = v.line;
        o->taint |= v.taint;
        if (append && v.dyn) o->dyn = 2; else if (v.dyn > o->dyn) o->dyn = v.dyn;
    } else { o->taint = v.taint; o->dyn = v.dyn; o->line = v.line; o->depth = here; }
}

static int keyword(const Tok *t) {
    static const char *const K[] = {"true", "false", "null", "None", "True", "False", "nil", "NULL", "nullptr", "new", "this", "self", "const", "sizeof", "and", "or", "not",
                                    "in", "is", "if", "else", "await", "return", "lambda", "for", "string", "String", "int", "char", "void", "unsigned", "Nothing", "New", "ByVal", "As", NULL};
    for (int i = 0; K[i]; i++) if (tok_is(t, K[i])) return 1;
    return 0;
}
static int constant_name(const Tok *t) { /* MAX_LEN, PRIu64: macros and constants by convention */
    int up = 0;
    for (int i = 0; i < t->n; i++) { if (t->s[i] >= 'a' && t->s[i] <= 'z') return 0; up += t->s[i] >= 'A' && t->s[i] <= 'Z'; }
    return up > 1;
}

static Val eval(An *a, int i, int end) {
    Val r = {0, 0, 0};
    int str = 0, joined = 0;
    const char *cat = a->lang == L_PHP ? "." : a->lang == L_VB ? "&" : "+";
    for (int k = i; k < end; k++) {
        const Tok *t = &a->t[k];
        if (t->type == T_STR) { str = 1; if (t->flags & TF_INTERP) joined = 1; continue; }
        if (t->type == T_PUNCT) {
            if (tok_is(t, cat) || (tok_is(t, "%") && (a->lang & (L_PY | L_RUBY)))) joined = 1;
            continue;
        }
        if (t->type != T_IDENT) continue;
        int hit = 0, cl = 0;
        for (size_t s = 0; s < sizeof CLEAN / sizeof *CLEAN; s++)
            if ((CLEAN[s].langs & a->lang) && (hit = match(a, k, CLEAN[s].pat)) != 0) {
                cl |= CLEAN[s].clears;
                if (is_p(a, hit, "(")) {
                    int e = close_of(a, hit);
                    Val in = eval(a, hit + 1, e < end ? e : end);
                    if (*CLEAN[s].pat == '.' || (k > 0 && is_acc(&a->t[k - 1]) && cl == X_ALL)) r.taint &= ~cl;
                    if (in.taint & ~cl) { r.taint |= in.taint & ~cl; r.line = in.line; }
                    if (cl != X_ALL && in.dyn > r.dyn && !(cl & (X_SQL | X_CMD))) r.dyn = in.dyn;
                    k = e;
                } else { r.taint &= ~cl; if (cl == X_ALL) r.dyn = 0; k = hit - 1; } /* Ruby's x.to_i */
                break;
            }
        if (hit) continue;
        int local = a->lang == L_RUBY && lookup(a, t) != NULL; /* a local named `params` is not the request */
        for (size_t s = 0; s < sizeof SOURCES / sizeof *SOURCES && !local; s++)
            if ((SOURCES[s].langs & a->lang) && (hit = match(a, k, SOURCES[s].pat)) != 0) {
                r.taint |= SOURCES[s].taints; r.line = t->line; if (!r.dyn) r.dyn = 1;
                k = hit - 1;
                break;
            }
        if (hit) continue;
        int member = k > i && is_acc(&a->t[k - 1]) && !(a->lang == L_PHP && *a->t[k - 1].s == '.');
        if (member && !(k >= 2 && (is_id(a, k - 2, "this") || is_id(a, k - 2, "self") || is_id(a, k - 2, "$this")))) {
            if (is_id(a, k, "format") || is_id(a, k, "Format") || is_id(a, k, "formatted") || is_id(a, k, "concat") || is_id(a, k, "join")) joined = 1;
            continue;
        }
        if (a->lang == L_PY && is_p(a, k + 1, "=")) continue; /* keyword argument name */
        if (keyword(t)) continue;
        Var *v = lookup(a, t);
        if (v) {
            if (v->taint && !(r.taint & v->taint)) r.line = v->line;
            r.taint |= v->taint;
            if (v->dyn > r.dyn) r.dyn = v->dyn;
        } else if (is_id(a, k, "sprintf") || is_id(a, k, "vsprintf") || is_id(a, k, "implode")) joined = 1;
        else if (is_acc(&a->t[k + 1 < a->nt ? k + 1 : k]) && sc_lower(*t->s) != *t->s && !(a->lang == L_PHP)) { /* Type.member */ if (!r.dyn && !is_id(a, k, "String")) r.dyn = 1; }
        else if (!constant_name(t) && !r.dyn) r.dyn = 1;
        if (!(v && v->taint) && is_p(a, k + 1, "[")) { /* a lookup by key yields our value, not the key */
            int e = close_of(a, k + 1);
            if (e < end) k = e;
        }
    }
    if (r.dyn == 1 && str && joined) r.dyn = 2;
    return r;
}

/* Splits the call whose '(' is at `open`; returns the range of argument n. */
static int arg_range(const An *a, int open, int n, int *s, int *e) {
    int end = close_of(a, open), d = 0, cur = 0, b = open + 1;
    for (int i = open + 1; i <= end; i++) {
        const Tok *t = i < a->nt ? &a->t[i] : NULL;
        int stop = i == end;
        if (!stop) {
            if (t->type != T_PUNCT || t->n != 1 || (t->flags & TF_INSTR)) continue;
            if (strchr("([{", *t->s)) d++;
            else if (strchr(")]}", *t->s)) d--;
            stop = *t->s == ',' && d == 0;
        }
        if (stop) { if (cur++ == n && i > b) { *s = b; *e = i; return 1; } b = i + 1; }
    }
    return 0;
}
static int stmt_end(const An *a, int i) {
    int d = 0;
    for (; i < a->nt; i++) {
        const Tok *t = &a->t[i];
        if (t->type == T_NL && d <= 0) return i;
        if (t->type != T_PUNCT || (t->flags & TF_INSTR)) continue;
        if (*t->s == ';' && d <= 0) return i;
        if (t->n == 1 && strchr("([{", *t->s)) d++;
        else if (t->n == 1 && strchr(")]}", *t->s) && --d < 0) return i;
        else if (*t->s == ',' && d == 0 && a->lang != L_PHP) return i;
    }
    return i;
}

static Regex **g_re; /* compiled Rule.re, by rule index */
static Regex *rule_re(int i) {
    if (!g_re) g_re = xcalloc((size_t)NRULES, sizeof *g_re);
    if (!g_re[i]) {
        const char *err, *p = RULES[i].re + (*RULES[i].re == '!');
        g_re[i] = re_compile(p, &err);
        if (!g_re[i]) { fprintf(stderr, "internal error: rule %s: %s\n", RULES[i].id, err); exit(2); }
    }
    return g_re[i];
}
static int re_ok(int ri, const char *s, size_t n) { return !RULES[ri].re || re_has(rule_re(ri), s, n) != (*RULES[ri].re == '!'); }

void add_finding(Scan *o, const char *file, const Lexed *x, int line, int col, const Rule *r, int likely, char *why) {
    const char *l = x->src + x->line_off[line - 1];
    size_t n = strcspn(l, "\r\n");
    if (sc_memmem(l, n, "scannito:ignore", 15)) { free(why); return; }
    int tf = x->lang == L_TF; /* one resource line can lack several settings, and files come in any order */
    for (int i = o->nf - 1; i >= 0; i--)
        if (strcmp(o->f[i].file, file)) { if (!tf) break; }
        else if (o->f[i].line == line && o->f[i].cwe == r->cwe && (!tf || r->cwe == 798 || !strcmp(o->f[i].id, r->id))) {
            if (r->sev > o->f[i].sev) { o->f[i].sev = r->sev; o->f[i].title = r->title; o->f[i].fix = r->fix; o->f[i].id = r->id; }
            if (likely && !o->f[i].likely) { o->f[i].likely = 1; free(o->f[i].why); o->f[i].why = why; } else free(why);
            return;
        }
    if (o->nf == o->cf) { o->cf = o->cf ? o->cf * 2 : 64; o->f = xrealloc(o->f, (size_t)o->cf * sizeof *o->f); }
    while (n && sc_isspace(*l)) { l++; n--; }
    o->f[o->nf++] = (Finding){r->id, r->title, r->fix, xstrdup(file), xstrndup(l, n < 160 ? n : 160), why, line, col, r->cwe, r->sev, likely};
}

static void check_val(An *a, const Rule *r, const Tok *at, Val v) {
    if (v.taint & r->cat)
        add_finding(a->out, a->file, a->x, at->line, at->col, r, 1, v.line != at->line ? xasprintf("user input from line %d", v.line) : xstrdup("user input on this line"));
    else if (!(r->flags & F_TAINT) && (v.dyn == 2 || (v.dyn == 1 && (r->flags & F_BARE)))) {
        Rule unproven = *r;
        unproven.sev -= unproven.sev > SEV_LOW;
        add_finding(a->out, a->file, a->x, at->line, at->col, &unproven, 0, xstrdup(v.dyn == 2 ? "built from a variable of unknown origin" : "value is not a constant"));
    }
}

static void check_sinks(An *a, int i) {
    const Tok *t = &a->t[i];
    for (int ri = 0; ri < NRULES; ri++) {
        const Rule *r = &RULES[ri];
        if (!(r->langs & a->lang) || r->kind == K_LINE) continue;
        if (r->kind == K_TICK) {
            if (t->type == T_STR && (t->flags & TF_TICK) && (t->flags & TF_INTERP)) {
                int e = i + 1;
                while (e < a->nt && (a->t[e].flags & TF_INSTR)) e++;
                check_val(a, r, t, eval(a, i, e));
            }
            continue;
        }
        if (t->type != T_IDENT) continue;
        int e = match(a, i, r->pat);
        if (!e) continue;
        /* skip declarations: `def eval(`, `void system(` */
        if (i > 0 && (is_id(a, i - 1, "def") || is_id(a, i - 1, "function") || is_id(a, i - 1, "Sub") || is_id(a, i - 1, "Function"))) continue;
        if ((a->lang & (L_NATIVE | L_JAVA | L_CS)) && i > 0 && r->kind != K_SET && a->t[i - 1].type == T_IDENT && !is_id(a, i - 1, "return") && !is_id(a, i - 1, "new") &&
            !is_id(a, i - 1, "else") && !is_id(a, i - 1, "do") && !is_id(a, i - 1, "await") && !is_id(a, i - 1, "throw") && !is_id(a, i - 1, "case")) continue;
        int paren = is_p(a, e, "(");
        if (paren && (a->lang & L_NATIVE)) { /* prototypes and definitions */
            int c = close_of(a, e);
            if (is_id(a, e + 1, "char") || is_id(a, e + 1, "const") || is_id(a, e + 1, "void") || is_p(a, c + 1, "{") || (c + 1 < a->nt && a->t[c + 1].type == T_IDENT)) continue;
        }
        if (a->lang == L_RUBY && r->cat == X_SQL && (is_id(a, i - 2, "Kernel") || is_id(a, i - 2, "Process"))) continue;
        /* Ruby (and VB) commands may omit parentheses */
        int open_call = !paren && r->kind != K_SET && a->lang == L_RUBY && e < a->nt && (a->t[e].type == T_STR || (a->t[e].type == T_IDENT && !keyword(&a->t[e])));
        if (r->kind == K_CALL) {
            if (!paren && !(a->lang == L_RUBY && !r->re)) continue;
            const char *s = "";
            size_t n = 0;
            if (paren) {
                int c = close_of(a, e);
                s = a->x->code + (a->t[e].s + 1 - a->x->src);
                n = (size_t)((c < a->nt ? a->t[c].s : a->x->src + a->x->len) - (a->t[e].s + 1));
            }
            if (!re_ok(ri, s, n)) continue;
            Val v = {0, 0, 0};
            if (r->cat && paren) v = eval(a, e + 1, close_of(a, e));
            if (v.taint & r->cat) check_val(a, r, t, v);
            else add_finding(a->out, a->file, a->x, t->line, t->col, r, r->sev >= SEV_HIGH && !r->cat, NULL);
        } else if (r->kind == K_ARG) {
            int s, z;
            if (paren) {
                if (r->arg < 0) { s = e + 1; z = close_of(a, e); }
                else if (!arg_range(a, e, r->arg, &s, &z)) continue;
            } else if (open_call) { s = e; z = stmt_end(a, e); }
            else continue;
            if (r->cat == X_SQL && a->lang == L_RUBY) {
                if (is_p(a, s, "{") || is_p(a, s + 1, ":") || is_p(a, s + 1, "=>") || is_p(a, s + 2, "=>")) continue; /* where(name: v) is bound safely */
                if (is_p(a, s, "[")) { int q = s; if (!arg_range(a, q, 0, &s, &z)) continue; }             /* where(["n = ?", v]) */
            }
            Val v = eval(a, s, z);
            if (r->flags & F_BARE && v.dyn == 1 && (a->lang & L_NATIVE) && z == s + 1 && a->t[s].type == T_IDENT && constant_name(&a->t[s])) v.dyn = 0;
            check_val(a, r, t, v);
        } else if (r->kind == K_SET) {
            if (is_p(a, e, "=") || is_p(a, e, "+=")) check_val(a, r, t, eval(a, e + 1, stmt_end(a, e + 1)));
        } else if (r->kind == K_STMT) {
            int z = stmt_end(a, e);
            if (z > e && r->re) {
                size_t n = (size_t)(a->t[z - 1].s + a->t[z - 1].n - a->t[e].s);
                if (a->t[z - 1].s < a->t[e].s || !re_ok(ri, a->t[e].s, n)) continue;
            }
            check_val(a, r, t, eval(a, e, z));
        }
    }
}

static void push_scope(An *a, int indent, int col) {
    if (a->nsc < 32) a->sc[a->nsc++] = (Scope){a->nv, a->depth, indent, col};
}
static void pop_scope(An *a) { if (a->nsc) a->nv = a->sc[--a->nsc].base; }

/* Declares the parameters in ( .. ) starting at `open`: request handlers receive user input. */
static void params(An *a, int open, int web) {
    for (int n = 0, s, e; arg_range(a, open, n, &s, &e); n++) {
        int name = -1, mark = web, number = 0;
        for (int k = s; k < e; k++) {
            if (is_p(a, k, "=") || (a->lang == L_PY && is_p(a, k, ":")) || (a->lang == L_VB && is_id(a, k, "As"))) break;
            if (a->t[k].type != T_IDENT) continue;
            static const char *const ANN[] = {"RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "QueryParam", "PathParam", "FormParam", "ModelAttribute",
                                              "FromQuery", "FromBody", "FromRoute", "FromForm", "FromHeader", NULL};
            for (int q = 0; ANN[q]; q++) if (is_id(a, k, ANN[q])) { mark = 1; if (is_p(a, k + 1, "(")) k = close_of(a, k + 1); break; }
            if (k < e && a->t[k].type == T_IDENT) name = k;
        }
        if (name < 0 || is_id(a, name, "self") || is_id(a, name, "cls")) continue;
        /* typed numbers cannot carry an injection */
        if (name > s && (is_id(a, name - 1, "int") || is_id(a, name - 1, "long") || is_id(a, name - 1, "Long") || is_id(a, name - 1, "Integer") || is_id(a, name - 1, "Guid") ||
                         is_id(a, name - 1, "bool") || is_id(a, name - 1, "boolean") || is_id(a, name - 1, "UUID"))) number = 1, mark = 0;
        if (is_id(a, name, "request")) mark = 0; /* the framework object; its fields are sources */
        if (a->lang == L_PY && (is_id(a, name + 2, "int") || is_id(a, name + 2, "Request"))) mark = 0;
        set_var(a, &a->t[name], (Val){mark ? X_ALL : 0, !number, a->t[name].line}, 0, 0);
    }
}

static void functions(An *a, int i) {
    const Tok *t = &a->t[i];
    if (a->lang & (L_PY | L_RUBY | L_PHP | L_VB)) {
        int def = (a->lang & (L_PY | L_RUBY)) ? is_id(a, i, "def") : a->lang == L_PHP ? is_id(a, i, "function") || is_id(a, i, "fn") : is_id(a, i, "Sub") || is_id(a, i, "Function");
        if (!def || is_id(a, i - 1, "End") || is_id(a, i - 1, "Exit")) return;
        int o = i + 1;
        while (o < a->nt && o < i + 6 && !is_p(a, o, "(") && a->t[o].type != T_NL) o++;
        push_scope(a, a->indent, t->col);
        if (is_p(a, o, "(")) params(a, o, a->web_next);
        a->web_next = 0;
        return;
    }
    /* C family: name ( ... ) [const|throws X|noexcept] { */
    if (!is_p(a, i, "(") || i < 1 || a->t[i - 1].type != T_IDENT) return;
    static const char *const C[] = {"if", "for", "while", "switch", "catch", "foreach", "using", "lock", "synchronized", "fixed", "return", "sizeof", "try", NULL};
    for (int k = 0; C[k]; k++) if (is_id(a, i - 1, C[k])) return;
    if (i > 1 && (is_id(a, i - 2, "new") || is_acc(&a->t[i - 2])) && !is_p(a, i - 2, "::")) return;
    int c = close_of(a, i), b = c + 1;
    while (b < a->nt && b < c + 12 && (a->t[b].type == T_IDENT || is_p(a, b, ",") || is_p(a, b, "."))) b++;
    if (!is_p(a, b, "{") && !(a->lang == L_CS && is_p(a, b, "=>"))) return;
    push_scope(a, 0, 0);
    params(a, i, a->web_next);
    a->web_next = 0;
}

static void annotations(An *a, int i) { /* mark the next function as a web handler */
    static const char *const W[] = {"HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", NULL};
    if (a->lang == L_CS && is_p(a, i - 1, "[")) for (int k = 0; W[k]; k++) if (is_id(a, i, W[k])) a->web_next = 1;
    if (a->lang == L_PY && i > 2 && is_acc(&a->t[i - 1]) && is_p(a, i - 3, "@") &&
        (is_id(a, i, "route") || is_id(a, i, "get") || is_id(a, i, "post") || is_id(a, i, "put") || is_id(a, i, "delete") || is_id(a, i, "patch"))) a->web_next = 1;
}

static void assignment(An *a, int i) {
    const Tok *t = &a->t[i];
    static const char *const OP[] = {"=", "+=", ".=", "||=", ":=", "<<", "?\?=", NULL};
    int op = -1;
    for (int k = 0; OP[k]; k++) if (tok_is(t, OP[k])) op = k;
    if (op < 0 || i < 1 || (t->flags & TF_INSTR)) return;
    if (op == 5 && a->lang != L_RUBY) return;
    int l = i - 1, weak = 0, d = 0, b = i;
    while (b > 0 && a->t[b - 1].type != T_NL && b > i - 40) b--;
    if (a->lang == L_VB && is_id(a, b, "Dim") && is_id(a, b + 2, "As")) l = b + 1;       /* Dim x As T = v */
    else if (a->lang == L_PY && is_p(a, b + 1, ":") && a->t[b].type == T_IDENT) l = b; /* x: T = v */
    if (is_p(a, l, "]")) { /* x[..] = v changes part of x */
        for (; l >= 0; l--) { if (is_p(a, l, "]")) d++; else if (is_p(a, l, "[") && --d == 0) break; }
        l--;
        weak = a->t[i + 1 < a->nt ? i + 1 : i].type != T_PUNCT || !is_p(a, i + 1, "{");
    }
    if (l < 0 || a->t[l].type != T_IDENT) return;
    if (l > 1 && is_acc(&a->t[l - 1]) && !(is_id(a, l - 2, "this") || is_id(a, l - 2, "self") || is_id(a, l - 2, "$this"))) { if (a->lang & L_NATIVE) return; l -= 2; weak = 1; if (a->t[l].type != T_IDENT) return; }
    if (a->lang & (L_PY | L_RUBY)) { /* keyword or default argument, not an assignment */
        int dd = 0;
        for (int k = l; k >= 0 && k > l - 60 && a->t[k].type != T_NL; k--) { if (is_p(a, k, ")")) dd++; if (is_p(a, k, "(") && --dd < 0) return; }
    }
    int e = stmt_end(a, i + 1);
    if (a->npd == 64) return;
    /* applied when the pass reaches the end of the statement, so sinks inside it see the old value */
    a->pd[a->npd++] = (Pending){e, l, op == 1 || op == 2 || op == 5, weak, eval(a, i + 1, e)};
}

static void dataflow_calls(An *a, int i) {
    if (!is_p(a, i + 1, "(")) {
        if ((a->lang & L_CPP) && is_id(a, i, "cin") && is_p(a, i + 1, ">>") && i + 2 < a->nt) set_var(a, &a->t[i + 2], (Val){X_ALL, 1, a->t[i].line}, 0, 0);
        return;
    }
    int s, e;
    if (a->lang & L_NATIVE) {
        for (size_t k = 0; k < sizeof FILLS / sizeof *FILLS; k++) {
            if (!is_id(a, i, FILLS[k].fn) || (i > 0 && a->t[i - 1].type == T_IDENT && !is_id(a, i - 1, "return"))) continue;
            int from = FILLS[k].arg < 0 ? -FILLS[k].arg : FILLS[k].arg, to = FILLS[k].arg < 0 ? 16 : from;
            if (is_id(a, i, "getline") && i > 1 && is_id(a, i - 2, "std")) from = to = 1;
            for (int n = from; n <= to && arg_range(a, i + 1, n, &s, &e); n++)
                for (int q = s; q < e; q++) if (a->t[q].type == T_IDENT) { set_var(a, &a->t[q], (Val){X_ALL, 1, a->t[i].line}, 0, 0); break; }
        }
        for (int k = 0; COPIES[k]; k++) {
            if (!is_id(a, i, COPIES[k]) || !arg_range(a, i + 1, 0, &s, &e)) continue;
            int c = close_of(a, i + 1);
            Val v = eval(a, e + 1, c);
            if (v.dyn == 1 && (strstr(COPIES[k], "printf") || strstr(COPIES[k], "cat"))) v.dyn = 2;
            if (a->t[s].type == T_IDENT) set_var(a, &a->t[s], v, strstr(COPIES[k], "cat") != NULL, 0);
        }
    }
    if ((a->lang & (L_JAVA | L_NET)) && i > 1 && is_acc(&a->t[i - 1]) && a->t[i - 2].type == T_IDENT &&
        (is_id(a, i, "append") || is_id(a, i, "Append") || is_id(a, i, "AppendFormat") || is_id(a, i, "AppendLine")))
        set_var(a, &a->t[i - 2], eval(a, i + 2, close_of(a, i + 1)), 1, 0);
}

static void loops(An *a, int i) { /* for x in tainted; foreach (tainted as $k => $v); for (T x : tainted) */
    if (!is_id(a, i, "for") && !is_id(a, i, "foreach")) return;
    int paren = is_p(a, i + 1, "("), end = paren ? close_of(a, i + 1) : i + 1, mid = 0;
    if (!paren) while (end < a->nt && a->t[end].type != T_NL && !is_p(a, end, ":")) end++;
    for (int k = i + 1; k < end; k++) {
        if (is_p(a, k, ";")) return;
        if (is_id(a, k, "in") || is_id(a, k, "as") || is_p(a, k, ":")) { mid = k; break; }
    }
    if (!mid) return;
    int php = a->lang == L_PHP, vs = php ? mid + 1 : i + 1, ve = php ? end : mid;
    Val v = php ? eval(a, i + 2, mid) : eval(a, mid + 1, end);
    for (int k = vs; k < ve; k++) if (a->t[k].type == T_IDENT && !keyword(&a->t[k])) set_var(a, &a->t[k], v, 0, 0);
}

static void memory(An *a, int i) { /* use after free and double free, straight-line only */
    static const Rule UAF = {"C-UAF", L_NATIVE, K_CALL, NULL, 0, 0, NULL, 0, 416, SEV_HIGH, "Memory used after free()", "Set the pointer to NULL after free() and do not use it again."};
    static const Rule DF = {"C-DOUBLE-FREE", L_NATIVE, K_CALL, NULL, 0, 0, NULL, 0, 415, SEV_HIGH, "Memory freed twice", "Set the pointer to NULL after free()."};
    const Tok *t = &a->t[i];
    if (t->type == T_PUNCT && *t->s == '}') { while (a->nfr && a->fr[a->nfr - 1].depth > a->depth) a->nfr--; return; }
    if (t->type != T_IDENT) return;
    if (is_id(a, i, "return") || is_id(a, i, "goto") || is_id(a, i, "break") || is_id(a, i, "continue") || is_id(a, i, "exit") || is_id(a, i, "case") || is_id(a, i, "default") || is_id(a, i, "else")) {
        /* `return p->x` after free(p) is still a use, so look at this statement first */
        if (is_id(a, i, "return")) for (int k = i + 1, e = stmt_end(a, i + 1); k < e; k++) if (a->t[k].type == T_IDENT && a->nfr) memory(a, k);
        while (a->nfr && a->fr[a->nfr - 1].depth >= a->depth) a->nfr--;
        return;
    }
    if (i > 0 && (is_p(a, i - 1, ".") || is_p(a, i - 1, "->"))) return;
    for (int k = 0; k < a->nfr; k++) {
        if (!same(a, t, a->fr[k].s, (size_t)a->fr[k].n)) continue;
        int again = is_id(a, i - 2, "free") && is_p(a, i - 1, "(") && is_p(a, i + 1, ")");
        int harmless = is_p(a, i + 1, "=") || is_p(a, i - 1, "&") || is_p(a, i + 1, "==") || is_p(a, i + 1, "!=") || is_p(a, i - 1, "!") || is_p(a, i + 1, ".") ||
                       (a->t[i - 1 < 0 ? 0 : i - 1].type == T_IDENT) || is_p(a, i + 1, ":");
        if (!harmless) add_finding(a->out, a->file, a->x, t->line, t->col, again ? &DF : &UAF, 1, xasprintf("freed on line %d", a->fr[k].line));
        a->fr[k] = a->fr[--a->nfr];
        return;
    }
    if (is_id(a, i, "free") && is_p(a, i + 1, "(") && is_p(a, i + 3, ")") && a->t[i + 2].type == T_IDENT && a->nfr < 64 && !(i > 0 && a->t[i - 1].type == T_IDENT)) {
        for (int k = 0; k < a->nfr; k++) if (same(a, &a->t[i + 2], a->fr[k].s, (size_t)a->fr[k].n)) return; /* reported at the argument */
        /* the caller skips this call's own argument */
        a->fr[a->nfr++] = (Freed){a->t[i + 2].s, a->t[i + 2].n, a->depth, t->line};
    }
}

static void line_rules(Scan *o, const char *file, const Lexed *x) {
    for (int ri = 0; ri < NRULES; ri++) {
        const Rule *r = &RULES[ri];
        if (r->kind != K_LINE || !(r->langs & x->lang)) continue;
        Regex *re = rule_re(ri);
        for (int ln = 0; ln < x->nlines; ln++) {
            size_t b = (size_t)x->line_off[ln], e = ln + 1 < x->nlines ? (size_t)x->line_off[ln + 1] : x->len;
            while (e > b && (x->code[e - 1] == '\n' || x->code[e - 1] == '\r')) e--;
            int cap[4];
            if (e > b && re_search(re, x->code + b, e - b, cap)) add_finding(o, file, x, ln + 1, cap[0] + 1, r, r->sev >= SEV_HIGH, NULL);
        }
    }
}

void scan_source(Scan *o, const char *file, const Lexed *x) {
    line_rules(o, file, x);
    An a;
    memset(&a, 0, sizeof a);
    a.out = o; a.file = file; a.x = x; a.t = x->t; a.nt = x->nt; a.lang = x->lang;
    a.icase = (x->lang & (L_PHP | L_VB)) != 0;
    int skip_free_arg = -1;
    for (int i = 0; i < a.nt; i++) {
        const Tok *t = &a.t[i];
        for (int k = 0; k < a.npd;) {
            if (a.pd[k].at > i) { k++; continue; }
            set_var(&a, &a.t[a.pd[k].var_tok], a.pd[k].v, a.pd[k].append, a.pd[k].weak);
            memmove(&a.pd[k], &a.pd[k + 1], (size_t)(--a.npd - k) * sizeof *a.pd);
        }
        if (a.lang == L_PY && t->type != T_NL && (i == 0 || a.t[i - 1].type == T_NL)) {
            a.indent = t->col;
            while (a.nsc && a.indent <= a.sc[a.nsc - 1].indent && !is_p(&a, i, ")")) pop_scope(&a);
        }
        if (a.lang == L_RUBY && is_id(&a, i, "end") && a.nsc && t->col <= a.sc[a.nsc - 1].col) pop_scope(&a);
        if (a.lang == L_VB && is_id(&a, i, "End") && (is_id(&a, i + 1, "Sub") || is_id(&a, i + 1, "Function"))) pop_scope(&a);
        if (t->type == T_PUNCT && t->n == 1 && !(t->flags & TF_INSTR)) {
            if (*t->s == '{') a.depth++;
            if (*t->s == '}') {
                if (a.depth) a.depth--;
                if (!(a.lang & (L_PY | L_RUBY | L_VB))) while (a.nsc && a.sc[a.nsc - 1].depth >= a.depth) { int d = a.sc[a.nsc - 1].depth; pop_scope(&a); if (d == a.depth) break; }
            }
        }
        functions(&a, i);
        if (t->type == T_IDENT) { annotations(&a, i); loops(&a, i); }
        if (t->type == T_IDENT || t->type == T_STR) check_sinks(&a, i);
        if (t->type == T_IDENT) dataflow_calls(&a, i);
        if (t->type == T_PUNCT) assignment(&a, i);
        if (a.lang & L_NATIVE) {
            if (is_p(&a, i, "#")) a.nfr = 0; /* macro bodies are not in sequence with the code around them */
            if (i != skip_free_arg) {
                int n = a.nfr;
                memory(&a, i);
                if (a.nfr > n) skip_free_arg = i + 2;
            }
        }
    }
    free(a.v);
}

/* ---------- secrets and indicators of compromise ---------- */

int placeholder(const char *s, size_t n) {
    static const char *const W[] = {"example", "changeme", "change_me", "your", "xxxx", "placeholder", "<", "${", "{{", "%s", "todo", "dummy", "****", "password", "secret", "getenv", "env[", "#{", NULL};
    char low[128];
    size_t k = n < 127 ? n : 127;
    for (size_t i = 0; i < k; i++) low[i] = (char)sc_lower(s[i]);
    low[k] = 0;
    for (int i = 0; W[i]; i++) if (strstr(low, W[i])) return 1;
    int kinds = 0, same_ch = 1;
    for (size_t i = 0; i < k; i++) { if (sc_isspace(low[i])) return 1; if (low[i] != low[0]) same_ch = 0; if (sc_isdigit(low[i])) kinds |= 1; else if (strchr("!@$%^&*+?~#", low[i])) kinds |= 2; }
    return same_ch || !kinds; /* plain words and token_names are labels, not credentials */
}

void scan_secrets_and_iocs(Scan *o, const char *file, const Lexed *x) {
    static const struct { const char *re; Rule r; } S[] = {
        {"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----", {"SECRET-KEY", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 321, SEV_CRITICAL, "Private key in source code", "Revoke it and load keys from a secret store."}},
        {"\\b(AKIA|ASIA)[A-Z0-9]{16}\\b", {"SECRET-AWS", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 798, SEV_CRITICAL, "AWS access key in source code", "Revoke it and use IAM roles or a secret store."}},
        {"\\bgh[pousr]_[A-Za-z0-9]{36}|\\bgithub_pat_[A-Za-z0-9_]{60}|\\bglpat-[A-Za-z0-9_-]{20}", {"SECRET-GIT", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 798, SEV_CRITICAL, "Git hosting token in source code", "Revoke it and load tokens from the environment."}},
        {"\\bxox[abprs]-[A-Za-z0-9-]{20}|\\bsk_live_[A-Za-z0-9]{20}|\\bAIza[A-Za-z0-9_-]{35}", {"SECRET-API", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 798, SEV_CRITICAL, "API credential in source code", "Revoke it and load credentials from the environment."}},
        {"(?i)(?:passw(?:or)?d|passwd|pwd|secret|token|api_?key|access_?key|private_?key)[a-z0-9_]*[\"'\\]]*\\s*(?:=|:|=>|,)\\s*[\"']([^\"']{6,100})[\"']", {"SECRET-PASSWORD", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 798, SEV_HIGH, "Hard-coded credential", "Load it from the environment or a secret store, and rotate it."}},
    };
    static const Rule IOC = {"CTI-IOC", L_ALL, K_LINE, NULL, 0, 0, NULL, 0, 506, SEV_CRITICAL, "Known malicious indicator in source code", "Treat as a possible compromise: find out who added it and when."};
    static Regex *re[5], *ind;
    static int domains, iocs;
    enum { NS = sizeof S / sizeof *S };
    if (!ind) {
        for (int i = 0; i < NS; i++) re[i] = re_compile(S[i].re, NULL);
        if (o->db) {
            iocs = (int)db_int(o->db, "SELECT COUNT(*) FROM ioc");
            domains = (int)db_int(o->db, "SELECT COUNT(*) FROM ioc WHERE type='domain'");
        }
#define IND "(https?://[^\\s\"'<>)]+)|\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b|\\b[a-fA-F0-9]{32,64}\\b"
        ind = re_compile(domains ? IND "|\\b(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,12}\\b" : IND, NULL);
    }
    for (int ln = 0; ln < x->nlines; ln++) {
        const char *s = x->src + x->line_off[ln];
        size_t n = (ln + 1 < x->nlines ? (size_t)x->line_off[ln + 1] : x->len) - (size_t)x->line_off[ln];
        while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
        if (!n) continue;
        int c[4], quoted = memchr(s, '"', n) || memchr(s, '\'', n);
        for (int i = 0; i < NS; i++) {
            if (i == 4 && (!quoted || x->lang == L_TF)) continue; /* tf.c checks names and values */
            if (!re_search(re[i], s, n, c)) continue;
            if (i == 4 && (c[2] < 0 || placeholder(s + c[2], (size_t)(c[3] - c[2])))) continue;
            add_finding(o, file, x, ln + 1, c[0] + 1, &S[i].r, 1, NULL);
        }
        if (!iocs) continue;
        int run = 0, best = 0, dots = 0; /* cheap test: an address, a hash or a URL must be possible */
        for (size_t i = 0; i < n; i++) {
            if (sc_isdigit(s[i]) || s[i] == '.' || (sc_lower(s[i]) >= 'a' && sc_lower(s[i]) <= 'f')) run++; else run = 0;
            if (run > best) best = run;
            dots += s[i] == '.';
        }
        if (!(best >= 32 || (best >= 7 && dots >= 3) || sc_memmem(s, n, "://", 3) || (domains && dots && (quoted || x->lang == L_BASH)))) continue;
        for (size_t p = 0; p < n && re_search(ind, s + p, n - p, c); p += (size_t)(c[1] > c[0] ? c[1] : c[0] + 1)) {
            char *v = xstrndup(s + p + c[0], (size_t)(c[1] - c[0]));
            for (int pass = 0; pass < 2; pass++) { /* a URL is also checked by its host */
                char *key = v;
                if (pass) {
                    if (c[2] < 0) break;
                    key = strstr(v, "://") + 3;
                    key[strcspn(key, "/:?#")] = 0;
                }
                if (pass || c[2] < 0) for (char *q = key; *q; q++) *q = (char)sc_lower(*q);
                sqlite3_stmt *st = db_query(o->db, "SELECT source,threat,type FROM ioc WHERE value=?", "s", key);
                if (sqlite3_step(st) == SQLITE_ROW)
                    add_finding(o, file, x, ln + 1, (int)p + c[0] + 1, &IOC, 1, xasprintf("%s %s listed by %s: %s", db_col(st, 2), key, db_col(st, 0), db_col(st, 1)));
                sqlite3_reset(st);
            }
            free(v);
        }
    }
}
