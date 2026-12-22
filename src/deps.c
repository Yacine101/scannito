/* Dependency manifests: extract package versions and match them against the local database. */
#include "json.h"
#include "scan.h"
#include "version.h"

typedef struct { Scan *s; const char *path, *text; } M;

static int line_of(const M *m, const char *at) {
    int n = 1;
    for (const char *p = m->text; p < at; p++) n += *p == '\n';
    return n;
}
static int line_with(const M *m, const char *name) {
    char *q = xasprintf("\"%s\"", name);
    const char *p = strstr(m->text, q);
    free(q);
    return p ? line_of(m, p) : 1;
}

static void hit(M *m, const char *eco, const char *pkg, const char *ver, int line, int exact, const char *vuln, const char *cve, const char *fixed) {
    Scan *s = m->s;
    const char *id = *cve ? cve : vuln;
    for (int i = 0; i < s->nd; i++) {
        DepFinding *d = &s->d[i];
        if (!strcmp(d->id, id) && !strcmp(d->pkg, pkg) && !strcmp(d->version, ver)) return;
    }
    if (s->nd == s->cd) { s->cd = s->cd ? s->cd * 2 : 64; s->d = xrealloc(s->d, (size_t)s->cd * sizeof *s->d); }
    DepFinding *d = &s->d[s->nd++];
    memset(d, 0, sizeof *d);
    d->eco = eco; d->pkg = xstrdup(pkg); d->version = xstrdup(ver); d->file = xstrdup(m->path); d->id = xstrdup(id);
    d->fixed = xstrdup(fixed); d->line = line; d->exact = exact;
    db_intel(s->db, id, &d->intel);
    sqlite3_stmt *q = db_query(s->db, "SELECT COALESCE(title,descr,''),COALESCE(severity,''),COALESCE(cvss,0) FROM vuln WHERE id=?", "s", vuln);
    if (sqlite3_step(q) == SQLITE_ROW) { d->title = xstrdup(db_col(q, 0)); d->severity = xstrdup(db_col(q, 1)); d->cvss = sqlite3_column_double(q, 2); }
    sqlite3_reset(q);
    if (!d->title) d->title = xstrdup("");
    if (!d->severity || !*d->severity) { free(d->severity); d->severity = xstrdup(d->intel.severity && *d->intel.severity ? d->intel.severity : "UNKNOWN"); }
    if (!d->cvss) d->cvss = d->intel.cvss;
}

/* exact = 0 when the manifest only gives a minimum version */
static void dep(M *m, const char *eco, const char *name, const char *ver, int line, int exact) {
    if (!name || !*name || !ver || !*ver || !strpbrk(ver, "0123456789")) return;
    m->s->packages++;
    if (!m->s->db) return;
    Buf p = {0};
    pkg_normalize(eco, name, &p);
    typedef struct { char *vuln, *cve, *fixed; } R;
    R *r = NULL;
    int n = 0;
    sqlite3_stmt *q;
    if (!strcmp(eco, "C/C++")) { /* no package advisories exist; use NVD product names */
        for (char *c = p.p; *c; c++) *c = (char)sc_lower(*c);
        q = db_query(m->s->db, "SELECT vuln,vuln,version,start_inc,start_exc,end_inc,end_exc FROM cpe WHERE product=?", "s", p.p);
        while (sqlite3_step(q) == SQLITE_ROW) {
            const char *v = db_col(q, 2), *si = db_col(q, 3), *se = db_col(q, 4), *ei = db_col(q, 5), *ee = db_col(q, 6);
            int bounded = *si || *se || *ei || *ee;
            if (*v && *v != '*') { if (*v == '-' || ver_cmp(ver, v)) continue; }
            else if (!bounded || !ver_in_range(ver, si, ee, ei) || (*se && ver_cmp(ver, se) <= 0)) continue;
            r = xrealloc(r, (size_t)(n + 1) * sizeof *r);
            r[n++] = (R){xstrdup(db_col(q, 0)), xstrdup(db_col(q, 1)), xstrdup(ee)};
        }
    } else {
        q = db_query(m->s->db, "SELECT a.vuln,COALESCE(v.cve,''),a.introduced,COALESCE(a.fixed,''),a.last,a.exact FROM affected a"
                               " JOIN vuln v ON v.id=a.vuln WHERE a.eco=? AND a.pkg=? ORDER BY a.vuln", "ss", eco, p.p);
        while (sqlite3_step(q) == SQLITE_ROW) {
            const char *ex = db_col(q, 5);
            if (*ex ? ver_cmp(ver, ex) != 0 : !ver_in_range(ver, db_col(q, 2), db_col(q, 3), db_col(q, 4))) continue;
            r = xrealloc(r, (size_t)(n + 1) * sizeof *r);
            r[n++] = (R){xstrdup(db_col(q, 0)), xstrdup(db_col(q, 1)), xstrdup(db_col(q, 3))};
        }
    }
    sqlite3_reset(q);
    for (int i = 0; i < n; i++) {
        hit(m, eco, p.p, ver, line, exact, r[i].vuln, r[i].cve, r[i].fixed);
        free(r[i].vuln); free(r[i].cve); free(r[i].fixed);
    }
    free(r);
    buf_free(&p);
}

/* "^1.2", ">= 1.2, < 2", "[1.2,2)": first version mentioned */
static char *min_ver(const char *s, int *exact) {
    *exact = strpbrk(s, "^~<>*[(|, xX") == NULL;
    s += strcspn(s, "0123456789");
    size_t n = 0;
    while (sc_isalnum(s[n]) || (s[n] && strchr(".-_+", s[n]))) n++;
    return xstrndup(s, n);
}
static void dep_range(M *m, const char *eco, const char *name, const char *spec, int line) {
    if (!spec) return;
    int ex;
    char *v = min_ver(spec, &ex);
    if (*spec != '<') dep(m, eco, name, v, line, ex);
    free(v);
}

typedef void (*line_fn)(M *, char *l, int no);
static void lines(M *m, line_fn f) {
    int no = 1;
    for (const char *p = m->text; *p; no++) {
        size_t n = strcspn(p, "\n");
        char *l = xstrndup(p, n);
        f(m, l, no);
        free(l);
        p += n + (p[n] == '\n');
    }
}

static void req_line(M *m, char *l, int no) {
    char *c = strchr(l, '#');
    if (c) *c = 0;
    if ((c = strchr(l, ';'))) *c = 0;
    l = sc_trim(l);
    size_t n = 0;
    while (sc_isalnum(l[n]) || (l[n] && strchr("-_.", l[n]))) n++;
    if (!n || *l == '-') return;
    char *name = xstrndup(l, n), *s = l + n;
    while (*s == ' ') s++;
    if (*s == '[') { s += strcspn(s, "]"); if (*s) s++; while (*s == ' ') s++; }
    char *o;
    if ((o = strstr(s, "=="))) { while (*o == '=') o++; int ex; char *v = min_ver(o, &ex); dep(m, "PyPI", name, v, no, 1); free(v); }
    else if ((*s == '>' || *s == '~') && s[1] == '=') { int ex; char *v = min_ver(s, &ex); dep(m, "PyPI", name, v, no, 0); free(v); }
    free(name);
}
static char g_name[256]; /* carries `name =` to the following `version =` line */
static void toml_line(M *m, char *l, int no) {
    if (*l == '[') *g_name = 0;
    char *q = strchr(l, '"'), *e = q ? strchr(q + 1, '"') : NULL;
    if (!e) return;
    *e = 0;
    if (sc_starts(l, "name =")) snprintf(g_name, sizeof g_name, "%s", q + 1);
    else if (sc_starts(l, "version =") && *g_name) dep(m, "PyPI", g_name, q + 1, no, 1);
}
static void gemlock_line(M *m, char *l, int no) { /* "    rails (5.2.0)" */
    if (strncmp(l, "    ", 4) || l[4] == ' ') return;
    char *p = strchr(l, '('), *e = p ? strchr(p, ')') : NULL;
    if (!e) return;
    *e = 0;
    p[-1] = 0;
    /* drop a platform suffix: 1.13.0-x86_64-linux */
    char *d = strchr(p + 1, '-');
    if (d) *d = 0;
    dep(m, "RubyGems", l + 4, p + 1, no, 1);
}
static void gradle_line(M *m, char *l, int no) { /* 'group:artifact:version' and lockfiles */
    if (sc_starts(sc_trim(l), "//")) return;
    for (char *s = l; *s; s++) {
        if (s != l && *s != '\'' && *s != '"') continue;
        char *b = s + (*s == '\'' || *s == '"');
        size_t n = strcspn(b, "'\"=@ ");
        char *t = xstrndup(b, n), *c1 = strchr(t, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if (c2 && c2 > c1 + 1 && c1 > t && !strchr(t, '/')) {
            *c2 = 0;
            char *c3 = strchr(c2 + 1, ':');
            if (c3) *c3 = 0;
            dep(m, "Maven", t, c2 + 1, no, strpbrk(c2 + 1, "+[") == NULL);
        }
        free(t);
        if (*b) s = b + n - (n && !b[n]);
        if (!*s) break;
    }
}
static void conan_line(M *m, char *l, int no) { /* openssl/1.1.1k@user/channel */
    char *c = strchr(l, '#');
    if (c) *c = 0;
    for (char *s = l; (s = strchr(s, '/')); s++) {
        char *a = s;
        while (a > l && (sc_isalnum(a[-1]) || strchr("_-.+", a[-1]))) a--;
        size_t n = 1;
        while (sc_isalnum(s[n]) || (s[n] && strchr("._-", s[n]))) n++;
        if (a == s || !sc_isdigit(s[1])) continue;
        char *nm = xstrndup(a, (size_t)(s - a)), *v = xstrndup(s + 1, n - 1);
        dep(m, "C/C++", nm, v, no, 1);
        free(nm); free(v);
    }
}

static char *tag(const char *s, const char *e, const char *name) {
    char *o = xasprintf("<%s>", name);
    const char *a = sc_memmem(s, (size_t)(e - s), o, strlen(o));
    size_t k = strlen(o);
    free(o);
    if (!a) return NULL;
    a += k;
    const char *z = memchr(a, '<', (size_t)(e - a));
    if (!z) return NULL;
    char *t = xstrndup(a, (size_t)(z - a)), *r = xstrdup(sc_trim(t));
    free(t);
    return r;
}
static char *attr(const char *s, const char *e, const char *name) {
    char *k = xasprintf(" %s=\"", name);
    for (const char *p = s; p + strlen(k) < e; p++)
        if (sc_isspace(*p) && sc_ieqn(p + 1, k + 1, strlen(k) - 1)) {
            const char *a = p + strlen(k), *z = memchr(a, '"', (size_t)(e - a));
            free(k);
            return z ? xstrndup(a, (size_t)(z - a)) : NULL;
        }
    free(k);
    return NULL;
}
static void pom(M *m) {
    const char *end = m->text + strlen(m->text);
    for (const char *s = m->text; (s = strstr(s, "<dependency>"));) {
        const char *e = strstr(s, "</dependency>");
        if (!e) break;
        char *g = tag(s, e, "groupId"), *a = tag(s, e, "artifactId"), *v = tag(s, e, "version");
        for (int i = 0; v && i < 5 && sc_starts(v, "${") && strchr(v, '}'); i++) { /* resolve properties */
            *strchr(v, '}') = 0;
            char *r = tag(m->text, end, !strcmp(v + 2, "project.version") ? "version" : v + 2);
            free(v);
            v = r;
        }
        if (g && a && v) { char *n = xasprintf("%s:%s", g, a); dep_range(m, "Maven", n, v, line_of(m, s)); free(n); }
        free(g); free(a); free(v);
        s = e;
    }
}
static void nuget_xml(M *m) {
    static const char *const T[] = {"<PackageReference", "<PackageVersion", "<package ", NULL};
    for (int k = 0; T[k]; k++)
        for (const char *s = m->text; (s = strstr(s, T[k])); s++) {
            const char *g = strchr(s, '>');
            if (!g) break;
            char *n = attr(s, g, k == 2 ? "id" : "Include"), *v = attr(s, g, "Version");
            if (!v && g[-1] != '/') { const char *e = strstr(g, T[k][1] == 'P' ? "</Package" : "</package>"); if (e) v = tag(g, e, "Version"); }
            if (n && v) dep_range(m, "NuGet", n, v, line_of(m, s));
            free(n); free(v);
        }
}
static void json_deps(M *m, const char *base) {
    Arena a = {0};
    const JNode *o = json_parse(&a, m->text, strlen(m->text)), *c;
    if (!o) { fprintf(stderr, "warning: %s is not valid JSON, skipped\n", m->path); arena_free(&a); return; }
    if (!strcmp(base, "composer.lock")) {
        static const char *const K[] = {"packages", "packages-dev"};
        for (int i = 0; i < 2; i++)
            for (c = (c = jget(o, K[i])) ? c->child : NULL; c; c = c->next)
                if (jstr(c, "name")) dep(m, "Packagist", jstr(c, "name"), jstr(c, "version"), line_with(m, jstr(c, "name")), 1);
    } else if (!strcmp(base, "composer.json")) {
        static const char *const K[] = {"require", "require-dev"};
        for (int i = 0; i < 2; i++)
            for (c = (c = jget(o, K[i])) ? c->child : NULL; c; c = c->next)
                if (strchr(c->key, '/') && c->type == J_STR) dep_range(m, "Packagist", c->key, c->str, line_with(m, c->key));
    } else if (!strcmp(base, "Pipfile.lock")) {
        static const char *const K[] = {"default", "develop"};
        for (int i = 0; i < 2; i++)
            for (c = (c = jget(o, K[i])) ? c->child : NULL; c; c = c->next) dep_range(m, "PyPI", c->key, jstr(c, "version"), line_with(m, c->key));
    } else if (!strcmp(base, "packages.lock.json")) {
        for (c = (c = jget(o, "dependencies")) ? c->child : NULL; c; c = c->next)
            for (const JNode *p = c->child; p; p = p->next)
                if (p->key) dep(m, "NuGet", p->key, jstr(p, "resolved"), line_with(m, p->key), 1);
    } else if (!strcmp(base, "vcpkg.json")) {
        for (c = (c = jget(o, "dependencies")) ? c->child : NULL; c; c = c->next)
            if (jstr(c, "name")) dep_range(m, "C/C++", jstr(c, "name"), jstr(c, "version>="), line_with(m, jstr(c, "name")));
        for (c = (c = jget(o, "overrides")) ? c->child : NULL; c; c = c->next)
            if (jstr(c, "name")) dep_range(m, "C/C++", jstr(c, "name"), jstr(c, "version"), line_with(m, jstr(c, "name")));
    }
    arena_free(&a);
}

enum { M_REQ = 1, M_TOML, M_GEM, M_GRADLE, M_CONAN, M_POM, M_NUGET, M_JSON };
static int kind(const char *b) {
    static const struct { const char *n; int k; } N[] = {
        {"poetry.lock", M_TOML}, {"uv.lock", M_TOML}, {"Pipfile.lock", M_JSON}, {"composer.lock", M_JSON}, {"composer.json", M_JSON},
        {"Gemfile.lock", M_GEM}, {"pom.xml", M_POM}, {"build.gradle", M_GRADLE}, {"build.gradle.kts", M_GRADLE}, {"gradle.lockfile", M_GRADLE},
        {"packages.config", M_NUGET}, {"Directory.Packages.props", M_NUGET}, {"packages.lock.json", M_JSON},
        {"conanfile.txt", M_CONAN}, {"conanfile.py", M_CONAN}, {"vcpkg.json", M_JSON}};
    for (size_t i = 0; i < sizeof N / sizeof *N; i++) if (!strcmp(b, N[i].n)) return N[i].k;
    if (sc_starts(b, "requirements") && sc_ends(b, ".txt")) return M_REQ;
    if (sc_ends(b, ".csproj") || sc_ends(b, ".vbproj")) return M_NUGET;
    return 0;
}
int is_manifest(const char *base) { return kind(base) != 0; }

void scan_manifest(Scan *s, const char *path, const char *base) {
    size_t dir = strlen(path) - strlen(base);
    if (!strcmp(base, "composer.json")) { /* the lock file is exact, prefer it */
        char *l = xasprintf("%.*scomposer.lock", (int)dir, path);
        int have = file_exists(l);
        free(l);
        if (have) return;
    }
    char *t = read_file(path, NULL, 64u << 20);
    if (!t) { fprintf(stderr, "warning: cannot read %s\n", path); return; }
    M m = {s, path, t};
    *g_name = 0;
    switch (kind(base)) {
    case M_REQ: lines(&m, req_line); break;
    case M_TOML: lines(&m, toml_line); break;
    case M_GEM: lines(&m, gemlock_line); break;
    case M_GRADLE: lines(&m, gradle_line); break;
    case M_CONAN: lines(&m, conan_line); break;
    case M_POM: pom(&m); break;
    case M_NUGET: nuget_xml(&m); break;
    case M_JSON: json_deps(&m, base); break;
    }
    free(t);
}
