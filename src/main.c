/* scannito update | scannito scan <path> */
#include "feeds.h"
#include "hcl.h"
#include "scan.h"

#define MAX_FILE ((size_t)8 << 20)

static void usage(FILE *f) {
    fputs("scannito " SC_VERSION "\n\n"
          "  scannito update         download threat intelligence into the local database\n"
          "  scannito scan <path>    scan a source tree\n\n"
          "Languages: C, C++, Java, PHP, Python, Ruby, .NET (C#, VB), Bash,\n"
          "           Terraform (AWS)\n", f);
}

static char *db_path(void) {
    char *d = data_dir(), *p = xasprintf("%s/scannito.db", d);
    free(d);
    return p;
}

static int cmd_update(void) {
    char *dir = data_dir(), *path = db_path();
    Db db;
    if (make_dirs(dir)) { fprintf(stderr, "error: cannot create %s\n", dir); return 2; }
    if (db_open(&db, path)) return 2;
    FeedCtx c;
    memset(&c, 0, sizeof c);
    c.db = &db;
    c.tmp = dir;
    int ok = 0, bad = 0, skipped = 0;
    for (int i = 0; i < NFEEDS; i++) {
        const Feed *f = &FEEDS[i];
        printf("[%2d/%d] %-11s ", i + 1, NFEEDS, f->name);
        fflush(stdout);
        if (f->env && !sc_env(f->env)) { printf("skipped: set %s to enable (free key)\n", f->env); skipped++; continue; }
        if (feed_sync(f, &c) == 0) {
            if (c.items < 0) printf("already current");
            else printf("%d records", c.items);
            if (c.bad) printf(" (%d unreadable)", c.bad);
            putchar('\n');
            ok++;
        } else { printf("FAILED: %s\n", c.err); bad++; }
        fflush(stdout);
    }
    printf("\n%d sources updated, %d failed, %d skipped\nDatabase: %s\n", ok, bad, skipped, path);
    db_close(&db);
    free(dir);
    free(path);
    return bad ? 2 : 0;
}

/* ---------- scan ---------- */

typedef struct {
    Scan s;
    int files, langs, too_big;
    int per[N_LANGS];                          /* files per language bit */
    struct { const char *name; int n; } other[32];
    int nother, manifests;
} Run;

/* Languages people write but we do not analyse, so the user hears about it. */
static const char *unsupported(const char *base) {
    static const char *const U[][2] = {{".js", "JavaScript"}, {".jsx", "JavaScript"}, {".mjs", "JavaScript"}, {".ts", "TypeScript"}, {".tsx", "TypeScript"}, {".go", "Go"},
        {".rs", "Rust"}, {".kt", "Kotlin"}, {".swift", "Swift"}, {".scala", "Scala"}, {".pl", "Perl"}, {".pm", "Perl"}, {".lua", "Lua"}, {".r", "R"}, {".m", "Objective-C"},
        {".dart", "Dart"}, {".ex", "Elixir"}, {".exs", "Elixir"}, {".erl", "Erlang"}, {".hs", "Haskell"}, {".clj", "Clojure"}, {".groovy", "Groovy"}, {".ps1", "PowerShell"},
        {".fs", "F#"}, {".jl", "Julia"}, {".zig", "Zig"}, {".sol", "Solidity"}, {".ml", "OCaml"}, {".vue", "Vue"}, {".asm", "Assembly"}, {".bat", "Batch"}};
    if (sc_ends(base, ".tf.json")) return "Terraform JSON";
    const char *d = strrchr(base, '.');
    for (size_t i = 0; d && i < sizeof U / sizeof *U; i++) if (sc_ieq(d, U[i][0])) return U[i][1];
    return NULL;
}

static void on_file(const char *path, const char *base, void *ud) {
    Run *r = ud;
    if (is_manifest(base)) { r->manifests++; scan_manifest(&r->s, path, base); }
    int lang = lang_of(base);
    hcl_note_path(path);
    const char *u = lang ? NULL : unsupported(base);
    if (u) {
        for (int i = 0; i < r->nother; i++) if (!strcmp(r->other[i].name, u)) { r->other[i].n++; return; }
        if (r->nother < 32) { r->other[r->nother].name = u; r->other[r->nother++].n = 1; }
        return;
    }
    if (!lang) { /* scripts without an extension */
        if (strchr(base, '.')) return;
        char h[128];
        FILE *f = fopen(path, "rb");
        if (!f) return;
        size_t n = fread(h, 1, sizeof h, f);
        fclose(f);
        if (!(lang = lang_of_shebang(h, n))) return;
    }
    size_t n = 0;
    char *src = read_file(path, &n, MAX_FILE);
    if (!src) { fprintf(stderr, "warning: skipped %s (unreadable or over 8 MB)\n", path); r->too_big++; return; }
    for (size_t i = 0; i < n; i++) if (!src[i]) src[i] = ' '; /* NULs would cut C-string helpers short */
    Lexed x;
    lex_file(&x, lang, src, n);
    scan_source(&r->s, path, &x);
    scan_secrets_and_iocs(&r->s, path, &x);
    if (lang == L_TF) tf_add(&r->s, xstrdup(path), src, &x);
    else { lex_free(&x); free(src); }
    r->files++;
    r->langs |= lang;
    for (int i = 0; i < N_LANGS; i++) if (lang == 1 << i) r->per[i]++;
}

static const char *sev_name(int s) { return s == 4 ? "CRITICAL" : s == 3 ? "HIGH" : s == 2 ? "MEDIUM" : "LOW"; }
static int sev_rank(const char *s) { return !strcmp(s, "CRITICAL") ? 4 : !strcmp(s, "HIGH") ? 3 : !strcmp(s, "MEDIUM") ? 2 : !strcmp(s, "LOW") ? 1 : 0; }
static int by_risk(const void *a, const void *b) {
    const Finding *x = a, *y = b;
    if (x->sev != y->sev) return y->sev - x->sev;
    if (x->likely != y->likely) return y->likely - x->likely;
    int c = strcmp(x->file, y->file);
    return c ? c : x->line - y->line;
}
static int dep_risk(const void *a, const void *b) { /* exploited first, then likely to be, then severity */
    const DepFinding *x = a, *y = b;
    if (x->intel.kev != y->intel.kev) return y->intel.kev - x->intel.kev;
    int sx = sev_rank(x->severity), sy = sev_rank(y->severity);
    if (sx != sy) return sy - sx;
    if (x->intel.epss != y->intel.epss) return x->intel.epss < y->intel.epss ? 1 : -1;
    int c = strcmp(x->pkg, y->pkg);
    return c ? c : strcmp(x->id, y->id);
}

/* Prints untrusted text on one line without terminal control characters. */
static void put_safe(const char *s, int max) {
    for (int n = 0; *s && n < max; s++, n++) putchar((unsigned char)*s < 32 || *s == 127 ? ' ' : *s);
}

static void report(Run *r) {
    Scan *s = &r->s;
    if (s->nf) {
        qsort(s->f, (size_t)s->nf, sizeof *s->f, by_risk);
        printf("\nCODE WEAKNESSES\n");
    }
    for (int i = 0; i < s->nf; i++) {
        Finding *f = &s->f[i];
        printf("\n%-8s %s  [CWE-%d, %s]%s\n  ", sev_name(f->sev), f->title, f->cwe, f->id, f->likely ? "" : "  (review)");
        put_safe(f->file, 4096);
        printf(":%d:%d\n    ", f->line, f->col);
        int hide = 0; /* other findings on the same line must not show the credential either */
        for (int k = 0; k < s->nf; k++) hide |= s->f[k].line == f->line && sc_starts(s->f[k].id, "SECRET") && !strcmp(s->f[k].file, f->file);
        if (hide) puts("(line hidden: contains a credential)");
        else { put_safe(f->code, 160); putchar('\n'); }
        if (f->why) { printf("  why: "); put_safe(f->why, 300); putchar('\n'); }
        printf("  fix: %s\n", f->fix);
    }
    if (s->nd) {
        qsort(s->d, (size_t)s->nd, sizeof *s->d, dep_risk);
        printf("\nVULNERABLE DEPENDENCIES\n");
    }
    for (int i = 0; i < s->nd; i++) {
        DepFinding *d = &s->d[i];
        printf("\n%-8s %s %s  %s", d->severity, d->pkg, d->version, d->id);
        if (d->cvss > 0) printf("  CVSS %.1f", d->cvss);
        if (d->intel.epss > 0) printf("  EPSS %.1f%%", d->intel.epss * 100);
        printf("\n  ");
        put_safe(d->title, 140);
        printf("\n  ");
        put_safe(d->file, 4096);
        printf(":%d%s\n", d->line, d->exact ? "" : "  (minimum allowed version)");
        if (d->intel.kev) printf("  EXPLOITED IN THE WILD: on the CISA KEV list since %s%s\n", d->intel.kev_date, d->intel.ransomware ? ", used by ransomware" : "");
        int shown = 0, total = 0;
        for (char *p = d->intel.refs.p; p && *p;) {
            size_t n = strcspn(p, "\n");
            total++;
            if (shown < 4) { printf("  cti: "); put_safe(p, (int)(n < 150 ? n : 150)); putchar('\n'); shown++; }
            p += n + (p[n] == '\n');
        }
        if (total > shown) printf("  cti: %d more references\n", total - shown);
        if (*d->fixed) printf("  fix: upgrade to %s or later\n", d->fixed);
    }
    if (s->db && s->nf) { /* what the feeds say about each weakness class found here */
        int seen[128], n = 0, head = 0;
        for (int i = 0; i < s->nf; i++) {
            int k = 0;
            while (k < n && seen[k] != s->f[i].cwe) k++;
            if (k < n || n == 128) continue;
            seen[n++] = s->f[i].cwe;
            CweIntel c;
            db_cwe_intel(s->db, s->f[i].cwe, &c);
            if (c.kev || c.exploits) {
                if (!head++) printf("\nTHREAT CONTEXT for the weakness types above\n\n");
                printf("  CWE-%d ", s->f[i].cwe);
                put_safe(c.name, 90);
                printf("\n    %d CVEs of this type exploited in the wild (%d by ransomware)", c.kev, c.ransomware);
                if (*c.examples) printf(", latest: %s", c.examples);
                putchar('\n');
            }
            free(c.name);
            free(c.examples);
        }
    }
}

static int cmd_scan(const char *path) {
    static const char *const SKIP[] = {".git", ".hg", ".svn", ".terraform", ".terragrunt-cache", "node_modules", "vendor", "third_party", "venv", ".venv", "site-packages", "__pycache__", ".tox", ".gradle", "obj", NULL};
    Run r;
    memset(&r, 0, sizeof r);
    Db db;
    char *dbp = db_path();
    if (file_exists(dbp)) {
        if (db_open(&db, dbp)) return 2;
        r.s.db = &db;
    }
    if (!file_exists(path) || walk(path, SKIP, on_file, &r)) { fprintf(stderr, "error: cannot read %s\n", path); return 2; }
    if (!r.files) {
        if (r.nother) {
            fprintf(stderr, "error: unsupported language:");
            for (int i = 0; i < r.nother; i++) fprintf(stderr, "%s %s", i ? "," : "", r.other[i].name);
            fputc('\n', stderr);
        } else fprintf(stderr, "error: no source code found in %s\n", path);
        fputs("Supported: C, C++, Java, PHP, Python, Ruby, .NET (C#, VB), Bash, Terraform (AWS)\n", stderr);
        return 2;
    }
    if (r.langs & L_TF) tf_scan(&r.s);
    printf("Languages:");
    for (int i = 0, k = 0; i < N_LANGS; i++) if (r.per[i]) printf("%s %s (%d)", k++ ? "," : "", lang_name(1 << i), r.per[i]);
    printf("\n");
    for (int i = 0; i < r.nother; i++) printf("Not scanned, unsupported language: %s (%d files)\n", r.other[i].name, r.other[i].n);
    if (r.s.notes.n) fputs(r.s.notes.p, stdout);
    report(&r);
    int c[5] = {0};
    for (int i = 0; i < r.s.nf; i++) c[r.s.f[i].sev]++;
    for (int i = 0; i < r.s.nd; i++) c[sev_rank(r.s.d[i].severity)]++;
    printf("\n%d files and %d packages scanned: %d code weaknesses, %d dependency vulnerabilities\n", r.files, r.s.packages, r.s.nf, r.s.nd);
    printf("%d critical, %d high, %d medium, %d low", c[4], c[3], c[2], c[1]);
    if (c[0]) printf(", %d unrated", c[0]);
    putchar('\n');
    if (!r.s.db) puts("\nNo threat database yet, so only code rules ran. Run: scannito update");
    else {
        sqlite3_stmt *q = db_query(&db, "SELECT CAST(julianday('now')-julianday(MIN(synced)) AS INTEGER) FROM source WHERE synced IS NOT NULL", NULL);
        if (sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) > 7) printf("\nThreat data is %d days old. Run: scannito update\n", sqlite3_column_int(q, 0));
        sqlite3_reset(q);
        db_close(&db);
    }
    free(dbp);
    return r.s.nf || r.s.nd ? 1 : 0; /* process exit releases the findings */
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "update")) return cmd_update();
    if (argc == 3 && !strcmp(argv[1], "scan")) return cmd_scan(argv[2]);
    int help = argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"));
    usage(help ? stdout : stderr);
    return help ? 0 : 2;
}
