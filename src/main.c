/* scannito update | scannito scan <path> */
#include "feeds.h"
#include "hcl.h"
#include "report.h"
#include "update.h"

#define MAX_FILE ((size_t)8 << 20)

static void usage(FILE *f) {
    const char *b = build_commit();
    fprintf(f, "scannito " SC_VERSION "%s%.7s%s%s\n\n", *b ? " (" : "", b, strchr(b, '+') ? ", with local changes" : "", *b ? ")" : "");
    fputs("  scannito update         get new threat intelligence, and the newest scannito from GitHub\n"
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
    ui_heading(S_BOLD, "UPDATING THREAT DATA");
    putchar('\n');
    for (int i = 0; i < NFEEDS; i++) {
        const Feed *f = &FEEDS[i];
        ui_put(S_DIM, "  %2d/%d  ", i + 1, NFEEDS);
        printf("%-14s ", f->name);
        fflush(stdout);
        if (f->env && !sc_env(f->env)) { ui_put(S_YELLOW, "skipped"); printf("  set %s to enable (free key)\n", f->env); skipped++; continue; }
        if (feed_sync(f, &c) == 0) {
            ui_put(S_GREEN, "ok     ");
            if (c.items < 0) printf("  already current");
            else printf("  %d records", c.items);
            if (c.bad) printf(" (%d unreadable)", c.bad);
            putchar('\n');
            ok++;
        } else { ui_put(S_RED, "FAILED "); printf("  %s\n", c.err); bad++; }
        fflush(stdout);
    }
    ui_heading(S_BOLD, "UPDATING SCANNITO");
    putchar('\n');
    UpState up = UP_LEFT;
    Buf msg = {0}, cmd = {0};
    if (sc_env("SCANNITO_NO_SELF_UPDATE")) buf_puts(&msg, "turned off by SCANNITO_NO_SELF_UPDATE");
    else {
        ui_put(S_DIM, "  Checking GitHub; a new version takes a minute to build\n");
        fflush(stdout);
        up = self_update(dir, &msg, &cmd);
    }
    static const struct { const char *label; Style st; } UP[] = {{"ok       ", S_GREEN}, {"updated  ", S_GREEN}, {"to do    ", S_YELLOW}, {"skipped  ", S_YELLOW}, {"FAILED   ", S_RED}};
    ui_para(2, UP[up].label, UP[up].st, S_NONE, msg.p ? msg.p : "");
    if (cmd.n) { printf("\n  Run:\n    "); ui_put(S_BOLD, "%s", cmd.p); putchar('\n'); } /* never wrapped, so it can be copied */
    buf_free(&msg);
    buf_free(&cmd);
    ui_heading(S_BOLD, "SUMMARY");
    printf("\n  %d sources updated, %d failed, %d skipped\n  Database: %s\n", ok, bad, skipped, path);
    db_close(&db);
    free(dir);
    free(path);
    return bad || up == UP_FAILED ? 2 : 0;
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
    Buf langs = {0}, skipped = {0};
    for (int i = 0; i < N_LANGS; i++) if (r.per[i]) buf_printf(&langs, "%s%s (%d)", langs.n ? ", " : "", lang_name(1 << i), r.per[i]);
    for (int i = 0; i < r.nother; i++) buf_printf(&skipped, "%s, unsupported language (%d file%s)\n", r.other[i].name, r.other[i].n, r.other[i].n == 1 ? "" : "s");
    if (r.too_big) buf_printf(&skipped, "%d unreadable or oversized file%s, listed above\n", r.too_big, r.too_big == 1 ? "" : "s");
    if (r.s.notes.n) buf_puts(&skipped, r.s.notes.p);
    char *advice = NULL;
    if (!r.s.db) advice = xstrdup("No threat database yet, so only code rules ran. Run: scannito update");
    else {
        sqlite3_stmt *q = db_query(&db, "SELECT CAST(julianday('now')-julianday(MIN(synced)) AS INTEGER) FROM source WHERE synced IS NOT NULL", NULL);
        if (sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) > 7) advice = xasprintf("Threat data is %d days old. Run: scannito update", sqlite3_column_int(q, 0));
        sqlite3_reset(q);
    }
    report_findings(&r.s);
    report_summary(&r.s, langs.p ? langs.p : "", r.files, skipped.p, advice);
    free(advice);
    buf_free(&langs);
    buf_free(&skipped);
    if (r.s.db) db_close(&db);
    free(dbp);
    return r.s.nf || r.s.nd ? 1 : 0; /* process exit releases the findings */
}

int main(int argc, char **argv) {
    ui_init();
    if (argc == 2 && !strcmp(argv[1], "update")) return cmd_update();
    if (argc == 3 && !strcmp(argv[1], "scan")) return cmd_scan(argv[2]);
    int help = argc == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"));
    usage(help ? stdout : stderr);
    return help ? 0 : 2;
}
