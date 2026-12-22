#include "db.h"
#include <math.h>

static const char SCHEMA[] =
    "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-65536; PRAGMA temp_store=MEMORY;"
    "CREATE TABLE IF NOT EXISTS vuln(id TEXT PRIMARY KEY, cve TEXT, title TEXT, descr TEXT, severity TEXT,"
    " cvss REAL, vector TEXT, published TEXT, modified TEXT);"
    "CREATE INDEX IF NOT EXISTS vuln_cve ON vuln(cve);"
    "CREATE TABLE IF NOT EXISTS vuln_source(vuln TEXT, source TEXT, PRIMARY KEY(vuln,source)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS vuln_cwe(vuln TEXT, cwe INTEGER, PRIMARY KEY(vuln,cwe)) WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS vuln_cwe_cwe ON vuln_cwe(cwe);"
    "CREATE TABLE IF NOT EXISTS affected(vuln TEXT, eco TEXT, pkg TEXT, introduced TEXT, fixed TEXT, last TEXT, exact TEXT);"
    "CREATE INDEX IF NOT EXISTS affected_pkg ON affected(eco,pkg);"
    "CREATE INDEX IF NOT EXISTS affected_vuln ON affected(vuln);"
    "CREATE TABLE IF NOT EXISTS cpe(vuln TEXT, vendor TEXT, product TEXT, version TEXT, start_inc TEXT,"
    " start_exc TEXT, end_inc TEXT, end_exc TEXT);"
    "CREATE INDEX IF NOT EXISTS cpe_product ON cpe(product);"
    "CREATE INDEX IF NOT EXISTS cpe_vuln ON cpe(vuln);"
    "CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, added TEXT, ransomware INTEGER, action TEXT) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS epss(cve TEXT PRIMARY KEY, score REAL, pct REAL) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS ref(key TEXT, source TEXT, kind TEXT, id TEXT, title TEXT, extra TEXT,"
    " PRIMARY KEY(key,source,id)) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS cwe(id INTEGER PRIMARY KEY, name TEXT, descr TEXT, likelihood TEXT);"
    "CREATE TABLE IF NOT EXISTS technique(id TEXT PRIMARY KEY, name TEXT, tactic TEXT, url TEXT);"
    "CREATE TABLE IF NOT EXISTS ioc(value TEXT PRIMARY KEY, type TEXT, source TEXT, threat TEXT, seen TEXT) WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS source(name TEXT PRIMARY KEY, synced TEXT, items INTEGER, status TEXT);"
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);"
    "PRAGMA user_version=1;";

int db_open(Db *d, const char *path) {
    memset(d, 0, sizeof *d);
    char *e = NULL;
    int rc = sqlite3_open(path, &d->h);
    if (rc == SQLITE_OK) sqlite3_busy_timeout(d->h, 10000);
    if (rc == SQLITE_OK) rc = sqlite3_exec(d->h, SCHEMA, NULL, NULL, &e);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "error: cannot open database %s: %s\n", path, e ? e : sqlite3_errmsg(d->h));
        sqlite3_free(e);
        sqlite3_close(d->h);
        return -1;
    }
    return 0;
}
void db_close(Db *d) {
    for (size_t i = 0; i < sizeof d->cache / sizeof *d->cache; i++) sqlite3_finalize(d->cache[i].st);
    sqlite3_close(d->h);
}

static sqlite3_stmt *bind(Db *d, const char *sql, const char *t, va_list ap) {
    size_t n = sizeof d->cache / sizeof *d->cache, i = ((uintptr_t)sql >> 3) % n, k = 0;
    while (k < n && d->cache[i].sql && d->cache[i].sql != sql) { i = (i + 1) % n; k++; }
    if (k == n) { fputs("internal error: statement cache full\n", stderr); exit(2); }
    if (!d->cache[i].sql) {
        if (sqlite3_prepare_v2(d->h, sql, -1, &d->cache[i].st, NULL) != SQLITE_OK) {
            fprintf(stderr, "database error: %s in: %s\n", sqlite3_errmsg(d->h), sql);
            exit(2);
        }
        d->cache[i].sql = sql;
    }
    sqlite3_stmt *st = d->cache[i].st;
    sqlite3_reset(st);
    for (int c = 1; t && *t; t++, c++) {
        if (*t == 's') sqlite3_bind_text(st, c, va_arg(ap, const char *), -1, SQLITE_TRANSIENT);
        else if (*t == 'i') sqlite3_bind_int(st, c, va_arg(ap, int));
        else sqlite3_bind_double(st, c, va_arg(ap, double));
    }
    return st;
}
int db_run(Db *d, const char *sql, const char *types, ...) {
    va_list ap;
    va_start(ap, types);
    sqlite3_stmt *st = bind(d, sql, types, ap);
    va_end(ap);
    int rc = sqlite3_step(st);
    sqlite3_reset(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        if (!d->failed) fprintf(stderr, "database error: %s\n", sqlite3_errmsg(d->h));
        d->failed = 1;
        return -1;
    }
    return 0;
}
sqlite3_stmt *db_query(Db *d, const char *sql, const char *types, ...) {
    va_list ap;
    va_start(ap, types);
    sqlite3_stmt *st = bind(d, sql, types, ap);
    va_end(ap);
    return st;
}
const char *db_col(sqlite3_stmt *st, int i) { const char *s = (const char *)sqlite3_column_text(st, i); return s ? s : ""; }
int64_t db_int(Db *d, const char *sql) {
    sqlite3_stmt *st = db_query(d, sql, NULL);
    int64_t v = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : 0;
    sqlite3_reset(st);
    return v;
}
int db_begin(Db *d) { d->failed = 0; return db_run(d, "BEGIN IMMEDIATE", NULL); }
int db_end(Db *d, int ok) {
    if (ok && !d->failed && db_run(d, "COMMIT", NULL) == 0) return 0;
    if (!sqlite3_get_autocommit(d->h)) sqlite3_exec(d->h, "ROLLBACK", NULL, NULL, NULL);
    return -1;
}

const char *severity_name(double s) {
    return s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : s > 0 ? "LOW" : NULL;
}

void db_put_vuln(Db *d, const Vuln *v, const char *source, int owner) {
    const char *cve = v->cve ? v->cve : sc_starts(v->id, "CVE-") ? v->id : NULL;
    const char *sev = v->severity ? v->severity : severity_name(v->cvss);
    char up[16] = "";
    if (sev) {
        for (size_t i = 0; sev[i] && i < sizeof up - 1; i++) { up[i] = (char)(sev[i] >= 'a' && sev[i] <= 'z' ? sev[i] - 32 : sev[i]); up[i + 1] = 0; }
        if (!strcmp(up, "MODERATE")) strcpy(up, "MEDIUM");
        if (!strcmp(up, "IMPORTANT")) strcpy(up, "HIGH");
        if (!strcmp(up, "NEGLIGIBLE")) strcpy(up, "LOW");
        if (strcmp(up, "CRITICAL") && strcmp(up, "HIGH") && strcmp(up, "MEDIUM") && strcmp(up, "LOW")) up[0] = 0;
    }
    /* score, vector and severity travel together so they never come from different sources */
    static const char OWN[] =
        "INSERT INTO vuln VALUES(?1,?2,?3,?4,?5,NULLIF(?6,0),?7,?8,?9) ON CONFLICT(id) DO UPDATE SET"
        " cve=COALESCE(excluded.cve,cve), title=COALESCE(excluded.title,title), descr=COALESCE(excluded.descr,descr),"
        " severity=CASE WHEN excluded.cvss IS NOT NULL OR cvss IS NULL THEN COALESCE(excluded.severity,severity) ELSE severity END,"
        " vector=CASE WHEN excluded.cvss IS NOT NULL THEN excluded.vector ELSE vector END,"
        " cvss=COALESCE(excluded.cvss,cvss), published=COALESCE(excluded.published,published),"
        " modified=COALESCE(excluded.modified,modified)";
    static const char FILL[] =
        "INSERT INTO vuln VALUES(?1,?2,?3,?4,?5,NULLIF(?6,0),?7,?8,?9) ON CONFLICT(id) DO UPDATE SET"
        " cve=COALESCE(cve,excluded.cve), title=COALESCE(title,excluded.title), descr=COALESCE(descr,excluded.descr),"
        " severity=CASE WHEN cvss IS NULL AND excluded.cvss IS NOT NULL THEN excluded.severity ELSE COALESCE(severity,excluded.severity) END,"
        " vector=CASE WHEN cvss IS NULL THEN excluded.vector ELSE vector END,"
        " cvss=COALESCE(cvss,excluded.cvss), published=COALESCE(published,excluded.published),"
        " modified=COALESCE(modified,excluded.modified)";
    db_run(d, owner ? OWN : FILL, "sssssdsss", v->id, cve, v->title, v->descr, up[0] ? up : NULL, v->cvss, v->vector,
           v->published, v->modified);
    db_run(d, "INSERT OR IGNORE INTO vuln_source VALUES(?,?)", "ss", v->id, source);
}
void db_put_cwe(Db *d, const char *vuln, const char *cwe) {
    if (!cwe) return;
    if (sc_ieqn(cwe, "CWE-", 4)) cwe += 4;
    int n = atoi(cwe);
    if (n > 0) db_run(d, "INSERT OR IGNORE INTO vuln_cwe VALUES(?,?)", "si", vuln, n);
}
void db_put_ref(Db *d, const char *key, const char *src, const char *kind, const char *id, const char *title, const char *extra) {
    db_run(d, "INSERT OR REPLACE INTO ref VALUES(?,?,?,?,?,?)", "ssssss", key, src, kind, id, title, extra);
}
void db_put_ioc(Db *d, const char *v, const char *type, const char *src, const char *threat, const char *seen) {
    db_run(d, "INSERT OR REPLACE INTO ioc VALUES(?,?,?,?,?)", "sssss", v, type, src, threat, seen);
}

void db_intel(Db *d, const char *cve, Intel *o) {
    memset(o, 0, sizeof *o);
    if (!cve || !*cve) return;
    sqlite3_stmt *s = db_query(d, "SELECT COALESCE(title,''),COALESCE(severity,''),COALESCE(cvss,0) FROM vuln WHERE id=?", "s", cve);
    if (sqlite3_step(s) == SQLITE_ROW) {
        o->found = 1;
        o->title = xstrdup(db_col(s, 0)); o->severity = xstrdup(db_col(s, 1)); o->cvss = sqlite3_column_double(s, 2);
    }
    sqlite3_reset(s);
    s = db_query(d, "SELECT score,pct FROM epss WHERE cve=?", "s", cve);
    if (sqlite3_step(s) == SQLITE_ROW) { o->epss = sqlite3_column_double(s, 0); o->epss_pct = sqlite3_column_double(s, 1); }
    sqlite3_reset(s);
    s = db_query(d, "SELECT added,ransomware,action FROM kev WHERE cve=?", "s", cve);
    if (sqlite3_step(s) == SQLITE_ROW) {
        o->kev = 1; o->kev_date = xstrdup(db_col(s, 0)); o->ransomware = sqlite3_column_int(s, 1); o->kev_action = xstrdup(db_col(s, 2));
    }
    sqlite3_reset(s);
    s = db_query(d, "SELECT r.source,r.kind,r.id,r.title,COALESCE(r.extra,''),COALESCE(t.name,'') FROM ref r"
                    " LEFT JOIN technique t ON t.id=substr(r.extra,1,instr(r.extra||',',',')-1)"
                    " WHERE r.key=? ORDER BY r.kind DESC,r.source,r.id", "s", cve);
    while (sqlite3_step(s) == SQLITE_ROW) {
        const char *kind = db_col(s, 1);
        o->exploits += !strcmp(kind, "exploit");
        o->detections += !strcmp(kind, "detection");
        buf_printf(&o->refs, "%s %s %s: %s", db_col(s, 0), kind, db_col(s, 2), db_col(s, 3));
        if (*db_col(s, 4)) buf_printf(&o->refs, " [%s%s%s]", db_col(s, 4), *db_col(s, 5) ? " " : "", db_col(s, 5));
        buf_addc(&o->refs, '\n');
    }
    sqlite3_reset(s);
}
void intel_free(Intel *i) {
    free(i->title); free(i->severity); free(i->kev_date); free(i->kev_action); buf_free(&i->refs);
    memset(i, 0, sizeof *i);
}

void db_cwe_intel(Db *d, int cwe, CweIntel *o) {
    memset(o, 0, sizeof *o);
    sqlite3_stmt *s = db_query(d, "SELECT name FROM cwe WHERE id=?", "i", cwe);
    o->name = xstrdup(sqlite3_step(s) == SQLITE_ROW ? db_col(s, 0) : "");
    sqlite3_reset(s);
    s = db_query(d, "SELECT COUNT(*),COALESCE(SUM(k.ransomware),0) FROM vuln_cwe c JOIN kev k ON k.cve=c.vuln WHERE c.cwe=?", "i", cwe);
    if (sqlite3_step(s) == SQLITE_ROW) { o->kev = sqlite3_column_int(s, 0); o->ransomware = sqlite3_column_int(s, 1); }
    sqlite3_reset(s);
    s = db_query(d, "SELECT COUNT(DISTINCT c.vuln) FROM vuln_cwe c JOIN ref r ON r.key=c.vuln AND r.kind='exploit' WHERE c.cwe=?", "i", cwe);
    if (sqlite3_step(s) == SQLITE_ROW) o->exploits = sqlite3_column_int(s, 0);
    sqlite3_reset(s);
    Buf b = {0};
    buf_puts(&b, "");
    s = db_query(d, "SELECT k.cve FROM vuln_cwe c JOIN kev k ON k.cve=c.vuln WHERE c.cwe=? ORDER BY k.added DESC, k.cve DESC LIMIT 3", "i", cwe);
    while (sqlite3_step(s) == SQLITE_ROW) buf_printf(&b, "%s%s", b.n ? ", " : "", db_col(s, 0));
    sqlite3_reset(s);
    o->examples = b.p;
}

double cvss3_score(const char *v) {
    if (!v || (!sc_starts(v, "CVSS:3.0/") && !sc_starts(v, "CVSS:3.1/"))) return 0;
    char m[8] = {0};
    static const char *const K[] = {"/AV:", "/AC:", "/PR:", "/UI:", "/S:", "/C:", "/I:", "/A:"};
    for (int i = 0; i < 8; i++) {
        const char *p = strstr(v, K[i]);
        if (!p) return 0;
        m[i] = p[strlen(K[i])];
    }
    int ch = m[4] == 'C';
    double av = m[0] == 'N' ? .85 : m[0] == 'A' ? .62 : m[0] == 'L' ? .55 : .2;
    double ac = m[1] == 'L' ? .77 : .44;
    double pr = m[2] == 'N' ? .85 : m[2] == 'L' ? (ch ? .68 : .62) : (ch ? .5 : .27);
    double ui = m[3] == 'N' ? .85 : .62, iss = 1;
    for (int i = 5; i < 8; i++) iss *= 1 - (m[i] == 'H' ? .56 : m[i] == 'L' ? .22 : 0);
    iss = 1 - iss;
    double imp = ch ? 7.52 * (iss - .029) - 3.25 * pow(iss - .02, 15) : 6.42 * iss;
    if (imp <= 0) return 0;
    double s = (imp + 8.22 * av * ac * pr * ui) * (ch ? 1.08 : 1);
    if (s > 10) s = 10;
    long r = lround(s * 100000); /* Roundup() from the specification */
    return r % 10000 == 0 ? (double)r / 100000 : (double)(r / 10000 + 1) / 10;
}

void pkg_normalize(const char *eco, const char *name, Buf *o) {
    buf_reset(o);
    buf_puts(o, "");
    int py = !strcmp(eco, "PyPI"), low = py || !strcmp(eco, "NuGet") || !strcmp(eco, "Packagist");
    for (; *name; name++) {
        if (py && strchr("-_.", *name)) { if (o->n && o->p[o->n - 1] != '-') buf_addc(o, '-'); }
        else buf_addc(o, low ? (char)sc_lower(*name) : *name);
    }
}
