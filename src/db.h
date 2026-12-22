#ifndef SC_DB_H
#define SC_DB_H
#include "../third_party/sqlite/sqlite3.h"
#include "util.h"

typedef struct { const char *sql; sqlite3_stmt *st; } DbStmt;
typedef struct { sqlite3 *h; DbStmt cache[128]; int failed; } Db;

typedef struct {
    const char *id, *cve, *title, *descr, *severity, *vector, *published, *modified;
    double cvss; /* 0 = unknown */
} Vuln;

int db_open(Db *d, const char *path);
void db_close(Db *d);
/* Statements are cached by address, so sql must be a string literal.
 * types: s = text (NULL allowed), i = int, d = double. */
int db_run(Db *d, const char *sql, const char *types, ...);
sqlite3_stmt *db_query(Db *d, const char *sql, const char *types, ...);
const char *db_col(sqlite3_stmt *st, int i); /* text, never NULL */
int64_t db_int(Db *d, const char *sql);      /* single value */
int db_begin(Db *d);
int db_end(Db *d, int ok); /* commit, or roll back if !ok or any statement failed */

/* owner: this source is authoritative for the record; others only fill gaps. */
void db_put_vuln(Db *d, const Vuln *v, const char *source, int owner);
void db_put_cwe(Db *d, const char *vuln, const char *cwe); /* "CWE-79", "79"; others are ignored */
void db_put_ref(Db *d, const char *key, const char *source, const char *kind, const char *id,
                const char *title, const char *extra);
void db_put_ioc(Db *d, const char *value, const char *type, const char *source, const char *threat, const char *seen);

typedef struct {
    char *title, *severity, *kev_date, *kev_action;
    double cvss, epss, epss_pct;
    int found, kev, ransomware, exploits, detections;
    Buf refs; /* one "source kind id: title" per line */
} Intel;
void db_intel(Db *d, const char *cve, Intel *out);
void intel_free(Intel *i);

typedef struct { char *name; int kev, ransomware, exploits; char *examples; } CweIntel;
void db_cwe_intel(Db *d, int cwe, CweIntel *out);

const char *severity_name(double cvss);
double cvss3_score(const char *vector); /* 0 when not a valid v3 vector */
void pkg_normalize(const char *eco, const char *name, Buf *out);
#endif
