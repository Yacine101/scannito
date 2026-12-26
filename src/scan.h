#ifndef SC_SCAN_H
#define SC_SCAN_H
#include "db.h"
#include "lexer.h"

enum { SEV_LOW = 1, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL };
/* What a tainted value is still dangerous for; sanitizers clear individual bits. */
enum { X_SQL = 1, X_CMD = 2, X_HTML = 4, X_PATH = 8, X_URL = 16, X_CODE = 32, X_OBJ = 64, X_FMT = 128, X_SIZE = 256, X_ALL = 511 };

typedef enum {
    K_CALL, /* the call itself (args must match `re` when set; a leading ! inverts) */
    K_ARG,  /* argument `arg` (-1: any) is tainted or assembled from variables */
    K_SET,  /* like K_ARG for the right side of `.prop = value` */
    K_STMT, /* like K_ARG for keyword statements: echo, include */
    K_TICK, /* backtick commands */
    K_LINE  /* regex over the line, comments removed */
} RuleKind;
enum { F_TAINT = 1 /* report only proven user input */, F_BARE = 2 /* a plain variable is enough */ };

typedef struct {
    const char *id;
    int langs;
    RuleKind kind;
    const char *pat; /* a|b|c. "x" plain call, ".x" method call, "*x" either, "a.b" qualified */
    int arg, flags;
    const char *re;
    int cat, cwe, sev;
    const char *title, *fix;
} Rule;
extern const Rule RULES[];
extern const int NRULES;

typedef struct {
    const char *id, *title, *fix; /* static */
    char *file, *code, *why;
    int line, col, cwe, sev, likely; /* likely: 0 = needs review, 1 = strong evidence */
} Finding;
typedef struct {
    char *pkg, *version, *file, *id;  /* id: CVE when known */
    char *title, *severity, *fixed;
    const char *eco;
    int line, exact, cwe;
    double cvss;
    Intel intel;
} DepFinding;

typedef struct {
    Db *db;            /* NULL: no database yet */
    Finding *f; int nf, cf;
    DepFinding *d; int nd, cd;
    int packages;
    Buf notes;         /* lines for the user about what was not covered */
} Scan;

void add_finding(Scan *s, const char *file, const Lexed *x, int line, int col, const Rule *r, int likely, char *why);
void scan_source(Scan *s, const char *file, const Lexed *x);
void scan_secrets_and_iocs(Scan *s, const char *file, const Lexed *x);
int placeholder(const char *s, size_t n); /* looks like sample text rather than a real credential */
/* Terraform is checked as a whole after the walk, because modules span files. */
void tf_add(Scan *s, char *path, char *src, Lexed *x); /* takes ownership */
void tf_scan(Scan *s);
/* Returns 1 when `base` is a dependency manifest of a supported ecosystem. */
int is_manifest(const char *base);
void scan_manifest(Scan *s, const char *path, const char *base);
#endif
