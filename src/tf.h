/* Declarative Terraform rules; see tfrules.c. */
#ifndef SC_TF_H
#define SC_TF_H
#include "hcl.h"
#include "regex.h"
#include "scan.h"

typedef enum {
    O_BAD,   /* a value (or list element) is one of `arg` */
    O_BAD0,  /* same, or the setting is missing */
    O_OK,    /* the value is not one of `arg` */
    O_OK0,   /* same, or missing */
    O_OK0P,  /* same, or missing from a parent block that is present */
    O_NEED,  /* missing or empty */
    O_NEEDP, /* missing or empty in a parent block that is present */
    O_HAS,   /* a list lacks `arg` */
    O_MIN, O_MIN0, O_MAX, /* number below / below or missing / above */
    O_RE,    /* matches the regex */
    O_WORLD, /* holds a network range that covers the internet */
    O_PARAM, /* list of {name, value}: arg is name=bad|bad */
    O_ALWAYS
} Op;
typedef struct {
    const char *type; /* a|b; pseudo types: data.X, provider.X, backend.X, module */
    const char *path; /* a.b.c through blocks, maps and JSON; "a|b" checks both, for O_NEED one is enough; * is any key */
    Op op;
    const char *arg;
    /* All must hold, ';' separated: x present, !x absent, x=a|b, x!=a|b (true when unknown or missing), @name built in */
    const char *when;
    Rule r;
} Check;
extern const Check CHECKS[];
extern const int NCHECKS;

typedef struct {
    const char *type, *partner, *link; /* partner.link points at the resource */
    const char *when;                  /* condition on the partner */
    const char *or_inline;             /* any of these on the resource itself is enough */
    Rule r;
} Pairing;
extern const Pairing PAIRINGS[];
extern const int NPAIRINGS;
#endif
