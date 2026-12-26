/* Terraform language: parser and evaluator. Files are grouped into modules by directory; variables,
 * locals, functions, count/for_each, dynamic blocks and local modules are resolved where the
 * configuration alone decides them. Anything else evaluates to V_UNKNOWN and keeps its references. */
#ifndef SC_HCL_H
#define SC_HCL_H
#include "lexer.h"

typedef struct TFile {
    char *path; /* normalized, '/' separated */
    char *show; /* as the user gave it */
    char *src;
    Lexed x;
    struct Body *body;
    struct TFile *next;
} TFile;
typedef struct { TFile *f; int line, col; } Pos;

typedef enum { E_LIT, E_NUM, E_NAME, E_TMPL, E_LIST, E_OBJ, E_CALL, E_COND, E_BIN, E_NOT, E_NEG, E_FOR, E_ATTR, E_INDEX, E_SPLAT, E_UNKNOWN } EType;
typedef struct Expr {
    EType t;
    Pos at;
    const char *s;          /* literal, name, operator, function or attribute */
    struct Expr **v;        /* operands; objects alternate key, value */
    int n, each;            /* each: attribute applied to every element (after a splat) */
    struct Expr *doc;       /* heredoc that is itself JSON, with positions */
    const char *k1, *k2;    /* loop variables */
} Expr;
typedef struct Attr { const char *name; Pos at; Expr *e; struct Attr *next; } Attr;
typedef struct Block { const char *type, *label[3]; int nlabel; Pos at; struct Body *body; struct Block *next; } Block;
typedef struct Body { Attr *attrs, **atail; Block *blocks, **btail; } Body;

typedef enum { V_UNKNOWN, V_NULL, V_BOOL, V_NUM, V_STR, V_LIST, V_OBJ } VType;
enum {
    VF_PART = 1, /* string with unresolved parts, shown as ${ref} */
    VF_OPEN = 2, /* collection that may hold more than what is listed */
    VF_VIA = 4   /* reached through a variable, local, output or another resource */
};
typedef struct Ref { struct Res *res; struct Mod *mod; const char *text; struct Ref *next; } Ref;
typedef struct Value {
    VType t;
    int flags, n;
    double num;
    const char *s;     /* V_STR, V_NUM, V_BOOL: text */
    struct Value **v;  /* V_LIST, V_OBJ */
    const char **k;    /* V_OBJ */
    Pos *kp;           /* V_OBJ: where each key is written */
    struct Value *doc; /* string that encodes this structure (JSON) */
    Ref *refs;
    Pos at;
} Value;

typedef struct Scope { const char *name; Value *v; struct Scope *next; } Scope;
typedef struct Res { /* resource or data block */
    struct Mod *mod;
    const Block *b;
    const char *type, *name;
    int data, busy, marks; /* marks: for the checks */
    Value **inst;          /* one object per instance; none when count is 0 */
    int ninst;
} Res;
typedef struct Mod { /* a module as called; a directory can appear several times */
    struct Dir *dir;
    struct Mod *parent, *next;
    const Block *call;
    Scope *scope, *inputs; /* scope: of the call, in the parent */
    Res *res;
    int nres;
    struct Memo *memo;
} Mod;
typedef struct Dir { char *path; TFile *files; Body all; int called, seen; struct Dir *next; } Dir;

void hcl_add_file(char *path, char *src, Lexed *x); /* .tf or .tfvars; takes ownership */
void hcl_note_path(const char *path);               /* data file that file() may read */
Dir *hcl_link(void);                                /* groups files; call once after the last add */
TFile *hcl_files(void);
/* Evaluates a root module and everything it calls; returns the list of modules. */
Mod *hcl_eval(Dir *root, TFile *const *vars, int nvars);
int hcl_is_var_file(const TFile *f);

Value *hcl_const(TFile *f, Expr *e);                  /* evaluates outside any module */
Value *hcl_attr(Mod *m, const Expr *e);
Value *hcl_block(Mod *m, const Block *b);
int hcl_local_source(const Block *b, const char **src); /* 1 when the module is a folder next to us */
Value *hcl_doc(Value *v);                             /* structure behind a JSON string, or NULL */
Value *hcl_get(const Value *o, const char *key, Pos *at); /* NULL when absent or null */
const Attr *body_attr(const Body *b, const char *name);
int hcl_known(const Value *v);                        /* complete scalar */
char *hcl_address(const Res *r);
int hcl_refs(const Value *v, const Res *r);           /* v, or anything inside it, refers to r */
Value *hcl_policy(Res *r);                            /* data aws_iam_policy_document, as its JSON */
Value *hcl_str(Pos at, const char *s);
Value *hcl_new(VType t, Pos at);
void hcl_push(Value *c, const char *key, Pos kp, Value *v);
#endif
