/* JSON DOM (arena-backed) plus a splitter that pulls objects out of a huge stream one by one. */
#ifndef SC_JSON_H
#define SC_JSON_H
#include "util.h"

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } JType;
typedef struct JNode {
    JType type;
    const char *key; /* set when the parent is an object */
    const char *str; /* J_STR: decoded; J_NUM: source text */
    double num;      /* J_NUM, J_BOOL */
    struct JNode *child, *next;
} JNode;
typedef struct Arena { struct ABlock *head; } Arena;

void arena_free(Arena *a);
JNode *json_parse(Arena *a, const char *s, size_t n); /* NULL if malformed */
const JNode *jget(const JNode *o, const char *key);
const JNode *jpath(const JNode *o, const char *path); /* "a.b.0.c" */
const char *jstr(const JNode *o, const char *path);   /* string or number text, else NULL */
double jnum(const JNode *o, const char *path, double dflt); /* also accepts numeric strings */
void json_escape(Buf *b, const char *s);              /* adds the quotes too; repairs bad UTF-8 */

/* Emits each object found at nesting depth `depth` (0 = top level). cb returns non-zero to stop. */
typedef int (*split_cb)(const char *obj, size_t n, void *ud);
typedef struct {
    int depth, target, instr, esc, cap, failed;
    Buf buf;
    split_cb cb;
    void *ud;
} JSplit;
void jsplit_init(JSplit *s, int target, split_cb cb, void *ud);
int jsplit_feed(JSplit *s, const char *d, size_t n);
int jsplit_end(JSplit *s); /* 0 when the stream was balanced */
#endif
