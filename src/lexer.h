#ifndef SC_LEXER_H
#define SC_LEXER_H
#include "util.h"

enum { L_C = 1, L_CPP = 2, L_JAVA = 4, L_CS = 8, L_VB = 16, L_PHP = 32, L_RUBY = 64, L_PY = 128, L_BASH = 256, L_TF = 512 };
#define L_NET (L_CS | L_VB)
#define L_NATIVE (L_C | L_CPP)
#define L_ALL 1023
#define N_LANGS 10

typedef enum { T_IDENT, T_STR, T_NUM, T_PUNCT, T_NL } TokType;
enum {
    TF_INTERP = 1, /* string with embedded expressions; their tokens follow, flagged TF_INSTR */
    TF_INSTR = 2,
    TF_TICK = 4    /* `command` or %x() */
};
typedef struct { TokType type; int flags, line, col; const char *s; int n; } Tok;

typedef struct {
    int lang;
    const char *src;
    size_t len;
    char *code; /* same length as src, comments blanked, strings kept */
    Tok *t;
    int nt, cap;
    int *line_off; /* offset of each line, 0-based */
    int nlines;
} Lexed;

int lang_of(const char *base); /* from file name, 0 if unsupported */
int lang_of_shebang(const char *src, size_t n);
const char *lang_name(int lang);
void lex_file(Lexed *x, int lang, const char *src, size_t len); /* src must outlive x */
void lex_free(Lexed *x);
/* Terraform heredoc starting at s[p] ("<<"): body is [*a,*b), *e is just after the end marker. */
int heredoc_span(const char *s, size_t n, size_t p, size_t *a, size_t *b, size_t *e);
static inline int tok_is(const Tok *t, const char *s) { size_t n = strlen(s); return (size_t)t->n == n && !memcmp(t->s, s, n); }
#endif
