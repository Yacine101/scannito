/* Small regex engine with linear-time matching (visited bitmap), since Windows has no regex.h.
 * Supports: . [] [^] \d\w\s\D\W\S\b\B ^ $ | () (?:) * + ? {m,n}, and a leading (?i). ASCII only. */
#ifndef SC_REGEX_H
#define SC_REGEX_H
#include "util.h"
typedef struct Regex Regex;
Regex *re_compile(const char *pattern, const char **err); /* err gets a static message */
void re_free(Regex *r);
/* cap receives start/end of the match and of group 1 (-1 if unset); may be NULL */
int re_search(Regex *r, const char *s, size_t n, int cap[4]);
int re_has(Regex *r, const char *s, size_t n);
#endif
