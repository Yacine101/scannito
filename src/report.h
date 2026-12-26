/* What the user sees: fitted to the terminal, plain when piped. */
#ifndef SC_REPORT_H
#define SC_REPORT_H
#include "scan.h"

typedef enum { S_NONE, S_BOLD, S_DIM, S_RED, S_ORANGE, S_YELLOW, S_BLUE, S_GREEN, S_CYAN } Style;
void ui_init(void); /* width, colour and character set of standard output */
void ui_put(Style st, const char *fmt, ...) SC_PRINTF(2, 3);
void ui_heading(Style st, const char *title);
/* Label, then text wrapped to the width with later lines aligned under the first. */
void ui_para(int indent, const char *label, Style label_style, Style st, const char *text);

void report_findings(Scan *s); /* sorts and prints everything found */
/* skipped: one line per thing that was not covered; advice may be NULL */
void report_summary(const Scan *s, const char *languages, int files, const char *skipped, const char *advice);
#endif
