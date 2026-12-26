#include "report.h"
#include "version.h"
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <unistd.h>
#endif

static int width = 80, wrap, colour, utf8; /* wrap is off when piped, so lines stay easy to search */

void ui_init(void) {
    int w = 0, tty;
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO b;
    DWORD mode;
    tty = _isatty(1);
    if (tty && GetConsoleScreenBufferInfo(h, &b)) w = b.srWindow.Right - b.srWindow.Left + 1;
    colour = tty && GetConsoleMode(h, &mode) && SetConsoleMode(h, mode | 0x0004); /* escape sequences */
#else
    struct winsize z;
    tty = isatty(1);
    if (tty && ioctl(1, TIOCGWINSZ, &z) == 0) w = z.ws_col;
    const char *term = sc_env("TERM"), *loc = sc_env("LC_ALL");
    if (!loc) loc = sc_env("LC_CTYPE");
    if (!loc) loc = sc_env("LANG");
    colour = tty && term && strcmp(term, "dumb");
    utf8 = loc && (strstr(loc, "UTF-8") || strstr(loc, "utf8") || strstr(loc, "utf-8") || strstr(loc, "UTF8"));
#endif
    if (sc_env("NO_COLOR")) colour = 0;
    if (!w && sc_env("COLUMNS")) w = atoi(sc_env("COLUMNS"));
    wrap = w > 0 || tty;
    if (w <= 0) w = 80;
    width = w < 40 ? 40 : w > 110 ? 110 : w; /* very long lines are hard to read */
}

static void on(Style s) {
    static const char *const C[] = {"", "\033[1m", "\033[2m", "\033[1;31m", "\033[31m", "\033[33m", "\033[34m", "\033[32m", "\033[36m"};
    if (colour) fputs(C[s], stdout);
}
static void off(Style s) { if (colour && s) fputs("\033[0m", stdout); }

void ui_put(Style st, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    on(st);
    vprintf(fmt, ap);
    off(st);
    va_end(ap);
}

/* Bytes of the character at s; *cols is what it takes on screen. */
static int one(const char *s, int *cols) {
    unsigned char c = (unsigned char)*s;
    int n = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1, i = 1;
    while (i < n && ((unsigned char)s[i] & 0xC0) == 0x80) i++;
    *cols = n >= 3 && (c == 0xF0 || (c >= 0xE3 && c <= 0xED)) ? 2 : 1; /* emoji and East Asian text */
    return i;
}
static int columns(const char *s, size_t n) {
    int t = 0, c;
    for (size_t i = 0; i < n && s[i];) { i += (size_t)one(s + i, &c); t += c; }
    return t;
}
/* Copy of untrusted text without control characters, which could drive the terminal. */
static char *safe(const char *s) {
    char *o = xstrdup(s);
    for (unsigned char *p = (unsigned char *)o; *p; p++) {
        if (*p < 32 || *p == 127) *p = ' ';
        else if (*p == 0xC2 && p[1] >= 0x80 && p[1] < 0xA0) p[0] = p[1] = ' ';
        else if (*p >= 0x80 && *p < 0xA0 && (p == (unsigned char *)o || p[-1] < 0x80)) *p = ' ';
    }
    return o;
}
static void repeat(const char *s, int n) { while (n-- > 0) fputs(s, stdout); }

void ui_heading(Style st, const char *title) {
    putchar('\n');
    ui_put(st, "%s", title);
    putchar(' ');
    on(S_DIM);
    repeat(utf8 ? "\u2500" : "-", width - columns(title, strlen(title)) - 1);
    off(S_DIM);
    putchar('\n');
}

void ui_para(int indent, const char *label, Style ls, Style st, const char *raw) {
    int hang = indent + columns(label, strlen(label)), room = width - hang, at = 0;
    char *text = safe(raw);
    printf("%*s", indent, "");
    ui_put(ls, "%s", label);
    on(st);
    if (!wrap) fputs(text, stdout);
    else for (const char *p = text; *p;) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (!n) break;
        int c = columns(p, n);
        if (at && at + 1 + c > room) { printf("\n%*s", hang, ""); at = 0; }
        if (at) { putchar(' '); at++; }
        for (int k; c > room; c -= room) { /* longer than a whole line: split it */
            int used = 0;
            for (; used + 2 <= room; used += k) { size_t b = (size_t)one(p, &k); fwrite(p, 1, b, stdout); p += b; n -= b; }
            c += room - used;
            printf("\n%*s", hang, "");
        }
        fwrite(p, 1, n, stdout);
        at += c;
        p += n;
    }
    off(st);
    putchar('\n');
    free(text);
}

/* One line of source, cut at the right edge. */
static void code_line(int indent, const char *raw) {
    char *t = safe(raw);
    int room = width - indent, total = columns(t, strlen(t)), used = 0, c;
    printf("%*s", indent, "");
    on(S_CYAN);
    if (!wrap || total <= room) fputs(t, stdout);
    else {
        for (const char *p = t; *p;) { int n = one(p, &c); if (used + c > room - 3) break; fwrite(p, 1, (size_t)n, stdout); used += c; p += n; }
        fputs("...", stdout);
    }
    off(S_CYAN);
    putchar('\n');
    free(t);
}

static const char *const NAME[] = {"UNRATED", "LOW", "MEDIUM", "HIGH", "CRITICAL"};
static const Style COLOUR[] = {S_DIM, S_BLUE, S_YELLOW, S_ORANGE, S_RED};
static int rank(const char *s) { for (int i = 4; i; i--) if (!strcmp(s, NAME[i])) return i; return 0; }

static int by_group(const void *a, const void *b) {
    const Finding *x = a, *y = b;
    int c;
    if (x->sev != y->sev) return y->sev - x->sev;
    if ((c = strcmp(x->id, y->id)) || (c = strcmp(x->title, y->title)) || (c = strcmp(x->fix, y->fix))) return c;
    if (x->likely != y->likely) return y->likely - x->likely;
    return (c = strcmp(x->file, y->file)) ? c : x->line != y->line ? x->line - y->line : x->col - y->col;
}
static int dep_risk(const void *a, const void *b) { /* exploited first, then severity, then likelihood */
    const DepFinding *x = a, *y = b;
    if (x->intel.kev != y->intel.kev) return y->intel.kev - x->intel.kev;
    int sx = rank(x->severity), sy = rank(y->severity);
    if (sx != sy) return sy - sx;
    if (x->intel.epss != y->intel.epss) return x->intel.epss < y->intel.epss ? 1 : -1;
    int c = strcmp(x->pkg, y->pkg);
    return c ? c : strcmp(x->id, y->id);
}

static void code_group(const Scan *s, int from, int to) { /* the same rule in one or more places */
    const Finding *f = &s->f[from];
    char *tag = xasprintf("[CWE-%d, %s]", f->cwe, f->id), *title = to - from > 1 ? xasprintf("%s (%d)", f->title, to - from) : xstrdup(f->title);
    int tw = columns(title, strlen(title)), gw = (int)strlen(tag);
    putchar('\n');
    const char *dot = utf8 ? "\u25cf " : "* ";
    if (!wrap || 4 + tw + 2 + gw <= width) {
        printf("  ");
        ui_put(COLOUR[f->sev], "%s", dot);
        ui_put(S_BOLD, "%s", title);
        printf("%*s", wrap ? width - 4 - tw - gw : 2, "");
        ui_put(S_DIM, "%s", tag);
        putchar('\n');
    } else { /* narrow screen: the tag gets its own line */
        ui_para(2, dot, COLOUR[f->sev], S_BOLD, title);
        printf("    ");
        ui_put(S_DIM, "%s", tag);
        putchar('\n');
    }
    free(tag);
    free(title);
    ui_para(4, "Fix  ", S_GREEN, S_NONE, f->fix);
    for (int i = from; i < to; i++) {
        f = &s->f[i];
        char *p = safe(f->file);
        printf("\n    ");
        ui_put(S_BOLD, "%s:%d:%d", p, f->line, f->col);
        free(p);
        if (!f->likely) ui_put(S_YELLOW, "  (review)");
        putchar('\n');
        int hide = 0; /* no finding may show a line that holds a credential */
        for (int k = 0; k < s->nf; k++) hide |= s->f[k].line == f->line && sc_starts(s->f[k].id, "SECRET") && !strcmp(s->f[k].file, f->file);
        if (hide) ui_para(6, "", S_NONE, S_DIM, "(line hidden: contains a credential)");
        else code_line(6, f->code);
        if (f->why) ui_para(6, "Why  ", S_DIM, S_NONE, f->why);
    }
}

#define DETAILED 10 /* vulnerabilities described in full for each package */
static int same_pkg(const DepFinding *a, const DepFinding *b) { return !strcmp(a->pkg, b->pkg) && !strcmp(a->version, b->version) && !strcmp(a->file, b->file); }

static void package(const Scan *s, int from) { /* one package with all its vulnerabilities */
    const DepFinding *d = &s->d[from];
    const char *up = "";
    int n = 0, open = 0;
    for (int i = from; i < s->nd; i++) {
        if (!same_pkg(d, &s->d[i])) continue;
        n++;
        if (!*s->d[i].fixed) open++;
        else if (!*up || ver_cmp(s->d[i].fixed, up) > 0) up = s->d[i].fixed;
    }
    char *head = xasprintf("%s %s (%d)", d->pkg, d->version, n), *t = safe(head), *p = safe(d->file);
    printf("\n  ");
    ui_put(COLOUR[rank(d->severity)], "%s ", utf8 ? "\u25cf" : "*");
    ui_put(S_BOLD, "%s\n", t);
    printf("    %s:%d%s\n", p, d->line, d->exact ? "" : "  (minimum allowed version)");
    free(head); free(t); free(p);
    if (*up) {
        char *fix = open ? xasprintf("Upgrade to %s or later. No fixed version is listed for %d of %d.", up, open, n) : xasprintf("Upgrade to %s or later.", up);
        ui_para(4, "Fix  ", S_GREEN, S_NONE, fix);
        free(fix);
    } else ui_para(4, "Fix  ", S_GREEN, S_NONE, "No fixed version is listed; look for a replacement or a workaround.");
    Buf rest[5] = {{0}};
    int detailed = 0;
    for (int i = from; i < s->nd; i++) {
        const DepFinding *v = &s->d[i];
        if (!same_pkg(d, v)) continue;
        int k = rank(v->severity);
        if (detailed >= DETAILED && !v->intel.kev) { buf_printf(&rest[k], "%s%s", rest[k].n ? ", " : "", v->id); continue; }
        detailed++;
        printf("\n    ");
        ui_put(COLOUR[k], "%-8s", NAME[k]);
        ui_put(S_BOLD, "  %s", v->id);
        if (v->cvss > 0) printf("  CVSS %.1f", v->cvss);
        if (v->intel.epss > 0) printf("  EPSS %.1f%%", v->intel.epss * 100);
        putchar('\n');
        if (*v->title) ui_para(6, "", S_NONE, S_NONE, v->title);
        if (v->intel.kev) {
            char *k2 = xasprintf("on the CISA KEV list since %s%s", v->intel.kev_date ? v->intel.kev_date : "?", v->intel.ransomware ? ", used by ransomware" : "");
            ui_para(6, "EXPLOITED IN THE WILD  ", S_RED, S_NONE, k2);
            free(k2);
        }
        int shown = 0, total = 0;
        for (const char *r = v->intel.refs.p; r && *r;) {
            size_t len = strcspn(r, "\n");
            char *line = xstrndup(r, len);
            int echo = *v->title && strstr(line, v->title); /* only repeats the title */
            free(line);
            if (echo) { r += len + (r[len] == '\n'); continue; }
            if (total++ < 3) { char *one_ref = xstrndup(r, len < 160 ? len : 160); ui_para(6, "Intel  ", S_DIM, S_DIM, one_ref); free(one_ref); shown++; }
            r += len + (r[len] == '\n');
        }
        if (total > shown) ui_put(S_DIM, "      and %d more references\n", total - shown);
    }
    for (int k = 4, head2 = 0; k >= 0; k--) { /* less urgent ones by name only; the fix is the same */
        if (!rest[k].n) continue;
        if (!head2++) ui_put(S_BOLD, "\n    Also affected by\n");
        char *l = xasprintf("%-8s  ", NAME[k]);
        ui_para(4, l, COLOUR[k], S_NONE, rest[k].p);
        free(l);
        buf_free(&rest[k]);
    }
}

static void context(const Scan *s) { /* what the feeds say about each weakness class found here */
    int seen[128], n = 0, head = 0;
    for (int i = 0; s->db && i < s->nf; i++) {
        int k = 0;
        while (k < n && seen[k] != s->f[i].cwe) k++;
        if (k < n || n == 128) continue;
        seen[n++] = s->f[i].cwe;
        CweIntel c;
        db_cwe_intel(s->db, s->f[i].cwe, &c);
        if (c.kev || c.exploits) {
            if (!head++) ui_heading(S_BOLD, "THREAT CONTEXT");
            char *t = xasprintf("CWE-%d  %s", s->f[i].cwe, c.name ? c.name : ""), *d = xasprintf("%d CVE%s of this type exploited in the wild (%d by ransomware)%s%s", c.kev, c.kev == 1 ? "" : "s", c.ransomware, c.examples && *c.examples ? ", latest: " : "", c.examples ? c.examples : "");
            putchar('\n');
            ui_para(2, "", S_NONE, S_BOLD, t);
            ui_para(4, "", S_NONE, S_NONE, d);
            free(t);
            free(d);
        }
        free(c.name);
        free(c.examples);
    }
}

void report_findings(Scan *s) {
    if (s->nf) qsort(s->f, (size_t)s->nf, sizeof *s->f, by_group);
    if (s->nd) qsort(s->d, (size_t)s->nd, sizeof *s->d, dep_risk);
    for (int i = 0; i < s->nf;) {
        const Finding *f = &s->f[i];
        if (!i || s->f[i - 1].sev != f->sev) {
            int n = 0;
            while (i + n < s->nf && s->f[i + n].sev == f->sev) n++;
            char *t = xasprintf("%s (%d)", NAME[f->sev], n);
            ui_heading(COLOUR[f->sev], t);
            free(t);
        }
        int e = i + 1;
        while (e < s->nf && s->f[e].sev == f->sev && !strcmp(s->f[e].id, f->id) && !strcmp(s->f[e].title, f->title) && !strcmp(s->f[e].fix, f->fix)) e++;
        code_group(s, i, e);
        i = e;
    }
    if (s->nd) {
        char *t = xasprintf("VULNERABLE DEPENDENCIES (%d)", s->nd);
        ui_heading(S_BOLD, t);
        free(t);
    }
    for (int i = 0; i < s->nd; i++) {
        int first = 1;
        for (int k = 0; k < i && first; k++) first = !same_pkg(&s->d[k], &s->d[i]);
        if (first) package(s, i);
    }
    context(s);
}

typedef struct { const char *file; int c[5]; } Hot;
static int by_count(const void *a, const void *b) {
    const Hot *x = a, *y = b;
    for (int i = 4; i >= 0; i--) if (x->c[i] != y->c[i]) return y->c[i] - x->c[i];
    return strcmp(x->file, y->file);
}
static int by_name(const void *a, const void *b) { return strcmp(((const Hot *)a)->file, ((const Hot *)b)->file); }

void report_summary(const Scan *s, const char *languages, int files, const char *skipped, const char *advice) {
    int c[5] = {0}, total = s->nf + s->nd, most = 1;
    for (int i = 0; i < s->nf; i++) c[s->f[i].sev]++;
    for (int i = 0; i < s->nd; i++) c[rank(s->d[i].severity)]++;
    for (int i = 0; i < 5; i++) if (c[i] > most) most = c[i];
    ui_heading(S_BOLD, "SUMMARY");
    putchar('\n');
    if (!total) ui_put(S_GREEN, "  %sNo problems found\n", utf8 ? "\u2713 " : "");
    int bar = width - 20 < 40 ? width - 20 : 40;
    for (int i = 4; total && i >= 0; i--) {
        if (!i && !c[0]) continue;
        printf("  ");
        ui_put(c[i] ? COLOUR[i] : S_DIM, "%-8s %5d  ", NAME[i], c[i]);
        on(COLOUR[i]);
        repeat(utf8 ? "\u2588" : "#", (c[i] * bar + most - 1) / most);
        off(COLOUR[i]);
        putchar('\n');
    }
    if (total) { /* where to start */
        Hot *h = xcalloc((size_t)total, sizeof *h);
        int n = 0;
        for (int i = 0; i < s->nf; i++) { h[i].file = s->f[i].file; h[i].c[s->f[i].sev] = 1; }
        for (int i = 0; i < s->nd; i++) { h[s->nf + i].file = s->d[i].file; h[s->nf + i].c[rank(s->d[i].severity)] = 1; }
        qsort(h, (size_t)total, sizeof *h, by_name);
        for (int i = 0; i < total; i++) {
            if (n && !strcmp(h[n - 1].file, h[i].file)) for (int k = 0; k < 5; k++) h[n - 1].c[k] += h[i].c[k];
            else h[n++] = h[i];
        }
        if (n > 1) {
            qsort(h, (size_t)n, sizeof *h, by_count);
            ui_put(S_BOLD, "\n  Start with these files\n");
            ui_put(S_DIM, "  CRIT  HIGH   MED   LOW  FILE\n");
            for (int i = 0; i < n && i < 5; i++) {
                char *p = safe(h[i].file);
                for (int k = 4; k; k--) ui_put(h[i].c[k] ? COLOUR[k] : S_DIM, "%6d", h[i].c[k]);
                printf("  %s\n", p);
                free(p);
            }
            if (n > 5) ui_put(S_DIM, "  and %d more files\n", n - 5);
        }
        free(h);
    }
    putchar('\n');
    char *t = xasprintf("%d file%s, %d package%s", files, files == 1 ? "" : "s", s->packages, s->packages == 1 ? "" : "s");
    ui_para(2, "Scanned    ", S_DIM, S_NONE, t);
    ui_para(2, "Languages  ", S_DIM, S_NONE, languages);
    free(t);
    t = xasprintf("%d code weakness%s, %d dependency vulnerabilit%s", s->nf, s->nf == 1 ? "" : "es", s->nd, s->nd == 1 ? "y" : "ies");
    ui_para(2, "Found      ", S_DIM, S_NONE, t);
    free(t);
    for (const char *p = skipped; p && *p;) {
        size_t n = strcspn(p, "\n");
        char *l = xstrndup(p, n);
        ui_para(2, "Skipped    ", S_YELLOW, S_NONE, l);
        free(l);
        p += n + (p[n] == '\n');
    }
    if (advice) { putchar('\n'); ui_para(2, "", S_NONE, S_YELLOW, advice); }
}
