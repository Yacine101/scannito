#ifndef SC_VERSION_H
#define SC_VERSION_H
/* Compares dotted versions across ecosystems (SemVer, PEP 440, Maven, NuGet, Composer, gems). */
int ver_cmp(const char *a, const char *b);
/* introduced <= v, and v < fixed or v <= last. NULL/"" bounds are open. */
int ver_in_range(const char *v, const char *introduced, const char *fixed, const char *last);
#endif
