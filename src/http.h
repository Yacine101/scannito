#ifndef SC_HTTP_H
#define SC_HTTP_H
#include "util.h"
/* HTTPS only. Streams the body to `dest`. headers: NULL-terminated "Name: value" list, may be NULL.
 * post: request body or NULL for GET. secret: headers carry a credential, so redirects are refused.
 * Returns the HTTP status, or -1 with a message in err. dest exists only after a 200. */
int http_fetch(const char *url, const char *const *headers, const char *post, int secret,
               const char *dest, char *err, size_t errn);
#endif
