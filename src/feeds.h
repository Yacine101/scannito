#ifndef SC_FEEDS_H
#define SC_FEEDS_H
#include "db.h"
typedef struct {
    Db *db;
    const char *tmp;  /* download directory */
    int items;        /* records stored by the current source */
    int bad;          /* unparseable records */
    char err[512];
} FeedCtx;
typedef struct {
    const char *name, *desc;
    const char *env;  /* environment variable with a required key, or NULL */
    int (*sync)(FeedCtx *);
    int (*import)(FeedCtx *, const char *path);
} Feed;
extern const Feed FEEDS[];
extern const int NFEEDS;
/* Returns 0 on success and records the outcome in the source table. */
int feed_sync(const Feed *f, FeedCtx *c);
#endif
