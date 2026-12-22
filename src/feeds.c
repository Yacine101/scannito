/* One importer per intelligence source. All downloads are treated as untrusted input. */
#include "feeds.h"
#include "http.h"
#include "json.h"
#include "../third_party/miniz/miniz.h"
#include <time.h>

#define MAX_MEMBER ((mz_uint64)256 << 20)

/* ---------- file plumbing: plain, gzip and zip inputs look the same to importers ---------- */

typedef int (*data_cb)(const char *d, size_t n, void *ud); /* non-zero stops */

static int fail(FeedCtx *c, const char *msg) { snprintf(c->err, sizeof c->err, "%s", msg); return -1; }

static int stream_gzip(FeedCtx *c, FILE *f, data_cb cb, void *ud) {
    unsigned char *in = xmalloc(65536), *out = xmalloc(262144);
    int rc = -1;
    size_t n = fread(in, 1, 65536, f), o = 10;
    mz_stream z;
    memset(&z, 0, sizeof z);
    if (n < 18 || in[2] != 8) { fail(c, "bad gzip header"); goto out; }
    int fl = in[3];
    if (fl & 4) o += 2 + (size_t)in[10] + ((size_t)in[11] << 8);
    if (fl & 8) { while (o < n && in[o]) o++; o++; }
    if (fl & 16) { while (o < n && in[o]) o++; o++; }
    if (fl & 2) o += 2;
    if (o >= n || mz_inflateInit2(&z, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK) { fail(c, "bad gzip header"); goto out; }
    z.next_in = in + o;
    z.avail_in = (unsigned)(n - o);
    for (;;) {
        z.next_out = out;
        z.avail_out = 262144;
        int r = mz_inflate(&z, MZ_NO_FLUSH);
        if (r != MZ_OK && r != MZ_STREAM_END && r != MZ_BUF_ERROR) { fail(c, "corrupt gzip data"); break; }
        size_t got = 262144 - z.avail_out;
        if (got && cb((char *)out, got, ud)) { rc = 0; break; }
        if (r == MZ_STREAM_END) { rc = 0; break; }
        if (!z.avail_in) {
            z.next_in = in;
            z.avail_in = (unsigned)fread(in, 1, 65536, f);
            if (!z.avail_in && !got) { fail(c, "truncated gzip data"); break; }
        }
    }
    mz_inflateEnd(&z);
out:
    free(in);
    free(out);
    return rc;
}

static int stream_file(FeedCtx *c, const char *path, data_cb cb, void *ud) {
    FILE *f = fopen(path, "rb");
    if (!f) { snprintf(c->err, sizeof c->err, "cannot open %s", path); return -1; }
    unsigned char m[2] = {0};
    size_t n = fread(m, 1, 2, f);
    rewind(f);
    int rc = 0;
    if (n == 2 && m[0] == 0x1f && m[1] == 0x8b) rc = stream_gzip(c, f, cb, ud);
    else {
        char *b = xmalloc(262144);
        while ((n = fread(b, 1, 262144, f)) > 0) if (cb(b, n, ud)) break;
        if (ferror(f)) rc = fail(c, "read error");
        free(b);
    }
    fclose(f);
    return rc;
}

static int is_zip(const char *path) {
    char m[4] = {0};
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(m, 1, 4, f);
    fclose(f);
    return n == 4 && !memcmp(m, "PK\3\4", 4);
}

/* Calls cb with every member whose name contains `dir` and ends with `ext`. Nothing is written to disk. */
static int each_member(FeedCtx *c, const char *path, const char *dir, const char *ext,
                       void (*cb)(FeedCtx *, const char *name, const char *d, size_t n)) {
    mz_zip_archive z;
    memset(&z, 0, sizeof z);
    if (!mz_zip_reader_init_file(&z, path, 0)) return fail(c, "not a readable zip archive");
    mz_uint n = mz_zip_reader_get_num_files(&z);
    for (mz_uint i = 0; i < n; i++) {
        mz_zip_archive_file_stat st;
        if (!mz_zip_reader_file_stat(&z, i, &st) || st.m_is_directory) continue;
        if (!strstr(st.m_filename, dir) || !sc_ends(st.m_filename, ext)) continue;
        if (st.m_uncomp_size > MAX_MEMBER) { c->bad++; continue; }
        size_t len = (size_t)st.m_uncomp_size;
        char *d = xmalloc(len + 1);
        if (mz_zip_reader_extract_to_mem(&z, i, d, len, 0)) { d[len] = 0; cb(c, st.m_filename, d, len); }
        else c->bad++;
        free(d);
    }
    mz_zip_reader_end(&z);
    return 0;
}

typedef void (*rec_cb)(FeedCtx *c, const JNode *o);
typedef struct { FeedCtx *c; rec_cb cb; JSplit sp; } JRun;
static int on_obj(const char *s, size_t n, void *ud) {
    JRun *r = ud;
    Arena a = {0};
    JNode *o = json_parse(&a, s, n);
    if (o) r->cb(r->c, o); else r->c->bad++;
    arena_free(&a);
    return 0;
}
static int on_json_data(const char *d, size_t n, void *ud) { return jsplit_feed(&((JRun *)ud)->sp, d, n) < 0; }
/* depth: 0 = one object per line, 1 = [ {..} ], 2 = { "x": [ {..} ] } */
static int each_json(FeedCtx *c, const char *path, int depth, rec_cb cb) {
    JRun r = {c, cb, {0}};
    jsplit_init(&r.sp, depth, on_obj, &r);
    int rc = stream_file(c, path, on_json_data, &r);
    if (jsplit_end(&r.sp) && !rc) rc = fail(c, "truncated or malformed JSON");
    return rc;
}

typedef struct { FeedCtx *c; void (*cb)(FeedCtx *, char *line); Buf b; } LRun;
static int on_line_data(const char *d, size_t n, void *ud) {
    LRun *r = ud;
    for (;;) {
        const char *e = n ? memchr(d, '\n', n) : NULL;
        size_t k = e ? (size_t)(e - d) : n;
        if (r->b.n + k < (1u << 20)) buf_add(&r->b, d, k);
        if (!e) return 0;
        if (r->b.n && r->b.p[r->b.n - 1] == '\r') r->b.p[--r->b.n] = 0;
        r->cb(r->c, r->b.p);
        buf_reset(&r->b);
        d = e + 1;
        n -= k + 1;
    }
}
static int each_line(FeedCtx *c, const char *path, void (*cb)(FeedCtx *, char *)) {
    LRun r = {c, cb, {0}};
    int rc = stream_file(c, path, on_line_data, &r);
    if (!rc && r.b.n) cb(c, r.b.p);
    buf_free(&r.b);
    return rc;
}

static int import_tx(const Feed *f, FeedCtx *c, const char *path) {
    int before = c->items;
    if (db_begin(c->db)) return fail(c, "database is locked or not writable");
    int rc = f->import(c, path);
    if (!rc && c->items == before) rc = fail(c, "no usable records: the format may have changed");
    if (db_end(c->db, rc == 0)) {
        c->items = before;
        if (!rc) rc = fail(c, "database write failed");
    }
    return rc;
}

static const Feed *g_feed; /* the feed being synced */
/* Downloads and imports one file. Returns the HTTP status when it is not 200, 0 if stored, -1 on error. */
static int pull(FeedCtx *c, const char *url, const char *const *hdr, const char *post) {
    char *tmp = xasprintf("%s/%s.part", c->tmp, g_feed->name);
    int secret = g_feed->env != NULL || (hdr && sc_env("GITHUB_TOKEN") && !strcmp(g_feed->name, "ghsa"));
    int st = http_fetch(url, hdr, post, secret, tmp, c->err, sizeof c->err), rc = st;
    if (st == 200) rc = import_tx(g_feed, c, tmp);
    remove(tmp);
    free(tmp);
    return rc;
}

static int this_year(int *month) {
    time_t t = time(NULL);
    struct tm *g = gmtime(&t);
    if (month) *month = g->tm_mon;
    return g->tm_year + 1900;
}
static void date_ago(char out[16], int days) {
    time_t t = time(NULL) - (time_t)days * 86400;
    strftime(out, 16, "%Y-%m-%d", gmtime(&t));
}
static const char *english(const JNode *arr) {
    for (const JNode *d = arr ? arr->child : NULL; d; d = d->next) {
        const char *l = jstr(d, "lang");
        if (l && sc_starts(l, "en")) return jstr(d, "value");
    }
    return NULL;
}

/* ---------- NVD ---------- */

static void nvd_rec(FeedCtx *c, const JNode *o) {
    const JNode *v = jget(o, "cve");
    const char *id = jstr(v, "id"), *st = jstr(v, "vulnStatus");
    if (!id) return;
    if (st && !strcmp(st, "Rejected")) {
        db_run(c->db, "DELETE FROM vuln WHERE id=?", "s", id);
        db_run(c->db, "DELETE FROM cpe WHERE vuln=?", "s", id);
        c->items++;
        return;
    }
    Vuln r = {0};
    r.id = id;
    r.descr = english(jget(v, "descriptions"));
    r.published = jstr(v, "published");
    r.modified = jstr(v, "lastModified");
    static const char *const M[] = {"metrics.cvssMetricV31.0", "metrics.cvssMetricV30.0", "metrics.cvssMetricV40.0", "metrics.cvssMetricV2.0"};
    for (int i = 0; i < 4 && !r.cvss; i++) {
        const JNode *m = jpath(v, M[i]);
        r.cvss = jnum(m, "cvssData.baseScore", 0);
        r.vector = jstr(m, "cvssData.vectorString");
    }
    db_put_vuln(c->db, &r, "nvd", 1);
    const JNode *w = jget(v, "weaknesses");
    for (w = w ? w->child : NULL; w; w = w->next) {
        const JNode *d = jget(w, "description");
        for (d = d ? d->child : NULL; d; d = d->next) db_put_cwe(c->db, id, jstr(d, "value"));
    }
    db_run(c->db, "DELETE FROM cpe WHERE vuln=?", "s", id);
    const JNode *g = jget(v, "configurations");
    for (g = g ? g->child : NULL; g; g = g->next) {
        const JNode *n = jget(g, "nodes");
        for (n = n ? n->child : NULL; n; n = n->next) {
            const JNode *m = jget(n, "cpeMatch");
            for (m = m ? m->child : NULL; m; m = m->next) {
                const char *cpe = jstr(m, "criteria");
                if (!cpe || !jnum(m, "vulnerable", 0) || !sc_starts(cpe, "cpe:2.3:a:")) continue; /* applications only */
                char f[3][128] = {{0}};
                int k = 0;
                size_t j = 0;
                for (const char *s = cpe + 10; *s && k < 3; s++) {
                    if (*s == ':') { k++; j = 0; continue; }
                    if (*s == '\\' && s[1]) s++;
                    if (j < 127) f[k][j++] = *s;
                }
                db_run(c->db, "INSERT INTO cpe VALUES(?,?,?,?,?,?,?,?)", "ssssssss", id, f[0], f[1], f[2],
                       jstr(m, "versionStartIncluding"), jstr(m, "versionStartExcluding"),
                       jstr(m, "versionEndIncluding"), jstr(m, "versionEndExcluding"));
            }
        }
    }
    c->items++;
}
static int nvd_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, nvd_rec); }
static int nvd_sync(FeedCtx *c) {
    /* the current year in full, plus anything older that changed in the last days */
    char u[128];
    snprintf(u, sizeof u, "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%d.json.gz", this_year(NULL));
    int rc = pull(c, u, NULL, NULL);
    if (rc && rc != 404) return rc; /* 404: early January, not published yet */
    return pull(c, "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz", NULL, NULL);
}

/* ---------- CISA KEV, EPSS ---------- */

static void kev_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "cveID"), *r = jstr(o, "knownRansomwareCampaignUse");
    if (!id) return;
    Vuln v = {0};
    v.id = id; v.title = jstr(o, "vulnerabilityName"); v.descr = jstr(o, "shortDescription");
    db_put_vuln(c->db, &v, "cisa-kev", 0);
    db_run(c->db, "INSERT OR REPLACE INTO kev VALUES(?,?,?,?)", "ssis", id, jstr(o, "dateAdded"),
           r && !strcmp(r, "Known"), jstr(o, "requiredAction"));
    const JNode *w = jget(o, "cwes");
    for (w = w ? w->child : NULL; w; w = w->next) if (w->type == J_STR) db_put_cwe(c->db, id, w->str);
    c->items++;
}
static int kev_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM kev", NULL);
    return each_json(c, p, 2, kev_rec);
}
static int kev_sync(FeedCtx *c) {
    return pull(c, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", NULL, NULL);
}

static void epss_line(FeedCtx *c, char *l) {
    if (!sc_starts(l, "CVE-")) return;
    char *a = strchr(l, ','), *b = a ? strchr(a + 1, ',') : NULL;
    if (!b) return;
    *a = *b = 0;
    db_run(c->db, "INSERT OR REPLACE INTO epss VALUES(?,?,?)", "sdd", l, atof(a + 1), atof(b + 1));
    c->items++;
}
static int epss_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM epss", NULL);
    return each_line(c, p, epss_line);
}
static int epss_sync(FeedCtx *c) { return pull(c, "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", NULL, NULL); }

/* ---------- OSV, GitHub advisories ---------- */

static const char *supported_eco(const char *e) {
    static const char *const E[][2] = {{"PyPI", "pip"}, {"Maven", "maven"}, {"NuGet", "nuget"}, {"RubyGems", "rubygems"}, {"Packagist", "composer"}};
    for (int i = 0; e && i < 5; i++) if (!strcmp(e, E[i][0]) || !strcmp(e, E[i][1])) return E[i][0];
    return NULL;
}
static void put_affected(FeedCtx *c, const char *id, const char *eco, const char *pkg, const char *in,
                         const char *fix, const char *last, const char *exact) {
    db_run(c->db, "INSERT INTO affected VALUES(?,?,?,?,?,?,?)", "sssssss", id, eco, pkg, in, fix, last, exact);
}

static void osv_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "id");
    const JNode *affs = jget(o, "affected");
    if (!id || !affs) return;
    db_run(c->db, "DELETE FROM affected WHERE vuln=?", "s", id);
    if (jstr(o, "withdrawn")) { db_run(c->db, "DELETE FROM vuln WHERE id=?", "s", id); c->items++; return; }
    Vuln v = {0};
    v.id = id;
    v.title = jstr(o, "summary");
    v.descr = jstr(o, "details");
    v.published = jstr(o, "published");
    v.modified = jstr(o, "modified");
    v.severity = jstr(o, "database_specific.severity");
    const JNode *a = jget(o, "aliases");
    for (a = a ? a->child : NULL; a; a = a->next)
        if (a->type == J_STR && sc_starts(a->str, "CVE-") && !v.cve) v.cve = a->str;
    const JNode *s = jget(o, "severity");
    for (s = s ? s->child : NULL; s; s = s->next) {
        double x = cvss3_score(jstr(s, "score"));
        if (x > 0) { v.cvss = x; v.vector = jstr(s, "score"); }
    }
    if (!v.cvss && !v.severity) v.severity = jstr(affs->child, "ecosystem_specific.severity");
    int mal = sc_starts(id, "MAL-");
    if (mal) v.severity = "CRITICAL";
    db_put_vuln(c->db, &v, "osv", 1);
    if (mal) db_put_cwe(c->db, id, "CWE-506");
    const JNode *w = jpath(o, "database_specific.cwe_ids");
    for (w = w ? w->child : NULL; w; w = w->next) if (w->type == J_STR) db_put_cwe(c->db, id, w->str);
    Buf pkg = {0};
    for (const JNode *f = affs->child; f; f = f->next) {
        const char *eco = supported_eco(jstr(f, "package.ecosystem")), *nm = jstr(f, "package.name");
        if (!eco || !nm) continue;
        pkg_normalize(eco, nm, &pkg);
        int ranged = 0;
        const JNode *r = jget(f, "ranges");
        for (r = r ? r->child : NULL; r; r = r->next) {
            const char *t = jstr(r, "type"), *in = NULL;
            if (!t || !strcmp(t, "GIT")) continue;
            int open = 0;
            const JNode *e = jget(r, "events");
            for (e = e ? e->child : NULL; e; e = e->next) {
                const char *i = jstr(e, "introduced"), *fx = jstr(e, "fixed"), *la = jstr(e, "last_affected");
                if (i) { if (open) put_affected(c, id, eco, pkg.p, in, NULL, NULL, NULL); in = i; open = 1; ranged = 1; }
                else if ((fx || la) && open) { put_affected(c, id, eco, pkg.p, in, fx, la, NULL); open = 0; }
            }
            if (open) put_affected(c, id, eco, pkg.p, in, NULL, NULL, NULL);
        }
        const JNode *x = ranged ? NULL : jget(f, "versions");
        for (x = x ? x->child : NULL; x; x = x->next)
            if (x->type == J_STR) put_affected(c, id, eco, pkg.p, NULL, NULL, NULL, x->str);
    }
    buf_free(&pkg);
    c->items++;
}
static void osv_member(FeedCtx *c, const char *name, const char *d, size_t n) {
    (void)name;
    Arena a = {0};
    JNode *o = json_parse(&a, d, n);
    if (o) osv_rec(c, o); else c->bad++;
    arena_free(&a);
}
static int osv_import(FeedCtx *c, const char *p) {
    return is_zip(p) ? each_member(c, p, "", ".json", osv_member) : each_json(c, p, 0, osv_rec);
}
static int osv_sync(FeedCtx *c) {
    static const char *const E[] = {"PyPI", "Maven", "NuGet", "RubyGems", "Packagist"};
    for (int i = 0; i < 5; i++) {
        char u[128];
        snprintf(u, sizeof u, "https://osv-vulnerabilities.storage.googleapis.com/%s/all.zip", E[i]);
        int rc = pull(c, u, NULL, NULL);
        if (rc) return rc;
    }
    return 0;
}

static void ghsa_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "ghsa_id");
    if (!id) return;
    c->items++;
    if (jstr(o, "withdrawn_at")) {
        db_run(c->db, "DELETE FROM affected WHERE vuln=?", "s", id);
        db_run(c->db, "DELETE FROM vuln WHERE id=?", "s", id);
        return;
    }
    Vuln v = {0};
    v.id = id; v.cve = jstr(o, "cve_id"); v.title = jstr(o, "summary"); v.descr = jstr(o, "description");
    v.severity = jstr(o, "severity"); v.cvss = jnum(o, "cvss.score", 0); v.vector = jstr(o, "cvss.vector_string");
    v.published = jstr(o, "published_at"); v.modified = jstr(o, "updated_at");
    db_put_vuln(c->db, &v, "ghsa", 1);
    const JNode *w = jget(o, "cwes");
    for (w = w ? w->child : NULL; w; w = w->next) db_put_cwe(c->db, id, jstr(w, "cwe_id"));
    db_run(c->db, "DELETE FROM affected WHERE vuln=?", "s", id);
    Buf pkg = {0};
    const JNode *a = jget(o, "vulnerabilities");
    for (a = a ? a->child : NULL; a; a = a->next) {
        const char *eco = supported_eco(jstr(a, "package.ecosystem")), *nm = jstr(a, "package.name");
        const char *rg = jstr(a, "vulnerable_version_range");
        if (!eco || !nm || !rg) continue;
        char in[96] = "0", fx[96] = "", la[96] = "", ex[96] = "";
        while (*rg) { /* ">= 1.0, < 2.0" */
            while (*rg == ' ' || *rg == ',') rg++;
            char op[3] = "", val[96];
            size_t k = 0;
            while (*rg && strchr("<>=", *rg)) { if (k < 2) { op[k++] = *rg; op[k] = 0; } rg++; }
            while (*rg == ' ') rg++;
            k = strcspn(rg, ", ");
            snprintf(val, sizeof val, "%.*s", (int)(k < 95 ? k : 95), rg);
            rg += k;
            if (!k) { if (*rg) rg++; continue; }
            char *dst = !strcmp(op, ">=") || !strcmp(op, ">") ? in : !strcmp(op, "<") ? fx : !strcmp(op, "<=") ? la : ex;
            memcpy(dst, val, sizeof val);
        }
        pkg_normalize(eco, nm, &pkg);
        /* "> x" is stored as ">= x": at worst it over-reports the single boundary version */
        put_affected(c, id, eco, pkg.p, ex[0] ? NULL : in, fx[0] ? fx : NULL, la[0] ? la : NULL, ex[0] ? ex : NULL);
    }
    buf_free(&pkg);
}
static int ghsa_import(FeedCtx *c, const char *p) { return each_json(c, p, 1, ghsa_rec); }
static int ghsa_sync(FeedCtx *c) {
    static const char *const E[] = {"pip", "maven", "nuget", "rubygems", "composer"};
    const char *tok = sc_env("GITHUB_TOKEN");
    char *auth = tok ? xasprintf("Authorization: Bearer %s", tok) : NULL;
    const char *h[] = {"Accept: application/vnd.github+json", auth, NULL};
    int rc = 0;
    for (int i = 0; i < 5 && !rc; i++) {
        char u[160];
        snprintf(u, sizeof u, "https://api.github.com/advisories?per_page=100&type=reviewed&sort=updated&ecosystem=%s", E[i]);
        rc = pull(c, u, h, NULL);
    }
    free(auth);
    return rc;
}

/* ---------- CVE record format (Wazuh CTI, CIRCL) ---------- */

static int cve5_rec(FeedCtx *c, const JNode *o, const char *source) {
    const char *id = jstr(o, "cveMetadata.cveId"), *st = jstr(o, "cveMetadata.state");
    if (!id || (st && !strcmp(st, "REJECTED"))) return 0;
    Vuln v = {0};
    v.id = id;
    v.title = jstr(o, "containers.cna.title");
    v.descr = english(jpath(o, "containers.cna.descriptions"));
    v.published = jstr(o, "cveMetadata.datePublished");
    v.modified = jstr(o, "cveMetadata.dateUpdated");
    const JNode *m = jpath(o, "containers.cna.metrics");
    for (m = m ? m->child : NULL; m; m = m->next) {
        const JNode *s = jget(m, "cvssV3_1");
        if (!s) s = jget(m, "cvssV3_0");
        if (!s) s = jget(m, "cvssV4_0");
        if (s && !v.cvss) { v.cvss = jnum(s, "baseScore", 0); v.vector = jstr(s, "vectorString"); }
    }
    db_put_vuln(c->db, &v, source, 0);
    const JNode *p = jpath(o, "containers.cna.problemTypes");
    for (p = p ? p->child : NULL; p; p = p->next) {
        const JNode *d = jget(p, "descriptions");
        for (d = d ? d->child : NULL; d; d = d->next) db_put_cwe(c->db, id, jstr(d, "cweId"));
    }
    return 1;
}

#define WAZUH "https://cti.wazuh.com/api/v1/catalog/contexts/vd_1.0.0/consumers/vd_4.8.0"
static long long g_wazuh_last;
static void wazuh_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "resource");
    const JNode *p = jget(o, "payload");
    if (!id || !sc_starts(id, "CVE-")) return;
    /* "update" entries are patches against a snapshot we do not hold; record that Wazuh tracks the CVE */
    if (!p || !cve5_rec(c, p, "wazuh")) db_run(c->db, "INSERT OR IGNORE INTO vuln_source VALUES(?,'wazuh')", "s", id);
    c->items++;
}
static int wazuh_import(FeedCtx *c, const char *p) {
    int rc = each_json(c, p, 2, wazuh_rec);
    char v[32];
    snprintf(v, sizeof v, "%lld", g_wazuh_last);
    if (!rc && g_wazuh_last) db_run(c->db, "INSERT OR REPLACE INTO meta VALUES('wazuh_offset',?)", "s", v);
    return rc;
}
static int wazuh_sync(FeedCtx *c) {
    char *tmp = xasprintf("%s/wazuh-head.part", c->tmp);
    int st = http_fetch(WAZUH, NULL, NULL, 0, tmp, c->err, sizeof c->err);
    size_t n = 0;
    char *d = st == 200 ? read_file(tmp, &n, 1 << 20) : NULL;
    remove(tmp);
    free(tmp);
    if (!d) return st == 200 ? fail(c, "cannot read catalog head") : st;
    Arena a = {0};
    long long last = (long long)jnum(json_parse(&a, d, n), "data.last_offset", 0);
    arena_free(&a);
    free(d);
    if (last <= 0) return fail(c, "catalog head has no last_offset");
    long long from = db_int(c->db, "SELECT CAST(value AS INTEGER) FROM meta WHERE key='wazuh_offset'");
    if (from >= last) { c->items = -1; return 0; } /* already current */
    if (last - from > 5000) {
        if (from) fprintf(stderr, "  wazuh: %lld changes behind, fetching the newest 5000\n", last - from);
        from = last - (from ? 5000 : 2000);
    }
    int rc = 0;
    while (from < last && !rc) {
        long long to = from + 1000 < last ? from + 1000 : last;
        char u[256];
        snprintf(u, sizeof u, WAZUH "/changes?from_offset=%lld&to_offset=%lld", from, to);
        g_wazuh_last = to;
        rc = pull(c, u, NULL, NULL);
        from = to;
    }
    g_wazuh_last = 0;
    return rc;
}

static void circl_rec(FeedCtx *c, const JNode *o) {
    if (jget(o, "cveMetadata")) c->items += cve5_rec(c, o, "circl");
    else if (jget(o, "affected") && jstr(o, "id")) osv_rec(c, o);
}
static int circl_import(FeedCtx *c, const char *p) { return each_json(c, p, 1, circl_rec); }
static int circl_sync(FeedCtx *c) { return pull(c, "https://cve.circl.lu/api/last/100", NULL, NULL); }

/* ---------- Splunk: product advisories (RSS) and detection content (YAML) ---------- */

static char *xml_text(const char *s, const char *e) { /* decodes entities, drops tags and CDATA markers */
    static const struct { const char *n; char c; } T[] = {{"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}, {"&#39;", '\''}};
    Buf b = {0};
    buf_puts(&b, "");
    int cdata = 0;
    while (s < e) {
        if (e - s >= 9 && !memcmp(s, "<![CDATA[", 9)) { s += 9; cdata = 1; continue; }
        if (cdata && e - s >= 3 && !memcmp(s, "]]>", 3)) { s += 3; cdata = 0; continue; }
        if (*s == '<') { const char *g = memchr(s, '>', (size_t)(e - s)); if (g) { s = g + 1; continue; } }
        int hit = 0;
        for (size_t i = 0; *s == '&' && i < sizeof T / sizeof *T; i++) {
            size_t n = strlen(T[i].n);
            if ((size_t)(e - s) >= n && !memcmp(s, T[i].n, n)) { buf_addc(&b, T[i].c); s += n; hit = 1; break; }
        }
        if (hit) continue;
        if (sc_isspace(*s)) { if (b.n && b.p[b.n - 1] != ' ') buf_addc(&b, ' '); }
        else buf_addc(&b, *s);
        s++;
    }
    if (b.n && b.p[b.n - 1] == ' ') b.p[--b.n] = 0;
    return b.p;
}
static char *xml_elem(const char *s, const char *e, const char *tag) {
    char o[64], c[64];
    snprintf(o, sizeof o, "<%s>", tag);
    snprintf(c, sizeof c, "</%s>", tag);
    const char *a = sc_memmem(s, (size_t)(e - s), o, strlen(o));
    if (!a) return xstrdup("");
    a += strlen(o);
    const char *z = sc_memmem(a, (size_t)(e - a), c, strlen(c));
    return z ? xml_text(a, z) : xstrdup("");
}

static int splunk_rss(FeedCtx *c, const char *d) {
    for (const char *s = d; (s = strstr(s, "<item>"));) {
        const char *e = strstr(s, "</item>");
        if (!e) break;
        char *t = xml_elem(s, e, "title"), *ds = xml_elem(s, e, "description"), *pd = xml_elem(s, e, "pubDate");
        size_t k = strcspn(t, ":");
        if (sc_starts(t, "SVD-") && k < 32) {
            char id[33], cve[32];
            memcpy(id, t, k);
            id[k] = 0;
            char *title = sc_trim(t + k + (t[k] == ':'));
            Vuln v = {0};
            v.id = id; v.title = title; v.descr = ds; v.published = pd;
            db_put_vuln(c->db, &v, "splunk", 1);
            const char *src[] = {t, title, ds};
            for (int i = 1; i < 3; i++)
                for (const char *p = src[i]; (p = next_cve(p, cve));) db_put_ref(c->db, cve, "splunk", "advisory", id, title, NULL);
            c->items++;
        }
        free(t); free(ds); free(pd);
        s = e;
    }
    return 0;
}
static void splunk_yml(FeedCtx *c, const char *path, const char *d, size_t n) {
    char *t = xstrndup(d, n), name[256] = "", id[64] = "", mitre[256] = "", (*cves)[32] = xcalloc(64, 32);
    int nc = 0, list = 0;
    (void)path;
    for (char *l = t, *nx; l; l = nx) {
        nx = strchr(l, '\n');
        if (nx) *nx++ = 0;
        char *s = sc_trim(l);
        if (*s == '-' && list) {
            s = sc_trim(s + 1);
            char v[32];
            if (list == 1 && nc < 64 && next_cve(s, v)) memcpy(cves[nc++], v, 32);
            if (list == 2 && *s == 'T' && strlen(mitre) + strlen(s) + 2 < sizeof mitre) { if (*mitre) strcat(mitre, ","); strcat(mitre, s); }
            continue;
        }
        list = !strcmp(s, "cve:") ? 1 : !strcmp(s, "mitre_attack_id:") ? 2 : 0;
        if (sc_starts(l, "name: ") && !*name) snprintf(name, sizeof name, "%s", s + 6);
        if (sc_starts(l, "id: ") && !*id) snprintf(id, sizeof id, "%s", s + 4);
    }
    if (*name && *id) {
        for (int i = 0; i < nc; i++) db_put_ref(c->db, cves[i], "splunk", "detection", id, name, *mitre ? mitre : NULL);
        for (char *m = mitre; *m;) {
            size_t k = strcspn(m, ",");
            char tid[32];
            snprintf(tid, sizeof tid, "%.*s", (int)k, m);
            db_put_ref(c->db, tid, "splunk", "detection", id, name, NULL);
            m += k + (m[k] == ',');
        }
        c->items++;
    } else c->bad++;
    free(cves);
    free(t);
}
static int splunk_import(FeedCtx *c, const char *p) {
    if (is_zip(p)) {
        db_run(c->db, "DELETE FROM ref WHERE source='splunk' AND kind='detection'", NULL);
        return each_member(c, p, "/detections/", ".yml", splunk_yml);
    }
    char *d = read_file(p, NULL, 64 << 20);
    if (!d) return fail(c, "cannot read advisory feed");
    int rc = splunk_rss(c, d);
    free(d);
    return rc;
}
static int splunk_sync(FeedCtx *c) {
    int rc = pull(c, "https://advisory.splunk.com/feed.xml", NULL, NULL);
    return rc ? rc : pull(c, "https://codeload.github.com/splunk/security_content/zip/refs/heads/develop", NULL, NULL);
}

/* ---------- MITRE CWE and ATT&CK ---------- */

static char *xml_attr(const char *s, const char *e, const char *name) {
    char k[32];
    snprintf(k, sizeof k, " %s=\"", name);
    const char *a = sc_memmem(s, (size_t)(e - s), k, strlen(k));
    if (!a) return xstrdup("");
    a += strlen(k);
    const char *z = memchr(a, '"', (size_t)(e - a));
    return z ? xml_text(a, z) : xstrdup("");
}
static void cwe_xml(FeedCtx *c, const char *name, const char *d, size_t n) {
    (void)name; (void)n;
    static const char *const T[][2] = {{"<Weakness ID=", "</Weakness>"}, {"<Category ID=", "</Category>"}};
    for (int k = 0; k < 2; k++)
        for (const char *s = d; (s = strstr(s, T[k][0]));) {
            const char *g = strchr(s, '>'), *e = strstr(s, T[k][1]);
            if (!g || !e) break;
            char *id = xml_attr(s, g, "ID"), *nm = xml_attr(s, g, "Name");
            char *ds = xml_elem(s, e, k ? "Summary" : "Description"), *lk = xml_elem(s, e, "Likelihood_Of_Exploit");
            db_run(c->db, "INSERT OR REPLACE INTO cwe VALUES(?,?,?,?)", "isss", atoi(id), nm, ds, lk);
            c->items++;
            free(id); free(nm); free(ds); free(lk);
            s = e;
        }
}
static int cwe_import(FeedCtx *c, const char *p) {
    if (is_zip(p)) return each_member(c, p, "", ".xml", cwe_xml);
    size_t n;
    char *d = read_file(p, &n, 256u << 20);
    if (!d) return fail(c, "cannot read CWE catalog");
    cwe_xml(c, p, d, n);
    free(d);
    return 0;
}
static int cwe_sync(FeedCtx *c) { return pull(c, "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", NULL, NULL); }

static void attack_rec(FeedCtx *c, const JNode *o) {
    const char *t = jstr(o, "type"), *id = jstr(o, "external_references.0.external_id");
    if (!t || strcmp(t, "attack-pattern") || !id || jnum(o, "revoked", 0) || jnum(o, "x_mitre_deprecated", 0)) return;
    db_run(c->db, "INSERT OR REPLACE INTO technique VALUES(?,?,?,?)", "ssss", id, jstr(o, "name"),
           jstr(o, "kill_chain_phases.0.phase_name"), jstr(o, "external_references.0.url"));
    c->items++;
}
static int attack_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, attack_rec); }
static int attack_sync(FeedCtx *c) {
    return pull(c, "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json", NULL, NULL);
}

/* ---------- public exploits ---------- */

static int csv_split(char *l, char **f, int max) { /* in place; handles quotes */
    int n = 0;
    while (n < max) {
        char *o = l;
        f[n++] = o;
        if (*l == '"') {
            l++;
            while (*l && !(*l == '"' && l[1] != '"')) { if (*l == '"') l++; *o++ = *l++; }
            if (*l) l++;
            while (*l && *l != ',') l++;
        } else while (*l && *l != ',') *o++ = *l++;
        int more = *l == ',';
        *o = 0;
        if (!more) break;
        l++;
    }
    return n;
}
static void edb_line(FeedCtx *c, char *l) {
    char *f[12], cve[32];
    if (csv_split(l, f, 12) < 12 || !sc_isdigit(*f[0])) return;
    for (const char *p = f[11]; (p = next_cve(p, cve));) db_put_ref(c->db, cve, "exploitdb", "exploit", f[0], f[2], NULL);
    c->items++;
}
static int edb_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM ref WHERE source='exploitdb'", NULL);
    return each_line(c, p, edb_line);
}
static int edb_sync(FeedCtx *c) {
    return pull(c, "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", NULL, NULL);
}

static void msf_rec(FeedCtx *c, const JNode *o) {
    const char *nm = jstr(o, "fullname"), *t = jstr(o, "type");
    if (!nm || !t || (strcmp(t, "exploit") && strcmp(t, "auxiliary"))) return;
    const JNode *r = jget(o, "references");
    char cve[32];
    for (r = r ? r->child : NULL; r; r = r->next)
        if (r->type == J_STR && sc_starts(r->str, "CVE-") && next_cve(r->str, cve))
            db_put_ref(c->db, cve, "metasploit", "exploit", nm, jstr(o, "name"), NULL);
    c->items++;
}
static int msf_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM ref WHERE source='metasploit'", NULL);
    return each_json(c, p, 1, msf_rec);
}
static int msf_sync(FeedCtx *c) {
    return pull(c, "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json", NULL, NULL);
}

static void nuclei_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "ID"), *p = jstr(o, "file_path");
    char cve[32];
    if (!id || !next_cve(id, cve)) return;
    db_put_ref(c->db, cve, "nuclei", "scanner-template", p ? p : id, jstr(o, "Info.Name"), NULL);
    c->items++;
}
static int nuclei_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM ref WHERE source='nuclei'", NULL);
    return each_json(c, p, 0, nuclei_rec);
}
static int nuclei_sync(FeedCtx *c) {
    return pull(c, "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json", NULL, NULL);
}

/* ---------- vendor trackers ---------- */

static void redhat_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "CVE");
    if (!id) return;
    Vuln v = {0};
    v.id = id; v.title = jstr(o, "bugzilla_description"); v.severity = jstr(o, "severity");
    v.cvss = jnum(o, "cvss3_score", 0); v.vector = jstr(o, "cvss3_scoring_vector"); v.published = jstr(o, "public_date");
    db_put_vuln(c->db, &v, "redhat", 0);
    db_put_cwe(c->db, id, jstr(o, "CWE"));
    const JNode *a = jget(o, "advisories");
    for (a = a ? a->child : NULL; a; a = a->next) if (a->type == J_STR) db_put_ref(c->db, id, "redhat", "advisory", a->str, v.title, NULL);
    c->items++;
}
static int redhat_import(FeedCtx *c, const char *p) { return each_json(c, p, 1, redhat_rec); }
static int redhat_sync(FeedCtx *c) {
    char d[16], u[160];
    date_ago(d, 30);
    snprintf(u, sizeof u, "https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=1000&after=%s", d);
    return pull(c, u, NULL, NULL);
}

static void ubuntu_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "id");
    if (!id || !sc_starts(id, "CVE-")) return;
    Vuln v = {0};
    v.id = id; v.descr = jstr(o, "description"); v.severity = jstr(o, "priority"); v.cvss = jnum(o, "cvss3", 0);
    v.vector = jstr(o, "impact.baseMetricV3.cvssV3.vectorString"); v.published = jstr(o, "published"); v.modified = jstr(o, "updated_at");
    db_put_vuln(c->db, &v, "ubuntu", 0);
    c->items++;
}
static int ubuntu_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, ubuntu_rec); }
static int ubuntu_sync(FeedCtx *c) {
    int rc = 0;
    for (int i = 0; i < 5 && !rc; i++) {
        char u[96];
        snprintf(u, sizeof u, "https://ubuntu.com/security/cves.json?limit=20&offset=%d", i * 20);
        rc = pull(c, u, NULL, NULL);
    }
    return rc;
}

static void msrc_rec(FeedCtx *c, const JNode *o) {
    const char *id = jstr(o, "CVE");
    if (!id || !sc_starts(id, "CVE-")) return;
    Vuln v = {0};
    v.id = id; v.title = jstr(o, "Title.Value");
    v.cvss = jnum(o, "CVSSScoreSets.0.BaseScore", 0); v.vector = jstr(o, "CVSSScoreSets.0.Vector");
    db_put_vuln(c->db, &v, "msrc", 0);
    const JNode *w = jget(o, "CWE");
    for (w = w ? w->child : NULL; w; w = w->next) db_put_cwe(c->db, id, jstr(w, "ID"));
    db_put_ref(c->db, id, "msrc", "advisory", id, v.title, NULL);
    c->items++;
}
static int msrc_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, msrc_rec); }
static int msrc_sync(FeedCtx *c) {
    static const char M[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *h[] = {"Accept: application/json", NULL};
    int mon, y = this_year(&mon), got = 0, rc = 0;
    for (int i = 0; i < 3; i++) {
        char u[96];
        snprintf(u, sizeof u, "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/%d-%.3s", y, M + mon * 3);
        rc = pull(c, u, h, NULL);
        if (rc && rc != 404) return rc; /* 404: this month is not published yet */
        got += rc == 0;
        if (--mon < 0) { mon = 11; y--; }
    }
    return got ? 0 : rc;
}

/* ---------- indicators of compromise ---------- */

static void put_ioc(FeedCtx *c, const char *type, const char *val, const char *src, const char *threat, const char *seen) {
    if (!type || !val || !*val) return;
    char *v = xstrdup(val);
    const char *t = NULL;
    if (sc_ieqn(type, "ip", 2)) {
        t = "ip";
        char *p = strchr(v, ':');
        if (p && strchr(p + 1, ':') == NULL) *p = 0;
    } else if (sc_ieq(type, "url")) t = "url";
    else if (sc_ieq(type, "domain") || sc_ieq(type, "hostname")) t = "domain";
    else if (strstr(type, "hash") || strstr(type, "Hash")) t = "hash";
    if (t && strcmp(t, "url")) for (char *p = v; *p; p++) *p = (char)sc_lower(*p);
    if (t) { db_put_ioc(c->db, v, t, src, threat, seen); c->items++; }
    free(v);
}
static void feodo_rec(FeedCtx *c, const JNode *o) {
    put_ioc(c, "ip", jstr(o, "ip_address"), "feodo", jstr(o, "malware"), jstr(o, "last_online"));
}
static int feodo_import(FeedCtx *c, const char *p) {
    db_run(c->db, "DELETE FROM ioc WHERE source='feodo'", NULL);
    return each_json(c, p, 1, feodo_rec);
}
static int feodo_sync(FeedCtx *c) { return pull(c, "https://feodotracker.abuse.ch/downloads/ipblocklist.json", NULL, NULL); }

static void urlhaus_rec(FeedCtx *c, const JNode *o) {
    put_ioc(c, "url", jstr(o, "url"), "urlhaus", jstr(o, "threat"), jstr(o, "date_added"));
}
static int urlhaus_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, urlhaus_rec); }
static void threatfox_rec(FeedCtx *c, const JNode *o) {
    put_ioc(c, jstr(o, "ioc_type"), jstr(o, "ioc"), "threatfox", jstr(o, "malware_printable"), jstr(o, "first_seen"));
}
static int threatfox_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, threatfox_rec); }
static int keyed(FeedCtx *c, const char *header, const char *url, const char *post) {
    char *k = xasprintf("%s: %s", header, sc_env(g_feed->env));
    const char *h[] = {k, "Accept: application/json", NULL};
    int rc = pull(c, url, h, post);
    free(k);
    return rc;
}
static int urlhaus_sync(FeedCtx *c) { return keyed(c, "Auth-Key", "https://urlhaus-api.abuse.ch/v1/urls/recent/", NULL); }
static int threatfox_sync(FeedCtx *c) {
    return keyed(c, "Auth-Key", "https://threatfox-api.abuse.ch/api/v1/", "{\"query\":\"get_iocs\",\"days\":7}");
}

static int g_otx_pulses;
static void otx_rec(FeedCtx *c, const JNode *o) {
    const char *nm = jstr(o, "name"), *pid = jstr(o, "id");
    const JNode *i = jget(o, "indicators");
    if (!nm) return;
    g_otx_pulses++;
    for (i = i ? i->child : NULL; i; i = i->next) {
        const char *t = jstr(i, "type"), *v = jstr(i, "indicator");
        char cve[32];
        if (t && v && !strcmp(t, "CVE") && next_cve(v, cve)) { db_put_ref(c->db, cve, "otx", "report", pid ? pid : nm, nm, NULL); c->items++; }
        else put_ioc(c, t, v, "otx", nm, jstr(i, "created"));
    }
}
static int otx_import(FeedCtx *c, const char *p) { return each_json(c, p, 2, otx_rec); }
static int otx_sync(FeedCtx *c) {
    char d[16];
    date_ago(d, 30);
    for (int pg = 1; pg <= 20; pg++) {
        char u[160];
        snprintf(u, sizeof u, "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&page=%d&modified_since=%s", pg, d);
        g_otx_pulses = 0;
        int rc = keyed(c, "X-OTX-API-KEY", u, NULL);
        if (rc) return pg > 1 && sc_starts(c->err, "no usable") ? 0 : rc; /* an empty last page is fine */
        if (g_otx_pulses < 50) break;
    }
    return 0;
}

/* ---------- registry ---------- */

const Feed FEEDS[] = {
    {"nvd", "NIST National Vulnerability Database", NULL, nvd_sync, nvd_import},
    {"cisa-kev", "CISA Known Exploited Vulnerabilities", NULL, kev_sync, kev_import},
    {"epss", "FIRST EPSS exploitation probability", NULL, epss_sync, epss_import},
    {"osv", "OSV package advisories (PyPI, Maven, NuGet, RubyGems, Packagist)", NULL, osv_sync, osv_import},
    {"ghsa", "GitHub Security Advisories, latest per ecosystem", NULL, ghsa_sync, ghsa_import},
    {"wazuh", "Wazuh CTI vulnerability catalog (change stream)", NULL, wazuh_sync, wazuh_import},
    {"splunk", "Splunk product advisories and ESCU detections", NULL, splunk_sync, splunk_import},
    {"cwe", "MITRE CWE weakness catalog", NULL, cwe_sync, cwe_import},
    {"attack", "MITRE ATT&CK Enterprise techniques", NULL, attack_sync, attack_import},
    {"exploitdb", "Exploit-DB public exploits", NULL, edb_sync, edb_import},
    {"metasploit", "Metasploit Framework modules", NULL, msf_sync, msf_import},
    {"nuclei", "ProjectDiscovery Nuclei CVE templates", NULL, nuclei_sync, nuclei_import},
    {"redhat", "Red Hat Security Data, last 30 days", NULL, redhat_sync, redhat_import},
    {"ubuntu", "Ubuntu CVE tracker, latest entries", NULL, ubuntu_sync, ubuntu_import},
    {"msrc", "Microsoft Security Response Center, last 3 months", NULL, msrc_sync, msrc_import},
    {"circl", "CIRCL Vulnerability-Lookup, latest entries", NULL, circl_sync, circl_import},
    {"feodo", "abuse.ch Feodo Tracker botnet C2 addresses", NULL, feodo_sync, feodo_import},
    {"urlhaus", "abuse.ch URLhaus malware URLs", "ABUSECH_AUTH_KEY", urlhaus_sync, urlhaus_import},
    {"threatfox", "abuse.ch ThreatFox indicators", "ABUSECH_AUTH_KEY", threatfox_sync, threatfox_import},
    {"otx", "AlienVault OTX subscribed pulses", "OTX_API_KEY", otx_sync, otx_import},
};
const int NFEEDS = (int)(sizeof FEEDS / sizeof *FEEDS);

static int finish(const Feed *f, FeedCtx *c, int rc) {
    if (rc > 0 && !c->err[0]) snprintf(c->err, sizeof c->err, "HTTP %d", rc);
    if (rc == 0)
        db_run(c->db, "INSERT OR REPLACE INTO source VALUES(?1,datetime('now'),CASE WHEN ?2<0 THEN (SELECT items FROM source WHERE name=?1) ELSE ?2 END,'ok')", "si", f->name, c->items);
    else
        db_run(c->db, "INSERT INTO source VALUES(?1,NULL,0,?2) ON CONFLICT(name) DO UPDATE SET status=excluded.status", "ss", f->name, c->err);
    return rc ? -1 : 0;
}
int feed_sync(const Feed *f, FeedCtx *c) {
    c->items = c->bad = 0;
    c->err[0] = 0;
    g_feed = f;
    return finish(f, c, f->sync(c));
}
