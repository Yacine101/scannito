/* Transport: WinHTTP on Windows; elsewhere the system libcurl, loaded at run time so that no
 * development headers are needed to build. The libcurl option numbers below are its stable ABI. */
#include "http.h"
#define UA "scannito/" SC_VERSION
#define TRIES 3

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

static wchar_t *widen(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w = xmalloc((size_t)(n > 0 ? n : 1) * sizeof *w);
    w[0] = 0;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static int fetch_once(const char *url, const char *const *headers, const char *post, int secret,
                      FILE *out, char *err, size_t errn) {
    int status = -1;
    HINTERNET ses = NULL, con = NULL, req = NULL;
    wchar_t *wurl = widen(url), host[256];
    URL_COMPONENTS uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    const char *step = "parse URL";
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) goto done;
    step = "open session";
    ses = WinHttpOpen(L"" UA, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) goto done;
    WinHttpSetTimeouts(ses, 20000, 20000, 60000, 60000);
    step = "connect";
    if (!(con = WinHttpConnect(ses, host, uc.nPort, 0))) goto done;
    /* lpszUrlPath points into wurl and runs on through the query string */
    req = WinHttpOpenRequest(con, post ? L"POST" : L"GET", uc.lpszUrlPath, NULL, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req) goto done;
    /* the default policy already refuses https to http redirects */
    if (secret) {
        DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof pol);
    }
    for (; headers && *headers; headers++) {
        wchar_t *h = widen(*headers);
        WinHttpAddRequestHeaders(req, h, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
        free(h);
    }
    step = "send request";
    DWORD plen = post ? (DWORD)strlen(post) : 0;
    if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, (LPVOID)post, plen, plen, 0) ||
        !WinHttpReceiveResponse(req, NULL)) goto done;
    DWORD code = 0, sz = sizeof code;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &code, &sz, WINHTTP_NO_HEADER_INDEX);
    step = "read body";
    for (;;) {
        char tmp[32768];
        DWORD got = 0;
        if (!WinHttpReadData(req, tmp, sizeof tmp, &got)) goto done;
        if (!got) break;
        if (fwrite(tmp, 1, got, out) != got) { step = "write to disk"; goto done; }
    }
    status = (int)code;
done:
    if (status < 0) snprintf(err, errn, "could not %s (Windows error %lu)", step, (unsigned long)GetLastError());
    if (req) WinHttpCloseHandle(req);
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    free(wurl);
    return status;
}
#else
#include <dlfcn.h>
typedef void CURL;
struct slist;
static struct {
    CURL *(*init)(void);
    int (*setopt)(CURL *, int, ...);
    int (*perform)(CURL *);
    int (*getinfo)(CURL *, int, ...);
    void (*cleanup)(CURL *);
    const char *(*strerr)(int);
    struct slist *(*append)(struct slist *, const char *);
    void (*slfree)(struct slist *);
} C;
enum {
    O_WRITEDATA = 10001, O_URL = 10002, O_ERRORBUFFER = 10010, O_POSTFIELDS = 10015, O_USERAGENT = 10018,
    O_HTTPHEADER = 10023, O_WRITEFUNCTION = 20011, O_LOW_SPEED_LIMIT = 19, O_LOW_SPEED_TIME = 20,
    O_FOLLOWLOCATION = 52, O_MAXREDIRS = 68, O_CONNECTTIMEOUT = 78, O_NOSIGNAL = 99, O_PROTOCOLS = 181,
    O_REDIR_PROTOCOLS = 182, PROTO_HTTPS = 2, INFO_RESPONSE_CODE = 0x200002
};

static int load(char *err, size_t errn) {
    static void *h;
    static const char *const names[] = {
#ifdef __APPLE__
        "/usr/lib/libcurl.4.dylib", "libcurl.4.dylib", "libcurl.dylib",
#else
        "libcurl.so.4", "libcurl-gnutls.so.4", "libcurl.so",
#endif
        NULL};
    if (h) return 0;
    for (int i = 0; names[i] && !h; i++) h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
    if (!h) { snprintf(err, errn, "libcurl not found: install your system's libcurl runtime package"); return -1; }
    /* memcpy avoids the object-to-function pointer cast ISO C forbids */
#define SYM(f, n) do { void *s = dlsym(h, n); if (!s) { snprintf(err, errn, "libcurl lacks %s", n); h = NULL; return -1; } \
                       memcpy(&C.f, &s, sizeof s); } while (0)
    SYM(init, "curl_easy_init"); SYM(setopt, "curl_easy_setopt"); SYM(perform, "curl_easy_perform");
    SYM(getinfo, "curl_easy_getinfo"); SYM(cleanup, "curl_easy_cleanup"); SYM(strerr, "curl_easy_strerror");
    SYM(append, "curl_slist_append"); SYM(slfree, "curl_slist_free_all");
    return 0;
}
static size_t on_data(char *d, size_t s, size_t n, void *ud) { return fwrite(d, 1, s * n, (FILE *)ud); }

static int fetch_once(const char *url, const char *const *headers, const char *post, int secret,
                      FILE *out, char *err, size_t errn) {
    if (load(err, errn)) return -1;
    CURL *c = C.init();
    if (!c) { snprintf(err, errn, "libcurl initialisation failed"); return -1; }
    char eb[256] = "";
    struct slist *hl = NULL;
    for (; headers && *headers; headers++) hl = C.append(hl, *headers);
    size_t (*wf)(char *, size_t, size_t, void *) = on_data;
    C.setopt(c, O_URL, url);
    C.setopt(c, O_ERRORBUFFER, eb);
    C.setopt(c, O_USERAGENT, UA);
    C.setopt(c, O_WRITEFUNCTION, wf);
    C.setopt(c, O_WRITEDATA, (void *)out);
    if (hl) C.setopt(c, O_HTTPHEADER, hl);
    if (post) C.setopt(c, O_POSTFIELDS, post);
    C.setopt(c, O_NOSIGNAL, 1L);
    C.setopt(c, O_CONNECTTIMEOUT, 20L);
    C.setopt(c, O_LOW_SPEED_LIMIT, 200L);
    C.setopt(c, O_LOW_SPEED_TIME, 60L);
    C.setopt(c, O_PROTOCOLS, (long)PROTO_HTTPS);
    C.setopt(c, O_REDIR_PROTOCOLS, (long)PROTO_HTTPS);
    C.setopt(c, O_FOLLOWLOCATION, secret ? 0L : 1L);
    C.setopt(c, O_MAXREDIRS, 5L);
    int rc = C.perform(c);
    long code = 0;
    C.getinfo(c, INFO_RESPONSE_CODE, &code);
    if (rc) snprintf(err, errn, "%s", eb[0] ? eb : C.strerr(rc));
    if (hl) C.slfree(hl);
    C.cleanup(c);
    return rc ? -1 : (int)code;
}
#endif

int http_fetch(const char *url, const char *const *headers, const char *post, int secret,
               const char *dest, char *err, size_t errn) {
    int st = -1;
    if (!sc_starts(url, "https://")) { snprintf(err, errn, "refusing a URL that is not https"); return -1; }
    for (int t = 0; t < TRIES; t++) {
        if (t) sleep_ms(2000 * t);
        FILE *f = fopen(dest, "wb");
        if (!f) { snprintf(err, errn, "cannot write %s", dest); return -1; }
        err[0] = 0;
        st = fetch_once(url, headers, post, secret, f, err, errn);
        if (fclose(f) != 0 && st == 200) { snprintf(err, errn, "cannot write %s", dest); st = -1; }
        if (st == 200) return st;
        remove(dest);
        if (st > 0) snprintf(err, errn, "HTTP %d", st);
        if (st > 0 && st != 429 && st < 500) break;
    }
    return st;
}
