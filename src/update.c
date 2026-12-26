#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "update.h"
#include "http.h"
#include "json.h"
#include "../third_party/miniz/miniz.h"
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

#ifndef SC_COMMIT
#define SC_COMMIT ""
#endif
#define REPO "Yacine101/scannito"
#define API "https://api.github.com/repos/" REPO
#define MAX_SOURCE ((mz_uint64)64 << 20)

const char *build_commit(void) { return SC_COMMIT; }

static int is_sha(const char *s) { return strlen(s) == 40 && strspn(s, "0123456789abcdef") == 40; }

/* GET into memory. Returns the HTTP status, or -1. */
static int get(const char *url, const char *accept, const char *tmp, char **body, size_t *len, char *err, size_t errn) {
    const char *h[] = {accept, NULL};
    int st = http_fetch(url, h, NULL, 0, tmp, err, errn);
    *body = st == 200 ? read_file(tmp, len, (size_t)32 << 20) : NULL;
    if (st == 200 && !*body) { snprintf(err, errn, "cannot read %s", tmp); st = -1; }
    remove(tmp);
    return st;
}

#ifndef _WIN32
static char *own_path(void) {
    char p[PATH_MAX];
#ifdef __APPLE__
    char raw[PATH_MAX];
    uint32_t n = sizeof raw;
    if (_NSGetExecutablePath(raw, &n) || !realpath(raw, p)) return NULL;
#else
    ssize_t n = readlink("/proc/self/exe", p, sizeof p - 1);
    if (n <= 0) return NULL;
    p[n] = 0;
#endif
    return file_exists(p) ? xstrdup(p) : NULL;
}

/* Only what the build needs, and only below `to`. */
static int unpack(const char *zip, const char *to, char *err, size_t errn) {
    mz_zip_archive z;
    memset(&z, 0, sizeof z);
    if (!mz_zip_reader_init_file(&z, zip, 0)) { snprintf(err, errn, "the download is not a readable zip archive"); return -1; }
    mz_uint64 total = 0;
    int ok = 1;
    for (mz_uint i = 0; ok && i < mz_zip_reader_get_num_files(&z); i++) {
        mz_zip_archive_file_stat st;
        if (!mz_zip_reader_file_stat(&z, i, &st)) { ok = 0; break; }
        const char *n = strchr(st.m_filename, '/'); /* drop the top folder */
        if (st.m_is_directory || !n++ || (strcmp(n, "Makefile") && !sc_starts(n, "src/") && !sc_starts(n, "third_party/"))) continue;
        if (strstr(n, "..") || (total += st.m_uncomp_size) > MAX_SOURCE) { ok = 0; break; }
        char *p = xasprintf("%s/%s", to, n), *slash = strrchr(p, '/');
        *slash = 0;
        ok = make_dirs(p) == 0;
        *slash = '/';
        ok = ok && mz_zip_reader_extract_to_file(&z, i, p, 0);
        free(p);
    }
    mz_zip_reader_end(&z);
    if (!ok) snprintf(err, errn, "cannot unpack the download");
    return ok ? 0 : -1;
}

/* Runs a program without a shell, output to `log`. Returns its exit status, or -1. */
static int run(char *const argv[], const char *log) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (!pid) {
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600), in = open("/dev/null", O_RDONLY);
        if (fd < 0 || in < 0 || dup2(in, 0) < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0) _exit(126);
        unsetenv("MAKEFLAGS");
        unsetenv("MAKELEVEL");
        execvp(argv[0], argv);
        _exit(127);
    }
    int st;
    while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Copies next to the target and renames, so there is always one complete program in place. */
static int replace(const char *from, const char *to) {
    char *tmp = xasprintf("%s.new-XXXXXX", to), b[65536];
    struct stat st;
    int in = open(from, O_RDONLY), out = -1, ok = 0;
    if (in >= 0 && stat(to, &st) == 0 && (out = mkstemp(tmp)) >= 0) {
        ssize_t n;
        while ((n = read(in, b, sizeof b)) > 0 && write(out, b, (size_t)n) == n) {}
        ok = n == 0 && fchmod(out, st.st_mode & 0777) == 0 && fsync(out) == 0;
        if (close(out)) ok = 0;
        ok = ok && rename(tmp, to) == 0;
        if (!ok) unlink(tmp);
    }
    if (in >= 0) close(in);
    free(tmp);
    return ok ? 0 : -1;
}

static int rm_one(const char *p, const struct stat *s, int t, struct FTW *f) { (void)s; (void)t; (void)f; return remove(p); }

static void quote(Buf *b, const char *s) { /* for a POSIX shell */
    if (!s[strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+")]) { buf_puts(b, s); return; }
    buf_addc(b, '\'');
    for (; *s; s++) if (*s == '\'') buf_puts(b, "'\\''"); else buf_addc(b, *s);
    buf_addc(b, '\'');
}

static UpState build(const char *dir, const char *exe, const char *sha, Buf *msg, Buf *cmd) {
    char err[512] = "", *work = xasprintf("%s/build", dir), *staged = xasprintf("%s/scannito-new", dir), *log = xasprintf("%s/update.log", dir);
    UpState r = UP_FAILED;
    nftw(work, rm_one, 16, FTW_DEPTH | FTW_PHYS); /* left by an interrupted update */
    if (mkdir(work, 0700)) { buf_printf(msg, "cannot create a folder in %s", dir); goto out; }
    char *zip = xasprintf("%s/source.zip", work), *url = xasprintf("https://codeload.github.com/" REPO "/zip/%s", sha);
    char *bin = xasprintf("%s/scannito", work), *def = xasprintf("SC_COMMIT=%s", sha);
    char *mk[] = {"make", "-C", work, "-j2", def, "scannito", NULL}, *try[] = {bin, "--help", NULL};
    if (http_fetch(url, NULL, NULL, 0, zip, err, sizeof err) != 200 || unpack(zip, work, err, sizeof err)) buf_puts(msg, err);
    else {
        int st = run(mk, log);
        if (st == 127) buf_puts(msg, "make is needed to build the new version; see Install in the README");
        else if (st) buf_printf(msg, "the new version did not build (is a C compiler installed?); details in %s", log);
        else if (run(try, log)) buf_puts(msg, "the new version does not start, so the current one was kept");
        else if (!replace(bin, exe)) { remove(staged); buf_printf(msg, "updated to %.7s, used from the next run", sha); r = UP_DONE; }
        else if (rename(bin, staged)) buf_printf(msg, "cannot write to %s", dir);
        else { /* usually a system folder: leave the last step to the user */
            buf_printf(msg, "%.7s is built, but %s needs administrator rights to replace", sha, exe);
            buf_puts(cmd, "sudo install -m 755 ");
            quote(cmd, staged);
            buf_addc(cmd, ' ');
            quote(cmd, exe);
            r = UP_MANUAL;
        }
        if (r != UP_FAILED) remove(log);
    }
    free(zip); free(url); free(bin); free(def);
    nftw(work, rm_one, 16, FTW_DEPTH | FTW_PHYS);
out:
    free(work); free(staged); free(log);
    return r;
}
#endif

UpState self_update(const char *dir, Buf *msg, Buf *cmd) {
    char err[512] = "", own[48], *tmp = xasprintf("%s/github.tmp", dir), *body, sha[41] = "";
    size_t len;
    snprintf(own, sizeof own, "%s", SC_COMMIT);
    own[strcspn(own, "+")] = 0;
    UpState r = UP_FAILED;
    /* What git itself asks for: unlike the API, it has no hourly limit. Lines are "<length><sha> <ref>". */
    if (get("https://github.com/" REPO "/info/refs?service=git-upload-pack", "Accept: */*", tmp, &body, &len, err, sizeof err) != 200) { buf_puts(msg, err); goto out; }
    const char *ref = sc_memmem(body, len, " refs/heads/master\n", 19);
    if (ref && ref - body >= 40) snprintf(sha, sizeof sha, "%.40s", ref - 40);
    free(body);
    if (!is_sha(sha)) { buf_puts(msg, "unexpected answer from GitHub"); goto out; }
    if (!strcmp(own, sha) && !strchr(SC_COMMIT, '+')) { buf_printf(msg, "already current (%.7s)", sha); r = UP_CURRENT; goto out; }
    if (strchr(SC_COMMIT, '+')) { buf_puts(msg, "this copy was built with local changes, so it was left alone"); r = UP_LEFT; goto out; }
    if (is_sha(own)) { /* never replace a build that GitHub does not have, or that is ahead of it */
        char *url = xasprintf(API "/compare/%s...%s", own, sha);
        int st = get(url, "Accept: application/vnd.github+json", tmp, &body, &len, err, sizeof err);
        free(url);
        if (st == 403 || st == 429) { buf_printf(msg, "%.7s is available, but GitHub's hourly request limit is reached; try again in an hour", sha); goto out; }
        if (st != 200 && st != 404) { buf_puts(msg, err); goto out; }
        Arena a = {0};
        const char *s = body ? jstr(json_parse(&a, body, len), "status") : NULL;
        int newer = s && !strcmp(s, "ahead");
        arena_free(&a);
        free(body);
        if (!newer) { buf_puts(msg, "this copy was built from commits that are not on GitHub's master, so it was left alone"); r = UP_LEFT; goto out; }
    }
#ifdef _WIN32
    (void)cmd;
    buf_printf(msg, "%.7s is available: download it from https://github.com/" REPO " and build it again", sha);
    r = UP_MANUAL;
#else
    char *exe = own_path();
    if (!exe) { buf_puts(msg, "cannot tell where this program is installed"); goto out; }
    char *git = xstrdup(exe);
    *strrchr(git, '/') = 0;
    char *dot = xasprintf("%s/.git", git);
    if (file_exists(dot)) { /* a source checkout: replacing only the program would leave the two out of step */
        buf_printf(msg, "%.7s is available, and this copy is in a source folder", sha);
        buf_puts(cmd, "cd ");
        quote(cmd, git);
        buf_puts(cmd, " && git pull && make");
        r = UP_MANUAL;
    } else r = build(dir, exe, sha, msg, cmd);
    free(dot); free(git); free(exe);
#endif
out:
    free(tmp);
    return r;
}
