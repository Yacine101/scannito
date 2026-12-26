/* Terraform checks: runs the tables in tfrules.c and everything that needs more context, such as
 * policies, firewall rules, secrets, and resources that are only dangerous together. */
#include "tf.h"

#define R(id, cwe, sev, title, fix) {id, L_TF, K_CALL, NULL, 0, 0, NULL, 0, cwe, sev, title, fix}
enum { M_ADMIN = 1, M_OPEN = 2, M_WEB = 4, M_USED = 8 }; /* Res.marks: administrator, admin ports open, web ports open, policy analysed */

static Scan *out;
static Mod *mods; /* modules of the root being checked */
static const char *variant; /* tfvars file in use, if any */

/* ---------- small helpers ---------- */

static int in_list(const char *list, const char *s) { /* a|b|c, case-insensitive */
    size_t n = strlen(s);
    for (const char *p = list; p; p = strchr(p, '|'), p = p ? p + 1 : NULL) if (strcspn(p, "|") == n && sc_ieqn(p, s, n)) return 1;
    return 0;
}
static Regex *regex(const char *pat) { /* compiled once; patterns are string constants */
    static struct { const char *p; Regex *r; } C[96];
    int i = 0;
    while (i < 96 && C[i].p && C[i].p != pat) i++;
    if (i == 96) return re_compile(pat, NULL);
    if (!C[i].p) { C[i].p = pat; C[i].r = re_compile(pat, NULL); }
    return C[i].r;
}
static int matches(const char *pat, const char *s) { Regex *r = regex(pat); return r && re_has(r, s, strlen(s)); }
static int glob(const char *p, const char *s) { /* * and ?, case-insensitive, linear backtracking */
    const char *star = NULL, *mark = NULL;
    while (*s) {
        if (*p == '*') { star = p++; mark = s; }
        else if (*p == '?' || (*p && sc_lower(*p) == sc_lower(*s))) { p++; s++; }
        else if (star) { p = star + 1; s = ++mark; }
        else return 0;
    }
    while (*p == '*') p++;
    return !*p;
}
static int absent(const Value *v) { return !v || v->t == V_NULL; }
static int empty(const Value *v) { return absent(v) || (v->t == V_STR && !*v->s && !v->doc) || ((v->t == V_LIST || v->t == V_OBJ) && !v->n && !(v->flags & VF_OPEN) && v->t == V_LIST); }

/* Who a finding is about. */
typedef struct { const char *name; Pos head; int inner; } Who;
static Who who_res(const Res *r) { return (Who){hcl_address(r), r->b->at, r->mod->call != NULL}; }

static void report(const Rule *r, Who w, Pos at, const Value *v, int likely, const char *detail) {
    if (!at.f || !at.f->x.nlines || at.line < 1 || at.line > at.f->x.nlines) at = w.head;
    Buf b = {0};
    int head = at.f == w.head.f && at.line == w.head.line;
    if (!head || w.inner || detail) buf_puts(&b, w.name);
    if (detail) buf_printf(&b, ": %s", detail);
    if (v && (v->flags & VF_VIA) && v->at.f && (v->at.f != at.f || v->at.line != at.line)) buf_printf(&b, "%svalue set at %s:%d", b.n ? ", " : "", v->at.f->show, v->at.line);
    if (variant) buf_printf(&b, " (with %s)", variant);
    add_finding(out, at.f->show, &at.f->x, at.line, at.col, r, likely, b.p);
}

/* ---------- walking values by path ---------- */

typedef struct { Value *v; Pos at; } Hit; /* v is NULL when missing; at is then the enclosing block */
typedef struct { Hit h[512]; int n; int parents; } Hits;
static Value UNKNOWN_V;

static void add_hit(Hits *h, Value *v, Pos at) { if (h->n < 512) h->h[h->n++] = (Hit){v, at}; }
static void find(Value *o, Pos at, const char *path, int plen, Hits *h, int inner) {
    if (!plen) { add_hit(h, o, at); return; }
    if (o->t == V_STR) { Value *d = hcl_doc(o); if (!d) { if (o->flags & VF_PART) add_hit(h, &UNKNOWN_V, at); return; } o = d; }
    if (o->t == V_UNKNOWN) { add_hit(h, &UNKNOWN_V, at); return; }
    if (o->t == V_LIST) {
        if (o->flags & VF_OPEN && !o->n) add_hit(h, &UNKNOWN_V, at);
        for (int i = 0; i < o->n; i++) find(o->v[i], o->v[i]->t == V_OBJ && o->v[i]->at.f == at.f ? o->v[i]->at : at, path, plen, h, inner);
        return;
    }
    if (o->t != V_OBJ) return;
    int n = 0;
    while (n < plen && path[n] != '.') n++;
    const char *rest = path + n + (n < plen);
    int rl = n < plen ? plen - n - 1 : 0, seen = 0;
    for (int i = 0; i < o->n; i++) {
        if (!(n == 1 && *path == '*') && !(strlen(o->k[i]) == (size_t)n && !memcmp(o->k[i], path, (size_t)n))) continue;
        if (absent(o->v[i])) continue;
        seen = 1;
        if (rl) h->parents++;
        find(o->v[i], o->kp[i], rest, rl, h, 1);
    }
    if (!seen && !(n == 1 && *path == '*')) add_hit(h, o->flags & VF_OPEN ? &UNKNOWN_V : NULL, at);
}
static void find_path(Value *o, const char *path, Hits *h) { h->n = h->parents = 0; find(o, o->at, path, (int)strlen(path), h, 0); }

static int value_in(const Value *v, const char *list, const Value **which) { /* 1 yes, 0 no, -1 cannot tell */
    if (v->t == V_LIST) {
        int r = v->flags & VF_OPEN ? -1 : 0;
        for (int i = 0; i < v->n; i++) { int k = value_in(v->v[i], list, which); if (k == 1) return 1; if (k < 0) r = -1; }
        return r;
    }
    if (!hcl_known(v)) return v->t == V_OBJ ? 0 : -1;
    if (!in_list(list, v->s)) return 0;
    *which = v;
    return 1;
}

static const char *SECRET_NAME = "(?i)(passw(or)?d|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|auth_?key|credential|connection_?string)";
static const char *NOT_SECRET = "(?i)(_arns?|_names?|_ids?|_key_id|_path|_file|_filename|_length|_policy|_version|_enabled|_type|_ttl|_days|_hours|_minutes|_url|_uri|_endpoint|_rotation|_count|_expir.*|"
                                "_expiration|_prefix|_suffix|_label|_labels|_tags|_description|_ref|_field|_header|_required|_duration|_validity.*|_lifetime|_store|_provider|_revocation|_window.*|"
                                "_parameters?|_actions?|_resources?|_use.*|_engine|_format|_key_spec|_algorithm|tokens|_support|_mode|_class|_group|_bucket|_role|_user|_username|_location|_alias|_map|_kms.*)$|"
                                "^(enable|enabled|require|required|min|max|minimum|maximum|use|manage|allow|has|is|create|generate|rotate|ignore|disable|skip|http|num|key|secretsmanager|description|reset|store|no)_|^(secret_?id|secrets?|tokens|secretsmanager)$";
static int secret_name(const char *s) { return matches(SECRET_NAME, s) && !matches(NOT_SECRET, s); }

static int net_open(const char *s) { /* a range covering all or most of the internet */
    const char *slash = strrchr(s, '/');
    if (!slash) return 0;
    int len = atoi(slash + 1);
    if (!sc_isdigit(slash[1])) return 0;
    if (strchr(s, ':')) return len <= 3;
    return sc_isdigit(*s) && len < 8;
}
static const Value *world(const Value *v) {
    if (!v) return NULL;
    if (v->t == V_LIST) { for (int i = 0; i < v->n; i++) { const Value *w = world(v->v[i]); if (w) return w; } return NULL; }
    if (v->t != V_STR || v->flags & VF_PART) return NULL;
    char *t = xstrdup(v->s); /* some module arguments take "a,b" */
    const Value *r = NULL;
    for (char *p = strtok(t, ", "); p; p = strtok(NULL, ", ")) if (net_open(p)) r = v;
    free(t);
    return r;
}

static Value *first(Value *o, const char *path) { static Hits h; find_path(o, path, &h); return h.n && h.h[0].v ? h.h[0].v : NULL; }
static const char *text(Value *o, const char *key) { Value *v = first(o, key); return v && v->s && (v->t == V_STR || v->t == V_BOOL || v->t == V_NUM) ? v->s : ""; }
static int is_true(Value *o, const char *path) { return !strcmp(text(o, path), "true"); }

#define EACH_RES(m, r) for (Mod *m = mods; m; m = m->next) for (Res *r = m->res; r < m->res + m->nres; r++)
static int configured(const char *type, const char *path, const char *want) { /* some resource of the type has the setting */
    EACH_RES(m, r)
        for (int i = 0; i < (strcmp(r->type, type) || r->data ? 0 : r->ninst); i++) if (!path || in_list(want, text(r->inst[i], path))) return 1;
    return 0;
}

static int condition(Value *o, const char *c, size_t n) {
    char *t = xstrndup(c, n), *eq = strchr(t, '=');
    int ok;
    if (*t == '@') {
        const char *url = text(o, "url");
        if (!strcmp(t, "@ebs")) ok = !configured("aws_ebs_encryption_by_default", NULL, NULL) || configured("aws_ebs_encryption_by_default", "enabled", "false");
        else if (!strcmp(t, "@imds")) ok = !configured("aws_ec2_instance_metadata_defaults", "http_tokens", "required");
        else if (!strcmp(t, "@ecr")) ok = !configured("aws_ecr_registry_scanning_configuration", NULL, NULL);
        else if (!strcmp(t, "@secretname")) { const char *nm = strrchr(text(o, "name"), '/'); ok = secret_name(nm ? nm + 1 : text(o, "name")); }
        else { /* @remotehttp: local test doubles are fine */
            Hits *h = xmalloc(sizeof *h);
            find_path(o, *url ? "url" : "endpoints.*", h);
            ok = 0;
            for (int i = 0; i < h->n; i++) if (h->h[i].v && h->h[i].v->s && !matches("^http://(localhost|127\\.|localstack|host\\.docker|169\\.254\\.|0\\.0\\.0\\.0|\\[::1)", h->h[i].v->s)) ok = 1;
            free(h);
        }
    } else {
        int neg = 0;
        if (eq) { *eq = 0; if (eq > t && eq[-1] == '!') { neg = 1; eq[-1] = 0; } }
        Hits *h = xmalloc(sizeof *h);
        find_path(o, *t == '!' ? t + 1 : t, h);
        int present = 0, in = 0;
        const Value *w;
        for (int i = 0; i < h->n; i++) { if (h->h[i].v && !empty(h->h[i].v)) present = 1; if (eq && h->h[i].v && value_in(h->h[i].v, eq + 1, &w) == 1) in = 1; }
        ok = *t == '!' ? !present : !eq ? present : neg ? !in : in;
        free(h);
    }
    free(t);
    return ok;
}
static int all_hold(Value *o, const char *when) {
    for (const char *p = when; p && *p;) { size_t n = strcspn(p, ";"); if (!condition(o, p, n)) return 0; p += n + (p[n] == ';'); }
    return 1;
}
static int any_holds(Value *o, const char *when) {
    for (const char *p = when; p && *p;) { size_t n = strcspn(p, ";"); if (condition(o, p, n)) return 1; p += n + (p[n] == ';'); }
    return 0;
}

/* ---------- table rules ---------- */

static char *setting(const char *path, int n, const char *what) { return xasprintf("%.*s %s", n, path, what); }

static void check_path(const Check *c, Who w, Value *o, const char *path, int plen) {
    static Hits h;
    h.n = h.parents = 0;
    find(o, o->at, path, plen, &h, 0);
    for (int i = 0; i < h.n; i++) {
        Value *v = h.h[i].v;
        Pos at = h.h[i].at;
        const Value *hit = NULL;
        if (!v || empty(v)) {
            int miss = c->op == O_BAD0 || c->op == O_OK0 || c->op == O_MIN0 || c->op == O_NEED || ((c->op == O_OK0P || c->op == O_NEEDP) && h.parents);
            if (!miss) continue;
            char *d = setting(path, plen, v ? "is empty" : "is not set");
            report(&c->r, w, at, NULL, 1, d);
            free(d);
            continue;
        }
        int bad = 0;
        switch (c->op) {
        case O_BAD: case O_BAD0: bad = value_in(v, c->arg, &hit) == 1; break;
        case O_OK: case O_OK0: case O_OK0P: bad = value_in(v, c->arg, &hit) == 0 && hcl_known(v); break;
        case O_HAS: bad = value_in(v, c->arg, &hit) == 0; break;
        case O_MIN: case O_MIN0: bad = hcl_known(v) && strtod(v->s, NULL) < strtod(c->arg, NULL); break;
        case O_MAX: bad = hcl_known(v) && strtod(v->s, NULL) > strtod(c->arg, NULL); break;
        case O_WORLD: bad = (hit = world(v)) != NULL; break;
        case O_RE:
            for (int k = 0; !bad && k < (v->t == V_LIST ? v->n : 1); k++) {
                Value *e = v->t == V_LIST ? v->v[k] : v;
                if (e->t == V_STR && matches(c->arg, e->s)) { bad = 1; hit = e; }
            }
            break;
        default: break;
        }
        if (!bad) continue;
        const Value *src = v->flags & VF_VIA || !hit ? v : hit;
        char *d = hit && hit != v && hit->s ? xasprintf("%.*s includes %s", plen, path, hit->s) : v->flags & VF_VIA && v->s ? xasprintf("%.*s is %s", plen, path, v->s) : NULL;
        /* inside a multi-line list or JSON, point at the item itself */
        if (hit && hit->at.f == at.f && !(v->flags & VF_VIA) && !(hit->flags & VF_VIA) && hit->at.line > at.line) at = hit->at;
        report(&c->r, w, at, src, 1, d);
        free(d);
    }
}

static void check_param(const Check *c, Who w, Value *o) {
    Hits *h = xmalloc(sizeof *h);
    find_path(o, "parameter", h);
    const char *eq = strchr(c->arg, '=');
    for (int i = 0; i < h->n; i++) {
        Value *p = h->h[i].v;
        for (int k = 0; p && p->t == V_LIST && k < p->n; k++) {
            const char *nm = text(p->v[k], "name");
            Pos at;
            Value *v = hcl_get(p->v[k], "value", &at);
            if (strlen(nm) == (size_t)(eq - c->arg) && sc_ieqn(nm, c->arg, strlen(nm)) && hcl_known(v) && in_list(eq + 1, v->s)) report(&c->r, w, at, v, 1, nm);
        }
    }
    free(h);
}

static void run_checks(const char *type, Who w, Value *o) {
    for (int i = 0; i < NCHECKS; i++) {
        const Check *c = &CHECKS[i];
        if (!in_list(c->type, type) || !all_hold(o, c->when)) continue;
        if (c->op == O_ALWAYS) { report(&c->r, w, w.head, NULL, 1, NULL); continue; }
        if (c->op == O_PARAM) { check_param(c, w, o); continue; }
        if (c->op == O_NEED && strchr(c->path, '|')) { /* alternatives: one is enough */
            int have = 0;
            for (const char *p = c->path; *p;) { size_t n = strcspn(p, "|"); have |= condition(o, p, n); p += n + (p[n] == '|'); }
            if (have) continue;
        }
        for (const char *p = c->path;;) {
            size_t n = strcspn(p, "|");
            check_path(c, w, o, p, (int)n);
            p += n;
            if (!*p || c->op == O_NEED) break;
            p++;
        }
    }
}

/* ---------- links between resources ---------- */

static int same_text(const Value *a, const Value *b) {
    if (!a || !b) return 0;
    if (a->t == V_STR && b->t == V_STR && !a->doc) return *a->s && !strcmp(a->s, b->s);
    if (a->t != V_UNKNOWN || b->t != V_UNKNOWN) return 0;
    for (const Ref *x = a->refs; x; x = x->next) for (const Ref *y = b->refs; y; y = y->next) if (!x->res && !y->res && x->mod == y->mod && !strcmp(x->text, y->text)) return 1;
    return 0;
}
static int points_at(const Value *v, const Res *r) {
    static const char *const NAMES[] = {"bucket", "name", "arn", "function_name", "cluster_identifier", "repository", "domain_name", NULL};
    if (!v) return 0;
    if (hcl_refs(v, r)) return 1;
    for (int i = 0; i < r->ninst; i++) for (int k = 0; NAMES[k]; k++) if (same_text(v, hcl_get(r->inst[i], NAMES[k], NULL))) return 1;
    return 0;
}
/* Next resource of `type` whose `link` points at r; start with prev = NULL. */
static Res *partner(const Res *r, const char *type, const char *link, Res *prev, Value **inst) {
    int go = !prev;
    EACH_RES(m, p) {
        if (!go) { go = p == prev; continue; }
        if (p->data || strcmp(p->type, type)) continue;
        for (int i = 0; i < p->ninst; i++) if (points_at(hcl_get(p->inst[i], link, NULL), r)) { *inst = p->inst[i]; return p; }
    }
    return NULL;
}

/* ---------- policies ---------- */

typedef struct { Value *v[400]; int n, open; } Strs;
static void strings(Value *v, Strs *s) {
    if (!v) return;
    if (v->t == V_LIST) { if (v->flags & VF_OPEN) s->open = 1; for (int i = 0; i < v->n; i++) strings(v->v[i], s); }
    else if (v->t == V_STR && s->n < 400) s->v[s->n++] = v;
    else s->open = 1;
}
static Value *iget(Value *o, const char *key, Pos *at) { /* policy element names are not case-sensitive */
    for (int i = 0; o && o->t == V_OBJ && i < o->n; i++) if (sc_ieq(o->k[i], key) && !absent(o->v[i])) { if (at) *at = o->kp[i]; return o->v[i]; }
    return NULL;
}
static int statements(Value *doc, Value *st[256]) {
    Value *d = hcl_doc(doc), *s = iget(d, "Statement", NULL);
    int n = 0;
    if (!s) return 0;
    if (s->t == V_OBJ) st[n++] = s;
    for (int i = 0; s->t == V_LIST && i < s->n && n < 256; i++) if (s->v[i]->t == V_OBJ) st[n++] = s->v[i];
    return n;
}
static int written(Value *st, const char *key, Pos *at) { /* present with a value we can see */
    Strs s = {0};
    Value *v = iget(st, key, at);
    if (v && v->t == V_OBJ) return v->n > 0;
    strings(v, &s);
    return s.n > 0;
}
static int allows(Value *st) { Value *e = iget(st, "Effect", NULL); return e && e->s && sc_ieq(e->s, "Allow"); }

/* 1: the condition narrows who can use the statement, 0: it does not, -1: cannot tell */
static int restricts(Value *c) {
    static const char *const KEYS = "aws:SourceArn|aws:SourceAccount|aws:SourceOwner|aws:SourceOrgID|aws:SourceOrgPaths|aws:SourceVpc|aws:SourceVpce|aws:VpcSourceIp|aws:SourceIp|aws:PrincipalOrgID|aws:PrincipalOrgPaths|"
                                    "aws:PrincipalAccount|aws:PrincipalArn|aws:userid|aws:username|kms:CallerAccount|kms:ViaService|kms:GrantIsForAWSResource|elasticfilesystem:AccessedViaMountTarget|sns:Endpoint|"
                                    "lambda:EventSourceToken|s3:DataAccessPointAccount|s3:DataAccessPointArn|aws:PrincipalIsAWSService|aws:CalledVia|aws:ResourceOrgID|aws:SourceVpcArn|aws:SourceVpcAccount";
    if (!c) return 0;
    if (c->t != V_OBJ) return -1;
    int r = c->flags & VF_OPEN ? -1 : 0;
    for (int i = 0; i < c->n; i++) {
        const char *op = c->k[i];
        if (matches("(?i)not|ifexists|forallvalues|^null$", op)) continue;
        for (int k = 0; c->v[i]->t == V_OBJ && k < c->v[i]->n; k++) {
            const char *key = c->v[i]->k[k];
            if (!in_list(KEYS, key) && !sc_starts(key, "aws:PrincipalTag/") && !matches("(?i):(sub|aud)$", key)) continue;
            Strs s = {0};
            strings(c->v[i]->v[k], &s);
            int loose = 0;
            for (int q = 0; q < s.n; q++) if (!strcmp(s.v[q]->s, "*") || net_open(s.v[q]->s) || !strcmp(s.v[q]->s, "arn:aws:*")) loose = 1;
            if (!loose) return 1;
        }
    }
    return r;
}

/* The resource part of an ARN, after a type such as role/, is a bare wildcard. */
static int broad(const char *s) {
    if (!strcmp(s, "*")) return 1;
    if (!sc_starts(s, "arn:")) return 0;
    int c = 0;
    for (; *s && c < 5; s++) c += *s == ':';
    if (c < 5) return *s == '*' || s[-1] == '*';
    size_t w = strspn(s, "abcdefghijklmnopqrstuvwxyz-");
    if (s[w] == '/' || s[w] == ':') s += w + 1;
    return !strcmp(s, "*") || !strcmp(s, "*/*") || !strcmp(s, "*:*");
}

static const char *const ESCALATE[] = {
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup", "iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:DeleteRolePermissionsBoundary",
    "iam:PutRolePermissionsBoundary", "sts:AssumeRole", "lambda:UpdateFunctionCode", "ssm:SendCommand", "ssm:StartSession", "ec2-instance-connect:SendSSHPublicKey", "glue:UpdateDevEndpoint", "kms:PutKeyPolicy", NULL};
static const char *const READS[] = {"s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "kms:Decrypt", "dynamodb:Scan", "rds-data:ExecuteStatement", "ec2:GetPasswordData",
                                    "rds:DownloadDBLogFilePortion", "lambda:GetFunction", "sqs:ReceiveMessage", "kinesis:GetRecords", NULL};

/* Permissions policy: what the holder may do. Marks the owner when it amounts to administrator. */
static void identity_policy(Res *r, Who w, Value *doc, Pos at, int likely) {
    static const Rule ADMIN = R("TF-IAM-ADMIN", 250, SEV_CRITICAL, "Policy allows every action on every resource", "List only the actions and resources that are needed.");
    static const Rule NOTACT = R("TF-IAM-NOTACTION", 250, SEV_HIGH, "Allow with NotAction grants almost everything", "Use Action with an explicit list.");
    static const Rule NOTRES = R("TF-IAM-NOTRESOURCE", 250, SEV_MEDIUM, "Allow with NotResource covers every other resource", "Use Resource with an explicit list.");
    static const Rule PRIVESC = R("TF-IAM-PRIVESC", 269, SEV_HIGH, "Policy lets its holder gain more privileges", "Limit these actions to specific resources, and add a condition such as iam:PassedToService.");
    static const Rule DATA = R("TF-IAM-DATA", 732, SEV_MEDIUM, "Policy can read sensitive data everywhere", "Limit these actions to the ARNs that are needed.");
    static const Rule WILD = R("TF-IAM-WILDCARD", 250, SEV_MEDIUM, "Policy allows every action of a service", "List only the actions that are needed.");
    Value *st[256];
    int n = statements(doc, st);
    for (int i = 0; i < n; i++) {
        if (!allows(st[i])) continue;
        Pos ap = at, rp = at;
        Value *act = iget(st[i], "Action", &ap), *res = iget(st[i], "Resource", &rp), *cond = iget(st[i], "Condition", NULL);
        Strs a = {0}, rs = {0};
        strings(act, &a);
        strings(res, &rs);
        int wide = 0;
        for (int k = 0; k < rs.n; k++) wide |= broad(rs.v[k]->s);
        Pos na;
        if (written(st[i], "NotAction", &na) && wide) { report(&NOTACT, w, na, NULL, likely, NULL); if (r) r->marks |= M_ADMIN; continue; }
        if (written(st[i], "NotResource", &na)) { report(&NOTRES, w, na, NULL, likely, NULL); wide = 1; }
        Buf esc = {0}, data = {0}, svc = {0};
        int all = 0;
        for (int k = 0; k < a.n; k++) {
            const char *p = a.v[k]->s;
            if (!strcmp(p, "*") || !strcmp(p, "*:*")) all = 1;
            else if (sc_ends(p, ":*")) buf_printf(&svc, "%s%s", svc.n ? ", " : "", p);
        }
        if (all && wide) {
            Rule adm = ADMIN;
            if (cond) adm.sev = SEV_HIGH;
            report(&adm, w, ap, NULL, likely, cond ? "limited only by a condition" : NULL);
            if (r) r->marks |= M_ADMIN;
            continue;
        }
        if (all) { report(&WILD, w, ap, NULL, likely, "* on specific resources"); continue; }
        if (wide) {
            int shown = 0;
            for (int e = 0; ESCALATE[e]; e++) {
                if (cond && (!strcmp(ESCALATE[e], "iam:PassRole") || !strcmp(ESCALATE[e], "sts:AssumeRole") || !strcmp(ESCALATE[e], "ssm:SendCommand") || !strcmp(ESCALATE[e], "ssm:StartSession"))) continue;
                for (int k = 0; k < a.n; k++) if (glob(a.v[k]->s, ESCALATE[e])) { if (shown++ < 4) buf_printf(&esc, "%s%s", esc.n ? ", " : "", ESCALATE[e]); break; }
                if (!strcmp(ESCALATE[e], "iam:PutRolePolicy") || !strcmp(ESCALATE[e], "iam:AttachRolePolicy"))
                    for (int k = 0; r && !cond && k < a.n; k++) if (glob(a.v[k]->s, ESCALATE[e])) r->marks |= M_ADMIN;
            }
            for (int e = 0; !cond && READS[e]; e++) for (int k = 0; k < a.n; k++) if (glob(a.v[k]->s, READS[e])) { buf_printf(&data, "%s%s", data.n ? ", " : "", READS[e]); break; }
            if (shown > 4) buf_printf(&esc, " and %d more", shown - 4);
            if (esc.n) report(&PRIVESC, w, ap, NULL, likely, esc.p);
            if (svc.n) report(&WILD, w, ap, NULL, likely, svc.p);
            else if (data.n) report(&DATA, w, ap, NULL, likely, data.p);
        } else if (svc.n && sc_memmem(svc.p, svc.n, "iam:*", 5)) report(&WILD, w, ap, NULL, likely, svc.p);
        buf_free(&esc); buf_free(&data); buf_free(&svc);
    }
}

typedef struct { Strs aws, service, federated; int star, open; Pos at; } Who2;
static void principals(Value *st, Who2 *p) {
    memset(p, 0, sizeof *p);
    Value *v = iget(st, "Principal", &p->at);
    if (!v) return;
    if (v->t == V_STR) { p->star = !strcmp(v->s, "*"); return; }
    if (v->t != V_OBJ) { p->open = 1; return; }
    for (int i = 0; i < v->n; i++) {
        if (sc_ieq(v->k[i], "AWS")) strings(v->v[i], &p->aws);
        else if (sc_ieq(v->k[i], "Service")) strings(v->v[i], &p->service);
        else if (sc_ieq(v->k[i], "Federated")) strings(v->v[i], &p->federated);
        else if (!strcmp(v->k[i], "*")) p->star = 1;
    }
    for (int i = 0; i < p->aws.n; i++) if (!strcmp(p->aws.v[i]->s, "*") || sc_starts(p->aws.v[i]->s, "arn:aws:iam::*:")) p->star = 1;
}

/* Trust policy of a role: who may become it. */
static void trust_policy(Res *r, Value *doc) {
    static const Rule ANY = R("TF-TRUST-ANYONE", 284, SEV_CRITICAL, "Anyone with an AWS account can assume the role", "Name the principals that may assume it.");
    static const Rule OIDC = R("TF-TRUST-OIDC", 284, SEV_CRITICAL, "Role can be assumed from any repository or tenant of the identity provider", "Add a condition on the provider's sub claim naming your repository and branch.");
    static const Rule OIDC_WIDE = R("TF-TRUST-OIDC-WIDE", 284, SEV_MEDIUM, "Role can be assumed from many repositories or branches", "Name the exact repository and branch or environment in the sub condition.");
    static const Rule EXT = R("TF-TRUST-EXTERNAL", 441, SEV_MEDIUM, "Another account can assume the role without an external ID", "Require sts:ExternalId for third parties, or name the exact role.");
    Who w = who_res(r);
    Value *st[256];
    int n = statements(doc, st);
    for (int i = 0; i < n; i++) {
        if (!allows(st[i])) continue;
        Who2 *p = xmalloc(sizeof *p);
        principals(st[i], p);
        Pos cp = p->at;
        Value *cond = iget(st[i], "Condition", &cp);
        int lim = restricts(cond);
        if (p->star && lim != 1) {
            int ext = 0;
            for (int k = 0; cond && cond->t == V_OBJ && k < cond->n; k++) ext |= iget(cond->v[k], "sts:ExternalId", NULL) != NULL;
            Rule any = ANY;
            if (ext) any.sev = SEV_HIGH;
            report(&any, w, p->at, NULL, lim == 0, ext ? "only the external ID protects it" : NULL);
        }
        for (int k = 0; !p->star && !cond && k < p->aws.n; k++) {
            const char *s = p->aws.v[k]->s;
            if (!(p->aws.v[k]->flags & VF_PART) && (matches("^\\d{12}$", s) || matches("^arn:aws[a-z-]*:iam::\\d{12}:root$", s))) report(&EXT, w, p->aws.v[k]->at.f == p->at.f ? p->aws.v[k]->at : p->at, NULL, 0, s);
        }
        int web = 0;
        Strs acts = {0};
        strings(iget(st[i], "Action", NULL), &acts);
        for (int k = 0; k < acts.n; k++) web |= glob(acts.v[k]->s, "sts:AssumeRoleWithWebIdentity");
        for (int k = 0; web && k < p->federated.n; k++) {
            const char *f = p->federated.v[k]->s;
            int found = 0, open = cond && (cond->t != V_OBJ || cond->flags & VF_OPEN), shared = matches("(?i)githubusercontent|github|gitlab|app\\.terraform\\.io|bitbucket|circleci|buildkite|oidc", f);
            for (int q = 0; cond && cond->t == V_OBJ && q < cond->n; q++) {
                Value *in = cond->v[q];
                for (int z = 0; in->t == V_OBJ && z < in->n; z++) {
                    const char *key = in->k[z];
                    if (strstr(key, "amazonaws.com") || sc_ends(key, ":job_workflow_ref") || sc_ends(key, ":repository") || sc_ends(key, ":repository_owner")) found = 1;
                    if (!sc_ends(key, ":sub")) continue;
                    found = 1;
                    Strs subs = {0};
                    strings(in->v[z], &subs);
                    for (int y = 0; y < subs.n; y++) {
                        const char *s = subs.v[y]->s;
                        Pos at = subs.v[y]->at.f == in->kp[z].f && !(subs.v[y]->flags & VF_VIA) ? subs.v[y]->at : in->kp[z];
                        if (sc_starts(cond->k[q], "StringEquals")) continue; /* wildcards are literal there */
                        if (matches("^\\*$|^(repo|project_path|organization):\\*|^repo:[^/$]*\\*[^/]*/|^\\*:", s)) report(&OIDC, w, at, NULL, 1, s);
                        else if (matches("^repo:[^/]+/\\*|^repo:[^:]+:\\*$|^project_path:[^/]+/\\*", s)) report(&OIDC_WIDE, w, at, NULL, 0, s);
                    }
                }
            }
            if (!found && !open && !strstr(f, "cognito-identity") && !strstr(f, "saml-provider")) report(&OIDC, w, p->at, NULL, shared, "no condition on the sub claim");
        }
        free(p);
    }
}

static int read_only(const Strs *a) {
    if (a->open || !a->n) return 0;
    for (int i = 0; i < a->n; i++) { const char *c = strchr(a->v[i]->s, ':'); if (!c || !matches("^:(Get|List|Describe|Head|BatchGet|Receive|Consume|ES?HttpGet|Lookup|Query|Scan|BatchCheck|GetDownload)", c)) return 0; }
    return 1;
}

/* Policy attached to a resource: who may use it. cap limits the severity where public use is common. */
static void resource_policy(Res *r, Value *doc, Pos at, int cap, const char *detail) {
    static const Rule WRITE = R("TF-POLICY-PUBLIC", 732, SEV_CRITICAL, "Resource policy lets anyone act on it", "Name the principals, or add a condition on the account or organization.");
    static const Rule READ = R("TF-POLICY-PUBLIC", 732, SEV_HIGH, "Resource policy lets anyone read from it", "Name the principals, or add a condition on the account or organization.");
    static const Rule NOTP = R("TF-POLICY-NOTPRINCIPAL", 732, SEV_HIGH, "Allow with NotPrincipal covers everyone else, including strangers", "Use Principal with an explicit list.");
    static const Rule DEPUTY = R("TF-POLICY-DEPUTY", 441, SEV_LOW, "AWS service can be made to act here for another account", "Add an aws:SourceArn or aws:SourceAccount condition.");
    Who w = who_res(r);
    Value *st[256];
    int n = statements(doc, st);
    for (int i = 0; i < n; i++) {
        if (!allows(st[i])) continue;
        Pos np;
        Value *cond = iget(st[i], "Condition", NULL);
        int lim = restricts(cond);
        Strs a = {0};
        strings(iget(st[i], "Action", NULL), &a);
        if (written(st[i], "NotPrincipal", &np)) report(&NOTP, w, np, NULL, 1, NULL);
        Who2 *p = xmalloc(sizeof *p);
        principals(st[i], p);
        if (!p->at.f) p->at = at;
        if (p->star && lim != 1) {
            Rule pub = read_only(&a) ? READ : WRITE;
            if (cap && pub.sev > cap) pub.sev = cap;
            char *acts = a.n ? xasprintf("%s%s%s%s", a.v[0]->s, a.n > 1 ? " and more" : "", detail ? ", " : "", detail ? detail : "") : NULL;
            report(&pub, w, p->at, NULL, lim == 0, acts);
            free(acts);
        }
        for (int k = 0; !cond && k < p->service.n; k++)
            if (in_list("sns.amazonaws.com|s3.amazonaws.com|events.amazonaws.com|cloudtrail.amazonaws.com|config.amazonaws.com|ses.amazonaws.com|apigateway.amazonaws.com|delivery.logs.amazonaws.com|serverlessrepo.amazonaws.com", p->service.v[k]->s) &&
                !strstr(r->type, "kms")) { report(&DEPUTY, w, p->at, NULL, 1, p->service.v[k]->s); break; }
        free(p);
    }
}

static int denies_http(Value *doc) {
    Value *st[256];
    int n = statements(doc, st);
    for (int i = 0; i < n; i++) {
        Value *e = iget(st[i], "Effect", NULL), *c = iget(st[i], "Condition", NULL);
        if (!e || !e->s || !sc_ieq(e->s, "Deny") || !c || c->t != V_OBJ) continue;
        for (int k = 0; k < c->n; k++) if (iget(c->v[k], "aws:SecureTransport", NULL) || iget(c->v[k], "s3:TlsVersion", NULL)) return 1;
    }
    return 0;
}

static const struct { const char *type, *path; } IDENTITY[] = {
    {"aws_iam_policy|aws_iam_role_policy|aws_iam_user_policy|aws_iam_group_policy|aws_iot_policy", "policy"}, {"aws_iam_role", "inline_policy.policy"}, {"aws_ssoadmin_permission_set_inline_policy", "inline_policy"}};
static const struct { const char *type, *path; int cap; } RESOURCE[] = {
    {"aws_s3_bucket|aws_s3_bucket_policy|aws_s3_access_point|aws_s3control_access_point_policy|aws_sqs_queue|aws_sqs_queue_policy|aws_sns_topic|aws_sns_topic_policy|aws_kms_key|aws_kms_key_policy|aws_kms_external_key|"
     "aws_kms_replica_key|aws_ecr_repository_policy|aws_ecr_registry_policy|aws_secretsmanager_secret|aws_secretsmanager_secret_policy|aws_efs_file_system_policy|aws_backup_vault_policy|aws_cloudwatch_event_bus_policy|"
     "aws_glue_resource_policy|aws_media_store_container_policy|aws_msk_cluster_policy|aws_ses_identity_policy|aws_sesv2_email_identity_policy|aws_schemas_registry_policy|aws_acmpca_policy|aws_vpclattice_auth_policy|"
     "aws_oam_sink_policy|aws_s3tables_table_bucket_policy|aws_s3tables_table_policy", "policy", 0},
    {"aws_dynamodb_resource_policy|aws_kinesis_resource_policy|aws_redshift_resource_policy|aws_vpclattice_resource_policy|aws_dynamodb_table", "policy|resource_policy", 0},
    {"aws_elasticsearch_domain|aws_opensearch_domain|aws_elasticsearch_domain_policy|aws_opensearch_domain_policy", "access_policies", 0},
    {"aws_glacier_vault", "access_policy", 0}, {"aws_cloudwatch_log_resource_policy", "policy_document", 0},
    {"aws_codeartifact_domain_permissions_policy|aws_codeartifact_repository_permissions_policy", "policy_document", 0},
    {"aws_api_gateway_rest_api|aws_api_gateway_rest_api_policy", "policy", SEV_LOW}};

static void mark_used(const Value *v) { for (const Ref *k = v ? v->refs : NULL; k; k = k->next) if (k->res) k->res->marks |= M_USED; }

static void policies(Res *r) {
    Hits *h = xmalloc(sizeof *h);
    for (int i = 0; i < r->ninst; i++) {
        Value *o = r->inst[i];
        for (size_t k = 0; k < sizeof IDENTITY / sizeof *IDENTITY; k++) {
            if (!in_list(IDENTITY[k].type, r->type)) continue;
            find_path(o, IDENTITY[k].path, h);
            for (int q = 0; q < h->n; q++) if (h->h[q].v) { mark_used(h->h[q].v); identity_policy(r, who_res(r), h->h[q].v, h->h[q].at, 1); }
        }
        for (size_t k = 0; k < sizeof RESOURCE / sizeof *RESOURCE; k++) {
            if (!in_list(RESOURCE[k].type, r->type)) continue;
            for (const char *p = RESOURCE[k].path; *p;) {
                size_t n = strcspn(p, "|");
                h->n = h->parents = 0;
                find(o, o->at, p, (int)n, h, 0);
                for (int q = 0; q < h->n; q++) if (h->h[q].v) {
                    int cap = RESOURCE[k].cap;
                    const char *why = NULL;
                    if (hcl_get(o, "vpc_options", NULL)) { cap = SEV_MEDIUM; why = "reachable only inside the VPC"; }
                    if (!strcmp(r->type, "aws_s3_bucket_policy") || !strcmp(r->type, "aws_s3_bucket"))
                        EACH_RES(bm, b) { /* a blocked public policy is refused by S3, but one flag away from working */
                            Value *pab;
                            if (strcmp(b->type, "aws_s3_bucket") || b->data || !(b == r || points_at(hcl_get(o, "bucket", NULL), b))) continue;
                            if (partner(b, "aws_s3_bucket_public_access_block", "bucket", NULL, &pab) && is_true(pab, "block_public_policy") && is_true(pab, "restrict_public_buckets")) { cap = SEV_MEDIUM; why = "held back only by the public access block"; }
                        }
                    mark_used(h->h[q].v);
                    resource_policy(r, h->h[q].v, h->h[q].at, cap, why);
                }
                p += n + (p[n] == '|');
            }
        }
        if (!strcmp(r->type, "aws_iam_role")) { Value *t = hcl_get(o, "assume_role_policy", NULL); if (t) { mark_used(t); trust_policy(r, t); } }
    }
    free(h);
}

/* ---------- network exposure ---------- */

static const struct { int port; const char *name; } PORTS[] = {
    {22, "SSH"}, {3389, "RDP"}, {23, "Telnet"}, {21, "FTP"}, {135, "RPC"}, {139, "NetBIOS"}, {445, "SMB"}, {5900, "VNC"}, {5985, "WinRM"}, {5986, "WinRM"}, {3306, "MySQL"}, {5432, "PostgreSQL"}, {1433, "SQL Server"},
    {1521, "Oracle"}, {2483, "Oracle"}, {1434, "SQL Server"}, {20, "FTP"}, {88, "Kerberos"}, {7199, "Cassandra"}, {9160, "Cassandra"}, {27017, "MongoDB"}, {27018, "MongoDB"}, {6379, "Redis"}, {11211, "Memcached"}, {9200, "Elasticsearch"}, {9300, "Elasticsearch"}, {5601, "Kibana"}, {5439, "Redshift"}, {9042, "Cassandra"},
    {2375, "Docker"}, {2376, "Docker"}, {2379, "etcd"}, {6443, "Kubernetes"}, {10250, "kubelet"}, {9092, "Kafka"}, {2181, "ZooKeeper"}, {5672, "RabbitMQ"}, {15672, "RabbitMQ"}, {2049, "NFS"}, {111, "RPC"},
    {389, "LDAP"}, {636, "LDAPS"}, {8020, "Hadoop"}, {50070, "Hadoop"}, {8088, "Hadoop"}, {4333, "mSQL"}, {5500, "VNC"}, {25, "SMTP"}, {161, "SNMP"}, {873, "rsync"}, {8500, "Consul"}, {8200, "Vault"}, {9090, "Prometheus"}, {4444, "Selenium"}};

/* Judges an inbound rule open to the internet; returns the marks for its security group. */
static int open_rule(Who w, Value *rule, const char *const cidr[], const char *proto_key) {
    static const Rule ALL = R("TF-SG-OPEN-ALL", 284, SEV_CRITICAL, "Every port is open to the internet", "Allow only the needed ports from known networks.");
    static const Rule ADMIN = R("TF-SG-OPEN", 284, SEV_HIGH, "Sensitive port open to the internet", "Allow it only from known networks, or use Session Manager or a VPN.");
    static const Rule OTHER = R("TF-SG-OPEN-PORT", 284, SEV_MEDIUM, "Port open to the internet", "Allow it only from known networks unless the service is public.");
    const Value *hit = NULL, *whole = NULL;
    Pos at = rule->at;
    for (int i = 0; cidr[i] && !hit; i++) { Pos p; Value *v = hcl_get(rule, cidr[i], &p); if ((hit = world(v))) { at = p; whole = v; } }
    if (!hit) return 0;
    if (!(whole->flags & VF_VIA)) whole = hit;
    const char *proto = text(rule, proto_key);
    Value *fv = hcl_get(rule, "from_port", NULL), *tv = hcl_get(rule, "to_port", NULL);
    int known = fv && tv && hcl_known(fv) && hcl_known(tv), from = known ? atoi(fv->s) : -1, to = known ? atoi(tv->s) : -1;
    if (in_list("icmp|icmpv6|1|58", proto)) return 0;
    if (in_list("-1|all", proto) || (known && (from <= 1 && to >= 65000)) || (known && from == -1)) {
        report(&ALL, w, at, whole, 1, hit->s);
        return M_OPEN;
    }
    if (!known) { if (fv || tv) { char *d = xasprintf("%s to a port that is not known here", hit->s); report(&OTHER, w, at, whole, 0, d); free(d); } return 0; }
    Buf b = {0};
    int n = 0;
    for (size_t i = 0; i < sizeof PORTS / sizeof *PORTS; i++) if (PORTS[i].port >= from && PORTS[i].port <= to && n++ < 4) buf_printf(&b, "%s%d %s", b.n ? ", " : "", PORTS[i].port, PORTS[i].name);
    int marks = n ? M_OPEN : M_WEB;
    if (n) { if (n > 4) buf_printf(&b, " and %d more", n - 4); buf_printf(&b, " from %s", hit->s); report(&ADMIN, w, at, whole, 1, b.p); }
    else if (!((from == 80 || from == 443) && to == from)) { buf_printf(&b, from == to ? "%d from %s" : "%d", from, hit->s); if (from != to) buf_printf(&b, "-%d from %s", to, hit->s); report(&OTHER, w, at, whole, 1, b.p); marks = M_OPEN; }
    buf_free(&b);
    return marks;
}

static void each_block(Value *o, const char *key, void (*fn)(Res *, Value *, void *), Res *r, void *ud) {
    Value *l = hcl_get(o, key, NULL);
    if (l && l->t == V_OBJ) fn(r, l, ud);
    for (int i = 0; l && l->t == V_LIST && i < l->n; i++) if (l->v[i]->t == V_OBJ) fn(r, l->v[i], ud);
}
static const char *const CIDR_OLD[] = {"cidr_blocks", "ipv6_cidr_blocks", NULL}, *const CIDR_NEW[] = {"cidr_ipv4", "cidr_ipv6", NULL};

static void sg_ingress(Res *r, Value *b, void *ud) { (void)ud; r->marks |= open_rule(who_res(r), b, CIDR_OLD, "protocol"); }
static void sg_egress(Res *r, Value *b, void *ud) {
    static const Rule EG = R("TF-SG-EGRESS", 923, SEV_LOW, "Outbound traffic is not restricted", "Allow only the destinations that are needed, to slow down data theft.");
    (void)ud;
    Pos at = b->at;
    const Value *v = NULL;
    for (int i = 0; i < 2 && !v; i++) v = world(hcl_get(b, CIDR_OLD[i], &at));
    for (int i = 0; i < 2 && !v; i++) v = world(hcl_get(b, CIDR_NEW[i], &at));
    if (v && (in_list("-1|all", text(b, "protocol")) || in_list("-1|all", text(b, "ip_protocol")))) report(&EG, who_res(r), at, NULL, 1, NULL);
}
static void acl_ingress(Res *r, Value *b, void *ud) {
    static const Rule ACL = R("TF-NACL-OPEN", 284, SEV_LOW, "Network ACL admits administration ports from the internet", "Deny ports 22 and 3389 from outside.");
    (void)ud;
    const char *act = text(b, "action");
    Pos at = b->at;
    const Value *v = world(hcl_get(b, "cidr_block", &at));
    if (!v) v = world(hcl_get(b, "ipv6_cidr_block", &at));
    if (!v || !(sc_ieq(act, "allow") || sc_ieq(text(b, "rule_action"), "allow"))) return;
    int from = atoi(text(b, "from_port")), to = atoi(text(b, "to_port")), all = in_list("-1|all", text(b, "protocol"));
    if (all || (from <= 22 && to >= 22) || (from <= 3389 && to >= 3389)) report(&ACL, who_res(r), at, NULL, 1, NULL);
}

static void network(Res *r) {
    static const Rule DEF = R("TF-SG-DEFAULT", 1188, SEV_LOW, "Default security group allows traffic", "Leave it without rules so nothing depends on it.");
    for (int i = 0; i < r->ninst; i++) {
        Value *o = r->inst[i];
        if (!strcmp(r->type, "aws_security_group") || !strcmp(r->type, "aws_default_security_group")) {
            each_block(o, "ingress", sg_ingress, r, NULL);
            each_block(o, "egress", sg_egress, r, NULL);
            if (*(r->type + 4) == 'd' && (hcl_get(o, "ingress", NULL) || hcl_get(o, "egress", NULL))) report(&DEF, who_res(r), r->b->at, NULL, 1, NULL);
        }
        int old = !strcmp(r->type, "aws_security_group_rule"), new = !strcmp(r->type, "aws_vpc_security_group_ingress_rule"), marks = 0;
        if (old && !strcmp(text(o, "type"), "ingress")) marks = open_rule(who_res(r), o, CIDR_OLD, "protocol");
        if (new) marks = open_rule(who_res(r), o, CIDR_NEW, "ip_protocol");
        if ((old && !strcmp(text(o, "type"), "egress")) || !strcmp(r->type, "aws_vpc_security_group_egress_rule")) sg_egress(r, o, NULL);
        if (marks) for (const Ref *k = hcl_get(o, "security_group_id", NULL) ? hcl_get(o, "security_group_id", NULL)->refs : NULL; k; k = k->next) if (k->res) k->res->marks |= marks;
        if (!strcmp(r->type, "aws_network_acl")) each_block(o, "ingress", acl_ingress, r, NULL);
        if (!strcmp(r->type, "aws_network_acl_rule") && !is_true(o, "egress")) acl_ingress(r, o, NULL);
    }
}

/* Marks of every security group the value mentions. */
static int group_marks(const Value *v) {
    int m = 0;
    if (!v) return 0;
    for (const Ref *k = v->refs; k; k = k->next) if (k->res && strstr(k->res->type, "security_group")) m |= k->res->marks;
    for (int i = 0; i < v->n; i++) m |= group_marks(v->v[i]);
    return m;
}
static int on_public_subnet(const Value *v) {
    if (!v) return 0;
    for (const Ref *k = v->refs; k; k = k->next) for (int i = 0; k->res && i < k->res->ninst; i++) if (is_true(k->res->inst[i], "map_public_ip_on_launch")) return 1;
    return 0;
}
static int role_admin(const Value *v, int depth) { /* follows instance profile -> role */
    for (const Ref *k = v ? v->refs : NULL; k && depth < 3; k = k->next) {
        if (!k->res) continue;
        if (k->res->marks & M_ADMIN && !strcmp(k->res->type, "aws_iam_role")) return 1;
        if (!strcmp(k->res->type, "aws_iam_instance_profile")) for (int i = 0; i < k->res->ninst; i++) if (role_admin(hcl_get(k->res->inst[i], "role", NULL), depth + 1)) return 1;
    }
    return 0;
}

/* Administrator rights travel from policies to the roles that hold them. */
static void spread_admin(void) {
    EACH_RES(m, r)
        for (int i = 0; i < r->ninst; i++) {
            Value *role = hcl_get(r->inst[i], "role", NULL), *arn = hcl_get(r->inst[i], "policy_arn", NULL);
            int adm = 0;
            if (!strcmp(r->type, "aws_iam_role_policy")) adm = r->marks & M_ADMIN;
            else if (!strcmp(r->type, "aws_iam_role_policy_attachment") && arn) {
                adm = arn->s && matches(":policy/(AdministratorAccess|IAMFullAccess)$", arn->s);
                for (const Ref *k = arn->refs; k; k = k->next) adm |= k->res && k->res->marks & M_ADMIN && !strcmp(k->res->type, "aws_iam_policy");
            } else continue;
            if (adm) EACH_RES(m2, t) if (!t->data && !strcmp(t->type, "aws_iam_role") && points_at(role, t)) t->marks |= M_ADMIN;
        }
}

static void exposure(Res *r) {
    static const Rule HOST = R("TF-EXPOSED-HOST", 668, SEV_HIGH, "Instance is reachable from the internet on sensitive ports", "Remove the public address or close the security group.");
    static const Rule STEAL = R("TF-EXPOSED-CREDENTIALS", 918, SEV_HIGH, "Internet-facing instance leaks its role credentials to request forgery", "Set http_tokens = \"required\".");
    static const Rule TAKE = R("TF-EXPOSED-ADMIN", 250, SEV_CRITICAL, "Internet-facing compute holds administrator rights", "Replace the role's permissions with the few it needs.");
    static const Rule DB = R("TF-DB-PUBLIC", 668, SEV_HIGH, "Database has a public address", "Set publicly_accessible to false and keep it in private subnets.");
    static const Rule EKS = R("TF-EKS-PUBLIC", 668, SEV_HIGH, "Kubernetes API is open to the internet", "Set public_access_cidrs to known networks, or turn endpoint_public_access off.");
    static const Rule INVOKE = R("TF-LAMBDA-INVOKE", 732, SEV_HIGH, "Anyone can invoke the function", "Set principal to the caller, and source_arn or source_account.");
    static const Rule DEPUTY = R("TF-LAMBDA-DEPUTY", 441, SEV_MEDIUM, "Any account can trigger the function through this service", "Set source_arn or source_account.");
    static const Rule BUS = R("TF-EVENTS-PUBLIC", 732, SEV_HIGH, "Anyone can send events to the bus", "Name the account, or add a condition on the organization.");
    static const Rule OAC = R("TF-CDN-S3", 668, SEV_MEDIUM, "CloudFront reads the bucket without an identity, so the bucket must be public", "Use an origin access control.");
    static const Rule TLSRULE = R("TF-S3-TLS", 319, SEV_LOW, "Bucket policy does not refuse plain HTTP", "Deny requests where aws:SecureTransport is false.");
    static const Rule PAB = R("TF-S3-NO-BLOCK", 732, SEV_MEDIUM, "Bucket has no public access block", "Add aws_s3_bucket_public_access_block with all four options true.");
    if (r->data) return;
    Who w = who_res(r);
    for (int i = 0; i < r->ninst; i++) {
        Value *o = r->inst[i], *v, *mate;
        Pos at;
        if (!strcmp(r->type, "aws_instance")) {
            int pub = is_true(o, "associate_public_ip_address") || partner(r, "aws_eip", "instance", NULL, &mate) || partner(r, "aws_eip_association", "instance_id", NULL, &mate) ||
                      (!hcl_get(o, "associate_public_ip_address", NULL) && on_public_subnet(hcl_get(o, "subnet_id", NULL)));
            int g = group_marks(hcl_get(o, "vpc_security_group_ids", NULL)) | group_marks(hcl_get(o, "security_groups", NULL));
            Value *tok = first(o, "metadata_options.http_tokens"), *prof = hcl_get(o, "iam_instance_profile", NULL);
            if (!pub || !(g & (M_OPEN | M_WEB))) continue;
            if (g & M_OPEN) report(&HOST, w, r->b->at, NULL, 1, "public address and an open security group");
            if (prof && !hcl_get(o, "launch_template", NULL) && (!tok || (hcl_known(tok) && strcmp(tok->s, "required"))) && condition(o, "@imds", 5)) report(&STEAL, w, r->b->at, NULL, 1, "public address, role attached and metadata service v1 allowed");
            if (role_admin(prof, 0)) report(&TAKE, w, r->b->at, NULL, 1, "public address, open security group and an administrator role");
        } else if (!strcmp(r->type, "aws_lambda_function")) {
            Value *url = NULL;
            Res *u = partner(r, "aws_lambda_function_url", "function_name", NULL, &url);
            if (u && !strcmp(text(url, "authorization_type"), "NONE") && role_admin(hcl_get(o, "role", NULL), 0)) report(&TAKE, w, r->b->at, NULL, 1, "public function URL and an administrator role");
        } else if (in_list("aws_db_instance|aws_rds_cluster_instance|aws_redshift_cluster|aws_redshiftserverless_workgroup|aws_dms_replication_instance|aws_neptune_cluster_instance|aws_mq_broker", r->type)) {
            v = hcl_get(o, "publicly_accessible", &at);
            if (!v || !hcl_known(v) || strcmp(v->s, "true")) continue;
            int g = group_marks(hcl_get(o, "vpc_security_group_ids", NULL)) | group_marks(hcl_get(o, "security_groups", NULL)) | group_marks(hcl_get(o, "security_group_ids", NULL));
            Rule d = DB;
            if (g & (M_OPEN | M_WEB)) d.sev = SEV_CRITICAL;
            report(&d, w, at, v, 1, g & (M_OPEN | M_WEB) ? "its security group is open to the internet" : NULL);
        } else if (!strcmp(r->type, "aws_eks_cluster")) {
            Value *vc = hcl_get(o, "vpc_config", &at), *b = vc && vc->t == V_LIST && vc->n ? vc->v[0] : NULL, *pub = b ? hcl_get(b, "endpoint_public_access", NULL) : NULL;
            if (!b || b->t != V_OBJ || (pub && !(hcl_known(pub) && !strcmp(pub->s, "true")))) continue;
            Value *cidr = hcl_get(b, "public_access_cidrs", &at);
            if (cidr && !world(cidr)) continue;
            report(&EKS, w, cidr ? at : b->at, cidr, 1, cidr ? NULL : "public_access_cidrs is not set, which means 0.0.0.0/0");
        } else if (!strcmp(r->type, "aws_lambda_permission")) {
            v = hcl_get(o, "principal", &at);
            int lim = hcl_get(o, "source_arn", NULL) || hcl_get(o, "source_account", NULL) || hcl_get(o, "principal_org_id", NULL) || hcl_get(o, "event_source_token", NULL);
            if (!v || lim || !hcl_known(v)) continue;
            if (!strcmp(v->s, "*")) { if (strcmp(text(o, "function_url_auth_type"), "AWS_IAM")) report(&INVOKE, w, at, v, 1, NULL); }
            else if (sc_ends(v->s, ".amazonaws.com") && !in_list("elasticloadbalancing.amazonaws.com", v->s)) report(&DEPUTY, w, at, v, 1, v->s);
        } else if (!strcmp(r->type, "aws_cloudwatch_event_permission")) {
            v = hcl_get(o, "principal", &at);
            if (v && hcl_known(v) && !strcmp(v->s, "*") && !hcl_get(o, "condition", NULL)) report(&BUS, w, at, v, 1, NULL);
        } else if (!strcmp(r->type, "aws_cloudfront_distribution")) {
            Value *l = hcl_get(o, "origin", NULL);
            for (int k = 0; l && l->t == V_LIST && k < l->n; k++) {
                Value *g = l->v[k], *dn = hcl_get(g, "domain_name", &at);
                int s3 = dn && dn->s && matches("\\.s3[.-].*amazonaws\\.com$", dn->s);
                for (const Ref *f = dn ? dn->refs : NULL; f; f = f->next) s3 |= f->res && !strcmp(f->res->type, "aws_s3_bucket") && !strstr(f->text, "website");
                if (s3 && !hcl_get(g, "origin_access_control_id", NULL) && empty(first(g, "s3_origin_config.origin_access_identity")) && !hcl_get(g, "custom_origin_config", NULL)) report(&OAC, w, at, NULL, 1, NULL);
            }
        } else if (!strcmp(r->type, "aws_s3_bucket")) {
            if (!partner(r, "aws_s3_bucket_public_access_block", "bucket", NULL, &mate) && !configured("aws_s3_account_public_access_block", NULL, NULL)) report(&PAB, w, r->b->at, NULL, 1, NULL);
            int ok = 0, seen = 0;
            Value *own = hcl_get(o, "policy", NULL);
            if (own) { seen = 1; ok = !hcl_doc(own) || denies_http(own); }
            for (Res *p = NULL; (p = partner(r, "aws_s3_bucket_policy", "bucket", p, &mate));) {
                Value *doc = hcl_get(mate, "policy", NULL), *d = hcl_doc(doc), *s = iget(d, "Statement", NULL);
                seen = 1;
                ok |= !d || (s && s->flags & VF_OPEN) || denies_http(doc);
            }
            if (!ok) report(&TLSRULE, w, r->b->at, NULL, 1, seen ? "it has a policy without that rule" : "it has no bucket policy");
        }
    }
}

static void pairings(Res *r) {
    for (int k = 0; !r->data && r->ninst && k < NPAIRINGS; k++) {
        const Pairing *p = &PAIRINGS[k];
        if (!in_list(p->type, r->type) || any_holds(r->inst[0], p->or_inline)) continue;
        if (!strcmp(r->type, "aws_s3_bucket") && !strcmp(p->partner, "aws_s3_bucket_logging")) { /* a bucket that receives logs needs none itself */
            int target = 0;
            EACH_RES(m, l) for (int i = 0; i < l->ninst; i++) {
                static const char *const T[] = {"target_bucket", "s3_bucket_name", "access_logs", "logging_config", "logging", "log_destination", NULL};
                for (int t = 0; T[t] && l != r; t++) target |= points_at(hcl_get(l->inst[i], T[t], NULL), r);
            }
            if (target) continue;
        }
        Value *mate;
        int ok = 0;
        for (Res *q = NULL; !ok && (q = partner(r, p->partner, p->link, q, &mate));) ok = all_hold(mate, p->when);
        if (!ok) report(&p->r, who_res(r), r->b->at, NULL, 1, NULL);
    }
}

/* ---------- secrets ---------- */

static const Rule SECRET = R("SECRET-TF", 798, SEV_HIGH, "Hard-coded credential in Terraform", "Read it from Secrets Manager or SSM, or use a generated or write-only value, and rotate it.");

static void secret_value(Who w, const char *key, Value *v, Pos at, int strict) {
    if (!v || v->t != V_STR || v->flags & VF_PART || v->doc || strlen(v->s) < 4) return;
    if (strict ? placeholder(v->s, strlen(v->s)) || matches("^(arn:|/|https?://[^@]*$|alias/|\\{\\{resolve:|ssm:|secretsmanager:)", v->s) || sc_ieq(v->s, key) : matches("^(arn:|<|\\{\\{)", v->s)) return;
    /* report where the literal is written; the value itself is never shown */
    if (v->at.f && v->at.f->x.nlines) at = v->at;
    Value quiet = *v;
    quiet.flags &= ~VF_VIA;
    report(&SECRET, w, at, &quiet, 1, key);
}
static void secrets(Who w, const char *key, Value *v, Pos at, int depth, int *left) {
    static const char *const EXACT = "password|master_password|master_user_password|admin_password|secret_string|auth_token|secret_key|access_key|private_key|passphrase|client_secret|db_password|default_action_secret|kerberos_password|basic_auth_password|cluster_join_password|"
                                     "tunnel1_preshared_key|tunnel2_preshared_key|preshared_key|bgp_auth_key|domain_join_password|secret_access_key";
    if (!v || depth > 12 || --*left < 0) return;
    if (v->t == V_STR) {
        if (key && in_list(EXACT, key)) secret_value(w, key, v, at, 0);
        else if (key && secret_name(key)) secret_value(w, key, v, at, 1);
        else if (!(v->flags & VF_PART) && matches("[a-z][a-z0-9+]*://[^/:@\\s\"$]+:[^/@\\s\"$<{*]{4,}@", v->s)) { Value q = *v; q.flags &= ~VF_VIA; report(&SECRET, w, v->at.f && v->at.f->x.nlines ? v->at : at, &q, 1, "password inside a URL"); }
        if (v->doc) secrets(w, key, v->doc, at, depth + 1, left);
        else if (*v->s == '{' || *v->s == '[') { Value *d = hcl_doc(v); if (d) secrets(w, key, d, at, depth + 1, left); }
        return;
    }
    if (v->t == V_LIST) for (int i = 0; i < v->n; i++) secrets(w, key, v->v[i], v->v[i]->at.f == at.f ? v->v[i]->at : at, depth + 1, left);
    if (v->t != V_OBJ) return;
    Value *nm = hcl_get(v, "name", NULL), *val; /* {name = "DB_PASSWORD", value = "..."} */
    Pos vp;
    if (!nm || nm->t != V_STR) nm = hcl_get(v, "key", NULL);
    if (nm && nm->t == V_STR && secret_name(nm->s) && (val = hcl_get(v, "value", &vp)) && !sc_ieq(text(v, "type"), "SECRETS_MANAGER") && !sc_ieq(text(v, "type"), "PARAMETER_STORE")) secret_value(w, nm->s, val, vp, 1);
    for (int i = 0; i < v->n; i++) if (strcmp(v->k[i], "tags") && strcmp(v->k[i], "statement")) secrets(w, v->k[i], v->v[i], v->kp[i], depth + 1, left);
}
static void all_secrets(Who w, const char *key, Value *v, Pos at) { int left = 50000; secrets(w, key, v, at, 0, &left); }

/* Shell scripts and settings embedded as heredocs (user_data and friends), checked in place. */
static void embedded(TFile *f) {
    static const char *const ASSIGN = "(?i)(?:^|[\\s;{(,])(?:export\\s+)?[\"']?[a-z0-9_.-]*(?:passw(?:or)?d|passwd|secret|token|api_?key|access_?key|private_?key)[a-z0-9_]*[\"']?\\s*[=:]\\s*[\"']?([^\\s\"';,$<{]{6,100})";
    const char *s = f->x.code;
    size_t n = f->x.len, a, b, e;
    for (size_t i = 0; i + 1 < n; i++) {
        if (s[i] != '<' || s[i + 1] != '<' || !heredoc_span(s, n, i, &a, &b, &e)) continue;
        size_t t = a;
        while (t < b && sc_isspace(s[t])) t++;
        int json = t < b && (s[t] == '{' || s[t] == '[');
        char *m = xmalloc(n + 1);
        for (size_t k = 0; k < n; k++) m[k] = s[k] == '\n' ? '\n' : k >= a && k < b ? s[k] : ' ';
        m[n] = 0;
        for (size_t k = a; k + 2 < b; k++) { /* Terraform interpolation is not shell */
            if (m[k] == '$' && m[k + 1] == '$' && m[k + 2] == '{') { m[k] = ' '; k += 2; }
            else if (m[k] == '$' && m[k + 1] == '{') { int d = 0; for (; k < b; k++) { if (m[k] == '{') d++; int end = m[k] == '}' && --d == 0; if (m[k] != '\n') m[k] = 'x'; if (end) break; } }
        }
        Lexed x;
        lex_file(&x, L_BASH, m, n);
        size_t eol = t;
        while (eol < b && s[eol] != '\n') eol++;
        if (lang_of_shebang(s + t, eol - t) == L_BASH) scan_source(out, f->show, &x);
        Regex *re = regex(ASSIGN);
        for (int ln = 0; !json && ln < x.nlines; ln++) {
            size_t o = (size_t)x.line_off[ln], z = ln + 1 < x.nlines ? (size_t)x.line_off[ln + 1] : n;
            int c[4];
            if (o < a || o >= b || !re_search(re, m + o, z - o, c) || c[2] < 0 || placeholder(m + o + c[2], (size_t)(c[3] - c[2]))) continue;
            add_finding(out, f->show, &f->x, ln + 1, c[0] + 1, &SECRET, 1, xstrdup("inside an embedded script or file"));
        }
        lex_free(&x);
        free(m);
        i = e;
    }
}

/* ---------- blocks other than resources ---------- */

static void module_call(Mod *m, const Block *b) {
    static const Rule PIN = R("TF-MOD-UNPINNED", 1357, SEV_MEDIUM, "Remote module is not pinned to a version", "Set version for registry modules, or ?ref= with a tag or commit for git.");
    static const Rule HTTP = R("TF-MOD-HTTP", 494, SEV_HIGH, "Module is downloaded over an unprotected connection", "Use https or ssh.");
    const char *src;
    if (hcl_local_source(b, &src)) return;
    char *nm = xasprintf("module.%s", b->nlabel ? b->label[0] : "?");
    Who w = {nm, b->at, m->call != NULL};
    Value *o = hcl_block(m, b);
    const Attr *a = body_attr(b->body, "source");
    if (src && a) {
        int url = matches("^git::|^git@|^github\\.com|^bitbucket\\.org|^hg::|\\.git(\\?|$|//)|^ssh://|^https?://|^s3::|^gcs::", src);
        if (matches("(^|::)(http|git)://", src)) report(&HTTP, w, a->at, NULL, 1, NULL);
        if (url ? !strstr(src, "ref=") && !matches("\\.(zip|tar\\.gz|tgz)|^s3::|^gcs::", src) : !hcl_get(o, "version", NULL)) report(&PIN, w, a->at, NULL, 1, NULL);
        else if (url && matches("ref=(main|master|develop|HEAD|trunk)($|&)", src)) report(&PIN, w, a->at, NULL, 1, "ref is a moving branch");
    }
    run_checks("module", w, o);
    static const char *const WITH[] = {"ingress_with_cidr_blocks", "ingress_with_ipv6_cidr_blocks", "security_group_rules", "cluster_security_group_additional_rules", "node_security_group_additional_rules", "ingress_rules", "security_group_ingress_rules", NULL};
    static const char *const ANY[] = {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", NULL};
    for (int i = 0; WITH[i]; i++) {
        Value *l = hcl_get(o, WITH[i], NULL);
        for (int k = 0; l && (l->t == V_LIST || l->t == V_OBJ) && k < l->n; k++)
            if (l->v[k]->t == V_OBJ && strcmp(text(l->v[k], "type"), "egress")) open_rule(w, l->v[k], ANY, *text(l->v[k], "ip_protocol") ? "ip_protocol" : "protocol");
    }
    all_secrets(w, NULL, o, b->at);
}

static void other_blocks(Mod *m) {
    static const Rule SENS = R("TF-VAR-SENSITIVE", 532, SEV_LOW, "Secret variable is shown in plans and logs", "Set sensitive = true.");
    static const Rule SENSOUT = R("TF-OUT-SENSITIVE", 532, SEV_MEDIUM, "Output prints a secret", "Set sensitive = true, or remove the output.");
    static const Rule NOPIN = R("TF-PROVIDER-UNPINNED", 1357, SEV_LOW, "Provider version is not constrained", "Set a version constraint and commit .terraform.lock.hcl.");
    for (const Block *b = m->dir->all.blocks; b; b = b->next) {
        const char *l0 = b->nlabel ? b->label[0] : "";
        char *nm = xasprintf("%s%s%s", b->type, *l0 ? "." : "", l0);
        Who w = {nm, b->at, m->call != NULL};
        if (!strcmp(b->type, "module")) module_call(m, b);
        else if (!strcmp(b->type, "provider")) {
            char *t = xasprintf("provider.%s", l0);
            Value *o = hcl_block(m, b);
            run_checks(t, w, o);
            if (!(strcmp(l0, "aws") == 0 && hcl_get(o, "endpoints", NULL) && matches("^(test|mock|fake|dummy|localstack|anaccesskey|foo)", text(o, "access_key")))) all_secrets(w, NULL, o, b->at); /* local test double */
            free(t);
        } else if (!strcmp(b->type, "terraform")) {
            for (const Block *k = b->body->blocks; k; k = k->next) {
                if (!strcmp(k->type, "backend") && k->nlabel) {
                    char *t = xasprintf("backend.%s", k->label[0]);
                    Who bw = {xstrdup(t), k->at, 0};
                    run_checks(t, bw, hcl_block(m, k));
                    all_secrets(bw, NULL, hcl_block(m, k), k->at);
                    free(t);
                }
                for (const Attr *a = !strcmp(k->type, "required_providers") ? k->body->attrs : NULL; a; a = a->next) {
                    Value *v = hcl_attr(m, a->e);
                    if (v->t == V_OBJ && !hcl_get(v, "version", NULL) && !hcl_get(v, "configuration_aliases", NULL)) report(&NOPIN, w, a->at, NULL, 1, a->name);
                }
            }
        } else if (!strcmp(b->type, "variable") && b->nlabel) {
            const Attr *d = body_attr(b->body, "default"), *s = body_attr(b->body, "sensitive"), *e = body_attr(b->body, "ephemeral"), *ty = body_attr(b->body, "type");
            int scalar = !ty || (ty->e->t == E_NAME && !strcmp(ty->e->s, "string"));
            if (d) all_secrets(w, l0, hcl_attr(m, d->e), d->at);
            if (scalar && secret_name(l0) && !(s && hcl_known(hcl_attr(m, s->e)) && !strcmp(hcl_attr(m, s->e)->s, "true")) && !e) report(&SENS, w, b->at, NULL, 1, NULL);
        } else if (!strcmp(b->type, "locals")) {
            for (const Attr *a = b->body->attrs; a; a = a->next) all_secrets(w, a->name, hcl_attr(m, a->e), a->at);
        } else if (!strcmp(b->type, "output")) {
            const Attr *v = body_attr(b->body, "value"), *s = body_attr(b->body, "sensitive");
            Value *val = v ? hcl_attr(m, v->e) : NULL;
            if (s || !val) { free(nm); continue; }
            for (const Ref *k = val->refs; k; k = k->next) if (matches("(?i)\\.(password|secret|master_password|auth_token|private_key_pem|private_key_openssh|secret_string|ses_smtp_password_v4|result)$|^var\\.[a-z0-9_]*(password|secret_key|token)$", k->text) &&
                                                               !(k->res && !strcmp(k->res->type, "random_id"))) { report(&SENSOUT, w, v->at, NULL, 1, k->text); break; }
        }
        /* nm stays: findings copied it, but Who values may still point at it */
    }
}

static void provisioners(Res *r) {
    static const Rule CERT = R("TF-SSH-HOSTKEY", 322, SEV_LOW, "Provisioner connects without checking the host key", "Set host_key in the connection block.");
    static const Rule EXEC = R("TF-LOCAL-EXEC", 78, SEV_MEDIUM, "Values are pasted into a shell command", "Pass them through the environment argument and quote them in the script.");
    for (const Block *b = r->b->body->blocks; b; b = b->next) {
        if (!strcmp(b->type, "connection") && !body_attr(b->body, "host_key") && !(body_attr(b->body, "type") && !strcmp(text(hcl_block(r->mod, b), "type"), "winrm"))) report(&CERT, who_res(r), b->at, NULL, 1, NULL);
        const Attr *c = !strcmp(b->type, "provisioner") && b->nlabel && !strcmp(b->label[0], "local-exec") ? body_attr(b->body, "command") : NULL;
        if (!c || c->e->t != E_TMPL) continue;
        for (const Ref *k = hcl_attr(r->mod, c->e)->refs; k; k = k->next) if (sc_starts(k->text, "var.") || sc_starts(k->text, "data.")) { report(&EXEC, who_res(r), c->at, NULL, 0, k->text); break; }
    }
}

/* ---------- entry points ---------- */

void tf_add(Scan *s, char *path, char *src, Lexed *x) { (void)s; hcl_add_file(path, src, x); }

static void check_root(Dir *d, TFile *const *vars, int nvars) {
    mods = hcl_eval(d, vars, nvars);
    EACH_RES(m, r) if (!r->data) network(r);
    EACH_RES(m, r) if (!r->data) policies(r);
    spread_admin();
    EACH_RES(m, r) {
        Who w = who_res(r);
        char *type = r->data ? xasprintf("data.%s", r->type) : xstrdup(r->type);
        for (int i = 0; i < r->ninst; i++) { run_checks(type, w, r->inst[i]); if (!r->data) all_secrets(w, NULL, r->inst[i], r->b->at); }
        exposure(r);
        pairings(r);
        if (!r->data) provisioners(r);
        /* a document used somewhere we do not follow, such as a remote module, is still worth a look */
        if (r->data && !strcmp(r->type, "aws_iam_policy_document") && !(r->marks & M_USED) && r->ninst) {
            Pos at = r->b->at;
            Value *st[256], *doc = hcl_policy(r);
            int n = statements(doc, st), who = 0;
            for (int i = 0; i < n; i++) who |= iget(st[i], "Principal", NULL) || iget(st[i], "NotPrincipal", NULL);
            if (!who) identity_policy(NULL, w, doc, at, 0);
        }
        free(type);
    }
    for (Mod *m = mods; m; m = m->next) other_blocks(m);
}

static void note_modules(void) { /* remote modules, each once */
    const char *seen[256], *src;
    int n = 0;
    for (TFile *f = hcl_files(); f; f = f->next)
        for (const Block *b = f->body->blocks; b; b = b->next) {
            if (strcmp(b->type, "module") || hcl_local_source(b, &src) || !src) continue;
            int k = 0;
            while (k < n && strcmp(seen[k], src)) k++;
            if (k == n && n < 256) seen[n++] = src;
        }
    if (!n) return;
    buf_printf(&out->notes, "Not scanned, %d remote module%s (only the arguments were checked): ", n, n == 1 ? "" : "s");
    for (int i = 0; i < n && i < 8; i++) {
        if (i) buf_puts(&out->notes, ", ");
        for (const char *c = seen[i]; *c && c < seen[i] + 200; c++) buf_addc(&out->notes, (unsigned char)*c < 32 || *c == 127 ? ' ' : *c);
    }
    buf_puts(&out->notes, n > 8 ? ", ...\n" : "\n");
}

static void note_providers(void) {
    static const char *const P[][2] = {{"google_", "Google Cloud"}, {"azurerm_", "Azure"}, {"azuread_", "Azure AD"}, {"azapi_", "Azure"}, {"kubernetes_", "Kubernetes"}, {"helm_", "Helm"}, {"oci_", "Oracle Cloud"},
                                       {"digitalocean_", "DigitalOcean"}, {"cloudflare_", "Cloudflare"}, {"alicloud_", "Alibaba Cloud"}, {"awscc_", "AWS Cloud Control"}};
    for (size_t i = 0; i < sizeof P / sizeof *P; i++) {
        int n = 0;
        for (TFile *f = hcl_files(); f; f = f->next) for (const Block *b = f->body->blocks; b; b = b->next) n += !strcmp(b->type, "resource") && b->nlabel && sc_starts(b->label[0], P[i][0]);
        if (n) buf_printf(&out->notes, "Not checked, only AWS rules exist: %s resources (%d)\n", P[i][1], n);
    }
}

static int same_dir(const TFile *f, const Dir *d) {
    const char *s = strrchr(f->path, '/');
    size_t n = s ? (size_t)(s - f->path) : 0;
    return s ? strlen(d->path) == n && !memcmp(f->path, d->path, n) : !strcmp(d->path, ".");
}

void tf_scan(Scan *s) {
    out = s;
    Dir *dirs = hcl_link();
    for (TFile *f = hcl_files(); f; f = f->next) {
        embedded(f);
        if (!hcl_is_var_file(f)) continue;
        Who w = {f->show, {f, 1, 1}, 0};
        for (const Attr *a = f->body->attrs; a; a = a->next) all_secrets(w, a->name, hcl_const(f, a->e), a->at);
    }
    for (int pass = 0; pass < 2; pass++) /* then folders reached only through a cycle of calls */
        for (Dir *d = dirs; d; d = d->next) {
            if (pass ? d->seen : d->called) continue;
            TFile *vars[64], *extra[64];
            int nv = 0, ne = 0;
            for (TFile *f = hcl_files(); f; f = f->next) {
                if (!hcl_is_var_file(f) || !same_dir(f, d)) continue;
                const char *b = strrchr(f->path, '/');
                b = b ? b + 1 : f->path;
                if (!strcmp(b, "terraform.tfvars")) { if (nv < 63) { memmove(vars + 1, vars, (size_t)nv * sizeof *vars); vars[0] = f; nv++; } }
                else if (sc_ends(b, ".auto.tfvars")) { if (nv < 63) vars[nv++] = f; }
                else if (ne < 64) extra[ne++] = f;
            }
            variant = NULL;
            check_root(d, vars, nv);
            for (int i = 0; i < ne; i++) { /* each environment file in turn */
                variant = extra[i]->show;
                vars[nv] = extra[i];
                check_root(d, vars, nv + 1);
            }
        }
    note_modules();
    note_providers();
}
