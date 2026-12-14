/* RiskRated C/C++ trace runtime: the implementation. Compile it as C (cc -c) or C++, once, and
 * link it into every executable that contains instrumented code or calls rr_trace_test_*.
 *
 * What it does: collects, per test, which condition vectors each instrumented decision saw,
 * and writes them as `rr-trace-jsonl-v1` lines (one file per process) into $RR_TRACE_DIR. It
 * never changes a probe's value. It reads its settings from RR_TRACE_* environment variables set
 * by the tracer: MODE (trace|plain), DIR, RUN_ID, ROLE, TRACER_ID, RUNTIME_VERSION, PLAN_HASH,
 * SANDBOX, SITES (a tab-separated table: decision number, file, first line, last line), ONLY_FILE
 * (test names to run, one per line) and TEST_NAME (tag the whole process as that one test).
 *
 * Pinned with riskrated_trace.h and riskrated_probe.h; see riskrated_trace.h.
 */
#include "riskrated_probe.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define RRP_MAX_DEPTH 64
#define RRP_TOKEN_MAX 240
#define RRP_MAX_LINE (1u << 20)
#define RRP_OUTSIDE "<outside-test>"

/* ------------------------------------------------------------------------------------------ */
/* SHA-256 (public-domain style implementation)                                                */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    unsigned char buf[64];
    size_t fill;
} rrp_sha;

static const uint32_t rrp_k256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u};

#define RRP_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void rrp_sha_block(rrp_sha *s, const unsigned char *p)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = RRP_ROR(w[i - 15], 7) ^ RRP_ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = RRP_ROR(w[i - 2], 17) ^ RRP_ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (RRP_ROR(e, 6) ^ RRP_ROR(e, 11) ^ RRP_ROR(e, 25)) + ((e & f) ^ (~e & g)) +
             rrp_k256[i] + w[i];
        t2 = (RRP_ROR(a, 2) ^ RRP_ROR(a, 13) ^ RRP_ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void rrp_sha_init(rrp_sha *s)
{
    static const uint32_t init[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                     0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    memcpy(s->h, init, sizeof init);
    s->bits = 0;
    s->fill = 0;
}

static void rrp_sha_update(rrp_sha *s, const void *data, size_t n)
{
    const unsigned char *p = (const unsigned char *)data;
    s->bits += (uint64_t)n * 8u;
    while (n > 0) {
        size_t take = 64 - s->fill;
        if (take > n)
            take = n;
        memcpy(s->buf + s->fill, p, take);
        s->fill += take;
        p += take;
        n -= take;
        if (s->fill == 64) {
            rrp_sha_block(s, s->buf);
            s->fill = 0;
        }
    }
}

/* Digest of what was fed so far; `s` itself is left usable (a copy is finalised). */
static void rrp_sha_hex(const rrp_sha *src, char out[65])
{
    rrp_sha s = *src;
    unsigned char pad[72];
    size_t padlen = (s.fill < 56) ? (56 - s.fill) : (120 - s.fill);
    uint64_t bits = s.bits;
    int i;
    static const char hex[] = "0123456789abcdef";
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    for (i = 0; i < 8; i++)
        pad[padlen + (size_t)i] = (unsigned char)(bits >> (56 - 8 * i));
    rrp_sha_update(&s, pad, padlen + 8);
    for (i = 0; i < 32; i++) {
        unsigned char byte = (unsigned char)(s.h[i / 4] >> (24 - 8 * (i % 4)));
        out[i * 2] = hex[byte >> 4];
        out[i * 2 + 1] = hex[byte & 15];
    }
    out[64] = 0;
}

/* ------------------------------------------------------------------------------------------ */
/* growable text buffer, JSON helpers                                                          */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    char *p;
    size_t n;
    size_t cap;
} rrp_buf;

static void rrp_b_reserve(rrp_buf *b, size_t extra)
{
    if (b->n + extra + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        char *grown;
        while (b->n + extra + 1 > cap)
            cap *= 2;
        grown = (char *)realloc(b->p, cap);
        if (grown == NULL)
            abort();
        b->p = grown;
        b->cap = cap;
    }
}

static void rrp_b_raw(rrp_buf *b, const char *s)
{
    size_t n = strlen(s);
    rrp_b_reserve(b, n);
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}

static void rrp_b_char(rrp_buf *b, char c)
{
    rrp_b_reserve(b, 1);
    b->p[b->n++] = c;
    b->p[b->n] = 0;
}

static void rrp_b_long(rrp_buf *b, long v)
{
    char tmp[32];
    snprintf(tmp, sizeof tmp, "%ld", v);
    rrp_b_raw(b, tmp);
}

/* A JSON string. Bytes that are not valid UTF-8 become U+FFFD so the line stays decodable. */
static void rrp_b_str(rrp_buf *b, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    rrp_b_char(b, '"');
    while (*p) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            rrp_b_char(b, '\\');
            rrp_b_char(b, (char)c);
            p++;
        } else if (c < 0x20) {
            char tmp[8];
            snprintf(tmp, sizeof tmp, "\\u%04x", c);
            rrp_b_raw(b, tmp);
            p++;
        } else if (c < 0x80) {
            rrp_b_char(b, (char)c);
            p++;
        } else {
            size_t len = (c >= 0xf0 && c < 0xf8) ? 4 : (c >= 0xe0) ? 3 : (c >= 0xc2) ? 2 : 0;
            size_t i;
            int ok = (len >= 2 && c < 0xf8 && !(c >= 0xc0 && c < 0xc2));
            for (i = 1; ok && i < len; i++)
                if ((p[i] & 0xc0) != 0x80)
                    ok = 0;
            if (ok) {
                for (i = 0; i < len; i++)
                    rrp_b_char(b, (char)p[i]);
                p += len;
            } else {
                rrp_b_raw(b, "\\ufffd");
                p++;
            }
        }
    }
    rrp_b_char(b, '"');
}

/* ------------------------------------------------------------------------------------------ */
/* process state                                                                               */
/* ------------------------------------------------------------------------------------------ */

typedef struct {
    int k;
    int test;
    int n;
    int bad;
    int taint;
    int serial;
    char tok[RRP_TOKEN_MAX];
} rrp_eval;

typedef struct {
    rrp_eval ev[RRP_MAX_DEPTH];
    int depth;
    int overflow;
    int serial;
} rrp_stack;

typedef struct {
    int test;
    int k;
    char *tok;
    long count;
    unsigned long hash;
    int used;
} rrp_ent;

static pthread_once_t rrp_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t rrp_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread rrp_stack *rrp_tls = NULL;

static int rrp_active = 0;  /* RR_TRACE_DIR was set: the runtime records */
static int rrp_tracing = 0; /* mode is "trace": probes record */
static int rrp_closed = 0;
static int rrp_forked = 0;
static const char *rrp_dir, *rrp_run_id, *rrp_role, *rrp_tracer, *rrp_version, *rrp_plan,
    *rrp_sandbox;

static int rrp_fd = -1;
static long rrp_lines = 0;
static rrp_sha rrp_digest;

static char **rrp_tests = NULL; /* interned test names; 0 is the outside-test label */
static int rrp_ntests = 0, rrp_captests = 0;
static int rrp_current = 0;     /* index of the test running now */
static int rrp_in_test = 0;     /* a harness test is open */
static int rrp_exec_test = 0;   /* the whole process is one test, named by RR_TRACE_TEST_NAME */
static char *rrp_t_file = NULL;
static char **rrp_t_req = NULL;
static int rrp_t_nreq = 0;
static int rrp_failed = 0;

static char **rrp_only = NULL;
static int rrp_nonly = 0;

static char **rrp_site_file = NULL;
static int *rrp_site_lo = NULL, *rrp_site_hi = NULL;
static int rrp_nsites = 0;
static unsigned char *rrp_site_loaded = NULL;
static unsigned char *rrp_site_reported = NULL;

static rrp_ent *rrp_tab = NULL;
static size_t rrp_tabcap = 0, rrp_tabn = 0;

static long rrp_an_nostart = 0, rrp_an_outnostart = 0, rrp_an_interrupted = 0, rrp_an_site = 0;

static char *rrp_dup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p == NULL)
        abort();
    memcpy(p, s, n);
    return p;
}

static int rrp_intern(const char *name) /* caller holds the lock (or is single threaded) */
{
    int i;
    for (i = 0; i < rrp_ntests; i++)
        if (strcmp(rrp_tests[i], name) == 0)
            return i;
    if (rrp_ntests == rrp_captests) {
        int cap = rrp_captests ? rrp_captests * 2 : 16;
        char **grown = (char **)realloc((void *)rrp_tests, (size_t)cap * sizeof(char *));
        if (grown == NULL)
            abort();
        rrp_tests = grown;
        rrp_captests = cap;
    }
    rrp_tests[rrp_ntests] = rrp_dup(name);
    return rrp_ntests++;
}

static void rrp_free_table(void)
{
    size_t i;
    for (i = 0; i < rrp_tabcap; i++)
        if (rrp_tab[i].used)
            free(rrp_tab[i].tok);
    free(rrp_tab);
    rrp_tab = NULL;
    rrp_tabcap = rrp_tabn = 0;
}

/* ------------------------------------------------------------------------------------------ */
/* evidence file                                                                               */
/* ------------------------------------------------------------------------------------------ */

static void rrp_write_all(const char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(rrp_fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        p += w;
        n -= (size_t)w;
    }
}

static void rrp_emit(rrp_buf *b) /* caller holds the lock; takes one finished line */
{
    if (rrp_fd < 0)
        return;
    if (b->n + 1 > RRP_MAX_LINE) /* never write a line the collector would reject whole */
        return;
    rrp_b_char(b, '\n');
    rrp_sha_update(&rrp_digest, b->p, b->n);
    rrp_write_all(b->p, b->n);
    rrp_lines++;
}

static void rrp_open(void) /* caller holds the lock */
{
    int w;
    if (rrp_fd >= 0 || !rrp_active)
        return;
    for (w = 0; w < 100000; w++) {
        char worker[32], path[4096];
        rrp_buf b = {NULL, 0, 0};
        int fd;
        if (w == 0)
            snprintf(worker, sizeof worker, "main");
        else
            snprintf(worker, sizeof worker, "w%d", w);
        snprintf(path, sizeof path, "%s/process-%s-%s-%ld.jsonl", rrp_dir, rrp_role, worker,
                 (long)getpid());
        fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0644);
        if (fd < 0) {
            if (errno == EEXIST)
                continue;
            fprintf(stderr, "riskrated runtime: cannot open %s: %s\n", path, strerror(errno));
            return;
        }
        rrp_fd = fd;
        rrp_lines = 0;
        rrp_sha_init(&rrp_digest);
        rrp_b_raw(&b, "{\"t\":\"header\",\"schema\":\"rr-trace-jsonl-v1\",\"run_id\":");
        rrp_b_str(&b, rrp_run_id);
        rrp_b_raw(&b, ",\"role\":");
        rrp_b_str(&b, rrp_role);
        rrp_b_raw(&b, ",\"tracer_id\":");
        rrp_b_str(&b, rrp_tracer);
        rrp_b_raw(&b, ",\"runtime_version\":");
        rrp_b_str(&b, rrp_version);
        rrp_b_raw(&b, ",\"plan_hash\":");
        rrp_b_str(&b, rrp_plan);
        rrp_b_raw(&b, ",\"worker\":");
        rrp_b_str(&b, worker);
        rrp_b_raw(&b, ",\"pid\":");
        rrp_b_long(&b, (long)getpid());
        rrp_b_raw(&b, "}");
        rrp_emit(&b);
        free(b.p);
        return;
    }
}

static void rrp_emit_loaded(void) /* caller holds the lock */
{
    rrp_buf b = {NULL, 0, 0};
    int k, any = 0;
    if (!rrp_tracing || rrp_nsites == 0)
        return;
    for (k = 0; k < rrp_nsites; k++) {
        int j, seen = 0;
        if (!rrp_site_loaded[k] || rrp_site_reported[k] || rrp_site_file[k] == NULL)
            continue;
        rrp_site_reported[k] = 1;
        for (j = 0; j < k; j++) /* one entry per file */
            if (rrp_site_file[j] != NULL && strcmp(rrp_site_file[j], rrp_site_file[k]) == 0 &&
                rrp_site_loaded[j])
                seen = 1;
        if (seen)
            continue;
        if (!any)
            rrp_b_raw(&b, "{\"t\":\"loaded\",\"files\":[");
        else
            rrp_b_char(&b, ',');
        rrp_b_str(&b, rrp_site_file[k]);
        any = 1;
    }
    if (any) {
        rrp_b_raw(&b, "]}");
        rrp_open();
        rrp_emit(&b);
    }
    free(b.p);
}

static char *rrp_norm_file(const char *file)
{
    size_t n;
    if (file == NULL)
        return rrp_dup("");
    if (rrp_sandbox != NULL) {
        n = strlen(rrp_sandbox);
        while (n > 0 && rrp_sandbox[n - 1] == '/')
            n--;
        if (n > 0 && strncmp(file, rrp_sandbox, n) == 0 && file[n] == '/')
            file += n + 1;
    }
    while (file[0] == '.' && file[1] == '/')
        file += 2;
    return rrp_dup(file);
}

/* Write the observations of `test` (or of every test when test < 0) and drop them. */
static void rrp_flush(int test) /* caller holds the lock */
{
    size_t i, kept = 0;
    rrp_ent *old = rrp_tab;
    size_t oldcap = rrp_tabcap;
    rrp_buf b = {NULL, 0, 0};
    if (old == NULL)
        return;
    rrp_tab = NULL;
    rrp_tabcap = rrp_tabn = 0;
    for (i = 0; i < oldcap; i++) {
        rrp_ent *e = &old[i];
        if (!e->used)
            continue;
        if (test < 0 || e->test == test) {
            rrp_open();
            b.n = 0;
            if (b.p)
                b.p[0] = 0;
            rrp_b_raw(&b, "{\"t\":\"obs\",\"test\":");
            rrp_b_str(&b, rrp_tests[e->test]);
            rrp_b_raw(&b, ",\"k\":");
            rrp_b_long(&b, e->k);
            rrp_b_raw(&b, ",\"token\":");
            rrp_b_str(&b, e->tok);
            rrp_b_raw(&b, ",\"count\":");
            rrp_b_long(&b, e->count);
            rrp_b_raw(&b, "}");
            rrp_emit(&b);
            free(e->tok);
        } else {
            /* keep: reinsert below */
            kept++;
        }
    }
    free(b.p);
    if (kept > 0) {
        size_t cap = 64;
        while (cap < kept * 2)
            cap *= 2;
        rrp_tab = (rrp_ent *)calloc(cap, sizeof(rrp_ent));
        if (rrp_tab == NULL)
            abort();
        rrp_tabcap = cap;
        for (i = 0; i < oldcap; i++) {
            rrp_ent *e = &old[i];
            size_t at;
            if (!e->used || test < 0 || e->test == test)
                continue;
            at = e->hash & (cap - 1);
            while (rrp_tab[at].used)
                at = (at + 1) & (cap - 1);
            rrp_tab[at] = *e;
            rrp_tabn++;
        }
    }
    free(old);
}

static unsigned long rrp_hash(int test, int k, const char *tok)
{
    unsigned long h = 1469598103934665603ul;
    h = (h ^ (unsigned long)test) * 1099511628211ul;
    h = (h ^ (unsigned long)k) * 1099511628211ul;
    while (*tok)
        h = (h ^ (unsigned char)*tok++) * 1099511628211ul;
    return h;
}

static void rrp_count(int test, int k, const char *tok) /* caller holds the lock */
{
    unsigned long h = rrp_hash(test, k, tok);
    size_t at;
    if (rrp_tab == NULL || (rrp_tabn + 1) * 10 > rrp_tabcap * 7) {
        size_t cap = rrp_tabcap ? rrp_tabcap * 2 : 64;
        rrp_ent *grown = (rrp_ent *)calloc(cap, sizeof(rrp_ent));
        size_t i;
        if (grown == NULL)
            abort();
        for (i = 0; i < rrp_tabcap; i++) {
            if (!rrp_tab[i].used)
                continue;
            at = rrp_tab[i].hash & (cap - 1);
            while (grown[at].used)
                at = (at + 1) & (cap - 1);
            grown[at] = rrp_tab[i];
        }
        free(rrp_tab);
        rrp_tab = grown;
        rrp_tabcap = cap;
    }
    at = h & (rrp_tabcap - 1);
    while (rrp_tab[at].used) {
        if (rrp_tab[at].hash == h && rrp_tab[at].test == test && rrp_tab[at].k == k &&
            strcmp(rrp_tab[at].tok, tok) == 0) {
            rrp_tab[at].count++;
            return;
        }
        at = (at + 1) & (rrp_tabcap - 1);
    }
    rrp_tab[at].used = 1;
    rrp_tab[at].test = test;
    rrp_tab[at].k = k;
    rrp_tab[at].tok = rrp_dup(tok);
    rrp_tab[at].count = 1;
    rrp_tab[at].hash = h;
    rrp_tabn++;
}

static void rrp_emit_test(int passed) /* the `test` and `result` lines of the open test */
{
    rrp_buf b = {NULL, 0, 0};
    int i;
    rrp_open();
    rrp_b_raw(&b, "{\"t\":\"test\",\"test\":");
    rrp_b_str(&b, rrp_tests[rrp_current]);
    rrp_b_raw(&b, ",\"file\":");
    rrp_b_str(&b, rrp_t_file ? rrp_t_file : "");
    rrp_b_raw(&b, ",\"req\":[");
    for (i = 0; i < rrp_t_nreq; i++) {
        if (i)
            rrp_b_char(&b, ',');
        rrp_b_str(&b, rrp_t_req[i]);
    }
    rrp_b_raw(&b, "],\"mcdc\":[],\"scaffold_marker\":false,\"scaffold_sentinel\":false}");
    rrp_emit(&b);
    b.n = 0;
    b.p[0] = 0;
    rrp_b_raw(&b, "{\"t\":\"result\",\"test\":");
    rrp_b_str(&b, rrp_tests[rrp_current]);
    rrp_b_raw(&b, ",\"xfail\":false,\"phases\":{\"setup\":\"passed\",\"call\":\"");
    rrp_b_raw(&b, passed ? "passed" : "failed");
    rrp_b_raw(&b, "\",\"teardown\":\"passed\"}}");
    rrp_emit(&b);
    free(b.p);
}

static void rrp_clear_test(void)
{
    int i;
    free(rrp_t_file);
    rrp_t_file = NULL;
    for (i = 0; i < rrp_t_nreq; i++)
        free(rrp_t_req[i]);
    free((void *)rrp_t_req);
    rrp_t_req = NULL;
    rrp_t_nreq = 0;
}

static void rrp_close_test(int passed) /* caller holds the lock; the open test ends */
{
    rrp_emit_test(passed);
    rrp_flush(rrp_current);
    rrp_clear_test();
    if (!passed)
        rrp_failed = 1;
    rrp_in_test = 0;
    __atomic_store_n(&rrp_current, rrp_exec_test, __ATOMIC_SEQ_CST);
}

/* ------------------------------------------------------------------------------------------ */
/* setup                                                                                       */
/* ------------------------------------------------------------------------------------------ */

static const char *rrp_env(const char *name, const char *fallback)
{
    const char *v = getenv(name);
    return (v != NULL) ? v : fallback;
}

static void rrp_load_only(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[4096];
    if (f == NULL)
        return;
    rrp_nonly = 0;
    while (fgets(line, sizeof line, f) != NULL) {
        size_t n = strlen(line);
        char **grown;
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = 0;
        if (n == 0)
            continue;
        grown = (char **)realloc((void *)rrp_only, (size_t)(rrp_nonly + 1) * sizeof(char *));
        if (grown == NULL)
            abort();
        rrp_only = grown;
        rrp_only[rrp_nonly++] = rrp_dup(line);
    }
    fclose(f);
    if (rrp_only == NULL) { /* an empty selection file selects nothing */
        rrp_only = (char **)malloc(sizeof(char *));
        if (rrp_only == NULL)
            abort();
    }
}

static void rrp_load_sites(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[8192];
    if (f == NULL)
        return;
    while (fgets(line, sizeof line, f) != NULL) {
        char *tab1 = strchr(line, '\t');
        char *tab2, *tab3;
        long k;
        if (tab1 == NULL)
            continue;
        *tab1 = 0;
        tab2 = strchr(tab1 + 1, '\t');
        if (tab2 == NULL)
            continue;
        *tab2 = 0;
        tab3 = strchr(tab2 + 1, '\t');
        if (tab3 == NULL)
            continue;
        *tab3 = 0;
        k = strtol(line, NULL, 10);
        if (k < 0 || k > 1000000)
            continue;
        if (k >= rrp_nsites) {
            int cap = (int)k + 1;
            rrp_site_file = (char **)realloc((void *)rrp_site_file, (size_t)cap * sizeof(char *));
            rrp_site_lo = (int *)realloc(rrp_site_lo, (size_t)cap * sizeof(int));
            rrp_site_hi = (int *)realloc(rrp_site_hi, (size_t)cap * sizeof(int));
            rrp_site_loaded = (unsigned char *)realloc(rrp_site_loaded, (size_t)cap);
            rrp_site_reported = (unsigned char *)realloc(rrp_site_reported, (size_t)cap);
            if (!rrp_site_file || !rrp_site_lo || !rrp_site_hi || !rrp_site_loaded ||
                !rrp_site_reported)
                abort();
            while (rrp_nsites < cap) {
                rrp_site_file[rrp_nsites] = NULL;
                rrp_site_lo[rrp_nsites] = 0;
                rrp_site_hi[rrp_nsites] = -1;
                rrp_site_loaded[rrp_nsites] = 0;
                rrp_site_reported[rrp_nsites] = 0;
                rrp_nsites++;
            }
        }
        {
            char *end = tab3 + 1;
            size_t n = strlen(end);
            while (n > 0 && (end[n - 1] == '\n' || end[n - 1] == '\r'))
                end[--n] = 0;
            rrp_site_file[k] = rrp_dup(tab1 + 1);
            rrp_site_lo[k] = (int)strtol(tab2 + 1, NULL, 10);
            rrp_site_hi[k] = (int)strtol(end, NULL, 10);
        }
    }
    fclose(f);
}

static void rrp_child_after_fork(void)
{
    pthread_mutex_t fresh = PTHREAD_MUTEX_INITIALIZER;
    memcpy((void *)&rrp_lock, (const void *)&fresh, sizeof fresh);
    if (rrp_fd >= 0)
        close(rrp_fd); /* the parent's file stays the parent's: this process opens its own */
    rrp_fd = -1;
    rrp_lines = 0;
    rrp_forked = 1;
    rrp_free_table();
    rrp_in_test = 0;
    rrp_clear_test();
    rrp_failed = 0;
    rrp_an_nostart = rrp_an_outnostart = rrp_an_interrupted = rrp_an_site = 0;
    if (rrp_nsites > 0)
        memset(rrp_site_reported, 0, (size_t)rrp_nsites);
}

static void rrp_init(void)
{
    const char *mode;
    rrp_dir = getenv("RR_TRACE_DIR");
    if (rrp_dir == NULL || rrp_dir[0] == 0)
        return; /* not a RiskRated run: inert */
    mode = rrp_env("RR_TRACE_MODE", "trace");
    rrp_active = 1;
    rrp_tracing = (strcmp(mode, "trace") == 0);
    rrp_run_id = rrp_env("RR_TRACE_RUN_ID", "");
    rrp_role = rrp_env("RR_TRACE_ROLE", "traced");
    rrp_tracer = rrp_env("RR_TRACE_TRACER_ID", "");
    rrp_version = rrp_env("RR_TRACE_RUNTIME_VERSION", "");
    rrp_plan = rrp_env("RR_TRACE_PLAN_HASH", "");
    rrp_sandbox = getenv("RR_TRACE_SANDBOX");
    rrp_intern(RRP_OUTSIDE);
    if (getenv("RR_TRACE_ONLY_FILE") != NULL)
        rrp_load_only(getenv("RR_TRACE_ONLY_FILE"));
    if (rrp_tracing && getenv("RR_TRACE_SITES") != NULL)
        rrp_load_sites(getenv("RR_TRACE_SITES"));
    if (getenv("RR_TRACE_TEST_NAME") != NULL) {
        rrp_exec_test = rrp_intern(getenv("RR_TRACE_TEST_NAME"));
        rrp_current = rrp_exec_test;
    }
    pthread_atfork(NULL, NULL, rrp_child_after_fork);
    atexit(rr_trace_finish);
}

static void rrp_setup(void)
{
    pthread_once(&rrp_once, rrp_init);
}

/* ------------------------------------------------------------------------------------------ */
/* test protocol                                                                               */
/* ------------------------------------------------------------------------------------------ */

static int rrp_selected(const char *name)
{
    int i;
    if (rrp_only == NULL)
        return 1;
    for (i = 0; i < rrp_nonly; i++)
        if (strcmp(rrp_only[i], name) == 0)
            return 1;
    return 0;
}

int rr_trace_test_begin_in(const char *name, const char *file)
{
    int id;
    rrp_setup();
    if (!rrp_active)
        return 1;
    if (!rrp_selected(name))
        return 0;
    pthread_mutex_lock(&rrp_lock);
    if (rrp_closed) {
        pthread_mutex_unlock(&rrp_lock);
        return 1;
    }
    if (rrp_in_test) /* a test that never ended: it did not pass */
        rrp_close_test(0);
    rrp_open();
    rrp_emit_loaded();
    id = rrp_intern(name);
    rrp_clear_test();
    rrp_t_file = rrp_norm_file(file);
    rrp_in_test = 1;
    __atomic_store_n(&rrp_current, id, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&rrp_lock);
    return 1;
}

int rr_trace_test_begin(const char *name)
{
    return rr_trace_test_begin_in(name, "");
}

void rr_trace_test_tag(const char *requirement_id)
{
    rrp_setup();
    if (!rrp_active || requirement_id == NULL)
        return;
    pthread_mutex_lock(&rrp_lock);
    if (rrp_in_test) {
        char **grown =
            (char **)realloc((void *)rrp_t_req, (size_t)(rrp_t_nreq + 1) * sizeof(char *));
        if (grown == NULL)
            abort();
        rrp_t_req = grown;
        rrp_t_req[rrp_t_nreq++] = rrp_dup(requirement_id);
    }
    pthread_mutex_unlock(&rrp_lock);
}

void rr_trace_test_end(int passed)
{
    rrp_setup();
    if (!rrp_active)
        return;
    pthread_mutex_lock(&rrp_lock);
    if (rrp_in_test && !rrp_closed)
        rrp_close_test(passed != 0);
    pthread_mutex_unlock(&rrp_lock);
    if (rrp_tls != NULL) { /* an evaluation a longjmp left open belongs to no later test */
        __atomic_fetch_add(&rrp_an_interrupted, (long)(rrp_tls->depth + rrp_tls->overflow),
                           __ATOMIC_SEQ_CST);
        rrp_tls->depth = 0;
        rrp_tls->overflow = 0;
    }
}

void rr_trace_finish(void)
{
    rrp_buf b = {NULL, 0, 0};
    char hex[65];
    rrp_setup();
    if (!rrp_active)
        return;
    pthread_mutex_lock(&rrp_lock);
    if (rrp_closed) {
        pthread_mutex_unlock(&rrp_lock);
        return;
    }
    rrp_closed = 1;
    if (rrp_forked && rrp_fd < 0 && rrp_tabn == 0) {
        pthread_mutex_unlock(&rrp_lock); /* a child that recorded nothing writes nothing */
        return;
    }
    rrp_open();
    rrp_emit_loaded();
    if (rrp_in_test)
        rrp_close_test(0);
    rrp_flush(-1);
    if (rrp_an_nostart || rrp_an_outnostart || rrp_an_interrupted || rrp_an_site) {
        struct {
            const char *name;
            long count;
        } names[4];
        int i;
        names[0].name = "probe-without-start";
        names[0].count = rrp_an_nostart;
        names[1].name = "outcome-without-start";
        names[1].count = rrp_an_outnostart;
        names[2].name = "interrupted-evaluation";
        names[2].count = rrp_an_interrupted;
        names[3].name = "probe-from-unexpected-site";
        names[3].count = rrp_an_site;
        for (i = 0; i < 4; i++) {
            if (names[i].count == 0)
                continue;
            b.n = 0;
            if (b.p)
                b.p[0] = 0;
            rrp_b_raw(&b, "{\"t\":\"anomaly\",\"name\":");
            rrp_b_str(&b, names[i].name);
            rrp_b_raw(&b, ",\"count\":");
            rrp_b_long(&b, names[i].count);
            rrp_b_raw(&b, "}");
            rrp_emit(&b);
        }
    }
    if (rrp_fd >= 0) {
        rrp_sha_hex(&rrp_digest, hex);
        b.n = 0;
        if (b.p)
            b.p[0] = 0;
        rrp_b_raw(&b, "{\"t\":\"end\",\"lines\":");
        rrp_b_long(&b, rrp_lines);
        rrp_b_raw(&b, ",\"digest\":\"");
        rrp_b_raw(&b, hex);
        rrp_b_raw(&b, "\",\"exit_status\":");
        rrp_b_long(&b, rrp_failed ? 1 : 0);
        rrp_b_raw(&b, "}");
        rrp_b_char(&b, '\n');
        rrp_write_all(b.p, b.n);
        close(rrp_fd);
        rrp_fd = -1;
    }
    free(b.p);
    pthread_mutex_unlock(&rrp_lock);
}

/* ------------------------------------------------------------------------------------------ */
/* probes                                                                                      */
/* ------------------------------------------------------------------------------------------ */

static rrp_stack *rrp_stack_get(void)
{
    if (rrp_tls == NULL) {
        rrp_tls = (rrp_stack *)calloc(1, sizeof(rrp_stack));
        if (rrp_tls == NULL)
            abort();
    }
    return rrp_tls;
}

static void rrp_bump(long *counter)
{
    __atomic_fetch_add(counter, 1, __ATOMIC_SEQ_CST);
}

static int rrp_site_ok(int k, int line)
{
    return k >= 0 && k < rrp_nsites && rrp_site_file[k] != NULL && line >= rrp_site_lo[k] &&
           line <= rrp_site_hi[k];
}

/* Index of the innermost open evaluation of decision k, or -1. */
static int rrp_find(const rrp_stack *s, int k)
{
    int i;
    for (i = s->depth - 1; i >= 0; i--)
        if (s->ev[i].k == k)
            return i;
    return -1;
}

int rrp_start(int k)
{
    rrp_stack *s;
    rrp_eval *e;
    rrp_setup();
    if (!rrp_tracing || rrp_closed)
        return 0;
    s = rrp_stack_get();
    s->serial++;
    if (s->overflow > 0 || s->depth == RRP_MAX_DEPTH) {
        s->overflow++;
        return s->serial;
    }
    e = &s->ev[s->depth++];
    e->k = k;
    e->test = __atomic_load_n(&rrp_current, __ATOMIC_SEQ_CST);
    e->n = 0;
    e->bad = 0;
    e->taint = 0;
    e->serial = s->serial;
    e->tok[0] = 0;
    return s->serial;
}

static int rrp_cond_at(int k, int pos, int line, int value, int taint)
{
    rrp_stack *s;
    rrp_eval *e;
    int at, len;
    if (!rrp_tracing || rrp_closed)
        return value;
    s = rrp_tls;
    if (s != NULL && s->overflow > 0) { /* inside an evaluation too deep to record */
        rrp_bump(&rrp_an_interrupted);
        return value;
    }
    at = (s != NULL) ? rrp_find(s, k) : -1;
    if (at < 0) {
        rrp_bump(&rrp_an_nostart);
        return value;
    }
    while (s->depth - 1 > at) { /* evaluations left open above it never finished */
        s->depth--;
        rrp_bump(&rrp_an_interrupted);
    }
    e = &s->ev[at];
    if (!rrp_site_ok(k, line) && !e->bad) {
        e->bad = 1;
        rrp_bump(&rrp_an_site);
    }
    len = (int)strlen(e->tok);
    if (len + 16 >= RRP_TOKEN_MAX) {
        e->bad = 1;
        return value;
    }
    snprintf(e->tok + len, (size_t)(RRP_TOKEN_MAX - len), "%d%c,", pos, value ? 'T' : 'F');
    e->n++;
    if (taint)
        e->taint = 1;
    return value;
}

int rrp_cond(int k, int pos, int line, int value)
{
    return rrp_cond_at(k, pos, line, value, 0);
}

int rrp_taint(int k, int pos, int line, int value)
{
    return rrp_cond_at(k, pos, line, value, 1);
}

int rrp_end(int k, int line, int value)
{
    rrp_stack *s;
    rrp_eval *e;
    int at, len, now;
    if (!rrp_tracing || rrp_closed)
        return value;
    s = rrp_tls;
    if (s != NULL && s->overflow > 0) {
        s->overflow--;
        rrp_bump(&rrp_an_interrupted);
        return value;
    }
    at = (s != NULL) ? rrp_find(s, k) : -1;
    if (at < 0) {
        rrp_bump(&rrp_an_outnostart);
        return value;
    }
    while (s->depth - 1 > at) {
        s->depth--;
        rrp_bump(&rrp_an_interrupted);
    }
    e = &s->ev[at];
    s->depth = at;
    if (!rrp_site_ok(k, line) && !e->bad) {
        e->bad = 1;
        rrp_bump(&rrp_an_site);
    }
    now = __atomic_load_n(&rrp_current, __ATOMIC_SEQ_CST);
    if (e->bad || e->n == 0 || e->test != now) {
        if (!e->bad)
            rrp_bump(&rrp_an_interrupted);
        return value;
    }
    len = (int)strlen(e->tok);
    if (len + 24 >= RRP_TOKEN_MAX)
        return value;
    snprintf(e->tok + len - 1, (size_t)(RRP_TOKEN_MAX - len + 1), ">%c%s",
             value ? 'T' : 'F', e->taint ? "!side-effect" : "");
    pthread_mutex_lock(&rrp_lock);
    if (!rrp_closed)
        rrp_count(e->test, k, e->tok);
    pthread_mutex_unlock(&rrp_lock);
    return value;
}

void rrp_leave(int k, int serial)
{
    rrp_stack *s = rrp_tls;
    (void)k;
    if (s == NULL || s->depth == 0)
        return;
    if (s->ev[s->depth - 1].serial == serial) { /* still open: an exception passed through it */
        s->depth--;
        rrp_bump(&rrp_an_interrupted);
    }
}

void rrp_loaded(const int *ks, int n)
{
    int i;
    rrp_setup();
    if (!rrp_tracing)
        return;
    pthread_mutex_lock(&rrp_lock);
    for (i = 0; i < n; i++) {
        if (ks[i] >= 0 && ks[i] < rrp_nsites)
            rrp_site_loaded[ks[i]] = 1;
    }
    if (rrp_in_test)
        rrp_emit_loaded();
    pthread_mutex_unlock(&rrp_lock);
}
