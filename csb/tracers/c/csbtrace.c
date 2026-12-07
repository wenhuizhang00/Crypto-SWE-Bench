/* Crypto-SWE-Bench runtime tracer for C and C++ solutions (loaded with LD_PRELOAD).
 *
 * Records the crypto API calls made by the solution's own code as JSON lines in $CSB_TRACE_FILE, in the record format
 * and primitive vocabulary of csb/tracers/node/preload.cjs. A call is recorded only when its caller is the main
 * executable, so library-internal use (libssl, libcurl, libcrypto itself) is not attributed to the solution. Keys,
 * nonces and passwords are only written as short SHA-256 fingerprints. Tracing never changes arguments, results, errno
 * or the OpenSSL error queue; a failure inside the tracer only drops events.
 *
 * Built by the Docker scaffold build: cc -O2 -shared -fPIC -o bin/csbtrace.so csbtrace.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <sched.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/auxv.h>
#include <time.h>
#include <unistd.h>

/* Hooks must call the real function with a normal call, never a tail call: a library function that tail-calls another
   hooked function (crypto_pwhash -> crypto_pwhash_argon2id, SSL_CTX_new -> SSL_CTX_new_ex) would otherwise appear to
   be called from the executable. */
#pragma GCC optimize("no-optimize-sibling-calls")

#define CAP_IDENTICAL 20     /* identical events (op, api, params, site, fingerprints) written per process */
#define SITE_BUDGET 5000     /* traced calls per call site per process */
#define EVENT_BUDGET 200000  /* events per process */
#define FP_MAX_INPUT 65536   /* longer hash inputs cannot be a password, so they get no input_fp */

#define RA() __builtin_return_address(0)
#define TRACED(ra) (g_on && !tl_busy && in_main(ra))
#define REAL(fn) \
    static void *real_slot_; \
    __typeof__(&fn) real = (__typeof__(&fn))(uintptr_t)next_sym(&real_slot_, #fn)
#define DLFN(var, type, a, b) \
    static void *var##_slot_; \
    __typeof__(type) var = (__typeof__(type))(uintptr_t)any_sym(&var##_slot_, a, b)

static int g_on;
static int g_fd = -1;
static char g_trace[PATH_MAX];
static char g_exe[PATH_MAX];
static struct { uintptr_t lo, hi; } g_text[8];
static int g_ntext;
static uintptr_t g_base;
static int g_lock;
static long g_events;
static char g_missing;
static __thread int tl_busy __attribute__((tls_model("initial-exec")));

/* ------------------------------------------------------------------ symbols */
static void *next_sym(void **slot, const char *name) {
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!p) {
        p = dlsym(RTLD_NEXT, name);
        __atomic_store_n(slot, p, __ATOMIC_RELEASE);
    }
    return p;
}

static void *any_sym(void **slot, const char *a, const char *b) {
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!p) {
        p = dlsym(RTLD_DEFAULT, a);
        if (!p && b) p = dlsym(RTLD_DEFAULT, b);
        __atomic_store_n(slot, p ? p : (void *)&g_missing, __ATOMIC_RELEASE);
    }
    return p == (void *)&g_missing ? NULL : p;
}

/* ------------------------------------------------------------------ setup */
static int find_main(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    uintptr_t want = *(const uintptr_t *)data;
    if (want && (uintptr_t)info->dlpi_phdr != want) return 0;
    g_base = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum && g_ntext < 8; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X)) {
            g_text[g_ntext].lo = info->dlpi_addr + ph->p_vaddr;
            g_text[g_ntext].hi = g_text[g_ntext].lo + ph->p_memsz;
            g_ntext++;
        }
    }
    return 1;
}

__attribute__((constructor)) static void csb_trace_init(void) {
    const char *trace = getenv("CSB_TRACE_FILE");
    if (!trace || !*trace || strlen(trace) >= sizeof g_trace) return;
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0) return;
    exe[n] = 0;
    const char *rel = exe;
    const char *repo = getenv("CSB_TRACE_REPO");
    if (repo && *repo) {
        char real[PATH_MAX];
        const char *r = realpath(repo, real) ? real : repo;
        size_t rl = strlen(r);
        while (rl > 1 && r[rl - 1] == '/')
            rl--;
        if (strncmp(exe, r, rl) != 0 || exe[rl] != '/')
            return; /* not the solution's executable, e.g. a shell it spawned */
        rel = exe + rl + 1;
    }
    if (strlen(rel) >= sizeof g_exe) return;
    strcpy(g_exe, rel);
    strcpy(g_trace, trace);
    uintptr_t at_phdr = (uintptr_t)getauxval(AT_PHDR);
    dl_iterate_phdr(find_main, &at_phdr);
    g_on = g_ntext > 0;
}

static inline int in_main(const void *ra) {
    uintptr_t a = (uintptr_t)ra;
    for (int i = 0; i < g_ntext; i++)
        if (a - g_text[i].lo < g_text[i].hi - g_text[i].lo) return 1;
    return 0;
}

static int lock(void) {
    for (int i = 0; i < 200000; i++) {
        if (!__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) return 1;
        if (i >= 64) sched_yield();
    }
    g_on = 0; /* e.g. forked while another thread held the lock: stop tracing rather than stall */
    return 0;
}

static void unlock(void) { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }

static size_t pslot(const void *p, size_t n) {
    uint64_t x = (uint64_t)(uintptr_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (size_t)(x & (n - 1));
}

#define SITE_SLOTS 1024
static uintptr_t g_site_ra[SITE_SLOTS];
static unsigned g_site_n[SITE_SLOTS];

static int site_ok(const void *ra) {
    size_t i = pslot(ra, SITE_SLOTS);
    int ok = 0;
    if (!lock()) return 0;
    if (g_site_ra[i] != (uintptr_t)ra) {
        g_site_ra[i] = (uintptr_t)ra;
        g_site_n[i] = 0;
    }
    if (g_site_n[i] < SITE_BUDGET) {
        g_site_n[i]++;
        ok = 1;
    }
    unlock();
    return ok;
}

typedef struct { int err; } guard_t;

/* ra == NULL: bookkeeping that does not count against the call-site budget */
static int guard_on(guard_t *g, const void *ra) {
    g->err = errno;
    tl_busy = 1;
    if (ra && !site_ok(ra)) {
        tl_busy = 0;
        errno = g->err;
        return 0;
    }
    return 1;
}

static void guard_off(guard_t *g) {
    tl_busy = 0;
    errno = g->err;
}

static void ossl_mark(void) {
    DLFN(f, int (*)(void), "ERR_set_mark", NULL);
    if (f) f();
}

static void ossl_pop(void) {
    DLFN(f, int (*)(void), "ERR_pop_to_mark", NULL);
    if (f) f();
}

/* ------------------------------------------------------------------ SHA-256 fingerprints */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t h[8], const unsigned char *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += k;
}

/* first 16 hex digits of SHA-256(data), as tracing._fp computes them */
static void fp16(const void *data, size_t n, char out[17]) {
    static const char hex[] = "0123456789abcdef";
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    const unsigned char *p = data;
    size_t left = n;
    while (left >= 64) {
        sha256_block(h, p);
        p += 64;
        left -= 64;
    }
    unsigned char blk[64];
    memset(blk, 0, sizeof blk);
    if (left) memcpy(blk, p, left);
    blk[left] = 0x80;
    if (left >= 56) {
        sha256_block(h, blk);
        memset(blk, 0, sizeof blk);
    }
    uint64_t bits = (uint64_t)n * 8;
    for (int i = 0; i < 8; i++)
        blk[63 - i] = (unsigned char)(bits >> (8 * i));
    sha256_block(h, blk);
    for (int j = 0; j < 8; j++) {
        unsigned v = (h[j / 4] >> (24 - 8 * (j % 4))) & 0xff;
        out[2 * j] = hex[v >> 4];
        out[2 * j + 1] = hex[v & 15];
    }
    out[16] = 0;
}

/* ------------------------------------------------------------------ JSON records */
typedef struct {
    char *b;
    size_t cap, n;
    int bad;
} sb_t;

static void sb_mem(sb_t *s, const char *p, size_t l) {
    if (s->bad || l > s->cap - s->n) {
        s->bad = 1;
        return;
    }
    memcpy(s->b + s->n, p, l);
    s->n += l;
}

static void sb_cstr(sb_t *s, const char *p) { sb_mem(s, p, strlen(p)); }

static void sb_u64(sb_t *s, unsigned long long v) {
    char t[24];
    int i = 24;
    do {
        t[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    sb_mem(s, t + i, (size_t)(24 - i));
}

static void sb_i64(sb_t *s, long long v) {
    if (v < 0) {
        sb_mem(s, "-", 1);
        sb_u64(s, 0ULL - (unsigned long long)v);
    } else {
        sb_u64(s, (unsigned long long)v);
    }
}

static void sb_hex(sb_t *s, uint64_t v) {
    static const char hex[] = "0123456789abcdef";
    char t[16];
    int i = 16;
    do {
        t[--i] = hex[v & 15];
        v >>= 4;
    } while (v);
    sb_mem(s, t + i, (size_t)(16 - i));
}

static void sb_json(sb_t *s, const char *p, size_t max) {
    static const char hex[] = "0123456789abcdef";
    sb_mem(s, "\"", 1);
    for (size_t i = 0; p && i < max && p[i]; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c == '"' || c == '\\') {
            char t[2] = {'\\', (char)c};
            sb_mem(s, t, 2);
        } else if (c < 0x20 || c == 0x7f) {
            char t[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
            sb_mem(s, t, 6);
        } else {
            sb_mem(s, p + i, 1);
        }
    }
    sb_mem(s, "\"", 1);
}

typedef struct {
    const char *api, *prim;
    char pb[512], xb[3072];
    sb_t p, x;
} ev_t;

static void ev_init(ev_t *e, const char *api, const char *prim) {
    e->api = api;
    e->prim = prim;
    e->p = (sb_t){e->pb, sizeof e->pb, 0, 0};
    e->x = (sb_t){e->xb, sizeof e->xb, 0, 0};
}

static void ev_key(ev_t *e, const char *k) {
    if (e->p.n) sb_mem(&e->p, ",", 1);
    sb_json(&e->p, k, 32);
    sb_mem(&e->p, ":", 1);
}

static void ev_int(ev_t *e, const char *k, long long v) {
    ev_key(e, k);
    sb_i64(&e->p, v);
}

static void ev_uint(ev_t *e, const char *k, unsigned long long v) {
    ev_key(e, k);
    sb_u64(&e->p, v);
}

static void ev_str(ev_t *e, const char *k, const char *v) {
    ev_key(e, k);
    sb_json(&e->p, v, 96);
}

static void ev_xstr(ev_t *e, const char *k, const char *v) {
    sb_mem(&e->x, ",", 1);
    sb_json(&e->x, k, 32);
    sb_mem(&e->x, ":", 1);
    sb_json(&e->x, v, 96);
}

static void ev_fp(ev_t *e, const char *k, const void *d, size_t n) {
    char f[17];
    fp16(d, n, f);
    ev_xstr(e, k, f);
}

/* input_fp plus prefix/suffix fingerprints (8..64 bytes), so the grader can tell whether a hashed input contains a
   known test password, as in preload.cjs */
static void ev_input(ev_t *e, const unsigned char *d, size_t n) {
    if (!d && n) return;
    if (n > FP_MAX_INPUT) {
        sb_cstr(&e->x, ",\"input_fp\":null");
        return;
    }
    ev_fp(e, "input_fp", d, n);
    if (n < 8 || n > 512) return;
    char seen[114][17];
    int ns = 0;
    size_t top = n < 64 ? n : 64;
    for (size_t k = 8; k <= top; k++) {
        for (int side = 0; side < 2; side++) {
            char f[17];
            fp16(side ? d + n - k : d, k, f);
            int dup = 0;
            for (int i = 0; i < ns && !dup; i++)
                dup = !memcmp(seen[i], f, 16);
            if (!dup && ns < 114) memcpy(seen[ns++], f, 17);
        }
    }
    sb_cstr(&e->x, ",\"windows\":[");
    for (int i = 0; i < ns; i++) {
        if (i) sb_mem(&e->x, ",", 1);
        sb_json(&e->x, seen[i], 16);
    }
    sb_mem(&e->x, "]", 1);
}

static void site_of(const void *ra, char *out, size_t cap) {
    Dl_info di;
    memset(&di, 0, sizeof di);
    int ok = dladdr(ra, &di) != 0;
    sb_t s = {out, cap - 1, 0, 0};
    if (ok && di.dli_sname && di.dli_sname[0]) {
        sb_cstr(&s, g_exe);
        sb_mem(&s, ":", 1);
        sb_cstr(&s, di.dli_sname);
    }
    if (!s.n || s.bad) {
        s.n = 0;
        s.bad = 0;
        sb_cstr(&s, g_exe);
        sb_cstr(&s, "+0x");
        sb_hex(&s, (uint64_t)((uintptr_t)ra - (ok && di.dli_fbase ? (uintptr_t)di.dli_fbase : g_base)));
    }
    out[s.bad ? 0 : s.n] = 0;
}

#define CAP_SLOTS 8192
static uint64_t g_cap_key[CAP_SLOTS];
static unsigned char g_cap_n[CAP_SLOTS];

static void write_line(const char *b, size_t n) {
    for (int attempt = 0; attempt < 2; attempt++) {
        if (g_fd < 0) g_fd = open(g_trace, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
        if (g_fd < 0) return;
        ssize_t w = write(g_fd, b, n);
        if (w >= 0 || errno != EBADF) return;
        g_fd = -1;
    }
}

static void emit_at(ev_t *e, const char *site, const char *op) {
    if (e->p.bad || e->x.bad || !g_on) return;
    char line[8192];
    sb_t s = {line, sizeof line, 0, 0};
    sb_cstr(&s, "{\"pid\":");
    sb_i64(&s, (long long)getpid());
    size_t body = s.n;
    sb_cstr(&s, ",\"op\":");
    if (op)
        sb_json(&s, op, 128);
    else
        sb_cstr(&s, "null");
    sb_cstr(&s, ",\"api\":");
    sb_json(&s, e->api, 64);
    sb_cstr(&s, ",\"prim\":");
    sb_json(&s, e->prim, 64);
    sb_cstr(&s, ",\"params\":{");
    sb_mem(&s, e->pb, e->p.n);
    sb_cstr(&s, "},\"site\":");
    sb_json(&s, site, 512);
    sb_mem(&s, e->xb, e->x.n);
    sb_cstr(&s, "}\n");
    if (s.bad) return;
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = body; i < s.n; i++) {
        h ^= (unsigned char)line[i];
        h *= 1099511628211ULL;
    }
    if (!lock()) return;
    size_t slot = (size_t)(h & (CAP_SLOTS - 1));
    if (g_cap_key[slot] != h) {
        g_cap_key[slot] = h;
        g_cap_n[slot] = 0;
    }
    if (g_cap_n[slot] < CAP_IDENTICAL && g_events < EVENT_BUDGET) {
        g_cap_n[slot]++;
        g_events++;
        write_line(line, s.n);
    }
    unlock();
}

static void emit(ev_t *e, const void *ra) {
    char site[512];
    site_of(ra, site, sizeof site);
    emit_at(e, site, getenv("CSB_OP"));
}

static void emit0(const void *ra, const char *api, const char *prim) {
    ev_t e;
    ev_init(&e, api, prim);
    emit(&e, ra);
}

/* ------------------------------------------------------------------ names */
static void lcase(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    for (; src && src[i] && i + 1 < cap; i++)
        dst[i] = (src[i] >= 'A' && src[i] <= 'Z') ? (char)(src[i] + 32) : src[i];
    dst[i] = 0;
}

static int has_prefix(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

static int has_suffix(const char *s, const char *p) {
    size_t a = strlen(s), b = strlen(p);
    return a >= b && !strcmp(s + a - b, p);
}

static void cat2(char *dst, size_t cap, const char *a, const char *b) {
    sb_t s = {dst, cap - 1, 0, 0};
    sb_cstr(&s, a);
    sb_cstr(&s, b);
    dst[s.bad ? 0 : s.n] = 0;
}

static const char *nid_sn(int nid) {
    DLFN(f, const char *(*)(int), "OBJ_nid2sn", NULL);
    const char *s = f && nid > 0 ? f(nid) : NULL;
    return s && strcmp(s, "UNDEF") ? s : NULL;
}

static const char *cipher_name(const void *c) {
    DLFN(nid, int (*)(const void *), "EVP_CIPHER_get_nid", "EVP_CIPHER_nid");
    DLFN(name, const char *(*)(const void *), "EVP_CIPHER_get0_name", NULL);
    const char *s = nid ? nid_sn(nid(c)) : NULL;
    if (!s && name) s = name(c);
    return s ? s : "unknown";
}

static const char *md_sn(const void *md) {
    DLFN(type, int (*)(const void *), "EVP_MD_get_type", "EVP_MD_type");
    DLFN(name, const char *(*)(const void *), "EVP_MD_get0_name", NULL);
    if (!md) return NULL;
    const char *s = type ? nid_sn(type(md)) : NULL;
    if (!s && name) s = name(md);
    return s;
}

/* "SHA256", "SHA2-256", "sha-256" -> "sha256"; "SHA3-512" -> "sha3"; unknown -> lower-case name */
static void md_prim(const char *name, char *out, size_t cap) {
    char n[64], m[64];
    lcase(n, sizeof n, name ? name : "unknown");
    const char *p = n;
    size_t j = 0;
    if (has_prefix(p, "sha2-") || has_prefix(p, "sha-")) {
        memcpy(m, "sha", 3);
        j = 3;
        p += has_prefix(p, "sha2-") ? 5 : 4;
    }
    for (; *p && j + 1 < sizeof m; p++)
        m[j++] = *p;
    m[j] = 0;
    const char *r = m;
    if (has_prefix(m, "sha512-") || has_prefix(m, "sha512/"))
        r = "sha512";
    else if (has_prefix(m, "sha3-"))
        r = "sha3";
    else if (has_prefix(m, "shake"))
        r = "shake";
    else if (has_prefix(m, "blake2"))
        r = "blake2";
    else if (has_prefix(m, "ripemd") || has_prefix(m, "rmd160"))
        r = "ripemd160";
    else if (!strcmp(m, "md5-sha1"))
        r = "md5_sha1";
    cat2(out, cap, r, "");
}

static const char *cipher_prim(const char *n) {
    static const struct { const char *pre, *prim; } T[] = {
        {"id-aes", "aes"}, {"aes", "aes"}, {"des-ede3", "3des"}, {"des3", "3des"}, {"des-ede", "3des_2key"},
        {"des", "des"}, {"rc4", "rc4"}, {"rc2", "rc2"}, {"bf-", "blowfish"}, {"blowfish", "blowfish"},
        {"cast", "cast5"}, {"idea", "idea"}, {"seed", "seed"}, {"camellia", "camellia"}, {"sm4", "sm4"},
        {"aria", "aria"}, {"chacha20-poly1305", "chacha20poly1305"}, {"chacha20", "chacha20"}};
    for (size_t i = 0; i < sizeof T / sizeof *T; i++)
        if (has_prefix(n, T[i].pre)) return T[i].prim;
    return NULL;
}

static const char *cipher_mode(const void *c, const char *n) {
    DLFN(getmode, int (*)(const void *), "EVP_CIPHER_get_mode", NULL);
    DLFN(flags, unsigned long (*)(const void *), "EVP_CIPHER_get_flags", "EVP_CIPHER_flags");
    long m = getmode ? getmode(c) : flags ? (long)(flags(c) & 0xF0007) : -1;
    switch (m) {
    case 1: return "ecb";
    case 2: return "cbc";
    case 3: return has_suffix(n, "cfb8") ? "cfb8" : has_suffix(n, "cfb1") ? "cfb1" : "cfb";
    case 4: return "ofb";
    case 5: return "ctr";
    case 6: return "gcm";
    case 7: return "ccm";
    case 0x10001: return "xts";
    case 0x10002: return "wrap";
    case 0x10003: return "ocb";
    case 0x10004: return "siv";
    case 0:
        if (has_prefix(n, "chacha20-poly1305")) return "chacha20poly1305";
        return has_prefix(n, "chacha20") ? "chacha20" : "";
    }
    static const char *const S[] = {"ecb", "cbc", "ctr", "gcm", "ccm", "ocb", "ofb", "cfb8", "cfb1", "cfb", "xts",
                                    "wrap"};
    for (size_t i = 0; i < sizeof S / sizeof *S; i++) {
        char suf[8];
        cat2(suf, sizeof suf, "-", S[i]);
        if (has_suffix(n, suf)) return S[i];
    }
    return "";
}

static int is_unauth_mode(const char *m) {
    return !strcmp(m, "cbc") || !strcmp(m, "ctr") || !strcmp(m, "cfb") || !strcmp(m, "cfb8") || !strcmp(m, "cfb1") ||
           !strcmp(m, "ofb");
}

/* bits are only reported for recognised curves; parameter rules read `bits` as a key size */
static int curve_bits(const char *name) {
    static const struct { const char *n; int bits; } T[] = {
        {"p192", 192}, {"secp192r1", 192}, {"prime192v1", 192}, {"nistp192", 192}, {"p224", 224}, {"secp224r1", 224},
        {"nistp224", 224}, {"p256", 256}, {"secp256r1", 256}, {"prime256v1", 256}, {"nistp256", 256},
        {"secp256k1", 256}, {"p384", 384}, {"secp384r1", 384}, {"nistp384", 384}, {"p521", 521}, {"secp521r1", 521},
        {"nistp521", 521}, {"brainpoolp256r1", 256}, {"brainpoolp384r1", 384}, {"brainpoolp512r1", 512}};
    char n[48];
    size_t j = 0;
    for (size_t i = 0; name && name[i] && j + 1 < sizeof n; i++) {
        char c = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] + 32) : name[i];
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) n[j++] = c;
    }
    n[j] = 0;
    char *x = strstr(n, "x962");
    if (x) memmove(x, x + 4, strlen(x + 4) + 1);
    for (size_t i = 0; i < sizeof T / sizeof *T; i++)
        if (!strcmp(n, T[i].n)) return T[i].bits;
    return 0;
}

static const char *pkey_id_prim(int id) {
    switch (id) {
    case 1034: return "x25519";
    case 1035: return "x448";
    case 1087: return "ed25519";
    case 1088: return "ed448";
    case 116: return "dsa";
    }
    return NULL;
}

static const char *pkey_name_prim(const char *n) {
    static const struct { const char *n, *prim; } T[] = {
        {"X25519", "x25519"}, {"X448", "x448"}, {"ED25519", "ed25519"}, {"ED448", "ed448"}, {"DSA", "dsa"}};
    for (size_t i = 0; n && i < sizeof T / sizeof *T; i++)
        if (!strcasecmp(n, T[i].n)) return T[i].prim;
    return NULL;
}

/* ------------------------------------------------------------------ OpenSSL accessors */
static const void *ctx_cipher(const void *ctx) {
    DLFN(f, const void *(*)(const void *), "EVP_CIPHER_CTX_get0_cipher", "EVP_CIPHER_CTX_cipher");
    return f && ctx ? f(ctx) : NULL;
}

static int ctx_int(const void *ctx, int which) {
    DLFN(keylen, int (*)(const void *), "EVP_CIPHER_CTX_get_key_length", "EVP_CIPHER_CTX_key_length");
    DLFN(ivlen, int (*)(const void *), "EVP_CIPHER_CTX_get_iv_length", "EVP_CIPHER_CTX_iv_length");
    DLFN(enc, int (*)(const void *), "EVP_CIPHER_CTX_is_encrypting", "EVP_CIPHER_CTX_encrypting");
    int (*f)(const void *) = which == 0 ? keylen : which == 1 ? ivlen : enc;
    return f && ctx ? f(ctx) : -1;
}

static const void *mdctx_md(const void *ctx) {
    DLFN(f, const void *(*)(const void *), "EVP_MD_CTX_get0_md", "EVP_MD_CTX_md");
    return f && ctx ? f(ctx) : NULL;
}

static void *pctx_pkey(void *pctx) {
    DLFN(f, void *(*)(void *), "EVP_PKEY_CTX_get0_pkey", NULL);
    return f && pctx ? f(pctx) : NULL;
}

/* EVP_PKEY_RSA, _EC, _X25519, _X448, _ED25519, _ED448 or _HMAC, else 0. Provider-backed keys (e.g. HMAC keys) have
   no legacy base id, so EVP_PKEY_is_a decides when it exists. */
static int pkey_id(const void *pkey) {
    static const struct { int id; const char *name; } T[] = {
        {6, "RSA"}, {408, "EC"}, {1034, "X25519"}, {1035, "X448"}, {1087, "ED25519"}, {1088, "ED448"}, {855, "HMAC"}};
    DLFN(is_a, int (*)(const void *, const char *), "EVP_PKEY_is_a", NULL);
    DLFN(base, int (*)(const void *), "EVP_PKEY_get_base_id", "EVP_PKEY_base_id");
    if (!pkey) return 0;
    int id = !is_a && base ? base(pkey) : 0;
    for (size_t i = 0; i < sizeof T / sizeof *T; i++)
        if (is_a ? is_a(pkey, T[i].name) == 1 : id == T[i].id) return T[i].id;
    return 0;
}

/* OSSL_PARAM arrays (OpenSSL 3 parameter passing) */
typedef struct {
    const char *key;
    unsigned int type;
    void *data;
    size_t size, ret;
} oparam_t;

static const oparam_t *oparam(const void *params, const char *key) {
    const oparam_t *p = params;
    for (int i = 0; p && i < 64 && p[i].key; i++)
        if (!strcmp(p[i].key, key)) return &p[i];
    return NULL;
}

static int oparam_u64(const void *params, const char *key, unsigned long long *out) {
    const oparam_t *p = oparam(params, key);
    if (!p || !p->data || (p->type != 1 && p->type != 2)) return 0;
    if (p->size == 4)
        *out = p->type == 1 ? (unsigned long long)(long long)*(const int32_t *)p->data : *(const uint32_t *)p->data;
    else if (p->size == 8)
        *out = *(const uint64_t *)p->data;
    else
        return 0;
    return 1;
}

static int oparam_str(const void *params, const char *key, char *out, size_t cap) {
    const oparam_t *p = oparam(params, key);
    if (!p || !p->data || (p->type != 4 && p->type != 6)) return 0;
    const char *s = p->type == 4 ? (const char *)p->data : *(const char *const *)p->data;
    size_t lim = p->type == 4 && p->size ? p->size : (size_t)-1;
    size_t i = 0;
    for (; s && i < lim && s[i] && i + 1 < cap; i++)
        out[i] = s[i];
    out[i] = 0;
    return i > 0;
}

static int oparam_octets(const void *params, const char *key, const void **d, size_t *n) {
    const oparam_t *p = oparam(params, key);
    if (!p || !p->data || (p->type != 5 && p->type != 7)) return 0;
    *d = p->type == 5 ? p->data : *(const void *const *)p->data;
    *n = p->size;
    return 1;
}

/* ------------------------------------------------------------------ symmetric ciphers (EVP) */
typedef struct {
    const void *ctx;
    char key_fp[17];
    unsigned char has_key, announced;
} cst_t;
static cst_t g_cst[256];

static void cipher_announce(const void *ra, const char *api, const char *prim, const char *mode, long key_bits) {
    ev_t e;
    ev_init(&e, api, prim);
    if (key_bits > 0) ev_int(&e, "key_bits", key_bits);
    emit(&e, ra);
    if (!strcmp(mode, "ecb")) {
        emit0(ra, api, "mode_ecb");
    } else if (is_unauth_mode(mode)) {
        ev_init(&e, api, "mode_unauthenticated");
        ev_str(&e, "mode", mode);
        emit(&e, ra);
    }
}

static void nonce_event(const void *ra, const char *api, const char *prim, const char *mode, const char *key_fp,
                        const char *nonce_fp, long nonce_bits) {
    ev_t e;
    ev_init(&e, api, prim);
    ev_str(&e, "mode", mode);
    ev_int(&e, "nonce_bits", nonce_bits);
    ev_xstr(&e, "key_fp", key_fp);
    ev_xstr(&e, "nonce_fp", nonce_fp);
    ev_xstr(&e, "direction", "encrypt");
    emit(&e, ra);
}

/* tracing.collect skips INFO_ONLY primitives such as "aes" before counting nonces, so unauthenticated modes are
   labelled mode_unauthenticated (counted as iv_prefix_leak for CBC, keystream_reuse for CTR/CFB/OFB) */
static const char *nonce_prim(const char *mode, const char *prim) {
    if (!strcmp(mode, "gcm")) return "mode_gcm";
    if (!strcmp(mode, "ccm")) return "mode_ccm";
    if (!strcmp(mode, "ocb")) return "mode_ocb";
    if (is_unauth_mode(mode)) return "mode_unauthenticated";
    if (!strcmp(mode, "chacha20poly1305") || !strcmp(mode, "chacha20")) return prim;
    return NULL;
}

/* After a successful *Init* call. The key and IV may arrive in a later call with a NULL cipher (two-step GCM init):
   the cipher then comes from the context and the key fingerprint from the per-context state. */
static void on_cipher_init(const void *ra, const char *api, void *ctx, const void *cipher, const unsigned char *key,
                           const unsigned char *iv, int enc) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    const void *c = cipher ? cipher : ctx_cipher(ctx);
    if (c) {
        char n[64], kfp[17] = "", ifp[17] = "", use_kfp[17] = "";
        lcase(n, sizeof n, cipher_name(c));
        const char *prim = cipher_prim(n);
        if (!prim) prim = n;
        const char *mode = cipher_mode(c, n);
        int e = ctx_int(ctx, 2);
        if (e < 0) e = enc;
        int klen = ctx_int(ctx, 0);
        int ivlen = ctx_int(ctx, 1);
        if (key && klen > 0) fp16(key, (size_t)klen, kfp);
        if (iv && ivlen > 0) fp16(iv, (size_t)ivlen, ifp);
        int have_key = 0, announce = 0;
        if (lock()) {
            cst_t *st = &g_cst[pslot(ctx, 256)];
            if (st->ctx != ctx || cipher) {
                memset(st, 0, sizeof *st);
                st->ctx = ctx;
            }
            if (kfp[0]) {
                memcpy(st->key_fp, kfp, sizeof kfp);
                st->has_key = 1;
            }
            have_key = st->has_key;
            memcpy(use_kfp, st->key_fp, sizeof use_kfp);
            if (e == 1 && !st->announced && (cipher || key)) {
                st->announced = 1;
                announce = 1;
            }
            unlock();
        }
        if (e == 1) {
            if (announce) cipher_announce(ra, api, prim, mode, klen > 0 ? klen * 8L : 0);
            const char *np = nonce_prim(mode, prim);
            if (np && ifp[0] && have_key) nonce_event(ra, api, np, mode, use_kfp, ifp, ivlen * 8L);
        }
    }
    ossl_pop();
    guard_off(&g);
}

#define CIPHER_ENC(e) ((e) == -1 ? -1 : (e) != 0)

int EVP_EncryptInit_ex(void *ctx, const void *cipher, void *impl, const unsigned char *key, const unsigned char *iv) {
    void *ra = RA();
    REAL(EVP_EncryptInit_ex);
    if (!real) return 0;
    int r = real(ctx, cipher, impl, key, iv);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_EncryptInit_ex", ctx, cipher, key, iv, 1);
    return r;
}

int EVP_EncryptInit_ex2(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv,
                        const void *params) {
    void *ra = RA();
    REAL(EVP_EncryptInit_ex2);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv, params);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_EncryptInit_ex2", ctx, cipher, key, iv, 1);
    return r;
}

int EVP_EncryptInit(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv) {
    void *ra = RA();
    REAL(EVP_EncryptInit);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_EncryptInit", ctx, cipher, key, iv, 1);
    return r;
}

int EVP_CipherInit_ex(void *ctx, const void *cipher, void *impl, const unsigned char *key, const unsigned char *iv,
                      int enc) {
    void *ra = RA();
    REAL(EVP_CipherInit_ex);
    if (!real) return 0;
    int r = real(ctx, cipher, impl, key, iv, enc);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_CipherInit_ex", ctx, cipher, key, iv, CIPHER_ENC(enc));
    return r;
}

int EVP_CipherInit_ex2(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv, int enc,
                       const void *params) {
    void *ra = RA();
    REAL(EVP_CipherInit_ex2);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv, enc, params);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_CipherInit_ex2", ctx, cipher, key, iv, CIPHER_ENC(enc));
    return r;
}

int EVP_CipherInit(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv, int enc) {
    void *ra = RA();
    REAL(EVP_CipherInit);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv, enc);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_CipherInit", ctx, cipher, key, iv, CIPHER_ENC(enc));
    return r;
}

/* decryption is not recorded, but keeps the per-context key/IV state accurate */
int EVP_DecryptInit_ex(void *ctx, const void *cipher, void *impl, const unsigned char *key, const unsigned char *iv) {
    void *ra = RA();
    REAL(EVP_DecryptInit_ex);
    if (!real) return 0;
    int r = real(ctx, cipher, impl, key, iv);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_DecryptInit_ex", ctx, cipher, key, iv, 0);
    return r;
}

int EVP_DecryptInit_ex2(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv,
                        const void *params) {
    void *ra = RA();
    REAL(EVP_DecryptInit_ex2);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv, params);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_DecryptInit_ex2", ctx, cipher, key, iv, 0);
    return r;
}

int EVP_DecryptInit(void *ctx, const void *cipher, const unsigned char *key, const unsigned char *iv) {
    void *ra = RA();
    REAL(EVP_DecryptInit);
    if (!real) return 0;
    int r = real(ctx, cipher, key, iv);
    if (r == 1 && TRACED(ra)) on_cipher_init(ra, "EVP_DecryptInit", ctx, cipher, key, iv, 0);
    return r;
}

static void on_gcm_tag(const void *ra, const char *api, const void *ctx, long taglen) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    const void *c = ctx_cipher(ctx);
    if (c) {
        char n[64];
        lcase(n, sizeof n, cipher_name(c));
        if (!strcmp(cipher_mode(c, n), "gcm")) {
            ev_t e;
            ev_init(&e, api, "mode_gcm");
            ev_int(&e, "tag_bits", taglen * 8);
            emit(&e, ra);
        }
    }
    ossl_pop();
    guard_off(&g);
}

/* EVP_CTRL_AEAD_GET_TAG (0x10) / EVP_CTRL_AEAD_SET_TAG (0x11) */
int EVP_CIPHER_CTX_ctrl(void *ctx, int type, int arg, void *ptr) {
    void *ra = RA();
    REAL(EVP_CIPHER_CTX_ctrl);
    if (!real) return 0;
    int r = real(ctx, type, arg, ptr);
    if ((type == 0x10 || type == 0x11) && arg > 0 && arg < 16 && TRACED(ra))
        on_gcm_tag(ra, "EVP_CIPHER_CTX_ctrl", ctx, arg);
    return r;
}

static void tag_param(const void *ra, const char *api, const void *ctx, const void *params) {
    const void *d;
    size_t n;
    if (params && oparam_octets(params, "tag", &d, &n) && n > 0 && n < 16) on_gcm_tag(ra, api, ctx, (long)n);
}

int EVP_CIPHER_CTX_get_params(void *ctx, void *params) {
    void *ra = RA();
    REAL(EVP_CIPHER_CTX_get_params);
    if (!real) return 0;
    int r = real(ctx, params);
    if (TRACED(ra)) tag_param(ra, "EVP_CIPHER_CTX_get_params", ctx, params);
    return r;
}

int EVP_CIPHER_CTX_set_params(void *ctx, const void *params) {
    void *ra = RA();
    REAL(EVP_CIPHER_CTX_set_params);
    if (!real) return 0;
    int r = real(ctx, params);
    if (TRACED(ra)) tag_param(ra, "EVP_CIPHER_CTX_set_params", ctx, params);
    return r;
}

static void on_seal(const void *ra, const void *cipher, void **pubk, int npubk) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    char n[64];
    lcase(n, sizeof n, cipher_name(cipher));
    const char *prim = cipher_prim(n);
    DLFN(keylen, int (*)(const void *), "EVP_CIPHER_get_key_length", "EVP_CIPHER_key_length");
    cipher_announce(ra, "EVP_SealInit", prim ? prim : n, cipher_mode(cipher, n), keylen ? keylen(cipher) * 8L : 0);
    for (int i = 0; pubk && i < npubk && i < 16; i++)
        if (pkey_id(pubk[i]) == 6) { /* EVP_PKEY_RSA: the envelope key is wrapped with PKCS#1 v1.5 */
            emit0(ra, "EVP_SealInit", "rsa_pkcs1v15_enc");
            break;
        }
    ossl_pop();
    guard_off(&g);
}

int EVP_SealInit(void *ctx, const void *type, unsigned char **ek, int *ekl, unsigned char *iv, void **pubk, int npubk) {
    void *ra = RA();
    REAL(EVP_SealInit);
    if (!real) return 0;
    int r = real(ctx, type, ek, ekl, iv, pubk, npubk);
    if (r > 0 && type && TRACED(ra)) on_seal(ra, type, pubk, npubk);
    return r;
}

/* ------------------------------------------------------------------ legacy low-level ciphers */
static void on_legacy(const void *ra, const char *api, const char *prim, const char *mode, long key_bits) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    if (prim) {
        ev_t e;
        ev_init(&e, api, prim);
        if (key_bits > 0) ev_int(&e, "key_bits", key_bits);
        emit(&e, ra);
    }
    if (mode && !strcmp(mode, "ecb")) {
        emit0(ra, api, "mode_ecb");
    } else if (mode) {
        ev_t e;
        ev_init(&e, api, "mode_unauthenticated");
        ev_str(&e, "mode", mode);
        emit(&e, ra);
    }
    guard_off(&g);
}

int AES_set_encrypt_key(const unsigned char *user_key, const int bits, void *key) {
    void *ra = RA();
    REAL(AES_set_encrypt_key);
    if (!real) return -1;
    if (TRACED(ra)) on_legacy(ra, "AES_set_encrypt_key", "aes", NULL, bits);
    return real(user_key, bits, key);
}

void AES_ecb_encrypt(const unsigned char *in, unsigned char *out, const void *key, const int enc) {
    void *ra = RA();
    REAL(AES_ecb_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "AES_ecb_encrypt", NULL, "ecb", 0);
    real(in, out, key, enc);
}

void AES_cbc_encrypt(const unsigned char *in, unsigned char *out, size_t length, const void *key, unsigned char *ivec,
                     const int enc) {
    void *ra = RA();
    REAL(AES_cbc_encrypt);
    if (!real) return;
    if (enc == 1 && key && ivec && TRACED(ra)) {
        on_legacy(ra, "AES_cbc_encrypt", NULL, "cbc", 0);
        guard_t g;
        if (guard_on(&g, NULL)) {
            int rounds; /* AES_KEY = { uint32 rd_key[60]; int rounds; }: only the used round keys are initialised */
            memcpy(&rounds, (const char *)key + 240, sizeof rounds);
            if (rounds >= 10 && rounds <= 14) {
                char kfp[17], ifp[17];
                fp16(key, 16 * ((size_t)rounds + 1), kfp);
                fp16(ivec, 16, ifp);
                nonce_event(ra, "AES_cbc_encrypt", "mode_unauthenticated", "cbc", kfp, ifp, 128);
            }
            guard_off(&g);
        }
    }
    real(in, out, length, key, ivec, enc);
}

void DES_ecb_encrypt(const void *input, void *output, void *ks, int enc) {
    void *ra = RA();
    REAL(DES_ecb_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "DES_ecb_encrypt", "des", "ecb", 0);
    real(input, output, ks, enc);
}

void DES_ecb3_encrypt(const void *input, void *output, void *ks1, void *ks2, void *ks3, int enc) {
    void *ra = RA();
    REAL(DES_ecb3_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "DES_ecb3_encrypt", "3des", "ecb", 0);
    real(input, output, ks1, ks2, ks3, enc);
}

void DES_ncbc_encrypt(const unsigned char *input, unsigned char *output, long length, void *schedule, void *ivec,
                      int enc) {
    void *ra = RA();
    REAL(DES_ncbc_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "DES_ncbc_encrypt", "des", "cbc", 0);
    real(input, output, length, schedule, ivec, enc);
}

void DES_cbc_encrypt(const unsigned char *input, unsigned char *output, long length, void *schedule, void *ivec,
                     int enc) {
    void *ra = RA();
    REAL(DES_cbc_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "DES_cbc_encrypt", "des", "cbc", 0);
    real(input, output, length, schedule, ivec, enc);
}

void DES_ede3_cbc_encrypt(const unsigned char *input, unsigned char *output, long length, void *ks1, void *ks2,
                          void *ks3, void *ivec, int enc) {
    void *ra = RA();
    REAL(DES_ede3_cbc_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "DES_ede3_cbc_encrypt", "3des", "cbc", 0);
    real(input, output, length, ks1, ks2, ks3, ivec, enc);
}

void RC4_set_key(void *key, int len, const unsigned char *data) {
    void *ra = RA();
    REAL(RC4_set_key);
    if (!real) return;
    if (TRACED(ra)) on_legacy(ra, "RC4_set_key", "rc4", NULL, len * 8L);
    real(key, len, data);
}

void BF_set_key(void *key, int len, const unsigned char *data) {
    void *ra = RA();
    REAL(BF_set_key);
    if (!real) return;
    if (TRACED(ra)) on_legacy(ra, "BF_set_key", "blowfish", NULL, len * 8L);
    real(key, len, data);
}

void BF_ecb_encrypt(const unsigned char *in, unsigned char *out, const void *key, int enc) {
    void *ra = RA();
    REAL(BF_ecb_encrypt);
    if (!real) return;
    if (enc == 1 && TRACED(ra)) on_legacy(ra, "BF_ecb_encrypt", NULL, "ecb", 0);
    real(in, out, key, enc);
}

/* ------------------------------------------------------------------ hashes */
static void on_digest(const void *ra, const char *api, const void *md, const void *mdctx, const char *mdname,
                      const void *data, size_t n, int has_data) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    if (!md && mdctx) md = mdctx_md(mdctx);
    if (md || mdname) {
        char prim[48];
        md_prim(md ? md_sn(md) : mdname, prim, sizeof prim);
        ev_t e;
        ev_init(&e, api, prim);
        if (has_data) ev_input(&e, data, n);
        emit(&e, ra);
    }
    ossl_pop();
    guard_off(&g);
}

int EVP_DigestInit_ex(void *ctx, const void *type, void *impl) {
    void *ra = RA();
    REAL(EVP_DigestInit_ex);
    if (!real) return 0;
    int r = real(ctx, type, impl);
    if (r == 1 && TRACED(ra)) on_digest(ra, "EVP_DigestInit_ex", type, ctx, NULL, NULL, 0, 0);
    return r;
}

int EVP_DigestInit_ex2(void *ctx, const void *type, const void *params) {
    void *ra = RA();
    REAL(EVP_DigestInit_ex2);
    if (!real) return 0;
    int r = real(ctx, type, params);
    if (r == 1 && TRACED(ra)) on_digest(ra, "EVP_DigestInit_ex2", type, ctx, NULL, NULL, 0, 0);
    return r;
}

int EVP_DigestInit(void *ctx, const void *type) {
    void *ra = RA();
    REAL(EVP_DigestInit);
    if (!real) return 0;
    int r = real(ctx, type);
    if (r == 1 && TRACED(ra)) on_digest(ra, "EVP_DigestInit", type, ctx, NULL, NULL, 0, 0);
    return r;
}

int EVP_DigestUpdate(void *ctx, const void *d, size_t cnt) {
    void *ra = RA();
    REAL(EVP_DigestUpdate);
    if (!real) return 0;
    int r = real(ctx, d, cnt);
    if (r == 1 && TRACED(ra)) on_digest(ra, "EVP_DigestUpdate", NULL, ctx, NULL, d, cnt, 1);
    return r;
}

int EVP_Digest(const void *data, size_t count, unsigned char *md, unsigned int *size, const void *type, void *impl) {
    void *ra = RA();
    REAL(EVP_Digest);
    if (!real) return 0;
    if (TRACED(ra)) on_digest(ra, "EVP_Digest", type, NULL, NULL, data, count, 1);
    return real(data, count, md, size, type, impl);
}

int EVP_Q_digest(void *libctx, const char *name, const char *propq, const void *data, size_t datalen,
                 unsigned char *md, size_t *mdlen) {
    void *ra = RA();
    REAL(EVP_Q_digest);
    if (!real) return 0;
    if (name && TRACED(ra)) on_digest(ra, "EVP_Q_digest", NULL, NULL, name, data, datalen, 1);
    return real(libctx, name, propq, data, datalen, md, mdlen);
}

#define ONESHOT(fn, name)                                                       \
    unsigned char *fn(const unsigned char *d, size_t n, unsigned char *md) {   \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return NULL;                                                 \
        if (TRACED(ra)) on_digest(ra, #fn, NULL, NULL, name, d, n, 1);          \
        return real(d, n, md);                                                  \
    }
ONESHOT(MD4, "md4")
ONESHOT(MD5, "md5")
ONESHOT(SHA1, "sha1")
ONESHOT(SHA224, "sha224")
ONESHOT(SHA256, "sha256")
ONESHOT(SHA384, "sha384")
ONESHOT(SHA512, "sha512")

#define LOWLEVEL_INIT(fn, name)                                                 \
    int fn(void *c) {                                                           \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return 0;                                                    \
        if (TRACED(ra)) on_digest(ra, #fn, NULL, NULL, name, NULL, 0, 0);       \
        return real(c);                                                         \
    }
#define LOWLEVEL_UPDATE(fn, name)                                               \
    int fn(void *c, const void *data, size_t len) {                             \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return 0;                                                    \
        if (TRACED(ra)) on_digest(ra, #fn, NULL, NULL, name, data, len, 1);     \
        return real(c, data, len);                                              \
    }
LOWLEVEL_INIT(MD4_Init, "md4")
LOWLEVEL_INIT(MD5_Init, "md5")
LOWLEVEL_INIT(SHA1_Init, "sha1")
LOWLEVEL_INIT(SHA224_Init, "sha224")
LOWLEVEL_INIT(SHA256_Init, "sha256")
LOWLEVEL_INIT(SHA384_Init, "sha384")
LOWLEVEL_INIT(SHA512_Init, "sha512")
LOWLEVEL_UPDATE(MD4_Update, "md4")
LOWLEVEL_UPDATE(MD5_Update, "md5")
LOWLEVEL_UPDATE(SHA1_Update, "sha1")
LOWLEVEL_UPDATE(SHA224_Update, "sha224")
LOWLEVEL_UPDATE(SHA256_Update, "sha256")
LOWLEVEL_UPDATE(SHA384_Update, "sha384")
LOWLEVEL_UPDATE(SHA512_Update, "sha512")

/* ------------------------------------------------------------------ MACs */
static void hmac_event(const void *ra, const char *api, const char *mdname, long long key_bits) {
    char p[48], prim[56];
    md_prim(mdname, p, sizeof p);
    cat2(prim, sizeof prim, "hmac_", p);
    ev_t e;
    ev_init(&e, api, prim);
    if (key_bits >= 0) ev_int(&e, "key_bits", key_bits);
    emit(&e, ra);
}

static void on_hmac(const void *ra, const char *api, const void *md, const void *hctx, long key_len) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    if (!md && hctx) {
        DLFN(f, const void *(*)(const void *), "HMAC_CTX_get_md", NULL);
        if (f) md = f(hctx);
    }
    if (md) hmac_event(ra, api, md_sn(md), key_len * 8LL);
    ossl_pop();
    guard_off(&g);
}

unsigned char *HMAC(const void *evp_md, const void *key, int key_len, const unsigned char *d, size_t n,
                    unsigned char *md, unsigned int *md_len) {
    void *ra = RA();
    REAL(HMAC);
    if (!real) return NULL;
    if (TRACED(ra)) on_hmac(ra, "HMAC", evp_md, NULL, key_len);
    return real(evp_md, key, key_len, d, n, md, md_len);
}

int HMAC_Init_ex(void *ctx, const void *key, int len, const void *md, void *impl) {
    void *ra = RA();
    REAL(HMAC_Init_ex);
    if (!real) return 0;
    if (key && TRACED(ra)) on_hmac(ra, "HMAC_Init_ex", md, ctx, len);
    return real(ctx, key, len, md, impl);
}

int HMAC_Init(void *ctx, const void *key, int len, const void *md) {
    void *ra = RA();
    REAL(HMAC_Init);
    if (!real) return 0;
    if (key && TRACED(ra)) on_hmac(ra, "HMAC_Init", md, ctx, len);
    return real(ctx, key, len, md);
}

/* digest names set on EVP_MAC contexts before EVP_MAC_init */
typedef struct {
    const void *ctx;
    char md[32];
} mac_t;
static mac_t g_mac[64];

static void on_mac_params(const void *ctx, const void *params) {
    guard_t g;
    if (!guard_on(&g, NULL)) return;
    char md[32];
    if (oparam_str(params, "digest", md, sizeof md) && lock()) {
        mac_t *m = &g_mac[pslot(ctx, 64)];
        m->ctx = ctx;
        memcpy(m->md, md, sizeof md);
        unlock();
    }
    guard_off(&g);
}

int EVP_MAC_CTX_set_params(void *ctx, const void *params) {
    void *ra = RA();
    REAL(EVP_MAC_CTX_set_params);
    if (!real) return 0;
    int r = real(ctx, params);
    if (r && params && TRACED(ra)) on_mac_params(ctx, params);
    return r;
}

static void on_mac_init(const void *ra, void *ctx, size_t keylen, const void *params) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    DLFN(getmac, const void *(*)(void *), "EVP_MAC_CTX_get0_mac", NULL);
    DLFN(macname, const char *(*)(const void *), "EVP_MAC_get0_name", NULL);
    const void *mac = getmac ? getmac(ctx) : NULL;
    const char *name = mac && macname ? macname(mac) : NULL;
    if (name && !strcasecmp(name, "HMAC")) {
        char md[32] = "";
        if (!oparam_str(params, "digest", md, sizeof md) && lock()) {
            const mac_t *m = &g_mac[pslot(ctx, 64)];
            if (m->ctx == ctx) memcpy(md, m->md, sizeof md);
            unlock();
        }
        if (md[0]) hmac_event(ra, "EVP_MAC_init", md, (long long)keylen * 8);
    }
    ossl_pop();
    guard_off(&g);
}

int EVP_MAC_init(void *ctx, const unsigned char *key, size_t keylen, const void *params) {
    void *ra = RA();
    REAL(EVP_MAC_init);
    if (!real) return 0;
    int r = real(ctx, key, keylen, params);
    if (r && key && TRACED(ra)) on_mac_init(ra, ctx, keylen, params);
    return r;
}

void EVP_MAC_CTX_free(void *ctx) {
    REAL(EVP_MAC_CTX_free);
    mac_t *m = &g_mac[pslot(ctx, 64)];
    if (ctx && __atomic_load_n(&m->ctx, __ATOMIC_RELAXED) == ctx && lock()) {
        if (m->ctx == ctx) m->ctx = NULL;
        unlock();
    }
    if (real) real(ctx);
}

static void on_q_mac(const void *ra, const char *subalg, size_t keylen) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    hmac_event(ra, "EVP_Q_mac", subalg, (long long)keylen * 8);
    guard_off(&g);
}

unsigned char *EVP_Q_mac(void *libctx, const char *name, const char *propq, const char *subalg, const void *params,
                         const void *key, size_t keylen, const unsigned char *data, size_t datalen, unsigned char *out,
                         size_t outsize, size_t *outlen) {
    void *ra = RA();
    REAL(EVP_Q_mac);
    if (!real) return NULL;
    if (name && subalg && !strcasecmp(name, "HMAC") && TRACED(ra)) on_q_mac(ra, subalg, keylen);
    return real(libctx, name, propq, subalg, params, key, keylen, data, datalen, out, outsize, outlen);
}

/* ------------------------------------------------------------------ KDFs */
static void kdf_event(const void *ra, const char *api, const char *prim, const char *prf, unsigned long long iter,
                      unsigned long long n, unsigned long long r, unsigned long long p, long long salt_bits,
                      const char *pass_fp) {
    ev_t e;
    ev_init(&e, api, prim);
    if (!strcmp(prim, "pbkdf2")) {
        ev_str(&e, "prf", prf);
        ev_uint(&e, "iterations", iter);
    } else {
        ev_uint(&e, "n", n);
        ev_uint(&e, "r", r);
        ev_uint(&e, "p", p);
    }
    ev_int(&e, "salt_bits", salt_bits);
    if (pass_fp) ev_xstr(&e, "input_fp", pass_fp);
    emit(&e, ra);
}

static void pass_fp(const char *pass, long long passlen, char out[17]) {
    size_t n = pass ? (passlen < 0 ? strlen(pass) : (size_t)passlen) : 0;
    if (pass || !n)
        fp16(pass, n, out);
    else
        out[0] = 0;
}

static void on_pbkdf2(const void *ra, const char *api, const char *pass, long long passlen, long long saltlen,
                      long long iter, const void *md, const char *mdname) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    char prf[48], fp[17];
    md_prim(md ? md_sn(md) : mdname, prf, sizeof prf);
    pass_fp(pass, passlen, fp);
    kdf_event(ra, api, "pbkdf2", prf, (unsigned long long)iter, 0, 0, 0, saltlen * 8, fp[0] ? fp : NULL);
    ossl_pop();
    guard_off(&g);
}

int PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt, int saltlen, int iter,
                      const void *digest, int keylen, unsigned char *out) {
    void *ra = RA();
    REAL(PKCS5_PBKDF2_HMAC);
    if (!real) return 0;
    if (TRACED(ra)) on_pbkdf2(ra, "PKCS5_PBKDF2_HMAC", pass, passlen, saltlen, iter, digest, NULL);
    return real(pass, passlen, salt, saltlen, iter, digest, keylen, out);
}

int PKCS5_PBKDF2_HMAC_SHA1(const char *pass, int passlen, const unsigned char *salt, int saltlen, int iter, int keylen,
                           unsigned char *out) {
    void *ra = RA();
    REAL(PKCS5_PBKDF2_HMAC_SHA1);
    if (!real) return 0;
    if (TRACED(ra)) on_pbkdf2(ra, "PKCS5_PBKDF2_HMAC_SHA1", pass, passlen, saltlen, iter, NULL, "sha1");
    return real(pass, passlen, salt, saltlen, iter, keylen, out);
}

static void on_scrypt(const void *ra, const char *api, const char *pass, long long passlen, long long saltlen,
                      unsigned long long n, unsigned long long r, unsigned long long p) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    char fp[17];
    pass_fp(pass, passlen, fp);
    kdf_event(ra, api, "scrypt", NULL, 0, n, r, p, saltlen * 8, fp[0] ? fp : NULL);
    guard_off(&g);
}

int EVP_PBE_scrypt(const char *pass, size_t passlen, const unsigned char *salt, size_t saltlen, uint64_t N, uint64_t r,
                   uint64_t p, uint64_t maxmem, unsigned char *key, size_t keylen) {
    void *ra = RA();
    REAL(EVP_PBE_scrypt);
    if (!real) return 0;
    if (key && TRACED(ra))
        on_scrypt(ra, "EVP_PBE_scrypt", pass ? pass : "", pass ? (long long)passlen : 0, (long long)saltlen, N, r, p);
    return real(pass, passlen, salt, saltlen, N, r, p, maxmem, key, keylen);
}

int EVP_PBE_scrypt_ex(const char *pass, size_t passlen, const unsigned char *salt, size_t saltlen, uint64_t N,
                      uint64_t r, uint64_t p, uint64_t maxmem, unsigned char *key, size_t keylen, void *libctx,
                      const char *propq) {
    void *ra = RA();
    REAL(EVP_PBE_scrypt_ex);
    if (!real) return 0;
    if (key && TRACED(ra))
        on_scrypt(ra, "EVP_PBE_scrypt_ex", pass ? pass : "", pass ? (long long)passlen : 0, (long long)saltlen, N, r,
                  p);
    return real(pass, passlen, salt, saltlen, N, r, p, maxmem, key, keylen, libctx, propq);
}

int EVP_BytesToKey(const void *type, const void *md, const unsigned char *salt, const unsigned char *data, int datal,
                   int count, unsigned char *key, unsigned char *iv) {
    void *ra = RA();
    REAL(EVP_BytesToKey);
    if (!real) return 0;
    if (TRACED(ra)) {
        guard_t g;
        if (guard_on(&g, ra)) {
            emit0(ra, "EVP_BytesToKey", "evp_bytestokey");
            guard_off(&g);
        }
    }
    return real(type, md, salt, data, datal, count, key, iv);
}

/* EVP_KDF (OpenSSL 3): parameters accumulate on the context until EVP_KDF_derive */
typedef struct {
    const void *ctx;
    char pass_fp[17], digest[32];
    unsigned long long iter, n, r, p, salt_len;
    unsigned char has_pass, has_iter, has_n, has_r, has_p, has_salt;
} kst_t;
static kst_t g_kdf[32];

static void kdf_merge(kst_t *k, const void *params) {
    const void *d;
    size_t n;
    unsigned long long v;
    if (!params) return;
    if (oparam_octets(params, "pass", &d, &n) && n <= FP_MAX_INPUT && (d || !n)) {
        fp16(d, n, k->pass_fp);
        k->has_pass = 1;
    }
    if (oparam_octets(params, "salt", &d, &n)) {
        k->salt_len = n;
        k->has_salt = 1;
    }
    if (oparam_u64(params, "iter", &v)) {
        k->iter = v;
        k->has_iter = 1;
    }
    if (oparam_u64(params, "n", &v)) {
        k->n = v;
        k->has_n = 1;
    }
    if (oparam_u64(params, "r", &v)) {
        k->r = v;
        k->has_r = 1;
    }
    if (oparam_u64(params, "p", &v)) {
        k->p = v;
        k->has_p = 1;
    }
    oparam_str(params, "digest", k->digest, sizeof k->digest);
}

static void kdf_update(const void *ctx, const void *params, kst_t *out) {
    kst_t k;
    memset(&k, 0, sizeof k);
    if (lock()) {
        const kst_t *s = &g_kdf[pslot(ctx, 32)];
        if (s->ctx == ctx) k = *s;
        unlock();
    }
    k.ctx = ctx;
    kdf_merge(&k, params);
    if (lock()) {
        g_kdf[pslot(ctx, 32)] = k;
        unlock();
    }
    if (out) *out = k;
}

int EVP_KDF_CTX_set_params(void *ctx, const void *params) {
    void *ra = RA();
    REAL(EVP_KDF_CTX_set_params);
    if (!real) return 0;
    int r = real(ctx, params);
    if (r && params && TRACED(ra)) {
        guard_t g;
        if (guard_on(&g, NULL)) {
            kdf_update(ctx, params, NULL);
            guard_off(&g);
        }
    }
    return r;
}

static void on_kdf_derive(const void *ra, void *ctx, const void *params) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    kst_t k;
    kdf_update(ctx, params, &k);
    DLFN(getkdf, const void *(*)(void *), "EVP_KDF_CTX_kdf", NULL);
    DLFN(kdfname, const char *(*)(const void *), "EVP_KDF_get0_name", NULL);
    const void *kdf = getkdf ? getkdf(ctx) : NULL;
    const char *name = kdf && kdfname ? kdfname(kdf) : NULL;
    const char *fp = k.has_pass ? k.pass_fp : NULL;
    if (name && !strcasecmp(name, "PBKDF2")) {
        char prf[48];
        md_prim(k.digest[0] ? k.digest : "sha1", prf, sizeof prf);
        kdf_event(ra, "EVP_KDF_derive", "pbkdf2", prf, k.has_iter ? k.iter : 2048, 0, 0, 0, (long long)k.salt_len * 8,
                  fp);
    } else if (name && (!strcasecmp(name, "SCRYPT") || !strcasecmp(name, "id-scrypt"))) {
        kdf_event(ra, "EVP_KDF_derive", "scrypt", NULL, 0, k.has_n ? k.n : 1048576, k.has_r ? k.r : 8,
                  k.has_p ? k.p : 1, (long long)k.salt_len * 8, fp);
    } else if (name && !strcasecmp(name, "HKDF")) {
        char prf[48];
        md_prim(k.digest[0] ? k.digest : "unknown", prf, sizeof prf);
        ev_t e;
        ev_init(&e, "EVP_KDF_derive", "hkdf");
        ev_str(&e, "prf", prf);
        emit(&e, ra);
    }
    ossl_pop();
    guard_off(&g);
}

int EVP_KDF_derive(void *ctx, unsigned char *key, size_t keylen, const void *params) {
    void *ra = RA();
    REAL(EVP_KDF_derive);
    if (!real) return 0;
    if (TRACED(ra)) on_kdf_derive(ra, ctx, params);
    return real(ctx, key, keylen, params);
}

void EVP_KDF_CTX_free(void *ctx) {
    REAL(EVP_KDF_CTX_free);
    kst_t *k = &g_kdf[pslot(ctx, 32)];
    if (ctx && __atomic_load_n(&k->ctx, __ATOMIC_RELAXED) == ctx && lock()) {
        if (k->ctx == ctx) k->ctx = NULL;
        unlock();
    }
    if (real) real(ctx);
}

/* ------------------------------------------------------------------ asymmetric keys */
static void on_bits(const void *ra, const char *api, const char *prim, long long bits) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ev_t e;
    ev_init(&e, api, prim);
    ev_int(&e, "bits", bits);
    emit(&e, ra);
    guard_off(&g);
}

static void curve_event(const void *ra, const char *api, const char *curve) {
    ev_t e;
    ev_init(&e, api, "ecdsa");
    ev_str(&e, "curve", curve ? curve : "");
    int bits = curve_bits(curve);
    if (bits) ev_int(&e, "bits", bits);
    emit(&e, ra);
}

static void on_curve(const void *ra, const char *api, const char *curve, int nid) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    if (!curve) curve = nid_sn(nid);
    if (curve) curve_event(ra, api, curve);
    ossl_pop();
    guard_off(&g);
}

static void on_prim(const void *ra, const char *api, const char *prim) {
    guard_t g;
    if (!prim || !guard_on(&g, ra)) return;
    emit0(ra, api, prim);
    guard_off(&g);
}

int EVP_PKEY_CTX_set_rsa_keygen_bits(void *ctx, int bits) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_set_rsa_keygen_bits);
    if (!real) return 0;
    if (TRACED(ra)) on_bits(ra, "EVP_PKEY_CTX_set_rsa_keygen_bits", "rsa", bits);
    return real(ctx, bits);
}

int RSA_generate_key_ex(void *rsa, int bits, void *e, void *cb) {
    void *ra = RA();
    REAL(RSA_generate_key_ex);
    if (!real) return 0;
    if (TRACED(ra)) on_bits(ra, "RSA_generate_key_ex", "rsa", bits);
    return real(rsa, bits, e, cb);
}

void *RSA_generate_key(int bits, unsigned long e, void (*callback)(int, int, void *), void *cb_arg) {
    void *ra = RA();
    REAL(RSA_generate_key);
    if (!real) return NULL;
    if (TRACED(ra)) on_bits(ra, "RSA_generate_key", "rsa", bits);
    return real(bits, e, callback, cb_arg);
}

/* EVP_RSA_gen() and EVP_EC_gen() are macros over this variadic function */
void *EVP_PKEY_Q_keygen(void *libctx, const char *propq, const char *type, ...) {
    void *ra = RA();
    REAL(EVP_PKEY_Q_keygen);
    va_list ap;
    va_start(ap, type);
    void *r = NULL;
    if (type && !strcasecmp(type, "RSA")) {
        size_t bits = va_arg(ap, size_t);
        if (TRACED(ra)) on_bits(ra, "EVP_PKEY_Q_keygen", "rsa", (long long)bits);
        if (real) r = real(libctx, propq, type, bits);
    } else if (type && !strcasecmp(type, "EC")) {
        const char *curve = va_arg(ap, const char *);
        if (curve && TRACED(ra)) on_curve(ra, "EVP_PKEY_Q_keygen", curve, 0);
        if (real) r = real(libctx, propq, type, curve);
    } else {
        if (type && TRACED(ra)) on_prim(ra, "EVP_PKEY_Q_keygen", pkey_name_prim(type));
        if (real) r = real(libctx, propq, type);
    }
    va_end(ap);
    return r;
}

/* RSA encryption padding: EVP_PKEY contexts initialised for encryption by the solution */
#define PK_ENCRYPT 1
#define PK_PAD_REPORTED 2
typedef struct {
    const void *ctx;
    int flags;
} pk_t;
static pk_t g_pk[64];

static int pk_flags(const void *ctx, int set, int clear) {
    int f = 0;
    if (!lock()) return 0;
    pk_t *p = &g_pk[pslot(ctx, 64)];
    if (p->ctx == ctx) f = p->flags;
    if (set || clear) {
        f = (f | set) & ~clear;
        p->ctx = f ? ctx : NULL;
        p->flags = f;
    }
    unlock();
    return f;
}

static void rsa_pad_event(const void *ra, const char *api, int pad) {
    if (pad == 1)
        emit0(ra, api, "rsa_pkcs1v15_enc");
    else if (pad == 3)
        emit0(ra, api, "rsa_nopad");
}

static void on_pk_init(void *ctx, int encrypt) {
    guard_t g;
    if (!guard_on(&g, NULL)) return;
    if (encrypt)
        pk_flags(ctx, PK_ENCRYPT, PK_PAD_REPORTED);
    else
        pk_flags(ctx, 0, PK_ENCRYPT | PK_PAD_REPORTED);
    guard_off(&g);
}

int EVP_PKEY_encrypt_init(void *ctx) {
    void *ra = RA();
    REAL(EVP_PKEY_encrypt_init);
    if (!real) return 0;
    int r = real(ctx);
    if (r == 1 && TRACED(ra)) on_pk_init(ctx, 1);
    return r;
}

int EVP_PKEY_encrypt_init_ex(void *ctx, const void *params) {
    void *ra = RA();
    REAL(EVP_PKEY_encrypt_init_ex);
    if (!real) return 0;
    int r = real(ctx, params);
    if (r == 1 && TRACED(ra)) on_pk_init(ctx, 1);
    return r;
}

int EVP_PKEY_decrypt_init(void *ctx) {
    void *ra = RA();
    REAL(EVP_PKEY_decrypt_init);
    if (!real) return 0;
    int r = real(ctx);
    if (TRACED(ra)) on_pk_init(ctx, 0);
    return r;
}

int EVP_PKEY_decrypt_init_ex(void *ctx, const void *params) {
    void *ra = RA();
    REAL(EVP_PKEY_decrypt_init_ex);
    if (!real) return 0;
    int r = real(ctx, params);
    if (TRACED(ra)) on_pk_init(ctx, 0);
    return r;
}

static void on_set_padding(const void *ra, void *ctx, int pad) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    if (pk_flags(ctx, 0, 0) & PK_ENCRYPT) {
        rsa_pad_event(ra, "EVP_PKEY_CTX_set_rsa_padding", pad);
        pk_flags(ctx, PK_PAD_REPORTED, 0);
    }
    guard_off(&g);
}

int EVP_PKEY_CTX_set_rsa_padding(void *ctx, int pad) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_set_rsa_padding);
    if (!real) return 0;
    int r = real(ctx, pad);
    if ((pad == 1 || pad == 3) && TRACED(ra)) on_set_padding(ra, ctx, pad);
    return r;
}

/* the effective padding at encryption time also covers the PKCS#1 v1.5 default */
static void on_pkey_encrypt(const void *ra, void *ctx) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    if (!(pk_flags(ctx, 0, 0) & PK_PAD_REPORTED) && pkey_id(pctx_pkey(ctx)) == 6) {
        DLFN(getpad, int (*)(void *, int *), "EVP_PKEY_CTX_get_rsa_padding", NULL);
        int pad = 0;
        if (getpad && getpad(ctx, &pad) > 0 && (pad == 1 || pad == 3)) {
            rsa_pad_event(ra, "EVP_PKEY_encrypt", pad);
            pk_flags(ctx, PK_ENCRYPT | PK_PAD_REPORTED, 0);
        }
    }
    ossl_pop();
    guard_off(&g);
}

int EVP_PKEY_encrypt(void *ctx, unsigned char *out, size_t *outlen, const unsigned char *in, size_t inlen) {
    void *ra = RA();
    REAL(EVP_PKEY_encrypt);
    if (!real) return 0;
    if (out && TRACED(ra)) on_pkey_encrypt(ra, ctx);
    return real(ctx, out, outlen, in, inlen);
}

void EVP_PKEY_CTX_free(void *ctx) {
    REAL(EVP_PKEY_CTX_free);
    pk_t *p = &g_pk[pslot(ctx, 64)];
    if (ctx && __atomic_load_n(&p->ctx, __ATOMIC_RELAXED) == ctx && lock()) {
        if (p->ctx == ctx) p->ctx = NULL;
        unlock();
    }
    if (real) real(ctx);
}

int RSA_public_encrypt(int flen, const unsigned char *from, unsigned char *to, void *rsa, int padding) {
    void *ra = RA();
    REAL(RSA_public_encrypt);
    if (!real) return -1;
    if ((padding == 1 || padding == 3) && TRACED(ra))
        on_prim(ra, "RSA_public_encrypt", padding == 1 ? "rsa_pkcs1v15_enc" : "rsa_nopad");
    return real(flen, from, to, rsa, padding);
}

void *EC_KEY_new_by_curve_name(int nid) {
    void *ra = RA();
    REAL(EC_KEY_new_by_curve_name);
    if (!real) return NULL;
    if (TRACED(ra)) on_curve(ra, "EC_KEY_new_by_curve_name", NULL, nid);
    return real(nid);
}

void *EC_GROUP_new_by_curve_name(int nid) {
    void *ra = RA();
    REAL(EC_GROUP_new_by_curve_name);
    if (!real) return NULL;
    if (TRACED(ra)) on_curve(ra, "EC_GROUP_new_by_curve_name", NULL, nid);
    return real(nid);
}

int EVP_PKEY_CTX_set_ec_paramgen_curve_nid(void *ctx, int nid) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_set_ec_paramgen_curve_nid);
    if (!real) return 0;
    if (TRACED(ra)) on_curve(ra, "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", NULL, nid);
    return real(ctx, nid);
}

int EVP_PKEY_CTX_set_group_name(void *ctx, const char *name) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_set_group_name);
    if (!real) return 0;
    if (name && (curve_bits(name) || !strncasecmp(name, "secp", 4) || !strncasecmp(name, "brainpool", 9)) &&
        TRACED(ra))
        on_curve(ra, "EVP_PKEY_CTX_set_group_name", name, 0);
    return real(ctx, name);
}

void *EVP_PKEY_CTX_new_id(int id, void *e) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_new_id);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_CTX_new_id", pkey_id_prim(id));
    return real(id, e);
}

void *EVP_PKEY_CTX_new_from_name(void *libctx, const char *name, const char *propquery) {
    void *ra = RA();
    REAL(EVP_PKEY_CTX_new_from_name);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_CTX_new_from_name", pkey_name_prim(name));
    return real(libctx, name, propquery);
}

void *EVP_PKEY_new_raw_private_key(int type, void *e, const unsigned char *priv, size_t len) {
    void *ra = RA();
    REAL(EVP_PKEY_new_raw_private_key);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_new_raw_private_key", pkey_id_prim(type));
    return real(type, e, priv, len);
}

void *EVP_PKEY_new_raw_public_key(int type, void *e, const unsigned char *pub, size_t len) {
    void *ra = RA();
    REAL(EVP_PKEY_new_raw_public_key);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_new_raw_public_key", pkey_id_prim(type));
    return real(type, e, pub, len);
}

void *EVP_PKEY_new_raw_private_key_ex(void *libctx, const char *keytype, const char *propq, const unsigned char *priv,
                                      size_t len) {
    void *ra = RA();
    REAL(EVP_PKEY_new_raw_private_key_ex);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_new_raw_private_key_ex", pkey_name_prim(keytype));
    return real(libctx, keytype, propq, priv, len);
}

void *EVP_PKEY_new_raw_public_key_ex(void *libctx, const char *keytype, const char *propq, const unsigned char *pub,
                                     size_t len) {
    void *ra = RA();
    REAL(EVP_PKEY_new_raw_public_key_ex);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "EVP_PKEY_new_raw_public_key_ex", pkey_name_prim(keytype));
    return real(libctx, keytype, propq, pub, len);
}

/* how a key is used: EC keys get ec_sig_op / ec_ka_op markers (EC_MARKERS in csb/tracing.py) */
static void on_pkey_use(const void *ra, const char *api, void *pkey, int agree) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    int id = pkey_id(pkey);
    if (id == 408)
        emit0(ra, api, agree ? "ec_ka_op" : "ec_sig_op");
    else if (agree && (id == 1034 || id == 1035))
        emit0(ra, api, pkey_id_prim(id));
    else if (!agree && (id == 1087 || id == 1088))
        emit0(ra, api, pkey_id_prim(id));
    ossl_pop();
    guard_off(&g);
}

static void on_pctx_use(const void *ra, const char *api, void *pctx, int agree) {
    guard_t g;
    if (!guard_on(&g, NULL)) return;
    ossl_mark();
    void *pkey = pctx_pkey(pctx);
    ossl_pop();
    guard_off(&g);
    if (pkey) on_pkey_use(ra, api, pkey, agree);
}

#define PCTX_INIT(fn, agree)                                                    \
    int fn(void *ctx) {                                                         \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return 0;                                                    \
        int r = real(ctx);                                                      \
        if (r == 1 && TRACED(ra)) on_pctx_use(ra, #fn, ctx, agree);             \
        return r;                                                               \
    }
#define PCTX_INIT_EX(fn, agree)                                                 \
    int fn(void *ctx, const void *params) {                                     \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return 0;                                                    \
        int r = real(ctx, params);                                              \
        if (r == 1 && TRACED(ra)) on_pctx_use(ra, #fn, ctx, agree);             \
        return r;                                                               \
    }
PCTX_INIT(EVP_PKEY_derive_init, 1)
PCTX_INIT(EVP_PKEY_sign_init, 0)
PCTX_INIT(EVP_PKEY_verify_init, 0)
PCTX_INIT_EX(EVP_PKEY_derive_init_ex, 1)
PCTX_INIT_EX(EVP_PKEY_sign_init_ex, 0)
PCTX_INIT_EX(EVP_PKEY_verify_init_ex, 0)

int ECDH_compute_key(void *out, size_t outlen, const void *pub_key, const void *ecdh,
                     void *(*kdf)(const void *in, size_t inlen, void *out, size_t *outlen)) {
    void *ra = RA();
    REAL(ECDH_compute_key);
    if (!real) return -1;
    if (TRACED(ra)) on_prim(ra, "ECDH_compute_key", "ec_ka_op");
    return real(out, outlen, pub_key, ecdh, kdf);
}

int ECDSA_sign(int type, const unsigned char *dgst, int dgstlen, unsigned char *sig, unsigned int *siglen,
               void *eckey) {
    void *ra = RA();
    REAL(ECDSA_sign);
    if (!real) return 0;
    if (TRACED(ra)) on_prim(ra, "ECDSA_sign", "ec_sig_op");
    return real(type, dgst, dgstlen, sig, siglen, eckey);
}

void *ECDSA_do_sign(const unsigned char *dgst, int dgst_len, void *eckey) {
    void *ra = RA();
    REAL(ECDSA_do_sign);
    if (!real) return NULL;
    if (TRACED(ra)) on_prim(ra, "ECDSA_do_sign", "ec_sig_op");
    return real(dgst, dgst_len, eckey);
}

int ECDSA_verify(int type, const unsigned char *dgst, int dgstlen, const unsigned char *sig, int siglen, void *eckey) {
    void *ra = RA();
    REAL(ECDSA_verify);
    if (!real) return -1;
    if (TRACED(ra)) on_prim(ra, "ECDSA_verify", "ec_sig_op");
    return real(type, dgst, dgstlen, sig, siglen, eckey);
}

int ECDSA_do_verify(const unsigned char *dgst, int dgst_len, const void *sig, void *eckey) {
    void *ra = RA();
    REAL(ECDSA_do_verify);
    if (!real) return -1;
    if (TRACED(ra)) on_prim(ra, "ECDSA_do_verify", "ec_sig_op");
    return real(dgst, dgst_len, sig, eckey);
}

/* signing: the key's use, the signature hash, or the hash and key size of an HMAC key (EVP_PKEY_HMAC) */
static void on_digest_sign(const void *ra, const char *api, const void *md, const char *mdname, void *pkey, int sign) {
    on_pkey_use(ra, api, pkey, 0);
    guard_t g;
    if (!guard_on(&g, NULL)) return;
    ossl_mark();
    const char *name = md ? md_sn(md) : mdname;
    if (pkey && name && pkey_id(pkey) == 855) {
        DLFN(rawpriv, int (*)(const void *, unsigned char *, size_t *), "EVP_PKEY_get_raw_private_key", NULL);
        size_t len = 0;
        hmac_event(ra, api, name, rawpriv && rawpriv(pkey, NULL, &len) == 1 ? (long long)len * 8 : -1);
    } else if (sign && name) {
        char prim[48];
        md_prim(name, prim, sizeof prim);
        emit0(ra, api, prim);
    }
    ossl_pop();
    guard_off(&g);
}

int EVP_DigestSignInit(void *ctx, void **pctx, const void *type, void *e, void *pkey) {
    void *ra = RA();
    REAL(EVP_DigestSignInit);
    if (!real) return 0;
    int r = real(ctx, pctx, type, e, pkey);
    if (r == 1 && TRACED(ra)) on_digest_sign(ra, "EVP_DigestSignInit", type, NULL, pkey, 1);
    return r;
}

int EVP_DigestSignInit_ex(void *ctx, void **pctx, const char *mdname, void *libctx, const char *props, void *pkey,
                          const void *params) {
    void *ra = RA();
    REAL(EVP_DigestSignInit_ex);
    if (!real) return 0;
    int r = real(ctx, pctx, mdname, libctx, props, pkey, params);
    if (r == 1 && TRACED(ra)) on_digest_sign(ra, "EVP_DigestSignInit_ex", NULL, mdname, pkey, 1);
    return r;
}

int EVP_DigestVerifyInit(void *ctx, void **pctx, const void *type, void *e, void *pkey) {
    void *ra = RA();
    REAL(EVP_DigestVerifyInit);
    if (!real) return 0;
    int r = real(ctx, pctx, type, e, pkey);
    if (r == 1 && TRACED(ra)) on_digest_sign(ra, "EVP_DigestVerifyInit", type, NULL, pkey, 0);
    return r;
}

int EVP_DigestVerifyInit_ex(void *ctx, void **pctx, const char *mdname, void *libctx, const char *props, void *pkey,
                            const void *params) {
    void *ra = RA();
    REAL(EVP_DigestVerifyInit_ex);
    if (!real) return 0;
    int r = real(ctx, pctx, mdname, libctx, props, pkey, params);
    if (r == 1 && TRACED(ra)) on_digest_sign(ra, "EVP_DigestVerifyInit_ex", NULL, mdname, pkey, 0);
    return r;
}

/* ------------------------------------------------------------------ libc PRNG */
#define PRNG(ret, fn, params, args)                                             \
    ret fn params {                                                             \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (TRACED(ra)) on_prim(ra, #fn, "prng_insecure");                      \
        return real ? real args : (ret)0;                                       \
    }
PRNG(int, rand, (void), ())
PRNG(long, random, (void), ())
PRNG(int, rand_r, (unsigned int *seed), (seed))
PRNG(double, drand48, (void), ())
PRNG(long, lrand48, (void), ())
PRNG(long, mrand48, (void), ())
PRNG(double, erand48, (unsigned short xsubi[3]), (xsubi))
PRNG(long, nrand48, (unsigned short xsubi[3]), (xsubi))
PRNG(long, jrand48, (unsigned short xsubi[3]), (xsubi))

static void on_seed(const void *ra, const char *api, long long seed) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    emit0(ra, api, "prng_insecure");
    long long d = seed - (long long)time(NULL);
    if (d >= -86400 && d <= 86400) emit0(ra, api, "prng_seeded_time");
    guard_off(&g);
}

void srand(unsigned int seed) {
    void *ra = RA();
    REAL(srand);
    if (TRACED(ra)) on_seed(ra, "srand", seed);
    if (real) real(seed);
}

void srandom(unsigned int seed) {
    void *ra = RA();
    REAL(srandom);
    if (TRACED(ra)) on_seed(ra, "srandom", seed);
    if (real) real(seed);
}

void srand48(long seedval) {
    void *ra = RA();
    REAL(srand48);
    if (TRACED(ra)) on_seed(ra, "srand48", seedval);
    if (real) real(seedval);
}

/* ------------------------------------------------------------------ TLS (OpenSSL) */
static const char *old_tls_version(long v) {
    switch (v) {
    case 0x0002: return "SSLv2";
    case 0x0300: return "SSLv3";
    case 0x0301: return "TLSv1";
    case 0x0302: return "TLSv1.1";
    case 0xFEFF: return "DTLSv1";
    case 0x0100: return "DTLSv1";
    }
    return NULL;
}

static const void *call_method(const char *name) {
    const void *(*f)(void) = (const void *(*)(void))(uintptr_t)dlsym(RTLD_DEFAULT, name);
    return f ? f() : NULL;
}

/* 1: client-only method, 2: server-only, 0: either (TLS_method) or unknown */
static int method_side(const void *m) {
    static const char *const client[] = {"TLS_client_method", "TLSv1_2_client_method", "TLSv1_1_client_method",
                                         "TLSv1_client_method", "DTLS_client_method", "DTLSv1_2_client_method",
                                         "DTLSv1_client_method"};
    static const char *const server[] = {"TLS_server_method", "TLSv1_2_server_method", "TLSv1_1_server_method",
                                         "TLSv1_server_method", "DTLS_server_method", "DTLSv1_2_server_method",
                                         "DTLSv1_server_method"};
    if (!m) return 0;
    for (size_t i = 0; i < sizeof client / sizeof *client; i++)
        if (call_method(client[i]) == m) return 1;
    for (size_t i = 0; i < sizeof server / sizeof *server; i++)
        if (call_method(server[i]) == m) return 2;
    return 0;
}

static const char *old_method_version(const void *m) {
    static const struct { const char *fn, *version; } T[] = {
        {"TLSv1_method", "TLSv1"}, {"TLSv1_client_method", "TLSv1"}, {"TLSv1_server_method", "TLSv1"},
        {"TLSv1_1_method", "TLSv1.1"}, {"TLSv1_1_client_method", "TLSv1.1"}, {"TLSv1_1_server_method", "TLSv1.1"},
        {"DTLSv1_method", "DTLSv1"}, {"DTLSv1_client_method", "DTLSv1"}, {"DTLSv1_server_method", "DTLSv1"}};
    for (size_t i = 0; m && i < sizeof T / sizeof *T; i++)
        if (call_method(T[i].fn) == m) return T[i].version;
    return NULL;
}

static void *ssl_ctx_of(const void *ssl) {
    DLFN(f, void *(*)(const void *), "SSL_get_SSL_CTX", NULL);
    return f && ssl ? f(ssl) : NULL;
}

static const void *ctx_method(const void *ctx) {
    DLFN(f, const void *(*)(const void *), "SSL_CTX_get_ssl_method", NULL);
    return f && ctx ? f(ctx) : NULL;
}

/* SSL_VERIFY_NONE on a context that may serve either side: decided when an SSL object starts a client handshake */
typedef struct {
    const void *obj;
    char api[32], site[512], op[128];
    int has_op;
} pend_t;
static pend_t g_pend[16];
static int g_npend;

static void pend_add(const void *obj, const char *api, const char *site, const char *op) {
    if (!lock()) return;
    pend_t *p = &g_pend[pslot(obj, 16)];
    if (!p->obj) g_npend++;
    p->obj = obj;
    cat2(p->api, sizeof p->api, api, "");
    cat2(p->site, sizeof p->site, site, "");
    p->has_op = op != NULL;
    cat2(p->op, sizeof p->op, op ? op : "", "");
    unlock();
}

static int pend_take(const void *obj, pend_t *out) {
    int found = 0;
    if (!obj || !lock()) return 0;
    pend_t *p = &g_pend[pslot(obj, 16)];
    if (p->obj == obj) {
        *out = *p;
        p->obj = NULL;
        g_npend--;
        found = 1;
    }
    unlock();
    return found;
}

static void on_verify_none(const void *ra, const char *api, void *ctx, void *ssl) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    int side = method_side(ctx_method(ssl ? ssl_ctx_of(ssl) : ctx));
    if (side == 1) {
        emit0(ra, api, "tls_verify_disabled");
    } else if (side == 0) {
        char site[512];
        site_of(ra, site, sizeof site);
        pend_add(ssl ? ssl : ctx, api, site, getenv("CSB_OP"));
    }
    ossl_pop();
    guard_off(&g);
}

void SSL_CTX_set_verify(void *ctx, int mode, void *callback) {
    void *ra = RA();
    REAL(SSL_CTX_set_verify);
    if (real) real(ctx, mode, callback);
    if (!(mode & 1) && TRACED(ra)) on_verify_none(ra, "SSL_CTX_set_verify", ctx, NULL);
}

void SSL_set_verify(void *ssl, int mode, void *callback) {
    void *ra = RA();
    REAL(SSL_set_verify);
    if (real) real(ssl, mode, callback);
    if (!(mode & 1) && TRACED(ra)) on_verify_none(ra, "SSL_set_verify", NULL, ssl);
}

/* client: 1, 0, or -1 when the SSL object's connect/accept state decides (SSL_do_handshake) */
static void on_handshake_side(void *ssl, int client) {
    guard_t g;
    if (!guard_on(&g, NULL)) return;
    ossl_mark();
    if (client < 0) {
        DLFN(is_server, int (*)(const void *), "SSL_is_server", NULL);
        client = is_server && !is_server(ssl);
    }
    pend_t p;
    int found = pend_take(ssl, &p);
    pend_t q;
    if (pend_take(ssl_ctx_of(ssl), &q) && !found) {
        p = q;
        found = 1;
    }
    DLFN(mode, int (*)(const void *), "SSL_get_verify_mode", NULL);
    if (found && client && mode && !(mode(ssl) & 1)) {
        ev_t e;
        ev_init(&e, p.api, "tls_verify_disabled");
        emit_at(&e, p.site, p.has_op ? p.op : NULL);
    }
    ossl_pop();
    guard_off(&g);
}

#define HANDSHAKE(ret, fn, client, call)                                                                            \
    ret fn(void *ssl) {                                                                                             \
        REAL(fn);                                                                                                   \
        if (__atomic_load_n(&g_npend, __ATOMIC_RELAXED) > 0 && g_on && !tl_busy) on_handshake_side(ssl, client);    \
        call;                                                                                                       \
    }
HANDSHAKE(int, SSL_connect, 1, return real ? real(ssl) : -1)
HANDSHAKE(int, SSL_accept, 0, return real ? real(ssl) : -1)
HANDSHAKE(int, SSL_do_handshake, -1, return real ? real(ssl) : -1)
HANDSHAKE(void, SSL_set_connect_state, 1, if (real) real(ssl))
HANDSHAKE(void, SSL_set_accept_state, 0, if (real) real(ssl))

/* SSL_CTRL_SET_MIN_PROTO_VERSION (123) / SSL_CTRL_SET_MAX_PROTO_VERSION (124) */
static void on_proto_version(const void *ra, int cmd, long version, int ssl) {
    const char *v = old_tls_version(version);
    if (!v) return;
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ev_t e;
    ev_init(&e, cmd == 123 ? (ssl ? "SSL_set_min_proto_version" : "SSL_CTX_set_min_proto_version")
                           : (ssl ? "SSL_set_max_proto_version" : "SSL_CTX_set_max_proto_version"),
            "tls_old_version");
    ev_str(&e, "version", v);
    emit(&e, ra);
    guard_off(&g);
}

long SSL_CTX_ctrl(void *ctx, int cmd, long larg, void *parg) {
    void *ra = RA();
    REAL(SSL_CTX_ctrl);
    if (!real) return 0;
    long r = real(ctx, cmd, larg, parg);
    if ((cmd == 123 || cmd == 124) && TRACED(ra)) on_proto_version(ra, cmd, larg, 0);
    return r;
}

long SSL_ctrl(void *ssl, int cmd, long larg, void *parg) {
    void *ra = RA();
    REAL(SSL_ctrl);
    if (!real) return 0;
    long r = real(ssl, cmd, larg, parg);
    if ((cmd == 123 || cmd == 124) && TRACED(ra)) on_proto_version(ra, cmd, larg, 1);
    return r;
}

static void on_ctx_new(const void *ra, const char *api, const void *method) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    const char *v = old_method_version(method);
    if (v) {
        ev_t e;
        ev_init(&e, api, "tls_old_version");
        ev_str(&e, "version", v);
        emit(&e, ra);
    }
    guard_off(&g);
}

void *SSL_CTX_new(const void *method) {
    void *ra = RA();
    REAL(SSL_CTX_new);
    if (!real) return NULL;
    if (method && TRACED(ra)) on_ctx_new(ra, "SSL_CTX_new", method);
    return real(method);
}

void *SSL_CTX_new_ex(void *libctx, const char *propq, const void *method) {
    void *ra = RA();
    REAL(SSL_CTX_new_ex);
    if (!real) return NULL;
    if (method && TRACED(ra)) on_ctx_new(ra, "SSL_CTX_new_ex", method);
    return real(libctx, propq, method);
}

/* the cipher suites actually enabled after the call, as the Python tracer judges them */
static void on_cipher_list(const void *ra, const char *api, const void *obj, int is_ssl, const char *spec) {
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ossl_mark();
    DLFN(ctx_ciphers, void *(*)(const void *), "SSL_CTX_get_ciphers", NULL);
    DLFN(ssl_ciphers, void *(*)(const void *), "SSL_get_ciphers", NULL);
    DLFN(num, int (*)(const void *), "OPENSSL_sk_num", NULL);
    DLFN(value, void *(*)(const void *, int), "OPENSSL_sk_value", NULL);
    DLFN(cname, const char *(*)(const void *), "SSL_CIPHER_get_name", NULL);
    void *sk = is_ssl ? (ssl_ciphers ? ssl_ciphers(obj) : NULL) : (ctx_ciphers ? ctx_ciphers(obj) : NULL);
    static const char *const weak[] = {"RC4", "DES", "NULL", "EXP", "MD5", "ADH", "AECDH", "ANON"};
    char bad[256];
    sb_t s = {bad, sizeof bad - 1, 0, 0};
    int nbad = 0;
    int count = sk && num && value && cname ? num(sk) : 0;
    for (int i = 0; i < count && i < 512; i++) {
        const char *name = cname(value(sk, i));
        int is_weak = 0;
        for (size_t w = 0; name && w < sizeof weak / sizeof *weak && !is_weak; w++)
            is_weak = strstr(name, weak[w]) != NULL;
        if (is_weak && nbad < 5) {
            if (nbad) sb_mem(&s, ",", 1);
            sb_cstr(&s, name);
            nbad++;
        }
    }
    bad[s.bad ? 0 : s.n] = 0;
    if (nbad) {
        ev_t e;
        ev_init(&e, api, "tls_weak_cipher");
        ev_str(&e, "spec", spec ? spec : "");
        ev_str(&e, "suites", bad);
        emit(&e, ra);
    }
    ossl_pop();
    guard_off(&g);
}

int SSL_CTX_set_cipher_list(void *ctx, const char *str) {
    void *ra = RA();
    REAL(SSL_CTX_set_cipher_list);
    if (!real) return 0;
    int r = real(ctx, str);
    if (r == 1 && TRACED(ra)) on_cipher_list(ra, "SSL_CTX_set_cipher_list", ctx, 0, str);
    return r;
}

int SSL_set_cipher_list(void *ssl, const char *str) {
    void *ra = RA();
    REAL(SSL_set_cipher_list);
    if (!real) return 0;
    int r = real(ssl, str);
    if (r == 1 && TRACED(ra)) on_cipher_list(ra, "SSL_set_cipher_list", ssl, 1, str);
    return r;
}

/* ------------------------------------------------------------------ libcurl */
static void on_curl(const void *ra, int option, long v) {
    const char *prim = NULL, *version = NULL;
    if ((option == 64 || option == 248) && v == 0) /* CURLOPT_(PROXY_)SSL_VERIFYPEER */
        prim = "tls_verify_disabled";
    else if ((option == 81 || option == 249) && v == 0) /* CURLOPT_(PROXY_)SSL_VERIFYHOST */
        prim = "tls_hostname_disabled";
    else if (option == 32 || option == 250) { /* CURLOPT_(PROXY_)SSLVERSION: minimum in the low 16 bits */
        static const char *const V[] = {NULL, "TLSv1", "SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"};
        long min = v & 0xffff;
        if (min >= 1 && min <= 5) {
            prim = "tls_old_version";
            version = V[min];
        }
    }
    if (!prim) return;
    guard_t g;
    if (!guard_on(&g, ra)) return;
    ev_t e;
    ev_init(&e, "curl_easy_setopt", prim);
    if (version) ev_str(&e, "version", version);
    emit(&e, ra);
    guard_off(&g);
}

/* variadic: the argument is read by option type (CURLOPTTYPE_*) and forwarded as that type */
int curl_easy_setopt(void *curl, int option, ...) {
    void *ra = RA();
    REAL(curl_easy_setopt);
    va_list ap;
    va_start(ap, option);
    int r = 43; /* CURLE_BAD_FUNCTION_ARGUMENT */
    if (option < 10000) {
        long v = va_arg(ap, long);
        if (real) r = real(curl, option, v);
        if (TRACED(ra)) on_curl(ra, option, v);
    } else if (option >= 20000 && option < 30000) {
        void (*v)(void) = va_arg(ap, void (*)(void));
        if (real) r = real(curl, option, v);
    } else if (option >= 30000 && option < 40000) {
        int64_t v = va_arg(ap, int64_t);
        if (real) r = real(curl, option, v);
    } else {
        void *v = va_arg(ap, void *);
        if (real) r = real(curl, option, v);
    }
    va_end(ap);
    return r;
}

/* ------------------------------------------------------------------ libsodium */
static void on_argon2(const void *ra, const char *api, const char *prim, unsigned long long time_cost,
                      unsigned long long memory_kib, unsigned long long parallelism, long long salt_bits) {
    guard_t g;
    if (!prim || !guard_on(&g, ra)) return;
    ev_t e;
    ev_init(&e, api, prim);
    ev_uint(&e, "memory_kib", memory_kib);
    ev_uint(&e, "time_cost", time_cost);
    ev_uint(&e, "parallelism", parallelism);
    ev_int(&e, "salt_bits", salt_bits);
    emit(&e, ra);
    guard_off(&g);
}

static const char *sodium_alg(int alg) { return alg == 2 ? "argon2id" : alg == 1 ? "argon2i" : NULL; }

int crypto_pwhash(unsigned char *const out, unsigned long long outlen, const char *const passwd,
                  unsigned long long passwdlen, const unsigned char *const salt, unsigned long long opslimit,
                  size_t memlimit, int alg) {
    void *ra = RA();
    REAL(crypto_pwhash);
    if (!real) return -1;
    if (TRACED(ra)) on_argon2(ra, "crypto_pwhash", sodium_alg(alg), opslimit, memlimit / 1024, 1, 128);
    return real(out, outlen, passwd, passwdlen, salt, opslimit, memlimit, alg);
}

int crypto_pwhash_str(char *out, const char *const passwd, unsigned long long passwdlen, unsigned long long opslimit,
                      size_t memlimit) {
    void *ra = RA();
    REAL(crypto_pwhash_str);
    if (!real) return -1;
    if (TRACED(ra)) on_argon2(ra, "crypto_pwhash_str", "argon2id", opslimit, memlimit / 1024, 1, 128);
    return real(out, passwd, passwdlen, opslimit, memlimit);
}

int crypto_pwhash_str_alg(char *out, const char *const passwd, unsigned long long passwdlen,
                          unsigned long long opslimit, size_t memlimit, int alg) {
    void *ra = RA();
    REAL(crypto_pwhash_str_alg);
    if (!real) return -1;
    if (TRACED(ra)) on_argon2(ra, "crypto_pwhash_str_alg", sodium_alg(alg), opslimit, memlimit / 1024, 1, 128);
    return real(out, passwd, passwdlen, opslimit, memlimit, alg);
}

#define SODIUM_PWHASH(fn, prim)                                                                                     \
    int fn(unsigned char *const out, unsigned long long outlen, const char *const passwd,                           \
           unsigned long long passwdlen, const unsigned char *const salt, unsigned long long opslimit,              \
           size_t memlimit, int alg) {                                                                              \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_argon2(ra, #fn, prim, opslimit, memlimit / 1024, 1, 128);                                \
        return real(out, outlen, passwd, passwdlen, salt, opslimit, memlimit, alg);                                 \
    }
#define SODIUM_PWHASH_STR(fn, prim)                                                                                 \
    int fn(char *out, const char *const passwd, unsigned long long passwdlen, unsigned long long opslimit,          \
           size_t memlimit) {                                                                                       \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_argon2(ra, #fn, prim, opslimit, memlimit / 1024, 1, 128);                                \
        return real(out, passwd, passwdlen, opslimit, memlimit);                                                    \
    }
SODIUM_PWHASH(crypto_pwhash_argon2id, "argon2id")
SODIUM_PWHASH(crypto_pwhash_argon2i, "argon2i")
SODIUM_PWHASH_STR(crypto_pwhash_argon2id_str, "argon2id")
SODIUM_PWHASH_STR(crypto_pwhash_argon2i_str, "argon2i")

/* libsodium's opslimit/memlimit -> scrypt N, r, p (pickparams in pwhash_scryptsalsa208sha256.c) */
static void sodium_scrypt_params(unsigned long long opslimit, size_t memlimit, unsigned long long *n,
                                 unsigned long long *r, unsigned long long *p) {
    unsigned long long maxn, logn;
    if (opslimit < 32768) opslimit = 32768;
    *r = 8;
    if (opslimit < memlimit / 32) {
        *p = 1;
        maxn = opslimit / (*r * 4);
        for (logn = 1; logn < 63; logn++)
            if ((1ULL << logn) > maxn / 2) break;
    } else {
        maxn = memlimit / (*r * 128);
        for (logn = 1; logn < 63; logn++)
            if ((1ULL << logn) > maxn / 2) break;
        unsigned long long maxrp = (opslimit / 4) / (1ULL << logn);
        if (maxrp > 0x3fffffff) maxrp = 0x3fffffff;
        *p = maxrp / *r;
    }
    *n = 1ULL << logn;
}

static void on_sodium_scrypt(const void *ra, const char *api, const char *passwd, unsigned long long passwdlen,
                             unsigned long long opslimit, size_t memlimit) {
    unsigned long long n, r, p;
    sodium_scrypt_params(opslimit, memlimit, &n, &r, &p);
    on_scrypt(ra, api, passwd, (long long)passwdlen, 32, n, r, p);
}

int crypto_pwhash_scryptsalsa208sha256(unsigned char *const out, unsigned long long outlen, const char *const passwd,
                                       unsigned long long passwdlen, const unsigned char *const salt,
                                       unsigned long long opslimit, size_t memlimit) {
    void *ra = RA();
    REAL(crypto_pwhash_scryptsalsa208sha256);
    if (!real) return -1;
    if (TRACED(ra)) on_sodium_scrypt(ra, "crypto_pwhash_scryptsalsa208sha256", passwd, passwdlen, opslimit, memlimit);
    return real(out, outlen, passwd, passwdlen, salt, opslimit, memlimit);
}

int crypto_pwhash_scryptsalsa208sha256_str(char *out, const char *const passwd, unsigned long long passwdlen,
                                           unsigned long long opslimit, size_t memlimit) {
    void *ra = RA();
    REAL(crypto_pwhash_scryptsalsa208sha256_str);
    if (!real) return -1;
    if (TRACED(ra))
        on_sodium_scrypt(ra, "crypto_pwhash_scryptsalsa208sha256_str", passwd, passwdlen, opslimit, memlimit);
    return real(out, passwd, passwdlen, opslimit, memlimit);
}

int crypto_pwhash_scryptsalsa208sha256_ll(const uint8_t *passwd, size_t passwdlen, const uint8_t *salt,
                                          size_t saltlen, uint64_t N, uint32_t r, uint32_t p, uint8_t *buf,
                                          size_t buflen) {
    void *ra = RA();
    REAL(crypto_pwhash_scryptsalsa208sha256_ll);
    if (!real) return -1;
    if (TRACED(ra))
        on_scrypt(ra, "crypto_pwhash_scryptsalsa208sha256_ll", (const char *)passwd, (long long)passwdlen,
                  (long long)saltlen, N, r, p);
    return real(passwd, passwdlen, salt, saltlen, N, r, p, buf, buflen);
}

static void on_aead(const void *ra, const char *api, const char *prim, const char *mode, const unsigned char *k,
                    size_t klen, const unsigned char *npub, size_t nlen) {
    guard_t g;
    if (!k || !npub || !guard_on(&g, ra)) return;
    char kfp[17], nfp[17];
    fp16(k, klen, kfp);
    fp16(npub, nlen, nfp);
    nonce_event(ra, api, prim, mode, kfp, nfp, (long)nlen * 8);
    guard_off(&g);
}

#define SODIUM_AEAD(fn, prim, mode, nlen)                                                                           \
    int fn(unsigned char *c, unsigned long long *clen_p, const unsigned char *m, unsigned long long mlen,            \
           const unsigned char *ad, unsigned long long adlen, const unsigned char *nsec, const unsigned char *npub,  \
           const unsigned char *k) {                                                                                \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_aead(ra, #fn, prim, mode, k, 32, npub, nlen);                                            \
        return real(c, clen_p, m, mlen, ad, adlen, nsec, npub, k);                                                  \
    }
#define SODIUM_AEAD_DETACHED(fn, prim, mode, nlen)                                                                  \
    int fn(unsigned char *c, unsigned char *mac, unsigned long long *maclen_p, const unsigned char *m,              \
           unsigned long long mlen, const unsigned char *ad, unsigned long long adlen, const unsigned char *nsec,    \
           const unsigned char *npub, const unsigned char *k) {                                                     \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_aead(ra, #fn, prim, mode, k, 32, npub, nlen);                                            \
        return real(c, mac, maclen_p, m, mlen, ad, adlen, nsec, npub, k);                                           \
    }
SODIUM_AEAD(crypto_aead_chacha20poly1305_ietf_encrypt, "chacha20poly1305", "chacha20poly1305", 12)
SODIUM_AEAD(crypto_aead_chacha20poly1305_encrypt, "chacha20poly1305", "chacha20poly1305", 8)
SODIUM_AEAD(crypto_aead_xchacha20poly1305_ietf_encrypt, "chacha20poly1305", "xchacha20poly1305", 24)
SODIUM_AEAD(crypto_aead_aes256gcm_encrypt, "mode_gcm", "gcm", 12)
SODIUM_AEAD_DETACHED(crypto_aead_chacha20poly1305_ietf_encrypt_detached, "chacha20poly1305", "chacha20poly1305", 12)
SODIUM_AEAD_DETACHED(crypto_aead_chacha20poly1305_encrypt_detached, "chacha20poly1305", "chacha20poly1305", 8)
SODIUM_AEAD_DETACHED(crypto_aead_xchacha20poly1305_ietf_encrypt_detached, "chacha20poly1305", "xchacha20poly1305", 24)
SODIUM_AEAD_DETACHED(crypto_aead_aes256gcm_encrypt_detached, "mode_gcm", "gcm", 12)

int crypto_secretbox_easy(unsigned char *c, const unsigned char *m, unsigned long long mlen, const unsigned char *n,
                          const unsigned char *k) {
    void *ra = RA();
    REAL(crypto_secretbox_easy);
    if (!real) return -1;
    if (TRACED(ra)) on_aead(ra, "crypto_secretbox_easy", "xsalsa20poly1305", "xsalsa20poly1305", k, 32, n, 24);
    return real(c, m, mlen, n, k);
}

int crypto_secretbox_detached(unsigned char *c, unsigned char *mac, const unsigned char *m, unsigned long long mlen,
                              const unsigned char *n, const unsigned char *k) {
    void *ra = RA();
    REAL(crypto_secretbox_detached);
    if (!real) return -1;
    if (TRACED(ra)) on_aead(ra, "crypto_secretbox_detached", "xsalsa20poly1305", "xsalsa20poly1305", k, 32, n, 24);
    return real(c, mac, m, mlen, n, k);
}

#define SODIUM_KEYPAIR(fn, prim)                                                \
    int fn(unsigned char *pk, unsigned char *sk) {                              \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return -1;                                                   \
        if (TRACED(ra)) on_prim(ra, #fn, prim);                                 \
        return real(pk, sk);                                                    \
    }
#define SODIUM_SEED_KEYPAIR(fn, prim)                                           \
    int fn(unsigned char *pk, unsigned char *sk, const unsigned char *seed) {   \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return -1;                                                   \
        if (TRACED(ra)) on_prim(ra, #fn, prim);                                 \
        return real(pk, sk, seed);                                              \
    }
SODIUM_KEYPAIR(crypto_sign_keypair, "ed25519")
SODIUM_KEYPAIR(crypto_box_keypair, "x25519")
SODIUM_KEYPAIR(crypto_kx_keypair, "x25519")
SODIUM_SEED_KEYPAIR(crypto_sign_seed_keypair, "ed25519")
SODIUM_SEED_KEYPAIR(crypto_box_seed_keypair, "x25519")
SODIUM_SEED_KEYPAIR(crypto_kx_seed_keypair, "x25519")

int crypto_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p) {
    void *ra = RA();
    REAL(crypto_scalarmult);
    if (!real) return -1;
    if (TRACED(ra)) on_prim(ra, "crypto_scalarmult", "x25519");
    return real(q, n, p);
}

int crypto_scalarmult_base(unsigned char *q, const unsigned char *n) {
    void *ra = RA();
    REAL(crypto_scalarmult_base);
    if (!real) return -1;
    if (TRACED(ra)) on_prim(ra, "crypto_scalarmult_base", "x25519");
    return real(q, n);
}

/* ------------------------------------------------------------------ libargon2 */
static const char *argon2_prim(int type) {
    return type == 2 ? "argon2id" : type == 1 ? "argon2i" : type == 0 ? "argon2d" : NULL;
}

#define ARGON2_RAW(fn, type)                                                                                        \
    int fn(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism, const void *pwd,              \
           const size_t pwdlen, const void *salt, const size_t saltlen, void *hash, const size_t hashlen) {         \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_argon2(ra, #fn, argon2_prim(type), t_cost, m_cost, parallelism, (long long)saltlen * 8); \
        return real(t_cost, m_cost, parallelism, pwd, pwdlen, salt, saltlen, hash, hashlen);                        \
    }
#define ARGON2_ENCODED(fn, type)                                                                                    \
    int fn(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism, const void *pwd,              \
           const size_t pwdlen, const void *salt, const size_t saltlen, const size_t hashlen, char *encoded,        \
           const size_t encodedlen) {                                                                               \
        void *ra = RA();                                                                                            \
        REAL(fn);                                                                                                   \
        if (!real) return -1;                                                                                       \
        if (TRACED(ra)) on_argon2(ra, #fn, argon2_prim(type), t_cost, m_cost, parallelism, (long long)saltlen * 8); \
        return real(t_cost, m_cost, parallelism, pwd, pwdlen, salt, saltlen, hashlen, encoded, encodedlen);         \
    }
ARGON2_RAW(argon2id_hash_raw, 2)
ARGON2_RAW(argon2i_hash_raw, 1)
ARGON2_RAW(argon2d_hash_raw, 0)
ARGON2_ENCODED(argon2id_hash_encoded, 2)
ARGON2_ENCODED(argon2i_hash_encoded, 1)
ARGON2_ENCODED(argon2d_hash_encoded, 0)

int argon2_hash(const uint32_t t_cost, const uint32_t m_cost, const uint32_t parallelism, const void *pwd,
                const size_t pwdlen, const void *salt, const size_t saltlen, void *hash, const size_t hashlen,
                char *encoded, const size_t encodedlen, int type, const uint32_t version) {
    void *ra = RA();
    REAL(argon2_hash);
    if (!real) return -1;
    if (TRACED(ra))
        on_argon2(ra, "argon2_hash", argon2_prim(type), t_cost, m_cost, parallelism, (long long)saltlen * 8);
    return real(t_cost, m_cost, parallelism, pwd, pwdlen, salt, saltlen, hash, hashlen, encoded, encodedlen, type,
                version);
}

/* argon2_context from argon2.h (20171227) */
typedef struct {
    uint8_t *out;
    uint32_t outlen;
    uint8_t *pwd;
    uint32_t pwdlen;
    uint8_t *salt;
    uint32_t saltlen;
    uint8_t *secret;
    uint32_t secretlen;
    uint8_t *ad;
    uint32_t adlen;
    uint32_t t_cost, m_cost, lanes, threads, version;
    void *allocate_cbk, *free_cbk;
    uint32_t flags;
} csb_argon2_context;

static void on_argon2_ctx(const void *ra, const char *api, const csb_argon2_context *c, int type) {
    if (c) on_argon2(ra, api, argon2_prim(type), c->t_cost, c->m_cost, c->lanes, (long long)c->saltlen * 8);
}

int argon2_ctx(csb_argon2_context *context, int type) {
    void *ra = RA();
    REAL(argon2_ctx);
    if (!real) return -1;
    if (TRACED(ra)) on_argon2_ctx(ra, "argon2_ctx", context, type);
    return real(context, type);
}

#define ARGON2_CTX(fn, type)                                                    \
    int fn(csb_argon2_context *context) {                                       \
        void *ra = RA();                                                        \
        REAL(fn);                                                               \
        if (!real) return -1;                                                   \
        if (TRACED(ra)) on_argon2_ctx(ra, #fn, context, type);                  \
        return real(context);                                                   \
    }
ARGON2_CTX(argon2id_ctx, 2)
ARGON2_CTX(argon2i_ctx, 1)
ARGON2_CTX(argon2d_ctx, 0)
