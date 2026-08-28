/*
 * Standalone C unit tests for ngx_ssl_ja4.c and ngx_ssl_ja4s.c.
 *
 * Compile and run via: make -C t/unit test_ngx_ssl_ja4_fp
 *
 * Both source files are #include'd directly so that static helpers are
 * accessible for white-box testing.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/* Pull in both implementations as part of this TU */
#include "../../src/ngx_ssl_ja4.c"
#include "../../src/ngx_ssl_ja4s.c"

/* -------------------------------------------------------------------------
 * Minimal test framework
 * ---------------------------------------------------------------------- */

static int g_total  = 0;
static int g_passed = 0;

static void
check(int ok, const char *name)
{
    g_total++;
    if (ok) {
        g_passed++;
        printf("PASS  %s\n", name);
    } else {
        printf("FAIL  %s\n", name);
    }
}

#define CHECK_STR(out, expected, name) \
    check( \
        (out).len == strlen(expected) && \
        memcmp((out).data, (expected), strlen(expected)) == 0, \
        name \
    )

#define CHECK_BYTES(ptr, expected, n, name) \
    check(memcmp(ptr, expected, n) == 0, name)

/* Stable pool — log field unused */
static ngx_pool_t g_pool;
static ngx_pool_t *pool(void) { return &g_pool; }

/* -------------------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------------- */

/* Check that all characters in ptr[0..n-1] are lowercase hex. */
static int
is_lowhex(const u_char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        char c = (char)p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_version_code — supported_versions wins, legacy fallback
 * ---------------------------------------------------------------------- */

static void
test_ja4_version_code(void)
{
    u_char out[2];
    ngx_ssl_ja4_t ja4;
    unsigned short sv[3];

    /* legacy fallback for every known version, extension absent */
    static const struct { unsigned short v; char c0, c1; } legacy[] = {
        { 0x0304, '1', '3' }, { 0x0303, '1', '2' }, { 0x0302, '1', '1' },
        { 0x0301, '1', '0' }, { 0x0300, 's', '3' }, { 0x0002, 's', '2' },
        { 0x0000, '0', '0' },
    };
    char name[64];
    size_t i;

    for (i = 0; i < sizeof(legacy)/sizeof(legacy[0]); i++) {
        memset(&ja4, 0, sizeof(ja4));
        ja4.version = legacy[i].v;
        ngx_ssl_ja4_version_code('t', &ja4, out);
        snprintf(name, sizeof(name), "legacy 0x%04x -> '%c%c'",
                 legacy[i].v, legacy[i].c0, legacy[i].c1);
        check(out[0] == legacy[i].c0 && out[1] == legacy[i].c1, name);
    }

    /* highest supported_versions entry wins over legacy version */
    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0303;               /* TLS 1.3 CHs carry legacy 1.2 */
    sv[0] = 0x0304;
    sv[1] = 0x0303;
    ja4.supported_versions = sv;
    ja4.supported_versions_sz = 2;
    ngx_ssl_ja4_version_code('t', &ja4, out);
    check(out[0] == '1' && out[1] == '3',
          "supported_versions [0304,0303] beats legacy 0x0303 -> '13'");

    /* order in the list must not matter */
    sv[0] = 0x0303;
    sv[1] = 0x0304;
    ngx_ssl_ja4_version_code('t', &ja4, out);
    check(out[0] == '1' && out[1] == '3',
          "supported_versions [0303,0304] -> '13' (highest, not first)");

    /* unknown-only supported_versions falls back to legacy */
    sv[0] = 0x7f1c;                     /* draft version */
    ja4.supported_versions_sz = 1;
    ja4.version = 0x0303;
    ngx_ssl_ja4_version_code('t', &ja4, out);
    check(out[0] == '1' && out[1] == '2',
          "unknown-only supported_versions falls back to legacy '12'");

    /* QUIC transport forces '13' regardless of everything else */
    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0301;
    ngx_ssl_ja4_version_code('q', &ja4, out);
    check(out[0] == '1' && out[1] == '3', "transport 'q' forces '13'");
}

/* -------------------------------------------------------------------------
 * NGX_SSL_IS_GREASE — all 16 GREASE values + edge cases
 * ---------------------------------------------------------------------- */

static void
test_grease_macro(void)
{
    static const unsigned short grease[] = {
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
        0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    };
    static const unsigned short non_grease[] = {
        0x0000, 0x0001, 0x002b, 0x0033, 0x1301, 0x1302, 0xc02b, 0xffff,
    };
    char name[64];
    size_t i;

    for (i = 0; i < sizeof(grease)/sizeof(grease[0]); i++) {
        snprintf(name, sizeof(name), "GREASE 0x%04x is GREASE", grease[i]);
        check(NGX_SSL_IS_GREASE(grease[i]) != 0, name);
    }
    for (i = 0; i < sizeof(non_grease)/sizeof(non_grease[0]); i++) {
        snprintf(name, sizeof(name), "GREASE 0x%04x is not GREASE", non_grease[i]);
        check(NGX_SSL_IS_GREASE(non_grease[i]) == 0, name);
    }
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — null guards
 * ---------------------------------------------------------------------- */

static void
test_ja4_null_guards(void)
{
    ngx_str_t out = {0, NULL};
    ngx_ssl_ja4_t ja4;
    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;

    ngx_ssl_ja4_fp(NULL, &ja4, &out);
    check(out.data == NULL, "null pool: out.data unchanged");

    ngx_ssl_ja4_fp(pool(), NULL, &out);
    check(out.data == NULL, "null ja4: out.data unchanged");

    ngx_ssl_ja4_fp(pool(), &ja4, NULL);
    check(1, "null out: no crash");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — structure: length, separators, SNI char
 * ---------------------------------------------------------------------- */

static void
test_ja4_fp_structure(void)
{
    unsigned short exts[] = {0x0000, 0x002b};   /* SNI present */
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.extensions = exts;
    ja4.extensions_sz = 2;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);

    check(fp.len == NGX_SSL_JA4_FP_LEN,
          "JA4 fp length == NGX_SSL_JA4_FP_LEN (36)");
    check(fp.data != NULL,
          "JA4 fp.data != NULL");
    if (fp.data == NULL) return;

    check(fp.data[0] == 't',        "fp[0] == 't' (TLS; zero transport defaults)");
    check(fp.data[1] == '1',        "fp[1] == '1' (ver hi)");
    check(fp.data[2] == '3',        "fp[2] == '3' (ver lo, TLS 1.3)");
    check(fp.data[3] == 'd',        "fp[3] == 'd' (SNI ext 0x0000 present)");
    check(fp.data[10] == '_',       "fp[10] == '_' (first separator)");
    check(fp.data[23] == '_',       "fp[23] == '_' (second separator)");
    check(is_lowhex(fp.data + 11, 12), "cipher hash is 12 lowercase hex chars");
    check(is_lowhex(fp.data + 24, 12), "ext hash is 12 lowercase hex chars");

    /* explicit 'q' transport survives */
    ja4.transport = 'q';
    ngx_str_t fpq = {0, NULL};
    ngx_ssl_ja4_fp(pool(), &ja4, &fpq);
    check(fpq.data != NULL, "QUIC fp allocated");
    if (fpq.data != NULL) {
        check(fpq.data[0] == 'q' && fpq.data[1] == '1' && fpq.data[2] == '3',
              "transport 'q' -> fp starts 'q13'");
    }
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — no-SNI path
 * ---------------------------------------------------------------------- */

static void
test_ja4_no_sni(void)
{
    unsigned short exts[] = {0x002b};   /* no 0x0000 */
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0303;
    ja4.extensions = exts;
    ja4.extensions_sz = 1;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "no-SNI: fp allocated"); return; }

    check(fp.data[3] == 'i', "fp[3] == 'i' (no SNI extension)");
    check(fp.data[1] == '1' && fp.data[2] == '2',
          "TLS 1.2 version encoded as '12'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — ALPN encoding per spec
 * ---------------------------------------------------------------------- */

static void
test_ja4_alpn(void)
{
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.alpn_first.data = (u_char *) "h2";
    ja4.alpn_first.len = 2;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "ALPN: fp allocated"); return; }
    check(fp.data[8] == 'h' && fp.data[9] == '2',
          "ALPN 'h2' encoded as 'h2'");

    /* first + last char of a longer protocol */
    ja4.alpn_first.data = (u_char *) "http/1.1";
    ja4.alpn_first.len = 8;
    ngx_str_t fp2 = {0, NULL};
    ngx_ssl_ja4_fp(pool(), &ja4, &fp2);
    if (fp2.data == NULL) { check(0, "ALPN http/1.1: fp allocated"); return; }
    check(fp2.data[8] == 'h' && fp2.data[9] == '1',
          "ALPN 'http/1.1' encoded as 'h1' (first+last char)");

    /* non-alphanumeric first/last byte: hex nibbles per spec */
    static u_char raw[] = { 0xab, 0xcd };
    ja4.alpn_first.data = raw;
    ja4.alpn_first.len = 2;
    ngx_str_t fp3 = {0, NULL};
    ngx_ssl_ja4_fp(pool(), &ja4, &fp3);
    if (fp3.data == NULL) { check(0, "ALPN non-alnum: fp allocated"); return; }
    check(fp3.data[8] == 'a' && fp3.data[9] == 'd',
          "non-alnum ALPN 0xab..0xcd encoded as 'ad' (hi nibble + lo nibble)");

    /* absent ALPN */
    ja4.alpn_first.data = NULL;
    ja4.alpn_first.len = 0;
    ngx_str_t fp4 = {0, NULL};
    ngx_ssl_ja4_fp(pool(), &ja4, &fp4);
    if (fp4.data == NULL) { check(0, "no-ALPN: fp allocated"); return; }
    check(fp4.data[8] == '0' && fp4.data[9] == '0',
          "absent ALPN encoded as '00'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — cipher count encoding
 * ---------------------------------------------------------------------- */

static void
test_ja4_cipher_count(void)
{
    unsigned short ciphers[] = { 0x1301, 0x1302, 0x1303 };
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    /* post-ngx_ssl_ja4() state: ciphers are already GREASE-filtered */
    ja4.ciphers = ciphers;
    ja4.ciphers_sz = 3;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "cipher count: fp allocated"); return; }

    check(fp.data[4] == '0' && fp.data[5] == '3',
          "3 ciphers encoded as '03'");

    /* count clamps at 99 */
    {
        unsigned short many_exts[120];
        int i;
        for (i = 0; i < 120; i++) {
            many_exts[i] = (unsigned short) (0x0100 + i);
        }
        ja4.extensions = many_exts;
        ja4.extensions_sz = 120;
        ngx_str_t fp2 = {0, NULL};
        ngx_ssl_ja4_fp(pool(), &ja4, &fp2);
        check(fp2.data != NULL, "clamp fp allocated");
        if (fp2.data != NULL) {
            check(fp2.data[6] == '9' && fp2.data[7] == '9',
                  "ext count > 99 clamped to '99'");
        }
        ja4.extensions = NULL;
        ja4.extensions_sz = 0;
    }
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — cipher hash golden vector
 *
 * ciphers (sorted): 0x1301, 0x1302, 0x1303
 * input:  "1301,1302,1303"
 * SHA-256[:12] = "55b375c5d22e"
 * ---------------------------------------------------------------------- */

static void
test_ja4_cipher_hash_golden(void)
{
    unsigned short ciphers[] = {0x1301, 0x1302, 0x1303};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.ciphers = ciphers;
    ja4.ciphers_sz = 3;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "cipher hash golden: fp allocated"); return; }

    /* cipher hash is at fp[11..22] */
    check(memcmp(fp.data + 11, "55b375c5d22e", 12) == 0,
          "cipher hash for [1301,1302,1303] == '55b375c5d22e'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — cipher hash sorts internally
 * ---------------------------------------------------------------------- */

static void
test_ja4_cipher_hash_sorted(void)
{
    unsigned short ciphers_unsorted[] = {0x1303, 0x1301, 0x1302};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.ciphers = ciphers_unsorted;
    ja4.ciphers_sz = 3;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "sorted cipher hash: fp allocated"); return; }

    check(memcmp(fp.data + 11, "55b375c5d22e", 12) == 0,
          "cipher hash same regardless of input order (sorted internally)");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — empty cipher hash
 * ---------------------------------------------------------------------- */

static void
test_ja4_empty_cipher_hash(void)
{
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "empty cipher: fp allocated"); return; }

    check(memcmp(fp.data + 11, "000000000000", 12) == 0,
          "empty cipher list hash is '000000000000'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — JA4_c: empty and SNI/ALPN-only cases
 *
 * Per spec, an empty filtered extension list yields the literal
 * "000000000000", not a hash — and no '_' is involved.
 * ---------------------------------------------------------------------- */

static void
test_ja4_empty_ext_hash(void)
{
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "empty ext: fp allocated"); return; }

    check(memcmp(fp.data + 24, "000000000000", 12) == 0,
          "empty ext list -> JA4_c is literal '000000000000'");
}

static void
test_ja4_ext_sni_alpn_excluded(void)
{
    unsigned short exts[] = {0x0000, 0x0010};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.alpn_first.data = (u_char *) "h2";
    ja4.alpn_first.len = 2;
    ja4.extensions = exts;
    ja4.extensions_sz = 2;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "SNI/ALPN excl: fp allocated"); return; }

    check(memcmp(fp.data + 24, "000000000000", 12) == 0,
          "SNI(0000)+ALPN(0010) excluded -> JA4_c '000000000000'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — JA4_c golden vectors
 *
 * exts [0x0033, 0x002b] sort to "002b,0033":
 *   no sig_algs:            SHA-256("002b,0033")[:12]           = "a56c5b993250"
 *   sig_algs [0403,0804]:   SHA-256("002b,0033_0403,0804")[:12] = "10277c4cc713"
 * The '_' appears ONLY when sig_algs are present (FoxIO spec).
 * ---------------------------------------------------------------------- */

static void
test_ja4_ext_hash_golden(void)
{
    unsigned short exts[] = {0x0033, 0x002b};   /* unsorted on purpose */
    unsigned short sigs[] = {0x0403, 0x0804};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.extensions = exts;
    ja4.extensions_sz = 2;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "ext hash golden: fp allocated"); return; }
    check(memcmp(fp.data + 24, "a56c5b993250", 12) == 0,
          "JA4_c no sig_algs: sorted '002b,0033', NO trailing '_'");

    ja4.sig_algs = sigs;
    ja4.sig_algs_sz = 2;
    ngx_str_t fp2 = {0, NULL};
    ngx_ssl_ja4_fp(pool(), &ja4, &fp2);
    if (fp2.data == NULL) { check(0, "ext+sig golden: fp allocated"); return; }
    check(memcmp(fp2.data + 24, "10277c4cc713", 12) == 0,
          "JA4_c with sig_algs: '002b,0033_0403,0804' (CH order kept)");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — extension count includes SNI and ALPN
 * ---------------------------------------------------------------------- */

static void
test_ja4_ext_count_includes_sni_alpn(void)
{
    unsigned short exts[] = {0x0000, 0x0010, 0x002b};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.extensions = exts;
    ja4.extensions_sz = 3;

    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    if (fp.data == NULL) { check(0, "ext count: fp allocated"); return; }

    check(fp.data[6] == '0' && fp.data[7] == '3',
          "nexts counts SNI+ALPN+supported_versions as '03'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4 — populate: GREASE filtering and byte-order conversion
 *
 * Uses a real (unconnected) SSL object; only SSL_client_version() is
 * called on it, and the version field is not asserted here.
 * ---------------------------------------------------------------------- */

static void
test_ja4_populate_grease_and_order(void)
{
    SSL_CTX *ctx;
    SSL *ssl;
    ngx_ssl_connection_t sslc;
    ngx_connection_t conn;
    ngx_ssl_ja4_t ja4;

    /* network-order storage, as the patched nginx collects it */
    unsigned short ciphers_net[]  = { htons(0x0a0a), htons(0x1301),
                                      htons(0x1302) };
    unsigned short sv_net[]       = { htons(0x3a3a), htons(0x0304),
                                      htons(0x0303) };
    unsigned short sigs_net[]     = { htons(0x0403), htons(0xdada),
                                      htons(0x0804) };
    int ext_host[] = { 0x2a2a, 0x0000, 0x002b, 0x0010, 0xfafa };

    ctx = SSL_CTX_new(TLS_method());
    if (ctx == NULL) { check(0, "populate: SSL_CTX_new"); return; }
    ssl = SSL_new(ctx);
    if (ssl == NULL) { check(0, "populate: SSL_new"); SSL_CTX_free(ctx); return; }

    memset(&sslc, 0, sizeof(sslc));
    memset(&conn, 0, sizeof(conn));
    sslc.connection = ssl;
    sslc.handshaked = 1;
    sslc.ciphers = ciphers_net;
    sslc.ciphers_sz = 3;
    sslc.supported_versions = sv_net;
    sslc.supported_versions_sz = 3;
    sslc.sig_algs = sigs_net;
    sslc.sig_algs_sz = 3;
    sslc.extensions = ext_host;
    sslc.extensions_size = 5;
    sslc.alpn_first.data = (u_char *) "h2";
    sslc.alpn_first.len = 2;
    conn.ssl = &sslc;
    conn.pool = pool();

    check(ngx_ssl_ja4(&conn, pool(), &ja4) == NGX_OK, "populate returns NGX_OK");

    check(ja4.ciphers_sz == 2
          && ja4.ciphers[0] == 0x1301 && ja4.ciphers[1] == 0x1302,
          "ciphers: GREASE dropped, ntohs applied, order kept");
    check(ja4.supported_versions_sz == 2
          && ja4.supported_versions[0] == 0x0304
          && ja4.supported_versions[1] == 0x0303,
          "supported_versions: GREASE dropped, ntohs applied");
    check(ja4.sig_algs_sz == 2
          && ja4.sig_algs[0] == 0x0403 && ja4.sig_algs[1] == 0x0804,
          "sig_algs: GREASE dropped, CH order kept");
    check(ja4.extensions_sz == 3
          && ja4.extensions[0] == 0x0000
          && ja4.extensions[1] == 0x002b
          && ja4.extensions[2] == 0x0010,
          "extensions: GREASE dropped, wire order kept, no byte swap");
    check(ja4.alpn_first.len == 2
          && memcmp(ja4.alpn_first.data, "h2", 2) == 0,
          "alpn_first carried through");
    check(ja4.transport == 't', "transport defaults to 't'");

    /* not handshaked -> NGX_DECLINED */
    sslc.handshaked = 0;
    check(ngx_ssl_ja4(&conn, pool(), &ja4) == NGX_DECLINED,
          "populate declines before handshake completion");

    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4_fp — OOM simulation
 * ---------------------------------------------------------------------- */

static void
test_ja4_oom(void)
{
    unsigned short ciphers[] = {0x1301, 0x1302};
    unsigned short exts[] = {0x002b, 0x0033};
    ngx_ssl_ja4_t ja4;
    ngx_str_t fp = {0, NULL};

    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    ja4.ciphers = ciphers;
    ja4.ciphers_sz = 2;
    ja4.extensions = exts;
    ja4.extensions_sz = 2;

    /* first alloc (inside JA4_b) fails: whole fingerprint must fail,
     * never a fake "000000000000" hash */
    ngx_pnalloc_fail_next = 1;
    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    check(fp.data == NULL && fp.len == 0,
          "OOM in JA4_b: fp.data NULL and len 0");

    /* final fp alloc fails */
    memset(&ja4, 0, sizeof(ja4));
    ja4.version = 0x0304;
    fp.data = NULL; fp.len = 0;
    ngx_pnalloc_fail_next = 1;
    ngx_ssl_ja4_fp(pool(), &ja4, &fp);
    check(fp.data == NULL && fp.len == 0,
          "OOM on fp buffer: fp.data NULL and len 0");
}

/* =========================================================================
 * JA4S tests
 * ===================================================================== */

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — null guards
 * ---------------------------------------------------------------------- */

static void
test_ja4s_null_guards(void)
{
    ngx_str_t out = {0, NULL};
    ngx_ssl_ja4s_t ja4s;
    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;

    ngx_ssl_ja4s_fp(NULL, &ja4s, &out);
    check(out.data == NULL, "JA4S null pool: out.data unchanged");

    ngx_ssl_ja4s_fp(pool(), NULL, &out);
    check(out.data == NULL, "JA4S null ja4s: out.data unchanged");

    ngx_ssl_ja4s_fp(pool(), &ja4s, NULL);
    check(1, "JA4S null out: no crash");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — structure: length and separators
 * ---------------------------------------------------------------------- */

static void
test_ja4s_fp_structure(void)
{
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);

    check(fp.len == NGX_SSL_JA4S_FP_LEN,
          "JA4S fp length == NGX_SSL_JA4S_FP_LEN (25)");
    if (fp.data == NULL) { check(0, "JA4S fp.data != NULL"); return; }

    check(fp.data[0] == 't',   "JA4S fp[0] == 't'");
    check(fp.data[1] == '1',   "JA4S fp[1] == '1' (TLS 1.3 hi)");
    check(fp.data[2] == '3',   "JA4S fp[2] == '3' (TLS 1.3 lo)");
    check(fp.data[7] == '_',   "JA4S fp[7] == '_' (first separator)");
    check(fp.data[12] == '_',  "JA4S fp[12] == '_' (second separator)");
    check(is_lowhex(fp.data + 8, 4),   "cipher is 4 lowercase hex chars");
    check(is_lowhex(fp.data + 13, 12), "ext hash is 12 lowercase hex chars");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — cipher encoding
 * ---------------------------------------------------------------------- */

static void
test_ja4s_cipher(void)
{
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "cipher enc: fp allocated"); return; }

    check(memcmp(fp.data + 8, "1301", 4) == 0,
          "cipher 0x1301 encoded as '1301'");

    ngx_ssl_ja4s_t ja4s2 = ja4s;
    ja4s2.cipher = 0xc02b;
    ngx_str_t fp2 = {0, NULL};
    ngx_ssl_ja4s_fp(pool(), &ja4s2, &fp2);
    if (fp2.data == NULL) { check(0, "cipher c02b: fp allocated"); return; }

    check(memcmp(fp2.data + 8, "c02b", 4) == 0,
          "cipher 0xc02b encoded as 'c02b'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — ALPN encoding
 * ---------------------------------------------------------------------- */

static void
test_ja4s_alpn(void)
{
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;
    ja4s.alpn[0] = 'h';
    ja4s.alpn[1] = '2';

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "JA4S ALPN h2: fp allocated"); return; }

    check(fp.data[5] == 'h' && fp.data[6] == '2',
          "JA4S ALPN 'h2' at fp[5..6]");

    ngx_ssl_ja4s_t ja4s2 = ja4s;
    ja4s2.alpn[0] = 0;
    ja4s2.alpn[1] = 0;
    ngx_str_t fp2 = {0, NULL};
    ngx_ssl_ja4s_fp(pool(), &ja4s2, &fp2);
    if (fp2.data == NULL) { check(0, "JA4S no ALPN: fp allocated"); return; }
    check(fp2.data[5] == '0' && fp2.data[6] == '0',
          "JA4S no ALPN encoded as '00'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — extension count
 * ---------------------------------------------------------------------- */

static void
test_ja4s_ext_count(void)
{
    unsigned short exts[] = {0x002b, 0x0033};
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;
    ja4s.extensions = exts;
    ja4s.extensions_sz = 2;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "JA4S ext count: fp allocated"); return; }

    check(fp.data[3] == '0' && fp.data[4] == '2',
          "2 extensions encoded as '02'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — golden vector: Go TLS 1.3 ServerHello
 *
 * ServerHello extensions (wire order): supported_versions(002b), key_share(0033)
 * cipher: TLS_AES_128_GCM_SHA256 (0x1301)
 * version: 0x0304 (TLS 1.3, from supported_versions)
 * no ALPN
 *
 * Expected: t130200_1301_a56c5b993250
 *   - "002b,0033" SHA-256[:12] = "a56c5b993250"
 * ---------------------------------------------------------------------- */

static void
test_ja4s_golden_go_tls13(void)
{
    unsigned short exts[] = {0x002b, 0x0033};
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;
    ja4s.extensions = exts;
    ja4s.extensions_sz = 2;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "JA4S golden Go: fp allocated"); return; }

    CHECK_STR(fp, "t130200_1301_a56c5b993250",
              "JA4S golden: Go TLS 1.3 == 't130200_1301_a56c5b993250'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — empty extension hash
 *
 * no extensions → hash of "" = SHA-256("")[:12] = "e3b0c44298fc"
 * ---------------------------------------------------------------------- */

static void
test_ja4s_empty_ext_hash(void)
{
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0303;
    ja4s.cipher = 0xc02b;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "JA4S empty ext: fp allocated"); return; }

    /* 0 extensions → ngx_ssl_ja4s_ext_hash returns "000000000000" */
    check(memcmp(fp.data + 13, "000000000000", 12) == 0,
          "JA4S empty ext list hash is '000000000000'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — single extension hash
 *
 * extensions: [0x002b]  → input "002b"
 * SHA-256("002b")[:12] = "b9a491fefe05"
 * ---------------------------------------------------------------------- */

static void
test_ja4s_single_ext_hash(void)
{
    unsigned short exts[] = {0x002b};
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;
    ja4s.extensions = exts;
    ja4s.extensions_sz = 1;

    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    if (fp.data == NULL) { check(0, "JA4S single ext: fp allocated"); return; }

    /* fp: t130100_1301_b9a491fefe05 */
    check(memcmp(fp.data + 13, "b9a491fefe05", 12) == 0,
          "JA4S [002b] ext hash == SHA-256('002b')[:12] = 'b9a491fefe05'");
}

/* -------------------------------------------------------------------------
 * ngx_ssl_ja4s_fp — OOM simulation
 * ---------------------------------------------------------------------- */

static void
test_ja4s_oom(void)
{
    ngx_ssl_ja4s_t ja4s;
    ngx_str_t fp = {0, NULL};

    memset(&ja4s, 0, sizeof(ja4s));
    ja4s.version = 0x0304;
    ja4s.cipher = 0x1301;

    ngx_pnalloc_fail_next = 1;
    ngx_ssl_ja4s_fp(pool(), &ja4s, &fp);
    check(fp.data == NULL && fp.len == 0, "JA4S OOM: fp.data NULL and len 0");
}

/* =========================================================================
 * main
 * ===================================================================== */

int
main(void)
{
    printf("=== ngx_ssl_ja4 / ngx_ssl_ja4s unit tests ===\n\n");

    printf("-- Version code --\n");
    test_ja4_version_code();

    printf("\n-- GREASE macro --\n");
    test_grease_macro();

    printf("\n-- JA4 null guards --\n");
    test_ja4_null_guards();

    printf("\n-- JA4 fingerprint structure --\n");
    test_ja4_fp_structure();

    printf("\n-- JA4 SNI encoding --\n");
    test_ja4_no_sni();

    printf("\n-- JA4 ALPN encoding --\n");
    test_ja4_alpn();

    printf("\n-- JA4 cipher count --\n");
    test_ja4_cipher_count();

    printf("\n-- JA4 cipher hash (golden) --\n");
    test_ja4_cipher_hash_golden();
    test_ja4_cipher_hash_sorted();
    test_ja4_empty_cipher_hash();

    printf("\n-- JA4_c ext+sigalg hash --\n");
    test_ja4_empty_ext_hash();
    test_ja4_ext_sni_alpn_excluded();
    test_ja4_ext_hash_golden();
    test_ja4_ext_count_includes_sni_alpn();

    printf("\n-- JA4 populate --\n");
    test_ja4_populate_grease_and_order();

    printf("\n-- JA4 OOM --\n");
    test_ja4_oom();

    printf("\n-- JA4S null guards --\n");
    test_ja4s_null_guards();

    printf("\n-- JA4S fingerprint structure --\n");
    test_ja4s_fp_structure();

    printf("\n-- JA4S cipher encoding --\n");
    test_ja4s_cipher();

    printf("\n-- JA4S ALPN encoding --\n");
    test_ja4s_alpn();

    printf("\n-- JA4S extension count --\n");
    test_ja4s_ext_count();

    printf("\n-- JA4S golden vector --\n");
    test_ja4s_golden_go_tls13();
    test_ja4s_empty_ext_hash();
    test_ja4s_single_ext_hash();

    printf("\n-- JA4S OOM --\n");
    test_ja4s_oom();

    printf("\n%d/%d passed\n", g_passed, g_total);
    return (g_passed == g_total) ? 0 : 1;
}
