/*
 * Copyright (C) 2017-2026 Paulo Pacheco
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
#include "ngx_ssl_ja4.h"

#include <stdlib.h>
#include <openssl/sha.h>

#ifndef NGX_SSL_IS_GREASE
/* RFC 8701 GREASE values are reserved in the cipher_suites, extensions,
 * supported_groups and signature_algorithms registries alike -- the same
 * 0x?a?a set applies in every context. */
#define NGX_SSL_IS_GREASE(v) \
    (((v) & 0x0f0f) == 0x0a0a && ((v) & 0xff) == (((v) >> 8) & 0xff))
#endif


static int
ngx_ssl_ja4_cmp_u16(const void *pa, const void *pb)
{
    unsigned short  a = *(const unsigned short *) pa;
    unsigned short  b = *(const unsigned short *) pb;

    return (a > b) - (a < b);
}


/* A ClientHello can legally carry tens of thousands of entries, so the
 * sort must not be quadratic. */
static void
ngx_ssl_ja4_sort_u16(unsigned short *a, size_t n)
{
    qsort(a, n, sizeof(unsigned short), ngx_ssl_ja4_cmp_u16);
}


/* First 12 lowercase-hex chars (6 bytes) of SHA256(in). */
static void
ngx_ssl_ja4_sha256_12hex(const u_char *in, size_t in_len, u_char out[12])
{
    static const u_char  hex[] = "0123456789abcdef";
    unsigned char        digest[SHA256_DIGEST_LENGTH];
    size_t               i;

    SHA256(in, in_len, digest);
    for (i = 0; i < 6; i++) {
        out[i * 2]     = hex[(digest[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[digest[i] & 0xf];
    }
}


/* Write `n` as 4-char zero-padded lowercase hex into `out`. */
static void
ngx_ssl_ja4_u16_hex4(unsigned short n, u_char out[4])
{
    static const u_char  hex[] = "0123456789abcdef";

    out[0] = hex[(n >> 12) & 0xf];
    out[1] = hex[(n >>  8) & 0xf];
    out[2] = hex[(n >>  4) & 0xf];
    out[3] = hex[ n        & 0xf];
}


/* JA4_c: sha256 of (sorted exts without SNI/ALPN, comma-joined hex)
 * optionally followed by '_' and (sig_algs in CH order, comma-joined
 * hex), truncated to 12 chars. Empty filtered-ext list -> "000000000000"
 * per spec; absent sig_algs -> ext list with no trailing '_'.
 * Returns NGX_ERROR on allocation failure. */
static ngx_int_t
ngx_ssl_ja4_ja4_c(ngx_pool_t *pool, ngx_ssl_ja4_t *ja4, u_char out[12])
{
    unsigned short  *sorted_ext;
    u_char          *buf, *p;
    size_t           ext_n, buf_sz, i;

    sorted_ext = NULL;
    ext_n = 0;
    if (ja4->extensions_sz > 0) {
        sorted_ext = ngx_pnalloc(pool,
                                 ja4->extensions_sz * sizeof(unsigned short));
        if (sorted_ext == NULL) {
            return NGX_ERROR;
        }
        for (i = 0; i < ja4->extensions_sz; i++) {
            if (ja4->extensions[i] == 0x0000 || ja4->extensions[i] == 0x0010) {
                continue;
            }
            sorted_ext[ext_n++] = ja4->extensions[i];
        }
        if (ext_n > 0) {
            ngx_ssl_ja4_sort_u16(sorted_ext, ext_n);
        }
    }

    if (ext_n == 0) {
        ngx_memcpy(out, "000000000000", 12);
        return NGX_OK;
    }

    /* worst case: (ext_n + sig_algs_sz) * 5 chars (4 hex + sep) + 1 join */
    buf_sz = ext_n * 5 + 1 + ja4->sig_algs_sz * 5;
    buf = ngx_pnalloc(pool, buf_sz);
    if (buf == NULL) {
        return NGX_ERROR;
    }
    p = buf;
    for (i = 0; i < ext_n; i++) {
        if (i > 0) {
            *p++ = ',';
        }
        ngx_ssl_ja4_u16_hex4(sorted_ext[i], p);
        p += 4;
    }
    if (ja4->sig_algs_sz > 0) {
        *p++ = '_';
        for (i = 0; i < ja4->sig_algs_sz; i++) {
            if (i > 0) {
                *p++ = ',';
            }
            ngx_ssl_ja4_u16_hex4(ja4->sig_algs[i], p);
            p += 4;
        }
    }

    ngx_ssl_ja4_sha256_12hex(buf, (size_t) (p - buf), out);

    return NGX_OK;
}


/* JA4_b: sha256 of sorted ciphers comma-joined as 4-char lowercase hex,
 * truncated to 12 chars. Empty cipher list -> "000000000000" per spec.
 * Returns NGX_ERROR on allocation failure. */
static ngx_int_t
ngx_ssl_ja4_ja4_b(ngx_pool_t *pool, const unsigned short *ciphers, size_t n,
    u_char out[12])
{
    unsigned short  *sorted;
    u_char          *buf, *p;
    size_t           i, buf_sz;

    if (n == 0) {
        ngx_memcpy(out, "000000000000", 12);
        return NGX_OK;
    }

    sorted = ngx_pnalloc(pool, n * sizeof(unsigned short));
    if (sorted == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(sorted, ciphers, n * sizeof(unsigned short));
    ngx_ssl_ja4_sort_u16(sorted, n);

    /* 4 hex chars + 1 separator per entry, last separator unused. */
    buf_sz = n * 5;
    buf = ngx_pnalloc(pool, buf_sz);
    if (buf == NULL) {
        return NGX_ERROR;
    }
    p = buf;
    for (i = 0; i < n; i++) {
        if (i > 0) {
            *p++ = ',';
        }
        ngx_ssl_ja4_u16_hex4(sorted[i], p);
        p += 4;
    }

    ngx_ssl_ja4_sha256_12hex(buf, (size_t) (p - buf), out);

    return NGX_OK;
}


/* JA4_a TLS-version code per FoxIO spec: the highest non-GREASE entry in
 * supported_versions wins; the legacy client_version is the fallback when
 * the extension is absent. */
static void
ngx_ssl_ja4_version_code(u_char transport, ngx_ssl_ja4_t *ja4, u_char out[2])
{
    static const struct {
        unsigned short  wire;
        u_char          code[2];
        u_char          ord;
    } map[] = {
        { 0x0304, { '1', '3' }, 13 }, /* TLS 1.3 */
        { 0x0303, { '1', '2' }, 12 }, /* TLS 1.2 */
        { 0x0302, { '1', '1' }, 11 }, /* TLS 1.1 */
        { 0x0301, { '1', '0' }, 10 }, /* TLS 1.0 */
        { 0x0300, { 's', '3' },  3 }, /* SSL 3.0 */
        { 0x0002, { 's', '2' },  2 }, /* SSL 2.0 */
    };
    size_t          i, j, n = sizeof(map) / sizeof(map[0]);
    u_char          best_ord;
    int             best_idx;
    unsigned short  v;

    if (transport == 'q') {
        /* QUIC is TLS 1.3 by definition (RFC 9001). */
        out[0] = '1';
        out[1] = '3';
        return;
    }

    best_ord = 0;
    best_idx = -1;
    for (i = 0; i < ja4->supported_versions_sz; i++) {
        v = ja4->supported_versions[i];
        for (j = 0; j < n; j++) {
            if (map[j].wire == v && map[j].ord > best_ord) {
                best_ord = map[j].ord;
                best_idx = (int) j;
                break;
            }
        }
    }
    if (best_idx >= 0) {
        out[0] = map[best_idx].code[0];
        out[1] = map[best_idx].code[1];
        return;
    }

    v = ja4->version;
    for (j = 0; j < n; j++) {
        if (map[j].wire == v) {
            out[0] = map[j].code[0];
            out[1] = map[j].code[1];
            return;
        }
    }
    out[0] = '0';
    out[1] = '0';
}


/* Whether the SNI extension (0x0000) is present in the ClientHello. */
static u_char
ngx_ssl_ja4_sni_char(const unsigned short *exts, size_t n)
{
    size_t  i;

    for (i = 0; i < n; i++) {
        if (exts[i] == 0x0000) {
            return 'd';
        }
    }
    return 'i';
}


static int
ngx_ssl_ja4_is_alnum(u_char c)
{
    return (c >= '0' && c <= '9')
        || (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z');
}


/* JA4_a ALPN field per FoxIO spec:
 *   - empty / absent ALPN: "00"
 *   - first AND last byte ASCII alphanumeric: literal first + last char
 *     (1-byte ALPN: same char twice)
 *   - otherwise: high nibble of first byte + low nibble of last byte,
 *     lowercase hex (covers 1-byte non-alnum: hex of the byte itself).
 */
static void
ngx_ssl_ja4_alpn_chars(const ngx_str_t *alpn, u_char out[2])
{
    static const u_char  hex[] = "0123456789abcdef";
    u_char               first, last;

    if (alpn == NULL || alpn->len == 0 || alpn->data == NULL) {
        out[0] = '0';
        out[1] = '0';
        return;
    }
    first = alpn->data[0];
    last = alpn->data[alpn->len - 1];
    if (ngx_ssl_ja4_is_alnum(first) && ngx_ssl_ja4_is_alnum(last)) {
        out[0] = first;
        out[1] = last;
        return;
    }
    out[0] = hex[(first >> 4) & 0xf];
    out[1] = hex[last & 0xf];
}


/* JA4_a counts are GREASE-stripped (the ja4 arrays are GREASE-filtered
 * by ngx_ssl_ja4()) and capped at 99 per spec. */
static void
ngx_ssl_ja4_count_2dig(size_t n, u_char out[2])
{
    if (n > 99) {
        n = 99;
    }
    out[0] = (u_char) ('0' + (n / 10));
    out[1] = (u_char) ('0' + (n % 10));
}


void
ngx_ssl_ja4_fp(ngx_pool_t *pool, ngx_ssl_ja4_t *ja4, ngx_str_t *out)
{
    u_char  *p;
    u_char   transport;
    u_char   version[2];
    u_char   ncipher[2], nexts[2];
    u_char   alpn[2];
    u_char   ja4_b[12], ja4_c[12];

    if (pool == NULL || ja4 == NULL || out == NULL) {
        return;
    }

    transport = ja4->transport ? ja4->transport : 't';

    ngx_ssl_ja4_version_code(transport, ja4, version);
    ngx_ssl_ja4_count_2dig(ja4->ciphers_sz, ncipher);
    ngx_ssl_ja4_count_2dig(ja4->extensions_sz, nexts);
    ngx_ssl_ja4_alpn_chars(&ja4->alpn_first, alpn);
    if (ngx_ssl_ja4_ja4_b(pool, ja4->ciphers, ja4->ciphers_sz, ja4_b)
        != NGX_OK
        || ngx_ssl_ja4_ja4_c(pool, ja4, ja4_c) != NGX_OK)
    {
        out->len = 0;
        out->data = NULL;
        return;
    }

    out->data = ngx_pnalloc(pool, NGX_SSL_JA4_FP_LEN);
    if (out->data == NULL) {
        out->len = 0;
        return;
    }
    out->len = NGX_SSL_JA4_FP_LEN;

    p = out->data;
    *p++ = transport;
    *p++ = version[0];
    *p++ = version[1];
    *p++ = ngx_ssl_ja4_sni_char(ja4->extensions, ja4->extensions_sz);
    *p++ = ncipher[0];
    *p++ = ncipher[1];
    *p++ = nexts[0];
    *p++ = nexts[1];
    *p++ = alpn[0];
    *p++ = alpn[1];
    *p++ = '_';
    ngx_memcpy(p, ja4_b, 12);
    p += 12;
    *p++ = '_';
    ngx_memcpy(p, ja4_c, 12);
}


int
ngx_ssl_ja4(ngx_connection_t *c, ngx_pool_t *pool, ngx_ssl_ja4_t *ja4)
{
    size_t          i;
    size_t          len;
    unsigned short  us;

    if (c == NULL || c->ssl == NULL) {
        return NGX_DECLINED;
    }

    /* A 0-RTT request is processed before SSL_is_init_finished() sets
     * handshaked; the ClientHello callback has already stashed the
     * fingerprint data by then, so accept either. */
    if (!c->ssl->handshaked && !c->ssl->fingerprints_collected) {
        return NGX_DECLINED;
    }

    if (c->ssl->connection == NULL) {
        return NGX_DECLINED;
    }

    ngx_memzero(ja4, sizeof(ngx_ssl_ja4_t));

    ja4->transport = 't';
#if (NGX_QUIC || NGX_COMPAT)
    if (c->quic) {
        ja4->transport = 'q';
    }
#endif

    ja4->version = (unsigned short) SSL_client_version(c->ssl->connection);

    /* supported_versions (ext 43): network order in storage, GREASE
     * filtered here. */
    if (c->ssl->supported_versions && c->ssl->supported_versions_sz) {
        len = c->ssl->supported_versions_sz * sizeof(unsigned short);
        ja4->supported_versions = ngx_pnalloc(pool, len);
        if (ja4->supported_versions == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->supported_versions_sz; ++i) {
            us = ntohs(c->ssl->supported_versions[i]);
            if (!NGX_SSL_IS_GREASE(us)) {
                ja4->supported_versions[ja4->supported_versions_sz++] = us;
            }
        }
    }

    /* cipher_suites: network order in storage, GREASE filtered here. */
    if (c->ssl->ciphers && c->ssl->ciphers_sz) {
        len = c->ssl->ciphers_sz * sizeof(unsigned short);
        ja4->ciphers = ngx_pnalloc(pool, len);
        if (ja4->ciphers == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->ciphers_sz; ++i) {
            us = ntohs(c->ssl->ciphers[i]);
            if (!NGX_SSL_IS_GREASE(us)) {
                ja4->ciphers[ja4->ciphers_sz++] = us;
            }
        }
    }

    /* extensions: host-order int codepoints in wire order, captured from
     * the raw ClientHello by ngx_SSL_msg_cb_fn() with GREASE kept -- the
     * SSL_client_hello_* accessors drop codepoints the linked OpenSSL
     * does not recognize (openssl/openssl#27580). GREASE filtered here. */
    if (c->ssl->extensions && c->ssl->extensions_size) {
        len = c->ssl->extensions_size * sizeof(unsigned short);
        ja4->extensions = ngx_pnalloc(pool, len);
        if (ja4->extensions == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->extensions_size; ++i) {
            us = (unsigned short) c->ssl->extensions[i];
            if (!NGX_SSL_IS_GREASE(us)) {
                ja4->extensions[ja4->extensions_sz++] = us;
            }
        }
    }

    /* ALPN first protocol, used as-is; ngx_ssl_ja4_alpn_chars() handles
     * empty/absent ALPN and non-alphanumeric bytes. */
    ja4->alpn_first = c->ssl->alpn_first;

    /* signature_algorithms (ext 13): network order in storage, CH order
     * preserved per spec ("not sorted"), GREASE filtered here. */
    if (c->ssl->sig_algs && c->ssl->sig_algs_sz) {
        len = c->ssl->sig_algs_sz * sizeof(unsigned short);
        ja4->sig_algs = ngx_pnalloc(pool, len);
        if (ja4->sig_algs == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->sig_algs_sz; ++i) {
            us = ntohs(c->ssl->sig_algs[i]);
            if (!NGX_SSL_IS_GREASE(us)) {
                ja4->sig_algs[ja4->sig_algs_sz++] = us;
            }
        }
    }

    return NGX_OK;
}
