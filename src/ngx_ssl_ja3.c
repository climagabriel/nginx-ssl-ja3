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

#include "ngx_ssl_ja3.h"
#include <ngx_md5.h>

static const unsigned short GREASE[] = {
    0x0a0a,
    0x1a1a,
    0x2a2a,
    0x3a3a,
    0x4a4a,
    0x5a5a,
    0x6a6a,
    0x7a7a,
    0x8a8a,
    0x9a9a,
    0xaaaa,
    0xbaba,
    0xcaca,
    0xdada,
    0xeaea,
    0xfafa,
};


/* RFC 8701 GREASE values are reserved in the cipher_suites, extensions,
 * and supported_groups (curves) registries alike -- the same 0x?a?a set
 * applies in all three contexts. One predicate covers every callsite. */
static int
ngx_ssl_ja3_is_greased(int id)
{
    size_t i;
    for (i = 0; i < (sizeof(GREASE) / sizeof(GREASE[0])); ++i) {
        if (id == GREASE[i]) {
            return 1;
        }
    }
    return 0;
}


static size_t
ngx_ssj_ja3_num_digits(unsigned int n)
{
    size_t c = 1;
    for (; n >= 10; n /= 10) {
        ++c;
    }
    return c;
}

#ifdef JA3_SORT_EXT
static void
ngx_sort_ext(unsigned short *ext, int size)
{
    for (int i = 0; i < size - 1; i++)
    {
        for (int j = 0; j < size - i - 1; j++)
        {
            if (ext[j] > ext[j + 1])
            {
                int tmp = ext[j];
                ext[j] = ext[j + 1];
                ext[j + 1] = tmp;
            }
        }
    }
}
#endif

#if (NGX_DEBUG)
static void
ngx_ssl_ja3_detail_print(ngx_pool_t *pool, ngx_ssl_ja3_t *ja3)
{
    size_t i;
    /* Version */
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: Version:  %d\n", ja3->version);

    /* Ciphers */
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: ciphers: length: %d\n",
                   ja3->ciphers_sz);

    for (i = 0; i < ja3->ciphers_sz; ++i) {
        ngx_log_debug2(NGX_LOG_DEBUG_EVENT,
                       pool->log, 0, "ssl_ja3: |    cipher: 0x%04uxD -> %d",
                       ja3->ciphers[i],
                       ja3->ciphers[i]
        );
    }

    /* Extensions */
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: extensions: length: %d\n",
                   ja3->extensions_sz);

    for (i = 0; i < ja3->extensions_sz; ++i) {
        ngx_log_debug2(NGX_LOG_DEBUG_EVENT,
                       pool->log, 0, "ssl_ja3: |    extension: 0x%04uxD -> %d",
                       ja3->extensions[i],
                       ja3->extensions[i]
        );
    }

    /* Eliptic Curves */
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: curves: length: %d\n",
                   ja3->curves_sz);

    for (i = 0; i < ja3->curves_sz; ++i) {
        ngx_log_debug2(NGX_LOG_DEBUG_EVENT,
                       pool->log, 0, "ssl_ja3: |    curves: 0x%04uxD -> %d",
                       ja3->curves[i],
                       ja3->curves[i]
        );
    }

    /* EC Format Points */
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: formats: length: %d\n",
                   ja3->point_formats_sz);
    for (i = 0; i < ja3->point_formats_sz; ++i) {
        ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                       pool->log, 0, "ssl_ja3: |    format: %d",
                       ja3->point_formats[i]
        );
    }
}
#endif


void
ngx_ssl_ja3_fp(ngx_pool_t *pool, ngx_ssl_ja3_t *ja3, ngx_str_t *out)
{
    size_t                    i;
    size_t                    len = 0, cur = 0;

    if (pool == NULL || ja3 == NULL || out == NULL) {
        return;
    }

    len += ngx_ssj_ja3_num_digits(ja3->version);            /* Version */
    ++len;                                                  /* ',' separator */

    if (ja3->ciphers_sz) {
        for (i = 0; i < ja3->ciphers_sz; ++i) {
            len += ngx_ssj_ja3_num_digits(ja3->ciphers[i]); /* cipher [i] */
        }
        len += (ja3->ciphers_sz - 1);                       /* '-' separators */
    }
    ++len;                                                  /* ',' separator */

    if (ja3->extensions_sz) {
        for (i = 0; i < ja3->extensions_sz; ++i) {
            len += ngx_ssj_ja3_num_digits(ja3->extensions[i]); /* ext [i] */
        }
        len += (ja3->extensions_sz - 1);                   /* '-' separators */
    }
    ++len;                                                  /* ',' separator */

    if (ja3->curves_sz) {
        for (i = 0; i < ja3->curves_sz; ++i) {
            len += ngx_ssj_ja3_num_digits(ja3->curves[i]); /* curves [i] */
        }
        len += (ja3->curves_sz - 1);                       /* '-' separators */
    }
    ++len;                                                  /* ',' separator */

    if (ja3->point_formats_sz) {
        for (i = 0; i < ja3->point_formats_sz; ++i) {
            len += ngx_ssj_ja3_num_digits(ja3->point_formats[i]); /* fmt [i] */
        }
        len += (ja3->point_formats_sz - 1);                 /* '-' separators */
    }

    out->data = ngx_pnalloc(pool, len);
    if (out->data == NULL) {
        out->len = 0;
        return;
    }
    out->len = len;

    len = ngx_ssj_ja3_num_digits(ja3->version) + 1;
    ngx_snprintf(out->data + cur, len, "%d,", ja3->version);
    cur += len;

    if (ja3->ciphers_sz) {
        for (i = 0; i < ja3->ciphers_sz; ++i) {
            if (i > 0) {
                ngx_snprintf(out->data + (cur++), 1, "-");
            }
            len = ngx_ssj_ja3_num_digits(ja3->ciphers[i]);
            ngx_snprintf(out->data + cur, len, "%d", ja3->ciphers[i]);
            cur += len;
        }
    }
    ngx_snprintf(out->data + (cur++), 1, ",");

    if (ja3->extensions_sz) {
        for (i = 0; i < ja3->extensions_sz; i++) {
            if (i > 0) {
                ngx_snprintf(out->data + (cur++), 1, "-");
            }
            len = ngx_ssj_ja3_num_digits(ja3->extensions[i]);
            ngx_snprintf(out->data + cur, len, "%d", ja3->extensions[i]);
            cur += len;
        }
    }
    ngx_snprintf(out->data + (cur++), 1, ",");

    if (ja3->curves_sz) {
        for (i = 0; i < ja3->curves_sz; i++) {
            if (i > 0) {
                ngx_snprintf(out->data + (cur++), 1, "-");
            }
            len = ngx_ssj_ja3_num_digits(ja3->curves[i]);
            ngx_snprintf(out->data + cur, len, "%d", ja3->curves[i]);
            cur += len;
        }
    }
    ngx_snprintf(out->data + (cur++), 1, ",");

    if (ja3->point_formats_sz) {
        for (i = 0; i < ja3->point_formats_sz; i++) {
            if (i > 0) {
                ngx_snprintf(out->data + (cur++), 1, "-");
            }
            len = ngx_ssj_ja3_num_digits(ja3->point_formats[i]);
            ngx_snprintf(out->data + cur, len, "%d", ja3->point_formats[i]);
            cur += len;
        }
    }

    out->len = cur;
#if (NGX_DEBUG)
    ngx_ssl_ja3_detail_print(pool, ja3);
    ngx_log_debug1(NGX_LOG_DEBUG_EVENT,
                   pool->log, 0, "ssl_ja3: fp: [%V]\n", out);
#endif

}


/*
   /usr/bin/openssl s_client -connect 127.0.0.1:12345 \
           -cipher "AES128-SHA" -curves secp521r1
*/
int
ngx_ssl_ja3(ngx_connection_t *c, ngx_pool_t *pool, ngx_ssl_ja3_t *ja3) {

    SSL                           *ssl;
    size_t                         i;
    size_t                         len = 0;
    unsigned short                 us = 0;

    if (! c->ssl) {
        return NGX_DECLINED;
    }

    /* A 0-RTT request is processed before SSL_is_init_finished() sets
     * handshaked; the ClientHello callback has already stashed the
     * fingerprint data by then, so accept either. */
    if (! c->ssl->handshaked && ! c->ssl->fingerprints_collected) {
        return NGX_DECLINED;
    }

    ssl = c->ssl->connection;
    if ( ! ssl) {
        return NGX_DECLINED;
    }

    /* JA3 wants the ClientHello legacy_version; SSL_version() returns the
     * negotiated version, which diverges on TLS 1.3 (772 vs the 771 every
     * reference implementation reports). */
    ja3->version = SSL_client_version(ssl);

    /* Cipher suites */
    ja3->ciphers = NULL;
    ja3->ciphers_sz = 0;

    if (c->ssl->ciphers && c->ssl->ciphers_sz) {
        len = c->ssl->ciphers_sz * sizeof(unsigned short);
        ja3->ciphers = ngx_palloc(pool, len);
        if (ja3->ciphers == NULL) {
            return NGX_DECLINED;
        }
        /* Filter out GREASE ciphers */
        for (i = 0; i < c->ssl->ciphers_sz; ++i) {
            us = ntohs(c->ssl->ciphers[i]);
            if (! ngx_ssl_ja3_is_greased(us)) {
                ja3->ciphers[ja3->ciphers_sz++] = us;
            }
        }
    }

    /* Extensions: parsed from the raw ClientHello bytes by the
     * msg_callback in the core patch, in wire order, every codepoint
     * included -- SSL_client_hello_get1_extensions_present() would drop
     * extensions OpenSSL does not recognize.
     * https://github.com/openssl/openssl/issues/27580 */
    ja3->extensions = NULL;
    ja3->extensions_sz = 0;
    if (c->ssl->extensions_size && c->ssl->extensions) {
        len = c->ssl->extensions_size * sizeof(*ja3->extensions);
        ja3->extensions = ngx_palloc(pool, len);
        if (ja3->extensions == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->extensions_size; ++i) {
            if (! ngx_ssl_ja3_is_greased(c->ssl->extensions[i])) {
                ja3->extensions[ja3->extensions_sz++] = c->ssl->extensions[i];
            }
        }
#ifdef JA3_SORT_EXT
        ngx_sort_ext(ja3->extensions, ja3->extensions_sz);
#endif
    }

    /* Elliptic curve points: raw supported_groups wire IDs, captured in the
     * ClientHello callback -- no NID round-trip, no mapping table. */
    ja3->curves = NULL;
    ja3->curves_sz = 0;
    if (c->ssl->curves && c->ssl->curves_sz) {
        len = c->ssl->curves_sz * sizeof(*ja3->curves);
        ja3->curves = ngx_palloc(pool, len);
        if (ja3->curves == NULL) {
            return NGX_DECLINED;
        }
        for (i = 0; i < c->ssl->curves_sz; i++) {
            us = ntohs(c->ssl->curves[i]);
            if (! ngx_ssl_ja3_is_greased(us)) {
                ja3->curves[ja3->curves_sz++] = us;
            }
        }
    }

    /* Elliptic curve point formats */
    ja3->point_formats_sz = c->ssl->point_formats_sz;
    ja3->point_formats = c->ssl->point_formats;

    return NGX_OK;
}
