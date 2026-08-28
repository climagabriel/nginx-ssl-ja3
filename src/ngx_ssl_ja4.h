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
#ifndef __NGX_SSL_JA4__
#define __NGX_SSL_JA4__

#include <ngx_core.h>

/*
 * JA4 TLS client fingerprint per the FoxIO spec.
 *
 * Format: {proto}{ver}{sni}{nciphers:02d}{nexts:02d}{alpn}_{JA4_b}_{JA4_c}
 *
 * Example: t13d1516h2_8daaf6152771_b0da82dd1658
 *
 *   proto    - 't' (TCP) or 'q' (QUIC)
 *   ver      - highest non-GREASE version in supported_versions, or the
 *              legacy client_version when the extension is absent:
 *              13/12/11/10/s3/s2, '00' unknown
 *   sni      - 'd' (SNI present) or 'i' (absent)
 *   nciphers - non-GREASE cipher count, zero-padded, capped at 99
 *   nexts    - non-GREASE extension count including SNI and ALPN,
 *              zero-padded, capped at 99
 *   alpn     - first+last char of the first ALPN protocol; "00" when
 *              absent; hex nibbles when non-alphanumeric
 *   JA4_b    - sorted non-GREASE ciphers as comma-sep 4-hex, SHA-256[:12]
 *   JA4_c    - sorted non-GREASE extensions excluding SNI (0x0000) and
 *              ALPN (0x0010), then '_' and the signature algorithms in
 *              ClientHello order, SHA-256[:12]; no '_' when sig_algs is
 *              empty; "000000000000" when the extension list is empty
 */

/* NGX_SSL_JA4_FP_LEN: 10 header chars + '_' + 12 cipher hash + '_' + 12 ext hash */
#define NGX_SSL_JA4_FP_LEN    36

typedef struct ngx_ssl_ja4_s {
    unsigned char   transport;      /* 't' or 'q' */
    unsigned short  version;        /* legacy client_version (host order) */

    size_t          supported_versions_sz;
    unsigned short *supported_versions; /* non-GREASE (host order) */

    ngx_str_t       alpn_first;     /* first ALPN protocol bytes */

    size_t          ciphers_sz;
    unsigned short *ciphers;        /* non-GREASE ciphers (host order) */

    size_t          extensions_sz;
    unsigned short *extensions;     /* non-GREASE extensions (wire order) */

    size_t          sig_algs_sz;
    unsigned short *sig_algs;       /* non-GREASE sig algs (CH order) */
} ngx_ssl_ja4_t;


/* Populate ja4 from the connection's captured ClientHello fields.
 * Returns NGX_OK on success, NGX_DECLINED if the connection is not ready. */
int ngx_ssl_ja4(ngx_connection_t *c, ngx_pool_t *pool, ngx_ssl_ja4_t *ja4);

/* Build the JA4 fingerprint string into out.
 * Sets out->len = 0 on error. */
void ngx_ssl_ja4_fp(ngx_pool_t *pool, ngx_ssl_ja4_t *ja4, ngx_str_t *out);

#endif /* __NGX_SSL_JA4__ */
