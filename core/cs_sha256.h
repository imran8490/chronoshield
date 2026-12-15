/* ChronoShield - SHA-256 / HMAC-SHA256 (portable C99, no OS dependencies).
 * Self-contained so the same code runs on QNX 8.0 and on the host test rig. */
#ifndef CS_SHA256_H
#define CS_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;       /* total bytes */
    uint8_t  buf[64];
    size_t   buflen;
} cs_sha256_t;

void cs_sha256_init(cs_sha256_t *c);
void cs_sha256_update(cs_sha256_t *c, const void *data, size_t n);
void cs_sha256_final(cs_sha256_t *c, uint8_t out[32]);
void cs_sha256(const void *data, size_t n, uint8_t out[32]);

typedef struct {
    cs_sha256_t inner;
    cs_sha256_t outer;
} cs_hmac_t;

void cs_hmac_init(cs_hmac_t *h, const uint8_t *key, size_t keylen);
void cs_hmac_update(cs_hmac_t *h, const void *data, size_t n);
void cs_hmac_final(cs_hmac_t *h, uint8_t out[32]);
void cs_hmac_sha256(const uint8_t *key, size_t keylen,
                    const void *msg, size_t msglen, uint8_t out[32]);

/* Constant-time comparison: returns 1 if equal, 0 otherwise. */
int  cs_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);
void cs_secure_zero(void *p, size_t n);

/* hex helpers (return 0 on success) */
int  cs_hex_decode(const char *hex, uint8_t *out, size_t outlen);
void cs_hex_encode(const uint8_t *in, size_t n, char *out /* 2n+1 bytes */);

#endif
