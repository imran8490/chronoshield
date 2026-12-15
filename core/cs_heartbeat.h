#ifndef CS_HEARTBEAT_H
#define CS_HEARTBEAT_H
#include "cs_sha256.h"
#include <stdint.h>
#include <string.h>
#define CS_HB_LEN 48
/* Fixed domain marker, little-endian monotonic timestamp, full HMAC. */
static inline void cs_hb_encode(uint8_t b[CS_HB_LEN], uint64_t ns, const uint8_t key[32]) {
    memcpy(b, "CSHBv001", 8);
    for (unsigned i=0;i<8;i++) b[8+i]=(uint8_t)(ns>>(8*i));
    cs_hmac_sha256(key,32,b,16,b+16);
}
static inline int cs_hb_check(const uint8_t b[CS_HB_LEN], uint64_t now, uint64_t last, const uint8_t key[32], uint64_t *stamp) {
    uint8_t mac[32]; uint64_t t=0;
    if (memcmp(b,"CSHBv001",8)) return 0;
    cs_hmac_sha256(key,32,b,16,mac);
    if (!cs_ct_equal(mac,b+16,32)) return 0;
    for (unsigned i=0;i<8;i++) t|=(uint64_t)b[8+i]<<(8*i);
    if (t<=last || (t>now ? t-now : now-t)>5000000ull) return 0;
    *stamp=t; return 1;
}
#endif
