/* ChronoShield - TimeWitness event record, lock-free ring, hash-chained log
 * (portable C99 / C11 atomics). */
#ifndef CS_EVT_H
#define CS_EVT_H

#include <stdint.h>
#include <stddef.h>
#include "cs_proto.h"

#define CS_EVT_LEN    80
#define CS_TWREC_LEN  (8 + CS_EVT_LEN + 32)    /* idx | event | chain MAC */

enum { CS_SRC_GATEWAY = 1, CS_SRC_ACTUATOR = 2, CS_SRC_WITNESS = 3, CS_SRC_WATCHDOG = 4 };

enum {
    CS_EV_START = 1,        /* component started                              */
    CS_EV_DECISION,         /* gateway verdict on one command                 */
    CS_EV_SAFE_ENTER,       /* actuator entered safe state (reason in .reason) */
    CS_EV_SAFE_EXIT,
    CS_EV_WD_TRIP,          /* watchdog: heartbeat lost / clock mismatch      */
    CS_EV_CLOCK_FAULT,      /* gateway clock guard                            */
    CS_EV_ACT_REJECT,       /* actuator refused a command                     */
    CS_EV_GAP,              /* events dropped by a full ring (.dropped)       */
    CS_EV_CF,               /* counterfactual result for a rejected command   */
    CS_EV_GUARD_CLAMP       /* actuator soft-limit guard intervened           */
};

#define CS_SF_ENABLED 1
#define CS_SF_TOOL    2
#define CS_SF_SAFE    4

typedef struct {
    uint8_t  src, type, verdict, reason;
    uint32_t seq;
    uint64_t t_ns;            /* event time (producer's monotonic clock)      */
    uint64_t ts_ns;           /* command timestamp                            */
    uint64_t deadline_ns;
    int64_t  age_ns;
    uint8_t  cmd, top_feat, sflags, pad;
    int32_t  param;
    float    score;
    int32_t  pos_um, vel_um_s;        /* shadow-state snapshot at decision    */
    int32_t  x0, x1, x2, x3;          /* type specific                        */
    uint32_t dropped;
} cs_evt_t;
/* DECISION: x0 = commanded velocity (mm/s).
 * CF:       x0 = hazard mask caused, x1 = peak speed (mm/s), x2 = wall time (ms, -1 none),
 *           x3 = tool-motion time (ms).                                                 */

void cs_evt_pack(const cs_evt_t *e, uint8_t out[CS_EVT_LEN]);
void cs_evt_unpack(const uint8_t in[CS_EVT_LEN], cs_evt_t *e);

/* ---- single-producer / single-consumer ring (works in shared memory) --- */
#include <stdatomic.h>

typedef struct {
    _Atomic uint32_t head;     /* producer */
    _Atomic uint32_t tail;     /* consumer */
    _Atomic uint32_t dropped;
    uint32_t cap;              /* power of two */
    uint32_t rec;              /* record size  */
    uint32_t magic;
    uint32_t pad[2];
    uint8_t  data[];
} cs_ring_t;

#define CS_RING_MAGIC 0x474e5243u   /* "CRNG" */

size_t cs_ring_bytes(uint32_t cap);
void   cs_ring_init(cs_ring_t *r, uint32_t cap);
int    cs_ring_valid(const cs_ring_t *r);
/* 0 = stored, -1 = ring full (record dropped, drop counter incremented) */
int    cs_ring_push(cs_ring_t *r, const uint8_t rec[CS_EVT_LEN]);
/* 1 = popped, 0 = empty */
int    cs_ring_pop(cs_ring_t *r, uint8_t rec[CS_EVT_LEN]);
uint32_t cs_ring_take_dropped(cs_ring_t *r);

/* ---- keyed hash chain (tamper-evident log) ------------------------------ */
typedef struct {
    uint8_t  key[32];
    uint8_t  prev[32];
    uint64_t idx;
} cs_tw_t;

typedef struct {
    uint64_t records;
    int      ok;
    uint64_t bad_index;
    const char *why;
    uint8_t  head[32];        /* final chain value (anchor) */
} cs_tw_verify_t;

void cs_tw_init(cs_tw_t *w, const uint8_t key[32]);
void cs_tw_seal(cs_tw_t *w, const uint8_t evt[CS_EVT_LEN], uint8_t out[CS_TWREC_LEN]);
/* Verify a whole log image.  Returns 1 if intact. */
int  cs_tw_verify(const uint8_t key[32], const uint8_t *buf, size_t len, cs_tw_verify_t *res);

#endif
