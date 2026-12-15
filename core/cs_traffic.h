/* ChronoShield - deterministic traffic + attack generator (portable C99).
 *
 * Builds labelled command traces: a realistic operator/controller workload
 * (ENABLE, ramped velocity set-points at ~50 Hz, STOP, tool cycles, benign
 * scheduler glitches) with optional attack families injected.  Used by the
 * evaluation harness, the unit tests and the QNX cmd_source demo process.     */
#ifndef CS_TRAFFIC_H
#define CS_TRAFFIC_H

#include <stddef.h>
#include <stdint.h>
#include "cs_proto.h"

typedef enum {
    CS_FAM_NORMAL = 0,
    /* class 0: visible to deterministic rules */
    CS_FAM_REPLAY_DUP, CS_FAM_REPLAY_OLD, CS_FAM_FORGED_MAC, CS_FAM_TAMPERED,
    CS_FAM_STALE_DELAY, CS_FAM_DEADLINE_MISS, CS_FAM_CLOCK_SKEW, CS_FAM_SEQ_GAP,
    CS_FAM_BURST_FLOOD, CS_FAM_RANGE, CS_FAM_BAD_SEQUENCE,
    /* class 1: rule-compliant, only the behavioural model can see them */
    CS_FAM_DRIP, CS_FAM_SLOW_DELAY, CS_FAM_JITTER, CS_FAM_VEL_OSC, CS_FAM_TOOL_TOGGLE,
    /* class 2: valid + normal timing, harmful intent - out of the gateway's scope */
    CS_FAM_WALL_DRIVE,
    CS_FAM__COUNT
} cs_family_t;

typedef struct {
    uint64_t arrive_ns;
    uint8_t  wire[CS_WIRE_LEN];
    uint8_t  label;              /* 0 = legitimate, else cs_family_t of the attack */
} cs_pkt_t;

typedef struct {
    cs_pkt_t *p;
    size_t    n, cap;
    double    duration_s;
    uint64_t  base_ns;
    double    start_pos_mm;      /* actuator position the legitimate operator assumes */
} cs_trace_t;

typedef struct {
    cs_family_t fam;
    double severity;             /* family specific; <= 0 selects the default */
    double duration_s;           /* session length                            */
    double t_start_s, t_end_s;   /* attack window                             */
    uint64_t base_ns;            /* session start on the sender's clock (0 = fixed 5 s, for simulations) */
    uint32_t seq_start;          /* first sequence number (0 = pseudo-random); live senders use a time-derived value */
} cs_scn_t;

const char *cs_family_name(cs_family_t f);
int         cs_family_class(cs_family_t f);          /* 0 rules, 1 model, 2 out of scope */
double      cs_family_default_severity(cs_family_t f);
const char *cs_family_severity_unit(cs_family_t f);

void cs_scn_default(cs_scn_t *s, cs_family_t f);
/* Returns 0 on success. */
int  cs_session_build(const cs_scn_t *s, uint64_t seed, const uint8_t key[CS_KEY_LEN],
                      cs_trace_t *out);
void cs_trace_free(cs_trace_t *t);

/* tiny RNG, exposed for the demo tools */
typedef struct { uint64_t s[4]; } cs_rng_t;
void     cs_rng_seed(cs_rng_t *r, uint64_t seed);
uint64_t cs_rng_u64(cs_rng_t *r);
double   cs_rng_u01(cs_rng_t *r);
double   cs_rng_range(cs_rng_t *r, double lo, double hi);
double   cs_rng_normal(cs_rng_t *r);

#endif
