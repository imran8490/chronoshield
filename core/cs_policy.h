/* ChronoShield - deterministic temporal policy engine (portable C99).
 *
 * Safety enforcement is entirely rule-based and independent of the ML model.
 * The model can only ADD rejections for traffic the rules cannot see; it can
 * never turn a rule rejection into an acceptance, and it can never reject a
 * safe-direction command (STOP / TOOL_OFF / DISABLE).  If the model is absent
 * or disabled the rules behave identically.
 *
 * Rule order (first failing rule decides the reason):
 *   MALFORMED -> AUTH -> REPLAY -> SEQ_GAP -> CLOCK_SKEW -> STALE -> BAD_WINDOW
 *   -> DEADLINE -> BURST -> RANGE -> SEQUENCE -> (ML) ANOMALY                   */
#ifndef CS_POLICY_H
#define CS_POLICY_H

#include "cs_proto.h"
#include "cs_features.h"
#include "cs_model.h"

#define CS_RULE_AUTH      (1u << 0)
#define CS_RULE_REPLAY    (1u << 1)
#define CS_RULE_SEQGAP    (1u << 2)
#define CS_RULE_SKEW      (1u << 3)
#define CS_RULE_STALE     (1u << 4)
#define CS_RULE_WINDOW    (1u << 5)
#define CS_RULE_DEADLINE  (1u << 6)
#define CS_RULE_BURST     (1u << 7)
#define CS_RULE_RANGE     (1u << 8)
#define CS_RULE_SEQUENCE  (1u << 9)
#define CS_RULE_ML        (1u << 10)

/* What a conventional authenticated channel gives you: integrity + replay counter. */
#define CS_RULES_CLASSIC  (CS_RULE_AUTH | CS_RULE_REPLAY)
#define CS_RULES_TEMPORAL (CS_RULES_CLASSIC | CS_RULE_SEQGAP | CS_RULE_SKEW | CS_RULE_STALE | \
                           CS_RULE_WINDOW | CS_RULE_DEADLINE | CS_RULE_BURST | CS_RULE_RANGE | \
                           CS_RULE_SEQUENCE)
#define CS_RULES_ALL      (CS_RULES_TEMPORAL | CS_RULE_ML)

#define CS_RATE_MAX 256

typedef struct {
    uint32_t rules;                 /* CS_RULE_* mask                          */
    uint64_t max_age_ns;            /* freshness bound (arrival - ts)          */
    uint64_t max_validity_ns;       /* max (deadline - ts)                     */
    uint64_t future_tol_ns;         /* tolerated sender-clock lead             */
    uint32_t max_seq_gap;           /* tolerated forward jump in seq           */
    uint32_t rate_max;              /* commands per rate window (<= CS_RATE_MAX) */
    uint64_t rate_window_ns;
    int32_t  vel_max;               /* |SET_VEL| envelope, mm/s                */
    int      safe_bypass_freshness; /* late STOP/TOOL_OFF/DISABLE still accepted */
    uint32_t commission_windows;    /* feature windows used to learn this deployment's timing
                                       profile before the model is consulted (0 = absolute features) */
    int      cadence_enabled;
    int      ml_enabled;
    double   ml_flag_thr;           /* <=0: use model's                        */
    double   ml_reject_thr;         /* <=0: use model's                        */
} cs_policy_cfg_t;

typedef struct {
    cs_verdict_t verdict;
    cs_reason_t  reason;
    double       score;       /* model score (0 if not evaluated) */
    int          top_feat;    /* -1 if none                       */
    int64_t      age_ns;
    int          parsed;      /* cmd/seq/param/ts/deadline valid  */
    cs_cmd_t     cmd;
} cs_decision_t;

typedef struct {
    cs_policy_cfg_t cfg;
    uint8_t  key[CS_KEY_LEN];
    const cs_model_t *model;
    int      collect_features;   /* training-data dump: compute features without a model */
    double   last_x[CS_NFEAT];
    int      last_x_valid;

    int      have_seq;
    uint32_t last_seq;

    uint64_t rate_ring[CS_RATE_MAX];
    uint32_t rate_head, rate_count;

    /* commanded-state mirror used by the SEQUENCE rule */
    int      c_enabled, c_tool;
    int32_t  c_vel;

    /* commissioning profile of the legitimate controller (timing features 0-3) */
    double   prof_sum[4], prof[4];
    uint32_t prof_cnt;
    int      commissioned;

    int      failsafe;           /* clock guard fault: reject everything */
    cs_feat_t feat;

    uint64_t n_accept, n_reject;
    uint64_t by_reason[CS_R__COUNT];
} cs_policy_t;

void cs_policy_defaults(cs_policy_cfg_t *c);
void cs_policy_init(cs_policy_t *p, const cs_policy_cfg_t *cfg, const uint8_t key[CS_KEY_LEN],
                    const cs_model_t *model);
void cs_policy_set_failsafe(cs_policy_t *p, int on);
/* Forget the learned timing profile and learn it again from the next traffic (operator action). */
void cs_policy_recommission(cs_policy_t *p);
cs_decision_t cs_policy_check(cs_policy_t *p, const uint8_t *wire, size_t len, uint64_t now_ns);

#endif
