/* ChronoShield - sliding-window behavioural features (portable C99).
 *
 * The window holds the last CS_FEAT_W commands that passed every deterministic
 * rule.  Features describe the *stream* (timing + motion pattern), i.e. exactly
 * what per-packet rules cannot see.  The same code computes the features used
 * for offline training and for run-time scoring, so there is no train/serve skew. */
#ifndef CS_FEATURES_H
#define CS_FEATURES_H

#include <stdint.h>

#define CS_FEAT_W    16
#define CS_FEAT_MIN  12
#define CS_NFEAT     8

typedef struct {
    uint64_t t_ns[CS_FEAT_W];     /* arrival time              */
    int64_t  age_ns[CS_FEAT_W];   /* arrival - sender timestamp */
    uint8_t  cmd[CS_FEAT_W];
    int32_t  param[CS_FEAT_W];
    int      head;                /* next write index           */
    int      n;                   /* number of valid entries    */
} cs_feat_t;

extern const char *const cs_feat_names[CS_NFEAT];

void cs_feat_reset(cs_feat_t *f);
void cs_feat_push(cs_feat_t *f, uint64_t t_ns, int64_t age_ns, int cmd, int32_t param);
/* Returns 1 and fills x[CS_NFEAT] when the window is warm, else 0. */
int  cs_feat_compute(const cs_feat_t *f, double *x);

#endif
