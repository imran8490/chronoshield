/* ChronoShield - one-class behavioural model (portable C99).
 *
 * A Gaussian model of *normal* command-stream features: score = Mahalanobis
 * distance^2 / dim.  Trained offline (ml/train.py) on normal traffic only - no
 * attack data is used for training, so there is no attack-library overfitting.
 * Inference is ~100 multiply-adds, deterministic, allocation-free, offline. */
#ifndef CS_MODEL_H
#define CS_MODEL_H

#include "cs_features.h"

typedef struct {
    int    dim;
    double mean[CS_NFEAT];
    double prec[CS_NFEAT][CS_NFEAT];   /* inverse covariance */
    double scale[2];                   /* per-group normalisation (timing, motion) */
    double flag_thr;                   /* score >= : accept + flag     */
    double reject_thr;                 /* score >= : reject (ANOMALY)  */
} cs_model_t;

/* Two independent feature groups - timing (features 0-3) and motion pattern (4-7) -
 * each with its own Mahalanobis distance, normalised by its own calibration scale.
 * score = max over groups; *top_feat = feature contributing most inside the winning
 * group (explainability).  Separate groups stop heavy-tailed motion events (STOP,
 * tool cycles) from desensitising the timing check, and vice versa.                  */
double cs_model_score(const cs_model_t *m, const double *x, int *top_feat);

/* Model compiled into the binary from core/cs_model_data.h (NULL if absent). */
const cs_model_t *cs_model_builtin(void);

/* Text model file (written by ml/train.py).  Returns 0 on success. */
int cs_model_load_file(const char *path, cs_model_t *out);

#endif
