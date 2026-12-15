#include "cs_features.h"
#include "cs_proto.h"
#include <math.h>
#include <string.h>

const char *const cs_feat_names[CS_NFEAT] = {
    "log_median_sender_interval_ms",
    "log_mad_sender_interval_ms",
    "log_median_age_ms",
    "log_mad_age_ms",
    "log_mean_abs_dvel",
    "vel_sign_flips",
    "frac_non_setvel",
    "tool_toggles"
};

/* Robust statistics: a few benign scheduler glitches (1-3 late packets) barely move a
 * median / MAD, whereas a sustained rate, latency or jitter change moves them a lot. */
static double median_of(double *a, int n)
{
    int i, j;
    for (i = 1; i < n; i++) {
        double v = a[i];
        for (j = i - 1; j >= 0 && a[j] > v; j--) a[j + 1] = a[j];
        a[j + 1] = v;
    }
    return (n & 1) ? a[n / 2] : 0.5 * (a[n / 2 - 1] + a[n / 2]);
}

static double mad_of(const double *a, int n, double med)
{
    double d[CS_FEAT_W];
    int i;
    for (i = 0; i < n; i++) d[i] = a[i] > med ? a[i] - med : med - a[i];
    return median_of(d, n);
}

void cs_feat_reset(cs_feat_t *f)
{
    memset(f, 0, sizeof *f);
}

void cs_feat_push(cs_feat_t *f, uint64_t t_ns, int64_t age_ns, int cmd, int32_t param)
{
    f->t_ns[f->head] = t_ns;
    f->age_ns[f->head] = age_ns;
    f->cmd[f->head] = (uint8_t)cmd;
    f->param[f->head] = param;
    f->head = (f->head + 1) % CS_FEAT_W;
    if (f->n < CS_FEAT_W) f->n++;
}

int cs_feat_compute(const cs_feat_t *f, double *x)
{
    int n = f->n, k, i, start;
    double ia_v[CS_FEAT_W], age_v[CS_FEAT_W];
    double dv_sum = 0;
    int ia_n = 0, dv_n = 0, flips = 0, nonvel = 0, toggles = 0;
    int have_sv = 0, last_sign = 0;
    int32_t prev_sv = 0;
    uint64_t prev_t = 0;

    if (n < CS_FEAT_MIN) return 0;
    start = (f->head + CS_FEAT_W - n) % CS_FEAT_W;

    for (k = 0; k < n; k++) {
        double age_ms, ia_ms;
        int vel = 0, have_vel = 0;
        i = (start + k) % CS_FEAT_W;

        age_ms = (double)f->age_ns[i] / 1e6;
        if (age_ms < 0.02) age_ms = 0.02;
        age_v[k] = age_ms;

        if (k > 0) {
            ia_ms = ((double)(f->t_ns[i] - prev_t) - (double)f->age_ns[i] + (double)f->age_ns[(start + k - 1) % CS_FEAT_W]) / 1e6;
            ia_v[ia_n++] = ia_ms;
        }
        prev_t = f->t_ns[i];

        switch (f->cmd[i]) {
        case CS_CMD_SET_VEL:
            if (have_sv) {
                int32_t d = f->param[i] - prev_sv;
                dv_sum += (d < 0) ? -(double)d : (double)d;
                dv_n++;
            }
            prev_sv = f->param[i];
            have_sv = 1;
            vel = f->param[i];
            have_vel = 1;
            break;
        case CS_CMD_TOOL_ON:
        case CS_CMD_TOOL_OFF:
            nonvel++;
            toggles++;
            break;
        default:               /* ENABLE, STOP, DISABLE */
            nonvel++;
            break;
        }
        if (f->cmd[i] == CS_CMD_STOP || f->cmd[i] == CS_CMD_DISABLE ||
            f->cmd[i] == CS_CMD_ENABLE || (have_vel && vel == 0))
            last_sign = 0;
        if (have_vel && vel != 0) {
            int s = (vel > 0) ? 1 : -1;
            if (last_sign != 0 && s != last_sign) flips++;
            last_sign = s;
        }
    }

    {
        double med_ia = ia_n ? median_of(ia_v, ia_n) : 0.0;
        double mad_ia = 0.0, med_age, mad_age;
        double mean_dv = dv_n ? dv_sum / dv_n : 0.0;
        if (ia_n) { double tmp[CS_FEAT_W]; for (i = 0; i < ia_n; i++) tmp[i] = ia_v[i]; mad_ia = mad_of(tmp, ia_n, med_ia); }
        { double tmp[CS_FEAT_W]; for (i = 0; i < n; i++) tmp[i] = age_v[i]; med_age = median_of(tmp, n); mad_age = mad_of(age_v, n, med_age); }
        if (med_ia < 0.001) med_ia = 0.001;

        x[0] = log(med_ia);
        x[1] = log(0.1 + mad_ia);
        x[2] = log(med_age);
        x[3] = log(0.05 + mad_age);
        x[4] = log1p(mean_dv);
        x[5] = (double)flips;
        x[6] = (double)nonvel / (double)n;
        x[7] = (double)toggles;
    }
    return 1;
}
