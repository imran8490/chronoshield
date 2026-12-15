#include "cs_counterfactual.h"
#include <string.h>

static void run_one(const cs_cf_state_t *s, int have_cmd, int cmd, int32_t param,
                    double horizon_s, cs_hz_t *hz)
{
    cs_act_cfg_t cfg;
    cs_act_t a;
    double dt = 0.005, t;
    cs_act_cfg_default(&cfg);
    cs_act_init(&a, s->pos_mm);
    a.vel = s->vel_mm_s;
    a.vel_cmd = s->vel_cmd_mm_s;
    a.enabled = s->enabled;
    a.tool_on = s->tool_on;
    cs_hz_init(hz);
    if (have_cmd) cs_act_apply(&a, &cfg, cmd, param, 0 /* naive */, 0, hz);
    for (t = 0; t < horizon_s; t += dt) cs_act_step(&a, &cfg, dt, 0, hz);
}

void cs_cf_run(const cs_cf_state_t *s, int cmd, int32_t param, double horizon_s,
               cs_cf_result_t *out)
{
    memset(out, 0, sizeof *out);
    run_one(s, 1, cmd, param, horizon_s, &out->with_cmd);
    run_one(s, 0, 0, 0, horizon_s, &out->baseline);
    out->caused = out->with_cmd.mask & ~out->baseline.mask;
}
