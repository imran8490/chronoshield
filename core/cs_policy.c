#include "cs_policy.h"
#include <string.h>
#include <math.h>

#define MS 1000000ull

void cs_policy_defaults(cs_policy_cfg_t *c)
{
    memset(c, 0, sizeof *c);
    c->rules = CS_RULES_ALL;
    c->max_age_ns = 50 * MS;
    c->max_validity_ns = 100 * MS;
    c->future_tol_ns = 5 * MS;
    c->max_seq_gap = 64;
    c->rate_max = 100;
    c->rate_window_ns = 1000 * MS;
    c->vel_max = 200;
    c->safe_bypass_freshness = 1;
    c->commission_windows = 150;
    c->cadence_enabled = 1;
    c->ml_enabled = 1;
    c->ml_flag_thr = 0;
    c->ml_reject_thr = 0;
}

void cs_policy_init(cs_policy_t *p, const cs_policy_cfg_t *cfg, const uint8_t key[CS_KEY_LEN],
                    const cs_model_t *model)
{
    memset(p, 0, sizeof *p);
    p->cfg = *cfg;
    if (p->cfg.rate_max > CS_RATE_MAX) p->cfg.rate_max = CS_RATE_MAX;
    if (p->cfg.rate_max == 0) p->cfg.rate_max = 1;
    memcpy(p->key, key, CS_KEY_LEN);
    p->model = model;
    cs_feat_reset(&p->feat);
}

void cs_policy_set_failsafe(cs_policy_t *p, int on)
{
    p->failsafe = on;
}

void cs_policy_recommission(cs_policy_t *p)
{
    memset(p->prof_sum, 0, sizeof p->prof_sum);
    memset(p->prof, 0, sizeof p->prof);
    p->prof_cnt = 0;
    p->commissioned = 0;
    cs_feat_reset(&p->feat);
}

static cs_decision_t finish(cs_policy_t *p, cs_decision_t d, cs_verdict_t v, cs_reason_t r)
{
    d.verdict = v;
    d.reason = r;
    if (v == CS_V_ACCEPT) p->n_accept++; else p->n_reject++;
    p->by_reason[r]++;
    return d;
}

static int rate_exceeded(const cs_policy_t *p, uint64_t now)
{
    uint64_t oldest;
    if (p->rate_count < p->cfg.rate_max) return 0;
    oldest = p->rate_ring[p->rate_head];
    if (now < oldest) return 1;
    return (now - oldest) < p->cfg.rate_window_ns;
}

static void rate_push(cs_policy_t *p, uint64_t now)
{
    if (p->rate_count < p->cfg.rate_max) {
        p->rate_ring[(p->rate_head + p->rate_count) % p->cfg.rate_max] = now;
        p->rate_count++;
    } else {
        p->rate_ring[p->rate_head] = now;
        p->rate_head = (p->rate_head + 1) % p->cfg.rate_max;
    }
}

cs_decision_t cs_policy_check(cs_policy_t *p, const uint8_t *wire, size_t len, uint64_t now_ns)
{
    cs_decision_t d;
    cs_cmd_t c;
    uint32_t rules = p->cfg.rules;
    int safe_dir, late = 0, flagged = 0;
    int64_t age;

    memset(&d, 0, sizeof d);
    d.top_feat = -1;
    p->last_x_valid = 0;

    if (p->failsafe) return finish(p, d, CS_V_REJECT, CS_R_TIME_FAULT);

    if (cs_wire_parse(wire, len, &c) != CS_R_OK) return finish(p, d, CS_V_REJECT, CS_R_MALFORMED);
    d.parsed = 1;
    d.cmd = c;
    age = (int64_t)now_ns - (int64_t)c.ts_ns;
    d.age_ns = age;

    /* 1. authenticity */
    if ((rules & CS_RULE_AUTH) && !cs_wire_mac_ok(wire, p->key))
        return finish(p, d, CS_V_REJECT, CS_R_AUTH);

    /* 2. replay / ordering: a sequence number is consumed once it passes this check,
     *    so a packet that is later rejected (e.g. stale) can never be replayed. */
    if (rules & CS_RULE_REPLAY) {
        if (p->have_seq) {
            int32_t diff = (int32_t)(c.seq - p->last_seq);
            if (diff <= 0) return finish(p, d, CS_V_REJECT, CS_R_REPLAY);
            /* ENABLE is the deliberate (re-)arm command: it may resynchronise the counter
             * forward after a controller restart (controllers start seq from a time-derived
             * value).  It must still be fresh, authentic and strictly newer. */
            if ((rules & CS_RULE_SEQGAP) && c.cmd != CS_CMD_ENABLE &&
                (uint32_t)diff > p->cfg.max_seq_gap)
                return finish(p, d, CS_V_REJECT, CS_R_SEQ_GAP);   /* not consumed */
        }
        p->last_seq = c.seq;
        p->have_seq = 1;
    }

    safe_dir = p->cfg.safe_bypass_freshness && cs_cmd_is_safe_direction(c.cmd);

    /* 3. temporal rules */
    if ((rules & CS_RULE_SKEW) && age < -(int64_t)p->cfg.future_tol_ns)
        return finish(p, d, CS_V_REJECT, CS_R_CLOCK_SKEW);

    if ((rules & CS_RULE_STALE) && age > (int64_t)p->cfg.max_age_ns) {
        if (safe_dir) late = 1;
        else return finish(p, d, CS_V_REJECT, CS_R_STALE);
    }

    if ((rules & CS_RULE_WINDOW) &&
        (c.deadline_ns <= c.ts_ns || c.deadline_ns - c.ts_ns > p->cfg.max_validity_ns))
        return finish(p, d, CS_V_REJECT, CS_R_BAD_WINDOW);

    if ((rules & CS_RULE_DEADLINE) && now_ns > c.deadline_ns) {
        if (safe_dir) late = 1;
        else return finish(p, d, CS_V_REJECT, CS_R_DEADLINE);
    }

    /* 4. rate cap */
    if (rules & CS_RULE_BURST) {
        if (rate_exceeded(p, now_ns)) return finish(p, d, CS_V_REJECT, CS_R_BURST);
        rate_push(p, now_ns);
    }

    /* 5. safety envelope */
    if (rules & CS_RULE_RANGE) {
        if (c.cmd == CS_CMD_SET_VEL) {
            int32_t v = c.param;
            if (v > p->cfg.vel_max || v < -p->cfg.vel_max)
                return finish(p, d, CS_V_REJECT, CS_R_RANGE);
        } else if (c.param != 0) {
            return finish(p, d, CS_V_REJECT, CS_R_RANGE);
        }
    }

    /* 6. command order against the commanded-state mirror */
    if (rules & CS_RULE_SEQUENCE) {
        int bad = 0;
        switch (c.cmd) {
        case CS_CMD_SET_VEL:
            if (!p->c_enabled) bad = 1;
            else if (p->c_tool && c.param != 0) bad = 1;
            else if ((int64_t)c.param * (int64_t)p->c_vel < 0) bad = 1;   /* reversal without STOP */
            break;
        case CS_CMD_TOOL_ON:
            if (!p->c_enabled || p->c_vel != 0) bad = 1;
            break;
        default:
            break;
        }
        if (bad) return finish(p, d, CS_V_REJECT, CS_R_SEQUENCE);
    }

    /* 7. behavioural model: only ever adds rejections; never for safe-direction commands */
    if ((rules & CS_RULE_ML) && (p->model || p->collect_features)) {
        double x[CS_NFEAT];
        /* A fresh, rule-valid re-arm starts a new observation window, not a
         * new security session. Keep replay, rate and commissioning state. */
        if (c.cmd == CS_CMD_ENABLE && p->feat.n > 0) {
            int last = (p->feat.head + CS_FEAT_W - 1) % CS_FEAT_W;
            if (now_ns >= p->feat.t_ns[last] &&
                now_ns - p->feat.t_ns[last] >= 1000 * MS)
                cs_feat_reset(&p->feat);
        }
        cs_feat_push(&p->feat, now_ns, age, c.cmd, c.param);
        if (cs_feat_compute(&p->feat, x)) {
            int k;
            /* Retain commissioning warm-up; V3.4 uses absolute population features. */
            if (!p->commissioned) {
                if (p->cfg.commission_windows == 0) p->commissioned = 1;
                else {
                    for (k = 0; k < 4; k++) p->prof_sum[k] += x[k];
                    if (++p->prof_cnt >= p->cfg.commission_windows) {
                        for (k = 0; k < 4; k++) p->prof[k] = p->prof_sum[k] / (double)p->prof_cnt;
                        p->commissioned = 1;
                    }
                }
            }
            if (p->commissioned) {
                /* Absolute population timing: avoid cross-session baseline mismatch. */
                memcpy(p->last_x, x, sizeof x);
                p->last_x_valid = 1;
                if (p->cfg.ml_enabled && p->model) {
                    int top = -1;
                    double s = cs_model_score(p->model, x, &top);
                    double flag_thr = p->cfg.ml_flag_thr > 0 ? p->cfg.ml_flag_thr : p->model->flag_thr;
                    double rej_thr = p->cfg.ml_reject_thr > 0 ? p->cfg.ml_reject_thr : p->model->reject_thr;
                    d.score = s;
                    d.top_feat = top;
                    /* Experimental sender cadence envelope for the simulated 40–60 Hz controller. */
                    if (p->cfg.cadence_enabled && x[0] < log(1000.0 / 65.0) && !safe_dir)
                        return finish(p, d, CS_V_REJECT, CS_R_ANOMALY);
                    if (s >= rej_thr && !safe_dir) return finish(p, d, CS_V_REJECT, CS_R_ANOMALY);
                    if (s >= flag_thr) flagged = 1;
                } else if (p->model && p->cfg.cadence_enabled && x[0] < log(1000.0 / 65.0) && !safe_dir) {
                    return finish(p, d, CS_V_REJECT, CS_R_ANOMALY);
                }
            }
        }
    }

    /* accepted: advance commanded-state mirror */
    switch (c.cmd) {
    case CS_CMD_ENABLE:   p->c_enabled = 1; p->c_vel = 0; p->c_tool = 0; break;
    case CS_CMD_SET_VEL:  p->c_vel = c.param; break;
    case CS_CMD_STOP:     p->c_vel = 0; break;
    case CS_CMD_TOOL_ON:  p->c_tool = 1; break;
    case CS_CMD_TOOL_OFF: p->c_tool = 0; break;
    case CS_CMD_DISABLE:  p->c_enabled = 0; p->c_vel = 0; p->c_tool = 0; break;
    default: break;
    }
    return finish(p, d, CS_V_ACCEPT,
                  flagged ? CS_R_FLAGGED : (late ? CS_R_LATE_SAFE : CS_R_OK));
}
