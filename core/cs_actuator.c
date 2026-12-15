#include "cs_actuator.h"
#include <math.h>
#include <string.h>

void cs_act_cfg_default(cs_act_cfg_t *c)
{
    c->accel = 400.0;
    c->safe_decel = 800.0;
    c->overspeed = 250.0;
    c->tool_move_thr = 5.0;
    c->reversal_v = 100.0;
    c->hard_min = 0.0;
    c->hard_max = 1000.0;
    c->soft_min = 50.0;
    c->soft_max = 950.0;
    c->cmd_timeout = 0.25;
}

void cs_act_init(cs_act_t *a, double pos)
{
    memset(a, 0, sizeof *a);
    a->pos = pos;
}

void cs_hz_init(cs_hz_t *h)
{
    memset(h, 0, sizeof *h);
    h->wall_t_s = -1.0;
}

cs_reason_t cs_act_apply(cs_act_t *a, const cs_act_cfg_t *cfg, int cmd, int32_t param,
                         int guard, int rearm_ok, cs_hz_t *hz)
{
    if (guard) {
        /* the safe-state latch refuses everything except an authorised re-arm */
        if (a->safe) {
            if (cmd == CS_CMD_ENABLE && rearm_ok) a->safe = 0;
            else if (cmd == CS_CMD_STOP || cmd == CS_CMD_DISABLE || cmd == CS_CMD_TOOL_OFF)
                return CS_R_OK;                       /* already safe */
            else return CS_R_SAFE_LATCHED;
        }
        if (cmd == CS_CMD_SET_VEL && (!a->enabled && cmd != CS_CMD_ENABLE)) return CS_R_SEQUENCE;
        /* tool interlock uses MEASURED speed: the commanded state alone cannot know the robot is still coasting */
        if (cmd == CS_CMD_TOOL_ON && (!a->enabled || fabs(a->vel_cmd) > 0.5 || fabs(a->vel) > cfg->tool_move_thr))
            return CS_R_SEQUENCE;
        if (cmd == CS_CMD_SET_VEL && a->tool_on && param != 0) return CS_R_SEQUENCE;
    }

    a->last_cmd_t = a->t;
    switch (cmd) {
    case CS_CMD_ENABLE:
        a->enabled = 1; a->vel_cmd = 0; a->tool_on = 0;
        break;
    case CS_CMD_SET_VEL:
        if (hz && (double)param * a->vel_cmd < 0 && fabs(a->vel) > cfg->reversal_v) {
            hz->mask |= CS_HZ_REVERSAL;
            hz->reversal_events++;
        }
        a->vel_cmd = (double)param;
        break;
    case CS_CMD_STOP:
        a->vel_cmd = 0;
        break;
    case CS_CMD_TOOL_ON:
        a->tool_on = 1;
        break;
    case CS_CMD_TOOL_OFF:
        a->tool_on = 0;
        break;
    case CS_CMD_DISABLE:
        a->enabled = 0; a->vel_cmd = 0; a->tool_on = 0;
        break;
    default:
        break;
    }
    return CS_R_OK;
}

void cs_act_step(cs_act_t *a, const cs_act_cfg_t *cfg, double dt, int guard, cs_hz_t *hz)
{
    double target, rate, dv, speed;
    int limited = 0;

    if (guard) {
        /* dead-man: a stream of commands that stops being accepted must not leave the robot cruising */
        if (a->enabled && !a->safe && a->vel_cmd != 0.0 && a->t - a->last_cmd_t > cfg->cmd_timeout) {
            a->vel_cmd = 0.0;
            a->deadman_stops++;
        }
        /* tool interlock: tool is cut the moment the axis moves */
        if (a->tool_on && fabs(a->vel) > cfg->tool_move_thr) {
            a->tool_on = 0;
            a->tool_interlocks++;
        }
        target = (a->enabled && !a->safe) ? a->vel_cmd : 0.0;
    } else {
        target = a->vel_cmd;                    /* naive: no enable, no latch */
    }

    if (guard) {
        /* soft limits: never command a speed from which we cannot stop before the limit */
        if (target > 0) {
            double dist = cfg->soft_max - a->pos;
            double allowed = dist <= 0 ? 0.0 : sqrt(2.0 * cfg->safe_decel * dist);
            if (target > allowed) { target = allowed; limited = 1; }
        } else if (target < 0) {
            double dist = a->pos - cfg->soft_min;
            double allowed = dist <= 0 ? 0.0 : sqrt(2.0 * cfg->safe_decel * dist);
            if (-target > allowed) { target = -allowed; limited = 1; }
        }
        if (limited) a->guard_clamps++;
    }

    rate = (a->safe || limited) ? cfg->safe_decel : cfg->accel;
    dv = target - a->vel;
    if (dv > rate * dt) dv = rate * dt;
    if (dv < -rate * dt) dv = -rate * dt;
    a->vel += dv;
    a->pos += a->vel * dt;
    a->t += dt;

    /* Discrete simulation boundary: braking alone can overshoot by one step.
     * Only the guarded simulation is constrained; counterfactual stays naive. */
    if (guard && (a->pos < cfg->soft_min || a->pos > cfg->soft_max)) {
        if (a->pos < cfg->soft_min) {
            a->pos = cfg->soft_min;
            if (a->vel < 0.0) a->vel = 0.0;
        } else {
            a->pos = cfg->soft_max;
            if (a->vel > 0.0) a->vel = 0.0;
        }
        if (!limited) a->guard_clamps++;
    }

    /* hard stops */
    if (a->pos >= cfg->hard_max || a->pos <= cfg->hard_min) {
        if (!a->at_wall && hz) {
            hz->mask |= CS_HZ_WALL;
            hz->wall_events++;
            hz->wall_speed = fabs(a->vel);
            if (hz->wall_t_s < 0) hz->wall_t_s = a->t;
        }
        a->at_wall = 1;
        a->pos = (a->pos >= cfg->hard_max) ? cfg->hard_max : cfg->hard_min;
        a->vel = 0.0;
    } else {
        a->at_wall = 0;
    }

    speed = fabs(a->vel);
    if (hz) {
        if (speed > hz->peak_speed) hz->peak_speed = speed;
        if (speed > cfg->overspeed) { hz->mask |= CS_HZ_OVERSPEED; hz->overspeed_s += dt; }
        if (a->tool_on && speed > cfg->tool_move_thr) { hz->mask |= CS_HZ_TOOL_MOTION; hz->tool_motion_s += dt; }
    }
}

void cs_act_trip(cs_act_t *a)
{
    a->safe = 1;
    a->enabled = 0;
    a->vel_cmd = 0;
    a->tool_on = 0;
}

/* ---- watchdog ----------------------------------------------------------- */

void cs_wd_init(cs_wd_t *w, uint64_t timeout_ns, uint32_t skew_tol_us, uint32_t rearm_need)
{
    memset(w, 0, sizeof *w);
    w->timeout_ns = timeout_ns;
    w->skew_tol_us = skew_tol_us;
    w->rearm_need = rearm_need;
    w->tripped = 1;      /* fail-safe default: not healthy until heartbeats prove otherwise */
}

int cs_wd_heartbeat(cs_wd_t *w, uint64_t now_ns, uint32_t gw_us)
{
    uint32_t my_us = (uint32_t)(now_ns / 1000ull);
    int64_t skew = (int32_t)(gw_us - my_us);
    int32_t adv = (int32_t)(gw_us - w->last_gw_us);

    if (skew < 0) skew = -skew;
    if ((uint32_t)skew > w->skew_tol_us) {        /* gateway's clock disagrees with ours */
        w->bad_skew++;
        w->good_streak = 0;
        return 0;
    }
    if (w->have_hb && adv <= 0) {                 /* frozen / replayed heartbeat */
        return 0;
    }
    if (!w->healthy && w->have_hb && now_ns - w->last_hb_ns > w->timeout_ns) w->good_streak = 0;
    w->have_hb = 1;
    w->last_gw_us = gw_us;
    w->last_hb_ns = now_ns;
    if (++w->good_streak >= w->rearm_need) {
        w->healthy = 1;
        w->tripped = 0;
    }
    return 1;
}

int cs_wd_poll(cs_wd_t *w, uint64_t now_ns)
{
    if (w->healthy && now_ns - w->last_hb_ns > w->timeout_ns) {
        w->healthy = 0;
        w->tripped = 1;
        w->good_streak = 0;
        w->trips++;
        return 1;
    }
    return 0;
}
