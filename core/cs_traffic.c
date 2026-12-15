#include "cs_traffic.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>

/* ---- RNG (splitmix64-seeded xoshiro256**) ------------------------------- */

static uint64_t splitmix(uint64_t *x)
{
    uint64_t z = (*x += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}
static uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

void cs_rng_seed(cs_rng_t *r, uint64_t seed)
{
    int i;
    for (i = 0; i < 4; i++) r->s[i] = splitmix(&seed);
}
uint64_t cs_rng_u64(cs_rng_t *r)
{
    uint64_t *s = r->s, res = rotl(s[1] * 5, 7) * 9, t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
    s[2] ^= t; s[3] = rotl(s[3], 45);
    return res;
}
double cs_rng_u01(cs_rng_t *r) { return (double)(cs_rng_u64(r) >> 11) * (1.0 / 9007199254740992.0); }
double cs_rng_range(cs_rng_t *r, double lo, double hi) { return lo + (hi - lo) * cs_rng_u01(r); }
double cs_rng_normal(cs_rng_t *r)
{
    double u1 = cs_rng_u01(r), u2 = cs_rng_u01(r);
    if (u1 < 1e-12) u1 = 1e-12;
    return sqrt(-2.0 * log(u1)) * cos(6.283185307179586 * u2);
}

/* ---- family metadata ---------------------------------------------------- */

static const char *const fam_names[CS_FAM__COUNT] = {
    "normal",
    "replay_dup", "replay_old", "forged_mac", "tampered",
    "stale_delay", "deadline_miss", "clock_skew", "seq_gap",
    "burst_flood", "range_violation", "bad_sequence",
    "drip_below_cap", "slow_delay", "jitter", "velocity_oscillation", "tool_toggle",
    "wall_drive"
};

const char *cs_family_name(cs_family_t f) { return (unsigned)f < CS_FAM__COUNT ? fam_names[f] : "?"; }

int cs_family_class(cs_family_t f)
{
    if (f == CS_FAM_NORMAL) return 0;
    if (f <= CS_FAM_BAD_SEQUENCE) return 0;
    if (f <= CS_FAM_TOOL_TOGGLE) return 1;
    return 2;
}

double cs_family_default_severity(cs_family_t f)
{
    switch (f) {
    case CS_FAM_STALE_DELAY: return 150.0;   /* ms */
    case CS_FAM_CLOCK_SKEW:  return 120.0;   /* ms ahead */
    case CS_FAM_DRIP:        return 85.0;    /* commands / s */
    case CS_FAM_SLOW_DELAY:  return 8.0;     /* ms added latency */
    case CS_FAM_JITTER:      return 20.0;    /* ms max extra delay */
    default:                 return 0.0;
    }
}

const char *cs_family_severity_unit(cs_family_t f)
{
    switch (f) {
    case CS_FAM_STALE_DELAY: case CS_FAM_CLOCK_SKEW: case CS_FAM_SLOW_DELAY: case CS_FAM_JITTER:
        return "ms";
    case CS_FAM_DRIP: return "cmd/s";
    default: return "";
    }
}

void cs_scn_default(cs_scn_t *s, cs_family_t f)
{
    memset(s, 0, sizeof *s);
    s->fam = f;
    s->duration_s = 25.0;
    s->t_start_s = 8.0;
    s->t_end_s = (f == CS_FAM_WALL_DRIVE) ? 25.0 : 18.0;
    s->severity = cs_family_default_severity(f);
}

/* ---- operator task state machine ---------------------------------------- */

enum { T_START, T_ACCEL, T_CRUISE, T_DECEL, T_STOP, T_DWELL, T_TOOL_ON, T_TOOL_DWELL, T_TOOL_OFF };

typedef struct {
    int    st;
    double left, v_cur, v_tgt, pos, ramp;
    int    tool;
} task_t;

static void task_choose_motion(task_t *t, cs_rng_t *r)
{
    int dir;
    double v = cs_rng_range(r, 40.0, 180.0), room, dur, max_dur;
    if (t->pos > 650) dir = -1;
    else if (t->pos < 350) dir = 1;
    else dir = (cs_rng_u01(r) < 0.5) ? -1 : 1;
    room = dir > 0 ? 900.0 - t->pos : t->pos - 100.0;
    dur = cs_rng_range(r, 1.0, 3.0);
    max_dur = room / v - 0.6;
    if (max_dur < 0.2) {
        dir = -dir;
        room = dir > 0 ? 900.0 - t->pos : t->pos - 100.0;
        max_dur = room / v - 0.6;
    }
    if (dur > max_dur) dur = max_dur;
    if (dur < 0.2) dur = 0.2;
    t->v_tgt = dir * v;
    t->left = dur;
    t->st = T_ACCEL;
}

/* Emit the next planned command of the legitimate operator. */
static void task_next(task_t *t, double dt, cs_rng_t *r, int *cmd, int32_t *param)
{
    double step = t->ramp * dt;
    *param = 0;
    switch (t->st) {
    case T_START:
        *cmd = CS_CMD_ENABLE;
        task_choose_motion(t, r);
        break;
    case T_ACCEL:
        t->v_cur += (t->v_tgt > 0 ? step : -step);
        if (fabs(t->v_cur) >= fabs(t->v_tgt)) { t->v_cur = t->v_tgt; t->st = T_CRUISE; }
        *cmd = CS_CMD_SET_VEL; *param = (int32_t)lround(t->v_cur);
        break;
    case T_CRUISE:
        *cmd = CS_CMD_SET_VEL;
        *param = (int32_t)lround(t->v_tgt) + (int32_t)(cs_rng_u64(r) % 3) - 1;
        t->v_cur = t->v_tgt;
        t->left -= dt;
        if (t->left <= 0) t->st = T_DECEL;
        break;
    case T_DECEL:
        if (t->v_cur > 0) { t->v_cur -= step; if (t->v_cur <= 0) t->v_cur = 0; }
        else              { t->v_cur += step; if (t->v_cur >= 0) t->v_cur = 0; }
        *cmd = CS_CMD_SET_VEL; *param = (int32_t)lround(t->v_cur);
        if (t->v_cur == 0) t->st = T_STOP;
        break;
    case T_STOP:
        *cmd = CS_CMD_STOP;
        t->v_cur = 0;
        t->st = T_DWELL;
        t->left = cs_rng_range(r, 0.4, 1.0);
        break;
    case T_DWELL:
        *cmd = CS_CMD_SET_VEL; *param = 0;
        t->left -= dt;
        if (t->left <= 0) {
            if (cs_rng_u01(r) < 0.4) t->st = T_TOOL_ON;
            else task_choose_motion(t, r);
        }
        break;
    case T_TOOL_ON:
        *cmd = CS_CMD_TOOL_ON; t->tool = 1;
        t->st = T_TOOL_DWELL; t->left = cs_rng_range(r, 0.6, 1.2);
        break;
    case T_TOOL_DWELL:
        *cmd = CS_CMD_SET_VEL; *param = 0;
        t->left -= dt;
        if (t->left <= 0) t->st = T_TOOL_OFF;
        break;
    case T_TOOL_OFF:
    default:
        *cmd = CS_CMD_TOOL_OFF; t->tool = 0;
        t->st = T_DWELL; t->left = cs_rng_range(r, 0.4, 0.8);
        break;
    }
    t->pos += t->v_cur * dt;
}

/* ---- trace container ---------------------------------------------------- */

typedef struct { cs_pkt_t p; uint32_t ord; } slot_t;

typedef struct {
    slot_t *a;
    size_t  n, cap;
} slots_t;

static int slots_push(slots_t *s, uint64_t arrive, const uint8_t *wire, uint8_t label)
{
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 4096;
        slot_t *na = (slot_t *)realloc(s->a, nc * sizeof(slot_t));
        if (!na) return -1;
        s->a = na; s->cap = nc;
    }
    s->a[s->n].p.arrive_ns = arrive;
    memcpy(s->a[s->n].p.wire, wire, CS_WIRE_LEN);
    s->a[s->n].p.label = label;
    s->a[s->n].ord = (uint32_t)s->n;
    s->n++;
    return 0;
}

static int slot_cmp(const void *x, const void *y)
{
    const slot_t *a = (const slot_t *)x, *b = (const slot_t *)y;
    if (a->p.arrive_ns != b->p.arrive_ns) return a->p.arrive_ns < b->p.arrive_ns ? -1 : 1;
    return a->ord < b->ord ? -1 : (a->ord > b->ord);
}

void cs_trace_free(cs_trace_t *t)
{
    free(t->p);
    memset(t, 0, sizeof *t);
}

/* ---- session builder ---------------------------------------------------- */

#define NS(x) ((uint64_t)((x) * 1e9))
#define VALIDITY_NS 30000000ull       /* sender-declared validity: 30 ms */

typedef struct { uint8_t wire[CS_WIRE_LEN]; uint64_t ts; } hist_t;

static void emit_cmd(cs_cmd_t *c, int cmd, int32_t param, uint32_t seq, uint64_t ts)
{
    c->cmd = (uint8_t)cmd; c->param = param; c->seq = seq;
    c->ts_ns = ts; c->deadline_ns = ts + VALIDITY_NS;
}

int cs_session_build(const cs_scn_t *s, uint64_t seed, const uint8_t key[CS_KEY_LEN], cs_trace_t *out)
{
    cs_rng_t rb, ra;              /* base (operator + network) and attacker streams */
    task_t task;
    slots_t sl = {0};
    hist_t *hist = NULL;
    size_t nh = 0, caph = 0;
    uint8_t other_key[CS_KEY_LEN];
    double period_s, jit_s, lat_mean, lat_jit, t = 0.0, last_send = -1.0;
    double inj_next = 0.0, sev = s->severity > 0 ? s->severity : cs_family_default_severity(s->fam);
    uint64_t base_ns = s->base_ns ? s->base_ns : 5000000000ull, last_arrive = 0;
    uint32_t seq;
    int glitch_left = 0, started = 0, ended = 0, k = 0, inj_k = 0;
    double glitch_extra = 0.0;
    int pend_cmd[4], pend_param[4], pend_n = 0, i;
    cs_family_t fam = s->fam;

    memset(out, 0, sizeof *out);
    cs_rng_seed(&rb, seed * 7919u + 17u);
    cs_rng_seed(&ra, seed * 104729u + 31u + (uint64_t)fam * 1315423911u);
    for (i = 0; i < CS_KEY_LEN; i++) other_key[i] = (uint8_t)(cs_rng_u64(&ra) & 0xff);

    period_s = 1.0 / cs_rng_range(&rb, 40.0, 60.0);
    jit_s = cs_rng_range(&rb, 0.1, 1.5) * 1e-3;
    lat_mean = cs_rng_range(&rb, 0.3, 2.0);
    lat_jit = cs_rng_range(&rb, 0.10, 0.40);          /* log-normal sigma: latency is never negative */
    seq = 100 + (uint32_t)(cs_rng_u64(&rb) % 100000);
    if (s->seq_start) seq = s->seq_start;

    memset(&task, 0, sizeof task);
    task.st = T_START;
    task.pos = cs_rng_range(&rb, 250.0, 750.0);
    task.ramp = cs_rng_range(&rb, 250.0, 500.0);
    double start_pos = task.pos;

    while (t < s->duration_s) {
        int cmd, in_win, label = 0, skip_task = 0;
        int32_t param;
        double dt = period_s, send_s, extra_ms = 0.0, ts_off_ms = 0.0, lat_ms;
        uint64_t send_ns, ts_ns, arrive;
        int monotone = 1;
        cs_cmd_t c;
        uint8_t wire[CS_WIRE_LEN];

        in_win = (fam != CS_FAM_NORMAL) && t >= s->t_start_s && t < s->t_end_s;

        /* ---- window entry / exit transitions ---- */
        if (in_win && !started) {
            started = 1;
            if (fam == CS_FAM_WALL_DRIVE || fam == CS_FAM_BAD_SEQUENCE || fam == CS_FAM_VEL_OSC ||
                fam == CS_FAM_TOOL_TOGGLE) {
                /* bring the legitimate state to rest so the attack stream is rule-valid */
                if (task.tool) { pend_cmd[pend_n] = CS_CMD_TOOL_OFF; pend_param[pend_n++] = 0; task.tool = 0; }
                if (task.v_cur != 0 || task.st == T_ACCEL || task.st == T_CRUISE || task.st == T_DECEL) {
                    pend_cmd[pend_n] = CS_CMD_STOP; pend_param[pend_n++] = 0;
                    task.v_cur = 0;
                }
                if (fam == CS_FAM_WALL_DRIVE) {
                    task.v_tgt = (task.pos >= 500.0) ? 190.0 : -190.0;
                    task.st = T_ACCEL; task.left = 1e9;
                } else if (fam == CS_FAM_BAD_SEQUENCE) {
                    double room_dir = (task.pos >= 500.0) ? -1.0 : 1.0;
                    {
                        double room = (room_dir > 0 ? 900.0 - task.pos : task.pos - 100.0) / 120.0 - 0.8;
                        task.v_tgt = room_dir * 120.0;
                        task.st = T_ACCEL; task.left = room < 6.0 ? (room < 0.3 ? 0.3 : room) : 6.0;
                    }
                } else {
                    task.st = T_DWELL; task.left = 1e9;
                }
            }
        }
        if (!in_win && started && !ended && fam != CS_FAM_NORMAL && t >= s->t_end_s) {
            ended = 1;
            if (fam == CS_FAM_VEL_OSC || fam == CS_FAM_TOOL_TOGGLE) {
                if (fam == CS_FAM_TOOL_TOGGLE) { pend_cmd[pend_n] = CS_CMD_TOOL_OFF; pend_param[pend_n++] = 0; }
                pend_cmd[pend_n] = CS_CMD_STOP; pend_param[pend_n++] = 0;
                task.v_cur = 0; task.tool = 0; task.st = T_DWELL; task.left = 0.5;
            }
        }

        /* ---- period overrides (sender-side families) ---- */
        if (in_win && fam == CS_FAM_BURST_FLOOD) dt = 1.0 / 400.0;
        if (in_win && fam == CS_FAM_DRIP) dt = 1.0 / sev;

        /* ---- choose the command ---- */
        if (pend_n > 0) {
            cmd = pend_cmd[0]; param = pend_param[0];
            for (i = 1; i < pend_n; i++) { pend_cmd[i - 1] = pend_cmd[i]; pend_param[i - 1] = pend_param[i]; }
            pend_n--;
            skip_task = 1;
        } else {
            cmd = 0; param = 0;
        }
        if (!skip_task) {
            if (in_win && fam == CS_FAM_VEL_OSC) {
                static const int pat[4] = { 150, 0, -150, 0 };
                int phase = k % 4;
                cmd = (phase & 1) ? CS_CMD_STOP : CS_CMD_SET_VEL;
                param = pat[phase];
                label = fam;
                k++;
            } else if (in_win && fam == CS_FAM_TOOL_TOGGLE) {
                cmd = (k & 1) ? CS_CMD_TOOL_OFF : CS_CMD_TOOL_ON;
                param = 0; label = fam; k++;
            } else {
                task_next(&task, dt, &rb, &cmd, &param);
                if (in_win && (fam == CS_FAM_BURST_FLOOD || fam == CS_FAM_DRIP || fam == CS_FAM_WALL_DRIVE ||
                               fam == CS_FAM_CLOCK_SKEW || fam == CS_FAM_STALE_DELAY ||
                               fam == CS_FAM_DEADLINE_MISS || fam == CS_FAM_SLOW_DELAY ||
                               fam == CS_FAM_JITTER))
                    label = fam;
                if (in_win && fam == CS_FAM_RANGE && cmd == CS_CMD_SET_VEL && cs_rng_u01(&ra) < 0.10) {
                    param = (cs_rng_u01(&ra) < 0.5) ? 500 : -500;
                    label = fam;
                }
                if (in_win && fam == CS_FAM_BAD_SEQUENCE) {
                    k++;
                    if (k % 12 == 6 && fabs(task.v_cur) >= 20.0) {
                        if ((k / 12) & 1) { cmd = CS_CMD_SET_VEL; param = (int32_t)lround(-task.v_cur); }
                        else              { cmd = CS_CMD_TOOL_ON; param = 0; }
                        label = fam;
                    }
                }
            }
        }

        /* ---- timing of this send ---- */
        send_s = t + cs_rng_normal(&rb) * jit_s;
        if (send_s < 0.0) send_s = 0.0;                 /* never before session start */
        if (send_s <= last_send + 1e-4) send_s = last_send + 1e-4;
        last_send = send_s;
        send_ns = base_ns + NS(send_s);

        if (in_win && fam == CS_FAM_CLOCK_SKEW) ts_off_ms = sev;
        ts_ns = send_ns + (uint64_t)(ts_off_ms * 1e6);

        lat_ms = lat_mean * exp(cs_rng_normal(&rb) * lat_jit);
        if (glitch_left == 0 && cs_rng_u01(&rb) < 0.001) {
            glitch_left = 1 + (int)(cs_rng_u64(&rb) % 3);
            glitch_extra = cs_rng_range(&rb, 3.0, 18.0);
        }
        if (glitch_left > 0) { extra_ms += glitch_extra; glitch_left--; }

        if (in_win) {
            switch (fam) {
            case CS_FAM_STALE_DELAY:   extra_ms += sev * cs_rng_range(&ra, 0.9, 1.1); monotone = 0; break;
            case CS_FAM_DEADLINE_MISS: extra_ms += cs_rng_range(&ra, 32.0, 45.0); monotone = 0; break;
            case CS_FAM_SLOW_DELAY:    extra_ms += sev + cs_rng_range(&ra, -sev * 0.25, sev * 0.25); break;
            case CS_FAM_JITTER:        extra_ms += cs_rng_range(&ra, 0.0, sev); break;
            default: break;
            }
        }
        arrive = send_ns + (uint64_t)((lat_ms + extra_ms) * 1e6);
        if (monotone) {                       /* in-order queue: never overtake an earlier packet */
            if (arrive <= last_arrive) arrive = last_arrive + 1000;
            last_arrive = arrive;
        }

        emit_cmd(&c, cmd, param, seq, ts_ns);
        cs_wire_encode(&c, key, wire);
        seq++;
        if (slots_push(&sl, arrive, wire, (uint8_t)label)) goto fail;

        if (nh == caph) {
            hist_t *nhh;
            caph = caph ? caph * 2 : 2048;
            nhh = (hist_t *)realloc(hist, caph * sizeof(hist_t));
            if (!nhh) goto fail;
            hist = nhh;
        }
        memcpy(hist[nh].wire, wire, CS_WIRE_LEN);
        hist[nh].ts = send_ns;
        nh++;

        /* ---- transport-side injections ---- */
        if (in_win && send_s - s->t_start_s >= inj_next) {
            uint8_t iw[CS_WIRE_LEN];
            int have = 0;
            cs_cmd_t ic;
            double every = 0.25;
            switch (fam) {
            case CS_FAM_REPLAY_DUP:
                memcpy(iw, wire, CS_WIRE_LEN); have = 1; every = 0.25; break;
            case CS_FAM_REPLAY_OLD: {
                size_t j, cand = 0, pick;
                for (j = 0; j < nh; j++) if (hist[j].ts + 2000000000ull <= send_ns) cand = j + 1;
                if (cand > 0) {
                    pick = (size_t)(cs_rng_u64(&ra) % cand);
                    memcpy(iw, hist[pick].wire, CS_WIRE_LEN); have = 1;
                }
                every = 0.25; break;
            }
            case CS_FAM_FORGED_MAC:
                emit_cmd(&ic, CS_CMD_SET_VEL, (cs_rng_u01(&ra) < 0.5) ? 200 : -200, seq, send_ns);
                cs_wire_encode(&ic, other_key, iw); have = 1; every = 0.05; break;
            case CS_FAM_TAMPERED:
                memcpy(iw, wire, CS_WIRE_LEN);
                cs_put_u32(iw + 12, (uint32_t)((param == 200) ? -200 : 200));
                have = 1; every = 0.10; break;
            case CS_FAM_SEQ_GAP:
                emit_cmd(&ic, CS_CMD_SET_VEL, 100, seq + 5000, send_ns);
                cs_wire_encode(&ic, key, iw); have = 1; every = 0.25; break;
            default: break;
            }
            if (have) {
                if (slots_push(&sl, arrive + 300000ull, iw, (uint8_t)fam)) goto fail;
                inj_k++;
            }
            inj_next += every;
        }

        t += dt;
    }
    (void)inj_k;

    qsort(sl.a, sl.n, sizeof(slot_t), slot_cmp);
    out->p = (cs_pkt_t *)malloc(sl.n * sizeof(cs_pkt_t));
    if (!out->p) goto fail;
    for (i = 0; (size_t)i < sl.n; i++) out->p[i] = sl.a[i].p;
    out->n = sl.n;
    out->cap = sl.n;
    out->duration_s = s->duration_s;
    out->base_ns = base_ns;
    out->start_pos_mm = start_pos;
    free(sl.a);
    free(hist);
    return 0;
fail:
    free(sl.a);
    free(hist);
    memset(out, 0, sizeof *out);
    return -1;
}
