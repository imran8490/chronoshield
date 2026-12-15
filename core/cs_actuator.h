/* ChronoShield - simulated robotic actuator + safe-state logic (portable C99).
 *
 * A single-axis linear drive (0..1000 mm) with an energisable tool.
 *   guard = 1 : defended actuator (preconditions, soft limits, safe-state latch)
 *   guard = 0 : "naive executor" - does whatever it is told.  Used for the
 *               unprotected baseline and the counterfactual replay.            */
#ifndef CS_ACTUATOR_H
#define CS_ACTUATOR_H

#include <stdint.h>
#include "cs_proto.h"

#define CS_HZ_OVERSPEED    1u
#define CS_HZ_WALL         2u
#define CS_HZ_TOOL_MOTION  4u
#define CS_HZ_REVERSAL     8u

typedef struct {
    double accel;            /* mm/s^2 normal                       */
    double safe_decel;       /* mm/s^2 braking (guard / safe state) */
    double overspeed;        /* hazard threshold, mm/s              */
    double tool_move_thr;    /* tool energised while |v| > thr      */
    double reversal_v;       /* command reversal while |v| > this   */
    double hard_min, hard_max;
    double soft_min, soft_max;
    double cmd_timeout;      /* guard: no command for this long while moving => controlled stop */
} cs_act_cfg_t;

typedef struct {
    uint32_t mask;
    double   peak_speed;
    double   wall_speed;
    double   wall_t_s;       /* -1 if none */
    double   tool_motion_s;
    double   overspeed_s;
    uint32_t wall_events;
    uint32_t reversal_events;
} cs_hz_t;

typedef struct {
    double pos, vel, vel_cmd, t;
    int    enabled, tool_on, safe, at_wall;
    double last_cmd_t;
    uint32_t guard_clamps, deadman_stops, tool_interlocks;
} cs_act_t;

void cs_act_cfg_default(cs_act_cfg_t *c);
void cs_act_init(cs_act_t *a, double pos);
void cs_hz_init(cs_hz_t *h);

/* Apply a command.  Returns CS_R_OK, or the reason it was refused (guard only).
 * rearm_ok: ENABLE may clear the safe latch only when the watchdog is healthy. */
cs_reason_t cs_act_apply(cs_act_t *a, const cs_act_cfg_t *cfg, int cmd, int32_t param,
                         int guard, int rearm_ok, cs_hz_t *hz);
void cs_act_step(cs_act_t *a, const cs_act_cfg_t *cfg, double dt, int guard, cs_hz_t *hz);
/* Watchdog safe state: brake, tool off, disable, latch. */
void cs_act_trip(cs_act_t *a);

/* ---- watchdog (independent of the security service) -------------------- */
typedef struct {
    uint64_t timeout_ns;       /* max silence before trip                    */
    uint32_t skew_tol_us;      /* max |gateway clock - watchdog clock|        */
    uint32_t rearm_need;       /* consecutive good heartbeats to be healthy  */
    int      have_hb;
    uint32_t last_gw_us;
    uint64_t last_hb_ns;
    uint32_t good_streak;
    int      healthy;
    int      tripped;          /* latched until healthy again */
    uint64_t trips, bad_skew;
} cs_wd_t;

void cs_wd_init(cs_wd_t *w, uint64_t timeout_ns, uint32_t skew_tol_us, uint32_t rearm_need);
/* gw_us = low 32 bits of the gateway's monotonic time in microseconds.
 * Returns 1 if this heartbeat was acceptable. */
int  cs_wd_heartbeat(cs_wd_t *w, uint64_t now_ns, uint32_t gw_us);
/* Returns 1 exactly when a healthy->tripped transition happens now. */
int  cs_wd_poll(cs_wd_t *w, uint64_t now_ns);

#endif
