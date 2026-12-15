/* ChronoShield actuator + independent watchdog (QNX Neutrino 8.0).
 *
 * Two threads in one process, deliberately NOT sharing a channel with the gateway:
 *
 *   command thread  (prio 70)  name "cs_actuator": receives gateway-signed commands, verifies the
 *                              gateway->actuator HMAC, re-checks the deadline at the last mile,
 *                              applies them to the (simulated) drive with soft limits / tool
 *                              interlock / dead-man timeout.  Also steps the physics every 5 ms.
 *   watchdog thread (prio 80)  name "cs_watchdog": receives authenticated heartbeat messages from the gateway,
 *                              cross-checks the gateway's clock against its own, and drives the
 *                              drive to the SAFE STATE if heartbeats stop or lie.  It blocks in
 *                              MsgReceive bounded by timer_timeout(), so silence itself wakes it.
 *
 * The watchdog has the highest priority and takes only a priority-inheriting mutex, so no lower
 * priority code can delay a trip.  (Honest limit: it is a separate thread of the actuator process,
 * not separate hardware - see docs/THREAT_MODEL.md.)                                           */
#include <math.h>
#include <stdatomic.h>

#include "cs_qnx.h"
#include "cs_actuator.h"
#include "cs_keys.h"

#define STEP_NS 5000000L

static cs_keys_t K;
static uint8_t hb_key[32];
static cs_act_cfg_t cfg;
static cs_act_t act;
static cs_wd_t wd;
static pthread_mutex_t mtx;
static cs_ring_t *ring;
static _Atomic int wd_healthy;
static uint32_t last_gw_seq;
static int have_gw_seq;
static uint64_t n_exec, n_refused;

static void emit(int type, int reason, uint32_t seq, int cmd, int32_t param, uint64_t t_ns, int src)
{
    cs_evt_t e;
    memset(&e, 0, sizeof e);
    e.src = (uint8_t)src; e.type = (uint8_t)type; e.reason = (uint8_t)reason; e.top_feat = 0xFF;
    e.seq = seq; e.cmd = (uint8_t)cmd; e.param = param; e.t_ns = t_ns;
    e.pos_um = (int32_t)lround(act.pos * 1000.0);
    e.vel_um_s = (int32_t)lround(act.vel * 1000.0);
    e.x0 = (int32_t)lround(act.vel_cmd);
    e.sflags = (uint8_t)((act.enabled ? CS_SF_ENABLED : 0) | (act.tool_on ? CS_SF_TOOL : 0) | (act.safe ? CS_SF_SAFE : 0));
    cs_emit(ring, &e);
}

/* ------------------------------------------------------------------ watchdog */
static void *watchdog_thread(void *arg)
{
    name_attach_t *a;
    cs_rxbuf_t msg;
    uint64_t last_print = 0, last_stamp = 0;
    (void)arg;
    cs_set_prio(CS_PRIO_WATCHDOG, "watchdog");

    a = name_attach(NULL, CS_NAME_WATCHDOG, 0);
    if (!a) { perror("[watchdog] name_attach"); return NULL; }
    cs_wd_init(&wd, 100000000ull, 5000, 20);     /* 100 ms silence, 5 ms clock skew, 20 good beats to be healthy */
    printf("[watchdog] up: trips after 100 ms without a valid heartbeat\n");
    fflush(stdout);

    for (;;) {
        rcvid_t rcvid;
        struct _msg_info info;
        uint64_t now, stamp;
        cs_bound_next_call(_NTO_TIMEOUT_RECEIVE, 10000000L);       /* wake at least every 10 ms */
        memset(&msg, 0, sizeof msg);
        rcvid = MsgReceive(a->chid, &msg, sizeof msg, &info);
        now = cs_now_ns();

        if (cs_wd_poll(&wd, now)) {                                  /* healthy -> tripped, exactly once */
            atomic_store(&wd_healthy, 0);
            pthread_mutex_lock(&mtx);
            cs_act_trip(&act);
            emit(CS_EV_WD_TRIP, CS_R_WD_TRIP, 0, 0, 0, now, CS_SRC_WATCHDOG);
            pthread_mutex_unlock(&mtx);
            printf("[watchdog] HEARTBEAT LOST or CLOCK MISMATCH -> SAFE STATE (braking, tool off, drive disabled)\n");
            fflush(stdout);
        }
        if (rcvid == 0 && msg.pulse.code == _PULSE_CODE_DISCONNECT) {
            ConnectDetach(msg.pulse.scoid);
        } else if (rcvid > 0) {
            if (info.srcmsglen == CS_HB_LEN && info.msglen == CS_HB_LEN &&
                cs_hb_check(msg.wire, now, last_stamp, hb_key, &stamp) &&
                cs_wd_heartbeat(&wd, now, (uint32_t)(stamp / 1000ull))) {
                last_stamp = stamp;
                atomic_store(&wd_healthy, wd.healthy);
                MsgReply(rcvid, EOK, NULL, 0);
            } else {
                MsgError(rcvid, EACCES);
            }
        }

        if (now - last_print > 2000000000ull) {
            last_print = now;
            printf("[watchdog] %s  trips=%llu bad-clock-beats=%llu\n", wd.healthy ? "healthy" : "NOT healthy",
                   (unsigned long long)wd.trips, (unsigned long long)wd.bad_skew);
            fflush(stdout);
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------- commands */
static void handle_cmd(rcvid_t rcvid, const uint8_t *wire, size_t len)
{
    cs_cmd_t c = {0};
    cs_reply_t rep;
    cs_reason_t why = CS_R_OK;
    uint64_t now = cs_now_ns();

    memset(&rep, 0, sizeof rep);
    rep.top_feat = 0xFF;

    if (cs_wire_parse(wire, len, &c) != CS_R_OK)               why = CS_R_MALFORMED;
    else if (!cs_wire_mac_ok(wire, K.act))                      why = CS_R_ACT_AUTH;      /* not from the gateway */
    else if (have_gw_seq && (int32_t)(c.seq - last_gw_seq) <= 0) why = CS_R_REPLAY;
    else {
        have_gw_seq = 1;
        last_gw_seq = c.seq;
        /* last-mile deadline check: the gateway->actuator hop must not add undetected latency.
         * (Safe-direction commands are still executed late - they only move toward safety.) */
        if (now > c.deadline_ns && !cs_cmd_is_safe_direction(c.cmd)) why = CS_R_ACT_LATE;
    }

    pthread_mutex_lock(&mtx);
    if (why == CS_R_OK) {
        why = cs_act_apply(&act, &cfg, c.cmd, c.param, 1, atomic_load(&wd_healthy), NULL);
        if (why == CS_R_OK) n_exec++;
    }
    if (why != CS_R_OK) {
        n_refused++;
        emit(CS_EV_ACT_REJECT, why, c.seq, c.cmd, c.param, now, CS_SRC_ACTUATOR);
    }
    pthread_mutex_unlock(&mtx);

    rep.verdict = (why == CS_R_OK) ? CS_V_ACCEPT : CS_V_REJECT;
    rep.reason = (uint8_t)why;
    MsgReply(rcvid, EOK, &rep, sizeof rep);
}

int main(void)
{
    name_attach_t *a;
    cs_rxbuf_t msg;
    struct _msg_info info;
    pthread_t th;
    uint64_t last_step, last_print = 0;
    int was_safe = 0;
    int demo_keys = cs_keys_role(&K, CS_KEY_ACT);
    cs_hb_key(hb_key, demo_keys);

    if (demo_keys) fprintf(stderr, "[actuator] WARNING: using the PUBLIC demo keys\n");
    cs_mutex_init_pi(&mtx);
    cs_act_cfg_default(&cfg);
    cs_act_init(&act, 500.0);
    atomic_store(&wd_healthy, 0);

    ring = cs_shm_ring_open(CS_SHM_RING_ACT);
    if (!ring) fprintf(stderr, "[actuator] TimeWitness ring not found (start timewitness first for forensics)\n");

    if (pthread_create(&th, NULL, watchdog_thread, NULL) != 0) { perror("pthread_create"); return 1; }
    cs_set_prio(CS_PRIO_ACTUATOR, "actuator");

    a = name_attach(NULL, CS_NAME_ACTUATOR, 0);
    if (!a) { perror("[actuator] name_attach"); return 1; }
    if (cs_start_tick(a->chid, CS_PRIO_ACTUATOR, CS_PULSE_TICK, STEP_NS) != 0) { perror("[actuator] tick"); return 1; }
    last_step = cs_now_ns();
    printf("[actuator] up: soft limits %.0f..%.0f mm, dead-man %.2f s, tool interlock, safe-state latch\n",
           cfg.soft_min, cfg.soft_max, cfg.cmd_timeout);
    fflush(stdout);

    for (;;) {
        rcvid_t rcvid;
        memset(&msg, 0, sizeof msg);
        rcvid = MsgReceive(a->chid, &msg, sizeof msg, &info);
        if (rcvid == -1) { if (errno == EINTR) continue; perror("[actuator] MsgReceive"); continue; }
        if (rcvid == 0) {
            if (msg.pulse.code == CS_PULSE_TICK) {
                uint64_t now = cs_now_ns();
                double dt = (double)(now - last_step) / 1e9;
                last_step = now;
                if (dt > 0.1) dt = 0.1;
                pthread_mutex_lock(&mtx);
                cs_act_step(&act, &cfg, dt, 1, NULL);
                if (act.safe && !was_safe) emit(CS_EV_SAFE_ENTER, CS_R_WD_TRIP, 0, 0, 0, now, CS_SRC_ACTUATOR);
                if (!act.safe && was_safe) emit(CS_EV_SAFE_EXIT, CS_R_OK, 0, 0, 0, now, CS_SRC_ACTUATOR);
                was_safe = act.safe;
                if (now - last_print > 1000000000ull) {
                    last_print = now;
                    printf("[actuator] pos=%7.1f mm  v=%6.1f mm/s  cmd=%6.1f  %s%s%s  executed=%llu refused=%llu clamps=%u deadman=%u\n",
                           act.pos, act.vel, act.vel_cmd, act.enabled ? "ENABLED" : "disabled", act.tool_on ? " TOOL" : "",
                           act.safe ? " **SAFE-LATCHED**" : "", (unsigned long long)n_exec, (unsigned long long)n_refused,
                           act.guard_clamps, act.deadman_stops);
                    fflush(stdout);
                }
                pthread_mutex_unlock(&mtx);
            } else if (msg.pulse.code == _PULSE_CODE_DISCONNECT) {
                ConnectDetach(msg.pulse.scoid);
            }
            continue;
        }
        if (msg.type <= _IO_MAX) { MsgError(rcvid, ENOSYS); continue; }
        handle_cmd(rcvid, msg.wire, (size_t)(info.srcmsglen < (int)sizeof msg ? info.srcmsglen : (int)sizeof msg));
    }
}
