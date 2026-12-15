/* ChronoShield gateway - the temporal security service (QNX Neutrino 8.0).
 *
 *   cmd_source --MsgSend--> [ gateway: policy engine + model ] --MsgSend(re-signed)--> actuator
 *                                   |                \--MsgSend(heartbeat)--> watchdog
 *                                   \--shm ring--> TimeWitness
 *
 * Single event loop on one channel: client messages AND the 10 ms tick pulse arrive on the same
 * channel, so a hung or crashed loop stops the heartbeat - liveness is proven by the same code
 * path that does the work.  Heartbeats are also withheld while the clock guard is in fault.   */
#include <math.h>

#include "cs_qnx.h"
#include "cs_actuator.h"
#include "cs_clockguard.h"
#include "cs_keys.h"
#include "cs_model.h"
#include "cs_policy.h"

#define TICK_NS 10000000L

static cs_keys_t K;
static uint8_t hb_key[32];
static cs_policy_t pol;
static cs_clockguard_t cg;
static cs_act_cfg_t acfg;
static cs_act_t shadow;               /* digital twin of the actuator: state snapshots for forensics */
static cs_ring_t *ring;
static int act_coid = -1, wd_coid = -1;
static uint32_t gw_seq;               /* gateway -> actuator sequence                                */
static uint64_t n_cmd, n_acc, n_rej, n_flag, by_reason[CS_R__COUNT];
static int in_failsafe;

static void snapshot(cs_evt_t *e)
{
    e->pos_um = (int32_t)lround(shadow.pos * 1000.0);
    e->vel_um_s = (int32_t)lround(shadow.vel * 1000.0);
    e->x0 = (int32_t)lround(shadow.vel_cmd);
    e->sflags = (uint8_t)((shadow.enabled ? CS_SF_ENABLED : 0) | (shadow.tool_on ? CS_SF_TOOL : 0) |
                          (shadow.safe ? CS_SF_SAFE : 0));
}

static void connect_peers(void)
{
    if (act_coid < 0) act_coid = name_open(CS_NAME_ACTUATOR, 0);
    if (wd_coid < 0)  wd_coid = name_open(CS_NAME_WATCHDOG, 0);
    if (!ring) ring = cs_shm_ring_open(CS_SHM_RING_GW);
}

/* Forward an ACCEPTED command to the actuator, re-signed with the gateway->actuator key. */
static cs_reason_t forward(const cs_cmd_t *c)
{
    cs_cmd_t out = *c;
    uint8_t wire[CS_WIRE_LEN];
    cs_reply_t rep;
    long r;
    if (act_coid < 0) return CS_R_ACT_UNCONFIRMED;
    out.seq = ++gw_seq;
    cs_wire_encode(&out, K.act, wire);
    cs_bound_next_call(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, 5000000L);   /* <= 5 ms, always */
    memset(&rep, 0xFF, sizeof rep);
    r = MsgSend(act_coid, wire, sizeof wire, &rep, sizeof rep);
    if (r != EOK) {                       /* actuator gone, hung or restarted: drop the connection, retry later */
        name_close(act_coid);
        act_coid = -1;
        return CS_R_ACT_UNCONFIRMED;
    }
    if (rep.verdict == CS_V_ACCEPT && rep.reason == CS_R_OK && rep.top_feat == 0xFF && rep.pad == 0) return CS_R_OK;
    if (rep.verdict == CS_V_REJECT && rep.top_feat == 0xFF && rep.pad == 0 &&
        (rep.reason == CS_R_MALFORMED || rep.reason == CS_R_ACT_AUTH ||
         rep.reason == CS_R_REPLAY || rep.reason == CS_R_ACT_LATE ||
         rep.reason == CS_R_SEQUENCE || rep.reason == CS_R_SAFE_LATCHED))
        return (cs_reason_t)rep.reason;
    return CS_R_ACT_UNCONFIRMED;
}

static void handle_cmd(rcvid_t rcvid, const uint8_t *wire, size_t len)
{
    uint64_t now = cs_now_ns();
    int old_enabled = pol.c_enabled, old_tool = pol.c_tool;
    int32_t old_vel = pol.c_vel;
    cs_decision_t d = cs_policy_check(&pol, wire, len, now);   /* real length: a short message is MALFORMED */
    cs_reply_t rep;

    n_cmd++;
    if (d.verdict == CS_V_ACCEPT) {
        cs_reason_t ack = forward(&d.cmd);
        if (ack != CS_R_OK) {
            /* Keep replay/rate/feature history; undo only commanded-state mirror. */
            pol.c_enabled = old_enabled; pol.c_tool = old_tool; pol.c_vel = old_vel;
            pol.n_accept--; pol.n_reject++;
            pol.by_reason[d.reason]--; pol.by_reason[ack]++;
            d.verdict = CS_V_REJECT; d.reason = ack;
        }
    }
    by_reason[d.reason]++;
    if (d.verdict == CS_V_ACCEPT) {
        n_acc++;
        if (d.reason == CS_R_FLAGGED) n_flag++;
        cs_act_apply(&shadow, &acfg, d.cmd.cmd, d.cmd.param, 1, 1, NULL);
    } else {
        n_rej++;
    }

    if (d.verdict == CS_V_REJECT || d.reason == CS_R_FLAGGED || (n_acc % 25) == 0) {
        cs_evt_t e;
        memset(&e, 0, sizeof e);
        e.src = CS_SRC_GATEWAY; e.type = CS_EV_DECISION; e.verdict = (uint8_t)d.verdict;
        e.reason = (uint8_t)d.reason; e.top_feat = d.top_feat < 0 ? 0xFF : (uint8_t)d.top_feat;
        e.seq = d.cmd.seq; e.ts_ns = d.cmd.ts_ns; e.deadline_ns = d.cmd.deadline_ns; e.age_ns = d.age_ns;
        e.cmd = d.cmd.cmd; e.param = d.cmd.param; e.score = (float)d.score; e.t_ns = now;
        snapshot(&e);
        cs_emit(ring, &e);
    }

    memset(&rep, 0, sizeof rep);
    rep.verdict = (uint8_t)d.verdict;
    rep.reason = (uint8_t)d.reason;
    rep.top_feat = d.top_feat < 0 ? 0xFF : (uint8_t)d.top_feat;
    rep.score = (float)d.score;
    MsgReply(rcvid, EOK, &rep, sizeof rep);
}

static void on_tick(uint64_t now, uint64_t *last_status)
{
    int fault = cs_cg_sample(&cg, now, cs_cycles_ns());

    cs_policy_set_failsafe(&pol, fault);
    if (fault && !in_failsafe) {
        cs_evt_t e;
        memset(&e, 0, sizeof e);
        e.src = CS_SRC_GATEWAY; e.type = CS_EV_CLOCK_FAULT; e.reason = CS_R_TIME_FAULT; e.top_feat = 0xFF; e.t_ns = now;
        snapshot(&e);
        cs_emit(ring, &e);
        fprintf(stderr, "[gateway] CLOCK FAULT: time sources disagree - FAIL-SAFE: rejecting all commands, heartbeats stopped\n");
    } else if (!fault && in_failsafe) {
        fprintf(stderr, "[gateway] clock guard recovered\n");
    }
    in_failsafe = fault;

    cs_act_step(&shadow, &acfg, (double)TICK_NS / 1e9, 1, NULL);
    connect_peers();

    /* heartbeat: only while healthy.  value = our monotonic clock in microseconds (low 32 bits); the
     * watchdog cross-checks it against its own clock, so a gateway whose notion of time is wrong is
     * treated as dead.  */
    if (!fault && wd_coid >= 0) {
        uint8_t hb[CS_HB_LEN];
        cs_hb_encode(hb, now, hb_key);
        cs_bound_next_call(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, 5000000L);
        if (MsgSend(wd_coid, hb, sizeof hb, NULL, 0) != EOK) {
            name_close(wd_coid);
            wd_coid = -1;
        }
    }

    if (now - *last_status >= 1000000000ull) {
        *last_status = now;
        printf("[gateway] cmds=%llu accepted=%llu (flagged %llu) rejected=%llu  | replay=%llu stale=%llu deadline=%llu auth=%llu "
               "burst=%llu seq=%llu anomaly=%llu%s\n",
               (unsigned long long)n_cmd, (unsigned long long)n_acc, (unsigned long long)n_flag, (unsigned long long)n_rej,
               (unsigned long long)by_reason[CS_R_REPLAY], (unsigned long long)by_reason[CS_R_STALE],
               (unsigned long long)by_reason[CS_R_DEADLINE], (unsigned long long)by_reason[CS_R_AUTH],
               (unsigned long long)by_reason[CS_R_BURST], (unsigned long long)by_reason[CS_R_SEQUENCE],
               (unsigned long long)by_reason[CS_R_ANOMALY], in_failsafe ? "  [FAIL-SAFE]" : "");
        fflush(stdout);
    }
}

int main(void)
{
    cs_policy_cfg_t cfg;
    name_attach_t *attach;
    cs_rxbuf_t msg;
    struct _msg_info info;
    uint64_t last_status = 0;
    int demo_keys = cs_keys_role(&K, CS_KEY_CMD | CS_KEY_ACT);
    cs_hb_key(hb_key, demo_keys);

    if (demo_keys) fprintf(stderr, "[gateway] WARNING: using the PUBLIC demo keys - set CS_KEYFILE for anything real\n");
    cs_set_prio(CS_PRIO_GATEWAY, "gateway");

    cs_policy_defaults(&cfg);
    const char *ml_env = getenv("CS_ML");
    const cs_model_t *model = cs_model_builtin();
    const char *cad_env = getenv("CS_CADENCE");
    if ((ml_env && strcmp(ml_env,"0") && strcmp(ml_env,"1")) ||
        (cad_env && strcmp(cad_env,"0") && strcmp(cad_env,"1"))) {
        fprintf(stderr,"CS_ML and CS_CADENCE must be 0 or 1\n"); return 1;
    }
    cfg.ml_enabled = !ml_env || strcmp(ml_env,"0") != 0;
    cfg.cadence_enabled = cad_env ? strcmp(cad_env,"0") != 0 : cfg.ml_enabled;
    if (!cfg.ml_enabled && !cfg.cadence_enabled) { cfg.rules = CS_RULES_TEMPORAL; model = NULL; }
    if ((cfg.ml_enabled || cfg.cadence_enabled) && !model) {
        fprintf(stderr,"ablation requires built-in model\n"); return 1;
    }
    cs_policy_init(&pol, &cfg, K.cmd, model);
    if (!cs_model_builtin()) fprintf(stderr, "[gateway] no behavioural model compiled in: deterministic rules only\n");
    cs_cg_init(&cg, 2000000ull, 20000, 100);     /* 2 ms + 2 %; stay in fail-safe >= 1 s after a fault */
    cs_act_cfg_default(&acfg);
    cs_act_init(&shadow, 500.0);

    attach = name_attach(NULL, CS_NAME_GATEWAY, 0);
    if (!attach) { perror("[gateway] name_attach"); return 1; }
    if (cs_start_tick(attach->chid, CS_PRIO_GATEWAY, CS_PULSE_TICK, TICK_NS) != 0) { perror("[gateway] tick timer"); return 1; }
    printf("[gateway] up: model %s, cadence %s, rules=temporal+optional-ML, max age 50 ms, rate cap 100/s\n", cfg.ml_enabled ? "ON" : "OFF", cfg.cadence_enabled ? "ON" : "OFF");
    fflush(stdout);

    for (;;) {
        rcvid_t rcvid;
        memset(&msg, 0, sizeof msg);                       /* a short message must not inherit old bytes */
        rcvid = MsgReceive(attach->chid, &msg, sizeof msg, &info);
        if (rcvid == -1) { if (errno == EINTR) continue; perror("[gateway] MsgReceive"); continue; }
        if (rcvid == 0) {                                  /* pulse */
            switch (msg.pulse.code) {
            case CS_PULSE_TICK:         on_tick(cs_now_ns(), &last_status); break;
            case _PULSE_CODE_DISCONNECT: ConnectDetach(msg.pulse.scoid); break;
            default: break;
            }
            continue;
        }
        if (msg.type <= _IO_MAX) { MsgError(rcvid, ENOSYS); continue; }    /* system/io messages are not ours */
        handle_cmd(rcvid, msg.wire, (size_t)(info.srcmsglen < (int)sizeof msg ? info.srcmsglen : (int)sizeof msg));
    }
}
