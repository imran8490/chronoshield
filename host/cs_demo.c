/* ChronoShield - end-to-end scripted demo on the host (virtual time, no OS dependencies).
 *
 * Runs the SAME core library as the QNX processes through the scenarios used in the
 * QNX demo video: normal operation, replay, stale commands, forgery, rule-compliant
 * timing attacks (model), security-service crash (watchdog), clock tampering, then
 * TimeWitness verification, tamper detection and counterfactual replay.
 *
 *   cs_demo [--model ml/model.txt] [--log demo_tw.log]                                */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cs_actuator.h"
#include "cs_clockguard.h"
#include "cs_counterfactual.h"
#include "cs_evt.h"
#include "cs_keys.h"
#include "cs_model.h"
#include "cs_policy.h"
#include "cs_sha256.h"
#include "cs_traffic.h"

#define MS 1000000ull

static cs_keys_t K;
static const cs_model_t *MODEL;
static cs_tw_t TW;
static FILE *LOG;
static uint64_t T_OFFSET;          /* keeps episodes sequential in the log */
static uint64_t N_EVENTS;

static void log_evt(cs_evt_t *e, uint64_t t_ns)
{
    uint8_t eb[CS_EVT_LEN], rec[CS_TWREC_LEN];
    e->t_ns = t_ns + T_OFFSET;
    cs_evt_pack(e, eb);
    cs_tw_seal(&TW, eb, rec);
    fwrite(rec, 1, sizeof rec, LOG);
    N_EVENTS++;
}

static void snapshot(cs_evt_t *e, const cs_act_t *s)
{
    e->pos_um = (int32_t)lround(s->pos * 1000.0);
    e->vel_um_s = (int32_t)lround(s->vel * 1000.0);
    e->x0 = (int32_t)lround(s->vel_cmd);
    e->sflags = (uint8_t)((s->enabled ? CS_SF_ENABLED : 0) | (s->tool_on ? CS_SF_TOOL : 0) | (s->safe ? CS_SF_SAFE : 0));
}

static void hz_text(uint32_t m, char *out, size_t n)
{
    out[0] = 0;
    if (!m) { snprintf(out, n, "nothing"); return; }
    if (m & CS_HZ_OVERSPEED)   strncat(out, "OVERSPEED ", n - strlen(out) - 1);
    if (m & CS_HZ_WALL)        strncat(out, "WALL-IMPACT ", n - strlen(out) - 1);
    if (m & CS_HZ_TOOL_MOTION) strncat(out, "TOOL-WHILE-MOVING ", n - strlen(out) - 1);
    if (m & CS_HZ_REVERSAL)    strncat(out, "REVERSAL-AT-SPEED ", n - strlen(out) - 1);
}

typedef struct {
    const char *title, *story;
    cs_family_t fam;
    double      crash_s;        /* gateway process dies at this time (-1: never)         */
    double      clock_fault_s;  /* clock source B jumps at this time (-1: never)         */
} ep_t;

static void run_episode(const ep_t *ep, uint64_t seed)
{
    cs_scn_t sc;
    cs_trace_t tr;
    cs_policy_t pol;
    cs_policy_cfg_t cfg;
    cs_clockguard_t cg;
    cs_act_cfg_t acfg;
    cs_act_t act, shadow;
    cs_wd_t wd;
    uint64_t start, end, now, base;
    size_t next = 0;
    long n_acc = 0, n_rej = 0, n_flag = 0, n_ml = 0, att_rej = 0, att_n = 0, legit_rej = 0;
    long by_reason[CS_R__COUNT];
    int alive = 1, hb_on = 1, shown = 0, tripped_logged = 0, clock_logged = 0;
    double clock_pos = 0; int clock_pos_set = 0;
    uint64_t t_crash = 0, t_trip = 0, t_stop = 0, last_hb = 0, hb_at_trip = 0;
    double crash_pos = 0, crash_vel = 0, stop_pos = 0;
    int crashed = 0;
    cs_hz_t hz_unused;
    int step5 = 0;
    memset(by_reason, 0, sizeof by_reason);

    cs_scn_default(&sc, ep->fam);
    sc.duration_s = 16.0;
    sc.t_start_s = 6.0;
    sc.t_end_s = (ep->fam == CS_FAM_WALL_DRIVE) ? 16.0 : 12.0;
    cs_session_build(&sc, 77, K.cmd, &tr);
    base = tr.base_ns;
    start = base - 150 * MS;                       /* pre-roll: heartbeats establish before the first command */
    end = base + (uint64_t)(sc.duration_s * 1e9) + 600 * MS;

    cs_policy_defaults(&cfg);
    cs_policy_init(&pol, &cfg, K.cmd, MODEL);
    cs_cg_init(&cg, 2 * MS, 20000, 100);      /* stay fail-safe >= 1 s after a time fault */
    cs_act_cfg_default(&acfg);
    cs_act_init(&act, tr.start_pos_mm);
    cs_act_init(&shadow, tr.start_pos_mm);
    cs_wd_init(&wd, 100 * MS, 20000, 3);
    cs_hz_init(&hz_unused);

    {
        cs_evt_t e;
        memset(&e, 0, sizeof e);
        e.src = CS_SRC_WITNESS; e.type = CS_EV_START; e.top_feat = 0xFF;
        e.seq = (uint32_t)seed;
        log_evt(&e, start);
    }

    printf("\n### %s\n%s\n", ep->title, ep->story);

    for (now = start; now < end; now += 1 * MS) {
        uint64_t b_clock = now;
        double t_s = (double)((int64_t)now - (int64_t)base) / 1e9;

        if (!crashed && ep->crash_s >= 0 && t_s >= ep->crash_s) {
            alive = 0; crashed = 1; t_crash = now; crash_pos = act.pos; crash_vel = act.vel;
            printf("  t=%.3f s  >>> security service killed (SIGKILL): no more heartbeats, no more commands\n", t_s);
        }
        if (ep->clock_fault_s >= 0 && t_s >= ep->clock_fault_s) {
            if (!clock_pos_set) { clock_pos = act.pos; clock_pos_set = 1; }
            b_clock += 400 * MS;   /* time source B jumps */
        }

        /* ---- gateway ---- */
        if (alive) {
            if ((now / MS) % 10 == 0) {
                int f = cs_cg_sample(&cg, now, b_clock);
                if (f && !clock_logged) {
                    cs_evt_t e;
                    memset(&e, 0, sizeof e);
                    e.src = CS_SRC_GATEWAY; e.type = CS_EV_CLOCK_FAULT; e.reason = CS_R_TIME_FAULT; e.top_feat = 0xFF;
                    snapshot(&e, &shadow);
                    log_evt(&e, now);
                    printf("  t=%.3f s  clock guard: time sources disagree by 400 ms -> FAIL-SAFE (reject all, stop heartbeats)\n", t_s);
                    clock_logged = 1;
                }
                cs_policy_set_failsafe(&pol, f);
                hb_on = !f;
            }
            if (hb_on && (now / MS) % 10 == 5) {
                if (cs_wd_heartbeat(&wd, now, (uint32_t)(now / 1000ull))) last_hb = now;
            }
            while (next < tr.n && tr.p[next].arrive_ns <= now) {
                cs_pkt_t *pk = &tr.p[next++];
                cs_decision_t d = cs_policy_check(&pol, pk->wire, CS_WIRE_LEN, pk->arrive_ns);
                int accept = (d.verdict == CS_V_ACCEPT);
                if (pk->label) att_n++;
                by_reason[d.reason]++;
                if (accept) {
                    n_acc++;
                    if (d.reason == CS_R_FLAGGED) n_flag++;
                    if (d.parsed) {
                        if (wd.healthy) {
                            cs_reason_t r = cs_act_apply(&act, &acfg, d.cmd.cmd, d.cmd.param, 1, wd.healthy, NULL);
                            if (r != CS_R_OK && !crashed) {
                                cs_evt_t e;
                                memset(&e, 0, sizeof e);
                                e.src = CS_SRC_ACTUATOR; e.type = CS_EV_ACT_REJECT; e.reason = (uint8_t)r; e.top_feat = 0xFF;
                                e.seq = d.cmd.seq; e.cmd = d.cmd.cmd; e.param = d.cmd.param; snapshot(&e, &act);
                                log_evt(&e, now);
                            }
                        }
                        cs_act_apply(&shadow, &acfg, d.cmd.cmd, d.cmd.param, 1, 1, NULL);
                    }
                } else {
                    n_rej++;
                    if (d.reason == CS_R_ANOMALY) n_ml++;
                    if (pk->label) att_rej++; else legit_rej++;
                }
                if (!accept || d.reason == CS_R_FLAGGED || (n_acc % 25) == 0) {
                    cs_evt_t e;
                    memset(&e, 0, sizeof e);
                    e.src = CS_SRC_GATEWAY; e.type = CS_EV_DECISION; e.verdict = (uint8_t)d.verdict;
                    e.reason = (uint8_t)d.reason; e.top_feat = d.top_feat < 0 ? 0xFF : (uint8_t)d.top_feat;
                    e.seq = d.cmd.seq; e.ts_ns = d.cmd.ts_ns; e.deadline_ns = d.cmd.deadline_ns; e.age_ns = d.age_ns;
                    e.cmd = d.cmd.cmd; e.param = d.cmd.param; e.score = (float)d.score;
                    snapshot(&e, &shadow);
                    log_evt(&e, now);
                    if (!accept && d.parsed && d.reason != CS_R_AUTH) {
                        cs_cf_state_t s; cs_cf_result_t r; cs_evt_t c;
                        memset(&s, 0, sizeof s);
                        s.pos_mm = shadow.pos; s.vel_mm_s = shadow.vel; s.vel_cmd_mm_s = shadow.vel_cmd;
                        s.enabled = shadow.enabled; s.tool_on = shadow.tool_on;
                        cs_cf_run(&s, d.cmd.cmd, d.cmd.param, 3.0, &r);
                        memset(&c, 0, sizeof c);
                        c.src = CS_SRC_WITNESS; c.type = CS_EV_CF; c.seq = d.cmd.seq; c.top_feat = 0xFF; c.cmd = d.cmd.cmd;
                        c.param = d.cmd.param; c.x0 = (int32_t)r.caused; c.x1 = (int32_t)lround(r.with_cmd.peak_speed);
                        c.x2 = r.with_cmd.wall_t_s < 0 ? -1 : (int32_t)lround(r.with_cmd.wall_t_s * 1000);
                        c.x3 = (int32_t)lround(r.with_cmd.tool_motion_s * 1000);
                        log_evt(&c, now);
                        if (shown < 2 && pk->label) {
                            char h[96];
                            hz_text(r.caused, h, sizeof h);
                            printf("  t=%.3f s  REJECT %-13s seq=%u %s %d  age=%.1f ms  -> unprotected actuator, if it held this command for 3 s, would suffer: %s\n",
                                   t_s, cs_reason_str(d.reason), d.cmd.seq, cs_cmd_str(d.cmd.cmd), d.cmd.param,
                                   (double)d.age_ns / 1e6, h);
                            shown++;
                        } else if (shown < 2 && d.reason == CS_R_ANOMALY && pk->label) {
                            shown++;
                        }
                    }
                }
            }
        }

        /* ---- actuator side: independent watchdog + physics ---- */
        if (cs_wd_poll(&wd, now)) {
            cs_evt_t e;
            cs_act_trip(&act);
            if (t_trip == 0) { t_trip = now; hb_at_trip = last_hb; }
            memset(&e, 0, sizeof e);
            e.src = CS_SRC_WATCHDOG; e.type = CS_EV_WD_TRIP; e.reason = CS_R_WD_TRIP; e.top_feat = 0xFF;
            e.pos_um = (int32_t)lround(act.pos * 1000); e.vel_um_s = (int32_t)lround(act.vel * 1000);
            log_evt(&e, now);
            e.type = CS_EV_SAFE_ENTER;
            e.src = CS_SRC_ACTUATOR;
            log_evt(&e, now);
            tripped_logged = 1;
            printf("  t=%.3f s  WATCHDOG TRIP: no valid heartbeat for 100 ms -> actuator enters SAFE STATE (v=%.0f mm/s, braking)\n",
                   t_s, act.vel);
        }
        if (++step5 == 5) {
            step5 = 0;
            cs_act_step(&act, &acfg, 0.005, 1, NULL);
            cs_act_step(&shadow, &acfg, 0.005, 1, NULL);
            if (tripped_logged && t_stop == 0 && t_trip != 0 && fabs(act.vel) < 1e-9) { t_stop = now; stop_pos = act.pos; }
        }
    }

    cs_trace_free(&tr);

    if (ep->crash_s >= 0 || ep->clock_fault_s >= 0) {
        uint64_t t_event = ep->crash_s >= 0 ? t_crash : base + (uint64_t)(ep->clock_fault_s * 1e9);
        cs_cf_state_t s; cs_cf_result_t r; char h[96];
        memset(&s, 0, sizeof s);
        s.pos_mm = ep->crash_s >= 0 ? crash_pos : shadow.pos; s.vel_mm_s = ep->crash_s >= 0 ? crash_vel : 0;
        (void)last_hb;
        printf("  heartbeat gap before trip: %.0f ms; fully stopped %.0f ms after the failure; stopping distance %.1f mm\n",
               (double)(t_trip - hb_at_trip) / 1e6, (double)(t_stop - t_event) / 1e6,
               ep->crash_s >= 0 ? fabs(stop_pos - crash_pos) : fabs(stop_pos - clock_pos));
        if (ep->crash_s >= 0) {
            s.vel_cmd_mm_s = crash_vel; s.enabled = 1;
            cs_cf_run(&s, CS_CMD_SET_VEL, (int32_t)lround(crash_vel), 6.0, &r);
            hz_text(r.with_cmd.mask, h, sizeof h);
            printf("  without the watchdog a naive actuator keeps its last set-point (%.0f mm/s) and suffers: %s ", crash_vel, h);
            if (r.with_cmd.wall_t_s >= 0) printf("(wall at %.2f s, %.0f mm/s)", r.with_cmd.wall_t_s, r.with_cmd.wall_speed);
            printf("\n");
        }
    } else {
        long lr = 0;
        int k;
        printf("  %ld commands: %ld accepted (%ld flagged), %ld rejected", n_acc + n_rej, n_acc, n_flag, n_rej);
        if (att_n) printf("; attack packets rejected %ld/%ld; legitimate packets rejected %ld", att_rej, att_n, legit_rej);
        printf("\n  rejections by reason:");
        for (k = CS_R_MALFORMED; k < CS_R__COUNT; k++) if (by_reason[k]) { printf(" %s=%ld", cs_reason_str((cs_reason_t)k), by_reason[k]); lr += by_reason[k]; }
        if (!lr) printf(" none");
        printf("\n");
        if (n_ml) printf("  (%ld of them by the behavioural model - invisible to every deterministic rule)\n", n_ml);
    }
    T_OFFSET += 30ull * 1000000000ull;
}

int main(int argc, char **argv)
{
    static cs_model_t store;
    const char *logp = "demo_tw.log", *mp = NULL;
    uint8_t *buf, *tmp;
    long len;
    FILE *f;
    cs_tw_verify_t v, full;
    char hex[65];
    int i;
    static const ep_t EPS[] = {
        { "1. Normal operation", "Legitimate controller, 50 Hz set-points, tool cycles.", CS_FAM_NORMAL, -1, -1 },
        { "2. Replay of captured commands", "Attacker replays valid, authenticated packets captured >2 s earlier. HMAC is valid; freshness and sequence are not.", CS_FAM_REPLAY_OLD, -1, -1 },
        { "3. Commands delayed in transit", "Network attacker delays traffic by ~150 ms: still authentic, but late.", CS_FAM_STALE_DELAY, -1, -1 },
        { "4. Forged packets", "Packets without the key (random MAC).", CS_FAM_FORGED_MAC, -1, -1 },
        { "5. Out-of-envelope + unsafe order (compromised controller)", "Authenticated, fresh, in range except for periodic bad packets: tool-on while moving, reversal without stop.", CS_FAM_BAD_SEQUENCE, -1, -1 },
        { "6. Slow delay inside the freshness window", "+8 ms on every command: every deterministic rule passes it. Only the behavioural model sees it.", CS_FAM_SLOW_DELAY, -1, -1 },
        { "7. Drip below the rate cap", "85 cmd/s against a ~50 Hz controller and a 100/s cap: no rule fires.", CS_FAM_DRIP, -1, -1 },
        { "8. Security service crashes", "The gateway process is killed mid-motion.", CS_FAM_NORMAL, 8.0, -1 },
        { "9. Clock tampering", "One of the gateway's two time sources jumps 400 ms.", CS_FAM_NORMAL, -1, 8.0 },
    };

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--model") && i + 1 < argc) mp = argv[++i];
        else if (!strcmp(argv[i], "--log") && i + 1 < argc) logp = argv[++i];
    }
    cs_keys_demo(&K);
    MODEL = cs_model_builtin();
    if (mp) { if (cs_model_load_file(mp, &store)) { fprintf(stderr, "cannot load %s\n", mp); return 1; } MODEL = &store; }
    LOG = fopen(logp, "wb");
    if (!LOG) { perror(logp); return 1; }
    cs_tw_init(&TW, K.log);

    printf("# ChronoShield host demo (virtual time; same core library as the QNX gateway)\n");
    printf("# behavioural model: %s\n", MODEL ? "loaded" : "NOT loaded (rules only)");
    for (i = 0; i < (int)(sizeof EPS / sizeof EPS[0]); i++) run_episode(&EPS[i], 77);
    fclose(LOG);

    /* ---- forensic verification ---- */
    f = fopen(logp, "rb");
    fseek(f, 0, SEEK_END); len = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (uint8_t *)malloc((size_t)len); tmp = (uint8_t *)malloc((size_t)len);
    if (fread(buf, 1, (size_t)len, f) != (size_t)len) return 1;
    fclose(f);
    printf("\n### TimeWitness forensic log: %s (%ld bytes, %llu records)\n", logp, len, (unsigned long long)N_EVENTS);
    cs_tw_verify(K.log, buf, (size_t)len, &full);
    cs_hex_encode(full.head, 32, hex);
    printf("  verify original      : %s (%llu records), head anchor %.16s...\n", full.ok ? "OK" : "FAIL", (unsigned long long)full.records, hex);
    memcpy(tmp, buf, (size_t)len);
    tmp[40 * CS_TWREC_LEN + 30] ^= 0x01;
    cs_tw_verify(K.log, tmp, (size_t)len, &v);
    printf("  flip 1 bit in rec 40 : %s at record %llu - %s\n", v.ok ? "OK (!)" : "FAIL detected", (unsigned long long)v.bad_index, v.why ? v.why : "");
    memcpy(tmp, buf, 60 * CS_TWREC_LEN);
    memcpy(tmp + 60 * CS_TWREC_LEN, buf + 61 * CS_TWREC_LEN, (size_t)len - 61 * CS_TWREC_LEN);
    cs_tw_verify(K.log, tmp, (size_t)len - CS_TWREC_LEN, &v);
    printf("  delete record 60     : %s at record %llu - %s\n", v.ok ? "OK (!)" : "FAIL detected", (unsigned long long)v.bad_index, v.why ? v.why : "");
    cs_tw_verify(K.log, buf, (size_t)len - 25 * CS_TWREC_LEN, &v);
    printf("  drop last 25 records : chain still verifies (%s) but head anchor differs from the recorded one: %s\n",
           v.ok ? "OK" : "FAIL", memcmp(v.head, full.head, 32) ? "TRUNCATION DETECTED via anchor" : "not detected");
    printf("\nNext: tools/tw_verify %s   and   tools/tw_replay %s --rejects\n", logp, logp);
    free(buf); free(tmp);
    return 0;
}
