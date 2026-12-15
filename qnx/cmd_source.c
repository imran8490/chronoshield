/* cmd_source - live command generator / attacker for the QNX demo.
 *
 *   cmd_source <family> [seed] [--loop]
 *     family: normal replay stale forged tampered deadline skew seqgap burst range badseq
 *             drip slow jitter osc toggle wall        (see cs_family_name())
 *
 * Generates a labelled session with the SAME generator the host evaluation uses
 * (core/cs_traffic.c), but plays it in REAL TIME: every packet is signed, then sent with
 * MsgSend() to the gateway at its scheduled instant on CLOCK_MONOTONIC.  Attack packets are
 * therefore real late / replayed / forged / rate-flooded IPC messages, and the gateway's
 * verdict on each one is compared with the ground-truth label.                              */
#include <ctype.h>

#include "cs_qnx.h"
#include "cs_keys.h"
#include "cs_traffic.h"

static int match_family(const char *s, cs_family_t *out)
{
    static const struct { const char *alias; cs_family_t f; } A[] = {
        {"normal", CS_FAM_NORMAL}, {"replay", CS_FAM_REPLAY_DUP}, {"oldreplay", CS_FAM_REPLAY_OLD},
        {"forged", CS_FAM_FORGED_MAC}, {"tampered", CS_FAM_TAMPERED}, {"stale", CS_FAM_STALE_DELAY},
        {"deadline", CS_FAM_DEADLINE_MISS}, {"skew", CS_FAM_CLOCK_SKEW}, {"seqgap", CS_FAM_SEQ_GAP},
        {"burst", CS_FAM_BURST_FLOOD}, {"range", CS_FAM_RANGE}, {"badseq", CS_FAM_BAD_SEQUENCE},
        {"drip", CS_FAM_DRIP}, {"slow", CS_FAM_SLOW_DELAY}, {"jitter", CS_FAM_JITTER},
        {"osc", CS_FAM_VEL_OSC}, {"toggle", CS_FAM_TOOL_TOGGLE}, {"wall", CS_FAM_WALL_DRIVE},
    };
    size_t i;
    for (i = 0; i < sizeof A / sizeof A[0]; i++)
        if (!strcmp(s, A[i].alias)) { *out = A[i].f; return 1; }
    for (i = 0; i < (size_t)CS_FAM__COUNT; i++)
        if (!strcmp(s, cs_family_name((cs_family_t)i))) { *out = (cs_family_t)i; return 1; }
    return 0;
}

static void sleep_until(uint64_t t_ns)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(t_ns / 1000000000ull);
    ts.tv_nsec = (long)(t_ns % 1000000000ull);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
}

static int connect_gateway(void)
{
    int coid, tries;
    for (tries = 0; tries < 200; tries++) {
        coid = name_open(CS_NAME_GATEWAY, 0);
        if (coid >= 0) return coid;
        usleep(100000);
    }
    return -1;
}

int main(int argc, char **argv)
{
    cs_family_t fam = CS_FAM_NORMAL;
    uint64_t seed = 1;
    int loop = 0, i, coid, round = 0;
    cs_keys_t K;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--loop")) loop = 1;
        else if (isdigit((unsigned char)argv[i][0])) seed = strtoull(argv[i], NULL, 10);
        else if (!match_family(argv[i], &fam)) { fprintf(stderr, "unknown family '%s'\n", argv[i]); return 2; }
    }
    if (cs_keys_role(&K, CS_KEY_CMD)) fprintf(stderr, "[source] WARNING: using the PUBLIC demo keys\n");
    cs_set_prio(CS_PRIO_SOURCE, "source");

    coid = connect_gateway();
    if (coid < 0) { fprintf(stderr, "[source] gateway '%s' not found\n", CS_NAME_GATEWAY); return 1; }

    do {
        cs_scn_t sc;
        cs_trace_t tr;
        uint64_t t0 = cs_now_ns() + 200000000ull;      /* start 200 ms from now */
        unsigned long leg_ok = 0, leg_rej = 0, att_rej = 0, att_ok = 0, shown = 0;
        unsigned long by_reason[CS_R__COUNT];
        size_t k;

        memset(by_reason, 0, sizeof by_reason);
        cs_scn_default(&sc, fam);
        sc.duration_s = 14.0;
        sc.t_start_s = 5.0;
        sc.t_end_s = (fam == CS_FAM_WALL_DRIVE) ? 14.0 : 10.0;
        sc.base_ns = t0;
        sc.seq_start = (uint32_t)(t0 / 1000000ull);      /* time-derived: survives a restart of either side */
        if (cs_session_build(&sc, seed + (uint64_t)round, K.cmd, &tr) != 0) { fprintf(stderr, "session build failed\n"); return 1; }
        printf("[source] session '%s' seed %llu: %zu packets over %.0f s, attack window %.0f-%.0f s\n",
               cs_family_name(fam), (unsigned long long)(seed + (uint64_t)round), tr.n, sc.duration_s, sc.t_start_s, sc.t_end_s);
        fflush(stdout);

        for (k = 0; k < tr.n; k++) {
            cs_reply_t rep;
            long r;
            sleep_until(tr.p[k].arrive_ns);
            memset(&rep, 0, sizeof rep);
            cs_bound_next_call(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, 50000000L);
            r = MsgSend(coid, tr.p[k].wire, CS_WIRE_LEN, &rep, sizeof rep);
            if (r == -1) {                                /* gateway died or restarted: reconnect and carry on */
                name_close(coid);
                coid = connect_gateway();
                if (coid < 0) { fprintf(stderr, "[source] lost the gateway\n"); return 1; }
                continue;
            }
            by_reason[rep.reason < CS_R__COUNT ? rep.reason : 0]++;
            if (tr.p[k].label == 0) { if (rep.verdict == CS_V_ACCEPT) leg_ok++; else leg_rej++; }
            else {
                if (rep.verdict == CS_V_REJECT) att_rej++; else att_ok++;
                if (shown < 12 && rep.verdict == CS_V_REJECT) {
                    shown++;
                    printf("[source] attack packet t=%.2fs  -> REJECTED by gateway: %s\n",
                           (double)(tr.p[k].arrive_ns - t0) / 1e9, cs_reason_str((cs_reason_t)rep.reason));
                }
            }
        }
        printf("[source] done: legitimate commands accepted %lu / %lu | attack packets rejected %lu / %lu\n",
               leg_ok, leg_ok + leg_rej, att_rej, att_rej + att_ok);
        {
            int rr;
            printf("[source] verdicts by reason:");
            for (rr = 0; rr < CS_R__COUNT; rr++) if (by_reason[rr]) printf(" %s=%lu", cs_reason_str((cs_reason_t)rr), by_reason[rr]);
            printf("\n");
        }
        fflush(stdout);
        cs_trace_free(&tr);
        round++;
    } while (loop);
    return 0;
}
