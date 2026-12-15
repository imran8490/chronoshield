/* tw_replay - forensic report + COUNTERFACTUAL replay from a TimeWitness log.
 *
 *   tw_replay <log> [--keys keyfile] [--rejects] [--limit N] [--horizon seconds]
 *
 * Verifies the chain first, then prints each recorded event.  For every rejected command
 * it re-runs the actuator physics from the state snapshot stored in the record, once with
 * the command executed by an UNPROTECTED actuator and once without, and prints the hazards
 * the command would have caused - the "what would have happened" evidence.               */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cs_counterfactual.h"
#include "cs_evt.h"
#include "cs_keys.h"
#include "cs_sha256.h"

static const char *ev_name(int t)
{
    switch (t) {
    case CS_EV_START: return "START";
    case CS_EV_DECISION: return "DECISION";
    case CS_EV_SAFE_ENTER: return "SAFE_ENTER";
    case CS_EV_SAFE_EXIT: return "SAFE_EXIT";
    case CS_EV_WD_TRIP: return "WD_TRIP";
    case CS_EV_CLOCK_FAULT: return "CLOCK_FAULT";
    case CS_EV_ACT_REJECT: return "ACT_REJECT";
    case CS_EV_GAP: return "GAP";
    case CS_EV_CF: return "COUNTERFACTUAL";
    case CS_EV_GUARD_CLAMP: return "GUARD";
    default: return "?";
    }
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

int main(int argc, char **argv)
{
    cs_keys_t keys;
    const char *path = NULL, *keyfile = NULL;
    int rejects_only = 0, limit = 40, i, shown = 0;
    double horizon = 3.0;
    FILE *f;
    long len;
    uint8_t *buf;
    cs_tw_verify_t v;
    size_t n, k;
    unsigned long cf_total = 0, cf_hazard = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--keys") && i + 1 < argc) keyfile = argv[++i];
        else if (!strcmp(argv[i], "--rejects")) rejects_only = 1;
        else if (!strcmp(argv[i], "--limit") && i + 1 < argc) limit = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--horizon") && i + 1 < argc) horizon = atof(argv[++i]);
        else if (!path) path = argv[i];
    }
    if (!path) { fprintf(stderr, "usage: tw_replay <log> [--keys f] [--rejects] [--limit N] [--horizon s]\n"); return 2; }
    if (keyfile) { if (cs_key_read(keyfile, keys.log)) { fprintf(stderr, "bad key file\n"); return 2; } }
    else if (cs_keys_role(&keys, CS_KEY_LOG)) fprintf(stderr, "note: using the PUBLIC demo log key\n");

    f = fopen(path, "rb");
    if (!f) { perror(path); return 2; }
    fseek(f, 0, SEEK_END); len = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (uint8_t *)malloc((size_t)len + 1);
    if (!buf || fread(buf, 1, (size_t)len, f) != (size_t)len) return 2;
    fclose(f);

    if (!cs_tw_verify(keys.log, buf, (size_t)len, &v)) {
        printf("LOG INTEGRITY FAILURE at record %llu: %s\nRefusing to analyse a tampered log.\n",
               (unsigned long long)v.bad_index, v.why);
        return 1;
    }
    printf("log verified: %llu records, chain intact\n\n", (unsigned long long)v.records);

    n = (size_t)len / CS_TWREC_LEN;
    for (k = 0; k < n; k++) {
        cs_evt_t e;
        char h1[96], h2[96];
        cs_evt_unpack(buf + k * CS_TWREC_LEN + 8, &e);
        if (rejects_only && !(e.type == CS_EV_DECISION && e.verdict == CS_V_REJECT)) continue;
        if (limit > 0 && shown >= limit && e.type != CS_EV_SAFE_ENTER && e.type != CS_EV_WD_TRIP) continue;
        shown++;
        printf("#%-5zu t=%10.3f ms  %-14s", k, (double)e.t_ns / 1e6, ev_name(e.type));
        if (e.type == CS_EV_DECISION) {
            h1[0] = 0;
            if (e.top_feat != 0xFF && e.score > 1.0f) snprintf(h1, sizeof h1, "  top-feature=#%d", e.top_feat);
            printf(" seq=%u %-8s %6d  %-6s %-13s age=%7.2f ms score=%.2f%s\n", e.seq, cs_cmd_str(e.cmd), e.param,
                   e.reason == CS_R_ACT_UNCONFIRMED ? "UNKNOWN" : (e.verdict == CS_V_ACCEPT ? "ACCEPT" : "REJECT"), cs_reason_str((cs_reason_t)e.reason),
                   (double)e.age_ns / 1e6, (double)e.score, h1);
            if (e.verdict == CS_V_REJECT && e.reason != CS_R_ACT_UNCONFIRMED && e.cmd >= 1 && e.cmd < CS_CMD__COUNT) {
                cs_cf_state_t s;
                cs_cf_result_t r;
                memset(&s, 0, sizeof s);
                s.pos_mm = e.pos_um / 1000.0;
                s.vel_mm_s = e.vel_um_s / 1000.0;
                s.vel_cmd_mm_s = e.x0;
                s.enabled = (e.sflags & CS_SF_ENABLED) != 0;
                s.tool_on = (e.sflags & CS_SF_TOOL) != 0;
                cs_cf_run(&s, e.cmd, e.param, horizon, &r);
                hz_text(r.caused, h1, sizeof h1);
                cf_total++;
                if (r.caused) cf_hazard++;
                snprintf(h2, sizeof h2, "%.0f mm/s peak", r.with_cmd.peak_speed);
                printf("        counterfactual (%.0f s, unprotected actuator, state: pos %.0f mm, v %.0f mm/s): would have caused %s[%s]\n",
                       horizon, s.pos_mm, s.vel_mm_s, h1, h2);
                if (r.caused & CS_HZ_WALL)
                    printf("          wall impact at t+%.2f s at %.0f mm/s\n", r.with_cmd.wall_t_s, r.with_cmd.wall_speed);
            }
        } else if (e.type == CS_EV_CF) {
            hz_text((uint32_t)e.x0, h1, sizeof h1);
            printf(" seq=%u would-have-caused: %s peak=%d mm/s\n", e.seq, h1, e.x1);
        } else if (e.type == CS_EV_GAP) {
            printf(" %u events dropped by a full ring (gap is itself recorded)\n", e.dropped);
        } else {
            printf(" src=%u reason=%s pos=%.1f mm vel=%.1f mm/s\n", e.src, cs_reason_str((cs_reason_t)e.reason),
                   e.pos_um / 1000.0, e.vel_um_s / 1000.0);
        }
    }
    if (cf_total)
        printf("\ncounterfactual summary: %lu rejected commands replayed, %lu would have caused a physical hazard\n",
               cf_total, cf_hazard);
    return 0;
}
