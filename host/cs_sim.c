/* ChronoShield - host simulator: training-data dump, held-out evaluation, sweeps, benchmark.
 *
 *   cs_sim featdump --seeds A B [--stride N] --out feats.csv
 *   cs_sim score    --model m.txt --csv feats.csv
 *   cs_sim eval     [--model m.txt] [--n 30] [--nnormal 100]
 *   cs_sim sweep    [--model m.txt] [--n 20]
 *   cs_sim bench    [--model m.txt]
 *
 * Everything runs the SAME core library that the QNX gateway links; only the
 * transport (here: an in-memory trace; there: QNX message passing) differs.   */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cs_actuator.h"
#include "cs_features.h"
#include "cs_model.h"
#include "cs_policy.h"
#include "cs_traffic.h"

static uint8_t KEY[CS_KEY_LEN];

typedef struct { const char *name; uint32_t rules; int ml; } cfg_t;
static const cfg_t CFGS[3] = {
    { "classic (auth+replay)", CS_RULES_CLASSIC, 0 },
    { "temporal rules",        CS_RULES_TEMPORAL, 0 },
    { "rules + ML",            CS_RULES_ALL, 1 },
};

typedef struct { uint8_t acc, reason; } res_t;

static void run_policy(const cs_trace_t *tr, const cfg_t *c, const cs_model_t *m, res_t *out)
{
    cs_policy_t p;
    cs_policy_cfg_t cfg;
    size_t i;
    cs_policy_defaults(&cfg);
    cfg.rules = c->rules;
    cs_policy_init(&p, &cfg, KEY, c->ml ? m : NULL);
    for (i = 0; i < tr->n; i++) {
        cs_decision_t d = cs_policy_check(&p, tr->p[i].wire, CS_WIRE_LEN, tr->p[i].arrive_ns);
        out[i].acc = (d.verdict == CS_V_ACCEPT);
        out[i].reason = (uint8_t)d.reason;
    }
}

/* Feed executed commands to the actuator model; return hazard mask. */
static uint32_t hazard_run(const cs_trace_t *tr, const uint8_t *exec, int guard)
{
    cs_act_cfg_t cfg;
    cs_act_t a;
    cs_hz_t hz;
    size_t i;
    double now_s = 0.0, dt = 0.005;
    cs_act_cfg_default(&cfg);
    cs_act_init(&a, tr->start_pos_mm);
    cs_hz_init(&hz);
    for (i = 0; i < tr->n; i++) {
        double at = (double)(tr->p[i].arrive_ns - tr->base_ns) / 1e9;
        cs_cmd_t c;
        while (now_s + dt <= at) { cs_act_step(&a, &cfg, dt, guard, &hz); now_s += dt; }
        if (exec[i] && cs_wire_parse(tr->p[i].wire, CS_WIRE_LEN, &c) == CS_R_OK)
            cs_act_apply(&a, &cfg, c.cmd, c.param, guard, 1, &hz);
    }
    while (now_s < tr->duration_s + 0.2) { cs_act_step(&a, &cfg, dt, guard, &hz); now_s += dt; }
    return hz.mask;
}

typedef struct {
    long sessions;
    long n_att, det[3], via_ml;
    long sess_det[3];
    double ttd_sum[3]; long ttd_n[3];
    long n_leg, leg_rej[3], leg_flag_dummy;
    long sess_leg_rej[3];
    long haz[4];
    long by_reason[CS_R__COUNT];     /* rules+ML, attack packets */
} fstat_t;

static void eval_family(cs_family_t fam, double severity, int nsess, uint64_t seed0,
                        const cs_model_t *m, int want_hazard, fstat_t *st)
{
    int s;
    memset(st, 0, sizeof *st);
    for (s = 0; s < nsess; s++) {
        cs_scn_t sc;
        cs_trace_t tr;
        res_t *res[3];
        uint8_t *exec;
        int k;
        size_t i;
        cs_scn_default(&sc, fam);
        if (severity > 0) sc.severity = severity;
        if (cs_session_build(&sc, seed0 + (uint64_t)s, KEY, &tr)) { fprintf(stderr, "build failed\n"); exit(1); }
        for (k = 0; k < 3; k++) {
            res[k] = (res_t *)malloc(tr.n * sizeof(res_t));
            run_policy(&tr, &CFGS[k], m, res[k]);
        }
        st->sessions++;
        {
            long first_att = -1;
            long first_det[3] = { -1, -1, -1 };
            long leg_rej_s[3] = { 0, 0, 0 };
            for (i = 0; i < tr.n; i++) {
                if (tr.p[i].label) {
                    st->n_att++;
                    if (first_att < 0) first_att = (long)i;
                    for (k = 0; k < 3; k++) {
                        if (!res[k][i].acc) {
                            st->det[k]++;
                            if (first_det[k] < 0) first_det[k] = (long)i;
                        }
                    }
                    if (!res[2][i].acc) {
                        st->by_reason[res[2][i].reason]++;
                        if (res[2][i].reason == CS_R_ANOMALY) st->via_ml++;
                    }
                } else {
                    st->n_leg++;
                    for (k = 0; k < 3; k++) if (!res[k][i].acc) { st->leg_rej[k]++; leg_rej_s[k]++; }
                }
            }
            for (k = 0; k < 3; k++) {
                if (first_det[k] >= 0) {
                    st->sess_det[k]++;
                    st->ttd_sum[k] += (double)(tr.p[first_det[k]].arrive_ns - tr.p[first_att].arrive_ns) / 1e6;
                    st->ttd_n[k]++;
                }
                if (leg_rej_s[k]) st->sess_leg_rej[k]++;
            }
        }
        if (want_hazard) {
            exec = (uint8_t *)malloc(tr.n);
            memset(exec, 1, tr.n);
            if (hazard_run(&tr, exec, 0)) st->haz[0]++;                       /* unprotected */
            for (i = 0; i < tr.n; i++) exec[i] = res[1][i].acc;
            if (hazard_run(&tr, exec, 0)) st->haz[1]++;                       /* temporal rules */
            for (i = 0; i < tr.n; i++) exec[i] = res[2][i].acc;
            if (hazard_run(&tr, exec, 0)) st->haz[2]++;                       /* rules + ML */
            if (hazard_run(&tr, exec, 1)) st->haz[3]++;                       /* + defended actuator */
            free(exec);
        }
        for (k = 0; k < 3; k++) free(res[k]);
        cs_trace_free(&tr);
    }
}

static double pct(long a, long b) { return b ? 100.0 * (double)a / (double)b : 0.0; }

static const char *class_name(cs_family_t f)
{
    switch (cs_family_class(f)) {
    case 0: return "rules";
    case 1: return "model";
    default: return "out-of-scope";
    }
}

/* ---- commands ----------------------------------------------------------- */

static int cmd_featdump(int argc, char **argv)
{
    uint64_t a = 1000, b = 1399;
    int stride = 4, i;
    int jitter = 0;
    const char *outp = "feats.csv";
    FILE *f;
    long rows = 0;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--seeds") && i + 2 < argc) { a = strtoull(argv[i + 1], 0, 10); b = strtoull(argv[i + 2], 0, 10); i += 2; }
        else if (!strcmp(argv[i], "--scheduler-jitter")) jitter = 1;
        else if (!strcmp(argv[i], "--stride") && i + 1 < argc) stride = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) outp = argv[++i];
    }
    f = fopen(outp, "w");
    if (!f) { perror(outp); return 1; }
    for (i = 0; i < CS_NFEAT; i++) fprintf(f, "%s%s", cs_feat_names[i], i + 1 < CS_NFEAT ? "," : "\n");
    for (uint64_t seed = a; seed <= b; seed++) {
        cs_scn_t sc; cs_trace_t tr; cs_policy_t p; cs_policy_cfg_t cfg; size_t j; long cnt = 0;
        cs_scn_default(&sc, CS_FAM_NORMAL);
        if (cs_session_build(&sc, seed, KEY, &tr)) return 1;
        cs_policy_defaults(&cfg);
        cfg.rules = CS_RULES_ALL;
        cs_policy_init(&p, &cfg, KEY, NULL);
        p.collect_features = 1;
        cs_rng_t jr; cs_rng_seed(&jr, seed + 987654321ull);
        double extra = jitter ? cs_rng_range(&jr, 0.0, 8.0) : 0.0;
        uint64_t prev = 0;
        for (j = 0; j < tr.n; j++) {
            uint64_t arrival = tr.p[j].arrive_ns;
            if (jitter) {
                arrival += (uint64_t)(cs_rng_range(&jr, 0.0, extra) * 1e6);
                if (arrival <= prev) arrival = prev + 1000;
                prev = arrival;
            }
            cs_decision_t d = cs_policy_check(&p, tr.p[j].wire, CS_WIRE_LEN, arrival);
            if (d.verdict != CS_V_ACCEPT) { if (jitter) continue; fprintf(stderr, "normal traffic rejected (seed %llu)\n", (unsigned long long)seed); return 1; }
            if (p.last_x_valid && (cnt++ % stride) == 0) {
                for (i = 0; i < CS_NFEAT; i++) fprintf(f, "%.9g%s", p.last_x[i], i + 1 < CS_NFEAT ? "," : "\n");
                rows++;
            }
        }
        cs_trace_free(&tr);
    }
    fclose(f);
    fprintf(stderr, "featdump: %ld rows -> %s\n", rows, outp);
    return 0;
}

static int cmd_score(int argc, char **argv)
{
    const char *mp = NULL, *cp = NULL;
    cs_model_t m;
    char line[1024];
    FILE *f;
    int i;
    for (i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "--model") && i + 1 < argc) mp = argv[++i];
        else if (!strcmp(argv[i], "--csv") && i + 1 < argc) cp = argv[++i];
    }
    if (!mp || !cp || cs_model_load_file(mp, &m)) { fprintf(stderr, "need --model and --csv\n"); return 1; }
    f = fopen(cp, "r");
    if (!f) return 1;
    if (!fgets(line, sizeof line, f)) return 1;           /* header */
    while (fgets(line, sizeof line, f)) {
        double x[CS_NFEAT]; char *p = line; int k;
        for (k = 0; k < CS_NFEAT; k++) { x[k] = strtod(p, &p); if (*p == ',') p++; }
        printf("%.12g\n", cs_model_score(&m, x, NULL));
    }
    fclose(f);
    return 0;
}

static int load_model(int argc, char **argv, cs_model_t *store, const cs_model_t **out)
{
    int i;
    *out = cs_model_builtin();
    for (i = 0; i < argc; i++)
        if (!strcmp(argv[i], "--model") && i + 1 < argc) {
            if (cs_model_load_file(argv[i + 1], store)) { fprintf(stderr, "cannot load model %s\n", argv[i + 1]); return -1; }
            *out = store;
        }
    return 0;
}

static int argi(int argc, char **argv, const char *name, int def)
{
    int i;
    for (i = 0; i + 1 < argc; i++) if (!strcmp(argv[i], name)) return atoi(argv[i + 1]);
    return def;
}

static int cmd_eval(int argc, char **argv)
{
    cs_model_t store;
    const cs_model_t *m;
    int n = argi(argc, argv, "--n", 30), nn = argi(argc, argv, "--nnormal", 100), f, k;
    fstat_t st;
    long tot_att = 0;
    if (load_model(argc, argv, &store, &m)) return 1;
    if (!m) fprintf(stderr, "warning: no model, rules+ML column equals the rules column\n");

    printf("# ChronoShield evaluation (host simulation)\n\n");
    printf("- sessions per attack family: %d (25 s each, attack window 8-18 s), legitimate-only sessions: %d\n", n, nn);
    printf("- test seeds 5000+ (model trained on seeds 1000-1399, thresholds calibrated on 2000-2199; attacks never seen in training)\n");
    printf("- policy: max age 50 ms, sender validity 30 ms, rate cap 100/s, |v| <= 200 mm/s; normal operator rate 40-60 Hz\n");
    printf("- ML model: %s\n\n", m ? "one-class Mahalanobis, trained on normal traffic only" : "none");

    /* ---- false positives ---- */
    eval_family(CS_FAM_NORMAL, 0, nn, 5000, m, 1, &st);
    printf("## 1. False positives on legitimate traffic\n\n");
    printf("| configuration | legit packets | falsely rejected | per-packet rate | sessions with >=1 false reject |\n|---|---:|---:|---:|---:|\n");
    for (k = 0; k < 3; k++)
        printf("| %s | %ld | %ld | %.4f%% | %ld / %ld |\n", CFGS[k].name, st.n_leg, st.leg_rej[k],
               pct(st.leg_rej[k], st.n_leg), st.sess_leg_rej[k], st.sessions);
    printf("\nUnprotected actuator, legitimate traffic: %ld / %ld sessions with a hazard (must be 0).\n\n", st.haz[0], st.sessions);

    /* ---- detection ---- */
    printf("## 2. Detection by attack family (attack packets rejected, %%)\n\n");
    printf("| family | caught by | attack pkts | classic | temporal rules | rules + ML | via ML | sessions detected | legit collateral |\n");
    printf("|---|---|---:|---:|---:|---:|---:|---:|---:|\n");
    {
        static fstat_t all[CS_FAM__COUNT];
        for (f = 1; f < CS_FAM__COUNT; f++) {
            fprintf(stderr, "family %s\n", cs_family_name((cs_family_t)f));
            eval_family((cs_family_t)f, 0, n, 5000, m, 1, &all[f]);
            st = all[f];
            tot_att += st.n_att;
            printf("| %s | %s | %ld | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %ld / %ld | %.2f%% |\n",
                   cs_family_name((cs_family_t)f), class_name((cs_family_t)f), st.n_att,
                   pct(st.det[0], st.n_att), pct(st.det[1], st.n_att), pct(st.det[2], st.n_att),
                   pct(st.via_ml, st.n_att), st.sess_det[2], st.sessions,
                   pct(st.leg_rej[2], st.n_leg));
        }
        /* second pass for the ttd column (printed separately to keep the printf above simple) */
        printf("\nMean time from first attack packet to first rejection (rules + ML), ms:\n\n");
        printf("| family | classic | temporal rules | rules + ML |\n|---|---:|---:|---:|\n");
        for (f = 1; f < CS_FAM__COUNT; f++) {
            st = all[f];
            printf("| %s |", cs_family_name((cs_family_t)f));
            for (k = 0; k < 3; k++) {
                if (st.ttd_n[k]) printf(" %.1f (%ld/%ld sess) |", st.ttd_sum[k] / (double)st.ttd_n[k], st.sess_det[k], st.sessions);
                else printf(" not detected |");
            }
            printf("\n");
        }

        /* ---- hazards ---- */
        printf("\n## 3. Physical consequence: sessions in which the actuator suffers a hazard (%%)\n\n");
        printf("Hazards = over-speed, wall impact, tool energised while moving, reversal at speed.\n\n");
        printf("| family | unprotected actuator | + temporal rules | + rules + ML | + defended actuator (soft limits, dead-man, tool interlock) |\n|---|---:|---:|---:|---:|\n");
        for (f = 1; f < CS_FAM__COUNT; f++) {
            st = all[f];
            printf("| %s | %.0f%% | %.0f%% | %.0f%% | %.0f%% |\n", cs_family_name((cs_family_t)f),
                   pct(st.haz[0], st.sessions), pct(st.haz[1], st.sessions), pct(st.haz[2], st.sessions),
                   pct(st.haz[3], st.sessions));
        }

        /* ---- who caught what ---- */
        printf("\n## 4. Which rule rejected the attack packets (rules + ML)\n\n");
        printf("| family |");
        for (k = CS_R_MALFORMED; k <= CS_R_ANOMALY; k++) printf(" %s |", cs_reason_str((cs_reason_t)k));
        printf("\n|---|");
        for (k = CS_R_MALFORMED; k <= CS_R_ANOMALY; k++) printf("---:|");
        printf("\n");
        for (f = 1; f < CS_FAM__COUNT; f++) {
            st = all[f];
            printf("| %s |", cs_family_name((cs_family_t)f));
            for (k = CS_R_MALFORMED; k <= CS_R_ANOMALY; k++) printf(" %ld |", st.by_reason[k]);
            printf("\n");
        }
    }
    printf("\nTotal attack packets evaluated: %ld\n", tot_att);
    return 0;
}

static int cmd_sweep(int argc, char **argv)
{
    cs_model_t store;
    const cs_model_t *m;
    int n = argi(argc, argv, "--n", 20), i, k;
    static const struct { cs_family_t f; double v[12]; int nv; const char *title, *unit; } SW[] = {
        { CS_FAM_DRIP,       { 45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 95, 99 }, 12, "Drip below rate cap (cap = 100 cmd/s; legit operators run 40-60 Hz)", "cmd/s" },
        { CS_FAM_SLOW_DELAY, { 0.5, 1, 2, 3, 4, 6, 8, 12, 16, 20, 0, 0 },          10, "Slow delay inside the freshness window (legit latency 0.3-2 ms; deadline 30 ms)", "ms added" },
        { CS_FAM_JITTER,     { 2, 4, 6, 8, 10, 15, 20, 0, 0, 0, 0, 0 },            7, "Delivery jitter inside the freshness window", "ms max extra" },
    };
    if (load_model(argc, argv, &store, &m)) return 1;
    printf("# ChronoShield sensitivity sweeps (where the model stops seeing the attack)\n\n");
    for (i = 0; i < 3; i++) {
        int j;
        printf("## %s\n\n| severity (%s) | temporal rules only | rules + ML | sessions detected | mean time-to-detect (ms) | legit collateral |\n|---:|---:|---:|---:|---:|---:|\n",
               SW[i].title, SW[i].unit);
        for (j = 0; j < SW[i].nv; j++) {
            fstat_t st;
            eval_family(SW[i].f, SW[i].v[j], n, 5000, m, 0, &st);
            printf("| %g | %.1f%% | %.1f%% | %ld / %ld | %.0f | %.2f%% |\n", SW[i].v[j],
                   pct(st.det[1], st.n_att), pct(st.det[2], st.n_att), st.sess_det[2], st.sessions,
                   st.ttd_n[2] ? st.ttd_sum[2] / (double)st.ttd_n[2] : -1.0, pct(st.leg_rej[2], st.n_leg));
        }
        printf("\n");
    }
    (void)k;
    return 0;
}

static int cmp_d(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : (x > y);
}

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int cmd_bench(int argc, char **argv)
{
    cs_model_t store;
    const cs_model_t *m;
    int sessions = 60, s, k;
    size_t cap = 0, total = 0;
    cs_trace_t *trs;
    double overhead = 1e18;
    if (load_model(argc, argv, &store, &m)) return 1;
    trs = (cs_trace_t *)calloc((size_t)sessions, sizeof *trs);
    for (s = 0; s < sessions; s++) {
        cs_scn_t sc;
        cs_scn_default(&sc, CS_FAM_NORMAL);
        cs_session_build(&sc, 9000 + (uint64_t)s, KEY, &trs[s]);
        total += trs[s].n;
    }
    cap = total;
    {   /* timer overhead */
        int r;
        for (r = 0; r < 1000; r++) { double a = now_ns(), b = now_ns(); if (b - a < overhead) overhead = b - a; }
    }
    printf("# Policy latency per command (host x86-64, single thread; includes HMAC-SHA256 verification)\n\n");
    printf("%zu commands; measured timer overhead %.0f ns subtracted.\n\n", total, overhead);
    printf("| configuration | mean ns | p50 | p99 | p99.9 | max |\n|---|---:|---:|---:|---:|---:|\n");
    for (k = 0; k < 3; k++) {
        double *lat = (double *)malloc(cap * sizeof(double));
        size_t n = 0, i;
        double sum = 0;
        for (s = 0; s < sessions; s++) {
            cs_policy_t p; cs_policy_cfg_t cfg;
            cs_policy_defaults(&cfg);
            cfg.rules = CFGS[k].rules;
            cs_policy_init(&p, &cfg, KEY, CFGS[k].ml ? m : NULL);
            for (i = 0; i < trs[s].n; i++) {
                double a = now_ns(), b;
                cs_decision_t d = cs_policy_check(&p, trs[s].p[i].wire, CS_WIRE_LEN, trs[s].p[i].arrive_ns);
                b = now_ns();
                (void)d;
                lat[n] = b - a - overhead;
                if (lat[n] < 0) lat[n] = 0;
                sum += lat[n];
                n++;
            }
        }
        qsort(lat, n, sizeof(double), cmp_d);
        printf("| %s | %.0f | %.0f | %.0f | %.0f | %.0f |\n", CFGS[k].name, sum / (double)n,
               lat[n / 2], lat[(size_t)((double)n * 0.99)], lat[(size_t)((double)n * 0.999)], lat[n - 1]);
        free(lat);
    }
    printf("\nThe per-command budget at the normal 50 Hz rate is 20 ms = 20,000,000 ns.\n");
    for (s = 0; s < sessions; s++) cs_trace_free(&trs[s]);
    free(trs);
    return 0;
}

int main(int argc, char **argv)
{
    memset(KEY, 0x43, sizeof KEY);
    if (argc < 2) {
        fprintf(stderr, "usage: cs_sim featdump|score|eval|sweep|bench [options]\n");
        return 2;
    }
    if (!strcmp(argv[1], "featdump")) return cmd_featdump(argc - 2, argv + 2);
    if (!strcmp(argv[1], "score"))    return cmd_score(argc - 2, argv + 2);
    if (!strcmp(argv[1], "eval"))     return cmd_eval(argc - 2, argv + 2);
    if (!strcmp(argv[1], "sweep"))    return cmd_sweep(argc - 2, argv + 2);
    if (!strcmp(argv[1], "bench"))    return cmd_bench(argc - 2, argv + 2);
    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
