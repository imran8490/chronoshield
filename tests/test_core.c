#include "cs_heartbeat.h"
/* ChronoShield - unit tests for the portable core.  Exit code 0 = all pass. */
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cs_sha256.h"
#include "cs_proto.h"
#include "cs_policy.h"
#include "cs_features.h"
#include "cs_model.h"
#include "cs_clockguard.h"
#include "cs_actuator.h"
#include "cs_counterfactual.h"
#include "cs_evt.h"
#include "cs_traffic.h"

static int g_fail, g_pass;
#define CHECK(cond) do { if (cond) g_pass++; else { g_fail++; \
    printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define SECTION(name) printf("[%s]\n", name)

#define MS 1000000ull
static uint8_t KEY[32];

static void hexcmp(const uint8_t *got, const char *want_hex, size_t n, int line)
{
    char h[129];
    cs_hex_encode(got, n, h);
    if (strcmp(h, want_hex) == 0) g_pass++;
    else { g_fail++; printf("  FAIL line %d: got %s want %s\n", line, h, want_hex); }
}

/* ---------------------------------------------------------------- crypto */
static void test_crypto(void)
{
    uint8_t out[32], k[20], k2[131];
    SECTION("sha256 / hmac");
    cs_sha256("abc", 3, out);
    hexcmp(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32, __LINE__);
    cs_sha256("", 0, out);
    hexcmp(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 32, __LINE__);
    {   /* multi-block + incremental equals one-shot */
        uint8_t buf[1000], a[32], b[32]; cs_sha256_t c; size_t i;
        for (i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)(i * 7 + 3);
        cs_sha256(buf, sizeof buf, a);
        cs_sha256_init(&c);
        for (i = 0; i < sizeof buf; i += 37) cs_sha256_update(&c, buf + i, (sizeof buf - i < 37) ? sizeof buf - i : 37);
        cs_sha256_final(&c, b);
        CHECK(memcmp(a, b, 32) == 0);
    }
    memset(k, 0x0b, 20);                                   /* RFC 4231 case 1 */
    cs_hmac_sha256(k, 20, "Hi There", 8, out);
    hexcmp(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32, __LINE__);
    cs_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);   /* case 2 */
    hexcmp(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32, __LINE__);
    memset(k2, 0xaa, 131);                                 /* case 6: key longer than block */
    cs_hmac_sha256(k2, 131, "Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
    hexcmp(out, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32, __LINE__);
    CHECK(cs_ct_equal((const uint8_t *)"abcd", (const uint8_t *)"abcd", 4));
    CHECK(!cs_ct_equal((const uint8_t *)"abcd", (const uint8_t *)"abce", 4));
}

/* ----------------------------------------------------------------- wire */
static cs_cmd_t mk(int cmd, int32_t param, uint32_t seq, uint64_t ts, uint64_t validity)
{
    cs_cmd_t c; c.cmd = (uint8_t)cmd; c.param = param; c.seq = seq; c.ts_ns = ts; c.deadline_ns = ts + validity;
    return c;
}

static void test_wire(void)
{
    cs_cmd_t c = mk(CS_CMD_SET_VEL, -123, 77, 1000000000ull, 30 * MS), d;
    uint8_t w[CS_WIRE_LEN];
    SECTION("wire format");
    cs_wire_encode(&c, KEY, w);
    CHECK(cs_wire_parse(w, CS_WIRE_LEN, &d) == CS_R_OK);
    CHECK(d.cmd == CS_CMD_SET_VEL && d.param == -123 && d.seq == 77 && d.ts_ns == c.ts_ns && d.deadline_ns == c.deadline_ns);
    CHECK(cs_wire_mac_ok(w, KEY));
    w[12] ^= 1;                                           /* tamper with param */
    CHECK(!cs_wire_mac_ok(w, KEY));
    w[12] ^= 1;
    w[CS_BODY_LEN + 5] ^= 0x40;                           /* tamper with MAC */
    CHECK(!cs_wire_mac_ok(w, KEY));
    w[CS_BODY_LEN + 5] ^= 0x40;
    CHECK(cs_wire_parse(w, CS_WIRE_LEN - 1, &d) == CS_R_MALFORMED);
    w[0] ^= 1; CHECK(cs_wire_parse(w, CS_WIRE_LEN, &d) == CS_R_MALFORMED); w[0] ^= 1;
    w[5] = 0;  CHECK(cs_wire_parse(w, CS_WIRE_LEN, &d) == CS_R_MALFORMED);
    w[5] = 99; CHECK(cs_wire_parse(w, CS_WIRE_LEN, &d) == CS_R_MALFORMED);
}

/* --------------------------------------------------------------- policy */
static cs_policy_t P;
static void pol_reset(uint32_t rules)
{
    cs_policy_cfg_t cfg;
    cs_policy_defaults(&cfg);
    cfg.rules = rules;
    cs_policy_init(&P, &cfg, KEY, NULL);
}
static cs_decision_t send_at(int cmd, int32_t param, uint32_t seq, uint64_t ts, uint64_t now, uint64_t validity)
{
    cs_cmd_t c = mk(cmd, param, seq, ts, validity);
    uint8_t w[CS_WIRE_LEN];
    cs_wire_encode(&c, KEY, w);
    return cs_policy_check(&P, w, CS_WIRE_LEN, now);
}
#define T0 10000000000ull

static void test_policy_rules(void)
{
    cs_decision_t d;
    uint8_t w[CS_WIRE_LEN];
    cs_cmd_t c;
    SECTION("policy: temporal rules");

    pol_reset(CS_RULES_TEMPORAL);
    d = send_at(CS_CMD_ENABLE, 0, 1, T0, T0 + 1 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT && d.reason == CS_R_OK);
    d = send_at(CS_CMD_SET_VEL, 100, 2, T0 + 20 * MS, T0 + 21 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);

    /* replay: exact duplicate, then older seq */
    d = send_at(CS_CMD_SET_VEL, 100, 2, T0 + 20 * MS, T0 + 22 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_REJECT && d.reason == CS_R_REPLAY);
    d = send_at(CS_CMD_SET_VEL, 100, 1, T0 + 22 * MS, T0 + 23 * MS, 30 * MS);
    CHECK(d.reason == CS_R_REPLAY);

    /* seq gap is rejected AND not consumed (availability: attacker cannot poison the counter) */
    d = send_at(CS_CMD_SET_VEL, 100, 5000, T0 + 40 * MS, T0 + 41 * MS, 30 * MS);
    CHECK(d.reason == CS_R_SEQ_GAP);
    d = send_at(CS_CMD_SET_VEL, 100, 3, T0 + 40 * MS, T0 + 41 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);

    /* future timestamp */
    d = send_at(CS_CMD_SET_VEL, 100, 4, T0 + 100 * MS, T0 + 60 * MS, 30 * MS);
    CHECK(d.reason == CS_R_CLOCK_SKEW);
    /* within tolerance is fine */
    d = send_at(CS_CMD_SET_VEL, 100, 5, T0 + 64 * MS, T0 + 61 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);

    /* stale (age > 50 ms) */
    d = send_at(CS_CMD_SET_VEL, 100, 6, T0 + 100 * MS, T0 + 170 * MS, 100 * MS);
    CHECK(d.reason == CS_R_STALE);
    /* deadline passed but not stale: age 35 ms, validity 30 ms */
    d = send_at(CS_CMD_SET_VEL, 100, 7, T0 + 200 * MS, T0 + 235 * MS, 30 * MS);
    CHECK(d.reason == CS_R_DEADLINE);
    /* bad window: validity too long / zero */
    d = send_at(CS_CMD_SET_VEL, 100, 8, T0 + 300 * MS, T0 + 301 * MS, 500 * MS);
    CHECK(d.reason == CS_R_BAD_WINDOW);
    {
        cs_cmd_t z = mk(CS_CMD_SET_VEL, 100, 9, T0 + 320 * MS, 0);
        uint8_t zw[CS_WIRE_LEN];
        z.deadline_ns = z.ts_ns;                                    /* deadline == ts */
        cs_wire_encode(&z, KEY, zw);
        d = cs_policy_check(&P, zw, CS_WIRE_LEN, T0 + 321 * MS);
        CHECK(d.reason == CS_R_BAD_WINDOW);
    }

    /* range */
    d = send_at(CS_CMD_SET_VEL, 201, 10, T0 + 400 * MS, T0 + 401 * MS, 30 * MS);
    CHECK(d.reason == CS_R_RANGE);
    d = send_at(CS_CMD_SET_VEL, -201, 11, T0 + 420 * MS, T0 + 421 * MS, 30 * MS);
    CHECK(d.reason == CS_R_RANGE);
    d = send_at(CS_CMD_STOP, 5, 12, T0 + 440 * MS, T0 + 441 * MS, 30 * MS);   /* param on non-velocity cmd */
    CHECK(d.reason == CS_R_RANGE);

    /* auth / malformed */
    c = mk(CS_CMD_SET_VEL, 10, 20, T0 + 500 * MS, 30 * MS);
    cs_wire_encode(&c, KEY, w);
    w[40] ^= 0xff;
    d = cs_policy_check(&P, w, CS_WIRE_LEN, T0 + 501 * MS);
    CHECK(d.reason == CS_R_AUTH);
    d = cs_policy_check(&P, w, 10, T0 + 501 * MS);
    CHECK(d.reason == CS_R_MALFORMED);
}

static void test_policy_sequence(void)
{
    cs_decision_t d;
    uint64_t t = T0;
    uint32_t s = 1;
    SECTION("policy: unsafe command order");
    pol_reset(CS_RULES_TEMPORAL);
#define SND(cmd, par) (t += 20 * MS, send_at(cmd, par, s++, t, t + 1 * MS, 30 * MS))
    d = SND(CS_CMD_SET_VEL, 50);   CHECK(d.reason == CS_R_SEQUENCE);   /* before ENABLE */
    d = SND(CS_CMD_TOOL_ON, 0);    CHECK(d.reason == CS_R_SEQUENCE);   /* before ENABLE */
    d = SND(CS_CMD_ENABLE, 0);     CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_SET_VEL, 100);  CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_TOOL_ON, 0);    CHECK(d.reason == CS_R_SEQUENCE);   /* tool while moving */
    d = SND(CS_CMD_SET_VEL, -100); CHECK(d.reason == CS_R_SEQUENCE);   /* reversal w/o STOP */
    d = SND(CS_CMD_SET_VEL, 150);  CHECK(d.verdict == CS_V_ACCEPT);    /* same direction ok */
    d = SND(CS_CMD_STOP, 0);       CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_SET_VEL, -100); CHECK(d.verdict == CS_V_ACCEPT);    /* reversal after STOP ok */
    d = SND(CS_CMD_STOP, 0);       CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_TOOL_ON, 0);    CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_SET_VEL, 30);   CHECK(d.reason == CS_R_SEQUENCE);   /* move with tool on */
    d = SND(CS_CMD_SET_VEL, 0);    CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_TOOL_OFF, 0);   CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_DISABLE, 0);    CHECK(d.verdict == CS_V_ACCEPT);
    d = SND(CS_CMD_SET_VEL, 10);   CHECK(d.reason == CS_R_SEQUENCE);   /* after DISABLE */
    d = SND(CS_CMD_ENABLE, 0);     CHECK(d.verdict == CS_V_ACCEPT);    /* re-arm */
#undef SND
}

static void test_policy_burst_late_restart(void)
{
    cs_decision_t d;
    int i, acc = 0, rej = 0;
    uint64_t t = T0;
    SECTION("policy: burst, late safe-direction, restart replay, fail-safe");

    pol_reset(CS_RULES_TEMPORAL);
    send_at(CS_CMD_ENABLE, 0, 1, t, t + 1 * MS, 30 * MS);
    for (i = 0; i < 300; i++) {                                 /* 1 kHz flood */
        t += 1 * MS;
        d = send_at(CS_CMD_SET_VEL, 10, 2 + i, t, t + 100000, 30 * MS);
        if (d.verdict == CS_V_ACCEPT) acc++; else { rej++; CHECK(d.reason == CS_R_BURST); }
    }
    CHECK(acc <= 100 && rej >= 190);                            /* cap = 100 / s */
    /* after quiet period traffic is accepted again */
    t += 1500 * MS;
    d = send_at(CS_CMD_SET_VEL, 10, 302, t, t + 100000, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);
    /* controller restart with a time-derived sequence: only ENABLE may resync forward past the gap */
    t += 20 * MS;
    d = send_at(CS_CMD_SET_VEL, 10, 900000, t, t + 100000, 30 * MS);
    CHECK(d.reason == CS_R_SEQ_GAP);
    d = send_at(CS_CMD_ENABLE, 0, 900000, t, t + 100000, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);
    t += 20 * MS;
    d = send_at(CS_CMD_SET_VEL, 10, 900001, t, t + 100000, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);
    d = send_at(CS_CMD_ENABLE, 0, 5, t + 20 * MS, t + 20 * MS + 100000, 30 * MS);   /* going backwards is never ok */
    CHECK(d.reason == CS_R_REPLAY);

    /* a LATE stop is better than no stop: accepted (LATE_SAFE); a late SET_VEL is not */
    pol_reset(CS_RULES_TEMPORAL);
    send_at(CS_CMD_ENABLE, 0, 1, T0, T0 + 1 * MS, 30 * MS);
    send_at(CS_CMD_SET_VEL, 100, 2, T0 + 20 * MS, T0 + 21 * MS, 30 * MS);
    d = send_at(CS_CMD_STOP, 0, 3, T0 + 40 * MS, T0 + 240 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT && d.reason == CS_R_LATE_SAFE);
    d = send_at(CS_CMD_SET_VEL, 100, 4, T0 + 60 * MS, T0 + 260 * MS, 30 * MS);
    CHECK(d.reason == CS_R_STALE);
    /* ...but a future-stamped STOP is still suspicious */
    d = send_at(CS_CMD_STOP, 0, 5, T0 + 900 * MS, T0 + 300 * MS, 30 * MS);
    CHECK(d.reason == CS_R_CLOCK_SKEW);

    /* gateway restart: sequence memory is lost, but freshness still kills captured packets */
    {
        cs_cmd_t c = mk(CS_CMD_ENABLE, 0, 50, T0, 30 * MS);
        uint8_t w[CS_WIRE_LEN];
        cs_wire_encode(&c, KEY, w);
        pol_reset(CS_RULES_TEMPORAL);                            /* "restart" */
        d = cs_policy_check(&P, w, CS_WIRE_LEN, T0 + 3000 * MS);  /* attacker replays 3 s later */
        CHECK(d.reason == CS_R_STALE);
    }

    /* fail-safe: clock guard fault => reject everything */
    pol_reset(CS_RULES_TEMPORAL);
    cs_policy_set_failsafe(&P, 1);
    d = send_at(CS_CMD_STOP, 0, 1, T0, T0 + 1 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_REJECT && d.reason == CS_R_TIME_FAULT);
    cs_policy_set_failsafe(&P, 0);
    d = send_at(CS_CMD_STOP, 0, 2, T0, T0 + 1 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);

    /* baseline "authenticated channel" accepts stale/deadline/sequence abuse: temporal rules are what add safety */
    pol_reset(CS_RULES_CLASSIC);
    d = send_at(CS_CMD_SET_VEL, 100, 1, T0, T0 + 500 * MS, 30 * MS);
    CHECK(d.verdict == CS_V_ACCEPT);
}

/* ------------------------------------------------------ model-in-the-loop */
static void test_model(void)
{
    cs_model_t m;
    double x[CS_NFEAT], s;
    int i, top = -1;
    cs_policy_cfg_t cfg;
    cs_policy_t p;
    cs_decision_t d;
    uint64_t t = T0;
    SECTION("behavioural model hooks");
    memset(&m, 0, sizeof m);
    m.dim = CS_NFEAT;
    m.scale[0] = m.scale[1] = 1.0;
    for (i = 0; i < CS_NFEAT; i++) { m.mean[i] = 1.0; m.prec[i][i] = 4.0; x[i] = 1.0; }
    x[3] = 2.0;                                   /* d = 1 on feature 3 -> q = 4, / 4 features = 1.0 */
    s = cs_model_score(&m, x, &top);
    CHECK(fabs(s - 1.0) < 1e-12 && top == 3);
    x[3] = 1.0; x[6] = 3.0;                       /* motion group: d = 2 -> q = 16 / 4 = 4, scale 2 -> 2.0 */
    m.scale[1] = 2.0;
    s = cs_model_score(&m, x, &top);
    CHECK(fabs(s - 2.0) < 1e-12 && top == 6);
    x[6] = 1.0;

    /* ML may reject normal commands but never a safe-direction command, and can be absent */
    cs_policy_defaults(&cfg);
    cfg.rules = CS_RULES_ALL;
    cfg.commission_windows = 3;
    m.flag_thr = 1e-9; m.reject_thr = 1e-9;       /* everything is "anomalous" */
    m.mean[5] = 1000.0;
    cs_policy_init(&p, &cfg, KEY, &m);
    for (i = 0; i < 30; i++) {
        cs_cmd_t c = mk(i == 0 ? CS_CMD_ENABLE : CS_CMD_SET_VEL, i == 0 ? 0 : 10, 1 + i, t, 30 * MS);
        uint8_t w[CS_WIRE_LEN];
        t += 20 * MS;
        cs_wire_encode(&c, KEY, w);
        d = cs_policy_check(&p, w, CS_WIRE_LEN, t + 500000);
    }
    CHECK(d.verdict == CS_V_REJECT && d.reason == CS_R_ANOMALY);
    {
        cs_cmd_t c = mk(CS_CMD_STOP, 0, 31, t, 30 * MS);
        uint8_t w[CS_WIRE_LEN];
        cs_wire_encode(&c, KEY, w);
        d = cs_policy_check(&p, w, CS_WIRE_LEN, t + 500000);
        CHECK(d.verdict == CS_V_ACCEPT && d.reason == CS_R_FLAGGED);   /* flagged, never blocked */
    }
    /* same stream with the model removed: rules alone decide, identical safety behaviour */
    cs_policy_init(&p, &cfg, KEY, NULL);
    {
        cs_cmd_t c = mk(CS_CMD_ENABLE, 0, 1, t, 30 * MS);
        uint8_t w[CS_WIRE_LEN];
        cs_wire_encode(&c, KEY, w);
        d = cs_policy_check(&p, w, CS_WIRE_LEN, t + 500000);
        CHECK(d.verdict == CS_V_ACCEPT && d.score == 0.0);
    }
}

/* ----------------------------------------------------------- clock guard */
static void test_clockguard(void)
{
    cs_clockguard_t g;
    uint64_t a = 1000000000ull, b = 5000000000ull;
    int i;
    SECTION("clock guard");
    cs_cg_init(&g, 2 * MS, 20000, 5);
    for (i = 0; i < 50; i++) { a += 10 * MS; b += 10 * MS + (i & 1 ? 1000 : 0); CHECK(!cs_cg_sample(&g, a, b)); }
    a += 10 * MS; b += 10 * MS + 500 * MS;                        /* source B jumps +500 ms */
    CHECK(cs_cg_sample(&g, a, b) == 1);
    for (i = 0; i < 4; i++) { a += 10 * MS; b += 10 * MS; CHECK(cs_cg_sample(&g, a, b) == 1); }   /* recovering */
    a += 10 * MS; b += 10 * MS;
    CHECK(cs_cg_sample(&g, a, b) == 0);                           /* recovered after 5 clean samples */
    a -= 5 * MS; b += 10 * MS;                                    /* A steps backwards */
    CHECK(cs_cg_sample(&g, a, b) == 1);
    CHECK(g.faults == 2);
}

/* ---------------------------------------------------------------- actuator */
static void test_actuator(void)
{
    cs_act_cfg_t cfg;
    cs_act_t a;
    cs_hz_t hz;
    double t;
    SECTION("actuator physics, guard, safe state");
    cs_act_cfg_default(&cfg);

    /* acceleration limit respected */
    cs_act_init(&a, 500); cs_hz_init(&hz);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, &hz);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 100, 1, 1, &hz);
    for (t = 0; t < 0.1; t += 0.005) cs_act_step(&a, &cfg, 0.005, 1, &hz);
    CHECK(a.vel > 30 && a.vel < 45);                             /* ~400 mm/s^2 * 0.1 s = 40 */

    /* guard rejects SET_VEL before ENABLE, tool while moving */
    cs_act_init(&a, 500);
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 50, 1, 1, NULL) == CS_R_SEQUENCE);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, NULL);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 50, 1, 1, NULL);
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_TOOL_ON, 0, 1, 1, NULL) == CS_R_SEQUENCE);

    /* naive executor hits the wall; defended one stops at the soft limit */
    cs_act_init(&a, 900); cs_hz_init(&hz);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 200, 0, 0, &hz);
    for (t = 0; t < 3.0; t += 0.005) cs_act_step(&a, &cfg, 0.005, 0, &hz);
    CHECK((hz.mask & CS_HZ_WALL) && hz.wall_events >= 1 && hz.wall_speed > 150);
    cs_act_init(&a, 900); cs_hz_init(&hz);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, &hz);
    for (t = 0; t < 6.0; t += 0.005) {
        if (((int)(t * 1000)) % 50 == 0) cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 200, 1, 1, &hz);   /* 20 Hz refresh */
        cs_act_step(&a, &cfg, 0.005, 1, &hz);
    }
    CHECK(!(hz.mask & CS_HZ_WALL) && a.pos <= cfg.soft_max + 1.0 && a.pos > 900 && a.guard_clamps > 0);

    /* naive: tool energised while moving, reversal at speed */
    cs_act_init(&a, 500); cs_hz_init(&hz);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 150, 0, 0, &hz);
    for (t = 0; t < 0.6; t += 0.005) cs_act_step(&a, &cfg, 0.005, 0, &hz);
    cs_act_apply(&a, &cfg, CS_CMD_TOOL_ON, 0, 0, 0, &hz);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, -150, 0, 0, &hz);
    for (t = 0; t < 0.2; t += 0.005) cs_act_step(&a, &cfg, 0.005, 0, &hz);
    CHECK((hz.mask & CS_HZ_TOOL_MOTION) && (hz.mask & CS_HZ_REVERSAL));

    /* tool interlock on MEASURED speed + dead-man timeout */
    cs_act_init(&a, 500);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, NULL);
    for (t = 0; t < 0.6; t += 0.005) {
        if (((int)(t * 1000)) % 50 == 0) cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 150, 1, 1, NULL);
        cs_act_step(&a, &cfg, 0.005, 1, NULL);
    }
    cs_act_apply(&a, &cfg, CS_CMD_STOP, 0, 1, 1, NULL);
    cs_act_step(&a, &cfg, 0.005, 1, NULL);
    CHECK(a.vel > 100);                                           /* commanded stop, still coasting */
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_TOOL_ON, 0, 1, 1, NULL) == CS_R_SEQUENCE);   /* gateway cannot know this */
    cs_act_init(&a, 500);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, NULL);
    cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 150, 1, 1, NULL);
    for (t = 0; t < 0.2; t += 0.005) cs_act_step(&a, &cfg, 0.005, 1, NULL);
    CHECK(a.vel > 50 && a.deadman_stops == 0);
    for (t = 0; t < 0.4; t += 0.005) cs_act_step(&a, &cfg, 0.005, 1, NULL);   /* no commands for 0.6 s total */
    CHECK(a.deadman_stops == 1 && a.vel_cmd == 0.0);

    /* safe state: brakes from 200 mm/s within 0.3 s, latches, refuses motion, re-arm needs healthy watchdog */
    cs_act_init(&a, 500);
    cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, NULL);
    for (t = 0; t < 1.0; t += 0.005) {
        if (((int)(t * 1000)) % 100 == 0) cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 200, 1, 1, NULL);   /* 10 Hz refresh */
        cs_act_step(&a, &cfg, 0.005, 1, NULL);
    }
    CHECK(a.vel > 190);
    cs_act_trip(&a);
    for (t = 0; t < 0.3; t += 0.005) cs_act_step(&a, &cfg, 0.005, 1, NULL);
    CHECK(fabs(a.vel) < 1e-9 && a.safe && !a.enabled && !a.tool_on);
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, 50, 1, 1, NULL) == CS_R_SAFE_LATCHED);
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 0, NULL) == CS_R_SAFE_LATCHED);   /* wd not healthy */
    CHECK(cs_act_apply(&a, &cfg, CS_CMD_ENABLE, 0, 1, 1, NULL) == CS_R_OK && !a.safe);
}

static void test_watchdog(void)
{
    cs_wd_t w;
    uint64_t now = 1000 * MS;
    uint32_t gw;
    int i, tripped = 0;
    SECTION("authenticated heartbeat");
    { uint8_t b[CS_HB_LEN], key[32]={0}, wrong[32]={1}; uint64_t stamp=0;
      cs_hb_encode(b, now, key);
      CHECK(cs_hb_check(b, now, 0, key, &stamp) && stamp==now);
      CHECK(!cs_hb_check(b, now, stamp, key, &stamp));
      CHECK(!cs_hb_check(b, now+6*MS, 0, key, &stamp));
      CHECK(!cs_hb_check(b, now-6*MS, 0, key, &stamp));
      CHECK(!cs_hb_check(b, now, 0, wrong, &stamp));
      b[9]^=1; CHECK(!cs_hb_check(b, now, 0, key, &stamp));
      cs_wd_init(&w,100*MS,5000,3);
      CHECK(cs_wd_heartbeat(&w,now,(uint32_t)(now/1000)));
      CHECK(cs_wd_heartbeat(&w,now+200*MS,(uint32_t)((now+200*MS)/1000)));
      CHECK(w.good_streak==1 && !w.healthy);
      CHECK(!cs_wd_heartbeat(&w,now,(uint32_t)(now/1000)+0x80000000u));
    }
    SECTION("watchdog");
    cs_wd_init(&w, 100 * MS, 20000, 3);
    CHECK(!w.healthy && w.tripped);                               /* fail-safe default */
    for (i = 0; i < 3; i++) { now += 10 * MS; gw = (uint32_t)(now / 1000); CHECK(cs_wd_heartbeat(&w, now, gw)); }
    CHECK(w.healthy && !w.tripped);
    /* frozen heartbeat counter does not count as liveness */
    now += 10 * MS;
    CHECK(!cs_wd_heartbeat(&w, now, gw));
    /* silence: trips between 100 and 110 ms after the last good heartbeat */
    {
        uint64_t last = w.last_hb_ns;
        for (now = last; now < last + 200 * MS; now += 1 * MS)
            if (cs_wd_poll(&w, now)) { tripped = 1; CHECK(now - last > 100 * MS && now - last <= 101 * MS); break; }
        CHECK(tripped && w.tripped && !w.healthy && w.trips == 1);
    }
    /* heartbeat with a clock that disagrees with ours (gateway clock tampering): refused */
    now += 10 * MS;
    CHECK(!cs_wd_heartbeat(&w, now, (uint32_t)(now / 1000) + 500000));
    CHECK(w.bad_skew == 1 && !w.healthy);
    /* gateway restart: time-based counter still advances => recovers after rearm_need good beats */
    for (i = 0; i < 3; i++) { now += 10 * MS; CHECK(cs_wd_heartbeat(&w, now, (uint32_t)(now / 1000))); }
    CHECK(w.healthy);
}

/* -------------------------------------------------------------- TimeWitness */
static void test_twlog(void)
{
    cs_tw_t w;
    uint8_t lkey[32], evb[CS_EVT_LEN], *buf;
    cs_evt_t e, f;
    cs_tw_verify_t v;
    size_t n = 200, i, len;
    SECTION("TimeWitness hash chain");
    memset(lkey, 0x5a, 32);
    cs_tw_init(&w, lkey);
    buf = (uint8_t *)malloc(n * CS_TWREC_LEN);
    for (i = 0; i < n; i++) {
        memset(&e, 0, sizeof e);
        e.src = CS_SRC_GATEWAY; e.type = CS_EV_DECISION; e.verdict = i & 1; e.reason = (uint8_t)(i % CS_R__COUNT);
        e.seq = (uint32_t)i; e.t_ns = 1000 + i; e.age_ns = -(int64_t)i; e.score = 1.5f * (float)i;
        e.param = -(int32_t)i; e.pos_um = 12345; e.x0 = 7; e.dropped = 3;
        cs_evt_pack(&e, evb);
        cs_tw_seal(&w, evb, buf + i * CS_TWREC_LEN);
    }
    len = n * CS_TWREC_LEN;
    CHECK(cs_tw_verify(lkey, buf, len, &v) && v.records == n);

    cs_evt_unpack(buf + 8 + 7 * CS_TWREC_LEN, &f);                /* pack/unpack round trip */
    CHECK(f.seq == 7 && f.age_ns == -7 && f.param == -7 && f.score == 10.5f && f.pos_um == 12345 && f.dropped == 3);

    buf[50 * CS_TWREC_LEN + 20] ^= 1;                              /* modify */
    CHECK(!cs_tw_verify(lkey, buf, len, &v) && v.bad_index == 50);
    buf[50 * CS_TWREC_LEN + 20] ^= 1;
    CHECK(cs_tw_verify(lkey, buf, len, &v));

    {   /* delete a record in the middle */
        uint8_t *b2 = (uint8_t *)malloc(len);
        memcpy(b2, buf, 80 * CS_TWREC_LEN);
        memcpy(b2 + 80 * CS_TWREC_LEN, buf + 81 * CS_TWREC_LEN, (n - 81) * CS_TWREC_LEN);
        CHECK(!cs_tw_verify(lkey, b2, len - CS_TWREC_LEN, &v) && v.bad_index == 80);
        free(b2);
    }
    {   /* swap two records */
        uint8_t tmp[CS_TWREC_LEN];
        memcpy(tmp, buf + 10 * CS_TWREC_LEN, CS_TWREC_LEN);
        memcpy(buf + 10 * CS_TWREC_LEN, buf + 11 * CS_TWREC_LEN, CS_TWREC_LEN);
        memcpy(buf + 11 * CS_TWREC_LEN, tmp, CS_TWREC_LEN);
        CHECK(!cs_tw_verify(lkey, buf, len, &v) && v.bad_index == 10);
        memcpy(tmp, buf + 10 * CS_TWREC_LEN, CS_TWREC_LEN);
        memcpy(buf + 10 * CS_TWREC_LEN, buf + 11 * CS_TWREC_LEN, CS_TWREC_LEN);
        memcpy(buf + 11 * CS_TWREC_LEN, tmp, CS_TWREC_LEN);
    }
    CHECK(!cs_tw_verify(lkey, buf, len - 17, &v) && v.bad_index == n - 1);   /* torn tail */
    {   uint8_t wrong[32]; memset(wrong, 1, 32);
        CHECK(!cs_tw_verify(wrong, buf, len, &v) && v.bad_index == 0); }       /* wrong key */
    /* clean truncation at a record boundary is only detectable against a known anchor */
    {
        cs_tw_verify_t full, cut;
        cs_tw_verify(lkey, buf, len, &full);
        CHECK(cs_tw_verify(lkey, buf, len - CS_TWREC_LEN, &cut));
        CHECK(memcmp(full.head, cut.head, 32) != 0);              /* anchor mismatch reveals it */
    }
    free(buf);
}

/* ------------------------------------------------------------------- ring */
static cs_ring_t *g_ring;
static void *producer(void *arg)
{
    uint8_t rec[CS_EVT_LEN];
    uint32_t i;
    (void)arg;
    for (i = 0; i < 200000; i++) {
        memset(rec, 0, sizeof rec);
        cs_put_u32(rec, i);
        while (cs_ring_push(g_ring, rec) != 0) { cs_ring_take_dropped(g_ring); }   /* retry; drops are counted */
    }
    return NULL;
}
static void test_ring(void)
{
    uint8_t rec[CS_EVT_LEN];
    cs_ring_t *r = (cs_ring_t *)malloc(cs_ring_bytes(8));
    uint32_t i;
    pthread_t th;
    uint32_t expect = 0;
    SECTION("lock-free ring");
    cs_ring_init(r, 8);
    CHECK(cs_ring_valid(r));
    CHECK(cs_ring_pop(r, rec) == 0);
    memset(rec, 0, sizeof rec);
    for (i = 0; i < 8; i++) { cs_put_u32(rec, i); CHECK(cs_ring_push(r, rec) == 0); }
    CHECK(cs_ring_push(r, rec) == -1);                             /* full: dropped, never blocks */
    CHECK(cs_ring_take_dropped(r) == 1 && cs_ring_take_dropped(r) == 0);
    for (i = 0; i < 8; i++) { CHECK(cs_ring_pop(r, rec) == 1 && cs_get_u32(rec) == i); }
    CHECK(cs_ring_pop(r, rec) == 0);
    free(r);

    g_ring = (cs_ring_t *)malloc(cs_ring_bytes(64));
    cs_ring_init(g_ring, 64);
    pthread_create(&th, NULL, producer, NULL);
    while (expect < 200000) {
        if (cs_ring_pop(g_ring, rec)) {
            if (cs_get_u32(rec) != expect) { CHECK(0); break; }
            expect++;
        }
    }
    pthread_join(th, NULL);
    CHECK(expect == 200000);                                       /* in order, no loss, no duplication */
    free(g_ring);
}

/* --------------------------------------------------------- counterfactual */
static void test_counterfactual(void)
{
    cs_cf_state_t s;
    cs_cf_result_t r;
    SECTION("counterfactual replay");
    memset(&s, 0, sizeof s);
    s.pos_mm = 700; s.enabled = 1;
    cs_cf_run(&s, CS_CMD_SET_VEL, 500, 3.0, &r);                   /* out-of-range command */
    CHECK((r.caused & CS_HZ_OVERSPEED) && r.with_cmd.peak_speed > 250 && r.baseline.mask == 0);
    cs_cf_run(&s, CS_CMD_SET_VEL, 200, 3.0, &r);                   /* valid-looking drive into the wall */
    CHECK((r.caused & CS_HZ_WALL) && r.with_cmd.wall_t_s > 1.0 && r.with_cmd.wall_t_s < 2.5);
    s.vel_mm_s = 150; s.vel_cmd_mm_s = 150; s.pos_mm = 500;
    cs_cf_run(&s, CS_CMD_TOOL_ON, 0, 1.0, &r);                     /* tool on while moving */
    CHECK(r.caused & CS_HZ_TOOL_MOTION);
    cs_cf_run(&s, CS_CMD_SET_VEL, -150, 1.0, &r);                  /* reversal without stop */
    CHECK(r.caused & CS_HZ_REVERSAL);
    cs_cf_run(&s, CS_CMD_STOP, 0, 1.0, &r);                        /* a STOP causes no hazard */
    CHECK(r.caused == 0);
}

/* ---------------------------------------------------------------- traffic */
static void test_traffic(void)
{
    SECTION("traffic generator: legitimate sessions are never rejected by the rules");
    int seed, bad = 0, total = 0;
    uint8_t key[32];
    memset(key, 0x42, 32);
    for (seed = 1; seed <= 60; seed++) {
        cs_scn_t sc; cs_trace_t tr; cs_policy_t p; cs_policy_cfg_t cfg; size_t i;
        cs_scn_default(&sc, CS_FAM_NORMAL);
        CHECK(cs_session_build(&sc, (uint64_t)seed, key, &tr) == 0);
        cs_policy_defaults(&cfg);
        cfg.rules = CS_RULES_TEMPORAL;
        cs_policy_init(&p, &cfg, key, NULL);
        for (i = 0; i < tr.n; i++) {
            cs_decision_t d = cs_policy_check(&p, tr.p[i].wire, CS_WIRE_LEN, tr.p[i].arrive_ns);
            total++;
            if (d.verdict != CS_V_ACCEPT) { bad++; if (bad < 4) printf("  seed %d pkt %zu rejected: %s\n", seed, i, cs_reason_str(d.reason)); }
            if (tr.p[i].label != 0) bad++;
        }
        cs_trace_free(&tr);
    }
    CHECK(bad == 0 && total > 50000);

    SECTION("traffic generator: determinism");
    {
        cs_scn_t sc; cs_trace_t a, b;
        cs_scn_default(&sc, CS_FAM_DRIP);
        cs_session_build(&sc, 7, key, &a);
        cs_session_build(&sc, 7, key, &b);
        CHECK(a.n == b.n && memcmp(a.p, b.p, a.n * sizeof(cs_pkt_t)) == 0);
        cs_trace_free(&a); cs_trace_free(&b);
    }
}

static void test_discrete_boundary(void)
{
    cs_act_cfg_t cfg;
    cs_act_t a;
    int side, j;
    cs_act_cfg_default(&cfg);
    for (side = -1; side <= 1; side += 2) {
        double edge = side > 0 ? cfg.soft_max : cfg.soft_min;
        cs_act_init(&a, edge - side * 0.1);
        a.enabled = 1; a.vel = side * 150; a.vel_cmd = side * 150;
        cs_act_step(&a, &cfg, 0.005, 1, NULL);
        CHECK(a.pos == edge && a.vel == 0 && a.guard_clamps > 0);
        for (j = 0; j < 100; j++) {
            cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, side * 150, 1, 1, NULL);
            cs_act_step(&a, &cfg, 0.005, 1, NULL);
        }
        CHECK(a.pos == edge && a.vel == 0);
        cs_act_apply(&a, &cfg, CS_CMD_SET_VEL, -side * 150, 1, 1, NULL);
        cs_act_step(&a, &cfg, 0.005, 1, NULL);
        CHECK(side * (a.pos - edge) < 0);
        cs_act_init(&a, edge - side * 0.1);
        a.vel = side * 150; a.vel_cmd = side * 150;
        cs_act_step(&a, &cfg, 0.005, 0, NULL);
        CHECK(side * (a.pos - edge) > 0);
    }
}

int main(void)
{
    test_discrete_boundary();
    memset(KEY, 0x11, 32);
    test_crypto();
    test_wire();
    test_policy_rules();
    test_policy_sequence();
    test_policy_burst_late_restart();
    test_model();
    test_clockguard();
    test_actuator();
    test_watchdog();
    test_twlog();
    test_ring();
    test_counterfactual();
    test_traffic();
    printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
