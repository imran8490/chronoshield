/* TimeWitness - forensic black box (QNX Neutrino 8.0).
 *
 * Creates the two shared-memory rings (gateway -> witness, actuator -> witness), drains them at
 * LOW priority, seals every event into an HMAC hash chain and appends it to a log file.  For each
 * REJECTED command it also computes the counterfactual ("what would an unprotected actuator have
 * done with it?") and records the result in the same chain.  Producers never block on us: if the
 * ring is full they drop and count, and the gap itself is recorded as an event.
 *
 *   timewitness [logfile]        default /tmp/cs_tw.log
 * The chain head (anchor) is printed every 5 s: copy it somewhere else to make tail truncation
 * detectable (tw_verify --anchor).                                                          */
#include "cs_qnx.h"
#include "cs_counterfactual.h"
#include "cs_keys.h"
#include "cs_sha256.h"

static cs_tw_t tw;
static FILE *logf;
static uint64_t n_events, n_cf, n_cf_hazard;

static void seal_write(const cs_evt_t *e)
{
    uint8_t raw[CS_EVT_LEN], rec[CS_TWREC_LEN];
    cs_evt_pack(e, raw);
    cs_tw_seal(&tw, raw, rec);
    if (fwrite(rec, 1, sizeof rec, logf) != sizeof rec || fflush(logf) != 0) {
        perror("[timewitness] forensic write failed; stopping witness");
        exit(EXIT_FAILURE);
    }
    n_events++;
}

static void process(const uint8_t raw[CS_EVT_LEN])
{
    cs_evt_t e;
    cs_evt_unpack(raw, &e);
    seal_write(&e);

    if (e.type == CS_EV_DECISION && e.verdict == CS_V_REJECT && e.reason != CS_R_ACT_UNCONFIRMED && e.cmd >= 1 && e.cmd < CS_CMD__COUNT) {
        cs_cf_state_t s;
        cs_cf_result_t r;
        cs_evt_t c;
        memset(&s, 0, sizeof s);
        s.pos_mm = e.pos_um / 1000.0;
        s.vel_mm_s = e.vel_um_s / 1000.0;
        s.vel_cmd_mm_s = e.x0;
        s.enabled = (e.sflags & CS_SF_ENABLED) != 0;
        s.tool_on = (e.sflags & CS_SF_TOOL) != 0;
        cs_cf_run(&s, e.cmd, e.param, 3.0, &r);

        memset(&c, 0, sizeof c);
        c.src = CS_SRC_WITNESS; c.type = CS_EV_CF; c.reason = e.reason; c.top_feat = 0xFF;
        c.seq = e.seq; c.cmd = e.cmd; c.param = e.param; c.t_ns = e.t_ns;
        c.x0 = (int32_t)r.caused;
        c.x1 = (int32_t)(r.with_cmd.peak_speed + 0.5);
        c.x2 = r.with_cmd.wall_t_s < 0 ? -1 : (int32_t)(r.with_cmd.wall_t_s * 1000.0);
        c.x3 = (int32_t)(r.with_cmd.tool_motion_s * 1000.0);
        seal_write(&c);
        n_cf++;
        if (r.caused) n_cf_hazard++;
    }
}

static void drain(cs_ring_t *r, int src)
{
    uint8_t raw[CS_EVT_LEN];
    uint32_t d;
    while (cs_ring_pop(r, raw)) process(raw);
    d = cs_ring_take_dropped(r);
    if (d) {
        cs_evt_t g;
        memset(&g, 0, sizeof g);
        g.src = CS_SRC_WITNESS; g.type = CS_EV_GAP; g.top_feat = 0xFF; g.dropped = d; g.x0 = src;
        g.t_ns = cs_now_ns();
        seal_write(&g);
    }
}

static void print_anchor(void)
{
    char hex[65];
    cs_hex_encode(tw.prev, 32, hex);
    printf("[timewitness] %llu records, %llu counterfactuals (%llu would have caused a hazard)  head anchor=%s\n",
           (unsigned long long)n_events, (unsigned long long)n_cf, (unsigned long long)n_cf_hazard, hex);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "/tmp/cs_tw.log";
    cs_keys_t K;
    cs_ring_t *rg, *ra;
    uint64_t last_anchor = 0;
    cs_evt_t st;

    if (cs_keys_role(&K, CS_KEY_LOG)) fprintf(stderr, "[timewitness] WARNING: using the PUBLIC demo log key\n");
    cs_set_prio(CS_PRIO_WITNESS, "timewitness");

    rg = cs_shm_ring_create(CS_SHM_RING_GW, CS_RING_CAP);
    ra = cs_shm_ring_create(CS_SHM_RING_ACT, CS_RING_CAP);
    if (!rg || !ra) { perror("[timewitness] shm ring"); return 1; }

    logf = fopen(path, "wb");
    if (!logf) { perror(path); return 1; }
    cs_tw_init(&tw, K.log);

    memset(&st, 0, sizeof st);
    st.src = CS_SRC_WITNESS; st.type = CS_EV_START; st.top_feat = 0xFF; st.t_ns = cs_now_ns();
    seal_write(&st);
    printf("[timewitness] up: logging to %s (HMAC hash chain, counterfactual replay of every rejection)\n", path);
    fflush(stdout);

    for (;;) {
        uint64_t now;
        drain(rg, CS_SRC_GATEWAY);
        drain(ra, CS_SRC_ACTUATOR);
        if (fflush(logf) != 0) { perror("[timewitness] flush failed"); return 1; }
        now = cs_now_ns();
        if (now - last_anchor > 5000000000ull) { last_anchor = now; print_anchor(); }
        usleep(20000);                                /* 20 ms: lowest priority, never in the way */
    }
}
