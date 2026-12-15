#include "cs_clockguard.h"
#include <string.h>

void cs_cg_init(cs_clockguard_t *g, uint64_t tol_abs_ns, uint32_t tol_ppm, uint32_t recover_need)
{
    memset(g, 0, sizeof *g);
    g->tol_abs_ns = tol_abs_ns;
    g->tol_ppm = tol_ppm;
    g->recover_need = recover_need;
}

int cs_cg_sample(cs_clockguard_t *g, uint64_t a_ns, uint64_t b_ns)
{
    int fault = 0;
    if (g->init) {
        if (a_ns < g->last_a || b_ns < g->last_b) {
            fault = 1;                                   /* time went backwards */
        } else {
            uint64_t da = a_ns - g->last_a, db = b_ns - g->last_b;
            uint64_t diff = (da > db) ? da - db : db - da;
            uint64_t allowed = g->tol_abs_ns + (da / 1000000ull) * g->tol_ppm;
            if (diff > allowed) fault = 1;               /* sources disagree */
        }
    }
    g->init = 1;
    g->last_a = a_ns;
    g->last_b = b_ns;
    if (fault) {
        g->bad = 1;
        g->good_streak = 0;
        g->faults++;
    } else if (g->bad) {
        if (++g->good_streak >= g->recover_need) { g->bad = 0; g->good_streak = 0; }
    }
    return g->bad;
}
