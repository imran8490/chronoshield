/* ChronoShield - clock guard (portable C99).
 *
 * Time is a security input, so the gateway cross-checks two independent time
 * sources (on QNX: CLOCK_MONOTONIC vs the ClockCycles() hardware counter).
 * A backwards step, or a disagreement larger than tolerance between two
 * successive samples, puts the gateway in FAIL-SAFE: it rejects everything and
 * stops emitting heartbeats, so the actuator watchdog drives the robot safe.
 * Recovery requires `recover_need` consecutive clean samples. */
#ifndef CS_CLOCKGUARD_H
#define CS_CLOCKGUARD_H

#include <stdint.h>

typedef struct {
    int      init;
    uint64_t last_a, last_b;
    uint64_t tol_abs_ns;
    uint32_t tol_ppm;
    uint32_t recover_need;
    uint32_t good_streak;
    int      bad;
    uint64_t faults;
} cs_clockguard_t;

void cs_cg_init(cs_clockguard_t *g, uint64_t tol_abs_ns, uint32_t tol_ppm, uint32_t recover_need);
/* Feed one sample of both clocks; returns 1 while in fault state. */
int  cs_cg_sample(cs_clockguard_t *g, uint64_t a_ns, uint64_t b_ns);

#endif
