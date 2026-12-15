/* ChronoShield - counterfactual replay (portable C99).
 *
 * "What would the rejected command have done?"  Re-runs the actuator physics
 * from the recorded state snapshot twice - once with the rejected command
 * executed by a naive actuator, once without - and reports the hazards the
 * command would have CAUSED.  Runs off the critical path (TimeWitness / tools). */
#ifndef CS_COUNTERFACTUAL_H
#define CS_COUNTERFACTUAL_H

#include "cs_actuator.h"

typedef struct {
    double pos_mm, vel_mm_s, vel_cmd_mm_s;
    int    enabled, tool_on;
} cs_cf_state_t;

typedef struct {
    cs_hz_t with_cmd;
    cs_hz_t baseline;
    uint32_t caused;           /* hazards present only with the command */
} cs_cf_result_t;

void cs_cf_run(const cs_cf_state_t *s, int cmd, int32_t param, double horizon_s,
               cs_cf_result_t *out);

#endif
