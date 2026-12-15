/* Diagnostic: identical labelled traffic, continuous policy, ML on/off. */
#include <stdio.h>
#include <string.h>
#include "cs_policy.h"
#include "cs_traffic.h"
int main(void) {
    const cs_family_t families[] = {CS_FAM_NORMAL,CS_FAM_REPLAY_DUP,CS_FAM_STALE_DELAY,CS_FAM_FORGED_MAC,CS_FAM_DRIP,CS_FAM_NORMAL};
    uint8_t key[CS_KEY_LEN]; memset(key,0x42,sizeof key);
    for(int mode=0;mode<4;mode++) {
        cs_policy_t p; cs_policy_cfg_t cfg; cs_policy_defaults(&cfg);
        cfg.ml_enabled=!!(mode&2); cfg.cadence_enabled=!!(mode&1);
        cfg.rules=mode?CS_RULES_ALL:CS_RULES_TEMPORAL;
        cs_policy_init(&p,&cfg,key,mode?cs_model_builtin():NULL);
        printf("ML %d cadence %d\n",cfg.ml_enabled,cfg.cadence_enabled);
        for(unsigned j=0;j<sizeof families/sizeof families[0];j++) {
            cs_scn_t sc; cs_trace_t tr; unsigned l=0,la=0,a=0,ar=0;
            cs_scn_default(&sc,families[j]); sc.duration_s=14; sc.t_start_s=5; sc.t_end_s=10;
            sc.base_ns=(5ull+16ull*j)*1000000000ull; sc.seq_start=(uint32_t)(sc.base_ns/1000000ull);
            if(cs_session_build(&sc,j+41,key,&tr)) return 1;
            for(size_t i=0;i<tr.n;i++) {
                cs_decision_t d=cs_policy_check(&p,tr.p[i].wire,CS_WIRE_LEN,tr.p[i].arrive_ns);
                if(tr.p[i].label) {a++; ar+=d.verdict==CS_V_REJECT;}
                else {l++; la+=d.verdict==CS_V_ACCEPT;}
            }
            printf("%s: legitimate %u/%u, attack rejected %u/%u\n",cs_family_name(families[j]),la,l,ar,a);
            cs_trace_free(&tr);
        }
    }
    return 0;
}
