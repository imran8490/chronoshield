#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cs_policy.h"
#include "cs_traffic.h"
int main(int argc,char **argv){
 unsigned base=argc>1?atoi(argv[1]):6000, batches=argc>2?atoi(argv[2]):20;
 double threshold=argc>3?atof(argv[3]):0;
 const cs_family_t fam[]={CS_FAM_NORMAL,CS_FAM_REPLAY_DUP,CS_FAM_STALE_DELAY,CS_FAM_FORGED_MAC,CS_FAM_DRIP,CS_FAM_SLOW_DELAY,CS_FAM_JITTER,CS_FAM_VEL_OSC,CS_FAM_TOOL_TOGGLE,CS_FAM_NORMAL};
 uint8_t key[CS_KEY_LEN]; memset(key,0x42,sizeof key);
 for(int mode=0;mode<4;mode++){
 unsigned long l=0,lr=0,a=0,ar=0,af=0,lf=0, d=0,dr=0;
 for(unsigned b=0;b<batches;b++){
 cs_policy_t p; cs_policy_cfg_t cfg; cs_policy_defaults(&cfg); cfg.ml_enabled=!!(mode&2);cfg.cadence_enabled=!!(mode&1);cfg.rules=mode?CS_RULES_ALL:CS_RULES_TEMPORAL;cfg.ml_reject_thr=threshold;cs_policy_init(&p,&cfg,key,mode?cs_model_builtin():NULL);
 for(unsigned j=0;j<sizeof fam/sizeof *fam;j++){
 cs_scn_t sc;cs_trace_t tr;cs_scn_default(&sc,fam[j]);sc.duration_s=14;sc.t_start_s=5;sc.t_end_s=10;sc.base_ns=(5ull+16ull*j)*1000000000ull;sc.seq_start=sc.base_ns/1000000ull;
 if(cs_session_build(&sc,base+b*10+j,key,&tr))return 1;
 for(size_t i=0;i<tr.n;i++){cs_decision_t v=cs_policy_check(&p,tr.p[i].wire,CS_WIRE_LEN,tr.p[i].arrive_ns);int r=v.verdict==CS_V_REJECT;if(tr.p[i].label){a++;ar+=r;af+=!r&&(v.reason==CS_R_FLAGGED);if(fam[j]==CS_FAM_DRIP){d++;dr+=r;}}else{l++;lr+=r;lf+=!r&&(v.reason==CS_R_FLAGGED);}}
 cs_trace_free(&tr);}}
 printf("mode %d threshold %.3f legitimate rejected %lu/%lu (%.3f%%), attacks blocked %lu/%lu (%.3f%%), DRIP %lu/%lu (%.3f%%), accepted flagged attack %lu legitimate %lu\n",mode,threshold,lr,l,100.0*lr/l,ar,a,100.0*ar/a,dr,d,100.0*dr/d,af,lf);
 }return 0;}
