#include "cs_keys.h"
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv) {
 cs_keys_t k; unsigned mask=argc>1? (unsigned)(argv[1][0]-'0'):4; unsigned i; unsigned char z[32]={0};
 cs_keys_role(&k,mask);
 unsigned char *p[]={k.cmd,k.act,k.log};
 for(i=0;i<3;i++) if ((memcmp(p[i],z,32)!=0)!=!!(mask&(1u<<i))) return 1;
 puts("role key selection PASS"); return 0;
}
