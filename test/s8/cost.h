#ifndef SIGNET_PROOF_COST_H
#define SIGNET_PROOF_COST_H
#include <sys/time.h>
unsigned s5_permutations;
static double now(void) {
  struct timeval t;
  assert(!gettimeofday(&t,NULL));
  return t.tv_sec+t.tv_usec*1e-6;
}
static Slice measure(S8Claim *c,Slice secret,const uint64_t *tape,uint8_t *out) {
  double start=now(),mid,end;
  size_t n;
  unsigned perms;
  Slice wire;
  s5_permutations=0;
  assert(s8_prove(c,secret,tape,S8_TAPE,out,S8_CAP,&n)==REPLY_OK);
  mid=now();
  perms=s5_permutations; s5_permutations=0;
  wire=(Slice){out,n};
  assert(s8_verify(c,wire)==REPLY_OK);
  end=now();
  printf("S8 role %u bytes %zu prove %.6f verify %.6f perms %u/%u\n",
         c->role,n,mid-start,end-mid,perms,s5_permutations);
  return wire;
}
#endif
