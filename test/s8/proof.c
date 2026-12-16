#include "../s5/shares.h"
#include "proof/proof.h"
#include "base/field.h"
#include <sys/time.h>
#include "t1/proto_wire.h"

unsigned s5_permutations;
static uint8_t proof[S8_CAP+1];
static uint64_t tape[S8_TAPE];
static void save(const char *name,const uint8_t *p,size_t len) {
  FILE *f=fopen(name,"wb");
  assert(f && len && fwrite(p,1,len,f)==len && !fclose(f));
}

static double now(void) {
  struct timeval t;
  assert(!gettimeofday(&t,NULL));
  return t.tv_sec+t.tv_usec*1e-6;
}

static void check(S8Claim *c, Slice secret) {
  size_t n=0,j;
  double start,mid,end;
  unsigned perms,verify,i;
  Slice wire;
  uint8_t wrong[64]={0};
  assert(s8_prove(c,(Slice){wrong,secret.n},tape,S8_TAPE,proof,S8_CAP,&n)==BAD_PROOF);
  assert(s8_prove(c,secret,tape,S8_TAPE-1,proof,S8_CAP,&n)==BAD_INPUT);
  assert(S8_TAPE>=760*63+3*64+95*60*3);
  assert(s8_prove(c,secret,tape,760*63+3*64,proof,S8_CAP,&n)==BAD_INPUT);
  start=now();
  s5_permutations=0;
  assert(s8_prove(c,secret,tape,S8_TAPE,proof,S8_CAP,&n)==REPLY_OK);
  mid=now();
  perms=s5_permutations;
  s5_permutations=0;
  wire=(Slice){proof,n};
  assert(s8_verify(c,wire)==REPLY_OK);
  save(c->role==H_ISSUE?"build/issue.bin":"build/share.bin",proof,n);
  verify=s5_permutations;
  end=now();
  printf("S8 role %u bytes %zu prove %.6f verify %.6f perms %u/%u\n",
         c->role,n,mid-start,end-mid,perms,verify);
  for (j=0;j+32<=n;j++) {
    assert(memcmp(proof+j,secret.data,32));
    assert(memcmp(proof+j,secret.data+secret.n-32,32));
  }
  assert(s8_verify(c,(Slice){proof,n-1})==BAD_INPUT);
  assert(s8_verify(c,(Slice){proof,n+1})==BAD_INPUT);
  {
    size_t at=s8_query_start(c), stride=(n-at)/S8_QUERIES;
    uint8_t saved[4];
    memcpy(saved,proof+at+stride,4);
    memcpy(proof+at+stride,proof+at,4);
    assert(s8_verify(c,wire)==BAD_INPUT);
    memset(proof+at+stride,255,4);
    assert(s8_verify(c,wire)==BAD_INPUT);
    memcpy(proof+at+stride,saved,4);
    proof[at-1]^=1;
    assert(s8_verify(c,wire)==BAD_INPUT);
    proof[at-1]^=1;
    proof[at+5]^=1;
    assert(s8_verify(c,wire)==BAD_PROOF);
    proof[at+5]^=1;
  }
  c->manifest.b[3]^=1;
  assert(s8_verify(c,wire)==BAD_PROOF);
  c->manifest.b[3]^=1;
  for(i=0;i<12;i++) {
    size_t at[]={0,1,2,3,4,36,68,100,132,n/2,n-33,n-1};
    proof[at[i]]^=1;
    assert(s8_verify(c,wire)!=REPLY_OK);
    proof[at[i]]^=1;
  }
  memset(proof+100,255,8);
  assert(s8_verify(c,wire)==BAD_INPUT);
}

int main(void) {
  Example e;
  S5Share part;
  S8Claim c;
  uint8_t opening[64];
  unsigned i;
  uint64_t seed=42;
  example(&e,3,2,1);
  example_share(&e,1,&part);
  {
    uint8_t b[1024];
    unsigned len=t1_pack_policy(&e.p,b,sizeof b);
    save("build/policy.bin",b,len);
    s5_pack_request(&e.request,b);
    save("build/request.bin",b,S5_REQUEST_BYTES);
    save("build/claim.bin",e.issue.b,32);
    len=s5_pack_share(&part,b,sizeof b);
    save("build/partial.bin",b,len);
  }
  for(i=0;i<S8_TAPE;i++) {
    seed ^= seed<<13;
    seed ^= seed>>7;
    seed ^= seed<<17;
    tape[i]=seed%GOLD_P;
  }
  memcpy(opening,e.opening.message.b,32);
  memcpy(opening+32,e.opening.coins,32);
  assert(!s8_issue(&c,&e.p,&e.site,&e.request,5,&e.issue));
  assert(s8_issue(&c,&e.p,&e.site,&e.request,7,&e.issue));
  check(&c,(Slice){opening,64});
  /* Failed constructor must invalidate a previously valid claim buffer. */
  assert(!s8_issue(&c,&e.p,&e.site,&e.request,5,&e.issue));
  assert(c.role==0 && s8_verify(&c,(Slice){proof,sizeof proof})==BAD_INPUT);
  part.path[part.length-1]^=1;
  assert(s8_issue(&c,&e.p,&e.site,&e.request,7,&e.issue));
  assert(!s8_share(&c,&e.p,&e.site,&e.request,&part));
  assert(c.role==0);
  part.path[part.length-1]^=1;
  assert(s8_share(&c,&e.p,&e.site,&e.request,&part));
  check(&c,e.members[1].witness);
  assert(s8_fault_test(&c,e.members[1].witness,tape,1)==BAD_PROOF);
  assert(s8_fault_test(&c,e.members[1].witness,tape,2)==BAD_PROOF);
  assert(s8_fault_test(&c,e.members[1].witness,tape,3)==BAD_PROOF);
  return 0;
}
