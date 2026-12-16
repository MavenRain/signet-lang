#include "../s5/play.h"
#include "proof/execution.h"
#include "proof/air.h"
#include "base/field.h"
#include "cost.h"

static uint8_t bytes[3][S8_CAP];
static uint64_t tape[S8_TAPE],seed=71;
static Slice check(S8Call *call,unsigned role,unsigned i) {
  S8Claim c;
  unsigned j;
  Slice proof;
  assert(s8_execution(&c,role,call));
  {
    Ext row[WIDTH];
    Air air={row,0,1,0,{{3,5,7}},{{0}}};
    c.step.after.reserved++;
    s8_air(&air,&c,NULL);
    assert(air.bad);
    c.step.after.reserved--;
  }
  for(j=0;j<S8_TAPE;j++) {
    seed^=seed<<13; seed^=seed>>7; seed^=seed<<17;
    tape[j]=seed%GOLD_P;
  }
  proof=measure(&c,(Slice){NULL,0},tape,bytes[i]);
  assert(s8_verify(&c,proof)==REPLY_OK);
  call->host.height++;
  assert(!s8_execution(&c,role,call) || s8_verify(&c,proof)!=REPLY_OK);
  call->host.height--;
  return proof;
}
int main(void) {
  Play a;
  S8Call x={0};
  S8Claim c;
  T1Manifest m={0};
  uint8_t b[S5_CALL_MAX];
  Slice actual;
  play(&a,1);
  choose(&a,S5_EXPIRE);
  m.target=1; m.site=a.e.site; m.policy=a.e.p.id; m.root=a.e.p.root;
  m.n=3; m.t=2; m.input_cap=16384; m.output_cap=8192;
  m.memory_cap=131072; m.step_cap=134217728; m.perm_cap=4096;
  assert(t1_manifest_build(&m,&m));
  x.manifest=&m; x.policy=&a.e.p; x.host=a.host; x.before=&a.phase[1];
  x.command=(Slice){b,s5_pack_command(&a.command,b,sizeof b)};
  x.gas=10000000;
  assert(s5_wire(x.policy,x.before,&x.host,x.command,NULL,&x.reply)==S5_OK);
  check(&x,H_RUN,0);
  m.target=2;
  assert(t1_manifest_build(&m,&m));
  x.proposal=check(&x,H_PROPOSE,1);
  actual=check(&x,H_ACTUAL,2);
  bytes[1][9]^=1;
  assert(!s8_execution(&c,H_ACTUAL,&x));
  x.reply=(S5Reply){.after=*x.before,.code=S5_BAD_PROOF};
  assert(s8_execution(&c,H_ACTUAL,&x) && s8_verify(&c,actual)==BAD_PROOF);
  x.reply.writes=1;
  assert(!s8_execution(&c,H_ACTUAL,&x));
  x.proposal=(Slice){NULL,0};
  x.command.n=1;
  x.reply=(S5Reply){.after=*x.before,.code=S5_BAD_INPUT};
  assert(s8_execution(&c,H_ACTUAL,&x));
  assert(!s8_execution(&c,H_PROPOSE,&x));
  choose(&a,S5_READ);
  x.command.n=s5_pack_command(&a.command,b,sizeof b);
  assert(s5_wire(x.policy,x.before,&x.host,x.command,NULL,&x.reply)==S5_OK);
  assert(s8_execution(&c,H_ACTUAL,&x));
  x.reply.after.digest.b[0]^=1;
  assert(!s8_execution(&c,H_ACTUAL,&x));
  assert(c.role==0 && s8_verify(&c,actual)==BAD_INPUT);
  x.reply.after.digest.b[0]^=1;
  x.gas=m.step_cap+1;
  assert(!s8_execution(&c,H_ACTUAL,&x) && c.role==0);
  x.gas=10000000;
  return 0;
}
