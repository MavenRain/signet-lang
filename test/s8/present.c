#include "../s5/play.h"
#include "proof/proof.h"
#include "base/field.h"
#include "cost.h"
#include "proof/execution.h"

static uint8_t proofs[4][S8_CAP];
static uint64_t tape[S8_TAPE],seed=143;
static Slice make_proof(unsigned slot,S8Claim *c,Slice secret) {
  unsigned i;
  for(i=0;i<S8_TAPE;i++) {
    seed^=seed<<13; seed^=seed>>7; seed^=seed<<17;
    tape[i]=seed%GOLD_P;
  }
  return measure(c,secret,tape,proofs[slot]);
}
static void replay(Play *a,S8Batch *batch,Slice proof) {
  T1Manifest m={0};
  S8Call x={0};
  S8Claim c;
  uint8_t b[S5_CALL_MAX];
  unsigned op;
  m.target=1; m.site=a->e.site; m.policy=a->e.p.id; m.root=a->e.p.root;
  m.n=3; m.t=2; m.input_cap=16384; m.output_cap=8192;
  m.memory_cap=131072; m.step_cap=134217728; m.perm_cap=4096;
  assert(t1_manifest_build(&m,&m));
  x.manifest=&m; x.policy=&a->e.p; x.authorization=&batch->entry[0];
  x.batch=batch; x.presentation=proof;
  for(op=S5_ISSUE;op<=S5_VERIFY;op++) {
    if(op>S5_COMBINE && op<S5_VERIFY) continue;
    choose(a,op);
    if(op==S5_SHARE) {
      a->command.share=a->private.batch.parts[0];
      a->witness.key=a->e.members[0].witness;
    }
    x.before=&a->phase[op==S5_VERIFY?2:op==S5_COMBINE?1:0];
    if(op==S5_SHARE) {
      S5Command issue=a->command;
      S5Reply prev;
      issue.op=S5_ISSUE;
      assert(s5_transition(x.policy,x.before,&a->host,&issue,&a->witness,&prev)==S5_OK);
      a->first=prev.after;
      x.before=&a->first;
    }
    x.host=a->host;
    x.command=(Slice){b,s5_pack_command(&a->command,b,sizeof b)};
    assert(s5_wire(x.policy,x.before,&x.host,x.command,&a->witness,&x.reply)==S5_OK);
    assert(s8_execution(&c,H_RUN,&x));
    if(op==S5_VERIFY) {
      x.presentation.n--;
      assert(!s8_execution(&c,H_RUN,&x));
    }
  }
}
static void run(unsigned mode) {
  Play a;
  S8Batch batch={0};
  S8Claim c;
  unsigned i;
  uint8_t secret[64];
  Slice proof;
  play(&a,mode);
  memcpy(secret,a.e.opening.message.b,32);
  memcpy(secret+32,a.e.opening.coins,32);
  assert(s8_issue(&c,&a.e.p,&a.e.site,&a.e.request,7,&a.e.issue));
  batch.entry[0].issue=make_proof(0,&c,(Slice){secret,64});
  batch.entry[0].shares=a.private.batch;
  assert(!s8_present(&c,&a.e.p,&a.expected,&a.phase[2],&batch));
  for(i=0;i<2;i++) {
    assert(s8_share(&c,&a.e.p,&a.e.site,&a.e.request,&a.private.batch.parts[i]));
    batch.entry[0].proofs[i]=make_proof(1+i,&c,a.e.members[i].witness);
  }
  assert(s8_present(&c,&a.e.p,&a.expected,&a.phase[2],&batch));
  secret[32]=0;
  memcpy(secret,a.e.opening.coins,32);
  proof=make_proof(3,&c,(Slice){secret,33});
  assert(s8_verify(&c,proof)==REPLY_OK);
  replay(&a,&batch,proof);
  a.expected.challenge.b[5]^=1;
  assert(s8_present(&c,&a.e.p,&a.expected,&a.phase[2],&batch));
  assert(s8_verify(&c,proof)==BAD_PROOF);
  a.expected.root.b[1]^=1;
  assert(!s8_present(&c,&a.e.p,&a.expected,&a.phase[2],&batch));
  assert(c.role==0 && s8_verify(&c,proof)==BAD_INPUT);
  a.expected.root.b[1]^=1;
  proofs[2][100]^=1;
  assert(!s8_present(&c,&a.e.p,&a.expected,&a.phase[2],&batch));
  printf("S8 2-of-3 presentation %zu bytes, bad checkpoint, missing share, tamper and replay refused\n",proof.n);
}
int main(void) {
  run(1);
  run(0);
  return 0;
}
