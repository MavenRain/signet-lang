#include "play.h"

/* Independent rows in the protocol order. The host uses the live
   height, except that it uses the deadline for Expire. */
static const S5Code normal[5][8] = {
  {S5_OK,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_OK,S5_CLOSED,S5_OK},
  {S5_OK,S5_OK,S5_OK,S5_OK,S5_OK,S5_OK,S5_CLOSED,S5_OK},
  {S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_OK,S5_OK,S5_OK},
  {S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_OK,S5_CLOSED,S5_OK},
  {S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_CLOSED,S5_OK,S5_CLOSED,S5_OK}
};

static void overlap(const Play *a, unsigned phase, unsigned op, S5Code code) {
  const S5Ledger *l = a->phase+phase;
  const S5Witness *w = &a->witness;
  S5Command c = a->command;
  S5Host h = a->host;
  S5Reply r;
  const Example *e = &a->e;
  step(e,l,h,&c,w,code,&r);
  if (op == S5_READ) assert(r.selected == (phase != S5_EMPTY) && !r.writes);
  if (op == S5_PRESENT || op == S5_VERIFY) {
    S5Private bad = a->private;
    S5Witness substitute = *w;
    S5View stale = a->expected;
    assert(!r.selected && !r.writes && !r.events);
    step(e,l,h,&c,NULL,code == S5_OK ? S5_BAD_PROOF : code,&r);
    bad.opening.coins[0] ^= 1;
    substitute.local = &bad;
    step(e,l,h,&c,&substitute,code != S5_OK ? code
         : op == S5_PRESENT ? S5_BAD_OPENING : S5_BAD_PROOF,&r);
    c.claim.b[0] ^= 1;
    step(e,l,h,&c,w,code == S5_OK ? S5_BAD_PROOF : code,&r);
    c.view.challenge.b[0] ^= 1;
    step(e,l,h,&c,NULL,S5_WRONG_REQUEST,&r);
    c = a->command;
    stale.audience.b[0] ^= 1;
    h.expected = &stale;
    step(e,l,h,&c,NULL,S5_WRONG_REQUEST,&r);
    h.expected = NULL;
    step(e,l,h,&c,NULL,S5_WRONG_REQUEST,&r);
    memset(c.view.policy.b,255,32);
    step(e,l,h,&c,NULL,S5_BAD_INPUT,&r);
    return;
  }
  h.caller = 0;
  h.height = op == S5_EXPIRE ? 9 : 10;
  if (op == S5_SHARE) c.share.index = UINT32_MAX;
  step(e,l,h,&c,NULL,code != S5_OK ? code : op == S5_READ ? S5_OK
       : op == S5_EXPIRE ? S5_EARLY : S5_LATE,&r);
  h.height = 9;
  if (code == S5_OK) {
    if (op == S5_ABORT || op == S5_ISSUE) step(e,l,h,&c,NULL,S5_DENIED,&r);
    if (op == S5_SHARE) step(e,l,h,&c,NULL,S5_NOT_MEMBER,&r);
    if (op == S5_COMBINE) step(e,l,h,&c,NULL,S5_BAD_PROOF,&r);
  }
  ++c.request.site.contract;
  assert(s5_bind(&c.request,&c.request.binding));
  step(e,l,h,&c,NULL,S5_WRONG_REQUEST,&r);
  memset(c.request.policy.b,255,32);
  step(e,l,h,&c,NULL,S5_BAD_INPUT,&r);
}

int main(void) {
  Play a;
  unsigned mode,phase,op;
  for (mode = 0; mode < 2; ++mode) {
    play(&a,mode);
    for (phase = 0; phase < 5; ++phase)
      for (op = S5_ISSUE; op <= S5_VERIFY; ++op) {
        S5Code code = normal[phase][op-S5_ISSUE];
        if (!mode && !phase && op == S5_PRESENT) code = S5_OK;
        choose(&a,op);
        overlap(&a,phase,op,code);
      }
  }
  puts("S5 phases: 80 command and phase pairs, both domains, refusal order and private errors");
  return 0;
}
