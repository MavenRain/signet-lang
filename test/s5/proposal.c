#include "play.h"

static void unchanged(const S5Ledger *l, const S5Reply *r) {
  assert(!r->events && !r->writes && !r->selected && !memcmp(l,&r->after,sizeof *l));
}

static void verify_write(Play *a, unsigned op) {
  S5Proposal plan,bad;
  S5Reply target,got;
  S5Command c;
  S5Host h;
  const S5Ledger *l = &a->phase[op == S5_ISSUE ? 0 : 1];
  uint8_t bytes[S5_CALL_MAX+1];
  Slice wire;
  choose(a,op);
  c = a->command;
  h = a->host;
  wire = (Slice){bytes,s5_pack_command(&c,bytes,sizeof bytes)};
  assert(wire.n);
  assert(s5_wire(&a->e.p,l,&h,wire,&a->witness,&target) == S5_OK && target.writes);
  assert(s5_proposal(&l->digest,&h,wire,&target,&plan));
  {
    S5Reply bad_effect = target;
    S5Proposal ignored;
    bad_effect.writes = S5_HEADER_WRITE;
    assert(!s5_proposal(&l->digest,&h,wire,&bad_effect,&ignored));
    bad_effect = target;
    bad_effect.events ^= 1;
    if (bad_effect.events) {
      bad_effect.writes |= 1u<<S5_SLOTS;
      bad_effect.event = (S5Event){a->e.p.rules.issuer,1,a->e.p.rules.t,3,
                                   a->e.p.root,a->e.request.terms.commitment,a->private.cert.record};
    } else bad_effect.writes &= ~(0xfu<<S5_SLOTS);
    assert(!s5_proposal(&l->digest,&h,wire,&bad_effect,&ignored));
  }
#define APPLY(z) s5_apply(&a->e.p,l,&h,wire,&a->witness,(z),&got)
#define BAD(change) do { bad = plan; change; assert(APPLY(&bad) == S5_BAD_PROOF); unchanged(l,&got); } while (0)
  assert(APPLY(&plan) == S5_OK && !memcmp(&target,&got,sizeof got));
  assert(APPLY(NULL) == S5_BAD_PROOF);
  unchanged(l,&got);
  BAD(bad.statement.b[0] ^= 1);
  BAD(bad.call.b[0] ^= 1);
  BAD(bad.effect.after.digest.b[0] ^= 1);
  BAD(bad.effect.after.slots[0].terms.id ^= 1);
  BAD(bad.effect.after.slots[0].mask ^= 1);
  BAD(bad.effect.after.reserved ^= 1);
  BAD(bad.effect.events ^= 1);
  BAD(bad.effect.event.commitment.b[0] ^= 1);
  BAD(bad.effect.event.root.b[0] ^= 1);
  BAD(bad.effect.event.record.b[0] ^= 1);
  BAD(++bad.effect.event.id);
  BAD(++bad.effect.event.issuer);
  BAD(++bad.effect.event.t);
  BAD(++bad.effect.event.mask);
  BAD(bad.effect.writes ^= 1);
  BAD(bad.effect.code = S5_BAD_PROOF);
  BAD(++bad.effect.selected);
  ++h.caller;
  assert(APPLY(&plan) == (op == S5_ISSUE || op == S5_ABORT ? S5_DENIED : S5_BAD_PROOF));
  unchanged(l,&got);
  --h.caller;
  bad = plan;
  bad.before.b[0] ^= 1;
  bad.statement.b[0] ^= 1;
  assert(APPLY(&bad) == S5_STALE_STATE);
  unchanged(l,&got);
  if (op == S5_ISSUE || op == S5_SHARE || op == S5_COMBINE) {
    assert(s5_apply(&a->e.p,l,&h,wire,NULL,&bad,&got) == S5_BAD_PROOF);
    unchanged(l,&got);
  }
  if (op == S5_EXPIRE) ++h.height;
  else --h.height;
  assert(APPLY(&plan) == S5_BAD_PROOF);
  unchanged(l,&got);
  h.height = op == S5_EXPIRE ? 0 : 10;
  assert(APPLY(&bad) == (op == S5_EXPIRE ? S5_EARLY : S5_LATE));
  unchanged(l,&got);
  --wire.n;
  assert(APPLY(&bad) == S5_BAD_INPUT);
  unchanged(l,&got);
#undef BAD
#undef APPLY
}

static void verify_read(Play *a, const S5Ledger *l) {
  S5Reply got,bad;
  S5Proposal no;
  S4Digest anchor = l->digest;
  uint8_t b[100];
  Slice wire = {b,sizeof b};
  choose(a,S5_READ);
  assert(s5_pack_command(&a->command,b,sizeof b) == sizeof b);
  assert(s5_apply(&a->e.p,l,&a->host,wire,NULL,NULL,&got) == S5_OK);
  assert(!s5_proposal(&anchor,&a->host,wire,&got,&no));
  assert(s5_verified_read(&a->e.p,&anchor,wire,&got));
  {
    S5Request r = a->e.request;
    S4Digest claim = a->e.issue;
    S5Terms changed = r.terms;
#define REVIEW(x) s5_live_issue(&a->e.p,&anchor,&got,(x),&r,&claim)
    assert(REVIEW(9) == (l == &a->phase[S5_OPEN]));
    assert(!REVIEW(10));
    claim.b[1] ^= 1;
    assert(!REVIEW(9));
    ++changed.aborter;
    assert(s5_request(&a->e.p,&a->e.site,&changed,&r) && s5_issue_digest(&r,&claim));
    assert(!REVIEW(9));
    ++changed.id;
    assert(s5_request(&a->e.p,&a->e.site,&changed,&r) && s5_issue_digest(&r,&claim));
    assert(!REVIEW(9));
#undef REVIEW
  }
  bad = got;
  bad.selected ^= 1;
  assert(!s5_verified_read(&a->e.p,&anchor,wire,&bad));
  bad = got;
  bad.after.checkpoint.b[1] ^= 1;
  assert(!s5_verified_read(&a->e.p,&anchor,wire,&bad));
  bad = got;
  bad.after.slots[0].receipts[0].b[0] ^= 1;
  assert(!s5_verified_read(&a->e.p,&anchor,wire,&bad));
  bad = got;
  bad.writes = 1;
  assert(!s5_verified_read(&a->e.p,&anchor,wire,&bad));
  assert(!s5_live_issue(&a->e.p,&anchor,&bad,9,&a->e.request,&a->e.issue));
  anchor.b[1] ^= 1;
  assert(!s5_verified_read(&a->e.p,&anchor,wire,&got));
  assert(!s5_live_issue(&a->e.p,&anchor,&got,9,&a->e.request,&a->e.issue));
  b[2] = S5_ISSUE;
  assert(!s5_verified_read(&a->e.p,&l->digest,wire,&got));
}

int main(void) {
  Play a;
  unsigned op,mode,phase;
  for (mode = 0; mode < 2; ++mode) {
    play(&a,mode);
    for (op = S5_ISSUE; op <= S5_EXPIRE; ++op) verify_write(&a,op);
    for (phase = 0; phase < 5; ++phase) verify_read(&a,&a.phase[phase]);
  }
  puts("S5 proposal: 10 writes and 10 authenticated read examples, stale and tamper controls");
  return 0;
}
