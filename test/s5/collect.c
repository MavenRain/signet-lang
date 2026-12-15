#include "steps.h"
#include "batch.h"

static void collect(unsigned n, unsigned t, unsigned mode, const unsigned *order, unsigned k,
                    S4Digest *identity) {
  Example e;
  S5Ledger l,saved;
  S5Witness w = {0};
  S5Command c = {0};
  S5Host h = {7,9,NULL};
  S5Reply r;
  S5Witnesses keys;
  S4Digest prior;
  unsigned i,mask = 0;
  example(&e,n,t,mode);
  assert(s5_start(&e.p,&e.site,&l));
  c.request = e.request;
  c.claim = e.issue;
  c.op = S5_ISSUE;
  w.opening = &e.opening;
  step(&e,&l,h,&c,&w,S5_OK,&r);
  l = r.after;
  saved = l;
  for (i = 0; i < k; ++i) {
    unsigned j = order[i];
    c.op = S5_SHARE;
    w.key = e.members[j].witness;
    example_share(&e,j,&c.share);
    c.share.index = UINT32_MAX;
    step(&e,&l,h,&c,NULL,S5_NOT_MEMBER,&r);
    h.height = 10;
    step(&e,&l,h,&c,NULL,S5_LATE,&r);
    h.height = 9;
    c.share.index = j;
    c.share.key = e.p.root;
    step(&e,&l,h,&c,NULL,S5_NOT_MEMBER,&r);
    c.share.key = e.p.keys[j];
    c.share.challenge.b[0] ^= 1;
    step(&e,&l,h,&c,&w,S5_BAD_PROOF,&r);
    c.share.challenge.b[0] ^= 1;
    step(&e,&l,h,&c,NULL,S5_BAD_PROOF,&r);
    step(&e,&l,h,&c,&w,S5_OK,&r);
    mask |= 1u<<j;
    assert(r.writes == 257 && !r.events && r.after.slots[0].mask == mask);
    l = r.after;
    prior = l.slots[0].receipts[j];
    step(&e,&l,h,&c,NULL,S5_DUPLICATE,&r);
    assert(same_digest(prior,r.after.slots[0].receipts[j]));
    c.op = S5_ISSUE;
    step(&e,&l,h,&c,&w,S5_OK,&r);
    assert(!r.writes && r.selected == 1 && r.after.slots[0].mask == mask);
  }
  examples(&e,mask,&c.batch,&keys);
  w.keys = &keys;
  assert(s5_combine(&e.p,&e.site,&c.request,mask,&c.batch,&keys,&c.cert));
  c.op = S5_COMBINE;
  step(&e,&saved,h,&c,NULL,S5_MISSING,&r);
  step(&e,&l,h,&c,NULL,S5_BAD_PROOF,&r);
  --c.batch.count;
  step(&e,&l,h,&c,&w,S5_BAD_PROOF,&r);
  ++c.batch.count;
  c.cert.record.b[0] ^= 1;
  step(&e,&l,h,&c,&w,S5_BAD_PROOF,&r);
  c.cert.record.b[0] ^= 1;
  if (k > t) {
    S5Command subset = c;
    --subset.batch.count;
    assert(s5_combine(&e.p,&e.site,&c.request,mask^(1u<<c.batch.parts[k-1].index),
                      &subset.batch,&keys,&subset.cert));
    step(&e,&l,h,&subset,&w,S5_BAD_PROOF,&r);
  }
  step(&e,&l,h,&c,&w,S5_OK,&r);
  assert(r.selected == 1 && r.writes == 273 && r.events == 1);
  assert(r.event.id == e.terms.id && r.event.issuer == e.terms.issuer && r.event.mask == mask
         && r.event.t == t && same_digest(r.event.root,e.p.root)
         && same_digest(r.event.commitment,e.terms.commitment)
         && same_digest(r.event.record,c.cert.record));
  l = r.after;
  assert(l.count == 1 && !l.reserved && l.slots[0].phase == S5_DONE
         && l.slots[0].position == 1 && same_digest(l.slots[0].record,r.event.record));
  if (identity) {
    if (order[0] == 0 && order[1] == 1) *identity = l.digest;
    assert(same_digest(*identity,l.digest));
  }
  step(&e,&l,h,&c,&w,S5_CLOSED,&r);
  c.op = S5_ISSUE;
  step(&e,&l,h,&c,&w,S5_CLOSED,&r);
  c.op = S5_READ;
  step(&e,&l,h,&c,NULL,S5_OK,&r);
  assert(r.selected == 1 && !r.writes && r.after.slots[0].mask == mask);
}

static void release(unsigned mode) {
  Example e;
  S5Ledger l;
  S5Witness w = {0};
  S5Command c = {0};
  S5Host h = {7,9,NULL};
  S5Reply r;
  unsigned i;
  example(&e,3,2,mode);
  e.site.leaves = 1;
  assert(s5_start(&e.p,&e.site,&l));
  w.opening = &e.opening;
  for (i = 0; i <= e.site.retained; ++i) {
    e.opening.coins[0] = (uint8_t)i;
    ++e.terms.id;
    assert(s5_commit(&e.opening,&e.terms.commitment));
    assert(s5_request(&e.p,&e.site,&e.terms,&c.request));
    assert(s5_issue_digest(&c.request,&c.claim));
    c.op = S5_ISSUE;
    step(&e,&l,h,&c,&w,i == e.site.retained ? S5_FULL : S5_OK,&r);
    if (i == e.site.retained) break;
    l = r.after;
    assert(l.used == i+1 && l.reserved == 1 && !l.count);
    c.op = S5_ABORT;
    step(&e,&l,h,&c,NULL,S5_DENIED,&r);
    h.height = 10;
    step(&e,&l,h,&c,NULL,S5_LATE,&r);
    h.height = 9;
    c.op = S5_EXPIRE;
    step(&e,&l,h,&c,NULL,S5_EARLY,&r);
    if (i%2) h.height = 10;
    else { c.op = S5_ABORT; h.caller = e.terms.aborter; }
    step(&e,&l,h,&c,NULL,S5_OK,&r);
    l = r.after;
    assert(l.slots[i].phase == (i%2 ? S5_EXPIRED : S5_ABORTED));
    assert(!r.events && !l.reserved && !l.count && l.used == i+1);
    step(&e,&l,h,&c,NULL,S5_CLOSED,&r);
    c.op = S5_ISSUE;
    h.caller = 7;
    h.height = 9;
    step(&e,&l,h,&c,&w,S5_CLOSED,&r);
  }
}

int main(void) {
  static const unsigned orders[][3] = {
    {0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}
  };
  unsigned mode,i,all[S4_LEAVES];
  S4Digest same;
  for (i = 0; i < S4_LEAVES; ++i) all[i] = S4_LEAVES-i-1;
  for (mode = 0; mode < 2; ++mode) {
    for (i = 0; i < 6; ++i) {
      collect(3,2,mode,orders[i],2,NULL);
      collect(3,2,mode,orders[i],3,&same);
    }
    collect(1,1,mode,orders[0],1,NULL);
    collect(16,16,mode,all,16,NULL);
    release(mode);
  }
  puts("S5 collection: 28 completions, all six orders, retry, terminal IDs, leaf release");
  return 0;
}
