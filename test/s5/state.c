#include "steps.h"

static void issue_case(unsigned mode, unsigned ids, unsigned leaves) {
  Example e;
  S5Command c = {0};
  S5Witness w = {0};
  S5Host h = {0};
  S5Ledger initial,l,d;
  S5Reply r;
  unsigned i,j,len,limit = ids < leaves ? ids : leaves;
  uint8_t b[S5_LEDGER_MAX+1];
  example(&e,3,2,mode);
  e.site.retained = ids;
  e.site.leaves = leaves;
  assert(s5_start(&e.p,&e.site,&initial));
  assert(!initial.used && !initial.reserved && !initial.count && s5_ledger_valid(&e.p,&initial));
  h.height = 9;
  h.caller = 7;
  w.opening = &e.opening;
  l = initial;
  for (i = 0; i <= limit; ++i) {
    e.terms.id = i/2;
    h.caller = e.terms.issuer = (i%2 ? 9 : 7);
    e.opening.coins[0] = (uint8_t)i;
    assert(s5_commit(&e.opening,&e.terms.commitment));
    assert(s5_request(&e.p,&e.site,&e.terms,&c.request));
    assert(s5_issue_digest(&c.request,&c.claim));
    c.op = S5_READ;
    step(&e,&l,h,&c,NULL,S5_OK,&r);
    assert(!r.selected && !r.writes);
    c.op = S5_ISSUE;
    h.height = 10;
    ++h.caller;
    step(&e,&l,h,&c,NULL,S5_LATE,&r);
    h.height = 9;
    step(&e,&l,h,&c,NULL,S5_DENIED,&r);
    --h.caller;
    step(&e,&l,h,&c,NULL,i == limit ? S5_FULL : S5_BAD_PROOF,&r);
    step(&e,&l,h,&c,&w,i == limit ? S5_FULL : S5_OK,&r);
    if (i == limit) break;
    assert(r.writes == (256u | (1u<<i)) && !r.events && r.selected == i+1);
    l = r.after;
    assert(l.used == i+1 && l.reserved == i+1 && !l.count);
    assert(l.slots[i].phase == S5_OPEN && !l.slots[i].mask);
    assert(!same_digest(l.digest,initial.digest));
    len = s5_pack_ledger(&l,b,sizeof b);
    assert(len && len <= S5_LEDGER_MAX && !s5_pack_ledger(&l,b,len-1));
    assert(s5_read_ledger((Slice){b,len},&d) && !memcmp(&d,&l,sizeof l));
    assert(!s5_read_ledger((Slice){b,len-1},&d));
    assert(!s5_read_ledger((Slice){b,len+1},&d));
    if (ids == 1 && leaves == 1 && mode)
      for (j = 0; j < len; ++j) {
        b[j] ^= 1;
        assert(!s5_read_ledger((Slice){b,len},&d) || !s5_ledger_valid(&e.p,&d));
        b[j] ^= 1;
      }
    step(&e,&l,h,&c,NULL,S5_BAD_PROOF,&r);
    step(&e,&l,h,&c,&w,S5_OK,&r);
    assert(r.selected == i+1 && !r.writes);
    c.op = S5_READ;
    step(&e,&l,h,&c,NULL,S5_OK,&r);
    assert(r.selected == i+1 && !r.writes);
    c.op = S5_ISSUE;
    ++c.request.terms.expiry;
    assert(s5_bind(&c.request,&c.request.binding));
    step(&e,&l,h,&c,NULL,S5_WRONG_REQUEST,&r);
  }
  ++c.request.site.contract;
  assert(s5_bind(&c.request,&c.request.binding));
  step(&e,&l,h,&c,NULL,S5_WRONG_REQUEST,&r);
  e.terms.issuer = h.caller = 8;
  assert(s5_request(&e.p,&e.site,&e.terms,&c.request));
  step(&e,&l,h,&c,&w,S5_DENIED,&r);
  c.op = S5_READ;
  step(&e,&l,h,&c,NULL,S5_WRONG_REQUEST,&r);
  c.op = 255;
  step(&e,&l,h,&c,NULL,S5_BAD_INPUT,&r);
}

int main(void) {
  unsigned i,j,m;
  for (m = 0; m < 2; ++m)
    for (i = 1; i <= S5_SLOTS; ++i)
      for (j = 1; j <= S5_LEAVES; ++j) issue_case(m,i,j);
  puts("S5 issue and read: 32 cap pairs, two issuers, retry, conflict, no change on refusal");
  return 0;
}
