#include "steps.h"
#include "batch.h"

static void maximum(unsigned mode) {
  static const unsigned order[] = {3,1,0,2};
  Example e;
  S5Host h = {7,9,NULL};
  S5Ledger l,restored;
  S5Request requests[4];
  S5Command c = {0};
  S5Witness w = {0};
  S5Reply r;
  S5Batch deliveries[4],sorted;
  S5Certificate saved[4],received;
  S5Witnesses keys;
  uint8_t bytes[S5_LEDGER_MAX+1];
  uint8_t encoded[S5_ANSWER_MAX+1],scope[100];
  unsigned i,j,n;
  S4Digest other;
  example(&e,16,16,mode);
  e.site.leaves = 4;
  w.opening = &e.opening;
  assert(s5_start(&e.p,&e.site,&l));
  c.op = S5_ISSUE;
  for (i = 0; i < 4; ++i) {
    e.opening.coins[3] = (uint8_t)i;
    e.terms.id = i;
    assert(s5_commit(&e.opening,&e.terms.commitment));
    assert(s5_request(&e.p,&e.site,&e.terms,&requests[i]));
    c.request = requests[i];
    assert(s5_issue_digest(&c.request,&c.claim));
    step(&e,&l,h,&c,&w,S5_OK,&r);
    l = r.after;
    assert(l.reserved == i+1 && l.used == i+1);
  }
  for (i = 0; i < 4; ++i) {
    unsigned slot = order[i];
    S5Batch *delivery = &deliveries[slot];
    S5Batch missing;
    c.request = e.request = requests[slot];
    c.op = S5_SHARE;
    examples(&e,65535,&c.batch,&keys);
    delivery->count = 16;
    for (j = 0; j < 16; ++j) {
      unsigned ix = (15-j+slot)%16;
      delivery->parts[j] = c.share = c.batch.parts[ix];
      w.key = keys.at[ix];
      step(&e,&l,h,&c,&w,S5_OK,&r);
      assert(r.selected == slot+1);
      l = r.after;
    }
    missing = *delivery;
    --missing.count;
    assert(!s5_holder_evidence(&e.p,&l.digest,&l,&e.request,&missing,&sorted));
    missing = *delivery;
    missing.parts[3] = missing.parts[4];
    assert(!s5_holder_evidence(&e.p,&l.digest,&l,&e.request,&missing,&sorted));
    missing = *delivery;
    missing.parts[4].response.b[9] ^= 1;
    assert(!s5_holder_evidence(&e.p,&l.digest,&l,&e.request,&missing,&sorted));
    assert(s5_holder_evidence(&e.p,&l.digest,&l,&e.request,delivery,&sorted));
    assert(!s5_recover(&e.p,&l.digest,&l,&e.request,delivery,&sorted,&received));
    for (j = 0; j < 16; ++j) assert(sorted.parts[j].index == j);
    c.batch = sorted;
    w.keys = &keys;
    c.op = S5_COMBINE;
    assert(s5_combine(&e.p,&e.site,&e.request,65535,&sorted,&keys,&c.cert));
    saved[slot] = c.cert;
    step(&e,&l,h,&c,&w,S5_OK,&r);
    l = r.after;
    assert(r.events == 1 && r.event.id == slot && r.event.mask == 65535);
    assert(s5_pack_answer(c.op,&r,encoded,sizeof encoded) == 727);
    assert(s5_pack_certificate(&c.cert,bytes,sizeof bytes) == 718);
    assert(!memcmp(encoded+9,bytes,718));
    assert(r.writes == (256u | (1u<<slot) | (1u<<(4+i))));
    assert(l.count == i+1 && l.slots[slot].position == i+1 && l.reserved == 3-i);
    step(&e,&l,h,&c,&w,S5_CLOSED,&r);
  }
  n = s5_pack_ledger(&l,bytes,sizeof bytes);
  assert(n == 2736 && n == S5_LEDGER_MAX && !s5_pack_ledger(&l,bytes,n-1));
  assert(s5_read_ledger((Slice){bytes,n},&restored));
  assert(!memcmp(&restored,&l,sizeof l) && s5_ledger_valid(&e.p,&restored));
  c.op = S5_READ;
  assert(s5_pack_command(&c,scope,sizeof scope) == sizeof scope);
  step(&e,&l,h,&c,NULL,S5_OK,&r);
  n = s5_pack_answer(c.op,&r,encoded,sizeof encoded);
  assert(n == 2749 && n == S5_ANSWER_MAX);
  {
    Slice wire = {scope,sizeof scope};
    S5Reply read;
    for (i = 0; i < n; ++i)
      assert(!s5_read_answer(&e.p,&l.digest,wire,(Slice){encoded,i},&read));
    assert(!s5_read_answer(&e.p,&l.digest,wire,(Slice){encoded,n+1},&read));
    assert(s5_read_answer(&e.p,&l.digest,wire,(Slice){encoded,n},&read));
    assert(!memcmp(&read,&r,sizeof read));
  }
  for (i = 0; i < 4; ++i) {
    S4Path path;
    const S5Slot *s = &l.slots[i];
    assert(s5_recover(&e.p,&l.digest,&l,&requests[i],deliveries+i,&sorted,&received));
    assert(!memcmp(&received,&saved[i],sizeof received));
    assert(!s5_recover(&e.p,&l.digest,&l,&requests[i],deliveries+(i+1)%4,&sorted,&received));
    for (j = 0; j < 16; ++j) assert(sorted.parts[j].index == j);
    assert(s5_holder_evidence(&e.p,&l.digest,&l,&requests[i],deliveries+i,&sorted));
    assert(!s5_holder_evidence(&e.p,&l.digest,&l,&requests[i],deliveries+(i+1)%4,&sorted));
    other = l.digest;
    other.b[0] ^= 1;
    assert(!s5_recover(&e.p,&other,&l,&requests[i],deliveries+i,&sorted,&received));
    assert(!s5_holder_evidence(&e.p,&other,&l,&requests[i],deliveries+i,&sorted));
    assert(!s5_inclusion(&e.p,&other,&l,&requests[i],&path));
    assert(s5_inclusion(&e.p,&l.digest,&l,&requests[i],&path) == (int)mode);
    if (mode) {
      assert(path.index == s->position-1);
      assert(s4_verify((S4Tree){13,4,2},&l.checkpoint,&s->record,&path) == S4_YES);
    }
  }
}

int main(void) {
  maximum(0);
  maximum(1);
  puts("S5 capacity: two 2736-byte ledgers, 128 deliveries, order 3 1 0 2, four chain paths");
  return 0;
}
