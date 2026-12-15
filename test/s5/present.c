#include "shows.h"

static void attempt(unsigned mode, unsigned count) {
  Example e;
  S5View v,d,other;
  S5Private w,bad;
  S4Digest claim,changed,prior[S5_LEAVES];
  uint8_t data[S5_VIEW_MAX+1];
  unsigned i,len;
  example(&e,3,2,mode);
  e.site.leaves = S5_LEAVES;
  assert(s5_request(&e.p,&e.site,&e.terms,&e.request));
  for (i = 0; i < S5_LEAVES; ++i) prior[i] = e.p.keys[i%3];
  show(&e,7,prior,count,&v,&w);
  assert(s5_statement(&v,&claim));
#define TRY(x,y,z) s5_presentation(&e.p,&v,&(x),&(y),&(z))
  assert(TRY(v,claim,w) == S5_OK);
  assert(s5_presentation(&e.p,&v,&v,&claim,NULL) == S5_BAD_PROOF);
  len = s5_pack_view(&v,data,sizeof data);
  assert(len == (mode ? 216 : 180) && !s5_pack_view(&v,data,len-1));
  assert(s5_read_view((Slice){data,len},&d) && TRY(d,claim,w) == S5_OK);
  assert(!s5_read_view((Slice){data,len-1},&d));
  assert(!s5_read_view((Slice){data,len+1},&d));
  for (i = 0; i < len; ++i) {
    data[i] ^= 1;
    if (s5_read_view((Slice){data,len},&d)) {
      assert(s5_statement(&d,&changed) && !same_digest(changed,claim));
      assert(TRY(d,changed,w) == S5_WRONG_REQUEST);
    }
    data[i] ^= 1;
  }
  for (i = 0; i < 32; ++i) {
    changed = claim;
    changed.b[i] ^= 1;
    assert(TRY(v,changed,w) == S5_BAD_PROOF);
    bad = w;
    bad.opening.coins[i] ^= 1;
    assert(TRY(v,claim,bad) == S5_BAD_OPENING);
  }
  other = v;
  other.message.b[1] ^= 1;
  assert(s5_statement(&other,&changed));
  assert(s5_presentation(&e.p,&other,&other,&changed,&w) == S5_BAD_OPENING);
  other = v;
  other.site.mode ^= 1;
  other.site.chain = mode ? 0 : 1;
  other.count = mode ? 0 : 1;
  memset(&other.root,0,sizeof other.root);
  assert(s5_statement(&other,&changed));
  assert(TRY(other,changed,w) == S5_WRONG_REQUEST);
  assert(s5_presentation(&e.p,&other,&other,&changed,&w) == S5_BAD_PROOF);
  bad = w;
  ++bad.request.terms.id;
  assert(s5_bind(&bad.request,&bad.request.binding));
  assert(TRY(v,claim,bad) == S5_BAD_PROOF);
  bad = w;
  --bad.batch.count;
  assert(TRY(v,claim,bad) == S5_BAD_PROOF);
  bad = w;
  bad.cert.record = e.p.root;
  assert(TRY(v,claim,bad) == S5_BAD_PROOF);
  bad = w;
  bad.witnesses.at[2] = bad.witnesses.at[1];
  assert(TRY(v,claim,bad) == S5_BAD_PROOF);
  bad = w;
  ++bad.len;
  assert(TRY(v,claim,bad) == S5_BAD_PROOF);
  other = v;
  other.root = e.site.program;
  if (mode) {
    assert(s5_statement(&other,&changed) && TRY(other,changed,w) == S5_WRONG_REQUEST);
    assert(s5_presentation(&e.p,&other,&other,&changed,&w) == S5_BAD_PROOF);
    for (i = 0; i < w.len; ++i) {
      bad = w;
      bad.path[i] ^= 1;
      assert(TRY(v,claim,bad) == S5_BAD_PROOF);
    }
  } else assert(!s5_statement(&other,&changed));
  other = v;
  other.count = mode ? S5_LEAVES+1 : 1;
  assert(!s5_statement(&other,&changed));
#undef TRY
}

int main(void) {
  unsigned i;
  attempt(0,0);
  for (i = 0; i < S5_LEAVES; ++i) attempt(1,i);
  puts("S5 presentation: offline and four checkpoints, every public byte and private path");
  return 0;
}
