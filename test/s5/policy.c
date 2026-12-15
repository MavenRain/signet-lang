#include "protocol/relations.h"
#include "../s4/reference.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error "the relation controls need assertions"
#endif

static void bound(const S5Policy *p, Slice witness) {
  Parameters parameters;
  unsigned char a[] = {0,0,0,5}, b[] = {0,0,0,7}, c[] = {0,0,0,9};
  unsigned char n[] = {0,0,0,3}, t[] = {0,0,0,2}, i[] = {0,0,0,1};
  Part policy[] = {{a,4},{b,4},{c,4},{n,4},{t,4},{p->root.b,32}};
  Part member[] = {{p->id.b,32},{a,4},{i,4},{p->keys[1].b,32},{p->root.b,32}};
  S5Possession claim;
  Part response[] = {{witness.data,32},{claim.statement.b,32}};
  Output want;
  Input wire;
  unsigned j;
  S4Digest out;
  reference_init(&parameters);
  want = reference_hash(&parameters,reference_frame(3,28,6,policy));
  assert(!memcmp(p->id.b,want.b,32));
  wire = reference_frame(3,24,5,member);
  want = reference_hash(&parameters,wire);
  memcpy(claim.statement.b,want.b,32);
  want = reference_hash(&parameters,reference_frame(3,29,2,response));
  memcpy(claim.binding.b,want.b,32);
  assert(s5_possession(p,5,1,witness,&claim));
  assert(!s5_possession(p,6,1,witness,&claim));
  assert(!s5_possession(p,5,0,witness,&claim));
  assert(!s5_possession(p,5,3,witness,&claim));
  for (j = 0; j < 32; ++j) {
    claim.statement.b[j] ^= 1;
    assert(!s5_possession(p,5,1,witness,&claim));
    claim.statement.b[j] ^= 1;
    claim.binding.b[j] ^= 1;
    assert(!s5_possession(p,5,1,witness,&claim));
    claim.binding.b[j] ^= 1;
  }
  assert(s5_frame(H_REGISTER,(Slice){wire.b,wire.n},&out));
  assert(!memcmp(out.b,claim.statement.b,32));
  assert(!s5_frame(H_POLICY,(Slice){wire.b,wire.n},&out));
  for (j = 0; j < wire.n; ++j) assert(!s5_frame(H_REGISTER,(Slice){wire.b,j},&out));
  assert(!s5_frame(H_REGISTER,(Slice){wire.b,wire.n+1},&out));
  for (j = 0; j < 4; ++j) {
    Input bad = wire;
    bad.b[j] ^= 1;
    assert(!s5_frame(H_REGISTER,(Slice){bad.b,bad.n},&out));
    bad = wire;
    memset(bad.b+8+j*8,255,8);
    assert(!s5_frame(H_REGISTER,(Slice){bad.b,bad.n},&out));
  }
}

int main(void) {
  S5Rules rules = {5,7,9,1};
  S5Member members[S4_LEAVES];
  uint8_t examples[S4_LEAVES][32];
  unsigned i, j, n, thresholds = 0, paths = 0;
  S5Policy p, q;
  S4Digest root;
  S4Path path;
  for (i = 0; i < S4_LEAVES; ++i) {
    for (j = 0; j < 32; ++j) examples[i][j] = (uint8_t)(i+j);
    members[i].index = i;
    members[i].witness = (Slice){examples[i],32};
    assert(s4_hash(H_KEY,1,&members[i].witness,&members[i].key) == REPLY_OK);
  }
  assert(s5_register(rules,5,members,0,&p) == REG_LIMIT);
  assert(s5_register(rules,5,members,17,&p) == REG_LIMIT);
  for (n = 1; n <= S4_LEAVES; ++n) {
    rules.t = 0;
    assert(s5_register(rules,5,members,n,&p) == REG_LIMIT);
    rules.t = n+1;
    assert(s5_register(rules,5,members,n,&p) == REG_LIMIT);
    for (rules.t = 1; rules.t <= n; ++rules.t) {
      assert(s5_register(rules,5,members,n,&p) == REG_OK);
      assert(s5_policy_valid(&p) && p.n == n && p.rules.t == rules.t);
      assert(s5_allows(&p,7) && s5_allows(&p,9) && !s5_allows(&p,0) && !s5_allows(&p,8));
      if (n == 3 && rules.t == 2) bound(&p,members[1].witness);
      ++thresholds;
    }
    for (i = 0; i < n; ++i) {
      S4Tree tree = s5_key_tree(n);
      assert(s4_tree(tree,p.keys,n,i,&root,&path) == REPLY_OK);
      assert(!memcmp(root.b,p.root.b,32));
      assert(s4_verify(tree,&p.root,&members[i].key,&path) == S4_YES);
      ++paths;
    }
    q = p;
    q.root.b[9] ^= 1;
    assert(!s5_policy_valid(&q));
    q = p;
    q.rules.issuer++;
    assert(!s5_policy_valid(&q));
    q = p;
    q.rules.t = n-1;
    assert(!s5_policy_valid(&q));
    q = p;
    q.keys[n-1].b[31] ^= 1;
    assert(!s5_policy_valid(&q));
  }
  rules.t = 2;
  assert(s5_register(rules,6,members,3,&p) == REG_DENIED);
  for (i = 0; i < 3; ++i) {
    S5Rules r = rules;
    r.other = i == 0 ? 7 : i == 1 ? 6 : 0;
    if (i == 2) r.issuer = 0;
    assert(s5_register(r,5,members,3,&p) == REG_ISSUERS);
  }
  for (i = 0; i < 16; ++i) {
    S5Member saved = members[i];
    members[i].index = (i+1)%16;
    assert(s5_register(rules,5,members,16,&p) == REG_INDEX);
    members[i] = saved;
    members[i].witness = members[(i+1)%16].witness;
    assert(s5_register(rules,5,members,16,&p) == REG_POSSESSION);
    members[i].key = members[(i+1)%16].key;
    assert(s5_register(rules,5,members,16,&p) == REG_DUPLICATE);
    members[i] = saved;
  }
  assert(thresholds == 136 && paths == 136);
  puts("S5 registration: 136 thresholds, 136 paths, authority, possession and changes passed");
  return 0;
}
