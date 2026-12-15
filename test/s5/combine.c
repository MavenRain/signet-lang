#include "batch.h"

static void paths(unsigned n) {
  S4Paths paths;
  S4Digest one,root;
  S4Tree tree = s5_key_tree(n);
  unsigned i,j;
  Example e;
  example(&e,n,n,0);
  assert(s4_all_paths(tree,e.p.keys,n-1,&root,&paths) == BAD_INPUT);
  assert(s4_all_paths(tree,e.p.keys,n,&root,NULL) == BAD_INPUT);
  assert(s4_all_paths(tree,e.p.keys,n,&root,&paths) == REPLY_OK);
  assert(same_digest(root,e.p.root));
  for (i = 0; i < n; ++i) {
    S4Path p;
    uint8_t a[S4_PATH_CAP],b[S4_PATH_CAP];
    unsigned len;
    assert(s4_tree(tree,e.p.keys,n,i,&one,&p) == REPLY_OK && same_digest(one,root));
    len = s4_path_bytes(&p,a,sizeof a);
    assert(len && s4_path_bytes(&paths.at[i],b,sizeof b) == len && !memcmp(a,b,len));
    assert(s4_verify(tree,&root,e.p.keys+i,&paths.at[i]) == S4_YES);
    for (j = 0; j < tree.depth; ++j) {
      paths.at[i].sibling[j].b[7] ^= 1;
      assert(s4_verify(tree,&root,e.p.keys+i,&paths.at[i]) != S4_YES);
      paths.at[i].sibling[j].b[7] ^= 1;
    }
  }
}

static void covers(unsigned n, unsigned t, unsigned mode, unsigned mask) {
  Example e;
  S5Batch b,bad;
  S5Witnesses w;
  S5Certificate c,d;
  uint8_t bytes[S5_CERT_MAX+1],bits[4];
  uint32_t m;
  unsigned len,i;
  example(&e,n,t,mode);
  examples(&e,mask,&b,&w);
#define JOIN(x,y) s5_combine(&e.p,&e.site,&e.request,(x),&(y),&w,&c)
#define CHECK(x,y) s5_verify_certificate(&e.p,&e.site,&e.request,&(x),&(y),&w)
  assert(!JOIN(mask | (1u<<n),b));
  assert(!JOIN(mask | 0x80000000u,b));
  assert(!JOIN(0,b));
  if (b.count < t) { assert(!JOIN(mask,b)); return; }
  assert(JOIN(mask,b));
  assert(c.mask == mask && c.n == n && c.t == t && c.k == b.count);
  assert(CHECK(c,b));
  assert(same_digest(c.commitment,e.terms.commitment) && same_digest(c.root,e.p.root));
  assert(!same_digest(c.evidence,c.combined) && !same_digest(c.combined,c.record));
  assert(!same_digest(c.evidence,c.record));
  len = s5_pack_mask(n,mask,bits);
  assert(len == (n+7)/8 && bits[0] == (uint8_t)mask);
  if (len == 2) assert(bits[1] == mask>>8);
  assert(s5_read_mask(n,(Slice){bits,len},&m) && m == mask);
  assert(!s5_read_mask(n,(Slice){bits,len-1},&m));
  assert(!s5_read_mask(n,(Slice){bits,len+1},&m));
  if (n%8) {
    bits[len-1] |= 0x80;
    assert(!s5_read_mask(n,(Slice){bits,len},&m));
  }
  len = s5_pack_certificate(&c,bytes,sizeof bytes);
  assert(len && len <= S5_CERT_MAX && !s5_pack_certificate(&c,bytes,len-1));
  assert(s5_read_certificate((Slice){bytes,len},&d) && CHECK(d,b));
  assert(!s5_read_certificate((Slice){bytes,len-1},&d));
  assert(!s5_read_certificate((Slice){bytes,len+1},&d));
  if (n == 3 && t == 2 && mask == 7)
    for (i = 0; i < len; ++i) {
      bytes[i] ^= 1;
      assert(!s5_read_certificate((Slice){bytes,len},&d) || !CHECK(d,b));
      bytes[i] ^= 1;
    }
  bad = b;
  --bad.count;
  assert(!CHECK(c,bad));
  bad.count += 2;
  assert(!CHECK(c,bad));
  for (i = 0; i < b.count; ++i) {
    Slice save = w.at[i];
    unsigned j;
    bad = b;
    for (j = 32; j < b.parts[i].length; j += 32) {
      bad.parts[i].path[j+7] ^= 1;
      assert(!CHECK(c,bad));
      bad.parts[i].path[j+7] ^= 1;
    }
    bad.parts[i].index = n;
    assert(!CHECK(c,bad));
    bad = b;
    bad.parts[i].key.b[12] ^= 1;
    assert(!CHECK(c,bad));
    bad = b;
    bad.parts[i].response.b[4] ^= 1;
    assert(!CHECK(c,bad));
    d = c;
    d.receipts[i].b[5] ^= 1;
    assert(!CHECK(d,b));
    w.at[i].n = 31;
    assert(!CHECK(c,b));
    w.at[i] = save;
    if (i) {
      bad = b;
      bad.parts[i] = b.parts[0];
      assert(!CHECK(c,bad));
      bad.parts[0] = b.parts[i];
      w.at[i] = w.at[0];
      w.at[0] = save;
      assert(!CHECK(c,bad));
      w.at[0] = w.at[i];
      w.at[i] = save;
    }
  }
  d = c; d.mask ^= 1; assert(!CHECK(d,b));
  d = c; ++d.n; assert(!CHECK(d,b));
  d = c; --d.k; assert(!CHECK(d,b));
  d = c; ++d.t; assert(!CHECK(d,b));
  d = c; d.evidence.b[0] ^= 1; assert(!CHECK(d,b));
  d = c; d.combined.b[0] ^= 1; assert(!CHECK(d,b));
  d = c; d.record.b[0] ^= 1; assert(!CHECK(d,b));
  d = c; d.binding.b[0] ^= 1; assert(!CHECK(d,b));
  d = c; d.root.b[0] ^= 1; assert(!CHECK(d,b));
  d = c; d.commitment.b[0] ^= 1; assert(!CHECK(d,b));
  ++e.terms.id;
  assert(s5_request(&e.p,&e.site,&e.terms,&e.request));
  assert(!CHECK(c,b));
  assert(!JOIN(mask,b));
#undef CHECK
#undef JOIN
}

int main(void) {
  unsigned t,m,mode;
  for (t = 1; t <= S4_LEAVES; ++t) paths(t);
  for (mode = 0; mode <= 1; ++mode) {
    for (t = 1; t <= 3; ++t)
      for (m = 0; m < 8; ++m) covers(3,t,mode,m);
    covers(1,1,mode,1);
    covers(8,1,mode,128);
    covers(9,2,mode,257);
    covers(16,16,mode,65535);
    covers(16,1,mode,32768);
  }
  puts("S5 combine: 58 sets, both domains, every subset at n=3, all supplied entries");
  puts("S5 paths: 136 paths from 16 trees equal the individual paths");
  return 0;
}
