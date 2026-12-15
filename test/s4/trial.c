/* Timing harness. Never link this file into a checked program. */
#include "compare.h"
#include "base/field.h"
#include "base/hash.h"
#include "editor/digest.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>
#include <string.h>

void trial_permute(Word state[12]);

Input message_frame(unsigned suite) {
  Octet data[128];
  Part part = {data,128};
  unsigned i;
  for (i = 0; i < 128; ++i) data[i] = (Octet)i;
  return reference_frame(suite,H_MESSAGE,1,&part);
}

Input leaf_frame(unsigned suite, unsigned index, Output value) {
  Octet purpose = H_KEY, word[4];
  Part parts[] = {{&purpose,1},{word,4},{value.b,32}};
  s4_u32(word,index);
  return reference_frame(suite,H_LEAF,3,parts);
}

Input node_frame(unsigned suite, Output left, Output right) {
  Octet purpose = H_KEY, word[4] = {0};
  Part parts[] = {{&purpose,1},{word,4},{left.b,32},{right.b,32}};
  return reference_frame(suite,H_NODE,4,parts);
}

Sample sample_path(const Parameters *p, unsigned suite) {
  Sample sample;
  Output other,leaf;
  unsigned i;
  for (i = 0; i < 32; ++i) {
    other.b[i] = (Octet)(i+32);
    sample.item.b[i] = (Octet)i;
  }
  sample.sibling = reference_hash(p,leaf_frame(suite,0,other));
  leaf = reference_hash(p,leaf_frame(suite,1,sample.item));
  sample.root = reference_hash(p,node_frame(suite,sample.sibling,leaf));
  return sample;
}

static Word power(Word x, Word n) {
  Word y = x, bit = UINT64_C(1)<<63;
  assert(n);
  while (!(n & bit)) bit >>= 1;
  for (bit >>= 1; bit; bit >>= 1) {
    y = gold_mul(y,y);
    if (n & bit) y = gold_mul(y,x);
  }
  return y;
}

static void rescue(const Parameters *p, Word v[12]) {
  static const unsigned row[] = {7,23,8,26,13,10,9,7,6,22,21,8};
  unsigned half,i,j;
  for (half = 0; half < 14; ++half) {
    Word r[12];
    for (i = 0; i < 12; ++i) {
      Word a = p->rescue[12*half+i];
      for (j = 0; j < 12; ++j)
        a = gold_add(a,gold_mul(row[j],v[(i+j)%12]));
      r[i] = power(a,half%2 ? UINT64_C(10540996611094048183) : 7);
    }
    memcpy(v,r,sizeof r);
  }
}

Output trial_hash(const Parameters *p, Input in) {
  Output result;
  Word v[12] = {0};
  unsigned i,j,pos;
  assert(in.n >= 4 && in.n+56 <= sizeof in.b);
  if (in.b[1] == 1) {
    Digest d = keccak256((Bytes){in.b,in.n});
    memcpy(result.b,d.b,32);
    return result;
  }
  assert(in.b[1] == 2 || in.b[1] == 3);
  in.b[in.n++] = 1;
  while (in.n%56) in.b[in.n++] = 0;
  for (pos = 0; pos < in.n; pos += 56) {
    for (i = 0; i < 8; ++i) {
      Word x = 0;
      for (j = 0; j < 7; ++j) x = (x << 8) | in.b[pos+7*i+j];
      v[i] = gold_add(v[i],x);
    }
    if (in.b[1] == 2) rescue(p,v);
    else trial_permute(v);
  }
  for (i = 0; i < 4; ++i) gold_encode(result.b+8*i,v[i]);
  return result;
}

unsigned trial_verify(const Parameters *p, unsigned suite, Sample path) {
  Output leaf,root;
  if (suite != 1 && (!s4_canonical((Slice){path.item.b,32})
        || !s4_canonical((Slice){path.sibling.b,32}) || !s4_canonical((Slice){path.root.b,32})))
    return 2;
  leaf = trial_hash(p,leaf_frame(suite,1,path.item));
  root = trial_hash(p,node_frame(suite,path.sibling,leaf));
  return !memcmp(root.b,path.root.b,32);
}
