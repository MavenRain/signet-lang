#include "reference.h"
#include "base/merkle.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error Keep the Merkle assertions active
#endif

static Parameters parameters;
static Output levels[5][16];
static S4Digest items[16];
static unsigned shapes, positions;

static Output node(unsigned purpose, unsigned height, Output left, Output right) {
  Octet tag = (Octet)purpose, n[4] = {0,0,0,(Octet)height};
  const Part parts[] = {{&tag,1},{n,4},{left.b,32},{right.b,32}};
  return reference_hash(&parameters, reference_frame(3,4,4,parts));
}

/* Materialize the full independent reference tree, including all pads. */
static Output reference(S4Tree t) {
  unsigned i, h, width = 1u << t.depth;
  Octet purpose = (Octet)t.purpose;
  for (i = 0; i < width; ++i) {
    Octet index[4] = {0,0,0,(Octet)i};
    Part parts[] = {{&purpose,1},{index,4},{items[i].b,32}};
    int eligible = i < t.k;
    levels[0][i] = reference_hash(&parameters,
      reference_frame(3,eligible ? 2 : 3,eligible ? 3 : 2,parts));
    unsigned prior;
    for (prior = 0; prior < i; ++prior)
      assert(memcmp(levels[0][prior].b,levels[0][i].b,32));
  }
  for (h = 0; h < t.depth; ++h) {
    width /= 2;
    for (i = 0; i < width; ++i)
      levels[h+1][i] = node(t.purpose,h,levels[h][2*i],levels[h][2*i+1]);
  }
  return levels[t.depth][0];
}

static void shape(S4Tree t) {
  Output want = reference(t);
  S4Digest root;
  S4Path path;
  unsigned i, h;
  ReplyCode rc;
  rc = s4_tree(t,items,t.k,0,&root,NULL);
  assert(rc == REPLY_OK && !memcmp(root.b,want.b,32));
  for (i = 0; i < t.k; ++i) {
    Octet bytes[160], purpose = (Octet)t.purpose;
    Octet k[4] = {0,0,0,(Octet)t.k}, d[4] = {0,0,0,(Octet)t.depth};
    Octet index[4] = {0,0,0,(Octet)i}, siblings[128];
    Part parts[] = {{k,4},{d,4},{index,4},{siblings,32*t.depth}};
    Input f;
    unsigned n;
    S4Digest again, wrong;
    rc = s4_tree(t,items,t.k,i,&again,&path);
    assert(rc == REPLY_OK && !memcmp(root.b,again.b,32));
    for (h = 0; h < t.depth; ++h) {
      Output other = levels[h][(i >> h)^1];
      memcpy(siblings+32*h,other.b,32);
      assert(!memcmp(path.sibling[h].b,other.b,32));
    }
    f = reference_frame(3,purpose,4,parts);
    n = s4_path_bytes(&path,bytes,sizeof bytes);
    assert(n == 32+32*t.depth && n == f.n && !memcmp(f.b,bytes,n));
    assert(s4_path_bytes(&path,bytes,n-1) == 0);
    assert(s4_verify(t,&root,items+i,&path) == S4_YES);
    assert(s4_verify_bytes(t,&root,items+i,(Slice){bytes,n}) == S4_YES);
    wrong = root;
    wrong.b[31] ^= 1;
    assert(s4_verify(t,&wrong,items+i,&path) == S4_NO);
    wrong = items[i];
    wrong.b[31] ^= 1;
    assert(s4_verify(t,&root,&wrong,&path) == S4_NO);
    for (h = 0; h < t.depth; ++h) {
      path.sibling[h].b[7] ^= 1;
      assert(s4_verify(t,&root,items+i,&path) == S4_NO);
      path.sibling[h].b[7] ^= 1;
    }
    ++positions;
  }
  rc = s4_tree(t,items,t.k,t.k,&root,&path);
  assert(rc == BAD_INDEX);
  ++shapes;
}

static void invalid(void) {
  S4Tree t = {1,3,2};
  S4Path path;
  S4Digest root, bad = {{0}};
  Octet b[161];
  unsigned i,j,n;
  ReplyCode rc = s4_tree(t,items,3,1,&root,&path);
  assert(rc == REPLY_OK);
  n = s4_path_bytes(&path,b,sizeof b);
  assert(n == 96);
  assert(s4_verify_bytes(t,&root,items+1,(Slice){NULL,n}) == S4_MALFORMED);
  assert(s4_verify_bytes(t,&root,items+1,(Slice){b,SIZE_MAX}) == S4_MALFORMED);
  for (i = 0; i <= n+1; ++i)
    assert(s4_verify_bytes(t,&root,items+1,(Slice){b,i}) == (i == n ? S4_YES : S4_MALFORMED));
  for (i = 0; i < 32; ++i) {
    b[i] ^= 128;
    assert(s4_verify_bytes(t,&root,items+1,(Slice){b,n}) ==
           (i >= 24 && i < 28 ? S4_INELIGIBLE : S4_MALFORMED));
    b[i] ^= 128;
  }
  for (i = 32; i < n; i += 8) {
    Octet save[8];
    memcpy(save,b+i,8);
    memset(b+i,255,8);
    assert(s4_verify_bytes(t,&root,items+1,(Slice){b,n}) == S4_MALFORMED);
    memcpy(b+i,save,8);
  }
  for (i = 0; i < 32; ++i) {
    Octet temp = b[32+i];
    b[32+i] = b[64+i];
    b[64+i] = temp;
  }
  assert(s4_verify_bytes(t,&root,items+1,(Slice){b,n}) == S4_NO);
  assert(s4_verify((S4Tree){13,3,2},&root,items+1,&path) == S4_CONTEXT);
  assert(s4_verify((S4Tree){1,4,2},&root,items+1,&path) == S4_CONTEXT);
  path.index = 0;
  assert(s4_verify(t,&root,items+1,&path) == S4_NO);
  path.index = 3;
  assert(s4_verify(t,&root,items+1,&path) == S4_INELIGIBLE);
  assert(!s4_path_bytes(&path,b,sizeof b));
  assert(s4_verify((S4Tree){1,4,2},&root,items+1,&path) == S4_CONTEXT);
  memset(path.sibling[0].b,255,8);
  assert(s4_verify(t,&root,items+1,&path) == S4_MALFORMED);
  assert(s4_verify((S4Tree){1,4,2},&root,items+1,&path) == S4_MALFORMED);
  assert(s4_tree(t,items,3,1,&root,&path) == REPLY_OK);
  path.index = UINT32_MAX;
  assert(s4_verify(t,&root,items+1,&path) == S4_INELIGIBLE);
  path.index = 1;
  for (j = 0; j < 4; ++j) {
    memset(bad.b+8*j,255,8);
    assert(s4_verify(t,&bad,items+1,&path) == S4_MALFORMED);
    assert(s4_verify(t,&root,&bad,&path) == S4_MALFORMED);
    memset(bad.b+8*j,0,8);
  }
  assert(s4_tree((S4Tree){1,0,0},items,0,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree((S4Tree){1,17,5},items,17,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree((S4Tree){1,3,3},items,3,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree((S4Tree){13,3,1},items,3,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree((S4Tree){5,3,2},items,3,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree((S4Tree){13,1,UINT32_MAX},items,1,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree(t,items,2,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree(t,items,SIZE_MAX,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree(t,NULL,3,0,&root,NULL) == BAD_INPUT);
  assert(s4_tree(t,items,3,0,NULL,NULL) == BAD_INPUT);
  assert(s4_verify(t,&root,items,NULL) == S4_MALFORMED);
  assert(s4_verify(t,NULL,items,&path) == S4_MALFORMED);
  assert(s4_verify(t,&root,NULL,&path) == S4_MALFORMED);
  memset(items[0].b,255,8);
  assert(s4_tree(t,items,3,3,&root,NULL) == BAD_INPUT);
  memset(items[0].b,0,8);
}

int main(void) {
  const unsigned purposes[] = {1,13,19,23};
  unsigned i,d,k;
  reference_init(&parameters);
  for (i = 0; i < 16; ++i) items[i].b[31] = (Octet)(i%3);
  for (i = 0; i < 4; ++i)
    for (d = 0; d <= 4; ++d)
      for (k = 1; k <= (1u << d); ++k)
        if (i || !d || k > (1u << (d-1))) shape((S4Tree){purposes[i],k,d});
  assert(shapes == 109 && positions == 694);
  invalid();
  printf("S4 trees: %u shapes and %u eligible paths with changes and refusals\n",shapes,positions);
  return 0;
}
