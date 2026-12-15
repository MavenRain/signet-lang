#include "compare.h"
#include "base/merkle.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { REPEAT = 128 };

static int same(Output x, Output y) { return !memcmp(x.b,y.b,32); }

static void controls(const Parameters *p, unsigned suite, Sample good) {
  unsigned i;
  Input message = message_frame(suite);
  Input leaf = leaf_frame(suite,1,good.item);
  Input node = node_frame(suite,good.sibling,reference_hash(p,leaf));
  Output result = reference_hash(p,message);
  assert(message.n == 136 && leaf.n == 53 && node.n == 89);
  assert(same(result,trial_hash(p,message)));
  assert(same(reference_hash(p,leaf),trial_hash(p,leaf)));
  assert(same(good.root,trial_hash(p,node)));
  assert(trial_verify(p,suite,good) == 1);
  for (i = 0; i < 32; ++i) {
    Sample bad = good;
    bad.root.b[i] ^= 1;
    assert(trial_verify(p,suite,bad) == 0);
    bad = good;
    bad.item.b[i] ^= 1;
    assert(trial_verify(p,suite,bad) == 0);
    bad = good;
    bad.sibling.b[i] ^= 1;
    assert(trial_verify(p,suite,bad) == 0);
  }
  for (i = 0; i < 32; i += 8) {
    Sample bad = good;
    memset(bad.sibling.b+i,255,8);
    assert(trial_verify(p,suite,bad) == (suite == 1 ? 0u : 2u));
  }
  if (suite == 3) {
    S4Tree t = {H_KEY,2,1};
    S4Digest root,item,expected;
    S4Path path = {.tree = t, .index = 1};
    assert(s4_frame(H_MESSAGE,(Slice){message.b,message.n},&expected) == REPLY_OK);
    assert(!memcmp(expected.b,result.b,32));
    memcpy(root.b,good.root.b,32);
    memcpy(item.b,good.item.b,32);
    memcpy(path.sibling[0].b,good.sibling.b,32);
    assert(s4_verify(t,&root,&item,&path) == S4_YES);
    path.index = 0;
    assert(s4_verify(t,&root,&item,&path) == S4_NO);
  }
  printf("S4 fixture %u message ",suite);
  reference_print(result);
  printf("S4 fixture %u root ",suite);
  reference_print(good.root);
}

static void measure(const Parameters *p, unsigned suite, Sample path) {
  static const unsigned work[] = {0,153600,672,472};
  unsigned i,rate = suite == 1 ? 136 : 56;
  unsigned message = 1+136/rate, tree = 2+53/rate+89/rate;
  Output want = reference_hash(p,message_frame(suite));
  clock_t t0 = clock(),t1,t2;
  for (i = 0; i < REPEAT; ++i)
    assert(same(trial_hash(p,message_frame(suite)),want));
  t1 = clock();
  for (i = 0; i < REPEAT; ++i) assert(trial_verify(p,suite,path) == 1);
  t2 = clock();
  assert(t0 != (clock_t)-1 && t1 != (clock_t)-1 && t2 != (clock_t)-1 && t0 <= t1 && t1 <= t2);
  assert(message == tree && tree == (suite == 1 ? 2u : 3u));
  printf("S4 trial %u: %u messages %.3f CPU ms, %u paths %.3f CPU ms, "
         "%u permutations and %u modeled products per operation\n",suite,
         REPEAT,1000.0*(t1-t0)/CLOCKS_PER_SEC,REPEAT,1000.0*(t2-t1)/CLOCKS_PER_SEC,
         tree,tree*work[suite]);
}

int main(void) {
  Parameters p;
  Sample input[3];
  unsigned i,j;
  reference_init(&p);
  for (i = 0; i < 3; ++i) {
    input[i] = sample_path(&p,i+1);
    controls(&p,i+1,input[i]);
    for (j = 0; j < i; ++j) assert(!same(input[i].root,input[j].root));
  }
  /* Rotate order so each trial has a turn in each position. */
  for (i = 0; i < 3; ++i)
    for (j = 0; j < 3; ++j) {
      unsigned k = (i+j)%3;
      measure(&p,k+1,input[k]);
    }
  return 0;
}
