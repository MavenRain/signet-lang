/* Independent truth-table controls for the one-name case. */
#include "kernel/internal.h"
#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>

static unsigned mask(Dnf p) {
  unsigned i, vertex, bits = 0;
  for (i = 0; i < p.count; ++i)
    for (vertex = 0; vertex < 4; ++vertex)
      if ((vertex & p.terms[i]) == p.terms[i]) bits |= 1u << vertex;
  return bits;
}

int main(void) {
  static const unsigned want[6][2] = {
    {0, 15}, {15, 0}, {10, 12}, {12, 10}, {8, 14}, {14, 8}
  };
  Arena arena;
  Machine m = {0};
  Diag diag;
  Kernel ctx = {0}, *k = &ctx;
  Dim terms[6], x, y, z;
  unsigned i, j, n;
  int ok;
  arena_init(&arena, (size_t)1 << 25);
  m.arena = &arena;
  m.diag = &diag;
  diag_init(&diag);
  k->m = &m;
  k->axes = 1;
  k->work = KERNEL_WORK;
  terms[0] = endpoint(0);
  terms[1] = endpoint(1);
  ok = axis(k, 0, &terms[2]);
  assert(ok);
  terms[3] = (Dim){terms[2].neg, terms[2].pos};
  ok = lattice(k, terms[2], terms[3], 1, &terms[4]);
  assert(ok);
  ok = lattice(k, terms[2], terms[3], 0, &terms[5]);
  assert(ok);
  for (i = 0; i < 6; i++) {
    assert(mask(terms[i].pos) == want[i][0] && mask(terms[i].neg) == want[i][1]);
    ok = substitute(k, terms[i], 1, &terms[2], &x);
    assert(ok && same_dim(x, terms[i]));
    for (j = 0; j < 6; j++) {
      ok = substitute(k, terms[i], 1, &terms[j], &x);
      assert(ok);
      for (n = 0; n < 6; n++) {
        ok = substitute(k, x, 1, &terms[n], &y);
        assert(ok);
        ok = substitute(k, terms[j], 1, &terms[n], &z);
        assert(ok);
        ok = substitute(k, terms[i], 1, &z, &z);
        assert(ok && same_dim(y, z));
      }
    }
  }
  assert(!diag.set);
  ok = substitute(k, terms[2], 0, NULL, &x);
  assert(!ok);
  assert(diag.set && !strcmp(diag.code, "DIM_SCOPE"));
  arena_release(&arena);
  puts("S2 interval: 6 paired masks, 216 substitution triples, missing image refused");
  return 0;
}
