#include "kernel/signer.h"

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdio.h>

/* Independent, one-letter transition for the three-member control. */
static unsigned collect(unsigned state, unsigned member) {
  unsigned mask = state & 7, bit = 1u << member;
  return mask & bit ? mask | 8 : mask | bit;
}

static void words(void) {
  unsigned len, limit = 1, histories = 0, count = 0, wrong = 0;
  for (len = 0; len <= 6; ++len, limit *= 3) {
    unsigned i;
    for (i = 0; i < limit; ++i) {
      unsigned j, v = i, w[6], start;
      Signer f = {0}, r = {0};
      for (j = 0; j < len; ++j) {
        w[j] = v % 3;
        v /= 3;
        f = signer_mul(f, signer_letter(w[j]));
      }
      for (j = len; j; --j) r = signer_mul(signer_letter(w[j - 1]), r);
      assert(f.set == r.set && f.last == r.last);
      for (start = 0; start < 16; ++start) {
        unsigned direct = start, naive = start;
        for (j = 0; j < len; ++j) {
          direct = collect(direct, w[j]);
          naive = collect(naive, w[len - 1 - j]);
        }
        assert(direct == signer_apply(f, 8, start));
        assert(direct == signer_apply(r, 8, start));
        wrong += direct != naive;
        ++count;
      }
      ++histories;
    }
  }
  assert(histories == 1093 && count == 17488 && wrong > 0);
  printf("S2 histories: %u words, %u readings, %u wrong reverse appends\n",
         histories, count, wrong);
}

static void products(void) {
  unsigned n, total = 0;
  for (n = 0; n <= 6; ++n) {
    unsigned flag = 1u << n, size = 0, mask, i, j, k;
    Signer all[256];
    for (mask = 0; mask < flag; ++mask) {
      all[size++] = (Signer){mask, 0};
      for (i = 1; i < flag; i *= 2)
        if (mask & i) all[size++] = (Signer){mask, i};
    }
    assert(size == flag + n * (flag / 2));
    for (i = 0; i < size; ++i)
      for (j = 0; j < size; ++j) {
        Signer ab = signer_mul(all[i], all[j]);
        int distinct = 0;
        for (k = 0; k < 2 * flag; ++k) {
          unsigned a = signer_apply(all[i], flag, k);
          unsigned b = signer_apply(all[j], flag, k);
          if (a != b) distinct = 1;
          assert(signer_apply(ab, flag, k) == signer_apply(all[j], flag, a));
          ++total;
        }
        assert(distinct == (i != j));
      }
  }
  printf("S2 signer products: %u state checks, all ranks separated\n", total);
}

int main(void) {
  words();
  products();
  return 0;
}
