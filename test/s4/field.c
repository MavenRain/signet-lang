/* Independent exact arithmetic. Divide an eight-limb product by p one
   bit at a time. Neither the word split nor the reduction uses gold_mul. */
#include "base/field.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <time.h>

#ifdef NDEBUG
#error Keep all field controls active
#endif

#define P UINT64_C(0xffffffff00000001)

static uint64_t reduce(const uint16_t d[8]) {
  uint16_t r[5] = {0};
  const uint16_t p[5] = {1, 0, 65535, 65535, 0};
  unsigned bits = 128, i;
  uint64_t x = 0;
  while (bits) {
    unsigned c, j;
    --bits;
    c = (d[bits / 16] >> (bits % 16)) & 1;
    for (i = 0; i < 5; ++i) {
      unsigned v = 2u * r[i] + c;
      r[i] = (uint16_t)v;
      c = v >> 16;
    }
    j = 5;
    while (j && r[j-1] == p[j-1]) --j;
    if (!j || r[j-1] > p[j-1]) {
      c = 0;
      for (i = 0; i < 5; ++i) {
        unsigned v = 65536u + r[i] - p[i] - c;
        r[i] = (uint16_t)v;
        c = v < 65536u;
      }
      assert(!c);
    }
    assert(!r[4]);
  }
  for (i = 4; i; --i) x = (x << 16) | r[i-1];
  assert(x < P);
  return x;
}

static uint64_t exact(uint64_t x, uint64_t y, int multiply) {
  uint16_t d[8] = {0};
  unsigned i, j, carry = 0;
  for (i = 0; i < 4; ++i) {
    unsigned a = (uint16_t)(x >> (16*i));
    if (multiply) {
      carry = 0;
      for (j = 0; j < 4; ++j) {
        unsigned s = a * (uint16_t)(y >> (16*j)) + d[i+j] + carry;
        d[i+j] = (uint16_t)s;
        carry = s >> 16;
      }
      d[i+4] = (uint16_t)carry;
    } else {
      unsigned s = a + (uint16_t)(y >> (16*i)) + carry;
      d[i] = (uint16_t)s;
      carry = s >> 16;
    }
  }
  if (!multiply) d[4] = (uint16_t)carry;
  return reduce(d);
}

static uint64_t power(uint64_t x, uint64_t n) {
  uint64_t r = 1;
  for (; n; n >>= 1) {
    if (n & 1) r = exact(r, x, 1);
    x = exact(x, x, 1);
  }
  return r;
}

static void order(void) {
  static const unsigned factors[] = {2, 3, 5, 17, 257, 65537};
  unsigned i;
  uint64_t n = P - 1;
  assert(GOLD_P == P && CHAR_BIT == 8 && UINT_MAX >= 4294967295u);
  assert(power(7, n) == 1);
  for (i = 0; i < sizeof factors / sizeof *factors; ++i) {
    unsigned q = factors[i], j;
    uint64_t a = power(7, (P-1)/q), b = P;
    assert(a > 1 && n % q == 0);
    for (j = 2; j <= q/j; ++j) assert(q % j != 0);
    do { n /= q; } while (n % q == 0);
    --a;
    while (b) {
      uint64_t r = a % b;
      a = b;
      b = r;
    }
    assert(a == 1);
  }
  assert(n == 1 && power(7, 4294967295u) == UINT64_C(1753635133440165772));
}

static void check(uint64_t x, uint64_t y) {
  GoldReply z;
  uint8_t b[8];
  unsigned i;
  gold_encode(b, x);
  for (i = 0; i < 8; ++i) assert(b[7-i] == (uint8_t)(x >> (8*i)));
  z = gold_decode(b, 8);
  assert(z.code == REPLY_OK && z.value == x);
  assert(gold_add(x,y) == exact(x,y,0));
  assert(gold_sub(x,y) == exact(x,P-y,0));
  assert(gold_mul(x,y) == exact(x,y,1));
  z = gold_inv(x);
  if (x) assert(z.code == REPLY_OK && z.value < P && exact(x,z.value,1) == 1);
  else assert(z.code == ZERO_DIVISOR && !z.value);
}

/* A verifier cost experiment only. Use F, F[X]/(X^2-7) and
   F[X]/(X^3-7). Coefficients are in increasing order. */
typedef struct { uint64_t v[3]; } Element;
/* Horner evaluation. The largest product exponent is 2d-2, so
   replacing X^d by 7 once per high coefficient suffices. */
static Element evaluate(unsigned d, Element x, const uint64_t c[65]) {
  Element y = {{c[64],0,0}};
  unsigned i,j,k;
  assert(1 <= d && d <= 3);
  for (i = 64; i; --i) {
    uint64_t row[5] = {0};
    for (j = 0; j < d; ++j)
      for (k = 0; k < d; ++k)
        row[j+k] = gold_add(row[j+k],gold_mul(y.v[j],x.v[k]));
    for (j = d; j < 2*d-1; ++j)
      row[j-d] = gold_add(row[j-d],gold_mul(7,row[j]));
    for (j = 0; j < d; ++j) y.v[j] = row[j];
    y.v[0] = gold_add(y.v[0],c[i-1]);
  }
  return y;
}

static void extension(unsigned d) {
  Element x = {{P-4, P/2, P-1}}, power_x = {{1,0,0}}, want = {{0,0,0}}, got;
  uint64_t c[65], constant;
  unsigned i,j,k;
  clock_t begin,end;
  if (d > 1) {
    assert((P-1) % d == 0 && power(7,(P-1)/d) != 1);
  }
  for (i = d; i < 3; ++i) x.v[i] = 0;
  /* Direct sum of powers. Reduce each monomial as soon as it occurs. */
  for (i = 0; i <= 64; ++i) {
    Element next = {{0,0,0}};
    c[i] = (P-1-i)*UINT64_C(0xd38e4a3b1b1f4357) % P;
    for (j = 0; j < d; ++j) {
      want.v[j] = exact(want.v[j],exact(power_x.v[j],c[i],1),0);
      for (k = 0; k < d; ++k) {
        unsigned slot = (j+k) % d;
        uint64_t z = exact(power_x.v[j],x.v[k],1);
        if (j+k >= d) z = exact(z,7,1);
        next.v[slot] = exact(next.v[slot],z,0);
      }
    }
    power_x = next;
  }
  got = evaluate(d,x,c);
  for (i = 0; i < 3; ++i) assert(got.v[i] == want.v[i]);
  constant = c[0];
  begin = clock();
  for (i = 0; i < 512; ++i) {
    c[0] = i;
    got = evaluate(d,x,c);
    assert(got.v[0] == gold_add(gold_sub(want.v[0],constant),i));
    for (j = 1; j < d; ++j) assert(got.v[j] == want.v[j]);
  }
  end = clock();
  assert(begin != (clock_t)-1 && end != (clock_t)-1 && end >= begin);
  printf("S4 F^%u: 512 degree 64 checks, %u base products each, %.3f CPU ms\n",
         d,64*(d*d+d-1),1000.0*(double)(end-begin)/CLOCKS_PER_SEC);
}

int main(void) {
  static const uint64_t bounds[] = {
    0, 1, 2, 3, 7, 65535, 65536, 4294967294u, 4294967295u, UINT64_C(4294967296),
    UINT64_C(4294967297), P/2, P/2+1, UINT64_C(1)<<63, P-4294967296u, P-2, P-1
  };
  unsigned i, j;
  uint64_t s = UINT64_C(0x3141592653589793);
  order();
  for (i = 1; i <= 3; ++i) extension(i);
  {
    uint8_t b[10] = {0};
    uint64_t invalid[] = {P, P+1, UINT64_MAX-1, UINT64_MAX};
    assert(gold_decode(NULL, 8).code == BAD_INPUT);
    assert(gold_decode(b, SIZE_MAX).code == BAD_INPUT);
    for (i = 0; i <= 10; ++i)
      assert(gold_decode(b, i).code == (i == 8 ? REPLY_OK : BAD_INPUT));
    for (i = 0; i < 4; ++i) {
      for (j = 0; j < 8; ++j) b[j+1] = (uint8_t)(invalid[i] >> (8*(7-j)));
      assert(gold_decode(b+1, 8).code == BAD_INPUT);
    }
    b[0] = 1;
    assert(gold_decode(b, 8).value == UINT64_C(0x01ffffffffffffff));
  }
  for (i = 0; i < sizeof bounds / sizeof *bounds; ++i)
    for (j = 0; j < sizeof bounds / sizeof *bounds; ++j) check(bounds[i], bounds[j]);
  for (i = 0; i < 16384; ++i) {
    uint64_t x = s % P;
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    check(x, s % P);
  }
  puts("S4 field: order of 7, 289 boundary pairs and 16384 generated pairs passed");
  return 0;
}
