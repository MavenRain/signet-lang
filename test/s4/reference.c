#include "reference.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error This is a checked comparison
#endif

#define P UINT64_C(0xffffffff00000001)

static Word plus(Word a, Word b) {
  Word z = a + b;
  if (z < a) return z + UINT64_C(0xffffffff);
  return z >= P ? z - P : z;
}

static Word times(Word a, Word b) {
  Word z = 0;
  while (b) {
    if (b & 1) z = plus(z, a);
    a = plus(a, a);
    b >>= 1;
  }
  return z;
}

static Word pow_mod(Word x, Word n) {
  Word y = 1;
  while (n) {
    if (n & 1) y = times(y, x);
    n >>= 1;
    x = times(x, x);
  }
  return y;
}

static Word rol(Word x, unsigned r) { return (x << r) | (x >> (64-r)); }

/* Use an in-place rho and pi cycle, with fixed iota words. */
static void keccak_f(Word a[25]) {
  static const Word rc[] = {
    0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
    0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
    0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
    0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
    0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
    0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL
  };
  unsigned r, i, j;
  for (r = 0; r < 24; ++r) {
    Word b[5] = {0}, t;
    unsigned x = 1, y = 0;
    for (i = 0; i < 25; ++i) b[i%5] ^= a[i];
    for (i = 0; i < 25; ++i) a[i] ^= b[(i+4)%5] ^ rol(b[(i+1)%5], 1);
    t = a[1];
    for (i = 1; i <= 24; ++i) {
      unsigned next = (2*x + 3*y)%5;
      Word old;
      x = y;
      y = next;
      old = a[x+5*y];
      a[x+5*y] = rol(t, (i*(i+1)/2)%64);
      t = old;
    }
    for (i = 0; i < 25; i += 5) {
      memcpy(b, a+i, sizeof b);
      for (j = 0; j < 5; ++j) a[i+j] ^= ~b[(j+1)%5] & b[(j+2)%5];
    }
    a[0] ^= rc[r];
  }
}

static void keccak(const Octet *in, unsigned n, unsigned suffix, Octet *out, unsigned len) {
  Word a[25] = {0};
  unsigned i;
  for (i = 0; i < n; ++i) {
    a[(i/8)%17] ^= (Word)in[i] << (8*(i%8));
    if (i%136 == 135) keccak_f(a);
  }
  a[(i/8)%17] ^= (Word)suffix << (8*(i%8));
  a[16] ^= UINT64_C(1) << 63;
  for (i = 0; i < len; ++i) {
    if (!(i%136)) keccak_f(a);
    out[i] = (Octet)(a[(i/8)%17] >> (8*(i%8)));
  }
}

static unsigned step(Octet *s, unsigned *index) {
  unsigned i = *index;
  unsigned x = s[i] ^ s[(i+13)%80] ^ s[(i+23)%80] ^ s[(i+38)%80]
    ^ s[(i+51)%80] ^ s[(i+62)%80];
  s[i] = (Octet)x;
  *index = (i+1)%80;
  return x;
}

void reference_init(Parameters *p) {
  static const Octet label[] = "RPO(18446744069414584321,12,4,128)";
  static const unsigned fields[] = {1, 0, 64, 12, 8, 22, 0x3fffffff};
  static const unsigned widths[] = {2, 4, 12, 12, 10, 10, 30};
  static const Octet empty[32] = {
    197,210,70,1,134,247,35,60,146,126,125,178,220,199,3,192,
    229,0,182,83,202,130,39,59,123,250,216,4,93,133,164,112
  };
  Octet s[80], stream[1512];
  unsigned i, j, n = 0, pos = 0, pairs = 0;
  keccak(NULL, 0, 1, stream, 32);
  assert(!memcmp(stream, empty, sizeof empty));
  keccak(label, sizeof label-1, 31, stream, sizeof stream);
  for (i = 0; i < 168; ++i) {
    Word x = 0;
    for (j = 9; j; --j) x = plus(times(x, 256), stream[9*i+j-1]);
    p->rescue[i] = x;
  }
  for (i = 0; i < 7; ++i)
    for (j = widths[i]; j; --j) s[n++] = (fields[i] >> (j-1)) & 1;
  assert(n == 80);
  for (i = 0; i < 160; ++i) step(s, &pos);
  for (i = 0; i < 118;) {
    Word c = 0;
    for (j = 0; j < 64;) {
      unsigned take = step(s, &pos);
      unsigned bit = step(s, &pos);
      ++pairs;
      assert(pairs <= 100000);
      if (take) {
        c = (c << 1) | bit;
        ++j;
      }
    }
    if (c < P) p->grain[i++] = c;
  }
}

static void mix(Word *v, unsigned mode) {
  static const unsigned row[] = {7,23,8,26,13,10,9,7,6,22,21,8};
  static const unsigned m[] = {2,3,1,1};
  const Word half = P/2+1, q = P-P/4, eighth = P-P/8;
  const Word diag[] = {P-2,1,2,half,3,4,P-half,P-3,P-4,q,P-q,eighth};
  Word r[12] = {0};
  unsigned i,j;
  for (i = 0; i < 12; ++i) {
    for (j = 0; j < 12; ++j) {
      Word coefficient;
      if (mode == 2) coefficient = row[(j+12-i)%12];
      else if (mode == 3) coefficient = m[(j+12-i)%4] * (1u + (i/4 == j/4));
      else coefficient = i == j ? plus(1, diag[i]) : 1;
      r[i] = plus(r[i], times(v[j], coefficient));
    }
  }
  memcpy(v, r, sizeof r);
}

void reference_permute(const Parameters *p, unsigned suite, Word v[12]) {
  unsigned i, j, n = 0;
  if (suite == 2) {
    for (i = 0; i < 14; ++i) {
      mix(v, 2);
      for (j = 0; j < 12; ++j)
        v[j] = pow_mod(plus(v[j], p->rescue[n++]), i%2 ? UINT64_C(10540996611094048183) : 7);
    }
    assert(n == 168);
    return;
  }
  assert(suite == 3);
  mix(v, 3);
  for (i = 0; i < 30; ++i) {
    int partial = i >= 4 && i < 26;
    for (j = 0; j < (partial ? 1u : 12u); ++j) v[j] = pow_mod(plus(v[j], p->grain[n++]), 7);
    mix(v, partial ? 4 : 3);
  }
  assert(n == 118);
}

Input reference_frame(unsigned suite, unsigned tag, unsigned count, const Part parts[]) {
  Input f = {{0},4};
  unsigned i, j;
  f.b[0] = 1;
  f.b[1] = (Octet)suite;
  f.b[2] = (Octet)tag;
  f.b[3] = (Octet)count;
  for (i = 0; i < count; ++i) {
    unsigned n = parts[i].n;
    assert(f.n+4 <= sizeof f.b && n <= sizeof f.b-f.n-4);
    for (j = 4; j; --j) f.b[f.n++] = (Octet)(n >> (8*(j-1)));
    if (n) memcpy(f.b+f.n, parts[i].p, n);
    f.n += n;
  }
  return f;
}

Output reference_hash(const Parameters *p, Input in) {
  Output out;
  Word v[12] = {0};
  unsigned i, j, pos;
  assert(in.n >= 4 && in.n + 56 <= sizeof in.b);
  if (in.b[1] == 1) {
    keccak(in.b, in.n, 1, out.b, 32);
    return out;
  }
  in.b[in.n++] = 1;
  while (in.n%56) in.b[in.n++] = 0;
  for (pos = 0; pos < in.n;) {
    for (i = 0; i < 8; ++i) {
      Word x = 0;
      for (j = 0; j < 7; ++j) x = (x << 8) + in.b[pos++];
      v[i] = plus(v[i], x);
    }
    reference_permute(p, in.b[1], v);
  }
  for (i = 0; i < 32; ++i) out.b[i] = (Octet)(v[i/8] >> (8*(7-i%8)));
  return out;
}

void reference_print(Output out) {
  unsigned i;
  for (i = 0; i < 32; ++i) printf("%02x", (unsigned)out.b[i]);
  putchar('\n');
}
