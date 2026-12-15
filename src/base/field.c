#include "base/field.h"
#include <limits.h>

#if CHAR_BIT != 8 || UINT_MAX != 4294967295u || SIZE_MAX < UINT32_MAX
#error This profile requires octets, 32-bit unsigned int and at least 32-bit sizes
#endif

uint64_t gold_add(uint64_t x, uint64_t y) {
  uint64_t gap = GOLD_P - y;
  return x >= gap ? x - gap : x + y;
}

uint64_t gold_sub(uint64_t x, uint64_t y) {
  return x >= y ? x - y : GOLD_P - (y - x);
}

uint64_t gold_mul(uint64_t x, uint64_t y) {
  const uint64_t mask = UINT64_C(0xffffffff);
  uint64_t a = x & mask, b = x >> 32, c = y & mask, d = y >> 32;
  uint64_t ac = a*c, ad = a*d, bc = b*c;
  uint64_t middle = (ac >> 32) + (ad & mask) + (bc & mask);
  uint64_t lo = (ac & mask) | ((middle & mask) << 32);
  uint64_t hi = b*d + (ad >> 32) + (bc >> 32) + (middle >> 32);
  /* The complete product is lo + 2^64 hi. In F, 2^64 = mask
     and 2^32 mask = -1. Both arguments to gold_add are below p. */
  if (lo >= GOLD_P) lo -= GOLD_P;
  return gold_sub(gold_add(lo, (hi & mask) * mask), hi >> 32);
}

GoldReply gold_inv(uint64_t x) {
  uint64_t y = 1;
  unsigned i;
  if (!x) return (GoldReply){ZERO_DIVISOR, 0};
  for (i = 64; i; --i) {
    y = gold_mul(y, y);
    if (((GOLD_P - 2) >> (i - 1)) & 1) y = gold_mul(y, x);
  }
  return (GoldReply){REPLY_OK, y};
}

void gold_encode(uint8_t out[8], uint64_t x) {
  unsigned i;
  for (i = 0; i < 8; ++i) out[7-i] = (uint8_t)(x >> (8*i));
}

GoldReply gold_decode(const uint8_t *src, size_t len) {
  uint64_t x = 0;
  unsigned i;
  if (!src || len != 8) return (GoldReply){BAD_INPUT, 0};
  for (i = 0; i < 8; ++i) x = (x << 8) | src[i];
  if (x >= GOLD_P) return (GoldReply){BAD_INPUT, 0};
  return (GoldReply){REPLY_OK, x};
}
