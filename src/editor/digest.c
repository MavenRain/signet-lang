#include "editor/digest.h"
#include <string.h>

#if defined(SIGNET_PROFILE_2) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
Digest identify(ObjectRole purpose, Bytes data) {
  S4Digest value = s4_object((uint8_t)purpose,data.p,data.n);
  Digest id;
  memcpy(id.b,value.b,32);
  return id;
}
#else
/* Keccak-256 for format 1 object names. Rate 136, suffix 01.
   The lane order and round schedule follow the S1 comparison. */
typedef struct {
  uint64_t lane[25];
  unsigned used;
} Sponge;

static uint64_t rotate(uint64_t x, unsigned n) {
  return n ? (x << n) | (x >> (64 - n)) : x;
}

static void permute(uint64_t *a) {
  static const unsigned rho[] = {
    0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
  };
  unsigned round, x, y, state = 1;
  uint64_t parity[5], b[25];
  for (round = 0; round < 24; ++round) {
    for (x = 0; x < 5; ++x)
      parity[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
    for (x = 0; x < 5; ++x) {
      uint64_t d = parity[(x+4)%5] ^ rotate(parity[(x+1)%5], 1);
      for (y = 0; y < 5; ++y)
        b[y + 5*((2*x + 3*y)%5)] = rotate(a[x+5*y] ^ d, rho[x+5*y]);
    }
    for (y = 0; y < 25; y += 5)
      for (x = 0; x < 5; ++x)
        a[y+x] = b[y+x] ^ (~b[y+(x+1)%5] & b[y+(x+2)%5]);
    for (x = 0; x < 7; ++x) {
      if (state & 1) a[0] ^= UINT64_C(1) << ((1u << x) - 1);
      state = ((state << 1) ^ ((state & 128) ? 0x71 : 0)) & 255;
    }
  }
}

static void absorb(Sponge *s, Bytes b) {
  unsigned i;
  for (i = 0; i < b.n; ++i) {
    s->lane[s->used / 8] ^= (uint64_t)b.p[i] << (8 * (s->used % 8));
    if (++s->used == 136) {
      permute(s->lane);
      s->used = 0;
    }
  }
}

static Digest squeeze(Sponge *s) {
  Digest out;
  unsigned i;
  s->lane[s->used / 8] ^= UINT64_C(1) << (8 * (s->used % 8));
  s->lane[16] ^= UINT64_C(1) << 63;
  permute(s->lane);
  for (i = 0; i < 32; ++i) out.b[i] = (unsigned char)(s->lane[i / 8] >> (8 * (i % 8)));
  return out;
}

Digest keccak256(Bytes input) {
  Sponge s = {{0}, 0};
  absorb(&s, input);
  return squeeze(&s);
}

Digest identify(ObjectRole purpose, Bytes data) {
  Sponge s = {{0}, 0};
  unsigned char prefix[] = {
    SG_VERSION, SG_SUITE, (unsigned char)purpose, 4,
    0,0,0,1, SG_FORMAT, 0,0,0,1, SG_CHECKER, 0,0,0,1, SG_PROFILE,
    (unsigned char)(data.n >> 24), (unsigned char)(data.n >> 16),
    (unsigned char)(data.n >> 8), (unsigned char)data.n
  };
  absorb(&s, (Bytes){prefix, sizeof prefix});
  absorb(&s, data);
  return squeeze(&s);
}
#endif

int digest_eq(Digest a, Digest b) {
  return memcmp(a.b, b.b, 32) == 0;
}

void digest_hex(Digest id, char out[65]) {
  static const char hex[] = "0123456789abcdef";
  unsigned i;
  for (i = 0; i < 32; ++i) {
    out[2*i] = hex[id.b[i] >> 4];
    out[2*i+1] = hex[id.b[i] & 15];
  }
  out[64] = 0;
}
