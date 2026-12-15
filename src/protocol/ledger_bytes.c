#include "protocol/ledger.h"

/* A compact product. Omit unused slots and clear bits. A reader must
   also check the digests and the trusted root before using a snapshot. */
static unsigned size_of(const S5Ledger *l) {
  unsigned i,len = 200;
  for (i = 0; i < l->used; ++i) len += 120+(l->n+7)/8+32*s5_weight(l->slots[i].mask);
  return len;
}

unsigned s5_pack_ledger(const S5Ledger *l, uint8_t *b, size_t cap) {
  unsigned i,j,len;
  if (!b || !s5_shape(l) || (len = size_of(l)) > cap) return 0;
  s5_pack_site(&l->site,b);
  memcpy(b+52,l->policy.b,32);
  memcpy(b+84,l->root.b,32);
  s4_u32(b+116,l->n);
  s4_u32(b+120,l->t);
  s4_u32(b+124,l->used);
  s4_u32(b+128,l->reserved);
  s4_u32(b+132,l->count);
  memcpy(b+136,l->checkpoint.b,32);
  memcpy(b+168,l->digest.b,32);
  b += 200;
  for (i = 0; i < l->used; ++i) {
    const S5Slot *s = &l->slots[i];
    s4_u32(b,s->terms.issuer);
    s4_u32(b+4,s->terms.id);
    s4_u32(b+8,s->terms.expiry);
    s4_u32(b+12,s->terms.aborter);
    memcpy(b+16,s->terms.commitment.b,32);
    memcpy(b+48,s->binding.b,32);
    s4_u32(b+80,s->phase);
    b += 84;
    if (!s5_pack_mask(l->n,s->mask,b)) return 0;
    b += (l->n+7)/8;
    s4_u32(b,s->position);
    memcpy(b+4,s->record.b,32);
    b += 36;
    for (j = 0; j < l->n; ++j) if (s->mask & (1u<<j)) {
      memcpy(b,s->receipts[j].b,32);
      b += 32;
    }
  }
  return len;
}

int s5_read_ledger(Slice input, S5Ledger *out) {
  S5Ledger l = {0};
  const uint8_t *b = input.data;
  unsigned i,j;
  size_t left = input.n;
  if (!b || !out || left < 200 || left > S5_LEDGER_MAX
      || !s5_read_site((Slice){b,52},&l.site)) return 0;
  memcpy(l.policy.b,b+52,32);
  memcpy(l.root.b,b+84,32);
  l.n = s4_read32(b+116);
  l.t = s4_read32(b+120);
  l.used = s4_read32(b+124);
  l.reserved = s4_read32(b+128);
  l.count = s4_read32(b+132);
  memcpy(l.checkpoint.b,b+136,32);
  memcpy(l.digest.b,b+168,32);
  b += 200;
  left -= 200;
  if (l.used > S5_SLOTS || l.n > S4_LEAVES) return 0;
  for (i = 0; i < l.used; ++i) {
    S5Slot *s = &l.slots[i];
    unsigned width = (l.n+7)/8;
    if (left < 120+width) return 0;
    s->terms.issuer = s4_read32(b);
    s->terms.id = s4_read32(b+4);
    s->terms.expiry = s4_read32(b+8);
    s->terms.aborter = s4_read32(b+12);
    memcpy(s->terms.commitment.b,b+16,32);
    memcpy(s->binding.b,b+48,32);
    s->phase = s4_read32(b+80);
    if (!s5_read_mask(l.n,(Slice){b+84,width},&s->mask)) return 0;
    s->position = s4_read32(b+84+width);
    memcpy(s->record.b,b+88+width,32);
    b += 120+width;
    left -= 120+width;
    for (j = 0; j < l.n; ++j) if (s->mask & (1u<<j)) {
      if (left < 32) return 0;
      memcpy(s->receipts[j].b,b,32);
      b += 32;
      left -= 32;
    }
  }
  if (left || !s5_shape(&l)) return 0;
  *out = l;
  return 1;
}
