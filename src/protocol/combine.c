#include "protocol/partial.h"

unsigned s5_pack_mask(uint32_t n, uint32_t mask, uint8_t *out) {
  if (!out || !n || n > S4_LEAVES || mask>>n) return 0;
  out[0] = (uint8_t)mask;
  if (n > 8) out[1] = (uint8_t)(mask>>8);
  return (n+7)/8;
}

int s5_read_mask(uint32_t n, Slice input, uint32_t *out) {
  uint32_t m;
  if (!out || !input.data || !n || n > S4_LEAVES || input.n != (n+7)/8) return 0;
  m = input.data[0] + (n > 8 ? 256u*input.data[1] : 0);
  if (m>>n) return 0;
  *out = m;
  return 1;
}

unsigned s5_weight(uint32_t mask) {
  unsigned k = 0;
  for (; mask; mask >>= 1) k += mask&1;
  return k;
}

int s5_bind_all(S5Certificate *c) {
  uint8_t bits[2],receipts[32*S4_LEAVES];
  unsigned i,len = s5_pack_mask(c->n,c->mask,bits);
  if (!len || !c->t || c->k < c->t || c->k != s5_weight(c->mask)) return 0;
  for (i = 0; i < c->k; ++i) memcpy(receipts+32*i,c->receipts[i].b,32);
  return s5_hash(H_EVIDENCE,3,(Slice[]){DIGEST(c->binding),NUMBER(c->k),
                  {receipts,32*c->k}},&c->evidence)
    && s5_hash(H_COMBINE,8,(Slice[]){DIGEST(c->binding),DIGEST(c->root),
                  NUMBER(c->n),NUMBER(c->t),NUMBER(c->k),{bits,len},
                  DIGEST(c->commitment),DIGEST(c->evidence)},&c->combined)
    && s5_hash(H_RECORD,6,(Slice[]){DIGEST(c->binding),DIGEST(c->root),
                  NUMBER(c->t),{bits,len},DIGEST(c->commitment),DIGEST(c->evidence)},&c->record);
}

int s5_combine(const S5Policy *p, const S5Site *site, const S5Request *r, uint32_t mask,
               const S5Batch *parts, const S5Witnesses *w, S5Certificate *out) {
  S5Certificate c = {0};
  if (!out || !s5_check_set(p,site,r,mask,parts,w,&c)) return 0;
  c.n = p->n;
  c.t = p->rules.t;
  c.k = parts->count;
  c.mask = mask;
  c.binding = r->binding;
  c.root = r->root;
  c.commitment = r->terms.commitment;
  if (!s5_bind_all(&c)) return 0;
  *out = c;
  return 1;
}

static int same_bindings(const S5Certificate *a, const S5Certificate *b) {
  return same_digest(a->evidence,b->evidence) && same_digest(a->combined,b->combined)
    && same_digest(a->record,b->record);
}

int s5_verify_certificate(const S5Policy *p, const S5Site *site, const S5Request *r,
                          const S5Certificate *c, const S5Batch *parts, const S5Witnesses *w) {
  unsigned i;
  S5Certificate d;
  if (!c || !s5_combine(p,site,r,c->mask,parts,w,&d) || d.k != c->k
      || d.n != c->n || d.t != c->t || !same_digest(d.root,c->root)
      || !same_digest(d.binding,c->binding) || !same_digest(d.commitment,c->commitment)
      || !same_bindings(&d,c)) return 0;
  for (i = 0; i < d.k; ++i) if (!same_digest(d.receipts[i],c->receipts[i])) return 0;
  return 1;
}

int s5_certificate_shape(const S5Certificate *c) {
  unsigned i;
  if (!c || !c->n || c->n > S4_LEAVES || !c->t || c->t > c->k || c->mask>>c->n
      || c->k != s5_weight(c->mask) || !s4_canonical(DIGEST(c->binding))
      || !s4_canonical(DIGEST(c->root)) || !s4_canonical(DIGEST(c->commitment))
      || !s4_canonical(DIGEST(c->evidence)) || !s4_canonical(DIGEST(c->combined))
      || !s4_canonical(DIGEST(c->record))) return 0;
  for (i = 0; i < c->k; ++i) if (!s4_canonical(DIGEST(c->receipts[i]))) return 0;
  return 1;
}

unsigned s5_pack_certificate(const S5Certificate *c, uint8_t *b, size_t cap) {
  unsigned i,len;
  uint8_t mask[2];
  if (!b || !s5_certificate_shape(c) || !(len = s5_pack_mask(c->n,c->mask,mask))
      || cap < 12+len+32*(6+c->k)) return 0;
  s4_u32(b,c->n);
  s4_u32(b+4,c->t);
  s4_u32(b+8,c->k);
  memcpy(b+12,mask,len);
  b += 12+len;
  memcpy(b,c->binding.b,32);
  memcpy(b+32,c->root.b,32);
  memcpy(b+64,c->commitment.b,32);
  memcpy(b+96,c->evidence.b,32);
  memcpy(b+128,c->combined.b,32);
  memcpy(b+160,c->record.b,32);
  for (i = 0; i < c->k; ++i) memcpy(b+192+32*i,c->receipts[i].b,32);
  return 12+len+32*(6+c->k);
}

int s5_parse_certificate(Slice input, S5Certificate *c) {
  const uint8_t *b = input.data;
  S5Certificate d = {0};
  unsigned i,len;
  if (!c || !b || input.n < 12) return 0;
  d.n = s4_read32(b);
  d.t = s4_read32(b+4);
  d.k = s4_read32(b+8);
  if (!d.n || d.n > S4_LEAVES || !d.t || d.k < d.t || d.k > d.n) return 0;
  len = (d.n+7)/8;
  if (input.n != 12+len+32*(6+d.k) || !s5_read_mask(d.n,(Slice){b+12,len},&d.mask)) return 0;
  b += 12+len;
  memcpy(d.binding.b,b,32);
  memcpy(d.root.b,b+32,32);
  memcpy(d.commitment.b,b+64,32);
  memcpy(d.evidence.b,b+96,32);
  memcpy(d.combined.b,b+128,32);
  memcpy(d.record.b,b+160,32);
  for (i = 0; i < d.k; ++i) memcpy(d.receipts[i].b,b+192+32*i,32);
  if (!s5_certificate_shape(&d)) return 0;
  *c = d;
  return 1;
}

int s5_read_certificate(Slice input, S5Certificate *c) {
  S5Certificate d,test;
  if (!c || !s5_parse_certificate(input,&d)) return 0;
  test = d;
  if (!s5_bind_all(&test) || !same_bindings(&d,&test)) return 0;
  *c = d;
  return 1;
}
