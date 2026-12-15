#include "protocol/state.h"
#include "protocol/partial.h"

static unsigned fields(unsigned op) {
  switch (op) {
    case S5_ABORT: case S5_EXPIRE: case S5_READ: return 1;
    case S5_ISSUE: case S5_SHARE: case S5_VERIFY: return 2;
    case S5_COMBINE: case S5_PRESENT: return 3;
    default: return 0;
  }
}

static int take(Slice *src, Slice *field) {
  uint32_t len;
  if (src->n < 4) return 0;
  len = s4_read32(src->data);
  if (len > src->n-4) return 0;
  *field = (Slice){src->data+4,len};
  src->data += 4+len;
  src->n -= 4+len;
  return 1;
}

static int batch(Slice src, S5Batch *b) {
  unsigned i;
  if (src.n < 4) return 0;
  b->count = s4_read32(src.data);
  if (b->count > S4_LEAVES) return 0;
  src.data += 4;
  src.n -= 4;
  for (i = 0; i < b->count; ++i) {
    Slice f;
    if (!take(&src,&f) || !s5_read_share(f,&b->parts[i])) return 0;
  }
  return !src.n;
}

static int scope(Slice f, S5Request *r) {
  if (f.n != 92 || !s5_read_site((Slice){f.data,52},&r->site)
      || s4_digest((Slice){f.data+52,32},&r->policy) != REPLY_OK) return 0;
  r->terms.issuer = s4_read32(f.data+84);
  r->terms.id = s4_read32(f.data+88);
  return r->terms.issuer != 0;
}

int s5_read_command(Slice input, S5Command *out) {
  S5Command c = {0};
  Slice f[3];
  const uint8_t *b = input.data;
  unsigned i,count;
  if (!out || !b || input.n < 4 || input.n > S5_CALL_MAX || b[0] != S4_VERSION
      || b[1] != S4_SUITE || !(count = fields(b[2])) || b[3] != count) return 0;
  c.op = b[2];
  input.data += 4;
  input.n -= 4;
  for (i = 0; i < count; ++i) if (!take(&input,&f[i])) return 0;
  if (input.n) return 0;
  if (c.op == S5_READ) {
    if (!scope(f[0],&c.request)) return 0;
  } else if (c.op != S5_VERIFY && !s5_parse_request(f[0],&c.request)) return 0;
  if (c.op == S5_SHARE && !s5_read_share(f[1],&c.share)) return 0;
  if (c.op == S5_COMBINE && (!s5_parse_certificate(f[1],&c.cert) || !batch(f[2],&c.batch)))
    return 0;
  if ((c.op == S5_PRESENT || c.op == S5_VERIFY) && !s5_read_view(f[count-2],&c.view)) return 0;
  if ((c.op == S5_ISSUE || c.op == S5_PRESENT || c.op == S5_VERIFY)
      && s4_digest(f[count-1],&c.claim) != REPLY_OK) return 0;
  *out = c;
  return 1;
}

static unsigned list_bytes(const S5Batch *b, uint8_t *out, size_t cap) {
  unsigned i,n = 4;
  if (b->count > S4_LEAVES || cap < 4) return 0;
  s4_u32(out,b->count);
  for (i = 0; i < b->count; ++i) {
    unsigned len;
    if (cap-n < 4 || !(len = s5_pack_share(&b->parts[i],out+n+4,cap-n-4))) return 0;
    s4_u32(out+n,len);
    n += 4+len;
  }
  return n;
}

static unsigned put(const S5Command *c, unsigned i, uint8_t *b, size_t cap) {
  const S5Request *r = &c->request;
  if (c->op == S5_READ) {
    if (cap < 92 || !s5_site_valid(&r->site) || !r->terms.issuer
        || !s4_canonical(DIGEST(r->policy))) return 0;
    s5_pack_site(&r->site,b);
    memcpy(b+52,r->policy.b,32);
    s4_u32(b+84,r->terms.issuer);
    s4_u32(b+88,r->terms.id);
    return 92;
  }
  if (!i && c->op != S5_VERIFY) {
    if (cap < S5_REQUEST_BYTES || !s5_request_shape(r)) return 0;
    s5_pack_request(r,b);
    return S5_REQUEST_BYTES;
  }
  if (c->op == S5_SHARE) return s5_pack_share(&c->share,b,cap);
  if (c->op == S5_COMBINE)
    return i == 1 ? s5_pack_certificate(&c->cert,b,cap) : list_bytes(&c->batch,b,cap);
  if ((c->op == S5_PRESENT || c->op == S5_VERIFY) && i+2 == fields(c->op))
    return s5_pack_view(&c->view,b,cap);
  if (cap < 32 || !s4_canonical(DIGEST(c->claim))) return 0;
  memcpy(b,c->claim.b,32);
  return 32;
}

unsigned s5_pack_command(const S5Command *c, uint8_t *b, size_t cap) {
  unsigned i,n = 4,count;
  if (!c || !b || cap < 4 || !(count = fields(c->op))) return 0;
  b[0] = S4_VERSION;
  b[1] = S4_SUITE;
  b[2] = (uint8_t)c->op;
  b[3] = (uint8_t)count;
  for (i = 0; i < count; ++i) {
    unsigned len;
    if (cap-n < 4 || !(len = put(c,i,b+n+4,cap-n-4))) return 0;
    s4_u32(b+n,len);
    n += 4+len;
  }
  return n;
}

S5Code s5_wire(const S5Policy *p, const S5Ledger *before, const S5Host *h,
               Slice wire, const S5Witness *w, S5Reply *out) {
  S5Command c;
  return s5_transition(p,before,h,s5_read_command(wire,&c) ? &c : NULL,w,out);
}
