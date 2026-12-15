#include "protocol/ledger.h"

/* Project the public result of an evaluated step. No public encoding
   exists for presentation, its witness or its private error. */
static unsigned payload(unsigned op, const S5Reply *r, uint8_t *b) {
  const S5Ledger *l = &r->after;
  const S5Slot *s;
  unsigned n;
  if (!s5_shape(l) || r->selected > l->used || r->events > 1) return 0;
  if (op == S5_READ) {
    if (r->writes || r->events) return 0;
    s4_u32(b,r->selected);
    n = s5_pack_ledger(l,b+4,S5_LEDGER_MAX);
    return n ? 4+n : 0;
  }
  if (op == S5_VERIFY) {
    if (r->selected || r->writes || r->events) return 0;
    b[0] = 1;
    return 1;
  }
  if (!r->selected || r->events != (unsigned)(op == S5_COMBINE)
      || (op != S5_ISSUE && !r->writes)) return 0;
  s = l->slots+r->selected-1;
  if (op == S5_COMBINE) {
    S5Certificate c;
    if (!s5_saved_certificate(l,s,&c)) return 0;
    return s5_pack_certificate(&c,b,S5_CERT_MAX);
  }
  if (op == S5_ABORT || op == S5_EXPIRE) {
    if (s->phase != (unsigned)(op == S5_ABORT ? S5_ABORTED : S5_EXPIRED)) return 0;
    b[0] = (uint8_t)s->phase;
    return 1;
  }
  if (s->phase != S5_OPEN) return 0;
  if (op == S5_SHARE) return s5_pack_mask(l->n,s->mask,b);
  s4_u32(b,s->terms.issuer);
  s4_u32(b+4,s->terms.id);
  memcpy(b+8,s->binding.b,32);
  n = s5_pack_mask(l->n,s->mask,b+40);
  return n ? 40+n : 0;
}

unsigned s5_pack_answer(unsigned op, const S5Reply *r, uint8_t *b, size_t cap) {
  uint8_t field[4+S5_LEDGER_MAX];
  unsigned n;
  if (!r || !b || !cap || op == S5_PRESENT || (unsigned)r->code > S5_STALE_STATE
      || r->code == S5_BAD_OPENING) return 0;
  if ((op < S5_ISSUE || op > S5_VERIFY) && r->code != S5_BAD_INPUT) return 0;
  if (r->code != S5_OK) {
    if (r->selected || r->writes || r->events) return 0;
    b[0] = (uint8_t)r->code;
    return 1;
  }
  n = payload(op,r,field);
  if (!n || n+9 > cap) return 0;
  b[0] = 0;
  b[1] = S4_VERSION;
  b[2] = S4_SUITE;
  b[3] = (uint8_t)(op+8);
  b[4] = 1;
  s4_u32(b+5,n);
  memcpy(b+9,field,n);
  return 9+n;
}

int s5_answer_is(unsigned op, const S5Reply *r, Slice bytes) {
  uint8_t b[S5_ANSWER_MAX];
  return bytes.data && bytes.n && bytes.n <= sizeof b
    && s5_pack_answer(op,r,b,sizeof b) == bytes.n && !memcmp(b,bytes.data,bytes.n);
}

int s5_read_answer(const S5Policy *p, const S4Digest *anchor, Slice wire, Slice bytes, S5Reply *out) {
  const uint8_t *b = bytes.data;
  S5Reply read = {0};
  if (!out || !b || bytes.n < 13 || bytes.n > S5_ANSWER_MAX
      || b[0] || b[1] != S4_VERSION || b[2] != S4_SUITE || b[3] != S5_READ+8
      || b[4] != 1 || s4_read32(b+5) != bytes.n-9
      || !s5_read_ledger((Slice){b+13,bytes.n-13},&read.after)) return 0;
  read.selected = s4_read32(b+9);
  if (!s5_verified_read(p,anchor,wire,&read)) return 0;
  *out = read;
  return 1;
}
