#ifndef SIGNET_T1_PROTO_WIRE_H
#define SIGNET_T1_PROTO_WIRE_H

#include "protocol/state.h"
#include "protocol/use.h"
#include "t1/t1.h"

#include <string.h>

/* Canonical public policy wire layout: 84 + 32*n bytes. */
static inline unsigned t1_pack_policy(const S5Policy *p, uint8_t *b, size_t cap) {
  unsigned i, len;
  if (!p || !b || !p->n || p->n > S4_LEAVES) return 0;
  len = 84u + 32u * p->n;
  if (cap < len) return 0;
  s4_u32(b + 0,  p->rules.registrar);
  s4_u32(b + 4,  p->rules.issuer);
  s4_u32(b + 8,  p->rules.other);
  s4_u32(b + 12, p->n);
  s4_u32(b + 16, p->rules.t);
  memcpy(b + 20, p->root.b, 32);
  memcpy(b + 52, p->id.b, 32);
  for (i = 0; i < p->n; ++i) memcpy(b + 84 + 32 * i, p->keys[i].b, 32);
  return len;
}

static inline int t1_read_policy(Slice in, S5Policy *out) {
  S5Policy p;
  unsigned i;
  if (!in.data || !out || in.n < 84) return 0;
  memset(&p, 0, sizeof p);
  p.rules.registrar = s4_read32(in.data + 0);
  p.rules.issuer    = s4_read32(in.data + 4);
  p.rules.other     = s4_read32(in.data + 8);
  p.n               = s4_read32(in.data + 12);
  p.rules.t         = s4_read32(in.data + 16);
  if (!p.n || p.n > S4_LEAVES || in.n != 84u + 32u * p.n) return 0;
  memcpy(p.root.b, in.data + 20, 32);
  memcpy(p.id.b,   in.data + 52, 32);
  for (i = 0; i < p.n; ++i) memcpy(p.keys[i].b, in.data + 84 + 32 * i, 32);
  *out = p;
  return 1;
}

static inline unsigned t1_pack_batch(const S5Batch *batch, uint8_t *b, size_t cap) {
  unsigned i, off = 4;
  if (!batch || !b || batch->count > S4_LEAVES || cap < 4) return 0;
  s4_u32(b, batch->count);
  for (i = 0; i < batch->count; ++i) {
    unsigned sl;
    if (off + 4 > cap) return 0;
    sl = s5_pack_share(&batch->parts[i], b + off + 4, cap - off - 4);
    if (!sl) return 0;
    s4_u32(b + off, sl);
    off += 4 + sl;
  }
  return off;
}

static inline unsigned t1_pack_proposal(const S5Proposal *plan, uint8_t *b, size_t cap) {
  unsigned ll;
  if (!plan || !b || cap < 224) return 0;
  memcpy(b + 0,  plan->before.b, 32);
  memcpy(b + 32, plan->call.b, 32);
  memcpy(b + 64, plan->statement.b, 32);
  s4_u32(b + 96,  (uint32_t)plan->effect.code);
  s4_u32(b + 100, plan->effect.selected);
  s4_u32(b + 104, plan->effect.writes);
  s4_u32(b + 108, plan->effect.events);
  s4_u32(b + 112, plan->effect.event.issuer);
  s4_u32(b + 116, plan->effect.event.id);
  s4_u32(b + 120, plan->effect.event.t);
  s4_u32(b + 124, plan->effect.event.mask);
  memcpy(b + 128, plan->effect.event.root.b, 32);
  memcpy(b + 160, plan->effect.event.commitment.b, 32);
  memcpy(b + 192, plan->effect.event.record.b, 32);
  ll = s5_pack_ledger(&plan->effect.after, b + 224, cap - 224);
  return ll ? 224u + ll : 0u;
}

static inline int t1_read_proposal(Slice in, S5Proposal *out) {
  S5Proposal p;
  if (!in.data || !out || in.n < 224 + 200) return 0;
  memset(&p, 0, sizeof p);
  memcpy(p.before.b,    in.data + 0, 32);
  memcpy(p.call.b,      in.data + 32, 32);
  memcpy(p.statement.b, in.data + 64, 32);
  p.effect.code      = (S5Code)s4_read32(in.data + 96);
  p.effect.selected  = s4_read32(in.data + 100);
  p.effect.writes    = s4_read32(in.data + 104);
  p.effect.events    = s4_read32(in.data + 108);
  p.effect.event.issuer = s4_read32(in.data + 112);
  p.effect.event.id     = s4_read32(in.data + 116);
  p.effect.event.t      = s4_read32(in.data + 120);
  p.effect.event.mask   = s4_read32(in.data + 124);
  memcpy(p.effect.event.root.b,       in.data + 128, 32);
  memcpy(p.effect.event.commitment.b, in.data + 160, 32);
  memcpy(p.effect.event.record.b,     in.data + 192, 32);
  if (!s5_read_ledger((Slice){in.data + 224, in.n - 224}, &p.effect.after)) return 0;
  *out = p;
  return 1;
}

/* Pack synthetic test witness strictly for M_WIT (wiped in Wasm on exit). */
static inline unsigned t1_pack_wit_opening(const S5Opening *o, uint8_t *b, size_t cap) {
  if (!o || !b || cap < 65) return 0;
  b[0] = 1;
  memcpy(b + 1, o->message.b, 32);
  memcpy(b + 33, o->coins, 32);
  return 65;
}

static inline unsigned t1_pack_wit_key(Slice key, uint8_t *b, size_t cap) {
  if (!key.data || key.n != 32 || !b || cap < 33) return 0;
  b[0] = 2;
  memcpy(b + 1, key.data, 32);
  return 33;
}

static inline void t1_wipe_bytes(uint8_t *b, size_t n) {
  volatile uint8_t *q = (volatile uint8_t *)b;
  while (n--) *q++ = 0;
}

static inline unsigned t1_pack_wit_keys(unsigned k, const S5Witnesses *w, uint8_t *b, size_t cap) {
  unsigned i;
  if (!w || !b || k > S4_LEAVES || cap < 2 + 32 * k) return 0;
  b[0] = 3;
  b[1] = (uint8_t)k;
  for (i = 0; i < k; ++i) {
    if (!w->at[i].data || w->at[i].n != 32) {
      t1_wipe_bytes(b, 2 + 32 * i);
      return 0;
    }
    memcpy(b + 2 + 32 * i, w->at[i].data, 32);
  }
  return 2 + 32 * k;
}

static inline unsigned t1_pack_wit_local(const S5Private *loc, uint8_t *b, size_t cap) {
  unsigned off = 0, cl, bl, i;
  if (!loc || !b || loc->len > S4_PATH_CAP || loc->batch.count > S4_LEAVES) return 0;
  if (cap < 1 + S5_REQUEST_BYTES + 64 + 4) return 0;
  b[off++] = 4;
  s5_pack_request(&loc->request, b + off); off += S5_REQUEST_BYTES;
  memcpy(b + off, loc->opening.message.b, 32); off += 32;
  memcpy(b + off, loc->opening.coins, 32); off += 32;
  cl = s5_pack_certificate(&loc->cert, b + off + 4, cap - off - 4);
  if (!cl) { t1_wipe_bytes(b, off); return 0; }
  s4_u32(b + off, cl); off += 4 + cl;
  bl = t1_pack_batch(&loc->batch, b + off, cap - off);
  if (!bl) { t1_wipe_bytes(b, off); return 0; }
  off += bl;
  if (off + 1 + 32 * loc->batch.count + 4 + loc->len > cap) { t1_wipe_bytes(b, off); return 0; }
  b[off++] = (uint8_t)loc->batch.count;
  for (i = 0; i < loc->batch.count; ++i) {
    if (!loc->witnesses.at[i].data || loc->witnesses.at[i].n != 32) { t1_wipe_bytes(b, off); return 0; }
    memcpy(b + off, loc->witnesses.at[i].data, 32); off += 32;
  }
  s4_u32(b + off, loc->len); off += 4;
  if (loc->len) { memcpy(b + off, loc->path, loc->len); off += loc->len; }
  return off;
}

static inline S5Code t1_reg_to_code(S5Registration r) {
  switch (r) {
    case REG_OK:         return S5_OK;
    case REG_LIMIT:      return S5_BAD_INPUT;
    case REG_DENIED:     return S5_DENIED;
    case REG_ISSUERS:    return S5_WRONG_REQUEST;
    case REG_INDEX:      return S5_NOT_MEMBER;
    case REG_DUPLICATE:  return S5_DUPLICATE;
    case REG_POSSESSION: return S5_BAD_PROOF;
  }
  return S5_BAD_INPUT;
}

static inline S5Code t1_use_to_code(S5Use u) {
  switch (u) {
    case S5_ATTEMPTED:    return S5_OK;
    case S5_NO_SOURCE:    return S5_BAD_INPUT;
    case S5_REUSED:       return S5_DUPLICATE;
    case S5_NO_ROOM:      return S5_FULL;
    case S5_INCONSISTENT: return S5_WRONG_REQUEST;
  }
  return S5_BAD_INPUT;
}

#endif
