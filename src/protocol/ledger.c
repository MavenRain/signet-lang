#include "protocol/ledger.h"
#include "protocol/partial.h"

/* A result of zero means absence. All stored positions start at one. */
unsigned s5_lookup(const S5Ledger *l, uint32_t issuer, uint32_t id) {
  unsigned i;
  for (i = 0; i < l->used; ++i)
    if (l->slots[i].terms.issuer == issuer && l->slots[i].terms.id == id) return i+1;
  return 0;
}

static int empty_slot(const S5Slot *s) {
  static const S4Digest zero = {{0}};
  unsigned i;
  if (s->phase || s->mask || s->position || s->terms.issuer || s->terms.id
      || s->terms.expiry || s->terms.aborter || !same_digest(s->terms.commitment,zero)
      || !same_digest(s->binding,zero) || !same_digest(s->record,zero)) return 0;
  for (i = 0; i < S4_LEAVES; ++i) if (!same_digest(s->receipts[i],zero)) return 0;
  return 1;
}

int s5_shape(const S5Ledger *l) {
  static const S4Digest zero = {{0}};
  unsigned i,j,open = 0,positions = 0;
  if (!l || !s5_site_valid(&l->site) || !s4_canonical(DIGEST(l->policy))
      || !s4_canonical(DIGEST(l->root)) || !s4_canonical(DIGEST(l->digest))
      || !s4_canonical(DIGEST(l->checkpoint)) || !l->t || l->t > l->n || l->n > S4_LEAVES
      || l->used > l->site.retained || l->count > l->site.leaves
      || l->reserved > l->site.leaves-l->count) return 0;
  for (i = 0; i < l->used; ++i) {
    const S5Slot *s = &l->slots[i];
    if (!s->terms.issuer || !s->terms.aborter || !s->terms.expiry
        || !s4_canonical(DIGEST(s->terms.commitment)) || !s4_canonical(DIGEST(s->binding))
        || s5_lookup(l,s->terms.issuer,s->terms.id) != i+1 || s->mask>>l->n
        || s->phase < S5_OPEN || s->phase > S5_EXPIRED) return 0;
    for (j = 0; j < S4_LEAVES; ++j) {
      if (s->mask & (1u<<j)) {
        if (!s4_canonical(DIGEST(s->receipts[j]))) return 0;
      } else if (!same_digest(s->receipts[j],zero)) return 0;
    }
    if (s->phase == S5_OPEN) ++open;
    if (s->phase == S5_DONE) {
      if (!s->position || s->position > l->count || s5_weight(s->mask) < l->t
          || !s4_canonical(DIGEST(s->record)) || (positions & (1u<<(s->position-1)))) return 0;
      positions |= 1u<<(s->position-1);
    } else if (s->position || !same_digest(s->record,zero)) return 0;
  }
  for (; i < S5_SLOTS; ++i) if (!empty_slot(&l->slots[i])) return 0;
  return positions == (1u<<l->count)-1 && open == l->reserved;
}

/* Read only after checking the ledger shape. */
int s5_saved_certificate(const S5Ledger *l, const S5Slot *s, S5Certificate *out) {
  S5Certificate c = {0};
  unsigned i;
  if (!l || !s || !out || s->phase != S5_DONE || l->n > S4_LEAVES) return 0;
  c.n = l->n;
  c.t = l->t;
  c.mask = s->mask;
  c.root = l->root;
  c.binding = s->binding;
  c.commitment = s->terms.commitment;
  for (i = 0; i < l->n; ++i)
    if (s->mask & (1u<<i)) c.receipts[c.k++] = s->receipts[i];
  if (!s5_bind_all(&c) || !same_digest(c.record,s->record)) return 0;
  *out = c;
  return 1;
}

static int slot_hash(const S5Ledger *l, const S5Slot *s, S4Digest *out) {
  S5Request r = {l->site,l->policy,l->root,l->n,l->t,s->terms,s->binding};
  unsigned k = 0;
  unsigned i;
  uint8_t mask[2],bytes[32*S4_LEAVES];
  unsigned len = s5_pack_mask(l->n,s->mask,mask);
  if (!len || !s5_request_valid(&r)) return 0;
  for (i = 0; i < l->n; ++i)
    if (s->mask & (1u<<i)) memcpy(bytes+32*k++,s->receipts[i].b,32);
  if (s->phase == S5_DONE) {
    S5Certificate c;
    if (!s5_saved_certificate(l,s,&c)) return 0;
  }
  return s5_hash(H_SLOT,7,(Slice[]){DIGEST(s->binding),NUMBER(s->phase),NUMBER(s->position),
                 {mask,len},NUMBER(k),{bytes,32*k},DIGEST(s->record)},out);
}

int s5_rebuild(S5Ledger *l) {
  S4Digest instance,one,records[S5_LEAVES];
  uint8_t slots[32*S5_SLOTS];
  unsigned i;
  if (!s5_shape(l) || !s5_instance(&l->site,&instance)) return 0;
  for (i = 0; i < l->used; ++i) {
    const S5Slot *s = &l->slots[i];
    if (!slot_hash(l,s,&one)) return 0;
    memcpy(slots+32*i,one.b,32);
    if (s->position) records[s->position-1] = s->record;
  }
  if (!l->count) {
    if (!s5_hash(H_CHECKPOINT,2,(Slice[]){DIGEST(instance),NUMBER(0)},&l->checkpoint)) return 0;
  } else {
    S4Tree tree = s5_key_tree(l->count);
    S4Path path;
    tree.purpose = H_CHECKPOINT;
    if (s4_tree(tree,records,l->count,0,&l->checkpoint,&path) != REPLY_OK) return 0;
  }
  return s5_hash(H_STATE,10,(Slice[]){DIGEST(instance),DIGEST(l->policy),DIGEST(l->root),
                   NUMBER(l->n),NUMBER(l->t),NUMBER(l->used),NUMBER(l->reserved),
                   NUMBER(l->count),DIGEST(l->checkpoint),{slots,32*l->used}},&l->digest);
}

int s5_ledger_valid(const S5Policy *p, const S5Ledger *l) {
  S5Ledger copy;
  unsigned i;
  if (!l || !s5_policy_valid(p) || !same_digest(l->policy,p->id) || !same_digest(l->root,p->root)
      || l->n != p->n || l->t != p->rules.t || l->used > S5_SLOTS) return 0;
  for (i = 0; i < l->used; ++i) if (!s5_allows(p,l->slots[i].terms.issuer)) return 0;
  copy = *l;
  return s5_rebuild(&copy) && same_digest(copy.checkpoint,l->checkpoint)
    && same_digest(copy.digest,l->digest);
}

int s5_start(const S5Policy *p, const S5Site *s, S5Ledger *l) {
  S5Ledger empty = {0};
  if (!s5_policy_valid(p) || !s5_site_valid(s) || !l) return 0;
  empty.site = *s;
  empty.policy = p->id;
  empty.root = p->root;
  empty.n = p->n;
  empty.t = p->rules.t;
  if (!s5_rebuild(&empty)) return 0;
  *l = empty;
  return 1;
}
