#include "protocol/ledger.h"
#include "protocol/partial.h"

static const S5Slot *selected(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
                              const S5Request *r, S4Paths *paths) {
  unsigned i;
  if (!anchor || !l || !r || !same_digest(*anchor,l->digest) || !s5_ledger_valid(p,l)
      || !s5_context_paths(p,&l->site,r,paths)) return NULL;
  i = s5_lookup(l,r->terms.issuer,r->terms.id);
  if (!i || !same_digest(l->slots[i-1].binding,r->binding)) return NULL;
  return &l->slots[i-1];
}

int s5_holder_evidence(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
                       const S5Request *r, const S5Batch *delivery, S5Batch *sorted) {
  S4Paths paths;
  const S5Slot *s = selected(p,anchor,l,r,&paths);
  S4Digest instance,issue;
  const S5Share *at[S4_LEAVES] = {0};
  S5Batch result = {0};
  unsigned i;
  if (!sorted || !delivery || !s || (s->phase != S5_OPEN && s->phase != S5_DONE)
      || delivery->count != s5_weight(s->mask)
      || !s5_instance(&l->site,&instance) || !s5_issue_fields(r,&instance,&issue)) return 0;
  for (i = 0; i < delivery->count; ++i) {
    const S5Share *part = &delivery->parts[i];
    unsigned j = part->index;
    S4Digest receipt,challenge;
    uint8_t path[S4_PATH_CAP];
    if (j >= l->n || at[j] || !(s->mask & (1u<<j)) || !same_digest(part->binding,s->binding)
        || !same_digest(part->key,p->keys[j]) || !same_digest(part->issue,issue)
        || s4_path_bytes(&paths.at[j],path,sizeof path) != part->length
        || memcmp(path,part->path,part->length)
        || !s5_challenge(r,&instance,part,&challenge) || !same_digest(part->challenge,challenge)
        || !s5_receipt(part,&receipt)
        || !same_digest(receipt,s->receipts[j])) return 0;
    at[j] = part;
  }
  for (i = 0; i < l->n; ++i) if (at[i]) {
    S5Share *part = &result.parts[result.count++];
    *part = *at[i];
    memset(part->path+part->length,0,sizeof part->path-part->length);
  }
  *sorted = result;
  return 1;
}

/* Recover only what an authenticated completion recorded. This
   public operation never substitutes for the knowledge checks. */
int s5_recover(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
               const S5Request *r, const S5Batch *delivery, S5Batch *sorted, S5Certificate *cert) {
  S5Batch batch;
  unsigned pos;
  if (!cert || !sorted || !s5_holder_evidence(p,anchor,l,r,delivery,&batch)) return 0;
  pos = s5_lookup(l,r->terms.issuer,r->terms.id);
  if (!pos || !s5_saved_certificate(l,&l->slots[pos-1],cert)) return 0;
  *sorted = batch;
  return 1;
}

int s5_inclusion(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
                 const S5Request *r, S4Path *path) {
  const S5Slot *s = selected(p,anchor,l,r,NULL);
  S4Digest rows[S5_LEAVES],root;
  S4Tree tree;
  unsigned i;
  if (!path || !s || !l->site.mode || s->phase != S5_DONE) return 0;
  for (i = 0; i < l->used; ++i) {
    const S5Slot *row = &l->slots[i];
    if (row->position) rows[row->position-1] = row->record;
  }
  tree = s5_key_tree(l->count);
  tree.purpose = H_CHECKPOINT;
  return s4_tree(tree,rows,l->count,s->position-1,&root,path) == REPLY_OK
    && same_digest(root,l->checkpoint);
}
