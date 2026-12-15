#include "protocol/ledger.h"
#include "protocol/partial.h"

static S5Code finish(S5Reply *out, const S5Ledger *l, unsigned pos, int changed) {
  S5Reply result = {0};
  result.after = *l;
  result.selected = pos;
  if (changed) {
    if (!pos || pos > l->used || !s5_rebuild(&result.after)) return S5_BAD_PROOF;
    result.writes = S5_HEADER_WRITE | (1u<<(pos-1));
    if (l->slots[pos-1].phase == S5_DONE) {
      const S5Slot *s = &l->slots[pos-1];
      result.writes |= 1u<<(S5_SLOTS+s->position-1);
      result.events = 1;
      result.event = (S5Event){s->terms.issuer,s->terms.id,l->t,s->mask,
                               l->root,s->terms.commitment,s->record};
    }
  }
  *out = result;
  return S5_OK;
}

static int supplied(const S5Command *c) {
  unsigned i;
  if (c->op == S5_SHARE) return s5_share_shape(&c->share);
  if (c->op == S5_COMBINE) {
    if (!s5_certificate_shape(&c->cert) || c->batch.count > S4_LEAVES) return 0;
    for (i = 0; i < c->batch.count; ++i)
      if (!s5_share_shape(&c->batch.parts[i])) return 0;
  }
  return 1;
}

static S5Code collect(const S5Policy *p, S5Ledger *next, unsigned pos, const S5Host *h,
                      const S5Command *c, const S5Witness *w, S5Reply *out) {
  const S5Request *r = &c->request;
  S5Slot *s;
  if (!pos || next->slots[pos-1].phase != S5_OPEN) return S5_CLOSED;
  s = &next->slots[pos-1];
  if (c->op == S5_EXPIRE) {
    if (h->height < s->terms.expiry) return S5_EARLY;
    s->phase = S5_EXPIRED;
    --next->reserved;
  } else if (h->height >= s->terms.expiry) return S5_LATE;
  else if (c->op == S5_ABORT) {
    if (h->caller != s->terms.aborter) return S5_DENIED;
    s->phase = S5_ABORTED;
    --next->reserved;
  } else if (c->op == S5_SHARE) {
    unsigned i = c->share.index;
    if (i >= next->n || !same_digest(c->share.key,p->keys[i])) return S5_NOT_MEMBER;
    if (s->mask & (1u<<i)) return S5_DUPLICATE;
    if (!w || !s5_check_share(p,&next->site,r,&c->share,w->key,&s->receipts[i]))
      return S5_BAD_PROOF;
    s->mask |= 1u<<i;
  } else if (c->op == S5_COMBINE) {
    unsigned i,j = 0;
    if (s5_weight(s->mask) < next->t) return S5_MISSING;
    if (!w || c->cert.mask != s->mask
        || !s5_verify_certificate(p,&next->site,r,&c->cert,&c->batch,w->keys)) return S5_BAD_PROOF;
    for (i = 0; i < next->n; ++i) if (s->mask & (1u<<i)) {
      if (!same_digest(s->receipts[i],c->cert.receipts[j])) return S5_BAD_PROOF;
      ++j;
    }
    s->position = ++next->count;
    --next->reserved;
    s->phase = S5_DONE;
    s->record = c->cert.record;
  } else return S5_BAD_INPUT;
  return finish(out,next,pos,1);
}

static S5Code inspect(const S5Policy *p, const S5Ledger *before, const S5Host *h,
                      const S5Command *c, const S5Witness *w, const S5Slot *s, S5Reply *out) {
  S5Code code;
  const S5Private *local = w ? w->local : NULL;
  if (c->op == S5_PRESENT) {
    if (s ? s->phase != S5_DONE : before->site.mode != 0) return S5_CLOSED;
    if (!local || !same_digest(c->request.binding,local->request.binding)) return S5_BAD_PROOF;
  }
  code = s5_presentation(p,h->expected,&c->view,&c->claim,local);
  if (code != S5_OK) return c->op == S5_VERIFY ? S5_BAD_PROOF : code;
  if (s && (!same_digest(local->cert.record,s->record)
            || (before->site.mode && s4_read32(local->path+24) != s->position-1)))
    return S5_BAD_PROOF;
  return finish(out,before,0,0);
}

static S5Code candidate(const S5Policy *p, const S5Ledger *before, const S5Host *h,
                        const S5Command *c, const S5Witness *w, S5Reply *out) {
  S5Ledger next;
  const S5Request *r;
  const S5Terms *a;
  S5Slot *s;
  unsigned pos;
  if (!c || !h || c->op < S5_ISSUE || c->op > S5_VERIFY || !supplied(c)) return S5_BAD_INPUT;
  if (c->op == S5_PRESENT || c->op == S5_VERIFY) {
    if (!s5_same_view(&c->view,&c->view) || !s4_canonical(DIGEST(c->claim))
        || (c->op == S5_PRESENT && !s5_request_shape(&c->request))) return S5_BAD_INPUT;
    if (!s5_same_view(h->expected,&c->view) || !s5_same_site(&c->view.site,&before->site)
        || !same_digest(c->view.policy,before->policy)) return S5_WRONG_REQUEST;
    if (c->op == S5_VERIFY) {
      if (!s5_ledger_valid(p,before)) return S5_WRONG_REQUEST;
      return inspect(p,before,h,c,w,NULL,out);
    }
  }
  r = &c->request;
  a = &r->terms;
  if (!s5_site_valid(&r->site) || !s4_canonical(DIGEST(r->policy)) || !a->issuer
      || (c->op != S5_READ && !s5_request_shape(r))
      || (c->op == S5_ISSUE && !s4_canonical(DIGEST(c->claim)))) return S5_BAD_INPUT;
  if (!s5_ledger_valid(p,before) || !s5_same_site(&r->site,&before->site)
      || !same_digest(r->policy,before->policy)
      || (c->op != S5_ISSUE && !s5_allows(p,a->issuer))) return S5_WRONG_REQUEST;
  pos = s5_lookup(before,a->issuer,a->id);
  if (c->op == S5_READ) return finish(out,before,pos,0);
  next = *before;
  s = pos ? &next.slots[pos-1] : NULL;
  if (!s5_request_valid(r) || r->n != p->n || r->t != p->rules.t || !same_digest(r->root,p->root)
      || (s && !same_digest(r->binding,s->binding))) return S5_WRONG_REQUEST;
  if (c->op == S5_PRESENT) return inspect(p,before,h,c,w,s,out);
  if (c->op != S5_ISSUE) return collect(p,&next,pos,h,c,w,out);
  if (s && s->phase != S5_OPEN) return S5_CLOSED;
  if (h->height >= a->expiry) return S5_LATE;
  if (h->caller != a->issuer || !s5_allows(p,a->issuer)) return S5_DENIED;
  if (!s && (next.used == next.site.retained || next.reserved+next.count == next.site.leaves))
    return S5_FULL;
  if (!w || !s5_check_issue(p,&next.site,r,h->caller,w->opening,&c->claim)) return S5_BAD_PROOF;
  if (s) return finish(out,before,pos,0);
  s = &next.slots[next.used++];
  ++next.reserved;
  s->terms = *a;
  s->binding = r->binding;
  s->phase = S5_OPEN;
  return finish(out,&next,next.used,1);
}

S5Code s5_transition(const S5Policy *p, const S5Ledger *before, const S5Host *h,
                     const S5Command *c, const S5Witness *w, S5Reply *out) {
  S5Code code;
  if (!out || !before) return S5_BAD_INPUT;
  code = candidate(p,before,h,c,w,out);
  if (code != S5_OK) {
    S5Reply refused = {0};
    refused.after = *before;
    refused.code = code;
    *out = refused;
  }
  return code;
}
