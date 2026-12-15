#include "protocol/ledger.h"

static int call_digest(Slice wire, S4Digest *out) {
  unsigned i = 0;
  size_t at = 0;
  uint8_t bytes[32*((S5_CALL_MAX+511)/512)];
  if (!wire.data || !wire.n || wire.n > S5_CALL_MAX) return 0;
  while (at < wire.n) {
    S4Digest part;
    size_t n = wire.n-at > 512 ? 512 : wire.n-at;
    if (!s5_hash(H_CALL_PART,2,(Slice[]){NUMBER(i),{wire.data+at,n}},&part)) return 0;
    memcpy(bytes+32*i,part.b,32);
    at += n;
    ++i;
  }
  return s5_hash(H_CALL,3,(Slice[]){NUMBER((uint32_t)wire.n),NUMBER(i),{bytes,32*i}},out);
}

static int event_digest(unsigned n, const S5Event *e, S4Digest *out) {
  uint8_t bits[2];
  unsigned len = s5_pack_mask(n,e->mask,bits);
  return len && s5_hash(H_EVENT,7,(Slice[]){NUMBER(e->issuer),NUMBER(e->id),DIGEST(e->root),
                     NUMBER(e->t),{bits,len},DIGEST(e->commitment),DIGEST(e->record)},out);
}

int s5_proposal(const S4Digest *prior, const S5Host *h, Slice wire,
                const S5Reply *effect, S5Proposal *out) {
  S5Proposal plan;
  S4Digest instance,event = {{0}};
  const S5Ledger *l;
  S5Command call;
  if (!prior || !h || !effect || !out || effect->code != S5_OK || !effect->writes
      || effect->events > 1 || !s5_read_command(wire,&call) || call.op > S5_EXPIRE) return 0;
  l = &effect->after;
  if (!s5_shape(l) || !effect->selected || effect->selected > l->used
      || !s5_instance(&l->site,&instance) || !call_digest(wire,&plan.call)
      || (effect->events && !event_digest(l->n,&effect->event,&event))) return 0;
  plan.before = *prior;
  plan.effect = *effect;
  if (!s5_hash(H_PROPOSE,13,(Slice[]){DIGEST(instance),DIGEST(l->policy),DIGEST(*prior),
               NUMBER(call.op),NUMBER(h->caller),NUMBER(h->height),DIGEST(plan.call),
               DIGEST(l->digest),NUMBER(effect->code),NUMBER(effect->selected),
               NUMBER(effect->writes),NUMBER(effect->events),DIGEST(event)},&plan.statement)) return 0;
  *out = plan;
  return 1;
}

static int same_reply(const S5Reply *a, const S5Reply *b) {
  uint8_t left[S5_LEDGER_MAX],right[S5_LEDGER_MAX];
  const S5Event *x = &a->event,*y = &b->event;
  unsigned n;
  if (a->code != b->code || a->selected != b->selected || a->writes != b->writes
      || a->events != b->events || x->issuer != y->issuer || x->id != y->id
      || x->t != y->t || x->mask != y->mask || !same_digest(x->root,y->root)
      || !same_digest(x->commitment,y->commitment) || !same_digest(x->record,y->record)) return 0;
  n = s5_pack_ledger(&a->after,left,sizeof left);
  return n && s5_pack_ledger(&b->after,right,sizeof right) == n && !memcmp(left,right,n);
}

S5Code s5_apply(const S5Policy *p, const S5Ledger *before, const S5Host *h, Slice wire,
                const S5Witness *w, const S5Proposal *plan, S5Reply *out) {
  S5Reply candidate;
  S5Proposal check;
  if (!before || !out) return S5_BAD_INPUT;
  s5_wire(p,before,h,wire,w,&candidate);
  if (candidate.writes) {
    S5Code refusal = S5_OK;
    if (plan && !same_digest(before->digest,plan->before)) refusal = S5_STALE_STATE;
    else if (!plan || !s5_proposal(&before->digest,h,wire,&candidate,&check)
             || !same_digest(check.call,plan->call) || !same_digest(check.statement,plan->statement)
             || !same_reply(&candidate,&plan->effect)) refusal = S5_BAD_PROOF;
    if (refusal != S5_OK) {
      candidate = (S5Reply){0};
      candidate.after = *before;
      candidate.code = refusal;
    }
  }
  *out = candidate;
  return out->code;
}

int s5_verified_read(const S5Policy *p, const S4Digest *anchor, Slice wire, const S5Reply *read) {
  S5Host h = {0};
  S5Command c;
  S5Reply expected;
  return anchor && read && same_digest(*anchor,read->after.digest)
    && s5_read_command(wire,&c) && c.op == S5_READ
    && s5_transition(p,&read->after,&h,&c,NULL,&expected) == S5_OK && same_reply(read,&expected);
}

/* A reviewer uses an independently authenticated current state. The
   transition to Open had to check the caller and the opening. */
int s5_live_issue(const S5Policy *p, const S4Digest *anchor, const S5Reply *read,
                  uint32_t height, const S5Request *r, const S4Digest *claim) {
  uint8_t bytes[100];
  S5Command scope = {0};
  const S5Slot *s;
  S4Digest statement;
  if (!r || !claim) return 0;
  scope.op = S5_READ;
  scope.request = *r;
  if (s5_pack_command(&scope,bytes,sizeof bytes) != sizeof bytes
      || !s5_verified_read(p,anchor,(Slice){bytes,sizeof bytes},read) || !read->selected) return 0;
  s = &read->after.slots[read->selected-1];
  return s->phase == S5_OPEN && height < s->terms.expiry
    && r->n == p->n && r->t == p->rules.t && same_digest(r->root,p->root)
    && same_digest(s->binding,r->binding) && s5_issue_digest(r,&statement)
    && same_digest(statement,*claim);
}
