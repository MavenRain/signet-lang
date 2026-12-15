#include "kernel/steps.h"
#include "protocol/ledger.h"

int step_name(const char *name) {
  static const char *const words[] = {
    "Ledger", "Step", "startLedger", "issueStep", "readStep", "stepLedger",
    "shareStep", "combineStep", "abortStep", "expireStep", "presentStep", "verifyStep",
    "readFrame", "shareFrame", "wireStep",
    "abortFrame", "applyFrame", "checksRead", "checksLiveIssue", "answerIs",
    "stepPhase", "stepCode", "stepMask", "stepWrites", "stepEvents",
    "idUse", "leafUse", "doneCount", "ledgerDigest", "checkpointDigest"
  };
  unsigned i;
  for (i = 0; i < sizeof words/sizeof *words; ++i)
    if (!strcmp(name,words[i])) return 1;
  return 0;
}

static int checked_ledger(Kernel *k, Slice b, S5Ledger *l) {
  S4Digest digest,checkpoint;
  unsigned i,work;
  if (!s5_read_ledger(b,l)) return 0;
  digest = l->digest;
  checkpoint = l->checkpoint;
  work = 2+1+(192+32*l->used)/56;
  work += l->count ? 3*(1u<<s5_key_tree(l->count).depth)-2 : 1;
  for (i = 0; i < l->used; ++i) {
    unsigned count = s5_weight(l->slots[i].mask);
    work += 7+1+(110+32*count)/56;
    if (l->slots[i].phase == S5_DONE) work += 8+(52+32*count)/56;
  }
  return charge(k,work*S4_PERM_COST) && s5_rebuild(l)
    && same_digest(digest,l->digest) && same_digest(checkpoint,l->checkpoint);
}

int ledger_shape(Kernel *k, unsigned kind, Slice b) {
  S5Ledger l;
  unsigned code,selected,writes,events;
  if (!charge(k,8192)) return 0;
  if (kind == B_LEDGER) return checked_ledger(k,b,&l);
  if (b.n < 16 || !checked_ledger(k,(Slice){b.data+16,b.n-16},&l)) return 0;
  code = s4_read32(b.data);
  selected = s4_read32(b.data+4);
  writes = s4_read32(b.data+8);
  events = s4_read32(b.data+12);
  if (code > S5_STALE_STATE || selected > l.used || events > 1) return 0;
  if (code != S5_OK) return !selected && !writes && !events;
  if (!writes) return !events;
  if (!selected) return 0;
  {
    const S5Slot *s = &l.slots[selected-1];
    unsigned changed = S5_HEADER_WRITE | (1u<<(selected-1));
    if (s->phase == S5_DONE) changed |= 1u<<(S5_SLOTS+s->position-1);
    return events == (unsigned)(s->phase == S5_DONE) && writes == changed;
  }
}

int read_ledger(Kernel *k, const Term *t, S5Ledger *l) {
  Block b;
  return read_block(k,t,B_LEDGER,&b) && charge(k,8192)
    && s5_read_ledger((Slice){b.data,b.n},l);
}

int read_step(Kernel *k, const Term *t, S5Reply *r) {
  Block b;
  if (!read_block(k,t,B_STEP,&b) || !charge(k,8192)
      || !s5_read_ledger((Slice){b.data+16,b.n-16},&r->after)) return 0;
  r->code = (S5Code)s4_read32(b.data);
  r->selected = s4_read32(b.data+4);
  r->writes = s4_read32(b.data+8);
  r->events = s4_read32(b.data+12);
  r->event = (S5Event){0};
  if (r->events) {
    const S5Slot *s = &r->after.slots[r->selected-1];
    r->event = (S5Event){s->terms.issuer,s->terms.id,r->after.t,s->mask,
                        r->after.root,s->terms.commitment,s->record};
  }
  return 1;
}

const Cube *ledger_value(Kernel *k, const S5Ledger *l) {
  uint8_t b[S5_LEDGER_MAX];
  unsigned n = s5_pack_ledger(l,b,sizeof b);
  return block(k,simple_shape(B_LEDGER),REPLY_OK,b,n);
}

/* The only possible event is the public completion in the selected
   slot. Its data is already in the checked observation. */
const Cube *step_value(Kernel *k, const S5Reply *r) {
  uint8_t b[16+S5_LEDGER_MAX];
  unsigned n = s5_pack_ledger(&r->after,b+16,sizeof b-16);
  s4_u32(b,r->code);
  s4_u32(b+4,r->selected);
  s4_u32(b+8,r->writes);
  s4_u32(b+12,r->events);
  return block(k,simple_shape(B_STEP),REPLY_OK,b,16+n);
}

const Cube *step_observation(Kernel *k, const Term *t) {
  const Term *a[1],*h = head(t);
  S5Ledger *l;
  Block b;
  unsigned i;
  if (args(t,"idUse",1,a) || args(t,"leafUse",1,a) || args(t,"doneCount",1,a)
      || args(t,"ledgerDigest",1,a) || args(t,"checkpointDigest",1,a)) {
    l = kalloc(k,sizeof *l);
    if (!l || !read_ledger(k,a[0],l)) return NULL;
    if (named(h,"idUse")) return scalar(k,&nat_code,l->used);
    if (named(h,"leafUse")) return scalar(k,&nat_code,l->reserved+l->count);
    if (named(h,"doneCount")) return scalar(k,&nat_code,l->count);
    return block(k,simple_shape(B_DIGEST),REPLY_OK,
                 named(h,"ledgerDigest") ? l->digest.b : l->checkpoint.b,32);
  }
  if (args(t,"stepLedger",1,a) || args(t,"stepCode",1,a) || args(t,"stepMask",1,a)
      || args(t,"stepPhase",1,a) || args(t,"stepWrites",1,a) || args(t,"stepEvents",1,a)) {
    if (!read_block(k,a[0],B_STEP,&b)) return NULL;
    if (named(h,"stepLedger"))
      return block(k,simple_shape(B_LEDGER),REPLY_OK,b.data+16,b.n-16);
    if (named(h,"stepCode")) return scalar(k,index_code(k,14),s4_read32(b.data));
    if (named(h,"stepWrites")) return scalar(k,&nat_code,s4_read32(b.data+8));
    if (named(h,"stepEvents")) return scalar(k,&nat_code,s4_read32(b.data+12));
    i = s4_read32(b.data+4);
    l = kalloc(k,sizeof *l);
    if (!l || !charge(k,8192) || !s5_read_ledger((Slice){b.data+16,b.n-16},l)) return NULL;
    if (named(h,"stepPhase")) return scalar(k,index_code(k,5),i ? l->slots[i-1].phase : 0);
    return scalar(k,&nat_code,i ? l->slots[i-1].mask : 0);
  }
  KFAIL(k,"PROTOCOL_FORM","invalid relation or projection");
  return NULL;
}
