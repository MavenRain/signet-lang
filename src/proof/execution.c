#include "proof/execution.h"
#include "proof/internal.h"
#include "proof/s9.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"

int s8_is_fixture_verifier(const S4Digest *v) {
  static const S4Digest zero = {{0}};
  static const char *const tags[] = {
    "SIGNET-S6-FIXTURE-VERIFIER-NO-STARK",
    "S7FIX", "S7FIX1", "S7FIX2", "T1FIX1", "T2FIX1", "V", "VER"
  };
  unsigned i;
  if (!v || !s4_canonical(DIGEST(*v)) || same_digest(*v, zero)) return 1;
  for (i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
    S4Digest d;
    Slice s = {(const uint8_t *)tags[i], strlen(tags[i])};
    if (s4_hash(H_CHANNEL, 1, &s, &d) == REPLY_OK && same_digest(*v, d)) return 1;
  }
  return 0;
}

static int evidence(S8Claim *c,unsigned n,Slice *f) {
  unsigned i,at=4;
  if(!s5_hash(c->role,n,f,&c->statement)) return 0;
  c->frame[0]=S4_VERSION; c->frame[1]=S4_SUITE;
  c->frame[2]=(uint8_t)c->role; c->frame[3]=(uint8_t)n;
  for(i=0;i<n;i++) {
    if(at+4+f[i].n>=sizeof c->frame) return 0;
    s4_u32(c->frame+at,(unsigned)f[i].n);
    memcpy(c->frame+at+4,f[i].data,f[i].n);
    at+=4+(unsigned)f[i].n;
  }
  c->length=at;
  c->frame[at]=1;
  return 1;
}
static int event(const S5Reply *r,S4Digest *out) {
  const S5Event *e=&r->event;
  uint8_t b[2];
  unsigned n;
  if(!r->events) { memset(out,0,sizeof *out); return 1; }
  n=s5_pack_mask(r->after.n,e->mask,b);
  return n && s5_hash(H_EVENT,7,(Slice[]){NUMBER(e->issuer),NUMBER(e->id),DIGEST(e->root),
          NUMBER(e->t),{b,n},DIGEST(e->commitment),DIGEST(e->record)},out);
}
static int same(const S5Reply *x,const S5Reply *y) {
  uint8_t b[S5_LEDGER_MAX],d[S5_LEDGER_MAX];
  unsigned n=s5_pack_ledger(&x->after,b,sizeof b);
  return n && n==s5_pack_ledger(&y->after,d,sizeof d) && !memcmp(b,d,n) &&
    x->code==y->code && x->selected==y->selected && x->writes==y->writes &&
    x->events==y->events && x->event.issuer==y->event.issuer && x->event.id==y->event.id &&
    x->event.mask==y->event.mask && x->event.t==y->event.t &&
    same_digest(x->event.commitment,y->event.commitment) &&
    same_digest(x->event.root,y->event.root) && same_digest(x->event.record,y->event.record);
}

static int verify_issue_auth(const S8Call *x, const S5Ledger *l, const S5Request *req,
                             uint32_t caller, const S4Digest *iss_claim,
                             Slice proof, unsigned use_s9_v2) {
  if (use_s9_v2) {
    S9Claim c9;
    return s9_issue_claim(&c9, x->manifest, x->policy, req, caller, iss_claim) &&
           s9_verify(&c9, proof) == REPLY_OK;
  } else {
    S8Claim c8;
    return s8_issue(&c8, x->policy, &l->site, req, caller, iss_claim) &&
           s8_verify(&c8, proof) == REPLY_OK;
  }
}

static int verify_share_auth(const S8Call *x, const S5Ledger *l, const S5Request *req,
                             const S5Share *part, Slice proof, unsigned use_s9_v2) {
  if (use_s9_v2) {
    S9Claim c9;
    return s9_share_claim(&c9, x->manifest, x->policy, req, part) &&
           s9_verify(&c9, proof) == REPLY_OK;
  } else {
    S8Claim c8;
    return s8_share(&c8, x->policy, &l->site, req, part) &&
           s8_verify(&c8, proof) == REPLY_OK;
  }
}

/* Replay the public checks first. An absent S5 witness can be replaced
   only at an authorization boundary, by the matching verified proof. */
static int authorize_ex(const S8Call *x, const S5Command *cmd, S5Reply *r, unsigned use_s9_v2) {
  const S8Entry *auth = x->authorization;
  const S5Request *req = &cmd->request;
  S5Ledger l = *x->before;
  unsigned pos = s5_lookup(&l, req->terms.issuer, req->terms.id), i, j = 0;
  S5Slot *s = pos ? &l.slots[pos - 1] : NULL;
  S5Reply v = {0};
  if (!auth || r->code != S5_BAD_PROOF) return 1;
  if (cmd->op == S5_ISSUE) {
    if (!verify_issue_auth(x, &l, req, x->host.caller, &cmd->claim, auth->issue, use_s9_v2))
      return 1;
    if (s) {
      v.after = l; v.selected = pos; *r = v;
      return 1;
    }
    if (l.used >= l.site.retained || l.count + l.reserved >= l.site.leaves) return 0;
    pos = ++l.used;
    s = &l.slots[pos - 1];
    s->terms = req->terms; s->phase = S5_OPEN; s->binding = req->binding;
    ++l.reserved;
  } else if (cmd->op == S5_SHARE) {
    const S5Share *part = &cmd->share;
    if (!s || !verify_share_auth(x, &l, req, part, auth->proofs[0], use_s9_v2) ||
        !s5_receipt(part, &s->receipts[part->index])) return 1;
    s->mask |= 1u << part->index;
  } else if (cmd->op == S5_COMBINE) {
    S5Certificate cert;
    S4Digest iss_claim;
    uint8_t b[S5_CERT_MAX], d[S5_CERT_MAX];
    unsigned n;
    if (!s || cmd->batch.count != s5_weight(s->mask) || cmd->cert.mask != s->mask ||
        l.count >= l.site.leaves || !l.reserved) return 1;
    /* Prerequisite gap fix: COMBINE MUST verify the original ISSUE authorization proof! */
    if (!s5_issue_digest(req, &iss_claim) ||
        !verify_issue_auth(x, &l, req, req->terms.issuer, &iss_claim, auth->issue, use_s9_v2))
      return 1;
    for (i = 0; i < l.n; ++i) if (s->mask & (1u << i)) {
      const S5Share *part = &cmd->batch.parts[j];
      S4Digest receipt;
      if (part->index != i ||
          !verify_share_auth(x, &l, req, part, auth->proofs[j], use_s9_v2) ||
          !s5_receipt(part, &receipt) || !same_digest(receipt, s->receipts[i])) return 1;
      ++j;
    }
    s->phase = S5_DONE; s->position = ++l.count; --l.reserved;
    s->record = cmd->cert.record;
    if (!s5_saved_certificate(&l, s, &cert)) return 1;
    n = s5_pack_certificate(&cert, b, sizeof b);
    if (!n || n != s5_pack_certificate(&cmd->cert, d, sizeof d) || memcmp(b, d, n)) return 1;
    v.events = 1;
    v.event = (S5Event){s->terms.issuer, s->terms.id, l.t, s->mask, l.root, s->terms.commitment, s->record};
    v.writes = 1u << (S5_SLOTS + s->position - 1);
  } else return 1;
  if (!s5_rebuild(&l) || !s5_ledger_valid(x->policy, &l)) return 0;
  v.selected = pos; v.writes |= S5_HEADER_WRITE | (1u << (pos - 1)); v.after = l;
  *r = v;
  return 1;
}

static int proposal(S8Claim *c,const S8Call *x,const S5Reply *r,unsigned op,
                    S4Digest instance,S4Digest call,S4Digest ev) {
  S5Proposal p;
  const S5Ledger *l=x->before;
  c->role=H_PROPOSE;
  return s5_proposal(&l->digest,&x->host,x->command,r,&p) &&
    evidence(c,13,(Slice[]){DIGEST(instance),DIGEST(l->policy),DIGEST(l->digest),
      NUMBER(op),NUMBER(x->host.caller),NUMBER(x->host.height),DIGEST(call),
      DIGEST(r->after.digest),NUMBER(r->code),NUMBER(r->selected),NUMBER(r->writes),
      NUMBER(r->events),DIGEST(ev)}) && same_digest(c->statement,p.statement);
}
static int bind_proof(S4Digest *d,Slice proof,unsigned i) {
  S4Digest hash;
  uint8_t b[64];
  if(proof.n>S8_CAP || (proof.n && !proof.data)) return 0;
  hash=s8_hash(H_CHANNEL,40,i,proof.n?proof.data:d->b,proof.n);
  memcpy(b,d->b,32); memcpy(b+32,hash.b,32);
  *d=s8_hash(H_CHANNEL,41,i,b,64);
  return 1;
}
static S8State state(const S5Ledger *l) {
  unsigned i;
  S8State s={.used=l->used,.count=l->count,.reserved=l->reserved};
  for(i=0;i<S5_SLOTS;i++) {
    s.phase[i]=l->slots[i].phase;
    s.mask[i]=l->slots[i].mask;
    s.position[i]=l->slots[i].position;
  }
  return s;
}
static S8Step step_data(const S5Ledger *l,const S5Reply *r,unsigned op,const S5Command *cmd) {
  return (S8Step){state(l),state(&r->after),op,r->code,r->selected,r->writes,r->events,
                  op==S5_SHARE?cmd->share.index:0};
}
static void copy_exec_to_s9(S9Claim *out, const S8Claim *src) {
  memset(out, 0, sizeof *out);
  out->role = src->role;
  out->index = src->index;
  out->manifest = src->manifest;
  out->statement = src->statement;
  out->binding = src->binding;
  out->target = src->target;
  out->response = src->response;
  memcpy(out->frame, src->frame, sizeof out->frame);
  out->length = src->length;
  out->step = src->step;
}

static int execution_core(S8Claim *out, unsigned role, const S8Call *x, const S8ExecCheck *chk) {
  static const S4Digest zero = {{0}};
  S8Claim c = {0};
  const T1Manifest *m;
  const S5Ledger *l;
  const S4Digest *want_ver;
  S5Command cmd = {0};
  S5Reply r;
  S4Digest inst, call, ev, answer;
  uint8_t b[S5_ANSWER_MAX];
  unsigned i, n, op, ok = 0;
  unsigned use_s9_v2 = chk ? chk->use_s9_v2 : 0u;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !x || !execution(role) || !(m = x->manifest) || !(l = x->before) ||
      !x->policy || !s5_ledger_valid(x->policy, l)) return 0;

  if (chk) {
    const S8ExpectedManifest *em = chk->expected;
    const S8HostFacts *hf = chk->facts;
    if (!em || !hf) return 0;
    if (chk->kind != S8_EXEC_STEP_ONLY && chk->kind != S8_EXEC_T2_OBSERVED) return 0;
    if (!t1_manifest_valid(&em->manifest) || !t1_manifest_valid(m) ||
        !same_digest(m->digest, em->manifest.digest) ||
        !same_digest(m->verifier, em->expected_verifier)) return 0;
    if (chk->require_real_verifier) {
      if (s8_is_fixture_verifier(&m->verifier)) return 0;
      if (use_s9_v2) {
        S4Digest ver_s9;
        if (!s9_v2_verifier_id(&ver_s9) || !same_digest(m->verifier, ver_s9)) return 0;
      }
    }
    if (hf->caller != x->host.caller || hf->height != x->host.height ||
        !same_digest(hf->before_root, l->digest) ||
        !same_digest(hf->after_root, x->reply.after.digest) ||
        hf->steps != x->steps || hf->perms != x->perms ||
        hf->gas_used != x->gas || hf->gas_used > hf->gas_limit ||
        hf->gas_limit > m->step_cap) return 0;
    if (chk->kind == S8_EXEC_T2_OBSERVED) {
      /* Presence and well-formedness only. The two digest calls refuse a
         malformed input and their output is not used: S8HostFacts has no
         observed calldata digest and no observed code identity, so this
         function does not bind them (docs/PROOFS.md, s8_execution_checked,
         item 1). raw_reply is bound below by the byte compare with
         s5_pack_answer. */
      S4Digest wf;
      if (!s4_canonical(DIGEST(em->expected_code_identity)) ||
          same_digest(em->expected_code_identity, zero) ||
          !hf->raw_calldata.data || !hf->raw_calldata.n ||
          !hf->raw_reply.data || !hf->raw_reply.n || hf->raw_reply.n > m->output_cap ||
          !s9_calldata_digest(hf->raw_calldata, &wf) ||
          !t1_call_digest(hf->raw_reply, &wf)) return 0;
    }
    want_ver = &em->expected_verifier;
  } else {
    want_ver = &m->verifier;
  }

  if (!t1_manifest_matches(m, role == H_RUN ? 1u : 2u, &l->site, &l->policy, &l->root,
                           l->n, l->t, want_ver) ||
      x->command.n > m->input_cap || x->command.n > S5_CALL_MAX ||
      (x->proposal.n && role != H_ACTUAL) || x->steps > m->step_cap || x->perms > m->perm_cap ||
      (role == H_ACTUAL && x->gas > m->step_cap) ||
      !s5_instance(&l->site, &inst) || !t1_call_digest(x->command, &call)) return 0;

  op = s5_read_command(x->command, &cmd) ? cmd.op : 0u;
  if (op == S5_PRESENT) return 0;
  s5_transition(x->policy, l, &x->host, op ? &cmd : NULL, NULL, &r);
  if (op == S5_VERIFY && r.code == S5_BAD_PROOF) {
    if (use_s9_v2) {
      S9Claim expected9;
      if (s9_present_claim(&expected9, m, x->policy, x->host.expected) &&
          same_digest(expected9.statement, cmd.claim) &&
          s9_verify(&expected9, x->presentation) == REPLY_OK) r.code = S5_OK;
    } else {
      S8Claim expected;
      if (s8_present(&expected, x->policy, x->host.expected, l, x->batch) &&
          same_digest(expected.statement, cmd.claim) &&
          s8_verify(&expected, x->presentation) == REPLY_OK) r.code = S5_OK;
    }
  }
  if (!authorize_ex(x, &cmd, &r, use_s9_v2) || !event(&r, &ev)) return 0;
  c.role = role;
  c.manifest = m->digest;
  c.step = step_data(l, &r, op, &cmd);
  c.binding = call;
  if (op == S5_VERIFY && !bind_proof(&c.binding, x->presentation, 18)) return 0;
  if (x->authorization) {
    const S8Entry *a = x->authorization;
    n = op == S5_SHARE ? 1u : op == S5_COMBINE ? cmd.batch.count : 0u;
    if (n > S4_LEAVES || !bind_proof(&c.binding, a->issue, 0)) return 0;
    for (i = 0; i < n; ++i) if (!bind_proof(&c.binding, a->proofs[i], i + 1u)) return 0;
  }
  if (role == H_PROPOSE) {
    if (!same(&r, &x->reply) || !proposal(&c, x, &r, op, inst, call, ev)) return 0;
  } else {
    if (role == H_ACTUAL) {
      if (r.writes) {
        if (chk && chk->has_proposal_before && !same_digest(chk->proposal_before_root, l->digest)) {
          /* StaleState MUST be checked before BadProof when proposal before_root is stale. */
          r = (S5Reply){.after = *l, .code = S5_STALE_STATE};
          memset(&ev, 0, sizeof ev);
          ok = 0;
        } else {
          S8Claim plan = c;
          if (!proposal(&plan, x, &r, op, inst, call, ev)) return 0;
          if (use_s9_v2) {
            S9Claim plan9;
            copy_exec_to_s9(&plan9, &plan);
            ok = s9_verify(&plan9, x->proposal) == REPLY_OK;
          } else {
            ok = s8_verify(&plan, x->proposal) == REPLY_OK;
          }
          if (!ok) {
            r = (S5Reply){.after = *l, .code = S5_BAD_PROOF};
            memset(&ev, 0, sizeof ev);
          }
        }
      }
      if (!bind_proof(&c.binding, x->proposal, 17)) return 0;
    }
    if (!same(&r, &x->reply)) return 0;
    n = s5_pack_answer(op, &r, b, sizeof b);
    if (!n || n > m->output_cap || !t1_call_digest((Slice){b, n}, &answer)) return 0;
    if (chk && chk->kind == S8_EXEC_T2_OBSERVED &&
        (chk->facts->raw_reply.n != n || memcmp(chk->facts->raw_reply.data, b, n) != 0))
      return 0;
    if (role == H_RUN) {
      if (!evidence(&c, 13, (Slice[]){DIGEST(m->digest), NUMBER(op), DIGEST(c.binding),
        NUMBER(x->host.caller), NUMBER(x->host.height), DIGEST(l->digest), DIGEST(r.after.digest),
        NUMBER(r.code), NUMBER(r.writes), NUMBER(r.events), DIGEST(answer), NUMBER(x->perms),
        NUMBER(x->steps)})) return 0;
    } else if (!evidence(&c, 14, (Slice[]){DIGEST(inst), DIGEST(l->policy), DIGEST(c.binding),
        NUMBER(x->host.caller), NUMBER(x->host.height), DIGEST(l->digest), DIGEST(r.after.digest),
        NUMBER(r.code), NUMBER(r.writes), NUMBER(r.events), NUMBER(x->gas), NUMBER(ok),
        DIGEST(ev), DIGEST(answer)})) return 0;
  }
  c.step = step_data(l, &r, op, &cmd);
  *out = c;
  return 1;
}

int s8_execution(S8Claim *out, unsigned role, const S8Call *x) {
  return execution_core(out, role, x, NULL);
}

int s8_execution_checked(S8Claim *out, unsigned role, const S8ExecCheck *chk) {
  if (out) memset(out, 0, sizeof *out);
  if (!chk) return 0;
  return execution_core(out, role, &chk->call, chk);
}

int s9_exec_claim(S9Claim *out, unsigned role, const S8ExecCheck *chk) {
  S8Claim c8;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !chk || !execution_core(&c8, role, &chk->call, chk)) return 0;
  copy_exec_to_s9(out, &c8);
  return 1;
}
