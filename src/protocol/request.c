#include "protocol/partial.h"

int s5_site_valid(const S5Site *s) {
  return s && s4_canonical(DIGEST(s->program)) && s->contract
    && ((s->mode == 1 && s->chain) || (!s->mode && !s->chain))
    && s->retained && s->retained <= S5_SLOTS && s->leaves && s->leaves <= S5_LEAVES;
}

int s5_same_site(const S5Site *a, const S5Site *b) {
  return a && b && same_digest(a->program,b->program) && a->mode == b->mode
    && a->chain == b->chain && a->contract == b->contract
    && a->retained == b->retained && a->leaves == b->leaves;
}

int s5_instance(const S5Site *s, S4Digest *out) {
  if (!s5_site_valid(s)) return 0;
  {
    Slice f[] = {DIGEST(s->program),NUMBER(s->mode),NUMBER(s->chain),
                 NUMBER(s->contract),NUMBER(s->retained),NUMBER(s->leaves)};
    return s5_hash(s->mode ? H_INSTANCE : H_OFFLINE,6,f,out);
  }
}

int s5_commit(const S5Opening *o, S4Digest *out) {
  if (!o) return 0;
  {
    Slice f[] = {DIGEST(o->message),{o->coins,32}};
    return s4_hash(H_COMMIT,2,f,out) == REPLY_OK;
  }
}

int s5_opens(const S5Request *r, const S5Opening *o) {
  S4Digest c;
  return r && s5_commit(o,&c) && same_digest(c,r->terms.commitment);
}

int s5_bind(const S5Request *r, S4Digest *out) {
  S4Digest instance;
  const S5Site *s;
  const S5Terms *a;
  if (!r || !r->t || r->t > r->n || r->n > S4_LEAVES || !r->terms.issuer
      || !r->terms.aborter || !s5_instance(&r->site,&instance)) return 0;
  s = &r->site;
  a = &r->terms;
  {
    Slice f[] = {DIGEST(s->program),NUMBER(s->mode),NUMBER(s->chain),NUMBER(s->contract),
                 NUMBER(s->retained),NUMBER(s->leaves),DIGEST(instance),DIGEST(r->policy),
                 DIGEST(r->root),NUMBER(r->n),NUMBER(r->t),NUMBER(a->issuer),NUMBER(a->id),
                 NUMBER(a->expiry),DIGEST(a->commitment),NUMBER(a->aborter)};
    return s5_hash(H_REQUEST,16,f,out);
  }
}

int s5_request(const S5Policy *p, const S5Site *site, const S5Terms *terms, S5Request *out) {
  S5Request r;
  if (!s5_policy_valid(p) || !site || !terms || !out) return 0;
  r.site = *site;
  r.policy = p->id;
  r.root = p->root;
  r.n = p->n;
  r.t = p->rules.t;
  r.terms = *terms;
  if (!s5_bind(&r,&r.binding)) return 0;
  *out = r;
  return 1;
}

int s5_request_valid(const S5Request *r) {
  S4Digest b;
  return s5_bind(r,&b) && same_digest(b,r->binding);
}

int s5_context_paths(const S5Policy *p, const S5Site *site, const S5Request *r, S4Paths *paths) {
  return r && s5_same_site(site,&r->site) && s5_policy_paths(p,paths) && p->n == r->n
    && p->rules.t == r->t && same_digest(p->root,r->root)
    && same_digest(p->id,r->policy) && s5_request_valid(r);
}

int s5_context(const S5Policy *p, const S5Site *site, const S5Request *r) {
  return s5_context_paths(p,site,r,NULL);
}

/* Use only after checking B and deriving the instance for this request. */
int s5_issue_fields(const S5Request *r, const S4Digest *instance, S4Digest *out) {
  Slice f[] = {DIGEST(r->binding),DIGEST(*instance),DIGEST(r->policy),
               NUMBER(r->terms.issuer),DIGEST(r->terms.commitment)};
  return s5_hash(H_ISSUE,5,f,out);
}

int s5_issue_digest(const S5Request *r, S4Digest *out) {
  S4Digest instance;
  return s5_request_valid(r) && s5_instance(&r->site,&instance)
    && s5_issue_fields(r,&instance,out);
}

int s5_abort_digest(const S5Request *r, S4Digest *out) {
  S4Digest instance;
  if (!s5_request_valid(r) || !s5_instance(&r->site,&instance)) return 0;
  {
    Slice f[] = {DIGEST(r->binding),DIGEST(instance),NUMBER(r->terms.issuer),
                 NUMBER(r->terms.id),NUMBER(r->terms.aborter)};
    return s5_hash(H_ABORT,5,f,out);
  }
}

int s5_check_issue(const S5Policy *p, const S5Site *site, const S5Request *r,
                   uint32_t caller, const S5Opening *o, const S4Digest *claim) {
  S4Digest issue;
  return claim && r && caller == r->terms.issuer && s5_allows(p,caller) && s5_context(p,site,r)
    && s5_opens(r,o) && s5_issue_digest(r,&issue) && same_digest(issue,*claim);
}

/* These are fixed product observations, not hash inputs. */
void s5_pack_site(const S5Site *s, uint8_t *b) {
  memcpy(b,s->program.b,32);
  s4_u32(b+32,s->mode);
  s4_u32(b+36,s->chain);
  s4_u32(b+40,s->contract);
  s4_u32(b+44,s->retained);
  s4_u32(b+48,s->leaves);
}

int s5_read_site(Slice input, S5Site *out) {
  S5Site s;
  const uint8_t *b = input.data;
  if (!b || input.n != S5_SITE_BYTES || !out) return 0;
  memcpy(s.program.b,b,32);
  s.mode = s4_read32(b+32);
  s.chain = s4_read32(b+36);
  s.contract = s4_read32(b+40);
  s.retained = s4_read32(b+44);
  s.leaves = s4_read32(b+48);
  if (!s5_site_valid(&s)) return 0;
  *out = s;
  return 1;
}

void s5_pack_request(const S5Request *r, uint8_t *b) {
  s5_pack_site(&r->site,b);
  memcpy(b+52,r->policy.b,32);
  memcpy(b+84,r->root.b,32);
  s4_u32(b+116,r->n);
  s4_u32(b+120,r->t);
  s4_u32(b+124,r->terms.issuer);
  s4_u32(b+128,r->terms.id);
  s4_u32(b+132,r->terms.expiry);
  s4_u32(b+136,r->terms.aborter);
  memcpy(b+140,r->terms.commitment.b,32);
  memcpy(b+172,r->binding.b,32);
}

int s5_request_shape(const S5Request *r) {
  return r && s5_site_valid(&r->site) && s4_canonical(DIGEST(r->policy))
    && s4_canonical(DIGEST(r->root)) && r->t && r->t <= r->n && r->n <= S4_LEAVES
    && r->terms.issuer && r->terms.aborter && s4_canonical(DIGEST(r->terms.commitment))
    && s4_canonical(DIGEST(r->binding));
}

int s5_parse_request(Slice input, S5Request *out) {
  S5Request r;
  const uint8_t *b = input.data;
  if (!out || input.n != S5_REQUEST_BYTES || !s5_read_site((Slice){b,S5_SITE_BYTES},&r.site))
    return 0;
  memcpy(r.policy.b,b+52,32);
  memcpy(r.root.b,b+84,32);
  r.n = s4_read32(b+116);
  r.t = s4_read32(b+120);
  r.terms.issuer = s4_read32(b+124);
  r.terms.id = s4_read32(b+128);
  r.terms.expiry = s4_read32(b+132);
  r.terms.aborter = s4_read32(b+136);
  memcpy(r.terms.commitment.b,b+140,32);
  memcpy(r.binding.b,b+172,32);
  if (!s5_request_shape(&r)) return 0;
  *out = r;
  return 1;
}

int s5_read_request(Slice input, S5Request *out) {
  S5Request r;
  if (!out || !s5_parse_request(input,&r) || !s5_request_valid(&r)) return 0;
  *out = r;
  return 1;
}
