#include "protocol/partial.h"

/* The wire index is not a subscript. Dispatch checks it against n. */
int s5_share_shape(const S5Share *s) {
  return s && s->length <= S4_PATH_CAP && s5_key_path((Slice){s->path,s->length})
    && s4_canonical(DIGEST(s->binding)) && s4_canonical(DIGEST(s->issue))
    && s4_canonical(DIGEST(s->key)) && s4_canonical(DIGEST(s->response))
    && s4_canonical(DIGEST(s->challenge));
}

unsigned s5_pack_share(const S5Share *s, uint8_t *b, size_t cap) {
  if (!b || !s5_share_shape(s) || cap < 164+s->length) return 0;
  s4_u32(b,s->index);
  memcpy(b+4,s->binding.b,32);
  memcpy(b+36,s->issue.b,32);
  memcpy(b+68,s->key.b,32);
  memcpy(b+100,s->response.b,32);
  memcpy(b+132,s->challenge.b,32);
  memcpy(b+164,s->path,s->length);
  return 164+s->length;
}

int s5_read_share(Slice input, S5Share *out) {
  const uint8_t *b = input.data;
  S5Share s = {0};
  if (!b || input.n < 164 || input.n > S5_SHARE_MAX || !out) return 0;
  s.index = s4_read32(b);
  s.length = (uint32_t)input.n-164;
  memcpy(s.binding.b,b+4,32);
  memcpy(s.issue.b,b+36,32);
  memcpy(s.key.b,b+68,32);
  memcpy(s.response.b,b+100,32);
  memcpy(s.challenge.b,b+132,32);
  memcpy(s.path,b+164,s.length);
  if (!s5_share_shape(&s)) return 0;
  *out = s;
  return 1;
}

typedef struct { S4Paths paths; S4Digest instance; } BatchTree;

int s5_challenge(const S5Request *r, const S4Digest *instance, const S5Share *s, S4Digest *out) {
  Slice f[] = {DIGEST(s->binding),DIGEST(*instance),DIGEST(r->policy),DIGEST(r->root),
               NUMBER(r->n),NUMBER(r->t),NUMBER(r->terms.issuer),NUMBER(r->terms.id),
               NUMBER(r->terms.expiry),NUMBER(r->terms.aborter),DIGEST(r->terms.commitment),
               DIGEST(s->issue),NUMBER(s->index),DIGEST(s->key),DIGEST(s->response),
               {s->path,s->length}};
  return s->length <= S4_PATH_CAP && s5_hash(H_SHARE,16,f,out);
}

/* Compute the public values forced by the given witness. Never
   store the witness in the result or interpret it as a proof. */
static int evaluate(const S5Policy *p, const S5Request *r, const S4Digest *issue,
                    uint32_t i, Slice path, Slice w, const BatchTree *batch, S5Share *out) {
  S5Share s = {0};
  S4Digest instance;
  if (i >= p->n || !s5_key_path(path) || s4_read32(path.data+24) != i
      || !holds_key(w,&p->keys[i])) return 0;
  if (batch) {
    uint8_t bytes[S4_PATH_CAP];
    if (s4_path_bytes(&batch->paths.at[i],bytes,sizeof bytes) != path.n
        || memcmp(bytes,path.data,path.n)) return 0;
    instance = batch->instance;
  } else if (s4_verify_bytes(s5_key_tree(p->n),&p->root,&p->keys[i],path) != S4_YES
             || !s5_instance(&r->site,&instance)) return 0;
  s.index = i;
  s.binding = r->binding;
  s.issue = *issue;
  s.key = p->keys[i];
  s.length = (uint32_t)path.n;
  memcpy(s.path,path.data,path.n);
  {
    Slice f[] = {w,DIGEST(s.binding),NUMBER(i)};
    if (!s5_hash(H_RESPONSE,3,f,&s.response)) return 0;
  }
  if (!s5_challenge(r,&instance,&s,&s.challenge)) return 0;
  *out = s;
  return 1;
}

int s5_share_relation(const S5Policy *p, const S5Request *r, uint32_t i,
                      Slice path, Slice w, S5Share *out) {
  S4Digest issue;
  return out && r && s5_context(p,&r->site,r) && s5_allows(p,r->terms.issuer)
    && s5_issue_digest(r,&issue) && evaluate(p,r,&issue,i,path,w,NULL,out);
}

static int check_partial(const S5Policy *p, const S5Request *r, const S4Digest *issue,
                         const S5Share *s, Slice w, const BatchTree *batch, S4Digest *receipt) {
  S5Share expected;
  Slice path;
  if (!s5_share_shape(s) || !same_digest(s->binding,r->binding) || !same_digest(s->issue,*issue))
    return 0;
  path = (Slice){s->path,s->length};
  if (!evaluate(p,r,issue,s->index,path,w,batch,&expected) || !same_digest(s->key,expected.key)
      || !same_digest(s->response,expected.response)
      || !same_digest(s->challenge,expected.challenge)) return 0;
  return s5_receipt(s,receipt);
}

int s5_receipt(const S5Share *s, S4Digest *receipt) {
  Slice path;
  if (!s5_share_shape(s)) return 0;
  path = (Slice){s->path,s->length};
  {
    Slice f[] = {DIGEST(s->binding),NUMBER(s->index),DIGEST(s->key),DIGEST(s->response),
                 DIGEST(s->challenge),DIGEST(s->issue),path};
    return s5_hash(H_PARTIAL,7,f,receipt);
  }
}

int s5_check_share(const S5Policy *p, const S5Site *site, const S5Request *r,
                   const S5Share *s, Slice w, S4Digest *receipt) {
  S4Digest issue;
  return s5_context(p,site,r) && s5_allows(p,r->terms.issuer)
    && s5_issue_digest(r,&issue) && check_partial(p,r,&issue,s,w,NULL,receipt);
}

int s5_check_set(const S5Policy *p, const S5Site *site, const S5Request *r, uint32_t mask,
                 const S5Batch *parts, const S5Witnesses *w, S5Certificate *c) {
  BatchTree batch;
  S4Digest issue;
  unsigned i,j = 0;
  if (!c || !parts || !w || !s5_context_paths(p,site,r,&batch.paths)
      || !s5_allows(p,r->terms.issuer) || mask>>p->n
      || parts->count != s5_weight(mask) || parts->count < p->rules.t
      || !s5_instance(site,&batch.instance) || !s5_issue_fields(r,&batch.instance,&issue)) return 0;
  for (i = 0; i < p->n; ++i) if (mask & (1u<<i)) {
    const S5Share *s = &parts->parts[j];
    if (s->index != i || !check_partial(p,r,&issue,s,w->at[j],&batch,&c->receipts[j])) return 0;
    ++j;
  }
  return 1;
}
