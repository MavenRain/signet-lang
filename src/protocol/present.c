#include "protocol/relations.h"

static int valid(const S5View *v) {
  static const S4Digest zero = {{0}};
  if (!v || !s5_site_valid(&v->site) || !s4_canonical(DIGEST(v->policy))
      || !s4_canonical(DIGEST(v->message)) || !s4_canonical(DIGEST(v->audience))
      || !s4_canonical(DIGEST(v->challenge))) return 0;
  return v->site.mode ? v->count && v->count <= v->site.leaves && s4_canonical(DIGEST(v->root))
                      : !v->count && same_digest(v->root,zero);
}

int s5_same_view(const S5View *a, const S5View *b) {
  return valid(a) && valid(b) && s5_same_site(&a->site,&b->site) && same_digest(a->policy,b->policy)
    && same_digest(a->message,b->message) && same_digest(a->audience,b->audience)
    && same_digest(a->challenge,b->challenge) && a->count == b->count && same_digest(a->root,b->root);
}

int s5_statement(const S5View *v, S4Digest *out) {
  S4Digest instance;
  if (!valid(v) || !s5_instance(&v->site,&instance)) return 0;
  {
    Slice f[] = {DIGEST(instance),DIGEST(v->policy),NUMBER(v->site.mode),
                 DIGEST(v->message),DIGEST(v->audience),DIGEST(v->challenge),
                 NUMBER(v->count),DIGEST(v->root)};
    return v->site.mode ? s5_hash(H_PRESENT,8,f,out) : s5_hash(H_OFFLINE_PRESENT,6,f,out);
  }
}

unsigned s5_pack_view(const S5View *v, uint8_t *b, size_t cap) {
  if (!b || !valid(v) || cap < (v->site.mode ? 216 : 180)) return 0;
  s5_pack_site(&v->site,b);
  memcpy(b+52,v->policy.b,32);
  memcpy(b+84,v->message.b,32);
  memcpy(b+116,v->audience.b,32);
  memcpy(b+148,v->challenge.b,32);
  if (!v->site.mode) return 180;
  s4_u32(b+180,v->count);
  memcpy(b+184,v->root.b,32);
  return 216;
}

int s5_read_view(Slice input, S5View *out) {
  const uint8_t *b = input.data;
  S5View v = {0};
  if (!b || !out || input.n < S5_SITE_BYTES || !s5_read_site((Slice){b,S5_SITE_BYTES},&v.site)
      || input.n != (v.site.mode ? 216 : 180)) return 0;
  memcpy(v.policy.b,b+52,32);
  memcpy(v.message.b,b+84,32);
  memcpy(v.audience.b,b+116,32);
  memcpy(v.challenge.b,b+148,32);
  if (v.site.mode) {
    v.count = s4_read32(b+180);
    memcpy(v.root.b,b+184,32);
  }
  if (!valid(&v)) return 0;
  *out = v;
  return 1;
}

S5Code s5_presentation(const S5Policy *p, const S5View *expected, const S5View *given,
                       const S4Digest *claim, const S5Private *w) {
  S4Digest statement;
  if (!p || !s5_same_view(expected,given) || !same_digest(p->id,expected->policy))
    return S5_WRONG_REQUEST;
  if (!w || !claim || !s5_same_site(&expected->site,&w->request.site)
      || !same_digest(w->request.policy,p->id)) return S5_BAD_PROOF;
  if (!same_digest(expected->message,w->opening.message) || !s5_opens(&w->request,&w->opening))
    return S5_BAD_OPENING;
  if (!s5_statement(expected,&statement) || !same_digest(statement,*claim)
      || !s5_verify_certificate(p,&expected->site,&w->request,&w->cert,&w->batch,&w->witnesses))
    return S5_BAD_PROOF;
  if (expected->site.mode) {
    S4Tree tree = s5_key_tree(expected->count);
    tree.purpose = H_CHECKPOINT;
    if (w->len > sizeof w->path || s4_verify_bytes(tree,&expected->root,&w->cert.record,
          (Slice){w->path,w->len}) != S4_YES) return S5_BAD_PROOF;
  } else if (w->len) return S5_BAD_PROOF;
  return S5_OK;
}
