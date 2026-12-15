#include "protocol/partial.h"
#include <string.h>

int holds_key(Slice witness, const S4Digest *key) {
  S4Digest derived;
  return key && s4_hash(H_KEY,1,&witness,&derived) == REPLY_OK
    && !memcmp(derived.b,key->b,32);
}

S4Tree s5_key_tree(uint32_t n) {
  unsigned d = 0;
  while (d < S4_DEPTH && (1u << d) < n) ++d;
  return (S4Tree){H_KEY,n,d};
}

static int issuers(S5Rules r) {
  return r.issuer && (!r.other || r.other > r.issuer);
}

static int identify(S5Rules r, unsigned n, const S4Digest *keys,
                    S4Digest *root, S4Digest *id, S4Paths *paths) {
  S4Tree tree = s5_key_tree(n);
  if ((paths ? s4_all_paths(tree,keys,n,root,paths)
             : s4_tree(tree,keys,n,0,root,NULL)) != REPLY_OK) return 0;
  {
    Slice fields[] = {NUMBER(r.registrar),NUMBER(r.issuer),NUMBER(r.other),
                      NUMBER(n),NUMBER(r.t),DIGEST(*root)};
    return s5_hash(H_POLICY,6,fields,id);
  }
}

static int repeated(const S4Digest *keys, unsigned i) {
  unsigned j;
  for (j = 0; j < i; ++j) if (same_digest(keys[j],keys[i])) return 1;
  return 0;
}

/* A direct witness check at registration. A public tree seen later
   cannot replace the original registration or the caller check. */
S5Registration s5_register(S5Rules r, uint32_t caller, const S5Member *m,
                           size_t n, S5Policy *out) {
  S5Policy p = {0};
  unsigned i;
  if (!m || !out || !r.t || r.t > n || n > S4_LEAVES) return REG_LIMIT;
  if (!r.registrar || caller != r.registrar) return REG_DENIED;
  if (!issuers(r)) return REG_ISSUERS;
  p.n = (uint32_t)n;
  p.rules = r;
  for (i = 0; i < n; ++i) {
    if (m[i].index != i) return REG_INDEX;
    p.keys[i] = m[i].key;
    if (repeated(p.keys,i)) return REG_DUPLICATE;
    if (!holds_key(m[i].witness,&p.keys[i])) return REG_POSSESSION;
  }
  if (!identify(r,p.n,p.keys,&p.root,&p.id,NULL)) return REG_POSSESSION;
  *out = p;
  return REG_OK;
}

int s5_policy_paths(const S5Policy *p, S4Paths *paths) {
  unsigned i;
  S4Digest root, id;
  if (!p || !p->rules.registrar || !issuers(p->rules) || !p->rules.t
      || p->rules.t > p->n || p->n > S4_LEAVES) return 0;
  for (i = 0; i < p->n; ++i) if (repeated(p->keys,i)) return 0;
  return identify(p->rules,p->n,p->keys,&root,&id,paths)
    && same_digest(p->root,root) && same_digest(p->id,id);
}

int s5_policy_valid(const S5Policy *p) {
  return s5_policy_paths(p,NULL);
}

int s5_allows(const S5Policy *p, uint32_t issuer) {
  return p && issuer && (issuer == p->rules.issuer || issuer == p->rules.other);
}

int s5_possession(const S5Policy *p, uint32_t caller, uint32_t index,
                  Slice witness, const S5Possession *claim) {
  S4Digest statement, binding;
  if (!claim || !s5_policy_valid(p) || caller != p->rules.registrar || index >= p->n
      || !holds_key(witness,&p->keys[index])) return 0;
  {
    Slice fields[] = {DIGEST(p->id),NUMBER(caller),NUMBER(index),
                      DIGEST(p->keys[index]),DIGEST(p->root)};
    if (!s5_hash(H_REGISTER,5,fields,&statement)
        || !same_digest(statement,claim->statement)) return 0;
  }
  {
    Slice fields[] = {witness,DIGEST(statement)};
    return s5_hash(H_POSSESSION,2,fields,&binding) && same_digest(binding,claim->binding);
  }
}
