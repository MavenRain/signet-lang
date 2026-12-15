#include "protocol/use.h"

static int find_draw(const S5Uses *pool, S4Digest draw, unsigned *at) {
  unsigned i;
  for (i = 0; i < pool->count; ++i)
    if (same_digest(draw,pool->draws[i])) {
      *at = i;
      return 1;
    }
  return 0;
}

S5Use s5_take(S5Uses *pool, const S5Request *r, const S5Opening *o, Slice stream) {
  S4Digest proof,blind = {{0}};
  unsigned i,need_blind = 0;
  if (!pool || pool->count > S5_DRAWS
      || (pool->count < S5_DRAWS && (pool->openings>>pool->count))) return S5_INCONSISTENT;
  if (!s5_hash(H_DRAW,1,&stream,&proof)) return S5_NO_SOURCE;
  if (r || o) {
    if (!r || !o || !s5_request_valid(r) || !s5_opens(r,o)
        || !s5_hash(H_DRAW,1,&(Slice){o->coins,32},&blind)) return S5_INCONSISTENT;
    if (same_digest(blind,proof)) return S5_REUSED;
    if (find_draw(pool,blind,&i)) {
      if (!(pool->openings & (1u<<i)) || !same_digest(r->binding,pool->bindings[i]))
        return S5_REUSED;
    } else need_blind = 1;
  }
  if (find_draw(pool,proof,&i)) return S5_REUSED;
  if (pool->count + need_blind + 1u > S5_DRAWS) return S5_NO_ROOM;
  if (need_blind) {
    i = pool->count++;
    pool->draws[i] = blind;
    pool->bindings[i] = r->binding;
    pool->openings |= 1u<<i;
  }
  pool->draws[pool->count++] = proof;
  return S5_ATTEMPTED;
}

/* Start a local attempt. Rechecking an existing relation does not make
   another proof. Never release a reservation after a refused attempt. */
S5Use s5_trial(S5Uses *pool, Slice stream, const S5Policy *p, const S5Ledger *before,
               const S5Host *h, const S5Command *c, const S5Witness *w, S5Reply *result) {
  S5Use use;
  if (!before || !result || !c) return S5_INCONSISTENT;
  use = c->op == S5_ISSUE ? s5_take(pool,&c->request,w ? w->opening : NULL,stream)
                          : s5_take(pool,NULL,NULL,stream);
  if (use == S5_ATTEMPTED) s5_transition(p,before,h,c,w,result);
  else {
    S5Reply refused = {0};
    refused.after = *before;
    refused.code = S5_BAD_PROOF;
    *result = refused;
  }
  return use;
}
