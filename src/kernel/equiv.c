#include "kernel/cube.h"

#define PERM_MAX 256

/* Only the identity is size independent. NULL means failure. */
const Perm identity = {0, NULL, &identity};

int same_size(const Code *a, const Code *b) {
  return a->size == b->size && (a->tag == SET_NAT) == (b->tag == SET_NAT);
}

int same_perm(const Perm *p, const Perm *q) {
  return p == q || (p && q && p->size == q->size &&
      !memcmp(p->image, q->image, p->size * sizeof *p->image));
}

uint64_t act(const Perm *p, uint64_t i) {
  return p == &identity ? i : p->image[i];
}

static const Perm *verified(Kernel *k, unsigned n, const unsigned *f, const unsigned *g) {
  int id = 1;
  Perm *pair;
  unsigned *buf, i;
  if (n > PERM_MAX || !charge(k, 1 + n)) return NULL;
  for (i = 0; i < n; ++i) {
    if (f[i] >= n || g[i] >= n || f[g[i]] != i || g[f[i]] != i) {
      KFAIL(k, "EQUIV_INVERSE", "inverse equations fail at code %u", i);
      return NULL;
    }
    if (f[i] != i) id = 0;
  }
  if (id) return &identity;
  pair = kalloc(k, 2 * sizeof *pair);
  buf = kalloc(k, 2 * n * sizeof *buf);
  if (!pair || !buf) return NULL;
  memcpy(buf, f, n * sizeof *buf);
  memcpy(buf + n, g, n * sizeof *buf);
  pair[0] = (Perm){n, buf, pair + 1};
  pair[1] = (Perm){n, buf + n, pair};
  return pair;
}

const Perm *compose(Kernel *k, const Perm *f, const Perm *g) {
  unsigned a[PERM_MAX], b[PERM_MAX], i;
  if (!f || !g) return NULL;
  if (f == &identity) return g;
  if (g == &identity) return f;
  if (g == f->inverse) return &identity;
  if (f->size != g->size || f->size > PERM_MAX) {
    KFAIL(k, "EQUIV_SIZE", "incompatible permutation sizes");
    return NULL;
  }
  for (i = 0; i < f->size; ++i) {
    a[i] = f->image[g->image[i]];
    b[i] = g->inverse->image[f->inverse->image[i]];
  }
  return verified(k, f->size, a, b);
}

const Perm *change(Kernel *k, const Perm *to, const Perm *from) {
  return from ? compose(k, to, from->inverse) : NULL;
}

const Grid *small(Kernel *k, const Term *t) {
  const CType *ty = read_type(k, t);
  if (!ty) return NULL;
  if (ty->tag == C_OBSERVATION) {
    KFAIL(k, "FINITE_LIMIT", "a product of observations has no small table here");
    return NULL;
  }
  if (ty->tag != C_DATA) {
    KFAIL(k, "CUBE_LEVEL", "expected a small set at %d:%d", t->line, t->col);
    return NULL;
  }
  return ty->family;
}

const CType *equivalence(Kernel *k, const Grid *a, const Grid *b) {
  CType *ty;
  if (!a || !b) return NULL;
  ty = kalloc(k, sizeof *ty);
  if (!ty) return NULL;
  ty->tag = C_EQUIV;
  ty->family = a;
  ty->target = b;
  return ty;
}

static int table(const Term *t, unsigned n, unsigned *out) {
  unsigned i;
  for (i = n; i; --i) {
    if (t->kind != TERM_APP || t->right->kind != TERM_NAT || t->right->nat >= n)
      return 0;
    out[i - 1] = (unsigned)t->right->nat;
    t = t->left;
  }
  return named(t, "perm");
}

const Cube *read_equiv(Kernel *k, const Term *t, const CType *ty) {
  const Term *a[2];
  const Code *src, *dst;
  const Perm *p;
  unsigned f[PERM_MAX], g[PERM_MAX], n;
  if (!ty || ty->tag != C_EQUIV) {
    KFAIL(k, "CUBE_TYPE", "give an Equiv source and destination");
    return NULL;
  }
  src = ty->family->points[0].code;
  dst = ty->target->points[0].code;
  if (!same_size(src, dst)) {
    KFAIL(k, "EQUIV_SIZE", "different numbers of codes");
    return NULL;
  }
  if (named(t, "identityEquiv")) {
    if (!same_grid(k, ty->family, ty->target)) {
      KFAIL(k, "CUBE_TYPE", "identity needs equal families");
      return NULL;
    }
    p = &identity;
  } else {
    if (src->tag == SET_NAT || src->size > PERM_MAX) {
      KFAIL(k, "EQUIV_LIMIT", "permutation exceeds %u entries", PERM_MAX);
      return NULL;
    }
    n = (unsigned)src->size;
    if (!args(t, "equiv", 2, a) || !table(a[0], n, f) || !table(a[1], n, g)) {
      KFAIL(k, "EQUIV_INVERSE", "give two total permutation tables");
      return NULL;
    }
    p = verified(k, n, f, g);
    if (!p) return NULL;
  }
  return cube(k, ty, constant(k, arrow(p)));
}

const Cube *map_equiv(Kernel *k, const Cube *e, const Term *x, int back) {
  const Grid *src, *dst;
  const Cube *v;
  Grid *r;
  unsigned i;
  if (!e) return NULL;
  if (e->type->tag != C_EQUIV) {
    KFAIL(k, "CUBE_TYPE", "expected an equivalence");
    return NULL;
  }
  src = back ? e->type->target : e->type->family;
  dst = back ? e->type->family : e->type->target;
  v = check_cube(k, x, element(k, src));
  if (!v || k->m->diag->set) return NULL;
  r = grid(k, v->data->count);
  if (!r) return NULL;
  for (i = 0; i < r->count; ++i) {
    const Perm *p = e->data->points[i].map;
    r->points[i] = word(act(back ? p->inverse : p, v->data->points[i].value));
  }
  return cube(k, element(k, dst), r);
}

static int fits(const Code *c, const Perm *p) {
  return p && (p == &identity || (c->tag != SET_NAT && p->size == c->size));
}

/* All arrows factor through point zero. Check section naturality there.
   A path adds an axis but uses the same test for its innermost values. */
int coherent(Kernel *k, const Cube *v) {
  const CType *ty = v->type;
  const Point *p = v->data->points;
  const Point *a, *b;
  unsigned i, n = v->data->count;
  if (!charge(k, n)) return 0;
  while (ty->tag == C_PATH) ty = ty->over;
  if (ty->tag == C_OBSERVATION || ty->tag == C_BLOCK) {
    for (i = 0; i < n; ++i)
      if (!p[i].parts || !same_value(k, p[0], p[i]))
        return KFAIL(k, "CUBE_SECTION", "expected fixed observations");
    return 1;
  }
  if (ty->tag == C_UNIVERSE) {
    for (i = 0; i < n; ++i)
      if (!p[i].code || !same_size(p[0].code, p[i].code) || !fits(p[i].code, p[i].map))
        return KFAIL(k, "CUBE_LEVEL", "invalid universe chart");
    return 1;
  }
  if (ty->family->count != n || (ty->target && ty->target->count != n))
    return KFAIL(k, "CUBE_SCOPE", "section and family widths differ");
  a = ty->family->points;
  b = ty->target ? ty->target->points : NULL;
  for (i = 0; i < n; ++i) {
    const Perm *from = change(k, a[i].map, a[0].map);
    if (!from) return 0;
    if (b) {
      const Perm *to = change(k, b[i].map, b[0].map);
      const Perm *x, *y;
      if (!to || !same_size(a[i].code, b[i].code) || !fits(a[i].code, p[i].map))
        return KFAIL(k, "EQUIV_SIZE", "the map does not fit the fibers");
      x = compose(k, p[i].map, from);
      y = compose(k, to, p[0].map);
      if (!x || !y || !same_perm(x, y))
        return KFAIL(k, "EQUIV_COHERENCE", "map does not commute with transport");
    } else if ((a[i].code->tag != SET_NAT && p[i].value >= a[i].code->size)
               || p[i].value != act(from, p[0].value))
      return KFAIL(k, "CUBE_SECTION", "value does not follow its family");
  }
  return 1;
}
