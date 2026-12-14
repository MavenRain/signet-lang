#include "kernel/cube.h"

static int chart(Kernel *k, Point base, Point partial, const Perm *map, Point *out) {
  partial.map = compose(k, map->inverse, base.map);
  if (!partial.map) return 0;
  *out = partial;
  return 1;
}

/* A partial isomorphism into the base fixes the chart of each new fiber. */
static int attach(Kernel *k, Gluing *g, const Side *s, uint64_t mask) {
  const Grid *partial = small(k, s->type);
  const Grid *base;
  const CType *type;
  const Cube *e;
  unsigned i;
  if (!partial) return 0;
  if (!s->face.count) {
    /* The empty restriction has no ambient object to match. Check
       the map itself. A bare permutation acts on the declared set. */
    type = NULL;
    if (named(s->term, "identityEquiv") || named(head(s->term), "equiv")) {
      type = equivalence(k, partial, partial);
      if (!type) return 0;
    }
    e = check_cube(k, s->term, type);
    if (!e) return 0;
    return (e->type->tag == C_EQUIV && same_grid(k, partial, e->type->family))
      || KFAIL(k, "GLUE_FORM", "give an equivalence from the declared partial type");
  }
  base = pull_grid(k, g->base, restrict_to(k, mask));
  type = equivalence(k, partial, base);
  if (!type) return 0;
  e = check_cube(k, s->term, type);
  if (!e) return 0;
  for (i = 0; i < g->types->count; ++i) {
    Point p = partial->points[i];
    const Perm *map = e->data->points[i].map;
    if ((assignment(i) & mask) != mask) continue;
    if (g->maps->points[i].map &&
        (!same_code(g->types->points[i].code, p.code) ||
         !same_perm(g->maps->points[i].map, map)))
      return KFAIL(k, "GLUE_OVERLAP", "partial types or equivalences disagree");
    if (!chart(k, base->points[i], p, map, g->types->points + i)) return 0;
    g->maps->points[i] = arrow(map);
  }
  return 1;
}

const Gluing *gluing(Kernel *k, const Term *t) {
  const Term *a[2];
  Gluing *g;
  System sys;
  const Side *s;
  unsigned i;
  if (!args(t, "Glue", 2, a)) {
    KFAIL(k, "GLUE_FORM", "give the base and partial equivalences");
    return NULL;
  }
  g = kalloc(k, sizeof *g);
  if (!g || !(g->base = small(k, a[0])) || !read_system(k, a[1], &sys)) return NULL;
  g->types = grid(k, g->base->count);
  g->maps = grid(k, g->base->count);
  if (!g->types || !g->maps) return NULL;
  g->face = sys.cover;
  for (s = sys.sides; s; s = s->next) {
    uint64_t saved = k->fixed;
    for (i = 0; i < (s->face.count ? s->face.count : 1); ++i) {
      uint64_t mask = s->face.count ? s->face.terms[i] : 0;
      int ok;
      k->fixed = saved | mask;
      ok = attach(k, g, s, mask);
      k->fixed = saved;
      if (!ok) return NULL;
    }
  }
  for (i = 0; i < g->base->count; ++i) {
    if (!g->maps->points[i].map) {
      g->types->points[i] = g->base->points[i];
      g->maps->points[i] = arrow(&identity);
    }
  }
  return g;
}

static int boundary(Kernel *k, const Gluing *g, const Grid *values,
                    const Side *s, uint64_t mask) {
  const Grid *declared = small(k, s->type);
  const Cube *v;
  Pull *part = restrict_to(k, mask);
  if (!declared || !part) return 0;
  v = check_cube(k, s->term, element(k, declared));
  if (!v) return 0;
  if (!s->face.count) return 1;
  if (!same_grid(k, declared, pull_grid(k, g->types, part)))
    return KFAIL(k, "GLUE_TYPE", "value has the wrong face type");
  return same_grid(k, v->data, pull_grid(k, values, part))
    || KFAIL(k, "GLUE_VALUE", "face image differs from the base value");
}

/* On the support the inverse determines the only possible lift. Check
   the supplied section against that lift on every face. */
const Cube *glued(Kernel *k, const Term *type, const Term *term, const Term *sides) {
  const Gluing *g = gluing(k, type);
  const Cube *v;
  const Side *s;
  Grid *r;
  System sys;
  unsigned i;
  if (!g) return NULL;
  v = check_cube(k, term, element(k, sides ? g->base : g->types));
  if (!v) return NULL;
  r = grid(k, g->base->count);
  if (!r) return NULL;
  for (i = 0; i < r->count; ++i) {
    const Perm *p = g->maps->points[i].map;
    r->points[i] = word(act(sides ? p->inverse : p, v->data->points[i].value));
  }
  if (!sides) return cube(k, element(k, g->base), r);
  if (!read_system(k, sides, &sys)) return NULL;
  if (!same_dnf(g->face, sys.cover)) {
    KFAIL(k, "GLUE_SUPPORT", "give values on precisely the gluing face");
    return NULL;
  }
  for (s = sys.sides; s; s = s->next) {
    uint64_t saved = k->fixed;
    for (i = 0; i < (s->face.count ? s->face.count : 1); ++i) {
      uint64_t mask = s->face.count ? s->face.terms[i] : 0;
      int ok;
      k->fixed = saved | mask;
      ok = boundary(k, g, r, s, mask);
      k->fixed = saved;
      if (!ok) return NULL;
    }
  }
  return cube(k, element(k, g->types), r);
}

/* Glue B with A on i0. Keep the base at i1 and at the generic point. */
const Cube *ua(Kernel *k, const Cube *e) {
  const Grid *a, *b;
  Grid *data;
  CType *path;
  unsigned i, n;
  if (!e) return NULL;
  if (e->type->tag != C_EQUIV) {
    KFAIL(k, "UA_EQUIV", "ua needs a checked equivalence");
    return NULL;
  }
  a = e->type->family;
  b = e->type->target;
  n = a->count;
  data = grid(k, 3 * n);
  path = kalloc(k, sizeof *path);
  if (!data || !path) return NULL;
  for (i = 0; i < n; ++i) {
    data->points[i] = data->points[i + 2 * n] = b->points[i];
    if (!chart(k, b->points[i], a->points[i], e->data->points[i].map,
               data->points + i + n)) return NULL;
  }
  path->tag = C_PATH;
  path->over = &universe;
  path->end[0] = cube(k, &universe, a);
  path->end[1] = cube(k, &universe, b);
  if (!path->end[0] || !path->end[1]) return NULL;
  return cube(k, path, data);
}

const Cube *path_equiv(Kernel *k, const Cube *p) {
  const CType *e;
  Grid *data;
  unsigned i, n;
  if (!p) return NULL;
  if (p->type->tag != C_PATH || p->type->over->tag != C_UNIVERSE) {
    KFAIL(k, "UA_PATH", "pathEquiv needs a path in the small universe");
    return NULL;
  }
  n = p->type->end[0]->data->count;
  e = equivalence(k, p->type->end[0]->data, p->type->end[1]->data);
  data = grid(k, n);
  if (!data || !e) return NULL;
  for (i = 0; i < n; ++i) {
    const Perm *map = change(k, p->data->points[i + 2 * n].map, p->data->points[i + n].map);
    if (!map) return NULL;
    data->points[i] = arrow(map);
  }
  return cube(k, e, data);
}

/* A square from the canonical Glue line to the given line. The two
   horizontal edges have the same transport. Align their initial charts
   and check that the final charts now agree as well. */
const Cube *ua_eta(Kernel *k, const Cube *p) {
  const Cube *q = ua(k, path_equiv(k, p));
  CType *path;
  Grid *data;
  unsigned i, j, n;
  if (!q) return NULL;
  n = p->type->end[0]->data->count;
  path = kalloc(k, sizeof *path);
  data = grid(k, 9 * n);
  if (!path || !data) return NULL;
  path->tag = C_PATH;
  path->over = pull_type(k, p->type, weaken(k, n));
  path->end[0] = q;
  path->end[1] = p;
  if (!path->over || !same_type(k, q->type, p->type)) return NULL;
  for (i = 0; i < n; ++i) {
    const Perm *align = compose(k, q->data->points[i + n].map->inverse,
                               p->data->points[i + n].map);
    for (j = 0; j < 3; ++j) {
      unsigned x = i + j * n, y = i + 3 * j * n;
      Point canonical = q->data->points[x];
      Point original = p->data->points[x];
      canonical.map = compose(k, canonical.map, align);
      if (!canonical.map) return NULL;
      if (j && (!same_perm(canonical.map, original.map)
                || !same_code(canonical.code, original.code))) {
        KFAIL(k, "UA_SQUARE", "endpoint transport does not agree");
        return NULL;
      }
      data->points[y] = data->points[y + 2 * n] = original;
      data->points[y + n] = canonical;
    }
  }
  return cube(k, path, data);
}
