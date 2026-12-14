#include "kernel/cube.h"

/* Use canonical child pointers. Compare every table of the presentation
   before sharing a type. The arena owns the elements for the whole check. */
const Code *intern(Kernel *k, Code code) {
  const Code *p;
  Code *result;
  for (p = k->codes; p; p = p->next) {
    if (!charge(k, 1)) return NULL;
    if (p->tag != code.tag || p->size != code.size || p->base != code.base ||
        p->other != code.other || p->child != code.child || p->grade != code.grade ||
        p->signature != code.signature || p->history != code.history) continue;
    if (code.fibers) {
      unsigned i;
      if (!charge(k, code.base->size)) return NULL;
      for (i = 0; i < code.base->size; ++i)
        if (p->fibers[i] != code.fibers[i]) break;
      if (i != code.base->size) continue;
    }
    if (code.tag == SET_QUOT) {
      if (!charge(k, code.base->size + code.size)) return NULL;
      if (memcmp(p->classes, code.classes, code.base->size * sizeof *code.classes)
          || memcmp(p->reps, code.reps, code.size * sizeof *code.reps)) continue;
    }
    return p;
  }
  result = kalloc(k, sizeof *result);
  if (!result) return NULL;
  *result = code;
  result->next = k->codes;
  k->codes = result;
  return result;
}

const Code *fixed_code(Kernel *k, const Term *t) {
  return fixed_grid(k, small(k, t));
}

const Code *fixed_grid(Kernel *k, const Grid *g) {
  const Code *c;
  if (!g) return NULL;
  c = g->points[0].code;
  if (same_grid(k, g, constant(k, object(c)))) return c;
  KFAIL(k, "PRESENTATION", "give a fixed presentation or a checked change of fiber");
  return NULL;
}

int items(Kernel *k, const Term *t, const char *name, unsigned *count, const Term ***out) {
  const Term *h = t;
  unsigned i = 0;
  while (h->kind == TERM_APP) {
    if (++i > FINITE_MAX) return KFAIL(k, "TABLE_LIMIT", "more than %u entries", FINITE_MAX);
    h = h->left;
  }
  if (!named(h, name)) return KFAIL(k, "TABLE_FORM", "expected %s at %d:%d", name, h->line, h->col);
  if (!charge(k, i + 1)) return 0;
  *count = i;
  *out = kalloc(k, (i + 1) * sizeof **out);
  if (!*out) return 0;
  while (i) {
    (*out)[--i] = t->right;
    t = t->left;
  }
  return 1;
}

const Cube *quot_type(Kernel *k, const Term *source, const Term *labels, const Term *reps) {
  const Term **a, **b;
  const Code *base = fixed_code(k, source), *result;
  unsigned n, m, i, *cl, *rp;
  if (!base) return NULL;
  if (base->tag == SET_NAT || base->size > FINITE_MAX) {
    KFAIL(k, "QUOT_LIMIT", "the explicit quotient needs at most %u source codes", FINITE_MAX);
    return NULL;
  }
  if (!items(k, labels, "classes", &n, &a) || !items(k, reps, "reps", &m, &b)) return NULL;
  if (n != base->size) {
    KFAIL(k, "QUOT_COVER", "give one class per source code");
    return NULL;
  }
  cl = kalloc(k, (n + 1) * sizeof *cl);
  rp = kalloc(k, (m + 1) * sizeof *rp);
  if (!cl || !rp) return NULL;
  for (i = 0; i < n; ++i) {
    if (a[i]->kind != TERM_NAT || a[i]->nat >= m) {
      KFAIL(k, "QUOT_COVER", "class of code %u has no representative", i);
      return NULL;
    }
    cl[i] = (unsigned)a[i]->nat;
  }
  for (i = 0; i < m; ++i) {
    if (b[i]->kind != TERM_NAT || b[i]->nat >= n || cl[b[i]->nat] != i) {
      KFAIL(k, "QUOT_REP", "invalid representative of class %u", i);
      return NULL;
    }
    rp[i] = (unsigned)b[i]->nat;
  }
  result = intern(k, (Code){.tag = SET_QUOT, .base = base, .size = m, .classes = cl, .reps = rp});
  return result ? cube(k, &universe, constant(k, object(result))) : NULL;
}

const Cube *mk_quot(Kernel *k, const Term *type, const Term *value) {
  const Code *q = fixed_code(k, type);
  const Cube *v;
  if (!q) return NULL;
  if (q->tag != SET_QUOT) {
    KFAIL(k, "QUOT_TYPE", "mkQuot needs a set quotient");
    return NULL;
  }
  v = check_cube(k, value, element(k, constant(k, object(q->base))));
  if (!v) return NULL;
  return scalar(k, q, q->classes[v->data->points[0].value]);
}

const Cube *constant_path(Kernel *k, const Cube *left, const Cube *right) {
  CType *ty;
  Pull *w;
  if (!same_cube(k, left, right)) {
    KFAIL(k, "PATH_ENDPOINT", "the constant line has unequal endpoints");
    return NULL;
  }
  ty = kalloc(k, sizeof *ty);
  w = weaken(k, width(k, k->axes));
  if (!ty || !w) return NULL;
  ty->tag = C_PATH;
  ty->over = pull_type(k, left->type, w);
  ty->end[0] = left;
  ty->end[1] = right;
  return ty->over ? cube(k, ty, pull_grid(k, left->data, w)) : NULL;
}

const Cube *quot_path(Kernel *k, const Term **a, int parallel) {
  const Code *q = fixed_code(k, a[0]);
  const Cube *x, *y;
  if (!q) return NULL;
  if (q->tag != SET_QUOT) {
    KFAIL(k, "QUOT_TYPE", "the local path rule needs a set quotient");
    return NULL;
  }
  if (parallel) {
    const CType *over;
    x = check_cube(k, a[1], NULL);
    y = check_cube(k, a[2], NULL);
    if (!x || !y) return NULL;
    over = element(k, constant(k, object(q)));
    if (x->type->tag != C_PATH || !same_cube(k, x, y) ||
        !same_type(k, x->type->over, pull_type(k, over, weaken(k, width(k, k->axes))))) {
      KFAIL(k, "QUOT_PARALLEL", "need parallel paths in the given quotient");
      return NULL;
    }
  } else {
    x = mk_quot(k, a[0], a[1]);
    y = mk_quot(k, a[0], a[2]);
    if (!x || !y) return NULL;
    if (!same_cube(k, x, y)) {
      KFAIL(k, "QUOT_RELATION", "the two sources lie in different classes");
      return NULL;
    }
  }
  return constant_path(k, x, y);
}

/* For each raw point x supply a fiber D(x), a bijection into the
   common fiber F([x]), and a value of D(x). Transport to F before
   comparing any two results. Store only values that have descended. */
int check_descent(Kernel *k, Static *s, const Term *type, const Term *body) {
  const Term *a[2], *row[3], **fibers, **points;
  const Code *q = fixed_code(k, type);
  const Cube **values;
  const Grid **family;
  unsigned n, m, i;
  Descent *d;
  if (!q) return 0;
  if (q->tag != SET_QUOT) return KFAIL(k, "QUOT_TYPE", "expected a set quotient");
  if (k->axes || !args(body, "descend", 2, a))
    return KFAIL(k, "QUOT_SECTION", "give a closed motive and point sections");
  if (!items(k, a[0], "fibers", &m, &fibers) || !items(k, a[1], "points", &n, &points))
    return 0;
  if (m != q->size || n != q->base->size)
    return KFAIL(k, "QUOT_SECTION", "missing fibers or point cases");
  d = kalloc(k, sizeof *d);
  family = kalloc(k, (m + 1) * sizeof *family);
  values = kalloc(k, (n + 1) * sizeof *values);
  if (!d || !family || !values) return 0;
  d->quot = q;
  d->section = kalloc(k, (m + 1) * sizeof *d->section);
  if (!d->section) return 0;
  for (i = 0; i < m; ++i) {
    family[i] = small(k, fibers[i]);
    if (!family[i]) return 0;
  }
  for (i = 0; i < n; ++i) {
    const CType *ty;
    const Cube *e;
    if (!args(points[i], "over", 3, row))
      return KFAIL(k, "QUOT_SECTION", "point %u needs a fiber, equivalence and value", i);
    ty = equivalence(k, small(k, row[0]), family[q->classes[i]]);
    if (!ty) return 0;
    e = check_cube(k, row[1], ty);
    if (!e) return 0;
    values[i] = map_equiv(k, e, row[2], 0);
    if (!values[i]) return 0;
  }
  for (i = 0; i < m; ++i) d->section[i] = values[q->reps[i]];
  /* Every relation factors through the chosen representative. In a
     small set the lifted path and every parallel-path image are unique. */
  for (i = 0; i < n; ++i) {
    const Cube *target = d->section[q->classes[i]], *lift;
    if (!same_cube(k, values[i], target))
      return KFAIL(k, "QUOT_COHERENCE", "point %u disagrees after transport", i);
    lift = constant_path(k, values[i], target);
    if (!lift || !constant_path(k, lift, lift)) return 0;
  }
  s->kind = STATIC_DESCENT;
  s->descent = d;
  return 1;
}

const Cube *elim_quot(Kernel *k, const Term **a, int motive) {
  const Static *s = lookup(k, a[0]);
  const Descent *d;
  const Cube *x, *v;
  if (!s || s->kind != STATIC_DESCENT) {
    KFAIL(k, "QUOT_SECTION", "expected a checked section");
    return NULL;
  }
  d = s->descent;
  x = check_cube(k, a[1], element(k, constant(k, object(d->quot))));
  if (!x) return NULL;
  v = d->section[x->data->points[0].value];
  v = pull_cube(k, v, reindex(k, 0, NULL));
  if (!v || !motive) return v;
  return cube(k, &universe, v->type->family);
}

const Cube *trunc_type(Kernel *k, const Term *source, const Term *intro) {
  const Code *base = fixed_code(k, source), *hidden;
  if (!base) return NULL;
  hidden = intern(k, (Code){.tag = SET_TRUNC, .base = base,
                            .size = base->tag == SET_NAT || base->size != 0});
  if (!hidden) return NULL;
  if (!intro) return cube(k, &universe, constant(k, object(hidden)));
  if (!check_cube(k, intro, element(k, constant(k, object(base))))) return NULL;
  return scalar(k, hidden, 0);
}

static const Code *hidden_type(Kernel *k, const Cube *v) {
  if (!v) return NULL;
  if (v->type->tag == C_DATA) {
    const Code *c = v->type->family->points[0].code;
    if (c->tag == SET_TRUNC && same_grid(k, v->type->family, constant(k, object(c)))) return c;
  }
  KFAIL(k, "TRUNC_TYPE", "expected a local propositional truncation");
  return NULL;
}

const Cube *squash(Kernel *k, const Term *x, const Term *y) {
  const Cube *v = check_cube(k, x, NULL);
  if (!hidden_type(k, v)) return NULL;
  return constant_path(k, v, check_cube(k, y, v->type));
}

const Cube *trunc_elim(Kernel *k, const Term *target, const Term *cases, const Term *x) {
  const Code *c = hidden_type(k, check_cube(k, x, NULL)), *dst;
  const Term **rows;
  const CType *ty;
  const Cube *first = NULL;
  unsigned i, n;
  if (!c) return NULL;
  dst = fixed_code(k, target);
  if (!dst) return NULL;
  if (dst->tag == SET_NAT || dst->size > 1) {
    KFAIL(k, "TRUNC_PROP", "a hidden witness can only be eliminated into a proposition");
    return NULL;
  }
  if (!items(k, cases, "cases", &n, &rows)) return NULL;
  if (!n || c->base->tag == SET_NAT || n != c->base->size) {
    KFAIL(k, "TRUNC_CASES", "give one case per source value within the table bound");
    return NULL;
  }
  ty = element(k, constant(k, object(dst)));
  for (i = 0; i < n; ++i) {
    const Cube *v = check_cube(k, rows[i], ty);
    if (!v || (first && !same_cube(k, first, v))) return NULL;
    first = v;
  }
  return first;
}
