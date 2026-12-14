#include "kernel/finite.h"

/* Slots are in increasing order of the domain ranks. */
static const Code *slot(const Code *c, unsigned i) {
  return c->fibers ? c->fibers[i] : c->other;
}

static unsigned encode(const Code *c, const unsigned *digits) {
  unsigned i = (unsigned)c->base->size, n = 0;
  while (i) {
    --i;
    n = digits[i] + (unsigned)slot(c, i)->size * n;
  }
  return n;
}

int table_representative(const Code *c, unsigned x) {
  unsigned i, n = x, digits[FINITE_MAX];
  if (c->tag == SET_SIGMA) {
    unsigned offset = 0;
    for (i = 0; i < c->base->size; ++i) {
      unsigned size = (unsigned)slot(c, i)->size;
      if (n < size) return offset + n == x;
      n -= size;
      offset += size;
    }
    return 0;
  }
  for (i = 0; i < c->base->size; ++i) {
    unsigned b = (unsigned)slot(c, i)->size;
    if (!b) return 0;
    digits[i] = n % b;
    n /= b;
  }
  return !n && encode(c, digits) == x;
}

static const Code *sigma(Kernel *k, const Term *t) {
  Code c = {.tag = SET_SIGMA};
  Local x = {.prev = k->locals, .name = t->name};
  const Code **fibers;
  x.sort = c.base = fixed_code(k, t->left);
  if (!finite_sort(k, c.base) || !binder_ok(k, x.name)) return NULL;
  if (!c.base->size) {
    KFAIL(k, "BINDER_EMPTY", "use an explicit family on the empty domain");
    return NULL;
  }
  fibers = kalloc(k, c.base->size * sizeof *fibers);
  if (!fibers) return NULL;
  for (x.rank = 0; x.rank < c.base->size; ++x.rank) {
    k->locals = &x;
    fibers[x.rank] = fixed_code(k, t->right);
    k->locals = x.prev;
    if (!finite_sort(k, fibers[x.rank])) return NULL;
    c.size += fibers[x.rank]->size;
    if (!finite_sort(k, &c)) return NULL;
  }
  c.fibers = fibers;
  if (!charge(k, (c.size + 1) * c.base->size)) return NULL;
  return admit_code(k, c);
}

static const Code *finish(Kernel *k, Code c) {
  unsigned i;
  c.size = 1;
  for (i = 0; i < c.base->size; ++i)
    if (!slot(&c, i)->size) c.size = 0;
  for (i = 0; i < c.base->size; ++i) {
    c.size *= slot(&c, i)->size;
    if (!finite_sort(k, &c)) return NULL;
  }
  if (!charge(k, (c.size + 1) * c.base->size)) return NULL;
  return admit_code(k, c);
}

const Code *table_form(Kernel *k, const Term *t) {
  const Term *a[2], **family;
  Code c = {.tag = SET_TABLE};
  const Code **fibers;
  unsigned i, n;
  if (t->kind == TERM_SIGMA) return sigma(k, t);
  if (args(t, "fiberAt", 2, a)) {
    const Code *s = fixed_code(k, a[0]);
    const Cube *x;
    if (!s || (s->tag != SET_SECTION && s->tag != SET_SIGMA)) goto bad;
    x = at_code(k, s->base, a[1]);
    return x ? slot(s, rank_of(x)) : NULL;
  }
  if (!args(t, "Table", 2, a) && !args(t, "Section", 2, a)) goto bad;
  c.base = fixed_code(k, a[0]);
  if (!finite_sort(k, c.base)) return NULL;
  if (named(head(t), "Table")) {
    c.other = fixed_code(k, a[1]);
    return finite_sort(k, c.other) ? finish(k, c) : NULL;
  }
  if (!items(k, a[1], "fibers", &n, &family)) return NULL;
  if (n != c.base->size) {
    KFAIL(k, "FIBER_COUNT", "expected one fiber for each of %u indices", (unsigned)c.base->size);
    return NULL;
  }
  fibers = kalloc(k, (n + 1) * sizeof *fibers);
  if (!fibers) return NULL;
  for (i = 0; i < n; ++i) {
    fibers[i] = fixed_code(k, family[i]);
    if (!finite_sort(k, fibers[i])) return NULL;
  }
  c.tag = SET_SECTION;
  c.fibers = fibers;
  return finish(k, c);
bad:
  KFAIL(k, "TABLE_FORM", "give a domain and a complete family");
  return NULL;
}

static unsigned digit(const Code *c, unsigned n, unsigned index) {
  unsigned i;
  for (i = 0; i < index; ++i) n /= (unsigned)slot(c, i)->size;
  return n % (unsigned)slot(c, index)->size;
}

static int section(Kernel *k, const Code *c, const Term *t, unsigned *digits) {
  const Static *s = lookup(k, t);
  const Term **rows;
  unsigned i, n;
  if (s && s->kind == STATIC_DESCENT) {
    const Descent *d = s->descent;
    if (d->quot != c->base) return KFAIL(k, "FIBER_DOMAIN", "different quotient domain");
    for (i = 0; i < c->base->size; ++i) {
      const CType *ty = d->section[i]->type;
      if (ty->tag != C_DATA || ty->family->count != 1
          || ty->family->points[0].code != slot(c, i))
        return KFAIL(k, "FIBER_DOMAIN", "wrong transported fiber at %u", i);
      digits[i] = rank_of(d->section[i]);
    }
    return 1;
  }
  if (!items(k, t, "cases", &n, &rows)) return 0;
  if (n != c->base->size) return KFAIL(k, "CASE_TOTAL", "expected one term in each fiber");
  for (i = 0; i < n; ++i) {
    const Cube *v = at_code(k, slot(c, i), rows[i]);
    if (!v) return 0;
    digits[i] = rank_of(v);
  }
  return 1;
}

static const Cube *reindex_section(Kernel *k, const Term **a) {
  const Cube *f = check_cube(k, a[0], NULL), *s;
  const Code *fn = value_code(k, f), *src, *dst, **fibers;
  unsigned digits[FINITE_MAX], i;
  if (!fn || fn->tag != SET_TABLE) goto bad;
  s = check_cube(k, a[1], NULL);
  src = value_code(k, s);
  if (!src || src->tag != SET_SECTION || fn->other != src->base) goto bad;
  if (!charge(k, fn->base->size * (src->base->size + fn->base->size + 1))) return NULL;
  fibers = kalloc(k, (fn->base->size + 1) * sizeof *fibers);
  if (!fibers) return NULL;
  for (i = 0; i < fn->base->size; ++i) {
    unsigned index = digit(fn, rank_of(f), i);
    fibers[i] = slot(src, index);
    digits[i] = digit(src, rank_of(s), index);
  }
  dst = finish(k, (Code){.tag = SET_SECTION, .base = fn->base, .fibers = fibers});
  return dst ? scalar(k, dst, encode(dst, digits)) : NULL;
bad:
  KFAIL(k, "FIBER_DOMAIN", "the map must land in the domain of the section");
  return NULL;
}

static int parameter(Kernel *k, const Term *lam, const Code *sort) {
  if (!sort->size)
    return KFAIL(k, "BINDER_EMPTY", "use an explicit empty table for the empty domain");
  if (lam->kind != TERM_LAM || (lam->left && fixed_code(k, lam->left) != sort))
    return KFAIL(k, "BINDER_SORT", "the parameter must have the domain type");
  return binder_ok(k, lam->name);
}

/* A node records the domain at this assignment. Leaves keep the
   checked cube with its type and boundaries, including higher paths. */
typedef struct Instance {
  const Code *sort;
  struct Instance *cases;
  const Cube *result;
} Instance;

typedef struct {
  const char *type[DIM_MAX], *term[DIM_MAX];
} Axes;

static void scope(Kernel *k, const Local *locals, const char **names) {
  k->locals = locals;
  memcpy(k->names, names, k->axes * sizeof *names);
}

/* Keep the two telescopes separate. Renaming a parameter in the proof
   does not put its name in the type, or the name in the type in scope
   in the proof. Each leaf checks a whole cube. */
static int all(Kernel *k, Axes *axes, const Term *ty, const Term *tm,
               const Local *types, const Local *terms, unsigned depth, unsigned budget,
               Instance *node) {
  scope(k, types, axes->type);
  if (ty->kind == TERM_PI && named(ty->left, "I")) {
    unsigned n = k->axes;
    int ok;
    if (!binder_ok(k, ty->name)) return 0;
    scope(k, terms, axes->term);
    if (!push_axis(k, tm)) return 0;
    axes->type[n] = ty->name;
    axes->term[n] = tm->name;
    node->cases = kalloc(k, sizeof *node->cases);
    ok = node->cases && all(k, axes, ty->right, tm->right, types, terms,
                            depth, budget, node->cases);
    --k->axes;
    return ok;
  }
  if (ty->kind == TERM_PI) {
    const Code *a;
    Local x = {.prev = types, .name = ty->name}, y = {.prev = terms};
    unsigned i;
    if (depth >= 32) return KFAIL(k, "ENV_LIMIT", "too many finite parameters");
    if (!binder_ok(k, ty->name)) return 0;
    a = fixed_code(k, ty->left);
    if (!finite_sort(k, a)) return 0;
    scope(k, terms, axes->term);
    if (!parameter(k, tm, a)) return 0;
    if (budget < a->size) return KFAIL(k, "ENV_LIMIT", "too many finite environments");
    node->sort = a;
    node->cases = kalloc(k, a->size * sizeof *node->cases);
    if (!node->cases) return 0;
    x.sort = y.sort = a;
    y.name = tm->name;
    for (i = 0; i < a->size; ++i) {
      x.rank = y.rank = i;
      if (!charge(k, 1) || !all(k, axes, ty->right, tm->right, &x, &y, depth + 1,
                                 budget / (unsigned)a->size, node->cases + i)) return 0;
    }
    return 1;
  } else {
    const CType *p = read_type(k, ty);
    scope(k, terms, axes->term);
    if (!p || p->tag != C_PATH) return KFAIL(k, "BINDER_SORT", "expected a path law");
    node->result = check_cube(k, tm, p);
    return node->result != NULL;
  }
}

int finite_law(Kernel *k, const Term *type, const Term *body, Static *s) {
  Axes axes = {0};
  Instance *root = kalloc(k, sizeof *root);
  int ok = root && all(k, &axes, type, body, NULL, NULL, 0, 65536, root);
  k->locals = NULL;
  if (!ok) return 0;
  s->instances = root;
  while (type->kind == TERM_PI) {
    ++s->arity;
    type = type->right;
  }
  return 1;
}

const Cube *instantiate(Kernel *k, const Term *t, const Static *s) {
  const Instance *node = s->instances;
  const Term *a[32 + DIM_MAX];
  Dim images[DIM_MAX];
  unsigned i, n = 0;
  if (s->arity > 32 + DIM_MAX || !args(t, s->decl->name, s->arity, a)) {
    KFAIL(k, "BINDER_ARITY", "%s needs %u arguments", s->decl->name, s->arity);
    return NULL;
  }
  for (i = 0; i < s->arity; ++i) {
    if (node->sort) {
      const Cube *v = at_code(k, node->sort, a[i]);
      if (!v) return NULL;
      node = node->cases + rank_of(v);
    } else {
      if (!read_dim(k, a[i], images + n)) return NULL;
      ++n;
      node = node->cases;
    }
  }
  return pull_cube(k, node->result, reindex(k, n, images));
}

static const Cube *tabulate(Kernel *k, const Code *c, const Term *t) {
  Local x = {.prev = k->locals, .name = t->name, .sort = c->base};
  unsigned digits[FINITE_MAX];
  if (!parameter(k, t, c->base)) return NULL;
  for (x.rank = 0; x.rank < c->base->size; ++x.rank) {
    const Cube *row;
    k->locals = &x;
    row = at_code(k, slot(c, x.rank), t->right);
    k->locals = x.prev;
    if (!row) return NULL;
    digits[x.rank] = rank_of(row);
  }
  return scalar(k, c, encode(c, digits));
}

const Cube *table_term(Kernel *k, const Term *t, const CType *expected) {
  const Term *a[2];
  const Code *c;
  if (args(t, "pack", 2, a)) {
    const Cube *x, *y;
    unsigned i, offset = 0;
    c = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
    if (!c || c->tag != SET_SIGMA) goto bad;
    x = at_code(k, c->base, a[0]);
    if (!x || !charge(k, c->base->size)) return NULL;
    for (i = 0; i < rank_of(x); ++i) offset += (unsigned)slot(c, i)->size;
    y = at_code(k, slot(c, i), a[1]);
    return y ? scalar(k, c, offset + rank_of(y)) : NULL;
  }
  if (args(t, "witness", 1, a) || args(t, "payload", 1, a)) {
    const Cube *v = check_cube(k, a[0], NULL);
    unsigned i, n;
    c = value_code(k, v);
    if (!c || c->tag != SET_SIGMA || !charge(k, c->base->size)) goto bad;
    n = rank_of(v);
    for (i = 0; i < c->base->size; ++i) {
      const Code *d = slot(c, i);
      if (n < d->size)
        return named(head(t), "witness") ? scalar(k, c->base, i) : scalar(k, d, n);
      n -= (unsigned)d->size;
    }
    goto bad;
  }
  if (args(t, "reindexSection", 2, a)) return reindex_section(k, a);
  if (t->kind == TERM_LAM || args(t, "table", 1, a) || args(t, "mkSection", 1, a)) {
    unsigned digits[FINITE_MAX];
    c = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
    if (!c || (c->tag != SET_TABLE && c->tag != SET_SECTION)) goto bad;
    if (t->kind == TERM_LAM) return tabulate(k, c, t);
    if (named(head(t), "mkSection") != (c->tag == SET_SECTION)) goto bad;
    if (c->tag == SET_SECTION) {
      if (!section(k, c, a[0], digits)) return NULL;
    } else if (!observed_table(k, a[0], c->base, c->other, digits)) return NULL;
    return scalar(k, c, encode(c, digits));
  }
  if (args(t, "appTable", 2, a)) {
    const Cube *f = check_cube(k, a[0], NULL), *x;
    unsigned i;
    c = value_code(k, f);
    if (!c || (c->tag != SET_TABLE && c->tag != SET_SECTION)) goto bad;
    x = at_code(k, c->base, a[1]);
    if (!x || !charge(k, c->base->size)) return NULL;
    i = rank_of(x);
    return scalar(k, slot(c, i), digit(c, rank_of(f), i));
  }
bad:
  KFAIL(k, "TABLE_FORM", "give a table or pair at its admitted type");
  return NULL;
}
