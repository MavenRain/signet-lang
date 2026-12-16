#include "kernel/finite.h"

int finite_sort(Kernel *k, const Code *c) {
  if (!c) return 0;
  return (c->tag != SET_NAT && c->size <= FINITE_MAX)
    || KFAIL(k, "FINITE_LIMIT", "this presentation needs at most %u codes per sort", FINITE_MAX);
}

const Code *value_code(Kernel *k, const Cube *v) {
  if (!v) return NULL;
  if (v->type->tag == C_DATA) return fixed_grid(k, v->type->family);
  KFAIL(k, "CUBE_TYPE", "expected data of a fixed sort");
  return NULL;
}

const Cube *at_code(Kernel *k, const Code *code, const Term *t) {
  const CType *ty;
  if (!code) return NULL;
  ty = element(k, constant(k, object(code)));
  return ty ? check_cube(k, t, ty) : NULL;
}

unsigned rank_of(const Cube *v) {
  return (unsigned)v->data->points[0].value;
}

/* A code is a constructor rank, not an arbitrary asserted equality.
   Invert each rank to a cell of reachable argument ranks. The inverse
   check is also the observation test for that cell. */
static int representative(Kernel *k, const Code *c, unsigned x) {
  switch (c->tag) {
  case SET_REPLY:
  case SET_PATH_REPLY:
  case SET_TARGET:
  case SET_FLAG:
  case SET_INDEX:
    return x < c->size;
  case SET_TRUNC:
    return !x && (c->base->size || c->base->tag == SET_NAT);
  case SET_QUOT:
    return c->reps[x] < c->base->size && c->classes[c->reps[x]] == x;
  case SET_PROD: {
    unsigned b = (unsigned)c->other->size;
    return b && x / b < c->base->size && (x / b) * b + x % b == x;
  }
  case SET_OPTION:
  case SET_SUM:
    return x < c->base->size || x - c->base->size < c->other->size;
  case SET_LIST: {
    unsigned xs[GRADE_MAX], n = unpack_list(c, x, xs);
    return n <= c->grade && pack_list(c, n, xs) == x;
  }
  case SET_CO:
    return co_representative(c, x);
  case SET_CELL:
    return cell_witness(c, x);
  case SET_HIST:
    return history_witness(c, x);
  case SET_TABLE:
  case SET_SECTION:
  case SET_SIGMA:
    return table_representative(c, x);
  case SET_FIELD:
  case SET_FIELD_REPLY:
  case SET_NAT:
    break;
  }
  return KFAIL(k, "PRESENT_FORM", "missing finite presentation");
}

static int audit(Kernel *k, const Code *c, unsigned bound) {
  unsigned x;
  if (!finite_sort(k, c)) return 0;
  if (c->size > bound)
    return KFAIL(k, "PRESENT_BOUND", "the reachable image exceeds %u codes", bound);
  if (!charge(k, c->size + 1)) return 0;
  for (x = 0; x < c->size; ++x)
    if (!representative(k, c, x))
      return KFAIL(k, "PRESENT_REP", "code %u has no verified representative", x);
  return 1;
}

const Code *admit_code(Kernel *k, Code code) {
  return audit(k, &code, FINITE_MAX) ? intern(k, code) : NULL;
}

const Presentation *presentation(Kernel *k, const Term *t) {
  const Static *s = lookup(k, t);
  const Term *a[2];
  Presentation *p;
  if (s && s->kind == STATIC_PRESENTATION) {
    const Presentation *v = s->presentation;
    return audit(k, v->sort, v->bound) ? v : NULL;
  }
  if (!args(t, "present", 2, a) || a[1]->kind != TERM_NAT || a[1]->nat > FINITE_MAX) {
    KFAIL(k, "PRESENT_FORM", "give a finite signature and a checked image bound");
    return NULL;
  }
  p = kalloc(k, sizeof *p);
  if (!p) return NULL;
  p->sort = fixed_code(k, a[0]);
  p->bound = (unsigned)a[1]->nat;
  return audit(k, p->sort, p->bound) ? p : NULL;
}

int finite_form(const Term *t) {
  const Term *h = head(t);
  return named(h, "Carrier") || named(h, "Prod") || named(h, "Sum") || named(h, "Option")
      || named(h, "List") || named(h, "BoundedList") || named(h, "Cofree")
      || named(h, "Duplicated") || named(h, "Table") || named(h, "Section")
      || named(h, "fiberAt") || t->kind == TERM_SIGMA || named(h, "CellSort")
      || named(h, "Hist");
}

unsigned unpack_list(const Code *c, unsigned x, unsigned *out) {
  unsigned n = 0, a = (unsigned)c->base->size;
  while (x) {
    if (!a || n >= c->grade) return GRADE_MAX + 1;
    --x;
    out[n++] = x % a;
    x /= a;
  }
  return n;
}

unsigned pack_list(const Code *c, unsigned n, const unsigned *xs) {
  unsigned x = 0;
  while (n) x = 1 + xs[--n] + (unsigned)c->base->size * x;
  return x;
}

const Code *list_code(Kernel *k, const Code *base, uint64_t grade) {
  Code c = {.tag = SET_LIST, .base = base, .size = 1};
  if (!finite_sort(k, base)) return NULL;
  if (grade > GRADE_MAX) {
    KFAIL(k, "LIST_GRADE", "list grade exceeds %u", GRADE_MAX);
    return NULL;
  }
  for (; c.grade < grade; ++c.grade) {
    c.size = 1 + base->size * c.size;
    if (!finite_sort(k, &c)) return NULL;
  }
  return audit(k, &c, FINITE_MAX) ? intern(k, c) : NULL;
}

static const Code *product(Kernel *k, const Code *a, const Code *b) {
  Code c = {.tag = SET_PROD, .base = a, .other = b};
  if (!finite_sort(k, a) || !finite_sort(k, b)) return NULL;
  c.size = a->size * b->size;
  return audit(k, &c, FINITE_MAX) ? intern(k, c) : NULL;
}

/* A joint judgment on fixed observations can compare both components
   without constructing a table of all possible input tuples. */
const CType *product_type(Kernel *k, const Term *x, const Term *y) {
  const CType *left = read_type(k, x), *right;
  const Code *a = NULL, *b = NULL, *pair;
  if (!left) return NULL;
  right = read_type(k, y);
  if (!right) return NULL;
  if (left->tag == C_DATA) a = fixed_grid(k, left->family);
  if (right->tag == C_DATA) b = fixed_grid(k, right->family);
  if ((!a && left->tag != C_OBSERVATION && left->tag != C_BLOCK)
      || (!b && right->tag != C_OBSERVATION && right->tag != C_BLOCK)) {
    KFAIL(k, "CUBE_LEVEL", "a product needs two fixed data sorts");
    return NULL;
  }
  if (!a || !b || a->tag == SET_NAT || b->tag == SET_NAT ||
      a->size > FINITE_MAX || b->size > FINITE_MAX || a->size * b->size > FINITE_MAX)
    return observation(k, left, right);
  pair = product(k, a, b);
  return pair ? element(k, constant(k, object(pair))) : NULL;
}

const Code *form_code(Kernel *k, const Term *t) {
  const Term *a[2];
  if (named(head(t), "CellSort")) return cell_sort(k, t);
  if (named(head(t), "Hist")) return history_sort(k, t);
  if (named(head(t), "Cofree") || named(head(t), "Duplicated")) return co_form(k, t);
  if (named(head(t), "Table") || named(head(t), "Section") || named(head(t), "fiberAt")
      || t->kind == TERM_SIGMA)
    return table_form(k, t);
  if (named(head(t), "List")) {
    KFAIL(k, "LIST_UNBOUNDED", "give a list grade or a finite quotient");
    return NULL;
  }
  if (args(t, "BoundedList", 2, a) && a[1]->kind == TERM_NAT)
    return list_code(k, fixed_code(k, a[0]), a[1]->nat);
  if (args(t, "Carrier", 1, a)) {
    const Presentation *p = presentation(k, a[0]);
    return p ? p->sort : NULL;
  }
  if (args(t, "Prod", 2, a)) {
    const Code *left = fixed_code(k, a[0]);
    if (!finite_sort(k, left)) return NULL;
    return product(k, left, fixed_code(k, a[1]));
  }
  if (args(t, "Sum", 2, a) || args(t, "Option", 1, a)) {
    int opt = named(head(t), "Option");
    Code c = {.tag = opt ? SET_OPTION : SET_SUM};
    c.base = opt ? index_code(k, 1) : fixed_code(k, a[0]);
    if (!finite_sort(k, c.base)) return NULL;
    c.other = fixed_code(k, a[opt ? 0 : 1]);
    if (!finite_sort(k, c.other)) return NULL;
    c.size = c.base->size + c.other->size;
    return audit(k, &c, FINITE_MAX) ? intern(k, c) : NULL;
  }
  KFAIL(k, "PRESENT_FORM", "incomplete finite signature");
  return NULL;
}

static const Code *required(Kernel *k, const CType *ty, SetTag tag) {
  const Code *c = ty && ty->tag == C_DATA ? fixed_grid(k, ty->family) : NULL;
  if (c && c->tag == tag) return c;
  KFAIL(k, "CUBE_TYPE", "constructor needs its expected finite type");
  return NULL;
}

static const Cube *inject(Kernel *k, const Code *s, int right, const Term *arg) {
  const Cube *v;
  if (!s || s->tag != SET_SUM) {
    KFAIL(k, "CUBE_TYPE", "injection needs a sum");
    return NULL;
  }
  v = at_code(k, right ? s->other : s->base, arg);
  return v ? scalar(k, s, rank_of(v) + (right ? s->base->size : 0)) : NULL;
}

static int cases(Kernel *k, const Term *t, unsigned size, unsigned chosen,
                 const CType **target, const Cube **result) {
  const Term **a;
  unsigned n, i;
  if (!items(k, t, "cases", &n, &a)) return 0;
  if (n != size) return KFAIL(k, "CASE_TOTAL", "expected %u cases, got %u", size, n);
  for (i = 0; i < n; ++i) {
    const Cube *v = check_cube(k, a[i], *target);
    if (!v) return 0;
    if (!*target) *target = v->type;
    if (i == chosen) *result = v;
  }
  return 1;
}

static const Cube *list_intro(Kernel *k, const Term *t, const CType *expected) {
  const Code *c = required(k, expected, SET_LIST);
  const Term **rows, *a[2];
  unsigned n, i, xs[GRADE_MAX];
  if (!c) return NULL;
  if (named(t, "nil")) return scalar(k, c, 0);
  if (args(t, "cons", 2, a)) {
    const Cube *x, *tail;
    if (!c->grade) {
      KFAIL(k, "LIST_GRADE", "cons needs a positive grade");
      return NULL;
    }
    x = at_code(k, c->base, a[0]);
    if (!x) return NULL;
    tail = at_code(k, list_code(k, c->base, c->grade - 1), a[1]);
    return tail ? scalar(k, c, 1 + rank_of(x) + c->base->size * rank_of(tail)) : NULL;
  }
  if (!items(k, t, "list", &n, &rows)) return NULL;
  if (n > c->grade) {
    KFAIL(k, "LIST_GRADE", "%u elements exceed the declared grade", n);
    return NULL;
  }
  for (i = 0; i < n; ++i) {
    const Cube *x = at_code(k, c->base, rows[i]);
    if (!x) return NULL;
    xs[i] = rank_of(x);
  }
  return scalar(k, c, pack_list(c, n, xs));
}

int read_table(Kernel *k, const Term *t, unsigned size, const Code *dst, unsigned *out) {
  const Term **a;
  unsigned n, i;
  if (!finite_sort(k, dst) || !items(k, t, "cases", &n, &a)) return 0;
  if (n != size || n > FINITE_MAX)
    return KFAIL(k, "CASE_TOTAL", "expected %u cases, got %u", size, n);
  for (i = 0; i < n; ++i) {
    const Cube *v = at_code(k, dst, a[i]);
    if (!v) return 0;
    out[i] = rank_of(v);
  }
  return 1;
}

int observed_table(Kernel *k, const Term *t, const Code *src, const Code *dst, unsigned *out) {
  const Term *a[1];
  unsigned rows[FINITE_MAX], i;
  if (!finite_sort(k, src)) return 0;
  if (!args(t, "onPoints", 1, a)) return read_table(k, t, (unsigned)src->size, dst, out);
  if (src->tag != SET_QUOT)
    return KFAIL(k, "OBS_FACTOR", "point observations need a local quotient");
  if (!read_table(k, a[0], (unsigned)src->base->size, dst, rows)) return 0;
  for (i = 0; i < src->size; ++i) out[i] = rows[src->reps[i]];
  for (i = 0; i < src->base->size; ++i)
    if (rows[i] != out[src->classes[i]])
      return KFAIL(k, "OBS_FACTOR", "the observation at point %u differs on its class", i);
  return 1;
}

static const Cube *filter_by(Kernel *k, const Term *f, const Term *input) {
  const Cube *x = check_cube(k, input, NULL);
  const Code *c = value_code(k, x);
  unsigned table[FINITE_MAX], xs[GRADE_MAX], m = 0, i, n;
  if (!c || (c->tag != SET_LIST && c->tag != SET_OPTION)) {
    KFAIL(k, "FILTER_SORT", "filter needs a bounded list or an option");
    return NULL;
  }
  if (!observed_table(k, f, c->tag == SET_LIST ? c->base : c->other, &flag_code, table))
    return NULL;
  if (c->tag == SET_OPTION) {
    i = rank_of(x);
    return i && !table[i - 1] ? scalar(k, c, 0) : x;
  }
  n = unpack_list(c, rank_of(x), xs);
  if (!charge(k, c->grade)) return NULL;
  for (i = 0; i < n; ++i)
    if (table[xs[i]]) xs[m++] = xs[i];
  return scalar(k, c, pack_list(c, m, xs));
}

static const Cube *list_monad(Kernel *k, const Term *t, const Code *dst) {
  const Term *a[2], *g[2], *table;
  const Cube *x;
  const Code *src, *row;
  unsigned xs[GRADE_MAX], ys[GRADE_MAX], codes[FINITE_MAX], i, n, m = 0;
  int mapping = named(head(t), "map");
  if (args(t, "pure", 1, a)) {
    if (!dst->grade) goto small;
    x = at_code(k, dst->base, a[0]);
    return x ? scalar(k, dst, 1 + rank_of(x)) : NULL;
  }
  if (!args(t, mapping ? "map" : "bind", 2, a)) goto small;
  x = check_cube(k, a[1], NULL);
  src = value_code(k, x);
  if (!src || src->tag != SET_LIST) {
    KFAIL(k, "MONAD_SORT", "expected a bounded list input");
    return NULL;
  }
  if (mapping) {
    if (src->grade > dst->grade) goto small;
    table = a[0];
    row = dst->base;
  } else {
    if (!args(a[0], "graded", 2, g) || g[0]->kind != TERM_NAT ||
        g[0]->nat > GRADE_MAX || src->grade * g[0]->nat > dst->grade) goto small;
    table = g[1];
    row = list_code(k, dst->base, g[0]->nat);
  }
  if (!read_table(k, table, (unsigned)src->base->size, row, codes)) return NULL;
  n = unpack_list(src, rank_of(x), xs);
  if (n > src->grade) goto small;
  for (i = 0; i < n; ++i) {
    if (mapping) ys[m++] = codes[xs[i]];
    else m += unpack_list(row, codes[xs[i]], ys + m);
    if (m > dst->grade) goto small;
  }
  return scalar(k, dst, pack_list(dst, m, ys));
small:
  KFAIL(k, "LIST_GRADE", "give a row grade and enough room for the full output bound");
  return NULL;
}

static const Cube *monad(Kernel *k, const Term *t, const CType *expected) {
  const Term *a[2];
  const Cube *x, *active = NULL;
  const Code *src, *dst = expected && expected->tag == C_DATA
    ? fixed_grid(k, expected->family) : NULL;
  const CType *result;
  unsigned off, input;
  int mapping = named(head(t), "map");
  if (dst && dst->tag == SET_LIST) return list_monad(k, t, dst);
  if (!dst || (dst->tag != SET_OPTION && dst->tag != SET_SUM)) {
    KFAIL(k, "MONAD_SORT", "give a result type for this monad");
    return NULL;
  }
  off = (unsigned)dst->base->size;
  if (args(t, "pure", 1, a)) {
    x = at_code(k, dst->other, a[0]);
    return x ? scalar(k, dst, off + rank_of(x)) : NULL;
  }
  if (!args(t, mapping ? "map" : "bind", 2, a)) {
    KFAIL(k, "MONAD_SORT", "expected a table and an input");
    return NULL;
  }
  x = check_cube(k, a[1], NULL);
  src = value_code(k, x);
  if (!src || src->tag != dst->tag || src->base != dst->base) {
    KFAIL(k, "MONAD_SORT", "preserve the constructor and the error type");
    return NULL;
  }
  result = mapping ? element(k, constant(k, object(dst->other))) : expected;
  input = rank_of(x);
  if (!result || !cases(k, a[0], (unsigned)src->other->size,
                         input < off ? UINT32_MAX : input - off, &result, &active)) return NULL;
  if (input < off) return scalar(k, dst, input);
  return mapping ? scalar(k, dst, off + rank_of(active)) : active;
}

static const Cube *fold(Kernel *k, const Term *t, const CType *expected) {
  const Term *a[3];
  const Code *src, *dst;
  const Cube *x, *z;
  unsigned ys[GRADE_MAX], step[FINITE_MAX], i, n, acc;
  int list = named(head(t), "foldList");
  if (!args(t, list ? "foldList" : "foldIndex", 3, a)) goto bad;
  x = check_cube(k, a[2], NULL);
  src = value_code(k, x);
  if (!src || src->tag != (list ? SET_LIST : SET_INDEX)) goto bad;
  if (!finite_sort(k, src)) return NULL;
  z = check_cube(k, a[0], expected);
  dst = value_code(k, z);
  if (!finite_sort(k, dst)) return NULL;
  if (!read_table(k, a[1], (unsigned)(dst->size * (list ? src->base->size : 1)),
                  dst, step)) return NULL;
  acc = rank_of(z);
  n = list ? unpack_list(src, rank_of(x), ys) : rank_of(x);
  if (list && n > src->grade) goto bad;
  if (!charge(k, list ? src->grade : src->size)) return NULL;
  for (i = n; i; --i)
    acc = step[(list ? ys[i - 1] * (unsigned)dst->size : 0) + acc];
  return scalar(k, dst, acc);
bad:
  KFAIL(k, "FOLD_SORT", "fold needs a bounded index or list and a total step");
  return NULL;
}

const Cube *finite_term(Kernel *k, const Term *t, const CType *expected) {
  const Term *a[3];
  const Term *h = head(t);
  if (co_term(h)) return cocell(k, t, expected);
  if (history_form(h)) return history_term(k, t);
  if (named(h, "construct") || named(h, "observeCell") || named(h, "foldCell"))
    return cell_term(k, t);
  if (named(h, "table") || named(h, "appTable") || named(h, "mkSection")
      || named(h, "reindexSection") || named(h, "pack") || named(h, "witness")
      || named(h, "payload") || t->kind == TERM_LAM)
    return table_term(k, t, expected);
  if (args(t, "filterBy", 2, a)) return filter_by(k, a[0], a[1]);
  if (named(h, "foldList") || named(h, "foldIndex") || named(h, "foldTree"))
    return fold(k, t, expected);
  if (named(h, "pure") || named(h, "map") || named(h, "bind")) return monad(k, t, expected);
  if (named(h, "list") || named(h, "cons") || named(h, "nil")) return list_intro(k, t, expected);
  if (args(t, "headOf", 1, a) || args(t, "tailOf", 1, a) || args(t, "lengthOf", 1, a)) {
    const Cube *v = check_cube(k, a[0], NULL);
    const Code *c = value_code(k, v);
    unsigned xs[GRADE_MAX], n;
    if (!c || c->tag != SET_LIST) {
      KFAIL(k, "CUBE_TYPE", "expected a bounded list");
      return NULL;
    }
    n = unpack_list(c, rank_of(v), xs);
    if (named(h, "lengthOf")) return scalar(k, &nat_code, n);
    if (!n) {
      KFAIL(k, "BAD_INDEX", "nil has no head or tail");
      return NULL;
    }
    if (named(h, "headOf")) return scalar(k, c->base, xs[0]);
    return scalar(k, list_code(k, c->base, c->grade - 1), pack_list(c, n - 1, xs + 1));
  }
  if (named(head(t), "none") || args(t, "some", 1, a)) {
    const Code *s = required(k, expected, SET_OPTION);
    const Cube *v;
    if (!s) return NULL;
    if (named(t, "none")) return scalar(k, s, 0);
    if (named(head(t), "none")) {
      KFAIL(k, "CASE_PAYLOAD", "none has no payload");
      return NULL;
    }
    v = at_code(k, s->other, a[0]);
    return v ? scalar(k, s, rank_of(v) + 1) : NULL;
  }
  if (args(t, "caseOption", 3, a)) {
    const Cube *x = check_cube(k, a[0], NULL), *result;
    const Code *s = value_code(k, x);
    if (!s || s->tag != SET_OPTION) {
      KFAIL(k, "CUBE_TYPE", "caseOption needs an option");
      return NULL;
    }
    result = check_cube(k, a[1], expected);
    if (!result) return NULL;
    expected = result->type;
    if (!cases(k, a[2], (unsigned)s->other->size, rank_of(x) ? rank_of(x) - 1 : UINT32_MAX,
               &expected, &result)) return NULL;
    return result;
  }
  if (args(t, "inl", 1, a) || args(t, "inr", 1, a))
    return inject(k, required(k, expected, SET_SUM), named(head(t), "inr"), a[0]);
  if (args(t, "inject", 3, a)) {
    if (a[1]->kind != TERM_NAT || a[1]->nat > 1) {
      KFAIL(k, "BAD_TAG", "a sum tag must be zero or one");
      return NULL;
    }
    return inject(k, fixed_code(k, a[0]), (int)a[1]->nat, a[2]);
  }
  if (args(t, "sumTag", 1, a) || args(t, "caseSum", 3, a)) {
    const Cube *x = check_cube(k, a[0], NULL), *result = NULL;
    const Code *s = value_code(k, x);
    unsigned code, cut;
    if (!s || s->tag != SET_SUM) {
      KFAIL(k, "CUBE_TYPE", "expected a sum");
      return NULL;
    }
    code = rank_of(x);
    cut = (unsigned)s->base->size;
    if (named(head(t), "sumTag")) return scalar(k, &flag_code, code >= cut);
    if (!cases(k, a[1], cut, code, &expected, &result) ||
        !cases(k, a[2], (unsigned)s->other->size, code >= cut ? code - cut : UINT32_MAX,
               &expected, &result)) return NULL;
    return result;
  }
  if (finite_form(t)) {
    const Code *code = form_code(k, t);
    return code ? cube(k, &universe, constant(k, object(code))) : NULL;
  }
  if (args(t, "cardinal", 1, a)) {
    const Presentation *p = presentation(k, a[0]);
    return p ? scalar(k, &nat_code, p->sort->size) : NULL;
  }
  if (args(t, "pair", 2, a)) {
    const Code *prod = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
    const Cube *x, *y;
    if (expected && expected->tag == C_OBSERVATION) {
      Point *parts = kalloc(k, 2 * sizeof *parts);
      if (!parts) return NULL;
      x = check_cube(k, a[0], expected->part[0]);
      y = check_cube(k, a[1], expected->part[1]);
      if (!x || !y) return NULL;
      parts[0] = x->data->points[0];
      parts[1] = y->data->points[0];
      return cube(k, expected, constant(k, (Point){.parts = parts}));
    }
    if (prod && prod->tag == SET_PROD) {
      x = at_code(k, prod->base, a[0]);
      y = at_code(k, prod->other, a[1]);
    } else {
      x = check_cube(k, a[0], NULL);
      y = check_cube(k, a[1], NULL);
      prod = product(k, value_code(k, x), value_code(k, y));
    }
    if (!x || !y || !prod) return NULL;
    return scalar(k, prod, rank_of(x) * prod->other->size + rank_of(y));
  }
  if (args(t, "first", 1, a) || args(t, "second", 1, a)) {
    const Cube *v = check_cube(k, a[0], NULL);
    if (v && v->type->tag == C_OBSERVATION) {
      unsigned i = named(head(t), "second");
      return cube(k, v->type->part[i], constant(k, v->data->points[0].parts[i]));
    }
    const Code *p = value_code(k, v);
    if (!p) return NULL;
    if (p->tag != SET_PROD || !p->other->size) {
      KFAIL(k, "CUBE_TYPE", "projection needs a pair");
      return NULL;
    }
    return named(head(t), "first") ? scalar(k, p->base, rank_of(v) / p->other->size)
                                   : scalar(k, p->other, rank_of(v) % p->other->size);
  }
  return word_term(k, t);
}
