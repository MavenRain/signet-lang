#include "kernel/cube.h"

const CType universe = {.tag = C_UNIVERSE};
const Code nat_code = {.tag = SET_NAT}, flag_code = {.tag = SET_FLAG, .size = 2};

Point object(const Code *c) { return (Point){.code = c, .map = &identity}; }
Point word(uint64_t value) { return (Point){.value = value}; }
Point arrow(const Perm *map) { return (Point){.map = map}; }

const CType *observation(Kernel *k, const CType *a, const CType *b) {
  CType *r;
  if (!a || !b) return NULL;
  r = kalloc(k, sizeof *r);
  if (r) {
    r->tag = C_OBSERVATION;
    r->part[0] = a;
    r->part[1] = b;
  }
  return r;
}

int same_code(const Code *a, const Code *b) {
  return a == b;
}

const Code *index_code(Kernel *k, uint64_t size) {
  return intern(k, (Code){.tag = SET_INDEX, .size = size});
}

const Cube *scalar(Kernel *k, const Code *code, uint64_t x) {
  if (!code) return NULL;
  if (code->tag != SET_NAT && x >= code->size) {
    KFAIL(k, "BAD_INDEX", "value is outside its finite sort");
    return NULL;
  }
  return cube(k, element(k, constant(k, object(code))), constant(k, word(x)));
}

unsigned width(Kernel *k, unsigned axes) {
  unsigned n = 1;
  while (axes--) {
    if (n > GRID_MAX / 3)
      return KFAIL(k, "CUBE_LIMIT", "more than %u points in a diagram", GRID_MAX);
    n *= 3;
  }
  return n;
}

Grid *grid(Kernel *k, unsigned n) {
  Grid *g;
  if (!n || n > GRID_MAX) {
    KFAIL(k, "CUBE_LIMIT", "empty or oversized diagram");
    return NULL;
  }
  if (!charge(k, n)) return NULL;
  g = kalloc(k, sizeof *g);
  if (!g) return NULL;
  g->count = n;
  g->points = kalloc(k, n * sizeof *g->points);
  return g->points ? g : NULL;
}

Grid *constant(Kernel *k, Point p) {
  unsigned i;
  Grid *g = grid(k, width(k, k->axes));
  if (!g) return NULL;
  for (i = 0; i < g->count; ++i) g->points[i] = p;
  return g;
}

Pull *selection(Kernel *k, unsigned size, unsigned old) {
  Pull *p;
  if (!size || !old || size > GRID_MAX || old > GRID_MAX) {
    KFAIL(k, "CUBE_LIMIT", "map exceeds the diagram limit");
    return NULL;
  }
  if (!charge(k, size)) return NULL;
  p = kalloc(k, sizeof *p);
  if (!p) return NULL;
  p->size = size;
  p->old = old;
  p->index = kalloc(k, size * sizeof *p->index);
  return p->index ? p : NULL;
}

Pull *weaken(Kernel *k, unsigned size) {
  Pull *p = selection(k, 3 * size, size);
  unsigned i;
  if (p)
    for (i = 0; i < p->size; ++i) p->index[i] = i % size;
  return p;
}

/* A ternary digit is 0 for free, 1 for i0 and 2 for i1. */
uint64_t assignment(unsigned point) {
  unsigned j;
  uint64_t mask = 0;
  for (j = 0; point && j < DIM_MAX; ++j, point /= 3) {
    unsigned digit = point % 3;
    if (digit) mask |= UINT64_C(1) << (2 * j + 2 - digit);
  }
  return mask;
}

unsigned position(Dim d, uint64_t mask) {
  if (holds(d.pos, mask)) return 2;
  return holds(d.neg, mask) ? 1 : 0;
}

Pull *specialize(Kernel *k, Dim at) {
  unsigned i, n = width(k, k->axes);
  Pull *p = selection(k, n, 3 * n);
  if (!p || !charge(k, n * (1 + at.pos.count + at.neg.count))) return NULL;
  for (i = 0; i < n; ++i)
    p->index[i] = i + n * position(at, assignment(i));
  return p;
}

Pull *restrict_to(Kernel *k, uint64_t mask) {
  unsigned i, n = width(k, k->axes);
  Pull *p = selection(k, n, n);
  if (!p) return NULL;
  for (i = 0; i < n; ++i) {
    unsigned j, v = 0;
    for (j = n / 3; j; j /= 3) {
      unsigned level = 0, a;
      for (a = j; a > 1; a /= 3) ++level;
      a = (mask >> (2 * level)) & 3;
      v = 3 * v + (a ? 3 - a : i / j % 3);
    }
    p->index[i] = v;
  }
  return p;
}

Pull *reindex(Kernel *k, unsigned n, const Dim *images) {
  Pull *p = selection(k, width(k, k->axes), width(k, n));
  unsigned i, j;
  if (!p) return NULL;
  for (j = 0; j < n; ++j)
    if (!charge(k, p->size * (1 + images[j].pos.count + images[j].neg.count))) return NULL;
  for (i = 0; i < p->size; ++i) {
    uint64_t mask = assignment(i);
    unsigned idx = 0;
    for (j = n; j > 0; --j) idx = idx * 3 + position(images[j - 1], mask);
    p->index[i] = idx;
  }
  return p;
}

const CType *element(Kernel *k, const Grid *g) {
  CType *ty;
  if (!g) return NULL;
  ty = kalloc(k, sizeof *ty);
  if (ty) ty->family = g;
  return ty;
}

const Cube *cube(Kernel *k, const CType *ty, const Grid *g) {
  Cube *c;
  if (!ty || !g) return NULL;
  c = kalloc(k, sizeof *c);
  if (c) {
    c->type = ty;
    c->data = g;
  }
  return c;
}

const Grid *pull_grid(Kernel *k, const Grid *g, const Pull *p) {
  Grid *result;
  unsigned i;
  if (!g || !p) return NULL;
  if (g->count % p->old) {
    KFAIL(k, "CUBE_SCOPE", "incorrect diagram domain");
    return NULL;
  }
  result = grid(k, g->count / p->old * p->size);
  if (!result) return NULL;
  for (i = 0; i < result->count; ++i) {
    unsigned j = p->index[i % p->size];
    if (j >= p->old) {
      KFAIL(k, "CUBE_SCOPE", "diagram index outside its source");
      return NULL;
    }
    result->points[i] = g->points[i / p->size * p->old + j];
  }
  return result;
}

const CType *pull_type(Kernel *k, const CType *t, const Pull *p) {
  CType *r;
  if (!t || !p) return NULL;
  if (t->tag == C_UNIVERSE || t->tag == C_BLOCK) return t;
  if (t->tag == C_DATA) return element(k, pull_grid(k, t->family, p));
  if (t->tag == C_EQUIV)
    return equivalence(k, pull_grid(k, t->family, p), pull_grid(k, t->target, p));
  if (t->tag == C_OBSERVATION)
    return observation(k, pull_type(k, t->part[0], p), pull_type(k, t->part[1], p));
  r = kalloc(k, sizeof *r);
  if (!r || !charge(k, 1)) return NULL;
  r->tag = C_PATH;
  r->over = pull_type(k, t->over, p);
  r->end[0] = pull_cube(k, t->end[0], p);
  r->end[1] = pull_cube(k, t->end[1], p);
  return r->over && r->end[0] && r->end[1] ? r : NULL;
}

const Cube *pull_cube(Kernel *k, const Cube *c, const Pull *p) {
  if (!c || !p) return NULL;
  return cube(k, pull_type(k, c->type, p), pull_grid(k, c->data, p));
}

int same_value(Kernel *k, Point a, Point b) {
  if (!charge(k, 1) || a.value != b.value || !same_code(a.code, b.code)
      || !same_perm(a.map, b.map)) return 0;
  if (a.parts == b.parts) return 1;
  return a.parts && b.parts && same_value(k, a.parts[0], b.parts[0])
    && same_value(k, a.parts[1], b.parts[1]);
}

int same_grid(Kernel *k, const Grid *a, const Grid *b) {
  unsigned i;
  if (!a || !b || a->count != b->count || !charge(k, a->count)) return 0;
  for (i = 0; i < a->count; ++i) {
    const Point *p = a->points + i, *q = b->points + i;
    if (!same_code(p->code, q->code) || p->value != q->value) return 0;
    if (p->code) {
      const Perm *left = change(k, p->map, a->points[0].map);
      const Perm *right = change(k, q->map, b->points[0].map);
      if (!left || !right || !same_perm(left, right)) return 0;
    } else if (!same_value(k, *p, *q)) return 0;
  }
  return 1;
}

int same_type(Kernel *k, const CType *a, const CType *b) {
  if (!a || !b || a->tag != b->tag || !charge(k, 1)) return 0;
  if (a == b || a->tag == C_UNIVERSE) return 1;
  if (a->tag == C_BLOCK) return a->shape == b->shape;
  if (a->tag == C_DATA) return same_grid(k, a->family, b->family);
  if (a->tag == C_EQUIV)
    return same_grid(k, a->family, b->family) && same_grid(k, a->target, b->target);
  if (a->tag == C_OBSERVATION)
    return same_type(k, a->part[0], b->part[0]) && same_type(k, a->part[1], b->part[1]);
  return same_type(k, a->over, b->over)
      && same_cube(k, a->end[0], b->end[0])
      && same_cube(k, a->end[1], b->end[1]);
}

int same_cube(Kernel *k, const Cube *a, const Cube *b) {
  return a && b && same_type(k, a->type, b->type) && same_grid(k, a->data, b->data);
}
