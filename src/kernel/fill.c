#include "kernel/cube.h"

typedef struct {
  unsigned n;               /* Width before adding the filling axis. */
  Grid *result;
  unsigned char *covered;
} Box;

static int extend(Kernel *k, const CType *leaf, unsigned i, unsigned start,
                  Point cap, Point *out) {
  const Perm *src;
  *out = cap;
  if (leaf->tag == C_UNIVERSE || leaf->tag == C_OBSERVATION || leaf->tag == C_BLOCK) return 1;
  src = change(k, leaf->family->points[i].map, leaf->family->points[start].map);
  if (!src) return 0;
  if (leaf->tag == C_DATA) {
    out->value = act(src, cap.value);
    return 1;
  }
  if (leaf->tag == C_EQUIV) {
    const Perm *dst = change(k, leaf->target->points[i].map, leaf->target->points[start].map);
    out->map = compose(k, dst, compose(k, cap.map, src->inverse));
    return out->map != NULL;
  }
  return KFAIL(k, "COMP_FAMILY", "missing composition rule");
}

/* Relative to a fixed cap, all applicable prescriptions must agree. */
static int prescribe(Kernel *k, Box *b, unsigned i, const Grid *side, unsigned j) {
  Point *old = b->result->points + i;
  Point next = side->points[j];
  if (next.code) {
    /* A change of coordinates on a side need not fix its chart at
       the cap. Rebase with the arrow from the cap along this side. */
    unsigned stride = 3 * b->n;
    unsigned start = i / stride * stride + b->n + i % b->n;
    unsigned src = j / stride * stride + b->n + j % b->n;
    const Perm *p = change(k, next.map, side->points[src].map);
    next.map = compose(k, p, b->result->points[start].map);
    if (!next.map) return 0;
  }
  if (b->covered[i] && !same_value(k, *old, next))
    return KFAIL(k, "COMP_OVERLAP", "two tube restrictions differ");
  b->covered[i] = 1;
  *old = next;
  return 1;
}

/* Every path layer supplies two more sides. Drop exactly its axis
   when looking up the boundary value, preserving any inner axes. */
static int boundaries(Kernel *k, Box *b, const CType *ty) {
  unsigned stride = 3 * b->n;
  while (ty->tag == C_PATH) {
    unsigned i;
    if (stride > GRID_MAX / 3 || !charge(k, b->result->count))
      return KFAIL(k, "CUBE_LIMIT", "too many path axes");
    for (i = 0; i < b->result->count; ++i) {
      unsigned at = i / stride % 3;
      if (at) {
        const Grid *g = ty->end[at - 1]->data;
        unsigned j = i / (3 * stride) * stride + i % stride;
        if (j >= g->count) return KFAIL(k, "CUBE_SCOPE", "wrong path boundary size");
        if (!prescribe(k, b, i, g, j)) return 0;
      }
    }
    stride *= 3;
    ty = ty->over;
  }
  return 1;
}

static int tube(Kernel *k, Box *b, const CType *over, const Cube *cap,
                const Side *s, uint64_t mask) {
  const CType *declared, *required;
  const Cube *line;
  Pull *part = restrict_to(k, mask);
  unsigned i;
  if (!part) return 0;
  declared = family(k, s->type);
  if (!declared) return 0;
  if (s->face.count) {
    required = pull_type(k, over, part);
    if (!same_type(k, declared, required))
      return KFAIL(k, "COMP_FAMILY", "a tube has the wrong family on its face");
  }
  if (!push_axis(k, s->term)) return 0;
  line = check_cube(k, s->term->right, declared);
  --k->axes;
  if (!line) return 0;
  if (!s->face.count) return 1;
  if (!same_grid(k, pull_grid(k, cap->data, part),
                 pull_grid(k, line->data, specialize(k, endpoint(0)))))
    return KFAIL(k, "COMP_CAP", "a tube disagrees with the initial cap");
  if (line->data->count != b->result->count)
    return KFAIL(k, "CUBE_SCOPE", "wrong tube size");
  for (i = 0; i < b->result->count; ++i) {
    if ((assignment(i % b->n) & mask) != mask) continue;
    if (!prescribe(k, b, i, line->data, i)) return 0;
  }
  return 1;
}

const Cube *fill(Kernel *k, const CType *over, const Cube *cap, const System *sys) {
  const CType *leaf = over;
  const Side *s;
  CType *path;
  const Cube *result;
  unsigned i;
  Box b;
  b.n = width(k, k->axes);
  if (!over || !cap || !b.n) return NULL;
  if (!same_type(k, cap->type, pull_type(k, over, specialize(k, endpoint(0))))) {
    KFAIL(k, "COMP_CAP", "cap is outside the initial fiber");
    return NULL;
  }
  b.result = grid(k, 3 * cap->data->count);
  if (!b.result) return NULL;
  b.covered = kalloc(k, b.result->count);
  if (!b.covered) return NULL;
  while (leaf->tag == C_PATH) leaf = leaf->over;
  for (i = 0; i < b.result->count; ++i) {
    unsigned j = i / (3 * b.n) * b.n + i % b.n;
    unsigned start = i / (3 * b.n) * (3 * b.n) + b.n + i % b.n;
    if (!extend(k, leaf, i, start, cap->data->points[j], b.result->points + i))
      return NULL;
    b.covered[i] = leaf->tag != C_UNIVERSE || i / b.n % 3 == 1;
  }
  if (!boundaries(k, &b, over)) return NULL;
  for (s = sys->sides; s; s = s->next) {
    uint64_t saved = k->fixed;
    for (i = 0; i < (s->face.count ? s->face.count : 1); ++i) {
      uint64_t mask = s->face.count ? s->face.terms[i] : 0;
      int ok;
      k->fixed = saved | mask;
      ok = tube(k, &b, over, cap, s, mask);
      k->fixed = saved;
      if (!ok) return NULL;
    }
  }
  path = kalloc(k, sizeof *path);
  if (!path) return NULL;
  path->tag = C_PATH;
  path->over = over;
  path->end[0] = cap;
  result = cube(k, path, b.result);
  path->end[1] = apply_path(k, result, endpoint(1));
  return path->end[1] ? result : NULL;
}
