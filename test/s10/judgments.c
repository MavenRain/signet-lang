/* Compare retained static judgments in two separate checker arenas.
   Interned sorts refer to one another by pointer within a check. Pair
   the dictionaries in order, then compare every record and reference. */
#include "kernel/finite.h"
#include "safety/reply.h"
#include "cases.h"

typedef struct {
  const Kernel *a, *b;
  unsigned cubes;
} Comparison;

static void reference(Comparison *c, const Code *x, const Code *y) {
  const Code *a = c->a->codes, *b = c->b->codes;
  if (x == y) return; /* NULL or a shared built-in constant */
  assert(x && y);
  while (a && b && a != x && b != y) {
    a = a->next;
    b = b->next;
  }
  assert(a == x && b == y);
}

static void dictionaries(Comparison *c) {
  const Code *x = c->a->codes, *y = c->b->codes;
  for (; x && y; x = x->next, y = y->next) {
    unsigned i;
    assert(x->tag == y->tag && x->size == y->size && x->grade == y->grade);
    reference(c, x->base, y->base);
    reference(c, x->other, y->other);
    reference(c, x->child, y->child);
    assert(!!x->fibers == !!y->fibers);
    if (x->fibers)
      for (i = 0; i < x->base->size; ++i) reference(c, x->fibers[i], y->fibers[i]);
    if (x->tag == SET_QUOT) {
      for (i = 0; i < x->base->size; ++i) assert(x->classes[i] == y->classes[i]);
      for (i = 0; i < x->size; ++i) assert(x->reps[i] == y->reps[i]);
    }
    if (x->tag == SET_CELL || x->tag == SET_HIST) {
      const Static *s = c->a->defs, *t = c->b->defs;
      int owner = 0;
      for (; s && t; s = s->prev, t = t->prev) {
        int left = x->tag == SET_CELL ? s->signature == x->signature : s->history == x->history;
        int right = y->tag == SET_CELL ? t->signature == y->signature : t->history == y->history;
        assert(left == right);
        owner |= left;
      }
      assert(owner);
    }
  }
  assert(!x && !y);
}

static void point(Comparison *c, const Point *a, const Point *b) {
  reference(c, a->code, b->code);
  assert(a->value == b->value && same_perm(a->map, b->map));
  assert(!!a->parts == !!b->parts);
  if (a->parts) {
    point(c, a->parts, b->parts);
    point(c, a->parts+1, b->parts+1);
  }
}

static void compare_grid(Comparison *c, const Grid *a, const Grid *b) {
  unsigned i;
  if (!a || !b) {
    assert(a == b);
    return;
  }
  assert(a->count == b->count);
  for (i = 0; i < a->count; ++i) point(c, a->points+i, b->points+i);
}

static void checked_cube(Comparison *c, const Cube *a, const Cube *b);

static void type(Comparison *c, const CType *a, const CType *b) {
  unsigned i;
  if (a == b) return;
  assert(a && b && a->tag == b->tag && a->shape == b->shape);
  compare_grid(c, a->family, b->family);
  compare_grid(c, a->target, b->target);
  type(c, a->over, b->over);
  for (i = 0; i < 2; ++i) {
    checked_cube(c, a->end[i], b->end[i]);
    type(c, a->part[i], b->part[i]);
  }
}

static void checked_cube(Comparison *c, const Cube *a, const Cube *b) {
  if (!a || !b) {
    assert(a == b);
    return;
  }
  ++c->cubes;
  type(c, a->type, b->type);
  compare_grid(c, a->data, b->data);
}

static void assignments(Comparison *c, const Instance *a, const Instance *b) {
  unsigned i;
  if (!a || !b) {
    assert(a == b);
    return;
  }
  reference(c, a->sort, b->sort);
  checked_cube(c, a->result, b->result);
  if (!a->result) {
    uint64_t n = a->sort ? a->sort->size : 1;
    for (i = 0; i < n; ++i) assignments(c, a->cases+i, b->cases+i);
  }
}

unsigned compare_kernel(const Kernel *a, const Kernel *b) {
  Comparison c = {a, b, 0};
  const Static *x, *y;
  if (!a || !b) {
    assert(a == b);
    return 0;
  }
  dictionaries(&c);
  for (x = a->defs, y = b->defs; x && y; x = x->prev, y = y->prev) {
    unsigned i;
    assert(!strcmp(x->decl->name, y->decl->name) && x->kind == y->kind && x->arity == y->arity);
    assert(x->slot == y->slot && !!x->reply == !!y->reply);
    if (x->reply) {
      const WordState u = x->reply->after, v = y->reply->after;
      assert(x->reply->code == y->reply->code);
      assert(u.value == v.value && u.members == v.members && u.mask == v.mask);
    }
    if (x->kind == STATIC_DIM) assert(same_dim(x->dim, y->dim));
    if (x->kind == STATIC_FACE) assert(same_dnf(x->face, y->face));
    if (x->kind == STATIC_PRESENTATION) {
      assert(x->presentation->bound == y->presentation->bound);
      reference(&c, x->presentation->sort, y->presentation->sort);
    }
    if (x->kind == STATIC_DESCENT) {
      reference(&c, x->descent->quot, y->descent->quot);
      for (i = 0; i < x->descent->quot->size; ++i)
        checked_cube(&c, x->descent->section[i], y->descent->section[i]);
    }
    checked_cube(&c, x->cube, y->cube);
    assignments(&c, x->instances, y->instances);
  }
  assert(!x && !y);
  return c.cubes;
}
