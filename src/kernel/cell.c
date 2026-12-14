#include "kernel/finite.h"

#define SORTS 16u
#define CELLS 64u
#define ARITY 8u

/* A witness names a closed constructor term by its last operation and
   the raw input tuple. All its children have smaller birth numbers. */
typedef struct {
  unsigned birth, op, tuple;
} Witness;

typedef struct {
  const Code *quot, *sort;
  Witness *witness;
  unsigned bound;
} Sort;

typedef struct {
  unsigned out, arity, in[ARITY], count;
  unsigned *rows;
} Cell;

typedef struct {
  unsigned input;
  const Code *target;
  unsigned *image;
} Observer;

typedef struct Signature {
  unsigned sorts, cells, observers;
  Sort sort[SORTS];
  Cell cell[CELLS];
  Observer observer[CELLS];
} Signature;

static int index_in(const Term *t, unsigned n) {
  return t->kind == TERM_NAT && t->nat < n;
}

static int read_sort(Kernel *k, Sort *sort, const Term *t) {
  const Term *a[2];
  const Code *q;
  if (!args(t, "sortOf", 2, a) || !index_in(a[1], FINITE_MAX + 1))
    return KFAIL(k, "CELL_SORT", "give a quotient and finite image bound");
  q = fixed_code(k, a[0]);
  if (!q || q->tag != SET_QUOT) return KFAIL(k, "CELL_SORT", "expected a local quotient");
  sort->quot = q;
  sort->bound = (unsigned)a[1]->nat;
  if (sort->bound < q->size) return KFAIL(k, "PRESENT_BOUND", "too many classes");
  sort->witness = kalloc(k, (q->base->size + 1) * sizeof *sort->witness);
  return sort->witness != NULL;
}

/* The final input varies fastest. A tuple exists only if every
   argument sort is inhabited. The empty product has one tuple. */
static void decode(const Signature *s, const Cell *c, unsigned row, unsigned *tuple) {
  unsigned j = c->arity;
  while (j) {
    unsigned size = (unsigned)s->sort[c->in[--j]].quot->base->size;
    tuple[j] = row % size;
    row /= size;
  }
}

static unsigned canonical(const Signature *s, const Cell *c, const unsigned *tuple) {
  unsigned i, row = 0;
  for (i = 0; i < c->arity; ++i) {
    const Code *q = s->sort[c->in[i]].quot;
    row = row * (unsigned)q->base->size + q->reps[q->classes[tuple[i]]];
  }
  return row;
}

static int read_cell(Kernel *k, const Signature *s, Cell *c, const Term *t) {
  const Term *a[3], **inputs, **rows;
  unsigned i, bound = 1;
  const Code *q;
  if (!args(t, "cell", 3, a) || !index_in(a[0], s->sorts))
    return KFAIL(k, "CELL_SORT", "give a result sort, inputs and operation table");
  c->out = (unsigned)a[0]->nat;
  q = s->sort[c->out].quot;
  if (!items(k, a[1], "inputs", &c->arity, &inputs) ||
      !items(k, a[2], "rows", &c->count, &rows)) return 0;
  if (c->arity > ARITY) return KFAIL(k, "CELL_ARITY", "more than %u inputs", ARITY);
  for (i = 0; i < c->arity; ++i) {
    if (!index_in(inputs[i], s->sorts)) return KFAIL(k, "CELL_SORT", "unknown input sort");
    c->in[i] = (unsigned)inputs[i]->nat;
    if (!s->sort[c->in[i]].quot->base->size) bound = 0;
  }
  for (i = 0; i < c->arity; ++i) {
    bound *= (unsigned)s->sort[c->in[i]].quot->base->size;
    if (bound > FINITE_MAX) return KFAIL(k, "CELL_COVER", "operation table is too large");
  }
  if (c->count != bound) return KFAIL(k, "CELL_COVER", "expected %u rows", bound);
  c->rows = kalloc(k, (bound + 1) * sizeof *c->rows);
  if (!c->rows || !charge(k, bound * (c->arity + 1))) return 0;
  for (i = 0; i < bound; ++i) {
    if (!index_in(rows[i], (unsigned)q->base->size))
      return KFAIL(k, "CELL_ROW", "value outside the result sort at row %u", i);
    c->rows[i] = (unsigned)rows[i]->nat;
  }
  for (i = 0; i < bound; ++i) {
    unsigned tuple[ARITY], r;
    decode(s, c, i, tuple);
    r = canonical(s, c, tuple);
    if (q->classes[c->rows[i]] != q->classes[c->rows[r]])
      return KFAIL(k, "CELL_CONGRUENCE", "operation changes class at raw row %u", i);
  }
  return 1;
}

static int reachable(Kernel *k, Signature *s) {
  unsigned birth = 0, last, i, j;
  do {
    last = birth;
    for (i = 0; i < s->cells; ++i) {
      const Cell *c = s->cell + i;
      if (!charge(k, (c->count + 1) * (c->arity + 1))) return 0;
      for (j = 0; j < c->count; ++j) {
        Witness *w = s->sort[c->out].witness + c->rows[j];
        unsigned a, tuple[ARITY];
        if (w->birth) continue;
        decode(s, c, j, tuple);
        for (a = 0; a < c->arity; ++a)
          if (!s->sort[c->in[a]].witness[tuple[a]].birth) break;
        if (a == c->arity) *w = (Witness){++birth, i, j};
      }
    }
  } while (last != birth);
  for (i = 0; i < s->sorts; ++i)
    for (j = 0; j < s->sort[i].quot->base->size; ++j)
      if (!s->sort[i].witness[j].birth)
        return KFAIL(k, "CELL_IMAGE", "raw point %u of sort %u is unreachable", j, i);
  return 1;
}

int cell_witness(const Code *sort, unsigned x) {
  const Signature *s = sort->signature;
  const Sort *p = s->sort + sort->grade;
  unsigned rep = p->quot->reps[x], i, tuple[ARITY];
  const Witness *w = p->witness + rep;
  const Cell *c = s->cell + w->op;
  if (!w->birth || c->out != sort->grade || c->rows[w->tuple] != rep
      || p->quot->classes[rep] != x || sort->size > p->bound) return 0;
  decode(s, c, w->tuple, tuple);
  for (i = 0; i < c->arity; ++i) {
    unsigned birth = s->sort[c->in[i]].witness[tuple[i]].birth;
    if (!birth || birth >= w->birth) return 0;
  }
  return 1;
}

static int read_observer(Kernel *k, const Signature *s, Observer *o, const Term *t) {
  const Term *a[3];
  const Code *q;
  unsigned rows[FINITE_MAX], i;
  if (!args(t, "observe", 3, a) || !index_in(a[0], s->sorts))
    return KFAIL(k, "CELL_OBSERVER", "give the index, result type and cases of an observation");
  o->input = (unsigned)a[0]->nat;
  q = s->sort[o->input].quot;
  o->target = fixed_code(k, a[1]);
  if (!read_table(k, a[2], (unsigned)q->base->size, o->target, rows)) return 0;
  o->image = kalloc(k, (q->size + 1) * sizeof *o->image);
  if (!o->image) return 0;
  for (i = 0; i < q->size; ++i) o->image[i] = rows[q->reps[i]];
  for (i = 0; i < q->base->size; ++i)
    if (rows[i] != o->image[q->classes[i]])
      return KFAIL(k, "OBS_FACTOR", "observation changes on a relation at %u", i);
  return 1;
}

static int separates(Kernel *k, const Signature *s, unsigned index) {
  unsigned i, j, a, n = (unsigned)s->sort[index].quot->size;
  if (!charge(k, (n * n + 1) * (s->observers + 1))) return 0;
  for (a = 0; a < s->observers; ++a)
    if (s->observer[a].input == index) break;
  if (a == s->observers) return KFAIL(k, "CELL_OBSERVER", "sort %u has no observation", index);
  for (i = 0; i < n; ++i) {
    for (j = 0; j < i; ++j) {
      for (a = 0; a < s->observers; ++a) {
        const Observer *o = s->observer + a;
        if (o->input == index && o->image[i] != o->image[j]) break;
      }
      if (a == s->observers)
        return KFAIL(k, "CELL_SEPARATE", "observations conflate classes %u and %u", i, j);
    }
  }
  return 1;
}

int check_signature(Kernel *k, Static *entry, const Term *body) {
  const Static *prior = lookup(k, body);
  const Term *a[3], **sorts, **cells, **observations;
  unsigned i;
  Signature *s;
  if (k->axes) return KFAIL(k, "CELL_SORT", "a cell signature must be closed");
  entry->kind = STATIC_SIGNATURE;
  if (prior && prior->kind == STATIC_SIGNATURE) {
    entry->signature = prior->signature;
    return 1;
  }
  s = kalloc(k, sizeof *s);
  if (!s) return 0;
  if (!args(body, "sorted", 3, a) || !items(k, a[0], "sorts", &s->sorts, &sorts)
      || !items(k, a[1], "cells", &s->cells, &cells)
      || !items(k, a[2], "observations", &s->observers, &observations)
      || !s->sorts || s->sorts > SORTS || s->cells > CELLS || s->observers > CELLS)
    return KFAIL(k, "CELL_SORT", "give bounded sorts, cells and observations");
  for (i = 0; i < s->sorts; ++i)
    if (!read_sort(k, s->sort + i, sorts[i])) return 0;
  for (i = 0; i < s->cells; ++i)
    if (!read_cell(k, s, s->cell + i, cells[i])) return 0;
  if (!reachable(k, s)) return 0;
  for (i = 0; i < s->observers; ++i)
    if (!read_observer(k, s, s->observer + i, observations[i])) return 0;
  for (i = 0; i < s->sorts; ++i) {
    const Code *q = s->sort[i].quot;
    Code code = {.tag = SET_CELL, .base = q, .size = q->size, .signature = s, .grade = i};
    if (!separates(k, s, i)) return 0;
    s->sort[i].sort = admit_code(k, code);
    if (!s->sort[i].sort) return 0;
  }
  entry->signature = s;
  return 1;
}

static const Signature *signature(Kernel *k, const Term *t) {
  const Static *v = lookup(k, t);
  if (v && v->kind == STATIC_SIGNATURE) return v->signature;
  KFAIL(k, "CELL_SORT", "expected a checked cell signature");
  return NULL;
}

const Code *cell_sort(Kernel *k, const Term *t) {
  const Signature *s;
  const Term *a[2];
  if (args(t, "CellSort", 2, a) && (s = signature(k, a[0])) && index_in(a[1], s->sorts))
    return s->sort[a[1]->nat].sort;
  KFAIL(k, "CELL_SORT", "unknown cell sort");
  return NULL;
}

typedef struct Algebra {
  const Signature *sig;
  const Code *result[SORTS];
  unsigned *image[SORTS], *step[CELLS];
} Algebra;

static int step_law(Kernel *k, Algebra *alg, unsigned op, const Term *table) {
  const Signature *s = alg->sig;
  const Cell *c = s->cell + op;
  const Sort *dst = s->sort + c->out;
  unsigned i, a, size = 1;
  for (a = 0; a < c->arity; ++a)
    if (!alg->result[c->in[a]]->size) size = 0;
  for (a = 0; a < c->arity; ++a) {
    size *= (unsigned)alg->result[c->in[a]]->size;
    if (size > FINITE_MAX) return KFAIL(k, "FINITE_LIMIT", "step table too large");
  }
  alg->step[op] = kalloc(k, (size + 1) * sizeof **alg->step);
  if (!alg->step[op] || !read_table(k, table, size, alg->result[c->out], alg->step[op]))
    return 0;
  if (!charge(k, c->count * (c->arity + 1))) return 0;
  for (i = 0; i < c->count; ++i) {
    unsigned tuple[ARITY], index = 0, cls = dst->quot->classes[c->rows[i]];
    decode(s, c, i, tuple);
    for (a = 0; a < c->arity; ++a) {
      unsigned sort = c->in[a];
      unsigned arg = s->sort[sort].quot->classes[tuple[a]];
      index = index * (unsigned)alg->result[sort]->size + alg->image[sort][arg];
    }
    if (index >= size || alg->step[op][index] != alg->image[c->out][cls])
      return KFAIL(k, "CELL_EQUATION", "fold disagrees with operation %u at row %u", op, i);
  }
  return 1;
}

int check_algebra(Kernel *k, Static *entry, const Term *sig, const Term *body) {
  const Term *a[3], **results, **images, **steps;
  const Signature *s = signature(k, sig);
  unsigned n, m, h, i;
  Algebra *alg;
  if (!s || k->axes || !args(body, "algebra", 3, a)
      || !items(k, a[0], "fibers", &n, &results) || !items(k, a[1], "steps", &m, &steps)
      || !items(k, a[2], "images", &h, &images)
      || n != s->sorts || m != s->cells || h != n)
    return KFAIL(k, "CELL_COVER", "give every result sort, step and class map");
  alg = kalloc(k, sizeof *alg);
  if (!alg) return 0;
  alg->sig = s;
  for (i = 0; i < n; ++i) {
    unsigned size = (unsigned)s->sort[i].sort->size;
    alg->result[i] = fixed_code(k, results[i]);
    alg->image[i] = kalloc(k, (size + 1) * sizeof **alg->image);
    if (!alg->image[i] || !read_table(k, images[i], size, alg->result[i], alg->image[i]))
      return 0;
  }
  for (i = 0; i < m; ++i)
    if (!step_law(k, alg, i, steps[i])) return 0;
  entry->kind = STATIC_ALGEBRA;
  entry->algebra = alg;
  return 1;
}

const Cube *cell_term(Kernel *k, const Term *t) {
  const Term *a[3], **inputs;
  const Signature *s;
  int observe = named(head(t), "observeCell");
  if (args(t, "foldCell", 2, a)) {
    const Static *f = lookup(k, a[0]);
    const Cube *v = check_cube(k, a[1], NULL);
    const Code *c = value_code(k, v);
    if (!f || f->kind != STATIC_ALGEBRA || !c || c->tag != SET_CELL
        || f->algebra->sig != c->signature) {
      KFAIL(k, "CELL_SORT", "give an algebra for this cell");
      return NULL;
    }
    return scalar(k, f->algebra->result[c->grade], f->algebra->image[c->grade][rank_of(v)]);
  }
  if (!args(t, observe ? "observeCell" : "construct", 3, a)
      || !(s = signature(k, a[0])) || !index_in(a[1], observe ? s->observers : s->cells)) {
    KFAIL(k, "CELL_SORT", "unknown operation or observation");
    return NULL;
  }
  if (observe) {
    const Observer *o = s->observer + a[1]->nat;
    const Cube *x = at_code(k, s->sort[o->input].sort, a[2]);
    return x ? scalar(k, o->target, o->image[rank_of(x)]) : NULL;
  } else {
    const Cell *op = s->cell + a[1]->nat;
    const Sort *dst = s->sort + op->out;
    unsigned n, i, row = 0;
    if (!items(k, a[2], "operands", &n, &inputs) || n != op->arity) {
      KFAIL(k, "CELL_ARITY", "wrong number of operands");
      return NULL;
    }
    for (i = 0; i < n; ++i) {
      const Sort *src = s->sort + op->in[i];
      const Cube *x = at_code(k, src->sort, inputs[i]);
      if (!x) return NULL;
      row = row * (unsigned)src->quot->base->size + src->quot->reps[rank_of(x)];
    }
    return scalar(k, dst->sort, dst->quot->classes[op->rows[row]]);
  }
}
