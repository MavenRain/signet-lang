/* Reify the equality tests in grid.c, quotient.c and table.c. */
#include "editor/wire.h"
#include "kernel/finite.h"
#include "kernel/base.h"

typedef struct Judgment {
  struct Judgment *prev;
  const CType *type;
  Dim dim;
  unsigned position, kind, axes, ranks;
  uint64_t fixed;
  unsigned rank[];
} Judgment;

int record_judgment(Kernel *k, const Term *t, unsigned kind, const void *value) {
  const Local *l;
  Judgment *j;
  unsigned n = 0;
  if (!k->checking) return 1;
  if (t->type_role && (kind == J_FORM ||
      (kind == J_CUBE && ((const CType *)value)->tag == C_UNIVERSE))) *t->type_role = 1;
  for (l = k->locals; l; l = l->prev) ++n;
  j = kalloc(k, sizeof *j + n * sizeof *j->rank);
  if (!j) return 0;
  j->position = t->position;
  j->kind = kind;
  j->axes = k->axes;
  j->fixed = k->fixed;
  j->ranks = n;
  for (l = k->locals; l; l = l->prev) j->rank[--n] = l->rank;
  if (kind == J_DIM) j->dim = *(const Dim *)value;
  else if (kind == J_FACE) j->dim.pos = *(const Dnf *)value;
  else j->type = value;
  j->prev = k->checking->judgments;
  k->checking->judgments = j;
  return 1;
}

typedef struct {
  Writer *w;
  Batch *batch;
  Kernel *kernel;
  unsigned index, visits;
  unsigned used;
  const Code *dictionary[1024];
} Diagram;

static int visit(Diagram *p, unsigned depth) {
  Writer *w = p->w;
  if (w->d->set) return 0;
  return (depth < SG_DEPTH && ++p->visits <= SG_VISITS)
    || diag_fail(w->d, "DB_LIMIT", w->name, "diagram exceeds the work or depth limit");
}

static void numbers(Writer *w, const unsigned *xs, unsigned n) {
  unsigned i;
  u32(w, n);
  for (i = 0; i < n && !w->d->set; ++i) u32(w, xs[i]);
}

static void dnf(Writer *w, Dnf d) {
  unsigned i;
  u32(w, d.count);
  for (i = 0; i < d.count; ++i) u64(w, d.terms[i]);
}

/* A nominal sort has a package and a slot. An alias uses the first
   definition of that package. Pointers only select checked objects. */
static void package(Diagram *p, const struct Signature *sig, const struct History *h) {
  unsigned i;
  for (i = 0; i < p->index; ++i) {
    const Object *o = p->batch->items + i;
    const Static *s = o->kernel;
    if (s && ((sig && s->signature == sig) || (h && s->history == h))) {
      put(p->w, o->hash.b, 32);
      return;
    }
  }
  diag_fail(p->w->d, "DB_REFERENCE", p->w->name, "no earlier package for the sort");
}

static void sort_code(Diagram *p, const Code *c, unsigned depth) {
  Writer *w = p->w;
  unsigned i;
  if (w->d->set) return;
  if (!c) {
    byte(w, 0);
    return;
  }
  /* intern makes same_code exact. Number entries on first traversal,
     independently in the judgment stream and in the normal form. */
  for (i = 0; i < p->used; ++i)
    if (same_code(c, p->dictionary[i])) {
      byte(w, 255);
      u32(w, i);
      return;
    }
  if (!visit(p, depth)) return;
  if (p->used == sizeof p->dictionary / sizeof *p->dictionary) {
    diag_fail(w->d, "DB_LIMIT", w->name, "too many distinct sorts");
    return;
  }
  p->dictionary[p->used++] = c;
  byte(w, 1 + c->tag);
  u64(w, c->size);
  u32(w, c->grade);
  sort_code(p, c->base, depth + 1);
  sort_code(p, c->other, depth + 1);
  sort_code(p, c->child, depth + 1);
  if (c->tag == SET_CELL || c->tag == SET_HIST) package(p, c->signature, c->history);
  if (c->tag == SET_QUOT) {
    numbers(w, c->classes, (unsigned)c->base->size);
    numbers(w, c->reps, (unsigned)c->size);
  }
  if (c->fibers) {
    u32(w, (unsigned)c->base->size);
    for (i = 0; i < c->base->size && !w->d->set; ++i)
      sort_code(p, c->fibers[i], depth + 1);
  } else u32(w, 0);
}

/* For a type diagram keep the map from chart zero. This cancels the
   same common change of coordinates as same_grid. For data and
   equivalences keep the actual value and map. */
static void point_data(Diagram *p, const Point *v, const Perm *base, unsigned depth) {
  Writer *w = p->w;
  const Perm *to = v->map;
  if (!visit(p, depth)) return;
  sort_code(p, v->code, depth + 1);
  u64(w, v->value);
  byte(w, to != NULL);
  if (to) {
    if (base && v->code) {
      to = change(p->kernel, to, base);
      if (!to) {
        diag_fail(w->d, "DB_NORMAL", w->name, "cannot align a chart");
        return;
      }
    }
    numbers(w, to->image, to->size);
  }
  byte(w, v->parts != NULL);
  if (v->parts) {
    point_data(p, v->parts, NULL, depth + 1);
    point_data(p, v->parts + 1, NULL, depth + 1);
  }
}

static void diagram(Diagram *p, const Grid *g, unsigned depth) {
  unsigned i;
  u32(p->w, g->count);
  for (i = 0; i < g->count && !p->w->d->set; ++i)
    point_data(p, g->points + i, g->points[0].map, depth);
}

static void family_type(Diagram *p, const CType *c, unsigned depth) {
  unsigned i;
  if (!visit(p, depth)) return;
  byte(p->w, c->tag);
  switch (c->tag) {
    case C_UNIVERSE: break;
    case C_BLOCK: u32(p->w, c->shape); break;
    case C_DATA: diagram(p, c->family, depth + 1); break;
    case C_EQUIV:
      diagram(p, c->family, depth + 1);
      diagram(p, c->target, depth + 1);
      break;
    case C_OBSERVATION:
      family_type(p, c->part[0], depth + 1);
      family_type(p, c->part[1], depth + 1);
      break;
    case C_PATH:
      family_type(p, c->over, depth + 1);
      for (i = 0; i < 2; ++i) {
        family_type(p, c->end[i]->type, depth + 1);
        diagram(p, c->end[i]->data, depth + 1);
      }
      break;
  }
}

static void telescope(Diagram *p, const Instance *node, unsigned depth) {
  unsigned i;
  if (!visit(p, depth)) return;
  if (node->result) {
    byte(p->w, 0);
    family_type(p, node->result->type, depth + 1);
  } else if (!node->sort) {
    byte(p->w, 1);
    telescope(p, node->cases, depth + 1);
  } else {
    byte(p->w, 2);
    sort_code(p, node->sort, depth + 1);
    for (i = 0; i < node->sort->size && !p->w->d->set; ++i)
      telescope(p, node->cases + i, depth + 1);
  }
}

static void value_of(Diagram *p, const Judgment *j) {
  if (j->type) family_type(p, j->type, 0);
  else {
    dnf(p->w, j->dim.pos);
    if (j->kind == J_DIM) dnf(p->w, j->dim.neg);
  }
}

static void laws(Diagram *p, const Static *s) {
  static const char *const forms[] = {"On", "System", "OnDim", "FaceEq", "Entails", "DimEq"};
  const Term *t = s->decl->type, *a[3];
  const Judgment *j;
  unsigned i, n;
  if (s->instances) {
    byte(p->w, 0);
    telescope(p, s->instances, 0);
    return;
  }
  while (t->kind == TERM_PI) t = t->right;
  for (i = 0; i < sizeof forms / sizeof *forms; ++i)
    if (named(head(t), forms[i])) break;
  if (i == sizeof forms / sizeof *forms) goto missing;
  byte(p->w, 1+i);
  n = i == 1 ? 1 : i == 2 ? 3 : 2;
  if (!args(t, forms[i], n, a)) goto missing;
  for (i = 0; i < n; ++i) {
    unsigned start = p->w->n;
    u32(p->w, 0);
    for (j = s->judgments; j && !p->w->d->set; j = j->prev) {
      if (j->position == a[i]->position && j->kind != J_CUBE) {
        u64(p->w, j->fixed);
        value_of(p, j);
      }
    }
    if (p->w->n == start + 4) goto missing;
    finish_field(p->w, start);
  }
  return;
missing:
  diag_fail(p->w->d, "DB_NORMAL", p->w->name, "missing normal form of a kernel judgment");
}

int kernel_record(Batch *b, unsigned i, Writer *trace, Writer *normal) {
  Diagram p = {.w = trace, .batch = b, .kernel = b->machine.kernel, .index = i};
  const Static *s = b->items[i].kernel;
  const Judgment *j;
  unsigned start = trace->n;
  u32(trace, 0);
  byte(trace, s->kind);
  u32(trace, s->arity);
  for (j = s->judgments; j && !trace->d->set; j = j->prev) {
    if (j->type && j->type->tag == C_PATH) b->items[i].obligations |= PROOF | TEST;
    u32(trace, j->position);
    byte(trace, j->kind);
    byte(trace, j->axes);
    u64(trace, j->fixed);
    numbers(trace, j->rank, j->ranks);
    value_of(&p, j);
  }
  finish_field(trace, start);
  p.w = normal;
  p.used = 0;
  byte(normal, 128 + s->kind);
  u32(normal, s->arity);
  switch (s->kind) {
    case STATIC_LAW: laws(&p, s); break;
    case STATIC_CUBE:
      if (s->arity || !scalar_sort(s->cube->type, normal)) family_type(&p, s->cube->type, 0);
      break;
    case STATIC_DESCENT: sort_code(&p, s->descent->quot, 0); break;
    case STATIC_ALGEBRA: {
      const Static *owner = lookup(b->machine.kernel, s->decl->type->right);
      package(&p, owner ? owner->signature : NULL, NULL);
      break;
    }
    case STATIC_DIM:
    case STATIC_FACE:
    case STATIC_PRESENTATION:
    case STATIC_SIGNATURE:
    case STATIC_HISTORY:
    case STATIC_STATE:
    case STATIC_REPLY:
    case STATIC_TICKET: break;
  }
  return !trace->d->set;
}

/* Enumerate the same finite domains as table.c. Only form the type at
   each leaf. There is no proof term to check or add to the context. */
static int query_cases(Kernel *k, Diagram *p, const Term *ty, unsigned n, unsigned budget) {
  if (!visit(p, n)) return 0;
  if (ty->kind != TERM_PI) {
    const CType *type = read_type(k, ty);
    if (!type || type->tag != C_PATH) return KFAIL(k, "BINDER_SORT", "expected a path law");
    byte(p->w, 0);
    family_type(p, type, n+1);
  } else if (!binder_ok(k, ty->name)) return 0;
  else if (named(ty->left, "I")) {
    if (k->axes >= DIM_MAX) return KFAIL(k, "DIM_LIMIT", "too many dimensions");
    byte(p->w, 1);
    k->names[k->axes++] = ty->name;
    if (!query_cases(k, p, ty->right, n+1, budget)) return 0;
    --k->axes;
  } else {
    Local x = {.prev = k->locals, .name = ty->name, .sort = fixed_code(k, ty->left)};
    if (!finite_sort(k, x.sort)) return 0;
    if (!x.sort->size)
      return KFAIL(k, "BINDER_EMPTY", "use an explicit empty table for the empty domain");
    if (n - k->axes >= 32 || x.sort->size > budget)
      return KFAIL(k, "ENV_LIMIT", "too many finite parameters or environments");
    byte(p->w, 2);
    sort_code(p, x.sort, n+1);
    k->locals = &x;
    for (x.rank = 0; x.rank < x.sort->size; ++x.rank)
      if (!charge(k, 1) || !query_cases(k, p, ty->right, n+1, budget / (unsigned)x.sort->size))
        return 0;
    k->locals = x.prev;
  }
  return !p->w->d->set;
}

static int query_law(Kernel *k, const Term *t) {
  const Term *a[3];
  Dnf f;
  Dim d;
  unsigned i;
  if (args(t, "On", 2, a)) {
    if (!read_face(k, a[0], &f)) return 0;
    for (i = 0; i < (f.count ? f.count : 1); ++i) {
      k->fixed = f.count ? f.terms[i] : 0;
      if (!read_type(k, a[1])) return 0;
    }
    return 1;
  }
  if (args(t, "System", 1, a)) return read_face(k, a[0], &f);
  if (args(t, "OnDim", 3, a))
    return read_face(k, a[0], &f) && read_dim(k, a[1], &d) && read_dim(k, a[2], &d);
  if (args(t, "FaceEq", 2, a) || args(t, "Entails", 2, a))
    return read_face(k, a[0], &f) && read_face(k, a[1], &f);
  if (args(t, "DimEq", 2, a)) return read_dim(k, a[0], &d) && read_dim(k, a[1], &d);
  return 0;
}

int kernel_signature(Batch *b, const Term *type, Writer *w) {
  Machine *m = &b->machine;
  Diagram p = {.w = w, .batch = b, .index = b->count};
  Decl d = {.type = type};
  Static s = {.decl = &d};
  Kernel k = {.m = m, .checking = &s, .work = KERNEL_WORK};
  const Term *t = type, *a[1];
  unsigned arity = 0;
  int finite = 0;
  if (type->kind == TERM_SIGMA) {
    Diag probe = {0};
    Batch view = *b;
    Writer scratch = {.a = m->arena, .d = &probe, .name = w->name};
    Diagram q = {.w = &scratch, .batch = &view, .index = view.count};
    Kernel probe_k = {.m = &view.machine, .checking = &s, .work = KERNEL_WORK};
    const CType *ty;
    view.machine.diag = &probe;
    q.kernel = &probe_k;
    if (m->kernel) {
      probe_k.defs = m->kernel->defs;
      probe_k.codes = m->kernel->codes;
    }
    ty = read_type(&probe_k, type);
    if (ty && !probe.set) {
      byte(&scratch, 128 + STATIC_CUBE);
      u32(&scratch, 0);
      family_type(&q, ty, 0);
      if (!probe.set) {
        Bytes out = written(&scratch);
        put(w, out.p, out.n);
        return 1;
      }
    }
    if (probe.set) {
      if (!strcmp(probe.code, "OOM") || !strcmp(probe.code, "BINDER_EMPTY")) {
        if (!m->diag->set) *m->diag = probe;
        return 1;
      }
      if (!strcmp(probe.code, "BINDER_SCOPE")) {
        Diag scalar_d = {0};
        const Core *nf;
        view.machine.diag = &scalar_d;
        view.machine.fuel = EVAL_FUEL_STEPS;
        nf = scalar_query(&view.machine, type);
        if (nf && !scalar_d.set && nf->kind == CORE_SIGMA &&
            nf->b && nf->b->kind == CORE_OP && nf->b->op == OP_EQ)
          return 0;
        if (!m->diag->set) *m->diag = probe;
        return 1;
      }
    }
    return 0;
  }
  if (!kernel_type_form(m, type) && !named(head(type), "Prod") &&
      !named(head(type), "Sum") && !named(head(type), "Option"))
    return 0;
  p.kernel = &k;
  if (m->kernel) {
    k.defs = m->kernel->defs;
    k.codes = m->kernel->codes;
  }
  while (t->kind == TERM_PI) {
    ++arity;
    if (!named(t->left, "I")) finite = 1;
    t = t->right;
  }
  if (finite) {
    if (!named(head(t), "Path") && !named(head(t), "PathP")) return 0;
    byte(w, 128 + STATIC_LAW);
    u32(w, arity);
    byte(w, 0);
    if (!query_cases(&k, &p, type, 0, 65536)) KFAIL(&k, "DB_NORMAL", "invalid finite type");
    return 1;
  }
  while (type->kind == TERM_PI) {
    if (k.axes >= DIM_MAX || !binder_ok(&k, type->name)) {
      KFAIL(&k, "DIM_LIMIT", "invalid dimension binder");
      return 1;
    }
    k.names[k.axes++] = type->name;
    type = type->right;
  }
  if (named(t, "I")) s.kind = STATIC_DIM;
  else if (named(t, "Face")) s.kind = STATIC_FACE;
  else if (!arity && named(t, "Presentation")) s.kind = STATIC_PRESENTATION;
  else if (!arity && named(t, "CellSignature")) s.kind = STATIC_SIGNATURE;
  else if (!arity && named(t, "History")) s.kind = STATIC_HISTORY;
  else if (!arity && named(t, "WordState")) s.kind = STATIC_STATE;
  else if (!arity && named(t, "WordReply")) s.kind = STATIC_REPLY;
  else if (!arity && named(t, "Ticket")) s.kind = STATIC_TICKET;
  else if (!arity && args(t, "CellAlgebra", 1, a)) s.kind = STATIC_ALGEBRA;
  else if (!arity && args(t, "Descent", 1, a)) s.kind = STATIC_DESCENT;
  else if (query_law(&k, t)) s.kind = STATIC_LAW;
  else if (w->d->set) return 1;
  else if (arity || named(head(t), "Path") || named(head(t), "PathP") ||
           named(head(t), "Index") || named(head(t), "Equiv") || named(t, "ReplyCode") ||
           (BASE_ENABLED && (base_code(t) || block_form(t))) ||
           finite_form(t) || computed_set(&k, t)) s.kind = STATIC_CUBE;
  else return 0;
  byte(w, 128 + s.kind);
  u32(w, arity);
  if (s.kind == STATIC_LAW) laws(&p, &s);
  if (s.kind == STATIC_CUBE) {
    const CType *ty = read_type(&k, t);
    if (!ty) KFAIL(&k, "DB_NORMAL", "invalid cube type");
    else if (arity || !scalar_sort(ty, w)) family_type(&p, ty, 0);
  }
  if (s.kind == STATIC_ALGEBRA) {
    const Static *owner = lookup(&k, a[0]);
    if (!owner || !owner->signature) KFAIL(&k, "DB_NORMAL", "expected a signature");
    else package(&p, owner->signature, NULL);
  }
  if (s.kind == STATIC_DESCENT) {
    const Code *q = fixed_code(&k, a[0]);
    if (!q || q->tag != SET_QUOT) KFAIL(&k, "DB_NORMAL", "expected a quotient");
    else sort_code(&p, q, 0);
  }
  return 1;
}
