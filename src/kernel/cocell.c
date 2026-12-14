#include "kernel/finite.h"

static const Code *layer(Kernel *k, const Code *s, const Code *a, const Code *child) {
  Code c = {.tag = SET_CO, .base = s, .other = a, .child = child};
  if (!finite_sort(k, s) || !finite_sort(k, a)) return NULL;
  c.size = s->size;
  if (child) {
    c.size *= 1 + a->size * child->size;
    c.grade = child->grade + 1;
  }
  if (!finite_sort(k, &c) || !charge(k, (c.grade + 1) * c.size)) return NULL;
  return admit_code(k, c);
}

static const Code *duplicated(Kernel *k, const Code *c) {
  const Code *child = NULL;
  if (!c || c->tag != SET_CO) {
    KFAIL(k, "CO_LABELS", "duplication needs a labelled observation");
    return NULL;
  }
  if (c->child && !(child = duplicated(k, c->child))) return NULL;
  return layer(k, c, c->other, child);
}

const Code *co_form(Kernel *k, const Term *t) {
  const Term *a[3];
  const Code *labels, *tokens, *c = NULL;
  unsigned j;
  if (args(t, "Duplicated", 1, a)) return duplicated(k, fixed_code(k, a[0]));
  if (!args(t, "Cofree", 3, a) || a[2]->kind != TERM_NAT || a[2]->nat > GRADE_MAX) {
    KFAIL(k, "CO_DEPTH", "give a finite depth up to %u", GRADE_MAX);
    return NULL;
  }
  labels = fixed_code(k, a[0]);
  if (!labels) return NULL;
  tokens = fixed_code(k, a[1]);
  for (j = 0; j <= a[2]->nat; ++j)
    if (!(c = layer(k, labels, tokens, c))) return NULL;
  return c;
}

static unsigned emit(const Code *c, unsigned label, unsigned token, unsigned child) {
  return label + (unsigned)c->base->size * (1 + token + (unsigned)c->other->size * child);
}

int co_representative(const Code *c, unsigned x) {
  unsigned a = (unsigned)c->other->size;
  while (c && x < c->size) {
    unsigned s = (unsigned)c->base->size, rest;
    if (x < s) return 1;
    rest = x / s - 1;
    if (!a || emit(c, x % s, rest % a, rest / a) != x) return 0;
    x = rest / a;
    c = c->child;
  }
  return 0;
}

static const Cube *intro(Kernel *k, const Term *t, const CType *expected) {
  const Code *c = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
  const Term *a[3];
  const Cube *s, *x, *y;
  if (!c || c->tag != SET_CO) {
    KFAIL(k, "CUBE_TYPE", "give the labelled observation type");
    return NULL;
  }
  if (args(t, c->grade ? "coStop" : "coLabel", 1, a)) {
    s = at_code(k, c->base, a[0]);
    return s ? scalar(k, c, rank_of(s)) : NULL;
  }
  if (!c->grade || !args(t, "coEmit", 3, a)) {
    KFAIL(k, "CO_DEPTH", "use only a label at zero, stop or emit at positive depth");
    return NULL;
  }
  s = at_code(k, c->base, a[0]);
  if (!s) return NULL;
  x = at_code(k, c->other, a[1]);
  if (!x) return NULL;
  y = at_code(k, c->child, a[2]);
  return y ? scalar(k, c, emit(c, rank_of(s), rank_of(x), rank_of(y))) : NULL;
}

int co_term(const Term *h) {
  return named(h, "coStop") || named(h, "coEmit") || named(h, "coLabel")
    || named(h, "counit") || named(h, "subtree") || named(h, "emission")
    || named(h, "stops") || named(h, "prefix") || named(h, "duplicate")
    || named(h, "mapCounit") || named(h, "mapDuplicate") || named(h, "mapLabels")
    || named(h, "coUnfold");
}

typedef struct {
  unsigned go, token, next;
} Step;

static unsigned unfold(const Code *c, const Step *table, unsigned state) {
  const Step *row = table + state;
  if (!c->grade || !row->go) return state;
  return emit(c, state, row->token, unfold(c->child, table, row->next));
}

static const Cube *generate(Kernel *k, const Term *t, const CType *expected) {
  const Code *c = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
  const Code *p;
  const Term *a[2], *args2[2], **rows;
  const Cube *start;
  unsigned n, i;
  Step *table;
  if (!c || c->tag != SET_CO) goto labels;
  for (p = c->child; p; p = p->child)
    if (p->base != c->base) goto labels;
  if (!args(t, "coUnfold", 2, a) || !items(k, a[0], "steps", &n, &rows)
      || n != c->base->size) goto bad;
  table = kalloc(k, (n + 1) * sizeof *table);
  if (!table || !charge(k, n + c->grade + 1)) return NULL;
  for (i = 0; i < n; ++i) {
    const Cube *x, *y;
    if (named(rows[i], "halt")) {
      table[i] = (Step){0};
      continue;
    }
    if (!args(rows[i], "yield", 2, args2)) goto bad;
    x = at_code(k, c->other, args2[0]);
    if (!x) return NULL;
    y = at_code(k, c->base, args2[1]);
    if (!y) return NULL;
    table[i] = (Step){1, rank_of(x), rank_of(y)};
  }
  start = at_code(k, c->base, a[1]);
  return start ? scalar(k, c, unfold(c, table, rank_of(start))) : NULL;
labels:
  KFAIL(k, "CO_LABELS", "unfold needs the same state type at all depths");
  return NULL;
bad:
  KFAIL(k, "CO_STEP", "give one halt or yield with a token and state per code");
  return NULL;
}

/* Without a table the new label is the full input subtree. */
static unsigned rebuild(const Code *src, const Code *dst, unsigned x,
                        const unsigned *labels) {
  unsigned label = labels ? labels[src->grade] : x;
  unsigned step = x / (unsigned)src->base->size;
  unsigned a = (unsigned)src->other->size;
  if (!step) return label;
  return emit(dst, label, (step - 1) % a,
              rebuild(src->child, dst->child, (step - 1) / a, labels));
}

static const Cube *relabel(Kernel *k, const Term *h, const Term *tables, const Code *src,
                           unsigned x, const CType *expected) {
  const Code *dst, *s = src, *d;
  const Term **rows = NULL;
  unsigned n, y = x, labels[GRADE_MAX + 1], image[FINITE_MAX];
  int active = 1;
  if (!charge(k, (src->grade + 1) * (src->grade + 1))) return NULL;
  if (named(h, "duplicate")) {
    dst = duplicated(k, src);
    return dst ? scalar(k, dst, rebuild(src, dst, x, NULL)) : NULL;
  }
  if (named(h, "mapLabels")) {
    dst = expected && expected->tag == C_DATA ? fixed_grid(k, expected->family) : NULL;
    if (!dst || dst->tag != SET_CO || dst->grade != src->grade || dst->other != src->other
        || !items(k, tables, "levels", &n, &rows) || n != src->grade + 1) goto bad;
  } else {
    if (src->base->tag != SET_CO || duplicated(k, src->base) != src) goto bad;
    dst = named(h, "mapCounit") ? src->base : duplicated(k, src);
    if (!dst) return NULL;
  }
  /* Check all component maps, even after a stop. */
  for (d = dst; s; s = s->child, d = d->child) {
    unsigned i = s->grade;
    if (rows && !read_table(k, rows[i], (unsigned)s->base->size, d->base, image)) return NULL;
    if (active) {
      unsigned label = y % (unsigned)s->base->size;
      unsigned step = y / (unsigned)s->base->size;
      if (rows) labels[i] = image[label];
      else if (named(h, "mapCounit")) labels[i] = label % (unsigned)s->base->base->size;
      else labels[i] = rebuild(s->base, d->base, label, NULL);
      active = step != 0;
      if (active) y = (step - 1) / (unsigned)s->other->size;
    }
  }
  return scalar(k, dst, rebuild(src, dst, x, labels));
bad:
  KFAIL(k, "CO_LABELS", "give compatible label sorts and a total map at each depth");
  return NULL;
}

const Cube *cocell(Kernel *k, const Term *t, const CType *expected) {
  const Term *a[2], *h = head(t);
  const Cube *v;
  const Code *c;
  int prefix = named(h, "prefix");
  unsigned s, b, x;
  if (named(h, "coUnfold")) return generate(k, t, expected);
  if (named(h, "coEmit") || named(h, "coStop") || named(h, "coLabel"))
    return intro(k, t, expected);
  if (!args(t, h->name, prefix || named(h, "mapLabels") ? 2 : 1, a)) goto demand;
  v = check_cube(k, a[prefix || named(h, "mapLabels")], NULL);
  c = value_code(k, v);
  if (!c || c->tag != SET_CO) {
    KFAIL(k, "CUBE_TYPE", "expected a labelled observation");
    return NULL;
  }
  x = rank_of(v);
  if (named(h, "duplicate") || named(h, "mapCounit") || named(h, "mapDuplicate")
      || named(h, "mapLabels")) return relabel(k, h, a[0], c, x, expected);
  s = (unsigned)c->base->size;
  b = (unsigned)c->other->size;
  if (named(h, "counit")) return scalar(k, c->base, x % s);
  if (prefix) {
    const Code *list;
    unsigned xs[GRADE_MAX], n = 0;
    if (a[0]->kind != TERM_NAT || a[0]->nat > c->grade) goto demand;
    list = list_code(k, c->other, a[0]->nat);
    if (!list || !charge(k, a[0]->nat)) return NULL;
    while (n < a[0]->nat && x >= c->base->size) {
      x = x / (unsigned)c->base->size - 1;
      xs[n++] = x % b;
      x /= b;
      c = c->child;
    }
    return scalar(k, list, pack_list(list, n, xs));
  }
  if (!c->grade) goto demand;
  if (named(h, "stops")) return scalar(k, &flag_code, x < s);
  if (x < s) {
    KFAIL(k, "CO_STOP", "a stop has no token or child");
    return NULL;
  }
  x = x / s - 1;
  if (named(h, "emission")) return scalar(k, c->other, x % b);
  return scalar(k, c->child, x / b);
demand:
  KFAIL(k, "CO_DEMAND", "demand exceeds the observation depth");
  return NULL;
}
