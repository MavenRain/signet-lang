#include "kernel/finite.h"
#include "kernel/signer.h"

#define TABLE_MONOID 16u
#define READOUTS 16u

typedef struct {
  const Code *target;
  unsigned values[TABLE_MONOID];
} Readout;

typedef struct History {
  const Code *sort;
  unsigned n, unit, depth, letters, count, tests;
  unsigned *table;
  unsigned flag;
  Signer *actions;
  unsigned alphabet[FINITE_MAX], classes[FINITE_MAX], reps[FINITE_MAX];
  unsigned length[FINITE_MAX], prefix[FINITE_MAX], last[FINITE_MAX];
  Readout observation[READOUTS];
} History;

Signer signer_letter(unsigned member) {
  unsigned bit = 1u << member;
  return (Signer){bit, bit};
}

Signer signer_mul(Signer x, Signer y) {
  if (!y.set) return x;
  return (Signer){x.set | y.set, y.last & ~x.set};
}

unsigned signer_apply(Signer x, unsigned flag, unsigned initial) {
  unsigned mask = initial & (flag - 1);
  if (!x.set) return initial;
  return (mask | x.set) | ((!x.last || (x.last & mask)) ? flag : 0);
}

static unsigned mul(const History *h, unsigned x, unsigned y) {
  return h->table[x * h->n + y];
}

static unsigned context(const History *h, unsigned a, unsigned b, unsigned x) {
  return mul(h, mul(h, a, x), b);
}

static int monoid(Kernel *k, const History *h) {
  unsigned n = h->n, i, j, r;
  if (!charge(k, n * n * n + n)) return 0;
  for (i = 0; i < n; ++i) {
    if (mul(h, i, h->unit) != i || mul(h, h->unit, i) != i)
      return KFAIL(k, "MONOID_UNIT", "the unit law fails at %u", i);
    for (j = 0; j < n; ++j)
      for (r = 0; r < n; ++r)
        if (mul(h, mul(h, i, j), r) != mul(h, i, mul(h, j, r)))
          return KFAIL(k, "MONOID_ASSOC", "associativity fails at %u %u %u", i, j, r);
  }
  return 1;
}

/* One predecessor edge per new element gives a word representative.
   The scan bound limits each supplied word. Multiplication is total. */
static int generate(Kernel *k, History *h) {
  unsigned queue[FINITE_MAX], first = 0, past = 1, i;
  if (!charge(k, h->n * (h->letters + 1))) return 0;
  queue[0] = h->unit;
  while (first < past) {
    unsigned x = queue[first++];
    for (i = 0; i < h->letters; ++i) {
      unsigned y = mul(h, x, h->alphabet[i]);
      if (y == h->unit || h->length[y]) continue;
      h->length[y] = h->length[x] + 1;
      h->prefix[y] = x;
      h->last[y] = h->alphabet[i];
      queue[past++] = y;
    }
  }
  return past == h->n || KFAIL(k, "HISTORY_IMAGE", "letters generate only %u elements", past);
}

int history_witness(const Code *sort, unsigned rank) {
  const History *h = sort->history;
  unsigned x = h->reps[rank], n = h->length[x];
  if (h->classes[x] != rank || n >= h->n) return 0;
  while (n) {
    if (mul(h, h->prefix[x], h->last[x]) != x) return 0;
    x = h->prefix[x];
    if (h->length[x] != --n) return 0;
  }
  return x == h->unit;
}

static int related(const History *h, unsigned x, unsigned y) {
  unsigned a, b, j;
  for (a = 0; a < h->n; ++a)
    for (b = 0; b < h->n; ++b) {
      unsigned u = context(h, a, b, x), v = context(h, a, b, y);
      for (j = 0; j < h->tests; ++j) {
        const Readout *o = h->observation + j;
        if (o->values[u] != o->values[v]) return 0;
      }
    }
  return 1;
}

static int partition(Kernel *k, History *h) {
  unsigned n = h->n, x, y, j;
  if (!charge(k, n * n * (n * n * (h->tests + 1) + h->tests + 1))) return 0;
  for (x = 0; x < n; ++x) {
    unsigned i;
    for (i = 0; i < h->count; ++i)
      if (related(h, x, h->reps[i])) break;
    if (i == h->count) h->reps[h->count++] = x;
    h->classes[x] = i;
  }
  /* Check factorization at every insertion point before using the
     product or an observation on the quotient. */
  for (x = 0; x < n; ++x) {
    unsigned r = h->reps[h->classes[x]];
    for (j = 0; j < h->tests; ++j)
      if (h->observation[j].values[x] != h->observation[j].values[r])
        return KFAIL(k, "HISTORY_OBSERVER", "observation changes on the quotient");
    for (y = 0; y < n; ++y) {
      unsigned s = h->reps[h->classes[y]];
      if (h->classes[mul(h, x, y)] != h->classes[mul(h, r, s)])
        return KFAIL(k, "HISTORY_PRODUCT", "the product does not descend");
    }
  }
  return 1;
}

static int read_table_monoid(Kernel *k, History *h, const Term *t) {
  const Term *a[6], *args2[2], **rows, **letters, **obs;
  unsigned i, size;
  if (!args(t, "finiteMonoid", 6, a) || a[0]->kind != TERM_NAT || !a[0]->nat
      || a[0]->nat > TABLE_MONOID || a[1]->kind != TERM_NAT || a[1]->nat >= a[0]->nat)
    return KFAIL(k, "MONOID_TABLE", "give a size up to %u and a unit rank", TABLE_MONOID);
  h->n = (unsigned)a[0]->nat;
  h->unit = (unsigned)a[1]->nat;
  if (a[5]->kind != TERM_NAT || a[5]->nat > GRADE_MAX)
    return KFAIL(k, "HISTORY_BOUND", "give a scan bound up to %u", GRADE_MAX);
  h->depth = (unsigned)a[5]->nat;
  if (!items(k, a[2], "rows", &size, &rows) || size != h->n * h->n)
    return KFAIL(k, "MONOID_TABLE", "give the complete multiplication table");
  h->table = kalloc(k, size * sizeof *h->table);
  if (!h->table) return 0;
  for (i = 0; i < size; ++i) {
    if (rows[i]->kind != TERM_NAT || rows[i]->nat >= h->n)
      return KFAIL(k, "MONOID_TABLE", "product out of range at %u", i);
    h->table[i] = (unsigned)rows[i]->nat;
  }
  if (!monoid(k, h) || !items(k, a[3], "letters", &h->letters, &letters)) return 0;
  for (i = 0; i < h->letters; ++i) {
    if (letters[i]->kind != TERM_NAT || letters[i]->nat >= h->n)
      return KFAIL(k, "HISTORY_LETTER", "letter image out of range");
    h->alphabet[i] = (unsigned)letters[i]->nat;
  }
  if (!generate(k, h) || !items(k, a[4], "observations", &h->tests, &obs)) return 0;
  if (!h->tests || h->tests > READOUTS)
    return KFAIL(k, "HISTORY_OBSERVER", "give between 1 and %u readouts", READOUTS);
  for (i = 0; i < h->tests; ++i) {
    Readout *o = h->observation + i;
    if (!args(obs[i], "readout", 2, args2))
      return KFAIL(k, "HISTORY_OBSERVER", "expected a result type and total readout");
    o->target = fixed_code(k, args2[0]);
    if (!read_table(k, args2[1], h->n, o->target, o->values)) return 0;
  }
  return partition(k, h);
}

static int read_signers(Kernel *k, History *h, const Term *t) {
  const Term *a[2];
  unsigned n, flag, *index, mask, bit, i, j;
  if (!args(t, "signerHistory", 2, a) || a[0]->kind != TERM_NAT || a[0]->nat > 6 ||
      a[1]->kind != TERM_NAT || a[1]->nat > GRADE_MAX)
    return KFAIL(k, "HISTORY_BOUND", "give up to six members and a scan bound up to %u", GRADE_MAX);
  h->depth = (unsigned)a[1]->nat;
  h->letters = (unsigned)a[0]->nat;
  flag = h->flag = 1u << h->letters;
  n = flag + h->letters * (flag / 2);
  if (!charge(k, n * n * (2 * flag + 1))) return 0;
  h->actions = kalloc(k, n * sizeof *h->actions);
  h->table = kalloc(k, n * n * sizeof *h->table);
  index = kalloc(k, flag * flag * sizeof *index);
  if (!h->actions || !h->table || !index) return 0;
  for (mask = 0; mask < flag; ++mask) {
    index[mask * flag] = h->n;
    h->actions[h->n++] = (Signer){mask, 0};
    for (bit = 1; bit < flag; bit *= 2) {
      if (!(mask & bit)) continue;
      index[mask * flag + bit] = h->n;
      h->actions[h->n++] = (Signer){mask, bit};
    }
  }
  if (n != h->n) return KFAIL(k, "HISTORY_IMAGE", "incomplete signer enumeration");
  for (i = 0; i < h->letters; ++i) {
    Signer key = signer_letter(i);
    h->alphabet[i] = index[key.set * flag + key.last];
  }
  /* Direct observations range over all initial stores and both replies.
     They already separate all transformations at the empty context. */
  for (i = 0; i < n; ++i) {
    h->classes[i] = h->reps[i] = i;
    for (j = 0; j < n; ++j) {
      Signer x = h->actions[i], y = h->actions[j], z = signer_mul(x, y);
      unsigned state, ij = index[z.set * flag + z.last];
      int different = 0;
      h->table[i * n + j] = ij;
      for (state = 0; state < 2 * flag; ++state) {
        unsigned first = signer_apply(x, flag, state);
        if (first != signer_apply(y, flag, state)) different = 1;
        if (signer_apply(y, flag, first) != signer_apply(h->actions[ij], flag, state))
          return KFAIL(k, "HISTORY_PRODUCT", "product changes a signer observation");
      }
      if (i != j && !different) return KFAIL(k, "HISTORY_IMAGE", "indistinguishable histories");
    }
  }
  h->count = n;
  return generate(k, h);
}

int check_history(Kernel *k, Static *entry, const Term *body) {
  const Static *prior = lookup(k, body);
  History *h;
  const Code *raw, *q;
  if (k->axes) return KFAIL(k, "MONOID_TABLE", "a history must be closed");
  entry->kind = STATIC_HISTORY;
  if (prior && prior->kind == STATIC_HISTORY) {
    entry->history = prior->history;
    return 1;
  }
  h = kalloc(k, sizeof *h);
  if (!h) return 0;
  if (named(head(body), "signerHistory")) {
    if (!read_signers(k, h, body)) return 0;
  } else if (!read_table_monoid(k, h, body)) return 0;
  raw = index_code(k, h->n);
  if (!raw) return 0;
  q = admit_code(k, (Code){.tag = SET_QUOT, .base = raw, .size = h->count,
                           .classes = h->classes, .reps = h->reps});
  if (!q || !charge(k, h->count * h->n)) return 0;
  h->sort = admit_code(k, (Code){.tag = SET_HIST, .base = q, .size = q->size, .history = h});
  entry->history = h;
  return h->sort != NULL;
}

static const History *lookup_history(Kernel *k, const Term *t) {
  const Static *s = lookup(k, t);
  if (s && s->kind == STATIC_HISTORY) return s->history;
  KFAIL(k, "HISTORY_FORM", "expected a checked history");
  return NULL;
}

const Code *history_sort(Kernel *k, const Term *t) {
  const Term *a[1];
  const History *h;
  if (!args(t, "Hist", 1, a) || !(h = lookup_history(k, a[0]))) {
    KFAIL(k, "HISTORY_FORM", "give a checked history");
    return NULL;
  }
  return h->sort;
}

static int signer_observation(const Term *h) {
  return named(h, "hState") || named(h, "hSigners") || named(h, "hDuplicate")
      || named(h, "hCount");
}

int history_form(const Term *h) {
  return named(h, "hUnit") || named(h, "hLetter") || named(h, "scanForward")
      || named(h, "scanRight") || named(h, "hProduct") || named(h, "hObserve")
      || named(h, "actOn") || named(h, "hAction") || named(h, "twistProduct")
      || named(h, "swapSides") || signer_observation(h);
}

static const Cube *observe_signers(Kernel *k, const Term *op, const Term **a) {
  const Cube *v = check_cube(k, a[0], NULL), *input;
  const Code *c = value_code(k, v), *state;
  const History *h;
  unsigned output, mask, size = 0;
  if (!c || c->tag != SET_HIST || !c->history->flag) {
    KFAIL(k, "HISTORY_FORM", "expected a signer history");
    return NULL;
  }
  h = c->history;
  state = index_code(k, 2 * h->flag);
  input = at_code(k, state, a[1]);
  if (!input) return NULL;
  output = signer_apply(h->actions[h->reps[rank_of(v)]], h->flag, rank_of(input));
  if (named(op, "hState")) return scalar(k, state, output);
  if (named(op, "hDuplicate")) return scalar(k, &flag_code, output >= h->flag);
  mask = output & (h->flag - 1);
  if (named(op, "hSigners")) return scalar(k, index_code(k, h->flag), mask);
  for (; mask; mask >>= 1) size += mask & 1;
  return scalar(k, &nat_code, size);
}

static const Cube *scan(Kernel *k, const History *h, const Term *word, int right) {
  const Term **xs;
  unsigned i, n, forward = h->unit, reverse = h->unit, letters[GRADE_MAX];
  if (!items(k, word, "tokens", &n, &xs)) return NULL;
  if (n > h->depth) {
    KFAIL(k, "HISTORY_BOUND", "too many letters for the supplied scan bound");
    return NULL;
  }
  for (i = 0; i < n; ++i) {
    if (xs[i]->kind != TERM_NAT || xs[i]->nat >= h->letters) {
      KFAIL(k, "HISTORY_LETTER", "letter %u outside the alphabet", i);
      return NULL;
    }
    letters[i] = h->alphabet[xs[i]->nat];
    forward = mul(h, forward, letters[i]);
  }
  for (i = n; i; --i) reverse = mul(h, letters[i - 1], reverse);
  if (forward != reverse) {
    KFAIL(k, "HISTORY_PRODUCT", "the two scans disagree");
    return NULL;
  }
  if (h->flag) {
    unsigned state;
    if (!charge(k, (n + 2) * 2 * h->flag)) return NULL;
    for (state = 0; state < 2 * h->flag; ++state) {
      unsigned direct = state;
      for (i = 0; i < n; ++i) {
        unsigned set = direct & (h->flag - 1), bit = 1u << (unsigned)xs[i]->nat;
        direct = set & bit ? set | h->flag : set | bit;
      }
      if (signer_apply(h->actions[forward], h->flag, state) != direct ||
          signer_apply(h->actions[reverse], h->flag, state) != direct) {
        KFAIL(k, "HISTORY_PRODUCT", "signer scans disagree with the update");
        return NULL;
      }
    }
  }
  return scalar(k, h->sort, h->classes[right ? reverse : forward]);
}

static unsigned product(const History *h, unsigned x, unsigned y) {
  return h->classes[mul(h, h->reps[x], h->reps[y])];
}

/* Keep large pairs as two observations. Each coordinate still needs
   an admitted rank in the same history. Never enumerate their product. */
typedef struct {
  unsigned left, right;
} Sides;

static const Code *split(Kernel *k, const Cube *v, Sides *out) {
  const Code *c;
  if (!v) return NULL;
  if (v->type->tag == C_OBSERVATION) {
    const CType *a = v->type->part[0], *b = v->type->part[1];
    const Point *parts = v->data->points[0].parts;
    if (a->tag != C_DATA || b->tag != C_DATA || !parts) return NULL;
    c = fixed_grid(k, a->family);
    if (!c || c->tag != SET_HIST || c != fixed_grid(k, b->family)) return NULL;
    if (parts[0].value >= c->size || parts[1].value >= c->size) return NULL;
    *out = (Sides){(unsigned)parts[0].value, (unsigned)parts[1].value};
    return c;
  }
  c = value_code(k, v);
  if (!c || c->tag != SET_PROD || c->base != c->other || c->base->tag != SET_HIST)
    return NULL;
  *out = (Sides){rank_of(v) / (unsigned)c->base->size, rank_of(v) % (unsigned)c->base->size};
  return c->base;
}

static const Cube *sides(Kernel *k, const CType *ty, unsigned x, unsigned y) {
  const Code *c;
  if (ty->tag == C_OBSERVATION) {
    Point *pair = kalloc(k, 2 * sizeof *pair);
    if (!pair) return NULL;
    pair[0] = word(x);
    pair[1] = word(y);
    return cube(k, ty, constant(k, (Point){.parts = pair}));
  }
  c = fixed_grid(k, ty->family);
  return c ? scalar(k, c, x * c->other->size + y) : NULL;
}

const Cube *history_term(Kernel *k, const Term *t) {
  const Term *a[3], *op = head(t);
  const Code *c;
  const History *h;
  const Cube *x, *y;
  if (signer_observation(op)) {
    if (!args(t, op->name, 2, a)) goto bad;
    return observe_signers(k, op, a);
  }
  if (args(t, "hAction", 3, a)) {
    const Cube *z;
    x = check_cube(k, a[0], NULL);
    c = value_code(k, x);
    if (!c || c->tag != SET_HIST) goto bad;
    h = c->history;
    y = at_code(k, c, a[1]);
    if (!y) return NULL;
    z = at_code(k, c, a[2]);
    return z ? scalar(k, c, product(h, product(h, rank_of(x), rank_of(z)), rank_of(y))) : NULL;
  }
  if (args(t, "actOn", 2, a) || args(t, "swapSides", 1, a) || args(t, "twistProduct", 2, a)) {
    Sides p, q;
    x = check_cube(k, a[0], NULL);
    c = split(k, x, &p);
    if (!c) goto bad;
    h = c->history;
    if (named(op, "swapSides")) return sides(k, x->type, p.right, p.left);
    if (named(op, "actOn")) {
      y = at_code(k, c, a[1]);
      return y ? scalar(k, c, product(h, product(h, p.left, rank_of(y)), p.right)) : NULL;
    }
    y = check_cube(k, a[1], x->type);
    if (split(k, y, &q) != c) goto bad;
    return sides(k, x->type, product(h, p.left, q.left), product(h, q.right, p.right));
  }
  if (named(op, "hAction") || named(op, "actOn") || named(op, "twistProduct")
      || named(op, "swapSides") || !args(t, op->name, named(op, "hUnit") ? 1 : 2, a)) goto bad;
  if (named(op, "hProduct") || named(op, "hObserve")) {
    x = check_cube(k, a[named(op, "hObserve")], NULL);
    c = value_code(k, x);
    if (!c || c->tag != SET_HIST) goto bad;
    h = c->history;
    if (named(op, "hObserve")) {
      const Readout *o;
      if (a[0]->kind != TERM_NAT || a[0]->nat >= h->tests) {
        KFAIL(k, "HISTORY_OBSERVER", "unknown history readout");
        return NULL;
      }
      o = h->observation + a[0]->nat;
      return scalar(k, o->target, o->values[h->reps[rank_of(x)]]);
    }
    y = at_code(k, c, a[1]);
    return y ? scalar(k, c, product(h, rank_of(x), rank_of(y))) : NULL;
  }
  h = lookup_history(k, a[0]);
  if (!h) return NULL;
  if (named(op, "hUnit")) return scalar(k, h->sort, h->classes[h->unit]);
  if (named(op, "hLetter")) {
    if (a[1]->kind != TERM_NAT || a[1]->nat >= h->letters) {
      KFAIL(k, "HISTORY_LETTER", "letter outside the alphabet");
      return NULL;
    }
    return scalar(k, h->sort, h->classes[h->alphabet[a[1]->nat]]);
  }
  return scan(k, h, a[1], named(op, "scanRight"));
bad:
  KFAIL(k, "HISTORY_FORM", "give a history and its arguments");
  return NULL;
}
