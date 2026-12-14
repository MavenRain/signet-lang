#include "safety/proof.h"

#include <string.h>

/* Analyze the typed core before normalization can remove an argument,
   operation or proof. This pass has no value cache across environments. */
typedef enum {
  WORD, BIT, PROOF, SORT, CLOSURE,
  FAMILY_SORT, FAMILY_VAR, OPAQUE_SORT, OPAQUE, BOX, BOX_SORT, UNIVERSE, PI_SORT
} Shape;
typedef struct Abstract Abstract;
typedef struct Binding {
  const Abstract *value;
  const struct Binding *tail;
} Binding;

struct Abstract {
  Shape shape;
  Range range;
  Op sort;
  const Core *body;
  const Binding *env;
  const Abstract *witness;
  const Abstract *payload;
};

typedef struct {
  Machine *m;
  SourceProof *proof;
  unsigned depth;
} Analysis;

static const Abstract *fail(Analysis *a, const char *code, const char *message) {
  diag_fail(a->m->diag, code, a->m->def, "%s", message);
  return NULL;
}

static void *reserve(Analysis *a, size_t n) {
  void *p = arena_alloc(a->m->arena, n);
  if (!p) fail(a, "OOM", "no space for source evidence");
  return p;
}

static const Abstract *value(Analysis *a, Abstract x) {
  Abstract *p = reserve(a, sizeof *p);
  if (p) *p = x;
  return p;
}

static const Abstract *number(Analysis *a, Shape s, uint64_t lo, uint64_t hi) {
  return value(a, (Abstract){.shape = s, .range = {lo, hi}});
}

static const Abstract *evaluate(Analysis *a, const Core *term, const Binding *env);

static const Binding *bind(Analysis *a, const Binding *tail, const Abstract *v) {
  Binding *b = reserve(a, sizeof *b);
  if (b) *b = (Binding){v, tail};
  return b;
}

static const Abstract *apply(Analysis *a, const Abstract *f, const Abstract *v) {
  const Binding *b;
  if (!f || !v) return NULL;
  if (f->shape == FAMILY_VAR && (v->shape == WORD || v->shape == BIT))
    return value(a, (Abstract){.shape = OPAQUE_SORT});
  if (f->shape != CLOSURE)
    return fail(a, "SAFETY_CLOSURE", "the application needs a known body");
  b = bind(a, f->env, v);
  return b ? evaluate(a, f->body, b) : NULL;
}

static const Abstract *arithmetic(Analysis *a, Op op, const Abstract *left, const Abstract *right) {
  Range x = left->range, y = right->range;
  if (left->shape != WORD || right->shape != WORD)
    return fail(a, "SAFETY_TYPE", "expected two word ranges");
  if (op == OP_NAT_ADD) {
    if (x.high > UINT64_MAX - y.high) return fail(a, "SAFETY_RANGE", "Nat addition can overflow");
    return number(a, WORD, x.low + y.low, x.high + y.high);
  }
  if (op == OP_NAT_SUB) {
    if (x.low < y.high) return fail(a, "SAFETY_RANGE", "Nat subtraction can underflow");
    return number(a, WORD, x.low - y.high, x.high - y.low);
  }
  if (op == OP_NAT_MUL) {
    if (y.high && x.high > UINT64_MAX / y.high)
      return fail(a, "SAFETY_RANGE", "Nat multiplication can overflow");
    return number(a, WORD, x.low * y.low, x.high * y.high);
  }
  if (op == OP_NAT_DIV) {
    if (!y.low) return fail(a, "SAFETY_DIVISOR", "divisor can be zero");
    return number(a, WORD, x.low / y.high, x.high / y.low);
  }
  if (op == OP_NAT_LE) return number(a, BIT, x.high <= y.low, x.low <= y.high);
  return number(a, BIT, x.low == x.high && y.low == y.high && x.low == y.low,
                x.low <= y.high && y.low <= x.high);
}

static const Abstract *join(Analysis *a, const Abstract *x, const Abstract *y) {
  Range l = x->range, r = y->range;
  if (x->shape != y->shape || (x->shape != WORD && x->shape != BIT && x->shape != PROOF))
    return fail(a, "SAFETY_CASE", "need compatible bounded case results");
  return number(a, x->shape, l.low < r.low ? l.low : r.low, l.high > r.high ? l.high : r.high);
}

static const Abstract *fold(Analysis *a, const Abstract *step, const Abstract *initial,
                            const Abstract *count) {
  const Abstract *acc = initial, *out;
  unsigned i;
  if (step->shape != CLOSURE || initial->shape == CLOSURE)
    return fail(a, "SAFETY_CLOSURE", "a word fold cannot carry a function");
  if (initial->shape != WORD && initial->shape != BIT)
    return fail(a, "SAFETY_LAYOUT", "a word fold needs a scalar accumulator");
  if (count->shape != WORD || count->range.high > SOURCE_FOLD)
    return fail(a, "SAFETY_WORK", "a word fold needs a count at most 64");
  out = count->range.low ? NULL : initial;
  /* Check even an unused step on its base. At a possible exit join
     with earlier results. Use only the current iterate at the next step. */
  for (i = 1; i <= count->range.high || i == 1; ++i) {
    ++a->proof->folds;
    acc = apply(a, step, acc);
    if (!acc) return NULL;
    if (acc->shape != initial->shape)
      return fail(a, "SAFETY_LAYOUT", "fold changed accumulator layout");
    if (i >= count->range.low && i <= count->range.high) {
      out = out ? join(a, out, acc) : acc;
      if (!out) return NULL;
    }
  }
  return out;
}

static const Abstract *along(Analysis *a, const Core *t, const Binding *env,
                             const Abstract *const *args) {
  const Abstract *l, *r;
  if (!t->a || !t->b || args[1]->shape != PROOF)
    return fail(a, "SAFETY_ERASURE", "need checked equality endpoints");
  l = apply(a, args[0], evaluate(a, t->a, env));
  if (!l) return NULL;
  r = apply(a, args[0], evaluate(a, t->b, env));
  if (!r) return NULL;
  if (l->shape != r->shape)
    return fail(a, "SAFETY_ERASURE", "different representations at equality endpoints");
  if (t->op == OP_CONG && (l->shape == WORD || l->shape == BIT))
    return value(a, (Abstract){.shape = PROOF});
  if (t->op == OP_TRANSPORT) {
    if (l->shape == OPAQUE_SORT && args[2]->shape == OPAQUE) return args[2];
    if (l->shape == SORT && l->sort == r->sort
        && ((l->sort == OP_NAT && args[2]->shape == WORD)
            || (l->sort == OP_FLAG && args[2]->shape == BIT)
            || (l->sort == OP_EQ && args[2]->shape == PROOF))) return args[2];
  }
  return fail(a, "SAFETY_ERASURE", "unproved proof elimination");
}

static const Abstract *operation(Analysis *a, const Core *t, const Binding *env) {
  const Abstract *args[3] = {NULL, NULL, NULL};
  unsigned i;
  if (t->op == OP_FOLD_FAMILY) return fail(a, "SAFETY_TREE", "a family fold needs a cell algebra");
  if (t->argc > 3) return fail(a, "SAFETY_FORM", "operation needs a finite presentation");
  for (i = 0; i < t->argc; ++i) {
    args[i] = evaluate(a, t->args[i], env);
    if (!args[i]) return NULL;
  }
  switch (t->op) {
  case OP_NAT:
  case OP_FLAG:
  case OP_EQ:
    if (t->op == OP_EQ && (args[1]->shape == CLOSURE || args[2]->shape == CLOSURE))
      return fail(a, "SAFETY_ERASURE", "use a finite table for function equality");
    return value(a, (Abstract){.shape = SORT, .sort = t->op});
  case OP_REFL:
    return value(a, (Abstract){.shape = PROOF});
  case OP_SYMM:
  case OP_TRANS:
    if (args[0]->shape != PROOF || (t->op == OP_TRANS && args[1]->shape != PROOF))
      return fail(a, "SAFETY_ERASURE", "need static equality evidence");
    return args[0];
  case OP_CONG:
  case OP_TRANSPORT:
    return along(a, t, env, args);
  case OP_FLAG_YES:
  case OP_FLAG_NO:
    return number(a, BIT, t->op == OP_FLAG_YES, t->op == OP_FLAG_YES);
  case OP_NAT_ADD:
  case OP_NAT_SUB:
  case OP_NAT_MUL:
  case OP_NAT_DIV:
  case OP_NAT_EQ:
  case OP_NAT_LE:
    return arithmetic(a, t->op, args[0], args[1]);
  case OP_FLAG_IF:
    if (args[0]->shape != BIT) return fail(a, "SAFETY_CASE", "invalid case tag");
    return join(a, args[1], args[2]);
  case OP_FOLD_NAT:
    return fold(a, args[0], args[1], args[2]);
  case OP_FOLD_LIST:
  case OP_FOLD_FAMILY:
  case OP_UNFOLD:
    return fail(a, "SAFETY_WORK", "need a bounded step and work proof");
  case OP_LIST:
  case OP_NIL:
  case OP_CONS:
    return fail(a, "SAFETY_WORK", "give a list grade before use");
  case OP_PACK:
    if ((args[0]->shape != WORD && args[0]->shape != BIT)
        || (args[1]->shape != PROOF && args[1]->shape != OPAQUE))
      return fail(a, "SAFETY_ERASURE", "use finite Sigma for a data payload");
    return value(a, (Abstract){.shape = BOX, .witness = args[0], .payload = args[1]});
  case OP_WITNESS:
  case OP_PAYLOAD:
    if (args[0]->shape != BOX) return fail(a, "SAFETY_LAYOUT", "need checked pair");
    return t->op == OP_WITNESS ? args[0]->witness : args[0]->payload;
  case OP_UNIT:
  case OP_PROD:
  case OP_SUM:
  case OP_OPTION:
  case OP_FAMILY:
  case OP_UNIT_VAL:
  case OP_PAIR:
  case OP_INL:
  case OP_INR:
  case OP_NONE:
  case OP_SOME:
  case OP_CTOR:
  case OP_FIRST:
  case OP_SECOND:
  case OP_EITHER:
  case OP_OPTION_ELIM:
  case OP_PURE:
  case OP_MAP:
  case OP_BIND:
  case OP_FILTER:
  case OP_PROJ:
    break;
  }
  return fail(a, "SAFETY_FORM", "need an admitted source operation and layout");
}

static const Abstract *term_inner(Analysis *a, const Core *t, const Binding *env) {
  const Abstract *f, *x;
  unsigned i;
  switch (t->kind) {
  case CORE_NAT:
    return number(a, WORD, t->nat, t->nat);
  case CORE_VAR:
    for (i = 0; env && i < t->index; ++i) env = env->tail;
    return env ? env->value : fail(a, "SAFETY_TYPE", "unbound variable in source evidence");
  case CORE_GLOBAL:
    if (t->index >= a->m->def_count || a->m->defs[t->index].origin != ORIGIN_PROGRAM)
      return fail(a, "SAFETY_FORM", "the kit domain has no source admission");
    return evaluate(a, a->m->defs[t->index].body, NULL);
  case CORE_TRAP:
    return fail(a, "SAFETY_RANGE", "overflow during normalization");
  case CORE_LAM:
    if (t->a && !evaluate(a, t->a, env)) return NULL;
    return value(a, (Abstract){.shape = CLOSURE, .body = t->b, .env = env});
  case CORE_APP:
    f = evaluate(a, t->a, env);
    if (!f) return NULL;
    x = evaluate(a, t->b, env);
    if (x && x->shape == CLOSURE)
      return fail(a, "SAFETY_CLOSURE", "use a checked finite function table");
    return apply(a, f, x);
  case CORE_OP:
    return operation(a, t, env);
  case CORE_PI:
    x = evaluate(a, t->a, env);
    if (!x) return NULL;
    if (x->shape == SORT && (x->sort == OP_NAT || x->sort == OP_FLAG)
        && t->b->kind == CORE_UNIV && !t->b->nat)
      return value(a, (Abstract){.shape = FAMILY_SORT});
    if ((x->shape == UNIVERSE && !x->range.high) || x->shape == OPAQUE_SORT) {
      const Binding *scope;
      f = value(a, (Abstract){.shape = x->shape == UNIVERSE ? OPAQUE_SORT : OPAQUE});
      if (!f || !(scope = bind(a, env, f))) return NULL;
      f = evaluate(a, t->b, scope);
      if (!f) return NULL;
      if (f->shape == OPAQUE_SORT || f->shape == PI_SORT)
        return value(a, (Abstract){.shape = PI_SORT});
    }
    return fail(a, "SAFETY_CLOSURE", "use a checked finite table for a function");
  case CORE_UNIV:
    if (t->nat < 2) return number(a, UNIVERSE, t->nat, t->nat);
    return fail(a, "SAFETY_FORM", "static levels stop at Type 1");
  case CORE_SIGMA: {
    const Abstract *dom = evaluate(a, t->a, env);
    const Binding *scope;
    if (!dom) return NULL;
    if (dom->shape != SORT || (dom->sort != OP_NAT && dom->sort != OP_FLAG))
      return fail(a, "SAFETY_LAYOUT", "need a scalar witness");
    x = dom->sort == OP_NAT ? number(a, WORD, 0, UINT64_MAX) : number(a, BIT, 0, 1);
    if (!x || !(scope = bind(a, env, x))) return NULL;
    f = evaluate(a, t->b, scope);
    if (!f) return NULL;
    if (f->shape == OPAQUE_SORT) f = value(a, (Abstract){.shape = OPAQUE});
    else if (f->shape == SORT && f->sort == OP_EQ) f = value(a, (Abstract){.shape = PROOF});
    else return fail(a, "SAFETY_ERASURE", "unproved dependent data layout");
    return f ? value(a, (Abstract){.shape = BOX_SORT, .witness = x, .payload = f}) : NULL;
  }
  }
  return fail(a, "SAFETY_FORM", "this type needs a static judgment");
}

static const Abstract *evaluate(Analysis *a, const Core *term, const Binding *env) {
  const Abstract *v;
  if (!term) return fail(a, "SAFETY_TYPE", "missing source term");
  if (a->depth >= SOURCE_DEPTH) return fail(a, "SAFETY_STACK", "source stack bound exceeded");
  if (a->proof->steps >= SOURCE_STEPS) return fail(a, "SAFETY_WORK", "source work bound exceeded");
  ++a->proof->steps;
  if (++a->depth > a->proof->depth) a->proof->depth = a->depth;
  v = term_inner(a, term, env);
  --a->depth;
  return v;
}

static int definition(Analysis *a, const DefInfo *d) {
  const Core *type = d->annotation;
  const Binding *params = NULL;
  const Abstract *result = evaluate(a, d->body, NULL), *sort;
  unsigned n = 0;
  if (!result) return 0;
  while (type->kind == CORE_PI) {
    const Abstract *domain = evaluate(a, type->a, params), *arg;
    if (!domain) return 0;
    if (++n > ENTRY_PARAMS_MAX)
      return diag_fail(a->m->diag, "SAFETY_LAYOUT", d->name, "too many parameters");
    if (domain->shape == FAMILY_SORT) arg = value(a, (Abstract){.shape = FAMILY_VAR});
    else if (domain->shape == OPAQUE_SORT) arg = value(a, (Abstract){.shape = OPAQUE});
    else if (domain->shape == BOX_SORT)
      arg = value(a, (Abstract){.shape = BOX, .witness = domain->witness, .payload = domain->payload});
    else if (domain->shape == SORT && domain->sort == OP_FLAG) arg = number(a, BIT, 0, 1);
    else if (domain->shape == SORT && domain->sort == OP_NAT) arg = number(a, WORD, 0, UINT64_MAX);
    else return diag_fail(a->m->diag, "SAFETY_FORM", d->name, "need a bounded parameter type");
    if (!arg || !(params = bind(a, params, arg))) return 0;
    result = apply(a, result, arg);
    if (!result) return 0;
    type = type->b;
  }
  /* A closed value can store a checked Eq with its scalar witness.
     This does not present the whole dependent sum as a finite table. */
  if (type->kind == CORE_SIGMA && !n && result->shape == BOX) {
    const Abstract *dom = evaluate(a, type->a, params);
    if (!dom) return 0;
    if (dom->shape != SORT || (dom->sort != OP_NAT && dom->sort != OP_FLAG))
      return diag_fail(a->m->diag, "SAFETY_LAYOUT", d->name, "need a scalar witness");
    params = bind(a, params, result->witness);
    if (!params) return 0;
    sort = evaluate(a, type->b, params);
    if (!sort) return 0;
    if (sort->shape == SORT && sort->sort == OP_EQ && result->payload->shape == PROOF) return 1;
    return diag_fail(a->m->diag, "SAFETY_ERASURE", d->name, "need a checked equality payload");
  }
  sort = evaluate(a, type, params);
  if (!sort) return 0;
  if (sort->shape == SORT && sort->sort == OP_EQ && result->shape == PROOF) return 1;
  if (sort->shape == OPAQUE_SORT && result->shape == OPAQUE) return 1;
  if (!n && sort->shape == UNIVERSE &&
      (result->shape == UNIVERSE || result->shape == SORT || result->shape == PI_SORT
       || result->shape == FAMILY_SORT)) return 1;
  if (!entry_of(a->m, d->type, &a->proof->entry) || n != a->proof->entry.param_count
      || result->shape != (a->proof->entry.result_flag ? BIT : WORD))
    return diag_fail(a->m->diag, "SAFETY_LAYOUT", d->name, "no scalar entry layout");
  a->proof->output = result->range;
  a->proof->name = d->name;
  return 1;
}

int check_program(Arena *arena, const DeclList *decls, Machine *m, Diag *diag) {
  Analysis a = {.m = m};
  Admission *s;
  unsigned i;
  if (!elaborate_program(arena, decls, m, diag)) return 0;
  s = reserve(&a, sizeof *s);
  if (!s) return 0;
  s->proof = reserve(&a, (m->def_count + 1) * sizeof *s->proof);
  if (!s->proof) return 0;
  s->count = m->def_count;
  for (i = 0; i < m->def_count; ++i) {
    const DefInfo *d = m->defs + i;
    if (d->origin != ORIGIN_PROGRAM) continue;
    m->def = d->name;
    a.proof = s->proof + i;
    if (!definition(&a, d) || diag->set) return 0;
  }
  if (!certify(m, s)) return 0;
  m->def = NULL;
  m->admission = s;
  return 1;
}
