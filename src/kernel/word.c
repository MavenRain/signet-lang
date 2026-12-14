#include "kernel/finite.h"
#include "front/check.h"
#include "safety/reply.h"

static unsigned definition(const Machine *m, const Term *h) {
  unsigned i;
  for (i = 0; i < m->def_count; ++i)
    if (m->defs[i].origin == ORIGIN_PROGRAM && named(h, m->defs[i].name)) return i;
  return m->def_count;
}

/* Only a small type that reduces to a scalar sort crosses this boundary. */
const Code *word_sort(Machine *m, const Term *t) {
  unsigned i;
  const Value *ty, *v;
  if (t->kind != TERM_VAR) return NULL;
  if (named(t, "Nat")) return &nat_code;
  if (named(t, "Flag")) return &flag_code;
  i = definition(m, t);
  if (i == m->def_count) return NULL;
  ty = m->defs[i].type;
  if (ty->kind != VAL_UNIV || ty->nat) return NULL;
  v = def_value(m, i);
  if (!v) return NULL;
  if (val_is(v, OP_NAT)) return &nat_code;
  if (val_is(v, OP_FLAG)) return &flag_code;
  return NULL;
}

static int binary(const Term *h) {
  return named(h, "natAdd") || named(h, "natSub") || named(h, "natMul")
      || named(h, "natDiv") || named(h, "natEq") || named(h, "natLe");
}

int word_head(const Machine *m, const Term *h) {
  return binary(h) || named(h, "flagIf") || definition(m, h) < m->def_count;
}

static const Cube *number(Kernel *k, const Term *op, const Term **a) {
  const Cube *left = at_code(k, &nat_code, a[0]), *right;
  uint64_t x, y;
  WordReply r;
  unsigned tag;
  if (!left) return NULL;
  right = at_code(k, &nat_code, a[1]);
  if (!right) return NULL;
  x = left->data->points[0].value;
  y = right->data->points[0].value;
  if (named(op, "natLe")) return scalar(k, &flag_code, x <= y);
  if (named(op, "natEq")) return scalar(k, &flag_code, x == y);
  if (named(op, "natDiv")) {
    if (y) return scalar(k, &nat_code, x / y);
    KFAIL(k, "SAFETY_DIVISOR", "division by zero in a word observation");
    return NULL;
  }
  tag = named(op, "natAdd") ? ADD_WORD : named(op, "natSub") ? SUB_WORD : MUL_WORD;
  r = checked_words((WordState){x, 0, 0}, tag, 1, &y);
  if (r.code == REPLY_OK) return scalar(k, &nat_code, r.after.value);
  KFAIL(k, "SAFETY_RANGE", "word observation is outside the Nat range");
  return NULL;
}

/* Every argument is a section at a fixed scalar type. The subsequent
   source pass checks the referenced definition on its whole domain. */
static const Cube *applied(Kernel *k, const Term *t, unsigned index) {
  Machine *m = k->m;
  const Term *a[ENTRY_PARAMS_MAX];
  const Value *v;
  unsigned i;
  Entry entry;
  if (!entry_of(m, m->defs[index].type, &entry)
      || !args(t, m->defs[index].name, entry.param_count, a)) {
    KFAIL(k, "CUBE_TYPE", "need a fully applied scalar entry");
    return NULL;
  }
  v = def_value(m, index);
  for (i = 0; v && i < entry.param_count; ++i) {
    const Code *code = entry.param_flag[i] ? &flag_code : &nat_code;
    const Cube *x = at_code(k, code, a[i]);
    const Value *input;
    uint64_t n;
    if (!x) return NULL;
    n = x->data->points[0].value;
    input = entry.param_flag[i] ? val_make(m, n ? OP_FLAG_YES : OP_FLAG_NO, 0, 0, NULL, NULL, NULL)
                                : val_nat(m, n);
    v = input ? apply_value(m, v, input) : NULL;
  }
  if (!v) return NULL;
  if (!entry.result_flag && v->kind == VAL_NAT) return scalar(k, &nat_code, v->nat);
  if (entry.result_flag && (val_is(v, OP_FLAG_NO) || val_is(v, OP_FLAG_YES)))
    return scalar(k, &flag_code, val_is(v, OP_FLAG_YES));
  KFAIL(k, "SAFETY_RANGE", "entry did not return a scalar");
  return NULL;
}

const Cube *word_term(Kernel *k, const Term *t) {
  const Term *h = head(t), *a[3];
  unsigned i;
  if (binary(h) && args(t, h->name, 2, a)) return number(k, h, a);
  if (args(t, "flagIf", 3, a)) {
    const Cube *flag = at_code(k, &flag_code, a[0]), *yes, *no;
    const Code *sort;
    if (!flag) return NULL;
    yes = check_cube(k, a[1], NULL);
    sort = value_code(k, yes);
    if (sort != &nat_code && sort != &flag_code) {
      KFAIL(k, "CUBE_TYPE", "word case needs Nat or Flag arms");
      return NULL;
    }
    no = at_code(k, sort, a[2]);
    return no ? (rank_of(flag) ? yes : no) : NULL;
  }
  if (!charge(k, k->m->def_count)) return NULL;
  i = definition(k->m, h);
  if (i < k->m->def_count) return applied(k, t, i);
  KFAIL(k, "CUBE_TERM", "expected a cubical term at %d:%d", t->line, t->col);
  return NULL;
}
