#include "editor/revision.h"
#include <string.h>

/* Only words, nondependent arrows between them and closed aliases
   for the word sorts. No result type in this fragment depends on a
   computed word. Use ordinary elaboration for every other term. */
static int word_type(const Value *v) {
  return val_is(v, OP_NAT) || val_is(v, OP_FLAG);
}

static int operation(Op op) {
  return op == OP_NAT || op == OP_FLAG || op == OP_FLAG_YES || op == OP_FLAG_NO
      || op == OP_NAT_ADD || op == OP_NAT_SUB || op == OP_NAT_MUL || op == OP_NAT_DIV
      || op == OP_NAT_EQ || op == OP_NAT_LE || op == OP_FLAG_IF || op == OP_FOLD_NAT;
}

static int admissible(const Batch *old, Machine *m, const DefInfo *from,
                      unsigned index, int in_type) {
  const DefInfo *to = m->defs + index;
  unsigned i;
  if (from->origin != ORIGIN_PROGRAM || to->origin != ORIGIN_PROGRAM) return 0;
  if (word_type(from->type))
    return word_type(to->type) && conv_values(m, 0, from->type, to->type);
  if (in_type && from->type->kind == VAL_UNIV && to->type->kind == VAL_UNIV &&
      from->type->nat == to->type->nat && from->value && word_type(from->value)) {
    const Value *v = def_value(m, index);
    return v && word_type(v) && conv_values(m, 0, from->value, v);
  }
  if (from->type->kind != VAL_PI || to->type->kind != VAL_PI) return 0;
  for (i = 0; i < old->count; ++i)
    if (old->items[i].scalar == from)
      return equal_word_signature(m, to->type, old->items[i].normal);
  return 0;
}

static const Core *redirect(const Batch *old, Machine *m, const Core *t,
                            int in_type, unsigned depth, unsigned *visits) {
  Core *c;
  unsigned i, index = 0;
  if (depth >= SG_DEPTH || ++*visits > SG_VISITS) return NULL;
  if (!in_type && t->inferred && t->inferred->kind == CORE_UNIV) return NULL;
  switch (t->kind) {
    case CORE_SIGMA: case CORE_TRAP: return NULL;
    case CORE_UNIV: case CORE_PI:
      if (!in_type) return NULL;
      break;
    case CORE_LAM:
      if (!in_type && t->a && t->a->kind == CORE_UNIV) return NULL;
      break;
    case CORE_VAR: case CORE_APP: case CORE_NAT: break;
    case CORE_OP:
      if (!operation(t->op)) return NULL;
      if (!in_type && (t->op == OP_NAT || t->op == OP_FLAG)) return NULL;
      break;
    case CORE_GLOBAL: {
      const DefInfo *from;
      if (t->index >= old->machine.def_count) return NULL;
      from = old->machine.defs + t->index;
      for (index = 0; index < m->def_count; ++index)
        if (!strcmp(m->defs[index].name, from->name)) break;
      if (index == m->def_count || !admissible(old, m, from, index, in_type)) return NULL;
      break;
    }
  }
  c = arena_alloc(m->arena, sizeof *c);
  if (!c) goto space;
  *c = *t;
  c->name = NULL;
  if (t->name && !(c->name = arena_strndup(m->arena, t->name, strlen(t->name)))) goto space;
  c->args = NULL;
  if (t->kind == CORE_GLOBAL) c->index = index;
  if (t->inferred && !(c->inferred = redirect(old, m, t->inferred, 1, depth+1, visits)))
    return NULL;
  if (t->a && !(c->a = redirect(old, m, t->a,
                                (t->kind == CORE_LAM || t->kind == CORE_PI) ? 1 : in_type,
                                depth+1, visits)))
    return NULL;
  if (t->b && !(c->b = redirect(old, m, t->b,
                                t->kind == CORE_PI ? 1 : in_type,
                                depth+1, visits)))
    return NULL;
  if (t->argc) {
    const Core **args = arena_alloc(m->arena, t->argc * sizeof *args);
    if (!args) goto space;
    for (i = 0; i < t->argc; ++i)
      if (!(args[i] = redirect(old, m, t->args[i], in_type, depth+1, visits))) return NULL;
    c->args = args;
  }
  return c;
space:
  diag_fail(m->diag, "OOM", m->def, "no space for substitution");
  return NULL;
}

static int same_shape(const Term *src, const Term *dst, unsigned depth) {
  if (!src && !dst) return 1;
  if (!src || !dst || src->kind != dst->kind || depth >= SG_DEPTH) return 0;
  return same_shape(src->left, dst->left, depth + 1) &&
         same_shape(src->right, dst->right, depth + 1);
}

static void copy_roles(const Term *src, const Term *dst) {
  if (!src || !dst) return;
  if (src->type_role && dst->type_role) *dst->type_role = *src->type_role;
  copy_roles(src->left, dst->left);
  copy_roles(src->right, dst->right);
}

int substitute_words(Revision *p, Machine *m, const Decl *d, size_t index) {
  unsigned i = p->source[index - p->first], visits = 0;
  const Object *before;
  const DefInfo *f;
  DefInfo r = {.name = d->name, .origin = ORIGIN_PROGRAM};
  if (i >= p->old->count || p->prior[i].supplied || !p->prior[i].affected) return 0;
  before = p->old->items + i;
  f = before->scalar;
  if (!f || before->kernel || strcmp(d->name, f->name) ||
      (!word_type(f->type) && f->type->kind != VAL_PI)) return 0;
  if (!same_shape(before->decl->type, d->type, 0) || !same_shape(before->decl->body, d->body, 0))
    return 0;
  r.annotation = redirect(p->old, m, f->annotation, 1, 0, &visits);
  if (!r.annotation) return 0;
  r.body = redirect(p->old, m, f->body, 0, 0, &visits);
  if (!r.body) return 0;
  r.type = eval_core(m, NULL, r.annotation);
  if (!r.type || !equal_word_signature(m, r.type, before->normal)) return 0;
  copy_roles(before->decl->type, d->type);
  copy_roles(before->decl->body, d->body);
  /* Do not copy a value, an admission or a proof. */
  m->defs[m->def_count++] = r;
  ++p->reused;
  return 1;
}
