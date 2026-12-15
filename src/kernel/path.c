#include "kernel/finite.h"
#include "kernel/base.h"

static const Code *primitive(Kernel *k, const Term *t) {
  const Code *base = BASE_ENABLED ? base_code(t) : NULL;
  if (base) return base;
  if (named(t, "ReplyCode")) return &reply_code;
  return word_sort(k->m, t);
}

int push_axis(Kernel *k, const Term *binder) {
  if (binder->kind != TERM_LAM || (binder->left && !named(binder->left, "I")))
    return KFAIL(k, "CUBE_BINDER", "expected a dimension abstraction at %d:%d",
                 binder->line, binder->col);
  if (!binder_ok(k, binder->name)) return 0;
  if (k->axes >= DIM_MAX) return KFAIL(k, "DIM_LIMIT", "more than %u dimensions", DIM_MAX);
  if (!width(k, k->axes + 1)) return 0;
  k->names[k->axes++] = binder->name;
  return 1;
}

const CType *family(Kernel *k, const Term *binder) {
  const CType *r;
  if (!push_axis(k, binder)) return NULL;
  r = read_type(k, binder->right);
  --k->axes;
  return r;
}

const Cube *apply_path(Kernel *k, const Cube *p, Dim at) {
  Pull *q;
  if (!p) return NULL;
  if (p->type->tag != C_PATH) {
    KFAIL(k, "PATH_APPLY", "at needs a path");
    return NULL;
  }
  q = specialize(k, at);
  return cube(k, pull_type(k, p->type->over, q), pull_grid(k, p->data, q));
}

/* Use the same universe elimination in declarations and nested types. */
int computed_set(Kernel *k, const Term *t) {
  const Term *h = head(t);
  return named(h, "Glue") || named(h, "at") || named(h, "Quot")
    || named(h, "motiveAt") || named(h, "Trunc") || named(h, "asTerm")
    || named(h, "comp") || named(h, "coe") || lookup(k, h);
}

static const CType *form(Kernel *k, const Term *t) {
  const Term *a[3];
  const CType *base;
  CType *ty;
  const Code *code = primitive(k, t);
  if (code) return element(k, constant(k, object(code)));
  if (BASE_ENABLED && block_form(t)) return block_type(k, t);
  if (args(t, "Prod", 2, a)) return product_type(k, a[0], a[1]);
  if (finite_form(t)) {
    code = form_code(k, t);
    return code ? element(k, constant(k, object(code))) : NULL;
  }
  if (args(t, "Index", 1, a) && a[0]->kind == TERM_NAT) {
    code = index_code(k, a[0]->nat);
    return code ? element(k, constant(k, object(code))) : NULL;
  }
  if (t->kind == TERM_UNIV && t->nat == 0) return &universe;
  if (computed_set(k, t)) {
    const Cube *type = check_cube(k, t, &universe);
    return type ? element(k, type->data) : NULL;
  }
  if (args(t, "Equiv", 2, a)) {
    const Grid *src = small(k, a[0]);
    return src ? equivalence(k, src, small(k, a[1])) : NULL;
  }
  if (args(t, "Path", 3, a) || args(t, "PathP", 3, a)) {
    unsigned i;
    ty = kalloc(k, sizeof *ty);
    if (!ty) return NULL;
    ty->tag = C_PATH;
    if (named(head(t), "PathP")) ty->over = family(k, a[0]);
    else {
      base = read_type(k, a[0]);
      if (!base) return NULL;
      ty->over = pull_type(k, base, weaken(k, width(k, k->axes)));
    }
    if (!ty->over) return NULL;
    for (i = 0; i < 2; ++i) {
      const CType *fiber = pull_type(k, ty->over, specialize(k, endpoint(i)));
      if (!fiber) return NULL;
      ty->end[i] = check_cube(k, a[i + 1], fiber);
      if (!ty->end[i]) return NULL;
    }
    return ty;
  }
  KFAIL(k, "CUBE_TYPE", "expected an admitted family at %d:%d", t->line, t->col);
  return NULL;
}

const CType *read_type(Kernel *k, const Term *t) {
  const CType *r;
  if (k->depth >= 128) {
    KFAIL(k, "CUBE_LIMIT", "type nesting exceeds 128");
    return NULL;
  }
  if (!charge(k, 1)) return NULL;
  ++k->depth;
  r = form(k, t);
  --k->depth;
#ifdef SIGNET_EDITOR
  if (r && !record_judgment(k, t, J_FORM, r)) return NULL;
#endif
  return r;
}

/* Fill the family j |-> Path A x (q at j), starting with p. */
static const Cube *concatenate(Kernel *k, const Cube *p, const Cube *q) {
  const Cube *x, *square;
  CType *sides;
  Pull *w;
  System empty = {0};
  if (!p || !q) return NULL;
  if (p->type->tag != C_PATH || q->type->tag != C_PATH ||
      !same_cube(k, p->type->end[1], q->type->end[0])) {
    KFAIL(k, "PATH_MIDDLE", "expected paths with a common endpoint");
    return NULL;
  }
  w = weaken(k, width(k, k->axes));
  x = pull_cube(k, p->type->end[0], w);
  if (!x || !same_type(k, p->type->over, x->type)
      || !same_type(k, q->type->over, x->type)) {
    KFAIL(k, "PATH_FAMILY", "concat requires one constant family");
    return NULL;
  }
  sides = kalloc(k, sizeof *sides);
  if (!sides) return NULL;
  sides->tag = C_PATH;
  sides->over = pull_type(k, x->type, weaken(k, w->size));
  sides->end[0] = x;
  sides->end[1] = cube(k, q->type->over, q->data);
  if (!sides->over || !sides->end[1]) return NULL;
  square = fill(k, sides, p, &empty);
  return square ? square->type->end[1] : NULL;
}

static const Cube *evaluate(Kernel *k, const Term *t, const CType *ty) {
  const Static *s = lookup(k, head(t));
  const Code *code = primitive(k, t);
  const Local *l;
  const Term *a[3];
  for (l = k->locals; l; l = l->prev)
    if (l->name && named(t, l->name)) return scalar(k, l->sort, l->rank);
  if (args(t, "asTerm", 2, a)) {
    const CType *annotation = read_type(k, a[0]);
    return annotation ? check_cube(k, a[1], annotation) : NULL;
  }
  if (args(t, "Quot", 3, a)) return quot_type(k, a[0], a[1], a[2]);
  if (args(t, "Trunc", 1, a)) return trunc_type(k, a[0], NULL);
  if (args(t, "hide", 2, a)) return trunc_type(k, a[0], a[1]);
  if (args(t, "squash", 2, a)) return squash(k, a[0], a[1]);
  if (args(t, "elimTrunc", 3, a)) return trunc_elim(k, a[0], a[1], a[2]);
  if (args(t, "mkQuot", 2, a)) return mk_quot(k, a[0], a[1]);
  if (args(t, "elimQuot", 2, a) || args(t, "motiveAt", 2, a))
    return elim_quot(k, a, named(head(t), "motiveAt"));
  if (args(t, "relPath", 3, a) || args(t, "quotTrunc", 3, a))
    return quot_path(k, a, named(head(t), "quotTrunc"));
  if (args(t, "ua", 1, a)) return ua(k, check_cube(k, a[0], NULL));
  if (args(t, "uaEta", 1, a)) return ua_eta(k, check_cube(k, a[0], NULL));
  if (args(t, "pathEquiv", 1, a)) return path_equiv(k, check_cube(k, a[0], NULL));
  if (named(head(t), "Glue")) {
    const Gluing *gl = gluing(k, t);
    return gl ? cube(k, &universe, gl->types) : NULL;
  }
  if (args(t, "glue", 3, a)) return glued(k, a[0], a[1], a[2]);
  if (args(t, "unglue", 2, a)) return glued(k, a[0], a[1], NULL);
  if (named(head(t), "equiv") || named(t, "identityEquiv"))
    return read_equiv(k, t, ty);
  if (args(t, "forward", 2, a) || args(t, "backward", 2, a))
    return map_equiv(k, check_cube(k, a[0], NULL), a[1], named(head(t), "backward"));
  if (args(t, "Index", 1, a)) return cube(k, &universe, small(k, t));
  if (args(t, "ix", 2, a) && a[0]->kind == TERM_NAT && a[1]->kind == TERM_NAT)
    return scalar(k, index_code(k, a[0]->nat), a[1]->nat);
  if (args(t, "indexNat", 1, a)) {
    const Cube *v = check_cube(k, a[0], NULL);
    const Code *c;
    if (!v) return NULL;
    if (v->type->tag != C_DATA ||
        (c = v->type->family->points[0].code)->tag != SET_INDEX ||
        !same_grid(k, v->type->family, constant(k, object(c)))) {
      KFAIL(k, "CUBE_TYPE", "indexNat needs a fixed index type");
      return NULL;
    }
    return cube(k, element(k, constant(k, object(&nat_code))), v->data);
  }
  if (args(t, "concat", 2, a)) {
    const Cube *p = check_cube(k, a[0], NULL);
    return p ? concatenate(k, p, check_cube(k, a[1], NULL)) : NULL;
  }
  if (args(t, "fill", 3, a) || args(t, "comp", 3, a) || args(t, "coe", 2, a)) {
    const CType *over = family(k, a[0]);
    const CType *initial = pull_type(k, over, specialize(k, endpoint(0)));
    const Cube *cap, *line;
    System sys = {0};
    if (!initial) return NULL;
    cap = check_cube(k, a[1], initial);
    if (!cap || (!named(head(t), "coe") && !read_system(k, a[2], &sys))) return NULL;
    line = fill(k, over, cap, &sys);
    return named(head(t), "fill") ? line : apply_path(k, line, endpoint(1));
  }
  if (args(t, "at", 2, a)) {
    Dim d;
    const Cube *p = check_cube(k, a[0], NULL);
    if (!p || !read_dim(k, a[1], &d)) return NULL;
    return apply_path(k, p, d);
  }
  if (args(t, "path", 1, a) && ty && ty->tag == C_PATH) {
    const Cube *inside, *result;
    int i;
    if (!push_axis(k, a[0])) return NULL;
    inside = check_cube(k, a[0]->right, ty->over);
    --k->axes;
    if (!inside) return NULL;
    result = cube(k, ty, inside->data);
    for (i = 0; i < 2; ++i) {
      if (!same_cube(k, apply_path(k, result, endpoint(i)), ty->end[i])) {
        KFAIL(k, "PATH_ENDPOINT", "the line has the wrong endpoint at i%d", i);
        return NULL;
      }
    }
    return result;
  }
  if (s && s->instances) return instantiate(k, t, s);
  if (s && s->kind == STATIC_CUBE) {
    Dim *images;
    if (!images_of(k, t, s, &images)) return NULL;
    return pull_cube(k, s->cube, reindex(k, s->arity, images));
  }
  if (t->kind == TERM_UNIV) {
    KFAIL(k, "CUBE_LEVEL", "a universe is not an element of the small universe");
    return NULL;
  }
  if (code) return cube(k, &universe, constant(k, object(code)));
  if (BASE_ENABLED && head(t)->kind == TERM_VAR && base_name(head(t)->name))
    return base_term(k, t);
  if (head(t)->kind == TERM_VAR && command_name(head(t)->name)) return command_observation(k, t);
  if (t->kind == TERM_NAT || named(t, "flagYes") || named(t, "flagNo")) {
    uint64_t x = t->kind == TERM_NAT ? t->nat : (uint64_t)named(t, "flagYes");
    const Code *c = t->kind == TERM_NAT ? &nat_code : &flag_code;
    return scalar(k, c, x);
  }
  if (named(t, "refl") && ty && ty->tag == C_PATH) {
    Pull *p = weaken(k, width(k, k->axes));
    if (!same_type(k, ty->over, pull_type(k, ty->end[0]->type, p))
        || !same_cube(k, ty->end[0], ty->end[1])) {
      KFAIL(k, "PATH_ENDPOINT", "refl needs equal endpoints in a constant family");
      return NULL;
    }
    return cube(k, ty, pull_grid(k, ty->end[0]->data, p));
  }
  return finite_term(k, t, ty);
}

const Cube *check_cube(Kernel *k, const Term *t, const CType *expected) {
  const Cube *c;
  if (k->depth >= 128) {
    KFAIL(k, "CUBE_LIMIT", "term nesting exceeds 128");
    return NULL;
  }
  if (!charge(k, 1)) return NULL;
  ++k->depth;
  c = evaluate(k, t, expected);
  --k->depth;
  if (k->m->diag->set || (c && !coherent(k, c))) return NULL;
  if (c && expected && !same_type(k, c->type, expected)) {
    KFAIL(k, "CUBE_TYPE", "wrong fiber at %d:%d", t->line, t->col);
    return NULL;
  }
#ifdef SIGNET_EDITOR
  if (c && !record_judgment(k, t, J_CUBE, c->type)) return NULL;
#endif
  return c;
}
