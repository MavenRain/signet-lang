#include "kernel/finite.h"
#include "kernel/base.h"

int charge(Kernel *k, uint64_t work) {
  if (work > k->work)
    return KFAIL(k, "KERNEL_WORK", "kernel work limit exceeded");
  k->work -= work;
  return 1;
}

void *kalloc(Kernel *k, size_t bytes) {
  void *mem = arena_alloc(k->m->arena, bytes);
  if (!mem) KFAIL(k, "OOM", "kernel allocation exceeds the host limit");
  return mem;
}

int named(const Term *t, const char *name) {
  return t && t->kind == TERM_VAR && !strcmp(t->name, name);
}

const Term *head(const Term *t) {
  while (t->kind == TERM_APP) t = t->left;
  return t;
}

int args(const Term *t, const char *name, unsigned n, const Term **a) {
  while (n) {
    if (t->kind != TERM_APP) return 0;
    a[--n] = t->right;
    t = t->left;
  }
  return named(t, name);
}

int kernel_name(const Machine *m, const char *name) {
  static const char *const words[] = {
    "I", "DimEq", "rev", "i0", "i1", "meet", "join",
    "Face", "FaceEq", "at0", "at1", "bothFaces", "eitherFace", "fullFace", "emptyFace",
    "OnDim", "Entails", "System", "system", "side", "voidSystem",
    "Path", "PathP", "path", "at", "On", "fill", "comp", "coe", "concat", "asTerm",
    "Index", "ix", "indexNat", "Equiv", "identityEquiv", "equiv", "perm", "forward", "backward",
    "Glue", "glue", "unglue", "ua", "pathEquiv", "uaEta",
    "Quot", "classes", "reps", "mkQuot", "relPath", "quotTrunc",
    "Descent", "descend", "fibers", "points", "over", "elimQuot", "motiveAt",
    "Trunc", "hide", "elimTrunc", "squash", "cases",
    "Presentation", "present", "Carrier", "cardinal", "caseSum", "sumTag", "inject",
    "caseOption", "BoundedList", "list", "headOf", "tailOf", "lengthOf",
    "foldIndex", "foldList", "foldTree",
    "Cofree", "coEmit", "coLabel", "coStop", "counit", "subtree", "emission", "stops", "prefix",
    "Duplicated", "duplicate", "mapCounit", "mapDuplicate", "mapLabels", "levels", "coUnfold",
    "filterBy", "onPoints", "Table", "table", "appTable",
    "Section", "mkSection", "fiberAt", "reindexSection",
    "CellSignature", "CellSort", "sorted", "construct", "observeCell",
    "CellAlgebra", "algebra", "foldCell",
    "History", "Hist", "finiteMonoid", "hUnit", "hLetter", "hProduct", "hObserve",
    "scanForward", "scanRight", "actOn", "hAction", "twistProduct", "swapSides",
    "signerHistory", "hState", "hSigners", "hCount", "hDuplicate"
  };
  const Static *s;
  size_t i;
  if (command_name(name) || (BASE_ENABLED && base_name(name))) return 1;
  for (i = 0; i < sizeof words / sizeof *words; ++i)
    if (!strcmp(name, words[i])) return 1;
  for (s = m->kernel ? m->kernel->defs : NULL; s; s = s->prev)
    if (!strcmp(name, s->decl->name)) return 1;
  return 0;
}

int kernel_form_name(const char *name) {
  static const char *const forms[] = {
    "graded", "steps", "yield", "halt", "sorts", "sortOf", "cells", "cell",
    "inputs", "rows", "observations", "observe", "images", "operands",
    "letters", "tokens", "readout"
  };
  size_t i;
  for (i = 0; i < sizeof forms / sizeof *forms; ++i)
    if (!strcmp(name, forms[i])) return 1;
  return 0;
}

static int fresh(Kernel *k, const char *name, const char *const *axes) {
  static const char *const forms[] = {
    "pure", "map", "bind"
  };
  size_t i;
  const Local *l;
  if (!name) return 1;
  for (l = k->locals; l; l = l->prev)
    if (l->name && !strcmp(name, l->name))
      return KFAIL(k, "BINDER_SCOPE", "use distinct finite parameter names");
  for (i = 0; i < k->axes; ++i)
    if (axes[i] && !strcmp(name, axes[i]))
      return KFAIL(k, "BINDER_SCOPE", "use distinct axis names");
  if (front_name_owner(k->m, name))
    return KFAIL(k, "BINDER_SCOPE", "use a fresh binder in place of %s", name);
  for (i = 0; i < sizeof forms / sizeof *forms; ++i)
    if (!strcmp(name, forms[i])) return KFAIL(k, "BINDER_SCOPE", "%s is a cell form", name);
  if (kernel_form_name(name))
    return KFAIL(k, "BINDER_SCOPE", "%s is a kernel form", name);
  return 1;
}

int binder_ok(Kernel *k, const char *name) {
  return fresh(k, name, k->names);
}

static int static_head(const Machine *m, const Term *t) {
  const Term *h = head(t);
  return h->kind == TERM_VAR && kernel_name(m, h->name);
}

static int contains_static(const Machine *m, const Term *t) {
  while (t->kind == TERM_APP || t->kind == TERM_SIGMA) {
    if (contains_static(m, t->right)) return 1;
    t = t->left;
  }
  return t->kind == TERM_VAR && kernel_name(m, t->name);
}

int kernel_type_form(const Machine *m, const Term *type) {
  const Term *result = type;
  if (!type) return 0;
  while (result->kind == TERM_PI) result = result->right;
  return named(head(result), "Path") || named(head(result), "PathP")
      || (type->kind == TERM_PI && named(type->left, "I"))
      || (finite_form(type) && contains_static(m, type)) || static_head(m, type);
}

static int is_proj(const Term *t) {
  return named(t, "payload") || named(t, "witness")
      || named(t, "first") || named(t, "second");
}

static int projected_static(const Machine *m, const Term *t) {
  if (t->kind != TERM_APP || !is_proj(t->left)) return 0;
  while (t->kind == TERM_APP && is_proj(t->left)) t = t->right;
  return static_head(m, t);
}

int kernel_handles(const Machine *m, const Decl *d) {
  return d->type && d->body && (kernel_type_form(m, d->type)
      || (d->type->kind == TERM_UNIV && finite_form(d->body))
      || (d->type->kind == TERM_VAR && word_head(m, head(d->body))
          && contains_static(m, d->body))
      || projected_static(m, d->body)
      || static_head(m, d->body));
}

const Static *lookup(Kernel *k, const Term *t) {
  const Static *s;
  for (s = k->defs; s; s = s->prev)
    if (named(t, s->decl->name)) return s;
  return NULL;
}

int images_of(Kernel *k, const Term *t, const Static *s, Dim **out) {
  const Term *a[DIM_MAX];
  unsigned i;
  if (!args(t, s->decl->name, s->arity, a))
    return KFAIL(k, "DIM_ARITY", "%s needs %u dimensions", s->decl->name, s->arity);
  *out = s->arity ? kalloc(k, s->arity * sizeof **out) : NULL;
  if (s->arity && !*out) return 0;
  for (i = 0; i < s->arity; ++i)
    if (!read_dim(k, a[i], *out + i)) return 0;
  return 1;
}

static int judgment(Kernel *k, const Term *type, const Term *body, Static *s) {
  const Term *a[3];
  const char *binders[DIM_MAX];
  Dim d, e;
  k->axes = 0;
  if (type->kind == TERM_PI) {
    const Term *r = type;
    while (r->kind == TERM_PI && named(r->left, "I")) r = r->right;
    if (r->kind == TERM_PI) return finite_law(k, type, body, s);
  }
  while (type->kind == TERM_PI && named(type->left, "I")) {
    if (body->kind != TERM_LAM || (body->left && !named(body->left, "I")))
      return KFAIL(k, "DIM_RULE", "expected a dimension abstraction");
    if (k->axes == DIM_MAX)
      return KFAIL(k, "DIM_LIMIT", "more than %u dimensions", DIM_MAX);
    if (!binder_ok(k, type->name) || !fresh(k, body->name, binders)) return 0;
    binders[k->axes] = body->name;
    k->names[k->axes++] = type->name;
    type = type->right;
    body = body->right;
  }
  s->arity = k->axes;
  if (named(type, "WordState") || named(type, "WordReply") || named(type, "Ticket"))
    return check_command(k, s, type, body);
  if (named(type, "CellSignature")) return check_signature(k, s, body);
  if (named(type, "History")) return check_history(k, s, body);
  if (args(type, "CellAlgebra", 1, a)) return check_algebra(k, s, a[0], body);
  if (named(type, "Presentation")) {
    if (k->axes) return KFAIL(k, "PRESENT_FORM", "a presentation must be closed");
    s->kind = STATIC_PRESENTATION;
    s->presentation = presentation(k, body);
    return s->presentation != NULL;
  }
  if (args(type, "Descent", 1, a)) return check_descent(k, s, a[0], body);
  if (args(type, "On", 2, a)) {
    const char *names[DIM_MAX];
    unsigned i;
    Dnf face;
    if (!read_face(k, a[0], &face)) return 0;
    memcpy(names, k->names, sizeof names);
    /* Even on empty support demand a well-formed term. */
    for (i = 0; i < (face.count ? face.count : 1); ++i) {
      const CType *ty;
      k->fixed = face.count ? face.terms[i] : 0;
      memcpy(k->names, names, sizeof names);
      ty = read_type(k, a[1]);
      if (!ty) return 0;
      memcpy(k->names, binders, k->axes * sizeof *binders);
      if (!check_cube(k, body, ty)) return 0;
    }
    k->fixed = 0;
    return 1;
  }
  if (named(head(type), "Path") || named(head(type), "PathP")
      || word_sort(k->m, type) || named(type, "ReplyCode") || named(head(type), "Index")
      || (BASE_ENABLED && (base_code(type) || block_form(type)))
      || named(head(type), "Equiv") || type->kind == TERM_UNIV
      || finite_form(type) || computed_set(k, type)) {
    const CType *ty = read_type(k, type);
    if (!ty) return 0;
    memcpy(k->names, binders, k->axes * sizeof *binders);
    s->kind = STATIC_CUBE;
    s->cube = check_cube(k, body, ty);
    return s->cube != NULL;
  }
  if (args(type, "System", 1, a)) {
    Dnf cover;
    if (!read_face(k, a[0], &cover)) return 0;
    memcpy(k->names, binders, k->axes * sizeof *binders);
    return check_system(k, cover, body);
  }
  if (named(type, "I") || named(type, "Face")) {
    memcpy(k->names, binders, k->axes * sizeof *binders);
    if (named(type, "Face")) {
      s->kind = STATIC_FACE;
      return read_face(k, body, &s->face);
    }
    s->kind = STATIC_DIM;
    return read_dim(k, body, &s->dim);
  }
  if (args(type, "OnDim", 3, a) && named(body, "refl")) {
    Dnf phi;
    if (!read_face(k, a[0], &phi) || !read_dim(k, a[1], &d) || !read_dim(k, a[2], &e))
      return 0;
    return agree_dim(k, phi, d, e) || KFAIL(k, "FACE_RESTRICT", "unequal on this face");
  }
  if ((args(type, "FaceEq", 2, a) || args(type, "Entails", 2, a)) && named(body, "refl")) {
    Dnf left, right;
    if (!read_face(k, a[0], &left) || !read_face(k, a[1], &right)) return 0;
    if (named(head(type), "Entails"))
      return entails(k, left, right) || KFAIL(k, "FACE_ENTAIL", "face not implied");
    return same_dnf(left, right) || KFAIL(k, "FACE_NEQ", "the faces differ");
  }
  if (!args(type, "DimEq", 2, a) || !named(body, "refl"))
    return KFAIL(k, "DIM_RULE", "use refl to compare two dimensions");
  if (!read_dim(k, a[0], &d) || !read_dim(k, a[1], &e)) return 0;
  return same_dim(d, e) || KFAIL(k, "DIM_NEQ", "the dimensions differ");
}

int kernel_check(Machine *m, const Decl *d, const Term **word) {
  Kernel *k = m->kernel;
  Static *s;
  const Code *sort;
#ifdef SIGNET_WORK_TEST
  extern void s5_account(const char *, uint64_t);
  s5_account(NULL,0);
#endif
  *word = NULL;
  if (!k) {
    k = arena_alloc(m->arena, sizeof *k);
    if (!k) return diag_fail(m->diag, "OOM", m->def, "no kernel context");
    m->kernel = k;
    k->m = m;
    k->work = KERNEL_WORK;
  }
  /* The current profile gives each declaration its own allowance.
     Retain the cumulative check when reading the two older formats. */
  if (PROTOCOL_ENABLED) k->work = PROTOCOL_WORK;
  s = kalloc(k, sizeof *s);
#ifdef SIGNET_EDITOR
  k->checking = s;
#endif
  if (!s || !judgment(k, d->type, d->body, s)) {
    k->axes = 0;
    return 0;
  }
  k->axes = 0;
#ifdef SIGNET_EDITOR
  k->checking = NULL;
#endif
  sort = s->kind == STATIC_CUBE ? word_sort(m, d->type) : NULL;
  if (m->diag->set) return 0;
  if (sort) {
    Term *lit = kalloc(k, sizeof *lit);
    uint64_t x = s->cube->data->points[0].value;
    if (!lit || s->arity || s->cube->data->count != 1)
      return KFAIL(k, "CUBE_ERASE", "expected a closed word");
    lit->line = d->body->line;
    lit->col = d->body->col;
    if (sort == &nat_code) {
      lit->kind = TERM_NAT;
      lit->nat = x;
    } else {
      lit->kind = TERM_VAR;
      lit->name = x ? "flagYes" : "flagNo";
    }
    *word = lit;
  }
  s->decl = d;
  s->prev = k->defs;
  k->defs = s;
#ifdef SIGNET_WORK_TEST
  s5_account(d->name,(PROTOCOL_ENABLED ? PROTOCOL_WORK : KERNEL_WORK)-k->work);
#endif
  return 1;
}
