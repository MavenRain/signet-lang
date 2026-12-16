#include "editor/wire.h"
#include "editor/revision.h"
#include "kernel/finite.h"
#if defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
#include "kernel/base.h"
#endif

typedef struct {
  Writer w;
  Batch *batch;
  unsigned index;
  int in_type, has_equality;
  Reference **tail;
  const char *bound[SG_DEPTH];
  unsigned work;
} Resolver;

static int target(Resolver *r, const char *name, unsigned *index) {
  unsigned i;
  for (i = 0; i < r->index; ++i)
    if (!strcmp(name, r->batch->items[i].decl->name)) {
      *index = i;
      return 1;
    }
  return 0;
}

/* Some kernel forms are legal only inside another production. Treat
   their tags as reserved in an editor namespace to avoid capture. */
int builtin_symbol(const char *name) {
  return kernel_form_name(name) || front_name_owner(&(Machine){0}, name) != NULL;
}

static void symbol(Resolver *r, const Term *t, unsigned level) {
  unsigned i;
  for (i = level; i; --i) {
    if (r->bound[i-1] && !strcmp(r->bound[i-1], t->name)) {
      byte(&r->w, LOCAL);
      byte(&r->w, 0);
      u32(&r->w, level - i);
      return;
    }
  }
  if (target(r, t->name, &i)) {
    Reference *ref = arena_alloc(r->w.a, sizeof *ref);
    if (!ref) {
      diag_fail(r->w.d, "OOM", r->w.name, "no space for reference");
      return;
    }
    ref->index = i;
    ref->in_type = r->in_type;
    *r->tail = ref;
    r->tail = &ref->next;
    byte(&r->w, GLOBAL);
    byte(&r->w, 0);
    put(&r->w, r->batch->items[i].hash.b, 32);
    return;
  }
  if (!builtin_symbol(t->name)) {
    diag_fail(r->w.d, "DB_REFERENCE", r->w.name, "no checked meaning for %.63s", t->name);
    return;
  }
  byte(&r->w, SYMBOL);
  byte(&r->w, 0);
  put(&r->w, t->name, (unsigned)strlen(t->name));
}

static void syntax(Resolver *r, const Term *t, unsigned level, unsigned depth) {
  Writer *w = &r->w;
  unsigned start = w->n;
  int context = r->in_type;
  if (w->d->set) return;
  if (!t || depth >= SG_DEPTH || ++r->work > SG_VISITS) {
    diag_fail(w->d, "DB_LIMIT", w->name, "term depth or work limit");
    return;
  }
  if (t->type_role && *t->type_role) r->in_type = 1;
  u32(w, 0);
  switch (t->kind) {
    case TERM_VAR: symbol(r, t, level); break;
    case TERM_NAT:
    case TERM_UNIV:
      byte(w, t->kind == TERM_NAT ? NUMBER : LEVEL);
      byte(w, 0);
      u64(w, t->nat);
      break;
    case TERM_APP:
      byte(w, APPLY);
      byte(w, 2);
      syntax(r, t->left, level, depth + 1);
      syntax(r, t->right, level, depth + 1);
      break;
    case TERM_LAM:
    case TERM_PI:
    case TERM_SIGMA:
      byte(w, t->kind == TERM_LAM ? BIND : t->kind == TERM_PI ? ARROW : SIGMA);
      byte(w, t->left ? 2 : 1);
      if (t->left) {
        int save = r->in_type;
        r->in_type = 1;
        syntax(r, t->left, level, depth + 1);
        r->in_type = save;
      }
      r->bound[level] = t->name;
      syntax(r, t->right, level + 1, depth + 1);
      break;
  }
  r->in_type = context;
  finish_field(w, start);
}

/* The same grammar stores the result of quotation and the checked core.
   Only the latter has globals and subterm type annotations. */
static void quoted(Resolver *r, const Core *t, unsigned depth) {
  Writer *w = &r->w;
  unsigned start = w->n, j;
  if (w->d->set) return;
  if (!t || depth >= SG_DEPTH || ++r->work > SG_VISITS) {
    diag_fail(w->d, "DB_LIMIT", w->name, "normal form exceeds the limit");
    return;
  }
  u32(w, 0);
  byte(w, 32 + t->kind);
  byte(w, t->inferred != NULL);
  if (t->inferred) quoted(r, t->inferred, depth + 1);
  switch (t->kind) {
    case CORE_VAR: u32(w, t->index); break;
    case CORE_NAT:
    case CORE_UNIV: u64(w, t->nat); break;
    case CORE_LAM:
    case CORE_PI:
    case CORE_SIGMA:
    case CORE_APP:
      byte(w, t->a ? 2 : 1);
      if (t->a) quoted(r, t->a, depth + 1);
      quoted(r, t->b, depth + 1);
      break;
    case CORE_OP:
      if (t->op == OP_EQ) r->has_equality = 1;
      byte(w, t->op);
      u32(w, t->inst);
      u32(w, t->field);
      byte(w, (t->a ? 1 : 0) + (t->b ? 2 : 0));
      if (t->a) quoted(r, t->a, depth + 1);
      if (t->b) quoted(r, t->b, depth + 1);
      u32(w, t->argc);
      for (j = 0; j < t->argc && !w->d->set; ++j) quoted(r, t->args[j], depth + 1);
      break;
    case CORE_GLOBAL:
      if (t->index >= r->batch->machine.def_count ||
          !target(r, r->batch->machine.defs[t->index].name, &j)) {
        diag_fail(w->d, "DB_REFERENCE", w->name, "missing checked definition");
        break;
      }
      put(w, r->batch->items[j].hash.b, 32);
      break;
    case CORE_TRAP:
      diag_fail(w->d, "DB_NORMAL", w->name, "trap in a normal form");
      break;
  }
  finish_field(w, start);
}

static int word_arrow(const Core *nf, unsigned depth) {
  if (!nf || depth >= SG_DEPTH) return 0;
  if (nf->kind == CORE_PI)
    return word_arrow(nf->a, depth+1) && word_arrow(nf->b, depth+1);
  return nf->kind == CORE_OP && (nf->op == OP_NAT || nf->op == OP_FLAG);
}

/* Quote only the new closure in the new machine. Indices from the
   previous machine cannot select a definition in this machine. */
int equal_word_signature(Machine *m, const Value *type, Bytes previous) {
  const Core *nf = quote_value(m, 0, type);
  Resolver r = {.w = {.a = m->arena, .d = m->diag, .name = m->def}};
  if (!word_arrow(nf, 0)) return 0;
  quoted(&r, nf, 0);
  return !m->diag->set && same_bytes(previous, written(&r.w));
}

/* A closed kernel word and a scalar word have the same signature.
   Use this rule in both the object and query paths. */
int scalar_sort(const CType *type, Writer *w) {
  const Code *c = type->tag == C_DATA ? type->family->points[0].code : NULL;
  if (type->tag == C_UNIVERSE || c == &nat_code || c == &flag_code) {
    Core t = {.kind = c ? CORE_OP : CORE_UNIV, .op = c == &flag_code ? OP_FLAG : OP_NAT};
    Resolver r = {.w = *w};
    r.w.n = 0;
    quoted(&r, &t, 0);
    *w = r.w;
    return 1;
  }
  return 0;
}

static int resolve(Batch *b, unsigned i, const Decl *decl, Revision *p) {
  Object *o = b->items + i;
  Writer blank = {.a = b->machine.arena, .d = b->machine.diag, .name = decl->name};
  Resolver r = {.w = blank, .batch = b, .index = i, .in_type = 1, .tail = &o->refs};
  unsigned j;
  o->decl = decl;
  if (b->machine.kernel) {
    const Static *s;
    for (s = b->machine.kernel->defs; s; s = s->prev)
      if (s->decl == decl) o->kernel = s;
  }
  for (j = 0; j < b->machine.def_count; ++j)
    if (!strcmp(b->machine.defs[j].name, decl->name)) o->scalar = b->machine.defs + j;
  if (decl->type) syntax(&r, decl->type, 0, 0);
  else if (o->scalar) quoted(&r, o->scalar->annotation, 0);
  else return diag_fail(r.w.d, "TYPE_INFER", decl->name, "missing inferred type");
  o->syntax = written(&r.w);
  r.in_type = 0;
  r.w = blank;
  if (o->kernel) {
    Writer nf = blank;
    if (!kernel_record(b, i, &r.w, &nf)) return 0;
    o->normal = written(&nf);
  }
  if (o->scalar) {
    Writer trace = r.w;
    r.w = blank;
    quoted(&r, quote_value(&b->machine, 0, o->scalar->type), 0);
    o->normal = written(&r.w);
    r.w = trace;
    quoted(&r, o->scalar->annotation, 0);
    quoted(&r, o->scalar->body, 0);
  }
  o->inferred = written(&r.w);
  /* Include equality under a binder, in a pair or in a subterm type. */
  if (r.has_equality) o->obligations |= PROOF | TEST;
  r.w = blank;
  byte(&r.w, SG_FORMAT);
  byte(&r.w, decl->type != NULL);
  field(&r.w, o->syntax);
  syntax(&r, decl->body, 0, 0);
  field(&r.w, o->inferred);
  field(&r.w, o->normal);
  o->code = written(&r.w);
  {
    const Reference *ref;
    Writer links = blank;
    for (ref = o->refs; ref; ref = ref->next) u32(&links, ref->index);
    o->links = written(&links);
  }
  if (r.w.d->set) return 0;
  if (p->old && p->source[i] < p->old->count && !p->prior[p->source[i]].affected) {
    const Object *kept = p->old->items + p->source[i];
    if (!same_bytes(kept->code, o->code) || !same_bytes(kept->normal, o->normal))
      return diag_fail(r.w.d, "DB_GRAPH", decl->name, "changed bytes outside the closure");
    o->hash = kept->hash;
    o->type = kept->type;
  } else {
    o->hash = identify(CODE_ID, o->code);
    o->type = identify(TYPE_ID, o->normal);
    ++p->hashed;
  }
  o->representative = i;
  for (j = 0; j < i; ++j) {
    const Object *p = b->items + j;
    if (digest_eq(p->hash, o->hash)) o->representative = p->representative;
    if (digest_eq(p->hash, o->hash) && p->kernel && o->kernel &&
        (p->kernel->signature != o->kernel->signature || p->kernel->history != o->kernel->history))
      return diag_fail(r.w.d, "DB_NOMINAL", decl->name, "use an alias for this package");
    if ((digest_eq(p->hash, o->hash) && !same_bytes(p->code, o->code))
        || (digest_eq(p->type, o->type) && !same_bytes(p->normal, o->normal)))
      return diag_fail(r.w.d, "DB_COLLISION", decl->name, "different bytes for one hash");
  }
  return 1;
}

/* A binder group can share one annotation in the parser. Expand that
   sharing so each judgment has a portable preorder position. */
static const Term *indexed_term(Arena *a, const Term *t, Diag *d, const char *name,
                            unsigned depth, unsigned *n) {
  struct Indexed { Term term; unsigned char role; } *node;
  Term *p;
  if (!t || d->set) return NULL;
#if defined(SIGNET_PROFILE_2) || defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
  /* An opening or key can occur under a projection, proof or binder.
     Check all syntax before constructing any stored object. */
  if (named(t,"Opening") || named(t,"opening") || named(t,"commit") || named(t,"checkOpening")
      || named(t,"KeyWitness") || named(t,"keyWitness") || named(t,"publicKey")) {
    diag_fail(d, "DB_PRIVATE", name, "keep key and opening operations outside the editor");
    return NULL;
  }
#endif
#if defined(SIGNET_PROFILE_3) || defined(SIGNET_PROFILE_4)
  if (named(t,"Ticket") || named(t,"slot") || named(t,"tryOnce") || named(t,"Commitment")
      || named(t,"commitDigest") || (t->kind == TERM_VAR && protocol_name(t->name)
          && !named(t,"Site") && !named(t,"chainSite") && !named(t,"offlineSite")
          && !named(t,"instanceDigest") && !named(t,"hasQuorum"))) {
    diag_fail(d,"DB_PRIVATE",name,"keep protocol data and key use outside the editor");
    return NULL;
  }
#endif
#ifdef SIGNET_PROFILE_4
  if (t->kind == TERM_VAR && manifest_name(t->name) && !manifest_public_name(t->name)) {
    diag_fail(d,"DB_PRIVATE",name,"keep policy manifest witnesses outside the editor");
    return NULL;
  }
#endif
  if (depth >= SG_DEPTH || ++*n > SG_VISITS) {
    diag_fail(d, "DB_LIMIT", name, "syntax tree is too large");
    return NULL;
  }
  node = arena_alloc(a, sizeof *node);
  if (!node) {
    diag_fail(d, "OOM", name, "no space for syntax");
    return NULL;
  }
  p = &node->term;
  *p = *t;
  p->type_role = &node->role;
  p->position = *n;
  p->left = indexed_term(a, t->left, d, name, depth + 1, n);
  p->right = indexed_term(a, t->right, d, name, depth + 1, n);
  return p;
}

Batch *checked_text(Arena *a, const char *text, size_t n, Diag *d) {
  Revision p = {0};
  return prepare_revision(a, &p, text, n, d) ? checked_revision(a, &p, d) : NULL;
}

Batch *checked_list(Arena *a, DeclList list, Diag *d) {
  Revision p = {.list = list};
  return checked_revision(a, &p, d);
}

Batch *checked_revision(Arena *a, Revision *p, Diag *d) {
  DeclList list = p->list;
  Batch *b;
  IrProgram prog;
  size_t first = 0;
  unsigned i;
  while (first < list.count && list.items[first].origin == ORIGIN_DOMAIN) ++first;
  if (list.count == first || list.count - first > SG_DEFS) {
    diag_fail(d, "DB_LIMIT", NULL, "definition count out of range");
    return NULL;
  }
  b = arena_alloc(a, sizeof *b);
  if (!b || !(b->items = arena_alloc(a, (list.count - first) * sizeof *b->items))) {
    diag_fail(d, "OOM", NULL, "no space for checked objects");
    return NULL;
  }
  b->count = (unsigned)(list.count - first);
  p->partial = b;
  p->first = first;
  list.revision = p->old ? p : NULL;
  for (i = 0; i < b->count; ++i) {
    Decl *decl = list.items + first + i;
    unsigned count = 0;
    if (strlen(decl->name) > SG_NAME) {
      p->failed = decl;
      diag_fail(d, "REFUSE_NAME", decl->name, "long name");
      return NULL;
    }
    decl->type = indexed_term(a, decl->type, d, decl->name, 0, &count);
    decl->body = indexed_term(a, decl->body, d, decl->name, 0, &count);
    if (d->set) {
      p->failed = decl;
      return NULL;
    }
  }
  if (!check_program(a, &list, &b->machine, d) || !lower_program(&b->machine, &prog)) return NULL;
  for (i = 0; i < prog.func_count; ++i)
    if (!verify_entry(prog.funcs + i, d)) return NULL;
  for (i = 0; i < b->count; ++i) {
    const Decl *decl = list.items + first + i;
    if (builtin_symbol(decl->name)) {
      p->failed = decl;
      diag_fail(d, "REFUSE_NAME", decl->name, "reserved editor name");
      return NULL;
    }
    if (!resolve(b, i, decl, p)) {
      p->failed = decl;
      return NULL;
    }
  }
  if (!complete_repairs(p, b, d)) return NULL;
  return construct_graph(b, d) ? b : NULL;
}

/* Diagnostics only. A failure in a body can still leave a checked
   annotation. Never substitute a guess for a missing type. */
Bytes attempted_type(const Revision *p, const char *name) {
  Batch *b = p->partial;
  Diag d = {0};
  const Value *ty = NULL;
  unsigned i;
  if (b) {
    Machine m = b->machine;
    Resolver r = {.w = {.a = m.arena, .d = &d, .name = name}, .batch = b};
    m.diag = &d;
    m.fuel = EVAL_FUEL_STEPS;
    for (i = 0; i < b->count; ++i) {
      const Object *o = b->items + i;
      if (o->decl && o->normal.n && !strcmp(o->decl->name, name)) return o->normal;
    }
    if (m.def && !strcmp(m.def, name)) ty = m.current_type;
    if (!m.current_decl) {
      for (i = 0; i < m.def_count; ++i)
        if (m.defs[i].origin == ORIGIN_PROGRAM && !strcmp(m.defs[i].name, name))
          ty = m.defs[i].type;
    }
    if (ty) {
      const Core *nf = quote_value(&m, 0, ty);
      if (nf) quoted(&r, nf, 0);
      if (!d.set) return written(&r.w);
    }
    /* A path can have valid endpoints as data even when refl fails.
       Form the proposed signature in the checked prefix. Discard the
       query if formation itself fails. It adds no term or evidence. */
    if (m.def && !strcmp(m.def, name) && m.kernel && m.kernel->checking) {
      for (i = 0; i < b->count; ++i) {
        const Decl *decl = p->list.items + p->first + i;
        if ((m.current_decl ? decl == m.current_decl : !strcmp(decl->name, name)) && decl->type) {
          Batch view = *b;
          Revision copy = *p;
          Kernel k = *m.kernel;
          unsigned j;
          k.m = &view.machine;
          k.checking = NULL;
          k.work = KERNEL_WORK;
          view.machine = m;
          view.machine.kernel = &k;
          view.count = i;
          view.items = i ? arena_alloc(m.arena, i * sizeof *view.items) : NULL;
          if (i && !view.items) return (Bytes){0};
          for (j = 0; j < i; ++j) {
            const Decl *prev = p->list.items + p->first + j;
            if (builtin_symbol(prev->name) || !resolve(&view, j, prev, &copy)) return (Bytes){0};
          }
          r.batch = &view;
          r.index = i;
          if (kernel_signature(&view, decl->type, &r.w))
            return !d.set ? written(&r.w) : (Bytes){0};
          if (!d.set) {
            const Core *nf = scalar_query(&view.machine, decl->type);
            if (nf) quoted(&r, nf, 0);
            if (!d.set) return written(&r.w);
          }
          return (Bytes){0};
        }
      }
    }
  }
  return (Bytes){0};
}

/* This context is a private replay of the selected snapshot. No
   query can install a definition, a proof or a checker result. */
Bytes normalized_query(Batch *b, const char *key) {
  Machine *m = &b->machine;
  Writer blank = {.a = m->arena, .d = m->diag, .name = "type"};
  Resolver r = {.w = blank, .batch = b, .index = b->count};
  const Term *t;
  unsigned n = 0;
  m->def = "type";
  m->fuel = EVAL_FUEL_STEPS;
  t = parse_query_type(m->arena, key, strlen(key), m->diag);
  t = indexed_term(m->arena, t, m->diag, m->def, 0, &n);
  if (!t || m->diag->set) return (Bytes){0};
  /* Validate binders before removing their names. An ill-formed
     query can have the same nameless tree as a valid declaration. */
  if (!kernel_signature(b, t, &r.w)) {
    const Core *nf = scalar_query(m, t);
    if (nf) quoted(&r, nf, 0);
  }
  if (!r.w.n) diag_fail(m->diag, "DB_NORMAL", m->def, "need a checked type");
  return m->diag->set ? (Bytes){0} : written(&r.w);
}
