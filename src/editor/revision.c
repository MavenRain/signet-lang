#include "editor/revision.h"
#include <string.h>

typedef struct {
  Revision *rev;
  Diag *d;
  Decl *items;
  unsigned n, current, work;
  unsigned *submitted, *need;
  unsigned char *dependency;
  const char *bound[SG_DEPTH];
} Order;

static int domain_name(const DeclList *list, size_t first, const char *name) {
  size_t i, c, f;
  for (i = 0; i < first; ++i) {
    const Decl *d = list->items + i;
    if (!strcmp(d->name, name)) return 1;
    if (d->kind != DECL_FAMILY) continue;
    for (c = 0; c < d->ctor_count; ++c) {
      const Ctor *ct = d->ctors + c;
      if (!strcmp(ct->name, name)) return 1;
      for (f = 0; f < ct->field_count; ++f)
        if (!strcmp(ct->fields[f].name, name)) return 1;
    }
  }
  return 0;
}

static int count_work(Order *q) {
  return ++q->work <= SG_GRAPH_WORK ||
         diag_fail(q->d, "DB_LIMIT", NULL, "dependency order exceeds the work limit");
}

static int link_to(Order *q, unsigned dep) {
  unsigned i = q->current;
  unsigned char *slot = q->dependency + i*q->n + dep;
  if (q->submitted[i] && q->submitted[dep] >= q->submitted[i]) {
    q->rev->failed = q->items + i;
    return diag_fail(q->d, "REFUSE_REC", q->items[i].name, "self or forward reference to %.63s",
                     q->items[dep].name);
  }
  if (!*slot) {
    *slot = 1;
    ++q->need[i];
  }
  return 1;
}

/* Only names in the supplied batch can be forward references in
   that batch. Other names must exist in the selected live snapshot. */
static int references(Order *q, const Term *t, unsigned level, unsigned depth) {
  unsigned i;
  if (!t) return 1;
  if (depth >= SG_DEPTH || !count_work(q)) {
    q->rev->failed = q->items + q->current;
    return diag_fail(q->d, "DB_LIMIT", q->items[q->current].name, "syntax depth or work limit");
  }
  if (t->kind == TERM_VAR) {
    for (i = level; i; --i)
      if (q->bound[i-1] && !strcmp(t->name, q->bound[i-1])) return 1;
    for (i = 0; i < q->n; ++i) {
      if (!count_work(q)) return 0;
      if (!strcmp(t->name, q->items[i].name)) return link_to(q, i);
    }
    return 1;
  }
  if (!references(q, t->left, level, depth+1)) return 0;
  if (t->kind == TERM_LAM || t->kind == TERM_PI || t->kind == TERM_SIGMA)
    q->bound[level++] = t->name;
  return references(q, t->right, level, depth+1);
}

static int merge(Arena *a, Revision *p, size_t first, Diag *d) {
  unsigned old = p->old->count, i, j;
  unsigned cap = old + p->parsed;
  Order q = {.rev = p, .d = d, .n = old};
  Decl *sorted;
  q.items = arena_alloc(a, cap * sizeof *q.items);
  q.submitted = arena_alloc(a, cap * sizeof *q.submitted);
  p->prior = arena_alloc(a, old * sizeof *p->prior);
  if (!q.items || !q.submitted || !p->prior) goto space;
  if (!restore(a, p->old, q.items, d)) return 0;
  for (i = 0; i < p->parsed; ++i) {
    const Decl *new_decl = p->list.items + first + i;
    if (strlen(new_decl->name) > SG_NAME) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_NAME", new_decl->name, "long name");
    }
    if (new_decl->kind == DECL_FAMILY) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_DATA", new_decl->name,
                       "a program cannot declare a family (rule R1); only domain/domain.lang can");
    }
    if (new_decl->kind == DECL_AXIOM) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_AXIOM", new_decl->name, "an axiom has no proof (rule R2)");
    }
    if (new_decl->is_rec) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_REC", new_decl->name,
                       "def rec is refused (rule R3); use fold or unfold");
    }
    if (builtin_symbol(new_decl->name) || domain_name(&p->list, first, new_decl->name)) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_NAME", new_decl->name, "reserved name");
    }
    for (j = 0; j < q.n && strcmp(new_decl->name, q.items[j].name); ++j) {}
    if (j == q.n) {
      if (q.n == SG_DEFS) {
        p->failed = new_decl;
        return diag_fail(d, "DB_LIMIT", new_decl->name, "too many names");
      }
      ++q.n;
    }
    if (q.submitted[j]) {
      p->failed = new_decl;
      return diag_fail(d, "REFUSE_NAME", new_decl->name, "duplicate definition");
    }
    q.items[j] = *new_decl;
    q.submitted[j] = i+1;
    if (j < old) p->prior[j].supplied = p->prior[j].affected = 1;
  }
  q.need = arena_alloc(a, q.n * sizeof *q.need);
  q.dependency = arena_alloc(a, q.n * q.n);
  p->source = arena_alloc(a, q.n * sizeof *p->source);
  sorted = arena_alloc(a, (first + q.n) * sizeof *sorted);
  if (!q.need || !q.dependency || !p->source || !sorted) goto space;
  memcpy(sorted, p->list.items, first * sizeof *sorted);
  for (i = 0; i < q.n; ++i) {
    q.current = i;
    if (q.submitted[i]) {
      if (!references(&q, q.items[i].type, 0, 0) || !references(&q, q.items[i].body, 0, 0))
        return 0;
    } else {
      const Reference *r;
      for (r = p->old->items[i].refs; r; r = r->next)
        if (!count_work(&q) || !link_to(&q, r->index)) return 0;
    }
  }
  /* Stable topological order. Select each input at most once. */
  for (i = 0; i < q.n; ++i) {
    unsigned k;
    for (j = 0; j < q.n && q.need[j]; ++j) {}
    if (j == q.n) {
      for (j = 0; j < q.n && q.need[j] == UINT32_MAX; ++j) {}
      p->failed = q.items + j;
      return diag_fail(d, "REFUSE_REC", q.items[j].name, "cycle in the replacement graph");
    }
    q.need[j] = UINT32_MAX;
    sorted[first+i] = q.items[j];
    p->source[i] = j;
    if (j < old) p->prior[j].position = i;
    for (k = 0; k < q.n; ++k) if (q.dependency[k*q.n+j]) --q.need[k];
  }
  p->list.items = sorted;
  p->list.count = p->list.cap = first + q.n;
  return 1;
space:
  return diag_fail(d, "OOM", NULL, "no space to order definitions");
}

int prepare_revision(Arena *a, Revision *p, const char *text, size_t n, Diag *d) {
  size_t first = 0;
  if (!text || n > SOURCE_MAX_BYTES || memchr(text, 0, n))
    return diag_fail(d, "DB_INPUT", NULL, "need bounded source without zero bytes");
  if (!front_load(a, "edit", text, n, &p->list, d)) return 0;
  while (first < p->list.count && p->list.items[first].origin == ORIGIN_DOMAIN) ++first;
  if (first == p->list.count || p->list.count - first > SG_DEFS)
    return diag_fail(d, "DB_LIMIT", NULL, "definition count out of range");
  p->parsed = (unsigned)(p->list.count - first);
  return !p->old || merge(a, p, first, d);
}

/* Check the whole hash closure. To require a repair, follow its old
   member positions. Two equal objects can have distinct callers that
   use different names. Propagate the cause through supplied repairs
   even when the replacement no longer contains that edge. */
int complete_repairs(Revision *p, const Batch *next, Diag *d) {
  unsigned cause[SG_DEFS] = {0};
  unsigned i;
  if (!p->old) return 1;
  for (i = 0; i < p->old->count; ++i) {
    const Object *old = p->old->items + i;
    const Object *new_object = next->items + p->prior[i].position;
    const Reference *r;
    for (r = old->refs; r && !cause[i]; r = r->next) cause[i] = cause[r->index];
    if (cause[i] && !p->prior[i].supplied) {
      p->changed = cause[i];
      return diag_fail(d, "DB_REPAIR", old->decl->name, "supply a repair for the new type of %s",
                       p->old->items[cause[i]-1].decl->name);
    }
    if (!same_bytes(old->normal, new_object->normal)) cause[i] = i+1;
  }
  return 1;
}
