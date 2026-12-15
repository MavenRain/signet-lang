#include "db/internal.h"
#include "editor/revision.h"

static Bytes keep(Editor *e, Bytes b) {
  unsigned char *copy;
  if (!b.n || !(copy = arena_alloc(&e->details, b.n))) return (Bytes){0};
  memcpy(copy, b.p, b.n);
  return (Bytes){copy, b.n};
}

void explain_failure(Editor *e, const Revision *p, const Edit *edit,
                     const char *source, size_t n) {
  Problem *f = &e->problem;
  const char *name = e->d.def;
  Diag scratch = {0};
  Writer w = {.a = &e->details, .d = &scratch};
  size_t i;
  const Decl *failed = p->failed ? p->failed :
                       (p->partial && p->partial->machine.current_decl &&
                        p->partial->machine.current_decl->origin == ORIGIN_PROGRAM
                        ? p->partial->machine.current_decl : NULL);
  const char *exact;
  if (!e->d.set) return;
  byte(&w, 5);
  field(&w, str(edit->ns).value);
  u32(&w, edit->old.stamp);
  put(&w, edit->old.id.b, 32);
  /* A rename can change the meaning of the same source in two copies
     whose last code edit and namespace version are still equal. */
  u32(&w, edit->old.count);
  if (p->old)
    for (i = 0; i < p->old->count; ++i) field(&w, str(p->old->items[i].decl->name).value);
  if (source && n <= SOURCE_MAX_BYTES) {
    Digest request = identify(CHECKPOINT_ID, (Bytes){(const unsigned char *)source, (unsigned)n});
    put(&w, request.b, 32);
    if (!scratch.set) e->problem_context = identify(CHECKPOINT_ID, written(&w));
  }
  if (sscanf(e->d.msg, "edit:%d:%d:", &f->line, &f->col) == 2) f->width = 1;
  else if (failed && failed->origin == ORIGIN_PROGRAM) {
    f->line = failed->line;
    f->col = failed->col;
    f->width = failed->kind == DECL_DEF ? 3 : 1;
  } else if (!e->d.def_truncated) {
    for (i = 0; i < p->list.count; ++i) {
      const Decl *decl = p->list.items + i;
      if (decl->origin == ORIGIN_PROGRAM && !strcmp(decl->name, name)) {
        f->line = decl->line;
        f->col = decl->col;
        f->width = decl->kind == DECL_DEF ? 3 : 1;
        break;
      }
    }
  }
  exact = p->changed ? p->old->items[p->changed-1].decl->name :
          failed ? failed->name :
          e->d.def_truncated ? NULL : name;
  if (!exact || strlen(exact) > SG_NAME) {
    snprintf(f->subject, sizeof f->subject, "-");
    return;
  }
  snprintf(f->subject, sizeof f->subject, "%s", exact);
  if (p->old) {
    for (i = 0; i < p->old->count; ++i) {
      const Object *o = p->old->items + i;
      if (!strcmp(o->decl->name, exact)) {
        f->old_normal = keep(e, o->normal);
        f->old_type = o->type;
        break;
      }
    }
  }
  if (strcmp(e->d.code, "REFUSE_NAME")) {
    f->new_normal = keep(e, attempted_type(p, exact));
    if (f->new_normal.n) f->new_type = identify(TYPE_ID, f->new_normal);
  }
}

int editor_problem(const Editor *e, Problem *out) {
  unsigned char buf[1024];
  Diag d = {0};
  Writer w = {.d = &d, .data = buf, .cap = sizeof buf};
  if (!e->d.set) return 0;
  *out = e->problem;
  out->reason = e->d;
  byte(&w, 4);
  put(&w, e->problem_context.b, 32);
  field(&w, str(e->d.code).value);
  field(&w, str(e->d.def).value);
  field(&w, str(e->d.msg).value);
  u32(&w, out->line);
  u32(&w, out->col);
  u32(&w, out->width);
  field(&w, str(out->subject).value);
  put(&w, out->old_type.b, 32);
  put(&w, out->new_type.b, 32);
  if (d.set) return 0;
  out->detail = identify(EVIDENCE_ID, written(&w));
  return 1;
}
