/* Link each reader against its own checker, with no database or migration. */
#include "editor/checked.h"
#include "front/format.h"
#include "cases.h"

static unsigned accepted, members, rejected, private_inputs;

static void identity(const Object *a, const Object *b) {
  unsigned i;
  const Reference *x, *y;
  assert(!strcmp(a->decl->name, b->decl->name) && a->representative == b->representative);
  assert(same_bytes(a->code, b->code) && digest_eq(a->hash, b->hash));
  assert(same_bytes(a->syntax, b->syntax) && same_bytes(a->inferred, b->inferred));
  assert(same_bytes(a->normal, b->normal) && digest_eq(a->type, b->type));
  assert(same_bytes(a->links, b->links) && same_bytes(a->evidence, b->evidence));
  assert(digest_eq(a->dependencies, b->dependencies));
  assert(a->obligations == b->obligations && a->edges == b->edges);
  for (i = 0; i < a->edges; ++i) {
    const Edge *p = a->out + i, *q = b->out + i;
    assert(p->target == q->target && p->kinds == q->kinds);
    assert(p->terms == q->terms && p->types == q->types);
  }
  for (x = a->refs, y = b->refs; x && y; x = x->next, y = y->next)
    assert(x->index == y->index && x->in_type == y->in_type);
  assert(!x && !y);
}

static void compare(const char *text, size_t n, int required, int hidden) {
  Arena source, a, b;
  Diag d = {0}, da = {0}, db = {0};
  Formatted f;
  Batch *x, *y;
  unsigned i;
  arena_init(&source, (size_t)1 << 30);
  arena_init(&a, (size_t)1 << 30);
  arena_init(&b, (size_t)1 << 30);
  assert(format_source(&source, "input", text, n, &f, &d));
  x = checked_text(&a, text, n, &da);
  y = checked_text(&b, f.data, f.len, &db);
  if (required && !x) diag_print(&da, stderr);
  assert(!required || x);
  if (hidden) assert(!x && da.set && !strcmp(da.code, "DB_PRIVATE"));
  if (!x) {
    assert(!y && da.set && db.set && !strcmp(da.code, db.code));
    assert(!strcmp(da.def, db.def));
    if (!strcmp(da.code, "DB_PRIVATE")) ++private_inputs;
    ++rejected;
  } else {
    assert(y && !da.set && !db.set && x->count == y->count && x->edges == y->edges);
    for (i = 0; i < x->count; ++i) identity(x->items+i, y->items+i);
    ++accepted;
    members += x->count;
  }
  arena_release(&a);
  arena_release(&b);
  arena_release(&source);
}

static void visit(unsigned stage, const char *file, const char *code) {
  Bytes10 b;
  /* Formats 3 and 4 prohibit even the old S2 local ticket operations. */
  int ticket = SG_FORMAT >= 3 && !strcmp(file, "test/s2/affine.lang");
  if (code) return;
  b = load_file(file);
  compare(b.data, b.len, (stage == 2 && !ticket) || stage == 10,
          ticket || (SG_FORMAT == 4 && (!strcmp(file, "test/s9/s9_policy.lang") ||
                                        !strcmp(file, "test/s7/t2_policy.lang"))));
  free(b.data);
}

int main(void) {
  static const unsigned batches[] = {67, 73, 74, 85};
  static const unsigned objects[] = {675, 760, 764, 892};
  static const unsigned private_cases[] = {0, 10, 11, 11};
  static const char edit[] = "-- An editor can infer top-level types.\n"
    "def id:=fun (x:Nat)=>x\ndef answer:= id (0042)\n"
    "def selectFirst:(x:Nat)->(y:Nat)->Nat:=fun (x:Nat) (x:Nat)=>x";
  corpus(visit);
  compare(edit, strlen(edit), 1, 0);
  assert(SG_FORMAT >= 1 && SG_FORMAT <= 4 && accepted + rejected == 96);
  assert(accepted == batches[SG_FORMAT-1] && members == objects[SG_FORMAT-1]);
  assert(private_inputs == private_cases[SG_FORMAT-1]);
  printf("S10 Format %u: %u accepted, %u objects, %u refusals (%u private)\n",
         SG_FORMAT, accepted, members, rejected, private_inputs);
  return 0;
}
