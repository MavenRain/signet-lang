/* Independent round trip oracle. Equality ignores positions, capacity and
   sharing only. Construct terms directly as well as through the parser. */
#include "front/check.h"
#include "front/format.h"
#include "front/json.h"
#include "safety/proof.h"
#include "cases.h"

#define SPACE ((size_t)1 << 30)

static unsigned programs, definitions, cubes, calls, denied;

static int same(const char *a, const char *b) {
  return (!a && !b) || (a && b && !strcmp(a, b));
}

static void terms(const Term *x, const Term *y) {
  if (!x || !y) {
    assert(x == y);
    return;
  }
  assert(x->kind == y->kind && x->nat == y->nat && same(x->name, y->name));
  terms(x->left, y->left);
  terms(x->right, y->right);
}

static void fields(const Field *x, const Field *y, size_t n) {
  size_t i;
  for (i = 0; i < n; ++i) {
    assert(same(x[i].name, y[i].name));
    terms(x[i].type, y[i].type);
  }
}

static void declarations(const DeclList *a, const DeclList *b) {
  size_t i, j;
  assert(a->count == b->count);
  for (i = 0; i < a->count; ++i) {
    const Decl *x = a->items + i, *y = b->items + i;
    assert(x->kind == y->kind && x->origin == y->origin && x->is_rec == y->is_rec);
    assert(same(x->name, y->name) && x->param_count == y->param_count);
    terms(x->type, y->type);
    terms(x->body, y->body);
    fields(x->params, y->params, x->param_count);
    assert(x->ctor_count == y->ctor_count);
    for (j = 0; j < x->ctor_count; ++j) {
      const Ctor *p = x->ctors + j, *q = y->ctors + j;
      assert(same(p->name, q->name) && p->field_count == q->field_count);
      fields(p->fields, q->fields, p->field_count);
    }
  }
}

static void core(const Core *x, const Core *y) {
  unsigned i;
  if (!x || !y) {
    assert(x == y);
    return;
  }
  assert(x->kind == y->kind && x->nat == y->nat && same(x->name, y->name));
  assert(x->index == y->index && x->op == y->op && x->inst == y->inst);
  assert(x->field == y->field && x->argc == y->argc);
  core(x->a, y->a);
  core(x->b, y->b);
  for (i = 0; i < x->argc; ++i) core(x->args[i], y->args[i]);
}

static void evaluate(Machine *m, const IrFunc *f, unsigned high, char out[32]) {
  char *args[ENTRY_PARAMS_MAX];
  FILE *fp = tmpfile();
  size_t i;
  assert(fp && f->param_count <= ENTRY_PARAMS_MAX);
  for (i = 0; i < f->param_count; ++i)
    args[i] = !high ? "0" : f->params[i] == IR_SCALAR_FLAG ? "1" : "18446744073709551615";
  assert(!eval_command(m, f->name, args, (int)f->param_count, fp, stderr));
  assert(!m->diag->set && !ferror(fp));
  rewind(fp);
  assert(fgets(out, 32, fp) && strchr(out, '\n') && fgetc(fp) == EOF);
  assert(!fclose(fp));
}

static void checked(Machine *a, Machine *b) {
  IrProgram p, q;
  size_t i;
  assert(a->def_count == b->def_count && a->family_count == b->family_count);
  cubes += compare_kernel(a->kernel, b->kernel);
  for (i = 0; i < a->def_count; ++i) {
    DefInfo *x = a->defs + i, *y = b->defs + i;
    assert(x->origin == y->origin && same(x->name, y->name));
    core(x->annotation, y->annotation);
    core(x->body, y->body);
    a->fuel = EVAL_FUEL_STEPS;
    assert(conv_values(a, 0, x->type, y->type));
  }
  assert(lower_program(a, &p) && lower_program(b, &q));
  assert(p.func_count == q.func_count);
  for (i = 0; i < p.func_count; ++i) {
    const IrFunc *x = p.funcs + i, *y = q.funcs + i;
    unsigned high;
    assert(same(x->name, y->name) && x->param_count == y->param_count && x->result == y->result);
    for (size_t j = 0; j < x->param_count; ++j) assert(x->params[j] == y->params[j]);
    for (high = 0; high <= (x->param_count != 0); ++high) {
      char left[32], right[32];
      evaluate(a, x, high, left);
      evaluate(b, y, high, right);
      assert(!strcmp(left, right));
      ++calls;
    }
  }
}

static void visit(unsigned stage, const char *path, const char *code) {
  Arena a, b;
  Machine x, y;
  DeclList first, second;
  Diag da = {0}, db = {0};
  Formatted out, again;
  Bytes10 raw;
  if (code) return;
  raw = load_file(path);
  arena_init(&a, SPACE);
  arena_init(&b, SPACE);
  assert(front_load(&a, path, raw.data, raw.len, &first, &da));
  assert(check_program(&a, &first, &x, &da));
  assert(format_program(&a, &first, &out, &da));
  assert(front_load(&b, path, out.data, out.len, &second, &db));
  assert(check_program(&b, &second, &y, &db));
  declarations(&first, &second);
  assert(format_program(&b, &second, &again, &db));
  assert(out.len == again.len && !memcmp(out.data, again.data, out.len));
  checked(&x, &y);
  if (stage < 10) ++programs;
  for (size_t i = 0; i < first.count; ++i)
    if (first.items[i].origin == ORIGIN_PROGRAM) ++definitions;
  arena_release(&a);
  arena_release(&b);
  free(raw.data);
}

static uint32_t seed = 17;

static uint32_t pick(void) {
  seed = seed * 1664525u + 1013904223u;
  return seed >> 8;
}

static const Term *tree(Arena *a, unsigned depth) {
  static const char *const names[] = {"x", "x'", "_", "f2", "Path", "rev"};
  Term *t = arena_alloc(a, sizeof *t);
  assert(t);
  t->kind = depth ? (TermKind)(pick() % 7) : (pick() & 1 ? TERM_NAT : TERM_VAR);
  switch (t->kind) {
    case TERM_VAR: t->name = names[pick() % 6]; break;
    case TERM_NAT:
    case TERM_UNIV: t->nat = (pick() & 1) ? UINT64_MAX : pick(); break;
    case TERM_PI:
    case TERM_SIGMA:
    case TERM_LAM:
    case TERM_APP:
      if (t->kind != TERM_APP && (t->kind != TERM_PI || (pick() & 1)))
        t->name = names[pick() % 6];
      if (t->kind != TERM_LAM || (pick() & 1)) t->left = tree(a, depth-1);
      t->right = tree(a, depth-1);
      break;
  }
  return t;
}

static void generated(void) {
  unsigned i;
  for (i = 0; i < 1024; ++i) {
    Arena a;
    Diag d = {0};
    Decl item = {.origin = ORIGIN_PROGRAM, .kind = DECL_DEF, .name = "g"};
    DeclList input = {.items = &item, .count = 1}, parsed = {0};
    TokenList tokens;
    Formatted x, y;
    arena_init(&a, SPACE);
    item.type = tree(&a, 5);
    item.body = tree(&a, 6);
    assert(format_program(&a, &input, &x, &d));
    assert(lex_source(&a, "generated", x.data, x.len, &tokens, &d));
    assert(parse_source(&a, "generated", ORIGIN_PROGRAM, &tokens, &parsed, &d));
    declarations(&input, &parsed);
    assert(format_program(&a, &parsed, &y, &d));
    assert(x.len == y.len && !memcmp(x.data, y.data, x.len));
    arena_release(&a);
  }
}

static void memory(void) {
  char buf[32768];
  size_t n = 0, limit;
  unsigned i;
  for (i = 0; i < 400; ++i)
    n += (size_t)snprintf(buf+n, sizeof buf-n, "def f%u : (x y : Nat) -> Nat := fun a b => natAdd a b\n", i);
  assert(n < sizeof buf);
  for (limit = 0; limit <= (size_t)1 << 24; limit += 65536) {
    Arena a;
    Formatted out = {"old", 3};
    Diag d = {0};
    arena_init(&a, limit);
    if (format_source(&a, "limits", buf, n, &out, &d)) {
      assert(out.data && out.len && !d.set && denied > 1);
      arena_release(&a);
      return;
    }
    assert(d.set && !strcmp(d.code, "OOM") && !out.data && !out.len);
    ++denied;
    arena_release(&a);
  }
  abort();
}

/* Some diagnostic classes occur at the request or target boundary.
   Check their advice without making check pretend to run those commands. */
static void hints(void) {
  static const struct {
    const char *code, *word;
  } cases[] = {
    {"PATH_ENDPOINT", "i0"}, {"TYPE_UNIVERSE", "level"}, {"SAFETY_DIVISOR", "divisor"},
    {"SAFETY_WORK", "fold"}, {"SAFETY_RANGE", "operands"}, {"SAFETY_FORM", "static"},
    {"SAFETY_TREE", "tree"}, {"SAFETY_CLOSURE", "function"}, {"SAFETY_CODE", "code"},
    {"SAFETY_ENTRY", "WordState"}, {"MANIFEST_TARGET", "T2"}, {"MANIFEST_BOUND", "cap"},
    {"T2_UNCOVERED_ENTRY", "EVM"}, {"OOM", "arena"}, {"IO_SIZE", "1048576"}
  };
  size_t i;
  for (i = 0; i < sizeof cases / sizeof *cases; ++i)
    assert(strstr(check_hint(cases[i].code), cases[i].word));
}

int main(void) {
  hints();
  generated();
  memory();
  corpus(visit);
  assert(programs == 94 && definitions == 1203 && calls == 127 && cubes == 8201);
  printf("S10 preservation: %u prior programs, %u definitions, %u cubes, %u evals, 1024 generated trees, %u OOM\n",
         programs, definitions, cubes, calls, denied);
  return 0;
}
