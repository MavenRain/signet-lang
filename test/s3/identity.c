#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include "editor/checked.h"
#include "editor/digest.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static Batch *accept(Arena *a, const char *text) {
  Diag d;
  Batch *batch;
  diag_init(&d);
  batch = checked_text(a, text, strlen(text), &d);
  if (!batch) diag_print(&d, stderr);
  assert(batch && !d.set);
  return batch;
}

static void refuse(Arena *a, const char *text, const char *why) {
  Diag d;
  Batch *batch;
  diag_init(&d);
  batch = checked_text(a, text, strlen(text), &d);
  if (batch || !d.set || strcmp(d.code, why)) diag_print(&d, stderr);
  assert(!batch && d.set && !strcmp(d.code, why));
}

static void alpha(Arena *a) {
  Batch *x = accept(a, "def keep : Nat -> Nat := fun n => n");
  Batch *y = accept(a, "\n def copy : Nat -> Nat := fun m =>  m");
  assert(x->count == 1 && y->count == 1 && x->items[0].code.n);
  assert(same_bytes(x->items[0].code, y->items[0].code));
  refuse(a, "def x : Nat := later\ndef later : Nat := 2", "REFUSE_REC");
}

static void bindings(Arena *a) {
  Batch *inner = accept(a, "def a : Nat -> Nat -> Nat := fun x x => x");
  Batch *right = accept(a, "def b : Nat -> Nat -> Nat := fun m n => n");
  Batch *left = accept(a, "def b : Nat -> Nat -> Nat := fun m n => m");
  Batch *add = accept(a, "def a : Nat := natAdd 3 4");
  Batch *swap = accept(a, "def a : Nat := natAdd 4 3");
  Batch *dim = accept(a, "def p : (i : I) -> I := fun j => rev j");
  Batch *dim2 = accept(a, "def q : (u : I) -> I := fun v => rev v");
  Batch *type = accept(a, "def t : Type 0 := Nat");
  Batch *level = accept(a, "def t : Type 1 := Type 0");
  assert(same_bytes(inner->items[0].code, right->items[0].code));
  assert(!same_bytes(inner->items[0].code, left->items[0].code));
  assert(!same_bytes(add->items[0].code, swap->items[0].code));
  assert(same_bytes(dim->items[0].code, dim2->items[0].code));
  assert(!same_bytes(type->items[0].code, level->items[0].code));
  refuse(a, "def x : Nat := x", "REFUSE_REC");
  refuse(a, "def x : Nat := lost", "NAME_UNKNOWN");
  refuse(a, "def bad : Nat := natDiv 5 0", "SAFETY_DIVISOR");
  refuse(a, "axiom pretend : Nat", "REFUSE_AXIOM");
  refuse(a, "def observations := 1", "REFUSE_NAME");
  refuse(a, "def itemType : Type 0 := Color", "SAFETY_FORM");
  refuse(a, "def rest := 7", "REFUSE_NAME");
}

static void inference(Arena *a) {
  Batch *b = accept(a, "def a := natAdd 40 1\ndef b := flagYes\n"
                       "def c := fun (x : Nat) => natMul x 1");
  const Machine *m = &b->machine;
  const DefInfo *f = m->defs + m->def_count - 3;
  assert(b->count == 3 && !b->items[0].decl->type);
  assert(val_is(f[0].type, OP_NAT) && val_is(f[1].type, OP_FLAG));
  assert(f[2].type->kind == VAL_PI && val_is(f[2].type->dom, OP_NAT));
  assert(b->items[0].syntax.n && b->items[1].syntax.n && b->items[2].syntax.n);
  assert(f[0].body->inferred && f[0].body->inferred->op == OP_NAT);
  assert(f[0].body->args[0]->inferred && f[0].body->args[1]->inferred);
  assert(f[2].body->inferred && f[2].body->inferred->kind == CORE_PI);
  assert(f[2].body->b->inferred && f[2].body->b->args[0]->inferred);
  b = accept(a, "def f : Nat -> Nat -> Nat := fun x y => x\ndef z := f 1 2");
  f = b->items[1].scalar;
  assert(f->body->inferred && f->body->a->inferred && f->body->a->a->inferred);
  assert(f->body->inferred->op == OP_NAT && f->body->a->inferred->kind == CORE_PI);
  assert(f->body->a->b->inferred && f->body->b->inferred);
  refuse(a, "def lost := fun x => x", "TYPE_INFER");
}

static void references(Arena *a) {
  Batch *b = accept(a, "def p := 41\ndef q := natAdd p 1");
  Batch *c = accept(a, "def u := 0\ndef x := 41\ndef y := natAdd x 1");
  Batch *e = accept(a, "def p := 40\ndef q := natAdd p 1");
  Batch *s = accept(a, "def p := 41\ndef q : Nat -> Nat := fun p => p");
  Batch *t = accept(a, "def v : Nat -> Nat := fun z => z");
  assert(same_bytes(b->items[1].code, c->items[2].code));
  assert(!same_bytes(b->items[1].code, e->items[1].code));
  assert(same_bytes(s->items[1].code, t->items[0].code));
  refuse(a, "def a := b\ndef b := a", "REFUSE_REC");
}

#if SG_FORMAT == 1
static void vector(Bytes input, const char *expect) {
  char hex[65];
  Digest out = keccak256(input);
  digest_hex(out, hex);
  assert(!strcmp(hex, expect));
}

/* Build the version 1 example from its fields, independently of the
   encoder. The two framed hashes also have independent test results. */
static void example(Arena *a) {
  static const unsigned char code[] = {
    1, 1,
    0,0,0,9, 0,0,0,5, 2,0,'N','a','t',
    0,0,0,10, 3,0, 0,0,0,0,0,0,0,41,
    0,0,0,68,
    /* Nat has type Type 0. */
    0,0,0,30, 41,1, 0,0,0,10, 36,0, 0,0,0,0,0,0,0,0,
    0, 0,0,0,0, 0,0,0,0, 0, 0,0,0,0,
    /* The number 41 has type Nat. */
    0,0,0,30, 34,1, 0,0,0,16, 41,0, 0, 0,0,0,0, 0,0,0,0, 0, 0,0,0,0,
    0,0,0,0,0,0,0,41,
    /* The signature reduces to Nat. */
    0,0,0,20, 0,0,0,16, 41,0, 0, 0,0,0,0, 0,0,0,0, 0, 0,0,0,0
  };
  Batch *b = accept(a, "def n : Nat := 41");
  const Object *o = b->items;
  char hex[65];
  assert(sizeof code == 125 && same_bytes(o->code, (Bytes){code, 125}));
  assert(same_bytes(o->normal, (Bytes){code + 105, 20}));
  digest_hex(o->hash, hex);
  assert(!strcmp(hex, "0be9bb0f7cd537305b246662a881dcbe48c6ee7d11418bee7d6cfd958d9da4bf"));
  digest_hex(o->type, hex);
  assert(!strcmp(hex, "dcaa88d0d854a3706cb879746766b9feeda441b94d10392c82647631b2647618"));
}

static void hashes(Arena *a) {
  unsigned char row[64] = {0};
  unsigned char block[113] = {0};
  char framed[65];
  unsigned i;
  Batch *b;
  Object *x, *y, *z;
  vector((Bytes){0}, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  vector((Bytes){(const unsigned char *)"abc", 3},
         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  vector((Bytes){row, 64}, "ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5");
  /* Compare the complete 64 and 136 byte frames to independent
     Keccak-256 results. The second input needs a new padding block. */
  digest_hex(identify(CODE_ID, (Bytes){block, 41}), framed);
  assert(!strcmp(framed, "69ffb0b4fa672268c4e5ed0bdd0856339dd3637e151df4018e17a5635816b4d4"));
  digest_hex(identify(TYPE_ID, (Bytes){block, 113}), framed);
  assert(!strcmp(framed, "29a0bb1dcb1029ac0b03df247ef1e454543064b45f673669cb6506ebe73dad15"));
  for (i = 0; i < 8; ++i) row[8*i+7] = (unsigned char)(i+1);
  vector((Bytes){row, 64}, "b89f9f34f0b5abec1da34a55b84469e55e93466b454a0854bb201f481bfa9698");
  assert(!digest_eq(identify(CODE_ID, (Bytes){row, 64}), identify(TYPE_ID, (Bytes){row, 64})));
  b = accept(a, "def Word : Type 0 := Nat\ndef x : Word := 41\n"
                "def y : Nat := 41\ndef z := flagYes");
  x = b->items + 1;
  y = b->items + 2;
  z = b->items + 3;
  assert(!digest_eq(x->hash, y->hash) && !same_bytes(x->syntax, y->syntax));
  assert(digest_eq(x->type, y->type) && same_bytes(x->normal, y->normal));
  assert(!digest_eq(x->type, z->type));
  assert(digest_eq(x->hash, identify(CODE_ID, x->code)));
  assert(digest_eq(x->type, identify(TYPE_ID, x->normal)));
  assert(x->inferred.n && y->inferred.n && z->inferred.n);
}

#endif

static void kernel_types(Arena *a) {
  Batch *b = accept(a, "def x : Path Nat (natAdd 1 1) 2 := refl\n"
                       "def y : Path Nat 2 2 := refl\n"
                       "def z : Path Nat 1 1 := refl");
  assert(b->items[0].inferred.n);
  assert(!digest_eq(b->items[0].hash, b->items[1].hash));
  assert(digest_eq(b->items[0].type, b->items[1].type));
  assert(!digest_eq(b->items[1].type, b->items[2].type));
  b = accept(a, "def x : (i : I) -> DimEq (rev (rev i)) i := fun i => refl\n"
                "def y : (r : I) -> DimEq r r := fun j => refl");
  assert(same_bytes(b->items[0].normal, b->items[1].normal));
}

static unsigned shortages[2];

/* Deny each arena growth on entry from source and from stored bytes. */
static void shortage(const char *path, size_t limit, const char *text, size_t n,
                     const Stored *rows, unsigned count) {
  Arena a;
  while (limit) {
    Diag d = {0};
    Batch *b;
    arena_init(&a, limit-1);
    b = rows ? checked_records(&a, rows, count, &d) : checked_text(&a, text, n, &d);
    if (b || !d.set || strcmp(d.code, "OOM")) {
      fprintf(stderr, "%s %s limit %zu\n", path, rows ? "records" : "source", limit-1);
      if (d.set) diag_print(&d, stderr);
    }
    assert(!b && d.set && !strcmp(d.code, "OOM") && a.used_bytes < limit);
    limit = a.used_bytes;
    arena_release(&a);
    ++shortages[rows != NULL];
  }
}

static void round_trip(Arena *a, const Batch *b, const char *path) {
  Diag d;
  Arena readback;
  Batch *copy;
  Stored *rows = arena_alloc(a, b->count * sizeof *rows);
  unsigned i;
  assert(rows);
  for (i = 0; i < b->count; ++i) {
    const Object *o = b->items + i;
    rows[i] = (Stored){o->decl->name, o->code, o->links, o->hash, 1, 1};
  }
  diag_init(&d);
  arena_init(&readback, (size_t)1 << 30);
  copy = checked_records(&readback, rows, b->count, &d);
  if (!copy) diag_print(&d, stderr);
  assert(copy && copy->count == b->count && !d.set);
  for (i = 0; i < b->count; ++i) {
    const Object *x = b->items + i, *y = copy->items + i;
    assert(same_bytes(x->code, y->code) && same_bytes(x->syntax, y->syntax));
    assert(same_bytes(x->inferred, y->inferred) && same_bytes(x->normal, y->normal));
    assert(digest_eq(x->hash, y->hash) && digest_eq(x->type, y->type));
    assert(same_bytes(x->links, y->links));
    assert(same_bytes(x->evidence, y->evidence));
    assert(digest_eq(x->dependencies, y->dependencies));
  }
  if (path) shortage(path, readback.used_bytes, NULL, 0, rows, b->count);
  arena_release(&readback);
}

static void invalid(Stored *rows, unsigned n) {
  Arena a;
  Diag d;
  Batch *bad;
  arena_init(&a, 1u << 25);
  diag_init(&d);
  bad = checked_records(&a, rows, n, &d);
  assert(!bad && d.set);
  arena_release(&a);
}

static void malformed(Arena *a) {
  Batch *b = accept(a, "def one := 1\ndef two : Nat := natAdd one one");
  const Object *o = b->items;
  Stored rows[2] = {
    {"x", o[0].code, o[0].links, o[0].hash, 1, 1},
    {"y", o[1].code, o[1].links, o[1].hash, 2, 1}
  };
  unsigned i;
  unsigned char *p = arena_alloc(a, o->code.n + 1);
  assert(p);
  round_trip(a, b, NULL);
  invalid(rows + 1, 1);
  rows[1].links.n = 0;
  invalid(rows, 2);
  for (i = 0; i < o->code.n; ++i) {
    rows[0].code.n = i;
    rows[0].hash = identify(CODE_ID, rows[0].code);
    invalid(rows, 1);
  }
  memcpy(p, o->code.p, o->code.n);
  rows[0].code = (Bytes){p, o->code.n + 1};
  rows[0].hash = identify(CODE_ID, rows[0].code);
  invalid(rows, 1);
  --rows[0].code.n;
  for (i = 0; i < o->code.n; ++i) {
    p[i] ^= 128;
    rows[0].hash = identify(CODE_ID, rows[0].code);
    /* The inferred core also contains the literal. A single change fails. */
    invalid(rows, 1);
    p[i] ^= 128;
  }
}

/* Extract the original annotation with the lexer. Its formation as
   an independent signature query must give the same normalized bytes. */
static void signatures(Arena *a, Batch *b, const char *text, Diag *d) {
  TokenList ts;
  size_t i;
  unsigned j = 0;
  int ok = lex_source(a, "types", text, strlen(text), &ts, d);
  assert(ok);
  for (i = 0; i < ts.count; ++i) {
    if (ts.items[i].kind == TOK_KW_DEF) {
      Batch view = *b;
      const Object *o = b->items + j++;
      const char *start;
      char *key;
      Bytes got;
      assert(j <= b->count && o->decl->type);
      while (i < ts.count && ts.items[i].kind != TOK_COLON) ++i;
      ++i;
      assert(i < ts.count);
      start = ts.items[i].text;
      while (i < ts.count && ts.items[i].kind != TOK_DEFINE) ++i;
      assert(i < ts.count && ts.items[i].text > start);
      key = arena_strndup(a, start, (size_t)(ts.items[i].text - start));
      assert(key);
      got = normalized_query(&view, key);
      if (d->set || !same_bytes(o->normal, got)) {
        fprintf(stderr, "signature mismatch for %s, %.120s\n", o->decl->name, key);
        if (d->set) diag_print(d, stderr);
      }
      assert(!d->set && same_bytes(o->normal, got));
    }
  }
  assert(j == b->count);
}

static void invalid_signature(Arena *a) {
  Diag d = {0};
  Batch *b = accept(a, "def self : (i : I) -> DimEq i i := fun i => refl");
  Bytes got;
  b->machine.diag = &d;
  got = normalized_query(b, "(Nat : I) -> DimEq Nat Nat");
  assert(!got.n && d.set && !strcmp(d.code, "BINDER_SCOPE"));
  diag_init(&d);
  got = normalized_query(b, "(x : Index 0) -> (Nat : I) -> Path unknownType 1 2");
  assert(!got.n && d.set && !strcmp(d.code, "BINDER_EMPTY"));
}

static void programs(void) {
  static char text[SOURCE_MAX_BYTES + 1];
  int trial = SG_FORMAT == 2;
  int protocol = SG_FORMAT == 3;
  int target1 = SG_FORMAT == 4;
  const char *label = target1 ? "S6" : protocol ? "S5" : trial ? "S4" : "S3";
  FILE *list = fopen(target1 ? "test/s6/accept.txt" :
                     protocol ? "test/s5/accept.txt" :
                     trial ? "test/s4/accept.txt" : "test/s2/accept.txt", "r");
  char name[256], path[280];
  unsigned files = 0, objects = 0, sections = 0, algebras = 0;
  unsigned excluded = 0;
  int rc;
  assert(list);
  while (fscanf(list, "%255s", name) == 1) {
    FILE *file;
    Arena a;
    size_t n;
    unsigned i;
    Batch *b;
    Diag d = {0};
    snprintf(path, sizeof path, "%s/%s",
             target1 ? "test/s6" : protocol ? "test/s5" : trial ? "test/s4" : "test/s2", name);
    file = fopen(path, "rb");
    assert(file);
    n = fread(text, 1, sizeof text, file);
    assert(n && n < sizeof text && !ferror(file));
    rc = fclose(file);
    assert(!rc);
    text[n] = 0;
    arena_init(&a, (size_t)1 << 30);
    b = checked_text(&a, text, n, &d);
    if ((trial && (!strcmp(name,"commit.lang") || !strcmp(name,"keys.lang"))) ||
        (protocol && (!strcmp(name,"key.lang") || !strcmp(name,"register.lang") ||
                      !strcmp(name,"issue.lang") || !strcmp(name,"threshold.lang") ||
                      !strcmp(name,"full.lang"))) ||
        (target1 && !strcmp(name, "policy_manifest.lang"))) {
      assert(!b && d.set && !strcmp(d.code,"DB_PRIVATE"));
      ++excluded;
      arena_release(&a);
      continue;
    }
    if (!b) diag_print(&d, stderr);
    assert(b && !d.set);
    shortage(path, a.used_bytes, text, n, NULL, 0);
    round_trip(&a, b, path);
    signatures(&a, b, text, &d);
    for (i = 0; i < b->count; ++i) {
      const Object *o = b->items + i;
      assert(o->syntax.n && o->code.n && o->normal.n && o->inferred.n);
      if ((!strcmp(name, "quot.lang") && !strcmp(o->decl->name, "selectClass")) ||
          (!strcmp(name, "algebra.lang") && !strcmp(o->decl->name, "showPrice"))) {
        unsigned j;
        if (!strcmp(name, "quot.lang")) ++sections;
        else ++algebras;
        assert(o->edges && (o->obligations & (PROOF | TEST)) == (PROOF | TEST));
        for (j = 0; j < o->edges; ++j)
          assert((o->out[j].kinds & (PROOF | TEST)) == (PROOF | TEST));
      }
      ++objects;
    }
    ++files;
    arena_release(&a);
  }
  assert(feof(list) && !ferror(list));
  if (target1) assert(files == 4 && objects == 54 && excluded == 1);
  else if (protocol) assert(files == 2 && objects == 14 && excluded == 5);
  else if (trial) assert(files == 6 && objects == 85 && excluded == 2);
  else {
    assert(files == 65 && objects == 662);
    assert(sections == 1 && algebras == 1);
  }
  rc = fclose(list);
  assert(!rc);
  printf("%s source: %u programs, %u definitions\n", label, files, objects);
  printf("%s memory: %u source and %u stored arena refusals\n", label, shortages[0], shortages[1]);
}

static const Edge *edge(const Object *o, unsigned index) {
  unsigned j;
  for (j = 0; j < o->edges; ++j)
    if (o->out[j].target == index) return o->out + j;
  return NULL;
}

static void graph(Arena *a) {
  Batch *b = accept(a, "def Word : Type 0 := Nat\ndef x : Word := 2\n"
                       "def y : Nat := natAdd x x\ndef z : Nat := natDiv y x\n"
                       "def law : Eq Nat z 2 := refl\n"
                       "def t : Nat -> Nat := fun (u : Word) => u");
  Object *o = b->items;
  unsigned obligations = CONVERSION | NORMALIZE | TOTALITY | RANGE_CHECK | CARRY
                         | DIVISOR | ERASURE | LOWERING | BOUNDS | CONTRACT;
  const Edge *e = edge(o+2, 1);
  assert(e && e->terms == 2 && !e->types && (e->kinds & TERM_EDGE));
  assert(o[2].edges == 2 && o[3].edges == 3 && o[4].edges == 4);
  e = edge(o+3, 0);
  assert(e && !e->terms && !e->types && (e->kinds & obligations) == obligations);
  e = edge(o+4, 3);
  assert(e && !e->terms && e->types == 1 && (e->kinds & TYPE_EDGE));
  assert((edge(o+4, 1)->kinds & (PROOF | TEST)) == (PROOF | TEST));
  assert(edge(o+5, 0)->types == 1 && !edge(o+5, 0)->terms);
  assert(o[3].evidence.n && !same_bytes(o[3].evidence, o[2].evidence));
  assert(!digest_eq(o[2].dependencies, o[3].dependencies));
  b = accept(a, "def V : Type 0 := Index 2\ndef p : Presentation := present V 2\n"
                "def amount : Nat := cardinal p\ndef ok : Path Nat amount 2 := refl");
  assert(edge(b->items+3, 0)->kinds & ADMISSION);
  assert(!edge(b->items+3, 0)->terms);
  assert(edge(b->items+1, 0)->types == 1 && !edge(b->items+1, 0)->terms);
  b = accept(a, "def W : Type 0 := Nat\ndef Same : Type 0 := Eq W 0 0\n"
                "def claim : Same := refl");
  assert(edge(b->items+1, 0)->types == 1 && !edge(b->items+1, 0)->terms);
  assert(edge(b->items+2, 0)->kinds & PROOF);
  b = accept(a, "def x := 42\ndef exact : Sigma (n : Nat) (Eq Nat n x) := pack 42 refl");
  e = edge(b->items+1, 0);
  assert(e && e->types == 1 && (e->kinds & (PROOF | TEST)) == (PROOF | TEST));
  b = accept(a, "def N : Type 0 := Nat\ndef F : Type 0 := Index 3");
  assert(same_bytes(b->items[0].normal, b->items[1].normal));
}

static void review_regressions(Arena *a) {
  Diag d = {0};
  Batch *b;
  Bytes got;
  const Edge *e;
  /* F03: secondary kernel forms cannot be bound by kernel binders. */
  refuse(a, "def H : History := signerHistory 1 1\n"
            "def f : (tokens : I) -> Path (Hist H) (scanForward H tokens) (hUnit H) := fun x => refl",
         "BINDER_SCOPE");
  refuse(a, "def Q : Type 0 := Quot (Index 1) (classes 0) (reps 0)\n"
            "def S : CellSignature := sorted (sorts (sortOf Q 1)) "
            "(cells (cell 0 inputs (rows 0))) (observations (observe 0 Flag (cases flagNo)))\n"
            "def f : (operands : I) -> Path (CellSort S 0) (construct S 0 operands) "
            "(construct S 0 operands) := fun x => refl",
         "BINDER_SCOPE");
  /* F02/F04: kernel finite type queries and scalar Sigma queries referencing kernel words. */
  b = accept(a, "def s : Sum Flag Flag := inject (Sum Flag Flag) 0 flagYes\n"
                "def opt : Presentation := present (Option Flag) 3\n"
                "def nothing : Carrier opt := none\n"
                "def two : Presentation := present (Prod Flag Flag) 4\n"
                "def pairVal : Carrier two := pair flagYes flagNo\n"
                "def p : Presentation := present (Index 2) 2\n"
                "def amount : Nat := cardinal p\n"
                "def exact : Sigma (n : Nat) (Eq Nat n 2) := pack 2 refl\n"
                "def okFlag : Flag := at (asTerm (Path Flag flagYes flagYes) refl) i0\n"
                "def exactFlag : Sigma (b : Flag) (Eq Flag b flagYes) := pack flagYes refl\n"
                "def ksig : Sigma (b : Flag) Flag := asTerm (Sigma (b : Flag) Flag) (pack flagYes flagNo)");
  b->machine.diag = &d;
  got = normalized_query(b, "Sum Flag Flag");
  assert(!d.set && same_bytes(b->items[0].normal, got));
  got = normalized_query(b, "Option Flag");
  assert(!d.set && same_bytes(b->items[2].normal, got));
  got = normalized_query(b, "Prod Flag Flag");
  assert(!d.set && same_bytes(b->items[4].normal, got));
  got = normalized_query(b, "Sigma (n : Nat) (Eq Nat n amount)");
  assert(!d.set && same_bytes(b->items[7].normal, got));
  got = normalized_query(b, "Sigma (b : Flag) (Eq Flag b okFlag)");
  assert(!d.set && same_bytes(b->items[9].normal, got));
  /* Shadowing a domain/program name in a scalar Flag Sigma still resolves via scalar_query. */
  got = normalized_query(b, "Sigma (top : Flag) (Eq Flag top okFlag)");
  assert(!d.set && same_bytes(b->items[9].normal, got));
  got = normalized_query(b, "Sigma (okFlag : Flag) (Eq Flag okFlag flagYes)");
  assert(!d.set && same_bytes(b->items[9].normal, got));
  got = normalized_query(b, "Sigma (b : Flag) Flag");
  assert(!d.set && same_bytes(b->items[10].normal, got));
  got = normalized_query(b, "Sigma (Nat : Flag) Flag");
  assert(!got.n && d.set && !strcmp(d.code, "BINDER_SCOPE"));
  diag_init(&d);
  /* F09: embedded Path proof in a kernel definition marks PROOF and TEST. */
  b = accept(a, "def a : Nat := 1\ndef k : Nat := at (asTerm (Path Nat a 1) refl) i0");
  assert((b->items[1].obligations & (PROOF | TEST)) == (PROOF | TEST));
  e = edge(b->items + 1, 0);
  assert(e && (e->kinds & (PROOF | TEST)) == (PROOF | TEST));
  /* F21: duplicate nominal packages are refused while aliases sharing one package pass. */
  refuse(a, "def h1 : History := signerHistory 3 6\ndef h2 : History := signerHistory 3 6",
         "DB_NOMINAL");
  b = accept(a, "def h1 : History := signerHistory 3 6\ndef a1 : History := h1\ndef a2 : History := h1");
  assert(b->count == 3 && digest_eq(b->items[1].hash, b->items[2].hash));
}

int main(void) {
  Arena a;
#ifdef SIGNET_PROFILE_4
  assert(SG_FORMAT == 4 && SG_PROFILE == 4 && SG_CHECKER == 4 && SG_SUITE == 3 && SG_VERSION == 1);
#elif defined(SIGNET_PROFILE_3)
  assert(SG_FORMAT == 3 && SG_PROFILE == 3 && SG_CHECKER == 3 && SG_SUITE == 3 && SG_VERSION == 1);
#endif
  arena_init(&a, (size_t)1 << 29);
  alpha(&a);
  inference(&a);
  bindings(&a);
  references(&a);
#if SG_FORMAT == 1
  example(&a);
  hashes(&a);
#endif
  kernel_types(&a);
  malformed(&a);
  graph(&a);
  invalid_signature(&a);
  review_regressions(&a);
  arena_release(&a);
  programs();
  printf("%s identity: alpha, scope, inference, order, levels and refusals passed\n",
         SG_FORMAT == 4 ? "S6" : SG_FORMAT == 3 ? "S5" : SG_FORMAT == 2 ? "S4" : "S3");
  return 0;
}
