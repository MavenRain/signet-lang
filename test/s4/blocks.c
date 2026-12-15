#include "kernel/block.h"
#include "base/merkle.h"
#include "front/front.h"
#include "front/check.h"
#include "front/lower.h"
#ifdef NDEBUG
#error "enable assertions"
#endif
#include <assert.h>
#include <stdio.h>

static void rejected(Kernel *k, unsigned shape, ReplyCode rc, const uint8_t *bytes, unsigned n) {
  Diag *d = k->m->diag;
  diag_init(d);
  assert(!block(k, shape, rc, bytes, n));
  assert(d->set && !strcmp(d->code,"BASE_BOUND"));
}

static void bad_read(Kernel *k, unsigned shape, unsigned kind, Point root, const char *code) {
  Diag *d = k->m->diag;
  CType ty = {.tag = C_BLOCK, .shape = shape};
  Grid g = {.count = 1, .points = &root};
  Cube c = {.type = &ty, .data = &g};
  Decl decl = {.name = "x"};
  Static def = {.decl = &decl, .kind = STATIC_CUBE, .cube = &c};
  Term var = {.kind = TERM_VAR, .name = "x", .line = 1, .col = 1};
  Block out;
  k->defs = &def;
  k->work = KERNEL_WORK;
  diag_init(d);
  assert(!read_block(k, &var, kind, &out));
  assert(d->set && !strcmp(d->code, code));
  k->defs = NULL;
}

static void damaged_trees(Kernel *k) {
  Point leaf[2] = {{0}, {0}};
  Point pair[2] = {word(REPLY_OK), word(0)};
  Point root = {.value = 1, .parts = pair};
  unsigned b1 = bytes_shape(1), b9 = bytes_shape(9), dig = simple_shape(B_DIGEST);
  /* Nonzero unused high bit on an n < 8 leaf. */
  pair[1] = word(256);
  bad_read(k, b1, B_BYTES, root, "CUBE_TYPE");
  /* Non-NULL children on an n <= 8 leaf. */
  pair[1] = (Point){.parts = leaf};
  bad_read(k, b1, B_BYTES, root, "CUBE_TYPE");
  /* Nonzero value or NULL children on an internal node (n = 9 > 8). */
  root.value = 9;
  pair[1] = (Point){.value = 1, .parts = leaf};
  bad_read(k, b9, B_BYTES, root, "CUBE_TYPE");
  pair[1] = word(0);
  bad_read(k, b9, B_BYTES, root, "CUBE_TYPE");
  /* Root length above limit, non-NULL parts on reply code, out-of-range reply code. */
  root.value = BYTE_LIMIT + 1;
  pair[1] = word(0);
  bad_read(k, bytes_shape(BYTE_LIMIT), B_BYTES, root, "CUBE_TYPE");
  root.value = 1;
  pair[0] = (Point){.parts = leaf};
  bad_read(k, b1, B_BYTES, root, "CUBE_TYPE");
  pair[0] = word(REPLY_COUNT);
  bad_read(k, b1, B_BYTES, root, "CUBE_TYPE");
  /* Noncanonical Goldilocks residue inside a digest leaf. */
  {
    Point w[4] = {word(0), word(0), word(0), word(UINT64_MAX)};
    Point mid[2] = {{.parts = w}, {.parts = w + 2}};
    Point dpair[2] = {word(REPLY_OK), {.parts = mid}};
    Point droot = {.value = 32, .parts = dpair};
    bad_read(k, dig, B_DIGEST, droot, "CUBE_TYPE");
  }
  /* NULL root parts rejected by coherence before unpacking. */
  bad_read(k, b1, B_BYTES, word(1), "CUBE_SECTION");
}

static void check_prog(const char *src, const char *expect_err, unsigned expect_funcs,
                       uint64_t v0, uint64_t v1) {
  Arena a;
  Machine m;
  DeclList ds;
  IrProgram prog;
  Diag d;
  int ok;
  arena_init(&a, (size_t)1 << 26);
  diag_init(&d);
  ok = front_load(&a, "blocks-check.lang", src, strlen(src), &ds, &d);
  assert(ok);
  ok = check_program(&a, &ds, &m, &d);
  if (expect_err) {
    assert(!ok && d.set && !strcmp(d.code, expect_err));
  } else {
    assert(ok && !d.set);
    ok = lower_program(&m, &prog);
    assert(ok && prog.func_count == expect_funcs);
    if (expect_funcs >= 1) assert(prog.funcs[0].evidence->low == v0 && prog.funcs[0].evidence->high == v0);
    if (expect_funcs >= 2) assert(prog.funcs[1].evidence->low == v1 && prog.funcs[1].evidence->high == v1);
  }
  arena_release(&a);
}

static void routing_and_octets(void) {
  static char buf[8192];
  unsigned i;
  size_t off;
  /* first/second projections of kernel Prod (C_OBSERVATION) and nested Prod. */
  check_prog(
    "def b : Bytes 4 := bytes 4 (octets 1 2 3 4)\n"
    "def p : Prod Nat (Bytes 4) := pair (byteCount b) b\n"
    "def out : Nat := first p\n"
    "def nested : Prod (Bytes 4) (Prod Flag Goldilocks) := pair b (pair flagYes (field 1))\n"
    "def ok : Flag := first (second nested)\n",
    NULL, 2, 4, 1);
  /* bytes k (octets ...) supports 257 and 1024 octets, refusing 1025 with BASE_BOUND. */
  off = (size_t)snprintf(buf, sizeof buf, "def b : Bytes 257 := bytes 257 (octets");
  for (i = 0; i < 257; ++i) off += (size_t)snprintf(buf + off, sizeof buf - off, " 0");
  off += (size_t)snprintf(buf + off, sizeof buf - off, ")\ndef n : Nat := byteCount b\n");
  assert(off < sizeof buf);
  check_prog(buf, NULL, 1, 257, 0);
  off = (size_t)snprintf(buf, sizeof buf, "def b : Bytes 1024 := bytes 1024 (octets");
  for (i = 0; i < 1024; ++i) off += (size_t)snprintf(buf + off, sizeof buf - off, " 0");
  off += (size_t)snprintf(buf + off, sizeof buf - off, ")\ndef n : Nat := byteCount b\n");
  assert(off < sizeof buf);
  check_prog(buf, NULL, 1, 1024, 0);
  off = (size_t)snprintf(buf, sizeof buf, "def b : Bytes 1024 := bytes 1024 (octets");
  for (i = 0; i < 1025; ++i) off += (size_t)snprintf(buf + off, sizeof buf - off, " 0");
  off += (size_t)snprintf(buf + off, sizeof buf - off, ")\n");
  assert(off < sizeof buf);
  check_prog(buf, "BASE_BOUND", 0, 0, 0);
}

int main(void) {
  Arena a;
  Diag d;
  Machine m = {.arena = &a, .diag = &d, .def = "blocks"};
  Kernel k = {.m = &m, .work = KERNEL_WORK};
  uint8_t bytes[BYTE_LIMIT] = {0};
  unsigned digest = simple_shape(B_DIGEST);
  unsigned reply = simple_shape(B_DIGEST_REPLY);
  unsigned vector = block_shape(B_VECTOR,2,0,0);
  unsigned path = block_shape(B_PATH,2,H_KEY,1);
  S4Path p = {.tree = {H_KEY,2,1}, .index = 1};
  const Cube *b, *c;
  arena_init(&a, 1u << 22);
  diag_init(&d);
  assert(block(&k, bytes_shape(0), REPLY_OK, NULL, 0));
  assert(block(&k, bytes_shape(BYTE_LIMIT), REPLY_OK, bytes, BYTE_LIMIT));
  assert(block(&k, reply, BAD_INPUT, NULL, 0));
  assert(block(&k, vector, REPLY_OK, bytes, 64));
  b = block(&k, bytes_shape(2), REPLY_OK, bytes, 1);
  c = block(&k, bytes_shape(2), REPLY_OK, bytes, 2);
  assert(b && c && !same_grid(&k,b->data,c->data) && !d.set);
  rejected(&k, bytes_shape(1), REPLY_OK, bytes, 2);
  rejected(&k, bytes_shape(BYTE_LIMIT+1), REPLY_OK, bytes, 1);
  rejected(&k, digest, REPLY_OK, bytes, 31);
  rejected(&k, digest, BAD_INPUT, NULL, 0);
  rejected(&k, digest, REPLY_OK, NULL, 32);
  rejected(&k, reply, ZERO_DIVISOR, NULL, 0);
  rejected(&k, reply, BAD_INPUT, bytes, 32);
  rejected(&k, vector, REPLY_OK, bytes, 32);
  rejected(&k, block_shape(B_ROOT,2,H_KEY,2), REPLY_OK, bytes, 32);
  rejected(&k, block_shape(B_OPENING,1,0,0), REPLY_OK, bytes, 64);
  rejected(&k, simple_shape(B_KEY), REPLY_OK, bytes, 31);
  rejected(&k, simple_shape(B_KEY), REPLY_OK, bytes, 33);
  rejected(&k, 0, REPLY_OK, bytes, 0);
  memset(bytes+24,255,8);
  rejected(&k, digest, REPLY_OK, bytes, 32);
  rejected(&k, vector, REPLY_OK, bytes, 64);
  rejected(&k, simple_shape(B_OPENING), REPLY_OK, bytes, 64);
  assert(s4_path_bytes(&p,bytes,sizeof bytes) == 64);
  diag_init(&d);
  assert(block(&k,path,REPLY_OK,bytes,64) && !d.set);
  rejected(&k,block_shape(B_PATH,2,H_CHECKPOINT,1),REPLY_OK,bytes,64);
  bytes[27] = 2;
  rejected(&k,path,REPLY_OK,bytes,64);
  bytes[27] = 1;
  memset(bytes+56,255,8);
  rejected(&k,path,REPLY_OK,bytes,64);
  diag_init(&d);
  k.work = 1;
  assert(!block(&k,bytes_shape(0),REPLY_OK,NULL,0));
  assert(d.set && !strcmp(d.code,"KERNEL_WORK"));
  damaged_trees(&k);
  arena_release(&a);
  routing_and_octets();
  puts("S4 blocks: damaged nodes, grades, lengths, results, words, context, paths, routing and work passed");
  return 0;
}
