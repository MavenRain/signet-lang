#include "safety/proof.h"
#include "safety/request.h"
#include "front/front.h"

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void refusal(const IrFunc *f) {
  Diag d;
  int ok;
  diag_init(&d);
  ok = verify_entry(f, &d);
  assert(!ok && d.set);
}

/* Changing equality to order preserves all interval and work bounds.
   A separate copy of the same entry must still check. */
static void exact_body(IrFunc f) {
  IrStmt set;
  IrExpr cmp, rhs;
  const IrStmt *items[2];
  Diag d;
  int ok;
  assert(f.body.count == 2 && f.body.items[0]->kind == IR_STMT_SET);
  set = *f.body.items[0];
  cmp = *set.expr;
  assert(cmp.kind == IR_EXPR_BINARY && cmp.op == IR_OP_EQ);
  rhs = *cmp.right;
  cmp.right = &rhs;
  set.expr = &cmp;
  items[0] = &set;
  items[1] = f.body.items[1];
  f.body.items = items;
  diag_init(&d);
  ok = verify_entry(&f, &d);
  assert(ok && !d.set);
  cmp.op = IR_OP_LE;
  refusal(&f);
  cmp.op = IR_OP_EQ;
  rhs.local = 0;
  refusal(&f);
  rhs.local = 1;
  ++f.local_count;
  refusal(&f);
}

static void request(const IrFunc *f, const char *hex, ReplyCode code, uint64_t value) {
  WordState before = {85, 7, 4};
  WordReply reply;
  Diag d;
  int ok;
  diag_init(&d);
  ok = entry_request(f, before, hex, &reply, &d);
  assert(ok);
  assert(!d.set && reply.code == code);
  assert(reply.after.members == 7 && reply.after.mask == 4);
  assert(reply.after.value == (code == REPLY_OK ? value : before.value));
}

static void widest(const IrFunc *f) {
  char data[2 * ENVELOPE_BYTES + 3];
  size_t end = 2 * ENVELOPE_BYTES;
  assert(f->param_count == 16 && f->evidence->envelope_bytes == 140);
  memset(data, '0', sizeof data);
  memcpy(data, "01081100", 8);
  data[9] = '1';
  memcpy(data + 24, "2a", 2);
  data[8 + 16 * 15 + 1] = '1';
  memcpy(data + 8 + 16 * 16, "2a", 2);
  data[end] = 0;
  request(f, data, REPLY_OK, 42);
  data[8 + 16 * 15 + 1] = '0';
  request(f, data, BAD_PROOF, 0);
  data[8 + 16 * 15 + 1] = '2';
  request(f, data, BAD_INPUT, 0);
  data[8 + 16 * 15 + 1] = '1';
  data[end] = '0';
  data[end + 2] = 0;
  request(f, data, BAD_INPUT, 0);
  data[end - 2] = 0;
  request(f, data, BAD_INPUT, 0);
}

static void reports(Machine *m, const IrProgram *prog) {
  FILE *text = tmpfile();
  char buf[2048];
  size_t n;
  int rc;
  assert(text);
  ir_print(prog, text);
  rewind(text);
  n = fread(buf, 1, sizeof buf - 1, text);
  buf[n] = 0;
  assert(!ferror(text));
  rc = fclose(text);
  assert(!rc);
  assert(strstr(buf, "witness=8") && strstr(buf, "trace=") && strstr(buf, "heap=0"));
  assert(strstr(buf, "stack=") && strstr(buf, "code=") && strstr(buf, "live="));
  assert(strstr(buf, "steps=") && strstr(buf, "folds=") && strstr(buf, "source-depth="));
  assert(strstr(buf, "input=") && strstr(buf, "output=32") && strstr(buf, "envelope="));
  if (!strcmp(prog->funcs[0].name, "answer")) {
    char *arg = "00";
    text = tmpfile();
    assert(text);
    rc = eval_command(m, "answer", NULL, 0, text, stderr);
    assert(!rc);
    rc = eval_command(m, "keep", &arg, 1, text, stderr);
    assert(rc == 2);
    assert(m->diag->set && !strcmp(m->diag->code, "EVAL_ARGS"));
    diag_init(m->diag);
    rc = eval_command(m, "total", NULL, 0, text, stderr);
    assert(rc == 1);
    assert(m->diag->set && !strcmp(m->diag->code, "EVAL_ENTRY"));
    diag_init(m->diag);
    rc = fclose(text);
    assert(!rc);
  }
}

static void checked(const char *path) {
  static char text[SOURCE_MAX_BYTES + 1];
  FILE *file = fopen(path, "rb");
  Arena arena;
  Machine m;
  Diag d;
  DeclList ds;
  IrProgram prog;
  size_t i, n;
  int ok;
  assert(file);
  n = fread(text, 1, sizeof text, file);
  assert(!ferror(file) && n < sizeof text);
  ok = fclose(file);
  assert(!ok);
  text[n] = 0;
  arena_init(&arena, (size_t)1 << 30);
  diag_init(&d);
  ok = front_load(&arena, path, text, n, &ds, &d);
  assert(ok);
  ok = elaborate_program(&arena, &ds, &m, &d);
  assert(ok);
  ok = lower_program(&m, &prog);
  assert(!ok && d.set);
  diag_init(&d);
  ok = check_program(&arena, &ds, &m, &d);
  assert(ok);
  ok = lower_program(&m, &prog);
  assert(ok && prog.func_count && !d.set);
  reports(&m, &prog);
  for (i = 0; i < prog.func_count; ++i) {
    IrFunc f = prog.funcs[i];
    IrEvidence p;
    IrStmt invalid = {.kind = IR_STMT_TRAP};
    const IrStmt *row = &invalid;
    IrExpr operand = {.kind = IR_EXPR_LOCAL, .local = f.local_count};
    ok = verify_entry(&f, &d);
    assert(ok && !d.set);
    assert(f.evidence);
    p = *f.evidence;
    assert(p.source_steps && p.steps && p.trace_bytes >= p.steps);
    assert(p.input_bytes == f.param_count * 8 && p.output_bytes >= 9);
    assert(p.witness_bytes == 8 && p.output_bytes >= 32);
    assert(p.envelope_bytes == 4 + p.input_bytes + p.witness_bytes);
    assert(p.live_bytes >= f.local_count * 8 + p.output_bytes && p.stack_words > 0);
    assert(p.live_bytes <= 65536 && !p.heap_bytes && p.code_bytes);
    if (!strcmp(f.name, "same")) exact_body(f);
    if (!strcmp(f.name, "widest")) widest(&f);
    if (!strcmp(f.name, "answer")) assert(p.low == 42 && p.high == 42);
    if (!strcmp(f.name, "repeat")) assert(p.low == 30 && p.high == 42 && p.fold_steps >= 4);
    if (!strcmp(f.name, "nested")) assert(p.low <= 24 && p.high >= 42);
    if (!strcmp(f.name, "answer")) {
      request(&f, "010801002a00000000000000", REPLY_OK, 42);
      request(&f, "010801002b00000000000000", BAD_PROOF, 0);
      request(&f, "010801002A00000000000000", BAD_INPUT, 0);
      request(&f, "010801002a0000000000000", BAD_INPUT, 0);
      request(&f, "01080000", BAD_INPUT, 0);
      request(&f, "010401002a00000000000000", BAD_INPUT, 0);
    }
    if (!strcmp(f.name, "bounded")) {
      request(&f, "0108020001000000000000002a00000000000000", REPLY_OK, 42);
      request(&f, "0108020000000000000000000500000000000000", REPLY_OK, 5);
      request(&f, "0108020000000000000000002a00000000000000", BAD_PROOF, 0);
      request(&f, "0108020002000000000000002a00000000000000", BAD_INPUT, 0);
      request(&f, "01080200ffffffffffffffff2a00000000000000", BAD_INPUT, 0);
    }
    if (!strcmp(f.name, "smaller")) {
      request(&f, "01080200ffffffffffffffff0000000000000000", REPLY_OK, 0);
      request(&f, "0108020029000000000000000100000000000000", REPLY_OK, 1);
      request(&f, "0108020029000000000000000200000000000000", BAD_INPUT, 0);
    }
    if (!strcmp(f.name, "repeat")) {
      request(&f, "0108020001000000000000002a00000000000000", REPLY_OK, 42);
      request(&f, "0108020000000000000000001e00000000000000", REPLY_OK, 30);
    }
    if (!strcmp(f.name, "run"))
      request(&f, "01080200ffffffffffffffff0700000000000000", REPLY_OK, 7);
    f.evidence = NULL;
    refusal(&f);
    f.evidence = &p;
    --p.steps;
    refusal(&f);
    p = *prog.funcs[i].evidence;
    p.live_bytes = 0;
    refusal(&f);
    p = *prog.funcs[i].evidence;
    p.witness_bytes = 0;
    refusal(&f);
    p = *prog.funcs[i].evidence;
    f.body = (IrBlock){&row, 1};
    refusal(&f);
    invalid.kind = IR_STMT_ALLOC;
    refusal(&f);
    invalid.kind = IR_STMT_RETURN;
    invalid.expr = &operand;
    refusal(&f);
  }
  printf("S2 evidence: %s, %zu entries and refusal controls\n", path, prog.func_count);
  arena_release(&arena);
}

int main(void) {
  checked("test/s2/word.lang");
  checked("test/s2/bounded.lang");
  checked("test/s2/algebra.lang");
  checked("test/s2/proof.lang");
  checked("test/s2/limits.lang");
  return 0;
}
