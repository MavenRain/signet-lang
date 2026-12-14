#include "safety/request.h"
#include "kernel/internal.h"

#include <inttypes.h>

/* Evaluate the certified IR separately from the normalizer and Wasm.
   Every loop and expression spends the same units as the IR proof. */
typedef struct {
  uint64_t locals[IR_LOCALS], result;
  unsigned left;
} Frame;

static int spend(Frame *f, unsigned steps) {
  if (f->left < steps) return 0;
  f->left -= steps;
  return 1;
}

static int compute(Frame *f, const IrExpr *e, uint64_t *out) {
  uint64_t x, y;
  if (!spend(f, 1)) return 0;
  switch (e->kind) {
  case IR_EXPR_LOCAL:
    *out = f->locals[e->local];
    return 1;
  case IR_EXPR_CONST:
    *out = e->value;
    return 1;
  case IR_EXPR_BINARY:
    break;
  case IR_EXPR_LOAD:
    return 0;
  }
  if (!compute(f, e->left, &x) || !compute(f, e->right, &y)) return 0;
  switch (e->op) {
  case IR_OP_ADD:
    if (UINT64_MAX - x < y) return 0;
    *out = x + y;
    return 1;
  case IR_OP_SUB:
    if (x < y) return 0;
    *out = x - y;
    return 1;
  case IR_OP_MUL:
    if (x && UINT64_MAX / x < y) return 0;
    *out = x * y;
    return 1;
  case IR_OP_DIV:
    if (!y) return 0;
    *out = x / y;
    return 1;
  case IR_OP_ADD_CARRY:
    *out = UINT64_MAX - x < y;
    return 1;
  case IR_OP_MUL_CARRY:
    *out = x && UINT64_MAX / x < y;
    return 1;
  case IR_OP_LE:
    *out = x <= y;
    return 1;
  case IR_OP_EQ:
    *out = x == y;
    return 1;
  case IR_OP_OR:
    *out = x | y;
    return 1;
  }
  return 0;
}

static int execute(Frame *f, IrBlock b) {
  size_t i;
  for (i = 0; i < b.count; ++i) {
    const IrStmt *s = b.items[i];
    uint64_t x;
    if (!spend(f, 1) || !compute(f, s->expr, &x)) return 0;
    switch (s->kind) {
    case IR_STMT_SET:
      f->locals[s->local] = x;
      break;
    case IR_STMT_IF:
      if (x > 1 || !execute(f, x ? s->body : s->otherwise)) return 0;
      break;
    case IR_STMT_REPEAT:
      while (x) {
        if (!spend(f, 3) || !execute(f, s->body)) return 0;
        --x;
      }
      break;
    case IR_STMT_RETURN:
      f->result = x;
      return 1;
    case IR_STMT_ALLOC:
    case IR_STMT_SWITCH:
    case IR_STMT_WHILE:
    case IR_STMT_TRAP:
      return 0;
    }
  }
  return 1;
}

static unsigned nibble(char c) {
  if (c >= '0' && c <= '9') return (unsigned)(c - '0');
  if (c >= 'a' && c <= 'f') return 10u + (unsigned)(c - 'a');
  return 16;
}

/* Read at most two characters per permitted byte and one terminator.
   Validate the length before writing even one octet. */
static size_t octets(const char *text, uint8_t *bytes) {
  size_t i, n = 0;
  if (!text) return 0;
  while (n <= 2 * ENVELOPE_BYTES && text[n]) ++n;
  if ((n & 1) || n > 2 * ENVELOPE_BYTES) return 0;
  for (i = 0; i < n; i += 2) {
    unsigned x = nibble(text[i]), y = nibble(text[i + 1]);
    if (x > 15 || y > 15) return 0;
    bytes[i / 2] = (uint8_t)(x * 16 + y);
  }
  return n / 2;
}

int entry_request(const IrFunc *f, WordState state, const char *hex, WordReply *out, Diag *d) {
  uint8_t bytes[ENVELOPE_BYTES];
  Frame frame;
  uint64_t claim = 0;
  size_t i, j, n;
  /* Program preparation precedes the call. A missing proof is an error. */
  if (!verify_entry(f, d)) return 0;
  *out = (WordReply){BAD_INPUT, state};
  n = octets(hex, bytes);
  if (!word_state_valid(state) || n != f->evidence->envelope_bytes || bytes[0] != 1
      || bytes[1] != 8 || bytes[2] != f->param_count + 1 || bytes[3]) return 1;
  for (i = 0; i <= f->param_count; ++i) {
    IrScalar sort = i < f->param_count ? f->params[i] : f->result;
    uint64_t x = 0;
    for (j = 0; j < 8; ++j) x |= (uint64_t)bytes[4 + 8 * i + j] << (8 * j);
    if (sort == IR_SCALAR_FLAG && x > 1) return 1;
    if (i == f->param_count) claim = x;
    else frame.locals[i] = x;
  }
  frame.left = f->evidence->steps - REQUEST_STEPS;
  frame.result = 0;
  if (!execute(&frame, f->body) || frame.result < f->evidence->low || frame.result > f->evidence->high)
    return diag_fail(d, "SAFETY_EXEC", f->name, "execution outside certificate");
  out->code = frame.result == claim ? REPLY_OK : BAD_PROOF;
  if (out->code == REPLY_OK) out->after.value = frame.result;
  return 1;
}

int request_command(Machine *m, const char *name, const char *hex, FILE *out) {
  const Static *s;
  IrProgram prog;
  WordReply r;
  size_t i;
  if (!lower_program(m, &prog)) return 1;
  for (i = 0; i < prog.func_count; ++i) {
    if (strcmp(name, prog.funcs[i].name)) continue;
    if (!entry_request(prog.funcs + i, (WordState){0}, hex, &r, m->diag)) return 1;
    break;
  }
  if (i == prog.func_count) {
    uint64_t scratch[COMMAND_WORDS];
    uint8_t bytes[ENVELOPE_BYTES];
    size_t size;
    for (s = m->kernel ? m->kernel->defs : NULL; s; s = s->prev)
      if (s->kind == STATIC_STATE && !strcmp(name, s->decl->name)) break;
    if (!s) return diag_fail(m->diag, "SAFETY_ENTRY", name, "need an entry or word state") + 1;
    size = octets(hex, bytes);
    r = check_bytes(s->reply->after, bytes, size, scratch, COMMAND_WORDS);
  }
  return fprintf(out, "%s %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                 reply_name(r.code), r.after.value, r.after.members, r.after.mask) < 0 ? 2 : 0;
}
