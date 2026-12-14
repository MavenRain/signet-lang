#include "safety/proof.h"

#include <stdlib.h>
#include <string.h>

#define IR_HEIGHT 64u
#define IR_NODES 8192u

typedef struct {
  const IrFunc *fn;
  Diag *diag;
  unsigned nodes, block_height, expr_height, steps;
  unsigned char role[IR_LOCALS];
  Range *scratch;
  Range result;
} Proof;

/* A local with low > high has no definition on some incoming path. */
static const Range missing = {1, 0};

static int reject(Proof *p, const char *code, const char *why) {
  return diag_fail(p->diag, code, p->fn->name, "%s", why);
}

static int cost(Proof *p, unsigned n) {
  if (n > IR_STEPS - p->steps) return reject(p, "SAFETY_WORK", "IR work bound exceeded");
  p->steps += n;
  return 1;
}

static int node(Proof *p, unsigned depth) {
  if (depth > IR_HEIGHT) return reject(p, "SAFETY_STACK", "IR nesting bound exceeded");
  if (++p->nodes > IR_NODES) return reject(p, "SAFETY_CODE", "IR code bound exceeded");
  return 1;
}

/* A loop counter cannot also be a parameter, a scratch local, a
   counter of another loop or an operand of an expression. */
static int local(Proof *p, unsigned i, int counter) {
  if (i >= p->fn->local_count || p->role[i] == 2 || (counter && p->role[i]))
    return reject(p, "SAFETY_LAYOUT", "invalid local or counter use");
  p->role[i] = counter ? 2 : 1;
  return 1;
}

static int shape_expr(Proof *p, const IrExpr *e, unsigned depth) {
  if (!e || !node(p, depth)) return reject(p, "SAFETY_LAYOUT", "missing bounded expression");
  if (depth > p->expr_height) p->expr_height = depth;
  switch (e->kind) {
  case IR_EXPR_CONST:
    return 1;
  case IR_EXPR_LOCAL:
    return local(p, e->local, 0);
  case IR_EXPR_BINARY:
    return e->op >= IR_OP_ADD && e->op <= IR_OP_OR
      && shape_expr(p, e->left, depth + 1) && shape_expr(p, e->right, depth + 1);
  case IR_EXPR_LOAD:
    break;
  }
  return reject(p, "SAFETY_LAYOUT", "unsupported memory expression");
}

/* Validate all code before abstract execution, even a dead branch. */
static int shape(Proof *p, IrBlock b, unsigned depth, int candidate) {
  size_t i;
  if (depth > IR_HEIGHT) return reject(p, "SAFETY_STACK", "IR block nesting bound exceeded");
  if (depth > p->block_height) p->block_height = depth;
  if ((!b.items && b.count) || b.count > IR_NODES || (!depth && !b.count))
    return reject(p, "SAFETY_LAYOUT", "invalid block size");
  for (i = 0; i < b.count; ++i) {
    const IrStmt *s = b.items[i];
    if (!s || !node(p, depth)) return reject(p, "SAFETY_LAYOUT", "missing statement");
    if ((s->kind == IR_STMT_RETURN) != (!depth && i + 1 == b.count))
      return reject(p, "SAFETY_LAYOUT", "need one final return");
    if (s->kind == IR_STMT_TRAP && candidate) continue;
    if (s->kind == IR_STMT_ALLOC || s->kind == IR_STMT_SWITCH || s->kind == IR_STMT_WHILE
        || s->kind == IR_STMT_TRAP)
      return reject(p, "SAFETY_LAYOUT", "unsupported memory, dispatch, loop or trap");
    if (!shape_expr(p, s->expr, 1)) return reject(p, "SAFETY_LAYOUT", "invalid expression");
    switch (s->kind) {
    case IR_STMT_SET:
      if (s->local < p->fn->param_count || !local(p, s->local, 0))
        return reject(p, "SAFETY_LAYOUT", "invalid assignment");
      break;
    case IR_STMT_REPEAT:
      if (!local(p, s->counter, 1) || !shape(p, s->body, depth + 1, candidate)) return 0;
      break;
    case IR_STMT_IF:
      if (!shape(p, s->body, depth + 1, candidate)
          || !shape(p, s->otherwise, depth + 1, candidate)) return 0;
      break;
    case IR_STMT_RETURN:
      break;
    case IR_STMT_ALLOC:
    case IR_STMT_SWITCH:
    case IR_STMT_WHILE:
    case IR_STMT_TRAP:
    default:
      return reject(p, "SAFETY_LAYOUT", "unknown IR instruction");
    }
  }
  return 1;
}

static int expr(Proof *p, const IrExpr *e, const Range *state, Range *out) {
  Range x, y;
  if (!cost(p, 1)) return 0;
  switch (e->kind) {
  case IR_EXPR_CONST:
    *out = (Range){e->value, e->value};
    return 1;
  case IR_EXPR_LOCAL:
    *out = state[e->local];
    return out->low <= out->high || reject(p, "SAFETY_LAYOUT", "local may lack a value");
  case IR_EXPR_LOAD:
    return reject(p, "SAFETY_LAYOUT", "no heap in this profile");
  case IR_EXPR_BINARY:
    break;
  }
  if (!expr(p, e->left, state, &x) || !expr(p, e->right, state, &y)) return 0;
  switch (e->op) {
  case IR_OP_ADD:
  case IR_OP_ADD_CARRY:
    if (UINT64_MAX - x.high < y.high) goto overflow;
    *out = e->op == IR_OP_ADD ? (Range){x.low + y.low, x.high + y.high} : (Range){0, 0};
    return 1;
  case IR_OP_MUL:
  case IR_OP_MUL_CARRY:
    if (x.high && UINT64_MAX / x.high < y.high) goto overflow;
    *out = e->op == IR_OP_MUL ? (Range){x.low * y.low, x.high * y.high} : (Range){0, 0};
    return 1;
  case IR_OP_SUB:
    if (x.low < y.high) goto overflow;
    *out = (Range){x.low - y.high, x.high - y.low};
    return 1;
  case IR_OP_DIV:
    if (!y.low) return reject(p, "SAFETY_DIVISOR", "unproved divisor in IR");
    *out = (Range){x.low / y.high, x.high / y.low};
    return 1;
  case IR_OP_LE:
    *out = (Range){x.high <= y.low, x.low <= y.high};
    return 1;
  case IR_OP_EQ:
    *out = (Range){x.low == x.high && y.low == y.high && x.low == y.low,
                   x.low <= y.high && y.low <= x.high};
    return 1;
  case IR_OP_OR:
    if (x.high > 1 || y.high > 1) goto overflow;
    *out = (Range){x.low | y.low, x.high | y.high};
    return 1;
  }
overflow:
  return reject(p, "SAFETY_RANGE", "unproved arithmetic or tag in IR");
}

static void merge(Range *dst, const Range *other, unsigned n) {
  unsigned i;
  for (i = 0; i < n; ++i) {
    Range x = dst[i], y = other[i];
    dst[i] = x.low > x.high || y.low > y.high ? missing
      : (Range){x.low < y.low ? x.low : y.low, x.high > y.high ? x.high : y.high};
  }
}

static int run(Proof *p, IrBlock b, Range *state, unsigned depth) {
  unsigned n = p->fn->local_count;
  Range *copy = p->scratch + (depth + 1) * n;
  size_t i;
  for (i = 0; i < b.count; ++i) {
    const IrStmt *s = b.items[i];
    Range v;
    if (!cost(p, 1)) return 0;
    if (s->kind == IR_STMT_TRAP) return reject(p, "SAFETY_TRAP", "possible target trap");
    if (!expr(p, s->expr, state, &v)) return 0;
    switch (s->kind) {
    case IR_STMT_SET:
      state[s->local] = v;
      break;
    case IR_STMT_IF:
      if (v.high > 1) return reject(p, "SAFETY_CASE", "invalid condition");
      if (v.low == v.high) {
        if (!run(p, v.low ? s->body : s->otherwise, state, depth + 1)) return 0;
      } else {
        memcpy(copy, state, n * sizeof *copy);
        if (!run(p, s->body, state, depth + 1)
            || !run(p, s->otherwise, copy, depth + 1)) return 0;
        merge(state, copy, n);
      }
      break;
    case IR_STMT_REPEAT: {
      unsigned step;
      if (v.high > SOURCE_FOLD) return reject(p, "SAFETY_WORK", "unbounded IR loop");
      memcpy(copy, state, n * sizeof *copy);
      for (step = 1; step <= v.high; ++step) {
        if (!cost(p, 3) || !run(p, s->body, copy, depth + 1)) return 0;
        if (step == v.low) memcpy(state, copy, n * sizeof *copy);
        if (step > v.low) merge(state, copy, n);
      }
      break;
    }
    case IR_STMT_RETURN:
      p->result = v;
      break;
    case IR_STMT_ALLOC:
    case IR_STMT_SWITCH:
    case IR_STMT_WHILE:
    case IR_STMT_TRAP:
      return reject(p, "SAFETY_LAYOUT", "unexpected instruction in scalar proof");
    }
  }
  return 1;
}

static IrScalar scalar(int flag) {
  return flag ? IR_SCALAR_FLAG : IR_SCALAR_NAT;
}

static int derive(const IrFunc *fn, const SourceProof *src, int candidate,
                  IrEvidence *out, Diag *diag) {
  Proof p = {.fn = fn, .diag = diag};
  unsigned i, n = fn->local_count;
  int ok;
  if (!src || !fn->name || !src->name || strcmp(fn->name, src->name)
      || fn->param_count > ENTRY_PARAMS_MAX || fn->param_count != src->entry.param_count
      || fn->result != scalar(src->entry.result_flag) || n < fn->param_count || n > IR_LOCALS
      || (fn->param_count && !fn->params) || !src->steps || src->steps > SOURCE_STEPS
      || !src->depth || src->depth > SOURCE_DEPTH || src->folds > SOURCE_STEPS)
    return reject(&p, "SAFETY_LAYOUT", "no matching source certificate");
  for (i = 0; i < fn->param_count; ++i) {
    if (fn->params[i] != scalar(src->entry.param_flag[i]))
      return reject(&p, "SAFETY_LAYOUT", "parameter type changed");
    p.role[i] = 1;
  }
  if (!shape(&p, fn->body, 0, candidate) || !cost(&p, REQUEST_STEPS)) return 0;
  p.scratch = calloc((p.block_height + 2) * (n + 1), sizeof *p.scratch);
  if (!p.scratch) return reject(&p, "SAFETY_MEMORY", "cannot prove IR bounds");
  for (i = 0; i < n; ++i)
    p.scratch[i] = i >= fn->param_count ? missing
      : (Range){0, src->entry.param_flag[i] ? 1 : UINT64_MAX};
  ok = run(&p, fn->body, p.scratch, 0);
  free(p.scratch);
  if (!ok) return 0;
  if (p.result.low < src->output.low || p.result.high > src->output.high
      || (src->entry.result_flag && p.result.high > 1))
    return reject(&p, "SAFETY_RANGE", "IR result exceeds proved source range");
  out->source = src;
  out->low = p.result.low;
  out->high = p.result.high;
  out->source_steps = src->steps;
  out->source_depth = src->depth;
  out->fold_steps = src->folds;
  out->input_bytes = src->entry.param_count * 8;
  out->output_bytes = 32;
  out->witness_bytes = 8;
  out->envelope_bytes = 4 + out->input_bytes + out->witness_bytes;
  out->steps = p.steps;
  out->trace_bytes = p.steps * 32;
  out->heap_bytes = 0;
  out->stack_words = 8 + p.expr_height + 2 * p.block_height;
  out->live_bytes = 1024 + 8 * (IR_LOCALS + 3 + out->stack_words)
    + out->input_bytes + out->witness_bytes + out->output_bytes;
  out->code_bytes = 1024 + p.nodes * 128;
  if (out->live_bytes > IR_BYTES)
    return reject(&p, "SAFETY_MEMORY", "IR frame exceeds scalar limits");
  return 1;
}

/* Ranges can coincide for different computations. Retain the exact
   structure after cleaning, independently of the candidate's pointers.
   Only visit a tree that has already passed shape and range checks. */
struct IrRecord {
  const char *name;
  size_t size;
  uint64_t words[];
};

typedef struct {
  size_t size, pos;
  uint64_t *write;
  const uint64_t *read;
} Record;

static int put(Record *r, uint64_t x) {
  if (r->pos >= r->size) return 0;
  if (r->write) r->write[r->pos] = x;
  if (r->read && r->read[r->pos] != x) return 0;
  ++r->pos;
  return 1;
}

static int record_expr(Record *r, const IrExpr *e) {
  if (!put(r, e->kind)) return 0;
  switch (e->kind) {
  case IR_EXPR_CONST: return put(r, e->value);
  case IR_EXPR_LOCAL: return put(r, e->local);
  case IR_EXPR_BINARY:
    return put(r, e->op) && record_expr(r, e->left) && record_expr(r, e->right);
  case IR_EXPR_LOAD: return 0;
  }
  return 0;
}

static int record_block(Record *r, IrBlock b) {
  size_t i;
  if (!put(r, b.count)) return 0;
  for (i = 0; i < b.count; ++i) {
    const IrStmt *s = b.items[i];
    if (!put(r, s->kind) || !record_expr(r, s->expr)) return 0;
    switch (s->kind) {
    case IR_STMT_SET:
      if (!put(r, s->local)) return 0;
      break;
    case IR_STMT_IF:
      if (!record_block(r, s->body) || !record_block(r, s->otherwise)) return 0;
      break;
    case IR_STMT_REPEAT:
      if (!put(r, s->counter) || !record_block(r, s->body)) return 0;
      break;
    case IR_STMT_RETURN: break;
    case IR_STMT_SWITCH:
    case IR_STMT_TRAP:
    case IR_STMT_WHILE:
    case IR_STMT_ALLOC: return 0;
    }
  }
  return 1;
}

static int record_entry(Record *r, const IrFunc *fn) {
  size_t i;
  if (!put(r, fn->param_count) || !put(r, fn->result) || !put(r, fn->local_count)) return 0;
  for (i = 0; i < fn->param_count; ++i)
    if (!put(r, fn->params[i])) return 0;
  return record_block(r, fn->body);
}

static const struct IrRecord *record(Machine *m, const IrFunc *fn) {
  Record r = {.size = 4 + ENTRY_PARAMS_MAX + 3 * IR_NODES};
  struct IrRecord *copy;
  if (!record_entry(&r, fn)) return NULL;
  copy = arena_alloc(m->arena, sizeof *copy + r.pos * sizeof *copy->words);
  if (!copy) return NULL;
  copy->name = arena_strndup(m->arena, fn->name, strlen(fn->name));
  if (!copy->name) return NULL;
  copy->size = r.pos;
  r = (Record){.size = copy->size, .write = copy->words};
  return record_entry(&r, fn) && r.pos == copy->size ? copy : NULL;
}

static int matches(const IrFunc *fn, const struct IrRecord *copy) {
  Record r;
  if (!copy || strcmp(fn->name, copy->name)) return 0;
  r = (Record){.size = copy->size, .read = copy->words};
  return record_entry(&r, fn) && r.pos == copy->size;
}

int verify_entry(const IrFunc *fn, Diag *diag) {
  const IrEvidence *e = fn->evidence;
  IrEvidence actual;
  if (!e) return diag_fail(diag, "SAFETY_PROOF", fn->name, "missing lowering evidence");
  if (!derive(fn, e->source, 0, &actual, diag)) return 0;
  if (!matches(fn, e->source->record))
    return diag_fail(diag, "SAFETY_PROOF", fn->name, "entry differs from its checked body");
  if (e->low != actual.low || e->high != actual.high || e->source_steps != actual.source_steps
      || e->source_depth != actual.source_depth || e->fold_steps != actual.fold_steps
      || e->input_bytes != actual.input_bytes || e->output_bytes != actual.output_bytes
      || e->witness_bytes != actual.witness_bytes || e->envelope_bytes != actual.envelope_bytes
      || e->steps != actual.steps
      || e->trace_bytes != actual.trace_bytes || e->heap_bytes != actual.heap_bytes
      || e->stack_words != actual.stack_words || e->live_bytes != actual.live_bytes
      || e->code_bytes != actual.code_bytes)
    return diag_fail(diag, "SAFETY_PROOF", fn->name, "stale lowering evidence");
  return 1;
}

/* Only called after the proof that no execution reaches a trap. */
static int clean(Machine *m, IrBlock raw, IrBlock *out) {
  const IrStmt **items = arena_alloc(m->arena, (raw.count + 1) * sizeof *items);
  size_t i, n = 0;
  if (!items) return diag_fail(m->diag, "OOM", m->def, "no space for IR block");
  for (i = 0; i < raw.count; ++i) {
    const IrStmt *s = raw.items[i];
    if (s->kind == IR_STMT_TRAP) continue;
    if (s->kind == IR_STMT_IF || s->kind == IR_STMT_REPEAT) {
      IrStmt *next = arena_alloc(m->arena, sizeof *next);
      if (!next) return diag_fail(m->diag, "OOM", m->def, "no space for IR statement");
      *next = *s;
      if (!clean(m, s->body, &next->body)) return 0;
      if (s->kind == IR_STMT_IF) {
        if (!clean(m, s->otherwise, &next->otherwise)) return 0;
        if (!next->body.count && !next->otherwise.count) continue;
      }
      s = next;
    }
    items[n++] = s;
  }
  *out = (IrBlock){items, n};
  return 1;
}

int certify(Machine *m, Admission *s) {
  IrProgram draft;
  IrFunc *funcs;
  unsigned i, n = 0;
  if (!lower_candidates(m, &draft) || m->diag->set) return 0;
  funcs = arena_alloc(m->arena, (draft.func_count + 1) * sizeof *funcs);
  if (!funcs) return diag_fail(m->diag, "OOM", NULL, "no space for certified entries");
  for (i = 0; i < s->count; ++i) {
    SourceProof *src = s->proof + i;
    IrEvidence *e;
    IrFunc *fn;
    if (!src->name) continue;
    m->def = src->name;
    if (n >= draft.func_count)
      return diag_fail(m->diag, "SAFETY_PROOF", m->def, "missing entry");
    fn = funcs + n;
    *fn = draft.funcs[n++];
    e = arena_alloc(m->arena, sizeof *e);
    if (!e) return diag_fail(m->diag, "OOM", m->def, "no space for lowering evidence");
    if (!derive(fn, src, 1, e, m->diag) || !clean(m, fn->body, &fn->body)
        || !derive(fn, src, 0, e, m->diag)) return 0;
    src->record = record(m, fn);
    if (!src->record) return diag_fail(m->diag, "OOM", m->def, "cannot store checked entry");
    fn->evidence = e;
  }
  if (n != draft.func_count)
    return diag_fail(m->diag, "SAFETY_PROOF", NULL, "unexpected entry");
  s->program = (IrProgram){funcs, n};
  return 1;
}

int lower_program(Machine *m, IrProgram *prog) {
  const Admission *s = m->admission;
  unsigned i, n = 0;
  *prog = (IrProgram){0};
  if (!s || s->count != m->def_count || m->diag->set)
    return diag_fail(m->diag, "SAFETY_PROOF", NULL, "program has no source proof");
  for (i = 0; i < s->count; ++i) {
    const IrFunc *fn;
    if (!s->proof[i].name) continue;
    if (n >= s->program.func_count)
      return diag_fail(m->diag, "SAFETY_PROOF", NULL, "entry count changed");
    fn = s->program.funcs + n++;
    if (!fn->evidence || fn->evidence->source != s->proof + i || fn->name != m->defs[i].name)
      return diag_fail(m->diag, "SAFETY_PROOF", NULL, "entry lost its source proof");
    if (!verify_entry(fn, m->diag)) return 0;
  }
  if (n != s->program.func_count)
    return diag_fail(m->diag, "SAFETY_PROOF", NULL, "unproved entry");
  *prog = s->program;
  return 1;
}
