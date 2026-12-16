#include "t1/t1.h"
#include "t1/wasm_base.h"
#include "t1/wasm_proto.h"
#include "target.h"
#include "safety/proof.h"
#include "safety/reply.h"
#include "base/field.h"
#include "base/merkle.h"

#include <stdlib.h>
#include <string.h>

void t1_fixture_verifier_id(S4Digest *out) {
  static const uint8_t tag[] = "SIGNET-S6-FIXTURE-VERIFIER-NO-STARK";
  (void)s4_hash(H_CHANNEL, 1, &(Slice){tag, sizeof tag - 1}, out);
}

/* Compute a deterministic versioned H_CODE digest over the certified IR
   records (names, sorts, local counts, exact prefix-order IR trees) and
   manifest target metadata. Independent of file paths, comments, or
   erased static test witnesses. */
static int hash_certified_program(const IrProgram *prog, const uint8_t *fallback,
                                  size_t fallback_len, S4Digest *out) {
  size_t i, j, cap = 256, len = 0;
  uint8_t *buf;
  int ok;
  if (!prog || !prog->func_count) {
    return t1_program_digest(T1_PROG_SOURCE, fallback, fallback_len, out);
  }
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = &prog->funcs[i];
    if (!fn->evidence || !fn->evidence->source || !fn->evidence->source->record)
      return 0;
    cap += 16 + strlen(fn->name) + fn->evidence->source->record->size * 8;
  }
  buf = malloc(cap);
  if (!buf) return 0;
  s4_u32(buf, (uint32_t)prog->func_count);
  len = 4;
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = &prog->funcs[i];
    const struct IrRecord *rec = fn->evidence->source->record;
    size_t nlen = strlen(fn->name);
    s4_u32(buf + len, (uint32_t)nlen); len += 4;
    memcpy(buf + len, fn->name, nlen); len += nlen;
    s4_u32(buf + len, (uint32_t)rec->size); len += 4;
    for (j = 0; j < rec->size; ++j) {
      gold_encode(buf + len, rec->words[j]);
      len += 8;
    }
  }
  ok = t1_program_digest(T1_PROG_IR, buf, len, out);
  free(buf);
  return ok;
}

static int valid_t1_name(const char *s) {
  unsigned i;
  if (!s || !s[0]) return 0;
  for (i = 0; s[i]; ++i) {
    char c = s[i];
    if (i >= 128 || !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                     || (i && ((c >= '0' && c <= '9') || c == '\'')))) return 0;
  }
  return 1;
}

int t1_prepare_manifest(const Machine *m, const IrProgram *prog,
                        const uint8_t *source_bytes, size_t source_len,
                        const char *manifest_name, int require_protocol,
                        T1Manifest *out, FILE *err) {
  T1Manifest explicit_m, built;
  int found;
  uint32_t need_in = 142u, need_out = 256u, need_mem = T1_MEMORY_CAP;
  uint32_t need_steps = 65536u, need_perms = 32u;
  size_t i, j, code_bytes = 128;
  Diag d;

  if (!prog || !out) return 0;
  if (prog->func_count > 512) {
    if (err) fputs("langc: SAFETY_CODE: -: at most 512 certified entries allowed\n", err);
    return 0;
  }
  diag_init(&d);
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = &prog->funcs[i];
    if (!valid_t1_name(fn->name)) {
      if (err) fputs("langc: SAFETY_CODE: -: need a source name of at most 128 bytes\n", err);
      return 0;
    }
    for (j = 0; j < i; ++j) {
      if (!strcmp(fn->name, prog->funcs[j].name)) {
        if (err) fputs("langc: SAFETY_CODE: -: duplicate export\n", err);
        return 0;
      }
    }
    if (!verify_entry(fn, &d)) {
      if (err) diag_print(&d, err);
      return 0;
    }
    code_bytes += fn->evidence->code_bytes;
    if (code_bytes > (size_t)16 * 1024 * 1024) {
      if (err) fputs("langc: SAFETY_CODE: -: module bound exceeds 16 MiB\n", err);
      return 0;
    }
    if (fn->evidence->steps > need_steps)
      need_steps = fn->evidence->steps;
    {
      uint32_t sc_in = 6u + 8u * ((uint32_t)fn->param_count + 1u);
      if (sc_in > need_in) need_in = sc_in;
    }
  }

  found = kernel_find_manifest(m, manifest_name, &explicit_m);
  if (found < 0) {
    if (err) fprintf(err, "langc: MANIFEST_FORM: -: definition '%s' is not a checked Manifest\n",
                     manifest_name ? manifest_name : "manifest");
    return 0;
  }
  if (manifest_name && found == 0) {
    if (err) fprintf(err, "langc: MANIFEST_MISSING: -: no checked Manifest named '%s'\n", manifest_name);
    return 0;
  }
  if (found == 1) {
    if (require_protocol) {
      need_in = explicit_m.n > 4u ? 13312u : 8192u;
      need_out = explicit_m.n > 4u ? 6400u : 4096u;
      need_steps = explicit_m.n > 4u ? 67108864u : 16000000u;
      need_perms = explicit_m.n > 4u ? 2048u : 1024u;
    }
    if (explicit_m.target != T1_TARGET_WASM) {
      if (err) fputs("langc: MANIFEST_TARGET: -: T1 build requires targetT1 manifest\n", err);
      return 0;
    }
    if (explicit_m.input_cap < need_in || explicit_m.output_cap < need_out
        || explicit_m.memory_cap < need_mem || explicit_m.step_cap < need_steps
        || explicit_m.perm_cap < need_perms) {
      if (err) fputs("langc: MANIFEST_BOUND: -: manifest caps do not cover certified T1 module bounds\n", err);
      return 0;
    }
    *out = explicit_m;
    return 1;
  }

  /* No explicit manifest: require at least one certified scalar entry (or protocol mode). */
  if (!prog->func_count && !require_protocol) {
    if (err) fputs("langc: SAFETY_CODE: -: need 1 to 512 certified entries or a T1 Manifest\n", err);
    return 0;
  }
  memset(&built, 0, sizeof built);
  built.target = T1_TARGET_WASM;
  if (!hash_certified_program(prog, source_bytes, source_len, &built.site.program)) {
    if (err) fputs("langc: SAFETY_CODE: -: cannot hash certified program\n", err);
    return 0;
  }
  built.site.mode = 0;
  built.site.chain = 0;
  built.site.contract = 1;
  built.site.retained = 4;
  built.site.leaves = 4;
  built.policy = built.site.program;
  built.root = built.site.program;
  built.n = 1;
  built.t = 1;
  t1_fixture_verifier_id(&built.verifier);
  built.input_cap = T1_INPUT_CAP;
  built.output_cap = T1_OUTPUT_CAP;
  built.memory_cap = T1_MEMORY_CAP;
  built.step_cap = T1_STEP_CAP;
  built.perm_cap = T1_PERM_CAP;
  if (!t1_manifest_build(&built, out)) {
    if (err) fputs("langc: MANIFEST_BOUND: -: cannot certify default T1 manifest\n", err);
    return 0;
  }
  return 1;
}

/* Emit a certified scalar IR expression/block into WFunc (zero traps!). */
static void emit_ir_op(WFunc *f, IrOp op, uint32_t t) {
  switch (op) {
    case IR_OP_ADD: w_op(f, W_OP_I64_ADD); break;
    case IR_OP_SUB:
      w_set(f, t + 1); w_set(f, t);
      w_get(f, t); w_get(f, t + 1); w_op(f, W_OP_I64_SUB);
      w_i64(f, 0);
      w_get(f, t); w_get(f, t + 1); w_op(f, W_OP_I64_GE_U);
      w_select(f);
      break;
    case IR_OP_MUL: w_op(f, W_OP_I64_MUL); break;
    case IR_OP_DIV: w_op(f, W_OP_I64_DIV_U); break;
    case IR_OP_EQ: w_op(f, W_OP_I64_EQ); w_op(f, W_OP_I64_EXTEND_I32_U); break;
    case IR_OP_LE: w_op(f, W_OP_I64_LE_U); w_op(f, W_OP_I64_EXTEND_I32_U); break;
    case IR_OP_ADD_CARRY:
      w_set(f, t + 1); w_set(f, t);
      w_get(f, t); w_get(f, t + 1); w_op(f, W_OP_I64_ADD);
      w_get(f, t); w_op(f, W_OP_I64_LT_U); w_op(f, W_OP_I64_EXTEND_I32_U);
      break;
    case IR_OP_MUL_CARRY:
      w_set(f, t + 1); w_set(f, t);
      w_get(f, t + 1); w_i64(f, ~(uint64_t)0); w_i64(f, 1);
      w_get(f, t); w_get(f, t); w_op(f, W_OP_I64_EQZ); w_select(f);
      w_op(f, W_OP_I64_DIV_U); w_op(f, W_OP_I64_GT_U); w_op(f, W_OP_I64_EXTEND_I32_U);
      break;
    case IR_OP_OR: w_op(f, W_OP_I64_OR); break;
  }
}

static void emit_ir_expr(WFunc *f, const IrExpr *e, uint32_t t) {
  w_gget(f, G_STEPS); w_i64(f, 1); w_op(f, W_OP_I64_ADD); w_gset(f, G_STEPS);
  switch (e->kind) {
    case IR_EXPR_CONST: w_i64(f, e->value); break;
    case IR_EXPR_LOCAL: w_get(f, e->local); break;
    case IR_EXPR_BINARY:
      emit_ir_expr(f, e->left, t);
      emit_ir_expr(f, e->right, t);
      emit_ir_op(f, e->op, t);
      break;
    case IR_EXPR_LOAD:
      break;
  }
}

static void emit_ir_block(WFunc *f, const IrBlock *b, uint32_t t) {
  size_t i;
  for (i = 0; i < b->count; ++i) {
    const IrStmt *st = b->items[i];
    w_gget(f, G_STEPS); w_i64(f, 1); w_op(f, W_OP_I64_ADD); w_gset(f, G_STEPS);
    switch (st->kind) {
      case IR_STMT_SET:
        emit_ir_expr(f, st->expr, t);
        w_set(f, st->local);
        break;
      case IR_STMT_IF:
        emit_ir_expr(f, st->expr, t);
        w_op(f, W_OP_I64_EQZ);
        w_if(f, W_VOID);
          emit_ir_block(f, &st->otherwise, t);
        w_else(f);
          emit_ir_block(f, &st->body, t);
        w_end(f);
        break;
      case IR_STMT_REPEAT:
        emit_ir_expr(f, st->expr, t);
        w_set(f, st->counter);
        w_block(f, W_VOID);
        w_loop(f, W_VOID);
          w_get(f, st->counter); w_op(f, W_OP_I64_EQZ); w_br_if(f, 1);
          w_gget(f, G_STEPS); w_i64(f, 3); w_op(f, W_OP_I64_ADD); w_gset(f, G_STEPS);
          emit_ir_block(f, &st->body, t);
          w_get(f, st->counter); w_i64(f, 1); w_op(f, W_OP_I64_SUB); w_set(f, st->counter);
          w_br(f, 0);
        w_end(f);
        w_end(f);
        break;
      case IR_STMT_RETURN:
        emit_ir_expr(f, st->expr, t);
        w_ret(f);
        break;
      case IR_STMT_ALLOC:
      case IR_STMT_SWITCH:
      case IR_STMT_WHILE:
      case IR_STMT_TRAP:
        break;
    }
  }
}

static void emit_scalar_fn(WFunc *f, const IrFunc *fn) {
  size_t k;
  w_i64(f, REPLY_OK); w_gset(f, G_STATUS);
  for (k = 0; k < fn->param_count; ++k) {
    if (fn->params[k] == IR_SCALAR_FLAG) {
      w_get(f, (uint32_t)k); w_i64(f, 1); w_op(f, W_OP_I64_GT_U);
      w_if(f, W_VOID);
        w_i64(f, BAD_INPUT); w_gset(f, G_STATUS);
        w_i64(f, 0); w_ret(f);
      w_end(f);
    }
  }
  emit_ir_block(f, &fn->body, fn->local_count);
}

static void emit_scalar_check_fn(WFunc *f, const IrFunc *fn, uint32_t val_fn) {
  size_t k;
  if (fn->result == IR_SCALAR_FLAG) {
    w_get(f, (uint32_t)fn->param_count); w_i64(f, 1); w_op(f, W_OP_I64_GT_U);
    w_if(f, W_VOID);
      w_i64(f, BAD_INPUT); w_gset(f, G_STATUS);
      w_i64(f, BAD_INPUT); w_ret(f);
    w_end(f);
  }
  for (k = 0; k < fn->param_count; ++k) w_get(f, (uint32_t)k);
  w_call(f, val_fn);
  w_get(f, (uint32_t)fn->param_count);
  w_op(f, W_OP_I64_EQ); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_gget(f, G_STATUS); w_op(f, W_OP_I64_EQZ);
    w_if(f, W_VOID);
      w_i64(f, BAD_PROOF); w_gset(f, G_STATUS);
    w_end(f);
  w_end(f);
  w_gget(f, G_STATUS);
}

/* Scratch for protocol/op dispatch result metadata inside M_RUN_BUF + 128. */
enum {
  META_BASE  = M_RUN_BUF + 128,
  META_SEL   = META_BASE + 0,   /* 4B LE */
  META_WR    = META_BASE + 4,   /* 4B LE */
  META_EV    = META_BASE + 8,   /* 4B LE */
  META_PLEN  = META_BASE + 12,  /* 4B LE */
  META_BEF   = META_BASE + 16,  /* 32B */
  META_AFT   = META_BASE + 48,  /* 32B */
  META_ACT   = META_BASE + 80,  /* 32B */
  META_Z32   = META_BASE + 112, /* 32B always zero */
  META_INDIG = META_BASE + 144, /* 32B */
  META_OUTDG = META_BASE + 176, /* 32B */
  META_RUNDG = META_BASE + 208  /* 32B */
};

/* Emit op 1..4 handler: T1_OP_SCALAR, T1_OP_FIELD, T1_OP_HASH_FRAME, T1_OP_MERKLE. */
static void emit_op_scalar(WFunc *f, const WBase *b, const IrProgram *prog,
                           const uint32_t *val_fns, const uint32_t *chk_fns) {
  /* params: 0=in_len, 1=wit_len -> i32 (code); locals: 2=eidx, 3=mode, 4=argc, 5=k, 6=res(i64) */
  size_t i, k;
  w_get(f, 1); w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 6); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_i32(f, M_IN); w_load8u(f, 4); w_set(f, 3);
  w_i32(f, M_IN); w_load8u(f, 5); w_set(f, 4);
  w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = &prog->funcs[i];
    uint32_t expect_len = 6u + 8u * (uint32_t)fn->param_count;
    w_get(f, 2); w_i32(f, (int32_t)i); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 4); w_i32(f, (int32_t)fn->param_count); w_op(f, W_OP_I32_NE);
      w_get(f, 0); w_i32(f, (int32_t)expect_len); w_get(f, 3); w_i32(f, 3); w_op(f, W_OP_I32_SHL);
      w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
      w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
      w_get(f, 3);
      w_if(f, W_VOID);
        for (k = 0; k <= fn->param_count; ++k) {
          w_i32(f, (int32_t)(M_IN + 6 + 8 * k)); w_call(f, b->fn_load_be64);
        }
        w_call(f, chk_fns[i]); w_set(f, 6);
        w_get(f, 6); w_op(f, W_OP_I32_WRAP_I64); w_ret(f);
      w_else(f);
        for (k = 0; k < fn->param_count; ++k) {
          w_i32(f, (int32_t)(M_IN + 6 + 8 * k)); w_call(f, b->fn_load_be64);
        }
        w_call(f, val_fns[i]); w_set(f, 6);
        w_gget(f, G_STATUS); w_op(f, W_OP_I64_EQZ);
        w_if(f, W_VOID);
          w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 6); w_call(f, b->fn_store_be64);
          w_i32(f, META_PLEN); w_i32(f, 8); w_store32(f, 0);
        w_end(f);
        w_gget(f, G_STATUS); w_op(f, W_OP_I32_WRAP_I64); w_ret(f);
      w_end(f);
    w_end(f);
  }
  (void)k;
  w_i32(f, BAD_INPUT);
}

static void emit_op_field(WFunc *f, const WBase *b) {
  /* params: 0=in_len, 1=wit_len -> i32 (code); locals: 2=sub(i32), 3=x(i64), 4=y(i64), 5=r(i64) */
  w_get(f, 1); w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  /* sub 0=add,1=sub,2=mul (17 bytes); sub 3=inv,4=decode (9 bytes) */
  w_get(f, 2); w_i32(f, 2); w_op(f, W_OP_I32_LE_U);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 17); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_IN + 1); w_call(f, b->fn_load_be64); w_set(f, 3);
    w_i32(f, M_IN + 9); w_call(f, b->fn_load_be64); w_set(f, 4);
    w_get(f, 3); w_i64(f, GOLD_P); w_op(f, W_OP_I64_GE_U);
    w_get(f, 4); w_i64(f, GOLD_P); w_op(f, W_OP_I64_GE_U); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 2); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_get(f, 3); w_get(f, 4); w_call(f, b->fn_gold_add); w_set(f, 5);
    w_else(f);
      w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID); w_get(f, 3); w_get(f, 4); w_call(f, b->fn_gold_sub); w_set(f, 5);
      w_else(f); w_get(f, 3); w_get(f, 4); w_call(f, b->fn_gold_mul); w_set(f, 5); w_end(f);
    w_end(f);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 5); w_call(f, b->fn_store_be64);
    w_i32(f, META_PLEN); w_i32(f, 8); w_store32(f, 0);
    w_i32(f, REPLY_OK); w_ret(f);
  w_end(f);
  w_get(f, 2); w_i32(f, 3); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 9); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_IN + 1); w_call(f, b->fn_load_be64); w_set(f, 3);
    w_get(f, 3); w_i64(f, GOLD_P); w_op(f, W_OP_I64_GE_U);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 3); w_call(f, b->fn_store_be64);
      w_i32(f, META_PLEN); w_i32(f, 8); w_store32(f, 0);
      w_i32(f, REPLY_OK); w_ret(f);
    w_end(f);
    w_get(f, 3); w_call(f, b->fn_gold_inv); w_set(f, 5);
    w_gget(f, G_STATUS); w_op(f, W_OP_I64_EQZ);
    w_if(f, W_VOID);
      w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 5); w_call(f, b->fn_store_be64);
      w_i32(f, META_PLEN); w_i32(f, 8); w_store32(f, 0);
    w_end(f);
    w_gget(f, G_STATUS); w_op(f, W_OP_I32_WRAP_I64); w_ret(f);
  w_end(f);
  w_i32(f, BAD_INPUT);
}

static void emit_op_hash(WFunc *f, const WBase *b) {
  /* params: 0=in_len, 1=wit_len -> i32; local: 2=tag */
  w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  /* Public H_MESSAGE (5) or H_CHANNEL (20): wit_len==0, payload <= 512 */
  w_get(f, 2); w_i32(f, H_MESSAGE); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, H_CHANNEL); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID);
    w_get(f, 1); w_get(f, 0); w_i32(f, 1 + S4_MESSAGE_LIMIT); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 2); w_i32(f, M_IN + 1); w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_call(f, b->fn_hash1);
    w_i32(f, META_PLEN); w_i32(f, 32); w_store32(f, 0);
    w_i32(f, REPLY_OK); w_ret(f);
  w_end(f);
  /* Synthetic H_KEY (1): key witness strictly in M_WIT (32B), in_len==1 */
  w_get(f, 2); w_i32(f, H_KEY); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_NE);
    w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, H_KEY); w_i32(f, M_WIT); w_i32(f, 32); w_i32(f, M_OUT + T1_REPLY_HDR);
    w_call(f, b->fn_hash1);
    w_i32(f, META_PLEN); w_i32(f, 32); w_store32(f, 0);
    w_i32(f, REPLY_OK); w_ret(f);
  w_end(f);
  w_i32(f, BAD_INPUT);
}

static void emit_op_merkle(WFunc *f, const WBase *b) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=sub, 3=purp, 4=k, 5=depth, 6=idx, 7=plen */
  w_get(f, 1); w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 14); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  w_i32(f, M_IN); w_load8u(f, 1); w_set(f, 3);
  w_i32(f, M_IN + 2);  w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, M_IN + 6);  w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, M_IN + 10); w_call(f, b->fn_load_be32); w_set(f, 6);
  /* sub 0: build all paths + return root(32B) + path_len(4B BE) + path[idx] + verify(1B) */
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_get(f, 3); w_get(f, 4); w_get(f, 5); w_call(f, b->fn_merkle_ctx); w_op(f, W_OP_I32_EQZ);
    w_get(f, 6); w_get(f, 4); w_op(f, W_OP_I32_GE_U); w_op(f, W_OP_I32_OR);
    w_get(f, 0); w_i32(f, 14); w_get(f, 4); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 3); w_get(f, 4); w_get(f, 5); w_i32(f, M_IN + 14);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, M_MPATHS);
    w_call(f, b->fn_merkle_build); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, 32); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_i32(f, M_OUT + T1_REPLY_HDR + 32); w_get(f, 7); w_call(f, b->fn_store_be32);
    w_i32(f, M_OUT + T1_REPLY_HDR + 36);
    w_i32(f, M_MPATHS); w_get(f, 6); w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_get(f, 7); w_call(f, b->fn_copy);
    w_i32(f, M_OUT + T1_REPLY_HDR + 36); w_get(f, 7); w_op(f, W_OP_I32_ADD);
    w_get(f, 3); w_get(f, 4); w_get(f, 5); w_i32(f, M_OUT + T1_REPLY_HDR);
    w_i32(f, M_IN + 14); w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, M_OUT + T1_REPLY_HDR + 36); w_get(f, 7);
    w_call(f, b->fn_merkle_verify);
    w_store8(f, 0);
    w_i32(f, META_PLEN); w_i32(f, 37); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, REPLY_OK); w_ret(f);
  w_end(f);
  /* sub 1: verify_bytes: [sub=1, purp, k(4), depth(4), root(32), item(32), path(...)] -> 1B S4Check */
  w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 74); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_OUT + T1_REPLY_HDR);
    w_get(f, 3); w_get(f, 4); w_get(f, 5); w_i32(f, M_IN + 10); w_i32(f, M_IN + 42);
    w_i32(f, M_IN + 74); w_get(f, 0); w_i32(f, 74); w_op(f, W_OP_I32_SUB);
    w_call(f, b->fn_merkle_verify);
    w_store8(f, 0);
    w_i32(f, META_PLEN); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, REPLY_OK); w_ret(f);
  w_end(f);
  w_i32(f, BAD_INPUT);
}

/* Unified dispatcher: t1_call(op, in_len, wit_len, caller, height) -> out_len.
   Always resets counters, validates lengths, executes the op, wipes all
   private memory unconditionally, computes H_RUN over exact public facts,
   and writes the 220-byte certified header + public payload into M_OUT. */
static void emit_t1_call(WFunc *f, const WBase *b, uint32_t fn_sc, uint32_t fn_fld,
                         uint32_t fn_hsh, uint32_t fn_mrk, uint32_t fn_proto, int has_proto) {
  /* params: 0=op, 1=in_len, 2=wit_len, 3=caller, 4=height -> i32 (out_len)
     locals: 5=code, 6=plen, 7=perms_lo, 8=steps_lo, 9=cap_in */
  w_i64(f, 0); w_gset(f, G_STATUS);
  w_i64(f, 0); w_gset(f, G_PERMS);
  w_i64(f, 0); w_gset(f, G_STEPS);
  w_i32(f, META_BASE); w_i32(f, 240); w_call(f, b->fn_zero);
  w_i32(f, M_OUT); w_i32(f, T1_REPLY_HDR); w_call(f, b->fn_zero);
  /* Enforce embedded manifest input_cap and witness cap (8192) */
  w_i32(f, M_MANIF + 160); w_call(f, b->fn_load_be32); w_set(f, 9);
  w_get(f, 1); w_get(f, 9); w_op(f, W_OP_I32_GT_U);
  w_get(f, 2); w_i32(f, 8192); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID);
    w_i32(f, BAD_INPUT); w_set(f, 5);
  w_else(f);
    w_get(f, 0); w_i32(f, T1_OP_SCALAR); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 1); w_get(f, 2); w_call(f, fn_sc); w_set(f, 5);
    w_else(f);
      w_get(f, 0); w_i32(f, T1_OP_FIELD); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_get(f, 1); w_get(f, 2); w_call(f, fn_fld); w_set(f, 5);
      w_else(f);
        w_get(f, 0); w_i32(f, T1_OP_HASH_FRAME); w_op(f, W_OP_I32_EQ);
        w_if(f, W_VOID);
          w_get(f, 1); w_get(f, 2); w_call(f, fn_hsh); w_set(f, 5);
        w_else(f);
          w_get(f, 0); w_i32(f, T1_OP_MERKLE); w_op(f, W_OP_I32_EQ);
          w_if(f, W_VOID);
            w_get(f, 1); w_get(f, 2); w_call(f, fn_mrk); w_set(f, 5);
          w_else(f);
            if (has_proto) {
              w_get(f, 0); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_get(f, 4); w_i32(f, META_BASE);
              w_call(f, fn_proto); w_set(f, 5);
            } else {
              w_i32(f, BAD_INPUT); w_set(f, 5);
            }
          w_end(f);
        w_end(f);
      w_end(f);
    w_end(f);
  w_end(f);

  /* Unconditionally wipe all private buffers BEFORE computing evidence or returning. */
  w_call(f, b->fn_wipe_private);

  /* Snapshot perms and steps BEFORE computing H_RUN (so H_RUN binds work of the op itself). */
  w_gget(f, G_PERMS); w_op(f, W_OP_I32_WRAP_I64); w_set(f, 7);
  w_gget(f, G_STEPS); w_op(f, W_OP_I32_WRAP_I64); w_set(f, 8);
  w_i32(f, META_PLEN); w_load32(f, 0); w_set(f, 6);
  /* Enforce embedded manifest output_cap, perm_cap, and step_cap (zero META_ACT on refusal). */
  w_i32(f, M_MANIF + 164); w_call(f, b->fn_load_be32); w_set(f, 9);
  w_get(f, 6); w_i32(f, T1_REPLY_HDR); w_op(f, W_OP_I32_ADD);
  w_get(f, 9); w_op(f, W_OP_I32_GT_U);
  w_gget(f, G_PERMS); w_i32(f, M_MANIF + 176); w_call(f, b->fn_load_be32);
  w_op(f, W_OP_I64_EXTEND_I32_U); w_op(f, W_OP_I64_GT_U); w_op(f, W_OP_I32_OR);
  w_gget(f, G_STEPS); w_i32(f, M_MANIF + 172); w_call(f, b->fn_load_be32);
  w_op(f, W_OP_I64_EXTEND_I32_U); w_op(f, W_OP_I64_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID);
    w_i32(f, 0); w_set(f, 6);
    w_i32(f, BAD_INPUT); w_set(f, 5);
    w_i32(f, META_SEL); w_i32(f, 0); w_store32(f, 0);
    w_i32(f, META_WR);  w_i32(f, 0); w_store32(f, 0);
    w_i32(f, META_EV);  w_i32(f, 0); w_store32(f, 0);
    w_i32(f, META_AFT); w_i32(f, META_BEF); w_i32(f, 32); w_call(f, b->fn_copy);
    w_i32(f, META_ACT); w_i32(f, 32); w_call(f, b->fn_zero);
  w_end(f);

  /* Compute public input_digest over exact public M_IN[0..in_len-1]
     and output_digest over exact public payload M_OUT[220..220+plen-1]. */
  w_get(f, 1); w_i32(f, T1_INPUT_CAP); w_op(f, W_OP_I32_LE_U);
  w_if(f, W_VOID);
    w_i32(f, M_IN); w_get(f, 1); w_i32(f, META_INDIG);
    w_call(f, b->fn_call_digest); w_drop(f);
  w_else(f);
    w_i32(f, M_IN); w_i32(f, T1_INPUT_CAP); w_i32(f, META_INDIG);
    w_call(f, b->fn_call_digest); w_drop(f);
  w_end(f);

  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 6); w_i32(f, META_OUTDG);
  w_call(f, b->fn_call_digest); w_drop(f);

  /* Compute H_RUN inside Wasm binding manifestDigest, op, input_digest, caller,
     height, before, after, code, writes, events, output_digest, perms, steps! */
  w_i32(f, M_MANIF + 180); w_get(f, 0); w_i32(f, META_INDIG);
  w_get(f, 3); w_get(f, 4); w_i32(f, META_BEF); w_i32(f, META_AFT);
  w_get(f, 5); w_i32(f, META_WR); w_load32(f, 0); w_i32(f, META_EV); w_load32(f, 0);
  w_i32(f, META_OUTDG); w_get(f, 7); w_get(f, 8); w_i32(f, META_RUNDG);
  w_call(f, b->fn_run_digest);

  /* Write canonical 220-byte reply header into M_OUT[0..219] */
  w_i32(f, M_OUT + 0);  w_get(f, 5); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 4);  w_i32(f, META_SEL); w_load32(f, 0); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 8);  w_i32(f, META_WR);  w_load32(f, 0); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 12); w_i32(f, META_EV);  w_load32(f, 0); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 16); w_get(f, 7); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 20); w_get(f, 8); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + 24);  w_i32(f, META_BEF);   w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 56);  w_i32(f, META_AFT);   w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 88);  w_i32(f, META_INDIG); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 120); w_i32(f, META_OUTDG); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 152); w_i32(f, META_RUNDG); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 184); w_i32(f, META_ACT);   w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + 216); w_get(f, 6); w_call(f, b->fn_store_be32);

  w_i32(f, T1_REPLY_HDR); w_get(f, 6); w_op(f, W_OP_I32_ADD);
}

/* WASI comparison wrapper (_start): reads [op(4), caller(4), height(4),
   in_len(4), wit_len(4), in_bytes..., wit_bytes...] from fd 0 (max 20+8192+8192),
   runs t1_call, writes M_OUT[0..out_len-1] to fd 1, exits 0/1/2 via proc_exit. */
static void emit_wasi_start(WFunc *f, const WBase *b, uint32_t fn_read,
                            uint32_t fn_write, uint32_t fn_exit, uint32_t fn_call) {
  /* WASI scratch in M_RUN_BUF + 384 (iovec 8B, nread 4B, hdr 20B) */
  enum {
    W_IOV = M_RUN_BUF + 384,
    W_NRD = M_RUN_BUF + 392,
    W_HDR = M_RUN_BUF + 396
  };
  /* locals: 0=got, 1=need, 2=err, 3=op, 4=caller, 5=height, 6=in_len, 7=wit_len, 8=out_len, 9=pos */
  /* Read exact 20-byte binary header from fd 0 */
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, W_IOV); w_i32(f, W_HDR); w_get(f, 0); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, W_IOV + 4); w_i32(f, 20); w_get(f, 0); w_op(f, W_OP_I32_SUB); w_store32(f, 0);
    w_i32(f, 0); w_i32(f, W_IOV); w_i32(f, 1); w_i32(f, W_NRD); w_call(f, fn_read); w_set(f, 2);
    w_get(f, 2); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
    w_get(f, 0); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, W_HDR + 0);  w_call(f, b->fn_load_be32); w_set(f, 3);
  w_i32(f, W_HDR + 4);  w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, W_HDR + 8);  w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, W_HDR + 12); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_i32(f, W_HDR + 16); w_call(f, b->fn_load_be32); w_set(f, 7);
  /* Enforce manifest input_cap and witness cap BEFORE reading payload */
  w_get(f, 6); w_i32(f, M_MANIF + 160); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_GT_U);
  w_get(f, 7); w_i32(f, 8192); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
  /* Read exact in_len bytes into M_IN */
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, W_IOV); w_i32(f, M_IN); w_get(f, 0); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, W_IOV + 4); w_get(f, 6); w_get(f, 0); w_op(f, W_OP_I32_SUB); w_store32(f, 0);
    w_i32(f, 0); w_i32(f, W_IOV); w_i32(f, 1); w_i32(f, W_NRD); w_call(f, fn_read); w_set(f, 2);
    w_get(f, 2); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
    w_get(f, 0); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Read exact wit_len bytes into M_WIT */
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, W_IOV); w_i32(f, M_WIT); w_get(f, 0); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, W_IOV + 4); w_get(f, 7); w_get(f, 0); w_op(f, W_OP_I32_SUB); w_store32(f, 0);
    w_i32(f, 0); w_i32(f, W_IOV); w_i32(f, 1); w_i32(f, W_NRD); w_call(f, fn_read); w_set(f, 2);
    w_get(f, 2); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_call(f, b->fn_wipe_private); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
    w_get(f, 0); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Reject trailing stdin bytes! */
  w_i32(f, W_IOV); w_i32(f, W_HDR); w_store32(f, 0);
  w_i32(f, W_IOV + 4); w_i32(f, 1); w_store32(f, 0);
  w_i32(f, 0); w_i32(f, W_IOV); w_i32(f, 1); w_i32(f, W_NRD); w_call(f, fn_read); w_set(f, 2);
  w_get(f, 2); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_call(f, b->fn_wipe_private); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
  /* Dispatch */
  w_get(f, 3); w_get(f, 6); w_get(f, 7); w_get(f, 4); w_get(f, 5);
  w_call(f, fn_call); w_set(f, 8);
  /* Write exact out_len bytes from M_OUT to fd 1 */
  w_i32(f, 0); w_set(f, 9);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 9); w_get(f, 8); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, W_IOV); w_i32(f, M_OUT); w_get(f, 9); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, W_IOV + 4); w_get(f, 8); w_get(f, 9); w_op(f, W_OP_I32_SUB); w_store32(f, 0);
    w_i32(f, 1); w_i32(f, W_IOV); w_i32(f, 1); w_i32(f, W_NRD); w_call(f, fn_write); w_set(f, 2);
    w_get(f, 2); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 2); w_call(f, fn_exit); w_ret(f); w_end(f);
    w_get(f, 9); w_i32(f, W_NRD); w_load32(f, 0); w_op(f, W_OP_I32_ADD); w_set(f, 9);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Exit 0 on code==0, else 1 */
  w_i32(f, M_OUT); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_call(f, fn_exit);
  w_else(f); w_i32(f, 1); w_call(f, fn_exit); w_end(f);
}

int t1_emit_wasm(const IrProgram *prog, const T1Manifest *manifest,
                 int include_protocol, int for_wasi,
                 uint8_t *out, size_t cap, size_t *out_len,
                 WasmAudit *audit, FILE *err) {
  WMod mod;
  WBase b;
  uint8_t mb[T1_MANIFEST_BYTES], rr[118 * 8], rd[12 * 8];
  uint32_t *val_fns = NULL, *chk_fns = NULL;
  char **chk_names = NULL;
  static const uint8_t p_i32[] = {W_I32};
  static const uint8_t p_2i32[] = {W_I32, W_I32};
  static const uint8_t p_4i32[] = {W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_5i32[] = {W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_i64[] = {W_I64};
  uint32_t fn_read = 0, fn_write = 0, fn_exit = 0;
  uint32_t fn_status, fn_mptr, fn_mlen, fn_inptr, fn_outptr, fn_witptr;
  uint32_t fn_sc, fn_fld, fn_hsh, fn_mrk, fn_proto = 0, fn_call, fn_start = 0;
  uint32_t t_v_i32, t_v_i64, t_2i32_i32, t_5i32_i32, t_v_v;
  WasmAudit local_audit;
  size_t i;
  int ok = 0;

  if (!prog || !manifest || !out || !out_len || !t1_manifest_valid(manifest)) {
    if (err) fputs("langc: SAFETY_CODE: -: invalid T1 manifest or output buffer\n", err);
    return 0;
  }
  wmod_init(&mod, 2, 2);

  if (for_wasi) {
    uint32_t t_io = wmod_type(&mod, 4, p_4i32, 1, p_i32);
    uint32_t t_ex = wmod_type(&mod, 1, p_i32, 0, NULL);
    fn_read  = wmod_import(&mod, "wasi_snapshot_preview1", "fd_read", t_io);
    fn_write = wmod_import(&mod, "wasi_snapshot_preview1", "fd_write", t_io);
    fn_exit  = wmod_import(&mod, "wasi_snapshot_preview1", "proc_exit", t_ex);
  }

  if (!wbase_add(&mod, manifest, mb, rr, rd, &b)) goto fail;
  if (include_protocol && !wproto_add(&mod, &b, &fn_proto)) goto fail;

  /* Emit all certified scalar entries */
  if (prog->func_count) {
    val_fns = calloc(prog->func_count, sizeof *val_fns);
    chk_fns = calloc(prog->func_count, sizeof *chk_fns);
    chk_names = calloc(prog->func_count, sizeof *chk_names);
    if (!val_fns || !chk_fns || !chk_names) goto fail;
    for (i = 0; i < prog->func_count; ++i) {
      const IrFunc *fn = &prog->funcs[i];
      uint8_t pt[ENTRY_PARAMS_MAX + 1];
      uint32_t t_val, t_chk;
      size_t k;
      for (k = 0; k <= fn->param_count; ++k) pt[k] = W_I64;
      t_val = wmod_type(&mod, (unsigned)fn->param_count, pt, 1, p_i64);
      t_chk = wmod_type(&mod, (unsigned)fn->param_count + 1u, pt, 1, p_i64);
      val_fns[i] = wmod_decl(&mod, t_val, 0, fn->local_count - (uint32_t)fn->param_count + 3u);
      chk_fns[i] = wmod_decl(&mod, t_chk, 0, 0);
      if (mod.failed) goto fail;
      emit_scalar_fn(wmod_func(&mod, val_fns[i]), fn);
      emit_scalar_check_fn(wmod_func(&mod, chk_fns[i]), fn, val_fns[i]);
    }
  }

  t_v_v      = wmod_type(&mod, 0, NULL, 0, NULL);
  t_v_i32    = wmod_type(&mod, 0, NULL, 1, p_i32);
  t_v_i64    = wmod_type(&mod, 0, NULL, 1, p_i64);
  t_2i32_i32 = wmod_type(&mod, 2, p_2i32, 1, p_i32);
  t_5i32_i32 = wmod_type(&mod, 5, p_5i32, 1, p_i32);

  fn_status = wmod_decl(&mod, t_v_i64, 0, 0);
  w_gget(wmod_func(&mod, fn_status), G_STATUS);

  fn_mptr = wmod_decl(&mod, t_v_i32, 0, 0);
  w_i32(wmod_func(&mod, fn_mptr), M_MANIF);
  fn_mlen = wmod_decl(&mod, t_v_i32, 0, 0);
  w_gget(wmod_func(&mod, fn_mlen), G_MLEN);
  fn_inptr = wmod_decl(&mod, t_v_i32, 0, 0);
  w_i32(wmod_func(&mod, fn_inptr), M_IN);
  fn_outptr = wmod_decl(&mod, t_v_i32, 0, 0);
  w_i32(wmod_func(&mod, fn_outptr), M_OUT);
  fn_witptr = wmod_decl(&mod, t_v_i32, 0, 0);
  w_i32(wmod_func(&mod, fn_witptr), M_WIT);

  fn_sc = wmod_decl(&mod, t_2i32_i32, 4, 1);
  emit_op_scalar(wmod_func(&mod, fn_sc), &b, prog, val_fns, chk_fns);

  fn_fld = wmod_decl(&mod, t_2i32_i32, 1, 3);
  emit_op_field(wmod_func(&mod, fn_fld), &b);

  fn_hsh = wmod_decl(&mod, t_2i32_i32, 1, 0);
  emit_op_hash(wmod_func(&mod, fn_hsh), &b);

  fn_mrk = wmod_decl(&mod, t_2i32_i32, 6, 0);
  emit_op_merkle(wmod_func(&mod, fn_mrk), &b);

  fn_call = wmod_decl(&mod, t_5i32_i32, 5, 0);
  emit_t1_call(wmod_func(&mod, fn_call), &b, fn_sc, fn_fld, fn_hsh, fn_mrk, fn_proto, include_protocol);

  if (for_wasi) {
    fn_start = wmod_decl(&mod, t_v_v, 10, 0);
    emit_wasi_start(wmod_func(&mod, fn_start), &b, fn_read, fn_write, fn_exit, fn_call);
  }

  /* Exports */
  wmod_export(&mod, "memory", 2, 0);
  if (for_wasi) {
    wmod_export(&mod, "_start", 0, fn_start);
  } else {
    wmod_export(&mod, ".status", 0, fn_status);
    wmod_export(&mod, "t1_manifest_ptr", 0, fn_mptr);
    wmod_export(&mod, "t1_manifest_len", 0, fn_mlen);
    wmod_export(&mod, "t1_in_ptr", 0, fn_inptr);
    wmod_export(&mod, "t1_out_ptr", 0, fn_outptr);
    wmod_export(&mod, "t1_wit_ptr", 0, fn_witptr);
    wmod_export(&mod, "t1_call", 0, fn_call);
    for (i = 0; i < prog->func_count; ++i) {
      size_t nlen = strlen(prog->funcs[i].name);
      chk_names[i] = malloc(nlen + 8);
      if (!chk_names[i]) goto fail;
      memcpy(chk_names[i], prog->funcs[i].name, nlen);
      memcpy(chk_names[i] + nlen, ".check", 7);
      wmod_export(&mod, prog->funcs[i].name, 0, val_fns[i]);
      wmod_export(&mod, chk_names[i], 0, chk_fns[i]);
    }
  }

  if (!wmod_emit(&mod, out, cap, out_len)) {
    if (err) fputs("langc: SAFETY_CODE: -: cannot emit certified T1 Wasm module\n", err);
    goto fail;
  }
  /* Independent post-emission binary safety, import, scope, and call-DAG audit! */
  {
    uint32_t div_begin = prog->func_count ? val_fns[0] : 0u;
    uint32_t div_end = prog->func_count ? chk_fns[prog->func_count - 1] + 1u : 0u;
    if (!t1_wasm_audit_scoped(out, *out_len, for_wasi ? 1 : 0, div_begin, div_end, &local_audit)) {
      if (err) fputs("langc: SAFETY_CODE: -: emitted Wasm module failed static safety audit\n", err);
      goto fail;
    }
  }
  if (audit) *audit = local_audit;
  ok = 1;

fail:
  if (chk_names) {
    for (i = 0; i < prog->func_count; ++i) free(chk_names[i]);
    free(chk_names);
  }
  free(val_fns);
  free(chk_fns);
  wmod_free(&mod);
  return ok;
}

static void put_hex32(FILE *out, const uint8_t b[32]) {
  static const char h[] = "0123456789abcdef";
  unsigned i;
  for (i = 0; i < 32; ++i) {
    fputc(h[b[i] >> 4], out);
    fputc(h[b[i] & 15u], out);
  }
}

int target_manifest(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    FILE *out, FILE *err) {
  T1Manifest manif;
  if (!t1_prepare_manifest((const Machine *)m, prog, source, source_len, manifest_name,
                           include_protocol, &manif, err))
    return 1;
  fputs("{\"version\":1,\"suite\":3,\"target\":\"T1\",\"proof_status\":\"s6_fixture_pending_s8\"", out);
  fprintf(out, ",\"protocol_ops\":%s,\"program\":\"", include_protocol ? "true" : "false");
  put_hex32(out, manif.site.program.b);
  fputs("\",\"manifest_digest\":\"", out);
  put_hex32(out, manif.digest.b);
  fprintf(out, "\",\"mode\":%u,\"chain\":%u,\"contract\":%u,\"retained_cap\":%u,\"leaf_cap\":%u,\"policy\":\"",
          manif.site.mode, manif.site.chain, manif.site.contract,
          manif.site.retained, manif.site.leaves);
  put_hex32(out, manif.policy.b);
  fputs("\",\"root\":\"", out);
  put_hex32(out, manif.root.b);
  fprintf(out, "\",\"n\":%u,\"t\":%u,\"verifier\":\"", manif.n, manif.t);
  put_hex32(out, manif.verifier.b);
  fprintf(out, "\",\"caps\":{\"input\":%u,\"output\":%u,\"memory\":%u,\"steps\":%u,\"perms\":%u},\"entries\":%zu}\n",
          manif.input_cap, manif.output_cap, manif.memory_cap,
          manif.step_cap, manif.perm_cap, prog->func_count);
  if (ferror(out) || fflush(out) != 0) {
    if (err) fputs("langc: IO: -: cannot write manifest\n", err);
    return 2;
  }
  return 0;
}

int target_build_t1(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    int for_wasi, const char *out_path, FILE *err) {
  T1Manifest manif;
  WasmAudit audit;
  uint8_t *wasm;
  size_t wasm_cap = (size_t)512 * 1024, wasm_len = 0;
  FILE *out;
  int ok, io_err;

  if (!t1_prepare_manifest((const Machine *)m, prog, source, source_len, manifest_name,
                           include_protocol, &manif, err))
    return 1;
  wasm = malloc(wasm_cap);
  if (!wasm) {
    if (err) fputs("langc: OOM: -: no memory for T1 module\n", err);
    return 2;
  }
  ok = t1_emit_wasm(prog, &manif, include_protocol, for_wasi,
                    wasm, wasm_cap, &wasm_len, &audit, err);
  if (!ok) {
    free(wasm);
    return 1;
  }
  out = fopen(out_path, "wb");
  if (!out) {
    free(wasm);
    if (err) fprintf(err, "langc: IO: -: cannot write '%s'\n", out_path);
    return 2;
  }
  if (for_wasi) {
    ok = fwrite(wasm, 1, wasm_len, out) == wasm_len;
  } else {
    ok = t1_write_mjs(prog, &manif, wasm, wasm_len, &audit, include_protocol, out, err);
  }
  free(wasm);
  io_err = ferror(out);
  if (fclose(out) != 0) {
    if (!io_err && err) fprintf(err, "langc: IO: -: cannot close '%s'\n", out_path);
    return 2;
  }
  return ok ? 0 : io_err ? 2 : 1;
}
