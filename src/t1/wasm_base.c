#include "t1/wasm_base.h"
#include "base/field.h"
#include "base/merkle.h"
#include "base/rounds.h"

#include <string.h>

static void le64(uint8_t *p, uint64_t v) {
  unsigned i;
  for (i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

/* M_SPONGE sub-offsets */
enum {
  SP_STATE = M_SPONGE + 0,   /* 12 * 8 = 96B */
  SP_LANE  = M_SPONGE + 96,  /* 8B */
  SP_BYTES = M_SPONGE + 104, /* 4B (0..6) */
  SP_IDX   = M_SPONGE + 108, /* 4B (0..7) */
  SP_HDR   = M_SPONGE + 112, /* 16B */
  SP_PAD   = M_SPONGE + 128, /* 56B */
  SP_DESC  = M_SPONGE + 192, /* 20 * 8 = 160B */
  SP_NUM   = M_SPONGE + 352  /* 40 * 4 = 160B */
};

/* Helper: store a big-endian 32-bit value at M_RUN_BUF or SP_NUM and write a
   {ptr, len} descriptor entry at desc_base + 8 * slot. */
static void set_part(WFunc *f, uint32_t desc_base, uint32_t slot,
                     uint32_t ptr_loc, int is_const_ptr, uint32_t ptr_val,
                     uint32_t len_loc, int is_const_len, uint32_t len_val) {
  w_i32(f, (int32_t)(desc_base + 8u * slot));
  if (is_const_ptr) w_i32(f, (int32_t)ptr_val); else w_get(f, ptr_loc);
  w_store32(f, 0);
  w_i32(f, (int32_t)(desc_base + 8u * slot + 4u));
  if (is_const_len) w_i32(f, (int32_t)len_val); else w_get(f, len_loc);
  w_store32(f, 0);
}

static void emit_zero(WFunc *f) {
  /* params: 0=ptr, 1=n; local: 2=i */
  w_i32(f, 0); w_set(f, 2);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 2); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_ADD);
    w_i32(f, 0); w_store8(f, 0);
    w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 2);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_copy(WFunc *f) {
  /* params: 0=dst, 1=src, 2=n; local: 3=i */
  w_i32(f, 0); w_set(f, 3);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 3); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_ADD);
    w_get(f, 1); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
    w_store8(f, 0);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_eq(WFunc *f) {
  /* params: 0=a, 1=b, 2=n -> i32; local: 3=i */
  w_i32(f, 0); w_set(f, 3);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 3); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
    w_get(f, 1); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
    w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID);
      w_i32(f, 0); w_ret(f);
    w_end(f);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 1);
}

static void emit_load_be32(WFunc *f) {
  /* param: 0=p -> i32 */
  w_get(f, 0); w_load8u(f, 0); w_i32(f, 24); w_op(f, W_OP_I32_SHL);
  w_get(f, 0); w_load8u(f, 1); w_i32(f, 16); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_load8u(f, 2); w_i32(f, 8);  w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_load8u(f, 3); w_op(f, W_OP_I32_OR);
}

static void emit_store_be32(WFunc *f) {
  /* params: 0=p, 1=v */
  w_get(f, 0); w_get(f, 1); w_i32(f, 24); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
  w_get(f, 0); w_get(f, 1); w_i32(f, 16); w_op(f, W_OP_I32_SHR_U); w_store8(f, 1);
  w_get(f, 0); w_get(f, 1); w_i32(f, 8);  w_op(f, W_OP_I32_SHR_U); w_store8(f, 2);
  w_get(f, 0); w_get(f, 1); w_store8(f, 3);
}

static void emit_load_be64(WFunc *f) {
  /* param: 0=p -> i64; local: 1=i(i32), 2=acc(i64) */
  w_i64(f, 0); w_set(f, 2);
  w_i32(f, 0); w_set(f, 1);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 1); w_i32(f, 8); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 2); w_i64(f, 8); w_op(f, W_OP_I64_SHL);
    w_get(f, 0); w_get(f, 1); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
    w_op(f, W_OP_I64_EXTEND_I32_U);
    w_op(f, W_OP_I64_OR);
    w_set(f, 2);
    w_get(f, 1); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 1);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 2);
}

static void emit_store_be64(WFunc *f) {
  /* params: 0=p(i32), 1=v(i64); local: 2=i(i32) */
  unsigned i;
  for (i = 0; i < 8; ++i) {
    w_get(f, 0);
    w_get(f, 1); w_i64(f, (uint64_t)(8u * (7u - i))); w_op(f, W_OP_I64_SHR_U);
    w_op(f, W_OP_I32_WRAP_I64);
    w_store8(f, i);
  }
}

static void emit_canonical(WFunc *f, const WBase *b) {
  /* param: 0=p(i32) -> i32; local: 1=i(i32) */
  w_i32(f, 0); w_set(f, 1);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 1); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be64);
    w_i64(f, GOLD_P); w_op(f, W_OP_I64_GE_U);
    w_if(f, W_VOID);
      w_i32(f, 0); w_ret(f);
    w_end(f);
    w_get(f, 1); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 1);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 1);
}

static void emit_gold_add(WFunc *f) {
  /* params: 0=x(i64), 1=y(i64) -> i64; local: 2=gap(i64) */
  w_i64(f, GOLD_P); w_get(f, 1); w_op(f, W_OP_I64_SUB); w_set(f, 2);
  w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I64_SUB);
  w_get(f, 0); w_get(f, 1); w_op(f, W_OP_I64_ADD);
  w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I64_GE_U);
  w_select(f);
}

static void emit_gold_sub(WFunc *f) {
  /* params: 0=x(i64), 1=y(i64) -> i64 */
  w_get(f, 0); w_get(f, 1); w_op(f, W_OP_I64_SUB);
  w_i64(f, GOLD_P); w_get(f, 1); w_get(f, 0); w_op(f, W_OP_I64_SUB); w_op(f, W_OP_I64_SUB);
  w_get(f, 0); w_get(f, 1); w_op(f, W_OP_I64_GE_U);
  w_select(f);
}

static void emit_gold_mul(WFunc *f, const WBase *b) {
  /* params: 0=x, 1=y -> i64; locals (i64): 2=a, 3=b, 4=c, 5=d, 6=ac, 7=ad, 8=bc, 9=mid, 10=lo, 11=hi */
  const uint64_t mask = UINT64_C(0xffffffff);
  w_get(f, 0); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_set(f, 2);
  w_get(f, 0); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U); w_set(f, 3);
  w_get(f, 1); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_set(f, 4);
  w_get(f, 1); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U); w_set(f, 5);
  w_get(f, 2); w_get(f, 4); w_op(f, W_OP_I64_MUL); w_set(f, 6);
  w_get(f, 2); w_get(f, 5); w_op(f, W_OP_I64_MUL); w_set(f, 7);
  w_get(f, 3); w_get(f, 4); w_op(f, W_OP_I64_MUL); w_set(f, 8);
  /* mid = (ac >> 32) + (ad & mask) + (bc & mask) */
  w_get(f, 6); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U);
  w_get(f, 7); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_op(f, W_OP_I64_ADD);
  w_get(f, 8); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_op(f, W_OP_I64_ADD);
  w_set(f, 9);
  /* lo = (ac & mask) | ((mid & mask) << 32) */
  w_get(f, 6); w_i64(f, mask); w_op(f, W_OP_I64_AND);
  w_get(f, 9); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_i64(f, 32); w_op(f, W_OP_I64_SHL);
  w_op(f, W_OP_I64_OR); w_set(f, 10);
  /* hi = b*d + (ad >> 32) + (bc >> 32) + (mid >> 32) */
  w_get(f, 3); w_get(f, 5); w_op(f, W_OP_I64_MUL);
  w_get(f, 7); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U); w_op(f, W_OP_I64_ADD);
  w_get(f, 8); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U); w_op(f, W_OP_I64_ADD);
  w_get(f, 9); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U); w_op(f, W_OP_I64_ADD);
  w_set(f, 11);
  /* if (lo >= GOLD_P) lo -= GOLD_P */
  w_get(f, 10); w_i64(f, GOLD_P); w_op(f, W_OP_I64_SUB);
  w_get(f, 10);
  w_get(f, 10); w_i64(f, GOLD_P); w_op(f, W_OP_I64_GE_U);
  w_select(f);
  /* gold_add(lo, (hi & mask) * mask) */
  w_get(f, 11); w_i64(f, mask); w_op(f, W_OP_I64_AND); w_i64(f, mask); w_op(f, W_OP_I64_MUL);
  w_call(f, b->fn_gold_add);
  /* gold_sub(..., hi >> 32) */
  w_get(f, 11); w_i64(f, 32); w_op(f, W_OP_I64_SHR_U);
  w_call(f, b->fn_gold_sub);
}

static void emit_gold_inv(WFunc *f, const WBase *b) {
  /* param: 0=x(i64) -> i64; local: 1=i(i32), 2=y(i64), 3=exp(i64) */
  w_get(f, 0); w_op(f, W_OP_I64_EQZ);
  w_if(f, W_VOID);
    w_i64(f, ZERO_DIVISOR); w_gset(f, G_STATUS);
    w_i64(f, 0); w_ret(f);
  w_end(f);
  w_i64(f, REPLY_OK); w_gset(f, G_STATUS);
  w_i64(f, 1); w_set(f, 2);
  w_i64(f, GOLD_P - 2u); w_set(f, 3);
  w_i32(f, 64); w_set(f, 1);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 1); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_get(f, 1); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_set(f, 1);
    w_get(f, 2); w_get(f, 2); w_call(f, b->fn_gold_mul); w_set(f, 2);
    w_get(f, 3); w_get(f, 1); w_op(f, W_OP_I64_EXTEND_I32_U); w_op(f, W_OP_I64_SHR_U);
    w_i64(f, 1); w_op(f, W_OP_I64_AND); w_op(f, W_OP_I64_EQZ); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID);
      w_get(f, 2); w_get(f, 0); w_call(f, b->fn_gold_mul); w_set(f, 2);
    w_end(f);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 2);
}

static void emit_seventh(WFunc *f, const WBase *b) {
  /* param: 0=x(i64) -> i64; locals: 1=x2(i64), 2=x4(i64) */
  w_get(f, 0); w_get(f, 0); w_call(f, b->fn_gold_mul); w_tee(f, 1);
  w_get(f, 1); w_call(f, b->fn_gold_mul); w_set(f, 2);
  w_get(f, 2); w_get(f, 1); w_call(f, b->fn_gold_mul);
  w_get(f, 0); w_call(f, b->fn_gold_mul);
}

static void emit_ext_mat(WFunc *f, const WBase *b) {
  /* locals: 0=off(i32); i64: 1..4=c0..c3, 5..8=x0..x3, 9=tot, 10=y */
  w_i64(f, 0); w_set(f, 1);
  w_i64(f, 0); w_set(f, 2);
  w_i64(f, 0); w_set(f, 3);
  w_i64(f, 0); w_set(f, 4);
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 96); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_load64(f, SP_STATE + 0);  w_set(f, 5);
    w_get(f, 0); w_load64(f, SP_STATE + 8);  w_set(f, 6);
    w_get(f, 0); w_load64(f, SP_STATE + 16); w_set(f, 7);
    w_get(f, 0); w_load64(f, SP_STATE + 24); w_set(f, 8);
    w_get(f, 5); w_get(f, 6); w_call(f, b->fn_gold_add);
    w_get(f, 7); w_get(f, 8); w_call(f, b->fn_gold_add);
    w_call(f, b->fn_gold_add); w_set(f, 9);
    /* y0 = add(add(tot, x0), add(x1, x1)) */
    w_get(f, 9); w_get(f, 5); w_call(f, b->fn_gold_add);
    w_get(f, 6); w_get(f, 6); w_call(f, b->fn_gold_add);
    w_call(f, b->fn_gold_add); w_set(f, 10);
    w_get(f, 0); w_get(f, 10); w_store64(f, SP_STATE + 0);
    w_get(f, 1); w_get(f, 10); w_call(f, b->fn_gold_add); w_set(f, 1);
    /* y1 = add(add(tot, x1), add(x2, x2)) */
    w_get(f, 9); w_get(f, 6); w_call(f, b->fn_gold_add);
    w_get(f, 7); w_get(f, 7); w_call(f, b->fn_gold_add);
    w_call(f, b->fn_gold_add); w_set(f, 10);
    w_get(f, 0); w_get(f, 10); w_store64(f, SP_STATE + 8);
    w_get(f, 2); w_get(f, 10); w_call(f, b->fn_gold_add); w_set(f, 2);
    /* y2 = add(add(tot, x2), add(x3, x3)) */
    w_get(f, 9); w_get(f, 7); w_call(f, b->fn_gold_add);
    w_get(f, 8); w_get(f, 8); w_call(f, b->fn_gold_add);
    w_call(f, b->fn_gold_add); w_set(f, 10);
    w_get(f, 0); w_get(f, 10); w_store64(f, SP_STATE + 16);
    w_get(f, 3); w_get(f, 10); w_call(f, b->fn_gold_add); w_set(f, 3);
    /* y3 = add(add(tot, x3), add(x0, x0)) */
    w_get(f, 9); w_get(f, 8); w_call(f, b->fn_gold_add);
    w_get(f, 5); w_get(f, 5); w_call(f, b->fn_gold_add);
    w_call(f, b->fn_gold_add); w_set(f, 10);
    w_get(f, 0); w_get(f, 10); w_store64(f, SP_STATE + 24);
    w_get(f, 4); w_get(f, 10); w_call(f, b->fn_gold_add); w_set(f, 4);
    w_get(f, 0); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 96); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 0); w_load64(f, SP_STATE + 0);  w_get(f, 1); w_call(f, b->fn_gold_add); w_store64(f, SP_STATE + 0);
    w_get(f, 0); w_get(f, 0); w_load64(f, SP_STATE + 8);  w_get(f, 2); w_call(f, b->fn_gold_add); w_store64(f, SP_STATE + 8);
    w_get(f, 0); w_get(f, 0); w_load64(f, SP_STATE + 16); w_get(f, 3); w_call(f, b->fn_gold_add); w_store64(f, SP_STATE + 16);
    w_get(f, 0); w_get(f, 0); w_load64(f, SP_STATE + 24); w_get(f, 4); w_call(f, b->fn_gold_add); w_store64(f, SP_STATE + 24);
    w_get(f, 0); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_int_mat(WFunc *f, const WBase *b) {
  /* locals: 0=off(i32), 1=sum(i64) */
  w_i64(f, 0); w_set(f, 1);
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 96); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 1); w_get(f, 0); w_load64(f, SP_STATE); w_call(f, b->fn_gold_add); w_set(f, 1);
    w_get(f, 0); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 0); w_set(f, 0);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 96); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0);
    w_get(f, 1);
    w_get(f, 0); w_load64(f, M_DIAG);
    w_get(f, 0); w_load64(f, SP_STATE);
    w_call(f, b->fn_gold_mul);
    w_call(f, b->fn_gold_add);
    w_store64(f, SP_STATE);
    w_get(f, 0); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_permute(WFunc *f, const WBase *b) {
  /* locals: 0=i(i32), 1=j(i32), 2=rc_off(i32) */
  w_gget(f, G_PERMS); w_i64(f, 1); w_op(f, W_OP_I64_ADD); w_gset(f, G_PERMS);
  w_gget(f, G_STEPS); w_i64(f, S4_PERM_COST); w_op(f, W_OP_I64_ADD); w_gset(f, G_STEPS);
  w_call(f, b->fn_ext_mat);
  w_i32(f, 0); w_set(f, 0);
  w_i32(f, 0); w_set(f, 2);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_i32(f, 30); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    /* if i >= 4 && i < 26 */
    w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_GE_U);
    w_get(f, 0); w_i32(f, 26); w_op(f, W_OP_I32_LT_U);
    w_op(f, W_OP_I32_AND);
    w_if(f, W_VOID);
      w_i32(f, SP_STATE);
      w_i32(f, SP_STATE); w_load64(f, 0);
      w_get(f, 2); w_load64(f, M_ROUNDS);
      w_call(f, b->fn_gold_add);
      w_call(f, b->fn_seventh);
      w_store64(f, 0);
      w_get(f, 2); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 2);
      w_call(f, b->fn_int_mat);
    w_else(f);
      w_i32(f, 0); w_set(f, 1);
      w_block(f, W_VOID);
      w_loop(f, W_VOID);
        w_get(f, 1); w_i32(f, 96); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
        w_get(f, 1);
        w_get(f, 1); w_load64(f, SP_STATE);
        w_get(f, 2); w_load64(f, M_ROUNDS);
        w_call(f, b->fn_gold_add);
        w_call(f, b->fn_seventh);
        w_store64(f, SP_STATE);
        w_get(f, 2); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 2);
        w_get(f, 1); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 1);
        w_br(f, 0);
      w_end(f);
      w_end(f);
      w_call(f, b->fn_ext_mat);
    w_end(f);
    w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_sponge_init(WFunc *f, const WBase *b) {
  w_i32(f, SP_STATE); w_i32(f, 112); w_call(f, b->fn_zero);
}

static void emit_sponge_absorb(WFunc *f, const WBase *b) {
  /* params: 0=ptr(i32), 1=n(i32); locals: 2=i(i32), 3=lb(i32), 4=li(i32), 5=lane(i64) */
  w_i32(f, SP_LANE); w_load64(f, 0); w_set(f, 5);
  w_i32(f, SP_BYTES); w_load32(f, 0); w_set(f, 3);
  w_i32(f, SP_IDX); w_load32(f, 0); w_set(f, 4);
  w_i32(f, 0); w_set(f, 2);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 2); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    /* lane = (lane << 8) | data[i] */
    w_get(f, 5); w_i64(f, 8); w_op(f, W_OP_I64_SHL);
    w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
    w_op(f, W_OP_I64_EXTEND_I32_U);
    w_op(f, W_OP_I64_OR); w_set(f, 5);
    /* lb++ */
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_tee(f, 3);
    w_i32(f, 7); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      /* state[li] = gold_add(state[li], lane); lane = 0; lb = 0; li++ */
      w_get(f, 4); w_i32(f, 3); w_op(f, W_OP_I32_SHL);
      w_get(f, 4); w_i32(f, 3); w_op(f, W_OP_I32_SHL); w_load64(f, SP_STATE);
      w_get(f, 5); w_call(f, b->fn_gold_add);
      w_store64(f, SP_STATE);
      w_i64(f, 0); w_set(f, 5);
      w_i32(f, 0); w_set(f, 3);
      w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_tee(f, 4);
      w_i32(f, 8); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_call(f, b->fn_permute);
        w_i32(f, 0); w_set(f, 4);
      w_end(f);
    w_end(f);
    w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 2);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, SP_LANE); w_get(f, 5); w_store64(f, 0);
  w_i32(f, SP_BYTES); w_get(f, 3); w_store32(f, 0);
  w_i32(f, SP_IDX); w_get(f, 4); w_store32(f, 0);
}

static void emit_sponge_finish(WFunc *f, const WBase *b) {
  /* param: 0=out(i32); local: 1=used(i32), 2=i(i32) */
  w_i32(f, SP_PAD); w_i32(f, 56); w_call(f, b->fn_zero);
  w_i32(f, SP_PAD); w_i32(f, 1); w_store8(f, 0);
  w_i32(f, SP_IDX); w_load32(f, 0); w_i32(f, 7); w_op(f, W_OP_I32_MUL);
  w_i32(f, SP_BYTES); w_load32(f, 0); w_op(f, W_OP_I32_ADD); w_set(f, 1);
  w_i32(f, SP_PAD); w_i32(f, 56); w_get(f, 1); w_op(f, W_OP_I32_SUB);
  w_call(f, b->fn_sponge_absorb);
  w_i32(f, 0); w_set(f, 2);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 2); w_i32(f, 32); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_ADD);
    w_get(f, 2); w_load64(f, SP_STATE);
    w_call(f, b->fn_store_be64);
    w_get(f, 2); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 2);
    w_br(f, 0);
  w_end(f);
  w_end(f);
}

static void emit_framed(WFunc *f, const WBase *b) {
  /* params: 0=tag, 1=count, 2=desc, 3=out; locals: 4=i, 5=plen */
  w_call(f, b->fn_sponge_init);
  w_i32(f, SP_HDR); w_i32(f, S4_VERSION); w_store8(f, 0);
  w_i32(f, SP_HDR); w_i32(f, S4_SUITE);   w_store8(f, 1);
  w_i32(f, SP_HDR); w_get(f, 0);          w_store8(f, 2);
  w_i32(f, SP_HDR); w_get(f, 1);          w_store8(f, 3);
  w_i32(f, SP_HDR); w_i32(f, 4); w_call(f, b->fn_sponge_absorb);
  w_i32(f, 0); w_set(f, 4);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 2); w_get(f, 4); w_i32(f, 3); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_load32(f, 4); w_set(f, 5);
    w_i32(f, SP_HDR); w_get(f, 5); w_call(f, b->fn_store_be32);
    w_i32(f, SP_HDR); w_i32(f, 4); w_call(f, b->fn_sponge_absorb);
    w_get(f, 2); w_get(f, 4); w_i32(f, 3); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_load32(f, 0);
    w_get(f, 5);
    w_call(f, b->fn_sponge_absorb);
    w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 3); w_call(f, b->fn_sponge_finish);
}

static void emit_hash1(WFunc *f, const WBase *b) {
  /* params: 0=tag, 1=ptr, 2=len, 3=out */
  set_part(f, SP_DESC, 0, 1, 0, 0, 2, 0, 0);
  w_get(f, 0); w_i32(f, 1); w_i32(f, SP_DESC); w_get(f, 3);
  w_call(f, b->fn_framed);
}

static void emit_hash_at(WFunc *f, const WBase *b) {
  /* params: 0=purpose, 1=number, 2=left, 3=right, 4=out; locals: 5=tag, 6=cnt */
  w_i32(f, SP_NUM); w_get(f, 0); w_store8(f, 0);
  w_i32(f, SP_NUM + 4); w_get(f, 1); w_call(f, b->fn_store_be32);
  set_part(f, SP_DESC, 0, 0, 1, SP_NUM,     0, 1, 1);
  set_part(f, SP_DESC, 1, 0, 1, SP_NUM + 4, 0, 1, 4);
  w_get(f, 3);
  w_if(f, W_VOID);
    set_part(f, SP_DESC, 2, 2, 0, 0, 0, 1, 32);
    set_part(f, SP_DESC, 3, 3, 0, 0, 0, 1, 32);
    w_i32(f, H_NODE); w_set(f, 5);
    w_i32(f, 4); w_set(f, 6);
  w_else(f);
    w_get(f, 2);
    w_if(f, W_VOID);
      set_part(f, SP_DESC, 2, 2, 0, 0, 0, 1, 32);
      w_i32(f, H_LEAF); w_set(f, 5);
      w_i32(f, 3); w_set(f, 6);
    w_else(f);
      w_i32(f, H_PAD); w_set(f, 5);
      w_i32(f, 2); w_set(f, 6);
    w_end(f);
  w_end(f);
  w_get(f, 5); w_get(f, 6); w_i32(f, SP_DESC); w_get(f, 4);
  w_call(f, b->fn_framed);
}

static void emit_merkle_ctx(WFunc *f) {
  /* params: 0=purpose, 1=k, 2=depth -> i32 */
  /* purpose in {H_KEY=1, H_CHECKPOINT=13, H_STATE=23, H_FRI=19} */
  w_get(f, 0); w_i32(f, H_KEY); w_op(f, W_OP_I32_EQ);
  w_get(f, 0); w_i32(f, H_CHECKPOINT); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, H_STATE); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, H_FRI); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* !k || depth > 4 || k > (1 << depth) */
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_get(f, 2); w_i32(f, S4_DEPTH); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, 1); w_get(f, 2); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* if purpose == H_KEY && depth > 0 && k <= (1 << (depth - 1)) -> 0 */
  w_get(f, 0); w_i32(f, H_KEY); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, 0); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_AND);
  w_if(f, W_VOID);
    w_get(f, 1); w_i32(f, 1); w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
    w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_LE_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_end(f);
  w_i32(f, 1);
}

static void emit_merkle_build(WFunc *f, const WBase *b) {
  /* params: 0=purpose, 1=k, 2=depth, 3=items, 4=root_out, 5=paths_out -> i32 (1=ok, 0=bad)
     locals: 6=i, 7=width, 8=level, 9=pbase, 10=sib */
  w_get(f, 0); w_get(f, 1); w_get(f, 2); w_call(f, b->fn_merkle_ctx);
  w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Check all k items are canonical */
  w_i32(f, 0); w_set(f, 6);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 3); w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* If paths_out != 0, write 32-byte path envelope header for each i = 0..k-1 */
  w_get(f, 5);
  w_if(f, W_VOID);
    w_i32(f, 0); w_set(f, 6);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 5); w_get(f, 6); w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 9);
      w_get(f, 9); w_i32(f, S4_VERSION); w_store8(f, 0);
      w_get(f, 9); w_i32(f, S4_SUITE);   w_store8(f, 1);
      w_get(f, 9); w_get(f, 0);          w_store8(f, 2);
      w_get(f, 9); w_i32(f, 4);          w_store8(f, 3);
      w_get(f, 9); w_i32(f, 4);  w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 8);  w_op(f, W_OP_I32_ADD); w_get(f, 1); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 12); w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_get(f, 2); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 20); w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 24); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_call(f, b->fn_store_be32);
      w_get(f, 9); w_i32(f, 28); w_op(f, W_OP_I32_ADD); w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
      w_call(f, b->fn_store_be32);
      w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
      w_br(f, 0);
    w_end(f);
    w_end(f);
  w_end(f);
  /* Leaf row: width = 1 << depth */
  w_i32(f, 1); w_get(f, 2); w_op(f, W_OP_I32_SHL); w_set(f, 7);
  w_i32(f, 0); w_set(f, 6);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_get(f, 6);
    w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_I32);
      w_get(f, 3); w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_else(f);
      w_i32(f, 0);
    w_end(f);
    w_i32(f, 0);
    w_i32(f, M_MROW); w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_hash_at);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Levels 0 .. depth - 1 */
  w_i32(f, 0); w_set(f, 8);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 8); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    /* Record siblings if paths_out != 0 */
    w_get(f, 5);
    w_if(f, W_VOID);
      w_i32(f, 0); w_set(f, 6);
      w_block(f, W_VOID);
      w_loop(f, W_VOID);
        w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
        w_get(f, 6); w_get(f, 8); w_op(f, W_OP_I32_SHR_U); w_i32(f, 1); w_op(f, W_OP_I32_XOR); w_set(f, 10);
        w_get(f, 5); w_get(f, 6); w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
        w_i32(f, 32); w_op(f, W_OP_I32_ADD);
        w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, M_MROW); w_get(f, 10); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, 32);
        w_call(f, b->fn_copy);
        w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
        w_br(f, 0);
      w_end(f);
      w_end(f);
    w_end(f);
    /* width >>= 1 */
    w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_SHR_U); w_set(f, 7);
    w_i32(f, 0); w_set(f, 6);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 6); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 0); w_get(f, 8);
      w_i32(f, M_MROW); w_get(f, 6); w_i32(f, 6); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, M_MROW + 32); w_get(f, 6); w_i32(f, 6); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, M_MTMP);
      w_call(f, b->fn_hash_at);
      w_i32(f, M_MROW); w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, M_MTMP); w_i32(f, 32);
      w_call(f, b->fn_copy);
      w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 4); w_i32(f, M_MROW); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, 1);
}

static void emit_merkle_verify(WFunc *f, const WBase *b) {
  /* params: 0=purpose, 1=k, 2=depth, 3=root, 4=item, 5=pbuf, 6=plen -> i32 (S4Check)
     locals: 7=pp, 8=pk, 9=pd, 10=pidx, 11=i, 12=sib, 13=right */
  w_get(f, 0); w_get(f, 1); w_get(f, 2); w_call(f, b->fn_merkle_ctx); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 6); w_i32(f, 32); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 6); w_i32(f, S4_PATH_CAP); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S4_MALFORMED); w_ret(f); w_end(f);
  /* Check path frame header: ver=1, suite=3, cnt=4, field lens 4,4,4,32*pd */
  w_get(f, 5); w_load8u(f, 0); w_i32(f, S4_VERSION); w_op(f, W_OP_I32_NE);
  w_get(f, 5); w_load8u(f, 1); w_i32(f, S4_SUITE);   w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_load8u(f, 3); w_i32(f, 4);          w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, 4);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, 12); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, 20); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S4_MALFORMED); w_ret(f); w_end(f);
  w_get(f, 5); w_load8u(f, 2); w_set(f, 7);
  w_get(f, 5); w_i32(f, 8);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 8);
  w_get(f, 5); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 9);
  w_get(f, 5); w_i32(f, 24); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 10);
  /* Check decoded context well-formed and exact length = 32 + 32*pd */
  w_get(f, 7); w_get(f, 8); w_get(f, 9); w_call(f, b->fn_merkle_ctx); w_op(f, W_OP_I32_EQZ);
  w_get(f, 5); w_i32(f, 28); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32);
  w_get(f, 9); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 6); w_i32(f, 32); w_get(f, 9); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
  w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S4_MALFORMED); w_ret(f); w_end(f);
  /* Check every sibling canonical BEFORE context/index test (matches s4_verify) */
  w_i32(f, 0); w_set(f, 11);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 11); w_get(f, 9); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 5); w_i32(f, 32); w_op(f, W_OP_I32_ADD);
    w_get(f, 11); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S4_MALFORMED); w_ret(f); w_end(f);
    w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Check matching tree context */
  w_get(f, 7); w_get(f, 0); w_op(f, W_OP_I32_NE);
  w_get(f, 8); w_get(f, 1); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 9); w_get(f, 2); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S4_CONTEXT); w_ret(f); w_end(f);
  /* Check index < k */
  w_get(f, 10); w_get(f, 1); w_op(f, W_OP_I32_GE_U);
  w_if(f, W_VOID); w_i32(f, S4_INELIGIBLE); w_ret(f); w_end(f);
  /* Hash leaf into M_MTMP + 64 */
  w_get(f, 0); w_get(f, 10); w_get(f, 4); w_i32(f, 0); w_i32(f, M_MTMP + 64);
  w_call(f, b->fn_hash_at);
  /* Walk up depth levels */
  w_i32(f, 0); w_set(f, 11);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 11); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 5); w_i32(f, 32); w_op(f, W_OP_I32_ADD);
    w_get(f, 11); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 12);
    w_get(f, 10); w_get(f, 11); w_op(f, W_OP_I32_SHR_U); w_i32(f, 1); w_op(f, W_OP_I32_AND); w_set(f, 13);
    w_get(f, 0); w_get(f, 11);
    w_get(f, 13); w_if(f, W_I32); w_get(f, 12); w_else(f); w_i32(f, M_MTMP + 64); w_end(f);
    w_get(f, 13); w_if(f, W_I32); w_i32(f, M_MTMP + 64); w_else(f); w_get(f, 12); w_end(f);
    w_i32(f, M_MTMP + 96);
    w_call(f, b->fn_hash_at);
    w_i32(f, M_MTMP + 64); w_i32(f, M_MTMP + 96); w_i32(f, 32); w_call(f, b->fn_copy);
    w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 3); w_i32(f, M_MTMP + 64); w_i32(f, 32); w_call(f, b->fn_eq);
}

static void emit_call_block_loop(WFunc *f, const WBase *b, uint32_t l_ptr, uint32_t l_len,
                                 uint32_t l_out, uint32_t l_at, uint32_t l_i, uint32_t l_chunk) {
  w_i32(f, 0); w_set(f, l_at);
  w_i32(f, 0); w_set(f, l_i);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, l_at); w_get(f, l_len); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, l_len); w_get(f, l_at); w_op(f, W_OP_I32_SUB); w_set(f, l_chunk);
    w_get(f, l_chunk); w_i32(f, 512); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 512); w_set(f, l_chunk); w_end(f);
    w_i32(f, SP_NUM); w_get(f, l_i); w_call(f, b->fn_store_be32);
    set_part(f, SP_DESC, 0, 0, 1, SP_NUM, 0, 1, 4);
    w_i32(f, SP_DESC + 8); w_get(f, l_ptr); w_get(f, l_at); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
    w_i32(f, SP_DESC + 12); w_get(f, l_chunk); w_store32(f, 0);
    w_i32(f, H_CALL_PART); w_i32(f, 2); w_i32(f, SP_DESC);
    w_i32(f, M_CALLP); w_get(f, l_i); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_framed);
    w_get(f, l_at); w_get(f, l_chunk); w_op(f, W_OP_I32_ADD); w_set(f, l_at);
    w_get(f, l_i); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, l_i);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, SP_NUM);     w_get(f, l_len); w_call(f, b->fn_store_be32);
  w_i32(f, SP_NUM + 4); w_get(f, l_i);   w_call(f, b->fn_store_be32);
  set_part(f, SP_DESC, 0, 0, 1, SP_NUM,     0, 1, 4);
  set_part(f, SP_DESC, 1, 0, 1, SP_NUM + 4, 0, 1, 4);
  w_i32(f, SP_DESC + 16); w_i32(f, M_CALLP); w_store32(f, 0);
  w_i32(f, SP_DESC + 20); w_get(f, l_i); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_store32(f, 0);
  w_i32(f, H_CALL); w_i32(f, 3); w_i32(f, SP_DESC); w_get(f, l_out);
  w_call(f, b->fn_framed);
}

static void emit_call_digest(WFunc *f, const WBase *b) {
  /* params: 0=ptr, 1=len, 2=out -> i32
     locals: 3=at, 4=i, 5=chunk, 6=bat, 7=blk, 8=blen, 9=bptr, 10=bout */
  w_get(f, 1); w_i32(f, T1_INPUT_CAP); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_get(f, 2); w_i32(f, 32); w_call(f, b->fn_zero);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  w_get(f, 1); w_i32(f, S5_CALL_MAX); w_op(f, W_OP_I32_LE_U);
  w_if(f, W_VOID);
    emit_call_block_loop(f, b, 0, 1, 2, 3, 4, 5);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  w_i32(f, M_CALLP + 512); w_get(f, 1); w_call(f, b->fn_store_be32);
  w_i32(f, 0); w_set(f, 6);
  w_i32(f, 0); w_set(f, 7);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_SUB); w_set(f, 8);
    w_get(f, 8); w_i32(f, S5_CALL_MAX); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, S5_CALL_MAX); w_set(f, 8); w_end(f);
    w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 9);
    w_i32(f, M_CALLP + 516); w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
    w_op(f, W_OP_I32_ADD); w_set(f, 10);
    emit_call_block_loop(f, b, 9, 8, 10, 3, 4, 5);
    w_get(f, 6); w_get(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, H_CHANNEL); w_i32(f, M_CALLP + 512);
  w_i32(f, 4); w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
  w_get(f, 2);
  w_call(f, b->fn_hash1);
  w_i32(f, 1);
}

static void emit_run_digest(WFunc *f, const WBase *b) {
  /* params: 0=manif, 1=entry, 2=in_dig, 3=caller, 4=height, 5=before, 6=after,
             7=code, 8=writes, 9=events, 10=out_dig, 11=perms, 12=steps, 13=out */
  w_i32(f, M_RUN_BUF + 0);  w_get(f, 1);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 4);  w_get(f, 3);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 8);  w_get(f, 4);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 12); w_get(f, 7);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 16); w_get(f, 8);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 20); w_get(f, 9);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 24); w_get(f, 11); w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 28); w_get(f, 12); w_call(f, b->fn_store_be32);
  set_part(f, SP_DESC, 0,  0,  0, 0,             0, 1, 32);
  set_part(f, SP_DESC, 1,  0,  1, M_RUN_BUF + 0, 0, 1, 4);
  set_part(f, SP_DESC, 2,  2,  0, 0,             0, 1, 32);
  set_part(f, SP_DESC, 3,  0,  1, M_RUN_BUF + 4, 0, 1, 4);
  set_part(f, SP_DESC, 4,  0,  1, M_RUN_BUF + 8, 0, 1, 4);
  set_part(f, SP_DESC, 5,  5,  0, 0,             0, 1, 32);
  set_part(f, SP_DESC, 6,  6,  0, 0,             0, 1, 32);
  set_part(f, SP_DESC, 7,  0,  1, M_RUN_BUF + 12,0, 1, 4);
  set_part(f, SP_DESC, 8,  0,  1, M_RUN_BUF + 16,0, 1, 4);
  set_part(f, SP_DESC, 9,  0,  1, M_RUN_BUF + 20,0, 1, 4);
  set_part(f, SP_DESC, 10, 10, 0, 0,             0, 1, 32);
  set_part(f, SP_DESC, 11, 0,  1, M_RUN_BUF + 24,0, 1, 4);
  set_part(f, SP_DESC, 12, 0,  1, M_RUN_BUF + 28,0, 1, 4);
  w_i32(f, H_RUN); w_i32(f, 13); w_i32(f, SP_DESC); w_get(f, 13);
  w_call(f, b->fn_framed);
}

static void emit_actual_digest(WFunc *f, const WBase *b) {
  /* params: 0=inst, 1=pol, 2=cdig, 3=caller, 4=height, 5=before, 6=after,
             7=code, 8=writes, 9=events, 10=gas, 11=prop_ok, 12=evdig, 13=rdig, 14=out */
  w_i32(f, M_RUN_BUF + 32); w_get(f, 3);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 36); w_get(f, 4);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 40); w_get(f, 7);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 44); w_get(f, 8);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 48); w_get(f, 9);  w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 52); w_get(f, 10); w_call(f, b->fn_store_be32);
  w_i32(f, M_RUN_BUF + 56); w_get(f, 11); w_call(f, b->fn_store_be32);
  set_part(f, SP_DESC, 0,  0,  0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 1,  1,  0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 2,  2,  0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 3,  0,  1, M_RUN_BUF + 32, 0, 1, 4);
  set_part(f, SP_DESC, 4,  0,  1, M_RUN_BUF + 36, 0, 1, 4);
  set_part(f, SP_DESC, 5,  5,  0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 6,  6,  0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 7,  0,  1, M_RUN_BUF + 40, 0, 1, 4);
  set_part(f, SP_DESC, 8,  0,  1, M_RUN_BUF + 44, 0, 1, 4);
  set_part(f, SP_DESC, 9,  0,  1, M_RUN_BUF + 48, 0, 1, 4);
  set_part(f, SP_DESC, 10, 0,  1, M_RUN_BUF + 52, 0, 1, 4);
  set_part(f, SP_DESC, 11, 0,  1, M_RUN_BUF + 56, 0, 1, 4);
  set_part(f, SP_DESC, 12, 12, 0, 0,              0, 1, 32);
  set_part(f, SP_DESC, 13, 13, 0, 0,              0, 1, 32);
  w_i32(f, H_ACTUAL); w_i32(f, 14); w_i32(f, SP_DESC); w_get(f, 14);
  w_call(f, b->fn_framed);
}

static void emit_wipe_private(WFunc *f, const WBase *b) {
  w_i32(f, M_WIT);  w_i32(f, 8192); w_call(f, b->fn_zero);
  w_i32(f, M_PRIV); w_i32(f, 8192); w_call(f, b->fn_zero);
}

int wbase_add(WMod *m, const T1Manifest *manifest, uint8_t manifest_bytes[T1_MANIFEST_BYTES],
              uint8_t ro_rounds[118 * 8], uint8_t ro_diag[12 * 8], WBase *out) {
  static const uint64_t diagonal[12] = {
    GOLD_P - 2, 1, 2, GOLD_P - GOLD_P / 2, 3, 4, GOLD_P / 2, GOLD_P - 3, GOLD_P - 4,
    GOLD_P - GOLD_P / 4, GOLD_P / 4, GOLD_P - GOLD_P / 8
  };
  static const uint8_t p_v[] = {0};
  static const uint8_t p_i32[] = {W_I32};
  static const uint8_t p_2i32[] = {W_I32, W_I32};
  static const uint8_t p_3i32[] = {W_I32, W_I32, W_I32};
  static const uint8_t p_4i32[] = {W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_5i32[] = {W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_6i32[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_7i32[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p_14i32[] = {
    W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32,
    W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32
  };
  static const uint8_t p_15i32[] = {
    W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32,
    W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32
  };
  static const uint8_t p_i32_i64[] = {W_I32, W_I64};
  static const uint8_t p_i64[] = {W_I64};
  static const uint8_t p_2i64[] = {W_I64, W_I64};
  uint32_t t_v_v, t_i32_v, t_2i32_v, t_3i32_v, t_4i32_v, t_5i32_v;
  uint32_t t_i32_i32, t_3i32_i32, t_6i32_i32, t_7i32_i32, t_14i32_v, t_15i32_v;
  uint32_t t_i32_i64, t_i32i64_v, t_i64_i64, t_2i64_i64;
  unsigned i;
  WBase b;
  (void)p_v;
  if (!m || !manifest || !out) return 0;
  if (t1_manifest_pack(manifest, manifest_bytes, T1_MANIFEST_BYTES) != T1_MANIFEST_BYTES) return 0;
  for (i = 0; i < 118; ++i) le64(ro_rounds + 8 * i, rounds[i]);
  for (i = 0; i < 12; ++i) le64(ro_diag + 8 * i, diagonal[i]);

  wmod_global(m, W_I64, 1, 0);                  /* G_STATUS = 0 */
  wmod_global(m, W_I64, 1, 0);                  /* G_PERMS  = 1 */
  wmod_global(m, W_I64, 1, 0);                  /* G_STEPS  = 2 */
  wmod_global(m, W_I32, 0, T1_MANIFEST_BYTES);  /* G_MLEN   = 3 */

  wmod_data(m, M_ROUNDS, ro_rounds, 118 * 8);
  wmod_data(m, M_DIAG, ro_diag, 12 * 8);
  wmod_data(m, M_MANIF, manifest_bytes, T1_MANIFEST_BYTES);

  t_v_v      = wmod_type(m, 0, NULL, 0, NULL);
  t_i32_v    = wmod_type(m, 1, p_i32, 0, NULL);
  t_2i32_v   = wmod_type(m, 2, p_2i32, 0, NULL);
  t_3i32_v   = wmod_type(m, 3, p_3i32, 0, NULL);
  t_4i32_v   = wmod_type(m, 4, p_4i32, 0, NULL);
  t_5i32_v   = wmod_type(m, 5, p_5i32, 0, NULL);
  t_i32_i32  = wmod_type(m, 1, p_i32, 1, p_i32);
  t_3i32_i32 = wmod_type(m, 3, p_3i32, 1, p_i32);
  t_6i32_i32 = wmod_type(m, 6, p_6i32, 1, p_i32);
  t_7i32_i32 = wmod_type(m, 7, p_7i32, 1, p_i32);
  t_14i32_v  = wmod_type(m, 14, p_14i32, 0, NULL);
  t_15i32_v  = wmod_type(m, 15, p_15i32, 0, NULL);
  t_i32_i64  = wmod_type(m, 1, p_i32, 1, p_i64);
  t_i32i64_v = wmod_type(m, 2, p_i32_i64, 0, NULL);
  t_i64_i64  = wmod_type(m, 1, p_i64, 1, p_i64);
  t_2i64_i64 = wmod_type(m, 2, p_2i64, 1, p_i64);

  memset(&b, 0, sizeof b);
  b.fn_zero          = wmod_decl(m, t_2i32_v,   1, 0);
  b.fn_copy          = wmod_decl(m, t_3i32_v,   1, 0);
  b.fn_eq            = wmod_decl(m, t_3i32_i32, 1, 0);
  b.fn_load_be32     = wmod_decl(m, t_i32_i32,  0, 0);
  b.fn_store_be32    = wmod_decl(m, t_2i32_v,   0, 0);
  b.fn_load_be64     = wmod_decl(m, t_i32_i64,  1, 1);
  b.fn_store_be64    = wmod_decl(m, t_i32i64_v, 0, 0);
  b.fn_canonical     = wmod_decl(m, t_i32_i32,  1, 0);
  b.fn_gold_add      = wmod_decl(m, t_2i64_i64, 0, 1);
  b.fn_gold_sub      = wmod_decl(m, t_2i64_i64, 0, 0);
  b.fn_gold_mul      = wmod_decl(m, t_2i64_i64, 0, 10);
  b.fn_gold_inv      = wmod_decl(m, t_i64_i64,  1, 2);
  b.fn_seventh       = wmod_decl(m, t_i64_i64,  0, 2);
  b.fn_ext_mat       = wmod_decl(m, t_v_v,      1, 10);
  b.fn_int_mat       = wmod_decl(m, t_v_v,      1, 1);
  b.fn_permute       = wmod_decl(m, t_v_v,      3, 0);
  b.fn_sponge_init   = wmod_decl(m, t_v_v,      0, 0);
  b.fn_sponge_absorb = wmod_decl(m, t_2i32_v,   3, 1);
  b.fn_sponge_finish = wmod_decl(m, t_i32_v,    2, 0);
  b.fn_framed        = wmod_decl(m, t_4i32_v,   2, 0);
  b.fn_hash1         = wmod_decl(m, t_4i32_v,   0, 0);
  b.fn_hash_at       = wmod_decl(m, t_5i32_v,   2, 0);
  b.fn_merkle_ctx    = wmod_decl(m, t_3i32_i32, 0, 0);
  b.fn_merkle_build  = wmod_decl(m, t_6i32_i32, 5, 0);
  b.fn_merkle_verify = wmod_decl(m, t_7i32_i32, 7, 0);
  b.fn_call_digest   = wmod_decl(m, t_3i32_i32, 8, 0);
  b.fn_run_digest    = wmod_decl(m, t_14i32_v,  0, 0);
  b.fn_actual_digest = wmod_decl(m, t_15i32_v,  0, 0);
  b.fn_wipe_private  = wmod_decl(m, t_v_v,      0, 0);
  if (m->failed) return 0;

  emit_zero(wmod_func(m, b.fn_zero));
  emit_copy(wmod_func(m, b.fn_copy));
  emit_eq(wmod_func(m, b.fn_eq));
  emit_load_be32(wmod_func(m, b.fn_load_be32));
  emit_store_be32(wmod_func(m, b.fn_store_be32));
  emit_load_be64(wmod_func(m, b.fn_load_be64));
  emit_store_be64(wmod_func(m, b.fn_store_be64));
  emit_canonical(wmod_func(m, b.fn_canonical), &b);
  emit_gold_add(wmod_func(m, b.fn_gold_add));
  emit_gold_sub(wmod_func(m, b.fn_gold_sub));
  emit_gold_mul(wmod_func(m, b.fn_gold_mul), &b);
  emit_gold_inv(wmod_func(m, b.fn_gold_inv), &b);
  emit_seventh(wmod_func(m, b.fn_seventh), &b);
  emit_ext_mat(wmod_func(m, b.fn_ext_mat), &b);
  emit_int_mat(wmod_func(m, b.fn_int_mat), &b);
  emit_permute(wmod_func(m, b.fn_permute), &b);
  emit_sponge_init(wmod_func(m, b.fn_sponge_init), &b);
  emit_sponge_absorb(wmod_func(m, b.fn_sponge_absorb), &b);
  emit_sponge_finish(wmod_func(m, b.fn_sponge_finish), &b);
  emit_framed(wmod_func(m, b.fn_framed), &b);
  emit_hash1(wmod_func(m, b.fn_hash1), &b);
  emit_hash_at(wmod_func(m, b.fn_hash_at), &b);
  emit_merkle_ctx(wmod_func(m, b.fn_merkle_ctx));
  emit_merkle_build(wmod_func(m, b.fn_merkle_build), &b);
  emit_merkle_verify(wmod_func(m, b.fn_merkle_verify), &b);
  emit_call_digest(wmod_func(m, b.fn_call_digest), &b);
  emit_run_digest(wmod_func(m, b.fn_run_digest), &b);
  emit_actual_digest(wmod_func(m, b.fn_actual_digest), &b);
  emit_wipe_private(wmod_func(m, b.fn_wipe_private), &b);

  *out = b;
  return !m->failed;
}
