#include "t2/evm_stark_internal.h"
#include "protocol/state.h"

#include <stdio.h>
#include <string.h>

/* ===== Batch-Inversion Evaluator Core ===== */

static void emit_ec_helpers(EvmAsm *a, const EvmStark *s, uint32_t fn_batch_inv) {
  uint32_t b_pop_ret = evm_new_label(a), b_body = evm_new_label(a);
  uint32_t b_l1 = evm_new_label(a), b_d1 = evm_new_label(a);
  uint32_t b_l2 = evm_new_label(a), b_i0 = evm_new_label(a), b_got = evm_new_label(a);
  uint32_t b_m1 = evm_new_label(a), b_nxt = evm_new_label(a), b_done = evm_new_label(a);
  uint32_t fl_ok = evm_new_label(a);
  uint32_t p2_l = evm_new_label(a), p2_d = evm_new_label(a);

  /* fn_ec_add: [ret, v_ptr] -> [] (clobbers T0) */
  evm_bind(a, s->fn_ec_add);
  evm_push_u32(a, EM_S9_T0); evm_swap(a, 1);
  evm_push_u32(a, EM_S9_EC_POW); evm_swap(a, 1);
  evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_EC_GRP); evm_push_u32(a, EM_S9_EC_GRP); evm_push_u32(a, EM_S9_T0);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_EC_POW); evm_push_u32(a, EM_S9_EC_POW); evm_push_u32(a, EM_S9_ALPHA);
  evm_call3(a, s->fn_ext_mul);
  evm_op(a, EOP_JUMP);

  /* fn_ec_add_sub: [ret, a_ptr, b_ptr] -> [] : ec_add(a - b) (clobbers T0, T2) */
  evm_bind(a, s->fn_ec_add_sub);
  evm_push_u32(a, EM_S9_T2); evm_swap(a, 2); evm_swap(a, 1);
  evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T2);
  evm_call1(a, s->fn_ec_add);
  evm_op(a, EOP_JUMP);

  /* fn_ec_batch: [ret] -> [] (mode 0: accumulate EC_NUM[i]/EC_DEN[i] into EC_SUM, clear EC_CNT).
     fn_batch_inv: [ret, n] -> [] (mode 1: write 1/EC_DEN[i] into EC_NUM[i]).
     Clobbers T0..T3, S_SCR(8..10, 15). */
  evm_bind(a, s->fn_ec_batch);
  evm_mload_at(a, EM_S9_EC_CNT); evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, b_pop_ret);
  evm_push_u32(a, 0); evm_swap(a, 1);
  evm_jump(a, b_body);
  evm_bind(a, b_pop_ret);
  evm_op(a, EOP_POP); evm_op(a, EOP_JUMP);

  evm_bind(a, fn_batch_inv);
  evm_push_u32(a, 1u); evm_swap(a, 1);

  evm_bind(a, b_body);
  evm_mstore_at(a, S_SCR(10)); /* n */
  evm_mstore_at(a, S_SCR(15)); /* mode */
  evm_push_u32(a, EM_S9_EC_PROD); evm_push_u32(a, EM_S9_EC_DEN); evm_call2(a, s->fn_ext_copy);
  evm_push_u32(a, 1u); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, b_l1);
  evm_mload_at(a, S_SCR(10)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, b_d1);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mstore_at(a, S_SCR(9));
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_PROD); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_PROD - 96u); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_DEN); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, b_l1);

  evm_bind(a, b_d1);
  evm_push_u32(a, EM_S9_T2);
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_SUB);
  evm_dup(a, 1); evm_mstore_at(a, S_SCR(8));
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_EC_PROD); evm_op(a, EOP_ADD);
  evm_call2(a, s->fn_ext_inv);

  evm_bind(a, b_l2);
  evm_mload_at(a, S_SCR(8)); evm_dup(a, 1); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mstore_at(a, S_SCR(9));
  evm_op(a, EOP_ISZERO); evm_jumpi(a, b_i0);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_PROD - 96u); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_mul);
  evm_jump(a, b_got);
  evm_bind(a, b_i0);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T2); evm_call2(a, s->fn_ext_copy);
  evm_bind(a, b_got);
  evm_mload_at(a, S_SCR(15)); evm_jumpi(a, b_m1);
  evm_push_u32(a, EM_S9_T3);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_NUM); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_EC_SUM); evm_push_u32(a, EM_S9_EC_SUM); evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_ext_add);
  evm_jump(a, b_nxt);
  evm_bind(a, b_m1);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_NUM); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_T3); evm_call2(a, s->fn_ext_copy);
  evm_bind(a, b_nxt);
  evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ISZERO); evm_jumpi(a, b_done);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_DEN); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, b_l2);

  evm_bind(a, b_done);
  evm_mload_at(a, S_SCR(15)); evm_jumpi(a, fl_ok);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_S9_EC_CNT);
  evm_op(a, EOP_JUMP);

  /* fn_ec_flush: [ret, den_ptr] -> [] */
  evm_bind(a, s->fn_ec_flush);
  evm_mload_at(a, EM_S9_EC_CNT); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mstore_at(a, S_SCR(8));
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, EM_S9_EC_DEN); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_call2(a, s->fn_ext_copy);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, EM_S9_EC_NUM); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_EC_GRP); evm_call2(a, s->fn_ext_copy);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_EC_GRP);
  evm_mload_at(a, EM_S9_EC_CNT); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_EC_CNT);
  evm_push_u32(a, 32u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_jumpi(a, fl_ok);
  evm_call0(a, s->fn_ec_batch);
  evm_bind(a, fl_ok);
  evm_op(a, EOP_JUMP);

  /* fn_flush_row: [ret, row] -> [] : flush EC_GRP / (Z - g^row). Uses T0..T3. */
  evm_bind(a, s->fn_flush_row);
  evm_mload_at(a, EM_S9_P_G); evm_swap(a, 1); evm_call2(a, s->fn_fp_pow);
  s9_set_scalar_at(a, EM_S9_T3);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_Z); evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T2); evm_call1(a, s->fn_ec_flush);
  evm_op(a, EOP_JUMP);

  /* fn_p2_flush12: [ret, den_ptr] -> [] : for j=0..11 ec_add_sub(nxt[j], AIR_ST[j]); ec_flush(den_ptr). */
  evm_bind(a, s->fn_p2_flush12);
  evm_push_u32(a, 0); /* [ret, den_ptr, j] */
  evm_bind(a, p2_l);
  evm_push_u32(a, 12u); evm_dup(a, 2); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, p2_d);
  evm_dup(a, 1); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_dup(a, 1); evm_push_u32(a, EM_S9_OOD_NXT); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD);
  evm_call2(a, s->fn_ec_add_sub);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, p2_l);
  evm_bind(a, p2_d);
  evm_op(a, EOP_POP); /* [ret, den_ptr] -> tail-jump to fn_ec_flush! */
  evm_jump(a, s->fn_ec_flush);
}

/* ===== Poseidon2 Extension-Field Matrices & Periodic Constraints ===== */

static void emit_ext_external(EvmAsm *a, const EvmStark *s) {
  uint32_t gloop = evm_new_label(a), jloop = evm_new_label(a), gnext = evm_new_label(a), gdone = evm_new_label(a);
  uint32_t iloop = evm_new_label(a), idone = evm_new_label(a);

  evm_bind(a, s->fn_ext_external);
  evm_push_u32(a, 4u * 96u); evm_op(a, EOP_CALLDATASIZE);
  evm_push_u32(a, EM_S9_EC_PROD + 12u * 96u); evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, gloop);
  evm_push_u32(a, 12u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, gdone);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(10));
  evm_push_u32(a, EM_S9_T2); evm_mload_at(a, S_SCR(10)); evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 96u); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 192u); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 288u); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);

  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, jloop);
  evm_push_u32(a, 4u); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, gnext);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 3u); evm_op(a, EOP_AND);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_ADD);
  evm_dup(a, 1);
  evm_push_u32(a, EM_S9_T3); evm_swap(a, 1); evm_push_u32(a, EM_S9_T3); evm_swap(a, 1);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_T3); evm_swap(a, 1); evm_push_u32(a, EM_S9_T3); evm_swap(a, 1);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(8)); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_EC_PROD); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_T3); evm_call2(a, s->fn_ext_copy);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_EC_PROD + 12u * 96u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_push_u32(a, EM_S9_T3); evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, jloop);

  evm_bind(a, gnext);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, gloop);

  evm_bind(a, gdone);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, iloop);
  evm_push_u32(a, 12u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, idone);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_dup(a, 1); evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_push_u32(a, EM_S9_EC_PROD); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 3u); evm_op(a, EOP_AND);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_EC_PROD + 12u * 96u); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, iloop);

  evm_bind(a, idone);
  evm_op(a, EOP_JUMP);
}

static void emit_ext_internal(EvmAsm *a, const EvmStark *s) {
  uint32_t l1 = evm_new_label(a), d1 = evm_new_label(a), l2 = evm_new_label(a), d2 = evm_new_label(a);

  evm_bind(a, s->fn_ext_internal);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_T2);
  evm_push_u32(a, 0); /* [ret, i] */
  evm_bind(a, l1);
  evm_push_u32(a, 12u); evm_dup(a, 2); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, d1);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2);
  evm_dup(a, 3); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, l1);

  evm_bind(a, d1);
  evm_op(a, EOP_POP); evm_push_u32(a, 0); /* [ret, i] */
  evm_bind(a, l2);
  evm_push_u32(a, 12u); evm_dup(a, 2); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, d2);
  evm_dup(a, 1); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD); /* [ret, i, p] */
  evm_push_u32(a, EM_S9_T3); evm_dup(a, 2);
  evm_dup(a, 4); evm_push_u32(a, 3u); evm_op(a, EOP_SHL);
  evm_push_u32(a, s->s9_ro_addr + 32u); evm_op(a, EOP_ADD); s9_load_u64_be_dyn(a);
  evm_call3(a, s->fn_ext_scale);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_ext_add); /* consumes p! */
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, l2);

  evm_bind(a, d2);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret, M] -> [] : evaluate Poseidon2 periodic constraints (r0, S_ext, S_int) on EM_S9_AIR_U.
   Uses S_SCR(8..15), T0..T7, EM_S9_ROW, EM_S9_EC_NUM/DEN/PROD (flushes EC first). */
static void emit_eval_p2_per(EvmAsm *a, const EvmStark *s, uint32_t fn_batch_inv) {
  enum { PTS = EM_S9_ROW + 64u, BARY = EM_S9_ROW + 1024u };
  uint32_t m64 = evm_new_label(a), got_m = evm_new_label(a);
  uint32_t l_pts = evm_new_label(a), p_int = evm_new_label(a), p_go = evm_new_label(a), d_pts = evm_new_label(a);
  uint32_t bg_l = evm_new_label(a), bg_i = evm_new_label(a), bg_j = evm_new_label(a);
  uint32_t bg_js = evm_new_label(a), bg_jd = evm_new_label(a), bg_id = evm_new_label(a), bg_d = evm_new_label(a);
  uint32_t wt_l = evm_new_label(a), wt_d = evm_new_label(a);
  uint32_t rc_j = evm_new_label(a), rc_k = evm_new_label(a), rc_kd = evm_new_label(a), rc_jd = evm_new_label(a);
  uint32_t ri_l = evm_new_label(a), ri_d = evm_new_label(a);
  uint32_t fl1a = evm_new_label(a), fl1ad = evm_new_label(a);

  evm_bind(a, s->fn_eval_p2_per);
  evm_mstore_at(a, S_SCR(11));
  evm_call0(a, s->fn_ec_batch);

  evm_push_u32(a, 7u); evm_mload_at(a, S_SCR(11)); evm_push_u64(a, GOLD_P - 1u); evm_op(a, EOP_DIV);
  evm_call2(a, s->fn_fp_pow); evm_mstore_at(a, S_SCR(12));
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 64u); evm_op(a, EOP_EQ); evm_jumpi(a, m64);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(13));
  evm_push_u32(a, s->s9_ro_addr + 136u); evm_mstore_at(a, S_SCR(14));
  evm_jump(a, got_m);
  evm_bind(a, m64);
  evm_push_u32(a, 28u); evm_mstore_at(a, S_SCR(13));
  evm_push_u32(a, s->s9_ro_addr + 144u); evm_mstore_at(a, S_SCR(14));

  evm_bind(a, got_m);
  evm_push_u32(a, 1u); s9_set_scalar_at(a, EM_S9_T4);
  evm_push_u32(a, 1u); s9_set_scalar_at(a, EM_S9_T5);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, l_pts);
  evm_push_u32(a, 30u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, d_pts);
  evm_push_u32(a, 8u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, p_int);
  evm_push_u32(a, EM_S9_T4);
  evm_mload_at(a, S_SCR(14)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_push_u32(a, 248u); evm_op(a, EOP_SHR);
  evm_jump(a, p_go);
  evm_bind(a, p_int);
  evm_push_u32(a, EM_S9_T5);
  evm_push_u32(a, 3u); evm_mload_at(a, S_SCR(13)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ADD); evm_op(a, EOP_SUB);
  evm_bind(a, p_go);
  /* [ret, acc, exp] */
  evm_mload_at(a, S_SCR(12)); evm_swap(a, 1); evm_call2(a, s->fn_fp_pow);
  evm_dup(a, 1); evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, PTS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  s9_set_scalar_at(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_EC_DEN); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_push_u32(a, EM_S9_AIR_U); evm_push_u32(a, EM_S9_T2); evm_call3(a, s->fn_ext_sub);
  evm_swap(a, 1); evm_dup(a, 1); evm_swap(a, 2);
  evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, l_pts);

  evm_bind(a, d_pts);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(11));
  evm_push_u32(a, 8u); evm_mstore_at(a, S_SCR(15));
  evm_bind(a, bg_l);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, bg_i);
  evm_mload_at(a, S_SCR(15)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bg_id);
  evm_push_u32(a, 1u); evm_mstore_at(a, S_SCR(10));
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, bg_j);
  evm_mload_at(a, S_SCR(15)); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bg_jd);
  evm_mload_at(a, S_SCR(8)); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_EQ); evm_jumpi(a, bg_js);
  s9_push_p(a); evm_mload_at(a, S_SCR(10));
  evm_mload_at(a, S_SCR(11)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, PTS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(11)); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, PTS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  s9_gold_sub(a); evm_op(a, EOP_MULMOD); evm_mstore_at(a, S_SCR(10));
  evm_bind(a, bg_js);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, bg_j);
  evm_bind(a, bg_jd);
  evm_mload_at(a, S_SCR(10)); evm_push_u64(a, GOLD_P - 2u); evm_call2(a, s->fn_fp_pow);
  evm_mload_at(a, S_SCR(11)); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, BARY); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, bg_i);
  evm_bind(a, bg_id);
  evm_mload_at(a, S_SCR(11)); evm_jumpi(a, bg_d);
  evm_push_u32(a, 8u); evm_mstore_at(a, S_SCR(11));
  evm_push_u32(a, 22u); evm_mstore_at(a, S_SCR(15));
  evm_jump(a, bg_l);

  evm_bind(a, bg_d);
  evm_push_u32(a, 30u); evm_call1(a, fn_batch_inv);

  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, wt_l);
  evm_push_u32(a, 8u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, wt_d);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mstore_at(a, S_SCR(9));
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_AIR_WT); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_T4);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_EC_NUM); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_AIR_WT); evm_op(a, EOP_ADD);
  evm_dup(a, 1);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, BARY); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, s->fn_ext_scale);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, wt_l);

  evm_bind(a, wt_d);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, rc_j);
  evm_push_u32(a, 12u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_jd);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_AIR_RC); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(10));
  evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 0); s9_set_scalar_dyn(a);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, rc_k);
  evm_push_u32(a, 8u); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_kd);
  evm_push_u32(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_AIR_WT); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 12u); evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 4u); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO);
  evm_push_u32(a, 22u); evm_op(a, EOP_MUL); evm_op(a, EOP_ADD);
  evm_push_u32(a, 3u); evm_op(a, EOP_SHL);
  evm_push_u32(a, s->ro_rc_addr); evm_op(a, EOP_ADD); s9_load_u64_be_dyn(a);
  evm_call3(a, s->fn_ext_scale);
  evm_mload_at(a, S_SCR(10)); evm_dup(a, 1); evm_push_u32(a, EM_S9_T2);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, rc_k);
  evm_bind(a, rc_kd);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, rc_j);

  evm_bind(a, rc_jd);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_T6);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, ri_l);
  evm_push_u32(a, 22u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, ri_d);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T5);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 8u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_EC_NUM); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2);
  s9_push_p(a);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 8u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, BARY); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 48u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 3u); evm_op(a, EOP_SHL); evm_push_u32(a, s->ro_rc_addr); evm_op(a, EOP_ADD);
  s9_load_u64_be_dyn(a);
  evm_op(a, EOP_MULMOD);
  evm_call3(a, s->fn_ext_scale);
  evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T2);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, ri_l);

  evm_bind(a, ri_d);
  /* Group 1 (r = r0): nxt[0..11] - external(cur[0..11]) / (u - wM^{r0}) */
  evm_push_u32(a, 12u * 96u); evm_push_u32(a, EM_S9_OOD_CUR); evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_MCOPY);
  evm_call0(a, s->fn_ext_external);
  evm_mload_at(a, S_SCR(12)); evm_mload_at(a, S_SCR(13)); evm_call2(a, s->fn_fp_pow);
  s9_set_scalar_at(a, EM_S9_T3);
  evm_push_u32(a, EM_S9_T7); evm_push_u32(a, EM_S9_AIR_U); evm_push_u32(a, EM_S9_T3); evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T7); evm_call1(a, s->fn_p2_flush12);

  /* Group 2 (S_ext): nxt[0..11] - external(pow7(cur[0..11] + AIR_RC[0..11])) / T4 */
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(8));
  evm_bind(a, fl1a);
  evm_push_u32(a, 12u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fl1ad);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_mstore_at(a, S_SCR(9));
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_OOD_CUR); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_AIR_RC); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, EM_S9_AIR_ST); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_call2(a, s->fn_ext_pow7);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(8));
  evm_jump(a, fl1a);
  evm_bind(a, fl1ad);
  evm_call0(a, s->fn_ext_external);
  evm_push_u32(a, EM_S9_T4); evm_call1(a, s->fn_p2_flush12);

  /* Group 3 (S_int): nxt[0..11] - internal(pow7_0(cur, T6)) / T5 */
  evm_push_u32(a, EM_S9_AIR_ST); evm_push_u32(a, EM_S9_OOD_CUR); evm_push_u32(a, EM_S9_T6); evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_AIR_ST); evm_push_u32(a, EM_S9_AIR_ST); evm_call2(a, s->fn_ext_pow7);
  evm_push_u32(a, 11u * 96u); evm_push_u32(a, EM_S9_OOD_CUR + 96u); evm_push_u32(a, EM_S9_AIR_ST + 96u); evm_op(a, EOP_MCOPY);
  evm_call0(a, s->fn_ext_internal);
  evm_push_u32(a, EM_S9_T5); evm_call1(a, s->fn_p2_flush12);
  evm_op(a, EOP_JUMP);
}

/* ===== 8-Opcode AIR Micro-VM Specification & Bytecode Assembler ===== */

enum {
  OP_RET = 0,
  OP_CALL = 1,
  OP_JMP = 2,
  OP_IMM = 3,
  OP_MEM = 4,
  OP_SOP = 5,
  OP_EOP = 6,
  OP_EC = 7
};

enum {
  SOP_ADD = 0, SOP_SUB = 1, SOP_MUL = 2, SOP_SHL = 3,
  SOP_SHR = 4, SOP_AND = 5, SOP_EQ = 6, SOP_LT = 7,
  SOP_GSUB = 8, SOP_FPOW = 9, SOP_MMOD = 10, SOP_OR = 11
};

enum {
  EOP_EADD = 0, EOP_ESUB = 1, EOP_EMUL = 2, EOP_ESCL = 3,
  EOP_EPOW = 4, EOP_ECPY = 5, EOP_ESET = 6
};

enum {
  EC_ADD = 0, EC_ADDSUB = 1, EC_FLUSH = 2, EC_FLROW = 3, EC_P2PER = 4
};

/* Ext operand IDs */
enum {
  VE_T0 = 0, VE_T1 = 1, VE_T2 = 2, VE_T3 = 3, VE_T4 = 4, VE_T5 = 5, VE_T6 = 6, VE_T7 = 7,
  VE_U = 8, VE_ZH = 9, VE_CB0 = 10, VE_CB1 = 11, VE_NB0 = 12, VE_NB1 = 13, VE_Z = 14
};
#define VE_CUR(c)  ((uint8_t)(15u + (c)))
#define VE_NXT(c)  ((uint8_t)(57u + (c)))
#define VE_CURR(r) ((uint8_t)(99u + (r)))
#define VE_NXTR(r) ((uint8_t)(115u + (r)))
#define VI(k)      ((uint8_t)(0x80u | ((k) & 0x7fu)))

#define VM_MAX_LAB 128

typedef struct {
  uint8_t *buf;
  uint32_t pos;
  uint32_t lab[VM_MAX_LAB];
  uint32_t nlab;
  int pass;
} VmAsm;

static void v_u8(VmAsm *v, uint8_t x) { if (v->buf && v->pass) v->buf[v->pos] = x; v->pos++; }
static void v_u16(VmAsm *v, uint32_t x) { v_u8(v, (uint8_t)(x >> 8)); v_u8(v, (uint8_t)x); }
static void v_u32(VmAsm *v, uint32_t x) { v_u16(v, x >> 16); v_u16(v, x & 0xffffu); }
static void v_u64(VmAsm *v, uint64_t x) { v_u32(v, (uint32_t)(x >> 32)); v_u32(v, (uint32_t)x); }
static void v_bind(VmAsm *v, uint32_t id) { if (!v->pass) v->lab[id] = v->pos; }
static uint32_t v_target(const VmAsm *v, uint32_t id) { return v->pass ? v->lab[id] : 0u; }

static void v_ret(VmAsm *v) { v_u8(v, 0x00u); }
static void v_call(VmAsm *v, uint32_t id) { v_u8(v, (uint8_t)(0x10u + id)); }
static void v_jmp(VmAsm *v, uint32_t id) { v_u8(v, 0x30u); v_u16(v, v_target(v, id)); }
static void v_jz(VmAsm *v, uint8_t r, uint32_t id) { v_u8(v, (uint8_t)(0x40u | r)); v_u16(v, v_target(v, id)); }
static void v_jnz(VmAsm *v, uint8_t r, uint32_t id) { v_u8(v, (uint8_t)(0x50u | r)); v_u16(v, v_target(v, id)); }

static void v_im8(VmAsm *v, uint8_t r, uint8_t x) { v_u8(v, (uint8_t)(0x60u | r)); v_u8(v, x); }
static void v_im16(VmAsm *v, uint8_t r, uint32_t x) {
  if (x < 256u) { v_im8(v, r, (uint8_t)x); return; }
  v_u8(v, (uint8_t)(0x70u | r)); v_u16(v, x);
}
static void v_im32(VmAsm *v, uint8_t r, uint32_t x) {
  if (x < 65536u) { v_im16(v, r, x); return; }
  v_u8(v, 0x84u); v_u8(v, r); v_u32(v, x);
}
static void v_im7(VmAsm *v, uint8_t r, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6) {
  v_u8(v, 0x87u); v_u8(v, r);
  v_u8(v, b0); v_u8(v, b1); v_u8(v, b2); v_u8(v, b3); v_u8(v, b4); v_u8(v, b5); v_u8(v, b6);
}
static void v_im64(VmAsm *v, uint8_t r, uint64_t x) { v_u8(v, 0x88u); v_u8(v, r); v_u64(v, x); }
static void v_mload(VmAsm *v, uint8_t r, uint32_t addr) { v_u8(v, 0x80u); v_u8(v, r); v_u16(v, addr); }

static void v_mem(VmAsm *v, uint8_t mode, uint8_t rd, uint8_t ra, uint32_t imm) {
  v_u8(v, (uint8_t)(0x90u | mode)); v_u8(v, (uint8_t)((rd << 4) | ra)); v_u16(v, imm);
}
static void v_sop(VmAsm *v, uint8_t op, uint8_t rd, uint8_t ra, uint8_t b) {
  v_u8(v, (uint8_t)(0xA0u | op)); v_u8(v, (uint8_t)((rd << 4) | ra)); v_u8(v, b);
}
static void v_eop(VmAsm *v, uint8_t op, uint8_t dst, uint8_t a, uint8_t b) {
  v_u8(v, (uint8_t)(0xB0u | op)); v_u8(v, dst); v_u8(v, a);
  if (op < 5u) v_u8(v, b);
}
static void v_ec(VmAsm *v, uint8_t op, uint8_t a, uint8_t b) {
  v_u8(v, (uint8_t)(0xC0u | op)); v_u8(v, a);
  if (op == EC_ADDSUB || op == EC_FLROW) v_u8(v, b);
}

/* Labels for shared subroutines and role entry points */
enum {
  L_COMBINE4 = 0, L_M1_VAN, L_M1_PER,
  L_START_ZERO, L_CHAIN, L_PUB_LANE, L_PUB_LANE_NB1,
  L_PUB_BYTES, L_PB_00, L_PB_0X, L_PB_1X, L_PB_2X,
  L_PUB_ZERO_LANES, L_PUB_LANES_MEM, L_CHECK_DIG, L_EQ_CUR, L_CONSTANCY,
  L_TOP3, L_U32V, L_NZ_U32, L_LIMB_TAIL, L_LIMB_EVEN, L_LIMB_EVEN4, L_LIMB_ODD, L_LIMB_ODD4,
  L_EXEC, L_ISSUE, L_SHARE, L_PRESENT,
  /* Local labels inside subroutines & roles */
  L_COMB_LP, L_VAN_LP, L_VAN_SK, L_VAN_DN,
  L_M1_BIT, L_M1_SC0, L_M1_SC8, L_M1_LA, L_M1_LAO, L_M1_LAE, L_M1_H,
  L_SZ_LP, L_CH_LP, L_PB_S1, L_PB_S2, L_PZL_LP, L_PLM_LP, L_DG_LP,
  L_EQ_LP, L_EQ_DN, L_CN_LP, L_CN_DN,
  L_LT_G2, L_LT_EM, L_LT_DN, L_LE4_LP, L_LO4_LP,
  L_EX_P1, L_EX_P2, L_EX_PD, L_EX_J0, L_EX_J8, L_EX_C0, L_EX_CD,
  L_EX_SL, L_EX_SBIT, L_EX_SPOS, L_EX_CH, L_EX_CHJ, L_EX_CH8, L_EX_CHD,
  L_PR_TPL_K, L_PR_PIPE_K, L_PR_B2, L_PR_I2S,
  L_PR_M0, L_PR_M0E, L_PR_M0N, L_PR_M1, L_PR_M1E, L_PR_M1N, L_PR_M1S, L_PR_ML1, L_PR_MS, L_PR_MEND,
  L_PR_B9M2, L_PR_B9D,
  L_PR_P10K, L_PR_C1, L_PR_C2, L_PR_C3, L_PR_CD,
  L_PR_LVL, L_PR_L0, L_PR_L1, L_PR_LD
};

/* Compact call helpers for role programs */
static void c_sz(VmAsm *v, uint32_t row) { v_im16(v, 0, row); v_call(v, L_START_ZERO); }
static void c_ch(VmAsm *v, uint32_t row) { v_im16(v, 0, row); v_call(v, L_CHAIN); }
static void c_pb(VmAsm *v, uint32_t row, uint8_t m, uint8_t c0, uint8_t c1) {
  v_im16(v, 0, row);
  if (m == 3u && c0 == 0u && c1 == 0u) { v_call(v, L_PB_00); return; }
  if (m == 3u && c0 == 0u) { v_im8(v, 3, c1); v_call(v, L_PB_0X); return; }
  if (m == 1u) { v_im8(v, 2, c0); v_call(v, L_PB_1X); return; }
  if (m == 2u) { v_im8(v, 3, c1); v_call(v, L_PB_2X); return; }
  v_im8(v, 1, m); v_im8(v, 2, c0); v_im8(v, 3, c1); v_call(v, L_PUB_BYTES);
}
static void c_ln(VmAsm *v, uint32_t row, uint8_t j, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6, uint8_t nb1) {
  v_im16(v, 0, row); v_im8(v, 1, j); v_im7(v, 2, b0, b1, b2, b3, b4, b5, b6); v_im8(v, 3, nb1);
  v_call(v, L_PUB_LANE_NB1);
}
static void c_lc(VmAsm *v, uint32_t row, uint8_t j, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6) {
  v_im16(v, 0, row); v_im8(v, 1, j); v_im7(v, 2, b0, b1, b2, b3, b4, b5, b6);
  v_call(v, L_PUB_LANE);
}
static void c_lz(VmAsm *v, uint32_t blk_base, uint8_t j0) {
  v_im16(v, 0, blk_base); v_im8(v, 1, j0); v_call(v, L_PUB_ZERO_LANES);
}
static void c_lm(VmAsm *v, uint32_t blk_base, uint8_t j0, uint8_t cnt, uint32_t mem_ptr) {
  v_im16(v, 0, blk_base); v_im16(v, 1, mem_ptr); v_im8(v, 2, j0); v_im8(v, 3, cnt);
  v_call(v, L_PUB_LANES_MEM);
}
static void c_tu(VmAsm *v, uint32_t dst, uint32_t val) {
  v_im32(v, 0, val); v_mem(v, 0, 0, 15, dst);
}
static void c_tc32(VmAsm *v, uint32_t dst, uint32_t src) {
  v_im16(v, 0, src); v_mem(v, 9, 0, 15, dst);
}
static void c_tc4(VmAsm *v, uint32_t dst, uint32_t src) {
  v_mem(v, 4, 0, 15, src); v_mem(v, 0, 0, 15, dst);
}

static void emit_air_vm_programs(VmAsm *v) {
  uint64_t w64 = 1;
  {
    uint64_t x = 7, n = (GOLD_P - 1u) / 64u;
    while (n) { if (n & 1u) w64 = gold_mul(w64, x); x = gold_mul(x, x); n >>= 1; }
  }
  const uint32_t R = EM_S9_TPL + 56u, K = EM_S9_TPL + 336u;

  /* ---- Shared Subroutines (never clobber R8..R14) ---- */

  /* L_COMBINE4: compute CB0, CB1, NB0, NB1 */
  v_bind(v, L_COMBINE4);
  v_eop(v, EOP_ESET, VE_CB0, VI(0), 0); v_eop(v, EOP_ESET, VE_CB1, VI(0), 0);
  v_eop(v, EOP_ESET, VE_NB0, VI(0), 0); v_eop(v, EOP_ESET, VE_NB1, VI(0), 0);
  v_im8(v, 0, 0); v_im8(v, 3, 1);
  v_bind(v, L_COMB_LP);
  v_sop(v, SOP_ADD, 1, 0, VI(12)); v_sop(v, SOP_ADD, 2, 0, VI(20));
  v_eop(v, EOP_ESCL, VE_T2, VE_CURR(1), 3); v_eop(v, EOP_EADD, VE_CB0, VE_CB0, VE_T2);
  v_eop(v, EOP_ESCL, VE_T2, VE_CURR(2), 3); v_eop(v, EOP_EADD, VE_CB1, VE_CB1, VE_T2);
  v_eop(v, EOP_ESCL, VE_T2, VE_NXTR(1), 3); v_eop(v, EOP_EADD, VE_NB0, VE_NB0, VE_T2);
  v_eop(v, EOP_ESCL, VE_T2, VE_NXTR(2), 3); v_eop(v, EOP_EADD, VE_NB1, VE_NB1, VE_T2);
  v_sop(v, SOP_SHL, 3, 3, VI(1)); v_sop(v, SOP_ADD, 0, 0, VI(1));
  v_sop(v, SOP_LT, 4, 0, VI(8)); v_jnz(v, 4, L_COMB_LP);
  v_ret(v);

  /* L_M1_VAN: R0 = mask>>start_r, R1 = start_r -> T4 = prod_{bit k} (AIR_U - w64^(start_r+k)) */
  v_bind(v, L_M1_VAN);
  v_im64(v, 2, w64); v_sop(v, SOP_FPOW, 1, 2, 1); v_eop(v, EOP_ESET, VE_T4, VI(1), 0);
  v_bind(v, L_VAN_LP);
  v_jz(v, 0, L_VAN_DN);
  v_sop(v, SOP_AND, 3, 0, VI(1)); v_jz(v, 3, L_VAN_SK);
  v_eop(v, EOP_ESET, VE_T3, 1, 0);
  v_eop(v, EOP_ESUB, VE_T2, VE_U, VE_T3);
  v_eop(v, EOP_EMUL, VE_T4, VE_T4, VE_T2);
  v_bind(v, L_VAN_SK);
  v_sop(v, SOP_MMOD, 1, 1, 2); v_sop(v, SOP_SHR, 0, 0, VI(1));
  v_jmp(v, L_VAN_LP);
  v_bind(v, L_VAN_DN);
  v_ret(v);

  /* L_M1_PER: Mode 1 shared periodic constraints (M=64) */
  v_bind(v, L_M1_PER);
  v_call(v, L_COMBINE4);
  v_mload(v, 0, EM_S9_P_P); v_eop(v, EOP_EPOW, VE_U, VE_Z, 0);
  v_mload(v, 0, EM_S9_P_T); v_eop(v, EOP_EPOW, VE_ZH, VE_Z, 0);
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0); v_eop(v, EOP_ESUB, VE_ZH, VE_ZH, VE_T3);
  /* 16 bit booleanity / ZH */
  v_im8(v, 0, 12);
  v_bind(v, L_M1_BIT);
  v_eop(v, EOP_ESUB, VE_T2, VE_CURR(0), VE_T3);
  v_eop(v, EOP_EMUL, VE_T2, VE_CURR(0), VE_T2);
  v_ec(v, EC_ADD, VE_T2, 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 1, 0, VI(28)); v_jnz(v, 1, L_M1_BIT);
  v_ec(v, EC_FLUSH, VE_ZH, 0);
  /* Acc start (r = 0, 7, 14, 21) */
  v_im32(v, 0, 0x00204081u); v_im8(v, 1, 0); v_call(v, L_M1_VAN);
  v_eop(v, EOP_ESCL, VE_T2, VE_CB0, VI(8)); v_eop(v, EOP_EADD, VE_T2, VE_T2, VE_CB1);
  v_ec(v, EC_ADDSUB, VE_CUR(28), VE_T2); v_ec(v, EC_FLUSH, VE_T4, 0);
  /* Acc continue (d in {0,1,3,4}) */
  v_im32(v, 0, 0x0366CD9Bu); v_im8(v, 1, 0); v_call(v, L_M1_VAN);
  v_eop(v, EOP_ESCL, VE_T2, VE_CUR(28), VI(16)); v_eop(v, EOP_ESCL, VE_T3, VE_NB0, VI(8));
  v_eop(v, EOP_EADD, VE_T2, VE_T2, VE_T3); v_eop(v, EOP_EADD, VE_T2, VE_T2, VE_NB1);
  v_ec(v, EC_ADDSUB, VE_NXT(28), VE_T2); v_ec(v, EC_FLUSH, VE_T4, 0);
  /* Acc switch (r = 2, 9, 16, 23) */
  v_im32(v, 0, 0x00204081u); v_im8(v, 1, 2); v_call(v, L_M1_VAN);
  v_ec(v, EC_ADDSUB, VE_NXT(28), VE_NB1); v_ec(v, EC_FLUSH, VE_T4, 0);
  /* State constancy r=0..27 */
  v_im32(v, 0, 0x0FFFFFFFu); v_im8(v, 1, 0); v_call(v, L_M1_VAN);
  v_im64(v, 1, w64); v_im8(v, 0, 0);
  v_bind(v, L_M1_SC0);
  v_mem(v, 1, 2, 0, EM_S9_RO_RABS); v_sop(v, SOP_FPOW, 2, 1, 2);
  v_eop(v, EOP_ESET, VE_T3, 2, 0); v_eop(v, EOP_ESUB, VE_T3, VE_U, VE_T3);
  v_eop(v, EOP_ESUB, VE_T2, VE_NXTR(0), VE_CURR(0)); v_eop(v, EOP_EMUL, VE_T2, VE_T2, VE_T3);
  v_ec(v, EC_ADD, VE_T2, 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 3, 0, VI(8)); v_jnz(v, 3, L_M1_SC0);
  v_bind(v, L_M1_SC8);
  v_ec(v, EC_ADDSUB, VE_NXTR(0), VE_CURR(0));
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 3, 0, VI(12)); v_jnz(v, 3, L_M1_SC8);
  v_ec(v, EC_FLUSH, VE_T4, 0);
  /* 8 lane absorptions */
  v_im8(v, 0, 0);
  v_bind(v, L_M1_LA);
  v_sop(v, SOP_AND, 2, 0, VI(1)); v_jnz(v, 2, L_M1_LAO);
  v_eop(v, EOP_ESCL, VE_T5, VE_CUR(28), VI(8)); v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_NB0);
  v_jmp(v, L_M1_LAE);
  v_bind(v, L_M1_LAO);
  v_eop(v, EOP_ESCL, VE_T5, VE_CUR(28), VI(16)); v_eop(v, EOP_ESCL, VE_T3, VE_NB0, VI(8));
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_T3); v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_NB1);
  v_bind(v, L_M1_LAE);
  v_eop(v, EOP_ESUB, VE_T3, VE_NXTR(0), VE_CURR(0)); v_ec(v, EC_ADDSUB, VE_T3, VE_T5);
  v_mem(v, 1, 2, 0, EM_S9_RO_RABS); v_sop(v, SOP_FPOW, 2, 1, 2);
  v_eop(v, EOP_ESET, VE_T3, 2, 0); v_eop(v, EOP_ESUB, VE_T2, VE_U, VE_T3);
  v_ec(v, EC_FLUSH, VE_T2, 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 3, 0, VI(8)); v_jnz(v, 3, L_M1_LA);
  /* Poseidon2 permutation M=64 */
  v_ec(v, EC_P2PER, 64, 0);
  /* Hold r=59..62 (4 iterations!) */
  v_im8(v, 0, 0x0Fu); v_im8(v, 1, 59); v_call(v, L_M1_VAN);
  v_im8(v, 0, 0);
  v_bind(v, L_M1_H);
  v_ec(v, EC_ADDSUB, VE_NXTR(0), VE_CURR(0));
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 1, 0, VI(12)); v_jnz(v, 1, L_M1_H);
  v_ec(v, EC_FLUSH, VE_T4, 0);
  v_ret(v);

  /* L_START_ZERO: R0 = row */
  v_bind(v, L_START_ZERO);
  v_im8(v, 1, 0);
  v_bind(v, L_SZ_LP);
  v_ec(v, EC_ADD, VE_CURR(1), 0);
  v_sop(v, SOP_ADD, 1, 1, VI(1)); v_sop(v, SOP_LT, 2, 1, VI(12)); v_jnz(v, 2, L_SZ_LP);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_CHAIN: R0 = row */
  v_bind(v, L_CHAIN);
  v_im8(v, 1, 0);
  v_bind(v, L_CH_LP);
  v_ec(v, EC_ADDSUB, VE_NXTR(1), VE_CURR(1));
  v_sop(v, SOP_ADD, 1, 1, VI(1)); v_sop(v, SOP_LT, 2, 1, VI(12)); v_jnz(v, 2, L_CH_LP);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_PUB_LANE: R0=row, R1=j, R2=lane_val */
  v_bind(v, L_PUB_LANE);
  v_eop(v, EOP_ESUB, VE_T3, VE_NXTR(1), VE_CURR(1));
  v_eop(v, EOP_ESET, VE_T4, 2, 0);
  v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_PUB_LANE_NB1: R0=row, R1=j, R2=lane_val, R3=b1 */
  v_bind(v, L_PUB_LANE_NB1);
  v_eop(v, EOP_ESUB, VE_T3, VE_NXTR(1), VE_CURR(1));
  v_eop(v, EOP_ESET, VE_T4, 2, 0);
  v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  v_eop(v, EOP_ESET, VE_T4, 3, 0);
  v_ec(v, EC_ADDSUB, VE_NB1, VE_T4);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_PUB_BYTES & compact wrappers */
  v_bind(v, L_PB_00); v_im8(v, 3, 0);
  v_bind(v, L_PB_0X); v_im8(v, 1, 3); v_im8(v, 2, 0); v_jmp(v, L_PUB_BYTES);
  v_bind(v, L_PB_1X); v_im8(v, 1, 1); v_jmp(v, L_PUB_BYTES);
  v_bind(v, L_PB_2X); v_im8(v, 1, 2);
  v_bind(v, L_PUB_BYTES);
  v_sop(v, SOP_AND, 4, 1, VI(1)); v_jz(v, 4, L_PB_S1);
  v_eop(v, EOP_ESET, VE_T4, 2, 0); v_ec(v, EC_ADDSUB, VE_CB0, VE_T4);
  v_bind(v, L_PB_S1);
  v_sop(v, SOP_AND, 4, 1, VI(2)); v_jz(v, 4, L_PB_S2);
  v_eop(v, EOP_ESET, VE_T4, 3, 0); v_ec(v, EC_ADDSUB, VE_CB1, VE_T4);
  v_bind(v, L_PB_S2);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_PUB_ZERO_LANES: R0=blk_base, R1=j0 (j=j0..7 -> lane 0) */
  v_bind(v, L_PUB_ZERO_LANES);
  v_sop(v, SOP_ADD, 5, 0, VI(0)); v_sop(v, SOP_ADD, 6, 1, VI(0));
  v_bind(v, L_PZL_LP);
  v_mem(v, 1, 0, 6, EM_S9_RO_RABS); v_sop(v, SOP_ADD, 0, 0, 5);
  v_sop(v, SOP_ADD, 1, 6, VI(0)); v_im8(v, 2, 0); v_call(v, L_PUB_LANE);
  v_sop(v, SOP_ADD, 6, 6, VI(1)); v_sop(v, SOP_LT, 4, 6, VI(8)); v_jnz(v, 4, L_PZL_LP);
  v_ret(v);

  /* L_PUB_LANES_MEM: R0=blk_base, R1=mem_ptr, R2=j0, R3=cnt */
  v_bind(v, L_PUB_LANES_MEM);
  v_sop(v, SOP_ADD, 5, 0, VI(0)); v_sop(v, SOP_ADD, 6, 1, VI(0));
  v_sop(v, SOP_ADD, 4, 2, VI(0)); v_sop(v, SOP_ADD, 7, 2, 3);
  v_bind(v, L_PLM_LP);
  v_mem(v, 1, 0, 4, EM_S9_RO_RABS); v_sop(v, SOP_ADD, 0, 0, 5);
  v_sop(v, SOP_ADD, 1, 4, VI(0)); v_mem(v, 7, 2, 6, 0); v_call(v, L_PUB_LANE);
  v_sop(v, SOP_ADD, 6, 6, VI(7)); v_sop(v, SOP_ADD, 4, 4, VI(1));
  v_sop(v, SOP_LT, 3, 4, 7); v_jnz(v, 3, L_PLM_LP);
  v_ret(v);

  /* L_CHECK_DIG: R0=claim_addr (no flush) */
  v_bind(v, L_CHECK_DIG);
  v_im8(v, 1, 0);
  v_bind(v, L_DG_LP);
  v_mem(v, 8, 2, 0, 0); v_eop(v, EOP_ESET, VE_T4, 2, 0);
  v_ec(v, EC_ADDSUB, VE_CURR(1), VE_T4);
  v_sop(v, SOP_ADD, 0, 0, VI(8)); v_sop(v, SOP_ADD, 1, 1, VI(1));
  v_sop(v, SOP_LT, 2, 1, VI(4)); v_jnz(v, 2, L_DG_LP);
  v_ret(v);

  /* L_EQ_CUR: R0=colA, R1=colB, R2=cnt (no flush) */
  v_bind(v, L_EQ_CUR);
  v_bind(v, L_EQ_LP);
  v_jz(v, 2, L_EQ_DN);
  v_ec(v, EC_ADDSUB, VE_CURR(0), VE_CURR(1));
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_ADD, 1, 1, VI(1));
  v_sop(v, SOP_SUB, 2, 2, VI(1)); v_jmp(v, L_EQ_LP);
  v_bind(v, L_EQ_DN);
  v_ret(v);

  /* L_CONSTANCY: R0=col_base, R1=cnt, T6=ex (no flush) */
  v_bind(v, L_CONSTANCY);
  v_bind(v, L_CN_LP);
  v_jz(v, 1, L_CN_DN);
  v_eop(v, EOP_ESUB, VE_T2, VE_NXTR(0), VE_CURR(0));
  v_eop(v, EOP_EMUL, VE_T2, VE_T2, VE_T6);
  v_ec(v, EC_ADD, VE_T2, 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_SUB, 1, 1, VI(1));
  v_jmp(v, L_CN_LP);
  v_bind(v, L_CN_DN);
  v_ret(v);

  /* L_TOP3 -> T5; L_U32V -> T5; L_NZ_U32(R0=row) */
  v_bind(v, L_TOP3);
  v_eop(v, EOP_ESCL, VE_T5, VE_CB1, VI(16));
  v_eop(v, EOP_ESCL, VE_T3, VE_NB0, VI(8));
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_T3);
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_NB1);
  v_ret(v);

  v_bind(v, L_U32V);
  v_call(v, L_TOP3);
  v_eop(v, EOP_ESCL, VE_T3, VE_CB0, VI(24));
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_T3);
  v_ret(v);

  v_bind(v, L_NZ_U32);
  v_call(v, L_U32V);
  v_eop(v, EOP_EMUL, VE_T5, VE_T5, VE_CUR(38));
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0);
  v_ec(v, EC_ADDSUB, VE_T5, VE_T3);
  v_ec(v, EC_FLROW, 0, 0); v_ret(v);

  /* L_LIMB_TAIL: T5=lo, T7=aux_val, R0=wacc, R1=mode(0/1/2/3), R2=tgt, R3=gate_col (preserves R5..R14) */
  v_bind(v, L_LIMB_TAIL);
  v_im32(v, 4, UINT32_MAX); v_eop(v, EOP_ESET, VE_T4, 4, 0);
  v_eop(v, EOP_ESUB, VE_T4, VE_T4, VE_CURR(0));
  v_eop(v, EOP_EMUL, VE_T4, VE_T4, VE_T7);
  v_ec(v, EC_ADDSUB, VE_T4, VE_T5);
  v_sop(v, SOP_EQ, 4, 1, VI(3)); v_jnz(v, 4, L_LT_DN);
  v_eop(v, EOP_ESCL, VE_T4, VE_CURR(0), VI(32));
  v_eop(v, EOP_EADD, VE_T4, VE_T4, VE_T5);
  v_eop(v, EOP_ESUB, VE_T4, VE_T4, VE_CURR(2));
  v_jz(v, 1, L_LT_EM);
  v_sop(v, SOP_EQ, 4, 1, VI(2)); v_jnz(v, 4, L_LT_G2);
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0);
  v_eop(v, EOP_ESUB, VE_T3, VE_T3, VE_CURR(3));
  v_eop(v, EOP_EMUL, VE_T4, VE_T3, VE_T4);
  v_jmp(v, L_LT_EM);
  v_bind(v, L_LT_G2);
  v_eop(v, EOP_EMUL, VE_T4, VE_CURR(3), VE_T4);
  v_bind(v, L_LT_EM);
  v_ec(v, EC_ADD, VE_T4, 0);
  v_bind(v, L_LT_DN);
  v_ret(v);

  /* L_LIMB_EVEN: R5=row, R6=wacc, R7=aux, R1=mode(0/3), R2=tgt (preserves R5..R14, R1, R2) */
  v_bind(v, L_LIMB_EVEN);
  v_call(v, L_U32V);
  v_ec(v, EC_ADDSUB, VE_CURR(6), VE_T5);
  v_ec(v, EC_ADDSUB, VE_NXTR(6), VE_CURR(6));
  v_ec(v, EC_FLROW, 5, 0);
  v_ec(v, EC_ADDSUB, VE_NXTR(6), VE_CURR(6));
  v_ec(v, EC_FLROW, 5, 1);
  v_eop(v, EOP_ECPY, VE_T7, VE_CURR(7), 0);
  v_sop(v, SOP_ADD, 0, 6, VI(0));
  v_call(v, L_LIMB_TAIL);
  v_ec(v, EC_FLROW, 5, 2);
  v_ret(v);

  /* L_LIMB_EVEN4: 4 consecutive even limbs (R5=row0, R6=wacc, R7=aux, R1=mode, R2=tgt0; uses R10) */
  v_bind(v, L_LIMB_EVEN4);
  v_im8(v, 10, 4);
  v_bind(v, L_LE4_LP);
  v_call(v, L_LIMB_EVEN);
  v_sop(v, SOP_ADD, 5, 5, VI(4)); v_sop(v, SOP_ADD, 2, 2, VI(1));
  v_sop(v, SOP_SUB, 10, 10, VI(1)); v_jnz(v, 10, L_LE4_LP);
  v_ret(v);

  /* L_LIMB_ODD: R5=row, R6=mode(0/1/2), R7=gate_col, R2=tgt (wacc=37, aux=38; preserves R5..R14, R2) */
  v_bind(v, L_LIMB_ODD);
  v_call(v, L_TOP3);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T5);
  v_ec(v, EC_FLROW, 5, 0);
  v_eop(v, EOP_ESCL, VE_T4, VE_CUR(37), VI(8));
  v_eop(v, EOP_EADD, VE_T4, VE_T4, VE_NB0);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T4);
  v_ec(v, EC_FLROW, 5, 1);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_CUR(37));
  v_ec(v, EC_ADDSUB, VE_NXT(38), VE_T5);
  v_ec(v, EC_FLROW, 5, 2);
  v_eop(v, EOP_ESCL, VE_T5, VE_CUR(38), VI(8));
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_NB0);
  v_eop(v, EOP_ECPY, VE_T7, VE_NXT(38), 0);
  v_im8(v, 0, 37); v_sop(v, SOP_ADD, 1, 6, VI(0)); v_sop(v, SOP_ADD, 3, 7, VI(0));
  v_call(v, L_LIMB_TAIL);
  v_ec(v, EC_FLROW, 5, 3);
  v_ret(v);

  /* L_LIMB_ODD4: 4 consecutive odd limbs (R5=row0, R6=mode, R7=gate_col, R2=tgt0; uses R10) */
  v_bind(v, L_LIMB_ODD4);
  v_im8(v, 10, 4);
  v_bind(v, L_LO4_LP);
  v_call(v, L_LIMB_ODD);
  v_sop(v, SOP_ADD, 5, 5, VI(4)); v_sop(v, SOP_ADD, 2, 2, VI(1));
  v_sop(v, SOP_SUB, 10, 10, VI(1)); v_jnz(v, 10, L_LO4_LP);
  v_ret(v);

  /* ---- Role 0: EXEC (PROPOSE / RUN / ACTUAL) ---- */
  v_bind(v, L_EXEC);
  v_eop(v, EOP_EPOW, VE_U, VE_Z, VI(8));
  v_ec(v, EC_P2PER, 32, 0);
  /* R8 = n_blocks (6 if H_ACTUAL else 5), R9 = write, R10 = op, R11 = issue, R12 = combine, R13 = close, R14 = phase */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 0u);
  v_sop(v, SOP_EQ, 0, 0, VI(H_ACTUAL)); v_sop(v, SOP_ADD, 8, 0, VI(5));
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 840u);
  v_sop(v, SOP_EQ, 0, 0, VI(0)); v_sop(v, SOP_EQ, 9, 0, VI(0)); /* R9 = (writes != 0) */
  v_mem(v, 4, 10, 15, EM_S9_CLAIM + 828u); /* R10 = op */
  v_sop(v, SOP_EQ, 0, 10, VI(S5_ISSUE)); v_sop(v, SOP_AND, 11, 9, 0);
  v_sop(v, SOP_EQ, 0, 10, VI(S5_COMBINE)); v_sop(v, SOP_AND, 12, 9, 0);
  v_sop(v, SOP_EQ, 0, 10, VI(S5_ABORT)); v_sop(v, SOP_EQ, 1, 10, VI(S5_EXPIRE));
  v_sop(v, SOP_OR, 0, 0, 1); v_sop(v, SOP_AND, 0, 9, 0); v_sop(v, SOP_OR, 13, 12, 0);
  /* phase = combine ? S5_DONE : op == S5_ABORT ? S5_ABORTED : op == S5_EXPIRE ? S5_EXPIRED : S5_OPEN */
  v_im8(v, 14, S5_OPEN);
  v_jz(v, 12, L_EX_P1); v_im8(v, 14, S5_DONE); v_jmp(v, L_EX_PD);
  v_bind(v, L_EX_P1);
  v_sop(v, SOP_EQ, 0, 10, VI(S5_ABORT)); v_jz(v, 0, L_EX_P2); v_im8(v, 14, S5_ABORTED); v_jmp(v, L_EX_PD);
  v_bind(v, L_EX_P2);
  v_sop(v, SOP_EQ, 0, 10, VI(S5_EXPIRE)); v_jz(v, 0, L_EX_PD); v_im8(v, 14, S5_EXPIRED);
  v_bind(v, L_EX_PD);

  /* Row 0: block 0 initial lanes + zero capacity */
  v_im8(v, 0, 0); v_im16(v, 1, EM_S9_CLAIM + 368u);
  v_bind(v, L_EX_J0);
  v_mem(v, 7, 2, 1, 0); v_eop(v, EOP_ESET, VE_T3, 2, 0);
  v_ec(v, EC_ADDSUB, VE_CURR(0), VE_T3);
  v_sop(v, SOP_ADD, 1, 1, VI(7)); v_sop(v, SOP_ADD, 0, 0, VI(1));
  v_sop(v, SOP_LT, 2, 0, VI(8)); v_jnz(v, 2, L_EX_J0);
  v_bind(v, L_EX_J8);
  v_ec(v, EC_ADD, VE_CURR(0), 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 2, 0, VI(12)); v_jnz(v, 2, L_EX_J8);

  /* T6 = selected = 0, T7 = writes = (write ? S5_HEADER_WRITE : 0) */
  v_eop(v, EOP_ESET, VE_T6, VI(0), 0);
  v_im16(v, 0, S5_HEADER_WRITE); v_sop(v, SOP_MUL, 0, 0, 9); v_eop(v, EOP_ESET, VE_T7, 0, 0);
  /* nxt[12..15] == sx->used, sx->reserved, sx->count, sy->count */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 708u); v_eop(v, EOP_ESET, VE_T3, 0, 0); v_ec(v, EC_ADDSUB, VE_NXT(12), VE_T3);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 712u); v_eop(v, EOP_ESET, VE_T3, 0, 0); v_ec(v, EC_ADDSUB, VE_NXT(13), VE_T3);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 716u); v_eop(v, EOP_ESET, VE_T3, 0, 0); v_ec(v, EC_ADDSUB, VE_NXT(14), VE_T3);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 776u); v_eop(v, EOP_ESET, VE_T3, 0, 0); v_ec(v, EC_ADDSUB, VE_NXT(15), VE_T3);
  /* sy->used - (used + issue) */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 768u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESET, VE_T4, 11, 0); v_eop(v, EOP_EADD, VE_T4, VE_NXT(12), VE_T4);
  v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  /* (sy->reserved + close) - (reserved + issue) */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 772u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESET, VE_T4, 13, 0); v_eop(v, EOP_EADD, VE_T3, VE_T3, VE_T4);
  v_eop(v, EOP_ESET, VE_T4, 11, 0); v_eop(v, EOP_EADD, VE_T4, VE_NXT(13), VE_T4);
  v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  /* next - (count + combine) */
  v_eop(v, EOP_ESET, VE_T4, 12, 0); v_eop(v, EOP_EADD, VE_T4, VE_NXT(14), VE_T4);
  v_ec(v, EC_ADDSUB, VE_NXT(15), VE_T4);
  /* p->events - combine */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 844u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESET, VE_T4, 12, 0); v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  /* write && (code || op < S5_ISSUE || op > S5_EXPIRE) */
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 832u);
  v_sop(v, SOP_EQ, 0, 0, VI(0)); v_sop(v, SOP_EQ, 0, 0, VI(0)); /* code != 0 */
  v_sop(v, SOP_LT, 1, 10, VI(S5_ISSUE)); v_sop(v, SOP_OR, 0, 0, 1);
  v_im8(v, 2, S5_EXPIRE); v_sop(v, SOP_LT, 1, 2, 10); v_sop(v, SOP_OR, 0, 0, 1);
  v_sop(v, SOP_AND, 0, 9, 0); v_eop(v, EOP_ESET, VE_T3, 0, 0); v_ec(v, EC_ADD, VE_T3, 0);
  /* if combine: check 1 <= sy->count <= S5_LEAVES and add leaf write bit */
  v_jz(v, 12, L_EX_CD);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 776u);
  v_jz(v, 0, L_EX_C0);
  v_im8(v, 1, S5_LEAVES); v_sop(v, SOP_LT, 1, 1, 0); v_jnz(v, 1, L_EX_C0);
  v_sop(v, SOP_ADD, 0, 0, VI(S5_SLOTS - 1u));
  v_im8(v, 1, 1); v_sop(v, SOP_SHL, 1, 1, 0);
  v_eop(v, EOP_ESET, VE_T3, 1, 0); v_eop(v, EOP_EADD, VE_T7, VE_T7, VE_T3);
  v_jmp(v, L_EX_CD);
  v_bind(v, L_EX_C0);
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0); v_ec(v, EC_ADD, VE_T3, 0);
  v_bind(v, L_EX_CD);

  /* 4 slots loop (i in R0 = 0..3) */
  v_im8(v, 0, 0);
  v_bind(v, L_EX_SL);
  v_sop(v, SOP_ADD, 1, 0, VI(12)); /* R1 = 12 + i */
  v_sop(v, SOP_MUL, 2, 0, VI(12)); /* R2 = 12 * i */
  /* b * (b - 1) */
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0); v_eop(v, EOP_ESUB, VE_T3, VE_CURR(1), VE_T3);
  v_eop(v, EOP_EMUL, VE_T3, VE_CURR(1), VE_T3); v_ec(v, EC_ADD, VE_T3, 0);
  /* b * ((i+1) - selected) */
  v_sop(v, SOP_ADD, 3, 0, VI(1)); v_mem(v, 4, 4, 15, EM_S9_CLAIM + 836u);
  v_sop(v, SOP_GSUB, 3, 3, 4); v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 3); v_ec(v, EC_ADD, VE_T3, 0);
  /* b * (old - (issue ? EMPTY : OPEN)) */
  v_mem(v, 4, 3, 2, EM_S9_CLAIM + 720u); /* R3 = old */
  v_sop(v, SOP_EQ, 4, 11, VI(0)); /* issue ? 0 : 1 */
  v_sop(v, SOP_GSUB, 4, 3, 4); v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 4); v_ec(v, EC_ADD, VE_T3, 0);
  /* sy->phase[i] - (old + b*(phase - old)) */
  v_eop(v, EOP_ESET, VE_T4, 3, 0);
  v_sop(v, SOP_GSUB, 4, 14, 3); v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 4);
  v_eop(v, EOP_EADD, VE_T3, VE_T4, VE_T3);
  v_mem(v, 4, 4, 2, EM_S9_CLAIM + 780u); v_eop(v, EOP_ESET, VE_T4, 4, 0);
  v_ec(v, EC_ADDSUB, VE_T4, VE_T3);
  /* sy->mask[i] - (sx->mask[i] + b*bit) */
  v_im8(v, 4, 0);
  v_sop(v, SOP_EQ, 5, 10, VI(S5_SHARE)); v_jz(v, 5, L_EX_SBIT);
  v_mem(v, 4, 5, 15, EM_S9_CLAIM + 848u); v_sop(v, SOP_LT, 6, 5, VI(16)); v_jz(v, 6, L_EX_SBIT);
  v_im8(v, 4, 1); v_sop(v, SOP_SHL, 4, 4, 5);
  v_bind(v, L_EX_SBIT);
  v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 4);
  v_mem(v, 4, 5, 2, EM_S9_CLAIM + 724u); v_eop(v, EOP_ESET, VE_T4, 5, 0);
  v_eop(v, EOP_EADD, VE_T3, VE_T4, VE_T3);
  v_mem(v, 4, 5, 2, EM_S9_CLAIM + 784u); v_eop(v, EOP_ESET, VE_T4, 5, 0);
  v_ec(v, EC_ADDSUB, VE_T4, VE_T3);
  /* sy->position[i] - (sx->position[i] + (combine ? b*next : 0)) */
  v_eop(v, EOP_ESET, VE_T3, VI(0), 0);
  v_jz(v, 12, L_EX_SPOS);
  v_eop(v, EOP_EMUL, VE_T3, VE_CURR(1), VE_NXT(15));
  v_bind(v, L_EX_SPOS);
  v_mem(v, 4, 5, 2, EM_S9_CLAIM + 728u); v_eop(v, EOP_ESET, VE_T4, 5, 0);
  v_eop(v, EOP_EADD, VE_T3, VE_T4, VE_T3);
  v_mem(v, 4, 5, 2, EM_S9_CLAIM + 788u); v_eop(v, EOP_ESET, VE_T4, 5, 0);
  v_ec(v, EC_ADDSUB, VE_T4, VE_T3);
  /* writes += b << i; selected += b */
  v_im8(v, 4, 1); v_sop(v, SOP_SHL, 4, 4, 0);
  v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 4); v_eop(v, EOP_EADD, VE_T7, VE_T7, VE_T3);
  v_eop(v, EOP_EADD, VE_T6, VE_T6, VE_CURR(1));
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 4, 0, VI(S5_SLOTS)); v_jnz(v, 4, L_EX_SL);

  /* selected - write; writes - p->writes; flush row 0 */
  v_eop(v, EOP_ESET, VE_T3, 9, 0); v_ec(v, EC_ADDSUB, VE_T6, VE_T3);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 840u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_ec(v, EC_ADDSUB, VE_T7, VE_T3);
  v_ec(v, EC_FLROW, 15, 0);

  /* Block chains i = 0 .. n_blocks - 2 */
  v_im8(v, 9, 0); v_sop(v, SOP_SUB, 10, 8, VI(1));
  v_bind(v, L_EX_CH);
  v_sop(v, SOP_LT, 0, 9, 10); v_jz(v, 0, L_EX_CHD);
  v_sop(v, SOP_ADD, 1, 9, VI(1)); v_sop(v, SOP_MUL, 1, 1, VI(56));
  v_im16(v, 2, EM_S9_CLAIM + 368u); v_sop(v, SOP_ADD, 1, 1, 2);
  v_im8(v, 0, 0);
  v_bind(v, L_EX_CHJ);
  v_eop(v, EOP_ESUB, VE_T3, VE_NXTR(0), VE_CURR(0));
  v_mem(v, 7, 2, 1, 0); v_eop(v, EOP_ESET, VE_T4, 2, 0);
  v_ec(v, EC_ADDSUB, VE_T3, VE_T4);
  v_sop(v, SOP_ADD, 1, 1, VI(7)); v_sop(v, SOP_ADD, 0, 0, VI(1));
  v_sop(v, SOP_LT, 2, 0, VI(8)); v_jnz(v, 2, L_EX_CHJ);
  v_bind(v, L_EX_CH8);
  v_ec(v, EC_ADDSUB, VE_NXTR(0), VE_CURR(0));
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 2, 0, VI(12)); v_jnz(v, 2, L_EX_CH8);
  v_sop(v, SOP_SHL, 0, 9, VI(5)); v_ec(v, EC_FLROW, 0, 31);
  v_sop(v, SOP_ADD, 9, 9, VI(1)); v_jmp(v, L_EX_CH);

  v_bind(v, L_EX_CHD);
  v_im16(v, 0, EM_S9_CLAIM + 40u); v_call(v, L_CHECK_DIG);
  v_sop(v, SOP_SHL, 0, 8, VI(5)); v_sop(v, SOP_SUB, 0, 0, VI(1));
  v_ec(v, EC_FLROW, 0, 0);
  v_ret(v);

  /* ---- Role 1: ISSUE ---- */
  v_bind(v, L_ISSUE);
  v_call(v, L_M1_PER);
  c_sz(v, 0);
  c_ln(v, 2, 0, S4_VERSION, S4_SUITE, H_COMMIT, 2, 0, 0, 0, 32);
  c_pb(v, 20, 3, 0, 0);
  c_pb(v, 21, 3, 0, 32);
  v_im8(v, 5, 4); v_im8(v, 6, 29); v_im8(v, 7, 30); v_im8(v, 1, 3); v_im8(v, 2, 0);
  v_call(v, L_LIMB_EVEN4);
  c_ch(v, 63);
  c_pb(v, 64 + 10, 1, 1, 0);
  c_lz(v, 64, 3);
  v_im16(v, 0, EM_S9_CLAIM + 104u); v_call(v, L_CHECK_DIG);
  v_ec(v, EC_FLROW, 16 + 1, 59);
  v_ret(v);

  /* ---- Role 2: SHARE ---- */
  v_bind(v, L_SHARE);
  v_call(v, L_M1_PER);
  /* carry[29..33] constant across 0..254 */
  v_mload(v, 0, EM_S9_P_G); v_im8(v, 1, 255); v_sop(v, SOP_FPOW, 0, 0, 1);
  v_eop(v, EOP_ESET, VE_T3, 0, 0); v_eop(v, EOP_ESUB, VE_T6, VE_Z, VE_T3);
  v_im8(v, 0, 29); v_im8(v, 1, 5); v_call(v, L_CONSTANCY);
  v_ec(v, EC_FLUSH, VE_ZH, 0);
  /* Block 0: H_KEY(sk) */
  c_sz(v, 0);
  c_ln(v, 2, 0, S4_VERSION, S4_SUITE, H_KEY, 1, 0, 0, 0, 32);
  c_pb(v, 20, 3, 1, 0);
  c_lz(v, 0, 6);
  v_im8(v, 0, 1); v_im8(v, 1, 29); v_im8(v, 2, 5); v_call(v, L_EQ_CUR);
  v_ec(v, EC_FLROW, 16 + 0, 28);
  v_im16(v, 0, EM_S9_CLAIM + 104u); v_call(v, L_CHECK_DIG);
  v_ec(v, EC_FLROW, 16 + 0, 59);
  /* Block 1: H_RESPONSE part 1 */
  c_sz(v, 64);
  c_ln(v, 66, 0, S4_VERSION, S4_SUITE, H_RESPONSE, 3, 0, 0, 0, 32);
  c_pb(v, 84, 3, 0, 0);
  c_pb(v, 85, 3, 0, 32);
  v_im8(v, 0, 86); v_im8(v, 1, 3); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 72u); v_mem(v, 1, 3, 15, EM_S9_CLAIM + 73u); v_call(v, L_PUB_BYTES);
  v_im8(v, 0, 87); v_im8(v, 1, 3); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 74u); v_mem(v, 1, 3, 15, EM_S9_CLAIM + 75u); v_call(v, L_PUB_BYTES);
  v_im8(v, 0, 88); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 76u); v_call(v, L_PB_1X);
  v_im8(v, 0, 90); v_im8(v, 1, 7); v_mem(v, 7, 2, 15, EM_S9_CLAIM + 77u); v_call(v, L_PUB_LANE);
  v_im8(v, 0, 1); v_im8(v, 1, 29); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_im16(v, 0, 256u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESUB, VE_T4, VE_CUR(33), VE_T3);
  v_ec(v, EC_ADDSUB, VE_CUR(5), VE_T4);
  v_ec(v, EC_FLROW, 16 + 1, 28);
  c_ch(v, 127);
  /* Block 2: H_RESPONSE part 2 */
  v_im8(v, 0, 130); v_im8(v, 1, 0); v_mem(v, 7, 2, 15, EM_S9_CLAIM + 84u); v_call(v, L_PUB_LANE);
  v_im8(v, 0, 133); v_im8(v, 1, 1); v_mem(v, 7, 2, 15, EM_S9_CLAIM + 91u); v_call(v, L_PUB_LANE);
  v_im8(v, 0, 135); v_im8(v, 1, 3); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 98u); v_mem(v, 1, 3, 15, EM_S9_CLAIM + 99u); v_call(v, L_PUB_BYTES);
  v_im8(v, 0, 136); v_im8(v, 1, 3); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 100u); v_mem(v, 1, 3, 15, EM_S9_CLAIM + 101u); v_call(v, L_PUB_BYTES);
  v_im8(v, 0, 137); v_im8(v, 1, 3); v_mem(v, 1, 2, 15, EM_S9_CLAIM + 102u); v_mem(v, 1, 3, 15, EM_S9_CLAIM + 103u); v_call(v, L_PUB_BYTES);
  c_pb(v, 138, 1, 0, 0);
  v_im8(v, 0, 140); v_im8(v, 1, 3);
  v_im7(v, 2, 0, 0, 4, 0, 0, 0, 0);
  v_mem(v, 4, 3, 15, EM_S9_CLAIM + 4u); v_sop(v, SOP_AND, 3, 3, VI(0x7f)); /* 7-bit mask (VI limit); the contract refuses index >= n, n <= 16 */
  v_sop(v, SOP_OR, 2, 2, 3); v_call(v, L_PUB_LANE);
  c_lc(v, 144, 4, 1, 0, 0, 0, 0, 0, 0);
  c_lz(v, 128, 5);
  v_im16(v, 0, EM_S9_CLAIM + 136u); v_call(v, L_CHECK_DIG);
  v_ec(v, EC_FLROW, 16 + 2, 59);
  v_ret(v);

  /* ---- Role 3: Private Chain PRESENT (T = 1024, ZERO batch!) ---- */
  v_bind(v, L_PRESENT);
  /* Zero EM_S9_TPL (512 B) and pack public templates */
  v_im16(v, 0, EM_S9_TPL); v_mem(v, 10, 0, 15, 512u);
  c_tu(v, EM_S9_TPL + 0u, (S4_VERSION << 24) | (S4_SUITE << 16) | (H_COMMIT << 8) | 2u);
  c_tu(v, EM_S9_TPL + 4u, 32u);
  c_tc32(v, EM_S9_TPL + 8u, EM_S9_CLAIM + 104u);
  c_tu(v, EM_S9_TPL + 40u, 32u);
  c_tu(v, R + 0u, (S4_VERSION << 24) | (S4_SUITE << 16) | (H_REQUEST << 8) | 16u);
  c_tu(v, R + 4u, 32u);
  c_tc32(v, R + 8u, EM_S9_CLAIM + 168u);
  /* 5 site u32 fields */
  v_im8(v, 8, 0);
  v_bind(v, L_PR_TPL_K);
  v_sop(v, SOP_SHL, 1, 8, VI(3)); v_im8(v, 0, 4); v_mem(v, 0, 0, 1, R + 40u);
  v_sop(v, SOP_SHL, 2, 8, VI(2)); v_mem(v, 4, 0, 2, EM_S9_CLAIM + 200u); v_mem(v, 0, 0, 1, R + 44u);
  v_sop(v, SOP_ADD, 8, 8, VI(1)); v_sop(v, SOP_LT, 0, 8, VI(5)); v_jnz(v, 0, L_PR_TPL_K);
  c_tu(v, R + 80u, 32u);  c_tc32(v, R + 84u, EM_S9_CLAIM + 220u);
  c_tu(v, R + 116u, 32u); c_tc32(v, R + 120u, EM_S9_CLAIM + 252u);
  c_tu(v, R + 152u, 32u); c_tc32(v, R + 156u, EM_S9_CLAIM + 284u);
  c_tu(v, R + 188u, 4u);  c_tc4(v, R + 192u, EM_S9_CLAIM + 348u);
  c_tu(v, R + 196u, 4u);  c_tc4(v, R + 200u, EM_S9_CLAIM + 352u);
  c_tu(v, K + 0u, (S4_VERSION << 24) | (S4_SUITE << 16) | (H_RECORD << 8) | 6u);
  c_tu(v, K + 4u, 32u);
  c_tu(v, K + 40u, 32u);  c_tc32(v, K + 44u, EM_S9_CLAIM + 284u);
  c_tu(v, K + 76u, 4u);   c_tc4(v, K + 80u, EM_S9_CLAIM + 352u);

  /* Mode 1 periodic core */
  v_call(v, L_M1_PER);

  /* Global constancy: C_reg[29..32], bit0[39], bit1[40], pipe[33..36] (6 handoffs), wacc[37] carry */
  v_mload(v, 0, EM_S9_P_G); v_im16(v, 1, 1023u); v_sop(v, SOP_FPOW, 0, 0, 1);
  v_eop(v, EOP_ESET, VE_T3, 0, 0); v_eop(v, EOP_ESUB, VE_T6, VE_Z, VE_T3);
  v_eop(v, EOP_ECPY, VE_T7, VE_T6, 0); /* save ex_last in T7 */
  v_im8(v, 0, 29); v_im8(v, 1, 4); v_call(v, L_CONSTANCY);
  v_im8(v, 0, 39); v_im8(v, 1, 2); v_call(v, L_CONSTANCY);
  v_im8(v, 8, 0); v_mload(v, 9, EM_S9_P_G);
  v_bind(v, L_PR_PIPE_K);
  v_sop(v, SOP_SHL, 1, 8, VI(1)); v_mem(v, 2, 0, 1, EM_S9_RO_EXPIPE);
  v_sop(v, SOP_FPOW, 0, 9, 0); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESUB, VE_T3, VE_Z, VE_T3); v_eop(v, EOP_EMUL, VE_T6, VE_T6, VE_T3);
  v_sop(v, SOP_ADD, 8, 8, VI(1)); v_sop(v, SOP_LT, 0, 8, VI(6)); v_jnz(v, 0, L_PR_PIPE_K);
  v_im8(v, 0, 33); v_im8(v, 1, 4); v_call(v, L_CONSTANCY);
  v_ec(v, EC_FLUSH, VE_ZH, 0);
  v_im64(v, 0, UINT64_C(0xFFFFFFFFF)); v_im8(v, 1, 28); v_call(v, L_M1_VAN);
  v_eop(v, EOP_ECPY, VE_T6, VE_T7, 0);
  v_im8(v, 0, 37); v_im8(v, 1, 1); v_call(v, L_CONSTANCY);
  v_ec(v, EC_FLUSH, VE_T4, 0);

  /* Hash 1: Blocks 0..1 */
  c_sz(v, 0);
  c_lm(v, 0, 0, 6, EM_S9_TPL);
  c_pb(v, 21, 3, 0, 32);
  c_ch(v, 63);
  c_pb(v, 64 + 10, 1, 1, 0);
  c_lz(v, 64, 3);
  v_im8(v, 0, 0); v_im8(v, 1, 29); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_ec(v, EC_FLROW, 16 + 1, 59);

  /* Hash 2: Blocks 2..6 */
  c_sz(v, 2u * 64u);
  v_im8(v, 0, 0); v_im16(v, 1, R);
  v_bind(v, L_PR_B2);
  v_mem(v, 7, 2, 1, 0); v_eop(v, EOP_ESET, VE_T3, 2, 0);
  v_ec(v, EC_ADDSUB, VE_CURR(0), VE_T3);
  v_sop(v, SOP_ADD, 1, 1, VI(7)); v_sop(v, SOP_ADD, 0, 0, VI(1));
  v_sop(v, SOP_LT, 2, 0, VI(8)); v_jnz(v, 2, L_PR_B2);
  v_ec(v, EC_FLROW, 16 + 2, 28);
  c_ch(v, 2u * 64u + 63u);
  c_lm(v, 3u * 64u, 0, 8, R + 56u); c_ch(v, 3u * 64u + 63u);
  c_lm(v, 4u * 64u, 0, 8, R + 112u); c_ch(v, 4u * 64u + 63u);
  c_lm(v, 5u * 64u, 0, 5, R + 168u);
  v_im16(v, 0, 5u * 64u + 17u); v_mem(v, 1, 3, 15, R + 203u); v_call(v, L_PB_2X);
  c_pb(v, 5u * 64u + 18u, 3, 0, 0);
  c_pb(v, 5u * 64u + 19u, 3, 0, 4);
  /* Row (5, 20): issuer check */
  v_call(v, L_U32V);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 356u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESUB, VE_T4, VE_T5, VE_T3);
  v_mem(v, 4, 1, 15, EM_S9_CLAIM + 360u); v_jz(v, 1, L_PR_I2S);
  v_eop(v, EOP_ESET, VE_T3, 1, 0); v_eop(v, EOP_ESUB, VE_T3, VE_T5, VE_T3);
  v_eop(v, EOP_EMUL, VE_T4, VE_T4, VE_T3);
  v_bind(v, L_PR_I2S);
  v_ec(v, EC_ADD, VE_T4, 0); v_ec(v, EC_FLROW, 16 + 5, 20);
  c_pb(v, 5u * 64u + 22u, 3, 0, 0);
  c_pb(v, 5u * 64u + 23u, 3, 0, 4);
  v_im16(v, 0, 5u * 64u + 24u); v_call(v, L_NZ_U32);
  c_pb(v, 5u * 64u + 26u, 3, 0, 0);
  c_pb(v, 5u * 64u + 27u, 3, 0, 4);
  c_ch(v, 5u * 64u + 63u);
  /* Block 6 */
  c_pb(v, 6u * 64u + 2u, 3, 0, 0);
  c_pb(v, 6u * 64u + 3u, 3, 0, 32);
  v_im16(v, 5, 6u * 64u + 4u); v_im8(v, 6, 37); v_im8(v, 7, 38); v_im8(v, 1, 0); v_im8(v, 2, 29);
  v_call(v, L_LIMB_EVEN4);
  c_pb(v, 6u * 64u + 20u, 3, 0, 0);
  c_pb(v, 6u * 64u + 21u, 3, 0, 4);
  v_im16(v, 0, 6u * 64u + 22u); v_call(v, L_NZ_U32);
  c_pb(v, 6u * 64u + 24u, 1, 1, 0);
  c_lz(v, 6u * 64u, 7);
  v_im8(v, 0, 33); v_im8(v, 1, 0); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_ec(v, EC_FLROW, 16 + 6, 59);

  /* Hash 3: Blocks 7..9 (R8 = n, R9 = mlen = (n > 8 ? 2 : 1)) */
  v_mem(v, 4, 8, 15, EM_S9_CLAIM + 348u);
  v_im8(v, 0, 8); v_sop(v, SOP_LT, 0, 0, 8); v_sop(v, SOP_ADD, 9, 0, VI(1));
  c_sz(v, 7u * 64u);
  c_ln(v, 7u * 64u + 2u, 0, S4_VERSION, S4_SUITE, H_RECORD, 6, 0, 0, 0, 32);
  v_im16(v, 5, 7u * 64u + 4u); v_im8(v, 6, 37); v_im8(v, 7, 38); v_im8(v, 1, 0); v_im8(v, 2, 33);
  v_call(v, L_LIMB_EVEN4);
  c_pb(v, 7u * 64u + 20u, 3, 0, 0);
  c_lm(v, 7u * 64u, 6, 2, K + 42u);
  c_ch(v, 7u * 64u + 63u);
  c_lm(v, 8u * 64u, 0, 4, K + 56u);
  c_pb(v, 8u * 64u + 14u, 3, 0, 0);
  v_im16(v, 0, 8u * 64u + 15u); v_sop(v, SOP_ADD, 3, 9, VI(0)); v_call(v, L_PB_0X);
  /* Row (8, 16): mask popcount >= t + spare bits == 0 (single unified loop 0 .. 8*mlen - 1!) */
  v_eop(v, EOP_ESET, VE_T5, VI(0), 0); v_eop(v, EOP_ESET, VE_T6, VI(0), 0);
  v_sop(v, SOP_SHL, 3, 9, VI(3)); /* R3 = mlen * 8 */
  v_im8(v, 0, 0);
  v_bind(v, L_PR_M0);
  v_sop(v, SOP_ADD, 1, 0, VI(12)); v_sop(v, SOP_LT, 2, 0, 8); v_jz(v, 2, L_PR_M0E);
  v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_CURR(1)); v_jmp(v, L_PR_M0N);
  v_bind(v, L_PR_M0E); v_ec(v, EC_ADD, VE_CURR(1), 0);
  v_bind(v, L_PR_M0N);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 2, 0, 3); v_jnz(v, 2, L_PR_M0);
  v_sop(v, SOP_EQ, 0, 9, VI(1)); v_jz(v, 0, L_PR_M1S);
  v_ec(v, EC_ADD, VE_CB1, 0);
  v_bind(v, L_PR_M1S);
  v_im8(v, 0, 0); v_im8(v, 3, 1);
  v_bind(v, L_PR_MS);
  v_sop(v, SOP_ADD, 1, 0, VI(33));
  v_eop(v, EOP_ESET, VE_T3, VI(1), 0); v_eop(v, EOP_ESUB, VE_T3, VE_CURR(1), VE_T3);
  v_eop(v, EOP_EMUL, VE_T3, VE_CURR(1), VE_T3); v_ec(v, EC_ADD, VE_T3, 0);
  v_eop(v, EOP_ESCL, VE_T3, VE_CURR(1), 3); v_eop(v, EOP_EADD, VE_T6, VE_T6, VE_T3);
  v_sop(v, SOP_SHL, 3, 3, VI(1)); v_sop(v, SOP_ADD, 0, 0, VI(1));
  v_sop(v, SOP_LT, 2, 0, VI(4)); v_jnz(v, 2, L_PR_MS);
  v_mem(v, 4, 0, 15, EM_S9_CLAIM + 352u); v_eop(v, EOP_ESET, VE_T3, 0, 0);
  v_eop(v, EOP_ESUB, VE_T5, VE_T5, VE_T3); v_ec(v, EC_ADDSUB, VE_T5, VE_T6);
  v_ec(v, EC_FLROW, 16 + 8, 16);
  c_pb(v, 8u * 64u + 17u, 3, 0, 0);

  /* mlen == 1 vs mlen == 2 branches across Blocks 8..9 */
  v_sop(v, SOP_EQ, 0, 9, VI(2)); v_jnz(v, 0, L_PR_B9M2);
  /* mlen == 1 */
  c_pb(v, 8u * 64u + 18u, 1, 32, 0);
  v_im16(v, 5, 8u * 64u + 18u); v_im8(v, 6, 0); v_im8(v, 7, 0); v_im8(v, 2, 29); v_call(v, L_LIMB_ODD);
  v_im16(v, 5, 8u * 64u + 22u); v_im8(v, 2, 30); v_call(v, L_LIMB_ODD);
  v_call(v, L_TOP3); v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T5); v_ec(v, EC_FLROW, 16 + 8, 26);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_CUR(37)); v_ec(v, EC_FLROW, 16 + 8, 27);
  c_ch(v, 8u * 64u + 63u);
  v_eop(v, EOP_ESCL, VE_T3, VE_CUR(37), VI(8)); v_eop(v, EOP_EADD, VE_T3, VE_T3, VE_CB0);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T3);
  v_call(v, L_TOP3); v_ec(v, EC_ADDSUB, VE_NXT(38), VE_T5); v_ec(v, EC_FLROW, 16 + 9, 0);
  v_eop(v, EOP_ESCL, VE_T5, VE_CUR(38), VI(8)); v_eop(v, EOP_EADD, VE_T5, VE_T5, VE_NB0);
  v_eop(v, EOP_ECPY, VE_T7, VE_NXT(38), 0);
  v_im8(v, 0, 37); v_im8(v, 1, 0); v_im8(v, 2, 31); v_call(v, L_LIMB_TAIL);
  v_ec(v, EC_FLROW, 16 + 9, 1);
  v_im16(v, 5, 9u * 64u + 2u); v_im8(v, 6, 0); v_im8(v, 7, 0); v_im8(v, 2, 32); v_call(v, L_LIMB_ODD);
  c_pb(v, 9u * 64u + 6u, 2, 0, 0);
  c_pb(v, 9u * 64u + 7u, 3, 0, 0);
  c_pb(v, 9u * 64u + 8u, 1, 32, 0);
  c_lc(v, 9u * 64u + 26u, 7, 1, 0, 0, 0, 0, 0, 0);
  v_jmp(v, L_PR_B9D);
  /* mlen == 2 */
  v_bind(v, L_PR_B9M2);
  c_pb(v, 8u * 64u + 18u, 3, 0, 32);
  v_im16(v, 5, 8u * 64u + 19u); v_im8(v, 6, 37); v_im8(v, 7, 38); v_im8(v, 1, 0); v_im8(v, 2, 29); v_call(v, L_LIMB_EVEN);
  v_im16(v, 5, 8u * 64u + 23u); v_im8(v, 2, 30); v_call(v, L_LIMB_EVEN);
  v_eop(v, EOP_ESCL, VE_T3, VE_CB0, VI(8)); v_eop(v, EOP_EADD, VE_T3, VE_T3, VE_CB1);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T3); v_ec(v, EC_FLROW, 16 + 8, 27);
  c_ch(v, 8u * 64u + 63u);
  v_eop(v, EOP_ESCL, VE_T3, VE_CUR(37), VI(16)); v_eop(v, EOP_ESCL, VE_T4, VE_CB0, VI(8));
  v_eop(v, EOP_EADD, VE_T3, VE_T3, VE_T4); v_eop(v, EOP_EADD, VE_T3, VE_T3, VE_CB1);
  v_ec(v, EC_ADDSUB, VE_NXT(37), VE_T3); v_ec(v, EC_FLROW, 16 + 9, 0);
  v_call(v, L_U32V); v_eop(v, EOP_ECPY, VE_T7, VE_CUR(38), 0);
  v_im8(v, 0, 37); v_im8(v, 1, 0); v_im8(v, 2, 31); v_call(v, L_LIMB_TAIL);
  v_ec(v, EC_FLROW, 16 + 9, 1);
  v_im16(v, 5, 9u * 64u + 3u); v_im8(v, 6, 37); v_im8(v, 7, 38); v_im8(v, 1, 0); v_im8(v, 2, 32); v_call(v, L_LIMB_EVEN);
  c_pb(v, 9u * 64u + 7u, 3, 0, 0);
  c_pb(v, 9u * 64u + 8u, 3, 0, 32);
  c_pb(v, 9u * 64u + 25u, 3, 1, 0);
  c_pb(v, 9u * 64u + 26u, 3, 0, 0);
  c_pb(v, 9u * 64u + 27u, 3, 0, 0);
  v_bind(v, L_PR_B9D);
  v_im8(v, 0, 33); v_im8(v, 1, 0); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_ec(v, EC_FLROW, 16 + 9, 59);

  /* Hash 4: Block 10 (R11 = count) */
  v_mem(v, 4, 11, 15, EM_S9_CLAIM + 364u);
  c_sz(v, 10u * 64u);
  c_ln(v, 10u * 64u + 2u, 0, S4_VERSION, S4_SUITE, H_LEAF, 3, 0, 0, 0, 1);
  c_pb(v, 10u * 64u + 4u, 3, H_CHECKPOINT, 0);
  c_pb(v, 10u * 64u + 5u, 3, 0, 0);
  c_pb(v, 10u * 64u + 6u, 3, 4, 0);
  c_pb(v, 10u * 64u + 7u, 3, 0, 0);
  /* Row (10, 8): pos < count & bind bit0_reg[39], bit1_reg[40] */
  v_im8(v, 0, 14);
  v_bind(v, L_PR_P10K);
  v_ec(v, EC_ADD, VE_CURR(0), 0);
  v_sop(v, SOP_ADD, 0, 0, VI(1)); v_sop(v, SOP_LT, 1, 0, VI(20)); v_jnz(v, 1, L_PR_P10K);
  v_ec(v, EC_ADDSUB, VE_CUR(39), VE_CUR(12));
  v_ec(v, EC_ADDSUB, VE_CUR(40), VE_CUR(13));
  v_sop(v, SOP_EQ, 0, 11, VI(1)); v_jnz(v, 0, L_PR_C1);
  v_sop(v, SOP_EQ, 0, 11, VI(2)); v_jnz(v, 0, L_PR_C2);
  v_sop(v, SOP_EQ, 0, 11, VI(3)); v_jnz(v, 0, L_PR_C3);
  v_jmp(v, L_PR_CD);
  v_bind(v, L_PR_C1); v_ec(v, EC_ADD, VE_CUR(12), 0);
  v_bind(v, L_PR_C2); v_ec(v, EC_ADD, VE_CUR(13), 0); v_jmp(v, L_PR_CD);
  v_bind(v, L_PR_C3); v_eop(v, EOP_EMUL, VE_T3, VE_CUR(12), VE_CUR(13)); v_ec(v, EC_ADD, VE_T3, 0);
  v_bind(v, L_PR_CD);
  v_ec(v, EC_ADD, VE_CB1, 0); v_ec(v, EC_FLROW, 16 + 10, 8);
  c_pb(v, 10u * 64u + 9u, 3, 0, 0);
  c_pb(v, 10u * 64u + 10u, 1, 32, 0);
  v_im16(v, 5, 10u * 64u + 10u); v_im8(v, 6, 0); v_im8(v, 7, 0); v_im8(v, 2, 33);
  v_call(v, L_LIMB_ODD4);
  c_pb(v, 10u * 64u + 26u, 2, 0, 1);
  c_pb(v, 10u * 64u + 27u, 3, 0, 0);
  v_im8(v, 0, 33); v_im8(v, 1, 0); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_sop(v, SOP_EQ, 0, 11, VI(1)); v_jz(v, 0, L_PR_MEND);
  v_im16(v, 0, EM_S9_CLAIM + 316u); v_call(v, L_CHECK_DIG);
  v_bind(v, L_PR_MEND);
  v_ec(v, EC_FLROW, 16 + 10, 59);

  /* Hashes 5 & 6: Blocks 11..14 (R8 = lvl = 0..1, R9 = p0*64, R12 = p1*64, R13 = 39+lvl) */
  v_im8(v, 8, 0);
  v_bind(v, L_PR_LVL);
  v_sop(v, SOP_SHL, 9, 8, VI(7)); v_im16(v, 0, 11u * 64u); v_sop(v, SOP_ADD, 9, 9, 0);
  v_sop(v, SOP_ADD, 12, 9, VI(64));
  v_sop(v, SOP_ADD, 13, 8, VI(39));
  v_sop(v, SOP_ADD, 0, 9, VI(0)); v_call(v, L_START_ZERO);
  v_sop(v, SOP_ADD, 0, 9, VI(2)); v_im8(v, 1, 0); v_im7(v, 2, S4_VERSION, S4_SUITE, H_NODE, 4, 0, 0, 0); v_call(v, L_PUB_LANE);
  v_sop(v, SOP_ADD, 0, 9, VI(5)); v_im8(v, 1, 1); v_im7(v, 2, 1, H_CHECKPOINT, 0, 0, 0, 4, 0); v_call(v, L_PUB_LANE);
  v_sop(v, SOP_ADD, 0, 9, VI(7)); v_call(v, L_PB_00);
  v_sop(v, SOP_ADD, 0, 9, VI(8)); v_im8(v, 1, 3); v_sop(v, SOP_ADD, 2, 8, VI(0)); v_im8(v, 3, 0); v_call(v, L_PUB_BYTES);
  v_sop(v, SOP_ADD, 0, 9, VI(9)); v_call(v, L_PB_00);
  v_sop(v, SOP_ADD, 0, 9, VI(10)); v_im8(v, 2, 32); v_call(v, L_PB_1X);
  v_sop(v, SOP_ADD, 5, 9, VI(10)); v_im8(v, 6, 1); v_sop(v, SOP_ADD, 7, 13, VI(0)); v_im8(v, 2, 33);
  v_call(v, L_LIMB_ODD4);
  v_sop(v, SOP_ADD, 0, 9, VI(26)); v_im8(v, 3, 0); v_call(v, L_PB_2X);
  v_sop(v, SOP_ADD, 0, 9, VI(27)); v_call(v, L_PB_00);
  v_sop(v, SOP_ADD, 0, 9, VI(63)); v_call(v, L_CHAIN);

  v_sop(v, SOP_ADD, 0, 12, VI(0)); v_im8(v, 2, 32); v_call(v, L_PB_1X);
  v_sop(v, SOP_ADD, 5, 12, VI(0)); v_im8(v, 6, 2); v_sop(v, SOP_ADD, 7, 13, VI(0)); v_im8(v, 2, 33);
  v_call(v, L_LIMB_ODD4);
  v_sop(v, SOP_ADD, 0, 12, VI(16)); v_im8(v, 3, 1); v_call(v, L_PB_2X);
  v_sop(v, SOP_ADD, 0, 12, VI(17)); v_call(v, L_PB_00);
  v_sop(v, SOP_ADD, 0, 12, VI(0)); v_im8(v, 1, 5); v_call(v, L_PUB_ZERO_LANES);

  v_jnz(v, 8, L_PR_L1);
  v_im8(v, 0, 33); v_im8(v, 1, 0); v_im8(v, 2, 4); v_call(v, L_EQ_CUR);
  v_sop(v, SOP_EQ, 0, 11, VI(2)); v_jz(v, 0, L_PR_L0);
  v_im16(v, 0, EM_S9_CLAIM + 316u); v_call(v, L_CHECK_DIG);
  v_bind(v, L_PR_L0);
  v_ec(v, EC_FLROW, 12, 59);
  v_im8(v, 8, 1); v_jmp(v, L_PR_LVL);

  v_bind(v, L_PR_L1);
  v_im8(v, 0, 2); v_sop(v, SOP_LT, 0, 0, 11); v_jz(v, 0, L_PR_LD);
  v_im16(v, 0, EM_S9_CLAIM + 316u); v_call(v, L_CHECK_DIG);
  v_ec(v, EC_FLROW, 12, 59);
  v_bind(v, L_PR_LD);
  v_ret(v);
}

uint32_t s9_pack_air_progs(uint8_t *out, S9ProgOff *off) {
  enum { NSUBS = 25u };
  VmAsm v;
  unsigned k;
  memset(&v, 0, sizeof v);
  v.buf = out;
  v.pos = 2u * NSUBS;
  v.pass = 0;
  emit_air_vm_programs(&v);
  if (off) {
    off->exec = v.lab[L_EXEC];
    off->issue = v.lab[L_ISSUE];
    off->share = v.lab[L_SHARE];
    off->present = v.lab[L_PRESENT];
  }
  if (out) {
    for (k = 0; k < NSUBS; ++k) {
      out[2u * k] = (uint8_t)(v.lab[k] >> 8);
      out[2u * k + 1u] = (uint8_t)(v.lab[k] & 0xffu);
    }
    v.pos = 2u * NSUBS;
    v.pass = 1;
    emit_air_vm_programs(&v);
  }
  return v.pos;
}

/* ===== Static Nibble-Packed AIR Micro-VM Interpreter (EVM) ===== */

static void emit_air_vm(EvmAsm *a, const EvmStark *s) {
  uint32_t fn_f1 = evm_new_label(a), fn_f2 = evm_new_label(a), fn_fetch = evm_new_label(a);
  uint32_t fn_rget = evm_new_label(a), fn_rset = evm_new_label(a), fn_rv = evm_new_label(a);
  uint32_t fn_eref = evm_new_label(a), rv_imm = evm_new_label(a), er_fin = evm_new_label(a);
  uint32_t er_u = evm_new_label(a), er_z = evm_new_label(a), er_c = evm_new_label(a);
  uint32_t er_n = evm_new_label(a), er_cr = evm_new_label(a), er_nr = evm_new_label(a);
  uint32_t vm_lp = evm_new_label(a), vm_dn = evm_new_label(a);
  uint32_t op_call = evm_new_label(a), op_jcc = evm_new_label(a);
  uint32_t op_im8 = evm_new_label(a), op_im16 = evm_new_label(a), op_imx = evm_new_label(a);
  uint32_t op_mem = evm_new_label(a), op_sop = evm_new_label(a), op_eop = evm_new_label(a), op_ec = evm_new_label(a);
  uint32_t j_take_pop = evm_new_label(a), j_take = evm_new_label(a), im_ml = evm_new_label(a), im_st = evm_new_label(a);
  uint32_t m_a0 = evm_new_label(a), m_ad = evm_new_label(a), m_st4 = evm_new_label(a);
  uint32_t m_c32 = evm_new_label(a), m_zr = evm_new_label(a);
  uint32_t s_st = evm_new_label(a);
  uint32_t s_op[12];
  uint32_t e_set = evm_new_label(a);
  uint32_t e_cpy = evm_new_label(a), e_scl = evm_new_label(a), e_sci = evm_new_label(a), e_scd = evm_new_label(a);
  uint32_t e_pow = evm_new_label(a), e_sub = evm_new_label(a), e_mul = evm_new_label(a);
  uint32_t c_as = evm_new_label(a), c_fl = evm_new_label(a), c_fr = evm_new_label(a), c_p2 = evm_new_label(a);
  uint32_t c_fr15 = evm_new_label(a), c_frb = evm_new_label(a), c_frd = evm_new_label(a);
  unsigned k;
  for (k = 0; k < 12u; ++k) s_op[k] = evm_new_label(a);

  evm_jump(a, s->fn_air_vm);

  /* fn_f1: [ret] -> [u8] */
  evm_bind(a, fn_f1);
  evm_mload_at(a, S_SCR(23)); evm_dup(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, S_SCR(23)); evm_op(a, EOP_MLOAD); evm_push_u32(a, 248u); evm_op(a, EOP_SHR);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);

  /* fn_f2: [ret] -> [u16] (tail-jumps to fn_fetch(2)) */
  evm_bind(a, fn_f2);
  evm_push_u32(a, 2u);

  /* fn_fetch: [ret, n] -> [val] */
  evm_bind(a, fn_fetch);
  evm_dup(a, 1); evm_push_u32(a, 3u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 256u); evm_op(a, EOP_SUB);
  evm_mload_at(a, S_SCR(23));
  evm_dup(a, 1); evm_dup(a, 4); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(23));
  evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_SHR);
  evm_swap(a, 1); evm_op(a, EOP_POP); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  /* fn_rv: [ret, b] -> [val] : if b & 0x80 return b & 0x7f, else R[b & 15] */
  evm_bind(a, fn_rv);
  evm_dup(a, 1); evm_push_u32(a, 0x80u); evm_op(a, EOP_AND); evm_jumpi(a, rv_imm);
  evm_push_u32(a, 15u); evm_op(a, EOP_AND);
  /* fall through into fn_rget! */

  /* fn_rget: [ret, r] -> [R[r]] */
  evm_bind(a, fn_rget);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_S9_VM_REGS); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, rv_imm);
  evm_push_u32(a, 0x7fu); evm_op(a, EOP_AND); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  /* fn_rset: [ret, r, val] -> [] */
  evm_bind(a, fn_rset);
  evm_swap(a, 1); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_VM_REGS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_op(a, EOP_JUMP);

  /* fn_eref: [ret, id] -> [ext_addr] */
  evm_bind(a, fn_eref);
  evm_dup(a, 1); evm_push_u32(a, 8u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_u);
  evm_push_u32(a, EM_S9_T0); evm_jump(a, er_fin);
  evm_bind(a, er_u);
  evm_dup(a, 1); evm_push_u32(a, 14u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_z);
  evm_push_u32(a, 8u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_push_u32(a, EM_S9_AIR_U); evm_jump(a, er_fin);
  evm_bind(a, er_z);
  evm_dup(a, 1); evm_push_u32(a, 14u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_c);
  evm_op(a, EOP_POP); evm_push_u32(a, EM_S9_Z); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, er_c);
  evm_dup(a, 1); evm_push_u32(a, 57u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_n);
  evm_push_u32(a, 15u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_push_u32(a, EM_S9_OOD_CUR); evm_jump(a, er_fin);
  evm_bind(a, er_n);
  evm_dup(a, 1); evm_push_u32(a, 99u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_cr);
  evm_push_u32(a, 57u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_push_u32(a, EM_S9_OOD_NXT); evm_jump(a, er_fin);
  evm_bind(a, er_cr);
  evm_dup(a, 1); evm_push_u32(a, 115u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, er_nr);
  evm_push_u32(a, 99u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_call1(a, fn_rget);
  evm_push_u32(a, EM_S9_OOD_CUR); evm_jump(a, er_fin);
  evm_bind(a, er_nr);
  evm_push_u32(a, 115u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_call1(a, fn_rget);
  evm_push_u32(a, EM_S9_OOD_NXT);
  evm_bind(a, er_fin);
  /* [ret, idx, base] -> [idx * 96 + base] */
  evm_swap(a, 1); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);

  /* fn_air_vm: [ret, entry_off] -> [] */
  evm_bind(a, s->fn_air_vm);
  evm_push_u32(a, s->s9_ro_addr + 164u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(23));
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(22));

  evm_bind(a, vm_lp);
  evm_call0(a, fn_f1); /* [ret, h] */
  evm_dup(a, 1); evm_mstore_at(a, S_SCR(21)); /* save raw h for 1-byte CALL */
  evm_dup(a, 1); evm_push_u32(a, 15u); evm_op(a, EOP_AND); evm_mstore_at(a, S_SCR(16)); /* lo */
  evm_push_u32(a, 4u); evm_op(a, EOP_SHR); /* [ret, hi] */
  evm_dup(a, 1); evm_push_u32(a, 10u); evm_op(a, EOP_EQ); evm_jumpi(a, op_sop);
  evm_dup(a, 1); evm_push_u32(a, 11u); evm_op(a, EOP_EQ); evm_jumpi(a, op_eop);
  evm_dup(a, 1); evm_push_u32(a, 6u);  evm_op(a, EOP_EQ); evm_jumpi(a, op_im8);
  evm_dup(a, 1); evm_push_u32(a, 12u); evm_op(a, EOP_EQ); evm_jumpi(a, op_ec);
  evm_dup(a, 1); evm_push_u32(a, 9u);  evm_op(a, EOP_EQ); evm_jumpi(a, op_mem);
  evm_dup(a, 1); evm_push_u32(a, 7u);  evm_op(a, EOP_EQ); evm_jumpi(a, op_im16);
  evm_dup(a, 1); evm_push_u32(a, 8u);  evm_op(a, EOP_EQ); evm_jumpi(a, op_imx);
  evm_push_u32(a, 2u); evm_dup(a, 2); evm_op(a, EOP_GT); evm_jumpi(a, op_jcc); /* hi in {3, 4, 5} */
  evm_jumpi(a, op_call); /* hi in {1, 2} -> 1-byte CALL; hi == 0 -> OP_RET */

  /* OP_RET (hi == 0) */
  evm_mload_at(a, S_SCR(22)); evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, vm_dn);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_dup(a, 1); evm_mstore_at(a, S_SCR(22));
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_S9_VM_CSTACK); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_mstore_at(a, S_SCR(23));
  evm_jump(a, vm_lp);

  /* 1-byte CALL (hi in {1, 2}) */
  evm_bind(a, op_call);
  evm_mload_at(a, S_SCR(23));
  evm_mload_at(a, S_SCR(22)); evm_dup(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(22));
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_S9_VM_CSTACK); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 16u); evm_mload_at(a, S_SCR(21)); evm_op(a, EOP_SUB);
  evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_push_u32(a, s->s9_ro_addr + 164u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_push_u32(a, 240u); evm_op(a, EOP_SHR);
  evm_push_u32(a, s->s9_ro_addr + 164u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(23));
  evm_jump(a, vm_lp);

  /* Unified JMP (3) / JZ (4) / JNZ (5): stack [ret, hi] */
  evm_bind(a, op_jcc);
  evm_call0(a, fn_f2); evm_swap(a, 1); /* [ret, tgt, hi] */
  evm_dup(a, 1); evm_push_u32(a, 3u); evm_op(a, EOP_EQ); evm_jumpi(a, j_take_pop);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); /* [ret, tgt, is_jz] */
  evm_mload_at(a, S_SCR(16)); evm_call1(a, fn_rget); evm_op(a, EOP_ISZERO);
  evm_op(a, EOP_EQ); evm_jumpi(a, j_take);
  evm_op(a, EOP_POP); evm_jump(a, vm_lp);
  evm_bind(a, j_take_pop); evm_op(a, EOP_POP);
  evm_bind(a, j_take);
  evm_push_u32(a, s->s9_ro_addr + 164u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, S_SCR(23)); evm_jump(a, vm_lp);

  /* IM8 / IM16 / IM_EXT */
  evm_bind(a, op_im8); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(16)); evm_call0(a, fn_f1); evm_call2(a, fn_rset); evm_jump(a, vm_lp);
  evm_bind(a, op_im16); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(16)); evm_call0(a, fn_f2); evm_call2(a, fn_rset); evm_jump(a, vm_lp);
  evm_bind(a, op_imx); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(17)); /* r */
  evm_mload_at(a, S_SCR(16)); evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, im_ml);
  evm_call1(a, fn_fetch); evm_jump(a, im_st);
  evm_bind(a, im_ml); evm_op(a, EOP_POP);
  evm_call0(a, fn_f2); evm_op(a, EOP_MLOAD);
  evm_bind(a, im_st);
  evm_mload_at(a, S_SCR(17)); evm_swap(a, 1); evm_call2(a, fn_rset); evm_jump(a, vm_lp);

  /* MEM (lo = mode) */
  evm_bind(a, op_mem); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(17)); /* rd|ra */
  evm_call0(a, fn_f2); evm_mstore_at(a, S_SCR(18)); /* imm */
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 15u); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_push_u32(a, 15u); evm_op(a, EOP_EQ); evm_jumpi(a, m_a0);
  evm_call1(a, fn_rget); evm_mload_at(a, S_SCR(18)); evm_op(a, EOP_ADD); evm_jump(a, m_ad);
  evm_bind(a, m_a0); evm_op(a, EOP_POP); evm_mload_at(a, S_SCR(18));
  evm_bind(a, m_ad); evm_mstore_at(a, S_SCR(19));
  evm_mload_at(a, S_SCR(16));
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, m_st4);
  evm_dup(a, 1); evm_push_u32(a, 9u); evm_op(a, EOP_EQ); evm_jumpi(a, m_c32);
  evm_dup(a, 1); evm_push_u32(a, 10u); evm_op(a, EOP_EQ); evm_jumpi(a, m_zr);
  evm_push_u32(a, 3u); evm_op(a, EOP_SHL); evm_push_u32(a, 256u); evm_op(a, EOP_SUB);
  evm_mload_at(a, S_SCR(19)); evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_SHR);
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 4u); evm_op(a, EOP_SHR); evm_swap(a, 1);
  evm_call2(a, fn_rset); evm_jump(a, vm_lp);
  evm_bind(a, m_st4); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(19)); evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_push_u32(a, 32u); evm_op(a, EOP_SHR);
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 4u); evm_op(a, EOP_SHR); evm_call1(a, fn_rget);
  evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(19)); evm_op(a, EOP_MSTORE); evm_jump(a, vm_lp);
  evm_bind(a, m_c32); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 4u); evm_op(a, EOP_SHR); evm_call1(a, fn_rget);
  evm_op(a, EOP_MLOAD); evm_mload_at(a, S_SCR(19)); evm_op(a, EOP_MSTORE); evm_jump(a, vm_lp);
  evm_bind(a, m_zr); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(18)); evm_op(a, EOP_CALLDATASIZE);
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 4u); evm_op(a, EOP_SHR); evm_call1(a, fn_rget);
  evm_op(a, EOP_CALLDATACOPY); evm_jump(a, vm_lp);

  /* SOP (lo = sub) */
  evm_bind(a, op_sop); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(17)); /* rd|ra */
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 15u); evm_op(a, EOP_AND); evm_call1(a, fn_rget);
  evm_call0(a, fn_f1); evm_call1(a, fn_rv);
  evm_mload_at(a, S_SCR(16)); /* [ret, a, b, op] */
  for (k = 0; k < 11u; ++k) {
    evm_dup(a, 1); evm_push_u32(a, k); evm_op(a, EOP_EQ); evm_jumpi(a, s_op[k]);
  }
  evm_op(a, EOP_POP); evm_op(a, EOP_OR); evm_jump(a, s_st);
  evm_bind(a, s_op[0]); evm_op(a, EOP_POP); evm_op(a, EOP_ADD); evm_jump(a, s_st);
  evm_bind(a, s_op[1]); evm_op(a, EOP_POP); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_jump(a, s_st);
  evm_bind(a, s_op[2]); evm_op(a, EOP_POP); evm_op(a, EOP_MUL); evm_jump(a, s_st);
  evm_bind(a, s_op[3]); evm_op(a, EOP_POP); evm_op(a, EOP_SHL); evm_jump(a, s_st);
  evm_bind(a, s_op[4]); evm_op(a, EOP_POP); evm_op(a, EOP_SHR); evm_jump(a, s_st);
  evm_bind(a, s_op[5]); evm_op(a, EOP_POP); evm_op(a, EOP_AND); evm_jump(a, s_st);
  evm_bind(a, s_op[6]); evm_op(a, EOP_POP); evm_op(a, EOP_EQ); evm_jump(a, s_st);
  evm_bind(a, s_op[7]); evm_op(a, EOP_POP); evm_swap(a, 1); evm_op(a, EOP_LT); evm_jump(a, s_st);
  evm_bind(a, s_op[8]); evm_op(a, EOP_POP); s9_gold_sub(a); evm_jump(a, s_st);
  evm_bind(a, s_op[9]); evm_op(a, EOP_POP); evm_call2(a, s->fn_fp_pow); evm_jump(a, s_st);
  evm_bind(a, s_op[10]); evm_op(a, EOP_POP); s9_push_p(a); evm_swap(a, 2); evm_op(a, EOP_MULMOD);
  evm_bind(a, s_st);
  evm_mload_at(a, S_SCR(17)); evm_push_u32(a, 4u); evm_op(a, EOP_SHR); evm_swap(a, 1);
  evm_call2(a, fn_rset); evm_jump(a, vm_lp);

  /* EOP (lo = sub; b fetched only if sub < 5) */
  evm_bind(a, op_eop); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_call1(a, fn_eref); evm_mstore_at(a, S_SCR(17));
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(18));
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_ESET); evm_op(a, EOP_EQ); evm_jumpi(a, e_set);
  evm_mload_at(a, S_SCR(18)); evm_call1(a, fn_eref); evm_mstore_at(a, S_SCR(20));
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_ECPY); evm_op(a, EOP_EQ); evm_jumpi(a, e_cpy);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(19)); /* b */
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_ESCL); evm_op(a, EOP_EQ); evm_jumpi(a, e_scl);
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_EPOW); evm_op(a, EOP_EQ); evm_jumpi(a, e_pow);
  evm_mload_at(a, S_SCR(17)); evm_mload_at(a, S_SCR(20));
  evm_mload_at(a, S_SCR(19)); evm_call1(a, fn_eref);
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_ESUB); evm_op(a, EOP_EQ); evm_jumpi(a, e_sub);
  evm_mload_at(a, S_SCR(16)); evm_push_u32(a, EOP_EMUL); evm_op(a, EOP_EQ); evm_jumpi(a, e_mul);
  evm_call3(a, s->fn_ext_add); evm_jump(a, vm_lp);
  evm_bind(a, e_sub); evm_call3(a, s->fn_ext_sub); evm_jump(a, vm_lp);
  evm_bind(a, e_mul); evm_call3(a, s->fn_ext_mul); evm_jump(a, vm_lp);
  evm_bind(a, e_cpy);
  evm_mload_at(a, S_SCR(17)); evm_mload_at(a, S_SCR(20)); evm_call2(a, s->fn_ext_copy); evm_jump(a, vm_lp);
  evm_bind(a, e_scl);
  evm_mload_at(a, S_SCR(17)); evm_mload_at(a, S_SCR(20));
  evm_mload_at(a, S_SCR(19)); evm_dup(a, 1); evm_push_u32(a, 0x80u); evm_op(a, EOP_AND); evm_jumpi(a, e_sci);
  evm_push_u32(a, 15u); evm_op(a, EOP_AND); evm_call1(a, fn_rget); evm_jump(a, e_scd);
  evm_bind(a, e_sci); evm_push_u32(a, 63u); evm_op(a, EOP_AND); evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SHL);
  evm_bind(a, e_scd); evm_call3(a, s->fn_ext_scale); evm_jump(a, vm_lp);
  evm_bind(a, e_pow);
  evm_mload_at(a, S_SCR(17)); evm_mload_at(a, S_SCR(20));
  evm_mload_at(a, S_SCR(19)); evm_call1(a, fn_rv);
  evm_call3(a, s->fn_ext_pow_u); evm_jump(a, vm_lp);
  evm_bind(a, e_set);
  evm_mload_at(a, S_SCR(17));
  evm_mload_at(a, S_SCR(18)); evm_call1(a, fn_rv);
  s9_set_scalar_dyn(a); evm_jump(a, vm_lp);

  /* EC (lo = sub; b fetched only if sub == 1 or sub == 3) */
  evm_bind(a, op_ec); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(17));
  evm_mload_at(a, S_SCR(16));
  evm_dup(a, 1); evm_push_u32(a, EC_ADDSUB); evm_op(a, EOP_EQ); evm_jumpi(a, c_as);
  evm_dup(a, 1); evm_push_u32(a, EC_FLUSH);  evm_op(a, EOP_EQ); evm_jumpi(a, c_fl);
  evm_dup(a, 1); evm_push_u32(a, EC_FLROW);  evm_op(a, EOP_EQ); evm_jumpi(a, c_fr);
  evm_push_u32(a, EC_P2PER); evm_op(a, EOP_EQ); evm_jumpi(a, c_p2);
  evm_mload_at(a, S_SCR(17)); evm_call1(a, fn_eref); evm_call1(a, s->fn_ec_add); evm_jump(a, vm_lp);
  evm_bind(a, c_as); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(17)); evm_call1(a, fn_eref);
  evm_call0(a, fn_f1); evm_call1(a, fn_eref);
  evm_call2(a, s->fn_ec_add_sub); evm_jump(a, vm_lp);
  evm_bind(a, c_fl); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(17)); evm_call1(a, fn_eref); evm_call1(a, s->fn_ec_flush); evm_jump(a, vm_lp);
  evm_bind(a, c_fr); evm_op(a, EOP_POP);
  evm_call0(a, fn_f1); evm_mstore_at(a, S_SCR(18));
  evm_mload_at(a, S_SCR(17));
  evm_dup(a, 1); evm_push_u32(a, 15u); evm_op(a, EOP_EQ); evm_jumpi(a, c_fr15);
  evm_dup(a, 1); evm_push_u32(a, 15u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c_frb);
  evm_call1(a, fn_rget); evm_mload_at(a, S_SCR(18)); evm_op(a, EOP_ADD); evm_jump(a, c_frd);
  evm_bind(a, c_fr15); evm_op(a, EOP_POP); evm_mload_at(a, S_SCR(18)); evm_jump(a, c_frd);
  evm_bind(a, c_frb); evm_push_u32(a, 16u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_push_u32(a, 6u); evm_op(a, EOP_SHL); evm_mload_at(a, S_SCR(18)); evm_op(a, EOP_ADD);
  evm_bind(a, c_frd); evm_call1(a, s->fn_flush_row); evm_jump(a, vm_lp);
  evm_bind(a, c_p2);
  evm_mload_at(a, S_SCR(17)); evm_call1(a, s->fn_eval_p2_per); evm_jump(a, vm_lp);

  evm_bind(a, vm_dn);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* ===== Top-Level AIR Dispatcher ===== */

static void emit_s9_air_dispatch(EvmAsm *a, const EvmStark *s, const S9ProgOff *po) {
  uint32_t d_iss = evm_new_label(a), d_shr = evm_new_label(a), d_prs = evm_new_label(a), d_go = evm_new_label(a);

  evm_bind(a, s->fn_s9_air_eval);
  evm_push_u32(a, 1u); s9_set_scalar_at(a, EM_S9_EC_POW);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_EC_GRP);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_EC_SUM);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_S9_EC_CNT);

  evm_load_u32_at(a, EM_S9_CLAIM);
  evm_dup(a, 1); evm_push_u32(a, H_ISSUE); evm_op(a, EOP_EQ); evm_jumpi(a, d_iss);
  evm_dup(a, 1); evm_push_u32(a, H_SHARE); evm_op(a, EOP_EQ); evm_jumpi(a, d_shr);
  evm_push_u32(a, H_PRESENT); evm_op(a, EOP_EQ); evm_jumpi(a, d_prs);
  evm_push_u32(a, po->exec); evm_jump(a, d_go);
  evm_bind(a, d_iss); evm_op(a, EOP_POP); evm_push_u32(a, po->issue); evm_jump(a, d_go);
  evm_bind(a, d_shr); evm_op(a, EOP_POP); evm_push_u32(a, po->share); evm_jump(a, d_go);
  evm_bind(a, d_prs); evm_push_u32(a, po->present);
  evm_bind(a, d_go);
  evm_call1(a, s->fn_air_vm);
  evm_call0(a, s->fn_ec_batch);
  evm_op(a, EOP_JUMP);
}

void emit_evm_stark_air(EvmAsm *a, const EvmStark *s) {
  S9ProgOff po;
  uint32_t fn_batch_inv = evm_new_label(a);
  (void)s9_pack_air_progs(NULL, &po); /* Only the program offsets are used. */
  emit_ec_helpers(a, s, fn_batch_inv);
  emit_ext_external(a, s);
  emit_ext_internal(a, s);
  emit_eval_p2_per(a, s, fn_batch_inv);
  emit_air_vm(a, s);
  emit_s9_air_dispatch(a, s, &po);
}
