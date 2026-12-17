#include "t2/evm_stark_internal.h"
#include "base/rounds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===== Read-Only S9-v2 Constant Table Packing (600 bytes) ===== */

static uint64_t fp_pow_c(uint64_t x, uint64_t n) {
  uint64_t y = 1;
  while (n) {
    if (n & 1u) y = gold_mul(y, x);
    x = gold_mul(x, x);
    n >>= 1;
  }
  return y;
}

uint32_t t2_pack_s9_ro_data(uint8_t *out) {
  static const uint64_t diag[12] = {
    GOLD_P - 2, 1, 2, GOLD_P - GOLD_P / 2, 3, 4, GOLD_P / 2, GOLD_P - 3,
    GOLD_P - 4, GOLD_P - GOLD_P / 4, GOLD_P / 4, GOLD_P - GOLD_P / 8
  };
  static const uint8_t r_abs_b[8] = {2, 5, 9, 12, 16, 19, 23, 26};
  static const uint8_t ext32_b[8] = {1, 2, 3, 4, 27, 28, 29, 30};
  static const uint8_t ext64_b[8] = {29, 30, 31, 32, 55, 56, 57, 58};
  static const uint16_t ex_pipe_r[6] = {
    6u * 64u + 58u, 8u * 64u + 15u, 8u * 64u + 16u,
    9u * 64u + 58u, 10u * 64u + 58u, 12u * 64u + 58u
  };
  S9ProgOff off;
  uint32_t prog_len;
  unsigned i;

  if (out) {
    memset(out, 0, 164u);
    gold_encode(out + 24u, GOLD_P);
    for (i = 0; i < 12u; ++i) gold_encode(out + 32u + 8u * i, diag[i]);
    memcpy(out + 128u, r_abs_b, 8u);
    memcpy(out + 136u, ext32_b, 8u);
    memcpy(out + 144u, ext64_b, 8u);
    for (i = 0; i < 6u; ++i) {
      out[152u + 2u * i] = (uint8_t)(ex_pipe_r[i] >> 8);
      out[152u + 2u * i + 1u] = (uint8_t)(ex_pipe_r[i] & 0xffu);
    }
  }
  prog_len = s9_pack_air_progs(out ? out + 164u : NULL, &off);
  return 164u + prog_len;
}

/* ===== Goldilocks & Cubic Extension E = F_p[u]/(u^3 - 7) Subroutines ===== */

/* [ret, base, exp] -> [base^exp mod GOLD_P] */
static void emit_fp_pow(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a);
  uint32_t skip = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, s->fn_fp_pow);
  /* [ret, base, exp] -> [ret, y=1, base, exp] */
  evm_push_u32(a, 1u);
  evm_swap(a, 2);
  evm_swap(a, 1);

  evm_bind(a, loop);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_dup(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, skip);
  /* y = mulmod(y, base, P) */
  s9_push_p(a);
  evm_dup(a, 3);
  evm_dup(a, 5);
  evm_op(a, EOP_MULMOD);
  evm_swap(a, 3);
  evm_op(a, EOP_POP);

  evm_bind(a, skip);
  /* exp >>= 1 */
  evm_push_u32(a, 1u); evm_op(a, EOP_SHR);
  /* base = mulmod(base, base, P) */
  s9_push_p(a);
  evm_dup(a, 3);
  evm_dup(a, 1);
  evm_op(a, EOP_MULMOD);
  evm_swap(a, 2);
  evm_op(a, EOP_POP);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_POP);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, src] -> [] : copy 96-byte Ext */
static void emit_ext_copy(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_ext_copy);
  /* [ret, dst, src] -> MCOPY(dst, src, 96): stack needs [size, src, dst] */
  evm_push_u32(a, 96u);
  evm_swap(a, 2); /* [ret, 96, src, dst] */
  evm_op(a, EOP_MCOPY);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, a, b] -> [] : Ext addition (stack-hoisted; safe when dst aliases a or b) */
static void emit_ext_add(EvmAsm *a, const EvmStark *s) {
  unsigned i;
  evm_bind(a, s->fn_ext_add);
  s9_push_p(a); /* [ret, dst, a, b, P] */
  for (i = 0; i < 3u; ++i) {
    evm_dup(a, 1);
    evm_dup(a, 4); if (i) { evm_push_u32(a, 32u * i); evm_op(a, EOP_ADD); } evm_op(a, EOP_MLOAD);
    evm_dup(a, 4); if (i) { evm_push_u32(a, 32u * i); evm_op(a, EOP_ADD); } evm_op(a, EOP_MLOAD);
    evm_op(a, EOP_ADDMOD);
    evm_dup(a, 5); if (i) { evm_push_u32(a, 32u * i); evm_op(a, EOP_ADD); } evm_op(a, EOP_MSTORE);
  }
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, a, b] -> [] : Ext subtraction (looped; safe when dst aliases a or b) */
static void emit_ext_sub(EvmAsm *a, const EvmStark *s) {
  uint32_t lp = evm_new_label(a), dn = evm_new_label(a);
  evm_bind(a, s->fn_ext_sub);
  evm_push_u32(a, 0); /* [ret, dst, a, b, off] */
  evm_bind(a, lp);
  evm_push_u32(a, 96u); evm_dup(a, 2); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, dn);
  evm_dup(a, 3); evm_dup(a, 2); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 3); evm_dup(a, 3); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  s9_gold_sub(a);
  evm_dup(a, 5); evm_dup(a, 3); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_jump(a, lp);
  evm_bind(a, dn);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, a, scalar_f] -> [] : Ext scalar multiply (stack-hoisted; safe when dst == a) */
static void emit_ext_scale(EvmAsm *a, const EvmStark *s) {
  unsigned i;
  evm_bind(a, s->fn_ext_scale);
  s9_push_p(a); /* [ret, dst, a, f, P] */
  for (i = 0; i < 3u; ++i) {
    evm_dup(a, 1);
    evm_dup(a, 4); if (i) { evm_push_u32(a, 32u * i); evm_op(a, EOP_ADD); } evm_op(a, EOP_MLOAD);
    evm_dup(a, 4);
    evm_op(a, EOP_MULMOD);
    evm_dup(a, 5); if (i) { evm_push_u32(a, 32u * i); evm_op(a, EOP_ADD); } evm_op(a, EOP_MSTORE);
  }
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, a, b] -> [] : Ext multiply in F_p[u]/(u^3 - 7).
   Uses 256-bit unreduced sums (< 15 * 2^128 << 2^256) with 3 MODs total. */
static void emit_ext_mul(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_ext_mul);
  evm_mstore_at(a, S_SCR(2)); /* b */
  evm_mstore_at(a, S_SCR(1)); /* a */
  evm_mstore_at(a, S_SCR(0)); /* dst */

  /* Hoist P onto stack once for all 3 MODs. */
  s9_push_p(a); /* [ret, P] */
  /* r0 = (a0*b0 + 7*(a1*b2 + a2*b1)) % P */
  evm_dup(a, 1);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_push_u32(a, 7u); evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(1)); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_op(a, EOP_MOD);

  /* r1 = (a0*b1 + a1*b0 + 7*a2*b2) % P */
  evm_dup(a, 2);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_push_u32(a, 7u); evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(1)); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_op(a, EOP_MOD);

  /* r2 = (a0*b2 + a1*b1 + a2*b0) % P */
  evm_dup(a, 3);
  evm_mload_at(a, S_SCR(1)); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(1)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(2)); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_op(a, EOP_MOD);

  evm_mload_at(a, S_SCR(0));
  evm_swap(a, 1); evm_dup(a, 2); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_swap(a, 1); evm_dup(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_op(a, EOP_MSTORE);
  evm_op(a, EOP_POP); /* drop P */
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, x] -> [] : Ext inverse in F_p[u]/(u^3 - 7) (safe if dst == x). */
static void emit_ext_inv(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_ext_inv);
  s9_push_p(a); evm_swap(a, 1); /* [ret, dst, P, x] */
  evm_dup(a, 1); evm_op(a, EOP_MLOAD); evm_swap(a, 1);
  evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_swap(a, 1);
  evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  /* [ret, dst, P, a, b, c] */
  /* y0 = (a*a % P + P - (7*b*c % P)) % P -> T1[0] */
  evm_dup(a, 4); evm_dup(a, 4); evm_dup(a, 1); evm_op(a, EOP_MULMOD);
  evm_dup(a, 5); evm_dup(a, 3); evm_dup(a, 5); evm_op(a, EOP_MUL);
  evm_push_u32(a, 7u); evm_op(a, EOP_MUL); evm_op(a, EOP_MOD);
  evm_dup(a, 6); evm_op(a, EOP_SUB); evm_op(a, EOP_ADD);
  evm_dup(a, 5); evm_swap(a, 1); evm_op(a, EOP_MOD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_T1);
  /* y1 = ((7*c*c % P) + P - (a*b % P)) % P -> T1[1] */
  evm_dup(a, 5); evm_dup(a, 3); evm_dup(a, 1); evm_op(a, EOP_MUL);
  evm_push_u32(a, 7u); evm_op(a, EOP_MUL); evm_op(a, EOP_MOD);
  evm_dup(a, 6); evm_dup(a, 6); evm_dup(a, 6); evm_op(a, EOP_MULMOD);
  evm_dup(a, 7); evm_op(a, EOP_SUB); evm_op(a, EOP_ADD);
  evm_dup(a, 6); evm_swap(a, 1); evm_op(a, EOP_MOD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_T1 + 32u);
  /* y2 = ((b*b % P) + P - (a*c % P)) % P -> T1[2] */
  evm_dup(a, 6); evm_dup(a, 5); evm_dup(a, 1); evm_op(a, EOP_MULMOD);
  evm_dup(a, 7); evm_dup(a, 7); evm_dup(a, 6); evm_op(a, EOP_MULMOD);
  evm_dup(a, 8); evm_op(a, EOP_SUB); evm_op(a, EOP_ADD);
  evm_dup(a, 7); evm_swap(a, 1); evm_op(a, EOP_MOD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_T1 + 64u);
  /* norm = (a*y0 + 7*(b*y2 + c*y1)) % P */
  evm_dup(a, 5); evm_op(a, EOP_MUL);
  evm_swap(a, 1); evm_dup(a, 4); evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD); evm_push_u32(a, 7u); evm_op(a, EOP_MUL);
  evm_swap(a, 1); evm_dup(a, 5); evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_dup(a, 5); evm_swap(a, 1); evm_op(a, EOP_MOD);
  evm_swap(a, 4); evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  /* inv_n = fp_pow(norm, GOLD_P - 2); tail-jump scale(dst, T1, inv_n) */
  evm_push_u64(a, GOLD_P - 2u);
  evm_call2(a, s->fn_fp_pow);
  evm_push_u32(a, EM_S9_T1);
  evm_swap(a, 1);
  evm_jump(a, s->fn_ext_scale);
}

/* [ret, dst, base, exp] -> [] : Ext power base^exp (uses T0, T1, S_SCR(3)) */
static void emit_ext_pow_u(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a);
  uint32_t skip = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, s->fn_ext_pow_u);
  evm_mstore_at(a, S_SCR(3));
  evm_push_u32(a, EM_S9_T0); evm_swap(a, 1); evm_call2(a, s->fn_ext_copy);
  evm_push_u32(a, 1u); s9_set_scalar_at(a, EM_S9_T1);

  evm_bind(a, loop);
  evm_mload_at(a, S_SCR(3)); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, S_SCR(3)); evm_push_u32(a, 1u); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, skip);
  evm_push_u32(a, EM_S9_T1); evm_push_u32(a, EM_S9_T1); evm_push_u32(a, EM_S9_T0);
  evm_call3(a, s->fn_ext_mul);

  evm_bind(a, skip);
  evm_mload_at(a, S_SCR(3)); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_mstore_at(a, S_SCR(3));
  evm_mload_at(a, S_SCR(3)); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0);
  evm_call3(a, s->fn_ext_mul);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_push_u32(a, EM_S9_T1);
  evm_jump(a, s->fn_ext_copy);
}

/* [ret, dst, x] -> [] : dst = x^7 in Ext (safe if dst == x) */
static void emit_ext_pow7(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_ext_pow7);
  evm_mstore_at(a, S_SCR(3));
  evm_push_u32(a, EM_S9_T0); evm_mload_at(a, S_SCR(3)); evm_dup(a, 1); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T1); evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T1); evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(3)); evm_push_u32(a, EM_S9_T0);
  evm_jump(a, s->fn_ext_mul);
}

/* ===== Keccak-256 Framed Transcript & Depth-4 Merkle Caps ===== */

/* [ret, dom_lay, idx, len] -> [hash32]
   Payload of length LEN must already reside at EM_S9_HBUF + 20.
   Writes 20-byte header right-aligned at EM_S9_HBUF - 12 (zero payload clobber). */
static void emit_s9_hash(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_s9_hash);
  evm_dup(a, 1);
  evm_swap(a, 2);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_swap(a, 2);
  evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_swap(a, 2);
  evm_swap(a, 1);
  evm_swap(a, 2);
  evm_op(a, EOP_OR);
  evm_push_u32(a, 0x53390201u);
  evm_push_u32(a, 128u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_S9_HBUF - 12u);
  evm_push_u32(a, 20u); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_HBUF);
  evm_op(a, EOP_KECCAK256);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, lay_idx, left32, right32] -> [hash32] */
static void emit_s9_node(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_s9_node);
  evm_mstore_at(a, EM_S9_HBUF + 52u);
  evm_mstore_at(a, EM_S9_HBUF + 20u);
  evm_dup(a, 1);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHR);
  evm_push_u64(a, (uint64_t)H_NODE << 32); evm_op(a, EOP_OR);
  evm_swap(a, 1);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND);
  evm_push_u32(a, 64u);
  evm_call3(a, s->fn_s9_hash);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, layer, cap_ptr] -> [root32] (uses S_SCR(4..6)) */
static void emit_s9_cap_root(EvmAsm *a, const EvmStark *s) {
  uint32_t wloop = evm_new_label(a);
  uint32_t iloop = evm_new_label(a);
  uint32_t inext = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, s->fn_s9_cap_root);
  evm_push_u32(a, 512u); evm_swap(a, 1); evm_push_u32(a, EM_S9_CAP_LVL); evm_op(a, EOP_MCOPY);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, 8u); evm_mstore_at(a, S_SCR(5));

  evm_bind(a, wloop);
  evm_mload_at(a, S_SCR(5)); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_push_u32(a, 0); /* [ret, i] */

  evm_bind(a, iloop);
  evm_mload_at(a, S_SCR(5)); evm_dup(a, 2); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, inext);
  evm_mload_at(a, S_SCR(4));
  evm_mload_at(a, S_SCR(5)); evm_dup(a, 3); evm_op(a, EOP_ADD);
  evm_op(a, EOP_OR);
  evm_dup(a, 2); evm_push_u32(a, 6u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_CAP_LVL); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_op(a, EOP_MLOAD);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, s->fn_s9_node);
  evm_dup(a, 2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_CAP_LVL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, iloop);

  evm_bind(a, inext);
  evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(5)); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_mstore_at(a, S_SCR(5));
  evm_jump(a, wloop);

  evm_bind(a, done);
  evm_mload_at(a, EM_S9_CAP_LVL);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, round_zflag, base, dst_ext] -> [0 or 1] (uses S_SCR(4..7)) */
static void emit_s9_draw(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a);
  uint32_t next = evm_new_label(a);
  uint32_t ok = evm_new_label(a);
  uint32_t fail = evm_new_label(a);

  evm_bind(a, s->fn_s9_draw);
  evm_mstore_at(a, S_SCR(6));
  evm_mstore_at(a, S_SCR(5));
  evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(7));

  evm_bind(a, loop);
  evm_push_u32(a, 64u); evm_mload_at(a, S_SCR(7)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_mload_at(a, EM_S9_CHAN); evm_mstore_at(a, EM_S9_HBUF + 20u);
  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 1u); evm_op(a, EOP_SHR);
  evm_push_u64(a, (uint64_t)H_FRI << 32); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(5)); evm_mload_at(a, S_SCR(7)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u);
  evm_call3(a, s->fn_s9_hash);

  evm_mload_at(a, S_SCR(6));
  evm_call2(a, s->fn_s9_unpack_ext);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, next);

  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 1u); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_mload_at(a, S_SCR(6)); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ISZERO); evm_jumpi(a, next);
  evm_mload_at(a, S_SCR(6)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(6)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_OR); evm_op(a, EOP_ISZERO); evm_jumpi(a, next);

  evm_bind(a, ok);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, next);
  evm_mload_at(a, S_SCR(7)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(7));
  evm_jump(a, loop);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, round, len] -> [0 or 1] : payload already at EM_S9_HBUF + 20. (Uses S_SCR(8)) */
static void emit_s9_absorb(EvmAsm *a, const EvmStark *s) {
  uint32_t r1 = evm_new_label(a), r2 = evm_new_label(a), r3 = evm_new_label(a);
  uint32_t rfri = evm_new_label(a), ok = evm_new_label(a), fail = evm_new_label(a);

  evm_bind(a, s->fn_s9_absorb);
  evm_swap(a, 1); evm_dup(a, 1); evm_mstore_at(a, S_SCR(8));
  evm_push_u64(a, (uint64_t)H_TRACE << 32); evm_op(a, EOP_OR);
  evm_swap(a, 1);
  evm_push_u32(a, 0); evm_swap(a, 1);
  evm_call3(a, s->fn_s9_hash);
  evm_mstore_at(a, EM_S9_HBUF + 52u);
  evm_mload_at(a, EM_S9_CHAN); evm_mstore_at(a, EM_S9_HBUF + 20u);
  evm_mload_at(a, S_SCR(8)); evm_push_u64(a, (uint64_t)H_CHANNEL << 32); evm_op(a, EOP_OR);
  evm_push_u32(a, 1u); evm_push_u32(a, 64u);
  evm_call3(a, s->fn_s9_hash);
  evm_mstore_at(a, EM_S9_CHAN);

  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_EQ); evm_jumpi(a, r1);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 2u); evm_op(a, EOP_EQ); evm_jumpi(a, r2);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 3u); evm_op(a, EOP_EQ); evm_jumpi(a, r3);
  evm_push_u32(a, 4u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT); evm_jumpi(a, ok);
  evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_LT); evm_jumpi(a, rfri);
  evm_jump(a, ok);

  evm_bind(a, r1);
  evm_push_u32(a, 2u); evm_push_u32(a, 0); evm_push_u32(a, EM_S9_ALPHA);
  evm_jump(a, s->fn_s9_draw);

  evm_bind(a, r2);
  evm_push_u32(a, 5u); evm_push_u32(a, 0); evm_push_u32(a, EM_S9_Z);
  evm_call3(a, s->fn_s9_draw);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, EM_S9_GZ); evm_push_u32(a, EM_S9_Z); evm_mload_at(a, EM_S9_P_G);
  evm_call3(a, s->fn_ext_scale);
  evm_jump(a, ok);

  evm_bind(a, r3);
  evm_push_u32(a, 6u); evm_push_u32(a, 0); evm_push_u32(a, EM_S9_RHO);
  evm_call3(a, s->fn_s9_draw);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, 6u); evm_push_u32(a, 64u); evm_push_u32(a, EM_S9_BETA);
  evm_jump(a, s->fn_s9_draw);

  evm_bind(a, rfri);
  evm_mload_at(a, S_SCR(8)); evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 0);
  evm_push_u32(a, 4u); evm_mload_at(a, S_SCR(8)); evm_op(a, EOP_SUB);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_FOLD); evm_op(a, EOP_ADD);
  evm_jump(a, s->fn_s9_draw);

  evm_bind(a, ok);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : draw 56 distinct indices into EM_S9_QIDX[0..55] (uses S_SCR(4..7)). */
static void emit_s9_indices(EvmAsm *a, const EvmStark *s) {
  uint32_t outer = evm_new_label(a), inner = evm_new_label(a);
  uint32_t dloop = evm_new_label(a), add_idx = evm_new_label(a);
  uint32_t next_lane = evm_new_label(a), done = evm_new_label(a), fail = evm_new_label(a);

  evm_bind(a, s->fn_s9_indices);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(5));

  evm_bind(a, outer);
  evm_push_u32(a, S9_QUERIES); evm_mload_at(a, S_SCR(4)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_push_u32(a, 64u); evm_mload_at(a, S_SCR(5)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_S9_CHAN); evm_mstore_at(a, EM_S9_HBUF + 20u);
  evm_push_u64(a, ((uint64_t)H_FRI << 32) | 9u);
  evm_mload_at(a, S_SCR(5));
  evm_push_u32(a, 32u);
  evm_call3(a, s->fn_s9_hash);
  evm_mstore_at(a, S_SCR(6));
  evm_mload_at(a, S_SCR(5)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(5));
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(7));

  evm_bind(a, inner);
  evm_push_u32(a, 16u); evm_mload_at(a, S_SCR(7)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, outer);
  evm_push_u32(a, S9_QUERIES); evm_mload_at(a, S_SCR(4)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, S_SCR(6));
  evm_mload_at(a, S_SCR(7)); evm_push_u32(a, 4u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 240u); evm_op(a, EOP_SUB);
  evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_S9_P_N); evm_op(a, EOP_SUB);
  evm_op(a, EOP_AND);
  evm_push_u32(a, 0);
  evm_bind(a, dloop);
  evm_mload_at(a, S_SCR(4)); evm_dup(a, 2); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, add_idx);
  evm_dup(a, 1); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_QIDX); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 3); evm_op(a, EOP_EQ); evm_jumpi(a, next_lane);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, dloop);

  evm_bind(a, add_idx);
  evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_QIDX); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, 0); evm_push_u32(a, 0);

  evm_bind(a, next_lane);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_mload_at(a, S_SCR(7)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(7));
  evm_jump(a, inner);

  evm_bind(a, done);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, word256, dst_ext] -> [0 or 1] : unpack top 3 BE u64 limbs and verify all < GOLD_P. */
static void emit_s9_unpack_ext(EvmAsm *a, const EvmStark *s) {
  uint32_t fail = evm_new_label(a), l = evm_new_label(a), ok = evm_new_label(a);
  evm_bind(a, s->fn_s9_unpack_ext);
  evm_mstore_at(a, S_SCR(0)); /* dst_ext */
  /* stack: [ret, w] */
  evm_push_u32(a, 0); /* [ret, w, off=0] */
  evm_bind(a, l);
  evm_dup(a, 1); evm_push_u32(a, 96u); evm_op(a, EOP_EQ); evm_jumpi(a, ok);
  evm_dup(a, 2); evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_dup(a, 3); evm_mload_at(a, S_SCR(0)); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  s9_push_p(a); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_swap(a, 1); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_swap(a, 1);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_jump(a, l);
  evm_bind(a, ok);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, cd_off, dst_ext] -> [0 or 1] : canonical 24B Ext load from calldata (tail-jumps to unpack) */
static void emit_s9_read_ext_cd(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_s9_read_ext_cd);
  evm_swap(a, 1); evm_op(a, EOP_CALLDATALOAD); evm_swap(a, 1);
  evm_jump(a, s->fn_s9_unpack_ext);
}

/* [ret, dst_base, cnt] -> [0 or 1] : read CNT canonical 24B Exts from EM_S9_CD_CUR (advances CD_CUR). Uses S_SCR(13..14). */
static void emit_s9_read_ext_arr(EvmAsm *a, const EvmStark *s) {
  uint32_t l = evm_new_label(a), ok = evm_new_label(a), fail = evm_new_label(a);
  evm_bind(a, s->fn_s9_read_ext_arr);
  evm_mstore_at(a, S_SCR(14)); /* cnt */
  evm_mstore_at(a, S_SCR(13)); /* dst */
  evm_bind(a, l);
  evm_mload_at(a, S_SCR(14)); evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_mload_at(a, EM_S9_CD_CUR); evm_mload_at(a, S_SCR(13));
  evm_call2(a, s->fn_s9_read_ext_cd);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_S9_CD_CUR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(13)); evm_push_u32(a, 96u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(13));
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(14)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(14));
  evm_jump(a, l);
  evm_bind(a, ok);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, dst_ext, src_base, cnt] -> [] : dst = sum_{i=0..cnt-1} src[i] * RHO^(cnt-1-i). Uses S_SCR(9..11). */
static void emit_s9_horner(EvmAsm *a, const EvmStark *s) {
  uint32_t l = evm_new_label(a), d = evm_new_label(a);
  evm_bind(a, s->fn_s9_horner);
  evm_mstore_at(a, S_SCR(11)); /* cnt */
  evm_mstore_at(a, S_SCR(10)); /* src */
  evm_mstore_at(a, S_SCR(9));  /* dst */
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 0); s9_set_scalar_dyn(a);
  evm_bind(a, l);
  evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_ISZERO); evm_jumpi(a, d);
  evm_mload_at(a, S_SCR(9)); evm_dup(a, 1); evm_push_u32(a, EM_S9_RHO); evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(9)); evm_dup(a, 1); evm_mload_at(a, S_SCR(10)); evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 96u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(10));
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(11));
  evm_jump(a, l);
  evm_bind(a, d);
  evm_op(a, EOP_JUMP);
}

/* [ret, lay_leaves, idx_llen, cd_off] -> [0 or 1] : stream leaf+siblings from calldata vs cap */
static void emit_s9_auth_cap(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a), is_odd = evm_new_label(a), next = evm_new_label(a), done = evm_new_label(a);

  evm_bind(a, s->fn_s9_auth_cap);
  evm_mstore_at(a, S_SCR(7));
  evm_dup(a, 1); evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND); evm_mstore_at(a, S_SCR(6));
  evm_push_u32(a, 32u); evm_op(a, EOP_SHR); evm_mstore_at(a, S_SCR(5));
  evm_dup(a, 1); evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND);
  evm_mload_at(a, S_SCR(5)); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_SHR); evm_mstore_at(a, S_SCR(4));
  evm_mload_at(a, S_SCR(6)); evm_mload_at(a, S_SCR(7)); evm_push_u32(a, EM_S9_HBUF + 20u);
  evm_op(a, EOP_CALLDATACOPY);
  evm_mload_at(a, S_SCR(7)); evm_mload_at(a, S_SCR(6)); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(7));
  evm_mload_at(a, S_SCR(4)); evm_push_u64(a, (uint64_t)H_LEAF << 32); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(5)); evm_mload_at(a, S_SCR(6));
  evm_call3(a, s->fn_s9_hash);

  evm_bind(a, loop);
  evm_push_u32(a, 2u * S9_CAP_NODES); evm_dup(a, 3); evm_op(a, EOP_LT);
  evm_jumpi(a, done);
  evm_mload_at(a, S_SCR(7)); evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(7));
  evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 32u); evm_op(a, EOP_SHL);
  evm_dup(a, 4); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_op(a, EOP_OR);
  evm_dup(a, 4); evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_jumpi(a, is_odd);
  evm_swap(a, 2);
  evm_swap(a, 1);
  evm_call3(a, s->fn_s9_node);
  evm_jump(a, next);

  evm_bind(a, is_odd);
  evm_swap(a, 2);
  evm_call3(a, s->fn_s9_node);

  evm_bind(a, next);
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_swap(a, 1);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_swap(a, 1);
  evm_push_u32(a, S9_CAP_NODES); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_mload_at(a, S_SCR(4)); evm_push_u32(a, 9u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_CAPS); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst, lo_ptr, hi_ptr] -> [] with inv_x in S_SCR(4), chal_ptr in S_SCR(5). Uses T0, T1. */
static void emit_s9_fold_pair(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_s9_fold_pair);
  evm_mstore_at(a, S_SCR(7));
  evm_mstore_at(a, S_SCR(6));
  evm_push_u32(a, EM_S9_T0); evm_mload_at(a, S_SCR(6)); evm_mload_at(a, S_SCR(7));
  evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0); evm_mload_at(a, S_SCR(4));
  evm_call3(a, s->fn_ext_scale);
  evm_push_u32(a, EM_S9_T1); evm_mload_at(a, S_SCR(5)); evm_push_u32(a, EM_S9_T0);
  evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T0); evm_mload_at(a, S_SCR(6)); evm_mload_at(a, S_SCR(7));
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T0); evm_push_u32(a, EM_S9_T1);
  evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_T0);
  evm_push_u64(a, GOLD_P / 2u + 1u);
  evm_call3(a, s->fn_ext_scale);
  evm_op(a, EOP_JUMP);
}

/* [ret, x, chal_ptr, dst] -> [] : folds EM_S9_V4[0..3] into dst with ONE inv(x). Uses T2..T4, S_SCR(4..7). */
static void emit_s9_fold4(EvmAsm *a, const EvmStark *s) {
  uint64_t im = fp_pow_c(7u, (GOLD_P - 1u) / 4u);
  evm_bind(a, s->fn_s9_fold4);
  evm_swap(a, 1); evm_mstore_at(a, S_SCR(5));
  evm_swap(a, 1);
  evm_push_u64(a, GOLD_P - 2u); evm_call2(a, s->fn_fp_pow); /* inv_x */
  evm_dup(a, 1); evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_V4); evm_push_u32(a, EM_S9_V4 + 192u);
  evm_call3(a, s->fn_s9_fold_pair);
  s9_push_p(a); evm_dup(a, 2); evm_push_u64(a, GOLD_P - im); evm_op(a, EOP_MULMOD);
  evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_V4 + 96u); evm_push_u32(a, EM_S9_V4 + 288u);
  evm_call3(a, s->fn_s9_fold_pair);
  evm_push_u32(a, EM_S9_T4); evm_mload_at(a, S_SCR(5)); evm_dup(a, 1);
  evm_call3(a, s->fn_ext_mul);
  s9_push_p(a); evm_swap(a, 1); evm_dup(a, 1); evm_op(a, EOP_MULMOD);
  evm_mstore_at(a, S_SCR(4));
  evm_push_u32(a, EM_S9_T4); evm_mstore_at(a, S_SCR(5));
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_s9_fold_pair);
  evm_op(a, EOP_JUMP);
}

/* [ret, dst_ext, cnt] -> [] : sum_{i=0..cnt-1} ROW[i] * RHO_POW[cnt-1-i] mod P (0 Ext muls, 1 MOD/coord). */
static void emit_s9_lincomb(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a), done = evm_new_label(a);
  evm_bind(a, s->fn_s9_lincomb);
  evm_mstore_at(a, S_SCR(5)); /* cnt */
  evm_mstore_at(a, S_SCR(6)); /* dst_ext */
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(5)); evm_op(a, EOP_SUB);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_RHO_POW); evm_op(a, EOP_ADD);
  evm_mstore_at(a, S_SCR(7));
  evm_push_u32(a, 0); evm_push_u32(a, 0); evm_push_u32(a, 0);
  evm_push_u32(a, EM_S9_ROW); evm_mload_at(a, S_SCR(7)); evm_mload_at(a, S_SCR(5));
  /* stack: [ret, s0, s1, s2, p_row, p_rp, cnt] */
  evm_bind(a, loop);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_dup(a, 3); evm_op(a, EOP_MLOAD);
  /* s0 += r * rp[0] */
  evm_dup(a, 3); evm_op(a, EOP_MLOAD); evm_dup(a, 2); evm_op(a, EOP_MUL);
  evm_dup(a, 8); evm_op(a, EOP_ADD); evm_swap(a, 7); evm_op(a, EOP_POP);
  /* s1 += r * rp[1] */
  evm_dup(a, 3); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 2); evm_op(a, EOP_MUL);
  evm_dup(a, 7); evm_op(a, EOP_ADD); evm_swap(a, 6); evm_op(a, EOP_POP);
  /* s2 += r * rp[2] (consumes r) */
  evm_dup(a, 3); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_MUL);
  evm_dup(a, 5); evm_op(a, EOP_ADD); evm_swap(a, 4); evm_op(a, EOP_POP);
  /* cnt--, p_rp -= 96, p_row += 32 */
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_swap(a, 1); evm_push_u32(a, 96u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_swap(a, 1);
  evm_swap(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_swap(a, 2);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  /* [ret, s0, s1, s2] */
  s9_push_p(a);
  evm_dup(a, 1); evm_swap(a, 2); evm_op(a, EOP_MOD);
  evm_mload_at(a, S_SCR(6)); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_dup(a, 1); evm_swap(a, 2); evm_op(a, EOP_MOD);
  evm_mload_at(a, S_SCR(6)); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_swap(a, 1); evm_op(a, EOP_MOD);
  evm_mload_at(a, S_SCR(6)); evm_op(a, EOP_MSTORE);
  evm_op(a, EOP_JUMP);
}

/* [ret, idx] -> [] : computes s9_deep(EM_S9_ROW, point(0, idx)) into EM_S9_EXP (1 Ext inv, 0 loop Ext muls!). */
static void emit_s9_deep(EvmAsm *a, const EvmStark *s) {
  evm_bind(a, s->fn_s9_deep);
  evm_mload_at(a, EM_S9_P_WN); evm_swap(a, 1); evm_call2(a, s->fn_fp_pow);
  s9_push_p(a); evm_swap(a, 1); evm_push_u32(a, 7u); evm_op(a, EOP_MULMOD);
  evm_mstore_at(a, S_SCR(4));

  evm_push_u32(a, EM_S9_T2); evm_mload_at(a, EM_S9_P_TOTAL); evm_call2(a, s->fn_s9_lincomb);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_DEEP_C1);
  evm_call3(a, s->fn_ext_sub);

  evm_push_u32(a, EM_S9_T3); evm_mload_at(a, EM_S9_P_W); evm_call2(a, s->fn_s9_lincomb);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_DEEP_C2);
  evm_call3(a, s->fn_ext_sub);

  /* Montgomery 2-batch inverse of d1 = x - z (T4) and d2 = x - gz (T5) */
  evm_mload_at(a, S_SCR(4)); s9_set_scalar_at(a, EM_S9_T4);
  evm_push_u32(a, EM_S9_T5); evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_GZ); evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_Z);  evm_call3(a, s->fn_ext_sub);
  evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_T5); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T6); evm_call2(a, s->fn_ext_inv);
  evm_push_u32(a, EM_S9_T7); evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T5); evm_call3(a, s->fn_ext_mul); /* inv1 */
  evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T6); evm_push_u32(a, EM_S9_T4); evm_call3(a, s->fn_ext_mul); /* inv2 */
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T7); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T6); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_RHO); evm_call3(a, s->fn_ext_mul);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T3); evm_call3(a, s->fn_ext_add);
  evm_mload_at(a, S_SCR(4)); s9_set_scalar_at(a, EM_S9_T4);
  evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_T4); evm_push_u32(a, EM_S9_BETA); evm_call3(a, s->fn_ext_add);
  evm_push_u32(a, EM_S9_EXP); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T4); evm_call3(a, s->fn_ext_mul);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : initialize S9Params + initial EM_S9_CHAN from EM_S9_CLAIM. */
static void emit_s9_start(EvmAsm *a, const EvmStark *s) {
  uint32_t l_iss = evm_new_label(a), l_sh = evm_new_label(a);
  uint32_t l_pr = evm_new_label(a);
  uint32_t setup = evm_new_label(a), fail = evm_new_label(a);
  /* pack: (T_log<<40)|(M_log<<32)|(W<<24)|(Q<<16)|(n_fri<<8)|last_deg */
  uint64_t pk_iss = ((uint64_t)7u << 40) | ((uint64_t)6u << 32) | ((uint64_t)31u << 24) | ((uint64_t)7u << 16) | (3u << 8) | 4u;
  uint64_t pk_sh  = ((uint64_t)8u << 40) | ((uint64_t)6u << 32) | ((uint64_t)35u << 24) | ((uint64_t)5u << 16) | (4u << 8) | 2u;
  uint64_t pk_pr  = ((uint64_t)10u << 40) | ((uint64_t)6u << 32) | ((uint64_t)41u << 24) | ((uint64_t)4u << 16) | (5u << 8) | 2u;
  uint64_t pk_ex  = ((uint64_t)8u << 40) | ((uint64_t)5u << 32) | ((uint64_t)16u << 24) | ((uint64_t)5u << 16) | (4u << 8) | 2u;

  evm_bind(a, s->fn_s9_start);
  evm_load_u32_at(a, EM_S9_CLAIM);
  evm_dup(a, 1); evm_push_u32(a, H_ISSUE); evm_op(a, EOP_EQ); evm_jumpi(a, l_iss);
  evm_dup(a, 1); evm_push_u32(a, H_SHARE); evm_op(a, EOP_EQ); evm_jumpi(a, l_sh);
  evm_dup(a, 1); evm_push_u32(a, H_PRESENT); evm_op(a, EOP_EQ); evm_jumpi(a, l_pr);
  evm_dup(a, 1); evm_push_u32(a, H_PROPOSE); evm_op(a, EOP_EQ);
  evm_dup(a, 2); evm_push_u32(a, H_RUN); evm_op(a, EOP_EQ); evm_op(a, EOP_OR);
  evm_swap(a, 1); evm_push_u32(a, H_ACTUAL); evm_op(a, EOP_EQ); evm_op(a, EOP_OR);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, 144u); evm_push_u32(a, EM_S9_CLAIM + 708u); evm_push_u32(a, EM_S9_HBUF + 20u + 168u); evm_op(a, EOP_MCOPY);
  evm_push_u64(a, pk_ex); evm_push_u32(a, 168u); evm_push_u32(a, 312u); evm_jump(a, setup);

  evm_bind(a, l_iss); evm_op(a, EOP_POP); evm_push_u64(a, pk_iss); evm_push_u32(a, 168u); evm_push_u32(a, 168u); evm_jump(a, setup);
  evm_bind(a, l_sh);  evm_op(a, EOP_POP); evm_push_u64(a, pk_sh);  evm_push_u32(a, 168u); evm_push_u32(a, 168u); evm_jump(a, setup);
  evm_bind(a, l_pr);  evm_op(a, EOP_POP); evm_push_u64(a, pk_pr);  evm_push_u32(a, 368u); evm_push_u32(a, 368u);

  evm_bind(a, setup);
  /* stack: [ret, pk, copy_len, ctx_len] */
  evm_mstore_at(a, S_SCR(5));
  evm_push_u32(a, EM_S9_CLAIM); evm_push_u32(a, EM_S9_HBUF + 20u); evm_op(a, EOP_MCOPY);
  /* Unpack last_deg, n_fri, Q, W, M_log, T_log directly from [ret, pk]. */
  evm_dup(a, 1); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND); evm_mstore_at(a, EM_S9_P_LASTDEG);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND); evm_mstore_at(a, EM_S9_P_NFRI);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_P_Q);
  evm_push_u32(a, 3u); evm_op(a, EOP_MUL); evm_push_u32(a, 3u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_S9_P_QCOLS);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_P_W);
  evm_mload_at(a, EM_S9_P_QCOLS); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_P_TOTAL);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SHL); evm_mstore_at(a, EM_S9_P_M);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR); /* [ret, T_log] */
  evm_dup(a, 1); evm_push_u32(a, 5u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_P_LOGN);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SHL); evm_dup(a, 1); evm_mstore_at(a, EM_S9_P_T); /* [T] */
  evm_dup(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_SHL); evm_dup(a, 1); evm_mstore_at(a, EM_S9_P_D); /* [T, D] */
  evm_push_u32(a, 64u); evm_swap(a, 1); evm_op(a, EOP_SUB); evm_mstore_at(a, EM_S9_P_S); /* [T] */
  evm_mload_at(a, EM_S9_P_M); evm_dup(a, 2); evm_op(a, EOP_DIV); evm_mstore_at(a, EM_S9_P_P); /* [T] */
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_mstore_at(a, EM_S9_P_N); /* [] */
  /* g = fp_pow(7, (P-1)/T), wN = fp_pow(7, (P-1)/N) */
  evm_push_u32(a, 7u); evm_mload_at(a, EM_S9_P_T); evm_push_u64(a, GOLD_P - 1u); evm_op(a, EOP_DIV);
  evm_call2(a, s->fn_fp_pow); evm_mstore_at(a, EM_S9_P_G);
  evm_push_u32(a, 7u); evm_mload_at(a, EM_S9_P_N); evm_push_u64(a, GOLD_P - 1u); evm_op(a, EOP_DIV);
  evm_call2(a, s->fn_fp_pow); evm_mstore_at(a, EM_S9_P_WN);
  /* qstart = 37 + (2 + n_fri)*512 + (total + W + last_deg + 1)*24 */
  evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 2u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 9u); evm_op(a, EOP_SHL); evm_push_u32(a, 37u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_TOTAL); evm_mload_at(a, EM_S9_P_W); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_LASTDEG); evm_op(a, EOP_ADD); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 24u); evm_op(a, EOP_MUL); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_S9_P_QSTART);
  /* stride = 2 + total*8 + (2*(logN-4) + n_fri*(logN - 5 - n_fri))*32 + n_fri*96 */
  evm_mload_at(a, EM_S9_P_TOTAL); evm_push_u32(a, 3u); evm_op(a, EOP_SHL); evm_push_u32(a, 2u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_op(a, EOP_ADD);
  evm_push_u32(a, 4u); evm_mload_at(a, EM_S9_P_LOGN); evm_op(a, EOP_SUB); evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 5u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_LOGN); evm_op(a, EOP_SUB); evm_mload_at(a, EM_S9_P_NFRI); evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_P_STRIDE);
  evm_push_u32(a, S9_QUERIES); evm_op(a, EOP_MUL);
  evm_mload_at(a, EM_S9_P_QSTART); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_P_PSIZE);

  evm_push_u64(a, (uint64_t)H_CHANNEL << 32);
  evm_push_u32(a, 0);
  evm_mload_at(a, S_SCR(5));
  evm_call3(a, s->fn_s9_hash);
  evm_mstore_at(a, EM_S9_CHAN);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, start_layer, count, round_base] -> [0 or 1] : copy caps from CD_CUR, hash cap_root, absorb. */
static void emit_s9_cap_absorb(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a), ok = evm_new_label(a), fail = evm_new_label(a);
  evm_bind(a, s->fn_s9_cap_absorb);
  evm_mstore_at(a, S_SCR(11)); /* round_base */
  evm_mstore_at(a, S_SCR(10)); /* count */
  evm_mstore_at(a, S_SCR(9));  /* cur_layer */
  evm_bind(a, loop);
  evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_push_u32(a, 512u); evm_mload_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 9u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_CAPS); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATACOPY);
  evm_mload_at(a, EM_S9_CD_CUR); evm_push_u32(a, 512u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(9));
  evm_dup(a, 1); evm_push_u32(a, 9u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_S9_CAPS); evm_op(a, EOP_ADD);
  evm_call2(a, s->fn_s9_cap_root);
  evm_mstore_at(a, EM_S9_HBUF + 20u);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 32u); evm_call2(a, s->fn_s9_absorb);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(11));
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(10));
  evm_jump(a, loop);
  evm_bind(a, ok);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, layer, ncols, row_off] -> [0=OK, 1=BAD_IN, 2=BAD_PF] with idx in S_SCR(10). */
static void emit_s9_parse_layer(EvmAsm *a, const EvmStark *s) {
  uint32_t loop = evm_new_label(a), done = evm_new_label(a);
  uint32_t bin = evm_new_label(a), bpf = evm_new_label(a);
  evm_bind(a, s->fn_s9_parse_layer);
  evm_mstore_at(a, S_SCR(14)); /* row_off */
  evm_mstore_at(a, S_SCR(13)); /* ncols */
  evm_mstore_at(a, S_SCR(12)); /* layer */
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(11));
  evm_bind(a, loop);
  evm_mload_at(a, S_SCR(13)); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, EM_S9_CD_CUR); evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 3u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_ADD); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
  evm_dup(a, 1);
  evm_mload_at(a, S_SCR(14)); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_S9_ROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  s9_push_p(a); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, bin);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(11));
  evm_jump(a, loop);
  evm_bind(a, done);
  evm_mload_at(a, S_SCR(12)); evm_push_u32(a, 32u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_S9_P_N); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(10)); evm_push_u32(a, 32u); evm_op(a, EOP_SHL);
  evm_mload_at(a, S_SCR(13)); evm_push_u32(a, 3u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_S9_CD_CUR);
  evm_call3(a, s->fn_s9_auth_cap);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bpf);
  evm_mload_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(13)); evm_push_u32(a, 3u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_push_u32(a, S9_CAP_DEPTH); evm_mload_at(a, EM_S9_P_LOGN); evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_S9_CD_CUR);
  evm_push_u32(a, REPLY_OK); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, bin); evm_push_u32(a, BAD_INPUT); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, bpf); evm_push_u32(a, BAD_PROOF); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, proof_cd_off, proof_len] -> [ReplyCode] (0=OK, 1=BAD_INPUT, 2=BAD_PROOF).
   Caller must populate EM_S9_CLAIM before calling. */
static void emit_s9_verify(EvmAsm *a, const EvmStark *s) {
  uint32_t fn_ext_eq = evm_new_label(a), fn_fri_x = evm_new_label(a), fn_abs_cd = evm_new_label(a);
  uint32_t bad_in = evm_new_label(a), bad_pf = evm_new_label(a), ret_rc = evm_new_label(a);
  uint32_t rhs_loop = evm_new_label(a), rhs_done = evm_new_label(a);
  uint32_t rp_loop = evm_new_label(a), rp_done = evm_new_label(a);
  uint32_t idx_loop = evm_new_label(a), idx_dup = evm_new_label(a), idx_next = evm_new_label(a), idx_done = evm_new_label(a);
  uint32_t q_loop = evm_new_label(a), q_done = evm_new_label(a);
  uint32_t qf_loop = evm_new_label(a), qf_done = evm_new_label(a);
  uint32_t eval_loop = evm_new_label(a), eval_done = evm_new_label(a);

  evm_jump(a, s->fn_s9_verify);

  /* fn_ext_eq: [ret, p, q] -> [0 or 1] */
  evm_bind(a, fn_ext_eq);
  evm_dup(a, 2); evm_op(a, EOP_MLOAD); evm_dup(a, 2); evm_op(a, EOP_MLOAD); evm_op(a, EOP_EQ);
  evm_dup(a, 3); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 3); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_AND);
  evm_swap(a, 2); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_swap(a, 1); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_AND);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);

  /* fn_fri_x: [ret, idx, f] -> [((wN^idx * 7) % P)^(1 << (2*f))] */
  evm_bind(a, fn_fri_x);
  evm_swap(a, 1); evm_mload_at(a, EM_S9_P_WN); evm_swap(a, 1); evm_call2(a, s->fn_fp_pow);
  s9_push_p(a); evm_swap(a, 1); evm_push_u32(a, 7u); evm_op(a, EOP_MULMOD);
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SHL);
  evm_jump(a, s->fn_fp_pow);

  /* fn_abs_cd: [ret, round, ext_cnt] -> [0 or 1] : copy ext_cnt*24B from S_SCR(10) -> HBUF+20, absorb(round). */
  evm_bind(a, fn_abs_cd);
  evm_push_u32(a, 24u); evm_op(a, EOP_MUL);
  evm_dup(a, 1); evm_mload_at(a, S_SCR(10)); evm_push_u32(a, EM_S9_HBUF + 20u);
  evm_op(a, EOP_CALLDATACOPY);
  evm_jump(a, s->fn_s9_absorb);

  evm_bind(a, s->fn_s9_verify);
  evm_mstore_at(a, EM_S9_CD_LEN);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_CD_BASE);
  evm_mstore_at(a, EM_S9_CD_CUR);

  evm_call0(a, s->fn_s9_start);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  evm_mload_at(a, EM_S9_CD_LEN); evm_mload_at(a, EM_S9_P_PSIZE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  evm_mload_at(a, EM_S9_CD_BASE); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 216u); evm_op(a, EOP_SHR);
  evm_push_u64(a, ((uint64_t)S9_VERSION << 32) | ((uint64_t)S9_SUITE << 24) | ((uint64_t)S9_HASH_KECCAK256 << 16));
  evm_load_u32_at(a, EM_S9_CLAIM); evm_push_u32(a, 8u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_S9_P_LOGN); evm_op(a, EOP_OR);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  evm_mload_at(a, EM_S9_CD_BASE); evm_push_u32(a, 5u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, EM_S9_CHAN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_S9_CD_BASE); evm_push_u32(a, 37u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);

  /* Trace & quotient depth-4 caps (layers 0, 1; rounds 1, 2) */
  evm_push_u32(a, 0); evm_push_u32(a, 2u); evm_push_u32(a, 1u);
  evm_call3(a, s->fn_s9_cap_absorb);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_mload_at(a, EM_S9_CD_CUR); evm_mstore_at(a, S_SCR(10));
  evm_push_u32(a, EM_S9_OOD_CUR); evm_mload_at(a, EM_S9_P_TOTAL);
  evm_call2(a, s->fn_s9_read_ext_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_S9_OOD_NXT); evm_mload_at(a, EM_S9_P_W);
  evm_call2(a, s->fn_s9_read_ext_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  evm_mload_at(a, S_SCR(10)); evm_mstore_at(a, EM_S9_ROW);
  evm_call0(a, s->fn_s9_air_eval);
  evm_mload_at(a, EM_S9_ROW); evm_mstore_at(a, S_SCR(10));

  evm_push_u32(a, EM_S9_T3); evm_push_u32(a, EM_S9_Z); evm_mload_at(a, EM_S9_P_S);
  evm_call3(a, s->fn_ext_pow_u);
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_T2);
  evm_mload_at(a, EM_S9_P_Q); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, rhs_loop);
  evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_ISZERO); evm_jumpi(a, rhs_done);
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(9));
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T3);
  evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 3u); evm_op(a, EOP_MUL);
  evm_mload_at(a, EM_S9_P_W); evm_op(a, EOP_ADD);
  evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_OOD_CUR); evm_op(a, EOP_ADD);
  /* Combine q0 + u*q1 + u^2*q2 directly into EM_S9_T4 (stack: [ret, base, P]). */
  s9_push_p(a);
  /* T4[0] = (q0[0] + 7*(q1[2] + q2[1])) % P */
  evm_dup(a, 1);
  evm_dup(a, 3); evm_push_u32(a, 160u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 4); evm_push_u32(a, 224u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_ADD); evm_push_u32(a, 7u); evm_op(a, EOP_MUL);
  evm_dup(a, 4); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD); evm_op(a, EOP_MOD);
  evm_mstore_at(a, EM_S9_T4);
  /* T4[1] = (q0[1] + q1[0] + 7*q2[2]) % P */
  evm_dup(a, 1);
  evm_dup(a, 3); evm_push_u32(a, 256u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 7u); evm_op(a, EOP_MUL);
  evm_dup(a, 4); evm_push_u32(a, 96u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
  evm_dup(a, 4); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MOD); evm_mstore_at(a, EM_S9_T4 + 32u);
  /* T4[2] = (q0[2] + q1[1] + q2[0]) % P */
  evm_swap(a, 1); /* [ret, P, base] */
  evm_dup(a, 1); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 2); evm_push_u32(a, 128u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_push_u32(a, 192u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MOD); evm_mstore_at(a, EM_S9_T4 + 64u);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T4); evm_call3(a, s->fn_ext_add);
  evm_jump(a, rhs_loop);

  evm_bind(a, rhs_done);
  evm_push_u32(a, EM_S9_EC_SUM); evm_push_u32(a, EM_S9_T2); evm_call2(a, fn_ext_eq);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_push_u32(a, 3u);
  evm_mload_at(a, EM_S9_P_TOTAL); evm_mload_at(a, EM_S9_P_W); evm_op(a, EOP_ADD);
  evm_call2(a, fn_abs_cd);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Precompute RHO_POW[0..total-1], DEEP_C1, DEEP_C2 ONCE (reusing free post-AIR EC buffer!). */
  evm_push_u32(a, 1u); s9_set_scalar_at(a, EM_S9_RHO_POW);
  evm_push_u32(a, 1u); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, rp_loop);
  evm_mload_at(a, EM_S9_P_TOTAL); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, rp_done);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL); evm_push_u32(a, EM_S9_RHO_POW); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_push_u32(a, 96u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_push_u32(a, EM_S9_RHO); evm_call3(a, s->fn_ext_mul);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, rp_loop);

  evm_bind(a, rp_done);
  evm_push_u32(a, EM_S9_DEEP_C1); evm_push_u32(a, EM_S9_OOD_CUR); evm_mload_at(a, EM_S9_P_TOTAL);
  evm_call3(a, s->fn_s9_horner);
  evm_push_u32(a, EM_S9_DEEP_C2); evm_push_u32(a, EM_S9_OOD_NXT); evm_mload_at(a, EM_S9_P_W);
  evm_call3(a, s->fn_s9_horner);

  /* FRI layer caps (layers 2..2+n_fri-1; rounds 4..4+n_fri-1) */
  evm_push_u32(a, 2u); evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 4u);
  evm_call3(a, s->fn_s9_cap_absorb);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_mload_at(a, EM_S9_CD_CUR); evm_mstore_at(a, S_SCR(10));
  evm_push_u32(a, EM_S9_LAST); evm_mload_at(a, EM_S9_P_LASTDEG);
  evm_call2(a, s->fn_s9_read_ext_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  evm_mload_at(a, EM_S9_CD_CUR); evm_push_u32(a, EM_S9_T2);
  evm_call2(a, s->fn_s9_read_ext_cd);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_S9_T2); evm_mload_at(a, EM_S9_T2 + 32u); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_S9_T2 + 64u); evm_op(a, EOP_OR);
  evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_S9_CD_CUR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);

  evm_mload_at(a, EM_S9_P_NFRI); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_LASTDEG); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_call2(a, fn_abs_cd);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_call0(a, s->fn_s9_indices);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Validate all 56 wire query indices FIRST (in-range & distinct -> BAD_INPUT). */
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, idx_loop);
  evm_push_u32(a, S9_QUERIES); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, idx_done);
  evm_mload_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(9)); evm_mload_at(a, EM_S9_P_STRIDE); evm_op(a, EOP_MUL);
  evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 240u); evm_op(a, EOP_SHR);
  evm_mstore_at(a, S_SCR(10));
  evm_mload_at(a, EM_S9_P_N); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(11));
  evm_bind(a, idx_dup);
  evm_mload_at(a, S_SCR(9)); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, idx_next);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_ROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_EQ); evm_jumpi(a, bad_in);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(11));
  evm_jump(a, idx_dup);

  evm_bind(a, idx_next);
  evm_mload_at(a, S_SCR(10));
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_ROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, idx_loop);

  evm_bind(a, idx_done);
  /* Verify all 56 queries */
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(9));
  evm_bind(a, q_loop);
  evm_push_u32(a, S9_QUERIES); evm_mload_at(a, S_SCR(9)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, q_done);
  evm_mload_at(a, EM_S9_CD_CUR); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 240u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_mstore_at(a, S_SCR(10));
  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_S9_QIDX); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_S9_CD_CUR); evm_push_u32(a, 2u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);

  /* Layer 0 & Layer 1: parse canonical limbs -> EM_S9_ROW + auth_cap */
  evm_push_u32(a, 0); evm_mload_at(a, EM_S9_P_W); evm_push_u32(a, 0);
  evm_call3(a, s->fn_s9_parse_layer);
  evm_dup(a, 1); evm_jumpi(a, ret_rc); evm_op(a, EOP_POP);

  evm_push_u32(a, 1u); evm_mload_at(a, EM_S9_P_QCOLS); evm_mload_at(a, EM_S9_P_W);
  evm_call3(a, s->fn_s9_parse_layer);
  evm_dup(a, 1); evm_jumpi(a, ret_rc); evm_op(a, EOP_POP);

  /* DEEP evaluation -> EM_S9_EXP */
  evm_mload_at(a, S_SCR(10)); evm_call1(a, s->fn_s9_deep);

  /* Arity-4 FRI layers (f = 0 .. n_fri - 1) */
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(11));
  evm_bind(a, qf_loop);
  evm_mload_at(a, EM_S9_P_NFRI); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, qf_done);
  evm_mload_at(a, EM_S9_P_N);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 2u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SHR);
  evm_mstore_at(a, S_SCR(12));
  evm_push_u32(a, EM_S9_V4); evm_push_u32(a, 4u);
  evm_call2(a, s->fn_s9_read_ext_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, S_SCR(12)); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_MOD); evm_mstore_at(a, S_SCR(13));
  evm_mload_at(a, S_SCR(12)); evm_mload_at(a, S_SCR(10)); evm_op(a, EOP_DIV); evm_mstore_at(a, S_SCR(14));
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 2u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_mload_at(a, S_SCR(12)); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(13)); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_push_u32(a, 96u); evm_op(a, EOP_OR);
  evm_push_u32(a, 96u); evm_mload_at(a, EM_S9_CD_CUR); evm_op(a, EOP_SUB);
  evm_call3(a, s->fn_s9_auth_cap);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, S_SCR(14)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_V4); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_EXP); evm_call2(a, fn_ext_eq);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 6u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_S9_P_LOGN); evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_S9_CD_CUR); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_CD_CUR);
  evm_mload_at(a, S_SCR(13)); evm_mload_at(a, S_SCR(11)); evm_call2(a, fn_fri_x);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_FOLD); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_S9_EXP);
  evm_call3(a, s->fn_s9_fold4);
  evm_mload_at(a, S_SCR(13)); evm_mstore_at(a, S_SCR(10));
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(11));
  evm_jump(a, qf_loop);

  evm_bind(a, qf_done);
  evm_mload_at(a, S_SCR(10)); evm_mload_at(a, EM_S9_P_NFRI); evm_call2(a, fn_fri_x);
  evm_mstore_at(a, S_SCR(12));
  evm_push_u32(a, 0); s9_set_scalar_at(a, EM_S9_T2);
  evm_mload_at(a, EM_S9_P_LASTDEG); evm_mstore_at(a, S_SCR(11));
  evm_bind(a, eval_loop);
  evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_ISZERO); evm_jumpi(a, eval_done);
  evm_push_u32(a, 1u); evm_mload_at(a, S_SCR(11)); evm_op(a, EOP_SUB); evm_mstore_at(a, S_SCR(11));
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2); evm_mload_at(a, S_SCR(12));
  evm_call3(a, s->fn_ext_scale);
  evm_push_u32(a, EM_S9_T2); evm_push_u32(a, EM_S9_T2);
  evm_mload_at(a, S_SCR(11)); evm_push_u32(a, 96u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_LAST); evm_op(a, EOP_ADD);
  evm_call3(a, s->fn_ext_add);
  evm_jump(a, eval_loop);

  evm_bind(a, eval_done);
  evm_push_u32(a, EM_S9_EXP); evm_push_u32(a, EM_S9_T2); evm_call2(a, fn_ext_eq);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_mload_at(a, S_SCR(9)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(9));
  evm_jump(a, q_loop);

  evm_bind(a, q_done);
  evm_push_u32(a, REPLY_OK); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, bad_in);
  evm_push_u32(a, BAD_INPUT); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, bad_pf);
  evm_push_u32(a, BAD_PROOF);
  evm_bind(a, ret_rc);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

void emit_evm_stark(EvmAsm *a, EvmStark *s, uint32_t ro_rc_addr, uint32_t s9_ro_addr) {
  memset(s, 0, sizeof *s);
  s->ro_rc_addr = ro_rc_addr;
  s->s9_ro_addr = s9_ro_addr;

  s->fn_fp_pow = evm_new_label(a);
  s->fn_ext_copy = evm_new_label(a);
  s->fn_ext_add = evm_new_label(a);
  s->fn_ext_sub = evm_new_label(a);
  s->fn_ext_scale = evm_new_label(a);
  s->fn_ext_mul = evm_new_label(a);
  s->fn_ext_inv = evm_new_label(a);
  s->fn_ext_pow_u = evm_new_label(a);
  s->fn_ext_pow7 = evm_new_label(a);
  s->fn_s9_hash = evm_new_label(a);
  s->fn_s9_node = evm_new_label(a);
  s->fn_s9_cap_root = evm_new_label(a);
  s->fn_s9_draw = evm_new_label(a);
  s->fn_s9_absorb = evm_new_label(a);
  s->fn_s9_indices = evm_new_label(a);
  s->fn_s9_unpack_ext = evm_new_label(a);
  s->fn_s9_read_ext_cd = evm_new_label(a);
  s->fn_s9_read_ext_arr = evm_new_label(a);
  s->fn_s9_horner = evm_new_label(a);
  s->fn_s9_auth_cap = evm_new_label(a);
  s->fn_s9_fold_pair = evm_new_label(a);
  s->fn_s9_fold4 = evm_new_label(a);
  s->fn_s9_lincomb = evm_new_label(a);
  s->fn_s9_deep = evm_new_label(a);
  s->fn_s9_start = evm_new_label(a);
  s->fn_s9_cap_absorb = evm_new_label(a);
  s->fn_s9_parse_layer = evm_new_label(a);

  s->fn_ec_add = evm_new_label(a);
  s->fn_ec_add_sub = evm_new_label(a);
  s->fn_ec_flush = evm_new_label(a);
  s->fn_ec_batch = evm_new_label(a);
  s->fn_flush_row = evm_new_label(a);
  s->fn_p2_flush12 = evm_new_label(a);
  s->fn_ext_external = evm_new_label(a);
  s->fn_ext_internal = evm_new_label(a);
  s->fn_eval_p2_per = evm_new_label(a);
  s->fn_air_vm = evm_new_label(a);
  s->fn_s9_air_eval = evm_new_label(a);
  s->fn_s9_verify = evm_new_label(a);

  {
    emit_fp_pow(a, s);
    emit_ext_copy(a, s);
    emit_ext_add(a, s);
    emit_ext_sub(a, s);
    emit_ext_scale(a, s);
    emit_ext_mul(a, s);
    emit_ext_inv(a, s);
    emit_ext_pow_u(a, s);
    emit_ext_pow7(a, s);
    emit_s9_hash(a, s);
    emit_s9_node(a, s);
    emit_s9_cap_root(a, s);
    emit_s9_draw(a, s);
    emit_s9_absorb(a, s);
    emit_s9_indices(a, s);
    emit_s9_unpack_ext(a, s);
    emit_s9_read_ext_cd(a, s);
    emit_s9_read_ext_arr(a, s);
    emit_s9_horner(a, s);
    emit_s9_auth_cap(a, s);
    emit_s9_fold_pair(a, s);
    emit_s9_fold4(a, s);
    emit_s9_lincomb(a, s);
    emit_s9_deep(a, s);
    emit_s9_start(a, s);
    emit_s9_cap_absorb(a, s);
    emit_s9_parse_layer(a, s);
    emit_evm_stark_air(a, s);
    emit_s9_verify(a, s);
  }
}

/* ===== Standalone Unit Harness Runtime Builder (Boundary C) ===== */

int t2_build_stark_test_runtime(uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out) {
  uint8_t *buf, rc_tab[118u * 8u], s9_ro[EM_S9_RO_CAP];
  EvmAsm a;
  EvmBase b;
  EvmStark s;
  uint32_t lbl_rc, lbl_s9_ro, ro_len;
  uint32_t h0, h1, h2, h3, loop_i, done_i;
  unsigned i;

  if (!code_out || !len_out || !code_end_out) return 0;
  ro_len = t2_pack_s9_ro_data(NULL);
  if (!ro_len || ro_len > EM_S9_RO_CAP) {
    fprintf(stderr, "s9-ro-overflow: ro_len=%u cap=%u\n", ro_len, EM_S9_RO_CAP);
    return 0;
  }
  t2_pack_s9_ro_data(s9_ro);
  buf = malloc(T2_EIP170_RUNTIME_CAP + 256u);
  if (!buf) return 0;
  for (i = 0; i < 118u; ++i) gold_encode(rc_tab + 8u * i, rounds[i]);

  evm_init(&a, buf, T2_EIP170_RUNTIME_CAP);
  lbl_rc = evm_new_label(&a);
  lbl_s9_ro = evm_new_label(&a);
  h0 = evm_new_label(&a);
  h1 = evm_new_label(&a);
  h2 = evm_new_label(&a);
  h3 = evm_new_label(&a);

  evm_push_u32(&a, sizeof rc_tab); evm_push_label(&a, lbl_rc); evm_push_u32(&a, EM_RO_RC);
  evm_op(&a, EOP_CODECOPY);
  evm_push_u32(&a, ro_len); evm_push_label(&a, lbl_s9_ro); evm_push_u32(&a, EM_S9_RO_BASE);
  evm_op(&a, EOP_CODECOPY);

  evm_push_u32(&a, 0); evm_op(&a, EOP_CALLDATALOAD); evm_push_u32(&a, 248u); evm_op(&a, EOP_SHR);
  evm_dup(&a, 1); evm_op(&a, EOP_ISZERO); evm_jumpi(&a, h0);
  evm_dup(&a, 1); evm_push_u32(&a, 1u); evm_op(&a, EOP_EQ); evm_jumpi(&a, h1);
  evm_dup(&a, 1); evm_push_u32(&a, 2u); evm_op(&a, EOP_EQ); evm_jumpi(&a, h2);
  evm_push_u32(&a, 3u); evm_op(&a, EOP_EQ); evm_jumpi(&a, h3);
  evm_push_u32(&a, 0); evm_push_u32(&a, 0); evm_op(&a, EOP_RETURN);

  memset(&b, 0, sizeof b);
  evm_emit_base(&a, &b);
  emit_evm_stark(&a, &s, EM_RO_RC, EM_S9_RO_BASE);

  /* op 0: ext_mul(x, y) || ext_inv(x) -> 48 B */
  evm_bind(&a, h0);
  evm_op(&a, EOP_POP);
  evm_push_u32(&a, 1u); evm_push_u32(&a, EM_S9_T2); evm_call2(&a, s.fn_s9_read_ext_cd); evm_op(&a, EOP_POP);
  evm_push_u32(&a, 25u); evm_push_u32(&a, EM_S9_T3); evm_call2(&a, s.fn_s9_read_ext_cd); evm_op(&a, EOP_POP);
  evm_push_u32(&a, EM_S9_T4); evm_push_u32(&a, EM_S9_T2); evm_push_u32(&a, EM_S9_T3); evm_call3(&a, s.fn_ext_mul);
  evm_push_u32(&a, EM_S9_T5); evm_push_u32(&a, EM_S9_T2); evm_call2(&a, s.fn_ext_inv);
  for (i = 0; i < 3u; ++i) {
    evm_mload_at(&a, EM_S9_T4 + 32u * i); evm_push_u32(&a, 192u); evm_op(&a, EOP_SHL);
    evm_mstore_at(&a, EM_OUT + 8u * i);
  }
  for (i = 0; i < 3u; ++i) {
    evm_mload_at(&a, EM_S9_T5 + 32u * i); evm_push_u32(&a, 192u); evm_op(&a, EOP_SHL);
    evm_mstore_at(&a, EM_OUT + 24u + 8u * i);
  }
  evm_push_u32(&a, 48u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 1: cap_root(0, cd[1..512]) + absorb(1) + indices(N=8192) -> 168 B */
  evm_bind(&a, h1);
  evm_op(&a, EOP_POP);
  evm_push_u32(&a, 0); evm_mstore_at(&a, EM_S9_CHAN);
  evm_push_u32(&a, 8192u); evm_mstore_at(&a, EM_S9_P_N);
  evm_push_u32(&a, 512u); evm_push_u32(&a, 1u); evm_push_u32(&a, EM_S9_CAPS); evm_op(&a, EOP_CALLDATACOPY);
  evm_push_u32(&a, 0); evm_push_u32(&a, EM_S9_CAPS); evm_call2(&a, s.fn_s9_cap_root);
  evm_dup(&a, 1); evm_mstore_at(&a, EM_OUT);
  evm_mstore_at(&a, EM_S9_HBUF + 20u);
  evm_push_u32(&a, 1u); evm_push_u32(&a, 32u); evm_call2(&a, s.fn_s9_absorb); evm_op(&a, EOP_POP);
  evm_call0(&a, s.fn_s9_indices); evm_op(&a, EOP_POP);
  for (i = 0; i < 3u; ++i) {
    evm_mload_at(&a, EM_S9_ALPHA + 32u * i); evm_push_u32(&a, 192u); evm_op(&a, EOP_SHL);
    evm_mstore_at(&a, EM_OUT + 32u + 8u * i);
  }
  loop_i = evm_new_label(&a); done_i = evm_new_label(&a);
  evm_push_u32(&a, 0); evm_mstore_at(&a, S_SCR(9));
  evm_bind(&a, loop_i);
  evm_push_u32(&a, S9_QUERIES); evm_mload_at(&a, S_SCR(9)); evm_op(&a, EOP_LT);
  evm_op(&a, EOP_ISZERO); evm_jumpi(&a, done_i);
  evm_mload_at(&a, S_SCR(9)); evm_push_u32(&a, 5u); evm_op(&a, EOP_SHL);
  evm_push_u32(&a, EM_S9_QIDX); evm_op(&a, EOP_ADD); evm_op(&a, EOP_MLOAD);
  evm_push_u32(&a, 240u); evm_op(&a, EOP_SHL);
  evm_mload_at(&a, S_SCR(9)); evm_push_u32(&a, 1u); evm_op(&a, EOP_SHL);
  evm_push_u32(&a, EM_OUT + 56u); evm_op(&a, EOP_ADD); evm_op(&a, EOP_MSTORE);
  evm_mload_at(&a, S_SCR(9)); evm_push_u32(&a, 1u); evm_op(&a, EOP_ADD); evm_mstore_at(&a, S_SCR(9));
  evm_jump(&a, loop_i);
  evm_bind(&a, done_i);
  evm_push_u32(&a, 168u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 2: full s9_verify on claim at cd[1..852] + proof at cd[853..] -> 32 B ReplyCode */
  evm_bind(&a, h2);
  evm_op(&a, EOP_POP);
  evm_push_u32(&a, S9_EVM_CLAIM_WIRE); evm_push_u32(&a, 1u); evm_push_u32(&a, EM_S9_CLAIM);
  evm_op(&a, EOP_CALLDATACOPY);
  evm_push_u32(&a, 1u + S9_EVM_CLAIM_WIRE);
  evm_push_u32(&a, 1u + S9_EVM_CLAIM_WIRE); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_SUB);
  evm_call2(&a, s.fn_s9_verify);
  evm_mstore_at(&a, EM_OUT);
  evm_push_u32(&a, 32u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  /* op 3: 1 standalone Suite 3 Poseidon2 permutation for Cancun feasibility measurement */
  evm_bind(&a, h3);
  for (i = 0; i < 12u; ++i) {
    evm_push_u32(&a, 1u + 8u * i); evm_op(&a, EOP_CALLDATALOAD);
    evm_push_u32(&a, 192u); evm_op(&a, EOP_SHR);
    evm_mstore_at(&a, EM_SPONGE + 32u * i);
  }
  evm_call0(&a, b.fn_permute);
  for (i = 0; i < 12u; ++i) {
    evm_mload_at(&a, EM_SPONGE + 32u * i); evm_push_u32(&a, 192u); evm_op(&a, EOP_SHL);
    evm_mstore_at(&a, EM_OUT + 8u * i);
  }
  evm_push_u32(&a, 96u); evm_push_u32(&a, EM_OUT); evm_op(&a, EOP_RETURN);

  a.code_end = a.len;
  evm_bind_raw(&a, lbl_rc);
  evm_bytes(&a, rc_tab, sizeof rc_tab);
  evm_bind_raw(&a, lbl_s9_ro);
  evm_bytes(&a, s9_ro, ro_len);

  if (!evm_resolve(&a)) {
    fprintf(stderr, "s9-resolve-fail: len=%u err=%u labels=%u fixups=%u\n",
            a.len, a.error, a.label_count, a.fixup_count);
    free(buf);
    return 0;
  }
  *code_out = buf;
  *len_out = a.len;
  *code_end_out = a.code_end;
  return 1;
}
