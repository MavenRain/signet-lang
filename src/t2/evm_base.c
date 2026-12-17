#include "t2/evm_base.h"
#include "t2/evm_stark.h"
#include "base/field.h"
#include "base/rounds.h"

#include <string.h>

void evm_mload_at(EvmAsm *a, uint32_t addr) {
  evm_push_u32(a, addr);
  evm_op(a, EOP_MLOAD);
}

void evm_mstore_at(EvmAsm *a, uint32_t addr) {
  evm_push_u32(a, addr);
  evm_op(a, EOP_MSTORE);
}

void evm_load_u32_at(EvmAsm *a, uint32_t addr) {
  evm_mload_at(a, addr);
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHR);
}

void evm_load_u32_dyn(EvmAsm *a) {
  evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHR);
}

int t2_pack_ro_data(const T1Manifest *manif, const S5Policy *pol,
                    uint8_t out[EM_RO_SIZE]) {
  S4Digest inst;
  unsigned i;
  if (!manif || !pol || !out) return 0;
  if (!s5_instance(&manif->site, &inst)) return 0;
  memset(out, 0, EM_RO_SIZE);
  /* 0x000..0x3AF (944 B): 118 Poseidon2 round constants */
  for (i = 0; i < 118u; ++i) gold_encode(out + 8u * i, rounds[i]);
  /* 0x3B0..0x3E7 (56 B): {0x01, 0, ..., 0} sponge padding block */
  out[EM_RO_PAD56 - EM_RO_BASE] = 1u;
  /* 0x3E8..0x4BB (212 B): packed T1Manifest */
  if (t1_manifest_pack(manif, out + (EM_RO_MANIF - EM_RO_BASE), T1_MANIFEST_BYTES) != T1_MANIFEST_BYTES)
    return 0;
  /* 0x4BC..0x4DB (32 B): H_INSTANCE(site) */
  memcpy(out + (EM_RO_INST - EM_RO_BASE), inst.b, 32);
  /* 0x4DC..0x4E7 (12 B): registrar, issuer, other */
  s4_u32(out + (EM_RO_RULES - EM_RO_BASE) + 0, pol->rules.registrar);
  s4_u32(out + (EM_RO_RULES - EM_RO_BASE) + 4, pol->rules.issuer);
  s4_u32(out + (EM_RO_RULES - EM_RO_BASE) + 8, pol->rules.other);
  /* 0x4E8..0x6E7 (512 B): n public keys */
  for (i = 0; i < pol->n && i < S4_LEAVES; ++i)
    memcpy(out + (EM_RO_KEYS - EM_RO_BASE) + 32u * i, pol->keys[i].b, 32);
  return 1;
}

/* Inline x^7 mod P: consumes [..., x, P] -> [..., x7]. */
static void emit_pow7_inline(EvmAsm *a) {
  evm_dup(a, 1); evm_dup(a, 3); evm_dup(a, 1); evm_op(a, EOP_MULMOD); /* [..., x, P, x2] */
  evm_dup(a, 2); evm_dup(a, 2); evm_dup(a, 1); evm_op(a, EOP_MULMOD); /* [..., x, P, x2, x4] */
  evm_dup(a, 3); evm_swap(a, 2); evm_op(a, EOP_MULMOD);               /* [..., x, P, x6] */
  evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_MULMOD);              /* [..., x7] */
}

/* [ret, x] -> [x^7 mod GOLD_P] */
static void emit_pow7(EvmAsm *a, uint32_t fn_lbl, int is_s9) {
  if (is_s9) return;
  evm_bind(a, fn_lbl);
  /* x2 = mulmod(x, x, p) */
  evm_push_u64(a, GOLD_P);
  evm_dup(a, 2);
  evm_dup(a, 1);
  evm_op(a, EOP_MULMOD); /* [ret, x, x2] */
  /* x4 = mulmod(x2, x2, p) */
  evm_push_u64(a, GOLD_P);
  evm_dup(a, 2);
  evm_dup(a, 1);
  evm_op(a, EOP_MULMOD); /* [ret, x, x2, x4] */
  /* x6 = mulmod(x2, x4, p) */
  evm_push_u64(a, GOLD_P);
  evm_swap(a, 2);        /* [ret, x, p, x4, x2] */
  evm_op(a, EOP_MULMOD); /* [ret, x, x6] */
  /* x7 = mulmod(x, x6, p) */
  evm_push_u64(a, GOLD_P);
  evm_swap(a, 2);        /* [ret, p, x6, x] */
  evm_op(a, EOP_MULMOD); /* [ret, x7] */
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : Poseidon2 external matrix on EM_SPONGE[0..11] */
static void emit_ext_mat(EvmAsm *a, uint32_t fn_lbl, int is_s9) {
  unsigned g, j, c;
  evm_bind(a, fn_lbl);
  if (is_s9) {
    uint32_t g_lp = evm_new_label(a), g_dn = evm_new_label(a);
    uint32_t c_lp = evm_new_label(a), c_dn = evm_new_label(a);
    evm_push_u32(a, 0); /* [ret, g] */
    evm_bind(a, g_lp);
    evm_push_u32(a, 384u); evm_dup(a, 2); evm_op(a, EOP_LT);
    evm_op(a, EOP_ISZERO); evm_jumpi(a, g_dn);
    /* Load m0..m3 once onto stack and compute t = m0 + m1 + m2 + m3. */
    evm_dup(a, 1); evm_op(a, EOP_MLOAD);
    evm_dup(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_dup(a, 3); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_dup(a, 4); evm_push_u32(a, 96u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_dup(a, 4); evm_dup(a, 4); evm_op(a, EOP_ADD);
    evm_dup(a, 3); evm_op(a, EOP_ADD);
    evm_dup(a, 2); evm_op(a, EOP_ADD); /* [ret, g, m0, m1, m2, m3, t] */
    /* j = 0: EM_EXT + g + 0 = t + m0 + 2*m1 */
    evm_dup(a, 1); evm_dup(a, 6); evm_op(a, EOP_ADD);
    evm_dup(a, 5); evm_dup(a, 1); evm_op(a, EOP_ADD); evm_op(a, EOP_ADD);
    evm_dup(a, 7); evm_push_u32(a, EM_EXT); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
    /* j = 1: EM_EXT + g + 32 = t + m1 + 2*m2 */
    evm_dup(a, 1); evm_dup(a, 5); evm_op(a, EOP_ADD);
    evm_dup(a, 4); evm_dup(a, 1); evm_op(a, EOP_ADD); evm_op(a, EOP_ADD);
    evm_dup(a, 7); evm_push_u32(a, EM_EXT + 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
    /* j = 2: EM_EXT + g + 64 = t + m2 + 2*m3 */
    evm_dup(a, 1); evm_dup(a, 4); evm_op(a, EOP_ADD);
    evm_dup(a, 3); evm_dup(a, 1); evm_op(a, EOP_ADD); evm_op(a, EOP_ADD);
    evm_dup(a, 7); evm_push_u32(a, EM_EXT + 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
    /* j = 3: EM_EXT + g + 96 = t + m3 + 2*m0 (consuming t, m3, m2, m1, m0) */
    evm_op(a, EOP_ADD); /* [ret, g, m0, m1, m2, t+m3] */
    evm_swap(a, 3);     /* [ret, g, t+m3, m1, m2, m0] */
    evm_dup(a, 1); evm_op(a, EOP_ADD);
    evm_swap(a, 2); evm_op(a, EOP_POP);
    evm_op(a, EOP_POP);
    evm_op(a, EOP_ADD); /* [ret, g, t+m3+2*m0] */
    evm_dup(a, 2); evm_push_u32(a, EM_EXT + 96u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
    evm_push_u32(a, 128u); evm_op(a, EOP_ADD);
    evm_jump(a, g_lp);
    evm_bind(a, g_dn);
    evm_op(a, EOP_POP);
    evm_mload_at(a, EM_S9_RO_GOLD_P);
    evm_push_u32(a, 0); /* [ret, P, c] */
    evm_bind(a, c_lp);
    evm_push_u32(a, 128u); evm_dup(a, 2); evm_op(a, EOP_LT);
    evm_op(a, EOP_ISZERO); evm_jumpi(a, c_dn);
    evm_dup(a, 1); evm_push_u32(a, EM_EXT); evm_op(a, EOP_ADD); /* [ret, P, c, p] */
    evm_dup(a, 1); evm_op(a, EOP_MLOAD);
    evm_dup(a, 2); evm_push_u32(a, 128u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
    evm_dup(a, 2); evm_push_u32(a, 256u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD); evm_op(a, EOP_ADD);
    /* [ret, P, c, p, col] */
    for (g = 0; g < 384u; g += 128u) {
      evm_dup(a, 4); /* P */
      evm_dup(a, 2); /* col */
      evm_dup(a, 4); /* p */
      if (g) { evm_push_u32(a, g); evm_op(a, EOP_ADD); }
      evm_op(a, EOP_MLOAD);
      evm_op(a, EOP_ADD); evm_op(a, EOP_MOD);
      evm_dup(a, 4); /* c */
      if (g) { evm_push_u32(a, g); evm_op(a, EOP_ADD); }
      evm_op(a, EOP_MSTORE);
    }
    evm_op(a, EOP_POP); evm_op(a, EOP_POP);
    evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
    evm_jump(a, c_lp);
    evm_bind(a, c_dn);
    evm_op(a, EOP_POP); evm_op(a, EOP_POP);
    evm_op(a, EOP_JUMP);
    return;
  }
  for (g = 0; g < 12; g += 4) {
    evm_mload_at(a, EM_SPONGE + 32u * (g + 0));
    evm_mload_at(a, EM_SPONGE + 32u * (g + 1)); evm_op(a, EOP_ADD);
    evm_mload_at(a, EM_SPONGE + 32u * (g + 2)); evm_op(a, EOP_ADD);
    evm_mload_at(a, EM_SPONGE + 32u * (g + 3)); evm_op(a, EOP_ADD);
    /* [ret, t] */
    for (j = 0; j < 4; ++j) {
      evm_dup(a, 1); /* t */
      evm_mload_at(a, EM_SPONGE + 32u * (g + j));
      evm_op(a, EOP_ADD);
      evm_mload_at(a, EM_SPONGE + 32u * (g + ((j + 1u) & 3u)));
      evm_dup(a, 1);
      evm_op(a, EOP_ADD);
      evm_op(a, EOP_ADD);
      evm_mstore_at(a, EM_EXT + 32u * (g + j));
    }
    evm_op(a, EOP_POP); /* drop t */
  }
  if (is_s9) evm_mload_at(a, EM_S9_RO_GOLD_P); /* [ret, P] */
  for (c = 0; c < 4; ++c) {
    evm_mload_at(a, EM_EXT + 32u * (0 + c));
    evm_mload_at(a, EM_EXT + 32u * (4 + c)); evm_op(a, EOP_ADD);
    evm_mload_at(a, EM_EXT + 32u * (8 + c)); evm_op(a, EOP_ADD);
    /* [ret, (P,) col] */
    for (g = 0; g < 12; g += 4) {
      if (is_s9) evm_dup(a, 2);
      else evm_push_u64(a, GOLD_P);
      evm_dup(a, 2); /* col */
      evm_mload_at(a, EM_EXT + 32u * (g + c));
      evm_op(a, EOP_ADD); /* top = r + col, second = GOLD_P */
      evm_op(a, EOP_MOD);
      evm_mstore_at(a, EM_SPONGE + 32u * (g + c));
    }
    evm_op(a, EOP_POP); /* drop col */
  }
  if (is_s9) evm_op(a, EOP_POP); /* drop P */
  evm_op(a, EOP_JUMP);
}

/* Compact unrolled internal matrix body for is_s9 inlined inside emit_permute.
   Input stack: [..., P, rc, sum]; output stack: [..., P, rc, sum]. */
static void emit_int_mat_s9_inline(EvmAsm *a) {
  unsigned i;
  for (i = 0; i < 12u; ++i) {
    evm_dup(a, 3); /* P */
    evm_dup(a, 2); /* sum */
    if (i == 1u) {
      evm_mload_at(a, EM_SPONGE + 32u * i);
      evm_op(a, EOP_ADDMOD);
      evm_mstore_at(a, EM_SPONGE + 32u * i);
      continue;
    }
    if (i == 2u) { evm_push_u32(a, 2u); }
    else if (i == 4u) { evm_push_u32(a, 3u); }
    else if (i == 5u) { evm_push_u32(a, 4u); }
    else if (i == 0u || i == 7u || i == 8u) {
      evm_push_u32(a, i == 0u ? 2u : (i == 7u ? 3u : 4u));
      evm_dup(a, 3); evm_op(a, EOP_SUB); /* P - k */
    } else if (i == 6u || i == 10u) {
      evm_dup(a, 2); evm_push_u32(a, i == 6u ? 1u : 2u); evm_op(a, EOP_SHR); /* P >> sh */
    } else {
      uint32_t sh = (i == 3u) ? 1u : ((i == 9u) ? 2u : 3u);
      evm_dup(a, 2); evm_push_u32(a, sh); evm_op(a, EOP_SHR);
      evm_dup(a, 3); evm_op(a, EOP_SUB); /* P - (P >> sh) */
    }
    evm_mload_at(a, EM_SPONGE + 32u * i);
    evm_op(a, EOP_MUL);
    evm_op(a, EOP_ADDMOD);
    evm_mstore_at(a, EM_SPONGE + 32u * i);
  }
}

/* [ret] -> [] : Poseidon2 internal matrix on EM_SPONGE[0..11] */
static void emit_int_mat(EvmAsm *a, uint32_t fn_lbl, int is_s9) {
  static const uint64_t diag[12] = {
    GOLD_P - 2u, 1u, 2u, GOLD_P - GOLD_P / 2u, 3u, 4u, GOLD_P / 2u,
    GOLD_P - 3u, GOLD_P - 4u, GOLD_P - GOLD_P / 4u, GOLD_P / 4u,
    GOLD_P - GOLD_P / 8u
  };
  unsigned i;
  if (is_s9) return;
  evm_bind(a, fn_lbl);
  evm_mload_at(a, EM_SPONGE);
  for (i = 1; i < 12; ++i) {
    evm_mload_at(a, EM_SPONGE + 32u * i);
    evm_op(a, EOP_ADD);
  }
  /* [ret, sum] */
  for (i = 0; i < 12; ++i) {
    evm_push_u64(a, GOLD_P);
    evm_dup(a, 2); /* sum */
    evm_push_u64(a, diag[i]);
    evm_mload_at(a, EM_SPONGE + 32u * i);
    evm_op(a, EOP_MUL);
    evm_op(a, EOP_ADDMOD);
    evm_mstore_at(a, EM_SPONGE + 32u * i);
  }
  evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : 4 full Poseidon2 rounds advancing EM_RCPTR by 4*96 = 384 */
static void emit_full4(EvmAsm *a, const EvmBase *b, int is_s9) {
  uint32_t loop = evm_new_label(a);
  unsigned j;
  evm_bind(a, b->fn_full4);
  if (is_s9) {
    uint32_t j_lp = evm_new_label(a), j_dn = evm_new_label(a);
    evm_mload_at(a, EM_S9_RO_GOLD_P);
    evm_push_u32(a, 4u); /* [ret, P, rem] */
    evm_bind(a, loop);
    evm_mload_at(a, EM_RCPTR);
    evm_push_u32(a, 0); /* [ret, P, rem, rc, off] */
    evm_bind(a, j_lp);
    evm_push_u32(a, 384u); evm_dup(a, 2); evm_op(a, EOP_LT);
    evm_op(a, EOP_ISZERO); evm_jumpi(a, j_dn);
    /* Lane 0: off, rc */
    evm_dup(a, 4); /* P */
    evm_dup(a, 2); evm_op(a, EOP_MLOAD);
    evm_dup(a, 4); evm_op(a, EOP_MLOAD); evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
    evm_op(a, EOP_ADDMOD);
    evm_dup(a, 5); /* P */
    emit_pow7_inline(a);
    evm_dup(a, 2); evm_op(a, EOP_MSTORE);
    /* Lane 1: off + 32, rc + 8 */
    evm_dup(a, 4); /* P */
    evm_dup(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_dup(a, 4); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
    evm_op(a, EOP_ADDMOD);
    evm_dup(a, 5); /* P */
    emit_pow7_inline(a);
    evm_dup(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
    evm_push_u32(a, 64u); evm_op(a, EOP_ADD);
    evm_swap(a, 1); evm_push_u32(a, 16u); evm_op(a, EOP_ADD); evm_swap(a, 1);
    evm_jump(a, j_lp);
    evm_bind(a, j_dn);
    evm_op(a, EOP_POP);
    evm_mstore_at(a, EM_RCPTR);
    evm_call0(a, b->fn_ext_mat);
    evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
    evm_dup(a, 1); evm_jumpi(a, loop);
    evm_op(a, EOP_POP); evm_op(a, EOP_POP);
    evm_op(a, EOP_JUMP);
    return;
  }
  evm_push_u32(a, 4u); /* [ret, rem] */
  evm_bind(a, loop);
  for (j = 0; j < 12; ++j) {
    evm_push_u64(a, GOLD_P);
    evm_mload_at(a, EM_SPONGE + 32u * j);
    evm_mload_at(a, EM_RCPTR);
    if (j) { evm_push_u32(a, 8u * j); evm_op(a, EOP_ADD); }
    evm_op(a, EOP_MLOAD);
    evm_push_u32(a, 192u);
    evm_op(a, EOP_SHR);
    evm_op(a, EOP_ADDMOD);
    evm_call1(a, b->fn_pow7);
    evm_mstore_at(a, EM_SPONGE + 32u * j);
  }
  evm_mload_at(a, EM_RCPTR);
  evm_push_u32(a, 96u);
  evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_RCPTR);
  evm_call0(a, b->fn_ext_mat);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_SUB); /* rem - 1 */
  evm_dup(a, 1);
  evm_jumpi(a, loop);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : complete 30-round Poseidon2 permutation */
static void emit_permute(EvmAsm *a, const EvmBase *b, int is_s9) {
  uint32_t iloop = evm_new_label(a);
  evm_bind(a, b->fn_permute);
  evm_push_u32(a, EM_RO_RC);
  evm_mstore_at(a, EM_RCPTR);
  evm_call0(a, b->fn_ext_mat);
  evm_call0(a, b->fn_full4);
  if (is_s9) {
    unsigned i;
    /* 22 internal rounds with P and rc kept on stack and int_mat inlined. */
    evm_mload_at(a, EM_S9_RO_GOLD_P);
    evm_push_u32(a, EM_RO_RC + 384u); /* [ret, P, rc] */
    evm_bind(a, iloop);
    evm_dup(a, 2); /* P */
    evm_mload_at(a, EM_SPONGE);
    evm_dup(a, 3); evm_op(a, EOP_MLOAD); evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
    evm_op(a, EOP_ADDMOD); /* [ret, P, rc, x] */
    evm_dup(a, 3); /* P */
    emit_pow7_inline(a); /* [ret, P, rc, x7] */
    evm_dup(a, 1); evm_mstore_at(a, EM_SPONGE);
    for (i = 1; i < 12u; ++i) {
      evm_mload_at(a, EM_SPONGE + 32u * i);
      evm_op(a, EOP_ADD);
    }
    emit_int_mat_s9_inline(a); /* [ret, P, rc, sum] */
    evm_op(a, EOP_POP);
    evm_push_u32(a, 8u); evm_op(a, EOP_ADD);
    evm_push_u32(a, EM_RO_RC + 560u); evm_dup(a, 2); evm_op(a, EOP_LT);
    evm_jumpi(a, iloop);
    evm_mstore_at(a, EM_RCPTR);
    evm_op(a, EOP_POP); /* drop P */
    evm_call0(a, b->fn_full4);
    evm_op(a, EOP_JUMP);
    return;
  }
  /* 22 internal rounds */
  evm_push_u32(a, 22u); /* [ret, rem] */
  evm_bind(a, iloop);
  evm_push_u64(a, GOLD_P);
  evm_mload_at(a, EM_SPONGE);
  evm_mload_at(a, EM_RCPTR);
  evm_dup(a, 1);
  evm_push_u32(a, 8u);
  evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_RCPTR);
  evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 192u);
  evm_op(a, EOP_SHR);
  evm_op(a, EOP_ADDMOD);
  evm_call1(a, b->fn_pow7);
  evm_mstore_at(a, EM_SPONGE);
  evm_call0(a, b->fn_int_mat);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_SUB);
  evm_dup(a, 1);
  evm_jumpi(a, iloop);
  evm_op(a, EOP_POP);
  evm_call0(a, b->fn_full4);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : zero 12 lanes + EM_SP_USED + EM_SP_LANE */
static void emit_sponge_init(EvmAsm *a, const EvmBase *b, int is_s9) {
  unsigned i;
  evm_bind(a, b->fn_sponge_init);
  if (is_s9) {
    /* Zero contiguous 0x0000..0x033F (EM_SPONGE + EM_EXT + EM_SP_USED + EM_SP_LANE) via CALLDATACOPY past end. */
    evm_push_u32(a, EM_SP_LANE + 32u);
    evm_op(a, EOP_CALLDATASIZE);
    evm_push_u32(a, EM_SPONGE);
    evm_op(a, EOP_CALLDATACOPY);
    evm_op(a, EOP_JUMP);
    return;
  }
  for (i = 0; i < 12; ++i) {
    evm_push_u32(a, 0);
    evm_mstore_at(a, EM_SPONGE + 32u * i);
  }
  evm_push_u32(a, 0); evm_mstore_at(a, EM_SP_USED);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_SP_LANE);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [] : absorb LEN bytes from memory PTR into sponge */
static void emit_sponge_absorb(EvmAsm *a, const EvmBase *b, int is_s9) {
  uint32_t loop = evm_new_label(a);
  uint32_t slow = evm_new_label(a);
  uint32_t fast_no_perm = evm_new_label(a);
  uint32_t slow_no_lane = evm_new_label(a);
  uint32_t slow_no_perm = is_s9 ? 0u : evm_new_label(a);
  uint32_t chk_perm = is_s9 ? evm_new_label(a) : 0u;
  uint32_t done = evm_new_label(a);

  evm_bind(a, b->fn_sponge_absorb);
  /* stack: [ret, ptr, len] */
  evm_bind(a, loop);
  evm_dup(a, 1);
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, done);

  /* Fast path when len >= 7 && (EM_SP_USED % 7) == 0 */
  evm_push_u32(a, 7u);
  evm_dup(a, 2); /* len */
  evm_op(a, EOP_LT); /* len < 7 */
  evm_jumpi(a, slow);
  evm_push_u32(a, 7u);
  evm_mload_at(a, EM_SP_USED);
  evm_op(a, EOP_MOD); /* used % 7 */
  evm_jumpi(a, slow);

  /* Fast 7-byte lane absorb:
     slot_off = (used / 7) * 32;
     M[slot_off] = (M[slot_off] + (MLOAD(ptr) >> 200)) % GOLD_P */
  evm_push_u32(a, 7u);
  evm_mload_at(a, EM_SP_USED);
  evm_op(a, EOP_DIV);
  evm_push_u32(a, 5u);
  evm_op(a, EOP_SHL); /* slot_off = (used/7) << 5 */
  /* [ret, ptr, len, slot_off] */
  if (is_s9) evm_mload_at(a, EM_S9_RO_GOLD_P);
  else evm_push_u64(a, GOLD_P);
  evm_dup(a, 2);
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 5); /* ptr */
  evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 200u);
  evm_op(a, EOP_SHR);
  evm_op(a, EOP_ADDMOD);
  evm_swap(a, 1); /* [ret, ptr, len, val, slot_off] */
  evm_op(a, EOP_MSTORE);
  /* ptr += 7, len -= 7 */
  evm_push_u32(a, 7u);
  evm_swap(a, 1);
  evm_op(a, EOP_SUB); /* len - 7 */
  evm_swap(a, 1);
  evm_push_u32(a, 7u);
  evm_op(a, EOP_ADD); /* ptr + 7 */
  evm_swap(a, 1);
  /* used += 7; if used == 56 -> used = 0; permute */
  evm_mload_at(a, EM_SP_USED);
  evm_push_u32(a, 7u);
  evm_op(a, EOP_ADD);
  if (is_s9) evm_bind(a, chk_perm);
  evm_dup(a, 1);
  evm_push_u32(a, 56u);
  evm_op(a, EOP_EQ);
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, fast_no_perm);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 0);
  evm_mstore_at(a, EM_SP_USED);
  evm_call0(a, b->fn_permute);
  evm_jump(a, loop);

  evm_bind(a, fast_no_perm);
  evm_mstore_at(a, EM_SP_USED);
  evm_jump(a, loop);

  /* Slow single-byte absorb */
  evm_bind(a, slow);
  /* [ret, ptr, len] */
  evm_mload_at(a, EM_SP_LANE);
  evm_push_u32(a, 8u);
  evm_op(a, EOP_SHL);
  evm_dup(a, 3); /* ptr */
  evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 0);
  evm_op(a, EOP_BYTE);
  evm_op(a, EOP_OR); /* new_lane */
  /* ptr += 1, len -= 1 */
  evm_swap(a, 1);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_SUB); /* len - 1 */
  evm_swap(a, 1);     /* [ret, ptr, len', new_lane] */
  evm_swap(a, 2);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_ADD); /* ptr + 1 */
  evm_swap(a, 2);     /* [ret, ptr', len', new_lane] */
  evm_mload_at(a, EM_SP_USED);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_ADD); /* used' */
  /* [ret, ptr', len', new_lane, used'] */
  evm_push_u32(a, 7u);
  evm_dup(a, 2);
  evm_op(a, EOP_MOD);
  evm_jumpi(a, slow_no_lane);

  /* used' % 7 == 0: flush new_lane into lane (used'/7 - 1) */
  evm_push_u32(a, 7u);
  evm_dup(a, 2);
  evm_op(a, EOP_DIV);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u);
  evm_op(a, EOP_SHL); /* slot_off */
  /* [ret, ptr', len', new_lane, used', slot_off] */
  if (is_s9) evm_mload_at(a, EM_S9_RO_GOLD_P);
  else evm_push_u64(a, GOLD_P);
  evm_dup(a, 2);
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 5); /* new_lane */
  evm_op(a, EOP_ADDMOD);
  evm_swap(a, 1);
  evm_op(a, EOP_MSTORE);
  /* drop new_lane (swap with used' first) */
  evm_swap(a, 1);
  evm_op(a, EOP_POP); /* [ret, ptr', len', used'] */
  evm_push_u32(a, 0);
  evm_mstore_at(a, EM_SP_LANE);
  if (is_s9) {
    evm_jump(a, chk_perm);
  } else {
    evm_dup(a, 1);
    evm_push_u32(a, 56u);
    evm_op(a, EOP_EQ);
    evm_op(a, EOP_ISZERO);
    evm_jumpi(a, slow_no_perm);
    evm_op(a, EOP_POP);
    evm_push_u32(a, 0);
    evm_mstore_at(a, EM_SP_USED);
    evm_call0(a, b->fn_permute);
    evm_jump(a, loop);

    evm_bind(a, slow_no_perm);
    evm_mstore_at(a, EM_SP_USED);
    evm_jump(a, loop);
  }

  evm_bind(a, slow_no_lane);
  /* [ret, ptr', len', new_lane, used'] */
  evm_mstore_at(a, EM_SP_USED);
  evm_mstore_at(a, EM_SP_LANE);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_JUMP);
}

/* [ret, tag, count] -> [] : init sponge and absorb 4-byte frame header {1, 3, tag, count} */
static void emit_sponge_start(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_sponge_start);
  /* [ret, tag, count] */
  evm_call0(a, b->fn_sponge_init);
  /* hdr = (1<<248)|(3<<240)|(tag<<232)|(count<<224) */
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL); /* count << 224 */
  evm_swap(a, 1);
  evm_push_u32(a, 232u);
  evm_op(a, EOP_SHL); /* tag << 232 */
  evm_op(a, EOP_OR);
  evm_push_u32(a, 0x0103u);
  evm_push_u32(a, 240u);
  evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_WTMP0);
  evm_push_u32(a, EM_WTMP0);
  evm_push_u32(a, 4u);
  evm_call2(a, b->fn_sponge_absorb);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [] : absorb be32(len) then len bytes from ptr */
static void emit_sponge_field(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_sponge_field);
  /* [ret, ptr, len] */
  evm_dup(a, 1);
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP0);
  evm_push_u32(a, EM_WTMP0);
  evm_push_u32(a, 4u);
  evm_call2(a, b->fn_sponge_absorb);
  evm_call2(a, b->fn_sponge_absorb);
  evm_op(a, EOP_JUMP);
}

/* [ret, val] -> [] : absorb be32(4) || be32(val & 0xffffffff) */
static void emit_sponge_num(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_sponge_num);
  /* [ret, val] */
  evm_push_u32(a, 0xffffffffu);
  evm_op(a, EOP_AND);
  evm_push_u32(a, 192u);
  evm_op(a, EOP_SHL);
  evm_push_u32(a, 4u);
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_WTMP0);
  evm_push_u32(a, EM_WTMP0);
  evm_push_u32(a, 8u);
  evm_call2(a, b->fn_sponge_absorb);
  evm_op(a, EOP_JUMP);
}

/* [ret, word256] -> [] : absorb be32(32) || word256 (36 bytes in EM_WTMP0..EM_WTMP1) */
static void emit_sponge_word32(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_sponge_word32);
  /* [ret, word256] */
  evm_push_u32(a, 32u);
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP0);
  evm_mstore_at(a, EM_WTMP0 + 4u);
  evm_push_u32(a, EM_WTMP0);
  evm_push_u32(a, 36u);
  evm_call2(a, b->fn_sponge_absorb);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [digest256] : pad 0x01 + zeros to 56, permute, pack lanes 0..3 */
static void emit_sponge_finish(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_sponge_finish);
  evm_push_u32(a, EM_RO_PAD56);
  evm_mload_at(a, EM_SP_USED);
  evm_push_u32(a, 56u);
  evm_op(a, EOP_SUB); /* 56 - used */
  evm_call2(a, b->fn_sponge_absorb);
  evm_mload_at(a, EM_SPONGE + 0u);
  evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_SPONGE + 32u);
  evm_push_u32(a, 128u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_SPONGE + 64u);
  evm_push_u32(a, 64u);  evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_SPONGE + 96u); evm_op(a, EOP_OR);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, word256] -> [0 or 1] : checks all 4 big-endian 64-bit limbs < GOLD_P */
static void emit_canonical(EvmAsm *a, const EvmBase *b, int is_s9) {
  uint32_t bad = is_s9 ? 0u : evm_new_label(a);
  unsigned i;
  evm_bind(a, b->fn_canonical);
  /* [ret, w] */
  if (is_s9) {
    uint32_t lp = evm_new_label(a), fin = evm_new_label(a);
    evm_mload_at(a, EM_S9_RO_GOLD_P);
    evm_push_u32(a, 4u); /* [ret, w, P, rem] */
    evm_bind(a, lp);
    evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fin);
    evm_dup(a, 2); /* P */
    evm_dup(a, 4); /* w */
    evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
    evm_push_u32(a, 192u); evm_op(a, EOP_SHR);
    evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, fin);
    evm_swap(a, 2); evm_push_u32(a, 64u); evm_op(a, EOP_SHR); evm_swap(a, 2);
    evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
    evm_jump(a, lp);
    evm_bind(a, fin);
    evm_op(a, EOP_ISZERO); /* 1 iff rem == 0 */
    evm_swap(a, 2); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
    evm_swap(a, 1); evm_op(a, EOP_JUMP);
    return;
  }
  for (i = 0; i < 4; ++i) {
    evm_push_u64(a, GOLD_P);
    evm_dup(a, 2); /* w */
    if (i < 3) {
      evm_push_u32(a, 64u * (3u - i));
      evm_op(a, EOP_SHR);
    }
    if (i > 0) {
      evm_push_u64(a, UINT64_MAX);
      evm_op(a, EOP_AND);
    }
    /* top = limb, second = GOLD_P -> LT is (limb < GOLD_P) */
    evm_op(a, EOP_LT);
    evm_op(a, EOP_ISZERO);
    evm_jumpi(a, bad);
  }
  evm_op(a, EOP_POP);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, bad);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, mask] -> [popcount] */
static void emit_popcount(EvmAsm *a, const EvmBase *b) {
  uint32_t loop = evm_new_label(a);
  uint32_t done = evm_new_label(a);
  evm_bind(a, b->fn_popcount);
  evm_push_u32(a, 0); /* [ret, mask, k] */
  evm_bind(a, loop);
  evm_dup(a, 2);
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, done);
  evm_dup(a, 2);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_AND);
  evm_op(a, EOP_ADD); /* k += mask & 1 */
  evm_swap(a, 1);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_SHR); /* mask >>= 1 */
  evm_swap(a, 1);
  evm_jump(a, loop);
  evm_bind(a, done);
  evm_swap(a, 1);
  evm_op(a, EOP_POP); /* [ret, k] */
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, n] -> [least d with (1<<d) >= n, d <= 4] */
static void emit_key_depth(EvmAsm *a, const EvmBase *b) {
  uint32_t loop = evm_new_label(a);
  uint32_t done = evm_new_label(a);
  evm_bind(a, b->fn_key_depth);
  evm_push_u32(a, 0); /* [ret, n, d] */
  evm_bind(a, loop);
  /* stop if (1<<d) >= n  <=>  !( (1<<d) < n ) */
  evm_dup(a, 2); /* n */
  evm_push_u32(a, 1u);
  evm_dup(a, 3); /* d */
  evm_op(a, EOP_SHL); /* 1<<d */
  evm_op(a, EOP_LT);  /* (1<<d) < n */
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, done);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_ADD);
  evm_jump(a, loop);
  evm_bind(a, done);
  evm_swap(a, 1);
  evm_op(a, EOP_POP); /* [ret, d] */
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, idx, is_leaf, item256] -> [digest256]
   Uses EM_M_PURP as tree purpose (1 byte). If is_leaf==1 hashes H_LEAF(purp, idx, item),
   else hashes H_PAD(purp, idx). */
static void emit_hash_leaf_or_pad(EvmAsm *a, const EvmBase *b) {
  uint32_t do_pad = evm_new_label(a);
  uint32_t finish = evm_new_label(a);
  evm_bind(a, b->fn_hash_leaf_or_pad);
  /* [ret, idx, is_leaf, item256] */
  evm_swap(a, 1); /* [ret, idx, item256, is_leaf] */
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, do_pad);

  /* H_LEAF (tag 2, count 3): field0=purp(1B), field1=idx(4B), field2=item(32B) */
  evm_push_u32(a, H_LEAF);
  evm_push_u32(a, 3u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_M_PURP);
  evm_push_u32(a, 248u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, EM_WTMP1);
  evm_push_u32(a, 1u);
  evm_call2(a, b->fn_sponge_field);
  evm_swap(a, 1); /* [ret, item, idx] */
  evm_call1(a, b->fn_sponge_num);
  evm_call1(a, b->fn_sponge_word32);
  evm_jump(a, finish);

  evm_bind(a, do_pad);
  /* [ret, idx, item256] -> drop item256, hash H_PAD (tag 3, count 2) */
  evm_op(a, EOP_POP);
  evm_push_u32(a, H_PAD);
  evm_push_u32(a, 2u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_M_PURP);
  evm_push_u32(a, 248u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, EM_WTMP1);
  evm_push_u32(a, 1u);
  evm_call2(a, b->fn_sponge_field);
  evm_call1(a, b->fn_sponge_num);

  evm_bind(a, finish);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, level, left256, right256] -> [digest256] using EM_M_PURP */
static void emit_hash_node(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_hash_node);
  /* [ret, level, left, right] */
  evm_mstore_at(a, EM_WTMP3); /* right */
  evm_mstore_at(a, EM_WTMP2); /* left */
  /* [ret, level] */
  evm_push_u32(a, H_NODE);
  evm_push_u32(a, 4u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_M_PURP);
  evm_push_u32(a, 248u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, EM_WTMP1);
  evm_push_u32(a, 1u);
  evm_call2(a, b->fn_sponge_field);
  evm_call1(a, b->fn_sponge_num);
  evm_mload_at(a, EM_WTMP2);
  evm_call1(a, b->fn_sponge_word32);
  evm_mload_at(a, EM_WTMP3);
  evm_call1(a, b->fn_sponge_word32);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1]
   Inputs in memory: EM_M_PURP, EM_M_K, EM_M_D, EM_M_ROOT, EM_M_ITEM, EM_M_PPTR, EM_M_PLEN.
   Verifies exact S4 path envelope format, canonical siblings, index < k, and Merkle root. */
static void emit_merkle_verify(EvmAsm *a, const EvmBase *b, int is_s9) {
  uint32_t fail = evm_new_label(a);
  uint32_t sib_chk = evm_new_label(a);
  uint32_t sib_done = evm_new_label(a);
  uint32_t step = evm_new_label(a);
  uint32_t is_right = evm_new_label(a);
  uint32_t next_lvl = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, b->fn_merkle_verify);
  /* Check path_len == 32 + 32*d */
  evm_mload_at(a, EM_M_D);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_M_PLEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  if (is_s9) {
    /* Extract idx (+24), check idx < k, then verify entire 32B envelope header in one word EQ. */
    evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
    evm_dup(a, 1); evm_mstore_at(a, EM_M_IDX);
    evm_mload_at(a, EM_M_K); evm_swap(a, 1); evm_op(a, EOP_LT);
    evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
    evm_call0(a, b->fn_mpath_hdr);
    evm_mload_at(a, EM_M_PPTR); evm_op(a, EOP_MLOAD);
    evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  } else {
  /* Check header bytes 0..3 == {1, 3, purp, 4} */
  evm_mload_at(a, EM_M_PPTR);
  evm_load_u32_dyn(a);
  evm_push_u32(a, 0x01030004u);
  evm_mload_at(a, EM_M_PURP);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  /* Check field0 len == 4, val == k; field1 len == 4, val == d; field2 len == 4, idx < k; field3 len == 32*d */
  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_M_K); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 16u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_M_D); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 20u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_M_IDX);
  evm_mload_at(a, EM_M_K); evm_swap(a, 1); evm_op(a, EOP_LT); /* idx < k */
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_mload_at(a, EM_M_PPTR); evm_push_u32(a, 28u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_M_D); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  }

  /* Verify all d siblings are canonical Goldilocks digests */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_LVL);
  evm_bind(a, sib_chk);
  evm_mload_at(a, EM_M_D);
  evm_mload_at(a, EM_M_LVL);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, sib_done);
  evm_mload_at(a, EM_M_PPTR);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_call1(a, b->fn_canonical);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_LVL);
  evm_jump(a, sib_chk);
  evm_bind(a, sib_done);

  /* Compute leaf hash */
  evm_mload_at(a, EM_M_IDX);
  evm_push_u32(a, 1u);
  evm_mload_at(a, EM_M_ITEM);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_mstore_at(a, EM_M_ACC);

  /* Hash up d levels */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_LVL);
  evm_bind(a, step);
  evm_mload_at(a, EM_M_D);
  evm_mload_at(a, EM_M_LVL);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);

  /* Load sibling into EM_WTMP0 */
  evm_mload_at(a, EM_M_PPTR);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_mstore_at(a, EM_WTMP0);

  /* Check bit (idx >> lvl) & 1 */
  evm_mload_at(a, EM_M_IDX);
  evm_mload_at(a, EM_M_LVL);
  evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u);
  evm_op(a, EOP_AND);
  evm_jumpi(a, is_right);

  /* Left child: H_NODE(lvl, acc, sib) */
  evm_mload_at(a, EM_M_LVL);
  evm_mload_at(a, EM_M_ACC);
  evm_mload_at(a, EM_WTMP0);
  evm_call3(a, b->fn_hash_node);
  evm_mstore_at(a, EM_M_ACC);
  evm_jump(a, next_lvl);

  evm_bind(a, is_right);
  /* Right child: H_NODE(lvl, sib, acc) */
  evm_mload_at(a, EM_M_LVL);
  evm_mload_at(a, EM_WTMP0);
  evm_mload_at(a, EM_M_ACC);
  evm_call3(a, b->fn_hash_node);
  evm_mstore_at(a, EM_M_ACC);

  evm_bind(a, next_lvl);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_LVL);
  evm_jump(a, step);

  evm_bind(a, done);
  evm_mload_at(a, EM_M_ACC);
  evm_mload_at(a, EM_M_ROOT);
  evm_op(a, EOP_EQ);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, count] -> [checkpoint_root256]
   Computes H_CHECKPOINT for count in 0..4 using records in EM_CK_RECS[0..count-1]. */
static void emit_merkle_ckpt(EvmAsm *a, const EvmBase *b) {
  uint32_t non_empty = evm_new_label(a);
  uint32_t leaf_loop = evm_new_label(a);
  uint32_t leaf_pad = evm_new_label(a);
  uint32_t leaf_next = evm_new_label(a);
  uint32_t leaf_done = evm_new_label(a);
  uint32_t lvl_loop = evm_new_label(a);
  uint32_t nd_loop = evm_new_label(a);
  uint32_t nd_done = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, b->fn_merkle_ckpt);
  /* [ret, count] */
  evm_dup(a, 1);
  evm_jumpi(a, non_empty);
  /* count == 0: H_CHECKPOINT(instance, 0) */
  evm_op(a, EOP_POP);
  evm_push_u32(a, H_CHECKPOINT);
  evm_push_u32(a, 2u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_RO_INST);
  evm_call1(a, b->fn_sponge_word32);
  evm_push_u32(a, 0);
  evm_call1(a, b->fn_sponge_num);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, non_empty);
  evm_mstore_at(a, EM_M_K);
  evm_push_u32(a, H_CHECKPOINT); evm_mstore_at(a, EM_M_PURP);
  evm_mload_at(a, EM_M_K);
  evm_call1(a, b->fn_key_depth);
  evm_mstore_at(a, EM_M_D);
  /* width = 1 << d in EM_M_PLEN */
  evm_push_u32(a, 1u);
  evm_mload_at(a, EM_M_D);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_M_PLEN);

  /* Row 0 leaves & pads */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, leaf_loop);
  evm_mload_at(a, EM_M_PLEN);
  evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_done);
  evm_mload_at(a, EM_M_K);
  evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_pad);
  /* leaf i */
  evm_mload_at(a, EM_M_IDX);
  evm_push_u32(a, 1u);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_jump(a, leaf_next);

  evm_bind(a, leaf_pad);
  evm_mload_at(a, EM_M_IDX);
  evm_push_u32(a, 0);
  evm_push_u32(a, 0);
  evm_call3(a, b->fn_hash_leaf_or_pad);

  evm_bind(a, leaf_next);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, leaf_loop);
  evm_bind(a, leaf_done);

  /* Reduce levels 0..d-1 */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_LVL);
  evm_bind(a, lvl_loop);
  evm_mload_at(a, EM_M_D);
  evm_mload_at(a, EM_M_LVL);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, EM_M_PLEN); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_mstore_at(a, EM_M_PLEN);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, nd_loop);
  evm_mload_at(a, EM_M_PLEN);
  evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, nd_done);
  evm_mload_at(a, EM_M_LVL);
  /* left = EM_MROW[2*idx], right = EM_MROW[2*idx + 1] */
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 6u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 6u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW + 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_node);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, nd_loop);
  evm_bind(a, nd_done);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_LVL);
  evm_jump(a, lvl_loop);

  evm_bind(a, done);
  evm_mload_at(a, EM_MROW);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [root256]
   Builds the H_KEY Merkle tree once over immutable keys[0..n-1] and fills
   EM_MPATHS + 160*i with the exact 32 + 32*d byte canonical path envelope
   for every i in 0..n-1. */
static void emit_merkle_all_keys(EvmAsm *a, const EvmBase *b) {
  uint32_t hdr_loop = evm_new_label(a);
  uint32_t hdr_done = evm_new_label(a);
  uint32_t leaf_loop = evm_new_label(a);
  uint32_t leaf_pad = evm_new_label(a);
  uint32_t leaf_next = evm_new_label(a);
  uint32_t leaf_done = evm_new_label(a);
  uint32_t lvl_loop = evm_new_label(a);
  uint32_t rec_loop = evm_new_label(a);
  uint32_t rec_done = evm_new_label(a);
  uint32_t nd_loop = evm_new_label(a);
  uint32_t nd_done = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, b->fn_merkle_all_keys);
  evm_push_u32(a, H_KEY); evm_mstore_at(a, EM_M_PURP);
  evm_load_u32_at(a, EM_RO_MANIF + 120u); /* n */
  evm_dup(a, 1); evm_mstore_at(a, EM_M_K);
  evm_call1(a, b->fn_key_depth);
  evm_mstore_at(a, EM_M_D);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_M_D); evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_M_PLEN); /* width */

  /* Initialize 32-byte path headers in EM_MPATHS + 160*i for i = 0..n-1:
     [01 03 01 04 | 00000004 | be32(n) | 00000004 | be32(d) | 00000004 | be32(i) | be32(32*d)] */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, hdr_loop);
  evm_mload_at(a, EM_M_K); evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, hdr_done);
  /* pack 32-byte header word */
  evm_push_u64(a, UINT64_C(0x0103010400000004));
  evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_M_K); evm_push_u32(a, 160u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, 4u); evm_push_u32(a, 128u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_M_D); evm_push_u32(a, 96u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, 4u); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_M_D); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 160u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_MPATHS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, hdr_loop);
  evm_bind(a, hdr_done);

  /* Row 0 leaves & pads */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, leaf_loop);
  evm_mload_at(a, EM_M_PLEN); evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_done);
  evm_mload_at(a, EM_M_K); evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_pad);
  evm_mload_at(a, EM_M_IDX);
  evm_push_u32(a, 1u);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_RO_KEYS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_jump(a, leaf_next);
  evm_bind(a, leaf_pad);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 0); evm_push_u32(a, 0);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_bind(a, leaf_next);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, leaf_loop);
  evm_bind(a, leaf_done);

  /* For each level 0..d-1: record sibling row[(i>>lvl)^1] for all i<n, then build parent row */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_LVL);
  evm_bind(a, lvl_loop);
  evm_mload_at(a, EM_M_D); evm_mload_at(a, EM_M_LVL);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);

  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, rec_loop);
  evm_mload_at(a, EM_M_K); evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, rec_done);
  /* sibling = EM_MROW[((idx >> lvl) ^ 1) * 32] */
  evm_mload_at(a, EM_M_IDX); evm_mload_at(a, EM_M_LVL); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_XOR);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  /* dest = EM_MPATHS + 160*idx + 32 + 32*lvl */
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 160u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_MPATHS + 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, rec_loop);
  evm_bind(a, rec_done);

  evm_mload_at(a, EM_M_PLEN); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_mstore_at(a, EM_M_PLEN);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_IDX);
  evm_bind(a, nd_loop);
  evm_mload_at(a, EM_M_PLEN); evm_mload_at(a, EM_M_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, nd_done);
  evm_mload_at(a, EM_M_LVL);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 6u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 6u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW + 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_node);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_M_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_IDX);
  evm_jump(a, nd_loop);
  evm_bind(a, nd_done);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_LVL);
  evm_jump(a, lvl_loop);

  evm_bind(a, done);
  evm_mload_at(a, EM_MROW);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [call_digest256] : exact H_CALL over 1..6190 bytes */
static void emit_call_digest(EvmAsm *a, const EvmBase *b) {
  uint32_t loop = evm_new_label(a);
  uint32_t use_rem = evm_new_label(a);
  uint32_t have_n = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, b->fn_call_digest);
  /* [ret, ptr, len] */
  evm_mstore_at(a, EM_C_LEN);
  evm_mstore_at(a, EM_C_PTR);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_C_AT);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_C_IDX);

  evm_bind(a, loop);
  evm_mload_at(a, EM_C_LEN);
  evm_mload_at(a, EM_C_AT);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);

  /* rem = len - at; n = rem > 512 ? 512 : rem */
  evm_mload_at(a, EM_C_AT);
  evm_mload_at(a, EM_C_LEN);
  evm_op(a, EOP_SUB); /* rem */
  evm_push_u32(a, 512u);
  evm_dup(a, 2);
  evm_op(a, EOP_GT); /* rem > 512 */
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, use_rem);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 512u);
  evm_jump(a, have_n);
  evm_bind(a, use_rem);
  evm_bind(a, have_n);
  /* [ret, n] -> H_CALL_PART(idx, ptr+at, n) */
  evm_push_u32(a, H_CALL_PART);
  evm_push_u32(a, 2u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_C_IDX);
  evm_call1(a, b->fn_sponge_num);
  evm_mload_at(a, EM_C_PTR);
  evm_mload_at(a, EM_C_AT);
  evm_op(a, EOP_ADD);
  evm_dup(a, 2); /* n */
  evm_call2(a, b->fn_sponge_field);
  evm_call0(a, b->fn_sponge_finish);
  /* Store part digest at EM_CALL_PARTS + 32*idx */
  evm_mload_at(a, EM_C_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CALL_PARTS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  /* at += n; idx += 1 */
  evm_mload_at(a, EM_C_AT); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_C_AT);
  evm_mload_at(a, EM_C_IDX); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_C_IDX);
  evm_jump(a, loop);

  evm_bind(a, done);
  /* H_CALL(len, idx, EM_CALL_PARTS, 32*idx) */
  evm_push_u32(a, H_CALL);
  evm_push_u32(a, 3u);
  evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_C_LEN);
  evm_call1(a, b->fn_sponge_num);
  evm_mload_at(a, EM_C_IDX);
  evm_call1(a, b->fn_sponge_num);
  evm_push_u32(a, EM_CALL_PARTS);
  evm_mload_at(a, EM_C_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_call2(a, b->fn_sponge_field);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, stmt256] -> [fixture_proof256] = H_CHANNEL(verifier(32B) || stmt256(32B)) */
static void emit_fixture_proof(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_fixture_proof);
  /* [ret, stmt256] */
  evm_mstore_at(a, EM_WTMP3);
  evm_mload_at(a, EM_RO_MANIF + 128u);
  evm_mstore_at(a, EM_WTMP2);
  evm_push_u32(a, H_CHANNEL);
  evm_push_u32(a, 1u);
  evm_call2(a, b->fn_sponge_start);
  evm_push_u32(a, EM_WTMP2);
  evm_push_u32(a, 64u);
  evm_call2(a, b->fn_sponge_field);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, p1, p2, len] -> [0 or 1] : byte-exact memory equality */
static void emit_mem_eq(EvmAsm *a, const EvmBase *b) {
  uint32_t loop = evm_new_label(a);
  uint32_t tail = evm_new_label(a);
  uint32_t fail = evm_new_label(a);
  uint32_t ok = evm_new_label(a);

  evm_bind(a, b->fn_mem_eq);
  /* [ret, p1, p2, len] */
  evm_bind(a, loop);
  evm_push_u32(a, 32u);
  evm_dup(a, 2); /* len */
  evm_op(a, EOP_LT); /* len < 32 */
  evm_jumpi(a, tail);
  evm_dup(a, 3); evm_op(a, EOP_MLOAD);
  evm_dup(a, 3); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* len -= 32, p1 += 32, p2 += 32 */
  evm_push_u32(a, 32u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_swap(a, 1);
  evm_swap(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_swap(a, 2);
  evm_jump(a, loop);

  evm_bind(a, tail);
  /* Compare remaining 0..31 bytes by shifting right (32 - len)*8 bits */
  evm_dup(a, 1);
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, ok);
  evm_push_u32(a, 32u);
  evm_op(a, EOP_SUB); /* WAIT: stack top=32, second=len -> 32 - len! */
  evm_push_u32(a, 3u);
  evm_op(a, EOP_SHL); /* sh = (32 - len) * 8 */
  /* [ret, p1, p2, sh] */
  evm_dup(a, 3); evm_op(a, EOP_MLOAD); evm_dup(a, 2); evm_op(a, EOP_SHR);
  evm_dup(a, 3); evm_op(a, EOP_MLOAD); evm_dup(a, 3); evm_op(a, EOP_SHR);
  evm_op(a, EOP_EQ);
  /* [ret, p1, p2, sh, eq] */
  evm_swap(a, 3); evm_op(a, EOP_POP); /* [ret, eq, p2, sh] */
  evm_op(a, EOP_POP);
  evm_op(a, EOP_POP); /* [ret, eq] */
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, ok);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [code] -> RETURN abi.encode(bytes) of length 1 (96 bytes: offset 0x20, len 1, byte<<248; terminal!) */
static void emit_return_refusal(EvmAsm *a, const EvmBase *b) {
  evm_bind(a, b->fn_return_refusal);
  evm_push_u32(a, 32u); evm_mstore_at(a, EM_OUT);
  evm_push_u32(a, 1u);  evm_mstore_at(a, EM_OUT + 32u);
  evm_push_u32(a, 248u); evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_OUT + 64u);
  evm_push_u32(a, 96u);
  evm_push_u32(a, EM_OUT);
  evm_op(a, EOP_RETURN);
}

/* [op, payload_len] -> RETURN abi.encode(00 01 03 (op+8) 01 be32(payload_len) || payload)
   Payload bytes are ALREADY written at EM_PAY (EM_OUT + 73)! Terminal! */
static void emit_return_ok(EvmAsm *a, const EvmBase *b, int is_s9) {
  evm_bind(a, b->fn_return_ok);
  /* [op, plen] */
  /* Zero trailing 32-byte word right after payload so ABI padding is strictly 0. */
  evm_push_u32(a, 0);
  evm_dup(a, 2); /* plen */
  evm_push_u32(a, EM_PAY);
  evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);

  if (is_s9) {
    /* Pack 9-byte header [00,01,03,op+8,01,be32(plen)] into EM_WTMP0 and MCOPY 9 bytes to EM_OUT+64. */
    evm_push_u32(a, 0x0103u); evm_push_u32(a, 232u); evm_op(a, EOP_SHL);
    evm_dup(a, 3); evm_push_u32(a, 8u); evm_op(a, EOP_ADD);
    evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_push_u32(a, 1u); evm_push_u32(a, 216u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_dup(a, 2); evm_push_u32(a, 184u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_mstore_at(a, EM_WTMP0);
    evm_push_u32(a, 9u); evm_push_u32(a, EM_WTMP0); evm_push_u32(a, EM_OUT + 64u);
    evm_op(a, EOP_MCOPY);
  } else {
  /* Write 9-byte S5 success header at EM_OUT + 64:
     bytes 0..8 = [0x00, 0x01, 0x03, op+8, 0x01, be32(plen)]
     Use MSTORE8 for byte 8 or write 32-byte word BEFORE payload? Payload is ALREADY at EM_OUT+73!
     So write each of the 9 header bytes with MSTORE8 (9*3 gas = 27 gas, zero overlap with EM_PAY!). */
  evm_push_u32(a, 0u);  evm_push_u32(a, EM_OUT + 64u); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 1u);  evm_push_u32(a, EM_OUT + 65u); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 3u);  evm_push_u32(a, EM_OUT + 66u); evm_op(a, EOP_MSTORE8);
  evm_dup(a, 2); evm_push_u32(a, 8u); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_OUT + 67u); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 1u);  evm_push_u32(a, EM_OUT + 68u); evm_op(a, EOP_MSTORE8);
  evm_dup(a, 1); evm_push_u32(a, 24u); evm_op(a, EOP_SHR);
  evm_push_u32(a, EM_OUT + 69u); evm_op(a, EOP_MSTORE8);
  evm_dup(a, 1); evm_push_u32(a, 16u); evm_op(a, EOP_SHR);
  evm_push_u32(a, EM_OUT + 70u); evm_op(a, EOP_MSTORE8);
  evm_dup(a, 1); evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_push_u32(a, EM_OUT + 71u); evm_op(a, EOP_MSTORE8);
  evm_dup(a, 1);
  evm_push_u32(a, EM_OUT + 72u); evm_op(a, EOP_MSTORE8);
  }

  /* ABI header: offset=32, length=9+plen, total_size = 64 + ((9+plen+31) & ~31) */
  evm_push_u32(a, 32u); evm_mstore_at(a, EM_OUT);
  evm_push_u32(a, 9u); evm_op(a, EOP_ADD); /* ans_len = 9 + plen */
  evm_dup(a, 1); evm_mstore_at(a, EM_OUT + 32u);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_push_u32(a, 64u); evm_op(a, EOP_ADD); /* total_size */
  evm_swap(a, 1); evm_op(a, EOP_POP); /* drop op */
  evm_push_u32(a, EM_OUT);
  evm_op(a, EOP_RETURN);
}

/* Compact S9 checkpoint Merkle tree builder (fn_merkle_ckpt). */
static void emit_merkle_ckpt_and_keys_s9(EvmAsm *a, const EvmBase *b) {
  uint32_t non_empty = evm_new_label(a);
  uint32_t leaf_loop = evm_new_label(a), leaf_pad = evm_new_label(a);
  uint32_t leaf_next = evm_new_label(a), leaf_done = evm_new_label(a);
  uint32_t lvl_loop = evm_new_label(a);
  uint32_t nd_loop = evm_new_label(a), nd_done = evm_new_label(a), done = evm_new_label(a);

  evm_bind(a, b->fn_merkle_ckpt);
  evm_dup(a, 1); evm_jumpi(a, non_empty);
  evm_op(a, EOP_POP);
  evm_push_u32(a, H_CHECKPOINT); evm_push_u32(a, 2u); evm_call2(a, b->fn_sponge_start);
  evm_mload_at(a, EM_RO_INST); evm_call1(a, b->fn_sponge_word32);
  evm_push_u32(a, 0); evm_call1(a, b->fn_sponge_num);
  evm_call0(a, b->fn_sponge_finish);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, non_empty);
  evm_mstore_at(a, EM_M_K);
  evm_push_u32(a, H_CHECKPOINT); evm_mstore_at(a, EM_M_PURP);
  evm_mload_at(a, EM_M_K); evm_call1(a, b->fn_key_depth); evm_mstore_at(a, EM_M_D);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_M_D); evm_op(a, EOP_SHL); evm_mstore_at(a, EM_M_PLEN);

  evm_push_u32(a, 0); /* [ret, idx] */
  evm_bind(a, leaf_loop);
  evm_mload_at(a, EM_M_PLEN); evm_dup(a, 2); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_done);
  evm_mload_at(a, EM_M_K); evm_dup(a, 2); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, leaf_pad);
  evm_dup(a, 1); evm_push_u32(a, 1u);
  evm_dup(a, 3); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_jump(a, leaf_next);
  evm_bind(a, leaf_pad);
  evm_dup(a, 1); evm_push_u32(a, 0); evm_push_u32(a, 0);
  evm_call3(a, b->fn_hash_leaf_or_pad);
  evm_bind(a, leaf_next);
  evm_dup(a, 2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, leaf_loop);
  evm_bind(a, leaf_done);
  evm_op(a, EOP_POP);

  evm_push_u32(a, 0); evm_mstore_at(a, EM_M_LVL);
  evm_bind(a, lvl_loop);
  evm_mload_at(a, EM_M_D); evm_mload_at(a, EM_M_LVL); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);

  evm_mload_at(a, EM_M_PLEN); evm_push_u32(a, 1u); evm_op(a, EOP_SHR); evm_mstore_at(a, EM_M_PLEN);
  evm_push_u32(a, 0); /* [ret, idx] */
  evm_bind(a, nd_loop);
  evm_mload_at(a, EM_M_PLEN); evm_dup(a, 2); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, nd_done);
  evm_mload_at(a, EM_M_LVL);
  evm_dup(a, 2); evm_push_u32(a, 6u); evm_op(a, EOP_SHL); evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_op(a, EOP_MLOAD);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call3(a, b->fn_hash_node);
  evm_dup(a, 2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_MROW); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, nd_loop);
  evm_bind(a, nd_done);
  evm_op(a, EOP_POP);
  evm_mload_at(a, EM_M_LVL); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_M_LVL);
  evm_jump(a, lvl_loop);

  evm_bind(a, done);
  evm_mload_at(a, EM_MROW);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

void evm_emit_base_ex(EvmAsm *a, EvmBase *b, int is_s9) {
  b->lbl_ro_data        = evm_new_label(a);
  b->fn_pow7            = is_s9 ? 0u : evm_new_label(a);
  b->fn_ext_mat         = evm_new_label(a);
  b->fn_int_mat         = is_s9 ? 0u : evm_new_label(a);
  b->fn_full4           = evm_new_label(a);
  b->fn_permute         = evm_new_label(a);
  b->fn_sponge_init     = evm_new_label(a);
  b->fn_sponge_absorb   = evm_new_label(a);
  b->fn_sponge_start    = evm_new_label(a);
  b->fn_sponge_field    = evm_new_label(a);
  b->fn_sponge_num      = evm_new_label(a);
  b->fn_sponge_word32   = evm_new_label(a);
  b->fn_sponge_finish   = evm_new_label(a);
  b->fn_canonical       = evm_new_label(a);
  b->fn_popcount        = evm_new_label(a);
  b->fn_key_depth       = evm_new_label(a);
  b->fn_hash_leaf_or_pad= evm_new_label(a);
  b->fn_hash_node       = evm_new_label(a);
  b->fn_merkle_verify   = evm_new_label(a);
  b->fn_merkle_ckpt     = evm_new_label(a);
  b->fn_merkle_all_keys = is_s9 ? 0u : evm_new_label(a);
  b->fn_mpath_hdr       = is_s9 ? evm_new_label(a) : 0u;
  b->fn_call_digest     = evm_new_label(a);
  b->fn_fixture_proof   = is_s9 ? 0u : evm_new_label(a);
  b->fn_mem_eq          = evm_new_label(a);
  b->fn_return_refusal  = evm_new_label(a);
  b->fn_return_ok       = evm_new_label(a);

  emit_pow7(a, b->fn_pow7, is_s9);
  emit_ext_mat(a, b->fn_ext_mat, is_s9);
  emit_int_mat(a, b->fn_int_mat, is_s9);
  emit_full4(a, b, is_s9);
  emit_permute(a, b, is_s9);
  emit_sponge_init(a, b, is_s9);
  emit_sponge_absorb(a, b, is_s9);
  emit_sponge_start(a, b);
  emit_sponge_field(a, b);
  emit_sponge_num(a, b);
  emit_sponge_word32(a, b);
  emit_sponge_finish(a, b);
  emit_canonical(a, b, is_s9);
  emit_popcount(a, b);
  emit_key_depth(a, b);
  if (is_s9) {
    uint32_t fn_m_start = evm_new_label(a), do_pad = evm_new_label(a), finish = evm_new_label(a);
    /* fn_hash_leaf_or_pad: [ret, idx, is_leaf, item256] -> [digest256] */
    evm_bind(a, b->fn_hash_leaf_or_pad);
    evm_swap(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, do_pad);
    evm_swap(a, 1); /* [ret, item256, idx] */
    evm_push_u32(a, H_LEAF); evm_push_u32(a, 3u); evm_call3(a, fn_m_start);
    evm_call1(a, b->fn_sponge_word32);
    evm_jump(a, finish);
    evm_bind(a, do_pad);
    evm_op(a, EOP_POP); /* [ret, idx] */
    evm_push_u32(a, H_PAD); evm_push_u32(a, 2u); evm_call3(a, fn_m_start);
    evm_jump(a, finish);
    /* fn_hash_node: [ret, level, left256, right256] -> [digest256] */
    evm_bind(a, b->fn_hash_node);
    evm_mstore_at(a, EM_WTMP3); evm_mstore_at(a, EM_WTMP2);
    evm_push_u32(a, H_NODE); evm_push_u32(a, 4u); evm_call3(a, fn_m_start);
    evm_mload_at(a, EM_WTMP2); evm_call1(a, b->fn_sponge_word32);
    evm_mload_at(a, EM_WTMP3); evm_call1(a, b->fn_sponge_word32);
    evm_bind(a, finish);
    evm_call0(a, b->fn_sponge_finish);
    evm_swap(a, 1); evm_op(a, EOP_JUMP);
    /* fn_m_start: [ret, num, tag, cnt] -> [] */
    evm_bind(a, fn_m_start);
    evm_call2(a, b->fn_sponge_start);
    evm_mload_at(a, EM_M_PURP); evm_push_u32(a, 248u); evm_op(a, EOP_SHL); evm_mstore_at(a, EM_WTMP1);
    evm_push_u32(a, EM_WTMP1); evm_push_u32(a, 1u); evm_call2(a, b->fn_sponge_field);
    evm_call1(a, b->fn_sponge_num);
    evm_op(a, EOP_JUMP);
  } else {
    emit_hash_leaf_or_pad(a, b);
    emit_hash_node(a, b);
  }
  emit_merkle_verify(a, b, is_s9);
  if (is_s9) {
    /* fn_mpath_hdr: [ret] -> [32B path envelope header for EM_M_PURP, EM_M_K, EM_M_D, EM_M_IDX] */
    evm_bind(a, b->fn_mpath_hdr);
    evm_push_u64(a, UINT64_C(0x0103000400000004)); evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
    evm_mload_at(a, EM_M_PURP); evm_push_u32(a, 232u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_mload_at(a, EM_M_K);    evm_push_u32(a, 160u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_push_u32(a, 4u);        evm_push_u32(a, 128u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_mload_at(a, EM_M_D);    evm_push_u32(a, 96u);  evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_push_u32(a, 4u);        evm_push_u32(a, 64u);  evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_mload_at(a, EM_M_IDX);  evm_push_u32(a, 32u);  evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_mload_at(a, EM_M_D);    evm_push_u32(a, 5u);   evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
    evm_swap(a, 1); evm_op(a, EOP_JUMP);
    emit_merkle_ckpt_and_keys_s9(a, b);
  } else {
    emit_merkle_ckpt(a, b);
    emit_merkle_all_keys(a, b);
  }
  emit_call_digest(a, b);
  if (!is_s9) emit_fixture_proof(a, b);
  emit_mem_eq(a, b);
  emit_return_refusal(a, b);
  emit_return_ok(a, b, is_s9);
}

void evm_emit_base(EvmAsm *a, EvmBase *b) {
  evm_emit_base_ex(a, b, 0);
}
