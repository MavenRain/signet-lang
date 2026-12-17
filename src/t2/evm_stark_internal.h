#ifndef SIGNET_T2_EVM_STARK_INTERNAL_H
#define SIGNET_T2_EVM_STARK_INTERNAL_H

#include "t2/evm_stark.h"
#include "base/field.h"

#define S_SCR(k) (EM_S9_S0 + 32u * (uint32_t)(k))

/* Common tiny EVM emission helpers shared between evm_stark.c and evm_stark_air.c. */

static inline void s9_push_p(EvmAsm *a) {
  evm_mload_at(a, EM_S9_RO_BASE);
}

static inline void s9_load_u64_be(EvmAsm *a, uint32_t addr) {
  evm_mload_at(a, addr);
  evm_push_u32(a, 192u);
  evm_op(a, EOP_SHR);
}

static inline void s9_load_u64_be_dyn(EvmAsm *a) {
  evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 192u);
  evm_op(a, EOP_SHR);
}

static inline void s9_load_u8_at(EvmAsm *a, uint32_t addr) {
  evm_mload_at(a, addr);
  evm_push_u32(a, 248u);
  evm_op(a, EOP_SHR);
}

/* [a, b] -> [(a - b) mod GOLD_P] (a, b < GOLD_P) */
static inline void s9_gold_sub(EvmAsm *a) {
  /* stack: [a, b] -> push P, SUB => [a, P-b], push P, SWAP2 => [P, P-b, a], ADDMOD */
  s9_push_p(a);
  evm_op(a, EOP_SUB);
  s9_push_p(a);
  evm_swap(a, 2);
  evm_op(a, EOP_ADDMOD);
}

/* [val] -> [] : store scalar (val, 0, 0) at Ext DST */
static inline void s9_set_scalar_at(EvmAsm *a, uint32_t dst) {
  evm_mstore_at(a, dst);
  evm_push_u32(a, 0); evm_mstore_at(a, dst + 32u);
  evm_push_u32(a, 0); evm_mstore_at(a, dst + 64u);
}

/* [dst, val] -> [] : store scalar (val, 0, 0) at dynamic Ext DST */
static inline void s9_set_scalar_dyn(EvmAsm *a) {
  /* [dst, val] */
  evm_dup(a, 2); evm_op(a, EOP_MSTORE); /* [dst] */
  evm_push_u32(a, 0); evm_dup(a, 2); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
}

typedef struct {
  uint32_t exec;
  uint32_t issue;
  uint32_t share;
  uint32_t present;
} S9ProgOff;

/* Pack AIR VM bytecode programs into OUT (starting at offset 0 of prog area) and populate OFF. */
uint32_t s9_pack_air_progs(uint8_t *out, S9ProgOff *off);

/* Emit all vertical Poseidon2 AIR evaluation subroutines (evm_stark_air.c). */
void emit_evm_stark_air(EvmAsm *a, const EvmStark *s);

#endif
