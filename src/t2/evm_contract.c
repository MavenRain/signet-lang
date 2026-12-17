#include "t2/evm_base.h"
#include "t2/evm_contract_s9.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "base/field.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  EvmBase base;
  uint32_t fn_check_zero_pad;
  uint32_t fn_decode_one_bytes;
  uint32_t fn_decode_two_bytes;
  uint32_t fn_decode_verify_args;
  uint32_t fn_allows;
  uint32_t fn_check_site_shape;
  uint32_t fn_check_req_shape;
  uint32_t fn_check_key_path;
  uint32_t fn_check_share_shape;
  uint32_t fn_check_cert_shape;
  uint32_t fn_pack_mask_mem;
  uint32_t fn_slot_lookup;
  uint32_t fn_load_hdr;
  uint32_t fn_check_req_ctx;
  uint32_t fn_hash_issue;
  uint32_t fn_check_share_chal_rec;
  uint32_t fn_load_ordered_recs;
  uint32_t fn_compute_slot_hash;
  uint32_t fn_compute_state_root;
  uint32_t fn_check_proposal;

  uint32_t h_issue;
  uint32_t h_share;
  uint32_t h_combine;
  uint32_t h_abort;
  uint32_t h_expire;
  uint32_t h_read;
  uint32_t h_verify;
  uint32_t h_terminal_commit;
} EvmContract;

/* Helper: jump to terminal refusal code (ONLY called from top-level handlers!). */
static void emit_refuse(EvmAsm *a, const EvmContract *c, uint32_t code) {
  evm_push_u32(a, code);
  evm_jump(a, c->base.fn_return_refusal);
}

/* Helper: load u32 from EM_RO_MANIF + off */
static void emit_manif_u32(EvmAsm *a, uint32_t off) {
  evm_load_u32_at(a, EM_RO_MANIF + off);
}

/* Helper: load packed slot meta field ((meta >> shift) & 0xffffffff) */
static void emit_meta_u32(EvmAsm *a, uint32_t shift) {
  evm_mload_at(a, EM_P_META);
  if (shift) {
    evm_push_u32(a, shift);
    evm_op(a, EOP_SHR);
  }
  evm_push_u32(a, 0xffffffffu);
  evm_op(a, EOP_AND);
}

/* Helper: write u32 at mem[addr] in top 4 bytes (shifts << 224 and MSTORE; overwrites 32B) */
static void emit_mstore_u32_be(EvmAsm *a, uint32_t addr) {
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, addr);
}

/* [ret, cd_off, pad_len] -> [0 or 1] : checks pad_len (0..31) calldata bytes are zero. */
static void emit_check_zero_pad(EvmAsm *a, const EvmContract *c) {
  uint32_t ok = evm_new_label(a);
  evm_bind(a, c->fn_check_zero_pad);
  /* [ret, cd_off, pad_len] */
  evm_dup(a, 1);
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, ok);
  /* sh = (32 - pad_len) * 8 */
  evm_push_u32(a, 32u);
  evm_op(a, EOP_SUB);
  evm_push_u32(a, 3u);
  evm_op(a, EOP_SHL); /* [ret, cd_off, sh] */
  evm_swap(a, 1);
  evm_op(a, EOP_CALLDATALOAD); /* [ret, sh, word] */
  evm_swap(a, 1);
  evm_op(a, EOP_SHR);
  evm_op(a, EOP_ISZERO);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, ok);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : canonical ABI decode read(bytes wire) into EM_WIRE / EM_WIRE_LEN. */
static void emit_decode_one_bytes(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_decode_one_bytes);
  /* Require CALLDATASIZE >= 68 */
  evm_push_u32(a, 68u);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_LT);
  evm_jumpi(a, fail);
  /* off0 == 32 */
  evm_push_u32(a, 4u); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 32u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* len0 <= S5_CALL_MAX (6190) */
  evm_push_u32(a, 36u); evm_op(a, EOP_CALLDATALOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WIRE_LEN);
  evm_push_u32(a, S5_CALL_MAX);
  evm_swap(a, 1);
  evm_op(a, EOP_GT); /* len0 > 6190 */
  evm_jumpi(a, fail);
  /* padded0 = (len0 + 31) & ~31; check 68 + padded0 == CALLDATASIZE */
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP0); /* padded0 */
  evm_push_u32(a, 68u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* check zero padding */
  evm_push_u32(a, 68u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_zero_pad);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* zero trailing word + CALLDATACOPY wire */
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 68u);
  evm_push_u32(a, EM_WIRE);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : canonical ABI decode op(bytes wire, bytes prop). */
static void emit_decode_two_bytes(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_decode_two_bytes);
  /* Require CALLDATASIZE >= 132 (4 + 64 head + 32 len0 + 32 len1) */
  evm_push_u32(a, 132u);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_LT);
  evm_jumpi(a, fail);
  /* off0 == 64 */
  evm_push_u32(a, 4u); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 64u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* len0 = CALLDATALOAD(68) <= 6190 */
  evm_push_u32(a, 68u); evm_op(a, EOP_CALLDATALOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WIRE_LEN);
  evm_push_u32(a, S5_CALL_MAX); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* padded0 = (len0 + 31) & ~31 */
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_mstore_at(a, EM_WTMP0); /* padded0 */
  /* off1 == 96 + padded0 */
  evm_push_u32(a, 36u); evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, EM_WTMP0); evm_push_u32(a, 96u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1); /* off1 */
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Require 4 + off1 + 32 <= CALLDATASIZE */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP2); /* prop_data_cd = 4 + off1 + 32 */
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_LT); /* CALLDATASIZE < prop_data_cd */
  evm_jumpi(a, fail);
  /* len1 = CALLDATALOAD(4 + off1) <= 512 */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_PROP_LEN);
  evm_push_u32(a, 512u); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* padded1 = (len1 + 31) & ~31 */
  evm_mload_at(a, EM_PROP_LEN);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_mstore_at(a, EM_WTMP3); /* padded1 */
  /* Exact total CALLDATASIZE == prop_data_cd + padded1 */
  evm_mload_at(a, EM_WTMP2); evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Zero pad check on wire and prop */
  evm_push_u32(a, 100u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_zero_pad);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP2); evm_mload_at(a, EM_PROP_LEN); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_PROP_LEN); evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_zero_pad);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Copy wire to EM_WIRE and prop to EM_PROP */
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 100u);
  evm_push_u32(a, EM_WIRE);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_PROP); evm_mload_at(a, EM_PROP_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_PROP_LEN);
  evm_mload_at(a, EM_WTMP2);
  evm_push_u32(a, EM_PROP);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : canonical ABI decode verify(bytes,bytes32,bytes32,bytes32,bytes). */
static void emit_decode_verify_args(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_decode_verify_args);
  /* Require CALLDATASIZE >= 4 + 160 + 64 = 228 */
  evm_push_u32(a, 228u);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_LT);
  evm_jumpi(a, fail);
  /* off0 == 160 */
  evm_push_u32(a, 4u); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 160u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* load expMsg, expAud, expChal */
  evm_push_u32(a, 36u); evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_MSG);
  evm_push_u32(a, 68u); evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_AUD);
  evm_push_u32(a, 100u); evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_CHAL);
  /* len0 = CALLDATALOAD(164) <= 6190 */
  evm_push_u32(a, 164u); evm_op(a, EOP_CALLDATALOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WIRE_LEN);
  evm_push_u32(a, S5_CALL_MAX); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_mstore_at(a, EM_WTMP0); /* padded0 */
  /* off1 = CALLDATALOAD(132) == 192 + padded0 */
  evm_push_u32(a, 132u); evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, EM_WTMP0); evm_push_u32(a, 192u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1); /* off1 */
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Require 4 + off1 + 32 <= CALLDATASIZE */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP2); /* proof_data_cd */
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_LT);
  evm_jumpi(a, fail);
  /* len1 = CALLDATALOAD(4 + off1) <= 512 */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_V_PROOF_LEN);
  evm_push_u32(a, 512u); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_V_PROOF_LEN);
  evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND);
  evm_mstore_at(a, EM_WTMP3); /* padded1 */
  /* Exact CALLDATASIZE == proof_data_cd + padded1 */
  evm_mload_at(a, EM_WTMP2); evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATASIZE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Zero pad check on wire and proof */
  evm_push_u32(a, 196u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_zero_pad);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP2); evm_mload_at(a, EM_V_PROOF_LEN); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_V_PROOF_LEN); evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_zero_pad);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* Copy wire and proof */
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_push_u32(a, 196u);
  evm_push_u32(a, EM_WIRE);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_PROP); evm_mload_at(a, EM_V_PROOF_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_V_PROOF_LEN);
  evm_mload_at(a, EM_WTMP2);
  evm_push_u32(a, EM_PROP);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, issuer] -> [0 or 1] : issuer != 0 && (issuer == rules.issuer || issuer == rules.other) */
static void emit_allows(EvmAsm *a, const EvmContract *c) {
  uint32_t no = evm_new_label(a);
  evm_bind(a, c->fn_allows);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, no);
  evm_dup(a, 1); evm_load_u32_at(a, EM_RO_RULES + 4u); evm_op(a, EOP_EQ);
  evm_swap(a, 1); evm_load_u32_at(a, EM_RO_RULES + 8u); evm_op(a, EOP_EQ);
  evm_op(a, EOP_OR);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, no);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr] -> [0 or 1] : exact s5_site_valid on 52 bytes at ptr. */
static void emit_check_site_shape(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  uint32_t mode0 = evm_new_label(a);
  uint32_t mode_ok = evm_new_label(a);

  evm_bind(a, c->fn_check_site_shape);
  evm_mstore_at(a, EM_P_TMP_PTR);
  /* canonical program digest (0..31) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* contract != 0 (+40) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 40u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* retained in 1..4 (+44) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 44u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP0);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, S5_SLOTS); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* leaves in 1..4 (+48) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 48u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP0);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, S5_LEAVES); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* mode (+32) & chain (+36): (mode == 1 && chain != 0) || (mode == 0 && chain == 0) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, mode0);
  evm_push_u32(a, 1u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_jump(a, mode_ok);

  evm_bind(a, mode0);
  evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_jumpi(a, fail);

  evm_bind(a, mode_ok);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr] -> [0 or 1] : exact s5_request_shape on 204 bytes at ptr. */
static void emit_check_req_shape(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_req_shape);
  evm_mstore_at(a, EM_P_HDR_W0);
  /* site (0..51) */
  evm_mload_at(a, EM_P_HDR_W0);
  evm_call1(a, c->fn_check_site_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* canonical policy (+52), root (+84), commitment (+140), binding (+172) */
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 52u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 84u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 140u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 172u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* n (+116), t (+120): 1 <= t <= n <= 16 */
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 116u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mstore_at(a, EM_WTMP0); /* n */
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 120u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mstore_at(a, EM_WTMP1); /* t */
  evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP0); evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_GT); evm_jumpi(a, fail); /* t > n */
  evm_push_u32(a, S4_LEAVES); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail); /* n > 16 */
  /* issuer (+124) != 0, aborter (+136) != 0 */
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 124u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 136u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_key_path validation. */
static void emit_check_key_path(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  uint32_t sib_loop = evm_new_label(a);
  uint32_t ok = evm_new_label(a);

  evm_bind(a, c->fn_check_key_path);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_TMP_PTR);
  /* 32 <= len <= 160 */
  evm_push_u32(a, 32u); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_push_u32(a, S4_PATH_CAP); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* header == 0x01030104 */
  evm_mload_at(a, EM_P_TMP_PTR); evm_load_u32_dyn(a);
  evm_push_u32(a, 0x01030104u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* field 0: len == 4, k in 1..16 */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mstore_at(a, EM_WTMP0); /* k */
  evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, S4_LEAVES); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* field 1: len == 4, d == fn_key_depth(k) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP0); evm_call1(a, c->base.fn_key_depth);
  evm_mstore_at(a, EM_WTMP1); /* d */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 16u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* field 2: len == 4, idx < k */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 20u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_push_u32(a, 4u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP0);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* field 3: len == 32*d AND total len == 32 + 32*d */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 28u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_EQ);
  evm_swap(a, 2); evm_op(a, EOP_EQ); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* check all d siblings canonical */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_WTMP2); /* lvl */
  evm_bind(a, sib_loop);
  evm_mload_at(a, EM_WTMP1); evm_mload_at(a, EM_WTMP2);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_WTMP2);
  evm_jump(a, sib_loop);

  evm_bind(a, ok);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_read_share + s5_share_shape. */
static void emit_check_share_shape(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  unsigned k;
  evm_bind(a, c->fn_check_share_shape);
  evm_mstore_at(a, EM_P_SH_LEN);
  evm_mstore_at(a, EM_P_SH_PTR);
  /* 164 <= len <= 324 */
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_push_u32(a, S5_SHARE_MAX); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  /* 5 canonical digests at +4, +36, +68, +100, +132 */
  for (k = 0; k < 5u; ++k) {
    evm_mload_at(a, EM_P_SH_PTR);
    evm_push_u32(a, 4u + 32u * k); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_call1(a, c->base.fn_canonical);
    evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  }
  /* key path at +164, len - 164 */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_call2(a, c->fn_check_key_path);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_parse_certificate + s5_certificate_shape. */
static void emit_check_cert_shape(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  uint32_t m1 = evm_new_label(a);
  uint32_t have_m = evm_new_label(a);
  uint32_t d_loop = evm_new_label(a);
  uint32_t ok = evm_new_label(a);

  evm_bind(a, c->fn_check_cert_shape);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_TMP_PTR);
  /* len >= 12 */
  evm_push_u32(a, 12u); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  /* n (+0), t (+4), k (+8) */
  evm_mload_at(a, EM_P_TMP_PTR); evm_load_u32_dyn(a); evm_mstore_at(a, EM_WTMP0); /* n */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mstore_at(a, EM_WTMP1); /* t */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mstore_at(a, EM_WTMP2); /* k */
  /* 1 <= n <= 16, 1 <= t <= k <= n */
  evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, S4_LEAVES); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP1); evm_mload_at(a, EM_WTMP2); evm_op(a, EOP_LT); evm_jumpi(a, fail); /* k < t */
  evm_mload_at(a, EM_WTMP0); evm_mload_at(a, EM_WTMP2); evm_op(a, EOP_GT); evm_jumpi(a, fail); /* k > n */
  /* mlen = (n > 8) ? 2 : 1; mask = b0 + (n > 8 ? 256*b1 : 0) */
  evm_push_u32(a, 8u); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, m1);
  /* 2-byte mask */
  evm_push_u32(a, 2u); evm_mstore_at(a, EM_WTMP3); /* mlen = 2 */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 0); evm_op(a, EOP_BYTE); /* [word, b0] */
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_BYTE); /* [b0, b1] */
  evm_push_u32(a, 8u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_jump(a, have_m);

  evm_bind(a, m1);
  evm_push_u32(a, 1u); evm_mstore_at(a, EM_WTMP3); /* mlen = 1 */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 0); evm_op(a, EOP_BYTE);

  evm_bind(a, have_m);
  /* [ret, mask] -> save mask first so fail has clean [ret] stack! */
  evm_mstore_at(a, EM_P_HDR_W0);
  evm_mload_at(a, EM_P_HDR_W0); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_SHR);
  evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_HDR_W0); evm_call1(a, c->base.fn_popcount);
  evm_mload_at(a, EM_WTMP2); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* exact len == 12 + mlen + 32*(6 + k) */
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 6u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_WTMP1); /* dcount = 6 + k */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_push_u32(a, 12u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* check all 6 + k digests starting at ptr + 12 + mlen canonical */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_WTMP0); /* base digest ptr */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_WTMP2); /* i */
  evm_bind(a, d_loop);
  evm_mload_at(a, EM_WTMP1); evm_mload_at(a, EM_WTMP2);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_mload_at(a, EM_WTMP0);
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_WTMP2);
  evm_jump(a, d_loop);

  evm_bind(a, ok);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}


/* [ret, mask, dst] -> [mlen] : pack mask into 1 or 2 bytes at dst using immutable n. */
static void emit_pack_mask_mem(EvmAsm *a, const EvmContract *c) {
  uint32_t one = evm_new_label(a);
  evm_bind(a, c->fn_pack_mask_mem);
  /* [ret, mask, dst] */
  evm_dup(a, 2); /* mask */
  evm_dup(a, 2); /* dst */
  evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 8u);
  emit_manif_u32(a, 120u); /* n */
  evm_op(a, EOP_GT); /* n > 8 */
  evm_op(a, EOP_ISZERO);
  evm_jumpi(a, one);
  /* 2nd byte: (mask >> 8) at dst + 1 */
  evm_swap(a, 1); /* [ret, dst, mask] */
  evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_swap(a, 1); /* [ret, hi, dst] */
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 2u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, one);
  evm_op(a, EOP_POP);
  evm_op(a, EOP_POP);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, issuer, id] -> [pos] : slot lookup keyed by keccak256(0x01 || instance || issuer || id). */
static void emit_slot_lookup(EvmAsm *a, const EvmContract *c) {
  uint32_t no_slot = evm_new_label(a);
  evm_bind(a, c->fn_slot_lookup);
  /* [ret, issuer, id] */
  /* word0 at EM_WTMP0 = (0x01 << 248) | (EM_RO_INST >> 8) */
  evm_push_u32(a, 1u); evm_push_u32(a, 248u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_RO_INST); evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_WTMP0);
  /* word1 at EM_WTMP1 = ((EM_RO_INST & 0xff) << 248) | (issuer << 216) | (id << 184) */
  evm_mload_at(a, EM_RO_INST); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND);
  evm_push_u32(a, 248u); evm_op(a, EOP_SHL);
  evm_swap(a, 2); /* [ret, word1_p0, id, issuer] */
  evm_push_u32(a, 216u); evm_op(a, EOP_SHL);
  evm_swap(a, 2); /* [ret, issuer<<216, id, word1_p0] */
  evm_op(a, EOP_SWAP1); /* [ret, issuer<<216, word1_p0, id] */
  evm_push_u32(a, 184u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_WTMP1);
  /* key = KECCAK256(EM_WTMP0, 41) */
  evm_push_u32(a, 41u);
  evm_push_u32(a, EM_WTMP0);
  evm_op(a, EOP_KECCAK256);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOT_KEY);
  evm_op(a, EOP_SLOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOT_POS);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, no_slot);
  /* EM_P_SLOT_BASE = ES_SLOT_BASE + ES_SLOT_STRIDE * (pos - 1) */
  evm_dup(a, 1);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_P_SLOT_BASE);

  evm_bind(a, no_slot);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : load header counts, checkpoint, and before state root from storage. */
static void emit_load_hdr(EvmAsm *a, const EvmContract *c) {
  evm_bind(a, c->fn_load_hdr);
  evm_push_u32(a, ES_HDR_COUNTS); evm_op(a, EOP_SLOAD);
  evm_dup(a, 1); evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND); evm_mstore_at(a, EM_P_USED);
  evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_SHR);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND); evm_mstore_at(a, EM_P_RES);
  evm_push_u32(a, 64u); evm_op(a, EOP_SHR);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND); evm_mstore_at(a, EM_P_CNT);
  evm_push_u32(a, ES_HDR_CHECKPOINT); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_CKPT);
  evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_BEFORE);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : verify CHAINID, site, policy, root, n, t, and H_REQUEST for EM_WIRE + 8. */
static void emit_check_req_ctx(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_req_ctx);
  /* CHAINID == manif.site.chain */
  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* site (52 B) == EM_RO_MANIF + 4 */
  evm_push_u32(a, EM_WIRE + 8u);
  evm_push_u32(a, EM_RO_MANIF + 4u);
  evm_push_u32(a, S5_SITE_BYTES);
  evm_call3(a, c->base.fn_mem_eq);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* policy (+52 -> EM_WIRE+60), root (+84 -> EM_WIRE+92), n (+116 -> EM_WIRE+124), t (+120 -> EM_WIRE+128) */
  evm_mload_at(a, EM_WIRE + 60u); evm_mload_at(a, EM_RO_MANIF + 56u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WIRE + 92u); evm_mload_at(a, EM_RO_MANIF + 88u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_load_u32_at(a, EM_WIRE + 124u); emit_manif_u32(a, 120u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_load_u32_at(a, EM_WIRE + 128u); emit_manif_u32(a, 124u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  /* Compute H_REQUEST (16 fields; commitment BEFORE aborter, matching s5_bind!) */
  evm_push_u32(a, H_REQUEST); evm_push_u32(a, 16u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 36u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 40u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 44u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 48u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 52u); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 120u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->base.fn_sponge_num); /* issuer */
  evm_load_u32_at(a, EM_WIRE + 136u); evm_call1(a, c->base.fn_sponge_num); /* id */
  evm_load_u32_at(a, EM_WIRE + 140u); evm_call1(a, c->base.fn_sponge_num); /* expiry */
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* commitment */
  evm_load_u32_at(a, EM_WIRE + 144u); evm_call1(a, c->base.fn_sponge_num); /* aborter */
  evm_call0(a, c->base.fn_sponge_finish);
  evm_mload_at(a, EM_WIRE + 180u); /* req.binding */
  evm_op(a, EOP_EQ);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [issue_dig256] : H_ISSUE(B, instance, policy, issuer, C) -> also saved in EM_P_ISSUEDIG. */
static void emit_hash_issue(EvmAsm *a, const EvmContract *c) {
  evm_bind(a, c->fn_hash_issue);
  evm_push_u32(a, H_ISSUE); evm_push_u32(a, 5u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_WIRE + 180u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_ISSUEDIG);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : check H_SHARE == sh.challenge, then compute H_PARTIAL into EM_P_RECEIPT.
   Uses EM_P_SH_PTR, EM_P_SH_LEN, EM_WIRE + 8 (request). */
static void emit_check_share_chal_rec(EvmAsm *a, const EvmContract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_share_chal_rec);
  /* H_SHARE (16 fields; aborter BEFORE commitment, matching s5_challenge!) */
  evm_push_u32(a, H_SHARE); evm_push_u32(a, 16u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* share.binding */
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 120u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->base.fn_sponge_num); /* issuer */
  evm_load_u32_at(a, EM_WIRE + 136u); evm_call1(a, c->base.fn_sponge_num); /* id */
  evm_load_u32_at(a, EM_WIRE + 140u); evm_call1(a, c->base.fn_sponge_num); /* expiry */
  evm_load_u32_at(a, EM_WIRE + 144u); evm_call1(a, c->base.fn_sponge_num); /* aborter */
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* commitment */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* share.issue */
  evm_mload_at(a, EM_P_SH_PTR); evm_load_u32_dyn(a); evm_call1(a, c->base.fn_sponge_num); /* share.index */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 68u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* share.key */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 100u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field); /* share.response */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_call2(a, c->base.fn_sponge_field); /* share.path */
  evm_call0(a, c->base.fn_sponge_finish);
  /* compare against share.challenge (+132) */
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 132u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  /* Compute H_PARTIAL (7 fields: binding, index, key, response, challenge, issue, path) */
  evm_push_u32(a, H_PARTIAL); evm_push_u32(a, 7u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_SH_PTR); evm_load_u32_dyn(a); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 68u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 100u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 132u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_mstore_at(a, EM_P_RECEIPT);
  evm_push_u32(a, 1u);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, slot_base, mask, override_idx] -> [k]
   Loads receipts for set bits of mask into EM_CERT_RECS[0..k-1] and EM_P_KCNT.
   For i == override_idx uses EM_P_RECEIPT instead of SLOAD. */
static void emit_load_ordered_recs(EvmAsm *a, const EvmContract *c) {
  uint32_t loop = evm_new_label(a);
  uint32_t next = evm_new_label(a);
  uint32_t use_ov = evm_new_label(a);
  uint32_t store_r = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, c->fn_load_ordered_recs);
  evm_mstore_at(a, EM_P_TMP_LEN);  /* override_idx */
  evm_mstore_at(a, EM_P_MASK);     /* mask */
  evm_mstore_at(a, EM_P_REC_BASE); /* slot_base */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_KCNT);

  evm_bind(a, loop);
  emit_manif_u32(a, 120u); /* n */
  evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  /* check (mask >> i) & 1 */
  evm_mload_at(a, EM_P_MASK);
  evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, next);
  /* if i == override_idx -> EM_P_RECEIPT else SLOAD(slot_base + ES_SOFF_RECS + i) */
  evm_mload_at(a, EM_P_LOOP_I);
  evm_mload_at(a, EM_P_TMP_LEN);
  evm_op(a, EOP_EQ); evm_jumpi(a, use_ov);
  evm_mload_at(a, EM_P_REC_BASE);
  evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD);
  evm_jump(a, store_r);

  evm_bind(a, use_ov);
  evm_mload_at(a, EM_P_RECEIPT);

  evm_bind(a, store_r);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CERT_RECS); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_KCNT);

  evm_bind(a, next);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_mload_at(a, EM_P_KCNT);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, phase, pos, mask] -> [slot_hash256] : H_SLOT using EM_WIRE+180, EM_CERT_RECS[0..k-1], EM_REC_DIG. */
static void emit_compute_slot_hash(EvmAsm *a, const EvmContract *c) {
  evm_bind(a, c->fn_compute_slot_hash);
  evm_mstore_at(a, EM_P_MASK);   /* mask */
  evm_mstore_at(a, EM_P_TMP_LEN);/* pos */
  evm_mstore_at(a, EM_P_TMP_PTR);/* phase */
  evm_mload_at(a, EM_P_MASK);
  evm_push_u32(a, EM_P_MASK_BUF);
  evm_call2(a, c->fn_pack_mask_mem);
  evm_mstore_at(a, EM_P_HDR_W0); /* mlen */

  evm_push_u32(a, H_SLOT); evm_push_u32(a, 7u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_WIRE + 180u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_TMP_PTR); evm_call1(a, c->base.fn_sponge_num); /* phase */
  evm_mload_at(a, EM_P_TMP_LEN); evm_call1(a, c->base.fn_sponge_num); /* pos */
  evm_push_u32(a, EM_P_MASK_BUF); evm_mload_at(a, EM_P_HDR_W0); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_KCNT); evm_call1(a, c->base.fn_sponge_num); /* k */
  evm_push_u32(a, EM_CERT_RECS);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_call2(a, c->base.fn_sponge_field); /* 32*k receipts */
  evm_push_u32(a, EM_REC_DIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOTHASH);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret, new_used, new_res, new_cnt] -> [state_root256] : H_STATE using cached slot_digests + EM_P_SLOTHASH. */
static void emit_compute_state_root(EvmAsm *a, const EvmContract *c) {
  uint32_t loop = evm_new_label(a);
  uint32_t is_sel = evm_new_label(a);
  uint32_t st_dig = evm_new_label(a);
  uint32_t done = evm_new_label(a);

  evm_bind(a, c->fn_compute_state_root);
  evm_mstore_at(a, EM_P_TMP_LEN); /* new_cnt */
  evm_mstore_at(a, EM_P_TMP_PTR); /* new_res */
  evm_mstore_at(a, EM_P_HDR_W0);  /* new_used */

  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_bind(a, loop);
  evm_mload_at(a, EM_P_HDR_W0); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  /* if i + 1 == EM_P_SLOT_POS -> EM_P_SLOTHASH else SLOAD(0x100 + 0x20*i + 4) */
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_EQ); evm_jumpi(a, is_sel);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE + ES_SOFF_DIG); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD);
  evm_jump(a, st_dig);

  evm_bind(a, is_sel);
  evm_mload_at(a, EM_P_SLOTHASH);

  evm_bind(a, st_dig);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_SLOT_HASHES); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, loop);

  evm_bind(a, done);
  evm_push_u32(a, H_STATE); evm_push_u32(a, 10u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 120u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_HDR_W0); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_TMP_PTR); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_TMP_LEN); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_CKPT); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_SLOT_HASHES);
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_AFTER);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [S5Code] : verify 208-byte proposal (StaleState BEFORE BadProof!) before any SSTORE/LOG. */
static void emit_check_proposal(EvmAsm *a, const EvmContract *c) {
  uint32_t stale = evm_new_label(a);
  uint32_t bad = evm_new_label(a);

  evm_bind(a, c->fn_check_proposal);
  /* Proposal must be exactly 208 bytes */
  evm_mload_at(a, EM_PROP_LEN);
  evm_push_u32(a, T2_PROPOSAL_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);
  /* StaleState checked FIRST: prop.before == EM_P_BEFORE */
  evm_mload_at(a, EM_PROP + 0u);
  evm_mload_at(a, EM_P_BEFORE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, stale);
  /* Reject block.number > UINT32_MAX so H_PROPOSE height never aliases S5 uint32 heights. */
  evm_push_u32(a, 0xffffffffu);
  evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_GT);
  evm_jumpi(a, bad);
  /* Check after_root, event_digest, code==0, selected, writes, events */
  evm_mload_at(a, EM_PROP + 32u); evm_mload_at(a, EM_P_AFTER);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);
  evm_mload_at(a, EM_PROP + 128u); evm_mload_at(a, EM_P_EVDIG);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);
  evm_load_u32_at(a, EM_PROP + 160u); evm_jumpi(a, bad); /* code == 0 */
  evm_load_u32_at(a, EM_PROP + 164u); evm_mload_at(a, EM_P_SLOT_POS);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);
  evm_load_u32_at(a, EM_PROP + 168u); evm_mload_at(a, EM_P_WRITES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);
  evm_load_u32_at(a, EM_PROP + 172u); evm_mload_at(a, EM_P_EVENTS);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);

  /* Compute H_CALL(EM_WIRE, EM_WIRE_LEN) and verify prop.call */
  evm_push_u32(a, EM_WIRE);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_call2(a, c->base.fn_call_digest);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_CALLDIG);
  evm_mload_at(a, EM_PROP + 64u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);

  /* Compute H_PROPOSE (13 fields) and verify prop.statement */
  evm_push_u32(a, H_PROPOSE); evm_push_u32(a, 13u);
  evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_P_BEFORE); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_CUR_OP); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_CALLER_ID); evm_call1(a, c->base.fn_sponge_num);
  evm_op(a, EOP_NUMBER); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_CALLDIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_P_AFTER); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, 0); evm_call1(a, c->base.fn_sponge_num); /* code == S5_OK */
  evm_mload_at(a, EM_P_SLOT_POS); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_WRITES); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_EVENTS); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_EVDIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_PROPDIG);
  evm_mload_at(a, EM_PROP + 96u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);

  /* Verify S7 fixture proof tag H_CHANNEL(verifier || statement) pending S8/S9 STARK */
  evm_mload_at(a, EM_P_PROPDIG);
  evm_call1(a, c->base.fn_fixture_proof);
  evm_mload_at(a, EM_PROP + 176u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad);

  evm_push_u32(a, S5_OK);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, stale);
  evm_push_u32(a, S5_STALE_STATE);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);

  evm_bind(a, bad);
  evm_push_u32(a, S5_BAD_PROOF);
  evm_swap(a, 1);
  evm_op(a, EOP_JUMP);
}

/* ========================== 7 On-Chain Handlers ========================== */

static void emit_handler_issue(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t closed = evm_new_label(a);
  uint32_t late = evm_new_label(a);
  uint32_t denied = evm_new_label(a);
  uint32_t full = evm_new_label(a);
  uint32_t bad_pf = evm_new_label(a);
  uint32_t no_slot = evm_new_label(a);
  uint32_t new_slot = evm_new_label(a);
  uint32_t pack_reply = evm_new_label(a);
  uint32_t prop_ref = evm_new_label(a);

  evm_bind(a, c->h_issue);
  evm_push_u32(a, S5_ISSUE); evm_mstore_at(a, EM_CUR_OP);
  evm_call0(a, c->fn_decode_two_bytes); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Exact Issue wire frame: 248 B = 01 03 28 02 | 204 | req(204) | 32 | claim(32) */
  evm_mload_at(a, EM_WIRE_LEN); evm_push_u32(a, 248u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032802u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, S5_REQUEST_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 212u); evm_push_u32(a, 32u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_req_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 216u); evm_call1(a, c->base.fn_canonical);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Context & H_REQUEST check (NOTE: allows(issuer) is Checked under Denied on Issue!) */
  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  /* Lookup slot (issuer, id) */
  evm_load_u32_at(a, EM_WIRE + 132u);
  evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, no_slot);
  /* Existing slot: binding MUST match -> WrongRequest; phase MUST be Open -> Closed */
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);

  evm_bind(a, no_slot);
  /* Deadline: NUMBER >= expiry -> Late */
  evm_load_u32_at(a, EM_WIRE + 140u); evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, late);
  /* Authorization: caller == issuer && allows(issuer) -> Denied */
  evm_mload_at(a, EM_CALLER_ID); evm_load_u32_at(a, EM_WIRE + 132u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, denied);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, denied);
  /* Load header & check caps if new slot */
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_SLOT_POS); evm_jumpi(a, new_slot); /* Wait: skip cap check if pos != 0 */
  /* pos == 0: check used == retained || reserved + count == leaves */
  evm_mload_at(a, EM_P_USED); emit_manif_u32(a, 48u); evm_op(a, EOP_EQ); evm_jumpi(a, full);
  evm_mload_at(a, EM_P_RES); evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ADD);
  emit_manif_u32(a, 52u); evm_op(a, EOP_EQ); evm_jumpi(a, full);

  evm_bind(a, new_slot);
  /* Check claim == H_ISSUE */
  evm_call0(a, c->fn_hash_issue);
  evm_mload_at(a, EM_WIRE + 216u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Live retry (pos != 0): writes == 0, no proposal check, return existing mask! */
  evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_ISZERO); evm_jumpi(a, prop_ref);
  emit_meta_u32(a, 32u); evm_mstore_at(a, EM_P_MASK);
  evm_jump(a, pack_reply);

  /* New slot allocation: check PROPOSE before any SSTORE! */
  evm_bind(a, prop_ref);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_P_SLOT_POS);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_P_SLOT_BASE);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_KCNT);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 0); evm_push_u32(a, 0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_RES); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);
  /* writes = 256 | (1 << used), events = 0, evdig = 0 */
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_USED); evm_op(a, EOP_SHL);
  evm_push_u32(a, S5_HEADER_WRITE); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_WRITES);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVENTS);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVDIG);

  evm_call0(a, c->fn_check_proposal);
  evm_dup(a, 1); evm_jumpi(a, c->base.fn_return_refusal);
  evm_op(a, EOP_POP);

  /* Commit new slot SSTOREs */
  evm_mload_at(a, EM_P_SLOT_POS); evm_mload_at(a, EM_P_SLOT_KEY); evm_op(a, EOP_SSTORE);
  /* meta = (issuer<<192)|(id<<160)|(expiry<<128)|(aborter<<96)|(1<<64) */
  evm_load_u32_at(a, EM_WIRE + 132u); evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
  evm_load_u32_at(a, EM_WIRE + 136u); evm_push_u32(a, 160u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_load_u32_at(a, EM_WIRE + 140u); evm_push_u32(a, 128u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_load_u32_at(a, EM_WIRE + 144u); evm_push_u32(a, 96u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_WIRE + 148u);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_COMM); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_WIRE + 180u);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  /* header counts & state root */
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_RES); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, ES_HDR_COUNTS); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_MASK);

  /* Pack Issue answer at EM_PAY: issuer(4) || id(4) || binding(32) || packed_mask */
  evm_bind(a, pack_reply);
  evm_load_u32_at(a, EM_WIRE + 132u); emit_mstore_u32_be(a, EM_PAY);
  evm_load_u32_at(a, EM_WIRE + 136u); emit_mstore_u32_be(a, EM_PAY + 4u);
  evm_mload_at(a, EM_WIRE + 180u); evm_mstore_at(a, EM_PAY + 8u);
  evm_mload_at(a, EM_P_MASK); evm_push_u32(a, EM_PAY + 40u);
  evm_call2(a, c->fn_pack_mask_mem); /* [mlen] */
  evm_push_u32(a, 40u); evm_op(a, EOP_ADD);
  evm_push_u32(a, S5_ISSUE); evm_swap(a, 1);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in); emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);  emit_refuse(a, c, S5_WRONG_REQUEST);
  evm_bind(a, closed); emit_refuse(a, c, S5_CLOSED);
  evm_bind(a, late);   emit_refuse(a, c, S5_LATE);
  evm_bind(a, denied); emit_refuse(a, c, S5_DENIED);
  evm_bind(a, full);   emit_refuse(a, c, S5_FULL);
  evm_bind(a, bad_pf); emit_refuse(a, c, S5_BAD_PROOF);
}

static void emit_handler_share(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t closed = evm_new_label(a);
  uint32_t late = evm_new_label(a);
  uint32_t not_mem = evm_new_label(a);
  uint32_t dup_lbl = evm_new_label(a);
  uint32_t bad_pf = evm_new_label(a);

  evm_bind(a, c->h_share);
  evm_push_u32(a, S5_SHARE); evm_mstore_at(a, EM_CUR_OP);
  evm_call0(a, c->fn_decode_two_bytes); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Wire frame: 01 03 29 02 | 204 | req(204) | slen | share(slen) */
  evm_push_u32(a, 216u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_LT); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032902u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, S5_REQUEST_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 212u); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_P_SH_LEN); evm_push_u32(a, 216u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_SH_PTR);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_req_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN);
  evm_call2(a, c->fn_check_share_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Context check: allows(issuer), req_ctx, lookup + binding match */
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  /* Slot must be Open & NUMBER < expiry */
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, late);

  /* Member check: idx < n && share.key == keys[idx] -> NotMember */
  evm_load_u32_at(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_SH_IDX);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_SH_IDX);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, not_mem);
  evm_mload_at(a, EM_P_SH_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_RO_KEYS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_WIRE + 216u + 68u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, not_mem);

  /* Duplicate check: (mask >> idx) & 1 -> Duplicate */
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_jumpi(a, dup_lbl);

  /* Proof checks: share.binding == B, share.issue == H_ISSUE, path.idx == idx, Merkle verify, H_SHARE */
  evm_mload_at(a, EM_WIRE + 216u + 4u); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_call0(a, c->fn_hash_issue);
  evm_mload_at(a, EM_WIRE + 216u + 36u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* path.idx (+164+24 = +188) == idx */
  evm_load_u32_at(a, EM_WIRE + 216u + 188u); evm_mload_at(a, EM_P_SH_IDX);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Merkle verify key inclusion against K */
  evm_push_u32(a, H_KEY); evm_mstore_at(a, EM_M_PURP);
  emit_manif_u32(a, 120u); evm_dup(a, 1); evm_mstore_at(a, EM_M_K);
  evm_call1(a, c->base.fn_key_depth); evm_mstore_at(a, EM_M_D);
  evm_mload_at(a, EM_RO_MANIF + 88u); evm_mstore_at(a, EM_M_ROOT);
  evm_mload_at(a, EM_WIRE + 216u + 68u); evm_mstore_at(a, EM_M_ITEM);
  evm_push_u32(a, EM_WIRE + 216u + 164u); evm_mstore_at(a, EM_M_PPTR);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_mstore_at(a, EM_M_PLEN);
  evm_call0(a, c->base.fn_merkle_verify); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Check H_SHARE & compute H_PARTIAL into EM_P_RECEIPT */
  evm_call0(a, c->fn_check_share_chal_rec); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Candidate state & proposal check */
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_MASK); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_TMP_D0); /* new_mask saved in EM_P_TMP_D0 */
  evm_mload_at(a, EM_P_SLOT_BASE);
  evm_mload_at(a, EM_P_TMP_D0);
  evm_mload_at(a, EM_P_SH_IDX);
  evm_call3(a, c->fn_load_ordered_recs); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 0); evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_USED); evm_mload_at(a, EM_P_RES); evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);
  /* writes = 256 | (1 << (pos - 1)), events = 0, evdig = 0 */
  evm_push_u32(a, 1u);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_SUB);
  evm_op(a, EOP_SHL);
  evm_push_u32(a, S5_HEADER_WRITE); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_WRITES);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVENTS);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVDIG);

  evm_call0(a, c->fn_check_proposal);
  evm_dup(a, 1); evm_jumpi(a, c->base.fn_return_refusal);
  evm_op(a, EOP_POP);

  /* Commit SSTOREs */
  evm_mload_at(a, EM_P_RECEIPT);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_META);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 32u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);

  /* Return packed new_mask */
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, EM_PAY);
  evm_call2(a, c->fn_pack_mask_mem);
  evm_push_u32(a, S5_SHARE); evm_swap(a, 1);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in);  emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);   emit_refuse(a, c, S5_WRONG_REQUEST);
  evm_bind(a, closed);  emit_refuse(a, c, S5_CLOSED);
  evm_bind(a, late);    emit_refuse(a, c, S5_LATE);
  evm_bind(a, not_mem); emit_refuse(a, c, S5_NOT_MEMBER);
  evm_bind(a, dup_lbl); emit_refuse(a, c, S5_DUPLICATE);
  evm_bind(a, bad_pf);  emit_refuse(a, c, S5_BAD_PROOF);
}

static void emit_handler_combine(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t closed = evm_new_label(a);
  uint32_t late = evm_new_label(a);
  uint32_t missing = evm_new_label(a);
  uint32_t bad_pf = evm_new_label(a);
  uint32_t bchk_loop = evm_new_label(a);
  uint32_t bchk_done = evm_new_label(a);
  uint32_t cm1 = evm_new_label(a);
  uint32_t cm_have = evm_new_label(a);
  uint32_t sh_loop = evm_new_label(a);
  uint32_t sh_next = evm_new_label(a);
  uint32_t sh_done = evm_new_label(a);
  uint32_t ck_loop = evm_new_label(a);
  uint32_t ck_done = evm_new_label(a);
  uint8_t topic0[32];

  t2_completed_topic0(topic0);

  evm_bind(a, c->h_combine);
  evm_push_u32(a, S5_COMBINE); evm_mstore_at(a, EM_CUR_OP);
  evm_call0(a, c->fn_decode_two_bytes); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Wire frame: 01 03 2a 03 | 204 | req(204) | cert_len | cert | batch_len | batch */
  evm_push_u32(a, 232u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_LT); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032a03u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, S5_REQUEST_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_req_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Field 1: cert */
  evm_load_u32_at(a, EM_WIRE + 212u); evm_mstore_at(a, EM_P_CERT_LEN);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_P_CERT_LEN);
  evm_op(a, EOP_GT); evm_jumpi(a, bad_in); /* cert_len > wire_len */
  evm_mload_at(a, EM_WIRE_LEN);
  evm_mload_at(a, EM_P_CERT_LEN); evm_push_u32(a, 220u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_GT); evm_jumpi(a, bad_in); /* 216 + cert_len + 4 > wire_len */
  evm_push_u32(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_CERT_PTR);
  evm_mload_at(a, EM_P_CERT_PTR); evm_mload_at(a, EM_P_CERT_LEN);
  evm_call2(a, c->fn_check_cert_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Field 2: batch */
  evm_mload_at(a, EM_P_CERT_PTR); evm_mload_at(a, EM_P_CERT_LEN); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_load_u32_dyn(a); evm_mstore_at(a, EM_BATCH_LEN);
  evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_BATCH_PTR);
  /* Exact end: batch_ptr + batch_len == EM_WIRE + EM_WIRE_LEN && batch_len >= 4 */
  evm_push_u32(a, 4u); evm_mload_at(a, EM_BATCH_LEN); evm_op(a, EOP_LT); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_mload_at(a, EM_BATCH_LEN); evm_op(a, EOP_ADD);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Validate batch count <= 16 and every share shape (BadInput) */
  evm_mload_at(a, EM_P_BATCH_PTR); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_LOOP_J); /* bcnt */
  evm_push_u32(a, S4_LEAVES); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_BATCH_OFF);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_mload_at(a, EM_BATCH_LEN); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_P_TMP_D1); /* batch_end */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);

  evm_bind(a, bchk_loop);
  evm_mload_at(a, EM_P_LOOP_J); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, bchk_done);
  /* need off + 4 <= end */
  evm_mload_at(a, EM_P_TMP_D1);
  evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_GT); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_BATCH_OFF); evm_load_u32_dyn(a); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SH_PTR);
  /* check slen <= end - sh_ptr */
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_TMP_D1); evm_op(a, EOP_SUB); /* rem */
  evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_GT); evm_jumpi(a, bad_in); /* slen > rem */
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN);
  evm_call2(a, c->fn_check_share_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_BATCH_OFF);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, bchk_loop);

  evm_bind(a, bchk_done);
  evm_mload_at(a, EM_BATCH_OFF); evm_mload_at(a, EM_P_TMP_D1);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Context check -> WrongRequest */
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  /* Phase, deadline, threshold -> Closed / Late / Missing */
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, late);
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_call1(a, c->base.fn_popcount);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_KCNT);
  emit_manif_u32(a, 124u); /* t */
  evm_swap(a, 1); evm_op(a, EOP_LT); /* kcnt < t */
  evm_jumpi(a, missing);

  /* Check certificate header fields against instance & slot -> BadProof */
  evm_mload_at(a, EM_P_CERT_PTR); evm_load_u32_dyn(a); emit_manif_u32(a, 120u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  emit_manif_u32(a, 124u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_P_KCNT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Unpack cert.mask & compute cert_body = cert_ptr + 12 + mlen -> EM_P_TMP_D0 */
  evm_push_u32(a, 8u); emit_manif_u32(a, 120u); evm_op(a, EOP_GT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, cm1);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 14u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_TMP_D0);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 0); evm_op(a, EOP_BYTE);
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_BYTE);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_jump(a, cm_have);
  evm_bind(a, cm1);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 13u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_TMP_D0);
  evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_push_u32(a, 0); evm_op(a, EOP_BYTE);
  evm_bind(a, cm_have);
  evm_mload_at(a, EM_P_MASK); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* cert.binding, cert.root, cert.commitment */
  evm_mload_at(a, EM_P_TMP_D0); evm_op(a, EOP_MLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_RO_MANIF + 88u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 64u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_WIRE + 148u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* batch.count == kcnt */
  evm_mload_at(a, EM_P_BATCH_PTR); evm_load_u32_dyn(a); evm_mload_at(a, EM_P_KCNT);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Compute H_ISSUE and all canonical key paths ONCE */
  evm_call0(a, c->fn_hash_issue); evm_op(a, EOP_POP);
  evm_call0(a, c->base.fn_merkle_all_keys);
  evm_mload_at(a, EM_RO_MANIF + 88u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Expected key path length = 32 + 32*EM_M_D -> save in EM_P_TMP_D1 */
  evm_mload_at(a, EM_M_D); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_TMP_D1);

  /* Verify every set-bit share i in ascending order */
  evm_mload_at(a, EM_P_BATCH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_BATCH_OFF);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_J);

  evm_bind(a, sh_loop);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, sh_done);
  evm_mload_at(a, EM_P_MASK); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_op(a, EOP_ISZERO); evm_jumpi(a, sh_next);

  /* Advance batch cursor to part j */
  evm_mload_at(a, EM_BATCH_OFF); evm_load_u32_dyn(a); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SH_PTR);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_BATCH_OFF);
  /* Check part.index == i, binding == B, issue == H_ISSUE, key == keys[i] */
  evm_mload_at(a, EM_P_SH_PTR); evm_load_u32_dyn(a); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_WIRE + 180u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_P_ISSUEDIG); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 68u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_RO_KEYS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Check exact path envelope against EM_MPATHS + 160*i */
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_TMP_D1); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 160u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_MPATHS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_TMP_D1);
  evm_call3(a, c->base.fn_mem_eq); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Check H_SHARE & compute H_PARTIAL -> EM_P_RECEIPT */
  evm_call0(a, c->fn_check_share_chal_rec); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Match BOTH stored slot receipt AND certificate receipt[j] */
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_RECEIPT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 192u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_P_RECEIPT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  /* Stage receipt[j] in EM_CERT_RECS[j] */
  evm_mload_at(a, EM_P_RECEIPT);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CERT_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_J);

  evm_bind(a, sh_next);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, sh_loop);

  evm_bind(a, sh_done);
  /* Verify H_EVIDENCE, H_COMBINE, H_RECORD against cert_body (+96, +128, +160) */
  evm_push_u32(a, H_EVIDENCE); evm_push_u32(a, 3u); evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_WIRE + 180u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_KCNT); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_CERT_RECS);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_EVID_DIG);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 96u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Pack mask into EM_P_MASK_BUF (mlen -> EM_P_TMP_D1) */
  evm_mload_at(a, EM_P_MASK); evm_push_u32(a, EM_P_MASK_BUF);
  evm_call2(a, c->fn_pack_mask_mem); evm_mstore_at(a, EM_P_TMP_D1);

  evm_push_u32(a, H_COMBINE); evm_push_u32(a, 8u); evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_WIRE + 180u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 120u); evm_call1(a, c->base.fn_sponge_num);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num);
  evm_mload_at(a, EM_P_KCNT); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_MASK_BUF); evm_mload_at(a, EM_P_TMP_D1); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_EVID_DIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_COMB_DIG);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 128u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_push_u32(a, H_RECORD); evm_push_u32(a, 6u); evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_WIRE + 180u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_MASK_BUF); evm_mload_at(a, EM_P_TMP_D1); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_EVID_DIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_REC_DIG);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 160u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  /* Compute H_EVENT (7 fields) -> EM_P_EVDIG while EM_P_MASK_BUF is hot */
  evm_push_u32(a, H_EVENT); evm_push_u32(a, 7u); evm_call2(a, c->base.fn_sponge_start);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->base.fn_sponge_num); /* issuer */
  evm_load_u32_at(a, EM_WIRE + 136u); evm_call1(a, c->base.fn_sponge_num); /* id */
  evm_push_u32(a, EM_RO_MANIF + 88u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  emit_manif_u32(a, 124u); evm_call1(a, c->base.fn_sponge_num); /* t */
  evm_push_u32(a, EM_P_MASK_BUF); evm_mload_at(a, EM_P_TMP_D1); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_WIRE + 148u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_REC_DIG); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_mstore_at(a, EM_P_EVDIG);

  /* Load existing completion leaves + append EM_REC_DIG -> compute new H_CHECKPOINT */
  evm_call0(a, c->fn_load_hdr);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_bind(a, ck_loop);
  evm_mload_at(a, EM_P_CNT); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, ck_done);
  evm_push_u32(a, ES_LEAF_BASE); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, ck_loop);
  evm_bind(a, ck_done);
  evm_mload_at(a, EM_REC_DIG);
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);

  /* new_cnt = count + 1 */
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_TMP_D0); /* new_cnt */
  evm_call1(a, c->base.fn_merkle_ckpt); evm_mstore_at(a, EM_P_CKPT);

  /* Compute new H_SLOT(Done, new_cnt, mask) and new H_STATE(used, res-1, new_cnt) */
  evm_push_u32(a, S5_DONE); evm_mload_at(a, EM_P_TMP_D0); evm_mload_at(a, EM_P_MASK);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);

  /* writes = 256 | (1 << (pos - 1)) | (1 << (4 + count)), events = 1 */
  evm_push_u32(a, 1u);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_SUB);
  evm_op(a, EOP_SHL);
  evm_push_u32(a, 1u);
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, S5_SLOTS); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR);
  evm_push_u32(a, S5_HEADER_WRITE); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_WRITES);
  evm_push_u32(a, 1u); evm_mstore_at(a, EM_P_EVENTS);

  /* Verify PROPOSE before ANY SSTORE or LOG4! */
  evm_call0(a, c->fn_check_proposal);
  evm_dup(a, 1); evm_jumpi(a, c->base.fn_return_refusal);
  evm_op(a, EOP_POP);

  /* Commit 7 SSTOREs */
  /* new_meta = (meta & ~((0xffffffff<<64)|0xffffffff)) | (2<<64) | new_cnt */
  evm_push_u32(a, 0xffffffffu); evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_OR);
  evm_op(a, EOP_NOT);
  evm_mload_at(a, EM_P_META); evm_op(a, EOP_AND);
  evm_push_u32(a, S5_DONE); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_TMP_D0); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_REC_DIG);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_REC); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_REC_DIG);
  evm_push_u32(a, ES_LEAF_BASE); evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  /* header counts, checkpoint, state root */
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, ES_HDR_COUNTS); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_CKPT); evm_push_u32(a, ES_HDR_CHECKPOINT); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);

  /* Emit ONE LOG4 Completed(indexed issuer, indexed id, indexed record, root, t, mask, commitment, eventDigest) */
  evm_mload_at(a, EM_RO_MANIF + 88u); evm_mstore_at(a, EM_OUT + 0u);
  emit_manif_u32(a, 124u);            evm_mstore_at(a, EM_OUT + 32u);
  evm_mload_at(a, EM_P_MASK);         evm_mstore_at(a, EM_OUT + 64u);
  evm_mload_at(a, EM_WIRE + 148u);    evm_mstore_at(a, EM_OUT + 96u);
  evm_mload_at(a, EM_P_EVDIG);        evm_mstore_at(a, EM_OUT + 128u);
  /* LOG4 stack (top first): offset, size, topic0, topic1(issuer), topic2(id), topic3(record) */
  evm_mload_at(a, EM_REC_DIG);
  evm_load_u32_at(a, EM_WIRE + 136u);
  evm_load_u32_at(a, EM_WIRE + 132u);
  evm_push_u256_be(a, topic0);
  evm_push_u32(a, 160u);
  evm_push_u32(a, EM_OUT);
  evm_op(a, EOP_LOG4);

  /* Return exact certificate bytes via MCOPY into EM_PAY */
  evm_mload_at(a, EM_P_CERT_LEN);
  evm_mload_at(a, EM_P_CERT_PTR);
  evm_push_u32(a, EM_PAY);
  evm_op(a, EOP_MCOPY);
  evm_push_u32(a, S5_COMBINE);
  evm_mload_at(a, EM_P_CERT_LEN);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in);  emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);   emit_refuse(a, c, S5_WRONG_REQUEST);
  evm_bind(a, closed);  emit_refuse(a, c, S5_CLOSED);
  evm_bind(a, late);    emit_refuse(a, c, S5_LATE);
  evm_bind(a, missing); emit_refuse(a, c, S5_MISSING);
  evm_bind(a, bad_pf);  emit_refuse(a, c, S5_BAD_PROOF);
}

static void emit_handlers_abort_expire(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t closed = evm_new_label(a);
  uint32_t late = evm_new_label(a);
  uint32_t early = evm_new_label(a);
  uint32_t denied = evm_new_label(a);
  uint32_t common = evm_new_label(a);
  uint32_t is_exp = evm_new_label(a);

  /* Abort (op 43, header 0x01032b01, target phase 3) */
  evm_bind(a, c->h_abort);
  evm_push_u32(a, S5_ABORT); evm_mstore_at(a, EM_CUR_OP);
  evm_push_u32(a, 0x01032b01u); evm_mstore_at(a, EM_P_TMP_D0);
  evm_jump(a, common);

  /* Expire (op 44, header 0x01032c01, target phase 4) */
  evm_bind(a, c->h_expire);
  evm_push_u32(a, S5_EXPIRE); evm_mstore_at(a, EM_CUR_OP);
  evm_push_u32(a, 0x01032c01u); evm_mstore_at(a, EM_P_TMP_D0);

  evm_bind(a, common);
  evm_call0(a, c->fn_decode_two_bytes); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Exact 212 B frame: hdr(4) | 204(4) | req(204) */
  evm_mload_at(a, EM_WIRE_LEN); evm_push_u32(a, 212u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_mload_at(a, EM_P_TMP_D0);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, S5_REQUEST_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_req_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Context check */
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, closed);

  /* Branch Abort vs Expire */
  evm_mload_at(a, EM_CUR_OP); evm_push_u32(a, S5_EXPIRE); evm_op(a, EOP_EQ); evm_jumpi(a, is_exp);
  /* Abort: NUMBER >= expiry -> Late; caller != aborter -> Denied */
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, late);
  evm_mload_at(a, EM_CALLER_ID); emit_meta_u32(a, 96u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, denied);
  evm_push_u32(a, S5_ABORTED); evm_mstore_at(a, EM_P_TMP_D1);
  evm_jump(a, c->h_terminal_commit);

  /* Expire: NUMBER < expiry -> Early */
  evm_bind(a, is_exp);
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER);
  evm_op(a, EOP_LT); evm_jumpi(a, early);
  evm_push_u32(a, S5_EXPIRED); evm_mstore_at(a, EM_P_TMP_D1);

  /* Shared terminal transition & commit (no event!) */
  evm_bind(a, c->h_terminal_commit);
  emit_meta_u32(a, 32u); evm_mstore_at(a, EM_P_TMP_D0); /* existing mask */
  evm_mload_at(a, EM_P_SLOT_BASE);
  evm_mload_at(a, EM_P_TMP_D0);
  evm_push_u32(a, 32u); /* override_idx >= 16 -> no override */
  evm_call3(a, c->fn_load_ordered_recs); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, 0); evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);

  evm_push_u32(a, 1u);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_SUB);
  evm_op(a, EOP_SHL);
  evm_push_u32(a, S5_HEADER_WRITE); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_WRITES);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVENTS);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVDIG);

  evm_call0(a, c->fn_check_proposal);
  evm_dup(a, 1); evm_jumpi(a, c->base.fn_return_refusal);
  evm_op(a, EOP_POP);

  /* Commit 4 SSTOREs (NO LOG!) */
  evm_push_u32(a, 0xffffffffu); evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_NOT);
  evm_mload_at(a, EM_P_META); evm_op(a, EOP_AND);
  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, ES_HDR_COUNTS); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);

  /* Return 1-byte phase (3 or 4) */
  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, EM_PAY); evm_op(a, EOP_MSTORE8);
  evm_mload_at(a, EM_CUR_OP); evm_push_u32(a, 1u);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in); emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);  emit_refuse(a, c, S5_WRONG_REQUEST);
  evm_bind(a, closed); emit_refuse(a, c, S5_CLOSED);
  evm_bind(a, late);   emit_refuse(a, c, S5_LATE);
  evm_bind(a, early);  emit_refuse(a, c, S5_EARLY);
  evm_bind(a, denied); emit_refuse(a, c, S5_DENIED);
}

static void emit_handler_read(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t sl_loop = evm_new_label(a);
  uint32_t rc_loop = evm_new_label(a);
  uint32_t rc_next = evm_new_label(a);
  uint32_t rc_done = evm_new_label(a);
  uint32_t sl_done = evm_new_label(a);

  evm_bind(a, c->h_read);
  evm_push_u32(a, S5_READ); evm_mstore_at(a, EM_CUR_OP);
  evm_call0(a, c->fn_decode_one_bytes); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Exact 100 B Read frame: 01 03 2d 01 | 92 | site(52) | policy(32) | issuer(4) | id(4) */
  evm_mload_at(a, EM_WIRE_LEN); evm_push_u32(a, 100u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032d01u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, 92u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_site_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 60u); evm_call1(a, c->base.fn_canonical);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 92u); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);

  /* Context check: CHAINID, site, policy, allows(issuer) -> WrongRequest */
  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_push_u32(a, EM_WIRE + 8u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, S5_SITE_BYTES);
  evm_call3(a, c->base.fn_mem_eq); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 60u); evm_mload_at(a, EM_RO_MANIF + 56u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_load_u32_at(a, EM_WIRE + 92u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  /* Lookup slot pos & load ledger header */
  evm_load_u32_at(a, EM_WIRE + 92u); evm_load_u32_at(a, EM_WIRE + 96u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);

  /* Pack be32(pos) + 200-byte ledger header directly at EM_PAY (left-to-right!) */
  evm_mload_at(a, EM_P_SLOT_POS); emit_mstore_u32_be(a, EM_PAY);
  evm_push_u32(a, S5_SITE_BYTES); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, EM_PAY + 4u);
  evm_op(a, EOP_MCOPY);
  evm_mload_at(a, EM_RO_MANIF + 56u); evm_mstore_at(a, EM_PAY + 56u);
  evm_mload_at(a, EM_RO_MANIF + 88u); evm_mstore_at(a, EM_PAY + 88u);
  emit_manif_u32(a, 120u); emit_mstore_u32_be(a, EM_PAY + 120u);
  emit_manif_u32(a, 124u); emit_mstore_u32_be(a, EM_PAY + 124u);
  evm_mload_at(a, EM_P_USED); emit_mstore_u32_be(a, EM_PAY + 128u);
  evm_mload_at(a, EM_P_RES);  emit_mstore_u32_be(a, EM_PAY + 132u);
  evm_mload_at(a, EM_P_CNT);  emit_mstore_u32_be(a, EM_PAY + 136u);
  evm_mload_at(a, EM_P_CKPT);   evm_mstore_at(a, EM_PAY + 140u);
  evm_mload_at(a, EM_P_BEFORE); evm_mstore_at(a, EM_PAY + 172u);

  evm_push_u32(a, EM_PAY + 204u); evm_mstore_at(a, EM_P_PACK_OFF);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);

  evm_bind(a, sl_loop);
  evm_mload_at(a, EM_P_USED); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, sl_done);
  /* base = 0x100 + 0x20*i */
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_REC_BASE);
  evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  /* Write issuer|id|expiry|aborter (16 B = (meta >> 96) << 128) */
  evm_mload_at(a, EM_P_META); evm_push_u32(a, 96u); evm_op(a, EOP_SHR);
  evm_push_u32(a, 128u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_PACK_OFF); evm_op(a, EOP_MSTORE);
  /* commitment (+16), binding (+48), phase (+80) */
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_COMM); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 16u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 48u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  emit_meta_u32(a, 64u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 80u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  /* off += 84; pack mask */
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 84u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_mload_at(a, EM_P_PACK_OFF);
  evm_call2(a, c->fn_pack_mask_mem);
  evm_mload_at(a, EM_P_PACK_OFF); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);
  /* position (4B), record (32B), off += 36 */
  emit_meta_u32(a, 0u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_PACK_OFF); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_REC); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);

  /* Append ordered receipts for set bits of mask */
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_J);
  evm_bind(a, rc_loop);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_LOOP_J);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_done);
  evm_mload_at(a, EM_P_MASK); evm_mload_at(a, EM_P_LOOP_J); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_next);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_J); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_PACK_OFF); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_PACK_OFF); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);
  evm_bind(a, rc_next);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_J);
  evm_jump(a, rc_loop);

  evm_bind(a, rc_done);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, sl_loop);

  evm_bind(a, sl_done);
  evm_push_u32(a, S5_READ);
  evm_push_u32(a, EM_PAY); evm_mload_at(a, EM_P_PACK_OFF); evm_op(a, EOP_SUB);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in); emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);  emit_refuse(a, c, S5_WRONG_REQUEST);
}

static void emit_handler_verify(EvmAsm *a, const EvmContract *c) {
  uint32_t bad_in = evm_new_label(a);
  uint32_t wrong = evm_new_label(a);
  uint32_t bad_pf = evm_new_label(a);
  uint32_t mode0 = evm_new_label(a);
  uint32_t view_ok = evm_new_label(a);

  evm_bind(a, c->h_verify);
  evm_push_u32(a, S5_VERIFY); evm_mstore_at(a, EM_CUR_OP);
  evm_call0(a, c->fn_decode_verify_args); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Wire frame: 01 03 2f 02 | vlen(180 or 216) | view | 32 | claim(32) */
  evm_push_u32(a, 224u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_LT); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032f02u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_mstore_at(a, EM_P_TMP_D0); /* vlen */
  /* Check site shape first */
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_site_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Check canonical policy(+52->60), message(+84->92), audience(+116->124), challenge(+148->156) */
  evm_mload_at(a, EM_WIRE + 60u);  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 92u);  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 124u); evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 156u); evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  /* Branch on view.site.mode (EM_WIRE + 40) */
  evm_load_u32_at(a, EM_WIRE + 40u); evm_op(a, EOP_ISZERO); evm_jumpi(a, mode0);
  /* mode == 1: vlen == 216, total == 260, field1_len == 32, 1 <= count <= site.leaves, canonical root & claim */
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 216u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE_LEN); evm_push_u32(a, 260u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 224u); evm_push_u32(a, 32u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 188u); evm_mstore_at(a, EM_WTMP0);
  evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 56u); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, bad_in); /* count > leaves */
  evm_mload_at(a, EM_WIRE + 192u); evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 228u); evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_jump(a, view_ok);

  /* mode == 0: valid offline view (vlen == 180, total == 224, canonical claim) -> passes BadInput, fails WrongRequest! */
  evm_bind(a, mode0);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 180u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE_LEN); evm_push_u32(a, 224u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_load_u32_at(a, EM_WIRE + 188u); evm_push_u32(a, 32u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_mload_at(a, EM_WIRE + 192u); evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_in);
  evm_jump(a, wrong);

  evm_bind(a, view_ok);
  /* Context check: CHAINID, storage count >= 1, site, policy, expMsg, expAud, expChal, count, checkpoint -> WrongRequest */
  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_push_u32(a, EM_WIRE + 8u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, S5_SITE_BYTES);
  evm_call3(a, c->base.fn_mem_eq); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 60u);  evm_mload_at(a, EM_RO_MANIF + 56u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 92u);  evm_mload_at(a, EM_V_EXP_MSG);      evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 124u); evm_mload_at(a, EM_V_EXP_AUD);      evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 156u); evm_mload_at(a, EM_V_EXP_CHAL);     evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_load_u32_at(a, EM_WIRE + 188u); evm_mload_at(a, EM_P_CNT);       evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);
  evm_mload_at(a, EM_WIRE + 192u); evm_mload_at(a, EM_P_CKPT);         evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, wrong);

  /* Proof check: H_PRESENT(8 fields) == claim AND proof == fixture_proof(claim) -> BadProof */
  evm_push_u32(a, H_PRESENT); evm_push_u32(a, 8u); evm_call2(a, c->base.fn_sponge_start);
  evm_push_u32(a, EM_RO_INST); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_RO_MANIF + 56u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, 1u); evm_call1(a, c->base.fn_sponge_num); /* mode == 1 */
  evm_push_u32(a, EM_WIRE + 92u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_WIRE + 124u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_push_u32(a, EM_WIRE + 156u); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_mload_at(a, EM_P_CNT); evm_call1(a, c->base.fn_sponge_num);
  evm_push_u32(a, EM_P_CKPT); evm_push_u32(a, 32u); evm_call2(a, c->base.fn_sponge_field);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_mload_at(a, EM_WIRE + 228u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_mload_at(a, EM_V_PROOF_LEN); evm_push_u32(a, 32u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);
  evm_mload_at(a, EM_WIRE + 228u); evm_call1(a, c->base.fn_fixture_proof);
  evm_mload_at(a, EM_PROP);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, bad_pf);

  evm_push_u32(a, 1u); evm_push_u32(a, EM_PAY); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, S5_VERIFY); evm_push_u32(a, 1u);
  evm_jump(a, c->base.fn_return_ok);

  evm_bind(a, bad_in); emit_refuse(a, c, S5_BAD_INPUT);
  evm_bind(a, wrong);  emit_refuse(a, c, S5_WRONG_REQUEST);
  evm_bind(a, bad_pf); emit_refuse(a, c, S5_BAD_PROOF);
}

/* ========================== Runtime & Creation Compiler ========================== */

static int build_runtime(const T1Manifest *manif, const S5Policy *pol,
                         uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out,
                         FILE *err) {
  uint8_t *buf;
  uint8_t ro[EM_RO_SIZE];
  uint8_t sels[7][4];
  uint8_t prefix_word[32];
  EvmAsm a;
  EvmContract c;
  uint32_t lbl_foreign, lbl_have_caller, lbl_bad_in;
  uint32_t h_labels[7];
  unsigned i;

  if (!t2_pack_ro_data(manif, pol, ro)) {
    if (err) fputs("langc: T2_BUILD: -: failed to pack immutable read-only table\n", err);
    return 0;
  }
  buf = malloc(T2_EIP170_RUNTIME_CAP + 256u);
  if (!buf) {
    if (err) fputs("langc: T2_BUILD: -: out of memory\n", err);
    return 0;
  }
  evm_init(&a, buf, T2_EIP170_RUNTIME_CAP);
  memset(&c, 0, sizeof c);

  /* Pre-allocate labels for dispatcher and all subroutines */
  lbl_foreign     = evm_new_label(&a);
  lbl_have_caller = evm_new_label(&a);
  lbl_bad_in      = evm_new_label(&a);
  c.fn_check_zero_pad      = evm_new_label(&a);
  c.fn_decode_one_bytes    = evm_new_label(&a);
  c.fn_decode_two_bytes    = evm_new_label(&a);
  c.fn_decode_verify_args  = evm_new_label(&a);
  c.fn_allows              = evm_new_label(&a);
  c.fn_check_site_shape    = evm_new_label(&a);
  c.fn_check_req_shape     = evm_new_label(&a);
  c.fn_check_key_path      = evm_new_label(&a);
  c.fn_check_share_shape   = evm_new_label(&a);
  c.fn_check_cert_shape    = evm_new_label(&a);
  c.fn_pack_mask_mem       = evm_new_label(&a);
  c.fn_slot_lookup         = evm_new_label(&a);
  c.fn_load_hdr            = evm_new_label(&a);
  c.fn_check_req_ctx       = evm_new_label(&a);
  c.fn_hash_issue          = evm_new_label(&a);
  c.fn_check_share_chal_rec= evm_new_label(&a);
  c.fn_load_ordered_recs   = evm_new_label(&a);
  c.fn_compute_slot_hash   = evm_new_label(&a);
  c.fn_compute_state_root  = evm_new_label(&a);
  c.fn_check_proposal      = evm_new_label(&a);
  c.h_issue                = evm_new_label(&a);
  c.h_share                = evm_new_label(&a);
  c.h_combine              = evm_new_label(&a);
  c.h_abort                = evm_new_label(&a);
  c.h_expire               = evm_new_label(&a);
  c.h_read                 = evm_new_label(&a);
  c.h_verify               = evm_new_label(&a);
  c.h_terminal_commit      = evm_new_label(&a);

  /* Jump over base and helper subroutines to runtime entry point. */
  {
    uint32_t lbl_entry = evm_new_label(&a);
    evm_jump(&a, lbl_entry);
    evm_emit_base(&a, &c.base);

    /* Emit protocol subroutines */
    emit_check_zero_pad(&a, &c);
    emit_decode_one_bytes(&a, &c);
    emit_decode_two_bytes(&a, &c);
    emit_decode_verify_args(&a, &c);
    emit_allows(&a, &c);
    emit_check_site_shape(&a, &c);
    emit_check_req_shape(&a, &c);
    emit_check_key_path(&a, &c);
    emit_check_share_shape(&a, &c);
    emit_check_cert_shape(&a, &c);
    emit_pack_mask_mem(&a, &c);
    emit_slot_lookup(&a, &c);
    emit_load_hdr(&a, &c);
    emit_check_req_ctx(&a, &c);
    emit_hash_issue(&a, &c);
    emit_check_share_chal_rec(&a, &c);
    emit_load_ordered_recs(&a, &c);
    emit_compute_slot_hash(&a, &c);
    emit_compute_state_root(&a, &c);
    emit_check_proposal(&a, &c);

    /* Main entry point: copy immutable RO block, extract caller_id, check calldata cap, dispatch! */
    evm_bind(&a, lbl_entry);
    /* CODECOPY(EM_RO_BASE, lbl_ro_data, EM_RO_SIZE) */
    evm_push_u32(&a, EM_RO_SIZE);
    evm_push_label(&a, c.base.lbl_ro_data);
    evm_push_u32(&a, EM_RO_BASE);
    evm_op(&a, EOP_CODECOPY);

    /* Extract uint32 caller_id with strict 16-byte non-precompile prefix check:
       (CALLER >> 32) == 0x516e0000000000000000000000000000 -> CALLER & 0xffffffff, else 0. */
    memset(prefix_word, 0, sizeof prefix_word);
    prefix_word[16] = 0x51;
    prefix_word[17] = 0x6e;
    evm_op(&a, EOP_CALLER);
    evm_push_u32(&a, 32u); evm_op(&a, EOP_SHR);
    evm_push_u256_be(&a, prefix_word);
    evm_op(&a, EOP_EQ); evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lbl_foreign);
    evm_op(&a, EOP_CALLER);
    evm_push_u32(&a, 0xffffffffu); evm_op(&a, EOP_AND);
    evm_mstore_at(&a, EM_CALLER_ID);
    evm_jump(&a, lbl_have_caller);

    evm_bind(&a, lbl_foreign);
    evm_push_u32(&a, 0); evm_mstore_at(&a, EM_CALLER_ID);

    evm_bind(&a, lbl_have_caller);
    /* Refuse non-zero msg.value with typed BadInput (0 writes, 0 logs, 0 reverts). */
    evm_op(&a, EOP_CALLVALUE); evm_jumpi(&a, lbl_bad_in);
    /* Check 4 <= CALLDATASIZE <= manif.input_cap (else typed BadInput, zero revert!) */
    evm_push_u32(&a, 4u); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_LT); evm_jumpi(&a, lbl_bad_in);
    emit_manif_u32(&a, 160u); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_GT); evm_jumpi(&a, lbl_bad_in);

    /* Dispatch 4-byte selector */
    t2_entry_selectors(sels);
    h_labels[0] = c.h_issue;
    h_labels[1] = c.h_share;
    h_labels[2] = c.h_combine;
    h_labels[3] = c.h_abort;
    h_labels[4] = c.h_expire;
    h_labels[5] = c.h_read;
    h_labels[6] = c.h_verify;
    evm_push_u32(&a, 0); evm_op(&a, EOP_CALLDATALOAD);
    evm_push_u32(&a, 224u); evm_op(&a, EOP_SHR); /* sel */
    for (i = 0; i < 7u; ++i) {
      uint32_t sv = ((uint32_t)sels[i][0] << 24) | ((uint32_t)sels[i][1] << 16)
                  | ((uint32_t)sels[i][2] << 8) | (uint32_t)sels[i][3];
      uint32_t next_sel = evm_new_label(&a);
      evm_dup(&a, 1);
      evm_push_u32(&a, sv);
      evm_op(&a, EOP_EQ); evm_op(&a, EOP_ISZERO); evm_jumpi(&a, next_sel);
      evm_op(&a, EOP_POP); /* clean stack before entering handler! */
      evm_jump(&a, h_labels[i]);
      evm_bind(&a, next_sel);
    }
    evm_op(&a, EOP_POP);

    evm_bind(&a, lbl_bad_in);
    emit_refuse(&a, &c, S5_BAD_INPUT);

    /* Emit 7 handlers */
    emit_handler_issue(&a, &c);
    emit_handler_share(&a, &c);
    emit_handler_combine(&a, &c);
    emit_handlers_abort_expire(&a, &c);
    emit_handler_read(&a, &c);
    emit_handler_verify(&a, &c);

    /* Executable code ends here; immutable read-only table follows! */
    a.code_end = a.len;
    evm_bind_raw(&a, c.base.lbl_ro_data);
    evm_bytes(&a, ro, EM_RO_SIZE);
  }

  if (a.error || !evm_resolve(&a)) {
    free(buf);
    if (err) fputs("langc: T2_BUILD: -: runtime bytecode exceeded EIP-170 cap or failed label resolution\n", err);
    return 0;
  }
  *code_out = buf;
  *len_out = a.len;
  *code_end_out = a.code_end;
  return 1;
}

static int build_creation(const S4Digest *init_ckpt, const S4Digest *init_root,
                          const uint8_t *runtime, uint32_t runtime_len,
                          uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out,
                          FILE *err) {
  uint8_t *buf;
  EvmAsm a;
  uint32_t lbl_rt;

  if (runtime_len + 128u > T2_EIP3860_INIT_CAP) {
    if (err) fputs("langc: T2_BUILD: -: creation bytecode exceeds EIP-3860 cap\n", err);
    return 0;
  }
  buf = malloc(T2_EIP3860_INIT_CAP + 256u);
  if (!buf) {
    if (err) fputs("langc: T2_BUILD: -: out of memory\n", err);
    return 0;
  }
  evm_init(&a, buf, T2_EIP3860_INIT_CAP);
  lbl_rt = evm_new_label(&a);
  {
    uint32_t lbl_val_ok = evm_new_label(&a);
    /* Refuse non-zero msg.value on creation with 0 writes and empty runtime deploy (0 reverts). */
    evm_op(&a, EOP_CALLVALUE);
    evm_op(&a, EOP_ISZERO);
    evm_jumpi(&a, lbl_val_ok);
    evm_push_u32(&a, 0);
    evm_push_u32(&a, 0);
    evm_op(&a, EOP_RETURN);
    evm_bind(&a, lbl_val_ok);
  }

  /* SSTORE(ES_HDR_CHECKPOINT, init_ckpt) */
  evm_push_u256_be(&a, init_ckpt->b);
  evm_push_u32(&a, ES_HDR_CHECKPOINT);
  evm_op(&a, EOP_SSTORE);
  /* SSTORE(ES_HDR_STATE_ROOT, init_root) */
  evm_push_u256_be(&a, init_root->b);
  evm_push_u32(&a, ES_HDR_STATE_ROOT);
  evm_op(&a, EOP_SSTORE);
  /* CODECOPY(0, lbl_rt, runtime_len) */
  evm_push_u32(&a, runtime_len);
  evm_push_label(&a, lbl_rt);
  evm_push_u32(&a, 0);
  evm_op(&a, EOP_CODECOPY);
  /* RETURN(0, runtime_len) */
  evm_push_u32(&a, runtime_len);
  evm_push_u32(&a, 0);
  evm_op(&a, EOP_RETURN);

  a.code_end = a.len;
  evm_bind_raw(&a, lbl_rt);
  evm_bytes(&a, runtime, runtime_len);

  if (a.error || !evm_resolve(&a)) {
    free(buf);
    if (err) fputs("langc: T2_BUILD: -: creation bytecode assembly failed\n", err);
    return 0;
  }
  *code_out = buf;
  *len_out = a.len;
  *code_end_out = a.code_end;
  return 1;
}

int t2_compile_contract_ex(const T1Manifest *manif, const S5Policy *pol,
                           const T2Bounds *bounds, int is_s9,
                           T2Artifact *out, FILE *err) {
  T2Artifact art;
  S5Ledger init_led;
  char reason[256];
  uint8_t *id_buf;
  size_t id_len;

  if (!manif || !pol || !bounds || !out) return 0;
  memset(&art, 0, sizeof art);
  art.manifest = *manif;
  art.policy = *pol;
  art.bounds = *bounds;
  art.is_s9 = is_s9 ? 1 : 0;

  if (!s5_instance(&manif->site, &art.instance)
      || !s5_start(pol, &manif->site, &init_led)) {
    if (err) fputs("langc: T2_BUILD: -: cannot build initial on-chain ledger state\n", err);
    return 0;
  }
  art.initial_checkpoint = init_led.checkpoint;
  art.initial_state_root = init_led.digest;

  if (is_s9) {
    if (!t2_build_runtime_s9(manif, pol, &art.runtime_code, &art.runtime_len,
                             &art.runtime_code_end, err))
      return 0;
  } else {
    if (!build_runtime(manif, pol, &art.runtime_code, &art.runtime_len,
                       &art.runtime_code_end, err))
      return 0;
  }
  if (!t2_evm_audit(art.runtime_code, art.runtime_len, art.runtime_code_end, 0,
                    &art.runtime_audit, reason, sizeof reason)) {
    if (err) fprintf(err, "langc: T2_AUDIT: -: runtime bytecode audit failed: %s\n", reason);
    t2_artifact_free(&art);
    return 0;
  }

  if (!build_creation(&art.initial_checkpoint, &art.initial_state_root,
                      art.runtime_code, art.runtime_len,
                      &art.creation_code, &art.creation_len, &art.creation_code_end, err)) {
    t2_artifact_free(&art);
    return 0;
  }
  if (!t2_evm_audit(art.creation_code, art.creation_len, art.creation_code_end, 1,
                    &art.creation_audit, reason, sizeof reason)) {
    if (err) fprintf(err, "langc: T2_AUDIT: -: creation bytecode audit failed: %s\n", reason);
    t2_artifact_free(&art);
    return 0;
  }

  t2_keccak256(art.creation_code, art.creation_len, art.creation_keccak);
  t2_keccak256(art.runtime_code, art.runtime_len, art.runtime_keccak);

  /* Suite-3 code identity bound to manifest digest + both exact bytecodes */
  id_len = 32u + 4u + 32u + 4u + 32u + art.creation_len + art.runtime_len;
  id_buf = malloc(id_len);
  if (!id_buf) {
    if (err) fputs("langc: T2_BUILD: -: out of memory\n", err);
    t2_artifact_free(&art);
    return 0;
  }
  memcpy(id_buf, manif->digest.b, 32);
  s4_u32(id_buf + 32, art.creation_len);
  memcpy(id_buf + 36, art.creation_keccak, 32);
  s4_u32(id_buf + 68, art.runtime_len);
  memcpy(id_buf + 72, art.runtime_keccak, 32);
  memcpy(id_buf + 104, art.creation_code, art.creation_len);
  memcpy(id_buf + 104 + art.creation_len, art.runtime_code, art.runtime_len);
  if (!t1_program_digest(T1_PROG_T2_CODE, id_buf, id_len, &art.code_identity)) {
    free(id_buf);
    t2_artifact_free(&art);
    if (err) fputs("langc: T2_BUILD: -: cannot hash code identity\n", err);
    return 0;
  }
  free(id_buf);

  *out = art;
  return 1;
}

int t2_compile_contract(const T1Manifest *manif, const S5Policy *pol,
                        const T2Bounds *bounds, T2Artifact *out, FILE *err) {
  return t2_compile_contract_ex(manif, pol, bounds, 0, out, err);
}

void t2_artifact_free(T2Artifact *art) {
  if (!art) return;
  free(art->creation_code);
  free(art->runtime_code);
  memset(art, 0, sizeof *art);
}
