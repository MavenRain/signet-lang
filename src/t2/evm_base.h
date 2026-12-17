#ifndef SIGNET_T2_EVM_BASE_H
#define SIGNET_T2_EVM_BASE_H

#include "t2/evm_asm.h"
#include "t2/t2.h"

/* Statically disjoint EVM linear memory map (peak = 0x5000 = 20480 bytes). */
enum {
  EM_SPONGE      = 0x0000, /* 12 * 32 = 384 B Goldilocks sponge lanes */
  EM_EXT         = 0x0180, /* 12 * 32 = 384 B external matrix scratch */
  EM_SP_USED     = 0x0300, /* 32 B current sponge byte offset 0..55 */
  EM_SP_LANE     = 0x0320, /* 32 B current 7-byte lane accumulator */
  EM_RCPTR       = 0x0340, /* 32 B round-constant cursor during permute */
  EM_WTMP0       = 0x0360, /* 32 B general word scratch 0 */
  EM_WTMP1       = 0x0380, /* 32 B general word scratch 1 */
  EM_WTMP2       = 0x03A0, /* 32 B general word scratch 2 */
  EM_WTMP3       = 0x03C0, /* 32 B general word scratch 3 */
  EM_CALLER_ID   = 0x03E0, /* 32 B extracted uint32 caller ID (0 if foreign prefix) */

  /* Immutable read-only block copied at runtime startup via one CODECOPY:
     944 (RC) + 56 (PAD56) + 212 (MANIF) + 32 (INST) + 12 (RULES) + 512 (KEYS) = 1768 B */
  EM_RO_BASE     = 0x0400,
  EM_RO_RC       = 0x0400, /* 118 * 8 = 944 B Poseidon2 round constants */
  EM_RO_PAD56    = 0x07B0, /* 56 B: {0x01, 0, ..., 0} sponge padding block */
  EM_RO_MANIF    = 0x07E8, /* 212 B packed T1Manifest */
  EM_RO_INST     = 0x08BC, /* 32 B H_INSTANCE(site) */
  EM_RO_RULES    = 0x08DC, /* 12 B registrar(4), issuer(4), other(4) */
  EM_RO_KEYS     = 0x08E8, /* 512 B keys[0..15] (zero-padded beyond n) */
  EM_RO_SIZE     = 0x06E8, /* 1768 bytes total */

  /* Named 32-byte local scratch registers for protocol handlers (0x0B00..0x0FFF). */
  EM_WIRE_LEN    = 0x0B00,
  EM_PROP_LEN    = 0x0B20,
  EM_CUR_OP      = 0x0B40,
  EM_M_PURP      = 0x0B60,
  EM_M_K         = 0x0B80,
  EM_M_D         = 0x0BA0,
  EM_M_ROOT      = 0x0BC0,
  EM_M_ITEM      = 0x0BE0,
  EM_M_IDX       = 0x0C00,
  EM_M_PPTR      = 0x0C20,
  EM_M_PLEN      = 0x0C40,
  EM_M_ACC       = 0x0C60,
  EM_M_LVL       = 0x0C80,
  EM_C_PTR       = 0x0CA0,
  EM_C_LEN       = 0x0CC0,
  EM_C_AT        = 0x0CE0,
  EM_C_IDX       = 0x0D00,

  /* Protocol working state scratch (0x0D20..0x0FFF). */
  EM_P_SLOT_POS  = 0x0D20, /* 1..4 or 0 */
  EM_P_SLOT_KEY  = 0x0D40, /* keccak256 storage key for (instance, issuer, id) */
  EM_P_SLOT_BASE = 0x0D60, /* storage base 0x100 + 0x20*(pos-1) */
  EM_P_META      = 0x0D80, /* packed slot metadata word */
  EM_P_USED      = 0x0DA0,
  EM_P_RES       = 0x0DC0,
  EM_P_CNT       = 0x0DE0,
  EM_P_BEFORE    = 0x0E00,
  EM_P_AFTER     = 0x0E20,
  EM_P_CKPT      = 0x0E40,
  EM_P_SLOTHASH  = 0x0E60,
  EM_P_CALLDIG   = 0x0E80,
  EM_P_EVDIG     = 0x0EA0,
  EM_P_PROPDIG   = 0x0EC0,
  EM_P_WRITES    = 0x0EE0,
  EM_P_EVENTS    = 0x0F00,
  EM_P_ISSUEDIG  = 0x0F20,
  EM_P_RECEIPT   = 0x0F40,
  EM_P_MASK      = 0x0F60,
  EM_P_KCNT      = 0x0F80,
  EM_P_CERT_PTR  = 0x0FA0,
  EM_P_CERT_LEN  = 0x0FC0,
  EM_P_BATCH_PTR = 0x0FE0,

  /* Calldata copy buffers (EM_PROP leaves 32B trailing-zero padding 0x2B00..0x2B1F). */
  EM_WIRE        = 0x1000, /* up to 6190 B exact S5 wire command */
  EM_PROP        = 0x2900, /* up to 512 B proposal / verify proof (+ 32B zero pad) */

  /* Merkle, call-part, receipt, and ledger scratch buffers. */
  EM_MROW        = 0x2B20, /* 16 * 32 = 512 B Merkle row */
  EM_MPATHS      = 0x2D20, /* 16 * 160 = 2560 B canonical key path envelopes */
  EM_CALL_PARTS  = 0x3720, /* 13 * 32 = 416 B CALL_PART digests */
  EM_CERT_RECS   = 0x3920, /* 16 * 32 = 512 B ordered receipts */
  EM_SLOT_HASHES = 0x3B20, /* 4 * 32 = 128 B slot digests */
  EM_CK_RECS     = 0x3BA0, /* 4 * 32 = 128 B completed records */
  EM_BATCH_LEN   = 0x3C20, /* 32 B batch length */
  EM_BATCH_OFF   = 0x3C40, /* 32 B batch cursor */
  EM_EVID_DIG    = 0x3C60, /* 32 B H_EVIDENCE */
  EM_COMB_DIG    = 0x3C80, /* 32 B H_COMBINE */
  EM_REC_DIG     = 0x3CA0, /* 32 B H_RECORD */
  EM_REQ_BIND    = 0x3CC0, /* 32 B H_REQUEST */
  EM_V_EXP_MSG   = 0x3CE0, /* 32 B expected message for verify */
  EM_V_EXP_AUD   = 0x3D00, /* 32 B expected audience for verify */
  EM_V_EXP_CHAL  = 0x3D20, /* 32 B expected challenge for verify */
  EM_V_PROOF_LEN = 0x3D40, /* 32 B verify fixture proof length */
  EM_P_LOOP_I    = 0x3D60, /* 32 B loop counter i */
  EM_P_LOOP_J    = 0x3D80, /* 32 B loop counter j */
  EM_P_TMP_PTR   = 0x3DA0, /* 32 B temp pointer */
  EM_P_TMP_LEN   = 0x3DC0, /* 32 B temp length */
  EM_P_PACK_OFF  = 0x3DE0, /* 32 B reply pack cursor */
  EM_P_REC_BASE  = 0x3E00, /* 32 B scratch slot base for read */
  EM_P_HDR_W0    = 0x3E20, /* 32 B extra scratch */
  EM_P_SH_PTR    = 0x3E40, /* 32 B share pointer */
  EM_P_SH_LEN    = 0x3E60, /* 32 B share length */
  EM_P_SH_IDX    = 0x3E80, /* 32 B share index */
  EM_P_SH_KEY    = 0x3EA0, /* 32 B share key */
  EM_P_SH_RESP   = 0x3EC0, /* 32 B share response */
  EM_P_SH_CHAL   = 0x3EE0, /* 32 B share challenge */
  EM_P_SH_PPTR   = 0x3F00, /* 32 B share path pointer */
  EM_P_SH_PLEN   = 0x3F20, /* 32 B share path length */
  EM_P_MASK_BUF  = 0x3F40, /* 32 B packed 1-2 byte mask scratch */
  EM_P_TMP_D0    = 0x3F60, /* 32 B temp digest */
  EM_P_TMP_D1    = 0x3F80, /* 32 B temp digest */
  EM_S9_AUX_OFF  = 0x3FA0, /* 32 B S9 arg1 calldata offset (aux/prop/proof) */
  EM_S9_AUX_LEN  = 0x3FC0, /* 32 B S9 arg1 remaining calldata length */
  EM_S9_MANIF_DIG= 0x3FE0, /* 32 B S9 immutable manifest digest */

  /* ABI return output buffer (64B ABI header + 9B S5 header + <= 2749B payload + pad). */
  EM_OUT         = 0x4000, /* 0x4000..0x4FFF (4096 B) */
  EM_PAY         = 0x4049, /* EM_OUT + 64 + 9 (direct payload write target for Read/Cert!) */
  EM_PEAK        = 0x5000  /* 20480 B */
};

/* Explicit on-chain storage slot map. */
enum {
  ES_HDR_COUNTS     = 0x00, /* used | (reserved<<32) | (count<<64) */
  ES_HDR_CHECKPOINT = 0x01, /* 32-byte H_CHECKPOINT digest */
  ES_HDR_STATE_ROOT = 0x02, /* 32-byte H_STATE digest */
  ES_LEAF_BASE      = 0x10, /* 0x10..0x13: completion leaf RECORD digests */
  ES_SLOT_BASE      = 0x100,/* slot idx i -> 0x100 + 0x20*i */
  ES_SLOT_STRIDE    = 0x20,
  /* Per-slot offsets relative to ES_SLOT_BASE + ES_SLOT_STRIDE * i:
     +0x00: packed meta = (issuer<<192)|(id<<160)|(expiry<<128)|(aborter<<96)|(phase<<64)|(mask<<32)|pos
     +0x01: commitment (32B)
     +0x02: binding (32B)
     +0x03: record (32B)
     +0x04: slot_digest (32B cached H_SLOT)
     +0x10 + j (j=0..n-1): receipts[j] (32B PARTIAL digest) */
  ES_SOFF_META      = 0x00,
  ES_SOFF_COMM      = 0x01,
  ES_SOFF_BIND      = 0x02,
  ES_SOFF_REC       = 0x03,
  ES_SOFF_DIG       = 0x04,
  ES_SOFF_RECS      = 0x10
};

typedef struct {
  uint32_t lbl_ro_data;
  uint32_t fn_pow7;
  uint32_t fn_ext_mat;
  uint32_t fn_int_mat;
  uint32_t fn_full4;
  uint32_t fn_permute;
  uint32_t fn_sponge_init;
  uint32_t fn_sponge_absorb;
  uint32_t fn_sponge_start;
  uint32_t fn_sponge_field;
  uint32_t fn_sponge_num;
  uint32_t fn_sponge_word32;
  uint32_t fn_sponge_finish;
  uint32_t fn_canonical;
  uint32_t fn_popcount;
  uint32_t fn_key_depth;
  uint32_t fn_hash_leaf_or_pad;
  uint32_t fn_hash_node;
  uint32_t fn_merkle_verify;
  uint32_t fn_merkle_ckpt;
  uint32_t fn_merkle_all_keys;
  uint32_t fn_mpath_hdr;
  uint32_t fn_call_digest;
  uint32_t fn_fixture_proof;
  uint32_t fn_mem_eq;
  uint32_t fn_return_refusal;
  uint32_t fn_return_ok;
} EvmBase;

/* Build the 1768-byte read-only immutable data block (RC, PAD56, manifest,
   instance, policy rules, registered public keys; zero secrets). */
int t2_pack_ro_data(const T1Manifest *manif, const S5Policy *pol,
                    uint8_t out[EM_RO_SIZE]);

/* Emit all base crypto, Merkle, call-digest, fixture-proof, and return
   subroutines into A. Caller must emit the RO data block at lbl_ro_data
   after executable code_end. When is_s9 == 0 emits byte-identical S7 base. */
void evm_emit_base(EvmAsm *a, EvmBase *b);
void evm_emit_base_ex(EvmAsm *a, EvmBase *b, int is_s9);

/* Helper inline snippets for clean EVM memory / integer operations. */
void evm_mload_at(EvmAsm *a, uint32_t addr);
void evm_mstore_at(EvmAsm *a, uint32_t addr);
void evm_load_u32_at(EvmAsm *a, uint32_t addr);  /* MLOAD(addr) >> 224 */
void evm_load_u32_dyn(EvmAsm *a);                /* stack [addr] -> [u32] */

#endif
