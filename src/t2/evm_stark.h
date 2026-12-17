#ifndef SIGNET_T2_EVM_STARK_H
#define SIGNET_T2_EVM_STARK_H

#include "t2/evm_asm.h"
#include "t2/evm_base.h"
#include "proof/s9.h"

/* Serialized S9Claim wire buffer layout (852 bytes) shared by standalone unit
   harness and T2-v2 on-chain contract claim builders. */
#define S9_EVM_CLAIM_WIRE 852u

/* Read-only S9-v2 STARK constant + AIR VM descriptor table (packed into runtime data):
   - +0   (32 B):   GOLD_P as 32-byte BE word (MLOAD at EM_S9_RO_BASE = 4 B vs PUSH8 = 9 B)
   - +32  (96 B):   12 Poseidon2 internal MDS diagonals (8B BE each)
   - +128 (8 B):    r_abs[8] = {2, 5, 9, 12, 16, 19, 23, 26}
   - +136 (8 B):    ext_rows32[8] = {1, 2, 3, 4, 27, 28, 29, 30}
   - +144 (8 B):    ext_rows64[8] = {29, 30, 31, 32, 55, 56, 57, 58}
   - +152 (12 B):   ex_pipe[6] (6 x 2B BE row indices)
   - +164 (var B):  Compact AIR VM bytecode programs for ISSUE, SHARE, PRESENT
   Total fits strictly within EM_S9_RO_CAP (5120 bytes, 0x5000..0x63FF). */
#define EM_S9_RO_CAP 5120u

/* Statically disjoint S9-v2 STARK verifier linear memory region (0x5000..0x10400).
   Peak memory 66,560 B << T1_MEMORY_CAP (131,072 B). */
enum {
  EM_S9_RO_BASE   = 0x5000, /* up to 5120 B RO S9 tables + AIR Micro-VM bytecode (0x5000..0x63FF) */
  EM_S9_RO_GOLD_P = 0x5000,
  EM_S9_RO_DIAG   = 0x5020,
  EM_S9_RO_RABS   = 0x5080,
  EM_S9_RO_EXT32  = 0x5088,
  EM_S9_RO_EXT64  = 0x5090,
  EM_S9_RO_EXPIPE = 0x5098,
  EM_S9_RO_PROGS  = 0x50A4,

  /* Public claim buffer (852 B: 0x6400..0x6753) */
  EM_S9_CLAIM     = 0x6400,

  /* Active parameters & transcript registers (0x6800..0x6FFF) */
  EM_S9_P_T       = 0x6800,
  EM_S9_P_P       = 0x6820,
  EM_S9_P_M       = 0x6840,
  EM_S9_P_W       = 0x6860,
  EM_S9_P_Q       = 0x6880,
  EM_S9_P_S       = 0x68A0,
  EM_S9_P_D       = 0x68C0,
  EM_S9_P_N       = 0x68E0,
  EM_S9_P_LOGN    = 0x6900,
  EM_S9_P_NFRI    = 0x6920,
  EM_S9_P_LASTDEG = 0x6940,
  EM_S9_P_QCOLS   = 0x6960,
  EM_S9_P_TOTAL   = 0x6980,
  EM_S9_P_G       = 0x69A0,
  EM_S9_P_WN      = 0x69C0,
  EM_S9_P_STRIDE  = 0x69E0,
  EM_S9_P_QSTART  = 0x6A00,
  EM_S9_P_PSIZE   = 0x6A20,
  EM_S9_CHAN      = 0x6A40,
  EM_S9_CD_BASE   = 0x6A60,
  EM_S9_CD_LEN    = 0x6A80,
  EM_S9_CD_CUR    = 0x6AA0,

  /* Extension field challenges (96 B = 3x32B each) */
  EM_S9_ALPHA     = 0x6AC0,
  EM_S9_Z         = 0x6B20,
  EM_S9_GZ        = 0x6B80,
  EM_S9_RHO       = 0x6BE0,
  EM_S9_BETA      = 0x6C40,
  EM_S9_FOLD      = 0x6CA0, /* 5 * 96 = 480 B */
  EM_S9_LAST      = 0x6E80, /* 4 * 96 = 384 B (ends 0x7000) */

  /* Depth-4 Merkle caps (7 * 512 = 3584 B) + cap reduction scratch (512 B) */
  EM_S9_CAPS      = 0x7000, /* 0x7000..0x7DFF */
  EM_S9_CAP_LVL   = 0x7E00, /* 0x7E00..0x7FFF */

  /* OOD evaluations: cur[66] (6336 B), nxt[42] (4032 B) */
  EM_S9_OOD_CUR   = 0x8000, /* 0x8000..0x98BF */
  EM_S9_OOD_NXT   = 0x9900, /* 0x9900..0xA8BF */

  /* Query indices (56 * 32 = 1792 B; reused during AIR for VM regs, callstack & TPL!), query row (2112 B) */
  EM_S9_QIDX      = 0xA900, /* 0xA900..0xAFFF */
  EM_S9_VM_REGS   = 0xA900, /* 16 * 32 = 512 B (free during AIR!) */
  EM_S9_VM_CSTACK = 0xAB00, /* 16 * 32 = 512 B (free during AIR!) */
  EM_S9_TPL       = 0xAD00, /* 512 B public frame template buffer for PRESENT (free during AIR!) */
  EM_S9_ROW       = 0xB000, /* 0xB000..0xB83F */
  EM_S9_V4        = 0xB840, /* 4 * 96 = 384 B */
  EM_S9_EXP       = 0xB9C0, /* 96 B */
  EM_S9_T0        = 0xBA20, /* 96 B Ext scratch 0 */
  EM_S9_T1        = 0xBA80, /* 96 B Ext scratch 1 */
  EM_S9_T2        = 0xBAE0, /* 96 B Ext scratch 2 */
  EM_S9_T3        = 0xBB40, /* 96 B Ext scratch 3 */
  EM_S9_T4        = 0xBBA0, /* 96 B Ext scratch 4 */
  EM_S9_T5        = 0xBC00, /* 96 B Ext scratch 5 */
  EM_S9_T6        = 0xBC60, /* 96 B Ext scratch 6 */
  EM_S9_T7        = 0xBCC0, /* 96 B Ext scratch 7 */
  EM_S9_S0        = 0xBE00, /* 24 scalar 32B scratch slots: 0xBE00..0xC0FF */

  /* Keccak-256 framed hash buffer. The 12 B prefix pad is before the slot
     (0xC114..0xC11F). The slot holds the 20 B header and a payload of
     3020 B at most. The largest payload that the emitters write is 2328 B
     (role PR, round 3 absorb: (2*41 + 3*4 + 3) Ext values of 24 B). */
  EM_S9_HBUF      = 0xC120, /* 0xC120..0xCCFF */

  /* Batch-inversion AIR evaluator (32-slot chunks, peak 9 KB). */
  EM_S9_EC_POW    = 0xCD00, /* 96 B */
  EM_S9_EC_GRP    = 0xCD60, /* 96 B */
  EM_S9_EC_SUM    = 0xCDC0, /* 96 B */
  EM_S9_EC_CNT    = 0xCE20, /* 32 B */
  EM_S9_EC_NUM    = 0xCE40, /* 32 * 96 = 3072 B */
  EM_S9_EC_DEN    = 0xDA40, /* 32 * 96 = 3072 B */
  EM_S9_EC_PROD   = 0xE640, /* 32 * 96 = 3072 B */
  EM_S9_RHO_POW   = 0xCE40, /* 66 * 96 = 6336 B (post-AIR) */
  EM_S9_DEEP_C1   = 0xE700, /* 96 B */
  EM_S9_DEEP_C2   = 0xE760, /* 96 B */

  /* Vertical Poseidon2 AIR evaluation workspace */
  EM_S9_AIR_ST    = 0xF240, /* 12 * 96 = 1152 B */
  EM_S9_AIR_RC    = 0xF6C0, /* 12 * 96 = 1152 B */
  EM_S9_AIR_WT    = 0xFB40, /* 8 * 96 = 768 B */
  EM_S9_AIR_U     = 0xFE40, /* 96 B */
  EM_S9_AIR_ZH    = 0xFEA0, /* 96 B */
  EM_S9_AIR_CB0   = 0xFF00, /* 96 B */
  EM_S9_AIR_CB1   = 0xFF60, /* 96 B */
  EM_S9_AIR_NB0   = 0xFFC0, /* 96 B */
  EM_S9_AIR_NB1   = 0x10020, /* 96 B */
  EM_S9_PEAK      = 0x10080  /* 65,664 B << T1_MEMORY_CAP (131,072 B) */
};

typedef struct {
  uint32_t ro_rc_addr;
  uint32_t s9_ro_addr;

  uint32_t fn_fp_pow;
  uint32_t fn_ext_add;
  uint32_t fn_ext_sub;
  uint32_t fn_ext_scale;
  uint32_t fn_ext_mul;
  uint32_t fn_ext_inv;
  uint32_t fn_ext_pow_u;
  uint32_t fn_ext_pow7;
  uint32_t fn_ext_copy;

  uint32_t fn_s9_hash;
  uint32_t fn_s9_node;
  uint32_t fn_s9_cap_root;
  uint32_t fn_s9_draw;
  uint32_t fn_s9_absorb;
  uint32_t fn_s9_indices;
  uint32_t fn_s9_unpack_ext;
  uint32_t fn_s9_read_ext_cd;
  uint32_t fn_s9_read_ext_arr;
  uint32_t fn_s9_horner;
  uint32_t fn_s9_auth_cap;
  uint32_t fn_s9_fold_pair;
  uint32_t fn_s9_fold4;
  uint32_t fn_s9_lincomb;
  uint32_t fn_s9_deep;
  uint32_t fn_s9_start;
  uint32_t fn_s9_cap_absorb;
  uint32_t fn_s9_parse_layer;

  uint32_t fn_ec_add;
  uint32_t fn_ec_add_sub;
  uint32_t fn_ec_flush;
  uint32_t fn_ec_batch;
  uint32_t fn_flush_row;
  uint32_t fn_p2_flush12;
  uint32_t fn_ext_external;
  uint32_t fn_ext_internal;
  uint32_t fn_eval_p2_per;
  uint32_t fn_air_vm;
  uint32_t fn_s9_air_eval;

  uint32_t fn_s9_verify;
} EvmStark;

/* Pack S9-v2 RO constants + AIR VM programs into OUT (if non-NULL); returns exact byte length <= EM_S9_RO_CAP. */
uint32_t t2_pack_s9_ro_data(uint8_t *out);
void emit_evm_stark(EvmAsm *a, EvmStark *s, uint32_t ro_rc_addr, uint32_t s9_ro_addr);

/* Build standalone Cancun EVM test runtime for Boundary C differential verification. */
int t2_build_stark_test_runtime(uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out);

#endif
