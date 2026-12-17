#include "t2/evm_contract_s9.h"
#include "t2/evm_base.h"
#include "t2/evm_stark.h"
#include "protocol/ledger.h"
#include "protocol/partial.h"
#include "base/field.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S_SCR(i) (EM_S9_S0 + 32u * (uint32_t)(i))

/* Compact sponge descriptor ops (3 bytes/entry in S9 RO block). */
enum {
  SD_END     = 0u,  /* finish sponge & return digest */
  SD_F32     = 1u,  /* sponge_field(val, 32) */
  SD_U32     = 2u,  /* sponge_num(MLOAD(val) >> 224) */
  SD_NUM     = 3u,  /* sponge_num(MLOAD(val)) */
  SD_SH_F32  = 4u,  /* sponge_field(MLOAD(EM_P_SH_PTR) + val, 32) */
  SD_SH_U32  = 5u,  /* sponge_num(MLOAD(MLOAD(EM_P_SH_PTR) + val) >> 224) */
  SD_VAR_HDR = 6u,  /* sponge_field(val, MLOAD(EM_P_HDR_W0)) */
  SD_VAR_K32 = 7u,  /* sponge_field(val, MLOAD(EM_P_KCNT) << 5) */
  SD_SH_PATH = 8u,  /* sponge_field(MLOAD(EM_P_SH_PTR)+164, MLOAD(EM_P_SH_LEN)-164) */
  SD_SLOTS   = 9u,  /* sponge_field(EM_SLOT_HASHES, MLOAD(EM_P_HDR_W0) << 5) */
  SD_LIT     = 10u, /* sponge_num(val) */
  SD_PAUSE   = 12u  /* return 0 without finishing sponge (prefix cache) */
};

/* Compact H_PROPOSE 276B frame writer ops (3 bytes/entry). */
enum {
  PF_END = 0u,
  PF_F32 = 1u,
  PF_NUM = 2u,
  PF_BLK = 3u,
  PF_LIT = 4u
};

/* Compact 5-byte check/copy table ops (op:u8, a:u16, b:u16; RT_END is 1 byte). */
enum {
  RT_END        = 0u,
  RT_EQ_MM      = 1u, /* MLOAD(a) == MLOAD(b) */
  RT_EQ_U32_M   = 2u, /* u32_be(a) == MLOAD(b) */
  RT_EQ_U32_IMM = 3u, /* u32_be(a) == b */
  RT_EQ_M_IMM   = 4u, /* MLOAD(a) == b */
  RT_EQ_PTR_M   = 5u, /* MLOAD(MLOAD(EM_P_TMP_D0) + a) == MLOAD(b) */
  RT_EQ_SH_M    = 6u, /* MLOAD(MLOAD(EM_P_SH_PTR) + a) == MLOAD(b) */
  RT_CPY32      = 7u, /* MSTORE(b, MLOAD(a)) */
  RT_ST_U32BE   = 8u, /* MSTORE(b, MLOAD(a) << 224) */
  RT_CANON      = 9u  /* fn_canon_arr(a, b) != 0 */
};

typedef struct {
  uint8_t *buf;
  uint32_t pos;
  uint32_t off_req, off_iss, off_sh_pfx, off_sh_sfx, off_part;
  uint32_t off_slot, off_state, off_evid, off_comb, off_rec, off_ev, off_pres;
  uint32_t off_prop_frame;
  uint32_t rt_prop_chk, rt_prop_clm1, rt_prop_clm2;
  uint32_t rt_auth_sh, rt_iss_in, rt_sh_pf, rt_comb_cert, rt_comb_sh, rt_comb_log;
  uint32_t rt_read_in, rt_read_pay, rt_ver_m1, rt_ver_m0, rt_ver_ctx, rt_ver_clm;
  uint32_t overflow; /* 1 = an operand did not fit in 16 bits */
} SpTable;

static void sd_b(SpTable *t, uint8_t b) {
  if (t->buf) t->buf[t->pos] = b;
  ++t->pos;
}

static void sd_hdr(SpTable *t, uint8_t tag, uint8_t cnt) {
  sd_b(t, tag);
  sd_b(t, cnt);
}

/* An operand has 16 bits in the table. A larger value sets t->overflow (build failure). */
static void sd_op(SpTable *t, uint8_t op, uint32_t val) {
  if (val > 0xffffu) t->overflow = 1u;
  sd_b(t, op);
  sd_b(t, (uint8_t)((val >> 8) & 0xffu));
  sd_b(t, (uint8_t)(val & 0xffu));
}

static void rt_op(SpTable *t, uint8_t op, uint32_t a, uint32_t b) {
  if (a > 0xffffu || b > 0xffffu) t->overflow = 1u;
  sd_b(t, op);
  sd_b(t, (uint8_t)((a >> 8) & 0xffu)); sd_b(t, (uint8_t)(a & 0xffu));
  sd_b(t, (uint8_t)((b >> 8) & 0xffu)); sd_b(t, (uint8_t)(b & 0xffu));
}

static void rt_end(SpTable *t) { sd_b(t, RT_END); }

static uint32_t pack_sp_table(uint8_t *out, SpTable *t) {
  memset(t, 0, sizeof *t);
  t->buf = out;

  /* 1. H_REQUEST (16 fields; commitment BEFORE aborter) */
  t->off_req = t->pos;
  sd_hdr(t, H_REQUEST, 16u);
  sd_op(t, SD_F32, EM_RO_MANIF + 4u);
  sd_op(t, SD_U32, EM_RO_MANIF + 36u);
  sd_op(t, SD_U32, EM_RO_MANIF + 40u);
  sd_op(t, SD_U32, EM_RO_MANIF + 44u);
  sd_op(t, SD_U32, EM_RO_MANIF + 48u);
  sd_op(t, SD_U32, EM_RO_MANIF + 52u);
  sd_op(t, SD_F32, EM_RO_INST);
  sd_op(t, SD_F32, EM_RO_MANIF + 56u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 120u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_U32, EM_WIRE + 132u);
  sd_op(t, SD_U32, EM_WIRE + 136u);
  sd_op(t, SD_U32, EM_WIRE + 140u);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_U32, EM_WIRE + 144u);
  sd_op(t, SD_END, 0u);

  /* 2. H_ISSUE (5 fields) */
  t->off_iss = t->pos;
  sd_hdr(t, H_ISSUE, 5u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_F32, EM_RO_INST);
  sd_op(t, SD_F32, EM_RO_MANIF + 56u);
  sd_op(t, SD_U32, EM_WIRE + 132u);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_END, 0u);

  /* 3a. H_SHARE prefix (fields 0..11, invariant across all shares of a request; pause!) */
  t->off_sh_pfx = t->pos;
  sd_hdr(t, H_SHARE, 16u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_F32, EM_RO_INST);
  sd_op(t, SD_F32, EM_RO_MANIF + 56u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 120u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_U32, EM_WIRE + 132u);
  sd_op(t, SD_U32, EM_WIRE + 136u);
  sd_op(t, SD_U32, EM_WIRE + 140u);
  sd_op(t, SD_U32, EM_WIRE + 144u);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_F32, EM_P_ISSUEDIG);
  sd_op(t, SD_PAUSE, 0u);

  /* 3b. H_SHARE suffix (fields 12..15, tag=0 continues sponge!) */
  t->off_sh_sfx = t->pos;
  sd_hdr(t, 0u, 0u);
  sd_op(t, SD_SH_U32, 0u);
  sd_op(t, SD_SH_F32, 68u);
  sd_op(t, SD_SH_F32, 100u);
  sd_op(t, SD_SH_PATH, 0u);
  sd_op(t, SD_END, 0u);

  /* 4. H_PARTIAL (7 fields) */
  t->off_part = t->pos;
  sd_hdr(t, H_PARTIAL, 7u);
  sd_op(t, SD_SH_F32, 4u);
  sd_op(t, SD_SH_U32, 0u);
  sd_op(t, SD_SH_F32, 68u);
  sd_op(t, SD_SH_F32, 100u);
  sd_op(t, SD_SH_F32, 132u);
  sd_op(t, SD_SH_F32, 36u);
  sd_op(t, SD_SH_PATH, 0u);
  sd_op(t, SD_END, 0u);

  /* 5. H_SLOT (7 fields) */
  t->off_slot = t->pos;
  sd_hdr(t, H_SLOT, 7u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_NUM, EM_P_TMP_PTR);
  sd_op(t, SD_NUM, EM_P_TMP_LEN);
  sd_op(t, SD_VAR_HDR, EM_P_MASK_BUF);
  sd_op(t, SD_NUM, EM_P_KCNT);
  sd_op(t, SD_VAR_K32, EM_CERT_RECS);
  sd_op(t, SD_F32, EM_REC_DIG);
  sd_op(t, SD_END, 0u);

  /* 6. H_STATE (10 fields) */
  t->off_state = t->pos;
  sd_hdr(t, H_STATE, 10u);
  sd_op(t, SD_F32, EM_RO_INST);
  sd_op(t, SD_F32, EM_RO_MANIF + 56u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 120u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_NUM, EM_P_HDR_W0);
  sd_op(t, SD_NUM, EM_P_TMP_PTR);
  sd_op(t, SD_NUM, EM_P_TMP_LEN);
  sd_op(t, SD_F32, EM_P_CKPT);
  sd_op(t, SD_SLOTS, 0u);
  sd_op(t, SD_END, 0u);

  /* 7. H_EVIDENCE (3 fields) */
  t->off_evid = t->pos;
  sd_hdr(t, H_EVIDENCE, 3u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_NUM, EM_P_KCNT);
  sd_op(t, SD_VAR_K32, EM_CERT_RECS);
  sd_op(t, SD_END, 0u);

  /* 8. H_COMBINE (8 fields) */
  t->off_comb = t->pos;
  sd_hdr(t, H_COMBINE, 8u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 120u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_NUM, EM_P_KCNT);
  sd_op(t, SD_VAR_HDR, EM_P_MASK_BUF);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_F32, EM_EVID_DIG);
  sd_op(t, SD_END, 0u);

  /* 9. H_RECORD (6 fields) */
  t->off_rec = t->pos;
  sd_hdr(t, H_RECORD, 6u);
  sd_op(t, SD_F32, EM_WIRE + 180u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_VAR_HDR, EM_P_MASK_BUF);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_F32, EM_EVID_DIG);
  sd_op(t, SD_END, 0u);

  /* 10. H_EVENT (7 fields) */
  t->off_ev = t->pos;
  sd_hdr(t, H_EVENT, 7u);
  sd_op(t, SD_U32, EM_WIRE + 132u);
  sd_op(t, SD_U32, EM_WIRE + 136u);
  sd_op(t, SD_F32, EM_RO_MANIF + 88u);
  sd_op(t, SD_U32, EM_RO_MANIF + 124u);
  sd_op(t, SD_VAR_HDR, EM_P_MASK_BUF);
  sd_op(t, SD_F32, EM_WIRE + 148u);
  sd_op(t, SD_F32, EM_REC_DIG);
  sd_op(t, SD_END, 0u);

  /* 11. H_PRESENT (8 fields) */
  t->off_pres = t->pos;
  sd_hdr(t, H_PRESENT, 8u);
  sd_op(t, SD_F32, EM_RO_INST);
  sd_op(t, SD_F32, EM_RO_MANIF + 56u);
  sd_op(t, SD_LIT, 1u);
  sd_op(t, SD_F32, EM_WIRE + 92u);
  sd_op(t, SD_F32, EM_WIRE + 124u);
  sd_op(t, SD_F32, EM_WIRE + 156u);
  sd_op(t, SD_NUM, EM_P_CNT);
  sd_op(t, SD_F32, EM_P_CKPT);
  sd_op(t, SD_END, 0u);

  /* 12. H_PROPOSE 276B frame descriptor (13 fields) */
  t->off_prop_frame = t->pos;
  sd_op(t, PF_F32, EM_RO_INST);
  sd_op(t, PF_F32, EM_RO_MANIF + 56u);
  sd_op(t, PF_F32, EM_P_BEFORE);
  sd_op(t, PF_NUM, EM_CUR_OP);
  sd_op(t, PF_NUM, EM_CALLER_ID);
  sd_op(t, PF_BLK, 0u);
  sd_op(t, PF_F32, EM_P_CALLDIG);
  sd_op(t, PF_F32, EM_P_AFTER);
  sd_op(t, PF_LIT, 0u);
  sd_op(t, PF_NUM, EM_P_SLOT_POS);
  sd_op(t, PF_NUM, EM_P_WRITES);
  sd_op(t, PF_NUM, EM_P_EVENTS);
  sd_op(t, PF_F32, EM_P_EVDIG);
  sd_op(t, PF_END, 0u);

  /* Compact check & copy tables for fn_run_tbl */
  t->rt_prop_chk = t->pos;
  rt_op(t, RT_EQ_MM, EM_PROP + 32u, EM_P_AFTER);
  rt_op(t, RT_EQ_MM, EM_PROP + 128u, EM_P_EVDIG);
  rt_op(t, RT_EQ_U32_IMM, EM_PROP + 160u, 0u);
  rt_op(t, RT_EQ_U32_M, EM_PROP + 164u, EM_P_SLOT_POS);
  rt_op(t, RT_EQ_U32_M, EM_PROP + 168u, EM_P_WRITES);
  rt_op(t, RT_EQ_U32_M, EM_PROP + 172u, EM_P_EVENTS);
  rt_end(t);

  t->rt_prop_clm1 = t->pos;
  rt_op(t, RT_CPY32, EM_S9_MANIF_DIG, EM_S9_CLAIM + 8u);
  rt_op(t, RT_CPY32, EM_P_PROPDIG, EM_S9_CLAIM + 40u);
  rt_op(t, RT_CPY32, EM_P_CALLDIG, EM_S9_CLAIM + 72u);
  rt_op(t, RT_ST_U32BE, EM_P_USED, EM_S9_CLAIM + 708u);
  rt_op(t, RT_ST_U32BE, EM_P_RES, EM_S9_CLAIM + 712u);
  rt_op(t, RT_ST_U32BE, EM_P_CNT, EM_S9_CLAIM + 716u);
  rt_end(t);

  t->rt_prop_clm2 = t->pos;
  rt_op(t, RT_ST_U32BE, EM_CUR_OP, EM_S9_CLAIM + 828u);
  rt_op(t, RT_ST_U32BE, EM_P_SLOT_POS, EM_S9_CLAIM + 836u);
  rt_op(t, RT_ST_U32BE, EM_P_WRITES, EM_S9_CLAIM + 840u);
  rt_op(t, RT_ST_U32BE, EM_P_EVENTS, EM_S9_CLAIM + 844u);
  rt_end(t);

  t->rt_auth_sh = t->pos;
  rt_op(t, RT_ST_U32BE, EM_P_SH_IDX, EM_S9_CLAIM + 4u);
  rt_op(t, RT_CPY32, EM_WIRE + 216u + 132u, EM_S9_CLAIM + 40u);
  rt_op(t, RT_CPY32, EM_WIRE + 216u + 68u, EM_S9_CLAIM + 104u);
  rt_op(t, RT_CPY32, EM_WIRE + 216u + 100u, EM_S9_CLAIM + 136u);
  rt_end(t);

  t->rt_iss_in = t->pos;
  rt_op(t, RT_EQ_U32_IMM, EM_WIRE + 212u, 32u);
  rt_op(t, RT_CANON, EM_WIRE + 216u, 1u);
  rt_end(t);

  t->rt_sh_pf = t->pos;
  rt_op(t, RT_EQ_MM, EM_WIRE + 216u + 4u, EM_WIRE + 180u);
  rt_op(t, RT_EQ_MM, EM_WIRE + 216u + 36u, EM_P_ISSUEDIG);
  rt_op(t, RT_EQ_U32_M, EM_WIRE + 216u + 188u, EM_P_SH_IDX);
  rt_end(t);

  t->rt_comb_cert = t->pos;
  rt_op(t, RT_EQ_PTR_M, 0u, EM_WIRE + 180u);
  rt_op(t, RT_EQ_PTR_M, 32u, EM_RO_MANIF + 88u);
  rt_op(t, RT_EQ_PTR_M, 64u, EM_WIRE + 148u);
  rt_end(t);

  t->rt_comb_sh = t->pos;
  rt_op(t, RT_EQ_SH_M, 4u, EM_WIRE + 180u);
  rt_op(t, RT_EQ_SH_M, 36u, EM_P_ISSUEDIG);
  rt_end(t);

  t->rt_comb_log = t->pos;
  rt_op(t, RT_CPY32, EM_RO_MANIF + 88u, EM_OUT + 0u);
  rt_op(t, RT_CPY32, EM_P_MASK, EM_OUT + 64u);
  rt_op(t, RT_CPY32, EM_WIRE + 148u, EM_OUT + 96u);
  rt_op(t, RT_CPY32, EM_P_EVDIG, EM_OUT + 128u);
  rt_end(t);

  t->rt_read_in = t->pos;
  rt_op(t, RT_EQ_M_IMM, EM_WIRE_LEN, 100u);
  rt_op(t, RT_EQ_U32_IMM, EM_WIRE + 4u, 92u);
  rt_op(t, RT_CANON, EM_WIRE + 60u, 1u);
  rt_end(t);

  t->rt_read_pay = t->pos;
  rt_op(t, RT_ST_U32BE, EM_P_SLOT_POS, EM_PAY);
  rt_op(t, RT_ST_U32BE, EM_P_USED, EM_PAY + 128u);
  rt_op(t, RT_ST_U32BE, EM_P_RES, EM_PAY + 132u);
  rt_op(t, RT_ST_U32BE, EM_P_CNT, EM_PAY + 136u);
  rt_op(t, RT_CPY32, EM_P_CKPT, EM_PAY + 140u);
  rt_op(t, RT_CPY32, EM_P_BEFORE, EM_PAY + 172u);
  rt_end(t);

  t->rt_ver_m1 = t->pos;
  rt_op(t, RT_EQ_M_IMM, EM_P_TMP_D0, 216u);
  rt_op(t, RT_EQ_M_IMM, EM_WIRE_LEN, 260u);
  rt_op(t, RT_EQ_U32_IMM, EM_WIRE + 224u, 32u);
  rt_op(t, RT_CANON, EM_WIRE + 192u, 1u);
  rt_op(t, RT_CANON, EM_WIRE + 228u, 1u);
  rt_end(t);

  t->rt_ver_m0 = t->pos;
  rt_op(t, RT_EQ_M_IMM, EM_P_TMP_D0, 180u);
  rt_op(t, RT_EQ_M_IMM, EM_WIRE_LEN, 224u);
  rt_op(t, RT_EQ_U32_IMM, EM_WIRE + 188u, 32u);
  rt_op(t, RT_CANON, EM_WIRE + 192u, 1u);
  rt_end(t);

  t->rt_ver_ctx = t->pos;
  rt_op(t, RT_EQ_MM, EM_WIRE + 92u, EM_V_EXP_MSG);
  rt_op(t, RT_EQ_MM, EM_WIRE + 124u, EM_V_EXP_AUD);
  rt_op(t, RT_EQ_MM, EM_WIRE + 156u, EM_V_EXP_CHAL);
  rt_op(t, RT_EQ_U32_M, EM_WIRE + 188u, EM_P_CNT);
  rt_op(t, RT_EQ_MM, EM_WIRE + 192u, EM_P_CKPT);
  rt_end(t);

  t->rt_ver_clm = t->pos;
  rt_op(t, RT_CPY32, EM_S9_MANIF_DIG, EM_S9_CLAIM + 8u);
  rt_op(t, RT_CPY32, EM_WIRE + 228u, EM_S9_CLAIM + 40u);
  rt_op(t, RT_CPY32, EM_P_CKPT, EM_S9_CLAIM + 72u);
  rt_op(t, RT_CPY32, EM_WIRE + 92u, EM_S9_CLAIM + 104u);
  rt_op(t, RT_CPY32, EM_RO_INST, EM_S9_CLAIM + 220u);
  rt_op(t, RT_CPY32, EM_RO_MANIF + 56u, EM_S9_CLAIM + 252u);
  rt_op(t, RT_CPY32, EM_RO_MANIF + 88u, EM_S9_CLAIM + 284u);
  rt_op(t, RT_CPY32, EM_P_CKPT, EM_S9_CLAIM + 316u);
  rt_op(t, RT_ST_U32BE, EM_P_CNT, EM_S9_CLAIM + 364u);
  rt_end(t);

  return t->pos;
}

typedef struct {
  EvmBase base;
  EvmStark stark;
  SpTable sp;
  uint32_t sp_base;
  uint32_t lbl_s9_ro;

  uint32_t fn_sp_desc;
  uint32_t fn_run_tbl;
  uint32_t fn_canon_arr;
  uint32_t fn_check_zero_pad;
  uint32_t fn_decode_abi;
  uint32_t fn_decode_req_op;
  uint32_t fn_allows;
  uint32_t fn_check_site_shape;
  uint32_t fn_check_req_shape;
  uint32_t fn_check_key_path;
  uint32_t fn_check_share_shape;
  uint32_t fn_unpack_mask;
  uint32_t fn_check_cert_shape;
  uint32_t fn_pack_mask_mem;
  uint32_t fn_slot_lookup;
  uint32_t fn_load_hdr;
  uint32_t fn_check_req_ctx;
  uint32_t fn_open_slot_ctx;
  uint32_t fn_check_share_chal_rec;
  uint32_t fn_load_ordered_recs;
  uint32_t fn_compute_slot_hash;
  uint32_t fn_compute_state_root;
  uint32_t fn_store_hdr_and_root;
  uint32_t fn_s9_check_auth;
  uint32_t fn_propose_slot_write;
  uint32_t fn_s9_check_propose;

  uint32_t ref[14]; /* global refusal entry points indexed by S5Code */

  uint32_t h_issue;
  uint32_t h_share;
  uint32_t h_combine;
  uint32_t h_abort;
  uint32_t h_expire;
  uint32_t h_read;
  uint32_t h_verify;
  uint32_t h_terminal_commit;
} S9Contract;

static void emit_manif_u32(EvmAsm *a, uint32_t off) {
  evm_load_u32_at(a, EM_RO_MANIF + off);
}

static void emit_meta_u32(EvmAsm *a, uint32_t shift) {
  evm_mload_at(a, EM_P_META);
  if (shift) {
    evm_push_u32(a, shift);
    evm_op(a, EOP_SHR);
  }
  evm_push_u32(a, 0xffffffffu);
  evm_op(a, EOP_AND);
}

static void emit_mstore_u32_be(EvmAsm *a, uint32_t addr) {
  evm_push_u32(a, 224u);
  evm_op(a, EOP_SHL);
  evm_mstore_at(a, addr);
}

/* [ret, desc_off] -> [digest256 or 0 on pause] : table-driven Suite 3 sponge hash. */
static void emit_sp_desc(EvmAsm *a, const S9Contract *c) {
  uint32_t no_st = evm_new_label(a), lp = evm_new_label(a);
  uint32_t l_end = evm_new_label(a), l_pause = evm_new_label(a);
  uint32_t l_f32 = evm_new_label(a), l_u32 = evm_new_label(a), l_num = evm_new_label(a);
  uint32_t l_shf = evm_new_label(a), l_shu = evm_new_label(a), l_vh = evm_new_label(a);
  uint32_t l_vk = evm_new_label(a), l_shp = evm_new_label(a), l_sl = evm_new_label(a);
  uint32_t do_field = evm_new_label(a), do_num = evm_new_label(a);

  evm_bind(a, c->fn_sp_desc);
  evm_push_u32(a, c->sp_base); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_push_u32(a, 2u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 248u); evm_op(a, EOP_SHR); /* [word, tag] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, no_st);
  evm_swap(a, 1); evm_push_u32(a, 240u); evm_op(a, EOP_SHR);
  evm_push_u32(a, 0xffu); evm_op(a, EOP_AND); /* [tag, cnt] */
  evm_call2(a, c->base.fn_sponge_start);
  evm_jump(a, lp);

  evm_bind(a, no_st);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);

  evm_bind(a, lp);
  evm_mload_at(a, S_SCR(0));
  evm_dup(a, 1); evm_push_u32(a, 3u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 232u); evm_op(a, EOP_SHR);
  evm_push_u32(a, 0xffffu); evm_op(a, EOP_AND); /* [word, val] */
  evm_swap(a, 1); evm_push_u32(a, 248u); evm_op(a, EOP_SHR); /* [val, op] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, l_end);
  evm_dup(a, 1); evm_push_u32(a, SD_F32);     evm_op(a, EOP_EQ); evm_jumpi(a, l_f32);
  evm_dup(a, 1); evm_push_u32(a, SD_U32);     evm_op(a, EOP_EQ); evm_jumpi(a, l_u32);
  evm_dup(a, 1); evm_push_u32(a, SD_NUM);     evm_op(a, EOP_EQ); evm_jumpi(a, l_num);
  evm_dup(a, 1); evm_push_u32(a, SD_SH_F32);  evm_op(a, EOP_EQ); evm_jumpi(a, l_shf);
  evm_dup(a, 1); evm_push_u32(a, SD_SH_U32);  evm_op(a, EOP_EQ); evm_jumpi(a, l_shu);
  evm_dup(a, 1); evm_push_u32(a, SD_VAR_HDR); evm_op(a, EOP_EQ); evm_jumpi(a, l_vh);
  evm_dup(a, 1); evm_push_u32(a, SD_VAR_K32); evm_op(a, EOP_EQ); evm_jumpi(a, l_vk);
  evm_dup(a, 1); evm_push_u32(a, SD_SH_PATH); evm_op(a, EOP_EQ); evm_jumpi(a, l_shp);
  evm_dup(a, 1); evm_push_u32(a, SD_SLOTS);   evm_op(a, EOP_EQ); evm_jumpi(a, l_sl);
  evm_push_u32(a, SD_LIT); evm_op(a, EOP_EQ); evm_jumpi(a, do_num);
  /* SD_PAUSE */
  evm_bind(a, l_pause);
  evm_op(a, EOP_POP); evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, l_end);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, l_f32); evm_op(a, EOP_POP); evm_push_u32(a, 32u); evm_jump(a, do_field);
  evm_bind(a, l_u32); evm_op(a, EOP_POP); evm_load_u32_dyn(a); evm_jump(a, do_num);
  evm_bind(a, l_num); evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD); evm_jump(a, do_num);
  evm_bind(a, l_shf); evm_op(a, EOP_POP); evm_mload_at(a, EM_P_SH_PTR); evm_op(a, EOP_ADD);
  evm_push_u32(a, 32u); evm_jump(a, do_field);
  evm_bind(a, l_shu); evm_op(a, EOP_POP); evm_mload_at(a, EM_P_SH_PTR); evm_op(a, EOP_ADD);
  evm_load_u32_dyn(a); evm_jump(a, do_num);
  evm_bind(a, l_vh);  evm_op(a, EOP_POP); evm_mload_at(a, EM_P_HDR_W0); evm_jump(a, do_field);
  evm_bind(a, l_vk);  evm_op(a, EOP_POP); evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 5u);
  evm_op(a, EOP_SHL); evm_jump(a, do_field);
  evm_bind(a, l_shp); evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_jump(a, do_field);
  evm_bind(a, l_sl);  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, EM_SLOT_HASHES); evm_mload_at(a, EM_P_HDR_W0);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);

  evm_bind(a, do_field);
  evm_call2(a, c->base.fn_sponge_field);
  evm_jump(a, lp);

  evm_bind(a, do_num);
  evm_call1(a, c->base.fn_sponge_num);
  evm_jump(a, lp);
}

/* [ret, tbl_off, ref_code] -> [] : 5-byte check/copy table interpreter. Jumps directly to
   fn_return_refusal(ref_code) on check failure. Uses S_SCR(0..1). */
static void emit_run_tbl(EvmAsm *a, const S9Contract *c) {
  uint32_t lp = evm_new_label(a), rt_end_l = evm_new_label(a);
  uint32_t l_mm = evm_new_label(a), l_u32m = evm_new_label(a), l_u32i = evm_new_label(a);
  uint32_t l_mi = evm_new_label(a), l_ptrm = evm_new_label(a), l_shm = evm_new_label(a);
  uint32_t l_cpy = evm_new_label(a), l_stu = evm_new_label(a);
  uint32_t do_eq = evm_new_label(a), chk_ok = evm_new_label(a);

  evm_bind(a, c->fn_run_tbl);
  evm_mstore_at(a, S_SCR(1)); /* ref_code */
  evm_push_u32(a, c->sp_base); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0)); /* pc */

  evm_bind(a, lp);
  evm_mload_at(a, S_SCR(0));
  evm_dup(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 248u); evm_op(a, EOP_SHR); /* [word, op] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, rt_end_l);
  evm_mload_at(a, S_SCR(0)); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_swap(a, 1); /* [op, word] */
  evm_dup(a, 1); evm_push_u32(a, 232u); evm_op(a, EOP_SHR); evm_push_u32(a, 0xffffu); evm_op(a, EOP_AND);
  evm_swap(a, 1); evm_push_u32(a, 216u); evm_op(a, EOP_SHR); evm_push_u32(a, 0xffffu); evm_op(a, EOP_AND);
  evm_swap(a, 2); /* [b, a, op] */
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_MM);      evm_op(a, EOP_EQ); evm_jumpi(a, l_mm);
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_U32_M);   evm_op(a, EOP_EQ); evm_jumpi(a, l_u32m);
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_U32_IMM); evm_op(a, EOP_EQ); evm_jumpi(a, l_u32i);
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_M_IMM);   evm_op(a, EOP_EQ); evm_jumpi(a, l_mi);
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_PTR_M);   evm_op(a, EOP_EQ); evm_jumpi(a, l_ptrm);
  evm_dup(a, 1); evm_push_u32(a, RT_EQ_SH_M);    evm_op(a, EOP_EQ); evm_jumpi(a, l_shm);
  evm_dup(a, 1); evm_push_u32(a, RT_CPY32);      evm_op(a, EOP_EQ); evm_jumpi(a, l_cpy);
  evm_push_u32(a, RT_ST_U32BE);                  evm_op(a, EOP_EQ); evm_jumpi(a, l_stu);
  /* RT_CANON: [b, a] -> canon_arr(a, b) */
  evm_swap(a, 1); evm_call2(a, c->fn_canon_arr); evm_jump(a, chk_ok);

  evm_bind(a, l_mm);   evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_MLOAD); evm_jump(a, do_eq);
  evm_bind(a, l_u32m); evm_op(a, EOP_POP); evm_load_u32_dyn(a);  evm_swap(a, 1); evm_op(a, EOP_MLOAD); evm_jump(a, do_eq);
  evm_bind(a, l_u32i); evm_op(a, EOP_POP); evm_load_u32_dyn(a);  evm_jump(a, do_eq);
  evm_bind(a, l_mi);   evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD); evm_jump(a, do_eq);
  evm_bind(a, l_ptrm); evm_op(a, EOP_POP); evm_mload_at(a, EM_P_TMP_D0); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_MLOAD); evm_jump(a, do_eq);
  evm_bind(a, l_shm);  evm_op(a, EOP_POP); evm_mload_at(a, EM_P_SH_PTR); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_MLOAD);
  evm_bind(a, do_eq);
  evm_op(a, EOP_EQ);
  evm_bind(a, chk_ok);
  evm_jumpi(a, lp);
  evm_mload_at(a, S_SCR(1)); evm_jump(a, c->base.fn_return_refusal);

  evm_bind(a, l_cpy); evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD); evm_swap(a, 1); evm_op(a, EOP_MSTORE); evm_jump(a, lp);
  evm_bind(a, l_stu); evm_op(a, EOP_MLOAD); evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_swap(a, 1); evm_op(a, EOP_MSTORE); evm_jump(a, lp);

  evm_bind(a, rt_end_l);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP); evm_op(a, EOP_JUMP);
}

/* [ret, ptr, count] -> [0 or 1] : check count contiguous 32B Goldilocks digests canonical. */
static void emit_canon_arr(EvmAsm *a, const S9Contract *c) {
  uint32_t lp = evm_new_label(a), fin = evm_new_label(a);
  evm_bind(a, c->fn_canon_arr);
  /* [ret, ptr, cnt] */
  evm_bind(a, lp);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fin);
  evm_dup(a, 2); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fin);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_swap(a, 1);
  evm_jump(a, lp);
  evm_bind(a, fin);
  evm_op(a, EOP_ISZERO); /* 1 iff cnt == 0 */
  evm_swap(a, 1); evm_op(a, EOP_POP);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, cd_off, len] -> [pad, ok] : computes pad = (len+31)&~31 and verifies trailing zero pad bytes. */
static void emit_check_zero_pad(EvmAsm *a, const S9Contract *c) {
  uint32_t ok = evm_new_label(a);
  evm_bind(a, c->fn_check_zero_pad);
  /* [ret, cd_off, len] */
  evm_dup(a, 1); evm_push_u32(a, 31u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 31u); evm_op(a, EOP_NOT); evm_op(a, EOP_AND); /* [ret, cd_off, len, pad] */
  evm_dup(a, 2); evm_dup(a, 2); evm_op(a, EOP_SUB); /* [ret, cd_off, len, pad, pad_len] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, ok);
  evm_push_u32(a, 32u); evm_op(a, EOP_SUB); evm_push_u32(a, 3u); evm_op(a, EOP_SHL); /* sh */
  evm_swap(a, 2); evm_swap(a, 1); evm_swap(a, 3); evm_op(a, EOP_ADD); /* [ret, pad, sh, cd_off+len] */
  evm_op(a, EOP_CALLDATALOAD); evm_swap(a, 1); evm_op(a, EOP_SHR);
  evm_op(a, EOP_ISZERO); /* [ret, pad, ok] */
  evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_JUMP);
  evm_bind(a, ok);
  evm_op(a, EOP_POP); evm_swap(a, 2); evm_op(a, EOP_POP); evm_op(a, EOP_POP); /* [ret, pad] */
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_JUMP);
}

/* [ret, off0] -> [0 or 1] : unified strict canonical ABI decoder! */
static void emit_decode_abi(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a), one_arg = evm_new_label(a), copy_w = evm_new_label(a);
  uint32_t not_ver = evm_new_label(a);
  evm_bind(a, c->fn_decode_abi);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, 32u); evm_op(a, EOP_EQ);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 68u); evm_op(a, EOP_ADD);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_MUL);
  evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_op(a, EOP_CALLDATASIZE); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_push_u32(a, 4u); evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 160u); evm_op(a, EOP_EQ);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, not_ver);
  evm_push_u32(a, 36u);  evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_MSG);
  evm_push_u32(a, 68u);  evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_AUD);
  evm_push_u32(a, 100u); evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_V_EXP_CHAL);
  evm_bind(a, not_ver);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_WIRE_LEN);
  evm_push_u32(a, S5_CALL_MAX); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  emit_manif_u32(a, 160u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP2);
  evm_mload_at(a, EM_WIRE_LEN);
  evm_call2(a, c->fn_check_zero_pad); /* [pad0, ok] */
  evm_swap(a, 1); evm_mstore_at(a, EM_WTMP0);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 32u); evm_op(a, EOP_EQ); evm_jumpi(a, one_arg);
  evm_push_u32(a, 28u); evm_mload_at(a, EM_WTMP1); evm_op(a, EOP_SUB);
  evm_op(a, EOP_CALLDATALOAD);
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP3);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP3); evm_push_u32(a, 36u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_S9_AUX_OFF);
  evm_op(a, EOP_CALLDATASIZE); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP3); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATALOAD); evm_mstore_at(a, EM_S9_AUX_LEN);
  evm_push_u32(a, T2_S9_CALLDATA_CAP); evm_mload_at(a, EM_S9_AUX_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_S9_AUX_OFF); evm_mload_at(a, EM_S9_AUX_LEN);
  evm_call2(a, c->fn_check_zero_pad); /* [pad1, ok] */
  evm_swap(a, 1); evm_mload_at(a, EM_S9_AUX_OFF); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATASIZE); evm_op(a, EOP_EQ); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_jump(a, copy_w);

  evm_bind(a, one_arg);
  evm_mload_at(a, EM_WTMP2); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_ADD);
  evm_op(a, EOP_CALLDATASIZE); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);

  evm_bind(a, copy_w);
  evm_push_u32(a, 0);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_WTMP2); evm_push_u32(a, EM_WIRE);
  evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);

  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, op, wire_hdr, len_spec] -> [] : decode 2-arg op(wire, aux), check wire_len, hdr, req_len==204, req_shape.
   If len_spec & 0x8000 requires exact wire_len == (len_spec & 0x7fff), else wire_len >= len_spec. */
static void emit_decode_req_op(EvmAsm *a, const S9Contract *c) {
  uint32_t chk_min = evm_new_label(a), len_ok = evm_new_label(a);
  evm_bind(a, c->fn_decode_req_op);
  evm_mstore_at(a, EM_P_TMP_LEN); /* len_spec */
  evm_mstore_at(a, EM_P_TMP_D0);  /* wire_hdr */
  evm_mstore_at(a, EM_CUR_OP);    /* op */
  evm_push_u32(a, 64u); evm_call1(a, c->fn_decode_abi);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_TMP_LEN); evm_dup(a, 1); evm_push_u32(a, 0x8000u); evm_op(a, EOP_AND);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, chk_min);
  evm_push_u32(a, 0x7fffu); evm_op(a, EOP_AND);
  evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_EQ); evm_jumpi(a, len_ok);
  evm_jump(a, c->ref[S5_BAD_INPUT]);
  evm_bind(a, chk_min);
  evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_bind(a, len_ok);
  evm_load_u32_at(a, EM_WIRE); evm_mload_at(a, EM_P_TMP_D0);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_push_u32(a, S5_REQUEST_BYTES);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_req_shape);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_op(a, EOP_JUMP);
}

/* [ret, issuer] -> [0 or 1] */
static void emit_allows(EvmAsm *a, const S9Contract *c) {
  uint32_t no = evm_new_label(a);
  evm_bind(a, c->fn_allows);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, no);
  evm_dup(a, 1); evm_load_u32_at(a, EM_RO_RULES + 4u); evm_op(a, EOP_EQ);
  evm_swap(a, 1); evm_load_u32_at(a, EM_RO_RULES + 8u); evm_op(a, EOP_EQ);
  evm_op(a, EOP_OR); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, no);
  evm_op(a, EOP_POP); evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, ptr] -> [0 or 1] : exact s5_site_valid on 52 bytes at ptr. */
static void emit_check_site_shape(EvmAsm *a, const S9Contract *c) {
  uint32_t fail2 = evm_new_label(a), fail1 = evm_new_label(a);
  evm_bind(a, c->fn_check_site_shape);
  /* [ret, ptr] */
  evm_dup(a, 1); evm_op(a, EOP_MLOAD);
  evm_call1(a, c->base.fn_canonical); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 40u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 44u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail2);
  evm_push_u32(a, S5_SLOTS); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 48u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail2);
  evm_push_u32(a, S5_LEAVES); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail1);
  /* (mode==0 && chain==0) || (mode==1 && chain!=0)  <=>  mode == (chain != 0) */
  evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_swap(a, 1); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_op(a, EOP_ISZERO);
  evm_op(a, EOP_EQ); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail2); evm_op(a, EOP_POP);
  evm_bind(a, fail1); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, ptr] -> [0 or 1] : exact s5_request_shape on 204 bytes at ptr. */
static void emit_check_req_shape(EvmAsm *a, const S9Contract *c) {
  uint32_t fail2 = evm_new_label(a), fail1 = evm_new_label(a);
  evm_bind(a, c->fn_check_req_shape);
  /* [ret, ptr] */
  evm_dup(a, 1); evm_call1(a, c->fn_check_site_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 52u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 2u); evm_call2(a, c->fn_canon_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 140u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 2u); evm_call2(a, c->fn_canon_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 124u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 136u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail1);
  evm_dup(a, 1); evm_push_u32(a, 116u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a); /* n */
  evm_swap(a, 1); evm_push_u32(a, 120u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a); /* [ret, n, t] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail2);
  evm_dup(a, 2); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail1); /* t > n */
  evm_push_u32(a, S4_LEAVES); evm_swap(a, 1); evm_op(a, EOP_GT); evm_op(a, EOP_ISZERO);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail2); evm_op(a, EOP_POP);
  evm_bind(a, fail1); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_key_path validation using shared fn_mpath_hdr. */
static void emit_check_key_path(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_key_path);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_TMP_PTR);
  evm_push_u32(a, 32u); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_push_u32(a, S4_PATH_CAP); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_push_u32(a, H_KEY); evm_mstore_at(a, EM_M_PURP);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_M_K);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, S4_LEAVES); evm_mload_at(a, EM_M_K); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_K); evm_call1(a, c->base.fn_key_depth); evm_mstore_at(a, EM_M_D);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 24u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_M_IDX);
  evm_mload_at(a, EM_M_K); evm_swap(a, 1); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_M_D); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_call0(a, c->base.fn_mpath_hdr);
  evm_mload_at(a, EM_P_TMP_PTR); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_M_D);
  evm_jump(a, c->fn_canon_arr);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_read_share + s5_share_shape. */
static void emit_check_share_shape(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_share_shape);
  evm_mstore_at(a, EM_P_SH_LEN);
  evm_mstore_at(a, EM_P_SH_PTR);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_push_u32(a, S5_SHARE_MAX); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 5u); evm_call2(a, c->fn_canon_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 164u); evm_op(a, EOP_ADD);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_jump(a, c->fn_check_key_path);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, ptr, n] -> [mask, mlen] : unpack 1 or 2 byte LE mask at ptr. */
static void emit_unpack_mask(EvmAsm *a, const S9Contract *c) {
  uint32_t one = evm_new_label(a);
  evm_bind(a, c->fn_unpack_mask);
  /* [ret, ptr, n] */
  evm_push_u32(a, 8u); evm_swap(a, 1); evm_op(a, EOP_GT); evm_op(a, EOP_ISZERO); evm_jumpi(a, one);
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 0); evm_op(a, EOP_BYTE);
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_BYTE);
  evm_push_u32(a, 8u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_push_u32(a, 2u); /* [ret, mask, 2] */
  evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_JUMP); /* [mask, 2, ret] */
  evm_bind(a, one);
  evm_op(a, EOP_MLOAD); evm_push_u32(a, 0); evm_op(a, EOP_BYTE);
  evm_push_u32(a, 1u);
  evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_JUMP);
}

/* [ret, ptr, len] -> [0 or 1] : exact s5_parse_certificate + s5_certificate_shape. */
static void emit_check_cert_shape(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a), fail_p = evm_new_label(a);
  evm_bind(a, c->fn_check_cert_shape);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_TMP_PTR);
  evm_push_u32(a, 12u); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail_p);
  evm_op(a, EOP_MLOAD); /* [ret, w] where n=w>>224, t=(w>>192)&u32, k=(w>>160)&u32 */
  evm_dup(a, 1); evm_push_u32(a, 224u); evm_op(a, EOP_SHR); evm_dup(a, 1); evm_mstore_at(a, EM_WTMP0);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail_p);
  evm_push_u32(a, S4_LEAVES); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, fail_p);
  evm_dup(a, 1); evm_push_u32(a, 192u); evm_op(a, EOP_SHR); evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail_p);
  evm_push_u32(a, 160u); evm_op(a, EOP_SHR); evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP2); /* [ret, k] */
  evm_mload_at(a, EM_WTMP1); evm_dup(a, 2); evm_op(a, EOP_LT); evm_jumpi(a, fail_p);
  evm_mload_at(a, EM_WTMP0); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP0);
  evm_call2(a, c->fn_unpack_mask); /* [ret, mask, mlen] */
  evm_mstore_at(a, EM_WTMP3);
  evm_dup(a, 1); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_SHR); evm_jumpi(a, fail_p);
  evm_call1(a, c->base.fn_popcount);
  evm_mload_at(a, EM_WTMP2); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_WTMP2); evm_push_u32(a, 6u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_push_u32(a, 12u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 12u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP3); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP1);
  evm_jump(a, c->fn_canon_arr);
  evm_bind(a, fail_p); evm_op(a, EOP_POP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, mask, dst] -> [mlen] */
static void emit_pack_mask_mem(EvmAsm *a, const S9Contract *c) {
  uint32_t one = evm_new_label(a);
  evm_bind(a, c->fn_pack_mask_mem);
  evm_dup(a, 2); evm_dup(a, 2); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 8u); emit_manif_u32(a, 120u); evm_op(a, EOP_GT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, one);
  evm_swap(a, 1); evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_swap(a, 1); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 2u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, one);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, issuer, id] -> [pos] */
static void emit_slot_lookup(EvmAsm *a, const S9Contract *c) {
  uint32_t no_slot = evm_new_label(a);
  evm_bind(a, c->fn_slot_lookup);
  evm_push_u32(a, 1u); evm_push_u32(a, 248u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_RO_INST); evm_push_u32(a, 8u); evm_op(a, EOP_SHR);
  evm_op(a, EOP_OR); evm_mstore_at(a, EM_WTMP0);
  evm_mload_at(a, EM_RO_INST); evm_push_u32(a, 0xffu); evm_op(a, EOP_AND);
  evm_push_u32(a, 248u); evm_op(a, EOP_SHL);
  evm_swap(a, 2); evm_push_u32(a, 216u); evm_op(a, EOP_SHL);
  evm_swap(a, 2); evm_op(a, EOP_SWAP1);
  evm_push_u32(a, 184u); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR); evm_op(a, EOP_OR); evm_mstore_at(a, EM_WTMP1);
  evm_push_u32(a, 41u); evm_push_u32(a, EM_WTMP0); evm_op(a, EOP_KECCAK256);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOT_KEY);
  evm_op(a, EOP_SLOAD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOT_POS);
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, no_slot);
  evm_dup(a, 1); evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_SUB);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SLOT_BASE);
  evm_bind(a, no_slot);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : load header counts, checkpoint, and before state root from storage. */
static void emit_load_hdr(EvmAsm *a, const S9Contract *c) {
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

/* [ret] -> [0 or 1] : verify CHAINID, site, policy, root, n, t, and H_REQUEST. */
static void emit_check_req_ctx(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_req_ctx);
  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  /* 124 contiguous bytes of site(52)+policy(32)+root(32)+n(4)+t(4) match EM_RO_MANIF + 4! */
  evm_push_u32(a, EM_WIRE + 8u);
  evm_push_u32(a, EM_RO_MANIF + 4u);
  evm_push_u32(a, 124u);
  evm_call3(a, c->base.fn_mem_eq);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, c->sp.off_req); evm_call1(a, c->fn_sp_desc);
  evm_mload_at(a, EM_WIRE + 180u); evm_op(a, EOP_EQ);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret] -> [] : shared context + open-slot lookup for Share/Combine/Abort/Expire.
   Jumps directly to ref[S5_WRONG_REQUEST] or ref[S5_CLOSED] on failure. */
static void emit_open_slot_ctx(EvmAsm *a, const S9Contract *c) {
  evm_bind(a, c->fn_open_slot_ctx);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_CLOSED]);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_CLOSED]);
  evm_op(a, EOP_JUMP);
}

/* [ret] -> [0 or 1] : check H_SHARE == sh.challenge, compute H_PARTIAL -> EM_P_RECEIPT. */
static void emit_check_share_chal_rec(EvmAsm *a, const S9Contract *c) {
  uint32_t fail = evm_new_label(a);
  evm_bind(a, c->fn_check_share_chal_rec);
  evm_push_u32(a, c->sp.off_sh_pfx); evm_call1(a, c->fn_sp_desc); evm_op(a, EOP_POP);
  evm_push_u32(a, c->sp.off_sh_sfx); evm_call1(a, c->fn_sp_desc);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 132u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, fail);
  evm_push_u32(a, c->sp.off_part); evm_call1(a, c->fn_sp_desc);
  evm_mstore_at(a, EM_P_RECEIPT);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, slot_base, mask, override_idx] -> [k] */
static void emit_load_ordered_recs(EvmAsm *a, const S9Contract *c) {
  uint32_t loop = evm_new_label(a), next = evm_new_label(a);
  uint32_t use_ov = evm_new_label(a), store_r = evm_new_label(a), done = evm_new_label(a);
  evm_bind(a, c->fn_load_ordered_recs);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_MASK);
  evm_mstore_at(a, EM_P_REC_BASE);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_KCNT);
  evm_bind(a, loop);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, EM_P_MASK); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_op(a, EOP_ISZERO); evm_jumpi(a, next);
  evm_mload_at(a, EM_P_LOOP_I); evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_EQ); evm_jumpi(a, use_ov);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_jump(a, store_r);
  evm_bind(a, use_ov); evm_mload_at(a, EM_P_RECEIPT);
  evm_bind(a, store_r);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CERT_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_KCNT); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_KCNT);
  evm_bind(a, next);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, loop);
  evm_bind(a, done);
  evm_mload_at(a, EM_P_KCNT); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, phase, pos, mask] -> [slot_hash256] : also records (phase<<64)|(mask<<32)|pos in EM_P_SH_CHAL for S8Step. */
static void emit_compute_slot_hash(EvmAsm *a, const S9Contract *c) {
  evm_bind(a, c->fn_compute_slot_hash);
  evm_mstore_at(a, EM_P_MASK);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_TMP_PTR);
  /* Save candidate after-slot triple (phase<<64)|(mask<<32)|pos for PROPOSE STARK S8Step */
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_MASK); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_SH_CHAL);
  evm_mload_at(a, EM_P_MASK); evm_push_u32(a, EM_P_MASK_BUF);
  evm_call2(a, c->fn_pack_mask_mem); evm_mstore_at(a, EM_P_HDR_W0);
  evm_push_u32(a, c->sp.off_slot); evm_call1(a, c->fn_sp_desc);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_SLOTHASH);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, new_used, new_res, new_cnt] -> [state_root256] : also saves (used<<64)|(res<<32)|cnt in EM_P_SH_KEY. */
static void emit_compute_state_root(EvmAsm *a, const S9Contract *c) {
  uint32_t loop = evm_new_label(a), is_sel = evm_new_label(a);
  uint32_t st_dig = evm_new_label(a), done = evm_new_label(a);
  evm_bind(a, c->fn_compute_state_root);
  evm_mstore_at(a, EM_P_TMP_LEN);
  evm_mstore_at(a, EM_P_TMP_PTR);
  evm_mstore_at(a, EM_P_HDR_W0);
  /* Save candidate after-header triple (new_used<<64)|(new_res<<32)|new_cnt for PROPOSE STARK S8Step */
  evm_mload_at(a, EM_P_HDR_W0); evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_TMP_PTR); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_TMP_LEN); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_SH_KEY);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_bind(a, loop);
  evm_mload_at(a, EM_P_HDR_W0); evm_mload_at(a, EM_P_LOOP_I);
  evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, done);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_EQ); evm_jumpi(a, is_sel);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE + ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_jump(a, st_dig);
  evm_bind(a, is_sel); evm_mload_at(a, EM_P_SLOTHASH);
  evm_bind(a, st_dig);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_SLOT_HASHES); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, loop);
  evm_bind(a, done);
  evm_push_u32(a, c->sp.off_state); evm_call1(a, c->fn_sp_desc);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_AFTER);
  evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, used, res, cnt] -> [] : SSTORE ES_HDR_COUNTS and ES_HDR_STATE_ROOT. */
static void emit_store_hdr_and_root(EvmAsm *a, const S9Contract *c) {
  evm_bind(a, c->fn_store_hdr_and_root);
  /* [ret, used, res, cnt] */
  evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_swap(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_op(a, EOP_OR);
  evm_push_u32(a, ES_HDR_COUNTS); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);
  evm_op(a, EOP_JUMP);
}

/* [ret, is_share] -> [0 or 1] : verify leading be32(pf_len) || STARK in EM_S9_AUX_OFF/LEN
   for ISSUE (is_share == 0) or SHARE (is_share == 1), then advance AUX slice. */
static void emit_s9_check_auth(EvmAsm *a, const S9Contract *c) {
  uint32_t do_sh = evm_new_label(a), run_v = evm_new_label(a), fail = evm_new_label(a);
  evm_bind(a, c->fn_s9_check_auth);
  evm_mstore_at(a, EM_WTMP0); /* is_share */
  evm_push_u32(a, 4u); evm_mload_at(a, EM_S9_AUX_LEN); evm_op(a, EOP_LT); evm_jumpi(a, fail);
  evm_mload_at(a, EM_S9_AUX_OFF); evm_op(a, EOP_CALLDATALOAD);
  evm_push_u32(a, 224u); evm_op(a, EOP_SHR);
  evm_dup(a, 1); evm_mstore_at(a, EM_WTMP1); /* pf_len */
  evm_push_u32(a, 4u); evm_mload_at(a, EM_S9_AUX_LEN); evm_op(a, EOP_SUB); /* rem */
  evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, fail); /* pf_len > rem */
  /* Zero EM_S9_CLAIM (168 B) */
  evm_push_u32(a, 168u); evm_op(a, EOP_CALLDATASIZE); evm_push_u32(a, EM_S9_CLAIM); evm_op(a, EOP_CALLDATACOPY);
  evm_mload_at(a, EM_WTMP0); evm_jumpi(a, do_sh);
  /* H_ISSUE claim */
  evm_push_u32(a, H_ISSUE); emit_mstore_u32_be(a, EM_S9_CLAIM);
  evm_mload_at(a, EM_P_ISSUEDIG);  evm_mstore_at(a, EM_S9_CLAIM + 40u);
  evm_mload_at(a, EM_WIRE + 148u); evm_mstore_at(a, EM_S9_CLAIM + 104u);
  evm_jump(a, run_v);
  /* H_SHARE claim */
  evm_bind(a, do_sh);
  evm_push_u32(a, H_SHARE); emit_mstore_u32_be(a, EM_S9_CLAIM);
  evm_push_u32(a, c->sp.rt_auth_sh); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);
  evm_bind(a, run_v);
  /* Write manifest(+8) and binding(+72) AFTER u32-BE stores at +0/+4 so MSTORE zero-tail never wipes them! */
  evm_mload_at(a, EM_S9_MANIF_DIG); evm_mstore_at(a, EM_S9_CLAIM + 8u);
  evm_mload_at(a, EM_WIRE + 180u);  evm_mstore_at(a, EM_S9_CLAIM + 72u); /* binding */
  evm_mload_at(a, EM_S9_AUX_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WTMP1);
  evm_call2(a, c->stark.fn_s9_verify);
  evm_jumpi(a, fail); /* REPLY_OK == 0 */
  /* Advance EM_S9_AUX_OFF += 4 + pf_len, EM_S9_AUX_LEN -= 4 + pf_len */
  evm_mload_at(a, EM_WTMP1); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mload_at(a, EM_S9_AUX_OFF); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_S9_AUX_OFF);
  evm_mload_at(a, EM_S9_AUX_LEN); evm_op(a, EOP_SUB); evm_mstore_at(a, EM_S9_AUX_LEN);
  evm_push_u32(a, 1u); evm_swap(a, 1); evm_op(a, EOP_JUMP);
  evm_bind(a, fail);
  evm_push_u32(a, 0); evm_swap(a, 1); evm_op(a, EOP_JUMP);
}

/* [ret, extra_writes, events] -> [] : set writes/events/evdig and tail-jump to fn_s9_check_propose.
   fn_s9_check_propose: [ret] -> [] : verify 176B proposal header (StaleState FIRST!) + PROPOSE STARK,
   jumping directly to ref[S5_STALE_STATE] or ref[S5_BAD_PROOF] on failure. */
static void emit_s9_check_propose(EvmAsm *a, const S9Contract *c) {
  uint32_t keep_ev = evm_new_label(a);
  uint32_t pf_lp = evm_new_label(a), pf_f32 = evm_new_label(a), pf_num = evm_new_label(a);
  uint32_t pf_blk = evm_new_label(a), pf_wnum = evm_new_label(a), pf_done = evm_new_label(a);
  uint32_t st_lp = evm_new_label(a), st_z = evm_new_label(a), st_b = evm_new_label(a);
  uint32_t st_done = evm_new_label(a);
  uint32_t idx_z = evm_new_label(a);

  evm_bind(a, c->fn_propose_slot_write);
  /* [ret, extra_writes, events] */
  evm_dup(a, 1); evm_mstore_at(a, EM_P_EVENTS);
  evm_jumpi(a, keep_ev);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_EVDIG);
  evm_bind(a, keep_ev);
  evm_push_u32(a, 1u); evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_SUB); evm_op(a, EOP_SHL);
  evm_op(a, EOP_OR); evm_push_u32(a, S5_HEADER_WRITE); evm_op(a, EOP_OR);
  evm_mstore_at(a, EM_P_WRITES);
  /* fall through into fn_s9_check_propose! */

  evm_bind(a, c->fn_s9_check_propose);
  /* Need at least 176 bytes for header */
  evm_push_u32(a, T2_S9_PROP_HDR_BYTES); evm_mload_at(a, EM_S9_AUX_LEN);
  evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  /* Copy 176B header into EM_PROP */
  evm_push_u32(a, T2_S9_PROP_HDR_BYTES); evm_mload_at(a, EM_S9_AUX_OFF); evm_push_u32(a, EM_PROP);
  evm_op(a, EOP_CALLDATACOPY);
  /* StaleState checked FIRST before any BadProof or STARK check! */
  evm_mload_at(a, EM_PROP + 0u); evm_mload_at(a, EM_P_BEFORE);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_STALE_STATE]);
  /* Reject block.number > UINT32_MAX */
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_NUMBER); evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  /* Check after, evdig, code==0, selected, writes, events via table */
  evm_push_u32(a, c->sp.rt_prop_chk); evm_push_u32(a, S5_BAD_PROOF); evm_call2(a, c->fn_run_tbl);
  /* H_CALL(EM_WIRE, EM_WIRE_LEN) == EM_PROP + 64 */
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN);
  evm_call2(a, c->base.fn_call_digest);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_CALLDIG);
  evm_mload_at(a, EM_PROP + 64u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  /* Zero entire 852-byte EM_S9_CLAIM buffer */
  evm_push_u32(a, S9_EVM_CLAIM_WIRE); evm_op(a, EOP_CALLDATASIZE); evm_push_u32(a, EM_S9_CLAIM);
  evm_op(a, EOP_CALLDATACOPY);

  /* Build 276B H_PROPOSE frame at EM_S9_CLAIM + 368 using 13-entry PF table */
  evm_push_u32(a, ((uint32_t)S4_VERSION << 24) | ((uint32_t)S4_SUITE << 16) | ((uint32_t)H_PROPOSE << 8) | 13u);
  emit_mstore_u32_be(a, EM_S9_CLAIM + 368u);
  evm_push_u32(a, EM_S9_CLAIM + 372u); evm_mstore_at(a, S_SCR(1)); /* dst */
  evm_push_u32(a, c->sp_base + c->sp.off_prop_frame); evm_mstore_at(a, S_SCR(0)); /* pc */

  evm_bind(a, pf_lp);
  evm_mload_at(a, S_SCR(0));
  evm_dup(a, 1); evm_push_u32(a, 3u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_op(a, EOP_MLOAD);
  evm_dup(a, 1); evm_push_u32(a, 232u); evm_op(a, EOP_SHR); evm_push_u32(a, 0xffffu); evm_op(a, EOP_AND);
  evm_swap(a, 1); evm_push_u32(a, 248u); evm_op(a, EOP_SHR); /* [val, op] */
  evm_dup(a, 1); evm_op(a, EOP_ISZERO); evm_jumpi(a, pf_done);
  evm_dup(a, 1); evm_push_u32(a, PF_F32); evm_op(a, EOP_EQ); evm_jumpi(a, pf_f32);
  evm_dup(a, 1); evm_push_u32(a, PF_NUM); evm_op(a, EOP_EQ); evm_jumpi(a, pf_num);
  evm_push_u32(a, PF_BLK); evm_op(a, EOP_EQ); evm_jumpi(a, pf_blk);
  evm_jump(a, pf_wnum);
  evm_bind(a, pf_blk); evm_op(a, EOP_POP); evm_op(a, EOP_NUMBER); evm_jump(a, pf_wnum);
  evm_bind(a, pf_num); evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD);
  evm_bind(a, pf_wnum);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_AND); evm_push_u32(a, 192u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 4u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, S_SCR(1)); evm_dup(a, 1); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(1));
  evm_op(a, EOP_MSTORE);
  evm_jump(a, pf_lp);
  evm_bind(a, pf_f32);
  evm_op(a, EOP_POP); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, S_SCR(1));
  evm_dup(a, 1); evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(1));
  evm_push_u32(a, 32u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_dup(a, 2); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_jump(a, pf_lp);

  evm_bind(a, pf_done);
  evm_op(a, EOP_POP); evm_op(a, EOP_POP);
  evm_call0(a, c->base.fn_sponge_init);
  evm_push_u32(a, EM_S9_CLAIM + 368u); evm_push_u32(a, 276u); evm_call2(a, c->base.fn_sponge_absorb);
  evm_call0(a, c->base.fn_sponge_finish);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_PROPDIG);
  evm_mload_at(a, EM_PROP + 96u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_push_u32(a, 1u); evm_push_u32(a, EM_S9_CLAIM + 644u); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, 276u); emit_mstore_u32_be(a, EM_S9_CLAIM + 704u);

  evm_push_u32(a, H_PROPOSE); emit_mstore_u32_be(a, EM_S9_CLAIM);
  evm_push_u32(a, c->sp.rt_prop_clm1); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);
  evm_push_u32(a, 0); evm_mstore_at(a, S_SCR(0));
  evm_bind(a, st_lp);
  evm_push_u32(a, S5_SLOTS); evm_mload_at(a, S_SCR(0)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, st_done);
  evm_mload_at(a, EM_P_USED); evm_mload_at(a, S_SCR(0)); evm_op(a, EOP_LT);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, st_z);
  evm_mload_at(a, S_SCR(0)); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_push_u32(a, 160u); evm_op(a, EOP_SHL);
  evm_jump(a, st_b);
  evm_bind(a, st_z); evm_push_u32(a, 0);
  evm_bind(a, st_b);
  evm_mload_at(a, S_SCR(0)); evm_push_u32(a, 12u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_CLAIM + 720u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, S_SCR(0)); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, S_SCR(0));
  evm_jump(a, st_lp);

  evm_bind(a, st_done);
  evm_mload_at(a, EM_P_SH_KEY); evm_push_u32(a, 160u); evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_S9_CLAIM + 768u);
  evm_push_u32(a, 48u); evm_push_u32(a, EM_S9_CLAIM + 720u); evm_push_u32(a, EM_S9_CLAIM + 780u);
  evm_op(a, EOP_MCOPY);
  evm_mload_at(a, EM_P_SH_CHAL); evm_push_u32(a, 160u); evm_op(a, EOP_SHL);
  evm_mstore_at(a, EM_WTMP0);
  evm_push_u32(a, 12u); evm_push_u32(a, EM_WTMP0);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_SUB);
  evm_push_u32(a, 12u); evm_op(a, EOP_MUL);
  evm_push_u32(a, EM_S9_CLAIM + 780u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_MCOPY);

  evm_push_u32(a, c->sp.rt_prop_clm2); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);
  evm_mload_at(a, EM_CUR_OP); evm_push_u32(a, S5_SHARE); evm_op(a, EOP_EQ);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, idx_z);
  evm_mload_at(a, EM_P_SH_IDX); emit_mstore_u32_be(a, EM_S9_CLAIM + 848u);
  evm_bind(a, idx_z);

  evm_mload_at(a, EM_S9_AUX_OFF); evm_push_u32(a, T2_S9_PROP_HDR_BYTES); evm_op(a, EOP_ADD);
  evm_push_u32(a, T2_S9_PROP_HDR_BYTES); evm_mload_at(a, EM_S9_AUX_LEN); evm_op(a, EOP_SUB);
  evm_call2(a, c->stark.fn_s9_verify);
  evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_op(a, EOP_JUMP);
}

/* ========================== 7 On-Chain S9-v2 Handlers ========================== */

static void emit_handler_issue(EvmAsm *a, const S9Contract *c) {
  uint32_t no_slot = evm_new_label(a), new_slot = evm_new_label(a);
  uint32_t prop_ref = evm_new_label(a), pack_reply = evm_new_label(a);

  evm_bind(a, c->h_issue);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_ISSUE); evm_push_u32(a, 0x01032802u); evm_push_u32(a, 0x8000u | 248u);
  evm_call3(a, c->fn_decode_req_op);
  evm_push_u32(a, c->sp.rt_iss_in); evm_push_u32(a, S5_BAD_INPUT); evm_call2(a, c->fn_run_tbl);

  evm_call0(a, c->fn_check_req_ctx); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_load_u32_at(a, EM_WIRE + 136u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_ISZERO); evm_jumpi(a, no_slot);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD);
  evm_op(a, EOP_SLOAD); evm_mload_at(a, EM_WIRE + 180u);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  emit_meta_u32(a, 64u); evm_push_u32(a, S5_OPEN);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_CLOSED]);

  evm_bind(a, no_slot);
  evm_load_u32_at(a, EM_WIRE + 140u); evm_op(a, EOP_NUMBER); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_LATE]);
  evm_mload_at(a, EM_CALLER_ID); evm_load_u32_at(a, EM_WIRE + 132u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_DENIED]);
  evm_load_u32_at(a, EM_WIRE + 132u); evm_call1(a, c->fn_allows); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_DENIED]);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_SLOT_POS); evm_jumpi(a, new_slot);
  evm_mload_at(a, EM_P_USED); emit_manif_u32(a, 48u); evm_op(a, EOP_EQ); evm_jumpi(a, c->ref[S5_FULL]);
  evm_mload_at(a, EM_P_RES); evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ADD);
  emit_manif_u32(a, 52u); evm_op(a, EOP_EQ); evm_jumpi(a, c->ref[S5_FULL]);

  evm_bind(a, new_slot);
  evm_push_u32(a, c->sp.off_iss); evm_call1(a, c->fn_sp_desc);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_ISSUEDIG);
  evm_mload_at(a, EM_WIRE + 216u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_push_u32(a, 0); evm_call1(a, c->fn_s9_check_auth);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_mload_at(a, EM_P_SLOT_POS); evm_op(a, EOP_ISZERO); evm_jumpi(a, prop_ref);
  evm_mload_at(a, EM_S9_AUX_LEN); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  emit_meta_u32(a, 32u); evm_mstore_at(a, EM_P_MASK);
  evm_jump(a, pack_reply);

  evm_bind(a, prop_ref);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SLOT_POS);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SLOT_BASE);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_KCNT);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 0); evm_push_u32(a, 0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_RES);  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_push_u32(a, 0); evm_call2(a, c->fn_propose_slot_write);

  evm_mload_at(a, EM_P_SLOT_POS); evm_mload_at(a, EM_P_SLOT_KEY); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOT_BASE); /* keep slot_base on stack */
  evm_mload_at(a, EM_WIRE + 132u); evm_push_u32(a, 128u); evm_op(a, EOP_SHR); evm_push_u32(a, 96u); evm_op(a, EOP_SHL);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_dup(a, 2); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_WIRE + 148u); evm_dup(a, 2); evm_push_u32(a, ES_SOFF_COMM); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_WIRE + 180u); evm_dup(a, 2); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH);  evm_swap(a, 1); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_USED); evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_RES);  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_store_hdr_and_root);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_MASK);

  evm_bind(a, pack_reply);
  evm_mload_at(a, EM_WIRE + 132u); evm_mstore_at(a, EM_PAY);
  evm_mload_at(a, EM_WIRE + 180u); evm_mstore_at(a, EM_PAY + 8u);
  evm_mload_at(a, EM_P_MASK); evm_push_u32(a, EM_PAY + 40u);
  evm_call2(a, c->fn_pack_mask_mem);
  evm_push_u32(a, 40u); evm_op(a, EOP_ADD);
  evm_push_u32(a, S5_ISSUE); evm_swap(a, 1);
  evm_jump(a, c->base.fn_return_ok);
}

static void emit_handler_share(EvmAsm *a, const S9Contract *c) {
  evm_bind(a, c->h_share);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_SHARE); evm_push_u32(a, 0x01032902u); evm_push_u32(a, 216u);
  evm_call3(a, c->fn_decode_req_op);
  evm_load_u32_at(a, EM_WIRE + 212u); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_P_SH_LEN); evm_push_u32(a, 216u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_SH_PTR);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN);
  evm_call2(a, c->fn_check_share_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);

  evm_call0(a, c->fn_open_slot_ctx);

  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_LATE]);
  evm_load_u32_at(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_SH_IDX);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_NOT_MEMBER]);
  evm_mload_at(a, EM_P_SH_IDX); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_RO_KEYS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_WIRE + 216u + 68u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_NOT_MEMBER]);
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_SHR); evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_jumpi(a, c->ref[S5_DUPLICATE]);

  evm_push_u32(a, c->sp.off_iss); evm_call1(a, c->fn_sp_desc); evm_mstore_at(a, EM_P_ISSUEDIG);
  evm_push_u32(a, c->sp.rt_sh_pf); evm_push_u32(a, S5_BAD_PROOF); evm_call2(a, c->fn_run_tbl);
  evm_push_u32(a, H_KEY); evm_mstore_at(a, EM_M_PURP);
  emit_manif_u32(a, 120u); evm_dup(a, 1); evm_mstore_at(a, EM_M_K);
  evm_call1(a, c->base.fn_key_depth); evm_mstore_at(a, EM_M_D);
  evm_mload_at(a, EM_RO_MANIF + 88u); evm_mstore_at(a, EM_M_ROOT);
  evm_mload_at(a, EM_WIRE + 216u + 68u); evm_mstore_at(a, EM_M_ITEM);
  evm_push_u32(a, EM_WIRE + 216u + 164u); evm_mstore_at(a, EM_M_PPTR);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB); evm_mstore_at(a, EM_M_PLEN);
  evm_call0(a, c->base.fn_merkle_verify); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_call0(a, c->fn_check_share_chal_rec); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_push_u32(a, 1u); evm_call1(a, c->fn_s9_check_auth);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_SHL);
  evm_mload_at(a, EM_P_MASK); evm_op(a, EOP_OR); evm_mstore_at(a, EM_P_TMP_D0);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_mload_at(a, EM_P_TMP_D0); evm_mload_at(a, EM_P_SH_IDX);
  evm_call3(a, c->fn_load_ordered_recs); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_push_u32(a, S5_OPEN); evm_push_u32(a, 0); evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_USED); evm_mload_at(a, EM_P_RES); evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_push_u32(a, 0); evm_call2(a, c->fn_propose_slot_write);

  evm_mload_at(a, EM_P_SLOT_BASE); /* keep slot_base on stack */
  evm_mload_at(a, EM_P_RECEIPT);
  evm_dup(a, 2); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_SH_IDX); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_META); evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 32u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_dup(a, 2); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH); evm_swap(a, 1); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_AFTER); evm_push_u32(a, ES_HDR_STATE_ROOT); evm_op(a, EOP_SSTORE);

  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, EM_PAY);
  evm_call2(a, c->fn_pack_mask_mem);
  evm_push_u32(a, S5_SHARE); evm_swap(a, 1);
  evm_jump(a, c->base.fn_return_ok);
}

static void emit_handler_combine(EvmAsm *a, const S9Contract *c) {
  uint32_t bchk_loop = evm_new_label(a), bchk_done = evm_new_label(a);
  uint32_t sh_loop = evm_new_label(a), sh_next = evm_new_label(a), sh_done = evm_new_label(a);
  uint32_t ck_loop = evm_new_label(a), ck_done = evm_new_label(a);
  uint8_t topic0[32];

  t2_completed_topic0(topic0);

  evm_bind(a, c->h_combine);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_COMBINE); evm_push_u32(a, 0x01032a03u); evm_push_u32(a, 232u);
  evm_call3(a, c->fn_decode_req_op);

  evm_load_u32_at(a, EM_WIRE + 212u); evm_mstore_at(a, EM_P_CERT_LEN);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_P_CERT_LEN); evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_WIRE_LEN); evm_mload_at(a, EM_P_CERT_LEN); evm_push_u32(a, 220u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, EM_WIRE + 216u); evm_mstore_at(a, EM_P_CERT_PTR);
  evm_mload_at(a, EM_P_CERT_PTR); evm_mload_at(a, EM_P_CERT_LEN);
  evm_call2(a, c->fn_check_cert_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);

  evm_mload_at(a, EM_P_CERT_PTR); evm_mload_at(a, EM_P_CERT_LEN); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_load_u32_dyn(a); evm_mstore_at(a, EM_BATCH_LEN);
  evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_BATCH_PTR);
  evm_push_u32(a, 4u); evm_mload_at(a, EM_BATCH_LEN); evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_mload_at(a, EM_BATCH_LEN); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_TMP_D1);
  evm_push_u32(a, EM_WIRE); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_ADD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_load_u32_dyn(a);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_LOOP_J);
  evm_push_u32(a, S4_LEAVES); evm_swap(a, 1); evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_BATCH_OFF);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);

  evm_bind(a, bchk_loop);
  evm_mload_at(a, EM_P_LOOP_J); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, bchk_done);
  evm_mload_at(a, EM_P_TMP_D1); evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD);
  evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_BATCH_OFF); evm_load_u32_dyn(a); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SH_PTR);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_TMP_D1); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN);
  evm_call2(a, c->fn_check_share_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_BATCH_OFF);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, bchk_loop);

  evm_bind(a, bchk_done);
  evm_mload_at(a, EM_BATCH_OFF); evm_mload_at(a, EM_P_TMP_D1); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);

  evm_call0(a, c->fn_open_slot_ctx);

  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_LATE]);
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_call1(a, c->base.fn_popcount); evm_dup(a, 1); evm_mstore_at(a, EM_P_KCNT);
  emit_manif_u32(a, 124u); evm_swap(a, 1); evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_MISSING]);

  evm_mload_at(a, EM_P_CERT_PTR); /* keep cert_ptr on stack across n, t, k, mask checks! */
  evm_dup(a, 1); evm_load_u32_dyn(a); emit_manif_u32(a, 120u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_dup(a, 1); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  emit_manif_u32(a, 124u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_dup(a, 1); evm_push_u32(a, 8u); evm_op(a, EOP_ADD); evm_load_u32_dyn(a);
  evm_mload_at(a, EM_P_KCNT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_push_u32(a, 12u); evm_op(a, EOP_ADD); /* [cert_ptr + 12] */
  evm_dup(a, 1); emit_manif_u32(a, 120u);
  evm_call2(a, c->fn_unpack_mask); /* [cert_ptr+12, mask, mlen] */
  evm_swap(a, 1); evm_swap(a, 2); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_TMP_D0); /* [mask] */
  evm_mload_at(a, EM_P_MASK); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_push_u32(a, c->sp.rt_comb_cert); evm_push_u32(a, S5_BAD_PROOF); evm_call2(a, c->fn_run_tbl);
  evm_mload_at(a, EM_P_BATCH_PTR); evm_load_u32_dyn(a); evm_mload_at(a, EM_P_KCNT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_push_u32(a, c->sp.off_iss); evm_call1(a, c->fn_sp_desc); evm_mstore_at(a, EM_P_ISSUEDIG);
  emit_manif_u32(a, 120u); evm_call1(a, c->base.fn_key_depth);
  evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_push_u32(a, 32u); evm_op(a, EOP_ADD);
  evm_mstore_at(a, EM_P_TMP_D1);

  evm_mload_at(a, EM_P_BATCH_PTR); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_BATCH_OFF);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_J);

  evm_bind(a, sh_loop);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, sh_done);
  evm_mload_at(a, EM_P_MASK); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_op(a, EOP_ISZERO); evm_jumpi(a, sh_next);

  evm_mload_at(a, EM_BATCH_OFF); evm_load_u32_dyn(a); evm_mstore_at(a, EM_P_SH_LEN);
  evm_mload_at(a, EM_BATCH_OFF); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_SH_PTR);
  evm_mload_at(a, EM_P_SH_PTR); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_BATCH_OFF);
  evm_mload_at(a, EM_P_SH_PTR); evm_load_u32_dyn(a); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_push_u32(a, c->sp.rt_comb_sh); evm_push_u32(a, S5_BAD_PROOF); evm_call2(a, c->fn_run_tbl);
  evm_mload_at(a, EM_P_SH_PTR); evm_push_u32(a, 68u); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_RO_KEYS); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_push_u32(a, 164u); evm_mload_at(a, EM_P_SH_LEN); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_TMP_D1); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  /* H_PARTIAL commits to all 7 fields of S5Share (incl. challenge & path already verified on-chain in share()). */
  evm_push_u32(a, c->sp.off_part); evm_call1(a, c->fn_sp_desc); evm_mstore_at(a, EM_P_RECEIPT);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_RECEIPT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 192u); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 5u); evm_op(a, EOP_SHL); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
  evm_mload_at(a, EM_P_RECEIPT); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
  evm_mload_at(a, EM_P_RECEIPT);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CERT_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_LOOP_J); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_J);

  evm_bind(a, sh_next);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 1u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_LOOP_I);
  evm_jump(a, sh_loop);

  evm_bind(a, sh_done);
  {
    uint32_t fn_sp_ptr = evm_new_label(a), sp_go = evm_new_label(a);
    evm_jump(a, sp_go);
    /* [ret, sp_off, dst, ptr_off] -> [] : digest = sp_desc(sp_off); M[dst]=digest; check digest==M[D0+ptr_off]. */
    evm_bind(a, fn_sp_ptr);
    evm_swap(a, 2); evm_call1(a, c->fn_sp_desc); /* [ret, ptr_off, dst, dig] */
    evm_dup(a, 1); evm_swap(a, 2); evm_op(a, EOP_MSTORE); /* [ret, ptr_off, dig] */
    evm_swap(a, 1); evm_mload_at(a, EM_P_TMP_D0); evm_op(a, EOP_ADD); evm_op(a, EOP_MLOAD);
    evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);
    evm_op(a, EOP_JUMP);
    evm_bind(a, sp_go);
    evm_push_u32(a, c->sp.off_evid); evm_push_u32(a, EM_EVID_DIG); evm_push_u32(a, 96u); evm_call3(a, fn_sp_ptr);
    evm_mload_at(a, EM_P_MASK); evm_push_u32(a, EM_P_MASK_BUF);
    evm_call2(a, c->fn_pack_mask_mem); evm_mstore_at(a, EM_P_HDR_W0);
    evm_push_u32(a, c->sp.off_comb); evm_push_u32(a, EM_COMB_DIG); evm_push_u32(a, 128u); evm_call3(a, fn_sp_ptr);
    evm_push_u32(a, c->sp.off_rec);  evm_push_u32(a, EM_REC_DIG);  evm_push_u32(a, 160u); evm_call3(a, fn_sp_ptr);
  }

  evm_push_u32(a, c->sp.off_ev); evm_call1(a, c->fn_sp_desc);
  evm_mstore_at(a, EM_P_EVDIG);

  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_CNT); evm_push_u32(a, 0); /* [cnt, i] */
  evm_bind(a, ck_loop);
  evm_dup(a, 2); evm_dup(a, 2); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, ck_done);
  evm_push_u32(a, ES_LEAF_BASE); evm_dup(a, 2); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_dup(a, 2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_jump(a, ck_loop);
  evm_bind(a, ck_done);
  evm_op(a, EOP_POP); /* [cnt] */
  evm_mload_at(a, EM_REC_DIG);
  evm_dup(a, 2); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, EM_CK_RECS); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);

  evm_push_u32(a, 1u); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_TMP_D0);
  evm_call1(a, c->base.fn_merkle_ckpt); evm_mstore_at(a, EM_P_CKPT);

  evm_push_u32(a, S5_DONE); evm_mload_at(a, EM_P_TMP_D0); evm_mload_at(a, EM_P_MASK);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);

  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_CNT); evm_push_u32(a, S5_SLOTS); evm_op(a, EOP_ADD); evm_op(a, EOP_SHL);
  evm_push_u32(a, 1u); evm_call2(a, c->fn_propose_slot_write);

  evm_mload_at(a, EM_P_SLOT_BASE);
  evm_push_u32(a, 0xffffffffu); evm_push_u32(a, 64u); evm_op(a, EOP_SHL);
  evm_push_u32(a, 0xffffffffu); evm_op(a, EOP_OR); evm_op(a, EOP_NOT);
  evm_mload_at(a, EM_P_META); evm_op(a, EOP_AND);
  evm_push_u32(a, S5_DONE); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_mload_at(a, EM_P_TMP_D0); evm_op(a, EOP_OR);
  evm_dup(a, 2); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_REC_DIG); evm_dup(a, 2); evm_push_u32(a, ES_SOFF_REC); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH); evm_swap(a, 1); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_REC_DIG); evm_push_u32(a, ES_LEAF_BASE); evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_CKPT); evm_push_u32(a, ES_HDR_CHECKPOINT); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_store_hdr_and_root);

  evm_push_u32(a, c->sp.rt_comb_log); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);
  emit_manif_u32(a, 124u); evm_mstore_at(a, EM_OUT + 32u);
  evm_mload_at(a, EM_REC_DIG);
  evm_load_u32_at(a, EM_WIRE + 136u);
  evm_load_u32_at(a, EM_WIRE + 132u);
  evm_push_u256_be(a, topic0);
  evm_push_u32(a, 160u); evm_push_u32(a, EM_OUT); evm_op(a, EOP_LOG4);

  evm_mload_at(a, EM_P_CERT_LEN); evm_mload_at(a, EM_P_CERT_PTR); evm_push_u32(a, EM_PAY); evm_op(a, EOP_MCOPY);
  evm_push_u32(a, S5_COMBINE); evm_mload_at(a, EM_P_CERT_LEN);
  evm_jump(a, c->base.fn_return_ok);
}

static void emit_handlers_abort_expire(EvmAsm *a, const S9Contract *c) {
  uint32_t common = evm_new_label(a), is_exp = evm_new_label(a);

  evm_bind(a, c->h_abort);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_ABORT); evm_push_u32(a, 0x01032b01u);
  evm_jump(a, common);

  evm_bind(a, c->h_expire);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_EXPIRE); evm_push_u32(a, 0x01032c01u);

  evm_bind(a, common);
  evm_push_u32(a, 0x8000u | 212u);
  evm_call3(a, c->fn_decode_req_op);
  evm_call0(a, c->fn_open_slot_ctx);

  evm_mload_at(a, EM_CUR_OP); evm_push_u32(a, S5_EXPIRE); evm_op(a, EOP_EQ); evm_jumpi(a, is_exp);
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_LATE]);
  evm_mload_at(a, EM_CALLER_ID); emit_meta_u32(a, 96u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_DENIED]);
  evm_push_u32(a, S5_ABORTED); evm_mstore_at(a, EM_P_TMP_D1);
  evm_jump(a, c->h_terminal_commit);

  evm_bind(a, is_exp);
  emit_meta_u32(a, 128u); evm_op(a, EOP_NUMBER); evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_EARLY]);
  evm_push_u32(a, S5_EXPIRED); evm_mstore_at(a, EM_P_TMP_D1);

  evm_bind(a, c->h_terminal_commit);
  emit_meta_u32(a, 32u); evm_mstore_at(a, EM_P_TMP_D0);
  evm_mload_at(a, EM_P_SLOT_BASE); evm_mload_at(a, EM_P_TMP_D0); evm_push_u32(a, 32u);
  evm_call3(a, c->fn_load_ordered_recs); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_REC_DIG);
  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, 0); evm_mload_at(a, EM_P_TMP_D0);
  evm_call3(a, c->fn_compute_slot_hash); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_compute_state_root); evm_op(a, EOP_POP);
  evm_push_u32(a, 0); evm_push_u32(a, 0); evm_call2(a, c->fn_propose_slot_write);

  evm_mload_at(a, EM_P_SLOT_BASE);
  evm_push_u32(a, 0xffffffffu); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_NOT);
  evm_mload_at(a, EM_P_META); evm_op(a, EOP_AND);
  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, 64u); evm_op(a, EOP_SHL); evm_op(a, EOP_OR);
  evm_dup(a, 2); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_SLOTHASH); evm_swap(a, 1); evm_push_u32(a, ES_SOFF_DIG); evm_op(a, EOP_ADD); evm_op(a, EOP_SSTORE);
  evm_mload_at(a, EM_P_USED);
  evm_push_u32(a, 1u); evm_mload_at(a, EM_P_RES); evm_op(a, EOP_SUB);
  evm_mload_at(a, EM_P_CNT);
  evm_call3(a, c->fn_store_hdr_and_root);

  evm_mload_at(a, EM_P_TMP_D1); evm_push_u32(a, EM_PAY); evm_op(a, EOP_MSTORE8);
  evm_mload_at(a, EM_CUR_OP); evm_push_u32(a, 1u);
  evm_jump(a, c->base.fn_return_ok);
}

static void emit_handler_read(EvmAsm *a, const S9Contract *c) {
  uint32_t sl_loop = evm_new_label(a), sl_done = evm_new_label(a);
  uint32_t rc_loop = evm_new_label(a), rc_next = evm_new_label(a), rc_done = evm_new_label(a);

  evm_bind(a, c->h_read);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_READ); evm_mstore_at(a, EM_CUR_OP);
  evm_push_u32(a, 32u); evm_call1(a, c->fn_decode_abi);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032d01u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, c->sp.rt_read_in); evm_push_u32(a, S5_BAD_INPUT); evm_call2(a, c->fn_run_tbl);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_site_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE + 92u); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);

  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_push_u32(a, EM_WIRE + 8u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, 84u);
  evm_call3(a, c->base.fn_mem_eq); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_load_u32_at(a, EM_WIRE + 92u); evm_call1(a, c->fn_allows); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);

  evm_load_u32_at(a, EM_WIRE + 92u); evm_load_u32_at(a, EM_WIRE + 96u);
  evm_call2(a, c->fn_slot_lookup); evm_op(a, EOP_POP);
  evm_call0(a, c->fn_load_hdr);

  /* Write pos (0..3) and header tail (128..203) FIRST, then MCOPY 124B (4..127)! */
  evm_push_u32(a, c->sp.rt_read_pay); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);
  evm_push_u32(a, 124u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, EM_PAY + 4u); evm_op(a, EOP_MCOPY);

  evm_push_u32(a, EM_PAY + 204u); evm_mstore_at(a, EM_P_PACK_OFF);
  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_I);

  evm_bind(a, sl_loop);
  evm_mload_at(a, EM_P_USED); evm_mload_at(a, EM_P_LOOP_I); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, sl_done);
  evm_mload_at(a, EM_P_LOOP_I); evm_push_u32(a, 5u); evm_op(a, EOP_SHL);
  evm_push_u32(a, ES_SLOT_BASE); evm_op(a, EOP_ADD);
  evm_dup(a, 1); evm_mstore_at(a, EM_P_REC_BASE); evm_op(a, EOP_SLOAD); evm_mstore_at(a, EM_P_META);
  evm_mload_at(a, EM_P_PACK_OFF); /* keep pack_off on stack through 84B fixed header! */
  evm_mload_at(a, EM_P_META); evm_push_u32(a, 96u); evm_op(a, EOP_SHR); evm_push_u32(a, 128u); evm_op(a, EOP_SHL);
  evm_dup(a, 2); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_COMM); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_dup(a, 2); evm_push_u32(a, 16u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_BIND); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_dup(a, 2); evm_push_u32(a, 48u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  emit_meta_u32(a, 64u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL);
  evm_dup(a, 2); evm_push_u32(a, 80u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 84u); evm_op(a, EOP_ADD); /* [pack_off'] */
  emit_meta_u32(a, 32u); evm_dup(a, 1); evm_mstore_at(a, EM_P_MASK);
  evm_dup(a, 2); evm_call2(a, c->fn_pack_mask_mem);
  evm_op(a, EOP_ADD); /* [pack_off''] */
  emit_meta_u32(a, 0u); evm_push_u32(a, 224u); evm_op(a, EOP_SHL); evm_dup(a, 2); evm_op(a, EOP_MSTORE);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_REC); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_dup(a, 2); evm_push_u32(a, 4u); evm_op(a, EOP_ADD); evm_op(a, EOP_MSTORE);
  evm_push_u32(a, 36u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);

  evm_push_u32(a, 0); evm_mstore_at(a, EM_P_LOOP_J);
  evm_bind(a, rc_loop);
  emit_manif_u32(a, 120u); evm_mload_at(a, EM_P_LOOP_J); evm_op(a, EOP_LT); evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_done);
  evm_mload_at(a, EM_P_MASK); evm_mload_at(a, EM_P_LOOP_J); evm_op(a, EOP_SHR);
  evm_push_u32(a, 1u); evm_op(a, EOP_AND); evm_op(a, EOP_ISZERO); evm_jumpi(a, rc_next);
  evm_mload_at(a, EM_P_REC_BASE); evm_push_u32(a, ES_SOFF_RECS); evm_op(a, EOP_ADD);
  evm_mload_at(a, EM_P_LOOP_J); evm_op(a, EOP_ADD); evm_op(a, EOP_SLOAD);
  evm_mload_at(a, EM_P_PACK_OFF); evm_dup(a, 1); evm_push_u32(a, 32u); evm_op(a, EOP_ADD); evm_mstore_at(a, EM_P_PACK_OFF);
  evm_op(a, EOP_MSTORE);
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
}

static void emit_handler_verify(EvmAsm *a, const S9Contract *c) {
  uint32_t mode0 = evm_new_label(a), view_ok = evm_new_label(a);

  evm_bind(a, c->h_verify);
  evm_op(a, EOP_POP); /* drop selector */
  evm_push_u32(a, S5_VERIFY); evm_mstore_at(a, EM_CUR_OP);
  evm_push_u32(a, 160u); evm_call1(a, c->fn_decode_abi);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, 224u); evm_mload_at(a, EM_WIRE_LEN); evm_op(a, EOP_LT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE); evm_push_u32(a, 0x01032f02u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE + 4u); evm_mstore_at(a, EM_P_TMP_D0);
  evm_push_u32(a, EM_WIRE + 8u); evm_call1(a, c->fn_check_site_shape); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_push_u32(a, EM_WIRE + 60u); evm_push_u32(a, 4u); evm_call2(a, c->fn_canon_arr); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);

  evm_load_u32_at(a, EM_WIRE + 40u); evm_op(a, EOP_ISZERO); evm_jumpi(a, mode0);
  evm_push_u32(a, c->sp.rt_ver_m1); evm_push_u32(a, S5_BAD_INPUT); evm_call2(a, c->fn_run_tbl);
  evm_load_u32_at(a, EM_WIRE + 188u); evm_dup(a, 1); evm_mstore_at(a, EM_WTMP0);
  evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_load_u32_at(a, EM_WIRE + 56u); evm_mload_at(a, EM_WTMP0); evm_op(a, EOP_GT); evm_jumpi(a, c->ref[S5_BAD_INPUT]);
  evm_jump(a, view_ok);

  evm_bind(a, mode0);
  evm_push_u32(a, c->sp.rt_ver_m0); evm_push_u32(a, S5_BAD_INPUT); evm_call2(a, c->fn_run_tbl);
  evm_jump(a, c->ref[S5_WRONG_REQUEST]);

  evm_bind(a, view_ok);
  evm_op(a, EOP_CHAINID); emit_manif_u32(a, 40u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_call0(a, c->fn_load_hdr);
  evm_mload_at(a, EM_P_CNT); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_push_u32(a, EM_WIRE + 8u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, 84u);
  evm_call3(a, c->base.fn_mem_eq); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_WRONG_REQUEST]);
  evm_push_u32(a, c->sp.rt_ver_ctx); evm_push_u32(a, S5_WRONG_REQUEST); evm_call2(a, c->fn_run_tbl);

  evm_push_u32(a, c->sp.off_pres); evm_call1(a, c->fn_sp_desc);
  evm_mload_at(a, EM_WIRE + 228u); evm_op(a, EOP_EQ); evm_op(a, EOP_ISZERO); evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  /* Build 368-byte private chain PRESENT claim (ZERO public batch/ledger/fixture!) */
  evm_push_u32(a, 368u); evm_op(a, EOP_CALLDATASIZE); evm_push_u32(a, EM_S9_CLAIM); evm_op(a, EOP_CALLDATACOPY);
  evm_push_u32(a, H_PRESENT); emit_mstore_u32_be(a, EM_S9_CLAIM);
  evm_push_u32(a, 52u); evm_push_u32(a, EM_RO_MANIF + 4u); evm_push_u32(a, EM_S9_CLAIM + 168u); evm_op(a, EOP_MCOPY);
  evm_push_u32(a, 8u); evm_push_u32(a, EM_RO_MANIF + 120u); evm_push_u32(a, EM_S9_CLAIM + 348u); evm_op(a, EOP_MCOPY);
  evm_push_u32(a, 8u); evm_push_u32(a, EM_RO_RULES + 4u);   evm_push_u32(a, EM_S9_CLAIM + 356u); evm_op(a, EOP_MCOPY);
  evm_push_u32(a, c->sp.rt_ver_clm); evm_push_u32(a, 0); evm_call2(a, c->fn_run_tbl);

  evm_mload_at(a, EM_S9_AUX_OFF); evm_mload_at(a, EM_S9_AUX_LEN);
  evm_call2(a, c->stark.fn_s9_verify);
  evm_jumpi(a, c->ref[S5_BAD_PROOF]);

  evm_push_u32(a, 1u); evm_push_u32(a, EM_PAY); evm_op(a, EOP_MSTORE8);
  evm_push_u32(a, S5_VERIFY); evm_push_u32(a, 1u);
  evm_jump(a, c->base.fn_return_ok);
}

/* Optimal-DP non-overlapping LZ77 compressor for S9 read-only bytecode/tables.
   Every match obeys dist >= len so Cancun EVM decompresses each match in one MCOPY.
   Stream tokens:
     0x00..0x3F: literal run of (tag + 1) bytes (1..64)
     0x40..0xFF: 2-byte match: len = ((tag - 0x40) >> 4) + 3 (3..14),
                 dist = ((((tag - 0x40) & 15) << 8) | next_byte) + 1 (1..4096). */
static uint32_t s9_lz_compress(const uint8_t *in, uint32_t n, uint8_t *out, uint32_t cap) {
  uint32_t dp[EM_S9_RO_CAP + 1u] = {0};
  uint8_t  ch_len[EM_S9_RO_CAP] = {0};
  uint16_t ch_dist[EM_S9_RO_CAP] = {0};
  uint32_t i, p = 0;

  if (n > EM_S9_RO_CAP) return 0u;
  dp[n] = 0u;
  for (i = n; i > 0u; ) {
    uint32_t best_cost, k, max_lit, j_min, j;
    uint32_t max_m = 0u, dist_for[15];
    --i;
    memset(dist_for, 0, sizeof dist_for);
    /* Best literal run 1..64 starting at i */
    best_cost = 0xffffffffu;
    max_lit = n - i;
    if (max_lit > 64u) max_lit = 64u;
    for (k = 1u; k <= max_lit; ++k) {
      uint32_t c = 1u + k + dp[i + k];
      if (c < best_cost) {
        best_cost = c;
        ch_len[i] = (uint8_t)k;
        ch_dist[i] = 0u;
      }
    }
    /* Find nearest non-overlapping match for each length 3..14 within 4096 bytes */
    j_min = (i > 4096u) ? (i - 4096u) : 0u;
    for (j = i; j > j_min; ) {
      uint32_t dist, ml, l;
      --j;
      if (in[j] != in[i]) continue;
      dist = i - j;
      ml = n - i;
      if (ml > 14u) ml = 14u;
      if (ml > dist) ml = dist;
      if (ml < 3u || ml <= max_m) continue;
      l = 1u;
      while (l < ml && in[j + l] == in[i + l]) ++l;
      while (max_m < l) {
        ++max_m;
        if (max_m >= 3u) dist_for[max_m] = dist;
      }
      if (max_m == 14u) break;
    }
    for (k = 3u; k <= max_m; ++k) {
      uint32_t c = 2u + dp[i + k];
      if (c < best_cost) {
        best_cost = c;
        ch_len[i] = (uint8_t)k;
        ch_dist[i] = (uint16_t)dist_for[k];
      }
    }
    dp[i] = best_cost;
  }
  for (i = 0u; i < n; ) {
    uint32_t l = ch_len[i], d = ch_dist[i];
    if (d == 0u) {
      if (p + 1u + l > cap) return 0u;
      out[p++] = (uint8_t)(l - 1u);
      memcpy(out + p, in + i, l);
      p += l;
    } else {
      uint32_t dm1 = d - 1u;
      if (p + 2u > cap) return 0u;
      out[p++] = (uint8_t)((0x40u + ((l - 3u) << 4)) | ((dm1 >> 8) & 15u));
      out[p++] = (uint8_t)(dm1 & 0xffu);
    }
    i += l;
  }
  return p;
}

static int s9_lz_verify(const uint8_t *comp, uint32_t clen, const uint8_t *want, uint32_t wlen) {
  uint8_t dec[EM_S9_RO_CAP];
  uint32_t s = 0, d = 0;
  if (wlen > EM_S9_RO_CAP) return 0;
  while (s < clen) {
    uint8_t tag = comp[s++];
    if (tag < 0x40u) {
      uint32_t len = (uint32_t)tag + 1u;
      if (s + len > clen || d + len > wlen) return 0;
      memcpy(dec + d, comp + s, len);
      s += len;
      d += len;
    } else {
      uint32_t b = (uint32_t)(tag - 0x40u);
      uint32_t len = (b >> 4) + 3u;
      uint32_t dist;
      if (s + 1u > clen) return 0;
      dist = (((b & 15u) << 8) | (uint32_t)comp[s++]) + 1u;
      if (dist > d || len > dist || d + len > wlen) return 0;
      memcpy(dec + d, dec + d - dist, len);
      d += len;
    }
  }
  return d == wlen && memcmp(dec, want, wlen) == 0;
}

int t2_build_runtime_s9(const T1Manifest *manif, const S5Policy *pol,
                        uint8_t **code_out, uint32_t *len_out, uint32_t *code_end_out,
                        FILE *err) {
  uint8_t *buf;
  uint8_t ro[EM_RO_SIZE];
  uint8_t s9_ro[EM_S9_RO_CAP];
  uint8_t s9_comp[EM_S9_RO_CAP + 128u];
  uint8_t sels[7][4];
  EvmAsm a;
  S9Contract c;
  uint32_t s9_ro_len, sp_len, tail_off, total_s9_ro, comp_len, keys_len;
  uint32_t lbl_entry, lbl_foreign, lbl_have_caller, lbl_ro_tail;
  uint32_t lz_lp, lz_mat, lz_dn;
  uint32_t h_labels[7];
  unsigned i;

  if (!t2_pack_ro_data(manif, pol, ro)) {
    if (err) fputs("langc: T2_BUILD: -: failed to pack immutable read-only table\n", err);
    return 0;
  }
  s9_ro_len = t2_pack_s9_ro_data(NULL);
  sp_len = pack_sp_table(NULL, &c.sp);
  tail_off = s9_ro_len + sp_len;
  total_s9_ro = tail_off + 288u;
  keys_len = 32u * pol->n;
  if (!s9_ro_len || c.sp.overflow || total_s9_ro > EM_S9_RO_CAP || keys_len > 512u) {
    if (err) fputs("langc: T2_BUILD: -: S9 read-only table overflow\n", err);
    return 0;
  }
  t2_pack_s9_ro_data(s9_ro);
  pack_sp_table(s9_ro + s9_ro_len, &c.sp);
  memcpy(s9_ro + tail_off, ro + 1000u, 256u);
  memcpy(s9_ro + tail_off + 256u, manif->digest.b, 32u);
  comp_len = s9_lz_compress(s9_ro, total_s9_ro, s9_comp, (uint32_t)sizeof s9_comp);
  if (!comp_len || comp_len > S5_CALL_MAX || !s9_lz_verify(s9_comp, comp_len, s9_ro, total_s9_ro)) {
    if (err) fputs("langc: T2_BUILD: -: S9 read-only table compression failed\n", err);
    return 0;
  }

  buf = malloc(T2_EIP170_RUNTIME_CAP + 8192u);
  if (!buf) {
    if (err) fputs("langc: T2_BUILD: -: out of memory\n", err);
    return 0;
  }
  /* Assemble into generous staging cap to report exact byte breakdown even if over 24576! */
  evm_init(&a, buf, T2_EIP170_RUNTIME_CAP + 8192u);
  memset(&c, 0, sizeof c);
  pack_sp_table(NULL, &c.sp);
  c.sp_base = EM_S9_RO_BASE + s9_ro_len;

  lbl_entry       = evm_new_label(&a);
  lbl_foreign     = evm_new_label(&a);
  lbl_have_caller = evm_new_label(&a);
  lbl_ro_tail     = evm_new_label(&a);
  c.lbl_s9_ro     = evm_new_label(&a);

  c.fn_sp_desc             = evm_new_label(&a);
  c.fn_run_tbl             = evm_new_label(&a);
  c.fn_canon_arr           = evm_new_label(&a);
  c.fn_check_zero_pad      = evm_new_label(&a);
  c.fn_decode_abi          = evm_new_label(&a);
  c.fn_decode_req_op       = evm_new_label(&a);
  c.fn_allows              = evm_new_label(&a);
  c.fn_check_site_shape    = evm_new_label(&a);
  c.fn_check_req_shape     = evm_new_label(&a);
  c.fn_check_key_path      = evm_new_label(&a);
  c.fn_check_share_shape   = evm_new_label(&a);
  c.fn_unpack_mask         = evm_new_label(&a);
  c.fn_check_cert_shape    = evm_new_label(&a);
  c.fn_pack_mask_mem       = evm_new_label(&a);
  c.fn_slot_lookup         = evm_new_label(&a);
  c.fn_load_hdr            = evm_new_label(&a);
  c.fn_check_req_ctx       = evm_new_label(&a);
  c.fn_open_slot_ctx       = evm_new_label(&a);
  c.fn_check_share_chal_rec= evm_new_label(&a);
  c.fn_load_ordered_recs   = evm_new_label(&a);
  c.fn_compute_slot_hash   = evm_new_label(&a);
  c.fn_compute_state_root  = evm_new_label(&a);
  c.fn_store_hdr_and_root  = evm_new_label(&a);
  c.fn_s9_check_auth       = evm_new_label(&a);
  c.fn_propose_slot_write  = evm_new_label(&a);
  c.fn_s9_check_propose    = evm_new_label(&a);
  for (i = 1u; i <= S5_STALE_STATE; ++i) c.ref[i] = evm_new_label(&a);
  c.h_issue           = evm_new_label(&a);
  c.h_share           = evm_new_label(&a);
  c.h_combine         = evm_new_label(&a);
  c.h_abort           = evm_new_label(&a);
  c.h_expire          = evm_new_label(&a);
  c.h_read            = evm_new_label(&a);
  c.h_verify          = evm_new_label(&a);
  c.h_terminal_commit = evm_new_label(&a);

  evm_jump(&a, lbl_entry);
  evm_emit_base_ex(&a, &c.base, 1);
  emit_evm_stark(&a, &c.stark, EM_RO_RC, EM_S9_RO_BASE);

  emit_sp_desc(&a, &c);
  emit_run_tbl(&a, &c);
  emit_canon_arr(&a, &c);
  emit_check_zero_pad(&a, &c);
  emit_decode_abi(&a, &c);
  emit_decode_req_op(&a, &c);
  emit_allows(&a, &c);
  emit_check_site_shape(&a, &c);
  emit_check_req_shape(&a, &c);
  emit_check_key_path(&a, &c);
  emit_check_share_shape(&a, &c);
  emit_unpack_mask(&a, &c);
  emit_check_cert_shape(&a, &c);
  emit_pack_mask_mem(&a, &c);
  emit_slot_lookup(&a, &c);
  emit_load_hdr(&a, &c);
  emit_check_req_ctx(&a, &c);
  emit_open_slot_ctx(&a, &c);
  emit_check_share_chal_rec(&a, &c);
  emit_load_ordered_recs(&a, &c);
  emit_compute_slot_hash(&a, &c);
  emit_compute_state_root(&a, &c);
  emit_store_hdr_and_root(&a, &c);
  emit_s9_check_auth(&a, &c);
  emit_s9_check_propose(&a, &c);

  /* Global refusal stubs (emitted ONCE for all 7 handlers!) */
  for (i = 1u; i <= S5_STALE_STATE; ++i) {
    evm_bind(&a, c.ref[i]);
    evm_push_u32(&a, i);
    evm_jump(&a, c.base.fn_return_refusal);
  }

  /* Entry point: load 944B RC, set 1-byte PAD56=1, load n*32B keys, decompress S9 RO + manifest + digest. */
  evm_bind(&a, lbl_entry);
  evm_push_u32(&a, 944u); evm_push_label(&a, c.base.lbl_ro_data); evm_push_u32(&a, EM_RO_BASE); evm_op(&a, EOP_CODECOPY);
  evm_push_u32(&a, 1u); evm_push_u32(&a, EM_RO_PAD56); evm_op(&a, EOP_MSTORE8);
  evm_push_u32(&a, keys_len); evm_push_label(&a, lbl_ro_tail); evm_push_u32(&a, EM_RO_KEYS); evm_op(&a, EOP_CODECOPY);
  /* Copy compressed S9 RO block into scratch EM_WIRE and decompress to EM_S9_RO_BASE via MCOPY. */
  evm_push_u32(&a, comp_len); evm_push_label(&a, c.lbl_s9_ro); evm_push_u32(&a, EM_WIRE); evm_op(&a, EOP_CODECOPY);
  lz_lp = evm_new_label(&a); lz_mat = evm_new_label(&a); lz_dn = evm_new_label(&a);
  evm_push_u32(&a, EM_WIRE); evm_push_u32(&a, EM_S9_RO_BASE); /* [src, dst] */
  evm_bind(&a, lz_lp);
  evm_push_u32(&a, EM_WIRE + comp_len); evm_dup(&a, 3); evm_op(&a, EOP_LT);
  evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lz_dn);
  evm_dup(&a, 2); evm_op(&a, EOP_MLOAD); evm_push_u32(&a, 248u); evm_op(&a, EOP_SHR); /* [src, dst, b] */
  evm_swap(&a, 2); evm_push_u32(&a, 1u); evm_op(&a, EOP_ADD); evm_swap(&a, 2); /* [src', dst, b] */
  evm_push_u32(&a, 64u); evm_dup(&a, 2); evm_op(&a, EOP_LT);
  evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lz_mat);
  evm_push_u32(&a, 1u); evm_op(&a, EOP_ADD); /* [src', dst, len] */
  evm_dup(&a, 1); evm_dup(&a, 4); evm_dup(&a, 4); evm_op(&a, EOP_MCOPY);
  evm_dup(&a, 1); evm_swap(&a, 2); evm_op(&a, EOP_ADD);
  evm_swap(&a, 2); evm_op(&a, EOP_ADD); evm_swap(&a, 1);
  evm_jump(&a, lz_lp);
  evm_bind(&a, lz_mat);
  evm_push_u32(&a, 64u); evm_swap(&a, 1); evm_op(&a, EOP_SUB); /* [src', dst, b'] */
  evm_dup(&a, 1); evm_push_u32(&a, 4u); evm_op(&a, EOP_SHR); evm_push_u32(&a, 3u); evm_op(&a, EOP_ADD);
  evm_swap(&a, 1); evm_push_u32(&a, 15u); evm_op(&a, EOP_AND); evm_push_u32(&a, 8u); evm_op(&a, EOP_SHL);
  evm_dup(&a, 4); evm_op(&a, EOP_MLOAD); evm_push_u32(&a, 248u); evm_op(&a, EOP_SHR);
  evm_op(&a, EOP_OR); evm_push_u32(&a, 1u); evm_op(&a, EOP_ADD); /* [src', dst, len, dist] */
  evm_swap(&a, 3); evm_push_u32(&a, 1u); evm_op(&a, EOP_ADD); evm_swap(&a, 3); /* [src'', dst, len, dist] */
  evm_dup(&a, 3); evm_op(&a, EOP_SUB); /* dst - dist */
  evm_dup(&a, 2); evm_swap(&a, 1); evm_dup(&a, 4); evm_op(&a, EOP_MCOPY);
  evm_op(&a, EOP_ADD); /* [src'', dst + len] */
  evm_jump(&a, lz_lp);
  evm_bind(&a, lz_dn);
  evm_op(&a, EOP_POP); evm_op(&a, EOP_POP);
  evm_push_u32(&a, 256u); evm_push_u32(&a, EM_S9_RO_BASE + tail_off); evm_push_u32(&a, EM_RO_MANIF); evm_op(&a, EOP_MCOPY);
  evm_mload_at(&a, EM_S9_RO_BASE + tail_off + 256u); evm_mstore_at(&a, EM_S9_MANIF_DIG);

  evm_op(&a, EOP_CALLER); evm_push_u32(&a, 32u); evm_op(&a, EOP_SHR);
  evm_push_u32(&a, 0x516eu); evm_push_u32(&a, 112u); evm_op(&a, EOP_SHL);
  evm_op(&a, EOP_EQ); evm_op(&a, EOP_ISZERO); evm_jumpi(&a, lbl_foreign);
  evm_op(&a, EOP_CALLER); evm_push_u32(&a, 0xffffffffu); evm_op(&a, EOP_AND); evm_mstore_at(&a, EM_CALLER_ID);
  evm_jump(&a, lbl_have_caller);
  evm_bind(&a, lbl_foreign);
  evm_push_u32(&a, 0); evm_mstore_at(&a, EM_CALLER_ID);

  evm_bind(&a, lbl_have_caller);
  evm_op(&a, EOP_CALLVALUE); evm_jumpi(&a, c.ref[S5_BAD_INPUT]);
  evm_push_u32(&a, 4u); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_LT); evm_jumpi(&a, c.ref[S5_BAD_INPUT]);
  evm_push_u32(&a, T2_S9_CALLDATA_CAP); evm_op(&a, EOP_CALLDATASIZE); evm_op(&a, EOP_GT); evm_jumpi(&a, c.ref[S5_BAD_INPUT]);

  t2_entry_selectors(sels);
  h_labels[0] = c.h_issue;
  h_labels[1] = c.h_share;
  h_labels[2] = c.h_combine;
  h_labels[3] = c.h_abort;
  h_labels[4] = c.h_expire;
  h_labels[5] = c.h_read;
  h_labels[6] = c.h_verify;
  evm_push_u32(&a, 0); evm_op(&a, EOP_CALLDATALOAD); evm_push_u32(&a, 224u); evm_op(&a, EOP_SHR);
  for (i = 0; i < 7u; ++i) {
    uint32_t sv = ((uint32_t)sels[i][0] << 24) | ((uint32_t)sels[i][1] << 16)
                | ((uint32_t)sels[i][2] << 8) | (uint32_t)sels[i][3];
    evm_dup(&a, 1); evm_push_u32(&a, sv); evm_op(&a, EOP_EQ); evm_jumpi(&a, h_labels[i]);
  }
  evm_op(&a, EOP_POP);
  evm_jump(&a, c.ref[S5_BAD_INPUT]);

  emit_handler_issue(&a, &c);
  emit_handler_share(&a, &c);
  emit_handler_combine(&a, &c);
  emit_handlers_abort_expire(&a, &c);
  emit_handler_read(&a, &c);
  emit_handler_verify(&a, &c);

  a.code_end = a.len;
  evm_bind_raw(&a, c.base.lbl_ro_data);
  evm_bytes(&a, ro, 944u);
  evm_bind_raw(&a, lbl_ro_tail);
  evm_bytes(&a, ro + 1256u, keys_len);
  evm_bind_raw(&a, c.lbl_s9_ro);
  evm_bytes(&a, s9_comp, comp_len);


  if (a.error || a.len > T2_EIP170_RUNTIME_CAP || !evm_resolve(&a)) {
    free(buf);
    if (err) fputs("langc: T2_BUILD: -: S9 runtime bytecode exceeded EIP-170 cap or failed label resolution\n", err);
    return 0;
  }
  *code_out = buf;
  *len_out = a.len;
  *code_end_out = a.code_end;
  return 1;
}
