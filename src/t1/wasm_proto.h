#ifndef SIGNET_T1_WASM_PROTO_H
#define SIGNET_T1_WASM_PROTO_H

#include "t1/wasm_base.h"

/* Statically disjoint linear-memory addresses for bounded S5 protocol engine
   inside the fixed 2-page (0x20000 = 131072 B) Wasm memory. */
enum {
  /* Metadata block inside M_RUN_BUF + 128 (matches wasm_t1.c META_BASE) */
  PM_BASE = M_RUN_BUF + 128,
  PM_SEL  = PM_BASE + 0,
  PM_WR   = PM_BASE + 4,
  PM_EV   = PM_BASE + 8,
  PM_PLEN = PM_BASE + 12,
  PM_BEF  = PM_BASE + 16,
  PM_AFT  = PM_BASE + 48,
  PM_ACT  = PM_BASE + 80,

  /* Public unpacked protocol structs (0xAA00 .. 0x16FFF) */
  P_POL         = 0xAA00,  /* 596 B: reg,iss,oth,n,t (20B), root(32), id(32), keys[16](512) */
  P_REQ         = 0xAC80,  /* 204 B: exact canonical S5Request */
  P_VIEW_EXP    = 0xAD60,  /* 216 B: expected S5View (count/root 0 when mode=0) */
  P_VIEW_GIV    = 0xAE40,  /* 216 B: given S5View */
  P_SHARE       = 0xAF20,  /* 328 B: idx(4), len(4), bind..chal(160), path[160] */
  P_SHARE2      = 0xB080,  /* 328 B: scratch S5Share for check_partial */
  P_CERT        = 0xB200,  /* 720 B: n,t,k,mask(16), 6 digests(192), receipts[16](512) */
  P_CERT2       = 0xB500,  /* 720 B: scratch S5Certificate */
  P_BATCH       = 0xB800,  /* 5252 B: count(4) + 16 * 328B shares */
  P_BATCH2      = 0xCD00,  /* 5252 B: sorted batch for holder_evidence / recover */
  P_LED_A       = 0xE200,  /* 2760 B: before S5Ledger (200B hdr + 4 * 640B slots) */
  P_LED_B       = 0xED80,  /* 2760 B: next/after S5Ledger */
  P_LED_C       = 0xF900,  /* 2760 B: proposal/scratch S5Ledger */
  P_CMD         = 0x10480, /* 64 B: op(4), claim(32), wire_ptr(4), wire_len(4) */
  P_REP_A       = 0x10500, /* 128 B: code,sel,wr,ev(16) + event(112) */
  P_REP_B       = 0x105A0, /* 128 B: proposal effect reply */
  P_PROP        = 0x10640, /* 96 B: before(32), call(32), statement(32) */
  P_PROP2       = 0x106C0, /* 96 B: recomputed proposal digests */
  P_HASH_F      = 0x10800, /* 512 B: 20*8B descriptors + 352B u32/mask scratch */
  P_HASH_F2     = 0x10A00, /* 512 B: secondary descriptors (nested calls) */
  P_PACK_A      = 0x11000, /* 3072 B: packed ledger A */
  P_PACK_B      = 0x11C00, /* 3072 B: packed ledger B */
  P_ANS         = 0x12800, /* 3072 B: packed public answer */
  P_BATCH_PATHS = 0x13800, /* 2560 B: 16 * 160B KEY paths */
  P_DELIV_AT    = 0x14200, /* 64 B: 16 * 4B delivery index pointers */
  P_SLOTS_H     = 0x14300, /* 128 B: 4 * 32B slot hashes */
  P_RECS        = 0x14380, /* 512 B: 16 * 32B packed receipts */
  P_CK_RECS     = 0x14580, /* 128 B: 4 * 32B checkpoint records */
  P_INST        = 0x14600, /* 32 B: instance digest */
  P_ISSUE       = 0x14620, /* 32 B: issue digest */
  P_TEMP_D      = 0x14640, /* 256 B: general 32B digest scratch slots */
  P_READ_WIRE   = 0x14740, /* 128 B: synthesized READ wire cmd for live_issue */
  P_REQ_TMP     = 0x14800, /* 204 B: scratch S5Request inside slot_hash */
  P_Z32         = 0x14900, /* 32 B: zero digest */
  P_SH_PATH     = 0x14940, /* 160 B: temp path */
  P_LED_D       = 0x14A00, /* 2760 B: extra ledger copy for s5_ledger_valid */

  /* Private unpacked witness structs (0x17000 .. 0x18FFF, WIPED on every exit!) */
  W_OPEN        = M_PRIV + 0x0000, /* 64 B: message(32), coins(32) */
  W_KEY         = M_PRIV + 0x0040, /* 32 B: single key witness */
  W_KEYS        = M_PRIV + 0x0060, /* 516 B: k(4), w[0..15](512) */
  W_PRIV_REQ    = M_PRIV + 0x0280, /* 204 B: local.request */
  W_PRIV_CERT   = M_PRIV + 0x0380, /* 720 B: local.cert */
  W_PRIV_BATCH  = M_PRIV + 0x0680, /* 5252 B: local.batch */
  W_PRIV_PATH   = M_PRIV + 0x1B10, /* 164 B: len(4), path[160] */
  W_FLAGS       = M_PRIV + 0x1BC0, /* 16 B: has_open, has_key, has_keys, has_local */
  W_STREAM      = M_PRIV + 0x1BE0, /* 36 B: len(4), bytes[32] */

  /* Volatile RAM draw pool (0x19000 .. 0x19FFF, NEVER persisted, digests only!) */
  P_DRAWS       = 0x19000, /* count(4), openings(4), draws[32](1024), bindings[32](1024) */
  P_DRAW_TMP    = 0x19900  /* 128 B: scratch for draw digests */
};

/* Layout stride constants for internal Wasm structs */
enum {
  W_SHARE_SZ  = 328,
  W_CERT_SZ   = 720,
  W_SLOT_SZ   = 640,
  W_LEDGER_SZ = 200 + 4 * 640 /* 2760 */
};

/* Function index table exported from wasm_proto.c to wasm_state.c */
typedef struct {
  uint32_t fn_popcount;
  uint32_t fn_key_depth;
  uint32_t fn_holds_key;
  uint32_t fn_site_valid;
  uint32_t fn_same_site;
  uint32_t fn_instance;
  uint32_t fn_read_policy;
  uint32_t fn_policy_paths;
  uint32_t fn_allows;
  uint32_t fn_req_shape;
  uint32_t fn_bind_req;
  uint32_t fn_req_valid;
  uint32_t fn_issue_fields;
  uint32_t fn_abort_digest;
  uint32_t fn_context_paths;
  uint32_t fn_key_path;
  uint32_t fn_share_shape;
  uint32_t fn_read_share;
  uint32_t fn_pack_share;
  uint32_t fn_challenge;
  uint32_t fn_receipt;
  uint32_t fn_eval_share;
  uint32_t fn_check_partial;
  uint32_t fn_bind_all;
  uint32_t fn_cert_shape;
  uint32_t fn_parse_cert;
  uint32_t fn_pack_cert;
  uint32_t fn_verify_cert;
  uint32_t fn_view_valid;
  uint32_t fn_same_view;
  uint32_t fn_read_view;
  uint32_t fn_pack_view;
  uint32_t fn_statement;
  uint32_t fn_presentation;
  /* Ops 5..11 */
  uint32_t fn_op_register;
  uint32_t fn_op_possession;
  uint32_t fn_op_commit;
  uint32_t fn_op_request;
  uint32_t fn_op_sign_share;
  uint32_t fn_op_check_share;
  uint32_t fn_op_combine;
} WProto;

int wproto_relations_add(WMod *m, const WBase *b, WProto *out);
int wproto_state_add(WMod *m, const WBase *b, const WProto *p, uint32_t *fn_proto_out);

/* Top-level entry point called by wasm_t1.c */
int wproto_add(WMod *m, const WBase *b, uint32_t *fn_proto_out);

#endif
