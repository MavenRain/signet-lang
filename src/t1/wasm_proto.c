#include "t1/wasm_proto.h"
#include "t1/t1.h"
#include "protocol/frame.h"
#include "protocol/relations.h"

/* Compact helper builders for Wasm descriptor tables in P_HASH_F. */
static void df_set_c(WFunc *f, uint32_t base, uint32_t idx, uint32_t ptr, uint32_t len) {
  w_i32(f, (int32_t)(base + 8 * idx));     w_i32(f, (int32_t)ptr); w_store32(f, 0);
  w_i32(f, (int32_t)(base + 8 * idx + 4)); w_i32(f, (int32_t)len); w_store32(f, 0);
}

static void df_set_l(WFunc *f, uint32_t base, uint32_t idx, uint32_t lp, uint32_t off, uint32_t len) {
  w_i32(f, (int32_t)(base + 8 * idx));
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_store32(f, 0);
  w_i32(f, (int32_t)(base + 8 * idx + 4)); w_i32(f, (int32_t)len); w_store32(f, 0);
}

static void df_set_ll(WFunc *f, uint32_t base, uint32_t idx, uint32_t lp, uint32_t off, uint32_t l_len) {
  w_i32(f, (int32_t)(base + 8 * idx));
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_store32(f, 0);
  w_i32(f, (int32_t)(base + 8 * idx + 4)); w_get(f, l_len); w_store32(f, 0);
}

static void load_be32_off(WFunc *f, const WBase *b, uint32_t lp, uint32_t off) {
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_call(f, b->fn_load_be32);
}

static void emit_popcount(WFunc *f) {
  /* param: 0=mask -> i32; local: 1=k */
  w_i32(f, 0); w_set(f, 1);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 0); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_get(f, 1); w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_AND);
    w_op(f, W_OP_I32_ADD); w_set(f, 1);
    w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_SHR_U); w_set(f, 0);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 1);
}

static void emit_key_depth(WFunc *f) {
  /* param: 0=n -> i32; local: 1=d */
  w_i32(f, 0); w_set(f, 1);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 1); w_i32(f, S4_DEPTH); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, 1); w_get(f, 1); w_op(f, W_OP_I32_SHL); w_get(f, 0);
    w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 1); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 1);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 1);
}

static void emit_holds_key(WFunc *f, const WBase *b) {
  /* params: 0=wit_ptr(32B), 1=key_ptr(32B) -> i32 */
  w_i32(f, H_KEY); w_get(f, 0); w_i32(f, 32); w_i32(f, P_TEMP_D);
  w_call(f, b->fn_hash1);
  w_i32(f, P_TEMP_D); w_get(f, 1); w_i32(f, 32); w_call(f, b->fn_eq);
}

static void emit_site_valid(WFunc *f, const WBase *b) {
  /* param: 0=site_ptr(52B) -> i32; locals: 1=mode, 2=chain, 3=contract, 4=ret, 5=leaves */
  w_get(f, 0); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 32); w_set(f, 1);
  load_be32_off(f, b, 0, 36); w_set(f, 2);
  load_be32_off(f, b, 0, 40); w_set(f, 3);
  load_be32_off(f, b, 0, 44); w_set(f, 4);
  load_be32_off(f, b, 0, 48); w_set(f, 5);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_i32(f, S5_SLOTS); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, S5_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* (mode==1 && chain!=0) || (mode==0 && chain==0) */
  w_get(f, 1); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, 0); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_AND);
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_AND);
  w_op(f, W_OP_I32_OR);
}

static void emit_same_site(WFunc *f, const WBase *b) {
  /* params: 0=a, 1=b -> i32 */
  w_get(f, 0); w_get(f, 1); w_i32(f, S5_SITE_BYTES); w_call(f, b->fn_eq);
}

static void emit_instance(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=site_ptr, 1=out_ptr -> i32; local: 2=mode */
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 32); w_set(f, 2);
  df_set_l(f, P_HASH_F, 0, 0, 0,  32);
  df_set_l(f, P_HASH_F, 1, 0, 32, 4);
  df_set_l(f, P_HASH_F, 2, 0, 36, 4);
  df_set_l(f, P_HASH_F, 3, 0, 40, 4);
  df_set_l(f, P_HASH_F, 4, 0, 44, 4);
  df_set_l(f, P_HASH_F, 5, 0, 48, 4);
  w_get(f, 2); w_if(f, W_I32); w_i32(f, H_INSTANCE); w_else(f); w_i32(f, H_OFFLINE); w_end(f);
  w_i32(f, 6); w_i32(f, P_HASH_F); w_get(f, 1);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_read_policy(WFunc *f, const WBase *b) {
  /* params: 0=in_ptr, 1=in_len, 2=pol_out -> i32; local: 3=n */
  w_get(f, 1); w_i32(f, 84); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 12); w_set(f, 3);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 1); w_i32(f, 84); w_get(f, 3); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
  w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, 596); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_get(f, 1); w_call(f, b->fn_copy);
  w_i32(f, 1);
}

static void emit_policy_paths(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol_ptr, 1=paths_out -> i32
     locals: 2=reg, 3=iss, 4=oth, 5=n, 6=t, 7=i, 8=j, 9=d */
  load_be32_off(f, b, 0, 0);  w_set(f, 2);
  load_be32_off(f, b, 0, 4);  w_set(f, 3);
  load_be32_off(f, b, 0, 8);  w_set(f, 4);
  load_be32_off(f, b, 0, 12); w_set(f, 5);
  load_be32_off(f, b, 0, 16); w_set(f, 6);
  /* !reg || !iss || (oth && oth <= iss) || !t || t > n || n > 16 */
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_i32(f, 0); w_op(f, W_OP_I32_NE);
  w_get(f, 4); w_get(f, 3); w_op(f, W_OP_I32_LE_U); w_op(f, W_OP_I32_AND); w_op(f, W_OP_I32_OR);
  w_get(f, 6); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Check duplicate keys */
  w_i32(f, 0); w_set(f, 7);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 7); w_get(f, 5); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, 0); w_set(f, 8);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 8); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
      w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
      w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, 32); w_call(f, b->fn_eq);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Build KEY tree into P_TEMP_D + 32 (root) */
  w_get(f, 5); w_call(f, p->fn_key_depth); w_set(f, 9);
  w_i32(f, H_KEY); w_get(f, 5); w_get(f, 9);
  w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_TEMP_D + 32); w_get(f, 1);
  w_call(f, b->fn_merkle_build); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Compare root */
  w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_TEMP_D + 32); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Hash H_POLICY into P_TEMP_D + 64 and compare id */
  df_set_l(f, P_HASH_F, 0, 0, 0,  4);
  df_set_l(f, P_HASH_F, 1, 0, 4,  4);
  df_set_l(f, P_HASH_F, 2, 0, 8,  4);
  df_set_l(f, P_HASH_F, 3, 0, 12, 4);
  df_set_l(f, P_HASH_F, 4, 0, 16, 4);
  df_set_c(f, P_HASH_F, 5, P_TEMP_D + 32, 32);
  w_i32(f, H_POLICY); w_i32(f, 6); w_i32(f, P_HASH_F); w_i32(f, P_TEMP_D + 64);
  w_call(f, b->fn_framed);
  w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_TEMP_D + 64); w_i32(f, 32); w_call(f, b->fn_eq);
}

static void emit_allows(WFunc *f, const WBase *b) {
  /* params: 0=pol_ptr, 1=issuer -> i32 */
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); load_be32_off(f, b, 0, 4); w_op(f, W_OP_I32_EQ);
  w_get(f, 1); load_be32_off(f, b, 0, 8); w_op(f, W_OP_I32_EQ);
  w_op(f, W_OP_I32_OR);
}

static void emit_req_shape(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=req_ptr(204B) -> i32; locals: 1=n, 2=t */
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, 52);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 84);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 140); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 116); w_set(f, 1);
  load_be32_off(f, b, 0, 120); w_set(f, 2);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_get(f, 2); w_get(f, 1); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 1); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 124); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 136); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_op(f, W_OP_I32_EQZ);
}

static void emit_bind_req(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=req_ptr, 1=out_ptr -> i32; locals: 2=n, 3=t */
  load_be32_off(f, b, 0, 116); w_set(f, 2);
  load_be32_off(f, b, 0, 120); w_set(f, 3);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_get(f, 2); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 124); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 136); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 52);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 84);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 140); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, P_TEMP_D + 96); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  df_set_l(f, P_HASH_F, 0,  0, 0,   32);
  df_set_l(f, P_HASH_F, 1,  0, 32,  4);
  df_set_l(f, P_HASH_F, 2,  0, 36,  4);
  df_set_l(f, P_HASH_F, 3,  0, 40,  4);
  df_set_l(f, P_HASH_F, 4,  0, 44,  4);
  df_set_l(f, P_HASH_F, 5,  0, 48,  4);
  df_set_c(f, P_HASH_F, 6,  P_TEMP_D + 96, 32);
  df_set_l(f, P_HASH_F, 7,  0, 52,  32);
  df_set_l(f, P_HASH_F, 8,  0, 84,  32);
  df_set_l(f, P_HASH_F, 9,  0, 116, 4);
  df_set_l(f, P_HASH_F, 10, 0, 120, 4);
  df_set_l(f, P_HASH_F, 11, 0, 124, 4);
  df_set_l(f, P_HASH_F, 12, 0, 128, 4);
  df_set_l(f, P_HASH_F, 13, 0, 132, 4);
  df_set_l(f, P_HASH_F, 14, 0, 140, 32);
  df_set_l(f, P_HASH_F, 15, 0, 136, 4);
  w_i32(f, H_REQUEST); w_i32(f, 16); w_i32(f, P_HASH_F); w_get(f, 1);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_req_valid(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=req_ptr -> i32 */
  w_get(f, 0); w_i32(f, P_TEMP_D + 128); w_call(f, p->fn_bind_req); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 172); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_TEMP_D + 128); w_i32(f, 32); w_call(f, b->fn_eq);
}

static void emit_issue_fields(WFunc *f, const WBase *b) {
  /* params: 0=req_ptr, 1=inst_ptr, 2=out_ptr -> void */
  df_set_l(f, P_HASH_F, 0, 0, 172, 32);
  df_set_l(f, P_HASH_F, 1, 1, 0,   32);
  df_set_l(f, P_HASH_F, 2, 0, 52,  32);
  df_set_l(f, P_HASH_F, 3, 0, 124, 4);
  df_set_l(f, P_HASH_F, 4, 0, 140, 32);
  w_i32(f, H_ISSUE); w_i32(f, 5); w_i32(f, P_HASH_F); w_get(f, 2);
  w_call(f, b->fn_framed);
}

static void emit_abort_digest(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=req_ptr, 1=out_ptr -> i32 */
  w_get(f, 0); w_call(f, p->fn_req_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, P_TEMP_D + 96); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  df_set_l(f, P_HASH_F, 0, 0, 172, 32);
  df_set_c(f, P_HASH_F, 1, P_TEMP_D + 96, 32);
  df_set_l(f, P_HASH_F, 2, 0, 124, 4);
  df_set_l(f, P_HASH_F, 3, 0, 128, 4);
  df_set_l(f, P_HASH_F, 4, 0, 136, 4);
  w_i32(f, H_ABORT); w_i32(f, 5); w_i32(f, P_HASH_F); w_get(f, 1);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_context_paths(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol_ptr, 1=site_ptr, 2=req_ptr, 3=paths_out -> i32 */
  w_get(f, 1); w_get(f, 2); w_call(f, p->fn_same_site); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_get(f, 3); w_call(f, p->fn_policy_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 12); load_be32_off(f, b, 2, 116); w_op(f, W_OP_I32_NE);
  load_be32_off(f, b, 0, 16); load_be32_off(f, b, 2, 120); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_ADD);
  w_get(f, 2); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq);
  w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_get(f, 2); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq);
  w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_call(f, p->fn_req_valid);
}

static void emit_key_path(WFunc *f, const WBase *b) {
  /* params: 0=ptr, 1=len -> i32; locals: 2=k, 3=d, 4=i */
  w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_LT_U);
  w_get(f, 1); w_i32(f, S4_PATH_CAP); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_load8u(f, 0); w_i32(f, S4_VERSION); w_op(f, W_OP_I32_NE);
  w_get(f, 0); w_load8u(f, 1); w_i32(f, S4_SUITE);   w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_load8u(f, 2); w_i32(f, H_KEY);      w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_load8u(f, 3); w_i32(f, 4);          w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 4);  w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 12); w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 20); w_i32(f, 4); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 8);  w_set(f, 2);
  load_be32_off(f, b, 0, 16); w_set(f, 3);
  w_i32(f, H_KEY); w_get(f, 2); w_get(f, 3); w_call(f, b->fn_merkle_ctx); w_op(f, W_OP_I32_EQZ);
  load_be32_off(f, b, 0, 24); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_op(f, W_OP_I32_OR);
  load_be32_off(f, b, 0, 28); w_get(f, 3); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 1); w_i32(f, 32); w_get(f, 3); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 4);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 4); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_i32(f, 32); w_op(f, W_OP_I32_ADD);
    w_get(f, 4); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 1);
}

/* S5Share internal layout (328 B):
   +0 index(4 BE), +4 length(4 BE), +8 binding(32), +40 issue(32),
   +72 key(32), +104 response(32), +136 challenge(32), +168 path[160] */
static void emit_share_shape(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=sh_ptr -> i32; local: 1=len */
  load_be32_off(f, b, 0, 4); w_set(f, 1);
  w_get(f, 1); w_i32(f, S4_PATH_CAP); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 168); w_op(f, W_OP_I32_ADD); w_get(f, 1);
  w_call(f, p->fn_key_path); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, 8);   w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 40);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 72);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 104); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 136); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_op(f, W_OP_I32_EQZ);
}

static void emit_read_share(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_ptr, 1=in_len, 2=sh_out -> i32; local: 3=plen */
  w_get(f, 1); w_i32(f, 164); w_op(f, W_OP_I32_LT_U);
  w_get(f, 1); w_i32(f, S5_SHARE_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, 164); w_op(f, W_OP_I32_SUB); w_set(f, 3);
  w_get(f, 2); w_i32(f, W_SHARE_SZ); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_i32(f, 4); w_call(f, b->fn_copy);
  w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 3); w_call(f, b->fn_store_be32);
  w_get(f, 2); w_i32(f, 8); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 160); w_call(f, b->fn_copy);
  w_get(f, 2); w_i32(f, 168); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 164); w_op(f, W_OP_I32_ADD); w_get(f, 3); w_call(f, b->fn_copy);
  w_get(f, 2); w_call(f, p->fn_share_shape);
}

static void emit_pack_share(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=sh_ptr, 1=out_ptr, 2=cap -> i32 (bytes or 0); local: 3=plen */
  w_get(f, 0); w_call(f, p->fn_share_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 4); w_set(f, 3);
  w_get(f, 2); w_i32(f, 164); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_get(f, 0); w_i32(f, 4); w_call(f, b->fn_copy);
  w_get(f, 1); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_i32(f, 160); w_call(f, b->fn_copy);
  w_get(f, 1); w_i32(f, 164); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 168); w_op(f, W_OP_I32_ADD); w_get(f, 3); w_call(f, b->fn_copy);
  w_i32(f, 164); w_get(f, 3); w_op(f, W_OP_I32_ADD);
}

static void emit_challenge(WFunc *f, const WBase *b) {
  /* params: 0=req_ptr, 1=inst_ptr, 2=sh_ptr, 3=out_ptr -> void; local: 4=plen */
  load_be32_off(f, b, 2, 4); w_set(f, 4);
  df_set_l(f, P_HASH_F, 0,  2, 8,   32); /* s.binding */
  df_set_l(f, P_HASH_F, 1,  1, 0,   32); /* instance */
  df_set_l(f, P_HASH_F, 2,  0, 52,  32); /* r.policy */
  df_set_l(f, P_HASH_F, 3,  0, 84,  32); /* r.root */
  df_set_l(f, P_HASH_F, 4,  0, 116, 4);  /* r.n */
  df_set_l(f, P_HASH_F, 5,  0, 120, 4);  /* r.t */
  df_set_l(f, P_HASH_F, 6,  0, 124, 4);  /* issuer */
  df_set_l(f, P_HASH_F, 7,  0, 128, 4);  /* id */
  df_set_l(f, P_HASH_F, 8,  0, 132, 4);  /* expiry */
  df_set_l(f, P_HASH_F, 9,  0, 136, 4);  /* aborter */
  df_set_l(f, P_HASH_F, 10, 0, 140, 32); /* commitment */
  df_set_l(f, P_HASH_F, 11, 2, 40,  32); /* s.issue */
  df_set_l(f, P_HASH_F, 12, 2, 0,   4);  /* s.index */
  df_set_l(f, P_HASH_F, 13, 2, 72,  32); /* s.key */
  df_set_l(f, P_HASH_F, 14, 2, 104, 32); /* s.response */
  df_set_ll(f, P_HASH_F, 15, 2, 168, 4); /* s.path */
  w_i32(f, H_SHARE); w_i32(f, 16); w_i32(f, P_HASH_F); w_get(f, 3);
  w_call(f, b->fn_framed);
}

static void emit_receipt(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=sh_ptr, 1=out_ptr -> i32; local: 2=plen */
  w_get(f, 0); w_call(f, p->fn_share_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 4); w_set(f, 2);
  df_set_l(f, P_HASH_F, 0, 0, 8,   32); /* binding */
  df_set_l(f, P_HASH_F, 1, 0, 0,   4);  /* index */
  df_set_l(f, P_HASH_F, 2, 0, 72,  32); /* key */
  df_set_l(f, P_HASH_F, 3, 0, 104, 32); /* response */
  df_set_l(f, P_HASH_F, 4, 0, 136, 32); /* challenge */
  df_set_l(f, P_HASH_F, 5, 0, 40,  32); /* issue */
  df_set_ll(f, P_HASH_F, 6, 0, 168, 2); /* path */
  w_i32(f, H_PARTIAL); w_i32(f, 7); w_i32(f, P_HASH_F); w_get(f, 1);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_eval_share(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol, 1=req, 2=issue, 3=idx, 4=path_ptr, 5=path_len, 6=wit_ptr,
             7=batch_paths(0 or ptr), 8=inst_ptr(0 or ptr), 9=sh_out -> i32
     locals: 10=n, 11=d, 12=key_ptr, 13=use_inst, 14=exp_plen */
  load_be32_off(f, b, 0, 12); w_set(f, 10);
  w_get(f, 3); w_get(f, 10); w_op(f, W_OP_I32_GE_U);
  w_get(f, 6); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 5); w_call(f, p->fn_key_path); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 4, 24); w_get(f, 3); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
  w_get(f, 3); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 12);
  w_get(f, 6); w_get(f, 12); w_call(f, p->fn_holds_key); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 10); w_call(f, p->fn_key_depth); w_set(f, 11);
  w_get(f, 7);
  w_if(f, W_VOID);
    w_i32(f, 32); w_get(f, 11); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 14);
    w_get(f, 5); w_get(f, 14); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 7); w_get(f, 3); w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_get(f, 4); w_get(f, 5); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 8); w_set(f, 13);
  w_else(f);
    w_i32(f, H_KEY); w_get(f, 10); w_get(f, 11);
    w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_ADD);
    w_get(f, 12); w_get(f, 4); w_get(f, 5);
    w_call(f, b->fn_merkle_verify); w_i32(f, S4_YES); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 1); w_i32(f, P_TEMP_D + 160); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, P_TEMP_D + 160); w_set(f, 13);
  w_end(f);
  /* Populate sh_out */
  w_get(f, 9); w_i32(f, W_SHARE_SZ); w_call(f, b->fn_zero);
  w_get(f, 9); w_get(f, 3); w_call(f, b->fn_store_be32);
  w_get(f, 9); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 5); w_call(f, b->fn_store_be32);
  w_get(f, 9); w_i32(f, 8); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 9); w_i32(f, 40); w_op(f, W_OP_I32_ADD); w_get(f, 2); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 9); w_i32(f, 72); w_op(f, W_OP_I32_ADD); w_get(f, 12); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 9); w_i32(f, 168); w_op(f, W_OP_I32_ADD); w_get(f, 4); w_get(f, 5); w_call(f, b->fn_copy);
  /* H_RESPONSE(wit, binding, index) -> sh_out + 104 */
  df_set_l(f, P_HASH_F, 0, 6, 0, 32);
  df_set_l(f, P_HASH_F, 1, 9, 8, 32);
  df_set_l(f, P_HASH_F, 2, 9, 0, 4);
  w_i32(f, H_RESPONSE); w_i32(f, 3); w_i32(f, P_HASH_F);
  w_get(f, 9); w_i32(f, 104); w_op(f, W_OP_I32_ADD);
  w_call(f, b->fn_framed);
  /* H_SHARE -> sh_out + 136 */
  w_get(f, 1); w_get(f, 13); w_get(f, 9);
  w_get(f, 9); w_i32(f, 136); w_op(f, W_OP_I32_ADD);
  w_call(f, p->fn_challenge);
  w_i32(f, 1);
}

static void emit_check_partial(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol, 1=req, 2=issue, 3=sh, 4=wit, 5=batch_paths, 6=inst, 7=rcpt_out -> i32 */
  w_get(f, 3); w_call(f, p->fn_share_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_i32(f, 40); w_op(f, W_OP_I32_ADD);
  w_get(f, 2); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Evaluate into P_SHARE2 */
  w_get(f, 0); w_get(f, 1); w_get(f, 2);
  load_be32_off(f, b, 3, 0);
  w_get(f, 3); w_i32(f, 168); w_op(f, W_OP_I32_ADD);
  load_be32_off(f, b, 3, 4);
  w_get(f, 4); w_get(f, 5); w_get(f, 6); w_i32(f, P_SHARE2);
  w_call(f, p->fn_eval_share); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Compare key, response, challenge (96 contiguous bytes at +72) */
  w_get(f, 3); w_i32(f, 72); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_SHARE2 + 72); w_i32(f, 96); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_get(f, 7); w_call(f, p->fn_receipt);
}

/* S5Certificate internal layout (720 B):
   +0 n(4), +4 t(4), +8 k(4), +12 mask(4),
   +16 binding(32), +48 root(32), +80 commitment(32),
   +112 evidence(32), +144 combined(32), +176 record(32),
   +208 receipts[16](512) */
static void emit_bind_all(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=cert_ptr -> i32; locals: 1=n, 2=t, 3=k, 4=mask, 5=mlen */
  load_be32_off(f, b, 0, 0);  w_set(f, 1);
  load_be32_off(f, b, 0, 4);  w_set(f, 2);
  load_be32_off(f, b, 0, 8);  w_set(f, 3);
  load_be32_off(f, b, 0, 12); w_set(f, 4);
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_get(f, 1); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_SHR_U); w_i32(f, 0); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 3); w_get(f, 2); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 3); w_get(f, 4); w_call(f, p->fn_popcount); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Pack mask bytes at P_HASH_F + 256 */
  w_i32(f, P_HASH_F + 256); w_get(f, 4); w_store8(f, 0);
  w_get(f, 1); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32);
    w_i32(f, P_HASH_F + 257); w_get(f, 4); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
    w_i32(f, 2);
  w_else(f);
    w_i32(f, 1);
  w_end(f);
  w_set(f, 5);
  /* H_EVIDENCE(binding, k, receipts[0..k-1]) -> cert + 112 */
  df_set_l(f, P_HASH_F, 0, 0, 16, 32);
  df_set_l(f, P_HASH_F, 1, 0, 8,  4);
  w_i32(f, P_HASH_F + 16); w_get(f, 0); w_i32(f, 208); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_i32(f, P_HASH_F + 20); w_get(f, 3); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_store32(f, 0);
  w_i32(f, H_EVIDENCE); w_i32(f, 3); w_i32(f, P_HASH_F);
  w_get(f, 0); w_i32(f, 112); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_framed);
  /* H_COMBINE(binding, root, n, t, k, bits, commitment, evidence) -> cert + 144 */
  df_set_l(f, P_HASH_F, 0, 0, 16,  32);
  df_set_l(f, P_HASH_F, 1, 0, 48,  32);
  df_set_l(f, P_HASH_F, 2, 0, 0,   4);
  df_set_l(f, P_HASH_F, 3, 0, 4,   4);
  df_set_l(f, P_HASH_F, 4, 0, 8,   4);
  w_i32(f, P_HASH_F + 40); w_i32(f, P_HASH_F + 256); w_store32(f, 0);
  w_i32(f, P_HASH_F + 44); w_get(f, 5); w_store32(f, 0);
  df_set_l(f, P_HASH_F, 6, 0, 80,  32);
  df_set_l(f, P_HASH_F, 7, 0, 112, 32);
  w_i32(f, H_COMBINE); w_i32(f, 8); w_i32(f, P_HASH_F);
  w_get(f, 0); w_i32(f, 144); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_framed);
  /* H_RECORD(binding, root, t, bits, commitment, evidence) -> cert + 176 */
  df_set_l(f, P_HASH_F, 0, 0, 16,  32);
  df_set_l(f, P_HASH_F, 1, 0, 48,  32);
  df_set_l(f, P_HASH_F, 2, 0, 4,   4);
  w_i32(f, P_HASH_F + 24); w_i32(f, P_HASH_F + 256); w_store32(f, 0);
  w_i32(f, P_HASH_F + 28); w_get(f, 5); w_store32(f, 0);
  df_set_l(f, P_HASH_F, 4, 0, 80,  32);
  df_set_l(f, P_HASH_F, 5, 0, 112, 32);
  w_i32(f, H_RECORD); w_i32(f, 6); w_i32(f, P_HASH_F);
  w_get(f, 0); w_i32(f, 176); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_cert_shape(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=cert_ptr -> i32; locals: 1=n, 2=t, 3=k, 4=mask, 5=i */
  load_be32_off(f, b, 0, 0);  w_set(f, 1);
  load_be32_off(f, b, 0, 4);  w_set(f, 2);
  load_be32_off(f, b, 0, 8);  w_set(f, 3);
  load_be32_off(f, b, 0, 12); w_set(f, 4);
  w_get(f, 1); w_op(f, W_OP_I32_EQZ);
  w_get(f, 1); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_get(f, 3); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_SHR_U); w_i32(f, 0); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 3); w_get(f, 4); w_call(f, p->fn_popcount); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Check 6 + k digests starting at +16 */
  w_i32(f, 0); w_set(f, 5);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 5); w_i32(f, 6); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 0); w_i32(f, 16); w_op(f, W_OP_I32_ADD);
    w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 1);
}

static void emit_parse_cert(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_ptr, 1=in_len, 2=cert_out -> i32
     locals: 3=n, 4=t, 5=k, 6=mlen, 7=mask */
  w_get(f, 1); w_i32(f, 12); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 0); w_set(f, 3);
  load_be32_off(f, b, 0, 4); w_set(f, 4);
  load_be32_off(f, b, 0, 8); w_set(f, 5);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_get(f, 4); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_get(f, 3); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 6);
  w_get(f, 1); w_i32(f, 12); w_get(f, 6); w_op(f, W_OP_I32_ADD);
  w_i32(f, 6); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
  w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_load8u(f, 12); w_set(f, 7);
  w_get(f, 6); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_get(f, 0); w_load8u(f, 13); w_i32(f, 8); w_op(f, W_OP_I32_SHL);
    w_op(f, W_OP_I32_OR); w_set(f, 7);
  w_end(f);
  w_get(f, 7); w_get(f, 3); w_op(f, W_OP_I32_SHR_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, W_CERT_SZ); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_i32(f, 12); w_call(f, b->fn_copy);
  w_get(f, 2); w_i32(f, 12); w_op(f, W_OP_I32_ADD); w_get(f, 7); w_call(f, b->fn_store_be32);
  w_get(f, 2); w_i32(f, 16); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 12); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_ADD);
  w_i32(f, 6); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
  w_call(f, b->fn_copy);
  w_get(f, 2); w_call(f, p->fn_cert_shape);
}

static void emit_pack_cert(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=cert_ptr, 1=out_ptr, 2=cap -> i32; locals: 3=n, 4=k, 5=mask, 6=mlen, 7=tot */
  w_get(f, 0); w_call(f, p->fn_cert_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 0);  w_set(f, 3);
  load_be32_off(f, b, 0, 8);  w_set(f, 4);
  load_be32_off(f, b, 0, 12); w_set(f, 5);
  w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 6);
  w_i32(f, 12); w_get(f, 6); w_op(f, W_OP_I32_ADD);
  w_i32(f, 6); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
  w_op(f, W_OP_I32_ADD); w_set(f, 7);
  w_get(f, 2); w_get(f, 7); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_get(f, 0); w_i32(f, 12); w_call(f, b->fn_copy);
  w_get(f, 1); w_i32(f, 12); w_op(f, W_OP_I32_ADD); w_get(f, 5); w_store8(f, 0);
  w_get(f, 6); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 1); w_i32(f, 13); w_op(f, W_OP_I32_ADD);
    w_get(f, 5); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
  w_end(f);
  w_get(f, 1); w_i32(f, 12); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 16); w_op(f, W_OP_I32_ADD);
  w_i32(f, 6); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 5); w_op(f, W_OP_I32_SHL);
  w_call(f, b->fn_copy);
  w_get(f, 7);
}

/* Verify or construct certificate: if mode_verify==1 compares cert_in against
   recomputed P_CERT2; if mode_verify==0 writes recomputed cert into cert_out.
   Here we emit verify_cert(pol, site, req, cert, batch, keys_ptr, build_mode) -> i32.
   In build_mode==0 (verify): cert is checked; in build_mode==1 (combine): cert->mask is read
   and full cert is written to cert! */
static void emit_verify_cert(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol, 1=site, 2=req, 3=cert, 4=batch, 5=keys_ptr, 6=build_mode -> i32
     locals: 7=n, 8=t, 9=mask, 10=cnt, 11=i, 12=j, 13=sh, 14=wk */
  w_get(f, 5); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_get(f, 1); w_get(f, 2); w_i32(f, P_BATCH_PATHS);
  w_call(f, p->fn_context_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); load_be32_off(f, b, 2, 124); w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 12); w_set(f, 7);
  load_be32_off(f, b, 0, 16); w_set(f, 8);
  load_be32_off(f, b, 3, 12); w_set(f, 9);
  load_be32_off(f, b, 4, 0);  w_set(f, 10);
  load_be32_off(f, b, 5, 0);  w_set(f, 14); /* keys_ptr has [k(4), w[0..k-1]] */
  w_get(f, 9); w_get(f, 7); w_op(f, W_OP_I32_SHR_U);
  w_get(f, 10); w_get(f, 9); w_call(f, p->fn_popcount); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 10); w_get(f, 8); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 14); w_get(f, 10); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
  /* Build into P_CERT2 */
  w_i32(f, P_CERT2); w_i32(f, W_CERT_SZ); w_call(f, b->fn_zero);
  w_i32(f, 0); w_set(f, 11);
  w_i32(f, 0); w_set(f, 12);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 11); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 9); w_i32(f, 1); w_get(f, 11); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
    w_if(f, W_VOID);
      w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
      w_get(f, 12); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 13);
      load_be32_off(f, b, 13, 0); w_get(f, 11); w_op(f, W_OP_I32_NE);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 0); w_get(f, 2); w_i32(f, P_ISSUE); w_get(f, 13);
      w_get(f, 5); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
      w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, P_BATCH_PATHS); w_i32(f, P_INST);
      w_i32(f, P_CERT2 + 208); w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_call(f, p->fn_check_partial); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 12); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 12);
    w_end(f);
    w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, P_CERT2 + 0);  w_get(f, 7);  w_call(f, b->fn_store_be32);
  w_i32(f, P_CERT2 + 4);  w_get(f, 8);  w_call(f, b->fn_store_be32);
  w_i32(f, P_CERT2 + 8);  w_get(f, 10); w_call(f, b->fn_store_be32);
  w_i32(f, P_CERT2 + 12); w_get(f, 9);  w_call(f, b->fn_store_be32);
  w_i32(f, P_CERT2 + 16); w_get(f, 2); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_CERT2 + 48); w_get(f, 2); w_i32(f, 84);  w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_CERT2 + 80); w_get(f, 2); w_i32(f, 140); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_CERT2); w_call(f, p->fn_bind_all); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 6);
  w_if(f, W_VOID);
    w_get(f, 3); w_i32(f, P_CERT2); w_i32(f, W_CERT_SZ); w_call(f, b->fn_copy);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  /* Verify exact match on header + 6 digests + k receipts (208 + 32*k bytes) */
  w_get(f, 3); w_i32(f, P_CERT2);
  w_i32(f, 208); w_get(f, 10); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
  w_call(f, b->fn_eq);
}

/* S5View internal layout (216 B):
   +0 site(52), +52 policy(32), +84 message(32), +116 audience(32),
   +148 challenge(32), +180 count(4), +184 root(32) */
static void emit_view_valid(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=v_ptr -> i32; locals: 1=mode, 2=cnt */
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, 52);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 84);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 116); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 148); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 32);  w_set(f, 1);
  load_be32_off(f, b, 0, 180); w_set(f, 2);
  w_get(f, 1);
  w_if(f, W_I32);
    w_get(f, 2); w_i32(f, 0); w_op(f, W_OP_I32_NE);
    w_get(f, 2); load_be32_off(f, b, 0, 48); w_op(f, W_OP_I32_LE_U); w_op(f, W_OP_I32_AND);
    w_get(f, 0); w_i32(f, 184); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_AND);
  w_else(f);
    w_get(f, 2); w_op(f, W_OP_I32_EQZ);
    w_get(f, 0); w_i32(f, 184); w_op(f, W_OP_I32_ADD); w_i32(f, P_Z32); w_i32(f, 32);
    w_call(f, b->fn_eq); w_op(f, W_OP_I32_AND);
  w_end(f);
}

static void emit_same_view(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=a, 1=b -> i32 */
  w_get(f, 0); w_call(f, p->fn_view_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_call(f, p->fn_view_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_get(f, 1); w_i32(f, S5_VIEW_MAX); w_call(f, b->fn_eq);
}

static void emit_read_view(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_ptr, 1=in_len, 2=v_out -> i32; local: 3=need */
  w_get(f, 1); w_i32(f, S5_SITE_BYTES); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 32);
  w_if(f, W_I32); w_i32(f, 216); w_else(f); w_i32(f, 180); w_end(f);
  w_set(f, 3);
  w_get(f, 1); w_get(f, 3); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, 216); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_get(f, 3); w_call(f, b->fn_copy);
  w_get(f, 2); w_call(f, p->fn_view_valid);
}

static void emit_statement(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=v_ptr, 1=out_ptr -> i32; local: 2=mode */
  w_get(f, 0); w_call(f, p->fn_view_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, P_TEMP_D + 96); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  load_be32_off(f, b, 0, 32); w_set(f, 2);
  df_set_c(f, P_HASH_F, 0, P_TEMP_D + 96, 32);
  df_set_l(f, P_HASH_F, 1, 0, 52,  32);
  df_set_l(f, P_HASH_F, 2, 0, 32,  4);
  df_set_l(f, P_HASH_F, 3, 0, 84,  32);
  df_set_l(f, P_HASH_F, 4, 0, 116, 32);
  df_set_l(f, P_HASH_F, 5, 0, 148, 32);
  df_set_l(f, P_HASH_F, 6, 0, 180, 4);
  df_set_l(f, P_HASH_F, 7, 0, 184, 32);
  w_get(f, 2);
  w_if(f, W_VOID);
    w_i32(f, H_PRESENT); w_i32(f, 8); w_i32(f, P_HASH_F); w_get(f, 1);
    w_call(f, b->fn_framed);
  w_else(f);
    w_i32(f, H_OFFLINE_PRESENT); w_i32(f, 6); w_i32(f, P_HASH_F); w_get(f, 1);
    w_call(f, b->fn_framed);
  w_end(f);
  w_i32(f, 1);
}

static void emit_presentation(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=pol, 1=exp_v, 2=giv_v, 3=claim, 4=has_local -> i32 (S5Code)
     locals: 5=mode, 6=cnt, 7=d, 8=plen */
  w_get(f, 1); w_get(f, 2); w_call(f, p->fn_same_view); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_WRONG_REQUEST); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_WRONG_REQUEST); w_ret(f); w_end(f);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, W_PRIV_REQ); w_call(f, p->fn_same_site); w_op(f, W_OP_I32_EQZ);
  w_i32(f, W_PRIV_REQ + 52); w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* Check opening message == expected.message && H_COMMIT(W_OPEN) == local.req.commitment */
  w_get(f, 1); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
  w_i32(f, W_OPEN); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
  w_i32(f, W_OPEN); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
  df_set_c(f, P_HASH_F, 0, W_OPEN,      32);
  df_set_c(f, P_HASH_F, 1, W_OPEN + 32, 32);
  w_i32(f, H_COMMIT); w_i32(f, 2); w_i32(f, P_HASH_F); w_i32(f, P_TEMP_D + 192);
  w_call(f, b->fn_framed);
  w_i32(f, P_TEMP_D + 192); w_i32(f, W_PRIV_REQ + 140); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
  /* Check statement == claim */
  w_get(f, 1); w_i32(f, P_TEMP_D + 224); w_call(f, p->fn_statement); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_TEMP_D + 224); w_get(f, 3); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* Verify certificate + k shares */
  w_get(f, 0); w_get(f, 1); w_i32(f, W_PRIV_REQ); w_i32(f, W_PRIV_CERT);
  w_i32(f, W_PRIV_BATCH); w_i32(f, W_KEYS); w_i32(f, 0);
  w_call(f, p->fn_verify_cert); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* Mode 1: verify CHECKPOINT inclusion path; Mode 0: forbid path */
  load_be32_off(f, b, 1, 32); w_set(f, 5);
  w_i32(f, W_PRIV_PATH); w_call(f, b->fn_load_be32); w_set(f, 8);
  w_get(f, 5);
  w_if(f, W_VOID);
    load_be32_off(f, b, 1, 180); w_set(f, 6);
    w_get(f, 6); w_call(f, p->fn_key_depth); w_set(f, 7);
    w_get(f, 8); w_i32(f, S4_PATH_CAP); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, H_CHECKPOINT); w_get(f, 6); w_get(f, 7);
    w_get(f, 1); w_i32(f, 184); w_op(f, W_OP_I32_ADD);
    w_i32(f, W_PRIV_CERT + 176); w_i32(f, W_PRIV_PATH + 4); w_get(f, 8);
    w_call(f, b->fn_merkle_verify); w_i32(f, S4_YES); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_else(f);
    w_get(f, 8);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_end(f);
  w_i32(f, S5_OK);
}

/* Op 5: T1_OP_REGISTER
   M_IN: [reg(4), iss(4), oth(4), t(4), n(4), (idx(4), key(32))*n]
   M_WIT: [w[0..n-1] (32*n)] */
static void emit_op_register(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len, 2=caller -> i32 (S5Code)
     locals: 3=reg, 4=iss, 5=oth, 6=t, 7=n, 8=i, 9=j, 10=d */
  w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 0);  w_call(f, b->fn_load_be32); w_set(f, 3);
  w_i32(f, M_IN + 4);  w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, M_IN + 8);  w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, M_IN + 12); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_i32(f, M_IN + 16); w_call(f, b->fn_load_be32); w_set(f, 7);
  /* Exact length check + REG_LIMIT */
  w_get(f, 6); w_op(f, W_OP_I32_EQZ);
  w_get(f, 6); w_get(f, 7); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 7); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 20); w_get(f, 7); w_i32(f, 36); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  /* REG_DENIED */
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 2); w_get(f, 3); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_DENIED); w_ret(f); w_end(f);
  /* REG_ISSUERS */
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_get(f, 5); w_i32(f, 0); w_op(f, W_OP_I32_NE);
  w_get(f, 5); w_get(f, 4); w_op(f, W_OP_I32_LE_U); w_op(f, W_OP_I32_AND); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_WRONG_REQUEST); w_ret(f); w_end(f);
  /* Build into P_POL */
  w_i32(f, P_POL); w_i32(f, 596); w_call(f, b->fn_zero);
  w_i32(f, P_POL + 0);  w_get(f, 3); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL + 4);  w_get(f, 4); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL + 8);  w_get(f, 5); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL + 12); w_get(f, 7); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL + 16); w_get(f, 6); w_call(f, b->fn_store_be32);
  w_i32(f, 0); w_set(f, 8);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 8); w_get(f, 7); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, M_IN + 20); w_get(f, 8); w_i32(f, 36); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_load_be32); w_get(f, 8); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_NOT_MEMBER); w_ret(f); w_end(f);
    w_i32(f, P_POL + 84); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, M_IN + 24); w_get(f, 8); w_i32(f, 36); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_i32(f, 32); w_call(f, b->fn_copy);
    w_i32(f, 0); w_set(f, 9);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 9); w_get(f, 8); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_i32(f, P_POL + 84); w_get(f, 9); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, P_POL + 84); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, 32); w_call(f, b->fn_eq);
      w_if(f, W_VOID); w_i32(f, S5_DUPLICATE); w_ret(f); w_end(f);
      w_get(f, 9); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 9);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    /* Check witness length covers 32*(i+1) and holds_key(M_WIT+32*i, key) */
    w_get(f, 1); w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, P_POL + 84); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, p->fn_holds_key); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Build KEY root -> P_POL+20, hash H_POLICY -> P_POL+52 */
  w_get(f, 7); w_call(f, p->fn_key_depth); w_set(f, 10);
  w_i32(f, H_KEY); w_get(f, 7); w_get(f, 10);
  w_i32(f, P_POL + 84); w_i32(f, P_POL + 20); w_i32(f, 0);
  w_call(f, b->fn_merkle_build); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  df_set_c(f, P_HASH_F, 0, P_POL + 0,  4);
  df_set_c(f, P_HASH_F, 1, P_POL + 4,  4);
  df_set_c(f, P_HASH_F, 2, P_POL + 8,  4);
  df_set_c(f, P_HASH_F, 3, P_POL + 12, 4);
  df_set_c(f, P_HASH_F, 4, P_POL + 16, 4);
  df_set_c(f, P_HASH_F, 5, P_POL + 20, 32);
  w_i32(f, H_POLICY); w_i32(f, 6); w_i32(f, P_HASH_F); w_i32(f, P_POL + 52);
  w_call(f, b->fn_framed);
  /* Output public Policy bytes (84 + 32*n) ONLY */
  w_i32(f, 84); w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 10);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, P_POL); w_get(f, 10); w_call(f, b->fn_copy);
  w_i32(f, PM_PLEN); w_get(f, 10); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 6: T1_OP_POSSESSION
   M_IN: [pol_len(4), pol, index(4), statement(32), binding(32)]
   M_WIT: [witness(32)] */
static void emit_op_possession(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len, 2=caller -> i32; locals: 3=plen, 4=off, 5=idx */
  w_get(f, 0); w_i32(f, 4 + 84 + 68); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 3);
  w_i32(f, 4); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 0); w_get(f, 4); w_i32(f, 68); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 3); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, 0); w_call(f, p->fn_policy_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_NE);
  w_get(f, 2); w_i32(f, P_POL + 0); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, P_POL + 12); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_GE_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_WIT); w_i32(f, P_POL + 84); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
  w_call(f, p->fn_holds_key); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* H_REGISTER(pol.id, caller, index, key, root) -> P_TEMP_D */
  w_i32(f, P_HASH_F + 256); w_get(f, 2); w_call(f, b->fn_store_be32);
  w_i32(f, P_HASH_F + 260); w_get(f, 5); w_call(f, b->fn_store_be32);
  df_set_c(f, P_HASH_F, 0, P_POL + 52, 32);
  df_set_c(f, P_HASH_F, 1, P_HASH_F + 256, 4);
  df_set_c(f, P_HASH_F, 2, P_HASH_F + 260, 4);
  w_i32(f, P_HASH_F + 24); w_i32(f, P_POL + 84); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_i32(f, P_HASH_F + 28); w_i32(f, 32); w_store32(f, 0);
  df_set_c(f, P_HASH_F, 4, P_POL + 20, 32);
  w_i32(f, H_REGISTER); w_i32(f, 5); w_i32(f, P_HASH_F); w_i32(f, P_TEMP_D);
  w_call(f, b->fn_framed);
  w_i32(f, P_TEMP_D); w_i32(f, M_IN + 4); w_get(f, 4); w_op(f, W_OP_I32_ADD);
  w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* H_POSSESSION(witness, statement) -> P_TEMP_D + 32 */
  df_set_c(f, P_HASH_F, 0, M_WIT,    32);
  df_set_c(f, P_HASH_F, 1, P_TEMP_D, 32);
  w_i32(f, H_POSSESSION); w_i32(f, 2); w_i32(f, P_HASH_F); w_i32(f, P_TEMP_D + 32);
  w_call(f, b->fn_framed);
  w_i32(f, P_TEMP_D + 32); w_i32(f, M_IN + 36); w_get(f, 4); w_op(f, W_OP_I32_ADD);
  w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, 1); w_store8(f, 0);
  w_i32(f, PM_PLEN); w_i32(f, 1); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 7: T1_OP_COMMIT
   M_IN: [sub=0] -> commitment(32), or [sub=1, req(204)] -> 1B ok/BAD_OPENING
   M_WIT: [message(32), coins(32)] (64B S5Opening strictly in M_WIT) */
static void emit_op_commit(WFunc *f, const WBase *b) {
  /* params: 0=in_len, 1=wit_len -> i32; local: 2=sub */
  w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  w_get(f, 1); w_i32(f, 64); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
  w_i32(f, M_WIT); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
  df_set_c(f, P_HASH_F, 0, M_WIT,      32);
  df_set_c(f, P_HASH_F, 1, M_WIT + 32, 32);
  w_i32(f, H_COMMIT); w_i32(f, 2); w_i32(f, P_HASH_F); w_i32(f, P_TEMP_D);
  w_call(f, b->fn_framed);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, P_TEMP_D); w_i32(f, 32); w_call(f, b->fn_copy);
    w_i32(f, PM_PLEN); w_i32(f, 32); w_store32(f, 0);
    w_i32(f, S5_OK); w_ret(f);
  w_end(f);
  w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 1 + S5_REQUEST_BYTES); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, P_TEMP_D); w_i32(f, M_IN + 1 + 140); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_OPENING); w_ret(f); w_end(f);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, 1); w_store8(f, 0);
    w_i32(f, PM_PLEN); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, S5_OK); w_ret(f);
  w_end(f);
  w_i32(f, S5_BAD_INPUT);
}

/* Op 8: T1_OP_REQUEST
   M_IN: [pol_len(4), pol, site(52), terms(48)]
   M_OUT[220..]: [request(204), issue_digest(32), abort_digest(32)] (268B) */
static void emit_op_request(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=plen, 3=off */
  w_get(f, 1); w_get(f, 0); w_i32(f, 4 + 84 + 100); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_i32(f, 4); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_i32(f, 100); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 2); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, 0); w_call(f, p->fn_policy_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  /* Assemble P_REQ */
  w_i32(f, P_REQ + 0);   w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 52); w_call(f, b->fn_copy);
  w_i32(f, P_REQ + 52);  w_i32(f, P_POL + 52); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_REQ + 84);  w_i32(f, P_POL + 20); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_REQ + 116); w_i32(f, P_POL + 12); w_i32(f, 8);  w_call(f, b->fn_copy);
  w_i32(f, P_REQ + 124); w_i32(f, M_IN + 52); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 48); w_call(f, b->fn_copy);
  w_i32(f, P_REQ); w_i32(f, P_REQ + 172); w_call(f, p->fn_bind_req); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, M_OUT + T1_REPLY_HDR + 204); w_call(f, p->fn_issue_fields);
  w_i32(f, P_REQ); w_i32(f, M_OUT + T1_REPLY_HDR + 236); w_call(f, p->fn_abort_digest); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, P_REQ); w_i32(f, 204); w_call(f, b->fn_copy);
  w_i32(f, PM_PLEN); w_i32(f, 268); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 9: T1_OP_SIGN_SHARE
   M_IN: [pol_len(4), pol, req(204), index(4), path_len(4), path(path_len)]
   M_WIT: [witness(32)]
   M_OUT[220..]: [share_len(4), share(164+path_len), receipt(32)] */
static void emit_op_sign_share(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=plen, 3=off, 4=idx, 5=path_len, 6=slen */
  w_get(f, 0); w_i32(f, 4 + 84 + 212); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_get(f, 2); w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 2); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 4); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 212); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 204); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, M_IN + 208); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_get(f, 5); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 212); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 204); w_call(f, b->fn_copy);
  w_i32(f, P_POL); w_i32(f, P_REQ); w_i32(f, P_REQ); w_i32(f, 0); w_call(f, p->fn_context_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32); w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
  w_i32(f, P_POL); w_i32(f, P_REQ); w_i32(f, P_ISSUE); w_get(f, 4);
  w_i32(f, M_IN + 212); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_get(f, 5);
  w_i32(f, M_WIT); w_i32(f, 0); w_i32(f, 0); w_i32(f, P_SHARE);
  w_call(f, p->fn_eval_share); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_SHARE); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_i32(f, S5_SHARE_MAX);
  w_call(f, p->fn_pack_share); w_set(f, 6);
  w_get(f, 6); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 6); w_call(f, b->fn_store_be32);
  w_i32(f, P_SHARE); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_get(f, 6); w_op(f, W_OP_I32_ADD);
  w_call(f, p->fn_receipt); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, PM_PLEN); w_i32(f, 36); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 10: T1_OP_CHECK_SHARE
   M_IN: [pol_len(4), pol, site(52), req(204), share_len(4), share]
   M_WIT: [witness(32)]
   M_OUT[220..]: [receipt(32)] */
static void emit_op_check_share(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=plen, 3=off, 4=slen */
  w_get(f, 0); w_i32(f, 4 + 84 + 260); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_get(f, 2); w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 2); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 4); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 260); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 256); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 4);
  w_get(f, 4); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 260); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, 32); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, M_IN + 52); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 204); w_call(f, b->fn_copy);
  w_i32(f, M_IN + 260); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_get(f, 4); w_i32(f, P_SHARE);
  w_call(f, p->fn_read_share); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_REQ); w_i32(f, 0); w_call(f, p->fn_context_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32); w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
  w_i32(f, P_POL); w_i32(f, P_REQ); w_i32(f, P_ISSUE); w_i32(f, P_SHARE);
  w_i32(f, M_WIT); w_i32(f, 0); w_i32(f, 0); w_i32(f, M_OUT + T1_REPLY_HDR);
  w_call(f, p->fn_check_partial); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, PM_PLEN); w_i32(f, 32); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 11: T1_OP_COMBINE
   M_IN: [pol_len(4), pol, site(52), req(204), mask(4), cnt(4), (slen(4), share)*cnt]
   M_WIT: [w[0..cnt-1] (32*cnt)]
   M_OUT[220..]: [packed_cert] */
static void emit_op_combine(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_len, 1=wit_len -> i32
     locals: 2=plen, 3=off, 4=mask, 5=cnt, 6=i, 7=pos, 8=slen, 9=clen */
  w_get(f, 0); w_i32(f, 4 + 84 + 264); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_i32(f, 4); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_i32(f, 264); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 2); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, M_IN + 52); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 204); w_call(f, b->fn_copy);
  w_i32(f, M_IN + 256); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, M_IN + 260); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_get(f, 5); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_BATCH); w_get(f, 5); w_call(f, b->fn_store_be32);
  w_get(f, 3); w_i32(f, 264); w_op(f, W_OP_I32_ADD); w_set(f, 7);
  w_i32(f, 0); w_set(f, 6);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 7); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 0); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_IN); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 8);
    w_get(f, 7); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_get(f, 8); w_get(f, 0); w_get(f, 7); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_IN); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_get(f, 8);
    w_i32(f, P_BATCH + 4); w_get(f, 6); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_call(f, p->fn_read_share); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 7); w_get(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 7); w_get(f, 0); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 1); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, W_KEYS); w_get(f, 5); w_call(f, b->fn_store_be32);
  w_i32(f, W_KEYS + 4); w_i32(f, M_WIT); w_get(f, 1); w_call(f, b->fn_copy);
  w_i32(f, P_CERT); w_i32(f, W_CERT_SZ); w_call(f, b->fn_zero);
  w_i32(f, P_CERT + 12); w_get(f, 4); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL); w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_REQ); w_i32(f, P_CERT); w_i32(f, P_BATCH); w_i32(f, W_KEYS); w_i32(f, 1);
  w_call(f, p->fn_verify_cert); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_CERT); w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, S5_CERT_MAX);
  w_call(f, p->fn_pack_cert); w_set(f, 9);
  w_get(f, 9); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, PM_PLEN); w_get(f, 9); w_store32(f, 0);
  w_i32(f, S5_OK);
}

int wproto_relations_add(WMod *m, const WBase *b, WProto *out) {
  static const uint8_t p1[] = {W_I32};
  static const uint8_t p2[] = {W_I32, W_I32};
  static const uint8_t p3[] = {W_I32, W_I32, W_I32};
  static const uint8_t p4[] = {W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p5[] = {W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p7[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p8[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p10[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  uint32_t t1_1 = wmod_type(m, 1, p1, 1, p1);
  uint32_t t2_1 = wmod_type(m, 2, p2, 1, p1);
  uint32_t t3_0 = wmod_type(m, 3, p3, 0, NULL);
  uint32_t t3_1 = wmod_type(m, 3, p3, 1, p1);
  uint32_t t4_0 = wmod_type(m, 4, p4, 0, NULL);
  uint32_t t4_1 = wmod_type(m, 4, p4, 1, p1);
  uint32_t t5_1 = wmod_type(m, 5, p5, 1, p1);
  uint32_t t7_1 = wmod_type(m, 7, p7, 1, p1);
  uint32_t t8_1 = wmod_type(m, 8, p8, 1, p1);
  uint32_t t10_1 = wmod_type(m, 10, p10, 1, p1);
  WProto p;

  p.fn_popcount      = wmod_decl(m, t1_1, 1, 0);
  p.fn_key_depth     = wmod_decl(m, t1_1, 1, 0);
  p.fn_holds_key     = wmod_decl(m, t2_1, 0, 0);
  p.fn_site_valid    = wmod_decl(m, t1_1, 5, 0);
  p.fn_same_site     = wmod_decl(m, t2_1, 0, 0);
  p.fn_instance      = wmod_decl(m, t2_1, 1, 0);
  p.fn_read_policy   = wmod_decl(m, t3_1, 1, 0);
  p.fn_policy_paths  = wmod_decl(m, t2_1, 8, 0);
  p.fn_allows        = wmod_decl(m, t2_1, 0, 0);
  p.fn_req_shape     = wmod_decl(m, t1_1, 2, 0);
  p.fn_bind_req      = wmod_decl(m, t2_1, 2, 0);
  p.fn_req_valid     = wmod_decl(m, t1_1, 0, 0);
  p.fn_issue_fields  = wmod_decl(m, t3_0, 0, 0);
  p.fn_abort_digest  = wmod_decl(m, t2_1, 0, 0);
  p.fn_context_paths = wmod_decl(m, t4_1, 0, 0);
  p.fn_key_path      = wmod_decl(m, t2_1, 3, 0);
  p.fn_share_shape   = wmod_decl(m, t1_1, 1, 0);
  p.fn_read_share    = wmod_decl(m, t3_1, 1, 0);
  p.fn_pack_share    = wmod_decl(m, t3_1, 1, 0);
  p.fn_challenge     = wmod_decl(m, t4_0, 1, 0);
  p.fn_receipt       = wmod_decl(m, t2_1, 1, 0);
  p.fn_eval_share    = wmod_decl(m, t10_1, 5, 0);
  p.fn_check_partial = wmod_decl(m, t8_1, 0, 0);
  p.fn_bind_all      = wmod_decl(m, t1_1, 5, 0);
  p.fn_cert_shape    = wmod_decl(m, t1_1, 5, 0);
  p.fn_parse_cert    = wmod_decl(m, t3_1, 5, 0);
  p.fn_pack_cert     = wmod_decl(m, t3_1, 5, 0);
  p.fn_verify_cert   = wmod_decl(m, t7_1, 8, 0);
  p.fn_view_valid    = wmod_decl(m, t1_1, 2, 0);
  p.fn_same_view     = wmod_decl(m, t2_1, 0, 0);
  p.fn_read_view     = wmod_decl(m, t3_1, 1, 0);
  p.fn_pack_view     = 0;
  p.fn_statement     = wmod_decl(m, t2_1, 1, 0);
  p.fn_presentation  = wmod_decl(m, t5_1, 4, 0);

  p.fn_op_register    = wmod_decl(m, t3_1, 8, 0);
  p.fn_op_possession  = wmod_decl(m, t3_1, 3, 0);
  p.fn_op_commit      = wmod_decl(m, t2_1, 1, 0);
  p.fn_op_request     = wmod_decl(m, t2_1, 2, 0);
  p.fn_op_sign_share  = wmod_decl(m, t2_1, 5, 0);
  p.fn_op_check_share = wmod_decl(m, t2_1, 3, 0);
  p.fn_op_combine     = wmod_decl(m, t2_1, 8, 0);
  if (m->failed) return 0;

  emit_popcount(wmod_func(m, p.fn_popcount));
  emit_key_depth(wmod_func(m, p.fn_key_depth));
  emit_holds_key(wmod_func(m, p.fn_holds_key), b);
  emit_site_valid(wmod_func(m, p.fn_site_valid), b);
  emit_same_site(wmod_func(m, p.fn_same_site), b);
  emit_instance(wmod_func(m, p.fn_instance), b, &p);
  emit_read_policy(wmod_func(m, p.fn_read_policy), b);
  emit_policy_paths(wmod_func(m, p.fn_policy_paths), b, &p);
  emit_allows(wmod_func(m, p.fn_allows), b);
  emit_req_shape(wmod_func(m, p.fn_req_shape), b, &p);
  emit_bind_req(wmod_func(m, p.fn_bind_req), b, &p);
  emit_req_valid(wmod_func(m, p.fn_req_valid), b, &p);
  emit_issue_fields(wmod_func(m, p.fn_issue_fields), b);
  emit_abort_digest(wmod_func(m, p.fn_abort_digest), b, &p);
  emit_context_paths(wmod_func(m, p.fn_context_paths), b, &p);
  emit_key_path(wmod_func(m, p.fn_key_path), b);
  emit_share_shape(wmod_func(m, p.fn_share_shape), b, &p);
  emit_read_share(wmod_func(m, p.fn_read_share), b, &p);
  emit_pack_share(wmod_func(m, p.fn_pack_share), b, &p);
  emit_challenge(wmod_func(m, p.fn_challenge), b);
  emit_receipt(wmod_func(m, p.fn_receipt), b, &p);
  emit_eval_share(wmod_func(m, p.fn_eval_share), b, &p);
  emit_check_partial(wmod_func(m, p.fn_check_partial), b, &p);
  emit_bind_all(wmod_func(m, p.fn_bind_all), b, &p);
  emit_cert_shape(wmod_func(m, p.fn_cert_shape), b, &p);
  emit_parse_cert(wmod_func(m, p.fn_parse_cert), b, &p);
  emit_pack_cert(wmod_func(m, p.fn_pack_cert), b, &p);
  emit_verify_cert(wmod_func(m, p.fn_verify_cert), b, &p);
  emit_view_valid(wmod_func(m, p.fn_view_valid), b, &p);
  emit_same_view(wmod_func(m, p.fn_same_view), b, &p);
  emit_read_view(wmod_func(m, p.fn_read_view), b, &p);
  emit_statement(wmod_func(m, p.fn_statement), b, &p);
  emit_presentation(wmod_func(m, p.fn_presentation), b, &p);

  emit_op_register(wmod_func(m, p.fn_op_register), b, &p);
  emit_op_possession(wmod_func(m, p.fn_op_possession), b, &p);
  emit_op_commit(wmod_func(m, p.fn_op_commit), b);
  emit_op_request(wmod_func(m, p.fn_op_request), b, &p);
  emit_op_sign_share(wmod_func(m, p.fn_op_sign_share), b, &p);
  emit_op_check_share(wmod_func(m, p.fn_op_check_share), b, &p);
  emit_op_combine(wmod_func(m, p.fn_op_combine), b, &p);

  *out = p;
  return !m->failed;
}

int wproto_add(WMod *m, const WBase *b, uint32_t *fn_proto_out) {
  WProto p;
  if (!wproto_relations_add(m, b, &p)) return 0;
  return wproto_state_add(m, b, &p, fn_proto_out);
}
