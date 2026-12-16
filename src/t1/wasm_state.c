#include "t1/wasm_proto.h"
#include "t1/t1.h"
#include "protocol/frame.h"
#include "protocol/state.h"
#include "protocol/use.h"

/* Descriptor helpers using P_HASH_F2 so nested calls to wasm_proto.c helpers
   (which use P_HASH_F) never collide. */
static void sf_c(WFunc *f, uint32_t base, uint32_t idx, uint32_t ptr, uint32_t len) {
  w_i32(f, (int32_t)(base + 8 * idx));     w_i32(f, (int32_t)ptr); w_store32(f, 0);
  w_i32(f, (int32_t)(base + 8 * idx + 4)); w_i32(f, (int32_t)len); w_store32(f, 0);
}

static void sf_l(WFunc *f, uint32_t base, uint32_t idx, uint32_t lp, uint32_t off, uint32_t len) {
  w_i32(f, (int32_t)(base + 8 * idx));
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_store32(f, 0);
  w_i32(f, (int32_t)(base + 8 * idx + 4)); w_i32(f, (int32_t)len); w_store32(f, 0);
}

static void ld32(WFunc *f, const WBase *b, uint32_t lp, uint32_t off) {
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_call(f, b->fn_load_be32);
}

static void st32(WFunc *f, const WBase *b, uint32_t lp, uint32_t off, uint32_t val_local) {
  w_get(f, lp);
  if (off) { w_i32(f, (int32_t)off); w_op(f, W_OP_I32_ADD); }
  w_get(f, val_local);
  w_call(f, b->fn_store_be32);
}

typedef struct {
  uint32_t fn_lookup;
  uint32_t fn_ledger_shape;
  uint32_t fn_saved_cert;
  uint32_t fn_ledger_rebuild;
  uint32_t fn_ledger_valid;
  uint32_t fn_pack_ledger;
  uint32_t fn_read_ledger;
  uint32_t fn_read_batch;
  uint32_t fn_pack_batch;
  uint32_t fn_read_cmd;
  uint32_t fn_parse_wit;
  uint32_t fn_finish;
  uint32_t fn_transition;
  uint32_t fn_pack_answer;
  uint32_t fn_event_digest;
  uint32_t fn_proposal;
  uint32_t fn_same_reply;
  uint32_t fn_compute_actual;
  uint32_t fn_draw_take;
  uint32_t fn_op_start;
  uint32_t fn_op_wire;
  uint32_t fn_op_propose;
  uint32_t fn_op_apply;
  uint32_t fn_op_read;
  uint32_t fn_op_live;
  uint32_t fn_op_holder;
  uint32_t fn_op_draw;
} WState;

/* Slot offset helper: led_ptr + 200 + 640 * i */
static void slot_addr(WFunc *f, uint32_t l_led, uint32_t l_idx) {
  w_get(f, l_led); w_i32(f, 200); w_op(f, W_OP_I32_ADD);
  w_get(f, l_idx); w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL);
  w_op(f, W_OP_I32_ADD);
}

static void emit_lookup(WFunc *f, const WBase *b) {
  /* params: 0=led, 1=issuer, 2=id -> i32 (1..used or 0); locals: 3=used, 4=i, 5=s */
  ld32(f, b, 0, 124); w_set(f, 3);
  w_i32(f, 0); w_set(f, 4);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 4); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 0, 4); w_set(f, 5);
    ld32(f, b, 5, 0); w_get(f, 1); w_op(f, W_OP_I32_EQ);
    ld32(f, b, 5, 4); w_get(f, 2); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_AND);
    w_if(f, W_VOID);
      w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_ret(f);
    w_end(f);
    w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, 0);
}

static void emit_ledger_shape(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* param: 0=led -> i32
     locals: 1=n, 2=t, 3=used, 4=res, 5=cnt, 6=i, 7=j, 8=s, 9=open, 10=positions, 11=mask, 12=phase, 13=pos */
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, 52);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 84);  w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 136); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 0); w_i32(f, 168); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 0, 116); w_set(f, 1);
  ld32(f, b, 0, 120); w_set(f, 2);
  ld32(f, b, 0, 124); w_set(f, 3);
  ld32(f, b, 0, 128); w_set(f, 4);
  ld32(f, b, 0, 132); w_set(f, 5);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_get(f, 2); w_get(f, 1); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 1); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 3); ld32(f, b, 0, 44); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); ld32(f, b, 0, 48); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 4); ld32(f, b, 0, 48); w_get(f, 5); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 9);
  w_i32(f, 0); w_set(f, 10);
  w_i32(f, 0); w_set(f, 6);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 0, 6); w_set(f, 8);
    ld32(f, b, 8, 80); w_set(f, 12);
    ld32(f, b, 8, 84); w_set(f, 11);
    ld32(f, b, 8, 88); w_set(f, 13);
    ld32(f, b, 8, 0); w_op(f, W_OP_I32_EQZ);
    ld32(f, b, 8, 8); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    ld32(f, b, 8, 12); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_get(f, 8); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_get(f, 8); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_get(f, 0); ld32(f, b, 8, 0); ld32(f, b, 8, 4); w_call(f, st->fn_lookup);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_get(f, 11); w_get(f, 1); w_op(f, W_OP_I32_SHR_U); w_op(f, W_OP_I32_OR);
    w_get(f, 12); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
    w_get(f, 12); w_i32(f, S5_EXPIRED); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, 0); w_set(f, 7);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 7); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 11); w_i32(f, 1); w_get(f, 7); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
      w_if(f, W_VOID);
        w_get(f, 8); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
        w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
        w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_else(f);
        w_get(f, 8); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
        w_get(f, 7); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, P_Z32); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
        w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_end(f);
      w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 12); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID); w_get(f, 9); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 9); w_end(f);
    w_get(f, 12); w_i32(f, S5_DONE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 13); w_op(f, W_OP_I32_EQZ);
      w_get(f, 13); w_get(f, 5); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
      w_get(f, 11); w_call(f, p->fn_popcount); w_get(f, 2); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
      w_get(f, 8); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 10); w_i32(f, 1); w_get(f, 13); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 10); w_i32(f, 1); w_get(f, 13); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR);
      w_set(f, 10);
    w_else(f);
      w_get(f, 13);
      w_get(f, 8); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_i32(f, P_Z32); w_i32(f, 32);
      w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_end(f);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Remaining unused slots [used..S5_SLOTS-1] must be all zero */
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 6); w_i32(f, S5_SLOTS); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 0, 6); w_set(f, 8);
    w_i32(f, 0); w_set(f, 7);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 7); w_i32(f, 636); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 8); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_load8u(f, 0);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* positions == (1 << count) - 1 && open == reserved */
  w_get(f, 10); w_i32(f, 1); w_get(f, 5); w_op(f, W_OP_I32_SHL); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
  w_op(f, W_OP_I32_EQ);
  w_get(f, 9); w_get(f, 4); w_op(f, W_OP_I32_EQ);
  w_op(f, W_OP_I32_AND);
}

static void emit_saved_cert(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=led, 1=slot, 2=cert_out -> i32; locals: 3=n, 4=mask, 5=i, 6=k */
  ld32(f, b, 1, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 0, 116); w_set(f, 3);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 1, 84); w_set(f, 4);
  w_get(f, 2); w_i32(f, W_CERT_SZ); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_i32(f, 116); w_op(f, W_OP_I32_ADD); w_i32(f, 8); w_call(f, b->fn_copy);
  st32(f, b, 2, 12, 4);
  w_get(f, 2); w_i32(f, 16); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 2); w_i32(f, 48); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 2); w_i32(f, 80); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, 0); w_set(f, 5);
  w_i32(f, 0); w_set(f, 6);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 5); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 4); w_i32(f, 1); w_get(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
    w_if(f, W_VOID);
      w_get(f, 2); w_i32(f, 208); w_op(f, W_OP_I32_ADD);
      w_get(f, 6); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_get(f, 1); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
      w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, 32); w_call(f, b->fn_copy);
      w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_end(f);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  st32(f, b, 2, 8, 6);
  w_get(f, 2); w_call(f, p->fn_bind_all); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, 176); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 92);  w_op(f, W_OP_I32_ADD);
  w_i32(f, 32); w_call(f, b->fn_eq);
}

static void emit_ledger_rebuild(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* param: 0=led -> i32
     locals: 1=used, 2=n, 3=cnt, 4=i, 5=j, 6=s, 7=mask, 8=k, 9=mlen, 10=pos, 11=d */
  w_get(f, 0); w_call(f, st->fn_ledger_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 0, 124); w_set(f, 1);
  ld32(f, b, 0, 116); w_set(f, 2);
  ld32(f, b, 0, 132); w_set(f, 3);
  w_get(f, 2); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 9);
  /* Hash each used slot */
  w_i32(f, 0); w_set(f, 4);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 0, 4); w_set(f, 6);
    /* Build P_REQ_TMP = {site, policy, root, n, t, terms, binding} and verify s5_request_valid */
    w_i32(f, P_REQ_TMP); w_get(f, 0); w_i32(f, 124); w_call(f, b->fn_copy);
    w_i32(f, P_REQ_TMP + 124); w_get(f, 6); w_i32(f, 80); w_call(f, b->fn_copy);
    w_i32(f, P_REQ_TMP); w_call(f, p->fn_req_valid); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    ld32(f, b, 6, 84); w_set(f, 7);
    /* If phase == DONE, verify saved_certificate */
    ld32(f, b, 6, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 0); w_get(f, 6); w_i32(f, P_CERT2); w_call(f, st->fn_saved_cert); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_end(f);
    /* Pack active receipts into P_RECS */
    w_i32(f, 0); w_set(f, 5);
    w_i32(f, 0); w_set(f, 8);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 5); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 7); w_i32(f, 1); w_get(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
      w_if(f, W_VOID);
        w_i32(f, P_RECS); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_get(f, 6); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
        w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, 32); w_call(f, b->fn_copy);
        w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
      w_end(f);
      w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    /* Pack mask + k into P_HASH_F2 + 256 */
    w_i32(f, P_HASH_F2 + 256); w_get(f, 7); w_store8(f, 0);
    w_get(f, 9); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, P_HASH_F2 + 257); w_get(f, 7); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
    w_end(f);
    w_i32(f, P_HASH_F2 + 260); w_get(f, 8); w_call(f, b->fn_store_be32);
    /* H_SLOT(binding, phase, position, mask_bits, k, recs, record) -> P_SLOTS_H + 32*i */
    sf_l(f, P_HASH_F2, 0, 6, 48, 32);
    sf_l(f, P_HASH_F2, 1, 6, 80, 4);
    sf_l(f, P_HASH_F2, 2, 6, 88, 4);
    w_i32(f, P_HASH_F2 + 24); w_i32(f, P_HASH_F2 + 256); w_store32(f, 0);
    w_i32(f, P_HASH_F2 + 28); w_get(f, 9); w_store32(f, 0);
    sf_c(f, P_HASH_F2, 4, P_HASH_F2 + 260, 4);
    w_i32(f, P_HASH_F2 + 40); w_i32(f, P_RECS); w_store32(f, 0);
    w_i32(f, P_HASH_F2 + 44); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_store32(f, 0);
    sf_l(f, P_HASH_F2, 6, 6, 92, 32);
    w_i32(f, H_SLOT); w_i32(f, 7); w_i32(f, P_HASH_F2);
    w_i32(f, P_SLOTS_H); w_get(f, 4); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_framed);
    /* If position > 0, record into P_CK_RECS + 32*(position-1) */
    ld32(f, b, 6, 88); w_set(f, 10);
    w_get(f, 10);
    w_if(f, W_VOID);
      w_i32(f, P_CK_RECS); w_get(f, 10); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
      w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_get(f, 6); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
    w_end(f);
    w_get(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Checkpoint root -> led + 136 */
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_i32(f, P_HASH_F2 + 260); w_i32(f, 0); w_call(f, b->fn_store_be32);
    sf_c(f, P_HASH_F2, 0, P_INST, 32);
    sf_c(f, P_HASH_F2, 1, P_HASH_F2 + 260, 4);
    w_i32(f, H_CHECKPOINT); w_i32(f, 2); w_i32(f, P_HASH_F2);
    w_get(f, 0); w_i32(f, 136); w_op(f, W_OP_I32_ADD);
    w_call(f, b->fn_framed);
  w_else(f);
    w_get(f, 3); w_call(f, p->fn_key_depth); w_set(f, 11);
    w_i32(f, H_CHECKPOINT); w_get(f, 3); w_get(f, 11);
    w_i32(f, P_CK_RECS); w_get(f, 0); w_i32(f, 136); w_op(f, W_OP_I32_ADD); w_i32(f, 0);
    w_call(f, b->fn_merkle_build); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_end(f);
  /* H_STATE(instance, policy, root, n, t, used, reserved, count, checkpoint, slots) -> led + 168 */
  sf_c(f, P_HASH_F2, 0, P_INST, 32);
  sf_l(f, P_HASH_F2, 1, 0, 52,  32);
  sf_l(f, P_HASH_F2, 2, 0, 84,  32);
  sf_l(f, P_HASH_F2, 3, 0, 116, 4);
  sf_l(f, P_HASH_F2, 4, 0, 120, 4);
  sf_l(f, P_HASH_F2, 5, 0, 124, 4);
  sf_l(f, P_HASH_F2, 6, 0, 128, 4);
  sf_l(f, P_HASH_F2, 7, 0, 132, 4);
  sf_l(f, P_HASH_F2, 8, 0, 136, 32);
  w_i32(f, P_HASH_F2 + 72); w_i32(f, P_SLOTS_H); w_store32(f, 0);
  w_i32(f, P_HASH_F2 + 76); w_get(f, 1); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_store32(f, 0);
  w_i32(f, H_STATE); w_i32(f, 10); w_i32(f, P_HASH_F2);
  w_get(f, 0); w_i32(f, 168); w_op(f, W_OP_I32_ADD);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_ledger_valid(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=pol, 1=led -> i32; locals: 2=used, 3=i, 4=s */
  w_get(f, 0); w_i32(f, 0); w_call(f, p->fn_policy_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_get(f, 1); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  ld32(f, b, 1, 116); ld32(f, b, 0, 12); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  ld32(f, b, 1, 120); ld32(f, b, 0, 16); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  ld32(f, b, 1, 124); w_set(f, 2);
  w_get(f, 2); w_i32(f, S5_SLOTS); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 3);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 3); w_get(f, 2); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 1, 3); w_set(f, 4);
    w_get(f, 0); ld32(f, b, 4, 0); w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, P_LED_D); w_get(f, 1); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_copy);
  w_i32(f, P_LED_D); w_call(f, st->fn_ledger_rebuild); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, P_LED_D + 136); w_get(f, 1); w_i32(f, 136); w_op(f, W_OP_I32_ADD);
  w_i32(f, 64); w_call(f, b->fn_eq); /* checkpoint(32) + digest(32) contiguous! */
}

static void emit_pack_ledger(WFunc *f, const WBase *b, const WState *st) {
  /* params: 0=led, 1=out, 2=cap -> i32 (len or 0)
     locals: 3=n, 4=used, 5=mlen, 6=off, 7=i, 8=j, 9=s, 10=mask */
  w_get(f, 0); w_call(f, st->fn_ledger_shape); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, 200); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_get(f, 0); w_i32(f, 200); w_call(f, b->fn_copy);
  ld32(f, b, 0, 116); w_set(f, 3);
  ld32(f, b, 0, 124); w_set(f, 4);
  w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 5);
  w_i32(f, 200); w_set(f, 6);
  w_i32(f, 0); w_set(f, 7);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 7); w_get(f, 4); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    slot_addr(f, 0, 7); w_set(f, 9);
    ld32(f, b, 9, 84); w_set(f, 10);
    w_get(f, 6); w_i32(f, 120); w_op(f, W_OP_I32_ADD); w_get(f, 5); w_op(f, W_OP_I32_ADD);
    w_get(f, 2); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_get(f, 9); w_i32(f, 84); w_call(f, b->fn_copy);
    w_get(f, 6); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_get(f, 10); w_store8(f, 0);
    w_get(f, 5); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_i32(f, 1); w_op(f, W_OP_I32_ADD);
      w_get(f, 10); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
    w_end(f);
    w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_ADD);
    w_get(f, 9); w_i32(f, 88); w_op(f, W_OP_I32_ADD); w_i32(f, 36); w_call(f, b->fn_copy);
    w_get(f, 6); w_i32(f, 36); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_i32(f, 0); w_set(f, 8);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 8); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 10); w_i32(f, 1); w_get(f, 8); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
      w_if(f, W_VOID);
        w_get(f, 6); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_get(f, 2); w_op(f, W_OP_I32_GT_U);
        w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
        w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_ADD);
        w_get(f, 9); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
        w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, 32); w_call(f, b->fn_copy);
        w_get(f, 6); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 6);
      w_end(f);
      w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 6);
}

static void emit_read_ledger(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_ptr, 1=in_len, 2=led_out -> i32
     locals: 3=n, 4=used, 5=mlen, 6=off, 7=i, 8=j, 9=s, 10=mask */
  w_get(f, 1); w_i32(f, 200); w_op(f, W_OP_I32_LT_U);
  w_get(f, 1); w_i32(f, S5_LEDGER_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_zero);
  w_get(f, 2); w_get(f, 0); w_i32(f, 200); w_call(f, b->fn_copy);
  ld32(f, b, 2, 116); w_set(f, 3);
  ld32(f, b, 2, 124); w_set(f, 4);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 4); w_i32(f, S5_SLOTS); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 5);
  w_i32(f, 200); w_set(f, 6);
  w_i32(f, 0); w_set(f, 7);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 7); w_get(f, 4); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_SUB);
    w_i32(f, 120); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    slot_addr(f, 2, 7); w_set(f, 9);
    w_get(f, 9); w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_i32(f, 84); w_call(f, b->fn_copy);
    w_get(f, 6); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_load8u(f, 0); w_set(f, 10);
    w_get(f, 5); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 10); w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_load8u(f, 1);
      w_i32(f, 8); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR); w_set(f, 10);
    w_end(f);
    w_get(f, 10); w_get(f, 3); w_op(f, W_OP_I32_SHR_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    st32(f, b, 9, 84, 10);
    w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_get(f, 9); w_i32(f, 88); w_op(f, W_OP_I32_ADD);
    w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_i32(f, 36); w_call(f, b->fn_copy);
    w_get(f, 6); w_i32(f, 36); w_op(f, W_OP_I32_ADD); w_set(f, 6);
    w_i32(f, 0); w_set(f, 8);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 8); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 10); w_i32(f, 1); w_get(f, 8); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
      w_if(f, W_VOID);
        w_get(f, 1); w_get(f, 6); w_op(f, W_OP_I32_SUB); w_i32(f, 32); w_op(f, W_OP_I32_LT_U);
        w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
        w_get(f, 9); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
        w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_get(f, 0); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
        w_get(f, 6); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 6);
      w_end(f);
      w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 6); w_get(f, 1); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 2); w_call(f, st->fn_ledger_shape);
}

static void emit_read_batch(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=in_ptr, 1=in_len, 2=batch_out -> i32 (bytes consumed or 0 if exact_flag==1 and mismatch)
     Actually exact: returns 1 if entire in_len consumed cleanly, else 0.
     locals: 3=cnt, 4=off, 5=i, 6=slen */
  w_get(f, 1); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 0, 0); w_set(f, 3);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  st32(f, b, 2, 0, 3);
  w_i32(f, 4); w_set(f, 4);
  w_i32(f, 0); w_set(f, 5);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 5); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
    w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_get(f, 6); w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6);
    w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
    w_get(f, 5); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_call(f, p->fn_read_share); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 4); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_EQ);
}

static void emit_pack_batch(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=batch, 1=out, 2=cap -> i32; locals: 3=cnt, 4=off, 5=i, 6=slen */
  ld32(f, b, 0, 0); w_set(f, 3);
  w_get(f, 3); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
  w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  st32(f, b, 1, 0, 3);
  w_i32(f, 4); w_set(f, 4);
  w_i32(f, 0); w_set(f, 5);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 5); w_get(f, 3); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_get(f, 2); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
    w_get(f, 5); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_op(f, W_OP_I32_ADD);
    w_get(f, 2); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_SUB);
    w_call(f, p->fn_pack_share); w_set(f, 6);
    w_get(f, 6); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_call(f, b->fn_store_be32);
    w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 4);
}

/* Exact s5_read_command: populates P_CMD, P_REQ, P_SHARE, P_CERT, P_BATCH, P_VIEW_GIV. */
static void emit_read_cmd(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_ptr, 1=in_len -> i32
     locals: 2=op, 3=cnt, 4=off, 5=f0p, 6=f0n, 7=f1p, 8=f1n, 9=f2p, 10=f2n, 11=lp, 12=ln */
  w_i32(f, P_CMD); w_i32(f, 64); w_call(f, b->fn_zero);
  w_i32(f, P_REQ); w_i32(f, 204); w_call(f, b->fn_zero);
  w_i32(f, P_VIEW_GIV); w_i32(f, 216); w_call(f, b->fn_zero);
  w_get(f, 1); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_get(f, 1); w_i32(f, S5_CALL_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_load8u(f, 0); w_i32(f, S4_VERSION); w_op(f, W_OP_I32_NE);
  w_get(f, 0); w_load8u(f, 1); w_i32(f, S4_SUITE);   w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_load8u(f, 2); w_set(f, 2);
  /* Determine expected field count for op 40..47 */
  w_i32(f, 0); w_set(f, 3);
  w_get(f, 2); w_i32(f, S5_ABORT); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, S5_EXPIRE); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_i32(f, S5_READ); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 1); w_set(f, 3); w_end(f);
  w_get(f, 2); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, S5_SHARE); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 2); w_set(f, 3); w_end(f);
  w_get(f, 2); w_i32(f, S5_COMBINE); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 3); w_set(f, 3); w_end(f);
  w_get(f, 3); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_load8u(f, 3); w_get(f, 3); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Take field 0 */
  w_i32(f, 4); w_set(f, 4);
  w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 6); w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 5);
  w_get(f, 4); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Take field 1 if cnt >= 2 */
  w_get(f, 3); w_i32(f, 2); w_op(f, W_OP_I32_GE_U);
  w_if(f, W_VOID);
    w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 8);
    w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_get(f, 8); w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 7);
    w_get(f, 4); w_get(f, 8); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_end(f);
  /* Take field 2 if cnt == 3 */
  w_get(f, 3); w_i32(f, 3); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 10);
    w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
    w_get(f, 10); w_get(f, 1); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 9);
    w_get(f, 4); w_get(f, 10); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_end(f);
  /* Exact length (no trailing bytes) */
  w_get(f, 4); w_get(f, 1); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  /* Decode per command */
  w_i32(f, P_CMD); w_get(f, 2); w_call(f, b->fn_store_be32);
  w_get(f, 2); w_i32(f, S5_READ); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 6); w_i32(f, 92); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 5); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
    w_get(f, 5); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    ld32(f, b, 5, 84); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, P_REQ); w_get(f, 5); w_i32(f, 84); w_call(f, b->fn_copy);
    w_i32(f, P_REQ + 124); w_get(f, 5); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, 8); w_call(f, b->fn_copy);
  w_else(f);
    w_get(f, 2); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID);
      w_get(f, 6); w_i32(f, S5_REQUEST_BYTES); w_op(f, W_OP_I32_NE);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_i32(f, P_REQ); w_get(f, 5); w_i32(f, S5_REQUEST_BYTES); w_call(f, b->fn_copy);
      w_i32(f, P_REQ); w_call(f, p->fn_req_shape); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_end(f);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_SHARE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_get(f, 8); w_i32(f, P_SHARE); w_call(f, p->fn_read_share); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_COMBINE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_get(f, 8); w_i32(f, P_CERT); w_call(f, p->fn_parse_cert); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 9); w_get(f, 10); w_i32(f, P_BATCH); w_call(f, st->fn_read_batch); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_get(f, 8); w_i32(f, P_VIEW_GIV); w_call(f, p->fn_read_view); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 9); w_set(f, 11); w_get(f, 10); w_set(f, 12);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 5); w_get(f, 6); w_i32(f, P_VIEW_GIV); w_call(f, p->fn_read_view); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 7); w_set(f, 11); w_get(f, 8); w_set(f, 12);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_set(f, 11); w_get(f, 8); w_set(f, 12);
  w_end(f);
  w_get(f, 2); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_EQ);
  w_get(f, 2); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 2); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID);
    w_get(f, 12); w_i32(f, 32); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 11); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, P_CMD + 4); w_get(f, 11); w_i32(f, 32); w_call(f, b->fn_copy);
  w_end(f);
  w_i32(f, 1);
}

/* Parse synthetic test witness from M_WIT into M_PRIV (zeroed by fn_wipe_private). */
static void emit_parse_wit(WFunc *f, const WBase *b, const WProto *p) {
  /* param: 0=wit_len -> i32 (1=ok/empty, 0=malformed)
     locals: 1=tag, 2=k, 3=off, 4=clen, 5=cnt, 6=i, 7=slen, 8=plen */
  w_i32(f, W_FLAGS); w_i32(f, 16); w_call(f, b->fn_zero);
  w_get(f, 0); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 1); w_ret(f); w_end(f);
  w_i32(f, M_WIT); w_load8u(f, 0); w_set(f, 1);
  /* Tag 1: opening (65B) */
  w_get(f, 1); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 65); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_OPEN); w_i32(f, M_WIT + 1); w_i32(f, 64); w_call(f, b->fn_copy);
    w_i32(f, W_FLAGS + 0); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  /* Tag 2: key witness (33B) */
  w_get(f, 1); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 33); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_KEY); w_i32(f, M_WIT + 1); w_i32(f, 32); w_call(f, b->fn_copy);
    w_i32(f, W_FLAGS + 4); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  /* Tag 3: keys (2 + 32*k) */
  w_get(f, 1); w_i32(f, 3); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 2); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_load8u(f, 1); w_set(f, 2);
    w_get(f, 2); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
    w_get(f, 0); w_i32(f, 2); w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_KEYS); w_get(f, 2); w_call(f, b->fn_store_be32);
    w_i32(f, W_KEYS + 4); w_i32(f, M_WIT + 2); w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_call(f, b->fn_copy);
    w_i32(f, W_FLAGS + 8); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  /* Tag 4: local S5Private */
  w_get(f, 1); w_i32(f, 4); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 1 + 204 + 64 + 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_PRIV_REQ); w_i32(f, M_WIT + 1); w_i32(f, 204); w_call(f, b->fn_copy);
    w_i32(f, W_PRIV_REQ); w_call(f, p->fn_req_shape); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_OPEN); w_i32(f, M_WIT + 205); w_i32(f, 64); w_call(f, b->fn_copy);
    w_i32(f, M_WIT + 269); w_call(f, b->fn_load_be32); w_set(f, 4);
    w_i32(f, 273); w_set(f, 3);
    w_get(f, 4); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_get(f, 4); w_i32(f, W_PRIV_CERT);
    w_call(f, p->fn_parse_cert); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 3); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    /* Batch count + shares */
    w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 5);
    w_get(f, 5); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_PRIV_BATCH); w_get(f, 5); w_call(f, b->fn_store_be32);
    w_get(f, 3); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_i32(f, 0); w_set(f, 6);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 7);
      w_get(f, 3); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
      w_get(f, 7); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_get(f, 7);
      w_i32(f, W_PRIV_BATCH + 4); w_get(f, 6); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
      w_call(f, p->fn_read_share); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 3); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_set(f, 3);
      w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 6);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    /* Keys k(1) + 32*k + path_len(4) + path */
    w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 1); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_load8u(f, 0); w_set(f, 2);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_get(f, 2); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB);
    w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_KEYS); w_get(f, 2); w_call(f, b->fn_store_be32);
    w_i32(f, W_KEYS + 4); w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD);
    w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_call(f, b->fn_copy);
    w_get(f, 3); w_get(f, 2); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 8);
    w_get(f, 3); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
    w_get(f, 8); w_i32(f, S4_PATH_CAP); w_op(f, W_OP_I32_GT_U);
    w_get(f, 3); w_get(f, 8); w_op(f, W_OP_I32_ADD); w_get(f, 0); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, W_PRIV_PATH); w_get(f, 8); w_call(f, b->fn_store_be32);
    w_get(f, 8);
    w_if(f, W_VOID);
      w_i32(f, W_PRIV_PATH + 4); w_i32(f, M_WIT); w_get(f, 3); w_op(f, W_OP_I32_ADD);
      w_get(f, 8); w_call(f, b->fn_copy);
    w_end(f);
    w_i32(f, W_FLAGS + 12); w_i32(f, 1); w_store32(f, 0);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  w_i32(f, 0);
}

static void emit_finish(WFunc *f, const WBase *b, const WState *st) {
  /* params: 0=rep_out, 1=aft_led, 2=src_led, 3=pos, 4=changed -> i32 (S5_OK or S5_BAD_PROOF)
     locals: 5=wr, 6=s, 7=cpos */
  w_get(f, 0); w_i32(f, 128); w_call(f, b->fn_zero);
  w_get(f, 1); w_get(f, 2); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID);
    w_get(f, 1); w_get(f, 2); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_copy);
  w_end(f);
  st32(f, b, 0, 4, 3);
  w_get(f, 4);
  w_if(f, W_VOID);
    w_get(f, 3); w_op(f, W_OP_I32_EQZ);
    w_get(f, 3); ld32(f, b, 1, 124); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_get(f, 1); w_call(f, st->fn_ledger_rebuild); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, S5_HEADER_WRITE); w_i32(f, 1); w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
    w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR); w_set(f, 5);
    w_get(f, 1); w_i32(f, 200); w_op(f, W_OP_I32_ADD);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL);
    w_op(f, W_OP_I32_ADD); w_set(f, 6);
    ld32(f, b, 6, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      ld32(f, b, 6, 88); w_set(f, 7);
      w_get(f, 5); w_i32(f, 1); w_i32(f, S5_SLOTS); w_get(f, 7); w_op(f, W_OP_I32_ADD);
      w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR); w_set(f, 5);
      w_get(f, 0); w_i32(f, 12); w_op(f, W_OP_I32_ADD); w_i32(f, 1); w_call(f, b->fn_store_be32);
      /* Event: issuer(4), id(4), t(4), mask(4), root(32), commitment(32), record(32) */
      w_get(f, 0); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, 8); w_call(f, b->fn_copy);
      w_get(f, 0); w_i32(f, 24); w_op(f, W_OP_I32_ADD); w_get(f, 1); w_i32(f, 120); w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_call(f, b->fn_copy);
      w_get(f, 0); w_i32(f, 28); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, 4); w_call(f, b->fn_copy);
      w_get(f, 0); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_get(f, 1); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
      w_get(f, 0); w_i32(f, 64); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
      w_get(f, 0); w_i32(f, 96); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
    w_end(f);
    st32(f, b, 0, 8, 5);
  w_end(f);
  w_i32(f, S5_OK);
}

/* Exact s5_transition matching src/protocol/transition.c line for line. */
static void emit_transition(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=pol, 1=bef_led, 2=caller, 3=height, 4=has_exp, 5=has_cmd, 6=rep_out, 7=aft_led -> i32 (S5Code)
     locals: 8=op, 9=pos, 10=s, 11=code, 12=i, 13=j, 14=mask, 15=tmp */
  /* Wrap candidate logic in block; on any refusal (code != S5_OK), reset rep_out and copy bef_led -> aft_led! */
  w_i32(f, S5_BAD_INPUT); w_set(f, 11);
  w_block(f, W_VOID); /* br 0 jumps to refusal/finalize */
    w_get(f, 5); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_i32(f, P_CMD); w_call(f, b->fn_load_be32); w_set(f, 8);
    w_get(f, 8); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_LT_U);
    w_get(f, 8); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
    w_br_if(f, 0);
    /* PRESENT / VERIFY branch */
    w_get(f, 8); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ);
    w_get(f, 8); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID);
      w_i32(f, P_VIEW_GIV); w_call(f, p->fn_view_valid); w_op(f, W_OP_I32_EQZ);
      w_i32(f, P_CMD + 4); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
      w_br_if(f, 1);
      w_get(f, 8); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_i32(f, P_REQ); w_call(f, p->fn_req_shape); w_op(f, W_OP_I32_EQZ); w_br_if(f, 2);
      w_end(f);
      w_i32(f, S5_WRONG_REQUEST); w_set(f, 11);
      w_get(f, 4); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_VIEW_EXP); w_i32(f, P_VIEW_GIV); w_call(f, p->fn_same_view); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_VIEW_GIV); w_get(f, 1); w_call(f, p->fn_same_site); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_VIEW_GIV + 52); w_get(f, 1); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
      w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_get(f, 8); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_get(f, 0); w_get(f, 1); w_call(f, st->fn_ledger_valid); w_op(f, W_OP_I32_EQZ); w_br_if(f, 2);
        w_get(f, 0); w_i32(f, P_VIEW_EXP); w_i32(f, P_VIEW_GIV); w_i32(f, P_CMD + 4);
        w_i32(f, W_FLAGS + 12); w_load32(f, 0);
        w_call(f, p->fn_presentation); w_set(f, 11);
        w_get(f, 11);
        w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_set(f, 11); w_br(f, 3); w_end(f);
        w_get(f, 6); w_get(f, 7); w_get(f, 1); w_i32(f, 0); w_i32(f, 0);
        w_call(f, st->fn_finish); w_set(f, 11);
        w_br(f, 2);
      w_end(f);
    w_end(f);
    /* Non-VERIFY path */
    w_i32(f, S5_BAD_INPUT); w_set(f, 11);
    w_i32(f, P_REQ); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ);
    w_i32(f, P_REQ + 52); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_br_if(f, 0);
    w_get(f, 8); w_i32(f, S5_READ); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID);
      w_i32(f, P_REQ); w_call(f, p->fn_req_shape); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_end(f);
    w_get(f, 8); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, P_CMD + 4); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_end(f);
    w_i32(f, S5_WRONG_REQUEST); w_set(f, 11);
    w_get(f, 0); w_get(f, 1); w_call(f, st->fn_ledger_valid); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_i32(f, P_REQ); w_get(f, 1); w_call(f, p->fn_same_site); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_i32(f, P_REQ + 52); w_get(f, 1); w_i32(f, 52); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
    w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_get(f, 8); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID);
      w_get(f, 0); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32);
      w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_end(f);
    w_get(f, 1); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32);
    w_i32(f, P_REQ + 128); w_call(f, b->fn_load_be32);
    w_call(f, st->fn_lookup); w_set(f, 9);
    w_get(f, 8); w_i32(f, S5_READ); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 6); w_get(f, 7); w_get(f, 1); w_get(f, 9); w_i32(f, 0);
      w_call(f, st->fn_finish); w_set(f, 11);
      w_br(f, 1);
    w_end(f);
    /* Copy before -> aft_led (working copy) */
    w_get(f, 7); w_get(f, 1); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_copy);
    w_get(f, 9);
    w_if(f, W_I32);
      w_get(f, 7); w_i32(f, 200); w_op(f, W_OP_I32_ADD);
      w_get(f, 9); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL);
      w_op(f, W_OP_I32_ADD);
    w_else(f); w_i32(f, 0); w_end(f);
    w_set(f, 10);
    /* Request valid & matches policy & existing slot binding */
    w_i32(f, P_REQ); w_call(f, p->fn_req_valid); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_i32(f, P_REQ + 116); w_call(f, b->fn_load_be32); ld32(f, b, 0, 12); w_op(f, W_OP_I32_NE); w_br_if(f, 0);
    w_i32(f, P_REQ + 120); w_call(f, b->fn_load_be32); ld32(f, b, 0, 16); w_op(f, W_OP_I32_NE); w_br_if(f, 0);
    w_i32(f, P_REQ + 84); w_get(f, 0); w_i32(f, 20); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
    w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    w_get(f, 10);
    w_if(f, W_VOID);
      w_i32(f, P_REQ + 172); w_get(f, 10); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
      w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
    w_end(f);
    /* S5_PRESENT */
    w_get(f, 8); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, S5_CLOSED); w_set(f, 11);
      w_get(f, 10);
      w_if(f, W_VOID);
        ld32(f, b, 10, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_NE); w_br_if(f, 2);
      w_else(f);
        ld32(f, b, 1, 32); w_i32(f, 0); w_op(f, W_OP_I32_NE); w_br_if(f, 2);
      w_end(f);
      w_i32(f, S5_BAD_PROOF); w_set(f, 11);
      w_i32(f, W_FLAGS + 12); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_REQ + 172); w_i32(f, W_PRIV_REQ + 172); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_get(f, 0); w_i32(f, P_VIEW_EXP); w_i32(f, P_VIEW_GIV); w_i32(f, P_CMD + 4); w_i32(f, 1);
      w_call(f, p->fn_presentation); w_set(f, 11);
      w_get(f, 11); w_br_if(f, 1);
      w_get(f, 10);
      w_if(f, W_VOID);
        w_i32(f, S5_BAD_PROOF); w_set(f, 11);
        w_i32(f, W_PRIV_CERT + 176); w_get(f, 10); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
        w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 2);
        ld32(f, b, 1, 32);
        w_if(f, W_VOID);
          w_i32(f, W_PRIV_PATH + 4 + 24); w_call(f, b->fn_load_be32);
          ld32(f, b, 10, 88); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE); w_br_if(f, 3);
        w_end(f);
      w_end(f);
      w_get(f, 6); w_get(f, 7); w_get(f, 1); w_i32(f, 0); w_i32(f, 0);
      w_call(f, st->fn_finish); w_set(f, 11);
      w_br(f, 1);
    w_end(f);
    /* S5_ISSUE */
    w_get(f, 8); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, S5_CLOSED); w_set(f, 11);
      w_get(f, 10);
      w_if(f, W_VOID);
        ld32(f, b, 10, 80); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_NE); w_br_if(f, 2);
      w_end(f);
      w_i32(f, S5_LATE); w_set(f, 11);
      w_get(f, 3); w_i32(f, P_REQ + 132); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_i32(f, S5_DENIED); w_set(f, 11);
      w_get(f, 2); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_NE); w_br_if(f, 1);
      w_get(f, 0); w_get(f, 2); w_call(f, p->fn_allows); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, S5_FULL); w_set(f, 11);
      w_get(f, 10); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID);
        ld32(f, b, 7, 124); ld32(f, b, 7, 44); w_op(f, W_OP_I32_EQ);
        ld32(f, b, 7, 128); ld32(f, b, 7, 132); w_op(f, W_OP_I32_ADD);
        ld32(f, b, 7, 48); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
        w_br_if(f, 2);
      w_end(f);
      /* Check opening + issue_digest == claim */
      w_i32(f, S5_BAD_PROOF); w_set(f, 11);
      w_i32(f, W_FLAGS + 0); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, W_OPEN); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      sf_c(f, P_HASH_F2, 0, W_OPEN,      32);
      sf_c(f, P_HASH_F2, 1, W_OPEN + 32, 32);
      w_i32(f, H_COMMIT); w_i32(f, 2); w_i32(f, P_HASH_F2); w_i32(f, P_TEMP_D);
      w_call(f, b->fn_framed);
      w_i32(f, P_TEMP_D); w_i32(f, P_REQ + 140); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_REQ); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
      w_i32(f, P_ISSUE); w_i32(f, P_CMD + 4); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 1);
      /* Retry if already open */
      w_get(f, 10);
      w_if(f, W_VOID);
        w_get(f, 6); w_get(f, 7); w_get(f, 1); w_get(f, 9); w_i32(f, 0);
        w_call(f, st->fn_finish); w_set(f, 11);
        w_br(f, 2);
      w_end(f);
      /* Allocate new open slot */
      ld32(f, b, 7, 124); w_set(f, 12); /* old used */
      slot_addr(f, 7, 12); w_set(f, 10);
      w_get(f, 12); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 9);
      st32(f, b, 7, 124, 9);
      ld32(f, b, 7, 128); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 15);
      st32(f, b, 7, 128, 15);
      w_get(f, 10); w_i32(f, P_REQ + 124); w_i32(f, 80); w_call(f, b->fn_copy); /* terms + binding */
      w_i32(f, S5_OPEN); w_set(f, 15);
      st32(f, b, 10, 80, 15);
      w_get(f, 6); w_get(f, 7); w_get(f, 7); w_get(f, 9); w_i32(f, 1);
      w_call(f, st->fn_finish); w_set(f, 11);
      w_br(f, 1);
    w_end(f);
    /* collect: EXPIRE / ABORT / SHARE / COMBINE */
    w_i32(f, S5_CLOSED); w_set(f, 11);
    w_get(f, 10); w_op(f, W_OP_I32_EQZ); w_br_if(f, 0);
    ld32(f, b, 10, 80); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_NE); w_br_if(f, 0);
    w_get(f, 8); w_i32(f, S5_EXPIRE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, S5_EARLY); w_set(f, 11);
      w_get(f, 3); ld32(f, b, 10, 8); w_op(f, W_OP_I32_LT_U); w_br_if(f, 1);
      w_i32(f, S5_EXPIRED); w_set(f, 15); st32(f, b, 10, 80, 15);
      ld32(f, b, 7, 128); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_set(f, 15); st32(f, b, 7, 128, 15);
    w_else(f);
      w_i32(f, S5_LATE); w_set(f, 11);
      w_get(f, 3); ld32(f, b, 10, 8); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_get(f, 8); w_i32(f, S5_ABORT); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_i32(f, S5_DENIED); w_set(f, 11);
        w_get(f, 2); ld32(f, b, 10, 12); w_op(f, W_OP_I32_NE); w_br_if(f, 2);
        w_i32(f, S5_ABORTED); w_set(f, 15); st32(f, b, 10, 80, 15);
        ld32(f, b, 7, 128); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_set(f, 15); st32(f, b, 7, 128, 15);
      w_else(f);
        w_get(f, 8); w_i32(f, S5_SHARE); w_op(f, W_OP_I32_EQ);
        w_if(f, W_VOID);
          w_i32(f, S5_NOT_MEMBER); w_set(f, 11);
          w_i32(f, P_SHARE); w_call(f, b->fn_load_be32); w_set(f, 12);
          w_get(f, 12); ld32(f, b, 7, 116); w_op(f, W_OP_I32_GE_U); w_br_if(f, 3);
          w_i32(f, P_SHARE + 72); w_get(f, 0); w_i32(f, 84); w_op(f, W_OP_I32_ADD);
          w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
          w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 3);
          w_i32(f, S5_DUPLICATE); w_set(f, 11);
          ld32(f, b, 10, 84); w_set(f, 14);
          w_get(f, 14); w_i32(f, 1); w_get(f, 12); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND); w_br_if(f, 3);
          w_i32(f, S5_BAD_PROOF); w_set(f, 11);
          w_i32(f, W_FLAGS + 4); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_br_if(f, 3);
          w_i32(f, P_REQ); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ); w_br_if(f, 3);
          w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
          w_get(f, 0); w_i32(f, P_REQ); w_i32(f, P_ISSUE); w_i32(f, P_SHARE);
          w_i32(f, W_KEY); w_i32(f, 0); w_i32(f, 0);
          w_get(f, 10); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
          w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
          w_call(f, p->fn_check_partial); w_op(f, W_OP_I32_EQZ); w_br_if(f, 3);
          w_get(f, 14); w_i32(f, 1); w_get(f, 12); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR); w_set(f, 14);
          st32(f, b, 10, 84, 14);
        w_else(f);
          w_get(f, 8); w_i32(f, S5_COMBINE); w_op(f, W_OP_I32_EQ);
          w_if(f, W_VOID);
            w_i32(f, S5_MISSING); w_set(f, 11);
            ld32(f, b, 10, 84); w_set(f, 14);
            w_get(f, 14); w_call(f, p->fn_popcount); ld32(f, b, 7, 120); w_op(f, W_OP_I32_LT_U); w_br_if(f, 4);
            w_i32(f, S5_BAD_PROOF); w_set(f, 11);
            w_i32(f, W_FLAGS + 8); w_load32(f, 0); w_op(f, W_OP_I32_EQZ); w_br_if(f, 4);
            w_i32(f, P_CERT + 12); w_call(f, b->fn_load_be32); w_get(f, 14); w_op(f, W_OP_I32_NE); w_br_if(f, 4);
            w_get(f, 0); w_get(f, 7); w_i32(f, P_REQ); w_i32(f, P_CERT); w_i32(f, P_BATCH);
            w_i32(f, W_KEYS); w_i32(f, 0);
            w_call(f, p->fn_verify_cert); w_op(f, W_OP_I32_EQZ); w_br_if(f, 4);
            /* Verify each stored receipt in slot matches cert.receipts[j] */
            w_i32(f, 0); w_set(f, 12);
            w_i32(f, 0); w_set(f, 13);
            w_block(f, W_VOID);
            w_loop(f, W_VOID);
              w_get(f, 12); ld32(f, b, 7, 116); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
              w_get(f, 14); w_i32(f, 1); w_get(f, 12); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND);
              w_if(f, W_VOID);
                w_get(f, 10); w_i32(f, 124); w_op(f, W_OP_I32_ADD);
                w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
                w_i32(f, P_CERT + 208); w_get(f, 13); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
                w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_br_if(f, 7);
                w_get(f, 13); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 13);
              w_end(f);
              w_get(f, 12); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 12);
              w_br(f, 0);
            w_end(f);
            w_end(f);
            ld32(f, b, 7, 132); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 15);
            st32(f, b, 7, 132, 15);
            st32(f, b, 10, 88, 15);
            ld32(f, b, 7, 128); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_set(f, 15);
            st32(f, b, 7, 128, 15);
            w_i32(f, S5_DONE); w_set(f, 15); st32(f, b, 10, 80, 15);
            w_get(f, 10); w_i32(f, 92); w_op(f, W_OP_I32_ADD);
            w_i32(f, P_CERT + 176); w_i32(f, 32); w_call(f, b->fn_copy);
          w_else(f);
            w_i32(f, S5_BAD_INPUT); w_set(f, 11); w_br(f, 4);
          w_end(f);
        w_end(f);
      w_end(f);
    w_end(f);
    w_get(f, 6); w_get(f, 7); w_get(f, 7); w_get(f, 9); w_i32(f, 1);
    w_call(f, st->fn_finish); w_set(f, 11);
  w_end(f);
  /* Refusal invariant: restore exact before ledger, zero sel/wr/ev/event! */
  w_get(f, 11);
  w_if(f, W_VOID);
    w_get(f, 6); w_i32(f, 128); w_call(f, b->fn_zero);
    st32(f, b, 6, 0, 11);
    w_get(f, 7); w_get(f, 1); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_copy);
  w_end(f);
  w_get(f, 11);
}

/* Exact s5_pack_answer (excludes S5_PRESENT and S5_BAD_OPENING). */
static void emit_pack_answer(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=op, 1=rep, 2=led, 3=out, 4=cap -> i32 (len or 0)
     locals: 5=code, 6=sel, 7=wr, 8=ev, 9=n, 10=s, 11=plen, 12=mask, 13=mlen */
  ld32(f, b, 1, 0);  w_set(f, 5);
  ld32(f, b, 1, 4);  w_set(f, 6);
  ld32(f, b, 1, 8);  w_set(f, 7);
  ld32(f, b, 1, 12); w_set(f, 8);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, S5_PRESENT); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, S5_STALE_STATE); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, S5_BAD_OPENING); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_LT_U);
  w_get(f, 0); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 5); w_i32(f, S5_BAD_INPUT); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_AND);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 5);
  w_if(f, W_VOID);
    w_get(f, 6); w_get(f, 7); w_op(f, W_OP_I32_OR); w_get(f, 8); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 3); w_get(f, 5); w_store8(f, 0);
    w_i32(f, 1); w_ret(f);
  w_end(f);
  /* Ok payload staged into P_PACK_A (max 4 + S5_LEDGER_MAX) */
  w_get(f, 2); w_call(f, st->fn_ledger_shape); w_op(f, W_OP_I32_EQZ);
  w_get(f, 6); ld32(f, b, 2, 124); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 11);
  w_get(f, 0); w_i32(f, S5_READ); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 7); w_get(f, 8); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_i32(f, P_PACK_A); w_get(f, 6); w_call(f, b->fn_store_be32);
    w_get(f, 2); w_i32(f, P_PACK_A + 4); w_i32(f, S5_LEDGER_MAX);
    w_call(f, st->fn_pack_ledger); w_set(f, 11);
    w_get(f, 11); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
    w_get(f, 11); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 11);
  w_else(f);
    w_get(f, 0); w_i32(f, S5_VERIFY); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_get(f, 6); w_get(f, 7); w_op(f, W_OP_I32_OR); w_get(f, 8); w_op(f, W_OP_I32_OR);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_i32(f, P_PACK_A); w_i32(f, 1); w_store8(f, 0);
      w_i32(f, 1); w_set(f, 11);
    w_else(f);
      w_get(f, 6); w_op(f, W_OP_I32_EQZ);
      w_get(f, 8); w_get(f, 0); w_i32(f, S5_COMBINE); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
      w_get(f, 0); w_i32(f, S5_ISSUE); w_op(f, W_OP_I32_NE); w_get(f, 7); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_AND); w_op(f, W_OP_I32_OR);
      w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
      w_get(f, 2); w_i32(f, 200); w_op(f, W_OP_I32_ADD);
      w_get(f, 6); w_i32(f, 1); w_op(f, W_OP_I32_SUB); w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL);
      w_op(f, W_OP_I32_ADD); w_set(f, 10);
      ld32(f, b, 2, 116); w_set(f, 9);
      ld32(f, b, 10, 84); w_set(f, 12);
      w_get(f, 9); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
      w_if(f, W_I32); w_i32(f, 2); w_else(f); w_i32(f, 1); w_end(f);
      w_set(f, 13);
      w_get(f, 0); w_i32(f, S5_COMBINE); w_op(f, W_OP_I32_EQ);
      w_if(f, W_VOID);
        w_get(f, 2); w_get(f, 10); w_i32(f, P_CERT2); w_call(f, st->fn_saved_cert); w_op(f, W_OP_I32_EQZ);
        w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
        w_i32(f, P_CERT2); w_i32(f, P_PACK_A); w_i32(f, S5_CERT_MAX);
        w_call(f, p->fn_pack_cert); w_set(f, 11);
      w_else(f);
        w_get(f, 0); w_i32(f, S5_ABORT); w_op(f, W_OP_I32_EQ);
        w_get(f, 0); w_i32(f, S5_EXPIRE); w_op(f, W_OP_I32_EQ); w_op(f, W_OP_I32_OR);
        w_if(f, W_VOID);
          ld32(f, b, 10, 80);
          w_get(f, 0); w_i32(f, S5_ABORT); w_op(f, W_OP_I32_EQ);
          w_if(f, W_I32); w_i32(f, S5_ABORTED); w_else(f); w_i32(f, S5_EXPIRED); w_end(f);
          w_op(f, W_OP_I32_NE);
          w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
          w_i32(f, P_PACK_A); ld32(f, b, 10, 80); w_store8(f, 0);
          w_i32(f, 1); w_set(f, 11);
        w_else(f);
          ld32(f, b, 10, 80); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_NE);
          w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
          w_get(f, 0); w_i32(f, S5_SHARE); w_op(f, W_OP_I32_EQ);
          w_if(f, W_VOID);
            w_i32(f, P_PACK_A); w_get(f, 12); w_store8(f, 0);
            w_get(f, 13); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
            w_if(f, W_VOID); w_i32(f, P_PACK_A + 1); w_get(f, 12); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0); w_end(f);
            w_get(f, 13); w_set(f, 11);
          w_else(f);
            /* ISSUE: issuer(4), id(4), binding(32), mask(mlen) */
            w_i32(f, P_PACK_A); w_get(f, 10); w_i32(f, 8); w_call(f, b->fn_copy);
            w_i32(f, P_PACK_A + 8); w_get(f, 10); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
            w_i32(f, P_PACK_A + 40); w_get(f, 12); w_store8(f, 0);
            w_get(f, 13); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
            w_if(f, W_VOID); w_i32(f, P_PACK_A + 41); w_get(f, 12); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0); w_end(f);
            w_i32(f, 40); w_get(f, 13); w_op(f, W_OP_I32_ADD); w_set(f, 11);
          w_end(f);
        w_end(f);
      w_end(f);
    w_end(f);
  w_end(f);
  w_get(f, 11); w_op(f, W_OP_I32_EQZ);
  w_get(f, 11); w_i32(f, 9); w_op(f, W_OP_I32_ADD); w_get(f, 4); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_i32(f, 0); w_store8(f, 0);
  w_get(f, 3); w_i32(f, S4_VERSION); w_store8(f, 1);
  w_get(f, 3); w_i32(f, S4_SUITE); w_store8(f, 2);
  w_get(f, 3); w_get(f, 0); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_store8(f, 3);
  w_get(f, 3); w_i32(f, 1); w_store8(f, 4);
  st32(f, b, 3, 5, 11);
  w_get(f, 3); w_i32(f, 9); w_op(f, W_OP_I32_ADD); w_i32(f, P_PACK_A); w_get(f, 11); w_call(f, b->fn_copy);
  w_i32(f, 9); w_get(f, 11); w_op(f, W_OP_I32_ADD);
}

static void emit_event_digest(WFunc *f, const WBase *b) {
  /* params: 0=n, 1=ev_ptr(112B), 2=out -> i32; locals: 3=mask, 4=mlen */
  ld32(f, b, 1, 12); w_set(f, 3);
  w_get(f, 0); w_op(f, W_OP_I32_EQZ);
  w_get(f, 0); w_i32(f, S4_LEAVES); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_get(f, 3); w_get(f, 0); w_op(f, W_OP_I32_SHR_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, P_HASH_F2 + 256); w_get(f, 3); w_store8(f, 0);
  w_get(f, 0); w_i32(f, 8); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_I32);
    w_i32(f, P_HASH_F2 + 257); w_get(f, 3); w_i32(f, 8); w_op(f, W_OP_I32_SHR_U); w_store8(f, 0);
    w_i32(f, 2);
  w_else(f); w_i32(f, 1); w_end(f);
  w_set(f, 4);
  sf_l(f, P_HASH_F2, 0, 1, 0,  4);
  sf_l(f, P_HASH_F2, 1, 1, 4,  4);
  sf_l(f, P_HASH_F2, 2, 1, 16, 32);
  sf_l(f, P_HASH_F2, 3, 1, 8,  4);
  w_i32(f, P_HASH_F2 + 32); w_i32(f, P_HASH_F2 + 256); w_store32(f, 0);
  w_i32(f, P_HASH_F2 + 36); w_get(f, 4); w_store32(f, 0);
  sf_l(f, P_HASH_F2, 5, 1, 48, 32);
  sf_l(f, P_HASH_F2, 6, 1, 80, 32);
  w_i32(f, H_EVENT); w_i32(f, 7); w_i32(f, P_HASH_F2); w_get(f, 2);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_proposal(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=prior, 1=caller, 2=height, 3=wire_ptr, 4=wire_len, 5=rep, 6=led, 7=prop_out(96B) -> i32
     locals: 8=op, 9=sel, 10=wr, 11=ev */
  ld32(f, b, 5, 0);  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  ld32(f, b, 5, 4);  w_set(f, 9);
  ld32(f, b, 5, 8);  w_set(f, 10);
  ld32(f, b, 5, 12); w_set(f, 11);
  w_get(f, 10); w_op(f, W_OP_I32_EQZ);
  w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 3); w_get(f, 4); w_call(f, st->fn_read_cmd); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, P_CMD); w_call(f, b->fn_load_be32); w_set(f, 8);
  w_get(f, 8); w_i32(f, S5_EXPIRE); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 6); w_call(f, st->fn_ledger_shape); w_op(f, W_OP_I32_EQZ);
  w_get(f, 9); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 9); ld32(f, b, 6, 124); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 6); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_get(f, 4); w_i32(f, S5_CALL_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 7); w_get(f, 0); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 3); w_get(f, 4); w_get(f, 7); w_i32(f, 32); w_op(f, W_OP_I32_ADD);
  w_call(f, b->fn_call_digest); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, P_TEMP_D); w_i32(f, 32); w_call(f, b->fn_zero);
  w_get(f, 11);
  w_if(f, W_VOID);
    ld32(f, b, 6, 116); w_get(f, 5); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_i32(f, P_TEMP_D);
    w_call(f, st->fn_event_digest); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_end(f);
  /* H_PROPOSE(13): instance, policy, prior, op, caller, height, call, after.digest,
                    code, selected, writes, events, event_digest */
  w_i32(f, P_HASH_F2 + 256); w_get(f, 8); w_call(f, b->fn_store_be32);
  w_i32(f, P_HASH_F2 + 260); w_get(f, 1); w_call(f, b->fn_store_be32);
  w_i32(f, P_HASH_F2 + 264); w_get(f, 2); w_call(f, b->fn_store_be32);
  sf_c(f, P_HASH_F2, 0,  P_INST, 32);
  sf_l(f, P_HASH_F2, 1,  6, 52,  32);
  sf_l(f, P_HASH_F2, 2,  0, 0,   32);
  sf_c(f, P_HASH_F2, 3,  P_HASH_F2 + 256, 4);
  sf_c(f, P_HASH_F2, 4,  P_HASH_F2 + 260, 4);
  sf_c(f, P_HASH_F2, 5,  P_HASH_F2 + 264, 4);
  sf_l(f, P_HASH_F2, 6,  7, 32,  32);
  sf_l(f, P_HASH_F2, 7,  6, 168, 32);
  sf_l(f, P_HASH_F2, 8,  5, 0,   4);
  sf_l(f, P_HASH_F2, 9,  5, 4,   4);
  sf_l(f, P_HASH_F2, 10, 5, 8,   4);
  sf_l(f, P_HASH_F2, 11, 5, 12,  4);
  sf_c(f, P_HASH_F2, 12, P_TEMP_D, 32);
  w_i32(f, H_PROPOSE); w_i32(f, 13); w_i32(f, P_HASH_F2);
  w_get(f, 7); w_i32(f, 64); w_op(f, W_OP_I32_ADD);
  w_call(f, b->fn_framed);
  w_i32(f, 1);
}

static void emit_same_reply(WFunc *f, const WBase *b, const WState *st) {
  /* params: 0=rep_a, 1=led_a, 2=rep_b, 3=led_b -> i32; locals: 4=na, 5=nb */
  w_get(f, 0); w_get(f, 2); w_i32(f, 128); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_get(f, 1); w_i32(f, P_PACK_A); w_i32(f, S5_LEDGER_MAX); w_call(f, st->fn_pack_ledger); w_set(f, 4);
  w_get(f, 3); w_i32(f, P_PACK_B); w_i32(f, S5_LEDGER_MAX); w_call(f, st->fn_pack_ledger); w_set(f, 5);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_get(f, 4); w_get(f, 5); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, 0); w_ret(f); w_end(f);
  w_i32(f, P_PACK_A); w_i32(f, P_PACK_B); w_get(f, 4); w_call(f, b->fn_eq);
}

static void emit_compute_actual(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=bef_led, 1=aft_led, 2=wire_ptr, 3=wire_len, 4=caller, 5=height,
             6=rep, 7=prop_ok, 8=ans_ptr, 9=ans_len, 10=act_out -> void */
  /* Compute instance -> P_INST, call -> P_TEMP_D+32, ev -> P_TEMP_D+64, rep -> P_TEMP_D+96 */
  w_get(f, 0); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_ret(f); w_end(f);
  w_get(f, 2); w_get(f, 3); w_i32(f, P_TEMP_D + 32); w_call(f, b->fn_call_digest); w_drop(f);
  w_i32(f, P_TEMP_D + 64); w_i32(f, 32); w_call(f, b->fn_zero);
  ld32(f, b, 6, 12);
  w_if(f, W_VOID);
    ld32(f, b, 1, 116); w_get(f, 6); w_i32(f, 16); w_op(f, W_OP_I32_ADD); w_i32(f, P_TEMP_D + 64);
    w_call(f, st->fn_event_digest); w_drop(f);
  w_end(f);
  w_get(f, 8); w_get(f, 9); w_i32(f, P_TEMP_D + 96); w_call(f, b->fn_call_digest); w_drop(f);
  w_i32(f, P_INST);
  w_get(f, 0); w_i32(f, 52); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_TEMP_D + 32);
  w_get(f, 4); w_get(f, 5);
  w_get(f, 0); w_i32(f, 168); w_op(f, W_OP_I32_ADD);
  w_get(f, 1); w_i32(f, 168); w_op(f, W_OP_I32_ADD);
  ld32(f, b, 6, 0); ld32(f, b, 6, 8); ld32(f, b, 6, 12);
  w_i32(f, 0); w_get(f, 7);
  w_i32(f, P_TEMP_D + 64); w_i32(f, P_TEMP_D + 96);
  w_get(f, 10);
  w_call(f, b->fn_actual_digest);
}

/* Volatile RAM fresh draw pool matching src/protocol/use.c (never persisted!). */
static void emit_draw_take(WFunc *f, const WBase *b, const WProto *p) {
  /* params: 0=has_req_open(0/1), 1=req_ptr, 2=open_ptr, 3=stream_ptr, 4=stream_len -> i32 (S5Use 0..4)
     locals: 5=cnt, 6=omask, 7=need_blind, 8=i, 9=found */
  w_i32(f, P_DRAWS); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, P_DRAWS + 4); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 5); w_i32(f, S5_DRAWS); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_INCONSISTENT); w_ret(f); w_end(f);
  w_get(f, 5); w_i32(f, S5_DRAWS); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID);
    w_get(f, 6); w_get(f, 5); w_op(f, W_OP_I32_SHR_U);
    w_if(f, W_VOID); w_i32(f, S5_INCONSISTENT); w_ret(f); w_end(f);
  w_end(f);
  /* proof draw = H_DRAW(stream); stream must be 32 bytes */
  w_get(f, 4); w_i32(f, 32); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_NO_SOURCE); w_ret(f); w_end(f);
  w_i32(f, H_DRAW); w_get(f, 3); w_i32(f, 32); w_i32(f, P_DRAW_TMP);
  w_call(f, b->fn_hash1);
  w_i32(f, 0); w_set(f, 7);
  w_get(f, 0);
  w_if(f, W_VOID);
    w_get(f, 1); w_op(f, W_OP_I32_EQZ);
    w_get(f, 2); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_INCONSISTENT); w_ret(f); w_end(f);
    w_get(f, 1); w_call(f, p->fn_req_valid); w_op(f, W_OP_I32_EQZ);
    w_get(f, 2); w_call(f, b->fn_canonical); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_INCONSISTENT); w_ret(f); w_end(f);
    sf_l(f, P_HASH_F2, 0, 2, 0,  32);
    sf_l(f, P_HASH_F2, 1, 2, 32, 32);
    w_i32(f, H_COMMIT); w_i32(f, 2); w_i32(f, P_HASH_F2); w_i32(f, P_DRAW_TMP + 64);
    w_call(f, b->fn_framed);
    w_i32(f, P_DRAW_TMP + 64); w_get(f, 1); w_i32(f, 140); w_op(f, W_OP_I32_ADD);
    w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_INCONSISTENT); w_ret(f); w_end(f);
    w_i32(f, H_DRAW); w_get(f, 2); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_i32(f, 32);
    w_i32(f, P_DRAW_TMP + 32); w_call(f, b->fn_hash1);
    w_i32(f, P_DRAW_TMP + 32); w_i32(f, P_DRAW_TMP); w_i32(f, 32); w_call(f, b->fn_eq);
    w_if(f, W_VOID); w_i32(f, S5_REUSED); w_ret(f); w_end(f);
    /* Search pool for blind */
    w_i32(f, 0); w_set(f, 9);
    w_i32(f, 0); w_set(f, 8);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 8); w_get(f, 5); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_i32(f, P_DRAW_TMP + 32);
      w_i32(f, P_DRAWS + 8); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
      w_i32(f, 32); w_call(f, b->fn_eq);
      w_if(f, W_VOID);
        w_get(f, 6); w_i32(f, 1); w_get(f, 8); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND); w_op(f, W_OP_I32_EQZ);
        w_get(f, 1); w_i32(f, 172); w_op(f, W_OP_I32_ADD);
        w_i32(f, P_DRAWS + 1032); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
        w_if(f, W_VOID); w_i32(f, S5_REUSED); w_ret(f); w_end(f);
        w_i32(f, 1); w_set(f, 9);
        w_br(f, 2);
      w_end(f);
      w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_get(f, 9); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, 1); w_set(f, 7); w_end(f);
  w_end(f);
  /* Search pool for proof */
  w_i32(f, 0); w_set(f, 8);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 8); w_get(f, 5); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, P_DRAW_TMP);
    w_i32(f, P_DRAWS + 8); w_get(f, 8); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, 32); w_call(f, b->fn_eq);
    w_if(f, W_VOID); w_i32(f, S5_REUSED); w_ret(f); w_end(f);
    w_get(f, 8); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 8);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_get(f, 5); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_i32(f, 1); w_op(f, W_OP_I32_ADD);
  w_i32(f, S5_DRAWS); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_NO_ROOM); w_ret(f); w_end(f);
  w_get(f, 7);
  w_if(f, W_VOID);
    w_i32(f, P_DRAWS + 8); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, P_DRAW_TMP + 32); w_i32(f, 32); w_call(f, b->fn_copy);
    w_i32(f, P_DRAWS + 1032); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_get(f, 1); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
    w_get(f, 6); w_i32(f, 1); w_get(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_OR); w_set(f, 6);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
  w_end(f);
  w_i32(f, P_DRAWS + 8); w_get(f, 5); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
  w_i32(f, P_DRAW_TMP); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 5);
  w_i32(f, P_DRAWS); w_get(f, 5); w_call(f, b->fn_store_be32);
  w_i32(f, P_DRAWS + 4); w_get(f, 6); w_call(f, b->fn_store_be32);
  w_i32(f, S5_ATTEMPTED);
}

/* Op 12: T1_OP_START_LEDGER
   M_IN: [pol_len(4), pol, site(52)] -> packed initial Ledger (200B) */
static void emit_op_start(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=plen, 3=off, 4=llen */
  w_get(f, 1); w_get(f, 0); w_i32(f, 4 + 84 + 52); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 2);
  w_get(f, 2); w_get(f, 0); w_i32(f, 4 + 52); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 4); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_i32(f, M_IN + 4); w_get(f, 2); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, 0); w_call(f, p->fn_policy_paths); w_op(f, W_OP_I32_EQZ);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, p->fn_site_valid); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_LED_B); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_zero);
  w_i32(f, P_LED_B + 0);   w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 52); w_call(f, b->fn_copy);
  w_i32(f, P_LED_B + 52);  w_i32(f, P_POL + 52); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_LED_B + 84);  w_i32(f, P_POL + 20); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, P_LED_B + 116); w_i32(f, P_POL + 12); w_i32(f, 8);  w_call(f, b->fn_copy);
  w_i32(f, P_LED_B); w_call(f, st->fn_ledger_rebuild); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_LED_B); w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, S5_LEDGER_MAX);
  w_call(f, st->fn_pack_ledger); w_set(f, 4);
  w_get(f, 4); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, PM_AFT); w_i32(f, P_LED_B + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_PLEN); w_get(f, 4); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Helper emitting common envelope parse for Op 13 / 14 / 15:
   M_IN: [pol_len(4), pol, led_len(4), led, has_exp(1), [exp_view_len(4), exp_view], wire_len(4), wire, ...]
   For simplicity & uniformity:
   - Op 13 (WIRE_STEP): [pol_len(4), pol, led_len(4), led, exp_len(4), exp_view(0|180|216), wire_len(4), wire]
   - Op 14 (PROPOSE):   [pol_len(4), pol, led_len(4), led, wire_len(4), wire]
   - Op 15 (APPLY):     [pol_len(4), pol, led_len(4), led, exp_len(4), exp_view, wire_len(4), wire, plan_len(4), plan] */
static void emit_op_wire(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len, 2=caller, 3=height -> i32
     locals: 4=off, 5=plen, 6=llen, 7=elen, 8=has_exp, 9=wlen, 10=wptr, 11=has_cmd, 12=code, 13=alen, 14=al_len */
  w_i32(f, 0); w_set(f, 4);
  /* Read policy */
  w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, 4); w_set(f, 4);
  w_get(f, 5); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 5); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Read before ledger */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 6); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, P_LED_A);
  w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Read optional expected view */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 7);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 7); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 8);
  w_get(f, 7);
  w_if(f, W_VOID);
    w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 7); w_i32(f, P_VIEW_EXP);
    w_call(f, p->fn_read_view); w_set(f, 8);
    w_get(f, 8); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 4); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_end(f);
  /* Read wire command */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 9);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 9); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 10);
  /* Parse witness + wire command (do not abort if wire/wit invalid: s5_wire returns S5_BAD_INPUT/S5_BAD_PROOF!) */
  w_get(f, 1); w_call(f, st->fn_parse_wit); w_drop(f);
  w_get(f, 10); w_get(f, 9); w_call(f, st->fn_read_cmd); w_set(f, 11);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_get(f, 2); w_get(f, 3); w_get(f, 8); w_get(f, 11);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_transition); w_set(f, 12);
  /* Populate META before/after/sel/wr/ev */
  w_i32(f, PM_BEF); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_AFT); w_i32(f, P_LED_B + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_SEL); w_i32(f, P_REP_A + 4);  w_call(f, b->fn_load_be32); w_store32(f, 0);
  w_i32(f, PM_WR);  w_i32(f, P_REP_A + 8);  w_call(f, b->fn_load_be32); w_store32(f, 0);
  w_i32(f, PM_EV);  w_i32(f, P_REP_A + 12); w_call(f, b->fn_load_be32); w_store32(f, 0);
  /* Pack public answer into P_ANS (0 bytes for Present or BadOpening!) */
  w_i32(f, 0); w_set(f, 13);
  w_get(f, 11);
  w_if(f, W_I32); w_i32(f, P_CMD); w_call(f, b->fn_load_be32); w_else(f); w_i32(f, 0); w_end(f);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B); w_i32(f, P_ANS); w_i32(f, S5_ANSWER_MAX);
  w_call(f, st->fn_pack_answer); w_set(f, 13);
  /* Compute H_ACTUAL */
  w_i32(f, P_LED_A); w_i32(f, P_LED_B); w_get(f, 10); w_get(f, 9); w_get(f, 2); w_get(f, 3);
  w_i32(f, P_REP_A); w_i32(f, 0); w_i32(f, P_ANS); w_get(f, 13); w_i32(f, PM_ACT);
  w_call(f, st->fn_compute_actual);
  /* Output [ans_len(4), ans, after_ledger] */
  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 13); w_call(f, b->fn_store_be32);
  w_get(f, 13);
  w_if(f, W_VOID);
    w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_i32(f, P_ANS); w_get(f, 13); w_call(f, b->fn_copy);
  w_end(f);
  w_i32(f, P_LED_B); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_get(f, 13); w_op(f, W_OP_I32_ADD);
  w_i32(f, S5_LEDGER_MAX); w_call(f, st->fn_pack_ledger); w_set(f, 14);
  w_i32(f, PM_PLEN); w_i32(f, 4); w_get(f, 13); w_op(f, W_OP_I32_ADD); w_get(f, 14); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_get(f, 12);
}

/* Op 14: T1_OP_PROPOSE
   M_IN: [pol_len(4), pol, led_len(4), led, wire_len(4), wire]
   M_OUT[220..]: packed S5Proposal [before(32), call(32), stmt(32), rep(128), after_ledger] */
static void emit_op_propose(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len, 2=caller, 3=height -> i32
     locals: 4=off, 5=plen, 6=llen, 7=wlen, 8=wptr, 9=has_cmd, 10=code, 11=al_len */
  w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, 4); w_set(f, 4);
  w_get(f, 5); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 5); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 6); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, P_LED_A);
  w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 7);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 7); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 8);
  w_get(f, 1); w_call(f, st->fn_parse_wit); w_drop(f);
  w_get(f, 8); w_get(f, 7); w_call(f, st->fn_read_cmd); w_set(f, 9);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_get(f, 2); w_get(f, 3); w_i32(f, 0); w_get(f, 9);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_transition); w_set(f, 10);
  w_i32(f, PM_BEF); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_AFT); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_get(f, 10);
  w_if(f, W_VOID); w_get(f, 10); w_ret(f); w_end(f);
  w_i32(f, P_LED_A + 168); w_get(f, 2); w_get(f, 3); w_get(f, 8); w_get(f, 7);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B); w_i32(f, P_PROP);
  w_call(f, st->fn_proposal); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, P_PROP); w_i32(f, 96); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + T1_REPLY_HDR + 96); w_i32(f, P_REP_A); w_i32(f, 128); w_call(f, b->fn_copy);
  w_i32(f, P_LED_B); w_i32(f, M_OUT + T1_REPLY_HDR + 224); w_i32(f, S5_LEDGER_MAX);
  w_call(f, st->fn_pack_ledger); w_set(f, 11);
  w_get(f, 11); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, PM_PLEN); w_i32(f, 224); w_get(f, 11); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 15: T1_OP_APPLY_PROPOSAL
   M_IN: [pol_len(4), pol, led_len(4), led, exp_len(4), exp_view, wire_len(4), wire, plan_len(4), plan] */
static void emit_op_apply(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len, 2=caller, 3=height -> i32
     locals: 4=off, 5=plen, 6=llen, 7=elen, 8=has_exp, 9=wlen, 10=wptr,
             11=has_cmd, 12=plan_len, 13=has_plan, 14=code, 15=refusal, 16=alen, 17=al_len, 18=prop_ok */
  w_get(f, 0); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_i32(f, 4); w_set(f, 4);
  w_get(f, 5); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 5); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Before ledger */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 6); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, P_LED_A);
  w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 4); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Expected view */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 7);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 7); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 8);
  w_get(f, 7);
  w_if(f, W_VOID);
    w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_get(f, 7); w_i32(f, P_VIEW_EXP);
    w_call(f, p->fn_read_view); w_set(f, 8);
    w_get(f, 8); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 4); w_get(f, 7); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_end(f);
  /* Wire cmd */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 9);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 9); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 10);
  w_get(f, 4); w_get(f, 9); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  /* Optional proposal */
  w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 12);
  w_get(f, 4); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 12); w_get(f, 0); w_get(f, 4); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, 0); w_set(f, 13);
  w_get(f, 12);
  w_if(f, W_VOID);
    w_get(f, 12); w_i32(f, 224 + 200); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, P_PROP); w_i32(f, M_IN); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 96); w_call(f, b->fn_copy);
    w_i32(f, P_REP_B); w_i32(f, M_IN + 96); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_i32(f, 128); w_call(f, b->fn_copy);
    w_i32(f, M_IN + 224); w_get(f, 4); w_op(f, W_OP_I32_ADD);
    w_get(f, 12); w_i32(f, 224); w_op(f, W_OP_I32_SUB); w_i32(f, P_LED_C);
    w_call(f, st->fn_read_ledger); w_set(f, 13);
    w_get(f, 13); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_end(f);
  /* Run candidate transition */
  w_get(f, 1); w_call(f, st->fn_parse_wit); w_drop(f);
  w_get(f, 10); w_get(f, 9); w_call(f, st->fn_read_cmd); w_set(f, 11);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_get(f, 2); w_get(f, 3); w_get(f, 8); w_get(f, 11);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_transition); w_set(f, 14);
  w_i32(f, 0); w_set(f, 18);
  /* If candidate.writes != 0, enforce exact s5_apply proposal gate! */
  w_i32(f, P_REP_A + 8); w_call(f, b->fn_load_be32);
  w_if(f, W_VOID);
    w_i32(f, S5_OK); w_set(f, 15);
    w_get(f, 13);
    w_if(f, W_VOID);
      w_i32(f, P_LED_A + 168); w_i32(f, P_PROP); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID); w_i32(f, S5_STALE_STATE); w_set(f, 15); w_end(f);
    w_end(f);
    w_get(f, 15); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID);
      w_get(f, 13); w_op(f, W_OP_I32_EQZ);
      w_if(f, W_VOID);
        w_i32(f, S5_BAD_PROOF); w_set(f, 15);
      w_else(f);
        w_i32(f, P_LED_A + 168); w_get(f, 2); w_get(f, 3); w_get(f, 10); w_get(f, 9);
        w_i32(f, P_REP_A); w_i32(f, P_LED_B); w_i32(f, P_PROP2);
        w_call(f, st->fn_proposal); w_op(f, W_OP_I32_EQZ);
        w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_set(f, 15);
        w_else(f);
          w_i32(f, P_PROP2 + 32); w_i32(f, P_PROP + 32); w_i32(f, 64); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
          w_i32(f, P_REP_A); w_i32(f, P_LED_B); w_i32(f, P_REP_B); w_i32(f, P_LED_C);
          w_call(f, st->fn_same_reply); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
          w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_set(f, 15); w_end(f);
        w_end(f);
      w_end(f);
    w_end(f);
    w_get(f, 15);
    w_if(f, W_VOID);
      w_i32(f, P_REP_A); w_i32(f, 128); w_call(f, b->fn_zero);
      w_i32(f, P_REP_A); w_get(f, 15); w_call(f, b->fn_store_be32);
      w_i32(f, P_LED_B); w_i32(f, P_LED_A); w_i32(f, W_LEDGER_SZ); w_call(f, b->fn_copy);
      w_get(f, 15); w_set(f, 14);
    w_else(f);
      w_i32(f, 1); w_set(f, 18);
    w_end(f);
  w_end(f);
  w_i32(f, PM_BEF); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_AFT); w_i32(f, P_LED_B + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_SEL); w_i32(f, P_REP_A + 4);  w_call(f, b->fn_load_be32); w_store32(f, 0);
  w_i32(f, PM_WR);  w_i32(f, P_REP_A + 8);  w_call(f, b->fn_load_be32); w_store32(f, 0);
  w_i32(f, PM_EV);  w_i32(f, P_REP_A + 12); w_call(f, b->fn_load_be32); w_store32(f, 0);
  w_get(f, 11);
  w_if(f, W_I32); w_i32(f, P_CMD); w_call(f, b->fn_load_be32); w_else(f); w_i32(f, 0); w_end(f);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B); w_i32(f, P_ANS); w_i32(f, S5_ANSWER_MAX);
  w_call(f, st->fn_pack_answer); w_set(f, 16);
  w_i32(f, P_LED_A); w_i32(f, P_LED_B); w_get(f, 10); w_get(f, 9); w_get(f, 2); w_get(f, 3);
  w_i32(f, P_REP_A); w_get(f, 18); w_i32(f, P_ANS); w_get(f, 16); w_i32(f, PM_ACT);
  w_call(f, st->fn_compute_actual);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 16); w_call(f, b->fn_store_be32);
  w_get(f, 16);
  w_if(f, W_VOID);
    w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_i32(f, P_ANS); w_get(f, 16); w_call(f, b->fn_copy);
  w_end(f);
  w_i32(f, P_LED_B); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_get(f, 16); w_op(f, W_OP_I32_ADD);
  w_i32(f, S5_LEDGER_MAX); w_call(f, st->fn_pack_ledger); w_set(f, 17);
  w_i32(f, PM_PLEN); w_i32(f, 4); w_get(f, 16); w_op(f, W_OP_I32_ADD); w_get(f, 17); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_get(f, 14);
}

/* Op 16: T1_OP_VERIFIED_READ (s5_read_answer)
   M_IN: [pol_len(4), pol, anchor(32), wire_len(4), wire, ans_len(4), ans]
   M_OUT[220..]: [selected(4), ledger_digest(32)] */
static void emit_op_read(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len -> i32
     locals: 2=off, 3=plen, 4=aptr, 5=wlen, 6=wptr, 7=alen, 8=ansp, 9=sel */
  w_get(f, 1); w_get(f, 0); w_i32(f, 4 + 84 + 32 + 8); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 3);
  w_i32(f, 4); w_set(f, 2);
  w_get(f, 3); w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 3); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 2); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 2);
  w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_SUB); w_i32(f, 36); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 4);
  w_get(f, 2); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 2);
  w_i32(f, M_IN); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 5);
  w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 2);
  w_get(f, 5); w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 6);
  w_get(f, 2); w_get(f, 5); w_op(f, W_OP_I32_ADD); w_set(f, 2);
  w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_SUB); w_i32(f, 4); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 7);
  w_get(f, 2); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 2);
  w_get(f, 7); w_get(f, 0); w_get(f, 2); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 2); w_op(f, W_OP_I32_ADD); w_set(f, 8);
  /* Validate read answer framing */
  w_get(f, 7); w_i32(f, 13); w_op(f, W_OP_I32_LT_U);
  w_get(f, 7); w_i32(f, S5_ANSWER_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 8); w_load8u(f, 0);
  w_get(f, 8); w_load8u(f, 1); w_i32(f, S4_VERSION); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 8); w_load8u(f, 2); w_i32(f, S4_SUITE);   w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 8); w_load8u(f, 3); w_i32(f, S5_READ + 8); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 8); w_load8u(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  ld32(f, b, 8, 5); w_get(f, 7); w_i32(f, 9); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 8); w_i32(f, 13); w_op(f, W_OP_I32_ADD);
  w_get(f, 7); w_i32(f, 13); w_op(f, W_OP_I32_SUB);
  w_i32(f, P_LED_A); w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  ld32(f, b, 8, 9); w_set(f, 9);
  w_i32(f, P_REP_B); w_i32(f, 128); w_call(f, b->fn_zero);
  w_i32(f, P_REP_B + 4); w_get(f, 9); w_call(f, b->fn_store_be32);
  /* Anchor == ledger.digest && read wire == S5_READ && transition matches! */
  w_get(f, 4); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 6); w_get(f, 5); w_call(f, st->fn_read_cmd); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_CMD); w_call(f, b->fn_load_be32); w_i32(f, S5_READ); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, W_FLAGS); w_i32(f, 16); w_call(f, b->fn_zero);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_i32(f, 0); w_i32(f, 0); w_i32(f, 0); w_i32(f, 1);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_transition);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REP_B); w_i32(f, P_LED_A); w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_same_reply); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, PM_SEL); w_get(f, 9); w_store32(f, 0);
  w_i32(f, PM_BEF); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_AFT); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 9); w_call(f, b->fn_store_be32);
  w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_copy);
  w_i32(f, PM_PLEN); w_i32(f, 36); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 17: T1_OP_LIVE_ISSUE (s5_live_issue)
   M_IN: [pol_len(4), pol, anchor(32), ans_len(4), read_ans, req(204), claim(32)] (height in arg) */
static void emit_op_live(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len, 2=height -> i32
     locals: 3=off, 4=plen, 5=aptr, 6=alen, 7=ansp, 8=rptr, 9=cptr, 10=sel, 11=s */
  w_get(f, 1); w_get(f, 0); w_i32(f, 4 + 84 + 32 + 4 + 236); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, 4); w_set(f, 3);
  w_get(f, 4); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 4); w_get(f, 4); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 3); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 36); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 5);
  w_get(f, 3); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 3); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 236); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 6); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 236); w_op(f, W_OP_I32_SUB);
  w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 7);
  w_get(f, 3); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 8);
  w_get(f, 8); w_i32(f, 204); w_op(f, W_OP_I32_ADD); w_set(f, 9);
  /* Synthesize 100-byte S5_READ wire cmd in P_READ_WIRE */
  w_i32(f, P_READ_WIRE); w_i32(f, S4_VERSION); w_store8(f, 0);
  w_i32(f, P_READ_WIRE); w_i32(f, S4_SUITE);   w_store8(f, 1);
  w_i32(f, P_READ_WIRE); w_i32(f, S5_READ);    w_store8(f, 2);
  w_i32(f, P_READ_WIRE); w_i32(f, 1);          w_store8(f, 3);
  w_i32(f, P_READ_WIRE + 4); w_i32(f, 92); w_call(f, b->fn_store_be32);
  w_i32(f, P_READ_WIRE + 8); w_get(f, 8); w_i32(f, 84); w_call(f, b->fn_copy);
  w_i32(f, P_READ_WIRE + 92); w_get(f, 8); w_i32(f, 124); w_op(f, W_OP_I32_ADD); w_i32(f, 8); w_call(f, b->fn_copy);
  /* Validate read_ans framing + verified_read */
  w_get(f, 6); w_i32(f, 13); w_op(f, W_OP_I32_LT_U);
  w_get(f, 6); w_i32(f, S5_ANSWER_MAX); w_op(f, W_OP_I32_GT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 7); w_load8u(f, 0);
  w_get(f, 7); w_load8u(f, 1); w_i32(f, S4_VERSION); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 7); w_load8u(f, 2); w_i32(f, S4_SUITE);   w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 7); w_load8u(f, 3); w_i32(f, S5_READ + 8); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 7); w_load8u(f, 4); w_i32(f, 1); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  ld32(f, b, 7, 5); w_get(f, 6); w_i32(f, 9); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 7); w_i32(f, 13); w_op(f, W_OP_I32_ADD);
  w_get(f, 6); w_i32(f, 13); w_op(f, W_OP_I32_SUB);
  w_i32(f, P_LED_A); w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  ld32(f, b, 7, 9); w_set(f, 10);
  w_get(f, 10); w_op(f, W_OP_I32_EQZ);
  w_get(f, 5); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_READ_WIRE); w_i32(f, 100); w_call(f, st->fn_read_cmd); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REP_B); w_i32(f, 128); w_call(f, b->fn_zero);
  w_i32(f, P_REP_B + 4); w_get(f, 10); w_call(f, b->fn_store_be32);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_i32(f, 0); w_i32(f, 0); w_i32(f, 0); w_i32(f, 1);
  w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_transition);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REP_B); w_i32(f, P_LED_A); w_i32(f, P_REP_A); w_i32(f, P_LED_B);
  w_call(f, st->fn_same_reply); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* Now check live issue conditions on slot[sel-1] and request */
  w_i32(f, P_LED_A + 200); w_get(f, 10); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
  w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 11);
  ld32(f, b, 11, 80); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_NE);
  w_get(f, 2); ld32(f, b, 11, 8); w_op(f, W_OP_I32_GE_U); w_op(f, W_OP_I32_OR);
  ld32(f, b, 8, 116); w_i32(f, P_POL + 12); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  ld32(f, b, 8, 120); w_i32(f, P_POL + 16); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
  w_get(f, 8); w_i32(f, 84); w_op(f, W_OP_I32_ADD); w_i32(f, P_POL + 20); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_get(f, 11); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_get(f, 8); w_i32(f, 172); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 8); w_call(f, p->fn_req_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 8); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_get(f, 8); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
  w_i32(f, P_ISSUE); w_get(f, 9); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, 1); w_store8(f, 0);
  w_i32(f, PM_PLEN); w_i32(f, 1); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 18: T1_OP_HOLDER_RECOVER (public, ZERO witness!)
   M_IN: [sub(1: 0=evidence, 1=recover, 2=inclusion), pol_len(4), pol, anchor(32), led_len(4), led, req(204), (sub<2 ? delivery_batch)] */
static void emit_op_holder(WFunc *f, const WBase *b, const WProto *p, const WState *st) {
  /* params: 0=in_len, 1=wit_len -> i32
     locals: 2=sub, 3=off, 4=plen, 5=aptr, 6=llen, 7=pos, 8=s, 9=n, 10=mask,
             11=i, 12=j, 13=sh, 14=d, 15=blen, 16=clen, 17=cnt */
  w_get(f, 1); w_get(f, 0); w_i32(f, 1 + 4 + 84 + 32 + 4 + 200 + 204); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  w_get(f, 2); w_i32(f, 2); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 1); w_call(f, b->fn_load_be32); w_set(f, 4);
  w_i32(f, 5); w_set(f, 3);
  w_get(f, 4); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN + 5); w_get(f, 4); w_i32(f, P_POL); w_call(f, p->fn_read_policy); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 3); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 36); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_set(f, 5);
  w_get(f, 3); w_i32(f, 32); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_call(f, b->fn_load_be32); w_set(f, 6);
  w_get(f, 3); w_i32(f, 4); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 6); w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_op(f, W_OP_I32_GT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_get(f, 6); w_i32(f, P_LED_A);
  w_call(f, st->fn_read_ledger); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_get(f, 3); w_get(f, 6); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, 204); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD); w_i32(f, 204); w_call(f, b->fn_copy);
  w_get(f, 3); w_i32(f, 204); w_op(f, W_OP_I32_ADD); w_set(f, 3);
  /* selected(pol, anchor, ledger, req, P_BATCH_PATHS) */
  w_get(f, 5); w_i32(f, P_LED_A + 168); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_call(f, st->fn_ledger_valid); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_POL); w_i32(f, P_LED_A); w_i32(f, P_REQ); w_i32(f, P_BATCH_PATHS);
  w_call(f, p->fn_context_paths); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_LED_A); w_i32(f, P_REQ + 124); w_call(f, b->fn_load_be32);
  w_i32(f, P_REQ + 128); w_call(f, b->fn_load_be32);
  w_call(f, st->fn_lookup); w_set(f, 7);
  w_get(f, 7); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_LED_A + 200); w_get(f, 7); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
  w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 8);
  w_get(f, 8); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_i32(f, P_REQ + 172); w_i32(f, 32);
  w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  /* Sub 2: s5_inclusion */
  w_get(f, 2); w_i32(f, 2); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 3); w_get(f, 0); w_op(f, W_OP_I32_NE);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, P_LED_A + 32); w_call(f, b->fn_load_be32); w_op(f, W_OP_I32_EQZ);
    ld32(f, b, 8, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    /* Build CHECKPOINT paths into M_MPATHS */
    w_i32(f, P_LED_A + 124); w_call(f, b->fn_load_be32); w_set(f, 9); /* used */
    w_i32(f, 0); w_set(f, 11);
    w_block(f, W_VOID);
    w_loop(f, W_VOID);
      w_get(f, 11); w_get(f, 9); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
      w_i32(f, P_LED_A + 200); w_get(f, 11); w_i32(f, W_SLOT_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 13);
      ld32(f, b, 13, 88); w_set(f, 12);
      w_get(f, 12);
      w_if(f, W_VOID);
        w_i32(f, P_CK_RECS); w_get(f, 12); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
        w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
        w_get(f, 13); w_i32(f, 92); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_copy);
      w_end(f);
      w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
      w_br(f, 0);
    w_end(f);
    w_end(f);
    w_i32(f, P_LED_A + 132); w_call(f, b->fn_load_be32); w_set(f, 17);
    w_get(f, 17); w_call(f, p->fn_key_depth); w_set(f, 14);
    w_i32(f, H_CHECKPOINT); w_get(f, 17); w_get(f, 14);
    w_i32(f, P_CK_RECS); w_i32(f, P_TEMP_D); w_i32(f, M_MPATHS);
    w_call(f, b->fn_merkle_build); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_TEMP_D); w_i32(f, P_LED_A + 136); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, 32); w_get(f, 14); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_set(f, 15);
    w_i32(f, M_OUT + T1_REPLY_HDR);
    w_i32(f, M_MPATHS); ld32(f, b, 8, 88); w_i32(f, 1); w_op(f, W_OP_I32_SUB);
    w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_get(f, 15); w_call(f, b->fn_copy);
    w_i32(f, PM_PLEN); w_get(f, 15); w_store32(f, 0);
    w_i32(f, S5_OK); w_ret(f);
  w_end(f);
  /* Sub 0/1: holder_evidence + optional recover */
  w_i32(f, M_IN); w_get(f, 3); w_op(f, W_OP_I32_ADD);
  w_get(f, 0); w_get(f, 3); w_op(f, W_OP_I32_SUB); w_i32(f, P_BATCH);
  w_call(f, st->fn_read_batch); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  ld32(f, b, 8, 80); w_i32(f, S5_OPEN); w_op(f, W_OP_I32_NE);
  ld32(f, b, 8, 80); w_i32(f, S5_DONE); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_AND);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_LED_A + 116); w_call(f, b->fn_load_be32); w_set(f, 9);
  ld32(f, b, 8, 84); w_set(f, 10);
  w_i32(f, P_BATCH); w_call(f, b->fn_load_be32); w_set(f, 17);
  w_get(f, 17); w_get(f, 10); w_call(f, p->fn_popcount); w_op(f, W_OP_I32_NE);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_LED_A); w_i32(f, P_INST); w_call(f, p->fn_instance); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_REQ); w_i32(f, P_INST); w_i32(f, P_ISSUE); w_call(f, p->fn_issue_fields);
  w_get(f, 9); w_call(f, p->fn_key_depth); w_set(f, 14);
  w_i32(f, P_DELIV_AT); w_i32(f, 64); w_call(f, b->fn_zero);
  /* Verify each delivered share against slot receipt & place pointer in P_DELIV_AT[j] */
  w_i32(f, 0); w_set(f, 11);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 11); w_get(f, 17); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, P_BATCH + 4); w_get(f, 11); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD); w_set(f, 13);
    ld32(f, b, 13, 0); w_set(f, 12);
    w_get(f, 12); w_get(f, 9); w_op(f, W_OP_I32_GE_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_DELIV_AT); w_get(f, 12); w_i32(f, 2); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_load32(f, 0);
    w_get(f, 10); w_i32(f, 1); w_get(f, 12); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_AND); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    /* binding, key, issue, path, challenge, receipt */
    w_get(f, 13); w_i32(f, 8); w_op(f, W_OP_I32_ADD); w_get(f, 8); w_i32(f, 48); w_op(f, W_OP_I32_ADD); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_get(f, 13); w_i32(f, 72); w_op(f, W_OP_I32_ADD);
    w_i32(f, P_POL + 84); w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    w_get(f, 13); w_i32(f, 40); w_op(f, W_OP_I32_ADD); w_i32(f, P_ISSUE); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ); w_op(f, W_OP_I32_OR);
    ld32(f, b, 13, 4); w_i32(f, 32); w_get(f, 14); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_BATCH_PATHS); w_get(f, 12); w_i32(f, 160); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
    w_get(f, 13); w_i32(f, 168); w_op(f, W_OP_I32_ADD); ld32(f, b, 13, 4);
    w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_REQ); w_i32(f, P_INST); w_get(f, 13); w_i32(f, P_TEMP_D);
    w_call(f, p->fn_challenge);
    w_get(f, 13); w_i32(f, 136); w_op(f, W_OP_I32_ADD); w_i32(f, P_TEMP_D); w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_get(f, 13); w_i32(f, P_TEMP_D + 32); w_call(f, p->fn_receipt); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_TEMP_D + 32);
    w_get(f, 8); w_i32(f, 124); w_op(f, W_OP_I32_ADD); w_get(f, 12); w_i32(f, 5); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_i32(f, 32); w_call(f, b->fn_eq); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, P_DELIV_AT); w_get(f, 12); w_i32(f, 2); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD);
    w_get(f, 13); w_store32(f, 0);
    w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  /* Sort into P_BATCH2 */
  w_i32(f, 0); w_set(f, 12);
  w_i32(f, 0); w_set(f, 11);
  w_block(f, W_VOID);
  w_loop(f, W_VOID);
    w_get(f, 11); w_get(f, 9); w_op(f, W_OP_I32_GE_U); w_br_if(f, 1);
    w_i32(f, P_DELIV_AT); w_get(f, 11); w_i32(f, 2); w_op(f, W_OP_I32_SHL); w_op(f, W_OP_I32_ADD); w_load32(f, 0); w_set(f, 13);
    w_get(f, 13);
    w_if(f, W_VOID);
      w_i32(f, P_BATCH2 + 4); w_get(f, 12); w_i32(f, W_SHARE_SZ); w_op(f, W_OP_I32_MUL); w_op(f, W_OP_I32_ADD);
      w_get(f, 13); w_i32(f, W_SHARE_SZ); w_call(f, b->fn_copy);
      w_get(f, 12); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 12);
    w_end(f);
    w_get(f, 11); w_i32(f, 1); w_op(f, W_OP_I32_ADD); w_set(f, 11);
    w_br(f, 0);
  w_end(f);
  w_end(f);
  w_i32(f, P_BATCH2); w_get(f, 12); w_call(f, b->fn_store_be32);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_i32(f, P_BATCH2); w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, T1_OUTPUT_CAP - T1_REPLY_HDR);
    w_call(f, st->fn_pack_batch); w_set(f, 15);
    w_get(f, 15); w_op(f, W_OP_I32_EQZ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
    w_i32(f, PM_PLEN); w_get(f, 15); w_store32(f, 0);
    w_i32(f, S5_OK); w_ret(f);
  w_end(f);
  /* Sub 1: recover saved certificate + sorted batch */
  w_i32(f, P_LED_A); w_get(f, 8); w_i32(f, P_CERT); w_call(f, st->fn_saved_cert); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, P_CERT); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_i32(f, S5_CERT_MAX);
  w_call(f, p->fn_pack_cert); w_set(f, 16);
  w_get(f, 16); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, M_OUT + T1_REPLY_HDR); w_get(f, 16); w_call(f, b->fn_store_be32);
  w_i32(f, P_BATCH2); w_i32(f, M_OUT + T1_REPLY_HDR + 4); w_get(f, 16); w_op(f, W_OP_I32_ADD);
  w_i32(f, T1_OUTPUT_CAP - T1_REPLY_HDR - 4); w_get(f, 16); w_op(f, W_OP_I32_SUB);
  w_call(f, st->fn_pack_batch); w_set(f, 15);
  w_get(f, 15); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID); w_i32(f, S5_BAD_PROOF); w_ret(f); w_end(f);
  w_i32(f, PM_PLEN); w_i32(f, 4); w_get(f, 16); w_op(f, W_OP_I32_ADD); w_get(f, 15); w_op(f, W_OP_I32_ADD); w_store32(f, 0);
  w_i32(f, S5_OK);
}

/* Op 19: T1_OP_DRAW_TRIAL
   sub 0: reset volatile RAM draw pool -> [count=0(4)]
   sub 1: M_IN=[1, has_req(1), req?(204)]; M_WIT=[stream_len(4), stream, has_open(1), open?(64)]
          -> Ok + [pool_count(4)] or mapped S5Code (NO_SOURCE->BAD_INPUT, REUSED->DUPLICATE, NO_ROOM->FULL, INCONSISTENT->WRONG_REQUEST) */
static void emit_op_draw(WFunc *f, const WBase *b, const WState *st) {
  /* params: 0=in_len, 1=wit_len -> i32; locals: 2=sub, 3=has_req, 4=slen, 5=has_open, 6=use */
  w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_LT_U);
  w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
  w_i32(f, M_IN); w_load8u(f, 0); w_set(f, 2);
  w_get(f, 2); w_op(f, W_OP_I32_EQZ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 1); w_op(f, W_OP_I32_NE);
    w_get(f, 1); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, P_DRAWS); w_i32(f, 2056); w_call(f, b->fn_zero);
    w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, 0); w_call(f, b->fn_store_be32);
    w_i32(f, PM_PLEN); w_i32(f, 4); w_store32(f, 0);
    w_i32(f, S5_OK); w_ret(f);
  w_end(f);
  w_get(f, 2); w_i32(f, 1); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID);
    w_get(f, 0); w_i32(f, 2); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_IN); w_load8u(f, 1); w_set(f, 3);
    w_get(f, 3); w_i32(f, 1); w_op(f, W_OP_I32_GT_U);
    w_get(f, 0); w_get(f, 3); w_if(f, W_I32); w_i32(f, 206); w_else(f); w_i32(f, 2); w_end(f); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 1); w_i32(f, 5); w_op(f, W_OP_I32_LT_U);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_WIT); w_call(f, b->fn_load_be32); w_set(f, 4);
    w_get(f, 4); w_i32(f, 64); w_op(f, W_OP_I32_GT_U);
    w_get(f, 1); w_i32(f, 5); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_LT_U); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_i32(f, M_WIT + 4); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_load8u(f, 0); w_set(f, 5);
    w_get(f, 5); w_i32(f, 1); w_op(f, W_OP_I32_GT_U);
    w_get(f, 1); w_i32(f, 5); w_get(f, 4); w_op(f, W_OP_I32_ADD);
    w_get(f, 5); w_if(f, W_I32); w_i32(f, 64); w_else(f); w_i32(f, 0); w_end(f);
    w_op(f, W_OP_I32_ADD); w_op(f, W_OP_I32_NE); w_op(f, W_OP_I32_OR);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 3); w_get(f, 5); w_op(f, W_OP_I32_OR);
    w_get(f, 3); w_if(f, W_I32); w_i32(f, M_IN + 2); w_else(f); w_i32(f, 0); w_end(f);
    w_get(f, 5); w_if(f, W_I32); w_i32(f, M_WIT + 5); w_get(f, 4); w_op(f, W_OP_I32_ADD); w_else(f); w_i32(f, 0); w_end(f);
    w_i32(f, M_WIT + 4); w_get(f, 4);
    w_call(f, st->fn_draw_take); w_set(f, 6);
    w_get(f, 6); w_i32(f, S5_ATTEMPTED); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID);
      w_i32(f, M_OUT + T1_REPLY_HDR); w_i32(f, P_DRAWS); w_i32(f, 4); w_call(f, b->fn_copy);
      w_i32(f, PM_PLEN); w_i32(f, 4); w_store32(f, 0);
      w_i32(f, S5_OK); w_ret(f);
    w_end(f);
    w_get(f, 6); w_i32(f, S5_NO_SOURCE); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID); w_i32(f, S5_BAD_INPUT); w_ret(f); w_end(f);
    w_get(f, 6); w_i32(f, S5_REUSED); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID); w_i32(f, S5_DUPLICATE); w_ret(f); w_end(f);
    w_get(f, 6); w_i32(f, S5_NO_ROOM); w_op(f, W_OP_I32_EQ);
    w_if(f, W_VOID); w_i32(f, S5_FULL); w_ret(f); w_end(f);
    w_i32(f, S5_WRONG_REQUEST); w_ret(f);
  w_end(f);
  w_i32(f, S5_BAD_INPUT);
}

static void emit_proto_dispatch(WFunc *f, const WProto *p, const WState *st) {
  /* params: 0=op, 1=in_len, 2=wit_len, 3=caller, 4=height, 5=meta_ptr -> i32 */
  w_get(f, 0); w_i32(f, T1_OP_REGISTER); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_call(f, p->fn_op_register); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_POSSESSION); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_call(f, p->fn_op_possession); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_COMMIT); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, p->fn_op_commit); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_REQUEST); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, p->fn_op_request); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_SIGN_SHARE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, p->fn_op_sign_share); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_CHECK_SHARE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, p->fn_op_check_share); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_COMBINE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, p->fn_op_combine); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_START_LEDGER); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, st->fn_op_start); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_WIRE_STEP); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_get(f, 4); w_call(f, st->fn_op_wire); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_PROPOSE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_get(f, 4); w_call(f, st->fn_op_propose); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_APPLY_PROPOSAL); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 3); w_get(f, 4); w_call(f, st->fn_op_apply); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_VERIFIED_READ); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, st->fn_op_read); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_LIVE_ISSUE); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_get(f, 4); w_call(f, st->fn_op_live); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_HOLDER_RECOVER); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, st->fn_op_holder); w_ret(f); w_end(f);
  w_get(f, 0); w_i32(f, T1_OP_DRAW_TRIAL); w_op(f, W_OP_I32_EQ);
  w_if(f, W_VOID); w_get(f, 1); w_get(f, 2); w_call(f, st->fn_op_draw); w_ret(f); w_end(f);
  w_i32(f, S5_BAD_INPUT);
}

int wproto_state_add(WMod *m, const WBase *b, const WProto *p, uint32_t *fn_proto_out) {
  static const uint8_t p1[]  = {W_I32};
  static const uint8_t p2[]  = {W_I32, W_I32};
  static const uint8_t p3[]  = {W_I32, W_I32, W_I32};
  static const uint8_t p4[]  = {W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p5[]  = {W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p6[]  = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p8[]  = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  static const uint8_t p11[] = {W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32, W_I32};
  uint32_t t1_1  = wmod_type(m, 1, p1, 1, p1);
  uint32_t t2_1  = wmod_type(m, 2, p2, 1, p1);
  uint32_t t3_1  = wmod_type(m, 3, p3, 1, p1);
  uint32_t t4_1  = wmod_type(m, 4, p4, 1, p1);
  uint32_t t5_1  = wmod_type(m, 5, p5, 1, p1);
  uint32_t t6_1  = wmod_type(m, 6, p6, 1, p1);
  uint32_t t8_1  = wmod_type(m, 8, p8, 1, p1);
  uint32_t t11_0 = wmod_type(m, 11, p11, 0, NULL);
  WState st;
  uint32_t fn_disp;

  st.fn_lookup         = wmod_decl(m, t3_1,  3,  0);
  st.fn_ledger_shape   = wmod_decl(m, t1_1,  13, 0);
  st.fn_saved_cert     = wmod_decl(m, t3_1,  4,  0);
  st.fn_ledger_rebuild = wmod_decl(m, t1_1,  11, 0);
  st.fn_ledger_valid   = wmod_decl(m, t2_1,  3,  0);
  st.fn_pack_ledger    = wmod_decl(m, t3_1,  8,  0);
  st.fn_read_ledger    = wmod_decl(m, t3_1,  8,  0);
  st.fn_read_batch     = wmod_decl(m, t3_1,  4,  0);
  st.fn_pack_batch     = wmod_decl(m, t3_1,  4,  0);
  st.fn_read_cmd       = wmod_decl(m, t2_1,  11, 0);
  st.fn_parse_wit      = wmod_decl(m, t1_1,  8,  0);
  st.fn_finish         = wmod_decl(m, t5_1,  3,  0);
  st.fn_transition     = wmod_decl(m, t8_1,  8,  0);
  st.fn_pack_answer    = wmod_decl(m, t5_1,  9,  0);
  st.fn_event_digest   = wmod_decl(m, t3_1,  2,  0);
  st.fn_proposal       = wmod_decl(m, t8_1,  4,  0);
  st.fn_same_reply     = wmod_decl(m, t4_1,  2,  0);
  st.fn_compute_actual = wmod_decl(m, t11_0, 0,  0);
  st.fn_draw_take      = wmod_decl(m, t5_1,  5,  0);
  st.fn_op_start       = wmod_decl(m, t2_1,  3,  0);
  st.fn_op_wire        = wmod_decl(m, t4_1,  11, 0);
  st.fn_op_propose     = wmod_decl(m, t4_1,  8,  0);
  st.fn_op_apply       = wmod_decl(m, t4_1,  15, 0);
  st.fn_op_read        = wmod_decl(m, t2_1,  8,  0);
  st.fn_op_live        = wmod_decl(m, t3_1,  9,  0);
  st.fn_op_holder      = wmod_decl(m, t2_1,  16, 0);
  st.fn_op_draw        = wmod_decl(m, t2_1,  5,  0);
  fn_disp              = wmod_decl(m, t6_1,  0,  0);
  if (m->failed) return 0;

  emit_lookup(wmod_func(m, st.fn_lookup), b);
  emit_ledger_shape(wmod_func(m, st.fn_ledger_shape), b, p, &st);
  emit_saved_cert(wmod_func(m, st.fn_saved_cert), b, p);
  emit_ledger_rebuild(wmod_func(m, st.fn_ledger_rebuild), b, p, &st);
  emit_ledger_valid(wmod_func(m, st.fn_ledger_valid), b, p, &st);
  emit_pack_ledger(wmod_func(m, st.fn_pack_ledger), b, &st);
  emit_read_ledger(wmod_func(m, st.fn_read_ledger), b, p, &st);
  emit_read_batch(wmod_func(m, st.fn_read_batch), b, p);
  emit_pack_batch(wmod_func(m, st.fn_pack_batch), b, p);
  emit_read_cmd(wmod_func(m, st.fn_read_cmd), b, p, &st);
  emit_parse_wit(wmod_func(m, st.fn_parse_wit), b, p);
  emit_finish(wmod_func(m, st.fn_finish), b, &st);
  emit_transition(wmod_func(m, st.fn_transition), b, p, &st);
  emit_pack_answer(wmod_func(m, st.fn_pack_answer), b, p, &st);
  emit_event_digest(wmod_func(m, st.fn_event_digest), b);
  emit_proposal(wmod_func(m, st.fn_proposal), b, p, &st);
  emit_same_reply(wmod_func(m, st.fn_same_reply), b, &st);
  emit_compute_actual(wmod_func(m, st.fn_compute_actual), b, p, &st);
  emit_draw_take(wmod_func(m, st.fn_draw_take), b, p);
  emit_op_start(wmod_func(m, st.fn_op_start), b, p, &st);
  emit_op_wire(wmod_func(m, st.fn_op_wire), b, p, &st);
  emit_op_propose(wmod_func(m, st.fn_op_propose), b, p, &st);
  emit_op_apply(wmod_func(m, st.fn_op_apply), b, p, &st);
  emit_op_read(wmod_func(m, st.fn_op_read), b, p, &st);
  emit_op_live(wmod_func(m, st.fn_op_live), b, p, &st);
  emit_op_holder(wmod_func(m, st.fn_op_holder), b, p, &st);
  emit_op_draw(wmod_func(m, st.fn_op_draw), b, &st);
  emit_proto_dispatch(wmod_func(m, fn_disp), p, &st);

  if (fn_proto_out) *fn_proto_out = fn_disp;
  return !m->failed;
}
