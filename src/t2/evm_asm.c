#include "t2/evm_asm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===== Standalone Keccak-256 (rate 136, suffix 0x01, 24 rounds) ===== */

static uint64_t k_rot(uint64_t x, unsigned n) {
  return n ? (x << n) | (x >> (64u - n)) : x;
}

static void k_permute(uint64_t *a) {
  static const unsigned rho[25] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
  };
  unsigned r, x, y, st = 1;
  uint64_t c[5], b[25];
  for (r = 0; r < 24; ++r) {
    for (x = 0; x < 5; ++x)
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (x = 0; x < 5; ++x) {
      uint64_t d = c[(x + 4) % 5] ^ k_rot(c[(x + 1) % 5], 1);
      for (y = 0; y < 5; ++y)
        b[y + 5 * ((2 * x + 3 * y) % 5)] = k_rot(a[x + 5 * y] ^ d, rho[x + 5 * y]);
    }
    for (y = 0; y < 25; y += 5)
      for (x = 0; x < 5; ++x)
        a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
    for (x = 0; x < 7; ++x) {
      if (st & 1) a[0] ^= UINT64_C(1) << ((1u << x) - 1u);
      st = ((st << 1) ^ ((st & 128u) ? 0x71u : 0u)) & 255u;
    }
  }
}

void t2_keccak256(const uint8_t *data, size_t len, uint8_t out[32]) {
  uint64_t lane[25];
  size_t i;
  unsigned used = 0;
  memset(lane, 0, sizeof lane);
  for (i = 0; i < len; ++i) {
    lane[used / 8] ^= (uint64_t)data[i] << (8u * (used % 8u));
    if (++used == 136u) {
      k_permute(lane);
      used = 0;
    }
  }
  lane[used / 8] ^= UINT64_C(1) << (8u * (used % 8u));
  lane[16] ^= UINT64_C(1) << 63;
  k_permute(lane);
  for (i = 0; i < 32; ++i)
    out[i] = (uint8_t)(lane[i / 8] >> (8u * (i % 8u)));
}

void t2_selector(const char *sig, uint8_t out[4]) {
  uint8_t h[32];
  t2_keccak256((const uint8_t *)sig, strlen(sig), h);
  memcpy(out, h, 4);
}

/* ===== EVM Bytecode Assembler ===== */

void evm_init(EvmAsm *a, uint8_t *buf, uint32_t cap) {
  memset(a, 0, sizeof *a);
  a->code = buf;
  a->cap = cap;
}

void evm_byte(EvmAsm *a, uint8_t b) {
  if (a->error) return;
  if (a->len >= a->cap) {
    a->error = 1;
    return;
  }
  a->code[a->len++] = b;
}

void evm_op(EvmAsm *a, uint8_t op) {
  evm_byte(a, op);
}

void evm_bytes(EvmAsm *a, const uint8_t *src, uint32_t n) {
  if (a->error) return;
  if (n > a->cap - a->len) {
    a->error = 1;
    return;
  }
  if (n) memcpy(a->code + a->len, src, n);
  a->len += n;
}

void evm_push_u32(EvmAsm *a, uint32_t v) {
  if (v == 0) {
    evm_op(a, EOP_PUSH0);
  } else if (v <= 0xffu) {
    evm_op(a, EOP_PUSH1);
    evm_byte(a, (uint8_t)v);
  } else if (v <= 0xffffu) {
    evm_op(a, EOP_PUSH2);
    evm_byte(a, (uint8_t)(v >> 8));
    evm_byte(a, (uint8_t)(v & 0xffu));
  } else if (v <= 0xffffffu) {
    evm_op(a, EOP_PUSH3);
    evm_byte(a, (uint8_t)(v >> 16));
    evm_byte(a, (uint8_t)((v >> 8) & 0xffu));
    evm_byte(a, (uint8_t)(v & 0xffu));
  } else {
    evm_op(a, EOP_PUSH4);
    evm_byte(a, (uint8_t)(v >> 24));
    evm_byte(a, (uint8_t)((v >> 16) & 0xffu));
    evm_byte(a, (uint8_t)((v >> 8) & 0xffu));
    evm_byte(a, (uint8_t)(v & 0xffu));
  }
}

void evm_push_u64(EvmAsm *a, uint64_t v) {
  uint8_t tmp[8];
  unsigned i, start = 0;
  if (v <= 0xffffffffu) {
    evm_push_u32(a, (uint32_t)v);
    return;
  }
  for (i = 0; i < 8; ++i) tmp[7 - i] = (uint8_t)(v >> (8u * i));
  while (start < 7 && tmp[start] == 0) ++start;
  evm_op(a, (uint8_t)(EOP_PUSH1 + (7u - start)));
  evm_bytes(a, tmp + start, 8u - start);
}

void evm_push_u256_be(EvmAsm *a, const uint8_t b[32]) {
  unsigned start = 0;
  while (start < 32 && b[start] == 0) ++start;
  if (start == 32) {
    evm_op(a, EOP_PUSH0);
    return;
  }
  evm_op(a, (uint8_t)(EOP_PUSH1 + (31u - start)));
  evm_bytes(a, b + start, 32u - start);
}

void evm_dup(EvmAsm *a, uint32_t n) {
  if (n < 1 || n > 16) { a->error = 1; return; }
  evm_op(a, (uint8_t)(EOP_DUP1 + (n - 1u)));
}

void evm_swap(EvmAsm *a, uint32_t n) {
  if (n < 1 || n > 16) { a->error = 1; return; }
  evm_op(a, (uint8_t)(EOP_SWAP1 + (n - 1u)));
}

uint32_t evm_new_label(EvmAsm *a) {
  if (a->error || a->label_count >= EVM_MAX_LABELS) {
    a->error = 1;
    return 0;
  }
  return a->label_count++;
}

void evm_bind(EvmAsm *a, uint32_t label) {
  if (a->error || label >= a->label_count || a->label_bound[label]) {
    a->error = 1;
    return;
  }
  a->labels[label] = a->len;
  a->label_bound[label] = 1;
  evm_op(a, EOP_JUMPDEST);
}

void evm_bind_raw(EvmAsm *a, uint32_t label) {
  if (a->error || label >= a->label_count || a->label_bound[label]) {
    a->error = 1;
    return;
  }
  a->labels[label] = a->len;
  a->label_bound[label] = 1;
}

void evm_push_label(EvmAsm *a, uint32_t label) {
  if (a->error || label >= a->label_count || a->fixup_count >= EVM_MAX_FIXUPS) {
    a->error = 1;
    return;
  }
  evm_op(a, EOP_PUSH2);
  a->fixups[a->fixup_count].patch_off = a->len;
  a->fixups[a->fixup_count].label_id = label;
  a->fixup_count++;
  evm_byte(a, 0);
  evm_byte(a, 0);
}

void evm_jump(EvmAsm *a, uint32_t label) {
  evm_push_label(a, label);
  evm_op(a, EOP_JUMP);
}

void evm_jumpi(EvmAsm *a, uint32_t label) {
  evm_push_label(a, label);
  evm_op(a, EOP_JUMPI);
}

/* Stack-based return PC convention:
   call0: push ret; jump fn; ret:
   call1 (stack: [..., a0]): push ret; swap1 -> [..., ret, a0]; jump fn; ret:
   call2 (stack: [..., a0, a1]): push ret; swap2; swap1 -> [..., ret, a0, a1]; jump fn; ret:
   call3 (stack: [..., a0, a1, a2]): push ret; swap3; swap2; swap1 -> [..., ret, a0, a1, a2]; jump fn; ret: */
void evm_call0(EvmAsm *a, uint32_t fn_label) {
  uint32_t ret = evm_new_label(a);
  evm_push_label(a, ret);
  evm_jump(a, fn_label);
  evm_bind(a, ret);
}

void evm_call1(EvmAsm *a, uint32_t fn_label) {
  uint32_t ret = evm_new_label(a);
  evm_push_label(a, ret);
  evm_swap(a, 1);
  evm_jump(a, fn_label);
  evm_bind(a, ret);
}

void evm_call2(EvmAsm *a, uint32_t fn_label) {
  uint32_t ret = evm_new_label(a);
  evm_push_label(a, ret);
  evm_swap(a, 2);
  evm_swap(a, 1);
  evm_jump(a, fn_label);
  evm_bind(a, ret);
}

void evm_call3(EvmAsm *a, uint32_t fn_label) {
  uint32_t ret = evm_new_label(a);
  evm_push_label(a, ret);
  evm_swap(a, 3);
  evm_swap(a, 2);
  evm_swap(a, 1);
  evm_jump(a, fn_label);
  evm_bind(a, ret);
}

int evm_resolve(EvmAsm *a) {
  uint32_t i;
  if (a->error) return 0;
  for (i = 0; i < a->fixup_count; ++i) {
    uint32_t lid = a->fixups[i].label_id;
    uint32_t off = a->fixups[i].patch_off;
    uint32_t target;
    if (lid >= a->label_count || !a->label_bound[lid] || off + 2 > a->len) return 0;
    target = a->labels[lid];
    if (target > 0xffffu) return 0;
    a->code[off] = (uint8_t)(target >> 8);
    a->code[off + 1] = (uint8_t)(target & 0xffu);
  }
  return 1;
}

/* ===== Independent Static EVM Bytecode Auditor ===== */

static int op_stack_effect(uint8_t op, uint32_t *pops, uint32_t *pushes) {
  if (op >= 0x60 && op <= 0x7f) { *pops = 0; *pushes = 1; return 1; }
  if (op >= 0x80 && op <= 0x8f) {
    uint32_t n = (uint32_t)(op - 0x80u) + 1u;
    *pops = n; *pushes = n + 1u; return 1;
  }
  if (op >= 0x90 && op <= 0x9f) {
    uint32_t n = (uint32_t)(op - 0x90u) + 2u;
    *pops = n; *pushes = n; return 1;
  }
  if (op >= 0xa0 && op <= 0xa4) {
    *pops = 2u + (uint32_t)(op - 0xa0u); *pushes = 0; return 1;
  }
  switch (op) {
    case 0x00: *pops = 0; *pushes = 0; return 1; /* STOP */
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x06:
    case 0x10: case 0x11: case 0x14: case 0x16: case 0x17:
    case 0x18: case 0x1a: case 0x1b: case 0x1c: case 0x20:
      *pops = 2; *pushes = 1; return 1;
    case 0x08: case 0x09:
      *pops = 3; *pushes = 1; return 1;
    case 0x15: case 0x19: case 0x35: case 0x51: case 0x54:
      *pops = 1; *pushes = 1; return 1;
    case 0x30: case 0x33: case 0x34: case 0x36: case 0x38:
    case 0x43: case 0x46: case 0x58: case 0x59: case 0x5a: case 0x5f:
      *pops = 0; *pushes = 1; return 1;
    case 0x37: case 0x39: case 0x5e:
      *pops = 3; *pushes = 0; return 1;
    case 0x50: case 0x56:
      *pops = 1; *pushes = 0; return 1;
    case 0x52: case 0x53: case 0x55: case 0x57: case 0xf3:
      *pops = 2; *pushes = 0; return 1;
    case 0x5b:
      *pops = 0; *pushes = 0; return 1;
    default:
      return 0;
  }
}

/* Parametric frame-modular EVM abstract stack auditor.
   Operates purely on raw bytecode [0, code_end) with zero emitter metadata.
   Each reachable state tracks exact stack height and, for every slot, whether
   it holds a statically verified JUMPDEST PC (or SENTINEL_RET for the active
   subroutine's return address) vs an opaque data value (SLOT_VAL).
   When a JUMP enters a JUMPDEST with a verified return JUMPDEST below m data
   arguments (0 <= m <= 4), the auditor recursively verifies (callee_pc, m)
   parametrically with stack [SENTINEL_RET, SLOT_VAL^m] and caches its exact
   return-value count and peak local stack height. Because the callee is
   verified never to access below SENTINEL_RET, caching (callee_pc, m) is
   100% sound and verifies a 24 KB contract in O(|code|) states. */
#define AUDIT_MAX_STACK  64u
#define AUDIT_MAX_STATES 8192u
#define AUDIT_HASH_CAP   16384u
#define AUDIT_MAX_SUMM   512u
#define SLOT_VAL         0xffffu
#define SENTINEL_RET     0xfffeu

typedef struct {
  uint16_t pc;
  uint8_t sp;
  uint8_t pad;
  uint16_t slot[AUDIT_MAX_STACK];
} AuditState;

typedef struct {
  uint16_t entry_pc;
  uint8_t argc;
  uint8_t state;      /* 1 = in-progress (detects recursion!), 2 = verified */
  uint8_t returns;    /* 1 if at least one path jumps to SENTINEL_RET */
  uint8_t retc;       /* exact number of return values left on stack */
  uint8_t peak_stack; /* peak stack depth relative to frame base */
} AuditSummary;

typedef struct {
  const uint8_t *code;
  uint32_t code_end;
  const uint8_t *is_jd;
  EvmAudit *audit;
  char *reason;
  size_t reason_cap;
  AuditSummary summ[AUDIT_MAX_SUMM];
  uint32_t summ_count;
} AuditCtx;

static int audit_fail(char *reason, size_t cap, const char *msg) {
  if (reason && cap) snprintf(reason, cap, "%s", msg);
  return 0;
}

static uint32_t state_hash(const AuditState *s) {
  uint32_t h = 2166136261u, i;
  h = (h ^ s->pc) * 16777619u;
  h = (h ^ s->sp) * 16777619u;
  for (i = 0; i < s->sp; ++i) h = (h ^ s->slot[i]) * 16777619u;
  return h;
}

static int state_eq(const AuditState *a, const AuditState *b) {
  if (a->pc != b->pc || a->sp != b->sp) return 0;
  return a->sp == 0 || memcmp(a->slot, b->slot, a->sp * sizeof(uint16_t)) == 0;
}

static int find_summary(const AuditCtx *ctx, uint16_t entry_pc, uint8_t argc) {
  uint32_t i;
  for (i = 0; i < ctx->summ_count; ++i)
    if (ctx->summ[i].entry_pc == entry_pc && ctx->summ[i].argc == argc) return (int)i;
  return -1;
}

static int verify_frame(AuditCtx *ctx, uint16_t entry_pc, int is_sub, uint8_t argc,
                        uint8_t *returns_out, uint8_t *retc_out, uint8_t *peak_out);

/* Detect a clean subroutine call: stack top is callee_pc (valid JUMPDEST),
   and below it (within top 5 slots) lies the return JUMPDEST next_pc with only
   SLOT_VAL arguments above it. Returns argc (0..4) or -1. */
static int detect_call_argc(const AuditState *cur, uint32_t next_pc,
                            const uint8_t *is_jd, uint32_t code_end,
                            uint16_t *ret_jd_out) {
  int m;
  if (next_pc >= code_end || !is_jd[next_pc]) return -1;
  for (m = 0; m <= 4; ++m) {
    int rpos = (int)cur->sp - 2 - m;
    if (rpos < 0) return -1;
    {
      uint16_t v = cur->slot[rpos];
      if (v == (uint16_t)next_pc) {
        *ret_jd_out = v;
        return m;
      }
      if (v == SENTINEL_RET) return -1;
    }
  }
  return -1;
}

static int verify_frame(AuditCtx *ctx, uint16_t entry_pc, int is_sub, uint8_t argc,
                        uint8_t *returns_out, uint8_t *retc_out, uint8_t *peak_out) {
  AuditState *states = NULL;
  int32_t *htab = NULL;
  uint32_t q_head = 0, q_tail = 0;
  int have_ret = 0;
  uint8_t fixed_retc = 0;
  uint8_t peak = is_sub ? (uint8_t)(1u + argc) : 0u;
  int ok = 0;

  states = calloc(AUDIT_MAX_STATES, sizeof(AuditState));
  htab = malloc(AUDIT_HASH_CAP * sizeof(int32_t));
  if (!states || !htab) {
    ok = audit_fail(ctx->reason, ctx->reason_cap, "OOM in EVM abstract interpreter");
    goto done;
  }
  memset(htab, -1, AUDIT_HASH_CAP * sizeof(int32_t));

  {
    AuditState init;
    unsigned i;
    uint32_t h;
    memset(&init, 0, sizeof init);
    init.pc = entry_pc;
    if (is_sub) {
      init.sp = (uint8_t)(1u + argc);
      init.slot[0] = SENTINEL_RET;
      for (i = 0; i < argc; ++i) init.slot[1u + i] = SLOT_VAL;
    }
    states[0] = init;
    h = state_hash(&init) & (AUDIT_HASH_CAP - 1u);
    htab[h] = 0;
    q_tail = 1;
  }

  while (q_head < q_tail) {
    AuditState cur = states[q_head++];
    AuditState nxt[2];
    unsigned n_nxt = 0, k;

    for (;;) {
      uint32_t step_pc = cur.pc;
      uint8_t op;
      uint32_t pops = 0, pushes = 0, next_pc;

      if (step_pc >= ctx->code_end) {
        ok = audit_fail(ctx->reason, ctx->reason_cap, "control falls past executable code end");
        goto done;
      }
      op = ctx->code[step_pc];
      if (!op_stack_effect(op, &pops, &pushes)) {
        ok = audit_fail(ctx->reason, ctx->reason_cap, "invalid reachable opcode");
        goto done;
      }
      if (cur.sp < pops) {
        ok = audit_fail(ctx->reason, ctx->reason_cap, "EVM stack underflow");
        goto done;
      }
      if ((uint32_t)cur.sp - pops + pushes > AUDIT_MAX_STACK) {
        ok = audit_fail(ctx->reason, ctx->reason_cap, "EVM stack depth exceeds static audit cap");
        goto done;
      }
      next_pc = step_pc + 1u + (op >= 0x60 && op <= 0x7f ? (uint32_t)(op - 0x60u) + 1u : 0u);

      if (op == EOP_STOP || op == EOP_RETURN) {
        n_nxt = 0;
        break;
      }
      if (op == EOP_JUMP) {
        uint16_t dst = cur.slot[cur.sp - 1];
        if (dst == SENTINEL_RET) {
          /* Subroutine return! Remaining stack must contain only SLOT_VAL values. */
          uint8_t rc = (uint8_t)(cur.sp - 1u);
          unsigned j;
          for (j = 0; j < rc; ++j) {
            if (cur.slot[j] != SLOT_VAL) {
              ctx->audit->dynamic_jumps++;
              ok = audit_fail(ctx->reason, ctx->reason_cap, "subroutine returns a JUMPDEST value");
              goto done;
            }
          }
          if (!have_ret) {
            have_ret = 1;
            fixed_retc = rc;
          } else if (fixed_retc != rc) {
            ok = audit_fail(ctx->reason, ctx->reason_cap, "inconsistent subroutine return arity");
            goto done;
          }
          n_nxt = 0;
          break;
        }
        if (dst == SLOT_VAL || dst >= ctx->code_end || !ctx->is_jd[dst]) {
          ctx->audit->dynamic_jumps++;
          ok = audit_fail(ctx->reason, ctx->reason_cap, "dynamic or invalid JUMP target");
          goto done;
        }
        /* Check if this JUMP is a modular subroutine call [..., ret_jd, arg^m, dst] */
        {
          uint16_t ret_jd = 0;
          int m = detect_call_argc(&cur, next_pc, ctx->is_jd, ctx->code_end, &ret_jd);
          if (m >= 0 && dst != ret_jd) {
            int sid = find_summary(ctx, dst, (uint8_t)m);
            if (sid < 0) {
              uint8_t s_ret = 0, s_rc = 0, s_pk = 0;
              if (ctx->summ_count >= AUDIT_MAX_SUMM) {
                ok = audit_fail(ctx->reason, ctx->reason_cap, "too many subroutines in audit");
                goto done;
              }
              sid = (int)ctx->summ_count++;
              ctx->summ[sid].entry_pc = dst;
              ctx->summ[sid].argc = (uint8_t)m;
              ctx->summ[sid].state = 1;
              if (!verify_frame(ctx, dst, 1, (uint8_t)m, &s_ret, &s_rc, &s_pk)) goto done;
              ctx->summ[sid].state = 2;
              ctx->summ[sid].returns = s_ret;
              ctx->summ[sid].retc = s_rc;
              ctx->summ[sid].peak_stack = s_pk;
            } else if (ctx->summ[sid].state == 1) {
              ok = audit_fail(ctx->reason, ctx->reason_cap, "recursive EVM subroutine cycle detected");
              goto done;
            }
            {
              uint32_t base_sp = (uint32_t)cur.sp - 2u - (uint32_t)m;
              uint32_t call_peak = base_sp + ctx->summ[sid].peak_stack;
              if (call_peak > AUDIT_MAX_STACK) {
                ok = audit_fail(ctx->reason, ctx->reason_cap, "EVM call stack exceeds static audit cap");
                goto done;
              }
              if (call_peak > peak) peak = (uint8_t)call_peak;
              if (!ctx->summ[sid].returns) {
                n_nxt = 0;
                break;
              }
              nxt[0] = cur;
              nxt[0].sp = (uint8_t)base_sp;
              for (k = 0; k < ctx->summ[sid].retc; ++k) nxt[0].slot[nxt[0].sp++] = SLOT_VAL;
              nxt[0].pc = ret_jd;
              n_nxt = 1;
              break;
            }
          }
        }
        nxt[0] = cur;
        nxt[0].sp--;
        nxt[0].pc = dst;
        n_nxt = 1;
        break;
      }
      if (op == EOP_JUMPI) {
        uint16_t dst = cur.slot[cur.sp - 1];
        if (dst == SLOT_VAL || dst == SENTINEL_RET || dst >= ctx->code_end || !ctx->is_jd[dst]) {
          ctx->audit->dynamic_jumps++;
          ok = audit_fail(ctx->reason, ctx->reason_cap, "dynamic or invalid JUMPI target");
          goto done;
        }
        nxt[0] = cur;
        nxt[0].sp -= 2;
        nxt[0].pc = dst;
        nxt[1] = cur;
        nxt[1].sp -= 2;
        nxt[1].pc = (uint16_t)next_pc;
        n_nxt = 2;
        break;
      }

      /* Straight-line abstract stack transition.
         In a subroutine frame, forbid consuming SENTINEL_RET in non-JUMP ops. */
      if (op >= 0x60 && op <= 0x7f) {
        uint32_t imm_len = (uint32_t)(op - 0x60u) + 1u;
        uint16_t tag = SLOT_VAL;
        if (imm_len <= 2u) {
          uint32_t v = 0, j;
          for (j = 0; j < imm_len; ++j) v = (v << 8) | ctx->code[step_pc + 1u + j];
          if (v < ctx->code_end && ctx->is_jd[v]) tag = (uint16_t)v;
        }
        cur.slot[cur.sp++] = tag;
      } else if (op >= 0x80 && op <= 0x8f) {
        uint32_t d = (uint32_t)(op - 0x80u) + 1u;
        uint16_t v = cur.slot[cur.sp - d];
        cur.slot[cur.sp++] = v;
      } else if (op >= 0x90 && op <= 0x9f) {
        uint32_t d = (uint32_t)(op - 0x90u) + 1u;
        uint16_t tmp = cur.slot[cur.sp - 1];
        cur.slot[cur.sp - 1] = cur.slot[cur.sp - 1 - d];
        cur.slot[cur.sp - 1 - d] = tmp;
      } else {
        for (k = 0; k < pops; ++k) {
          if (cur.slot[cur.sp - 1u - k] == SENTINEL_RET) {
            ok = audit_fail(ctx->reason, ctx->reason_cap, "subroutine corrupts return address");
            goto done;
          }
        }
        cur.sp = (uint8_t)(cur.sp - pops);
        for (k = 0; k < pushes; ++k) cur.slot[cur.sp++] = SLOT_VAL;
      }
      if (cur.sp > peak) peak = cur.sp;
      cur.pc = (uint16_t)next_pc;
      if (next_pc < ctx->code_end && ctx->is_jd[next_pc]) {
        nxt[0] = cur;
        n_nxt = 1;
        break;
      }
    }

    for (k = 0; k < n_nxt; ++k) {
      uint32_t h, probe;
      if (nxt[k].sp > peak) peak = nxt[k].sp;
      h = state_hash(&nxt[k]) & (AUDIT_HASH_CAP - 1u);
      for (probe = 0; probe < AUDIT_HASH_CAP; ++probe) {
        uint32_t idx = (h + probe) & (AUDIT_HASH_CAP - 1u);
        int32_t id = htab[idx];
        if (id < 0) {
          if (q_tail >= AUDIT_MAX_STATES) {
            ok = audit_fail(ctx->reason, ctx->reason_cap, "abstract state space exceeded audit cap");
            goto done;
          }
          states[q_tail] = nxt[k];
          htab[idx] = (int32_t)q_tail;
          q_tail++;
          break;
        }
        if (state_eq(&states[id], &nxt[k])) break;
      }
    }
  }

  ctx->audit->states_visited += q_tail;
  if (returns_out) *returns_out = (uint8_t)have_ret;
  if (retc_out) *retc_out = fixed_retc;
  if (peak_out) *peak_out = peak;
  ok = 1;

done:
  free(states);
  free(htab);
  return ok;
}

int t2_evm_audit(const uint8_t *code, uint32_t total_len, uint32_t code_end,
                 int is_creation, EvmAudit *out, char *reason, size_t reason_cap) {
  EvmAudit a;
  uint8_t *is_jd = NULL;
  AuditCtx ctx;
  uint32_t pc = 0, cap_bytes;
  uint8_t peak = 0;
  int ok = 0;

  memset(&a, 0, sizeof a);
  if (reason && reason_cap) reason[0] = 0;
  cap_bytes = is_creation ? T2_EIP3860_INIT_CAP : T2_EIP170_RUNTIME_CAP;
  if (!code || !total_len || !code_end || code_end > total_len)
    return audit_fail(reason, reason_cap, "empty or invalid code range");
  if (total_len > cap_bytes)
    return audit_fail(reason, reason_cap, is_creation ? "creation code exceeds EIP-3860 cap"
                                                      : "runtime code exceeds EIP-170 cap");

  a.total_bytes = total_len;
  a.code_bytes = code_end;
  a.data_bytes = total_len - code_end;

  is_jd = calloc(code_end, 1);
  if (!is_jd) return audit_fail(reason, reason_cap, "OOM in EVM auditor");

  /* Pass 1: linear opcode scan over executable [0, code_end). */
  while (pc < code_end) {
    uint8_t op = code[pc];
    uint32_t pops = 0, pushes = 0;
    if (op == 0xfd) { a.reverts++; ok = audit_fail(reason, reason_cap, "forbidden REVERT opcode"); goto done; }
    if (op == 0xfe) { a.invalids++; ok = audit_fail(reason, reason_cap, "forbidden INVALID opcode"); goto done; }
    if (op == 0xff) { a.selfdestructs++; ok = audit_fail(reason, reason_cap, "forbidden SELFDESTRUCT opcode"); goto done; }
    if (op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa
        || op == 0x31 || op == 0x3b || op == 0x3c || op == 0x3f || op == 0x47) {
      a.ext_calls++;
      ok = audit_fail(reason, reason_cap, "forbidden external call or balance opcode");
      goto done;
    }
    if (!op_stack_effect(op, &pops, &pushes)) {
      ok = audit_fail(reason, reason_cap, "disallowed or unassigned EVM opcode");
      goto done;
    }
    if (op == EOP_JUMPDEST) { is_jd[pc] = 1; a.jumpdests++; }
    else if (op == EOP_JUMP) a.jumps++;
    else if (op == EOP_JUMPI) a.jumpis++;
    else if (op == EOP_SLOAD) a.sloads++;
    else if (op == EOP_SSTORE) a.sstores++;
    else if (op >= EOP_LOG0 && op <= EOP_LOG4) a.logs++;

    if (op >= 0x60 && op <= 0x7f) {
      uint32_t imm = (uint32_t)(op - 0x60u) + 1u;
      if (pc + 1u + imm > code_end) {
        ok = audit_fail(reason, reason_cap, "truncated PUSH immediate in executable code");
        goto done;
      }
      pc += 1u + imm;
    } else {
      pc += 1u;
    }
  }

  /* Pass 2: parametric frame-modular abstract stack verification. */
  memset(&ctx, 0, sizeof ctx);
  ctx.code = code;
  ctx.code_end = code_end;
  ctx.is_jd = is_jd;
  ctx.audit = &a;
  ctx.reason = reason;
  ctx.reason_cap = reason_cap;

  ok = verify_frame(&ctx, 0, 0, 0, NULL, NULL, &peak);
  a.max_stack = peak;

done:
  free(is_jd);
  if (out) *out = a;
  return ok;
}
