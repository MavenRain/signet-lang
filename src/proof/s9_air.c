#include "proof/s9_internal.h"
#include "protocol/partial.h"
#include "base/rounds.h"

/* ===== Public Checked Claim Constructors (never deserialize from prover) ===== */

int s9_issue_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                   const S5Request *r, uint32_t caller, const S4Digest *claim) {
  S4Digest ver, issue;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !m || !p || !r || !claim || !s9_v2_verifier_id(&ver) ||
      !t1_manifest_matches(m, m->target, &r->site, &p->id, &p->root, p->n, p->rules.t, &ver) ||
      caller != r->terms.issuer || !s5_context(p, &m->site, r) || !s5_allows(p, caller) ||
      !s5_issue_digest(r, &issue) || !same_digest(issue, *claim)) return 0;
  out->role = H_ISSUE;
  out->manifest = m->digest;
  out->statement = issue;
  out->binding = r->binding;
  out->target = r->terms.commitment;
  return 1;
}

int s9_share_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                   const S5Request *r, const S5Share *s) {
  S4Digest ver, issue, inst, chal;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !m || !p || !r || !s || !s9_v2_verifier_id(&ver) ||
      !t1_manifest_matches(m, m->target, &r->site, &p->id, &p->root, p->n, p->rules.t, &ver) ||
      !s5_share_shape(s) || s->index >= p->n || !s5_context(p, &m->site, r) ||
      !s5_allows(p, r->terms.issuer) || !s5_issue_digest(r, &issue) ||
      !same_digest(issue, s->issue) || !same_digest(r->binding, s->binding) ||
      !same_digest(p->keys[s->index], s->key) || s4_read32(s->path + 24) != s->index ||
      s4_verify_bytes(s5_key_tree(p->n), &p->root, &s->key, (Slice){s->path, s->length}) != S4_YES ||
      !s5_instance(&m->site, &inst) || !s5_challenge(r, &inst, s, &chal) ||
      !same_digest(s->challenge, chal)) return 0;
  out->role = H_SHARE;
  out->index = s->index;
  out->manifest = m->digest;
  out->statement = chal;
  out->binding = r->binding;
  out->target = s->key;
  out->response = s->response;
  return 1;
}

int s9_present_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                     const S5View *view) {
  S4Digest ver, stmt, inst;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !m || !p || !view || !s9_v2_verifier_id(&ver) ||
      view->site.mode != 1u || !s5_policy_valid(p) ||
      !t1_manifest_matches(m, m->target, &view->site, &p->id, &p->root, p->n, p->rules.t, &ver) ||
      !same_digest(view->policy, p->id) ||
      !s5_statement(view, &stmt) || !s5_instance(&view->site, &inst)) return 0;
  out->role = H_PRESENT;
  out->manifest = m->digest;
  out->statement = stmt;
  out->binding = view->root;
  out->target = view->message;
  out->site = view->site;
  out->instance = inst;
  out->policy_id = p->id;
  out->key_root = p->root;
  out->checkpoint = view->root;
  out->n = p->n;
  out->t = p->rules.t;
  out->issuer1 = p->rules.issuer;
  out->issuer2 = p->rules.other;
  out->count = view->count;
  return 1;
}

static int s9_pack_exec_frame(S9Claim *out, unsigned role, unsigned n, const Slice *f) {
  unsigned i, at = 4u;
  if (!s5_hash(role, n, f, &out->statement)) return 0;
  memset(out->frame, 0, sizeof out->frame);
  out->frame[0] = S4_VERSION;
  out->frame[1] = S4_SUITE;
  out->frame[2] = (uint8_t)role;
  out->frame[3] = (uint8_t)n;
  for (i = 0; i < n; ++i) {
    if (at + 4u + f[i].n >= sizeof out->frame) return 0;
    s4_u32(out->frame + at, (uint32_t)f[i].n);
    memcpy(out->frame + at + 4u, f[i].data, f[i].n);
    at += 4u + (unsigned)f[i].n;
  }
  out->length = at;
  out->frame[at] = 1u;
  return 1;
}

int s9_propose_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                     const S5Proposal *plan, const S5Host *host, const S8Step *step) {
  S4Digest ver, inst, ev_dig = {{0}};
  const S5Reply *r;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !m || !p || !plan || !host || !step || !s9_v2_verifier_id(&ver) ||
      !t1_manifest_matches(m, T1_TARGET_EVM, &m->site, &p->id, &p->root, p->n, p->rules.t, &ver) ||
      !s5_instance(&m->site, &inst)) return 0;
  r = &plan->effect;
  if (r->events) {
    uint8_t bits[2];
    unsigned mlen = s5_pack_mask(r->after.n, r->event.mask, bits);
    if (!mlen || !s5_hash(H_EVENT, 7, (Slice[]){
          NUMBER(r->event.issuer), NUMBER(r->event.id), DIGEST(r->event.root),
          NUMBER(r->event.t), {bits, mlen}, DIGEST(r->event.commitment),
          DIGEST(r->event.record)}, &ev_dig)) return 0;
  }
  {
    Slice f[13] = {
      DIGEST(inst), DIGEST(p->id), DIGEST(plan->before),
      NUMBER(step->op), NUMBER(host->caller), NUMBER(host->height),
      DIGEST(plan->call), DIGEST(r->after.digest), NUMBER(r->code),
      NUMBER(r->selected), NUMBER(r->writes), NUMBER(r->events), DIGEST(ev_dig)
    };
    if (!s9_pack_exec_frame(out, H_PROPOSE, 13u, f) || out->length != 276u ||
        !same_digest(out->statement, plan->statement)) return 0;
  }
  out->role = H_PROPOSE;
  out->manifest = m->digest;
  out->binding = plan->call;
  out->step = *step;
  return s4_canonical(DIGEST(out->manifest)) && s4_canonical(DIGEST(out->statement)) &&
         s4_canonical(DIGEST(out->binding));
}

int s9_actual_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                    const T1ActualEvidence *act, const S8Step *step) {
  S4Digest ver, inst, want;
  if (out) memset(out, 0, sizeof *out);
  if (!out || !m || !p || !act || !step || !s9_v2_verifier_id(&ver) ||
      !t1_manifest_matches(m, T1_TARGET_EVM, &m->site, &p->id, &p->root, p->n, p->rules.t, &ver) ||
      !s5_instance(&m->site, &inst) || !same_digest(inst, act->instance) ||
      !same_digest(p->id, act->policy) || !t1_actual_digest(act, &want)) return 0;
  {
    Slice f[14] = {
      DIGEST(act->instance), DIGEST(act->policy), DIGEST(act->calldata_digest),
      NUMBER(act->caller), NUMBER(act->height), DIGEST(act->before_root),
      DIGEST(act->after_root), NUMBER(act->code), NUMBER(act->writes),
      NUMBER(act->events), NUMBER(act->gas_limit), NUMBER(act->proposal_ok),
      DIGEST(act->event_digest), DIGEST(act->reply_digest)
    };
    if (!s9_pack_exec_frame(out, H_ACTUAL, 14u, f) || out->length != 312u ||
        !same_digest(out->statement, want)) return 0;
  }
  out->role = H_ACTUAL;
  out->manifest = m->digest;
  out->binding = act->calldata_digest;
  out->step = *step;
  return s4_canonical(DIGEST(out->manifest)) && s4_canonical(DIGEST(out->statement)) &&
         s4_canonical(DIGEST(out->binding));
}

/* ===== Poseidon2 Arithmetic Helpers (exact Suite 3 match) ===== */

static const F s9_diag[12] = {
  GOLD_P - 2, 1, 2, GOLD_P - GOLD_P / 2, 3, 4, GOLD_P / 2, GOLD_P - 3,
  GOLD_P - 4, GOLD_P - GOLD_P / 4, GOLD_P / 4, GOLD_P - GOLD_P / 8
};

static const unsigned r_abs[8] = {2, 5, 9, 12, 16, 19, 23, 26};

static F fp_seventh(F x) {
  F x2 = gold_mul(x, x);
  F x4 = gold_mul(x2, x2);
  return gold_mul(gold_mul(x4, x2), x);
}

static Ext ext_seventh(Ext x) {
  Ext x2 = mul(x, x);
  Ext x4 = mul(x2, x2);
  return mul(mul(x4, x2), x);
}

static void fp_external(F s[12]) {
  F col[4] = {0}, t[12];
  unsigned i, j;
  for (i = 0; i < 12; i += 4) {
    F tot = gold_add(gold_add(s[i], s[i + 1]), gold_add(s[i + 2], s[i + 3]));
    for (j = 0; j < 4; ++j) {
      F nxt = s[i + ((j + 1) & 3u)];
      t[i + j] = gold_add(gold_add(tot, s[i + j]), gold_add(nxt, nxt));
      col[j] = gold_add(col[j], t[i + j]);
    }
  }
  for (i = 0; i < 12; ++i) s[i] = gold_add(t[i], col[i & 3u]);
}

static void fp_internal(F s[12]) {
  F sum = 0;
  unsigned i;
  for (i = 0; i < 12; ++i) sum = gold_add(sum, s[i]);
  for (i = 0; i < 12; ++i) s[i] = gold_add(sum, gold_mul(s9_diag[i], s[i]));
}

static void ext_external(Ext s[12]) {
  Ext col[4], t[12];
  unsigned i, j;
  for (j = 0; j < 4; ++j) col[j] = scalar(0);
  for (i = 0; i < 12; i += 4) {
    Ext tot = add(add(s[i], s[i + 1]), add(s[i + 2], s[i + 3]));
    for (j = 0; j < 4; ++j) {
      Ext nxt = s[i + ((j + 1) & 3u)];
      t[i + j] = add(add(tot, s[i + j]), add(nxt, nxt));
      col[j] = add(col[j], t[i + j]);
    }
  }
  for (i = 0; i < 12; ++i) s[i] = add(t[i], col[i & 3u]);
}

static void ext_internal(Ext s[12]) {
  Ext sum = scalar(0);
  unsigned i;
  for (i = 0; i < 12; ++i) sum = add(sum, s[i]);
  for (i = 0; i < 12; ++i) s[i] = add(sum, scale(s[i], s9_diag[i]));
}

static F pack_lane7(const uint8_t *p) {
  F x = 0;
  unsigned i;
  for (i = 0; i < 7; ++i) x = (x << 8) | p[i];
  return x;
}

static Ext ext_pow_u(Ext x, unsigned n) {
  Ext y = scalar(1);
  while (n) {
    if (n & 1u) y = mul(y, x);
    x = mul(x, x);
    n >>= 1;
  }
  return y;
}

/* Montgomery batch inversion for Ext[n] (all nonzero). */
#define S9_MAX_TERMS 512u

static void ext_batch_inv(const Ext *in, Ext *out, unsigned n) {
  Ext prod[S9_MAX_TERMS], acc;
  unsigned i;
  if (!n) return;
  prod[0] = in[0];
  for (i = 1; i < n; ++i) prod[i] = mul(prod[i - 1], in[i]);
  acc = inverse(prod[n - 1]);
  for (i = n; i-- > 1;) {
    out[i] = mul(acc, prod[i - 1]);
    acc = mul(acc, in[i]);
  }
  out[0] = acc;
}

/* Precomputed domain/barycentric tables per M in {32, 64} and T in {128, 256, 1024}. */
typedef struct {
  int ready;
  F w32[32], w64[64];
  F g128[128], g256[256], g1024[1024];
  F bary_ext32[8], bary_int32[22];
  F bary_ext64[8], bary_int64[22];
} S9Tables;

static S9Tables g_tab;

static void init_bary(const F *wM, const unsigned *rows, unsigned n, F *bary) {
  unsigned i, j;
  for (i = 0; i < n; ++i) {
    F d = 1;
    for (j = 0; j < n; ++j) {
      if (i != j) d = gold_mul(d, gold_sub(wM[rows[i]], wM[rows[j]]));
    }
    bary[i] = gold_inv(d).value;
  }
}

static const unsigned ext_rows32[8] = {1, 2, 3, 4, 27, 28, 29, 30};
static const unsigned ext_rows64[8] = {29, 30, 31, 32, 55, 56, 57, 58};

/* Not thread-safe: the tables are built on first use. The host runs one thread. */
static void ensure_tables(void) {
  unsigned i;
  unsigned int32[22], int64[22];
  F r;
  if (g_tab.ready) return;
  r = root(32); g_tab.w32[0] = 1;
  for (i = 1; i < 32; ++i) g_tab.w32[i] = gold_mul(g_tab.w32[i - 1], r);
  r = root(64); g_tab.w64[0] = 1;
  for (i = 1; i < 64; ++i) g_tab.w64[i] = gold_mul(g_tab.w64[i - 1], r);
  r = root(128); g_tab.g128[0] = 1;
  for (i = 1; i < 128; ++i) g_tab.g128[i] = gold_mul(g_tab.g128[i - 1], r);
  r = root(256); g_tab.g256[0] = 1;
  for (i = 1; i < 256; ++i) g_tab.g256[i] = gold_mul(g_tab.g256[i - 1], r);
  r = root(1024); g_tab.g1024[0] = 1;
  for (i = 1; i < 1024; ++i) g_tab.g1024[i] = gold_mul(g_tab.g1024[i - 1], r);
  for (i = 0; i < 22; ++i) { int32[i] = 5u + i; int64[i] = 33u + i; }
  init_bary(g_tab.w32, ext_rows32, 8, g_tab.bary_ext32);
  init_bary(g_tab.w32, int32, 22, g_tab.bary_int32);
  init_bary(g_tab.w64, ext_rows64, 8, g_tab.bary_ext64);
  init_bary(g_tab.w64, int64, 22, g_tab.bary_int64);
  g_tab.ready = 1;
}

static const F *g_pow_table(unsigned T) {
  return (T == 128u) ? g_tab.g128 : (T == 256u) ? g_tab.g256 : g_tab.g1024;
}

/* Build public H_REQUEST 280-byte template (secret fields zeroed). */
static void build_req_template(const S9Claim *c, uint8_t tpl[280]) {
  memset(tpl, 0, 280);
  tpl[0] = S4_VERSION; tpl[1] = S4_SUITE; tpl[2] = H_REQUEST; tpl[3] = 16;
  s4_u32(tpl + 4, 32); memcpy(tpl + 8, c->site.program.b, 32);
  s4_u32(tpl + 40, 4); s4_u32(tpl + 44, c->site.mode);
  s4_u32(tpl + 48, 4); s4_u32(tpl + 52, c->site.chain);
  s4_u32(tpl + 56, 4); s4_u32(tpl + 60, c->site.contract);
  s4_u32(tpl + 64, 4); s4_u32(tpl + 68, c->site.retained);
  s4_u32(tpl + 72, 4); s4_u32(tpl + 76, c->site.leaves);
  s4_u32(tpl + 80, 32); memcpy(tpl + 84, c->instance.b, 32);
  s4_u32(tpl + 116, 32); memcpy(tpl + 120, c->policy_id.b, 32);
  s4_u32(tpl + 152, 32); memcpy(tpl + 156, c->key_root.b, 32);
  s4_u32(tpl + 188, 4); s4_u32(tpl + 192, c->n);
  s4_u32(tpl + 196, 4); s4_u32(tpl + 200, c->t);
  s4_u32(tpl + 204, 4); /* 208..211 issuer (secret) */
  s4_u32(tpl + 212, 4); /* 216..219 id (secret) */
  s4_u32(tpl + 220, 4); /* 224..227 expiry (secret) */
  s4_u32(tpl + 228, 32);/* 232..263 commitment C (secret) */
  s4_u32(tpl + 264, 4); /* 268..271 aborter (secret) */
  tpl[272] = 1;
}

/* Build public H_RECORD 168-byte template (secret fields zeroed). */
static void build_rec_template(const S9Claim *c, uint8_t tpl[168]) {
  unsigned mlen = (c->n > 8u) ? 2u : 1u;
  unsigned off = 88u + mlen;
  memset(tpl, 0, 168);
  tpl[0] = S4_VERSION; tpl[1] = S4_SUITE; tpl[2] = H_RECORD; tpl[3] = 6;
  s4_u32(tpl + 4, 32);  /* 8..39 binding B (secret) */
  s4_u32(tpl + 40, 32); memcpy(tpl + 44, c->key_root.b, 32);
  s4_u32(tpl + 76, 4);  s4_u32(tpl + 80, c->t);
  s4_u32(tpl + 84, mlen); /* 88..88+mlen-1 mask (secret) */
  s4_u32(tpl + off, 32);  /* off+4..off+35 commitment C (secret) */
  s4_u32(tpl + off + 36, 32); /* off+40..off+71 evidence (secret) */
  tpl[off + 72] = 1;
}

/* ===== Unified AIR Evaluator (shared by prover & independent verifier!) ===== */

typedef struct {
  Ext alpha, pow_a;
  Ext num[S9_MAX_TERMS], den[S9_MAX_TERMS];
  unsigned count;
  Ext grp;
} EvalCtx;

static void ec_init(EvalCtx *e, Ext alpha) {
  e->alpha = alpha;
  e->pow_a = scalar(1);
  e->count = 0;
  e->grp = scalar(0);
}

static void ec_add(EvalCtx *e, Ext v) {
  e->grp = add(e->grp, mul(e->pow_a, v));
  e->pow_a = mul(e->pow_a, e->alpha);
}

/* Set when a constraint group does not fit in S9_MAX_TERMS. s9_air_eval
   clears it at entry and reports it, so a dropped group fails closed. */
static unsigned g_ec_overflow;

static void ec_flush(EvalCtx *e, Ext d) {
  if (e->count < S9_MAX_TERMS) {
    e->num[e->count] = e->grp;
    e->den[e->count] = d;
    ++e->count;
  } else {
    g_ec_overflow = 1u;
  }
  e->grp = scalar(0);
}

static Ext ec_finish(EvalCtx *e) {
  Ext inv[S9_MAX_TERMS], sum = scalar(0);
  unsigned i;
  ext_batch_inv(e->den, inv, e->count);
  for (i = 0; i < e->count; ++i) sum = add(sum, mul(e->num[i], inv[i]));
  return sum;
}

static Ext combine_byte(const Ext *bits) {
  Ext v = scalar(0);
  unsigned k;
  for (k = 0; k < 8; ++k) v = add(v, scale(bits[k], (F)1u << k));
  return v;
}

/* Evaluate Poseidon2 periodic constraints (Mode 0: r0=0, M=32; Mode 1: r0=28, M=64). */
static void eval_poseidon2_periodic(EvalCtx *e, const Ext *cur, const Ext *nxt,
                                    Ext u, unsigned M) {
  const F *wM = (M == 32u) ? g_tab.w32 : g_tab.w64;
  const unsigned *r_ext = (M == 32u) ? ext_rows32 : ext_rows64;
  const F *b_ext = (M == 32u) ? g_tab.bary_ext32 : g_tab.bary_ext64;
  const F *b_int = (M == 32u) ? g_tab.bary_int32 : g_tab.bary_int64;
  unsigned r0 = (M == 32u) ? 0u : 28u;
  unsigned r_int0 = (M == 32u) ? 5u : 33u;
  Ext diffs[30], invs[30], v_ext = scalar(1), v_int = scalar(1);
  Ext wt_ext[8], rc_ext[12], rc_int = scalar(0);
  Ext st[12];
  unsigned k, j;

  for (k = 0; k < 8; ++k) {
    diffs[k] = sub(u, scalar(wM[r_ext[k]]));
    v_ext = mul(v_ext, diffs[k]);
  }
  for (k = 0; k < 22; ++k) {
    diffs[8 + k] = sub(u, scalar(wM[r_int0 + k]));
    v_int = mul(v_int, diffs[8 + k]);
  }
  ext_batch_inv(diffs, invs, 30);

  for (k = 0; k < 8; ++k) wt_ext[k] = scale(mul(v_ext, invs[k]), b_ext[k]);
  for (j = 0; j < 12; ++j) {
    rc_ext[j] = scalar(0);
    for (k = 0; k < 4; ++k)
      rc_ext[j] = add(rc_ext[j], scale(wt_ext[k], rounds[k * 12u + j]));
    for (k = 4; k < 8; ++k)
      rc_ext[j] = add(rc_ext[j], scale(wt_ext[k], rounds[70u + (k - 4u) * 12u + j]));
  }
  for (k = 0; k < 22; ++k) {
    Ext wt = scale(mul(v_int, invs[8 + k]), b_int[k]);
    rc_int = add(rc_int, scale(wt, rounds[48u + k]));
  }

  /* r = r0: initial external linear layer */
  for (j = 0; j < 12; ++j) st[j] = cur[j];
  ext_external(st);
  for (j = 0; j < 12; ++j) ec_add(e, sub(nxt[j], st[j]));
  ec_flush(e, sub(u, scalar(wM[r0])));

  /* External rounds: S-box all 12 lanes + external MDS */
  for (j = 0; j < 12; ++j) st[j] = ext_seventh(add(cur[j], rc_ext[j]));
  ext_external(st);
  for (j = 0; j < 12; ++j) ec_add(e, sub(nxt[j], st[j]));
  ec_flush(e, v_ext);

  /* Internal rounds: S-box lane 0 + internal MDS */
  st[0] = ext_seventh(add(cur[0], rc_int));
  for (j = 1; j < 12; ++j) st[j] = cur[j];
  ext_internal(st);
  for (j = 0; j < 12; ++j) ec_add(e, sub(nxt[j], st[j]));
  ec_flush(e, v_int);
}

/* Mode 0 public execution (PROPOSE, RUN, ACTUAL). */
static Ext eval_exec(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha) {
  const F *gp = g_pow_table(256u);
  const S8Step *p = &c->step;
  const S8State *sx = &p->before, *sy = &p->after;
  unsigned n_blocks = (c->role == H_ACTUAL) ? 6u : 5u;
  unsigned write = p->writes != 0, issue = write && p->op == S5_ISSUE;
  unsigned combine = write && p->op == S5_COMBINE;
  unsigned close = combine || (write && (p->op == S5_ABORT || p->op == S5_EXPIRE));
  unsigned phase = combine ? S5_DONE : p->op == S5_ABORT ? S5_ABORTED :
                   p->op == S5_EXPIRE ? S5_EXPIRED : S5_OPEN;
  Ext u = ext_pow_u(x, 8u);
  EvalCtx e;
  unsigned i, j;

  ec_init(&e, alpha);
  eval_poseidon2_periodic(&e, cur, nxt, u, 32u);

  /* Row 0: block 0 initial absorbed state + complete S8Step transition check */
  for (j = 0; j < 8; ++j) ec_add(&e, sub(cur[j], scalar(pack_lane7(c->frame + j * 7u))));
  for (j = 8; j < 12; ++j) ec_add(&e, cur[j]);
  {
    Ext selected = scalar(0), writes = scalar(write ? S5_HEADER_WRITE : 0u);
    Ext used = nxt[12], reserved = nxt[13], count = nxt[14], next = nxt[15];
    ec_add(&e, sub(used, scalar(sx->used)));
    ec_add(&e, sub(reserved, scalar(sx->reserved)));
    ec_add(&e, sub(count, scalar(sx->count)));
    ec_add(&e, sub(next, scalar(sy->count)));
    ec_add(&e, sub(scalar(sy->used), add(used, scalar(issue))));
    ec_add(&e, sub(add(scalar(sy->reserved), scalar(close)), add(reserved, scalar(issue))));
    ec_add(&e, sub(next, add(count, scalar(combine))));
    ec_add(&e, sub(scalar(p->events), scalar(combine)));
    ec_add(&e, scalar(write && (p->code || p->op < S5_ISSUE || p->op > S5_EXPIRE)));
    if (combine) {
      if (!sy->count || sy->count > S5_LEAVES) ec_add(&e, scalar(1));
      else writes = add(writes, scalar(1u << (S5_SLOTS + sy->count - 1u)));
    }
    for (i = 0; i < S5_SLOTS; ++i) {
      Ext b = cur[12 + i];
      Ext old = scalar(sx->phase[i]);
      Ext change = mul(b, sub(scalar(phase), old));
      Ext bit = scalar((p->op == S5_SHARE && p->index < 16u) ? (1u << p->index) : 0u);
      ec_add(&e, mul(b, sub(b, scalar(1))));
      ec_add(&e, mul(b, sub(scalar(i + 1u), scalar(p->selected))));
      ec_add(&e, mul(b, sub(old, scalar(issue ? S5_EMPTY : S5_OPEN))));
      ec_add(&e, sub(scalar(sy->phase[i]), add(old, change)));
      ec_add(&e, sub(scalar(sy->mask[i]), add(scalar(sx->mask[i]), mul(b, bit))));
      ec_add(&e, sub(scalar(sy->position[i]), add(scalar(sx->position[i]), combine ? mul(b, next) : scalar(0))));
      writes = add(writes, scale(b, 1u << i));
      selected = add(selected, b);
    }
    ec_add(&e, sub(selected, scalar(write)));
    ec_add(&e, sub(writes, scalar(p->writes)));
  }
  ec_flush(&e, sub(x, scalar(gp[0])));

  /* Block chaining p -> p+1 */
  for (i = 0; i + 1u < n_blocks; ++i) {
    for (j = 0; j < 8; ++j)
      ec_add(&e, sub(sub(nxt[j], cur[j]), scalar(pack_lane7(c->frame + (i + 1u) * 56u + j * 7u))));
    for (j = 8; j < 12; ++j) ec_add(&e, sub(nxt[j], cur[j]));
    ec_flush(&e, sub(x, scalar(gp[32u * i + 31u])));
  }

  /* Final digest output at end of last active block */
  for (j = 0; j < 4; ++j)
    ec_add(&e, sub(cur[j], scalar(gold_decode(c->statement.b + 8u * j, 8).value)));
  ec_flush(&e, sub(x, scalar(gp[32u * n_blocks - 1u])));

  return ec_finish(&e);
}

/* Mode 1 shared periodic absorb + permute constraints (M = 64). */
static void eval_mode1_periodic(EvalCtx *e, const Ext *cur, const Ext *nxt,
                                Ext x, Ext u, unsigned T,
                                Ext cb0, Ext cb1, Ext nb0, Ext nb1) {
  const F *w64 = g_tab.w64;
  Ext zh = sub(ext_pow_u(x, T), scalar(1));
  Ext v_start = scalar(1), v_cont = scalar(1), v_sw = scalar(1), v_abs = scalar(1), v_hold = scalar(1);
  unsigned k, j, r;

  /* 16 bit booleanity constraints on all rows */
  for (k = 0; k < 16; ++k) ec_add(e, mul(cur[12 + k], sub(cur[12 + k], scalar(1))));
  ec_flush(e, zh);

  /* Accumulator start (r = 0, 7, 14, 21) */
  for (k = 0; k < 4; ++k) v_start = mul(v_start, sub(u, scalar(w64[7u * k])));
  ec_add(e, sub(cur[28], add(scale(cb0, 256u), cb1)));
  ec_flush(e, v_start);

  /* Accumulator continue (d in {0, 1, 3, 4} for each k = 0..3) */
  for (k = 0; k < 4; ++k) {
    v_cont = mul(v_cont, sub(u, scalar(w64[7u * k + 0u])));
    v_cont = mul(v_cont, sub(u, scalar(w64[7u * k + 1u])));
    v_cont = mul(v_cont, sub(u, scalar(w64[7u * k + 3u])));
    v_cont = mul(v_cont, sub(u, scalar(w64[7u * k + 4u])));
  }
  ec_add(e, sub(nxt[28], add(scale(cur[28], 65536u), add(scale(nb0, 256u), nb1))));
  ec_flush(e, v_cont);

  /* Accumulator switch to odd lane (r = 2, 9, 16, 23) */
  for (k = 0; k < 4; ++k) v_sw = mul(v_sw, sub(u, scalar(w64[7u * k + 2u])));
  ec_add(e, sub(nxt[28], nb1));
  ec_flush(e, v_sw);

  /* State constancy on r = 0..27 (except each lane's single absorption row r_abs[j]) */
  for (r = 0; r < 28u; ++r) v_abs = mul(v_abs, sub(u, scalar(w64[r])));
  for (j = 0; j < 8; ++j)
    ec_add(e, mul(sub(nxt[j], cur[j]), sub(u, scalar(w64[r_abs[j]]))));
  for (j = 8; j < 12; ++j) ec_add(e, sub(nxt[j], cur[j]));
  ec_flush(e, v_abs);

  /* 8 lane absorption updates at r = r_abs[j] */
  for (j = 0; j < 8; ++j) {
    Ext lane = (j & 1u)
      ? add(scale(cur[28], 65536u), add(scale(nb0, 256u), nb1))
      : add(scale(cur[28], 256u), nb0);
    ec_add(e, sub(sub(nxt[j], cur[j]), lane));
    ec_flush(e, sub(u, scalar(w64[r_abs[j]])));
  }

  /* Poseidon2 permutation on r = 28..58 */
  eval_poseidon2_periodic(e, cur, nxt, u, 64u);

  /* Post-permutation hold on r = 59..62 */
  for (r = 59u; r <= 62u; ++r) v_hold = mul(v_hold, sub(u, scalar(w64[r])));
  for (j = 0; j < 12; ++j) ec_add(e, sub(nxt[j], cur[j]));
  ec_flush(e, v_hold);
}

/* Helper macros/functions for Mode 1 boundary constraints. */
static void check_start_zero(EvalCtx *e, const Ext *cur, Ext x, F gx) {
  unsigned j;
  for (j = 0; j < 12; ++j) ec_add(e, cur[j]);
  ec_flush(e, sub(x, scalar(gx)));
}

static void check_chain(EvalCtx *e, const Ext *cur, const Ext *nxt, Ext x, F gx) {
  unsigned j;
  for (j = 0; j < 12; ++j) ec_add(e, sub(nxt[j], cur[j]));
  ec_flush(e, sub(x, scalar(gx)));
}

static void check_pub_lane(EvalCtx *e, const Ext *cur, const Ext *nxt,
                           unsigned j, F lane_val, Ext x, F gx) {
  ec_add(e, sub(sub(nxt[j], cur[j]), scalar(lane_val)));
  ec_flush(e, sub(x, scalar(gx)));
}

static void check_pub_lane_and_nb1(EvalCtx *e, const Ext *cur, const Ext *nxt,
                                   Ext nb1, unsigned j, F lane_val, uint8_t b1, Ext x, F gx) {
  ec_add(e, sub(sub(nxt[j], cur[j]), scalar(lane_val)));
  ec_add(e, sub(nb1, scalar(b1)));
  ec_flush(e, sub(x, scalar(gx)));
}

static void check_pub_bytes(EvalCtx *e, Ext cb0, Ext cb1, unsigned mask,
                            uint8_t c0, uint8_t c1, Ext x, F gx) {
  if (mask & 1u) ec_add(e, sub(cb0, scalar(c0)));
  if (mask & 2u) ec_add(e, sub(cb1, scalar(c1)));
  ec_flush(e, sub(x, scalar(gx)));
}

/* Check 1 canonical 8-byte limb at EVEN row r (b0(r)..b1(r+3)), optionally == cur[target_col].
   Uses wacc_col (hi carry) and aux_col (inv_d at r+2). */
static void eval_limb_even(EvalCtx *e, const Ext *cur, const Ext *nxt,
                           Ext cb0, Ext cb1, Ext nb0, Ext nb1,
                           unsigned wacc_col, unsigned aux_col,
                           int has_target, unsigned target_col,
                           Ext x, const F *gp, unsigned row) {
  Ext hi = add(scale(cb0, 16777216u), add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1)));
  /* row + 0: wacc = hi, nxt_wacc = wacc */
  ec_add(e, sub(cur[wacc_col], hi));
  ec_add(e, sub(nxt[wacc_col], cur[wacc_col]));
  ec_flush(e, sub(x, scalar(gp[row])));
  /* row + 1: nxt_wacc = wacc */
  ec_add(e, sub(nxt[wacc_col], cur[wacc_col]));
  ec_flush(e, sub(x, scalar(gp[row + 1u])));
  /* row + 2: lo from cur/nxt bytes, canonicality & optional equality */
  {
    Ext lo = hi; /* same formula evaluated at row+2 */
    ec_add(e, sub(mul(sub(scalar(UINT32_MAX), cur[wacc_col]), cur[aux_col]), lo));
    if (has_target) {
      Ext limb = add(scale(cur[wacc_col], UINT64_C(4294967296)), lo);
      ec_add(e, sub(limb, cur[target_col]));
    }
    ec_flush(e, sub(x, scalar(gp[row + 2u])));
  }
}

/* Check 1 canonical 8-byte limb at ODD offset starting at (row, b1)..(row+4, b0).
   gate_mode: 0 = unconditional equality, 1 = gated by (1 - cur[gate_col]), 2 = gated by cur[gate_col]. */
static void eval_limb_odd(EvalCtx *e, const Ext *cur, const Ext *nxt,
                          Ext cb1, Ext nb0, Ext nb1,
                          unsigned wacc_col, unsigned aux_col,
                          unsigned target_col, unsigned gate_mode, unsigned gate_col,
                          Ext x, const F *gp, unsigned row) {
  Ext top3 = add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1));
  /* row + 0: nxt_wacc = top3(hi) */
  ec_add(e, sub(nxt[wacc_col], top3));
  ec_flush(e, sub(x, scalar(gp[row])));
  /* row + 1: nxt_wacc = 256*cur_wacc + nxt_b0 = full hi */
  ec_add(e, sub(nxt[wacc_col], add(scale(cur[wacc_col], 256u), nb0)));
  ec_flush(e, sub(x, scalar(gp[row + 1u])));
  /* row + 2: nxt_wacc = cur_wacc (hi), nxt_aux = top3(lo) */
  ec_add(e, sub(nxt[wacc_col], cur[wacc_col]));
  ec_add(e, sub(nxt[aux_col], top3));
  ec_flush(e, sub(x, scalar(gp[row + 2u])));
  /* row + 3: lo = 256*cur_aux + nxt_b0; canonicality with nxt_aux; gated equality */
  {
    Ext lo = add(scale(cur[aux_col], 256u), nb0);
    Ext limb = add(scale(cur[wacc_col], UINT64_C(4294967296)), lo);
    Ext diff = sub(limb, cur[target_col]);
    ec_add(e, sub(mul(sub(scalar(UINT32_MAX), cur[wacc_col]), nxt[aux_col]), lo));
    if (gate_mode == 1u) diff = mul(sub(scalar(1), cur[gate_col]), diff);
    else if (gate_mode == 2u) diff = mul(cur[gate_col], diff);
    ec_add(e, diff);
    ec_flush(e, sub(x, scalar(gp[row + 3u])));
  }
}

/* Role 1: ISSUE (T = 128, P = 2, M = 64, W = 31). */
static Ext eval_issue(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha) {
  static const uint8_t hdr0[7] = {S4_VERSION, S4_SUITE, H_COMMIT, 2, 0, 0, 0};
  const F *gp = g_pow_table(128u);
  Ext u = ext_pow_u(x, 2u);
  Ext cb0 = combine_byte(cur + 12), cb1 = combine_byte(cur + 20);
  Ext nb0 = combine_byte(nxt + 12), nb1 = combine_byte(nxt + 20);
  EvalCtx e;
  unsigned j, l;

  ec_init(&e, alpha);
  eval_mode1_periodic(&e, cur, nxt, x, u, 128u, cb0, cb1, nb0, nb1);

  /* Block 0 */
  check_start_zero(&e, cur, x, gp[0]);
  check_pub_lane_and_nb1(&e, cur, nxt, nb1, 0, pack_lane7(hdr0), 32, x, gp[2]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[20]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[21]);
  for (l = 0; l < 4u; ++l)
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 29u, 30u, 0, 0, x, gp, 4u + 4u * l);
  check_chain(&e, cur, nxt, x, gp[63]);

  /* Block 1 */
  check_pub_bytes(&e, cb0, cb1, 1u, 1, 0, x, gp[64 + 10]);
  for (j = 3u; j < 8u; ++j) check_pub_lane(&e, cur, nxt, j, 0, x, gp[64 + r_abs[j]]);
  for (j = 0; j < 4u; ++j)
    ec_add(&e, sub(cur[j], scalar(gold_decode(c->target.b + 8u * j, 8).value)));
  ec_flush(&e, sub(x, scalar(gp[64 + 59])));

  return ec_finish(&e);
}

/* Role 2: SHARE (T = 256, P = 4, M = 64, W = 35). */
static Ext eval_share(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha) {
  static const uint8_t hdr_key[7] = {S4_VERSION, S4_SUITE, H_KEY, 1, 0, 0, 0};
  static const uint8_t hdr_rsp[7] = {S4_VERSION, S4_SUITE, H_RESPONSE, 3, 0, 0, 0};
  uint8_t idx_lane[7] = {0, 0, 4, 0, 0, 0, (uint8_t)c->index};
  static const uint8_t pad_lane[7] = {1, 0, 0, 0, 0, 0, 0};
  const F *gp = g_pow_table(256u);
  Ext u = ext_pow_u(x, 4u), zh = sub(ext_pow_u(x, 256u), scalar(1));
  Ext cb0 = combine_byte(cur + 12), cb1 = combine_byte(cur + 20);
  Ext nb0 = combine_byte(nxt + 12), nb1 = combine_byte(nxt + 20);
  EvalCtx e;
  unsigned j, k;

  ec_init(&e, alpha);
  eval_mode1_periodic(&e, cur, nxt, x, u, 256u, cb0, cb1, nb0, nb1);

  /* carry[0..4] constant across rows 0..254 */
  {
    Ext exempt = sub(x, scalar(gp[255]));
    for (k = 0; k < 5u; ++k) ec_add(&e, mul(sub(nxt[29 + k], cur[29 + k]), exempt));
    ec_flush(&e, zh);
  }

  /* Block 0: H_KEY(sk) */
  check_start_zero(&e, cur, x, gp[0]);
  check_pub_lane_and_nb1(&e, cur, nxt, nb1, 0, pack_lane7(hdr_key), 32, x, gp[2]);
  check_pub_bytes(&e, cb0, cb1, 3u, 1, 0, x, gp[20]);
  check_pub_lane(&e, cur, nxt, 6, 0, x, gp[r_abs[6]]);
  check_pub_lane(&e, cur, nxt, 7, 0, x, gp[r_abs[7]]);
  for (k = 0; k < 5u; ++k) ec_add(&e, sub(cur[1 + k], cur[29 + k]));
  ec_flush(&e, sub(x, scalar(gp[28])));
  for (j = 0; j < 4u; ++j)
    ec_add(&e, sub(cur[j], scalar(gold_decode(c->target.b + 8u * j, 8).value)));
  ec_flush(&e, sub(x, scalar(gp[59])));

  /* Block 1: H_RESPONSE(sk, B, idx) part 1 */
  check_start_zero(&e, cur, x, gp[64]);
  check_pub_lane_and_nb1(&e, cur, nxt, nb1, 0, pack_lane7(hdr_rsp), 32, x, gp[64 + 2]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[64 + 20]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[64 + 21]);
  check_pub_bytes(&e, cb0, cb1, 3u, c->binding.b[0], c->binding.b[1], x, gp[64 + 22]);
  check_pub_bytes(&e, cb0, cb1, 3u, c->binding.b[2], c->binding.b[3], x, gp[64 + 23]);
  check_pub_bytes(&e, cb0, cb1, 1u, c->binding.b[4], 0, x, gp[64 + 24]);
  check_pub_lane(&e, cur, nxt, 7, pack_lane7(c->binding.b + 5), x, gp[64 + r_abs[7]]);
  for (k = 0; k < 4u; ++k) ec_add(&e, sub(cur[1 + k], cur[29 + k]));
  ec_add(&e, sub(cur[5], sub(cur[33], scalar(256u))));
  ec_flush(&e, sub(x, scalar(gp[64 + 28])));
  check_chain(&e, cur, nxt, x, gp[64 + 63]);

  /* Block 2: H_RESPONSE part 2 */
  check_pub_lane(&e, cur, nxt, 0, pack_lane7(c->binding.b + 12), x, gp[128 + r_abs[0]]);
  check_pub_lane(&e, cur, nxt, 1, pack_lane7(c->binding.b + 19), x, gp[128 + r_abs[1]]);
  check_pub_bytes(&e, cb0, cb1, 3u, c->binding.b[26], c->binding.b[27], x, gp[128 + 7]);
  check_pub_bytes(&e, cb0, cb1, 3u, c->binding.b[28], c->binding.b[29], x, gp[128 + 8]);
  check_pub_bytes(&e, cb0, cb1, 3u, c->binding.b[30], c->binding.b[31], x, gp[128 + 9]);
  check_pub_bytes(&e, cb0, cb1, 1u, 0, 0, x, gp[128 + 10]);
  check_pub_lane(&e, cur, nxt, 3, pack_lane7(idx_lane), x, gp[128 + r_abs[3]]);
  check_pub_lane(&e, cur, nxt, 4, pack_lane7(pad_lane), x, gp[128 + r_abs[4]]);
  check_pub_lane(&e, cur, nxt, 5, 0, x, gp[128 + r_abs[5]]);
  check_pub_lane(&e, cur, nxt, 6, 0, x, gp[128 + r_abs[6]]);
  check_pub_lane(&e, cur, nxt, 7, 0, x, gp[128 + r_abs[7]]);
  for (j = 0; j < 4u; ++j)
    ec_add(&e, sub(cur[j], scalar(gold_decode(c->response.b + 8u * j, 8).value)));
  ec_flush(&e, sub(x, scalar(gp[128 + 59])));

  return ec_finish(&e);
}

/* Role 3: Private Chain PRESENT (T = 1024, P = 16, M = 64, W = 41, ZERO batch!). */
static Ext eval_present(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha) {
  static const uint8_t hdr_leaf[7] = {S4_VERSION, S4_SUITE, H_LEAF, 3, 0, 0, 0};
  static const uint8_t hdr_node[7] = {S4_VERSION, S4_SUITE, H_NODE, 4, 0, 0, 0};
  static const uint8_t node_l1[7] = {1, H_CHECKPOINT, 0, 0, 0, 4, 0};
  uint8_t com_blk0[56], req_tpl[280], rec_tpl[168];
  const F *gp = g_pow_table(1024u);
  const F *w64 = g_tab.w64;
  Ext u = ext_pow_u(x, 16u), zh = sub(ext_pow_u(x, 1024u), scalar(1));
  Ext cb0 = combine_byte(cur + 12), cb1 = combine_byte(cur + 20);
  Ext nb0 = combine_byte(nxt + 12), nb1 = combine_byte(nxt + 20);
  unsigned mlen = (c->n > 8u) ? 2u : 1u;
  EvalCtx e;
  unsigned j, k, l, r, lvl;

  /* Prepare public frame templates */
  memset(com_blk0, 0, sizeof com_blk0);
  com_blk0[0] = S4_VERSION; com_blk0[1] = S4_SUITE; com_blk0[2] = H_COMMIT; com_blk0[3] = 2;
  s4_u32(com_blk0 + 4, 32); memcpy(com_blk0 + 8, c->target.b, 32);
  s4_u32(com_blk0 + 40, 32);
  build_req_template(c, req_tpl);
  build_rec_template(c, rec_tpl);

  ec_init(&e, alpha);
  eval_mode1_periodic(&e, cur, nxt, x, u, 1024u, cb0, cb1, nb0, nb1);

  /* Global constancy: C_reg[29..32], bit0_reg[39], bit1_reg[40] across 0..1022 */
  {
    Ext ex_last = sub(x, scalar(gp[1023]));
    for (k = 0; k < 4u; ++k) ec_add(&e, mul(sub(nxt[29 + k], cur[29 + k]), ex_last));
    ec_add(&e, mul(sub(nxt[39], cur[39]), ex_last));
    ec_add(&e, mul(sub(nxt[40], cur[40]), ex_last));
    /* pipe[33..36] constant except at the 6 handoff rows + wrap 1023 */
    {
      static const unsigned ex_pipe[6] = {
        6u * 64u + 58u, 8u * 64u + 15u, 8u * 64u + 16u,
        9u * 64u + 58u, 10u * 64u + 58u, 12u * 64u + 58u
      };
      Ext ex = ex_last;
      for (k = 0; k < 6u; ++k) ex = mul(ex, sub(x, scalar(gp[ex_pipe[k]])));
      for (k = 0; k < 4u; ++k) ec_add(&e, mul(sub(nxt[33 + k], cur[33 + k]), ex));
    }
    ec_flush(&e, zh);

    /* wacc[37] carried unchanged across r = 28..63 of every block (except row 1023) */
    {
      Ext v_carry = scalar(1);
      for (r = 28u; r < 64u; ++r) v_carry = mul(v_carry, sub(u, scalar(w64[r])));
      ec_add(&e, mul(sub(nxt[37], cur[37]), ex_last));
      ec_flush(&e, v_carry);
    }
  }

  /* ---- Hash 1: Blocks 0..1: C = H_COMMIT(pub_message, priv_coins) ---- */
  check_start_zero(&e, cur, x, gp[0]);
  for (j = 0; j < 6u; ++j) check_pub_lane(&e, cur, nxt, j, pack_lane7(com_blk0 + 7u * j), x, gp[r_abs[j]]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[21]);
  check_chain(&e, cur, nxt, x, gp[63]);
  check_pub_bytes(&e, cb0, cb1, 1u, 1, 0, x, gp[64 + 10]);
  for (j = 3u; j < 8u; ++j) check_pub_lane(&e, cur, nxt, j, 0, x, gp[64 + r_abs[j]]);
  for (j = 0; j < 4u; ++j) ec_add(&e, sub(cur[j], cur[29 + j]));
  ec_flush(&e, sub(x, scalar(gp[64 + 59])));

  /* ---- Hash 2: Blocks 2..6: B = H_REQUEST(...) ---- */
  /* Block 2: 56 public bytes checked in one point at r = 28 */
  check_start_zero(&e, cur, x, gp[2 * 64]);
  for (j = 0; j < 8u; ++j) ec_add(&e, sub(cur[j], scalar(pack_lane7(req_tpl + 7u * j))));
  ec_flush(&e, sub(x, scalar(gp[2 * 64 + 28])));
  check_chain(&e, cur, nxt, x, gp[2 * 64 + 63]);

  /* Blocks 3 & 4: all 16 lanes public */
  for (j = 0; j < 8u; ++j) check_pub_lane(&e, cur, nxt, j, pack_lane7(req_tpl + 56u + 7u * j), x, gp[3 * 64 + r_abs[j]]);
  check_chain(&e, cur, nxt, x, gp[3 * 64 + 63]);
  for (j = 0; j < 8u; ++j) check_pub_lane(&e, cur, nxt, j, pack_lane7(req_tpl + 112u + 7u * j), x, gp[4 * 64 + r_abs[j]]);
  check_chain(&e, cur, nxt, x, gp[4 * 64 + 63]);

  /* Block 5: public prefix + priv_issuer (in policy) + priv_id (!= 0) */
  for (j = 0; j < 5u; ++j) check_pub_lane(&e, cur, nxt, j, pack_lane7(req_tpl + 168u + 7u * j), x, gp[5 * 64 + r_abs[j]]);
  check_pub_bytes(&e, cb0, cb1, 2u, 0, req_tpl[203], x, gp[5 * 64 + 17]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[5 * 64 + 18]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 4, x, gp[5 * 64 + 19]);
  {
    Ext u32v = add(scale(cb0, 16777216u), add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1)));
    if (c->issuer2)
      ec_add(&e, mul(sub(u32v, scalar(c->issuer1)), sub(u32v, scalar(c->issuer2))));
    else
      ec_add(&e, sub(u32v, scalar(c->issuer1)));
    ec_flush(&e, sub(x, scalar(gp[5 * 64 + 20])));
  }
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[5 * 64 + 22]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 4, x, gp[5 * 64 + 23]);
  {
    Ext u32v = add(scale(cb0, 16777216u), add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1)));
    ec_add(&e, sub(mul(u32v, cur[38]), scalar(1)));
    ec_flush(&e, sub(x, scalar(gp[5 * 64 + 24])));
  }
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[5 * 64 + 26]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 4, x, gp[5 * 64 + 27]);
  check_chain(&e, cur, nxt, x, gp[5 * 64 + 63]);

  /* Block 6: priv_expiry + priv_C (== C_reg) + priv_aborter (!= 0) + pad -> pipe = B */
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[6 * 64 + 2]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[6 * 64 + 3]);
  for (l = 0; l < 4u; ++l)
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 37u, 38u, 1, 29u + l, x, gp, 6u * 64u + 4u + 4u * l);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[6 * 64 + 20]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 4, x, gp[6 * 64 + 21]);
  {
    Ext u32v = add(scale(cb0, 16777216u), add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1)));
    ec_add(&e, sub(mul(u32v, cur[38]), scalar(1)));
    ec_flush(&e, sub(x, scalar(gp[6 * 64 + 22])));
  }
  check_pub_bytes(&e, cb0, cb1, 1u, 1, 0, x, gp[6 * 64 + 24]);
  check_pub_lane(&e, cur, nxt, 7, 0, x, gp[6 * 64 + r_abs[7]]);
  for (j = 0; j < 4u; ++j) ec_add(&e, sub(cur[33 + j], cur[j]));
  ec_flush(&e, sub(x, scalar(gp[6 * 64 + 59])));

  /* ---- Hash 3: Blocks 7..9: rec = H_RECORD(priv_B, key_root, t, priv_mask, priv_C, priv_ev) ---- */
  check_start_zero(&e, cur, x, gp[7 * 64]);
  check_pub_lane_and_nb1(&e, cur, nxt, nb1, 0, pack_lane7(rec_tpl), 32, x, gp[7 * 64 + 2]);
  for (l = 0; l < 4u; ++l)
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 37u, 38u, 1, 33u + l, x, gp, 7u * 64u + 4u + 4u * l);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[7 * 64 + 20]);
  check_pub_lane(&e, cur, nxt, 6, pack_lane7(rec_tpl + 42), x, gp[7 * 64 + r_abs[6]]);
  check_pub_lane(&e, cur, nxt, 7, pack_lane7(rec_tpl + 49), x, gp[7 * 64 + r_abs[7]]);
  check_chain(&e, cur, nxt, x, gp[7 * 64 + 63]);

  for (j = 0; j < 4u; ++j) check_pub_lane(&e, cur, nxt, j, pack_lane7(rec_tpl + 56u + 7u * j), x, gp[8 * 64 + r_abs[j]]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[8 * 64 + 14]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, (uint8_t)mlen, x, gp[8 * 64 + 15]);
  /* Row (8, 16): priv_mask spare bits == 0, popcount >= t via slack pipe[33..36] */
  {
    Ext pop = scalar(0), slack = scalar(0);
    for (k = 0; k < 8u; ++k) {
      if (k < c->n) pop = add(pop, cur[12 + k]);
      else ec_add(&e, cur[12 + k]);
    }
    if (mlen == 2u) {
      for (k = 0; k < 8u; ++k) {
        if (8u + k < c->n) pop = add(pop, cur[20 + k]);
        else ec_add(&e, cur[20 + k]);
      }
    } else {
      ec_add(&e, cb1); /* byte 89 == 0 (first byte of len(32)) */
    }
    for (k = 0; k < 4u; ++k) {
      ec_add(&e, mul(cur[33 + k], sub(cur[33 + k], scalar(1))));
      slack = add(slack, scale(cur[33 + k], 1u << k));
    }
    ec_add(&e, sub(sub(pop, scalar(c->t)), slack));
    ec_flush(&e, sub(x, scalar(gp[8 * 64 + 16])));
  }
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[8 * 64 + 17]);
  if (mlen == 1u) {
    check_pub_bytes(&e, cb0, cb1, 1u, 32, 0, x, gp[8 * 64 + 18]);
    eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 29u, 0, 0, x, gp, 8u * 64u + 18u);
    eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 30u, 0, 0, x, gp, 8u * 64u + 22u);
    /* Cross-block Limb 2 of C (bytes 109..116) */
    ec_add(&e, sub(nxt[37], add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1))));
    ec_flush(&e, sub(x, scalar(gp[8 * 64 + 26])));
    ec_add(&e, sub(nxt[37], cur[37]));
    ec_flush(&e, sub(x, scalar(gp[8 * 64 + 27])));
    check_chain(&e, cur, nxt, x, gp[8 * 64 + 63]);
    ec_add(&e, sub(nxt[37], add(scale(cur[37], 256u), cb0)));
    ec_add(&e, sub(nxt[38], add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1))));
    ec_flush(&e, sub(x, scalar(gp[9 * 64 + 0])));
    {
      Ext lo = add(scale(cur[38], 256u), nb0);
      Ext limb = add(scale(cur[37], UINT64_C(4294967296)), lo);
      ec_add(&e, sub(mul(sub(scalar(UINT32_MAX), cur[37]), nxt[38]), lo));
      ec_add(&e, sub(limb, cur[31]));
      ec_flush(&e, sub(x, scalar(gp[9 * 64 + 1])));
    }
    eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 32u, 0, 0, x, gp, 9u * 64u + 2u);
    check_pub_bytes(&e, cb0, cb1, 2u, 0, 0, x, gp[9 * 64 + 6]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[9 * 64 + 7]);
    check_pub_bytes(&e, cb0, cb1, 1u, 32, 0, x, gp[9 * 64 + 8]);
    check_pub_lane(&e, cur, nxt, 7, pack_lane7(rec_tpl + 161), x, gp[9 * 64 + r_abs[7]]);
  } else {
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[8 * 64 + 18]);
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 37u, 38u, 1, 29u, x, gp, 8u * 64u + 19u);
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 37u, 38u, 1, 30u, x, gp, 8u * 64u + 23u);
    /* Cross-block Limb 2 of C (bytes 110..117) */
    ec_add(&e, sub(nxt[37], add(scale(cb0, 256u), cb1)));
    ec_flush(&e, sub(x, scalar(gp[8 * 64 + 27])));
    check_chain(&e, cur, nxt, x, gp[8 * 64 + 63]);
    ec_add(&e, sub(nxt[37], add(scale(cur[37], 65536u), add(scale(cb0, 256u), cb1))));
    ec_flush(&e, sub(x, scalar(gp[9 * 64 + 0])));
    {
      Ext lo = add(scale(cb0, 16777216u), add(scale(cb1, 65536u), add(scale(nb0, 256u), nb1)));
      Ext limb = add(scale(cur[37], UINT64_C(4294967296)), lo);
      ec_add(&e, sub(mul(sub(scalar(UINT32_MAX), cur[37]), cur[38]), lo));
      ec_add(&e, sub(limb, cur[31]));
      ec_flush(&e, sub(x, scalar(gp[9 * 64 + 1])));
    }
    eval_limb_even(&e, cur, nxt, cb0, cb1, nb0, nb1, 37u, 38u, 1, 32u, x, gp, 9u * 64u + 3u);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[9 * 64 + 7]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 32, x, gp[9 * 64 + 8]);
    check_pub_bytes(&e, cb0, cb1, 3u, 1, 0, x, gp[9 * 64 + 25]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[9 * 64 + 26]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[9 * 64 + 27]);
  }
  for (j = 0; j < 4u; ++j) ec_add(&e, sub(cur[33 + j], cur[j]));
  ec_flush(&e, sub(x, scalar(gp[9 * 64 + 59])));

  /* ---- Hash 4: Block 10: node0 = H_LEAF(H_CHECKPOINT, priv_pos, priv_rec) ---- */
  check_start_zero(&e, cur, x, gp[10 * 64]);
  check_pub_lane_and_nb1(&e, cur, nxt, nb1, 0, pack_lane7(hdr_leaf), 1, x, gp[10 * 64 + 2]);
  check_pub_bytes(&e, cb0, cb1, 3u, H_CHECKPOINT, 0, x, gp[10 * 64 + 4]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[10 * 64 + 5]);
  check_pub_bytes(&e, cb0, cb1, 3u, 4, 0, x, gp[10 * 64 + 6]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[10 * 64 + 7]);
  /* Row (10, 8): priv_pos = b0[0] + 2*b0[1] < c->count, bind bit0_reg & bit1_reg */
  {
    for (k = 2u; k < 8u; ++k) ec_add(&e, cur[12 + k]);
    ec_add(&e, sub(cur[39], cur[12]));
    ec_add(&e, sub(cur[40], cur[13]));
    if (c->count == 1u) { ec_add(&e, cur[12]); ec_add(&e, cur[13]); }
    else if (c->count == 2u) { ec_add(&e, cur[13]); }
    else if (c->count == 3u) { ec_add(&e, mul(cur[12], cur[13])); }
    ec_add(&e, cb1); /* byte 17 == 0 */
    ec_flush(&e, sub(x, scalar(gp[10 * 64 + 8])));
  }
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[10 * 64 + 9]);
  check_pub_bytes(&e, cb0, cb1, 1u, 32, 0, x, gp[10 * 64 + 10]);
  for (l = 0; l < 4u; ++l)
    eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 33u + l, 0, 0, x, gp, 10u * 64u + 10u + 4u * l);
  check_pub_bytes(&e, cb0, cb1, 2u, 0, 1, x, gp[10 * 64 + 26]);
  check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[10 * 64 + 27]);
  for (j = 0; j < 4u; ++j) ec_add(&e, sub(cur[33 + j], cur[j]));
  if (c->count == 1u) {
    for (j = 0; j < 4u; ++j)
      ec_add(&e, sub(cur[j], scalar(gold_decode(c->checkpoint.b + 8u * j, 8).value)));
  }
  ec_flush(&e, sub(x, scalar(gp[10 * 64 + 59])));

  /* ---- Hashes 5 & 6: Blocks 11..14: H_NODE level 0 & level 1 ---- */
  for (lvl = 0; lvl < 2u; ++lvl) {
    unsigned p0 = 11u + 2u * lvl, p1 = p0 + 1u, bcol = 39u + lvl;
    check_start_zero(&e, cur, x, gp[p0 * 64]);
    check_pub_lane(&e, cur, nxt, 0, pack_lane7(hdr_node), x, gp[p0 * 64 + 2]);
    check_pub_lane(&e, cur, nxt, 1, pack_lane7(node_l1), x, gp[p0 * 64 + 5]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[p0 * 64 + 7]);
    check_pub_bytes(&e, cb0, cb1, 3u, (uint8_t)lvl, 0, x, gp[p0 * 64 + 8]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[p0 * 64 + 9]);
    check_pub_bytes(&e, cb0, cb1, 1u, 32, 0, x, gp[p0 * 64 + 10]);
    for (l = 0; l < 4u; ++l)
      eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 33u + l, 1u, bcol, x, gp, p0 * 64u + 10u + 4u * l);
    check_pub_bytes(&e, cb0, cb1, 2u, 0, 0, x, gp[p0 * 64 + 26]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[p0 * 64 + 27]);
    check_chain(&e, cur, nxt, x, gp[p0 * 64 + 63]);

    check_pub_bytes(&e, cb0, cb1, 1u, 32, 0, x, gp[p1 * 64 + 0]);
    for (l = 0; l < 4u; ++l)
      eval_limb_odd(&e, cur, nxt, cb1, nb0, nb1, 37u, 38u, 33u + l, 2u, bcol, x, gp, p1 * 64u + 0u + 4u * l);
    check_pub_bytes(&e, cb0, cb1, 2u, 0, 1, x, gp[p1 * 64 + 16]);
    check_pub_bytes(&e, cb0, cb1, 3u, 0, 0, x, gp[p1 * 64 + 17]);
    check_pub_lane(&e, cur, nxt, 5, 0, x, gp[p1 * 64 + r_abs[5]]);
    check_pub_lane(&e, cur, nxt, 6, 0, x, gp[p1 * 64 + r_abs[6]]);
    check_pub_lane(&e, cur, nxt, 7, 0, x, gp[p1 * 64 + r_abs[7]]);
    if (lvl == 0u) {
      for (j = 0; j < 4u; ++j) ec_add(&e, sub(cur[33 + j], cur[j]));
      if (c->count == 2u) {
        for (j = 0; j < 4u; ++j)
          ec_add(&e, sub(cur[j], scalar(gold_decode(c->checkpoint.b + 8u * j, 8).value)));
      }
      ec_flush(&e, sub(x, scalar(gp[p1 * 64 + 59])));
    } else if (c->count >= 3u) {
      for (j = 0; j < 4u; ++j)
        ec_add(&e, sub(cur[j], scalar(gold_decode(c->checkpoint.b + 8u * j, 8).value)));
      ec_flush(&e, sub(x, scalar(gp[p1 * 64 + 59])));
    }
  }

  return ec_finish(&e);
}

static Ext eval_role(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha) {
  if (s9_role_exec(c->role)) return eval_exec(c, cur, nxt, x, alpha);
  if (c->role == H_ISSUE) return eval_issue(c, cur, nxt, x, alpha);
  if (c->role == H_SHARE) return eval_share(c, cur, nxt, x, alpha);
  return eval_present(c, cur, nxt, x, alpha);
}

int s9_air_eval(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha, Ext *out) {
  ensure_tables();
  g_ec_overflow = 0u;
  *out = eval_role(c, cur, nxt, x, alpha);
  return !g_ec_overflow;
}

/* ===== Prover Trace Builder (fills trace & verifies every single witness invariant) ===== */

static void fill_poseidon_steps(F trace[S9_MAX_T][S9_MAX_COLS], unsigned base, F st[12]) {
  unsigned r, j, rc = 0;
  for (j = 0; j < 12; ++j) trace[base][j] = st[j];
  fp_external(st);
  for (j = 0; j < 12; ++j) trace[base + 1u][j] = st[j];
  for (r = 0; r < 30u; ++r) {
    if (r >= 4u && r < 26u) {
      st[0] = fp_seventh(gold_add(st[0], rounds[rc++]));
      fp_internal(st);
    } else {
      for (j = 0; j < 12; ++j) st[j] = fp_seventh(gold_add(st[j], rounds[rc++]));
      fp_external(st);
    }
    for (j = 0; j < 12; ++j) trace[base + 2u + r][j] = st[j];
  }
}

static void fill_mode1_block(F trace[S9_MAX_T][S9_MAX_COLS], unsigned blk_idx,
                             const uint8_t bytes[56], F st[12]) {
  unsigned base = blk_idx * 64u, r, k, j;
  F acc = 0;
  for (r = 0; r < 28u; ++r) {
    uint8_t b0 = bytes[2u * r], b1 = bytes[2u * r + 1u];
    unsigned d = r % 7u, g = r / 7u;
    for (j = 0; j < 12; ++j) trace[base + r][j] = st[j];
    for (k = 0; k < 8u; ++k) {
      trace[base + r][12u + k] = (b0 >> k) & 1u;
      trace[base + r][20u + k] = (b1 >> k) & 1u;
    }
    if (d == 0u) acc = (F)b0 * 256u + b1;
    else if (d == 1u || d == 2u || d == 4u || d == 5u) acc = acc * 65536u + (F)b0 * 256u + b1;
    else if (d == 3u) acc = b1;
    else acc = 0;
    trace[base + r][28] = acc;
    if (d == 2u) {
      F lane = acc * 256u + bytes[2u * (r + 1u)];
      st[2u * g] = gold_add(st[2u * g], lane);
    } else if (d == 5u) {
      F lane = acc * 65536u + (F)bytes[2u * (r + 1u)] * 256u + bytes[2u * (r + 1u) + 1u];
      st[2u * g + 1u] = gold_add(st[2u * g + 1u], lane);
    }
  }
  fill_poseidon_steps(trace, base + 28u, st);
  for (r = 60u; r < 64u; ++r)
    for (j = 0; j < 12; ++j) trace[base + r][j] = st[j];
}

static int fill_limb_even(F trace[S9_MAX_T][S9_MAX_COLS], unsigned row,
                          const uint8_t *bytes8, unsigned wacc_col, unsigned aux_col) {
  F hi = s4_read32(bytes8), lo = s4_read32(bytes8 + 4);
  F diff = gold_sub(UINT32_MAX, hi);
  if (!diff && lo) return 0; /* non-canonical Goldilocks limb! */
  trace[row][wacc_col] = hi;
  trace[row + 1u][wacc_col] = hi;
  trace[row + 2u][wacc_col] = hi;
  trace[row + 2u][aux_col] = diff ? gold_mul(lo, gold_inv(diff).value) : 0;
  return 1;
}

static int fill_limb_odd(F trace[S9_MAX_T][S9_MAX_COLS], unsigned row,
                         const uint8_t *bytes8, unsigned wacc_col, unsigned aux_col) {
  F top3_hi = ((F)bytes8[0] << 16) | ((F)bytes8[1] << 8) | bytes8[2];
  F hi = s4_read32(bytes8);
  F top3_lo = ((F)bytes8[4] << 16) | ((F)bytes8[5] << 8) | bytes8[6];
  F lo = s4_read32(bytes8 + 4);
  F diff = gold_sub(UINT32_MAX, hi);
  if (!diff && lo) return 0;
  trace[row + 1u][wacc_col] = top3_hi;
  trace[row + 2u][wacc_col] = hi;
  trace[row + 3u][wacc_col] = hi;
  trace[row + 3u][aux_col] = top3_lo;
  trace[row + 4u][aux_col] = diff ? gold_mul(lo, gold_inv(diff).value) : 0;
  return 1;
}

static int build_exec_trace(const S9Claim *c, F trace[S9_MAX_T][S9_MAX_COLS]) {
  const S8Step *p = &c->step;
  const S8State *sx = &p->before, *sy = &p->after;
  unsigned n_blocks = (c->role == H_ACTUAL) ? 6u : 5u;
  unsigned write = p->writes != 0, issue = write && p->op == S5_ISSUE;
  unsigned combine = write && p->op == S5_COMBINE;
  unsigned close = combine || (write && (p->op == S5_ABORT || p->op == S5_EXPIRE));
  unsigned phase = combine ? S5_DONE : p->op == S5_ABORT ? S5_ABORTED :
                   p->op == S5_EXPIRE ? S5_EXPIRED : S5_OPEN;
  F st[12] = {0};
  unsigned i, j, sel_cnt = 0, wcalc = write ? S5_HEADER_WRITE : 0u;

  /* Validate S8Step invariants before emitting trace */
  if (sy->used != sx->used + issue) return 0;
  if (sy->reserved + close != sx->reserved + issue) return 0;
  if (sy->count != sx->count + combine) return 0;
  if (p->events != combine) return 0;
  if (write && (p->code || p->op < S5_ISSUE || p->op > S5_EXPIRE)) return 0;
  if (combine) {
    if (!sy->count || sy->count > S5_LEAVES) return 0;
    wcalc |= 1u << (S5_SLOTS + sy->count - 1u);
  }
  for (i = 0; i < S5_SLOTS; ++i) {
    unsigned b = (write && p->selected == i + 1u) ? 1u : 0u;
    unsigned bit = (p->op == S5_SHARE && p->index < 16u) ? (1u << p->index) : 0u;
    trace[0][12 + i] = b;
    if (b && sx->phase[i] != (issue ? S5_EMPTY : S5_OPEN)) return 0;
    if (sy->phase[i] != (b ? phase : sx->phase[i])) return 0;
    if (sy->mask[i] != sx->mask[i] + (b ? bit : 0u)) return 0;
    if (sy->position[i] != sx->position[i] + ((combine && b) ? sy->count : 0u)) return 0;
    if (b) { wcalc |= 1u << i; ++sel_cnt; }
  }
  if (sel_cnt != write || wcalc != p->writes) return 0;
  trace[1][12] = sx->used;
  trace[1][13] = sx->reserved;
  trace[1][14] = sx->count;
  trace[1][15] = sy->count;

  for (i = 0; i < n_blocks; ++i) {
    for (j = 0; j < 8u; ++j)
      st[j] = gold_add(st[j], pack_lane7(c->frame + i * 56u + j * 7u));
    fill_poseidon_steps(trace, i * 32u, st);
  }
  for (j = 0; j < 4u; ++j) {
    if (st[j] != gold_decode(c->statement.b + 8u * j, 8).value) return 0;
  }
  for (i = n_blocks; i < 8u; ++i) {
    F z[12] = {0};
    fill_poseidon_steps(trace, i * 32u, z);
  }
  return 1;
}

static int build_issue_trace(const S9Claim *c, Slice secret, F trace[S9_MAX_T][S9_MAX_COLS]) {
  uint8_t frame[112];
  F st[12] = {0};
  unsigned l, j;
  if (!secret.data || secret.n != 64u) return 0;
  memset(frame, 0, sizeof frame);
  frame[0] = S4_VERSION; frame[1] = S4_SUITE; frame[2] = H_COMMIT; frame[3] = 2;
  s4_u32(frame + 4, 32); memcpy(frame + 8, secret.data, 32);
  s4_u32(frame + 40, 32); memcpy(frame + 44, secret.data + 32, 32);
  frame[76] = 1;

  fill_mode1_block(trace, 0, frame, st);
  fill_mode1_block(trace, 1, frame + 56, st);
  for (l = 0; l < 4u; ++l) {
    if (!fill_limb_even(trace, 4u + 4u * l, secret.data + 8u * l, 29u, 30u)) {
      s9_wipe(frame, sizeof frame);
      return 0;
    }
  }
  s9_wipe(frame, sizeof frame);
  for (j = 0; j < 4u; ++j) {
    if (st[j] != gold_decode(c->target.b + 8u * j, 8).value) return 0;
  }
  return 1;
}

static int build_share_trace(const S9Claim *c, Slice secret, F trace[S9_MAX_T][S9_MAX_COLS]) {
  uint8_t fk[56], fr[112], zblk[56] = {0};
  F st[12] = {0}, carry[5];
  unsigned j, k, r;
  if (!secret.data || secret.n != 32u) return 0;

  memset(fk, 0, sizeof fk);
  fk[0] = S4_VERSION; fk[1] = S4_SUITE; fk[2] = H_KEY; fk[3] = 1;
  s4_u32(fk + 4, 32); memcpy(fk + 8, secret.data, 32);
  fk[40] = 1;
  fill_mode1_block(trace, 0, fk, st);
  for (j = 0; j < 4u; ++j) {
    if (st[j] != gold_decode(c->target.b + 8u * j, 8).value) {
      s9_wipe(fk, sizeof fk);
      return 0;
    }
  }
  for (k = 0; k < 5u; ++k) carry[k] = trace[28][1 + k];
  for (r = 0; r < 256u; ++r)
    for (k = 0; k < 5u; ++k) trace[r][29 + k] = carry[k];

  memset(st, 0, sizeof st);
  memset(fr, 0, sizeof fr);
  fr[0] = S4_VERSION; fr[1] = S4_SUITE; fr[2] = H_RESPONSE; fr[3] = 3;
  s4_u32(fr + 4, 32); memcpy(fr + 8, secret.data, 32);
  s4_u32(fr + 40, 32); memcpy(fr + 44, c->binding.b, 32);
  s4_u32(fr + 76, 4); s4_u32(fr + 80, c->index);
  fr[84] = 1;
  fill_mode1_block(trace, 1, fr, st);
  fill_mode1_block(trace, 2, fr + 56, st);
  s9_wipe(fk, sizeof fk);
  s9_wipe(fr, sizeof fr);
  for (j = 0; j < 4u; ++j) {
    if (st[j] != gold_decode(c->response.b + 8u * j, 8).value) return 0;
  }
  memset(st, 0, sizeof st);
  fill_mode1_block(trace, 3, zblk, st);
  return 1;
}

static void encode_digest4(const F st[4], uint8_t out[32]) {
  unsigned j;
  for (j = 0; j < 4u; ++j) gold_encode(out + 8u * j, st[j]);
}

static int build_present_trace(const S9Claim *c, const S9PresentWitness *pw,
                               F trace[S9_MAX_T][S9_MAX_COLS]) {
  uint8_t com[112], req[280], rec[168], leaf[56], node[2][112], zblk[56] = {0};
  uint8_t C_b[32], B_b[32], rec_b[32], node_b[3][32];
  F st[12], C_w[4], B_w[4], rec_w[4], node_w[3][4];
  unsigned mlen = (c->n > 8u) ? 2u : 1u, pop, slack, depth, lvl;
  unsigned j, k, l, r, ok = 1;

  if (!pw) return 0;
  if (!same_digest(pw->opening.message, c->target)) return 0;
  if (pw->terms.issuer != c->issuer1 && (!c->issuer2 || pw->terms.issuer != c->issuer2)) return 0;
  if (!pw->terms.id || !pw->terms.aborter) return 0;
  if (pw->mask >> c->n) return 0;
  pop = s5_weight(pw->mask);
  if (pop < c->t) return 0;
  if (pw->position >= c->count) return 0;
  depth = (c->count == 1u) ? 0u : (c->count == 2u) ? 1u : 2u;
  if (pw->depth != depth) return 0;
  for (lvl = 0; lvl < depth; ++lvl) {
    if (!s4_canonical(DIGEST(pw->siblings[lvl]))) return 0;
  }

  /* Hash 1: C = H_COMMIT(message, coins) */
  memset(com, 0, sizeof com);
  com[0] = S4_VERSION; com[1] = S4_SUITE; com[2] = H_COMMIT; com[3] = 2;
  s4_u32(com + 4, 32); memcpy(com + 8, c->target.b, 32);
  s4_u32(com + 40, 32); memcpy(com + 44, pw->opening.coins, 32);
  com[76] = 1;
  memset(st, 0, sizeof st);
  fill_mode1_block(trace, 0, com, st);
  fill_mode1_block(trace, 1, com + 56, st);
  for (j = 0; j < 4u; ++j) C_w[j] = st[j];
  encode_digest4(C_w, C_b);
  if (memcmp(C_b, pw->terms.commitment.b, 32) != 0) ok = 0;

  /* Hash 2: B = H_REQUEST(...) */
  build_req_template(c, req);
  s4_u32(req + 208, pw->terms.issuer);
  s4_u32(req + 216, pw->terms.id);
  s4_u32(req + 224, pw->terms.expiry);
  memcpy(req + 232, C_b, 32);
  s4_u32(req + 268, pw->terms.aborter);
  memset(st, 0, sizeof st);
  for (k = 0; k < 5u; ++k) fill_mode1_block(trace, 2u + k, req + 56u * k, st);
  for (j = 0; j < 4u; ++j) B_w[j] = st[j];
  encode_digest4(B_w, B_b);

  /* Hash 3: rec = H_RECORD(...) */
  build_rec_template(c, rec);
  memcpy(rec + 8, B_b, 32);
  rec[88] = (uint8_t)(pw->mask & 0xffu);
  if (mlen == 2u) rec[89] = (uint8_t)((pw->mask >> 8) & 0xffu);
  memcpy(rec + 88u + mlen + 4u, C_b, 32);
  memcpy(rec + 88u + mlen + 40u, pw->evidence.b, 32);
  memset(st, 0, sizeof st);
  for (k = 0; k < 3u; ++k) fill_mode1_block(trace, 7u + k, rec + 56u * k, st);
  for (j = 0; j < 4u; ++j) rec_w[j] = st[j];
  encode_digest4(rec_w, rec_b);

  /* Hash 4: node0 = H_LEAF(H_CHECKPOINT, pos, rec) */
  memset(leaf, 0, sizeof leaf);
  leaf[0] = S4_VERSION; leaf[1] = S4_SUITE; leaf[2] = H_LEAF; leaf[3] = 3;
  s4_u32(leaf + 4, 1); leaf[8] = H_CHECKPOINT;
  s4_u32(leaf + 9, 4); s4_u32(leaf + 13, pw->position);
  s4_u32(leaf + 17, 32); memcpy(leaf + 21, rec_b, 32);
  leaf[53] = 1;
  memset(st, 0, sizeof st);
  fill_mode1_block(trace, 10, leaf, st);
  for (j = 0; j < 4u; ++j) node_w[0][j] = st[j];
  encode_digest4(node_w[0], node_b[0]);

  /* Hashes 5 & 6: H_NODE level 0 & level 1 */
  for (lvl = 0; lvl < 2u; ++lvl) {
    unsigned bit = (pw->position >> lvl) & 1u;
    uint8_t sib[32];
    memset(sib, 0, 32);
    if (lvl < depth) memcpy(sib, pw->siblings[lvl].b, 32);
    memset(node[lvl], 0, 112);
    node[lvl][0] = S4_VERSION; node[lvl][1] = S4_SUITE; node[lvl][2] = H_NODE; node[lvl][3] = 4;
    s4_u32(node[lvl] + 4, 1); node[lvl][8] = H_CHECKPOINT;
    s4_u32(node[lvl] + 9, 4); s4_u32(node[lvl] + 13, lvl);
    s4_u32(node[lvl] + 17, 32);
    s4_u32(node[lvl] + 53, 32);
    memcpy(node[lvl] + 21, bit ? sib : node_b[lvl], 32);
    memcpy(node[lvl] + 57, bit ? node_b[lvl] : sib, 32);
    node[lvl][89] = 1;
    memset(st, 0, sizeof st);
    fill_mode1_block(trace, 11u + 2u * lvl, node[lvl], st);
    fill_mode1_block(trace, 12u + 2u * lvl, node[lvl] + 56, st);
    for (j = 0; j < 4u; ++j) node_w[lvl + 1u][j] = st[j];
    encode_digest4(node_w[lvl + 1u], node_b[lvl + 1u]);
  }
  /* Block 15 idle */
  memset(st, 0, sizeof st);
  fill_mode1_block(trace, 15, zblk, st);

  /* Check final checkpoint matches public c->checkpoint */
  if (memcmp(node_b[depth], c->checkpoint.b, 32) != 0) ok = 0;

  /* Populate C_reg[29..32], bit0_reg[39], bit1_reg[40] */
  for (r = 0; r < 1024u; ++r) {
    for (j = 0; j < 4u; ++j) trace[r][29 + j] = C_w[j];
    trace[r][39] = pw->position & 1u;
    trace[r][40] = (pw->position >> 1) & 1u;
  }

  /* Populate pipe[33..36] across segments */
  slack = pop - c->t;
  for (r = 6u * 64u + 59u; r <= 8u * 64u + 15u; ++r)
    for (j = 0; j < 4u; ++j) trace[r][33 + j] = B_w[j];
  for (k = 0; k < 4u; ++k) trace[8u * 64u + 16u][33 + k] = (slack >> k) & 1u;
  for (r = 9u * 64u + 59u; r <= 10u * 64u + 58u; ++r)
    for (j = 0; j < 4u; ++j) trace[r][33 + j] = rec_w[j];
  for (r = 10u * 64u + 59u; r <= 12u * 64u + 58u; ++r)
    for (j = 0; j < 4u; ++j) trace[r][33 + j] = node_w[0][j];
  for (r = 12u * 64u + 59u; r < 1024u; ++r)
    for (j = 0; j < 4u; ++j) trace[r][33 + j] = node_w[1][j];

  /* Populate aux inverses (id, aborter) and all limb assemblies (wacc[37], aux[38]) */
  trace[5u * 64u + 24u][38] = gold_inv(pw->terms.id).value;
  trace[6u * 64u + 22u][38] = gold_inv(pw->terms.aborter).value;
  for (l = 0; l < 4u; ++l) {
    if (!fill_limb_even(trace, 6u * 64u + 4u + 4u * l, C_b + 8u * l, 37u, 38u)) ok = 0;
    if (!fill_limb_even(trace, 7u * 64u + 4u + 4u * l, B_b + 8u * l, 37u, 38u)) ok = 0;
  }
  if (mlen == 1u) {
    F top3_hi = ((F)C_b[16] << 16) | ((F)C_b[17] << 8) | C_b[18];
    F hi = s4_read32(C_b + 16), lo = s4_read32(C_b + 20);
    F top3_lo = ((F)C_b[20] << 16) | ((F)C_b[21] << 8) | C_b[22];
    F diff = gold_sub(UINT32_MAX, hi);
    if (!fill_limb_odd(trace, 8u * 64u + 18u, C_b + 0, 37u, 38u)) ok = 0;
    if (!fill_limb_odd(trace, 8u * 64u + 22u, C_b + 8, 37u, 38u)) ok = 0;
    trace[8u * 64u + 27u][37] = top3_hi;
    for (r = 28u; r < 64u; ++r) trace[8u * 64u + r][37] = top3_hi;
    trace[9u * 64u + 0u][37] = top3_hi;
    trace[9u * 64u + 1u][37] = hi;
    trace[9u * 64u + 1u][38] = top3_lo;
    if (!diff && lo) ok = 0;
    trace[9u * 64u + 2u][38] = diff ? gold_mul(lo, gold_inv(diff).value) : 0;
    if (!fill_limb_odd(trace, 9u * 64u + 2u, C_b + 24, 37u, 38u)) ok = 0;
  } else {
    F top2_hi = ((F)C_b[16] << 8) | C_b[17];
    F hi = s4_read32(C_b + 16), lo = s4_read32(C_b + 20);
    F diff = gold_sub(UINT32_MAX, hi);
    if (!fill_limb_even(trace, 8u * 64u + 19u, C_b + 0, 37u, 38u)) ok = 0;
    if (!fill_limb_even(trace, 8u * 64u + 23u, C_b + 8, 37u, 38u)) ok = 0;
    for (r = 28u; r < 64u; ++r) trace[8u * 64u + r][37] = top2_hi;
    trace[9u * 64u + 0u][37] = top2_hi;
    trace[9u * 64u + 1u][37] = hi;
    if (!diff && lo) ok = 0;
    trace[9u * 64u + 1u][38] = diff ? gold_mul(lo, gold_inv(diff).value) : 0;
    if (!fill_limb_even(trace, 9u * 64u + 3u, C_b + 24, 37u, 38u)) ok = 0;
  }
  for (l = 0; l < 4u; ++l) {
    if (!fill_limb_odd(trace, 10u * 64u + 10u + 4u * l, rec_b + 8u * l, 37u, 38u)) ok = 0;
    for (lvl = 0; lvl < 2u; ++lvl) {
      unsigned p0 = 11u + 2u * lvl, p1 = p0 + 1u;
      if (!fill_limb_odd(trace, p0 * 64u + 10u + 4u * l, node[lvl] + 21u + 8u * l, 37u, 38u)) ok = 0;
      if (!fill_limb_odd(trace, p1 * 64u + 0u + 4u * l, node[lvl] + 57u + 8u * l, 37u, 38u)) ok = 0;
    }
  }
  /* Carry wacc across r = 28..63 of all blocks other than block 8 (keep equal to r = 28 value) */
  for (k = 0; k < 16u; ++k) {
    if (k == 8u) continue;
    F v = trace[k * 64u + 28u][37];
    for (r = 29u; r < 64u; ++r) trace[k * 64u + r][37] = v;
    if (k + 1u < 16u) trace[(k + 1u) * 64u][37] = v;
  }

  s9_wipe(com, sizeof com);
  s9_wipe(req, sizeof req);
  s9_wipe(rec, sizeof rec);
  s9_wipe(leaf, sizeof leaf);
  s9_wipe(node, sizeof node);
  s9_wipe(C_b, sizeof C_b);
  s9_wipe(B_b, sizeof B_b);
  s9_wipe(rec_b, sizeof rec_b);
  s9_wipe(node_b, sizeof node_b);
  s9_wipe(st, sizeof st);
  s9_wipe(C_w, sizeof C_w);
  s9_wipe(B_w, sizeof B_w);
  s9_wipe(rec_w, sizeof rec_w);
  s9_wipe(node_w, sizeof node_w);
  return ok;
}

int s9_air_build_trace(const S9Claim *c, Slice secret, const S9PresentWitness *pw,
                       F trace[S9_MAX_T][S9_MAX_COLS]) {
  S9Params p;
  if (!c || !trace || !s9_params_for(c->role, &p)) return 0;
  ensure_tables();
  memset(trace, 0, sizeof(F) * S9_MAX_T * S9_MAX_COLS);
  if (s9_role_exec(c->role)) return build_exec_trace(c, trace);
  if (c->role == H_ISSUE) return build_issue_trace(c, secret, trace);
  if (c->role == H_SHARE) return build_share_trace(c, secret, trace);
  if (c->role == H_PRESENT) return build_present_trace(c, pw, trace);
  return 0;
}
