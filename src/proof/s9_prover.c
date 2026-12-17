#include "proof/s9_internal.h"
#include <stdlib.h>

typedef struct {
  F trace[S9_MAX_T][S9_MAX_COLS];
  F rows[S9_MAX_N][S9_MAX_TOTAL_COLS];
  Ext poly[S9_MAX_TOTAL_COLS][S9_MAX_D];
  Ext work[S9_MAX_N];
  Ext fri_buf[S9_MAX_N + S9_MAX_N / 2u];
  S9Hash tree_buf[5u * S9_MAX_N];
} S9Workspace;

static size_t fri_off(unsigned N, unsigned f) {
  size_t off = 0;
  unsigned k;
  for (k = 0; k < f; ++k) off += (size_t)(N >> (2u * k));
  return off;
}

static Ext *fri_slice(S9Workspace *w, unsigned N, unsigned f) {
  return w->fri_buf + fri_off(N, f);
}

static const Ext *fri_slice_c(const S9Workspace *w, unsigned N, unsigned f) {
  return w->fri_buf + fri_off(N, f);
}

static size_t tree_off(unsigned N, unsigned layer) {
  size_t off = 0;
  unsigned f;
  if (layer == 0u) return off;
  off += (size_t)2u * N;
  if (layer == 1u) return off;
  off += (size_t)2u * N;
  for (f = 0; f + 2u < layer; ++f) off += (size_t)2u * (N >> (2u * f + 2u));
  return off;
}

static S9Hash *tree_slice(S9Workspace *w, unsigned N, unsigned layer) {
  return w->tree_buf + tree_off(N, layer);
}

static const S9Hash *tree_slice_c(const S9Workspace *w, unsigned N, unsigned layer) {
  return w->tree_buf + tree_off(N, layer);
}

static void extend_col(S9Workspace *w, const S9Params *p, unsigned col) {
  unsigned i;
  memcpy(w->work, w->poly[col], sizeof(Ext) * p->D);
  s9_lde(w->work, p->D, p->N, 7);
  for (i = 0; i < p->N; ++i) w->rows[i][col] = w->work[i].a[0];
}

static size_t pack_leaf(const S9Workspace *w, const S9Params *p, unsigned layer,
                        unsigned idx, uint8_t *out) {
  unsigned j;
  if (layer == 0u) {
    for (j = 0; j < p->W; ++j) gold_encode(out + 8u * j, w->rows[idx][j]);
    return (size_t)p->W * 8u;
  }
  if (layer == 1u) {
    unsigned qc = s9_q_cols(p);
    for (j = 0; j < qc; ++j) gold_encode(out + 8u * j, w->rows[idx][p->W + j]);
    return (size_t)qc * 8u;
  }
  {
    unsigned f = layer - 2u;
    unsigned step = p->N >> (2u * f + 2u);
    const Ext *src = fri_slice_c(w, p->N, f);
    for (j = 0; j < 4u; ++j) s9_put_ext(out + 24u * j, src[idx + j * step]);
    return 96u;
  }
}

static void commit_tree(S9Workspace *w, S9Transcript *t, unsigned layer,
                        unsigned leaves, uint8_t *cap_out, S9Hash *root_out) {
  S9Hash *nodes = tree_slice(w, t->p.N, layer);
  uint8_t buf[S9_MAX_TOTAL_COLS * 8u];
  unsigned i;
  for (i = 0; i < leaves; ++i) {
    size_t len = pack_leaf(w, &t->p, layer, i, buf);
    nodes[leaves + i] = s9_hash(H_LEAF, layer, i, buf, len);
  }
  s9_wipe(buf, sizeof buf);
  for (i = leaves - 1u; i >= 1u; --i) {
    nodes[i] = s9_node(layer, i, nodes[2u * i], nodes[2u * i + 1u]);
  }
  for (i = 0; i < S9_CAP_NODES; ++i) {
    t->caps[layer][i] = nodes[S9_CAP_NODES + i];
    memcpy(cap_out + 32u * i, nodes[S9_CAP_NODES + i].b, 32);
  }
  *root_out = nodes[1];
}

static uint8_t *open_cap(const S9Workspace *w, const S9Params *p, unsigned layer,
                         unsigned leaves, unsigned idx, uint8_t *out) {
  const S9Hash *nodes = tree_slice_c(w, p->N, layer);
  unsigned cur = leaves + idx;
  out += pack_leaf(w, p, layer, idx, out);
  while (cur >= 2u * S9_CAP_NODES) {
    memcpy(out, nodes[cur ^ 1u].b, 32);
    out += 32;
    cur >>= 1;
  }
  return out;
}

static int build_quotient(S9Workspace *w, const S9Transcript *t, const S9Claim *c,
                          unsigned fault, const F *coins) {
  const S9Params *p = &t->p;
  unsigned q_max = (p->Q - 1u) * p->S + p->D;
  unsigned mq = 1u, step, k, j, m, coord;
  F w_mq, x_pow;
  Ext cur[S9_MAX_COLS], nxt[S9_MAX_COLS];

  while (mq <= q_max) mq <<= 1;
  if (mq > p->N) return 0;
  step = p->N / mq;
  w_mq = root(mq);
  x_pow = 7;

  for (k = 0; k < mq; ++k, x_pow = gold_mul(x_pow, w_mq)) {
    unsigned idx = k * step;
    unsigned nidx = (idx + 32u) & (p->N - 1u);
    for (j = 0; j < p->W; ++j) {
      cur[j] = scalar(w->rows[idx][j]);
      nxt[j] = scalar(w->rows[nidx][j]);
    }
    if (!s9_air_eval(c, cur, nxt, scalar(x_pow), t->alpha, &w->work[k])) break;
  }
  s9_wipe(cur, sizeof cur);
  s9_wipe(nxt, sizeof nxt);
  if (k < mq) return 0; /* A constraint group did not fit: fail closed. */

  s9_interp(w->work, mq, 7);
  if (!fault) {
    for (k = q_max; k < mq; ++k) {
      if (!equal(w->work[k], scalar(0))) return 0;
    }
  }

  for (m = 0; m < p->Q; ++m) {
    unsigned len = (m + 1u == p->Q) ? p->D : p->S;
    for (coord = 0; coord < 3u; ++coord) {
      unsigned col = p->W + 3u * m + coord;
      memset(w->poly[col], 0, sizeof(Ext) * p->D);
      for (k = 0; k < len; ++k) w->poly[col][k] = scalar(w->work[m * p->S + k].a[coord]);
    }
  }

  /* Blind chunk transitions: add X^S * R_m(X) to q_m, subtract R_m(X) from q_{m+1}. */
  for (m = 0; m + 1u < p->Q; ++m) {
    for (coord = 0; coord < 3u; ++coord) {
      unsigned col = p->W + 3u * m + coord;
      for (k = 0; k < S9_MASK_DEG; ++k) {
        Ext r = scalar(*coins++);
        w->poly[col][p->S + k] = add(w->poly[col][p->S + k], r);
        w->poly[col + 3u][k] = sub(w->poly[col + 3u][k], r);
      }
    }
  }

  /* Independent random DEEP blinding column (3 base columns, degree < 64). */
  for (coord = 0; coord < 3u; ++coord) {
    unsigned col = p->W + 3u * p->Q + coord;
    memset(w->poly[col], 0, sizeof(Ext) * p->D);
    for (k = 0; k < S9_MASK_DEG; ++k) w->poly[col][k] = scalar(*coins++);
  }

  for (j = p->W; j < s9_total_cols(p); ++j) extend_col(w, p, j);
  return 1;
}

static ReplyCode generate(S9Workspace *w, S9Transcript *t, const S9Claim *c,
                          Slice secret, const S9PresentWitness *pw,
                          const F *tape, uint8_t *out, unsigned fault) {
  const S9Params *p = &t->p;
  unsigned i, j, f, total = s9_total_cols(p);
  const F *tp = tape;
  uint8_t *cur_p = out;
  F x_pow, w_dom;

  if (!s9_air_build_trace(c, secret, pw, w->trace)) return BAD_PROOF;
  if (fault == 1u) w->trace[0][0] = gold_add(w->trace[0][0], 1);
  if (fault == 2u) w->trace[1][p->W > 12u ? 12u : 0u] = 2;

  /* Interpolate trace columns over H, add (X^T - 1)*R_j(X) blinding, extend to LDE. */
  for (j = 0; j < p->W; ++j) {
    for (i = 0; i < p->T; ++i) w->work[i] = scalar(w->trace[i][j]);
    s9_ntt(w->work, p->T, 1);
    memset(w->poly[j], 0, sizeof(Ext) * p->D);
    for (i = 0; i < p->T; ++i) w->poly[j][i] = w->work[i];
    for (i = 0; i < S9_MASK_DEG; ++i) {
      Ext r = scalar(*tp++);
      w->poly[j][i] = sub(w->poly[j][i], r);
      w->poly[j][p->T + i] = add(w->poly[j][p->T + i], r);
    }
    extend_col(w, p, j);
  }

  /* Header (5 B) + initial context digest (32 B) */
  *cur_p++ = S9_VERSION;
  *cur_p++ = S9_SUITE;
  *cur_p++ = S9_HASH_KECCAK256;
  *cur_p++ = (uint8_t)c->role;
  *cur_p++ = (uint8_t)p->logN;
  memcpy(cur_p, t->channel.b, 32);
  cur_p += 32;

  /* Commit trace (layer 0) */
  commit_tree(w, t, 0u, p->N, cur_p, &t->roots[0]);
  cur_p += S9_CAP_NODES * 32u;
  if (!s9_absorb(t, 1u, t->roots[0].b, 32)) return BAD_PROOF;

  /* Build & commit quotient (layer 1) */
  if (!build_quotient(w, t, c, fault, tp)) return BAD_PROOF;
  commit_tree(w, t, 1u, p->N, cur_p, &t->roots[1]);
  cur_p += S9_CAP_NODES * 32u;
  if (!s9_absorb(t, 2u, t->roots[1].b, 32)) return BAD_PROOF;

  /* OOD evaluations at z and g*z */
  for (j = 0; j < total; ++j) t->ood_cur[j] = evaluate(w->poly[j], p->D, t->z);
  for (j = 0; j < p->W; ++j) t->ood_nxt[j] = evaluate(w->poly[j], p->D, t->g_z);
  if (fault == 3u) t->ood_cur[0] = add(t->ood_cur[0], scalar(1));
  {
    uint8_t *ood_start = cur_p;
    for (j = 0; j < total; ++j, cur_p += 24) s9_put_ext(cur_p, t->ood_cur[j]);
    for (j = 0; j < p->W; ++j, cur_p += 24) s9_put_ext(cur_p, t->ood_nxt[j]);
    if (!s9_absorb(t, 3u, ood_start, (size_t)(total + p->W) * 24u)) return BAD_PROOF;
  }

  /* DEEP evaluations on initial coset domain of size N */
  {
    Ext *f0 = fri_slice(w, p->N, 0u);
    w_dom = root(p->N);
    x_pow = 7;
    for (i = 0; i < p->N; ++i, x_pow = gold_mul(x_pow, w_dom))
      f0[i] = s9_deep(t, w->rows[i], x_pow);
  }

  /* Arity-4 FRI commitments and folds */
  for (f = 0; f < p->n_fri; ++f) {
    unsigned dom = p->N >> (2u * f);
    unsigned step = dom / 4u;
    Ext *src = fri_slice(w, p->N, f);
    Ext *dst = fri_slice(w, p->N, f + 1u);
    commit_tree(w, t, 2u + f, step, cur_p, &t->roots[2u + f]);
    cur_p += S9_CAP_NODES * 32u;
    if (!s9_absorb(t, 4u + f, t->roots[2u + f].b, 32)) return BAD_PROOF;
    w_dom = root(dom);
    x_pow = fp_pow(7, (F)1u << (2u * f));
    for (i = 0; i < step; ++i, x_pow = gold_mul(x_pow, w_dom)) {
      Ext v[4] = {src[i], src[i + step], src[i + 2u * step], src[i + 3u * step]};
      dst[i] = s9_fold4(v, x_pow, t->fold[f]);
    }
  }

  /* Final low-degree polynomial + mandatory zero excess */
  {
    unsigned last_dom = p->N >> (2u * p->n_fri);
    F last_sh = fp_pow(7, (F)1u << (2u * p->n_fri));
    Ext *flast = fri_slice(w, p->N, p->n_fri);
    uint8_t *poly_start = cur_p;
    memcpy(w->work, flast, sizeof(Ext) * last_dom);
    s9_interp(w->work, last_dom, last_sh);
    if (!fault) {
      for (i = p->last_deg; i < last_dom; ++i) {
        if (!equal(w->work[i], scalar(0))) return BAD_PROOF;
      }
    }
    for (i = 0; i < p->last_deg; ++i, cur_p += 24) s9_put_ext(cur_p, w->work[i]);
    s9_put_ext(cur_p, scalar(0));
    cur_p += 24;
    if (!s9_absorb(t, 4u + p->n_fri, poly_start, (size_t)(p->last_deg + 1u) * 24u))
      return BAD_PROOF;
  }

  /* Open 56 Fiat-Shamir queries */
  if (!s9_indices(t)) return BAD_PROOF;
  for (i = 0; i < S9_QUERIES; ++i) {
    unsigned idx = t->queries[i];
    *cur_p++ = (uint8_t)(idx >> 8);
    *cur_p++ = (uint8_t)(idx & 0xffu);
    cur_p = open_cap(w, p, 0u, p->N, idx, cur_p);
    cur_p = open_cap(w, p, 1u, p->N, idx, cur_p);
    for (f = 0; f < p->n_fri; ++f) {
      unsigned step = p->N >> (2u * f + 2u);
      unsigned cidx = idx % step;
      cur_p = open_cap(w, p, 2u + f, step, cidx, cur_p);
      idx = cidx;
    }
  }

  return (size_t)(cur_p - out) == s9_proof_size(c) ? REPLY_OK : BAD_PROOF;
}

static ReplyCode run_prover(const S9Claim *c, Slice secret, const S9PresentWitness *pw,
                            const uint64_t *tape, size_t words,
                            uint8_t *out, size_t cap, size_t *len, unsigned fault) {
  S9Transcript t;
  S9Workspace *w;
  size_t need, i;
  ReplyCode rc;

#ifndef SIGNET_WORK_TEST
  fault = 0u; /* Fault injection is for the work-test build only. */
#endif
  if (len) *len = 0;
  if (!c || !tape || !out || !len || words < S9_TAPE || !s9_start(&t, c)) return BAD_INPUT;
  need = s9_proof_size(c);
  if (!need || cap < need) return BAD_INPUT;
  for (i = 0; i < S9_TAPE; ++i) if (tape[i] >= GOLD_P) return BAD_INPUT;

  w = (S9Workspace *)calloc(1, sizeof *w);
  if (!w) return BAD_INPUT;
  rc = generate(w, &t, c, secret, pw, tape, out, fault);
  s9_wipe(w, sizeof *w);
  free(w);
  s9_wipe(&t, sizeof t);
  if (rc == REPLY_OK) *len = need;
  else s9_wipe(out, need);
  return rc;
}

ReplyCode s9_prove(const S9Claim *c, Slice secret, const uint64_t *tape, size_t words,
                   uint8_t *out, size_t cap, size_t *len) {
  if (!c || c->role == H_PRESENT) return BAD_INPUT;
  return run_prover(c, secret, NULL, tape, words, out, cap, len, 0u);
}

ReplyCode s9_prove_present(const S9Claim *c, const S9PresentWitness *pw,
                           const uint64_t *tape, size_t words,
                           uint8_t *out, size_t cap, size_t *len) {
  if (!c || c->role != H_PRESENT || !pw) return BAD_INPUT;
  return run_prover(c, (Slice){NULL, 0}, pw, tape, words, out, cap, len, 0u);
}

#ifdef SIGNET_WORK_TEST
ReplyCode s9_fault_test(const S9Claim *c, Slice secret, const uint64_t *tape, unsigned fault) {
  uint8_t *buf;
  size_t len = 0;
  ReplyCode rc;
  if (!c || !fault || fault > 3u) return BAD_INPUT;
  buf = (uint8_t *)malloc(S9_CAP);
  if (!buf) return BAD_INPUT;
  rc = run_prover(c, secret, NULL, tape, S9_TAPE, buf, S9_CAP, &len, fault);
  if (rc == REPLY_OK) rc = s9_verify(c, (Slice){buf, len});
  s9_wipe(buf, S9_CAP);
  free(buf);
  return rc;
}
#endif
