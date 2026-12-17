#include "proof/s9_internal.h"

static Ext ext_pow_u(Ext x, unsigned n) {
  Ext y = scalar(1);
  while (n) {
    if (n & 1u) y = mul(y, x);
    x = mul(x, x);
    n >>= 1;
  }
  return y;
}

static int check_identity(const S9Transcript *t, const S9Claim *c) {
  Ext lhs;
  Ext zS = ext_pow_u(t->z, t->p.S);
  Ext rhs = scalar(0);
  unsigned i;
  if (!s9_air_eval(c, t->ood_cur, t->ood_nxt, t->z, t->alpha, &lhs)) return 0;
  for (i = t->p.Q; i > 0u; --i) {
    Ext qm = s9_join3(t->ood_cur + t->p.W + 3u * (i - 1u));
    rhs = add(mul(rhs, zS), qm);
  }
  return equal(lhs, rhs);
}

static ReplyCode auth_cap(const S9Transcript *t, unsigned layer, unsigned leaves,
                          unsigned idx, const uint8_t *leaf_p, size_t leaf_len,
                          const uint8_t *sib_p) {
  S9Hash d = s9_hash(H_LEAF, layer, idx, leaf_p, leaf_len);
  unsigned cur = leaves + idx;
  while (cur >= 2u * S9_CAP_NODES) {
    S9Hash sib;
    memcpy(sib.b, sib_p, 32);
    sib_p += 32;
    d = (cur & 1u) ? s9_node(layer, cur >> 1, sib, d)
                   : s9_node(layer, cur >> 1, d, sib);
    cur >>= 1;
  }
  return memcmp(d.b, t->caps[layer][cur - S9_CAP_NODES].b, 32) == 0 ? REPLY_OK : BAD_PROOF;
}

static ReplyCode verify_query(const S9Transcript *t, unsigned idx, const uint8_t *p) {
  F row[S9_MAX_TOTAL_COLS];
  unsigned i, f, sibs;
  unsigned W = t->p.W, q_cols = s9_q_cols(&t->p);
  Ext expected;
  ReplyCode rc;

  /* Layer 0: trace leaf */
  for (i = 0; i < W; ++i) {
    GoldReply r = gold_decode(p + 8u * i, 8);
    if (r.code != REPLY_OK) return BAD_INPUT;
    row[i] = r.value;
  }
  sibs = t->p.logN - S9_CAP_DEPTH;
  rc = auth_cap(t, 0u, t->p.N, idx, p, (size_t)W * 8u, p + (size_t)W * 8u);
  if (rc != REPLY_OK) return rc;
  p += (size_t)W * 8u + (size_t)sibs * 32u;

  /* Layer 1: quotient leaf */
  for (i = 0; i < q_cols; ++i) {
    GoldReply r = gold_decode(p + 8u * i, 8);
    if (r.code != REPLY_OK) return BAD_INPUT;
    row[W + i] = r.value;
  }
  rc = auth_cap(t, 1u, t->p.N, idx, p, (size_t)q_cols * 8u, p + (size_t)q_cols * 8u);
  if (rc != REPLY_OK) return rc;
  p += (size_t)q_cols * 8u + (size_t)sibs * 32u;

  /* DEEP batching evaluation at coset point */
  expected = s9_deep(t, row, s9_point(t->p.N, 0u, idx));

  /* Arity-4 FRI layers */
  for (f = 0; f < t->p.n_fri; ++f) {
    unsigned step = t->p.N >> (2u * f + 2u);
    unsigned cidx = idx % step;
    unsigned pos = idx / step;
    unsigned fri_sibs = (t->p.logN - 2u * f - 2u) - S9_CAP_DEPTH;
    Ext v[4];
    for (i = 0; i < 4u; ++i) {
      if (!s9_read_ext(p + 24u * i, &v[i])) return BAD_INPUT;
    }
    rc = auth_cap(t, 2u + f, step, cidx, p, 96u, p + 96u);
    if (rc != REPLY_OK) return rc;
    if (!equal(expected, v[pos])) return BAD_PROOF;
    expected = s9_fold4(v, s9_point(t->p.N, f, cidx), t->fold[f]);
    idx = cidx;
    p += 96u + (size_t)fri_sibs * 32u;
  }

  /* Terminal polynomial check */
  return equal(expected, evaluate(t->last, t->p.last_deg,
                                  scalar(s9_point(t->p.N, t->p.n_fri, idx))))
         ? REPLY_OK : BAD_PROOF;
}

ReplyCode s9_verify(const S9Claim *c, Slice proof) {
  S9Transcript t;
  const uint8_t *p = proof.data;
  unsigned i, j, total;
  size_t stride, ood_bytes;
  uint16_t indices[S9_QUERIES];
  Ext excess;

  if (!c || !p || !s9_start(&t, c)) return BAD_INPUT;
  if (proof.n != s9_proof_size(c)) return BAD_INPUT;
  if (p[0] != S9_VERSION || p[1] != S9_SUITE || p[2] != S9_HASH_KECCAK256 ||
      p[3] != (uint8_t)c->role || p[4] != (uint8_t)t.p.logN) return BAD_INPUT;
  if (memcmp(p + 5, t.channel.b, 32) != 0) return BAD_PROOF;
  p += 37;

  /* Trace & quotient depth-4 caps */
  for (i = 0; i < 2u; ++i) {
    memcpy(t.caps[i], p, S9_CAP_NODES * 32u);
    p += S9_CAP_NODES * 32u;
    t.roots[i] = s9_cap_root(i, t.caps[i]);
    if (!s9_absorb(&t, i + 1u, t.roots[i].b, 32)) return BAD_PROOF;
  }

  /* OOD evaluations at z (cur) and g*z (nxt) */
  total = s9_total_cols(&t.p);
  ood_bytes = (size_t)(total + t.p.W) * 24u;
  for (i = 0; i < total; ++i) {
    if (!s9_read_ext(p + (size_t)i * 24u, &t.ood_cur[i])) return BAD_INPUT;
  }
  for (i = 0; i < t.p.W; ++i) {
    if (!s9_read_ext(p + (size_t)(total + i) * 24u, &t.ood_nxt[i])) return BAD_INPUT;
  }
  if (!check_identity(&t, c)) return BAD_PROOF;
  if (!s9_absorb(&t, 3u, p, ood_bytes)) return BAD_PROOF;
  p += ood_bytes;

  /* FRI layer caps */
  for (i = 0; i < t.p.n_fri; ++i) {
    memcpy(t.caps[2u + i], p, S9_CAP_NODES * 32u);
    p += S9_CAP_NODES * 32u;
    t.roots[2u + i] = s9_cap_root(2u + i, t.caps[2u + i]);
    if (!s9_absorb(&t, 4u + i, t.roots[2u + i].b, 32)) return BAD_PROOF;
  }

  /* Final polynomial coefficients + mandatory canonical zero excess */
  for (i = 0; i < t.p.last_deg; ++i) {
    if (!s9_read_ext(p + (size_t)i * 24u, &t.last[i])) return BAD_INPUT;
  }
  if (!s9_read_ext(p + (size_t)t.p.last_deg * 24u, &excess) || !equal(excess, scalar(0)))
    return BAD_INPUT;
  if (!s9_absorb(&t, 4u + t.p.n_fri, p, (size_t)(t.p.last_deg + 1u) * 24u)) return BAD_PROOF;
  p += (size_t)(t.p.last_deg + 1u) * 24u;

  /* Fiat-Shamir query indices */
  if (!s9_indices(&t)) return BAD_PROOF;
  stride = s9_query_stride(&t.p);
  for (i = 0; i < S9_QUERIES; ++i) {
    unsigned idx = ((unsigned)p[i * stride] << 8) | p[i * stride + 1u];
    if (idx >= t.p.N) return BAD_INPUT;
    for (j = 0; j < i; ++j) if (indices[j] == idx) return BAD_INPUT;
    indices[i] = (uint16_t)idx;
  }

  /* Verify all 56 queries */
  for (i = 0; i < S9_QUERIES; ++i, p += stride) {
    ReplyCode rc;
    if (indices[i] != t.queries[i]) return BAD_PROOF;
    rc = verify_query(&t, indices[i], p + 2u);
    if (rc != REPLY_OK) return rc;
  }

  return (p == proof.data + proof.n) ? REPLY_OK : BAD_INPUT;
}
