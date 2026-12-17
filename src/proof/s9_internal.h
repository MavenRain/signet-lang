#ifndef SIGNET_PROOF_S9_INTERNAL_H
#define SIGNET_PROOF_S9_INTERNAL_H

#include "proof/s9.h"
#include "proof/math.h"
#include <string.h>

#define S9_MAX_N 32768u
#define S9_MAX_T 1024u
#define S9_MAX_D 2048u
#define S9_MAX_TOTAL_COLS (S9_MAX_COLS + S9_MAX_Q * 3u + 3u)

typedef struct {
  unsigned T;        /* Trace rows: 128, 256, or 1024 */
  unsigned P;        /* Block count: 2, 4, 8, or 16 */
  unsigned M;        /* Rows per block: 32 (public exec) or 64 (secret absorb+perm) */
  unsigned W;        /* Trace base columns */
  unsigned Q;        /* Quotient Ext chunks (+ 1 Ext mask -> q_cols = 3*Q + 3) */
  unsigned S;        /* Quotient chunk stride = D - 64 */
  unsigned D;        /* Column degree bound = 2 * T */
  unsigned N;        /* LDE coset domain size = 16 * D */
  unsigned logN;     /* log2(N): 12, 13, or 15 */
  unsigned n_fri;    /* Number of arity-4 FRI folding layers: 3, 4, or 5 */
  unsigned last_deg; /* Final polynomial degree bound (2 or 4; +1 excess word checked == 0) */
  unsigned is_secret;/* 0 = 32-row public exec, 1 = 64-row secret absorb+perm */
} S9Params;

typedef struct {
  uint8_t b[32];
} S9Hash;

typedef struct {
  S9Params p;
  S9Hash channel;
  S9Hash roots[2 + S9_MAX_FRI];
  S9Hash caps[2 + S9_MAX_FRI][S9_CAP_NODES];
  Ext alpha, z, g_z, rho, beta;
  Ext fold[S9_MAX_FRI];
  Ext ood_cur[S9_MAX_TOTAL_COLS];
  Ext ood_nxt[S9_MAX_COLS];
  Ext last[4];
  uint16_t queries[S9_QUERIES];
} S9Transcript;

static inline void s9_wipe(void *p, size_t n) {
  volatile uint8_t *q = (volatile uint8_t *)p;
  while (n--) *q++ = 0;
}

static inline void s9_put_ext(uint8_t *p, Ext x) {
  unsigned i;
  for (i = 0; i < 3; ++i) gold_encode(p + i * 8, x.a[i]);
}

static inline int s9_read_ext(const uint8_t *p, Ext *out) {
  unsigned i;
  for (i = 0; i < 3; ++i) {
    GoldReply r = gold_decode(p + 8 * i, 8);
    if (r.code != REPLY_OK) return 0;
    out->a[i] = r.value;
  }
  return 1;
}

static inline Ext s9_join3(const Ext *p) {
  Ext u = {{0, 1, 0}}, v = {{0, 0, 1}};
  return add(p[0], add(mul(u, p[1]), mul(v, p[2])));
}

static inline unsigned s9_q_cols(const S9Params *p) {
  return p->Q * 3u + 3u;
}

static inline unsigned s9_total_cols(const S9Params *p) {
  return p->W + s9_q_cols(p);
}

static inline int s9_role_exec(unsigned role) {
  return role == H_PROPOSE || role == H_RUN || role == H_ACTUAL;
}

static inline int s9_params_for(unsigned role, S9Params *out) {
  if (!out) return 0;
  if (s9_role_exec(role)) {
    *out = (S9Params){256, 8, 32, 16, 5, 448, 512, 8192, 13, 4, 2, 0};
    return 1;
  }
  if (role == H_ISSUE) {
    *out = (S9Params){128, 2, 64, 31, 7, 192, 256, 4096, 12, 3, 4, 1};
    return 1;
  }
  if (role == H_SHARE) {
    *out = (S9Params){256, 4, 64, 35, 5, 448, 512, 8192, 13, 4, 2, 1};
    return 1;
  }
  if (role == H_PRESENT) {
    *out = (S9Params){1024, 16, 64, 41, 4, 1984, 2048, 32768, 15, 5, 2, 1};
    return 1;
  }
  return 0;
}

/* Extended radix-2 NTT supporting up to N = 32768 (math.h ntt caps at 1024). */
static inline int s9_ntt(Ext *a, unsigned n, int backwards) {
  unsigned i, j, k, m;
  if (!a || !n || n > S9_MAX_N || (n & (n - 1u))) return 0;
  for (i = 1, j = 0; i < n; ++i) {
    for (k = n / 2; j & k; k >>= 1) j ^= k;
    j ^= k;
    if (i < j) { Ext t = a[i]; a[i] = a[j]; a[j] = t; }
  }
  for (m = 2; m <= n; m *= 2) {
    F w = root(m);
    if (backwards) w = gold_inv(w).value;
    for (i = 0; i < n; i += m) {
      F s = 1;
      for (j = i; j < i + m / 2; ++j) {
        Ext x = a[j], y = scale(a[j + m / 2], s);
        a[j] = add(x, y);
        a[j + m / 2] = sub(x, y);
        s = gold_mul(s, w);
      }
    }
  }
  if (backwards) {
    F f = gold_inv(n).value;
    for (i = 0; i < n; ++i) a[i] = scale(a[i], f);
  }
  return 1;
}

static inline void s9_lde(Ext *a, unsigned used, unsigned n, F shift) {
  unsigned i;
  F s = 1;
  for (i = 0; i < used; ++i, s = gold_mul(s, shift)) a[i] = scale(a[i], s);
  for (; i < n; ++i) a[i] = scalar(0);
  s9_ntt(a, n, 0);
}

static inline void s9_interp(Ext *p, unsigned n, F shift) {
  unsigned i;
  F r = gold_inv(shift).value, s = 1;
  s9_ntt(p, n, 1);
  for (i = 0; i < n; ++i, s = gold_mul(s, r)) p[i] = scale(p[i], s);
}

/* Arity-4 FRI fold of coset {x, i*x, -x, -i*x} where i = root(4) and i^2 = -1 mod p. */
static inline Ext s9_fold_pair(Ext lo, Ext hi, F x, Ext challenge) {
  Ext odd = scale(sub(lo, hi), gold_inv(x).value);
  return scale(add(add(lo, hi), mul(challenge, odd)), GOLD_P / 2 + 1);
}

static inline Ext s9_fold4(const Ext v[4], F x, Ext challenge) {
  F im = root(4); /* i^2 = -1 mod p; coset order: v[0]=f(x), v[1]=f(i*x), v[2]=f(-x), v[3]=f(-i*x) */
  Ext g0 = s9_fold_pair(v[0], v[2], x, challenge);
  Ext g1 = s9_fold_pair(v[1], v[3], gold_mul(im, x), challenge);
  return s9_fold_pair(g0, g1, gold_mul(x, x), mul(challenge, challenge));
}

/* Coset point at layer l (arity-4: domain size N >> (2*l), shift = 7^(4^l)). */
static inline F s9_point(unsigned N, unsigned layer, unsigned index) {
  F sh = fp_pow(7, (F)1 << (2u * layer));
  F w = root(N >> (2u * layer));
  return gold_mul(sh, fp_pow(w, index));
}

/* DEEP batching at query point x. Both sums use Horner order in rho:
     y1 = sum_{i=0..total-1} rho^(total-1-i) * (row[i] - ood_cur[i])
     y2 = sum_{j=0..W-1}     rho^(W-1-j)     * (row[j] - ood_nxt[j])
   Result: (y1 / (x - z) + rho * y2 / (x - g*z)) * (x + beta).
   Each DEEP quotient has degree <= D - 2. The factor (x + beta) keeps the
   degree <= D - 1 < D and binds the degree-1 challenge beta, as in S8.
   The prover and the verifier share this function. */
static inline Ext s9_deep(const S9Transcript *t, const F *row, F x) {
  unsigned i, total = s9_total_cols(&t->p);
  Ext y1 = scalar(0), y2 = scalar(0), inv1, inv2, term1, term2;
  for (i = 0; i < total; ++i)
    y1 = add(mul(y1, t->rho), sub(scalar(row[i]), t->ood_cur[i]));
  for (i = 0; i < t->p.W; ++i)
    y2 = add(mul(y2, t->rho), sub(scalar(row[i]), t->ood_nxt[i]));
  inv1 = inverse(sub(scalar(x), t->z));
  inv2 = inverse(sub(scalar(x), t->g_z));
  term1 = mul(y1, inv1);
  term2 = mul(mul(y2, inv2), t->rho);
  return mul(add(term1, term2), add(scalar(x), t->beta));
}

/* Keccak-256 framed transcript & Merkle functions (s9_channel.c). */
S9Hash s9_hash(unsigned domain, unsigned layer, unsigned index, const uint8_t *p, size_t n);
S9Hash s9_node(unsigned layer, unsigned index, S9Hash left, S9Hash right);
S9Hash s9_cap_root(unsigned layer, const S9Hash cap[S9_CAP_NODES]);
int s9_start(S9Transcript *t, const S9Claim *c);
int s9_absorb(S9Transcript *t, unsigned round, const uint8_t *p, size_t n);
int s9_indices(S9Transcript *t);
size_t s9_query_stride(const S9Params *p);

/* Unified vertical Poseidon2 AIR (s9_air.c):
   - s9_air_eval: evaluates expected Q(x) at any x not in H (identical in prover & verifier!).
   - s9_air_build_trace: fills trace[0..T-1][0..W-1] for the prover and checks every row == 0.
   s9_air_eval writes the value to OUT. It returns 0 when a constraint group
   did not fit in S9_MAX_TERMS, and the caller must then refuse (fail closed).
   The module keeps global tables and a global overflow flag: use one thread. */
int s9_air_eval(const S9Claim *c, const Ext *cur, const Ext *nxt, Ext x, Ext alpha, Ext *out);
int s9_air_build_trace(const S9Claim *c, Slice secret, const S9PresentWitness *pw,
                       F trace[S9_MAX_T][S9_MAX_COLS]);

#endif
