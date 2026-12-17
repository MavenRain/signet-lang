#include "proof/s9_internal.h"

/* ===== Standalone Keccak-256 (rate 136, suffix 0x01, 24 rounds) ===== */

typedef struct {
  uint64_t lane[25];
  unsigned used;
} S9Keccak;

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

static void k_init(S9Keccak *k) {
  memset(k, 0, sizeof *k);
}

static void k_absorb(S9Keccak *k, const uint8_t *data, size_t len) {
  size_t i;
  for (i = 0; i < len; ++i) {
    k->lane[k->used / 8] ^= (uint64_t)data[i] << (8u * (k->used % 8u));
    if (++k->used == 136u) {
      k_permute(k->lane);
      k->used = 0;
    }
  }
}

static void k_final(S9Keccak *k, uint8_t out[32]) {
  unsigned i;
  k->lane[k->used / 8] ^= UINT64_C(1) << (8u * (k->used % 8u));
  k->lane[16] ^= UINT64_C(1) << 63;
  k_permute(k->lane);
  for (i = 0; i < 32; ++i)
    out[i] = (uint8_t)(k->lane[i / 8] >> (8u * (i % 8u)));
}

void s9_keccak256(const uint8_t *data, size_t len, uint8_t out[32]) {
  S9Keccak k;
  k_init(&k);
  if (len) k_absorb(&k, data, len);
  k_final(&k, out);
}

int s9_v2_verifier_id(S4Digest *out) {
  static const char tag[] = "SIGNET-S9-V2-KECCAK-STARK";
  Slice s = {(const uint8_t *)tag, 25u};
  return out && s4_hash(H_CHANNEL, 1, &s, out) == REPLY_OK;
}

int s9_calldata_digest(Slice bytes, S4Digest *out) {
  uint8_t buf[40];
  Slice s = {buf, sizeof buf};
  if (!out || (bytes.n && !bytes.data)) return 0;
  if (bytes.n <= S5_CALL_MAX) return t1_call_digest(bytes, out);
  if (bytes.n > 256u * 1024u) return 0;
  buf[0] = 'S'; buf[1] = '9'; buf[2] = 'C'; buf[3] = 'D';
  s4_u32(buf + 4, (uint32_t)bytes.n);
  s9_keccak256(bytes.data, bytes.n, buf + 8);
  return s4_hash(H_CHANNEL, 1, &s, out) == REPLY_OK;
}

/* Prefix-free domain-separated Keccak-256 frame:
   "S9" || ver(1) || hash_suite(1) || be32(domain) || be32(layer) || be32(index) || be32(n) || p[0..n-1] */
S9Hash s9_hash(unsigned domain, unsigned layer, unsigned index, const uint8_t *p, size_t n) {
  uint8_t hdr[20];
  S9Keccak k;
  S9Hash out;
  hdr[0] = 'S';
  hdr[1] = '9';
  hdr[2] = S9_VERSION;
  hdr[3] = S9_HASH_KECCAK256;
  s4_u32(hdr + 4, (uint32_t)domain);
  s4_u32(hdr + 8, (uint32_t)layer);
  s4_u32(hdr + 12, (uint32_t)index);
  s4_u32(hdr + 16, (uint32_t)n);
  k_init(&k);
  k_absorb(&k, hdr, sizeof hdr);
  if (n) k_absorb(&k, p, n);
  k_final(&k, out.b);
  return out;
}

S9Hash s9_node(unsigned layer, unsigned index, S9Hash left, S9Hash right) {
  uint8_t buf[64];
  memcpy(buf, left.b, 32);
  memcpy(buf + 32, right.b, 32);
  return s9_hash(H_NODE, layer, index, buf, 64);
}

S9Hash s9_cap_root(unsigned layer, const S9Hash cap[S9_CAP_NODES]) {
  S9Hash lvl[S9_CAP_NODES];
  unsigned width, i;
  memcpy(lvl, cap, sizeof lvl);
  for (width = S9_CAP_NODES / 2u; width >= 1u; width >>= 1) {
    for (i = 0; i < width; ++i)
      lvl[i] = s9_node(layer, width + i, lvl[2u * i], lvl[2u * i + 1u]);
  }
  return lvl[0];
}

static unsigned encode_state(uint8_t *p, const S8State *s) {
  unsigned i;
  s4_u32(p, s->used);
  s4_u32(p + 4, s->reserved);
  s4_u32(p + 8, s->count);
  for (i = 0; i < S5_SLOTS; ++i) {
    s4_u32(p + 12 + i * 12, s->phase[i]);
    s4_u32(p + 16 + i * 12, s->mask[i]);
    s4_u32(p + 20 + i * 12, s->position[i]);
  }
  return 12u + 12u * S5_SLOTS;
}

int s9_start(S9Transcript *t, const S9Claim *c) {
  static const S4Digest zero = {{0}};
  uint8_t b[384];
  unsigned i, n = 168u;
  if (!t || !c) return 0;
  memset(t, 0, sizeof *t);
  if (!s9_params_for(c->role, &t->p)) return 0;
  if (c->index >= S4_LEAVES) return 0;
  if (c->role == H_ISSUE && (c->index || !same_digest(c->response, zero))) return 0;
  if (!s4_canonical(DIGEST(c->manifest)) || !s4_canonical(DIGEST(c->statement)) ||
      !s4_canonical(DIGEST(c->binding)) || !s4_canonical(DIGEST(c->target)) ||
      !s4_canonical(DIGEST(c->response))) return 0;

  if (s9_role_exec(c->role)) {
    S4Digest d;
    unsigned want = (c->role == H_ACTUAL) ? 312u : (c->role == H_RUN ? 248u : 276u);
    if (c->length != want || !s5_frame(c->role, (Slice){c->frame, c->length}, &d) ||
        !same_digest(d, c->statement) || c->frame[c->length] != 1u) return 0;
    for (i = c->length + 1u; i < sizeof c->frame; ++i)
      if (c->frame[i]) return 0;
  } else if (c->role == H_PRESENT) {
    S4Digest inst;
    if (!s5_site_valid(&c->site) || c->site.mode != 1u ||
        !s5_instance(&c->site, &inst) || !same_digest(inst, c->instance) ||
        !s4_canonical(DIGEST(c->policy_id)) || !s4_canonical(DIGEST(c->key_root)) ||
        !s4_canonical(DIGEST(c->checkpoint)) ||
        !c->t || c->t > c->n || c->n > S4_LEAVES ||
        !c->issuer1 || (c->issuer2 && c->issuer2 == c->issuer1) ||
        !c->count || c->count > c->site.leaves || c->count > S5_LEAVES) return 0;
  }

  s4_u32(b, c->role);
  s4_u32(b + 4, c->index);
  memcpy(b + 8, c->manifest.b, 32);
  memcpy(b + 40, c->statement.b, 32);
  memcpy(b + 72, c->binding.b, 32);
  memcpy(b + 104, c->target.b, 32);
  memcpy(b + 136, c->response.b, 32);

  if (c->role == H_PRESENT) {
    s5_pack_site(&c->site, b + n); n += S5_SITE_BYTES;
    memcpy(b + n, c->instance.b, 32); n += 32;
    memcpy(b + n, c->policy_id.b, 32); n += 32;
    memcpy(b + n, c->key_root.b, 32); n += 32;
    memcpy(b + n, c->checkpoint.b, 32); n += 32;
    s4_u32(b + n, c->n); n += 4;
    s4_u32(b + n, c->t); n += 4;
    s4_u32(b + n, c->issuer1); n += 4;
    s4_u32(b + n, c->issuer2); n += 4;
    s4_u32(b + n, c->count); n += 4;
  } else if (s9_role_exec(c->role)) {
    const S8Step *s = &c->step;
    n += encode_state(b + n, &s->before);
    n += encode_state(b + n, &s->after);
    s4_u32(b + n, s->op);
    s4_u32(b + n + 4, s->code);
    s4_u32(b + n + 8, s->selected);
    s4_u32(b + n + 12, s->writes);
    s4_u32(b + n + 16, s->events);
    s4_u32(b + n + 20, s->index);
    n += 24u;
  }

  t->channel = s9_hash(H_CHANNEL, 0, 0, b, n);
  return 1;
}

static uint64_t read_be64(const uint8_t *p) {
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
         ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
         ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
         ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static int s9_draw(S9Hash seed, unsigned round, unsigned base, int z_point, Ext *out) {
  unsigned ctr;
  for (ctr = 0; ctr < 64u; ++ctr) {
    S9Hash h = s9_hash(H_FRI, round, base + ctr, seed.b, 32);
    uint64_t w0 = read_be64(h.b);
    uint64_t w1 = read_be64(h.b + 8);
    uint64_t w2 = read_be64(h.b + 16);
    if (w0 >= GOLD_P || w1 >= GOLD_P || w2 >= GOLD_P) continue;
    if (z_point && (!w0 || (!w1 && !w2))) continue;
    out->a[0] = w0;
    out->a[1] = w1;
    out->a[2] = w2;
    return 1;
  }
  return 0;
}

int s9_absorb(S9Transcript *t, unsigned round, const uint8_t *p, size_t n) {
  S9Hash d = s9_hash(H_TRACE, round, 0, p, n);
  uint8_t b[64];
  memcpy(b, t->channel.b, 32);
  memcpy(b + 32, d.b, 32);
  t->channel = s9_hash(H_CHANNEL, round, 1, b, 64);

  if (round == 1u) {
    return s9_draw(t->channel, 1u, 0u, 0, &t->alpha);
  }
  if (round == 2u) {
    if (!s9_draw(t->channel, 2u, 0u, 1, &t->z)) return 0;
    t->g_z = scale(t->z, root(t->p.T));
    return 1;
  }
  if (round == 3u) {
    return s9_draw(t->channel, 3u, 0u, 0, &t->rho) &&
           s9_draw(t->channel, 3u, 64u, 0, &t->beta);
  }
  if (round >= 4u && round < 4u + t->p.n_fri) {
    return s9_draw(t->channel, round, 0u, 0, &t->fold[round - 4u]);
  }
  return 1;
}

int s9_indices(S9Transcript *t) {
  unsigned out_n = 0, ctr = 0, lane, k;
  unsigned mask = t->p.N - 1u;
  while (out_n < S9_QUERIES) {
    S9Hash h;
    if (ctr >= 64u) return 0;
    h = s9_hash(H_FRI, 9u, ctr++, t->channel.b, 32);
    for (lane = 0; lane < 16u && out_n < S9_QUERIES; ++lane) {
      uint16_t idx = (uint16_t)((((unsigned)h.b[2u * lane] << 8) | h.b[2u * lane + 1u]) & mask);
      int dup = 0;
      for (k = 0; k < out_n; ++k) {
        if (t->queries[k] == idx) { dup = 1; break; }
      }
      if (!dup) t->queries[out_n++] = idx;
    }
  }
  return 1;
}

size_t s9_query_start(const S9Claim *c) {
  S9Params p;
  if (!c || !s9_params_for(c->role, &p)) return 0;
  return 5u + 32u + (size_t)(2u + p.n_fri) * S9_CAP_NODES * 32u +
         (size_t)(s9_total_cols(&p) + p.W) * 24u + (size_t)(p.last_deg + 1u) * 24u;
}

size_t s9_query_stride(const S9Params *p) {
  size_t s = 2u;
  unsigned f;
  s += (size_t)p->W * 8u + (size_t)(p->logN - S9_CAP_DEPTH) * 32u;
  s += (size_t)s9_q_cols(p) * 8u + (size_t)(p->logN - S9_CAP_DEPTH) * 32u;
  for (f = 0; f < p->n_fri; ++f) {
    unsigned h = p->logN - 2u * f - 2u;
    s += 96u + (size_t)(h - S9_CAP_DEPTH) * 32u;
  }
  return s;
}

size_t s9_proof_size(const S9Claim *c) {
  S9Params p;
  size_t q0;
  if (!c || !s9_params_for(c->role, &p)) return 0;
  q0 = s9_query_start(c);
  return q0 + (size_t)S9_QUERIES * s9_query_stride(&p);
}
