#include "t1/manifest.h"

int t1_manifest_shape(const T1Manifest *m) {
  if (!m) return 0;
  if (m->target != T1_TARGET_WASM && m->target != T1_TARGET_EVM) return 0;
  if (!s5_site_valid(&m->site)) return 0;
  if (!s4_canonical(DIGEST(m->policy)) || !s4_canonical(DIGEST(m->root))
      || !s4_canonical(DIGEST(m->verifier))) return 0;
  if (!m->t || m->t > m->n || m->n > S4_LEAVES) return 0;
  if (!m->input_cap || m->input_cap > T1_INPUT_CAP) return 0;
  if (!m->output_cap || m->output_cap > T1_OUTPUT_CAP) return 0;
  if (!m->memory_cap || m->memory_cap > T1_MEMORY_CAP) return 0;
  if (!m->step_cap || m->step_cap > T1_STEP_CAP) return 0;
  if (!m->perm_cap || m->perm_cap > T1_PERM_CAP) return 0;
  return 1;
}

int t1_manifest_hash(const T1Manifest *m, S4Digest *out) {
  const S5Site *s;
  if (!t1_manifest_shape(m) || !out) return 0;
  s = &m->site;
  {
    Slice f[] = {
      NUMBER(m->target),
      DIGEST(s->program), NUMBER(s->mode), NUMBER(s->chain),
      NUMBER(s->contract), NUMBER(s->retained), NUMBER(s->leaves),
      DIGEST(m->policy), DIGEST(m->root),
      NUMBER(m->n), NUMBER(m->t),
      DIGEST(m->verifier),
      NUMBER(m->input_cap), NUMBER(m->output_cap),
      NUMBER(m->memory_cap), NUMBER(m->step_cap), NUMBER(m->perm_cap)
    };
    return s5_hash(H_MANIFEST, 17, f, out);
  }
}

int t1_manifest_build(const T1Manifest *spec, T1Manifest *out) {
  T1Manifest m;
  if (!spec || !out || !t1_manifest_shape(spec)) return 0;
  m = *spec;
  if (!t1_manifest_hash(&m, &m.digest)) return 0;
  *out = m;
  return 1;
}

int t1_manifest_valid(const T1Manifest *m) {
  S4Digest d;
  return m && s4_canonical(DIGEST(m->digest)) && t1_manifest_hash(m, &d)
    && same_digest(d, m->digest);
}

unsigned t1_manifest_pack(const T1Manifest *m, uint8_t *b, size_t cap) {
  if (!b || cap < T1_MANIFEST_BYTES || !t1_manifest_valid(m)) return 0;
  s4_u32(b, m->target);
  s5_pack_site(&m->site, b + 4);
  memcpy(b + 56, m->policy.b, 32);
  memcpy(b + 88, m->root.b, 32);
  s4_u32(b + 120, m->n);
  s4_u32(b + 124, m->t);
  memcpy(b + 128, m->verifier.b, 32);
  s4_u32(b + 160, m->input_cap);
  s4_u32(b + 164, m->output_cap);
  s4_u32(b + 168, m->memory_cap);
  s4_u32(b + 172, m->step_cap);
  s4_u32(b + 176, m->perm_cap);
  memcpy(b + 180, m->digest.b, 32);
  return T1_MANIFEST_BYTES;
}

int t1_manifest_read(Slice input, T1Manifest *out) {
  T1Manifest m;
  const uint8_t *b = input.data;
  if (!b || !out || input.n != T1_MANIFEST_BYTES) return 0;
  memset(&m, 0, sizeof m);
  m.target = s4_read32(b);
  if (!s5_read_site((Slice){b + 4, S5_SITE_BYTES}, &m.site)) return 0;
  memcpy(m.policy.b, b + 56, 32);
  memcpy(m.root.b, b + 88, 32);
  m.n = s4_read32(b + 120);
  m.t = s4_read32(b + 124);
  memcpy(m.verifier.b, b + 128, 32);
  m.input_cap = s4_read32(b + 160);
  m.output_cap = s4_read32(b + 164);
  m.memory_cap = s4_read32(b + 168);
  m.step_cap = s4_read32(b + 172);
  m.perm_cap = s4_read32(b + 176);
  memcpy(m.digest.b, b + 180, 32);
  if (!t1_manifest_valid(&m)) return 0;
  *out = m;
  return 1;
}

int t1_manifest_matches(const T1Manifest *m, uint32_t target, const S5Site *site,
                        const S4Digest *policy, const S4Digest *root,
                        uint32_t n, uint32_t t, const S4Digest *verifier) {
  return t1_manifest_valid(m) && site && policy && root && verifier
    && m->target == target && s5_same_site(&m->site, site)
    && same_digest(m->policy, *policy) && same_digest(m->root, *root)
    && m->n == n && m->t == t && same_digest(m->verifier, *verifier);
}

/* H_CALL over 1..6190 bytes; zero digest for empty bytes. */
static int call_block_digest(Slice bytes, S4Digest *out) {
  unsigned i = 0;
  size_t at = 0;
  uint8_t parts[32 * ((S5_CALL_MAX + 511) / 512)];
  if (!out || (bytes.n && !bytes.data) || bytes.n > S5_CALL_MAX) return 0;
  if (!bytes.n) {
    memset(out->b, 0, 32);
    return 1;
  }
  while (at < bytes.n) {
    S4Digest part;
    size_t n = bytes.n - at > 512 ? 512 : bytes.n - at;
    if (!s5_hash(H_CALL_PART, 2, (Slice[]){NUMBER(i), {bytes.data + at, n}}, &part))
      return 0;
    memcpy(parts + 32 * i, part.b, 32);
    at += n;
    ++i;
  }
  return s5_hash(H_CALL, 3, (Slice[]){NUMBER((uint32_t)bytes.n), NUMBER(i), {parts, 32 * i}}, out);
}

/* Public T1 byte-slice digest over 0..T1_INPUT_CAP bytes: exact H_CALL up to
   S5_CALL_MAX, and H_CHANNEL over [be32(len), H_CALL(block0), ...] above it. */
int t1_call_digest(Slice bytes, S4Digest *out) {
  uint8_t agg[4 + 32 * 3];
  size_t at = 0;
  unsigned blk = 0;
  if (!out || (bytes.n && !bytes.data) || bytes.n > T1_INPUT_CAP) return 0;
  if (bytes.n <= S5_CALL_MAX) return call_block_digest(bytes, out);
  s4_u32(agg, (uint32_t)bytes.n);
  while (at < bytes.n) {
    S4Digest d;
    size_t n = bytes.n - at > S5_CALL_MAX ? S5_CALL_MAX : bytes.n - at;
    if (blk >= 3 || !call_block_digest((Slice){bytes.data + at, n}, &d)) return 0;
    memcpy(agg + 4 + 32 * blk, d.b, 32);
    at += n;
    ++blk;
  }
  return s4_hash(H_CHANNEL, 1, &(Slice){agg, 4 + 32 * blk}, out) == REPLY_OK;
}

int t1_run_digest(const T1RunEvidence *e, S4Digest *out) {
  if (!e || !out) return 0;
  {
    Slice f[] = {
      DIGEST(e->manifest), NUMBER(e->entry), DIGEST(e->input_digest),
      NUMBER(e->caller), NUMBER(e->height),
      DIGEST(e->before_state), DIGEST(e->after_state),
      NUMBER(e->code), NUMBER(e->writes), NUMBER(e->events),
      DIGEST(e->output_digest), NUMBER(e->perms), NUMBER(e->steps)
    };
    return s5_hash(H_RUN, 13, f, out);
  }
}

int t1_actual_digest(const T1ActualEvidence *e, S4Digest *out) {
  if (!e || !out) return 0;
  {
    Slice f[] = {
      DIGEST(e->instance), DIGEST(e->policy), DIGEST(e->calldata_digest),
      NUMBER(e->caller), NUMBER(e->height),
      DIGEST(e->before_root), DIGEST(e->after_root),
      NUMBER(e->code), NUMBER(e->writes), NUMBER(e->events),
      NUMBER(e->gas_limit), NUMBER(e->proposal_ok),
      DIGEST(e->event_digest), DIGEST(e->reply_digest)
    };
    return s5_hash(H_ACTUAL, 14, f, out);
  }
}

int t1_program_digest(uint8_t kind, const uint8_t *bytes, size_t len, S4Digest *out) {
  if (!out || !kind || (len && !bytes) || len > (size_t)1024 * 1024) return 0;
  return s4_program_hash(S6_FORMAT, S6_CHECKER, S6_PROFILE, kind, bytes, len, out);
}
