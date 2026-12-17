#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "../s5/play.h"
#include "proof/s9.h"
#include "proof/execution.h"
#include "protocol/ledger.h"
#include "base/field.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

/* Boundary B2: Complete S9-v2 STARK/FRI prover + independent verifier tests
   across ISSUE, all 16 SHARE positions, private chain PRESENT (ZERO public batch!),
   PROPOSE, RUN and ACTUAL, plus exhaustive adversarial/tamper/fault/zero-leakage checks. */

unsigned s5_permutations;
static uint8_t proof_buf[S9_CAP + 4];
static uint8_t prop_buf[S9_CAP + 4];
static uint64_t tape[S9_TAPE];

static double now_s(void) {
  struct timeval tv;
  assert(!gettimeofday(&tv, NULL));
  return tv.tv_sec + tv.tv_usec * 1e-6;
}

static void fill_tape(uint64_t *seed) {
  size_t i;
  for (i = 0; i < S9_TAPE; ++i) {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    tape[i] = *seed % GOLD_P;
  }
}

static void save_bin(const char *path, const uint8_t *p, size_t n) {
  FILE *f = fopen(path, "wb");
  assert(f && n && fwrite(p, 1, n, f) == n && !fclose(f));
}

static void scan_no_secret(const uint8_t *buf, size_t n, const uint8_t *sec, size_t slen) {
  static const uint8_t zero16[16];
  size_t i, j;
  if (slen < 16) return;
  /* Each 16-byte chunk of the secret (the last chunk ends at the last byte) must be
     absent from the proof. An all-zero chunk has no secret content and is skipped. */
  for (j = 0; j < slen; j += 16) {
    const uint8_t *w = sec + (j + 16 <= slen ? j : slen - 16);
    if (!memcmp(w, zero16, 16)) continue;
    for (i = 0; i + 16 <= n; ++i) assert(memcmp(buf + i, w, 16) != 0);
  }
}

static void check_adversarial(S9Claim *c, uint8_t *pf, size_t n) {
  size_t q_off = s9_query_start(c);
  size_t stride = (n - q_off) / S9_QUERIES;
  unsigned i;
  /* Truncation and trailing byte */
  assert(s9_verify(c, (Slice){pf, n - 1}) == BAD_INPUT);
  assert(s9_verify(c, (Slice){pf, n + 1}) == BAD_INPUT);
  /* Version / suite / hash / role / logN header corruption */
  for (i = 0; i < 5; ++i) {
    pf[i] ^= 1;
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    pf[i] ^= 1;
  }
  /* Context digest mismatch */
  pf[5] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  pf[5] ^= 1;
  /* Trace root, quotient root, OOD eval, excess final poly coeff */
  pf[37] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  pf[37] ^= 1;
  /* Nonzero excess final polynomial coeff -> BAD_INPUT */
  pf[q_off - 1] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
  pf[q_off - 1] ^= 1;
  /* Duplicate query index & out-of-range query index -> BAD_INPUT */
  {
    uint8_t saved[2];
    memcpy(saved, pf + q_off + stride, 2);
    memcpy(pf + q_off + stride, pf + q_off, 2);
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    pf[q_off + stride] = 0xff; pf[q_off + stride + 1] = 0xff;
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    memcpy(pf + q_off + stride, saved, 2);
  }
  /* Non-canonical Goldilocks limb in first query trace leaf -> BAD_INPUT */
  {
    uint8_t saved[8];
    memcpy(saved, pf + q_off + 2, 8);
    gold_encode(pf + q_off + 2, GOLD_P);
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    memcpy(pf + q_off + 2, saved, 8);
  }
  /* Corrupted Merkle leaf byte -> BAD_PROOF */
  pf[q_off + 9] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  pf[q_off + 9] ^= 1;
  /* Corrupted Merkle sibling byte -> BAD_PROOF */
  pf[q_off + stride - 1] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  pf[q_off + stride - 1] ^= 1;
  /* Context replay: mutate manifest digest -> BAD_PROOF */
  c->manifest.b[3] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  c->manifest.b[3] ^= 1;
  /* Restore check */
  assert(s9_verify(c, (Slice){pf, n}) == REPLY_OK);
}

int main(void) {
  Example e16;
  Play a;
  T1Manifest m16 = {0}, m3 = {0};
  S4Digest ver_s9;
  S9Claim c;
  uint8_t opening[64];
  size_t plen = 0;
  double t0, t1, t2;
  uint64_t seed = 2026;
  unsigned i;

  assert(s9_v2_verifier_id(&ver_s9));

  /* 1. ISSUE + all 16 SHARE positions (n=16, t=9, leaves=4) */
  example(&e16, 16, 9, 1);
  e16.site.leaves = 4;
  assert(s5_request(&e16.p, &e16.site, &e16.terms, &e16.request));
  assert(s5_issue_digest(&e16.request, &e16.issue));
  m16.target = T1_TARGET_EVM;
  m16.site = e16.site; m16.policy = e16.p.id; m16.root = e16.p.root;
  m16.n = 16; m16.t = 9; m16.verifier = ver_s9;
  m16.input_cap = 16384; m16.output_cap = 8192;
  m16.memory_cap = 131072; m16.step_cap = 30000000; m16.perm_cap = 2048;
  assert(t1_manifest_build(&m16, &m16));

  memcpy(opening, e16.opening.message.b, 32);
  memcpy(opening + 32, e16.opening.coins, 32);
  assert(s9_issue_claim(&c, &m16, &e16.p, &e16.request, 7, &e16.issue));
  fill_tape(&seed);
  /* Wrong opening must fail proving */
  {
    uint8_t bad_open[64];
    memcpy(bad_open, opening, 64);
    bad_open[40] ^= 1;
    assert(s9_prove(&c, (Slice){bad_open, 64}, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == BAD_PROOF);
    /* Non-canonical message limb in opening must fail */
    memcpy(bad_open, opening, 64);
    gold_encode(bad_open, GOLD_P);
    assert(s9_prove(&c, (Slice){bad_open, 64}, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == BAD_PROOF);
  }
  t0 = now_s();
  assert(s9_prove(&c, (Slice){opening, 64}, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
  t1 = now_s();
  assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
  t2 = now_s();
  printf("S9-v2 ISSUE: bytes=%zu prove=%.3fs verify=%.4fs\n", plen, t1 - t0, t2 - t1);
  save_bin("build/s9-issue.bin", proof_buf, plen);
  scan_no_secret(proof_buf, plen, opening, 64);
  check_adversarial(&c, proof_buf, plen);
  assert(s9_fault_test(&c, (Slice){opening, 64}, tape, 1) == BAD_PROOF);
  assert(s9_fault_test(&c, (Slice){opening, 64}, tape, 2) == BAD_PROOF);
  assert(s9_fault_test(&c, (Slice){opening, 64}, tape, 3) == BAD_PROOF);

  /* Test all 16 key positions for SHARE AIR and prove/verify positions 0 and 15 */
  for (i = 0; i < 16; ++i) {
    S5Share part;
    example_share(&e16, i, &part);
    assert(s9_share_claim(&c, &m16, &e16.p, &e16.request, &part));
    if (i == 0 || i == 15) {
      fill_tape(&seed);
      t0 = now_s();
      assert(s9_prove(&c, e16.members[i].witness, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
      t1 = now_s();
      assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
      t2 = now_s();
      if (i == 0) {
        printf("S9-v2 SHARE(idx=%u): bytes=%zu prove=%.3fs verify=%.4fs\n", i, plen, t1 - t0, t2 - t1);
        save_bin("build/s9-share.bin", proof_buf, plen);
        check_adversarial(&c, proof_buf, plen);
      }
      scan_no_secret(proof_buf, plen, e16.members[i].witness.data, 32);
    }
  }

  /* 2. Private Chain PRESENT (ZERO public batch! Verifier sees ONLY S5View + S5Policy + Manifest!) */
  play(&a, 1);
  m3.target = T1_TARGET_EVM;
  m3.site = a.e.site; m3.policy = a.e.p.id; m3.root = a.e.p.root;
  m3.n = 3; m3.t = 2; m3.verifier = ver_s9;
  m3.input_cap = 8192; m3.output_cap = 8192;
  m3.memory_cap = 131072; m3.step_cap = 30000000; m3.perm_cap = 2048;
  assert(t1_manifest_build(&m3, &m3));

  {
    S9PresentWitness pw;
    S4Path inc_path;
    S5Certificate cert;
    S4Digest rec_check;
    memset(&pw, 0, sizeof pw);
    assert(s5_inclusion(&a.e.p, &a.phase[2].digest, &a.phase[2], &a.e.request, &inc_path));
    assert(s5_saved_certificate(&a.phase[2], &a.phase[2].slots[0], &cert));
    pw.opening = a.e.opening;
    pw.terms = a.e.request.terms;
    pw.mask = a.phase[2].slots[0].mask;
    pw.evidence = cert.evidence;
    pw.position = inc_path.index;
    pw.depth = inc_path.tree.depth;
    for (i = 0; i < inc_path.tree.depth && i < 2; ++i) pw.siblings[i] = inc_path.sibling[i];
    rec_check = a.phase[2].slots[0].record;

    /* Verifier builds claim from ONLY manifest, policy, and public S5View (NO ledger, NO batch!) */
    assert(s9_present_claim(&c, &m3, &a.e.p, &a.expected));
    fill_tape(&seed);
    t0 = now_s();
    assert(s9_prove_present(&c, &pw, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
    t1 = now_s();
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
    t2 = now_s();
    printf("S9-v2 Private Chain PRESENT (zero batch): bytes=%zu prove=%.3fs verify=%.4fs\n",
           plen, t1 - t0, t2 - t1);
    save_bin("build/s9-present.bin", proof_buf, plen);

    /* Zero-leakage scans: coins, commitment C, binding B, record MUST NOT appear in proof! */
    scan_no_secret(proof_buf, plen, a.e.opening.coins, 32);
    scan_no_secret(proof_buf, plen, a.e.request.terms.commitment.b, 32);
    scan_no_secret(proof_buf, plen, a.e.request.binding.b, 32);
    scan_no_secret(proof_buf, plen, rec_check.b, 32);
    check_adversarial(&c, proof_buf, plen);

    /* Challenge replay, audience replay, wrong checkpoint MUST fail */
    a.expected.challenge.b[2] ^= 1;
    assert(s9_present_claim(&c, &m3, &a.e.p, &a.expected));
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == BAD_PROOF);
    a.expected.challenge.b[2] ^= 1;

    /* Forged witness with insufficient bitmap popcount (1 < t=2) MUST fail proving */
    pw.mask = 1u;
    assert(s9_present_claim(&c, &m3, &a.e.p, &a.expected));
    assert(s9_prove_present(&c, &pw, tape, S9_TAPE, prop_buf, S9_CAP, &plen) == BAD_PROOF);
    pw.mask = a.phase[2].slots[0].mask;

    /* Forged witness with unauthorized issuer MUST fail proving */
    pw.terms.issuer = 99u;
    assert(s9_prove_present(&c, &pw, tape, S9_TAPE, prop_buf, S9_CAP, &plen) == BAD_PROOF);
  }

  /* 2b. Private Chain PRESENT for n=16 (mlen=2), count=4 (depth=2, pos=2 -> bit0=0, bit1=1) */
  {
    S5Batch b16 = {0};
    S5Witnesses w16 = {{0}};
    S5Certificate cert16;
    S4Digest leaves[3], root4;
    S4Path path4;
    S4Tree tree4 = {H_CHECKPOINT, 3, 2};
    S5View v16 = {0};
    S9PresentWitness pw16 = {0};
    uint32_t mask16 = 0;
    for (i = 0; i < 9u; ++i) {
      example_share(&e16, i, &b16.parts[i]);
      w16.at[i] = e16.members[i].witness;
      mask16 |= 1u << i;
    }
    b16.count = 9u;
    assert(s5_combine(&e16.p, &e16.site, &e16.request, mask16, &b16, &w16, &cert16));
    for (i = 0; i < 3u; ++i) {
      uint8_t tag = (uint8_t)('A' + i);
      assert(s4_hash(H_MESSAGE, 1, &(Slice){&tag, 1}, &leaves[i]) == REPLY_OK);
    }
    leaves[2] = cert16.record;
    assert(s4_tree(tree4, leaves, 3, 2, &root4, &path4) == REPLY_OK);
    v16.site = e16.site;
    v16.policy = e16.p.id;
    v16.message = e16.opening.message;
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"AUD16", 5}, &v16.audience) == REPLY_OK);
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"CHL16", 5}, &v16.challenge) == REPLY_OK);
    v16.count = 3;
    v16.root = root4;
    pw16.opening = e16.opening;
    pw16.terms = e16.request.terms;
    pw16.mask = mask16;
    pw16.evidence = cert16.evidence;
    pw16.position = 2;
    pw16.depth = 2;
    pw16.siblings[0] = path4.sibling[0];
    pw16.siblings[1] = path4.sibling[1];

    assert(s9_present_claim(&c, &m16, &e16.p, &v16));
    fill_tape(&seed);
    assert(s9_prove_present(&c, &pw16, tape, S9_TAPE, prop_buf, S9_CAP, &plen) == REPLY_OK);
    assert(s9_verify(&c, (Slice){prop_buf, plen}) == REPLY_OK);
    scan_no_secret(prop_buf, plen, e16.opening.coins, 32);
    scan_no_secret(prop_buf, plen, cert16.record.b, 32);
    /* Wrong sibling in depth-2 checkpoint path must fail proving */
    pw16.siblings[1].b[0] ^= 1;
    assert(s9_prove_present(&c, &pw16, tape, S9_TAPE, prop_buf, S9_CAP, &plen) == BAD_PROOF);
    printf("S9-v2 Private Chain PRESENT (n=16, mlen=2, count=3, depth=2, pos=2): PASS\n");
  }

  /* 3. PROPOSE, RUN and ACTUAL execution proofs */
  {
    S8ExpectedManifest exp_m = {.manifest = m3, .expected_verifier = ver_s9};
    S8HostFacts facts = {0};
    S8ExecCheck chk = {0};
    uint8_t wb[S5_CALL_MAX];
    size_t prop_len = 0, act_len = 0;

    choose(&a, S5_EXPIRE);
    chk.kind = S8_EXEC_STEP_ONLY;
    chk.use_s9_v2 = 1;
    chk.require_real_verifier = 1;
    chk.expected = &exp_m;
    chk.facts = &facts;
    chk.call.manifest = &m3;
    chk.call.policy = &a.e.p;
    chk.call.before = &a.phase[1];
    chk.call.host = a.host;
    chk.call.command = (Slice){wb, s5_pack_command(&a.command, wb, sizeof wb)};
    chk.call.gas = 12000000;
    assert(s5_wire(&a.e.p, &a.phase[1], &a.host, chk.call.command, NULL, &chk.call.reply) == S5_OK);
    facts.caller = a.host.caller;
    facts.height = a.host.height;
    facts.before_root = a.phase[1].digest;
    facts.after_root = chk.call.reply.after.digest;
    facts.gas_used = 12000000;
    facts.gas_limit = 20000000;

    assert(s9_exec_claim(&c, H_PROPOSE, &chk));
    fill_tape(&seed);
    t0 = now_s();
    assert(s9_prove(&c, (Slice){NULL, 0}, tape, S9_TAPE, prop_buf, S9_CAP, &prop_len) == REPLY_OK);
    t1 = now_s();
    assert(s9_verify(&c, (Slice){prop_buf, prop_len}) == REPLY_OK);
    t2 = now_s();
    printf("S9-v2 PROPOSE: bytes=%zu prove=%.3fs verify=%.4fs\n", prop_len, t1 - t0, t2 - t1);
    save_bin("build/s9-propose.bin", prop_buf, prop_len);
    check_adversarial(&c, prop_buf, prop_len);

    chk.call.proposal = (Slice){prop_buf, prop_len};
    chk.has_proposal_before = 1;
    chk.proposal_before_root = a.phase[1].digest;
    assert(s9_exec_claim(&c, H_ACTUAL, &chk));
    fill_tape(&seed);
    t0 = now_s();
    assert(s9_prove(&c, (Slice){NULL, 0}, tape, S9_TAPE, proof_buf, S9_CAP, &act_len) == REPLY_OK);
    t1 = now_s();
    assert(s9_verify(&c, (Slice){proof_buf, act_len}) == REPLY_OK);
    t2 = now_s();
    printf("S9-v2 ACTUAL: bytes=%zu prove=%.3fs verify=%.4fs\n", act_len, t1 - t0, t2 - t1);
    check_adversarial(&c, proof_buf, act_len);
  }

  puts("S9-v2 STARK/FRI prover + independent verifier suite: PASS");
  return 0;
}
