#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "../s5/play.h"
#include "proof/s9.h"
#include "proof/s9_internal.h"
#include "proof/execution.h"
#include "protocol/ledger.h"
#include "t2/evm_stark.h"
#include "t2/evm_asm.h"
#include "base/field.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Boundary C: Live Cancun Geth evm feasibility benchmark + differential C99 vs EVM
   verification of Goldilocks cubic extension E, Keccak-256 transcript & depth-4 Merkle caps,
   unified vertical Poseidon2 AIR, and full S9-v2 STARK/FRI verification across all 4 roles
   (ISSUE, SHARE, private chain PRESENT n=3/count=1 & n=16/count=3, PROPOSE) plus adversarial,
   corrupt, replay, non-canonical and low-gas OOG vectors. */

unsigned s5_permutations;
static uint8_t proof_buf[S9_CAP + 4];
static uint8_t cd_buf[S9_CAP + 2048];
static uint64_t tape[S9_TAPE];

static void fill_tape(uint64_t *seed) {
  size_t i;
  for (i = 0; i < S9_TAPE; ++i) {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    tape[i] = *seed % GOLD_P;
  }
}

static void write_hex_file(const char *path, const uint8_t *b, size_t n) {
  FILE *f = fopen(path, "w");
  size_t i;
  assert(f);
  for (i = 0; i < n; ++i) assert(fprintf(f, "%02x", (unsigned)b[i]) == 2);
  assert(!fclose(f));
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

typedef struct {
  int ok;
  uint64_t gas;
  uint8_t out[256];
  size_t out_len;
} EvmRunResult;

static EvmRunResult run_evm(const char *codefile, const uint8_t *input, size_t in_len,
                            uint64_t gas_limit, int expect_oog) {
  static char data_path[128];
  char gas_str[32], line[1024];
  EvmRunResult res;
  pid_t child;
  int status = 0, got_guard = 0, got_out = 0, got_oog = 0;
  FILE *f;

  memset(&res, 0, sizeof res);
  snprintf(data_path, sizeof data_path, "build/s9-evm-in-%d.hex", (int)getpid());
  write_hex_file(data_path, input, in_len);
  snprintf(gas_str, sizeof gas_str, "%llu", (unsigned long long)gas_limit);

  f = tmpfile();
  assert(f);
  child = fork();
  assert(child >= 0);
  if (!child) {
    if (dup2(fileno(f), 1) < 0 || dup2(fileno(f), 2) < 0) _exit(126);
    execlp("python3", "python3", "-P", "probe/guard.py", "--rss-mb", "3600", "--timeout", "120",
           "--", "evm", "run", "--statdump", "--gas", gas_str, "--codefile", codefile,
           "--inputfile", data_path, (char *)NULL);
    _exit(127);
  }
  assert(waitpid(child, &status, 0) == child);
  rewind(f);
  while (fgets(line, sizeof line, f)) {
    if (!strncmp(line, "0x", 2)) {
      const char *p = line + 2;
      size_t n = 0;
      while (p[0] && p[1] && p[0] != '\n' && p[0] != '\r') {
        int hi = hex_val(p[0]), lo = hex_val(p[1]);
        assert(hi >= 0 && lo >= 0 && n < sizeof res.out);
        res.out[n++] = (uint8_t)((hi << 4) | lo);
        p += 2;
      }
      res.out_len = n;
      got_out = 1;
    } else if (!strncmp(line, "EVM gas used:", 13)) {
      unsigned long long g = 0;
      if (sscanf(line, "EVM gas used: %llu", &g) == 1) res.gas = (uint64_t)g;
    } else if (strstr(line, "\"verdict\"")) {
      got_guard = 1;
    } else if (strstr(line, "out of gas")) {
      got_oog = 1;
    }
  }
  assert(!fclose(f));
  unlink(data_path);
  assert(got_guard == 1);
  if (expect_oog) {
    res.ok = got_oog && (!got_out || res.out_len == 0);
  } else {
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(got_out == 1);
    res.ok = 1;
  }
  return res;
}

static size_t pack_claim_wire(const S9Claim *c, uint8_t *out) {
  uint8_t *p = out;
  unsigned i;
  memset(out, 0, S9_EVM_CLAIM_WIRE);
  s4_u32(p + 0, c->role);
  s4_u32(p + 4, c->index);
  memcpy(p + 8, c->manifest.b, 32);
  memcpy(p + 40, c->statement.b, 32);
  memcpy(p + 72, c->binding.b, 32);
  memcpy(p + 104, c->target.b, 32);
  memcpy(p + 136, c->response.b, 32);
  /* 168..367: PRESENT public context (200 B) */
  s5_pack_site(&c->site, p + 168);
  memcpy(p + 220, c->instance.b, 32);
  memcpy(p + 252, c->policy_id.b, 32);
  memcpy(p + 284, c->key_root.b, 32);
  memcpy(p + 316, c->checkpoint.b, 32);
  s4_u32(p + 348, c->n);
  s4_u32(p + 352, c->t);
  s4_u32(p + 356, c->issuer1);
  s4_u32(p + 360, c->issuer2);
  s4_u32(p + 364, c->count);
  /* 368..703: frame[336], 704..707: length */
  memcpy(p + 368, c->frame, 336);
  s4_u32(p + 704, c->length);
  /* 708..851: step (144 B: before(60) + after(60) + 6 u32s) */
  {
    uint8_t *q = p + 708;
    const S8State *st[2] = {&c->step.before, &c->step.after};
    unsigned s;
    for (s = 0; s < 2u; ++s) {
      s4_u32(q, st[s]->used); s4_u32(q + 4, st[s]->reserved); s4_u32(q + 8, st[s]->count);
      q += 12;
      for (i = 0; i < S5_SLOTS; ++i) {
        s4_u32(q, st[s]->phase[i]);
        s4_u32(q + 4, st[s]->mask[i]);
        s4_u32(q + 8, st[s]->position[i]);
        q += 12;
      }
    }
    s4_u32(q + 0, c->step.op);
    s4_u32(q + 4, c->step.code);
    s4_u32(q + 8, c->step.selected);
    s4_u32(q + 12, c->step.writes);
    s4_u32(q + 16, c->step.events);
    s4_u32(q + 20, c->step.index);
  }
  return S9_EVM_CLAIM_WIRE;
}

static ReplyCode evm_verify(const char *codefile, const S9Claim *c,
                            const uint8_t *pf, size_t plen, uint64_t *gas_out) {
  EvmRunResult r;
  size_t off = 1u;
  cd_buf[0] = 2u;
  off += pack_claim_wire(c, cd_buf + off);
  if (plen) memcpy(cd_buf + off, pf, plen);
  r = run_evm(codefile, cd_buf, off + plen, 30000000ULL, 0);
  assert(r.ok && r.out_len == 32u);
  if (gas_out) *gas_out = r.gas;
  return (ReplyCode)s4_read32(r.out + 28);
}

static void check_diff_adversarial(const char *codefile, S9Claim *c, uint8_t *pf, size_t n) {
  size_t q_off = s9_query_start(c);
  size_t stride = (n - q_off) / S9_QUERIES;
  uint64_t g = 0;

  /* 1. Truncation & trailing byte -> BAD_INPUT */
  assert(s9_verify(c, (Slice){pf, n - 1}) == BAD_INPUT);
  assert(evm_verify(codefile, c, pf, n - 1, &g) == BAD_INPUT);
  assert(s9_verify(c, (Slice){pf, n + 1}) == BAD_INPUT);
  assert(evm_verify(codefile, c, pf, n + 1, &g) == BAD_INPUT);

  /* 2. Header corruption -> BAD_INPUT */
  pf[0] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
  pf[0] ^= 1;

  /* 3. Context digest mismatch -> BAD_PROOF */
  pf[5] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
  pf[5] ^= 1;

  /* 4. Trace cap tamper -> BAD_PROOF */
  pf[37] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
  pf[37] ^= 1;

  /* 5. Non-canonical OOD limb -> BAD_INPUT */
  {
    size_t ood_off = 37u + 2u * S9_CAP_NODES * 32u;
    uint8_t saved[8];
    memcpy(saved, pf + ood_off, 8);
    gold_encode(pf + ood_off, GOLD_P);
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
    memcpy(pf + ood_off, saved, 8);
    /* Valid canonical tamper of OOD -> breaks AIR identity -> BAD_PROOF */
    pf[ood_off + 7] ^= 1;
    assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
    assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
    pf[ood_off + 7] ^= 1;
  }

  /* 6. Nonzero excess final poly coeff -> BAD_INPUT */
  pf[q_off - 1] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
  pf[q_off - 1] ^= 1;

  /* 7. Duplicate & out-of-range query index -> BAD_INPUT */
  {
    uint8_t saved[2];
    memcpy(saved, pf + q_off + stride, 2);
    memcpy(pf + q_off + stride, pf + q_off, 2);
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
    pf[q_off + stride] = 0xff; pf[q_off + stride + 1] = 0xff;
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
    memcpy(pf + q_off + stride, saved, 2);
  }

  /* 8. Non-canonical trace leaf limb -> BAD_INPUT; corrupted leaf & sibling -> BAD_PROOF */
  {
    uint8_t saved[8];
    memcpy(saved, pf + q_off + 2, 8);
    gold_encode(pf + q_off + 2, GOLD_P);
    assert(s9_verify(c, (Slice){pf, n}) == BAD_INPUT);
    assert(evm_verify(codefile, c, pf, n, &g) == BAD_INPUT);
    memcpy(pf + q_off + 2, saved, 8);
  }
  pf[q_off + 9] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
  pf[q_off + 9] ^= 1;
  pf[q_off + stride - 1] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
  pf[q_off + stride - 1] ^= 1;

  /* 9. Manifest replay -> BAD_PROOF */
  c->manifest.b[4] ^= 1;
  assert(s9_verify(c, (Slice){pf, n}) == BAD_PROOF);
  assert(evm_verify(codefile, c, pf, n, &g) == BAD_PROOF);
  c->manifest.b[4] ^= 1;

  /* 10. Low-gas OOG -> must fail cleanly without accepting */
  {
    size_t off = 1u + pack_claim_wire(c, cd_buf + 1u);
    EvmRunResult oog;
    memcpy(cd_buf + off, pf, n);
    cd_buf[0] = 2u;
    oog = run_evm(codefile, cd_buf, off + n, 500000ULL, 1);
    assert(oog.ok);
  }
}

int main(void) {
  uint8_t *code = NULL;
  uint32_t code_len = 0, code_end = 0;
  EvmAudit audit;
  const char *codefile = "build/s9-stark-unit.hex";
  Example e16;
  Play a;
  T1Manifest m3 = {0}, m16 = {0};
  S4Digest ver_s9;
  S9Claim c;
  uint8_t opening[64];
  size_t plen = 0;
  uint64_t seed = 9999, gas = 0;
  unsigned i;

  setvbuf(stdout, NULL, _IONBF, 0);
  assert(t2_build_stark_test_runtime(&code, &code_len, &code_end));
  assert(code_len <= T2_EIP170_RUNTIME_CAP);
  {
    char reason[256] = {0};
    if (!t2_evm_audit(code, code_len, code_end, 0, &audit, reason, sizeof reason)) {
      fprintf(stderr, "AUDIT FAIL: %s\n", reason);
      assert(0);
    }
  }
  assert(audit.reverts == 0 && audit.invalids == 0 && audit.selfdestructs == 0 &&
         audit.ext_calls == 0 && audit.dynamic_jumps == 0 && audit.max_stack <= 64u);
  write_hex_file(codefile, code, code_len);
  printf("S9-v2 standalone EVM verifier runtime: total=%u B (code=%u B, data=%u B), max_stack=%u\n",
         audit.total_bytes, audit.code_bytes, audit.data_bytes, audit.max_stack);

  /* 1. Differential cubic extension E arithmetic (mul + inv) */
  {
    Ext x = {{UINT64_C(0x123456789abcdef0), UINT64_C(0xfeedfacecafebeef), UINT64_C(42)}};
    Ext y = {{UINT64_C(0x0fedcba987654321), UINT64_C(1337), UINT64_C(0xdeadbeef00001234)}};
    Ext prod = mul(x, y), invx = inverse(x);
    Ext got_p, got_i;
    EvmRunResult r;
    cd_buf[0] = 0u;
    s9_put_ext(cd_buf + 1, x);
    s9_put_ext(cd_buf + 25, y);
    r = run_evm(codefile, cd_buf, 49u, 2000000ULL, 0);
    assert(r.ok && r.out_len == 48u);
    assert(s9_read_ext(r.out, &got_p) && equal(got_p, prod));
    assert(s9_read_ext(r.out + 24, &got_i) && equal(got_i, invx));
    printf("S9-v2 EVM E=F_p[u]/(u^3-7) mul+inv parity: PASS (gas=%llu)\n",
           (unsigned long long)r.gas);
  }

  /* 2. Differential Keccak-256 depth-4 cap root + transcript + indices */
  {
    S9Hash cap[S9_CAP_NODES], root_ref;
    S9Transcript tr;
    EvmRunResult r;
    memset(&tr, 0, sizeof tr);
    assert(s9_params_for(H_PROPOSE, &tr.p));
    for (i = 0; i < S9_CAP_NODES; ++i) {
      uint8_t b = (uint8_t)(0x30 + i);
      cap[i] = s9_hash(H_LEAF, 0, i, &b, 1);
      memcpy(cd_buf + 1 + 32u * i, cap[i].b, 32);
    }
    root_ref = s9_cap_root(0, cap);
    assert(s9_absorb(&tr, 1, root_ref.b, 32));
    assert(s9_indices(&tr));
    cd_buf[0] = 1u;
    r = run_evm(codefile, cd_buf, 1u + 512u, 2000000ULL, 0);
    assert(r.ok && r.out_len == 168u);
    assert(memcmp(r.out, root_ref.b, 32) == 0);
    {
      Ext got_a;
      assert(s9_read_ext(r.out + 32, &got_a) && equal(got_a, tr.alpha));
    }
    for (i = 0; i < S9_QUERIES; ++i) {
      uint16_t got_q = (uint16_t)(((unsigned)r.out[56 + 2u * i] << 8) | r.out[56 + 2u * i + 1u]);
      assert(got_q == tr.queries[i]);
    }
    printf("S9-v2 EVM Keccak-256 cap+transcript+56-indices parity: PASS (gas=%llu)\n",
           (unsigned long long)r.gas);
  }

  /* 3. Live Cancun Feasibility Measurement: 1 Poseidon2 perm -> S8 v1 / single-hash blockers */
  {
    EvmRunResult r;
    uint64_t perm_gas;
    cd_buf[0] = 3u;
    memset(cd_buf + 1, 0, 96);
    cd_buf[8] = 1;
    r = run_evm(codefile, cd_buf, 97u, 2000000ULL, 0);
    assert(r.ok && r.out_len == 96u);
    perm_gas = r.gas;
    printf("Cancun feasibility: 1 Poseidon2 perm = %llu gas\n", (unsigned long long)perm_gas);
    printf("  - S8 v1 direct port (17508..20214 perms): ~%lluM..%lluM gas (> 30M cap -> BLOCKED)\n",
           (unsigned long long)(17508ULL * perm_gas / 1000000ULL),
           (unsigned long long)(20214ULL * perm_gas / 1000000ULL));
    printf("  - Optimal Poseidon2-only Suite 3 (q=56, ~2300 perms): ~%lluM gas (> 30M cap -> BLOCKER)\n",
           (unsigned long long)(2300ULL * perm_gas / 1000000ULL));
    assert(17508ULL * perm_gas > 30000000ULL);
    assert(2300ULL * perm_gas > 30000000ULL);
  }

  /* 4. Full S9-v2 STARK/FRI verification on live Cancun EVM across all 4 roles */
  assert(s9_v2_verifier_id(&ver_s9));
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

  /* 4a. ISSUE */
  memcpy(opening, e16.opening.message.b, 32);
  memcpy(opening + 32, e16.opening.coins, 32);
  assert(s9_issue_claim(&c, &m16, &e16.p, &e16.request, 7, &e16.issue));
  fill_tape(&seed);
  assert(s9_prove(&c, (Slice){opening, 64}, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
  assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
  {
    ReplyCode rc = evm_verify(codefile, &c, proof_buf, plen, &gas);
    if (rc != REPLY_OK) {
      fprintf(stderr, "ISSUE evm_verify failed: rc=%u gas=%llu\n", (unsigned)rc, (unsigned long long)gas);
      assert(0);
    }
  }
  printf("S9-v2 Cancun EVM ISSUE verify: bytes=%zu exec_gas=%llu (PASS)\n", plen, (unsigned long long)gas);
  check_diff_adversarial(codefile, &c, proof_buf, plen);

  /* 4b. SHARE (index 15 of 16) */
  {
    S5Share part;
    example_share(&e16, 15, &part);
    assert(s9_share_claim(&c, &m16, &e16.p, &e16.request, &part));
    fill_tape(&seed);
    assert(s9_prove(&c, e16.members[15].witness, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
    {
    ReplyCode rc = evm_verify(codefile, &c, proof_buf, plen, &gas);
    if (rc != REPLY_OK) {
      fprintf(stderr, "ISSUE evm_verify failed: rc=%u gas=%llu\n", (unsigned)rc, (unsigned long long)gas);
      assert(0);
    }
  }
    printf("S9-v2 Cancun EVM SHARE(15/16) verify: bytes=%zu exec_gas=%llu (PASS)\n", plen, (unsigned long long)gas);
    check_diff_adversarial(codefile, &c, proof_buf, plen);
  }

  /* 4c. Private Chain PRESENT (n=3, count=1, zero batch!) */
  play(&a, 1);
  m3.target = T1_TARGET_EVM;
  m3.site = a.e.site; m3.policy = a.e.p.id; m3.root = a.e.p.root;
  m3.n = 3; m3.t = 2; m3.verifier = ver_s9;
  m3.input_cap = 8192; m3.output_cap = 8192;
  m3.memory_cap = 131072; m3.step_cap = 30000000; m3.perm_cap = 2048;
  assert(t1_manifest_build(&m3, &m3));
  {
    S9PresentWitness pw = {0};
    S4Path inc_path;
    S5Certificate cert;
    assert(s5_inclusion(&a.e.p, &a.phase[2].digest, &a.phase[2], &a.e.request, &inc_path));
    assert(s5_saved_certificate(&a.phase[2], &a.phase[2].slots[0], &cert));
    pw.opening = a.e.opening;
    pw.terms = a.e.request.terms;
    pw.mask = a.phase[2].slots[0].mask;
    pw.evidence = cert.evidence;
    pw.position = inc_path.index;
    pw.depth = inc_path.tree.depth;
    assert(s9_present_claim(&c, &m3, &a.e.p, &a.expected));
    fill_tape(&seed);
    assert(s9_prove_present(&c, &pw, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
    {
    ReplyCode rc = evm_verify(codefile, &c, proof_buf, plen, &gas);
    if (rc != REPLY_OK) {
      fprintf(stderr, "ISSUE evm_verify failed: rc=%u gas=%llu\n", (unsigned)rc, (unsigned long long)gas);
      assert(0);
    }
  }
    printf("S9-v2 Cancun EVM Private Chain PRESENT(n=3,cnt=1) verify: bytes=%zu exec_gas=%llu (PASS)\n",
           plen, (unsigned long long)gas);
    check_diff_adversarial(codefile, &c, proof_buf, plen);
  }

  /* 4d. Private Chain PRESENT (n=16, mlen=2, count=3, depth=2, pos=2) */
  {
    S5Batch b16 = {0};
    S5Witnesses w16 = {{0}};
    S5Certificate cert16;
    S4Digest leaves[3], root3;
    S4Path path3;
    S4Tree tree3 = {H_CHECKPOINT, 3, 2};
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
    assert(s4_tree(tree3, leaves, 3, 2, &root3, &path3) == REPLY_OK);
    v16.site = e16.site; v16.policy = e16.p.id; v16.message = e16.opening.message;
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"AUD16", 5}, &v16.audience) == REPLY_OK);
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"CHL16", 5}, &v16.challenge) == REPLY_OK);
    v16.count = 3; v16.root = root3;
    pw16.opening = e16.opening; pw16.terms = e16.request.terms;
    pw16.mask = mask16; pw16.evidence = cert16.evidence;
    pw16.position = 2; pw16.depth = 2;
    pw16.siblings[0] = path3.sibling[0]; pw16.siblings[1] = path3.sibling[1];
    assert(s9_present_claim(&c, &m16, &e16.p, &v16));
    fill_tape(&seed);
    assert(s9_prove_present(&c, &pw16, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
    {
    ReplyCode rc = evm_verify(codefile, &c, proof_buf, plen, &gas);
    if (rc != REPLY_OK) {
      fprintf(stderr, "ISSUE evm_verify failed: rc=%u gas=%llu\n", (unsigned)rc, (unsigned long long)gas);
      assert(0);
    }
  }
    printf("S9-v2 Cancun EVM Private Chain PRESENT(n=16,cnt=3,d=2) verify: bytes=%zu exec_gas=%llu (PASS)\n",
           plen, (unsigned long long)gas);
  }

  /* 4e. PROPOSE */
  {
    S8ExpectedManifest exp_m = {.manifest = m3, .expected_verifier = ver_s9};
    S8HostFacts facts = {0};
    S8ExecCheck chk = {0};
    uint8_t wb[S5_CALL_MAX];
    choose(&a, S5_EXPIRE);
    chk.kind = S8_EXEC_STEP_ONLY;
    chk.use_s9_v2 = 1;
    chk.require_real_verifier = 1;
    chk.expected = &exp_m;
    chk.facts = &facts;
    chk.call.manifest = &m3; chk.call.policy = &a.e.p;
    chk.call.before = &a.phase[1]; chk.call.host = a.host;
    chk.call.command = (Slice){wb, s5_pack_command(&a.command, wb, sizeof wb)};
    chk.call.gas = 12000000;
    assert(s5_wire(&a.e.p, &a.phase[1], &a.host, chk.call.command, NULL, &chk.call.reply) == S5_OK);
    facts.caller = a.host.caller; facts.height = a.host.height;
    facts.before_root = a.phase[1].digest; facts.after_root = chk.call.reply.after.digest;
    facts.gas_used = 12000000; facts.gas_limit = 20000000;
    assert(s9_exec_claim(&c, H_PROPOSE, &chk));
    fill_tape(&seed);
    assert(s9_prove(&c, (Slice){NULL, 0}, tape, S9_TAPE, proof_buf, S9_CAP, &plen) == REPLY_OK);
    assert(s9_verify(&c, (Slice){proof_buf, plen}) == REPLY_OK);
    {
    ReplyCode rc = evm_verify(codefile, &c, proof_buf, plen, &gas);
    if (rc != REPLY_OK) {
      fprintf(stderr, "ISSUE evm_verify failed: rc=%u gas=%llu\n", (unsigned)rc, (unsigned long long)gas);
      assert(0);
    }
  }
    printf("S9-v2 Cancun EVM PROPOSE verify: bytes=%zu exec_gas=%llu (PASS)\n", plen, (unsigned long long)gas);
    check_diff_adversarial(codefile, &c, proof_buf, plen);
  }

  free(code);
  puts("Boundary C Cancun EVM STARK/FRI differential unit suite: PASS");
  return 0;
}
