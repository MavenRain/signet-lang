#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include "../s5/play.h"
#include "proof/execution.h"
#include "proof/s9.h"
#include "t2/t2.h"
#include "base/field.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Boundary B1: Verify S8 prerequisite gap fixes:
   1. Separate bounded S5 step (S8_EXEC_STEP_ONLY) from observed T2 execution (S8_EXEC_T2_OBSERVED).
   2. Independent full manifest verification including expected verifier ID (refuse fixture verifier IDs).
   3. Independent host-fact verification (caller, height, roots, gas <= gas_limit <= step_cap).
   4. StaleState before BadProof in H_ACTUAL when proposal before_root is stale.
   5. S5_COMBINE rejects tampered auth->issue proof; no fixture, witness or unchecked batch authenticates state. */

unsigned s5_permutations;
static uint8_t pf_buf[5][S9_CAP];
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

int main(void) {
  Play a;
  T1Manifest m_real = {0}, m_fix = {0};
  S4Digest ver_s9, ver_fix;
  S8ExpectedManifest exp_m;
  S8HostFacts facts;
  S8ExecCheck chk;
  S8Claim claim;
  S8Entry auth = {0};
  S9Claim c9;
  uint8_t wire_b[S5_CALL_MAX], secret[64];
  size_t len0 = 0, len1 = 0, len2 = 0, len_prop = 0;
  uint64_t seed = 901;
  unsigned i;

  play(&a, 1);
  assert(s9_v2_verifier_id(&ver_s9));
  assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"S7FIX1", 6}, &ver_fix) == REPLY_OK);
  assert(!s8_is_fixture_verifier(&ver_s9));
  assert(s8_is_fixture_verifier(&ver_fix));
  {
    S4Digest ver_s6;
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"SIGNET-S6-FIXTURE-VERIFIER-NO-STARK", 35}, &ver_s6) == REPLY_OK);
    assert(s8_is_fixture_verifier(&ver_s6));
  }

  m_real.target = T1_TARGET_EVM;
  m_real.site = a.e.site;
  m_real.policy = a.e.p.id;
  m_real.root = a.e.p.root;
  m_real.n = 3; m_real.t = 2;
  m_real.verifier = ver_s9;
  m_real.input_cap = 8192; m_real.output_cap = 8192;
  m_real.memory_cap = 131072; m_real.step_cap = 30000000; m_real.perm_cap = 2048;
  assert(t1_manifest_build(&m_real, &m_real));

  m_fix = m_real;
  m_fix.verifier = ver_fix;
  assert(t1_manifest_build(&m_fix, &m_fix));

  /* Build real S9-v2 ISSUE and 2 SHARE proofs for COMBINE authorization check. */
  memcpy(secret, a.e.opening.message.b, 32);
  memcpy(secret + 32, a.e.opening.coins, 32);
  assert(s9_issue_claim(&c9, &m_real, &a.e.p, &a.e.request, 7, &a.e.issue));
  fill_tape(&seed);
  assert(s9_prove(&c9, (Slice){secret, 64}, tape, S9_TAPE, pf_buf[0], S9_CAP, &len0) == REPLY_OK);
  auth.issue = (Slice){pf_buf[0], len0};
  auth.shares = a.private.batch;
  for (i = 0; i < 2; ++i) {
    assert(s9_share_claim(&c9, &m_real, &a.e.p, &a.e.request, &a.private.batch.parts[i]));
    fill_tape(&seed);
    assert(s9_prove(&c9, a.e.members[i].witness, tape, S9_TAPE, pf_buf[1 + i], S9_CAP,
                    i == 0 ? &len1 : &len2) == REPLY_OK);
    auth.proofs[i] = (Slice){pf_buf[1 + i], i == 0 ? len1 : len2};
  }

  /* Prepare COMBINE call from phase[1] -> phase[2]. */
  choose(&a, S5_COMBINE);
  memset(&chk, 0, sizeof chk);
  chk.kind = S8_EXEC_STEP_ONLY;
  chk.use_s9_v2 = 1;
  chk.require_real_verifier = 1;
  chk.call.manifest = &m_real;
  chk.call.policy = &a.e.p;
  chk.call.before = &a.phase[1];
  chk.call.host = a.host;
  chk.call.command = (Slice){wire_b, s5_pack_command(&a.command, wire_b, sizeof wire_b)};
  chk.call.gas = 15000000;
  chk.call.authorization = &auth;
  assert(s5_wire(&a.e.p, &a.phase[1], &a.host, chk.call.command, &a.witness, &chk.call.reply) == S5_OK);

  memset(&exp_m, 0, sizeof exp_m);
  exp_m.manifest = m_real;
  exp_m.expected_verifier = ver_s9;
  chk.expected = &exp_m;

  memset(&facts, 0, sizeof facts);
  facts.caller = a.host.caller;
  facts.height = a.host.height;
  facts.before_root = a.phase[1].digest;
  facts.after_root = chk.call.reply.after.digest;
  facts.gas_used = 15000000;
  facts.gas_limit = 25000000;
  chk.facts = &facts;

  /* 1. Positive PROPOSE claim with independent manifest & host facts. */
  assert(s8_execution_checked(&claim, H_PROPOSE, &chk));

  /* 2. Negative: fixture verifier ID MUST be refused when require_real_verifier=1. */
  chk.call.manifest = &m_fix;
  exp_m.manifest = m_fix;
  exp_m.expected_verifier = ver_fix;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk) && claim.role == 0);
  chk.call.manifest = &m_real;
  exp_m.manifest = m_real;
  exp_m.expected_verifier = ver_s9;

  /* 3. Negative: mismatched expected verifier / manifest digest MUST be refused. */
  exp_m.expected_verifier.b[0] ^= 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk) && claim.role == 0);
  exp_m.expected_verifier.b[0] ^= 1;
  exp_m.manifest.digest.b[0] ^= 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk) && claim.role == 0);
  exp_m.manifest.digest.b[0] ^= 1;

  /* 4. Negative: independent host-fact mismatches MUST be refused. */
  facts.caller++;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  facts.caller--;
  facts.gas_used = facts.gas_limit + 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  facts.gas_used = 15000000;
  facts.gas_limit = m_real.step_cap + 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  facts.gas_limit = 25000000;
  facts.before_root.b[0] ^= 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  facts.before_root.b[0] ^= 1;

  /* 5. Negative: tampered auth->issue on S5_COMBINE MUST be refused! */
  pf_buf[0][20] ^= 1;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  pf_buf[0][20] ^= 1;

  /* 6. S8_EXEC_T2_OBSERVED requires code_identity, calldata and exact matching raw_reply. */
  chk.kind = S8_EXEC_T2_OBSERVED;
  assert(!s8_execution_checked(&claim, H_PROPOSE, &chk));
  chk.kind = S8_EXEC_STEP_ONLY;

  /* 7. StaleState BEFORE BadProof in H_ACTUAL! */
  assert(s9_exec_claim(&c9, H_PROPOSE, &chk));
  fill_tape(&seed);
  assert(s9_prove(&c9, (Slice){NULL, 0}, tape, S9_TAPE, pf_buf[3], S9_CAP, &len_prop) == REPLY_OK);
  chk.call.proposal = (Slice){pf_buf[3], len_prop};
  chk.has_proposal_before = 1;
  chk.proposal_before_root = a.phase[1].digest;
  assert(s8_execution_checked(&claim, H_ACTUAL, &chk));

  /* 7b. Observed T2 execution requires code identity AND exact raw_reply match. */
  {
    uint8_t ans_obs[S5_ANSWER_MAX];
    unsigned ans_n = s5_pack_answer(S5_COMBINE, &chk.call.reply, ans_obs, sizeof ans_obs);
    assert(ans_n > 0);
    chk.kind = S8_EXEC_T2_OBSERVED;
    assert(s4_hash(H_CHANNEL, 1, &(Slice){(const uint8_t *)"CODEID", 6}, &exp_m.expected_code_identity) == REPLY_OK);
    facts.raw_calldata = chk.call.command;
    facts.raw_reply = (Slice){ans_obs, ans_n};
    assert(s8_execution_checked(&claim, H_ACTUAL, &chk));
    ans_obs[ans_n - 1] ^= 1;
    assert(!s8_execution_checked(&claim, H_ACTUAL, &chk));
    ans_obs[ans_n - 1] ^= 1;
    memset(&exp_m.expected_code_identity, 0, sizeof exp_m.expected_code_identity);
    assert(!s8_execution_checked(&claim, H_ACTUAL, &chk));
    chk.kind = S8_EXEC_STEP_ONLY;
    facts.raw_calldata = (Slice){NULL, 0};
    facts.raw_reply = (Slice){NULL, 0};
  }

  /* Now pass stale proposal_before_root -> MUST expect S5_STALE_STATE (NOT S5_BAD_PROOF)! */
  chk.proposal_before_root.b[0] ^= 1;
  assert(!s8_execution_checked(&claim, H_ACTUAL, &chk));
  chk.call.reply = (S5Reply){.after = a.phase[1], .code = S5_BAD_PROOF};
  facts.after_root = a.phase[1].digest;
  assert(!s8_execution_checked(&claim, H_ACTUAL, &chk));
  chk.call.reply.code = S5_STALE_STATE;
  assert(s8_execution_checked(&claim, H_ACTUAL, &chk));

  /* Valid before_root but tampered proposal proof -> MUST expect S5_BAD_PROOF! */
  chk.proposal_before_root.b[0] ^= 1;
  pf_buf[3][10] ^= 1;
  assert(!s8_execution_checked(&claim, H_ACTUAL, &chk)); /* reply still STALE_STATE -> rejected */
  chk.call.reply.code = S5_BAD_PROOF;
  assert(s8_execution_checked(&claim, H_ACTUAL, &chk));

  puts("S9 prerequisite gap suite: manifest, host-facts, COMBINE issue auth, fixture refusal and StaleState-before-BadProof passed");
  return 0;
}
