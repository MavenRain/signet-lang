#ifndef SIGNET_PROOF_S9_H
#define SIGNET_PROOF_S9_H

#include "proof/proof.h"
#include "t1/manifest.h"

/* Versioned S9-v2 STARK/FRI profile:
   - Prime field: Goldilocks p = 18446744069414584321
   - Extension field: cubic E = F_p[u]/(u^3 - 7)
   - AIR: vertical Poseidon2 (Suite 3) with 32-row public or 64-row secret absorb+permute blocks
   - Commitment & Fiat-Shamir hash: Keccak-256 (Q3 Suite 1, native EVM KECCAK256)
   - Rate / blowup: 1/16 (B = 16), queries q = 56, blinding B_mask = 64, arity-4 FRI, depth-4 Merkle caps
   Provisional under O4: single-hash Suite 3 Poseidon2-only exceeds Cancun 30M gas. */
#define S9_VERSION        2u
#define S9_SUITE          3u
#define S9_HASH_KECCAK256 1u
#define S9_QUERIES        56u
#define S9_BLOWUP         16u
#define S9_MASK_DEG       64u
#define S9_CAP_DEPTH      4u
#define S9_CAP_NODES      16u
#define S9_CAP            200000u
#define S9_MAX_COLS       42u
#define S9_MAX_Q          7u
#define S9_MAX_FRI        5u
#define S9_TAPE           (S9_MAX_COLS * S9_MASK_DEG + S9_MAX_Q * S9_MASK_DEG * 3u + 2048u * 3u)

typedef struct {
  S5Opening opening;
  S5Terms terms;
  uint32_t mask;
  S4Digest evidence;
  uint32_t position;
  uint32_t depth;
  S4Digest siblings[2];
} S9PresentWitness;

typedef struct {
  unsigned role, index;
  S4Digest manifest, statement, binding, target, response;
  /* Public context for private chain PRESENT (ZERO public batch / ledger!). */
  S5Site site;
  S4Digest instance, policy_id, key_root, checkpoint;
  uint32_t n, t, issuer1, issuer2, count;
  /* Public padded frame & bounded step for PROPOSE / RUN / ACTUAL. */
  uint8_t frame[336];
  unsigned length;
  S8Step step;
} S9Claim;

struct S8ExecCheck;

/* Deterministic domain-separated S9-v2 verifier identity:
   H_CHANNEL("SIGNET-S9-V2-KECCAK-STARK"). Matches verS9 in test/s9/ laws. */
int s9_v2_verifier_id(S4Digest *out);

/* Standalone Keccak-256 used by the versioned S9-v2 commitment & transcript layer. */
void s9_keccak256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Canonical public calldata digest for variable-length T2-v2 calldata (incl. proofs):
   uses t1_call_digest up to S5_CALL_MAX, and H_CHANNEL("S9CD" || be32(len) || keccak256(cd)) above. */
int s9_calldata_digest(Slice bytes, S4Digest *out);

/* Checked claim constructors (never deserialize a claim from a prover). */
int s9_issue_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                   const S5Request *r, uint32_t caller, const S4Digest *claim);
int s9_share_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                   const S5Request *r, const S5Share *s);
/* Private chain-mode presentation claim: built from ONLY manifest, policy, and
   independently authenticated S5View (ZERO public batch, ZERO ledger!). */
int s9_present_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                     const S5View *view);
int s9_propose_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                     const S5Proposal *plan, const S5Host *host, const S8Step *step);
int s9_actual_claim(S9Claim *out, const T1Manifest *m, const S5Policy *p,
                    const T1ActualEvidence *act, const S8Step *step);
int s9_exec_claim(S9Claim *out, unsigned role, const struct S8ExecCheck *chk);

size_t s9_query_start(const S9Claim *c);
size_t s9_proof_size(const S9Claim *c);

/* Independent S9-v2 verifier (links without s9_prover.c). */
ReplyCode s9_verify(const S9Claim *c, Slice proof);

/* Deterministic S9-v2 prover (caller must supply fresh uniform canonical tape words). */
ReplyCode s9_prove(const S9Claim *c, Slice secret, const uint64_t *tape, size_t words,
                   uint8_t *out, size_t cap, size_t *len);
ReplyCode s9_prove_present(const S9Claim *c, const S9PresentWitness *pw,
                           const uint64_t *tape, size_t words,
                           uint8_t *out, size_t cap, size_t *len);

#ifdef SIGNET_WORK_TEST
ReplyCode s9_fault_test(const S9Claim *c, Slice secret, const uint64_t *tape, unsigned fault);
#endif

#endif
