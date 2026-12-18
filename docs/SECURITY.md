# Security obligations

This document specifies work for a security review. It gives no
security verdict. The [local relations](RELATIONS.md) use fixed
public examples. Do not sign, issue a real credential or use the
trial suite for a real artifact.

The [off-chain proof experiment and local S9-v2 EVM verifier](PROOFS.md)
check authorization, zero-batch private chain presentation and bounded
S5 protocol transitions. Their conditional interactive field bounds
leave the aggregate classical and quantum game budgets open. Never
accept an untrusted claim structure as an authenticated view. Obtain
issuer, manifest, policy, checkpoint and host facts independently,
refuse S6/S7 fixture verifier digests for real state changes and verify
every authorization proof.

In the provisional S9-v2 hybrid profile (`s9-v2-hybrid-p2-keccak`), the
on-chain `verify` entry takes only the public `S5View`, expected
message, audience, fresh challenge and `PRESENT` STARK proof with zero
public batch or ledger bytes. Private witness fields (opening coins,
commitment C, request binding B, issuer, request ID, expiry, aborter,
bitmap, ordered evidence digest, record digest, checkpoint leaf position
and Merkle siblings) stay off chain and are constrained inside the AIR
against the on-chain `H_CHECKPOINT` root. This design assumes chain
finality and correct enforcement of the whole authorization history.
Opening the slot requires a verified `ISSUE` proof.
Each accepted `share` must verify its own proof before recording a
receipt. To append a record, `combine` must match the ordered batch
to those receipts and the certificate, enforce the threshold and
verify the proposal. `PRESENT` checks membership in that checkpoint
without replaying the authorization proofs.
Offline presentations have no chain checkpoint and keep a separate
explicit batch boundary (`H_OFFLINE_PRESENT`). A singleton checkpoint
batch (`count == 1`), rare policy, distinctive timing or reused network
transport still identifies the session; batching policy and minimum
anonymity set remain open.

S9-v2 uses two Q3 hash candidates together (Suite 3 Poseidon2 vertical
AIR and Suite 1 Keccak-256 Merkle/Fiat-Shamir channel) because a
single-hash Suite 3 Poseidon2-only STARK exceeds Cancun's 30M gas cap
(~95M gas at `q = 56`; see [PROOFS.md](PROOFS.md#cancun-feasibility-and-single-hash-blocker)).
No elliptic curve, pairing or lattice assumption is used, and O4 remains
open. Generic quantum collision work for 256-bit outputs (~2^85) falls
short of a 128-bit quantum target. `PROPOSE` and `ACTUAL` AIR constraints
cover bounded S5 transition counters, slot phases/masks/positions,
write/event masks and framed statement hashes, not arbitrary EVM or Wasm
opcode traces. Because zero-revert EVM bytecode returns typed refusals
via `RETURN` (EVM status 1), callers and wallets must enforce
`tx.value == 0` (`zero_value_host_precondition: true`). FRI proximity
and list-decoding soundness, classical and quantum random-oracle
transcript reductions, full-view ZK simulation, adaptive/one-more
knowledge extraction, multi-use key security, entropy, secure erasure
and side-channel resistance all remain unresolved open risks (O4, O5,
O6). Do not claim 128-bit security, zero knowledge or live readiness.

## Boundary of the argument

Use only the selected hash as a cryptographic primitive. Specify
each required property for each use. In particular, a collision
bound alone gives no hiding, key extraction or zero knowledge.
Give bounds for the actual permutation, sponge, padding, domains,
output width, number of targets and adversary queries. Justify any
random oracle model and its use with quantum queries. A test of
different hash outputs cannot justify the model.

Bind the approved program, suite, resource limits, proof checker,
issuer rules, registered set and instance in the manifest. Get the
expected manifest and the host facts from independent trusted
sources. Check the caller, clock and current state before a change.
Check the finality rule for a chain checkpoint. State the effect
of branches, delayed delivery and a change of the canonical chain.
Offline mode needs its own authority and instance. An offline result
has no chain inclusion claim.

The local evaluator can see all test witnesses in one process.
It checks equations that separate proofs must establish later.
For example, its presentation check has access to the test inputs
of each share relation. A real holder must verify share proofs
without access to any signer secret. No contract entry can take a
secret, opening or prover stream. A public digest, a stored success
bit and a fixture receipt each lack the proof of knowledge.
Refuse uses that need an absent proof.

## Views

| Party | Data to account for |
|---|---|
| Registrar | Key order, possession statements, identity checks, issuer rules and policy history. Multiple keys can have one owner. |
| Issuer | Caller authority, policy, request ID, deadline, abort authority, C, issue proof, replies and retries. A holder that also issues knows the opening. |
| Holder | Exact artifact, m, opening, private streams, public record, ordered partial proofs and paths, inclusion data and presentation witness. |
| Reviewer | Request and policy context, C, ISSUE proof, current receipt, own key, index and private proof stream. The reviewer needs no opening. |
| Relay, contract and observer | Public calls and proofs, order, height, sender, errors, timing, resource use, K, t, signer bits, C, evidence commitments, record, log and checkpoint. A relay can also see transport data. |
| Final verifier | Suite, expected policy, mode and instance, artifact or m, audience, fresh challenge, proof and result. In chain mode include the authenticated batch count and root. |

Account for the union of the views of colluding parties. In a
presentation hide B, C, opening, ID, issuer choice within the
policy, bitmap, paths, responses, proof checks and time of the
individual record. Hide those fields in the execution proof too.
Do not return a private failure reason to the verifier. Fix public
sizes and a public work schedule where lengths, access patterns,
gas or timing can disclose a private choice.

## Games to specify and prove

1. **Blindness at issue.** Let a malicious reviewer and issuer choose
   two artifacts with equal permitted leakage. Randomly assign them
   to two otherwise matched sessions. Let the adversary schedule
   concurrent requests, errors, retries and selective aborts. Bound
   its advantage in guessing the assignment. State what the network,
   issuance proof and retry policy reveal. Require a hiding argument
   for C with fresh high-entropy private randomness, even for known
   or short messages. Use the exact artifact bytes under MESSAGE.
   Also bound equivocation at MESSAGE and COMMIT.
2. **Unlinkability.** Give the adversary the permitted issuance
   views, then one fresh presentation from either eligible session.
   Match all public leakage, including the verified message, policy,
   audience and authenticated batch. Bound the advantage in guessing
   the row. Include repeated presentations, a malicious batch creator
   and signers that tag the request. Test whether any disclosed
   transcript or rejection distinguishes the rows. Publishing C again
   permits an exact join. A singleton batch, rare policy, distinctive
   bitmap, reused address, unique artifact or tight timing can identify
   a session. Define a minimum anonymity set and a batching and
   transport policy before making any claim.
3. **Adaptive key use.** Allow chosen B values, repeated requests,
   failed attempts, interleaving and corruptions. Specify whether
   corruption is cumulative. Bound the probability of extracting an
   honest secret or producing a new valid share without the required
   knowledge. Cover KEY and RESPONSE under the same witness, index,
   registration, transcript and policy. The response repeats at the
   same B and index. A fresh proof needs independent coins even then.
   Include multi-user and multi-session losses and rogue registration.
4. **Threshold and one-more forgery.** Count an authorization once
   per distinct approved context and commitment. Count live retries
   and presentation challenges for that same authorization only once.
   Specify the issuance oracle, successful transcripts and abort
   behavior. Bound the chance of an accepted unauthorized certificate
   or more distinct authorized messages than completed authorizations.
   Extract the opening and all k ordered witnesses or checked share
   proofs, including an honest contribution when fewer than t keys
   are corrupt. Bind the same B, C and K throughout. Account for
   evidence and record collisions, mix-and-match attempts, a corrupt
   combiner, challenge replay, rollback and cross-instance substitution.
   A chain presentation also requires extraction of the same record
   under the authenticated root. State the counting rule for offline
   certificates independently. Losing a reply can leave a completed
   authorization. Read its receipt before a retry.

## Freshness and availability

Allocate separate independent private streams for each commitment
and each proof attempt. Fail closed on source failure, overlap or
uncertain recovery. A retry of one live request keeps the opening
and B. It consumes a new proof stream. A new request after abort
or expiry uses a new ID and commitment. A restored random source
can repeat a stream. A finite local draw history can detect some
repeats. It cannot prove entropy or independence across processes.

The verifier issues an unpredictable challenge for a specific
audience, message, policy, instance and mode. Check expiry and
consume it atomically at the verifier boundary. A simultaneous
second acceptance must fail there. A pure Verify call compares
against the expected view and preserves the ledger. It cannot
consume a challenge on behalf of another party.

Availability needs an authorized issuer, a live slot, completion
capacity, delivery before the deadline and at least t responsive
eligible keys. With f unavailable keys require n - f >= t. After
collection, obtain all k accepted partials, even if k exceeds t.
A hash of a missing proof cannot recover it. Specify retention,
replication, access to paths, checkpoint service and receipt recovery.
Bound denial of service by an issuer, a withheld last share, loss
of one counted proof, censorship and exhausted permanent ID space.
Blocking or refusing a call gives no liveness guarantee.

For a one-time leaf, compare and reserve at one durable authority
before release. Bind epoch, key, leaf and request. Flush the
independent high-water mark and the reservation. Quarantine any
inconsistency. Keep uncertain or spent leaves unavailable after
timeout, abort, crash or contract refusal. On retry return an
already saved identical response or consume a different leaf.
Restoring both files to the same old version can permit reuse.
An affine type in one process cannot prevent it. Rotate the root
when the independent authority cannot establish continuity. Keep
all custody data outside portable definitions.

## Proof and cost obligations

Use the [statement table](PROTOCOL.md#statements-and-verification)
and [proof budget](PROTOCOL.md#proof-budget-to-justify). The private
presentation must constrain the complete opening, certificate,
count and order, every share proof and the optional record path in
one relation. Check both targets against one versioned relation.

- Specify the STARK trace, algebraic intermediate representation,
  memory and permutation checks, all public boundaries, private
  copies, range and selector constraints and an inert padded suffix.
  Check the maximum degree after masking. Count observations across
  shifted openings, combinations, FRI layers and repeated proofs.
  Prove the mask rank and give a simulator for the complete view.
- Bind each transcript to its role, manifest, public inputs and
  earlier commitments. Specify bounded unbiased sampling, failure,
  the extension field, query indices, checks of all Merkle openings,
  composition, FRI folding and the final degree test. Account for
  knowledge extraction and the quantum transcript transformation.
  Sum applicable errors over the stated lifetime, including embedded
  checks. Keep the eight error allocations separate for each game.
- Require RUN for each completed Wasm execution. For a contract
  change check PROPOSE against the actual call and current root
  before writing. Produce ACTUAL off chain for every call, including
  reads, bad proposals, malformed bytes and other refusals. Bind
  the proof bytes in ACTUAL. End at an independently validated
  reference verifier outside the guest set. Do not recurse on its
  own execution. An interruption supplies no completed proof.
- Bound trace size, proof length, prover time and memory, checker
  work, calldata, code size and worst-case gas for each branch.
  Include proof failure, cold reads, state updates and events.
  Refuse a build without the required bounds. Cost of the local
  equations cannot establish any of these target bounds.
