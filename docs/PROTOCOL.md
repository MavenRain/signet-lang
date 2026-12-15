# Requests and proofs

These are acceptance conditions for S4 to S9. The seed supplies no
signing API. Use [the synthetic examples](../probe/RESULTS.md) for tests.
[Design lines 22 to 26 and answers 2 and 3](../design/DESIGN.md#L22)
require blind threshold signing, off-chain secrets, on-chain combination
and evidence for each execution.

## Bindings

Choose one versioned suite per program. The first field to test is
Goldilocks. Keep Keccak-256, Rescue Prime Optimized and Poseidon2 as
candidates. Select no suite for real artifacts until the evidence in
[SPEC section 9](../SPEC.md#9-open-items) is complete.

S4 fixes a [local test profile](BASE.md) with frame version 1
and suite 3. It uses public fixtures for key and commitment tests.
Use CHANNEL only to test separation of transcript bytes here.
Keep the live proof transcript and challenge sampler open.
The [three editor formats](STORAGE.md#version-and-identity) have
separate readers. Suite 243 belongs only to format 1. No editor
action issues, signs, submits or verifies a protocol request.

S5 fixes the [ordered fields](RELATIONS.md#encoding), local limits,
[command products](RELATIONS.md#command-bytes) and
[reply products](RELATIONS.md#public-replies) for this trial.
Use policy, possession, instance, partial, offline presentation,
slot, call part, call, event and draw purposes 28 through 37 in
that order. Keep all existing purpose numbers. A proof format
still needs its own checked transcript and lengths. The local
statement digests cannot establish an authority or a proof.

1. Encode a frame as version, suite, purpose and field count, then
   the ordered fields. Use one byte for each of the first four values.
   Prefix each field by its unsigned 32-bit byte length. Use big-endian
   integers. Encode indices, counts and heights at their declared fixed
   widths. Use eight bytes for a canonical field residue less than p.
   Encode a digest in 32 bytes. For algebraic output check each of the
   four residues. Never reduce malformed bytes into range.
2. Assign distinct purpose bytes in order from 1 to the following tags.
   Use KEY, LEAF, PAD, NODE, MESSAGE, COMMIT, REQUEST, RESPONSE, SHARE,
   COMBINE, EVIDENCE, RECORD, CHECKPOINT, PRESENT, RUN, PROPOSE, ACTUAL,
   TRACE, FRI, CHANNEL, CODE, TYPE, STATE, REGISTER, ISSUE, ABORT and
   OFFLINE. Include the tree purpose, index and leaf payload in LEAF,
   the tree purpose and leaf index in PAD, and the tree purpose, level
   and left then right child in NODE. Even a one-leaf tree (zero
   siblings) keeps tree-purpose domain separation through LEAF.
   Give each padded index a distinct PAD input. Require different
   PAD hashes in the tests. Treat equal hashes of distinct inputs
   as a collision. Use a new suite
   or version for any change to a tag, layout, padding or transcript.
   Fix hash-specific byte absorption and final padding before S4 vectors.
3. Bind the signer-set root K to an ordered policy with n unique
   registered member keys and an authorized issuer policy (such as an
   authorized issuer allowlist or manifest-bound issuer set). Use
   indices 0 through n-1, with 1 <= t <= n. Refuse duplicate keys and
   indices at setup. Check registration authority and proof of
   possession. Distinct keys alone cannot establish distinct people.
   Hash the tree purpose, index and public key into each LEAF. Pad to
   the next power of two with distinct PAD leaves binding tree purpose
   and index. A path has exactly ceil(log2 n) siblings. Derive direction
   from the index. No padded leaf is eligible.
4. The holder hashes the canonical artifact under MESSAGE to get m.
   With fresh private randomness r, form C = H(COMMIT, m, r). Require
   issuer authorization and a proof of a well-formed opening at issue.
   Bind version, suite, program, chain, contract, policy, K, n, t,
   authorized issuer, request ID, expiry and C in REQUEST to get B.
   Include the holder's abort authority. Keep an offline instance in a
   distinct domain. Never confuse a deployment wallet signature with a
   signet-lang signature.
5. Use a stateless proof of key knowledge first (Q4). A possible
   relation uses public key H(KEY, secret) and a response
   H(RESPONSE, secret, B, index). Prove the same secret opens the key
   and binds the response to B. Verify its indexed membership under K.
   Include all public values and the SHARE tag in the proof challenge.
   A generic proof of possession detached from B cannot count.
   This relation needs a multi-use security argument.
6. Check each partial off chain in Wasm or on chain in the contract.
   Both implementations must check the same statement. Use bit i of
   a fixed-length bitmap for index i, with bit 0 the low bit of the
   first byte. Require unused bits to be zero. Combine all k accepted
   shares (k = popcount(bitmap), t <= k <= n) in increasing index order
   and hash them under EVIDENCE to form the ordered evidence digest.
   Bind B, K, t, bitmap, C and the ordered evidence digest in RECORD.
   Keep the partial evidence available to the holder. Store and emit K,
   t, bitmap and C with the request ID on completion. Emit exactly one
   completion event.
7. The holder presents a proof of an opening to m and a valid private
   threshold certificate. For a chain record also prove membership in
   a batch under a public authenticated checkpoint. Bind the verifier's
   policy, mode, instance, audience and fresh challenge. The verifier
   must obtain the expected policy, mode, instance and (in chain mode)
   checkpoint independently. Verify an offline certificate under a
   separate statement tag or version with no claim of chain inclusion.
   Reject substitution between the two modes or between instances.

## Total transitions

Use one slot per (instance, authorized issuer, request ID) so an
unauthorized third party cannot squat or front-run another issuer's
pending request ID. Keep terminal IDs unavailable for reuse.
The slot contains B, policy data, deadline, phase, bitmap and evidence
commitments. The stored clock is a deadline. Read the current height
from the declared host. A request is live only below that deadline.
Use the five phases Empty, Open, Done, Aborted and Expired. Include
the maximum number of retained IDs and the checkpoint capacity in
the manifest. Reserve space for the receipt, evidence, terminal state
and one completion leaf at issue. Keep retained-ID tombstone accounting
separate from reserved completion-leaf accounting: a terminal ID stays
permanently consumed against max retained IDs, while transitioning to
Aborted or Expired releases its one reserved completion leaf back to
checkpoint capacity. If a new request cannot fit in either cap, return
Full without taking a slot. Never discard a terminal ID to make room.
A larger instance needs a new context and an explicit migration.

Decode before dispatch. Malformed bytes give BadInput. In a Share
command, decode the wire signer index as a fixed-width unsigned integer
so out-of-range indices reach dispatch as NotMember rather than
stopping in generic decoding. A decoded frame for the wrong bound
context gives WrongRequest. Use the table to compute a candidate
result. For a candidate write require the current root and the proposed
transition proof before changing state. If the root changed return
StaleState. If the proof fails return BadProof. Read, presentation and
verification are pure. For every refusal return the old state, an empty
write set and no event.

| Command | Eligible state and success | Other results |
|---|---|---|
| Issue | Empty, live, with authorized issuer, reserved capacity and valid opening proof. Create Open with empty mask. An identical checked retry in live Open returns the current receipt. | Closed, Late, Denied, Full, BadProof. A different B cannot replace this ID. |
| Share | Live Open with eligible index, clear bit and valid request and share proof. Set one bit and save its evidence digest. | Closed, Late, NotMember, Duplicate, BadProof. A duplicate leaves the first receipt valid. |
| Combine | Live Open with k = popcount(mask) distinct valid entries (t <= k <= n). Check the ordered evidence over all k shares and record. Set Done and emit the event. | Closed, Late, Missing, BadProof. No second completion. |
| Abort | Live Open with the bound authority. Set Aborted and release the reserved completion leaf. | Closed, Late, Denied. |
| Expire | Open at or past the deadline. Set Expired and release the reserved completion leaf. | Closed, Early. A late share cannot force a write. |
| Read | Any phase, including Empty. Return the public snapshot or absence. | Reject invalid scope or encoding. |
| Present | A Done record or completed offline certificate and a valid opening. Make a fresh proof off chain. | Closed, BadOpening, BadProof. Keep local opening failures private. |
| Verify | Any phase. Verify the specified public policy, mode, instance, message digest, audience, challenge and proof against the selected checkpoint or offline mode. | BadProof, wrong scope or stale challenge. No storage change. |

Use a fixed error order for overlapping cases so O(1) structural and
state checks precede proof verification. After decoding and context
checks, handle pure reads. Check the phase, then the deadline or the
early-expiry condition, then authority (Denied on unauthorized Issue or
Abort), then membership and duplicate or threshold count and new-ID
capacity (NotMember for index >= n or unregistered member where checked
outside the STARK, Duplicate, Missing for popcount < t, and Full for a
new ID), then required evidence (BadOpening and BadProof). Finally
apply the root and proposal tests for any write. Bound all verification
work. Pure verification checks policy, mode, instance, audience,
challenge and optional checkpoint before the proof. Use WrongRequest
for a mismatched scope, instance, audience or stale challenge.
No state change occurs when a verifier reads a challenge. The caller
must check freshness and consume the challenge in its own context.
An unsupported command always gives BadInput. On interruption, query
the receipt by ID before retry. Never infer success from a missing
reply. A transport timeout alone does not change the phase. A timer
cannot commit Expired. Submit the expire operation under the same
transition rule. Resume only the same live request. After abort or expiry use
a new ID, fresh randomness and a new commitment. After completion read
the receipt and present from it.

## Key use and public view

See the [security obligations](SECURITY.md) for the games and
trust assumptions. The [local draw comparison](RELATIONS.md#repeated-use)
checks explicit examples only.

Use a fresh, independent private random stream for every proof, including
a retry. Refuse an unavailable or repeated randomness source. Never
derive masks from public inputs alone. Keep secrets, openings and prover
coins outside logs, target storage and the portable codebase. The
stateless choice removes the spent-leaf ledger. It still needs a safe
entropy source across concurrency, forks and backup restoration. A
cached receipt can be read again. Do not replay it on another context.
Prove repeated-use knowledge soundness and resistance to forgery under
adaptive requests, replay and colluding signers with fewer than t keys.

For the one-time alternative, consume an affine capability. First bind
the epoch, key, leaf and request in an atomic compare-and-set at a
single durable authority. Flush before a share can leave. A concurrent
loser must refuse. Treat reserved, spent and uncertain leaves as spent
after interruption, timeout or abort. A retry can return a stored
identical response. Otherwise reserve a new leaf. Check an independent
monotone high-water mark before use after restore. If it is absent,
stale or inconsistent, quarantine the key and rotate to a new root.
An isolated copy cannot enforce this rule. No contract refusal restores
a leaf. Neither design has a proved signature construction in S1.

| Observer | Information available |
|---|---|
| Holder | Artifact, m, r, context, shares, receipt and private presentation witness. |
| Signer | Request context, C, policy and issue proof, its own secret and proof randomness. No opening is required. |
| Chain observer | Public call bytes, K, t, bitmap, C, ID, evidence, refusal data where available, sender, order and timing. |
| Presentation verifier | Suite, policy or authorized root, mode, instance, m or the artifact to hash, audience, challenge, batch checkpoint in chain mode, proof and result. |

For presentation keep C, r, B, ID, path, per-record time, bitmap and
share transcripts inside the witness. Do not expose them in the execution
proof of presentation either. Publishing C again gives an exact join
key. A rare policy or signer set, one-record batch, unique message,
shared address, reused challenge or timing can narrow the possible
issuances. A malicious requester or signer can tag a context. Use
common policy fields, independent channels and batches with a stated
anonymity set. Check that proofs, refusal responses and lengths do not
identify the row. Define games for hiding at issue, unlinkability under
equal allowed leakage and one-more forgery. Test malicious signers,
adaptive retries and a biased batch creator. These goals remain open.

## Statements and verification

Fix a versioned public manifest with program and target hashes, entry,
limits, codecs, proof suite and verifier identity. Use separate framed
transcripts. A signature statement says what was authorized. A run
statement says how a checked entry transformed its inputs and state.

| Statement | Public values in addition to the manifest | Private witness | Check |
|---|---|---|---|
| Issue | B, C, authorized issuer and policy context | m, opening and coins | Issuer authorization, opening relation and request binding under ISSUE. Signers and the collecting target check it. |
| Share | B, index, key, K and response | Secret, authentication data as needed and coins | Same key and response, eligible member (index < n, Merkle path under K) under SHARE. Both combiners check before counting. |
| Combine | B, K, t, C, ordered evidence digest (under EVIDENCE) and mask | Valid partial proofs and paths for all k = popcount(mask) bits (t <= k <= n), public if sent in calldata | Verify all k counted proofs in increasing index order, common context and t <= k <= n distinct indices under COMBINE (worst-case trace and gas bounded by n). Both targets construct and check this certificate. |
| Present | Verified message digest, policy, mode, instance, audience, challenge and optional checkpoint | Opening, private record, ordered certificate over k shares (t <= k <= n), proof checks and inclusion path in chain mode | Constrain private B to match public policy, mode (chain vs OFFLINE domain) and instance; show knowledge of a valid opening and all k valid share proofs (t <= k <= n, bounded by n) matching the ordered certificate and (in chain mode) RECORD's bitmap and ordered evidence digest under the batch checkpoint. Wasm and EVM verify. |
| RUN | Program, target, entry, input or commitment, reply or commitment, start and end roots, writes, events and limits | Private I/O, host observations, state paths, execution trace and masks | Prove every completed Wasm run. A local reference verifier checks the execution proof before release. |
| PROPOSE | Exact call intent, chain, instance, allowed height window, old root and proposed reply, new root, writes and event | State paths and transition trace | The contract checks the proof, current root, authorization, request identity, actual height and limits before any write. |
| ACTUAL | Chain and instance, exact calldata commitment including proof bytes, caller and value, observed block context, code, gas envelope, actual reply, roots, writes and logs | Actual call trace, state openings and masks | Reconstruct from authenticated execution or a bound local observation. Check off chain against the call and receipt, including the on-chain verifier result. |

For a private Wasm result use a hiding commitment with an authorized
opening. Bind exact lengths, return tags and event order. A read or
typed refusal has equal roots and empty writes and events. Include a
read snapshot, block identity and result for a call without a receipt.
For a malformed proof or calldata, prove the rejection branch, including
decoding and the actual bytes under the host cap. Never require the
rejected proposal itself to be true.

Use the following state boundaries for RUN and ACTUAL. Include all
domain-specific proof checks in the trace. A precondition can be
false on a refusal. Prove the test, its position in the error order
and the exact refusal. Do not assume the failed precondition.

| Entry | Start and required end on success |
|---|---|
| Issue | Empty to Open with reserved capacity. A live retry preserves Open and its mask. |
| Collect | Live Open to Open with exactly one more bit and the matching evidence digest. |
| Combine | Live Open to Done with the same mask, one new record, the new checkpoint root and one completion log. |
| Abort or expire | Open to Aborted or Expired respectively. Release the reserved completion leaf while preserving earlier evidence and keeping the terminal ID unavailable. No completion log. |
| Sign or present | Off-chain only. Preserve public request state. Bind the output share or presentation and the private random input commitment. In one-time mode bind the fresh reservation and spent state too. |
| Read or verify | Same start and end snapshot, no writes, exact public result or hiding commitment. |
| Typed refusal | Same application roots, no application writes or log. A signer can still lose a reserved leaf. Prove that separate custody transition. |

Use fresh hiding randomness for any commitment to private data.
Bind the host observations that select a branch to authenticated
inputs. Public gas use, call metadata and external custody records
are outside the application roots. Never treat unchanged application
roots as evidence that the host consumed no resources.

Prove Wasm issue, sign, collect, combine, abort, expire, present,
verify, read and local refusal branches with RUN. For contract issue,
share, combine, abort and expire require PROPOSE for any mutation.
A valid transition
proof alone cannot authorize a different sender or stale state.
The contract checks the proposed change against its actual storage
reads. For a mutation, compare every committed write and log before
applying the change. If a supplied proposal is invalid the contract
can refuse without a second proposal. For all contract calls,
including read, verify, duplicate, invalid proof and other refusals,
produce ACTUAL off chain. A proposed transition
omits its own proof bytes. ACTUAL covers that proof check. Include the
executed verifier if the guest entry invokes one. End at a separate
bounded reference proof checker, validated against the specification
and shared negative vectors. It is outside the guest entry set.
The external prover consumes a completed trace. Its work and that of
the terminal checker are outside this guest relation. Neither invokes
itself to prove its own transcript. Missing evidence leaves an execution
unverified. A host interruption has no completed-call certificate.

## Proof budget to justify

Use one transparent STARK with FRI for the different relations. Check
these requirements before selecting parameters.

- Fix trace columns for instruction, step, active bit, registers,
  branch selectors, decoded lengths, memory addresses, old and new
  values, state paths, hash state, replies and gas. Constrain the first
  and last rows. Enforce access order, ranges, transition and copy
  equations, and an inert suffix to the public bound. Check each
  target against the trace semantics. Also test the AIR independently.
- Mask each private trace polynomial f by adding Z times a random
  polynomial, where Z vanishes on the trace domain. Choose the number
  of independent coefficients from the rank of all revealed linear
  observations. Account for shifted queries, combinations, boundary
  openings, FRI layers and repeated proofs. Hide private boundaries.
  Allow for the increased degree. Supply a simulator or another
  zero-knowledge argument for the complete transcript.
- Bind the suite, statement, manifest and public inputs before the
  trace commitment. Absorb each commitment before deriving its challenge.
  Use distinct round, layer and query counters. Specify unbiased bounded
  sampling with an explicit failure result. Check each path, evaluation,
  composition constraint, FRI fold, final degree and canonical end of
  input. Use a field extension with a checked irreducible polynomial
  where the base challenge space is too small.
- Budget over a stated lifetime of at most L verifications, including
  embedded checks. For a proposed total error epsilon, allocate at most
  epsilon/(8 L) to each of eight terms per check. Bound encoding and
  commitment failures, constraint batching, polynomial identity tests,
  FRI proximity, opening checks, transcript transformation, key knowledge
  extraction and masking error separately. State the game for each
  bound. Sum applicable errors for each game. Include adversary queries,
  multi-target loss and all repetitions. Do not combine distinct security
  games into an unsupported security claim.

For scale only, a degree below 2^20 in a single uniform field challenge
gives a root bound below 2^20/p. That ratio is slightly above 2^-44.
Replacing p by p^2 gives a ratio slightly above 2^-108. Neither ratio
bounds the whole protocol. For an illustrative lifetime of 2^20 checks
and total error 2^-96, each allocation is 2^-119. Even the second
example exceeds it. Evaluate larger extensions or additional independent
checks with the actual degree and masking expansion.

Stop release until the hash assumption, adversary model including
quantum queries, transformation, privacy, binding, extraction, proof
sizes, release limits and aggregate budget have evidence. Change the
public input, trace, branch, reply, root, opening, mask, witness and
proof bytes independently. Check rejection of each invalid case and
preservation of state. The [small verifier](../probe/RESULTS.md#verifier-and-evm)
does not implement this proof system.
