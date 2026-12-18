# Experimental off-chain and local on-chain proofs

Only use public synthetic data. Run `make check-s8` for the S8 off-chain
prototype and `make check-s9` for the S9-v2 local Cancun EVM STARK/FRI
verifier. Both verifiers link independently of their provers and consume
binary files with exact canonical bounds. For example, from the
repository root run

```text
build/t1-verify --s8-issue build/policy.bin build/request.bin 7 build/claim.bin build/issue.bin
build/t1-verify --s8-share build/policy.bin build/request.bin build/partial.bin build/share.bin
build/t1-verify --s9-issue MANIF POL REQ CALLER CLAIM PROOF
build/t1-verify --s9-share MANIF POL REQ SHARE PROOF
build/t1-verify --s9-present MANIF POL VIEW PROOF
build/t1-verify --s9-actual MANIF POL INST POL_ID CD CALLER HEIGHT BEFORE AFTER CODE WRITES EVENTS GAS PROP_OK EVDIG ANS ACTUAL STEP PROOF
```

Use the canonical public T1 manifest/policy, S5 request, decimal caller,
32-byte ISSUE digest, packed S5 share or public S5View. Get these files,
the instance, checkpoint and issuer authority from an independent
source. A matching caller number has no authentication power by itself.
The verifying process never needs the opening, coins, secret key or
(for S9-v2 chain presentations) any public batch. Existing S6 and S7 CLI
modes (`--t2` without `--s9`) retain their isolated fixture verifier
interfaces. No kernel rule or editor format changes. No live signing or
deployment service is enabled.

## What a check establishes

Construct the expected claim locally with the functions in
[proof.h](../src/proof/proof.h) or [execution.h](../src/proof/execution.h).
Never deserialize a claim from the prover. A successful constructor
includes public checks outside the algebraic intermediate representation
(AIR). Call `s8_verify` only after that success. A failed constructor
invalidates its result, even if an older claim occupied that buffer.

* ISSUE checks the policy, instance, caller, request binding and statement.
  The AIR constrains 512 private bits, four canonical message limbs and
  the exact two-permutation COMMIT frame. For each high and low 32-bit
  pair require (2^32 - 1 - high) times an auxiliary wire to equal low.
* SHARE checks the issue, eligibility, index, Merkle path and full SHARE
  context. One set of 256 Boolean wires feeds both KEY and RESPONSE.
  The public verifier checks the registered key and the response at the
  same binding and index. Require the separate ISSUE proof before use.
* PRESENT requires a verifier-held complete public batch. Rebuild the
  ledger, ordered records and checkpoint. Verify ISSUE and every ordered
  SHARE proof against each completed slot, including its bitmap,
  threshold, receipts and record. For chain mode match the independent
  root and count. For offline mode bind the local batch checkpoint and
  make no chain claim. The AIR hashes the public message with 32 private
  coin bytes. Four Boolean selectors sum to one, vanish beyond the count
  and select the matching commitment. The final private input byte is the
  zero-based position. The proof binds the audience and challenge.
  The batch is auxiliary public evidence. It can reveal links to a
  verifier who lacks that information already. A singleton identifies
  the record. This profile cannot hide the batch itself.
* RUN, PROPOSE and ACTUAL cover a bounded public S5 command. Supply a
  trusted manifest, before ledger, host, command, proof side inputs and
  exact expected reply. The C verifier replays the transition and
  compares canonical state, selection, code, writes, event and answer.
  ISSUE uses the opening proof, SHARE uses proof slot zero and COMBINE
  uses ordered share proofs. VERIFY checks the public presentation batch.
  Authorization side inputs are bound separately from command bytes.
  RUN uses the manifest digest and supplied bounded resource counters.
  PROPOSE requires a successful write and omits its own proof. ACTUAL
  includes the proposal bytes through a framed hash and checks the
  proposal before a write. A bad proof keeps the original state. The
  ACTUAL gas envelope is supplied by the host.
  The AIR checks before and after counters, four phases, masks,
  positions, write selection, event count and the exact framed statement.
  Reads and refusals have no active write selector. Closing consumes a
  reservation. Combining also appends one record. These are horizontally
  unrolled steps. Full state hashing, command decoding, authorization
  and replay remain part of the trusted C check.

The execution profile uses public command and answer bytes, with
sidecar proofs. It does not trace arbitrary Wasm instructions, private
PRESENT calls, EVM opcodes, gas consumption or host memory. A private
PRESENT is handled by its own proof. The profile cannot attest that a
specific machine ran. The S8 observed check for ACTUAL compares the
packed reply and checks the form of the supplied calldata. It has no
observed code identity or calldata digest to compare with the expected
values. The separate [S9-v2 verifier and gas checks](T2.md) run
under local Cancun rules. A fixture receipt supplies no proof.

## Algebra and masks

Use [suite 3](BASE.md), p = 18446744069414584321 and E = Fp[u]/(u^3 - 7).
The test checks 7^((p-1)/3) != 1. A root contradicts this test and any
reducible cubic has a root. Arithmetic uses canonical big-endian base
words. Extension coordinates are in ascending power order. The
[transform](../src/proof/math.h) uses 7^((p-1)/n), inverse scaling by
1/n, and a coset shift of 7. Tests compare subgroup barycentric evaluation
with Horner evaluation and all 1024 coset values with direct evaluation.

The trace domain is one row at X=1. Each seventh power gets one wire,
118 per permutation. Linear layers and public frame padding are fixed.
There are no shifted queries or unconstrained padding rows. Each base
wire w becomes w+(X-1)r(X) with 63 independent uniform coefficients.
Three extra independent degree-at-most-63 columns mask the FRI batch.
After committing the trace, combine residuals by Horner evaluation at
alpha in E. The numerator has degree at most 441. Interpolate on 512
coset points, then divide by X-1, checking the remainder. Split the
degree-at-most-440 quotient into 96 pieces weighted by X^(4i). Each
piece uses three base columns. Across adjacent pieces add X^4 R to
one and subtract R from the next, independently per coordinate, using
60 random coefficients per R. This preserves recombination and leaves
degree at most 63 per column. The verifier tests the identity at z
outside Fp. Its accepted recombined degree bound is 443.

Supply exactly 65,172 canonical base words per attempt (760 times 63
plus 192 plus 95 times 180). Unused wire capacity is reserved. The
caller must ensure uniform independent words, fresh even on retry,
disjoint buffers, and private disposal. No default random generator.
The deterministic tests are unsafe sources for any real use.

For fixed challenges the 56 distinct base observations and one cubic
observation impose 59 base conditions per column. Interpolation at the
56 points and the three conjugates gives rank 59. Multiplication by
X-1 preserves that rank. Each adjacent randomizer also has enough rank
to hide the split subject to its sum. The three extra columns have
consecutive batching powers that span E for rho outside Fp. These
counts concern evaluations. A complete simulator for adaptive hash
queries, commitments, folding and repeated proofs remains open.
Byte scans only check absence of complete fixture strings.

## Wire and transcript

Use the existing H_CHANNEL frame. Each hash chains up to 456 payload
bytes at a time with prefix S8, bytes 1 and 3, five big-endian u32
values (domain, layer, index, total length, chunk number) and the
previous digest, initially zero. H_LEAF and H_NODE separate Merkle
roles. Tree indices start at root 1. H_TRACE, H_CHANNEL and H_FRI
separate absorption, chaining and draws. The initial digest binds
role, index, program or manifest, statement, binding, targets and
role-specific public selectors. Absorb each commitment before drawing
its challenge. Use the first three canonical hash limbs. Fail on a
base-field z or rho. Query draws reject p-1 before reducing modulo
1024, skip repeats and fail after 64 attempts per index.

Let W be the AIR width and C = W+3+288. The sole encoding is

1. Bytes 1, 3, role and 10 (log domain size), context digest, trace
   root and quotient root. Each digest is 32 bytes.
2. C evaluations at z, 24 bytes each. Check Q(z)(z-1) against the AIR.
3. Four fold roots followed by five extension coefficients, low first.
   The fifth must be zero. Bind the final polynomial before sampling.
4. For each of 56 queries, u32 index, W+3 base words and ten siblings,
   288 quotient words and ten siblings, then four pairs of extension
   values with 9, 8, 7 and 6 siblings respectively. Open paths bottom
   up, deriving orientation from the index. No trailing data.

The first FRI word is (x+beta) times the rho-Horner combination of
(f(x)-f(z))/(x-z). Each layer pairs x and -x, and folds to x^2 using
the half-sum plus the layer challenge times the difference divided by
2x. Check all links and evaluate the degree-at-most-three final at
the last point. The code rate is 64/1024 and the blowup is 16.
No grinding. BadInput covers shape and encoding failures. BadProof
covers failed identities, paths, challenge binding and folds.
Checks stop at the first fault. The fixed size is 100924+472C bytes.

## Local measurements and selection

One TinyCC run on arm64, synthetic inputs. Wall times in seconds.
Permutation counts cover one core prove or verify call, excluding
public claim construction, batch dependencies and host replay.

| Role | Rows x W | Bytes | Prove s | Verify s | Permutations prove / verify |
|---|---|---:|---:|---:|---:|
| ISSUE | 1 x 752 | 593220 | 7.955 | 1.071 | 203076 / 20214 |
| SHARE | 1 x 610 | 526196 | 8.277 | 0.525 | 176376 / 18682 |
| PRESENT | 1 x 496 | 472388 | 6.384 | 0.656 | 155842 / 17508 |
| RUN | 1 x 624 | 532804 | 8.379 | 0.474 | 178441 / 18811 |
| PROPOSE | 1 x 624 | 532804 | 11.464 | 1.375 | 178441 / 18811 |
| ACTUAL | 1 x 742 | 588500 | 9.645 | 0.499 | 201030 / 20104 |

Counts vary with rejected query draws. The [base comparison](BASE.md#candidate-comparison)
gives 153600 bit products per Keccak permutation versus 672 field
products for RPO and 472 for Poseidon2. RPO would need 168 power
checks instead of 118 at the same degree seven. Keccak benefits from
native EVM hashing but requires a different bit AIR. Only Poseidon2
has end-to-end numbers here. O4 stays open. At the S7 local cost of
39996 gas per permutation even 17508 permutations exceed 700 million
gas before other checks. S9 needs a different cost profile.

## Error budget and release boundary

Use the [eight allocations](PROTOCOL.md#proof-budget-to-justify)
separately per game, counting nested proofs toward L = 2^20.
A lifetime target of 2^-128 requires each term at most 2^-151 per
check in both classical and quantum models. For independent uniform
interactive challenges only, the following estimates apply.

| Term | Evidence or gap |
|---|---|
| Encoding and commitment | Unique parsing, no collision or binding proof. Four limbs have less than 256 bits. Generic quantum collision estimates near 2^85 work fall short. |
| Constraint batching | Fewer than 1024 residuals, root bound below 2^-181 in E for a fixed false vector. |
| Polynomial identity | Degree at most 444, bound 444/(p^3-p) below 2^-183 for a fixed nonzero residual. |
| FRI proximity | Even an assumed 1/8 acceptance per independent query gives 2^-168. This is illustrative, with no proof of that premise or list bound. |
| Opening checks | All paths checked. A fixed false batch of fewer than 1100 columns cancels with probability at most 1100/(p^3-p) under uniform rho. Merkle and adaptive losses remain open. |
| Transcript | No classical or quantum random-oracle reduction for this exact sponge and schedule. |
| Knowledge | No adaptive or one-more extractor for repeated keys and nested statements. |
| Masking | Rank calculation above. Full-view simulation, leakage and entropy assumptions remain open. |

The per-game union bound is L times the sum of applicable per-check
errors. Unknown terms leave only the trivial bound 1 for either model.
No 128-bit security, zero knowledge or live-use claim follows. Keep
O4, O5 and O6 open. See [security obligations](SECURITY.md).

## S8 prerequisite hardening

Before relying on S8 execution interfaces in S9, `src/proof/execution.h`
and `src/proof/execution.c` add `s8_execution_checked` (`S8ExecCheck`,
verified by `s9-prereq`):

1. **Separate step vs observed execution (`S8ExecKind`):** distinguishes
   bounded public S5 transition claims (`S8_EXEC_STEP_ONLY`) from
   target-observed T2 execution (`S8_EXEC_T2_OBSERVED`), which requires
   nonzero `expected_code_identity`, raw calldata and a bounded, nonempty
   `raw_reply`. In this mode the answer path (`H_RUN` or `H_ACTUAL`)
   compares `raw_reply` byte for byte with `s5_pack_answer`.
   `H_PROPOSE` describes a candidate write and skips this packed answer
   comparison. For `expected_code_identity` and `raw_calldata` the
   function examines presence and well-formedness only. `S8HostFacts`
   supplies neither an observed calldata digest nor an observed code
   identity. Both comparisons remain open. A pass cannot establish
   that the observed calldata or the deployed code matches the
   expected value.
2. **Independent manifest and fixture refusal (`S8ExpectedManifest`):**
   checks the digest of the 212-byte manifest, target, site, policy,
   root, `n`, `t`, caps and expected verifier ID.
   With `require_real_verifier` set, it rejects S6 and S7 fixture IDs
   (`s8_is_fixture_verifier`, covering `SIGNET-S6-FIXTURE-VERIFIER-NO-STARK`,
   `SIGNET-S7-FIXTURE-VERIFIER-NO-STARK` and short fixture tags).
3. **Independent host facts (`S8HostFacts`):** checks caller,
   height, before and after roots, steps, permutations and gas against
   supplied facts. Heights are 32-bit values. Require
   `gas_used <= gas_limit <= step_cap`. The caller must obtain and
   authenticate the facts independently.
4. **Refusal order and authorization:** For a candidate write in
   `H_ACTUAL`, if `has_proposal_before` is set, a stale
   `proposal_before_root` yields `StaleState` before proposal proof
   verification. In the C replay, `S5_ISSUE` checks the issue proof,
   `S5_SHARE` checks that member's share proof and `S5_COMBINE` checks
   the original issue proof and each ordered share proof. No fixture
   tag, unchecked batch or raw witness can authorize a real change.
5. **Private chain presentation:** S9-v2 chain-mode `H_PRESENT`
   takes only `T1Manifest`, `S5Policy` and `S5View` (zero public batch
   or ledger), keeping offline batch verification explicitly separate
   under `H_OFFLINE_PRESENT`.

## Cancun feasibility and single-hash blocker

Measured locally in offline Geth `evm 1.14.12-stable` (`Cancun`) against
the S7 budget (`30,000,000` block gas cap, `24,576` B EIP-170 runtime,
`49,152` B EIP-3860 creation):

- **Direct S8 v1 port (BLOCKED):** `1` Poseidon2 permutation costs
  `39,996` gas in the S7 engine (`41,661` gas in the S9-v2 unit harness).
  The measured S8 v1 verifier requires `17,508..20,214` permutations and
  `472,388..593,220` bytes of calldata, projecting to `700M..808M` gas
  at the S7 engine cost, or `729M..842M` gas at the S9-v2 harness cost
  (`> 23x` the Cancun 30M gas cap, plus `7.56M..9.49M` calldata gas
  alone).
- **Single-hash Suite 3 vertical Poseidon2-only STARK (BLOCKER).**
  Even after switching to a narrow vertical Poseidon2 AIR (`16..41`
  columns), arity-4 FRI and depth-4 Merkle caps, a Poseidon2-only STARK
  at `q = 56` queries still needs roughly `2,300` Poseidon2 permutations
  (`~95M` gas at `41,661` gas/perm; even at a hypothetical `25k`/perm
  floor, `~57.5M` gas), plus `16-of-16` protocol hashing. This exceeds
  the 30M cap. This cost estimate applies to the stated profile.
  No general lower bound or final suite choice follows. Suite 2
  RPO still needs a comparable end-to-end proof benchmark.

## S9-v2 on-chain hybrid profile

To fit Cancun's 30M gas and EIP-170 runtime limits without weakening
field size, blowup, query count or blinding rank, S9 introduces the
explicitly versioned profile `s9-v2-hybrid-p2-keccak` (`version = 2`,
`suite = 3`, `hash = 1` Keccak-256; verifier ID
`H_CHANNEL("SIGNET-S9-V2-KECCAK-STARK")`):

- **Hash-only provisional assumptions (O4 open):** uses only Q3
  provisional hash candidates: Suite 3 Poseidon2 vertical AIR (32-row
  public execution blocks or 64-row secret absorb+permute blocks) over
  Goldilocks `p = 2^64 - 2^32 + 1` and cubic extension
  `E = F_p[u]/(u^3 - 7)`, paired with Suite 1 Keccak-256 (native EVM
  `KECCAK256`) for Merkle trees and the prefix-free Fiat-Shamir channel
  (`"S9" || ver(1) || hash(1) || be32(domain) || be32(layer) || be32(index) || be32(len) || payload`).
  Zero elliptic curves, pairings or lattices are used.
- **Parameters preserved:** blowup `B = 16` (rate `1/16`), `q = 56`
  distinct queries, blinding degree `B_mask = 64` (`(X^T - 1) R_j(X)`
  per trace column, adjacent `X^S R_m(X)` / `-R_m(X)` quotient chunk
  randomizers and one independent random DEEP masking `E`-column),
  arity-4 FRI folding and depth-4 Merkle caps (`16` cap nodes per layer).
- **Zero-batch private chain `PRESENT`:** verifier constructs the claim
  from only `T1Manifest`, `S5Policy` and `S5View` (zero public batch or
  ledger). The 16-block (`T = 1024`) AIR constrains private opening
  coins, commitment `C`, request binding `B = H_REQUEST(...)`,
  authorized issuer, request ID, expiry, aborter, signer bitmap (zero
  spare bits, `popcount >= t`), ordered evidence digest, completion
  record `H_RECORD(...)`, private leaf position `< count` and checkpoint
  Merkle path up to the on-chain `H_CHECKPOINT` root. The EVM contract
  verifies `ISSUE` when opening the slot and `SHARE` before storing
  each receipt. `combine` checks the ordered shares against stored receipts
  and the certificate, requires at least `t` distinct members and checks
  `PROPOSE` before appending the leaf. `PRESENT` relies on that history
  without recursively verifying those STARKs. The S8 C execution check
  separately rechecks the issue and share proofs supplied for a combine.
- **Wire encoding:** 5-byte header (`2, 3, 1, role, logN`), 32-byte
  initial context digest, depth-4 trace and quotient caps (`2 * 512` B),
  OOD evaluations at `z` (`total` `E`-words) and `g*z` (`W` `E`-words),
  `n_fri` depth-4 FRI layer caps (`n_fri * 512` B), `last_deg` final
  polynomial coefficients plus one mandatory zero excess coefficient,
  and `56` fixed-stride queries (`u16` index, trace leaf + siblings,
  quotient leaf + siblings, `n_fri` arity-4 coset quadruples + siblings).
  Canonical Goldilocks bounds (`< p`), unique in-range query indices,
  zero excess final coefficient and exact total length are enforced
  before acceptance (`BAD_INPUT` vs `BAD_PROOF`).

| Role | `T` (`P x M`) | `W` | `Q` | `N` | `n_fri` | Bytes | C99 prove s / verify s (TinyCC) | Cancun EVM unit gas |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ISSUE` | `128` (`2 x 64`) | `31` | `7` | `4096` | `3` | `95,837` | `12.536 / 0.3692` | `8,256,954` |
| `SHARE` | `256` (`4 x 64`) | `35` | `5` | `8192` | `4` | `111,581` | `12.468 / 0.0489` | `9,503,652` |
| `PRESENT` (private chain, zero batch) | `1024` (`16 x 64`) | `41` | `4` | `32768` | `5` | `142,325` | `62.520 / 0.4338` | `14,910,026` (`n=3`) / `14,946,370` (`n=16, d=2`) |
| `PROPOSE` / `RUN` / `ACTUAL` | `256` (`8 x 32`) | `16` | `5` | `8192` | `4` | `102,157` | `16.381 / 0.1570` (`PROPOSE`); `8.019 / 0.0389` (`ACTUAL`) | `7,982,853` (`PROPOSE`) |

The standalone S9-v2 EVM verifier unit harness measures `18,525` B
runtime (`14,225` B code + `4,300` B data, `max_stack = 18`, zero
reverts/external calls/dynamic jumps). The independent C99 verifier
(`src/proof/s9_verify.c`) links without `src/proof/s9_prover.c` and
matches the Cancun EVM verifier on all valid and adversarial vectors.

### S9-v2 proved vs conjectured and open error budget

As with S8, do not combine proved algebraic bounds with conjectured or
open terms into a security claim. For independent uniform interactive
challenges only:

| Term | Status | S9-v2 bound or unresolved gap |
|---|---|---|
| Canonical parsing | Proved | Exact proof length, `< p` limbs, zero excess final coefficient, unique in-range query indices (`BAD_INPUT`), identical in C99 and Cancun EVM. |
| Constraint batching (`alpha`) | Proved (interactive, fixed false vector) | At most `1024` constraints over `E`: root bound `<= 1024 / p^3 < 2^-181`. |
| Polynomial OOD identity (`z`) | Proved (interactive, fixed nonzero residual) | `z` drawn outside `F_p` (`z_point = 1`). Max quotient degree `<= 7 * 2048 = 14336`: bound `<= 14336 / (p^3 - p) < 2^-178`. |
| DEEP column batching (`rho`) | Proved (interactive, fixed false batch) | `total + W <= 97` columns in `E`: fixed false batch cancels with prob `<= 97 / p^3 < 2^-185`. `rho` is drawn uniformly in `E` (`z_point = 0`), so `rho in F_p` occurs with prob `1 / p^2 < 2^-127`. |
| Blinding observation rank | Proved (linear rank only) | Each trace column is opened at `56` coset points plus `2` cubic OOD points (`z`, `g*z`, distinct conjugates since `3` does not divide `T`) = `62 <= 64 = B_mask` linear conditions; quotient/DEEP columns have `56 + 3 = 59 <= 64`. |
| FRI proximity and list decoding | Conjectured / Open | Blowup `16`, `q = 56`: Johnson bound `(1/4)^56 = 2^-112` (illustrative); capacity-level `(1/16)^56 = 2^-224` is conjectured only. No formal proof of proximity gap or correlated agreement for this exact arity-4 schedule. |
| Commitment and hash binding | Conjectured / Open | Hybrid Suite 3 Poseidon2 (AIR) + Suite 1 Keccak-256 (Merkle/FS). Generic quantum collision work for 256-bit outputs is near `2^85`, below a 128-bit quantum target. Algebraic collision/preimage bounds for Poseidon2 remain open (O4). |
| Fiat-Shamir transcript | Conjectured / Open | No classical ROM or quantum QROM reduction for this exact Keccak-256 channel schedule or adaptive Merkle/query losses. |
| Zero knowledge, extraction and custody | Open | No full-view simulator (including commitments, folding and repeated proofs), no adaptive or one-more knowledge extractor, no multi-use key security proof, no production entropy, secret erasure or side-channel guarantee (O5, O6). |
| Execution AIR coverage | Open | `PROPOSE`/`RUN`/`ACTUAL` constrain bounded S5 state counters, slot phases/masks/positions, write/event masks and exact framed statement hashes, not arbitrary Wasm/EVM opcode traces (O2, O6). |

Because conjectured and open terms leave only the trivial aggregate
bound `1` in both classical and quantum models, S9-v2 makes no 128-bit
security, zero-knowledge or live-use claim. Keep O4, O5 and O6 open.
