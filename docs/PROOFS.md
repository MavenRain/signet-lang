# Experimental off-chain proofs

Only use public synthetic data. Run `make check-s8` to generate the
examples. The verifier links independently of the prover. It consumes
binary files with exact bounds. For example, from the repository root run

```text
build/t1-verify --s8-issue build/policy.bin build/request.bin 7 build/claim.bin build/issue.bin
build/t1-verify --s8-share build/policy.bin build/request.bin build/partial.bin build/share.bin
```

Use the canonical public T1 policy, S5 request, decimal caller and
32-byte ISSUE digest or packed S5 share. Get these files, the instance
and issuer authority from an independent source. A matching caller
number has no authentication power by itself. The verifying process
never needs the opening or key. Existing CLI modes and the T1 and T2
guest fixture IDs retain their previous meanings. No kernel rule or
editor format changes. The smallest proof here exceeds both guest I/O
limits. No guest entry, deployment or signing service is enabled.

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
specific machine ran. The [target](T2.md) still needs a separate local
S9 verifier and gas analysis. No fixture receipt substitutes for a proof.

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
