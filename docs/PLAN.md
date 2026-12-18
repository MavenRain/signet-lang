# signet-lang plan

A release has three reviewers. Two must sign it. A second copy of
one review must never count as a second signer. Can the reviewers
sign without learning the release contents? Can a contract check the
two approvals without holding a signing key? These questions give us
one example to use from the checker through both targets.

The [S14 review](STATUS.md#s14-review) maps the offline checks to
the requirements and lists what remains open. The [design](../design/DESIGN.md) contains
the original request and the answers of 2026-12-13. It controls the
choice of core types and operations. The [specification](../SPEC.md)
maps R1 to R9 to decisions, limits and [local probes](../probe/RESULTS.md).
See the [editor guide](EDITOR.md). Use the [protocol](PROTOCOL.md)
and the [local relations](RELATIONS.md) for the S6 comparison.

## 1. Settled choices

| Decision | Scope |
|---|---|
| Name | Use `signet-lang`. |
| Assumption | Use hashes only. Plan for a zero-knowledge proof of key knowledge with a STARK and FRI. Use the same proof system for executions. |
| Who signs | The Wasm executable makes partial signatures off chain. The contract checks and combines shares on chain, records the signed artifact and verifies. It holds no secret. |

The fourth answer authorizes the public seed, one signed-off commit
and the Sponsor button. It gives no approval for a deployment, payment,
service or registry entry. The [S1 questions](#12-s1-questions) leave
these three design decisions in force.

## 2. Total programs and the host

### R1. No run-time error

Check each reachable branch before writing a target. Require exhaustive
cases, a bound for each loop and a termination argument for recursion.
Prove each arithmetic result fits, each divisor is nonzero and each index
is in range. Retain the evidence through lowering. A checked operation
can also return a typed result for each input. Reject a possible trap,
reuse of a one-time key or an unproved resource bound at its source.

Check bytes at the entry boundary before using a length or a tag.
Return a typed refusal for a bad request. A rejected contract request
must preserve the old state and emit no success event. Count a revert
or exhaustion of gas as a run-time error. Bound memory, work and gas,
including decoding, worst-case storage writes, proof checks and refusal
paths. Put the limit for each entry in the interface. Reject a build
that exceeds the selected target limits.

Use the [host conditions](../SPEC.md#8-host-and-target). In particular,
a caller can supply too little gas. No program can force the caller to
meet the bound. Distinguish insufficient resources or an interrupted
host from a completed call. Never count either as a typed success.
Check that valid calls at the stated bound finish on each target.

### R2. TinyCC host

Use C99 and TinyCC to build `build/langc`. Keep the evaluator as a
reference for both targets. Check the C code with Clang as a second
check. The [kit guide](host/README.md) describes the starting code.
See [the measured limits](../probe/CAPABILITY.md).

## 3. R3. Kernel and type formers

Use a univalent cubical kernel with Glue, computational paths and
local truncation. The [kernel rules](KERNEL.md) adapt
[purview-lang, sections 2.2 to 2.4](https://github.com/MavenRain/purview-lang/blob/a3988180d451502c5bbe33b0b31c6570b6569b86/docs/PLAN.md#22-twisted-interval).
S2 gives [computation rules and proofs](COMPUTATION.md) for the
admitted sets. See [finite admission](ADMISSION.md) and the
[observation proof](HISTORY.md).

### The computational interval

Use a twisted interval with two independent generators per name.
Build only the [dual pairs](KERNEL.md#dimensions-and-faces).
Write `&` for meet and `|` for join on each coordinate.

```text
zero                    = (0,1)
one                     = (1,0)
rev (p,n)               = (n,p)
meet (p,n) (q,m)        = (p & q, n | m)
join (p,n) (q,m)        = (p | q, n & m)
```

Substitute the two coordinates together. Check that reversal swaps
the endpoints, reverses meet and join and cancels after two uses.
The two generators are independent. In particular, do not reduce
`meet i (rev i)` to zero for a variable `i`. Specify admissible
dimensions and faces. Check restriction, substitution, composition,
transport, path reduction and Glue. The swap equations alone leave
these obligations open.

### Two directions of observation

Map histories to a finite monoid `M` by a homomorphism. Use
`Tw M = M x M^op` with product `(a,b)(c,d) = (ac,db)`. The pair
`(a,b)` acts on a summary `m` by `a m b`. Swapping the factors
reverses the product. For each chosen observation `o`, identify
`m` and `n` only when `o(a m b) = o(a n b)` for all contexts
`a,b`. The two identity contexts recover the direct observation.
Extending either context preserves this relation.

For one request, compare the constructor fold over shares in arrival
order with an observer that reads the history backwards. The observer
must reverse composition too. Prove equality on the finite quotient.
For the three reviewers, compare histories containing only A and only
B. Each has count one. Append A and only the second history can reach
two distinct signers. Keep the signer set and the refusal state where
the count loses information. Prove the same law for all bounds. A
small example cannot supply that proof.

### Admission rule

Admit only first-class finite observational quotients of cell monads
and their duals. Start with a free monad on a cell signature and a
cofree comonad on a cocell signature. Pass the signature, observer,
finite presentation and proofs together. Demand productive observations
on the dual and a finite bound for every executable observation.

For each quotient, prove that the relation is an equivalence, that the
operations respect it, that observations factor through it and that the
reachable image is finite. A finite alphabet alone permits unbounded
histories. Check constructors for representatives, paths for related
terms and local set truncation for parallel paths. Require eliminators
to respect all three. Apply propositional truncation only to the local
witnesses that need it. Keep univalence elsewhere.

The [kit inventory](../formers/FORMERS.md) and its
[Wasm table](../formers/tcc-wasm.md) cover more than the design admits.
Use the [admission table](../formers/tcc-wasm.md#signet-lang-admission)
for F1 to F15. Separate kernel rules from
user constructors. Give a cell or cocell presentation and the finite
quotient evidence for each retained user former. Derive it from an
admitted former or refuse it if no such evidence exists.

| Kit rows | Required evidence |
|---|---|
| F1 to F4 | Give the product, sum, option and list observations. Bound lists or exhibit a finite image. |
| F5 to F8 | Check the monad, fold, unfold and filter against the quotient. Require productivity and a work bound. |
| F9 to F11 | State the finite observations of functions and dependent pairs. Prove that substitution respects them. |
| F12 to F15 | Account for paths, transport, universes and indexed families. Keep kernel machinery separate from the public former list. |

## 4. R4. Minimum base

Start with bounded naturals, one prime field, one hash, a digest,
Merkle paths and a hiding commitment. Derive the rest where possible.
Use no lattice, pairing or elliptic curve in the signature scheme.
Give each operation a use in the protocol or the proof. Specify byte
order, lengths, domain tags, canonical field encodings and limits
before setting vectors. Separate key leaves, tree nodes, messages,
commitments and proof transcripts by domain.

Start with Goldilocks, p = 18446744069414584321 (Q2). Test the full
product across the 64-bit boundary. Compare Keccak-256, Rescue Prime
Optimized and Poseidon2 (Q3). The [first comparison](../probe/RESULTS.md#hash-comparison)
counts nonlinear work in an algebraic intermediate representation
(AIR) model. Keep each candidate provisional. Require complete cost
and security evidence before selection. No second hash is approved.

S4 uses [one provisional suite](BASE.md) for checked examples.
Compare the [measurements](BASE.md#candidate-comparison) with S1.
Keep the original editor profile separate. Use [the S4 gate](VALIDATION.md#s4-gate)
to repeat the vector, admission, refusal and editor checks.

## 5. R5. Blind threshold signature

S5 checks [witness equations and state changes](RELATIONS.md)
with public data. The following requirements also cover later
targets and proofs. See the [security obligations](SECURITY.md).

Fix a signer set of size `n` and a threshold `1 <= t <= n`. Bind its
Merkle root, policy, version and request context to the statement.
For the release example, a signed artifact record carries a commitment.
The message and opening must stay private during issuance.

1. The holder commits to a canonical message with fresh randomness.
   The holder keeps the opening. Reviewers see the request context and
   commitment. They can approve that request without seeing the message.
2. Each signer uses Wasm off chain. Start with a stateless proof of key
   knowledge (Q4). Bind it to the commitment, policy, member and context.
   Check the signer path under the common root. Require fresh randomness
   and evidence for repeated use. Keep secrets and openings off chain.
3. Check lengths, membership, signer identity and each partial before
   counting it. Combine shares from at least `t` distinct members of
   the same set on one request. Reject duplicates, mixed roots, stale
   contexts and a changed commitment. Agree on a canonical signer order.
4. The contract checks and combines shares. Record the root, threshold,
   signer bitmap and artifact commitment in storage and in an event.
   Bind the record to its request and prevent a second completion.
   Wasm must also be able to combine and verify offline.
5. The holder produces the final signature, a zero-knowledge STARK
   with FRI. Prove knowledge of an opening to the message being
   verified and a valid threshold signature on that same commitment.
   Check the policy and message binding on both targets.

For comparison, check an affine one-time leaf. A program can consume
the leaf at most once. Reserve it durably before a partial can
leave the signer. Account for crashes, concurrent processes,
restored copies and retries. A type rule for one process cannot exclude
reuse from a restored store. Keep spent or uncertain leaves unavailable
after an abort. Never put this state in the portable codebase.

Use the [total state machine](PROTOCOL.md#total-transitions) for
issue, collect, combine, present, expire, abort, read and verify.
Give every input in every state a result. Test
`A,B`, `A,A`, a missing share, a late share and a repeat after success.
Keep refusal of a contract write separate from a signer's local key use.

Use the [public views and security goals](PROTOCOL.md#key-use-and-public-view).
Publishing a commitment, time or bitmap can link two transcripts.
Test which inputs the final verifier must see. In particular, revealing
the issuance commitment again can link a presentation to the record.
Prove the required privacy for the selected public inputs or revise
the protocol. The S1 state model proves no cryptographic property.

## 6. R6. Targets

Use a common checked program and entry convention. Both targets must
produce signatures, sign artifacts and verify them. Compare the same
vectors against the evaluator. Include boundaries, refusal tags and
unchanged state on refusal.

| Target | Artifact and checks |
|---|---|
| T1 Wasm | Build one `NAME.mjs` with embedded Wasm for Node and Deno. Keep the [WASI comparison](../probe/RESULTS.md#executable-and-field). Check lengths, host results, memory and exit values. Sign and prove off chain. |
| T2 EVM | Emit creation code, runtime code, ABI, storage layout and per-entry gas bounds. Produce signatures by checking and combining partials. Test the actual bytecode in a local EVM. Check logs, replies, state, code size and gas. |

Plan for Telcoin and Ethereum, with Adiri and Sepolia as their
respective test networks. Select the chain explicitly. Start with
local fixtures for chain IDs, fees, balances, receipts and failures.
Keep any transaction signing by the network wallet outside the
language's signature scheme.

### Deployment

The [S13 planner](DEPLOYMENT.md) checks public synthetic Adiri and
Sepolia fixtures before Telcoin and Ethereum. It has no live mode.
The [offline gate](VALIDATION.md#s13-gate) leaves each real receipt
open. Under Q14 request approval separately for every live action,
including each lookup, submission and retry. Specify the action,
target, limits and effect. Wait for that answer.

1. Run a dry run first. Show the target, code identity, initial state,
   public account, fee limit and shortfall. Check the configured chain
   ID, nonce, gas and balance. A dry run must never sign or broadcast.
2. Use test networks first. Obtain separate user approval for each
   faucet request, funding action and live deployment. Recheck the
   chain and cost before submission. Keep private values out of logs.
3. Submit once. Record the transaction hash. Check the receipt, address,
   runtime code and initial state. If the outcome is unknown, reconcile
   by hash before any retry. Bound all waits. Do no live work before
   separately approved S13 deployments.

## 7. R7. Proof of each execution

Require a transparent, hash-based zero-knowledge proof for each run
of a Wasm entry and each contract entry call. Include typed refusals.
A proof of key knowledge alone says nothing about the rest of a call.
Use one proof system with different statement tags. Build the prover
and reference verifier in C99 with TinyCC. Plan a separate EVM
verifier for the same proof format.

- Bind the version, program hash, target, entry, limits, public inputs
  or commitments, reply and state before and after the call. For a
  contract, include the chain and instance. Bind the exact writes and
  event. Check equal roots and no success event on refusal.
- Define trace columns, constraints, padding and boundary conditions
  in the AIR. Cover control flow, byte decoding, range checks, memory
  and the final result. Check constraints independently. Show that each
  target implements the transition that the proof covers.
- Commit to a masked trace. Specify the source of randomness, transcript
  domains, FRI low-degree test and all openings. Justify masking and
  soundness for the quantum model, field, hash, query count and total
  error budget. Keep private witness data out of public inputs.
- Prove the proposed transition off chain. Check the current state and
  the proof on chain before a write. Prove the actual call off chain,
  including reads, refusals and the executed proof check. End at the
  separately validated [reference verifier](PROTOCOL.md#statements-and-verification).
- Change a public input, trace row, opening, root or proof byte in turn.
  Check rejection and preservation of state. Measure proof size, time,
  memory, bytecode size and gas. Record any unmet limit.

## 8. R8. Codebase database

Store checked **signet-lang** definitions only (Q1). Use one portable
SQLite file built and tested with TinyCC (Q9). Require a closed copy
to work alone, including after recovery. The [database probe](../probe/RESULTS.md#database)
leaves libSQL and Turso untested. Keep [editor transactions](DATABASE.md)
separate from contract calls.

| Data | Invariant |
|---|---|
| Definitions | Each hash has one immutable, typed and resolved syntax tree. Store syntactic resolved types, profile-normalized TYPE bytes and all inferred types. Index signatures by normalized TYPE. |
| References | Store edges in both directions, including type references and body-inspection edges for conversion, type normalization, totality, range/carry, erasure, lowering and resource bounds. |
| Names | Map each namespace and name to a hash. A rename changes only this map. Its work is constant in the number of callers. |
| Evidence | Bind verdicts to definitions, obligations and checker version. Keep the before and after hashes of a committed edit. |

Use text for input and display. Parse and check the input once. Replace
each reference with the hash of its definition. Hash a versioned
canonical tree with resolved types, independent of names, spacing and
locations. Use de Bruijn indices and reject cycles.
Keep old definitions readable by hash.

1. Add a new definition and repoint its name in one atomic transaction.
   Compute the affected graph in dependency order.
2. For definitionally equal types (matching profile-normalized TYPE
   bytes under the same checker version and profile), rehash dependents
   without repeating their structural type checks. Rerun affected tests,
   contracts and proofs, and replay all affected conversion,
   type-normalization, totality, range/carry, erasure, lowering and
   resource-bound obligations that inspected a changed body. A function
   can keep its type while a proof, range bound or resource bound
   depending on its value becomes false.
3. If a type changes, even by inference, block the commit until every
   affected dependent has been updated and checked. Roll back on any
   failure. Concurrent readers must see only the old or new checked state.
4. Name the exact definition, contract or constraint at fault. Give
   details on demand. Support queries for callers, types, transitive
   dependents and definitions with a matching signature.

Test a rename with many callers, both kinds of update, a failed proof,
a stale checker verdict, a lock timeout, an interrupted edit and a
single-file copy. Compare the stored graph and visible names before
and after each failure.

## 9. R9. Tools for agents

| Work | Acceptance check |
|---|---|
| Canonical text | `langc fmt` prints one [canonical form](CHECK-JSON.md#formatter) per operation. Check idempotence, silent `--check`, preservation of checked trees, evaluator results, editor identity and target bytes. |
| Diagnostics | `langc check --json` reports [versioned counts](CHECK-JSON.md#json-line-format), entries, a code, location and fix hint. Check partial progress, text parity, escaping and output bytes across compilers. |
| Guides | Maintain [AGENTS.md](../AGENTS.md) and the [use table](../README.md#when-to-use-signet-lang). Check the [Skill](../SKILL.md) frontmatter and replay its four graded examples, including refusal and repair. |
| Local tools | Build [`langc mcp`](MCP.md) with TinyCC. Compare complete inline `check` results with the command line. Test session order, bounds, escaping, recovery, EOF and kit isolation. |
| Cost | Reproduce the [three-language comparison](TOKENS.md). Fix inputs and expected outputs. Record the offline tokenizer, versions, commands, exact texts, counts, retries and guarantees. |

S12 keeps [local drafts](../drafts/README.md) separate from the stdio
checker. The MCP registry example describes stdio. A proposed OpenAPI
operation and an x402 exchange illustrate checking signer order. The
HTTP 402 example proposes USD 0.05 per completed check, within the
USD 0.01 to 0.20 range. Compare the full result with local output,
including progress on refusal. Measure successful checks, failures,
traffic, cost and payments before expanding a campaign. These
observations are unknown.

Keep `FUNDING.yml`, `funding.json`, `llms.txt` and
`.well-known/ai-donate.json` inactive under `drafts/funding/`.
The human channels are GitHub Sponsors, Open Collective and Patreon.
The AgentFund proposal specifies a signer history matrix, an
acceptance test and escrow terms. Each new publication, listing,
live endpoint, campaign, payment or release needs separate user approval.

## 10. Checks for each slice

Start with a law or expected refusal. Record the expected failure,
implement the change and rerun the check. Keep all assertions. Put
related observations with the same inputs and assumptions in one
outer `Path` over a compound type. Keep independent laws separate.
Write new tests in the language of the code under test. Use errand-lang
for optional local scripts. For errand-lang scripts, run errand-lang's
`langc check --json` from PATH (matching [probe/RESULTS.md](../probe/RESULTS.md),
distinct from signet-lang's local `build/langc`) before and after the change.

Run the full gate. Record versions, limits, accepted cases, expected
refusals, target comparisons and open failures. Update status and
validation. Preserve the design byte for byte. Keep later work staged
until the user requests a commit. Sign off each approved commit.

## 11. Slices

| Slice | Deliverable | Evidence to retain |
|---|---|---|
| S0 | TinyCC Wasm seed and plan | Byte comparison, sample gate and public file review. |
| S1 | Decisions, specification and local probes | [Q1 to Q14](#12-s1-questions), [host limits](../probe/CAPABILITY.md), [former table](../formers/tcc-wasm.md#signet-lang-admission) and [open items](../SPEC.md#9-open-items). |
| S2 | Cubical kernel, twisted interval, finite quotients and safety checker | [Reduction and observation laws](KERNEL.md), [rejected traps and formers](VALIDATION.md#s2-gate) and [source bounds](SAFETY.md). |
| S3 | Portable codebase database | [Local checks](VALIDATION.md#s3-gate) of identity, query, update, rollback, recovery and transfer. A second system remains open. |
| S4 | Field, hash, digest, Merkle paths and commitment | [Vectors](../test/s4/vectors.txt), [refusals](../test/s4/refuse/expect.txt) and [bounds](BASE.md). O4 remains open. |
| S5 | Keys, partial signatures, blind request, combine and verify | [Path laws](../test/s5/threshold.lang), [full batch](../test/s5/full.lang), [refusals](../test/s5/refuse/expect.txt) and [gate](VALIDATION.md#s5-gate). O5 remains open. |
| S6 | T1 executable | [Target T1](T1.md), [manifest laws](../test/s6/accept.txt), [refusals](../test/s6/refuse/expect.txt), Node/Deno/WASI/evaluator differential replay, `t1-verify` and [S6 gate](VALIDATION.md#s6-gate). O2 (T2) and O6 remain open. |
| S7 | T2 contract in a local EVM | [Target T2](T2.md), [S7 laws](../test/s7/accept.txt), [refusals](../test/s7/refuse/expect.txt), static bytecode audit, local Geth `evm` Cancun execution, T1/C99/`H_ACTUAL` parity, 16-of-16 gas bounds and [S7 gate](VALIDATION.md#s7-gate). O4, O5 and O6 remain open. |
| S8 | Execution and signature proofs | [Bounded off-chain prototype](PROOFS.md), masks, FRI and negative cases. Complete the target traces and security analysis before release. |
| S9 | On-chain verifier in a local EVM | [Target T2 S9-v2](T2.md#s9-v2-on-chain-starkfri-verifier), [S9-v2 profile and single-hash blocker](PROOFS.md#cancun-feasibility-and-single-hash-blocker), [S9 laws](../test/s9/accept.txt), [refusals](../test/s9/refuse/expect.txt), 16-of-16 Cancun EVM differential parity and [S9 gate](VALIDATION.md#s9-gate). O4, O5 and O6 remain open. |
| S10 | Formatter and JSON checks | [Round trips and differential gate](VALIDATION.md#s10-gate), [laws](../test/s10/observations.lang) and [partial progress cases](../test/s10/refuse/expect.txt). |
| S11 | Skill, MCP server and token comparison | [Replay](VALIDATION.md#s11-gate) the examples, tool results and measurements. |
| S12 | Discovery and funding drafts | [Validate offline](VALIDATION.md#s12-gate) with example requests, replies and local checker comparisons. |
| S13 | Deploy tools, test networks first | [Dry runs and failure fixtures](DEPLOYMENT.md) are offline. Obtain and verify a real receipt for each separately approved deployment. |
| S14 | Close the plan | [Replay the offline gates](VALIDATION.md#s14-gate) from clean exports of one verified tree. [List the remaining limits](STATUS.md#s14-review), including each separate live gate. |

S5 defines the signature laws before the proof system exists. Use
fixtures for unfinished proof interfaces through S7. Mark them as
such. Require real proofs in S8 and S9 before any live use.

## 12. S1 questions

The decisions below apply from 2026-12-13 Pacific. They set the work
to test. See [open items](../SPEC.md#9-open-items) for the evidence
still required.

| ID | Decision | Consequence |
|---|---|---|
| Q1 | Store signet-lang definitions only. | No TypeScript front end. |
| Q2 | Start with Goldilocks, 18446744069414584321. | Check wide products, extensions and verifier cost. |
| Q3 | Compare Keccak-256, a Goldilocks-friendly algebraic hash and Poseidon2. | S1 uses Rescue Prime Optimized for the separate algebraic candidate. All three need cost and security evidence. |
| Q4 | Test stateless knowledge proofs first. | Justify repeated key use and fresh coins. Keep durable one-time leaves as a comparison. |
| Q5 | Store and emit root, threshold, signer bitmap and artifact commitment. | Anyone can inspect signers and repeated commitments. |
| Q6 | Commit, collect, combine and present privately. | Define every refusal and party view. Retry only while open. After expiry or abort use fresh context. |
| Q7 | Treat reverts and gas exhaustion as errors. | Require typed refusals and per-entry bounds under explicit host conditions. Reject unproved builds. |
| Q8 | Embed Wasm in one NAME.mjs for Node and Deno. | Require a JavaScript runtime. Compare WASI. |
| Q9 | Use SQLite built with TinyCC. | Transfer one closed file. Leave libSQL and Turso compatibility open. |
| Q10 | Audit every kit row under R3. | Keep only proved presentations or derivations. |
| Q11 | Use independent paired coordinates, reversal, opposite product and two-sided observations. | Prove substitution, faces, composition and both history readings in S2. |
| Q12 | Check proposed writes on chain first. Prove actual calls, reads and refusals off chain. | Stop at a separately validated verifier. |
| Q13 | Local EVM, then Adiri and Sepolia before Telcoin and Ethereum. | Validate both test configurations first. Ask before each live action. |
| Q14 | Keep endpoints, listings and AgentFund in local drafts. | Each release, campaign and payment needs separate approval. |

## 13. Sources

- [Original request and four answers](../design/DESIGN.md).
- [TinyCC Wasm kit at the seed revision](https://github.com/MavenRain/lang-template/tree/5265a2aad2a258bb0819714ec7e71cebdb663e59/hosts/tcc-wasm).
- [purview-lang seed plan](https://github.com/MavenRain/purview-lang/blob/a3988180d451502c5bbe33b0b31c6570b6569b86/docs/PLAN.md)
  for the interval, monoid and quotient proposals.
- The docket-lang plan informed the transaction, deployment and proof
  checks. Sections 6 to 8 give the proposed rules for signet-lang.
