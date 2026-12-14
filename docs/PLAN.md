# signet-lang plan

A release has three reviewers. Two must sign it. A second copy of
one review must never count as a second signer. Can the reviewers
sign without learning the release contents? Can a contract check the
two approvals without holding a signing key? These questions give us
one example to use from the checker through both targets.

**S0 runs the arithmetic sample only.** See [status](STATUS.md) and
[validation](VALIDATION.md). The [design](../design/DESIGN.md) contains
the original request and the answers of 2026-12-13. It controls the
choice of core types and operations. [SPEC.md](../SPEC.md) is still a
template. Each reading R1 to R9 below is a draft for S1 to confirm.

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

### R1. No run-time error (draft for S1)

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

S1 must state the host conditions for that guarantee. In particular,
a caller can supply too little gas. No program can force the caller to
meet the bound. Distinguish insufficient resources or an interrupted
host from a completed call. Never count either as a typed success.
Check that valid calls at the stated bound finish on each target.

### R2. TinyCC host (draft for S1)

Use C99 and TinyCC to build `build/langc`. Keep the evaluator as a
reference for both targets. Check the C code with Clang as a second
check. The [kit guide](host/README.md) describes the starting code.
S1 must measure the host limits in [the probe](../probe/CAPABILITY.md).

## 3. R3. Kernel and type formers (draft for S1)

Use a univalent cubical kernel with Glue, computational paths and
local truncation. This draft adapts
[purview-lang, sections 2.2 to 2.4](https://github.com/MavenRain/purview-lang/blob/a3988180d451502c5bbe33b0b31c6570b6569b86/docs/PLAN.md#22-twisted-interval).
S1 must justify the computation rules for this kernel.

### The computational interval

Try a twisted interval with two independent Dedekind coordinates.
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
The second coordinate is independent. In particular, do not reduce
`meet i (rev i)` to zero for a variable `i`. Specify admissible
dimensions and faces. Check restriction, substitution, composition,
transport, path reduction and Glue. The swap equations alone leave
these obligations open.

### Two directions of observation

Map histories to a finite monoid `M` by a homomorphism. Try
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
S1 must give a row for **each** F1 to F15. Separate kernel rules from
user constructors. Give a cell or cocell presentation and the finite
quotient evidence for each retained user former. Derive it from an
admitted former or refuse it if no such evidence exists.

| Kit rows | What S1 must check |
|---|---|
| F1 to F4 | Give the product, sum, option and list observations. Bound lists or exhibit a finite image. |
| F5 to F8 | Check the monad, fold, unfold and filter against the quotient. Require productivity and a work bound. |
| F9 to F11 | State the finite observations of functions and dependent pairs. Prove that substitution respects them. |
| F12 to F15 | Account for paths, transport, universes and indexed families. Keep kernel machinery separate from the public former list. |

## 4. R4. Minimum base (draft for S1)

Start with bounded naturals, one prime field, one hash, a digest,
Merkle paths and a hiding commitment. Derive the rest where possible.
Use no lattice, pairing or elliptic curve in the signature scheme.
Give each operation a use in the protocol or the proof. Specify byte
order, lengths, domain tags, canonical field encodings and limits
before setting vectors. Separate key leaves, tree nodes, messages,
commitments and proof transcripts by domain.

Probe the prime `2013265921` first. The product of two canonical
residues is below `2^62`. Measure reduction, extensions needed for
the proof, trace size and verifier gas. Start with Keccak-256 for
chain checks. Measure its cost in the algebraic intermediate
representation (AIR). Consider a second, algebraic hash only if the
probe shows a need and S1 approves an exception to the one-hash base.
The field size and hash name alone establish no security level.

## 5. R5. Blind threshold signature (draft for S1)

Fix a signer set of size `n` and a threshold `1 <= t <= n`. Bind its
Merkle root, policy, version and request context to the statement.
For the release example, a signed artifact record carries a commitment.
The message and opening must stay private during issuance.

1. The holder commits to a canonical message with fresh randomness.
   The holder keeps the opening. Reviewers see the request context and
   commitment. They can approve that request without seeing the message.
2. Each signer uses Wasm off chain. Try a one-time hash key under the
   signer's Merkle key. Bind the partial signature or proof of key
   knowledge to this commitment and context. Check the signer path
   under the common root. Never send private keys or openings on chain.
3. Check lengths, membership, signer identity and each partial before
   counting it. Combine shares from at least `t` distinct members of
   the same set on one request. Reject duplicates, mixed roots, stale
   contexts and a changed commitment. Agree on a canonical signer order.
4. The contract verifies the combination. Record the root, threshold,
   signer bitmap and artifact commitment in storage and in an event.
   Bind the record to its request and prevent a second completion.
   Wasm must also be able to combine and verify offline.
5. The holder produces the final signature, a zero-knowledge STARK
   with FRI. Prove knowledge of an opening to the message being
   verified and a valid threshold signature on that same commitment.
   Check the policy and message binding on both targets.

Use an affine capability for each one-time leaf. Check that a program
can consume it at most once. Reserve it durably before a partial can
leave the signer. S1 must also address crashes, concurrent processes,
restored copies and retries. A type rule for one process cannot exclude
reuse from a restored store. Keep spent or uncertain leaves unavailable
after an abort. Never put this state in the portable codebase.

Define a total state machine for issue, collect, combine, present,
expire and abort. Give every input in every state a result. Test
`A,B`, `A,A`, a missing share, a late share and a repeat after success.
Keep refusal of a contract write separate from a signer's local key use.

S1 must specify blindness, resistance to forgery and the observer's
view. Publishing a commitment, time or bitmap can link two transcripts.
Test which inputs the final verifier must see. In particular, revealing
the issuance commitment again can link a presentation to the record.
Prove the required privacy for the selected public inputs or revise
the protocol. None of these properties has a proof at S0.

## 6. R6. Targets (draft for S1)

Use a common checked program and entry convention. Both targets must
produce signatures, sign artifacts and verify them. Compare the same
vectors against the evaluator. Include boundaries, refusal tags and
unchanged state on refusal.

| Target | Artifact and checks |
|---|---|
| T1 Wasm | Try one `NAME.mjs` that contains its Wasm for Node and Deno. Compare with WASI. Check all input lengths, host results, memory limits and exit values. Support private partial signing and final proofs off chain. |
| T2 EVM | Emit creation code, runtime code, ABI, storage layout and per-entry gas bounds. Produce signatures by checking and combining partials. Test the actual bytecode in a local EVM. Check logs, replies, state, code size and gas. |

Plan for Telcoin and Ethereum, with Adiri and Sepolia as their
respective test networks. Select the chain explicitly. Start with
local fixtures for chain IDs, fees, balances, receipts and failures.
Keep any transaction signing by the network wallet outside the
language's signature scheme.

### Deployment

1. Run a dry run first. Show the target, code identity, initial state,
   public account, fee limit and shortfall. Check the configured chain
   ID, nonce, gas and balance. A dry run must never sign or broadcast.
2. Use test networks first. Obtain separate user approval for each
   faucet request, funding action and live deployment. Recheck the
   chain and cost before submission. Keep private values out of logs.
3. Submit once. Record the transaction hash. Check the receipt, address,
   runtime code and initial state. If the outcome is unknown, reconcile
   by hash before any retry. Bound all waits. Do no live work in S1.

## 7. R7. Proof of each execution (draft for S1)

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
- Try proving the proposed transition off chain and checking it before
  a contract write. Bind the proof to current state. Define evidence
  for read-only calls and refusals too. Specify where verification ends
  so that checking a proof does not require an infinite series of proofs.
  S1 must fix this boundary and the link to the actual call.
- Change a public input, trace row, opening, root or proof byte in turn.
  Check rejection and preservation of state. Measure proof size, time,
  memory, bytecode size and gas. Record any unmet limit.

## 8. R8. Codebase database (draft for S1)

Read "TypeScript definitions" as checked **signet-lang** definitions,
as in docket-lang and parley-lang. Confirm this reading in S1. Use one
portable SQLite file. Probe a TinyCC build of SQLite and file exchange
with libSQL and Turso. Require a copy of the closed file to work alone,
also after recovery from a failed update. Keep editor transactions
separate from contract calls.

| Data | Invariant |
|---|---|
| Definitions | Each hash has one immutable, typed and resolved syntax tree. Store all inferred types. Index signatures by type. |
| References | Store edges in both directions, including type references. Record which bodies conversion used. |
| Names | Map each namespace and name to a hash. A rename changes only this map. Its work is constant in the number of callers. |
| Evidence | Bind verdicts to definitions, obligations and checker version. Keep the before and after hashes of a committed edit. |

Use text for input and display. Parse and check the input once. Replace
each reference with the hash of its definition. Hash a versioned
canonical tree with resolved types, independent of names, spacing and
locations. Fix binder encoding and the treatment of cycles before S3.
Keep old definitions readable by hash.

1. Add a new definition and repoint its name in one atomic transaction.
   Compute the affected graph in dependency order.
2. For the same resolved type, rehash dependents without repeating their
   type checks. Rerun affected tests, contracts and proofs. Replay
   conversion obligations that used a changed body. A function can
   keep its type while a proof about its value becomes false.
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

## 9. R9. Tools for agents (draft for S1)

| Work | Acceptance check |
|---|---|
| Canonical text | Give each operation one form. `langc fmt` must preserve the checked tree and give the same text on a second run. |
| Diagnostics | `langc check --json` reports a stable code, location, fix hint and counts for parsed, typed and discharged laws. Test partial progress on a refusal. |
| Guides | Maintain [AGENTS.md](../AGENTS.md) and the [use table](../README.md#when-to-use-signet-lang). Add an Agent Skill in `SKILL.md` with name and description in frontmatter and three to five graded examples. |
| Local tools | Build `langc mcp` with TinyCC. Start with a local check or proof verification tool. Compare its result with the command line. |
| Cost | Compare equal tasks, inputs and expected outputs in signet-lang, Python and Rust. Record tokenizer, versions, commands, token counts and retries. |

Draft a public MCP registry entry, OpenAPI description and x402
endpoint for one useful check. Put the price in the HTTP 402 reply.
Start at USD 0.01 to 0.20 per use. Describe the work and the result
a caller can verify. Measure successful checks, failures, traffic,
cost and payments before expanding a campaign.

Draft `FUNDING.yml`, `funding.json`, `llms.txt` and
`.well-known/ai-donate.json` where applicable. Start with human
channels such as GitHub Sponsors, Open Collective and Patreon.
Describe an AgentFund milestone with a deliverable, acceptance test
and escrow terms. Keep drafts local. Each new publication, listing,
live endpoint, campaign or payment needs separate user approval.

## 10. Checks for each slice

Start with a law or expected refusal. Record the expected failure,
implement the change and rerun the check. Keep all assertions. Put
related observations with the same inputs and assumptions in one
outer `Path` over a compound type. Keep independent laws separate.
Write new tests in the language of the code under test. Use errand-lang
for new scripts. For errand-lang and payoff-lang, run that language's
`build/langc check --json` before and after the change.

Run the full gate. Record versions, limits, accepted cases, expected
refusals, target comparisons and open failures. Update status and
validation. Preserve the design byte for byte. Keep later work staged
until the user requests a commit. Sign off each approved commit.

## 11. Slices

| Slice | Deliverable | Evidence to retain |
|---|---|---|
| S0 | TinyCC Wasm seed and plan | Byte comparison, sample gate and public file review. |
| S1 | One decision round, specification and probes | Answers to Q1 to Q14, measured limits, former table and open issues. |
| S2 | Cubical kernel, twisted interval, finite quotients and safety checker | Reduction and observation laws, rejected traps and rejected formers. |
| S3 | Portable codebase database | Identity, query, update, rollback and recovery checks. |
| S4 | Field, hash, digest, Merkle paths and commitment | Vectors, invalid encodings and boundary cases. |
| S5 | Keys, partial signatures, blind request, combine and verify | Path laws for distinct signers, key use, binding, abort and retry. |
| S6 | T1 executable | Compare Wasm and evaluator results with the same inputs. |
| S7 | T2 contract in a local EVM | Check creation, ABI, storage, events, replies and gas on success and refusal. |
| S8 | Execution and signature proofs | AIR, masks, prover, verifier and invalid proof cases. |
| S9 | On-chain verifier in a local EVM | Compare with the C99 verifier. Check state binding, size and gas. |
| S10 | Formatter and JSON checks | Round trips, fix hints and progress counts. |
| S11 | Skill, MCP server and token comparison | Reproduce the examples, tool results and measurements. |
| S12 | Discovery and funding drafts | Validate offline with example requests and replies. |
| S13 | Deploy tools, test networks first | Dry runs, failure fixtures and a receipt for each separately approved deployment. |
| S14 | Close the plan | Replay all gates from a clean checkout and list remaining limits. |

S5 defines the signature laws before the proof system exists. Use
fixtures for unfinished proof interfaces through S7. Mark them as
such. Require real proofs in S8 and S9 before any live use.

## 12. S1 questions

All defaults below are proposals. Ask once for the decisions, record
the answers and test the assumptions before closing the specification.

| ID | Question | Recommended default |
|---|---|---|
| Q1 | Which definitions go into the database? | Store signet-lang definitions only. Confirm the reading of "TypeScript". |
| Q2 | Which prime field should we try? | Start with 2013265921. Measure bounded Wasm arithmetic, proof parameters and EVM gas before fixing it. |
| Q3 | Which hash should the targets use? | Use Keccak-256. Consider an algebraic hash inside the AIR only after a cost probe and a decision. |
| Q4 | How should a signer make a partial? | Use one-time leaves under a Merkle key with affine use and durable consumption. Compare with a stateless proof of key knowledge. |
| Q5 | What should the contract record? | Store the signer-set root, threshold, signer bitmap and artifact commitment. Emit the same record in an event. |
| Q6 | Which blind rounds and abort rules apply? | Commit, collect, combine and present. Model every timeout, duplicate, retry and abort as a total transition. Specify what each party learns. |
| Q7 | What is the EVM safety boundary? | Count reverts and out-of-gas as errors. Require typed refusals and a proved gas bound for each entry under explicit host conditions. |
| Q8 | Which executable should T1 produce? | Try a single `NAME.mjs` with embedded Wasm for Node and Deno. Compare WASI. |
| Q9 | Which database engine should we build? | Probe SQLite with TinyCC. Check recovery and portability of the single closed file. |
| Q10 | Which kit formers can stay? | Audit F1 to F15 one by one. Expose only the admissible finite quotients or derived forms with evidence. |
| Q11 | What do the two twists mean? | Try paired coordinates with reversal and the two-sided monoid action in section 3. Test the face rules and both readings of one history. |
| Q12 | What does each proof cover and where is it checked? | Cover each entry and call, including refusals. Check proposed state changes on chain before writing. Define the verifier boundary. |
| Q13 | Which chains and funding steps come first? | Local EVM, then Adiri and Sepolia before Telcoin and Ethereum. Ask separately for each funding step and live deployment. |
| Q14 | What may go live for agents? | Prepare drafts only for paid endpoints, registries and AgentFund. Ask before each release or payment. |

## 13. Sources

- [Original request and four answers](../design/DESIGN.md).
- [TinyCC Wasm kit at the seed revision](https://github.com/MavenRain/lang-template/tree/5265a2aad2a258bb0819714ec7e71cebdb663e59/hosts/tcc-wasm).
- [purview-lang seed plan](https://github.com/MavenRain/purview-lang/blob/a3988180d451502c5bbe33b0b31c6570b6569b86/docs/PLAN.md)
  for the interval, monoid and quotient proposals.
- The docket-lang plan informed the transaction, deployment and proof
  checks. Sections 6 to 8 give the proposed rules for signet-lang.
