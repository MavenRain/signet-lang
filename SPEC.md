# signet-lang specification

S14 (offline replay and remaining limits), 2026-12-17 Pacific.
This specification sets acceptance conditions.
The [status](docs/STATUS.md) lists the features that work today.

## 1. Purpose

A program describes who can approve an artifact, how a holder can hide
it during approval and how to verify the result. The TinyCC host must
check all reachable operations and their resource bounds. From one
checked program it must write a Wasm executable and an EVM contract.
Off-chain signers hold the secrets. Both targets check and combine
shares. The contract produces the public threshold certificate. The
holder proves a private opening and threshold authorization. Prove
each target execution separately, including reads and typed refusals.

Use only core types and operations required by the [design](design/DESIGN.md).
In sections 5 and 6, D followed by a number means a line of that file.
D16 requires total execution, D18 fixes TinyCC, D20 limits constructors,
D22 specifies the minimum signature base, D24 specifies both targets,
D26 requires proofs, D57 fixes the hash-only assumption and D58 fixes
the contract role. No pairing, elliptic curve or lattice assumption is
part of the signature scheme.

## 2. Programs

Supply a sequence of definitions in dependency order.

```text
def NAME : TYPE := TERM
```

The seed needs one file and an explicit top-level type. There is no
mandatory first definition. Bind suite, policy, target, entry and size
limits in a checked manifest before producing a target. Do not take
an unchecked bound from a guest. S3 accepts text as input and stores
[resolved signet-lang definitions](docs/DATABASE.md). A program may
use earlier definitions, allowed core names and admitted presentations.

Refuse guest `family`, `axiom`, `def rec`, self or forward reference,
duplicate names and any redefinition of a core, prelude or reserved
name. The seed reserves Bool and Text. Refuse direct target fragments,
unknown names, ill-typed terms, unsolved obligations and unsupported
run-time values. Only the compiler writes targets. The kit calls its
four source refusal rules R1 to R4. The [project requirements](docs/PLAN.md)
use a separate numbering R1 to R9.

Check every case and binder before erasure. Reject an incomplete case,
unbounded recursion or an application without a safe result on every
admitted input. Keep the diagnostic at the source of the missing
evidence. A legal input must give a typed answer on the selected host.

### Canonical text and diagnostics

Follow the [S10 interface](docs/CHECK-JSON.md). `langc fmt FILE` writes
one canonical representation of the parsed program without comments.
Reparsing must preserve its declaration tree and checked meaning.
Reformatting gives identical bytes. Preserve editor identities in
each profile and all build outputs across formatting. `fmt --check`
compares without editing, exits 0 silently on equality and reports
`FMT_DIFF` with exit 1 on a difference. Refuse malformed syntax before
printing. Neither mode grants admission.

`langc check --json FILE` reports one `signet-check-v1` object with the
text checker's exit status and first refusal code. Give full names,
positions, a repair hint and exact counts by phase. Report entry
evidence only on success. Usage and file errors exit 2.

### Local tools

Use the [Skill](SKILL.md) to replay graded examples, repair a refusal
without changing the law and check the selected target separately.
The TinyCC build of `langc mcp` implements the [stdio contract](docs/MCP.md)
for MCP 2025-11-25. Accept only inline source for the `check` tool.
Require the same `signet-check-v1` line as the local command with the
same diagnostic label. Preserve refusals and partial progress. Keep
frames, sessions, parser work and output bounded. Grant no file,
process or network operations to callers. Keep the kit adapter separate.

For the [token comparison](docs/TOKENS.md), hold inputs and outputs
fixed across Signet, Python and Rust. Reproduce counts and rejected
attempts offline. Report the guarantees of each check.

## 3. Type formers

Use [the F1 to F15 table](formers/tcc-wasm.md#signet-lang-admission)
and [S2 evidence rules](docs/KERNEL.md). Package the cell monad or
cocell comonad, finite observation, representatives and proofs together.
Only first-class finite observational quotients and checked derivations
can supply user constructors. Do not expose a kernel rule as a free
constructor. Select the paired interval and the two-sided observation
of Q11. Keep Glue, computational paths, univalence and local truncation.

| Kit row | Deviation from the kit | Open item |
|---|---|---|
| F1 to F4 | Require finite inputs and bounded lists. | O1 |
| F5 to F8 | Check each derived operation against its quotient and budget. F6 cannot fold a run-time tree in the seed. | O1, O2 |
| F9 to F11 | Require finite extensional tables or fibers for data. F9 cannot retain a run-time closure in the seed. | O1 |
| F12 to F14 | Use the [diagram computation rules](docs/COMPUTATION.md) for the admitted universe. Keep seed Eq for checked static uses. | O1 |
| F15 | Partial in the kit. Refuse a user family without its own presentation. | O1 |

## 4. Structures

The seed provides Option, Sum E, List, Nat and sample domain
families. It has no checked length grades, finite quotient packages,
bounded counters, labelled cocells or signet-lang signature records.
Use F6 and F7 for recursion. Require the resource proof even for a
structurally finite term.

- Derive pure, map and bind for Option and a sum with finite errors.
  Propagate failure unchanged. For bounded lists require a bound on
  the complete result of bind. A list of at most k entries with at
  most m results per entry needs at most k*m slots. Use a singleton
  for pure, grade 1. Map preserves the input bound. Bind multiplies
  bounds. Check both unit laws and associativity after identifying
  equal grades. Refuse a result above the allowed bound. Never truncate.
- Fold over bounded counters, bounded lists and admitted cell algebras.
  Require a step law and a bound for the accumulated result and work.
- Observe a productive label and stop or emit a value with a successor
  at a smaller depth. Unfold for at most the checked depth. Preserve
  the label laws before projecting to a bounded list.
- Filter an option or bounded list using a total predicate on observed
  classes. Preserve order and the length bound.

## 5. Core types

The names below describe the required interface. They do not declare
new guest syntax. A finite code, product, sum, vector or refinement
below needs section 3 evidence. A vector is a bounded list with a
checked length. Each cap is finite and belongs to the manifest.
Read each record as nested Prod, each choice as Sum or Option, each
sequence as List with length evidence, and each refined pair as Sigma
with checked evidence. Use Flag for Bit. Encode a phase by a disjoint
sum of five unit values. Encode a finite tag or an ID as a bounded
Nat. Use Prod with witnessed field order for a frame. S2 checks the
bounded host formers (`Prod`, `Sum`, `Option`, `BoundedList`, `Sigma`,
`Index`, `Flag`). S4 checks the [bounded base types](docs/BASE.md#checked-terms).
Use `Goldilocks` for F in this profile. Use a separate type for
each digest role. Fix the purpose, eligible count and depth in
each root and path type. The [finite argument](docs/ADMISSION.md#s4-fixed-observations)
applies to this local profile. S5 adds the
[fixed protocol products](docs/ADMISSION.md#s5-protocol-products)
for Policy, Site, Request, Share, Certificate, View, Ledger and Step.
These local forms describe checked test relations. Experimental off-chain
and local on-chain STARK/FRI proof profiles live in [PROOFS.md](docs/PROOFS.md).

| Type or derived view | Definition and purpose | Design |
|---|---|---|
| Count(k), Index(k), Bit, Byte | Nat restricted to 0 through k, Nat less than k, two values, 256 values. Use for sizes, positions, selectors and encoding. Checked bounds are probe-forced. | D16, D20, D22, D57 |
| Vector(A,k), Bytes(k), Artifact | Exactly k elements of A, or at most k bytes for Bytes(k). The artifact is the exact bounded input to sign. | D16, D20, D22, D24 |
| Purpose, Manifest | Finite frame tag and the checked instance, suite, limits, entry and verifier IDs. Use to prevent confusion between relations and targets. | D16, D22, D24, D26, D57 |
| F | Canonical residues in the selected prime field. Start with Goldilocks. Derive any checked extension as a vector over F. | D22, D26, D57 |
| Digest, Root, Commitment | A 32-byte output of the selected hash with a checked domain and encoding. The last two are roles of a digest. | D22, D57, D58 |
| Key witness, Opening | Private bounded key material, or a message digest and private randomness. Use separate domains. | D22, D57, D58 |
| Merkle path(p,k,d) | Tree Purpose p, eligible leaf index Index(k) and Vector(Digest,d) of siblings for k <= 2^d. Covers signer-set trees (k = n, d = ceil(log2 n)), completion checkpoints, state and FRI trees. | D22, D57 |
| Policy, Request | Authorized key root, n, t and authorized issuer policy. Bind them to the version, instance, issuer, ID, expiry, abort authority and commitment. | D22, D24, D57, D58 |
| Share, Bitmap | Request binding, member index, response and proof with membership evidence. One bit per member records distinct approvals. | D16, D57, D58 |
| Certificate, Record, Signature | Ordered threshold evidence over k accepted distinct shares (t <= k <= n), public completion fields and the holder's presentation proof respectively. Keep the private opening off chain. | D22, D24, D57, D58 |
| Record ID, Phase, Authorized request | A bounded identifier scoped by instance and issuer, one of five slot states, and a request with proof of issue or abort authority. | D16, D22, D24, D58 |
| Public context, Public snapshot | Policy, mode, instance, audience, challenge and optional checkpoint. A snapshot gives public slot fields or absence at one state root. | D22, D24, D26, D57, D58 |
| Event, State, Reply(A) | A typed completion log, finite request slots and roots, and a sum of success A with finite refusal codes. A separate refusal is probe-forced. | D16, D24, D26, D58 |
| Statement, Witness, Proof | Versioned public relation, private data for that relation and bounded canonical STARK data with FRI openings. Distinguish authorization from execution. | D22, D26, D57 |

Use no extra primitive for an editor row, wallet, service or deployment.
Those are host facilities.

## 6. Core operations

The signatures below abbreviate finite products. M is the checked
manifest, S the state, W the witness for a particular statement and
E a bounded sequence of events. For a transition use
Step(A,B) = (S,A) -> (S,Reply(B),E). A refusal always preserves S and
returns no event. Grouped rows give the type for each operation.

For local field, hash, tree and commitment checks use the
[exact frames](docs/BASE.md#bytes-and-roles). Check the four
digest words. Refuse malformed or ineligible paths. For a valid
path with a different computed root return a negative result.
Use synthetic key and coin bytes only. No test operation supplies
freshness, a signature or a proof of knowledge.

For S5 use the [local layouts and derivations](docs/RELATIONS.md).
Keep the registered set, instance, state and expected verifier view
independent of the claim. Use a separate witness input only in the
local relation check. Do not export it to either target. S6 and S7
must preserve the refusal order and include the public effects.
S8 and S9 must check the required proofs.

| Operation | Type and rule | Design |
|---|---|---|
| Check count, add, subtract, multiply | Nat -> Reply(Count(k)) or (Count(k),Count(k)) -> Reply(Count(k)). Use exact bounded arithmetic. Reject out-of-range results. | D16, D22, D57 |
| Compare and select | (Count(k),Count(k)) -> Bit for equality and order. (Bit,A,A) -> A for a total branch. | D16, D20, D22 |
| Encode, decode, index | A -> Bytes(k), Bytes(k) -> Reply(A), (Vector(A,k),Index(k)) -> A. Check canonical lengths and tags before use. | D16, D24, D26 |
| Field add, subtract, multiply, inverse | (F,F) -> F for the first three. F -> Reply(F) for inverse. Refuse zero. Use these operations in polynomial checks. | D16, D22, D26, D57 |
| Hash and key derivation | (Purpose,Bytes(k)) -> Digest and Key witness -> Digest. Frame each preimage. Derive a public key without exporting the witness. | D22, D57 |
| Merkle root, check path | (Purpose,Vector(Digest,k)) -> Root (at declared depth d with k <= 2^d) and (Purpose,Root,Digest,Merkle path(p,k,d)) -> Reply(Bit). Hash each item internally as a LEAF frame binding tree purpose and index, pad k..2^d-1 with distinct PAD frames binding tree purpose and index, include tree purpose and level in NODE, and verify matching purpose, exact sibling count d and index < k. | D22, D57 |
| Commit, check opening | Opening -> Commitment and (Commitment,Opening) -> Bit. Hash the artifact before committing. | D22, D24, D57 |
| Issue and partial sign | Step((Authorized request,Proof),Record ID) checks issuer authorization and the issue proof. (Request,Key witness,Merkle path) -> Reply(Share) off chain only. | D16, D22, D26, D57, D58 |
| Collect and combine | Step(Share,Bitmap) and Step((Record ID,ordered evidence),Certificate). Count distinct keys on one request and combine all k accepted shares (t <= k <= n) in increasing index order. Record and emit once. | D16, D22, D24, D26, D57, D58 |
| Read, abort, expire | Step(Record ID,Public snapshot), Step(Authorized request,Phase), Step(Record ID,Phase). Read preserves state. Retry reuses these transitions. | D16, D24, D26, D58 |
| Present and verify signature | (Certificate,Opening,Public context) -> Reply(Signature) with private record evidence. (Digest,Public context,Signature) -> Reply(Bit) on either target. | D22, D24, D57, D58 |
| Prove and verify relation | (Statement,W) -> Reply(Proof) and (Statement,Proof) -> Reply(Bit). Bind the version, M and all inputs. Use different relations for each entry and for signatures. | D16, D22, D26, D57 |

[Requests and proofs](docs/PROTOCOL.md) fixes the phases, public inputs,
witnesses, refusal order and proof boundary. Issue, collect and combine
together sign an artifact. The evidence is a bounded vector of shares
and their authentication paths. The target supplies the manifest, clock
and caller context to Step. Each contract mutation also takes a proposal
and its proof under D26. There is no contract entry for a secret key.
Generate fresh private coins at the off-chain host boundary. Never read
an unchecked host value as evidence.

## 7. Target and instance encoding

A checked instance binds a program hash to a suite, policy, public
initial state, target and resource manifest. Check 1 <= t <= n,
unique eligible keys and finite limits. A sample `def` by itself
carries no deployment authority.

| Encoding | Check before use |
|---|---|
| Counts, indices and field values | Unsigned big-endian bytes of the declared width. Check upper bounds (a wire signer index in Share decodes at fixed width and checks index < n at dispatch for NotMember). F uses eight bytes. No signed wrap or implicit modular decoding. |
| Sums and replies | One byte for the case. Use 0 for success and distinct nonzero refusal tags. Allow only the exact payload of that case. |
| Products and vectors | Fields in declared order. Frame lengths as in [bindings](docs/PROTOCOL.md#bindings). Check the remaining bytes before each read. Reject trailing bytes. |
| Digests, bitmap, paths | Fixed digest width, ceil(n/8) bitmap bytes with zero spare bits, exact sibling count. Check the tree purpose and index. |
| Proofs | [Trial encoding](docs/PROOFS.md) with fixed lengths by role, domain tags, commitments, query indices, openings and last degree. Reject unknown versions and duplicate or unused data. |

T1 must give one `NAME.mjs` containing the Wasm module for Node and
Deno. Check arguments before conversion to i64. The executable issues
requests, signs shares, checks and combines shares, presents and
verifies. It also computes `H_RUN` and `H_ACTUAL` run evidence
(experimental off-chain S8 and local on-chain S9-v2 STARK/FRI profiles
for bounded S5 transitions live in [PROOFS.md](docs/PROOFS.md); full
arbitrary Wasm/EVM opcode trace proofs remain open). Include a stable
typed output and bounded host reads. S6 delivers [target T1](docs/T1.md)
with an independent binary audit and separate `--wasi` comparison; the S1
[packaging test](probe/RESULTS.md#executable-and-field) remains a
separate sample adapter comparison.

T2 must give creation and runtime code, ABI, code identity, initial
root, storage map, event schema and bounds. Bind immutable policy,
suite and verifier identity. Key the request slots by instance,
authorized issuer and ID.
Store phase, binding, expiry, authority, mask and member evidence
digests. Commit completion records and maintain the checkpoint root.
Expose issue, share, combine, abort, expire, read and verify. Check
the current state and proof before a write. Store and emit the
completion record once. No success log may precede a failed branch.
S7 delivers the isolated fixture test profile (`--t2`, `signet-t2-v1`,
`s7_fixture_pending_s8_s9`) in local offline Geth `evm` (`Cancun`,
`1.14.12-stable`). S9 delivers the local on-chain STARK/FRI verifier
profile (`--t2 --s9`, `signet-t2-v2`, `s9-v2-hybrid-p2-keccak`) in
[target T2](docs/T2.md) and [PROOFS.md](docs/PROOFS.md), checking real
`ISSUE`, `SHARE`, `PROPOSE` and zero-batch private chain `PRESENT`
STARK/FRI proofs on chain within EIP-170, EIP-3860 and Cancun 30M gas
caps across the full 16-member boundary, while proving `ACTUAL` off
chain including refusals via `build/t1-verify --s9-actual`. S7 fixture
verifier IDs are refused under `--t2 --s9` (`MANIFEST_VERIFIER`).

Erase static universe, type and proof data only after checking that
no executable value, branch, refusal, required proof or resource
obligation depends on them. Preserve all observations used by the
execution trace. A signature proof or transition proof that an entry
must verify is run-time data. Keep it in the encoded input.
The seed can retain trap flags even after it erases a proof.

## 8. Host and target

Build the C99 reference with [TinyCC 0fb54300](PIN). Check with Clang.
Use the evaluator as an independent comparison for both targets.
See [host measurements](probe/CAPABILITY.md) and the [local target
results](probe/RESULTS.md). Validate the Wasm format. Check actual
EVM bytecode, gas, replies, storage and events against the same inputs.
Reject a possible target failure before emission. The seed gate tests
agreement, including traps. It does not prove totality.

The [S2 profile](docs/SAFETY.md) checks the source and scalar
intermediate form. It also supplies local requests and a Wasm
comparison module. A program needs a checked scalar entry to produce
this module. The old kit gate uses a separate test adapter. S6 and
S7 provide local target profiles. S9 adds a separate Cancun verifier.
Require the full conditions below before accepting either target for
production.

The contract for each entry must give input, output, witness and trace
byte caps, step and recursion limits, stack and memory bounds, storage
accesses, code size, minimum gas and admissible host profile. Include
decoding, failure construction, proof checks, log and return data,
cold access, worst-case writes and all branches. Do not rely on a refund.
Check the profile against the program and target at build time.

| Hazard | Required evidence or total result |
|---|---|
| Overflow or underflow | Range and carry proof through lowering or Range. No wrapping of a guest Nat. |
| Zero divisor | Checked nonzero witness or ZeroDivisor before inversion or division. |
| Invalid tag or index | Exhaustive tag and strict bound before branch, shift or access. Else BadInput or BadIndex (or NotMember for an ineligible signer index at Share dispatch). |
| Unbounded work | Structural descent, productive fuel, finite trace and worst-case steps. Refuse compilation without a bound. |
| Memory or stack | Prove address, size and peak live space. Reserve space for refusal. No unchecked grow, allocation or recursion. |
| Malformed input | Bound the envelope, check lengths before allocation, validate canonical fields and finish decoding exactly. Else BadInput. |
| Key or share reuse | Check membership and mask. Refuse Duplicate. For the optional one-time mode require affine consumption and a durable fresh reservation or KeyUnavailable. |
| Revert | Count it as an error. Use a typed result for every reachable invalid command. Exclude unchecked host transfers and external calls. |
| Gas exhaustion | Count it as an error. Prove all paths fit at the declared entry minimum under the selected schedule. Refuse unproved builds. |

Assume a conforming runtime and declared instruction costs, reserved
memory and stack, bounded and total host interfaces, intact code and
state, and enough resources to enter and finish the declared profile.
Require gas available at entry after transaction and dispatch costs.
Admit malformed input within the physical envelope. Check even a
length above the application cap before copying. Reserve the cost of
a refusal at the largest permitted envelope. Separate absent host
resources, interruption and insufficient caller gas from completed
calls. They are failures outside the guarantee. Never classify them
as typed success or use them to excuse a trap within the profile.

## 9. Open items

The [decision register](docs/PLAN.md#12-s1-questions) gives Q1 to Q14.
All fourteen scope decisions are RULED 2026-12-13 (USER). A choice of
experiment leaves the production decision open. These seven items
group the remaining obligations. Probe-forced identifies a condition
found during the local checks.

| Item | Decision and evidence | Still required |
|---|---|---|
| O1 | Q10, Q11. S2 checks [computation](docs/COMPUTATION.md), [F1 to F15](docs/ADMISSION.md) and [histories](docs/HISTORY.md) in a bounded fragment. S4 adds [fixed base values](docs/COMPUTATION.md#base-values). | Repeat admission and prove the observation and substitution laws for each new sort and observer. Refuse unsupported families and unbounded data. |
| O2 | Q7, Q8. S2 checks [source safety, erasure and local lowering bounds](docs/SAFETY.md). S6 delivers [target T1](docs/T1.md) (`NAME.mjs` for Node/Deno and separate WASI) with a scoped binary audit of fixed two-page Wasm and `H_RUN`/`H_ACTUAL` evidence. S7 delivers isolated [target T2](docs/T2.md) fixture controls (`--t2`, `signet-t2-v1`). S8 delivers an experimental off-chain C proof prototype ([PROOFS.md](docs/PROOFS.md)). S9 delivers the local Cancun EVM STARK/FRI verifier (`--t2 --s9`, `signet-t2-v2`, `s9-v2-hybrid-p2-keccak`) with EIP-170/EIP-3860 audit, zero-revert refusals, verified 16-of-16 worst-case Cancun gas bounds and differential C99/T1/`H_ACTUAL` parity. | Replace the T1 guest fixture verifier interface, extend execution traces beyond bounded S5 steps to full target opcode semantics, and establish final gas, size, safety and equivalence bounds for both targets under the chosen suite. Check T2 readiness beyond the local Cancun profile. |
| O3 | Q1, Q9. The [editor](docs/EDITOR.md) implements the [transaction rules](docs/DATABASE.md). Formats 1 to 4 check isolated profiles on one system. | Test power loss and transfer to a second system. Check any profile migration. Require separate tests for libSQL or Turso. |
| O4 | Q2, Q3. S4 fixes [local encodings, constants and vectors](docs/BASE.md) and compares three hashes. S8 measures Poseidon2-only off-chain proofs (`17,508..20,214` permutations, exceeding 700M Cancun gas). S9 projects a single-hash Suite 3 vertical Poseidon2-only cost above the Cancun cap (~95M gas at `q = 56`) and versions the provisional hybrid hash-only profile `s9-v2-hybrid-p2-keccak` (Suite 3 Poseidon2 vertical AIR + Suite 1 Keccak-256 Merkle/Channel; no elliptic curves, pairings or lattices). | Resolve the single-hash vs hybrid suite choice with full classical and quantum security analysis and measured proof costs across candidates. Benchmark Suite 2 RPO on the same proof workload. Recheck all bindings and vectors before final selection. No final suite is approved. |
| O5 | Q4 to Q6. S5 checks [bounded relations](docs/RELATIONS.md), stateless use examples, the public record and the private presentation relation. S9 adds zero-batch private chain `PRESENT` proofs in `s9-v2-hybrid-p2-keccak` against on-chain `H_CHECKPOINT`. Isolated one-time recovery can permit reuse. | Establish the [security obligations](docs/SECURITY.md) for repeated use, fresh randomness, registration, availability, blindness, unlinkability under stated leakage, threshold and one-more forgery bounds. |
| O6 | Q12. Require a checked proposal before a write and separate proofs of actual calls. [S8 and S9](docs/PROOFS.md) check bounded S5 transitions. The checks cover expected manifests and supplied host facts, stale proposal roots and original issue authorization at combine. The local S9-v2 profile refuses fixture verifier IDs and verifies `ISSUE`, `SHARE`, `PROPOSE` and zero-batch chain `PRESENT`. The off-chain `build/t1-verify --s9-actual` checks supplied inputs and `ACTUAL` proofs including refusals. S6/S7 fixtures stay isolated. | Bind observed code identity and calldata digest, authenticate host facts and metering, and prove full Wasm and EVM execution equivalence including reads and refusals. Complete FRI proximity and list decoding, the QROM reduction, a full-view simulator, adaptive and one-more extraction, and the aggregate classical and quantum error bounds. |
| O7 | Q13, Q14. Test networks first. S10 and S11 provide [local tools](docs/VALIDATION.md#s11-gate). S12 checks [inactive drafts](drafts/README.md). S13 checks [synthetic plans](docs/VALIDATION.md#s13-gate). S14 [replays the offline gates](docs/VALIDATION.md#s14-gate). | Each external action requires separate approval, including each lookup and retry. Release, listing, activation, funding, live tests, deployment and independent verification of real receipts remain open. |

## 10. Milestones

| Requirement | Scope and decision | Evidence and limit | Slices |
|---|---|---|---|
| R1 | No run-time error, Q7 | [Local evidence](docs/SAFETY.md), [T1 binary audit](docs/T1.md), [T2 bytecode audit](docs/T2.md) (including S9-v2 EIP-170/EIP-3860 and 16-of-16 Cancun gas bounds) and [seed traps](probe/CAPABILITY.md#4-naturals). | S2, S6, S7, S9 |
| R2 | TinyCC, D18 | The [S14 gate](docs/VALIDATION.md#s14-gate) retains the strict C99, TinyCC, Clang and isolated kit checks. Apply them to each future slice. | S0 to S14 |
| R3 | Cubical kernel, Q10 and Q11 | [Kernel rules](docs/KERNEL.md) and [admission limits](docs/ADMISSION.md#limits-of-the-judgment). Apply O1 at each extension. | S2 |
| R4 | Minimum hash-based base, Q2 and Q3 | [Local profile](docs/BASE.md), [S4 gate](docs/VALIDATION.md#s4-gate) and [S9-v2 feasibility](docs/PROOFS.md#cancun-feasibility-and-single-hash-blocker). O4 remains. | S4, S8, S9 |
| R5 | Blind threshold signatures, Q4 to Q6 | [Protocol laws](docs/VALIDATION.md#s5-gate), [S9-v2 private chain PRESENT](docs/PROOFS.md#s9-v2-on-chain-hybrid-profile) and [S1 model](probe/RESULTS.md#signature-state-machine). O5 remains. | S5, S8, S9 |
| R6 | Wasm and EVM, Q8 and Q13 | [Target T1](docs/T1.md), [Target T2](docs/T2.md) (S7 fixture and S9-v2 real verifier), [S9 gate](docs/VALIDATION.md#s9-gate), [S1 EVM checks](probe/RESULTS.md) and [S13 offline deployment planning](docs/DEPLOYMENT.md). T1 proof integration and live deployments (O7) remain. | S6, S7, S9, S13 |
| R7 | Execution and signature proofs, Q12 | [Statements](docs/PROTOCOL.md#statements-and-verification), `H_RUN`/`H_ACTUAL` run evidence, [S8/S9-v2 STARK/FRI](docs/PROOFS.md) and `t1-verify --s9-*`. Full target traces and O6 remain. | S8, S9 |
| R8 | Checked database, Q1 and Q9 | [Editor tests](docs/VALIDATION.md#s6-gate) across formats 1 to 4 (unchanged in S7) and [S1 comparison](probe/RESULTS.md#database). O3 remains. | S3 to S6 |
| R9 | Agent tools and local drafts, Q14 | [Use table](README.md#when-to-use-signet-lang), [S10 and S11 checks](docs/VALIDATION.md#s11-gate), [S12 replay](docs/VALIDATION.md#s12-gate) and [plan](docs/PLAN.md#9-r9-tools-for-agents). O7 remains. | S10 to S14 |

S0 established the arithmetic sample. S1 records the decisions,
specification and local evidence. S2 implements the bounded kernel
and the source checks in section 8. S3 adds the codebase database.
S4 checks Goldilocks, a framed hash, Merkle paths and commitments.
S5 checks the signature relations and local transitions on test data.
See the [slice table](docs/PLAN.md#11-slices) and the [S14 review](docs/STATUS.md#s14-review) for the evidence and limits of each gate.
