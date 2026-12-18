# Source safety

## Scope

This is the local profile for [SPEC section 8](../SPEC.md#8-host-and-target).
Use [COMPUTATION](COMPUTATION.md) for the cube judgments,
[ADMISSION](ADMISSION.md) for finite data and [HISTORY](HISTORY.md)
for observations. The checker accepts a small executable part of these
judgments. A closed kernel value of type `Nat` or `Flag` gives one
checked literal. The other kernel declarations stay in the static
context. The checker also accepts safe scalar programs and some static
types and equalities from the kit. It checks every program definition,
including unused definitions.

The host must supply the declared stack and memory, intact code,
the specified word operations and a complete call. A host allocation
failure during compilation, an interruption or an I/O error is a
failure. No such event can certify a program or a reply. Resource
bounds below are in units of the abstract machine. They do not bound
the compiler process or the native stack of a particular Wasm engine.

The [stdio checker](MCP.md) applies the same checks to inline public
text in a new arena per call. It accepts one tool with no path,
command or target parameter. The input limits are 32 KiB per source,
64 KiB per line and 16 MiB or 4,096 lines per session, whichever
comes first. The report is bounded before JSON-RPC wrapping. A
caller should also limit process time and memory. A transport error,
a missing reply or a refused check supplies no admission evidence.
Keep private data out of requests, diagnostics and transcripts.
Neither this process nor the separate kit can authorize a real
signature, payment, listing or deployment.

The local executable has no signature authority, external call,
transaction or persistent write. Static Step values describe candidate
effects on a copy of the state. A result claim in this profile is checked by
recomputation. Target T1 ([T1 guide](T1.md)) compiles checked scalar
and protocol manifests into one movable `NAME.mjs` (and a separate
`--wasi` module) with fixed 2-page linear memory, zero `unreachable`,
zero `memory.grow`, zero `call_indirect`, acyclic call graph,
pre-narrowing host checks and `H_RUN`/`H_ACTUAL` evidence digests.
Target T2 ([T2 guide](T2.md)) compiles checked `targetT2` chain
manifests and public policies into deterministic Cancun EVM creation
and runtime bytecode. The pre-emission audit checks EIP-170/EIP-3860
caps, stack use, jump destinations and the opcode subset. It excludes
`REVERT`, `INVALID`, `SELFDESTRUCT` and external calls.
The EVM auditor rejects recursive calls. Bounded loops remain.
The emitted memory layouts use `20,480` bytes for the S7 fixture
(`--t2`) and `65,664` for S9-v2 (`--t2 --s9`). Check the public input
boundary, typed refusals and worst-case gas separately under the
[local Cancun assumptions](T2.md), including the 16-member case
without refunds.
Target T1 and the isolated S7 `--t2` profile retain clearly marked
fixture proof tags (`s6_fixture_pending_s8`, `s7_fixture_pending_s8_s9`);
`--t2 --s9` refuses fixture verifier IDs (`MANIFEST_VERIFIER`), verifies
`ISSUE`, `SHARE`, `PROPOSE` and zero-batch private chain `PRESENT`
STARK/FRI proofs on chain with zero guest recursion and zero private
contract inputs, and pairs with independent off-chain `build/t1-verify`
modes (`--s8-issue`, `--s8-share`, `--s9-issue`, `--s9-share`,
`--s9-present`, `--s9-actual`, including refusals; see
[PROOFS.md](PROOFS.md)). Neither target grants live signing authority.
A trap, a revert and gas exhaustion are errors.

## Reading checker results

`fmt` and `fmt --check` use only the syntax layer, including the
editor's optional annotation spelling. They grant no entry, editor
access or execution authority. In [JSON mode](CHECK-JSON.md), the
parser records each complete program declaration and the checker
records the prefix that passed elaboration. Neither counter consumes
checker fuel or allocates in its arena. An error during safety or IR
verification can follow a full set of typed declarations and laws.
On any refusal the entry list is empty.

On success, scalar ranges and bounds come from the admitted IR.
The local state envelope and public manifest caps describe their
respective interfaces. Only a target build checks coverage of its
particular code, verifier and policy. Guard output, hints and counters
provide no proof of target execution or authenticated metering.

In the [offline discovery replay](../drafts/README.md), verify the
exact synthetic source, exit status and entire local JSON line. A
422 example must retain partial progress, a diagnostic and empty
entries. Never promote it to success based on counts alone. A price
challenge, rejected request or unavailable checker has no report.
Discard incomplete output and `OOM` reports even when the checker
exits 1. The drafts grant no authority to publish,
pay, sign or deploy. Ask separately under Q14 for each live action.

The [deployment planner](DEPLOYMENT.md) reads public, synthetic
fixtures only. Keep network wallets outside the signature scheme.
Treat a quote, a synthetic transaction hash and a matching replay as
local examples. None grants authority or proves a live outcome.
Require zero creation value. Even a successful status can accompany
empty runtime code. Check address, runtime and initial state separately.
Keep reverts and gas exhaustion as errors. Preserve unknown outcomes,
bound the wait and reconcile by hash before considering a retry.

For every live lookup, request, faucet or funding action, signature,
transaction, submission, deployment, release, listing or retry, state
the specific action, target, limits and effect. Wait for its own
approval. Recheck chain and cost before any authorized submission.
Never retry automatically. Keep the drafts inactive.

## Base computation

Check the [base terms](BASE.md#checked-terms) during preparation.
Check even a discarded operand and every case of an admitted
finite binder. A failed projection stops the check. A typed
refusal is a value. Use a closed `Nat` or `Flag` only after its
computation succeeds. Give its literal the exact singleton range.
All static data and paths stay outside the executable interface.
Erasing them changes no scalar result. The usual source, erasure
and lowering checks below still apply to the executable part.

The base checker uses 16000000 work units (cumulative in formats 1 and 2;
40000000 per declaration in the current protocol profile) and a nesting
limit of 128 for cube checks. It charges for diagrams, comparison
and primitive work. Charge 4 units for a field sum or difference,
32 for a product and 64 times 68 for inverse. Each exponent bit
needs at most two products. For each read or construction of n
bytes charge 2n + 2. The middle split makes at most 128 leaves
and 127 internal pairs at n <= 1024. At depth seven each part
fits a word. A read allocates at most 1024 data bytes. The arena
also holds the points, diagrams, types and checked subterms.
Reject allocation failure. Check each index against the actual
count. Check the bounds before adding sizes or narrowing a rank.

Charge 32768 units per permutation. There are 118 seventh powers
at four products each and 22 times 12 diagonal products. Count
9 times 69 external additions, 22 times 24 internal additions,
118 constants and 8 lane additions. At the field rates this costs
736 times 32 plus 1275 times 4, or 28652 units. A frame of n bytes
uses 1 + floor(n / 56) permutations. A commitment needs two.
At width w <= 16, each leaf or pad takes one and each of the w - 1
nodes takes two. The builder reserves 4w - 2. At depth d <= 4
verification reserves 2 + 2d for a leaf and d nodes. Check the
subterms before the tree workspace. Its row has at most 16 digests.
The stack also needs the fixed hash state and scratch space.

These are local work charges. They do not count machine cycles,
compiler stack bytes, proof rows or contract gas. Test allocation
failure, a low work budget, invalid shapes and changed evidence.
The [S4 gate](VALIDATION.md#s4-gate) compares scalar lowering and
execution. A file with no executable entry fails the build. There
is no runtime interface for a field input, hash, path, opening or
key. A new interface needs its own admission, bounds, lowering
and execution proof before use.

## Static protocol checks

Use the [bounded operation charges](RELATIONS.md#work-bounds).
The current checker starts a fresh 40000000-unit allowance at each
declaration. It shares that allowance across all cases and both sides
of a law. The previous checker used a cumulative 16000000-unit allowance.
Preserve that rule when opening format 1 or 2. The [two declarations](../test/s5/work.lang)
fit separately. The [single large law](../test/s5/refuse/work-limit.lang)
must still fail with `KERNEL_WORK`.

Keep the guest Bytes limit of 1024. Give only Ledger and Step
the larger internal bounds of 2736 and 2752 bytes. At depth nine
of the middle split, each part fits in eight bytes. There are
at most 512 leaves and 511 internal pairs. A shape check precedes
allocation, copying and projection. A fixed wire index is a
number until the eligibility test. Each active slot and receipt
is in a checked finite range. Check the remaining length before
advancing a decoder. Perform the [state update](RELATIONS.md#state-argument)
on a copy. Return the old observation on every refusal.

The [kernel](../src/kernel/protocol.c) computes all protocol values
statically. A closed scalar projection can become a literal after
the complete relation check. Keep the branch, its exact result
and resource obligations in the source check. No witness, draw
history or reservation enters the scalar module. The
[erasure controls](../test/s5/admit.c) change test witnesses and
compare the entire Wasm image for equal exported results.
Static equality checks give no right to discard a required target
proof. A future runtime use needs a separate checked interface.
Require evidence for every run, read and refusal as specified in
the [proof boundary](PROTOCOL.md#statements-and-verification).

## Safety judgment

Read `G |- e : A [l,h]` as follows. For every closing environment
that puts a value in each range of G, evaluation of e terminates
without a failed word operation and gives an A in the closed range
from l to h. A bit has range within 0 to 1. A word is an unsigned
64-bit integer. Let M be 2^64 - 1. Proofs, type expressions and
closures have separate judgments. Use the typed core before
normalization for the first pass in [check.c](../src/safety/check.c).
The kernel checks its own closed computations before this pass.

In [a scalar path](../test/s2/scalar-path.lang), a term can use a
fully applied earlier entry. Check each argument at its declared
scalar type. A section in such a type is constant by the section
equation. Apply the evaluator to those values. Require a scalar at
the declared result type. For a primitive operation check both
operands, or the condition and both branches of a choice. Refuse a
failed word operation even in the unselected branch. These rules
commute with restriction because the inputs are constant. The
separate safety check still requires the referenced definition to
be safe on its entire domain. A path at a single input cannot
discharge this requirement. Only a closed scalar result can become
a literal in the executable core. Count its construction against
the kernel and evaluator limits during preparation.

An [earlier scalar alias](../test/s2/aliases.lang) can cross this
boundary in either direction. Require a declaration of type
`Type 0` whose normal form is `Nat` or `Flag`. Reuse that exact
code and range. A name for a word cannot serve as a type. An alias
for Nat cannot make its image fit the explicit rank limit.

The following induction uses the finite tree of calls to the checker.
Each call consumes one unit. Reject above 65,536 units or depth 128
per definition. These limits include inspection of the type and any
explicit binder annotation. Variables use their environment. References
evaluate an earlier definition with its own empty environment. There
is no recursive definition rule. A lambda stores a checked environment
and a body. For application, first check the argument, even if the
body discards it. Check the body in the extended environment. This is
the substitution step of the induction. Check a scalar entry at all
word or bit inputs, with at most 16 parameters. A closure cannot enter
or leave the local machine as a word. Use a finite table for a
first-class function.

For operands in [a,b] and [c,d], use these transfers.

| Operation | Condition | Range |
|---|---|---|
| Add | b <= M - d | [a+c,b+d] |
| Subtract | a >= d | [a-d,b-c] |
| Multiply | d = 0 or b <= floor(M/d) | [ac,bd] |
| Divide | c > 0 | [floor(a/d),floor(b/c)] |
| Less or equal | Always | [b <= c,a <= d] |
| Equal | Always | [a = b = c = d,a <= d and c <= b] |

The first four bounds follow from monotonicity, with subtraction and
positive integer division decreasing in their second argument. The
lower denominator bound must be positive in the core and the IR.
Use `checkedDivide` to receive a typed refusal instead. The
comparison lower bound asserts truth for all pairs. The upper bound
permits truth only for overlapping or ordered intervals as applicable.
Reject an unproved bound. Never use saturation to justify subtraction.
A case needs a bit and two checked arms of compatible shape. The hull
of the two ranges contains either result. Inspect both arms even for
a known tag.

A natural fold needs a scalar accumulator, a known step and a count
interval [l,h] with h <= 64. Let R0 bound the base. Obtain Ri+1 by
checking the step at Ri. By induction Ri covers every result after
exactly i steps. Join all Ri for l <= i <= h at the exit. Do not feed
that join back into the step. Check even a zero-count step at the
base. Inner folds spend the same work budget. An ungraded list, an
unchecked tree fold or a residual function accumulator has no rule.
Use graded data or a cell algebra in the finite kernel.

## Erasure

The type checker establishes endpoint conversion for `refl` and
the usual premises for symmetry, transitivity, congruence and
transport. The safety pass checks the equality type and its arguments.
It visits proof-producing branches and stored binder types. A proof
of seed `Eq` has no data eliminator that inspects its identity. For
congruence and transport the checker keeps the two quoted endpoints
and checks the function or motive at both. Congruence gives a proof
only for scalar results. Transport must preserve the representation.
An abstract family over a scalar has only an opaque argument and
result in a static theorem. It has no entry layout.

A closed `Sigma` with a scalar witness and an equality payload can
keep just the witness. Substitute that witness in the fiber and check
the proof before projecting. This rule gives no table for the set of
all pairs. For a static equality law with a Sigma parameter, range
the scalar over its full domain. Use either a proof or an opaque
fiber value for its second projection. Repacking the two projections
gives the same pair by the constructor and projection rules. This
checks both S1 eta laws without admitting a runtime Sigma parameter.
The static kit levels are noncumulative. A type expression
such as the polymorphic identity type does not supply a run-time
function. An abstract type or proof cannot serve as a word, tag or
loop count. The checked operations exhaust the ways to observe the
erased objects. Induction on those operations proves that replacing
static proofs with a single proof marker preserves each admitted
value, branch and refusal. The pre-erasure work check still applies.
The checker separately inspects the lowered code. A required input
witness, including the last word of a checked call, stays in the
envelope. The tests change each witness and compare the replies.

## Lowering judgment

[proof.c](../src/safety/proof.c) accepts a candidate only with a
source record for the same definition, parameter order, sorts and
result. Check the entire syntax tree, including dead code. Permit
constants, local reads, arithmetic, comparisons, bit union, carry
tests, assignments, bit cases, counted repeats and one final return.
Parameters are read-only. Each loop gets a distinct counter. No other
instruction can read or assign this counter. Reject loads, allocations,
indirect dispatch and open loops. Only the candidate can contain the
kit trap instruction.

Give each local an interval or the mark "undefined". At entry only
the parameters have defined values. For a read require a definition
on all paths to the read. For a write replace the range. In a case
check all possible arms. At the join keep only common definitions
and take their interval hulls. For a repeat apply the fold argument
above to the vector of all local ranges. The count is evaluated
once. In particular the zero exit has the incoming definitions.
Bit union is monotone on bits. Carry tests must prove zero by the
same arithmetic bounds as the corresponding word operation.

Induction over the statements, with an inner induction on each loop
count, now shows that each actual state is covered. If an abstract
execution can reach a trap, reject. Otherwise delete the unreachable
traps and any case whose two arms become empty. Evaluation of the
removed expression is pure and safe at each reachable state, so this
change preserves the result. Derive the bounds again on the final
code without a trap rule. The result range must fit inside the source
range. Attach this derivation to each IR entry. Check the links to the
program and recompute the bounds when the IR leaves the checker.
Check again before emission. No guest construct imports a certificate.

The source record stores a separate copy of the entry name, signature,
local count and ordered body. Write the parameter count first, the
result, local count and parameter tags, then the main block. Start
each block with its statement count. Record each instruction tag
and its expression. For a set include the destination. For a repeat
include the counter and body. For a case include both blocks in order.
Use prefix order with tag and literal, slot or operator at each
expression node. A binary operator has exactly two children. Induction
on expressions and then blocks recovers the whole checked syntax
without pointer identity or a collision assumption. Check the exact
end. The body needs at most three words per node and one for the
main block. Each other block starts at its parent statement. The
name uses a separate copy. Reject even an operator change that
preserves the range and cost. This record stays in compiler memory.

Agreement of ranges proves safety. To compare results, use the
separate evaluator and replay tests to check actual results. A general
target correctness proof remains open.

### Local resource contract

Use `build/langc ir test/s2/bounded.lang` to inspect the records.
The IR has these limits per entry.

| Item | Bound or check |
|---|---|
| Input | 8 bytes per parameter, up to 16 parameters |
| Checked input | 4 header bytes, the parameters and an 8-byte witness |
| Output | 32 bytes for one code and three state words |
| Source steps and depth | 65,536 and 128, including erased work |
| IR size | 8,192 nodes, 2,048 locals, block depth 64, expression height 64 |
| Steps | At most 65,536, including a reserve of 2,048 |
| Trace capacity | 32 bytes per abstract step, at most 2 MiB |
| Heap, storage access, external calls and events | Zero |
| Stack | 8 + expression height + 2 times block depth, in words |
| Peak working space | At most 65,536 bytes, separate from code and a trace sink |
| Entry code | 1,024 + 128 times the IR node count, in bytes |
| Module | At most 512 entries and 16 MiB, including 128 bytes of fixed overhead |

Count one step for each statement and expression node visited, and
three more for each loop iteration. Sum costs of both arms when
either is possible. Execute the abstract step at every possible
iteration up to the maximum. Thus the step count covers all concrete
runs. For the reserve, charge one unit per input character scanned or
decoded, one per octet assembled or consumed, eight per field checked
or returned and 128 for dispatch, comparison and reply control. Even
two passes over 280 hex digits plus one length check, two passes over
140 octets and 32 fields fit. A malformed request can stop earlier.
The fixed word commands have the same reserve and no guest loop.
One trace unit has space for an operation and three words. This is a
capacity calculation. It does not define a proof trace format or
require keeping a trace in the working frame.

An expression of height h needs at most h outstanding operands by
left-to-right evaluation. A case needs one control and a loop needs
two. The fixed allowance covers condition tests and carry operations.
Reserve an array of 2,048 local words even in the reference interpreter.
Add three scratch words, the stack, the input, the witness and the
output. Reserve another 1,024 bytes for the envelope, its bounded text,
the original state and reply construction. Check the sum. A trace, if
kept, needs its separate declared capacity. The compiler uses a
separate arena and temporary range vectors. A failure to allocate
either aborts preparation.

The [arena test](../test/s2/check.c) checks each accepted file.
After success it reduces the limit to one byte less than the allocated
space. It checks for an allocation error and repeats at the smaller
amount actually allocated, down to zero. Since growth is deterministic
and no chunk is returned before the end of checking, this denies each
growth in reverse order. The [entry test](../test/s2/evidence.c)
includes a full 16-parameter call, one missing byte, one extra byte,
an invalid last flag and a changed result.

The Wasm emitter counts the bytes before opening the output. It checks
the entry bodies against their code caps and the complete image
against the sum of entry caps plus fixed overhead. Export names are
unique source identifiers of at most 128 bytes. The suffix `.check`
and the name `.status` contain a dot, which cannot occur in a source
name. There are no memory instructions, allocator, host imports or
recursive calls in this image. A check wrapper calls the associated
value function once. The IR stack count applies to the entry. Allow
the wrapper its additional 17 parameters and 17 argument positions
and one call frame in a Wasm host. The emitter uses a nonzero
denominator even in multiplication carry tests for zero.

## Local request format

Use `build/langc request FILE NAME HEX`. The argument is a lowercase
hex string. Read at most 281 characters. The physical byte model
permits up to 256 bytes. Check the application cap of 140 bytes before
copying a payload. A frame has version 1, a command byte, a word
count and a reserved zero byte. Use exactly that many little-endian
64-bit words. With count n <= 17, the required length 4 + 8n fits.
Byte j of word i has address 4 + 8i + j. For i < n and j < 8 this
address is below the checked length and its shift is at most 56.
Reject unknown tags, bad lengths, bad fields and trailing bytes with
`BadInput`. Check scratch capacity before decoding any word. An
insufficient application buffer gives `NoSpace` with a separate
reply reserve. The C interface requires valid disjoint buffers.

For a named `WordState`, use the initial value, membership bits and
used bits in that declaration. The used bits must be a subset of the
six membership bits. The following table gives each command and the
payload after the header.

| Tag | Guest model | Words and rule |
|---|---|---|
| 1, 2, 3 | checkedAdd, checkedSub, checkedMul | One operand. Update the register only after the range test. Else Range. |
| 4 | checkedDivide | Divisor, quotient and remainder. ZeroDivisor before any division by zero. Compare both witnesses with unsigned division and remainder. Else BadProof. On success keep the quotient. |
| 5 | checkedAt | Index and 0 to 16 values. Require index below the number of values before any load. Else BadIndex. |
| 6 | markMember | One slot. Check slot below 6 before a shift, membership before the mask and the mask before setting the bit. Else NotMember or Duplicate. |
| 7 | tryOnce | Same slot checks. No durable reservation is available. Return KeyUnavailable for an eligible fresh slot. |

A `Ticket` denotes permission to try a slot once in the source model.
The only introduction is a closed declaration for a literal slot 0
through 5. The context records issued and consumed slots. Introduction
requires a previously unissued bit. The only use needs a named ticket
whose bit is clear in the consumption set and then sets it, including
on refusal. There is no ticket copy, projection, parameter or
reissuance rule. Induction over declarations proves that each slot has
at most one use. These compile-time sets are separate from application
state. Sending slot bytes cannot issue a ticket or authorize a key.
No real signing key or durable service is present.

For a scalar entry use tag 8 with its arguments and a final claimed
result. The initial register and masks are zero. A flag argument or
claim above one gives `BadInput`. Run the checked code and compare
the result with the claim. A mismatch gives `BadProof`. In every
case, construct the reply with the original state. Replace the
appropriate field only after a successful check. Thus every refusal
preserves the complete state. Each command starts again from its
specified state. The printed fields are reply code, value, membership
and used bits.

For example, run these local comparisons.

```text
build/langc request test/s2/word.lang answer 010801002a00000000000000
Ok 42 0 0
build/langc request test/s2/word.lang answer 010801002b00000000000000
BadProof 0 0 0
build/langc request test/s2/bytes.lang start 01040300000000000000000006000000000000000100000000000000
ZeroDivisor 43 7 2
```

### Local Wasm observations

The module operates on already decoded i64 words. A caller must check
the original integer range and arity before i64 conversion. Read the
value export and then `.status` on the same instance without an
intervening call. Discard the value on a nonzero status. The value
export returns zero with status 1 for a bad flag. The `.check`
export takes the parameters and claim and returns the status itself.
The local codes in order from zero are Ok, BadInput, Range,
ZeroDivisor, BadIndex, NotMember, Duplicate, KeyUnavailable, BadProof
and NoSpace. The scalar module uses codes 0, 1 and 8. It contains
no decoder for arbitrary byte streams. Use the request driver to
test the source decoder.

The [S8 and S9-v2 host verifiers](PROOFS.md) require independently
checked public inputs and exact canonical proof lengths. Use the
checked mode and require a non-fixture verifier for state changes.
The [S8 observed check](PROOFS.md) still lacks comparisons to an
observed code identity and calldata digest. A gas limit supplied to
the S9 actual-call verifier cannot authenticate consumption.
The S9-v2 Cancun EVM verifier streams queries directly from calldata
within static linear memory (`0x0000..0x10080`, `65,664` bytes),
decompresses read-only AIR Micro-VM tables via bounded non-overlapping
LZ77 using Cancun `MCOPY` and forbids recursion and external calls.
Runtime writes and logs require a valid `PROPOSE`.
After the header length check, a stale root takes precedence over
proof failure. Refusals preserve application state. Keep prover
workspace and random tapes outside the guest, contract and editor. No
production entropy source, secure erasure, full opcode execution
completeness or side-channel guarantee is provided. Use synthetic
inputs only.

Run `make check` for [guest cases](../test/s2/accept.txt),
[refusals](../test/s2/refuse/expect.txt), [byte and state
checks](../test/s2/bytes.c), [proof checks](../test/s2/evidence.c)
and [Wasm replay](../test/s2/replay.c). The old comparison kit runs
in a separate test directory with its original trap expectations.
