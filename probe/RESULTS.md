# Local evidence for S1

Use [CAPABILITY.md](CAPABILITY.md) for the ten host questions.
Only its kit commands exercise a signet-lang compiler. The remaining
checks use [local fixtures](s1). No fixture installs an operation in the
compiler. All messages, identifiers, states and witnesses are synthetic.

## Replay

Use the [frozen S1 export](../docs/VALIDATION.md#s1-local-checks).
Run `make build` at its root first. In a new empty directory, make
three links. Set `seed` to the export, `cases` to its `probe/s1`
directory, and `sqlite` to a directory containing the SQLite 3.54.1
amalgamation. Use absolute link targets. The [driver](s1/driver.lang)
checks these SHA-256 sums before the database test.

| File | SHA-256 |
|---|---|
| sqlite3.c | `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52` |
| sqlite3.h | `d6c84557261893439b341d2e6c35187ae3ea24fbfd843ad94616f72d89242b8c` |

Use the optional errand-lang driver for these probes only.
The commands below use its `langc` on
PATH. The driver runs the sample with `seed/build/langc`. Run one line
at a time. Save stdout and stderr outside the repository.

```text
langc check --json cases/driver.lang
langc fmt --check cases/driver.lang
python3 -P seed/probe/guard.py --rss-mb 3600 --timeout 240 -- langc run cases/driver.lang all
```

For one group replace `all` with `smoke`, `host`, `targets` or
`database`. Use a fresh directory each time. The targets group includes
the interval, field and verification examples. The full run adds the
signer state machine. The [guard](guard.py) uses macOS libproc.
Each child command has a 90 s and 3600 MiB limit. The driver caps
each stdout at 8192 bytes and each stderr at 4096 bytes. Keep assertions
enabled in the C tests. Check the process exit code and the guard
verdict. Each PASS line gives the command, input and expectation.
A leading tilde requires the indicated text. A leading at sign gives
the exact gas and reply. All other checks compare trimmed stdout.
A refused input must have the expected outcome.

The first full run on 2026-12-13 Pacific had 154 passes and 154 exit
verdicts. The outer guard reported exit 0, 16.496 s, 1565.2 MiB peak
sampled RSS and 1536.0 MiB largest child. The replay added four
checks for the SHAKE256 stream, a false row and two storage results.
The next replay added 14 family checks and six EVM comparisons.
The review replay tightened guard-trailer stripping, Clang flags,
dual-pair interval checks, error order, isolated range checks and
exact table checks, reaching 179 passes.
See [validation](../docs/VALIDATION.md) for all 179 checks. Hash,
twist, request, database and verifier numbers below come from the
179-check replay. Other host times come from the first run. These
measurements include host load. The sampling guard cannot exclude
brief peaks between samples.

| Tools | Local versions |
|---|---|
| Platform | Darwin 25.4.0 arm64, Python 3.15.2 for the supplied guard |
| Host | [PIN](../PIN), TinyCC 0.9.28rc 0fb54300, Apple Clang 21.0.0 |
| Modules | WABT 1.0.39, wasm-merge 130, Node 23.10.0, Deno 2.9.8, Wasmtime 48.0.1 |
| Other checks | Geth evm 1.14.12-stable, SQLite CLI 3.51.0 |
| Driver compiler SHA-256 | `d5efcc6c297462eeb50f0363b5b4957f225513e10c76c098cd0b70d20dcb631f` |

## Cubical and history models

[twist.c](s1/twist.c) enumerated the six dual pairs `(p,p*)` generated
from two independent monotone Boolean generators, excluding closed
non-endpoints `(0,0)` and `(1,1)`. The 36 pairs passed closure,
endpoint, double reversal, meet and join tests. The 216 triples passed
substitution composition, distribution and simultaneous substitution
checks. With the variables encoded as masks 10 and 12, meet with the
reversal gave (8,14). The zero endpoint is (0,15).

Three paired partial boxes gave 216 endpoint substitution checks and
checked the De Morgan pullback rules. The 9 two-name boxes included
one common corner for i = 0I and j = 1I, tested with both `j` against
`1I`/`0I` and `j meet rev(j)` against `0I`/`1I` via `restrict_to`.
Both matching pairs agreed there and both conflicting pairs failed.
See [the face rules](../docs/KERNEL.md#dimensions-and-faces).

The four self-maps of a two-element set gave 256 opposite-product
pairs and 1024 action tests. Observation at 0 under all left and right
contexts separated the four maps. For the three signers, bit 3 records
a duplicate reply and bits 0 to 2 record membership. A,A gave 9.
B,A gave 3. The reverse observer prepended each action. It agreed with
the forward fold for 1093 words of length 0 to 6 from 16 initial
summaries. Reversing only the word gave 2736 differences in 17488
comparisons. The model took 0.256 s and 0.6 MiB sampled RSS.
The proofs for arbitrary contexts and bounds remain in S2.

## Executable and field

The build made a 1366-byte Wasm file. The driver replaced the single
module read in the supplied runner with a literal byte array. It left
the file argument in place as a dummy word. The result was one
7991-byte `sample.mjs`. Node and Deno each gave 42 and trap. Deno
ran with local inputs, no prompt and no network permission. Try
`node sample.mjs embedded addPrice 19 23` in the output directory.
This experiment preserves the kit's unsafe word conversion. S6 must
supply a bounded decoder, a typed result, a witness interface and
controlled errors for the runtime.

[The WASI adapter](s1/wasi.wat) calls the same export and checks for 42
by exit status. Wasmtime first rejected an adapter without a memory
export. Adding a separate memory of one page and enabling multi-memory
gave a 1440-byte command that exited 0. Direct Wasmtime invocation of
the seed with -1 and 1, the required i64 bit patterns, trapped and
exited 134. The WASI command checks one fixed pair. It has no general
argument decoder. Use the embedded module first under Q8.

Q2 chose Goldilocks, p = 18446744069414584321. In [cost.c](s1/cost.c),
the distinct prime divisors 2, 3, 5, 17, 257 and 65537 exhaust p-1.
For g = 7, the check gave g^(p-1) = 1 and
gcd(g^((p-1)/q)-1,p) = 1 for each divisor q. The element
g^(2^32-1) = 1753635133440165772 has order 2^32. A radix-two
evaluation domain over this field must fit that limit, including
padding and expansion. A coset also needs a disjointness check.

Split a product into 32-bit limbs. For E = 2^32-1, replace 2^64 by E
and 2^32 E by -1 modulo p. Use unsigned carries and normalize. The
C comparison with add-and-double passed a ten by ten boundary grid
and 10000 generated pairs. [gold.wat](s1/gold.wat) is a separate
530-byte module after assembly. The 10000-pair Wasm loop returned zero
mismatches in 0.049 s including Node startup, at 39.6 MiB sampled RSS.
Both methods in that loop use the same modular addition. The C reference
also checks the product with a separate addition implementation.

| Inputs | Required and observed result |
|---|---|
| (p-1)+(p-1), (p-1)+1 | p-2, 0 |
| (p-1)*(p-1), 0*(p-1), 2^32*2^32 | 1, 0, E |
| p as a factor or 2^64-1 as a summand | Sentinel p in this module. Require a typed refusal in S4. |

## Hash comparison

The replay measured three full permutations. Each test also logged
the degree-two products for one permutation. For each log the checker
accepted the original values and rejected a change to the middle output.
The last column gives CPU time for 16 checks of that log.

| Candidate | Local check | CPU ms for 512 permutations | Products | Log bytes | Check ms |
|---|---|---|---|---|---|
| Keccak-256 | Empty and abc digests, 24 rounds | 5.773 | 153600 | 4915200 | 33.461 |
| Rescue Prime Optimized (RPO) | Round constants, matrix sums and inverse witnesses | 90.223 | 672 | 21504 | 0.196 |
| Poseidon2 | First four outputs on inputs 0 through 11 | 11.665 | 472 | 15104 | 0.137 |

A log row holds the inputs, output and selector in 32 host bytes.
The residuals use x*y for a product and x+y-2*x*y for bit XOR. This
models part of an AIR. It omits bit checks, linear links, boundary
conditions, packing, ranges, masks, memory, padding, lookups,
commitments, openings and the low-degree test. A log size gives
neither proof size nor prover memory.

Keccak uses a 136-byte rate and Keccak padding. Count one product for
bit XOR and one for bit AND. In each round, column parity takes 1280
products, the corrections take 320, applying them takes 1600 and chi
takes 3200. Rotation, permutation and XOR with a constant need no
product in this model. The timed C permutation uses word operations.
The log expands them to bits.

Use instance 1 of the [RPO specification](https://eprint.iacr.org/2022/1577).
Each of 7 rounds has 12 forward and 12 inverse boxes. Compute x^7
with four products. Use exponentiation to find an inverse output y
and check y^7 = x during tracing and cross-checks. A separate run of
512 nonlinear schedules without matrix layers took 71.544 ms. The [reference algorithm](https://github.com/ASDiscreteMathematics/rpo/blob/master/reference_implementation/rescue_prime_optimized.sage)
defines the order of half rounds. The 1512 bytes from SHAKE256 on
`RPO(18446744069414584321,12,4,128)` matched OpenSSL. The first word
after one permutation of 0 through 11 was 15056646954853821376.
The probe checked each matrix row with a second sum. It did not
compare an RPO digest with a separate implementation.

For [Poseidon2 on Goldilocks](https://docs.rs/p3-goldilocks/latest/src/p3_goldilocks/poseidon2.rs.html)
use 8 full and 22 internal rounds. This gives 118 seventh powers.
The probe derives constants from the [public parameters](https://github.com/Plonky3/Plonky3/blob/main/poseidon2/generate_constants.py).
Both algebraic schedules can use rate 8 and capacity 4 in field words.
A pair of four-word digests fits one rate block. Bytes need a separate
injective encoding and padding rule. Count domain and length words
before comparing full messages.

For an EVM comparison give each runtime a 64-byte zero block and
then the eight big-endian 64-bit words 1 through 8. Both blocks gave
the same gas cost. The driver matched all six replies to the C results.
The Keccak runtime copies and hashes the input. The other runtimes
place the eight words after four zeros, apply one permutation and
return Keccak of all 12 result words, each padded to 32 bytes. This
checksum tests agreement on the full state. It adds cost to the two
algebraic cases. These cases do not implement digest framing.

| Local EVM case | Runtime bytes | Gas per block |
|---|---|---|
| Native Keccak-256 | 28 | 84 |
| RPO with binary exponentiation | 9093 | 196828 |
| Poseidon2 | 5983 | 42158 |

Use a local gas limit of 1000000 for these three fixtures. They
assume canonical input. Each raw matrix sum or diagonal product fits
in 132 bits before reduction. Seventh powers and inverse powers use
MULMOD. These measurements exclude deployment and transaction costs.

These times differ in scope. They give no ranking of complete proof
cost or security. No candidate has a security approval. S4 and S8
must compare common framed inputs, byte conversion, full digests,
native and contract code, measured AIRs, soundness and the quantum
model. A second hash needs a separate decision.

## Signature state machine

[request.c](s1/request.c) used request 7, root 17, commitment 23,
a deadline of 10 and two signers out of three. It tested 29 permitted
phase and mask pairs, 8 commands, 4 signer codes and 128 combinations
of context, time, proof, opening and authorization conditions.
The 118784 cases took 0.261 s. Largest child RSS was 1.4 MiB.
Only a successful combine emitted the completion signal. Each of
the 64 such cases refused a second combine.

A then B completed. A then A gave Duplicate. One signer gave Missing.
Unauthorized Issue gave Denied, and NotMember, Duplicate and Missing
preceded BadProof even with proof_ok = 0.
The model rejected a changed request, root or commitment, an invalid
member, proof or opening, and a share at the deadline. It checked
expiry, early expiry, abort authority and retry. Every refusal left
the prior state and emitted no success signal. A changed commitment
stands for a different message or opening. Proof and opening validity
are input flags. No cryptographic check follows from those flags.

The optional one-time model serialized reservation at a single ledger.
A second use failed there. An independent backup allowed a second
use. This demonstrates the need for an external freshness check.
See [signer and observer rules](../docs/PROTOCOL.md).

## Verifier and EVM

The [cost fixture](s1/cost.c) checks public field addition with an
eight-point evaluation table. The 384 bytes comprise three 32-byte
words a, b and a+b, a 32-byte Keccak commitment and eight 32-byte
values of a+b*x. Use big-endian words and successive powers of a
primitive eighth root starting at 1. Reject a wrong length, a word
outside the field, a wrong sum, a wrong commitment or an incorrect row.

C checks every row. It also splits opposite points into even and odd
parts and checks one binary fold against a+alpha*b. The low 64 bits
of the header hash reduced modulo p give a fixture challenge. This
biased rule is unsuitable for a proof transcript. The check rejected
one bit flip in each byte, a false last row with a recomputed root,
a short input and isolated noncanonical field words (`w[0] = p` and
`w[1] = p` with matching sum, evaluations and commitment). The 1000 C
verifications took 43.014 ms CPU. The whole cost program took 0.546 s
wall and 6.4 MiB sampled RSS.

The EVM runtime checks the complete table directly. A second version
checks slot 0 against a before the write. It stores the sum and emits
one LOG0 with the table commitment on success. Each `evm run` starts
with fresh storage. The gas figures are local execution costs. They
exclude transaction, calldata, deployment and network charges.

| Runtime and input | Expected and observed | Gas used |
|---|---|---|
| ADDMOD and MULMOD snippets at p-1 twice | p-2 and 1, including pushes and return | 32 each |
| Keccak on 64 zero bytes | Digest starts with ad3228b6. Driver checks all bytes. | 66 |
| 452 bytes, (19,23) or (p-1,p-1) | True | 648 |
| Same, changed reply, root, opening, committed row, isolated invalid field (`range.hex`, `range-b.hex`) or one byte input | False | 648 |
| 492 bytes, before = 19 with empty storage | False, empty storage root | 2783 |
| Same, before = 0 with a changed last row and a new commitment | False, empty storage root | 2783 |
| Same, before = 0 and increment = 42 | True, slot 0 contains 2a | 23441 |
| Same good input with gas 23441 then 23440 | True then out of gas with empty storage root | 23441 then 23440 |
| Explicit REVERT control | Execution reverted | 6 |

The two EVM errors gave CLI exit 0. Check the execution result as well
as the process status. This fixture has no STARK, privacy, Merkle
opening verifier, full FRI, share logic or production storage layout.
It does not give a gas bound for those features.

## Database

[store.c](s1/store.c) linked the TinyCC object for SQLite 3.54.1.
The build disabled threads, extension loading, double-quoted strings,
default memory status and intrinsics. Compiling the amalgamation took
0.099 s and 13.8 MiB sampled RSS. The database test took 0.308 s
and 4.8 MiB sampled RSS. It used one thread, two connections, rollback
journals, full synchronization and a 20 ms busy timeout.

| Case | Result |
|---|---|
| Rename with 2 and 1002 incoming edges | One changed row each. The edge counts stayed fixed. Duplicate ID and NULL key inserts failed. |
| Same-type replacement | `41` became `natAdd 40 1`. The caller reused its type. The proof checked again. |
| Reader and lock | The reader saw the old names during the write. A competing write and a commit with a reader both returned BUSY. After reader release the commit succeeded. |
| Changed value or old checker | `40` kept type Nat. The proof of 42 failed with TYPE_REFL. The stale verdict also failed its version test. Both edits rolled back. |
| Changed result type | The two-type model inferred Flag. The old Nat use failed with TYPE_MISMATCH. A corrected graph passed. |
| Interruption | A child flushed dirty pages, then exited before commit. The journal header was present. Reopen restored the graph and removed the hot journal. |
| Closed copy | A byte comparison passed. The 49152-byte copy opened alone and read-only. Integrity and foreign keys passed. The system CLI listed the tables. |
| Queries after recovery and on the copy | One direct caller, two transitive dependents, type Flag and two definitions of that type. |

The keys in this test are symbolic. The seed checks the annotated
[before](s1/before.lang), [same](s1/same.lang), [failed proof](s1/after.lang),
[old dependent](s1/typed.lang) and [repair](s1/updated.lang) files.
It does not infer top-level types. The test supplies the working graph
and calls the checker. S3 must build the real graph, hash, inference,
conversion replay and atomic editor. Power loss, other platforms,
libSQL and Turso remain untested.
