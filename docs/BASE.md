# Local base profile

This page fixes the inputs for the S4 experiment. Change the version
or suite before changing any of these rules. Use public examples only.
The profile has no key store, entropy source, signing permission or
production security level.

Use [the vector file](../test/s4/vectors.txt) and its
[generator](../test/s4/vectors.c). A numeric MESSAGE label n uses
octets i modulo 256 for 0 <= i < n. The other MESSAGE uses the
three ASCII bytes of abc. COMMIT uses that digest and the 32 bytes
255 through 224 in decreasing order. The [padding law](../test/s4/hash.lang)
checks the full outputs at lengths 0, 47, 48 and 49. With the
eight-byte header and length, the last three frames use 55, 56
and 57 bytes before padding.

## Bytes and roles

Use frame version 1. The checked program uses suite 3, Poseidon2 on
Goldilocks. Use suites 1 (Keccak-256) and 2 (Rescue Prime Optimized)
only in the comparison. The format 1 editor keeps its own suite 243.
It cannot read or write the new profile. The format 2 editor uses
version 1, suite 3, checker 2 and profile 2. Format 3 keeps that
frame and suite with checker 3 and profile 3. The SQL schema stays at 1.

Keep the [first 27 purposes](PROTOCOL.md#bindings) in order. S5
uses the [additional layouts](RELATIONS.md#encoding). A frame
starts with four octets for version, suite, purpose and field count.
For each field, write its byte length as a four-byte unsigned integer
then that many bytes. Use big-endian order for all integers on the
wire. Never reduce an input word modulo p. Require exactly eight octets
and a value below p = 18446744069414584321 for each field element.
A digest has 32 bytes. For suites 2 and 3 read all four field elements
in order. For suite 1 use the 32 output octets as they are.

| Purpose | Fields in order |
|---|---|
| KEY 1 | One 32-byte test witness. Use public, synthetic bytes only |
| LEAF 2 | Tree purpose (one byte), index (four bytes), payload digest |
| PAD 3 | Tree purpose, index |
| NODE 4 | Tree purpose, level (four bytes), left digest, right digest |
| MESSAGE 5 | The exact artifact bytes, from 0 to 512 bytes |
| COMMIT 6 | MESSAGE digest, 32 bytes of independent private randomness |
| CHANNEL 20 | One public byte string up to 512 bytes for a domain test |
| CODE 21 and TYPE 22 | Format, checker, profile (one byte each), payload |

The editor also uses its own four-field layout for EVIDENCE 11,
CHECKPOINT 13 and STATE 23. See [storage](STORAGE.md). Keep the
other roles outside the S4 byte grammar. The protocol frames for
EVIDENCE, empty CHECKPOINT and STATE have different field counts.
The guest CODE and TYPE examples still use the three S4 metadata
bytes. These tests give no rule for a live transcript.
Refuse any other count, tag, unsupported use, width, missing or extra
byte. The local byte sequences have a bound of 1024. A hash of a
guest byte string uses at most 512 input bytes plus its framing.
The separate editor streams its bounded object bytes.

Use KEY 1 for the signer tree, CHECKPOINT 13 for completions, STATE
23 for state and FRI 19 for openings. Use 1 to 16 eligible leaves
and depth 0 to 4 with k <= 2^d. Require the least such depth for
KEY. The first pair of leaves has parent level 0. A path envelope
has the frame header with the tree purpose and count 4. Its fields
are k, d, index (four bytes each) and the d sibling digests in order
from the leaf. Require exactly 32d sibling bytes. This envelope is
input to a path decoder only. It is never a hash frame.

Use the octets 0 through 31 for the fixed KEY, MESSAGE 32, CHANNEL,
CODE and TYPE examples. Use that KEY output, MESSAGE of ASCII abc
and COMMIT of abc as three public leaf payloads in that order. For
the commitment take octets 255 down to 224 as the test coins. Add
PAD at 3. The path for 1 has leaf 0 then the parent of 2 and 3.
Keep key witness and opening operations out of all editors.

## Permutations and padding

For Keccak-256 use Keccak-f[1600], 24 rounds, rate 136 bytes, the low
byte of each lane first. XOR 01 hex at the next byte and 80 hex at
the last rate byte. At a full block pad a new block. Take the first
32 bytes. Use the rotations and the round constant register of the
[frozen comparison](../probe/s1/cost.c).

For both field permutations start with twelve zero elements. Append
one byte 01 then the least number of zero bytes for a multiple of
56 bytes. A full block always gets a new block. Read eight consecutive
seven-byte unsigned integers per block. Add them to lanes 0 to 7.
Keep lanes 8 to 11 as capacity. Apply the permutation after each
block. Output lanes 0 to 3, eight bytes each. Seven-byte values fit
below p. Removing the last nonzero byte and the following zeros
recovers the input. This packing and padding are local rules.

Use the [S1 parameter sources](../probe/RESULTS.md#hash-comparison).
For RPO use instance 1, seven rounds. Generate 1512 bytes with
SHAKE256 on the ASCII string `RPO(18446744069414584321,12,4,128)`
without a terminator. Reduce each successive nine-byte little-endian
integer modulo p for the 168 constants. Each half round multiplies
by the circulant matrix with first row 7,23,8,26,13,10,9,7,6,22,21,8
and row i rotated right by i, adds twelve constants and raises each
element to power 7 then, in the next half, 10540996611094048183.

For Poseidon2 use the width 12 parameters of the S1 Plonky3 check.
Initialize the 80 Grain bits, high bit first, with 1,0,64,12,8,22
in widths 2,4,12,12,10,10 and thirty ones. Emit the XOR at positions
0,13,23,38,51,62, shift toward 0 and insert the bit at 79. Discard
160 steps. For each next pair keep the second bit if the first is
one. Form 64-bit candidates high bit first. Skip candidates at or
above p until 118 constants are available.

Apply the external matrix, four full rounds, 22 internal rounds,
then four full rounds. In each full round add the next twelve
constants, raise each lane to power 7 and apply the external matrix.
In an internal round add the next constant to lane 0, raise that
lane to power 7 and apply the internal matrix. The external matrix
first maps each group of four by the circulant with first row
2,3,1,1. Then add the sum of each column across groups to each
entry in that column. The internal matrix is the all-ones matrix
plus the diagonal
`-2,1,2,1/2,3,4,-1/2,-3,-4,1/4,-1/4,1/8` in the field.
The construction of constants is independent of guest input.

## Field argument

Let B = 2^32. Then p = B^2 - B + 1. Use the exact types in
[field.c](../src/base/field.c). The build requires eight-bit bytes,
32-bit unsigned int, at least 32-bit sizes and the exact unsigned
integer types in the headers. Do not use a signed shift, a wider
compiler type, floating point, a pointer cast or host byte order
to implement a field operation.

The [arithmetic check](../test/s4/field.c) uses 16-bit digits and
binary long division. Its largest digit sum is
65535^2 + 65535 + 65535 = 2^32 - 1. The partial remainder is below p
before each step. After the shift and bit it is below 2p and fits
five digits. At most one subtraction restores the bound. This check
does not call the field operations to obtain the expected results.

The factorization of p - 1 is 2^32 * 3 * 5 * 17 * 257 * 65537.
The check divides out each prime factor q, tests primality of q by
trial division, and requires remainder 1 after all divisions. It checks
7^(p-1) = 1 modulo p and gcd(7^((p-1)/q) - 1, p) = 1 for each q.
Thus for every prime divisor r of p the order of 7 modulo r divides
p - 1 but does not divide (p - 1)/q for any q. Its order is p - 1.
That order divides r - 1. Thus r >= p and p is prime. The calculation
also gives a generator of the nonzero field elements.

For canonical x and y, compare x with p - y before adding. In the
high case subtract the gap. In the low case the sum fits below p.
For x < y return p - (y - x) on subtraction. Otherwise use x - y.
All subtractions have nonnegative results.

For multiplication write x = a + B b and y = c + B d. Each digit
product fits in 64 bits. Add the high digit of ac and the two low
digits of ad and bc. This middle sum is below 3B. Use its low digit
and the low digit of ac for the low word L. Add its carry to bd
and the high digits of ad and bc for the high word H. Each partial
sum is at most H, which is below B^2 because xy < B^4. This gives
the entire product L + B^2 H.

In the field, B^2 = B - 1 and B(B - 1) = -1. Reduce L once since
L < 2p. Add the low digit of H times B - 1, at most (B - 1)^2 = p - B.
Subtract the high digit of H. Both operands of each field operation
are canonical. For nonzero x use x^(p-2) as its inverse. Each of
the 64 steps squares the value for the previous exponent prefix,
then multiplies by x for a set bit. The result times x is 1.
At zero return ZeroDivisor without a value.

## Q2 challenge size

The [protocol budget](PROTOCOL.md#statements-and-verification)
uses an example with lifetime 2^20 and total error 2^-96.
The example gives 2^-119 per allocation. For a nonzero polynomial
of degree below 2^20 and one independent uniform challenge in a
field of size p^d, the root bound is below 2^20 / p^d. For d = 1, 2
these ratios are slightly above 2^-44 and 2^-108. For d = 3 the
ratio is slightly above 2^-172 and below 2^-171. Only the last of
these three bounds meets that allocation.

For the local cost check use vectors in the power basis modulo
X^d - 7 for d = 2 and 3. In both cases d divides p - 1 and
7^((p-1)/d) differs from 1. A root would contradict this test.
A reducible polynomial of degree two or three has a linear factor.
This proves irreducibility for these examples. Compare Horner's rule
with a direct sum of powers. Reducing each product needs d^2 base
products and d - 1 constant products by 7. The largest exponent 2d - 2
needs just one reduction. A degree 64 check needs 64 base products
for d = 1, 320 for d = 2 or 704 for d = 3 with this method.

Keep d = 3 as a cost candidate only. No guest extension is enabled.
The root argument does not prove challenge sampling, independence,
FRI soundness, zero knowledge, repeated use or any lifetime bound
for the protocol. Set the field and extension for the real verifier
only after checking the complete relations and their costs.

## Checked terms

Use the [public examples](../test/s4/accept.txt). Give every base
definition an explicit type. The local checker computes the operations
on closed values and on checked finite cases. It exports only scalar
answers that pass the [safety checks](SAFETY.md). It has no dynamic
byte, field, key or path entry convention.

| Type and terms | Check and result |
|---|---|
| Goldilocks, field, fieldWord | Use a Nat below p. Keep the full word on projection. Reject a large argument with FIELD_RANGE. |
| fAdd, fSub, fMul, fInv | Compute in the field. Only fInv returns a FieldReply. |
| encodeF, decodeF | Encode one field word. Decode to a FieldReply. A wrong length or an out-of-range word gives BadInput. |
| fieldStatus, fieldValue | Read the status. Use fieldValue only on Ok. A refused reply has no value to project. |
| Bytes k, bytes k (octets ...), joinBytes | Check every octet and the declared bound. Add bounds on a join. A bound above 1024 is invalid even for an empty value. Use joinBytes for long literals in the editor to stay within its tree depth limit. |
| byteCount, byteAt | Return the actual count. Require an Index at that count and return an Index 256. |
| Digest, digestBytes, decodeDigest | Require four canonical residues. Return a DigestReply on decode. Read digestStatus and use digestValue only on Ok. |
| sameDigest | Compare all 32 bytes. Canonical bytes alone give no proof of their origin. |
| hashBytes | Use literal tags 20, 21 or 22 and Bytes k with declared bound at most 512 (refusing larger bounds with BASE_BOUND). Frame the raw payload bytes (prepending format, checker and profile bytes for 21 and 22) and return a Digest. |
| hashFrame | Use literal tags 5, 20, 21 or 22 and Bytes k up to 1024. Parse one wire frame of the expected role and return a DigestReply. A wrong or malformed frame gives BadInput. |
| KeyWitness, keyWitness, publicKey | Require exactly 32 bytes at bound 32. Return the KEY digest. This test has no witness export operation. |
| Message, message, messageDigest | Use MESSAGE on the exact input. Accept only a bound at most 512. Return the digest in the Message role. |
| Opening, opening, Commitment, commit, commitDigest | Pair a Message with 32 coin bytes at bound 32. Hash the message digest and coins under COMMIT. Extract the public digest of the result. |
| checkOpening | Recompute the commitment. Return flagYes for equal bytes and flagNo for a different commitment. |
| DigestVec k, digests, digestAt | Check exactly k canonical digests, including the empty vector. Use an Index k to select one. A tree needs at least one item. |
| Root p k d, treeRoot, rootFor, rootDigest | Fix the tree purpose p, eligible count k and depth d. Compute a root, attach that context to a claimed digest, or extract its digest. A claim still needs a check. |
| MerklePath p k d, treePath, merklePath, pathBytes | Compute or supply the eligible index and exactly d canonical siblings. Serialize only a valid path. |
| checkPath, checkPathBytes | Check a typed path or its complete bytes against a root and payload. Return a PathReply. |
| pathBit | Return flagYes for Included or flagNo for Excluded. Refuse extraction on MalformedPath, Ineligible or WrongTree. |

Separate invalid terms from refused data. The checker rejects a
wrong type, an invalid static bound or an unsupported operation.
It rejects a projection from a refusal with BASE_REFUSAL even in
an unused component. A refusal on bytes is data. It has no default
payload. Compare the [exact refusal list](../test/s4/refuse/expect.txt)
with the tests in [bytes](../test/s4/bytes.lang),
[hash](../test/s4/hash.lang) and [tree](../test/s4/tree.lang).

### Tree argument

At row 0 the item at each eligible position i is
H(LEAF, purpose, i, payload[i]). Each other position has
H(PAD, purpose, i). A tree with one slot still has a LEAF.
At row j the ancestor index is floor(i / 2^j). Toggle its low
bit to select the sibling. That bit fixes left and right in the
NODE frame at level j. Division by two gives the parent index.
Induction on j gives the same row value for the path and the
builder. The root is the only value at row d. The verifier uses
no supplied direction bits. A root digest alone does not specify
k and d. The verifier must have the expected context.

Check the wire length, header, exact field lengths and shape.
Check all sibling words. Reject invalid data with MalformedPath.
Compare the claimed context to the expected context before testing
the index. Use WrongTree on a difference and Ineligible for an
index outside the eligible set. Only then hash the path and compare
the root. A different payload, sibling or root in the right context
can give Excluded. The test expects that result for its changes.
No test rules out collisions. A PathReply is an observation. An
asserted Included cannot authorize a signer or replace a proof.

The [tree check](../test/s4/merkle.c) builds separate full rows.
It covers all 109 allowed shapes and 694 eligible positions.
The [joint vector](../test/s4/keys.lang) checks the root, all
path bytes and inclusion against the independent calculation.
The mixed test payloads do not constitute a signer policy.

### Commitment argument

Start with m = H(MESSAGE, artifact). Use C = H(COMMIT, m, r).
The layout fixes the role and lengths. Two different artifacts
with the same m give a MESSAGE collision. Two different pairs
with the same C give a COMMIT collision. Thus binding requires
collision resistance for the specified hash and encodings.

Hiding needs a separate argument. Require fresh, independent,
unpredictable private r for every opening, even on a retry with
a new context. A claim based on a random oracle needs a bound
on guesses of r, including quantum queries and lifetime use.
Collision resistance alone does not give hiding. Reuse of coins
can reveal equality. A real holder must obtain coins from a
validated off-chain source and keep them out of public inputs.
This profile only checks shape and recomputation. Its
[opening examples](../test/s4/commit.lang) are public and repeatable.
They give no secrecy, proof of possession, blindness, signing
authority or side-channel protection. Never supply private data
to this checker or to the editor.

## Candidate comparison

Use the same layouts and change only the suite and its rules.
For MESSAGE use bytes 0 through 127. For a path use KEY with
k = 2, d = 1 and index 1. Use bytes 0 through 31 as the payload.
Use the LEAF at index 0 on bytes 32 through 63 as the sibling.
Give the verifier the payload, sibling and root. Check each
algebraic input word before the root test.

The [C test](../test/s4/compare.c) rotates the order of the three
[implementations](../test/s4/trial.c). Check each output with a
[second calculation](../test/s4/reference.c). Measure CPU time with
TinyCC on arm64 Darwin. Each time is the median of three batches of
128 complete operations. The [local EVM test](../test/s4/evm.c) uses
Geth evm 1.14.12. Each entry gives runtime bytes and execution gas
for one valid call. The [runtimes](../test/s4/runtime.c) check length
and return a status. MESSAGE also returns the digest. A wrong root
gives a negative answer. A wrong length or a noncanonical word gives
a refusal. Use a fresh process for each call. Exclude transaction,
deployment, storage, proof and network costs.

| Candidate | Message ms | Path ms | Message bytes / gas | Path bytes / gas | Products per message or path |
|---|---|---|---|---|---|
| Keccak-256 | 2.645 | 2.915 | 102 / 269 | 177 / 347 | 307200 |
| Rescue Prime Optimized | 128.029 | 132.840 | 9589 / 590609 | 10055 / 591227 | 2016 |
| Poseidon2 | 13.350 | 13.582 | 6635 / 126599 | 7101 / 127217 | 1416 |

The last column uses the [S1 product model](../probe/RESULTS.md#hash-comparison).
The MESSAGE frame has 136 bytes. LEAF and NODE have 53 and 89.
With padding each operation needs two Keccak permutations or
three field permutations. Count 24 times 6400 bit products for
Keccak. Count four products per seventh power and check an inverse
box by the forward equation. RPO needs 7 times 24 boxes. Poseidon2
needs 118. This gives 153600, 672 and 472 products per permutation.
The model omits the cost of linear relations, range and bit checks,
packing, memory, boundary rules, commitments and low-degree tests.
Actual RPO execution uses binary exponentiation for the inverse.
The EVM has a Keccak instruction. Neither the product count nor
this path verifier gives the cost of verifying a proof.

Keep Poseidon2 as the **provisional** suite for the local checker.
It has the lowest product count here and the lower measured costs
of the two field candidates. Keccak has the lowest execution cost
on both machines. Revisit the choice with a complete AIR, real
prover and verifier, contract limits and a security review of the
exact permutation, sponge, encoding and transcript. Four words have
less than 256 bits of capacity. Output length alone gives no
security level. Include classical and quantum collision, preimage,
multi-target and lifetime bounds. The two comparisons and the
legacy editor give no authority to fix a production suite.

The [S8 experiments](PROOFS.md) use the cubic candidate and suite 3
in the host only. The numbers above remain permutation comparisons.
The proof measurements include the transcript and authentication trees.
