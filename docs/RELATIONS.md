# Local signature relations

Use only public test inputs. The checker evaluates bounded witness
relations. It has no signing or proof service. Keep the
[proof requirements](PROTOCOL.md#statements-and-verification) for S8
and S9. No stored flag can establish a relation.
See the separate [security obligations](SECURITY.md) for assumptions,
party views and required arguments.

## Encoding

Use the [S4 frame](BASE.md#bytes-and-roles), version 1, suite 3.
Keep every old purpose and layout. Each new hash input has at most
1024 bytes, including the frame header and lengths. Use big-endian
order. In the following tables, a number is an unsigned integer in
four bytes. A digest has four canonical Goldilocks words in 32 bytes.
Use exactly 32 bytes for a test witness. Check each length and the
end of the frame. Use a new version or suite to change a binding.

The [schema](../src/base/hash.c) admits only the declared field
shapes. It checks each available bound. Use the relation to check
the other bounds and the meaning of each field. For example, RECORD
contains no n. Check its bitmap against the registered n before
computing that hash. In the editor, the object roles for EVIDENCE
and STATE have four fields. The protocol uses three and ten
respectively. Keep the grammars separate. The first four bytes
distinguish all these roles. Preserve the S4 byte grammar.

| Purpose | Ordered fields |
|---|---|
| POLICY 28 | Registrar, first issuer, second issuer, n, t, KEY root K |
| REGISTER 24 | POLICY digest, registrar, index, key digest, K |
| POSSESSION 29 | Key witness, REGISTER digest |

Use one or two authorized issuers. The registrar and first issuer
have positive IDs. Zero in the second field for issuers means absent.
Otherwise the second ID must exceed the first. The registrar must
match the caller at setup. This local comparison assumes that the
host supplies the caller and the expected policy independently.

Use 1 to 16 members and 1 <= t <= n. Supply each index in order
from 0 to n - 1. Check that each key is the KEY hash of its witness
and differs from every previous key. Use the least possible depth
for K. The [KEY tree](BASE.md#tree-argument) binds the order. The
REGISTER statement selects one key and index under that policy.
Check a possession claim by computing KEY and POSSESSION with the
same witness. A proof for a request needs a separate relation.
The test assumes no link between distinct keys and distinct people.

## Requests

Use a program digest and mode 1 for a chain instance. Its chain
and contract IDs are positive. For offline mode 0 use chain 0 and
a positive local instance ID in place of the contract. Use 1 to 4
retained IDs and 1 to 4 completion leaves. Set the two caps
independently. These are local bounds. The program digest must
identify the expected program and its resource and verifier manifest
before a target can use it.

| Purpose | Ordered fields |
|---|---|
| INSTANCE 30 or OFFLINE 27 | Program digest, mode, chain, contract, ID cap, leaf cap |
| REQUEST 7 | The six instance fields in order, instance digest, policy digest, K, n, t, issuer, ID, deadline, C, abort authority |
| ISSUE 25 | REQUEST digest B, instance digest, policy digest, issuer, C |
| ABORT 26 | B, instance digest, issuer, ID, abort authority |

Use one unsigned word of four bytes for each number in this table.
Use positive issuer and abort IDs. A request can name an unauthorized
issuer. Refuse that issuer at dispatch. Recompute the instance digest
in its mode, then B. Compare all public fields to the expected scope.
Independently check the caller and issuer policy. Recompute C from
the MESSAGE digest and the 32 opening bytes. Check the ISSUE statement
on that same B and C. The opening is a separate local witness.
Do not include it in a request.

A reviewer can use `checksLiveIssue` with the policy, independently
authenticated state digest, read result, current height, request and
ISSUE digest. Reconstruct the read for this issuer and ID. Require
an Open slot with this B below its deadline. Recompute ISSUE. Only
an authorized and checked Issue transition can create such an Open
slot from the initial state. This argument requires an authenticated
history. An arbitrary self-consistent state cannot establish it.
The reviewer receives no opening. The later reviewer also needs the
actual ISSUE proof.

## Shares

Use the following fields. The path is the complete S4 KEY path
envelope. This includes the purpose, n, depth, index and every
ordered sibling. Use the same unsigned four-byte numbers.

| Purpose | Ordered fields |
|---|---|
| RESPONSE 8 | Key witness, B, index |
| SHARE 9 | B, instance digest, policy digest, K, n, t, issuer, ID, deadline, abort authority, C, ISSUE digest, index, key digest, RESPONSE digest, path |
| PARTIAL 31 | B, index, key digest, RESPONSE digest, SHARE digest, ISSUE digest, path |

Require the expected policy and instance. Check the issuer. Use
the wire index as a number until dispatch. Check eligibility before
indexing the key list. Require the same index on the path. Use
[the tree check](BASE.md#tree-argument) under K. Compute KEY and
RESPONSE with the same witness. Compare all fields of the claim,
including the SHARE input to the later proof transcript. PARTIAL is
the public receipt for this local claim. It cannot prove knowledge.
The private witness check must still run. The holder needs the
partials, including the paths, in addition to the receipts.

## Threshold

Bit i is bit i modulo 8 in byte floor(i / 8). Use the low bit
first in each byte. Use exactly ceil(n / 8) bytes. Set every bit
at or above n to zero. Count the other set bits to get k.

| Purpose | Ordered fields |
|---|---|
| EVIDENCE 11 | B, k, one field of k consecutive PARTIAL digests |
| COMBINE 10 | B, K, n, t, k, bitmap, C, EVIDENCE digest |
| RECORD 12 | B, K, t, bitmap, C, EVIDENCE digest |

The three fields of EVIDENCE differ from the four editor fields.
Check t <= k <= n and require exactly k supplied entries. Scan
the set bits from 0 to n - 1. At each bit require its share as
the next entry. Check that relation before keeping its PARTIAL
digest. A missing entry, repeated index or extra entry fails.
Compute all three hashes. Compare the complete certificate for
verification. Keep the ordered shares and paths for the holder.

In the [batch check](../src/protocol/share.c), build the tree from
the registered keys once. At level j, path i takes the sibling at
`(i >> j) xor 1` before the row changes. Each parent hashes the
same two children in the same order as an individual path. Induction
on the level gives the same root and all the same path bytes.
Compare each supplied path in full. Use the one instance and ISSUE
for this B. Recompute every KEY, RESPONSE, SHARE and PARTIAL.
There is no unchecked suffix when k exceeds t.

Save the public partials separately. With the current anchor, match
all deliveries to distinct set bits. Compare each binding, ISSUE,
public key, complete path, challenge and receipt. Then return the
partials in order. A missing partial prevents recovery. Use
`checksDelivery` at Done to reassemble the certificate from the
stored receipts and compare RECORD and all certificate bytes.
To get the chain path, place each record at its completion position.
Check the resulting root. The holder can do these public operations
without any member's witness. Recovery assumes the earlier checks
of all k shares. Never use recovery to authorize a share or a write.

## Presentation

| Purpose | Ordered fields |
|---|---|
| PRESENT 14 | Instance digest, policy digest, mode 1, m, audience digest, challenge digest, count, CHECKPOINT root |
| OFFLINE_PRESENT 32 | Instance digest, policy digest, mode 0, m, audience digest, challenge digest |

Use the six instance fields, then the policy, message, audience
and challenge digests in the public product. Append the count and
root only for mode 1. Use 180 bytes offline and 216 bytes on chain.
Get the expected product independently. The host must authenticate
the batch and its count. Use 1 to the leaf cap for the count and
the least possible tree depth. Keep the path and record private.
Require the same request for the commitment opening, all shares,
the certificate and the record. Check the path to that record under
the expected root. In mode 0 omit the path. Refuse a mode change.
The public hash names the statement. It cannot prove the statement.
The verifier must get and consume a fresh challenge outside this
pure relation. Check the private relation only with test inputs.

## Public state

| Purpose | Ordered fields |
|---|---|
| CHECKPOINT 13 (empty only) | Instance digest, count 0 |
| SLOT 33 | B, phase, position, bitmap, k, k consecutive PARTIAL digests, record digest |
| STATE 23 | Instance digest, policy digest, K, n, t, ID use, reservations, completion count, checkpoint, consecutive SLOT digests |

For SLOT, use a zero position and a zero digest before completion.
Use positions from 1 to the completion count after completion. Keep
each position unique. For the tree use the position minus 1 as the
leaf index. Use the CHECKPOINT tree of the least depth for a nonempty
batch. In each slot use the exact bitmap length for n and order
the receipts by the set bits. Keep slots in issue order. Use one
field for each digest vector, with zero bytes for an empty vector.
Reserve one leaf for each Open request. Retain every ID.

Use phases Empty, Open, Done, Aborted and Expired in order from 0.
Use reply codes OK, BadInput, WrongRequest, Closed, Late, Early,
Denied, NotMember, Duplicate, Missing, Full, BadOpening, BadProof
and StaleState in order from 0. The write set has bits 0 to 3 for
the slots, 4 to 7 for completed leaves and bit 8 for the header.
The header contains the site, policy digest, K, n, t, three counts,
checkpoint and state digest. Use one bit per position. On refusal
set no bit. Give the original state and no event.

Use 200 bytes for the ledger header. In each active slot store
issuer, ID, deadline, abort authority, C, B, phase, bitmap, position,
RECORD and the receipts in the [ledger order](../src/protocol/ledger_bytes.c).
The size is 120 plus the bitmap width plus 32k. The largest ledger
uses 2736 bytes. A local Step has 16 more bytes for the code, slot,
write set and event count as four numbers. Its event is determined
by the completed slot. Check the shape, active positions, blank
unused fields, request bindings, records, checkpoint and state digest
at readback. The public reply has a separate encoding below.

## Command bytes

Use the four header bytes and length prefixes of frame 1, suite 3.
These are command products, not hash inputs. Use at most 6190 bytes.
The tags start at 40 and follow this table. Check the tag, count,
lengths, all fields and the end before dispatch. Do not send Present
to a contract. Never put a private witness in these products.

| Tag | Command | Fields |
|---|---|---|
| 40 | Issue | Request, ISSUE digest |
| 41 | Share | Request, share |
| 42 | Combine | Request, certificate, share list |
| 43 | Abort | Request |
| 44 | Expire | Request |
| 45 | Read | Scope |
| 46 | Present | Request, public product, presentation digest |
| 47 | Verify | Public product, presentation digest |

Use the six instance fields in order for the 52-byte site. Scope
uses that site, policy digest, issuer and ID. The request product
uses site, policy digest, K, n, t, issuer, ID, deadline, aborter,
C and B in 204 bytes. A share uses the unsigned index, B, ISSUE,
key digest, response, SHARE digest and the full path. A share list
starts with a count from 0 to 16. Prefix each share with its length
in four bytes. A certificate uses n, t, k, the exact bitmap, B, K,
C, EVIDENCE, COMBINE, RECORD and the k ordered PARTIAL digests. The
largest list is 5252 bytes. The largest certificate is 718 bytes.

Decode the index without testing eligibility. A noncanonical field
or unused bit gives BadInput. Compare the site, policy, issuer scope,
request binding and expected verifier context before phase checks.
Use WrongRequest on mismatch. For Issue test authority after the
deadline. For Share check the public key at the index before the
duplicate test. A different proof attached to a well-formed public
request cannot change the bound context of the slot.

## Public replies

Compare output bytes only with a result from a checked call. The
result does not prove the call. Use one byte for the case. For a
refusal use just its nonzero code. Do not encode a private opening
error or a Present result. For success use zero and a frame with
version 1, suite 3, the command tag plus eight and one field.
The field has a four-byte length. Use these exact payloads.

| Operation | Field |
|---|---|
| Issue | Issuer, ID, B, current bitmap |
| Share | Current bitmap |
| Combine | Certificate for the saved record |
| Abort or Expire | Phase in one byte |
| Read | Selected slot number or zero for absence, then the public ledger |
| Verify | One byte with value 1 |

Use at most 2749 bytes. An authenticated read also needs the original
Read bytes and an independent current state digest. Decode the ledger,
rehash it and repeat the lookup. Do not accept an output tag as proof.

## Before a write

| Purpose | Ordered fields |
|---|---|
| CALL_PART 34 | Part index, byte string of 1 to 512 bytes |
| CALL 35 | Total length, part count, consecutive CALL_PART digests |
| EVENT 36 | Issuer, ID, K, t, bitmap, C, RECORD |
| PROPOSE 16 | Instance digest, policy digest, old state digest, command tag, caller, height, CALL digest, next state digest, code, selected slot, write set, event count, EVENT digest |

Use full 512-byte parts except for the last part. Start indices
at zero. Use at most 13 parts for a command. Use slot numbers 1
to 4. Use the zero digest for no event.
Bind the exact call bytes, including every partial. Use only a
successful candidate write for PROPOSE. The input names the call
without the proof of that same call.

Replay the candidate from the current state. Refuse stale state
before a bad proposal. Compare all fields, the whole next state and
the event. For a read, check the whole public state against an
independent authenticated digest. Repeat lookup to check presence
or absence. These are local checks. The target still needs an
authenticated host, a check before each write and a proof for every
actual result, including a read or refusal.

## State argument

Start with zero slots, reservations and records. Apply the
[refusal order](PROTOCOL.md#total-transitions) before deriving any
effect. Check bytes, bound context, phase, time, authority, member,
duplicate or count and space, then evidence. For a write check the
old digest, then the proposed effect. Keep an untrusted wire index
as a four-byte number until the member test. Test it against n
before a shift or array access. For example, an index of 4294967295
in a well-formed share gives Closed outside Open, Late at the
deadline and NotMember in live Open.

Let u count retained slots, r count Open slots and c count Done
slots. Require distinct pairs of issuer and ID in this instance.
Require u at most the ID cap and r + c at most the leaf cap.
Require one completion position for each number 1 through c.

| Checked step | Change to (u,r,c) | Preserved fact |
|---|---|---|
| New Issue | (+1,+1,0) | Test both caps first. Insert one new pair, empty bitmap and no record. |
| Same live Issue | (0,0,0) | Require the same B, authority and proof. Return the current receipt. |
| Share | (0,0,0) | Set only an eligible clear bit after checking the relation. Store just its receipt at that index. |
| Combine | (0,-1,+1) | Match all receipts. Move the reservation to the next position. Store and emit the one completion. |
| Abort or Expire | (0,-1,0) | Release one leaf. Retain the pair, B, mask and receipts. |
| Pure operation or refusal | (0,0,0) | Preserve the complete state. Set no write bit and return no event. |

Only Issue can create a slot. No step returns a terminal slot to
Open. Thus the table preserves the bounds and uniqueness by induction.
Combining twice would require a second Open phase. A read can
return absence without taking capacity. A late request stays Open
until Expire succeeds. Use a new context if the instance is full.

Use Present locally at Done. Also allow an independent completed
offline certificate when no slot exists. Check the record and its
position for a chain presentation. Check Verify in every phase
against an independent expected view. Neither operation writes.
Avoid exposing an opening error through Verify. Do not infer
success from a timeout.

## Repeated use

Use purpose DRAW 37 with one 32-byte string for the private test
history. Never export that history. Reserve a new stream for each
proof attempt, even on retry or failure. Compare its digest with
all previous draws, including opening draws. For a live retry only,
keep the same opening under the same B. A new B needs a new
opening. Stop at 32 reserved draws. Treat an unavailable source or
repeated draw as a local refusal. A public trial uses at most 16
attempts. These tests use fixed patterns. They cannot show entropy,
independence, safe recovery or freedom from side channels.

## Work bounds

Use one plus the integer quotient of the framed byte count by 56
for the permutation count. This includes padding at an exact
multiple. Charge 32768 work units per permutation. For a tree of
width w, each of the w leaves or pads costs one permutation. The
w - 1 internal nodes cost two each. Use the least power of two
that covers the eligible count. The following upper bounds cover
the indicated relation, before reading and writing kernel values.

| Relation | Permutations | Derivation |
|---|---|---|
| Public policy P | 3w | Tree and two for POLICY |
| Registration | P + n | One KEY per index and pairwise byte comparisons |
| Possession under P | P + 6 | KEY, REGISTER and POSSESSION |
| Instance, B, opening | 2, 7, 2 | B includes the two for the instance. |
| ISSUE, ABORT | 12, 12 | Recompute B and instance and hash the fields. |
| Checked issue | P + 21 | P, B, COMMIT, ISSUE |
| Single checked share | P + 50 | P, B, ISSUE and at most 31 for KEY, path, instance, response, challenge and receipt |
| Certificate | P + 30 + 20k | B, shared instance, ISSUE fields and three final hashes use at most 7 + 2 + 3 + 18. Each selected key adds at most 1 + 2 + 10 + 7. |
| Presentation | P + 44 + 20k | Add COMMIT, statement with instance, and a path of depth at most two. |
| One public ledger | 18 + 19u + 18c | Instance, header and checkpoint take at most 18. Each slot takes B and at most 12 for SLOT. Each Done slot also checks the three certificate hashes. |
| Public recovery | Ledger + 2P + 30 + 17k | Check the state and policy. Rebuild the paths, request and certificate. Check SHARE and PARTIAL for each delivery. |
| One proposal | 2 + 10q + 8 + 4 + 6 | Instance, q call parts, CALL, optional EVENT and PROPOSE. Use q at most 13. |

Rebuild the old state and policy before use. Charge for each new
state and for each recheck. The kernel also charges for packing,
reading, comparisons, the input terms and any output validation.
For example, reading a certificate checks its three bindings before
the batch check. The exact ledger charge uses the actual bit counts.
See [ledger checks](../src/kernel/steps.c) and the
[relation rules](../src/kernel/protocol.c). The 40000000 units
apply to each declaration in the current profile so single atomic
transitions up to 16 members and 4 slots fit. A larger compound
term can exhaust the allowance even when all its individual operands
fit. Refuse the declaration before lowering. The [measurement](../test/s5/cost.c)
checks the charge against calls to the permutation in each accepted
S5 program. It gives no bound for a target implementation.

For a local C call, assume addressable input slices of the specified
length, separate result storage and enough host memory. The largest
ledger has four slots. Each slot has at most 16 receipts. A lookup
scans at most four slots. The policy check compares at most 120
pairs of keys. A single path has at most four siblings. A batch
checks at most 16 paths. A state rebuild also checks at most four
records. Use the [safety limits](SAFETY.md) for parsing and static
evaluation. See [validation](VALIDATION.md#s5-gate) for local results.
