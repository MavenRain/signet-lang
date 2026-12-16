# SQLite format and edit checks

The [editor](EDITOR.md) implements the [database rules](DATABASE.md)
for the bounded [checker](KERNEL.md). This page gives the argument
for each check. The [tests](VALIDATION.md#s6-gate) check consequences
of the argument on one host.

## Version and identity

The [schema](../src/db/schema.c) has application ID 1397175041 and
user version 1 for all formats. Fix the [profile](../src/editor/digest.h)
at build time. Each build uses one hash.

| File format | Frame | Suite | Checker | Profile | Executable |
|---|---|---|---|---|---|
| 1 | 1 | 243, Keccak-256 | 1 | 1 | signet-db |
| 2 | 1 | 3, Poseidon2 | 2 | 2 | signet-db-s4 |
| 3 | 1 | 3, Poseidon2 | 3 | 3 | signet-db-s5 |
| 4 | 1 | 3, Poseidon2 | 4 | 4 | signet-db-s6 |

The input uses the [protocol frame](PROTOCOL.md#bindings).
The first four bytes are `1, suite, purpose, 4`. The four fields are
format, checker, profile and payload. The first three values each
take one byte. Each field starts with its length in bytes. Lengths,
counts, positions and indices use unsigned 32-bit big-endian integers
unless specified otherwise. A hash takes 32 bytes.

| Purpose | Byte | Payload |
|---|---|---|
| CODE | 21 | Resolved definition |
| TYPE | 22 | Normalized signature |
| EVIDENCE | 11 | Body dependencies, verdict or failure detail |
| CHECKPOINT | 13 | Edit manifest, cursor or diagnostic input |
| STATE | 23 | Content root or name check |

The [format 1 hash](../src/editor/digest.c) absorbs 136 bytes per block. The
first byte of a lane has the lowest weight. Use suffix `01` in hex,
set the last padding bit and apply the 24 rounds. A full block needs
another block for padding. Take the first 32 output bytes in lane
order. Keep the raw and framed vectors below for format 1 only.
Formats 2, 3 and 4 use the [base rules](BASE.md#permutations-and-padding)
and a separate [identity check](../test/s4/editor.c). Each object
uses the editor payload limit. The guest artifact limit applies
only to the guest interface. All formats are local.
A change to a tag, field, checker rule, domain,
encoding, padding or profile requires a new version and a checked
migration. This editor refuses other versions. It has no migration
command.

Format 3 admits the public Site and bitmap operations and uses
the per-declaration work limit. Format 4 adds the public `Target`
and `Manifest` operations (including public `targetT2` manifests used
in S7) while keeping `policyManifest` and all private witness forms
excluded with `DB_PRIVATE`. S7 adds no kernel rule change and requires
no format 5. These rules change
the checker and bump format, checker and profile to 4.
Keep separate readers for formats 1, 2, 3 and 4. Each uses the original
language and work allowance for its version. An unchanged
source still needs new checks under a different profile. Reject a
version mismatch on open and on a cached read. The [format tests](../test/s6/store_cases.h)
change a site under a dependent manifest proof and verify rollback,
explicit repair, replay, rename and transfer.

For `def n : Nat := 41` the [byte fixture](../test/s3/identity.c)
has 125 bytes of CODE input and 20 bytes of TYPE input. With the
frame, the lengths are 148 and 43. An independent local Keccak
calculation with the S1 EVM test gave the same two results.

| Purpose | Digest |
|---|---|
| CODE | `0be9bb0f7cd537305b246662a881dcbe48c6ee7d11418bee7d6cfd958d9da4bf` |
| TYPE | `dcaa88d0d854a3706cb879746766b9feeda441b94d10392c82647631b2647618` |

### Definition bytes

Format 2 adds field and reply codes and a fixed block shape to
the [type diagram](../src/editor/diagram.c). Encode the shape as
four bytes. Use a kind byte, a two-byte bound or count, then five
bits for the purpose and three for depth. Use zero for unused parts.
Check the full normal value, including status, length and data.
The [reader](../src/editor/checked.c) checks the syntax again.
Refuse key and opening operations before constructing an object.
An edit can change a digest without changing its type. Recheck the
affected definitions, proofs and safety results at their new inputs.

The [encoder](../src/editor/checked.c) writes the format byte, a byte
for an explicit annotation, a field for the resolved type, a body
node, a field for the checked judgments and a field for the normal
type. The type field contains the source type tree or the inferred
core type if the annotation is absent.

Every source node starts with a length, a tag byte and an arity byte.
The length includes the tag and arity. The [tags](../src/editor/wire.h)
are fixed for this format.

| Tag | Payload |
|---|---|
| 1 local | Index 0 for the nearest binder. Count term and dimension binders. |
| 2 symbol | The fixed spelling of a primitive or grammar symbol. |
| 3 number, 4 level | Eight big-endian bytes. |
| 5 application | Function followed by argument. Preserve explicit type arguments. |
| 6 lambda | Optional domain, then body. The arity is 1 or 2. |
| 7 function, 8 pair type | Domain, then the type in the extended scope. |
| 9 global | CODE of an earlier checked definition. |

Leaf arity is zero. Other nodes have two children unless stated.
Grow the scope only for the right child of a binder. By induction
on the tree, consistent renaming leaves every index, domain, argument
and reference unchanged. A change of binding changes an index or a
resolved reference. Topological order gives a unique input hash for
each free use. No variable name, position in a file, pointer, machine
address or diagnostic goes into CODE. Two names for equal objects
can have different users. The member row therefore stores a second
sequence, the earlier member position of each global use in traversal
order. Each position must select the hash in the tree.

The scalar checker quotes a subterm type before it leaves scope.
Keep the typed annotation and body, including intermediate applications.
Core nodes have a length, `32 + kind`, a presence byte and the
inferred type when present. Keep indices, levels, child order and
operation data. This includes the operator, instance and field,
endpoint flags, both present endpoints and the argument vector.
The [core tags](../src/front/core.h) and fixed domain belong to this
checker version. A quoted trap cannot enter the file.

The kernel records the judgment kind and result for a term at its
preorder position, with the axes, fixed faces and finite ranks in
scope. Expand shared binder domains before numbering. The
[diagram encoder](../src/editor/diagram.c) records dimension and face
normal forms, types, charts and path endpoints. It numbers distinct
sorts by first use in the traversal. A nominal sort uses the hash of
its defining package and its slot. Use an alias to share one package.
Two distinct nominal packages with identical code in one program
would be ambiguous and are refused.

### Signatures and readback

Quote scalar types after evaluation. For a finite law, traverse its
checked domains and leaf types in rank order. For a type diagram,
express each chart relative to chart zero. A common change of
coordinates then cancels as in [grid equality](../src/kernel/grid.c).
Retain the data and maps for values and equivalences. Closed `Nat`,
`Flag` and `Type 0` use the same representation in all three checkers.
The checker must form a query type in the selected context. The
signature index selects TYPE candidates. Compare the actual normal
bytes. A query cannot supply a proof or install a definition.

The [decoder](../src/editor/decode.c) checks each field boundary,
arity, scope, index, tag and link. It reconstructs local binders
outside the user alphabet. It never imports a judgment as true.
The checker derives the omitted type, all judgments and the normal
form again. Re-encode the result and compare the whole byte sequence,
routes and hash. Thus a decoded accepted object has the original
bytes. Conversely, for an admitted source tree, decoding preserves
the child order, binding and free hashes by the induction above.
Checking that tree must give the same judgments within the profile.
The tests exercise both directions, including damage with a new hash.

## Dependencies and evidence

The [graph](../src/editor/graph.c) counts term and type uses separately.
For a definition D, take each direct target once and include that
target's previously computed dependencies. Deduplicate by content,
preserve first occurrence order and count repeated direct uses. Every
edge goes to an earlier definition. Induction on declaration order
gives all reachable bodies. An evaluation that follows globals can
only read such bodies or the fixed checker domain.

This is a conservative set. It includes unused branches and can cause
extra replay. Keep separate obligations for conversion, normalization,
totality, range, carry, nonzero divisors, finite admission, erasure,
lowering and resource bounds. A check with no applicable operation
passes vacuously. Mark equality judgments, paths, laws, descent and
algebras for proof and test replay. Contract edges refer to local
entries and checked command replies. No gas or actual-call proof
exists at this stage.

The [object check](../src/db/objects.c) compares CODE, resolved
syntax, inferred types, TYPE, normal bytes, dependency digest,
obligations, evidence and edges. Equal keys with different bytes
fail. Store bounds and the ordered intermediate program words for
checked entries. The [verdict](../src/db/manifest.c) binds the edit,
roots, position, obligation, object, type, body dependencies, checker,
profile and pass result. Store one row per required check. On replay
require all of them, with no extra row. A missing result, changed
body or incorrect version cannot justify reuse.

## Edit argument

1. Read a committed version. Parse the new text once. Decode old
   members for the rest. Check each new free use and reject a later
   declaration in the input. Use the old positions for retained uses.
   Select ready declarations in stable order. If work remains with
   no ready declaration, refuse the cycle.
2. Join the reverse index to live members of this namespace. The
   stored edges already include the closure. A mark per position
   gives one visit for hashing even when several roots reach a
   caller. Rebuild the program in dependency order. Compare code and
   type bytes outside the marked set before keeping their old hashes.
3. For an unchanged word term in the closure, [substitution](../src/editor/substitute.c)
   can copy its structural derivation. Require the same checker and
   profile. Check each redirected global at an equal type. For an
   alias of a word sort, also compare its value. For an arrow, check
   the new closed normal type against the old bytes. Variables retain
   their indices. The rules for literals, lambdas, application and
   the permitted word operations then preserve typing by induction.
   Compare the resulting type again. Copy no computed value or safety
   verdict. For dependent terms and all other cases, run the checker.
4. Recompute conversion, proofs, tests, admission, source bounds,
   erasure and lowering. Check each local entry against its source
   record. Compare all old and new normalized types. For a change,
   [follow old uses](../src/editor/revision.c) through the previous
   positions, including uses replaced by this submission. Require
   supplied repairs for all those dependents. A changed dependent
   type starts the same rule there. An unrelated name with identical
   old code does not require a repair.
5. The content root binds namespace, ordered hashes and routes. The
   manifest binds version, previous edit ID, both roots, the current
   root input, labels and declaration spans. Flush the pending ID
   before the writer lock. Under `BEGIN IMMEDIATE` check the schema,
   SQLite data version, local change count, namespace version, edit
   ID, root and member count. Refuse a conflict. Write objects, edges,
   members, verdicts, names and edit in one [transaction](../src/db/edit.c).
   A reader holds the old snapshot until it releases its lock.
6. A [rename](../src/db/rename.c) checks the source hash, destination
   and name rules under the same snapshot discipline. It updates one
   name, stamp and seal. The seal binds the namespace, label, revision,
   stamp, position and hash. No edge or caller changes. The largest
   live stamp is the version. Opening or refreshing a database can
   require a full audit. A rename on an audited snapshot uses index
   lookups and has no caller traversal.

## Bounds and recovery

| Resource | Local bound |
|---|---|
| Source, name, page | 1 MiB per input, 63 bytes per name, 64 results |
| Snapshot | 2048 definitions, 65536 distinct dependency rows before storage |
| Tree | Depth 256 (each argument in a curried application spine counts as one level; use `joinBytes` for long byte literals), 262144 visits per bounded traversal, 4 MiB per encoded buffer |
| Graph | 16000000 work units per bounded dependency pass |
| History | 256 code edits, 8192 member rows, 131072 edges across namespaces |
| SQLite | 32768 pages of 4096 bytes, 16 MiB row limit, 4096 KiB cache setting |
| Wait and work | 80 ms SQLite busy timeout, 250000 progress calls at 1000 VM instructions per call |
| Checking | 1 GiB per batch arena. The old and new batches can coexist. The [S2 limits](SAFETY.md) also apply. |

These are refusal limits. They do not promise that all maxima fit
together. Use [the guard](VALIDATION.md#s3-gate) for a process limit.
Use a local file system with correct locks and synchronization. The
editor requires foreign keys, DELETE journaling and FULL synchronization.
It requests full file synchronization. The operating system and device
must honor writes and locks.

On open or after an external change, [audit](../src/db/audit.c) the
schema, indexes, integrity, foreign keys and counts. Reconstruct every
edit. Compare its parent, manifest, roots, hashes, graph and verdicts.
Check for unused objects and missing or incorrect visible names. Discard
the cached program when the snapshot changes. On a failed write roll
back. If the outcome is uncertain, recover and look up the pending ID
in the audited history. Stop all users before [transfer](../src/db/copy.c).
Create the destination exclusively, synchronize it, compare the bytes
and open it independently.

These checks assume the checker, SQLite, the local file system and the
hash properties of the profile. The seals do not authenticate an author
or detect replacement of the whole file by an earlier valid copy. The
editor establishes no production hash, signature, proof, chain or
deployment approval.
