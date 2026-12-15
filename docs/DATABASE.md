# Typed definitions and edits

[Design lines 28 to 40](../design/DESIGN.md#L28) and Q1 require checked
signet-lang definitions. Use SQLite built with TinyCC under Q9.
These rules apply to all three local editor formats. The [editor guide](EDITOR.md)
gives the build, commands and limits. The [gate](VALIDATION.md#s5-gate) uses the
source checker. The [S1 database probe](../probe/RESULTS.md#database)
uses symbolic keys and a supplied graph for comparison.

## Identity and storage

Bind the [format, suite, checker and profile](STORAGE.md#version-and-identity).
Reject an incompatible file before use. Do not import a hash, proof
or safety verdict from another format. A future migration must
check all objects and their references under the new rules. No
editor accepts a migration. Use public definitions only. Keep keys,
private randomness, openings and signing state out of every table.

In format 3 store only the [public part](EDITOR.md#check-a-site)
of the new terms. An editor receipt identifies a change to a set
of definitions. It gives no signer receipt, caller authority,
chain checkpoint or proof of a protocol operation. An edit rollback
cannot restore a private capability.

- Use a versioned, canonical, length-delimited binary tree. Encode
  constructor tags, arities, ordered children, binder domains, universe
  levels, dimension terms and fully resolved inferred types. Use de
  Bruijn indices for bound variables and dimensions. Replace each free
  reference by its resolved definition hash. Include explicit type
  applications and all arguments that affect conversion or erasure.
  Exclude names, locations, formatting and transient diagnostics.
- Hash the tree under CODE with the fixed code format and suite ID,
  embedding the syntactic resolved type tree (with free references
  replaced by definition hashes). Separately resolve and normalize the
  definition's type under the checker version and profile, and hash
  those canonical normalized type bytes under TYPE for the signature
  index. Retain both the syntactic resolved type bytes and the
  normalized TYPE bytes. Compare bytes on a hash match. Reject a
  collision. Keep old objects readable by hash. Reject cycles and
  forward references before hashing. A different suite or encoding
  needs a checked migration.
- Store immutable definitions, syntactic resolved type bytes,
  profile-normalized type bytes, inferred subterm types, directed edges
  and a reverse index. Distinguish term, type, proof, test, contract,
  conversion, type-normalization, totality, range, erasure, lowering
  and resource-bound obligation edges. Record every unfolded body used
  to decide equality, normalize a type, or discharge any totality,
  range/carry, nonzero-divisor, finite-quotient admission, erasure,
  lowering/host-limit or worst-case step/memory/stack/gas resource
  obligation. Keep each obligation, body dependency digest, checker
  version, profile, proof result and edit identity with its before and
  after roots. A cache hit requires all of these identities.
- Map (namespace, name) to a hash in a separate unique index. On rename
  check the expected old hash and target availability. Change the name
  index only. This takes work independent of the caller count. It can
  still depend on the namespace index size and lock contention. Do not
  put keys, one-time state or private artifacts in this file.

## Transaction

1. Read one committed snapshot. Parse text once. Resolve references,
   infer and check changed input, then construct new objects in
   dependency order. Identify the live roots of the selected namespace.
   Use the reverse closure of old hashes across all recorded dependency
   and body-inspection edges (including conversion, type-normalization,
   totality, range, erasure, lowering and resource-bound edges).
   Retain historical roots without redirecting them.
2. Obtain a bounded writer lock. Revalidate the snapshot, checker and
   name heads. On a conflict refuse or recompute from a new snapshot.
   Keep changes private until commit. Use enforced referential checks,
   full synchronization, a rollback journal and an exclusive editor
   process or equivalent serialization of writers.
3. For definitionally equal types (matching profile-normalized TYPE
   bytes under the same checker version and profile, or checker
   conversion), redirect affected edges in new caller objects and
   update any syntactic resolved type references inside CODE. Rehash
   each affected caller once in dependency order and recompute its
   normalized TYPE hash if any body unfolded during type normalization
   changed. Reusing a caller's structural typing derivation after a
   valid substitution check covers typing only. Replay every affected
   conversion obligation and every totality, range/carry, nonzero-divisor,
   finite-quotient, erasure, lowering and worst-case step/memory/stack/gas
   resource-bound obligation whose checked derivation inspected or
   transitively depends on a changed body, and rerun every affected
   proof, test and contract. A stale, missing or failed obligation
   blocks this path. If substitution or re-normalization makes a
   dependent type not definitionally equal to its prior type, take the
   changed-type path at that point.
4. For a changed type, explicit or inferred, require an updated and
   checked version of every affected dependent. Resolve new references
   again where needed. Recheck obligations in dependency order.
   Reject a cycle, missing repair or old proof. Never commit an
   intermediate graph.
5. Commit the new nodes, edges, name heads, results and edit record
   together. On any failure roll back all of them. A reader keeps
   its old snapshot until release. A subsequent read sees one entire
   committed version. Return the definition hash or name, span, failed
   constraint or obligation, old and new types and a detail key. Keep
   successful and refused editor actions separate from target calls.

For example, let amount have type Nat. A proof discharges
`amount + 1 = 42` at 41. Changing the body to `40 + 1` preserves the
type and the proof still succeeds. Changing it to 40 also preserves
the type, but the same proof now compares 41 and 42. A type-only cache
would accept a false claim. The [actual failed check](../probe/s1/after.lang)
must roll back the complete transaction.

## Queries and transfer

| Query | Keys and result |
|---|---|
| Callers | Select immediate incoming term edges by target hash. Include source hashes, names and edge kinds. |
| Dependents | Traverse the reverse index transitively over all edge kinds with a visited set. Give the affected obligations and paths to the selected root. |
| Type | Resolve a name at a snapshot or take a hash. Return the syntactic resolved type tree, its profile-normalized TYPE bytes and optional inferred subterm types. |
| Matching signature | Resolve and normalize the query type with the same checker version and profile. Search the normalized TYPE hash index and compare canonical bytes. Return exact matches with names and hashes. |

Fix namespace, snapshot, sort order, page limit and continuation on each
query. Keep a historical query explicit. A stale continuation must fail.

After an interruption open the original file with its journal present.
Finish recovery and check the schema, integrity, foreign keys, hashes,
checker version and visible roots. Reconcile an uncertain commit by
edit identity. Close all writers and readers before export. Require no
needed journal, WAL or shared-memory side file. Copy that one closed
file and open it alone. Test on a second system before claiming
portability. Keep libSQL and Turso compatibility open.
