# Store and edit checked definitions

Use `build/signet-db` for format 1. Use `build/signet-db-s4` for
format 2 with the [local base profile](BASE.md). Use
`build/signet-db-s5` for format 3. Use `build/signet-db-s6` for
format 4 with public [target T1 manifests](T1.md). Each editor
checks definitions with the [compiler](KERNEL.md). It stores immutable
objects, their dependencies and the results of the checks. A namespace
gives names to the objects in one program.

Use public test data only. Never enter a key, a seed, one-time state or
a private signing artifact. The file retains old definitions. A rename
does not remove data. The editor has no signature or contract command.
It does not contact a service.

## Build the editor

Use a clean source tree and the [tested tools](../PIN). The example
uses a read-only directory `../sqlite` with the SQLite 3.54.1
amalgamation. Set `SQLITE_DIR` to its actual path. The SQLite source
has a public domain dedication. This repository does not include it.
Use the two [source checksums](../probe/RESULTS.md#replay). The
[input list](../test/s3/inputs.sha256) gives the SHA-256 values in
order for `sqlite3.c`, `sqlite3.h` and `domain/domain.lang`.

```text
make editor SQLITE_DIR=../sqlite
make check-s3 SQLITE_DIR=../sqlite
```

Make uses `shasum`, `cut` and `cmp` to check the inputs. TinyCC builds
the editor in C99 mode. It builds SQLite with these options.

```text
-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0
-DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC
```

On open, the editor checks the library version, the source ID in the
header and library, and the options. Use a single thread per process.
Use separate processes to run commands concurrently. See the
[gate](VALIDATION.md#s6-gate) for the host, guard and full test.

## Check a public digest

Use the same SQLite inputs for the second build. Start in an empty
test directory or use a new file name under `build`. Run from the
project root.

```text
make editor-s4 SQLITE_DIR=../sqlite
build/signet-db-s4 init build/digest.db
build/signet-db-s4 edit build/digest.db sample 0 test/s4/hash.lang
build/signet-db-s4 type build/digest.db sample 1 dig
build/signet-db-s4 match build/digest.db sample 1 Digest 4
build/signet-db-s4 check build/digest.db
```

The edit checks the digest of three bytes. The signature search
finds `dig`. All editors use the commands below. Keep their files
separate. Each rejects the other formats. There is no migration
command. Keep a format 1 file with its format 1 reader.

Format 2 refuses key witness and opening operations with `DB_PRIVATE`,
including their use inside a proof. Never enter private bytes under
any other type. The checker cannot infer whether bytes are secret.
The [synthetic commitment](../test/s4/commit.lang) and
[key test](../test/s4/keys.lang) are for the compiler only.

## Check a site

For format 3 use the same pinned inputs and a new file. Replace
`/path/to/sqlite` with the absolute directory of the two files.
Run the commands separately from the project root.

```text
make editor-s5 SQLITE_DIR=/path/to/sqlite
build/signet-db-s5 init build/site.db
build/signet-db-s5 edit build/site.db sample 0 test/s5/public.lang
build/signet-db-s5 type build/site.db sample 1 onChain --inferred
build/signet-db-s5 match build/site.db sample 1 Site 4
build/signet-db-s5 check build/site.db
```

The signature query finds `onChain` and `offline`. The
[program](../test/s5/public.lang) checks different instance
digests and the exact width and population of a public bitmap.
The bitmap gives no evidence of approval.

Of the new protocol operations, use only `Site`, `chainSite`,
`offlineSite`, `instanceDigest` and `hasQuorum`. Format 3 rejects
the other protocol operations, commitments, key and opening
operations, and the local ticket operations. The editor checks
the complete syntax before storage. It also checks query types.
Expect `DB_PRIVATE` even under a projection, binder or proof.
Keep arbitrary private bytes out of names and public data.
An edit cannot issue a request, sign or call a contract.

## Check a manifest

For format 4 use the same pinned inputs and a new file. Run the
commands separately from the project root.

```text
make editor-s6 SQLITE_DIR=/path/to/sqlite
build/signet-db-s6 init build/manifest.db
build/signet-db-s6 edit build/manifest.db sample 0 test/s6/t1_chain.lang
build/signet-db-s6 match build/manifest.db sample 1 Manifest 4
build/signet-db-s6 check build/manifest.db
```

Format 4 adds the public target and manifest forms (`Target`,
`targetT1`, `targetT2`, `Manifest`, `publicManifest`, `manifestDigest`
and `checksManifest`). It refuses `policyManifest` and every private
S4 and S5 form with `DB_PRIVATE`. Keep formats 1, 2, 3 and 4 separate.
Each build rejects the other three formats without migration.

## Try an edit

Run one command at a time at the project root. Use a fresh file in
a private directory. The example uses `build` for test data only.
A clean build can remove it. Keep work that you need outside `build`.

```text
build/signet-db init build/sample.db
build/signet-db version build/sample.db example
build/signet-db edit build/sample.db example 0 probe/s1/before.lang
build/signet-db type build/sample.db example 1 amount --inferred
build/signet-db dependents build/sample.db example 1 amount 4
build/signet-db edit build/sample.db example 1 probe/s1/after.lang
build/signet-db version build/sample.db example
build/signet-db edit build/sample.db example 1 probe/s1/same.lang
build/signet-db match build/sample.db example 2 "Eq Nat 42 42" 4
build/signet-db check build/sample.db
```

The initial version is 0. The first edit stores `amount` and
`okAmount` at version 1. The proof refers to `amount` in its type.
It is a dependent. The list of immediate term callers is empty.

Expect exit 1 for `after.lang`. At 40 the left side of the equality
is 41. The checker reports `TYPE_REFL` at `okAmount`. The version
stays at 1. The last edit uses `natAdd 40 1`. The equality now holds
and the version becomes 2. The signature query finds `okAmount`.

## Commands

Start each command below with `build/signet-db`. Use a local file
path. Use 1 to 63 ASCII letters, digits, hyphens or underscores for
`NS`. Use decimal integers without leading zeros and 64 lower-case
hex digits for a hash. Exit 0 indicates success, 1 indicates refusal
or a file error, and 2 indicates incorrect command arguments.

| Command | Result |
|---|---|
| `init FILE` | Create a new private file. Never replace an existing file. |
| `check FILE` | Open for reading and check all retained edits. |
| `version FILE NS` | Get the current version. An unused namespace has version 0. |
| `edit FILE NS V INPUT.lang` | Add or replace the definitions in the input at version V. Retain all other definitions. |
| `detail FILE NS V INPUT.lang KEY` | Reproduce a source refusal with the same input and key. Open for reading only. |
| `rename FILE NS V FROM CODE TO` | Check the current CODE hash of FROM and the availability of TO. Change one name and advance the version. |
| `type FILE NS V NAME [--inferred]` | Get the code and type hashes, the resolved type and its normal form. Add the subterm judgments on request. |
| `history FILE NS V CODE [--inferred]` | Get the same data and the full tree at the latest retained occurrence of CODE in NS. |
| `callers FILE NS V NAME LIMIT [CURSOR]` | Get direct term callers of the object. |
| `dependents FILE NS V NAME LIMIT [CURSOR]` | Get all live dependents, obligation kinds and a path of hashes from each dependent to the object. |
| `match FILE NS V TYPE LIMIT [CURSOR]` | Check the type expression. Get all definitions with the same normalized signature. Quote a type that contains spaces. |
| `recover FILE` | Open the original for writing, allow SQLite to finish recovery and check the result. |
| `receipt FILE NS EDIT_ID` | Check for a particular committed edit, even after a later edit. |
| `copy FILE NEW_FILE` | Check a closed source. Copy, compare and check the new file. |

Use the current namespace version for V, also for `history`. A type
result gives the code edit version. A rename advances the namespace
version only. A history result uses the name at the code edit. It does
not list renames. Type trees, normal forms and judgments use hex bytes.

Choose a page limit from 1 to 64. Results use ascending binary name order.
An empty result has count 0. For the next page, append the complete
value after `next` to the same command. A cursor binds the namespace,
edit, root, version, ordered name seals, query kind, query text, order,
limit and offset. Restart after a change. Callers and dependents use
the target hash. Two names for the same object give the same search.
The path follows direct edges. Each step goes to an earlier definition.

## Change a program

Supply one or more `def` declarations in dependency order. An earlier
definition can refer to a name in the current snapshot. Within the
input, declare a replacement before its users. Use a type annotation
when the checker needs one. The editor can infer a scalar definition
such as `def amount := 41`. It refuses a cycle or a forward reference.

For a body change, submit just the new definition. The editor follows
the reverse dependencies. If a type changes, include repairs for every
dependent in the same submission. This includes changes to inferred
types and changes after normalization. A valid repair can repeat the
old text if the new checks pass. The editor never installs part of
the submission.

On success, `parsed` counts the submitted definitions. `hashed` counts
new or affected positions. `reused` counts structural substitutions.
`replayed` counts definitions in the checked program. A failure gives
a constraint and, when available, a definition, span and type hashes.
The span uses line, column and width. It marks the declaration or the
input error. A missing repair names the absent dependent and gives the
type change that requires it. A dash indicates an unavailable type.
Use `detail` before the next change for the available normal forms.
The key binds the refusal, input bytes, namespace, code edit, version
and live names. A refused edit adds no object or history row.

## Recover and transfer

Keep the `pending` ID from the edit output. It precedes the writer
lock. Only `committed` confirms a commit. If the reply is lost, stop
writers. Leave the original file and journal together. Run `recover`,
then `receipt` with that ID. An absent edit gives `DB_UNCOMMITTED`.
Check the current version and names before another submission. For
a rename, check the two names, version and hash directly.

Stop all readers and writers before `copy`. Keep them stopped for the
whole operation. Use a fresh destination in a private directory.
Do not use a path that ends in `-journal`, `-wal` or `-shm`. Do not
move a journal or discard one to make a transfer pass. The copy must
open alone. A failed copy can leave an incomplete file. Keep the
original and use a different new destination after recovery.

The [database rules](DATABASE.md) give the invariants. The
[format and checks](STORAGE.md) give the derivation, implementation
limits and remaining assumptions.
