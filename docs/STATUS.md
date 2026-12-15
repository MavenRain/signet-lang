# signet-lang status

S3 adds a local SQLite editor for checked definitions. Start with
the [compiler sample](../README.md#try-the-sample) or the
[editor sample](EDITOR.md#try-an-edit). The
[specification](../SPEC.md) and [decisions](PLAN.md#12-s1-questions)
also describe work for later slices.

## What works

- Store a checked program. Query its types, signatures, callers and
  dependents. Rename a definition or submit changes and repairs in
  one edit. The [editor tests](VALIDATION.md#s3-gate) cover a failed
  proof, writer conflicts, recovery and a one-file copy.
- Check [paired dimensions, faces and systems](COMPUTATION.md).
  Use dependent paths, composition, filling, Glue and computational
  univalence for small sets. Form local set quotients and truncate
  witnesses locally.
- Give [finite data](ADMISSION.md) by a fixed or supplied signature.
  Check bounds, reachability, observations and descent. Use
  [finite parameters and dimensions together](../test/s2/mixed.lang).
- Check [opposite products](HISTORY.md) and distinguish histories
  by forward and reverse observations. The signer model distinguishes
  orders when they change membership or the last reply.
- Check [source and lowering bounds](SAFETY.md) for scalar entries.
  Run the evaluator, inspect the intermediate form, submit a local
  result claim or compare Wasm exports. The [gate](VALIDATION.md)
  checks both accepted programs and refusals.

The [host probe](../probe/CAPABILITY.md) measures ten capabilities.
Separate fixtures test the twists, signer state transitions, Goldilocks,
hash costs, Wasm packaging, a public table check in a local EVM and
SQLite recovery. The fixtures add no compiler feature.

## Limits

Use the [admission limits](ADMISSION.md#limits-of-the-judgment).
The checker can refuse a safe program if it lacks a proof in this
fragment. Only checked scalar observations and scalar functions run.
The Wasm module needs a runner. The kit tests keep their old behavior
under a separate test adapter.

The [editor profile](EDITOR.md) uses one local hash suite. It has
one tested host. Transfer to a second system, power loss, libSQL and
Turso remain open. Never store keys or private signing data.

The signature base, signing protocol, standalone executable, contract
and execution proofs are future work.
Local result checks do not establish actual-call verification.
No gas limit, live chain or deployment has approval here.

## Next step

S4 covers the field, hash, digest, Merkle paths and commitment.
See the [protocol](PROTOCOL.md) and [slices](PLAN.md#11-slices).
Keep the [open items](../SPEC.md#9-open-items)
until their acceptance checks pass.
