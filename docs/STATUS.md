# signet-lang status

S5 checks [signature relations and command results](RELATIONS.md)
on public examples. Start with
the [compiler sample](../README.md#try-the-sample) or the
[editor sample](EDITOR.md#try-an-edit). The
[specification](../SPEC.md) and [decisions](PLAN.md#12-s1-questions)
also describe work for later slices.

## What works

- Check registration and public key order for 1 to 16 members.
  Bind the request to its policy, instance and abort authority.
  Check each share and combine all accepted indices in order.
  Check a presentation against a separate expected view. The
  [S5 gate](VALIDATION.md#s5-gate) checks both modes, five phases,
  eight commands, public replies, proposal replay and verified reads.
  Use the [threshold example](../test/s5/threshold.lang).
- Use canonical Goldilocks words, a trial Poseidon2 digest,
  bounded bytes and vectors, typed Merkle paths and an opening
  check. The [S4 gate](VALIDATION.md#s4-gate) compares independent
  arithmetic, framed vectors, refusals and scalar Wasm results.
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

Each [editor profile](EDITOR.md) uses one hash suite. Keep formats
1, 2 and 3 separate. There is no migration.
Transfer to a second system, power loss, libSQL and Turso remain
open. Never store keys, openings or private signing data.

The [comparison](BASE.md#candidate-comparison) measures local
calculations. It gives no final suite, proof parameter set, secrecy
guarantee or right to sign. The local checker evaluates synthetic
witnesses. It cannot issue a signature. The standalone executable,
contract, proof system and [security arguments](SECURITY.md)
remain open.
Local result checks do not establish actual-call verification.
No gas limit, live chain or deployment has approval here.

## Next step

S6 must supply T1 as one executable file with embedded Wasm.
Compare the evaluator with Node and Deno. Check the same inputs,
replies, state changes, events and refusals. Keep private data
outside public results. S7 must check and combine in a local EVM.
S8 and S9 must prove every run and call and check the proofs.
See the [protocol](PROTOCOL.md) and [slices](PLAN.md#11-slices).
Keep the [open items](../SPEC.md#9-open-items)
until their acceptance checks pass.
