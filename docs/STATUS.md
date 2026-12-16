# signet-lang status

S7 builds [target T2](T2.md) for local offline EVM (`Cancun`, Geth
`evm 1.14.12-stable`) alongside [target T1](T1.md) (`NAME.mjs` with
embedded validated Wasm 1.0 for Node and Deno, plus a separate WASI
module for comparison), and S8 adds an experimental off-chain C
STARK/FRI proof prototype ([PROOFS.md](PROOFS.md)). Start with the
[compiler sample](../README.md#try-the-sample) or the
[editor sample](EDITOR.md#try-an-edit). The
[specification](../SPEC.md) and [decisions](PLAN.md#12-s1-questions)
also describe work for later slices.

## What works

- Prove and verify experimental off-chain S8 STARK/FRI claims in C for
  `ISSUE`, `SHARE`, batch presentation and bounded protocol execution
  (`make check-s8`, `build/t1-verify --s8-issue` and `--s8-share`,
  byte-identical proofs across TinyCC and Clang). See
  [PROOFS.md](PROOFS.md) for current proof sizes, privacy and soundness
  limits.
- Emit deterministic [target T2](T2.md) EVM creation and runtime
  bytecode, JSON ABI, explicit storage layout, `Completed` event schema,
  static audit stats and Cancun worst-case gas bounds (`signet-t2-v1`
  JSON bundle or raw runtime hex with `--runtime`). Refuse conflicting
  flags, uncovered scalar entries, `targetT1` or `offlineSite`
  manifests, missing or mismatched policies, unproven caps or gas above
  30,000,000 before emission. Audit every image for EIP-170/EIP-3860
  caps, zero `REVERT`/`INVALID`/`SELFDESTRUCT`/external calls/dynamic
  jumps and bounded stack and memory (`20,480` B peak). Guard entry
  `CALLVALUE == 0` (with `zero_value_host_precondition: true` in the
  bundle) and `block.number <= UINT32_MAX`, run all seven public
  on-chain entries (`issue`, `share`, `combine`, `abort`, `expire`,
  `read`, `verify`) in local Geth `evm 1.14.12-stable` with exact
  S5/T1 reply parity, zero secrets on chain, `PROPOSE` checks
  (`StaleState` before `BadProof`) before writes or logs, verified
  worst-case 16-of-16 gas (`21,322,808` tx gas vs `25,981,872` bound)
  and off-chain `H_ACTUAL` checks via `build/t1-verify --t2-actual`.
  See the [T2 guide](T2.md) and [S7 gate](VALIDATION.md#s7-gate).
- Emit one movable `NAME.mjs` with embedded zero-trap Wasm 1.0 for
  Node and Deno, with zero sibling, repository, network or permission
  dependencies, and a separate `--wasi` module for Wasmtime comparison.
  Bind the program, provisional frame 1 suite 3, policy, site,
  verifier ID and resource bounds in a checked `Manifest` before
  emission. Run scalar entries, Goldilocks arithmetic, Poseidon2
  framing, Merkle operations, bounded S5 relations, total protocol
  transitions, proposals, verified reads, public holder recovery and
  volatile draw pools on runtime inputs, compute `H_RUN` and `H_ACTUAL`
  evidence, and verify runs independently with `build/t1-verify`. See
  the [T1 guide](T1.md) and [S6 gate](VALIDATION.md#s6-gate).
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
fragment. Only checked scalar entries and bounded T1 protocol
manifests run. The legacy scalar `.wasm` comparison output still uses
`test/run-wasm.mjs`; T1 emits self-contained `NAME.mjs` and separate
`--wasi` modules. The kit tests keep their old behavior under a
separate test adapter.

Each [editor profile](EDITOR.md) uses one hash suite. Keep formats
1, 2, 3 and 4 separate. There is no migration.
Transfer to a second system, power loss, libSQL and Turso remain
open. Never store keys, openings, coins or private signing data.

The [comparison](BASE.md#candidate-comparison) measures local
calculations. It gives no final suite, proof parameter set, secrecy
guarantee or right to sign. Targets T1 and T2 use synthetic inputs and
clearly marked fixture proof interfaces (`s6_fixture_pending_s8` and
`s7_fixture_pending_s8_s9`) for the unfinished S8 and S9 STARK/FRI
proof system. Neither target can issue a real signature or verify a
STARK proof. The [off-chain C prototype](PROOFS.md) checks ISSUE and
SHARE in separate `build/t1-verify` modes. Its library also checks batch
presentation and bounded protocol steps. Existing CLI modes including
`--t2-actual` still check reference evidence only. Full target traces,
the aggregate quantum budget and [security arguments](SECURITY.md)
remain open.
No live chain or deployment has approval here.

## Next step

Extend S8 coverage beyond the bounded reference transition and address
the proof size, privacy and soundness limits in [PROOFS.md](PROOFS.md).
S9 must implement and compare the on-chain STARK/FRI verifier in a
local EVM, replacing the S7 fixture proof tag.
See the [protocol](PROTOCOL.md) and [slices](PLAN.md#11-slices).
Keep the [open items](../SPEC.md#9-open-items)
until their acceptance checks pass.
