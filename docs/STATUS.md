# signet-lang status

S1 includes the [specification](../SPEC.md), [decisions](PLAN.md#12-s1-questions)
and [local results](../probe/RESULTS.md). The compiler is the S0 seed.
The [sample commands](../README.md#try-the-sample) use arithmetic
and flags from the kit.

## What works

The front end parses, checks and evaluates sample definitions.
It lowers eligible entries to a first-order intermediate form.
The Wasm writer emits a module. The Node runner calls its exports.
The [gate](VALIDATION.md) compares results with the evaluator.

The [host probe](../probe/CAPABILITY.md) measures ten capabilities.
Separate fixtures test the twists, signer state transitions, Goldilocks,
hash costs, Wasm packaging, a public table check in a local EVM and
SQLite recovery. The fixtures add no compiler feature.

## Limits

An accepted function can still trap on overflow. The sample module
needs a runner. The totality check, cubical kernel, checked codebase
database, signing protocol, standalone executable, EVM contract and
proof system are all future work.

## Next step

S2 must implement and justify the [kernel rules](KERNEL.md), check
[each former](../formers/tcc-wasm.md#signet-lang-admission) and
reject unsafe entries. Keep the [open items](../SPEC.md#9-open-items)
until their acceptance checks pass.
