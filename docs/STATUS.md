# signet-lang status

S0 contains the TinyCC Wasm seed and a [draft plan](PLAN.md).
The [sample commands](../README.md#try-the-sample) use arithmetic
and flags from the kit.

## What works

The front end parses, checks and evaluates sample definitions.
It lowers eligible entries to a first-order intermediate form.
The Wasm writer emits a module. The Node runner calls its exports.
The [gate](VALIDATION.md) compares results with the evaluator.

## Limits

An accepted function can still trap on overflow. The sample module
needs a runner. The totality check, cubical kernel, checked codebase
database, signing protocol, standalone executable, EVM contract and
proof system are all future work.

## Next step

S1 will settle the [open questions](PLAN.md#12-s1-questions), fill
[the specification](../SPEC.md) and record the
[capability probes](../probe/CAPABILITY.md).
