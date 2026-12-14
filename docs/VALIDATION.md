# Validation

## S0 gate and S1 baseline

On 2026-12-13, `make check` exited with status 0 on AArch64 Darwin.
See [PIN](../PIN) for the versions. TinyCC built the compiler and
front end test tool. Clang checked both with warnings as errors.

| Check | Result |
|---|---|
| Examples | 10 checked, 0 failed |
| Expected parser refusals | 9 checked |
| Expected checker refusals | 19 checked |
| Evaluations | 32 checked |
| Lowering to the intermediate form | 10 cases |
| Wasm validation | 13 valid modules |
| Evaluator and Wasm comparison | 813 cases, 0 mismatches |
| Gate | 0 failures |
| Review regressions | Passed |
| Domain regressions | Passed |

The [sample](../README.md#try-the-sample) checked with `ok`.
The evaluator and the Wasm export both returned `42` for
`addPrice 19 23`. For `addPrice 18446744073709551615 1` both
reported `trap`. The evaluator also reported `EVAL_OVERFLOW`.
Matching traps count as agreement in the kit. The planned
[totality check](PLAN.md#r1-no-run-time-error) must
rule out this failure before compilation.

The dash and trailing space exceptions apply only to the
[design](../design/DESIGN.md). Its body from the first `=====`
through the last answer and note matched the supplied text byte for
byte. The SHA-256 of those 8,077 bytes is
`32a86906c3682c497f46ba614710347f30b501cfebc18bb9c9f01ff7d09183b1`.
The full design SHA-256 is
`b5e1a14f49688e090034093f30f90c847953c9b3a978f7dcb5e90c20aded6b6d`.

## S1 local checks

The S1 baseline used `make -B check` at the seed. All rows above
matched. The outer guard gave exit 0 in 7.412 s with 50.3 MiB peak
sampled RSS. After the S1 changes, `make check` matched all rows,
including both regression sets. The guard gave exit 0 in 5.906 s with
50.0 MiB peak sampled RSS. Keep the seed controls when the checker
changes.

The [replay](../probe/RESULTS.md#replay) used fresh directories and
the supplied guard on arm64 Darwin. The memory limit was 3600 MiB.
Time limits were 180 s for the gate, 240 s for each suite and 90 s
for each child command. The guard samples RSS. Short peaks can escape
a sample. The table includes expected refusals and intentional traps.

| Suite | Passed / guard exits | Wall s | Peak sampled / largest child MiB |
|---|---|---|---|
| Initial host and model tests | 154 / 154 | 16.496 | 1565.2 / 1536.0 |
| With hash and storage controls | 158 / 158 | 18.387 | 1008.7 / 1011.1 |
| With alternate domain and EVM hash tests | 178 / 178 | 18.117 | 907.9 / 885.2 |
| Review replay (strict guard stripping, `-Wswitch-enum`, isolated `range-b.hex`) | 179 / 179 | 21.880 | 817.6 / 800.2 |

All four outer guards reported exit 0. The optional errand-lang
driver passed its format and type checks. It uses ordinary definitions
with outer Path types for local laws. They check by reduction. The
JSON count for declared laws is zero. Clang checked all four C
fixtures with `-std=c99 -Wall -Wextra -Wswitch-enum -Werror`.

Use the [ten host results](../probe/CAPABILITY.md) for kit behavior.
Use the [local results](../probe/RESULTS.md) for model inputs, observed
outputs, gas, size and time. The model checks do not prove the
[seven open items](../SPEC.md#9-open-items).
