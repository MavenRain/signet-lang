# S0 validation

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
[totality check](PLAN.md#r1-no-run-time-error-draft-for-s1) must
rule out this failure before compilation.

The dash and trailing space exceptions apply only to the
[design](../design/DESIGN.md). Its body from the first `=====`
through the last answer and note matched the supplied text byte for
byte. The SHA-256 of those 8,077 bytes is
`32a86906c3682c497f46ba614710347f30b501cfebc18bb9c9f01ff7d09183b1`.
