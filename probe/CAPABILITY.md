# TinyCC Wasm host probe

Measured on 2026-12-13 Pacific at seed
`8d139013c7d4c64899912ce2a5165e26c29c8a0d`. To repeat the checks,
use the compiler in the [S1 export](../docs/VALIDATION.md#s1-local-checks).
See [replay](RESULTS.md#replay) for the `host` and
`all` runs, tools, temporary files and limits. All paths in commands
below start at the repository root unless a file is in the fresh
output directory. The seed gate passed before the probes.

## 1. Commands

| Job | Command after `build/langc` | Observed result |
|---|---|---|
| Check | `check examples/entries.lang` | Exit 0, `ok`. A failed check exits 1. |
| Normal form | `eval probe/s1/host.lang useUnfold` | Exit 0, `cons 5 (cons 4 nil)`. A separate `nf` command exits 2 with usage. |
| Evaluate | `eval examples/entries.lang addPrice 19 23` | Exit 0, `42`. |
| Inspect | `ir examples/entries.lang` and `abi examples/entries.lang` | Exit 0 each. The first shows the add and carry check. The second lists ten names. |
| Build | `build examples/entries.lang -o entries.wasm` | Exit 0. A 1366-byte module passed `wasm-validate`. |
| Run | Use `node test/run-wasm.mjs entries.wasm addPrice 19 23` | Exit 0, `42`. |

The seed has no JSON check command. `check --json probe/s1/host.lang`
exits 2 with `USAGE`. The optional build switch `--runtime` was outside
this probe.

## 2. File scope

Two file arguments to `check` give exit 2 and `too many arguments`.
[import.lang](s1/import.lang) gives `PARSE_EXPECT` at 1:1. The caller
in [open.lang](s1/open.lang) alone gives `NAME_UNKNOWN` for amount.
[joined.lang](s1/joined.lang) puts amount first and next second.
It checks and next evaluates to 42. Supply one dependency-ordered
file. The build embeds [domain.lang](../domain/domain.lang) first.

## 3. Recursion and totality

[algebra.lang](../examples/algebra.lang) checks and builds.
Its square at 3 gives 9. [host.lang](s1/host.lang) checks a Nat fold
and two steps of unfold. The [recursion cases](../test/check/) gave
exit 1 with these diagnostics.

| File | Diagnostic after the command name |
|---|---|
| rec.lang | `REFUSE_REC: loop: def rec is refused (rule R3); use fold or unfold` |
| self.lang | `REFUSE_REC: loop: loop is this definition or a later one; a definition can use only earlier ones (rule R3)` |
| later.lang | `REFUSE_REC: early: late is this definition or a later one; a definition can use only earlier ones (rule R3)` |

Building [tree.lang](../test/ir/tree.lang) gives `REFUSE_RUNTIME_TREE`.
[closure.lang](../test/ir/closure.lang) gives `REFUSE_RUNTIME_CLOSURE`.
Both exit 1. The first-order target cannot keep these values at run
time. A natural bound can still exceed the available resources.
Evaluating square at 4294967296 exhausted 20000000 steps (`EVAL_FUEL`).
[foldOnes](../test/ir/spine.lang) at that input reached the arena
limit (`OOM`). Both exited 1 under the guard. No target loop of that
size was necessary.

The [host limits](../docs/host/CAPABILITY.md) also give 1 MiB of
source, parser nesting 1000, checker and evaluator depth 2000,
a 1 GiB arena and at most 16384 Wasm pages. The Wasm writer limits
statement nesting to 2000. These are implementation limits. Only
the fuel and arena failures above were forced here. A new build must
prove bounds within the selected host limits before it can run.

## 4. Naturals

In the frozen S1 tree, the [builtin table](../src/front/check.c#L120) had
`natAdd`, `natSub`, `natMul`, `natEq` and `natLe`, and `natDiv` gave
`NAME_UNKNOWN` (S2 added `natDiv` at line 123). Use `fold step initial n`
to eliminate a Nat. A literal above 18446744073709551615
gives `LEX_NAT_RANGE`. The following pairs of runs used the evaluator
and Node on the same [entries](../examples/entries.lang).

| Entry and inputs | Both results |
|---|---|
| discount 1 2 | 0 |
| cheap 1 | 1 |
| scale 4294967295 4294967297 | 18446744073709551615 |
| scale 4294967296 4294967296 | trap |
| addPrice 18446744073709551615 1 | trap |

## 5. Result encoding

The command prints the result on stdout. A forced overflow also gives
`EVAL_OVERFLOW` on stderr. The evaluator and the kit runner both exit
0 for `trap`. The Wasm entry takes i64 words and returns an i64 word.
The runner prints the unsigned decimal value. It catches a Wasm trap.
See the [runner](../test/run-wasm.mjs) and the [host notes](../docs/host/CAPABILITY.md).
A flag is 0 or 1. The evaluator rejects flag 2 and Nat -1 with
`EVAL_ARGS` and exit 2. On Wasm `pick 2 3 4` traps. Flags 1 and 0 give
3 and 4. The Node call with `addPrice 18446744073709551616 0` gives 0.
Check bytes and ranges before converting to a target word.

## 6. Cost

The [driver](s1/driver.lang) generates one independent definition for
each i from 1 to N. For example, the first definition is
`def f1 : (x : Nat) -> Nat := fun (x : Nat) => natAdd x 1`.
Check the file, build it, validate the result and call the last export
on 7. N counts definitions. The first complete run gave these results.

| Step | N = 100 | N = 1000 |
|---|---|---|
| Source and Wasm bytes | 5884 and 6064 | 60786 and 63617 |
| Check | 0.022 s, 0.5 / 2.4 MiB | 0.051 s, 9.0 / 9.1 MiB |
| Build | 0.026 s, 0.5 / 2.9 MiB | 0.025 s, 0.5 / 13.8 MiB |
| Validate | 0.024 s, 0.7 / 2.5 MiB | 0.027 s, 0.5 / 6.2 MiB |
| Node | 0.073 s, 38.2 / 42.7 MiB, 107 | 0.096 s, 43.1 / 43.1 MiB, 1007 |

Each pair gives peak sampled process-tree RSS / largest child RSS.
The guard samples at about 20 ms intervals. A short command can finish
between samples. The wall times include startup on a shared host.
Do not use them as upper bounds for a program.

## 7. Parameterized families

The domain declares `Lot (size : Nat)`. In a guest term,
`makeLot 3 250 : Lot 3` checks. The projection quote in
[host.lang](s1/host.lang) gives 250 in both runs.
[bad-index.lang](s1/bad-index.lang) gives `TYPE_MISMATCH` for Lot 4
versus Lot 3. [guest-family.lang](s1/guest-family.lang) declares
`Box (A : Type 0)` and gets `REFUSE_DATA`. Only the embedded domain
can declare a family. The seed reports `NAME_UNKNOWN` for Box in
[the use file](s1/box-use.lang).

A second TinyCC build in the temporary directory used the unchanged
compiler sources and embedded [the test domain](s1/guest-family.lang)
in place of the sample. The same use file then checked. The projection
of `box Nat 42` gave 42. Boxing and projecting the maximum Nat preserved
it. Both the evaluator and Wasm gave these results. The open round
trip checked by refl, as did one Flag instance.
[Box Flag for Box Nat](s1/box-mismatch.lang) gave `TYPE_MISMATCH`.

In that domain the field of Order n has type UnitPrice n. The
projection for n = 3 gave 250 in both runs. Using [a price for
4](s1/order-mismatch.lang) there gave `TYPE_MISMATCH`. These cases
extend the F15 evidence. Admission is still partial. A guest cannot
declare the family, and the tests do not prove the general rules.

## 8. Sigma

In [host.lang](s1/host.lang), `witness offer` gives 12. The declared
equality for `payload offer` checks. The [fixed](s1/sigma-eta.lang)
and [general](s1/sigma-general.lang) eta laws check by reflexivity.
The latter quantifies over a family on Nat. The comparison uses
[projections of a neutral](../src/front/eval.c#L946).
[Changing the payload](s1/sigma-false.lang) gives `TYPE_REFL`.
The [pack pattern](s1/sigma-pattern.lang) gives `PARSE_EXPECT`.
Use projections.

## 9. Equality

Use `Eq A x y`, `refl`, `symm`, `trans`, `transport P p v` and
`cong f p`. The [kit equality example](../examples/equality.lang)
and [host.lang](s1/host.lang) check. One equality former works over
Nat and Flag. The transport motive must have the corresponding index
type. The kit rejects a [false equality](../test/check/bad-refl.lang)
with `TYPE_REFL`. [path.lang](s1/path.lang) gives `NAME_UNKNOWN`
for Path. These tests do not establish cubical computation.

## 10. Axioms

A clean file gives `ok`. The [axiom file](../test/check/axiom.lang)
gives exit 1 and `REFUSE_AXIOM: magic: an axiom has no proof (rule R2)`.
The command `axioms` gives exit 2 and usage on both files. The checker
refuses the declaration directly. There is no separate axiom report.

## Consequences

Sections 1 to 5 require a checked entry boundary, resource analysis
and a safe replacement for each forced trap. Sections 7 to 10 agree
with the host limits in the [former table](../formers/tcc-wasm.md).
The Sigma result adds a test for eta. Keep the kit refusals and the
813 differential cases as controls. Use the [S2 obligations](../docs/KERNEL.md)
before exposing any user former.
