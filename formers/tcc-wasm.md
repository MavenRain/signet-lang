# TinyCC Wasm realization

Read [signet-lang admission](#signet-lang-admission) before using a
kit row. The first table and its line numbers refer to the
[frozen sample](../docs/VALIDATION.md#s1-local-checks).

Paths below are relative to this host kit, or to the root of a generated
language. The template's `formers/FORMERS.md` gives the host-neutral laws.
`src/front/check.c` lines are rows of the builtin table. `src/front/lower.c`
lines are the lowering to the IR.

DONE means: `langc check` accepts the former, `langc eval` computes it,
and `langc build` lowers it to Wasm when its value is first-order at run
time. Types and universes erase on Wasm. Proof contents erase, while their trap flags remain.

| ID | Former | Status | Where | Evidence |
|---|---|---|---|---|
| F1 | Product | DONE | `src/front/check.c:94`, `src/front/lower.c:644`, `src/front/lower.c:1198` | `examples/formers.lang:3`, `examples/laws.lang:12` |
| F2 | Coproduct | DONE | `src/front/check.c:95`, `src/front/check.c:107`, `src/front/lower.c:1206` | `examples/formers.lang:8`, `examples/laws.lang:13` |
| F3 | Option | DONE | `src/front/check.c:99`, `src/front/check.c:108`, `src/front/lower.c:1208` | `examples/formers.lang:11`, `examples/formers.lang:12` |
| F4 | List | DONE | `src/front/check.c:100`, `src/front/lower.c:869` | `examples/formers.lang:13`, `examples/inventory.lang:4`, `test/ir/spine.lang:8` |
| F5 | Monad pure/map/bind | DONE over Option, Sum E and List | `src/front/check.c:109`, `src/front/lower.c:1087`, `src/front/lower.c:1102`, `src/front/lower.c:884`, `src/front/lower.c:899` | `examples/monad.lang:2`, `examples/monad.lang:6`, `examples/monad.lang:8`, `examples/laws.lang:8`, `test/ir/spine.lang:10` |
| F6 | Algebra fold | DONE over Nat, List and domain families. HOST-LIMIT: a run-time tree | `src/front/check.c:113`, `src/front/lower.c:1137`, `src/front/lower.c:869`, `src/front/lower.c:1043`, `src/front/lower.c:1063` | `examples/algebra.lang:4`, `examples/algebra.lang:3`, `examples/algebra.lang:6`, `test/ir/spine.lang:18`, `test/ir/tree.lang:3` |
| F7 | Algebra unfold | DONE into List with a Nat step limit | `src/front/check.c:114`, `src/front/lower.c:971` | `examples/algebra.lang:7`, `examples/algebra.lang:8`, `test/ir/spine.lang:5` |
| F8 | Filter | DONE over Option and List | `src/front/check.c:112`, `src/front/lower.c:1113`, `src/front/lower.c:921` | `examples/monad.lang:9`, `test/ir/spine.lang:11` |
| F9 | Non-dependent Pi | DONE. HOST-LIMIT: a function value at run time | `src/front/check.c:410`, `src/front/lower.c:1258`, `src/front/lower.c:576` | `examples/functions.lang:2`, `examples/functions.lang:4`, `examples/laws.lang:5`, `test/ir/closure.lang:3` |
| F10 | Dependent Pi | DONE over `Type 0` and over Nat | `src/front/check.c:410`, `src/front/lower.c:1255` | `examples/functions.lang:8`, `examples/equality.lang:7` |
| F11 | Sigma | DONE | `src/front/check.c:101`, `src/front/check.c:105`, `src/front/lower.c:1199`, `src/front/lower.c:1202` | `examples/sigma.lang:3`, `examples/sigma.lang:5`, `examples/sigma.lang:6` |
| F12 | Eq refl/symm/trans | DONE | `src/front/check.c:102`, `src/front/check.c:115`, `src/front/check.c:116`, `src/front/lower.c:640`, `src/front/lower.c:1224`, `src/front/lower.c:1226` | `examples/equality.lang:4`, `examples/equality.lang:5`, `examples/equality.lang:6`, `test/check/bad-refl.lang:2` |
| F13 | Eq transport/cong | DONE | `src/front/check.c:117`, `src/front/check.c:118`, `src/front/lower.c:1228`, `src/front/lower.c:1230` | `examples/equality.lang:8`, `examples/equality.lang:9` |
| F14 | Universes | DONE for Type 0 and Type 1, without cumulativity | `src/front/lower.c:1254` | `examples/universes.lang:4`, `test/check/universe.lang:1`, `test/check/universe-range.lang:1` |
| F15 | Generic indexed family | PARTIAL: only the domain file declares an indexed family | `domain/domain.lang:10` | `examples/inventory.lang:9`, `examples/laws.lang:16` |

F6: a fold over a family with one recursive field (for example `Stack`)
lowers to a loop over the spine. A constructor with two or more recursive
fields (for example `Tree`) needs a tree at run time. The lowering refuses
it with `REFUSE_RUNTIME_TREE` when the tree exists only at run time.
A fold over a closed tree works, because normalization folds it at
compile time.

F9: a lambda stays only as the direct function argument of an eliminator.
When a function value must exist at run time, the lowering refuses it
with `REFUSE_RUNTIME_CLOSURE`. Both refusals are HOST-LIMIT reasons, not
defects. [Host capability](../docs/host/CAPABILITY.md) gives the reasons.

F15: a domain family can take index parameters, for example
`family Lot (size : Nat)`. A constructor takes the indices first
(`makeLot 3 250 : Lot 3`). The checker keeps `Lot 3` and `Lot 4` apart.
A program cannot declare a family (rule R1). The Lot index erases
on Wasm. A [second build](../probe/CAPABILITY.md#7-parameterized-families)
accepted a type parameter and a field whose type uses a natural index.
The two negative cases rejected the wrong type or index.

The refusal mutants are in `test/check/`: R1 `data.lang`, R2 `axiom.lang`,
R3 `rec.lang`, R4 `core-name.lang`. `test/check/expect.txt` gives the code
for each mutant.

## Signet-lang admission

[Design line 20](../design/DESIGN.md#L20), Q10 and Q11 control admission.
The status column above describes the seed. The table below gives
the test for each row. Treat the old file names and results as seed
controls. See [the S2 checks](#s2-checks) for working examples.

Use [the evidence rules](../docs/KERNEL.md#admission-evidence) for
every row. T means the free sorted cell monad there. A cell takes
representatives of its input sorts. Write a and b for the numbers of
reachable codes for A and B. Use d(i) for the number in fiber i.
All size expressions are bounds. Each input sort must already have an
admission proof. Include its relation paths in each congruence check.
The last column gives a check or a counterexample to retain.

| ID | Kind and presentation | Finite image and laws to check | Evidence and limits |
|---|---|---|---|
| F1 | Quotient of T with pair(A,B). | At most a*b. Observe both projections. Prove projection beta and joint eta on codes. | `examples/laws.lang` tests first. Refuse either unbounded factor. |
| F2 | Quotient of T with left(A) and right(B). | At most a+b. Preserve tag and active value. Check disjoint tags, injection and both case equations. | `examples/formers.lang`, `examples/laws.lang`. Reject an invalid tag. |
| F3 | Derive Option from F2 with a singleton nullary cell and A. | 1+a. Observe absence or the payload. Check both option branches and map. | `examples/monad.lang`. No default payload for absence. |
| F4 | Quotient of T with nil and cons(A,smaller list). Use a sort for each remaining length through k. | Sum of a^j for j from 0 to k. Preserve length, order and each element. Prove head and tail laws only for cons. | `examples/inventory.lang`, `test/ir/spine.lang`. Refuse an unrestricted list or silent truncation. |
| F5 | Derive pure, map and bind by substitution on F3 or F2(E,A). For F4 use singleton and concatenation by fold. | Option has 1+a codes, Sum has e+a. F4 bind has length bound k*m. Prove units, associativity, map laws, propagation of errors and preservation of element order. | `examples/laws.lang` checks some units. Reject a list result without room for the product bound or a tighter proof. |
| F6 | Derive fold from the T algebra on a bounded zero and successor chain, F4 or admitted F15 cells. | Image in finite result B. Check each cell equation and respect for related inputs. Prove descent, work and space. | `probe/s1/host.lang`. A run-time tree still fails to lower. |
| F7 | Quotient of a sorted cofree comonad. At depth 0 keep a label. At j+1 keep a label and stop or emit A with a child at j. | With s labels use c(0)=s, c(j+1)=s*(1+a*c(j)). Prove label and subtree laws, productive steps and a k-step bound. Project the F4 prefix. | The seed limits unfold by a Nat. `probe/s1/host.lang` checks two outputs. Refuse unrestricted observation. |
| F8 | Derive filter as an F3 case or F4 fold with an observed predicate. | Same bound as the input. Prove order, selection, no length increase and equal decisions on each input class. | `examples/monad.lang`. No filter on arbitrary sums. |
| F9 | Kernel binder for reasoning. Derive user functions from a T table cell with one B slot per reachable A. | At most b^a. Observe applications at all representatives. Prove evaluation, extensionality, congruence and substitution. | `examples/functions.lang`. Reject nonfactoring functions and residual run-time closures. |
| F10 | Kernel dependent binder. Derive a finite section from a many-sorted T table cell with one slot of sort B(i) per reachable i. | Product of d(i). Transport slots along related indices. Prove reindexing, coherence and pointwise beta and eta. | `examples/equality.lang` uses a type family. No executable table over the universe. |
| F11 | Derive Sigma from the T sum of tagged fiber cells at each reachable i. | Sum of d(i). Observe index and transported payload. Prove projection laws, eta, coherence and substitution. | `probe/s1/sigma-general.lang` and `sigma-false.lang` distinguish eta from a changed payload. |
| F12 | Kernel paths. Derive symmetry by reversal and concatenation by filling. | No user quotient by default. Require endpoint and path computation. | Seed `Eq` and `refl` work. `probe/s1/path.lang` fails. Reject a false boundary. |
| F13 | Kernel transport and derived congruence. | Require source and target fibers, substitution and computation on reflexivity up to a computational path. Reduce definitionally only where [regularity is proved](../docs/COMPUTATION.md#filling). | `examples/equality.lang` tests the seed only. Reject incoherent transport. |
| F14 | Kernel universes and Glue. | No finite enumeration of a universe. Require level checks and univalence computation. | Seed levels 0 and 1 have no cumulativity. Refuse universe data in a target. |
| F15 | Refuse arbitrary families. A bounded instance needs its own T signature, such as makeLot for each bounded index and price. | For that example use the sum of the price bounds by index. Observe the index before erasure and price in each fiber. Prove disjointness, transport and substitution. | `probe/s1/bad-index.lang` fails. See the [test domain](../probe/s1/guest-family.lang) and [dependent field refusal](../probe/s1/order-mismatch.lang). Lot is a kit example, outside the signature base. |

For an operation on an existing quotient, derive the operation and its
laws. Do not count it as a new type constructor. Check proof-carrying
presentations even when the compiler can erase them.

## S2 checks

Use `build/langc check` with the files below. The [admission proof](../docs/ADMISSION.md)
gives the ranks, decoders and equations. Fixed data and supplied
signatures use the same [bounds](../docs/ADMISSION.md#limits-of-the-judgment).
An accepted data sort supplies no target layout by itself. Observe
it in a checked scalar or keep it static.

| Row | Example | Admitted use and boundary |
|---|---|---|
| F1 | [Product](../test/s2/product.lang) | Both factors finite. A large pair of observations can occur in a joint law only. |
| F2 | [Sum](../test/s2/sum.lang) | Two tags, one active payload and both cases checked. |
| F3 | [Option](../test/s2/option.lang) | The absent case uses a singleton. |
| F4 | [List](../test/s2/list.lang) | Length grade and full rank set must fit. |
| F5 | [Monad](../test/s2/derived.lang), [graded bind](../test/s2/graded.lang) | Check the result sort and product of grades before bind. |
| F6 | [Fold](../test/s2/fold.lang), [algebra](../test/s2/algebra.lang) | Finite chain, list or certified cell steps. No general tree entry. |
| F7 | [Unfold](../test/s2/unfold.lang), [duplication](../test/s2/duplicate.lang) | Keep labels at decreasing depths. Check each new depth and image. |
| F8 | [Filter](../test/s2/filter.lang) | Option and bounded list only. All related inputs must give the same decision. |
| F9 | [Tables](../test/s2/table.lang), [laws](../test/s2/instantiate.lang) | Tabulate over all ranks. No residual entry closure. |
| F10 | [Section](../test/s2/section.lang) | Check every fiber and any change of coordinates before lookup. |
| F11 | [Dependent sum](../test/s2/sigma.lang) | Use `pack` after checking the payload at its index. Use `mkQuot` for a quotient point. |
| F12 | [Paths](../test/s2/path.lang), [mixed binders](../test/s2/mixed.lang) | Kernel rules. The seed Path probe now passes. |
| F13 | [Filling](../test/s2/fill.lang), [transport](../test/s2/uniform.lang) | Kernel rules. Compute transport by empty-tube composition. |
| F14 | [Glue](../test/s2/glue.lang), [univalence](../test/s2/ua.lang) | Kernel rules for small sets in the ambient level. No universe entry. |
| F15 | [Signature](../test/s2/signature.lang), [prices](../test/s2/algebra.lang) | Check the user signature and its image. Refuse a bare family or an index mismatch. |

Run `make laws` for all positive checks and the [exact refusals](../test/s2/refuse/expect.txt).
