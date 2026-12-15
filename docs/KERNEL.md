# Kernel rules and limits

[Design line 20](../design/DESIGN.md#L20) limits user type constructors.
Q10 and Q11 select the admission test and the two twists. This note
gives the requirements. See [computation](COMPUTATION.md),
[finite admission](ADMISSION.md), [histories](HISTORY.md) and
[source safety](SAFETY.md) for the rules, arguments and limits.
The [seed checker](../probe/CAPABILITY.md) used `Eq` alone.
The [new checker](../src/kernel/kernel.c) also checks `Path`
and `PathP`. The [S4 rules](BASE.md#checked-terms) use the same
path checker. See [fixed observations](ADMISSION.md#s4-fixed-observations),
[conversion](COMPUTATION.md#base-values) and [bounds](SAFETY.md#base-computation).

## Check a threshold result

Run `build/langc check test/s5/threshold.lang`. The
[program](../test/s5/threshold.lang) checks registration, a request,
ordered combination and presentation. In `sameSecret`, the witness
for A must open the key and give the bound response for A. A
different witness or request gives a negative observation. In
`direction`, changing the order of Issue and Abort changes the
observed phase. In `reflect`, two dimensions vary independently.
The same complete Step must give the same state under reversal.

Use the [protocol products](ADMISSION.md#s5-protocol-products),
[computation](COMPUTATION.md#protocol-computation) and
[work bounds](RELATIONS.md#work-bounds). The kernel checks each
relation on test values. A successful check gives no signing
authority and no target entry for a witness.

## Check a transport

In [ua.lang](../test/s2/ua.lang), `cycle` maps ranks 0, 1 and 2 to
2, 0 and 1. The second table gives the inverse. The checker tests
both composites. The path `ua cycle` starts and ends at `Index 3`.
The definition `rotate` transports rank 0 along this path with `coe`.
The result is rank 2. The law `observed` checks this by reduction.

After `make build`, run each command at the repository root.

```text
build/langc check test/s2/ua.lang
build/langc eval test/s2/ua.lang rotate
build/langc build test/s2/ua.lang -o build/ua.wasm
wasm-validate build/ua.wasm
node test/run-wasm.mjs build/ua.wasm rotate
build/langc check test/s2/refuse/ua-strict.lang
```

Expect `ok` and then `2`. The build and validation must succeed.
Node must print `2`. Only the checked scalar crosses into Wasm.
The last check must fail with `PATH_ENDPOINT`. In that
[case](../test/s2/refuse/ua-strict.lang), a path followed by its
reverse induces the identity map. The path still has an intermediate
type. The checker cannot use `refl` to identify the entire path
with the line from the identity map. In the accepted file,
`square` uses [the homotopy](COMPUTATION.md#glue-and-univalence)
`uaEta` and checks both edges.

## Dimensions and faces

Use the equations in the [pinned plan, sections 2.1 to 2.4](https://github.com/MavenRain/purview-lang/blob/a3988180d451502c5bbe33b0b31c6570b6569b86/docs/PLAN.md#21-dedekind-interval).
For each dimension name i, give the free bounded distributive lattice
two independent generators i+ and i-. Admit only the dual-pair
subalgebra generated inductively from 0I = (0,1), 1I = (1,0), dimension
variables i = (i+,i-), rev, meet and join. Equivalently, every admitted
dimension term is a pair (p,p*) of positive lattice expressions in scope
where p* is the De Morgan dual of p (swapping 0 with 1, & with |, and
i+ with i-). Compare each component by its antichain of minimal
conjunctions. The empty set of alternatives gives 0. One empty
conjunction gives 1. Refuse a normalization that exceeds the declared
budget.

```text
0I = (0,1)                  1I = (1,0)
rev(p,n) = (n,p)
(p,n) meet (q,m) = (p & q, n | m)
(p,n) join (q,m) = (p | q, n & m)
```

In the empty dimension context this subalgebra admits only the two
closed endpoints 0I = (0,1) and 1I = (1,0). It excludes closed
non-endpoints (0,0) and (1,1) so closed terms of quotients, local
truncations and Glue reduce cleanly without getting stuck. On one
variable i it admits six dual pairs. A substitution gives one dual pair
for each source name. Replace both generators in one pass. Never
substitute again inside a replacement in that pass. For example,
substitution of rev(i) for i swaps the two generators. Two successive
substitutions give i again. At i+ = i- = 1, the first component of
i meet rev(i) = (i+ & i-, i- | i+) is 1, so the term cannot be 0I.
Reversal swaps the endpoints and exchanges meet and join.

Use positive face formulas built from paired endpoint atoms (i = 0I)
and (i = 1I). Atom (i = 0I) fixes both coordinates to i+ = 0 and
i- = 1; atom (i = 1I) fixes i+ = 1 and i- = 0. Combine atoms by
conjunction and disjunction. Delete inconsistent conjunctions. A
dimension variable can remain free. Do not assume that the union
(i = 0I) or (i = 1I) covers a free variable. Pull back endpoint
constraints by simultaneous substitution using the De Morgan pullback
rules: (r meet s = 0I) pulls back to (r = 0I) or (s = 0I),
(r meet s = 1I) pulls back to (r = 1I) and (s = 1I), dual rules apply
to join, and (rev(r) = 0I) pulls back to (r = 1I). Because every
admitted term is a dual pair (p,p*) in the free bounded distributive
lattice, 0I is meet-irreducible and 1I is join-irreducible, and paired
endpoint substitution preserves the dual-pair subalgebra.

Normalize the formula to minimal consistent partial assignments mapping
constrained variables to 0I or 1I. Test entailment by inclusion of the
resulting upward closed sets of assignments. Under each alternative,
substitute the fixed variables to their paired endpoints. Compare the
remaining terms in the free context. For two branches check both
restrictions on every consistent overlap, including value, type and
specified boundaries. For example, use j on i = 0I and 1I on j = 1I,
or use j meet rev(j) on i = 0I and 0I on j = 1I. They agree on the
corner. A conflicting branch on the overlap must fail. An empty
intersection imposes no equality.

The paired coordinates and opposite product match the pinned source.
The choices of admissible dual pairs, paired endpoint faces and the
signer observer above and below specialize its proposals. The source
uses map edits. It leaves strict computation open. [The finite
test](../probe/s1/twist.c) uses monotone truth tables for the six
one-variable dual pairs and paired partial boxes for faces. It covers
one generic variable and two-name overlaps. The [face proof](COMPUTATION.md#paired-faces)
uses an arbitrary finite context. The implementation checks the
declared size and work limits before it can accept a judgment.

## History observations

Let M be a finite monoid with identity e. Read u*v as u followed by v.
Map words to M by h with h([]) = e and h(uv) = h(u)*h(v). Use the
opposite product on the right.

```text
(a,b)(c,d) = (a*c,d*b)       (a,b) . x = a*x*b
swap(a,b)  = (b,a)           identity = (e,e)
x ~ y iff o(a*x*b) = o(a*y*b) for all a,b and selected observations o
```

Associativity gives a*(c*x*d)*b = (a*c)*x*(d*b). Swapping a product
gives the product of the swaps in reverse order. Equality at (e,e)
recovers direct observation. A common extension c*x*d replaces the
tested contexts by a*c and d*b. This proves stability under extension
once the monoid and the observations have the required laws.

For a fixed bounded request use transformations of the finite state
and reply. Keep the signer set and the last refusal. A refused share
does not change the stored set. A and B alone each count as one.
Append A. A,A gives a duplicate and one signer. B,A gives two signers.
A count cannot decide whether the next share is a duplicate.

For a word ending in a letter k, the forward fold appends h(k).
The reverse scan starts with e and prepends each h(k) to the suffix
product. The invariant is h(the suffix read so far, in original order).
Prove it by induction and then descend through the quotient. A reverse
scan that appends can change the last reply. The
[scan proof](HISTORY.md#scans) and [signer instance](HISTORY.md#the-signer-instance)
cover all initial states and all admitted bounds. Recheck them when
a new observation, such as an event, is added.

## Admission evidence

Treat the signature, observer, bounds, representatives and proofs as
one value. Check it at construction and again after instantiation.
An object in the image has a finite code. A code carries no authority
to assert a path. Check a proposed code against the image.

1. For cells use the free many-sorted term monad T on the stated
   operations. Its unit inserts variables. Multiplication substitutes
   terms. Give the interpretation of each cell on finite codes. For
   closed data use the image of the evaluation map from closed terms.
   For open data use finite environments of observed parameters.
   Equality must hold in every such environment. Prove naturality under
   admissible reindexing and substitution, including the monad laws.
2. For cocells use the cofree comonad of labelled observations. A
   counit reads the label. Duplication labels each node by its subtree.
   State the observation depth and prove productivity. For a finite
   depth, use sorts that decrease with each step. Prove the counit,
   duplication and naturality laws on these sorts. Discarding state
   labels can break the counit. Derive the output projection separately.
3. Give an equivalence relation, a finite enumeration of its reachable
   codes, a representative for each reachable code and conversion
   evidence in both directions. Prove closure, congruence and
   factorization of all observations. For a contextual quotient prove
   that code equality both preserves and reflects the relation. An
   upper bound alone does not give representatives. A finite alphabet
   does not bound words.
4. Form a local set quotient with point constructor mkQuot, paths for
   related terms and a constructor equating parallel paths. Check
   dependent elimination on points, relation paths and the truncation
   constructor. Respect transport in the motive. Use local propositional
   truncation only to hide a witness with the correct elimination rule.
   Keep the universe univalent. A relation path here differs from
   cubical Glue.
5. Prove termination and target limits for construction, elimination,
   equality tests and each observation. Refuse a missing law, a hidden
   continuation, an unbounded search, or a bound above the target limit.

The [F1 to F15 table](../formers/tcc-wasm.md#signet-lang-admission)
gives candidate signatures. The kit tests supply examples for comparison.
They cannot discharge this admission test.

## Computation checks

| S2 obligation | Required positive and negative checks |
|---|---|
| Dimensions and faces | Scope, weakening, simultaneous substitution, associativity and identity, reversal, both De Morgan laws, normalization and agreement on intersections. Reject half substitutions and incompatible systems. |
| Paths | Formation over a dimension, endpoints, abstraction, application, beta and eta, conversion under faces, reversal, congruence and composition. Refuse a false endpoint even after restriction. |
| Composition and filling | Check a family and a compatible partial tube with the correct starting cap. At the other end compute the specified face. Give filling, degeneracy, uniform substitution and computation for each type, including quotients. Reject a wrong cap. |
| Transport | Derive it from empty-tube composition. Check identity in a constant family, endpoint conversion, substitution and coherent composition. State which laws reduce and which require a path. Reject a wrong source fiber. |
| Glue and univalence | Check the partial type and equivalence to the base, glue and unglue boundaries, reduction, composition, universe levels, the equivalence-to-path map and its computation by transport. Refuse missing inverse data and bad overlaps. |
| Local truncation | Check levels, path constructors, coherent eliminators, reduction and substitution. Block extraction of a hidden witness into arbitrary data and any global collapse of paths. |
| Metatheory and targets | Establish typing after reduction and substitution, sound conversion, canonical closed observations and erasure that preserves results and resource checks. Prove that each accepted entry cannot trap under its host conditions. Refuse unfinished rules. |

Use a law or a refusal before each change. Include a failing control
for every new conversion. Keep the checker and evaluator in agreement.
The [law files](../test/s2/accept.txt) and [refusal files](../test/s2/refuse/expect.txt)
test the local fragment. The proof arguments state which rules reduce,
which require paths and which uses must be refused.
