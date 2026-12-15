# Kernel rules and proofs

Use the [admission requirements](KERNEL.md) and the
[guest laws](../test/s2/accept.txt). Each refusal in
[the index](../test/s2/refuse/expect.txt) must give the specified code.
The proofs below apply to successful judgments. A limit can stop a
check. The checker then gives no evidence.

## Dimensions

Use a separate context of dimension names. Write `I` for their sort.
Use `i0`, `i1`, `rev`, `meet` and `join`. A definition with result
`I` names a substitution term. Use `DimEq r s` with `refl` to check
conversion. Neither sort has an entry representation. For examples,
see [dim.lang](../test/s2/dim.lang).

Number the context from the outside in. Name j has bits 2j and 2j+1.
The two bits are independent generators. Use a bit set for a meet of
generators and a sorted list for a join of such sets. The empty list
is zero. A list with just the empty set is one.

**Normal form.** A valuation is the set of generators assigned one.
A clause holds exactly when it is a subset of the valuation. Thus
the function of a list is the upward closure of that list. Insertion
discards a covered clause and removes strict supersets of a new one.
Both steps preserve this closure. The result has precisely its minimal
elements. Two distinct antichains differ on a valuation given by a
minimal member of one closure outside the other. Conversely the same
antichain gives the same term by distribution, absorption, commutation
and idempotence. These are laws of every bounded distributive lattice.
Union of lists gives join. Pairwise union of clauses gives meet by
distribution. This proves sound and complete comparison in the free
lattice when normalization finishes.

**Pair invariant.** Dualize a formula by exchanging the two bits of
each name, the constants and the two lattice operations. The dual
of each lattice law is again a law. Thus dualization acts on the
normal forms and is involutive. Each generator and endpoint has
form (p,p*). Swapping components gives (p*,p). The two operations
use dual operations on the second component. Induction gives the
invariant, reversal twice, both endpoint laws and both De Morgan
laws. Conversely replace each negative generator of p by the reversal
of its name to generate (p,p*). With no name only the two constants
remain. With one name the minimal lists give zero, one, either bit,
their meet or their join. Giving both bits value one separates the
meet from zero. This valuation tests the lattice only.

**Substitution.** A map from a new context to the old one supplies
one pair in the new context for each old name. Lookup of a bit takes
its component of the pair. Extend by meet within each clause and
join over clauses. This is the unique bounded lattice homomorphism
on those generators. It respects the dual by induction on formulas.
It therefore preserves pairs and conversion. Identity fixes each
generator. Successive maps agree on each generator with the map
formed by substituting in the first list of images. Uniqueness proves
identity and composition for all formulas. An injection of levels
gives weakening. Fresh levels cannot capture an old name. The
[implementation](../src/kernel/interval.c) traverses source bits
only. It uses fresh storage before it replaces the output. Check
freshness separately in the type telescope and the body telescope.
Match by position across the telescopes. Thus a consistent
[renaming](../test/s2/renaming.lang) may exchange their names.

**Limits.** Check a level before either shift. There are at most
32 levels and 256 live clauses per antichain, including intermediate
results. Check capacity after absorption and before insertion. Charge
each attempted clause for the current list size plus one. Refuse a
work, nesting or arena failure before publishing a definition.
[The mask test](../test/s2/interval.c) checks all six single-name
forms and the 216 triples as controls. The argument above uses no
fixed number of names.

## Paired faces

Use `at0`, `at1`, `bothFaces`, `eitherFace`, `emptyFace` and `fullFace`.
See [faces.lang](../test/s2/faces.lang) and
[system.lang](../test/s2/system.lang). A mask here gives a partial
assignment. An even bit fixes the name to i1 and an odd bit fixes it
to i0. A mask with both is impossible. No such assignment is needed
in a face. An impossible subset has only impossible supersets. Thus
it is safe to remove impossible masks after absorption.

**Endpoint theorem.** Fix an assignment. Replace each fixed name by
its whole pair. The positive component is identically one precisely
when a clause has all its generators fixed to one. To prove necessity
assign zero to all remaining generators. Sufficiency follows from
absorption. Duality then forces the other component to zero. The
same argument on the negative component detects i0. Thus the face
of a term at i1 is its positive list after deletion of conflicts.
Use the negative list at i0. This gives the two rules each for meet,
join and reversal. It leaves free names free.

**Pullback.** Replace each face bit by the endpoint test on its image
and distribute. Opposite tests on one image have empty intersection
by the endpoint theorem. Thus removing conflicts before substitution
does not change the result. The substitution proof for lists gives
identity, composition and preservation of entailment. To decide
entailment, test every minimal assignment of the premise against
the conclusion. Necessity uses that assignment itself. Sufficiency
uses upward closure. In particular the empty assignment disproves
coverage by the two ends of a free name.

**Restriction and systems.** On each minimal assignment substitute
whole endpoints and keep the remaining names at their levels.
Further restrictions compose by substitution. Any map into this
face factors locally through one of the assignments. Indeed each
minimal clause of the pullback forces all the required image endpoints
of some original clause. This proves stability of equality under
restriction. `OnDim` tests that equality. `System` checks the union
of the supports and each pair of branches on their intersection.
An empty intersection has no equality obligation. On a nonempty
one, both the types and the values must agree. Hence at any
restriction either no branch applies or all choices give the same
result. Pullback distributes over the union and intersection. The
same tests therefore hold for the restricted system. For a cube
side, check a section at each minimal assignment, including every
alternative of a disjunction. Compare both the pulled types and the
pulled diagrams at each consistent union of assignments. This also
checks maps between objects in universe and path diagrams. See
[sections.lang](../test/s2/sections.lang).

Pullback of a checked system discards any side whose support becomes
empty. A written side with empty support must still have a valid
declaration. Check its term at its own type. A tube needs a line
in the declared family. A Glue side needs an equivalence from the
declared set. A bare permutation there acts on that set. A named
map supplies its destination. There is no point at which to compare
the declared side with the ambient family, cap or base. This rule
is tested by [vanish.lang](../test/s2/vanish.lang). When writing a
restriction by hand, omit sides that have become empty. Text that
keeps an ill-formed declaration can fail the extra check on written
sides. The substitution rule acts on checked systems.

## Cubes and conversion

The small universe `Type 0` classifies the admitted sets. Its ambient
level is 1. Use the ambient level for the universe, equivalences and
path judgments. Do not store a universe in itself, enumerate it or
send it to a target. The [path](../test/s2/path.lang) and
[Glue](../test/s2/glue.lang) examples use this distinction.

A [computed type](../test/s2/computed-type.lang) must check as
a term of `Type 0`. For example, `at p i` can serve as a type if
p is a path in the universe. Check the same premise in a top-level
declaration and in an inner judgment. This also permits a composition
or transport returning a type. A value in the resulting type has
no additional universe level.

**Indexing.** Let X(D) be all partial assignments on D. A digit is
free, i0 or i1. For a substitution from E to D and a point of X(E),
set a digit of D if the image is forced to an endpoint. Otherwise
leave it free. This is a functor. In fact, a formula is forced to one
if it holds when all remaining bits are zero. Substitution of the
images then gives exactly their forced bits by the endpoint theorem.
This proves the composition rule for the point map. Identity is
immediate on each digit. Adding a fresh name takes the product with
the three digits. A face holds at precisely the points in its upward
closure. Its preimage is the support of its pullback.

This interpretation is for fibrant types. Compare dimensions by the
full free lattice. In particular the generic point is essential. A
line of types can have the same object at each end and a different
object in between.

**Types and sections.** Use the groupoid with one arrow between each
pair of points of X(D). A small family gives a set A(x) at each
point x and a bijection c(x) from a common set of indices. The arrow
from x to y acts by c(y) c(x)^-1. This action preserves identity and
composition by cancellation. Conversely any such functor has these
charts. Take the arrows from one chosen point. Changing the common
chart changes no arrow.

Compare universe diagrams by the ordered set codes and the arrows
from one point. This compares all arrows by composition. At each x a
data term selects an element of A(x). Check that the arrows take that
element to the selected element at the other point. A term of
`Equiv A B` gives bijections e(x) that commute with those arrows.
Test both inverse equations at every code of a table. The identity
map also works at the full Nat size. Commutation from one point
implies commutation for every pair. Compare sections pointwise.
These comparisons respect precomposition with any point map. An
equivalence can relate different set codes. Conversion of such codes
still needs equality.

**Paths.** In `PathP A a b` check the family at a fresh axis. Check a
and b against the two restricted types. `Path T` uses the weakening
of T. A term consists of a section in the extra axis with precisely
these restrictions. The rule is recursive, so each path in a path
adds another axis and keeps all earlier boundaries. Compare types
including both boundaries. A `path` abstraction checks the section
and both restrictions. `at` pulls the entire section and type back
along the argument. Thus beta is substitution and both endpoint
rules follow from the checks. Abstracting evaluation at a fresh axis
pulls the section back by the identity, which proves eta. Reversal
substitutes `rev` and is involutive. `refl` requires a constant family
and convertible endpoints. Weaken the endpoint to obtain its section.
The rules also apply on a face by restriction to each alternative.

The implementation uses [grids](../src/kernel/grid.c) with the oldest
axis first, in the low ternary digit. A map replaces the low block of
digits and retains the high block for path axes. A grid must fit 6561
points, including any path axes. This finite representation evaluates
the full diagram of a judgment. The arguments above apply to any
finite context. None uses a test bound as an induction hypothesis.

## Filling

Use [fill.lang](../test/s2/fill.lang). Give `fill` a family, an
initial cap and a system of lines. Specify the face outside the
filling binder. Each line must have the given family on its face.
At i0 it must equal the restricted cap, including any maps. Check
agreement on intersections. Each inner path axis adds its two fixed
boundaries as extra sides. To give a filler it suffices to extend
the innermost diagram and satisfy these sides. This follows by
induction on the path type.

Write x for all coordinates except that of the fill and s for the
point (x,i0). Work pointwise at y = (x,r).

1. For a set, take the image of the cap at x by the arrow from s
   to y. For an equivalence, act by the destination arrow on the left
   and the inverse source arrow on the right. Composition of arrows
   proves the section equations. At s both arrows are identities.
   Each prescribed side agrees because it is a section through the
   same cap.
2. For a universe, use the cap object and chart when no side
   prescribes a value. On a side take its object at y. Use the
   side arrow from s to y composed with the cap chart at x. At s
   this gives the cap. Between any two points of the side, the
   intermediate cap arrows coincide with its arrows at i0. Cancel
   the charts. The result is exactly the given side arrow. Hence a
   different choice of coordinates on a side gives the same result.
   Compare these aligned charts and objects at every intersection.
   These checks establish agreement of all the maps, including
   those on path boundaries.

This constructs a total diagram of the stated type. Restrict along
any context map. The map preserves s, face membership after pullback
and every arrow used above. Thus the construction is uniform. In
a constant family with constant tubes the construction gives the
weakened cap. `comp` is restriction of the filler to i1. `coe` uses
the empty tube. It computes to identity in a constant family.
Successive transports in a set compose by cancellation. For
`concat p q` fill the path family from the fixed start of p to q(j)
with cap p. The outer edge runs from the start of p to the end of
q. In the universe its arrow is the composite of the two arrows.
This gives coherence of transport without identifying the entire
composite line with another line by its endpoints.

## Glue and univalence

For `Glue B S`, check a partial type A and a natural equivalence
e into B on every side. On an overlap check the object codes and
the maps. On the support set the object to A(x) with chart
e(x)^-1 b(x), where b is the chart of B. Else use B and b. The
chart formula shows that the map to B is e on the face and the
identity elsewhere. By naturality of e all arrows within the face
are exactly those of A. Thus the type reduces on the face. To
introduce a value use the inverse images of the base element.
Check the prescribed partial values against these images on the
exact support. They agree on intersections by injectivity.
`unglue` applies the map to B. Both inverse reductions follow
pointwise. The set filling rule above applies with these charts.
It commutes with `unglue` by the same cancellation. These formulas
depend only on membership and restricted data, so commute with
all substitutions. The [uniformity test](../test/s2/uniform.lang)
uses a nonidentity map in a universe tube. One substituted face
becomes a union of two faces. Both constructions give the same
diagram. Replacing its end by a constant family is refused.

See [ua.lang](../test/s2/ua.lang). For `ua e` glue A to B on i0.
Transport in this line is b (e^-1 b)^-1 = e. Thus
`pathEquiv (ua e)` computes to e. For a line p in the universe,
`pathEquiv p` takes the arrow from its start to its end. Inversion
and commutation follow from the chart laws. Put q = ua (pathEquiv p).
The other composite need only be connected to p by a path.
`uaEta p` constructs that square. At the initial outer edge put q.
Else put p. Align q at the inner start with p by a change of chart.
That change is common across the context because the initial edges
are equal as diagrams. At the inner end the charts agree because the
two lines have the same transport. The inner boundaries are therefore
constant and the two outer edges are q and p. The construction is
natural and supplies the second homotopy. This proves univalence
for the universe of admitted sets. A swap of two elements gives
a loop which cannot equal reflexivity. Equal transports alone do
not give judgmental equality of lines.

## Local quotients

See [quot.lang](../test/s2/quot.lang). On a fixed finite set A
give a total class table c and representatives r. Require
c(r(j)) = j at each declared class. This proves that exactly these
classes are reachable. The relation c(x) = c(y) is reflexive,
symmetric and transitive by equality. Also r(c(x)) is related to x.
Every equivalence on an enumerated finite set has this presentation.
Number its nonempty classes and choose a member of each.

Use the discrete set of classes as the normal form. `mkQuot Q x`
computes to c(x). This differs from Sigma `pack`. `relPath` checks
the relation and gives the constant line of that class. All paths
in a fixed discrete set are constant by the section equation.
Thus parallel paths in Q have identical diagrams. `quotTrunc`
checks their common type, endpoints and diagrams before constructing
the constant square. Fills and transport use the set rule. A line
of quotient types in the universe can permute the classes.

**Dependent elimination.** Give a small fiber F(j) per class. At
each raw point x supply D(x), e(x) from D(x) to F(c(x)), and a
value v(x) in D(x). The equivalence check includes both inverses.
For related x and y use transport e(y)^-1 e(x). It is the identity
for x = y and composes by cancellation. Compare every e(x)v(x)
with the transported value at r(c(x)). This suffices for every
pair by transitivity and is necessary by taking y = r(c(x)).
The lifted relation paths are these equalities in the common fiber.
They have unique parallel-path images there. The checker constructs
the line and square at each generating comparison.

`elimQuot` returns the common value in `motiveAt`. The comparison
proves the point equation for every x. The line and square prove
the remaining equations. Conversely the point equations determine
the section at each representative. This gives uniqueness. Reindexing
preserves all the equations because the checked tables are closed
and each lookup is at the observed class. Motives outside the
small-set rule require further coherence and are refused.

**Propositions.** [trunc.lang](../test/s2/trunc.lang) uses `Trunc A`.
Its size is zero when A is empty and one otherwise. Check the
witness before `hide` returns the single code. `squash` computes
the constant line between any two such results. `elimTrunc` checks
a fixed target with at most one code and a total finite case table.
The results must agree. Taking their common value satisfies every
point and path equation and does not inspect the hidden witness.
These rules have no effect on paths in the universe.

## Base values

Use the [S4 admission argument](ADMISSION.md#s4-fixed-observations)
for the sets of observations. A field word and a scalar reply have
fixed data codes. A block has a fixed shape. There is no universe
path constructor for block shapes. Use the identity arrow for a
block at every pair of points. Compare the entire shape before
comparing values. A product of fixed observations takes the
component arrows and compares the ordered components.

Fix a case of each finite binder. In a fixed type with identity
arrows, the section equation says that every point has the same
value. Thus the evaluator can read any one point. Each primitive
checks its operands, computes a deterministic result and returns
the constant section. This also applies to decoding a refusal.
There is no projection rule for the missing value. For a case
split, check the rule at each assignment. A failure at any case
prevents the declaration.

The restriction of a constant section has the same value.
Transport copies the value. For a fill, extend the cap by this
constant section. A side must agree at the cap and then agrees
everywhere by the section equation. The same argument applies to
the two endpoints of a path in a fixed type. Check both endpoints
and all inner boundaries. This adds no new dimension, face or
history equation. See [the field line](../test/s4/field.lang)
and [byte transport](../test/s4/bytes.lang).

At a closed base type the observed words determine the value.
Equality of digest values proves only equality of their bytes.
It does not identify two preimages. No hash test changes source
conversion. A database hash selects candidates for a byte check.
This argument covers the fixed operations and accepted terms.
It gives no new rule for dependent elimination on large sets.

## Protocol computation

Use the same identity arrows for the [S5 products](ADMISSION.md#s5-protocol-products).
Normalize earlier definitions before use. Reduce each operation
on its checked operands at each finite assignment. Check the role
and shape before taking a field. A malformed constructor or an
unsupported argument fails the judgment. A well-typed predicate
can compute a negative result. A decoded command can compute a
typed refusal. Preserve those two values during conversion.

For substitution, fix a finite assignment and restrict a section
to the selected face. Projection gives the same complete components
as projecting before restriction. Each hash uses the same frame.
The checks of policy, membership and certificate use the same
ordered operands. Induction on the loop index gives identical
receipts and state. The command dispatcher tests the same conditions
in the same order. It returns the same reply, fields and event.
Thus evaluation after substitution agrees with substitution in
the result. The argument uses equality of operands in the forward
direction only. It needs no inverse of a hash.

Normalization ends by the earlier term, binder and work bounds
and the [finite loop bounds](RELATIONS.md#work-bounds). For a
closed term compare the entire normal observation. A state digest
does not replace the ledger in a conversion check. Transport,
filling and reversal use the constant-section rule above. The
[registration path](../test/s5/register.lang) checks finite
substitution and reversal. The [threshold laws](../test/s5/threshold.lang)
compare projected replies and states, including a refused change,
and apply a path to two independent coordinates. Keep the opposite
history product in the [order calculation](HISTORY.md#issue-and-abort).

## Preservation, conversion and closed results

Fix the earlier checked declarations, a list of dimensions, a face
and an assignment of ranks to the finite variables. A type judgment
gives a family on every alternative of the face. A term judgment
gives sections of those families with their specified boundaries.
Equality means equality of these interpretations, using all arrows
of a universe diagram. For dimension expressions use lattice
equality. For faces use equality of support. In particular, these
last two comparisons have different domains.

**Preservation.** Induct on the checking derivation, in declaration
order. A variable selects the given coordinate or rank. A name
selects an earlier checked object at its argument map. Formation of
a finite set checks its codes and decoders. The [evaluation equation](ADMISSION.md#cells-and-substitution)
checks the step for a constructor or derived operation. For a
universe term, the objects and arrows supply exactly the family
required by elimination into a type. A path body supplies its
section and the endpoint comparisons give both boundary premises.
Application restricts both the section and the family. Restriction
commutes with each remaining path boundary because they use different
axes. In the filling case the extension calculation proves the
section and cap equations. The prescription calculation gives all
side and internal path equations. Glue changes coordinates by the
checked inverses on the stated support. Its two value rules preserve
membership by those inverse equations. Quotient elimination uses
the checked image in the requested fiber. The unique path images
prove its remaining premises. Local witness elimination uses its
unique result. These are precisely the reductions used in the
diagrams. Each result has the stated type after reduction.

**Substitution and conversion.** Precompose with the point map of
a dimension substitution and select branches for the supplied
finite ranks. The proofs above show that these steps commute with
the formation, introduction and elimination clauses, including
filling at a new axis. A bound can prevent a new materialization.
It cannot alter the mathematical restriction. All clauses use only
the chosen ranks, object codes, maps, face support and ordered
boundaries. For a chart change the common factor cancels from every
arrow. In a filler or a Glue type it also cancels from the resulting
arrows by the alignment equations. Hence replacing a premise by
an equal interpretation preserves the conclusion. A section at a
converted type satisfies the same range, action and boundary tests.
This proves congruence and sound conversion for the admitted rules.
It makes no claim that arbitrary syntactic proofs can be recovered
from diagrams.

**Closed results.** In the empty dimension context there is one
point. A closed data section gives a rank in its set, or a word
for Nat. Decode a rank with the checked representative. A fixed
empty set has no such section. A closed path keeps its extra axis
and can therefore have nontrivial transport. No reduction replaces
all paths by reflexivity. Only a closed scalar or an independently
checked scalar entry has executable meaning in the
[local safety judgment](SAFETY.md). The arguments here are
mathematical proofs for these rules. The C implementation is part
of the trusted checker. The tests exercise it and include failing
controls. The compiler has no rule for importing a claimed proof.
