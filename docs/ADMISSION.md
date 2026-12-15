# Finite admission

This note gives the arguments for F1 to F15. The judgments are for
checked source terms. The [cube rules](COMPUTATION.md) give the meaning
of a path. The [source tests](../test/s2/accept.txt) include examples.
The [refusal list](../test/s2/refuse/expect.txt) gives an expected error
for each negative test. A finite test alone proves no rule for a
variable size.

## What a value contains

Use a named, static value of type `Presentation`. For example, use

```text
def bits : Presentation := present Flag 2
def words : Presentation := present (BoundedList (Carrier bits) 3) 15
def same : Presentation := words
def item : Carrier same := list flagYes flagNo
```

The value holds a bound and a checked sort. The sort contains a
signature, its parameter sorts and the data needed to compute its
quotient and observers. For a fixed signature the tag selects the
construction and evidence below. For a supplied signature the checker
builds the tables and term witnesses in [cell.c](../src/kernel/cell.c).
Only earlier, closed definitions can supply these values. An alias
shares the whole value. A new instantiation computes a new bound and
checks the arguments. Use of a presentation checks the rank witnesses
and bound again. A guest cannot supply a proof bit.

For a data sort A write a for the number of its classes. Give each
class a rank in [0,a). A rank is local to its type. Store a result
only after checking the type and range. Equality of small sets uses
their full code, including the parameters, grades, indices, fibers,
class and representative tables, and the identity of a user signature.
Equal cardinalities alone give no conversion. The explicit admission
limit is 256 ranks per sort. Flag has two ranks. Index n has ranks
0 through n-1. A larger index and the machine Nat can occur in kernel
judgments. They cannot serve as explicit finite parameters here.
The small universe has no rank table.

We use a separate product of observations to check joint path laws
when a product of data exceeds the table limit. Check both terms at
each component type. Compare both components and restrict both by the
same substitution. A path to such a pair entails each component path
by projection. A pair of component lines with matching endpoints
gives the pair line by formation. No rule converts this judgment into
an oversized data table. See [finite.c](../src/kernel/finite.c).

## S4 fixed observations

Use the [local base profile](BASE.md) for the exact bounds and
operations. Derive Goldilocks from Index p with its own type tag.
Keep the canonical rank in a full 64-bit word. A FieldReply has the
p success ranks, then BadInput and ZeroDivisor. Decode the eight-byte
representation of a rank to represent each success. A short input
and inverse at zero represent the two refusals. Use the five
PathReply constants as ranks 0 to 4. The finite audit can enumerate
PathReply. It refuses a table over Goldilocks or FieldReply before
converting any rank to a table index.

Derive a bounded string from a length in Index (k+1) and one
Index 256 per position below that length. It has at most
1 + 256 + ... + 256^k observations. A digest has p^4 canonical
encodings. A vector of k digests has at most p^(4k) observations.
A path at fixed purpose, k and d has at most k p^(4d). A key test
witness has 256^32 values. Bound an opening by p^4 times 256^32.
Use the image of the actual constructors for each role. In
particular, no argument assumes that every digest is a hash of
some artifact.

Use a fixed product of observations for each of these large data
types. The type records its role, bound and tree parameters. The
value records its length, reply tag and bytes. The lengths for
vectors, roots, paths, digests, openings and key witnesses are exact.
Only the refused DigestReply has no digest bytes. An Ok digest of
all zeros remains a separate observation. Check the grammar before
packing and again after reading a value. The caller cannot supply
a type tag, result bit or byte pointer to the kernel.

Split each string at its middle down to blocks of at most eight
bytes. At a leaf, pack the bytes high byte first. The length fixes
the number of bytes to extract and preserves leading zeros. For the
empty string use the word zero. For a longer string the split fixes
both child lengths. By induction, unpack after pack gives the same
string. The inverse holds on canonical trees. Compare all words
and the length, including the reply tag. Reject a nonzero unused
bit. No digest or address replaces this comparison.

For closed terms use equality of these typed observations as the
quotient. Every retained class has a checked term as representative.
For a product, concatenate the component observations. For a vector,
take the entries at the eligible indices. For a path, take the index
and ordered siblings at the fixed context. The decoders above and
the exact frame grammar recover the entire tuple. The status and
successful projection recover a reply. Equality of observations
implies the same input to each operation, including the complete
input to each hash. The field, byte, tree and commitment rules are
deterministic on those inputs. Thus they preserve the quotient.
This implication needs no collision assumption. The converse for
a hash is unavailable. These constructions do not add a guest
signature, a new recursive former or a new explicit table rule.

Use [blocks.c](../test/s4/blocks.c) for the representation controls
and [the S4 laws](../test/s4/accept.txt) for the guest rules.
They include joint products, projections with high bits, finite
binders, transport, path application and typed refusals. Recheck
this argument before adding operations or an input grammar.

## S5 protocol products

Use the S4 fixed-observation construction with a separate shape
for each row. Each range below gives an upper bound in bytes.
Use only the image of the checked constructors. The
[layouts](RELATIONS.md) fix all lengths, field order and roles.

| Type | Bytes | Checks that recover the observation |
|---|---|---|
| Policy | 84 + 32n | n, registrar, one or two issuers, t, K, policy digest and n ordered keys. Check unique keys, root and policy. |
| Site | 52 | Program, mode, chain, instance ID and two positive caps. |
| Request | 204 | Site, policy, K, n, t, terms and B. Check the request hash again. |
| Share | 196 to 324 | Index, B, ISSUE, key, response, challenge and the exact indexed KEY path. |
| Certificate | 205 + 32k or 206 + 32k | Counts, bitmap, six digests and k ordered receipts. Check all three final bindings. |
| View | 180 or 216 | Mode selects the fields. Only the chain case has a count and checkpoint. |
| Ledger | 200 to 2736 | Header, u active slots and one receipt per set bit. Check the slots, positions, counts and roots. |
| Step | 216 to 2752 | Four words followed by a ledger. Recover the event from the selected completion. Refusals have no selection, write or event. |

Derive a four-byte number from four Index 256 ranks in order.
Use Index 14 for a reply code and Index 5 for a phase. For each
variable part, first take the checked size and then the finite
product at that size. A bitmap is a sequence of n bits, with zero
spare bits in its encoding. A conditional part uses a finite sum.
For example, a ledger consists of a fixed header and at most four
slots. Each slot has a product indexed by its set bits. Thus even
the Step observation lies in the union of byte products of lengths
0 through 2752. No runtime address contributes an observation.

Check the whole product on construction and at each projection.
Treat the path witnesses of a law as static. The equations for
registration and each share check the corresponding private test
inputs before projection to public data. A decoding check alone
cannot establish possession, a valid signature or a reachable
state. Keep relation checks and the externally authenticated
prefix of the history as separate premises.

The middle split argument above applies to all these bounds. Equal
typed observations give identical operands, including order, to
the [deterministic rules](COMPUTATION.md#protocol-computation).
Thus each rule respects the quotient. Retain a checked expression
as the representative of each inhabited class. No enumeration of
the byte products, cast between roles or general recursion rule
follows from this construction. See the [admission controls](../test/s5/admit.c)
and [expected refusals](../test/s5/refuse/expect.txt).

## Cells and substitution

For a family X of variables indexed by sorts, T(X) consists of the
finite, well-sorted trees made with the signature and variables.
The unit makes a leaf from a variable. To extend a substitution f,
replace a leaf x by f(x). At an operation, extend at each child and
retain the operation. This gives the left unit at once. Substitution
of variables is the identity by induction on the tree. For successive
substitutions f and g both orders give the extension of g on f(x) at
a leaf. At a node the induction hypotheses give the same children
in order and hence the same node. This proves associativity and gives
multiplication by substitution of terms for leaves of terms.

Give each sort its checked rank set. Give each operation the function
on ranks stated below. For environment e, evaluate a variable by lookup
and a node by applying this function to the evaluated children.
Induction at the same two cases gives the substitution equation

```text
eval(e, extend(f,t)) = eval(x -> eval(e,f(x)), t).
```

Take equality of evaluations in every allowed environment as the
relation on terms. Equality at each input is reflexive, symmetric and
transitive. The node clause proves congruence. The equation proves
stability under substitution. A change of variable names is the
variable case of substitution. For a closed carrier retain exactly
the image of closed terms. Each constructor below has a decoder on
that image. Induction using the decoder gives a representative. The
rank calculation on the decoded term gives the original rank. The
other composite gives a term related to its input. An observer that
agrees on that relation factors by evaluation on representatives.
The factor is unique since each rank has a representative. The listed
observations recover the rank, so equality of all their values also
implies the relation.

For a local `Quot`, apply the class table to the rank of each point.
Check one point per class and check the class on every supplied
representative. For `Trunc`, retain a single class exactly when the
source has a point. The only eliminations of a hidden value have a
proposition as target. The point, path and higher-path checks are in
the [quotient rules](COMPUTATION.md). In particular, all uses of a
quotient argument below are on its class. For a raw observation the
checker must also compare it at every point with its value at the
representative, after any required transport.

An open finite path law checks all ranks of its first argument and
then all ranks of the next domain at that assignment. It checks the
whole remaining path in each leaf environment. Induction on the
binders proves coverage of the product, including a dependent
product. The type and proof have separate name environments with
the same typed ranks. Lambda checking uses the same rule. Check the
annotation of `asTerm A x` and check x at A before using the result.
Use explicit slot syntax on an empty domain. Refuse a binder if the
body would never be checked. Refuse conflicting local and global
names. No closure survives this computation.

Keep a tree of checked instances for [later use](../test/s2/instantiate.lang).
There is one branch per rank. Store the domain at this node, since
an earlier rank can change a later domain. At each leaf store the
entire typed path, including its endpoints and maps. Check a use
from left to right at the stored domains. By induction on the
arguments each step selects exactly the assignment that checking
the declaration used. Thus the selected path at the leaf has the
substituted type. The user must supply all arguments.

A [mixed law](../test/s2/mixed.lang) can put dimension parameters
between finite parameters. Add an axis with a single child at a
dimension binder. Use the separate type and term names for this
axis in the respective scopes. At a use, accumulate its dimension
image. Apply all such images to the selected leaf by one pullback.
This commutes with selecting a finite branch. Each finite domain
must be fixed in its preceding dimensions and an argument at that
domain is constant. The same rank is therefore selected before or
after any pullback. Induction gives substitution for a mixed
parameter list by the grid composition law. Storing only a truth
value or just the endpoints would lose this rule for universe paths.
No dimension or proof argument becomes a run-time slot.

In a dimension context a fixed data sort must have constant code and
identity changes of chart. A section in such a sort has the same
rank at all restrictions, by naturality. Rank operations therefore
commute with restriction, including at the endpoints. For a family
with a change of chart use checked transport before an observation.
Changing from chart e to f and then to g acts by
`(g f^-1)(f e^-1) = g e^-1`. Thus conversion to a common chart
commutes with a change of local coordinates. Require this evidence
for the particular observation. A general bijection need not preserve
a constructor. Refuse an implicit use of a varying family as a fixed
parameter.

## F1 through F4

- F1 uses the cell pair(A,B). Rank (x,y) by x*b+y, below a*b.
  Division and remainder by b recover x and y. Their reconstruction
  is the original integer. If b is zero there is no pair to project.
  Both projection equations and joint eta follow.
- F2 uses left(A) and right(B). Assign intervals [0,a) and [a,a+b).
  Recover the tag by comparison with a and the payload by subtraction
  of the interval start. The intervals are disjoint. Decoding proves
  injection and the two case equations. Check the whole table for
  each branch at the common result type, including the unused branch.
  An explicit injection needs tag 0 or 1 and the correct payload.
- F3 uses F2 with a singleton on the left. The nullary case has
  rank 0. Rank some(x) by 1+x. Use the nullary branch at 0 and the
  payload branch on x otherwise. Absence has no payload.
- F4 uses a sort L(j) at each remaining grade. L(0) has nil only.
  At j+1 use nil or cons(A,L(j)). Thus l(0)=1 and
  l(j+1)=1+a*l(j), the sum of a^i for 0 <= i <= j+1. Nil has rank 0.
  The cons rank is 1+x+a*y for head x and tail rank y. Subtract 1
  from a positive rank. The remainder modulo a is x and the quotient
  is y below l(j). Such a rank implies a>0. Induction down the grades
  proves decoding, length, head, tail, order and reconstruction.
  Refuse a head or tail on nil. The rank of a fixed word is unchanged
  at any higher grade. This gives the inclusion when a result has
  spare capacity. There is no argument for unrestricted lists.

## F5, F6 and F8

F5. For Option and Sum E, use the success injection for pure. A
substitution at a success uses its row of the total output table.
The error or absence interval copies unchanged with the same type.
For a success, binding a pure input selects its row. Binding pure
on the right reinserts the payload. For a failure the right unit
copies the failure. For associativity, a first failure passes through
both orders. On a success both orders evaluate the same first row,
then perform the same second bind on that row. Map uses pure after
the payload function. This gives identity and composition by the
unit and substitution equations.

For L, pure(x) has length one. Substitute a row word for each letter,
in order. Concatenation with the empty word on either side is the
identity, by induction on the first word. The same induction on the
first word, with cons as the step, proves associativity of
concatenation. Substitution distributes over concatenation by that
induction. Thus substitution into a singleton returns its row,
substitution of singletons reproduces a word, and substitution twice
equals substitution into each row followed by concatenation. Map
substitutes singletons, so preserves length and satisfies identity
and composition. After i letters the accumulated length is at most
i*m when every row has grade m. Induction to k gives k*m, including
zero. Both association orders have bound k*m*n. Check the full bound
even on a short input. At a larger result grade apply the inclusion
of F4. The two orders still have identical ranks.

F6. For an index below n use a base z in B and one total successor
table on B. After i steps the accumulator is the i-fold iterate on z,
by induction. For a list check a table on A times B. Scan the decoded
list backwards from z. The invariant is the right fold of the suffix
already read. The step on x and the accumulator gives the cons
equation. At the empty suffix this is the nil equation. A change of
representative leaves each lookup unchanged, so both folds descend.
Each uses at most the domain bound or grade steps and one accumulator.
The list also needs at most k decoded slots. The cell fold has the
separate equation test below. There is no unrestricted tree fold.

F8. Filter by a table of Flag decisions on the payload classes. For
Option keep the payload exactly on yes. Return none on absence or no.
For a list start with the empty word. After each step the output
contains exactly the yes letters seen so far, in order. A no step
keeps the invariant without writing. A yes step appends the new
letter, so the output length is at most the number read. This is the
selection fold. Class equality implies equal decisions even for an
observation supplied on raw points. Refuse an arbitrary error sum.

## F7

Fix a token sort A and a family of label sets S(j). Use the sorted
cofree object

```text
C(S)(0)   = S(0)
C(S)(j+1) = S(j+1) * (1 + A * C(S)(j)).
```

At zero retain the label. At a positive depth keep the label with
stop or a token and a child. With s labels at every level, c(0)=s
and c(j+1)=s*(1+a*c(j)). With different labels use the count for the
current level. The rank is the label plus that count times a branch
rank. A stop uses branch 0. An emission uses 1+token+a*child.
At zero use branch 0 and forbid a branch observation. Division
recovers the label and branch. At a positive branch subtract 1 and
divide again for child and token. Each divisor is positive when
required, since a node needs a label and an emission needs a token.
Induction proves the inverse and joint observation laws.

For a labelled state machine, use its label at depth zero. At
positive depth take a stop immediately or take one output and
recurse on the successor with depth decreased by one. This is the
unique map preserving labels and the specified steps. Uniqueness
follows by the zero case and the forced choice of branch and child.
The checker requires a total step table, even on states that one
run cannot visit. A cyclic table permits only bounded demand. A
step performs one lookup. There are at most k steps, k+1 labels,
and k emissions. The prefix observer drops the label, projects nil
at zero demand or stop, and projects cons on an emission. Induction
gives the F4 prefix of length at most the demand. Refuse demand
above k even if the first node stops.

The counit reads the root label. Apply a label map at each level
and preserve the branch and token, recursing at the child. Induction
gives identity and preservation of composition. The counit commutes
with this map by its root equation. Duplicate labels a node by the
whole subtree there. It takes values in C(C(S)), using the smaller
subtree sort at each lower depth. The root is the original tree,
so the first counit law holds. Mapping counit after duplication gives
the original root label and branch. At an emission the induction
hypothesis gives the original child. This proves the other law.
Both ways to duplicate twice label every node by the duplicate of
its subtree. They agree at a stop and recurse on the same child at
an emission. This proves coassociativity. Relabelling before
duplication or mapping the induced subtree map after duplication
labels every node by the same relabelled subtree. The same induction
gives naturality. These arguments work for every admissible depth.
Check each new carrier size, including C(C(S)) and C(C(C(S))).
The direct projection to output words loses the label and cannot
replace this construction. See [cocell.c](../src/kernel/cocell.c).

## F9 through F11

The kernel binder checks a body in a context. An executable table
needs additional evidence. See [table.c](../src/kernel/table.c).

F9. A Table A B has one B slot for each rank of A. Order the slots
by increasing rank, with the first digit least significant. This
gives b^a codes. The empty table has one code even at b=0. A
nonempty domain with b=0 gives no tables. Recover digit i by removing
i lower digits by division and taking the remainder by b. A selected
digit requires a table and an input, hence b>0. The division equation
at each slot proves beta. Rebuilding all slots gives the same rank,
which proves eta and extensionality. For an input quotient a table
given on points must agree with the class representative at every
point. Conversely, class application factors by rank and hence is
congruent. Checking a lambda tabulates every argument. Substitution
in that lambda substitutes in each slot by the evaluation equation.
No free token or continuation can be supplied as a missing slot.

F10. A Section uses the finite family B(i) in place of a constant
result. Use the mixed radices d(i) in slot order. The rank count is
the product of d(i). A zero radix makes the product empty. For an
inhabited table division works at every digit as for F9. This gives
dependent application, pointwise beta and eta. Use `fiberAt` to check
the selected slot type. A checked Descent supplies exactly these
slots after transport from every raw point to the class fiber.
Require its domain and each resulting fiber to agree. Changing a
representative from x to y changes coordinates by the inverse of
the chart for y after the chart for x. The common image is unchanged.
The intermediate chart cancels in a composite. With a map f into
the index sort, take slot f(i) at i, including its type. The identity
reproduces the given slots. Reindexing by f then g takes f(g(i)),
so agrees with reindexing by the composite, including repeated or
omitted indices. This also proves substitution in the family.

F11. For `Sigma (i : A) B`, form B at every rank i. Take the disjoint
sum of the d(i) slots. Use the sum of the previous counts as the
offset for i. The cell `pack i v` adds the offset to the rank of v.
A valid rank lies in exactly one nonempty interval. Its index is the
witness, and subtraction gives the payload at that index. These are
the two projection equations. Adding the offset back gives eta.
An empty fiber contributes no terms. Equal indices select the same
interval. For raw points first transport the payload to the common
fiber. Then equal transported ranks give the same packed term and
equality of packed terms forces both observations. Substitution
selects the same fiber before the rank calculation. The local
quotient point constructor is `mkQuot`.

## F12 through F14

These are kernel rules. A path, an equivalence or a universe carries
no automatic user admission. Reverse a path by applying it at the
reversed dimension. Concatenate by filling. Apply an observed map
to a line at each dimension to obtain congruence. Its endpoints
follow by substitution. Use composition without sides for transport.
For a constant family the chart change is the identity. For the
line of an equivalence the change from the first endpoint to the
last is its forward map. The other inverse uses a checked square.
See the [computation proofs](COMPUTATION.md) for the levels,
boundaries, uniformity and distinction between conversion and a
path. The seed Eq rule does not infer univalence.

## F15 and cell algebras

Refuse an arbitrary guest family. The bounded rule is a value of
type `CellSignature`. Each sort has a finite local quotient of a
raw set R, a class table q, a representative r for each class and
an explicit bound. Each operation has an ordered input list, one
result sort and exactly one raw output rank for every tuple of raw
input ranks. The last input varies fastest. A nullary operation has
one row. The checker tests all indices, widths and output ranges.
Each sort needs at least one observer. Each observer has a finite
result sort and one typed result at every raw point.

For a cell c and raw argument tuple v, check

```text
q(c(v)) = q(c(r(q(v)))).
```

On a tuple, use the appropriate q and r in each slot. Two related
tuples have the same right side. Thus the operation descends. The
checker uses the right side on class inputs. The evaluation equation
above proves the substitution and monad laws for these operations,
including mixed sorts.

Start with empty witness tables. Scan the operation rows. Add a
result when each argument has a witness. Record the operation, row
and the next positive discovery number. Every recorded edge points
to a smaller number. Induction on this number constructs a closed
term evaluating to the recorded point. Each scan with a change
adds at least one point. There are at most N changes for N raw
points across all sorts. At the fixed point the recorded sets are
closed under every operation. By induction on a closed term its
result belongs to those sets. This proves both image inclusions.
Require every proposed point to have a witness, including each
r(i). Together with q(r(i))=i this gives a closed representative
of every class.

For each observer h check h(x)=h(r(q(x))) at every x. For every
two different classes require at least one observation to differ.
Thus the joint observations preserve and reflect the relation.
Congruence by induction on an operation context now implies equality
under every allowed context and observer. The empty context gives
the converse. Adding an observation requires a new checked signature.
A sort name carries the signature and the slot number. Even two
slots with equal counts cannot exchange arguments without evidence.

For `CellAlgebra` give a finite target B for each sort, one total step
on the product of target inputs for each cell and one proposed image
f on each class. Test for every raw tuple v, including nullaries,

```text
f(q(c(v))) = step(f(q(v))).
```

By induction on the term the class lookup is the structural fold.
The base is the nullary equation. At a node use the induction
hypotheses in each input of the step equation. This proves descent
and independence of the chosen term. Reachability makes the fold
unique. Evaluation uses the checked image directly. This also gives
a bound independent of the depth of a representative.

[The indexed example](../test/s2/algebra.lang) has two price sorts
of sizes two and three. The Sigma index selects the correct sort
before projection. Its five codes distinguish both the index and
the price. In general a bounded price family needs the sum of its
price counts, by F11. This example gives no authority to use an
arbitrary kit domain as a source constructor.

## Limits of the judgment

- The static checker limits each explicit sort and operation table
  to 256 entries and each list or cocell grade to 64. A supplied signature has at
  most 16 sorts, 64 cells with up to 8 inputs each, and 64 observers.
  Check size increments before a new multiplication. Each factor
  and preceding nonzero partial product is at most 256. A label
  layer needs at most 256*(1+256*256) before the size test.
- For N raw points and R rows of arity at most h, reachability needs
  at most (N+1)*R row visits, each with at most h input tests.
  Congruence and a fold equation use one scan per table. For m
  observers and n classes the separation test uses at most m*n*n
  comparisons. Keep N witnesses, the finite tables and a tuple of
  at most h ranks per visit. Check the work allowance as well.
- For a constructed sort check the inverse at every rank. Products,
  sums and options need a constant number of rank operations per
  value. List bind scans at most k inputs and k*m output letters
  after checking the rows. Filter, map and list projection use at
  most k positions. A cocell map or duplication traverses at most
  k+1 nodes. Mapping duplication can visit at most (k+1)^2 nodes.
  For table application or pair projection, visit at most one slot
  per rank of the domain or index set.
  Substitution of a table in a section uses at most the sum of
  the two domain counts per new slot.
- The finite law checker limits a telescope to 32 finite parameters
  and a product of at most 65,536 domain sizes along each branch.
  Keep one node per visited prefix and one typed path per leaf.
  Dimension binders use the separate diagram limit. Each node also
  consumes the common work and allocation budgets. A large proof
  can be refused below a size limit. The limits are checker limits.
  A static proof or a finite code alone does not prove the safety
  or cost of a target entry.
