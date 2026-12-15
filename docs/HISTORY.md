# Two-sided observations

The [checker](../src/kernel/history.c) accepts a closed History value.
It gives an alphabet, letter images, a monoid M with unit e, a list
of observations and a bound on each source scan. The carrier
`Hist h` includes the identity of the checked package h. The order
in x*y is x followed by y. All indices below use zero as the first
rank. The [guest examples](../test/s2/history.lang) include two
different quotients of the same addition table.

## A table supplied by a guest

Use `finiteMonoid n e rows letters observations bound`. Give 1 to 16
elements. Check n*n products in row order, their ranges, both unit
laws and every associativity triple. Give a rank for every letter.
Check reachability from e by appending each letter to each new rank.
Keep a prefix and a last letter for every new rank. Each edge comes
from an earlier rank in the discovery order. Induction gives a word
for every discovered rank. When the queue is empty the set contains
e and is closed under append. Induction on words gives the converse.
Require the whole set. The length of a shortest witness is below n.
Each rank can be constructed by `hUnit`, `hLetter` and `hProduct`.
The bound on a scan limits one explicit input, up to 64 letters. It
does not cut off the monoid product. A scan returns an element of
this finite image, never a stored word of unlimited length.

Require 1 to 16 readouts. Each gives a finite result type and a
total table on M. For every x and y, define the relation

```text
x ~ y  iff  o(a*x*b) = o(a*y*b) for all a,b in M and all readouts o.
```

This is equality of vectors, hence an equivalence. In rank order,
compare x with each earlier class representative and reuse a class
exactly on a match. If there is no match add a class with representative
x. Induction on the rank gives pairwise unrelated representatives,
and each x related to its representative. By symmetry and transitivity
class equality implies the relation. Related points have related
representatives, hence the same class. This proves reflection.
The checker forms a local set quotient with this class table and
these representatives. Use a word witness for the representative
as the closed term of a class.

Taking a=b=e gives equality under every direct readout. Replacing x
and y by c*x*d and c*y*d changes the tested contexts to a*c and d*b.
These are again in M. This proves common extension. Apply it first
in one input of the product, then in the other. Transitivity proves
congruence of multiplication. The checker also compares all raw
products with the products of the two representatives after taking
classes. It compares every readout with its factor through the class
table. A new readout requires a new package and a new partition.
For example, observing parity on addition modulo four gives two
classes. Observing the residue as well gives four.

## The opposite product

Use the following operations on M or on its checked quotient.

```text
(a,b)(c,d) = (a*c,d*b)
(a,b) . x  = a*x*b
swap(a,b)  = (b,a)
```

The pair (e,e) is a unit on both sides and acts by identity.
In the product of three pairs the first coordinates multiply in
order, the second in reverse order. Both associations agree by the
two associativity equations in M. The action law is

```text
(a,b) . ((c,d) . x) = a*(c*x*d)*b = (a*c)*x*(d*b).
```

Swapping a product gives (d*b,a*c), the product of (d,c) and (b,a).
Swapping twice gives the original pair. This proves the
anti-homomorphism. Because both coordinates and the middle product
descend, these equations hold on classes. Use `twistProduct`,
`swapSides` and `actOn` on a pair. Use `hAction a b x` to act
directly on x. The [opposite laws](../test/s2/opposite.lang)
quantify over both pairs and the middle element for the full
transformation monoid on two points. They test the order on a
noncommutative example.

If M has n classes and n*n fits F1, decode the product rank by
division and remainder by n. There is always a unit, so n is
positive. For a larger pair keep the two projections as a joint
observation. Require both ranks to come from the same history.
Compute each component by the formulas above. Swapping exchanges
the two checked ranks. The action returns a single rank by closure.
Projection recovers the same components in either representation,
so the proof is independent of the size test. The joint observation
gives no new finite table or executable layout. See
[context-pair.lang](../test/s2/context-pair.lang).

## Scans

Let h([])=e and h(wk)=h(w)*image(k). For the empty suffix,
h(u[])=h(u)*e. If h(uv)=h(u)*h(v), append k and reassociate to
get h(uvk)=h(u)*(h(v)*image(k)). Thus h preserves concatenation.
Forward append has accumulator h(the prefix already read) by its
initial value and the defining equation. Reverse prepend starts
at e. If it has read suffix v, its accumulator is h(v). On the
next letter k to the left, prepend image(k). The homomorphism gives
image(k)*h(v)=h(kv). This proves the suffix invariant at every step.
Both scans end at h(the word), for any bound and any initial action
argument. Applying the quotient map preserves the equations by
product congruence. Common extension and factorization then give
all readouts on both sides. Reindexing the letters by a map that
preserves their images gives the same result by the same induction.
The checker computes both raw scans before it returns a class.

## The signer instance

`signerHistory m k` uses one open request, m members and scan
bound k. Use 0 <= m <= 6 and 0 <= k <= 64. Use m low membership
bits S and one high reply bit d. This includes every assignment of
the previous reply. For a member bit t already in S, retain S and
give the duplicate reply. Otherwise insert t and clear the reply.
Only S is durable. The empty word acts as identity on both fields.

For a nonempty word retain its set U of members. Retain a mark l
equal to its last bit if that member did not occur earlier in the
word, and zero otherwise. The output set is S union U. The output
reply is duplicate exactly if l is zero or belongs to S. To prove
this, write the word as a prefix and last member t. By induction the
set before t is S union the set of the prefix. If t occurs in the
prefix then l is zero and the reply is duplicate. Otherwise l is t
and the reply depends on membership in S. This proves both fields
for every initial state. A refused insert leaves the stored set
unchanged.

Use (empty,0) for identity. For a nonempty right factor (V,r) the
product after (U,l) is (U union V, r minus U), with a singleton or
empty mark. The last member of the right word is already repeated
if r is zero, or if its bit was in U. This proves the formula for
concatenation. A right identity retains the first argument. Each
nonempty set and marked member has a witness. List the other members
once, then that member. For a zero mark repeat the last member.
Different sets are distinguished on the empty input. For the same
set, a zero and nonzero mark differ on empty input, and two different
nonzero marks differ on input containing only one of them. Thus the
representation is faithful. Identity and associativity follow from
composition of the represented functions. There are
2^m + m*2^(m-1) ranks for positive m, and one for m=0. The checker
also tests every product at every initial state, checks separation
and constructs word witnesses from the generators.

Direct observation of the output set and reply at all states
already separates these functions. Therefore the contextual relation
is equality of ranks. The encoded state, set, last duplicate and
count all factor through this observation. Each explicit scan also
checks both actions against the one-letter update on all initial
states. A new event or prefix observation needs a new argument and
check. These rules give no result for an extra event log.

For A=0 and B=1 starting at zero with three members, A and B give
the same count. Appending A gives A,A with state 9 and B,A with
state 3. The former has one signer and a refusal. The latter has
two signers and success. Count alone therefore fails as a state
code. Reading A,A,B backwards and appending gives B,A,A. Both
have the same set, but only the latter ends in a duplicate.
[The failing control](../test/s2/refuse/signers-reverse.lang) and
the [independent transition loop](../test/s2/history.c) keep this
difference visible.

## Issue and abort

The [S5 program](../test/s5/threshold.lang) also checks a small
projection of the real transitions. Fix one authorized live
request with room and valid evidence. Restrict the phases to
Empty, Open and Aborted, in that order. Observe the final phase.
For a refused operation keep the old phase. Use the following
five actions in the supplied table.

| Rank | Word | Images in phase order |
|---|---|---|
| 0 | Empty word | Empty, Open, Aborted |
| 1 | Issue | Open, Open, Aborted |
| 2 | Abort | Empty, Aborted, Aborted |
| 3 | Issue then Abort | Aborted, Aborted, Aborted |
| 4 | Abort then Issue | Open, Aborted, Aborted |

Apply the left action first. Composition of these maps gives the
five rows in `phases`. They differ on Empty or Open. From Empty
reach Open with Issue. Thus a preceding context can distinguish
any two maps. A right extension preserves equal maps. The forward
scan of Issue then Abort gives Aborted. The opposite product
prepends the next action and gives Open in the other direction.
Compare both with the actual Step results. Separately compare the
signer mask for A,B and the duplicate reply for A,A. These
projections do not identify phases with signer sets. They omit
other commands, the clock, storage and the evidence.

## Bounds

For n raw elements, r readouts and l letters, checking the supplied
product takes n^3 triples. Reachability takes at most n*l extensions.
The partition uses at most n^4*r observation comparisons. Store the
product, readouts and linear witness and class tables. The signer
instance checks n*n products on 2^(m+1) initial states. A scan
needs at most k letter slots and two products per letter, plus
at most k direct steps per signer state. The common checking limits
can still refuse a large combination of otherwise admissible checks.
