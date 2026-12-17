# Canonical source and JSON checks

Build with `make build`. Use the local compiler on public inputs.

```text
build/langc fmt test/s10/observations.lang > build/observations.lang
build/langc fmt --check build/observations.lang
build/langc check --json build/observations.lang
build/langc check --json test/s10/refuse/endpoint.lang
```

The first check is silent. The first JSON line reports ten typed
definitions and five laws. The last command exits 1. Its four parsed
definitions include two that checked, with one law discharged. The
second path fails at `swapped` on line 3, column 1.

The [Skill](../SKILL.md) walks through a repair. The [MCP checker](MCP.md)
returns this same JSON line in a text item, using a fixed diagnostic
label and a 32 KiB inline limit. Match the request ID, check
`isError` and read `ok` before using any entry. A protocol error
supplies no check result.

## Formatter

`fmt FILE` writes the canonical source to stdout. `fmt --check FILE`
compares the complete byte strings and writes no source. Neither opens
the input for writing. **Comments are discarded.** Redirect to a
different file and review it before replacing anything. A shell can
truncate the input before the compiler starts if both paths are equal.

| Exit | Meaning |
|---|---|
| 0 | Print succeeded, or the input was already canonical in check mode. |
| 1 | A lexing, parsing or formatting refusal, or `FMT_DIFF` in check mode. See stderr. |
| 2 | Usage, input or output error. The input limit is 1,048,576 bytes. |

Both modes parse syntax. This includes the editor spelling `def x := 1`
and the syntax of a family, axiom or recursive definition. The file
checker still requires a type and enforces all admission rules. Run
`check` separately. Lexing uses the usual `--` line comments. Bytes
inside a comment are trivia. Unexpected bytes outside comments,
including NUL, are errors. The printer finishes the whole result in
the arena before writing anything. An OS write failure can still
leave a partial stream.

Names, apostrophes, binder order, annotations, constructor order and
argument order survive. Decimal naturals and universe levels lose
leading zeros. Adjacent equal binder annotations share one group.
For example, `Sigma (x : A) (B x)` becomes `(x : A) * B x`.
Lambdas combine adjacent binders. Application associates left and
arrows associate right. The printer inserts parentheses to preserve
each use of a function or argument.

There is one space between tokens except just inside parentheses.
A continuation starts two spaces in, plus two per open parenthesis
up to eight spaces total. The soft width is 96 bytes. The printer
tries to keep a parenthesized argument together and moves a long body
to the line after `:=`. It never splits a token. There is a blank line
between declarations and one final LF. No declarations give zero bytes.
If that result exceeds the input limit, use just one space between
adjacent words or numbers and omit all other whitespace, including the
final LF. This choice depends only on the tree.

## Why the round trip preserves the program

Consider parsed trees up to source locations, allocation and sharing.
The following argument assumes the documented host resources.

1. Every leaf prints one legal name, numeral or `Type` and level.
   The lexer recovers the same tokens and values. The compact rule
   separates all adjacent word-like tokens. No two neighboring
   punctuation tokens in this grammar can fuse into a different
   operator or start a comment.
2. Induct on terms. Printing the left spine of an application gives
   the head followed by its arguments in order. Each argument and
   head is an atom, with parentheses for any compound term that needs
   them. In an unnamed arrow the left side is an application or atom.
   All right sides of arrows, products and lambdas are full terms.
   These are exactly the parser's three precedence contexts.
3. The parser expands each group in name order, assigning the same
   annotation tree to each binder. Merge only equal canonical
   annotation tokens in the same binder form. By induction these
   reparse to equal subtrees, even under shadowing. Adjacent untyped
   lambda binders remain untyped. Printing a prefix `Sigma` in an
   atom position wraps the infix form in parentheses. This replaces
   the parser's `Sigma` nesting step. Its final atomic body requires
   at most the depth already needed for the binder type.
4. Constructor fields use the same grouping rule. Reassemble each
   declaration with its original kind and flags, then preserve the
   list order. The embedded domain is loaded separately. In compact
   mode grouping, numeral shortening and removal of redundant
   parentheses never add bytes. Even the parenthesized infix product
   is shorter than the prefix `Sigma` spelling it can replace.

Thus parsing the result recovers the same tree. Reprinting that tree
chooses the same tokens and layout, proving idempotence. The checker
resolves the same references, judgments and ordered arguments.
Evaluation, safety evidence, editor identity and target lowering take
the same inputs. The implicit scalar-free T1 protocol digest also uses
this canonical text, as described in [T1](T1.md). See the
[executable comparisons](VALIDATION.md#s10-gate) for the tested scope.
This argument concerns source preservation. Execution equivalence of
the targets remains open.

## JSON line format

`check --json FILE` runs the same checker as `check FILE`. With a
writable stdout it emits one object followed by LF, including on
refusal. Stderr stays empty. Exit 0 means success, 1 a source refusal
and 2 usage or file failure. A failure writing the line also exits 2.
Check the exit status, `schema` and `ok` before using any entry.

```json
{"schema":"signet-check-v1","ok":true,"counts":{"parsed":10,"typed":10,"laws":5,"domain":{"defs":5,"laws":0}},"entries":[],"diagnostics":[]}
```

All keys are required. Counts and bounds are nonnegative JSON integers
except the two quoted 64-bit bounds. Arrays follow source order.

| Field | Meaning |
|---|---|
| `schema` | The string `signet-check-v1`. |
| `ok` | Boolean. True only after the entire file passes, including safety. |
| `counts.parsed` | Complete program declarations parsed before the first failure. |
| `counts.typed` | Complete program declarations that passed elaboration, including static kernel judgments. |
| `counts.laws` | Discharged equality or path declarations in that typed prefix. Count one per outer judgment after function binders, including finite and dimension quantification. |
| `counts.domain` | `defs` counts checked domain definitions excluding families. `laws` counts their laws. Both are independent of program totals. |
| `entries` | Checked interfaces on success. Empty on failure. |
| `diagnostics` | Empty on success. One first-failure object on refusal. |

Lexing precedes parsing of the whole file. A late lexical error
therefore gives zero parsed declarations. A parser error can preserve
a parsed prefix but no typed definitions. Domain and program parsing
both finish before elaboration starts. The pinned domain has five
definitions and no laws. A type error stops at the failing declaration.
Safety follows elaboration and can refuse a fully typed file.

A law has result `Path`, `PathP`, `Eq`, `DimEq`, `FaceEq`, `OnDim`
or `Entails`. Scalar equality includes checked aliases and type
applications that compute `Eq`. The reporter opens function types with
fresh variables in a separate evaluator when needed. A type parameter
named `Eq` is still a parameter. A proof inside a pair or a term used
in a proof does not add to the count. One path over a product counts
once.

### Entries

Each object contains `name`, `kind`, `target` and `safety`. The name
is the full source identifier. Only the following summaries are public.

| `kind` | `target` | Fields of `safety` |
|---|---|---|
| `scalar` | `null` | `params` (arity), `result` (`"Nat"` or `"Flag"`), inclusive `low` and `high` as decimal strings, `steps`, `code_bytes` and `stack_words` from checked IR evidence. |
| `state` | `null` | `envelope_bytes` for a local `WordState` request. |
| `manifest` | `"T1"` or `"T2"` | `input_cap`, `output_cap`, `memory_cap`, `step_cap` and `perm_cap` from a closed checked `Manifest`. |

Target-specific checks still apply at build time. For example, both
T2 verifier profiles can occur in a checked file. A build must select
the right one and supply a compatible public policy.

### Diagnostics

| Field | Meaning |
|---|---|
| `code` | Stable text-check code, or `USAGE` for an invalid JSON invocation. Branch on this field. |
| `def` | Full definition name or `null` when unavailable. |
| `line`, `col` | One-based line and byte column of the failing lexical item, parser token or start of the failing declaration. LF advances a line. A tab counts as one byte. Use 1,1 for a source failure without a finer position, and `null` for usage or I/O. |
| `message` | Diagnostic detail, including the source path for lexing and parsing. |
| `hint` | Suggested repair for the refusal class. Wording can change. |

The line uses printable ASCII. Quotes and backslashes have JSON
escapes. Controls and non-ASCII characters use lowercase `\uXXXX`
escapes, including surrogate pairs. A malformed UTF-8 byte in a file
name maps to the corresponding U+00xx character. Diagnostics can
include file names and identifiers. Keep inputs and paths public.
