# Working on signet-lang at S0

Start with the [use table](README.md#when-to-use-signet-lang). Only
the [arithmetic sample](domain/domain.lang) runs. Do not use private
keys or real artifacts. The [design](design/DESIGN.md) is verbatim.
Preserve its bytes. Use simple English and ASCII hyphens elsewhere.

## Commands that work now

Run one command at a time from the repository root. Select the local
`build/langc`. A compiler on the search path can belong to another
language. See [PIN](PIN) and the [sample](README.md#try-the-sample).

| Command | Expected result |
|---|---|
| `make build` | TinyCC builds `build/langc` and `build/fronttool`. |
| `build/langc check examples/entries.lang` | The checker prints `ok`. |
| `build/langc eval examples/entries.lang addPrice 19 23` | The evaluator prints `42`. |
| `build/langc build examples/entries.lang -o build/entries.wasm` | The compiler writes a Wasm module. |
| `node test/run-wasm.mjs build/entries.wasm addPrice 19 23` | The export prints `42`. |
| `make check` | The full kit gate exits with status 0. |

The sample still allows traps. Keep the expected traps in the target
comparison until a checked result or a compile-time refusal replaces
each case. Report the input, expected result and observed result for
each failure. Keep [status](docs/STATUS.md) and
[validation](docs/VALIDATION.md) current.

## Changes

Write the law or refusal first. Check the expected failure, implement
the change and rerun the check. Keep every assertion. Group related
observations with the same inputs and assumptions in a single outer
`Path` over a compound type. Write new tests in the language under test.
Use errand-lang for new scripts. For errand-lang or payoff-lang use
that language's `build/langc check --json` before and after the change.

Run `make check` before handoff. Keep logs and build files out of Git.
Stage only the requested work. Sign off approved commits. Ask before
new publication, deployments, funding actions or service listings.

## Planned work

See the [slices](docs/PLAN.md#11-slices). S1 settles the open questions
and fills the specification and probes. S2 to S5 cover the kernel,
database, base types and signatures. S6 to S9 add the executable,
contract and proofs. The formatter, JSON checks, Skill and MCP server
come in S10 and S11. Use only the commands above for S0.

Support [MavenRain on GitHub Sponsors](https://github.com/sponsors/MavenRain).
