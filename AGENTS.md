# Working on signet-lang with experimental off-chain proofs

Start with the [use table](README.md#when-to-use-signet-lang) and
the [local safety profile](docs/SAFETY.md). Do not use private
keys or real artifacts. The [design](design/DESIGN.md) is verbatim.
Preserve its bytes. Use simple English and ASCII hyphens elsewhere.

## Commands that work now

Run one command at a time from the repository root. Select the local
`build/langc`. A compiler on the search path can belong to another
language. See [PIN](PIN) and the [sample](README.md#try-the-sample).

| Command | Expected result |
|---|---|
| `make check-s8` | Test masked authorization, batch presentation and bounded execution proofs. |
| `make check-s8-sanitize` | Repeat under ASan and UBSan and compare authorization proof bytes. |
| `make build` | TinyCC builds `build/langc` and `build/fronttool`. |
| `build/langc check test/s2/ua.lang` | The checker prints `ok`. |
| `build/langc check test/s4/keys.lang` | Check the public KEY, root and path examples. |
| `build/langc check test/s5/threshold.lang` | Check the two-of-three relations, command results and refusals. |
| `make check-s5` | Test the bounded relations, computation and scalar replay. |
| `build/langc manifest test/s6/t1_chain.lang --manifest t1Chain` | Print the checked target T1 manifest and digest. |
| `build/langc build test/s6/t1_chain.lang --protocol --manifest t1Chain -o build/t1_chain.mjs` | Write one movable T1 executable with embedded validated Wasm. |
| `make check-s6` | Test T1 manifests, scalar/base/protocol Wasm on Node, Deno and WASI, `t1-verify` and format 4 identity. |
| `build/langc build test/s7/t2_policy.lang --t2 --manifest t2FromPolicy --policy-def pol3 -o build/t2.json` | Write one audited T2 local EVM bundle (creation + runtime bytecode, ABI, storage map, event schema, Cancun gas bounds). |
| `make check-s7` | Test T2 laws/refusals, static bytecode audit, local Geth `evm` Cancun execution, T1/C99/`H_ACTUAL` parity and 16-of-16 gas bounds. |
| `build/langc eval test/s4/hash.lang firstByte` | The first byte of the MESSAGE example is `167`. |
| `build/langc eval test/s2/word.lang answer` | The evaluator prints `42`. |
| `build/langc build test/s2/word.lang -o build/sample.wasm` | The compiler writes a Wasm module. |
| `node test/run-wasm.mjs build/sample.wasm answer` | The export prints `42`. |
| `build/langc check examples/entries.lang` | The checker refuses possible overflow with `SAFETY_RANGE`. |
| `make check` | The compiler, identity tests and separate kit gate exit with status 0. |
| `make editor SQLITE_DIR=../sqlite` | TinyCC builds `build/signet-db` with the [pinned files](docs/EDITOR.md#build-the-editor). |
| `make editor-s4 SQLITE_DIR=../sqlite` | Build `build/signet-db-s4` for a separate format 2 file. |
| `make editor-s5 SQLITE_DIR=../sqlite` | Build `build/signet-db-s5` for a separate format 3 file. |
| `make editor-s6 SQLITE_DIR=../sqlite` | Build `build/signet-db-s6` for a separate format 4 file. |
| `make check SQLITE_DIR=../sqlite` | The full gate also tests all four editors, recovery and transfer. |

Keep the expected seed traps in the kit tests. Do not use the kit
adapter for a checked build. Add cases to the relevant acceptance
and refusal lists for the public checker. Report the input, expected
result and observed result for each failure.
Keep [status](docs/STATUS.md) and
[validation](docs/VALIDATION.md) current.

## Changes

Write the law or refusal first. Check the expected failure, implement
the change and rerun the check. Keep every assertion. Group related
observations with the same inputs and assumptions in a single outer
`Path` over a compound type. Write new tests in the language under test.
Use errand-lang for optional local scripts. For errand-lang scripts,
run errand-lang's `langc check --json` from PATH (matching
[probe/RESULTS.md](probe/RESULTS.md), distinct from signet-lang's local
`build/langc`) before and after the change.

Run the full gate before handoff. Keep logs, database files and build
files out of Git. Use a fresh local directory for each editor test.
Stage only the requested work. Sign off approved commits. Ask before
new publication, deployments, funding actions or service listings.

## Planned work

See the [slices](docs/PLAN.md#11-slices). Read the [S1 decisions](docs/PLAN.md#12-s1-questions)
and the [open items](SPEC.md#9-open-items). Use the
[specification](SPEC.md), [host checks](probe/CAPABILITY.md) and
[local fixtures](probe/RESULTS.md#replay). Run the optional probe driver
in an empty directory against the S1 export. Its proof flags and
cost model are fixtures. S4 checks a [local base](docs/BASE.md).
Read the [protocol](docs/PROTOCOL.md), [S5 relations](docs/RELATIONS.md),
[target T1](docs/T1.md), [target T2](docs/T2.md) and
[security obligations](docs/SECURITY.md) before work on proofs or targets.
Keep the suite provisional. Keep all private data out of test files.
Read the [S8 limits](docs/PROOFS.md) before changing the verifier. Keep the local
witness checks and S6/S7 fixture proof interfaces out of any live proof
interface.
The formatter, JSON checks, Skill and MCP server
come in S10 and S11. Preserve the [database rules](docs/DATABASE.md)
and [safety rules](SPEC.md#8-host-and-target). Keep examples that must
trap in the seed separate from tests for refusal by the new checker.

Support [MavenRain on GitHub Sponsors](https://github.com/sponsors/MavenRain).
