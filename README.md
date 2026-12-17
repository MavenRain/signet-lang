# signet-lang

signet-lang is a planned language for blind threshold signatures.
Suppose two of three reviewers must sign a release without seeing
its contents. Each reviewer signs a commitment off chain. A contract
checks that two different reviewers signed, combines their shares
and records the approval. The holder can then prove that the approval
covers the release. The [plan](docs/PLAN.md) uses only hash-based
assumptions for signatures and zero-knowledge proofs of execution.

**The compiler checks proofs and emits standalone T1 and local T2 targets.**
It can check paths, finite data and observations of signer histories.
It checks a [hash-based example](docs/BASE.md) on public test data.
It also checks [bounded signature relations](docs/RELATIONS.md)
and the results of eight commands in five phases.
It emits one movable [T1 executable](docs/T1.md) (`NAME.mjs`) with
embedded validated Wasm for Node and Deno, a separate WASI module for
comparison, and audited [T2 EVM contract bundles](docs/T2.md) tested in
local offline Geth `evm` (`Cancun`), alongside local scalar Wasm
modules. A separate [local editor](docs/EDITOR.md) stores checked definitions in
one SQLite file. Experimental off-chain S8 and local on-chain S9-v2
[STARK/FRI proofs](docs/PROOFS.md) check authorization, zero-batch
private chain presentation (`--t2 --s9`, `signet-t2-v2`) and bounded S5
protocol transitions in C and local offline Cancun Geth `evm` while
retaining isolated S6/S7 fixture test profiles; the suite remains
provisional under O4, O5 and O6, and the language cannot yet prove
arbitrary Wasm/EVM opcode traces, sign a real artifact or deploy to a
live chain.

## When to use signet-lang

| Task | What to use today |
|---|---|
| Learn by repairing a refused proof | Follow [four graded examples](SKILL.md) from evaluation through target selection. |
| Check public text from a local client | Use [`build/langc mcp`](docs/MCP.md) over stdio. Its only tool takes inline source up to 32,768 UTF-8 bytes. |
| Check whether the last signer was a duplicate | [Replay two signer orders](drafts/README.md) with `make check-s12`. The discovery and funding examples are inactive local drafts. |
| Estimate a deployment from a public fixture | Run `make plan-testnets`, then `build/signet-plan dry-run adiri`. The [offline planner](docs/DEPLOYMENT.md) reports synthetic costs, balance and shortfall. |
| See why a success status can still fail | Run `build/signet-plan simulate sepolia empty-runtime` after preparing the test fixtures. Expect `EMPTY_RUNTIME` and exit 1. No transaction leaves the host. |
| Compare checked example sizes | See the [Signet, Python and Rust measurements](docs/TOKENS.md) with fixed inputs, retries and exact token counts. |
| Format a program or check its layout | `build/langc fmt FILE` prints [canonical source](docs/CHECK-JSON.md#formatter) without comments. `build/langc fmt --check FILE` checks the bytes without editing. |
| Get a fix hint and count completed laws | `build/langc check --json FILE` returns one [versioned JSON line](docs/CHECK-JSON.md#json-line-format), even on refusal. |
| Compare an evaluator with compiled Wasm | Run the sample below. |
| Find callers or change a definition and check its proofs | Use the [SQLite editor](docs/EDITOR.md#try-an-edit). |
| Check transport through a change of type | Use the [univalence example](test/s2/ua.lang) and [kernel rules](docs/COMPUTATION.md). |
| Check a user data type | Start with a [finite signature](test/s2/signature.lang) and the [admission rules](docs/ADMISSION.md). |
| Check a hash, tree or commitment | See the [S4 terms](docs/BASE.md#checked-terms) and [vectors](test/s4/vectors.txt). The suite is provisional. |
| Check distinct signers, retries or refusals | Start with the [two-of-three example](test/s5/threshold.lang), [histories](docs/HISTORY.md) and [protocol rules](docs/PROTOCOL.md#total-transitions). |
| Run a movable T1 executable on Node, Deno or WASI | Build a checked [T1 executable](docs/T1.md) with `build/langc build ... --protocol --manifest NAME -o build/out.mjs`. |
| Build and run a local offline T2 EVM contract (isolated S7 fixture) | Build an audited [T2 bundle](docs/T2.md) with `build/langc build ... --t2 --manifest NAME --policy-def POL -o build/out.json` and run `make check-s7`. |
| Build and run the local S9-v2 on-chain STARK/FRI EVM verifier | Build an audited [T2-v2 bundle](docs/T2.md#s9-v2-on-chain-starkfri-verifier) with `build/langc build ... --t2 --s9 --manifest NAME --policy-def POL -o build/out.json` and run `make check-s9`. |
| Check privacy requirements | Read the [party views and security obligations](docs/SECURITY.md). |
| Repeat an S1 experiment | Use the [frozen S1 inputs](docs/VALIDATION.md#s1-local-checks) in a fresh directory. |
| Sign a real artifact or deploy a contract to a live chain | Not approved or enabled here (O4, O5, O6 and O7 remain open). Keep real keys out of this sample. |
| Script a file or process task | Use errand-lang. |

Run `make check-s8` for experimental [off-chain proofs](docs/PROOFS.md)
and `make check-s9` for the local Cancun EVM STARK/FRI verifier
(`s9-v2-hybrid-p2-keccak`) on public synthetic test data. Target T1 and
`--t2` without `--s9` retain their isolated fixture proof interfaces.

Run `make check-s10` for source round trips and diagnostics.
`make check-s10-sanitize` compares the TinyCC outputs with Clang
under ASan and UBSan.

Run `make check-s11` for the Skill, stdio exchange and comparison
laws. `make check-s11-sanitize` compares complete replies under
ASan and UBSan. The [separate token replay](docs/VALIDATION.md#s11-gate)
uses existing offline tools. A successful check grants no build,
signing or deployment authority.

## Try the sample

Use a shell at the repository root. The build needs Make and TinyCC.
The Wasm runner uses Node.js. Target T1 checks also use Deno and
Wasmtime. Target T2 checks use local offline Geth `evm` (`Cancun`) and
Python 3 (`probe/guard.py`). The compiler gate also uses Clang, WABT
(`wasm-validate` and `wasm-objdump`), ripgrep and the kit's shell
utilities. See [PIN](PIN) for the tested versions.

```text
make build
build/langc check test/s2/word.lang
build/langc eval test/s2/word.lang answer
build/langc build test/s2/word.lang -o build/sample.wasm
node test/run-wasm.mjs build/sample.wasm answer
build/langc check test/s2/ua.lang
make check
```

Each check prints `ok`. The evaluator and Wasm both compute 19 + 23
and print `42`. Try `build/langc check examples/entries.lang` to see
a refusal. The old `addPrice` takes two unrestricted words. Adding
one to the maximum word would overflow. The checker reports
`SAFETY_RANGE` before emission. The [gate](docs/VALIDATION.md)
retains the original trap test in a separate kit comparison.

To check a public artifact, run

```text
build/langc check test/s4/hash.lang
build/langc eval test/s4/hash.lang firstByte
build/langc check test/s4/keys.lang
build/langc check test/s4/commit.lang
```

The checks print `ok`. The evaluator prints `167`, the first byte
of the MESSAGE digest for the three ASCII bytes of abc. The checker
computes these values before lowering. Use only public test inputs.

To check the local approval example, run

```text
build/langc check test/s5/threshold.lang
build/langc eval test/s5/threshold.lang summit
build/langc check test/s5/full.lang
make check-s5
```

Both checks print `ok`. The evaluator prints `3`. Bits 0 and 1
are set. The [full example](test/s5/full.lang) needs all 16 keys.
These programs check test witnesses. They cannot produce a signature
or verify an execution proof.

To build and inspect a movable T1 executable on public test data, run

```text
build/langc manifest test/s6/t1_chain.lang --manifest t1Chain
build/langc build test/s6/t1_chain.lang --protocol --manifest t1Chain -o build/t1_chain.mjs
node build/t1_chain.mjs manifest
deno run build/t1_chain.mjs manifest
make check-s6
```

`build/t1_chain.mjs` embeds validated zero-trap Wasm 1.0 with zero
external imports and runs identically from any empty directory on Node
and Deno. It uses a fixture verifier ID for the unfinished S8 and S9
proof interfaces and cannot sign a real artifact.

To build and test the local offline T2 EVM contract (isolated S7 fixture
profile and S9-v2 on-chain STARK/FRI verifier) on public test data, run

```text
build/langc manifest test/s7/t2_policy.lang --t2 --manifest t2FromPolicy --policy-def pol3
build/langc abi test/s7/t2_policy.lang --t2 --manifest t2FromPolicy
build/langc build test/s7/t2_policy.lang --t2 --manifest t2FromPolicy --policy-def pol3 -o build/t2.json
make check-s7
build/langc build test/s9/s9_policy.lang --t2 --s9 --manifest t2S9Policy --policy-def pol3 -o build/t2_s9.json
make check-s9
```

`build/t2.json` (`signet-t2-v1`) retains the isolated S7 fixture proof
tag (`s7_fixture_pending_s8_s9`). `build/t2_s9.json` (`signet-t2-v2`)
embeds the audited S9-v2 hybrid STARK/FRI verifier
(`s9-v2-hybrid-p2-keccak`) for local offline Cancun Geth `evm` within
EIP-170, EIP-3860 and 30M gas bounds across 16-of-16 capacity; the suite
remains provisional with O4, O5 and O6 open.

To include storage, recovery and transfer in the gate, supply the
[pinned SQLite files](docs/EDITOR.md#build-the-editor). Run
`make check SQLITE_DIR=../sqlite`. Only the editors link SQLite.
Keep format 1 files with `signet-db`. Use a new format 2 file with
`signet-db-s4` for the [public base terms](docs/EDITOR.md).
Use `signet-db-s5` and a new format 3 file for the
[public site and bitmap example](test/s5/public.lang).
Use `signet-db-s6` and a new format 4 file for public `Target` and
`Manifest` definitions.
No editor accepts a signing request.

## Read further

- [Status](docs/STATUS.md) and [agent guide](AGENTS.md) separate the sample from the probes.
- [Design](design/DESIGN.md) preserves the original request and answers.
- [Specification](SPEC.md) and [plan](docs/PLAN.md) give the decisions
  for the kernel, [database](docs/DATABASE.md), targets and proofs.
- [Host report](probe/CAPABILITY.md) gives the ten seed measurements.
  [Kernel guide](docs/KERNEL.md) gives the rules and their limits.
- [Host guide](docs/host/README.md), [sample domain](domain/README.md)
  and [former table](formers/tcc-wasm.md) describe the starting kit.

## License

[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
