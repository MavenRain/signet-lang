# signet-lang

signet-lang is a planned language for blind threshold signatures.
Suppose two of three reviewers must sign a release without seeing
its contents. Each reviewer signs a commitment off chain. A contract
checks that two different reviewers signed, combines their shares
and records the approval. The holder can then prove that the approval
covers the release. The [plan](docs/PLAN.md) uses only hash-based
assumptions for signatures and zero-knowledge proofs of execution.

**The compiler checks proofs and runs a bounded scalar language.**
It can check paths, finite data and observations of signer histories.
It can emit local Wasm for values and functions on 64-bit words and
flags. A separate [local editor](docs/EDITOR.md) stores checked
definitions in one SQLite file. The language cannot yet sign or
verify an artifact.

## When to use signet-lang

| Task | What to use today |
|---|---|
| Compare an evaluator with compiled Wasm | Run the sample below. |
| Find callers or change a definition and check its proofs | Use the [SQLite editor](docs/EDITOR.md#try-an-edit). |
| Check transport through a change of type | Use the [univalence example](test/s2/ua.lang) and [kernel rules](docs/COMPUTATION.md). |
| Check a user data type | Start with a [finite signature](test/s2/signature.lang) and the [admission rules](docs/ADMISSION.md). |
| Check distinct signers, retries or failure results | See [histories](docs/HISTORY.md), [local requests](docs/SAFETY.md#local-request-format) and [protocol rules](docs/PROTOCOL.md#total-transitions). |
| Repeat an S1 experiment | Use the [frozen S1 inputs](docs/VALIDATION.md#s1-local-checks) in a fresh directory. |
| Sign a real artifact, verify a proof or deploy a contract | These features are planned. Keep real keys out of this sample. |
| Script a file or process task | Use errand-lang. |

## Try the sample

Use a shell at the repository root. The build needs Make and TinyCC.
The Wasm runner uses Node.js. The compiler gate also uses Clang, WABT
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

To include storage, recovery and transfer in the gate, supply the
[pinned SQLite files](docs/EDITOR.md#build-the-editor). Run
`make check SQLITE_DIR=../sqlite`. The compiler and the editor use
the same source checker. Only the editor links SQLite.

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
