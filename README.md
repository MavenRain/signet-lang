# signet-lang

signet-lang is a planned language for blind threshold signatures.
Suppose two of three reviewers must sign a release without seeing
its contents. Each reviewer signs a commitment off chain. A contract
checks that two different reviewers signed, combines their shares
and records the approval. The holder can then prove that the approval
covers the release. The [plan](docs/PLAN.md) uses only hash-based
assumptions for signatures and zero-knowledge proofs of execution.

**The compiler runs only the TinyCC Wasm sample.** It can trap on
overflow. It cannot sign or verify an artifact. The planned checker
must reject programs that can cause a run-time error.

## When to use signet-lang

| Task | What to use today |
|---|---|
| Compare an evaluator with compiled Wasm | Run the sample below. |
| Check distinct signers, retries or failure results | Read the [request rules](docs/PROTOCOL.md#total-transitions) and [synthetic tests](probe/RESULTS.md#signature-state-machine). |
| Repeat a host, database or target experiment | Use the [S1 replay](probe/RESULTS.md#replay) in a fresh local directory. |
| Sign a real artifact, verify a proof or deploy a contract | These features are planned. Keep real keys out of this sample. |
| Script a file or process task | Use errand-lang. |

## Try the sample

Use a shell at the repository root. The build needs Make and TinyCC.
The Wasm runner uses Node.js. The full gate also uses Clang, WABT
(`wasm-validate` and `wasm-objdump`), ripgrep and the kit's shell
utilities. See [PIN](PIN) for the tested versions.

```text
make build
build/langc check examples/entries.lang
build/langc eval examples/entries.lang addPrice 19 23
build/langc build examples/entries.lang -o build/entries.wasm
node test/run-wasm.mjs build/entries.wasm addPrice 19 23
make check
```

The checker prints `ok`. The evaluator and the Wasm export each print
`42`. The gate also compares cases in which both trap. See the
[results and limits](docs/VALIDATION.md).

## Read further

- [Status](docs/STATUS.md) and [agent guide](AGENTS.md) separate the sample from the probes.
- [Design](design/DESIGN.md) preserves the original request and answers.
- [Specification](SPEC.md) and [plan](docs/PLAN.md) give the decisions
  for the kernel, [database](docs/DATABASE.md), targets and proofs.
- [Host report](probe/CAPABILITY.md) gives the ten measured answers.
  [Kernel obligations](docs/KERNEL.md) give the next checks.
- [Host guide](docs/host/README.md), [sample domain](domain/README.md)
  and [former table](formers/tcc-wasm.md) describe the starting kit.

## License

[MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
