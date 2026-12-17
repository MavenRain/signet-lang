---
name: signet-lang
description: Check and repair bounded Signet programs, read law counts and verify local compiler results on public synthetic inputs.
---

# Work with a Signet program

Use Signet for finite observations, signer histories and bounded local
policy examples. See the [use table](README.md#when-to-use-signet-lang)
and [safety limits](docs/SAFETY.md). Use Errand for file and process
scripts. Keep keys, private artifacts and real requests out of source,
diagnostics and transcripts.

Run `make build` in the repository root. Use `build/langc` there. A
`langc` on PATH may implement a different language. Run each line
separately. Reserve the two `build/s11-*` paths below for scratch.
Two commands deliberately exit 1.

## 1. Check a word and evaluate it

```text
build/langc check --json test/s2/word.lang
build/langc eval test/s2/word.lang answer
```

Require exit 0, schema `signet-check-v1` and `ok: true`. The program has
16 parsed, 16 typed and 5 discharged laws. The five domain definitions
are separate. The evaluator prints `42`. This example adds two known
values. Unrestricted addition can overflow.

## 2. Format and recheck a proof

```text
build/langc fmt test/s10/observations.lang > build/s11-observations.lang
build/langc fmt --check build/s11-observations.lang
build/langc check --json build/s11-observations.lang
```

Write to a different path. Formatting drops comments. A silent exit 0
from `fmt --check` confirms canonical bytes. `FMT_DIFF` means review the
printed version. The [checked program](test/s10/observations.lang)
has 10 parsed, 10 typed and 5 laws, with no executable entries. One
outer `Path` over a product counts once. See the [canonical source
and JSON reference](docs/CHECK-JSON.md) for the exact rules.

## 3. Repair a reversed signer history

```text
build/langc fmt --check test/s11/refuse/order.lang
build/langc check --json test/s11/refuse/order.lang
build/langc fmt --check examples/s11/order.lang
build/langc check --json examples/s11/order.lang
build/langc eval examples/s11/order.lang repeated
```

The first file is canonical. Its check exits 1 with `PATH_ENDPOINT`
at `windowLaw`, line 13, column 1. Of 8 parsed definitions, 6 typed
and 0 laws passed. Read the first diagnostic and its hint. On any
failure discard entries, even if all definitions typed before safety
failed. Exit 2 means check the command or I/O.

Compare the [refusal](test/s11/refuse/order.lang) with the
[repair](examples/s11/order.lang). Keep the law. On line 9 change
only the second `hProduct a b` to `hProduct b a`. A [right scan](docs/HISTORY.md#scans)
prepends each letter, preserving the supplied word. The opposite
product needs the word in the other order. Member 0 was already seen.
Ending with 1 is fresh, ending with 0 is a duplicate. The repaired
check reports 8 parsed, 8 typed and 1 law. The evaluator prints `1`.

## 4. Check the selected target separately

```text
build/langc check --json test/s7/t2_policy.lang
build/langc build test/s7/t2_policy.lang --t2 --s9 --manifest t2FromPolicy --policy-def pol3 -o build/s11-local.json
build/langc check --json test/s9/s9_policy.lang
build/langc build test/s9/s9_policy.lang --t2 --s9 --manifest t2S9Policy --policy-def pol3 -o build/s11-local.json
```

Both source checks give 13 parsed, 13 typed and 1 law. The first
build exits 1 with `MANIFEST_VERIFIER`. Its S7 fixture cannot authorize
S9. Leave any old output unused. The second build exits 0 and writes
a local `signet-t2-v2` bundle for the provisional S9 profile. See
[Target T2](docs/T2.md) and the [proof limits](docs/PROOFS.md).
A local build establishes neither a signature nor a deployment.

For repeated source checks use the [stdio tool](docs/MCP.md).
Use only public synthetic text. Keep signing, publication, payments
and live actions outside this workflow.
