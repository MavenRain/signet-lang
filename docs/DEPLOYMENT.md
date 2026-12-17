# Offline deployment planning

Use the local planner to answer two questions. Would a public fixture
fit the proposed fee limit and balance? Does a synthetic receipt agree
with the audited contract? All targets here are fictional configurations
with familiar names. The numbers below make no claim about any network.

## Try the test configurations

Use the [pinned compiler tools and local Geth evm](../PIN). Run each
command from the repository root. No node or account setup is needed.

```text
make plan-testnets
build/signet-plan dry-run adiri
build/signet-plan dry-run sepolia
build/signet-plan simulate adiri success
build/signet-plan simulate sepolia late
```

The first command checks the [test sites](../test/s13/testnets.lang),
builds the public S9-v2 bundles with the local `build/langc`, runs the
creation code with `evm run` and checks the two plans and observations.
For each site it executes at the creation gas bound for preflight and
again at the proposed gas limit for receipt replay. It also runs a
nonzero-value control inside the local EVM. The planner itself only
reads the resulting fixtures and prints a report. It has no
wallet, RPC client, node process or way to sign or broadcast.

For the later pair, use the following commands. Preparation must first
pass the two earlier configurations. A direct request for a later target
also rechecks both earlier builds, quotes and observations. A missing
or inconsistent prerequisite yields `TESTNETS` even if the requested
target has a complete set of files.

```text
make plan-fixtures
build/signet-plan dry-run telcoin
build/signet-plan dry-run ethereum
```

The first command also prepares [these sites](../test/s13/mainnets.lang).
There is no default target. Use one of the four lower-case names. Use
`dry-run TARGET` for the normal case or `dry-run TARGET CASE` to
inject a fault. Use `simulate TARGET CASE` to check the final quote
and replay a synthetic observation. The interface takes no path, URL,
key or live option.

## Read a plan

| Target | Synthetic chain ID | Site contract ID | Nonce | Fee per gas | Total fee limit | Balance |
|---|---:|---:|---:|---:|---:|---:|
| adiri | 13001 | 13101 | 0 | 3 | 17000000 | 20000000 |
| sepolia | 13002 | 13102 | 7 | 5 | 27500000 | 27500000 |
| telcoin | 13003 | 13103 | 1 | 7 | 39000000 | 40000000 |
| ethereum | 13004 | 13104 | 127 | 11 | 60500000 | 60500000 |

All amounts use arbitrary integer fixture units. The gas limit is
5500000. The host checks the build's creation bound and the Cancun
block cap, requires zero value and a positive price, and rejects a
product that would overflow 64 bits. The maximum cost is gas times
price per gas. It must fit the total fee limit. The shortfall is the
positive part of maximum cost minus balance. For Adiri the maximum
cost is 16500000 and the shortfall is zero. For Sepolia the maximum
cost equals both the balance and the fee limit. No price or balance
authorizes funding.

Each recognized plan emits one `signet-plan-v1` JSON line. Check the
process exit, `ok`, `synthetic`, `operation` and `result` together.
Exit 0 means `READY` for a dry run or `MATCH` for a receipt replay.
Exit 1 means refusal or unresolved outcome. Usage exits 2 with no
report. Discard incomplete output or an output error. A refusal
omits any evidence that could not be established. The quoted fields
show the last snapshot checked, including one that caused a refusal.
A cost and shortfall appear only after safe multiplication.

The report binds a synthetic public account, chain ID, nonce, gas,
value and fee data to a target, profile, bundle hash, manifest digest,
code identity, runtime hash, checkpoint, state root and empty initial
counts. The site contract ID is a protocol identifier. The 20-byte
CREATE address is computed separately from the sender and nonce. The
fixture encoder handles only nonces 0 through 127.

## Exercise refusals

These commands deliberately exit 1. Run them separately.

| Command | Expected result |
|---|---|
| `build/signet-plan dry-run adiri shortfall` | `SHORTFALL` of one unit. No attempt. |
| `build/signet-plan dry-run sepolia nonzero` | `VALUE`. Reject value before any attempt. |
| `build/signet-plan simulate adiri final-chain` | `CHAIN` on the second snapshot. |
| `build/signet-plan simulate sepolia final-rate` | `COST_CHANGED` even for a lower rate. |
| `build/signet-plan simulate adiri empty-runtime` | `EMPTY_RUNTIME` despite a synthetic success status. |
| `build/signet-plan simulate sepolia wrong-hash` | `HASH`. The observation belongs to another reference. |
| `build/signet-plan simulate adiri revert` | `REVERT` is terminal. |
| `build/signet-plan simulate sepolia out-of-gas` | `OUT_OF_GAS` is terminal. |
| `build/signet-plan simulate adiri pending` | `UNKNOWN` after three observations. Preserve the hash. |

The [fixture table](../src/plan/fixtures.c) and [C tests](../test/s13/check.c)
list all cases. The simulated path always starts with the dry-run checks.
It rechecks chain, account, nonce, gas, rate, value, fee limit and
available balance on a separate snapshot. A changed gas limit or price
invalidates the plan, even if still affordable. `final_check_passed`
must be true before the single simulated submission.

`synthetic_tx_hash` is a local lookup key. Its Keccak-256 input is
`signet-offline/1|target|chain|account|nonce|gas|rate|limit|value|bundle`
with the literal prefix, ASCII separators, unsigned decimal numbers,
lower-case account including `0x` and lower-case bundle hash without
`0x`. The fixture supplies an independent receipt key and chain. An
unmatched or unmarked observation cannot establish a receipt status.
Check `receipt_status` separately from the validation result. A
dry run has zero attempts and a null hash. A simulation polls at most
three times, with no sleeping or second attempt. `late` resolves on
the third poll. Missing or pending evidence remains unknown at the
limit. An explicit unknown, revert or exhausted gas ends the replay.
Keep an unknown outcome and reconcile by hash before considering any
retry. No second submission is automatic.

## Evidence and limits

The host pins the complete canonical `signet-t2-v2` JSON from the
checked build, including public policy, verifier, bounds and audit.
It requires the [S9-v2 profile](T2.md#s9-v2-on-chain-starkfri-verifier),
checks the site, audits both bytecode sections again, recomputes their
Keccak hashes and reconstructs the T2 code identity. A checker report,
a different site's valid build or an S7 fixture cannot replace it.
A change in canonical build bytes requires a separate review of the
expected fixture. Preparation never updates the pins.

Both operations require the local preflight result before the plan can
pass. A dry run needs no receipt and makes no attempt. On a synthetic
success status the host checks the separate receipt observation again.
In both checks it compares the address, every runtime byte, runtime
hash, account state and both storage words to independent expectations.
Slots 1 and 2 contain the initial checkpoint and state
root. Other storage, including the count word, starts at zero. The
entire successful local dump is pinned as an additional consistency
check. Nonzero creation value can return empty code with a successful
status. The [zero-value precondition](T2.md) and the nonempty runtime
check are both required.

These are bounded local comparisons. They provide no live chain data,
real receipt, proof of arbitrary execution, authenticated metering or
binding of the missing S8 observed code and calldata fields. See
[validation](VALIDATION.md#s13-gate), [proof limits](PROOFS.md) and
[open requirements](../SPEC.md#9-open-items). Any network wallet
belongs outside the language's signature scheme.

Under Q14 ask separately before **each** live lookup, request, release,
listing, publication, registration, faucet request, funding action,
payment, signature, transaction, submission, deployment or retry.
Describe the exact action, target, limits and effect. Wait for that
answer. An approval covers only that action. Keep test networks first.
For any separately authorized deployment, recheck the chain and cost,
submit at most once, preserve the hash, bound the wait and verify a
real receipt, address, runtime and initial state. Every such receipt
is still outstanding. Keep the [S12 drafts](../drafts/README.md) inactive.
