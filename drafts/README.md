# Check a signer history offline

**Local drafts only.** Nothing in this directory runs a service, accepts
funds or grants approval. Keep the files here. Use public synthetic
source only. Under [Q14](../docs/PLAN.md#12-s1-questions), ask separately
before each publication, listing, release, live request, campaign,
funding action, transfer, payment or deployment.

## Reproduce the result

A two-of-three quorum can be present even when the last signer is a
duplicate. In this example member 0 has already appeared. Both orders
end with members 0 and 1 present (mask 3). Only the order ending in 1
ends with a fresh signer.

From the repository root, run `make build` and then each command below.
Expect the second command to exit 1.

~~~text
build/langc check --json drafts/discovery/history.lang
build/langc check --json drafts/discovery/reversed.lang
~~~

| Source | Parsed / typed / laws | Result |
|---|---|---|
| [History](discovery/history.lang) | 6 / 6 / 2 | Exit 0. The quorum flag `enough` is the one scalar entry. |
| [Reversed](discovery/reversed.lang) | 6 / 5 / 1 | Exit 1. `PATH_ENDPOINT` at `lastLaw`, line 11, column 1. No entries. |

Read the [signer rule](../docs/HISTORY.md#the-signer-instance). The
first law checks the quorum flag. The second checks the final mask
and duplicate flag together. To repair the refusal, change only
`(tokens 1 0)` to `(tokens 0 1)`. Keep both laws. Five embedded domain
definitions are separate from these counts.

## Two ways to describe the check

- The [MCP registry draft](discovery/server.json) describes the existing
  local [stdio tool](../docs/MCP.md). The OCI identifier is an unbuilt
  placeholder. Do not fetch it. The local command is `build/langc mcp`.
  Match the request ID and require a tool result with `isError` false
  and inner `ok` true for success. There is no HTTP or price on stdio.
- The [OpenAPI draft](discovery/openapi.json) describes one hypothetical
  HTTP operation. The [x402 example](discovery/x402.json) is data for a
  local replay. No route is installed. The reserved host and unset
  fields cannot be used to contact a service or direct payment.

The proposed request is one JSON object with exactly one string field,
`source`. Limit the body to 65,536 bytes and decoded source to 32,768
UTF-8 bytes. Reject duplicate keys, paths, commands, target options and
extra fields. Keep diagnostics public too. The draft examples use the
same source bytes and file labels as the two commands above.

| Example status | How to read it |
|---|---|
| 400 or 413 | Bad request or too many bytes. No check result. |
| 402 | Illustrative x402 v1 challenge. No check result. |
| 200 | Require the complete [report](../docs/CHECK-JSON.md#json-line-format), exit 0 locally, `ok` true and no diagnostics. |
| 422 | Source refusal. Require exit 1 locally, `ok` false, empty entries and one diagnostic. Retain counts and hint. |
| 503 | No reliable result. Discard partial output and any `OOM` report, even with exit 1. |

Compare each nested report plus LF with the full local stdout line.
Require empty stderr. Match the schema, counts, entries and diagnostics
as well as status. Check the input and file label before comparing
lexical or parser messages. A command or I/O failure (exit 2), timeout
or incomplete line gives no source verdict. An exhausted compiler
arena can return a complete line with exit 1. Treat `OOM` as a checker
failure outside the proposed per-check price. Even complete typing can
precede a safety refusal. A successful source check certifies no build,
execution, proof artifact, signature, payment or deployment.

## Price example

Read `request`, `challenge`, `retry` and `success` in order. The other
cases illustrate alternative outcomes. The 402 body proposes **USD 0.05**
per completed check, including a typed refusal. The example assumes a
six-decimal unit worth one dollar solely to illustrate the amount
50,000. No asset, network or recipient is selected. The retry represents
the same request with an inert header marker. It contains no payment
evidence. The replay skips authorization and settlement entirely.
No money is requested or collected.

## Funding proposals

[Human channel placeholders](funding/FUNDING.yml) cover GitHub Sponsors,
Open Collective and Patreon. Keep that file outside repository funding
locations. The [proposal](funding/funding.json) gives a complementary
AgentFund milestone. A future reviewer would check every starting mask
and ordered pair for three members and flip each expected duplicate flag
as a negative control. The milestone is proposed work. The examples
above cover only two orders at one starting mask.

The escrow terms are a proposal. No campaign, custodian, recipient,
amount or release is authorized. [Reader guidance](funding/llms.txt) and
the [inactive donation signal](funding/.well-known/ai-donate.json) stay
off any site. All observed fields are unknown (`null`). Test counts
measure neither demand nor income. Require actual observations and
separate approval before considering any expansion.

## Validate the drafts

Run `make check-s12` and [the sanitizer replay](../docs/VALIDATION.md#s12-gate)
in separate local exports. The tests read these documents as fixtures.
They check the local schema subset, compare actual CLI bytes and test
contradictory replies. They do not test a public registry, general
OpenAPI compatibility, payment processing or any deployment.
