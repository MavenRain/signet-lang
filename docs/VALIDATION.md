# Validation

## S14 gate

Run the [S13 gate](#s13-gate) and all earlier checks on public
synthetic inputs. The [status review](STATUS.md#s14-review) describes
what each result covers. In the historical test names and tables,
"live" Geth or Node means a running local executable. No public chain
or remote endpoint participates. The fixture label `3-of-2` denotes
three members and a threshold of two.

### Clean replay

1. Check the index and the [design bytes](#s0-gate-and-s1-baseline).
   Record the tree from `git write-tree`. Use local `git archive` on
   that tree. Extract a new copy per row below, with its own empty
   build location. Keep the same relative layout. If the tree changes,
   retain both results and repeat the entire gate on the new tree.
2. Check [PIN](../PIN), the [SQLite inputs](../test/s3/inputs.sha256)
   and the [tokenizer inputs](TOKENS.md#reproduce-offline). Use SQLite
   3.54.1 with the five [Makefile](../Makefile) flags. Match the two
   vendor files and then the domain in the listed order. Never replace
   an expected digest with a newly measured one.
3. In each export run
   `python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make`
   followed by the arguments in the row and
   `SQLITE_DIR=/path/to/sqlite`. For the token replay also supply
   `RUSTC=/path/to/pinned/rustc`, `PYTHON_CONFIG=python3.14-config`
   and `RANKS=/path/to/cl100k_base.tiktoken`. Use local tools and data.
   Only the existing MCP test uses the checker's stdio transport.

| Group | Arguments after `make` |
|---|---|
| Ordinary, including the isolated kit | `-B check` |
| Editor through T2, together in this order | `check-editor-sanitize check-base-sanitize check-protocol-sanitize check-t1-sanitize check-t2-sanitize` |
| Off-chain proofs | `check-s8-sanitize` |
| Local EVM verifier | `check-s9-sanitize` |
| Formatter and JSON | `check-s10-sanitize` |
| Skill, MCP and comparison | `check-s11-sanitize` |
| Token counts | `check-s11-tokens-sanitize` |
| Inactive drafts | `check-s12-sanitize` |
| Synthetic planner | `check-s13-sanitize` |

Keep strict C99, `check-clang`, `make dashes` and all regression
checks. Inspect both streams. Require complete commands, guard verdict
`exit`, child and command exit 0, and no sanitizer finding. Verify the
expected status, streams and absence of effects for each intentional
refusal. Timeouts, signals, truncated evidence and resource failures
cannot stand in for a refusal.

### Independent comparisons

- In another export run `base-evm` under the same guard with a
  1,800-second timeout. Require all 66 exact replies, gas checks and
  child exits. Run the [frozen S1 build and driver](#s1-local-checks)
  separately with 3,600 seconds per outer guard. Keep the original
  inner limits, 813 differential cases, 74 checked and canonically
  formatted driver declarations, 179 passes, 179 child exits and 179
  exit verdicts. The old kit intentionally includes matching traps.
- Retain both interval coordinates, both sides of the twisted monoid
  and both history readings. Check all four editor formats separately.
  Compare T1 modules, S7 fixture images and S9-v2 verifier images only
  with their matching profiles. Keep the S8 proof comparisons separate
  from the [observed execution limits](PROOFS.md).
- Check S10 through S13 against their individual gates below. Compare
  complete bytes across ordinary, TinyCC and sanitized builds where
  applicable. Preserve usage errors, refusal progress, canonical text,
  artifacts and the implicit T1 digest comparison with the earlier
  compiler. Check each of the three S11 transcripts, the exact token
  table and its negative controls. Keep S12 resource failures out of
  source refusals.
- For S13 compare all 19 files per pair of builds. They comprise the
  report stream, a bundle and three dumps per target, and two controls.
  Compare the two zero-value dumps directly for each target. Keep the
  nonzero empty-code control separate. No simulated outcome authorizes
  a retry or counts as a receipt from a network.

Compare files directly before verifying any saved hashes. Keep the
source tree, test outputs and earlier comparison inputs distinct.
No local pass closes a different [open item](../SPEC.md#9-open-items).

## S13 gate

Keep the [S12 gate](#s12-gate) and its prerequisites. Use the
[pinned tools](../PIN), including TinyCC, Clang and the standalone
Geth `evm` 1.14.12-stable. Use a fresh source export and build
directory for each command. The first includes `check-s13`.

~~~text
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make -B check SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make check-s13-sanitize SQLITE_DIR=/path/to/sqlite
~~~

Require guard verdict `exit`, exit 0, strict C99, `make dashes` and
clean sanitizer streams. Compare `build/s13.jsonl` byte for byte with
`build/s13-san.jsonl`. Each run checks 354 reports and 11 usage
refusals. Compare all four bundles and their preflight, receipt and
empty-code dumps across builds. Also compare the S7 and source-only
controls. Keep generated data local.

| Check | Required observations |
|---|---|
| [Preparation](../test/s13/prepare.c) | Check and format both site pairs. Run creation in the local EVM at the declared bound, at the proposed gas limit and with nonzero value. Validate Adiri and Sepolia before preparing the second pair. |
| [Build evidence](../src/plan/evidence.c) | Bind canonical S9-v2 bytes, audit creation and runtime, and recompute code identity. Refuse the S7 bundle, checker report, a different site and changed or incomplete evidence. |
| [Dry run](DEPLOYMENT.md#read-a-plan) | Require the preflight dump. Check zero value, chain, account, nonce, gas, price, overflow, fee limit, balance and exact shortfall. No hash, signing, broadcast or simulated attempt. |
| [Replay](DEPLOYMENT.md#exercise-refusals) | Reject a stale final quote before any attempt. Match synthetic origin, chain and hash. Verify address, nonempty runtime and initial state. Keep revert, exhausted gas and unknown results distinct. Stop within three observations and never retry. |
| [Controls](../test/s13/check.c) | Corrupt build files and observed bytes, add an unexpected storage slot and withhold either test site's evidence from later targets. Refuse implicit targets, live options, signing, broadcast and retry requests. |

For manual examples use the [planner guide](DEPLOYMENT.md). These
checks establish no live result. Each authorized deployment still
requires a real receipt and independent checks under Q14.

## S12 gate

Keep the [S11 gate](#s11-gate) and its prerequisites. The full
`make -B check` includes `check-s12`. From a separate clean export run

~~~text
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make check-s12-sanitize SQLITE_DIR=/path/to/sqlite
~~~

Require guard verdict `exit`, exit 0, strict C99, `make dashes` and
clean sanitizer streams. Compare `build/s12.jsonl` and
`build/s12-san.jsonl` byte for byte. Each contains eight CLI reports.
Keep them local. The [draft guide](../drafts/README.md) gives the
commands and expected observations for the first two.

| Fixture | Required observations |
|---|---|
| Registry | One placeholder package, one local stdio transport. No remote endpoint. Keep the actual stdio replay in S11. |
| OpenAPI | One proposed POST. Resolve only local schema references. Check strict request shape, byte limits and disjoint examples for 200, 400, 402, 413, 422 and 503. |
| x402 | Verify the proposed amount and identical retry input. Require canonical sources, exact report bytes and a single signer order change. The 422 keeps 6 parsed, 5 typed and 1 law. Changing counts, losing the final LF or swapping success and failure must fail comparison. |
| Other CLI reports | Check state, T1, both T2 profiles and two front end refusals. Separately exclude a usage error (exit 2) and an `OOM` report from the S10 reduced arena (exit 1). |
| Funding | Check four inactive files, human channel placeholders, unknown observations and the proposed AgentFund deliverable, acceptance and release conditions. |

The C tests check the schema subset used here and run fixed local
commands on public fixtures. They do not execute draft text, connect
to a service, validate a general OpenAPI document, test settlement or
activate a listing. Each later live action needs separate Q14 approval.

## S11 gate

Keep the full [S10 gate](#s10-gate) below. The full `make -B check` now
includes `check-s11`. Use fresh exports for each group and a POSIX host
with `fmemopen`. Use public synthetic input. Run these additional groups
separately. Supply the [local tokenizer inputs](TOKENS.md#reproduce-offline)
for the second one.

~~~text
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make check-s11-sanitize SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make check-s11-tokens-sanitize RANKS=/path/to/cl100k_base.tiktoken PYTHON_CONFIG=python3.14-config
~~~

Require guard verdict `exit` with command and child exit 0. The
individual tests check the nonzero statuses of intentional refusals.
Use `make check-clang` for strict C99 warnings and `make dashes` for
punctuation. The optional counter uses the same strict warnings with
the installed Python headers. No service or model is needed.

| Target | Required observations |
|---|---|
| `check-s11-skill` | Read [SKILL.md](../SKILL.md) as data. Check frontmatter and four grades. Replay 14 fixed commands. Verify comment removal, counts, exact repair, evaluation, both expected refusals, unchanged output on refusal and the selected local S9 bundle. |
| `check-s11-mcp` | Replay the [documented exchange](MCP.md#try-one-session), protocol errors and recovery on anonymous pipes. Compare 525 tool results with the direct JSON command, including all 513 listed files. Require 102 successes and 423 refusals. The 654 replies also cover initialization, listing, IDs, ping, limits and errors. Expect silence for notifications. |
| Transport | Test malformed UTF-8 and escapes, duplicate keys, NUL, exact and excessive sizes, too many values, members, frames and bytes, EOF with and without LF, broken pipes, read errors, reduced arena, fresh state and kit isolation. The smaller test build also checks an 8 KiB source limit. |
| `check-s11-comparison` | Check canonical layout and one product law on each of three tasks. Change one expected observation per task and require `PATH_ENDPOINT`. Replay four rejected attempts. |
| `check-s11-sanitize` | Repeat the Skill, protocol and comparison checks with Clang ASan and UBSan. Compare `build/s11.skill`, `build/s11.mcp` and `build/s11.comparison` against their `s11-san` counterparts with `cmp`. |
| `check-s11-tokens-sanitize` | Run the additional Python and Rust checks. Require one pass per language per task. Verify rank length and digest controls, known tokens, text round trips and the [16-row count table](tokens/counts.tsv) with ordinary and sanitized counters. |

The test harness alone opens fixtures and starts direct commands.
The MCP child can check inline source only. A successful reply does
not certify a target, proof artifact or deployment.

## S10 gate

Use fresh source exports and public fixtures. Follow the [compiler
reference](CHECK-JSON.md) for the byte and progress rules. The
standalone `make check-s10` needs TinyCC, a strict Clang `cc` and the
local POSIX test environment. It links each of the four identity
readers separately without opening a database. The full gate also
needs the pinned SQLite inputs and all earlier dependencies.

Run the following commands in separate fresh exports. Set `SQLITE_DIR`
to the directory containing the pinned files. Allow 14,400 seconds
per group for the full replay, including the earlier sanitizer groups.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make -B check SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 14400 -- make check-s10-sanitize SQLITE_DIR=/path/to/sqlite
```

Require an exit verdict, child exit 0 and command exit 0. Keep the
editor, base, protocol, T1, T2, S8 and S9 sanitizer groups, all
previous cross-compiler comparisons, the 66 local `base-evm` cases
and the isolated frozen S1 replay. `make check` includes `check-s10`.
The test kit still uses its own adapter, without the new commands.

| Check | Required evidence |
|---|---|
| Source coverage | All six earlier lists, 94 accepted programs and 415 refusals, plus the [S10 laws](../test/s10/observations.lang) and [three refusals](../test/s10/refuse/expect.txt). |
| `check-s10-format` | 529 repeated prints, precise `--check` status and streams, unchanged files and preserved errors. Include leading zeros, scope, syntax-only cases, both Sigma spellings, the 1 MiB boundary, deep shared annotations, binary input and arena exhaustion. |
| Checked meaning | Compare 1,203 program definitions, including the ten new ones. Check elaborated core and types, 8,201 cube comparisons including endpoints and finite assignments, 127 evaluator comparisons and 1,024 independently constructed trees. |
| Editor identity | Exercise 96 inputs per reader including one inferred batch. Formats 1, 2, 3 and 4 respectively accept 67, 73, 74 and 85 batches containing 675, 760, 764 and 892 objects. Compare objects, hashes, normalized types, evidence, dependency edges and rejection codes. Keep all `DB_PRIVATE` refusals. |
| Target preservation | Compare 362 reports and 346 builds before and after formatting, including explicit, default and implicit T1 manifests. Compare T2 bundles and runtime hex on both verifier profiles. Require pre-emission refusals to leave a sentinel file untouched. |
| `check-s10-json` | Compare text and JSON outcomes and decode all 538 lines independently in C. Check domain counts, equality aliases and applications under binders, shadowing, parser and type prefixes, full typing before safety refusal, positions, hints, escaped paths, long names, 64-bit bounds, usage, I/O and a reduced arena. |
| `check-s10-sanitize` | Repeat with Clang ASan and UBSan. Compare length-delimited formatter outputs and diagnostics (`build/s10.fmt`, `build/s10-san.fmt`) and complete JSON lines (`build/s10.jsonl`, `build/s10-san.jsonl`) with `cmp`. |

Use `make check-clang` for `-std=c99 -Wall -Wextra -Wswitch-enum -Werror`
and `make dashes` for the punctuation check. Keep source and test inputs
fixed until both passes and both byte comparisons finish.

## S9 gate

Keep the complete S1 to S8 gates below. The main `make -B check` also
runs `make check-s9` and strict `check-clang` across all S9 sources and
tests (allow `--timeout 10800` or more for `make -B check` because
unoptimized TinyCC proving of 16-of-16 S9-v2 proofs takes ~45 minutes).
Run this additional sanitizer and cross-compiler group in a fresh
export:

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 7200 -- make check-s9-sanitize SQLITE_DIR=/path/to/sqlite
```

Require guard exit verdict, child status 0 and command status 0. The
four editor formats (1 to 4), isolated S7 `--t2` fixture profile and
frozen S1 replay (`33670fbba11693b52e59326ed06ca0ae0834dbe2`, 179 PASS
lines and 179 child exit verdicts) stay separate and unchanged.

| Target | Required check |
|---|---|
| `s9-laws` | Check 4 [S9 programs](../test/s9/accept.txt) (`s9_chain.lang`, `s9_policy.lang`, `s9_full16.lang`, `s9_caps.lang`, including compound outer `Path`, twisted interval `s9Twist` and forward/reverse `signerHistory 3 6` `s9HistoryLaw`), 4 [exact refusals](../test/s9/refuse/expect.txt) (`PATH_ENDPOINT` x2, `MANIFEST_BOUND` x2) and 15 checked arena refusals on arm64 Darwin. |
| `s9-prereq` | Verify S8 prerequisite fixes: `S8_EXEC_STEP_ONLY` vs `S8_EXEC_T2_OBSERVED` (requiring `expected_code_identity`, raw calldata and exact `raw_reply` match), independent full manifest and verifier check, refusal of S6/S7 fixture verifier IDs (`s8_is_fixture_verifier`), independent host facts (`caller`, `height`, roots, `gas_used <= gas_limit <= step_cap`), `StaleState` strictly before `BadProof` in `H_ACTUAL`, and `auth->issue` check on `S5_COMBINE`. |
| `s9-stark` | Prove and independently verify S9-v2 hybrid STARK/FRI proofs (`s9-v2-hybrid-p2-keccak`) across `ISSUE` (`95,837` B), all 16 `SHARE` positions (proving/verifying `idx=0, 15`, `111,581` B), zero-batch private chain `PRESENT` (`142,325` B for `n=3, count=1` and `n=16, mlen=2, count=3, depth=2, pos=2`), `PROPOSE` (`102,157` B) and `ACTUAL` (`102,157` B), plus secret-absence scans (`coins`, `C`, `B`, `record`, keys), 3 injected prover fault tests and adversarial mutations (truncation, trailing bytes, header, context, caps, nonzero excess final coeff, duplicate/out-of-range query indices, non-canonical limbs, leaf/sibling tampering, replay, forged mask/issuer/path). |
| `s9-evm-unit` | Audit standalone Cancun EVM S9-v2 verifier (`18,525` B runtime: `14,225` B code + `4,300` B data, `max_stack = 18`, 0 reverts/ext-calls/dynamic-jumps), differentially match C99 on `E = F_p[u]/(u^3-7)` mul+inv (`18,727` gas) and Keccak-256 cap+transcript+56-indices (`163,450` gas), measure live Cancun feasibility (`1` Poseidon2 perm = `41,661` gas -> S8 v1 `~729M..842M` gas BLOCKED, single-hash Suite 3 `~95M` gas BLOCKER), and differentially verify `ISSUE` (`8,256,954` gas), `SHARE(15/16)` (`9,503,652` gas), `PRESENT` (`14,910,026` / `14,946,370` gas) and `PROPOSE` (`7,982,853` gas) plus 10 adversarial mutation classes and low-gas OOG. |
| `s9-t2-evm` | Verify `--t2 --s9` CLI pre-emission refusals (`--s9` without `--t2` `USAGE`, S7 fixture verifier `MANIFEST_VERIFIER`, `targetT1` `MANIFEST_TARGET`), deterministic `signet-t2-v2` JSON/hex emission, zero-secret scan, Format 4 storage of `s9_chain.lang` with `DB_PRIVATE` refusal of `s9_policy.lang`, EIP-170/EIP-3860 static audit (`23,861` B 3-of-2; `24,276` B runtime / `24,371` B creation / `max_stack = 26` / `worst_tx_bound = 25,343,368` for 16-of-16), full 3-of-2 lifecycle on live Cancun Geth `evm t8n` with adversarial zero-write refusals, malformed calldata, non-zero `msg.value` (`--value 1` typed `BadInput`, 0 reverts), wrong `chainId`, non-zero ABI padding, live Node T1 `NAME.mjs` vs T2-v2 EVM vs C99 parity, asymmetric caps (`retained=2, leaves=1`) and deadlines (`Abort`/`Expire`/`Early`/`Denied`/`Full`/`Closed`), off-chain `build/t1-verify --s9-actual` including refusals, and full 16-of-16 boundary (`issue`, all 16 `share`, `combine` `23,793,108` tx gas, private chain `verify` `17,687,262` tx gas, all within proved `T2Bounds` and `<= 30M` Cancun cap) across 50 Geth `evm` calls, 1 Node T1 call and 8 `t1-verify` calls. |
| `check-s9-sanitize` | Run Clang ASan+UBSan (`-Wextra -Wswitch-enum -Werror`) on `s9-laws`, `s9-prereq`, `s9-stark`, `s9-evm-unit`, `t1-verify-san`, `langc-s9-san` and `s9-t2-evm-san`, confirming byte-identical `s9-issue.bin`, `s9-share.bin`, `s9-present.bin`, `s9-propose.bin`, `signet-t2-v2` JSON bundle and `--runtime` hex against TinyCC. |

All S9 inputs are public synthetic values. S9-v2 remains provisional
under O4, O5 and O6; see [PROOFS.md](PROOFS.md) and [SECURITY.md](SECURITY.md).

## S8 gate

Keep the complete S7 gate below. The main check also runs `make check-s8`.
Run this additional group in the same fresh export.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 3600 -- make check-s8-sanitize
```

Require guard exit and status zero. `check-clang` compiles S8 library
and test sources with `-Werror`; `check-s8` and `check-s8-sanitize`
check cubic arithmetic, 1024 coset points, all 16 key positions,
positive and negative authorization CLI calls (`t1-verify` and
`t1-verify-san` on `--s8-issue` and `--s8-share`), mutations, failed
constructor output invalidation, batch presentation, state replay,
proposal and gas-cap rejection, and byte-identical authorization proofs
across compilers. See [proof costs](PROOFS.md).
The four editor formats and the frozen S1 comparison stay separate.

## S7 gate

Use a fresh export of the tree under test and the [pinned tools](../PIN).
Set `SQLITE_DIR` on the make command line. Replace `/path/to/sqlite`
with the absolute path to the [two read-only files](EDITOR.md#build-the-editor).
On macOS start at the root and run these commands one at a time.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 2400 -- make -B check SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 3600 -- make check-editor-sanitize check-base-sanitize check-protocol-sanitize check-t1-sanitize check-t2-sanitize SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 600 -- make base-evm
```

Require an exit verdict, child status 0 and command status 0 for each
run. The first command includes all four unchanged editor formats, the
compiler, kit, S2 to S6 and S7 (`check-s7`: `t2-laws`, `t2-audit` and
`t2-evm`). The second runs Clang ASan and UBSan across all five groups,
including TinyCC-vs-Clang byte-identical emission of `signet-t2-v1` JSON
bundles and `--runtime` hex. The third runs the separate S4 local EVM
comparison (66 exact cases). Keep the frozen S1 replay in its own export
at commit `33670fbba11693b52e59326ed06ca0ae0834dbe2` with 179 passes and
179 child exit verdicts.

| Target | Required check |
|---|---|
| `t2-laws` | Check 5 [S7 programs](../test/s7/accept.txt), 8 [exact refusals](../test/s7/refuse/expect.txt) and 18 arena refusals on arm64 Darwin, including twisted interval and forward/reverse `signerHistory 3 6` laws. |
| `t2-audit` | Verify 25 static bytecode auditor rejections (`REVERT`, `INVALID`, `SELFDESTRUCT`, `CALL`/`STATICCALL`/`DELEGATECALL`/`CREATE`, `BALANCE`, `EXTCODESIZE`, unassigned opcodes, EIP-170/EIP-3860 caps, truncated `PUSH`, dynamic/invalid jumps, recursive cycles, stack underflow/overflow) and 29 live Cancun Geth `evm` checks of the EVM Poseidon2, Merkle, `H_CALL` and fixture-proof engine (`6,313` B harness, `39,996` gas/perm, `1,985,447` gas `merkle_all_keys(16)`, `5,143,109` gas `H_CALL(6190)`). |
| `t2-evm` | Verify 14 CLI pre-emission refusals (uncovered scalar entries, `targetT1`, `offlineSite`, conflicting flags, missing/unreadable/mismatched policy, unproven caps, gas > 30M), deterministic bundle + `--runtime` emission, zero-secret scan, `evm run --create` (including `--value 1` empty-code refusal) and `evm t8n` CREATE deployment (`15,833` B runtime, `15,928` B creation, `824` audited states, 0 reverts/ext-calls/dynamic-jumps), full 3-of-2 lifecycle differentially matched against C99 and Node T1 `NAME.mjs` with `build/t1-verify --t2-actual` (including 14-field `H_ACTUAL` tamper refusal), asymmetric caps (`retained=2, leaves=1`) and deadlines (`Abort`/`Expire`/`Early`/`Late`/`Denied`/`Full`/`Closed` plus `block.number >= 2^32` refusal), 23 malformed and non-zero `msg.value` calldata cases (0 reverts, 0 writes, 0 logs), 4-slot 16-of-16 worst-case gas (`combine_tx=21,322,808 <= 25,981,872`, max-envelope `BadInput`, worst-case `BadProof`, stubbed and direct-EOA insufficient-gas OOG controls) and Format 4 public storage of `t2_chain.lang` with `DB_PRIVATE` refusal of `t2_policy.lang` across 155 Geth `evm` calls, 5 Node T1 calls and 21 `t1-verify` calls (205 guarded children). |
| `check-t2-sanitize` | Run Clang ASan+UBSan on `t2-laws`, `t2-audit`, `t2-evm` (with `t1-verify-san` and Format 4 `signet-db-s6` when `SQLITE_DIR` is set) and `langc-t2-san`, confirming byte-identical T2 JSON bundle and `--runtime` hex against TinyCC `build/langc`. |

All S7 inputs are public synthetic values. Target T2 uses a clearly
marked fixture proof tag (`s7_fixture_pending_s8_s9`) pending S8 and S9
STARK/FRI verification. See [T2](T2.md) for the ABI, storage map,
event schema, Cancun gas table and open items.

## S6 gate

Use a fresh export of the tree under test and the [pinned tools](../PIN).
Set `SQLITE_DIR` on the make command line. Replace `/path/to/sqlite`
with the absolute path to the [two read-only files](EDITOR.md#build-the-editor).
On macOS start at the root and run these commands one at a time.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 2400 -- make -B check SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 3600 -- make check-editor-sanitize check-base-sanitize check-protocol-sanitize check-t1-sanitize SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 600 -- make base-evm
```

Require an exit verdict, child status 0 and command status 0 for each
run. The first command includes all four editor formats, the compiler,
kit, S2 to S5 and S6. Without `SQLITE_DIR` it omits database and
editor process tests for all formats. The second runs Clang ASan and
UBSan across all four groups, TinyCC-vs-Clang editor interoperability
and byte-identical TinyCC-vs-Clang emission of `NAME.mjs` and `--wasi`
`.wasm`. The third runs the separate local EVM comparison (66 exact
cases and 66 child exit verdicts). Keep the frozen S1 replay in its
own export at commit `33670fbba11693b52e59326ed06ca0ae0834dbe2` with
179 passes and 179 child exit verdicts.

| Target | Required check |
|---|---|
| `t1-laws` | Check 5 [S6 programs](../test/s6/accept.txt), 9 [exact refusals](../test/s6/refuse/expect.txt) and 18 arena refusals on arm64 Darwin. |
| `t1-scalar` | Build scalar and base T1 `.mjs` and `--wasi` modules, audit Wasm binaries (plus 11 negative `t1_wasm_audit` rejections covering section order, non-canonical LEB128, imports, memory limits, blocktypes, floating-point/trapping ops, `i64.div_s`/`i64.rem_s` and out-of-scope `i64.div_u`), move `.mjs` to a fresh directory and compare Node, Deno, Wasmtime, `build/langc eval` and C99 across 28 scalar cases, 2116 base crypto checks (289 field pairs, 513 MESSAGE lengths, 109 Merkle shapes / 694 paths, 7000-byte multi-block `H_CALL`), 25 host refusals (pre-narrowing checks, uncovered entries, WASI framing and `SIGKILL` interruption) and 61 WASI matches in 269 subprocesses. |
| `t1-protocol` | Build `t1_chain.mjs`, `t1_offline.mjs`, `t1_full16.mjs` and WASI modules, audit zero-trap Wasm (29,376 bytes, 112 funcs, max call depth 17, 2 fixed pages, 0 unreachables, 0 `memory.grow`, 0 `call_indirect`), move `.mjs` to a fresh directory and verify 100 checked protocol ops (Ops 5 to 19 across both modes and 16-of-16 capacity), 34 WASI matches, 63 `build/t1-verify` passes, 13 tamper refusals (including `selected`), 3322 secret scans (including blind-phase message secrecy and zero-witness `Op 18`), volatile draw freshness plus rollback counterexample, peak 841 perms / 27,557,888 steps, in 266 subprocesses. |
| `t1-identity` and `t1-storage` | Recheck 54 definitions in 4 public S6 programs with 30 source and 27 stored arena refusals; refuse `policy_manifest.lang` (`DB_PRIVATE`). Verify 40 independent identities, 8 damaged stores, 13 private S5 forms, private `policyManifest`, proof repair, rollback, rename and transfer in format 4. |
| `t1-cli` and `check-t1-cross` | Run 50 processes per group across all four editor profiles (`signet-db`, `signet-db-s4`, `signet-db-s5`, `signet-db-s6` and `signet-db-s6-san`), rejecting all 12 cross-format pairs on read and edit. |
| `check-t1-sanitize` | Run Clang ASan+UBSan on `t1-laws`, `t1-verify`, `t1-scalar`, `t1-protocol`, `t1-identity`, `check-t1-cross` and `langc-san`, confirming byte-identical `.mjs` and `--wasi` `.wasm` against TinyCC `build/langc`. |

All S6 inputs are public synthetic values. Target T1 uses a clearly
marked fixture verifier ID (`s6_fixture_pending_s8`) for the
unfinished S8 and S9 proof interfaces. See [T1](T1.md) for the
Node/Deno/WASI comparison, resource bounds and open items.

## S5 gate

Use a fresh export of the tree under test and the [pinned tools](../PIN).
Set `SQLITE_DIR` on the make command line. Replace `/path/to/sqlite`
with the absolute path to the [two read-only files](EDITOR.md#build-the-editor).
On macOS start at the root and run these commands one at a time.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 2400 -- make -B check SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 3600 -- make check-editor-sanitize check-base-sanitize check-protocol-sanitize SQLITE_DIR=/path/to/sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 600 -- make base-evm
```

Require an exit verdict, child status 0 and command status 0 for
each run. Check the counters below and in S2 to S4. The first
command includes all three editor formats, the compiler, kit and S5.
Without `SQLITE_DIR` it omits the database and editor process tests
for all formats. The second runs the address and undefined behavior
checks and uses files from both TinyCC and Clang. The third is a
separate, local comparison. It needs Geth evm 1.14.12. Use no node
or network. Check all 66 child verdicts and replies. Each child
uses the same 3600 MiB limit and a 60 s timeout.

| Target | Required check |
|---|---|
| `protocol-laws` | Check 7 [programs](../test/s5/accept.txt), 21 [exact refusals](../test/s5/refuse/expect.txt) and 75 arena refusals on arm64 Darwin. |
| `protocol-policy` and `protocol-issue` | Test all 136 thresholds, 136 eligible paths, registration, possession and the issuer rules. Change message, opening, claim, site and request fields. |
| `protocol-share` and `protocol-combine` | Test 136 positions and 58 sets. Check all subsets and thresholds at n = 3. Compare 136 batch paths with the individual paths. Change siblings, witnesses, evidence and order. |
| `protocol-present` | Check offline mode and four checkpoint sizes. Change each public byte, opening, private path and record. |
| `protocol-state` and `protocol-collect` | Test the 32 pairs of mode and capacity settings, two issuers, all six orders and 28 completions. Check both caps, conflicts, deadline, abort, expiry and terminal IDs. |
| `protocol-phases` and `protocol-wire` | Compare 80 command and phase cases in the two modes. Check refusal order, prefixes, high indices, the 6190-byte call, 70 public reply cases and 10 local exclusions. |
| `protocol-proposal` | Check 10 writes and 10 authenticated reads. Require correct height, caller, root, effect and event. Check reviewer inputs, absence, stale state and invalid proposals. |
| `protocol-capacity` | Use two 2736-byte states with 128 partial deliveries. Complete in order 3, 1, 0, 2. Check four inclusion paths, a 727-byte certificate reply and a 2749-byte read reply. |
| `protocol-bindings` | Check each frame with the S4 independent hash. Compare both [aggregate vectors](../test/s5/vectors.txt). Do not output witness bytes. |
| `protocol-use` and `protocol-durable` | Check independent trial draws and retries. Require one winner of four, both interruption points and quarantine of stale copies. Reproduce reuse after an isolated restore. |
| `protocol-admission` | Change ledger bytes and grades. Change two witness inputs and compare the emitted bytes. Count the actual permutations in 257 kernel declarations, 194 with hashes. Require the charge to cover each count. |
| `protocol-evidence` and `protocol-replay` | Check 19 scalar entries and 152 changed claim bytes. Validate 6 Wasm modules. Compare 6, 5, 6, 64, 12 and 18 observations, 111 in all. |
| `protocol-identity` and `protocol-storage` | Recheck 14 signatures in 2 programs. Check 44 source and 42 stored arena refusals. Refuse the other five programs. Check 40 independent identities, 8 damaged stores, 13 private inputs and a private query. Test proof and bound repairs, rollback, rename and transfer. |
| `protocol-cli` and `check-protocol-cross` | Require 35 processes in each group. Check each pair of formats in both directions and refuse private examples after readback. |

The [full batch](../test/s5/full.lang) adds a sixth scalar module.
The other accepted file checks the work limit and exports no entry.
In the cost build the largest declaration used 479 permutations
and 15924502 work units. See the [bounds](RELATIONS.md#work-bounds).
All inputs are test values. The scalar checks cannot prove a Wasm
run or a contract call. The local EVM comparison below measures S4
only. Keep the [security obligations](SECURITY.md) separate.

## S4 gate

For S4 on its own use the same three commands. Omit
`check-protocol-sanitize` on a tree that predates S5.

| Target | Required check |
|---|---|
| `base-field` | Check the order of 7. Compare 289 boundary pairs and 16384 generated pairs with a separate long division. Check 512 degree 64 evaluations at each of three field sizes. |
| `base-vectors` | Regenerate the 118 constants and all 84 [vector lines](../test/s4/vectors.txt). Compare both files byte for byte. |
| `base-hash` | Use the independent reference on all 513 artifact lengths. Check the purposes, padding boundaries, openings, frame parser and each residue. |
| `base-merkle` | Use separate rows for 109 shapes and check 694 eligible positions. Change the index, context, depth, sibling, payload and root. Separate a wrong answer from a refusal. |
| `base-blocks` | Reject damaged nodes, words, lengths, results, path data and grades. Check work limits. |
| `base-laws` | Check all 8 [programs](../test/s4/accept.txt), 53 [refusals](../test/s4/refuse/expect.txt) with their exact codes and 38 arena refusals on arm64 Darwin. |
| `base-evidence` and `base-replay` | Check 12 entries, 96 changed claims and changed evidence. Validate 7 Wasm modules and compare 68 observations. These entries export closed scalar results, including p - 1. |
| `base-compare` and `base-evm` | Check all three suites on the [same operations](BASE.md#candidate-comparison). Compare bytes, execution gas and errors. Record times separately from the product model. |
| `base-identity` | Recheck 85 signatures from 6 public programs. Force 58 source and 54 stored arena refusals on arm64 Darwin. |
| `base-storage` | Compare 40 identifier cases. Check edits, repair, proof and safety replay, rollback, readback and 8 damaged stores. Refuse witness and opening operations. |
| `base-cli` and `check-base-cross` | Run 29 processes per group. Test format separation in both directions and transfer files between compiler builds. |

See [the local profile](BASE.md) for the invariants and assumptions.
Keep [the S1 replay](../probe/RESULTS.md#replay) in its own export
at the specified commit. Require exactly 179 passes and 179 child
exit verdicts for its full driver. The adapter, synthetic costs,
sample data and proof flags have no admission authority.

## S3 gate

For a replay of S3 start with a fresh S3 tree. Prepare the [read-only inputs](EDITOR.md#build-the-editor).
Use the [pinned tools](../PIN). On macOS run each command separately.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 600 -- make -B check SQLITE_DIR=../sqlite
python3 -P probe/guard.py --rss-mb 3600 --timeout 480 -- make check-editor-sanitize SQLITE_DIR=../sqlite
```

Require an exit verdict and exit status 0 for each command. With
`SQLITE_DIR` the first command includes the compiler, kit and full
`check-s3` tests. Without it, `make check` runs only the identity
part of S3 in addition to the compiler and kit. The kit adapter has
no role in the editor. TinyCC builds the editor and SQLite. Clang
also checks the source with warnings as errors. The second command
uses a separate Clang build. It runs the address and undefined
behavior checks on the editor, identity and storage tests. The
SQLite amalgamation uses the address check.

| Test | Required result |
|---|---|
| [Identity](../test/s3/identity.c) | Preserve alpha renaming. Detect changes of scope, order, kind and term. Check hash vectors, truncation and damaged trees. Rebuild the 65 programs and independently check their 662 signature queries. |
| Memory | Deny each arena growth in turn on these programs. Expect `OOM` from source and from stored bytes. Check that both paths retain the diagnostic. |
| [Storage](../test/s3/storage.c) | Reopen all programs. Compare hashes, type bytes, dependencies, verdicts and visible heads. Reject the 320 S2 refusal cases with the original codes. Store none of them. |
| Queries | Check paths, alias routes, repeated uses, signature normal forms, history and pagination. Reject a changed namespace, kind, key, limit, offset or snapshot. Check two copies that rename the same definition differently at the same version. |
| Edits | Compare incremental changes with full source checks. Test all five [amount files](../probe/s1/before.lang), partial submissions, missing repairs and a dependent type that changes after normalization. |
| Obligations | Refuse stale proofs, bad range, carry, zero divisor, finite admission, fold bound and command result. Show the old graph and heads on failure. |
| Damage | Reject injected CODE and TYPE collisions. Refuse 11 damaged files on a cached edit, a reader and a fresh open. Include changed checker and profile values, missing evidence, broken foreign keys and a missing index. |
| Atomicity | Hold a reader, block a writer and a commit, race a second writer, force a full file, and try edit 257. Reject incomplete publication. |
| Recovery | Exit a child after a cache flush before commit. Retain the journal and restore the old graph. Exit a second child after commit. Reconcile its ID after reopen. |
| Transfer | Close the handles, copy one file and open it alone in a new directory. Compare all four queries, a continuation and a historical object. |
| [Command line](../test/s3/cli.c) | Check the executable in 41 separate processes, including refusals, output fields, detail keys, pre-open argument validation and exit codes. Also run the full suite against `build/signet-db-san` in the sanitizer gate. |
| Two builds | Run `make check-editor-cross SQLITE_DIR=../sqlite` as part of the sanitizer gate. In 31 processes compare TinyCC and Clang receipts. Open and edit each other's files. Compare all four queries and history. |

On arm64 Darwin the full TinyCC gate with the memory tests took
86.804 s. The guard reported 747.1 MiB sampled and 746.5 MiB child
peak. A Clang sanitizer run with both builds, the 41-process CLI
suite and the memory tests took 143.811 s with 1262.8 MiB sampled
and 1262.2 MiB child peak. The editor gave 533 source and 500 stored
arena refusals. The 65-program file had 662 members, 627 objects,
1292 edges and 7416 verdicts in 2273 pages of 4096 bytes. Both a
2-caller and a 1002-caller rename changed one row. Each used 33
statements, 1118 SQLite VM steps and 210 scan steps on an open,
checked handle. The times were 0.017648 and 0.011008 s. The two busy
attempts took 0.096296 and 0.099728 s with an 80 ms SQLite wait
setting. These times include other work.

The interrupted write left a 62976-byte journal. The transfer test
copied 98304 bytes. These tests cover process exit and one host.
Device power loss, other systems, libSQL and Turso remain open.
See [the format and limits](STORAGE.md).

## S2 gate

For a replay of S2 use `make check` in a fresh S2 tree. On macOS the supplied guard can
bound this run. Start at the repository root.

```text
python3 -P probe/guard.py --rss-mb 3600 --timeout 240 -- make -B check
```

Require an exit verdict and status zero. Check the printed counts.
TinyCC builds the compiler and tests. Clang checks the C code with
warnings as errors, including `-Wswitch-enum`.

| Part | Check |
|---|---|
| `make laws` | Check each [accepted file](../test/s2/accept.txt) and each [refusal code](../test/s2/refuse/expect.txt). Force arena exhaustion at each growth of an accepted file. Check interval substitution and both history scans. |
| `make evidence` | Check source and lowering bounds, identical copies, changed instructions, stale records, malformed requests, reply codes and the complete next state. |
| `make replay` | Generate input tuples and expected results with the evaluator. Validate each module, run the same calls with Node and compare the whole output. Check value, status and result claims. |
| `make cli` | Run the shipped S2 `build/langc` across `check`, `eval`, `request`, `ir`, `abi` and `build`, verifying stdout, Wasm execution, exit codes and refusals. |
| `make dashes` | Verify no em-dash or en-dash appears anywhere in the repository outside `design/DESIGN.md` and `build/`. |
| Kit comparison | Run the unchanged kit gate and review tests with the [test adapter](../test/kit.c). Run the domain regressions. |

The S2 tests on arm64 Darwin used the [pinned tools](../PIN).
There were 65 accepted files, 320 expected refusals and zero errors.
There were 321 arena refusals and 21 checked evidence entries.
The interval test checked the six masks and 216 substitution triples.
The history test compared 17,488 readings of 1,093 words. It detected
2,736 errors in the deliberately wrong reverse scan. The signer test
checked 9,272,102 product and state combinations. The reply test
checked 66,840 code and state results. Fifteen Wasm modules agreed on
3,226 observations. These include scalar results of path application,
transport, quotient elimination, finite folds and witness projection.
For the 16-argument entry, vary one argument
at a time and also test all four combinations of its two flags.
The other modules use the product of the listed test arguments.
These are regression checks. See the [kernel arguments](KERNEL.md)
and the [safety argument](SAFETY.md) for the general cases.

The kit adapter links only into `build/kit/build/langc`. It selects
the old candidate lowering and trap behavior for comparisons.
It is built from the current sources. Use the separate frozen S1
export below to reproduce the original compiler. The public
`build/langc` always runs source admission and checks evidence
before it can emit a module.

### Acceptance of earlier files

Files in this table use the original text and the usual embedded
domain. Check the whole file. An unused definition must also pass.
The first diagnostic can prevent a later check in the same file.
Names below omit `.lang`.

| Directory | Inputs | S2 result and reason |
|---|---|---|
| examples | equality, sigma, universes | Accept the static equality, scalar witness and level judgments. |
| examples | entries, functions | `SAFETY_RANGE`. Unrestricted addition can overflow. |
| examples | algebra, laws | `SAFETY_WORK`. No finite list grade. |
| examples | formers, inventory, monad | `SAFETY_FORM`. Kit products, families and container operations need an admitted presentation. |
| test/ir | tree, closure | `SAFETY_TREE` and `SAFETY_CLOSURE` at check time. The old lowerer refused them later. |
| test/ir | proof-trap | `SAFETY_RANGE`. The proof condition can overflow. |
| test/ir | lazy, spine | `SAFETY_FORM` for the unchecked pair fold and `SAFETY_WORK` for an unrestricted list. |
| probe/s1 | before, same, joined, updated, sigma-eta, sigma-general | Accept the unchanged static laws. |
| probe/s1 | path, division | Both now pass. The checker has paths and can prove the divisor positive. Both names were unknown in S1. |
| probe/s1 | host | `SAFETY_FORM`. The kit Lot has no admission. The file also uses saturating subtraction and an input-sized fold. |
| probe/s1 | box-use, box-mismatch, order-mismatch | `NAME_UNKNOWN`. The separate S1 experiment replaced the domain. S2 keeps the normal domain. |
| probe/s1 | after, sigma-false, bad-index, typed, guest-family, import, open, sigma-pattern | Keep the original equality, type, family, name and parser refusals. |

The [checked sample](../test/s2/word.lang) gives 42 in the evaluator
and Wasm. Building [the old sample](../examples/entries.lang) now
reports `SAFETY_RANGE` at `addPrice` before writing the module.
The input 19 and 23 cannot justify the same operation at every input.

## S0 gate and S1 baseline

On 2026-12-13, `make check` exited with status 0 on AArch64 Darwin.
See [PIN](../PIN) for the versions. TinyCC built the compiler and
front end test tool. Clang checked both with warnings as errors.

| Check | Result |
|---|---|
| Examples | 10 checked, 0 failed |
| Expected parser refusals | 9 checked |
| Expected checker refusals | 19 checked |
| Evaluations | 32 checked |
| Lowering to the intermediate form | 10 cases |
| Wasm validation | 13 valid modules |
| Evaluator and Wasm comparison | 813 cases, 0 mismatches |
| Gate | 0 failures |
| Review regressions | Passed |
| Domain regressions | Passed |

The [seed sample](../examples/entries.lang) checked with `ok`.
The evaluator and the Wasm export both returned `42` for
`addPrice 19 23`. For `addPrice 18446744073709551615 1` both
reported `trap`. The evaluator also reported `EVAL_OVERFLOW`.
Matching traps count as agreement in the kit. S2 refuses this
operation before compilation.

The dash and trailing space exceptions apply only to the
[design](../design/DESIGN.md). Its body from the first `=====`
through the last answer and note matched the supplied text byte for
byte. The SHA-256 of those 8,077 bytes is
`32a86906c3682c497f46ba614710347f30b501cfebc18bb9c9f01ff7d09183b1`.
The full design SHA-256 is
`b5e1a14f49688e090034093f30f90c847953c9b3a978f7dcb5e90c20aded6b6d`.

## S1 local checks

For comparison, export commit
`33670fbba11693b52e59326ed06ca0ae0834dbe2` with `git archive`
into a fresh directory. Use that tree for the [replay](../probe/RESULTS.md#replay),
including the build, cases and guest domain. Keep the same 179
expectations. On the S2 baseline run all 179 passed with 179 guard
exit verdicts. The frozen evaluator and Wasm both retained 42 and
the overflow trap. Use a separate directory for each new run.

The S1 baseline used `make -B check` at the seed. All rows above
matched. The outer guard gave exit 0 in 7.412 s with 50.3 MiB peak
sampled RSS. After the S1 changes, `make check` matched all rows,
including both regression sets. The guard gave exit 0 in 5.906 s with
50.0 MiB peak sampled RSS. Keep the seed controls when the checker
changes.

The [replay](../probe/RESULTS.md#replay) used fresh directories and
the supplied guard on arm64 Darwin. The memory limit was 3600 MiB.
Time limits were 180 s for the gate, 240 s for each suite and 90 s
for each child command. The guard samples RSS. Short peaks can escape
a sample. The table includes expected refusals and intentional traps.

| Suite | Passed / guard exits | Wall s | Peak sampled / largest child MiB |
|---|---|---|---|
| Initial host and model tests | 154 / 154 | 16.496 | 1565.2 / 1536.0 |
| With hash and storage controls | 158 / 158 | 18.387 | 1008.7 / 1011.1 |
| With alternate domain and EVM hash tests | 178 / 178 | 18.117 | 907.9 / 885.2 |
| Review replay (strict guard stripping, `-Wswitch-enum`, isolated `range-b.hex`) | 179 / 179 | 21.880 | 817.6 / 800.2 |

All four outer guards reported exit 0. The optional errand-lang
driver passed its format and type checks. It uses ordinary definitions
with outer Path types for local laws. They check by reduction. The
JSON count for declared laws is zero. Clang checked all four C
fixtures with `-std=c99 -Wall -Wextra -Wswitch-enum -Werror`.

Use the [ten host results](../probe/CAPABILITY.md) for kit behavior.
Use the [local results](../probe/RESULTS.md) for model inputs, observed
outputs, gas, size and time. The model checks do not prove the
[seven open items](../SPEC.md#9-open-items).
