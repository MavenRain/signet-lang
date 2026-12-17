# Tokens for three checked examples

On these 13 fixed inputs, the three complete Signet files took **700
tokens**, the Python examples **241**, and the Rust files **486**.
Signet was longer on each task. This small sample measures the text a
reader can replay. It cannot predict a model's bill, runtime or the
size of a different program.

## Inputs and answers

Every language must check every result in the stated order. All values
are public. Each task starts from scratch. There is no shared code.

| Task and exact input | Required output | Signet | Python | Rust |
|---|---|---|---|---|
| [Three Goldilocks pairs](tokens/field.txt) | Sum and product modulo 18446744069414584321, including carry and wide multiplication | [225](tokens/field.lang) | [112](tokens/field-python.md) | [210](tokens/field.rs) |
| [Six one-byte masks](tokens/quorum.txt) | Two of three members present, with a spare bit making mask 13 invalid | [211](tokens/quorum.lang) | [50](tokens/quorum-python.md) | [95](tokens/quorum.rs) |
| [Four ordered signer pairs](tokens/history.txt) | Final mask and whether the **last** signer repeated, each time starting with mask 1 | [264](tokens/history.lang) | [79](tokens/history-python.md) | [181](tokens/history.rs) |
| **Complete passing text** | | **700** | **241** | **486** |

For the history example, `(0, 1)` and `(1, 0)` both give mask 3. Only
the second ends with a repeated signer. The Python expression uses the
fixed starting mask and the two-letter length directly. The [Signet
scans](HISTORY.md#scans) and Rust bit updates give the same observations.

## Counting rule

The [expected counts](tokens/counts.tsv) give exact paths, SHA-256 and
raw token counts. Encode each complete ASCII file independently,
including indentation, blank lines and the last LF. Sum the `whole`
column over the three passing files for each language. The measurement
includes literal inputs, type definitions, names, helpers, tests,
expected results and proofs. For inspection, `prefix` and `check` count
two independently encoded slices. Use the whole file for comparisons.

- Signet includes all definitions up to `def vectors : Path` in the
  prefix. The check includes that declaration through its proof. Each
  file is in [canonical form](CHECK-JSON.md#formatter).
- Python includes the interactive expression, `>>>` and continuation
  prompts in the prefix. The check starts with the expected output
  line, including its indentation. The files are Markdown doctests
  with pure expressions. They contain no scripts.
- Rust includes the types and implementations in the prefix. The check
  starts at `#[test]` and includes its input array and assertions.

For all three, setup inside the file counts. External setup, tool and
test harness sources, command lines, diagnostics, generated outputs,
chat and model overhead contribute zero to this metric. A task card
is a shared statement of the problem. Count it once per language if
including inputs supplied separately, never once per retry. The cards
take 101, 60 and 90 tokens respectively.

## Attempts

One retry means one rejected complete candidate replaced during
development. Count that full earlier file once. Initial tests without
implementations, intentional changes to expected results, formatting
passes and rebuilding the measurement harness are outside the retry
count. The replay checks the earlier refusals and requires the final
files to succeed on the first run.

| Task | Signet rejected text | Repair |
|---|---|---|
| Field | [179](../test/s11/refuse/field.lang) | `FINITE_LIMIT` on an attempted finite product alias. Use the explicit product of residues. |
| Quorum | [162](../test/s11/refuse/quorum.lang) and [191](../test/s11/refuse/quorum-product.lang) | `NAME_UNKNOWN` on `Bytes` in a function and on `hasQuorum` under a plain product. Check each closed flag first, then group all six in one path. |
| History | [204](../test/s11/refuse/history.lang) | `REFUSE_NAME` on `members`. Give the history a fresh name and spell out the four scans. |

| Cost | Signet | Python | Rust |
|---|---:|---:|---:|
| Passing files | 700 | 241 | 486 |
| Development retries | 4 | 0 | 0 |
| Extra tokens for retries | 736 | 0 | 0 |
| Passing files plus rejected files | 1436 | 241 | 486 |
| Including shared task cards | 1687 | 492 | 737 |

These are observations from one development run. Test order and choice
of syntax affect the retry totals. This is a comparison of checked
examples, with no claim of equal assurance or minimal length.

## Reproduce offline

Use an existing local `cl100k_base.tiktoken` file with SHA-256
`223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7`.
The [counter](../test/s11/tokenizer.c) embeds isolated CPython and
constructs `tiktoken.Encoding` with the `cl100k_base` pattern from
`tiktoken_ext/openai_public.py` in **tiktoken 0.13.0** and all 100,256
ordinary ranks. It calls `encode_ordinary` without special tokens,
checks known IDs, decodes each token list back to the input and
rejects the wrong rank length or digest. It reads the local file once.
No model, registry or tokenizer cache is used.

Run from a clean source export with these dependencies already present.
Set `RANKS` to the local rank file and `PYTHON_CONFIG` to the matching
embed configuration tool. Use `PYTHON` and `RUSTC` to select installed
executables if needed.

~~~text
make check-s11-comparison
make check-s11-languages
make check-s11-tokens RANKS=/path/to/cl100k_base.tiktoken PYTHON_CONFIG=python3.14-config
make check-s11-tokens-sanitize RANKS=/path/to/cl100k_base.tiktoken PYTHON_CONFIG=python3.14-config
~~~

The last target includes the preceding checks and compares both
measurement runs against the same table. For each of `field`, `quorum`
and `history` it exercises the following operations, shown for `field`.

~~~text
build/langc fmt --check docs/tokens/field.lang
build/langc check --json docs/tokens/field.lang
python3 -I -B -m doctest -v docs/tokens/field-python.md
rustc --edition=2021 -D warnings --test docs/tokens/field.rs -o build/s11-field
build/s11-field --exact vectors
~~~

The recorded host was arm64 Darwin with GNU Make 3.81, TinyCC
0.9.28rc (2026-09-04, mob@0fb54300), Apple Clang 21.0.0
(2100.0.123.102), CPython 3.15.2 for doctest, CPython 3.14.7 for the
counter and rustc 1.96.0-nightly (cf7da0b72, 2026-03-30). The
Signet compiler is the S11 TinyCC build from this source tree.

Require one passing doctest and one passing Rust test per task.
Signet reports 4, 7 and 9 typed definitions respectively and one
discharged outer `Path` per file. The [comparison test](../test/s11/comparison.c)
changes one expected component of each path and requires `PATH_ENDPOINT`.
Signet checks these closed product equalities and its applicable
admission rules. Python and Rust evaluate the examples with ordinary
assertions or output matching. Rust uses wide intermediate arithmetic
on the stated inputs. None of the three checks every possible input,
proves execution equivalence or authorizes a signature.
