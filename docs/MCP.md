# Check inline Signet source over stdio

Run `make build` and start `build/langc mcp` from a local client.
Use public synthetic text. The process reads stdin and writes one
UTF-8 JSON-RPC 2.0 object per reply to stdout. Each message fits on
one line with a final LF. Use JSON escapes for newlines inside strings.
Flush after sending a request and read its reply before continuing.
The server never opens a listener or starts a second program.

The [registry draft](../drafts/discovery/server.json) describes this
stdio tool with an inert package name. Use the local command above.
The [HTTP examples](../drafts/README.md#two-ways-to-describe-the-check)
are separate test data. No HTTP status, price, retry header or
funding step applies to this session.

## Try one session

This is the local tools subset of MCP **2025-11-25**. Send the first
line and wait for the server to select that edition. If the client
does not support the returned edition, disconnect. Otherwise send the
initialized notification, which has no reply, then the remaining
requests in order. Close stdin when done. `make check-s11-mcp` replays
these exact lines with anonymous pipes.

~~~jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"example","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":"yes","method":"tools/call","params":{"name":"check","arguments":{"source":"def two : Nat := 2\n\ndef twoLaw : Path Nat two 2 := refl\n"}}}
{"jsonrpc":"2.0","id":"no","method":"tools/call","params":{"name":"check","arguments":{"source":"def two : Nat := 2\n\ndef twoLaw : Path Nat two 3 := refl\n"}}}
~~~

Expect four replies. Match each by ID. The first identifies `signet`
version `1` with `capabilities.tools` set to an empty object. The second
lists one tool, `check`, with `readOnlyHint: true` and `openWorldHint:
false`. No cursor is needed. The last two calls each return
`result.content` with one item of type `text`. Decode its `text` as
one [signet-check-v1 line](CHECK-JSON.md#json-line-format), including
the final LF encoded as `\n` in the outer message.

| ID | `result.isError` | `ok` | Parsed / typed / laws | Observation |
|---|---|---|---|---|
| `"yes"` | false | true | 2 / 2 / 1 | `two` is a scalar. |
| `"no"` | true | false | 2 / 1 / 0 | `PATH_ENDPOINT` at `twoLaw`, line 3, column 1. |

A refused program is a tool result. It preserves the first diagnostic,
hint and progress and has no entries. The five embedded definitions
are counted separately. Discard entries on any error. A successful
source check leaves target selection, building, proof verification
and deployment as separate operations. See the [worked examples](../SKILL.md).

## Requests and limits

- Send one object with `jsonrpc` equal to `"2.0"` and a string `method`.
  Use a fresh integer or string ID, including at most 256 bytes in
  its JSON spelling. Replies copy that spelling. ID allocation is the
  client's responsibility. No batches, null IDs or fractional IDs.
- Initialize once with a string `protocolVersion`, an object
  `capabilities` and an object `clientInfo` containing string `name`
  and `version`. The server offers its one edition even on a version
  mismatch. A valid `notifications/initialized` without an ID enables
  tools. Other notifications have no effect. There are no server
  requests, cancellation, progress reports or tool list changes.
- `ping` accepts empty parameters in any phase and returns `{}`.
  `tools/list` takes no arguments. The initialized notification,
  ping and list permit omitted parameters or an empty object.
  Each supported method also allows an object `_meta` in `params`.
  Metadata grants no authority.
- `tools/call` requires `name` equal to `"check"` and an `arguments`
  object with exactly one string property, `source`. The 32,768-byte
  limit applies **after** decoding to UTF-8. The schema's `maxLength`
  counts characters, so check the byte length too. There is no path,
  command, target, proof, database or network argument.
- The source receives the ordinary parser, kernel and safety checks
  in a fresh compiler arena. The fixed diagnostic label
  `build/s11-inline.lang` is never opened by the server. For a byte
  comparison use `build/langc check --json build/s11-inline.lang`
  on identical bytes in an isolated build directory. A different
  path can change diagnostic text.
- A line may contain 65,536 bytes before LF, including any CR. One
  JSON tree has at most 32 nested containers, 1,024 values including
  keys and 128 members per object. Keys compare after decoding.
  Reject duplicate keys, invalid UTF-8 and unpaired surrogate escapes.
  U+0000 inside a string is data. Source diagnostics use byte positions.
- Each session accepts at most 4,096 lines and 16 MiB of input,
  including delimiters and rejected bytes. A final unterminated
  nonempty line is processed at EOF. An oversized line is consumed to
  LF or EOF within the session budget. A check uses the normal 1 GiB
  arena limit. Its complete report must fit in 512 KiB before wrapping.
  The [host safety limits](SAFETY.md) still apply. Use a caller timeout
  and a memory limit for the process. Idle I/O has no server timer.

## Errors and recovery

| JSON-RPC code | Meaning |
|---|---|
| `-32700` | Malformed JSON or a JSON tree limit. |
| `-32600` | Invalid request, ID or lifecycle transition, batch or oversized line. |
| `-32002` | Tools used before initialization completed. |
| `-32601` | Unknown method after initialization. |
| `-32602` | Invalid parameters, unknown tool or source over the limit. |
| `-32603` | Internal error while preparing the report. |

A protocol error has `error` in place of `result`. Parse and envelope
errors use `id: null`. Send a fresh request on the next line. The server
does not answer a valid notification or a response. EOF normally exits
0, including after refusals. Session exhaustion or a fatal I/O or setup
failure exits 2 with an MCP diagnostic on stderr. Ignore any partial
reply and start a new process. Keep stderr separate from stdout.
