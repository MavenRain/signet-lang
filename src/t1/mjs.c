#include "t1/t1.h"

#include <string.h>

static void put_hex(FILE *out, const uint8_t *b, size_t n) {
  static const char h[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; ++i) {
    fputc(h[b[i] >> 4], out);
    fputc(h[b[i] & 15u], out);
  }
}

static void put_b64(FILE *out, const uint8_t *b, size_t n) {
  static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i;
  unsigned col = 0;
  for (i = 0; i < n; i += 3) {
    unsigned v = (unsigned)b[i] << 16;
    if (i + 1 < n) v |= (unsigned)b[i + 1] << 8;
    if (i + 2 < n) v |= (unsigned)b[i + 2];
    fputc(t[(v >> 18) & 63u], out);
    fputc(t[(v >> 12) & 63u], out);
    fputc(i + 1 < n ? t[(v >> 6) & 63u] : '=', out);
    fputc(i + 2 < n ? t[v & 63u] : '=', out);
    col += 4;
    if (col == 76 && i + 3 < n) {
      fputs("\" +\n  \"", out);
      col = 0;
    }
  }
}

int t1_write_mjs(const IrProgram *prog, const T1Manifest *manifest,
                 const uint8_t *wasm, size_t wasm_len, const WasmAudit *audit,
                 int include_protocol, FILE *out, FILE *err) {
  uint8_t mb[T1_MANIFEST_BYTES];
  size_t i, j;
  if (!prog || !manifest || !wasm || !wasm_len || !audit || !out) return 0;
  if (t1_manifest_pack(manifest, mb, sizeof mb) != sizeof mb) return 0;

  fputs("// signet-lang T1 standalone executable (Node and Deno).\n"
        "// Provisional frame 1 suite 3 (Goldilocks + Poseidon2).\n"
        "// Execution proofs are S6 fixtures pending S8 STARK/FRI.\n"
        "const MANIFEST = {\n"
        "  version: 1,\n"
        "  suite: 3,\n"
        "  target: \"T1\",\n"
        "  proof_status: \"s6_fixture_pending_s8\",\n", out);
  fprintf(out, "  protocol_ops: %s,\n", include_protocol ? "true" : "false");
  fputs("  program: \"", out); put_hex(out, manifest->site.program.b, 32); fputs("\",\n", out);
  fputs("  manifest_digest: \"", out); put_hex(out, manifest->digest.b, 32); fputs("\",\n", out);
  fputs("  manifest_hex: \"", out); put_hex(out, mb, sizeof mb); fputs("\",\n", out);
  fprintf(out, "  mode: %u,\n  chain: %u,\n  contract: %u,\n  retained_cap: %u,\n  leaf_cap: %u,\n",
          manifest->site.mode, manifest->site.chain, manifest->site.contract,
          manifest->site.retained, manifest->site.leaves);
  fputs("  policy: \"", out); put_hex(out, manifest->policy.b, 32); fputs("\",\n", out);
  fputs("  root: \"", out); put_hex(out, manifest->root.b, 32); fputs("\",\n", out);
  fprintf(out, "  n: %u,\n  t: %u,\n", manifest->n, manifest->t);
  fputs("  verifier: \"", out); put_hex(out, manifest->verifier.b, 32); fputs("\",\n", out);
  fprintf(out, "  caps: { input: %u, output: %u, memory: %u, steps: %u, perms: %u },\n",
          manifest->input_cap, manifest->output_cap, manifest->memory_cap,
          manifest->step_cap, manifest->perm_cap);
  fprintf(out, "  wasm: { bytes: %zu, funcs: %u, max_depth: %u, pages: %u, unreachables: %u, mem_grows: %u },\n",
          wasm_len, audit->func_count, audit->max_depth, audit->max_pages,
          audit->unreachables, audit->mem_grows);
  fputs("  entries: [\n", out);
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = &prog->funcs[i];
    fprintf(out, "    { id: %zu, name: \"%s\", params: [", i, fn->name);
    for (j = 0; j < fn->param_count; ++j)
      fprintf(out, "%s\"%s\"", j ? "," : "", fn->params[j] == IR_SCALAR_FLAG ? "Flag" : "Nat");
    fprintf(out, "], result: \"%s\", steps: %u, stack: %u, code: %u }%s\n",
            fn->result == IR_SCALAR_FLAG ? "Flag" : "Nat",
            fn->evidence->steps, fn->evidence->stack_words, fn->evidence->code_bytes,
            i + 1 < prog->func_count ? "," : "");
  }
  fputs("  ]\n};\n\nconst WASM_B64 =\n  \"", out);
  put_b64(out, wasm, wasm_len);
  fputs("\";\n\n", out);

  /* Minimal total portable runtime for Node 23+ and Deno 2+ with ZERO
     sibling files, ZERO repo paths, ZERO network, ZERO Deno permissions. */
  fputs(
    "const IS_DENO = typeof globalThis.Deno !== \"undefined\";\n"
    "const ENC = new TextEncoder();\n"
    "const DEC = new TextDecoder(\"utf-8\", { fatal: true });\n"
    "const U64_MAX = 18446744073709551615n;\n"
    "const U32_MAX = 4294967295n;\n"
    "const SCALAR_CODES = [\"Ok\",\"BadInput\",\"Range\",\"ZeroDivisor\",\"BadIndex\",\"NotMember\",\"Duplicate\",\"KeyUnavailable\",\"BadProof\",\"NoSpace\"];\n"
    "const PROTO_CODES = [\"Ok\",\"BadInput\",\"WrongRequest\",\"Closed\",\"Late\",\"Early\",\"Denied\",\"NotMember\",\"Duplicate\",\"Missing\",\"Full\",\"BadOpening\",\"BadProof\",\"StaleState\"];\n"
    "let nodeFs = null;\n"
    "if (!IS_DENO) nodeFs = await import(\"node:fs\");\n"
    "function writeAll(fd, text) {\n"
    "  const bytes = ENC.encode(text);\n"
    "  if (IS_DENO) {\n"
    "    const stream = fd === 1 ? Deno.stdout : Deno.stderr;\n"
    "    let off = 0;\n"
    "    while (off < bytes.length) {\n"
    "      try { off += stream.writeSync(bytes.subarray(off)); }\n"
    "      catch (_) { exitNow(2); }\n"
    "    }\n"
    "  } else {\n"
    "    let off = 0;\n"
    "    while (off < bytes.length) {\n"
    "      try { off += nodeFs.writeSync(fd, bytes, off, bytes.length - off); }\n"
    "      catch (e) { if (e && e.code === \"EAGAIN\") continue; exitNow(2); }\n"
    "    }\n"
    "  }\n"
    "}\n"
    "function exitNow(code) { if (IS_DENO) Deno.exit(code); else process.exit(code); }\n"
    "function hostFail(msg) { writeAll(2, \"t1: HOST_ERROR: \" + msg + \"\\n\"); exitNow(2); }\n"
    "function readStdinBounded(cap) {\n"
    "  const out = new Uint8Array(cap + 1);\n"
    "  const tmp = new Uint8Array(4096);\n"
    "  let len = 0;\n"
    "  try {\n"
    "    for (;;) {\n"
    "      let n = 0;\n"
    "      if (IS_DENO) {\n"
    "        const r = Deno.stdin.readSync(tmp);\n"
    "        if (r === null) break;\n"
    "        n = r;\n"
    "      } else {\n"
    "        try { n = nodeFs.readSync(0, tmp, 0, tmp.length, null); }\n"
    "        catch (e) { if (e && e.code === \"EAGAIN\") continue; out.fill(0); hostFail(\"stdin read failed\"); }\n"
    "        if (n === 0) break;\n"
    "      }\n"
    "      if (len + n > cap) { out.fill(0); hostFail(\"stdin exceeds cap\"); }\n"
    "      out.set(tmp.subarray(0, n), len);\n"
    "      len += n;\n"
    "    }\n"
    "  } finally {\n"
    "    tmp.fill(0);\n"
    "  }\n"
    "  return out.subarray(0, len);\n"
    "}\n"
    "function decodeB64(s) {\n"
    "  const tab = new Int16Array(128).fill(-1);\n"
    "  const abc = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\";\n"
    "  for (let i = 0; i < 64; i++) tab[abc.charCodeAt(i)] = i;\n"
    "  if (s.length % 4 !== 0) hostFail(\"corrupt embedded wasm\");\n"
    "  let pad = 0;\n"
    "  if (s.endsWith(\"==\")) pad = 2; else if (s.endsWith(\"=\")) pad = 1;\n"
    "  const out = new Uint8Array((s.length / 4) * 3 - pad);\n"
    "  let o = 0;\n"
    "  for (let i = 0; i < s.length; i += 4) {\n"
    "    const c0 = tab[s.charCodeAt(i)], c1 = tab[s.charCodeAt(i + 1)];\n"
    "    const c2 = s[i + 2] === \"=\" ? 0 : tab[s.charCodeAt(i + 2)];\n"
    "    const c3 = s[i + 3] === \"=\" ? 0 : tab[s.charCodeAt(i + 3)];\n"
    "    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) hostFail(\"corrupt embedded wasm\");\n"
    "    const v = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;\n"
    "    out[o++] = (v >> 16) & 255;\n"
    "    if (o < out.length) out[o++] = (v >> 8) & 255;\n"
    "    if (o < out.length) out[o++] = v & 255;\n"
    "  }\n"
    "  return out;\n"
    "}\n"
    "function toHex(bytes) {\n"
    "  const h = \"0123456789abcdef\";\n"
    "  let s = \"\";\n"
    "  for (let i = 0; i < bytes.length; i++) s += h[bytes[i] >> 4] + h[bytes[i] & 15];\n"
    "  return s;\n"
    "}\n"
    "function parseHex(s, maxBytes) {\n"
    "  if (typeof s !== \"string\" || (s.length & 1) !== 0 || s.length > maxBytes * 2) return null;\n"
    "  if (!/^[0-9a-f]*$/.test(s)) return null;\n"
    "  const out = new Uint8Array(s.length / 2);\n"
    "  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);\n"
    "  return out;\n"
    "}\n"
    "function parseU64(s) {\n"
    "  if (typeof s !== \"string\" || !/^(0|[1-9][0-9]{0,19})$/.test(s)) return null;\n"
    "  const v = BigInt(s);\n"
    "  return v <= U64_MAX ? v : null;\n"
    "}\n"
    "function parseU32(s) {\n"
    "  const v = parseU64(s);\n"
    "  return v !== null && v <= U32_MAX ? Number(v) : null;\n"
    "}\n"
    "function be32(b, o) { return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0; }\n"
    "function putBe32(b, o, v) { b[o] = (v >>> 24) & 255; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; }\n"
    "function putBe64(b, o, v) { for (let i = 0; i < 8; i++) b[o + 7 - i] = Number((v >> BigInt(8 * i)) & 255n); }\n"
    "function getBe64(b, o) { let v = 0n; for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[o + i]); return v; }\n"
    "\n"
    "const wasmBytes = decodeB64(WASM_B64);\n"
    "const inst = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {});\n"
    "const ex = inst.exports;\n"
    "const mem = new Uint8Array(ex.memory.buffer);\n"
    "if (mem.length !== MANIFEST.wasm.pages * 65536 || mem.length > MANIFEST.caps.memory) hostFail(\"unexpected wasm memory size\");\n"
    "const mPtr = ex.t1_manifest_ptr(), mLen = ex.t1_manifest_len();\n"
    "if (mLen !== 212 || toHex(mem.subarray(mPtr, mPtr + mLen)) !== MANIFEST.manifest_hex) hostFail(\"manifest mismatch\");\n"
    "const IN_PTR = ex.t1_in_ptr(), OUT_PTR = ex.t1_out_ptr(), WIT_PTR = ex.t1_wit_ptr();\n"
    "\n"
    "function execOp(op, inBytes, witBytes, caller, height) {\n"
    "  if (inBytes.length > MANIFEST.caps.input) { witBytes.fill(0); hostFail(\"input exceeds manifest cap\"); }\n"
    "  if (witBytes.length > 8192) { witBytes.fill(0); hostFail(\"witness exceeds cap\"); }\n"
    "  mem.set(inBytes, IN_PTR);\n"
    "  if (witBytes.length) mem.set(witBytes, WIT_PTR);\n"
    "  let outLen = 0, trapped = false;\n"
    "  try {\n"
    "    outLen = ex.t1_call(op, inBytes.length, witBytes.length, caller >>> 0, height >>> 0) >>> 0;\n"
    "  } catch (_) {\n"
    "    trapped = true;\n"
    "  } finally {\n"
    "    witBytes.fill(0);\n"
    "    mem.fill(0, WIT_PTR, WIT_PTR + 8192);\n"
    "    mem.fill(0, 0x17000, 0x17000 + 8192);\n"
    "  }\n"
    "  if (trapped) hostFail(\"unexpected wasm trap\");\n"
    "  if (outLen < 220 || outLen > MANIFEST.caps.output) hostFail(\"invalid wasm reply length\");\n"
    "  const r = mem.slice(OUT_PTR, OUT_PTR + outLen);\n"
    "  const code = be32(r, 0);\n"
    "  const plen = be32(r, 216);\n"
    "  if (220 + plen !== outLen) hostFail(\"corrupt wasm reply header\");\n"
    "  const names = (op >= 5 && op <= 19) ? PROTO_CODES : SCALAR_CODES;\n"
    "  const payload = r.subarray(220, 220 + plen);\n"
    "  return {\n"
    "    ok: code === 0,\n"
    "    code,\n"
    "    code_name: names[code] || \"Unknown\",\n"
    "    selected: be32(r, 4),\n"
    "    writes: be32(r, 8),\n"
    "    events: be32(r, 12),\n"
    "    perms: be32(r, 16),\n"
    "    steps: be32(r, 20),\n"
    "    before: toHex(r.subarray(24, 56)),\n"
    "    after: toHex(r.subarray(56, 88)),\n"
    "    input_digest: toHex(r.subarray(88, 120)),\n"
    "    output_digest: toHex(r.subarray(120, 152)),\n"
    "    run: toHex(r.subarray(152, 184)),\n"
    "    actual: toHex(r.subarray(184, 216)),\n"
    "    payload: toHex(payload),\n"
    "    payload_bytes: payload,\n"
    "    raw_hex: toHex(r)\n"
    "  };\n"
    "}\n"
    "\n"
    "function runScalarCmd(mode, args) {\n"
    "  if (args.length < 1) hostFail(\"missing entry name\");\n"
    "  const name = args[0];\n"
    "  const entry = MANIFEST.entries.find((e) => e.name === name);\n"
    "  if (!entry) hostFail(\"unknown entry: \" + name);\n"
    "  const need = entry.params.length + mode;\n"
    "  if (args.length - 1 !== need) hostFail(\"wrong argument count for \" + name);\n"
    "  const buf = new Uint8Array(6 + 8 * need);\n"
    "  putBe32(buf, 0, entry.id);\n"
    "  buf[4] = mode;\n"
    "  buf[5] = entry.params.length;\n"
    "  for (let i = 0; i < need; i++) {\n"
    "    const v = parseU64(args[1 + i]);\n"
    "    if (v === null) hostFail(\"invalid u64 argument at position \" + i);\n"
    "    putBe64(buf, 6 + 8 * i, v);\n"
    "  }\n"
    "  const res = execOp(1, buf, new Uint8Array(0), 0, 0);\n"
    "  const out = {\n"
    "    ok: res.ok,\n"
    "    entry: name,\n"
    "    mode: mode === 0 ? \"eval\" : \"check\",\n"
    "    code: res.code,\n"
    "    code_name: res.code_name,\n"
    "    value: res.ok && mode === 0 && res.payload_bytes.length === 8 ? getBe64(res.payload_bytes, 0).toString() : null,\n"
    "    perms: res.perms,\n"
    "    steps: res.steps,\n"
    "    manifest: MANIFEST.manifest_digest,\n"
    "    run: res.run\n"
    "  };\n"
    "  return { json: out, exitCode: res.ok ? 0 : 1 };\n"
    "}\n"
    "\n"
    "function runCallCmd(args) {\n"
    "  if (args.length < 2) hostFail(\"call needs OP INPUT_HEX\");\n"
    "  const op = parseU32(args[0]);\n"
    "  if (op === null) hostFail(\"invalid op tag\");\n"
    "  const inBytes = parseHex(args[1], MANIFEST.caps.input);\n"
    "  if (inBytes === null) hostFail(\"invalid or oversize input hex\");\n"
    "  let caller = 0, height = 0, witBytes = new Uint8Array(0), sawWit = false;\n"
    "  for (let i = 2; i < args.length; i += 2) {\n"
    "    if (i + 1 >= args.length) { witBytes.fill(0); hostFail(\"missing option value\"); }\n"
    "    if (args[i] === \"--caller\") {\n"
    "      const v = parseU32(args[i + 1]); if (v === null) { witBytes.fill(0); hostFail(\"invalid caller\"); } caller = v;\n"
    "    } else if (args[i] === \"--height\") {\n"
    "      const v = parseU32(args[i + 1]); if (v === null) { witBytes.fill(0); hostFail(\"invalid height\"); } height = v;\n"
    "    } else if (args[i] === \"--witness\") {\n"
    "      if (sawWit) { witBytes.fill(0); hostFail(\"duplicate --witness\"); }\n"
    "      const w = parseHex(args[i + 1], 8192); if (w === null) { witBytes.fill(0); hostFail(\"invalid witness hex\"); }\n"
    "      witBytes = w; sawWit = true;\n"
    "    } else { witBytes.fill(0); hostFail(\"unknown option: \" + args[i]); }\n"
    "  }\n"
    "  const res = execOp(op, inBytes, witBytes, caller, height);\n"
    "  const out = {\n"
    "    ok: res.ok, op, code: res.code, code_name: res.code_name,\n"
    "    selected: res.selected, writes: res.writes, events: res.events,\n"
    "    perms: res.perms, steps: res.steps,\n"
    "    before: res.before, after: res.after,\n"
    "    input_digest: res.input_digest, output_digest: res.output_digest,\n"
    "    manifest: MANIFEST.manifest_digest, run: res.run, actual: res.actual,\n"
    "    payload: res.payload, proof_status: MANIFEST.proof_status\n"
    "  };\n"
    "  return { json: out, exitCode: res.ok ? 0 : 1 };\n"
    "}\n"
    "\n"
    "function dispatch(args) {\n"
    "  if (args.length < 1) hostFail(\"usage: manifest | wasm-b64 | eval ENTRY [ARGS...] | check ENTRY [ARGS...] CLAIM | call OP HEX [--caller N] [--height N] [--witness HEX] | batch\");\n"
    "  const cmd = args[0];\n"
    "  if (cmd === \"manifest\") { if (args.length !== 1) hostFail(\"too many args\"); writeAll(1, JSON.stringify(MANIFEST) + \"\\n\"); return 0; }\n"
    "  if (cmd === \"wasm-b64\") { if (args.length !== 1) hostFail(\"too many args\"); writeAll(1, WASM_B64 + \"\\n\"); return 0; }\n"
    "  if (cmd === \"eval\") { const r = runScalarCmd(0, args.slice(1)); writeAll(1, JSON.stringify(r.json) + \"\\n\"); return r.exitCode; }\n"
    "  if (cmd === \"check\") { const r = runScalarCmd(1, args.slice(1)); writeAll(1, JSON.stringify(r.json) + \"\\n\"); return r.exitCode; }\n"
    "  if (cmd === \"call\") { const r = runCallCmd(args.slice(1)); writeAll(1, JSON.stringify(r.json) + \"\\n\"); return r.exitCode; }\n"
    "  if (cmd === \"batch\") {\n"
    "    if (args.length !== 1) hostFail(\"batch takes no arguments\");\n"
    "    const raw = readStdinBounded(4 * 1024 * 1024);\n"
    "    let text = \"\";\n"
    "    try { text = DEC.decode(raw); } catch (_) { raw.fill(0); hostFail(\"invalid utf-8 stdin\"); }\n"
    "    finally { raw.fill(0); }\n"
    "    const lines = text.split(\"\\n\");\n"
    "    for (const line of lines) {\n"
    "      if (line === \"\") continue;\n"
    "      if (line.length > 65536) hostFail(\"batch line exceeds cap\");\n"
    "      const parts = line.split(\" \");\n"
    "      if (parts[0] === \"eval\") writeAll(1, JSON.stringify(runScalarCmd(0, parts.slice(1)).json) + \"\\n\");\n"
    "      else if (parts[0] === \"check\") writeAll(1, JSON.stringify(runScalarCmd(1, parts.slice(1)).json) + \"\\n\");\n"
    "      else if (parts[0] === \"call\") writeAll(1, JSON.stringify(runCallCmd(parts.slice(1)).json) + \"\\n\");\n"
    "      else hostFail(\"unknown batch command: \" + parts[0]);\n"
    "    }\n"
    "    return 0;\n"
    "  }\n"
    "  hostFail(\"unknown command: \" + cmd);\n"
    "}\n"
    "\n"
    "const argv = IS_DENO ? Deno.args : process.argv.slice(2);\n"
    "exitNow(dispatch(argv));\n", out);

  if (ferror(out)) {
    if (err) fputs("langc: IO: -: cannot write T1 .mjs executable\n", err);
    return 0;
  }
  return 1;
}
