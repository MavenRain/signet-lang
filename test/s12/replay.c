/* Offline draft contracts. No server, payments or commands from input. */
#include "drafts.h"

#define DISC "drafts/discovery/"
#define FUND "drafts/funding/"
#define HOST "https://signet.example.invalid"
#define URL HOST "/v1/check"

static void schema_examples(void) {
  static JsonReader schemas, data;
  const char *spec =
    "{\"Mask\":{\"type\":\"integer\",\"minimum\":0},"
    "\"Code\":{\"const\":\"OOM\"},"
    "\"Refusal\":{\"type\":\"string\",\"not\":{\"const\":\"OOM\"}},"
    "\"Set\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":1,"
    "\"items\":{\"$ref\":\"#/components/schemas/Mask\"}},"
    "\"Closed\":{\"type\":\"object\",\"properties\":{\"ok\":{\"const\":false}},"
    "\"required\":[\"ok\"],\"additionalProperties\":false}}";
  const Json *defs = json_parse(&schemas, spec, strlen(spec));
  const Json *set = member(defs, "Set"), *closed = member(defs, "Closed");
  const Json *oom = json_parse(&data, "\"O\\u004fM\"", 10);
  assert(json_is(oom, "OOM"));
  assert(matches(defs, member(defs, "Code"), oom));
  assert(!matches(defs, member(defs, "Refusal"), oom));
  assert(matches(defs, member(defs, "Refusal"), json_parse(&data, "\"PATH_ENDPOINT\"", 15)));
  assert(matches(defs, set, json_parse(&data, "[3]", 3)));
  assert(!matches(defs, set, json_parse(&data, "[-1]", 4)));
  assert(!matches(defs, set, json_parse(&data, "[]", 2)));
  assert(!matches(defs, set, json_parse(&data, "[0,1]", 5)));
  assert(matches(defs, closed, json_parse(&data, "{\"ok\":false}", 12)));
  assert(!matches(defs, closed, json_parse(&data, "{\"ok\":true}", 11)));
  assert(!matches(defs, closed, json_parse(&data, "{}", 2)));
  assert(!matches(defs, closed, json_parse(&data, "{\"ok\":false,\"build\":1}", 22)));
}

typedef struct {
  Bytes10 file;
  JsonReader parser;
} Document;

static const Json *document(Document *doc, const char *path) {
  const Json *v;
  doc->file = load_file(path);
  v = json_parse(&doc->parser, doc->file.data, doc->file.len);
  if (!v) fprintf(stderr, "Invalid draft JSON in %s\n", path);
  assert(v && v->kind == JSON_OBJECT);
  return v;
}

static const Json *only(const Json *array) {
  assert(array->kind == JSON_ARRAY && items(array) == 1);
  return array + 1;
}

static void registry(void) {
  static Document file;
  const Json *root = document(&file, DISC "server.json");
  const Json *pkg = only(member(root, "packages"));
  const Json *transport = member(pkg, "transport");
  const Json *meta = member(root, "_meta");
  const Json *local = member(meta, "io.modelcontextprotocol.registry/publisher-provided");
  assert(items(root) == 5 && json_is(member(root, "name"), "invalid.example/signet-lang"));
  assert(json_is(member(root, "version"), "0.0.0-draft"));
  assert(json_is(member(root, "description"),
                 "Local draft. Check public Signet source over stdio. No published package or hosted service."));
  assert(items(pkg) == 3 && json_is(member(pkg, "registryType"), "oci"));
  assert(json_is(member(pkg, "identifier"), "registry.example.invalid/signet-lang:0.0.0-draft"));
  assert(items(transport) == 1 && json_is(member(transport, "type"), "stdio"));
  assert(items(meta) == 1 && items(local) == 7);
  assert(raw_is(member(local, "published"), "false"));
  assert(raw_is(member(local, "command"), "[\"build/langc\", \"mcp\"]"));
  assert(json_is(member(local, "protocolVersion"), "2025-11-25"));
  assert(json_is(member(local, "tool"), "check"));
  assert(json_is(member(local, "argument"), "source"));
  assert(raw_is(member(local, "maxUtf8Bytes"), "32768"));
  assert(json_is(member(local, "report"), "signet-check-v1"));
  free(file.file.data);
}

static Document api;
static const Json *defs, *request, *responses;

static const Json *media_schema(const Json *part) {
  const Json *content = member(part, "content");
  assert(items(content) == 1);
  return member(member(content, "application/json"), "schema");
}

static const Json *response_schema(const char *status) {
  return media_schema(member(responses, status));
}

static void requests(void) {
  static JsonReader reader;
  static const char *bad[] = {
    "{", "null", "[]", "{}", "{\"source\":null}", "{\"source\":42}",
    "{\"sourc\\u0065\":\"\",\"source\":\"other\"}", "{\"path\":\"input.lang\"}",
    "{\"source\":\"\",\"command\":\"build\"}", "{\"source\":\"\",\"target\":\"T2\"}",
    "{\"source\":\"\",\"payment\":true}", "{\"source\":\"\"} {}"
  };
  static char boundary[65537];
  static const char blank[] = "{\"source\":\"\"}";
  size_t i;
  for (i = 0; i < sizeof bad / sizeof *bad; ++i)
    assert(!matches(defs, request, json_parse(&reader, bad[i], strlen(bad[i]))));
  /* The final escape adds two decoded bytes but only one character. */
  for (i = 32766; i <= 32767; ++i) {
    int n = snprintf(boundary, sizeof boundary, "{\"source\":\"%*s\\u00e9\"}", (int)i, "");
    const Json *v;
    assert(n > 0 && (size_t)n < sizeof boundary);
    v = json_parse(&reader, boundary, (size_t)n);
    assert(member(v, "source")->len == i + 2);
    assert(matches(defs, request, v) == (i == 32766));
  }
  /* Padding is part of the raw body, even with zero source bytes. */
  memset(boundary, ' ', sizeof boundary);
  memcpy(boundary, blank, sizeof blank - 1);
  assert(matches(defs, request, json_parse(&reader, boundary, 65536)));
  assert(!json_parse(&reader, boundary, 65537));
}

static void openapi(void) {
  static const char *codes[] = {"200", "400", "402", "413", "422", "503"};
  static const char *names[] = {"Accepted", "Invalid", "Challenge", "TooLarge", "Refused", "Unavailable"};
  const Json *doc = document(&api, DISC "openapi.json");
  const Json *paths = member(doc, "paths"), *route = member(paths, "/v1/check");
  const Json *post = member(route, "post"), *body = member(post, "requestBody");
  const Json *server = only(member(doc, "servers"));
  const Json *header = only(member(post, "parameters"));
  size_t i;
  assert(items(doc) == 6 && items(member(doc, "components")) == 1);
  assert(items(server) == 1 && items(post) == 6 && items(header) == 5);
  assert(json_is(member(header, "name"), "X-PAYMENT") && json_is(member(header, "in"), "header"));
  assert(raw_is(member(header, "required"), "false"));
  assert(json_is(member(member(header, "schema"), "const"), "INERT-PLACEHOLDER"));
  assert(json_is(member(doc, "openapi"), "3.1.0") && raw_is(member(doc, "x-local-draft"), "true"));
  assert(json_is(member(server, "url"), HOST));
  assert(items(paths) == 1 && items(route) == 1 && json_is(member(post, "operationId"), "check"));
  assert(raw_is(member(body, "required"), "true"));
  assert(raw_is(member(body, "x-maxBytes"), "65536"));
  defs = member(member(doc, "components"), "schemas");
  request = media_schema(body);
  assert(json_is(member(request, "$ref"), "#/components/schemas/Request"));
  responses = member(post, "responses");
  assert(items(responses) == sizeof codes / sizeof *codes);
  for (i = 0; i < sizeof codes / sizeof *codes; ++i) {
    char ref[80];
    snprintf(ref, sizeof ref, "#/components/schemas/%s", names[i]);
    assert(json_is(member(response_schema(codes[i]), "$ref"), ref));
    assert(member(defs, names[i])->kind == JSON_OBJECT);
  }
  requests();
}

static const Json *reply(const Json *item, const char *code) {
  const Json *body = member(item, "body");
  assert(items(item) == 2 && raw_is(member(item, "status"), code));
  assert(matches(defs, response_schema(code), body));
  return body;
}

/* Source status, HTTP example, schema and the whole line must agree.
   Keep the final LF in the reference even though a nested value has none. */
static int agrees(const char *code, const Json *body, const Response *cli) {
  int pass = !strcmp(code, "200");
  if ((!pass && strcmp(code, "422")) || cli->status != (pass ? 0 : 1) ||
      cli->err.len || !matches(defs, response_schema(code), body)) return 0;
  return cli->out.len == body->size + 1 && cli->out.data[body->size] == '\n' &&
         !memcmp(cli->out.data, body->raw, body->size);
}

static int order_repair(const Json *good, const Json *bad) {
  static const char before[] = "(tokens 1 0)", after[] = "(tokens 0 1)";
  const size_t n = sizeof before - 1;
  size_t i;
  if (good->kind != JSON_STRING || bad->kind != JSON_STRING || good->len != bad->len) return 0;
  for (i = 0; i + n <= bad->len; ++i) {
    if (memcmp(bad->text + i, before, n)) continue;
    return !memcmp(good->text + i, after, n) && !memcmp(good->text, bad->text, i) &&
           !memcmp(good->text + i + n, bad->text + i + n, bad->len - i - n);
  }
  return 0;
}

static void sample(FILE *log, const char *path, const Json *input,
                   const Json *output, int pass) {
  Bytes10 bytes = load_file(path);
  const Json *source = member(input, "source"), *body, *counts;
  const char *code = pass ? "200" : "422", *wrong = pass ? "422" : "200";
  Response fmt, cli;
  assert(matches(defs, request, input));
  assert(source->len == bytes.len && !memcmp(source->text, bytes.data, bytes.len));
  free(bytes.data);
  fmt = run(0, "fmt", "--check", (char *)path);
  assert(!fmt.out.len);
  release(fmt);
  cli = run(pass ? 0 : 1, "check", "--json", (char *)path);
  body = reply(output, code);
  assert(agrees(code, body, &cli));
  assert(!matches(defs, response_schema(wrong), body));
  assert(!agrees(wrong, body, &cli));
  counts = member(body, "counts");
  assert(raw_is(member(counts, "parsed"), "6"));
  assert(raw_is(member(counts, "typed"), pass ? "6" : "5"));
  assert(raw_is(member(counts, "laws"), pass ? "2" : "1"));
  {
    /* A well-shaped lie still has to fail the CLI comparison. */
    static JsonReader altered;
    char copy[1024];
    const Json *changed;
    assert(body->size < sizeof copy);
    memcpy(copy, body->raw, body->size);
    copy[member(counts, "laws")->raw - body->raw] = '0';
    changed = json_parse(&altered, copy, body->size);
    assert(matches(defs, response_schema(code), changed));
    assert(!agrees(code, changed, &cli));
    {
      static const char claim[] = ",\"built\":true,\"deployed\":true}";
      size_t n = body->size - 1;
      assert(body->raw[n] == '}' && n + sizeof claim <= sizeof copy);
      memcpy(copy, body->raw, n);
      memcpy(copy + n, claim, sizeof claim);
      changed = json_parse(&altered, copy, n + sizeof claim - 1);
      assert(changed && !matches(defs, response_schema(code), changed));
      assert(!matches(defs, response_schema(wrong), changed));
    }
  }
  if (pass) {
    assert(json_is(member(only(member(body, "entries")), "name"), "enough"));
  } else {
    const Json *diag = only(member(body, "diagnostics"));
    assert(items(member(body, "entries")) == 0);
    assert(json_is(member(diag, "code"), "PATH_ENDPOINT"));
    assert(json_is(member(diag, "def"), "lastLaw"));
    assert(raw_is(member(diag, "line"), "11") && raw_is(member(diag, "col"), "1"));
    assert(member(diag, "hint")->len > 0);
  }
  assert(fwrite(cli.out.data, 1, cli.out.len, log) == cli.out.len);
  cli.status = !cli.status;
  assert(!agrees(code, body, &cli));
  cli.status = !cli.status;
  --cli.out.len;
  assert(!agrees(code, body, &cli));
  release(cli);
}

static void other_reports(FILE *log) {
  static const char *paths[] = {
    "test/s2/bytes.lang", "test/s6/t1_chain.lang", "test/s7/t2_policy.lang",
    "test/s9/s9_policy.lang", "test/s10/refuse/parse.lang", "test/s10/refuse/lex.lang"
  };
  static JsonReader reader;
  size_t i;
  for (i = 0; i < sizeof paths / sizeof *paths; ++i) {
    int refused = i >= 4;
    Response cli = run(refused, "check", "--json", (char *)paths[i]);
    const Json *body = json_parse(&reader, cli.out.data, cli.out.len);
    assert(body && agrees(refused ? "422" : "200", body, &cli));
    assert(fwrite(cli.out.data, 1, cli.out.len, log) == cli.out.len);
    release(cli);
  }
}

static int non_result(const Json *body) {
  return json_member(body, "error") && !json_member(body, "schema") &&
         !json_member(body, "ok") && !json_member(body, "counts") &&
         !json_member(body, "entries") && !json_member(body, "diagnostics") &&
         !matches(defs, response_schema("200"), body) &&
         !matches(defs, response_schema("422"), body);
}

static void failures(const Json *challenge, const Json *invalid, const Json *large,
                     const Json *timeout, const Json *refused) {
  static JsonReader parser;
  Response usage = run(2, "check", "--json");
  const Json *error = json_parse(&parser, usage.out.data, usage.out.len);
  assert(!usage.err.len && raw_is(member(error, "ok"), "false"));
  assert(json_is(member(only(member(error, "diagnostics")), "code"), "USAGE"));
  assert(!agrees("422", error, &usage) && !agrees("200", error, &usage));
  assert(!matches(defs, response_schema("422"), error));
  assert(non_result(challenge) && non_result(invalid) && non_result(large) && non_result(timeout));
  assert(!non_result(refused));
  release(usage);
}

/* A failed allocation can also produce a complete line and exit 1. */
static void resource_failure(char *small) {
  static JsonReader parser;
  char *normal = compiler;
  Response exhausted;
  const Json *body;
  compiler = small;
  exhausted = run(1, "check", "--json", DISC "history.lang");
  compiler = normal;
  body = json_parse(&parser, exhausted.out.data, exhausted.out.len);
  assert(!exhausted.err.len && raw_is(member(body, "ok"), "false"));
  assert(json_is(member(only(member(body, "diagnostics")), "code"), "OOM"));
  assert(!matches(defs, response_schema("422"), body));
  assert(!agrees("422", body, &exhausted) && !agrees("200", body, &exhausted));
  release(exhausted);
}

static void exchange(const char *trace) {
  static Document file;
  const Json *doc = document(&file, DISC "x402.json");
  const Json *initial = member(doc, "request"), *retry = member(doc, "retry");
  const Json *challenge = reply(member(doc, "challenge"), "402");
  const Json *offer = only(member(challenge, "accepts"));
  const Json *refusal = member(doc, "refusal"), *invalid = member(doc, "invalid");
  const Json *large = member(doc, "oversize"), *failure = member(doc, "failure");
  const Json *headers = member(retry, "headers");
  FILE *log;
  assert(items(doc) == 9 && json_is(member(doc, "mode"), "offline draft"));
  assert(items(initial) == 4 && json_is(member(initial, "method"), "POST"));
  assert(json_is(member(initial, "url"), URL) && json_is(member(initial, "contentType"), "application/json"));
  assert(json_is(member(offer, "resource"), URL));
  assert(json_is(member(challenge, "priceUSD"), "0.05"));
  assert(json_is(member(offer, "maxAmountRequired"), "50000"));
  assert(raw_is(member(member(offer, "extra"), "decimals"), "6"));
  assert(json_is(member(offer, "network"), "NETWORK_UNSET"));
  assert(json_is(member(offer, "payTo"), "RECIPIENT_UNSET"));
  assert(json_is(member(offer, "asset"), "ASSET_UNSET"));
  assert(json_is(member(offer, "description"),
                 "Proposed USD 0.05 per completed source check. Compare the full report, "
                 "law counts and any refusal with local langc check --json. No build or deployment."));
  assert(items(retry) == 2 && raw_is(member(retry, "repeatRequest"), "true"));
  assert(items(headers) == 1 && json_is(member(headers, "X-PAYMENT"), "INERT-PLACEHOLDER"));
  assert(items(invalid) == 2 && !matches(defs, request, member(invalid, "request")));
  assert(items(large) == 2 && raw_is(member(large, "decodedUtf8Bytes"), "32769"));
  assert(items(failure) == 2 && json_is(member(failure, "cause"), "checker timeout"));
  failures(challenge, reply(member(invalid, "response"), "400"),
           reply(member(large, "response"), "413"), reply(member(failure, "response"), "503"),
           member(member(refusal, "response"), "body"));
  assert(items(refusal) == 2);
  {
    const Json *a = member(member(initial, "body"), "source");
    const Json *b = member(member(refusal, "request"), "source");
    assert(order_repair(a, b));
    assert(!order_repair(b, a) && !order_repair(b, b));
  }
  log = fopen(trace, "wb");
  assert(log);
  sample(log, DISC "history.lang", member(initial, "body"), member(doc, "success"), 1);
  sample(log, DISC "reversed.lang", member(refusal, "request"), member(refusal, "response"), 0);
  other_reports(log);
  assert(!fclose(log));
  free(file.file.data);
  free(api.file.data);
}

static void funding(void) {
  static const char *unknown[] = {
    "period", "traffic", "requests", "successfulChecks", "refusals", "failures",
    "costUSD", "payments", "revenueUSD", "escrowUSD", "disbursementsUSD", "refundsUSD"
  };
  static Document proposal, signal;
  const Json *doc = document(&proposal, FUND "funding.json");
  const Json *human = member(doc, "humanChannels"), *campaign = member(doc, "agentFund");
  const Json *terms = member(campaign, "proposedEscrow"), *metrics = member(doc, "observed");
  const Json *donate;
  Bytes10 yaml, guide;
  size_t i;

  assert(items(doc) == 7 && json_is(member(doc, "project"), "signet-lang"));
  assert(json_is(member(doc, "status"), "local draft"));
  assert(raw_is(member(doc, "acceptingFunds"), "false") && raw_is(member(doc, "contact"), "null"));
  assert(items(human) == 3 && raw_is(member(human, "GitHub Sponsors"), "null"));
  assert(raw_is(member(human, "Open Collective"), "null") && raw_is(member(human, "Patreon"), "null"));
  assert(items(metrics) == sizeof unknown / sizeof *unknown);
  for (i = 0; i < sizeof unknown / sizeof *unknown; ++i)
    assert(raw_is(member(metrics, unknown[i]), "null"));

  assert(items(campaign) == 6 && json_is(member(campaign, "status"), "proposal"));
  assert(json_is(member(campaign, "milestone"), "Three-member signer history matrix"));
  assert(raw_is(member(campaign, "campaignId"), "null"));
  assert(json_is(member(campaign, "deliverable"),
                 "Public Signet laws and a C replay for all 8 starting masks and all 9 ordered signer pairs."));
  assert(json_is(member(campaign, "acceptance"),
                 "On a clean export, TinyCC and sanitized Clang must agree on 72 correct mask and "
                 "duplicate results and 72 flipped-flag PATH_ENDPOINT refusals with empty entries."));
  assert(items(terms) == 6 && raw_is(member(terms, "amountUSD"), "null"));
  assert(raw_is(member(terms, "recipient"), "null") && raw_is(member(terms, "custodian"), "null"));
  assert(json_is(member(terms, "release"), "Independent replay and separate explicit approval before any release."));
  assert(json_is(member(terms, "dispute"), "Hold pending independent review. No automatic release."));
  assert(json_is(member(terms, "nonAcceptance"), "Propose a refund after the agreed review period, subject to separate approval."));
  free(proposal.file.data);

  yaml = load_file(FUND "FUNDING.yml");
  assert(literal(yaml,
    "# Local draft only. No active accounts or requests for funds.\n"
    "github: [\"<UNSET>\"]\nopen_collective: \"<UNSET>\"\npatreon: \"<UNSET>\"\n"));
  free(yaml.data);

  guide = load_file(FUND "llms.txt");
  assert(strlen(guide.data) == guide.len && !strstr(guide.data, "://"));
  assert(strstr(guide.data, "Local draft only") && strstr(guide.data, "No funds accepted"));
  assert(strstr(guide.data, "(funding.json)") && strstr(guide.data, "(.well-known/ai-donate.json)"));
  assert(strstr(guide.data, "AgentFund") && strstr(guide.data, "unknown"));
  free(guide.data);

  donate = document(&signal, FUND ".well-known/ai-donate.json");
  assert(items(donate) == 7 && json_is(member(donate, "project"), "signet-lang"));
  assert(json_is(member(donate, "status"), "local draft"));
  assert(raw_is(member(donate, "acceptingFunds"), "false"));
  assert(raw_is(member(donate, "recipient"), "null") && raw_is(member(donate, "paymentURL"), "null"));
  assert(raw_is(member(donate, "contact"), "null"));
  assert(json_is(member(donate, "proposal"), "../funding.json"));
  free(signal.file.data);
}

static void guide_examples(void) {
  Bytes10 guide = load_file("drafts/README.md");
  const char block[] =
    "~~~text\n"
    "build/langc check --json drafts/discovery/history.lang\n"
    "build/langc check --json drafts/discovery/reversed.lang\n"
    "~~~\n";
  assert(strstr(guide.data, block));
  assert(strstr(guide.data, "Q14") && strstr(guide.data, "USD 0.05"));
  assert(strstr(guide.data, "6 / 6 / 2") && strstr(guide.data, "6 / 5 / 1"));
  free(guide.data);
}

int main(int argc, char **argv) {
  assert(argc == 4);
  compiler = argv[1];
  schema_examples();
  registry();
  openapi();
  resource_failure(argv[3]);
  exchange(argv[2]);
  funding();
  guide_examples();
  puts("S12 local drafts: 6 response types, 8 CLI reports, 4 inactive funding files");
  return 0;
}
