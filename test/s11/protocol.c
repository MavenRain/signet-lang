/* Wire contracts are independent of the server's parser and constants. */
#include "wire.h"

static const char initialized[] =
  "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},"
  "\"serverInfo\":{\"name\":\"signet\",\"version\":\"1\"}}";

#define TOOLS(bound) \
  "{\"tools\":[{\"name\":\"check\"," \
  "\"description\":\"Check inline Signet source (" bound " UTF-8 bytes maximum). " \
  "Returns signet-check-v1 text. Does not build or deploy.\"," \
  "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"source\":{\"type\":\"string\"," \
  "\"maxLength\":" bound "}},\"required\":[\"source\"],\"additionalProperties\":false}," \
  "\"annotations\":{\"readOnlyHint\":true,\"openWorldHint\":false}}]}"

static const char tools[] = TOOLS("32768");

static void request_line(FILE *doc) {
  char line[640];
  size_t n;
  assert(fgets(line, sizeof line, doc));
  n = strlen(line);
  assert(n && line[n - 1] == '\n');
  send_bytes(line, n);
}

void documented(void) {
  FILE *doc;
  char line[640];
  int found = 0;
  start();
  doc = fopen("docs/MCP.md", "rb");
  assert(doc);
  while (fgets(line, sizeof line, doc)) {
    if (!strcmp(line, "~~~jsonl\n")) {
      found = 1;
      break;
    }
  }
  assert(found);
  request_line(doc);
  success("1", initialized);
  request_line(doc);
  request_line(doc);
  success("2", tools);
  request_line(doc);
  documented_result("\"yes\"", "def two : Nat := 2\n\ndef twoLaw : Path Nat two 2 := refl\n", NULL);
  request_line(doc);
  documented_result("\"no\"", "def two : Nat := 2\n\ndef twoLaw : Path Nat two 3 := refl\n", "PATH_ENDPOINT");
  assert(fgets(line, sizeof line, doc) && !strcmp(line, "~~~\n"));
  assert(!fclose(doc));
  stop(0);
}

void ready(void) {
  send_line(RPC "\"id\":1," INIT);
  success("1", initialized);
  send_line(READY);
}

void ping(void) {
  static unsigned id = 10000;
  char line[96], number[24];
  snprintf(number, sizeof number, "%u", id++);
  snprintf(line, sizeof line, RPC "\"id\":%s," PING, number);
  send_line(line);
  success(number, "{}");
}

static void lifecycle(void) {
  send_line(READY);
  send_line(RPC INIT);
  send_line(RPC "\"id\":-1," LIST);
  error_reply("-1", -32002);
  ping();
  send_line(RPC "\"id\":0,\"method\":\"initialize\",\"params\":{}}");
  error_reply("0", -32602);
  send_line(RPC "\"id\":1,\"method\":\"initialize\",\"params\":{"
            "\"clientInfo\":{\"name\":\"n\"},\"capabilities\":{},\"protocolVersion\":\"v\"}}");
  error_reply("1", -32602);
  send_line(RPC "\"id\":2,\"method\":\"initialize\",\"params\":{"
            "\"clientInfo\":{\"name\":\"n\",\"version\":\"v\"},"
            "\"capabilities\":[],\"protocolVersion\":\"x\"}}");
  error_reply("2", -32602);
  /* Negotiate the only supported edition. Valid unrecognized metadata is inert. */
  send_line(RPC "\"id\":3,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"unknown\","
            "\"capabilities\":{\"sampling\":{}},\"clientInfo\":{\"name\":\"n\",\"version\":\"1\"},"
            "\"_meta\":{\"n\":[true,false,null,0.12e+1,-2E-2,{}]}}}\r");
  success("3", initialized);
  send_line(RPC "\"id\":4,\"method\":\"notifications/initialized\"}");
  error_reply("4", -32600);
  send_line(RPC "\"method\":\"notifications/initialized\",\"params\":[]}");
  send_line(RPC "\"id\":5," CALL "{\"source\":\"\"}}}");
  error_reply("5", -32002);
  send_line(RPC "\"method\":\"notifications/initialized\",\"params\":{\"_meta\":{}}}");
  send_line(READY);
  send_line(RPC "\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":5}}");
  send_line(RPC "\"method\":\"unrecognized\"}");
  send_line(RPC CALL "{\"source\":\"bad\"}}}");
  send_line(RPC LIST);
  send_line(RPC "\"id\":6," LIST);
  success("6", tools);
  send_line(RPC "\"id\":7," INIT);
  error_reply("7", -32600);
  send_line(RPC "\"id\":8,\"method\":\"tools/list\",\"params\":{\"_meta\":{}}}");
  success("8", tools);
  send_line(RPC "\"id\":9,\"method\":\"tools/list\",\"params\":{\"cursor\":\"next\"}}");
  error_reply("9", -32602);
  send_line(RPC "\"id\":10,\"method\":\"resources/read\"}");
  error_reply("10", -32601);
}

static void envelopes(void) {
  static const char id[] = "\"\\\"x\\\\\\n\\u0000\\uD83C\\udf89/\xc2\xa2\xe2\x82\xac\xf0\x9f\x8e\x89\"";
  static const char *const invalid[] = {
    "[]", "[" RPC PING "]", "false", "null", "{}",
    "{\"id\":1,\"method\":\"ping\"}",
    "{\"jsonrpc\":\"2.0\\u0000\",\"method\":\"ping\"}",
    RPC "\"method\":{}}", RPC "\"id\":null," PING,
    RPC "\"id\":[]," PING, RPC "\"id\":{}," PING,
    RPC "\"id\":true," PING, RPC "\"id\":1e1," PING, RPC "\"id\":0.0," PING,
    RPC "\"id\":5,\"result\":{}," PING
  };
  char line[1024];
  size_t i;
  for (i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
    send_line(invalid[i]);
    error_reply("null", -32600);
  }
  snprintf(line, sizeof line, " {\"m\\u0065thod\":\"pi\\u006eg\", \"id\":%s,"
           "\"jsonrpc\":\"2.0\"} \t", id);
  send_line(line);
  success(id, "{}");
  send_line(RPC "\"id\":\"\"," PING);
  success("\"\"", "{}");
  send_line(RPC "\"id\":-9007199254740991," PING);
  success("-9007199254740991", "{}");
  send_line(RPC "\"id\":11,\"method\":\"ping\\u0000check\"}");
  error_reply("11", -32601);
  send_line(RPC "\"id\":12,\"method\":\"ping\",\"params\":null}");
  error_reply("12", -32602);
  /* No replies to messages carrying results or errors. */
  send_line(RPC "\"id\":13,\"result\":{}}");
  send_line(RPC "\"id\":14,\"error\":{\"code\":-32600,\"message\":\"x\"}}");
  ping();
}

static void malformed(void) {
  static const char *const bad[] = {
    "", " ", "{", "{]", "[}", "\"", "0 0", "null.", "+1", "001", "-", "0e+",
    "1.", "1.e1", "[true,]", "[1 2]", "{\"x\"}", "{\"x\":0,}", "{\"x\":null \"y\":1}",
    "\"\\x00\"", "\"\\uD900\"", "\"\\udfff\"", "\"\\udbff\\u0041\"", "\"\\u000X\"",
    "\"\x01\"", "\"\x80\"", "\"\xc0\xaf\"", "\"\xe0\x80\x80\"", "\"\xed\xa0\x80\"",
    "\"\xf0\x80\x80\x80\"", "\"\xf4\x90\x80\x80\"", "\"\xf5\x80\x80\x80\"",
    "\"\xe2\x82\"", "\"\xf0\x90\x80\"", "\"\xe2\x01\x80\"", "\"\xc2\"",
    RPC "\"id\":0,\"\\u0069d\":1," PING,
    RPC "\"id\":15,\"method\":\"ping\",\"params\":{\"_meta\":{\"x\":0,\"x\":0}}}",
    RPC "\"id\":16," CALL "{\"source\":\"\",\"s\\u006furce\":\"bad\"}}}",
    RPC "\"id\":17," PING "0"
  };
  static const char nul[] = RPC "\"id\":18," PING "\0ignored\n";
  size_t i;
  for (i = 0; i < sizeof bad / sizeof *bad; ++i) {
    send_line(bad[i]);
    error_reply("null", -32700);
  }
  send_bytes(nul, sizeof nul - 1);
  error_reply("null", -32700);
  ping();
}

static void scope(void) {
  static const char *const params[] = {
    "null", "[]", "{}", "true", "{\"name\":\"check\"}",
    "{\"name\":\"check\",\"arguments\":[]}", "{\"name\":\"check\",\"arguments\":{}}",
    "{\"name\":\"check\",\"arguments\":{\"source\":false}}",
    "{\"name\":\"check\",\"arguments\":{\"source\":\"\",\"_meta\":{}}}",
    "{\"name\":\"check\",\"arguments\":{\"source\":\"\",\"path\":\"a.lang\"}}",
    "{\"name\":\"check\",\"arguments\":{\"path\":\"a.lang\"}}",
    "{\"name\":\"check\",\"arguments\":{\"source\\u0000\":\"\"}}",
    "{\"name\":\"check\\u0000\",\"arguments\":{\"source\":\"\"}}",
    "{\"name\":\"check\",\"command\":\"build\",\"arguments\":{\"source\":\"\"}}",
    "{\"name\":\"check\",\"_meta\":[],\"arguments\":{\"source\":\"\"}}",
    "{\"name\":\"build\",\"arguments\":{\"source\":\"\"}}",
    "{\"name\":\"eval\",\"arguments\":{\"source\":\"\"}}",
    "{\"name\":\"verify\",\"arguments\":{\"source\":\"\"}}"
  };
  size_t i;
  char id[16], line[640];
  for (i = 0; i < sizeof params / sizeof *params; ++i) {
    snprintf(id, sizeof id, "%u", (unsigned)(50 + i));
    snprintf(line, sizeof line, RPC "\"id\":%s,\"method\":\"tools/call\",\"params\":%s}", id, params[i]);
    send_line(line);
    error_reply(id, -32602);
  }
  ping();
}

static void limits(size_t bound) {
  char line[65540], id[260], *p;
  size_t i;
  memset(id, 'x', sizeof id);
  id[0] = id[255] = '"';
  id[256] = 0;
  snprintf(line, sizeof line, RPC "\"id\":%s," PING, id);
  send_line(line);
  success(id, "{}");
  id[255] = 'x';
  id[256] = '"';
  id[257] = 0;
  snprintf(line, sizeof line, RPC "\"id\":%s," PING, id);
  send_line(line);
  error_reply("null", -32600);

  p = line + snprintf(line, sizeof line, RPC "\"id\":70," CALL "{\"source\":\"");
  memset(p, ' ', bound + 1);
  strcpy(p + bound + 1, "\"}}}");
  send_line(line);
  error_reply("70", -32602);

  /* At the limits, all metadata must still be consumed. The second
     envelope contains 13 values including keys before the array items. */
  p = line + snprintf(line, sizeof line,
      RPC "\"id\":73,\"method\":\"ping\",\"params\":{\"_meta\":{");
  for (i = 0; i < 128; ++i) {
    size_t space = sizeof line - (size_t)(p - line);
    int n = snprintf(p, space, "\"k%u\":", (unsigned)i);
    assert(n > 0 && (size_t)n < space);
    p += n;
    if (i != 127) {
      *p++ = '0';
      *p++ = ',';
    }
  }
  for (i = 0; i < 29; ++i) *p++ = '[';
  for (i = 0; i < 29; ++i) *p++ = ']';
  strcpy(p, "}}}");
  send_line(line);
  success("73", "{}");
  p = line + snprintf(line, sizeof line,
      RPC "\"id\":74,\"method\":\"ping\",\"params\":{\"_meta\":{\"x\":[");
  for (i = 0; i < 1011; ++i) {
    if (i) *p++ = ',';
    *p++ = '0';
  }
  strcpy(p, "]}}}");
  send_line(line);
  success("74", "{}");

  /* Over-deep and over-wide syntactically valid JSON. */
  p = line;
  for (i = 0; i < 33; ++i) *p++ = '[';
  for (i = 0; i < 33; ++i) *p++ = ']';
  *p = 0;
  send_line(line);
  error_reply("null", -32700);
  p = line;
  *p++ = '[';
  for (i = 0; i < 1024; ++i) {
    if (i) *p++ = ',';
    *p++ = '0';
  }
  strcpy(p, "]");
  send_line(line);
  error_reply("null", -32700);
  p = line;
  *p++ = '{';
  for (i = 0; i < 129; ++i) {
    size_t space = sizeof line - (size_t)(p - line);
    int n = snprintf(p, space, "%s\"k%u\":0", i ? "," : "", (unsigned)i);
    assert(n > 0 && (size_t)n < space);
    p += n;
  }
  strcpy(p, "}");
  send_line(line);
  error_reply("null", -32700);

  p = line + snprintf(line, sizeof line, RPC "\"id\":71," PING);
  memset(p, ' ', sizeof line - (size_t)(p - line));
  send_bytes(line, 65536);
  send_line("");
  success("71", "{}");
  send_bytes(line, 65537);
  send_line("");
  error_reply("null", -32600);
  send_bytes(line, sizeof line);
  send_line(RPC "\"id\":72," PING);
  error_reply("null", -32600);
  ping();
}

static void session_limits(void) {
  static char bytes[65536];
  size_t i;
  start();
  for (i = 0; i < 4095; ++i) send_line(RPC "\"method\":\"unknown\"}");
  ping();
  send_line("0");
  stop(2);
  start();
  memset(bytes, 'x', sizeof bytes);
  for (i = 0; i < 256; ++i) send_bytes(bytes, sizeof bytes);
  send_bytes("x", 1);
  stop(2);
}

void protocol(void) {
  start();
  lifecycle();
  envelopes();
  malformed();
  scope();
  limits(32768);
  stop(0);
  session_limits();
}

void small_protocol(void) {
  send_line(RPC "\"id\":6," LIST);
  success("6", TOOLS("8192"));
  limits(8192);
}
