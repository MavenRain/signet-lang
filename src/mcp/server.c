/* One read-only local checker, stdio only. See docs/MCP.md. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/server.h"
#include "mcp/json.h"
#include "front/front.h"
#include "front/json.h"
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#ifdef SIGNET_MCP_SMALL
#define SOURCE_LIMIT 8192
#else
#define SOURCE_LIMIT 32768
#endif
#define STRINGIFY(x) #x
#define AS_TEXT(x) STRINGIFY(x)
#define SESSION_BYTES (16u * 1024 * 1024)
#define SESSION_FRAMES 4096

typedef enum { NEW, NEGOTIATED, READY } Phase;
typedef struct {
  FILE *out;
  Phase phase;
  size_t arena_limit;
  char line[MCP_LINE];
  JsonReader reader;
  char report[512 * 1024 + 1];
} Server;

static const char initialized[] =
  "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},"
  "\"serverInfo\":{\"name\":\"signet\",\"version\":\"1\"}}";

static const char tools[] =
  "{\"tools\":[{\"name\":\"check\","
  "\"description\":\"Check inline Signet source (" AS_TEXT(SOURCE_LIMIT) " UTF-8 bytes maximum). "
  "Returns signet-check-v1 text. Does not build or deploy.\","
  "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"source\":{\"type\":\"string\","
  "\"maxLength\":" AS_TEXT(SOURCE_LIMIT) "}},\"required\":[\"source\"],\"additionalProperties\":false},"
  "\"annotations\":{\"readOnlyHint\":true,\"openWorldHint\":false}}]}";

static void reply(FILE *out, const Json *id) {
  fputs("{\"jsonrpc\":\"2.0\",\"id\":", out);
  if (id) fwrite(id->raw, 1, id->size, out);
  else fputs("null", out);
}

static void problem(FILE *out, const Json *id, int code, const char *message) {
  reply(out, id);
  fprintf(out, ",\"error\":{\"code\":%d,\"message\":\"%s\"}}\n", code, message);
}

static void result(FILE *out, const Json *id, const char *body) {
  reply(out, id);
  fprintf(out, ",\"result\":%s}\n", body);
}

static void invalid(FILE *out, const Json *id) {
  problem(out, id, -32600, "Invalid Request");
}

static void params_error(FILE *out, const Json *id) {
  problem(out, id, -32602, "Invalid params");
}

/* Use the CLI source reservation and code path, including the cost of
   admission. This is a diagnostic label only. There is no path argument. */
static int check_source(Server *s, const Json *source, size_t *size) {
  const char *label = "build/s11-inline.lang";
  Diag d;
  Arena arena;
  CheckProgress progress = {0};
  DeclList decls = {0};
  Machine m = {0};
  char *text;
  int ok, written;
  long n;
  FILE *report = fmemopen(s->report, sizeof s->report, "w");
  if (!report) return -1;
  diag_init(&d);
  d.progress = &progress;
  arena_init(&arena, s->arena_limit);
  text = arena_alloc(&arena, SOURCE_MAX_BYTES + 1);
  if (text) {
    memcpy(text, source->text, source->len);
    text[source->len] = 0;
    ok = front_load(&arena, label, text, source->len, &decls, &d) &&
         check_program(&arena, &decls, &m, &d);
  } else ok = diag_fail(&d, "OOM", NULL, "no memory for %s", label);
  written = write_check_json(report, &d, &decls, &m, ok);
  free(progress.long_message);
  arena_release(&arena);
  n = ftell(report);
  if (fclose(report) || !written || n <= 0 || (size_t)n >= sizeof s->report ||
      s->report[n - 1] != '\n') return -1;
  *size = (size_t)n;
  return ok;
}

static void check_tool(Server *s, const Json *id, const Json *source) {
  FILE *out = s->out;
  size_t i, n = 0;
  int ok = check_source(s, source, &n);
  if (ok < 0) {
    problem(out, id, -32603, "Internal error");
    return;
  }
  reply(out, id);
  fputs(",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"", out);
  for (i = 0; i < n; ++i) {
    unsigned char c = (unsigned char)s->report[i];
    if (c == '\n') fputs("\\n", out);
    else if (c < 32) fprintf(out, "\\u%04x", (unsigned)c);
    else {
      if (c == '"' || c == '\\') fputc('\\', out);
      fputc(c, out);
    }
  }
  fprintf(out, "\"}],\"isError\":%s}}\n", ok ? "false" : "true");
}

static int kind(const Json *v, JsonKind k) {
  return v && v->kind == k;
}

/* Objects contain exactly the required fields plus optional _meta. */
static int fields(const Json *params, size_t required) {
  const Json *k, *meta;
  size_t n = 0;
  if (!params) return required == 0;
  if (!kind(params, JSON_OBJECT)) return 0;
  meta = json_member(params, "_meta");
  if (meta && !kind(meta, JSON_OBJECT)) return 0;
  for (k = params + 1; k != params->next; k = k[1].next) ++n;
  return n == required + (meta != NULL);
}

static int client(const Json *params) {
  const Json *info = json_member(params, "clientInfo");
  return fields(params, 3) && kind(json_member(params, "protocolVersion"), JSON_STRING) &&
         kind(json_member(params, "capabilities"), JSON_OBJECT) &&
         kind(json_member(info, "name"), JSON_STRING) &&
         kind(json_member(info, "version"), JSON_STRING);
}

static void call(Server *s, const Json *id, const Json *params) {
  const Json *args = json_member(params, "arguments");
  const Json *source = json_member(args, "source");
  if (!fields(params, 2) || !json_is(json_member(params, "name"), "check") ||
      !kind(source, JSON_STRING) || source->len > SOURCE_LIMIT ||
      !fields(args, 1) || json_member(args, "_meta")) {
    params_error(s->out, id);
    return;
  }
  check_tool(s, id, source);
}

static void dispatch(Server *s, const Json *root) {
  FILE *out = s->out;
  const Json *id = json_member(root, "id"), *method = json_member(root, "method");
  const Json *params = json_member(root, "params");
  if (!root) {
    problem(out, NULL, -32700, "Parse error");
    return;
  }
  if (!json_is(json_member(root, "jsonrpc"), "2.0") ||
      (id && ((!kind(id, JSON_STRING) && !kind(id, JSON_INTEGER)) || id->size > 256))) {
    invalid(out, NULL);
    return;
  }
  if (json_member(root, "result") || json_member(root, "error")) {
    /* No server-initiated requests. Never reply to a response. */
    if (method) invalid(out, NULL);
    return;
  }
  if (!kind(method, JSON_STRING)) {
    invalid(out, NULL);
    return;
  }
  if (!id) {
    if (s->phase == NEGOTIATED && json_is(method, "notifications/initialized") && fields(params, 0))
      s->phase = READY;
    return;
  }
  if (json_is(method, "initialize")) {
    if (s->phase != NEW) invalid(out, id);
    else if (!client(params)) params_error(out, id);
    else {
      result(out, id, initialized);
      s->phase = NEGOTIATED;
    }
  } else if (json_is(method, "ping")) {
    if (!fields(params, 0)) params_error(out, id);
    else result(out, id, "{}");
  } else if (json_is(method, "notifications/initialized")) {
    invalid(out, id);
  } else if (s->phase != READY) {
    problem(out, id, -32002, "Not initialized");
  } else if (json_is(method, "tools/list")) {
    if (!fields(params, 0)) params_error(out, id);
    else result(out, id, tools);
  } else if (json_is(method, "tools/call")) {
    call(s, id, params);
  } else problem(out, id, -32601, "Method not found");
}

static const char *serve(Server *s, FILE *in) {
  unsigned total = 0, frames = 0;
  for (;;) {
    size_t len = 0;
    int c, over = 0;
    while ((c = getc(in)) != EOF) {
      if (++total > SESSION_BYTES || frames == SESSION_FRAMES) return "session limit exceeded";
      if (c == '\n') break;
      if (len == sizeof s->line) over = 1;
      else s->line[len++] = (char)c;
    }
    if (ferror(in)) return "input error";
    if (c == EOF && !len) return NULL;
    ++frames;
    if (over) invalid(s->out, NULL);
    else dispatch(s, json_parse(&s->reader, s->line, len));
    if (ferror(s->out) || fflush(s->out)) return "output error";
    if (c == EOF) return NULL;
  }
}

int mcp_run(FILE *in, FILE *out, FILE *err, size_t arena_limit) {
  const char *failure = "cannot initialize";
  Server *s = calloc(1, sizeof *s);
  if (s && signal(SIGPIPE, SIG_IGN) != SIG_ERR) {
    s->arena_limit = arena_limit;
    s->out = out;
    s->phase = NEW;
    failure = serve(s, in);
  }
  free(s);
  if (failure) fprintf(err, "langc: MCP: %s\n", failure);
  return failure ? 2 : 0;
}
