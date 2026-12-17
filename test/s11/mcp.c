/* This driver speaks to the real executable through anonymous pipes.
   Only the test opens files or launches comparison commands. */
#define _POSIX_C_SOURCE 200809L
#include "wire.h"
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

static FILE *input, *output, *errors, *transcript;
static pid_t child;
static unsigned answers;

static void private_fd(int fd) {
  assert(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0);
}

void start(void) {
  int request[2], reply[2];
  assert(!pipe(request) && !pipe(reply));
  errors = tmpfile();
  assert(errors);
  private_fd(fileno(errors));
  child = fork();
  assert(child >= 0);
  if (!child) {
    if (dup2(request[0], STDIN_FILENO) < 0 || dup2(reply[1], STDOUT_FILENO) < 0 ||
        dup2(fileno(errors), STDERR_FILENO) < 0) _exit(126);
    close(request[0]);
    close(request[1]);
    close(reply[0]);
    close(reply[1]);
    execl(compiler, compiler, "mcp", (char *)NULL);
    _exit(127);
  }
  assert(!close(request[0]) && !close(reply[1]));
  private_fd(request[1]);
  private_fd(reply[0]);
  input = fdopen(request[1], "wb");
  output = fdopen(reply[0], "rb");
  assert(input && output);
}

static void finish(void) {
  assert(!fclose(input));
  input = NULL;
}

void stop(int status) {
  int st;
  if (input) finish();
  assert(getc(output) == EOF && feof(output) && !ferror(output));
  assert(!fclose(output));
  assert(waitpid(child, &st, 0) == child);
  assert(WIFEXITED(st) && WEXITSTATUS(st) == status);
  rewind(errors);
  if (status) {
    char line[128];
    assert(fgets(line, sizeof line, errors));
    assert(!strcmp(line, "langc: MCP: session limit exceeded\n"));
  }
  assert(getc(errors) == EOF && feof(errors) && !ferror(errors));
  assert(!fclose(errors));
}

void send_bytes(const char *s, size_t n) {
  assert(fwrite(s, 1, n, input) == n);
}

void send_line(const char *s) {
  send_bytes(s, strlen(s));
  send_bytes("\n", 1);
}

static void expect(const char *id, const char *key, const char *body) {
  static char expected[2 * 1024 * 1024], line[sizeof expected];
  int n = snprintf(expected, sizeof expected, RPC "\"id\":%s,\"%s\":%s}\n", id, key, body);
  int c;
  size_t i = 0;
  assert(n > 0 && (size_t)n < sizeof expected);
  if (input) assert(!fflush(input));
  while ((c = getc(output)) != EOF) {
    assert(i + 1 < sizeof line);
    line[i++] = (char)c;
    if (c == '\n') break;
  }
  line[i] = 0;
  if (i != (size_t)n || memcmp(line, expected, i)) {
    fprintf(stderr, "reply %u expected %.400s\nreceived %.400s\n", answers + 1, expected, line);
    abort();
  }
  assert(fwrite(line, 1, i, transcript) == i);
  ++answers;
}

void success(const char *id, const char *body) {
  expect(id, "result", body);
}

void error_reply(const char *id, int code) {
  const char *message;
  char error[128];
  switch (code) {
  case -32700: message = "Parse error"; break;
  case -32600: message = "Invalid Request"; break;
  case -32601: message = "Method not found"; break;
  case -32602: message = "Invalid params"; break;
  case -32002: message = "Not initialized"; break;
  default: abort();
  }
  snprintf(error, sizeof error, "{\"code\":%d,\"message\":\"%s\"}", code, message);
  expect(id, "error", error);
}

/* Use a different encoder from the server. Retain raw UTF-8 and escape
   the entire report including its terminal line feed. */
static char *quoted(const char *s, size_t n) {
  char *p = malloc(n * 6 + 3), *q = p;
  size_t i;
  assert(p);
  *q++ = '"';
  for (i = 0; i < n; ++i) {
    unsigned char c = (unsigned char)s[i];
    if (c == '\n') {
      *q++ = '\\';
      *q++ = 'n';
    } else if (c < 32) {
      snprintf(q, 7, "\\u%04x", (unsigned)c);
      q += 6;
    } else {
      if (c == '"' || c == '\\') *q++ = '\\';
      *q++ = (char)c;
    }
  }
  *q++ = '"';
  *q = 0;
  return p;
}

static unsigned compared, failures;

static Response direct(const char *s, size_t n, const char *code) {
  char key[128];
  Response r;
  assert(n <= 32768);
  write_file("build/s11-inline.lang", s, n);
  r = run(code != NULL, "check", "--json", "build/s11-inline.lang");
  assert(!r.err.len && r.out.len && r.out.data[r.out.len - 1] == '\n');
  assert(strstr(r.out.data, "\"schema\":\"signet-check-v1\""));
  if (code) {
    snprintf(key, sizeof key, "\"code\":\"%s\"", code);
    assert(strstr(r.out.data, key) && strstr(r.out.data, "\"ok\":false"));
    ++failures;
  } else assert(strstr(r.out.data, "\"ok\":true"));

  write_file("build/s11-inline.lang", "decoy", 5);
  return r;
}

static void check_result(const char *id, Response r) {
  char *text, *body;
  size_t cap;
  Bytes10 file;
  text = quoted(r.out.data, r.out.len);
  cap = strlen(text) + 128;
  body = malloc(cap);
  assert(body);
  snprintf(body, cap, "{\"content\":[{\"type\":\"text\",\"text\":%s}],\"isError\":%s}",
           text, r.status ? "true" : "false");
  success(id, body);
  file = load_file("build/s11-inline.lang");
  assert(literal(file, "decoy"));
  free(file.data);
  free(body);
  free(text);
  release(r);
  ++compared;
}

void documented_result(const char *id, const char *source, const char *code) {
  check_result(id, direct(source, strlen(source), code));
}

static void compare(const char *s, size_t n, const char *code, const char *encoded) {
  char id[24], *arg;
  Response r = direct(s, n, code);
  snprintf(id, sizeof id, "%u", 1000 + compared);
  arg = quoted(s, n);
  assert(fprintf(input, RPC "\"id\":%s," CALL "{\"so\\u0075rce\":%s}}}\n",
                 id, encoded ? encoded : arg) > 0);
  free(arg);
  check_result(id, r);
}

static void visit(unsigned stage, const char *path, const char *code) {
  Bytes10 b = load_file(path);
  (void)stage;
  compare(b.data, b.len, code, NULL);
  free(b.data);
}

static void boundary(void) {
  static const char binary[] = "def x : Nat := 1\n  \0def tail : Nat := 2\n";
  static const char unicode[] = "-- \"\\/\b\f\n-- \t\r\xc2\xa2\xe2\x82\xac\xf0\x9f\x8e\x89\n";
  char spaces[32768];
  memset(spaces, ' ', sizeof spaces);
  compare("", 0, NULL, NULL);
  compare(spaces, 8192, NULL, NULL);
  compare(spaces, sizeof spaces, NULL, NULL);
  compare(binary, sizeof binary - 1, "LEX_CHAR", NULL);
  compare(unicode, sizeof unicode - 1, NULL,
          "\"-- \\\"\\\\\\/\\b\\f\\n-- \\t\\r\\u00a2\\u20ac\\uD83C\\udf89\\n\"");
  compare(unicode, sizeof unicode - 1, NULL, NULL);
  visit(11, "test/s11/refuse/order.lang", "PATH_ENDPOINT");
  visit(11, "examples/s11/order.lang", NULL);
}

/* A closed peer and a write-only stdin are fatal transport failures.
   Restore the default SIGPIPE disposition before testing the server. */
static void io_failure(int writing) {
  int broken[2], st;
  char line[128];
  pid_t pid;
  FILE *good = tmpfile(), *err = tmpfile();
  assert(good && err && !pipe(broken) && !close(broken[0]));
  private_fd(broken[1]);
  private_fd(fileno(good));
  private_fd(fileno(err));
  if (writing) {
    assert(fputs(RPC "\"id\":1," PING "\n", good) >= 0);
    rewind(good);
  }
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    if (signal(SIGPIPE, SIG_DFL) == SIG_ERR ||
        dup2(writing ? fileno(good) : broken[1], STDIN_FILENO) < 0 ||
        dup2(writing ? broken[1] : fileno(good), STDOUT_FILENO) < 0 ||
        dup2(fileno(err), STDERR_FILENO) < 0) _exit(126);
    execl(compiler, compiler, "mcp", (char *)NULL);
    _exit(127);
  }
  assert(!close(broken[1]));
  assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 2);
  rewind(err);
  assert(fgets(line, sizeof line, err));
  assert(!strcmp(line, writing ? "langc: MCP: output error\n" : "langc: MCP: input error\n"));
  assert(getc(err) == EOF && !ferror(err));
  if (!writing) {
    rewind(good);
    assert(getc(good) == EOF && !ferror(good));
  }
  assert(!fclose(good) && !fclose(err));
}

static void eof_checks(void) {
  const char *last = RPC "\"id\":99," PING;
  start();
  stop(0);
  start();
  send_bytes(last, strlen(last));
  finish();
  success("99", "{}");
  stop(0);
  start();
  send_bytes("{", 1);
  finish();
  error_reply("null", -32700);
  stop(0);
}

static void usage_checks(char *kit) {
  Response r = run(2, "mcp", "extra");
  assert(!r.out.len && strstr(r.err.data, "langc mcp"));
  release(r);
  /* The pinned S10 formatter transcript includes these two usage errors. */
  r = run(2, "fmt");
  assert(!r.out.len && r.err.len == 528 && !strstr(r.err.data, "langc mcp"));
  release(r);
  r = run(2, "fmt", "--check");
  assert(!r.out.len && r.err.len == 515 && !strstr(r.err.data, "langc mcp"));
  release(r);
  r = invoke(2, (char *const[]){kit, "mcp", NULL});
  assert(!r.out.len && strstr(r.err.data, "usage:") && !strstr(r.err.data, "langc mcp"));
  release(r);
}

int main(int argc, char **argv) {
  assert(argc == 5);
  compiler = argv[1];
  transcript = fopen(argv[4], "wb");
  assert(transcript);
  private_fd(fileno(transcript));
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  alarm(3600);
  io_failure(0);
  io_failure(1);
  documented();
  protocol();
  eof_checks();
  usage_checks(argv[3]);
  start();
  ready();
  {
    unsigned before = compared;
    corpus(visit);
    assert(compared - before == 513);
  }
  boundary();
  ping();
  stop(0);
  compiler = argv[2];
  start();
  ready();
  small_protocol();
  {
    char spaces[8192];
    memset(spaces, ' ', sizeof spaces);
    compare(spaces, sizeof spaces, "OOM", NULL);
  }
  compare("def x : Nat := 0", 16, "OOM", NULL);
  ping();
  stop(0);
  assert(!fclose(transcript));
  printf("S11 MCP: %u replies, %u direct checks (%u accepted, %u refused), "
         "stdio, recovery, limits, EOF and kit isolation OK\n",
         answers, compared, compared - failures, failures);
  return 0;
}
