/* Run the actual command with separate seekable streams. No shell, argument
   interpolation or pipe size assumption. All example inputs are public. */
#define _POSIX_C_SOURCE 200809L
#include "cases.h"
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

char *compiler;

static void cases(unsigned stage, int bad,
                  void (*visit)(unsigned, const char *, const char *)) {
  char list[96], file[256], leaf[160], code[64];
  FILE *f;
  unsigned n = 0;
  snprintf(list, sizeof list, "test/s%u/%s", stage, bad ? "refuse/expect.txt" : "accept.txt");
  f = fopen(list, "r");
  assert(f);
  while (fscanf(f, "%159s", leaf) == 1) {
    if (bad) assert(fscanf(f, "%63s", code) == 1);
    snprintf(file, sizeof file, "test/s%u/%s%s", stage, bad ? "refuse/" : "", leaf);
    visit(stage, file, bad ? code : NULL);
    ++n;
  }
  assert(n && feof(f) && !ferror(f));
  assert(!fclose(f));
}

void corpus(void (*visit)(unsigned, const char *, const char *)) {
  static const unsigned stages[] = {2, 4, 5, 6, 7, 9, 10};
  size_t i;
  for (i = 0; i < sizeof stages / sizeof *stages; ++i) {
    cases(stages[i], 0, visit);
    cases(stages[i], 1, visit);
  }
}

static Bytes10 contents(FILE *f) {
  Bytes10 b;
  long n;
  assert(!fseek(f, 0, SEEK_END));
  n = ftell(f);
  assert(n >= 0 && n <= 16 * 1024 * 1024);
  rewind(f);
  b.len = (size_t)n;
  b.data = malloc(b.len + 1);
  assert(b.data && fread(b.data, 1, b.len, f) == b.len && !ferror(f));
  b.data[b.len] = 0;
  assert(!fclose(f));
  return b;
}

Bytes10 load_file(const char *name) {
  FILE *f = fopen(name, "rb");
  if (!f) perror(name);
  assert(f);
  return contents(f);
}

void write_file(const char *name, const void *data, size_t len) {
  FILE *f = fopen(name, "wb");
  assert(f && fwrite(data, 1, len, f) == len && !ferror(f));
  assert(!fclose(f));
}

int equal_bytes(Bytes10 a, Bytes10 b) {
  return a.len == b.len && !memcmp(a.data, b.data, a.len);
}

int literal(Bytes10 b, const char *s) {
  return b.len == strlen(s) && !memcmp(b.data, s, b.len);
}

Response invoke(int status, char *const args[]) {
  FILE *out = tmpfile(), *err = tmpfile();
  pid_t child, result;
  int st;
  Response r;
  assert(out && err && args[0]);
  child = fork();
  assert(child >= 0);
  if (!child) {
    if (dup2(fileno(out), STDOUT_FILENO) == -1 || dup2(fileno(err), STDERR_FILENO) == -1)
      _exit(126);
    execv(args[0], args);
    _exit(127);
  }
  do result = waitpid(child, &st, 0); while (result < 0 && errno == EINTR);
  assert(result == child);
  r.out = contents(out);
  r.err = contents(err);
  r.status = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
  if (r.status != status || (!status && r.err.len)) {
    unsigned i;
    for (i = 0; args[i]; ++i) fprintf(stderr, "%s ", args[i]);
    fprintf(stderr, "expected exit %d, got %d\n%.600s\n%.600s\n",
            status, r.status, r.out.data, r.err.data);
    abort();
  }
  return r;
}

void release(Response r) {
  free(r.out.data);
  free(r.err.data);
}

void refused(Response r, const char *code) {
  char prefix[100];
  snprintf(prefix, sizeof prefix, "langc: %s: ", code);
  if (!r.status || r.out.len || strncmp(r.err.data, prefix, strlen(prefix))) {
    fprintf(stderr, "expected %swith empty stdout, got %.600s\n", prefix, r.err.data);
    abort();
  }
  release(r);
}
