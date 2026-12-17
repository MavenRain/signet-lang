#include "cases.h"
#include "front/front.h"

static const char *input;
static FILE *transcript;
static unsigned accepted, rejected, roundtrips;

static void record(Bytes10 b) {
  fprintf(transcript, "%zu\n", b.len);
  assert(fwrite(b.data, 1, b.len, transcript) == b.len);
}

static void unchanged(const char *file, Bytes10 before) {
  Bytes10 after = load_file(file);
  assert(equal_bytes(before, after));
  free(after.data);
}

static void verify(const char *file, int canonical) {
  Response r = run(canonical ? 0 : 1, "fmt", "--check", (char *)file);
  if (canonical) {
    assert(!r.out.len && !r.err.len);
    release(r);
  } else {
    record(r.err);
    refused(r, "FMT_DIFF");
  }
}

/* The expected text, a file comparison and a second print are
   independent of the formatter's implementation of --check. */
static void twice(const char *file, const char *gold, const char *code, int check) {
  Bytes10 before = load_file(file);
  Response first = run(0, "fmt", (char *)file), second, r;
  assert(!memchr(first.out.data, 0, first.out.len) && first.out.len <= SOURCE_MAX_BYTES);
  if (gold && !literal(first.out, gold)) {
    fprintf(stderr, "expected [%s], got [%.600s]\n", gold, first.out.data);
    abort();
  }
  record(first.out);
  verify(file, equal_bytes(before, first.out));
  unchanged(file, before);
  free(before.data);
  write_file(input, first.out.data, first.out.len);
  verify(input, 1);
  second = run(0, "fmt", (char *)input);
  assert(equal_bytes(first.out, second.out));
  unchanged(input, first.out);
  if (check) {
    r = run(code ? 1 : 0, "check", (char *)input);
    if (code) refused(r, code);
    else {
      assert(literal(r.out, "ok\n"));
      release(r);
    }
  }
  release(second);
  release(first);
  ++roundtrips;
}

static void invalid(const char *file, int status, const char *code) {
  Response print = run(status, "fmt", (char *)file);
  Response check = run(status, "fmt", "--check", (char *)file);
  assert(equal_bytes(print.err, check.err));
  record(print.err);
  refused(print, code);
  refused(check, code);
}

static void visit(unsigned stage, const char *file, const char *code) {
  if (stage < 10) {
    if (code) ++rejected;
    else ++accepted;
  }
  if (code && (!strncmp(code, "PARSE_", 6) || !strncmp(code, "LEX_", 4)))
    invalid(file, 1, code);
  else
    twice(file, NULL, code, 1);
}

static void sample(const char *raw, const char *gold) {
  write_file(input, raw, strlen(raw));
  twice(input, gold, NULL, 0);
}

static void shapes(void) {
  sample("", "");
  sample("-- comment only\r\n\t  ", "");
  sample(" -- top\r\ndef  x':Nat:= -- number\n(00042) -- end", "def x' : Nat := 42\n");
  sample("def x':Nat:=00042", "def x' : Nat := 42\n");
  sample("def keep:(x:Nat)->(y:Nat)->Nat:=fun (a:Nat)=>fun (b:Nat)=>a",
         "def keep : (x y : Nat) -> Nat := fun (a b : Nat) => a\n");
  sample("def g : (A -> B)->C := (fun x => (x a)) (f (g x))",
         "def g : (A -> B) -> C := (fun x => x a) (f (g x))\n");
  sample("def f:Sigma(x:A)Sigma(y:A)B:=fun x=>fun (y:B)z=>y",
         "def f : (x y : A) * B := fun x (y : B) z => y\n");
  sample("def f : F Sigma(x:A)(B x) (A->B) := Sigma(x:A)B y",
         "def f : F ((x : A) * B x) (A -> B) := ((x : A) * B) y\n");
  sample("def a:Sigma(x:A)B->C:=fun _=>0",
         "def a : ((x : A) * B) -> C := fun _ => 0\n");
  sample("def f : (x : F (g a)) -> (y : F (g a)) -> B := f x (g a)",
         "def f : (x y : F (g a)) -> B := f x (g a)\n");
  sample("family E (A:Type 00)(B:Type 0):=nil|cons(h t:A)\n"
         "axiom fake:Type 1\ndef rec loop:Nat:=loop",
         "family E (A B : Type 0) := nil | cons (h t : A)\n\n"
         "axiom fake : Type 1\n\ndef rec loop : Nat := loop\n");
  sample("def infer:=fun (x:Nat)=>x", "def infer := fun (x : Nat) => x\n");
  sample("def high:Nat:=18446744073709551615",
         "def high : Nat := 18446744073709551615\n");
  /* Keep each endpoint together if it fits on a continuation line. */
  sample("def example:Path (Prod (Index 8) (Index 8)) (pair (ix 8 6) (ix 8 7))"
         "(pair (ix 8 6) (ix 8 7)):=refl",
         "def example : Path (Prod (Index 8) (Index 8)) (pair (ix 8 6) (ix 8 7))\n"
         "  (pair (ix 8 6) (ix 8 7)) := refl\n");
  twice("domain/domain.lang", NULL, NULL, 0);
}

static void boundaries(void) {
  const size_t n = SOURCE_MAX_BYTES;
  char *buf = malloc(n + 1);
  unsigned i;
  Response r;
  assert(buf);
  memset(buf, 'x', n + 1);
  memcpy(buf, "def ", 4);
  memcpy(buf + n - 7, ":Nat:=1", 7);
  write_file(input, buf, n);
  twice(input, NULL, NULL, 1);
  write_file(input, buf, n + 1);
  invalid(input, 2, "IO_SIZE");
  write_file(input, "def x : Nat := 1\0", 17);
  invalid(input, 1, "LEX_CHAR");
  write_file(input, "\xff\xfe", 2);
  invalid(input, 1, "LEX_CHAR");
  memset(buf, '(', 2048);
  memcpy(buf, "def x:Nat:=", 11);
  write_file(input, buf, 2048);
  invalid(input, 1, "PARSE_DEPTH");
  /* A flat spine and a shared binder group can each dwarf the
     recursive syntax depth limit. They still need a canonical form. */
  for (i = 0; i < 50000; ++i) memcpy(buf + 2*i, " x", 2);
  memcpy(buf, "def f:Nat:=a", 12);
  write_file(input, buf, 100000);
  twice(input, NULL, NULL, 0);
  memcpy(buf, "def f:(x x x", 12);
  memcpy(buf + 100000, ":Nat)->A:=a", 11);
  write_file(input, buf, 100011);
  twice(input, NULL, NULL, 0);
  /* Rewriting the atomic Sigma spelling must respect parser depth.
     Each nested shared annotation below would double a naive traversal. */
  {
    size_t at = (size_t)snprintf(buf, n, "def nested:F ");
    for (i = 0; i < 998; ++i)
      at += (size_t)snprintf(buf+at, n-at, "Sigma(x:%c)", i%2 ? 'A' : 'B');
    at += (size_t)snprintf(buf+at, n-at, "C:=g");
    write_file(input, buf, at);
    twice(input, NULL, NULL, 0);
    at = (size_t)snprintf(buf, n, "def shared:");
    for (i = 0; i < 120; ++i) at += (size_t)snprintf(buf+at, n-at, "(x y:");
    at += (size_t)snprintf(buf+at, n-at, "Nat");
    for (i = 0; i < 120; ++i) at += (size_t)snprintf(buf+at, n-at, ")->A");
    at += (size_t)snprintf(buf+at, n-at, ":=g");
    write_file(input, buf, at);
    twice(input, NULL, NULL, 0);
  }
  free(buf);
  invalid("build/s10-absent.lang", 2, "IO");
  r = run(2, "fmt");
  assert(!r.out.len && r.err.len);
  record(r.err);
  release(r);
  r = run(2, "fmt", "--check");
  assert(!r.out.len && r.err.len);
  record(r.err);
  release(r);
  r = run(2, "fmt", (char *)input, "extra");
  assert(!r.out.len && r.err.len);
  record(r.err);
  release(r);
}

int main(int argc, char **argv) {
  assert(argc == 4);
  compiler = argv[1];
  input = argv[2];
  transcript = fopen(argv[3], "wb");
  assert(transcript);
  shapes();
  boundaries();
  corpus(visit);
  assert(accepted == 94 && rejected == 415);
  assert(roundtrips == 529);
  assert(!ferror(transcript) && !fclose(transcript));
  printf("S10 fmt: %u accepted, %u refused, %u round trips and boundary checks\n",
         accepted, rejected, roundtrips);
  return 0;
}
