/* Strict offline decoder for the exact v1 wire format. No compiler
   internals, shell commands or JSON library shared with the producer. */
#include "cases.h"
#include "front/front.h"

static const char *cursor;
static FILE *transcript;
static const char *input = "build/s10-check.lang";
static unsigned accepted, rejected, outputs;

typedef struct {
  unsigned parsed, typed, laws, defs, entries, line, col;
  Bytes10 def, message, hint;
} Report;

static int take(const char *s) {
  size_t n = strlen(s);
  if (strncmp(cursor, s, n)) return 0;
  cursor += n;
  return 1;
}

static void need(const char *s) {
  if (!take(s)) {
    fprintf(stderr, "expected %s at %.160s\n", s, cursor);
    abort();
  }
}

static uint64_t number(void) {
  uint64_t n = 0;
  if (take("0")) return 0;
  assert(*cursor >= '1' && *cursor <= '9');
  while (*cursor >= '0' && *cursor <= '9') {
    unsigned digit = *cursor++ - '0';
    assert(n <= (UINT64_MAX - digit) / 10);
    n = n*10 + digit;
  }
  return n;
}

static unsigned count_field(void) {
  uint64_t n = number();
  assert(n <= UINT32_MAX);
  return (unsigned)n;
}

/* All wire bytes are ASCII. A string view retains any JSON escapes. */
static Bytes10 string_field(void) {
  const char *start;
  need("\"");
  start = cursor;
  while (*cursor != '"') {
    assert((unsigned char)*cursor >= 32 && (unsigned char)*cursor < 127);
    if (take("\\")) {
      if (take("u")) {
        unsigned i;
        for (i = 0; i < 4; ++i) {
          assert(*cursor && strchr("0123456789abcdef", *cursor));
          ++cursor;
        }
      } else {
        assert(*cursor == '"' || *cursor == '\\');
        ++cursor;
      }
    } else ++cursor;
  }
  ++cursor;
  return (Bytes10){(char *)start, (size_t)(cursor - start - 1)};
}

static void entry(void) {
  need("{\"name\":");
  assert(string_field().len);
  need(",\"kind\":");
  if (take("\"scalar\"")) {
    uint64_t low;
    need(",\"target\":null,\"safety\":{\"params\":");
    assert(count_field() <= 16);
    need(",\"result\":");
    assert(take("\"Nat\"") || take("\"Flag\""));
    need(",\"low\":\"");
    low = number();
    need("\",\"high\":\"");
    assert(number() >= low);
    need("\",\"steps\":");
    assert(count_field());
    need(",\"code_bytes\":");
    assert(count_field());
    need(",\"stack_words\":");
    count_field();
  } else if (take("\"state\"")) {
    need(",\"target\":null,\"safety\":{\"envelope_bytes\":140");
  } else {
    need("\"manifest\",\"target\":");
    assert(take("\"T1\"") || take("\"T2\""));
    need(",\"safety\":{\"input_cap\":");
    assert(count_field());
    need(",\"output_cap\":");
    assert(count_field());
    need(",\"memory_cap\":");
    assert(count_field());
    need(",\"step_cap\":");
    assert(count_field());
    need(",\"perm_cap\":");
    assert(count_field());
  }
  need("}}");
}

static Report decode(Response r, const char *code) {
  Report a = {0};
  cursor = r.out.data;
  assert(!r.err.len && r.out.len && r.out.len == strlen(cursor));
  need("{\"schema\":\"signet-check-v1\",\"ok\":");
  need(code ? "false" : "true");
  need(",\"counts\":{\"parsed\":");
  a.parsed = count_field();
  need(",\"typed\":");
  a.typed = count_field();
  need(",\"laws\":");
  a.laws = count_field();
  need(",\"domain\":{\"defs\":");
  a.defs = count_field();
  need(",\"laws\":0}},\"entries\":[");
  if (!take("]")) {
    do {
      entry();
      ++a.entries;
    } while (take(","));
    need("]");
  }
  assert(a.laws <= a.typed && a.typed <= a.parsed && a.entries <= a.typed);
  need(",\"diagnostics\":[");
  if (code) {
    int no_location = !strncmp(code, "IO", 2) || !strcmp(code, "USAGE");
    assert(!a.entries && r.status == (no_location ? 2 : 1));
    need("{\"code\":");
    assert(literal(string_field(), code));
    need(",\"def\":");
    if (!take("null")) a.def = string_field();
    need(",\"line\":");
    if (no_location) need("null");
    else assert((a.line = count_field()));
    need(",\"col\":");
    if (no_location) need("null");
    else assert((a.col = count_field()));
    need(",\"message\":");
    a.message = string_field();
    need(",\"hint\":");
    a.hint = string_field();
    assert(a.message.len && a.hint.len >= 12 && !equal_bytes(a.message, a.hint));
    assert(!strstr(r.out.data, "Save a minimal public example"));
    need("}");
  } else {
    assert(!r.status && a.parsed == a.typed && a.defs == 5);
  }
  need("]}\n");
  assert(!*cursor);
  assert(fwrite(r.out.data, 1, r.out.len, transcript) == r.out.len);
  ++outputs;
  return a;
}

static Response pair_check(const char *file, const char *code, int status) {
  Response t = run(status, "check", (char *)file);
  if (code) refused(t, code);
  else {
    assert(literal(t.out, "ok\n"));
    release(t);
  }
  return run(status, "check", "--json", (char *)file);
}

static void progress(Report a, unsigned parsed, unsigned typed, unsigned laws,
                     unsigned defs, const char *name, unsigned line, unsigned col) {
  if (a.parsed != parsed || a.typed != typed || a.laws != laws || a.defs != defs ||
      a.line != line || a.col != col || (name ? !literal(a.def, name) : a.def.data != NULL)) {
    fprintf(stderr, "unexpected progress %u/%u/%u/%u at %u:%u\n",
            a.parsed, a.typed, a.laws, a.defs, a.line, a.col);
    abort();
  }
}

static void visit(unsigned stage, const char *file, const char *code) {
  Response r = pair_check(file, code, code ? 1 : 0);
  Report a = decode(r, code);
  if (stage < 10) {
    if (code) ++rejected;
    else ++accepted;
  } else if (!code) {
    progress(a, 10, 10, 5, 5, NULL, 0, 0);
    assert(!a.entries);
  } else if (!strcmp(code, "PATH_ENDPOINT")) {
    progress(a, 4, 2, 1, 5, "swapped", 3, 1);
    assert(strstr(r.out.data, "endpoint"));
  } else if (!strcmp(code, "PARSE_EXPECT")) {
    progress(a, 1, 0, 0, 0, "incomplete", 3, 1);
  } else {
    assert(!strcmp(code, "LEX_NAT_RANGE"));
    progress(a, 0, 0, 0, 0, NULL, 2, 24);
  }
  if (!strcmp(file, "test/s9/s9_chain.lang")) {
    progress(a, 18, 18, 4, 5, NULL, 0, 0);
    assert(a.entries == 2);
    assert(strstr(r.out.data, "{\"name\":\"t2S9Chain\",\"kind\":\"manifest\",\"target\":\"T2\","
      "\"safety\":{\"input_cap\":8192,\"output_cap\":8192,\"memory_cap\":131072,"
      "\"step_cap\":30000000,\"perm_cap\":2048}}"));
  }
  if (!strcmp(file, "test/s6/manifest.lang")) {
    assert(strstr(r.out.data, "\"name\":\"t1Local\",\"kind\":\"manifest\",\"target\":\"T1\""));
    assert(strstr(r.out.data, "\"name\":\"t2Chain\",\"kind\":\"manifest\",\"target\":\"T2\""));
  }
  release(r);
}

static void sample(const char *text, const char *code, unsigned parsed, unsigned typed,
                   unsigned laws, unsigned defs, const char *name, unsigned line, unsigned col) {
  Response r;
  write_file(input, text, strlen(text));
  r = pair_check(input, code, code ? 1 : 0);
  progress(decode(r, code), parsed, typed, laws, defs, name, line, col);
  release(r);
}

static void phases(void) {
  static const char entries[] =
    "def copy : Nat -> Nat := fun x => x\n"
    "def initial : WordState := wordState 5 1 1\n"
    "def yes : Flag := flagYes\n"
    "def copyLaw : Eq Nat (copy 3) 3 := refl\n";
  Response r;
  Report a;
  sample("", NULL, 0, 0, 0, 5, NULL, 0, 0);
  sample("def firstOne : Nat := 1\n\t  def nextOne : Nat := flagNo\ndef z : Nat := 2",
         "TYPE_MISMATCH", 3, 1, 0, 5, "nextOne", 2, 4);
  sample("def repeated : Flag := flagYes\n\n   def repeated : Flag := flagNo",
         "REFUSE_NAME", 2, 1, 0, 5, "repeated", 3, 4);
  sample("def x : Nat := 2\n  def wrong : Nat := natDiv x 0\ndef ok : Eq Nat x x := refl",
         "SAFETY_DIVISOR", 3, 3, 1, 5, "wrong", 2, 3);
  sample("def f : Nat := 1\n\tdef lost : Nat := (2\n",
         "PARSE_EXPECT", 1, 0, 0, 0, "lost", 3, 1);
  sample("def x : Nat := 1\n 3bad", "LEX_CHAR", 0, 0, 0, 0, NULL, 2, 3);
  sample("def inferred := 3", "PARSE_EXPECT", 0, 0, 0, 0, "inferred", 1, 14);
  sample("def box : Sigma (x : Nat) (Eq Nat x 1) := pack 1 refl",
         NULL, 1, 1, 0, 5, NULL, 0, 0);
  sample("def Same : Type 0 := Eq Nat 1 1\ndef given : Same := refl\n"
         "def sameAgain : Nat -> Same := fun _ => refl",
         NULL, 3, 3, 2, 5, NULL, 0, 0);
  sample("def Same : Type 0 := Eq Nat 1 1\ndef given : Same := refl\n"
         "def wrong : Nat := missing",
         "NAME_UNKNOWN", 3, 2, 1, 5, "wrong", 3, 1);
  sample("def shadow : (Eq : Type 0) -> Eq -> Eq := fun _ p => p",
         "SAFETY_FORM", 1, 1, 0, 5, "shadow", 1, 1);
  sample("def each : (x : Nat) -> (fun (n : Nat) => Eq Nat n n) x := fun _ => refl\n"
         "def ordinary : (n : Nat) -> (fun (n : Nat) => Nat) n := fun x => x",
         NULL, 2, 2, 1, 5, NULL, 0, 0);
  sample("def SameAt : Nat -> Type 0 := fun n => Eq Nat n n\n"
         "def atTwo : SameAt 2 := refl\n"
         "def atEach : (n : Nat) -> SameAt n := fun _ => refl\n"
         "def AllSame : Type 0 := (n : Nat) -> SameAt n\n"
         "def allAgain : AllSame := fun _ => refl",
         "SAFETY_LAYOUT", 5, 5, 3, 5, "SameAt", 1, 1);
  sample("def each : (x : Nat) -> (fun (n : Nat) => Eq Nat n n) x := fun _ => refl\n"
         "def wrong : Nat := missing",
         "NAME_UNKNOWN", 2, 1, 1, 5, "wrong", 2, 1);
  sample("def tooHigh : Type 2 := Type 1", "TYPE_UNIVERSE", 1, 0, 0, 5, "tooHigh", 1, 1);
  write_file(input, entries, sizeof entries-1);
  r = pair_check(input, NULL, 0);
  a = decode(r, NULL);
  progress(a, 4, 4, 1, 5, NULL, 0, 0);
  assert(a.entries == 3);
  assert(strstr(r.out.data, "\"name\":\"copy\",\"kind\":\"scalar\",\"target\":null,"
         "\"safety\":{\"params\":1,\"result\":\"Nat\",\"low\":\"0\",\"high\":\"18446744073709551615\""));
  assert(strstr(r.out.data, "\"name\":\"initial\",\"kind\":\"state\""));
  assert(strstr(r.out.data, "\"name\":\"yes\",\"kind\":\"scalar\",\"target\":null,"
         "\"safety\":{\"params\":0,\"result\":\"Flag\",\"low\":\"1\",\"high\":\"1\""));
  release(r);
}

static void strings(void) {
  static const char path[] = "build/no/\"\\\001\b\f\n\r\t\037\177\303\251\360\237\224\221\377";
  static const char escaped[] = "cannot open build/no/\\\"\\\\\\u0001\\u0008\\u000c"
    "\\u000a\\u000d\\u0009\\u001f\\u007f\\u00e9\\ud83d\\udd11\\u00ff";
  char name[8193], bad[8193], text[17000];
  Response r = pair_check(path, "IO", 2);
  Report a = decode(r, "IO");
  progress(a, 0, 0, 0, 0, NULL, 0, 0);
  assert(literal(a.message, escaped));
  release(r);
  memset(name, 'n', sizeof name-1);
  memset(bad, 'm', sizeof bad-1);
  name[sizeof name-1] = bad[sizeof bad-1] = 0;
  snprintf(text, sizeof text, "def %s : Nat := %s", name, bad);
  write_file(input, text, strlen(text));
  r = pair_check(input, "NAME_UNKNOWN", 1);
  a = decode(r, "NAME_UNKNOWN");
  progress(a, 1, 0, 0, 5, name, 1, 1);
  snprintf(text, sizeof text, "unknown name %s", bad);
  assert(literal(a.message, text));
  release(r);
  snprintf(text, sizeof text, "def %s : Nat := 0", name);
  write_file(input, text, strlen(text));
  r = pair_check(input, NULL, 0);
  a = decode(r, NULL);
  assert(a.entries == 1 && strstr(r.out.data, name));
  release(r);
}

static void limits(char *small) {
  char *large = malloc(SOURCE_MAX_BYTES+1), *normal = compiler;
  static const char binary[] = "-- comment\n  \0\377";
  Response r;
  assert(large);
  memset(large, ' ', SOURCE_MAX_BYTES+1);
  write_file(input, large, SOURCE_MAX_BYTES);
  r = pair_check(input, NULL, 0);
  progress(decode(r, NULL), 0, 0, 0, 5, NULL, 0, 0);
  release(r);
  write_file(input, large, SOURCE_MAX_BYTES+1);
  r = pair_check(input, "IO_SIZE", 2);
  progress(decode(r, "IO_SIZE"), 0, 0, 0, 0, NULL, 0, 0);
  release(r);
  free(large);
  write_file(input, binary, sizeof binary - 1);
  r = pair_check(input, "LEX_CHAR", 1);
  progress(decode(r, "LEX_CHAR"), 0, 0, 0, 0, NULL, 2, 3);
  release(r);
  r = run(2, "check", "--json");
  progress(decode(r, "USAGE"), 0, 0, 0, 0, NULL, 0, 0);
  release(r);
  r = run(2, "check", "--json", (char *)input, "extra");
  progress(decode(r, "USAGE"), 0, 0, 0, 0, NULL, 0, 0);
  release(r);
  /* The reduced arena holds the input buffer and no other chunk. */
  compiler = small;
  write_file(input, "def x : Nat := 0", 16);
  r = pair_check(input, "OOM", 1);
  progress(decode(r, "OOM"), 0, 0, 0, 0, NULL, 1, 1);
  release(r);
  refused(run(1, "fmt", (char *)input), "OOM");
  refused(run(1, "fmt", "--check", (char *)input), "OOM");
  compiler = normal;
}

int main(int argc, char **argv) {
  assert(argc == 4);
  compiler = argv[1];
  transcript = fopen(argv[3], "wb");
  assert(transcript);
  corpus(visit);
  assert(accepted == 94 && rejected == 415);
  phases();
  strings();
  limits(argv[2]);
  assert(!fclose(transcript));
  printf("S10 JSON: %u accepted, %u refusals, %u records including boundaries\n",
         accepted, rejected, outputs);
  return 0;
}
