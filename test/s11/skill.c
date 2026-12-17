/* Replay the four worked examples using a fixed command list. Documentation
   is data: no shell, no command or output path chosen by a Markdown file. */
#include "../s10/cases.h"

static const char *doc;
static FILE *record;
static unsigned commands;

static void grade(const char *heading) {
  const char *p = strstr(doc, heading);
  assert(p && p == strstr(doc, "## "));
  p = strstr(p, "\n```text\n");
  assert(p && p == strstr(doc, "\n```"));
  doc = p + strlen("\n```text\n");
}

static Response example(const char *line, int status) {
  char copy[256], *args[16], *word;
  size_t n = strlen(line), argc = 1;
  Response r;
  assert(n < sizeof copy);
  if (strncmp(doc, line, n) || doc[n] != '\n') {
    fprintf(stderr, "expected example %s\n", line);
    abort();
  }
  doc += n + 1;
  memcpy(copy, line, n + 1);
  word = strtok(copy, " ");
  assert(word && !strcmp(word, "build/langc"));
  args[0] = compiler;
  while ((word = strtok(NULL, " ")) != NULL) {
    if (!strcmp(word, ">")) {
      word = strtok(NULL, " ");
      assert(word && !strcmp(word, "build/s11-observations.lang") && !strtok(NULL, " "));
      break;
    }
    assert(argc + 1 < sizeof args / sizeof *args);
    args[argc++] = word;
  }
  args[argc] = NULL;
  r = invoke(status, args);
  assert(fprintf(record, "%s\n%d %zu %zu\n", line, r.status, r.out.len, r.err.len) > 0);
  assert(fwrite(r.out.data, 1, r.out.len, record) == r.out.len);
  assert(fwrite(r.err.data, 1, r.err.len, record) == r.err.len);
  ++commands;
  return r;
}

static void end_grade(void) {
  assert(!strncmp(doc, "```\n", 4));
  doc += 4;
}

static void output(const char *line, const char *want) {
  Response r = example(line, 0);
  assert(!r.err.len && literal(r.out, want));
  release(r);
}

static void report(const char *line, unsigned parsed, unsigned typed, unsigned laws,
                   const char *evidence) {
  char header[192];
  int error = typed < parsed;
  Response r = example(line, error);
  snprintf(header, sizeof header,
           "{\"schema\":\"signet-check-v1\",\"ok\":%s,\"counts\":{\"parsed\":%u,"
           "\"typed\":%u,\"laws\":%u,\"domain\":{\"defs\":5,\"laws\":0}},\"entries\":[",
           error ? "false" : "true", parsed, typed, laws);
  assert(!r.err.len && r.out.len && strlen(r.out.data) == r.out.len);
  assert(strchr(r.out.data, '\n') == r.out.data + r.out.len - 1);
  assert(!strncmp(r.out.data, header, strlen(header)));
  assert(strstr(r.out.data, evidence));
  assert(strstr(r.out.data, error ? "\"entries\":[],\"diagnostics\":[{" : "\"diagnostics\":[]}\n"));
  release(r);
}

static void repair(void) {
  Bytes10 before = load_file("test/s11/refuse/order.lang");
  Bytes10 after = load_file("examples/s11/order.lang");
  char *p = strstr(before.data, "(hProduct a b) (hProduct a b)");
  assert(p);
  memcpy(p, "(hProduct a b) (hProduct b a)", strlen("(hProduct a b) (hProduct b a)"));
  assert(equal_bytes(before, after));
  free(before.data);
  free(after.data);
}

int main(int argc, char **argv) {
  Bytes10 skill, artifact, source;
  Response r;
  const char *front = "---\nname: signet-lang\ndescription: ";
  assert(argc == 3);
  compiler = argv[1];
  skill = load_file("SKILL.md");
  assert(!strncmp(skill.data, front, strlen(front)) && skill.data[strlen(front)] != '\n');
  doc = strstr(skill.data + strlen(front), "\n---\n");
  assert(doc && strstr(doc, "docs/CHECK-JSON.md"));
  record = fopen(argv[2], "wb");
  assert(record);

  grade("## 1. ");
  report("build/langc check --json test/s2/word.lang", 16, 16, 5, "\"name\":\"answer\"");
  output("build/langc eval test/s2/word.lang answer", "42\n");
  end_grade();

  grade("## 2. ");
  r = example("build/langc fmt test/s10/observations.lang > build/s11-observations.lang", 0);
  source = load_file("test/s10/observations.lang");
  assert(strstr(source.data, "--") && !strstr(r.out.data, "--") && r.out.len);
  free(source.data);
  write_file("build/s11-observations.lang", r.out.data, r.out.len);
  release(r);
  output("build/langc fmt --check build/s11-observations.lang", "");
  report("build/langc check --json build/s11-observations.lang", 10, 10, 5, "\"entries\":[]");
  end_grade();

  grade("## 3. ");
  output("build/langc fmt --check test/s11/refuse/order.lang", "");
  report("build/langc check --json test/s11/refuse/order.lang", 8, 6, 0,
         "\"code\":\"PATH_ENDPOINT\",\"def\":\"windowLaw\",\"line\":13,\"col\":1");
  repair();
  output("build/langc fmt --check examples/s11/order.lang", "");
  report("build/langc check --json examples/s11/order.lang", 8, 8, 1, "\"name\":\"repeated\"");
  output("build/langc eval examples/s11/order.lang repeated", "1\n");
  end_grade();

  grade("## 4. ");
  report("build/langc check --json test/s7/t2_policy.lang", 13, 13, 1, "\"name\":\"t2FromPolicy\"");
  write_file("build/s11-local.json", "before", 6);
  refused(example("build/langc build test/s7/t2_policy.lang --t2 --s9 --manifest t2FromPolicy "
                  "--policy-def pol3 -o build/s11-local.json", 1), "MANIFEST_VERIFIER");
  artifact = load_file("build/s11-local.json");
  assert(literal(artifact, "before"));
  free(artifact.data);
  report("build/langc check --json test/s9/s9_policy.lang", 13, 13, 1, "\"name\":\"t2S9Policy\"");
  output("build/langc build test/s9/s9_policy.lang --t2 --s9 --manifest t2S9Policy "
         "--policy-def pol3 -o build/s11-local.json", "");
  artifact = load_file("build/s11-local.json");
  assert(strstr(artifact.data, "\"schema\": \"signet-t2-v2\""));
  assert(strstr(artifact.data, "\"s9_profile\": \"s9-v2-hybrid-p2-keccak\""));
  free(artifact.data);
  end_grade();
  assert(commands == 14 && !strstr(doc, "\n```"));
  assert(!fclose(record));
  free(skill.data);
  puts("S11 Skill: 4 grades, 14 commands, 2 expected refusals, repaired law and local T2 bundle");
  return 0;
}
