/* Only the test process invokes the local compiler and evm run. */
#include "../s10/cases.h"
#include "samples.h"
#include "t2/t2.h"

static void public_policy(char *path) {
  /* Public policy wire from the S9 two-of-three example. The compiler
     checks the tree, the rules and agreement with the checked manifest. */
  static const char hex[] =
    "0000000500000005000000070000000300000002"
    "cbc40a6a34ab5589155c1217334e2bad9fd3259de0f8753a33cb0ab265610cf5"
    "38efee6f62cd553cd750e41ad7b2483718eb3973cfcd37acf277a3d8dbb8f528"
    "ae97b94e055b8c6feaaf87a9aab58df2b43b6d476e075df6320cda926fa9d30d"
    "68adad5c0ccf1fe6f6d52524609af3e3b94ea9bdb8ff3b3acafd4bcabc0fbc08"
    "7fda6154320d2e6d90de9226f36198b5b814e1c5b9775f5d6419b8c3ff73e2a2";
  uint8_t wire[180];
  unsigned i, byte;
  assert(strlen(hex) == 2 * sizeof wire);
  for (i = 0; i < sizeof wire; ++i) {
    assert(sscanf(hex + 2 * i, "%2x", &byte) == 1);
    wire[i] = (uint8_t)byte;
  }
  write_file(path, wire, sizeof wire);
}

static Bytes10 bytecode(Bytes10 bundle, const char *label) {
  char *p = strstr(bundle.data, label);
  size_t n;
  assert(p);
  p += strlen(label);
  n = strspn(p, "0123456789abcdef");
  assert(n && n % 2 == 0 && p[n] == '"');
  return (Bytes10){p, n};
}

static void prepare(const Sample *s, char *file, char *evm, char *prefix, char *policy) {
  char bundle[100], dump[100], pre[100], code[100], genesis[1024];
  int n;
  Response r;
  Bytes10 image, creation, runtime;
  unsigned pass;
  snprintf(bundle, sizeof bundle, "%s-%s.json", prefix, s->name);
  snprintf(pre, sizeof pre, "%s-%s.pre", prefix, s->name);
  snprintf(code, sizeof code, "%s-%s.hex", prefix, s->name);
  r = run(0, "build", file, "--t2", "--s9", "--manifest", s->name,
          "--policy", policy, "-o", bundle);
  assert(!r.out.len);
  release(r);
  image = load_file(bundle);
  assert(strstr(image.data, "\"schema\": \"signet-t2-v2\""));
  assert(strstr(image.data, "\"zero_value_host_precondition\": true"));
  creation = bytecode(image, "\"creation_bytecode\": \"0x");
  runtime = bytecode(image, "\"runtime_bytecode\": \"0x");
  assert(creation.len <= 2 * T2_EIP3860_INIT_CAP && runtime.len <= 2 * T2_EIP170_RUNTIME_CAP);
  write_file(code, creation.data, creation.len);
  n = snprintf(genesis, sizeof genesis,
               "{\"config\":{\"chainId\":%u,\"homesteadBlock\":0,\"eip150Block\":0,"
               "\"eip155Block\":0,\"eip158Block\":0,\"byzantiumBlock\":0,"
               "\"constantinopleBlock\":0,\"petersburgBlock\":0,\"istanbulBlock\":0,"
               "\"berlinBlock\":0,\"londonBlock\":0,\"shanghaiTime\":0,\"cancunTime\":0,"
               "\"terminalTotalDifficulty\":0,\"terminalTotalDifficultyPassed\":true},"
               "\"difficulty\":\"0x0\",\"gasLimit\":\"0x1c9c380\",\"number\":\"0x0\","
               "\"timestamp\":\"0x0\",\"alloc\":{\"%s\":{\"balance\":\"0x%x\","
               "\"nonce\":\"0x%x\"}}}\n", s->chain, s->account, s->balance, s->nonce);
  assert(n > 0 && (size_t)n < sizeof genesis);
  write_file(pre, genesis, (size_t)n);
  /* Execute at the creation bound first. Generate a separate observation
     at the proposed gas limit for the synthetic receipt. */
  for (pass = 0; pass < 2; ++pass) {
    size_t split;
    snprintf(dump, sizeof dump, "%s-%s.%s", prefix, s->name, pass ? "evm" : "preflight");
    r = invoke(0, (char *[]){evm, "--verbosity", "1", "run", "--prestate", pre,
               "--codefile", code, "--create", "--gas", pass ? "5500000" : "5440008",
               "--sender", s->account, "--dump", NULL});
    assert(r.out.len > runtime.len + 3 && r.out.data[r.out.len - 1] == '\n');
    split = r.out.len - runtime.len - 3;
    assert(!memcmp(r.out.data + split - 1, "\n0x", 3));
    assert(!memcmp(r.out.data + split + 2, runtime.data, runtime.len));
    write_file(dump, r.out.data, split);
    release(r);
  }
  r = invoke(0, (char *[]){evm, "--verbosity", "1", "run", "--prestate", pre,
             "--codefile", code, "--create", "--gas", "5500000", "--sender",
             s->account, "--value", "1", "--dump", NULL});
  /* This pinned evm prints a blank result line for the empty byte string.
     Also require the empty account to have no code or written storage. */
  assert(r.out.len >= 4 && !memcmp(r.out.data + r.out.len - 4, "\n}\n\n", 4));
  assert(strstr(r.out.data, "\"balance\": \"1\""));
  assert(!strstr(r.out.data, "\"code\":") && !strstr(r.out.data, "\"storage\":"));
  snprintf(dump, sizeof dump, "%s-%s.empty", prefix, s->name);
  write_file(dump, r.out.data, r.out.len - 1);
  release(r);
  free(image.data);
  printf("S13 %s: audited S9-v2, local creation bytes match, nonzero returns empty\n",
         s->name);
}

static void group(const Sample *samples, size_t n, char *source, char **argv, char *policy) {
  size_t i;
  Response r;
  release(run(0, "fmt", "--check", source));
  r = run(0, "check", "--json", source);
  assert(strstr(r.out.data, "\"ok\":true") && strstr(r.out.data, "\"laws\":1"));
  release(r);
  for (i = 0; i < n; ++i)
    prepare(samples + i, source, argv[2], argv[3], policy);
}

static void controls(const char *prefix) {
  char path[100];
  Response r = run(0, "check", "--json", "test/s13/testnets.lang");
  snprintf(path, sizeof path, "%s-source.json", prefix);
  write_file(path, r.out.data, r.out.len);
  release(r);
  snprintf(path, sizeof path, "%s-s7.json", prefix);
  refused(run(1, "build", "test/s7/t2_policy.lang", "--t2", "--s9",
              "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", path),
          "MANIFEST_VERIFIER");
  release(run(0, "build", "test/s7/t2_policy.lang", "--t2",
              "--manifest", "t2FromPolicy", "--policy-def", "pol3", "-o", path));
}

int main(int argc, char **argv) {
  char policy[96];
  size_t i;
  Response r;
  assert(argc == 6 && strlen(argv[3]) < 60);
  assert(!strcmp(argv[5], "testnets") || !strcmp(argv[5], "all"));
  compiler = argv[1];
  r = invoke(0, (char *[]){argv[2], "--version", NULL});
  assert(literal(r.out, "evm version " T2_EVM_PIN "\n"));
  release(r);
  snprintf(policy, sizeof policy, "%s-policy.bin", argv[3]);
  public_policy(policy);
  group(tests, sizeof tests / sizeof *tests, "test/s13/testnets.lang", argv, policy);
  for (i = 0; i < sizeof tests / sizeof *tests; ++i) {
    r = invoke(0, (char *[]){argv[4], "dry-run", tests[i].name, NULL});
    assert(strstr(r.out.data, "\"result\":\"READY\""));
    release(r);
    r = invoke(0, (char *[]){argv[4], "simulate", tests[i].name, "success", NULL});
    assert(strstr(r.out.data, "\"result\":\"MATCH\""));
    release(r);
  }
  if (!strcmp(argv[5], "all")) {
    group(later, sizeof later / sizeof *later, "test/s13/mainnets.lang", argv, policy);
    controls(argv[3]);
  }
  return 0;
}
