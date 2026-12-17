/* The langc command line. SHARED by the tcc kits.
   Exit 0: ok. Exit 1: the program is refused. Exit 2: usage or IO. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "front/check.h"
#include "front/format.h"
#include "front/front.h"
#include "front/json.h"
#include "front/lower.h"
#include "safety/request.h"
#include "target.h"
#ifndef SIGNET_KIT
#include "mcp/server.h"
#endif

#ifndef ARENA_LIMIT_BYTES
#define ARENA_LIMIT_BYTES ((size_t)1 << 30)
#endif

typedef enum {
  CMD_FMT,
  CMD_CHECK,
  CMD_EVAL,
  CMD_REQUEST,
  CMD_IR,
  CMD_ABI,
  CMD_MANIFEST,
  CMD_BUILD
} Command;

typedef struct {
  Command command;
  const char *prog_path;
  const char *entry;
  char **args;
  int arg_count;
  const char *out_path;
  const char *manifest_name;
  const char *policy_path;
  const char *policy_def;
  int runtime;
  int t1;
  int t2;
  int s9;
  int wasi;
  int protocol;
  int fmt_check;
  int json;
} Options;

static const struct {
  const char *word;
  Command command;
} COMMANDS[] = {
#ifndef SIGNET_KIT
  {"fmt", CMD_FMT},
#endif
  {"check", CMD_CHECK},
  {"eval", CMD_EVAL},
  {"request", CMD_REQUEST},
  {"ir", CMD_IR},
  {"abi", CMD_ABI},
  {"manifest", CMD_MANIFEST},
  {"build", CMD_BUILD},
};

static int usage(FILE *err) {
  fputs("usage: langc check PROG\n"
#ifndef SIGNET_KIT
        "       langc check --json PROG\n"
        "       langc fmt [--check] PROG\n"
#endif
        "       langc eval PROG NAME [ARGS...]\n"
        "       langc request PROG NAME HEX\n"
        "       langc ir PROG\n"
        "       langc abi PROG [--t2 [--s9]] [--manifest NAME]\n"
        "       langc manifest PROG [--manifest NAME] [--protocol|--t2 [--s9]] [--policy FILE|--policy-def NAME]\n"
        "       langc build PROG -o OUT [--runtime] [--t1|--wasi|--t2 [--s9]] [--protocol] [--manifest NAME] [--policy FILE|--policy-def NAME]\n", err);
  return 2;
}

static int ends_with(const char *s, const char *suffix) {
  size_t sl, fl;
  if (!s || !suffix) return 0;
  sl = strlen(s);
  fl = strlen(suffix);
  return sl >= fl && memcmp(s + sl - fl, suffix, fl) == 0;
}

static int find_command(const char *word, Command *out) {
  for (size_t i = 0; i < sizeof COMMANDS / sizeof COMMANDS[0]; i++) {
    if (strcmp(COMMANDS[i].word, word) == 0) {
      *out = COMMANDS[i].command;
      return 1;
    }
  }
  return 0;
}

static int parse_abi_options(int argc, char **argv, Options *opt, Diag *diag) {
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--t2") == 0) {
      opt->t2 = 1;
    } else if (strcmp(argv[i], "--s9") == 0) {
      opt->s9 = 1;
    } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
      opt->manifest_name = argv[++i];
    } else {
      return diag_fail(diag, "USAGE", NULL, "unknown abi argument '%s'", argv[i]);
    }
  }
  if (opt->manifest_name && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--manifest on abi requires --t2");
  if (opt->s9 && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--s9 requires --t2");
  return 1;
}

static int parse_manifest_options(int argc, char **argv, Options *opt, Diag *diag) {
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
      opt->manifest_name = argv[++i];
    } else if (strcmp(argv[i], "--protocol") == 0) {
      opt->protocol = 1;
    } else if (strcmp(argv[i], "--t2") == 0) {
      opt->t2 = 1;
    } else if (strcmp(argv[i], "--s9") == 0) {
      opt->s9 = 1;
    } else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
      opt->policy_path = argv[++i];
    } else if (strcmp(argv[i], "--policy-def") == 0 && i + 1 < argc) {
      opt->policy_def = argv[++i];
    } else {
      return diag_fail(diag, "USAGE", NULL, "unknown manifest argument '%s'", argv[i]);
    }
  }
  if (opt->t2 && opt->protocol)
    return diag_fail(diag, "USAGE", NULL, "cannot combine --t2 and --protocol");
  if (opt->s9 && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--s9 requires --t2");
  if ((opt->policy_path || opt->policy_def) && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--policy and --policy-def require --t2");
  if (opt->policy_path && opt->policy_def)
    return diag_fail(diag, "USAGE", NULL, "cannot combine --policy and --policy-def");
  return 1;
}

static int parse_build_options(int argc, char **argv, Options *opt, Diag *diag) {
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
      opt->out_path = argv[++i];
    } else if (strcmp(argv[i], "--runtime") == 0) {
      opt->runtime = 1;
    } else if (strcmp(argv[i], "--t1") == 0) {
      opt->t1 = 1;
    } else if (strcmp(argv[i], "--t2") == 0) {
      opt->t2 = 1;
    } else if (strcmp(argv[i], "--s9") == 0) {
      opt->s9 = 1;
    } else if (strcmp(argv[i], "--wasi") == 0) {
      opt->wasi = 1;
    } else if (strcmp(argv[i], "--protocol") == 0) {
      opt->protocol = 1;
    } else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc) {
      opt->manifest_name = argv[++i];
    } else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
      opt->policy_path = argv[++i];
    } else if (strcmp(argv[i], "--policy-def") == 0 && i + 1 < argc) {
      opt->policy_def = argv[++i];
    } else {
      return diag_fail(diag, "USAGE", NULL, "unknown build argument '%s'", argv[i]);
    }
  }
  if (!opt->out_path) return diag_fail(diag, "USAGE", NULL, "build needs -o OUT");
  if (opt->t1 && opt->wasi) return diag_fail(diag, "USAGE", NULL, "cannot combine --t1 and --wasi");
  if (opt->t2 && (opt->t1 || opt->wasi || opt->protocol || ends_with(opt->out_path, ".mjs")))
    return diag_fail(diag, "USAGE", NULL, "cannot combine --t2 with T1 options");
  if (opt->s9 && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--s9 requires --t2");
  if ((opt->policy_path || opt->policy_def) && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--policy and --policy-def require --t2");
  if (opt->policy_path && opt->policy_def)
    return diag_fail(diag, "USAGE", NULL, "cannot combine --policy and --policy-def");
  if (opt->runtime && !opt->t2)
    return diag_fail(diag, "USAGE", NULL, "--runtime requires --t2");
  return 1;
}

static int parse_options(int argc, char **argv, Options *opt, Diag *diag) {
  memset(opt, 0, sizeof *opt);
  if (argc < 3 || !find_command(argv[1], &opt->command)) {
    return diag_fail(diag, "USAGE", NULL, "expected a command and a program path");
  }
  opt->prog_path = argv[2];
  switch (opt->command) {
    case CMD_FMT:
      opt->fmt_check = !strcmp(argv[2], "--check");
      if (argc != 3 + opt->fmt_check || argv[argc-1][0] == '-')
        return diag_fail(diag, "USAGE", NULL, "fmt needs [--check] PROG");
      opt->prog_path = argv[argc-1];
      return 1;
    case CMD_CHECK:
#ifndef SIGNET_KIT
      if (!strcmp(argv[2], "--json")) {
        opt->json = 1;
        if (argc != 4 || argv[3][0] == '-')
          return diag_fail(diag, "USAGE", NULL, "check --json needs a program path");
        opt->prog_path = argv[3];
        return 1;
      }
#endif
      return argc == 3 ? 1 : diag_fail(diag, "USAGE", NULL, "too many arguments");
    case CMD_IR:
      return argc == 3 ? 1 : diag_fail(diag, "USAGE", NULL, "too many arguments");
    case CMD_ABI:
      return parse_abi_options(argc, argv, opt, diag);
    case CMD_MANIFEST:
      return parse_manifest_options(argc, argv, opt, diag);
    case CMD_REQUEST:
      if (argc != 5) return diag_fail(diag, "USAGE", NULL, "request needs NAME and HEX");
      opt->entry = argv[3];
      opt->args = argv + 4;
      return 1;
    case CMD_EVAL:
      if (argc < 4) return diag_fail(diag, "USAGE", NULL, "eval needs a definition name");
      opt->entry = argv[3];
      opt->args = argv + 4;
      opt->arg_count = argc - 4;
      return 1;
    case CMD_BUILD:
      return parse_build_options(argc, argv, opt, diag);
  }
  return 0;
}

static int read_source(Arena *arena, const char *path, char **out, size_t *len, Diag *diag) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) return diag_fail(diag, "IO", NULL, "cannot open %s", path);
  char *buf = arena_alloc(arena, SOURCE_MAX_BYTES + 1);
  size_t count = buf == NULL ? 0 : fread(buf, 1, SOURCE_MAX_BYTES + 1, file);
  int read_error = ferror(file);
  fclose(file);
  if (buf == NULL) return diag_fail(diag, "OOM", NULL, "no memory for %s", path);
  if (read_error) return diag_fail(diag, "IO", NULL, "cannot read %s", path);
  if (count > SOURCE_MAX_BYTES) return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", path, SOURCE_MAX_BYTES);
  *out = buf;
  *len = count;
  return 1;
}

/* Lowers the entries, then runs the ir, abi, manifest or build command. */
static int run_target(const Options *opt, Machine *machine,
                      const DeclList *decls, Diag *diag) {
  IrProgram prog;
  Formatted fallback = {0};
  FILE *out;
  size_t i;
  int ok = 1;
  if (!lower_program(machine, &prog)) return 1;
#ifdef SIGNET_KIT
  (void)decls;
#else
  /* Only an implicit, scalar-free protocol manifest needs a source
     digest. Keep comments and layout out of that program identity. */
  if (opt->protocol && !prog.func_count && !opt->manifest_name) {
    for (i = 0; i < decls->count; ++i)
      if (!strcmp(decls->items[i].name, "manifest")) break;
    if (i == decls->count && !format_program(machine->arena, decls, &fallback, diag)) return 1;
  }
#endif
  switch (opt->command) {
    case CMD_IR:
      ir_print(&prog, stdout);
      if (ferror(stdout) || fflush(stdout) != 0)
        return diag_fail(diag, "IO", NULL, "cannot write IR") + 2;
      return 0;
    case CMD_ABI:
      if (opt->t2) return target_abi_t2_ex(machine, &prog, opt->manifest_name, opt->s9, stdout, stderr);
      if (prog.func_count && prog.funcs[0].evidence && !target_ready(&prog, stderr)) return 1;
      if (prog.func_count && prog.funcs[0].evidence && puts(".status") == EOF)
        return diag_fail(diag, "IO", NULL, "cannot write ABI") + 2;
      for (i = 0; i < prog.func_count && ok; i++) ok = target_abi_line(&prog.funcs[i], stdout, stderr);
      if (!ok) return ferror(stdout) ? 2 : 1;
      if (ferror(stdout) || fflush(stdout) != 0)
        return diag_fail(diag, "IO", NULL, "cannot write ABI") + 2;
      return 0;
    case CMD_MANIFEST:
      if (opt->t2)
        return target_manifest_t2_ex(machine, &prog, opt->manifest_name,
                                     opt->policy_path, opt->policy_def, opt->s9, stdout, stderr);
      return target_manifest(machine, &prog, (const uint8_t *)fallback.data, fallback.len,
                             opt->manifest_name, opt->protocol, stdout, stderr);
    case CMD_FMT:
    case CMD_CHECK:
    case CMD_EVAL:
    case CMD_REQUEST:
    case CMD_BUILD:
      break;
  }
  if (opt->t2) {
    return target_build_t2_ex(machine, &prog, opt->manifest_name,
                              opt->policy_path, opt->policy_def, opt->runtime,
                              opt->s9, opt->out_path, stderr);
  }
  if (opt->t1 || opt->wasi || opt->protocol || opt->manifest_name
      || ends_with(opt->out_path, ".mjs")) {
    return target_build_t1(machine, &prog, (const uint8_t *)fallback.data, fallback.len,
                           opt->manifest_name, opt->protocol, opt->wasi,
                           opt->out_path, stderr);
  }
  if (!target_ready(&prog, stderr)) return 1;
  out = fopen(opt->out_path, "wb");
  if (out == NULL) return diag_fail(diag, "IO", NULL, "cannot write '%s'", opt->out_path) + 2;
  ok = target_write(&prog, opt->runtime ? TARGET_PART_RUNTIME : TARGET_PART_MAIN, out, stderr);
  {
    int io_err = ferror(out);
    if (fclose(out) != 0) {
      if (!io_err) diag_fail(diag, "IO", NULL, "cannot close '%s'", opt->out_path);
      return 2;
    }
    return ok ? 0 : io_err ? 2 : 1;
  }
}

static int run(const Options *opt, Arena *arena, Diag *diag, DeclList *decls, Machine *machine) {
  char *text = NULL;
  size_t len = 0;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
#ifndef SIGNET_KIT
  if (opt->command == CMD_FMT) {
    Formatted f;
    if (!format_source(arena, opt->prog_path, text, len, &f, diag)) return 1;
    if (opt->fmt_check) {
      if (len == f.len && !memcmp(text, f.data, len)) return 0;
      return diag_fail(diag, "FMT_DIFF", NULL, "%s is not canonical", opt->prog_path) + 1;
    }
    if (fwrite(f.data, 1, f.len, stdout) != f.len || fflush(stdout) != 0)
      return diag_fail(diag, "IO", NULL, "cannot write formatted source") + 2;
    return 0;
  }
#endif
  if (!front_load(arena, opt->prog_path, text, len, decls, diag)) return 1;
  if (!check_program(arena, decls, machine, diag)) return 1;
  switch (opt->command) {
    case CMD_FMT:
      return 2;
    case CMD_CHECK:
      if (!opt->json) puts("ok");
      return 0;
    case CMD_EVAL:
      return eval_command(machine, opt->entry, opt->args, opt->arg_count, stdout, stderr);
    case CMD_REQUEST:
      return request_command(machine, opt->entry, opt->args[0], stdout);
    case CMD_IR:
    case CMD_ABI:
    case CMD_MANIFEST:
    case CMD_BUILD:
      break;
  }
  return run_target(opt, machine, decls, diag);
}

int main(int argc, char **argv) {
  Diag diag;
  Options opt;
  Arena arena;
  DeclList decls = {0};
  Machine machine = {0};
  CheckProgress progress = {0};
  int valid, status;
#ifndef SIGNET_KIT
  if (argc >= 2 && !strcmp(argv[1], "mcp")) {
    if (argc != 2) {
      fputs("langc: USAGE: -: mcp takes no arguments\nusage: langc mcp\n", stderr);
      return 2;
    }
    return mcp_run(stdin, stdout, stderr, ARENA_LIMIT_BYTES);
  }
#endif
  diag_init(&diag);
  valid = parse_options(argc, argv, &opt, &diag);
  if (opt.json) diag.progress = &progress;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  status = valid ? run(&opt, &arena, &diag, &decls, &machine) : 2;
#ifndef SIGNET_KIT
  if (opt.json) {
    if (!write_check_json(stdout, &diag, &decls, &machine, status == 0)) status = 2;
    free(progress.long_message);
  }
#endif
  arena_release(&arena);
  if (!opt.json && status != 0 && diag.set) diag_print(&diag, stderr);
  if (!opt.json && !valid) return usage(stderr);
  return status;
}
