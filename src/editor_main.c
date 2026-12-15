#include "db/editor.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int usage(void) {
  fputs("signet-db init|check|recover FILE\n"
        "signet-db copy FILE NEW_FILE\n"
        "signet-db version FILE NS\n"
        "signet-db receipt FILE NS EDIT_ID\n"
        "signet-db edit FILE NS VERSION INPUT.lang\n"
        "signet-db detail FILE NS VERSION INPUT.lang KEY\n"
        "signet-db rename FILE NS VERSION FROM CODE TO\n"
        "signet-db type FILE NS VERSION NAME [--inferred]\n"
        "signet-db history FILE NS VERSION CODE [--inferred]\n"
        "signet-db callers|dependents FILE NS VERSION NAME LIMIT [CURSOR]\n"
        "signet-db match FILE NS VERSION TYPE LIMIT [CURSOR]\n", stderr);
  return 2;
}

static int decimal(const char *s, char end, int *v) {
  unsigned x = 0;
  if (!*s || *s == end || (*s == '0' && s[1] != end)) return 0;
  for (; *s != end; ++s) {
    unsigned digit = (unsigned)(*s - '0');
    if (digit > 9 || x > (INT_MAX - digit) / 10) return 0;
    x = x * 10 + digit;
  }
  *v = (int)x;
  return 1;
}

static int digest(const char *s, Digest *out) {
  static const char hex[] = "0123456789abcdef";
  unsigned i;
  if (strlen(s) != 64) return 0;
  for (i = 0; i < 32; ++i) {
    const char *a = strchr(hex, s[2*i]);
    const char *b = strchr(hex, s[2*i+1]);
    if (!a || !b) return 0;
    out->b[i] = (unsigned char)(16*(a-hex) + (b-hex));
  }
  return 1;
}

static int continuation(const char *s, TokenPage *p) {
  const char *sep = strchr(s, '.');
  int off;
  if (!sep || !decimal(s, '.', &off) || !off || off >= (int)SG_DEFS ||
      !digest(sep+1, &p->binding)) return 0;
  p->offset = (unsigned)off;
  return 1;
}

static void print_id(FILE *f, Digest id) {
  char text[65];
  digest_hex(id, text);
  fputs(text, f);
}

static void bytes(const char *label, Bytes b) {
  unsigned i;
  printf("%s ", label);
  for (i = 0; i < b.n; ++i) printf("%02x", (unsigned)b.p[i]);
  putchar('\n');
}

static int refusal(Editor *e) {
  Problem p;
  if (editor_problem(e, &p)) {
    diag_print(&p.reason, stderr);
    fprintf(stderr, "span %d.%d+%d detail ", p.line, p.col, p.width);
    print_id(stderr, p.detail);
    fputc('\n', stderr);
    if (p.old_normal.n || p.new_normal.n) {
      fprintf(stderr, "subject %s old-type ", p.subject);
      if (p.old_normal.n) print_id(stderr, p.old_type);
      else fputc('-', stderr);
      fputs(" new-type ", stderr);
      if (p.new_normal.n) print_id(stderr, p.new_type);
      else fputc('-', stderr);
      fputc('\n', stderr);
    }
  }
  return 1;
}

static void committed(const Receipt *r) {
  fputs("committed ", stdout);
  print_id(stdout, r->id);
  printf(" version %d before ", r->version);
  print_id(stdout, r->before);
  fputs(" after ", stdout);
  print_id(stdout, r->after);
  putchar('\n');
}

static int load_source(const char *file, char *input, size_t cap, size_t *out) {
  FILE *f = fopen(file, "rb");
  size_t n;
  int ok;
  if (!f) {
    fputs("DB_INPUT cannot open source\n", stderr);
    return 0;
  }
  n = fread(input, 1, cap, f);
  ok = !ferror(f);
  if (fclose(f) || !ok || n > SOURCE_MAX_BYTES) {
    fputs("DB_INPUT cannot read bounded source\n", stderr);
    return 0;
  }
  input[n] = 0;
  *out = n;
  return 1;
}

static int edit(Editor *e, const char *ns, int version, const char *input, size_t n,
                const Digest *detail) {
  Receipt r;
  if (detail) {
    Problem p;
    if (!editor_explain(e, ns, version, input, n, *detail, &p)) return refusal(e);
    diag_print(&p.reason, stdout);
    printf("span %d.%d+%d subject %s detail ", p.line, p.col, p.width, p.subject);
    print_id(stdout, p.detail);
    putchar('\n');
    if (p.old_normal.n) bytes("old-normal", p.old_normal);
    if (p.new_normal.n) bytes("new-normal", p.new_normal);
    return 0;
  }
  editor_notices(e, stdout);
  if (!editor_edit(e, ns, version, input, n, &r)) return refusal(e);
  committed(&r);
  printf("parsed %u hashed %u reused %u replayed %u\n", r.parsed, r.hashed, r.reused, r.replayed);
  return 0;
}

static void show_type(const Definition *d, int history, int inferred) {
  printf("name %s edit %d span %d.%d+3\ncode ", d->name, d->version, d->line, d->col);
  print_id(stdout, d->hash);
  fputs("\ntype ", stdout);
  print_id(stdout, d->type);
  putchar('\n');
  bytes("syntax", d->syntax);
  bytes("normal", d->normal);
  if (inferred) bytes("inferred", d->inferred);
  if (history) bytes("tree", d->code);
}

static void show_page(const Page *p) {
  static const char *const kinds[] = {
    "term", "type", "proof", "test", "contract", "conversion", "normalization",
    "totality", "range", "carry", "divisor", "admission", "erasure", "lowering", "bounds"
  };
  unsigned i, j;
  printf("count %u\n", p->count);
  for (i = 0; i < p->count; ++i) {
    const Hit *h = p->items+i;
    printf("hit %s ", h->name);
    print_id(stdout, h->hash);
    fputs(" type ", stdout);
    print_id(stdout, h->type);
    if (h->length) {
      printf(" terms %u types %u kinds", h->terms, h->types);
      for (j = 0; j < sizeof kinds / sizeof *kinds; ++j)
        if (h->kinds & (1u << j)) printf(" %s", kinds[j]);
      fputs(" path", stdout);
      for (j = 0; j < h->length; ++j) {
        putchar(' ');
        print_id(stdout, h->path[j]);
      }
    }
    putchar('\n');
  }
  if (p->next.offset) {
    printf("next %u.", p->next.offset);
    print_id(stdout, p->next.binding);
    putchar('\n');
  }
}

typedef enum {
  CMD_ADMIN, CMD_COPY, CMD_VERSION, CMD_RECEIPT, CMD_EDIT, CMD_DETAIL,
  CMD_RENAME, CMD_TYPE, CMD_HISTORY, CMD_PAGE
} CommandKind;

typedef struct {
  CommandKind kind;
  int mode, version, limit, page_kind, inferred, has_cursor;
  const char *file, *ns, *arg1, *arg2;
  Digest hash;
  TokenPage cursor;
} Command;

static int parse_command(int argc, char **argv, Command *c) {
  const char *op;
  memset(c, 0, sizeof *c);
  if (argc < 3) return 0;
  op = argv[1];
  c->file = argv[2];
  if (!strcmp(op, "copy")) {
    if (argc != 4) return 0;
    c->kind = CMD_COPY;
    c->arg1 = argv[3];
    return 1;
  }
  if (!strcmp(op, "init") || !strcmp(op, "check") || !strcmp(op, "recover")) {
    if (argc != 3) return 0;
    c->kind = CMD_ADMIN;
    c->mode = !strcmp(op, "init") ? DB_CREATE : !strcmp(op, "check") ? DB_READ : DB_WRITE;
    return 1;
  }
  if (argc < 4) return 0;
  c->ns = argv[3];
  c->mode = DB_READ;
  if (!strcmp(op, "version")) {
    c->kind = CMD_VERSION;
    return argc == 4;
  }
  if (!strcmp(op, "receipt")) {
    c->kind = CMD_RECEIPT;
    return argc == 5 && digest(argv[4], &c->hash);
  }
  if (argc < 6 || !decimal(argv[4], 0, &c->version)) return 0;
  if (!strcmp(op, "edit")) {
    c->kind = CMD_EDIT;
    c->mode = DB_WRITE;
    c->arg1 = argv[5];
    return argc == 6;
  }
  if (!strcmp(op, "detail")) {
    c->kind = CMD_DETAIL;
    c->arg1 = argv[5];
    return argc == 7 && digest(argv[6], &c->hash);
  }
  if (!strcmp(op, "rename")) {
    c->kind = CMD_RENAME;
    c->mode = DB_WRITE;
    c->arg1 = argv[5];
    c->arg2 = argc == 8 ? argv[7] : NULL;
    return argc == 8 && digest(argv[6], &c->hash);
  }
  if (!strcmp(op, "type") || !strcmp(op, "history")) {
    int history = !strcmp(op, "history");
    if (argc != 6 && (argc != 7 || strcmp(argv[6], "--inferred"))) return 0;
    if (history && !digest(argv[5], &c->hash)) return 0;
    c->kind = history ? CMD_HISTORY : CMD_TYPE;
    c->arg1 = argv[5];
    c->inferred = argc == 7;
    return 1;
  }
  c->page_kind = !strcmp(op, "callers") ? CALLERS : !strcmp(op, "dependents") ? DEPENDENTS :
                 !strcmp(op, "match") ? MATCH : -1;
  if (c->page_kind >= 0 && (argc == 7 || argc == 8)) {
    if (!decimal(argv[6], 0, &c->limit)) return 0;
    if (argc == 8 && !continuation(argv[7], &c->cursor)) return 0;
    c->kind = CMD_PAGE;
    c->arg1 = argv[5];
    c->has_cursor = argc == 8;
    return 1;
  }
  return 0;
}

static int action(Editor *e, Arena *a, const Command *c, const char *input, size_t n) {
  switch (c->kind) {
    case CMD_ADMIN:
      puts("ok");
      return 0;
    case CMD_COPY:
      return 2;
    case CMD_VERSION: {
      int v;
      if (!editor_version(e, c->ns, &v)) return refusal(e);
      printf("%d\n", v);
      return 0;
    }
    case CMD_RECEIPT: {
      Receipt r;
      if (!editor_reconcile(e, c->ns, c->hash, &r)) return refusal(e);
      committed(&r);
      return 0;
    }
    case CMD_EDIT:
      return edit(e, c->ns, c->version, input, n, NULL);
    case CMD_DETAIL:
      return edit(e, c->ns, c->version, input, n, &c->hash);
    case CMD_RENAME:
      if (!editor_rename(e, c->ns, c->version, c->arg1, c->hash, c->arg2)) return refusal(e);
      printf("version %d\n", c->version+1);
      return 0;
    case CMD_TYPE:
    case CMD_HISTORY: {
      Definition d;
      int history = c->kind == CMD_HISTORY;
      if (!editor_type(e, a, c->ns, c->version, history ? NULL : c->arg1,
                       history ? &c->hash : NULL, &d))
        return refusal(e);
      show_type(&d, history, c->inferred);
      return 0;
    }
    case CMD_PAGE: {
      Page p;
      if (!editor_page(e, a, c->ns, c->version, c->page_kind, c->arg1, (unsigned)c->limit,
                       c->has_cursor ? &c->cursor : NULL, &p))
        return refusal(e);
      show_page(&p);
      return 0;
    }
  }
  return 2;
}

int main(int argc, char **argv) {
  static char input[SOURCE_MAX_BYTES+1];
  Command c;
  Diag d;
  Editor *e;
  Arena a;
  size_t n = 0;
  int status;
  if (!parse_command(argc, argv, &c)) return usage();
  if (c.kind == CMD_COPY) {
    if (editor_copy(c.file, c.arg1, &d)) return 0;
    diag_print(&d, stderr);
    return 1;
  }
  if ((c.kind == CMD_EDIT || c.kind == CMD_DETAIL) && !load_source(c.arg1, input, sizeof input, &n))
    return 1;
  e = editor_open(c.file, c.mode, &d);
  if (!e) {
    diag_print(&d, stderr);
    return 1;
  }
  arena_init(&a, 32u << 20);
  status = action(e, &a, &c, input, n);
  arena_release(&a);
  if (!editor_close(e) || fflush(stdout) || ferror(stdout)) return 1;
  return status;
}
