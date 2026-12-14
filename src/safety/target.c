#include "safety/proof.h"
#include "target.h"

#include <string.h>

static int valid_name(const char *s) {
  unsigned i;
  if (!s || !s[0]) return 0;
  for (i = 0; s[i]; ++i) {
    char c = s[i];
    if (i >= 128 || !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                     || (i && ((c >= '0' && c <= '9') || c == '\'')))) return 0;
  }
  return 1;
}

TargetProfile target_profile(const IrProgram *prog, FILE *err) {
  size_t i, j, bytes = 128;
  Diag d;
  diag_init(&d);
  if (!prog || !prog->funcs || !prog->func_count || prog->func_count > 512) {
    fputs("langc: SAFETY_CODE: -: need 1 to 512 certified entries\n", err);
    return TARGET_REFUSE;
  }
  for (i = 0; i < prog->func_count; ++i) {
    const IrFunc *fn = prog->funcs + i;
    if (!valid_name(fn->name)) {
      fputs("langc: SAFETY_CODE: -: need a source name of at most 128 bytes\n", err);
      return TARGET_REFUSE;
    }
    for (j = 0; j < i; ++j) {
      if (!strcmp(fn->name, prog->funcs[j].name)) {
        fputs("langc: SAFETY_CODE: -: duplicate export\n", err);
        return TARGET_REFUSE;
      }
    }
    if (!verify_entry(fn, &d)) {
      diag_print(&d, err);
      return TARGET_REFUSE;
    }
    bytes += fn->evidence->code_bytes;
    if (bytes > (size_t)16 * 1024 * 1024) {
      fputs("langc: SAFETY_CODE: -: module bound exceeds 16 MiB\n", err);
      return TARGET_REFUSE;
    }
  }
  return TARGET_CHECKED;
}
