/* Comparison driver for the original kit tests, including expected traps.
   Only build/kit/build/langc links this file. */
#include "front/check.h"
#include "front/lower.h"
#include "safety/request.h"
#include "target.h"

TargetProfile target_profile(const IrProgram *prog, FILE *err) {
  (void)prog;
  (void)err;
  return TARGET_KIT;
}

int request_command(Machine *m, const char *name, const char *hex, FILE *out) {
  (void)hex;
  (void)out;
  return diag_fail(m->diag, "SAFETY_ENTRY", name, "no requests in kit tests") + 1;
}

int check_program(Arena *arena, const DeclList *decls, Machine *m, Diag *diag) {
  return elaborate_program(arena, decls, m, diag);
}

int lower_program(Machine *m, IrProgram *prog) {
  return lower_candidates(m, prog);
}
