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

int target_manifest(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    FILE *out, FILE *err) {
  (void)m; (void)prog; (void)source; (void)source_len;
  (void)manifest_name; (void)include_protocol; (void)out;
  fputs("langc: SAFETY_CODE: -: no T1 manifest in kit tests\n", err);
  return 1;
}

int target_build_t1(const void *m, const IrProgram *prog,
                    const uint8_t *source, size_t source_len,
                    const char *manifest_name, int include_protocol,
                    int for_wasi, const char *out_path, FILE *err) {
  (void)m; (void)prog; (void)source; (void)source_len;
  (void)manifest_name; (void)include_protocol; (void)for_wasi; (void)out_path;
  fputs("langc: SAFETY_CODE: -: no T1 build in kit tests\n", err);
  return 1;
}

int target_manifest_t2(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       FILE *out, FILE *err) {
  (void)m; (void)prog; (void)manifest_name; (void)policy_path; (void)policy_def; (void)out;
  fputs("langc: SAFETY_CODE: -: no T2 manifest in kit tests\n", err);
  return 1;
}

int target_manifest_t2_ex(const void *m, const IrProgram *prog,
                          const char *manifest_name,
                          const char *policy_path, const char *policy_def,
                          int is_s9, FILE *out, FILE *err) {
  (void)is_s9;
  return target_manifest_t2(m, prog, manifest_name, policy_path, policy_def, out, err);
}

int target_abi_t2(const void *m, const IrProgram *prog,
                  const char *manifest_name, FILE *out, FILE *err) {
  (void)m; (void)prog; (void)manifest_name; (void)out;
  fputs("langc: SAFETY_CODE: -: no T2 abi in kit tests\n", err);
  return 1;
}

int target_abi_t2_ex(const void *m, const IrProgram *prog,
                     const char *manifest_name, int is_s9, FILE *out, FILE *err) {
  (void)is_s9;
  return target_abi_t2(m, prog, manifest_name, out, err);
}

int target_build_t2(const void *m, const IrProgram *prog,
                    const char *manifest_name,
                    const char *policy_path, const char *policy_def,
                    int runtime_only, const char *out_path, FILE *err) {
  (void)m; (void)prog; (void)manifest_name; (void)policy_path; (void)policy_def;
  (void)runtime_only; (void)out_path;
  fputs("langc: SAFETY_CODE: -: no T2 build in kit tests\n", err);
  return 1;
}

int target_build_t2_ex(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       int runtime_only, int is_s9, const char *out_path, FILE *err) {
  (void)is_s9;
  return target_build_t2(m, prog, manifest_name, policy_path, policy_def,
                         runtime_only, out_path, err);
}
