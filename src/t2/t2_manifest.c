#include "t2/t2.h"
#include "t1/proto_wire.h"
#include "proof/s9.h"

#include <stdlib.h>
#include <string.h>

/* Returns 1 ok, 0 invalid/malformed policy payload, -1 IO error. */
static int read_policy_file(const char *path, S5Policy *out) {
  FILE *f = fopen(path, "rb");
  uint8_t buf[84 + 32 * S4_LEAVES + 1];
  size_t n;
  int err;
  if (!f) return -1;
  n = fread(buf, 1, sizeof buf, f);
  err = ferror(f);
  if (fclose(f) != 0 || err) return -1;
  if (n >= sizeof buf) return 0;
  return (t1_read_policy((Slice){buf, n}, out) && s5_policy_valid(out)) ? 1 : 0;
}

int t2_prepare_manifest_ex(const Machine *m, const IrProgram *prog,
                           const char *manifest_name,
                           const char *policy_path, const char *policy_def,
                           int is_s9,
                           T1Manifest *manif_out, S5Policy *pol_out,
                           T2Bounds *bounds_out, FILE *err) {
  T1Manifest explicit_m;
  T2Bounds b;
  S5Policy pol;
  int found;

  if (!m || !prog || !manif_out || !bounds_out) return 0;
  if (prog->func_count != 0) {
    if (err) fprintf(err,
      "langc: T2_UNCOVERED_ENTRY: %s: T2 EVM target exposes only the 7 checked protocol entries\n",
      prog->funcs[0].name);
    return 0;
  }

  found = kernel_find_manifest(m, manifest_name, &explicit_m);
  if (found < 0) {
    if (err) fprintf(err, "langc: MANIFEST_FORM: -: definition '%s' is not a checked Manifest\n",
                     manifest_name ? manifest_name : "manifest");
    return 0;
  }
  if (found == 0) {
    if (err) fprintf(err, "langc: MANIFEST_MISSING: -: no checked Manifest named '%s'\n",
                     manifest_name ? manifest_name : "manifest");
    return 0;
  }
  if (explicit_m.target != T1_TARGET_EVM) {
    if (err) fputs("langc: MANIFEST_TARGET: -: T2 build requires targetT2 manifest\n", err);
    return 0;
  }
  if (explicit_m.site.mode != 1u || !explicit_m.site.chain || !explicit_m.site.contract) {
    if (err) fputs("langc: MANIFEST_TARGET: -: T2 build requires chainSite (mode 1)\n", err);
    return 0;
  }
  if (is_s9) {
    S4Digest s9_ver;
    if (!s9_v2_verifier_id(&s9_ver) || !same_digest(explicit_m.verifier, s9_ver)) {
      if (err) fputs("langc: MANIFEST_VERIFIER: -: T2 --s9 requires the pinned S9-v2 STARK verifier digest (fixture verifier refused)\n", err);
      return 0;
    }
  }

  t2_compute_bounds_ex(&explicit_m, &b, is_s9);
  if (explicit_m.input_cap < b.min_input_cap || explicit_m.output_cap < b.min_output_cap
      || explicit_m.memory_cap < b.peak_memory || explicit_m.perm_cap < b.worst_perms
      || explicit_m.step_cap < b.worst_exec_gas || explicit_m.step_cap > T2_BLOCK_GAS_CAP
      || b.worst_tx_gas > T2_BLOCK_GAS_CAP) {
    if (err) fprintf(err,
      "langc: MANIFEST_BOUND: -: T2 caps (in=%u/%u out=%u/%u mem=%u/%u gas=%u/%u..%u perms=%u/%u) fail certified bounds\n",
      explicit_m.input_cap, b.min_input_cap,
      explicit_m.output_cap, b.min_output_cap,
      explicit_m.memory_cap, b.peak_memory,
      explicit_m.step_cap, b.worst_exec_gas, T2_BLOCK_GAS_CAP,
      explicit_m.perm_cap, b.worst_perms);
    return 0;
  }

  if (pol_out) {
    int have_pol = 0;
    memset(&pol, 0, sizeof pol);
    if (policy_path && policy_def) {
      if (err) fputs("langc: MANIFEST_POLICY: -: specify either --policy or --policy-def, not both\n", err);
      return 0;
    }
    if (policy_path) {
      int pr = read_policy_file(policy_path, &pol);
      if (pr < 0) {
        if (err) fprintf(err, "langc: IO: %s: cannot read policy file\n", policy_path);
        return -1;
      }
      if (!pr) {
        if (err) fprintf(err, "langc: MANIFEST_POLICY: -: cannot read valid public policy from '%s'\n", policy_path);
        return 0;
      }
      have_pol = 1;
    } else if (policy_def) {
      int pr = kernel_find_policy(m, policy_def, &pol);
      if (pr <= 0 || !s5_policy_valid(&pol)) {
        if (err) fprintf(err, "langc: MANIFEST_POLICY: -: definition '%s' is not a valid checked Policy\n", policy_def);
        return 0;
      }
      have_pol = 1;
    } else {
      if (err) fputs("langc: MANIFEST_POLICY: -: T2 build requires --policy FILE or --policy-def NAME\n", err);
      return 0;
    }
    if (!have_pol || !same_digest(pol.id, explicit_m.policy)
        || !same_digest(pol.root, explicit_m.root)
        || pol.n != explicit_m.n || pol.rules.t != explicit_m.t) {
      if (err) fputs("langc: MANIFEST_POLICY: -: policy does not match manifest policy digest, root, n, or t\n", err);
      return 0;
    }
    *pol_out = pol;
  }

  *manif_out = explicit_m;
  *bounds_out = b;
  return 1;
}

int t2_prepare_manifest(const Machine *m, const IrProgram *prog,
                        const char *manifest_name,
                        const char *policy_path, const char *policy_def,
                        T1Manifest *manif_out, S5Policy *pol_out,
                        T2Bounds *bounds_out, FILE *err) {
  return t2_prepare_manifest_ex(m, prog, manifest_name, policy_path, policy_def, 0,
                                manif_out, pol_out, bounds_out, err);
}

int target_manifest_t2_ex(const void *m, const IrProgram *prog,
                          const char *manifest_name,
                          const char *policy_path, const char *policy_def,
                          int is_s9, FILE *out, FILE *err) {
  T1Manifest manif;
  T2Bounds bounds;
  S5Policy pol;
  int need_pol = (policy_path != NULL || policy_def != NULL);
  int prep = t2_prepare_manifest_ex((const Machine *)m, prog, manifest_name,
                                    policy_path, policy_def, is_s9, &manif,
                                    need_pol ? &pol : NULL, &bounds, err);
  if (prep != 1) return prep < 0 ? 2 : 1;
  return t2_write_manifest_json_ex(&manif, &bounds, prog->func_count, is_s9, out, err);
}

int target_manifest_t2(const void *m, const IrProgram *prog,
                       const char *manifest_name,
                       const char *policy_path, const char *policy_def,
                       FILE *out, FILE *err) {
  return target_manifest_t2_ex(m, prog, manifest_name, policy_path, policy_def, 0, out, err);
}

int target_abi_t2_ex(const void *m, const IrProgram *prog,
                     const char *manifest_name, int is_s9, FILE *out, FILE *err) {
  T1Manifest manif;
  T2Bounds bounds;
  int prep = t2_prepare_manifest_ex((const Machine *)m, prog, manifest_name,
                                    NULL, NULL, is_s9, &manif, NULL, &bounds, err);
  if (prep != 1) return prep < 0 ? 2 : 1;
  return t2_write_abi_lines(out, err);
}

int target_abi_t2(const void *m, const IrProgram *prog,
                  const char *manifest_name, FILE *out, FILE *err) {
  return target_abi_t2_ex(m, prog, manifest_name, 0, out, err);
}
