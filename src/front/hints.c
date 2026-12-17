#include "front/json.h"
#include <string.h>

/* The first applicable instruction wins. A key ending in '_' covers a
   family of judgments. Keep narrower repairs before the shared ones. */
static const struct {
  const char *key, *hint;
} repairs[] = {
  {"USAGE", "Run langc check --json FILE with exactly one program path."},
  {"IO_SIZE", "Split the source into programs of at most 1048576 bytes each."},
  {"IO", "Check the file path and read permissions, then retry."},
  {"OOM", "Reduce the source or table size and nesting to fit the compiler arena."},
  {"LEX_NAT_RANGE", "Use a decimal Nat between 0 and 18446744073709551615."},
  {"LEX_CHAR", "Use ASCII tokens and separate a numeral from a following name."},
  {"PARSE_DEPTH", "Factor nested terms into smaller definitions or remove redundant parentheses."},
  {"PARSE_EXPECT", "Supply the expected token. Check binder parentheses, the type after : and the body after :=."},
  {"REFUSE_DATA", "Use an existing domain family or a finite sort in the program."},
  {"REFUSE_AXIOM", "Give a definition with a checked proof body."},
  {"REFUSE_REC", "Put dependencies first and express iteration with a bounded fold."},
  {"REFUSE_NAME", "Choose a fresh name distinct from earlier declarations, domain names and primitives."},
  {"NAME_UNKNOWN", "Check the spelling and move the definition before its first use."},
  {"DOMAIN_", "Check the family parameters and the number and types of constructor fields."},
  {"TYPE_REFL", "Normalize both equality endpoints and provide a proof connecting them if they differ."},
  {"TYPE_UNIVERSE", "Use a supported universe level and check the level of each component."},
  {"TYPE_ARITY", "Supply exactly the declared arguments in binder order."},
  {"TYPE_INFER", "Add an explicit type annotation to the ambiguous term or binder."},
  {"TYPE_NOT_FUNCTION", "Check the applied name and remove extra arguments or give it a function type."},
  {"TYPE_", "Compare the inferred type against the annotation and check each argument in order."},
  {"CHECK_DEPTH", "Split deep applications into smaller declarations."},
  {"EVAL_", "Reduce normalization depth and repeated work by naming smaller closed terms."},

  {"PATH_ENDPOINT", "Check the path body at i0 and i1 against the two stated endpoints."},
  {"PATH_MIDDLE", "Make the end of the first path agree with the start of the second."},
  {"PATH_APPLY", "Apply at to a checked path and an in-scope interval term."},
  {"PATH_", "Check the PathP family and both endpoint types in their dimension contexts."},
  {"DIM_LIMIT", "Reduce the number of simultaneously bound interval variables."},
  {"DIM_", "Check the dimension binders, substitutions and both interval expressions."},
  {"FACE_", "Check the face formula and restrict each side to the same support."},
  {"SYSTEM_", "Give well-typed sides covering the stated face and agreeing on every overlap."},
  {"COMP_", "Check the family, cap and agreement of the sides on their overlaps."},
  {"CUBE_LEVEL", "Check the universe level of the finite family and each endpoint."},
  {"CUBE_", "Check the dimension context and the expected finite type of the section."},
  {"GLUE_", "Check the equivalence on the support and agreement with the base on overlaps."},
  {"UA_", "Use a checked equivalence and match its source and target with the path endpoints."},
  {"EQUIV_", "Match fiber sizes and check the inverse and coherence tables point by point."},
  {"BINDER_", "Bind every argument in scope with its finite sort and the required arity."},
  {"FIBER_", "Supply one well-typed fiber for every rank of the base."},
  {"BAD_INDEX", "Use a rank below the bound and check that any list projection has a nonempty input."},
  {"BAD_TAG", "Select tag 0 or 1 and supply the matching sum payload."},
  {"CASE_", "Cover every constructor with a branch of the required payload and result type."},
  {"LIST_", "Declare a finite list grade and keep all lengths within that bound."},
  {"TABLE_", "Supply one in-range result per row of a bounded table."},
  {"FILTER_", "Use a predicate returning Flag on the element sort."},
  {"FOLD_", "Match the step and initial value to the accumulator sort."},
  {"MONAD_", "Match the carrier and element sorts on both sides of the bind."},
  {"FINITE_", "Reduce the cardinality of the finite products, sums or tables."},
  {"QUOT_", "Check the equivalence classes, representatives and agreement of maps on related inputs."},
  {"TRUNC_", "Use a propositional target and check agreement for every possible witness."},
  {"CELL_", "Check generator coverage, equation rows and preservation by each cell observer."},
  {"CO_", "Bound the observation depth and give the required labels, stop cases and successor steps."},
  {"PRESENTATION", "Give a checked presentation with the required finite carrier."},
  {"PRESENT_", "Check the finite presentation bound, representatives and generating equations."},
  {"OBS_", "Make the observation constant on each equivalence class."},
  {"MONOID_", "Check the table size, both unit laws and associativity on all triples."},
  {"HISTORY_", "Check the scan bound, generated letters, quotient product and both history readings."},
  {"KERNEL_WORK", "Reduce finite enumeration, dimension count or repeated normalization."},

  {"SAFETY_RANGE", "Bound the operands for every input or use a checked operation with an explicit refusal."},
  {"SAFETY_DIVISOR", "Prove a positive lower bound for the divisor or use checked division."},
  {"SAFETY_WORK", "Bound word folds by 64 and reduce nested iteration or repeated work."},
  {"SAFETY_FORM", "Move unsupported dynamic operations into a checked static judgment or a bounded scalar form."},
  {"SAFETY_TREE", "Replace the runtime tree fold with a finite table or a bounded scalar fold."},
  {"REFUSE_RUNTIME_TREE", "Use a bounded representation in place of a runtime tree."},
  {"SAFETY_CLOSURE", "Apply a known function body and keep functions out of runtime accumulators."},
  {"REFUSE_RUNTIME_CLOSURE", "Specialize the function before passing data to the runtime."},
  {"SAFETY_CODE", "Reduce the lowered code and use distinct, short scalar export names."},
  {"SAFETY_ENTRY", "Choose a certified scalar entry or a closed WordState by name."},
  {"SAFETY_STACK", "Reduce call, expression and binding depth."},
  {"SAFETY_MEMORY", "Reduce the frame, local count and sizes of intermediate values."},
  {"SAFETY_LAYOUT", "Use a bounded scalar entry signature with at most 16 parameters."},
  {"SAFETY_CASE", "Return compatible bounded scalars from every branch."},
  {"SAFETY_AFFINE", "Check ticket allocation, ownership and single use."},
  {"SAFETY_BYTE", "Check octet ranges, lengths and the request tag before decoding."},
  {"SAFETY_STATE", "Use a closed state with six member bits and a mask contained in the membership set."},
  {"SAFETY_ERASURE", "Keep proof data static and verify equal representation at both endpoints."},
  {"SAFETY_TYPE", "Match every operation to the required bounded operand types."},
  {"SAFETY_TRAP", "Eliminate the possible trap for every permitted input."},
  {"SAFETY_", "Recheck the source and regenerate the entry and its lowering evidence together."},

  {"FIELD_RANGE", "Supply the canonical field residue below the modulus."},
  {"BASE_PURPOSE", "Select a supported hash purpose for this operation."},
  {"BASE_REFUSAL", "Check the reply code before projecting a field value."},
  {"BASE_", "Match the expected block type, grade, byte length and capacity."},
  {"POLICY_DUPLICATE", "Use distinct public issuer identifiers and keys."},
  {"POLICY_", "Check threshold, issuer order, authority and possession evidence against the policy."},
  {"SITE_", "Check the site mode, identifiers and retention and leaf bounds."},
  {"REQUEST_", "Reduce the request fields and lengths to the admitted envelope."},
  {"PROTOCOL_", "Match the protocol frame width, field types and certified bounds."},
  {"VIEW_", "Use a view from the same site, policy and ledger context."},
  {"SHARE_", "Match the share to the selected public issuer and request context."},
  {"COMBINE_", "Check participant order, threshold and agreement on the public request."},
  {"ENV_", "Use an envelope within the supported size and field limits."},
  {"MANIFEST_TARGET", "Choose a manifest for the selected T1 or T2 target."},
  {"MANIFEST_BOUND", "Check each 32-bit cap against the target profile and its certified resource bounds."},
  {"MANIFEST_", "Select a checked Manifest and match its site, policy, verifier and target."},
  {"T1_", "Check the Wasm profile, entry set and module limits against the selected manifest."},
  {"T2_", "Check the EVM profile, verifier and gas and code limits against the selected manifest."}
};

const char *check_hint(const char *code) {
  size_t i;
  for (i = 0; i < sizeof repairs / sizeof *repairs; ++i) {
    const char *key = repairs[i].key;
    size_t n = strlen(key);
    if (!strncmp(key, code, n) && (key[n-1] == '_' || !code[n])) return repairs[i].hint;
  }
  return "Save a minimal public example and report the compiler diagnostic with its code.";
}
