#include "kernel/block.h"
#include "t1/manifest.h"

const Code target_code = {.tag = SET_TARGET, .size = 2};

int manifest_name(const char *name) {
  static const char *const words[] = {
    "Target", "targetT1", "targetT2", "Manifest",
    "publicManifest", "policyManifest",
    "manifestDigest", "manifestTarget", "manifestSite", "manifestPolicy",
    "manifestRoot", "manifestMembers", "manifestThreshold", "manifestVerifier",
    "manifestInputCap", "manifestOutputCap", "manifestMemoryCap",
    "manifestStepCap", "manifestPermCap", "checksManifest"
  };
  unsigned i;
  for (i = 0; i < sizeof words / sizeof *words; ++i)
    if (!strcmp(name, words[i])) return 1;
  return 0;
}

int manifest_public_name(const char *name) {
  return manifest_name(name) && strcmp(name, "policyManifest") != 0;
}

int manifest_valid(Kernel *k, Slice bytes) {
  T1Manifest m;
  return charge(k, 5 * S4_PERM_COST + 4096) && t1_manifest_read(bytes, &m);
}

static int read_u32(Kernel *k, const Term *t, uint32_t *out) {
  const Cube *v = at_code(k, &nat_code, t);
  if (!v) return 0;
  if (v->data->points[0].value > UINT32_MAX)
    return KFAIL(k, "MANIFEST_BOUND", "expected an unsigned 32-bit value");
  *out = (uint32_t)v->data->points[0].value;
  return 1;
}

static int read_target(Kernel *k, const Term *t, uint32_t *out) {
  const Cube *v = at_code(k, &target_code, t);
  if (!v) return 0;
  *out = rank_of(v) == 0 ? T1_TARGET_WASM : T1_TARGET_EVM;
  return 1;
}

static int read_manifest(Kernel *k, const Term *t, T1Manifest *m) {
  Block b;
  return read_block(k, t, B_MANIFEST, &b) && charge(k, 5 * S4_PERM_COST + 4096)
    && t1_manifest_read((Slice){b.data, b.n}, m);
}

static int read_policy_block(Kernel *k, const Term *t, S5Policy *p) {
  Block b;
  const uint8_t *d;
  unsigned i;
  if (!read_block(k, t, B_POLICY, &b)) return 0;
  d = b.data;
  if (b.n < 84) return 0;
  p->n = s4_read32(d);
  if (!p->n || p->n > S4_LEAVES || b.n != 84 + 32 * p->n) return 0;
  p->rules = (S5Rules){s4_read32(d + 4), s4_read32(d + 8), s4_read32(d + 12), s4_read32(d + 16)};
  memcpy(p->root.b, d + 20, 32);
  memcpy(p->id.b, d + 52, 32);
  for (i = 0; i < p->n; ++i) memcpy(p->keys[i].b, d + 84 + 32 * i, 32);
  return 1;
}

static const Cube *pack_manifest(Kernel *k, const T1Manifest *spec) {
  T1Manifest m;
  uint8_t bytes[T1_MANIFEST_BYTES];
  if (!charge(k, 5 * S4_PERM_COST + 4096)) return NULL;
  if (!t1_manifest_build(spec, &m) || t1_manifest_pack(&m, bytes, sizeof bytes) != sizeof bytes) {
    KFAIL(k, "MANIFEST_BOUND", "manifest fields or bounds are outside the certified profile");
    return NULL;
  }
  return block(k, simple_shape(B_MANIFEST), REPLY_OK, bytes, sizeof bytes);
}

const Cube *manifest_term(Kernel *k, const Term *t) {
  const Term *a[12];
  const Term *h = head(t);
  T1Manifest m;
  if (named(t, "targetT1")) return scalar(k, &target_code, 0);
  if (named(t, "targetT2")) return scalar(k, &target_code, 1);
  if (args(t, "publicManifest", 12, a)) {
    Block site, pol, root, ver;
    memset(&m, 0, sizeof m);
    if (!read_target(k, a[0], &m.target) || !read_block(k, a[1], B_SITE, &site)
        || !s5_read_site((Slice){site.data, site.n}, &m.site)
        || !read_block(k, a[2], B_DIGEST, &pol) || !read_block(k, a[3], B_DIGEST, &root)
        || !read_u32(k, a[4], &m.n) || !read_u32(k, a[5], &m.t)
        || !read_block(k, a[6], B_DIGEST, &ver)
        || !read_u32(k, a[7], &m.input_cap) || !read_u32(k, a[8], &m.output_cap)
        || !read_u32(k, a[9], &m.memory_cap) || !read_u32(k, a[10], &m.step_cap)
        || !read_u32(k, a[11], &m.perm_cap)) return NULL;
    memcpy(m.policy.b, pol.data, 32);
    memcpy(m.root.b, root.data, 32);
    memcpy(m.verifier.b, ver.data, 32);
    return pack_manifest(k, &m);
  }
  if (args(t, "policyManifest", 9, a)) {
    Block site, ver;
    S5Policy p;
    memset(&m, 0, sizeof m);
    if (!read_target(k, a[0], &m.target) || !read_block(k, a[1], B_SITE, &site)
        || !s5_read_site((Slice){site.data, site.n}, &m.site)
        || !read_policy_block(k, a[2], &p) || !read_block(k, a[3], B_DIGEST, &ver)
        || !read_u32(k, a[4], &m.input_cap) || !read_u32(k, a[5], &m.output_cap)
        || !read_u32(k, a[6], &m.memory_cap) || !read_u32(k, a[7], &m.step_cap)
        || !read_u32(k, a[8], &m.perm_cap)) return NULL;
    m.policy = p.id;
    m.root = p.root;
    m.n = p.n;
    m.t = p.rules.t;
    memcpy(m.verifier.b, ver.data, 32);
    return pack_manifest(k, &m);
  }
  if (args(t, "checksManifest", 8, a)) {
    uint32_t target, n, thresh;
    Block site, pol, root, ver;
    S5Site s;
    S4Digest dp, dr, dv;
    if (!read_target(k, a[0], &target) || !read_block(k, a[1], B_SITE, &site)
        || !s5_read_site((Slice){site.data, site.n}, &s)
        || !read_block(k, a[2], B_DIGEST, &pol) || !read_block(k, a[3], B_DIGEST, &root)
        || !read_u32(k, a[4], &n) || !read_u32(k, a[5], &thresh)
        || !read_block(k, a[6], B_DIGEST, &ver) || !read_manifest(k, a[7], &m)) return NULL;
    memcpy(dp.b, pol.data, 32);
    memcpy(dr.b, root.data, 32);
    memcpy(dv.b, ver.data, 32);
    return scalar(k, &flag_code,
                  t1_manifest_matches(&m, target, &s, &dp, &dr, n, thresh, &dv));
  }
  if (args(t, "manifestDigest", 1, a) || args(t, "manifestTarget", 1, a)
      || args(t, "manifestSite", 1, a) || args(t, "manifestPolicy", 1, a)
      || args(t, "manifestRoot", 1, a) || args(t, "manifestMembers", 1, a)
      || args(t, "manifestThreshold", 1, a) || args(t, "manifestVerifier", 1, a)
      || args(t, "manifestInputCap", 1, a) || args(t, "manifestOutputCap", 1, a)
      || args(t, "manifestMemoryCap", 1, a) || args(t, "manifestStepCap", 1, a)
      || args(t, "manifestPermCap", 1, a)) {
    if (!read_manifest(k, a[0], &m)) return NULL;
    if (named(h, "manifestDigest"))
      return block(k, simple_shape(B_DIGEST), REPLY_OK, m.digest.b, 32);
    if (named(h, "manifestTarget"))
      return scalar(k, &target_code, m.target == T1_TARGET_WASM ? 0 : 1);
    if (named(h, "manifestSite")) {
      uint8_t sb[S5_SITE_BYTES];
      s5_pack_site(&m.site, sb);
      return block(k, simple_shape(B_SITE), REPLY_OK, sb, sizeof sb);
    }
    if (named(h, "manifestPolicy"))
      return block(k, simple_shape(B_DIGEST), REPLY_OK, m.policy.b, 32);
    if (named(h, "manifestRoot"))
      return block(k, simple_shape(B_DIGEST), REPLY_OK, m.root.b, 32);
    if (named(h, "manifestMembers")) return scalar(k, &nat_code, m.n);
    if (named(h, "manifestThreshold")) return scalar(k, &nat_code, m.t);
    if (named(h, "manifestVerifier"))
      return block(k, simple_shape(B_DIGEST), REPLY_OK, m.verifier.b, 32);
    if (named(h, "manifestInputCap")) return scalar(k, &nat_code, m.input_cap);
    if (named(h, "manifestOutputCap")) return scalar(k, &nat_code, m.output_cap);
    if (named(h, "manifestMemoryCap")) return scalar(k, &nat_code, m.memory_cap);
    if (named(h, "manifestStepCap")) return scalar(k, &nat_code, m.step_cap);
    return scalar(k, &nat_code, m.perm_cap);
  }
  KFAIL(k, "MANIFEST_FORM", "expected a complete manifest operation");
  return NULL;
}

int kernel_find_manifest(const Machine *m, const char *name, T1Manifest *out) {
  const Static *s;
  const char *want = name ? name : "manifest";
  if (!m || !out) return 0;
  if (m->kernel) {
    for (s = m->kernel->defs; s; s = s->prev) {
      const Cube *c;
      const Point *p;
      uint8_t buf[T1_MANIFEST_BYTES];
      if (!s->decl || strcmp(s->decl->name, want) != 0) continue;
      if (s->kind != STATIC_CUBE || s->arity || !s->cube || s->cube->type->tag != C_BLOCK
          || block_kind(s->cube->type->shape) != B_MANIFEST) return -1;
      c = s->cube;
      if (!c->data || c->data->count != 1) return -1;
      p = c->data->points;
      if (!p->parts || p->value != T1_MANIFEST_BYTES) return -1;
      /* Unpack using an isolated local Machine/Diag/Kernel with clean axis state. */
      {
        Machine lm = *m;
        Diag ld;
        Kernel k = *m->kernel;
        Block b;
        Term var = {0};
        diag_init(&ld);
        lm.diag = &ld;
        k.m = &lm;
        k.axes = 0;
        k.fixed = 0;
        k.depth = 0;
        k.locals = NULL;
        k.work = PROTOCOL_WORK;
        var.kind = TERM_VAR;
        var.name = s->decl->name;
        if (!read_block(&k, &var, B_MANIFEST, &b) || b.n != T1_MANIFEST_BYTES) return -1;
        memcpy(buf, b.data, T1_MANIFEST_BYTES);
      }
      return t1_manifest_read((Slice){buf, T1_MANIFEST_BYTES}, out) ? 1 : -1;
    }
  }
  {
    uint32_t i;
    for (i = 0; i < m->def_count; ++i)
      if (m->defs[i].name && strcmp(m->defs[i].name, want) == 0) return -1;
  }
  return 0;
}

int kernel_find_policy(const Machine *m, const char *name, S5Policy *out) {
  const Static *s;
  if (!m || !m->kernel || !name || !out) return 0;
  for (s = m->kernel->defs; s; s = s->prev) {
    if (!s->decl || strcmp(s->decl->name, name) != 0) continue;
    if (s->kind != STATIC_CUBE || s->arity || !s->cube || s->cube->type->tag != C_BLOCK
        || block_kind(s->cube->type->shape) != B_POLICY) return -1;
    {
      Machine lm = *m;
      Diag ld;
      Kernel k = *m->kernel;
      Term var = {0};
      diag_init(&ld);
      lm.diag = &ld;
      k.m = &lm;
      k.axes = 0;
      k.fixed = 0;
      k.depth = 0;
      k.locals = NULL;
      k.work = PROTOCOL_WORK;
      var.kind = TERM_VAR;
      var.name = s->decl->name;
      return read_policy_block(&k, &var, out) ? 1 : -1;
    }
  }
  return 0;
}
