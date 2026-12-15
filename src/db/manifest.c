#include "db/internal.h"
#include <limits.h>

int valid_namespace(Editor *e, const char *ns) {
  unsigned i;
  if (ns && *ns) {
    for (i = 0; i < SG_NAME && ns[i]; ++i) {
      char c = ns[i];
      if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
          (c < '0' || c > '9') && c != '_' && c != '-') break;
    }
    if (!ns[i]) return 1;
  }
  return db_fail(e, "DB_NAMESPACE", "need a short namespace of letters, digits, _ or -");
}

int head_of(Editor *e, const char *ns, Head *out) {
  Rows r;
  *out = (Head){0};
  if (!valid_namespace(e, ns)) return 0;
  r = query(e, "SELECT rev,id,after_root,members,(SELECT max(stamp) FROM names WHERE ns=?) "
            "FROM edits WHERE ns=? ORDER BY rev DESC LIMIT 1", str(ns), str(ns));
  if (step(&r)) {
    out->rev = number(&r, 0);
    out->id = hash_at(&r, 1);
    out->root = hash_at(&r, 2);
    out->count = (unsigned)number(&r, 3);
    out->stamp = number(&r, 4);
    if (!out->rev || !out->count || out->count > SG_DEFS || out->stamp < out->rev)
      db_fail(e, "DB_HEAD", "invalid namespace head");
  }
  return finish(&r);
}

/* The content root omits names. The edit manifest also commits to
   the labels and diagnostic positions at the time of publication. */
int receipt(Editor *e, const Batch *b, Edit *edit) {
  Writer root = {.a = b->machine.arena, .d = &e->d}, record = root;
  Receipt *r = &edit->result;
  unsigned i;
  if (edit->old.stamp >= INT_MAX)
    return db_fail(e, "DB_LIMIT", "namespace version exhausted");
  r->version = edit->old.stamp + 1;
  r->before = edit->old.root;
  byte(&root, 1);
  field(&root, str(edit->ns).value);
  u32(&root, b->count);
  for (i = 0; i < b->count; ++i) {
    const Object *o = b->items + i;
    put(&root, o->hash.b, 32);
    field(&root, o->links);
  }
  if (e->d.set) return 0;
  r->after = identify(STATE_ID, written(&root));
  byte(&record, 1);
  u32(&record, r->version);
  put(&record, edit->old.id.b, 32);
  put(&record, r->before.b, 32);
  put(&record, r->after.b, 32);
  field(&record, written(&root));
  for (i = 0; i < b->count; ++i) {
    const Decl *d = b->items[i].decl;
    field(&record, str(d->name).value);
    u32(&record, d->line);
    u32(&record, d->col);
  }
  if (e->d.set) return 0;
  edit->manifest = written(&record);
  r->id = identify(CHECKPOINT_ID, edit->manifest);
  return 1;
}

int name_seal(Editor *e, const char *ns, const char *name, int rev, int stamp,
              unsigned pos, Digest h, Digest *out) {
  unsigned char buf[256];
  Writer w = {.d = &e->d, .data = buf, .cap = sizeof buf};
  if (strlen(ns) > SG_NAME || strlen(name) > SG_NAME)
    return db_fail(e, "DB_HEAD", "name exceeds the limit");
  byte(&w, 2);
  field(&w, str(ns).value);
  field(&w, str(name).value);
  u32(&w, rev);
  u32(&w, stamp);
  u32(&w, pos);
  put(&w, h.b, 32);
  if (e->d.set) return 0;
  *out = identify(STATE_ID, written(&w));
  return 1;
}

static Digest verdict(Editor *e, const Receipt *r, const Object *o, unsigned pos, unsigned kind) {
  unsigned char buf[256];
  Writer w = {.d = &e->d, .data = buf, .cap = sizeof buf};
  byte(&w, 2);
  put(&w, r->id.b, 32);
  put(&w, r->before.b, 32);
  put(&w, r->after.b, 32);
  u32(&w, pos);
  u32(&w, kind);
  put(&w, o->hash.b, 32);
  put(&w, o->type.b, 32);
  put(&w, o->dependencies.b, 32);
  byte(&w, 1);
  return identify(EVIDENCE_ID, written(&w));
}

int check_verdicts(Editor *e, const Edit *edit, const Object *o, unsigned pos, int save) {
  unsigned kind;
  const Receipt *r = &edit->result;
  Rows rows = {.e = e};
  if (!save)
    rows = query(e, "SELECT kind,h,deps,checker,profile,passed,seal FROM verdicts"
                 " WHERE ns=? AND rev=? AND pos=? ORDER BY kind", str(edit->ns), num(r->version), num(pos));
  for (kind = PROOF; kind <= BOUNDS && !e->d.set; kind *= 2) {
    Digest seal;
    if (!(o->obligations & kind)) continue;
    seal = verdict(e, r, o, pos, kind);
    if (save) {
      if (!execute(query(e, "INSERT INTO verdicts VALUES(?,?,?,?,?,?,?,?,1,?)",
                         str(edit->ns), num(r->version), num(pos), num(kind), ID(o->hash),
                         ID(o->dependencies), num(SG_CHECKER), num(SG_PROFILE), ID(seal)))) return 0;
    } else if (!step(&rows) || number(&rows, 0) != (int)kind ||
               !digest_eq(hash_at(&rows, 1), o->hash) ||
               !digest_eq(hash_at(&rows, 2), o->dependencies) ||
               number(&rows, 3) != SG_CHECKER || number(&rows, 4) != SG_PROFILE ||
               number(&rows, 5) != 1 || !digest_eq(hash_at(&rows, 6), seal)) {
      diag_fail(&e->d, "DB_VERDICT", o->decl->name, "missing or stale obligation %u", kind);
    }
  }
  if (!save && step(&rows)) db_fail(e, "DB_VERDICT", "unexpected obligation");
  return finish(&rows);
}
