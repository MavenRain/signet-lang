#include "db/internal.h"
#include "editor/revision.h"
#include <stdlib.h>

/* Work outside the writer lock. Accept only the exact read snapshot.
   data_version detects intervening commits on other connections. */
int locked(Editor *e, const char *ns, Head old) {
  int version;
  Head now;
  if (!e->writable) return db_fail(e, "DB_READONLY", "need a writer");
#ifdef SIGNET_DB_TEST
  if (e->before_lock) e->before_lock(e);
#endif
  if (!run_sql(e, "BEGIN IMMEDIATE") ||
      !single(plain(e, "PRAGMA data_version"), &version) ||
      !check_schema(e) || !head_of(e, ns, &now)) return cancel(e);
  if (version != e->version || e->changes != sqlite3_total_changes64(e->db) ||
      now.rev != old.rev || now.stamp != old.stamp || now.count != old.count ||
      !digest_eq(now.id, old.id) || !digest_eq(now.root, old.root)) {
    db_fail(e, "DB_STALE", "snapshot changed before publication");
    return cancel(e);
  }
  return 1;
}

static int save_head(Editor *e, const Edit *edit, const Object *o, unsigned pos) {
  const char *ns = edit->ns;
  int rev = edit->result.version;
  const Decl *d = o->decl;
  Digest seal;
  if (!name_seal(e, ns, d->name, rev, rev, pos, o->hash, &seal)) return 0;
  if (!execute(query(e, "INSERT INTO members VALUES(?,?,?,?,?,?,?,?)", str(ns), num(rev),
                     num(pos), str(d->name), ID(o->hash), blob(o->links), num(d->line), num(d->col))) ||
      !check_verdicts(e, edit, o, pos, 1)) return 0;
  return execute(query(e, "INSERT INTO names VALUES(?,?,?,?,?,?)", str(ns), str(d->name),
                       num(rev), num(pos), num(rev), ID(seal)));
}

int publish(Editor *e, const Edit *edit, const Batch *b) {
  const Receipt *r = &edit->result;
  unsigned i;
  Rows prior;
  if (!locked(e, edit->ns, edit->old)) return 0;
  prior = query(e, "SELECT manifest FROM edits WHERE id=?", ID(r->id));
  if (step(&prior)) {
    if (same_bytes(data(&prior, 0), edit->manifest)) db_fail(e, "DB_STALE", "edit exists");
    else db_fail(e, "DB_COLLISION", "different manifest for this edit");
  }
  if (!finish(&prior)) return cancel(e);
  if (!execute(query(e, "INSERT INTO edits VALUES(?,?,?,?,?,?,?,?)", str(edit->ns),
                     num(r->version), ID(r->id), ID(edit->old.id), ID(r->before), ID(r->after),
                     num(b->count), blob(edit->manifest))) ||
      !execute(query(e, "DELETE FROM names WHERE ns=?", str(edit->ns)))) return cancel(e);
  for (i = 0; i < b->count; ++i)
    if (!check_object(e, b, i, 1) || !save_head(e, edit, b->items + i, i)) return cancel(e);
  if (!check_counts(e)) return cancel(e);
#ifdef SIGNET_DB_TEST
  if (e->before_commit) e->before_commit(e);
#endif
  return commit(e);
}

void editor_notices(Editor *e, FILE *out) {
  e->notice = out;
}

typedef struct Snapshot {
  Arena a;
  Batch *batch;
  Digest id;
  int stamp;
  char ns[SG_NAME+1];
} Snapshot;

static Snapshot *allocate_batch(Editor *e, const char *ns) {
  Snapshot *s = calloc(1, sizeof *s);
  if (!s) db_fail(e, "OOM", "no space for a checked snapshot");
  else {
    arena_init(&s->a, DB_ARENA);
    memcpy(s->ns, ns, strlen(ns)+1);
  }
  return s;
}

static void discard(Snapshot *s) {
  if (!s) return;
  arena_release(&s->a);
  free(s);
}

void forget_batch(Editor *e) {
  discard(e->cache);
  e->cache = NULL;
}

static const Batch *previous(Editor *e, const char *ns, Head old) {
  Snapshot *s = e->cache;
  if (s && !strcmp(ns, s->ns) && s->stamp == old.stamp && digest_eq(s->id, old.id))
    return s->batch;
  forget_batch(e);
  s = allocate_batch(e, ns);
  if (!s) return NULL;
  s->batch = load_batch(e, &s->a, ns, old.rev, old.count, 1);
  if (!s->batch) {
    discard(s);
    return NULL;
  }
  s->id = old.id;
  s->stamp = old.stamp;
  e->cache = s;
  return s->batch;
}

/* Each edge set already contains the transitive closure, including
   proof and body inspections. The join excludes historical callers.
   Mark each affected position once even for overlapping closures. */
static int reverse_closure(Editor *e, const Edit *edit, Revision *p) {
  unsigned i, work = 0;
  for (i = 0; i < edit->old.count; ++i) {
    const Object *o = p->old->items + i;
    Rows r;
    if (!p->prior[i].supplied) continue;
    r = query(e, "SELECT m.pos FROM edges x INDEXED BY reverse_edges"
              " JOIN members m ON x.src=m.h JOIN names n USING(ns,rev,pos)"
              " WHERE x.dst=? AND m.ns=? AND m.rev=?",
              ID(o->hash), str(edit->ns), num(edit->old.rev));
    while (step(&r)) {
      unsigned k = number(&r, 0);
      if (k >= edit->old.count || ++work > SG_GRAPH_WORK) {
        db_fail(e, "DB_LIMIT", "invalid position or graph work limit");
        break;
      }
      p->prior[k].affected = 1;
    }
    if (!finish(&r)) return 0;
  }
  return 1;
}

static Snapshot *candidate(Editor *e, Edit *edit, int expected, const char *source, size_t n) {
  const char *ns = edit->ns;
  Revision p = {0};
  Snapshot *s = NULL;
  if (!begin_read(e) || !head_of(e, ns, &edit->old)) goto fail;
  if (edit->old.stamp != expected) {
    db_fail(e, "DB_STALE", "expected the current namespace version");
    goto fail;
  }
  if (edit->old.count) {
    p.old = previous(e, ns, edit->old);
    if (!p.old) goto fail;
  }
  s = allocate_batch(e, ns);
  if (!s || !prepare_revision(&s->a, &p, source, n, &e->d) ||
      !reverse_closure(e, edit, &p) || !commit(e)) goto check_failed;
  s->batch = checked_revision(&s->a, &p, &e->d);
  if (!s->batch || !receipt(e, s->batch, edit)) goto check_failed;
  edit->result.parsed = p.parsed;
  edit->result.hashed = p.hashed;
  edit->result.replayed = s->batch->count;
  edit->result.reused = p.reused;
  return s;
check_failed:
  explain_failure(e, &p, edit, source, n);
fail:
  discard(s);
  cancel(e);
  return NULL;
}

/* Reproduce a refusal from the exact input and snapshot. Never call
   publish or emit a pending notice, even on a writable handle. */
int editor_explain(Editor *e, const char *ns, int version, const char *source, size_t n,
                   Digest key, Problem *out) {
  Edit edit = {.ns = ns};
  Snapshot *s = candidate(e, &edit, version, source, n);
  if (s) discard(s);
  else {
    Problem f;
    if (!editor_problem(e, &f) || !strcmp(e->d.code, "DB_STALE") ||
        digest_eq(e->problem_context, (Digest){{0}})) return 0;
    diag_init(&e->d);
    if (digest_eq(f.detail, key)) {
      *out = f;
      return 1;
    }
    e->problem = (Problem){0};
  }
  return db_fail(e, "DB_DETAIL", "no matching refusal for this input and snapshot");
}

int editor_edit(Editor *e, const char *ns, int expected, const char *source, size_t n, Receipt *r) {
  Edit edit = {.ns = ns};
  Snapshot *s;
  *r = (Receipt){0};
  if (!e->writable) {
    if (!begin_read(e)) return 0;
    db_fail(e, "DB_READONLY", "need a writer");
    return cancel(e);
  }
  s = candidate(e, &edit, expected, source, n);
  if (!s) return 0;
  *r = edit.result;
  if (e->notice) {
    char id[65];
    digest_hex(r->id, id);
    if (fprintf(e->notice, "pending %s\n", id) < 0 || fflush(e->notice)) {
      db_fail(e, "DB_NOTICE", "cannot report pending edit");
      goto fail;
    }
  }
  if (!publish(e, &edit, s->batch)) goto fail;
  s->id = r->id;
  s->stamp = r->version;
  forget_batch(e);
  e->cache = s;
  return 1;
fail:
  discard(s);
  return cancel(e);
}
