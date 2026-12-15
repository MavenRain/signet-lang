#include "db/internal.h"

/* Bound the whole retained history as well as a single live batch. */
int check_counts(Editor *e) {
  int ok;
  if (!single(query(e, "SELECT (SELECT count(*) FROM edits)<=? AND "
                   "(SELECT count(*) FROM members)<=? AND (SELECT count(*) FROM edges)<=? AND "
                   "(SELECT count(*) FROM objects)<=? AND (SELECT count(*) FROM types)<=? AND "
                   "(SELECT count(*) FROM verdicts)<=?",
                   num(DB_EDITS), num(DB_MEMBERS), num(DB_EDGES), num(DB_MEMBERS),
                   num(DB_MEMBERS), num(13 * DB_MEMBERS)), &ok)) return 0;
  return ok || db_fail(e, "DB_LIMIT", "retained history exceeds the profile");
}

Bytes copy_blob(Arena *a, Rows *r, int col) {
  Bytes src = data(r, col);
  unsigned char *p;
  if (!src.n) return (Bytes){0};
  p = arena_alloc(a, src.n);
  if (!p) {
    db_fail(r->e, "OOM", "no space for a row");
    return (Bytes){0};
  }
  memcpy(p, src.p, src.n);
  return (Bytes){p, src.n};
}

Batch *load_batch(Editor *e, Arena *a, const char *ns, int rev, unsigned n, int live) {
  Stored *rows;
  unsigned i = 0;
  Rows r;
  const char *q = live ?
    "SELECT m.pos,n.name,m.h,m.links,m.line,m.col,o.code FROM members m"
    " JOIN names n USING(ns,rev,pos) JOIN objects o ON o.h=m.h"
    " WHERE m.ns=? AND m.rev=? ORDER BY m.pos" :
    "SELECT m.pos,m.name,m.h,m.links,m.line,m.col,o.code FROM members m"
    " JOIN objects o ON o.h=m.h WHERE m.ns=? AND m.rev=? ORDER BY m.pos";
  if (!n || n > SG_DEFS) {
    db_fail(e, "DB_LIMIT", "invalid snapshot size");
    return NULL;
  }
  rows = arena_alloc(a, n * sizeof *rows);
  if (!rows) {
    db_fail(e, "OOM", "no space for the snapshot");
    return NULL;
  }
  r = query(e, q, str(ns), num(rev));
  while (step(&r)) {
    const char *name = text_at(&r, 1);
    Stored *o;
    if (i >= n || number(&r, 0) != (int)i || strlen(name) > SG_NAME) {
      db_fail(e, "DB_RECORD", "unexpected member, index or identifier");
      break;
    }
    o = rows + i++;
    o->name = arena_strndup(a, name, strlen(name));
    if (!o->name) db_fail(e, "OOM", "no space for name");
    o->hash = hash_at(&r, 2);
    o->links = copy_blob(a, &r, 3);
    o->line = number(&r, 4);
    o->col = number(&r, 5);
    o->code = copy_blob(a, &r, 6);
  }
  if (i != n) db_fail(e, "DB_RECORD", "incomplete snapshot");
  if (!finish(&r)) return NULL;
  return checked_records(a, rows, n, &e->d);
}

/* Verify exactly the heads of the latest complete edit. A rename can
   change a label and its stamp but cannot change a member or an edge. */
static int visible(Editor *e, const char *ns, Head last) {
  Rows r;
  Arena a;
  unsigned i = 0;
  Machine m;
  DeclList list;
  int ok;
  arena_init(&a, 32u << 20);
  if (!front_load(&a, "names", "", 0, &list, &e->d) || !check_program(&a, &list, &m, &e->d)) {
    arena_release(&a);
    return 0;
  }
  r = query(e, "SELECT n.pos,n.rev,n.stamp,n.name,m.name,n.seal,m.h FROM names n"
            " JOIN members m USING(ns,rev,pos) WHERE n.ns=? ORDER BY n.pos", str(ns));
  while (step(&r)) {
    Digest seal;
    int stamp = number(&r, 2);
    const char *name = text_at(&r, 3);
    if (number(&r, 0) != (int)i || number(&r, 1) != last.rev || stamp < last.rev ||
        (stamp == last.rev && strcmp(name, text_at(&r, 4))) ||
        !identifier(&a, name, &e->d) || front_name_owner(&m, name) ||
        !name_seal(e, ns, name, last.rev, stamp, i, hash_at(&r, 6), &seal) ||
        !digest_eq(seal, hash_at(&r, 5))) {
      db_fail(e, "DB_HEAD", "name does not match the checked snapshot");
      break;
    }
    ++i;
  }
  if (i != last.count) db_fail(e, "DB_HEAD", "missing namespace head");
  ok = finish(&r);
  arena_release(&a);
  return ok;
}

static int snapshot(Editor *e, Arena *a, Rows *r, const char *ns, Head *last) {
  int rev = number(r, 1);
  unsigned count = (unsigned)number(r, 6), i;
  Edit edit = {.ns = ns, .old = *last};
  Batch *b;
  if (rev <= last->rev || !digest_eq(hash_at(r, 3), last->id)
      || !digest_eq(hash_at(r, 4), last->root))
    return db_fail(e, "DB_ROOT", "broken parent or before root");
  edit.old.stamp = rev - 1;
  b = load_batch(e, a, ns, rev, count, 0);
  if (!b || !receipt(e, b, &edit)) return 0;
  if (!digest_eq(edit.result.id, hash_at(r, 2)) ||
      !digest_eq(edit.result.after, hash_at(r, 5)) ||
      !same_bytes(edit.manifest, data(r, 7)))
    return db_fail(e, "DB_ROOT", "edit identity, manifest or after root differs");
  for (i = 0; i < count; ++i)
    if (!check_object(e, b, i, 0) || !check_verdicts(e, &edit, b->items + i, i, 0)) return 0;
  *last = (Head){rev, rev, count, edit.result.id, edit.result.after};
  return 1;
}

int check_history_db(Editor *e) {
  char ns[SG_NAME + 1] = "";
  Head last = {0};
  Rows rows;
  int orphan;
  if (!check_counts(e)) return 0;
  if (!single(plain(e, "SELECT EXISTS(SELECT 1 FROM objects o WHERE NOT EXISTS"
                    "(SELECT 1 FROM members m WHERE m.h=o.h)) OR EXISTS"
                    "(SELECT 1 FROM types t WHERE NOT EXISTS(SELECT 1 FROM objects o WHERE o.t=t.t))"),
              &orphan)) return 0;
  if (orphan) return db_fail(e, "DB_RECORD", "unbound object or type");
  rows = plain(e, "SELECT ns,rev,id,parent,before_root,after_root,members,manifest"
               " FROM edits ORDER BY ns,rev");
  while (step(&rows)) {
    const char *next = text_at(&rows, 0);
    Arena a;
    int ok;
    if (!valid_namespace(e, next)) break;
    if (strcmp(next, ns)) {
      if (*ns && !visible(e, ns, last)) break;
      memcpy(ns, next, strlen(next) + 1);
      last = (Head){0};
    }
    arena_init(&a, DB_ARENA);
    ok = snapshot(e, &a, &rows, ns, &last);
    arena_release(&a);
    if (!ok) {
      db_fail(e, "DB_RECORD", "failed to replay a snapshot");
      break;
    }
  }
  return finish(&rows) && (!*ns || visible(e, ns, last));
}
