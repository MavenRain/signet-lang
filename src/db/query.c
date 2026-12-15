#include "db/internal.h"

/* Reconcile an uncertain reply only against checked, committed history.
   A later edit can have replaced the visible head in the meantime. */
int editor_reconcile(Editor *e, const char *ns, Digest id, Receipt *out) {
  Rows r;
  *out = (Receipt){0};
  if (!begin_read(e) || !valid_namespace(e, ns)) return cancel(e);
  r = query(e, "SELECT rev,before_root,after_root,manifest FROM edits WHERE ns=? AND id=?",
            str(ns), ID(id));
  if (!step(&r)) db_fail(e, "DB_UNCOMMITTED", "no such edit in this namespace");
  else {
    out->version = number(&r, 0);
    out->before = hash_at(&r, 1);
    out->after = hash_at(&r, 2);
    out->id = identify(CHECKPOINT_ID, data(&r, 3));
    if (!digest_eq(id, out->id)) db_fail(e, "DB_ROOT", "wrong edit identity");
  }
  if (!finish(&r)) return cancel(e);
  return commit(e);
}

int editor_version(Editor *e, const char *ns, int *version) {
  Head h;
  if (!begin_read(e) || !head_of(e, ns, &h)) return cancel(e);
  if (!commit(e)) return 0;
  *version = h.stamp;
  return 1;
}

static int snapshot(Editor *e, const char *ns, int version, Head *h) {
  if (!begin_read(e) || !head_of(e, ns, h)) return 0;
  if (version != h->stamp) return db_fail(e, "DB_STALE", "namespace version changed");
  return h->rev || db_fail(e, "DB_MISSING", "empty namespace");
}

static void label(Rows *r, char *dst) {
  const char *s = text_at(r, 0);
  if (!*s || strlen(s) > SG_NAME) db_fail(r->e, "DB_RECORD", "invalid name");
  else memcpy(dst, s, strlen(s)+1);
}

int editor_type(Editor *e, Arena *a, const char *ns, int version, const char *name,
                const Digest *history, Definition *out) {
  Rows r;
  Head h;
  *out = (Definition){0};
  if (!snapshot(e, ns, version, &h)) return cancel(e);
  if (!!name == !!history || (name && strlen(name) > SG_NAME)) {
    db_fail(e, "DB_QUERY", "need a name or a historical code hash");
    return cancel(e);
  }
  if (name)
    r = query(e, "SELECT n.name,m.h,o.t,o.syntax,t.normal,o.inferred,m.rev,m.line,m.col,o.code"
              " FROM names n JOIN members m USING(ns,rev,pos) JOIN objects o ON o.h=m.h"
              " JOIN types t ON t.t=o.t WHERE n.ns=? AND n.name=? AND n.rev=?",
              str(ns), str(name), num(h.rev));
  else
    r = query(e, "SELECT m.name,m.h,o.t,o.syntax,t.normal,o.inferred,m.rev,m.line,m.col,o.code"
              " FROM members m INDEXED BY history JOIN objects o ON o.h=m.h"
              " JOIN types t ON t.t=o.t WHERE m.ns=? AND m.h=?"
              " ORDER BY m.rev DESC,m.pos DESC LIMIT 1", str(ns), ID(*history));
  if (!step(&r)) db_fail(e, "DB_MISSING", "no such definition in this namespace");
  else {
    label(&r, out->name);
    out->hash = hash_at(&r, 1);
    out->type = hash_at(&r, 2);
    out->syntax = copy_blob(a, &r, 3);
    out->normal = copy_blob(a, &r, 4);
    out->inferred = copy_blob(a, &r, 5);
    out->version = number(&r, 6);
    out->line = number(&r, 7);
    out->col = number(&r, 8);
    out->code = copy_blob(a, &r, 9);
  }
  if (!finish(&r)) return cancel(e);
  return commit(e);
}

static TokenPage token(Editor *e, Arena *a, Head h, const char *ns, int kind,
                       const char *key, unsigned limit, unsigned offset) {
  Writer w = {.a = a, .d = &e->d};
  Rows labels;
  byte(&w, 3);
  field(&w, str(ns).value);
  put(&w, h.id.b, 32);
  put(&w, h.root.b, 32);
  u32(&w, h.rev);
  u32(&w, h.stamp);
  /* Two copies can rename a different name at the same version. */
  u32(&w, h.count);
  labels = query(e, "SELECT seal FROM names WHERE ns=? ORDER BY pos", str(ns));
  while (step(&labels)) {
    Digest seal = hash_at(&labels, 0);
    put(&w, seal.b, 32);
  }
  if (!finish(&labels)) return (TokenPage){0};
  byte(&w, kind);
  byte(&w, 1); /* Ascending binary name order. */
  field(&w, str(key).value);
  u32(&w, limit);
  u32(&w, offset);
  return (TokenPage){offset, identify(CHECKPOINT_ID, written(&w))};
}

/* A closure edge lets us choose the first direct edge on a real
   path. Each step goes back at least one declaration. */
static int explain(Editor *e, Arena *a, Hit *hit, Digest target, unsigned bound) {
  Digest src = hit->hash;
  hit->path = arena_alloc(a, bound * sizeof *hit->path);
  if (!hit->path) return db_fail(e, "OOM", "no space for dependency path");
  hit->path[hit->length++] = src;
  while (!digest_eq(src, target)) {
    Rows r;
    if (hit->length >= bound) return db_fail(e, "DB_GRAPH", "invalid path length");
    if (hit->length == 1 && (hit->terms || hit->types)) src = target;
    else {
      r = query(e, "SELECT x.dst FROM edges x WHERE x.src=? AND (x.terms>0 OR x.types>0)"
                " AND (x.dst=? OR EXISTS(SELECT 1 FROM edges y WHERE y.src=x.dst AND y.dst=?))"
                " ORDER BY x.dst LIMIT 1", ID(src), ID(target), ID(target));
      if (step(&r)) src = hash_at(&r, 0);
      else db_fail(e, "DB_GRAPH", "no direct step on this path");
      if (!finish(&r)) return 0;
    }
    hit->path[hit->length++] = src;
  }
  return 1;
}

static int page(Editor *e, Arena *a, Arena *tmp, const char *ns, Head h, int kind,
                const char *key, unsigned limit, const TokenPage *cursor, Page *out) {
  unsigned offset = cursor ? cursor->offset : 0;
  Digest target;
  Rows r;
  if (kind < CALLERS || kind > MATCH || !limit || limit > SG_PAGE || !key || !*key ||
      strlen(key) > (kind == MATCH ? SOURCE_MAX_BYTES : SG_NAME))
    return db_fail(e, "DB_PAGE", "invalid query or page size");
  if (cursor && (!offset || offset >= h.count || offset % limit ||
      !digest_eq(cursor->binding, token(e, tmp, h, ns, kind, key, limit, offset).binding)))
    return db_fail(e, "DB_CURSOR", "continuation does not match the query and snapshot");
  if (e->d.set) return 0;
  if (kind == MATCH) {
    Batch *b = load_batch(e, tmp, ns, h.rev, h.count, 1);
    Bytes normal;
    if (!b) return 0;
    normal = normalized_query(b, key);
    if (!normal.n) return 0;
    target = identify(TYPE_ID, normal);
    r = query(e, "SELECT normal FROM types WHERE t=?", ID(target));
    if (step(&r) && !same_bytes(normal, data(&r, 0)))
      db_fail(e, "DB_COLLISION", "different bytes for this signature");
    if (!finish(&r)) return 0;
    r = query(e, "SELECT n.name,m.h,o.t FROM objects o INDEXED BY by_type"
              " JOIN members m ON m.h=o.h JOIN names n USING(ns,rev,pos)"
              " WHERE o.t=? AND m.ns=? AND m.rev=?"
              " ORDER BY n.name COLLATE BINARY LIMIT ? OFFSET ?",
              ID(target), str(ns), num(h.rev), num(limit+1), num(offset));
  } else {
    r = query(e, "SELECT m.h FROM names n JOIN members m USING(ns,rev,pos)"
              " WHERE n.ns=? AND n.name=? AND n.rev=?", str(ns), str(key), num(h.rev));
    if (step(&r)) target = hash_at(&r, 0);
    else db_fail(e, "DB_MISSING", "no definition with this name");
    if (!finish(&r)) return 0;
    r = query(e, "SELECT n.name,m.h,o.t,x.kinds,x.terms,x.types FROM edges x"
              " INDEXED BY reverse_edges JOIN members m ON m.h=x.src"
              " JOIN names n USING(ns,rev,pos) JOIN objects o ON o.h=m.h"
              " WHERE x.dst=? AND m.ns=? AND m.rev=? AND (? OR x.terms>0)"
              " ORDER BY n.name COLLATE BINARY LIMIT ? OFFSET ?",
              ID(target), str(ns), num(h.rev), num(kind == DEPENDENTS), num(limit+1), num(offset));
  }
  while (step(&r)) {
    Hit *hit;
    if (out->count == limit) {
      out->next = token(e, tmp, h, ns, kind, key, limit, offset + limit);
      break;
    }
    hit = out->items + out->count++;
    label(&r, hit->name);
    hit->hash = hash_at(&r, 1);
    hit->type = hash_at(&r, 2);
    if (kind != MATCH) {
      hit->kinds = number(&r, 3);
      hit->terms = number(&r, 4);
      hit->types = number(&r, 5);
      if (!explain(e, a, hit, target, h.count)) break;
    }
  }
  if (cursor && !out->count) db_fail(e, "DB_CURSOR", "past the last page");
  return finish(&r);
}

int editor_page(Editor *e, Arena *a, const char *ns, int version, int kind, const char *key,
                unsigned limit, const TokenPage *cursor, Page *out) {
  Head h;
  Arena tmp;
  int ok;
  TokenPage saved = cursor ? *cursor : (TokenPage){0};
  *out = (Page){0};
  if (!snapshot(e, ns, version, &h)) return cancel(e);
  arena_init(&tmp, DB_ARENA);
  ok = page(e, a, &tmp, ns, h, kind, key, limit, cursor ? &saved : NULL, out);
  arena_release(&tmp);
  if (!ok) return cancel(e);
  return commit(e);
}
