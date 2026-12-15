#include "db/internal.h"

static int signature(Editor *e, const Object *o, int save) {
  Rows r = query(e, "SELECT normal FROM types WHERE t=?", ID(o->type));
  int present = step(&r);
  if (present && !same_bytes(data(&r, 0), o->normal))
    diag_fail(&e->d, "DB_COLLISION", o->decl->name, "TYPE matches different bytes");
  if (!finish(&r)) return 0;
  if (present) return 1;
  if (!save) return db_fail(e, "DB_RECORD", "missing signature");
  return execute(query(e, "INSERT INTO types VALUES(?,?)", ID(o->type), blob(o->normal)));
}

static int check_edges(Editor *e, const Batch *b, const Object *o, int save) {
  unsigned j;
  int count;
  if (!save && (!single(query(e, "SELECT count(*) FROM edges WHERE src=?", ID(o->hash)), &count)
      || count != (int)o->edges))
    return diag_fail(&e->d, "DB_GRAPH", o->decl->name, "wrong number of dependencies");
  for (j = 0; j < o->edges; ++j) {
    const Edge *edge = o->out + j;
    Digest dst = b->items[edge->target].hash;
    if (save) {
      if (!execute(query(e, "INSERT INTO edges VALUES(?,?,?,?,?)", ID(o->hash), ID(dst),
                         num(edge->kinds), num(edge->terms), num(edge->types)))) return 0;
    } else {
      Rows r = query(e, "SELECT kinds,terms,types FROM edges INDEXED BY reverse_edges"
                     " WHERE dst=? AND src=?", ID(dst), ID(o->hash));
      if (!step(&r) || number(&r, 0) != (int)edge->kinds ||
          number(&r, 1) != (int)edge->terms || number(&r, 2) != (int)edge->types)
        diag_fail(&e->d, "DB_GRAPH", o->decl->name, "edge differs from the checked graph");
      if (!finish(&r)) return 0;
    }
  }
  return 1;
}

int check_object(Editor *e, const Batch *b, unsigned pos, int save) {
  const Object *o = b->items + pos;
  Rows r;
  int present, count;
  if (!signature(e, o, save)) return 0;
  r = query(e, "SELECT code,syntax,inferred,t,deps,checks,evidence FROM objects WHERE h=?", ID(o->hash));
  present = step(&r);
  if (present) {
    if (!same_bytes(data(&r, 0), o->code))
      diag_fail(&e->d, "DB_COLLISION", o->decl->name, "CODE matches different bytes");
    else if (!same_bytes(data(&r, 1), o->syntax) || !same_bytes(data(&r, 2), o->inferred) ||
             !digest_eq(hash_at(&r, 3), o->type))
      diag_fail(&e->d, "DB_RECORD", o->decl->name, "type records disagree");
    else if (!digest_eq(hash_at(&r, 4), o->dependencies) ||
             number(&r, 5) != (int)o->obligations || !same_bytes(data(&r, 6), o->evidence))
      diag_fail(&e->d, "DB_VERDICT", o->decl->name, "evidence differs from replay");
  }
  if (!finish(&r)) return 0;
  if (!present) {
    if (!save) return db_fail(e, "DB_RECORD", "missing object");
    if (!execute(query(e, "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?)", ID(o->hash),
                       blob(o->code), blob(o->syntax), blob(o->inferred), ID(o->type),
                       ID(o->dependencies), num(o->obligations), blob(o->evidence)))) return 0;
  }
  if (!single(query(e, "SELECT count(*) FROM objects INDEXED BY by_type WHERE t=? AND h=?",
                    ID(o->type), ID(o->hash)), &count) || count != 1)
    return db_fail(e, "DB_RECORD", "missing signature index entry");
  return check_edges(e, b, o, !present);
}
