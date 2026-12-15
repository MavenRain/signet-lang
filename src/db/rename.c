#include "db/internal.h"
#include <limits.h>

static int available(Editor *e, const char *dest) {
  Machine m;
  DeclList list;
  Arena a;
  int ok;
  arena_init(&a, 32u << 20);
  ok = identifier(&a, dest, &e->d) && front_load(&a, "names", "", 0, &list, &e->d)
       && check_program(&a, &list, &m, &e->d);
  if (ok && front_name_owner(&m, dest))
    ok = diag_fail(&e->d, "REFUSE_NAME", dest, "reserved name");
  arena_release(&a);
  return ok;
}

/* Check both slots under the lock. The member never moves. */
int editor_rename(Editor *e, const char *ns, int version, const char *from,
                  Digest expected, const char *dest) {
  Head h;
  Rows r;
  Digest seal;
  unsigned pos = 0;
  if (!begin_read(e) || !head_of(e, ns, &h)) return cancel(e);
  if (!h.rev || version != h.stamp || !from || strlen(from) > SG_NAME) {
    db_fail(e, "DB_STALE", "expected a live name and the current version");
    return cancel(e);
  }
  if (!commit(e)) return 0;
  if (version == INT_MAX) return db_fail(e, "DB_LIMIT", "namespace version exhausted");
  if (!dest) return db_fail(e, "REFUSE_NAME", "missing destination");
  if (!available(e, dest) || !locked(e, ns, h)) return 0;
  r = query(e, "SELECT n.pos,m.h FROM names n JOIN members m USING(ns,rev,pos)"
            " WHERE n.ns=? AND n.name=? AND n.rev=?", str(ns), str(from), num(h.rev));
  if (!step(&r) || !digest_eq(expected, hash_at(&r, 1)))
    db_fail(e, "DB_STALE", "source does not have this hash");
  else pos = (unsigned)number(&r, 0);
  if (!finish(&r)) return cancel(e);
  r = query(e, "SELECT 1 FROM names WHERE ns=? AND name=?", str(ns), str(dest));
  if (step(&r)) db_fail(e, "DB_OCCUPIED", "destination is in use");
  if (!finish(&r) || !name_seal(e, ns, dest, h.rev, version+1, pos, expected, &seal)
      || !execute(query(e, "UPDATE names SET name=?,stamp=?,seal=?"
                        " WHERE ns=? AND name=? AND rev=? AND pos=?",
                        str(dest), num(version+1), ID(seal), str(ns), str(from),
                        num(h.rev), num(pos)))) return cancel(e);
  if (sqlite3_changes64(e->db) != 1) {
    db_fail(e, "DB_HEAD", "lost source name");
    return cancel(e);
  }
  return commit(e);
}
