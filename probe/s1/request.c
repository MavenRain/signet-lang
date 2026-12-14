/* One request, two of three. All identifiers are synthetic integers.
   The flags stand for missing proof verifiers. No signing key is used. */
#ifdef NDEBUG
#error "assertions must stay enabled"
#endif
#include <assert.h>
#include <stdio.h>

enum Phase { EMPTY, OPEN, DONE, EXPIRED, ABORTED };
enum Op { ISSUE, SHARE, COMBINE, PRESENT, ABORT, EXPIRE, READ, INVALID };
enum Reply { OK, BAD_INPUT, WRONG_REQUEST, CLOSED, LATE, DUPLICATE,
             MISSING, NOT_MEMBER, BAD_PROOF, BAD_OPENING, EARLY, DENIED };
typedef struct { enum Phase phase; unsigned mask; } State;
typedef struct {
  enum Op op;
  unsigned request, root, commitment, signer, height;
  int proof_ok, opening_ok, authorized;
} Input;
typedef struct { State next; enum Reply reply; int event; } Output;
static Output step(State s, Input in);
static int same(State a, State b) { return a.phase == b.phase && a.mask == b.mask; }
static void refuse(State s, Input in, enum Reply why) {
  Output r = step(s,in);
  assert(why != OK && r.reply == why && same(s,r.next) && !r.event);
}
static void exhaustive(void);
static void key_policy(void);

int main(void) {
  State start = {EMPTY,0}, s, done;
  Input in = {ISSUE,7,17,23,0,5,1,1,0};
  Output r;
  refuse(start,in,DENIED);
  in.authorized = 1;
  r = step(start,in);
  assert(r.reply == OK && r.next.phase == OPEN && !r.next.mask);
  s = r.next;
  assert(same(step(s,in).next,s) && step(s,in).reply == OK);
  in.op = SHARE;
  s = step(s,in).next;
  assert(s.mask == 1);
  refuse(s,in,DUPLICATE);
  in.proof_ok = 0;
  refuse(s,in,DUPLICATE);
  in.op = COMBINE;
  refuse(s,in,MISSING);
  in.proof_ok = 1;
  refuse(s,in,MISSING);
  in.op = SHARE;
  in.signer = 1;
  in.commitment = 24;
  refuse(s,in,WRONG_REQUEST);
  in.commitment = 23; in.root = 18;
  refuse(s,in,WRONG_REQUEST);
  in.root = 17; in.request = 8;
  refuse(s,in,WRONG_REQUEST);
  in.request = 7; in.signer = 3; in.proof_ok = 0;
  refuse(s,in,NOT_MEMBER);
  in.proof_ok = 1;
  refuse(s,in,NOT_MEMBER);
  in.signer = 1; in.proof_ok = 0;
  refuse(s,in,BAD_PROOF);
  in.proof_ok = 1; in.height = 10;
  refuse(s,in,LATE);
  in.op = EXPIRE;
  r = step(s,in);
  assert(r.reply == OK && r.next.phase == EXPIRED);
  in.op = SHARE;
  refuse(r.next,in,CLOSED);
  in.height = 9; in.op = EXPIRE;
  refuse(s,in,EARLY);
  in.op = ABORT; in.authorized = 0;
  refuse(s,in,DENIED);
  in.authorized = 1;
  r = step(s,in);
  assert(r.reply == OK && r.next.phase == ABORTED);
  in.op = ISSUE;
  refuse(r.next,in,CLOSED);
  in.op = SHARE;
  s = step(s,in).next;
  assert(s.mask == 3);
  in.op = COMBINE;
  r = step(s,in);
  done = r.next;
  assert(r.reply == OK && r.event && done.mask == 3 && done.phase == DONE);
  refuse(done,in,CLOSED);
  in.op = SHARE;
  refuse(done,in,CLOSED);
  in.op = PRESENT; in.opening_ok = 0;
  refuse(done,in,BAD_OPENING);
  in.opening_ok = 1;
  r = step(done,in);
  assert(r.reply == OK && same(done,r.next) && !r.event);
  puts("AB complete once, AA refused, missing/mixed/late/bad proof/bad opening/abort OK");
  exhaustive();
  key_policy();
  puts("signature state model OK");
  return 0;
}

static int threshold(unsigned m) { return (m & (m-1)) != 0; }
static Output step(State s, Input in) {
  Output r = {s,OK,0};
  if (in.op == INVALID) r.reply = BAD_INPUT;
  else if (in.request != 7 || in.root != 17 || in.commitment != 23)
    r.reply = WRONG_REQUEST;
  else if (in.op == READ) return r;
  else if (in.op == PRESENT) {
    if (s.phase != DONE) r.reply = CLOSED;
    else if (!in.opening_ok) r.reply = BAD_OPENING;
    else if (!in.proof_ok) r.reply = BAD_PROOF;
  } else if (s.phase == EMPTY && in.op == ISSUE) {
    if (in.height >= 10) r.reply = LATE;
    else if (!in.authorized) r.reply = DENIED;
    else if (!in.proof_ok) r.reply = BAD_PROOF;
    else r.next.phase = OPEN;
  } else if (s.phase != OPEN) r.reply = CLOSED;
  else if (in.op == EXPIRE) {
    if (in.height < 10) r.reply = EARLY;
    else r.next.phase = EXPIRED;
  } else if (in.height >= 10) r.reply = LATE;
  else if (in.op == ABORT) {
    if (in.authorized) r.next.phase = ABORTED;
    else r.reply = DENIED;
  } else if (in.op == SHARE) {
    if (in.signer >= 3) r.reply = NOT_MEMBER;
    else if (s.mask & (1u << in.signer)) r.reply = DUPLICATE;
    else if (!in.proof_ok) r.reply = BAD_PROOF;
    else r.next.mask |= 1u << in.signer;
  } else if (in.op == COMBINE) {
    if (!threshold(s.mask)) r.reply = MISSING;
    else if (!in.proof_ok) r.reply = BAD_PROOF;
    else { r.next.phase = DONE; r.event = 1; }
  } else if (in.op == ISSUE) {
    if (!in.authorized) r.reply = DENIED;
    else if (!in.proof_ok) r.reply = BAD_PROOF;
  } else r.reply = BAD_INPUT;
  return r;
}
static void exhaustive(void) {
  unsigned i,m,op,signer,flags,count = 0,events = 0;
  for (i = EMPTY; i <= ABORTED; i++) for (m = 0; m < 8; m++) {
    State s = {(enum Phase)i,m};
    if ((i == EMPTY && m) || (i == DONE && !threshold(m))) continue;
    for (op = ISSUE; op <= INVALID; op++) for (signer = 0; signer <= 3; signer++)
      for (flags = 0; flags < 128; flags++) {
        Input in = {(enum Op)op, 7+(flags&1), 17+(flags&2), 23+(flags&4),
                    signer, 9+((flags>>3)&1), !!(flags&16), !!(flags&32), !!(flags&64)};
        Output r = step(s,in);
        if (r.reply != OK || op == READ || op == PRESENT)
          assert(same(s,r.next) && !r.event);
        assert(r.next.mask < 8 && (r.next.mask & m) == m);
        assert(r.event == (s.phase != DONE && r.next.phase == DONE));
        if (in.request == 7 && in.root == 17 && in.commitment == 23 && in.height < 10) {
          if (i == EMPTY && op == ISSUE && !in.authorized) assert(r.reply == DENIED);
          if (i == OPEN && op == SHARE && signer >= 3) assert(r.reply == NOT_MEMBER);
          if (i == OPEN && op == SHARE && signer < 3 && (m & (1u << signer)))
            assert(r.reply == DUPLICATE);
          if (i == OPEN && op == COMBINE && !threshold(m)) assert(r.reply == MISSING);
        }
        if (r.event) {
          assert(i == OPEN && op == COMBINE && threshold(m) && r.reply == OK);
          refuse(r.next,in,CLOSED);
          events++;
        }
        if (r.next.mask != m)
          assert(i == OPEN && op == SHARE && signer < 3 && in.proof_ok && in.height < 10);
        if (i >= DONE) assert(same(s,r.next));
        count++;
      }
  }
  assert(count == 118784 && events > 0);
  printf("state/input pairs=%u success events=%u\n",count,events);
}

/* A comparison model for the optional one-time design. A durable
   compare-and-set at a separate authority is an assumption here. */
typedef struct { unsigned epoch; int reserved; } Ledger;
static int take(Ledger *l, unsigned expected, int available) {
  if (!available || l->reserved || expected != l->epoch) return 0;
  l->reserved = 1;
  return 1;
}
static void key_policy(void) {
  Ledger live = {1,0}, backup = live;
  int ok;
  ok = take(&live,1,1); assert(ok);
  ok = take(&live,1,1); assert(!ok);
  ok = take(&live,backup.epoch,1); assert(!ok);
  ok = take(&backup,1,0); assert(!ok);
  /* An independent restored copy allows use twice. This is the counterexample. */
  ok = take(&backup,1,1); assert(ok);
  live.epoch = 2;
  live.reserved = 0;
  ok = take(&live,1,1); assert(!ok);
  ok = take(&live,2,1); assert(ok);
  puts("one-time model serialized reserve OK, isolated restore reused a leaf");
}
