#include "play.h"
#include "protocol/use.h"

static void check(unsigned mode) {
  S5Uses pool = {0},isolated = {0},reader = {0};
  Play a;
  S5Reply result;
  S5Ledger live,after;
  unsigned i;
  uint8_t data[32] = {1};
  Slice stream = {data,32};
  S5Opening fresh;
  S5Request another;
  play(&a,mode);
  choose(&a,S5_ISSUE);
  live = a.phase[0];
#define TRIAL() s5_trial(&pool,stream,&a.e.p,&live,&a.host,&a.command,&a.witness,&result)
  stream.n = 0;
  assert(TRIAL() == S5_NO_SOURCE && !result.writes && !result.events);
  stream.n = 31;
  assert(TRIAL() == S5_NO_SOURCE && !pool.count);
  stream.n = 32;
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_OK && pool.count == 2);
  live = result.after;
  assert(TRIAL() == S5_REUSED && !result.writes && !result.events);
  assert(!memcmp(&live,&result.after,sizeof live));
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_OK && !result.writes);
  assert(pool.count == 3);
  ++data[0];
  assert(s5_take(&pool,&a.e.request,&a.e.opening,(Slice){a.e.opening.coins,32}) == S5_REUSED);
  another = a.e.request;
  ++another.terms.id;
  assert(s5_bind(&another,&another.binding));
  assert(s5_take(&pool,&another,&a.e.opening,stream) == S5_REUSED);
  fresh = a.e.opening;
  fresh.coins[0] ^= 1;
  assert(s5_commit(&fresh,&another.terms.commitment) && s5_bind(&another,&another.binding));
  assert(s5_take(&pool,&another,&fresh,stream) == S5_ATTEMPTED);
  choose(&a,S5_SHARE);
  assert(TRIAL() == S5_REUSED);
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_OK);
  after = result.after;
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && !memcmp(&result.after,&after,sizeof after));
  live = after;
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_DUPLICATE);
  assert(TRIAL() == S5_REUSED);
  choose(&a,S5_PRESENT);
  live = a.phase[2];
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_OK);
  assert(TRIAL() == S5_REUSED);
  ++data[0];
  assert(TRIAL() == S5_ATTEMPTED && result.code == S5_OK);
  assert(s5_take(&reader,NULL,NULL,DIGEST(a.expected.challenge)) == S5_ATTEMPTED);
  assert(s5_take(&reader,NULL,NULL,DIGEST(a.expected.challenge)) == S5_REUSED);
  {
    S5Uses atomic = {0};
    S5Opening fresh2 = a.e.opening;
    S5Request req2 = a.e.request;
    uint8_t s0[32] = {99}, s1[32] = {100};
    fresh2.coins[0] ^= 2;
    req2.terms.id += 2;
    assert(s5_commit(&fresh2,&req2.terms.commitment) && s5_bind(&req2,&req2.binding));
    assert(s5_take(&atomic,&req2,&fresh2,(Slice){fresh2.coins,32}) == S5_REUSED);
    assert(!atomic.count && !atomic.openings);
    assert(s5_take(&atomic,NULL,NULL,(Slice){s0,32}) == S5_ATTEMPTED && atomic.count == 1);
    assert(s5_take(&atomic,&req2,&fresh2,(Slice){s0,32}) == S5_REUSED && atomic.count == 1);
    assert(s5_take(&atomic,&req2,&fresh2,(Slice){s1,32}) == S5_ATTEMPTED && atomic.count == 3);
    for (i = pool.count; i + 1 < S5_DRAWS; ++i) {
      ++data[0];
      assert(s5_take(&pool,NULL,NULL,stream) == S5_ATTEMPTED);
    }
    ++data[0];
    assert(pool.count == S5_DRAWS - 1);
    assert(s5_take(&pool,&req2,&fresh2,stream) == S5_NO_ROOM && pool.count == S5_DRAWS - 1);
    assert(s5_take(&pool,NULL,NULL,stream) == S5_ATTEMPTED && pool.count == S5_DRAWS);
  }
  ++data[0];
  assert(s5_take(&pool,NULL,NULL,stream) == S5_NO_ROOM);
  assert(s5_take(&isolated,NULL,NULL,stream) == S5_ATTEMPTED);
  memset(&isolated,0,sizeof isolated);
  assert(s5_take(&isolated,NULL,NULL,stream) == S5_ATTEMPTED);
#undef TRIAL
}

int main(void) {
  check(0);
  check(1);
  puts("S5 draw controls: both modes, 32 uses, retry, rejection, challenge and restore limit");
  return 0;
}
