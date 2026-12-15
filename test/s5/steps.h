#ifndef SIGNET_TEST_STEPS_H
#define SIGNET_TEST_STEPS_H

#include "examples.h"
#include "protocol/state.h"

static void step(const Example *e, const S5Ledger *before, S5Host h,
                 const S5Command *c, const S5Witness *w, S5Code code, S5Reply *out) {
  S5Ledger saved = *before;
  S5Code actual = s5_transition(&e->p,before,&h,c,w,out);
  if (actual != code) fprintf(stderr,"command %u expected %u got %u\n",
                              c->op,(unsigned)code,(unsigned)actual);
  assert(actual == code);
  assert(out->code == code && !memcmp(before,&saved,sizeof saved));
  assert(s5_ledger_valid(&e->p,&out->after));
  if (code != S5_OK) assert(!out->selected && !out->writes && !out->events);
  if (!out->writes) assert(!memcmp(before,&out->after,sizeof saved) && !out->events);
  if (!out->events) {
    S5Event empty = {0};
    assert(!memcmp(&empty,&out->event,sizeof empty));
  }
}

#endif
