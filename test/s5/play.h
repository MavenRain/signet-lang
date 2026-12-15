#ifndef SIGNET_TEST_PLAY_H
#define SIGNET_TEST_PLAY_H

#include "shows.h"
#include "steps.h"

typedef struct {
  Example e;
  S5View expected;
  S5Private private;
  S5Ledger phase[5],first;
  S5Command command;
  S5Witness witness;
  S5Host host;
} Play;

/* One reachable state of each phase. Open holds A and B. */
static void play(Play *a, unsigned mode) {
  Example *e = &a->e;
  S5Command *c = &a->command;
  S5Witness *w = &a->witness;
  S5Host *h = &a->host;
  S5Ledger *l = a->phase;
  S5Reply r;
  unsigned i;
  memset(a,0,sizeof *a);
  example(e,3,2,mode);
  show(e,3,NULL,0,&a->expected,&a->private);
  c->request = e->request;
  c->view = a->expected;
  c->claim = e->issue;
  c->cert = a->private.cert;
  c->batch = a->private.batch;
  w->keys = &a->private.witnesses;
  w->opening = &e->opening;
  w->local = &a->private;
  *h = (S5Host){7,9,&a->expected};
  assert(s5_start(&e->p,&e->site,l));
  c->op = S5_ISSUE;
  step(e,l,*h,c,w,S5_OK,&r);
  l[1] = r.after;
  c->op = S5_SHARE;
  for (i = 0; i < 3; ++i) {
    example_share(e,i,&c->share);
    w->key = e->members[i].witness;
    if (i == 2) break;
    step(e,l+1,*h,c,w,S5_OK,&r);
    if (!i) a->first = r.after;
    l[1] = r.after;
  }
  c->op = S5_COMBINE;
  step(e,l+1,*h,c,w,S5_OK,&r);
  l[2] = r.after;
  if (mode) assert(same_digest(l[2].checkpoint,a->expected.root));
  c->op = S5_ABORT;
  h->caller = 31;
  step(e,l+1,*h,c,w,S5_OK,&r);
  l[3] = r.after;
  c->op = S5_EXPIRE;
  h->height = 10;
  step(e,l+1,*h,c,w,S5_OK,&r);
  l[4] = r.after;
}

static inline void choose(Play *a, unsigned op) {
  a->command.op = op;
  a->host.height = op == S5_EXPIRE ? 10 : 9;
  a->host.caller = op == S5_ABORT ? 31 : 7;
  if (op == S5_VERIFY || op == S5_PRESENT)
    assert(s5_statement(&a->expected,&a->command.claim));
  else a->command.claim = a->e.issue;
}

#endif
