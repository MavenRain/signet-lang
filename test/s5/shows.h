#ifndef SIGNET_TEST_SHOWS_H
#define SIGNET_TEST_SHOWS_H

#include "batch.h"

static void show(const Example *e, unsigned mask, const S4Digest *earlier, unsigned count,
                 S5View *v, S5Private *w) {
  S4Digest rows[S5_LEAVES];
  unsigned i;
  memset(v,0,sizeof *v);
  memset(w,0,sizeof *w);
  v->site = e->site;
  v->policy = e->p.id;
  v->message = e->opening.message;
  v->audience = e->site.program;
  v->challenge = e->p.root;
  w->request = e->request;
  w->opening = e->opening;
  examples(e,mask,&w->batch,&w->witnesses);
  assert(s5_combine(&e->p,&e->site,&e->request,mask,&w->batch,&w->witnesses,&w->cert));
  if (e->site.mode) {
    S4Path path;
    S4Tree tree;
    assert(count < e->site.leaves);
    for (i = 0; i < count; ++i) rows[i] = earlier[i];
    rows[count] = w->cert.record;
    v->count = count+1;
    tree = s5_key_tree(v->count);
    tree.purpose = H_CHECKPOINT;
    assert(s4_tree(tree,rows,v->count,count,&v->root,&path) == REPLY_OK);
    w->len = s4_path_bytes(&path,w->path,sizeof w->path);
    assert(w->len);
  }
}

#endif
