#include "kernel/steps.h"
#include "protocol/partial.h"
#include "protocol/use.h"

int protocol_name(const char *name) {
  static const char *const names[] = {
    "holdsKey", "Policy", "registerSet", "members", "memberKey", "memberAt",
    "memberCount", "thresholdOf", "policyRoot", "policyDigest", "allowsIssuer",
    "Site", "chainSite", "offlineSite", "Request", "requestFor", "requestDigest",
    "issueDigest", "abortDigest", "checksIssue", "Share", "shareRelation",
    "checksShare", "responseDigest", "shareDigest",
    "Certificate", "partials", "usingShare", "combineSet", "checksCertificate",
    "signerMask", "evidenceDigest", "combineDigest", "recordDigest",
    "View", "chainView", "offlineView", "presentationDigest", "checksPresentation",
    "chainWitness", "offlineWitness", "freshTrials", "trials", "blindTrial", "proofTrial",
    "instanceDigest", "hasQuorum", "checksDelivery", "delivered"
  };
  unsigned i;
  for (i = 0; i < sizeof names/sizeof *names; ++i)
    if (!strcmp(name,names[i])) return 1;
  return step_name(name);
}

unsigned protocol_kind(const Term *t) {
  if (named(t,"Policy")) return B_POLICY;
  if (named(t,"Site")) return B_SITE;
  if (named(t,"Request")) return B_REQUEST;
  if (named(t,"Share")) return B_SHARE;
  if (named(t,"Certificate")) return B_CERTIFICATE;
  if (named(t,"View")) return B_VIEW;
  if (named(t,"Ledger")) return B_LEDGER;
  if (named(t,"Step")) return B_STEP;
  return 0;
}

/* Only registerSet constructs this observation. Its public projection
   contains neither enrollment witnesses nor their proof data. */
static int unpack_policy(Slice b, S5Policy *p) {
  const uint8_t *d = b.data;
  unsigned i;
  if (!d || b.n < 84) return 0;
  p->n = s4_read32(d);
  if (!p->n || p->n > S4_LEAVES || b.n != 84+32*p->n) return 0;
  p->rules = (S5Rules){s4_read32(d+4),s4_read32(d+8),s4_read32(d+12),s4_read32(d+16)};
  memcpy(p->root.b,d+20,32);
  memcpy(p->id.b,d+52,32);
  for (i = 0; i < p->n; ++i) memcpy(p->keys[i].b,d+84+32*i,32);
  return 1;
}

static unsigned policy_cost(unsigned n) {
  /* One permutation per leaf or pad, two per node and two for POLICY. */
  return 3*(1u << s5_key_tree(n).depth)*S4_PERM_COST + 8192;
}

int protocol_valid(Kernel *k, unsigned kind, Slice bytes) {
  S5Policy p;
  S5Site s;
  S5Request r;
  if (kind == B_POLICY) return unpack_policy(bytes,&p) && charge(k,policy_cost(p.n))
    && s5_policy_valid(&p);
  if (kind == B_SITE) return s5_read_site(bytes,&s);
  if (kind == B_REQUEST) return charge(k,7*S4_PERM_COST) && s5_read_request(bytes,&r);
  if (kind == B_SHARE) {
    S5Share share;
    return s5_read_share(bytes,&share) && share.index == s4_read32(share.path+24);
  }
  if (kind == B_CERTIFICATE) {
    S5Certificate c;
    return charge(k,18*S4_PERM_COST) && s5_read_certificate(bytes,&c);
  }
  if (kind == B_VIEW) {
    S5View v;
    return s5_read_view(bytes,&v);
  }
  if (kind == B_LEDGER || kind == B_STEP) return ledger_shape(k,kind,bytes);
  return 0;
}

static int number(Kernel *k, const Term *t, uint32_t *out) {
  const Cube *v = at_code(k,&nat_code,t);
  if (!v) return 0;
  if (v->data->points[0].value > UINT32_MAX)
    return KFAIL(k,"PROTOCOL_WIDTH","expected an unsigned 32-bit value");
  *out = (uint32_t)v->data->points[0].value;
  return 1;
}

static int read_policy(Kernel *k, const Term *t, S5Policy *p) {
  Block b;
  return read_block(k,t,B_POLICY,&b) && unpack_policy((Slice){b.data,b.n},p);
}

static const Cube *policy_result(Kernel *k, const S5Policy *p) {
  uint8_t d[84+32*S4_LEAVES];
  unsigned i;
  s4_u32(d,p->n);
  s4_u32(d+4,p->rules.registrar);
  s4_u32(d+8,p->rules.issuer);
  s4_u32(d+12,p->rules.other);
  s4_u32(d+16,p->rules.t);
  memcpy(d+20,p->root.b,32);
  memcpy(d+52,p->id.b,32);
  for (i = 0; i < p->n; ++i) memcpy(d+84+32*i,p->keys[i].b,32);
  return block(k,simple_shape(B_POLICY),REPLY_OK,d,84+32*p->n);
}

static const Cube *registration(Kernel *k, const Term **a) {
  const Term **list, *member[3];
  S5Member *m;
  S5Rules r;
  S5Policy p;
  unsigned n,i;
  uint32_t caller;
  S5Registration result;
  static const char *const errors[] = {"", "POLICY_LIMIT", "POLICY_AUTHORITY",
    "POLICY_ISSUERS", "POLICY_INDEX", "POLICY_DUPLICATE", "POLICY_POSSESSION"};
  if (!number(k,a[0],&r.registrar) || !number(k,a[1],&caller)
      || !number(k,a[2],&r.issuer) || !number(k,a[3],&r.other)
      || !number(k,a[4],&r.t) || !items(k,a[5],"members",&n,&list)) return NULL;
  if (!n || n > S4_LEAVES) {
    KFAIL(k,"POLICY_LIMIT","give 1 to 16 members");
    return NULL;
  }
  m = kalloc(k,n*sizeof *m);
  if (!m) return NULL;
  for (i = 0; i < n; ++i) {
    Block key, w;
    if (!args(list[i],"memberKey",3,member)) {
      KFAIL(k,"PROTOCOL_FORM","give the index, key and witness");
      return NULL;
    }
    if (!number(k,member[0],&m[i].index) || !read_block(k,member[1],B_DIGEST,&key)
        || !read_block(k,member[2],B_KEY,&w)) return NULL;
    memcpy(m[i].key.b,key.data,32);
    m[i].witness = (Slice){w.data,w.n};
  }
  if (!charge(k,policy_cost(n)+n*S4_PERM_COST)) return NULL;
  result = s5_register(r,caller,m,n,&p);
  if (result != REG_OK) {
    KFAIL(k,errors[result],"invalid registration");
    return NULL;
  }
  return policy_result(k,&p);
}

static const Cube *site_term(Kernel *k, const Term **a, unsigned chain) {
  S5Site s = {0};
  Block program;
  uint8_t bytes[S5_SITE_BYTES];
  if (!read_block(k,a[0],B_DIGEST,&program) || (chain && !number(k,a[1],&s.chain))
      || !number(k,a[1+chain],&s.contract) || !number(k,a[2+chain],&s.retained)
      || !number(k,a[3+chain],&s.leaves)) return NULL;
  memcpy(s.program.b,program.data,32);
  s.mode = chain;
  if (!s5_site_valid(&s)) {
    KFAIL(k,"SITE_BOUND","invalid instance or capacity");
    return NULL;
  }
  s5_pack_site(&s,bytes);
  return block(k,simple_shape(B_SITE),REPLY_OK,bytes,sizeof bytes);
}

static int read_site(Kernel *k, const Term *t, S5Site *s) {
  Block b;
  return read_block(k,t,B_SITE,&b) && s5_read_site((Slice){b.data,b.n},s);
}

static int read_request(Kernel *k, const Term *t, S5Request *r) {
  Block b;
  /* read_block already ran the full request check on these bytes. */
  return read_block(k,t,B_REQUEST,&b) && s5_parse_request((Slice){b.data,b.n},r);
}

static int read_opening(Kernel *k, const Term *t, S5Opening *o) {
  Block b;
  if (!read_block(k,t,B_OPENING,&b)) return 0;
  memcpy(o->message.b,b.data,32);
  memcpy(o->coins,b.data+32,32);
  return 1;
}

static const Cube *request_term(Kernel *k, const Term **a) {
  S5Site s;
  S5Request r;
  S5Policy p;
  S5Terms terms;
  Block c;
  uint8_t bytes[S5_REQUEST_BYTES];
  if (!read_policy(k,a[0],&p) || !read_site(k,a[1],&s)
      || !number(k,a[2],&terms.issuer) || !number(k,a[3],&terms.id)
      || !number(k,a[4],&terms.expiry) || !number(k,a[5],&terms.aborter)
      || !read_block(k,a[6],B_COMMITMENT,&c)
      || !charge(k,policy_cost(p.n)+7*S4_PERM_COST)) return NULL;
  memcpy(terms.commitment.b,c.data,32);
  if (!s5_request(&p,&s,&terms,&r)) {
    KFAIL(k,"REQUEST_BOUND","invalid request fields");
    return NULL;
  }
  s5_pack_request(&r,bytes);
  return block(k,simple_shape(B_REQUEST),REPLY_OK,bytes,sizeof bytes);
}

static const Cube *issue_term(Kernel *k, const Term **a) {
  S5Site s;
  S5Request r;
  S5Policy p;
  S5Opening o;
  S4Digest claim;
  Block b;
  uint32_t caller;
  if (!read_policy(k,a[0],&p) || !read_site(k,a[1],&s) || !read_request(k,a[2],&r)
      || !number(k,a[3],&caller) || !read_opening(k,a[4],&o)
      || !read_block(k,a[5],B_DIGEST,&b)) return NULL;
  if (caller != r.terms.issuer || !s5_allows(&p,caller)) return scalar(k,&flag_code,0);
  if (!charge(k,policy_cost(p.n)+21*S4_PERM_COST)) return NULL;
  memcpy(claim.b,b.data,32);
  return scalar(k,&flag_code,s5_check_issue(&p,&s,&r,caller,&o,&claim));
}

static int read_share(Kernel *k, const Term *t, S5Share *s) {
  Block b;
  return read_block(k,t,B_SHARE,&b) && s5_read_share((Slice){b.data,b.n},s);
}

static const Cube *share_term(Kernel *k, const Term **a, int check) {
  S5Policy p;
  S5Request r;
  S5Share s;
  Block w,path;
  S4Digest receipt;
  uint32_t i;
  unsigned n;
  uint8_t data[S5_SHARE_MAX];
  if (!read_policy(k,a[0],&p) || !read_request(k,a[1],&r)) return NULL;
  if (check) {
    if (!read_block(k,a[2],B_KEY,&w) || !read_share(k,a[3],&s)
        || !charge(k,policy_cost(p.n)+50*S4_PERM_COST)) return NULL;
    return scalar(k,&flag_code,s5_check_share(&p,&r.site,&r,&s,(Slice){w.data,w.n},&receipt));
  }
  if (!number(k,a[2],&i) || !read_block(k,a[3],B_PATH,&path)
      || !read_block(k,a[4],B_KEY,&w) || !charge(k,policy_cost(p.n)+43*S4_PERM_COST))
    return NULL;
  if (!s5_share_relation(&p,&r,i,(Slice){path.data,path.n},(Slice){w.data,w.n},&s)
      || !(n = s5_pack_share(&s,data,sizeof data))) {
    KFAIL(k,"SHARE_RELATION","check policy, member, path and key witness");
    return NULL;
  }
  return block(k,simple_shape(B_SHARE),REPLY_OK,data,n);
}

static int read_certificate(Kernel *k, const Term *t, S5Certificate *c) {
  Block b;
  /* protocol_valid checks all three bindings before read_block returns. */
  return read_block(k,t,B_CERTIFICATE,&b) && s5_parse_certificate((Slice){b.data,b.n},c);
}

static int read_batch(Kernel *k, const Term *t, S5Batch *b, S5Witnesses *w) {
  const Term **list,*a[2];
  unsigned i,n;
  if (!items(k,t,"partials",&n,&list)) return 0;
  if (n > S4_LEAVES) return KFAIL(k,"PROTOCOL_LIMIT","too many shares");
  b->count = n;
  for (i = 0; i < n; ++i) {
    Block witness;
    if (!args(list[i],"usingShare",2,a))
      return KFAIL(k,"PROTOCOL_FORM","give the share and the key witness");
    if (!read_share(k,a[0],&b->parts[i]) || !read_block(k,a[1],B_KEY,&witness)) return 0;
    w->at[i] = (Slice){witness.data,witness.n};
  }
  return 1;
}

static const Cube *combine_term(Kernel *k, const Term **a, int check) {
  S5Policy p;
  S5Request r;
  S5Certificate c;
  S5Batch *parts = kalloc(k,sizeof *parts);
  S5Witnesses w;
  uint32_t mask = 0;
  uint8_t data[S5_CERT_MAX];
  unsigned n;
  if (!parts || !read_policy(k,a[0],&p) || !read_request(k,a[1],&r)
      || !(check ? read_certificate(k,a[2],&c) : number(k,a[2],&mask))
      || !read_batch(k,a[3],parts,&w)
      /* Shared context, instance, ISSUE and certificate cost 7+2+3+18.
         Each path is compared in full. KEY, RESPONSE, SHARE and PARTIAL
         add at most 1+2+10+7 permutations per member. */
      || !charge(k,policy_cost(p.n)+(30+20*parts->count)*S4_PERM_COST)) return NULL;
  if (check) return scalar(k,&flag_code,s5_verify_certificate(&p,&r.site,&r,&c,parts,&w));
  if (!s5_combine(&p,&r.site,&r,mask,parts,&w,&c)
      || !(n = s5_pack_certificate(&c,data,sizeof data))) {
    KFAIL(k,"COMBINE_RELATION","check all selected shares in order");
    return NULL;
  }
  return block(k,simple_shape(B_CERTIFICATE),REPLY_OK,data,n);
}

static int read_digest(Kernel *k, const Term *t, S4Digest *d) {
  Block b;
  if (!read_block(k,t,B_DIGEST,&b)) return 0;
  memcpy(d->b,b.data,32);
  return 1;
}

static int read_view(Kernel *k, const Term *t, S5View *v) {
  Block b;
  return read_block(k,t,B_VIEW,&b) && s5_read_view((Slice){b.data,b.n},v);
}

static const Cube *view_term(Kernel *k, const Term **a, unsigned chain) {
  S5View v = {0};
  uint8_t b[S5_VIEW_MAX];
  unsigned n;
  if (!read_site(k,a[0],&v.site) || !read_digest(k,a[1],&v.policy)
      || !read_digest(k,a[2],&v.message) || !read_digest(k,a[3],&v.audience)
      || !read_digest(k,a[4],&v.challenge)) return NULL;
  if (chain) {
    Block root;
    if (!read_block(k,a[5],B_ROOT,&root)) return NULL;
    v.count = block_grade(root.shape);
    if (root.shape != block_shape(B_ROOT,v.count,H_CHECKPOINT,s5_key_tree(v.count).depth)) {
      KFAIL(k,"VIEW_CONTEXT","use a checkpoint with the least depth");
      return NULL;
    }
    memcpy(v.root.b,root.data,32);
  }
  if (v.site.mode != chain || !(n = s5_pack_view(&v,b,sizeof b))) {
    KFAIL(k,"VIEW_CONTEXT","check mode and batch size");
    return NULL;
  }
  return block(k,simple_shape(B_VIEW),REPLY_OK,b,n);
}

static int read_private(Kernel *k, const Term *t, S5Policy *p, S5Private *w) {
  const Term *a[6];
  int chain = args(t,"chainWitness",6,a);
  if (!chain && !args(t,"offlineWitness",5,a))
    return KFAIL(k,"PROTOCOL_FORM","give a private relation witness");
  if (!read_policy(k,a[0],p) || !read_request(k,a[1],&w->request)
      || !read_opening(k,a[2],&w->opening) || !read_certificate(k,a[3],&w->cert)
      || !read_batch(k,a[4],&w->batch,&w->witnesses)) return 0;
  w->len = 0;
  if (chain) {
    Block path;
    if (!read_block(k,a[5],B_PATH,&path)) return 0;
    w->len = path.n;
    memcpy(w->path,path.data,path.n);
  }
  return 1;
}

static const Cube *presentation_term(Kernel *k, const Term **a) {
  S5View expected,given;
  S4Digest claim;
  S5Private *w = kalloc(k,sizeof *w);
  S5Policy p;
  if (!w || !read_view(k,a[0],&expected) || !read_view(k,a[1],&given)
      || !read_digest(k,a[2],&claim) || !read_private(k,a[3],&p,w)
      /* Add two for COMMIT, seven for the statement and at most five
         for a checkpoint path of depth at most two. */
      || !charge(k,policy_cost(p.n)+(44+20*w->batch.count)*S4_PERM_COST)) return NULL;
  return scalar(k,&flag_code,s5_presentation(&p,&expected,&given,&claim,w) == S5_OK);
}

static const Cube *trial_term(Kernel *k, const Term *t) {
  const Term **list,*a[3];
  S5Uses *pool;
  unsigned n,i;
  int ok = 1;
  if (!items(k,t,"trials",&n,&list)) return NULL;
  if (!n || n > 16) {
    KFAIL(k,"PROTOCOL_LIMIT","give 1 to 16 trial attempts");
    return NULL;
  }
  pool = kalloc(k,sizeof *pool);
  if (!pool) return NULL;
  memset(pool,0,sizeof *pool);
  for (i = 0; i < n; ++i) {
    Block draw;
    S5Request r;
    S5Opening o;
    int blind = args(list[i],"blindTrial",3,a);
    if (!blind && !args(list[i],"proofTrial",1,a)) {
      KFAIL(k,"PROTOCOL_FORM","give a proof or blind trial");
      return NULL;
    }
    if ((blind && (!read_request(k,a[0],&r) || !read_opening(k,a[1],&o)))
        || !read_block(k,a[blind ? 2 : 0],B_BYTES,&draw)
        || !charge(k,(blind ? 11 : 1)*S4_PERM_COST+4096)) return NULL;
    if (s5_take(pool,blind ? &r : NULL,blind ? &o : NULL,(Slice){draw.data,draw.n})
        != S5_ATTEMPTED) ok = 0;
  }
  return scalar(k,&flag_code,ok);
}

static const Cube *start_term(Kernel *k, const Term **a) {
  S5Ledger *l = kalloc(k,sizeof *l);
  S5Policy p;
  S5Site s;
  if (!l || !read_policy(k,a[0],&p) || !read_site(k,a[1],&s)
      || !charge(k,policy_cost(p.n)+18*S4_PERM_COST) || !s5_start(&p,&s,l)) return NULL;
  return ledger_value(k,l);
}

static const Cube *command_bytes(Kernel *k, const Term **a, unsigned op) {
  S5Command *c = kalloc(k,sizeof *c);
  uint8_t bytes[540];
  unsigned n,cap = op == S5_READ ? 100 : op == S5_ABORT ? 212 : 540;
  if (!c) return NULL;
  memset(c,0,sizeof *c);
  c->op = op;
  if (op == S5_READ) {
    if (!read_site(k,a[0],&c->request.site) || !read_digest(k,a[1],&c->request.policy)
        || !number(k,a[2],&c->request.terms.issuer) || !number(k,a[3],&c->request.terms.id))
      return NULL;
  } else if (op == S5_ABORT) {
    if (!read_request(k,a[0],&c->request)) return NULL;
  } else {
    if (!read_request(k,a[0],&c->request) || !read_share(k,a[2],&c->share)
        || !number(k,a[1],&c->share.index)) return NULL;
  }
  n = s5_pack_command(c,bytes,cap);
  if (!n) {
    KFAIL(k,"PROTOCOL_FORM","invalid command fields");
    return NULL;
  }
  return block(k,bytes_shape(cap),REPLY_OK,bytes,n);
}

static unsigned rebuild_cost(const S5Ledger *l) {
  return 18+19*l->used+18*l->count;
}

static const Cube *delivery_check(Kernel *k, const Term **a) {
  S5Policy p;
  S5Request r;
  S4Digest anchor;
  S5Ledger *l = kalloc(k,sizeof *l);
  S5Batch *parts = kalloc(k,sizeof *parts);
  S5Batch *ordered = kalloc(k,sizeof *ordered);
  S5Certificate c;
  Block claimed;
  uint8_t bytes[S5_CERT_MAX];
  const Term **list;
  unsigned i,n;
  if (!l || !parts || !ordered || !read_policy(k,a[0],&p) || !read_request(k,a[1],&r)
      || !read_digest(k,a[2],&anchor) || !read_ledger(k,a[3],l)
      || !read_block(k,a[4],B_CERTIFICATE,&claimed) || !items(k,a[5],"delivered",&n,&list))
    return NULL;
  if (n > S4_LEAVES) {
    KFAIL(k,"PROTOCOL_LIMIT","too many deliveries");
    return NULL;
  }
  parts->count = n;
  for (i = 0; i < n; ++i) if (!read_share(k,list[i],&parts->parts[i])) return NULL;
  if (!charge(k,2*policy_cost(p.n)+(rebuild_cost(l)+30+17*n)*S4_PERM_COST)) return NULL;
  return scalar(k,&flag_code,s5_recover(&p,&anchor,l,&r,parts,ordered,&c)
                && s5_pack_certificate(&c,bytes,sizeof bytes) == claimed.n
                && !memcmp(bytes,claimed.data,claimed.n));
}

static const Cube *read_check(Kernel *k, const Term **a) {
  S5Policy p;
  S4Digest anchor;
  Block b;
  S5Reply *reply = kalloc(k,sizeof *reply);
  if (!reply || !read_policy(k,a[0],&p) || !read_digest(k,a[1],&anchor)
      || !read_block(k,a[2],B_BYTES,&b) || !read_step(k,a[3],reply)
      || !charge(k,policy_cost(p.n)+rebuild_cost(&reply->after)*S4_PERM_COST)) return NULL;
  return scalar(k,&flag_code,s5_verified_read(&p,&anchor,(Slice){b.data,b.n},reply));
}

static const Cube *review_issue(Kernel *k, const Term **a) {
  S5Policy p;
  S4Digest anchor,claim;
  S5Request r;
  uint32_t height;
  S5Reply *reply = kalloc(k,sizeof *reply);
  if (!reply || !read_policy(k,a[0],&p) || !read_digest(k,a[1],&anchor)
      || !read_step(k,a[2],reply) || !number(k,a[3],&height)
      || !read_request(k,a[4],&r) || !read_digest(k,a[5],&claim)
      || !charge(k,policy_cost(p.n)+(rebuild_cost(&reply->after)+12)*S4_PERM_COST)) return NULL;
  return scalar(k,&flag_code,s5_live_issue(&p,&anchor,reply,height,&r,&claim));
}

static const Cube *apply_frame(Kernel *k, const Term **a) {
  S5Ledger *l = kalloc(k,sizeof *l);
  S5Reply *r = kalloc(k,sizeof *r);
  S5Proposal *plan = kalloc(k,sizeof *plan);
  S5Host h = {0};
  S5Policy p;
  S4Digest prior;
  Block b;
  Slice wire;
  if (!l || !r || !plan || !read_ledger(k,a[0],l) || !read_policy(k,a[1],&p)
      || !number(k,a[2],&h.caller) || !number(k,a[3],&h.height)
      || !read_block(k,a[4],B_BYTES,&b) || !read_digest(k,a[5],&prior)
      || !read_step(k,a[6],r)
      || !charge(k,policy_cost(p.n)+(2*rebuild_cost(l)+79)*S4_PERM_COST)) return NULL;
  wire = (Slice){b.data,b.n};
  if (!s5_proposal(&prior,&h,wire,r,plan)) {
    memset(plan,0,sizeof *plan);
    plan->before = prior;
  }
  s5_apply(&p,l,&h,wire,NULL,plan,r);
  return step_value(k,r);
}

static const Cube *transition_term(Kernel *k, const Term **a, unsigned op) {
  S5Ledger *l = kalloc(k,sizeof *l);
  S5Command *c = kalloc(k,sizeof *c);
  S5Reply *r = kalloc(k,sizeof *r);
  S5Policy p;
  S5Host h = {0};
  S5Witness w = {0};
  S5Opening opening;
  S5Witnesses keys;
  S5View view;
  unsigned work;
  if (!l || !c || !r || !read_ledger(k,a[0],l) || !read_policy(k,a[1],&p)) return NULL;
  memset(c,0,sizeof *c);
  c->op = op;
  work = rebuild_cost(l);
  if (!op) {
    Block b;
    if (!number(k,a[2],&h.caller) || !number(k,a[3],&h.height)
        || !read_block(k,a[4],B_BYTES,&b)
        || !charge(k,policy_cost(p.n)+(2*work+7)*S4_PERM_COST)) return NULL;
    s5_wire(&p,l,&h,(Slice){b.data,b.n},NULL,r);
    return step_value(k,r);
  }
  if (op == S5_READ) {
    c->request.site = l->site;
    c->request.policy = l->policy;
    if (!number(k,a[2],&c->request.terms.issuer) || !number(k,a[3],&c->request.terms.id)
        || !charge(k,policy_cost(p.n)+work*S4_PERM_COST)) return NULL;
  } else if (op == S5_ISSUE) {
    if (!number(k,a[2],&h.caller) || !number(k,a[3],&h.height)
        || !read_request(k,a[4],&c->request) || !read_opening(k,a[5],&opening)
        || !read_digest(k,a[6],&c->claim)
        || !charge(k,2*policy_cost(p.n)+(2*work+47)*S4_PERM_COST)) return NULL;
    w.opening = &opening;
  } else if (op == S5_ABORT || op == S5_EXPIRE) {
    unsigned caller = op == S5_ABORT;
    if ((caller && !number(k,a[2],&h.caller)) || !number(k,a[2+caller],&h.height)
        || !read_request(k,a[3+caller],&c->request)
        || !charge(k,policy_cost(p.n)+(2*work+7)*S4_PERM_COST)) return NULL;
  } else if (op == S5_PRESENT || op == S5_VERIFY) {
    unsigned local = op == S5_PRESENT;
    S5Policy q;
    S5Private *evidence = kalloc(k,sizeof *evidence);
    if (!evidence || (local && !read_request(k,a[2],&c->request))
        || !read_view(k,a[2+local],&view) || !read_view(k,a[3+local],&c->view)
        || !read_digest(k,a[4+local],&c->claim) || !read_private(k,a[5+local],&q,evidence)
        || !charge(k,2*policy_cost(p.n)+(work+54+20*evidence->batch.count)*S4_PERM_COST))
      return NULL;
    h.expected = &view;
    if (same_digest(p.id,q.id)) w.local = evidence;
  } else {
    if (!number(k,a[2],&h.height) || !read_request(k,a[3],&c->request)) return NULL;
    if (op == S5_SHARE) {
      Block key;
      if (!read_share(k,a[5],&c->share) || !number(k,a[4],&c->share.index)
          || !read_block(k,a[6],B_KEY,&key)
          || !charge(k,2*policy_cost(p.n)+(2*work+57)*S4_PERM_COST)) return NULL;
      w.key = (Slice){key.data,key.n};
    } else {
      if (!read_certificate(k,a[4],&c->cert) || !read_batch(k,a[5],&c->batch,&keys)
          || !charge(k,2*policy_cost(p.n)+(2*work+55+20*c->batch.count)*S4_PERM_COST))
        return NULL;
      w.keys = &keys;
    }
  }
  s5_transition(&p,l,&h,c,&w,r);
  return step_value(k,r);
}

const Cube *protocol_term(Kernel *k, const Term *t) {
  const Term *a[7], *h = head(t);
  Block witness, key;
  S4Digest claimed;
  S5Policy p;
  if (args(t,"holdsKey",2,a)) {
    if (!read_block(k,a[0],B_KEY,&witness) || !read_block(k,a[1],B_DIGEST,&key)
        || !charge(k,S4_PERM_COST)) return NULL;
    memcpy(claimed.b,key.data,32);
    return scalar(k,&flag_code,holds_key((Slice){witness.data,witness.n},&claimed));
  }
  if (args(t,"registerSet",6,a)) return registration(k,a);
  if (args(t,"chainSite",5,a)) return site_term(k,a,1);
  if (args(t,"offlineSite",4,a)) return site_term(k,a,0);
  if (args(t,"instanceDigest",1,a)) {
    S5Site s;
    if (!read_site(k,a[0],&s) || !charge(k,2*S4_PERM_COST)
        || !s5_instance(&s,&claimed)) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,claimed.b,32);
  }
  if (args(t,"hasQuorum",3,a)) {
    Block b;
    uint32_t n,needed,mask;
    if (!number(k,a[0],&n) || !number(k,a[1],&needed)
        || !read_block(k,a[2],B_BYTES,&b) || !charge(k,64)) return NULL;
    return scalar(k,&flag_code,needed && s5_read_mask(n,(Slice){b.data,b.n},&mask)
                  && s5_weight(mask) >= needed);
  }
  if (args(t,"requestFor",7,a)) return request_term(k,a);
  if (args(t,"checksIssue",6,a)) return issue_term(k,a);
  if (args(t,"shareRelation",5,a)) return share_term(k,a,0);
  if (args(t,"checksShare",4,a)) return share_term(k,a,1);
  if (args(t,"combineSet",4,a)) return combine_term(k,a,0);
  if (args(t,"checksCertificate",4,a)) return combine_term(k,a,1);
  if (args(t,"chainView",6,a)) return view_term(k,a,1);
  if (args(t,"offlineView",5,a)) return view_term(k,a,0);
  if (args(t,"checksPresentation",4,a)) return presentation_term(k,a);
  if (args(t,"startLedger",2,a)) return start_term(k,a);
  if (args(t,"freshTrials",1,a)) return trial_term(k,a[0]);
  if (args(t,"readFrame",4,a)) return command_bytes(k,a,S5_READ);
  if (args(t,"shareFrame",3,a)) return command_bytes(k,a,S5_SHARE);
  if (args(t,"abortFrame",1,a)) return command_bytes(k,a,S5_ABORT);
  if (args(t,"checksRead",4,a)) return read_check(k,a);
  if (args(t,"checksLiveIssue",6,a)) return review_issue(k,a);
  if (args(t,"checksDelivery",6,a)) return delivery_check(k,a);
  if (args(t,"answerIs",3,a)) {
    uint32_t op;
    Block b;
    S5Reply *r = kalloc(k,sizeof *r);
    if (!r || !number(k,a[0],&op) || !read_step(k,a[1],r)
        || !read_block(k,a[2],B_BYTES,&b)
        || !charge(k,8192+(op == S5_COMBINE ? 18*S4_PERM_COST : 0))) return NULL;
    return scalar(k,&flag_code,s5_answer_is(op,r,(Slice){b.data,b.n}));
  }
  if (args(t,"applyFrame",7,a)) return apply_frame(k,a);
  if (args(t,"wireStep",5,a)) return transition_term(k,a,0);
  if (args(t,"issueStep",7,a)) return transition_term(k,a,S5_ISSUE);
  if (args(t,"readStep",4,a)) return transition_term(k,a,S5_READ);
  if (args(t,"shareStep",7,a)) return transition_term(k,a,S5_SHARE);
  if (args(t,"combineStep",6,a)) return transition_term(k,a,S5_COMBINE);
  if (args(t,"abortStep",5,a)) return transition_term(k,a,S5_ABORT);
  if (args(t,"expireStep",4,a)) return transition_term(k,a,S5_EXPIRE);
  if (args(t,"presentStep",7,a)) return transition_term(k,a,S5_PRESENT);
  if (args(t,"verifyStep",6,a)) return transition_term(k,a,S5_VERIFY);
  if (args(t,"presentationDigest",1,a)) {
    S5View v;
    if (!read_view(k,a[0],&v) || !charge(k,7*S4_PERM_COST)
        || !s5_statement(&v,&claimed)) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,claimed.b,32);
  }
  if (args(t,"signerMask",1,a) || args(t,"evidenceDigest",1,a) ||
      args(t,"combineDigest",1,a) || args(t,"recordDigest",1,a)) {
    S5Certificate c;
    if (!read_certificate(k,a[0],&c)) return NULL;
    if (named(h,"signerMask")) return scalar(k,&nat_code,c.mask);
    return block(k,simple_shape(B_DIGEST),REPLY_OK,named(h,"evidenceDigest") ? c.evidence.b
                 : named(h,"combineDigest") ? c.combined.b : c.record.b,32);
  }
  if (args(t,"responseDigest",1,a) || args(t,"shareDigest",1,a)) {
    S5Share s;
    if (!read_share(k,a[0],&s)) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,
                 named(h,"responseDigest") ? s.response.b : s.challenge.b,32);
  }
  if (args(t,"requestDigest",1,a) || args(t,"issueDigest",1,a) || args(t,"abortDigest",1,a)) {
    S5Request r;
    if (!read_request(k,a[0],&r)) return NULL;
    claimed = r.binding;
    if (!named(h,"requestDigest")) {
      if (!charge(k,12*S4_PERM_COST)) return NULL;
      if (!(named(h,"issueDigest") ? s5_issue_digest(&r,&claimed) : s5_abort_digest(&r,&claimed))) {
        KFAIL(k,"REQUEST_BOUND","invalid request binding");
        return NULL;
      }
    }
    return block(k,simple_shape(B_DIGEST),REPLY_OK,claimed.b,32);
  }
  if (args(t,"memberAt",2,a) || args(t,"allowsIssuer",2,a)
      || args(t,"memberCount",1,a) || args(t,"thresholdOf",1,a)
      || args(t,"policyRoot",1,a) || args(t,"policyDigest",1,a)) {
    if (!read_policy(k,a[0],&p)) return NULL;
    if (named(h,"memberAt")) {
      const Cube *i = at_code(k,index_code(k,p.n),a[1]);
      return i ? block(k,simple_shape(B_DIGEST),REPLY_OK,p.keys[rank_of(i)].b,32) : NULL;
    }
    if (named(h,"allowsIssuer")) {
      uint32_t x;
      return number(k,a[1],&x) ? scalar(k,&flag_code,s5_allows(&p,x)) : NULL;
    }
    if (named(h,"memberCount")) return scalar(k,&nat_code,p.n);
    if (named(h,"thresholdOf")) return scalar(k,&nat_code,p.rules.t);
    return block(k,simple_shape(B_DIGEST),REPLY_OK,named(h,"policyRoot") ? p.root.b : p.id.b,32);
  }
  return step_observation(k,t);
}
