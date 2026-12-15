#include "kernel/block.h"
#include "base/merkle.h"

const Code path_reply = {.tag = SET_PATH_REPLY, .size = 5};
static const char *const answers[] = {
  "Excluded", "Included", "MalformedPath", "Ineligible", "WrongTree"
};

int merkle_name(const char *name) {
  static const char *const names[] = {
    "DigestVec", "digests", "digestAt", "Root", "rootDigest", "rootFor", "MerklePath",
    "treeRoot", "treePath", "merklePath", "pathBytes", "PathReply", "checkPath",
    "checkPathBytes", "pathBit"
  };
  unsigned i;
  for (i = 0; i < sizeof names / sizeof *names; ++i)
    if (!strcmp(names[i],name)) return 1;
  for (i = 0; i < 5; ++i) if (!strcmp(answers[i],name)) return 1;
  return 0;
}

static unsigned shape_of(unsigned kind, S4Tree tree) {
  return block_shape(kind,tree.k,tree.purpose,tree.depth);
}

static S4Tree context(unsigned shape) {
  return (S4Tree){(shape >> 3) & 31u,block_grade(shape),shape & 7u};
}

static int bounds(Kernel *k, const Term *purpose, uint64_t n, const Term *depth, S4Tree *t) {
  if (purpose->kind == TERM_NAT && purpose->nat <= 255 && n <= S4_LEAVES
      && depth->kind == TERM_NAT && depth->nat <= S4_DEPTH) {
    *t = (S4Tree){(uint32_t)purpose->nat,(uint32_t)n,(uint32_t)depth->nat};
    if (s4_context(*t)) return 1;
  }
  return KFAIL(k, "BASE_BOUND", "invalid purpose, eligible count or tree depth");
}

unsigned merkle_shape(Kernel *k, const Term *t) {
  const Term *a[3];
  S4Tree tree;
  if (args(t,"DigestVec",1,a) && a[0]->kind == TERM_NAT && a[0]->nat <= S4_LEAVES)
    return block_shape(B_VECTOR,(unsigned)a[0]->nat,0,0);
  if ((args(t,"Root",3,a) || args(t,"MerklePath",3,a)) && a[1]->kind == TERM_NAT) {
    if (!bounds(k,a[0],a[1]->nat,a[2],&tree)) return 0;
    return shape_of(named(head(t),"Root") ? B_ROOT : B_PATH,tree);
  }
  return KFAIL(k, "BASE_BOUND", "give a bounded vector or a tree context");
}

static const Cube *vector(Kernel *k, const Term *t) {
  const Term **values;
  unsigned i,n;
  uint8_t *data;
  if (!items(k,t,"digests",&n,&values)) return NULL;
  if (n > S4_LEAVES) {
    KFAIL(k,"BASE_BOUND","at most %u digests",S4_LEAVES);
    return NULL;
  }
  data = kalloc(k,32*n+1);
  if (!data) return NULL;
  for (i = 0; i < n; ++i) {
    Block b;
    if (!read_block(k,values[i],B_DIGEST,&b)) return NULL;
    if (b.n != 32) {
      KFAIL(k,"CUBE_TYPE","digest length mismatch");
      return NULL;
    }
    memcpy(data+32*i,b.data,32);
  }
  return block(k,block_shape(B_VECTOR,n,0,0),REPLY_OK,data,32*n);
}

static const Cube *as_path(Kernel *k, const S4Path *path) {
  uint8_t bytes[S4_PATH_CAP];
  unsigned n = s4_path_bytes(path,bytes,sizeof bytes);
  if (!n) {
    KFAIL(k,"BASE_FORM","invalid path");
    return NULL;
  }
  return block(k,shape_of(B_PATH,path->tree),REPLY_OK,bytes,n);
}

/* Use a separate frame for the tree workspace, after checking all
   subterms. This workspace does not accumulate with syntax depth. */
static const Cube *build_tree(Kernel *k, S4Tree tree, Block items, int proof, unsigned index) {
  S4Digest input[S4_LEAVES], root;
  S4Path path;
  unsigned i, width = 1u << tree.depth;
  if (!charge(k,(4*width-2)*S4_PERM_COST)) return NULL;
  if (items.n != 32*tree.k) {
    KFAIL(k,"CUBE_TYPE","wrong vector length");
    return NULL;
  }
  for (i = 0; i < tree.k; ++i) memcpy(input[i].b,items.data+32*i,32);
  if (s4_tree(tree,input,tree.k,index,&root,&path) != REPLY_OK) {
    KFAIL(k,"BASE_FORM","invalid tree");
    return NULL;
  }
  if (proof) return as_path(k,&path);
  return block(k,shape_of(B_ROOT,tree),REPLY_OK,root.b,32);
}

static const Cube *verify(Kernel *k, const Term **a, int wire) {
  Block b,x,p;
  S4Tree t;
  S4Digest root, payload;
  S4Check result;
  if (!read_block(k,a[0],B_ROOT,&b) || !read_block(k,a[1],B_DIGEST,&x)
      || !read_block(k,a[2],wire ? B_BYTES : B_PATH,&p)) return NULL;
  t = context(b.shape);
  if (!charge(k,(2+2*t.depth)*S4_PERM_COST)) return NULL;
  if (s4_digest((Slice){b.data,b.n},&root) != REPLY_OK ||
      s4_digest((Slice){x.data,x.n},&payload) != REPLY_OK) {
    KFAIL(k,"CUBE_TYPE","expected a canonical root and payload");
    return NULL;
  }
  result = s4_verify_bytes(t,&root,&payload,(Slice){p.data,p.n});
  return scalar(k,&path_reply,result);
}

const Cube *merkle_term(Kernel *k, const Term *t) {
  const Term *h = head(t), *a[5];
  const Cube *v;
  unsigned i;
  Block b;
  S4Tree tree;
  for (i = 0; i < 5; ++i) if (named(t,answers[i])) return scalar(k,&path_reply,i);
  if (named(h,"digests")) return vector(k,t);
  if (args(t,"digestAt",2,a)) {
    if (!read_block(k,a[0],B_VECTOR,&b)) return NULL;
    v = at_code(k,index_code(k,block_grade(b.shape)),a[1]);
    if (!v) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,b.data+32*rank_of(v),32);
  }
  if (args(t,"treeRoot",3,a) || args(t,"treePath",4,a)) {
    int proof = named(h,"treePath");
    unsigned index = 0;
    if (!read_block(k,a[2],B_VECTOR,&b) ||
        !bounds(k,a[0],block_grade(b.shape),a[1],&tree)) return NULL;
    if (proof) {
      v = at_code(k,index_code(k,tree.k),a[3]);
      if (!v) return NULL;
      index = rank_of(v);
    }
    return build_tree(k,tree,b,proof,index);
  }
  if (args(t,"merklePath",5,a) || args(t,"rootFor",4,a)) {
    S4Path p = {0};
    if (!bounds(k,a[0],a[1]->kind == TERM_NAT ? a[1]->nat : 0,a[2],&tree)) return NULL;
    if (named(h,"rootFor")) {
      if (!read_block(k,a[3],B_DIGEST,&b)) return NULL;
      return block(k,shape_of(B_ROOT,tree),REPLY_OK,b.data,b.n);
    }
    v = at_code(k,index_code(k,tree.k),a[3]);
    if (!v || !read_block(k,a[4],B_VECTOR,&b)) return NULL;
    if (block_grade(b.shape) != tree.depth || b.n != 32*tree.depth) {
      KFAIL(k,"BASE_BOUND","need one sibling per tree level");
      return NULL;
    }
    p.tree = tree;
    p.index = rank_of(v);
    for (i = 0; i < tree.depth; ++i) memcpy(p.sibling[i].b,b.data+32*i,32);
    return as_path(k,&p);
  }
  if (args(t,"rootDigest",1,a)) {
    if (!read_block(k,a[0],B_ROOT,&b)) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,b.data,b.n);
  }
  if (args(t,"pathBytes",1,a)) {
    if (!read_block(k,a[0],B_PATH,&b)) return NULL;
    return block(k,bytes_shape(b.n),REPLY_OK,b.data,b.n);
  }
  if (args(t,"checkPath",3,a) || args(t,"checkPathBytes",3,a))
    return verify(k,a,named(h,"checkPathBytes"));
  if (args(t,"pathBit",1,a)) {
    v = at_code(k,&path_reply,a[0]);
    if (!v) return NULL;
    if (rank_of(v) <= S4_YES) return scalar(k,&flag_code,rank_of(v));
    KFAIL(k,"BASE_REFUSAL","a refused path check has no result bit");
    return NULL;
  }
  KFAIL(k,"BASE_FORM","give a complete vector or tree operation");
  return NULL;
}
