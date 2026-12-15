#include "base/merkle.h"
#include <string.h>

int s4_context(S4Tree t) {
  if (!s4_tree_tag(t.purpose) || !t.k || t.depth > S4_DEPTH || t.k > (1u << t.depth)) return 0;
  return t.purpose != H_KEY || !t.depth || t.k > (1u << (t.depth-1));
}

static int valid(const S4Digest *d) {
  return d && s4_canonical((Slice){d->b,32});
}

static int hash_at(S4Tree t, unsigned number, const S4Digest *left, const S4Digest *right,
                   S4Digest *out) {
  uint8_t purpose = (uint8_t)t.purpose, word[4];
  Slice p[4] = {{&purpose,1},{word,4}};
  S4Digest value;
  unsigned tag = right ? H_NODE : left ? H_LEAF : H_PAD;
  s4_u32(word,number);
  if (left) p[2] = (Slice){left->b,32};
  if (right) p[3] = (Slice){right->b,32};
  if (s4_hash(tag,right ? 4 : left ? 3 : 2,p,&value) != REPLY_OK) return 0;
  *out = value;
  return 1;
}

static ReplyCode build_tree(S4Tree t, const S4Digest *items, size_t count, uint32_t index,
                            S4Digest *root, S4Path *path, S4Paths *paths) {
  S4Digest row[S4_LEAVES];
  S4Path proof = {0};
  unsigned i, level, width;
  if (!s4_context(t) || !items || !root || count != t.k) return BAD_INPUT;
  for (i = 0; i < t.k; ++i) if (!valid(items+i)) return BAD_INPUT;
  if (index >= t.k) return BAD_INDEX;
  proof.tree = t;
  proof.index = index;
  if (paths) for (i = 0; i < t.k; ++i) {
    paths->at[i].tree = t;
    paths->at[i].index = i;
  }
  width = 1u << t.depth;
  for (i = 0; i < width; ++i)
    if (!hash_at(t,i,i < t.k ? items+i : NULL,NULL,row+i)) return BAD_INPUT;
  for (level = 0; level < t.depth; ++level) {
    proof.sibling[level] = row[(index >> level)^1u];
    if (paths) for (i = 0; i < t.k; ++i)
      paths->at[i].sibling[level] = row[(i >> level)^1u];
    width /= 2;
    /* Each frame is consumed before the output overwrites a child. */
    for (i = 0; i < width; ++i)
      if (!hash_at(t,level,row+2*i,row+2*i+1,row+i)) return BAD_INPUT;
  }
  *root = row[0];
  if (path) *path = proof;
  return REPLY_OK;
}

ReplyCode s4_tree(S4Tree t, const S4Digest *items, size_t count, uint32_t index,
                  S4Digest *root, S4Path *path) {
  return build_tree(t,items,count,index,root,path,NULL);
}

ReplyCode s4_all_paths(S4Tree t, const S4Digest *items, size_t count,
                       S4Digest *root, S4Paths *paths) {
  S4Paths result = {0};
  ReplyCode code;
  if (!paths) return BAD_INPUT;
  code = build_tree(t,items,count,0,root,NULL,&result);
  if (code == REPLY_OK) *paths = result;
  return code;
}

static int well_formed(const S4Path *path) {
  unsigned i;
  if (!path || !s4_context(path->tree)) return 0;
  for (i = 0; i < path->tree.depth; ++i)
    if (!valid(path->sibling+i)) return 0;
  return 1;
}

unsigned s4_path_bytes(const S4Path *p, uint8_t *out, size_t capacity) {
  unsigned i, n;
  if (!out || !well_formed(p) || p->index >= p->tree.k) return 0;
  n = 32*p->tree.depth;
  if (capacity < 32+n) return 0;
  out[0] = S4_VERSION;
  out[1] = S4_SUITE;
  out[2] = (uint8_t)p->tree.purpose;
  out[3] = 4;
  s4_u32(out+4,4);
  s4_u32(out+8,p->tree.k);
  s4_u32(out+12,4);
  s4_u32(out+16,p->tree.depth);
  s4_u32(out+20,4);
  s4_u32(out+24,p->index);
  s4_u32(out+28,n);
  for (i = 0; i < p->tree.depth; ++i) memcpy(out+32+32*i,p->sibling[i].b,32);
  return 32+n;
}

S4Check s4_verify(S4Tree t, const S4Digest *root, const S4Digest *item, const S4Path *p) {
  S4Digest x;
  unsigned i;
  if (!s4_context(t) || !valid(root) || !valid(item) || !well_formed(p)) return S4_MALFORMED;
  if (p->tree.purpose != t.purpose || p->tree.k != t.k || p->tree.depth != t.depth)
    return S4_CONTEXT;
  if (p->index >= t.k) return S4_INELIGIBLE;
  if (!hash_at(t,p->index,item,NULL,&x)) return S4_MALFORMED;
  for (i = 0; i < t.depth; ++i) {
    int right = (p->index >> i) & 1u;
    const S4Digest *other = p->sibling+i;
    if (!hash_at(t,i,right ? other : &x,right ? &x : other,&x)) return S4_MALFORMED;
  }
  return memcmp(root->b,x.b,32) ? S4_NO : S4_YES;
}

static int decode_path(Slice bytes, S4Path *out) {
  Slice parts[4];
  S4Path p = {0};
  unsigned i;
  if (!bytes.data || bytes.n < 4 || bytes.n > S4_PATH_CAP
      || !s4_split(bytes,bytes.data[2],4,parts)
      || parts[0].n != 4 || parts[1].n != 4 || parts[2].n != 4) return 0;
  p.tree = (S4Tree){bytes.data[2],s4_read32(parts[0].data),s4_read32(parts[1].data)};
  if (!s4_context(p.tree) || parts[3].n != 32*p.tree.depth) return 0;
  p.index = s4_read32(parts[2].data);
  for (i = 0; i < p.tree.depth; ++i) memcpy(p.sibling[i].b,parts[3].data+32*i,32);
  *out = p;
  return 1;
}

int s4_path_for(S4Tree t, Slice bytes) {
  S4Path p;
  return decode_path(bytes,&p) && well_formed(&p) && t.k == p.tree.k && p.index < t.k
    && t.depth == p.tree.depth && t.purpose == p.tree.purpose;
}

S4Check s4_verify_bytes(S4Tree t, const S4Digest *root, const S4Digest *item, Slice bytes) {
  S4Path p;
  if (!decode_path(bytes,&p)) return S4_MALFORMED;
  return s4_verify(t,root,item,&p);
}
