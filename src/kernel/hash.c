#include "kernel/block.h"

int hash_name(const char *name) {
  static const char *const names[] = {
    "Digest", "DigestReply", "Message", "message", "messageDigest", "hashBytes",
    "digestBytes", "decodeDigest", "digestStatus", "digestValue", "sameDigest", "hashFrame",
    "Opening", "Commitment", "opening", "commit", "checkOpening", "commitDigest",
    "KeyWitness", "keyWitness", "publicKey"
  };
  unsigned i;
  for (i = 0; i < sizeof names / sizeof *names; ++i)
    if (!strcmp(name, names[i])) return 1;
  return 0;
}

static const Cube *digest_result(Kernel *k, unsigned kind, ReplyCode rc, const S4Digest *v) {
  if (rc != REPLY_OK && kind != B_DIGEST_REPLY) {
    KFAIL(k, "BASE_FORM", "invalid input for this purpose");
    return NULL;
  }
  return block(k, simple_shape(kind), rc, rc == REPLY_OK ? v->b : NULL, rc == REPLY_OK ? 32 : 0);
}

static const Cube *read_frame(Kernel *k, unsigned tag, const Block *b) {
  S4Digest v;
  ReplyCode rc;
  if (!charge(k, (1 + b->n/56) * S4_PERM_COST)) return NULL;
  rc = s4_frame(tag, (Slice){b->data,b->n}, &v);
  return digest_result(k, B_DIGEST_REPLY, rc, &v);
}

static const Cube *hash_payload(Kernel *k, unsigned tag, const Block *b) {
  static const uint8_t ids[] = {S4_FORMAT,S4_CHECKER,S4_PROFILE};
  Slice parts[] = {{ids,1},{ids+1,1},{ids+2,1},{b->data,b->n}};
  unsigned meta = tag == H_CODE || tag == H_TYPE;
  S4Digest v;
  ReplyCode rc;
  if (block_grade(b->shape) > S4_MESSAGE_LIMIT) {
    KFAIL(k, "BASE_BOUND", "give a byte bound of at most %u", S4_MESSAGE_LIMIT);
    return NULL;
  }
  if (!charge(k, (1 + ((meta ? 23 : 8) + b->n)/56) * S4_PERM_COST)) return NULL;
  rc = s4_hash(tag, meta ? 4 : 1, meta ? parts : parts+3, &v);
  return digest_result(k, tag == H_MESSAGE ? B_MESSAGE : B_DIGEST, rc, &v);
}

/* Public fixtures only. The type checks size and role, never entropy. */
static const Cube *opening(Kernel *k, const Term **a) {
  Block message, coins;
  uint8_t pair[64];
  if (!read_block(k,a[0],B_MESSAGE,&message) || !read_block(k,a[1],B_BYTES,&coins))
    return NULL;
  if (message.n != 32 || coins.n != 32 || block_grade(coins.shape) != 32) {
    KFAIL(k,"BASE_BOUND","an opening needs exactly 32 random bytes at bound 32");
    return NULL;
  }
  memcpy(pair,message.data,32);
  memcpy(pair+32,coins.data,32);
  return block(k,simple_shape(B_OPENING),REPLY_OK,pair,64);
}

static const Cube *commitment(Kernel *k, const Term *input, const Term *expected) {
  Block o, c;
  Slice fields[2];
  S4Digest value;
  if (expected && !read_block(k,expected,B_COMMITMENT,&c)) return NULL;
  if (!read_block(k,input,B_OPENING,&o) || !charge(k,2*S4_PERM_COST)) return NULL;
  if (o.n != 64) {
    KFAIL(k,"BASE_BOUND","invalid opening length");
    return NULL;
  }
  fields[0] = (Slice){o.data,32};
  fields[1] = (Slice){o.data+32,32};
  if (s4_hash(H_COMMIT,2,fields,&value) != REPLY_OK) {
    KFAIL(k,"BASE_FORM","invalid message or randomness");
    return NULL;
  }
  if (expected) return scalar(k,&flag_code,c.n == 32 && !memcmp(c.data,value.b,32));
  return digest_result(k,B_COMMITMENT,REPLY_OK,&value);
}

const Cube *hash_term(Kernel *k, const Term *t) {
  const Term *a[2], *h = head(t);
  Block b,c;
  if (args(t,"keyWitness",1,a)) {
    if (!read_block(k,a[0],B_BYTES,&b)) return NULL;
    if (b.n != 32 || block_grade(b.shape) != 32) {
      KFAIL(k,"BASE_BOUND","a test witness needs exactly 32 bytes at bound 32");
      return NULL;
    }
    return block(k,simple_shape(B_KEY),REPLY_OK,b.data,32);
  }
  if (args(t,"publicKey",1,a)) {
    if (!read_block(k,a[0],B_KEY,&b)) return NULL;
    return hash_payload(k,H_KEY,&b);
  }
  if (args(t,"opening",2,a)) return opening(k,a);
  if (args(t,"commit",1,a)) return commitment(k,a[0],NULL);
  if (args(t,"checkOpening",2,a)) return commitment(k,a[1],a[0]);
  if (args(t,"commitDigest",1,a)) {
    if (!read_block(k,a[0],B_COMMITMENT,&b)) return NULL;
    return block(k,simple_shape(B_DIGEST),REPLY_OK,b.data,b.n);
  }
  if (args(t, "message", 1, a)) {
    if (!read_block(k, a[0], B_BYTES, &b)) return NULL;
    return hash_payload(k, H_MESSAGE, &b);
  }
  if (args(t, "hashBytes", 2, a) || args(t, "hashFrame", 2, a)) {
    uint64_t tag = a[0]->nat;
    int framed = named(h,"hashFrame");
    if (a[0]->kind != TERM_NAT ||
        (tag != H_CODE && tag != H_TYPE && tag != H_CHANNEL && !(framed && tag == H_MESSAGE))) {
      KFAIL(k, "BASE_PURPOSE", "expected a supported purpose");
      return NULL;
    }
    if (!read_block(k, a[1], B_BYTES, &b)) return NULL;
    return framed ? read_frame(k,(unsigned)tag,&b) : hash_payload(k,(unsigned)tag,&b);
  }
  if (args(t, "messageDigest", 1, a)) {
    if (!read_block(k, a[0], B_MESSAGE, &b)) return NULL;
    return block(k, simple_shape(B_DIGEST), REPLY_OK, b.data, b.n);
  }
  if (args(t, "decodeDigest", 1, a)) {
    S4Digest v;
    ReplyCode rc;
    if (!read_block(k, a[0], B_BYTES, &b)) return NULL;
    rc = s4_digest((Slice){b.data,b.n}, &v);
    return digest_result(k, B_DIGEST_REPLY, rc, &v);
  }
  if (args(t, "digestBytes", 1, a)) {
    if (!read_block(k, a[0], B_DIGEST, &b)) return NULL;
    return block(k, bytes_shape(32), REPLY_OK, b.data, b.n);
  }
  if (args(t, "digestStatus", 1, a) || args(t, "digestValue", 1, a)) {
    if (!read_block(k, a[0], B_DIGEST_REPLY, &b)) return NULL;
    if (named(h,"digestStatus")) return scalar(k, &reply_code, b.code);
    if (b.code == REPLY_OK) return block(k, simple_shape(B_DIGEST), b.code, b.data, b.n);
    KFAIL(k, "BASE_REFUSAL", "a refused operation has no digest");
    return NULL;
  }
  if (args(t, "sameDigest", 2, a)) {
    if (!read_block(k, a[0], B_DIGEST, &b) || !read_block(k, a[1], B_DIGEST, &c)) return NULL;
    return scalar(k, &flag_code, b.n == c.n && !memcmp(b.data,c.data,b.n));
  }
  KFAIL(k, "BASE_FORM", "give a complete hash operation");
  return NULL;
}
