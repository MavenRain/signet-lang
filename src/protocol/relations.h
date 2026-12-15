#ifndef SIGNET_RELATIONS_H
#define SIGNET_RELATIONS_H

#include "base/merkle.h"
#include "protocol/frame.h"

typedef struct { uint32_t registrar, issuer, other, t; } S5Rules;
typedef struct {
  S5Rules rules;
  uint32_t n;
  S4Digest keys[S4_LEAVES], root, id;
} S5Policy;
typedef struct { uint32_t index; S4Digest key; Slice witness; } S5Member;
typedef struct { S4Digest statement, binding; } S5Possession;
typedef enum {
  REG_OK, REG_LIMIT, REG_DENIED, REG_ISSUERS, REG_INDEX, REG_DUPLICATE, REG_POSSESSION
} S5Registration;

/* Local witness checks on public test data. No proof parser or signing API. */
int holds_key(Slice witness, const S4Digest *key);
S4Tree s5_key_tree(uint32_t n);
S5Registration s5_register(S5Rules rules, uint32_t caller, const S5Member *members,
                           size_t n, S5Policy *out);
int s5_policy_valid(const S5Policy *p);
int s5_allows(const S5Policy *p, uint32_t issuer);
int s5_possession(const S5Policy *p, uint32_t caller, uint32_t index,
                  Slice witness, const S5Possession *claim);

#define S5_SLOTS 4u
#define S5_LEAVES 4u
#define S5_SITE_BYTES 52u
#define S5_REQUEST_BYTES 204u

typedef struct {
  S4Digest program;
  uint32_t mode, chain, contract, retained, leaves;
} S5Site;
typedef struct {
  uint32_t issuer, id, expiry, aborter;
  S4Digest commitment;
} S5Terms;
typedef struct {
  S5Site site;
  S4Digest policy, root;
  uint32_t n, t;
  S5Terms terms;
  S4Digest binding;
} S5Request;
typedef struct { S4Digest message; uint8_t coins[32]; } S5Opening;

int s5_site_valid(const S5Site *site);
int s5_same_site(const S5Site *a, const S5Site *b);
int s5_instance(const S5Site *site, S4Digest *out);
int s5_commit(const S5Opening *opening, S4Digest *out);
int s5_opens(const S5Request *r, const S5Opening *opening);
int s5_bind(const S5Request *r, S4Digest *out);
int s5_request(const S5Policy *p, const S5Site *site, const S5Terms *terms, S5Request *out);
int s5_request_valid(const S5Request *r);
int s5_context(const S5Policy *p, const S5Site *site, const S5Request *r);
int s5_issue_digest(const S5Request *r, S4Digest *out);
int s5_abort_digest(const S5Request *r, S4Digest *out);
int s5_check_issue(const S5Policy *p, const S5Site *site, const S5Request *r,
                   uint32_t caller, const S5Opening *opening, const S4Digest *claim);
void s5_pack_site(const S5Site *site, uint8_t *b);
int s5_read_site(Slice input, S5Site *out);
void s5_pack_request(const S5Request *r, uint8_t *b);
int s5_read_request(Slice input, S5Request *out);

#define S5_SHARE_MAX (164u+S4_PATH_CAP)
typedef struct {
  uint32_t index, length;
  S4Digest binding, issue, key, response, challenge;
  uint8_t path[S4_PATH_CAP];
} S5Share;

unsigned s5_pack_share(const S5Share *s, uint8_t *bytes, size_t cap);
int s5_read_share(Slice input, S5Share *out);
int s5_share_relation(const S5Policy *p, const S5Request *r, uint32_t index,
                      Slice path, Slice witness, S5Share *out);
int s5_check_share(const S5Policy *p, const S5Site *site, const S5Request *r,
                   const S5Share *s, Slice witness, S4Digest *receipt);

typedef struct { uint32_t count; S5Share parts[S4_LEAVES]; } S5Batch;
typedef struct { Slice at[S4_LEAVES]; } S5Witnesses;
typedef struct {
  uint32_t n,t,k,mask;
  S4Digest binding,root,commitment,receipts[S4_LEAVES],evidence,combined,record;
} S5Certificate;
#define S5_CERT_MAX (14u+32u*(6u+S4_LEAVES))

unsigned s5_pack_mask(uint32_t n, uint32_t mask, uint8_t *out);
int s5_read_mask(uint32_t n, Slice input, uint32_t *out);
unsigned s5_weight(uint32_t mask);
int s5_combine(const S5Policy *p, const S5Site *site, const S5Request *r, uint32_t mask,
               const S5Batch *parts, const S5Witnesses *w, S5Certificate *out);
int s5_verify_certificate(const S5Policy *p, const S5Site *site, const S5Request *r,
                          const S5Certificate *cert, const S5Batch *parts, const S5Witnesses *w);
unsigned s5_pack_certificate(const S5Certificate *c, uint8_t *b, size_t cap);
int s5_read_certificate(Slice input, S5Certificate *c);

typedef enum {
  S5_OK, S5_BAD_INPUT, S5_WRONG_REQUEST, S5_CLOSED, S5_LATE, S5_EARLY, S5_DENIED,
  S5_NOT_MEMBER, S5_DUPLICATE, S5_MISSING, S5_FULL, S5_BAD_OPENING, S5_BAD_PROOF,
  S5_STALE_STATE
} S5Code;

#define S5_VIEW_MAX 216u
typedef struct {
  S5Site site;
  S4Digest policy,message,audience,challenge;
  uint32_t count;
  S4Digest root;
} S5View;

/* Test relation only. No wire, store or log encoder for this type. */
typedef struct {
  S5Request request;
  S5Opening opening;
  S5Certificate cert;
  S5Batch batch;
  S5Witnesses witnesses;
  uint32_t len;
  uint8_t path[S4_PATH_CAP];
} S5Private;

int s5_same_view(const S5View *expected, const S5View *given);
int s5_statement(const S5View *v, S4Digest *out);
unsigned s5_pack_view(const S5View *v, uint8_t *data, size_t cap);
int s5_read_view(Slice input, S5View *v);
S5Code s5_presentation(const S5Policy *p, const S5View *expected, const S5View *given,
                       const S4Digest *claim, const S5Private *local);

#endif
