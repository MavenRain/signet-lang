#ifndef SIGNET_STATE_H
#define SIGNET_STATE_H

#include "protocol/relations.h"

enum { S5_EMPTY, S5_OPEN, S5_DONE, S5_ABORTED, S5_EXPIRED };
enum {
  S5_ISSUE = 40, S5_SHARE, S5_COMBINE, S5_ABORT, S5_EXPIRE, S5_READ, S5_PRESENT, S5_VERIFY
};
enum { S5_HEADER_WRITE = 256 };

typedef struct {
  S5Terms terms;
  S4Digest binding;
  uint32_t phase,mask,position;
  S4Digest record,receipts[S4_LEAVES];
} S5Slot;
typedef struct {
  S5Site site;
  S4Digest policy,root;
  uint32_t n,t,used,reserved,count;
  S4Digest checkpoint,digest;
  S5Slot slots[S5_SLOTS];
} S5Ledger;
typedef struct {
  uint32_t issuer,id,t,mask;
  S4Digest root,commitment,record;
} S5Event;
typedef struct {
  S5Ledger after;
  S5Code code;
  uint32_t selected,writes,events;
  S5Event event;
} S5Reply;

/* Public inputs and separate local test witnesses. The host must supply
   its own height, caller and independently authenticated verifier view. */
typedef struct {
  uint32_t op;
  S5Request request;
  S4Digest claim;
  S5Share share;
  S5Batch batch;
  S5Certificate cert;
  S5View view;
} S5Command;
typedef struct { uint32_t caller,height; const S5View *expected; } S5Host;
typedef struct {
  const S5Opening *opening;
  Slice key;
  const S5Witnesses *keys;
  const S5Private *local;
} S5Witness;

#define S5_LEDGER_MAX (200u+S5_SLOTS*(122u+32u*S4_LEAVES))
#define S5_CALL_MAX 6190u
#define S5_ANSWER_MAX (13u+S5_LEDGER_MAX)
unsigned s5_pack_command(const S5Command *c, uint8_t *b, size_t cap);
int s5_read_command(Slice input, S5Command *c);
S5Code s5_wire(const S5Policy *p, const S5Ledger *before, const S5Host *h,
               Slice wire, const S5Witness *w, S5Reply *out);
int s5_start(const S5Policy *p, const S5Site *s, S5Ledger *l);
int s5_ledger_valid(const S5Policy *p, const S5Ledger *l);
unsigned s5_pack_ledger(const S5Ledger *l, uint8_t *b, size_t cap);
int s5_read_ledger(Slice bytes, S5Ledger *out);
S5Code s5_transition(const S5Policy *p, const S5Ledger *before, const S5Host *h,
                     const S5Command *c, const S5Witness *w, S5Reply *out);

typedef struct {
  S4Digest before,call,statement;
  S5Reply effect;
} S5Proposal;

/* Local relation replay. It has no store handle or verifier for a live proof. */
int s5_proposal(const S4Digest *prior, const S5Host *h, Slice wire,
                const S5Reply *effect, S5Proposal *plan);
S5Code s5_apply(const S5Policy *p, const S5Ledger *before, const S5Host *h, Slice wire,
                const S5Witness *w, const S5Proposal *plan, S5Reply *out);
int s5_verified_read(const S5Policy *p, const S4Digest *anchor, Slice wire, const S5Reply *read);
unsigned s5_pack_answer(unsigned op, const S5Reply *r, uint8_t *b, size_t cap);
int s5_answer_is(unsigned op, const S5Reply *r, Slice bytes);
int s5_read_answer(const S5Policy *p, const S4Digest *anchor, Slice wire, Slice bytes, S5Reply *out);
int s5_live_issue(const S5Policy *p, const S4Digest *anchor, const S5Reply *read,
                  uint32_t height, const S5Request *r, const S4Digest *claim);

/* Compare deliveries to a trusted public receipt. No witness input. */
int s5_holder_evidence(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
                       const S5Request *r, const S5Batch *delivery, S5Batch *sorted);
int s5_recover(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
               const S5Request *r, const S5Batch *delivery, S5Batch *sorted, S5Certificate *cert);
int s5_inclusion(const S5Policy *p, const S4Digest *anchor, const S5Ledger *l,
                 const S5Request *r, S4Path *path);

#endif
