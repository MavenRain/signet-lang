#include "kernel/finite.h"
#include "safety/reply.h"

const Code reply_code = {.tag = SET_REPLY, .size = REPLY_COUNT};

static const char *const operators[] = {
  NULL, "checkedAdd", "checkedSub", "checkedMul", "checkedDivide", "checkedAt", "markMember"
};

int command_name(const char *name) {
  static const char *const forms[] = {
    "WordState", "WordReply", "ReplyCode", "wordState", "afterState",
    "replyCode", "afterValue", "afterMask", "afterMembers", "wordTable",
    "Ticket", "slot", "tryOnce", "checkBytes", "octets"
  };
  unsigned i;
  for (i = 0; i < sizeof forms / sizeof *forms; ++i)
    if (!strcmp(forms[i], name)) return 1;
  for (i = 1; i < sizeof operators / sizeof *operators; ++i)
    if (!strcmp(operators[i], name)) return 1;
  for (i = 0; i < REPLY_COUNT; ++i)
    if (!strcmp(reply_name((ReplyCode)i), name)) return 1;
  return 0;
}

static int read_word(Kernel *k, const Term *t, uint64_t *out) {
  const Cube *v = at_code(k, &nat_code, t);
  if (!v) return 0;
  *out = v->data->points[0].value;
  return 1;
}

static const WordReply *reply(Kernel *k, const Term *t) {
  const Static *s = lookup(k, t);
  if (s && s->kind == STATIC_REPLY) return s->reply;
  KFAIL(k, "SAFETY_CASE", "need a named word reply");
  return NULL;
}

static int state(Kernel *k, const Term *t, WordState *out) {
  const Term *a[3];
  const Static *s = lookup(k, t);
  if (s && s->kind == STATIC_STATE) {
    *out = s->reply->after;
    return 1;
  }
  if (args(t, "afterState", 1, a)) {
    const WordReply *r = reply(k, a[0]);
    if (!r) return 0;
    *out = r->after;
    return 1;
  }
  if (args(t, "wordState", 3, a)) {
    if (!read_word(k, a[0], &out->value) || !read_word(k, a[1], &out->members)
        || !read_word(k, a[2], &out->mask)) return 0;
    if (word_state_valid(*out)) return 1;
  }
  return KFAIL(k, "SAFETY_STATE", "need a word, six member bits and a subset mask");
}

int check_command(Kernel *k, Static *s, const Term *type, const Term *body) {
  WordReply *r;
  unsigned tag;
  const Term *a[4];
  WordState before;
  uint64_t xs[COMMAND_WORDS];
  if (k->axes || k->locals) return KFAIL(k, "SAFETY_STATE", "need a closed command");
  if (named(type, "Ticket")) {
    if (!args(body, "slot", 1, a) || a[0]->kind != TERM_NAT || a[0]->nat >= 6)
      return KFAIL(k, "SAFETY_AFFINE", "use a fresh slot from 0 to 5");
    s->slot = (unsigned)a[0]->nat;
    if (k->slots & (1u << s->slot))
      return KFAIL(k, "SAFETY_AFFINE", "slot already issued");
    k->slots |= 1u << s->slot;
    s->kind = STATIC_TICKET;
    return 1;
  }
  r = kalloc(k, sizeof *r);
  if (!r) return 0;
  s->reply = r;
  if (named(type, "WordState")) {
    s->kind = STATIC_STATE;
    return state(k, body, &r->after);
  }
  s->kind = STATIC_REPLY;
  if (args(body, "checkBytes", 3, a)) {
    uint8_t bytes[PHYSICAL_BYTES];
    const Term **values;
    unsigned i, n;
    if (!state(k, a[0], &before)) return 0;
    if (a[1]->kind != TERM_NAT || a[1]->nat > COMMAND_WORDS)
      return KFAIL(k, "SAFETY_MEMORY", "reserve up to 17 words");
    if (!items(k, a[2], "octets", &n, &values)) return 0;
    if (n > PHYSICAL_BYTES) return KFAIL(k, "SAFETY_MEMORY", "at most 256 input bytes");
    for (i = 0; i < n; ++i) {
      if (values[i]->kind != TERM_NAT || values[i]->nat > 255)
        return KFAIL(k, "SAFETY_BYTE", "need an octet from 0 to 255");
      bytes[i] = (uint8_t)values[i]->nat;
    }
    *r = check_bytes(before, bytes, n, xs, (size_t)a[1]->nat);
    return 1;
  }
  if (args(body, "tryOnce", 2, a)) {
    const Static *cap = lookup(k, a[1]);
    if (!state(k, a[0], &before)) return 0;
    if (!cap || cap->kind != STATIC_TICKET || (k->consumed & (1u << cap->slot)))
      return KFAIL(k, "SAFETY_AFFINE", "use one fresh named ticket");
    k->consumed |= 1u << cap->slot;
    xs[0] = cap->slot;
    *r = checked_words(before, SINGLE_WORD, 1, xs);
    return 1;
  }
  if (args(body, "checkedAt", 3, a)) {
    const Term **values;
    unsigned i, n;
    if (!state(k, a[0], &before) || !read_word(k, a[1], xs)
        || !items(k, a[2], "wordTable", &n, &values)) return 0;
    if (n >= COMMAND_WORDS) return KFAIL(k, "SAFETY_WORK", "at most 16 table words");
    for (i = 0; i < n; ++i)
      if (!read_word(k, values[i], xs + 1 + i)) return 0;
    *r = checked_words(before, AT_WORD, n + 1, xs);
    return 1;
  }
  for (tag = 1; tag < sizeof operators / sizeof *operators; ++tag) {
    unsigned i, n = tag == DIV_WORD ? 3 : 1;
    if (tag == AT_WORD || !args(body, operators[tag], n + 1, a)) continue;
    if (!state(k, a[0], &before)) return 0;
    for (i = 0; i < n; ++i)
      if (!read_word(k, a[1 + i], xs + i)) return 0;
    *r = checked_words(before, tag, n, xs);
    return 1;
  }
  return KFAIL(k, "SAFETY_CASE", "unknown command or invalid arguments");
}

const Cube *command_observation(Kernel *k, const Term *t) {
  const Term *a[1];
  const WordReply *r;
  unsigned i;
  for (i = 0; i < REPLY_COUNT; ++i)
    if (named(t, reply_name((ReplyCode)i))) return scalar(k, &reply_code, i);
  if (args(t, "replyCode", 1, a) || args(t, "afterValue", 1, a)
      || args(t, "afterMask", 1, a) || args(t, "afterMembers", 1, a)) {
    r = reply(k, a[0]);
    if (!r) return NULL;
    if (named(head(t), "replyCode")) return scalar(k, &reply_code, r->code);
    if (named(head(t), "afterValue")) return scalar(k, &nat_code, r->after.value);
    if (named(head(t), "afterMembers")) return scalar(k, &nat_code, r->after.members);
    return scalar(k, &nat_code, r->after.mask);
  }
  KFAIL(k, "SAFETY_CASE", "use an observation of the checked reply");
  return NULL;
}
