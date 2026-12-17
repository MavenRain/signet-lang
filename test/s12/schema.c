/* A deliberately small check of the schema forms used by our examples.
   Only local references. Each object here is closed and fully required. */
#include "drafts.h"

const Json *member(const Json *object, const char *key) {
  const Json *v = json_member(object, key);
  if (!v) fprintf(stderr, "Missing draft field %s\n", key);
  assert(v);
  return v;
}

int raw_is(const Json *v, const char *text) {
  return v && v->size == strlen(text) && !memcmp(v->raw, text, v->size);
}

size_t items(const Json *v) {
  const Json *p;
  size_t n = 0;
  assert(v && (v->kind == JSON_ARRAY || v->kind == JSON_OBJECT));
  for (p = v + 1; p != v->next; p = p[v->kind == JSON_OBJECT].next) ++n;
  return n;
}

static const Json *lookup(const Json *object, const char *s, size_t n) {
  const Json *k;
  if (object && object->kind == JSON_OBJECT)
    for (k = object + 1; k != object->next; k = k[1].next)
      if (k->len == n && !memcmp(k->text, s, n)) return k + 1;
  return NULL;
}

static int fits(const Json *defs, const Json *rule, const Json *v, unsigned depth);

static int closed(const Json *defs, const Json *rule, const Json *v, unsigned depth) {
  const Json *required = json_member(rule, "required"), *key, *p;
  const Json *props = json_member(rule, "properties");
  if (v->kind != JSON_OBJECT || !props || props->kind != JSON_OBJECT ||
      !required || required->kind != JSON_ARRAY || !raw_is(json_member(rule, "additionalProperties"), "false") ||
      items(required) != items(props) || items(props) != items(v)) return 0;
  for (key = required + 1; key != required->next; key = key->next) {
    if (key->kind != JSON_STRING) return 0;
    for (p = required + 1; p != key; p = p->next)
      if (key->len == p->len && !memcmp(key->text, p->text, p->len)) return 0;
    if (!fits(defs, lookup(props, key->text, key->len),
              lookup(v, key->text, key->len), depth + 1)) return 0;
  }
  return 1;
}

static int fits(const Json *defs, const Json *rule, const Json *v, unsigned depth) {
  static const char prefix[] = "#/components/schemas/";
  const size_t n = sizeof prefix - 1;
  const Json *p, *limit, *kind;
  if (depth > 16 || !v || !rule || rule->kind != JSON_OBJECT) return 0;
  if ((p = json_member(rule, "$ref"))) {
    if (items(rule) != 1 || p->kind != JSON_STRING || p->len <= n ||
        memcmp(p->text, prefix, n)) return 0;
    return fits(defs, lookup(defs, p->text + n, p->len - n), v, depth + 1);
  }
  if ((p = json_member(rule, "const"))) {
    if (items(rule) != 1 || p->kind != v->kind) return 0;
    if (p->kind == JSON_STRING)
      return p->len == v->len && !memcmp(p->text, v->text, v->len);
    return p->size == v->size && !memcmp(p->raw, v->raw, v->size);
  }
  if ((p = json_member(rule, "oneOf"))) {
    const Json *choice;
    unsigned count = 0;
    if (items(rule) != 1 || p->kind != JSON_ARRAY) return 0;
    for (choice = p + 1; choice != p->next; choice = choice->next)
      count += fits(defs, choice, v, depth + 1);
    return count == 1;
  }
  kind = json_member(rule, "type");
  if (json_is(kind, "object")) return items(rule) == 4 && closed(defs, rule, v, depth);
  if (json_is(kind, "integer")) {
    p = json_member(rule, "minimum");
    return items(rule) == 2 && v->kind == JSON_INTEGER && *v->raw != '-' &&
           (raw_is(p, "0") || (raw_is(p, "1") && !raw_is(v, "0")));
  }
  if (json_is(kind, "string")) {
    if (v->kind != JSON_STRING) return 0;
    if (items(rule) == 1) return 1;
    if ((p = json_member(rule, "not"))) {
      const Json *excluded = json_member(p, "const");
      return items(rule) == 2 && excluded && excluded->kind == JSON_STRING &&
             items(p) == 1 && !fits(defs, p, v, depth + 1);
    }
    /* A UTF-8 byte cap implies the same cap on Unicode scalar count. */
    return items(rule) == 3 && raw_is(json_member(rule, "maxLength"), "32768") &&
           raw_is(json_member(rule, "x-maxUtf8Bytes"), "32768") && v->len <= 32768;
  }
  if (json_is(kind, "array")) {
    const Json *element;
    p = json_member(rule, "minItems");
    limit = json_member(rule, "maxItems");
    element = json_member(rule, "items");
    if (v->kind != JSON_ARRAY ||
        items(rule) != 1u + (p != NULL) + (limit != NULL) + (element != NULL)) return 0;
    if (p && (!raw_is(p, "1") || !items(v))) return 0;
    if (raw_is(limit, "0")) return !items(v);
    if (limit && (!raw_is(limit, "1") || items(v) > 1)) return 0;
    if (!element) return 0;
    for (p = v + 1; p != v->next; p = p->next)
      if (!fits(defs, element, p, depth + 1)) return 0;
    return 1;
  }
  return 0;
}

int matches(const Json *schemas, const Json *schema, const Json *value) {
  return fits(schemas, schema, value, 0);
}
