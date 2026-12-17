/* Strict, length-delimited JSON for one stdio frame. No locale, numeric
   conversion, implicit terminator or allocation per value. */
#include "mcp/json.h"
#include <string.h>

static int take(JsonReader *r, char c) {
  if (r->at == r->end || *r->at != c) return 0;
  ++r->at;
  return 1;
}

static void spaces(JsonReader *r) {
  while (take(r, ' ') || take(r, '\r') || take(r, '\t') || take(r, '\n')) {}
}

static int word(JsonReader *r, const char *s) {
  size_t n = strlen(s);
  if ((size_t)(r->end - r->at) < n || memcmp(r->at, s, n)) return 0;
  r->at += n;
  return 1;
}

static int digits(JsonReader *r) {
  const char *begin = r->at;
  while (r->at != r->end && *r->at >= '0' && *r->at <= '9') ++r->at;
  return r->at != begin;
}

static int number(JsonReader *r, Json *v) {
  take(r, '-');
  if (!take(r, '0') && !digits(r)) return 0;
  v->kind = JSON_INTEGER;
  if (take(r, '.')) {
    v->kind = JSON_OTHER;
    if (!digits(r)) return 0;
  }
  if (take(r, 'e') || take(r, 'E')) {
    v->kind = JSON_OTHER;
    if (!take(r, '-')) take(r, '+');
    if (!digits(r)) return 0;
  }
  return 1;
}

static int hex4(JsonReader *r, unsigned *n) {
  unsigned i, x = 0;
  if (r->end - r->at < 4) return 0;
  for (i = 0; i < 4; ++i) {
    char c = *r->at++;
    x <<= 4;
    if (c >= '0' && c <= '9') x |= (unsigned)(c - '0');
    else if (c >= 'a' && c <= 'f') x |= (unsigned)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') x |= (unsigned)(c - 'A' + 10);
    else return 0;
  }
  *n = x;
  return 1;
}

/* Every decoded byte consumes at least one wire byte. Even a surrogate
   pair consumes 12 bytes and emits only four. */
static int escape(JsonReader *r) {
  unsigned a, b;
  char c;
  if (r->at == r->end) return 0;
  c = *r->at++;
  switch (c) {
  case '"': case '\\': case '/': break;
  case 'b': c = '\b'; break;
  case 'f': c = '\f'; break;
  case 'n': c = '\n'; break;
  case 'r': c = '\r'; break;
  case 't': c = '\t'; break;
  case 'u':
    if (!hex4(r, &a)) return 0;
    if (a >= 0xd800 && a <= 0xdbff) {
      if (!word(r, "\\u") || !hex4(r, &b) || b < 0xdc00 || b > 0xdfff) return 0;
      a = 0x10000 + ((a - 0xd800) << 10) + b - 0xdc00;
    } else if (a >= 0xdc00 && a <= 0xdfff) return 0;
    if (a < 0x80) c = (char)a;
    else {
      if (a >= 0x10000) {
        r->strings[r->used++] = (char)(0xf0 | (a >> 18));
        r->strings[r->used++] = (char)(0x80 | ((a >> 12) & 63));
      } else if (a >= 0x800) r->strings[r->used++] = (char)(0xe0 | (a >> 12));
      if (a >= 0x800) r->strings[r->used++] = (char)(0x80 | ((a >> 6) & 63));
      else r->strings[r->used++] = (char)(0xc0 | (a >> 6));
      c = (char)(0x80 | (a & 63));
    }
    break;
  default: return 0;
  }
  r->strings[r->used++] = c;
  return 1;
}

static int raw_char(JsonReader *r) {
  const unsigned char *s = (const unsigned char *)r->at;
  size_t i, n;
  if (*s < 32 || (*s >= 0x80 && (*s < 0xc2 || *s > 0xf4))) return 0;
  n = *s < 0x80 ? 1 : *s < 0xe0 ? 2 : *s < 0xf0 ? 3 : 4;
  if ((size_t)(r->end - r->at) < n) return 0;
  for (i = 1; i < n; ++i) if ((s[i] & 0xc0) != 0x80) return 0;
  if ((*s == 0xe0 && s[1] < 0xa0) || (*s == 0xed && s[1] >= 0xa0) ||
      (*s == 0xf0 && s[1] < 0x90) || (*s == 0xf4 && s[1] >= 0x90)) return 0;
  memcpy(r->strings + r->used, s, n);
  r->used += n;
  r->at += n;
  return 1;
}

static int string(JsonReader *r, Json *v) {
  size_t start = r->used;
  v->kind = JSON_STRING;
  if (!take(r, '"')) return 0;
  while (!take(r, '"')) {
    if (r->at == r->end || !(take(r, '\\') ? escape(r) : raw_char(r))) return 0;
  }
  v->text = r->strings + start;
  v->len = r->used - start;
  return 1;
}

static int value(JsonReader *r, unsigned depth);

static int container(JsonReader *r, Json *v, unsigned depth) {
  int object = *r->at++ == '{';
  char end = object ? '}' : ']';
  unsigned members = 0;
  if (depth == 32) return 0;
  v->kind = object ? JSON_OBJECT : JSON_ARRAY;
  spaces(r);
  if (take(r, end)) return 1;
  do {
    if (object) {
      const Json *k, *key;
      spaces(r);
      if (++members > 128 || r->at == r->end || *r->at != '"') return 0;
      key = r->values + r->count;
      if (!value(r, depth + 1)) return 0;
      for (k = v + 1; k != key; k = k[1].next)
        if (k->len == key->len && !memcmp(k->text, key->text, k->len)) return 0;
      spaces(r);
      if (!take(r, ':')) return 0;
    }
    if (!value(r, depth + 1)) return 0;
    spaces(r);
  } while (take(r, ','));
  return take(r, end);
}

static int value(JsonReader *r, unsigned depth) {
  Json *v;
  spaces(r);
  if (r->at == r->end || r->count == MCP_VALUES) return 0;
  v = &r->values[r->count++];
  v->raw = r->at;
  if (*r->at == '"') {
    if (!string(r, v)) return 0;
  } else if (*r->at == '{' || *r->at == '[') {
    if (!container(r, v, depth)) return 0;
  } else if (word(r, "true") || word(r, "false") || word(r, "null")) {
    v->kind = JSON_OTHER;
  } else if (!number(r, v)) return 0;
  v->size = (size_t)(r->at - v->raw);
  v->next = r->values + r->count;
  return 1;
}

const Json *json_parse(JsonReader *r, const char *line, size_t len) {
  if (len > MCP_LINE) return NULL;
  r->at = line;
  r->end = line + len;
  r->count = r->used = 0;
  if (!value(r, 0)) return NULL;
  spaces(r);
  return r->at == r->end ? r->values : NULL;
}

int json_is(const Json *v, const char *text) {
  return v && v->kind == JSON_STRING && v->len == strlen(text) && !memcmp(v->text, text, v->len);
}

const Json *json_member(const Json *v, const char *key) {
  const Json *k;
  if (v && v->kind == JSON_OBJECT)
    for (k = v + 1; k != v->next; k = k[1].next)
      if (json_is(k, key)) return k + 1;
  return NULL;
}
