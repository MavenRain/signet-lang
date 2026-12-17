#ifndef SIGNET_MCP_JSON_H
#define SIGNET_MCP_JSON_H

#include <stddef.h>

#define MCP_LINE 65536
#define MCP_VALUES 1024

typedef enum { JSON_OBJECT, JSON_ARRAY, JSON_STRING, JSON_INTEGER, JSON_OTHER } JsonKind;

/* Preorder. A container ends at next. Each object key is followed by its
   value. Strings have explicit lengths, including after escape decoding. */
typedef struct Json Json;
struct Json {
  JsonKind kind;
  const char *raw, *text;
  size_t size, len;
  Json *next;
};

typedef struct {
  Json values[MCP_VALUES];
  char strings[MCP_LINE];
  const char *at, *end;
  size_t count, used;
} JsonReader;

const Json *json_parse(JsonReader *r, const char *line, size_t len);
const Json *json_member(const Json *object, const char *key);
int json_is(const Json *value, const char *text);

#endif
