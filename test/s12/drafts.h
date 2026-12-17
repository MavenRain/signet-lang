#ifndef SIGNET_S12_DRAFTS_H
#define SIGNET_S12_DRAFTS_H

#include "../s10/cases.h"
#include "mcp/json.h"

/* Only the closed schema vocabulary in the local OpenAPI draft. */
int matches(const Json *schemas, const Json *schema, const Json *value);
int raw_is(const Json *value, const char *text);
size_t items(const Json *container);
const Json *member(const Json *object, const char *key);

#endif
