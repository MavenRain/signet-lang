#ifndef SIGNET_MCP_SERVER_H
#define SIGNET_MCP_SERVER_H

#include <stdio.h>

int mcp_run(FILE *in, FILE *out, FILE *err, size_t arena_limit);

#endif
