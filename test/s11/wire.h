#ifndef SIGNET_S11_WIRE_H
#define SIGNET_S11_WIRE_H

#include "../s10/cases.h"

#define RPC "{\"jsonrpc\":\"2.0\","
#define INIT "\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"," \
             "\"capabilities\":{},\"clientInfo\":{\"name\":\"local\",\"version\":\"1\"}}}"
#define READY RPC "\"method\":\"notifications/initialized\"}"
#define CALL "\"method\":\"tools/call\",\"params\":{\"name\":\"check\",\"arguments\":"
#define LIST "\"method\":\"tools/list\"}"
#define PING "\"method\":\"ping\"}"

void start(void);
void stop(int status);
void send_bytes(const char *s, size_t n);
void send_line(const char *s);
void success(const char *id, const char *body);
void error_reply(const char *id, int code);
void ready(void);
void ping(void);
void protocol(void);
void documented(void);
void documented_result(const char *id, const char *source, const char *code);
void small_protocol(void);

#endif
