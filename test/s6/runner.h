#ifndef SIGNET_S6_RUNNER_H
#define SIGNET_S6_RUNNER_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifdef NDEBUG
#error "assertions must stay enabled"
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
  int exited;
  int exit_code;
  int sig;
  uint8_t *out;
  size_t out_len;
  uint8_t *err;
  size_t err_len;
} ProcRes;

static void proc_free(ProcRes *r) {
  free(r->out);
  free(r->err);
  memset(r, 0, sizeof *r);
}

static void buf_append(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *src, size_t n) {
  if (*len + n + 1 > *cap) {
    size_t nc = *cap ? *cap * 2 : 4096;
    while (nc < *len + n + 1) nc *= 2;
    *buf = realloc(*buf, nc);
    assert(*buf != NULL);
    *cap = nc;
  }
  if (n) memcpy(*buf + *len, src, n);
  *len += n;
  (*buf)[*len] = 0;
}

static void set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  assert(fl >= 0);
  assert(fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0);
}

static unsigned s6_proc_calls;

static void run_proc(const char *cwd, const uint8_t *in_data, size_t in_len,
                     char *const argv[], ProcRes *res) {
  int in_p[2], out_p[2], err_p[2], st = 0;
  pid_t pid, ended;
  size_t out_cap = 0, err_cap = 0, in_pos = 0;
  int in_open = 1, out_open = 1, err_open = 1;

  memset(res, 0, sizeof *res);
  buf_append(&res->out, &res->out_len, &out_cap, NULL, 0);
  buf_append(&res->err, &res->err_len, &err_cap, NULL, 0);
  assert(pipe(in_p) == 0 && pipe(out_p) == 0 && pipe(err_p) == 0);
  signal(SIGPIPE, SIG_IGN);
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    close(in_p[1]);
    close(out_p[0]);
    close(err_p[0]);
    if (cwd && chdir(cwd) != 0) _exit(125);
    setenv("DENO_NO_UPDATE_CHECK", "1", 1);
    if (dup2(in_p[0], 0) < 0 || dup2(out_p[1], 1) < 0 || dup2(err_p[1], 2) < 0) _exit(126);
    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);
    execvp(argv[0], argv);
    _exit(127);
  }
  close(in_p[0]);
  close(out_p[1]);
  close(err_p[1]);
  if (!in_len) {
    close(in_p[1]);
    in_open = 0;
  } else {
    set_nonblock(in_p[1]);
  }
  set_nonblock(out_p[0]);
  set_nonblock(err_p[0]);

  while (in_open || out_open || err_open) {
    struct pollfd pfds[3];
    int nfds = 0, idx_in = -1, idx_out = -1, idx_err = -1, rc;
    if (in_open)  { idx_in  = nfds; pfds[nfds].fd = in_p[1];  pfds[nfds].events = POLLOUT; nfds++; }
    if (out_open) { idx_out = nfds; pfds[nfds].fd = out_p[0]; pfds[nfds].events = POLLIN;  nfds++; }
    if (err_open) { idx_err = nfds; pfds[nfds].fd = err_p[0]; pfds[nfds].events = POLLIN;  nfds++; }
    rc = poll(pfds, (nfds_t)nfds, 60000);
    if (rc < 0 && errno == EINTR) continue;
    assert(rc > 0);
    if (idx_in >= 0 && (pfds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
      ssize_t w = write(in_p[1], in_data + in_pos, in_len - in_pos);
      if (w > 0) {
        in_pos += (size_t)w;
        if (in_pos >= in_len) { close(in_p[1]); in_open = 0; }
      } else if (w < 0 && errno != EAGAIN && errno != EINTR) {
        close(in_p[1]);
        in_open = 0;
      }
    }
    if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
      uint8_t tmp[4096];
      ssize_t r = read(out_p[0], tmp, sizeof tmp);
      if (r > 0) buf_append(&res->out, &res->out_len, &out_cap, tmp, (size_t)r);
      else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) { close(out_p[0]); out_open = 0; }
    }
    if (idx_err >= 0 && (pfds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
      uint8_t tmp[4096];
      ssize_t r = read(err_p[0], tmp, sizeof tmp);
      if (r > 0) buf_append(&res->err, &res->err_len, &err_cap, tmp, (size_t)r);
      else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) { close(err_p[0]); err_open = 0; }
    }
  }
  do { ended = waitpid(pid, &st, 0); } while (ended < 0 && errno == EINTR);
  assert(ended == pid);
  if (WIFEXITED(st)) {
    res->exited = 1;
    res->exit_code = WEXITSTATUS(st);
  } else if (WIFSIGNALED(st)) {
    res->sig = WTERMSIG(st);
  }
  ++s6_proc_calls;
}

static unsigned s6_dir_seq;

static void make_fresh_dir(char out[128], const char *tag) {
  snprintf(out, 128, "/tmp/signet-s6-%s-%ld-%u", tag, (long)getpid(), ++s6_dir_seq);
  assert(mkdir(out, 0700) == 0);
}

static uint8_t *read_whole_file(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  uint8_t *buf;
  long sz;
  assert(f != NULL);
  assert(fseek(f, 0, SEEK_END) == 0);
  sz = ftell(f);
  assert(sz >= 0);
  assert(fseek(f, 0, SEEK_SET) == 0);
  buf = malloc((size_t)sz + 1);
  assert(buf != NULL);
  if (sz > 0) assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
  buf[sz] = 0;
  fclose(f);
  *out_len = (size_t)sz;
  return buf;
}

static void write_whole_file(const char *path, const uint8_t *data, size_t len) {
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  if (len) assert(fwrite(data, 1, len, f) == len);
  assert(fclose(f) == 0);
}

static void copy_file(const char *src, const char *dst) {
  size_t n = 0;
  uint8_t *b = read_whole_file(src, &n);
  write_whole_file(dst, b, n);
  free(b);
}

static int files_equal(const char *a, const char *b) {
  size_t na = 0, nb = 0;
  uint8_t *ba = read_whole_file(a, &na);
  uint8_t *bb = read_whole_file(b, &nb);
  int eq = na == nb && (na == 0 || memcmp(ba, bb, na) == 0);
  free(ba);
  free(bb);
  return eq;
}

static int file_exists(const char *path) {
  struct stat st;
  return stat(path, &st) == 0;
}

static void hex_encode(const uint8_t *b, size_t n, char *out) {
  static const char h[] = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; ++i) {
    out[2 * i]     = h[b[i] >> 4];
    out[2 * i + 1] = h[b[i] & 15u];
  }
  out[2 * n] = 0;
}

static int hex_nib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  return -1;
}

static int hex_decode(const char *s, uint8_t *out, size_t cap, size_t *out_len) {
  size_t n = strlen(s), i;
  if ((n & 1) || n / 2 > cap) return 0;
  for (i = 0; i < n / 2; ++i) {
    int hi = hex_nib(s[2 * i]), lo = hex_nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  *out_len = n / 2;
  return 1;
}

static size_t b64_decode(const char *s, size_t slen, uint8_t *out, size_t cap) {
  static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  int tab[128];
  size_t i, o = 0;
  for (i = 0; i < 128; ++i) tab[i] = -1;
  for (i = 0; i < 64; ++i) tab[(unsigned char)abc[i]] = (int)i;
  while (slen && (s[slen - 1] == '\n' || s[slen - 1] == '\r')) --slen;
  assert(slen > 0 && slen % 4 == 0);
  for (i = 0; i < slen; i += 4) {
    int c0 = (unsigned char)s[i] < 128 ? tab[(unsigned char)s[i]] : -1;
    int c1 = (unsigned char)s[i + 1] < 128 ? tab[(unsigned char)s[i + 1]] : -1;
    int c2 = s[i + 2] == '=' ? 0 : ((unsigned char)s[i + 2] < 128 ? tab[(unsigned char)s[i + 2]] : -1);
    int c3 = s[i + 3] == '=' ? 0 : ((unsigned char)s[i + 3] < 128 ? tab[(unsigned char)s[i + 3]] : -1);
    uint32_t v;
    assert(c0 >= 0 && c1 >= 0 && c2 >= 0 && c3 >= 0);
    v = ((uint32_t)c0 << 18) | ((uint32_t)c1 << 12) | ((uint32_t)c2 << 6) | (uint32_t)c3;
    assert(o < cap); out[o++] = (uint8_t)((v >> 16) & 255u);
    if (s[i + 2] != '=') { assert(o < cap); out[o++] = (uint8_t)((v >> 8) & 255u); }
    if (s[i + 3] != '=') { assert(o < cap); out[o++] = (uint8_t)(v & 255u); }
  }
  return o;
}

static int json_str(const char *line, const char *key, char *dst, size_t cap) {
  char pat[64];
  const char *p, *e;
  size_t n;
  snprintf(pat, sizeof pat, "\"%s\":\"", key);
  p = strstr(line, pat);
  if (!p) return 0;
  p += strlen(pat);
  e = strchr(p, '"');
  if (!e) return 0;
  n = (size_t)(e - p);
  if (n >= cap) return 0;
  memcpy(dst, p, n);
  dst[n] = 0;
  return 1;
}

static int json_u32(const char *line, const char *key, uint32_t *out) {
  char pat[64];
  const char *p;
  unsigned long v;
  char *end = NULL;
  snprintf(pat, sizeof pat, "\"%s\":", key);
  p = strstr(line, pat);
  if (!p) return 0;
  p += strlen(pat);
  if (*p < '0' || *p > '9') return 0;
  v = strtoul(p, &end, 10);
  if (!end || end == p || v > 4294967295UL) return 0;
  *out = (uint32_t)v;
  return 1;
}

static size_t wasi_pack_req(uint32_t op, uint32_t caller, uint32_t height,
                            const uint8_t *in, size_t in_len,
                            const uint8_t *wit, size_t wit_len,
                            uint8_t *buf, size_t cap) {
  assert(20 + in_len + wit_len <= cap);
  buf[0]  = (uint8_t)(op >> 24);     buf[1]  = (uint8_t)(op >> 16);
  buf[2]  = (uint8_t)(op >> 8);      buf[3]  = (uint8_t)op;
  buf[4]  = (uint8_t)(caller >> 24); buf[5]  = (uint8_t)(caller >> 16);
  buf[6]  = (uint8_t)(caller >> 8);  buf[7]  = (uint8_t)caller;
  buf[8]  = (uint8_t)(height >> 24); buf[9]  = (uint8_t)(height >> 16);
  buf[10] = (uint8_t)(height >> 8);  buf[11] = (uint8_t)height;
  buf[12] = (uint8_t)(in_len >> 24); buf[13] = (uint8_t)(in_len >> 16);
  buf[14] = (uint8_t)(in_len >> 8);  buf[15] = (uint8_t)in_len;
  buf[16] = (uint8_t)(wit_len >> 24);buf[17] = (uint8_t)(wit_len >> 16);
  buf[18] = (uint8_t)(wit_len >> 8); buf[19] = (uint8_t)wit_len;
  if (in_len) memcpy(buf + 20, in, in_len);
  if (wit_len) memcpy(buf + 20 + in_len, wit, wit_len);
  return 20 + in_len + wit_len;
}

#endif
