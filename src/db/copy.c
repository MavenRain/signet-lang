#include "db/internal.h"
#include <errno.h>
#include <fcntl.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const suffix[] = {"-journal", "-wal", "-shm"};

int local_path(const char *file) {
  size_t n, i;
  if (!file || !*file || !strcmp(file, ":memory:") || !strncmp(file, "file:", 5)) return 0;
  n = strlen(file);
  for (i = 0; i < sizeof suffix / sizeof *suffix; ++i) {
    size_t len = strlen(suffix[i]);
    if (n >= len && !strcasecmp(file + n - len, suffix[i])) return 0;
  }
  return 1;
}

int no_sidecar(const char *file, Diag *d) {
  char path[4096];
  unsigned i;
  struct stat st;
  for (i = 0; i < sizeof suffix / sizeof *suffix; ++i) {
    int n = snprintf(path, sizeof path, "%s%s", file, suffix[i]);
    if (n < 0 || n >= (int)sizeof path)
      return diag_fail(d, "DB_FILE", NULL, "file name too long");
    if (!lstat(path, &st) || errno != ENOENT)
      return diag_fail(d, "DB_SIDECAR", NULL, "check for a %s file", suffix[i]);
  }
  return 1;
}

static int checked_file(const char *file, Diag *d) {
  Editor *e = editor_open(file, DB_READ, d);
  if (!e) return 0;
  if (!editor_close(e)) return diag_fail(d, "DB_FILE", NULL, "cannot close database");
  return no_sidecar(file, d);
}

static int open_retry(const char *path, int flags, mode_t mode) {
  int fd;
  do {
    fd = open(path, flags, mode);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

static int read_all(int fd, unsigned char *buf, size_t count) {
  while (count) {
    ssize_t n = read(fd, buf, count);
    if (n < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (!n) return 0;
    buf += (size_t)n;
    count -= (size_t)n;
  }
  return 1;
}

static int write_all(int fd, const unsigned char *buf, size_t count) {
  while (count) {
    ssize_t n = write(fd, buf, count);
    if (n < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (!n) return 0;
    buf += (size_t)n;
    count -= (size_t)n;
  }
  return 1;
}

static int at_eof(int fd) {
  unsigned char byte;
  ssize_t n;
  do {
    n = read(fd, &byte, 1);
  } while (n < 0 && errno == EINTR);
  return n == 0;
}

static int sync_fd(int fd) {
  int rc;
#ifdef F_FULLFSYNC
  do {
    rc = fcntl(fd, F_FULLFSYNC, 0);
  } while (rc < 0 && errno == EINTR);
  if (!rc) return 1;
  if (errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) return 0;
#endif
  do {
    rc = fsync(fd);
  } while (rc < 0 && errno == EINTR);
  return !rc;
}

static int sync_parent(const char *dest) {
  char dir[4096];
  const char *slash = strrchr(dest, '/');
  size_t len;
  int fd, ok;
  if (!slash) {
    dir[0] = '.';
    dir[1] = 0;
  } else if (slash == dest) {
    dir[0] = '/';
    dir[1] = 0;
  } else {
    len = (size_t)(slash - dest);
    if (len >= sizeof dir) return 0;
    memcpy(dir, dest, len);
    dir[len] = 0;
  }
  fd = open_retry(dir, O_RDONLY | O_DIRECTORY, 0);
  if (fd < 0) return 0;
  ok = sync_fd(fd);
  if (close(fd)) ok = 0;
  return ok;
}

static int transfer_bytes(int in, int out, off_t size, int compare) {
  unsigned char buf[16384], copy[sizeof buf];
  while (size > 0) {
    size_t count = size > (off_t)sizeof buf ? sizeof buf : (size_t)size;
    if (!read_all(in, buf, count)) return 0;
    if (!compare) {
      if (!write_all(out, buf, count)) return 0;
    } else if (!read_all(out, copy, count) || memcmp(buf, copy, count)) return 0;
    size -= (off_t)count;
  }
  return at_eof(in) && (!compare || at_eof(out));
}

/* The operator must stop all other users for the full transfer.
   Never copy a journal or overwrite a destination. A failed transfer
   can leave a partial destination. Do not use it. */
int editor_copy(const char *from, const char *dest, Diag *error) {
  int in, out = -1, ok = 0;
  struct stat st;
  diag_init(error);
  if (!local_path(from) || !local_path(dest))
    return diag_fail(error, "DB_FILE", NULL, "need two local paths");
  if (!no_sidecar(from, error) || !no_sidecar(dest, error) || !checked_file(from, error)) return 0;
  in = open_retry(from, O_RDONLY | O_NOFOLLOW, 0);
  if (in >= 0 && !fstat(in, &st) && S_ISREG(st.st_mode) && st.st_size > 0 &&
      st.st_size <= DB_PAGES * 4096 && st.st_size % 4096 == 0) {
    out = open_retry(dest, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    ok = out >= 0 && transfer_bytes(in, out, st.st_size, 0) && sync_fd(out)
         && !lseek(in, 0, SEEK_SET) && !lseek(out, 0, SEEK_SET)
         && transfer_bytes(in, out, st.st_size, 1);
  }
  if (in >= 0 && close(in)) ok = 0;
  if (out >= 0 && close(out)) ok = 0;
  if (ok && !sync_parent(dest)) ok = 0;
  if (!ok) return diag_fail(error, "DB_FILE", NULL, "cannot create or verify a fresh copy");
  return no_sidecar(from, error) && no_sidecar(dest, error) && checked_file(dest, error);
}
