#ifndef SIGNET_TEST_RESERVE_H
#define SIGNET_TEST_RESERVE_H

#include <stdint.h>
#include <sys/stat.h>

/* One comparison cell. The mark is a separate monotone file. Its
   lock covers the whole decision and both flushes for this cell. */
enum { RESERVED = 1, UNAVAILABLE, QUARANTINE };
typedef struct { uint32_t epoch,key_index,leaf,request; } Binding;
typedef struct { Binding b; uint32_t phase,inverse; } Cell;

static int lock_file(int fd, short kind) {
  struct flock lock;
  int rc;
  memset(&lock,0,sizeof lock);
  lock.l_type = kind;
  lock.l_whence = SEEK_SET;
  do { rc = fcntl(fd,F_SETLKW,&lock); } while (rc < 0 && errno == EINTR);
  return !rc;
}

static int distinct_files(int fd, int mark, struct stat *a, struct stat *b) {
  return fd >= 0 && mark >= 0 && fd != mark && !fstat(fd,a) && !fstat(mark,b)
    && (a->st_dev != b->st_dev || a->st_ino != b->st_ino);
}

static int put_cell(int fd, Cell c) {
  const unsigned char *p = (const unsigned char *)&c;
  size_t off = 0;
  int rc;
  c.inverse = ~c.phase;
  while (off < sizeof c) {
    ssize_t n = pwrite(fd,p+off,sizeof c-off,(off_t)off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (!n) return 0;
    off += (size_t)n;
  }
  do { rc = fsync(fd); } while (rc < 0 && errno == EINTR);
  return !rc;
}

static int get_cell(int fd, Cell *c) {
  struct stat st;
  unsigned char *p = (unsigned char *)c;
  size_t off = 0;
  if (fstat(fd,&st) || st.st_size != (off_t)sizeof *c) return 0;
  while (off < sizeof *c) {
    ssize_t n = pread(fd,p+off,sizeof *c-off,(off_t)off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (!n) return 0;
    off += (size_t)n;
  }
  return c->inverse == ~c->phase && c->phase <= 2;
}

static int initialize(int fd, int mark, Binding b) {
  struct stat a,m;
  Cell c = {b,0,0};
  c.b.request = 0;
  return distinct_files(fd,mark,&a,&m) && !a.st_size && !m.st_size
    && put_cell(mark,c) && put_cell(fd,c);
}

static int matches(Cell a, Cell high, Binding b) {
  return a.b.epoch == b.epoch && a.b.key_index == b.key_index && a.b.leaf == b.leaf
    && a.b.epoch == high.b.epoch && a.b.key_index == high.b.key_index
    && a.b.leaf == high.b.leaf && a.b.request == high.b.request
    && high.phase == (unsigned)(a.phase != 0);
}

static int reserve_leaf(int fd, int mark, Binding b, unsigned cut) {
  struct stat sa,sm;
  Cell a,high,next = {b,1,0};
  int reply = QUARANTINE;
  if (!distinct_files(fd,mark,&sa,&sm) || !lock_file(mark,F_WRLCK)) return QUARANTINE;
  if (get_cell(fd,&a) && get_cell(mark,&high) && matches(a,high,b)) {
    if (a.phase) reply = UNAVAILABLE;
    else if (put_cell(mark,next)) {
      if (cut == 1) _exit(31);
      if (put_cell(fd,next)) {
        if (cut == 2) _exit(32);
        reply = RESERVED;
      }
    }
  }
  return lock_file(mark,F_UNLCK) ? reply : QUARANTINE;
}

/* Every exit after a reservation, including abort and refusal, can
   only advance the local status to spent. No transition restores it. */
static int settle(int fd, int mark, Binding b) {
  struct stat sa,sm;
  Cell a,high;
  int ok = 0;
  if (!distinct_files(fd,mark,&sa,&sm) || !lock_file(mark,F_WRLCK)) return 0;
  if (get_cell(fd,&a) && get_cell(mark,&high) && matches(a,high,b)
      && a.phase == 1 && a.b.request == b.request) {
    a.phase = 2;
    ok = put_cell(fd,a);
  }
  return lock_file(mark,F_UNLCK) && ok;
}

#endif
