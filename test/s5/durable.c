#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#include "reserve.h"

#ifdef NDEBUG
#error "the comparison needs assertions"
#endif

/* Only synthetic indices in fresh, unlinked files. No key or share. */
static int temporary(void) {
  char file[] = "build/leaf-XXXXXX";
  int fd = mkstemp(file);
  assert(fd >= 0 && !unlink(file));
  return fd;
}

static int child_status(pid_t pid) {
  int status;
  assert(waitpid(pid,&status,0) == pid && WIFEXITED(status));
  return WEXITSTATUS(status);
}

static void race(void) {
  int fd = temporary(),mark = temporary(),gate[2];
  unsigned i,wins = 0;
  pid_t pid[4];
  Binding b = {2,3,5,101};
  assert(initialize(fd,mark,b) && !pipe(gate));
  for (i = 0; i < 4; ++i) {
    pid[i] = fork();
    assert(pid[i] >= 0);
    if (!pid[i]) {
      char ch;
      int code;
      close(gate[1]);
      if (read(gate[0],&ch,1) != 1) _exit(90);
      b.request += i;
      code = reserve_leaf(fd,mark,b,0);
      _exit(code);
    }
  }
  close(gate[0]);
  assert(write(gate[1],"test",4) == 4);
  close(gate[1]);
  for (i = 0; i < 4; ++i) {
    int code = child_status(pid[i]);
    assert(code == RESERVED || code == UNAVAILABLE);
    wins += code == RESERVED;
  }
  assert(wins == 1);
  assert(reserve_leaf(fd,mark,b,0) == UNAVAILABLE);
  assert(!close(fd) && !close(mark));
}

static void interruption(unsigned cut) {
  int fd = temporary(),mark = temporary();
  Binding b = {2,3,5,101};
  pid_t pid;
  assert(initialize(fd,mark,b));
  pid = fork();
  assert(pid >= 0);
  if (!pid) {
    reserve_leaf(fd,mark,b,cut);
    _exit(99);
  }
  assert(child_status(pid) == (int)(30+cut));
  assert(reserve_leaf(fd,mark,b,0) == (cut == 1 ? QUARANTINE : UNAVAILABLE));
  ++b.request;
  assert(reserve_leaf(fd,mark,b,0) != RESERVED);
  assert(!close(fd) && !close(mark));
}

static void recovery(void) {
  int fd = temporary(),mark = temporary(),stale = temporary(),old = temporary();
  int alias = dup(fd);
  Binding b = {2,3,5,101},other = b;
  assert(alias >= 0 && !initialize(fd,alias,b));
  assert(initialize(fd,mark,b) && initialize(stale,old,b));
  assert(reserve_leaf(fd,alias,b,0) == QUARANTINE);
  ++other.epoch;
  assert(reserve_leaf(fd,mark,other,0) == QUARANTINE);
  other = b;
  ++other.key_index;
  assert(reserve_leaf(fd,mark,other,0) == QUARANTINE);
  other = b;
  ++other.leaf;
  assert(reserve_leaf(fd,mark,other,0) == QUARANTINE);
  assert(reserve_leaf(fd,mark,b,0) == RESERVED);
  assert(reserve_leaf(fd,mark,b,0) == UNAVAILABLE);
  assert(!settle(fd,mark,other));
  other = b;
  ++other.request;
  assert(!settle(fd,mark,other));
  assert(!settle(mark,mark,b) && !settle(fd,alias,b));
  assert(settle(fd,mark,b));
  assert(!settle(fd,mark,b));
  assert(reserve_leaf(fd,mark,b,0) == UNAVAILABLE);
  ++b.request;
  assert(reserve_leaf(fd,mark,b,0) == UNAVAILABLE);
  assert(reserve_leaf(stale,mark,b,0) == QUARANTINE);
  assert(reserve_leaf(fd,old,b,0) == QUARANTINE);
  assert(reserve_leaf(fd,-1,b,0) == QUARANTINE);
  assert(reserve_leaf(stale,old,b,0) == RESERVED);
  assert(!ftruncate(fd,1));
  assert(reserve_leaf(fd,mark,b,0) == QUARANTINE);
  assert(!close(alias) && !close(fd) && !close(mark) && !close(stale) && !close(old));
}

int main(void) {
  race();
  interruption(1);
  interruption(2);
  recovery();
  puts("S5 affine: 1 of 4, two crash cuts, stale copies quarantined, isolated restore reused");
  return 0;
}
