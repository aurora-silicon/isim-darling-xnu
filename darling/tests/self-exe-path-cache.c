// The path of a process's own executable, which libsystem_kernel asks darlingserver for once per process and then
// keeps (proc_info.c's darling_executable_path), must stay right across fork and exec:
// - proc_pidpath(getpid()) gives the same absolute path every time, and csops(CS_OPS_STATUS) on itself gives the
//   same flags every time (csops keeps its own status the same way);
// - a forked child, which inherits the parent's cached path under the parent's pid, gets its own (the same
//   executable) and the same csops status, and proc_pidpath(getppid()) gives the parent's;
// - after the child, which has its path cached, execs a copy of this program at another path, the copy gets the
//   copy's path, and proc_pidpath(getppid()) still gives the parent's (it is never served from the cache).
// Usage: self-exe-path-cache [<dir to put the copy in, default /tmp>]
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CS_OPS_STATUS 0
int csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);

static int self_path(char* out) {
  char again[PROC_PIDPATHINFO_MAXSIZE];
  if (proc_pidpath(getpid(), out, PROC_PIDPATHINFO_MAXSIZE) <= 0 || out[0] != '/') {
    fprintf(stderr, "pid %d: proc_pidpath of itself failed (%s)\n", getpid(), strerror(errno));
    return -1;
  }
  for (int i = 0; i < 3; i++) {
    if (proc_pidpath(getpid(), again, sizeof(again)) <= 0 || strcmp(out, again) != 0) {
      fprintf(stderr, "pid %d: proc_pidpath of itself changed: %s, then %s\n", getpid(), out, again);
      return -1;
    }
  }
  return 0;
}

static int self_status(uint32_t* flags) {
  uint32_t again = 0;
  if (csops(getpid(), CS_OPS_STATUS, flags, sizeof(*flags)) != 0) {
    fprintf(stderr, "pid %d: csops(CS_OPS_STATUS) of itself failed (%s)\n", getpid(), strerror(errno));
    return -1;
  }
  if (csops(0, CS_OPS_STATUS, &again, sizeof(again)) != 0 || again != *flags) {
    fprintf(stderr, "pid %d: csops(CS_OPS_STATUS) of itself changed: 0x%x, then 0x%x\n", getpid(), *flags, again);
    return -1;
  }
  return 0;
}

static int parent_is(const char* expected) {
  char path[PROC_PIDPATHINFO_MAXSIZE];
  if (proc_pidpath(getppid(), path, sizeof(path)) <= 0 || strcmp(path, expected) != 0) {
    fprintf(stderr, "pid %d: proc_pidpath of the parent gave \"%s\", expected %s\n", getpid(), path, expected);
    return -1;
  }
  return 0;
}

static int copy_file(const char* from, const char* to) {
  char buf[65536];
  ssize_t n;
  int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (in < 0 || out < 0)
    return -1;
  while ((n = read(in, buf, sizeof(buf))) > 0)
    if (write(out, buf, n) != n)
      return -1;
  close(in);
  return close(out) == 0 && n == 0 ? 0 : -1;
}

static int wait_ok(pid_t pid) {
  int status;
  return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(int argc, char** argv) {
  char path[PROC_PIDPATHINFO_MAXSIZE], child[PROC_PIDPATHINFO_MAXSIZE], copy[PROC_PIDPATHINFO_MAXSIZE];
  uint32_t flags, child_flags;

  // the exec'd copy: "copy <its own path> <the parent's path>"
  if (argc == 4 && strcmp(argv[1], "copy") == 0) {
    if (self_path(path) != 0 || self_status(&flags) != 0)
      return 1;
    char want[PATH_MAX];
    if (!realpath(argv[2], want)) // /tmp is a link to /private/tmp
      snprintf(want, sizeof(want), "%s", argv[2]);
    if (strcmp(path, want) != 0) {
      fprintf(stderr, "exec'd copy: proc_pidpath of itself gave %s, expected %s\n", path, want);
      return 1;
    }
    return parent_is(argv[3]) == 0 ? 0 : 1;
  }

  if (self_path(path) != 0 || self_status(&flags) != 0)
    return 1;

  pid_t pid = fork();
  if (pid == 0) {
    if (self_path(child) != 0 || self_status(&child_flags) != 0)
      _exit(1);
    if (strcmp(child, path) != 0 || child_flags != flags) {
      fprintf(stderr, "forked child: %s 0x%x, parent %s 0x%x\n", child, child_flags, path, flags);
      _exit(1);
    }
    _exit(parent_is(path) == 0 ? 0 : 1);
  }
  if (pid < 0 || wait_ok(pid) != 0) {
    fprintf(stderr, "forked child failed\n");
    return 1;
  }

  snprintf(copy, sizeof(copy), "%s/self-exe-path-cache-copy.%d", argc > 1 ? argv[1] : "/tmp", getpid());
  if (copy_file(path, copy) != 0) {
    fprintf(stderr, "copying %s to %s failed\n", path, copy);
    return 1;
  }
  pid = fork();
  if (pid == 0) {
    if (self_path(child) != 0) // fill the child's cache before the exec
      _exit(1);
    execl(copy, copy, "copy", copy, path, (char*)NULL);
    fprintf(stderr, "exec of %s failed (%s)\n", copy, strerror(errno));
    _exit(1);
  }
  int failed = pid < 0 || wait_ok(pid) != 0;
  unlink(copy);
  if (failed) {
    fprintf(stderr, "exec'd copy failed\n");
    return 1;
  }
  puts("ok");
  return 0;
}
