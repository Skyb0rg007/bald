// LD_PRELOAD shim for `bald -run COMMAND...`.
//
// Compiler drivers find their linker on their own search paths (gcc's
// collect2 prefers the binutils `ld` beside the compiler over anything in
// PATH), so the dependable place to substitute the linker is the exec call
// itself. Every public exec and spawn entry point is wrapped, because libc's
// own wrappers call the kernel directly and cannot be interposed on one
// another. A linker named ld, ld.bfd, ld.gold, ld.lld or ld.mold, or a
// cross-prefixed `<triple>-ld*` variant, is replaced by the bald named in
// $BALD_PATH; the argument vector is passed through unchanged.
//
// This is the same interception mold's mold-wrapper.so performs; the shim is
// compiled with bald and embedded in its binary.

#define _GNU_SOURCE 1

#include <dlfcn.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static const char *const LINKERS[] = {"ld", "ld.bfd", "ld.gold", "ld.lld", "ld.mold"};

static void trace(const char *call, const char *name) {
  if (getenv("BALD_WRAPPER_DEBUG"))
    fprintf(stderr, "bald-wrapper.so: %s %s\n", call, name);
}

static int is_linker(const char *path) {
  const char *base = strrchr(path, '/');
  base = base ? base + 1 : path;
  size_t len = strlen(base);
  for (size_t i = 0; i < sizeof(LINKERS) / sizeof(LINKERS[0]); i++) {
    size_t n = strlen(LINKERS[i]);
    if (len == n && !memcmp(base, LINKERS[i], n))
      return 1;
    // A cross toolchain's `aarch64-linux-gnu-ld` and friends.
    if (len > n + 1 && base[len - n - 1] == '-' && !memcmp(base + len - n, LINKERS[i], n))
      return 1;
  }
  return 0;
}

// The replacement for a linker path, or the path itself.
static const char *substitute(const char *call, const char *path) {
  trace(call, path);
  const char *bald = getenv("BALD_PATH");
  return bald && *bald && is_linker(path) ? bald : path;
}

static void *real(const char *name) { return dlsym(RTLD_NEXT, name); }

int execve(const char *path, char *const argv[], char *const envp[]) {
  int (*next)(const char *, char *const[], char *const[]) = real("execve");
  return next(substitute("execve", path), argv, envp);
}

int execvpe(const char *file, char *const argv[], char *const envp[]) {
  int (*next)(const char *, char *const[], char *const[]) = real("execvpe");
  return next(substitute("execvpe", file), argv, envp);
}

int execv(const char *path, char *const argv[]) { return execve(path, argv, environ); }

int execvp(const char *file, char *const argv[]) { return execvpe(file, argv, environ); }

// The variadic forms collect their NULL-terminated arguments first.
#define COLLECT_ARGS(argv, arg0, ap)                                                               \
  va_list count_ap;                                                                                \
  va_copy(count_ap, ap);                                                                           \
  size_t argc = 1;                                                                                 \
  while (va_arg(count_ap, char *))                                                                 \
    argc++;                                                                                        \
  va_end(count_ap);                                                                                \
  char *argv[argc + 1];                                                                            \
  argv[0] = (char *)arg0;                                                                          \
  for (size_t i = 1; i <= argc; i++)                                                               \
    argv[i] = va_arg(ap, char *);

int execl(const char *path, const char *arg0, ...) {
  va_list ap;
  va_start(ap, arg0);
  COLLECT_ARGS(argv, arg0, ap);
  va_end(ap);
  return execve(path, argv, environ);
}

int execlp(const char *file, const char *arg0, ...) {
  va_list ap;
  va_start(ap, arg0);
  COLLECT_ARGS(argv, arg0, ap);
  va_end(ap);
  return execvpe(file, argv, environ);
}

int execle(const char *path, const char *arg0, ...) {
  va_list ap;
  va_start(ap, arg0);
  COLLECT_ARGS(argv, arg0, ap);
  char *const *envp = va_arg(ap, char *const *);
  va_end(ap);
  return execve(path, argv, envp);
}

int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
  int (*next)(pid_t *, const char *, const posix_spawn_file_actions_t *,
              const posix_spawnattr_t *, char *const[], char *const[]) = real("posix_spawn");
  return next(pid, substitute("posix_spawn", path), actions, attr, argv, envp);
}

int posix_spawnp(pid_t *pid, const char *file, const posix_spawn_file_actions_t *actions,
                 const posix_spawnattr_t *attr, char *const argv[], char *const envp[]) {
  int (*next)(pid_t *, const char *, const posix_spawn_file_actions_t *,
              const posix_spawnattr_t *, char *const[], char *const[]) = real("posix_spawnp");
  return next(pid, substitute("posix_spawnp", file), actions, attr, argv, envp);
}
