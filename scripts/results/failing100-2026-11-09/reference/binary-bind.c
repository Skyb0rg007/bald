#define _GNU_SOURCE
#include <dlfcn.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static const char *bound(const char *path) {
 const char *old=getenv("BALD_TEST_BAKED_BINARY"),*replacement=getenv("CARGO_BIN_EXE_bald");
 return old&&replacement&&strcmp(path,old)==0 ? replacement : path;
}
int execve(const char *path,char *const argv[],char *const envp[]) {
 int (*next)(const char *,char *const[],char *const[])=dlsym(RTLD_NEXT,"execve");return next(bound(path),argv,envp);
}
int posix_spawn(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attr,char *const argv[],char *const envp[]) {
 int (*next)(pid_t *,const char *,const posix_spawn_file_actions_t *,const posix_spawnattr_t *,char *const[],char *const[])=dlsym(RTLD_NEXT,"posix_spawn");return next(pid,bound(path),actions,attr,argv,envp);
}
int posix_spawnp(pid_t *pid,const char *path,const posix_spawn_file_actions_t *actions,const posix_spawnattr_t *attr,char *const argv[],char *const envp[]) {
 int (*next)(pid_t *,const char *,const posix_spawn_file_actions_t *,const posix_spawnattr_t *,char *const[],char *const[])=dlsym(RTLD_NEXT,"posix_spawnp");return next(pid,bound(path),actions,attr,argv,envp);
}
