/* Independent GNU plugin ABI fixture: a second claim/load is observable. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
struct file { const char *name; int fd; int64_t offset, size; void *handle; };
struct sym { char *name, *version; unsigned char def, type, kind, unused;
  int visibility; uint64_t size; char *comdat; int resolution; };
struct tv { int tag; union { int val; const char *string; void *ptr; } u; };
static int (*add)(void *, int, const struct sym *);
static int (*addfile)(const char *);
static int decline, claims;
static void log_event(const char *event) { printf("%s %ld\n",event,(long)getpid()); fflush(stdout); }
static int claim(const struct file *f, int *claimed) {
  struct sym s={.name="_start",.def=0};
  log_event("claim"); *claimed=!decline;
  if(decline) return 0;
  s.name=claims++ ? "unused" : "_start";
  if(claims==2 && getenv("BALD_TEST_PLUGIN_FAIL_SECOND")) return 3;
  if(getenv("BALD_TEST_PLUGIN_FAIL_CLAIM")) return 3;
  return add(f->handle,1,&s);
}
static int finish(void) {
  log_event("finish");
  if(decline) return 0;
  if(getenv("BALD_TEST_PLUGIN_FAIL_FINISH")) return 3;
  return addfile(getenv("BALD_TEST_PLUGIN_NATIVE"));
}
static int cleanup(void) {
  log_event("cleanup");
  if(decline) return 0;
  return unlink(getenv("BALD_TEST_PLUGIN_NATIVE")) ? 3 : 0;
}
int onload(struct tv *t) {
  int (*regclaim)(int (*)(const struct file *,int *))=0;
  int (*regall)(int (*)(void))=0, (*regclean)(int (*)(void))=0;
  log_event("load");
  for(;t->tag;t++) switch(t->tag) {
    case 4: if(!strcmp(t->u.string,"decline")) decline=1; break;
    case 5: regclaim=t->u.ptr; break;
    case 6: regall=t->u.ptr; break;
    case 7: regclean=t->u.ptr; break;
    case 8: add=t->u.ptr; break;
    case 10: addfile=t->u.ptr; break;
  }
  if(!regclaim||!regall||!regclean||!add||!addfile) return 3;
  return regclaim(claim) || regall(finish) || regclean(cleanup);
}
