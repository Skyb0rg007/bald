/* GNU linker-plugin library callback fixture, independent of LLVM/GCC. */
#include <stdint.h>
#include <string.h>
#include <unistd.h>
struct file { const char *name; int fd; int64_t offset, size; void *handle; };
struct sym { char *name, *version; unsigned char def, type, kind, unused;
  int visibility; uint64_t size; char *comdat; int resolution; };
struct tv { int tag; union { int val; const char *string; void *ptr; } u; };
static int (*addsymbols)(void *, int, const struct sym *);
static int (*addfile)(const char *), (*addlib)(const char *), (*addpath)(const char *);
static const char *opts[64];
static int count;
static int claim(const struct file *f,int *claimed) {
  char b[4];
  if(pread(f->fd,b,4,f->offset)!=4 || memcmp(b,"BC\300\336",4)) { *claimed=0; return 0; }
  struct sym s={.name="ir_marker",.def=0};
  *claimed=1; return addsymbols(f->handle,1,&s);
}
static int finish(void) {
  for(int i=0;i<count;i++) {
    const char *v=opts[i]; int rc;
    if(!strncmp(v,"lib=",4)) rc=addlib(v+4);
    else if(!strncmp(v,"path=",5)) rc=addpath(v+5);
    else rc=addfile(v);
    if(rc) return rc;
  }
  return 0;
}
int onload(struct tv *t) {
  int (*regclaim)(int (*)(const struct file *,int *))=0;
  int (*regall)(int (*)(void))=0;
  for(;t->tag;t++) switch(t->tag) {
    case 4: if(count==64) return 3; opts[count++]=t->u.string; break;
    case 5: regclaim=t->u.ptr; break;
    case 6: regall=t->u.ptr; break;
    case 8: addsymbols=t->u.ptr; break;
    case 10: addfile=t->u.ptr; break;
    case 14: addlib=t->u.ptr; break;
    case 16: addpath=t->u.ptr; break;
  }
  if(!regclaim||!regall||!addsymbols||!addfile||!addlib||!addpath) return 3;
  return regclaim(claim)||regall(finish);
}
