/* Independent plugin-api.h ABI probe: numeric tags are the GNU ABI, not
 * generated from Bald's declarations. No LLVM implementation is involved. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
struct file { const char *name; int fd; int64_t offset, size; void *handle; };
struct sym { char *name, *version; unsigned char def, type, kind, unused;
  int visibility; uint64_t size; char *comdat; int resolution; };
struct tv { int tag; union { int val; const char *string; void *ptr; } u; };
static int (*add)(void *, int, const struct sym *);
static int (*get[3])(void *, int, struct sym *);
static int (*input)(const void *, struct file *);
static int (*release)(const void *);
static int (*view)(void *, const void **);
static int (*addfile)(const char *);
static int (*addlib)(const char *);
static int (*addpath)(const char *);
static void *handles[512];
static int count, mode;
static const char *output;
static int claim(const struct file *f, int *claimed) {
  if(mode == 1) { *claimed=0; return 0; }
  if(mode == 2) return 3;
  if(count == 512) return 3;
  struct file reopened;
  const void *bytes;
  char copy[4];
  if(input(f->handle,&reopened) || reopened.size != f->size ||
     read(reopened.fd,copy,4)!=4 || view(f->handle,&bytes) ||
     memcmp(copy,bytes,4) || release(f->handle)) return 3;
  handles[count++]=f->handle;
  struct sym s={.name="probe",.def=0,.size=4};
  if(add(f->handle,1,&s)) return 3;
  *claimed=1; return 0;
}
static int claim_v2(const struct file *f, int *claimed, int known_used) {
  int before=count;
  int status=claim(f,claimed);
  if(!known_used) count=before;
  return status;
}
static int finish(void) {
  if(mode==8) return count==0 ? 0 : 3;
  if(mode==9) return count!=0 ? 0 : 3;
  for(int i=0;i<count;i++) {
    struct sym s={.name="probe"};
    for(int v=0;v<3;v++) {
      if(mode==6 && i==count-1) {
        if(get[v](handles[i],1,&s)!=(v==2 ? 1 : 3)) return 3;
      } else if(get[v](handles[i],1,&s) || s.resolution!=2) return 3;
      if(get[v](handles[i],0,NULL)) return 3;
      if(get[v](handles[i],-1,&s)!=3) return 3;
      if(get[v](handles[i],1,NULL)!=3) return 3;
      if(get[v]((void *)(uintptr_t)99999,1,&s)!=3) return 3;
    }
    struct file f;
    const void *p;
    char b[4];
    if(input(handles[i],&f) || read(f.fd,b,4)!=4 || view(handles[i],&p) ||
       memcmp(b,p,4) || release(handles[i])) return 3;
    if(input(handles[i],&f) || lseek(f.fd,0,SEEK_CUR)!=0) return 3;
  }
  if(mode==3) return 3;
  if(mode==4) {
    if(addlib("first") || addlib("second") || addlib("first") || addpath("/probe/lib")) return 3;
  }
  return addfile(output);
}
static int cleanup(void) { return 0; }
int onload(struct tv *t) {
  int (*regclaim)(int (*)(const struct file *,int *))=0;
  int (*regclaim2)(int (*)(const struct file *,int *,int))=0;
  int (*regall)(int (*)(void))=0, (*regclean)(int (*)(void))=0;
  for(;t->tag;t++) switch(t->tag) {
    case 1: if(t->u.val!=1) return 3; break;
    case 4: if(!strncmp(t->u.string,"mode=",5)) mode=atoi(t->u.string+5);
            else output=t->u.string;
            break;
    case 5: regclaim=t->u.ptr; break;
    case 35: regclaim2=t->u.ptr; break;
    case 6: regall=t->u.ptr; break;
    case 7: regclean=t->u.ptr; break;
    case 8: add=t->u.ptr; break;
    case 9: get[0]=t->u.ptr; break;
    case 25: get[1]=t->u.ptr; break;
    case 28: get[2]=t->u.ptr; break;
    case 10: addfile=t->u.ptr; break;
    case 12: input=t->u.ptr; break;
    case 13: release=t->u.ptr; break;
    case 14: addlib=t->u.ptr; break;
    case 16: addpath=t->u.ptr; break;
    case 18: view=t->u.ptr; break;
  }
  if(!regclaim||!regall||!regclean||!add||!get[0]||!get[1]||!get[2]||
     !addfile||!input||!release||!addlib||!addpath||!view||!output) return 3;
  if(mode==5) return 3;
  if((mode==7 || mode==8 || mode==9) && (!regclaim2 || regclaim2(claim_v2))) return 3;
  return regclaim(claim) || regall(finish) || regclean(cleanup);
}
