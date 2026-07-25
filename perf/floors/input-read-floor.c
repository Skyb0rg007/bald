// Parallel read of every input byte (an upper bound on what any linker must
// touch), and of just the structural tables parse actually reads.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static char **paths; static int npath, nthread; static volatile unsigned long sink;
static void *worker(void *arg) {
    long id=(long)arg; unsigned long s=0;
    for (int i=id;i<npath;i+=nthread) {
        int fd=open(paths[i],O_RDONLY); if(fd<0) continue;
        struct stat st;
        if(fstat(fd,&st)==0&&st.st_size>0){
            unsigned char *p=mmap(NULL,st.st_size,PROT_READ,MAP_PRIVATE,fd,0);
            if(p!=MAP_FAILED) for(long o=0;o<st.st_size;o+=64) s+=p[o];
        }
        close(fd);
    }
    sink+=s; return NULL;
}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
int main(int argc,char**argv){
    nthread=argc>1?atoi(argv[1]):16; paths=malloc(sizeof(char*)*100000);
    char buf[4096];
    while(fgets(buf,sizeof buf,stdin)){buf[strcspn(buf,"\n")]=0; if(buf[0]) paths[npath++]=strdup(buf);}
    for(int rep=0;rep<4;rep++){
        pthread_t th[256]; double t0=now();
        for(long i=0;i<nthread;i++) pthread_create(&th[i],NULL,worker,(void*)i);
        for(long i=0;i<nthread;i++) pthread_join(th[i],NULL);
        double t1=now();
        if(rep==3) printf("threads=%2d  touch every cache line of %d files: %6.2f ms\n",nthread,npath,(t1-t0)*1e3);
    }
    return 0;
}
