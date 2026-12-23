#define _GNU_SOURCE
#include <unistd.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdlib.h>
#include <fcntl.h>
struct record { uintptr_t caller, size, kind; };
struct output { volatile uintptr_t tid, count; struct record entries[1048576]; };
static struct output *logfile;
static _Thread_local uintptr_t tid;
__attribute__((constructor)) static void prepare(void) {
  const char *path = getenv("AIDBG_ALLOC_FILE");
  if (!path) return;
  int fd = open(path,O_RDWR);
  if (fd<0) abort();
  logfile=mmap(NULL,sizeof(*logfile),PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
  if (logfile==MAP_FAILED) abort();
  close(fd);
}
static inline void record(void *pc, size_t size, int kind) {
  if(!logfile || !logfile->tid) return;
  if(!tid) tid=gettid();
  if (tid!=logfile->tid) return;
  uintptr_t i=logfile->count;
  if (i>=1048576) return;
  logfile->entries[i]=(struct record){(uintptr_t)pc-1,size,kind};
  logfile->count=i+1;
}
void *malloc(size_t);
void *calloc(size_t,size_t);
void *realloc(void*,size_t);
void free(void*);
int posix_memalign(void**,size_t,size_t);
#define RECORD(n,k) record(__builtin_return_address(0),n,k)
void *__wrap_malloc(size_t n){RECORD(n,1);return malloc(n);}
void *__wrap_calloc(size_t n,size_t s){RECORD(n*s,2);return calloc(n,s);}
void *__wrap_realloc(void *p,size_t n){RECORD(n,3);return realloc(p,n);}
void __wrap_free(void *p){if(p) RECORD(0,4);free(p);}
int __wrap_posix_memalign(void **p,size_t a,size_t n){RECORD(n,5);return posix_memalign(p,a,n);}
