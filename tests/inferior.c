// Disposable live target. Keep the syscall site visible to both breakpoint
// kinds and report the raw return value before libc can translate it.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct timespec duration = {1, 50000000};
_Atomic unsigned long beats, gap_us;
volatile int gate;
static volatile sig_atomic_t interrupted;
unsigned calls;
static void handle_alarm(int sig) { interrupted=sig; }
__attribute__((noinline)) int bump(int *n) { ++calls; return ++*n; }
char aidbg_probe_strings[70000] = {[4094]=65, [4095]=66, [4096]=67, [4098]=68,
                       [65534]=81, [65535]=81, [65536]=81, [65537]=81};
static long now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
static void *heartbeat(void *unused) {
    (void)unused;
    long last = now();
    for (;;) {
        usleep(1000);
        long at = now();
        unsigned long gap = at - last;
        if (gap > gap_us) gap_us = gap;
        beats++;
        last = at;
    }
    return NULL;
}

__attribute__((noinline)) int slow(void) { usleep(40000); return 42; }
__attribute__((noinline)) int fault(void) { return *(volatile int *)(long)gate; }
__attribute__((noinline)) int fork_return(void) {
    int status, child = fork();
    if (child <= 0) return 23;
    if (waitpid(child, &status, 0) != child) return -1;
    return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
}
#if defined(__x86_64__)
asm(".text\n.globl invoke\ninvoke: mov %rdx,%rax\n.globl svc_site\n.type svc_site,%function\nsvc_site: syscall\nret\n.size svc_site,.-svc_site\n"
    ".globl compute\ncompute: movabs $0x100000000,%rax\n.globl race_site\nrace_site: mov %rax,%rax\nret\n");
#elif defined(__aarch64__)
asm(".text\n.balign 4\n.globl invoke\ninvoke: mov x8,x2\n.globl svc_site\n.type svc_site,%function\nsvc_site: svc #0\nret\n.size svc_site,.-svc_site\n"
    ".globl compute\ncompute: mov x0,#1\n.globl race_site\nrace_site: lsl x0,x0,#32\nret\n");
#endif
extern long invoke(struct timespec *, void *, long);
extern long compute(void);
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    setrlimit(RLIMIT_CORE, &(struct rlimit){0,0});
    if (signal(SIGUSR1,handle_alarm)==SIG_ERR) return 5;
    prctl(PR_SET_PTRACER, atoi(argv[1]),0,0,0);
    pthread_t worker;
    if (pthread_create(&worker, NULL, heartbeat, NULL)) return 3;
    memset(aidbg_probe_strings, 'a', 4093);
    setbuf(stdout, NULL);
    puts("ready");
    if (argv[2][0] == 'r') { while (!gate) {} printf("%ld\n",compute()); }
    else {
        if (getchar() != 's') {perror("getchar");return 4;}
        long start = now();
        long value = invoke(&duration,NULL,argv[2][0]=='p' ? SYS_getpid : SYS_nanosleep);
        printf("%ld %ld %lu %lu\n", value, now()-start, beats, gap_us);
    }
    while (getchar()=='b') printf("%lu\n", beats);
    return 0;
}
