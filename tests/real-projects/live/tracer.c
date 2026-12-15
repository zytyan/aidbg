/* Optional test-only permission for one debugger on Linux with Yama scope 1.
 * nginx creates its worker after exec. The kernel clears the grant on fork. */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <unistd.h>

static unsigned long tracer;

static void allow_debugger(void) {
    if (prctl(PR_SET_PTRACER, tracer, 0UL, 0UL, 0UL) == -1 && errno != EINVAL)
        _exit(125);
}

__attribute__((constructor)) static void setup(void) {
    const char *value = getenv("AIDBG_TRACER_PID");
    if (!value) return;
    char *end;
    errno = 0;
    long pid = strtol(value, &end, 10);
    if (errno || *end || pid <= 0 || pid > INT_MAX) _exit(125);
    tracer = pid;
    allow_debugger();
    if (pthread_atfork(NULL, NULL, allow_debugger)) _exit(125);
}
