# aidbg Quick Start

## Read without pausing

Use real names and IDs. Skip `connect` or `attach` if already done.

```
connect({})
attach({pid:1234})
c_run({src:"extern Packet packet; int main(void){return packet.id;}"})
```

Send one program per `c_run({src:...})`. Read the result of `main` in `rc`. Reads need no `tid`.

### PID, fields and arguments

```
shell({command:"ps -eo pid,comm,args"})
gdb({command:"ptype /o Packet; p packet.id"})
gdb({command:"whatis check_site; info scope check_site"})
gdb({command:"ptype ports; p ports[0].id"})
```

### Print from C with a literal query

```c
#include <aidbg.h>
int main(void) {
    int i = 1;
    return aidbg_gdb("p ports[i].id; p packet.port->id; p target_word");
}
```

### Count ready ports

For `sizeof ports` use `extern Port ports[343];`.

```c
#include <stdio.h>
extern Port ports[];
int main(void) {
    unsigned count = 0;
    for (int i = 0; i < 343; ++i)
        if (ports[i].ready) ++count;
    printf("ready=%u\n", count);
    return 0;
}
```

### Compare a file-scope DWARF enum

```c
extern Connection *current_conn;
int main(void) {
    Connection *c = current_conn;
    return c && c->state == conn_closed;
}
```

### Check progress over 100 ms

Sleep outside pauses and event blocks.

```c
#include <stdio.h>
#include <unistd.h>
extern volatile unsigned heartbeat;
int main(void) {
    unsigned first = heartbeat;
    usleep(100000);
    unsigned last = heartbeat;
    printf("%u -> %u\n", first, last);
    return 0;
}
```

### Format and parse locally

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern unsigned target_word;
int main(void) {
    char text[32];
    int n = snprintf(text, sizeof text, "word=%u", target_word);
    if (n < 0 || (size_t)n >= sizeof text) return 1;
    char *value = strchr(text, '=') + 1;
    printf("%s (%zu digits)\n", text, strlen(value));
    return strtoul(value, NULL, 10) == target_word ? 0 : 2;
}
```

## Catch a matching call and print its caller

For live traffic, `c_run({src:...})` waits for a match. Use actual argument names.

```c
#include <aidbg.h>
int main(void) {
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            if (!item || !item->ready) continue;
            printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
            aidbg_bt(3);
            return 0;
        }
        aidbg_timeout(3s) { break; }
    }
    puts("timeout");
    return 1;
}
```

### Count two sites together

Omit `tid(3142, 3143)` for all threads.

```c
#include <aidbg.h>
int main(void) {
    unsigned checks = 0, dispatches = 0;
    aidbg_listen {
        aidbg_breakpoint("dispatch_check", tid(3142, 3143), hardware) {
            ++dispatches;
        }
        aidbg_breakpoint("check_site") {
            if (++checks == 2) break;
        }
        aidbg_timeout(3s) { break; }
    }
    printf("checks=%u dispatches=%u\n", checks, dispatches);
    return checks == 2 ? 0 : 1;
}
```

### Read arguments by position on the first hit

Hardware is the default. Use `software` only with permission to patch code.

```c
#include <aidbg.h>
int main(void) {
    aidbg_listen(once) {
        aidbg_breakpoint("check_site", software) {
            Port *item = aidbg_arg(0);
            unsigned seq = (unsigned)(uintptr_t)aidbg_arg(1);
            printf("tid=%d pc=%lx seq=%u\n", aidbg_tid(), aidbg_reg("pc"), seq);
            if (item) printf("id=%u\n", item->id);
            return 0;
        }
        aidbg_timeout(2s) { break; }
    }
    return 1;
}
```

### Find the writer

x86-64 reports the previous sample and the PC after the access.

```c
#include <aidbg.h>
extern volatile unsigned completed_checks;
int main(void) {
    aidbg_watchpoint(&completed_checks, sizeof completed_checks, AIDBG_WRITE, 1000) {
        const aidbg_watch_t *w = aidbg_watch_info();
        printf("tid=%d reported_pc=%lx before=%lu after=%lu\n", aidbg_tid(), w->pc, w->before, w->after);
        aidbg_bt(6);
        return 0;
    }
    puts("timeout");
    return 1;
}
```

### 32-bit return on x86-64 (AArch64 uses `w0`)

```c
#include <aidbg.h>
int main(void) {
    aidbg_return("dispatch_check", 1500) {
        printf("tid=%d eax=%u\n", aidbg_tid(), (unsigned)aidbg_reg("eax"));
        return 0;
    }
    return 1;
}
```

### Who sent SIGUSR1?

```
gdb({command:"info signals SIGUSR1"})
```

```c
#include <aidbg.h>
int main(void) {
    target_signal(SIGUSR1, 1000) {
        const aidbg_siginfo_t *s = aidbg_siginfo();
        printf("tid=%d signo=%d sender=%d\n", aidbg_tid(), s->si_signo,
               s->has_sender ? s->si_pid : -1);
        return 0;
    }
    return 1;
}
```

### Trace openat on one thread

`c_run({src:...,tid:3142})` limits syscall stops.

```c
#include <aidbg.h>
#include <sys/syscall.h>
int main(void) {
    aidbg_catch_syscall(SYS_openat, AIDBG_EXIT, 500) {
        const aidbg_syscall_t *s = aidbg_syscall_info();
        printf("%s rc=%ld failed=%d\n", s->pathname, s->result, s->failed);
        return 0;
    }
    return 1;
}
```

## Inspect threads

Stack reads can briefly pause threads.

```
gdb({command:"info threads"})
gdb({command:"thread apply all bt"})
gdb({command:"thread 3142; bt; frame 0; info args; info locals"})
```

### List threads without pausing

```c
#include <aidbg.h>
int main(void) {
    aidbg_foreach(t in aidbg_threads())
        printf("tid=%d stopped=%d name=%s\n", t.tid, t.stopped, t.name);
    return 0;
}
```

### Inspect the caller's locals

```c
#include <aidbg.h>
int main(void) {
    aidbg_listen(once) {
        aidbg_breakpoint("check_site") {
            aidbg_gdb("p sequence; p item ? item->id : 0; p/x $pc");
            aidbg_foreach(f in aidbg_frames(6)) {
                printf("#%u pc=%lx sp=%lx %s %s:%u\n",
                       f.index, f.pc, f.sp, f.function, f.file, f.line);
            }
            aidbg_frame(1, "dispatch_check") {
                target_local caller_key;
                aidbg_gdb("info locals");
                return caller_key;
            }
        }
        aidbg_timeout(1500ms) { break; }
    }
    return -1;
}
```

### Pause one thread for up to 50 ms

```c
#include <aidbg.h>
int main(void) {
    aidbg_pause(one(3142), 50) { aidbg_bt(6); }
    return 0;
}
```

### Pause a group inside `main`

- `aidbg_pause(some(3142,3143), 50) { aidbg_thread(3142) { aidbg_bt(4); } }`
- `aidbg_pause(all, 50) { aidbg_thread(3142) { aidbg_bt(4); } }`

## Call a target function

Verify permission, effects, prototype and a safe Linux TID. Call after leaving the listener.

```
gdb({command:"whatis read_limits; info threads"})
```

Use `c_run({src:...,tid:3142})`. Keep `limits` alive until the target finishes using it.

```c
#include <stdio.h>
extern Port ports[343];
extern int read_limits(unsigned id, PortLimits *out);
int main(void) {
    for (int i = 0; i < 343; ++i) {
        if (ports[i].id != 42) continue;
        unsigned value = ports[i].ready;
        PortLimits limits = {0};
        int rc = read_limits(42, &limits);
        if (rc) { printf("read_limits rc=%d\n", rc); return 1; }
        printf("index=%d value=%u max=%u over=%d\n",
               i, value, limits.max, value > limits.max);
        return 0;
    }
    puts("no match");
    return 1;
}
```

### Local and target calls

```c
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    char text[] = "37";
    int local = atoi(text);
    int remote = aidbg_run_in_target(atoi(text));
    printf("local=%d target=%d\n", local, remote);
    return 0;
}
```

Check `target calls 1/1 returned`. Never repeat a call after a lost reply.

## After `wait_timeout`

Wait by ID for `cleanup complete`.

```
script_wait({script_id:41,result_wait_ms:1000})
```

Or cancel and check `terminal` and `restored`.

```
script_cancel({script_id:41})
script_wait({script_id:41,result_wait_ms:1000})
```

## Files and references

For a file use `c_run({client:"probe.c"})` or `c_run({server:"/tmp/probe.c"})`.

```
docs({section:"guide"})
docs({section:"c"})
docs({section:"core_dump"})
```
