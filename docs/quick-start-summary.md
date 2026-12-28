# aidbg Quick Start

## Read a running process

1. `connect({})` once. Already connected? Keep this session.
2. `attach({pid:1234})` with the real PID. The service keeps running. To find it use `shell({command:"ps -eo pid,comm,args"})`.
3. Read a global without stopping threads. Replace `target_word` and its type with an actual symbol.

```
c_run({src:"extern unsigned target_word; int main(void){return target_word;}"})
```

`rc` is the return value of `int main(void)`. Use `printf` for wide values, strings or multiple results. Send C blocks as `c_run({src:...})` or put one in `probe.c` and use `c_run({client:"probe.c"})`. For a server file use `c_run({server:"/tmp/probe.c"})`. Without `main` a file only registers definitions.

```c
#include <stdio.h>
extern demo::Node ports[343];
int main(void) {
    unsigned count = 0;
    for (int i = 0; i < 343; ++i)
        if (ports[i].ready) ++count;
    printf("ready=%u\n", count);
    return 0;
}
```

DWARF supplies layouts. Both `extern Packet packet;` and `extern struct Packet packet;` work. Reads, local arrays and struct copies need no `tid`. For types, parameter names and values use `gdb({command:"ptype /o Packet; whatis check_site; info scope check_site; p packet.id"})`. For threads use `gdb({command:"info threads"})`, `gdb({command:"thread apply all bt"})`. Request a stack or frame only when needed, as it can briefly stop threads.

## Catch a function entry

For ongoing traffic send the code below as `c_run({src:...})`. Use one source field. Add `until:"armed"` to trigger activity yourself after installation.

Use the actual function and parameter names. Declare each as `target_local name;` without a type. The block repeats within one 1–10000 ms window.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    aidbg_breakpoint("check_site", 3000) {
        target_local item;
        target_local sequence;
        if (!item) continue;
        printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
        return 0;
    }
    puts("timeout");
    return 1;
}
```

- For a specific ID add `if (item->id != 42) continue;` before printing. Reaching the closing brace also resumes the thread and waits again. For one match use `return 0;` so the timeout message only runs on timeout. `break;` also reaches the code after the block. For several hits use `if (++n == 4) break;` and check `n` afterwards.
- Choose a function, `"lib.so!work"`, `"worker.c:42"`, `"lib.so+0x1234"` or a target PC. `aidbg_breakpoint` uses hardware. To temporarily patch private code use `aidbg_software_breakpoint("work",1500) { printf("tid=%d pc=%lx\n",aidbg_tid(),aidbg_reg("pc")); return 0; }`.
- For multiple entries write `aidbg_wait(1500) { aidbg_breakpoint("a") { ... } aidbg_breakpoint("b") { ... } }`. Only the group takes a timeout. Both arm together when execution reaches the group. Put shared counters before it and filters inside each entry.
- `armed` means the event group is installed. Trigger normal activity then. A service attached while running needs no `continue`. For a new process, `run({path:"/absolute/path"})` stops at exec. Once armed, send `gdb({command:"continue"})` alone.
- `script_wait({script_id:41,result_wait_ms:1000})` waits for completion. Substitute the returned ID. `wait_timeout` only ends this tool wait. Keep the ID. For incremental output start at `after:0`, then pass the last `next` as `after` while `more` is true or the task is active.
- `script_cancel({script_id:41})` requests early cleanup. Check `terminal` and `restored`. Use `status({})` to find active tasks. Never resubmit a call just because its reply was lost.
- One observation and one independent read-only C program can run together. Finish or cancel both before a pause, target call, definition change or GDB control.

## Inspect inside C

Include `<aidbg.h>`. Use these statements inside `main`. For other event blocks see `docs({section:"c"})`.

- `aidbg_gdb("ptype /o Packet; info scope check_site");` prints layout and parameter names before you need a stop. For a global use `printf("%u\n", packet.id);` after declaring `extern Packet packet;`.
- `aidbg_iter(t in aidbg_threads()) { printf("%d %s\n", t.tid, t.name); }` lists threads while the service runs.
- At a hit use `aidbg_gdb("info args");` or `aidbg_iter(f in aidbg_frames(6)) { printf("#%u %s\n", f.index, f.function); }`. Check a caller with `aidbg_frame(1, "dispatch") { target_local key; printf("%u\n", key); }`.
- For a future 32-bit integer return on x86-64 use `aidbg_return("work",1500) { printf("tid=%d eax=%u\n",aidbg_tid(),(unsigned)aidbg_reg("eax")); return 0; }`. On AArch64 use `w0`. The block sees the caller.
- `<aidbg.h>` includes `<signal.h>`. Use `target_signal(SIGUSR1,1000) { const aidbg_siginfo_t *s=aidbg_siginfo(); printf("tid=%d signo=%d sender=%d\n",aidbg_tid(),s->si_signo,s->has_sender?s->si_pid:-1); return 0; }`. Check `gdb({command:"info signals SIGUSR1"})` for the current policy. Delivery follows it.
- Include `<sys/syscall.h>` for `aidbg_catch_syscall(SYS_openat,AIDBG_EXIT,500) { const aidbg_syscall_t *s=aidbg_syscall_info(); printf("%s rc=%ld failed=%d\n",s->pathname,s->result,s->failed); return 0; }`. Set `c_run.tid` to limit kernel stops.

## Catch a write

Use `%lu` for the 64-bit samples, even when watching a smaller object. On x86-64 `before` is the previous sample and `pc` points after the access. Confirm the store instruction with `disassemble` if needed.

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

## Inspect a selected thread or call a real function

Get the Linux TID with `gdb({command:"info threads"})`. For a short stack sample replace `3142` below. The second argument is a required timeout in milliseconds.

```c
#include <aidbg.h>
int main(void) {
    aidbg_pause(one(3142), 50) { aidbg_bt(6); }
    return 0;
}
```

To stop two threads together use `aidbg_pause(some(3142,3143), 50) { aidbg_thread(3142) { aidbg_bt(4); } }`. To stop every thread use `aidbg_pause(all, 50) { ... }`. A group runs the block once. All members share the timeout. Use `aidbg_thread(tid)` to select a stopped member before reading its frame.

For a target function with an output pointer, verify the prototype, side effects and a suitable thread first. Use `c_run({src:...,tid:3142})`. A real call may change state or block.

```c
#include <stdio.h>
extern unsigned add_to(unsigned *, unsigned);
int main(void) {
    unsigned value = 37;
    unsigned result = add_to(&value, 5);
    printf("result=%u value=%u\n", result, value);
    return 0;
}
```

Keep local pointers alive until the target has finished using them. `docs({section:"c"})` covers shared storage and frame variables. See `docs({section:"guide"})` for GDB and more examples, `docs({section:"core_dump"})` for core files.
