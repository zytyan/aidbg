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

DWARF supplies layouts. Both `extern Packet packet;` and `extern struct Packet packet;` work. Reads, local arrays and struct copies need no `tid`. For GDB use `gdb({command:"p packet.id; ptype packet"})`, `gdb({command:"info threads"})`, `gdb({command:"thread apply all bt"})`. Request a stack or frame only when needed, as it can briefly stop threads.

## Catch a function entry

Use `c_run({client:"hit.c",until:"armed"})` with this file. Replace the function and argument names from the target source. Keep `aidbg_wait` alone in the condition. Filter inside the block.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    if (aidbg_wait(3000)) {
        if (aidbg_hit("check_site")) {
            target_local item;
            target_local sequence;
            printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
        }
        return 0;
    }
    puts("timeout");
    return 1;
}
```

- `armed` means the entry probes are installed. Trigger normal activity then. A service attached while running needs no `continue`. For a new process, `run({path:"/absolute/path"})` stops at exec. Once armed, send `gdb({command:"continue"})` alone.
- `script_wait({script_id:41,result_wait_ms:1000})` waits for completion. Substitute the returned ID. `wait_timeout` only ends this tool wait. Keep the ID. For incremental output start at `after:0`, then pass the last `next` as `after` while `more` is true or the task is active.
- `script_cancel({script_id:41})` requests early cleanup. Check `terminal` and `restored`. Use `status({})` to find active tasks. Never resubmit a call just because its reply was lost.
- Add `else if (aidbg_hit("other")) { ... }` to the same wait to observe either entry. Use `while (aidbg_wait(1000))` with a sample limit for repeated hits. Read `target_local name;` inside the matching branch. The server releases each hit automatically.
- One observation and one independent read-only C program can run together. Finish or cancel both before a pause, target call, definition change or GDB control.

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

For a target function with an output pointer, verify the prototype, side effects and a suitable thread first. Use `c_run({client:"call.c",tid:3142})`. A real call may change state or block.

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
