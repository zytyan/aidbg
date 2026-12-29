# aidbg workflow

## Start with running data

```
connect({})
attach({pid:1234})
c_run({src:"extern unsigned target_word; int main(void){return target_word;}"})
```

Substitute the PID and a real global. `attach` keeps the service running. Skip `connect` or `attach` if already done. `shell({command:"ps -eo pid,comm,args"})` runs on the server. Keep the session token private. To reconnect after a transport loss, use `connect({session:"previous-token"})` while the session is still live. Check `status` before taking another action.

Use a short C file for loops and formatting. For example, save this as `ports.c` and call `c_run({client:"ports.c"})`. For a file already on the server use `c_run({server:"/srv/ports.c"})`. String source can also go directly in `src`.

```c
#include <stdio.h>
extern Port ports[];
int main(void) {
    unsigned n = 0;
    for (unsigned i = 0; i < 343; i++) {
        if (!ports[i].ready) continue;
        if (n < 8) printf("ports[%u] id=%u\n", i, ports[i].id);
        n++;
    }
    printf("ready=%u\n", n);
    return 0;
}
```

Use `extern Port ports[];` with a known element count. For `sizeof ports` supply the bound, e.g. `extern Port ports[343];`. For a pointer variable use `extern Port *ports;`. Use target enum constants from DWARF directly in expressions such as `if (c->state == conn_closed) continue;`.

DWARF resolves C tags, typedefs and qualified C++ types. Use `extern Packet packet;` or `extern struct Packet packet;`. Local arrays, struct copies and string literals work without `tid`, including on a core. If the declaration is unavailable, write the exact struct before `extern`. A read from a running process may see changes. Use `volatile` for reads that must be repeated.

For a second sample on a running service, use `#include <unistd.h>` and `usleep(100000);` between reads in `main`. This waits 100 ms in the debugger and leaves the service running. Use `<string.h>` for `strnlen(buf,sizeof buf)` or `memcmp(a,b,n)`, and `<stdio.h>` for `snprintf(buf,sizeof buf,"id=%u",id)`.

## GDB inspection

Run each line as a separate tool call. Replace the sample TID, symbol and addresses. GDB maintains its own selection and convenience variables within the session. C scripts select threads explicitly.

```
gdb({command:"show architecture; info files; info sharedlibrary"})
gdb({command:"ptype /o Packet; whatis check_site; info scope check_site; info functions check_site"})
gdb({command:"p check_site; x/6i check_site"})
gdb({command:"info signals SIGUSR1"})
gdb({command:"p packet; p/x &packet; x/16xb &packet"})
gdb({command:"set $p=&packet; p $p->id"})
gdb({command:"disassemble /m check_site"})
gdb({command:"info threads"})
gdb({command:"thread apply all bt"})
gdb({command:"thread 3142; bt; frame 0; info args; info locals"})
gdb({command:"info registers; x/6i $pc"})
gdb({command:"help"})
```

- Use `thread TID` with a Linux TID. A live stack or register inspection may briefly stop threads. Consecutive inspections need not see the same state. Use a bounded C block for a consistent stop.
- For source use `list FUNCTION`, `info line FUNCTION` and `disassemble /m FUNCTION`. Use `info symbol ADDRESS` for an address. `x/16gx ADDRESS` reads 16 eight-byte words. `x/s ADDRESS` reads a string.
- Use `set $i = 0` and `p ports[$i].id`. A failed command can leave earlier successful assignments in place. `p` and `whatis` inspect values and types. A standalone `call fn(args)` deliberately executes a real function on a suitable selected live thread with DWARF. Verify it can safely return. Prefer `c_run` for output buffers and explicit prototypes.
- The MCP GDB tool limits execution controls. For the first matching entry use `aidbg_listen { aidbg_breakpoint("work") { target_local item; if (!item) continue; aidbg_bt(3); break; } aidbg_timeout(2s) { break; } }`. For a short interrupt use `aidbg_pause`. For a source location replace `"work"` with `"worker.c:42"`. To catch writes use `aidbg_watchpoint(&count,sizeof count,AIDBG_WRITE,1000) { const aidbg_watch_t *w=aidbg_watch_info(); printf("%lu -> %lu\n",w->before,w->after); return 0; }`. Use `docs({section:"c"})` for software breakpoints, returns, signal delivery and syscall entry or exit.
- Inside C include `<aidbg.h>`. `aidbg_gdb("ptype /o Packet; p packet.id");` takes a literal and prints values from C or DWARF. Use `aidbg_foreach(t in aidbg_threads()) printf("%d %s\n",t.tid,t.name);` while running. In a hit or selected pause, use `aidbg_gdb("info args; p item->id; p/x $pc");`, `aidbg_gdb("info locals");` or `aidbg_foreach(f in aidbg_frames(4)) { printf("%u %s\n",f.index,f.function); }`.
- If a fatal signal is pending, inspect `status`, the stopped thread and its backtrace before deciding. Delivering the signal or detaching can terminate the target. Discarding it does not repair the faulting instruction.

## Observe events and keep state

Use this code as the `src` string. The program runs `main` once. Its counters persist across hits. When it reaches `aidbg_listen` the server installs both entries together. Each hit runs its own block. Use `aidbg_timeout(5s) { break; }` to leave after five seconds. Without a timeout block the default is 60s.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    unsigned n = 0, first = 0, last = 0;
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            if (n == 0) first = item->id;
            last = item->id;
            if (++n == 2) break;
        }
        aidbg_breakpoint("ready") {
            puts("ready");
        }
        aidbg_timeout(5s) { break; }
    }
    if (n != 2) { printf("timeout after %u samples\n", n); return 1; }
    printf("first=%u last=%u\n", first, last);
    return 0;
}
```

For a service with ongoing traffic use `c_run({src:...})`. If you need to trigger activity yourself, use the following sequence. For an unconditional first event `aidbg_listen(once)` ends even on `continue`.

1. `c_run({src:...,until:"armed",result_wait_ms:2000})`. Keep the returned `script_id`. If the reply timed out before arming, poll `script_wait({script_id:41,after:0,result_wait_ms:1000})`. Check the **current** active group before triggering activity. An old `armed` record can remain after it ends.
2. Once armed, trigger normal application activity. On an attached service leave it running. For a fresh `run({path:"/srv/app",arg:["--mode","demo"]})` paused at exec, send `gdb({command:"continue"})` alone after arming. Cancellation or timeout before that command leaves the launch stop intact. Use `run({path:"/srv/app",pause:false})` when a startup probe is unnecessary.
3. During the wait you may submit one independent reader, for example `c_run({src:"extern unsigned target_word; int main(void){return target_word;}"})`. Keep the two task IDs and cursors separate. Work pauses for hit handling and restoration.
4. `script_wait({script_id:41,result_wait_ms:1000})` waits for completion. If finished, read all pages and check the sample count, `rc` and cleanup. For an early exit use `script_cancel({script_id:41})`, then observe that ID until cleanup is confirmed.

One independent reader and one observation can coexist. Private local arrays and struct copies work in either task. Calls, persistent objects, explicit pauses and publishing definitions require exclusive access for the whole task. A program that waits and **later** calls the target is exclusive from the start. `C_TARGET_BUSY` identifies the conflicting task. Use `status({})` and wait or cancel deliberately. Replacing the target, opening a core and changing debugger state also require idle ownership.

## Results and retries

- `hits.listen_us` counts elapsed time with the listener installed, summed across groups including quiet windows. `hits.longest_us` is the longest single hit pause. No hits means no hit pause.

- `accepted:false` means the submission was rejected. For an accepted task keep its `script_id`, including on a compile error. `phase` describes execution. `status` can describe the tool wait, for instance `armed` or `wait_timeout`. Read `terminal`, `restored`, `error` and `rc` together. A nonzero C return code is a program result.
- Omit `after` to wait for completion and read from the start. Specify `after:0` for the first visible records. Pass that task's `next` as `after` on subsequent reads. `more:true` means there are more records on the server. `result_wait_ms:0` returns immediately. Re-reading the same page is safe.
- A tool wait expiring leaves the script running. A breakpoint or group reaching its own deadline continues after the block. A pause budget failure fails the script and starts cleanup. For `recovering` or `call_unknown` consult `status`. No result, cancellation or disconnect can undo an already dispatched call.
- `status({})` reads active and recent task summaries without consuming output. The journal is bounded. `RESULT_EXPIRED` means the original data cannot be fetched. Never retry a side effect to recover a lost page.

## A short stop and an output parameter

Use `info threads` before choosing TIDs. Save the following as `stack.c` and use `c_run({client:"stack.c"})`. The timeout includes acquiring the requested threads. No separate resume request is needed.

```c
#include <aidbg.h>
int main(void) {
    aidbg_pause(one(3142), 50) { aidbg_bt(6); }
    return 0;
}
```

For two threads use `aidbg_pause(some(3142,3143), 50) { aidbg_thread(3142) { aidbg_bt(4); } }`. For every thread use `aidbg_pause(all, 50) { ... }`. A group executes its body once. Choose each member explicitly before using its frame. Keep the block short.

For an actual target call, verify the ABI, side effects and a suitable thread. Save this as `out.c` and pass `c_run({client:"out.c",tid:3142})`. Local storage stays valid until its scope ends. Wait for any deferred target use to finish inside the scope. An external function with a prototype runs on the target unless it has a debugger implementation. To select a target implementation explicitly, wrap just one call, e.g. `aidbg_run_in_target(atoi(text))` with `<stdlib.h>`. Arguments keep their ordinary bindings.

When reading an array and querying a permitted target function, collect the inputs and output in one program. Here `read_limits` only fills the local result. A failed lookup skips the call.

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

For shared storage, limits and name resolution read `docs({section:"c"})`. For captured dumps read `docs({section:"core_dump"})`.
