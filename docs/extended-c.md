# C scripts

`connect({})` then `attach({pid:1234})` to inspect a running process. Substitute its PID. For a capture use `core_open({path:"/srv/core",executable:"/srv/app"})` instead. Send one translation unit per `c_run`.

## Read and compute without pausing

```
c_run({src:"extern unsigned target_word; int main(void){return target_word;}"})
```

Use the actual type and symbol. A signed 32-bit `rc` records the return from `main`. Print pointers and larger results. Output goes to the task, including `stderr`.

```c
#include <stdio.h>
extern demo::Node ports[343];
int main(void) {
    unsigned long sum = 0;
    for (int i = 0; i < 343; i++) {
        if (ports[i].ready) sum += ports[i].id;
    }
    printf("sum=%lu\n", sum);
    return 0;
}
```

- Use `extern Node root;` or `extern struct Node root;` for a DWARF struct. You can also write `struct Pair { int a, b; };` then `Pair pair = {1, 2};`. Ordinary C names take precedence. Use `struct Pair` if a variable or typedef hides the tag. Use `gdb({command:"ptype ports"})` when unsure. For a missing layout, provide ordinary C declarations before their first use.
- `extern Port ports[];` lets you use `ports[i]` or `Port *p = ports;`. Use the actual count for loops. Supply a bound for `sizeof ports`. Only use `extern Port *ports;` if the target stores a pointer. The VM checks the ELF symbol size when available. With no known size, as for `extern unsigned char bytes[]@libapp.so+0x1234;`, it checks individual reads and skips prefetching.
- File-scope DWARF enum constants work directly in `if (c->state == conn_closed) continue;`, `case conn_closed:` and constant initializers. Script declarations and macros take precedence. Equal values from multiple compilation units agree. If values conflict, use `gdb({command:"ptype enum conn_states"})` with the actual enum tag and declare the intended value in your script. Preprocessor conditions such as `#if` cannot see DWARF values.
- Use `extern volatile int handled;` for an existing file-static object with that type. Data lookup checks the exact ELF symbol first, then the C++ encoding of a file-static identifier. Ambiguous symbols require an explicit location.
- Reads may coalesce. Use `volatile` for every access that must read again. A running process can change between reads. A bulk read does not imply an atomic snapshot.
- You can inspect a function-pointer field, compare it with zero or print its address. Use a named function with a verified prototype for a target call. Indirect calls are unsupported.
- The VM checks accesses against the live process or captured core. An invalid address fails the task. Direct stores to target data are denied. You may update script variables and buffers. A native function can write real memory.
- For an instantiated C++ type or a verified module-relative object, use the following forms. The RVA is hexadecimal relative to the mapped image base. Ordinary symbols need no `@`. Use C statements and prototypes. C++ methods, namespaces as blocks and overload resolution are outside the language.

```c
#include <stdio.h>
extern "C++" std::vector<int> ids;
extern unsigned some_var@libxxx.so+0x1234;
int main(void) {
    printf("size=%zu value=%u\n", sizeof ids, some_var);
    return 0;
}
```

## Sample without stopping the service

Use `c_run({src:...})` without `tid`. The debugger waits between the two reads.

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

Use `sleep(2)` for seconds, `usleep(100000)` for microseconds, or `struct timespec delay = {0, 100000000}; nanosleep(&delay, NULL);` with `<time.h>`. Delays are cancellable and limited to 10 seconds each. Leave every pause and event block first. Use plain integers here. A duration such as `100ms` is already a nanosecond count, as used in `aidbg_timeout(100ms)`.

## Work with C data in the debugger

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

These operations use the VM with or without a thread filter. A target pointer is read through the debugger. Destinations must be writable script objects. String searches preserve the lifetime and bounds of the original pointer.

| Include | Functions available in the VM |
|---|---|
| `<stdio.h>` | `printf`, `fprintf`, `puts`, `fputs`, `putchar`, `fflush`, `snprintf`. Use literal formats. `snprintf(NULL,0,...)` returns the required byte count excluding the final NUL. |
| `<string.h>` | `memcpy`, `memmove`, `memset`, `memcmp`, `memchr`, `strlen`, `strnlen`, `strcmp`, `strncmp`, `strchr`, `strrchr`, `strstr`, `strcpy`, `strncpy`, `strcat`. Up to 64 KiB per scan or copy. Use `memmove` for overlap. `strncpy` may leave no NUL. |
| `<stdlib.h>` | `atoi`, `strtol`, `strtoul`, `strtoll`, `strtoull`, `abs`, `labs`, `llabs`. Use base 0 or 2–36. Overflow in `strto*` saturates at the LP64 limit. Target `errno` is untouched. |
| `<ctype.h>` | C locale character tests such as `isprint`, `isdigit` and `isspace`, plus `tolower` and `toupper`. Pass an unsigned byte or EOF. |
| `<arpa/inet.h>` or `<netinet/in.h>` | `htons`, `ntohs`, `htonl`, `ntohl` |
| `<math.h>` | `fabs`, `sqrt`, `floor`, `ceil`, `round` and their `f` variants, `isnan`, `isinf`, `isfinite` |
| `<time.h>` | `time(NULL)`, `clock_gettime(CLOCK_MONOTONIC,&ts)`, `CLOCK_REALTIME` and `nanosleep`. Clocks are on the debugger server. |
| `<unistd.h>` | `sleep` and `usleep` |
| No header | `__builtin_memcpy`, `__builtin_memmove`, `__builtin_memset`, `__builtin_memcmp`, `__builtin_bswap16/32/64`, `__builtin_popcount`, `__builtin_clz` and `__builtin_ctz`, including `l` and `ll` variants. Pass nonzero values to `clz` and `ctz`. |

## Catch one matching call

Submit the whole program as `c_run({src:...})`. Replace the function and parameter names with those in the target. Omit `tid` for all threads or supply one Linux TID to filter hits. For ongoing traffic the default waits for completion. Print the direct caller with `aidbg_bt(3);` on a matching hit.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    aidbg_listen {
        aidbg_breakpoint("quote") {
            target_local order;
            target_local claimed;
            if (order->shop != 27) continue;
            printf("shop=%u units=%u claimed=%d\n", order->shop, order->units, claimed);
            aidbg_bt(3);
            return 0;
        }
        aidbg_timeout(1500ms) { break; }
    }
    puts("timeout");
    return 1;
}
```

Use `aidbg_listen` to wait for a match. Falling through or `continue` releases the current stop and keeps listening. `return` leaves the enclosing function. `break` exits the nearest loop, switch or listener.

## Catch the first call

Use `aidbg_listen(once)` when the very first event is sufficient. Filtered observations use the continuous example above. The following example assumes the first argument is a request pointer.

```c
int main(void) {
    aidbg_listen(once) {
        aidbg_breakpoint("foo") {
            struct request *req = aidbg_arg(0);
            if (req) printf("id=%u\n", req->id);
        }
    }
    return 0;
}
```

`aidbg_arg(i)` returns a `void *` from integer/pointer argument register `i` at the current breakpoint. Use it at function entry (x86-64 SysV slots 0–5, AArch64 slots 0–7). For an unsigned value in the second integer register use `unsigned seq = (unsigned)(uintptr_t)aidbg_arg(1);`. Prefer `target_local name;` for named, floating-point or stack arguments. In `once` mode even `continue` consumes the first hit.

## Watch several entries together

The result reports total listening time in `hits.listen_us` and the longest individual hit pause in `hits.longest_us`. Timers can expire with zero hits.

Declare counters before `aidbg_listen`. Each hit runs the matching block in the same C function. All entries stay installed until the listener exits.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    unsigned samples = 0, other = 0;
    aidbg_listen {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
            if (++samples == 3) break;
        }
        aidbg_breakpoint("ready") {
            ++other;
        }
        aidbg_timeout(3s) { break; }
    }
    printf("samples=%u other=%u\n", samples, other);
    if (samples < 3) { puts("timeout"); return 1; }
    return 0;
}
```

- List 1–16 distinct event blocks directly inside `aidbg_listen`. Mix execution points, returns, watchpoints, signals and syscalls. Location, TID and duration expressions run once, in source order, before installation.
- The default window starts when the group is armed and ends after 60s, even with repeated hits. Set `AIDBG_LISTEN_TIMEOUT_MS` on the server to change the default. One explicit `aidbg_timeout(duration)` replaces it. Use `break;` to finish. Falling through or `continue` in a continuous timeout block starts another window with the same probes and duration. A timeout has no stopped frame.
- Durations are `uint64_t` nanoseconds. Use integer suffixes `ns`, `us`, `ms`, `s`, `min`, `h`. For example, `uint64_t delay = 500ms;` then `aidbg_timeout(delay + 1s) { break; }`. APIs explicitly taking milliseconds, including `aidbg_pause`, still take ordinary numbers.
- To skip an entire observation put an ordinary `if` around the whole statement. To skip a sample put a filter inside its breakpoint. `C_SLOTS` means hardware slots ran out. Use fewer points or explicitly choose software for a code location.
- Check your sample count after leaving the loop. Keep hit processing short and finish one listener before starting another.
- `target_local name;` captures a read-only value from the current frame at the declaration. The compiler obtains its type from DWARF. Use a literal function name in `aidbg_breakpoint("symbol")` to disambiguate common names at compile time. A computed location is resolved later. Locals optimized away or unavailable at this PC fail explicitly. A copied pointer still refers to target data. Copy the fields you need before resuming.
- Inside a selected stop use `aidbg_tid()`, `aidbg_reg("pc")`, `aidbg_reg("sp")`, `aidbg_reg("edi")` or `aidbg_reg("rax")` on x86-64, `aidbg_reg("w0")` or `aidbg_reg("x0")` on AArch64, and `aidbg_bt(6)` for 1–64 frames. Prefer the named argument over a register. Frame captures are private snapshots. Their addresses cannot be passed to target code.
- The server releases each hit on normal exit, error or cancellation. Installation errors and stop budget overruns fail the task.

## Print values and discover types from C

```c
#include <aidbg.h>
int main(void) {
    int i = 1;
    return aidbg_gdb("p ports[i].id; p packet.port->id; p target_word");
}
```

Use the `gdb` tool for interactive commands. Inside C, `aidbg_gdb` takes a literal string, appends text to the same output as `printf` and returns zero on success. Queries for types, symbols and source locations are prepared before execution. A bad command fails before arming. You can combine up to 16 commands separated by semicolons or newlines.

```c
#include <aidbg.h>
int main(void) {
    aidbg_gdb("ptype /o Packet; whatis check_site; info scope check_site");
    aidbg_gdb("whatis packet.port->id; ptype ports[0]");
    aidbg_gdb("info functions ^check_site$; info address target_word");
    aidbg_gdb("info line check_site; info types ^Packet$");
    return 0;
}
```

- `ptype /o` shows fields, byte offsets, declared field sizes and total record size. For bitfields `+1:3 | 4` means byte 1, bit 3 and a four-byte storage type. The number after the field name is its width in bits. For ordered, non-overlapping structs with known field extents, `hole` marks whole unused bytes between fields and `padding` marks unused bytes at the end. `whatis` gives the short type or function signature. `info scope FUNCTION` lists names you can use with `target_local`. Global field paths, dereferences and literal indices resolve from type information. For cores opened with `btf`, `info types` also lists BTF names and `ptype /o struct node` can read their layout.
- Use `show architecture` before choosing register names. Use `info variables REGEX`, `info functions REGEX`, `info types REGEX`, `info address NAME`, `info symbol 0xPC` or `info line FILE:LINE`.
- In the separate `gdb` tool, `p check_site` prints a unique function's entry address and available prototype without calling it. `p/x $` shows the last printed value in hex.

```c
#include <aidbg.h>
int main(void) {
    aidbg_listen(once) {
        aidbg_breakpoint("check_site") {
            aidbg_gdb("p *item; p/x $pc; printf \"seq=%u\\n\", sequence");
            aidbg_gdb("bt 6; frame 1; info locals; p caller_key");
            return aidbg_gdb("p sequence");
        }
        aidbg_timeout(2s) { break; }
    }
    return 1;
}
```

`p` and `print` look up C names first, then the selected frame's arguments and locals, then DWARF globals and enum constants. `frame N` selects a frame for the rest of that literal only. Use `aidbg_frame(1, "dispatch_check")` instead if caller names are ambiguous.

```c
#include <aidbg.h>
int main(void) {
    aidbg_gdb("info threads; p/u target_word; x/1uw &target_word");
    char name[] = "ready";
    return aidbg_gdb("x/s name; p/d packet.id; p/x packet.port");
}
```

- In a selected stop try `aidbg_gdb("info args; info registers pc sp; bt 6");`. Queries cannot call functions, write values, execute Python or control execution. Use the separate `gdb` tool for history or disassembly.
- One literal accepts up to 1024 bytes. `x/4xb` prints four bytes. Use `x`, `d`, `u` or `o` with `b`, `h`, `w` or `g` units. Memory displays and whole aggregates show up to 64 entries, `x/s` reads up to 256 bytes.

## Choose a location

Use one of these as the first operand of `aidbg_breakpoint` inside a listener. Check `info line` or `info address` before using a raw address.

| Operand | Meaning |
|---|---|
| `"work"` or `"libdemo.so!work"` | Unique text symbol, optionally qualified by module |
| `"worker.c:217"` | First executable line at or after the requested line. If several PCs match, choose an address from `info line worker.c:217` |
| `"libdemo.so+0x1234"` | Hexadecimal RVA from the loaded image base |
| `0x401230`, `pc` or `"*0x401230"` | Runtime instruction address in an executable mapping |
| `name` of type `const char *` | Bounded UTF-8 location string, evaluated at entry to the observation |

```c
#include <aidbg.h>
int main(void) {
    const char *site = "check_site";
    aidbg_listen(once) {
        aidbg_breakpoint(site, software) {
            printf("tid=%d pc=%lx\n", aidbg_tid(), aidbg_reg("pc"));
            return 0;
        }
        aidbg_timeout(1500ms) { break; }
    }
    puts("timeout");
    return 1;
}
```

Inside a listener use `aidbg_breakpoint("work", tid(t1, t2), hardware)` or `aidbg_breakpoint("work", software, tid(t))`. Options can appear in either order. Give one list of distinct live Linux TIDs. Omit it to accept all threads allowed by `c_run.tid`. A list must include the request TID if one was supplied.

Hardware is the default and never falls back to software. Software points patch private executable mappings for the listener's lifetime. Installation, replay and removal may briefly stop peers even with a TID filter. On x86-64 the debugger checks the instruction boundary from a known text symbol. On AArch64 use a four-byte aligned address. You can observe entry and return of the same function.

## Iterate threads and inspect a caller

Like `for`, `aidbg_foreach` takes a single statement or a block. It infers the item type. Each element is a read-only view of the current snapshot row. Copy any fields you need later. `&t` expires when this iteration ends. Ordinary `break`, `continue` and `return` work.

```c
#include <aidbg.h>
int main(void) {
    aidbg_foreach(t in aidbg_threads())
        printf("tid=%d stopped=%d name=%s\n", t.tid, t.stopped, t.name);
    return 0;
}
```

Thread iteration captures a list without requesting a stop. During an explicit pause it lists only acquired members. Use `aidbg_thread(t.tid)` in a multi-thread pause. Thread identities are checked again before use.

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

- Frame zero is the stopped frame. Select `aidbg_frame(1)` or `aidbg_frame(f.index)` for a caller. An optional function name helps bind locals and checks the actual frame. A missing frame, mismatched name or unrecoverable register fails the script. A frame selection never changes the target PC.
- `aidbg_frames(n)` walks up to 1–64 physical frames. `f.module` is the image path, `f.truncated` marks shortened strings. Missing source lines are zero. The compiler skips source lookup for loops that need only names, and skips symbolization for `index`, `pc` and `sp` alone.
- Iterator items, event records and `target_local` captures are read-only. Copy the fields you need to ordinary C locals before leaving the block. Use `break` to leave just the nearest iterator. Leave the selected caller before a target call.

## Observe writes, returns, signals and syscalls

The following non-breakpoint events also work on their own with a final timeout in milliseconds. Inside `aidbg_listen`, omit their individual timeouts. Use `c_run.tid` to restrict the group to one verified Linux thread. See `hits` for delivered and discarded events.

### Find the writer

```c
#include <aidbg.h>
extern volatile unsigned completed_checks;
int main(void) {
    aidbg_watchpoint(&completed_checks, sizeof completed_checks, AIDBG_WRITE, 1000) {
        const aidbg_watch_t *w = aidbg_watch_info();
        printf("tid=%d reported_pc=%lx %lu -> %lu\n", aidbg_tid(), w->pc, w->before, w->after);
        aidbg_bt(5);
        return 0;
    }
    return 1;
}
```

Watch 1, 2, 4 or 8 bytes at a naturally aligned target address. The `before` and `after` samples are always `uint64_t`. Print them with `%lu`. `AIDBG_WRITE` includes stores of the same value. Use `AIDBG_ACCESS` for reads and writes, `AIDBG_READ` for reads on AArch64. `address`, `length` and `configured` identify the point. Inspect `access` when `access_known` is set. When `before_is_sample` is set on x86-64, `before` is the baseline from installation or the preceding hit, and `pc` is the reported PC after access. AArch64 captures `pc` before stepping the watched instruction. The response reports `hits.watch_pc` as `after_access` on x86-64 or `at_access` on AArch64. Concurrent writers can change the observed bytes.

To check a reported PC after the script returns, use the `gdb` tool. Run `x/12i dispatch_check` from a known instruction boundary. When the starting function has a known size, `x/i` prints offsets such as `<dispatch_check+0x9>` within that function. Use `info symbol 0xADDRESS` on the instruction you identified. On x86-64 instructions vary in length, so subtracting a fixed size from the reported PC can land inside an instruction.

### Read an integer return

```c
#include <aidbg.h>
int main(void) {
    aidbg_return("dispatch_check", 1500) {
        return aidbg_reg("eax");
    }
    return -1;
}
```

Use `w0` on AArch64 for a 32-bit result. For a pointer use `rax` or `x0`. Choose an exact function entry. Observation starts with a new invocation and matches its caller PC and stack pointer on the same thread. The block sees the caller after return. Reserve a hardware slot for each distinct live return address in addition to the entry points. Inspect `hits.return_entries`, `hits.returns` and `hits.unreturned` for calls that outlasted the window or unwound without a matching return. At most 64 invocations can be pending per thread.

### Observe signal delivery

```c
#include <aidbg.h>
#include <signal.h>
int main(void) {
    target_signal(SIGUSR1, 1000) {
        const aidbg_siginfo_t *s = aidbg_siginfo();
        printf("tid=%d signal=%d code=%d\n", aidbg_tid(), s->si_signo, s->si_code);
        if (s->has_sender) printf("sender=%d uid=%u\n", s->si_pid, s->si_uid);
        if (s->has_addr) printf("fault=%p\n", s->si_addr);
        return 0;
    }
    return 1;
}
```

`<aidbg.h>` already includes `<signal.h>`. Check `gdb({command:"info signals SIGUSR1"})` or `aidbg_gdb("info signals SIGUSR1");` for the current process disposition and debugger policy. Omit the signal to list all. This is a snapshot. The debugger checks the policy again at delivery.

This observes Linux delivery stops. The existing signal policy stays in force through errors, cancellation and timeout. Ordinary deliveries proceed with the original signal. A retained stop sets `s->retained` and stays available for inspection. Check `status({})` for the TID and stop sequence. `restored` covers the script's temporary controls. It never authorizes releasing a retained fault. Internal debugger traps do not enter the block.

### Pair a syscall with its result

```c
#include <aidbg.h>
#include <sys/syscall.h>
int main(void) {
    aidbg_catch_syscall(SYS_openat, AIDBG_EXIT, 500) {
        const aidbg_syscall_t *s = aidbg_syscall_info();
        printf("%s %s result=%ld failed=%d\n", s->name, s->pathname, s->result, s->failed);
        return 0;
    }
    return 1;
}
```

- `AIDBG_ENTRY` captures `number`, `name`, `args[6]`, `abi` and a path when available. Check `truncated` for shortened text. `AIDBG_EXIT` provides the matching entry data and raw kernel `result` and `failed`. With `AIDBG_BOTH` check `phase` before using exit fields. Overlapping filters for one syscall are rejected.
- Keep windows short and prefer a specific TID. Linux can stop the thread at unrelated syscalls too. Inspect `hits.syscall_stops`, `hits.unpaired_syscalls` and `hits.filtered_us`. The group ends with an error at 4096 kernel stops or when the shared stop budget runs out. Target calls cannot run in a signal or syscall block.
- Between observations use `uint64_t start = aidbg_monotonic_ms();` and `aidbg_sleep_ms(10);`. The cancellable delay accepts 0–10000 ms and requires all temporary stops to be released.

## Pause explicitly

Use `gdb({command:"info threads"})` **before** submission. Replace the example TIDs. Select the scope in the C statement. `c_run.tid` alone never pauses a thread.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    int tid = 3142;
    aidbg_pause(one(tid), 50) {
        printf("thread=%d\n", aidbg_tid());
        aidbg_bt(6);
    }
    return 0;
}
```

```c
#include <aidbg.h>
int main(void) {
    int a = 3142, b = 3143;
    aidbg_pause(some(a, b), 50) {
        aidbg_thread(a) { aidbg_bt(4); }
        aidbg_thread(b) { aidbg_bt(4); }
    }
    return 0;
}
```

```c
#include <aidbg.h>
extern struct Packet packet;
int main(void) {
    unsigned id = 0;
    aidbg_pause(all, 50) {
        id = packet.id;
        aidbg_thread(3142) { aidbg_bt(4); }
    }
    return id;
}
```

`some` and `all` run the body **once**, after all requested threads are acquired. Select a member before reading its frame, registers or TID. Use distinct positive TIDs. Missing, stale and unacquired threads fail. A pause requires braces and a 1–750 ms timeout covering acquisition and work. Each natural hit has a 50 ms limit. Probe changes, hits and explicit pauses share a rolling 100 ms budget per target over one second. Filtering syscalls, tracking returns and replaying software points on other threads also consume this budget. Cleanup can extend past the work deadline. A failed acquisition skips the body and releases its temporary stops. Avoid nested pauses and waits. A group pause forbids target calls even inside `aidbg_thread`.

## Call a target function

First verify the signature, side effects and a thread that can safely run the function. Use `c_run({client:"call.c",tid:3142})` with a real Linux TID. A native call executes on that thread's target stack and may block, change state or fault. The VM cannot make a wrong native prototype safe.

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

For a complete search, call and calculation in one program see `docs({section:"guide"})`. To use a sample, copy the needed fields, `break` out of the listener and check that a match was found before calling. A selected `tid` also filters the listener.

Pass `&value` or a local array directly. The VM and target share the same storage. A target call inside a hit or `one` also requires an explicit `c_run.tid` matching that stopped thread. Prefer calling outside a hit. Avoid calls that need a lock held by the interrupted thread. Use fixed C prototypes with scalar or pointer arguments and scalar or void returns.

Ordinary calls use script definitions and debugger implementations first. Other declared functions such as `add_to`, `getpid` or `malloc` execute in the target. A target allocation keeps its own lifetime. Direct VM writes to it are disabled.

To compare a VM operation with the implementation in a live process, supply `c_run.tid` and wrap the one call you want to force. Selecting a thread alone leaves `atoi(text)` in the VM. Check for `target calls 1/1 returned` in the result of this example. Both versions can return 37 even when no native call occurred.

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

`aidbg_run_in_target(check(s, strlen(s)))` forces only `check`. The VM computes `strlen(s)` and evaluates each argument once. The wrapper preserves the C return type, including `void`. It accepts one directly named function with a fixed prototype. Blocks, function pointers, debugger operations and variadic calls such as target `printf` are unsupported. Normal thread and stop restrictions apply. Missing, ambiguous or unresolved symbols fail before dispatch. For GNU IFUNC the debugger uses an implementation already selected by the target loader. It never invokes a resolver or substitutes a VM result.

```c
#include <stdio.h>
extern unsigned start_async(unsigned *);
extern unsigned wait_for_completion(void);
int main(void) {
    unsigned value = 34;
    if (!start_async(&value)) return 1;
    if (!wait_for_completion()) return 2;
    printf("value=%u\n", value);
    return 0;
}
```

This example assumes the start failure retains no pointer and every return from the wait ends its use. If work could outlive the scope, use target-owned storage with the target's lifetime rules or a persistent object kept until all users finish. A tool timeout does not end a dispatched call. Cancellation cannot undo effects or safely abort native execution. If completion is unknown, preserve the original task and check status. Do not retry the call.

## Reuse definitions

```
c_run({src:"unsigned sample_total = 0;"})
c_run({src:"extern unsigned sample_total; int main(void){return ++sample_total;}"})
c_run({src:"extern unsigned sample_total; int main(void){return ++sample_total;}"})
```

On a live target the last two results are 1 and 2. Script storage needs no `tid`. Without `main` a translation unit registers definitions and returns `rc:null`. Give globals unique names. Reuse one with a compatible `extern`. Keep reusable types and helpers in a definition-only unit. Helpers and ordinary declarations in a program with `main` are local to that submission. An explicitly defined global or `static` uses persistent storage. A new submission creates a new translation unit. Put a helper with a block `static` in a definition-only unit to reuse its state.

`c_clear({})` removes the current target's script definitions and persistent objects when idle. First verify the target has finished using their addresses. This has no effect on target heap allocations.

## Storage, execution and limits

- For reads, core inspection and observation, use ordinary locals such as `int counts[4] = {0};`, `Packet copy = packet;` and `const char *label = ok ? "ok" : "error";`. The VM keeps temporary data private. These operations need no target mapping or `tid`.
- Only target function calls require `tid`. Supplying it also restricts all event blocks in that program to that thread. Calls and access to persistent objects need a live target. To give C objects stable target addresses, these programs use shared pages when needed. First setup can briefly pause the process and needs scratchpad support.
- Addressable locals share a stack budget of one page per execution, typically 4096 bytes. Aro and Cranelift produce checked VM bytecode. The compiler checks peak simultaneous lifetimes and the VM checks access bounds. Limit array lifetimes or read an `extern` array directly. Globals, statics and target-visible string literals use a separate persistent page.
- In addition to the [VM library headers](#work-with-c-data-in-the-debugger), selected LP64 declarations are available from `aidbg.h`, `stdint.h`, `stddef.h`, `stdbool.h`, `stdalign.h`, `inttypes.h`, `limits.h`, `signal.h` and `sys/syscall.h`. Supply verified target declarations directly. Source is UTF-8, at most 64 KiB. Use exactly one of `src`, `client` and `server`. File names end in `.c`.
- A task has a 30 s work budget including compilation and handlers. Idle time in a listener is excluded. The interpreter also limits instruction count, execution time, transfer volume and output (1 MiB). Choose a short observation window and print a summary. `C_CAPTURE_OVERRUN` means a burst exceeded queue capacity. Inspect `hits.observed`, `delivered` and `discarded` before drawing conclusions.
- Use `docs({section:"guide"})` for result paging, concurrent work, startup probes and GDB commands.
