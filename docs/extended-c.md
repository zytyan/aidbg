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

## Catch one matching call

Submit the whole program as `c_run({src:...})`. Replace the function and parameter names with those in the target. Omit `tid` for all threads or supply one Linux TID to filter hits. Use `until:"armed"` when you need to trigger activity after installation.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    aidbg_breakpoint("quote", 1500) {
        target_local order;
        target_local claimed;
        if (order->shop != 27) continue;
        printf("shop=%u units=%u claimed=%d\n", order->shop, order->units, claimed);
        aidbg_bt(3);
        return 0;
    }
    puts("timeout");
    return 1;
}
```

The block repeats within one 1–10000 ms window. `continue` and reaching the closing brace release this hit and wait again. Use `return` to finish `main` on the first match. On timeout execution continues after the block.

## Watch several entries together

Declare shared variables before `aidbg_wait`. Each hit runs only the matching entry block. Here the third sample ends the entire group, including the probe on `ready`.

```c
#include <aidbg.h>
#include <stdio.h>
int main(void) {
    unsigned samples = 0, other = 0;
    aidbg_wait(3000) {
        aidbg_breakpoint("check_site") {
            target_local item;
            target_local sequence;
            printf("tid=%d seq=%u id=%u\n", aidbg_tid(), sequence, item->id);
            if (++samples == 3) break;
        }
        aidbg_breakpoint("ready") {
            ++other;
        }
    }
    printf("samples=%u other=%u\n", samples, other);
    if (samples < 3) { puts("timeout"); return 1; }
    return 0;
}
```

- Put the timeout only on `aidbg_wait(ms)`. Its body lists distinct `aidbg_breakpoint("name") { ... }` blocks. Use literal function names. The server resolves entries ahead of time, installs the group together when execution reaches it, and removes it on exit.
- To skip an entire observation put an ordinary `if` around the whole statement. To skip a sample put a filter inside its breakpoint. Each entry still needs a hardware slot. `C_SLOTS` means the group could not be installed. Choose fewer entries.
- `break` exits the nearest loop, `switch` or observation. Check your sample count after the block. Keep hit processing short and finish one observation before starting another.
- `target_local name;` captures a read-only value from the current frame at the declaration. The compiler obtains its type from DWARF. Put the declaration directly inside the matching `aidbg_breakpoint("symbol")` to disambiguate common names. Locals optimized away or unavailable at this PC fail explicitly. A copied pointer still refers to target data. Copy the fields you need before resuming.
- Inside a selected stop use `aidbg_tid()`, `aidbg_reg("rax")` on x86-64 or `aidbg_reg("x0")` on AArch64, and `aidbg_bt(6)` for 1–64 frames. Prefer the named argument over a register. Frame captures are private snapshots. Their addresses cannot be passed to target code.
- The server restores the hit on every exit including `continue`, `break`, `return`, error and cancellation. On expiration execution continues after the block. Installation errors and stop budget overruns fail the task.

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

`some` and `all` run the body **once**, after all requested threads are acquired. Select a member before reading its frame, registers or TID. Use distinct positive TIDs. Missing, stale and unacquired threads fail. A pause requires braces and a 1–750 ms timeout covering acquisition and work. Each natural hit has a 50 ms limit. Probe changes, hits and explicit pauses also share a rolling 100 ms budget per target over one second. Cleanup can extend past the work deadline. A failed acquisition skips the body and releases its temporary stops. Avoid nested pauses and waits. A group pause forbids target calls even inside `aidbg_thread`.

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

Pass `&value` or a local array directly. The VM and target share the same storage. A target call inside a hit or `one` also requires an explicit `c_run.tid` matching that stopped thread. Prefer calling outside a hit. Avoid calls that need a lock held by the interrupted thread. Use fixed C prototypes with scalar or pointer arguments and scalar or void returns.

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
- Only target function calls require `tid`. Supplying it also restricts all breakpoints in that program to that thread. Calls and access to persistent objects need a live target. To give C objects stable target addresses, these programs use shared pages when needed. First setup can briefly pause the process and needs scratchpad support.
- Addressable locals share a stack budget of one page per execution, typically 4096 bytes. Aro and Cranelift produce checked VM bytecode. The compiler checks peak simultaneous lifetimes and the VM checks access bounds. Limit array lifetimes or read an `extern` array directly. Globals, statics and target-visible string literals use a separate persistent page.
- Built-ins include `printf`, `fprintf`, `puts`, `fputs`, `putchar`, `fflush` and the memory functions `memset`, `memcpy`, `memmove` and `memcmp`. Memory functions accept up to 64 KiB per operation. Use `memmove` for overlap. Other declared library functions may require calls into the target.
- Include selected LP64 declarations from `aidbg.h`, `stdio.h`, `stdint.h`, `stddef.h`, `stdbool.h`, `stdalign.h`, `inttypes.h`, `limits.h`, `stdlib.h`, `string.h`, `math.h` and `unistd.h`. Supply missing declarations directly. Source is UTF-8, at most 64 KiB. Use exactly one of `src`, `client` and `server`. File names end in `.c`.
- A task has a 30 s deadline. The interpreter also limits instruction count, execution time, transfer volume and output (1 MiB). Choose a short observation window and print a summary. `C_CAPTURE_OVERRUN` means a burst exceeded queue capacity. Inspect `hits.observed`, `delivered` and `discarded` before drawing conclusions.
- Use `docs({section:"guide"})` for result paging, concurrent work, startup probes and GDB commands.
