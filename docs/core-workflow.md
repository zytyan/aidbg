# Inspect a core

Open a plain or zstd ELF core using server paths. Supply matching executable and debug information when available.

```
connect({})
core_open({path:"/srv/core",executable:"/srv/app",debug_symbols:"/srv/app.debug"})
status({})
gdb({command:"info files; info threads"})
gdb({command:"thread apply all bt"})
gdb({command:"p packet.id; x/16xb &packet"})
c_run({src:"extern struct Packet packet; int main(void){return packet.id;}"})
```

Use `thread TID; frame 0; info args; info locals` for a captured frame with registers. `status` includes the cached ELF summary. A mapped range may contain uncaptured bytes. For missing code pages, load the matching executable before disassembling.

## Read a known address without symbols

Use `gdb({command:"x/8gx 0x1234"})` to inspect captured words. Replace the sample address and layout with values from your dump. Submit the following file with `c_run({client:"list.c"})`.

```c
#include <stdio.h>
#include <stddef.h>
struct Link { struct Link *next, *prev; };
int main(void) {
    const struct Link *p = (const struct Link *)0x1234;
    printf("size=%zu prev_offset=%zu\n", sizeof *p, offsetof(struct Link, prev));
    for (int i = 0; p && i < 8; ++i) {
        printf("%p next=%p prev=%p\n", (void *)p, (void *)p->next, (void *)p->prev);
        if (p->next && p->next->prev != p) return 1;
        p = p->next;
    }
    return 0;
}
```

Validate offsets against multiple records. A failure to read a pointer may simply mean its page was omitted from the dump. Keep the traversal bounded. Read-only C programs can use ordinary scalar locals, field reads and printing. Target calls, shared scratch arrays, publishing definitions and execution control require a live process.

## Linux kernel BTF

```
core_open({path:"/srv/vmcore",btf:"/srv/matching.btf"})
```

Supply raw BTF or an ELF containing `.BTF` from the same kernel build. A saved copy of that build's `/sys/kernel/btf/vmlinux` works. BTF supplies layouts. Obtain addresses from the capture or matching symbols. Replace the example address with a captured `task_struct`.

```c
#include <stdio.h>
int main(void) {
    const struct task_struct *task = (const struct task_struct *)0xffff800080000000UL;
    printf("pid=%d\n", task->pid);
    return 0;
}
```

For long scans use `c_run({client:"scan.c",result_wait_ms:0})` and poll `script_wait` with its `script_id`. Check `more` and advance `after` using `next`. Use `script_cancel` to end a scan early.
