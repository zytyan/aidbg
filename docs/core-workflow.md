# Inspect a core without symbols

1. Read captured bytes with `dbg.memory.readBytes(address, 32)`. Check
   `dbg.mappings()` for the expected range and use `dbg.memory.search` to
   locate known bytes. A mapped range can contain uncaptured bytes.
2. Compare several records and infer field offsets, widths, and byte order.
3. Describe the proposed layout with `m.struct`. Check it with
   `Type.layout()` and `Type.offsetOf()`.
4. Use `readAsType` and explicit field reads to validate the layout at
   multiple candidate addresses. For a list, check that neighboring nodes
   link back to each other where their bytes are captured.

Replace the example addresses with captured record addresses from your core.

```ts
export const DList = m.struct({
    next: m.pointer(m.self()),
    prev: m.pointer(m.self()),
});
export const someCustomVar = DList.at(0x1234n);
```

In the next script, reuse the layout and address view from the same session.

```ts
console.log($.someCustomVar.next.$read());
for (const address of [0x1234n, 0x5678n]) {
    const node = dbg.memory.readAsType(address, $.DList);
    console.log(address, node.next.$read(), node.prev.$read());
}
```

For repeated bulk reads, allocate a `Uint8Array` once and fill it with
`dbg.memory.readBytesInto(buffer, address, length)`. Both byte-read methods
allow up to 16 MiB per call. Inspect the session
heap with `dbg.scriptHeap()` or change its byte limit for this session with
`dbg.setScriptHeapLimit(bytes)`. The heap report includes available debugger
server memory and how much higher the limit can be raised.

### Load Linux kernel types from BTF

Open the dump with `core_open({path, btf: "/server/path/to/matching.btf"})`
or load BTF into an open core with `dbg.attachBtf("/server/path/to/matching.btf")`.
Use raw BTF or an ELF containing `.BTF` from the kernel build that produced
the dump. A saved copy of `/sys/kernel/btf/vmlinux` from that build is suitable.
Call `m.fromBtf("struct task_struct")` in the next script, then use the
descriptor with a known address. BTF supplies type layouts. The debugger
still needs an address from the dump, symbol information, or your analysis.

## Wait for a long script

`script_run({src, wait_ms: 100})` waits up to 100 ms after checking the
script. Both `script_run` and `script_wait` accept `wait_ms` from 0 through
300000. Zero collects initial progress without waiting for completion. Use the returned
`script_id` with `script_wait({script_id, wait_ms: 5000})` to collect completion.
A wait timeout leaves the script running, including synchronous code.

The watchdog measures wall-clock time in each uninterrupted JS turn,
including synchronous target reads. It allows 180 seconds with a core and
2 seconds with a live target or no target. Waiting on an asynchronous
operation yields the turn. `SCRIPT_EXECUTION_LIMIT` includes elapsed
milliseconds, the limit, and target bytes read during that turn.
