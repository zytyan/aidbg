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

For instructions, `dbg.disassemble` reports each row’s `byteSource`. A missing code page can be decoded from a verified executable. Its instruction bytes and references come from the same source.

### Load Linux kernel types from BTF

Open the dump with `core_open({path, btf: "/server/path/to/matching.btf"})`
or load BTF into an open core with `dbg.attachBtf("/server/path/to/matching.btf")`.
Use raw BTF or an ELF containing `.BTF` from the kernel build that produced
the dump. A saved copy of `/sys/kernel/btf/vmlinux` from that build is suitable.
Call `m.fromBtf("struct task_struct")` in the next script, then use the
descriptor with a known address. BTF supplies type layouts. The debugger
still needs an address from the dump, symbol information, or your analysis.

## Wait for a long script

Both `script_run` and `script_wait` default to 90 seconds and accept `result_wait_ms`
from 0 through 300000. Zero collects initial progress without waiting for
completion. Use the returned `script_id` with `script_wait({script_id})` to
collect completion. A wait timeout leaves the script running, including
synchronous code. A script input request returns early with a handler for
`reply_to_ask`.

The watchdog measures wall-clock time in each uninterrupted JS turn,
including synchronous target reads. It allows 180 seconds with a core and
2 seconds with a live target or no target. Waiting on an asynchronous
operation yields the turn. `SCRIPT_EXECUTION_LIMIT` includes elapsed
milliseconds, the limit, and target bytes read during that turn.


## Inspect ELF metadata

Use `elf_info({})` after opening a core. `core_open` and `status` also
include the cached ELF summary. It reports program header counts, section
table state, note counts, and thread register availability. Linux
`/proc/kcore` is identified by its source and reported as a live kernel core.

- Inspect any server-side ELF, even with no target, using
  `elf_info({path: "/absolute/path/to/vmlinux"})`.
- List programs with `view: "segments"` and optionally `type: "PT_LOAD"`.
  List section headers with `view: "sections"`, optionally filtering by
  `type` or exact `name` (for example `.BTF`).
- List note headers with `view: "notes"`. Filter by exact owner with `name`
  or by type. A partial scan reports its observed count and a diagnostic.
- Resolve a virtual address with
  `elf_info({view: "address", address: "0xffff800080000000"})`.
  Each matching segment reports whether the address has file bytes.
  Uncaptured core ranges and executable zero-fill ranges have separate states.
- Inspect a live module by passing `module: "main"`, an absolute module path,
  or a unique basename. For multiple instances, pass the hexadecimal
  `instance` base shown in the error. Use `runtime: true` with the address
  view to supply a runtime address instead of an ELF virtual address.

For list and address views, `limit` accepts 1–128 (default 32).
Pass `next_offset` back as `offset` with the same filters. MCP clients can
request `output_format: "structured"`. Scripts call `dbg.elfInfo(options)`
and can supply addresses and instance bases as `bigint`. The result preserves
64-bit quantities as hexadecimal strings.
