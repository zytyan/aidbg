# aidbg Quick Start

## MCP · inspect a running service · leave it running

Known PID · `connect({})` → `attach({pid})` → `script_run({src:"..."})`. The service keeps running.
To find a PID first, use the MCP shell tool `shell({command:"ps -eo pid,comm,args"})`.

TypeScript · top-level await · reuse one connection and attachment · `script_run({client:"probe.ts"})` → `script_run({src:"console.log(dbg.pid)"})`
Resume within 1 hour of inactivity with `connect({session:previousToken})`. To skip scratch allocation use `attach({pid,scratchpad:false})`.

## Read a running service · no pause

**First script** · pass the global variable name from the source. Fixed names enable field checks before execution. Use a module prefix for duplicates, e.g. `await m.globalVar("libapp.so!packet")`.

| C global | Read a field |
| --- | --- |
| `struct Header global_context;` | `(await m.globalVar("global_context")).length.$read()` |
| `struct Packet packet;` | `(await m.globalVar("packet")).length.$read()` |

```ts
const p = await m.globalVar("packet");
console.log(p.length.$read(), p.tail[1].$read());
let link = p.node;
for (let i = 0; i < 16 && link.$read() !== 0n; ++i) {
	const node = link.$deref();
	console.log(node.value.$read());
	link = node.next;
}
fmt.print(p.$format());
console.log(dbg.stringify(p.$toJS()));
```

- `ptr.$read()` gives a bigint address. `ptr.$deref()` gives the pointed-to object.
- To sample again outside a pause, use `await sleep(100)` then read the field again.
- For a known layout and address, use `m.Packet.at(address)` with DWARF, BTF or a C declaration. For a named global use `extern` below.
- Unsure of the type? Run `console.log(await m.findTypes("Packet"))` in a separate script. Match the exact case. Select a module with `m["libapp.so!Packet"]`.
- Runtime type name · `const T = await m.resolve(name)`.

## Missing debug info · declare types and symbols once

If a symbol has no DWARF, put its original declaration at the top of a script. `m.cdef` computes padding and alignment. Copy fields exactly, including `_Alignas` and any `#pragma pack(push, 1)` / `#pragma pack(pop)` lines. Omit includes and macros.

```ts
m.cdef(`
	struct Buffer {
		uint32_t length;
		uint16_t flags;
		uint8_t tag[8];
		struct Buffer *next;
		uint8_t *data;
	};
	extern struct Buffer sample_buffer;
	int fixture_sum(int a, int b);
`);
const b = await m.globalVar("sample_buffer");
console.log(m.Buffer.$size, m.Buffer.offsetOf("data"), b.tag[0].$read());
if (b.length.$read() && b.data.$read() !== 0n) console.log(b.data[0].$read());
```

Next `script_run` or another file in the same session · reuse the type directly.

```ts
const buf = await m.globalVar("sample_buffer");
console.log(buf.length.$read(), buf.flags.$read());
```

Scripts and GDB use the same declarations. Handwritten types take priority over DWARF. A mismatch warns at declaration time. Check the layout or ABI before using it. Inspect the original with `m.fromDwarf("Buffer")`.

## GDB · MCP gdb({command}) or inside scripts

```ts
// Prints directly. Save the returned text only if you need to parse it.
const text = await fmt.gdb("ptype Packet; p packet.length; x/16xb &packet; disassemble fixture_stop");
```

While running, `p packet.length` reads a global without pausing. For a local, use `await t.localVar("name")` or print it inside a stop callback. Register reads can briefly pause the selected thread.

Try `p sample_buffer.length`, `ptype struct Buffer` or `whatis fixture_sum(7, 12)`. These only inspect.

## Intentional target calls · live process only

Calls can change the process or block. Verify the prototype and choose the calling thread. Use one of these forms once.

- TypeScript on the main thread · `const sum = await dbg.thread(dbg.pid).function("fixture_sum"); console.log((await sum(7, 12)).$read());`
- GDB · select `thread TID` at frame 0, then send `call fixture_sum(7, 12)` alone via MCP gdb or `await fmt.gdb("call fixture_sum(7, 12)")`.
- On `wait_timeout`, use `script_wait` with the returned script ID. Never repeat a call with an unknown result.

## tbreak · registers · caller's locals

```ts
const hit = await dbg.hardwareBreakpointOnce("fixture_stop", async ({thread: t}) => {
	const arg = await t.eval(dbg.arch === "x86_64" ? "$rdi" : "$x0");
	const local = await t.localVar("local", {frame: 1});
	console.log(arg.value, local.length.$read());
}).waitHit(1000);
if (!hit) console.log("timeout");
```

`await t.localVar("name")` snapshots a local or argument in frame 0. On a running thread it briefly pauses for capture. The snapshot is read-only. Pointer `$deref()` reads current target memory.

`waitHit(ms)` waits for callback completion, removes an unhit probe on timeout and rethrows callback errors.

- No execution breakpoint slots · `dbg.softwareBreakpointOnce` · source location · `"main.c:42"`
- Shared library · `dbg.pendingBreakpointOnce`
- Watch · `dbg.hardwareWatchpointOnce("counter", callback, {length:4, access:"write"})` · repeated · `dbg.hardwareWatchpoint`

## break · third hit

```ts
const done = createCompletion();
let n = 0;
const bp = dbg.hardwareBreakpoint("fixture_stop", hit => {
	if (++n !== 3) return;
	console.log(hit.thread.tid);
	done.complete();
});
try {
	if (!await done.wait(2000)) console.log("timeout", n);
} finally { bp.remove(); }
```

## Threads · short pauses · wait outside

```ts
const sample = await dbg.snapshot();
console.log(sample.threads.map(t => t.tid));
const t = dbg.thread(dbg.pid);
const state = await t.withPauseThis(async t => ({
	regs: await t.readRegisters(), stack: await t.backtrace(8)
}));
console.log(state);
```

- `dbg.withPauseSome([tid1, tid2], callback)` · `dbg.withPauseAll(callback)`
- Step inside a controlled callback · `await t.nexti()` · `await t.finish()` · `await t.fmt.gdb("next; info line")`
- Pending signal · `t.pendingSignal()` · inspect before `t.deliverSignalAndResume()` or `t.discardSignalAndResume()`

## MCP · lifecycle

- Launch paused · `run({path})` → install probes → `gdb({command:"continue"})`
- Launch running · `run({path, pause:false})` · core · `core_open({path})`
- Wait · `script_wait({script_id, result_wait_ms:1000})` · drain output · `result_wait_ms:0`
- Answer · `reply_to_ask({handler, data})` or `reject_ask({handler, msg})`

## More

`docs({section:"guide"})` · `docs({section:"all"})`
